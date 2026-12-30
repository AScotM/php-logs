<?php

declare(strict_types=1);

const MIB = 1048576;

function executableAvailable(string $name): bool
{
    $path = getenv('PATH');
    foreach (explode(PATH_SEPARATOR, $path === false ? '' : $path) as $directory) {
        if ($directory !== '' && is_file($directory . DIRECTORY_SEPARATOR . $name) &&
            is_executable($directory . DIRECTORY_SEPARATOR . $name)) {
            return true;
        }
    }
    return false;
}

function findDefaultLog(): ?string
{
    $paths = ['/var/log/messages', '/var/log/syslog', '/var/log/system.log'];
    // Prefer a current system log. Check compressed rotations independently
    // of whether the corresponding uncompressed rotation still exists.
    foreach ($paths as $path) {
        if (is_file($path) && is_readable($path)) {
            return $path;
        }
    }
    $candidates = [];
    foreach ($paths as $path) {
        foreach (array_merge(glob($path . '.*') ?: [], glob($path . '-*') ?: []) as $candidate) {
            if (is_file($candidate) && is_readable($candidate)) {
                $mtime = @filemtime($candidate);
                if ($mtime !== false) {
                    $candidates[$candidate] = $mtime;
                }
            }
        }
    }
    arsort($candidates);
    return array_key_first($candidates);
}

function resolveLogPath(string $path, int $maxBytes): string
{
    if ($path === '' || str_contains($path, '://') || str_contains($path, "\0")) {
        throw new RuntimeException('Only a regular local log file is allowed');
    }
    $real = realpath($path);
    if ($real === false || !is_file($real) || !is_readable($real)) {
        throw new RuntimeException('Cannot read regular local log file: ' . $path);
    }
    $size = @filesize($real);
    if ($size === false || $size > $maxBytes) {
        throw new RuntimeException('Log file exceeds stored-size limit or cannot be measured: ' . $real);
    }
    return $real;
}

/**
 * Read regular, gzip, or bzip2 files incrementally. The caller applies
 * decompressed-byte and per-line limits to these chunks.
 */
function fileChunks(string $path, int $maxBytes): Generator
{
    $path = resolveLogPath($path, $maxBytes);
    $lowerPath = strtolower($path);
    if (str_ends_with($lowerPath, '.gz') || str_ends_with($lowerPath, '.bz2')) {
        $probe = @fopen($path, 'rb');
        if ($probe === false) {
            throw new RuntimeException('Cannot open compressed log: ' . $path);
        }
        try {
            $magic = fread($probe, 3);
            $stat = fstat($probe);
            if ($stat === false || ($stat['mode'] & 0170000) !== 0100000 || $stat['size'] > $maxBytes) {
                throw new RuntimeException('Compressed source is not a permitted regular file');
            }
        } finally {
            fclose($probe);
        }
        if (str_ends_with($lowerPath, '.gz')) {
            if (!function_exists('gzopen')) {
                throw new RuntimeException('The PHP zlib extension is required for gzip logs');
            }
            if ($magic === false || substr($magic, 0, 2) !== "\x1f\x8b") {
                throw new RuntimeException('Invalid gzip file signature');
            }
            $handle = @gzopen($path, 'rb');
            if ($handle === false) {
                throw new RuntimeException('Cannot open gzip log: ' . $path);
            }
            try {
                while (!gzeof($handle)) {
                    $chunk = @gzread($handle, 65536);
                    if ($chunk === false || ($chunk === '' && !gzeof($handle))) {
                        throw new RuntimeException('Error reading gzip log');
                    }
                    if ($chunk !== '') {
                        yield $chunk;
                    }
                }
            } finally {
                gzclose($handle);
            }
        } else {
            if (!function_exists('bzopen')) {
                throw new RuntimeException('The PHP bz2 extension is required for bzip2 logs');
            }
            if ($magic !== 'BZh') {
                throw new RuntimeException('Invalid bzip2 file signature');
            }
            $handle = @bzopen($path, 'r');
            if ($handle === false) {
                throw new RuntimeException('Cannot open bzip2 log: ' . $path);
            }
            try {
                while (true) {
                    $chunk = @bzread($handle, 65536);
                    if ($chunk === false || bzerrno($handle) < 0) {
                        throw new RuntimeException('Error reading bzip2 log');
                    }
                    if ($chunk === '') {
                        break;
                    }
                    yield $chunk;
                }
            } finally {
                bzclose($handle);
            }
        }
        return;
    }

    $handle = @fopen($path, 'rb');
    if ($handle === false) {
        throw new RuntimeException('Cannot open log file: ' . $path);
    }
    try {
        $stat = fstat($handle);
        if ($stat === false || ($stat['mode'] & 0170000) !== 0100000 || $stat['size'] > $maxBytes) {
            throw new RuntimeException('Source is not a permitted regular file');
        }
        while (!feof($handle)) {
            $chunk = fread($handle, 65536);
            if ($chunk === false || ($chunk === '' && !feof($handle))) {
                throw new RuntimeException('Error reading log file');
            }
            if ($chunk !== '') {
                yield $chunk;
            }
        }
    } finally {
        fclose($handle);
    }
}

final class ProcessSource
{
    public string $diagnostics = '';

    /**
     * Run a command as an argument vector (no shell), drain both streams,
     * and enforce an overall wall-clock timeout.
     */
    public function chunks(array $command, int $timeout): Generator
    {
        if (!function_exists('proc_open')) {
            throw new RuntimeException('PHP proc_open is required for command sources');
        }
        $spec = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
        $process = @proc_open($command, $spec, $pipes);
        if (!is_resource($process)) {
            throw new RuntimeException('Unable to start command: ' . $command[0]);
        }
        fclose($pipes[0]);
        unset($pipes[0]);
        stream_set_blocking($pipes[1], false);
        stream_set_blocking($pipes[2], false);
        $start = hrtime(true);
        $this->diagnostics = '';
        $diagnosticsTruncated = false;

        try {
            while ($pipes !== []) {
                $this->ensureTime($start, $timeout);
                $read = array_values($pipes);
                $write = null;
                $except = null;
                $ready = @stream_select($read, $write, $except, 0, 200000);
                if ($ready === false) {
                    throw new RuntimeException('Unable to poll command output');
                }
                foreach ($read as $pipe) {
                    $index = $pipe === ($pipes[1] ?? null) ? 1 : 2;
                    $chunk = fread($pipe, 65536);
                    if ($chunk === false) {
                        throw new RuntimeException('Unable to read command output');
                    }
                    if ($chunk !== '') {
                        if ($index === 1) {
                            yield $chunk;
                        } else {
                            $remaining = 65536 - strlen($this->diagnostics);
                            if (strlen($chunk) > $remaining) {
                                $diagnosticsTruncated = true;
                            }
                            if ($remaining > 0) {
                                $this->diagnostics .= substr($chunk, 0, $remaining);
                            }
                        }
                    }
                    if (feof($pipe)) {
                        fclose($pipe);
                        unset($pipes[$index]);
                    }
                }
            }
            // proc_get_status may consume the exit status on older PHP
            // versions. Save it before calling proc_close.
            while (true) {
                $this->ensureTime($start, $timeout);
                $status = proc_get_status($process);
                if (!$status['running']) {
                    $exitCode = $status['exitcode'];
                    break;
                }
                usleep(10000);
            }
            $closeCode = proc_close($process);
            $process = null;
            if ($diagnosticsTruncated) {
                $this->diagnostics .= "\n[diagnostics truncated]";
            }
            if ($exitCode < 0) {
                $exitCode = $closeCode;
            }
            if ($exitCode !== 0) {
                throw new RuntimeException($command[0] . ' exited with status ' . $exitCode .
                    ($this->diagnostics !== '' ? ': ' . trim($this->diagnostics) : ''));
            }
        } finally {
            foreach ($pipes as $pipe) {
                if (is_resource($pipe)) {
                    fclose($pipe);
                }
            }
            if (is_resource($process)) {
                // A failed consumer or timeout must not leave the reader running.
                @proc_terminate($process, 15);
                usleep(100000);
                $status = proc_get_status($process);
                if ($status['running']) {
                    @proc_terminate($process, 9);
                }
                proc_close($process);
            }
        }
    }

    private function ensureTime(int $start, int $timeout): void
    {
        if ((hrtime(true) - $start) / 1000000000 >= $timeout) {
            throw new RuntimeException('Command timed out');
        }
    }
}

function journalCommand(TimeWindow $window, string $unit): array
{
    $command = [
        'journalctl', '--no-pager', '--all', '--output=json',
        '--since=@' . $window->since->getTimestamp(),
        '--until=@' . ($window->until->getTimestamp() + 1),
    ];
    if ($unit !== '') {
        $command[] = '--unit=' . $unit;
    }
    return $command;
}

final class LineReader
{
    public int $bytesRead = 0;
    public int $oversizeLines = 0;

    public function __construct(private int $maxBytes, private int $maxLineBytes)
    {
    }

    /**
     * Return a null sentinel for each oversized physical line. Do not retain
     * the remainder of an oversized line or an unbounded partial buffer.
     */
    public function lines(iterable $chunks): Generator
    {
        $buffer = '';
        $discard = false;
        foreach ($chunks as $chunk) {
            $this->bytesRead += strlen($chunk);
            if ($this->bytesRead > $this->maxBytes) {
                throw new RuntimeException('Decompressed/read-size limit exceeded');
            }
            $parts = explode("\n", $chunk);
            $last = count($parts) - 1;
            foreach ($parts as $index => $part) {
                if (!$discard) {
                    if (strlen($buffer) + strlen($part) > $this->maxLineBytes) {
                        $buffer = '';
                        $discard = true;
                    } else {
                        $buffer .= $part;
                    }
                }
                if ($index < $last) {
                    if ($discard) {
                        $this->oversizeLines++;
                        yield null;
                    } else {
                        yield str_ends_with($buffer, "\r") ? substr($buffer, 0, -1) : $buffer;
                    }
                    $discard = false;
                    $buffer = '';
                }
            }
        }
        if ($discard) {
            $this->oversizeLines++;
            yield null;
        } elseif ($buffer !== '') {
            yield str_ends_with($buffer, "\r") ? substr($buffer, 0, -1) : $buffer;
        }
    }
}
