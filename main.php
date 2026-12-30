<?php

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit;
}
if (PHP_VERSION_ID < 80100 || PHP_INT_SIZE < 8) {
    fwrite(STDERR, "php-logs requires PHP 8.1+ on a 64-bit platform\n");
    exit(1);
}

error_reporting(E_ALL);
ini_set('display_errors', 'stderr');

require_once __DIR__ . '/src/Options.php';
require_once __DIR__ . '/src/LogParser.php';
require_once __DIR__ . '/src/Sources.php';
require_once __DIR__ . '/src/Analyzer.php';
require_once __DIR__ . '/src/Output.php';

function systemInfo(array $options, TimeWindow $window): array
{
    $info = [
        'version' => VERSION,
        'php_version' => PHP_VERSION,
        'timezone' => $window->timezone->getName(),
        'default_log' => findDefaultLog(),
        'journalctl_available' => executableAvailable('journalctl'),
        'gzip_available' => function_exists('gzopen'),
        'bzip2_available' => function_exists('bzopen'),
        'rsyslog' => null,
    ];
    if (!$options['no-rsyslog-detection'] && executableAvailable('rsyslogd')) {
        $source = new ProcessSource();
        $output = '';
        try {
            foreach ($source->chunks(['rsyslogd', '-v'], 3) as $chunk) {
                $output .= $chunk;
                if (strlen($output) > 65536) {
                    throw new RuntimeException('rsyslog version output exceeds limit');
                }
            }
            $output = trim($output . "\n" . $source->diagnostics);
            preg_match('/rsyslogd\s+([0-9.]+)/i', $output, $matches);
            $info['rsyslog'] = ['version' => $matches[1] ?? null, 'details' => $output];
        } catch (RuntimeException $e) {
            $info['rsyslog'] = ['error' => $e->getMessage()];
        }
    }
    return $info;
}

function application(array $argv): int
{
    try {
        $options = parseOptions($argv);
        if ($options['help']) {
            printHelp(STDOUT);
            return 0;
        }
        if ($options['version']) {
            writeAll(STDOUT, 'php-logs ' . VERSION . PHP_EOL);
            return 0;
        }
        $window = TimeWindow::fromOptions($options);
    } catch (InvalidArgumentException $e) {
        diagnosis($e->getMessage());
        return 3;
    }

    try {
        if ($options['system-info']) {
            $info = systemInfo($options, $window);
            if ($options['json']) {
                writeAll(STDOUT, jsonText($info) . PHP_EOL);
            } else {
                writeAll(STDOUT, "php-logs " . VERSION . PHP_EOL);
                foreach ($info as $key => $value) {
                    if ($key === 'version') {
                        continue;
                    }
                    $text = is_bool($value) ? ($value ? 'yes' : 'no') :
                        (is_string($value) ? $value : jsonText($value));
                    writeAll(STDOUT, $key . ': ' . terminalText($text) . PHP_EOL);
                }
            }
            return 0;
        }

        $journal = $options['journal'];
        $path = $options['log-file'];
        if (!$journal && $path === '') {
            $path = findDefaultLog() ?? '';
            if ($path === '') {
                $journal = executableAvailable('journalctl');
            }
        }
        $process = null;
        if ($journal) {
            if (!executableAvailable('journalctl')) {
                throw new RuntimeException('journalctl is not available');
            }
            $process = new ProcessSource();
            $name = 'systemd journal' . ($options['unit'] !== '' ? ' (' . $options['unit'] . ')' : '');
            $chunks = $process->chunks(journalCommand($window, $options['unit']), $options['journal-timeout']);
            $source = ['type' => 'journal', 'name' => $name, 'diagnostics' => ''];
        } else {
            if ($path === '') {
                throw new RuntimeException('No readable system log found; specify --log-file or --journal');
            }
            $path = resolveLogPath($path, $options['max-file-size'] * MIB);
            $chunks = fileChunks($path, $options['max-file-size'] * MIB);
            $source = ['type' => 'file', 'name' => $path, 'diagnostics' => ''];
        }

        if ($options['verbose']) {
            diagnosis('Reading ' . $source['name']);
        }
        $reader = new LineReader($options['max-read-size'] * MIB, $options['max-line-size']);
        $analyzer = new Analyzer($options, $window);
        $analyzer->consume($reader->lines($chunks), $journal);
        if ($process !== null && trim($process->diagnostics) !== '') {
            $source['diagnostics'] = trim($process->diagnostics);
            diagnosis($source['diagnostics']);
        }

        $entries = $analyzer->retained->ordered();
        $stats = $analyzer->statistics->report(
            count($entries), $analyzer->retained->omitted, $reader->bytesRead, $options['summary']
        );
        $metadata = [
            'version' => VERSION,
            'source' => $source,
            'window' => [
                'since' => $window->since->format('Y-m-d\TH:i:s.uP'),
                'until' => $window->until->format('Y-m-d\TH:i:s.uP'),
                'timezone' => $window->timezone->getName(),
            ],
            'statistics' => $stats,
        ];
        if ($options['json']) {
            renderJson($metadata, $entries, STDOUT);
        } else {
            renderText($metadata, $entries, $options, STDOUT);
        }
        if ($options['check'] && $stats['oversize_lines'] > 0) {
            diagnosis('Check incomplete: oversized lines were skipped');
            return 1;
        }
        if ($options['check'] && $stats['error_count'] > 0) {
            return 2;
        }
        return 0;
    } catch (Throwable $e) {
        diagnosis($e->getMessage());
        return 1;
    }
}

if (realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) {
    exit(application($argv));
}
