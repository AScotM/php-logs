<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/main.php';

function check(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function options(array $arguments = []): array
{
    return parseOptions(array_merge(['main.php', '--timezone=UTC',
        '--since=2026-12-28', '--until=2027-01-02'], $arguments));
}

function parser(): LogParser
{
    return new LogParser(TimeWindow::fromOptions(options()));
}

$tests = [
    'strict CLI options' => static function (): void {
        $opts = options(['--max-memory-entries', '2', '--json', '--filter-level=warn']);
        check($opts['max-memory-entries'] === 2, 'space-separated integer not parsed');
        check($opts['json'] === true && $opts['filter-level'] === 'WARNING', 'flag or level not normalized');
        foreach ([['--unknown'], ['--max-days=no'], ['--journal=maybe'], ['--unit=sshd.service']] as $args) {
            $failed = false;
            try {
                options($args);
            } catch (InvalidArgumentException $e) {
                $failed = true;
            }
            check($failed, 'invalid arguments accepted: ' . implode(' ', $args));
        }
    },
    'timestamp offsets and invalid dates' => static function (): void {
        $timezone = new DateTimeZone('UTC');
        $time = parseIsoTimestamp('2026-12-30T12:15:12.123456+02:00', $timezone);
        check($time?->format('Y-m-d H:i:s.u') === '2026-12-30 10:15:12.123456', 'offset not applied');
        check(parseIsoTimestamp('2026-02-30T12:00:00Z', $timezone) === null, 'invalid date accepted');
        check(parseIsoTimestamp('2026-12-30T25:00:00Z', $timezone) === null, 'invalid hour accepted');
        $time = parseIsoTimestamp('2026-12-30 12:00:00 -0500', $timezone);
        check($time?->format('H:i:s') === '17:00:00', 'compact offset not applied');
    },
    'traditional year rollover' => static function (): void {
        $entry = parser()->parse('Dec 31 23:59:59 host sshd[42]: Failed login');
        check($entry !== null && $entry->timestamp->format('Y-m-d') === '2026-12-31', 'incorrect inferred year');
        check($entry->service === 'sshd' && $entry->pid === '42', 'service or PID not parsed');
        check($entry->level === 'ERROR' && $entry->levelSource === 'heuristic', 'error inference missing');
        check(parser()->parse('Feb 30 12:00:00 host test: impossible') === null, 'invalid traditional date accepted');
    },
    'ISO syslog and explicit severity' => static function (): void {
        $entry = parser()->parse('2026-12-30T12:00:00.123456+02:00 host httpd[7]: [WARN] failed request');
        check($entry !== null && $entry->timestamp->format('H:i:s.u') === '10:00:00.123456', 'ISO timestamp failed');
        check($entry->level === 'WARNING' && !$entry->isError() && $entry->levelSource === 'message',
            'explicit warning was misclassified');
    },
    'RFC5424 priority and structured data' => static function (): void {
        $line = '<34>1 2026-12-31T12:00:00Z host app 12 ID47 [example@1 key="value\\]continued"] service failed';
        $entry = parser()->parse($line);
        check($entry !== null && $entry->format === 'rfc5424', 'RFC5424 parsing failed');
        check($entry->level === 'CRITICAL' && $entry->facility === 4, 'priority not decoded');
        check($entry->message === 'service failed', 'structured data was not skipped correctly');
    },
    'journal JSON and binary messages' => static function (): void {
        $time = new DateTimeImmutable('2026-12-31T12:00:00Z');
        $line = jsonText([
            '__REALTIME_TIMESTAMP' => $time->format('U') . '123456',
            '_SYSTEMD_UNIT' => 'sshd.service',
            'PRIORITY' => '3',
            '_PID' => '42',
            'SYSLOG_FACILITY' => '4',
            'MESSAGE' => [102, 97, 105, 108],
        ]);
        $entry = parser()->parse($line, true);
        check($entry !== null && $entry->timestamp->format('u') === '123456', 'journal timestamp failed');
        check($entry->service === 'sshd.service' && $entry->unit === 'sshd.service', 'unit not parsed');
        check($entry->level === 'ERROR' && $entry->message === 'fail' && $entry->facility === 4, 'journal data failed');
        check(parser()->parse('{bad JSON}', true) === null, 'malformed JSON accepted');
    },
    'literal service wildcard and combined filters' => static function (): void {
        $opts = options(['--filter-service=foo.bar*', '--filter-message=needle', '--filter-level=ERROR']);
        $filter = new EntryFilter($opts);
        $one = parser()->parse('Dec 31 10:00:00 host foo.bar-1: [ERROR] Needle');
        $two = parser()->parse('Dec 31 10:00:00 host fooXbar-1: [ERROR] Needle');
        check($one !== null && $filter->matches($one), 'matching record rejected');
        check($two !== null && !$filter->matches($two), 'literal dot became a wildcard');
    },
    'bounded physical lines and byte limit' => static function (): void {
        $reader = new LineReader(100, 3);
        $lines = iterator_to_array($reader->lines(["a\nb", "cdef\nz\n", 'end']), false);
        check($lines === ['a', null, 'z', 'end'], 'split or oversized line handling failed');
        check($reader->oversizeLines === 1 && $reader->bytesRead === 13, 'line accounting failed');
        $failed = false;
        try {
            iterator_to_array((new LineReader(3, 10))->lines(['1234']));
        } catch (RuntimeException $e) {
            $failed = true;
        }
        check($failed, 'decompressed byte limit was ignored');
    },
    'retention independent of statistics' => static function (): void {
        $opts = options(['--max-memory-entries=2']);
        $analyzer = new Analyzer($opts, TimeWindow::fromOptions($opts));
        $lines = [];
        for ($i = 1; $i <= 5; $i++) {
            $lines[] = "Dec 31 12:00:0{$i} host test: [ERROR] failed task {$i}";
        }
        $analyzer->consume($lines, false);
        $retained = $analyzer->retained->ordered();
        check($analyzer->statistics->matched === 5 && $analyzer->statistics->errors === 5,
            'statistics stopped at retention limit');
        check(count($retained) === 2 && $analyzer->retained->omitted === 3, 'retention did not evict');
        check(str_ends_with($retained[0]->message, '4') && str_ends_with($retained[1]->message, '5'),
            'wrong entries retained');
        $stats = $analyzer->statistics->report(2, 3, 100, false);
        check($stats['matched_entries'] === 5 && $stats['error_count'] === 5, 'summary accounting failed');
        check((array)$stats['top_error_patterns'] === ['[ERROR] failed task #' => 5], 'error fingerprint mismatch');
    },
    'summary-only analysis' => static function (): void {
        $opts = options(['--summary']);
        $analyzer = new Analyzer($opts, TimeWindow::fromOptions($opts));
        $analyzer->consume(['Dec 31 10:00:00 host test: ordinary message',
            'Dec 31 10:00:01 host test: failed request', 'unrecognized'], false);
        check($analyzer->statistics->matched === 2 && $analyzer->statistics->unparsed === 1, 'summary scan failed');
        check($analyzer->statistics->errors === 1 && $analyzer->retained->count() === 0, 'summary retained entries');
    },
    'terminal and JSON escaping' => static function (): void {
        $safe = terminalText("message\033[31m\nnext");
        check(!str_contains($safe, "\033") && !str_contains($safe, "\n"), 'control character leaked');
        check(str_contains($safe, '\x1B'), 'escape is not visible');
        $entry = parser()->parse('Dec 31 10:00:00 host test: ordinary message');
        check($entry !== null, 'fixture parsing failed');
        $stream = fopen('php://temp', 'w+b');
        renderJson(['source' => ['type' => 'file'], 'statistics' => ['matched_entries' => 1]], [$entry], $stream);
        rewind($stream);
        $decoded = json_decode(stream_get_contents($stream), true, 32, JSON_THROW_ON_ERROR);
        fclose($stream);
        check($decoded['entries'][0]['service'] === 'test' && $decoded['statistics']['matched_entries'] === 1,
            'invalid streamed JSON');
    },
    'plain and optional compressed sources' => static function (): void {
        $data = "first\nsecond\n";
        $path = tempnam(sys_get_temp_dir(), 'php-logs-');
        check($path !== false, 'unable to create test file');
        try {
            file_put_contents($path, $data);
            check(implode('', iterator_to_array(fileChunks($path, 10000), false)) === $data, 'plain source failed');
            if (function_exists('gzencode')) {
                file_put_contents($path . '.gz', gzencode($data));
                check(implode('', iterator_to_array(fileChunks($path . '.gz', 10000), false)) === $data,
                    'gzip source failed');
            }
            if (function_exists('bzcompress')) {
                file_put_contents($path . '.bz2', bzcompress($data));
                check(implode('', iterator_to_array(fileChunks($path . '.bz2', 10000), false)) === $data,
                    'bzip2 source failed');
            }
        } finally {
            @unlink($path);
            @unlink($path . '.gz');
            @unlink($path . '.bz2');
        }
    },
    'journal command argument vector' => static function (): void {
        $window = TimeWindow::fromOptions(options());
        $command = journalCommand($window, 'sshd.service');
        check($command[0] === 'journalctl' && in_array('--output=json', $command, true), 'wrong journal command');
        check(in_array('--unit=sshd.service', $command, true), 'unit is not a single argument');
    },
    'CLI check exit status and JSON' => static function (): void {
        if (!function_exists('proc_open')) {
            return;
        }
        $path = tempnam(sys_get_temp_dir(), 'php-logs-cli-');
        check($path !== false, 'unable to create CLI fixture');
        try {
            file_put_contents($path, "Dec 31 12:00:00 host test: [ERROR] failed task\n");
            $process = new ProcessSource();
            $stdout = '';
            $failure = '';
            try {
                foreach ($process->chunks([
                    PHP_BINARY, dirname(__DIR__) . '/main.php', '--log-file=' . $path,
                    '--timezone=UTC', '--since=2026-12-28', '--until=2027-01-02',
                    '--summary', '--json', '--check',
                ], 5) as $chunk) {
                    $stdout .= $chunk;
                }
            } catch (RuntimeException $e) {
                $failure = $e->getMessage();
            }
            check(str_contains($failure, 'status 2'), 'check did not exit 2');
            $json = json_decode($stdout, true, 32, JSON_THROW_ON_ERROR);
            check($json['statistics']['error_count'] === 1 && $json['entries'] === [], 'unexpected CLI JSON');
        } finally {
            @unlink($path);
        }
    },
    'command source stdout and stderr' => static function (): void {
        if (!function_exists('proc_open')) {
            return;
        }
        $process = new ProcessSource();
        $result = implode('', iterator_to_array($process->chunks(
            [PHP_BINARY, '-r', 'fwrite(STDOUT, "out"); fwrite(STDERR, "err");'], 5
        ), false));
        check($result === 'out' && $process->diagnostics === 'err', 'command streams were not drained separately');
    },
];

$passed = 0;
foreach ($tests as $name => $test) {
    try {
        $test();
        $passed++;
        fwrite(STDOUT, "PASS {$name}\n");
    } catch (Throwable $e) {
        fwrite(STDERR, "FAIL {$name}: " . $e->getMessage() . PHP_EOL);
        exit(1);
    }
}
fwrite(STDOUT, "{$passed} tests passed\n");
