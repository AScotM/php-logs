<?php

declare(strict_types=1);

function terminalText(string $text): string
{
    $escape = static function (array $match): string {
        return match ($match[0]) {
            "\n" => '\n',
            "\r" => '\r',
            "\t" => '\t',
            default => implode('', array_map(
                static fn(string $byte): string => sprintf('\\x%02X', ord($byte)),
                str_split($match[0])
            )),
        };
    };
    if (preg_match('//u', $text) === 1) {
        $safe = preg_replace_callback('/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u', $escape, $text);
        if ($safe !== null) {
            return $safe;
        }
    }
    return preg_replace_callback('/[\x00-\x1F\x7F-\xFF]/', $escape, $text) ?? '';
}

function writeAll($stream, string $text): void
{
    while ($text !== '') {
        $written = @fwrite($stream, $text);
        if ($written === false || $written === 0) {
            throw new RuntimeException('Unable to write report');
        }
        $text = substr($text, $written);
    }
}

function diagnosis(string $message): void
{
    @fwrite(STDERR, 'php-logs: ' . terminalText($message) . PHP_EOL);
}

function jsonText(mixed $value): string
{
    return json_encode($value,
        JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES);
}

// Stream retained entries individually rather than constructing one large JSON
// string containing the entire message history.
function renderJson(array $metadata, array $entries, $stream): void
{
    $prefix = jsonText($metadata);
    writeAll($stream, substr($prefix, 0, -1) . ",\"entries\":[");
    foreach ($entries as $index => $entry) {
        writeAll($stream, ($index === 0 ? "\n" : ",\n") . jsonText($entry->toArray()));
    }
    writeAll($stream, ($entries === [] ? '' : "\n") . "]}\n");
}

function colorEnabled(array $options, $stream): bool
{
    return !$options['no-color'] && getenv('NO_COLOR') === false &&
        getenv('TERM') !== 'dumb' && function_exists('stream_isatty') && stream_isatty($stream);
}

function formatLevel(string $level, bool $color): string
{
    if (!$color) {
        return $level;
    }
    $code = match ($level) {
        'EMERGENCY', 'ALERT', 'CRITICAL', 'ERROR' => '31;1',
        'WARNING' => '33',
        'INFO', 'NOTICE' => '32',
        'DEBUG' => '36',
        default => '90',
    };
    return "\033[{$code}m{$level}\033[0m";
}

function messageLines(string $message, array $options): array
{
    $text = terminalText($message);
    $limit = $options['truncate-length'];
    if ($options['show-full-lines']) {
        return [$text];
    }
    if ($options['wrap-lines']) {
        return array_map('terminalText', explode("\n", wordwrap($text, $limit, "\n", true)));
    }
    if (strlen($text) > $limit) {
        return [terminalText(substr($text, 0, $limit)) . '...'];
    }
    return [$text];
}

function displayEntry(LogEntry $entry, array $options, bool $color, $stream, string $indent): void
{
    $time = $entry->timestamp->format('Y-m-d H:i:s');
    $service = terminalText($entry->service);
    $level = formatLevel($entry->level, $color);
    $prefix = $indent . $time . ' [' . $service . '] ' . $level;
    if ($options['verbose']) {
        $host = terminalText($entry->host);
        $pid = terminalText($entry->pid);
        $prefix .= ' {' . $entry->levelSource . ', ' . $host .
            ($pid !== '' ? ', PID ' . $pid : '') . '}';
    }
    $lines = messageLines($entry->message, $options);
    writeAll($stream, $prefix . ': ' . $lines[0] . PHP_EOL);
    foreach (array_slice($lines, 1) as $line) {
        writeAll($stream, $indent . '    ' . $line . PHP_EOL);
    }
}

function displayCounters(array $stats, $stream): void
{
    writeAll($stream, sprintf(
        "Lines: %d | Parsed: %d | Matched: %d | Errors: %d\n",
        $stats['lines_read'], $stats['parsed_entries'], $stats['matched_entries'], $stats['error_count']
    ));
    writeAll($stream, sprintf(
        "Unparsed: %d | Oversize: %d | Outside window: %d | Filtered: %d\n",
        $stats['unparsed_lines'], $stats['oversize_lines'], $stats['outside_window'], $stats['filtered_out']
    ));
    if (!$stats['summary_only']) {
        writeAll($stream, sprintf("Retained: %d | Evicted or not retained: %d\n",
            $stats['retained_entries'], $stats['omitted_entries']));
    }
}

function displayDistribution(string $title, object $counts, $stream): void
{
    if ((array)$counts === []) {
        return;
    }
    writeAll($stream, "\n{$title}:\n");
    foreach ($counts as $label => $count) {
        writeAll($stream, '  ' . terminalText((string)$label) . ': ' . $count . PHP_EOL);
    }
}

function displaySummary(array $stats, $stream): void
{
    writeAll($stream, "\nSummary\n");
    $tracked = $stats['distinct_services_tracked'];
    writeAll($stream, 'Services tracked: ' . $tracked .
        ($stats['service_cardinality_limited'] ? ' (additional service entries in overflow bucket)' : '') . PHP_EOL);
    writeAll($stream, 'Days with logs: ' . $stats['days_with_logs'] . PHP_EOL);
    if ($stats['first_timestamp'] !== null) {
        writeAll($stream, 'Date range: ' . $stats['first_timestamp'] . ' to ' .
            $stats['last_timestamp'] . PHP_EOL);
    }
    displayDistribution('Top services', $stats['top_services'], $stream);
    displayDistribution('Severity distribution', $stats['level_distribution'], $stream);
    displayDistribution('Severity sources', $stats['level_sources'], $stream);
    displayDistribution('Top error services', $stats['top_error_services'], $stream);
    displayDistribution('Top error patterns', $stats['top_error_patterns'], $stream);
    displayDistribution('Hourly distribution (local time)', $stats['hourly_distribution'], $stream);
    displayDistribution('Log formats', $stats['format_distribution'], $stream);
    if ($stats['other_service_entries'] || $stats['other_error_pattern_entries']) {
        writeAll($stream, sprintf("\nOverflow: %d service entries, %d error-pattern entries\n",
            $stats['other_service_entries'], $stats['other_error_pattern_entries']));
    }
}

function renderText(array $metadata, array $entries, array $options, $stream): void
{
    writeAll($stream, 'Source: ' . terminalText($metadata['source']['name']) . PHP_EOL);
    writeAll($stream, 'Window: ' . $metadata['window']['since'] . ' to ' .
        $metadata['window']['until'] . PHP_EOL);
    $stats = $metadata['statistics'];
    displayCounters($stats, $stream);
    if ($options['summary']) {
        displaySummary($stats, $stream);
        return;
    }
    if ($entries === []) {
        writeAll($stream, "\nNo matching log entries retained.\n");
        return;
    }
    $color = colorEnabled($options, $stream);
    $flat = $options['find-errors'] || $options['service'] !== '' ||
        $options['filter-service'] !== '' || $options['filter-level'] !== '' || $options['filter-message'] !== '';
    if ($flat) {
        $shown = array_slice($entries, -$options['limit']);
        writeAll($stream, "\nShowing " . count($shown) . ' of ' . count($entries) . " retained entries:\n");
        foreach ($shown as $entry) {
            displayEntry($entry, $options, $color, $stream, '  ');
        }
    } else {
        $groups = [];
        foreach ($entries as $entry) {
            $groups[$entry->timestamp->format('Y-m-d')][$entry->service][] = $entry;
        }
        ksort($groups);
        foreach ($groups as $day => $services) {
            ksort($services, SORT_STRING);
            writeAll($stream, "\n{$day}\n");
            foreach ($services as $service => $logs) {
                $shown = array_slice($logs, -$options['max-lines-per-service']);
                writeAll($stream, '  ' . terminalText((string)$service) . ' (' . count($shown) .
                    '/' . count($logs) . " retained)\n");
                foreach ($shown as $entry) {
                    displayEntry($entry, $options, $color, $stream, '    ');
                }
            }
        }
    }
    if ($options['enable-analysis']) {
        displaySummary($stats, $stream);
    }
}

function printHelp($stream): void
{
    $help = <<<'HELP'
Usage: php main.php [OPTIONS]

Sources:
  --log-file=FILE            Read a local plain, .gz or .bz2 log file
  --journal                  Read systemd journal through journalctl
  --unit=UNIT                Journal unit filter (requires --journal)
  --system-info              Show runtime, source and rsyslog information
  --no-rsyslog-detection     Skip rsyslog detection in system information

Time range:
  --max-days=N               Days back from end time (default 30)
  --since=DATE               Inclusive ISO date or timestamp
  --until=DATE               Inclusive ISO date or timestamp (default now)
  --timezone=ZONE            Display and yearless timestamp timezone

Filters and reports:
  --summary                  Statistics only; retain no message entries
  --enable-analysis          Include statistics in the text report
  --find-errors              Match error-severity entries
  --service=NAME             Match exact service
  --filter-service=PATTERN   Match service (* wildcard)
  --filter-level=LEVEL       Match normalized severity
  --filter-message=TEXT      Case-insensitive message substring
  --json                     Structured JSON output
  --check                    Exit 2 when matched errors are present
  --verbose                  Show diagnostic and detailed entry information

Display and limits:
  --truncate-length=N        Text message display width (default 80)
  --show-full-lines          Do not truncate messages
  --wrap-lines               Wrap messages instead of truncating
  --max-lines-per-service=N  Entries per service and day (default 5)
  --limit=N                  Flat text report limit (default 20)
  --no-color                 Disable terminal colors
  --max-file-size=MB         Maximum stored file size (default 100 MiB)
  --max-read-size=MB         Maximum decompressed/read size (default 256 MiB)
  --max-line-size=BYTES      Maximum physical line bytes (default 65536)
  --max-memory-entries=N     Maximum retained entries (default 100000)
  --max-retained-size=MB     Estimated retained bytes budget (default 32 MiB)
  --journal-timeout=N        Journal command timeout (default 30 seconds)
  --version, -v              Show version
  --help, -h                 Show help

Value options accept --name=value or --name value.
HELP;
    writeAll($stream, $help . PHP_EOL);
}
