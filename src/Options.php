<?php

declare(strict_types=1);

const VERSION = '5.0.0';

function parseOptions(array $argv): array
{
    $options = [
        'log-file' => '',
        'journal' => false,
        'unit' => '',
        'max-days' => 30,
        'since' => '',
        'until' => '',
        'timezone' => date_default_timezone_get(),
        'summary' => false,
        'system-info' => false,
        'enable-analysis' => false,
        'find-errors' => false,
        'service' => '',
        'filter-service' => '',
        'filter-level' => '',
        'filter-message' => '',
        'truncate-length' => 80,
        'show-full-lines' => false,
        'wrap-lines' => false,
        'max-lines-per-service' => 5,
        'limit' => 20,
        'no-color' => false,
        'verbose' => false,
        'json' => false,
        'check' => false,
        'max-file-size' => 100,
        'max-read-size' => 256,
        'max-line-size' => 65536,
        'max-memory-entries' => 100000,
        'max-retained-size' => 32,
        'journal-timeout' => 30,
        'no-rsyslog-detection' => false,
        'version' => false,
        'help' => false,
    ];

    for ($i = 1, $count = count($argv); $i < $count; $i++) {
        $argument = $argv[$i];
        if ($argument === '-h') {
            $argument = '--help';
        } elseif ($argument === '-v') {
            $argument = '--version';
        }
        if (!str_starts_with($argument, '--')) {
            throw new InvalidArgumentException("Unexpected argument: {$argument}");
        }
        $parts = explode('=', substr($argument, 2), 2);
        $key = $parts[0];
        if (!array_key_exists($key, $options)) {
            throw new InvalidArgumentException("Unknown option: --{$key}");
        }
        if (is_bool($options[$key])) {
            $value = strtolower($parts[1] ?? 'true');
            $options[$key] = match ($value) {
                'true', '1', 'yes', 'on' => true,
                'false', '0', 'no', 'off' => false,
                default => throw new InvalidArgumentException("Invalid Boolean for --{$key}"),
            };
            continue;
        }
        if (isset($parts[1])) {
            $value = $parts[1];
        } else {
            if ($i + 1 >= $count || str_starts_with($argv[$i + 1], '--')) {
                throw new InvalidArgumentException("Missing value for --{$key}");
            }
            $value = $argv[++$i];
        }
        if (is_int($options[$key])) {
            if (preg_match('/^[0-9]{1,10}$/D', $value) !== 1) {
                throw new InvalidArgumentException("Invalid integer for --{$key}");
            }
            $options[$key] = (int)$value;
        } else {
            $options[$key] = $value;
        }
    }

    $ranges = [
        'max-days' => [1, 365],
        'truncate-length' => [20, 1000],
        'max-lines-per-service' => [1, 1000],
        'limit' => [1, 100000],
        'max-file-size' => [1, 1000],
        'max-read-size' => [1, 4096],
        'max-line-size' => [128, 1048576],
        'max-memory-entries' => [1, 1000000],
        'max-retained-size' => [1, 256],
        'journal-timeout' => [1, 3600],
    ];
    foreach ($ranges as $name => [$min, $max]) {
        if ($options[$name] < $min || $options[$name] > $max) {
            throw new InvalidArgumentException("--{$name} must be between {$min} and {$max}");
        }
    }
    if ($options['journal'] && $options['log-file'] !== '') {
        throw new InvalidArgumentException('--journal and --log-file are mutually exclusive');
    }
    if ($options['unit'] !== '' && !$options['journal']) {
        throw new InvalidArgumentException('--unit requires --journal');
    }
    if (strlen($options['unit']) > 256 || strlen($options['service']) > 256 ||
        strlen($options['filter-service']) > 256 || strlen($options['filter-message']) > 4096) {
        throw new InvalidArgumentException('Filter or unit value is too long');
    }
    if ($options['filter-level'] !== '') {
        $level = normalizeLevel($options['filter-level']);
        if ($level === null) {
            throw new InvalidArgumentException('Unknown log level: ' . $options['filter-level']);
        }
        $options['filter-level'] = $level;
    }
    return $options;
}

final class TimeWindow
{
    public function __construct(
        public DateTimeImmutable $since,
        public DateTimeImmutable $until,
        public DateTimeZone $timezone
    ) {
    }

    public static function fromOptions(array $options): self
    {
        try {
            $timezone = new DateTimeZone($options['timezone']);
        } catch (Exception $e) {
            throw new InvalidArgumentException('Invalid timezone: ' . $options['timezone'], 0, $e);
        }

        $until = $options['until'] === ''
            ? new DateTimeImmutable('now', $timezone)
            : self::parseBound($options['until'], $timezone, true);
        $since = $options['since'] === ''
            ? $until->modify('-' . $options['max-days'] . ' days')
            : self::parseBound($options['since'], $timezone, false);
        if ($since > $until) {
            throw new InvalidArgumentException('--since must not be later than --until');
        }
        if ($until->getTimestamp() - $since->getTimestamp() > 367 * 86400) {
            throw new InvalidArgumentException('The maximum analysis window is approximately one year');
        }
        return new self($since, $until, $timezone);
    }

    private static function parseBound(string $value, DateTimeZone $timezone, bool $end): DateTimeImmutable
    {
        if (preg_match('/^\d{4}-\d{2}-\d{2}$/D', $value) === 1) {
            $value .= $end ? 'T23:59:59.999999' : 'T00:00:00';
        }
        $time = parseIsoTimestamp($value, $timezone);
        if ($time === null) {
            throw new InvalidArgumentException('Invalid date or timestamp: ' . $value);
        }
        return $time;
    }

    public function contains(DateTimeImmutable $time): bool
    {
        return $time >= $this->since && $time <= $this->until;
    }
}
