<?php

declare(strict_types=1);

function normalizeLevel(string $level): ?string
{
    return match (strtoupper(trim($level))) {
        'EMERG', 'EMERGENCY', 'PANIC' => 'EMERGENCY',
        'ALERT' => 'ALERT',
        'CRIT', 'CRITICAL', 'FATAL' => 'CRITICAL',
        'ERR', 'ERROR' => 'ERROR',
        'WARN', 'WARNING' => 'WARNING',
        'NOTICE' => 'NOTICE',
        'INFO', 'INFORMATION' => 'INFO',
        'DEBUG', 'TRACE' => 'DEBUG',
        'UNKNOWN', 'N/A' => 'UNKNOWN',
        default => null,
    };
}

function severityFromPriority(int $priority): ?string
{
    return ['EMERGENCY', 'ALERT', 'CRITICAL', 'ERROR', 'WARNING', 'NOTICE', 'INFO', 'DEBUG'][$priority] ?? null;
}

function parseIsoTimestamp(string $text, DateTimeZone $timezone): ?DateTimeImmutable
{
    if (preg_match(
        '/^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(?:\s*(Z|[+-]\d{2}:?\d{2}))?$/D',
        $text,
        $parts
    ) !== 1) {
        return null;
    }
    if (!checkdate((int)$parts[2], (int)$parts[3], (int)$parts[1]) ||
        (int)$parts[4] > 23 || (int)$parts[5] > 59 || (int)$parts[6] > 59) {
        return null;
    }
    $fraction = str_pad(substr($parts[7] ?? '', 0, 6), 6, '0');
    $offset = $parts[8] ?? '';
    if ($offset === 'Z') {
        $offset = '+00:00';
    } elseif ($offset !== '' && strlen($offset) === 5) {
        $offset = substr($offset, 0, 3) . ':' . substr($offset, 3);
    }
    if ($offset !== '' && ((int)substr($offset, 1, 2) > 23 || (int)substr($offset, 4, 2) > 59)) {
        return null;
    }
    $date = sprintf('%s-%s-%s %s:%s:%s.%s%s', $parts[1], $parts[2], $parts[3],
        $parts[4], $parts[5], $parts[6], $fraction, $offset);
    $format = '!Y-m-d H:i:s.u' . ($offset !== '' ? 'P' : '');
    $time = DateTimeImmutable::createFromFormat($format, $date, $timezone);
    $errors = DateTimeImmutable::getLastErrors();
    if ($time === false || ($errors !== false && ($errors['warning_count'] || $errors['error_count']))) {
        return null;
    }
    // A nonexistent local wall time during a DST transition must not silently normalize.
    if ($offset === '' && $time->format('Y-m-d H:i:s.u') !== $date) {
        return null;
    }
    return $time->setTimezone($timezone);
}

final class LogEntry
{
    public function __construct(
        public DateTimeImmutable $timestamp,
        public string $service,
        public string $message,
        public string $level,
        public string $levelSource,
        public string $host = '',
        public string $pid = '',
        public string $unit = '',
        public ?int $facility = null,
        public string $format = 'syslog'
    ) {
    }

    public function isError(): bool
    {
        return in_array($this->level, ['EMERGENCY', 'ALERT', 'CRITICAL', 'ERROR'], true);
    }

    public function toArray(): array
    {
        return [
            'timestamp' => $this->timestamp->format('Y-m-d\TH:i:s.uP'),
            'service' => $this->service,
            'message' => $this->message,
            'level' => $this->level,
            'level_source' => $this->levelSource,
            'host' => $this->host,
            'pid' => $this->pid,
            'unit' => $this->unit,
            'facility' => $this->facility,
            'format' => $this->format,
            'is_error' => $this->isError(),
        ];
    }

    public function estimatedBytes(): int
    {
        return 1024 + strlen($this->message) + strlen($this->service) +
            strlen($this->host) + strlen($this->pid) + strlen($this->unit);
    }
}

final class LogParser
{
    private const MONTHS = [
        'Jan' => 1, 'Feb' => 2, 'Mar' => 3, 'Apr' => 4, 'May' => 5, 'Jun' => 6,
        'Jul' => 7, 'Aug' => 8, 'Sep' => 9, 'Oct' => 10, 'Nov' => 11, 'Dec' => 12,
    ];

    public function __construct(private TimeWindow $window)
    {
    }

    public function parse(string $line, bool $journal = false): ?LogEntry
    {
        if ($journal || str_starts_with(ltrim($line), '{')) {
            return $this->parseJournal($line);
        }
        $priority = null;
        if (preg_match('/^<(\d{1,3})>(.*)$/sD', $line, $match) === 1) {
            $priority = (int)$match[1];
            if ($priority > 191) {
                return null;
            }
            $line = $match[2];
            if (preg_match('/^\d{1,3} /', $line) === 1) {
                return $this->parseRFC5424($line, $priority);
            }
        }
        $timestamp = null;
        $tail = '';
        $format = 'traditional';
        if (preg_match('/^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?)\s+(.*)$/sD', $line, $m) === 1) {
            $timestamp = $this->traditionalTimestamp($m[1], (int)$m[2], $m[3]);
            $tail = $m[4];
        } elseif (preg_match('/^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:\s*(?:Z|[+-]\d{2}:?\d{2}))?)\s+(.*)$/sD', $line, $m) === 1) {
            $timestamp = parseIsoTimestamp($m[1], $this->window->timezone);
            $tail = $m[2];
            $format = 'iso8601';
        }
        if ($timestamp === null) {
            return null;
        }
        if (preg_match('/^(\S+)\s+([^\s:\[\]]+)(?:\[(\d+)\])?:\s*(.*)$/sD', $tail, $m) !== 1) {
            return null;
        }
        return $this->entry($timestamp, $m[2], $m[4], $m[1], $m[3] ?? '',
            '', $priority, $format);
    }

    private function traditionalTimestamp(string $month, int $day, string $clock): ?DateTimeImmutable
    {
        $reference = $this->window->until;
        $year = (int)$reference->format('Y');
        $monthNumber = self::MONTHS[$month];
        $dateKey = $monthNumber * 100 + $day;
        $referenceKey = (int)$reference->format('n') * 100 + (int)$reference->format('j');
        if ($dateKey > $referenceKey) {
            $year--;
        }
        $date = sprintf('%04d-%02d-%02dT%s', $year, $monthNumber, $day, $clock);
        return parseIsoTimestamp($date, $this->window->timezone);
    }

    private function entry(
        DateTimeImmutable $time,
        string $service,
        string $message,
        string $host,
        string $pid,
        string $unit,
        ?int $priority,
        string $format
    ): LogEntry {
        $level = null;
        $levelSource = 'unknown';
        if ($priority !== null) {
            $level = severityFromPriority($priority % 8);
            $levelSource = 'priority';
        } elseif (preg_match('/^(?:\[([a-zA-Z]+)\]|([a-zA-Z]+):)\s*/', $message, $m) === 1) {
            $level = normalizeLevel(($m[1] ?? '') !== '' ? $m[1] : ($m[2] ?? ''));
            if ($level !== null) {
                $levelSource = 'message';
            }
        }
        if ($level === null && preg_match('/\b(error|failed|failure|exception|critical|panic|fatal)\b/i', $message) === 1) {
            $level = 'ERROR';
            $levelSource = 'heuristic';
        }
        return new LogEntry($time, $service === '' || $service === '-' ? 'unknown' : $service,
            $message, $level ?? 'UNKNOWN', $levelSource, $host, $pid, $unit,
            $priority !== null ? intdiv($priority, 8) : null, $format);
    }

    private function parseRFC5424(string $line, int $priority): ?LogEntry
    {
        if (preg_match('/^(\d{1,3}) (\S+) (\S+) (\S+) (\S+) (\S+) (.*)$/sD', $line, $m) !== 1 ||
            (int)$m[1] !== 1) {
            return null;
        }
        $time = parseIsoTimestamp($m[2], $this->window->timezone);
        if ($time === null) {
            return null;
        }
        $message = $this->structuredMessage($m[7]);
        if ($message === null) {
            return null;
        }
        return $this->entry($time, $m[4], $message, $m[3] === '-' ? '' : $m[3],
            $m[5] === '-' ? '' : $m[5], '', $priority, 'rfc5424');
    }

    private function structuredMessage(string $tail): ?string
    {
        $length = strlen($tail);
        if ($tail === '-') {
            return '';
        }
        if (str_starts_with($tail, '- ')) {
            return substr($tail, 2);
        }
        $i = 0;
        while ($i < $length && $tail[$i] === '[') {
            $i++;
            $quoted = false;
            $closed = false;
            while ($i < $length) {
                $byte = $tail[$i++];
                if ($quoted && $byte === '\\') {
                    if ($i >= $length) {
                        return null;
                    }
                    $i++;
                } elseif ($byte === '"') {
                    $quoted = !$quoted;
                } elseif (!$quoted && $byte === ']') {
                    $closed = true;
                    break;
                }
            }
            if (!$closed || $quoted) {
                return null;
            }
        }
        if ($i === 0 || ($i < $length && $tail[$i] !== ' ')) {
            return null;
        }
        return $i === $length ? '' : substr($tail, $i + 1);
    }

    private function parseJournal(string $line): ?LogEntry
    {
        try {
            $data = json_decode($line, true, 32, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            return null;
        }
        if (!is_array($data)) {
            return null;
        }
        $microseconds = $this->journalField($data['__REALTIME_TIMESTAMP'] ?? '');
        if (preg_match('/^\d{1,18}$/D', $microseconds) !== 1) {
            return null;
        }
        $value = (int)$microseconds;
        $time = DateTimeImmutable::createFromFormat('U.u',
            sprintf('%d.%06d', intdiv($value, 1000000), $value % 1000000));
        if ($time === false) {
            return null;
        }
        $time = $time->setTimezone($this->window->timezone);
        $unit = $this->journalField($data['_SYSTEMD_UNIT'] ?? '');
        $service = $this->journalField($data['SYSLOG_IDENTIFIER'] ?? '');
        if ($service === '') {
            $service = $unit !== '' ? $unit : $this->journalField($data['_COMM'] ?? 'journal');
        }
        $priority = $this->journalField($data['PRIORITY'] ?? '');
        $facility = $this->journalField($data['SYSLOG_FACILITY'] ?? '');
        $severity = preg_match('/^[0-7]$/D', $priority) === 1 ? (int)$priority : null;
        $entry = $this->entry($time, $service,
            $this->journalField($data['MESSAGE'] ?? ''),
            $this->journalField($data['_HOSTNAME'] ?? ''),
            $this->journalField($data['_PID'] ?? ''), $unit,
            $severity, 'journal');
        $entry->facility = preg_match('/^(?:[0-9]|1[0-9]|2[0-3])$/D', $facility) === 1
            ? (int)$facility : null;
        return $entry;
    }

    // journalctl represents binary fields as arrays of byte values.
    private function journalField(mixed $value): string
    {
        if (is_string($value) || is_int($value)) {
            return (string)$value;
        }
        if (is_array($value) && $value !== []) {
            $bytes = '';
            foreach ($value as $item) {
                if (!is_int($item) || $item < 0 || $item > 255) {
                    return is_string($value[0] ?? null) ? $value[0] : '';
                }
                $bytes .= chr($item);
            }
            return $bytes;
        }
        return '';
    }
}
