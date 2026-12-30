<?php

declare(strict_types=1);

final class EntryFilter
{
    private ?string $serviceRegex = null;

    public function __construct(private array $options)
    {
        $pattern = $options['filter-service'];
        if ($pattern !== '') {
            // Only '*' is a wildcard. Every other character is literal.
            $pattern = preg_replace('/\*+/', '*', $pattern) ?? $pattern;
            $this->serviceRegex = '~^' . str_replace('\\*', '.*', preg_quote($pattern, '~')) . '$~Ds';
        }
    }

    public function matches(LogEntry $entry): bool
    {
        if ($this->options['find-errors'] && !$entry->isError()) {
            return false;
        }
        if ($this->options['service'] !== '' && $entry->service !== $this->options['service']) {
            return false;
        }
        if ($this->serviceRegex !== null) {
            $result = preg_match($this->serviceRegex, $entry->service);
            if ($result === false) {
                throw new RuntimeException('Service filter exceeded regular expression limits');
            }
            if ($result !== 1) {
                return false;
            }
        }
        if ($this->options['filter-level'] !== '' && $entry->level !== $this->options['filter-level']) {
            return false;
        }
        return $this->options['filter-message'] === '' ||
            stripos($entry->message, $this->options['filter-message']) !== false;
    }
}

final class RetainedEntries
{
    private SplQueue $queue;
    private int $bytes = 0;
    public int $omitted = 0;

    public function __construct(private int $maxEntries, private int $maxBytes)
    {
        $this->queue = new SplQueue();
    }

    public function add(LogEntry $entry): void
    {
        $size = $entry->estimatedBytes();
        if ($size > $this->maxBytes) {
            $this->omitted++;
            return;
        }
        while (!$this->queue->isEmpty() &&
            ($this->queue->count() >= $this->maxEntries || $this->bytes + $size > $this->maxBytes)) {
            $oldest = $this->queue->dequeue();
            $this->bytes -= $oldest->estimatedBytes();
            $this->omitted++;
        }
        $this->queue->enqueue($entry);
        $this->bytes += $size;
    }

    public function count(): int
    {
        return $this->queue->count();
    }

    public function ordered(): array
    {
        $entries = iterator_to_array($this->queue, false);
        usort($entries, static fn(LogEntry $a, LogEntry $b): int => $a->timestamp <=> $b->timestamp);
        return $entries;
    }
}

final class Statistics
{
    public int $linesRead = 0;
    public int $parsed = 0;
    public int $unparsed = 0;
    public int $oversize = 0;
    public int $outsideWindow = 0;
    public int $filteredOut = 0;
    public int $matched = 0;
    public int $errors = 0;

    private array $services = [];
    private array $serviceErrors = [];
    private array $levels = [];
    private array $levelSources = [];
    private array $hours = [];
    private array $days = [];
    private array $errorPatterns = [];
    private array $formats = [];
    private int $otherServiceEntries = 0;
    private int $otherErrorPatterns = 0;
    private int $otherServiceErrors = 0;
    private ?DateTimeImmutable $first = null;
    private ?DateTimeImmutable $last = null;

    private const MAX_DISTINCT_SERVICES = 4096;
    private const MAX_DISTINCT_PATTERNS = 2048;

    public function update(LogEntry $entry): void
    {
        $this->matched++;
        // Keep aggregate cardinality bounded, independently of message retention.
        // Entries for long service names are accounted for in the overflow bucket.
        $service = $entry->service;
        if (strlen($service) <= 256 &&
            (isset($this->services[$service]) || count($this->services) < self::MAX_DISTINCT_SERVICES)) {
            $this->services[$service] = ($this->services[$service] ?? 0) + 1;
        } else {
            $this->otherServiceEntries++;
        }

        $this->levels[$entry->level] = ($this->levels[$entry->level] ?? 0) + 1;
        $this->levelSources[$entry->levelSource] = ($this->levelSources[$entry->levelSource] ?? 0) + 1;
        $this->formats[$entry->format] = ($this->formats[$entry->format] ?? 0) + 1;
        $hour = $entry->timestamp->format('H:00');
        $this->hours[$hour] = ($this->hours[$hour] ?? 0) + 1;
        $this->days[$entry->timestamp->format('Y-m-d')] = true;
        if ($this->first === null || $entry->timestamp < $this->first) {
            $this->first = $entry->timestamp;
        }
        if ($this->last === null || $entry->timestamp > $this->last) {
            $this->last = $entry->timestamp;
        }

        if ($entry->isError()) {
            $this->errors++;
            if (isset($this->services[$service])) {
                $this->serviceErrors[$service] = ($this->serviceErrors[$service] ?? 0) + 1;
            } else {
                $this->otherServiceErrors++;
            }
            $pattern = $this->errorPattern($entry->message);
            if (isset($this->errorPatterns[$pattern]) || count($this->errorPatterns) < self::MAX_DISTINCT_PATTERNS) {
                $this->errorPatterns[$pattern] = ($this->errorPatterns[$pattern] ?? 0) + 1;
            } else {
                $this->otherErrorPatterns++;
            }
        }
    }

    private function errorPattern(string $message): string
    {
        // A lightweight fingerprint, not a semantic classifier. Normalize
        // variable decimal numbers and hex identifiers before taking a prefix.
        $prefix = substr($message, 0, 512);
        $prefix = preg_replace('/\b(?:0x[0-9a-f]+|[0-9]+)\b/i', '#', $prefix) ?? $prefix;
        $prefix = preg_replace('/\s+/', ' ', trim($prefix)) ?? $prefix;
        return $prefix === '' ? '(empty message)' : substr($prefix, 0, 120);
    }

    private function top(array $counts, int $limit = 10): array
    {
        arsort($counts, SORT_NUMERIC);
        return array_slice($counts, 0, $limit, true);
    }

    public function report(int $retained, int $omitted, int $bytes, bool $summaryOnly): array
    {
        $hours = $this->hours;
        ksort($hours);
        return [
            'lines_read' => $this->linesRead,
            'bytes_read' => $bytes,
            'parsed_entries' => $this->parsed,
            'unparsed_lines' => $this->unparsed,
            'oversize_lines' => $this->oversize,
            'outside_window' => $this->outsideWindow,
            'filtered_out' => $this->filteredOut,
            'matched_entries' => $this->matched,
            'retained_entries' => $retained,
            'omitted_entries' => $omitted,
            'summary_only' => $summaryOnly,
            'error_count' => $this->errors,
            'distinct_services_tracked' => count($this->services),
            'service_cardinality_limited' => $this->otherServiceEntries > 0,
            'other_service_entries' => $this->otherServiceEntries,
            'other_service_errors' => $this->otherServiceErrors,
            'other_error_pattern_entries' => $this->otherErrorPatterns,
            'days_with_logs' => count($this->days),
            'first_timestamp' => $this->first?->format('Y-m-d\TH:i:s.uP'),
            'last_timestamp' => $this->last?->format('Y-m-d\TH:i:s.uP'),
            'top_services' => (object)$this->top($this->services),
            'top_error_services' => (object)$this->top($this->serviceErrors),
            'top_error_patterns' => (object)$this->top($this->errorPatterns),
            'level_distribution' => (object)$this->levels,
            'level_sources' => (object)$this->levelSources,
            'hourly_distribution' => (object)$hours,
            'format_distribution' => (object)$this->formats,
        ];
    }
}

final class Analyzer
{
    public Statistics $statistics;
    public RetainedEntries $retained;

    public function __construct(private array $options, private TimeWindow $window)
    {
        $this->statistics = new Statistics();
        $this->retained = new RetainedEntries(
            $options['max-memory-entries'],
            $options['max-retained-size'] * MIB
        );
    }

    public function consume(iterable $lines, bool $journal): void
    {
        $parser = new LogParser($this->window);
        $filter = new EntryFilter($this->options);
        foreach ($lines as $line) {
            $this->statistics->linesRead++;
            if ($line === null) {
                $this->statistics->oversize++;
                continue;
            }
            $entry = $parser->parse($line, $journal);
            if ($entry === null) {
                $this->statistics->unparsed++;
                continue;
            }
            $this->statistics->parsed++;
            if (!$this->window->contains($entry->timestamp)) {
                $this->statistics->outsideWindow++;
                continue;
            }
            if (!$filter->matches($entry)) {
                $this->statistics->filteredOut++;
                continue;
            }
            $this->statistics->update($entry);
            if (!$this->options['summary']) {
                $this->retained->add($entry);
            }
        }
    }
}
