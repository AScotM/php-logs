# php-logs

**Version:** 5.0.0  
**License:** GNU General Public License v3.0

A dependency-free PHP command-line log analyzer for Linux. It reads real
traditional syslog, ISO-timestamped syslog, RFC 5424, and systemd journal data.
Designed for terminal diagnostics, Fedora Server administration, and scripted
infrastructure checks.

## Requirements

- 64-bit Linux and PHP CLI 8.1 or newer.
- PHP zlib for gzip logs and PHP bz2 for bzip2 logs (optional).
- `journalctl` and PHP's `proc_open` for direct journal access (optional).
- No Composer dependencies.

The invoking account must have permission to read the selected log or journal.
The tool does not request privilege escalation, change permissions, or modify
the source logs.

## Usage

```bash
php main.php --help
php main.php --version

# Discover a system log, or fall back to the journal if no file is found
php main.php

# Systemd journal, particularly useful on Fedora Server
php main.php --journal --summary

# Journal for a specific service
php main.php --journal --unit=sshd.service --find-errors

# Explicit file
php main.php --log-file=/var/log/messages --summary

# Compressed rotation
php main.php --log-file=/var/log/messages-20261230.gz --summary

# Structured monitoring report
php main.php --journal --max-days=1 --json --summary

# Filter service and messages
php main.php --journal --filter-service='sshd*' --filter-message='failed'

# Filter a normalized severity
php main.php --journal --filter-level=WARNING --limit=50

# Historical window and display timezone
php main.php --log-file=/var/log/messages --since=2026-12-01 --until=2026-12-30 --timezone=Europe/Vilnius

# Detect error-severity entries for automation
php main.php --journal --max-days=1 --summary --check

# Inspect runtime and available sources
php main.php --system-info
```

All value arguments accept both `--name=value` and `--name value`.
Boolean flags may use `--flag` or `--flag=false`. Unknown, missing,
and invalid arguments are rejected rather than silently ignored.

## Sources

Without an explicit source, the program first checks readable general
system log files (messages, syslog, system.log), then their rotations, and
finally falls back to journalctl if available. Use `--journal` to prefer the
live journal rather than an older file; use `--log-file` for audit, PHP,
authentication, and other specific local log files that use supported formats.

Explicit file sources must be readable regular local files. Stream-wrapper
URLs, directories, and nonregular devices are rejected. Paths resolve to their
real location. Unlike the old fixed-directory allowlist, an operator may
explicitly choose a regular log file elsewhere on the filesystem. This
is a trusted local CLI, not a web-facing file-access sandbox; do not expose
arbitrary user-controlled file paths through a web service.

Compressed .gz and .bz2 files are streamed, with signature checks,
stored-size limits, a separate decompressed-size limit, and maximum physical
line length. No external decompressors are launched.

Direct journald support invokes `journalctl` using an argument vector without
shell interpolation. It reads JSON over stdout, drains stderr concurrently,
and enforces an overall process timeout. Permissions and journal retention
determine which entries are visible; a successful scan does not imply access
to all system journal data.

## Time range and severity

The default window is the last 30 days through the current time. Use
`--since` and `--until` with an ISO date or timestamp. Date-only bounds include
the whole boundary date. Explicit offsets (including Z, +02:00 and +0200) are
honored and normalized to the reporting timezone. The timezone defaults to
PHP's configured timezone; for local wall time specify e.g.
`--timezone=Europe/Vilnius`.

Traditional syslog lacks a year, so entries use the end of the selected
window as the reference: a month/day later than that reference is interpreted
as the preceding year. Explicit timestamps and journal epoch timestamps
are preferred for unambiguous historical analysis. Invalid calendar dates
and nonexistent local DST wall times are rejected.

Severity is taken from syslog PRI or journal PRIORITY when available, then a
recognized message prefix, then a simple error-keyword heuristic. Each
JSON entry includes `level_source` (priority, message, heuristic, unknown).
The heuristic can have false positives; it is not a semantic classifier.

Canonical levels:

```text
EMERGENCY ALERT CRITICAL ERROR WARNING NOTICE INFO DEBUG UNKNOWN
```

Aliases such as ERR, WARN and FATAL are normalized. Error entries are the
first four severities. Explicit INFO or WARNING is not overridden simply
because a message contains the word "failed".

## Filters and output

- All supplied filters are combined (AND).
- `--service` matches the exact service.
- `--filter-service` supports only the `*` wildcard; all other characters
  are literal.
- `--filter-level` accepts normalized severity or an alias.
- `--filter-message` performs a case-insensitive substring match.
- `--find-errors` restricts the analysis to error-severity entries.
- `--summary` computes statistics over all matching entries and retains no
  message entries.
- `--enable-analysis` includes the statistics in a normal text report.
- Without filters, the text report groups retained entries by date and service;
  `--max-lines-per-service` controls the displayed entries per group.
- Filtered text output shows the latest retained entries, bounded by
  `--limit`.
- JSON reports all retained entries (or none in summary-only mode), rather
  than applying the text display limit.

Message truncation and wrapping use byte-based display limits. Text output
escapes terminal control characters and invalid UTF-8 bytes. Colors are
enabled only for interactive output unless disabled by `--no-color`,
`NO_COLOR`, or `TERM=dumb`. JSON output contains no ANSI sequences; invalid
UTF-8 in string fields is replaced with the Unicode replacement character.

The JSON report includes source, time window, statistics, and entries.
Statistics distinguish physical lines, parsed records, unparsed lines,
oversized lines, out-of-window entries, filtered entries, matched entries,
retained entries, and evicted entries. It reports severity, services,
hourly distribution, log formats, and lightweight normalized error patterns.

## Resource limits

| Option | Default | Meaning |
| --- | ---: | --- |
| `--max-file-size` | 100 MiB | Stored file size at open |
| `--max-read-size` | 256 MiB | Total bytes read, after decompression |
| `--max-line-size` | 65,536 bytes | Maximum physical line |
| `--max-memory-entries` | 100,000 | Maximum retained entry count |
| `--max-retained-size` | 32 MiB | Estimated retained-entry byte budget |
| `--journal-timeout` | 30 s | Journal process timeout |

Entries are retained in a bounded queue. When it fills, older entries in
source order are evicted; statistics continue to accumulate for every
matching parsed entry. Output is sorted by timestamp among retained entries.
Summary mode retains none. The byte budget estimates entry storage and
does not represent a hard cap on the entire PHP process; PHP has its own
runtime memory limit.

Service and error-pattern cardinality is bounded separately. Excess or
oversized service keys and excess patterns are included in overflow counters,
rather than allowing unbounded aggregate maps. The reported distinct
service count is explicitly labeled as tracked when cardinality is limited.

Oversized physical lines are skipped and counted, not parsed in fragments.
Exceeding the total read-size limit or encountering a source failure stops
the scan with an error; no complete report is claimed.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Scan/report completed (with or without matching errors when check mode is disabled) |
| 1 | Source, read-limit, process, output or other runtime failure; oversized lines also count as an incomplete check |
| 2 | `--check`: at least one matched error-severity entry |
| 3 | Invalid options or time range |

Check mode evaluates parsed records matching the selected filters. A lack
of detected errors is not a guarantee of system health or full journal
visibility. Unparsed records are reported separately.

Example Ansible task:

```yaml
- name: Analyze recent journal errors
  ansible.builtin.command:
    argv:
      - php
      - /opt/php-logs/main.php
      - --journal
      - --max-days=1
      - --summary
      - --json
      - --check
  register: log_report
  changed_when: false
  failed_when: log_report.rc not in [0, 2]
```

This task allows threshold findings (status 2) to be reported separately
from execution failures.

## Development

```bash
php tests/run.php
find . -name '*.php' -print0 | xargs -0 -n1 php -l
```

Source layout:

- `main.php`: application entry point and source selection.
- `src/Options.php`: CLI options and analysis time window.
- `src/LogParser.php`: log formats, timestamps, severity, and journal fields.
- `src/Sources.php`: bounded file, compressed, and command streams.
- `src/Analyzer.php`: filtering, statistics, and bounded retention.
- `src/Output.php`: terminal output, JSON serialization, and help.
- `tests/run.php`: dependency-free tests with deterministic fixtures.

The tests cover timestamp offsets, year rollover, RFC5424, journald JSON,
filters, line and byte bounds, retention, compressed sources when the
extensions are installed, process streaming, terminal escaping, JSON, and
monitoring exit codes. The tests do not require access to the actual system
journal or root privileges.

## Changes in 5.0.0

- Added native journalctl JSON ingestion and direct journal unit filtering.
- Added RFC5424 parsing and strict timezone/date handling.
- Corrected compressed log streaming and added read and line limits.
- Separated aggregate statistics from bounded message retention.
- Added JSON output, strict CLI parsing and automation exit codes.
- Split the implementation into readable PHP source files.
- Rsyslog detection runs on request through `--system-info`, not on every
  normal scan.
- Retained the original GPLv3 license.

