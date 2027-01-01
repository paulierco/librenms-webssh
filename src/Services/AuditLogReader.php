<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

/**
 * Reads append-only JSONL audit records (including rotated .1 and .gz logs)
 * and sanitized session transcripts written by librenms-webssh-proxy.
 */
final class AuditLogReader
{
    public const MAX_FILE_READ_BYTES = 16 * 1024 * 1024;
    public const MAX_FILE_RECORDS = 50000;

    /** Supported event filter categories for audit views and exports. */
    public const EVENT_FILTERS = ['sessions', 'session_start', 'bulk_exec', 'sftp', 'collab', 'hostkey', 'policy', 'approvals', 'watch', 'all'];

    public function __construct(private readonly ?string $auditDir = null) {}

    /**
     * Return newest-first audit records, optionally filtered by device_id, viewer permissions, and event type.
     *
     * @return list<array<string,mixed>>
     */
    public function recent(?int $deviceId = null, int $limit = 50, ?object $viewer = null, ?string $eventFilter = null): array
    {
        $res = $this->queryFiltered([
            'device_id' => $deviceId,
            'limit' => $limit,
            'event' => $eventFilter ?? 'sessions',
        ], $viewer);

        return $res['rows'];
    }

    /**
     * Search, filter, and paginate audit records across DB (when migrated) or rotated JSONL/.gz files.
     *
     * @param array<string, mixed> $filters
     * @return array{rows:list<array<string,mixed>>,has_older:bool,has_newer:bool,next_cursor:?string,prev_cursor:?string,truncated:bool,source:string}
     */
    public function queryFiltered(array $filters = [], ?object $viewer = null): array
    {
        $limit = max(1, min(500, (int) ($filters['limit'] ?? 50)));
        $mode = strtolower(trim((string) ($filters['event'] ?? 'sessions')));
        if (! in_array($mode, self::EVENT_FILTERS, true)) {
            $mode = 'sessions';
        }
        $filters['event'] = $mode;
        $filters['limit'] = $limit;

        $useDb = ($this->auditDir === null && AuditDbStore::isAvailable());
        if ($useDb) {
            $dbRes = AuditDbStore::queryFiltered($filters, $viewer);
            // On page 1, merge any newer audit.jsonl rows not yet ingested into DB (deduped by event_id/hash).
            if (empty($filters['cursor'])) {
                $curFile = $this->baseDir().'/audit.jsonl';
                $fileRows = [];
                if (is_file($curFile) && is_readable($curFile)) {
                    foreach ($this->readFileLines($curFile, 2 * 1024 * 1024) as $line) {
                        $entry = json_decode($line, true);
                        if (is_array($entry) && self::matchesFilters($entry, $filters, $viewer)) {
                            $fileRows[] = $entry;
                        }
                    }
                }
                if ($fileRows !== []) {
                    $merged = [];
                    $seen = [];
                    foreach (array_merge($dbRes['rows'], array_reverse($fileRows)) as $entry) {
                        $key = AuditDbStore::dedupKey($entry);
                        if (isset($seen[$key])) {
                            continue;
                        }
                        $seen[$key] = true;
                        $merged[] = $entry;
                    }
                    usort($merged, static fn (array $a, array $b): int => self::entryTimestamp($b) <=> self::entryTimestamp($a));
                    $dbRes['rows'] = array_slice($merged, 0, $limit);
                }
            }

            return $dbRes;
        }

        $direction = ($filters['dir'] ?? 'older') === 'newer' ? 'newer' : 'older';
        $cursor = $this->decodeFileCursor(isset($filters['cursor']) ? (string) $filters['cursor'] : null);

        $loaded = $this->loadAllAcrossRotated();
        $rows = $loaded['rows'];
        $truncated = $loaded['truncated'];

        $matched = [];
        $seen = [];
        foreach ($rows as $entry) {
            $dedup = AuditDbStore::dedupKey($entry);
            if (isset($seen[$dedup])) {
                continue;
            }
            $seen[$dedup] = true;
            if (! self::matchesFilters($entry, $filters, $viewer)) {
                continue;
            }
            $matched[] = [
                'ts' => self::entryTimestamp($entry),
                'key' => $dedup,
                'entry' => $entry,
            ];
        }

        usort($matched, static function (array $a, array $b): int {
            return ($b['ts'] <=> $a['ts']) ?: strcmp($b['key'], $a['key']);
        });

        $startIdx = 0;
        if ($cursor !== null) {
            if ($direction === 'older') {
                foreach ($matched as $i => $item) {
                    if ($item['ts'] < $cursor['ts'] || ($item['ts'] === $cursor['ts'] && strcmp($item['key'], $cursor['key']) < 0)) {
                        $startIdx = $i;
                        break;
                    }
                    $startIdx = count($matched);
                }
            } else {
                $before = [];
                foreach ($matched as $item) {
                    if ($item['ts'] > $cursor['ts'] || ($item['ts'] === $cursor['ts'] && strcmp($item['key'], $cursor['key']) > 0)) {
                        $before[] = $item;
                    } else {
                        break;
                    }
                }
                $hasNewer = count($before) > $limit;
                $slice = array_slice($before, max(0, count($before) - $limit), $limit);
                $entries = array_map(static fn (array $x): array => $x['entry'], $slice);
                $first = $slice[0] ?? null;
                $last = $slice[count($slice) - 1] ?? null;

                return [
                    'rows' => $entries,
                    'has_older' => true,
                    'has_newer' => $hasNewer,
                    'prev_cursor' => $first !== null ? $this->encodeFileCursor($first['ts'], $first['key']) : null,
                    'next_cursor' => $last !== null ? $this->encodeFileCursor($last['ts'], $last['key']) : null,
                    'truncated' => $truncated,
                    'source' => 'files',
                ];
            }
        }

        $slice = array_slice($matched, $startIdx, $limit);
        $hasOlder = ($startIdx + $limit) < count($matched);
        $hasNewer = $cursor !== null;
        $first = $slice[0] ?? null;
        $last = $slice[count($slice) - 1] ?? null;

        return [
            'rows' => array_map(static fn (array $x): array => $x['entry'], $slice),
            'has_older' => $hasOlder,
            'has_newer' => $hasNewer,
            'prev_cursor' => $first !== null ? $this->encodeFileCursor($first['ts'], $first['key']) : null,
            'next_cursor' => $last !== null ? $this->encodeFileCursor($last['ts'], $last['key']) : null,
            'truncated' => $truncated,
            'source' => 'files',
        ];
    }

    /**
     * Stream matching rows for CSV export (up to $maxRows), using DB when available or rotated logs otherwise.
     *
     * @param array<string, mixed> $filters
     * @param callable(array<string,mixed>):void $onRow
     * @return array{count:int,truncated:bool}
     */
    public function streamFiltered(array $filters, ?object $viewer, callable $onRow, int $maxRows = 50000): array
    {
        $mode = strtolower(trim((string) ($filters['event'] ?? 'sessions')));
        if (! in_array($mode, self::EVENT_FILTERS, true)) {
            $mode = 'sessions';
        }
        $filters['event'] = $mode;

        if ($this->auditDir === null && AuditDbStore::isAvailable()) {
            return AuditDbStore::streamFiltered($filters, $viewer, $onRow, $maxRows);
        }

        $loaded = $this->loadAllAcrossRotated();
        $seen = [];
        $matched = [];
        foreach ($loaded['rows'] as $entry) {
            $dedup = AuditDbStore::dedupKey($entry);
            if (isset($seen[$dedup])) {
                continue;
            }
            $seen[$dedup] = true;
            if (! self::matchesFilters($entry, $filters, $viewer)) {
                continue;
            }
            $matched[] = ['ts' => self::entryTimestamp($entry), 'key' => $dedup, 'entry' => $entry];
        }
        usort($matched, static fn (array $a, array $b): int => ($b['ts'] <=> $a['ts']) ?: strcmp($b['key'], $a['key']));

        $count = 0;
        $truncated = $loaded['truncated'];
        foreach ($matched as $item) {
            if ($count >= $maxRows) {
                $truncated = true;
                break;
            }
            $onRow($item['entry']);
            $count += 1;
        }

        return ['count' => $count, 'truncated' => $truncated];
    }

    /** @param array<string,mixed> $entry @param array<string,mixed> $filters */
    public static function matchesFilters(array $entry, array $filters, ?object $viewer = null): bool
    {
        $mode = (string) ($filters['event'] ?? 'sessions');
        if (! self::matchesEventFilter($entry, $mode)) {
            return false;
        }
        if (isset($filters['device_id']) && (int) $filters['device_id'] > 0 && (int) ($entry['device_id'] ?? 0) !== (int) $filters['device_id']) {
            return false;
        }
        if ($viewer !== null && ! AccessGuard::canViewSession($viewer, $entry)) {
            return false;
        }
        if (! empty($filters['user'])) {
            $uNeedle = strtolower(trim((string) $filters['user']));
            $uHit = str_contains(strtolower((string) ($entry['user'] ?? '')), $uNeedle)
                || str_contains(strtolower((string) ($entry['ssh_user'] ?? '')), $uNeedle)
                || str_contains(strtolower((string) ($entry['owner_user'] ?? '')), $uNeedle)
                || str_contains(strtolower((string) ($entry['collab_user'] ?? '')), $uNeedle)
                || str_contains(strtolower((string) ($entry['watcher_user'] ?? '')), $uNeedle)
                || str_contains(strtolower((string) ($entry['approver_user'] ?? '')), $uNeedle);
            if (! $uHit) {
                return false;
            }
        }
        if (! empty($filters['device'])) {
            $dev = trim((string) $filters['device']);
            if (ctype_digit($dev)) {
                if ((int) ($entry['device_id'] ?? 0) !== (int) $dev) {
                    return false;
                }
            } else {
                $dNeedle = strtolower($dev);
                if (! str_contains(strtolower((string) ($entry['hostname'] ?? '')), $dNeedle)
                    && ! str_contains(strtolower((string) ($entry['host'] ?? '')), $dNeedle)) {
                    return false;
                }
            }
        }
        $ts = self::entryTimestamp($entry);
        if (! empty($filters['from']) && preg_match('/\A\d{4}-\d{2}-\d{2}\z/', (string) $filters['from']) === 1) {
            $fromTs = strtotime($filters['from'].' 00:00:00 UTC');
            if ($fromTs !== false && $ts < $fromTs) {
                return false;
            }
        }
        if (! empty($filters['to']) && preg_match('/\A\d{4}-\d{2}-\d{2}\z/', (string) $filters['to']) === 1) {
            $toTs = strtotime($filters['to'].' 23:59:59 UTC');
            if ($toTs !== false && $ts > $toTs) {
                return false;
            }
        }
        if (! empty($filters['problems']) && ! self::isProblemEntry($entry)) {
            return false;
        }
        if (! empty($filters['q'])) {
            $needle = strtolower(trim((string) $filters['q']));
            $hay = [
                (string) ($entry['hostname'] ?? ''),
                (string) ($entry['host'] ?? ''),
                (string) ($entry['user'] ?? ''),
                (string) ($entry['ssh_user'] ?? ''),
                (string) ($entry['owner_user'] ?? ''),
                (string) ($entry['collab_user'] ?? ''),
                (string) ($entry['watcher_user'] ?? ''),
                (string) ($entry['approver_user'] ?? ''),
                (string) ($entry['killed_by'] ?? ''),
                (string) ($entry['reason'] ?? ''),
                (string) ($entry['command'] ?? ''),
                (string) ($entry['path'] ?? ''),
                (string) ($entry['event'] ?? ''),
                (string) ($entry['approval_id'] ?? ''),
                (string) ($entry['session_id'] ?? ''),
                (string) ($entry['error'] ?? ''),
            ];
            $hit = false;
            foreach ($hay as $field) {
                if ($field !== '' && str_contains(strtolower($field), $needle)) {
                    $hit = true;
                    break;
                }
            }
            if (! $hit) {
                return false;
            }
        }

        return true;
    }

    /** @param array<string,mixed> $entry */
    public static function isProblemEntry(array $entry): bool
    {
        $evt = strtolower((string) ($entry['event'] ?? ''));
        if (in_array($evt, AuditDbStore::PROBLEM_EVENTS, true)) {
            return true;
        }
        $status = strtolower((string) ($entry['status'] ?? ''));
        if ($status !== '' && in_array($status, AuditDbStore::PROBLEM_STATUSES, true)) {
            return true;
        }
        if (array_key_exists('ok', $entry) && $entry['ok'] === false) {
            return true;
        }
        if (array_key_exists('ssh_authenticated', $entry) && $entry['ssh_authenticated'] === false) {
            return true;
        }

        return false;
    }

    /** @param array<string,mixed> $entry */
    public static function matchesEventFilter(array $entry, string $mode): bool
    {
        $evt = isset($entry['event']) ? (string) $entry['event'] : '';

        return match ($mode) {
            'all' => true,
            'session_start' => $evt === 'session_start',
            'bulk_exec' => $evt === 'bulk_exec' || $evt === 'bulk_start' || $evt === 'bulk_cancel',
            'sftp' => $evt === 'sftp_download' || $evt === 'sftp_upload',
            'collab' => str_starts_with($evt, 'collab_'),
            'hostkey' => in_array($evt, ['hostkey_replaced', 'hostkey_rejected', 'hostkey_scanned', 'hostkey_seeded'], true),
            'policy' => $evt === 'command_blocked',
            'approvals' => str_starts_with($evt, 'approval_'),
            'watch' => $evt === 'watch_start' || $evt === 'watch_end',
            default => $evt === '' || $evt === 'session_end',
        };
    }

    /** Find the audit record for a specific session UUID across current and rotated logs (and DB). */
    public function findSession(string $sessionId): ?array
    {
        if (! preg_match('/\A[a-f0-9-]{16,64}\z/i', $sessionId)) {
            return null;
        }
        $fallback = null;
        foreach ($this->listAuditFiles() as $file) {
            $lines = $this->readFileLines($file, 4 * 1024 * 1024);
            for ($i = count($lines) - 1; $i >= 0; $i--) {
                $entry = json_decode($lines[$i], true);
                if (! is_array($entry) || ($entry['session_id'] ?? '') !== $sessionId) {
                    continue;
                }
                $evt = isset($entry['event']) ? (string) $entry['event'] : '';
                if ($evt === '' || $evt === 'session_end') {
                    return $entry;
                }
                if ($fallback === null && $evt === 'session_start') {
                    $fallback = $entry;
                }
            }
        }
        if ($fallback !== null) {
            return $fallback;
        }
        if ($this->auditDir === null && AuditDbStore::isAvailable()) {
            return AuditDbStore::findSession($sessionId);
        }

        return null;
    }

    /** Check whether a session's transcript (.log) or recording (.cast) file exists on disk. */
    public function recordingExists(string $sessionId, string $ext): bool
    {
        if (! in_array($ext, ['log', 'cast'], true) || ! preg_match('/\A[a-f0-9-]{16,64}\z/i', $sessionId)) {
            return false;
        }
        $dir = realpath($this->baseDir().'/transcripts');
        if ($dir === false || ! is_dir($dir)) {
            return false;
        }
        $target = realpath($dir.'/'.$sessionId.'.'.$ext);

        return $target !== false && str_starts_with($target, $dir.DIRECTORY_SEPARATOR) && is_file($target) && is_readable($target);
    }

    /**
     * List audit.jsonl and rotated files (audit.jsonl.1, .2, .gz) ordered newest-first.
     *
     * @return list<string>
     */
    private function listAuditFiles(): array
    {
        $base = $this->baseDir();
        $files = [];
        $current = $base.'/audit.jsonl';
        if (is_file($current) && is_readable($current)) {
            $files[] = $current;
        }
        $rotated = [];
        foreach (glob($base.'/audit.jsonl.*') ?: [] as $path) {
            if (! is_file($path) || ! is_readable($path)) {
                continue;
            }
            $name = basename($path);
            if (preg_match('/\Aaudit\.jsonl\.(\d+)(\.gz)?\z/', $name, $m) === 1) {
                $rotated[] = ['num' => (int) $m[1], 'gz' => isset($m[2]) ? 1 : 0, 'path' => $path];
            }
        }
        usort($rotated, static fn (array $a, array $b): int => ($a['num'] <=> $b['num']) ?: ($a['gz'] <=> $b['gz']));
        foreach ($rotated as $r) {
            $files[] = $r['path'];
        }

        return $files;
    }

    /** @return list<string> */
    private function readFileLines(string $file, int $maxBytes): array
    {
        $lines = [];
        $bytesRead = 0;
        if (str_ends_with($file, '.gz') && function_exists('gzopen')) {
            $gz = @gzopen($file, 'rb');
            if ($gz === false) {
                return [];
            }
            try {
                while (! gzeof($gz) && $bytesRead < $maxBytes) {
                    $line = gzgets($gz);
                    if ($line === false) {
                        break;
                    }
                    $bytesRead += strlen($line);
                    $trimmed = trim($line);
                    if ($trimmed !== '') {
                        $lines[] = $trimmed;
                    }
                }
            } finally {
                gzclose($gz);
            }

            return $lines;
        }

        $fp = @fopen($file, 'rb');
        if ($fp === false) {
            return [];
        }
        try {
            $size = filesize($file);
            if ($size !== false && $size > $maxBytes) {
                fseek($fp, $size - $maxBytes);
                fgets($fp); // discard partial first line
            }
            while (($line = fgets($fp)) !== false && $bytesRead < $maxBytes) {
                $bytesRead += strlen($line);
                $trimmed = trim($line);
                if ($trimmed !== '') {
                    $lines[] = $trimmed;
                }
            }
        } finally {
            fclose($fp);
        }

        return $lines;
    }

    /** @return array{rows:list<array<string,mixed>>,truncated:bool} */
    private function loadAllAcrossRotated(): array
    {
        $rows = [];
        $totalBytes = 0;
        $truncated = false;
        foreach ($this->listAuditFiles() as $file) {
            $remaining = self::MAX_FILE_READ_BYTES - $totalBytes;
            if ($remaining <= 0 || count($rows) >= self::MAX_FILE_RECORDS) {
                $truncated = true;
                break;
            }
            $lines = $this->readFileLines($file, $remaining);
            $bytesThisFile = 0;
            // Read newest lines first within each file.
            for ($i = count($lines) - 1; $i >= 0; $i--) {
                $bytesThisFile += strlen($lines[$i]) + 1;
                if (count($rows) >= self::MAX_FILE_RECORDS) {
                    $truncated = true;
                    break 2;
                }
                $entry = json_decode($lines[$i], true);
                if (is_array($entry)) {
                    $rows[] = $entry;
                }
            }
            $totalBytes += $bytesThisFile;
            if ($bytesThisFile >= $remaining) {
                $truncated = true;
                break;
            }
        }

        return ['rows' => $rows, 'truncated' => $truncated];
    }

    /** @param array<string,mixed> $entry */
    private static function entryTimestamp(array $entry): int
    {
        $raw = (string) ($entry['started_at'] ?? $entry['at'] ?? '');

        return $raw !== '' ? (strtotime($raw) ?: 0) : 0;
    }

    /** @return array{ts:int,key:string}|null */
    private function decodeFileCursor(?string $cursor): ?array
    {
        if ($cursor === null || trim($cursor) === '') {
            return null;
        }
        $decoded = json_decode((string) base64_decode(strtr($cursor, '-_', '+/'), true), true);
        if (! is_array($decoded) || ! isset($decoded['ts'], $decoded['k']) || ! is_numeric($decoded['ts']) || ! is_string($decoded['k'])) {
            return null;
        }

        return ['ts' => (int) $decoded['ts'], 'key' => $decoded['k']];
    }

    private function encodeFileCursor(int $ts, string $key): string
    {
        return rtrim(strtr(base64_encode((string) json_encode(['ts' => $ts, 'k' => $key])), '+/', '-_'), '=');
    }

    /** Safely read a sanitized session transcript by session UUID. */
    public function readTranscript(string $sessionId): ?string
    {
        if (! preg_match('/\A[a-f0-9-]{16,64}\z/i', $sessionId)) {
            return null;
        }
        $dir = realpath($this->baseDir().'/transcripts');
        if ($dir === false || ! is_dir($dir)) {
            return null;
        }
        $target = realpath($dir.'/'.$sessionId.'.log');
        if ($target === false || ! str_starts_with($target, $dir.DIRECTORY_SEPARATOR) || ! is_file($target) || ! is_readable($target)) {
            return null;
        }

        $content = @file_get_contents($target, false, null, 0, 5 * 1024 * 1024);

        return is_string($content) ? $content : null;
    }

    /** Safely read a timed asciicast v2 (.cast) session recording by session UUID. */
    public function readCast(string $sessionId): ?string
    {
        if (! preg_match('/\A[a-f0-9-]{16,64}\z/i', $sessionId)) {
            return null;
        }
        $dir = realpath($this->baseDir().'/transcripts');
        if ($dir === false || ! is_dir($dir)) {
            return null;
        }
        $target = realpath($dir.'/'.$sessionId.'.cast');
        if ($target === false || ! str_starts_with($target, $dir.DIRECTORY_SEPARATOR) || ! is_file($target) || ! is_readable($target)) {
            return null;
        }

        $content = @file_get_contents($target, false, null, 0, 5 * 1024 * 1024);

        return is_string($content) ? $content : null;
    }

    private function baseDir(): string
    {
        return rtrim($this->auditDir ?? (string) config('webssh.audit_dir', '/var/log/librenms-webssh'), '/');
    }
}
