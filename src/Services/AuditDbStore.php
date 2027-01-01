<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Schema;
use LibreNMS\Plugins\WebSsh\Models\WebSshAuditEvent;
use Throwable;

/**
 * Optional database-backed audit store (Issue #8).
 * Transparently falls back to JSONL via AuditLogReader when the table is not migrated.
 */
final class AuditDbStore
{
    private const SENSITIVE_KEYS = [
        'password', 'passphrase', 'private_key', 'privatekey', 'sealedkey', 'sealedpassword',
        'otp', 'code', 'secret', 'token', 'input', 'data', 'responses', 'authorization',
    ];

    public const PROBLEM_STATUSES = [
        'ssh_error', 'shell_error', 'jump_error', 'ws_error', 'proxy_shutdown',
        'idle_timeout', 'max_duration', 'auth_timeout', 'connect_timeout',
        'ki_timeout', 'login_timeout', 'admin_killed', 'interrupted',
        'cancelled', 'aborted', 'error', 'failed', 'incomplete', 'disconnected', 'signal',
    ];

    public const PROBLEM_EVENTS = [
        'command_blocked', 'hostkey_rejected', 'approval_denied', 'bulk_cancel',
    ];

    private static ?bool $available = null;
    private static ?bool $hasEventIdCol = null;

    public static function isAvailable(): bool
    {
        if (self::$available !== null) {
            return self::$available;
        }
        try {
            if (! class_exists(Schema::class) || ! class_exists(WebSshAuditEvent::class)) {
                return self::$available = false;
            }
            self::$available = Schema::hasTable('webssh_audit_events');
        } catch (Throwable) {
            self::$available = false;
        }

        return self::$available;
    }

    public static function hasEventIdColumn(): bool
    {
        if (self::$hasEventIdCol !== null) {
            return self::$hasEventIdCol;
        }
        if (! self::isAvailable()) {
            return self::$hasEventIdCol = false;
        }
        try {
            self::$hasEventIdCol = Schema::hasColumn('webssh_audit_events', 'event_id');
        } catch (Throwable) {
            self::$hasEventIdCol = false;
        }

        return self::$hasEventIdCol;
    }

    public static function resetCache(): void
    {
        self::$available = null;
        self::$hasEventIdCol = null;
    }

    /** Generate a RFC 4122 v4 UUID without extra dependencies. */
    public static function uuidV4(): string
    {
        $bytes = random_bytes(16);
        $bytes[6] = chr((ord($bytes[6]) & 0x0F) | 0x40);
        $bytes[8] = chr((ord($bytes[8]) & 0x3F) | 0x80);

        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($bytes), 4));
    }

    /** Strip any password, OTP, token, or typed-input fields defensively before recording. @param array<string, mixed> $entry @return array<string, mixed> */
    public static function stripSensitive(array $entry): array
    {
        $clean = [];
        foreach ($entry as $k => $v) {
            if (in_array(strtolower((string) $k), self::SENSITIVE_KEYS, true)) {
                continue;
            }
            $clean[$k] = $v;
        }

        return $clean;
    }

    /** Return deduplication key for merging DB and JSONL rows: event_id when present, otherwise eventHash. @param array<string, mixed> $entry */
    public static function dedupKey(array $entry): string
    {
        $id = isset($entry['event_id']) && is_string($entry['event_id']) ? trim($entry['event_id']) : '';
        if ($id !== '' && preg_match('/\A[a-f0-9-]{16,64}\z/i', $id) === 1) {
            return 'id:'.strtolower($id);
        }

        return 'h:'.self::eventHash($entry);
    }

    /** Compute deterministic dedup hash for legacy records without event_id. */
    public static function eventHash(array $entry): string
    {
        ksort($entry);

        return hash('sha256', (string) json_encode($entry, JSON_UNESCAPED_SLASHES));
    }

    /**
     * Record a PHP-side audit event (e.g. approval lifecycle) permanently.
     * Writes to the database when webssh_audit_events exists; otherwise forwards to the
     * proxy's /internal/audit endpoint. Never writes directly to audit.jsonl.
     *
     * @param array<string, mixed> $entry
     */
    public static function recordEvent(array $entry): bool
    {
        $clean = self::stripSensitive($entry);
        if (! isset($clean['event_id']) || ! is_string($clean['event_id']) || trim($clean['event_id']) === '') {
            $clean['event_id'] = self::uuidV4();
        }
        if (! isset($clean['at']) || ! is_string($clean['at']) || trim($clean['at']) === '') {
            $clean['at'] = gmdate('c');
        }

        if (self::isAvailable()) {
            return self::ingest($clean);
        }

        $proxyUrl = rtrim((string) config('webssh.proxy_internal_url', 'http://127.0.0.1:8765'), '/');
        $token = TicketSigner::internalToken();
        if ($proxyUrl === '' || strlen($token) < 32 || ! class_exists(Http::class)) {
            return false;
        }
        try {
            $resp = Http::timeout(2)
                ->withHeaders(['X-WebSSH-Internal-Token' => $token])
                ->post($proxyUrl.'/internal/audit', $clean);

            return $resp->successful();
        } catch (Throwable) {
            return false;
        }
    }

    /** @param array<string, mixed> $entry */
    public static function ingest(array $entry): bool
    {
        if (! self::isAvailable()) {
            return false;
        }
        $clean = self::stripSensitive($entry);
        $rawEventId = isset($clean['event_id']) && is_string($clean['event_id']) ? trim($clean['event_id']) : '';
        $eventId = ($rawEventId !== '' && preg_match('/\A[a-f0-9-]{16,64}\z/i', $rawEventId) === 1) ? strtolower($rawEventId) : null;
        $hash = self::eventHash($clean);
        $ts = (string) ($clean['started_at'] ?? $clean['at'] ?? gmdate('c'));
        $attributes = [
            'event' => TextLimit::bytes((string) ($clean['event'] ?? 'session_end'), 48),
            'session_id' => isset($clean['session_id']) ? TextLimit::bytes((string) $clean['session_id'], 64) : null,
            'uid' => (int) ($clean['uid'] ?? $clean['owner_uid'] ?? 0),
            'user' => TextLimit::bytes((string) ($clean['user'] ?? $clean['owner_user'] ?? ''), 128),
            'ssh_user' => isset($clean['ssh_user']) ? TextLimit::bytes((string) $clean['ssh_user'], 128) : null,
            'device_id' => (int) ($clean['device_id'] ?? 0),
            'hostname' => TextLimit::bytes((string) ($clean['hostname'] ?? ''), 255),
            'host' => TextLimit::bytes((string) ($clean['host'] ?? ''), 255),
            'port' => max(1, min(65535, (int) ($clean['port'] ?? 22))),
            'jump_host' => isset($clean['jump_host']) ? TextLimit::bytes((string) $clean['jump_host'], 255) : null,
            'status' => isset($clean['status']) ? TextLimit::bytes((string) $clean['status'], 48) : null,
            'duration_s' => max(0, (int) ($clean['duration_s'] ?? 0)),
            'command' => isset($clean['command']) ? (string) $clean['command'] : null,
            'path' => isset($clean['path']) ? TextLimit::bytes((string) $clean['path'], 512) : null,
            'event_hash' => $hash,
            'payload' => $clean,
            'occurred_at' => date('Y-m-d H:i:s', strtotime($ts) ?: time()),
        ];
        try {
            if (self::hasEventIdColumn() && $eventId !== null) {
                $attributes['event_id'] = $eventId;
                WebSshAuditEvent::query()->firstOrCreate(['event_id' => $eventId], $attributes);
            } else {
                WebSshAuditEvent::query()->firstOrCreate(['event_hash' => $hash], $attributes);
            }

            return true;
        } catch (Throwable) {
            return false;
        }
    }

    /** Escape SQL LIKE wildcards (%, _, \) so user input is matched literally. */
    public static function escapeLike(string $value): string
    {
        return str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], $value);
    }

    /**
     * Encode/decode a cursor string for stable (occurred_at, id) keyset pagination.
     *
     * @return array{occurred_at:string,id:int}|null
     */
    public static function decodeCursor(?string $cursor): ?array
    {
        if ($cursor === null || trim($cursor) === '') {
            return null;
        }
        $decoded = json_decode((string) base64_decode(strtr($cursor, '-_', '+/'), true), true);
        if (! is_array($decoded) || ! isset($decoded['t'], $decoded['i']) || ! is_string($decoded['t']) || ! is_numeric($decoded['i'])) {
            return null;
        }

        return ['occurred_at' => $decoded['t'], 'id' => (int) $decoded['i']];
    }

    public static function encodeCursor(string $occurredAt, int $id): string
    {
        return rtrim(strtr(base64_encode((string) json_encode(['t' => $occurredAt, 'i' => $id])), '+/', '-_'), '=');
    }

    /**
     * Query audit events with full SQL filtering, uid-first access isolation, and cursor pagination.
     *
     * @param array<string, mixed> $filters
     * @return array{rows:list<array<string,mixed>>,has_older:bool,has_newer:bool,next_cursor:?string,prev_cursor:?string,truncated:bool,source:string}
     */
    public static function queryFiltered(array $filters = [], ?object $viewer = null): array
    {
        if (! self::isAvailable()) {
            return ['rows' => [], 'has_older' => false, 'has_newer' => false, 'next_cursor' => null, 'prev_cursor' => null, 'truncated' => false, 'source' => 'db'];
        }
        $limit = max(1, min(500, (int) ($filters['limit'] ?? 50)));
        $direction = ($filters['dir'] ?? 'older') === 'newer' ? 'newer' : 'older';
        $cursor = self::decodeCursor(isset($filters['cursor']) ? (string) $filters['cursor'] : null);

        $q = WebSshAuditEvent::query();
        self::applySqlFilters($q, $filters, $viewer);

        if ($cursor !== null) {
            if ($direction === 'newer') {
                $q->where(static function ($sub) use ($cursor): void {
                    $sub->where('occurred_at', '>', $cursor['occurred_at'])
                        ->orWhere(static function ($tie) use ($cursor): void {
                            $tie->where('occurred_at', '=', $cursor['occurred_at'])
                                ->where('id', '>', $cursor['id']);
                        });
                });
                $q->orderBy('occurred_at', 'asc')->orderBy('id', 'asc');
            } else {
                $q->where(static function ($sub) use ($cursor): void {
                    $sub->where('occurred_at', '<', $cursor['occurred_at'])
                        ->orWhere(static function ($tie) use ($cursor): void {
                            $tie->where('occurred_at', '=', $cursor['occurred_at'])
                                ->where('id', '<', $cursor['id']);
                        });
                });
                $q->orderByDesc('occurred_at')->orderByDesc('id');
            }
        } else {
            $q->orderByDesc('occurred_at')->orderByDesc('id');
        }

        $rawModels = $q->limit($limit + 1)->get();
        $models = is_array($rawModels) ? $rawModels : $rawModels->all();
        $hasMore = count($models) > $limit;
        if ($hasMore) {
            $models = array_slice($models, 0, $limit);
        }
        if ($direction === 'newer') {
            $models = array_reverse($models);
        }

        $rows = [];
        foreach ($models as $model) {
            $payload = is_array($model->payload) ? $model->payload : $model->toArray();
            $rows[] = $payload;
        }

        $first = $models[0] ?? null;
        $last = $models[count($models) - 1] ?? null;
        $prevCursor = ($first !== null && isset($first->occurred_at, $first->id))
            ? self::encodeCursor((string) $first->occurred_at, (int) $first->id)
            : null;
        $nextCursor = ($last !== null && isset($last->occurred_at, $last->id))
            ? self::encodeCursor((string) $last->occurred_at, (int) $last->id)
            : null;

        return [
            'rows' => $rows,
            'has_older' => $direction === 'older' ? $hasMore : ($cursor !== null),
            'has_newer' => $direction === 'newer' ? $hasMore : ($cursor !== null),
            'next_cursor' => $nextCursor,
            'prev_cursor' => $prevCursor,
            'truncated' => false,
            'source' => 'db',
        ];
    }

    /**
     * Stream matching rows in small keyset batches for CSV export (up to $maxRows).
     *
     * @param array<string, mixed> $filters
     * @param callable(array<string,mixed>):void $onRow
     * @return array{count:int,truncated:bool}
     */
    public static function streamFiltered(array $filters, ?object $viewer, callable $onRow, int $maxRows = 50000): array
    {
        if (! self::isAvailable()) {
            return ['count' => 0, 'truncated' => false];
        }
        $count = 0;
        $truncated = false;
        $cursor = null;
        $batchSize = 500;
        while ($count < $maxRows) {
            $take = min($batchSize, $maxRows - $count + 1);
            $q = WebSshAuditEvent::query()->orderByDesc('occurred_at')->orderByDesc('id');
            self::applySqlFilters($q, $filters, $viewer);
            if ($cursor !== null) {
                $q->where(static function ($sub) use ($cursor): void {
                    $sub->where('occurred_at', '<', $cursor['occurred_at'])
                        ->orWhere(static function ($tie) use ($cursor): void {
                            $tie->where('occurred_at', '=', $cursor['occurred_at'])
                                ->where('id', '<', $cursor['id']);
                        });
                });
            }
            $rawModels = $q->limit($take)->get();
            $models = is_array($rawModels) ? $rawModels : $rawModels->all();
            if ($models === []) {
                break;
            }
            foreach ($models as $model) {
                if ($count >= $maxRows) {
                    $truncated = true;
                    break 2;
                }
                $payload = is_array($model->payload) ? $model->payload : $model->toArray();
                $onRow($payload);
                $count += 1;
                if (isset($model->occurred_at, $model->id)) {
                    $cursor = ['occurred_at' => (string) $model->occurred_at, 'id' => (int) $model->id];
                }
            }
            if (count($models) < $take) {
                break;
            }
        }

        return ['count' => $count, 'truncated' => $truncated];
    }

    /** @param mixed $q @param array<string, mixed> $filters */
    private static function applySqlFilters($q, array $filters, ?object $viewer): void
    {
        if (isset($filters['device_id']) && (int) $filters['device_id'] > 0) {
            $q->where('device_id', (int) $filters['device_id']);
        } elseif (! empty($filters['device'])) {
            $dev = trim((string) $filters['device']);
            if (ctype_digit($dev)) {
                $q->where('device_id', (int) $dev);
            } else {
                $like = '%'.self::escapeLike($dev).'%';
                $q->where(static function ($sub) use ($like): void {
                    $sub->whereRaw('hostname LIKE ? ESCAPE \'\\\'', [$like])
                        ->orWhereRaw('host LIKE ? ESCAPE \'\\\'', [$like]);
                });
            }
        }

        $eventFilter = strtolower(trim((string) ($filters['event'] ?? 'sessions')));
        match ($eventFilter) {
            'session_start' => $q->where('event', 'session_start'),
            'bulk_exec' => $q->whereIn('event', ['bulk_exec', 'bulk_start', 'bulk_cancel']),
            'sftp' => $q->whereIn('event', ['sftp_upload', 'sftp_download']),
            'collab' => $q->where('event', 'like', 'collab_%'),
            'hostkey' => $q->whereIn('event', ['hostkey_replaced', 'hostkey_rejected', 'hostkey_scanned', 'hostkey_seeded']),
            'policy' => $q->where('event', 'command_blocked'),
            'approvals' => $q->where('event', 'like', 'approval_%'),
            'watch' => $q->whereIn('event', ['watch_start', 'watch_end']),
            'all' => null,
            default => $q->whereIn('event', ['session_end', '']),
        };

        if (! empty($filters['user'])) {
            $userNeedle = strtolower(trim((string) $filters['user']));
            $uLike = '%'.self::escapeLike($userNeedle).'%';
            $q->where(static function ($sub) use ($uLike): void {
                $sub->whereRaw('LOWER(`user`) LIKE ? ESCAPE \'\\\'', [$uLike])
                    ->orWhereRaw('LOWER(ssh_user) LIKE ? ESCAPE \'\\\'', [$uLike]);
            });
        }

        if (! empty($filters['from']) && preg_match('/\A\d{4}-\d{2}-\d{2}\z/', (string) $filters['from']) === 1) {
            $q->where('occurred_at', '>=', $filters['from'].' 00:00:00');
        }
        if (! empty($filters['to']) && preg_match('/\A\d{4}-\d{2}-\d{2}\z/', (string) $filters['to']) === 1) {
            $q->where('occurred_at', '<=', $filters['to'].' 23:59:59');
        }

        if (! empty($filters['problems'])) {
            $q->where(static function ($sub): void {
                $sub->whereIn('status', self::PROBLEM_STATUSES)
                    ->orWhereIn('event', self::PROBLEM_EVENTS)
                    ->orWhereRaw('payload LIKE \'%"ok":false%\'')
                    ->orWhereRaw('payload LIKE \'%"ok": false%\'')
                    ->orWhereRaw('payload LIKE \'%"ssh_authenticated":false%\'')
                    ->orWhereRaw('payload LIKE \'%"ssh_authenticated": false%\'');
            });
        }

        if (! empty($filters['q'])) {
            $like = '%'.self::escapeLike(strtolower(trim((string) $filters['q']))).'%';
            $q->where(static function ($sub) use ($like): void {
                $sub->whereRaw('LOWER(hostname) LIKE ? ESCAPE \'\\\'', [$like])
                    ->orWhereRaw('LOWER(host) LIKE ? ESCAPE \'\\\'', [$like])
                    ->orWhereRaw('LOWER(`user`) LIKE ? ESCAPE \'\\\'', [$like])
                    ->orWhereRaw('LOWER(ssh_user) LIKE ? ESCAPE \'\\\'', [$like])
                    ->orWhereRaw('LOWER(command) LIKE ? ESCAPE \'\\\'', [$like])
                    ->orWhereRaw('LOWER(path) LIKE ? ESCAPE \'\\\'', [$like])
                    ->orWhereRaw('LOWER(event) LIKE ? ESCAPE \'\\\'', [$like])
                    ->orWhereRaw('LOWER(session_id) LIKE ? ESCAPE \'\\\'', [$like])
                    ->orWhereRaw('LOWER(payload) LIKE ? ESCAPE \'\\\'', [$like]);
            });
        }

        // Strict uid-first isolation matching AccessGuard::canViewSession():
        // compare uid when both have one, and username only when uid is missing (0).
        if ($viewer !== null && ! AccessGuard::isAdmin($viewer)) {
            $uid = (int) ($viewer->user_id ?? $viewer->id ?? 0);
            $uname = strtolower(trim((string) ($viewer->username ?? '')));
            $q->where(static function ($sub) use ($uid, $uname): void {
                if ($uid > 0) {
                    $sub->where('uid', $uid);
                    if ($uname !== '') {
                        $sub->orWhere(static function ($legacy) use ($uname): void {
                            $legacy->where(static function ($z): void {
                                $z->whereNull('uid')->orWhere('uid', 0);
                            })->whereRaw('LOWER(`user`) = ?', [$uname]);
                        });
                    }
                } elseif ($uname !== '') {
                    $sub->where(static function ($z): void {
                        $z->whereNull('uid')->orWhere('uid', 0);
                    })->whereRaw('LOWER(`user`) = ?', [$uname]);
                } else {
                    $sub->whereRaw('1 = 0');
                }
            });
        }
    }

    /**
     * Backward-compatible recent query helper using the hardened SQL filters.
     *
     * @return list<array<string, mixed>>
     */
    public static function recent(?int $deviceId = null, int $limit = 150, ?object $viewer = null, string $eventFilter = 'sessions'): array
    {
        $res = self::queryFiltered([
            'device_id' => $deviceId,
            'limit' => $limit,
            'event' => $eventFilter,
        ], $viewer);

        return $res['rows'];
    }

    /** Find a session audit record in the database by session UUID (prefers session_end over session_start). */
    public static function findSession(string $sessionId): ?array
    {
        if (! self::isAvailable() || ! preg_match('/\A[a-f0-9-]{16,64}\z/i', $sessionId)) {
            return null;
        }
        try {
            $models = WebSshAuditEvent::query()
                ->where('session_id', $sessionId)
                ->orderByDesc('occurred_at')
                ->orderByDesc('id')
                ->limit(10)
                ->get();
            $fallback = null;
            foreach ($models as $m) {
                $entry = is_array($m->payload) ? $m->payload : $m->toArray();
                $evt = (string) ($entry['event'] ?? '');
                if ($evt === '' || $evt === 'session_end') {
                    return $entry;
                }
                if ($fallback === null && $evt === 'session_start') {
                    $fallback = $entry;
                }
            }

            return $fallback;
        } catch (Throwable) {
            return null;
        }
    }

    /** Delete database audit events older than $retentionDays in small batches. @return array{deleted:int,cutoff:string,error:?string} */
    public static function pruneOlderThan(int $retentionDays, int $batchSize = 500, bool $dryRun = false): array
    {
        if (! self::isAvailable()) {
            return ['deleted' => 0, 'cutoff' => '', 'error' => 'Table webssh_audit_events does not exist.'];
        }
        $cutoff = gmdate('Y-m-d H:i:s', time() - max(1, $retentionDays) * 86400);
        try {
            if ($dryRun) {
                $count = (int) WebSshAuditEvent::query()->where('occurred_at', '<', $cutoff)->count();

                return ['deleted' => $count, 'cutoff' => $cutoff, 'error' => null];
            }
            $total = 0;
            $batch = max(10, min(5000, $batchSize));
            while (true) {
                $ids = WebSshAuditEvent::query()
                    ->where('occurred_at', '<', $cutoff)
                    ->orderBy('id')
                    ->limit($batch)
                    ->pluck('id')
                    ->all();
                if ($ids === []) {
                    break;
                }
                $deleted = (int) WebSshAuditEvent::query()->whereIn('id', $ids)->delete();
                if ($deleted <= 0) {
                    break;
                }
                $total += $deleted;
                if (count($ids) < $batch) {
                    break;
                }
            }

            return ['deleted' => $total, 'cutoff' => $cutoff, 'error' => null];
        } catch (Throwable $e) {
            return ['deleted' => 0, 'cutoff' => $cutoff, 'error' => $e->getMessage()];
        }
    }

    /** Idempotently import existing audit.jsonl records into webssh_audit_events. */
    public static function importJsonl(string $filePath): array
    {
        if (! self::isAvailable() || ! is_file($filePath) || ! is_readable($filePath)) {
            return ['imported' => 0, 'skipped' => 0, 'error' => 'Database table or audit.jsonl unavailable.'];
        }
        $fp = @fopen($filePath, 'rb');
        if ($fp === false) {
            return ['imported' => 0, 'skipped' => 0, 'error' => 'Cannot open audit.jsonl.'];
        }
        $imported = 0;
        $skipped = 0;
        try {
            while (($line = fgets($fp)) !== false) {
                $t = trim($line);
                if ($t === '') {
                    continue;
                }
                $entry = json_decode($t, true);
                if (! is_array($entry)) {
                    $skipped += 1;
                    continue;
                }
                if (self::ingest($entry)) {
                    $imported += 1;
                } else {
                    $skipped += 1;
                }
            }
        } finally {
            fclose($fp);
        }

        return ['imported' => $imported, 'skipped' => $skipped, 'error' => null];
    }
}
