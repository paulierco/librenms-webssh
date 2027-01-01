<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

use Illuminate\Support\Facades\Schema;
use LibreNMS\Plugins\WebSsh\Models\WebSshAuditEvent;
use Throwable;

/**
 * Optional database-backed audit store (Issue #8).
 * Transparently falls back to JSONL via AuditLogReader when the table is not migrated.
 */
final class AuditDbStore
{
    private static ?bool $available = null;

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

    public static function resetCache(): void
    {
        self::$available = null;
    }

    /** Compute deterministic dedup hash for idempotent JSONL imports and ingest. */
    public static function eventHash(array $entry): string
    {
        ksort($entry);

        return hash('sha256', (string) json_encode($entry, JSON_UNESCAPED_SLASHES));
    }

    /** @param array<string, mixed> $entry */
    public static function ingest(array $entry): bool
    {
        if (! self::isAvailable()) {
            return false;
        }
        $hash = self::eventHash($entry);
        $ts = (string) ($entry['started_at'] ?? $entry['at'] ?? gmdate('c'));
        try {
            WebSshAuditEvent::query()->firstOrCreate(
                ['event_hash' => $hash],
                [
                    'event' => TextLimit::bytes((string) ($entry['event'] ?? 'session_end'), 48),
                    'session_id' => isset($entry['session_id']) ? TextLimit::bytes((string) $entry['session_id'], 64) : null,
                    'uid' => (int) ($entry['uid'] ?? $entry['owner_uid'] ?? 0),
                    'user' => TextLimit::bytes((string) ($entry['user'] ?? $entry['owner_user'] ?? ''), 128),
                    'ssh_user' => isset($entry['ssh_user']) ? TextLimit::bytes((string) $entry['ssh_user'], 128) : null,
                    'device_id' => (int) ($entry['device_id'] ?? 0),
                    'hostname' => TextLimit::bytes((string) ($entry['hostname'] ?? ''), 255),
                    'host' => TextLimit::bytes((string) ($entry['host'] ?? ''), 255),
                    'port' => max(1, min(65535, (int) ($entry['port'] ?? 22))),
                    'jump_host' => isset($entry['jump_host']) ? TextLimit::bytes((string) $entry['jump_host'], 255) : null,
                    'status' => isset($entry['status']) ? TextLimit::bytes((string) $entry['status'], 48) : null,
                    'duration_s' => max(0, (int) ($entry['duration_s'] ?? 0)),
                    'command' => isset($entry['command']) ? (string) $entry['command'] : null,
                    'path' => isset($entry['path']) ? TextLimit::bytes((string) $entry['path'], 512) : null,
                    'payload' => $entry,
                    'occurred_at' => date('Y-m-d H:i:s', strtotime($ts) ?: time()),
                ]
            );

            return true;
        } catch (Throwable) {
            return false;
        }
    }

    /**
     * Query audit events with SQL filtering when migrated.
     *
     * @return list<array<string, mixed>>
     */
    public static function recent(?int $deviceId = null, int $limit = 150, ?object $viewer = null, string $eventFilter = 'sessions'): array
    {
        if (! self::isAvailable()) {
            return [];
        }
        $limit = max(1, min(500, $limit));
        $q = WebSshAuditEvent::query()->orderByDesc('occurred_at')->orderByDesc('id');
        if ($deviceId !== null) {
            $q->where('device_id', $deviceId);
        }
        match ($eventFilter) {
            'session_start' => $q->where('event', 'session_start'),
            'bulk_exec' => $q->whereIn('event', ['bulk_exec', 'bulk_start']),
            'sftp' => $q->whereIn('event', ['sftp_upload', 'sftp_download']),
            'collab' => $q->where('event', 'like', 'collab_%'),
            'hostkey' => $q->where('event', 'hostkey_replaced'),
            'policy' => $q->where('event', 'command_blocked'),
            'all' => null,
            default => $q->whereIn('event', ['session_end', '']),
        };
        if ($viewer !== null && ! AccessGuard::isAdmin($viewer)) {
            $uid = (int) ($viewer->user_id ?? $viewer->id ?? 0);
            $uname = strtolower(trim((string) ($viewer->username ?? '')));
            $q->where(static function ($sub) use ($uid, $uname): void {
                if ($uid > 0) {
                    $sub->where('uid', $uid);
                }
                if ($uname !== '') {
                    $sub->orWhereRaw('LOWER(`user`) = ?', [$uname]);
                }
            });
        }
        $rows = [];
        foreach ($q->limit($limit)->get() as $model) {
            $rows[] = is_array($model->payload) ? $model->payload : $model->toArray();
        }

        return $rows;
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
