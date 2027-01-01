<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

use Illuminate\Support\Facades\Schema;
use LibreNMS\Plugins\WebSsh\Models\WebSshHostKey;
use Throwable;

/**
 * Optional database-backed central SSH host-key store (Issue #9).
 * Syncs smoothly with the proxy's /internal/hostkeys API when unmigrated or migrated.
 */
final class HostKeyDbStore
{
    private static ?bool $available = null;

    public static function isAvailable(): bool
    {
        if (self::$available !== null) {
            return self::$available;
        }
        try {
            if (! class_exists(Schema::class) || ! class_exists(WebSshHostKey::class)) {
                return self::$available = false;
            }
            self::$available = Schema::hasTable('webssh_host_keys');
        } catch (Throwable) {
            self::$available = false;
        }

        return self::$available;
    }

    /** @param list<array<string, mixed>> $proxyEntries */
    public static function syncFromProxy(array $proxyEntries): void
    {
        if (! self::isAvailable()) {
            return;
        }
        foreach ($proxyEntries as $row) {
            $key = (string) ($row['key'] ?? '');
            if ($key === '') {
                continue;
            }
            try {
                WebSshHostKey::query()->updateOrCreate(
                    ['lookup_key' => TextLimit::bytes($key, 320)],
                    [
                        'host' => TextLimit::bytes((string) ($row['host'] ?? $key), 255),
                        'port' => max(1, min(65535, (int) ($row['port'] ?? 22))),
                        'scope' => TextLimit::bytes((string) ($row['scope'] ?? ''), 255),
                        'fingerprint' => TextLimit::bytes((string) ($row['fingerprint'] ?? ''), 128),
                        'previous_fingerprint' => isset($row['previous_fingerprint']) ? TextLimit::bytes((string) $row['previous_fingerprint'], 128) : null,
                        'pending_fingerprint' => isset($row['pending_fingerprint']) ? TextLimit::bytes((string) $row['pending_fingerprint'], 128) : null,
                        'status' => TextLimit::bytes((string) ($row['status'] ?? 'verified'), 24),
                        'approved_by' => isset($row['approved_by']) ? TextLimit::bytes((string) $row['approved_by'], 128) : null,
                        'first_seen_at' => isset($row['first_seen']) ? date('Y-m-d H:i:s', strtotime((string) $row['first_seen']) ?: time()) : null,
                        'last_seen_at' => isset($row['last_seen']) ? date('Y-m-d H:i:s', strtotime((string) $row['last_seen']) ?: time()) : null,
                        'history_json' => is_array($row['history'] ?? null) ? $row['history'] : [],
                    ]
                );
            } catch (Throwable) {
            }
        }
    }

    /** Parse `ssh-keyscan` stdout into SHA-256 fingerprint strings (safe pure helper). */
    public static function fingerprintFromKeyscanLine(string $line): ?string
    {
        $parts = preg_split('/\s+/', trim($line));
        if (! is_array($parts) || count($parts) < 3 || str_starts_with(trim($line), '#')) {
            return null;
        }
        $raw = base64_decode($parts[2], true);
        if ($raw === false || $raw === '') {
            return null;
        }

        return 'SHA256:'.rtrim(base64_encode(hash('sha256', $raw, true)), '=');
    }

    /** Parse all unique SHA-256 fingerprints from multi-line `ssh-keyscan` output (Issue #21).
     *
     * @return list<string>
     */
    public static function fingerprintsFromKeyscanOutput(string $output): array
    {
        $out = [];
        foreach (preg_split('/\r?\n/', $output) ?: [] as $line) {
            $fp = self::fingerprintFromKeyscanLine($line);
            if ($fp !== null && ! in_array($fp, $out, true)) {
                $out[] = $fp;
            }
        }

        return $out;
    }
}
