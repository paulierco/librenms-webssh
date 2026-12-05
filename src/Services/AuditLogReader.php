<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

/**
 * Reads append-only JSONL audit records and sanitized session transcripts
 * written by librenms-webssh-proxy.
 */
final class AuditLogReader
{
    public function __construct(private readonly ?string $auditDir = null) {}

    /**
     * Return newest-first session records, optionally filtered by device_id and/or viewer permissions.
     *
     * @return list<array<string,mixed>>
     */
    public function recent(?int $deviceId = null, int $limit = 50, ?object $viewer = null): array
    {
        $limit = max(1, min(200, $limit));
        $rows = [];
        foreach ($this->loadAll() as $entry) {
            if ($deviceId !== null && (int) ($entry['device_id'] ?? 0) !== $deviceId) {
                continue;
            }
            if ($viewer !== null && ! AccessGuard::canViewSession($viewer, $entry)) {
                continue;
            }
            $rows[] = $entry;
        }

        return array_slice(array_reverse($rows), 0, $limit);
    }

    /** Find the audit record for a specific session UUID. */
    public function findSession(string $sessionId): ?array
    {
        if (! preg_match('/\A[a-f0-9-]{16,64}\z/i', $sessionId)) {
            return null;
        }
        foreach (array_reverse($this->loadAll()) as $entry) {
            if (($entry['session_id'] ?? '') === $sessionId) {
                return $entry;
            }
        }

        return null;
    }

    /** @return list<array<string,mixed>> */
    private function loadAll(): array
    {
        $file = $this->baseDir().'/audit.jsonl';
        if (! is_file($file) || ! is_readable($file)) {
            return [];
        }

        // Read up to the last 2 MB so large audit logs stay fast.
        $size = filesize($file);
        if ($size === false || $size === 0) {
            return [];
        }
        $fp = @fopen($file, 'rb');
        if ($fp === false) {
            return [];
        }
        try {
            $maxRead = 2 * 1024 * 1024;
            if ($size > $maxRead) {
                fseek($fp, $size - $maxRead);
                fgets($fp); // discard partial first line
            }
            $rows = [];
            while (($line = fgets($fp)) !== false) {
                $trimmed = trim($line);
                if ($trimmed === '') {
                    continue;
                }
                $entry = json_decode($trimmed, true);
                if (is_array($entry)) {
                    $rows[] = $entry;
                }
            }
        } finally {
            fclose($fp);
        }

        return $rows;
    }

    /**
     * Safely read a sanitized session transcript by session UUID.
     */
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

        $content = @file_get_contents($target, false, null, 0, 2 * 1024 * 1024);

        return is_string($content) ? $content : null;
    }

    private function baseDir(): string
    {
        return rtrim($this->auditDir ?? (string) config('webssh.audit_dir', '/var/log/librenms-webssh'), '/');
    }
}
