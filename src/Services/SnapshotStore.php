<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

use InvalidArgumentException;

/**
 * Persistent per-device diagnostic snapshot storage for historical Before/After comparison.
 * Stores ANSI-stripped snapshots in storage/app/webssh-snapshots using atomic writes.
 */
final class SnapshotStore
{
    public const MAX_TEXT_BYTES = 262144; // 256 KB
    public const MAX_PER_DEVICE = 50;
    public const TAGS = ['baseline', 'before', 'after', 'incident', 'recovery', 'other'];

    private string $dir;

    public function __construct(?string $dir = null)
    {
        if ($dir !== null && $dir !== '') {
            $this->dir = rtrim($dir, '/');
        } else {
            $cfg = function_exists('config') ? (string) config('webssh.snapshots_dir', '') : '';
            if ($cfg !== '') {
                $this->dir = rtrim($cfg, '/');
            } elseif (function_exists('storage_path')) {
                $this->dir = rtrim(storage_path('app/webssh-snapshots'), '/');
            } else {
                $this->dir = rtrim(sys_get_temp_dir(), '/').'/librenms-webssh-snapshots';
            }
        }
    }

    /**
     * Validate and persist a new diagnostic snapshot.
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function save(array $input): array
    {
        $deviceId = (int) ($input['device_id'] ?? 0);
        if ($deviceId <= 0) {
            throw new InvalidArgumentException('Valid device_id is required.');
        }

        $label = trim((string) preg_replace('/[\x00-\x1f\x7f]/', '', (string) ($input['label'] ?? '')));
        if ($label === '' || strlen($label) > 80) {
            throw new InvalidArgumentException('Snapshot label must be 1–80 printable characters.');
        }

        $tag = strtolower(trim((string) ($input['tag'] ?? 'other')));
        if (! in_array($tag, self::TAGS, true)) {
            $tag = 'other';
        }

        $rawText = (string) ($input['text'] ?? '');
        // Strip ANSI escape codes and normalize line endings.
        $clean = (string) preg_replace('/\x1b\[[0-9;?]*[ -\/]*[@-~]/', '', $rawText);
        $clean = str_replace("\r", '', $clean);
        if (! function_exists('config') || (bool) config('webssh.redact_secrets', true)) {
            $clean = self::redactSecrets($clean);
        }
        if (strlen($clean) > self::MAX_TEXT_BYTES) {
            $clean = substr($clean, -self::MAX_TEXT_BYTES);
        }
        if (trim($clean) === '') {
            throw new InvalidArgumentException('Cannot save an empty diagnostic snapshot.');
        }

        $id = bin2hex(random_bytes(8));
        $record = [
            'id' => $id,
            'device_id' => $deviceId,
            'hostname' => substr(trim((string) ($input['hostname'] ?? 'device')), 0, 255),
            'os' => substr(trim((string) ($input['os'] ?? '')), 0, 64),
            'label' => $label,
            'tag' => $tag,
            'uid' => (int) ($input['uid'] ?? 0),
            'user' => substr(trim((string) ($input['user'] ?? 'user')), 0, 128),
            'created_at' => gmdate('Y-m-d H:i:s').' UTC',
            'created_ts' => time(),
            'size_bytes' => strlen($clean),
            'text' => $clean,
        ];

        $this->ensureDir();
        $path = $this->filePath($id);
        $tmp = $path.'.'.bin2hex(random_bytes(4)).'.tmp';
        $json = json_encode($record, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        if (@file_put_contents($tmp, $json, LOCK_EX) === false || ! @rename($tmp, $path)) {
            @unlink($tmp);
            throw new InvalidArgumentException('Failed to persist diagnostic snapshot.');
        }

        $this->pruneDevice($deviceId);

        return $record;
    }

    /** Best-effort redaction of common network device secret patterns before saving snapshots. */
    public static function redactSecrets(string $text): string
    {
        $patterns = [
            // Cisco / IOS / NX-OS / Arista
            '/(\bsnmp-server\s+community\s+)(\S+)/i' => '$1[REDACTED]',
            '/(\b(?:enable|line|tacacs-server|radius-server|ntp|crypto\s+isakmp|aaa)\b[^\n]*?\b(?:secret|password|key|pre-shared-key|shared-secret)\s+(?:\d+\s+)?)(\S+)/i' => '$1[REDACTED]',
            '/(\busername\s+\S+[^\n]*?\b(?:secret|password)\s+(?:\d+\s+)?)(\S+)/i' => '$1[REDACTED]',
            // Junos (set snmp community ..., set system root-authentication encrypted-password "...", set ... secret/password)
            '/(\bset\s+snmp\s+community\s+)(")([^"\n]*)(")/i' => '$1$2[REDACTED]$4',
            '/(\bset\s+snmp\s+community\s+)([^\s"\n]+)/i' => '$1[REDACTED]',
            '/(\bset\s+[^\n]*?\b(?:encrypted-password|plain-text-password|authentication-key|pre-shared-key|psksecret|password|secret)\s+(?:ENC\s+)?)(")([^"\n]*)(")/i' => '$1$2[REDACTED]$4',
            '/(\bset\s+[^\n]*?\b(?:encrypted-password|plain-text-password|authentication-key|pre-shared-key|psksecret|password|secret)\s+(?:ENC\s+)?)([^\s"\n]+)/i' => '$1[REDACTED]',
            // RouterOS (/ppp secret, /interface wireguard, /snmp community and v7 /snmp/community)
            '/(\b(?:password|secret|private-key|preshared-key|authentication-password|encryption-password)\s*=\s*)(")([^"\n]*)(")/i' => '$1$2[REDACTED]$4',
            '/(\b(?:password|secret|private-key|preshared-key|authentication-password|encryption-password)\s*=\s*)([^\s"\n]+)/i' => '$1[REDACTED]',
            '/(\/snmp(?:\/|\s+)community(?:\/|\s+)(?:add|set)\b[^\n]*?\bname=)(")([^"\n]*)(")/i' => '$1$2[REDACTED]$4',
            '/(\/snmp(?:\/|\s+)community(?:\/|\s+)(?:add|set)\b[^\n]*?\bname=)([^\s"\n]+)/i' => '$1[REDACTED]',
            // Alcatel-Lucent OmniSwitch (snmp community map / snmp community-map, quoted & unquoted, user <name> password <pw>)
            '/(\bsnmp\s+community[\s-]+map\s+)(")([^"\n]*)(")/i' => '$1$2[REDACTED]$4',
            '/(\bsnmp\s+community[\s-]+map\s+)([^\s"\n]+)/i' => '$1[REDACTED]',
            '/(\buser\s+\S+\s+password\s+)(")([^"\n]*)(")/i' => '$1$2[REDACTED]$4',
            '/(\buser\s+\S+\s+password\s+)([^\s"\n]+)/i' => '$1[REDACTED]',
            // Huawei / H3C / Comware (snmp-agent community read|write [cipher|simple] <secret>)
            '/(\bsnmp-agent\s+community\s+(?:read|write)\s+(?:(?:cipher|simple)\s+)?)(\S+)/i' => '$1[REDACTED]',
            // Generic key/secret/token pairs (quoted with spaces before unquoted)
            '/(\b(?:pre-shared-key|shared-secret|wpa-psk|passphrase)\s*[:= ]\s*(?:0|7|ascii|hex)?\s*)(")([^"\n]*)(")/i' => '$1$2[REDACTED]$4',
            '/(\b(?:pre-shared-key|shared-secret|wpa-psk|passphrase)\s*[:= ]\s*(?:0|7|ascii|hex)?\s*)([^\s"\n]+)/i' => '$1[REDACTED]',
            '/(Authorization:\s*Bearer\s+)(\S+)/i' => '$1[REDACTED]',
        ];

        // Join RouterOS backslash-wrapped continuation lines before matching.
        $joined = (string) preg_replace('/\\\\\r?\n[ \t]*/', '', $text);
        $lines = explode("\n", $joined);
        $inRouterOsSnmpCommunity = false;
        foreach ($lines as $idx => $line) {
            $trimmed = trim($line);
            if (preg_match('/^\[[^\]]+\]\s*(.*?)\s*>(.*)$/', $trimmed, $pm) === 1) {
                $promptPath = trim($pm[1]);
                $afterPrompt = trim($pm[2]);
                if (preg_match('/^\/snmp(?:\/|\s+)community$/i', $promptPath) === 1) {
                    $inRouterOsSnmpCommunity = true;
                    if (preg_match('/^(?:add|set)\b/i', $afterPrompt) === 1) {
                        $bracketEnd = strpos($line, ']');
                        $gtIdx = strpos($line, '>', $bracketEnd !== false ? $bracketEnd : 0);
                        if ($gtIdx !== false) {
                            $prefix = substr($line, 0, $gtIdx + 1);
                            $rest = substr($line, $gtIdx + 1);
                            $rest = (string) preg_replace('/(\bname=)(")([^"\n]*)(")/i', '$1$2[REDACTED]$4', $rest);
                            $rest = (string) preg_replace('/(\bname=)([^\s"\n]+)/i', '$1[REDACTED]', $rest);
                            $line = $prefix.$rest;
                        }
                    }
                } elseif (preg_match('/^\/snmp(?:\/|\s+)community$/i', $afterPrompt) === 1) {
                    $inRouterOsSnmpCommunity = true;
                } else {
                    $inRouterOsSnmpCommunity = false;
                }
            } else {
                if (preg_match('/^\/snmp(?:\/|\s+)community$/i', $trimmed) === 1) {
                    $inRouterOsSnmpCommunity = true;
                } elseif (str_starts_with($trimmed, '/')) {
                    $inRouterOsSnmpCommunity = false;
                }
                if ($inRouterOsSnmpCommunity && preg_match('/^(?:add|set)\b/i', $trimmed) === 1) {
                    $line = (string) preg_replace('/(\bname=)(")([^"\n]*)(")/i', '$1$2[REDACTED]$4', $line);
                    $line = (string) preg_replace('/(\bname=)([^\s"\n]+)/i', '$1[REDACTED]', $line);
                }
            }
            foreach ($patterns as $re => $rep) {
                $line = (string) preg_replace($re, $rep, $line);
            }
            $lines[$idx] = $line;
        }

        return implode("\n", $lines);
    }

    /**
     * List snapshots for a device (newest first).
     * Private to author + admins unless WEBSSH_SHARED_SNAPSHOTS=true.
     *
     * @return list<array<string, mixed>>
     */
    public function listForDevice(int $deviceId, ?object $viewer = null): array
    {
        if ($deviceId <= 0 || ! is_dir($this->dir)) {
            return [];
        }
        $shared = function_exists('config') ? (bool) config('webssh.shared_snapshots', false) : false;
        $viewerIsAdmin = $viewer !== null && AccessGuard::isAdmin($viewer);
        $viewerUid = $viewer !== null ? (int) ($viewer->user_id ?? $viewer->id ?? -1) : -1;
        $rows = [];
        foreach (glob($this->dir.'/*.json') ?: [] as $file) {
            $raw = @file_get_contents($file);
            if ($raw === false) {
                continue;
            }
            $data = json_decode($raw, true);
            if (! is_array($data) || (int) ($data['device_id'] ?? 0) !== $deviceId) {
                continue;
            }
            if ($viewer !== null && ! $shared && ! $viewerIsAdmin && (int) ($data['uid'] ?? -2) !== $viewerUid) {
                continue;
            }
            $rows[] = $data;
        }
        usort($rows, static fn (array $a, array $b): int => ((int) ($b['created_ts'] ?? 0)) <=> ((int) ($a['created_ts'] ?? 0)));

        return $rows;
    }

    /** @return array<string, mixed>|null */
    public function find(string $id): ?array
    {
        if (! preg_match('/\A[a-f0-9]{16}\z/', $id)) {
            return null;
        }
        $path = $this->filePath($id);
        if (! is_file($path)) {
            return null;
        }
        $raw = @file_get_contents($path);
        if ($raw === false) {
            return null;
        }
        $data = json_decode($raw, true);

        return is_array($data) ? $data : null;
    }

    public function delete(string $id): bool
    {
        if (! preg_match('/\A[a-f0-9]{16}\z/', $id)) {
            return false;
        }
        $path = $this->filePath($id);
        if (! is_file($path)) {
            return false;
        }

        return @unlink($path);
    }

    private function pruneDevice(int $deviceId): void
    {
        $all = $this->listForDevice($deviceId);
        if (count($all) <= self::MAX_PER_DEVICE) {
            return;
        }
        foreach (array_slice($all, self::MAX_PER_DEVICE) as $old) {
            if (! empty($old['id']) && is_string($old['id'])) {
                $this->delete($old['id']);
            }
        }
    }

    private function ensureDir(): void
    {
        if (! is_dir($this->dir)) {
            @mkdir($this->dir, 0750, true);
        }
    }

    private function filePath(string $id): string
    {
        return $this->dir.'/'.$id.'.json';
    }
}
