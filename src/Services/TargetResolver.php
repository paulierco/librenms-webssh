<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

/**
 * Resolve the SSH target host, port, and legacy-crypto flag strictly server-side
 * from the LibreNMS Device model and optional WEBSSH_DEVICE_MAP overrides.
 */
final class TargetResolver
{
    /**
     * @return null|array{host:string,port:int,legacy:bool,jump?:string|null,username?:string|null,source:string}
     */
    public function resolve(object $device): ?array
    {
        $defaultPort = self::clampPort((int) config('webssh.default_port', 22));
        $defaultLegacy = (bool) config('webssh.allow_legacy_crypto', false) || self::isLegacyOs($device->os ?? null);

        $map = $this->parseMap((string) config('webssh.device_map', '{}'));
        $idKey = (string) ($device->device_id ?? '');
        $hostKey = trim((string) ($device->hostname ?? ''));
        $override = $map[$idKey] ?? ($hostKey !== '' ? ($map[$hostKey] ?? null) : null);

        $host = null;
        $port = $defaultPort;
        $legacy = $defaultLegacy;
        $defaultJump = null;
        $defaultUsername = null;
        $source = 'device management address';

        if (is_array($override)) {
            if (isset($override['host']) && is_string($override['host']) && self::validHost($override['host'])) {
                $host = trim($override['host']);
                $source = 'explicit device map';
            }
            if (isset($override['port']) && is_numeric($override['port'])) {
                $port = self::clampPort((int) $override['port']);
            }
            if (array_key_exists('legacy', $override)) {
                $legacy = (bool) $override['legacy'];
            }
            if (isset($override['jump']) && is_string($override['jump']) && trim($override['jump']) !== '') {
                $defaultJump = 'global:'.trim($override['jump']);
            }
            if (isset($override['username']) && is_string($override['username'])) {
                $u = trim($override['username']);
                if ($u !== '' && strlen($u) <= 128 && ! preg_match('/[\x00-\x1f\x7f]/', $u)) {
                    $defaultUsername = $u;
                }
            }
        } elseif (is_string($override) && self::validHost($override)) {
            $host = trim($override);
            $source = 'explicit device map';
        }

        if ($host === null) {
            $host = self::extractDeviceHost($device);
        }

        if ($host === null) {
            return null;
        }

        return [
            'host' => $host,
            'port' => $port,
            'legacy' => $legacy,
            'jump' => $defaultJump,
            'username' => $defaultUsername,
            'source' => $source,
        ];
    }

    public static function validHost(string $host): bool
    {
        $trimmed = trim($host);
        if ($trimmed === '' || strlen($trimmed) > 253) {
            return false;
        }
        if (filter_var($trimmed, FILTER_VALIDATE_IP) !== false) {
            return true;
        }

        return (bool) preg_match('/\A[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\z/i', $trimmed);
    }

    private static function extractDeviceHost(object $device): ?string
    {
        $rawIp = $device->ip ?? null;
        if (is_string($rawIp) && $rawIp !== '') {
            if (filter_var($rawIp, FILTER_VALIDATE_IP) !== false) {
                return $rawIp;
            }
            // LibreNMS stores devices.ip as binary inet_pton (4 or 16 bytes) in some models.
            if (strlen($rawIp) === 4 || strlen($rawIp) === 16) {
                $decoded = @inet_ntop($rawIp);
                if (is_string($decoded) && filter_var($decoded, FILTER_VALIDATE_IP) !== false) {
                    return $decoded;
                }
            }
        }

        $hostname = trim((string) ($device->hostname ?? ''));
        if ($hostname !== '' && self::validHost($hostname)) {
            return $hostname;
        }

        return null;
    }

    public static function clampPort(int $port): int
    {
        return ($port >= 1 && $port <= 65535) ? $port : 22;
    }

    /** Check whether a device OS slug is explicitly permitted to use legacy SSH algorithms via WEBSSH_LEGACY_OS. */
    public static function isLegacyOs(?string $os): bool
    {
        $slug = strtolower(trim((string) $os));
        if ($slug === '') {
            return false;
        }
        $raw = (string) config('webssh.legacy_os', '');
        foreach (preg_split('/[\s,;]+/', strtolower(trim($raw))) ?: [] as $entry) {
            if ($entry !== '' && $entry === $slug) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check whether a user-requested SSH port override is allowed on a LibreNMS device ticket.
     * Always allows the device's configured target port (WEBSSH_DEVICE_MAP / WEBSSH_DEFAULT_PORT),
     * ports listed in WEBSSH_ALLOWED_PORTS, or LibreNMS admins.
     */
    public static function isPortAllowed(int $port, int $targetPort, ?object $user): bool
    {
        if ($port < 1 || $port > 65535) {
            return false;
        }
        if ($port === $targetPort || WebSshPolicy::allows($user, 'connect.port_override')) {
            return true;
        }
        $raw = (string) config('webssh.allowed_ports', '22');
        foreach (preg_split('/[\s,;]+/', trim($raw)) ?: [] as $part) {
            if ($part !== '' && ctype_digit($part) && (int) $part === $port) {
                return true;
            }
        }

        return false;
    }

    /** @return array<string,mixed> */
    private function parseMap(string $json): array
    {
        if (trim($json) === '') {
            return [];
        }
        $decoded = json_decode($json, true);

        return is_array($decoded) ? $decoded : [];
    }
}
