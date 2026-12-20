<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

use InvalidArgumentException;

/**
 * Admin-configurable policy for Ad-hoc Quick Connect (connecting to non-LibreNMS targets).
 * Disabled by default; enforces role gate, mandatory CIDR allowlist, allowed ports,
 * hard-blocked loopback/link-local ranges, and DNS resolution pinning.
 */
final class AdhocPolicyStore
{
    private string $filePath;

    public function __construct(?string $filePath = null)
    {
        if ($filePath !== null && $filePath !== '') {
            $this->filePath = $filePath;
        } else {
            $cfg = function_exists('config') ? (string) config('webssh.adhoc_policy_file', '') : '';
            if ($cfg !== '') {
                $this->filePath = $cfg;
            } elseif (function_exists('storage_path')) {
                $this->filePath = storage_path('app/webssh-adhoc-policy.json');
            } else {
                $this->filePath = rtrim(sys_get_temp_dir(), '/').'/librenms-webssh-adhoc-policy.json';
            }
        }
    }

    /** @return array{enabled:bool,allowed_cidrs:string,allowed_ports:string,allowed_roles:string,require_reason:bool} */
    public static function defaults(): array
    {
        return [
            'enabled' => function_exists('config') ? (bool) config('webssh.allow_adhoc', false) : false,
            'allowed_cidrs' => function_exists('config') ? (string) config('webssh.adhoc_allowed_cidrs', '') : '',
            'allowed_ports' => function_exists('config') ? (string) config('webssh.adhoc_allowed_ports', '22') : '22',
            'allowed_roles' => function_exists('config') ? (string) config('webssh.adhoc_roles', 'admin') : 'admin',
            'require_reason' => false,
        ];
    }

    /** @return array{enabled:bool,allowed_cidrs:string,allowed_ports:string,allowed_roles:string,require_reason:bool} */
    public function get(): array
    {
        $defaults = self::defaults();
        if (! is_file($this->filePath)) {
            return $defaults;
        }
        $raw = @file_get_contents($this->filePath);
        if ($raw === false) {
            return $defaults;
        }
        $decoded = json_decode($raw, true);
        if (! is_array($decoded)) {
            return $defaults;
        }

        try {
            return self::normalize($decoded, $defaults);
        } catch (InvalidArgumentException) {
            return $defaults;
        }
    }

    /**
     * Validate and atomically persist the admin ad-hoc policy.
     *
     * @param array<string, mixed> $input
     * @return array{enabled:bool,allowed_cidrs:string,allowed_ports:string,allowed_roles:string,require_reason:bool}
     */
    public function save(array $input): array
    {
        $clean = self::normalize($input, self::defaults());
        $dir = dirname($this->filePath);
        if (! is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        $tmp = $this->filePath.'.'.bin2hex(random_bytes(4)).'.tmp';
        $json = json_encode($clean, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        if (@file_put_contents($tmp, $json, LOCK_EX) === false || ! @rename($tmp, $this->filePath)) {
            @unlink($tmp);
            throw new InvalidArgumentException('Failed to save ad-hoc Quick Connect policy.');
        }

        return $clean;
    }

    /**
     * @param array<string, mixed> $input
     * @param array{enabled:bool,allowed_cidrs:string,allowed_ports:string,allowed_roles:string,require_reason:bool} $base
     * @return array{enabled:bool,allowed_cidrs:string,allowed_ports:string,allowed_roles:string,require_reason:bool}
     */
    public static function normalize(array $input, array $base): array
    {
        $enabled = array_key_exists('enabled', $input)
            ? filter_var($input['enabled'], FILTER_VALIDATE_BOOLEAN)
            : $base['enabled'];

        $requireReason = array_key_exists('require_reason', $input)
            ? filter_var($input['require_reason'], FILTER_VALIDATE_BOOLEAN)
            : $base['require_reason'];

        $cidrsRaw = (string) ($input['allowed_cidrs'] ?? $base['allowed_cidrs']);
        $cidrs = [];
        foreach (preg_split('/[\s,;]+/', trim($cidrsRaw)) ?: [] as $part) {
            $part = trim($part);
            if ($part === '') {
                continue;
            }
            if (! self::validCidr($part)) {
                throw new InvalidArgumentException("Invalid CIDR entry: {$part} (use e.g. 10.0.0.0/8 or 192.168.4.0/24).");
            }
            $cidrs[] = $part;
        }
        $cidrs = array_values(array_unique($cidrs));

        $portsRaw = (string) ($input['allowed_ports'] ?? $base['allowed_ports']);
        $ports = [];
        foreach (preg_split('/[\s,;]+/', trim($portsRaw)) ?: [] as $part) {
            $part = trim($part);
            if ($part === '') {
                continue;
            }
            if (! ctype_digit($part) || (int) $part < 1 || (int) $part > 65535) {
                throw new InvalidArgumentException("Invalid TCP port: {$part}");
            }
            $ports[] = (int) $part;
        }
        if ($ports === []) {
            $ports = [22];
        }
        $ports = array_values(array_unique($ports));

        $rolesRaw = (string) ($input['allowed_roles'] ?? $base['allowed_roles']);
        $roles = [];
        foreach (explode(',', $rolesRaw) as $r) {
            $r = strtolower(trim($r));
            if ($r !== '' && preg_match('/\A[a-z0-9._-]{1,64}\z/', $r)) {
                $roles[] = $r;
            }
        }
        if ($roles === []) {
            $roles = ['admin'];
        }
        $roles = array_values(array_unique($roles));

        return [
            'enabled' => $enabled,
            'allowed_cidrs' => implode(', ', $cidrs),
            'allowed_ports' => implode(', ', array_map('strval', $ports)),
            'allowed_roles' => implode(', ', $roles),
            'require_reason' => $requireReason,
        ];
    }

    /** Check whether the given user is allowed to use Ad-hoc Quick Connect under the active policy. */
    public function canUser(?object $user, ?array $policy = null): bool
    {
        if (! AccessGuard::canUse($user)) {
            return false;
        }
        $p = $policy ?? $this->get();
        if (empty($p['enabled'])) {
            return false;
        }
        $roles = array_filter(array_map(static fn (string $r): string => strtolower(trim($r)), explode(',', (string) ($p['allowed_roles'] ?? 'admin'))));
        foreach ($roles as $role) {
            if (method_exists($user, 'hasRole') && $user->hasRole($role)) {
                return true;
            }
            if ($role === 'admin' && AccessGuard::isAdmin($user)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Validate a requested ad-hoc host + port against the active policy,
     * rejecting loopback/link-local addresses and pinning DNS resolution.
     *
     * @param callable(string):list<string>|null $dnsResolver Optional resolver override for unit testing.
     * @return array{host:string,ip:string,port:int}
     */
    public function validateTarget(string $rawHost, int $port, ?array $policy = null, ?callable $dnsResolver = null): array
    {
        $p = $policy ?? $this->get();
        if (empty($p['enabled'])) {
            throw new InvalidArgumentException('Ad-hoc Quick Connect is disabled by administrator policy.');
        }

        $host = trim($rawHost);
        if (! TargetResolver::validHost($host)) {
            throw new InvalidArgumentException('Enter a valid IP address or hostname.');
        }

        $allowedPorts = array_map('intval', array_filter(preg_split('/[\s,;]+/', (string) ($p['allowed_ports'] ?? '22')) ?: []));
        if (! in_array($port, $allowedPorts, true)) {
            throw new InvalidArgumentException("TCP port {$port} is not permitted by ad-hoc policy (allowed: {$p['allowed_ports']}).");
        }

        $cidrs = array_values(array_filter(preg_split('/[\s,;]+/', (string) ($p['allowed_cidrs'] ?? '')) ?: []));
        if ($cidrs === []) {
            throw new InvalidArgumentException('No allowed CIDRs configured for ad-hoc Quick Connect. Configure them in WebSSH Settings.');
        }

        $ips = [];
        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            $ips = [$host];
        } elseif ($dnsResolver !== null) {
            $ips = array_values(array_filter((array) $dnsResolver($host), static fn ($ip): bool => is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP) !== false));
        } else {
            if (function_exists('dns_get_record')) {
                $recs = @dns_get_record($host, DNS_A | DNS_AAAA);
                if (is_array($recs)) {
                    foreach ($recs as $rec) {
                        if (! empty($rec['ip']) && is_string($rec['ip'])) {
                            $ips[] = $rec['ip'];
                        } elseif (! empty($rec['ipv6']) && is_string($rec['ipv6'])) {
                            $ips[] = $rec['ipv6'];
                        }
                    }
                }
            }
            if ($ips === []) {
                $resolved = @gethostbynamel($host);
                if (is_array($resolved)) {
                    $ips = $resolved;
                }
            }
        }

        if ($ips === []) {
            throw new InvalidArgumentException("Unable to resolve hostname '{$host}'.");
        }

        foreach ($ips as $ip) {
            if (self::isHardBlockedIp($ip)) {
                throw new InvalidArgumentException("Target IP {$ip} is blocked (loopback / link-local / metadata range).");
            }
            $matched = false;
            foreach ($cidrs as $cidr) {
                if (self::ipMatchesCidr($ip, $cidr)) {
                    $matched = true;
                    break;
                }
            }
            if (! $matched) {
                throw new InvalidArgumentException("Target IP {$ip} is outside the allowed ad-hoc CIDRs ({$p['allowed_cidrs']}).");
            }
        }

        return [
            'host' => $host,
            'ip' => $ips[0],
            'port' => $port,
        ];
    }

    public static function validCidr(string $cidr): bool
    {
        $parts = explode('/', $cidr, 2);
        if (count($parts) !== 2 || ! ctype_digit($parts[1])) {
            return false;
        }
        [$net, $prefix] = $parts;
        $bits = (int) $prefix;
        if (filter_var($net, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return $bits >= 0 && $bits <= 32;
        }
        if (filter_var($net, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            return $bits >= 0 && $bits <= 128;
        }

        return false;
    }

    public static function isHardBlockedIp(string $ip): bool
    {
        // Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1, ::ffff:7f00:1) so IPv4 blocks always apply.
        $bin = @inet_pton($ip);
        if ($bin !== false && strlen($bin) === 16 && substr($bin, 0, 12) === "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff") {
            $mappedV4 = @inet_ntop(substr($bin, 12, 4));
            if (is_string($mappedV4)) {
                return self::isHardBlockedIp($mappedV4);
            }
        }

        foreach (['127.0.0.0/8', '169.254.0.0/16', '0.0.0.0/8', '::1/128', '::/128', 'fe80::/10'] as $blocked) {
            if (self::ipMatchesCidr($ip, $blocked)) {
                return true;
            }
        }

        return false;
    }

    public static function ipMatchesCidr(string $ip, string $cidr): bool
    {
        $parts = explode('/', $cidr, 2);
        if (count($parts) !== 2 || ! ctype_digit($parts[1])) {
            return false;
        }
        $ipBin = @inet_pton($ip);
        $netBin = @inet_pton($parts[0]);
        if ($ipBin === false || $netBin === false || strlen($ipBin) !== strlen($netBin)) {
            return false;
        }
        $bits = (int) $parts[1];
        $maxBits = strlen($ipBin) * 8;
        if ($bits < 0 || $bits > $maxBits) {
            return false;
        }
        $fullBytes = intdiv($bits, 8);
        $remBits = $bits % 8;
        if ($fullBytes > 0 && substr($ipBin, 0, $fullBytes) !== substr($netBin, 0, $fullBytes)) {
            return false;
        }
        if ($remBits > 0) {
            $mask = (0xFF << (8 - $remBits)) & 0xFF;
            if ((ord($ipBin[$fullBytes]) & $mask) !== (ord($netBin[$fullBytes]) & $mask)) {
                return false;
            }
        }

        return true;
    }
}
