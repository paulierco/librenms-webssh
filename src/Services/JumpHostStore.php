<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

use App\Models\User;
use App\Models\UserPref;
use InvalidArgumentException;

/**
 * Manages admin-configured (WEBSSH_JUMP_HOSTS) and per-user saved SSH jump hosts
 * (ProxyJump / bastion servers) stored in LibreNMS users_prefs.
 */
final class JumpHostStore
{
    public const PREF_KEY = 'webssh.jumps';
    public const MAX_USER_JUMPS = 10;

    /** @var (callable(string):list<string>)|null */
    private static $dnsResolverOverride = null;

    /** @param (callable(string):list<string>)|null $resolver */
    public static function setDnsResolver(?callable $resolver): void
    {
        self::$dnsResolverOverride = $resolver;
    }

    /**
     * Resolve a hostname to IPv4/IPv6 addresses (honoring optional test resolver override).
     *
     * @param (callable(string):list<string>)|null $dnsResolver
     * @return list<string>
     */
    public static function resolveHostIps(string $host, ?callable $dnsResolver = null): array
    {
        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            return [$host];
        }
        $resolver = $dnsResolver ?? self::$dnsResolverOverride;
        if ($resolver !== null) {
            return array_values(array_filter(
                (array) $resolver($host),
                static fn ($ip): bool => is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP) !== false
            ));
        }

        $ips = [];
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

        return array_values(array_unique(array_filter(
            $ips,
            static fn ($ip): bool => is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP) !== false
        )));
    }

    /** @return array{id:string,name:string,host:string,port:int,username:string,saved_key_id:string,auto_subnets:string,scope:string} */
    public static function validate(array $input, string $scope = 'user', bool $checkNetwork = true): array
    {
        $name = trim((string) ($input['name'] ?? ''));
        $host = trim((string) ($input['host'] ?? ''));
        $port = (int) ($input['port'] ?? 22);
        $username = trim((string) ($input['username'] ?? ''));
        $savedKeyId = trim((string) ($input['saved_key_id'] ?? ''));
        $rawSubnets = trim((string) ($input['auto_subnets'] ?? ''));

        if ($name === '' || strlen($name) > 64 || preg_match('/[\x00-\x1f\x7f]/', $name)) {
            throw new InvalidArgumentException('Jump host name must be 1–64 printable characters.');
        }
        if (! TargetResolver::validHost($host)) {
            throw new InvalidArgumentException('Jump host must be a valid IP address or hostname.');
        }
        if ($port < 1 || $port > 65535) {
            throw new InvalidArgumentException('Jump host port must be between 1 and 65535.');
        }
        if ($scope === 'user' && $checkNetwork) {
            self::assertUserJumpTargetSafe($host, $port);
        }
        if (strlen($username) > 128 || preg_match('/[\x00-\x1f\x7f]/', $username)) {
            throw new InvalidArgumentException('Invalid default jump username.');
        }
        if ($savedKeyId !== '' && ! preg_match('/\A[a-f0-9]{12,24}\z/', $savedKeyId)) {
            $savedKeyId = '';
        }

        $cleanCidrs = [];
        if ($rawSubnets !== '') {
            foreach (preg_split('/[\s,;]+/', $rawSubnets) ?: [] as $cidr) {
                $cidr = trim($cidr);
                if ($cidr === '') {
                    continue;
                }
                if (! self::validCidr($cidr)) {
                    throw new InvalidArgumentException('Invalid auto-jump subnet CIDR: '.$cidr);
                }
                $cleanCidrs[] = $cidr;
            }
        }
        $autoSubnets = implode(', ', array_slice(array_values(array_unique($cleanCidrs)), 0, 16));

        $id = (string) ($input['id'] ?? '');
        if ($scope === 'user' && ! preg_match('/\Auser:[a-f0-9]{12,24}\z/', $id)) {
            $id = 'user:'.bin2hex(random_bytes(8));
        }

        return [
            'id' => $id,
            'name' => $name,
            'host' => $host,
            'port' => $port,
            'username' => $username,
            'saved_key_id' => $scope === 'user' ? $savedKeyId : '',
            'auto_subnets' => $autoSubnets,
            'scope' => $scope,
        ];
    }

    /**
     * Guard user-defined jump hosts against SSRF (loopback/link-local/cloud metadata),
     * unauthorized ports, DNS rebinding, and optional WEBSSH_JUMP_ALLOWED_CIDRS allowlist.
     * Refuses unresolvable hosts and returns the validated pinned IP to embed in the ticket.
     *
     * @param callable(string):list<string>|null $dnsResolver Optional resolver override for unit tests.
     */
    public static function assertUserJumpTargetSafe(string $host, int $port, ?callable $dnsResolver = null): string
    {
        // Enforce WEBSSH_ALLOWED_PORTS for user-defined jump hosts.
        $allowedPortsRaw = function_exists('config') ? (string) config('webssh.allowed_ports', '22') : '22';
        $allowedPorts = array_values(array_filter(array_map('intval', preg_split('/[\s,;]+/', trim($allowedPortsRaw)) ?: [])));
        if ($allowedPorts !== [] && ! in_array($port, $allowedPorts, true)) {
            throw new InvalidArgumentException("Jump host TCP port {$port} is not permitted by WEBSSH_ALLOWED_PORTS.");
        }

        if (strtolower($host) === 'localhost' || str_ends_with(strtolower($host), '.localhost')) {
            throw new InvalidArgumentException('Loopback jump host addresses are blocked.');
        }

        $ips = self::resolveHostIps($host, $dnsResolver);
        if ($ips === []) {
            throw new InvalidArgumentException("Jump host '{$host}' could not be resolved to an IP address.");
        }

        $cidrsRaw = function_exists('config') ? trim((string) config('webssh.jump_allowed_cidrs', '')) : '';
        $cidrs = $cidrsRaw !== '' ? array_values(array_filter(preg_split('/[\s,;]+/', $cidrsRaw) ?: [])) : [];

        foreach ($ips as $ip) {
            if (AdhocPolicyStore::isHardBlockedIp($ip)) {
                throw new InvalidArgumentException("Jump host IP {$ip} is blocked (loopback / link-local / metadata range).");
            }
            if ($cidrs !== []) {
                $ok = false;
                foreach ($cidrs as $cidr) {
                    if (AdhocPolicyStore::ipMatchesCidr($ip, $cidr)) {
                        $ok = true;
                        break;
                    }
                }
                if (! $ok) {
                    throw new InvalidArgumentException("Jump host IP {$ip} is outside WEBSSH_JUMP_ALLOWED_CIDRS.");
                }
            }
        }

        return $ips[0];
    }

    public static function validCidr(string $cidr): bool
    {
        if (! str_contains($cidr, '/')) {
            return filter_var($cidr, FILTER_VALIDATE_IP) !== false;
        }
        [$net, $prefix] = explode('/', $cidr, 2);
        if (! is_numeric($prefix) || ! ctype_digit($prefix)) {
            return false;
        }
        $bits = (int) $prefix;
        if (filter_var($net, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return $bits >= 0 && $bits <= 32;
        }
        if (filter_var($net, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            return $bits >= 0 && $bits <= 128;
        }

        return false;
    }

    public static function ipInCidr(string $ip, string $cidr): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return false;
        }
        if (! str_contains($cidr, '/')) {
            return strtolower($ip) === strtolower($cidr);
        }
        [$net, $prefixStr] = explode('/', $cidr, 2);
        $ipBin = @inet_pton($ip);
        $netBin = @inet_pton($net);
        if ($ipBin === false || $netBin === false || strlen($ipBin) !== strlen($netBin)) {
            return false;
        }
        $prefix = (int) $prefixStr;
        $fullBytes = intdiv($prefix, 8);
        $remBits = $prefix % 8;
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

    /**
     * Find the first jump host whose auto_subnets CIDR list matches the target IP.
     *
     * @param list<array{id:string,auto_subnets?:string}> $jumpHosts
     */
    public static function matchAutoJump(array $jumpHosts, string $targetIp): ?string
    {
        if (filter_var($targetIp, FILTER_VALIDATE_IP) === false) {
            return null;
        }
        foreach ($jumpHosts as $jh) {
            $list = trim((string) ($jh['auto_subnets'] ?? ''));
            if ($list === '') {
                continue;
            }
            foreach (preg_split('/[\s,;]+/', $list) ?: [] as $cidr) {
                if ($cidr !== '' && self::ipInCidr($targetIp, $cidr)) {
                    return (string) $jh['id'];
                }
            }
        }

        return null;
    }

    /**
     * Global admin-configured jump hosts from WEBSSH_JUMP_HOSTS JSON.
     *
     * @return list<array{id:string,name:string,host:string,port:int,username:string,saved_key_id:string,auto_subnets:string,scope:string}>
     */
    public function globalHosts(): array
    {
        $raw = trim((string) config('webssh.jump_hosts', '{}'));
        if ($raw === '') {
            return [];
        }
        $decoded = json_decode($raw, true);
        if (! is_array($decoded)) {
            return [];
        }

        $out = [];
        foreach ($decoded as $key => $entry) {
            if (! is_string($key) || ! preg_match('/\A[a-z0-9_-]{1,32}\z/i', $key) || ! is_array($entry)) {
                continue;
            }
            try {
                $out[] = self::validate([
                    'id' => 'global:'.$key,
                    'name' => $entry['name'] ?? $key,
                    'host' => $entry['host'] ?? '',
                    'port' => $entry['port'] ?? 22,
                    'username' => $entry['username'] ?? '',
                    'auto_subnets' => $entry['auto_subnets'] ?? '',
                ], 'global');
            } catch (InvalidArgumentException) {
                continue;
            }
        }

        return $out;
    }

    /**
     * Per-user saved jump hosts from LibreNMS users_prefs.
     *
     * @return list<array{id:string,name:string,host:string,port:int,username:string,saved_key_id:string,auto_subnets:string,scope:string}>
     */
    public function userHosts(?User $user): array
    {
        if ($user === null || ! config('webssh.allow_user_jump_hosts', false) || ! class_exists(UserPref::class)) {
            return [];
        }
        $stored = UserPref::getPref($user, self::PREF_KEY);
        if (! is_array($stored)) {
            return [];
        }
        $out = [];
        foreach ($stored as $item) {
            if (! is_array($item)) {
                continue;
            }
            try {
                $out[] = self::validate($item, 'user', false);
            } catch (InvalidArgumentException) {
                continue;
            }
        }

        return array_slice($out, 0, self::MAX_USER_JUMPS);
    }

    /** @return list<array{id:string,name:string,host:string,port:int,username:string,scope:string}> */
    public function allForUser(?User $user): array
    {
        return array_merge($this->globalHosts(), $this->userHosts($user));
    }

    /** @return null|array{id:string,name:string,host:string,port:int,username:string,scope:string} */
    public function findForUser(?User $user, string $id): ?array
    {
        foreach ($this->allForUser($user) as $entry) {
            if ($entry['id'] === $id) {
                return $entry;
            }
        }

        return null;
    }

    /** @return array{id:string,name:string,host:string,port:int,username:string,saved_key_id:string,auto_subnets:string,scope:string} */
    public function store(User $user, array $input): array
    {
        if (! config('webssh.allow_user_jump_hosts', false)) {
            throw new InvalidArgumentException('User-saved jump hosts are disabled by the administrator.');
        }
        $existing = $this->userHosts($user);
        $clean = self::validate($input, 'user');
        $updated = false;
        foreach ($existing as $idx => $item) {
            if ($item['id'] === $clean['id']) {
                $existing[$idx] = $clean;
                $updated = true;
                break;
            }
        }
        if (! $updated) {
            if (count($existing) >= self::MAX_USER_JUMPS) {
                throw new InvalidArgumentException('Maximum of '.self::MAX_USER_JUMPS.' saved jump hosts reached.');
            }
            $existing[] = $clean;
        }
        UserPref::setPref($user, self::PREF_KEY, $existing);

        return $clean;
    }

    public function delete(User $user, string $id): bool
    {
        $existing = $this->userHosts($user);
        $filtered = array_values(array_filter($existing, static fn (array $j): bool => $j['id'] !== $id));
        if (count($filtered) === count($existing)) {
            return false;
        }
        UserPref::setPref($user, self::PREF_KEY, $filtered);

        return true;
    }
}
