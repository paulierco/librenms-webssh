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

    /** @return array{id:string,name:string,host:string,port:int,username:string,scope:string} */
    public static function validate(array $input, string $scope = 'user'): array
    {
        $name = trim((string) ($input['name'] ?? ''));
        $host = trim((string) ($input['host'] ?? ''));
        $port = (int) ($input['port'] ?? 22);
        $username = trim((string) ($input['username'] ?? ''));

        if ($name === '' || strlen($name) > 64 || preg_match('/[\x00-\x1f\x7f]/', $name)) {
            throw new InvalidArgumentException('Jump host name must be 1–64 printable characters.');
        }
        if (! TargetResolver::validHost($host)) {
            throw new InvalidArgumentException('Jump host must be a valid IP address or hostname.');
        }
        if ($port < 1 || $port > 65535) {
            throw new InvalidArgumentException('Jump host port must be between 1 and 65535.');
        }
        if (strlen($username) > 128 || preg_match('/[\x00-\x1f\x7f]/', $username)) {
            throw new InvalidArgumentException('Invalid default jump username.');
        }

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
            'scope' => $scope,
        ];
    }

    /**
     * Global admin-configured jump hosts from WEBSSH_JUMP_HOSTS JSON.
     *
     * @return list<array{id:string,name:string,host:string,port:int,username:string,scope:string}>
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
     * @return list<array{id:string,name:string,host:string,port:int,username:string,scope:string}>
     */
    public function userHosts(?User $user): array
    {
        if ($user === null || ! config('webssh.allow_user_jump_hosts', true) || ! class_exists(UserPref::class)) {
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
                $out[] = self::validate($item, 'user');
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

    /** @return array{id:string,name:string,host:string,port:int,username:string,scope:string} */
    public function store(User $user, array $input): array
    {
        if (! config('webssh.allow_user_jump_hosts', true)) {
            throw new InvalidArgumentException('User-saved jump hosts are disabled by the administrator.');
        }
        $existing = $this->userHosts($user);
        if (count($existing) >= self::MAX_USER_JUMPS) {
            throw new InvalidArgumentException('Maximum of '.self::MAX_USER_JUMPS.' saved jump hosts reached.');
        }
        $clean = self::validate($input, 'user');
        $existing[] = $clean;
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
