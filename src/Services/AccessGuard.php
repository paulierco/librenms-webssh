<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

/**
 * Strict access control for WebSSH.
 *
 * Read-only LibreNMS users must never gain SSH access merely because they can
 * view a device's graphs. Access defaults to admin-only unless explicitly
 * widened via WEBSSH_ALLOWED_ROLES or WEBSSH_ALLOWED_USERS.
 */
final class AccessGuard
{
    public static function isConfigured(): bool
    {
        return strlen((string) config('webssh.secret', '')) >= 32;
    }

    public static function canUse(?object $user): bool
    {
        if ($user === null || ! self::isConfigured()) {
            return false;
        }

        $username = strtolower(trim((string) ($user->username ?? '')));
        $allowedUsers = self::csvList((string) config('webssh.allowed_users', ''));
        if ($username !== '' && in_array($username, $allowedUsers, true)) {
            return true;
        }

        $allowedRoles = self::csvList((string) config('webssh.allowed_roles', 'admin'));
        if ($allowedRoles === []) {
            return false;
        }

        foreach ($allowedRoles as $role) {
            if (method_exists($user, 'hasRole') && $user->hasRole($role)) {
                return true;
            }
            if ($role === 'admin' && self::isAdmin($user)) {
                return true;
            }
        }

        return false;
    }

    /** Separate permission gate for multi-terminal Broadcast input. */
    public static function canBroadcast(?object $user): bool
    {
        if (! self::canUse($user) || ! (bool) config('webssh.allow_broadcast', true)) {
            return false;
        }
        $roles = self::csvList((string) config('webssh.broadcast_roles', ''));
        if ($roles === []) {
            return true;
        }
        foreach ($roles as $role) {
            if (method_exists($user, 'hasRole') && $user->hasRole($role)) {
                return true;
            }
            if ($role === 'admin' && self::isAdmin($user)) {
                return true;
            }
        }

        return false;
    }

    /** Separate permission gate for Bulk Command Runner (inherits WEBSSH_BROADCAST_ROLES if WEBSSH_BULK_ROLES is empty). */
    public static function canBulk(?object $user): bool
    {
        if (! self::canUse($user) || ! (bool) config('webssh.allow_bulk', true)) {
            return false;
        }
        $rolesRaw = trim((string) config('webssh.bulk_roles', ''));
        if ($rolesRaw === '') {
            $rolesRaw = trim((string) config('webssh.broadcast_roles', ''));
        }
        $roles = self::csvList($rolesRaw);
        if ($roles === []) {
            return true;
        }
        foreach ($roles as $role) {
            if (method_exists($user, 'hasRole') && $user->hasRole($role)) {
                return true;
            }
            if ($role === 'admin' && self::isAdmin($user)) {
                return true;
            }
        }

        return false;
    }

    /** True when the LibreNMS user is an administrator (can view all users' SSH audit logs). */
    public static function isAdmin(?object $user): bool
    {
        if ($user === null) {
            return false;
        }
        if (method_exists($user, 'hasRole') && $user->hasRole('admin')) {
            return true;
        }
        if (method_exists($user, 'isAdmin') && $user->isAdmin()) {
            return true;
        }
        if (method_exists($user, 'hasGlobalAdmin') && $user->hasGlobalAdmin()) {
            return true;
        }

        return isset($user->level) && (int) $user->level >= 10;
    }

    /** Admins may view any session/transcript; non-admin WebSSH users may view only their own. */
    public static function canViewSession(?object $user, array $record): bool
    {
        if (! self::canUse($user)) {
            return false;
        }
        if (self::isAdmin($user)) {
            return true;
        }

        $userId = (int) ($user->user_id ?? $user->id ?? 0);
        $recUid = (int) ($record['uid'] ?? 0);
        if ($userId > 0 && $recUid > 0) {
            return $userId === $recUid;
        }

        $username = strtolower(trim((string) ($user->username ?? '')));
        $recUser = strtolower(trim((string) ($record['user'] ?? '')));

        return $username !== '' && $username === $recUser;
    }

    /**
     * Check whether the requesting client IP is permitted by WEBSSH_ALLOWED_CLIENT_CIDRS.
     * Empty setting allows all IPs. Any malformed entry or invalid/empty client IP fails closed.
     */
    public static function clientIpAllowed(?string $ip): bool
    {
        $configured = config('webssh.allowed_client_cidrs', '');
        if ($configured === null) {
            return true;
        }
        if (! is_string($configured)) {
            return false;
        }
        $raw = trim($configured);
        if ($raw === '') {
            return true;
        }

        $entries = array_values(array_filter(
            preg_split('/[\s,;]+/', $raw) ?: [],
            static fn (string $token): bool => $token !== ''
        ));
        if ($entries === []) {
            return false;
        }

        foreach ($entries as $entry) {
            if (! JumpHostStore::validCidr($entry)) {
                return false;
            }
        }

        $cleanIp = trim((string) ($ip ?? ''));
        if ($cleanIp === '' || filter_var($cleanIp, FILTER_VALIDATE_IP) === false) {
            return false;
        }

        $ipBin = @inet_pton($cleanIp);
        foreach ($entries as $entry) {
            if (! str_contains($entry, '/')) {
                $entryBin = @inet_pton($entry);
                if ($ipBin !== false && $entryBin !== false && $ipBin === $entryBin) {
                    return true;
                }
                continue;
            }
            if (JumpHostStore::ipInCidr($cleanIp, $entry)) {
                return true;
            }
        }

        return false;
    }

    /** @return list<string> */
    private static function csvList(string $raw): array
    {
        $items = [];
        foreach (explode(',', $raw) as $part) {
            $clean = strtolower(trim($part));
            if ($clean !== '') {
                $items[] = $clean;
            }
        }

        return array_values(array_unique($items));
    }
}
