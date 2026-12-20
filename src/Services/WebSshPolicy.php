<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

/**
 * Central capability policy for LibreNMS WebSSH (Issues #7 & #12).
 *
 * Maps all 15 explicit abilities cleanly onto existing WEBSSH_* config flags
 * plus optional WEBSSH_ABILITY_ROLES JSON overrides, and resolves optional
 * per-role command allow/deny regex policies (WEBSSH_COMMAND_POLICIES).
 */
final class WebSshPolicy
{
    /** @var array<string, string> */
    public const ABILITIES = [
        'connect' => 'Open interactive SSH sessions',
        'connect.port_override' => 'Override SSH TCP port outside WEBSSH_ALLOWED_PORTS',
        'bulk' => 'Run Bulk Command Runner across multiple devices',
        'bulk.sensitive' => 'Include sensitive-group devices in Bulk Command Runner',
        'broadcast' => 'Broadcast keystrokes across multiple terminal panes',
        'adhoc' => 'Use Ad-hoc Quick Connect for non-LibreNMS targets',
        'sftp' => 'Use SFTP file browser, download, and upload',
        'watch' => 'Watch active SSH sessions (read-only)',
        'kill' => 'Force-disconnect active SSH sessions',
        'share.ro' => 'Create read-only collaborative session share links',
        'share.rw' => 'Create read-write collaborative session share links',
        'trust_hostkey' => 'Replace changed pinned SSH host keys globally',
        'templates.manage' => 'Create or delete shared team settings templates',
        'broker' => 'Use server-side brokered SSH credentials',
        'break_glass' => 'Use emergency break-glass bypass on sensitive device groups',
    ];

    public static function allows(?object $user, string $ability): bool
    {
        if ($user === null || ! AccessGuard::isConfigured()) {
            return false;
        }
        if (! isset(self::ABILITIES[$ability])) {
            return false;
        }

        $overrides = self::parseJsonMap((string) config('webssh.ability_roles', ''));
        if ($ability === 'break_glass' && ! (bool) config('webssh.allow_break_glass', false)) {
            return false;
        }
        if (array_key_exists($ability, $overrides)) {
            $spec = $overrides[$ability];
            if ($spec === false || $spec === 'none' || $spec === '') {
                return false;
            }
            if (! AccessGuard::canUse($user)) {
                return false;
            }
            $roles = is_array($spec) ? $spec : explode(',', (string) $spec);

            return self::userMatchesAnyRole($user, $roles);
        }

        return match ($ability) {
            'connect' => AccessGuard::canUse($user),
            'connect.port_override' => AccessGuard::canUse($user) && AccessGuard::isAdmin($user),
            'bulk' => AccessGuard::canBulk($user),
            'bulk.sensitive' => AccessGuard::canBulk($user) && AccessGuard::isAdmin($user),
            'broadcast' => AccessGuard::canBroadcast($user),
            'adhoc' => (function_exists('app') ? app(AdhocPolicyStore::class) : new AdhocPolicyStore())->canUser($user),
            'sftp' => AccessGuard::canUse($user),
            'watch' => AccessGuard::canUse($user) && AccessGuard::isAdmin($user),
            'kill' => AccessGuard::canUse($user) && AccessGuard::isAdmin($user),
            'share.ro' => AccessGuard::canUse($user),
            'share.rw' => AccessGuard::canUse($user) && (bool) config('webssh.allow_share_rw', false),
            'trust_hostkey' => AccessGuard::canUse($user) && AccessGuard::isAdmin($user),
            'templates.manage' => AccessGuard::canUse($user) && AccessGuard::isAdmin($user),
            'broker' => AccessGuard::canUse($user) && AccessGuard::isAdmin($user),
            'break_glass' => AccessGuard::canUse($user) && self::userMatchesAnyRole($user, explode(',', (string) config('webssh.break_glass_roles', 'admin'))),
            default => false,
        };
    }

    /**
     * Compact capability claim set embedded inside HMAC-signed SSH tickets
     * so librenms-webssh-proxy enforces abilities server-side too.
     *
     * @return array{sftp:bool,share_ro:bool,share_rw:bool,trust_hostkey:bool}
     */
    public static function ticketAbilities(?object $user): array
    {
        $hasCmdPolicy = self::commandPolicyFor($user) !== null;

        return [
            'sftp' => ! $hasCmdPolicy && self::allows($user, 'sftp'),
            'share_ro' => self::allows($user, 'share.ro'),
            'share_rw' => self::allows($user, 'share.rw'),
            'trust_hostkey' => self::allows($user, 'trust_hostkey'),
        ];
    }

    /**
     * Read-only matrix for display on the WebSSH Settings page.
     *
     * @return list<array{ability:string,label:string,allowed:bool,roles:string}>
     */
    public static function matrixForUser(?object $user): array
    {
        $overrides = self::parseJsonMap((string) config('webssh.ability_roles', ''));
        $rows = [];
        foreach (self::ABILITIES as $ability => $label) {
            if (array_key_exists($ability, $overrides)) {
                $val = $overrides[$ability];
                $roles = is_array($val) ? implode(', ', $val) : ((string) $val === '' ? 'disabled' : (string) $val);
            } else {
                $roles = match ($ability) {
                    'connect', 'sftp', 'share.ro' => (string) config('webssh.allowed_roles', 'admin'),
                    'bulk' => trim((string) config('webssh.bulk_roles', '')) !== ''
                        ? (string) config('webssh.bulk_roles', '')
                        : (trim((string) config('webssh.broadcast_roles', '')) !== '' ? (string) config('webssh.broadcast_roles', '') : 'WebSSH users'),
                    'broadcast' => trim((string) config('webssh.broadcast_roles', '')) !== ''
                        ? (string) config('webssh.broadcast_roles', '')
                        : 'WebSSH users',
                    'adhoc' => (static function (): string {
                        $pol = (function_exists('app') ? app(AdhocPolicyStore::class) : new AdhocPolicyStore())->get();

                        return ! empty($pol['enabled']) ? (string) ($pol['allowed_roles'] ?? 'admin') : 'disabled';
                    })(),
                    'share.rw' => config('webssh.allow_share_rw', false) ? 'WebSSH users' : 'disabled',
                    'break_glass' => config('webssh.allow_break_glass', false) ? (string) config('webssh.break_glass_roles', 'admin') : 'disabled',
                    default => 'admin',
                };
            }
            $rows[] = [
                'ability' => $ability,
                'label' => $label,
                'allowed' => self::allows($user, $ability),
                'roles' => $roles,
            ];
        }

        return $rows;
    }

    /**
     * Resolve optional proxy-enforced allow/deny regex policy for the user's role (Issue #12).
     * Admins are exempt unless an explicit "admin" key exists in WEBSSH_COMMAND_POLICIES.
     *
     * @return null|array{role:string,allow?:string,deny?:string}
     */
    public static function commandPolicyFor(?object $user): ?array
    {
        if ($user === null) {
            return null;
        }
        $policies = self::parseJsonMap((string) config('webssh.command_policies', ''));
        if ($policies === []) {
            return null;
        }

        foreach ($policies as $role => $rule) {
            if (! is_array($rule)) {
                continue;
            }
            $roleName = strtolower(trim((string) $role));
            if ($roleName === '' || ! self::userMatchesRole($user, $roleName)) {
                continue;
            }
            $out = ['role' => $roleName];
            foreach (['allow', 'deny'] as $kind) {
                $pat = isset($rule[$kind]) && is_string($rule[$kind]) ? trim($rule[$kind]) : '';
                if ($pat !== '' && strlen($pat) <= 256 && @preg_match('/'.$pat.'/i', '') !== false) {
                    $out[$kind] = $pat;
                }
            }
            if (isset($out['allow']) || isset($out['deny'])) {
                return $out;
            }
        }

        return null;
    }

    /** @param list<mixed> $roles */
    private static function userMatchesAnyRole(object $user, array $roles): bool
    {
        foreach ($roles as $r) {
            $clean = strtolower(trim((string) $r));
            if ($clean !== '' && self::userMatchesRole($user, $clean)) {
                return true;
            }
        }

        return false;
    }

    private static function userMatchesRole(object $user, string $role): bool
    {
        if ($role === '*') {
            return true;
        }
        if (method_exists($user, 'hasRole') && $user->hasRole($role)) {
            return true;
        }
        if ($role === 'admin' && AccessGuard::isAdmin($user)) {
            return true;
        }

        return false;
    }

    /** @return array<string, mixed> */
    private static function parseJsonMap(string $raw): array
    {
        $trimmed = trim($raw);
        if ($trimmed === '') {
            return [];
        }
        $decoded = json_decode($trimmed, true);

        return is_array($decoded) ? $decoded : [];
    }
}
