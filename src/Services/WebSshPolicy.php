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
            default => AccessGuard::canUse($user) && self::userMatchesAnyRole($user, explode(',', (string) config('webssh.break_glass_roles', 'admin'))),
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
     * Resolve optional accident-prevention command allow/deny regex guardrail for the user's role.
     * Note: proxy-side command filtering is an accident-prevention guardrail, NOT a security
     * boundary — enforce authoritative command authorization via device-side TACACS+/RBAC.
     *
     * Fails CLOSED (`['role' => ..., 'invalid' => true, 'error' => ...]`) if a configured
     * policy pattern is invalid or uses PCRE-only syntax unsupported by JavaScript RegExp.
     *
     * @return null|array{role:string,allow?:string,deny?:string,invalid?:bool,error?:string}
     */
    public static function commandPolicyFor(?object $user): ?array
    {
        if ($user === null) {
            return null;
        }
        $raw = trim((string) config('webssh.command_policies', ''));
        if ($raw === '') {
            return null;
        }
        $decoded = json_decode($raw, true);
        if (! is_array($decoded)) {
            return ['role' => 'config', 'invalid' => true, 'error' => 'WEBSSH_COMMAND_POLICIES is not valid JSON.'];
        }

        foreach ($decoded as $role => $rule) {
            $roleName = strtolower(trim((string) $role));
            if ($roleName === '' || ! self::userMatchesRole($user, $roleName)) {
                continue;
            }
            if (! is_array($rule)) {
                return ['role' => $roleName, 'invalid' => true, 'error' => 'Invalid command policy definition for role '.$roleName.'.'];
            }
            $out = ['role' => $roleName];
            $sawPattern = false;
            foreach (['allow', 'deny'] as $kind) {
                if (! array_key_exists($kind, $rule)) {
                    continue;
                }
                if (! is_string($rule[$kind])) {
                    return ['role' => $roleName, 'invalid' => true, 'error' => "Command policy '{$kind}' for role {$roleName} must be a string."];
                }
                $pat = trim($rule[$kind]);
                if ($pat === '') {
                    continue;
                }
                $sawPattern = true;
                if (strlen($pat) > 256 || ! self::isValidCrossEngineRegex($pat)) {
                    return ['role' => $roleName, 'invalid' => true, 'error' => "Invalid or non-JS-compatible command policy regex '{$kind}' for role {$roleName}."];
                }
                $out[$kind] = $pat;
            }
            if ($sawPattern) {
                return $out;
            }
        }

        return null;
    }

    /** Validate a regex using a ~ delimiter and reject PCRE-only inline flags like (?i) that fail in JS RegExp. */
    public static function isValidCrossEngineRegex(string $pattern): bool
    {
        if ($pattern === '' || strlen($pattern) > 256) {
            return false;
        }
        // Reject PCRE-only inline modifiers (?i), (?m), (?s), (?x), (?U), possessive quantifiers, and lookbehind quirks unsupported in JS.
        if (preg_match('/\(\?[imsxUuJ-]+[:)]/', $pattern) === 1) {
            return false;
        }
        $safe = str_replace('~', '\~', $pattern);

        return @preg_match('~'.$safe.'~i', '') !== false;
    }

    /**
     * Evaluate a single command line (or multi-line block) against a resolved policy (used by Bulk Runner).
     * Fails closed whenever the policy is flagged invalid.
     *
     * @param null|array{role:string,allow?:string,deny?:string,invalid?:bool,error?:string} $policy
     * @return array{allowed:bool,reason?:string}
     */
    public static function evaluateCommand(string $command, ?array $policy): array
    {
        if ($policy === null) {
            return ['allowed' => true];
        }
        if (! empty($policy['invalid'])) {
            return ['allowed' => false, 'reason' => (string) ($policy['error'] ?? 'Invalid command policy (fail-closed).')];
        }
        $cmd = trim($command);
        if ($cmd === '') {
            return ['allowed' => true];
        }
        $role = (string) ($policy['role'] ?? 'policy');
        $hasAllow = isset($policy['allow']) && $policy['allow'] !== '';
        $hasDeny = isset($policy['deny']) && $policy['deny'] !== '';

        if ($hasAllow && preg_match('/`|\$\(/', $cmd) === 1) {
            return ['allowed' => false, 'reason' => 'command substitution is not permitted for role "'.$role.'"'];
        }
        if ($hasDeny) {
            $safeDeny = str_replace('~', '\~', $policy['deny']);
            $m = @preg_match('~'.$safeDeny.'~i', $cmd);
            if ($m === false || $m === 1) {
                return ['allowed' => false, 'reason' => 'matches deny rule for role "'.$role.'"'];
            }
        }

        $segments = preg_split('/(?:\r?\n|;|&&|\|\|)/', $cmd) ?: [];
        foreach ($segments as $rawSeg) {
            $seg = trim($rawSeg);
            if ($seg === '') {
                continue;
            }
            if ($hasDeny) {
                $safeDeny = str_replace('~', '\~', $policy['deny']);
                $m = @preg_match('~'.$safeDeny.'~i', $seg);
                if ($m === false || $m === 1) {
                    return ['allowed' => false, 'reason' => 'matches deny rule for role "'.$role.'"'];
                }
            }
            if ($hasAllow) {
                $safeAllow = str_replace('~', '\~', $policy['allow']);
                $m = @preg_match('~'.$safeAllow.'~i', $seg);
                if ($m !== 1) {
                    return ['allowed' => false, 'reason' => 'not permitted by allow rule for role "'.$role.'"'];
                }
            }
        }

        return ['allowed' => true];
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
