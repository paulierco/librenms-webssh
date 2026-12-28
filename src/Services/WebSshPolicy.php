<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

use Illuminate\Support\Facades\Log;
use Throwable;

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

        $parsed = self::inspectAbilityRoles();
        if (! $parsed['valid']) {
            return false;
        }

        // Global off switches ALWAYS take precedence over WEBSSH_ABILITY_ROLES overrides.
        if ($ability === 'break_glass' && ! (bool) config('webssh.allow_break_glass', false)) {
            return false;
        }
        if (($ability === 'bulk' || $ability === 'bulk.sensitive') && ! (bool) config('webssh.allow_bulk', true)) {
            return false;
        }
        if ($ability === 'bulk.sensitive' && ! self::allows($user, 'bulk')) {
            return false;
        }
        if ($ability === 'broadcast' && ! (bool) config('webssh.allow_broadcast', true)) {
            return false;
        }
        if ($ability === 'share.rw' && ! (bool) config('webssh.allow_share_rw', false)) {
            return false;
        }
        if ($ability === 'adhoc') {
            $adhocPol = (function_exists('app') ? app(AdhocPolicyStore::class) : new AdhocPolicyStore())->get();
            if (empty($adhocPol['enabled'])) {
                return false;
            }
        }

        $overrides = $parsed['overrides'];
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
     * Parse and validate WEBSSH_ABILITY_ROLES.
     * Non-empty malformed values fail CLOSED (valid=false -> every ability denied).
     *
     * @return array{valid:bool,overrides:array<string,mixed>,error:?string,unknown:list<string>}
     */
    public static function inspectAbilityRoles(?string $raw = null): array
    {
        $val = $raw !== null ? $raw : (string) config('webssh.ability_roles', '');
        $trimmed = trim($val);
        if ($trimmed === '') {
            return ['valid' => true, 'overrides' => [], 'error' => null, 'unknown' => []];
        }
        $decoded = json_decode($trimmed, true);
        $isJsonObject = json_last_error() === JSON_ERROR_NONE
            && is_array($decoded)
            && str_starts_with($trimmed, '{')
            && str_ends_with($trimmed, '}');
        if (! $isJsonObject) {
            $errMsg = 'WEBSSH_ABILITY_ROLES is not a valid JSON object; all WebSSH abilities are denied (fail-closed).';
            try {
                if (class_exists(Log::class)) {
                    Log::error('[WebSSH] '.$errMsg, ['json_error' => json_last_error_msg()]);
                }
            } catch (Throwable) {
            }

            return ['valid' => false, 'overrides' => [], 'error' => $errMsg, 'unknown' => []];
        }

        $unknown = [];
        foreach (array_keys($decoded) as $k) {
            $keyStr = (string) $k;
            if (! isset(self::ABILITIES[$keyStr])) {
                $unknown[] = $keyStr;
            }
        }

        return ['valid' => true, 'overrides' => $decoded, 'error' => null, 'unknown' => $unknown];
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
        $parsed = self::inspectAbilityRoles();
        $overrides = $parsed['valid'] ? $parsed['overrides'] : [];
        $rows = [];
        foreach (self::ABILITIES as $ability => $label) {
            if (! $parsed['valid']) {
                $roles = 'invalid config (fail-closed)';
            } elseif (array_key_exists($ability, $overrides)) {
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

    /**
     * Strictly validate a regex using an allowlist so PHP PCRE and JS RegExp have identical semantics.
     * Permits ONLY escapes \b \B \d \D \s \S \w \W and escaped ASCII punctuation, and ONLY groups
     * "(", "(?:", "(?=", "(?!". Rejects POSIX classes, possessive quantifiers, atomic groups, etc.
     */
    public static function isValidCrossEngineRegex(string $pattern): bool
    {
        $len = strlen($pattern);
        if ($len === 0 || $len > 256) {
            return false;
        }
        $allowedEscapes = ['b', 'B', 'd', 'D', 's', 'S', 'w', 'W'];
        $inClass = false;
        $classFirst = false;
        $prevWasQuantifier = false;

        for ($i = 0; $i < $len; $i++) {
            $ch = $pattern[$i];
            $ord = ord($ch);
            if ($ord < 0x20 || $ord === 0x7F) {
                return false;
            }

            if ($inClass) {
                if ($ch === '\\') {
                    if ($i + 1 >= $len) {
                        return false;
                    }
                    $next = $pattern[++$i];
                    if (! in_array($next, $allowedEscapes, true) && ! self::isAsciiPunct($next)) {
                        return false;
                    }
                    $classFirst = false;
                    continue;
                }
                // Reject POSIX bracket expressions ([:space:], [.ch.], [=a=]) inside character classes.
                if ($ch === '[' && $i + 1 < $len && in_array($pattern[$i + 1], [':', '.', '='], true)) {
                    return false;
                }
                if ($ch === ']' && ! $classFirst) {
                    $inClass = false;
                    $prevWasQuantifier = false;
                    continue;
                }
                $classFirst = false;
                continue;
            }

            if ($ch === '\\') {
                if ($i + 1 >= $len) {
                    return false;
                }
                $next = $pattern[++$i];
                if (! in_array($next, $allowedEscapes, true) && ! self::isAsciiPunct($next)) {
                    return false;
                }
                $prevWasQuantifier = false;
                continue;
            }

            if ($ch === '[') {
                $inClass = true;
                $classFirst = true;
                if ($i + 1 < $len && $pattern[$i + 1] === '^') {
                    $i++;
                }
                $prevWasQuantifier = false;
                continue;
            }

            if ($ch === '(') {
                if ($i + 1 < $len && $pattern[$i + 1] === '?') {
                    if ($i + 2 >= $len) {
                        return false;
                    }
                    $prefix = $pattern[$i + 1].$pattern[$i + 2];
                    if (! in_array($prefix, ['?:', '?=', '?!'], true)) {
                        return false;
                    }
                    $i += 2;
                }
                $prevWasQuantifier = false;
                continue;
            }

            // Reject possessive quantifiers (*+, ++, ?+, {m,n}+).
            if ($ch === '+' && $prevWasQuantifier) {
                return false;
            }

            if ($ch === '*' || $ch === '+' || $ch === '?') {
                $prevWasQuantifier = true;
            } elseif ($ch === '}') {
                $prevWasQuantifier = true;
            } else {
                $prevWasQuantifier = false;
            }
        }

        if ($inClass) {
            return false;
        }

        $safe = str_replace('~', '\~', $pattern);

        return @preg_match('~'.$safe.'~i', '') !== false;
    }

    private static function isAsciiPunct(string $ch): bool
    {
        if (strlen($ch) !== 1) {
            return false;
        }
        $o = ord($ch);

        return ($o >= 0x21 && $o <= 0x2F)
            || ($o >= 0x3A && $o <= 0x40)
            || ($o >= 0x5B && $o <= 0x60)
            || ($o >= 0x7B && $o <= 0x7E);
    }

    /**
     * Evaluate a command (or multi-line block) against a resolved policy (used by Bulk Runner).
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

        $role = (string) ($policy['role'] ?? 'policy');
        $norm = str_replace("\r\n", "\n", $command);

        // Reject control characters (0x00-0x1F except \n, and 0x7F) before trimming.
        if (preg_match('/[\x00-\x09\x0b-\x1f\x7f]/', $norm) === 1) {
            return ['allowed' => false, 'reason' => 'control characters are not permitted under role "'.$role.'"'];
        }
        if (str_contains($norm, '?')) {
            return ['allowed' => false, 'reason' => '"?" is not permitted under role "'.$role.'"'];
        }
        if (preg_match('/[;&`]|\|\||\$\(/', $norm) === 1) {
            return ['allowed' => false, 'reason' => 'command chaining or substitution is not permitted under role "'.$role.'"'];
        }

        if (trim($norm) === '') {
            return ['allowed' => true];
        }

        $hasAllow = isset($policy['allow']) && $policy['allow'] !== '';
        $hasDeny = isset($policy['deny']) && $policy['deny'] !== '';
        $safePipeFilterRe = '/\A(?:include|inc|i|exclude|exc|e|begin|beg|b|section|count|match|except|grep|egrep|head|tail|wc|no-more)(?:\s|\z)/i';

        foreach (explode("\n", $norm) as $rawLine) {
            $line = trim($rawLine);
            if ($line === '') {
                continue;
            }
            if ($hasDeny) {
                $safeDeny = str_replace('~', '\~', $policy['deny']);
                $m = @preg_match('~'.$safeDeny.'~i', $line);
                if ($m === false || $m === 1) {
                    return ['allowed' => false, 'reason' => 'matches deny rule for role "'.$role.'"'];
                }
            }
            if ($hasAllow) {
                if (preg_match('/[>\[\]{}]/', $line) === 1) {
                    return ['allowed' => false, 'reason' => 'redirection or command substitution characters (>, [, ], {, }) are not permitted under allow rule for role "'.$role.'"'];
                }
                if (str_contains($line, '|')) {
                    $segments = explode('|', $line);
                    for ($i = 1, $n = count($segments); $i < $n; $i++) {
                        $seg = trim($segments[$i]);
                        if ($seg === '' || preg_match($safePipeFilterRe, $seg) !== 1) {
                            return ['allowed' => false, 'reason' => 'pipe segment is not an allowed output filter for role "'.$role.'"'];
                        }
                    }
                }
                $safeAllow = str_replace('~', '\~', $policy['allow']);
                $m = @preg_match('~'.$safeAllow.'~i', $line);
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
}
