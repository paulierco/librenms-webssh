<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

use App\Models\Device;
use App\Models\User;
use App\Models\UserPref;
use InvalidArgumentException;
use Throwable;

/**
 * Per-user WebSSH terminal preferences and custom Quick Commands stored in
 * LibreNMS's existing users_prefs table (zero extra database migrations).
 */
final class UserPreferences
{
    public const SETTINGS_KEY = 'webssh.settings';
    public const SNIPPETS_KEY = 'webssh.snippets';
    public const OS_USERNAMES_KEY = 'webssh.os_usernames';
    public const MAX_SNIPPETS = 40;
    public const MAX_OS_USERNAMES = 30;

    public const THEMES = [
        'tokyo-night' => 'Tokyo Night (Dark)',
        'iterm2-dark' => 'iTerm2 Dark',
        'classic-black' => 'Classic Black',
        'solarized-dark' => 'Solarized Dark',
        'light' => 'Light',
    ];

    public const OS_GROUPS = [
        'all' => 'All devices',
        'routeros' => 'MikroTik RouterOS',
        'aos' => 'Alcatel-Lucent OmniSwitch',
        'ios' => 'Cisco IOS / NX-OS',
        'junos' => 'Juniper Junos',
        'linux' => 'Linux / Unix',
    ];

    /** @return array{default_username:string,font_size:int,theme:string,copy_on_select:bool} */
    public static function defaults(): array
    {
        return [
            'default_username' => '',
            'font_size' => 13,
            'theme' => 'tokyo-night',
            'copy_on_select' => true,
        ];
    }

    /** @return array{default_username:string,font_size:int,theme:string,copy_on_select:bool} */
    public static function normalizeSettings(array $input): array
    {
        $defaults = self::defaults();
        $user = trim((string) ($input['default_username'] ?? ''));
        if (strlen($user) > 128 || preg_match('/[\x00-\x1f\x7f]/', $user)) {
            $user = '';
        }
        $font = (int) ($input['font_size'] ?? $defaults['font_size']);
        $font = max(10, min(22, $font));

        $theme = (string) ($input['theme'] ?? $defaults['theme']);
        if (! isset(self::THEMES[$theme])) {
            $theme = $defaults['theme'];
        }

        $copy = array_key_exists('copy_on_select', $input)
            ? filter_var($input['copy_on_select'], FILTER_VALIDATE_BOOLEAN)
            : $defaults['copy_on_select'];

        return [
            'default_username' => $user,
            'font_size' => $font,
            'theme' => $theme,
            'copy_on_select' => $copy,
        ];
    }

    /**
     * @return array{id:string,label:string,command:string,os:string}
     */
    public static function validateSnippet(array $input): array
    {
        $label = trim((string) ($input['label'] ?? ''));
        $command = str_replace(["\r\n", "\r"], "\n", trim((string) ($input['command'] ?? '')));
        $os = strtolower(trim((string) ($input['os'] ?? 'all')));

        if ($label === '' || strlen($label) > 64 || preg_match('/[\x00-\x1f\x7f]/', $label)) {
            throw new InvalidArgumentException('Label must be 1–64 printable characters.');
        }
        $lines = explode("\n", $command);
        if ($command === '' || strlen($command) > 1024 || count($lines) > 10 || preg_match('/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/', $command)) {
            throw new InvalidArgumentException('Command must be 1–1024 printable characters (max 10 lines).');
        }
        if ($os === '' || ! preg_match('/\A[a-z0-9][a-z0-9._-]{0,63}\z/', $os)) {
            $os = 'all';
        }

        $id = (string) ($input['id'] ?? '');
        if (! preg_match('/\A[a-f0-9]{12,24}\z/', $id)) {
            $id = bin2hex(random_bytes(8));
        }

        return [
            'id' => $id,
            'label' => $label,
            'command' => $command,
            'os' => $os,
        ];
    }

    /**
     * Filter a user's custom snippets for a given LibreNMS device OS.
     *
     * @param list<array{id:string,label:string,command:string,os:string}> $snippets
     * @return list<array{id:string,label:string,command:string,os:string}>
     */
    public static function snippetsForOs(array $snippets, ?string $deviceOs): array
    {
        $os = strtolower(trim((string) $deviceOs));
        $matched = [];
        foreach ($snippets as $snip) {
            $group = strtolower(trim((string) ($snip['os'] ?? 'all')));
            if ($group === 'all') {
                $matched[] = $snip;
                continue;
            }
            if ($os !== '' && $group === $os) {
                $matched[] = $snip;
                continue;
            }
            if (self::osMatchesFamily($group, $os)) {
                $matched[] = $snip;
            }
        }

        return $matched;
    }

    public static function osMatchesFamily(string $group, string $deviceOs): bool
    {
        return match ($group) {
            'routeros' => str_contains($deviceOs, 'routeros') || str_contains($deviceOs, 'mikrotik'),
            'aos' => str_starts_with($deviceOs, 'aos') || str_contains($deviceOs, 'alcatel') || str_contains($deviceOs, 'omniswitch'),
            'ios' => in_array($deviceOs, ['ios', 'iosxe', 'iosxr', 'nxos', 'cisco'], true) || str_starts_with($deviceOs, 'ios'),
            'junos' => str_contains($deviceOs, 'junos'),
            'linux' => in_array($deviceOs, ['linux', 'ubuntu', 'debian', 'centos', 'rhel', 'proxmox', 'freebsd'], true),
            default => false,
        };
    }

    /**
     * Validate a per-OS SSH username rule.
     *
     * @return array{os:string,mode:string,username:string}
     */
    public static function validateOsUsernameRule(array $input): array
    {
        $os = strtolower(trim((string) ($input['os'] ?? '')));
        if ($os === '' || $os === 'all' || ! preg_match('/\A[a-z0-9][a-z0-9._-]{0,63}\z/', $os)) {
            throw new InvalidArgumentException('Select a valid LibreNMS device OS or OS family.');
        }

        $mode = strtolower(trim((string) ($input['mode'] ?? 'librenms')));
        if (! in_array($mode, ['librenms', 'custom'], true)) {
            $mode = 'librenms';
        }

        $username = '';
        if ($mode === 'custom') {
            $username = trim((string) ($input['username'] ?? ''));
            if ($username === '' || strlen($username) > 128 || preg_match('/[\x00-\x1f\x7f]/', $username)) {
                throw new InvalidArgumentException('Enter a valid SSH username (1–128 characters).');
            }
        }

        return [
            'os' => $os,
            'mode' => $mode,
            'username' => $username,
        ];
    }

    /**
     * Resolve the default SSH username for a specific device.
     * Priority: exact OS rule -> OS family rule -> WEBSSH_DEVICE_MAP username -> user default -> LibreNMS username.
     *
     * @param list<array{os:string,mode:string,username:string}> $osRules
     * @param array{default_username:string,font_size:int,theme:string,copy_on_select:bool} $settings
     */
    public static function resolveUsernameForDevice(
        array $osRules,
        array $settings,
        ?string $deviceOs,
        string $librenmsUser,
        ?string $deviceMapUser = null,
    ): string {
        $os = strtolower(trim((string) $deviceOs));

        if ($os !== '') {
            // 1. Exact LibreNMS OS match.
            foreach ($osRules as $rule) {
                if (($rule['os'] ?? '') === $os) {
                    return ($rule['mode'] ?? 'librenms') === 'librenms'
                        ? $librenmsUser
                        : (string) ($rule['username'] ?? $librenmsUser);
                }
            }
            // 2. OS family match.
            foreach ($osRules as $rule) {
                if (self::osMatchesFamily((string) ($rule['os'] ?? ''), $os)) {
                    return ($rule['mode'] ?? 'librenms') === 'librenms'
                        ? $librenmsUser
                        : (string) ($rule['username'] ?? $librenmsUser);
                }
            }
        }

        // 3. Admin per-device override in WEBSSH_DEVICE_MAP ('@librenms' forces LibreNMS username).
        if ($deviceMapUser !== null && trim($deviceMapUser) !== '') {
            $u = trim($deviceMapUser);

            return $u === '@librenms' ? $librenmsUser : $u;
        }

        // 4. User's global default SSH username, or fallback to LibreNMS username.
        $prefUser = trim((string) ($settings['default_username'] ?? ''));

        return $prefUser !== '' ? $prefUser : $librenmsUser;
    }

    /**
     * Discover distinct LibreNMS device OS slugs currently registered in the database.
     *
     * @return array<string, string> slug => display label
     */
    public function registeredOsList(?string $currentDeviceOs = null): array
    {
        $slugs = [];
        if (class_exists(Device::class)) {
            try {
                $rows = Device::query()
                    ->whereNotNull('os')
                    ->where('os', '!=', '')
                    ->distinct()
                    ->orderBy('os')
                    ->pluck('os')
                    ->all();
                foreach ($rows as $row) {
                    $slug = strtolower(trim((string) $row));
                    if ($slug !== '' && preg_match('/\A[a-z0-9][a-z0-9._-]{0,63}\z/', $slug)) {
                        $slugs[$slug] = true;
                    }
                }
            } catch (Throwable) {
                // Fall back gracefully if DB is unavailable.
            }
        }

        $cur = strtolower(trim((string) $currentDeviceOs));
        if ($cur !== '' && preg_match('/\A[a-z0-9][a-z0-9._-]{0,63}\z/', $cur)) {
            $slugs[$cur] = true;
        }

        ksort($slugs);
        $out = [];
        foreach (array_keys($slugs) as $slug) {
            $text = '';
            if (function_exists('config')) {
                $cfgText = config('os.'.$slug.'.text');
                if (is_string($cfgText) && trim($cfgText) !== '') {
                    $text = trim($cfgText);
                }
            }
            $out[$slug] = $text !== '' && strtolower($text) !== $slug
                ? $text.' ('.$slug.')'
                : $slug;
        }

        return $out;
    }

    /** @return array{default_username:string,font_size:int,theme:string,copy_on_select:bool} */
    public function getSettings(?User $user): array
    {
        if ($user === null || ! class_exists(UserPref::class)) {
            return self::defaults();
        }
        $stored = UserPref::getPref($user, self::SETTINGS_KEY);

        return self::normalizeSettings(is_array($stored) ? $stored : []);
    }

    /** @return array{default_username:string,font_size:int,theme:string,copy_on_select:bool} */
    public function saveSettings(User $user, array $input): array
    {
        $clean = self::normalizeSettings($input);
        UserPref::setPref($user, self::SETTINGS_KEY, $clean);

        return $clean;
    }

    /** @return list<array{id:string,label:string,command:string,os:string}> */
    public function getSnippets(?User $user): array
    {
        if ($user === null || ! class_exists(UserPref::class)) {
            return [];
        }
        $stored = UserPref::getPref($user, self::SNIPPETS_KEY);
        if (! is_array($stored)) {
            return [];
        }
        $out = [];
        foreach ($stored as $item) {
            if (! is_array($item)) {
                continue;
            }
            try {
                $out[] = self::validateSnippet($item);
            } catch (InvalidArgumentException) {
                continue;
            }
        }

        return array_slice($out, 0, self::MAX_SNIPPETS);
    }

    /** @return array{id:string,label:string,command:string,os:string} */
    public function addSnippet(User $user, array $input): array
    {
        $existing = $this->getSnippets($user);
        if (count($existing) >= self::MAX_SNIPPETS) {
            throw new InvalidArgumentException('Maximum of '.self::MAX_SNIPPETS.' custom quick commands reached.');
        }
        $snippet = self::validateSnippet($input);
        $existing[] = $snippet;
        UserPref::setPref($user, self::SNIPPETS_KEY, $existing);

        return $snippet;
    }

    public function deleteSnippet(User $user, string $id): bool
    {
        $existing = $this->getSnippets($user);
        $filtered = array_values(array_filter($existing, static fn (array $s): bool => $s['id'] !== $id));
        if (count($filtered) === count($existing)) {
            return false;
        }
        UserPref::setPref($user, self::SNIPPETS_KEY, $filtered);

        return true;
    }

    /** @return list<array{os:string,mode:string,username:string}> */
    public function getOsUsernames(?User $user): array
    {
        if ($user === null || ! class_exists(UserPref::class)) {
            return [];
        }
        $stored = UserPref::getPref($user, self::OS_USERNAMES_KEY);
        if (! is_array($stored)) {
            return [];
        }
        $out = [];
        $seen = [];
        foreach ($stored as $item) {
            if (! is_array($item)) {
                continue;
            }
            try {
                $rule = self::validateOsUsernameRule($item);
                if (! isset($seen[$rule['os']])) {
                    $seen[$rule['os']] = true;
                    $out[] = $rule;
                }
            } catch (InvalidArgumentException) {
                continue;
            }
        }

        return array_slice($out, 0, self::MAX_OS_USERNAMES);
    }

    /** @return array{os:string,mode:string,username:string} */
    public function upsertOsUsername(User $user, array $input): array
    {
        $rule = self::validateOsUsernameRule($input);
        $existing = $this->getOsUsernames($user);
        $updated = false;
        foreach ($existing as $idx => $item) {
            if ($item['os'] === $rule['os']) {
                $existing[$idx] = $rule;
                $updated = true;
                break;
            }
        }
        if (! $updated) {
            if (count($existing) >= self::MAX_OS_USERNAMES) {
                throw new InvalidArgumentException('Maximum of '.self::MAX_OS_USERNAMES.' OS username rules reached.');
            }
            $existing[] = $rule;
        }
        UserPref::setPref($user, self::OS_USERNAMES_KEY, $existing);

        return $rule;
    }

    public function deleteOsUsername(User $user, string $os): bool
    {
        $target = strtolower(trim($os));
        $existing = $this->getOsUsernames($user);
        $filtered = array_values(array_filter($existing, static fn (array $r): bool => $r['os'] !== $target));
        if (count($filtered) === count($existing)) {
            return false;
        }
        UserPref::setPref($user, self::OS_USERNAMES_KEY, $filtered);

        return true;
    }
}
