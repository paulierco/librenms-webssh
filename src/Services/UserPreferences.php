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
    public const DEVICE_USERNAMES_KEY = 'webssh.device_usernames';
    public const CUSTOM_THEME_KEY = 'webssh.custom_theme';
    public const FAVORITES_KEY = 'webssh.favorites';
    public const RECENTS_KEY = 'webssh.recents';
    public const WORKSPACES_KEY = 'webssh.workspaces';
    public const MAX_SNIPPETS = 40;
    public const MAX_OS_USERNAMES = 30;
    public const MAX_DEVICE_USERNAMES = 200;
    public const MAX_FAVORITES = 40;
    public const MAX_RECENTS = 20;
    public const MAX_WORKSPACES = 15;

    public const THEMES = [
        'tokyo-night' => 'Tokyo Night (Dark)',
        'iterm2-dark' => 'iTerm2 Dark',
        'classic-black' => 'Classic Black',
        'solarized-dark' => 'Solarized Dark',
        'light' => 'Light',
        'custom' => 'Custom (Imported iTerm2)',
    ];

    public const OS_GROUPS = [
        'all' => 'All devices',
        'routeros' => 'MikroTik RouterOS',
        'aos' => 'Alcatel-Lucent OmniSwitch',
        'ios' => 'Cisco IOS / NX-OS',
        'junos' => 'Juniper Junos',
        'linux' => 'Linux / Unix',
    ];

    /** @return array{default_username:string,font_size:int,scrollback:int,theme:string,copy_on_select:bool,danger_guard:bool,auto_disable_paging:bool,bell_mode:string} */
    public static function defaults(): array
    {
        return [
            'default_username' => '',
            'font_size' => 13,
            'scrollback' => 20000,
            'theme' => 'tokyo-night',
            'copy_on_select' => true,
            'danger_guard' => true,
            'auto_disable_paging' => false,
            'bell_mode' => 'visual',
        ];
    }

    /** @return array{default_username:string,font_size:int,scrollback:int,theme:string,copy_on_select:bool,danger_guard:bool,auto_disable_paging:bool,bell_mode:string} */
    public static function normalizeSettings(array $input): array
    {
        $defaults = self::defaults();
        $user = trim((string) ($input['default_username'] ?? ''));
        if (strlen($user) > 128 || preg_match('/[\x00-\x1f\x7f]/', $user)) {
            $user = '';
        }
        $font = (int) ($input['font_size'] ?? $defaults['font_size']);
        $font = max(10, min(22, $font));

        $scrollback = (int) ($input['scrollback'] ?? $defaults['scrollback']);
        $scrollback = max(1000, min(50000, $scrollback));

        $theme = (string) ($input['theme'] ?? $defaults['theme']);
        if (! isset(self::THEMES[$theme])) {
            $theme = $defaults['theme'];
        }

        $copy = array_key_exists('copy_on_select', $input)
            ? filter_var($input['copy_on_select'], FILTER_VALIDATE_BOOLEAN)
            : $defaults['copy_on_select'];

        $danger = array_key_exists('danger_guard', $input)
            ? filter_var($input['danger_guard'], FILTER_VALIDATE_BOOLEAN)
            : $defaults['danger_guard'];

        $autoPaging = array_key_exists('auto_disable_paging', $input)
            ? filter_var($input['auto_disable_paging'], FILTER_VALIDATE_BOOLEAN)
            : $defaults['auto_disable_paging'];

        $bell = strtolower(trim((string) ($input['bell_mode'] ?? $defaults['bell_mode'])));
        if (! in_array($bell, ['off', 'visual', 'sound'], true)) {
            $bell = $defaults['bell_mode'];
        }

        return [
            'default_username' => $user,
            'font_size' => $font,
            'scrollback' => $scrollback,
            'theme' => $theme,
            'copy_on_select' => $copy,
            'danger_guard' => $danger,
            'auto_disable_paging' => $autoPaging,
            'bell_mode' => $bell,
        ];
    }

    /**
     * Convert an exported iTerm2 profile JSON into an xterm.js 16-color hex palette.
     * Prefers "(Dark)" keys when present, falling back to unsuffixed keys.
     *
     * @return array<string, string>
     */
    public static function parseIterm2Json(array $json): array
    {
        $pick = static function (string $base) use ($json): ?string {
            $entry = $json[$base.' (Dark)'] ?? $json[$base] ?? null;
            if (! is_array($entry)) {
                return null;
            }
            if (! isset($entry['Red Component'], $entry['Green Component'], $entry['Blue Component'])) {
                return null;
            }
            $r = max(0, min(255, (int) round(((float) $entry['Red Component']) * 255)));
            $g = max(0, min(255, (int) round(((float) $entry['Green Component']) * 255)));
            $b = max(0, min(255, (int) round(((float) $entry['Blue Component']) * 255)));

            return sprintf('#%02x%02x%02x', $r, $g, $b);
        };

        $map = [
            'background' => 'Background Color',
            'foreground' => 'Foreground Color',
            'cursor' => 'Cursor Color',
            'cursorAccent' => 'Cursor Text Color',
            'selectionBackground' => 'Selection Color',
            'selectionForeground' => 'Selected Text Color',
            'black' => 'Ansi 0 Color',
            'red' => 'Ansi 1 Color',
            'green' => 'Ansi 2 Color',
            'yellow' => 'Ansi 3 Color',
            'blue' => 'Ansi 4 Color',
            'magenta' => 'Ansi 5 Color',
            'cyan' => 'Ansi 6 Color',
            'white' => 'Ansi 7 Color',
            'brightBlack' => 'Ansi 8 Color',
            'brightRed' => 'Ansi 9 Color',
            'brightGreen' => 'Ansi 10 Color',
            'brightYellow' => 'Ansi 11 Color',
            'brightBlue' => 'Ansi 12 Color',
            'brightMagenta' => 'Ansi 13 Color',
            'brightCyan' => 'Ansi 14 Color',
            'brightWhite' => 'Ansi 15 Color',
        ];

        $palette = [];
        foreach ($map as $xtermKey => $itermKey) {
            $hex = $pick($itermKey);
            if ($hex !== null) {
                $palette[$xtermKey] = $hex;
            }
        }

        if (! isset($palette['background'], $palette['foreground'])) {
            throw new InvalidArgumentException('iTerm2 JSON must contain Background Color and Foreground Color.');
        }

        $name = trim((string) ($json['Name'] ?? 'Imported iTerm2'));
        if ($name === '' || strlen($name) > 48 || preg_match('/[\x00-\x1f\x7f]/', $name)) {
            $name = 'Imported iTerm2';
        }
        $palette['name'] = $name;

        return $palette;
    }

    /** @return null|array<string, string> */
    public static function validateCustomTheme(mixed $input): ?array
    {
        if (! is_array($input) || ! isset($input['background'], $input['foreground'])) {
            return null;
        }
        $allowed = [
            'background', 'foreground', 'cursor', 'cursorAccent', 'selectionBackground', 'selectionForeground',
            'black', 'red', 'green', 'yellow', 'blue', 'magenta', 'cyan', 'white',
            'brightBlack', 'brightRed', 'brightGreen', 'brightYellow', 'brightBlue', 'brightMagenta', 'brightCyan', 'brightWhite',
        ];
        $out = [];
        foreach ($allowed as $k) {
            if (isset($input[$k]) && is_string($input[$k]) && preg_match('/\A#[0-9a-f]{6}\z/i', $input[$k])) {
                $out[$k] = strtolower($input[$k]);
            }
        }
        if (! isset($out['background'], $out['foreground'])) {
            return null;
        }
        $name = trim((string) ($input['name'] ?? 'Imported iTerm2'));
        $out['name'] = ($name !== '' && strlen($name) <= 48 && ! preg_match('/[\x00-\x1f\x7f]/', $name))
            ? $name
            : 'Imported iTerm2';

        return $out;
    }

    /** @return null|array<string, string> */
    public function getCustomTheme(?User $user): ?array
    {
        if ($user === null || ! class_exists(UserPref::class)) {
            return null;
        }

        return self::validateCustomTheme(UserPref::getPref($user, self::CUSTOM_THEME_KEY));
    }

    /** @return array<string, string> */
    public function saveCustomTheme(User $user, array $palette): array
    {
        $clean = self::validateCustomTheme($palette);
        if ($clean === null) {
            throw new InvalidArgumentException('Invalid custom theme palette.');
        }
        UserPref::setPref($user, self::CUSTOM_THEME_KEY, $clean);

        return $clean;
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
            'aos' => ! str_contains($deviceOs, 'aoscx') && ! str_contains($deviceOs, 'aruba') && (str_starts_with($deviceOs, 'aos') || str_contains($deviceOs, 'alcatel') || str_contains($deviceOs, 'omniswitch')),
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
     * Priority: remembered per-device username -> exact OS rule -> OS family rule -> WEBSSH_DEVICE_MAP username -> user default -> LibreNMS username.
     *
     * @param list<array{os:string,mode:string,username:string}> $osRules
     * @param array{default_username:string,font_size:int,scrollback?:int,theme:string,copy_on_select:bool,danger_guard?:bool} $settings
     */
    public static function resolveUsernameForDevice(
        array $osRules,
        array $settings,
        ?string $deviceOs,
        string $librenmsUser,
        ?string $deviceMapUser = null,
        ?string $rememberedDeviceUser = null,
    ): string {
        if ($rememberedDeviceUser !== null && trim($rememberedDeviceUser) !== '') {
            return trim($rememberedDeviceUser);
        }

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

    /** @return array<int|string, string> */
    public function getDeviceUsernames(?User $user): array
    {
        if ($user === null || ! class_exists(UserPref::class)) {
            return [];
        }
        $stored = UserPref::getPref($user, self::DEVICE_USERNAMES_KEY);
        if (! is_array($stored)) {
            return [];
        }
        $out = [];
        foreach ($stored as $devId => $uname) {
            $k = (string) $devId;
            $u = is_string($uname) ? trim($uname) : '';
            if (ctype_digit($k) && $u !== '' && strlen($u) <= 128 && ! preg_match('/[\x00-\x1f\x7f]/', $u)) {
                $out[$k] = $u;
            }
        }

        return $out;
    }

    public function getDeviceUsername(?User $user, int $deviceId): ?string
    {
        if ($deviceId <= 0) {
            return null;
        }
        $map = $this->getDeviceUsernames($user);

        return $map[(string) $deviceId] ?? null;
    }

    public function rememberDeviceUsername(User $user, int $deviceId, string $username): void
    {
        $u = trim($username);
        if ($deviceId <= 0 || $u === '' || strlen($u) > 128 || preg_match('/[\x00-\x1f\x7f]/', $u) || ! class_exists(UserPref::class)) {
            return;
        }
        $map = $this->getDeviceUsernames($user);
        $key = (string) $deviceId;
        // Move to end (most recently used) and cap size.
        unset($map[$key]);
        $map[$key] = $u;
        if (count($map) > self::MAX_DEVICE_USERNAMES) {
            $map = array_slice($map, -self::MAX_DEVICE_USERNAMES, null, true);
        }
        UserPref::setPref($user, self::DEVICE_USERNAMES_KEY, $map);
    }

    /** @return list<int> */
    public function getFavorites(?User $user): array
    {
        if ($user === null || ! class_exists(UserPref::class)) {
            return [];
        }
        $stored = UserPref::getPref($user, self::FAVORITES_KEY);
        if (! is_array($stored)) {
            return [];
        }
        $ids = array_values(array_unique(array_filter(array_map('intval', $stored), static fn (int $id): bool => $id > 0)));

        return array_slice($ids, 0, self::MAX_FAVORITES);
    }

    /** @return array{favorited:bool,favorites:list<int>} */
    public function toggleFavorite(User $user, int $deviceId): array
    {
        $ids = $this->getFavorites($user);
        if (in_array($deviceId, $ids, true)) {
            $ids = array_values(array_filter($ids, static fn (int $id): bool => $id !== $deviceId));
            $favorited = false;
        } else {
            array_unshift($ids, $deviceId);
            $ids = array_slice(array_values(array_unique($ids)), 0, self::MAX_FAVORITES);
            $favorited = true;
        }
        UserPref::setPref($user, self::FAVORITES_KEY, $ids);

        return ['favorited' => $favorited, 'favorites' => $ids];
    }

    /** @return list<int> */
    public function getRecents(?User $user): array
    {
        if ($user === null || ! class_exists(UserPref::class)) {
            return [];
        }
        $stored = UserPref::getPref($user, self::RECENTS_KEY);
        if (! is_array($stored)) {
            return [];
        }
        $ids = array_values(array_unique(array_filter(array_map('intval', $stored), static fn (int $id): bool => $id > 0)));

        return array_slice($ids, 0, self::MAX_RECENTS);
    }

    public function recordRecentDevice(User $user, int $deviceId): void
    {
        if ($deviceId <= 0 || ! class_exists(UserPref::class)) {
            return;
        }
        $ids = array_values(array_filter($this->getRecents($user), static fn (int $id): bool => $id !== $deviceId));
        array_unshift($ids, $deviceId);
        $ids = array_slice($ids, 0, self::MAX_RECENTS);
        UserPref::setPref($user, self::RECENTS_KEY, $ids);
    }

    /**
     * Validate a named SSH workspace layout.
     *
     * @return array{id:string,name:string,layout:string,device_ids:list<int>}
     */
    public static function validateWorkspace(array $input): array
    {
        $name = trim((string) ($input['name'] ?? ''));
        if ($name === '' || strlen($name) > 64 || preg_match('/[\x00-\x1f\x7f]/', $name)) {
            throw new InvalidArgumentException('Workspace name must be 1–64 printable characters.');
        }
        $layout = strtolower(trim((string) ($input['layout'] ?? 'single')));
        if (! in_array($layout, ['single', 'split', 'grid'], true)) {
            $layout = 'single';
        }
        $rawIds = is_array($input['device_ids'] ?? null) ? $input['device_ids'] : [];
        $deviceIds = array_slice(
            array_values(array_filter(array_map('intval', $rawIds), static fn (int $id): bool => $id > 0)),
            0,
            16
        );
        if (count($deviceIds) === 0) {
            throw new InvalidArgumentException('Open at least one device tab before saving a workspace.');
        }
        $id = (string) ($input['id'] ?? '');
        if (! preg_match('/\A[a-f0-9]{12,24}\z/', $id)) {
            $id = bin2hex(random_bytes(8));
        }

        return [
            'id' => $id,
            'name' => $name,
            'layout' => $layout,
            'device_ids' => $deviceIds,
        ];
    }

    /** @return list<array{id:string,name:string,layout:string,device_ids:list<int>}> */
    public function getWorkspaces(?User $user): array
    {
        if ($user === null || ! class_exists(UserPref::class)) {
            return [];
        }
        $stored = UserPref::getPref($user, self::WORKSPACES_KEY);
        if (! is_array($stored)) {
            return [];
        }
        $out = [];
        foreach ($stored as $item) {
            if (! is_array($item)) {
                continue;
            }
            try {
                $out[] = self::validateWorkspace($item);
            } catch (InvalidArgumentException) {
                continue;
            }
        }

        return array_slice($out, 0, self::MAX_WORKSPACES);
    }

    /** @return array{id:string,name:string,layout:string,device_ids:list<int>} */
    public function saveWorkspace(User $user, array $input): array
    {
        $clean = self::validateWorkspace($input);
        $existing = $this->getWorkspaces($user);
        $updated = false;
        foreach ($existing as $idx => $ws) {
            if (strcasecmp($ws['name'], $clean['name']) === 0 || $ws['id'] === $clean['id']) {
                $clean['id'] = $ws['id'];
                $existing[$idx] = $clean;
                $updated = true;
                break;
            }
        }
        if (! $updated) {
            if (count($existing) >= self::MAX_WORKSPACES) {
                throw new InvalidArgumentException('Maximum of '.self::MAX_WORKSPACES.' saved workspaces reached.');
            }
            $existing[] = $clean;
        }
        UserPref::setPref($user, self::WORKSPACES_KEY, $existing);

        return $clean;
    }

    public function deleteWorkspace(User $user, string $id): bool
    {
        $existing = $this->getWorkspaces($user);
        $filtered = array_values(array_filter($existing, static fn (array $w): bool => $w['id'] !== $id));
        if (count($filtered) === count($existing)) {
            return false;
        }
        UserPref::setPref($user, self::WORKSPACES_KEY, $filtered);

        return true;
    }
}
