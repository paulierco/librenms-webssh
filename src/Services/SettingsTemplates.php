<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

use App\Models\User;
use App\Models\UserPref;
use InvalidArgumentException;
use RuntimeException;

/**
 * Backup/export, import, and shared team templates for WebSSH user settings.
 * Private SSH keys, passphrases, and passwords are NEVER included.
 */
final class SettingsTemplates
{
    public const SCHEMA = 'librenms-webssh-settings/v1';
    public const MAX_TEMPLATES = 20;

    /**
     * Export a user's non-sensitive settings bundle.
     *
     * @return array<string, mixed>
     */
    public function exportBundle(User $user, UserPreferences $prefs, JumpHostStore $jumps): array
    {
        $jumpOut = [];
        foreach ($jumps->userHosts($user) as $jh) {
            $jumpOut[] = [
                'name' => $jh['name'],
                'host' => $jh['host'],
                'port' => $jh['port'],
                'username' => $jh['username'],
                'auto_subnets' => $jh['auto_subnets'] ?? '',
            ];
        }

        $snipOut = [];
        foreach ($prefs->getSnippets($user) as $s) {
            $snipOut[] = [
                'label' => $s['label'],
                'command' => $s['command'],
                'os' => $s['os'],
            ];
        }

        return [
            'schema' => self::SCHEMA,
            'exported_at' => gmdate('c'),
            'settings' => $prefs->getSettings($user),
            'custom_theme' => $prefs->getCustomTheme($user),
            'os_usernames' => $prefs->getOsUsernames($user),
            'snippets' => $snipOut,
            'jump_hosts' => $jumpOut,
        ];
    }

    /**
     * Validate and normalize an imported or template settings bundle.
     *
     * @return array{
     *   schema:string,
     *   settings:array{default_username:string,font_size:int,theme:string,copy_on_select:bool},
     *   os_usernames:list<array{os:string,mode:string,username:string}>,
     *   snippets:list<array{id:string,label:string,command:string,os:string}>,
     *   jump_hosts:list<array{name:string,host:string,port:int,username:string}>
     * }
     */
    public static function validateBundle(array $input): array
    {
        if (isset($input['schema']) && $input['schema'] !== self::SCHEMA) {
            throw new InvalidArgumentException('Unsupported settings backup schema.');
        }

        $settings = UserPreferences::normalizeSettings(
            is_array($input['settings'] ?? null) ? $input['settings'] : []
        );

        $osUsernames = [];
        $seenOs = [];
        if (is_array($input['os_usernames'] ?? null)) {
            foreach ($input['os_usernames'] as $item) {
                if (! is_array($item)) {
                    continue;
                }
                try {
                    $rule = UserPreferences::validateOsUsernameRule($item);
                    if (! isset($seenOs[$rule['os']])) {
                        $seenOs[$rule['os']] = true;
                        $osUsernames[] = $rule;
                    }
                } catch (InvalidArgumentException) {
                    continue;
                }
            }
        }
        $osUsernames = array_slice($osUsernames, 0, UserPreferences::MAX_OS_USERNAMES);

        $snippets = [];
        if (is_array($input['snippets'] ?? null)) {
            foreach ($input['snippets'] as $item) {
                if (! is_array($item)) {
                    continue;
                }
                try {
                    $snippets[] = UserPreferences::validateSnippet($item);
                } catch (InvalidArgumentException) {
                    continue;
                }
            }
        }
        $snippets = array_slice($snippets, 0, UserPreferences::MAX_SNIPPETS);

        $jumpHosts = [];
        if (is_array($input['jump_hosts'] ?? null)) {
            foreach ($input['jump_hosts'] as $item) {
                if (! is_array($item)) {
                    continue;
                }
                try {
                    $jumpHosts[] = JumpHostStore::validate($item);
                } catch (InvalidArgumentException) {
                    continue;
                }
            }
        }
        $jumpHosts = array_slice($jumpHosts, 0, JumpHostStore::MAX_USER_JUMPS);

        return [
            'schema' => self::SCHEMA,
            'settings' => $settings,
            'custom_theme' => UserPreferences::validateCustomTheme($input['custom_theme'] ?? null),
            'os_usernames' => $osUsernames,
            'snippets' => $snippets,
            'jump_hosts' => $jumpHosts,
        ];
    }

    /**
     * Apply a validated bundle to a user's LibreNMS preferences ('merge' or 'replace').
     *
     * @return array{os_usernames:int,snippets:int,jump_hosts:int}
     */
    public function applyBundle(
        User $user,
        array $rawBundle,
        string $mode,
        UserPreferences $prefs,
        JumpHostStore $jumps
    ): array {
        $bundle = self::validateBundle($rawBundle);
        $replace = strtolower(trim($mode)) === 'replace';

        // 1. Terminal preferences + optional custom theme.
        $prefs->saveSettings($user, $bundle['settings']);
        if (! empty($bundle['custom_theme'])) {
            $prefs->saveCustomTheme($user, $bundle['custom_theme']);
        }

        // 2. Per-OS SSH username rules.
        if ($replace) {
            UserPref::setPref($user, UserPreferences::OS_USERNAMES_KEY, $bundle['os_usernames']);
            $finalOsCount = count($bundle['os_usernames']);
        } else {
            foreach ($bundle['os_usernames'] as $rule) {
                $prefs->upsertOsUsername($user, $rule);
            }
            $finalOsCount = count($prefs->getOsUsernames($user));
        }

        // 3. Custom quick commands.
        if ($replace) {
            UserPref::setPref($user, UserPreferences::SNIPPETS_KEY, $bundle['snippets']);
            $finalSnipCount = count($bundle['snippets']);
        } else {
            $existing = $prefs->getSnippets($user);
            $keys = [];
            foreach ($existing as $s) {
                $keys[$s['os'].'|'.$s['label'].'|'.$s['command']] = true;
            }
            foreach ($bundle['snippets'] as $s) {
                $k = $s['os'].'|'.$s['label'].'|'.$s['command'];
                if (! isset($keys[$k]) && count($existing) < UserPreferences::MAX_SNIPPETS) {
                    $keys[$k] = true;
                    $existing[] = UserPreferences::validateSnippet([
                        'label' => $s['label'],
                        'command' => $s['command'],
                        'os' => $s['os'],
                    ]);
                }
            }
            UserPref::setPref($user, UserPreferences::SNIPPETS_KEY, $existing);
            $finalSnipCount = count($existing);
        }

        // 4. Personal jump hosts (if enabled).
        $finalJumpCount = 0;
        if (config('webssh.allow_user_jump_hosts', true)) {
            if ($replace) {
                $stored = [];
                foreach ($bundle['jump_hosts'] as $jh) {
                    $stored[] = [
                        'id' => 'user:'.bin2hex(random_bytes(8)),
                        'name' => $jh['name'],
                        'host' => $jh['host'],
                        'port' => $jh['port'],
                        'username' => $jh['username'],
                        'saved_key_id' => '',
                        'auto_subnets' => $jh['auto_subnets'] ?? '',
                    ];
                }
                UserPref::setPref($user, JumpHostStore::PREF_KEY, $stored);
                $finalJumpCount = count($stored);
            } else {
                $existingJumps = $jumps->userHosts($user);
                $seenHosts = [];
                foreach ($existingJumps as $jh) {
                    $seenHosts[strtolower($jh['host']).':'.$jh['port']] = true;
                }
                foreach ($bundle['jump_hosts'] as $jh) {
                    $k = strtolower($jh['host']).':'.$jh['port'];
                    if (! isset($seenHosts[$k]) && count($existingJumps) < JumpHostStore::MAX_USER_JUMPS) {
                        $seenHosts[$k] = true;
                        $jumps->store($user, $jh);
                        $existingJumps[] = $jh;
                    }
                }
                $finalJumpCount = count($jumps->userHosts($user));
            }
        }

        return [
            'os_usernames' => $finalOsCount,
            'snippets' => $finalSnipCount,
            'jump_hosts' => $finalJumpCount,
        ];
    }

    /**
     * List all shared team templates.
     *
     * @return list<array{id:string,name:string,description:string,created_by:string,updated_at:string,bundle:array<string,mixed>}>
     */
    public function listTemplates(?string $path = null): array
    {
        $file = $path ?? $this->storagePath();
        if (! is_file($file) || ! is_readable($file)) {
            return [];
        }
        $raw = file_get_contents($file);
        if (! is_string($raw) || trim($raw) === '') {
            return [];
        }
        $decoded = json_decode($raw, true);
        if (! is_array($decoded)) {
            return [];
        }

        $out = [];
        foreach ($decoded as $item) {
            if (! is_array($item) || ! isset($item['id'], $item['name'], $item['bundle']) || ! is_array($item['bundle'])) {
                continue;
            }
            $out[] = [
                'id' => (string) $item['id'],
                'name' => (string) $item['name'],
                'description' => (string) ($item['description'] ?? ''),
                'created_by' => (string) ($item['created_by'] ?? ''),
                'updated_at' => (string) ($item['updated_at'] ?? ''),
                'bundle' => $item['bundle'],
            ];
        }

        return $out;
    }

    /** @return null|array{id:string,name:string,description:string,created_by:string,updated_at:string,bundle:array<string,mixed>} */
    public function findTemplate(string $id, ?string $path = null): ?array
    {
        foreach ($this->listTemplates($path) as $tpl) {
            if ($tpl['id'] === $id) {
                return $tpl;
            }
        }

        return null;
    }

    /**
     * Save or update a shared team template (by name, case-insensitive).
     *
     * @return array{id:string,name:string,description:string,created_by:string,updated_at:string,bundle:array<string,mixed>}
     */
    public function saveTemplate(
        string $name,
        string $description,
        string $createdBy,
        array $rawBundle,
        ?string $path = null
    ): array {
        $name = trim($name);
        $description = trim($description);
        if ($name === '' || strlen($name) > 64 || preg_match('/[\x00-\x1f\x7f]/', $name)) {
            throw new InvalidArgumentException('Template name must be 1–64 printable characters.');
        }
        if (strlen($description) > 200 || preg_match('/[\x00-\x1f\x7f]/', $description)) {
            throw new InvalidArgumentException('Description must be at most 200 printable characters.');
        }

        $bundle = self::validateBundle($rawBundle);
        $file = $path ?? $this->storagePath();
        $all = $this->listTemplates($file);

        $updatedIdx = null;
        foreach ($all as $idx => $tpl) {
            if (strcasecmp($tpl['name'], $name) === 0) {
                $updatedIdx = $idx;
                break;
            }
        }

        $entry = [
            'id' => $updatedIdx !== null ? $all[$updatedIdx]['id'] : bin2hex(random_bytes(8)),
            'name' => $name,
            'description' => $description,
            'created_by' => $createdBy,
            'updated_at' => gmdate('Y-m-d H:i').' UTC',
            'bundle' => $bundle,
        ];

        if ($updatedIdx !== null) {
            $all[$updatedIdx] = $entry;
        } else {
            if (count($all) >= self::MAX_TEMPLATES) {
                throw new InvalidArgumentException('Maximum of '.self::MAX_TEMPLATES.' shared templates reached.');
            }
            $all[] = $entry;
        }

        $this->writeTemplates($file, $all);

        return $entry;
    }

    public function deleteTemplate(string $id, ?string $path = null): bool
    {
        $file = $path ?? $this->storagePath();
        $all = $this->listTemplates($file);
        $filtered = array_values(array_filter($all, static fn (array $t): bool => $t['id'] !== $id));
        if (count($filtered) === count($all)) {
            return false;
        }
        $this->writeTemplates($file, $filtered);

        return true;
    }

    public function storagePath(): string
    {
        $cfg = trim((string) config('webssh.templates_file', ''));
        if ($cfg !== '') {
            return $cfg;
        }
        if (function_exists('storage_path')) {
            return storage_path('app/webssh-templates.json');
        }

        return sys_get_temp_dir().'/webssh-templates.json';
    }

    /** @param list<array<string,mixed>> $templates */
    private function writeTemplates(string $file, array $templates): void
    {
        $dir = dirname($file);
        if (! is_dir($dir) && ! @mkdir($dir, 0750, true) && ! is_dir($dir)) {
            throw new RuntimeException('Unable to create template storage directory.');
        }
        $json = json_encode($templates, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        if (! is_string($json) || @file_put_contents($file, $json."\n", LOCK_EX) === false) {
            throw new RuntimeException('Unable to write shared templates file.');
        }
    }
}
