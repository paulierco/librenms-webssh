<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use InvalidArgumentException;
use LibreNMS\Plugins\WebSsh\Services\AccessGuard;
use LibreNMS\Plugins\WebSsh\Services\AdhocPolicyStore;
use LibreNMS\Plugins\WebSsh\Services\AuditDbStore;
use LibreNMS\Plugins\WebSsh\Services\JumpHostStore;
use LibreNMS\Plugins\WebSsh\Services\KeyVault;
use LibreNMS\Plugins\WebSsh\Services\RedactionPolicy;
use LibreNMS\Plugins\WebSsh\Services\SettingsTemplates;
use LibreNMS\Plugins\WebSsh\Services\UserPreferences;
use LibreNMS\Plugins\WebSsh\Services\WebSshPolicy;
use LibreNMS\Plugins\WebSsh\WebSshServiceProvider;
use RuntimeException;

final class WebSshPreferencesController
{
    public function index(
        Request $request,
        UserPreferences $prefs,
        KeyVault $vault,
        JumpHostStore $jumps,
        SettingsTemplates $templates
    ): mixed {
        abort_unless(
            WebSshServiceProvider::isEnabled() && AccessGuard::canUse($request->user()),
            403
        );

        $user = $request->user();
        $isAdmin = AccessGuard::isAdmin($user);
        $allowSavedKeys = (bool) config('webssh.allow_saved_keys', true);
        $allowUserJumps = (bool) config('webssh.allow_user_jump_hosts', false);
        $auditEnabled = (bool) config('webssh.audit_enabled', true);

        // Build secret-free local status flags only for admins (no proxy network wait on page load,
        // no tokens, passwords, or raw config values exposed).
        // Proxy-only flags (strict_hostkey, record_transcripts) are fetched lazily from /internal/status.
        $systemStatus = null;
        if ($isAdmin) {
            $systemStatus = [
                'plugin_version' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion(),
                'audit_enabled' => $auditEnabled,
                'audit_db_available' => AuditDbStore::isAvailable(),
                'allow_legacy_crypto' => (bool) config('webssh.allow_legacy_crypto', false),
                'legacy_os_configured' => trim((string) config('webssh.legacy_os', '')) !== '',
                'allow_saved_keys' => $allowSavedKeys,
                'allow_user_jump_hosts' => $allowUserJumps,
                'allow_bulk' => (bool) config('webssh.allow_bulk', true),
                'allow_broadcast' => (bool) config('webssh.allow_broadcast', true),
                'allow_share_rw' => (bool) config('webssh.allow_share_rw', false),
                'require_second_person' => (bool) config('webssh.require_second_person', false),
            ];
        }

        return view('webssh::settings.index', [
            'userSettings' => $prefs->getSettings($user),
            'customTheme' => $prefs->getCustomTheme($user),
            'osUsernames' => $prefs->getOsUsernames($user),
            'librenmsUser' => (string) ($user?->username ?? ''),
            'themes' => UserPreferences::THEMES,
            'osGroups' => UserPreferences::OS_GROUPS,
            'registeredOses' => $prefs->registeredOsList(),
            'savedKeys' => $allowSavedKeys ? $vault->listForUser($user) : [],
            'allowSavedKeys' => $allowSavedKeys,
            'userJumpHosts' => $allowUserJumps ? $jumps->userHosts($user) : [],
            'allowUserJumps' => $allowUserJumps,
            'templates' => $templates->listTemplates(),
            'adhocPolicy' => $isAdmin ? app(AdhocPolicyStore::class)->get() : null,
            'redactionPolicy' => $isAdmin ? app(RedactionPolicy::class)->get() : null,
            'systemStatus' => $systemStatus,
            'permissionMatrix' => WebSshPolicy::matrixForUser($user),
            'abilityPolicyStatus' => WebSshPolicy::inspectAbilityRoles(),
            'commandPolicy' => WebSshPolicy::commandPolicyFor($user),
            'isAdmin' => $isAdmin,
            'auditEnabled' => $auditEnabled,
        ]);
    }

    public function saveSettings(Request $request, UserPreferences $prefs): JsonResponse
    {
        abort_unless(
            WebSshServiceProvider::isEnabled() && AccessGuard::canUse($request->user()),
            403
        );

        $saved = $prefs->saveSettings($request->user(), $request->only([
            'default_username',
            'font_size',
            'scrollback',
            'theme',
            'copy_on_select',
            'danger_guard',
            'auto_disable_paging',
            'bell_mode',
        ]));

        return response()->json(['ok' => true, 'settings' => $saved]);
    }

    /** Admin-only endpoint to toggle and configure Ad-hoc Quick Connect policy. */
    public function saveAdhocPolicy(Request $request, AdhocPolicyStore $store): JsonResponse
    {
        $user = $request->user();
        abort_unless(
            WebSshServiceProvider::isEnabled() && AccessGuard::isAdmin($user),
            403
        );

        try {
            $saved = $store->save($request->only([
                'enabled',
                'allowed_cidrs',
                'allowed_ports',
                'allowed_roles',
                'require_reason',
            ]));
        } catch (InvalidArgumentException $e) {
            return response()->json(['error' => $e->getMessage()], 422);
        }

        return response()->json(['ok' => true, 'policy' => $saved]);
    }

    /** Admin-only endpoint to toggle "Hide secrets in recordings and snapshots". */
    public function saveRedactionPolicy(Request $request, RedactionPolicy $store): JsonResponse
    {
        $user = $request->user();
        abort_unless(
            WebSshServiceProvider::isEnabled() && AccessGuard::isAdmin($user),
            403
        );

        $raw = $request->input('redact_secrets');
        if (! is_bool($raw)) {
            return response()->json(['error' => 'Invalid value for redact_secrets.'], 422);
        }
        $newVal = $raw;

        $oldState = $store->get();
        $oldVal = $oldState['redact_secrets'];

        try {
            $saved = $store->save($newVal, $user);
        } catch (RuntimeException $e) {
            return response()->json(['error' => $e->getMessage()], 503);
        }

        if ($oldVal !== $newVal || ! empty($oldState['storage_error'])) {
            AuditDbStore::recordEvent([
                'event' => 'setting_changed',
                'setting' => 'redact_secrets',
                'old_value' => $oldVal,
                'new_value' => $newVal,
                'uid' => (int) ($user->user_id ?? $user->id ?? 0),
                'user' => (string) ($user->username ?? 'admin'),
                'hostname' => 'WebSSH Settings',
            ]);
        }

        return response()->json(['ok' => true, 'policy' => $saved]);
    }

    public function storeKey(Request $request, KeyVault $vault): JsonResponse
    {
        abort_unless(
            WebSshServiceProvider::isEnabled()
            && config('webssh.allow_saved_keys', true)
            && AccessGuard::canUse($request->user()),
            403
        );

        try {
            $meta = $vault->store(
                $request->user(),
                (string) $request->input('name', ''),
                (string) $request->input('private_key', '')
            );
        } catch (InvalidArgumentException $e) {
            return response()->json(['error' => $e->getMessage()], 422);
        }

        return response()->json(['ok' => true, 'key' => $meta]);
    }

    public function destroyKey(string $id, Request $request, KeyVault $vault): JsonResponse
    {
        abort_unless(
            WebSshServiceProvider::isEnabled() && AccessGuard::canUse($request->user()),
            403
        );

        $deleted = $vault->delete($request->user(), $id);

        return response()->json(['ok' => $deleted], $deleted ? 200 : 404);
    }

    public function storeJump(Request $request, JumpHostStore $jumps): JsonResponse
    {
        abort_unless(
            WebSshServiceProvider::isEnabled()
            && config('webssh.allow_user_jump_hosts', false)
            && AccessGuard::canUse($request->user()),
            403
        );

        try {
            $jump = $jumps->store($request->user(), $request->only(['id', 'name', 'host', 'port', 'username', 'saved_key_id', 'auto_subnets']));
        } catch (InvalidArgumentException $e) {
            return response()->json(['error' => $e->getMessage()], 422);
        }

        return response()->json(['ok' => true, 'jump' => $jump]);
    }

    public function destroyJump(string $id, Request $request, JumpHostStore $jumps): JsonResponse
    {
        abort_unless(
            WebSshServiceProvider::isEnabled() && AccessGuard::canUse($request->user()),
            403
        );

        $deleted = $jumps->delete($request->user(), $id);

        return response()->json(['ok' => $deleted], $deleted ? 200 : 404);
    }

    public function storeOsUsername(Request $request, UserPreferences $prefs): JsonResponse
    {
        abort_unless(
            WebSshServiceProvider::isEnabled() && AccessGuard::canUse($request->user()),
            403
        );

        try {
            $rule = $prefs->upsertOsUsername($request->user(), $request->only(['os', 'mode', 'username']));
        } catch (InvalidArgumentException $e) {
            return response()->json(['error' => $e->getMessage()], 422);
        }

        return response()->json(['ok' => true, 'rule' => $rule]);
    }

    public function destroyOsUsername(string $os, Request $request, UserPreferences $prefs): JsonResponse
    {
        abort_unless(
            WebSshServiceProvider::isEnabled() && AccessGuard::canUse($request->user()),
            403
        );

        $deleted = $prefs->deleteOsUsername($request->user(), $os);

        return response()->json(['ok' => $deleted], $deleted ? 200 : 404);
    }

    public function export(
        Request $request,
        UserPreferences $prefs,
        JumpHostStore $jumps,
        SettingsTemplates $templates
    ): Response {
        abort_unless(
            WebSshServiceProvider::isEnabled() && AccessGuard::canUse($request->user()),
            403
        );

        $bundle = $templates->exportBundle($request->user(), $prefs, $jumps);
        $json = (string) json_encode($bundle, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)."\n";
        $filename = 'librenms-webssh-settings-'.gmdate('Y-m-d').'.json';

        return response($json, 200, [
            'Content-Type' => 'application/json; charset=utf-8',
            'Content-Disposition' => 'attachment; filename="'.$filename.'"',
        ]);
    }

    public function import(
        Request $request,
        UserPreferences $prefs,
        JumpHostStore $jumps,
        SettingsTemplates $templates
    ): JsonResponse {
        abort_unless(
            WebSshServiceProvider::isEnabled() && AccessGuard::canUse($request->user()),
            403
        );

        $bundle = $request->input('bundle');
        if (! is_array($bundle)) {
            return response()->json(['error' => 'Invalid JSON backup payload.'], 422);
        }

        $mode = (string) $request->input('mode', 'merge');
        try {
            $counts = $templates->applyBundle($request->user(), $bundle, $mode, $prefs, $jumps);
        } catch (InvalidArgumentException $e) {
            return response()->json(['error' => $e->getMessage()], 422);
        }

        return response()->json([
            'ok' => true,
            'counts' => $counts,
            'skipped_jump_hosts' => (int) ($counts['skipped_jump_hosts'] ?? 0),
        ]);
    }

    public function storeTemplate(
        Request $request,
        UserPreferences $prefs,
        JumpHostStore $jumps,
        SettingsTemplates $templates
    ): JsonResponse {
        abort_unless(
            WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($request->user(), 'templates.manage'),
            403
        );

        $bundle = $templates->exportBundle($request->user(), $prefs, $jumps);
        try {
            $tpl = $templates->saveTemplate(
                (string) $request->input('name', ''),
                (string) $request->input('description', ''),
                (string) ($request->user()?->username ?? 'admin'),
                $bundle
            );
        } catch (InvalidArgumentException $e) {
            return response()->json(['error' => $e->getMessage()], 422);
        } catch (RuntimeException $e) {
            return response()->json(['error' => $e->getMessage()], 500);
        }

        return response()->json(['ok' => true, 'template' => $tpl]);
    }

    public function applyTemplate(
        string $id,
        Request $request,
        UserPreferences $prefs,
        JumpHostStore $jumps,
        SettingsTemplates $templates
    ): JsonResponse {
        abort_unless(
            WebSshServiceProvider::isEnabled() && AccessGuard::canUse($request->user()),
            403
        );

        $tpl = $templates->findTemplate($id);
        if ($tpl === null) {
            return response()->json(['error' => 'Template not found.'], 404);
        }

        $mode = (string) $request->input('mode', 'merge');
        try {
            $counts = $templates->applyBundle($request->user(), $tpl['bundle'], $mode, $prefs, $jumps);
        } catch (InvalidArgumentException $e) {
            return response()->json(['error' => $e->getMessage()], 422);
        }

        return response()->json(['ok' => true, 'template' => $tpl['name'], 'counts' => $counts]);
    }

    public function destroyTemplate(string $id, Request $request, SettingsTemplates $templates): JsonResponse
    {
        abort_unless(
            WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($request->user(), 'templates.manage'),
            403
        );

        $deleted = $templates->deleteTemplate($id);

        return response()->json(['ok' => $deleted], $deleted ? 200 : 404);
    }

    public function importIterm2Theme(Request $request, UserPreferences $prefs): JsonResponse
    {
        abort_unless(
            WebSshServiceProvider::isEnabled() && AccessGuard::canUse($request->user()),
            403
        );

        $profile = $request->input('profile');
        if (! is_array($profile)) {
            return response()->json(['error' => 'Invalid iTerm2 JSON profile.'], 422);
        }

        try {
            $palette = UserPreferences::parseIterm2Json($profile);
            $saved = $prefs->saveCustomTheme($request->user(), $palette);
            $current = $prefs->getSettings($request->user());
            $current['theme'] = 'custom';
            $prefs->saveSettings($request->user(), $current);
        } catch (InvalidArgumentException $e) {
            return response()->json(['error' => $e->getMessage()], 422);
        }

        return response()->json(['ok' => true, 'theme' => $saved]);
    }
}
