<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use InvalidArgumentException;
use LibreNMS\Plugins\WebSsh\Services\AccessGuard;
use LibreNMS\Plugins\WebSsh\Services\JumpHostStore;
use LibreNMS\Plugins\WebSsh\Services\KeyVault;
use LibreNMS\Plugins\WebSsh\Services\UserPreferences;
use LibreNMS\Plugins\WebSsh\WebSshServiceProvider;

final class WebSshPreferencesController
{
    public function index(Request $request, UserPreferences $prefs, KeyVault $vault, JumpHostStore $jumps): mixed
    {
        abort_unless(
            WebSshServiceProvider::isEnabled() && AccessGuard::canUse($request->user()),
            403
        );

        $user = $request->user();
        $allowSavedKeys = (bool) config('webssh.allow_saved_keys', true);
        $allowUserJumps = (bool) config('webssh.allow_user_jump_hosts', true);

        return view('webssh::settings.index', [
            'userSettings' => $prefs->getSettings($user),
            'osUsernames' => $prefs->getOsUsernames($user),
            'librenmsUser' => (string) ($user?->username ?? ''),
            'themes' => UserPreferences::THEMES,
            'osGroups' => UserPreferences::OS_GROUPS,
            'registeredOses' => $prefs->registeredOsList(),
            'allUserSnippets' => $prefs->getSnippets($user),
            'savedKeys' => $allowSavedKeys ? $vault->listForUser($user) : [],
            'allowSavedKeys' => $allowSavedKeys,
            'userJumpHosts' => $allowUserJumps ? $jumps->userHosts($user) : [],
            'allowUserJumps' => $allowUserJumps,
            'auditEnabled' => (bool) config('webssh.audit_enabled', true),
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
            'theme',
            'copy_on_select',
        ]));

        return response()->json(['ok' => true, 'settings' => $saved]);
    }

    public function storeSnippet(Request $request, UserPreferences $prefs): JsonResponse
    {
        abort_unless(
            WebSshServiceProvider::isEnabled() && AccessGuard::canUse($request->user()),
            403
        );

        try {
            $snippet = $prefs->addSnippet($request->user(), $request->only(['label', 'command', 'os']));
        } catch (InvalidArgumentException $e) {
            return response()->json(['error' => $e->getMessage()], 422);
        }

        return response()->json(['ok' => true, 'snippet' => $snippet]);
    }

    public function destroySnippet(string $id, Request $request, UserPreferences $prefs): JsonResponse
    {
        abort_unless(
            WebSshServiceProvider::isEnabled() && AccessGuard::canUse($request->user()),
            403
        );

        $deleted = $prefs->deleteSnippet($request->user(), $id);

        return response()->json(['ok' => $deleted], $deleted ? 200 : 404);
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
            && config('webssh.allow_user_jump_hosts', true)
            && AccessGuard::canUse($request->user()),
            403
        );

        try {
            $jump = $jumps->store($request->user(), $request->only(['name', 'host', 'port', 'username']));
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
}
