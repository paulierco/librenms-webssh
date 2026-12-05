<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use InvalidArgumentException;
use LibreNMS\Plugins\WebSsh\Services\AccessGuard;
use LibreNMS\Plugins\WebSsh\Services\UserPreferences;
use LibreNMS\Plugins\WebSsh\WebSshServiceProvider;

final class WebSshPreferencesController
{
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
}
