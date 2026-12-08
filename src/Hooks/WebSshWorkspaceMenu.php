<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Hooks;

use App\Models\User;
use LibreNMS\Plugins\WebSsh\Services\AccessGuard;
use LibreNMS\Plugins\WebSsh\WebSshServiceProvider;

final class WebSshWorkspaceMenu extends \App\Plugins\Hooks\MenuEntryHook
{
    public string $view = 'hooks.menu-workspace';

    public function authorize(User $user): bool
    {
        $current = auth()->user();

        return WebSshServiceProvider::isEnabled()
            && AccessGuard::canUse($current);
    }

    public function data(): array
    {
        return [];
    }
}
