<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Hooks;

use App\Models\User;
use LibreNMS\Plugins\WebSsh\Services\AccessGuard;
use LibreNMS\Plugins\WebSsh\WebSshServiceProvider;

final class WebSshAuditMenu extends \App\Plugins\Hooks\MenuEntryHook
{
    public string $view = 'hooks.menu-audit';

    public function authorize(User $user): bool
    {
        // LibreNMS MenuComposer invokes MenuEntryHook::authorize() without passing the
        // authenticated user, so Laravel injects an empty User model. Read auth()->user().
        $current = auth()->user();

        return WebSshServiceProvider::isEnabled()
            && config('webssh.audit_enabled', true)
            && AccessGuard::canUse($current);
    }

    public function data(): array
    {
        return [];
    }
}
