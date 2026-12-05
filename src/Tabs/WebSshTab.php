<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Tabs;

use App\Models\Device;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use LibreNMS\Interfaces\UI\DeviceTab;
use LibreNMS\Plugins\WebSsh\Services\AccessGuard;
use LibreNMS\Plugins\WebSsh\Services\AuditLogReader;
use LibreNMS\Plugins\WebSsh\Services\CommandSnippets;
use LibreNMS\Plugins\WebSsh\Services\TargetResolver;
use LibreNMS\Plugins\WebSsh\WebSshServiceProvider;

final class WebSshTab implements DeviceTab
{
    public function visible(Device $device): bool
    {
        return WebSshServiceProvider::isEnabled()
            && config('webssh.device_tab', true)
            && AccessGuard::canUse(auth()->user())
            && Gate::allows('view', $device);
    }

    public function slug(): string { return 'webssh'; }
    public function icon(): string { return 'fa-terminal'; }
    public function name(): string { return 'SSH'; }

    public function data(Device $device, Request $request): array
    {
        Gate::authorize('view', $device);
        abort_unless($this->visible($device), 403);

        $resolver = app(TargetResolver::class);
        $target = $resolver->resolve($device);
        $history = config('webssh.audit_enabled', true)
            ? app(AuditLogReader::class)->recent((int) $device->device_id, 30)
            : [];

        return [
            'target' => $target,
            'snippets' => CommandSnippets::forOs($device->os ?? null),
            'defaultUser' => (string) ($request->user()?->username ?? ''),
            'wsPath' => (string) config('webssh.ws_path', '/plugin/webssh/ws'),
            'idleTimeout' => (int) config('webssh.idle_timeout_seconds', 900),
            'allowLegacyCrypto' => (bool) config('webssh.allow_legacy_crypto', true),
            'auditEnabled' => (bool) config('webssh.audit_enabled', true),
            'history' => $history,
        ];
    }
}
