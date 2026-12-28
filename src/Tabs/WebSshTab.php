<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Tabs;

use App\Models\Device;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use LibreNMS\Interfaces\UI\DeviceTab;
use LibreNMS\Plugins\WebSsh\Services\AccessGuard;
use LibreNMS\Plugins\WebSsh\Services\AuditLogReader;
use LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore;
use LibreNMS\Plugins\WebSsh\Services\CommandSnippets;
use LibreNMS\Plugins\WebSsh\Services\DeviceContext;
use LibreNMS\Plugins\WebSsh\Services\JumpHostStore;
use LibreNMS\Plugins\WebSsh\Services\KeyVault;
use LibreNMS\Plugins\WebSsh\Services\TargetResolver;
use LibreNMS\Plugins\WebSsh\Services\UserPreferences;
use LibreNMS\Plugins\WebSsh\Services\WebSshPolicy;
use LibreNMS\Plugins\WebSsh\WebSshServiceProvider;

final class WebSshTab implements DeviceTab
{
    public function visible(Device $device): bool
    {
        return WebSshServiceProvider::isEnabled()
            && config('webssh.device_tab', true)
            && WebSshPolicy::allows(auth()->user(), 'connect')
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
        $user = $request->user();
        $prefs = app(UserPreferences::class);
        $userSettings = $prefs->getSettings($user);
        $osUsernames = $prefs->getOsUsernames($user);
        $allUserSnippets = $prefs->getSnippets($user);
        $customSnippets = UserPreferences::snippetsForOs($allUserSnippets, $device->os ?? null);
        $history = config('webssh.audit_enabled', true)
            ? app(AuditLogReader::class)->recent((int) $device->device_id, 30, $user)
            : [];

        $librenmsUser = (string) ($user?->username ?? '');
        $defaultUser = UserPreferences::resolveUsernameForDevice(
            $osUsernames,
            $userSettings,
            $device->os ?? null,
            $librenmsUser,
            is_array($target) ? ($target['username'] ?? null) : null,
            $prefs->getDeviceUsername($user, (int) $device->device_id)
        );

        $allowSavedKeys = (bool) config('webssh.allow_saved_keys', true);
        $savedKeys = $allowSavedKeys ? app(KeyVault::class)->listForUser($user) : [];
        $allowUserJumps = (bool) config('webssh.allow_user_jump_hosts', false);
        $jumpStore = app(JumpHostStore::class);
        $jumpHosts = $jumpStore->allForUser($user);
        $userJumpHosts = $jumpStore->userHosts($user);

        if (is_array($target) && empty($target['jump']) && ! empty($target['host'])) {
            $autoJump = JumpHostStore::matchAutoJump($jumpHosts, (string) $target['host']);
            if ($autoJump !== null) {
                $target['jump'] = $autoJump;
            }
        }

        return [
            'target' => $target,
            'snippets' => CommandSnippets::forOs($device->os ?? null),
            'customSnippets' => $customSnippets,
            'allUserSnippets' => $allUserSnippets,
            'savedKeys' => $savedKeys,
            'allowSavedKeys' => $allowSavedKeys,
            'jumpHosts' => $jumpHosts,
            'userJumpHosts' => $userJumpHosts,
            'allowUserJumps' => $allowUserJumps,
            'userSettings' => $userSettings,
            'customTheme' => $prefs->getCustomTheme($user),
            'osUsernames' => $osUsernames,
            'librenmsUser' => $librenmsUser,
            'themes' => UserPreferences::THEMES,
            'osGroups' => UserPreferences::OS_GROUPS,
            'registeredOses' => $prefs->registeredOsList($device->os ?? null),
            'deviceOs' => strtolower(trim((string) ($device->os ?? ''))),
            'defaultUser' => $defaultUser,
            'wsPath' => (string) config('webssh.ws_path', '/plugin/webssh/ws'),
            'idleTimeout' => (int) config('webssh.idle_timeout_seconds', 3600),
            'allowLegacyCrypto' => (bool) config('webssh.allow_legacy_crypto', false) || (is_array($target) && ! empty($target['legacy'])),
            'allowShareRw' => WebSshPolicy::allows($user, 'share.rw'),
            'canWatch' => WebSshPolicy::allows($user, 'watch'),
            'canBreakGlass' => WebSshPolicy::allows($user, 'break_glass'),
            'isSensitiveDevice' => ChangeApprovalStore::isSensitiveDevice($device),
            'sensitiveReasonPattern' => (string) config('webssh.sensitive_reason_pattern', '^CHG-\d+'),
            'deviceContext' => DeviceContext::forDevice($device),
            'auditEnabled' => (bool) config('webssh.audit_enabled', true),
            'isAdmin' => AccessGuard::isAdmin($user),
            'history' => $history,
        ];
    }
}
