<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Http\Controllers;

use App\Models\Device;
use App\Models\DeviceGroup;
use App\Models\Link;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Log;
use InvalidArgumentException;
use LibreNMS\Plugins\WebSsh\Services\AccessGuard;
use LibreNMS\Plugins\WebSsh\Services\AdhocPolicyStore;
use LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore;
use LibreNMS\Plugins\WebSsh\Services\DeviceContext;
use LibreNMS\Plugins\WebSsh\Services\JumpHostStore;
use LibreNMS\Plugins\WebSsh\Services\KeyVault;
use LibreNMS\Plugins\WebSsh\Services\ProxyHealth;
use LibreNMS\Plugins\WebSsh\Services\RedactionPolicy;
use LibreNMS\Plugins\WebSsh\Services\SnapshotStore;
use LibreNMS\Plugins\WebSsh\Services\TargetResolver;
use LibreNMS\Plugins\WebSsh\Services\TextLimit;
use LibreNMS\Plugins\WebSsh\Services\TicketSigner;
use LibreNMS\Plugins\WebSsh\Services\TroubleshootingPlaybooks;
use LibreNMS\Plugins\WebSsh\Services\UserPreferences;
use LibreNMS\Plugins\WebSsh\Services\WebSshPolicy;
use LibreNMS\Plugins\WebSsh\WebSshServiceProvider;
use RuntimeException;
use Throwable;

final class WebSshWorkspaceController
{
    private const SENSITIVE_DNS_TTL_SECONDS = 60;

    /** @return list<string> */
    private static function resolveSensitiveHostnameCached(string $hostname): array
    {
        $key = strtolower(trim($hostname));
        if ($key === '') {
            return [];
        }
        $cacheKey = 'webssh:sensitive_dns:'.sha1($key);
        $cacheAvailable = class_exists(Cache::class);
        if ($cacheAvailable) {
            try {
                $cached = Cache::get($cacheKey);
                if (is_array($cached) && $cached !== []) {
                    return array_values(array_filter(array_map('strval', $cached), static fn (string $v): bool => $v !== ''));
                }
            } catch (Throwable) {
                $cacheAvailable = false;
            }
        }

        $ips = JumpHostStore::resolveHostIps($hostname);
        if ($ips !== [] && $cacheAvailable) {
            try {
                Cache::put($cacheKey, $ips, self::SENSITIVE_DNS_TTL_SECONDS);
            } catch (Throwable) {
                // Cache unavailable; return resolved IPs directly.
            }
        }

        return $ips;
    }
    public function index(
        Request $request,
        UserPreferences $prefs,
        KeyVault $vault,
        JumpHostStore $jumps,
        TargetResolver $resolver
    ): mixed {
        return $this->renderWorkspace($request, $prefs, $vault, $jumps, $resolver, false);
    }

    /** Standalone Workspace app shell with its own Web App Manifest (installable PWA, no service worker). */
    public function app(
        Request $request,
        UserPreferences $prefs,
        KeyVault $vault,
        JumpHostStore $jumps,
        TargetResolver $resolver
    ): mixed {
        return $this->renderWorkspace($request, $prefs, $vault, $jumps, $resolver, true);
    }

    /** Derive the Web App Manifest scope from the standalone Workspace path (handles subpath hosting). */
    public static function manifestScope(string $appPath): string
    {
        return rtrim(dirname($appPath), '/').'/';
    }

    /** Serve the WebSSH Workspace Web App Manifest for the standalone installable app window. */
    public function manifest(Request $request): Response
    {
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'connect'), 403);

        $rawPath = parse_url((string) route('webssh.workspace.app'), PHP_URL_PATH);
        $appPath = is_string($rawPath) && $rawPath !== '' ? $rawPath : '/plugin/webssh/app';
        $scope = self::manifestScope($appPath);
        $version = ProxyHealth::installedVersion();

        $manifest = [
            'id' => $appPath,
            'name' => 'LibreNMS WebSSH Workspace',
            'short_name' => 'WebSSH',
            'description' => 'SSH workspace for LibreNMS devices with centralized session history.',
            'start_url' => $appPath,
            'scope' => $scope,
            'display' => 'standalone',
            'background_color' => '#11151d',
            'theme_color' => '#11151d',
            'icons' => [
                [
                    'src' => route('webssh.asset', ['file' => 'webssh-icon-192.png', 'v' => $version]),
                    'sizes' => '192x192',
                    'type' => 'image/png',
                    'purpose' => 'any',
                ],
                [
                    'src' => route('webssh.asset', ['file' => 'webssh-icon-512.png', 'v' => $version]),
                    'sizes' => '512x512',
                    'type' => 'image/png',
                    'purpose' => 'any',
                ],
                [
                    'src' => route('webssh.asset', ['file' => 'webssh-icon.svg', 'v' => $version]),
                    'sizes' => 'any',
                    'type' => 'image/svg+xml',
                    'purpose' => 'any',
                ],
            ],
        ];

        $json = json_encode($manifest, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR);

        return response($json, 200, [
            'Content-Type' => 'application/manifest+json; charset=UTF-8',
            'Cache-Control' => 'private, max-age=300',
            'X-Content-Type-Options' => 'nosniff',
        ]);
    }

    private function renderWorkspace(
        Request $request,
        UserPreferences $prefs,
        KeyVault $vault,
        JumpHostStore $jumps,
        TargetResolver $resolver,
        bool $standalone
    ): mixed {
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'connect'), 403);

        $favoriteIds = $prefs->getFavorites($user);
        $recentIds = $prefs->getRecents($user);
        $rawWorkspaces = $prefs->getWorkspaces($user);

        $allIds = array_merge($favoriteIds, $recentIds);
        foreach ($rawWorkspaces as $ws) {
            $allIds = array_merge($allIds, $ws['device_ids']);
        }
        $allIds = array_values(array_unique(array_filter($allIds, static fn (int $id): bool => $id > 0)));

        $devUsers = $prefs->getDeviceUsernames($user);
        $osRules = $prefs->getOsUsernames($user);
        $userSettings = $prefs->getSettings($user);
        $librenmsUser = (string) ($user?->username ?? '');
        $jumpHosts = $jumps->allForUser($user);

        /** @var array<int, array<string, mixed>> $deviceMap */
        $deviceMap = [];
        if ($allIds !== []) {
            $models = Device::query()
                ->with('location')
                ->select(['device_id', 'hostname', 'sysName', 'display', 'os', 'ip', 'location_id', 'status'])
                ->where('disabled', 0)
                ->whereIn('device_id', $allIds)
                ->get();
            foreach ($models as $dev) {
                if (! Gate::allows('view', $dev)) {
                    continue;
                }
                $formatted = $this->formatDevice($dev, $resolver, $devUsers, $osRules, $userSettings, $librenmsUser, $jumpHosts);
                if ($formatted !== null) {
                    $deviceMap[(int) $dev->device_id] = $formatted;
                }
            }
        }

        $favorites = [];
        foreach ($favoriteIds as $id) {
            if (isset($deviceMap[$id])) {
                $favorites[] = $deviceMap[$id];
            }
        }

        $recents = [];
        foreach ($recentIds as $id) {
            if (isset($deviceMap[$id])) {
                $recents[] = $deviceMap[$id];
            }
        }

        $workspaces = [];
        foreach ($rawWorkspaces as $ws) {
            $devices = [];
            foreach ($ws['device_ids'] as $id) {
                if (isset($deviceMap[$id])) {
                    $devices[] = $deviceMap[$id];
                }
            }
            $workspaces[] = [
                'id' => $ws['id'],
                'name' => $ws['name'],
                'layout' => $ws['layout'],
                'device_ids' => $ws['device_ids'],
                'devices' => $devices,
            ];
        }

        $groups = [];
        if (class_exists(DeviceGroup::class)) {
            try {
                $groupModels = DeviceGroup::query()
                    ->withCount('devices')
                    ->orderBy('name')
                    ->get(['id', 'name']);
                foreach ($groupModels as $g) {
                    $groups[] = [
                        'id' => (int) $g->id,
                        'name' => (string) $g->name,
                        'count' => (int) ($g->devices_count ?? 0),
                    ];
                }
            } catch (Throwable) {
                $groups = [];
            }
        }

        $allowSavedKeys = (bool) config('webssh.allow_saved_keys', true);
        $savedKeys = $allowSavedKeys ? $vault->listForUser($user) : [];

        $initialDevice = null;
        $initialDeviceId = (int) $request->query('device', '0');
        if ($initialDeviceId > 0) {
            if (isset($deviceMap[$initialDeviceId])) {
                $initialDevice = $deviceMap[$initialDeviceId];
            } else {
                $initDev = Device::query()
                    ->with('location')
                    ->select(['device_id', 'hostname', 'sysName', 'display', 'os', 'ip', 'location_id', 'status'])
                    ->where('disabled', 0)
                    ->find($initialDeviceId);
                if ($initDev !== null && Gate::allows('view', $initDev)) {
                    $initialDevice = $this->formatDevice($initDev, $resolver, $devUsers, $osRules, $userSettings, $librenmsUser, $jumpHosts);
                }
            }
        }
        $initialPort = trim((string) preg_replace('/[\x00-\x1f\x7f]/', '', (string) $request->query('port', '')));
        if (strlen($initialPort) > 64) {
            $initialPort = TextLimit::bytes($initialPort, 64);
        }

        $adhocStore = app(AdhocPolicyStore::class);
        $adhocPolicy = $adhocStore->get();

        return view('webssh::workspace.index', [
            'favorites' => $favorites,
            'favoriteIds' => array_map(static fn (array $d): int => (int) $d['device_id'], $favorites),
            'recents' => $recents,
            'groups' => $groups,
            'workspaces' => $workspaces,
            'initialDevice' => $initialDevice,
            'initialPort' => $initialPort,
            'playbooks' => TroubleshootingPlaybooks::catalog(),
            'osRegistry' => TroubleshootingPlaybooks::OS_REGISTRY,
            'canBroadcast' => WebSshPolicy::allows($user, 'broadcast'),
            'canAdhoc' => WebSshPolicy::allows($user, 'adhoc'),
            'canBulk' => WebSshPolicy::allows($user, 'bulk'),
            'canShare' => WebSshPolicy::allows($user, 'share.ro') || WebSshPolicy::allows($user, 'share.rw'),
            'adhocPolicy' => $adhocPolicy,
            'savedKeys' => $savedKeys,
            'allowSavedKeys' => $allowSavedKeys,
            'jumpHosts' => $jumpHosts,
            'userSettings' => $userSettings,
            'customTheme' => $prefs->getCustomTheme($user),
            'allowLegacyCrypto' => (bool) config('webssh.allow_legacy_crypto', false),
            'allowShareRw' => WebSshPolicy::allows($user, 'share.rw'),
            'canBreakGlass' => WebSshPolicy::allows($user, 'break_glass'),
            'sensitiveReasonPattern' => (string) config('webssh.sensitive_reason_pattern', '^CHG-\d+'),
            'wsPath' => (string) config('webssh.ws_path', '/plugin/webssh/ws'),
            'idleTimeout' => (int) config('webssh.idle_timeout_seconds', 3600),
            'maxTabs' => max(2, min(16, (int) config('webssh.workspace_max_tabs', 8))),
            'isAdmin' => AccessGuard::isAdmin($user),
            'auditEnabled' => (bool) config('webssh.audit_enabled', true),
            'standalone' => $standalone,
            'wsLayout' => $standalone ? 'webssh::layouts.standalone' : 'layouts.librenmsv1',
        ]);
    }

    /** Lazy-load accessible devices inside a LibreNMS DeviceGroup folder. */
    public function groupDevices(
        int $group,
        Request $request,
        UserPreferences $prefs,
        JumpHostStore $jumps,
        TargetResolver $resolver
    ): JsonResponse {
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'connect'), 403);

        if (! class_exists(DeviceGroup::class)) {
            return response()->json(['devices' => []]);
        }

        $grp = DeviceGroup::query()->find($group);
        if ($grp === null) {
            return response()->json(['error' => 'Device group not found.'], 404);
        }

        $devUsers = $prefs->getDeviceUsernames($user);
        $osRules = $prefs->getOsUsernames($user);
        $userSettings = $prefs->getSettings($user);
        $librenmsUser = (string) ($user?->username ?? '');
        $jumpHosts = $jumps->allForUser($user);

        // Count all non-disabled devices in the group that this user may view (without the 100-row UI cap).
        $totalQuery = $grp->devices()->where('devices.disabled', 0);
        if ($user !== null && ! AccessGuard::isAdmin($user) && method_exists(Device::class, 'scopeHasAccess')) {
            $totalQuery->hasAccess($user);
            $totalAccessible = (int) $totalQuery->count();
        } elseif ($user !== null && ! AccessGuard::isAdmin($user)) {
            $totalAccessible = 0;
            foreach ($totalQuery->select(['devices.device_id'])->get() as $d) {
                if (Gate::allows('view', $d)) {
                    $totalAccessible++;
                }
            }
        } else {
            $totalAccessible = (int) $totalQuery->count();
        }

        // Qualify devices.* columns because device_group_device also has device_id.
        $models = $grp->devices()
            ->with('location')
            ->select([
                'devices.device_id',
                'devices.hostname',
                'devices.sysName',
                'devices.display',
                'devices.os',
                'devices.ip',
                'devices.location_id',
                'devices.status',
            ])
            ->where('devices.disabled', 0)
            ->orderBy('devices.hostname')
            ->limit(100)
            ->get();

        $out = [];
        foreach ($models as $dev) {
            if (! Gate::allows('view', $dev)) {
                continue;
            }
            $formatted = $this->formatDevice($dev, $resolver, $devUsers, $osRules, $userSettings, $librenmsUser, $jumpHosts);
            if ($formatted !== null) {
                $out[] = $formatted;
            }
        }

        return response()->json(['devices' => $out, 'total' => $totalAccessible]);
    }

    /** Pin or unpin a device in the current user's Favorites sidebar. */
    public function toggleFavorite(
        Device $device,
        Request $request,
        UserPreferences $prefs,
        JumpHostStore $jumps,
        TargetResolver $resolver
    ): JsonResponse {
        Gate::authorize('view', $device);
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'connect') && $user !== null, 403);

        $res = $prefs->toggleFavorite($user, (int) $device->device_id);
        $formatted = null;
        if ($res['favorited']) {
            $device->loadMissing('location');
            $formatted = $this->formatDevice(
                $device,
                $resolver,
                $prefs->getDeviceUsernames($user),
                $prefs->getOsUsernames($user),
                $prefs->getSettings($user),
                (string) ($user->username ?? ''),
                $jumps->allForUser($user)
            );
        }

        return response()->json([
            'ok' => true,
            'favorited' => $res['favorited'],
            'favorites' => $res['favorites'],
            'device' => $formatted,
        ]);
    }

    /** Save or update a named workspace layout (devices + layout mode, never credentials). */
    public function saveLayout(Request $request, UserPreferences $prefs): JsonResponse
    {
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'connect') && $user !== null, 403);

        try {
            $ws = $prefs->saveWorkspace($user, [
                'id' => (string) $request->input('id', ''),
                'name' => (string) $request->input('name', ''),
                'layout' => (string) $request->input('layout', 'single'),
                'device_ids' => $request->input('device_ids', []),
            ]);
        } catch (InvalidArgumentException $e) {
            return response()->json(['error' => $e->getMessage()], 422);
        }

        return response()->json(['ok' => true, 'workspace' => $ws]);
    }

    /** Delete a named workspace layout. */
    public function destroyLayout(string $id, Request $request, UserPreferences $prefs): JsonResponse
    {
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'connect') && $user !== null, 403);

        $deleted = $prefs->deleteWorkspace($user, $id);

        return response()->json(['ok' => $deleted], $deleted ? 200 : 404);
    }

    /**
     * Return LLDP/CDP neighboring devices known to LibreNMS for the active workspace device.
     */
    public function neighbors(
        Device $device,
        Request $request,
        UserPreferences $prefs,
        JumpHostStore $jumps,
        TargetResolver $resolver
    ): JsonResponse {
        Gate::authorize('view', $device);
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'connect'), 403);

        if (! class_exists(Link::class)) {
            return response()->json(['neighbors' => []]);
        }

        $devUsers = $prefs->getDeviceUsernames($user);
        $osRules = $prefs->getOsUsernames($user);
        $userSettings = $prefs->getSettings($user);
        $librenmsUser = (string) ($user?->username ?? '');
        $jumpHosts = $jumps->allForUser($user);

        $out = [];
        try {
            $links = Link::query()
                ->where('local_device_id', (int) $device->device_id)
                ->where('remote_device_id', '>', 0)
                ->limit(60)
                ->get(['local_port_id', 'remote_device_id', 'remote_port', 'protocol']);
            $remoteIds = array_values(array_unique($links->pluck('remote_device_id')->map(static fn ($v): int => (int) $v)->all()));
            if ($remoteIds !== []) {
                $remoteDevs = Device::query()
                    ->with('location')
                    ->select(['device_id', 'hostname', 'sysName', 'display', 'os', 'ip', 'location_id', 'status'])
                    ->where('disabled', 0)
                    ->whereIn('device_id', $remoteIds)
                    ->get()
                    ->keyBy('device_id');

                $seen = [];
                foreach ($links as $lnk) {
                    $rid = (int) $lnk->remote_device_id;
                    if (isset($seen[$rid]) || $rid === (int) $device->device_id) {
                        continue;
                    }
                    $rDev = $remoteDevs->get($rid);
                    if ($rDev === null || ! Gate::allows('view', $rDev)) {
                        continue;
                    }
                    $formatted = $this->formatDevice($rDev, $resolver, $devUsers, $osRules, $userSettings, $librenmsUser, $jumpHosts);
                    if ($formatted === null) {
                        continue;
                    }
                    $seen[$rid] = true;
                    $formatted['remote_port'] = (string) ($lnk->remote_port ?? '');
                    $formatted['protocol'] = strtoupper((string) ($lnk->protocol ?? 'LLDP'));
                    $out[] = $formatted;
                }
            }
        } catch (Throwable) {
            $out = [];
        }

        return response()->json(['neighbors' => $out]);
    }

    /** List persistent historical diagnostic snapshots for a device. */
    public function listSnapshots(Device $device, Request $request, SnapshotStore $store): JsonResponse
    {
        Gate::authorize('view', $device);
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'connect'), 403);

        return response()->json(['snapshots' => $store->listForDevice((int) $device->device_id, $user)]);
    }

    /** Save a persistent diagnostic snapshot for historical Before/After comparison. */
    public function storeSnapshot(Device $device, Request $request, SnapshotStore $store): JsonResponse
    {
        Gate::authorize('view', $device);
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'connect') && $user !== null, 403);

        try {
            $saved = $store->save([
                'device_id' => (int) $device->device_id,
                'hostname' => (string) $device->hostname,
                'os' => (string) ($device->os ?? ''),
                'label' => (string) $request->input('label', ''),
                'tag' => (string) $request->input('tag', 'other'),
                'uid' => (int) ($user->user_id ?? $user->id ?? 0),
                'user' => (string) ($user->username ?? 'user'),
                'text' => (string) $request->input('text', ''),
            ]);
        } catch (InvalidArgumentException $e) {
            return response()->json(['error' => $e->getMessage()], 422);
        }

        return response()->json(['ok' => true, 'snapshot' => $saved], 201);
    }

    /** Delete a saved diagnostic snapshot (owner or admin only). */
    public function destroySnapshot(string $id, Request $request, SnapshotStore $store): JsonResponse
    {
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'connect') && $user !== null, 403);

        $snap = $store->find($id);
        if ($snap === null) {
            return response()->json(['error' => 'Snapshot not found.'], 404);
        }
        $device = Device::query()->find((int) ($snap['device_id'] ?? 0));
        if ($device !== null && ! Gate::allows('view', $device)) {
            abort(403);
        }
        $uid = (int) ($user->user_id ?? $user->id ?? 0);
        if (! AccessGuard::isAdmin($user) && (int) ($snap['uid'] ?? -1) !== $uid) {
            return response()->json(['error' => 'Only the snapshot author or an admin can delete it.'], 403);
        }

        return response()->json(['ok' => $store->delete($id)]);
    }

    /**
     * Mint a short-lived HMAC ticket for an Ad-hoc Quick Connect target (non-LibreNMS IP/host)
     * strictly validated against the admin AdhocPolicyStore (role gate, CIDR allowlist, allowed ports, DNS pinning).
     */
    public function adhocTicket(Request $request, AdhocPolicyStore $adhocStore, JumpHostStore $jumps, KeyVault $vault): JsonResponse
    {
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && $user !== null, 403);

        $policy = $adhocStore->get();
        if (! WebSshPolicy::allows($user, 'adhoc')) {
            return response()->json(['error' => 'Ad-hoc Quick Connect is disabled or not permitted for your role.'], 403);
        }
        if (! AccessGuard::clientIpAllowed($request->ip())) {
            Log::warning('[WebSSH] Connection denied by WEBSSH_ALLOWED_CLIENT_CIDRS.', [
                'endpoint' => 'workspace.adhoc_ticket',
                'user' => (string) ($user->username ?? ''),
                'ip' => (string) ($request->ip() ?? ''),
            ]);

            return response()->json(['error' => 'WebSSH connections are not allowed from your IP address.'], 403);
        }

        $cmdPolicy = WebSshPolicy::commandPolicyFor($user);
        if (is_array($cmdPolicy) && ! empty($cmdPolicy['invalid'])) {
            return response()->json(['error' => 'Invalid WEBSSH_COMMAND_POLICIES configuration for your role; connection refused (fail-closed).'], 422);
        }

        $rawHost = trim((string) $request->input('host', ''));
        $port = (int) $request->input('port', 22);
        try {
            $validated = $adhocStore->validateTarget($rawHost, $port, $policy);
        } catch (InvalidArgumentException $e) {
            return response()->json(['error' => $e->getMessage()], 422);
        }

        // Block bypassing sensitive-device change approvals via Ad-hoc Quick Connect (fail-closed on lookup errors).
        // Query ONLY devices in the configured sensitive groups in a single query selecting only needed columns.
        $rawSensitiveGroups = trim((string) config('webssh.sensitive_groups', ''));
        if ($rawSensitiveGroups !== '') {
            $groupTokens = array_values(array_filter(array_map(
                static fn (string $s): string => strtolower(trim($s)),
                explode(',', $rawSensitiveGroups)
            )));
            if ($groupTokens !== []) {
                $nameTargets = $groupTokens;
                $idTargets = array_values(array_map('intval', array_filter($groupTokens, static fn (string $t): bool => ctype_digit($t))));
                try {
                    $targetBin = @inet_pton($validated['ip']);
                    $targetIsV6 = filter_var($validated['ip'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
                    $targetV6Expanded = '';
                    $targetV6Canonical = $validated['ip'];
                    if ($targetIsV6 && $targetBin !== false && strlen($targetBin) === 16) {
                        $canonical = @inet_ntop($targetBin);
                        if (is_string($canonical)) {
                            $targetV6Canonical = $canonical;
                        }
                        $hex = bin2hex($targetBin);
                        $targetV6Expanded = implode(':', str_split($hex, 4));
                    }

                    // Check all LibreNMS-known interface addresses (ipv4/ipv6) of sensitive devices in ONE query before DNS.
                    $altMatch = Device::query()
                        ->whereHas('groups', static function ($q) use ($nameTargets, $idTargets): void {
                            $q->where(static function ($sub) use ($nameTargets, $idTargets): void {
                                $placeholders = implode(',', array_fill(0, count($nameTargets), '?'));
                                $sub->whereRaw('LOWER(name) IN ('.$placeholders.')', $nameTargets);
                                if ($idTargets !== []) {
                                    $sub->orWhereIn('device_groups.id', $idTargets);
                                }
                            });
                        })
                        ->where(static function ($q) use ($validated, $targetIsV6, $targetV6Canonical, $targetV6Expanded): void {
                            if ($targetIsV6) {
                                $candidates = array_values(array_unique(array_filter([
                                    $validated['ip'],
                                    $targetV6Canonical,
                                    $targetV6Expanded,
                                    strtolower($validated['ip']),
                                    strtolower($targetV6Expanded),
                                ])));
                                $q->whereHas('ipv6', static function ($aq) use ($candidates): void {
                                    $aq->whereIn('ipv6_address', $candidates);
                                });
                            } else {
                                $q->whereHas('ipv4', static function ($aq) use ($validated): void {
                                    $aq->where('ipv4_address', $validated['ip']);
                                });
                            }
                        })
                        ->select(['device_id', 'hostname'])
                        ->first();
                    if ($altMatch !== null) {
                        return response()->json([
                            'error' => 'Target matches sensitive LibreNMS device "'.((string) $altMatch->hostname).'". Connect via its device page so sensitive-group approval controls apply.',
                            'sensitive_device' => true,
                        ], 403);
                    }

                    $resolver = app(TargetResolver::class);
                    $sensitiveDevices = Device::query()
                        ->whereHas('groups', static function ($q) use ($nameTargets, $idTargets): void {
                            $q->where(static function ($sub) use ($nameTargets, $idTargets): void {
                                $placeholders = implode(',', array_fill(0, count($nameTargets), '?'));
                                $sub->whereRaw('LOWER(name) IN ('.$placeholders.')', $nameTargets);
                                if ($idTargets !== []) {
                                    $sub->orWhereIn('device_groups.id', $idTargets);
                                }
                            });
                        })
                        ->select(['device_id', 'hostname', 'ip'])
                        ->get();

                    // Pass 1 (zero DNS): compare stored IPs and WEBSSH_DEVICE_MAP targets first.
                    /** @var list<array{dev:object,hostnames:list<string>,hasStoredIp:bool}> */
                    $dnsCandidates = [];
                    foreach ($sensitiveDevices as $dev) {
                        $ipCandidates = [];
                        $hostCandidates = [];

                        if (is_string($dev->ip ?? null) && $dev->ip !== '') {
                            if (filter_var($dev->ip, FILTER_VALIDATE_IP) !== false) {
                                $ipCandidates[] = $dev->ip;
                            } elseif (strlen($dev->ip) === 4 || strlen($dev->ip) === 16) {
                                $decodedIp = @inet_ntop($dev->ip);
                                if (is_string($decodedIp) && filter_var($decodedIp, FILTER_VALIDATE_IP) !== false) {
                                    $ipCandidates[] = $decodedIp;
                                }
                            }
                        }

                        $resolvedTarget = $resolver->resolve($dev);
                        if (is_array($resolvedTarget) && ! empty($resolvedTarget['host'])) {
                            $rHost = (string) $resolvedTarget['host'];
                            if (filter_var($rHost, FILTER_VALIDATE_IP) !== false) {
                                $ipCandidates[] = $rHost;
                            } else {
                                $hostCandidates[] = $rHost;
                            }
                        }

                        $devHost = trim((string) ($dev->hostname ?? ''));
                        if ($devHost !== '') {
                            if (filter_var($devHost, FILTER_VALIDATE_IP) !== false) {
                                $ipCandidates[] = $devHost;
                            } else {
                                $hostCandidates[] = $devHost;
                            }
                        }

                        foreach (array_unique($ipCandidates) as $cIp) {
                            $cBin = @inet_pton($cIp);
                            if (strcasecmp($cIp, $validated['ip']) === 0 || ($targetBin !== false && $cBin !== false && $targetBin === $cBin)) {
                                return response()->json([
                                    'error' => 'Target matches sensitive LibreNMS device "'.((string) $dev->hostname).'". Connect via its device page so sensitive-group approval controls apply.',
                                    'sensitive_device' => true,
                                ], 403);
                            }
                        }
                        foreach (array_unique($hostCandidates) as $cHost) {
                            if (strcasecmp($cHost, $validated['host']) === 0) {
                                return response()->json([
                                    'error' => 'Target matches sensitive LibreNMS device "'.((string) $dev->hostname).'". Connect via its device page so sensitive-group approval controls apply.',
                                    'sensitive_device' => true,
                                ], 403);
                            }
                        }

                        if ($hostCandidates !== []) {
                            $dnsCandidates[] = [
                                'dev' => $dev,
                                'hostnames' => array_values(array_unique($hostCandidates)),
                                'hasStoredIp' => $ipCandidates !== [],
                            ];
                        }
                    }

                    // Pass 2: resolve sensitive device hostnames only if nothing matched in Pass 1 (60s cache).
                    foreach ($dnsCandidates as $entry) {
                        $dev = $entry['dev'];
                        $resolvedAny = false;
                        foreach ($entry['hostnames'] as $cHost) {
                            $candIps = self::resolveSensitiveHostnameCached($cHost);
                            if ($candIps !== []) {
                                $resolvedAny = true;
                            }
                            foreach ($candIps as $cIp) {
                                $cBin = @inet_pton($cIp);
                                if ($cIp === $validated['ip'] || ($targetBin !== false && $cBin !== false && $targetBin === $cBin)) {
                                    return response()->json([
                                        'error' => 'Target matches sensitive LibreNMS device "'.((string) $dev->hostname).'". Connect via its device page so sensitive-group approval controls apply.',
                                        'sensitive_device' => true,
                                    ], 403);
                                }
                            }
                        }
                        if (! $entry['hasStoredIp'] && ! $resolvedAny) {
                            try {
                                if (class_exists(Log::class)) {
                                    Log::warning('[WebSSH] Sensitive device hostname could not be resolved during Quick Connect check.', [
                                        'device_id' => (int) ($dev->device_id ?? 0),
                                        'hostname' => (string) ($dev->hostname ?? ''),
                                    ]);
                                }
                            } catch (Throwable) {
                            }
                        }
                    }
                } catch (Throwable $e) {
                    try {
                        if (class_exists(Log::class)) {
                            Log::error('[WebSSH] Ad-hoc sensitive-device verification failed; refusing connection (fail-closed).', [
                                'target' => $validated['ip'],
                                'error' => $e->getMessage(),
                            ]);
                        }
                    } catch (Throwable) {
                    }

                    return response()->json([
                        'error' => 'Unable to verify sensitive-device policy; ad-hoc connection refused (fail-closed).',
                    ], 503);
                }
            }
        }

        $reason = trim((string) preg_replace('/[\x00-\x1f\x7f]/', '', (string) $request->input('reason', '')));
        if (strlen($reason) > 120) {
            $reason = TextLimit::bytes($reason, 120);
        }
        if (! empty($policy['require_reason']) && $reason === '') {
            return response()->json(['error' => 'A Reason / Ticket is required for ad-hoc Quick Connect sessions.'], 422);
        }

        $legacy = (bool) config('webssh.allow_legacy_crypto', false) && filter_var($request->input('legacy', false), FILTER_VALIDATE_BOOLEAN);
        $secret = (string) config('webssh.secret', '');
        $jumpClaim = null;
        $jumpId = trim((string) $request->input('jump_id', ''));
        if ($jumpId !== '') {
            $resolvedJump = $jumps->findForUser($user, $jumpId);
            if ($resolvedJump === null) {
                return response()->json(['error' => 'Selected jump host not found.'], 404);
            }
            $jScope = ($resolvedJump['scope'] ?? 'user') === 'global' ? 'global' : 'user';
            if ($jScope === 'user') {
                try {
                    $pinnedIp = JumpHostStore::assertUserJumpTargetSafe($resolvedJump['host'], (int) $resolvedJump['port']);
                } catch (InvalidArgumentException $e) {
                    return response()->json(['error' => $e->getMessage()], 422);
                }
                $jumpClaim = ['host' => $pinnedIp, 'display_host' => $resolvedJump['host'], 'port' => $resolvedJump['port'], 'scope' => $jScope];
            } else {
                $jumpClaim = ['host' => $resolvedJump['host'], 'port' => $resolvedJump['port'], 'scope' => $jScope];
            }
        }

        $plainKey = null;
        $savedKeyId = trim((string) $request->input('saved_key_id', ''));
        if ($savedKeyId !== '') {
            if (! config('webssh.allow_saved_keys', true)) {
                return response()->json(['error' => 'Saved SSH keys are disabled.'], 403);
            }
            try {
                $plainKey = $vault->retrievePlaintext($user, $savedKeyId);
            } catch (RuntimeException $e) {
                return response()->json(['error' => $e->getMessage()], 422);
            }
            if ($plainKey === null) {
                return response()->json(['error' => 'Saved SSH key not found.'], 404);
            }
        }

        $plainJumpKey = null;
        $savedJumpKeyId = trim((string) $request->input('saved_jump_key_id', ''));
        if ($jumpClaim !== null && $savedJumpKeyId !== '') {
            if (! config('webssh.allow_saved_keys', true)) {
                return response()->json(['error' => 'Saved SSH keys are disabled.'], 403);
            }
            try {
                $plainJumpKey = $vault->retrievePlaintext($user, $savedJumpKeyId);
            } catch (RuntimeException $e) {
                return response()->json(['error' => $e->getMessage()], 422);
            }
            if ($plainJumpKey === null) {
                return response()->json(['error' => 'Saved jump host SSH key not found.'], 404);
            }
        }

        $issued = TicketSigner::issue(
            [
                'uid' => (int) ($user->user_id ?? $user->id ?? 0),
                'user' => (string) ($user->username ?? 'user'),
                'device_id' => 0,
                'hostname' => $validated['host'],
                'host' => $validated['ip'],
                'port' => $validated['port'],
                'legacy' => $legacy,
                'jump' => $jumpClaim,
                'reason' => $reason,
                'ad_hoc' => true,
                'allow_trust_new_hostkey' => WebSshPolicy::allows($user, 'trust_hostkey'),
                'abilities' => WebSshPolicy::ticketAbilities($user),
                'cmd_policy' => $cmdPolicy,
                'redact' => app(RedactionPolicy::class)->shouldRedact(),
            ],
            $secret,
            (int) config('webssh.ticket_ttl_seconds', 30)
        );

        $sealedKey = $plainKey !== null ? KeyVault::sealForProxy($plainKey, $secret, $issued['jti']) : null;
        $sealedJumpKey = $plainJumpKey !== null ? KeyVault::sealForProxy($plainJumpKey, $secret, $issued['jti']) : null;

        return response()->json([
            'ticket' => $issued['ticket'],
            'expires_at' => $issued['expires_at'],
            'ws_path' => (string) config('webssh.ws_path', '/plugin/webssh/ws'),
            'host' => $validated['ip'],
            'port' => $validated['port'],
            'jump' => $jumpClaim,
            'sealed_key' => $sealedKey,
            'sealed_jump_key' => $sealedJumpKey,
        ]);
    }

    /**
     * @param array<int|string, string> $devUsers
     * @param list<array{os:string,mode:string,username:string}> $osRules
     * @param array<string, mixed> $userSettings
     * @param list<array<string, mixed>> $jumpHosts
     * @return array<string, mixed>|null
     */
    private function formatDevice(
        Device $dev,
        TargetResolver $resolver,
        array $devUsers,
        array $osRules,
        array $userSettings,
        string $librenmsUser,
        array $jumpHosts
    ): ?array {
        $t = $resolver->resolve($dev);
        if ($t === null) {
            return null;
        }
        $defJump = $t['jump'] ?? JumpHostStore::matchAutoJump($jumpHosts, (string) $t['host']) ?? '';
        $resolvedUser = UserPreferences::resolveUsernameForDevice(
            $osRules,
            $userSettings,
            $dev->os ?? null,
            $librenmsUser,
            $t['username'] ?? null,
            $devUsers[(string) $dev->device_id] ?? null
        );

        return [
            'device_id' => (int) $dev->device_id,
            'hostname' => (string) $dev->hostname,
            'host' => $t['host'],
            'port' => $t['port'],
            'legacy' => (bool) ($t['legacy'] ?? false),
            'os' => (string) ($dev->os ?? ''),
            'location' => (string) ($dev->location?->location ?? ''),
            'status' => (bool) ($dev->status ?? true),
            'username' => $resolvedUser,
            'jump' => $defJump,
            'ticket_url' => route('device.webssh.ticket', ['device' => $dev->device_id]),
            'ssh_url' => route('device.webssh', ['device' => $dev->device_id]),
            'context' => DeviceContext::forDevice($dev),
        ];
    }
}
