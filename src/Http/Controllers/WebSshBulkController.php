<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Http\Controllers;

use App\Models\Device;
use App\Models\DeviceGroup;
use App\Models\Eventlog;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use InvalidArgumentException;
use LibreNMS\Plugins\WebSsh\Services\AccessGuard;
use LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore;
use LibreNMS\Plugins\WebSsh\Services\JumpHostStore;
use LibreNMS\Plugins\WebSsh\Services\KeyVault;
use LibreNMS\Plugins\WebSsh\Services\SessionInitProfiles;
use LibreNMS\Plugins\WebSsh\Services\SnapshotStore;
use LibreNMS\Plugins\WebSsh\Services\TargetResolver;
use LibreNMS\Plugins\WebSsh\Services\TextLimit;
use LibreNMS\Plugins\WebSsh\Services\TicketSigner;
use LibreNMS\Plugins\WebSsh\Services\UserPreferences;
use LibreNMS\Plugins\WebSsh\Services\WebSshPolicy;
use LibreNMS\Plugins\WebSsh\WebSshServiceProvider;
use RuntimeException;
use Throwable;

final class WebSshBulkController
{
    public const MAX_DEVICES = 25;

    public function index(
        Request $request,
        UserPreferences $prefs,
        KeyVault $vault,
        JumpHostStore $jumps
    ): mixed {
        $user = $request->user();
        abort_unless(
            WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'bulk'),
            403
        );

        $devices = [];
        try {
            $query = Device::query()
                ->select(['device_id', 'hostname', 'sysName', 'os', 'ip', 'status'])
                ->where('disabled', 0);
            if ($user !== null && method_exists(Device::class, 'scopeHasAccess')) {
                $query->hasAccess($user);
            }
            $query->orderBy('hostname')->limit(400);
            foreach ($query->get() as $dev) {
                if (Gate::allows('view', $dev)) {
                    $devices[] = [
                        'device_id' => (int) $dev->device_id,
                        'hostname' => (string) $dev->hostname,
                        'os' => (string) ($dev->os ?? ''),
                        'status' => (bool) ($dev->status ?? true),
                    ];
                }
            }
        } catch (Throwable) {
            $devices = [];
        }

        $groups = [];
        if (class_exists(DeviceGroup::class)) {
            try {
                $accessibleIds = null;
                if (! AccessGuard::isAdmin($user) && $user !== null) {
                    $accQuery = Device::query()->select(['device_id'])->where('disabled', 0);
                    if (method_exists(Device::class, 'scopeHasAccess')) {
                        $accQuery->hasAccess($user);
                        $accessibleIds = array_fill_keys(
                            $accQuery->pluck('device_id')->map(static fn ($id): int => (int) $id)->all(),
                            true
                        );
                    } else {
                        $accessibleIds = [];
                        foreach ($accQuery->get() as $d) {
                            if (Gate::allows('view', $d)) {
                                $accessibleIds[(int) $d->device_id] = true;
                            }
                        }
                    }
                }
                foreach (DeviceGroup::query()->with(['devices' => static fn ($q) => $q->select('devices.device_id')])->orderBy('name')->get() as $grp) {
                    $ids = $grp->devices->pluck('device_id')->map(static fn ($id): int => (int) $id)->all();
                    if ($accessibleIds !== null) {
                        $ids = array_values(array_filter($ids, static fn (int $id): bool => isset($accessibleIds[$id])));
                        if ($ids === []) {
                            continue;
                        }
                    }
                    $groups[] = [
                        'id' => (int) $grp->id,
                        'name' => (string) $grp->name,
                        'device_ids' => $ids,
                    ];
                }
            } catch (Throwable) {
                $groups = [];
            }
        }

        $userSettings = $prefs->getSettings($user);
        $defaultUser = $userSettings['default_username'] !== ''
            ? $userSettings['default_username']
            : (string) ($user?->username ?? '');

        return view('webssh::bulk.index', [
            'devices' => $devices,
            'groups' => $groups,
            'defaultUser' => $defaultUser,
            'allowSavedKeys' => (bool) config('webssh.allow_saved_keys', true),
            'savedKeys' => config('webssh.allow_saved_keys', true) ? $vault->listForUser($user) : [],
            'jumpHosts' => $jumps->allForUser($user),
            'allowLegacyCrypto' => (bool) config('webssh.allow_legacy_crypto', false),
            'canTrustHostKey' => WebSshPolicy::allows($user, 'trust_hostkey'),
            'maxDevices' => self::MAX_DEVICES,
        ]);
    }

    /**
     * Validate and prepare bulk execution request parameters, permissions, command policy,
     * jump-host pinning, sensitive-device checks, and break-glass notifications.
     *
     * @return array<string, mixed>|JsonResponse
     */
    private function prepareBulkExecution(
        Request $request,
        TargetResolver $resolver,
        KeyVault $vault,
        JumpHostStore $jumps
    ): array|JsonResponse {
        $user = $request->user();
        abort_unless(
            WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'bulk'),
            403
        );
        if (! AccessGuard::clientIpAllowed($request->ip())) {
            Log::warning('[WebSSH] Connection denied by WEBSSH_ALLOWED_CLIENT_CIDRS.', [
                'endpoint' => 'bulk.start',
                'user' => (string) ($user?->username ?? ''),
                'ip' => (string) ($request->ip() ?? ''),
            ]);

            return response()->json(['error' => 'WebSSH connections are not allowed from your IP address.'], 403);
        }

        $rawIds = $request->input('device_ids', []);
        if (! is_array($rawIds) || count($rawIds) === 0) {
            return response()->json(['error' => 'Select at least one device.'], 422);
        }
        $deviceIds = array_values(array_unique(array_filter(array_map('intval', $rawIds), static fn (int $id): bool => $id > 0)));
        if (count($deviceIds) === 0) {
            return response()->json(['error' => 'Select at least one device.'], 422);
        }
        if (count($deviceIds) > self::MAX_DEVICES) {
            return response()->json([
                'error' => 'You selected '.count($deviceIds).' devices. The limit is '.self::MAX_DEVICES.'.',
            ], 422);
        }

        $command = trim((string) $request->input('command', ''));
        if ($command === '' || strlen($command) > 1024) {
            return response()->json(['error' => 'Enter a command to execute (1–1024 characters).'], 422);
        }
        // Enforce role command policy guardrail in Bulk Runner (fail-closed on invalid policy).
        $cmdPolicy = WebSshPolicy::commandPolicyFor($user);
        $cmdVerdict = WebSshPolicy::evaluateCommand($command, $cmdPolicy);
        if (! $cmdVerdict['allowed']) {
            return response()->json(['error' => 'Command blocked by role policy: '.($cmdVerdict['reason'] ?? 'not permitted')], 403);
        }

        $username = trim((string) $request->input('username', ''));
        $password = (string) $request->input('password', '');
        $privateKey = trim((string) $request->input('private_key', ''));
        $savedKeyId = trim((string) $request->input('saved_key_id', ''));
        $passphrase = (string) $request->input('passphrase', '');
        $legacy = (bool) config('webssh.allow_legacy_crypto', false) && filter_var($request->input('legacy', false), FILTER_VALIDATE_BOOLEAN);
        $jumpId = trim((string) $request->input('jump_id', ''));
        $execMode = strtolower(trim((string) $request->input('exec_mode', 'auto')));
        if (! in_array($execMode, ['auto', 'exec', 'shell'], true)) {
            $execMode = 'auto';
        }
        $autoDisablePaging = $request->has('auto_disable_paging')
            ? filter_var($request->input('auto_disable_paging'), FILTER_VALIDATE_BOOLEAN)
            : true;

        if ($username === '') {
            return response()->json(['error' => 'SSH username is required.'], 422);
        }

        $secret = (string) config('webssh.secret', '');
        $batchJti = 'bulk-'.bin2hex(random_bytes(8));
        $sealedKey = '';
        if ($savedKeyId !== '') {
            if (! config('webssh.allow_saved_keys', true)) {
                return response()->json(['error' => 'Saved SSH keys are disabled.'], 403);
            }
            try {
                $plain = $vault->retrievePlaintext($user, $savedKeyId);
            } catch (RuntimeException $e) {
                return response()->json(['error' => $e->getMessage()], 422);
            }
            if ($plain === null) {
                return response()->json(['error' => 'Saved SSH key not found.'], 404);
            }
            $sealedKey = KeyVault::sealForProxy($plain, $secret, $batchJti);
        }
        if ($password === '' && $privateKey === '' && $sealedKey === '') {
            return response()->json(['error' => 'Provide a password, saved key, or private key.'], 422);
        }

        $jumpClaim = null;
        if ($jumpId !== '') {
            $jh = $jumps->findForUser($user, $jumpId);
            if ($jh === null) {
                return response()->json(['error' => 'Selected jump host not found.'], 404);
            }
            $jScope = ($jh['scope'] ?? 'user') === 'global' ? 'global' : 'user';
            if ($jScope === 'user') {
                try {
                    $pinnedIp = JumpHostStore::assertUserJumpTargetSafe($jh['host'], (int) $jh['port']);
                } catch (\InvalidArgumentException $e) {
                    return response()->json(['error' => $e->getMessage()], 422);
                }
                $jumpClaim = ['host' => $pinnedIp, 'display_host' => $jh['host'], 'port' => $jh['port'], 'scope' => $jScope];
            } else {
                $jumpClaim = ['host' => $jh['host'], 'port' => $jh['port'], 'scope' => $jScope];
            }
        }

        $targets = [];
        $targetDevices = [];
        $sensitiveBlocked = [];
        $sensitiveDevs = [];
        $skipped = [];
        $seenIds = [];

        foreach (Device::query()->whereIn('device_id', $deviceIds)->orderBy('hostname')->get() as $dev) {
            $devId = (int) $dev->device_id;
            $seenIds[$devId] = true;
            if (! Gate::allows('view', $dev)) {
                $skipped[] = ['device_id' => $devId, 'hostname' => '', 'reason' => 'not available'];
                continue;
            }
            if (! empty($dev->disabled)) {
                $skipped[] = ['device_id' => $devId, 'hostname' => (string) $dev->hostname, 'reason' => 'disabled'];
                continue;
            }
            if (ChangeApprovalStore::isSensitiveDevice($dev)) {
                $sensitiveDevs[] = $dev;
                if (! WebSshPolicy::allows($user, 'bulk.sensitive')) {
                    $sensitiveBlocked[] = (string) $dev->hostname;
                    continue;
                }
            }
            $target = $resolver->resolve($dev);
            if ($target === null) {
                $skipped[] = ['device_id' => $devId, 'hostname' => (string) $dev->hostname, 'reason' => 'no address'];
                continue;
            }
            $targetDevices[] = $dev;
            $targets[] = [
                'device_id' => $devId,
                'hostname' => (string) $dev->hostname,
                'os' => (string) ($dev->os ?? ''),
                'host' => $target['host'],
                'port' => $target['port'],
                'legacy' => $legacy || ! empty($target['legacy']),
                'initCommand' => $autoDisablePaging ? SessionInitProfiles::resolve($dev->os ?? null) : '',
            ];
        }
        foreach ($deviceIds as $reqId) {
            if (! isset($seenIds[$reqId])) {
                $skipped[] = ['device_id' => $reqId, 'hostname' => '', 'reason' => 'not available'];
            }
        }

        if ($sensitiveBlocked !== []) {
            return response()->json([
                'error' => 'Sensitive-group device(s) require the bulk.sensitive permission: '.implode(', ', $sensitiveBlocked),
                'sensitive_devices' => $sensitiveBlocked,
            ], 403);
        }

        $reason = trim((string) preg_replace('/[\x00-\x1f\x7f]/', '', (string) $request->input('reason', '')));
        if (strlen($reason) > 120) {
            $reason = TextLimit::bytes($reason, 120);
        }
        $allowTofu = WebSshPolicy::allows($user, 'trust_hostkey')
            && filter_var($request->input('allow_tofu', false), FILTER_VALIDATE_BOOLEAN);
        $breakGlass = false;

        if ($sensitiveDevs !== []) {
            if (config('webssh.require_second_person', false)) {
                $wantBg = filter_var($request->input('break_glass', false), FILTER_VALIDATE_BOOLEAN);
                $bgReason = trim((string) preg_replace('/[\x00-\x1f\x7f]/', '', (string) $request->input('break_glass_reason', '')));
                if (! $wantBg || ! WebSshPolicy::allows($user, 'break_glass') || $bgReason === '') {
                    return response()->json([
                        'error' => 'Second-person approval (WEBSSH_REQUIRE_SECOND_PERSON) is active: sensitive-group devices cannot be targeted in Bulk Runner without an individual interactive approval.',
                        'sensitive_device' => true,
                    ], 422);
                }
                $breakGlass = true;
                $reason = TextLimit::bytes('[BULK BREAK-GLASS] '.$bgReason, 120);
            } else {
                if (! ChangeApprovalStore::reasonMatchesPattern($reason)) {
                    return response()->json([
                        'error' => 'Sensitive-group device(s) selected. Provide a reason matching '.config('webssh.sensitive_reason_pattern', '^CHG-\d+').'.',
                        'sensitive_device' => true,
                    ], 422);
                }
            }
        }

        if ($targets === []) {
            return response()->json([
                'error' => 'No accessible resolvable devices selected.',
                'skipped' => $skipped,
            ], 422);
        }

        // Notify once per sensitive device ONLY after ALL validation has passed.
        if ($breakGlass) {
            foreach ($sensitiveDevs as $sDev) {
                ChangeApprovalStore::notifyBreakGlass($sDev, $user, $reason);
            }
        }

        return [
            'user' => $user,
            'command' => $command,
            'cmdPolicy' => $cmdPolicy,
            'username' => $username,
            'password' => $password,
            'privateKey' => $privateKey,
            'sealedKey' => $sealedKey,
            'batchJti' => $batchJti,
            'passphrase' => $passphrase,
            'jumpClaim' => $jumpClaim,
            'execMode' => $execMode,
            'allowTofu' => $allowTofu,
            'reason' => $reason,
            'breakGlass' => $breakGlass,
            'targets' => $targets,
            'targetDevices' => $targetDevices,
            'skipped' => $skipped,
        ];
    }

    /** Start a background proxy-side Bulk Command job and return job_id immediately (Issue #3). */
    public function startJob(
        Request $request,
        TargetResolver $resolver,
        KeyVault $vault,
        JumpHostStore $jumps
    ): JsonResponse {
        $prep = $this->prepareBulkExecution($request, $resolver, $vault, $jumps);
        if ($prep instanceof JsonResponse) {
            return $prep;
        }

        $user = $prep['user'];
        $command = $prep['command'];
        $cmdPolicy = $prep['cmdPolicy'];
        $username = $prep['username'];
        $password = $prep['password'];
        $privateKey = $prep['privateKey'];
        $sealedKey = $prep['sealedKey'];
        $batchJti = $prep['batchJti'];
        $passphrase = $prep['passphrase'];
        $jumpClaim = $prep['jumpClaim'];
        $execMode = $prep['execMode'];
        $allowTofu = $prep['allowTofu'];
        $reason = $prep['reason'];
        $breakGlass = $prep['breakGlass'];
        $targets = $prep['targets'];
        $targetDevices = $prep['targetDevices'];

        $concurrency = max(1, min(20, (int) config('webssh.bulk_concurrency', 10)));
        $bulkTimeout = max(5, min(30, (int) config('webssh.bulk_timeout_seconds', 15)));
        $proxyUrl = (string) config('webssh.proxy_internal_url', 'http://127.0.0.1:8765');
        $internalToken = TicketSigner::internalToken();
        $actorName = (string) ($user->username ?? 'user');

        try {
            $resp = Http::timeout(6)
                ->withHeaders(['X-WebSSH-Internal-Token' => $internalToken])
                ->post($proxyUrl.'/internal/bulk/jobs', [
                    'uid' => (int) ($user->user_id ?? $user->id ?? 0),
                    'actor' => $actorName,
                    'username' => $username,
                    'password' => $password,
                    'privateKey' => $privateKey,
                    'sealedKey' => $sealedKey,
                    'jti' => $batchJti,
                    'passphrase' => $passphrase,
                    'command' => $command,
                    'cmd_policy' => $cmdPolicy,
                    'allowTofu' => $allowTofu,
                    'reason' => $reason,
                    'break_glass' => $breakGlass,
                    'mode' => $execMode,
                    'jump' => $jumpClaim,
                    'jumpAuth' => ['sameAsTarget' => true],
                    'concurrency' => $concurrency,
                    'timeoutMs' => max(3000, ($bulkTimeout - 2) * 1000),
                    'targets' => $targets,
                ]);
            if (! $resp->successful()) {
                return response()->json(['error' => 'Proxy failed to start bulk job (HTTP '.$resp->status().').'], 502);
            }

            if (config('webssh.eventlog_enabled', true) && class_exists(Eventlog::class)) {
                $reasonPart = $reason !== '' ? ' [Reason: '.$reason.']' : '';
                foreach ($targetDevices as $dev) {
                    try {
                        Eventlog::log(
                            'WebSSH bulk job started by '.$actorName.$reasonPart.' ('.count($targetDevices).' device(s))',
                            $dev,
                            'webssh'
                        );
                    } catch (Throwable) {
                    }
                }
            }

            $jobBody = $resp->json();
            if (! is_array($jobBody)) {
                $jobBody = [];
            }
            $jobBody['skipped'] = $prep['skipped'];

            return response()->json($jobBody, 202);
        } catch (Throwable) {
            return response()->json(['error' => 'Proxy unreachable.'], 502);
        }
    }

    /** Poll progress and streamed per-device results for a background Bulk Command job. */
    public function jobStatus(string $jobId, Request $request): JsonResponse
    {
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'bulk'), 403);
        $proxyUrl = (string) config('webssh.proxy_internal_url', 'http://127.0.0.1:8765');
        try {
            $resp = Http::timeout(4)
                ->withHeaders(['X-WebSSH-Internal-Token' => TicketSigner::internalToken()])
                ->get($proxyUrl.'/internal/bulk/jobs/'.urlencode($jobId));
            if ($resp->status() === 404) {
                return response()->json(['error' => 'Job not found or expired.'], 404);
            }
            $job = $resp->json();
            $uid = (int) ($user->user_id ?? $user->id ?? 0);
            if (! AccessGuard::isAdmin($user) && (int) ($job['uid'] ?? -1) !== $uid) {
                return response()->json(['error' => 'Forbidden.'], 403);
            }

            return response()->json($job);
        } catch (Throwable) {
            return response()->json(['error' => 'Proxy unreachable.'], 502);
        }
    }

    /** Cancel a running background Bulk Command job. */
    public function cancelJob(string $jobId, Request $request): JsonResponse
    {
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'bulk'), 403);
        $proxyUrl = (string) config('webssh.proxy_internal_url', 'http://127.0.0.1:8765');
        $tok = TicketSigner::internalToken();
        try {
            $check = Http::timeout(4)->withHeaders(['X-WebSSH-Internal-Token' => $tok])->get($proxyUrl.'/internal/bulk/jobs/'.urlencode($jobId));
            if ($check->status() === 404) {
                return response()->json(['error' => 'Job not found.'], 404);
            }
            $uid = (int) ($user->user_id ?? $user->id ?? 0);
            if (! AccessGuard::isAdmin($user) && (int) ($check->json('uid') ?? -1) !== $uid) {
                return response()->json(['error' => 'Forbidden.'], 403);
            }
            $resp = Http::timeout(4)
                ->withHeaders(['X-WebSSH-Internal-Token' => $tok])
                ->post($proxyUrl.'/internal/bulk/jobs/'.urlencode($jobId).'/cancel', [
                    'cancelled_by' => (string) ($user?->username ?? 'user'),
                    'cancelled_by_uid' => $uid,
                ]);
            $body = is_array($resp->json()) ? $resp->json() : [];
            if ($resp->ok()) {
                $body['message'] = 'Cancelled. Commands that had already started may still finish.';
            }

            return response()->json($body, $resp->status());
        } catch (Throwable) {
            return response()->json(['error' => 'Proxy unreachable.'], 502);
        }
    }

    /** Save a single device result from a Bulk Command job as a persistent diagnostic Snapshot. */
    public function saveSnapshot(string $jobId, Request $request, SnapshotStore $store): JsonResponse
    {
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'bulk') && $user !== null, 403);
        $deviceId = (int) $request->input('device_id', 0);
        $dev = Device::query()->find($deviceId);
        abort_unless($dev !== null && Gate::allows('view', $dev), 403);

        $proxyUrl = (string) config('webssh.proxy_internal_url', 'http://127.0.0.1:8765');
        try {
            $resp = Http::timeout(4)
                ->withHeaders(['X-WebSSH-Internal-Token' => TicketSigner::internalToken()])
                ->get($proxyUrl.'/internal/bulk/jobs/'.urlencode($jobId));
            if (! $resp->ok()) {
                return response()->json(['error' => 'Bulk job expired or not found.'], 404);
            }
            $job = $resp->json();
            $uid = (int) ($user->user_id ?? $user->id ?? 0);
            if (! AccessGuard::isAdmin($user) && (int) ($job['uid'] ?? -1) !== $uid) {
                return response()->json(['error' => 'Forbidden.'], 403);
            }
            $match = null;
            foreach (($job['results'] ?? []) as $r) {
                if ((int) ($r['device_id'] ?? 0) === $deviceId) {
                    $match = $r;
                    break;
                }
            }
            if ($match === null) {
                return response()->json(['error' => 'Device result not found in job.'], 404);
            }
            $saved = $store->save([
                'device_id' => $deviceId,
                'hostname' => (string) $dev->hostname,
                'os' => (string) ($dev->os ?? ''),
                'label' => TextLimit::bytes('Bulk: '.((string) ($job['command'] ?? 'command')), 80),
                'tag' => (string) $request->input('tag', 'baseline'),
                'uid' => $uid,
                'user' => (string) ($user->username ?? 'user'),
                'text' => (string) ($match['stdout'] ?? ''),
            ]);

            return response()->json(['ok' => true, 'snapshot' => $saved], 201);
        } catch (InvalidArgumentException $e) {
            return response()->json(['error' => $e->getMessage()], 422);
        } catch (Throwable) {
            return response()->json(['error' => 'Unable to save snapshot.'], 502);
        }
    }
}
