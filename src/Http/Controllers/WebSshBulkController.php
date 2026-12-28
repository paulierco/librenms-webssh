<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Http\Controllers;

use App\Models\Device;
use App\Models\DeviceGroup;
use App\Models\Eventlog;
use Illuminate\Http\Client\Pool;
use Illuminate\Http\Client\Response as HttpClientResponse;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Http;
use LibreNMS\Plugins\WebSsh\Services\AccessGuard;
use LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore;
use LibreNMS\Plugins\WebSsh\Services\JumpHostStore;
use LibreNMS\Plugins\WebSsh\Services\KeyVault;
use LibreNMS\Plugins\WebSsh\Services\SessionInitProfiles;
use LibreNMS\Plugins\WebSsh\Services\SnapshotStore;
use LibreNMS\Plugins\WebSsh\Services\TargetResolver;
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
            'snippets' => $prefs->getSnippets($user),
            'allowSavedKeys' => (bool) config('webssh.allow_saved_keys', true),
            'savedKeys' => config('webssh.allow_saved_keys', true) ? $vault->listForUser($user) : [],
            'jumpHosts' => $jumps->allForUser($user),
            'allowLegacyCrypto' => (bool) config('webssh.allow_legacy_crypto', false),
            'canTrustHostKey' => WebSshPolicy::allows($user, 'trust_hostkey'),
            'maxDevices' => self::MAX_DEVICES,
        ]);
    }

    public function run(
        Request $request,
        TargetResolver $resolver,
        KeyVault $vault,
        JumpHostStore $jumps
    ): JsonResponse {
        $user = $request->user();
        abort_unless(
            WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'bulk'),
            403
        );

        $rawIds = $request->input('device_ids', []);
        if (! is_array($rawIds) || count($rawIds) === 0) {
            return response()->json(['error' => 'Select at least one device.'], 422);
        }
        $deviceIds = array_slice(array_values(array_unique(array_map('intval', $rawIds))), 0, self::MAX_DEVICES);

        $command = trim((string) $request->input('command', ''));
        if ($command === '' || strlen($command) > 1024) {
            return response()->json(['error' => 'Enter a command to execute (1–1024 characters).'], 422);
        }
        // Enforce role command policy guardrail in Bulk Runner too (fail-closed on invalid policy).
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
                    JumpHostStore::assertUserJumpTargetSafe($jh['host'], (int) $jh['port']);
                } catch (\InvalidArgumentException $e) {
                    return response()->json(['error' => $e->getMessage()], 422);
                }
            }
            $jumpClaim = ['host' => $jh['host'], 'port' => $jh['port'], 'scope' => $jScope];
        }

        $proxyUrl = (string) config('webssh.proxy_internal_url', 'http://127.0.0.1:8765');
        $internalToken = TicketSigner::internalToken();
        $results = [];
        $jobs = [];
        $sensitiveBlocked = [];
        $sensitiveDevs = [];

        foreach (Device::query()->whereIn('device_id', $deviceIds)->where('disabled', 0)->orderBy('hostname')->get() as $dev) {
            if (! Gate::allows('view', $dev)) {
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
                $results[] = [
                    'device_id' => (int) $dev->device_id,
                    'hostname' => (string) $dev->hostname,
                    'host' => '',
                    'ok' => false,
                    'exit_code' => null,
                    'stdout' => '',
                    'stderr' => 'No resolvable IP/hostname.',
                    'truncated' => false,
                    'duration_ms' => 0,
                ];
                continue;
            }
            $jobs[] = ['device' => $dev, 'target' => $target];
        }
        if ($sensitiveBlocked !== []) {
            return response()->json([
                'error' => 'Sensitive-group device(s) require the bulk.sensitive permission: '.implode(', ', $sensitiveBlocked),
                'sensitive_devices' => $sensitiveBlocked,
            ], 403);
        }
        $reason = trim((string) preg_replace('/[\x00-\x1f\x7f]/', '', (string) $request->input('reason', '')));
        if (strlen($reason) > 120) {
            $reason = substr($reason, 0, 120);
        }
        $allowTofu = WebSshPolicy::allows($user, 'trust_hostkey')
            && filter_var($request->input('allow_tofu', false), FILTER_VALIDATE_BOOLEAN);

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
                $reason = substr('[BULK BREAK-GLASS] '.$bgReason, 0, 120);
                foreach ($sensitiveDevs as $sDev) {
                    ChangeApprovalStore::notifyBreakGlass($sDev, $user, $reason);
                }
            } else {
                if (! ChangeApprovalStore::reasonMatchesPattern($reason)) {
                    return response()->json([
                        'error' => 'Sensitive-group device(s) selected. Provide a reason matching '.config('webssh.sensitive_reason_pattern', '^CHG-\d+').'.',
                        'sensitive_device' => true,
                    ], 422);
                }
            }
        }

        // Run first device as a canary before parallel batches to prevent RADIUS/TACACS+ account lockouts.
        $concurrency = max(1, min(20, (int) config('webssh.bulk_concurrency', 10)));
        $bulkTimeout = max(5, min(30, (int) config('webssh.bulk_timeout_seconds', 15)));
        $proxyTimeoutMs = max(3000, ($bulkTimeout - 2) * 1000);
        $cmdSummary = substr(str_replace("\n", '; ', $command), 0, 120);
        $actorName = (string) ($user->username ?? 'user');
        $actorUid = (int) ($user->user_id ?? $user->id ?? 0);
        $abortedReason = null;

        $batches = [];
        if ($jobs !== []) {
            $batches[] = [$jobs[0]];
            if (count($jobs) > 1) {
                foreach (array_chunk(array_slice($jobs, 1), $concurrency) as $chunk) {
                    $batches[] = $chunk;
                }
            }
        }

        foreach ($batches as $batchIdx => $batch) {
            if ($abortedReason !== null) {
                foreach ($batch as $job) {
                    $dev = $job['device'];
                    $target = $job['target'];
                    $results[] = [
                        'device_id' => (int) $dev->device_id,
                        'hostname' => (string) $dev->hostname,
                        'host' => $target['host'].':'.$target['port'],
                        'ok' => false,
                        'status' => 'aborted',
                        'exit_code' => null,
                        'stdout' => '',
                        'stderr' => $abortedReason,
                        'skipped' => true,
                        'truncated' => false,
                        'duration_ms' => 0,
                    ];
                }
                continue;
            }
            $responses = Http::pool(static function (Pool $pool) use (
                $batch,
                $proxyUrl,
                $internalToken,
                $legacy,
                $username,
                $password,
                $privateKey,
                $sealedKey,
                $batchJti,
                $passphrase,
                $command,
                $cmdPolicy,
                $allowTofu,
                $reason,
                $jumpClaim,
                $execMode,
                $autoDisablePaging,
                $actorName,
                $actorUid,
                $bulkTimeout,
                $proxyTimeoutMs
            ): array {
                $reqs = [];
                foreach ($batch as $idx => $job) {
                    $t = $job['target'];
                    $dev = $job['device'];
                    $initCmd = $autoDisablePaging ? SessionInitProfiles::resolve($dev->os ?? null) : '';
                    $reqs[] = $pool->as((string) $idx)
                        ->timeout($bulkTimeout)
                        ->withHeaders(['X-WebSSH-Secret' => $internalToken])
                        ->post($proxyUrl.'/internal/exec', [
                            'host' => $t['host'],
                            'port' => $t['port'],
                            'legacy' => $legacy || ! empty($t['legacy']),
                            'username' => $username,
                            'password' => $password,
                            'privateKey' => $privateKey,
                            'mode' => $execMode,
                            'initCommand' => $initCmd,
                            'sealedKey' => $sealedKey,
                            'jti' => $batchJti,
                            'passphrase' => $passphrase,
                            'command' => $command,
                            'cmd_policy' => $cmdPolicy,
                            'allowTofu' => $allowTofu,
                            'reason' => $reason,
                            'timeoutMs' => $proxyTimeoutMs,
                            'jump' => $jumpClaim,
                            'jumpAuth' => ['sameAsTarget' => true],
                            'actor' => $actorName,
                            'uid' => $actorUid,
                            'device_id' => (int) $dev->device_id,
                            'hostname' => (string) $dev->hostname,
                        ]);
                }

                return $reqs;
            });

            foreach ($batch as $idx => $job) {
                $dev = $job['device'];
                $target = $job['target'];
                $resp = $responses[(string) $idx] ?? null;

                if ($resp instanceof HttpClientResponse) {
                    $json = $resp->json();
                    $ok = $resp->ok() && (bool) ($json['ok'] ?? false);
                    $exitCode = $json['exit_code'] ?? null;
                    $row = [
                        'device_id' => (int) $dev->device_id,
                        'hostname' => (string) $dev->hostname,
                        'host' => $target['host'].':'.$target['port'],
                        'ok' => $ok,
                        'exit_code' => $exitCode,
                        'stdout' => (string) ($json['stdout'] ?? ''),
                        'stderr' => (string) ($json['stderr'] ?? ($resp->ok() ? '' : 'Proxy error HTTP '.$resp->status())),
                        'truncated' => (bool) ($json['truncated'] ?? false),
                        'duration_ms' => (int) ($json['duration_ms'] ?? 0),
                    ];
                } else {
                    $errMsg = $resp instanceof Throwable ? $resp->getMessage() : 'Proxy unreachable';
                    $row = [
                        'device_id' => (int) $dev->device_id,
                        'hostname' => (string) $dev->hostname,
                        'host' => $target['host'].':'.$target['port'],
                        'ok' => false,
                        'exit_code' => null,
                        'stdout' => '',
                        'stderr' => 'Proxy unreachable: '.$errMsg,
                        'truncated' => false,
                        'duration_ms' => 0,
                    ];
                }

                $results[] = $row;

                if ($batchIdx === 0 && ! $row['ok'] && count($jobs) > 1 && self::isAuthFailureMessage($row['stderr'])) {
                    $abortedReason = 'Aborted remaining '.(count($jobs) - 1).' device(s) after authentication failure on canary device '.$row['hostname'].' (TACACS+/RADIUS lockout protection).';
                }

                // Log Eventlog AFTER execution with actual outcome + reason.
                if (config('webssh.eventlog_enabled', true) && class_exists(Eventlog::class)) {
                    try {
                        $outcome = $row['ok']
                            ? 'succeeded'
                            : ('failed'.($row['exit_code'] !== null ? ' (exit '.$row['exit_code'].')' : ''));
                        $reasonPart = $reason !== '' ? ' [Reason: '.$reason.']' : '';
                        Eventlog::log(
                            'WebSSH bulk command by '.$actorName.' '.$outcome.$reasonPart.': '.$cmdSummary,
                            $dev,
                            'webssh'
                        );
                    } catch (Throwable) {
                    }
                }
            }
        }

        return response()->json([
            'ok' => $abortedReason === null,
            'aborted_reason' => $abortedReason,
            'concurrency' => $concurrency,
            'timeout_seconds' => $bulkTimeout,
            'results' => $results,
        ]);
    }

    /** Start a background proxy-side Bulk Command job and return job_id immediately (Issue #3). */
    public function startJob(
        Request $request,
        TargetResolver $resolver,
        KeyVault $vault,
        JumpHostStore $jumps
    ): JsonResponse {
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'bulk'), 403);

        $rawIds = $request->input('device_ids', []);
        if (! is_array($rawIds) || count($rawIds) === 0) {
            return response()->json(['error' => 'Select at least one device.'], 422);
        }
        $deviceIds = array_slice(array_values(array_unique(array_map('intval', $rawIds))), 0, self::MAX_DEVICES);
        $command = trim((string) $request->input('command', ''));
        if ($command === '' || strlen($command) > 1024) {
            return response()->json(['error' => 'Enter a command to execute (1–1024 characters).'], 422);
        }
        // Enforce role command policy guardrail in Bulk Runner too (fail-closed on invalid policy).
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
                    JumpHostStore::assertUserJumpTargetSafe($jh['host'], (int) $jh['port']);
                } catch (\InvalidArgumentException $e) {
                    return response()->json(['error' => $e->getMessage()], 422);
                }
            }
            $jumpClaim = ['host' => $jh['host'], 'port' => $jh['port'], 'scope' => $jScope];
        }

        $targets = [];
        $targetDevices = [];
        $sensitiveBlocked = [];
        $sensitiveDevs = [];
        foreach (Device::query()->whereIn('device_id', $deviceIds)->where('disabled', 0)->orderBy('hostname')->get() as $dev) {
            if (! Gate::allows('view', $dev)) {
                continue;
            }
            if (ChangeApprovalStore::isSensitiveDevice($dev)) {
                $sensitiveDevs[] = $dev;
                if (! WebSshPolicy::allows($user, 'bulk.sensitive')) {
                    $sensitiveBlocked[] = (string) $dev->hostname;
                    continue;
                }
            }
            $t = $resolver->resolve($dev);
            if ($t === null) {
                continue;
            }
            $targetDevices[] = $dev;
            $targets[] = [
                'device_id' => (int) $dev->device_id,
                'hostname' => (string) $dev->hostname,
                'os' => (string) ($dev->os ?? ''),
                'host' => $t['host'],
                'port' => $t['port'],
                'legacy' => $legacy || ! empty($t['legacy']),
                'initCommand' => $autoDisablePaging ? SessionInitProfiles::resolve($dev->os ?? null) : '',
            ];
        }
        if ($sensitiveBlocked !== []) {
            return response()->json([
                'error' => 'Sensitive-group device(s) require the bulk.sensitive permission: '.implode(', ', $sensitiveBlocked),
                'sensitive_devices' => $sensitiveBlocked,
            ], 403);
        }
        $reason = trim((string) preg_replace('/[\x00-\x1f\x7f]/', '', (string) $request->input('reason', '')));
        if (strlen($reason) > 120) {
            $reason = substr($reason, 0, 120);
        }
        $allowTofu = WebSshPolicy::allows($user, 'trust_hostkey')
            && filter_var($request->input('allow_tofu', false), FILTER_VALIDATE_BOOLEAN);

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
                $reason = substr('[BULK BREAK-GLASS] '.$bgReason, 0, 120);
                foreach ($sensitiveDevs as $sDev) {
                    ChangeApprovalStore::notifyBreakGlass($sDev, $user, $reason);
                }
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
            return response()->json(['error' => 'No accessible resolvable devices selected.'], 422);
        }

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
                $cmdSummary = substr(str_replace("\n", '; ', $command), 0, 120);
                $reasonPart = $reason !== '' ? ' [Reason: '.$reason.']' : '';
                foreach ($targetDevices as $dev) {
                    try {
                        Eventlog::log(
                            'WebSSH bulk job started by '.$actorName.$reasonPart.': '.$cmdSummary,
                            $dev,
                            'webssh'
                        );
                    } catch (Throwable) {
                    }
                }
            }

            return response()->json($resp->json(), 202);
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
            $resp = Http::timeout(4)->withHeaders(['X-WebSSH-Internal-Token' => $tok])->post($proxyUrl.'/internal/bulk/jobs/'.urlencode($jobId).'/cancel');

            return response()->json($resp->json(), $resp->status());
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
                'label' => substr('Bulk: '.((string) ($job['command'] ?? 'command')), 0, 80),
                'tag' => (string) $request->input('tag', 'baseline'),
                'uid' => $uid,
                'user' => (string) ($user->username ?? 'user'),
                'text' => (string) ($match['stdout'] ?? ''),
            ]);

            return response()->json(['ok' => true, 'snapshot' => $saved], 201);
        } catch (Throwable) {
            return response()->json(['error' => 'Unable to save snapshot.'], 502);
        }
    }

    public static function isAuthFailureMessage(string $stderr): bool
    {
        return preg_match('/all configured authentication methods failed|authentication failed|permission denied|access denied|bad password|invalid credentials|interactive mfa\/otp/i', $stderr) === 1;
    }
}
