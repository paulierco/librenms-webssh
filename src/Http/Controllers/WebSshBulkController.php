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
use LibreNMS\Plugins\WebSsh\Services\JumpHostStore;
use LibreNMS\Plugins\WebSsh\Services\KeyVault;
use LibreNMS\Plugins\WebSsh\Services\SessionInitProfiles;
use LibreNMS\Plugins\WebSsh\Services\TargetResolver;
use LibreNMS\Plugins\WebSsh\Services\TicketSigner;
use LibreNMS\Plugins\WebSsh\Services\UserPreferences;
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
            WebSshServiceProvider::isEnabled() && AccessGuard::canBulk($user),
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
            WebSshServiceProvider::isEnabled() && AccessGuard::canBulk($user),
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
            $jumpClaim = ['host' => $jh['host'], 'port' => $jh['port']];
        }

        $proxyUrl = (string) config('webssh.proxy_internal_url', 'http://127.0.0.1:8765');
        $internalToken = TicketSigner::internalToken();
        $results = [];
        $jobs = [];

        foreach (Device::query()->whereIn('device_id', $deviceIds)->where('disabled', 0)->orderBy('hostname')->get() as $dev) {
            if (! Gate::allows('view', $dev)) {
                continue;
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

        // Execute in bounded parallel batches (default 10 x 15s) to stay safely under 60s PHP-FPM/Nginx timeouts.
        $concurrency = max(1, min(20, (int) config('webssh.bulk_concurrency', 10)));
        $bulkTimeout = max(5, min(30, (int) config('webssh.bulk_timeout_seconds', 15)));
        $proxyTimeoutMs = max(3000, ($bulkTimeout - 2) * 1000);
        $cmdSummary = substr(str_replace("\n", '; ', $command), 0, 120);
        $actorName = (string) ($user->username ?? 'user');
        $actorUid = (int) ($user->user_id ?? $user->id ?? 0);
        foreach (array_chunk($jobs, $concurrency) as $batch) {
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

                // Log Eventlog AFTER execution with actual outcome.
                if (config('webssh.eventlog_enabled', true) && class_exists(Eventlog::class)) {
                    try {
                        $outcome = $row['ok']
                            ? 'succeeded'
                            : ('failed'.($row['exit_code'] !== null ? ' (exit '.$row['exit_code'].')' : ''));
                        Eventlog::log(
                            'WebSSH bulk command by '.$actorName.' '.$outcome.': '.$cmdSummary,
                            $dev,
                            'webssh'
                        );
                    } catch (Throwable) {
                    }
                }
            }
        }

        return response()->json([
            'ok' => true,
            'concurrency' => $concurrency,
            'timeout_seconds' => $bulkTimeout,
            'results' => $results,
        ]);
    }
}
