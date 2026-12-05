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
use LibreNMS\Plugins\WebSsh\Services\AccessGuard;
use LibreNMS\Plugins\WebSsh\Services\JumpHostStore;
use LibreNMS\Plugins\WebSsh\Services\KeyVault;
use LibreNMS\Plugins\WebSsh\Services\TargetResolver;
use LibreNMS\Plugins\WebSsh\Services\UserPreferences;
use LibreNMS\Plugins\WebSsh\WebSshServiceProvider;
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
            WebSshServiceProvider::isEnabled() && AccessGuard::canUse($user),
            403
        );

        $devices = [];
        try {
            $query = Device::query()
                ->select(['device_id', 'hostname', 'sysName', 'os', 'ip', 'status'])
                ->where('disabled', 0)
                ->orderBy('hostname')
                ->limit(400);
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
                foreach (DeviceGroup::query()->with(['devices' => static fn ($q) => $q->select('devices.device_id')])->orderBy('name')->get() as $grp) {
                    $ids = $grp->devices->pluck('device_id')->map(static fn ($id): int => (int) $id)->all();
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
            'allowLegacyCrypto' => (bool) config('webssh.allow_legacy_crypto', true),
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
            WebSshServiceProvider::isEnabled() && AccessGuard::canUse($user),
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
        $legacy = (bool) config('webssh.allow_legacy_crypto', true) && filter_var($request->input('legacy', false), FILTER_VALIDATE_BOOLEAN);
        $jumpId = trim((string) $request->input('jump_id', ''));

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
            $plain = $vault->retrievePlaintext($user, $savedKeyId);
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
        $results = [];

        foreach (Device::query()->whereIn('device_id', $deviceIds)->orderBy('hostname')->get() as $dev) {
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
                    'duration_ms' => 0,
                ];
                continue;
            }

            if (config('webssh.eventlog_enabled', true) && class_exists(Eventlog::class)) {
                try {
                    Eventlog::log(
                        'WebSSH bulk command executed by '.((string) ($user->username ?? 'user')).': '.substr(str_replace("\n", '; ', $command), 0, 120),
                        $dev,
                        'webssh'
                    );
                } catch (Throwable) {
                }
            }

            try {
                $resp = Http::timeout(20)
                    ->withHeaders(['X-WebSSH-Secret' => $secret])
                    ->post($proxyUrl.'/internal/exec', [
                        'host' => $target['host'],
                        'port' => $target['port'],
                        'legacy' => $legacy || ! empty($target['legacy']),
                        'username' => $username,
                        'password' => $password,
                        'privateKey' => $privateKey,
                        'sealedKey' => $sealedKey,
                        'jti' => $batchJti,
                        'passphrase' => $passphrase,
                        'command' => $command,
                        'jump' => $jumpClaim,
                        'jumpAuth' => ['sameAsTarget' => true],
                    ]);
                $json = $resp->json();
                $results[] = [
                    'device_id' => (int) $dev->device_id,
                    'hostname' => (string) $dev->hostname,
                    'host' => $target['host'].':'.$target['port'],
                    'ok' => (bool) ($json['ok'] ?? false),
                    'exit_code' => $json['exit_code'] ?? null,
                    'stdout' => (string) ($json['stdout'] ?? ''),
                    'stderr' => (string) ($json['stderr'] ?? ($resp->ok() ? '' : 'Proxy error HTTP '.$resp->status())),
                    'duration_ms' => (int) ($json['duration_ms'] ?? 0),
                ];
            } catch (Throwable $e) {
                $results[] = [
                    'device_id' => (int) $dev->device_id,
                    'hostname' => (string) $dev->hostname,
                    'host' => $target['host'].':'.$target['port'],
                    'ok' => false,
                    'exit_code' => null,
                    'stdout' => '',
                    'stderr' => 'Proxy unreachable: '.$e->getMessage(),
                    'duration_ms' => 0,
                ];
            }
        }

        return response()->json(['ok' => true, 'results' => $results]);
    }
}
