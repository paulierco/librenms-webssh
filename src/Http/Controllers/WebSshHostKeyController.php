<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;
use LibreNMS\Plugins\WebSsh\Services\AccessGuard;
use LibreNMS\Plugins\WebSsh\Services\HostKeyDbStore;
use LibreNMS\Plugins\WebSsh\Services\TargetResolver;
use LibreNMS\Plugins\WebSsh\Services\TicketSigner;
use LibreNMS\Plugins\WebSsh\Services\WebSshPolicy;
use LibreNMS\Plugins\WebSsh\WebSshServiceProvider;
use Throwable;

/**
 * Admin UI & approval workflow for centralized SSH host keys (Issue #9).
 */
final class WebSshHostKeyController
{
    public function index(Request $request): mixed
    {
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'trust_hostkey'), 403);

        $keys = [];
        $error = null;
        $proxyUrl = (string) config('webssh.proxy_internal_url', 'http://127.0.0.1:8765');
        try {
            $resp = Http::timeout(4)
                ->withHeaders(['X-WebSSH-Internal-Token' => TicketSigner::internalToken()])
                ->get($proxyUrl.'/internal/hostkeys');
            if ($resp->ok()) {
                $keys = is_array($resp->json('keys')) ? $resp->json('keys') : [];
                HostKeyDbStore::syncFromProxy($keys);
            } else {
                $error = 'Proxy returned HTTP '.$resp->status();
            }
        } catch (Throwable) {
            $error = 'WebSSH proxy is unreachable.';
        }

        // Sort pending changes to the top.
        usort($keys, static function (array $a, array $b): int {
            $pa = ($a['status'] ?? '') === 'pending' ? 0 : 1;
            $pb = ($b['status'] ?? '') === 'pending' ? 0 : 1;

            return $pa <=> $pb ?: strcmp((string) ($a['host'] ?? ''), (string) ($b['host'] ?? ''));
        });

        return view('webssh::hostkeys.index', [
            'keys' => $keys,
            'error' => $error,
            'dbEnabled' => HostKeyDbStore::isAvailable(),
        ]);
    }

    public function approve(Request $request): JsonResponse
    {
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'trust_hostkey'), 403);
        $key = trim((string) $request->input('key', ''));
        if ($key === '' || strlen($key) > 320) {
            return response()->json(['error' => 'Invalid host key identifier.'], 422);
        }

        $proxyUrl = (string) config('webssh.proxy_internal_url', 'http://127.0.0.1:8765');
        try {
            $resp = Http::timeout(4)
                ->withHeaders(['X-WebSSH-Internal-Token' => TicketSigner::internalToken()])
                ->post($proxyUrl.'/internal/hostkeys/approve', [
                    'key' => $key,
                    'approved_by' => (string) ($user?->username ?? 'admin'),
                ]);
            if ($resp->ok() && is_array($resp->json('entry'))) {
                HostKeyDbStore::syncFromProxy([$resp->json('entry')]);
            }

            return response()->json($resp->json(), $resp->status());
        } catch (Throwable) {
            return response()->json(['error' => 'Proxy unreachable.'], 502);
        }
    }

    public function reject(Request $request): JsonResponse
    {
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'trust_hostkey'), 403);
        $key = trim((string) $request->input('key', ''));
        if ($key === '' || strlen($key) > 320) {
            return response()->json(['error' => 'Invalid host key identifier.'], 422);
        }

        $proxyUrl = (string) config('webssh.proxy_internal_url', 'http://127.0.0.1:8765');
        try {
            $resp = Http::timeout(4)
                ->withHeaders(['X-WebSSH-Internal-Token' => TicketSigner::internalToken()])
                ->post($proxyUrl.'/internal/hostkeys/reject', [
                    'key' => $key,
                    'rejected_by' => (string) ($user?->username ?? 'admin'),
                ]);
            if ($resp->ok() && is_array($resp->json('entry'))) {
                HostKeyDbStore::syncFromProxy([$resp->json('entry')]);
            }

            return response()->json($resp->json(), $resp->status());
        } catch (Throwable) {
            return response()->json(['error' => 'Proxy unreachable.'], 502);
        }
    }

    /** Optional admin ssh-keyscan pre-seed helper (strictly validated host/port). */
    public function scan(Request $request): JsonResponse
    {
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && AccessGuard::isAdmin($user) && WebSshPolicy::allows($user, 'trust_hostkey'), 403);

        $host = trim((string) $request->input('host', ''));
        $port = (int) $request->input('port', 22);
        $scope = trim((string) $request->input('scope', ''));
        if (! TargetResolver::validHost($host) || $port < 1 || $port > 65535) {
            return response()->json(['error' => 'Invalid host or port.'], 422);
        }

        $bin = trim((string) @shell_exec('command -v ssh-keyscan 2>/dev/null'));
        if ($bin === '' || ! is_executable($bin)) {
            return response()->json(['error' => 'ssh-keyscan is not installed on this server.'], 501);
        }

        $cmd = escapeshellcmd($bin).' -T 5 -p '.escapeshellarg((string) $port).' '.escapeshellarg($host).' 2>/dev/null';
        $output = (string) @shell_exec($cmd);
        $fingerprint = null;
        foreach (preg_split('/\r?\n/', $output) ?: [] as $line) {
            $fp = HostKeyDbStore::fingerprintFromKeyscanLine($line);
            if ($fp !== null) {
                $fingerprint = $fp;
                break;
            }
        }
        if ($fingerprint === null) {
            return response()->json(['error' => 'No SSH host key retrieved from '.$host.':'.$port.'.'], 422);
        }

        $proxyUrl = (string) config('webssh.proxy_internal_url', 'http://127.0.0.1:8765');
        try {
            $resp = Http::timeout(4)
                ->withHeaders(['X-WebSSH-Internal-Token' => TicketSigner::internalToken()])
                ->post($proxyUrl.'/internal/hostkeys/seed', [
                    'host' => $host,
                    'port' => $port,
                    'scope' => $scope,
                    'fingerprint' => $fingerprint,
                    'approved_by' => (string) ($user?->username ?? 'admin'),
                ]);
            if ($resp->ok() && is_array($resp->json('entry'))) {
                HostKeyDbStore::syncFromProxy([$resp->json('entry')]);
            }

            return response()->json(['ok' => $resp->ok(), 'fingerprint' => $fingerprint, 'entry' => $resp->json('entry')], $resp->status());
        } catch (Throwable) {
            return response()->json(['error' => 'Proxy unreachable.'], 502);
        }
    }
}
