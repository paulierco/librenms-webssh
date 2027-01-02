<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use LibreNMS\Plugins\WebSsh\Services\AccessGuard;
use LibreNMS\Plugins\WebSsh\Services\HostKeyDbStore;
use LibreNMS\Plugins\WebSsh\Services\JumpHostStore;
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
            'jumpHosts' => app(JumpHostStore::class)->allForUser($user),
        ]);
    }

    public function approve(Request $request): JsonResponse
    {
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'trust_hostkey'), 403);
        $key = trim((string) $request->input('key', ''));
        $fingerprint = trim((string) $request->input('fingerprint', ''));
        if ($key === '' || strlen($key) > 320) {
            return response()->json(['error' => 'Invalid host key identifier.'], 422);
        }
        if ($fingerprint === '' || ! preg_match('/\ASHA256:[A-Za-z0-9+\/=]{32,64}\z/', $fingerprint)) {
            return response()->json(['error' => 'Expected pending host key fingerprint is required to approve.'], 422);
        }

        $proxyUrl = (string) config('webssh.proxy_internal_url', 'http://127.0.0.1:8765');
        try {
            $resp = Http::timeout(4)
                ->withHeaders(['X-WebSSH-Internal-Token' => TicketSigner::internalToken()])
                ->post($proxyUrl.'/internal/hostkeys/approve', [
                    'key' => $key,
                    'fingerprint' => $fingerprint,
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

    /** Pre-seed host keys via proxy (supports jump scope + all key types; Issue #21). */
    public function scan(Request $request): JsonResponse
    {
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && AccessGuard::isAdmin($user) && WebSshPolicy::allows($user, 'trust_hostkey'), 403);
        if (! AccessGuard::clientIpAllowed($request->ip())) {
            Log::warning('[WebSSH] Connection denied by WEBSSH_ALLOWED_CLIENT_CIDRS.', [
                'endpoint' => 'hostkeys.scan',
                'user' => (string) ($user?->username ?? ''),
                'ip' => (string) ($request->ip() ?? ''),
            ]);

            return response()->json(['error' => 'WebSSH connections are not allowed from your IP address.'], 403);
        }

        $host = trim((string) $request->input('host', ''));
        $port = (int) $request->input('port', 22);
        $rawScope = trim((string) $request->input('scope', ''));
        if (! TargetResolver::validHost($host) || $port < 1 || $port > 65535) {
            return response()->json(['error' => 'Invalid host or port.'], 422);
        }

        // Validate scope strictly against configured jump host IDs (empty = direct).
        $jumpClaim = null;
        $jumpScope = '';
        if ($rawScope !== '') {
            $jh = app(JumpHostStore::class)->findForUser($user, $rawScope);
            if ($jh === null) {
                return response()->json(['error' => 'Invalid jump host scope. Select a configured jump host or Direct.'], 422);
            }
            $jScope = ($jh['scope'] ?? 'user') === 'global' ? 'global' : 'user';
            if ($jScope === 'user') {
                try {
                    $pinnedIp = JumpHostStore::assertUserJumpTargetSafe($jh['host'], (int) $jh['port']);
                } catch (\InvalidArgumentException $e) {
                    return response()->json(['error' => $e->getMessage()], 422);
                }
                $jumpClaim = ['host' => $pinnedIp, 'display_host' => $jh['host'], 'port' => $jh['port'], 'scope' => $jScope];
                $jumpScope = $pinnedIp.':'.$jh['port'];
            } else {
                $jumpClaim = ['host' => $jh['host'], 'port' => $jh['port'], 'scope' => $jScope];
                $jumpScope = $jh['host'].':'.$jh['port'];
            }
        }

        $proxyUrl = (string) config('webssh.proxy_internal_url', 'http://127.0.0.1:8765');
        $approvedBy = (string) ($user?->username ?? 'admin');
        $jumpAuth = null;
        if ($jumpClaim !== null) {
            $jUser = trim((string) $request->input('jump_username', ''));
            $jPass = (string) $request->input('jump_password', '');
            if ($jUser === '' || $jPass === '') {
                return response()->json(['error' => 'Jump host username and password are required to scan through a jump host.'], 422);
            }
            $jumpAuth = ['username' => $jUser, 'password' => $jPass];
        }

        // Primary path: scan directly from the proxy (captures all key types, routes through jump host).
        try {
            $resp = Http::timeout(15)
                ->withHeaders(['X-WebSSH-Internal-Token' => TicketSigner::internalToken()])
                ->post($proxyUrl.'/internal/hostkeys/scan', [
                    'host' => $host,
                    'port' => $port,
                    'scope' => $jumpScope,
                    'jump' => $jumpClaim,
                    'jumpAuth' => $jumpAuth,
                    'legacy' => filter_var($request->input('legacy', false), FILTER_VALIDATE_BOOLEAN),
                    'approved_by' => $approvedBy,
                ]);
            if ($resp->ok()) {
                $entry = $resp->json('entry');
                if (is_array($entry)) {
                    HostKeyDbStore::syncFromProxy([$entry]);
                }

                return response()->json([
                    'ok' => true,
                    'fingerprint' => (string) ($resp->json('fingerprint') ?? ''),
                    'fingerprints' => is_array($resp->json('fingerprints')) ? $resp->json('fingerprints') : [],
                    'entry' => $entry,
                ], 200);
            }
            if ($jumpClaim !== null || $resp->status() !== 404) {
                return response()->json($resp->json() ?: ['error' => 'Proxy scan failed.'], $resp->status() >= 400 ? $resp->status() : 502);
            }
        } catch (Throwable) {
            if ($jumpClaim !== null) {
                return response()->json(['error' => 'Proxy unreachable for jump-host key scan.'], 502);
            }
        }

        // Fallback for direct scans only: ssh-keyscan requesting all common key types.
        $bin = trim((string) @shell_exec('command -v ssh-keyscan 2>/dev/null'));
        if ($bin === '' || ! is_executable($bin)) {
            return response()->json(['error' => 'Proxy unreachable and ssh-keyscan is not installed on this server.'], 501);
        }

        $cmd = escapeshellcmd($bin).' -T 5 -t ed25519,ecdsa,rsa -p '.escapeshellarg((string) $port).' '.escapeshellarg($host).' 2>/dev/null';
        $output = (string) @shell_exec($cmd);
        $fingerprints = HostKeyDbStore::fingerprintsFromKeyscanOutput($output);
        if ($fingerprints === []) {
            return response()->json(['error' => 'No SSH host key retrieved from '.$host.':'.$port.'.'], 422);
        }

        try {
            $resp = Http::timeout(4)
                ->withHeaders(['X-WebSSH-Internal-Token' => TicketSigner::internalToken()])
                ->post($proxyUrl.'/internal/hostkeys/seed', [
                    'host' => $host,
                    'port' => $port,
                    'scope' => '',
                    'fingerprint' => $fingerprints[0],
                    'fingerprints' => $fingerprints,
                    'approved_by' => $approvedBy,
                ]);
            if ($resp->ok() && is_array($resp->json('entry'))) {
                HostKeyDbStore::syncFromProxy([$resp->json('entry')]);
            }

            if (! $resp->ok()) {
                return response()->json($resp->json() ?: ['error' => 'Proxy rejected the scanned host key.'], $resp->status() >= 400 ? $resp->status() : 502);
            }

            return response()->json([
                'ok' => true,
                'fingerprint' => $fingerprints[0],
                'fingerprints' => $fingerprints,
                'entry' => $resp->json('entry'),
            ], $resp->status());
        } catch (Throwable) {
            return response()->json(['error' => 'Proxy unreachable.'], 502);
        }
    }
}
