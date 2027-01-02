<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Http\Controllers;

use App\Models\Device;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use InvalidArgumentException;
use LibreNMS\Plugins\WebSsh\Services\AccessGuard;
use LibreNMS\Plugins\WebSsh\Services\AdhocPolicyStore;
use LibreNMS\Plugins\WebSsh\Services\TicketSigner;
use LibreNMS\Plugins\WebSsh\Services\WebSshPolicy;
use LibreNMS\Plugins\WebSsh\WebSshServiceProvider;
use Throwable;

final class WebSshShareController
{
    /**
     * Mint a time-limited share invite URL for an active SSH session owned by the current user.
     */
    public function createInvite(string $session, Request $request): JsonResponse
    {
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'connect') && $user !== null, 403);

        $secret = (string) config('webssh.secret', '');
        $internalToken = TicketSigner::internalToken();
        $proxyUrl = (string) config('webssh.proxy_internal_url', 'http://127.0.0.1:8765');

        $liveSession = null;
        try {
            $resp = Http::timeout(4)
                ->withHeaders(['X-WebSSH-Secret' => $internalToken])
                ->get($proxyUrl.'/internal/sessions');
            if ($resp->ok()) {
                foreach (($resp->json('sessions') ?? []) as $row) {
                    if (($row['session_id'] ?? '') === $session) {
                        $liveSession = $row;
                        break;
                    }
                }
            }
        } catch (Throwable) {
            return response()->json(['error' => 'Unable to reach WebSSH proxy.'], 502);
        }

        if ($liveSession === null) {
            return response()->json(['error' => 'Active session not found.'], 404);
        }

        $uid = (int) ($user->user_id ?? $user->id ?? 0);
        if ((int) ($liveSession['uid'] ?? -1) !== $uid) {
            return response()->json(['error' => 'Only the session owner can share this session.'], 403);
        }

        $access = strtolower(trim((string) $request->input('access', 'ro'))) === 'rw' ? 'rw' : 'ro';
        if ($access === 'rw' && ! WebSshPolicy::allows($user, 'share.rw')) {
            return response()->json([
                'error' => 'Read-write session sharing is disabled or not permitted for your role (WebSshPolicy: share.rw).',
            ], 403);
        }
        if ($access === 'ro' && ! WebSshPolicy::allows($user, 'share.ro')) {
            return response()->json([
                'error' => 'Session sharing is not permitted for your role (WebSshPolicy: share.ro).',
            ], 403);
        }
        $ttlMin = max(5, min(60, (int) $request->input('ttl_minutes', 30)));

        $invite = TicketSigner::issueShareInvite(
            $uid,
            (string) ($user->username ?? 'user'),
            $session,
            (int) ($liveSession['device_id'] ?? 0),
            (string) ($liveSession['hostname'] ?? 'device'),
            $access,
            $secret,
            $ttlMin * 60
        );

        return response()->json([
            'ok' => true,
            'access' => $access,
            'expires_at' => $invite['expires_at'],
            'share_url' => route('webssh.share.join', ['token' => $invite['token']]),
        ]);
    }

    /**
     * Collaborative join page opened by a colleague receiving a share invite URL.
     */
    public function joinPage(string $token, Request $request): mixed
    {
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'connect') && $user !== null, 403);

        $invite = $this->verifyInvite($token);
        if ($invite === null) {
            abort(410, 'This WebSSH share link is invalid or has expired.');
        }

        $deviceId = (int) ($invite['device_id'] ?? 0);
        if ($deviceId <= 0) {
            abort_unless(WebSshPolicy::allows($user, 'adhoc'), 403, 'You do not have permission to join ad-hoc sessions.');
        } else {
            $device = Device::query()->find($deviceId);
            if ($device === null || ! Gate::allows('view', $device)) {
                abort(403, 'You do not have LibreNMS permission to access this device.');
            }
        }

        $effectiveAccess = (($invite['access'] ?? 'ro') === 'rw' && WebSshPolicy::allows($user, 'share.rw')) ? 'rw' : 'ro';

        return view('webssh::share.join', [
            'token' => $token,
            'hostname' => (string) ($invite['hostname'] ?? 'device'),
            'owner' => (string) ($invite['owner_user'] ?? 'owner'),
            'access' => $effectiveAccess,
            'expiresAt' => (int) ($invite['exp'] ?? 0),
            'wsPath' => (string) config('webssh.ws_path', '/plugin/webssh/ws'),
        ]);
    }

    /**
     * Mint a single-use 30s WebSocket ticket to request joining the shared session (owner must approve live).
     */
    public function joinTicket(string $token, Request $request): JsonResponse
    {
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'connect') && $user !== null, 403);
        if (! AccessGuard::clientIpAllowed($request->ip())) {
            Log::warning('[WebSSH] Connection denied by WEBSSH_ALLOWED_CLIENT_CIDRS.', [
                'endpoint' => 'share.join_ticket',
                'user' => (string) ($user->username ?? ''),
                'ip' => (string) ($request->ip() ?? ''),
            ]);

            return response()->json(['error' => 'WebSSH connections are not allowed from your IP address.'], 403);
        }

        $invite = $this->verifyInvite($token);
        if ($invite === null) {
            return response()->json(['error' => 'Share link is invalid or expired.'], 410);
        }

        $deviceId = (int) ($invite['device_id'] ?? 0);
        if ($deviceId <= 0) {
            if (! WebSshPolicy::allows($user, 'adhoc')) {
                return response()->json(['error' => 'You do not have permission to join ad-hoc sessions.'], 403);
            }
        } else {
            $device = Device::query()->find($deviceId);
            if ($device === null || ! Gate::allows('view', $device)) {
                return response()->json(['error' => 'You do not have permission to view this device.'], 403);
            }
        }

        $cmdPolicy = WebSshPolicy::commandPolicyFor($user);
        if (is_array($cmdPolicy) && ! empty($cmdPolicy['invalid'])) {
            return response()->json(['error' => 'Invalid WEBSSH_COMMAND_POLICIES configuration for your role; join refused (fail-closed).'], 422);
        }

        $effectiveAccess = (($invite['access'] ?? 'ro') === 'rw' && WebSshPolicy::allows($user, 'share.rw')) ? 'rw' : 'ro';
        $secret = (string) config('webssh.secret', '');
        $issued = TicketSigner::issueCollabTicket(
            (int) ($user->user_id ?? $user->id ?? 0),
            (string) ($user->username ?? 'user'),
            (string) $invite['session_id'],
            $effectiveAccess,
            $secret,
            30,
            null,
            (int) ($invite['iat'] ?? 0),
            $cmdPolicy
        );

        return response()->json([
            'ticket' => $issued['ticket'],
            'ws_path' => (string) config('webssh.ws_path', '/plugin/webssh/ws'),
            'access' => $effectiveAccess,
            'hostname' => (string) ($invite['hostname'] ?? 'device'),
            'owner' => (string) ($invite['owner_user'] ?? 'owner'),
        ]);
    }

    /** @return array<string, mixed>|null */
    private function verifyInvite(string $token): ?array
    {
        try {
            $decoded = TicketSigner::verify(
                $token,
                (string) config('webssh.secret', ''),
                null,
                'share_invite',
                (string) config('webssh.secret_previous', '')
            );
        } catch (InvalidArgumentException) {
            return null;
        }
        if (($decoded['mode'] ?? '') !== 'share_invite' || empty($decoded['session_id'])) {
            return null;
        }

        return $decoded;
    }
}
