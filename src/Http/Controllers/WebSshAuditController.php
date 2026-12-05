<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Http;
use LibreNMS\Plugins\WebSsh\Services\AccessGuard;
use LibreNMS\Plugins\WebSsh\Services\AuditLogReader;
use LibreNMS\Plugins\WebSsh\WebSshServiceProvider;
use Throwable;

final class WebSshAuditController
{
    public function index(Request $request, AuditLogReader $reader): mixed
    {
        abort_unless(
            WebSshServiceProvider::isEnabled()
            && config('webssh.audit_enabled', true)
            && AccessGuard::canUse($request->user()),
            403
        );

        $filter = trim((string) $request->query('q', ''));
        $rows = $reader->recent(null, 150, $request->user());
        if ($filter !== '') {
            $needle = strtolower($filter);
            $rows = array_values(array_filter($rows, static function (array $row) use ($needle): bool {
                return str_contains(strtolower((string) ($row['hostname'] ?? '')), $needle)
                    || str_contains(strtolower((string) ($row['host'] ?? '')), $needle)
                    || str_contains(strtolower((string) ($row['user'] ?? '')), $needle)
                    || str_contains(strtolower((string) ($row['ssh_user'] ?? '')), $needle)
                    || str_contains(strtolower((string) ($row['reason'] ?? '')), $needle);
            }));
        }

        return view('webssh::audit.index', [
            'rows' => $rows,
            'search' => $filter,
            'isAdmin' => AccessGuard::isAdmin($request->user()),
        ]);
    }

    public function transcript(string $session, Request $request, AuditLogReader $reader): Response
    {
        $user = $request->user();
        abort_unless(
            WebSshServiceProvider::isEnabled()
            && config('webssh.audit_enabled', true)
            && AccessGuard::canUse($user),
            403
        );

        if (! AccessGuard::isAdmin($user)) {
            $record = $reader->findSession($session);
            abort_unless($record !== null && AccessGuard::canViewSession($user, $record), 403);
        }

        $content = $reader->readTranscript($session);
        abort_if($content === null, 404);

        $headers = ['Content-Type' => 'text/plain; charset=UTF-8', 'X-Content-Type-Options' => 'nosniff'];
        if ($request->query('download') === '1') {
            $headers['Content-Disposition'] = 'attachment; filename="webssh-'.$session.'.txt"';
        }

        return response($content, 200, $headers);
    }

    public function activeSessions(Request $request): JsonResponse
    {
        $user = $request->user();
        abort_unless(
            WebSshServiceProvider::isEnabled() && AccessGuard::canUse($user),
            403
        );

        $proxyUrl = (string) config('webssh.proxy_internal_url', 'http://127.0.0.1:8765');
        $secret = (string) config('webssh.secret', '');
        try {
            $resp = Http::timeout(3)
                ->withHeaders(['X-WebSSH-Secret' => $secret])
                ->get($proxyUrl.'/internal/sessions');
            if (! $resp->ok()) {
                return response()->json(['sessions' => [], 'error' => 'Proxy unavailable'], 200);
            }
            $sessions = is_array($resp->json('sessions')) ? $resp->json('sessions') : [];
            if (! AccessGuard::isAdmin($user)) {
                $sessions = array_values(array_filter(
                    $sessions,
                    static fn (array $s): bool => AccessGuard::canViewSession($user, $s)
                ));
            }

            return response()->json(['sessions' => $sessions]);
        } catch (Throwable) {
            return response()->json(['sessions' => [], 'error' => 'Proxy unreachable'], 200);
        }
    }

    public function killSession(string $session, Request $request): JsonResponse
    {
        abort_unless(
            WebSshServiceProvider::isEnabled() && AccessGuard::isAdmin($request->user()),
            403
        );

        $proxyUrl = (string) config('webssh.proxy_internal_url', 'http://127.0.0.1:8765');
        $secret = (string) config('webssh.secret', '');
        try {
            $resp = Http::timeout(3)
                ->withHeaders(['X-WebSSH-Secret' => $secret])
                ->post($proxyUrl.'/internal/sessions/'.urlencode($session).'/kill');

            return response()->json(['ok' => $resp->ok()], $resp->ok() ? 200 : 404);
        } catch (Throwable) {
            return response()->json(['ok' => false, 'error' => 'Proxy unreachable'], 502);
        }
    }
}
