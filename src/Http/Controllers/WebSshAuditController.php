<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Http\Controllers;

use App\Models\Device;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Http;
use LibreNMS\Plugins\WebSsh\Services\AccessGuard;
use LibreNMS\Plugins\WebSsh\Services\AuditDbStore;
use LibreNMS\Plugins\WebSsh\Services\AuditLogReader;
use LibreNMS\Plugins\WebSsh\Services\TicketSigner;
use LibreNMS\Plugins\WebSsh\Services\WebSshPolicy;
use LibreNMS\Plugins\WebSsh\WebSshServiceProvider;
use Throwable;

final class WebSshAuditController
{
    public function index(Request $request, AuditLogReader $reader): mixed
    {
        abort_unless(
            WebSshServiceProvider::isEnabled()
            && config('webssh.audit_enabled', true)
            && WebSshPolicy::allows($request->user(), 'connect'),
            403
        );

        $filter = trim((string) $request->query('q', ''));
        $eventFilter = strtolower(trim((string) $request->query('event', 'sessions')));
        if (! in_array($eventFilter, AuditLogReader::EVENT_FILTERS, true)) {
            $eventFilter = 'sessions';
        }
        $rows = $reader->recent(null, 150, $request->user(), $eventFilter);
        if ($filter !== '') {
            $needle = strtolower($filter);
            $rows = array_values(array_filter($rows, static function (array $row) use ($needle): bool {
                return str_contains(strtolower((string) ($row['hostname'] ?? '')), $needle)
                    || str_contains(strtolower((string) ($row['host'] ?? '')), $needle)
                    || str_contains(strtolower((string) ($row['user'] ?? '')), $needle)
                    || str_contains(strtolower((string) ($row['ssh_user'] ?? '')), $needle)
                    || str_contains(strtolower((string) ($row['reason'] ?? '')), $needle)
                    || str_contains(strtolower((string) ($row['command'] ?? '')), $needle)
                    || str_contains(strtolower((string) ($row['path'] ?? '')), $needle)
                    || str_contains(strtolower((string) ($row['event'] ?? '')), $needle);
            }));
        }

        return view('webssh::audit.index', [
            'rows' => $rows,
            'search' => $filter,
            'eventFilter' => $eventFilter,
            'isAdmin' => AccessGuard::isAdmin($request->user()),
            'canWatch' => WebSshPolicy::allows($request->user(), 'watch'),
            'canKill' => WebSshPolicy::allows($request->user(), 'kill'),
        ]);
    }

    public function transcript(string $session, Request $request, AuditLogReader $reader): Response
    {
        $user = $request->user();
        abort_unless(
            WebSshServiceProvider::isEnabled()
            && config('webssh.audit_enabled', true)
            && WebSshPolicy::allows($user, 'connect'),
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

    public function cast(string $session, Request $request, AuditLogReader $reader): Response
    {
        $user = $request->user();
        abort_unless(
            WebSshServiceProvider::isEnabled()
            && config('webssh.audit_enabled', true)
            && WebSshPolicy::allows($user, 'connect'),
            403
        );

        if (! AccessGuard::isAdmin($user)) {
            $record = $reader->findSession($session);
            abort_unless($record !== null && AccessGuard::canViewSession($user, $record), 403);
        }

        $content = $reader->readCast($session);
        abort_if($content === null, 404);

        $headers = ['Content-Type' => 'application/x-asciicast; charset=UTF-8', 'X-Content-Type-Options' => 'nosniff'];
        if ($request->query('download') === '1') {
            $headers['Content-Disposition'] = 'attachment; filename="webssh-'.$session.'.cast"';
        }

        return response($content, 200, $headers);
    }

    public function activeSessions(Request $request): JsonResponse
    {
        $user = $request->user();
        abort_unless(
            WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'connect'),
            403
        );

        $proxyUrl = (string) config('webssh.proxy_internal_url', 'http://127.0.0.1:8765');
        $internalToken = TicketSigner::internalToken();
        try {
            $resp = Http::timeout(3)
                ->withHeaders(['X-WebSSH-Secret' => $internalToken])
                ->get($proxyUrl.'/internal/sessions');
            if (! $resp->ok()) {
                return response()->json(['sessions' => [], 'error' => 'Proxy unavailable'], 200);
            }
            $sessions = is_array($resp->json('sessions')) ? $resp->json('sessions') : [];
            $deviceIdFilter = $request->query('device_id');
            if ($deviceIdFilter !== null && is_numeric($deviceIdFilter) && (int) $deviceIdFilter > 0) {
                $targetDevId = (int) $deviceIdFilter;
                $device = Device::query()->find($targetDevId);
                abort_unless($device !== null && Gate::allows('view', $device), 403);
                $sessions = array_values(array_filter(
                    $sessions,
                    static fn (array $s): bool => (int) ($s['device_id'] ?? 0) === $targetDevId
                ));
                $canWatch = WebSshPolicy::allows($user, 'watch');
                if (! $canWatch) {
                    // Non-watchers can see who is connected to avoid conflicting edits, without exposing other users' watch/kill IDs.
                    $sessions = array_map(static function (array $s) use ($user): array {
                        if (! AccessGuard::canViewSession($user, $s)) {
                            $s['can_watch'] = false;
                            $s['session_id'] = null;
                        } else {
                            $s['can_watch'] = false;
                        }

                        return $s;
                    }, $sessions);
                } else {
                    $sessions = array_map(static function (array $s): array {
                        $s['can_watch'] = true;

                        return $s;
                    }, $sessions);
                }

                return response()->json(['sessions' => $sessions]);
            }
            if (! WebSshPolicy::allows($user, 'watch') && ! WebSshPolicy::allows($user, 'kill')) {
                $sessions = array_values(array_filter(
                    $sessions,
                    static fn (array $s): bool => AccessGuard::canViewSession($user, $s)
                ));
            } elseif (! AccessGuard::isAdmin($user)) {
                $devIds = array_values(array_unique(array_filter(
                    array_map(static fn (array $s): int => (int) ($s['device_id'] ?? 0), $sessions),
                    static fn (int $id): bool => $id > 0
                )));
                $devicesById = [];
                if ($devIds !== []) {
                    foreach (Device::query()->whereIn('device_id', $devIds)->get() as $dev) {
                        $devicesById[(int) $dev->device_id] = $dev;
                    }
                }
                $sessions = array_values(array_filter(
                    $sessions,
                    fn (array $s): bool => $this->canManageLiveSession($user, $s, $devicesById)
                ));
            }

            return response()->json(['sessions' => $sessions]);
        } catch (Throwable) {
            return response()->json(['sessions' => [], 'error' => 'Proxy unreachable'], 200);
        }
    }

    public function killSession(string $session, Request $request): JsonResponse
    {
        $user = $request->user();
        abort_unless(
            WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($request->user(), 'kill'),
            403
        );

        $live = $this->findLiveSession($session);
        if ($live === false) {
            return response()->json(['ok' => false, 'error' => 'Proxy unreachable'], 502);
        }
        if ($live === null) {
            return response()->json(['ok' => false, 'error' => 'Active session not found.'], 404);
        }
        if (! $this->canManageLiveSession($user, $live)) {
            return response()->json(['ok' => false, 'error' => 'You do not have permission to manage this session.'], 403);
        }

        $proxyUrl = (string) config('webssh.proxy_internal_url', 'http://127.0.0.1:8765');
        $internalToken = TicketSigner::internalToken();
        try {
            $resp = Http::timeout(3)
                ->withHeaders(['X-WebSSH-Secret' => $internalToken])
                ->post($proxyUrl.'/internal/sessions/'.urlencode($session).'/kill');

            return response()->json(['ok' => $resp->ok()], $resp->ok() ? 200 : 404);
        } catch (Throwable) {
            return response()->json(['ok' => false, 'error' => 'Proxy unreachable'], 502);
        }
    }

    public function watchTicket(string $session, Request $request): JsonResponse
    {
        $user = $request->user();
        abort_unless(
            WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'watch'),
            403
        );

        $live = $this->findLiveSession($session);
        if ($live === false) {
            return response()->json(['error' => 'Unable to reach WebSSH proxy.'], 502);
        }
        if ($live === null) {
            return response()->json(['error' => 'Active session not found.'], 404);
        }
        if (! $this->canManageLiveSession($user, $live)) {
            return response()->json(['error' => 'You do not have permission to watch this session.'], 403);
        }

        $secret = (string) config('webssh.secret', '');
        $issued = TicketSigner::issueWatchTicket(
            (int) ($user->user_id ?? $user->id ?? 0),
            (string) ($user->username ?? 'admin'),
            $session,
            $secret,
            (int) config('webssh.ticket_ttl_seconds', 30)
        );

        return response()->json([
            'ticket' => $issued['ticket'],
            'ws_path' => (string) config('webssh.ws_path', '/plugin/webssh/ws'),
        ]);
    }

    /**
     * Look up one live session from the proxy.
     * Returns the session array if found, null if unknown, or false if the proxy lookup fails.
     *
     * @return array<string, mixed>|null|false
     */
    private function findLiveSession(string $session): array|null|false
    {
        $proxyUrl = (string) config('webssh.proxy_internal_url', 'http://127.0.0.1:8765');
        $internalToken = TicketSigner::internalToken();
        try {
            $resp = Http::timeout(3)
                ->withHeaders(['X-WebSSH-Secret' => $internalToken])
                ->get($proxyUrl.'/internal/sessions');
            if (! $resp->ok()) {
                return false;
            }
            $sessions = $resp->json('sessions');
            if (! is_array($sessions)) {
                return false;
            }
            foreach ($sessions as $row) {
                if (is_array($row) && ($row['session_id'] ?? '') === $session) {
                    return $row;
                }
            }

            return null;
        } catch (Throwable) {
            return false;
        }
    }

    /**
     * Verify device-level LibreNMS view permission (or admin/ownership for ad-hoc sessions).
     *
     * @param array<string, mixed> $session
     * @param array<int, Device>|null $devicesById
     */
    private function canManageLiveSession(?object $user, array $session, ?array $devicesById = null): bool
    {
        if ($user === null) {
            return false;
        }
        $deviceId = (int) ($session['device_id'] ?? 0);
        if ($deviceId <= 0) {
            return AccessGuard::isAdmin($user) || AccessGuard::canViewSession($user, $session);
        }
        $device = $devicesById !== null
            ? ($devicesById[$deviceId] ?? null)
            : Device::query()->find($deviceId);

        return $device !== null && Gate::allows('view', $device);
    }

    public function exportCsv(Request $request, AuditLogReader $reader): Response
    {
        abort_unless(
            WebSshServiceProvider::isEnabled()
            && config('webssh.audit_enabled', true)
            && WebSshPolicy::allows($request->user(), 'connect'),
            403
        );

        $filter = trim((string) $request->query('q', ''));
        $eventFilter = strtolower(trim((string) $request->query('event', 'sessions')));
        if (! in_array($eventFilter, AuditLogReader::EVENT_FILTERS, true)) {
            $eventFilter = 'sessions';
        }
        $rows = $reader->recent(null, 500, $request->user(), $eventFilter);
        if ($filter !== '') {
            $needle = strtolower($filter);
            $rows = array_values(array_filter($rows, static function (array $row) use ($needle): bool {
                return str_contains(strtolower((string) ($row['hostname'] ?? '')), $needle)
                    || str_contains(strtolower((string) ($row['host'] ?? '')), $needle)
                    || str_contains(strtolower((string) ($row['user'] ?? '')), $needle)
                    || str_contains(strtolower((string) ($row['ssh_user'] ?? '')), $needle)
                    || str_contains(strtolower((string) ($row['reason'] ?? '')), $needle)
                    || str_contains(strtolower((string) ($row['command'] ?? '')), $needle)
                    || str_contains(strtolower((string) ($row['path'] ?? '')), $needle)
                    || str_contains(strtolower((string) ($row['event'] ?? '')), $needle);
            }));
        }

        $fh = fopen('php://temp', 'r+');
        fputcsv($fh, ['Event', 'Timestamp (UTC)', 'Ended (UTC)', 'LibreNMS User', 'SSH User', 'Device', 'Target', 'Jump Host', 'Reason / Command / Path', 'Auth', 'Duration (s)', 'Status / OK', 'Session ID'], ',', '"', '');
        foreach ($rows as $r) {
            $evt = (string) ($r['event'] ?? 'session_end');
            $detail = (string) ($r['reason'] ?? $r['command'] ?? $r['path'] ?? '');
            $statusVal = isset($r['status']) ? (string) $r['status'] : (isset($r['ok']) ? ($r['ok'] ? 'ok' : 'failed') : '');
            fputcsv($fh, array_map([self::class, 'csvSafe'], [
                $evt,
                (string) ($r['started_at'] ?? $r['at'] ?? ''),
                (string) ($r['ended_at'] ?? ''),
                (string) ($r['user'] ?? ''),
                (string) ($r['ssh_user'] ?? ''),
                (string) ($r['hostname'] ?? ''),
                ((string) ($r['host'] ?? '')).':'.((string) ($r['port'] ?? 22)),
                (string) ($r['jump_host'] ?? ''),
                $detail,
                (string) ($r['auth_method'] ?? ''),
                (string) ($r['duration_s'] ?? 0),
                $statusVal,
                (string) ($r['session_id'] ?? ''),
            ]), ',', '"', '');
        }
        rewind($fh);
        $csv = (string) stream_get_contents($fh);
        fclose($fh);

        return response($csv, 200, [
            'Content-Type' => 'text/csv; charset=utf-8',
            'Content-Disposition' => 'attachment; filename="librenms-webssh-audit-'.gmdate('Y-m-d').'.csv"',
        ]);
    }

    /** Neutralize spreadsheet formula injection (CSV injection) on untrusted audit fields. */
    public static function csvSafe(string $val): string
    {
        if ($val !== '' && preg_match('/\A[\s\x00-\x1f]*[=+\-@]|[\t\r]/', $val) === 1) {
            return "'".$val;
        }

        return $val;
    }

    /** Authenticated internal endpoint for proxy audit ingestion into webssh_audit_events (Issue #8). */
    public function ingest(Request $request): JsonResponse
    {
        $expected = TicketSigner::internalToken();
        $provided = (string) ($request->header('X-WebSSH-Internal-Token') ?? $request->header('X-WebSSH-Secret') ?? '');
        if (strlen($expected) < 32 || $provided === '' || ! hash_equals($expected, $provided)) {
            return response()->json(['error' => 'Forbidden'], 403);
        }
        $payload = $request->json()->all();
        if (! is_array($payload) || $payload === []) {
            return response()->json(['error' => 'Invalid payload'], 400);
        }
        $stored = AuditDbStore::ingest($payload);

        return response()->json(['ok' => $stored], $stored ? 201 : 202);
    }
}
