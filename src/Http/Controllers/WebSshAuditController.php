<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Http\Controllers;

use App\Models\Device;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use LibreNMS\Plugins\WebSsh\Services\AccessGuard;
use LibreNMS\Plugins\WebSsh\Services\AuditDbStore;
use LibreNMS\Plugins\WebSsh\Services\AuditLogReader;
use LibreNMS\Plugins\WebSsh\Services\RedactionPolicy;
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

        $filters = $this->readHistoryFilters($request);
        $result = $reader->queryFiltered($filters, $request->user());
        $retentionDays = max(0, (int) config('webssh.audit_retention_days', 0));
        $cutoffTs = $retentionDays > 0 ? (time() - $retentionDays * 86400) : 0;
        $rows = [];
        foreach ($result['rows'] as $row) {
            $sid = (string) ($row['session_id'] ?? '');
            $hadCast = ! empty($row['has_cast']) && $sid !== '';
            $hadLog = ! empty($row['has_transcript']) && $sid !== '';
            if ($hadCast || $hadLog) {
                $castOk = $hadCast && $reader->recordingExists($sid, 'cast');
                $logOk = $hadLog && $reader->recordingExists($sid, 'log');
                $row['has_cast'] = $castOk;
                $row['has_transcript'] = $logOk;
                $rowTs = strtotime((string) ($row['ended_at'] ?? $row['started_at'] ?? $row['at'] ?? '')) ?: 0;
                if (! $castOk && ! $logOk && $retentionDays > 0 && $rowTs > 0 && $rowTs < $cutoffTs) {
                    $row['recording_deleted_days'] = $retentionDays;
                }
            }
            $rows[] = $row;
        }

        return view('webssh::audit.index', [
            'rows' => $rows,
            'search' => $filters['q'],
            'eventFilter' => $filters['event'],
            'userFilter' => $filters['user'],
            'deviceFilter' => $filters['device'],
            'fromFilter' => $filters['from'],
            'toFilter' => $filters['to'],
            'problemsOnly' => $filters['problems'],
            'hasOlder' => $result['has_older'],
            'hasNewer' => $result['has_newer'],
            'nextCursor' => $result['next_cursor'],
            'prevCursor' => $result['prev_cursor'],
            'truncated' => $result['truncated'],
            'warnings' => $result['warnings'],
            'source' => $result['source'],
            'retentionDays' => $retentionDays,
            'redactionPolicy' => app(RedactionPolicy::class)->get(),
            'isAdmin' => AccessGuard::isAdmin($request->user()),
            'canWatch' => WebSshPolicy::allows($request->user(), 'watch'),
            'canKill' => WebSshPolicy::allows($request->user(), 'kill'),
        ]);
    }

    /** @return array{q:string,event:string,user:string,device:string,from:string,to:string,problems:bool,limit:int,cursor:?string,dir:string} */
    private function readHistoryFilters(Request $request): array
    {
        $eventFilter = strtolower(trim((string) $request->query('event', 'sessions')));
        if (! in_array($eventFilter, AuditLogReader::EVENT_FILTERS, true)) {
            $eventFilter = 'sessions';
        }
        $from = trim((string) $request->query('from', ''));
        if (preg_match('/\A\d{4}-\d{2}-\d{2}\z/', $from) !== 1) {
            $from = '';
        }
        $to = trim((string) $request->query('to', ''));
        if (preg_match('/\A\d{4}-\d{2}-\d{2}\z/', $to) !== 1) {
            $to = '';
        }
        $cursor = trim((string) $request->query('cursor', ''));
        $dir = strtolower(trim((string) $request->query('dir', 'older'))) === 'newer' ? 'newer' : 'older';

        return [
            'q' => trim((string) $request->query('q', '')),
            'event' => $eventFilter,
            'user' => trim((string) $request->query('user', '')),
            'device' => trim((string) $request->query('device', '')),
            'from' => $from,
            'to' => $to,
            'problems' => filter_var($request->query('problems', ''), FILTER_VALIDATE_BOOLEAN),
            'limit' => 50,
            'cursor' => $cursor !== '' ? $cursor : null,
            'dir' => $dir,
        ];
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

    /**
     * Lazy-loaded JSON details & deduplicated timeline for a single session.
     * Uses the exact same authorization gate as transcript()/cast(), returning 404
     * identically whether the session does not exist or the user may not see it.
     */
    public function details(string $session, Request $request, AuditLogReader $reader): JsonResponse
    {
        $user = $request->user();
        abort_unless(
            WebSshServiceProvider::isEnabled()
            && config('webssh.audit_enabled', true)
            && WebSshPolicy::allows($user, 'connect'),
            403
        );

        if (! preg_match('/\A[a-f0-9-]{16,64}\z/i', $session)) {
            return response()->json(['error' => 'Session not found.'], 404);
        }

        $details = $reader->findSessionDetails($session, $user);
        if ($details === null) {
            return response()->json(['error' => 'Session not found.'], 404);
        }

        $rec = $details['session'];
        $deviceId = (int) ($rec['device_id'] ?? 0);

        return response()->json([
            'session' => $rec,
            'timeline' => $details['timeline'],
            'truncated' => $details['truncated'],
            'links' => [
                'cast' => ! empty($rec['has_cast']) ? route('webssh.cast', ['session' => $session]) : null,
                'transcript' => ! empty($rec['has_transcript']) ? route('webssh.transcript', ['session' => $session]) : null,
                'download' => ! empty($rec['has_transcript']) ? route('webssh.transcript', ['session' => $session, 'download' => 1]) : null,
                'device' => $deviceId > 0 ? route('device.webssh', ['device' => $deviceId]) : null,
            ],
        ]);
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
                ->post($proxyUrl.'/internal/sessions/'.urlencode($session).'/kill', [
                    'killed_by' => (string) ($user?->username ?? 'admin'),
                    'killed_by_uid' => (int) ($user?->user_id ?? $user?->id ?? 0),
                ]);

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
        if (! AccessGuard::clientIpAllowed($request->ip())) {
            Log::warning('[WebSSH] Connection denied by WEBSSH_ALLOWED_CLIENT_CIDRS.', [
                'endpoint' => 'audit.watch_ticket',
                'session' => $session,
                'user' => (string) ($user?->username ?? ''),
                'ip' => (string) ($request->ip() ?? ''),
            ]);

            return response()->json(['error' => 'WebSSH connections are not allowed from your IP address.'], 403);
        }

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

    public function exportCsv(Request $request, AuditLogReader $reader): mixed
    {
        abort_unless(
            WebSshServiceProvider::isEnabled()
            && config('webssh.audit_enabled', true)
            && WebSshPolicy::allows($request->user(), 'connect'),
            403
        );

        $filters = $this->readHistoryFilters($request);
        $user = $request->user();
        $maxRows = 50000;
        $headers = [
            'Content-Type' => 'text/csv; charset=utf-8',
            'Content-Disposition' => 'attachment; filename="librenms-webssh-audit-'.gmdate('Y-m-d').'.csv"',
        ];
        $writeCsv = static function ($out) use ($reader, $filters, $user, $maxRows): bool {
            fputcsv($out, ['Event', 'Timestamp (UTC)', 'Ended (UTC)', 'LibreNMS User', 'SSH User', 'Device', 'Target', 'Jump Host', 'Reason / Command / Path', 'Auth', 'Duration (s)', 'Status / OK', 'Session ID', 'Approval ID', 'Approver', 'Killed By'], ',', '"', '');
            $res = $reader->streamFiltered($filters, $user, static function (array $r) use ($out): void {
                $evt = (string) ($r['event'] ?? 'session_end');
                $detail = (string) ($r['reason'] ?? $r['command'] ?? $r['path'] ?? '');
                if (($r['event'] ?? '') === 'command_submitted') {
                    $flags = [];
                    if (! empty($r['approximate'])) {
                        $flags[] = 'approx.';
                    }
                    if (! empty($r['truncated'])) {
                        $flags[] = 'truncated';
                    }
                    if ($flags !== []) {
                        $detail .= ' ['.implode(', ', $flags).']';
                    }
                }
                $statusVal = isset($r['status']) ? (string) $r['status'] : (isset($r['ok']) ? ($r['ok'] ? 'ok' : 'failed') : '');
                $actor = (string) ($r['user'] ?? '');
                if ($actor === '' && (! empty($r['owner_user']) || ! empty($r['collab_user']))) {
                    $actor = trim(((string) ($r['owner_user'] ?? '')).' -> '.((string) ($r['collab_user'] ?? '')));
                }
                fputcsv($out, array_map([self::class, 'csvSafe'], [
                    $evt,
                    (string) ($r['started_at'] ?? $r['at'] ?? ''),
                    (string) ($r['ended_at'] ?? ''),
                    $actor,
                    (string) ($r['ssh_user'] ?? ''),
                    (string) ($r['hostname'] ?? ''),
                    ((string) ($r['host'] ?? '')).':'.((string) ($r['port'] ?? 22)),
                    (string) ($r['jump_host'] ?? ''),
                    $detail,
                    (string) ($r['auth_method'] ?? ''),
                    (string) ($r['duration_s'] ?? 0),
                    $statusVal,
                    (string) ($r['session_id'] ?? ''),
                    (string) ($r['approval_id'] ?? ''),
                    (string) ($r['approver'] ?? $r['approver_user'] ?? ''),
                    (string) ($r['killed_by'] ?? ''),
                ]), ',', '"', '');
            }, $maxRows);
            if ($res['truncated']) {
                fputcsv($out, ['# Export truncated at 50000 rows or file read limit. Narrow your date/filter criteria to see older records.'], ',', '"', '');
            }

            return $res['truncated'];
        };

        $respFactory = response();
        if (is_object($respFactory) && method_exists($respFactory, 'stream')) {
            return $respFactory->stream(static function () use ($writeCsv): void {
                $fh = fopen('php://output', 'w');
                if ($fh === false) {
                    return;
                }
                $writeCsv($fh);
                fclose($fh);
            }, 200, $headers);
        }

        $fh = fopen('php://temp', 'r+');
        $truncated = $writeCsv($fh);
        rewind($fh);
        $csv = (string) stream_get_contents($fh);
        fclose($fh);
        if ($truncated) {
            $headers['X-WebSSH-CSV-Truncated'] = '1';
        }

        return response($csv, 200, $headers);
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
