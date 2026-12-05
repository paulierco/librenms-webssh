<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Http\Response;
use LibreNMS\Plugins\WebSsh\Services\AccessGuard;
use LibreNMS\Plugins\WebSsh\Services\AuditLogReader;
use LibreNMS\Plugins\WebSsh\WebSshServiceProvider;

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
                    || str_contains(strtolower((string) ($row['ssh_user'] ?? '')), $needle);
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
}
