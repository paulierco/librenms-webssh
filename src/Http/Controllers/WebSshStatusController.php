<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use LibreNMS\Plugins\WebSsh\Services\AccessGuard;
use LibreNMS\Plugins\WebSsh\Services\ProxyHealth;
use LibreNMS\Plugins\WebSsh\Services\WebSshPolicy;
use LibreNMS\Plugins\WebSsh\WebSshServiceProvider;

final class WebSshStatusController
{
    /** Explains why connections fail. Technical details are only returned to admins. */
    public function show(Request $request, ProxyHealth $health): JsonResponse
    {
        $user = $request->user();
        abort_unless(
            WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($user, 'connect'),
            403
        );

        $status = $health->check();
        if (! AccessGuard::isAdmin($user)) {
            return response()->json([
                'running' => $status['running'],
                'message' => $status['running']
                    ? 'The WebSSH proxy is running, but it did not accept the connection. Try again, or ask your LibreNMS administrator.'
                    : 'The WebSSH proxy is not running. Ask your LibreNMS administrator to start it.',
            ]);
        }

        $warning = '';
        if (! $status['running']) {
            $warning = 'The WebSSH proxy is not running, or LibreNMS cannot reach it. On the server, run: sudo journalctl -u librenms-webssh-proxy -n 30';
        } elseif (! $status['versions_match']) {
            $warning = 'The plugin is version '.($status['plugin_version'] ?: 'unknown')
                .', but the proxy is '.($status['proxy_version'] !== '' ? 'version '.$status['proxy_version'] : 'an older version')
                .'. Update both and restart the proxy. See "Upgrade" in docs/INSTALL.md.';
        }

        $flags = $status['running']
            ? $health->internalFlags()
            : [
                'strict_hostkey' => null,
                'record_transcripts' => null,
                'allow_legacy_crypto' => null,
                'allow_share_rw' => null,
            ];

        return response()->json($status + [
            'proxy_flags' => $flags,
            'warning' => $warning,
            'message' => $warning !== '' ? $warning
                : 'The WebSSH proxy is running, but it did not accept the connection. Check the WebSocket settings of your web server, WEBSSH_ALLOWED_ORIGIN, and that WEBSSH_SECRET is the same in both files. See docs/TROUBLESHOOTING.md.',
        ]);
    }
}
