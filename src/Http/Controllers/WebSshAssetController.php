<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Http\Controllers;

use Illuminate\Http\Response;

/**
 * Serves locally bundled xterm.js and shared WebSSH static assets without requiring
 * vendor:publish or any external CDN. Strictly allowlisted.
 */
final class WebSshAssetController
{
    private const FILES = [
        'xterm.min.js' => 'application/javascript; charset=UTF-8',
        'xterm-addon-fit.min.js' => 'application/javascript; charset=UTF-8',
        'xterm-addon-search.min.js' => 'application/javascript; charset=UTF-8',
        'xterm.css' => 'text/css; charset=UTF-8',
        'webssh-common.js' => 'application/javascript; charset=UTF-8',
        'webssh-core.js' => 'application/javascript; charset=UTF-8',
        'webssh-terminal.js' => 'application/javascript; charset=UTF-8',
        'webssh-workspace-ui.js' => 'application/javascript; charset=UTF-8',
        'webssh-history.js' => 'application/javascript; charset=UTF-8',
        'webssh-bulk-ui.js' => 'application/javascript; charset=UTF-8',
        'webssh-icon.svg' => 'image/svg+xml; charset=UTF-8',
        'webssh-icon-192.png' => 'image/png',
        'webssh-icon-512.png' => 'image/png',
    ];

    public function __invoke(string $file): Response
    {
        abort_unless(isset(self::FILES[$file]), 404);
        $path = dirname(__DIR__, 3).'/resources/assets/'.$file;
        abort_unless(is_file($path) && is_readable($path), 404);

        return response((string) file_get_contents($path), 200, [
            'Content-Type' => self::FILES[$file],
            'Cache-Control' => 'public, max-age=604800, immutable',
            'X-Content-Type-Options' => 'nosniff',
        ]);
    }
}
