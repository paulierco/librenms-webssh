<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

use Illuminate\Support\Facades\Http;
use Throwable;

/** Checks that the proxy service answers and runs the same version as the plugin. */
final class ProxyHealth
{
    public function __construct(private readonly ?string $pluginVersion = null) {}

    /**
     * @return array{running: bool, plugin_version: string, proxy_version: string, versions_match: bool}
     */
    public function check(): array
    {
        $pluginVersion = $this->pluginVersion ?? self::installedVersion();
        $running = false;
        $proxyVersion = '';
        try {
            $url = (string) config('webssh.proxy_internal_url', 'http://127.0.0.1:8765');
            $resp = Http::timeout(2)->get($url.'/healthz');
            $running = $resp->ok() && $resp->json('ok') === true;
            // Proxies older than 0.30.3 do not report a version.
            $version = $running ? $resp->json('version') : null;
            if (is_string($version) && preg_match('/^\d+\.\d+\.\d+[0-9A-Za-z.+-]{0,20}$/', $version) === 1) {
                $proxyVersion = $version;
            }
        } catch (Throwable) {
            $running = false;
        }

        return [
            'running' => $running,
            'plugin_version' => $pluginVersion,
            'proxy_version' => $proxyVersion,
            'versions_match' => $running && $pluginVersion !== '' && $proxyVersion === $pluginVersion,
        ];
    }

    /** The proxy files shipped with the plugin always carry the plugin's version. */
    public static function installedVersion(): string
    {
        $json = json_decode((string) @file_get_contents(dirname(__DIR__, 2).'/proxy/package.json'), true);

        return is_array($json) && is_string($json['version'] ?? null) ? $json['version'] : '';
    }
}
