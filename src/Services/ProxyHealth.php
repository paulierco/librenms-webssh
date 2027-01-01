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

    /**
     * Fetch non-secret runtime flags from the proxy's internal status endpoint (admin-only).
     * Returns null for any field the proxy did not report (offline or older version).
     *
     * @return array{strict_hostkey: ?bool, record_transcripts: ?bool, allow_legacy_crypto: ?bool, allow_share_rw: ?bool}
     */
    public function internalFlags(): array
    {
        $unknown = [
            'strict_hostkey' => null,
            'record_transcripts' => null,
            'allow_legacy_crypto' => null,
            'allow_share_rw' => null,
        ];
        try {
            $url = (string) config('webssh.proxy_internal_url', 'http://127.0.0.1:8765');
            $token = TicketSigner::internalToken();
            if (strlen($token) < 32) {
                return $unknown;
            }
            $resp = Http::timeout(2)
                ->withHeaders(['X-WebSSH-Internal-Token' => $token])
                ->get($url.'/internal/status');
            if (! $resp->ok()) {
                return $unknown;
            }
            $data = $resp->json();
            if (! is_array($data)) {
                return $unknown;
            }

            return [
                'strict_hostkey' => is_bool($data['strict_hostkey'] ?? null) ? $data['strict_hostkey'] : null,
                'record_transcripts' => is_bool($data['record_transcripts'] ?? null) ? $data['record_transcripts'] : null,
                'allow_legacy_crypto' => is_bool($data['allow_legacy_crypto'] ?? null) ? $data['allow_legacy_crypto'] : null,
                'allow_share_rw' => is_bool($data['allow_share_rw'] ?? null) ? $data['allow_share_rw'] : null,
            ];
        } catch (Throwable) {
            return $unknown;
        }
    }

    /** The proxy files shipped with the plugin always carry the plugin's version. */
    public static function installedVersion(): string
    {
        $json = json_decode((string) @file_get_contents(dirname(__DIR__, 2).'/proxy/package.json'), true);

        return is_array($json) && is_string($json['version'] ?? null) ? $json['version'] : '';
    }
}
