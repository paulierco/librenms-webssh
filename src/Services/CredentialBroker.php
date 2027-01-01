<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use LibreNMS\Plugins\WebSsh\Contracts\CredentialProvider;
use RuntimeException;
use Throwable;

/**
 * Pluggable server-side credential broker (Issue #10).
 * Supports: none, librenms (WEBSSH_CREDENTIAL_MAP), vault (HashiCorp KV v2), and http (generic CyberArk/Passbolt/PAM).
 */
final class CredentialBroker implements CredentialProvider
{
    public static function activeProvider(): string
    {
        $p = strtolower(trim((string) config('webssh.credential_provider', 'none')));

        return in_array($p, ['none', 'librenms', 'vault', 'http'], true) ? $p : 'none';
    }

    public static function isEnabled(): bool
    {
        return self::activeProvider() !== 'none';
    }

    /** @return null|array{ref:string,username:string,password:string,private_key:string} */
    public function resolve(object $device, ?object $user): ?array
    {
        return match (self::activeProvider()) {
            'librenms' => $this->resolveFromMap($device),
            'vault' => $this->resolveFromVault($device),
            'http' => $this->resolveFromHttp($device, $user),
            default => null,
        };
    }

    /** @return null|array{ref:string,username:string,password:string,private_key:string} */
    private function resolveFromMap(object $device): ?array
    {
        $raw = trim((string) config('webssh.credential_map', ''));
        if ($raw === '') {
            return null;
        }
        $map = json_decode($raw, true);
        if (! is_array($map)) {
            return null;
        }
        $candidates = [];
        $devId = (string) ($device->device_id ?? '');
        if ($devId !== '') {
            $candidates[] = $devId;
            $candidates[] = 'device:'.$devId;
        }
        $os = strtolower(trim((string) ($device->os ?? '')));
        if ($os !== '') {
            $candidates[] = 'os:'.$os;
        }
        $candidates[] = '*';

        foreach ($candidates as $k) {
            if (! isset($map[$k]) || ! is_array($map[$k])) {
                continue;
            }
            $row = $map[$k];

            return [
                'ref' => (string) ($row['ref'] ?? ('librenms:'.$k)),
                'username' => (string) ($row['username'] ?? ''),
                'password' => (string) ($row['password'] ?? ''),
                'private_key' => (string) ($row['private_key'] ?? ''),
            ];
        }

        return null;
    }

    /** @return null|array{ref:string,username:string,password:string,private_key:string} */
    private function resolveFromVault(object $device): ?array
    {
        $addr = rtrim((string) config('webssh.vault_addr', ''), '/');
        $token = (string) config('webssh.vault_token', '');
        $mount = trim((string) config('webssh.vault_mount', 'secret'), '/');
        $prefix = trim((string) config('webssh.vault_prefix', 'librenms/webssh'), '/');
        $hostKey = preg_replace('/[^a-zA-Z0-9._-]/', '_', (string) ($device->hostname ?? $device->device_id ?? ''));
        if ($addr === '' || $token === '' || $hostKey === '') {
            return null;
        }
        $path = $prefix.'/'.$hostKey;
        $url = $addr.'/v1/'.$mount.'/data/'.$path;
        try {
            $resp = Http::timeout(4)->withHeaders(['X-Vault-Token' => $token])->get($url);
        } catch (Throwable $e) {
            $this->logError('vault', null, $e->getMessage());
            throw new RuntimeException('Credential provider (vault) could not be reached.');
        }
        if ($resp->status() === 404) {
            return null;
        }
        if (! $resp->ok()) {
            $this->logError('vault', $resp->status(), 'unexpected HTTP status');
            throw new RuntimeException('Credential provider (vault) returned HTTP '.$resp->status().'.');
        }
        $data = $resp->json('data.data');
        if (! is_array($data)) {
            return null;
        }

        return [
            'ref' => 'vault:'.$mount.'/'.$path,
            'username' => (string) ($data['username'] ?? ''),
            'password' => (string) ($data['password'] ?? ''),
            'private_key' => (string) ($data['private_key'] ?? ''),
        ];
    }

    /** @return null|array{ref:string,username:string,password:string,private_key:string} */
    private function resolveFromHttp(object $device, ?object $user): ?array
    {
        $url = trim((string) config('webssh.broker_url', ''));
        $token = (string) config('webssh.broker_token', '');
        if ($url === '') {
            return null;
        }
        try {
            $headers = ['Accept' => 'application/json'];
            if ($token !== '') {
                $headers['Authorization'] = 'Bearer '.$token;
            }
            $resp = Http::timeout(4)->withHeaders($headers)->post($url, [
                'device_id' => (int) ($device->device_id ?? 0),
                'hostname' => (string) ($device->hostname ?? ''),
                'os' => (string) ($device->os ?? ''),
                'user' => (string) ($user?->username ?? ''),
            ]);
        } catch (Throwable $e) {
            $this->logError('http', null, $e->getMessage());
            throw new RuntimeException('Credential provider (http) could not be reached.');
        }
        if ($resp->status() === 404) {
            return null;
        }
        if (! $resp->ok()) {
            $this->logError('http', $resp->status(), 'unexpected HTTP status');
            throw new RuntimeException('Credential provider (http) returned HTTP '.$resp->status().'.');
        }
        $data = $resp->json();
        if (! is_array($data)) {
            return null;
        }

        return [
            'ref' => (string) ($data['ref'] ?? ('broker:'.($device->hostname ?? 'device'))),
            'username' => (string) ($data['username'] ?? ''),
            'password' => (string) ($data['password'] ?? ''),
            'private_key' => (string) ($data['private_key'] ?? ''),
        ];
    }

    /** Log provider errors for admins without ever logging response bodies or tokens. */
    private function logError(string $provider, ?int $status, string $reason): void
    {
        try {
            if (class_exists(Log::class)) {
                Log::warning('[WebSSH] Credential provider error.', [
                    'provider' => $provider,
                    'status' => $status,
                    'error' => $reason,
                ]);
            }
        } catch (Throwable) {
        }
    }
}
