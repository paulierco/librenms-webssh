<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

use Illuminate\Support\Facades\Log;
use RuntimeException;

/**
 * Admin-configurable policy controlling whether recordings (.log/.cast) and
 * diagnostic snapshots hide known secrets with [REDACTED].
 *
 * Priority order:
 *  1. Saved setting file (if it exists and is valid)
 *  2. WEBSSH_REDACT_SECRETS (config 'webssh.redact_secrets')
 *  3. On (true)
 *
 * If the saved file exists but cannot be read or contains invalid JSON/schema,
 * this class fails closed (returns true) and logs an error.
 */
final class RedactionPolicy
{
    public const STORAGE_ERROR_MESSAGE = 'The recordings setting file cannot be read. Secrets stay hidden until an admin saves it again.';

    private string $filePath;

    public function __construct(?string $filePath = null)
    {
        if ($filePath !== null && $filePath !== '') {
            $this->filePath = $filePath;
        } else {
            $cfg = function_exists('config') ? (string) config('webssh.redaction_policy_file', '') : '';
            if ($cfg !== '') {
                $this->filePath = $cfg;
            } elseif (function_exists('storage_path')) {
                $this->filePath = storage_path('app/webssh-redaction-policy.json');
            } else {
                $this->filePath = rtrim(sys_get_temp_dir(), '/').'/librenms-webssh-redaction-policy.json';
            }
        }
    }

    public function shouldRedact(): bool
    {
        return $this->get()['redact_secrets'];
    }

    /**
     * @return array{redact_secrets:bool,updated_by:?string,updated_at:?string,storage_error:bool,source:string}
     */
    public function get(): array
    {
        if (! is_file($this->filePath)) {
            $envDefault = function_exists('config') ? (bool) config('webssh.redact_secrets', true) : true;

            return [
                'redact_secrets' => $envDefault,
                'updated_by' => null,
                'updated_at' => null,
                'storage_error' => false,
                'source' => 'env',
            ];
        }

        $raw = @file_get_contents($this->filePath);
        if ($raw === false) {
            self::logError('WebSSH redaction policy file could not be read; failing closed (hiding secrets).', ['path' => $this->filePath]);

            return self::failClosed();
        }

        $decoded = json_decode($raw, true);
        if (json_last_error() !== JSON_ERROR_NONE || ! is_array($decoded) || ! array_key_exists('redact_secrets', $decoded) || ! is_bool($decoded['redact_secrets'])) {
            self::logError('WebSSH redaction policy file is invalid; failing closed (hiding secrets).', ['path' => $this->filePath]);

            return self::failClosed();
        }

        $updatedBy = isset($decoded['updated_by']) && is_string($decoded['updated_by']) && trim($decoded['updated_by']) !== ''
            ? TextLimit::bytes(trim($decoded['updated_by']), 128)
            : null;
        $updatedAt = isset($decoded['updated_at']) && is_string($decoded['updated_at']) && trim($decoded['updated_at']) !== ''
            ? TextLimit::bytes(trim($decoded['updated_at']), 64)
            : null;

        return [
            'redact_secrets' => $decoded['redact_secrets'],
            'updated_by' => $updatedBy,
            'updated_at' => $updatedAt,
            'storage_error' => false,
            'source' => 'saved',
        ];
    }

    /**
     * Atomically persist the redaction setting. Encodes with JSON_THROW_ON_ERROR
     * before touching the file, writes a 0640 temp file with LOCK_EX, and renames it.
     *
     * @return array{redact_secrets:bool,updated_by:?string,updated_at:?string,storage_error:bool,source:string}
     */
    public function save(bool $redactSecrets, ?object $user = null): array
    {
        $updatedBy = $user !== null && isset($user->username) && is_string($user->username) && trim($user->username) !== ''
            ? TextLimit::bytes(trim($user->username), 128)
            : 'admin';
        $updatedAt = gmdate('c');

        $payload = [
            'redact_secrets' => $redactSecrets,
            'updated_by' => $updatedBy,
            'updated_at' => $updatedAt,
        ];
        $json = json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);

        $dir = dirname($this->filePath);
        if (! is_dir($dir) && ! @mkdir($dir, 0750, true) && ! is_dir($dir)) {
            throw new RuntimeException('Failed to create directory for recordings setting.');
        }

        $tmp = $this->filePath.'.'.bin2hex(random_bytes(4)).'.tmp';
        if (@file_put_contents($tmp, $json, LOCK_EX) === false) {
            @unlink($tmp);
            throw new RuntimeException('Failed to save recordings setting.');
        }
        @chmod($tmp, 0640);
        if (! @rename($tmp, $this->filePath)) {
            @unlink($tmp);
            throw new RuntimeException('Failed to save recordings setting.');
        }

        return [
            'redact_secrets' => $redactSecrets,
            'updated_by' => $updatedBy,
            'updated_at' => $updatedAt,
            'storage_error' => false,
            'source' => 'saved',
        ];
    }

    /** @return array{redact_secrets:bool,updated_by:?string,updated_at:?string,storage_error:bool,source:string} */
    private static function failClosed(): array
    {
        return [
            'redact_secrets' => true,
            'updated_by' => null,
            'updated_at' => null,
            'storage_error' => true,
            'source' => 'error',
        ];
    }

    /** @param array<string, mixed> $context */
    private static function logError(string $message, array $context = []): void
    {
        if (class_exists(Log::class)) {
            Log::error($message, $context);
        }
    }
}
