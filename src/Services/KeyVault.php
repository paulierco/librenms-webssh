<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

use App\Models\User;
use App\Models\UserPref;
use InvalidArgumentException;
use RuntimeException;

/**
 * Per-user encrypted SSH private key vault stored in LibreNMS users_prefs.
 *
 * Keys are encrypted at rest with AES-256-GCM using a key derived from
 * WEBSSH_SECRET and bound to the owning user ID via AAD. Plaintext private keys
 * are never returned to the browser; when connecting, the key is sealed into a
 * single-use AES-256-GCM envelope bound to the ticket's jti for the proxy.
 */
final class KeyVault
{
    public const PREF_KEY = 'webssh.keys';
    public const MAX_KEYS = 10;
    public const MAX_KEY_BYTES = 16384;

    public static function validateKeyMaterial(string $name, string $privateKey): array
    {
        $cleanName = trim($name);
        if ($cleanName === '' || strlen($cleanName) > 64 || preg_match('/[\x00-\x1f\x7f]/', $cleanName)) {
            throw new InvalidArgumentException('Key name must be 1–64 printable characters.');
        }

        $cleanKey = str_replace("\r\n", "\n", trim($privateKey));
        if ($cleanKey === '' || strlen($cleanKey) > self::MAX_KEY_BYTES) {
            throw new InvalidArgumentException('SSH private key is empty or too large (max 16 KB).');
        }
        if (! preg_match('/\A-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----\n[\s\S]+\n-----END [A-Z0-9 ]*PRIVATE KEY-----\z/', $cleanKey)) {
            throw new InvalidArgumentException('Key must be a valid PEM or OpenSSH private key.');
        }

        $meta = self::inspectKey($cleanKey);

        return [
            'name' => $cleanName,
            'key' => $cleanKey,
            'encrypted' => $meta['encrypted'],
            'fingerprint' => $meta['fingerprint'],
        ];
    }

    /**
     * Parse OpenSSH (openssh-key-v1) or PEM private key to accurately detect passphrase
     * encryption and compute the real SHA256 public-key fingerprint (matching ssh-keygen -lf).
     *
     * @return array{encrypted:bool,fingerprint:string}
     */
    public static function inspectKey(string $cleanKey): array
    {
        $encrypted = str_contains($cleanKey, 'BEGIN ENCRYPTED PRIVATE KEY')
            || str_contains($cleanKey, 'Proc-Type: 4,ENCRYPTED');
        $fingerprint = 'sha256:'.substr(hash('sha256', $cleanKey), 0, 16);

        // OpenSSH new-format private key ("-----BEGIN OPENSSH PRIVATE KEY-----").
        if (str_contains($cleanKey, 'BEGIN OPENSSH PRIVATE KEY')) {
            $lines = array_filter(
                explode("\n", $cleanKey),
                static fn (string $l): bool => trim($l) !== '' && ! str_starts_with(trim($l), '-----')
            );
            $raw = base64_decode(implode('', $lines), true);
            $magic = "openssh-key-v1\0";
            if ($raw !== false && str_starts_with($raw, $magic)) {
                $off = strlen($magic);
                $readStr = static function (string $buf, int &$pos): ?string {
                    if ($pos + 4 > strlen($buf)) {
                        return null;
                    }
                    $u = unpack('Nlen', substr($buf, $pos, 4));
                    $len = is_array($u) ? (int) $u['len'] : -1;
                    $pos += 4;
                    if ($len < 0 || $pos + $len > strlen($buf)) {
                        return null;
                    }
                    $out = substr($buf, $pos, $len);
                    $pos += $len;

                    return $out;
                };
                $cipherName = $readStr($raw, $off);
                $kdfName = $readStr($raw, $off);
                $readStr($raw, $off); // kdfoptions
                if ($cipherName !== null) {
                    $encrypted = $cipherName !== 'none' || ($kdfName !== null && $kdfName !== 'none');
                }
                if ($off + 4 <= strlen($raw)) {
                    $cnt = unpack('Nnum', substr($raw, $off, 4));
                    $off += 4;
                    if (is_array($cnt) && (int) $cnt['num'] >= 1) {
                        $pubBlob = $readStr($raw, $off);
                        if ($pubBlob !== null && $pubBlob !== '') {
                            $fingerprint = 'SHA256:'.rtrim(base64_encode(hash('sha256', $pubBlob, true)), '=');
                        }
                    }
                }
            }
        }

        return [
            'encrypted' => $encrypted,
            'fingerprint' => $fingerprint,
        ];
    }

    /** Encrypt plaintext with AES-256-GCM using a purpose-derived 32-byte key + AAD. */
    public static function encryptBlob(string $plaintext, string $secret, string $purpose, string $aad): string
    {
        if (strlen($secret) < 32) {
            throw new RuntimeException('WEBSSH_SECRET must be at least 32 characters.');
        }
        $key = hash_hmac('sha256', $purpose, $secret, true);
        $iv = random_bytes(12);
        $tag = '';
        $ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $aad, 16);
        if ($ciphertext === false || strlen($tag) !== 16) {
            throw new RuntimeException('AES-256-GCM encryption failed.');
        }

        return self::b64u($iv).'.'.self::b64u($tag).'.'.self::b64u($ciphertext);
    }

    /** Decrypt an AES-256-GCM blob created by encryptBlob(). */
    public static function decryptBlob(string $blob, string $secret, string $purpose, string $aad): string
    {
        if (strlen($secret) < 32) {
            throw new RuntimeException('WEBSSH_SECRET must be at least 32 characters.');
        }
        $parts = explode('.', $blob, 3);
        if (count($parts) !== 3) {
            throw new RuntimeException('Malformed encrypted blob.');
        }
        $iv = self::b64uDecode($parts[0]);
        $tag = self::b64uDecode($parts[1]);
        $ciphertext = self::b64uDecode($parts[2]);
        if (strlen($iv) !== 12 || strlen($tag) !== 16 || $ciphertext === '') {
            throw new RuntimeException('Invalid encrypted blob.');
        }
        $key = hash_hmac('sha256', $purpose, $secret, true);
        $plain = openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $aad);
        if ($plain === false) {
            throw new RuntimeException('Decryption failed.');
        }

        return $plain;
    }

    /**
     * Resolve the encryption key used for at-rest saved SSH keys.
     * Uses WEBSSH_VAULT_KEY when configured (>=32 chars), falling back to WEBSSH_SECRET.
     */
    public static function vaultSecret(): string
    {
        $vaultKey = (string) config('webssh.vault_key', '');
        if (strlen($vaultKey) >= 32) {
            return $vaultKey;
        }

        return (string) config('webssh.secret', '');
    }

    /**
     * Seal a private key into a single-use envelope bound to a ticket's jti,
     * readable only by librenms-webssh-proxy (never by the browser).
     */
    public static function sealForProxy(string $privateKey, string $secret, string $jti): string
    {
        return self::encryptBlob($privateKey, $secret, 'webssh-sealed-key-v1', $jti);
    }

    /**
     * List metadata for a user's saved keys (never includes ciphertext or private key).
     *
     * @return list<array{id:string,name:string,fingerprint:string,encrypted:bool,created_at:string}>
     */
    public function listForUser(?User $user): array
    {
        if ($user === null || ! config('webssh.allow_saved_keys', true) || ! class_exists(UserPref::class)) {
            return [];
        }
        $stored = UserPref::getPref($user, self::PREF_KEY);
        if (! is_array($stored)) {
            return [];
        }
        $out = [];
        foreach ($stored as $item) {
            if (! is_array($item) || empty($item['id']) || empty($item['name']) || empty($item['blob'])) {
                continue;
            }
            $out[] = [
                'id' => (string) $item['id'],
                'name' => (string) $item['name'],
                'fingerprint' => (string) ($item['fingerprint'] ?? ''),
                'encrypted' => ! empty($item['encrypted']),
                'created_at' => (string) ($item['created_at'] ?? ''),
            ];
        }

        return array_slice($out, 0, self::MAX_KEYS);
    }

    /**
     * Encrypt and save a new SSH private key for the user.
     *
     * @return array{id:string,name:string,fingerprint:string,encrypted:bool,created_at:string}
     */
    public function store(User $user, string $name, string $privateKey): array
    {
        if (! config('webssh.allow_saved_keys', true)) {
            throw new InvalidArgumentException('Saved SSH keys are disabled by the administrator.');
        }
        $valid = self::validateKeyMaterial($name, $privateKey);
        $stored = UserPref::getPref($user, self::PREF_KEY);
        $list = is_array($stored) ? array_values($stored) : [];
        if (count($list) >= self::MAX_KEYS) {
            throw new InvalidArgumentException('Maximum of '.self::MAX_KEYS.' saved SSH keys reached.');
        }

        $id = bin2hex(random_bytes(8));
        $uid = (string) ($user->user_id ?? $user->id ?? 0);
        $secret = self::vaultSecret();
        $blob = self::encryptBlob($valid['key'], $secret, 'webssh-key-vault-v1', 'uid:'.$uid.':key:'.$id);
        $createdAt = gmdate('Y-m-d H:i').' UTC';

        $list[] = [
            'id' => $id,
            'name' => $valid['name'],
            'fingerprint' => $valid['fingerprint'],
            'encrypted' => $valid['encrypted'],
            'created_at' => $createdAt,
            'blob' => $blob,
        ];
        UserPref::setPref($user, self::PREF_KEY, $list);

        return [
            'id' => $id,
            'name' => $valid['name'],
            'fingerprint' => $valid['fingerprint'],
            'encrypted' => $valid['encrypted'],
            'created_at' => $createdAt,
        ];
    }

    /** Decrypt a user's saved key by ID (strictly bound to that user's ID). Re-encrypts transparently onto current vaultSecret() after secret rotation. */
    public function retrievePlaintext(User $user, string $id): ?string
    {
        if (! config('webssh.allow_saved_keys', true) || ! preg_match('/\A[a-f0-9]{12,24}\z/', $id)) {
            return null;
        }
        $stored = UserPref::getPref($user, self::PREF_KEY);
        if (! is_array($stored)) {
            return null;
        }
        $uid = (string) ($user->user_id ?? $user->id ?? 0);
        $currentSecret = self::vaultSecret();
        $candidates = array_values(array_unique(array_filter([
            $currentSecret,
            (string) config('webssh.secret', ''),
            (string) config('webssh.secret_previous', ''),
        ], static fn (string $s): bool => strlen($s) >= 32)));
        $aad = 'uid:'.$uid.':key:'.$id;
        foreach ($stored as $idx => $item) {
            if (is_array($item) && ($item['id'] ?? '') === $id && is_string($item['blob'] ?? null)) {
                $lastErr = null;
                foreach ($candidates as $secret) {
                    try {
                        $plain = self::decryptBlob($item['blob'], $secret, 'webssh-key-vault-v1', $aad);
                        if ($secret !== $currentSecret && strlen($currentSecret) >= 32) {
                            $stored[$idx]['blob'] = self::encryptBlob($plain, $currentSecret, 'webssh-key-vault-v1', $aad);
                            UserPref::setPref($user, self::PREF_KEY, array_values($stored));
                        }

                        return $plain;
                    } catch (RuntimeException $e) {
                        $lastErr = $e;
                    }
                }
                throw new RuntimeException('Saved SSH key could not be decrypted (WEBSSH_VAULT_KEY or WEBSSH_SECRET may have changed). Re-save the key in My Settings.', 0, $lastErr);
            }
        }

        return null;
    }

    /**
     * Re-encrypt all saved SSH keys for a single user onto the current vaultSecret().
     *
     * @return array{rekeyed:int,already_current:int,failed:int}
     */
    public function rekeyUser(User $user): array
    {
        $stored = UserPref::getPref($user, self::PREF_KEY);
        if (! is_array($stored) || $stored === []) {
            return ['rekeyed' => 0, 'already_current' => 0, 'failed' => 0];
        }
        $currentSecret = self::vaultSecret();
        if (strlen($currentSecret) < 32) {
            throw new RuntimeException('WEBSSH_VAULT_KEY or WEBSSH_SECRET must be at least 32 characters to re-encrypt saved keys.');
        }
        $fallbacks = array_values(array_unique(array_filter([
            (string) config('webssh.secret', ''),
            (string) config('webssh.secret_previous', ''),
        ], static fn (string $s): bool => strlen($s) >= 32 && $s !== $currentSecret)));

        $uid = (string) ($user->user_id ?? $user->id ?? 0);
        $rekeyed = 0;
        $alreadyCurrent = 0;
        $failed = 0;
        $changed = false;

        foreach ($stored as $idx => $item) {
            if (! is_array($item) || empty($item['id']) || ! is_string($item['blob'] ?? null)) {
                continue;
            }
            $aad = 'uid:'.$uid.':key:'.(string) $item['id'];
            try {
                self::decryptBlob($item['blob'], $currentSecret, 'webssh-key-vault-v1', $aad);
                $alreadyCurrent++;
                continue;
            } catch (RuntimeException) {
            }

            $recovered = null;
            foreach ($fallbacks as $sec) {
                try {
                    $recovered = self::decryptBlob($item['blob'], $sec, 'webssh-key-vault-v1', $aad);
                    break;
                } catch (RuntimeException) {
                }
            }
            if ($recovered !== null) {
                $stored[$idx]['blob'] = self::encryptBlob($recovered, $currentSecret, 'webssh-key-vault-v1', $aad);
                $rekeyed++;
                $changed = true;
            } else {
                $failed++;
            }
        }

        if ($changed) {
            UserPref::setPref($user, self::PREF_KEY, array_values($stored));
        }

        return [
            'rekeyed' => $rekeyed,
            'already_current' => $alreadyCurrent,
            'failed' => $failed,
        ];
    }

    public function delete(User $user, string $id): bool
    {
        $stored = UserPref::getPref($user, self::PREF_KEY);
        if (! is_array($stored)) {
            return false;
        }
        $filtered = array_values(array_filter($stored, static fn ($item): bool => is_array($item) && ($item['id'] ?? '') !== $id));
        if (count($filtered) === count($stored)) {
            return false;
        }
        UserPref::setPref($user, self::PREF_KEY, $filtered);

        return true;
    }

    private static function b64u(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }

    private static function b64uDecode(string $encoded): string
    {
        $padded = strtr($encoded, '-_', '+/');
        $mod = strlen($padded) % 4;
        if ($mod !== 0) {
            $padded .= str_repeat('=', 4 - $mod);
        }
        $out = base64_decode($padded, true);

        return $out === false ? '' : $out;
    }
}
