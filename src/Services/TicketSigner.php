<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

use InvalidArgumentException;

/**
 * Mints short-lived HMAC-SHA256 signed tickets verified by librenms-webssh-proxy.
 * Format: base64url(jsonPayload).base64url(hmacSha256)
 */
final class TicketSigner
{
    /**
     * @param array<string, mixed> $claims
     * @return array{ticket:string,expires_at:int,jti:string}
     */
    public static function issue(array $claims, string $secret, int $ttlSeconds = 30, ?int $now = null, ?int $maxExpiresAt = null): array
    {
        if (strlen($secret) < 32) {
            throw new InvalidArgumentException('WEBSSH_SECRET must be at least 32 characters');
        }
        if (! TargetResolver::validHost($claims['host'])) {
            throw new InvalidArgumentException('Invalid target host');
        }
        if ($claims['port'] < 1 || $claims['port'] > 65535) {
            throw new InvalidArgumentException('Invalid target port');
        }

        $now ??= time();
        $ttl = max(10, min(120, $ttlSeconds));
        $exp = $now + $ttl;
        if ($maxExpiresAt !== null) {
            $exp = min($exp, $maxExpiresAt);
            if ($exp <= $now) {
                throw new InvalidArgumentException('Approval or grant window has expired');
            }
        }

        $payload = [
            'typ' => 'ssh',
            'jti' => bin2hex(random_bytes(16)),
            'uid' => (int) $claims['uid'],
            'user' => TextLimit::bytes(trim($claims['user']), 128),
            'device_id' => (int) $claims['device_id'],
            'hostname' => TextLimit::bytes(trim($claims['hostname']), 255),
            'host' => trim($claims['host']),
            'port' => (int) $claims['port'],
            'legacy' => (bool) $claims['legacy'],
            'iat' => $now,
            'exp' => $exp,
        ];
        if (! empty($claims['jump']) && is_array($claims['jump'])) {
            $jHost = trim((string) ($claims['jump']['host'] ?? ''));
            $jPort = (int) ($claims['jump']['port'] ?? 22);
            if (! TargetResolver::validHost($jHost) || $jPort < 1 || $jPort > 65535) {
                throw new InvalidArgumentException('Invalid jump host');
            }
            $jClaim = ['host' => $jHost, 'port' => $jPort];
            $jScope = strtolower(trim((string) ($claims['jump']['scope'] ?? '')));
            if ($jScope === 'global' || $jScope === 'user') {
                $jClaim['scope'] = $jScope;
            }
            $jDisplay = trim((string) ($claims['jump']['display_host'] ?? ''));
            if ($jDisplay !== '' && TargetResolver::validHost($jDisplay)) {
                $jClaim['display_host'] = $jDisplay;
            }
            $payload['jump'] = $jClaim;
        }

        if (isset($claims['reason']) && is_string($claims['reason'])) {
            $r = trim((string) preg_replace('/[\x00-\x1f\x7f]/', '', $claims['reason']));
            if ($r !== '') {
                $payload['reason'] = TextLimit::bytes($r, 120);
            }
        }

        if (array_key_exists('redact', $claims)) {
            $payload['redact'] = is_bool($claims['redact']) ? $claims['redact'] : true;
        }

        if (! empty($claims['allow_trust_new_hostkey'])) {
            $payload['allow_trust_new_hostkey'] = true;
        }
        if (! empty($claims['ad_hoc'])) {
            $payload['ad_hoc'] = true;
        }
        if (isset($claims['init_command']) && is_string($claims['init_command'])) {
            $ic = trim((string) preg_replace('/[\x00-\x1f\x7f]/', '', $claims['init_command']));
            if ($ic !== '') {
                $payload['init_command'] = TextLimit::bytes($ic, 128);
            }
        }
        if (isset($claims['abilities']) && is_array($claims['abilities'])) {
            $payload['abilities'] = [
                'sftp' => ! empty($claims['abilities']['sftp']),
                'share_ro' => ! empty($claims['abilities']['share_ro']),
                'share_rw' => ! empty($claims['abilities']['share_rw']),
                'trust_hostkey' => ! empty($claims['abilities']['trust_hostkey']),
            ];
        }
        if (isset($claims['cmd_policy']) && is_array($claims['cmd_policy'])) {
            $pol = ['role' => TextLimit::bytes(trim((string) ($claims['cmd_policy']['role'] ?? '')), 64)];
            if (isset($claims['cmd_policy']['allow']) && is_string($claims['cmd_policy']['allow']) && $claims['cmd_policy']['allow'] !== '') {
                if (strlen($claims['cmd_policy']['allow']) > 256) {
                    throw new InvalidArgumentException('Command policy allow pattern exceeds 256 bytes.');
                }
                $pol['allow'] = $claims['cmd_policy']['allow'];
            }
            if (isset($claims['cmd_policy']['deny']) && is_string($claims['cmd_policy']['deny']) && $claims['cmd_policy']['deny'] !== '') {
                if (strlen($claims['cmd_policy']['deny']) > 256) {
                    throw new InvalidArgumentException('Command policy deny pattern exceeds 256 bytes.');
                }
                $pol['deny'] = $claims['cmd_policy']['deny'];
            }
            if (isset($pol['allow']) || isset($pol['deny'])) {
                $payload['cmd_policy'] = $pol;
            }
        }
        if (isset($claims['cred_ref']) && is_string($claims['cred_ref']) && trim($claims['cred_ref']) !== '') {
            $payload['cred_ref'] = TextLimit::bytes(trim($claims['cred_ref']), 128);
        }
        if (! empty($claims['brokered'])) {
            $payload['brokered'] = true;
        }
        if (isset($claims['broker_username']) && is_string($claims['broker_username'])) {
            $bu = trim((string) preg_replace('/[\x00-\x1f\x7f]/', '', $claims['broker_username']));
            if ($bu !== '') {
                $payload['broker_username'] = TextLimit::bytes($bu, 128);
            }
        }
        if (! empty($claims['break_glass'])) {
            $payload['break_glass'] = true;
        }
        if (isset($claims['approval_id']) && is_string($claims['approval_id'])) {
            $aid = trim($claims['approval_id']);
            if (preg_match('/\A[a-f0-9]{16,64}\z/i', $aid) === 1) {
                $payload['approval_id'] = $aid;
            }
        }
        if (isset($claims['approver']) && is_string($claims['approver'])) {
            $ap = trim((string) preg_replace('/[\x00-\x1f\x7f]/', '', $claims['approver']));
            if ($ap !== '') {
                $payload['approver'] = TextLimit::bytes($ap, 128);
            }
        }

        $encoded = self::base64UrlEncode((string) json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
        $sig = self::base64UrlEncode(hash_hmac('sha256', $encoded, $secret, true));

        return [
            'ticket' => $encoded.'.'.$sig,
            'expires_at' => $exp,
            'jti' => $payload['jti'],
        ];
    }

    /**
     * Mint a short-lived, single-use admin read-only watch ticket for an active session.
     *
     * @return array{ticket:string,expires_at:int,jti:string}
     */
    public static function issueWatchTicket(
        int $uid,
        string $user,
        string $watchSessionId,
        string $secret,
        int $ttlSeconds = 30,
        ?int $now = null
    ): array {
        if (strlen($secret) < 32) {
            throw new InvalidArgumentException('WEBSSH_SECRET must be at least 32 characters');
        }
        if (! preg_match('/\A[a-f0-9-]{16,64}\z/i', $watchSessionId)) {
            throw new InvalidArgumentException('Invalid watch session id');
        }
        $now ??= time();
        $exp = $now + max(10, min(120, $ttlSeconds));
        $payload = [
            'typ' => 'watch',
            'mode' => 'watch',
            'jti' => bin2hex(random_bytes(16)),
            'uid' => $uid,
            'user' => TextLimit::bytes(trim($user), 128),
            'watch_session_id' => $watchSessionId,
            'iat' => $now,
            'exp' => $exp,
        ];
        $encoded = self::base64UrlEncode((string) json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
        $sig = self::base64UrlEncode(hash_hmac('sha256', $encoded, $secret, true));

        return [
            'ticket' => $encoded.'.'.$sig,
            'expires_at' => $exp,
            'jti' => $payload['jti'],
        ];
    }

    /**
     * Mint a time-limited HMAC share invite token (owner-created) for collaborative session sharing.
     *
     * @return array{token:string,expires_at:int}
     */
    public static function issueShareInvite(
        int $ownerUid,
        string $ownerUser,
        string $sessionId,
        int $deviceId,
        string $hostname,
        string $access,
        string $secret,
        int $ttlSeconds = 1800,
        ?int $now = null
    ): array {
        if (strlen($secret) < 32) {
            throw new InvalidArgumentException('WEBSSH_SECRET must be at least 32 characters');
        }
        if (! preg_match('/\A[a-f0-9-]{16,64}\z/i', $sessionId)) {
            throw new InvalidArgumentException('Invalid session id');
        }
        $mode = $access === 'rw' ? 'rw' : 'ro';
        $now ??= time();
        $exp = $now + max(60, min(7200, $ttlSeconds));
        $payload = [
            'typ' => 'share_invite',
            'mode' => 'share_invite',
            'jti' => bin2hex(random_bytes(12)),
            'owner_uid' => $ownerUid,
            'owner_user' => TextLimit::bytes(trim($ownerUser), 128),
            'session_id' => $sessionId,
            'device_id' => $deviceId,
            'hostname' => TextLimit::bytes(trim($hostname), 255),
            'access' => $mode,
            'iat' => $now,
            'exp' => $exp,
        ];
        $encoded = self::base64UrlEncode((string) json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
        $sig = self::base64UrlEncode(hash_hmac('sha256', $encoded, $secret, true));

        return [
            'token' => $encoded.'.'.$sig,
            'expires_at' => $exp,
        ];
    }

    /**
     * Mint a short-lived single-use collaborative join WebSocket ticket (requires live owner approval).
     *
     * @param null|array{role?:string,allow?:string,deny?:string,invalid?:bool,error?:string} $cmdPolicy
     * @return array{ticket:string,expires_at:int,jti:string}
     */
    public static function issueCollabTicket(
        int $uid,
        string $user,
        string $sessionId,
        string $access,
        string $secret,
        int $ttlSeconds = 30,
        ?int $now = null,
        int $inviteIat = 0,
        ?array $cmdPolicy = null
    ): array {
        if (strlen($secret) < 32) {
            throw new InvalidArgumentException('WEBSSH_SECRET must be at least 32 characters');
        }
        if (! preg_match('/\A[a-f0-9-]{16,64}\z/i', $sessionId)) {
            throw new InvalidArgumentException('Invalid collab session id');
        }
        if (is_array($cmdPolicy) && ! empty($cmdPolicy['invalid'])) {
            throw new InvalidArgumentException((string) ($cmdPolicy['error'] ?? 'Invalid command policy'));
        }
        $mode = $access === 'rw' ? 'rw' : 'ro';
        $now ??= time();
        $exp = $now + max(10, min(120, $ttlSeconds));
        $payload = [
            'typ' => 'collab',
            'mode' => 'collab',
            'jti' => bin2hex(random_bytes(16)),
            'uid' => $uid,
            'user' => TextLimit::bytes(trim($user), 128),
            'collab_session_id' => $sessionId,
            'access' => $mode,
            'invite_iat' => $inviteIat > 0 ? $inviteIat : $now,
            'iat' => $now,
            'exp' => $exp,
        ];
        if (is_array($cmdPolicy)) {
            $pol = ['role' => TextLimit::bytes(trim((string) ($cmdPolicy['role'] ?? '')), 64)];
            if (isset($cmdPolicy['allow']) && $cmdPolicy['allow'] !== '') {
                if (strlen($cmdPolicy['allow']) > 256) {
                    throw new InvalidArgumentException('Command policy allow pattern exceeds 256 bytes.');
                }
                $pol['allow'] = $cmdPolicy['allow'];
            }
            if (isset($cmdPolicy['deny']) && $cmdPolicy['deny'] !== '') {
                if (strlen($cmdPolicy['deny']) > 256) {
                    throw new InvalidArgumentException('Command policy deny pattern exceeds 256 bytes.');
                }
                $pol['deny'] = $cmdPolicy['deny'];
            }
            if (isset($pol['allow']) || isset($pol['deny'])) {
                $payload['cmd_policy'] = $pol;
            }
        }
        $encoded = self::base64UrlEncode((string) json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
        $sig = self::base64UrlEncode(hash_hmac('sha256', $encoded, $secret, true));

        return [
            'ticket' => $encoded.'.'.$sig,
            'expires_at' => $exp,
            'jti' => $payload['jti'],
        ];
    }

    /**
     * Resolve the internal HTTP API token shared with librenms-webssh-proxy (/internal/*, /metrics).
     * Uses WEBSSH_INTERNAL_TOKEN when configured (>=32 chars), falling back to WEBSSH_SECRET.
     */
    public static function internalToken(): string
    {
        $tok = (string) config('webssh.internal_token', '');
        if (strlen($tok) >= 32) {
            return $tok;
        }

        return (string) config('webssh.secret', '');
    }

    /**
     * Verify a ticket (used in unit tests, share invite validation, and diagnostics).
     * Accepts optional previousSecret for zero-downtime secret rotation (Issue #2).
     *
     * @return array<string,mixed>
     */
    public static function verify(string $token, string $secret, ?int $now = null, ?string $expectedTyp = null, string $previousSecret = ''): array
    {
        $parts = explode('.', $token, 2);
        if (count($parts) !== 2 || $parts[0] === '' || $parts[1] === '') {
            throw new InvalidArgumentException('Malformed ticket');
        }
        [$encoded, $sig] = $parts;
        $expected = self::base64UrlEncode(hash_hmac('sha256', $encoded, $secret, true));
        $sigOk = hash_equals($expected, $sig);
        if (! $sigOk && strlen($previousSecret) >= 32 && $previousSecret !== $secret) {
            $prevExpected = self::base64UrlEncode(hash_hmac('sha256', $encoded, $previousSecret, true));
            $sigOk = hash_equals($prevExpected, $sig);
        }
        if (! $sigOk) {
            throw new InvalidArgumentException('Invalid ticket signature');
        }
        $decoded = json_decode(self::base64UrlDecode($encoded), true);
        if (! is_array($decoded)) {
            throw new InvalidArgumentException('Invalid ticket payload');
        }
        $now ??= time();
        if (($decoded['exp'] ?? 0) <= $now) {
            throw new InvalidArgumentException('Ticket expired');
        }
        if ($expectedTyp !== null) {
            $actualTyp = (string) ($decoded['typ'] ?? '');
            if ($actualTyp !== $expectedTyp) {
                throw new InvalidArgumentException('Unexpected ticket type');
            }
        }

        return $decoded;
    }

    private static function base64UrlEncode(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }

    private static function base64UrlDecode(string $encoded): string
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
