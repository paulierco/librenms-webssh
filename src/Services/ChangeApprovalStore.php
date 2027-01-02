<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

use App\Models\DeviceGroup;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Mail;
use RuntimeException;
use Throwable;

/**
 * Atomic JSON-backed change approval & break-glass gate for sensitive device groups (Issue #11).
 * Works on any LibreNMS install without requiring database migrations.
 */
final class ChangeApprovalStore
{
    public const STORAGE_ERROR_MESSAGE = "Approvals can't be saved on the server. Ask your administrator to check the storage folder.";
    public const MAX_GRANT_SECONDS = 2592000; // 30 days

    public function __construct(private readonly ?string $filePath = null) {}

    public function path(): string
    {
        if ($this->filePath !== null && $this->filePath !== '') {
            return $this->filePath;
        }
        $cfg = trim((string) config('webssh.approvals_file', ''));
        if ($cfg !== '') {
            return $cfg;
        }

        return (function_exists('storage_path') ? storage_path('app') : sys_get_temp_dir()).'/webssh-approvals.json';
    }

    /**
     * Check whether a device belongs to any group listed in WEBSSH_SENSITIVE_GROUPS.
     * Fails CLOSED (returns true) when group lookup throws so DB errors never downgrade sensitive devices.
     */
    public static function isSensitiveDevice(object $device): bool
    {
        $raw = trim((string) config('webssh.sensitive_groups', ''));
        if ($raw === '') {
            return false;
        }
        $targets = array_values(array_filter(array_map(static fn (string $s): string => strtolower(trim($s)), explode(',', $raw))));
        if ($targets === []) {
            return false;
        }
        try {
            if (isset($device->groups) && is_iterable($device->groups)) {
                foreach ($device->groups as $g) {
                    $gName = strtolower(trim((string) ($g->name ?? '')));
                    $gId = (string) ($g->id ?? '');
                    if (($gName !== '' && in_array($gName, $targets, true)) || ($gId !== '' && in_array($gId, $targets, true))) {
                        return true;
                    }
                }

                return false;
            }
        } catch (Throwable $e) {
            self::logSensitiveLookupFailure((int) ($device->device_id ?? 0), $e);

            return true;
        }
        $deviceId = (int) ($device->device_id ?? 0);
        if ($deviceId <= 0 || ! class_exists(DeviceGroup::class)) {
            return false;
        }
        try {
            foreach (DeviceGroup::query()->whereHas('devices', static fn ($q) => $q->where('devices.device_id', $deviceId))->get(['id', 'name']) as $grp) {
                if (in_array(strtolower(trim((string) $grp->name)), $targets, true) || in_array((string) $grp->id, $targets, true)) {
                    return true;
                }
            }
        } catch (Throwable $e) {
            self::logSensitiveLookupFailure($deviceId, $e);

            return true;
        }

        return false;
    }

    private static function logSensitiveLookupFailure(int $deviceId, Throwable $e): void
    {
        try {
            if (class_exists(Log::class)) {
                Log::warning('[WebSSH] Sensitive device group lookup failed; failing closed as sensitive.', [
                    'device_id' => $deviceId,
                    'error' => $e->getMessage(),
                ]);
            }
        } catch (Throwable) {
        }
    }

    public static function reasonMatchesPattern(string $reason): bool
    {
        $pattern = trim((string) config('webssh.sensitive_reason_pattern', '^CHG-\d+'));
        if ($pattern === '') {
            return trim($reason) !== '';
        }
        $safe = str_replace('~', '\~', $pattern);
        if (@preg_match('~'.$safe.'~i', '') === false) {
            return false;
        }

        return @preg_match('~'.$safe.'~i', trim($reason)) === 1;
    }

    /** Send active admin notification when a break-glass bypass is used (Issue #19). */
    public static function notifyBreakGlass(object $device, ?object $user, string $reason): void
    {
        $host = (string) ($device->hostname ?? $device->ip ?? 'device');
        $actor = (string) ($user?->username ?? 'user');
        $msg = sprintf('[WebSSH BREAK-GLASS] User "%s" bypassed sensitive-group gate on %s. Reason: %s', $actor, $host, $reason);

        try {
            if (class_exists(Log::class)) {
                Log::critical($msg, [
                    'device_id' => (int) ($device->device_id ?? 0),
                    'user' => $actor,
                    'reason' => $reason,
                ]);
            }
        } catch (Throwable) {
        }

        $email = trim((string) config('webssh.break_glass_notify_email', ''));
        if ($email !== '' && class_exists(Mail::class)) {
            foreach (array_filter(array_map('trim', explode(',', $email))) as $addr) {
                if (filter_var($addr, FILTER_VALIDATE_EMAIL) === false) {
                    continue;
                }
                try {
                    Mail::raw($msg, static function ($m) use ($addr, $host): void {
                        $m->to($addr)->subject('[LibreNMS WebSSH] BREAK-GLASS access on '.$host);
                    });
                } catch (Throwable) {
                }
            }
        }
    }

    /** @return list<array<string, mixed>> */
    public function listAll(): array
    {
        $all = $this->load();
        $now = time();
        $out = [];
        foreach ($all as $item) {
            $status = (string) ($item['status'] ?? 'pending');
            $startsAt = (int) ($item['starts_at'] ?? 0);
            $expiresAt = (int) ($item['expires_at'] ?? 0);
            if ($status === 'pending' && $expiresAt < $now) {
                $item['status'] = 'expired';
                $item['window_state'] = 'expired';
            } elseif ($status === 'approved') {
                if ($expiresAt < $now) {
                    $item['window_state'] = 'expired';
                } elseif ($startsAt > $now) {
                    $item['window_state'] = 'scheduled';
                } else {
                    $item['window_state'] = 'active';
                }
            } else {
                $item['window_state'] = $status;
            }
            $out[] = $item;
        }
        usort($out, static fn (array $a, array $b): int => ((int) ($b['created_at'] ?? 0)) <=> ((int) ($a['created_at'] ?? 0)));

        return $out;
    }

    /**
     * Create an advance, time-boxed access grant for an existing LibreNMS user and device.
     * No anonymous bearer links are created; the grant binds to user ID, device ID, reason, and UTC window.
     */
    public function createGrant(
        int $deviceId,
        string $hostname,
        int $granteeUid,
        string $granteeUser,
        int $adminUid,
        string $adminUser,
        string $reason,
        int $startsAt,
        int $expiresAt,
        bool $multiUse = true
    ): array {
        if ($deviceId <= 0) {
            throw new \InvalidArgumentException('A valid device is required.');
        }
        if ($granteeUid <= 0) {
            throw new \InvalidArgumentException('A valid LibreNMS user is required.');
        }
        $cleanUser = TextLimit::bytes(trim((string) preg_replace('/[\x00-\x1f\x7f]/', '', $granteeUser)), 128);
        if ($cleanUser === '') {
            throw new \InvalidArgumentException('A valid LibreNMS username is required.');
        }
        $cleanHost = TextLimit::bytes(trim((string) preg_replace('/[\x00-\x1f\x7f]/', '', $hostname)), 255);
        $cleanReason = TextLimit::bytes(trim((string) preg_replace('/[\x00-\x1f\x7f]/', '', $reason)), 120);
        if ($cleanReason === '') {
            throw new \InvalidArgumentException('A reason is required for scheduled access grants.');
        }
        if (config('webssh.require_second_person', false) && $adminUid > 0 && $adminUid === $granteeUid) {
            throw new \InvalidArgumentException('Second-person rule: you cannot create an access grant for yourself.');
        }
        $now = time();
        if ($startsAt <= 0) {
            throw new \InvalidArgumentException('Invalid grant start time.');
        }
        if ($expiresAt <= $startsAt) {
            throw new \InvalidArgumentException('Grant end time must be after the start time.');
        }
        if ($expiresAt <= $now) {
            throw new \InvalidArgumentException('Grant end time must be in the future.');
        }
        if (($expiresAt - $startsAt) > self::MAX_GRANT_SECONDS) {
            throw new \InvalidArgumentException('Grant window cannot exceed 30 days.');
        }

        return $this->withLock(function () use (
            $deviceId,
            $cleanHost,
            $granteeUid,
            $cleanUser,
            $adminUid,
            $adminUser,
            $cleanReason,
            $startsAt,
            $expiresAt,
            $multiUse
        ): array {
            $now = time();
            $all = $this->prune($this->loadUnsafe());
            $id = bin2hex(random_bytes(8));
            $cleanAdmin = TextLimit::bytes(trim((string) preg_replace('/[\x00-\x1f\x7f]/', '', $adminUser)), 128);
            $grant = [
                'id' => $id,
                'kind' => 'grant',
                'device_id' => $deviceId,
                'hostname' => $cleanHost,
                'requester_uid' => $granteeUid,
                'requester_user' => $cleanUser,
                'reason' => $cleanReason,
                'status' => 'approved',
                'approver_uid' => $adminUid,
                'approver_user' => $cleanAdmin,
                'created_at' => $now,
                'decided_at' => $now,
                'starts_at' => $startsAt,
                'expires_at' => $expiresAt,
                'single_use' => ! $multiUse,
            ];
            $all[] = $grant;
            $this->saveUnsafe($all);
            AuditDbStore::recordEvent([
                'event' => 'approval_approved',
                'approval_id' => $id,
                'grant' => true,
                'uid' => $granteeUid,
                'user' => $cleanUser,
                'approver_uid' => $adminUid,
                'approver_user' => $cleanAdmin,
                'device_id' => $deviceId,
                'hostname' => $cleanHost,
                'reason' => $cleanReason,
                'starts_at' => gmdate('c', $startsAt),
                'expires_at' => gmdate('c', $expiresAt),
                'single_use' => ! $multiUse,
                'status' => 'approved',
                'at' => gmdate('c', $now),
            ]);

            return $grant;
        });
    }

    /**
     * Create a new second-person approval request, reusing any active pending
     * request for the same user and device so retries do not flood the queue (Issue #18).
     */
    public function createRequest(int $deviceId, string $hostname, int $requesterUid, string $requesterUser, string $reason): array
    {
        return $this->withLock(function () use ($deviceId, $hostname, $requesterUid, $requesterUser, $reason): array {
            $now = time();
            $all = $this->prune($this->loadUnsafe());
            $cleanReason = TextLimit::bytes(trim($reason), 120);
            foreach ($all as $existing) {
                if (
                    ($existing['status'] ?? '') === 'pending'
                    && (int) ($existing['device_id'] ?? 0) === $deviceId
                    && (int) ($existing['requester_uid'] ?? -1) === $requesterUid
                    && strtolower(trim((string) ($existing['reason'] ?? ''))) === strtolower($cleanReason)
                    && (int) ($existing['expires_at'] ?? 0) >= $now
                ) {
                    $existing['reused'] = true;

                    return $existing;
                }
            }

            $ttlMin = max(1, min(120, (int) config('webssh.approval_ttl_minutes', 15)));
            $id = bin2hex(random_bytes(8));
            $req = [
                'id' => $id,
                'device_id' => $deviceId,
                'hostname' => TextLimit::bytes($hostname, 255),
                'requester_uid' => $requesterUid,
                'requester_user' => TextLimit::bytes($requesterUser, 128),
                'reason' => $cleanReason,
                'status' => 'pending',
                'approver_uid' => null,
                'approver_user' => null,
                'created_at' => $now,
                'expires_at' => $now + $ttlMin * 60,
            ];
            $all[] = $req;
            $this->saveUnsafe($all);
            AuditDbStore::recordEvent([
                'event' => 'approval_requested',
                'approval_id' => $id,
                'uid' => $requesterUid,
                'user' => $req['requester_user'],
                'device_id' => $deviceId,
                'hostname' => $req['hostname'],
                'reason' => $cleanReason,
                'status' => 'pending',
                'at' => gmdate('c', $now),
            ]);

            return $req;
        });
    }

    public function find(string $id): ?array
    {
        if (! preg_match('/\A[a-f0-9]{16}\z/', $id)) {
            return null;
        }
        foreach ($this->load() as $item) {
            if (($item['id'] ?? '') === $id) {
                return $item;
            }
        }

        return null;
    }

    /** Approve or deny a pending request (enforces second-person: approver !== requester). */
    public function decide(string $id, int $approverUid, string $approverUser, bool $approve): array
    {
        try {
            return $this->withLock(function () use ($id, $approverUid, $approverUser, $approve): array {
                $all = $this->loadUnsafe();
                $now = time();
                foreach ($all as &$item) {
                    if (($item['id'] ?? '') !== $id) {
                        continue;
                    }
                    if (($item['status'] ?? '') !== 'pending' || ($item['expires_at'] ?? 0) < $now) {
                        return ['ok' => false, 'error' => 'Approval request is no longer pending or has expired.'];
                    }
                    if ($approverUid > 0 && (int) ($item['requester_uid'] ?? -1) === $approverUid) {
                        return ['ok' => false, 'error' => 'Second-person rule: you cannot approve your own access request.'];
                    }
                    $item['status'] = $approve ? 'approved' : 'denied';
                    $item['approver_uid'] = $approverUid;
                    $item['approver_user'] = TextLimit::bytes($approverUser, 128);
                    $item['decided_at'] = $now;
                    $this->saveUnsafe($all);
                    AuditDbStore::recordEvent([
                        'event' => $approve ? 'approval_approved' : 'approval_denied',
                        'approval_id' => (string) ($item['id'] ?? $id),
                        'uid' => (int) ($item['requester_uid'] ?? 0),
                        'user' => (string) ($item['requester_user'] ?? ''),
                        'approver_uid' => $approverUid,
                        'approver_user' => (string) $item['approver_user'],
                        'device_id' => (int) ($item['device_id'] ?? 0),
                        'hostname' => (string) ($item['hostname'] ?? ''),
                        'reason' => (string) ($item['reason'] ?? ''),
                        'status' => (string) $item['status'],
                        'at' => gmdate('c', $now),
                    ]);

                    return ['ok' => true, 'request' => $item];
                }

                return ['ok' => false, 'error' => 'Approval request not found.'];
            });
        } catch (Throwable $e) {
            self::logStorageError('decide', $this->path(), $e);

            return ['ok' => false, 'storage_error' => true, 'error' => self::STORAGE_ERROR_MESSAGE];
        }
    }

    /** Revoke an active/scheduled grant or pending request. */
    public function revoke(string $id, int $adminUid, string $adminUser): array
    {
        if (! preg_match('/\A[a-f0-9]{16}\z/', $id)) {
            return ['ok' => false, 'error' => 'Approval request not found.'];
        }
        try {
            return $this->withLock(function () use ($id, $adminUid, $adminUser): array {
                $all = $this->loadUnsafe();
                $now = time();
                foreach ($all as &$item) {
                    if (($item['id'] ?? '') !== $id) {
                        continue;
                    }
                    $status = (string) ($item['status'] ?? '');
                    if (! in_array($status, ['approved', 'pending'], true) || (int) ($item['expires_at'] ?? 0) < $now) {
                        return ['ok' => false, 'error' => 'Only active, scheduled, or pending approvals can be revoked.'];
                    }
                    $cleanAdmin = TextLimit::bytes(trim((string) preg_replace('/[\x00-\x1f\x7f]/', '', $adminUser)), 128);
                    $item['status'] = 'revoked';
                    $item['revoked_by_uid'] = $adminUid;
                    $item['revoked_by_user'] = $cleanAdmin;
                    $item['revoked_at'] = $now;
                    $this->saveUnsafe($all);
                    AuditDbStore::recordEvent([
                        'event' => 'approval_denied',
                        'approval_id' => (string) ($item['id'] ?? $id),
                        'grant' => ($item['kind'] ?? '') === 'grant',
                        'revoked' => true,
                        'uid' => (int) ($item['requester_uid'] ?? 0),
                        'user' => (string) ($item['requester_user'] ?? ''),
                        'approver_uid' => $adminUid,
                        'approver_user' => $cleanAdmin,
                        'device_id' => (int) ($item['device_id'] ?? 0),
                        'hostname' => (string) ($item['hostname'] ?? ''),
                        'reason' => (string) ($item['reason'] ?? ''),
                        'status' => 'revoked',
                        'at' => gmdate('c', $now),
                    ]);

                    return ['ok' => true, 'request' => $item];
                }

                return ['ok' => false, 'error' => 'Approval request not found.'];
            });
        } catch (Throwable $e) {
            self::logStorageError('revoke', $this->path(), $e);

            return ['ok' => false, 'storage_error' => true, 'error' => self::STORAGE_ERROR_MESSAGE];
        }
    }

    /** Find an active (started, non-expired, non-revoked) scheduled access grant matching user, device, and reason. */
    public function findActiveGrantFor(int $deviceId, int $userId, string $reason): ?array
    {
        if ($deviceId <= 0 || $userId <= 0) {
            return null;
        }
        $cleanReason = strtolower(trim($reason));
        if ($cleanReason === '') {
            return null;
        }
        $now = time();
        $best = null;
        foreach ($this->load() as $item) {
            if (
                ($item['kind'] ?? '') === 'grant'
                && ($item['status'] ?? '') === 'approved'
                && (int) ($item['device_id'] ?? 0) === $deviceId
                && (int) ($item['requester_uid'] ?? -1) === $userId
                && strtolower(trim((string) ($item['reason'] ?? ''))) === $cleanReason
                && ! self::violatesSecondPerson($item, $userId)
                && self::isWindowOpen($item, $now)
            ) {
                if ($best === null || (int) ($item['expires_at'] ?? 0) > (int) ($best['expires_at'] ?? 0)) {
                    $best = $item;
                }
            }
        }

        return $best;
    }

    /** Verify an approved ID belongs to this user, device, and (when provided) exact reason, and its window is open. */
    public function isApprovedFor(?string $approvalId, int $deviceId, int $requesterUid, ?string $reason = null): bool
    {
        if ($approvalId === null || $approvalId === '') {
            return false;
        }
        $req = $this->find($approvalId);
        if ($req === null) {
            return false;
        }
        if ($reason !== null && strtolower(trim((string) ($req['reason'] ?? ''))) !== strtolower(trim($reason))) {
            return false;
        }

        return ($req['status'] ?? '') === 'approved'
            && (int) ($req['device_id'] ?? 0) === $deviceId
            && (int) ($req['requester_uid'] ?? -1) === $requesterUid
            && ! self::violatesSecondPerson($req, $requesterUid)
            && self::isWindowOpen($req, time());
    }

    /** Atomically validate (including reason binding) and consume an approved request once (when single-use is enabled). */
    public function consumeIfApproved(?string $approvalId, int $deviceId, int $requesterUid, ?bool $singleUse = null, ?string $reason = null): bool
    {
        return $this->consumeForTicket($approvalId, $deviceId, $requesterUid, $singleUse, $reason) === 'ok';
    }

    /**
     * Atomically validate and consume an approval, distinguishing invalid/used approvals from storage errors.
     *
     * @return 'ok'|'invalid'|'storage_error'
     */
    public function consumeForTicket(?string $approvalId, int $deviceId, int $requesterUid, ?bool $singleUse = null, ?string $reason = null): string
    {
        if ($approvalId === null || $approvalId === '' || ! preg_match('/\A[a-f0-9]{16}\z/', $approvalId)) {
            return 'invalid';
        }
        $defaultOneShot = (bool) config('webssh.approval_single_use', true);

        try {
            return $this->withLock(function () use ($approvalId, $deviceId, $requesterUid, $singleUse, $defaultOneShot, $reason): string {
                $all = $this->loadUnsafe();
                $now = time();
                foreach ($all as &$item) {
                    if (($item['id'] ?? '') !== $approvalId) {
                        continue;
                    }
                    if (
                        ($item['status'] ?? '') !== 'approved'
                        || (int) ($item['device_id'] ?? 0) !== $deviceId
                        || (int) ($item['requester_uid'] ?? -1) !== $requesterUid
                        || self::violatesSecondPerson($item, $requesterUid)
                        || ! self::isWindowOpen($item, $now)
                        || ($reason !== null && strtolower(trim((string) ($item['reason'] ?? ''))) !== strtolower(trim($reason)))
                    ) {
                        return 'invalid';
                    }
                    $oneShot = $singleUse ?? (array_key_exists('single_use', $item) ? (bool) $item['single_use'] : $defaultOneShot);
                    if ($oneShot) {
                        $item['status'] = 'used';
                        $item['used_at'] = $now;
                        $this->saveUnsafe($all);
                    }
                    AuditDbStore::recordEvent([
                        'event' => 'approval_used',
                        'approval_id' => (string) ($item['id'] ?? $approvalId),
                        'grant' => ($item['kind'] ?? '') === 'grant',
                        'uid' => (int) ($item['requester_uid'] ?? 0),
                        'user' => (string) ($item['requester_user'] ?? ''),
                        'approver_uid' => (int) ($item['approver_uid'] ?? 0),
                        'approver_user' => (string) ($item['approver_user'] ?? ''),
                        'device_id' => (int) ($item['device_id'] ?? 0),
                        'hostname' => (string) ($item['hostname'] ?? ''),
                        'reason' => (string) ($item['reason'] ?? ''),
                        'status' => $oneShot ? 'used' : 'approved',
                        'at' => gmdate('c', $now),
                    ]);

                    return 'ok';
                }

                return 'invalid';
            });
        } catch (Throwable $e) {
            self::logStorageError('consume', $this->path(), $e);

            return 'storage_error';
        }
    }

    /** @param array<string, mixed> $item */
    private static function violatesSecondPerson(array $item, int $requesterUid): bool
    {
        return (bool) config('webssh.require_second_person', false)
            && $requesterUid > 0
            && (int) ($item['approver_uid'] ?? 0) === $requesterUid;
    }

    /** @param array<string, mixed> $item */
    private static function isWindowOpen(array $item, int $now): bool
    {
        $startsAt = (int) ($item['starts_at'] ?? 0);
        $expiresAt = (int) ($item['expires_at'] ?? 0);

        return ($startsAt <= 0 || $startsAt <= $now) && $expiresAt >= $now;
    }

    /** @return list<array<string, mixed>> */
    private function load(): array
    {
        return $this->withLock(fn (): array => $this->loadUnsafe());
    }

    /** @return list<array<string, mixed>> */
    private function loadUnsafe(): array
    {
        $p = $this->path();
        if (! is_file($p)) {
            return [];
        }
        $raw = @file_get_contents($p);
        if ($raw === false) {
            self::logStorageError('read', $p, new RuntimeException('Unable to read approvals file.'));
            throw new RuntimeException(self::STORAGE_ERROR_MESSAGE);
        }
        // Treat a 0-byte or whitespace-only file (e.g. left by the pre-v0.31.1 UTF-8 bug) as an empty list.
        if (trim($raw) === '') {
            return [];
        }
        $decoded = json_decode($raw, true);
        if (json_last_error() !== JSON_ERROR_NONE || ! is_array($decoded)) {
            self::logStorageError('parse', $p, new RuntimeException('Invalid JSON in approvals file: '.json_last_error_msg()));
            throw new RuntimeException(self::STORAGE_ERROR_MESSAGE);
        }

        return array_values($decoded);
    }

    /** @param list<array<string, mixed>> $all */
    private function prune(array $all): array
    {
        $now = time();
        $cutoff = $now - 86400;
        $live = [];
        $history = [];
        foreach ($all as $r) {
            $status = (string) ($r['status'] ?? '');
            $expiresAt = (int) ($r['expires_at'] ?? 0);
            $createdAt = (int) ($r['created_at'] ?? 0);
            if (in_array($status, ['approved', 'pending'], true) && $expiresAt >= $now) {
                $live[] = $r;
            } elseif (max($createdAt, $expiresAt) >= $cutoff) {
                $history[] = $r;
            }
        }

        return array_values(array_merge(array_slice($history, -500), $live));
    }

    /** @param list<array<string, mixed>> $all */
    private function saveUnsafe(array $all): void
    {
        $json = json_encode($all, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        $p = $this->path();
        $dir = dirname($p);
        if (! is_dir($dir) && ! @mkdir($dir, 0750, true) && ! is_dir($dir)) {
            throw new RuntimeException(self::STORAGE_ERROR_MESSAGE);
        }
        $tmp = $p.'.tmp.'.bin2hex(random_bytes(4));
        if (@file_put_contents($tmp, $json, LOCK_EX) === false) {
            @unlink($tmp);
            throw new RuntimeException(self::STORAGE_ERROR_MESSAGE);
        }
        @chmod($tmp, 0640);
        if (! @rename($tmp, $p)) {
            @unlink($tmp);
            throw new RuntimeException(self::STORAGE_ERROR_MESSAGE);
        }
    }

    /**
     * Execute read-modify-write while holding an exclusive flock on a sibling lock file.
     *
     * @template T
     * @param callable():T $fn
     * @return T
     */
    private function withLock(callable $fn): mixed
    {
        $p = $this->path();
        $dir = dirname($p);
        if (! is_dir($dir) && ! @mkdir($dir, 0750, true) && ! is_dir($dir)) {
            throw new RuntimeException(self::STORAGE_ERROR_MESSAGE);
        }
        $lockPath = $p.'.lock';
        $fh = @fopen($lockPath, 'c');
        if ($fh === false) {
            throw new RuntimeException(self::STORAGE_ERROR_MESSAGE);
        }
        try {
            if (! @flock($fh, LOCK_EX)) {
                throw new RuntimeException(self::STORAGE_ERROR_MESSAGE);
            }

            return $fn();
        } finally {
            @flock($fh, LOCK_UN);
            @fclose($fh);
        }
    }

    private static function logStorageError(string $op, string $file, Throwable $e): void
    {
        try {
            if (class_exists(Log::class)) {
                Log::error('[WebSSH] Approval store error during '.$op.'.', [
                    'file' => $file,
                    'error' => $e->getMessage(),
                ]);
            }
        } catch (Throwable) {
        }
    }
}
