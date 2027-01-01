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
            if (($item['status'] ?? '') === 'pending' && ($item['expires_at'] ?? 0) < $now) {
                $item['status'] = 'expired';
            }
            $out[] = $item;
        }
        usort($out, static fn (array $a, array $b): int => ((int) ($b['created_at'] ?? 0)) <=> ((int) ($a['created_at'] ?? 0)));

        return $out;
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

    /** Verify an approved ID belongs to this user, device, and (when provided) exact reason, and hasn't expired. */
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
            && (int) ($req['expires_at'] ?? 0) >= time();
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
        $oneShot = $singleUse ?? (bool) config('webssh.approval_single_use', true);

        try {
            return $this->withLock(function () use ($approvalId, $deviceId, $requesterUid, $oneShot, $reason): string {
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
                        || (int) ($item['expires_at'] ?? 0) < $now
                        || ($reason !== null && strtolower(trim((string) ($item['reason'] ?? ''))) !== strtolower(trim($reason)))
                    ) {
                        return 'invalid';
                    }
                    if ($oneShot) {
                        $item['status'] = 'used';
                        $item['used_at'] = $now;
                        $this->saveUnsafe($all);
                    }
                    AuditDbStore::recordEvent([
                        'event' => 'approval_used',
                        'approval_id' => (string) ($item['id'] ?? $approvalId),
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
        $cutoff = time() - 86400;

        return array_slice(array_values(array_filter($all, static fn (array $r): bool => (int) ($r['created_at'] ?? 0) >= $cutoff)), -200);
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
