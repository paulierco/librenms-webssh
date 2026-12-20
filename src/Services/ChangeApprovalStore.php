<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

use App\Models\DeviceGroup;
use Throwable;

/**
 * Atomic JSON-backed change approval & break-glass gate for sensitive device groups (Issue #11).
 * Works on any LibreNMS install without requiring database migrations.
 */
final class ChangeApprovalStore
{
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

    /** Check whether a device belongs to any group listed in WEBSSH_SENSITIVE_GROUPS. */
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
        } catch (Throwable) {
        }

        return false;
    }

    public static function reasonMatchesPattern(string $reason): bool
    {
        $pattern = trim((string) config('webssh.sensitive_reason_pattern', '^CHG-\d+'));
        if ($pattern === '') {
            return trim($reason) !== '';
        }

        return @preg_match('/'.$pattern.'/i', trim($reason)) === 1;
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

    /** Create a new second-person approval request. */
    public function createRequest(int $deviceId, string $hostname, int $requesterUid, string $requesterUser, string $reason): array
    {
        $ttlMin = max(1, min(120, (int) config('webssh.approval_ttl_minutes', 15)));
        $now = time();
        $id = bin2hex(random_bytes(8));
        $req = [
            'id' => $id,
            'device_id' => $deviceId,
            'hostname' => substr($hostname, 0, 255),
            'requester_uid' => $requesterUid,
            'requester_user' => substr($requesterUser, 0, 128),
            'reason' => substr(trim($reason), 0, 120),
            'status' => 'pending',
            'approver_uid' => null,
            'approver_user' => null,
            'created_at' => $now,
            'expires_at' => $now + $ttlMin * 60,
        ];
        $all = $this->prune($this->load());
        $all[] = $req;
        $this->save($all);

        return $req;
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
        $all = $this->load();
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
            $item['approver_user'] = substr($approverUser, 0, 128);
            $item['decided_at'] = $now;
            $this->save($all);

            return ['ok' => true, 'request' => $item];
        }

        return ['ok' => false, 'error' => 'Approval request not found.'];
    }

    /** Verify an approved ID belongs to this user/device and hasn't expired. */
    public function isApprovedFor(?string $approvalId, int $deviceId, int $requesterUid): bool
    {
        if ($approvalId === null || $approvalId === '') {
            return false;
        }
        $req = $this->find($approvalId);
        if ($req === null) {
            return false;
        }

        return ($req['status'] ?? '') === 'approved'
            && (int) ($req['device_id'] ?? 0) === $deviceId
            && (int) ($req['requester_uid'] ?? -1) === $requesterUid
            && (int) ($req['expires_at'] ?? 0) >= time();
    }

    /** @return list<array<string, mixed>> */
    private function load(): array
    {
        $p = $this->path();
        if (! is_file($p) || ! is_readable($p)) {
            return [];
        }
        $decoded = json_decode((string) @file_get_contents($p), true);

        return is_array($decoded) ? array_values($decoded) : [];
    }

    /** @param list<array<string, mixed>> $all */
    private function prune(array $all): array
    {
        $cutoff = time() - 86400;

        return array_slice(array_values(array_filter($all, static fn (array $r): bool => (int) ($r['created_at'] ?? 0) >= $cutoff)), -200);
    }

    /** @param list<array<string, mixed>> $all */
    private function save(array $all): void
    {
        $p = $this->path();
        $dir = dirname($p);
        if (! is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        $tmp = $p.'.tmp.'.bin2hex(random_bytes(4));
        @file_put_contents($tmp, (string) json_encode($all, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), LOCK_EX);
        @chmod($tmp, 0640);
        @rename($tmp, $p);
    }
}
