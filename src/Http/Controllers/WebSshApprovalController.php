<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Http\Controllers;

use App\Models\Device;
use App\Models\User;
use DateTimeImmutable;
use DateTimeZone;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use InvalidArgumentException;
use LibreNMS\Plugins\WebSsh\Services\AccessGuard;
use LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore;
use LibreNMS\Plugins\WebSsh\WebSshServiceProvider;
use RuntimeException;
use Throwable;

/** Admin UI for second-person access approvals and scheduled access grants on sensitive device groups (Issue #11). */
final class WebSshApprovalController
{
    public function index(Request $request, ChangeApprovalStore $store): mixed
    {
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && AccessGuard::isAdmin($user), 403);

        $storageError = null;
        try {
            $requests = $store->listAll();
        } catch (RuntimeException) {
            $requests = [];
            $storageError = ChangeApprovalStore::STORAGE_ERROR_MESSAGE;
        }

        return view('webssh::approvals.index', [
            'requests' => $requests,
            'storageError' => $storageError,
            'sensitiveGroups' => (string) config('webssh.sensitive_groups', ''),
            'reasonPattern' => (string) config('webssh.sensitive_reason_pattern', '^CHG-\d+'),
            'requireSecondPerson' => (bool) config('webssh.require_second_person', false),
            'allowBreakGlass' => (bool) config('webssh.allow_break_glass', true),
        ]);
    }

    public function grant(Request $request, ChangeApprovalStore $store): JsonResponse
    {
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && AccessGuard::isAdmin($user) && $user !== null, 403);

        $userInput = trim((string) $request->input('user', ''));
        if ($userInput === '') {
            return response()->json(['ok' => false, 'error' => 'Specify a LibreNMS username or user ID.'], 422);
        }
        $byName = User::query()->where('username', $userInput)->first();
        if (ctype_digit($userInput)) {
            $byId = User::query()->find((int) $userInput);
            if ($byName !== null && $byId !== null) {
                $nameUid = (int) ($byName->user_id ?? $byName->id ?? 0);
                $idUid = (int) ($byId->user_id ?? $byId->id ?? 0);
                if ($nameUid !== $idUid) {
                    return response()->json([
                        'ok' => false,
                        'error' => 'Ambiguous user identifier: matches both a username and a user ID.',
                    ], 422);
                }
            }
            $grantee = $byName ?? $byId;
        } else {
            $grantee = $byName;
        }
        if ($grantee === null) {
            return response()->json(['ok' => false, 'error' => 'LibreNMS user not found.'], 422);
        }

        $rawDeviceId = $request->input('device_id');
        if (! is_numeric($rawDeviceId) || (int) $rawDeviceId <= 0) {
            return response()->json(['ok' => false, 'error' => 'Specify a valid LibreNMS device ID.'], 422);
        }
        $device = Device::query()->find((int) $rawDeviceId);
        if ($device === null) {
            return response()->json(['ok' => false, 'error' => 'LibreNMS device not found.'], 422);
        }

        $reason = trim((string) preg_replace('/[\x00-\x1f\x7f]/', '', (string) $request->input('reason', '')));
        if ($reason === '' || ! ChangeApprovalStore::reasonMatchesPattern($reason)) {
            $pattern = (string) config('webssh.sensitive_reason_pattern', '^CHG-\d+');

            return response()->json([
                'ok' => false,
                'error' => 'Provide a reason matching '.$pattern.'.',
            ], 422);
        }

        $startsAt = self::parseUtcTimestamp((string) $request->input('starts_at', ''));
        $expiresAt = self::parseUtcTimestamp((string) $request->input('expires_at', ''));
        if ($startsAt === null || $expiresAt === null) {
            return response()->json(['ok' => false, 'error' => 'Provide valid UTC start and end timestamps.'], 422);
        }

        $multiUse = $request->has('multi_use')
            ? filter_var($request->input('multi_use'), FILTER_VALIDATE_BOOLEAN)
            : true;

        try {
            $grant = $store->createGrant(
                (int) $device->device_id,
                (string) ($device->hostname ?? $device->ip ?? ('device-'.$device->device_id)),
                (int) ($grantee->user_id ?? $grantee->id ?? 0),
                (string) ($grantee->username ?? $userInput),
                (int) ($user->user_id ?? $user->id ?? 0),
                (string) ($user->username ?? 'admin'),
                $reason,
                $startsAt,
                $expiresAt,
                $multiUse
            );
        } catch (InvalidArgumentException $e) {
            return response()->json(['ok' => false, 'error' => $e->getMessage()], 422);
        } catch (RuntimeException) {
            return response()->json(['ok' => false, 'storage_error' => true, 'error' => ChangeApprovalStore::STORAGE_ERROR_MESSAGE], 503);
        }

        return response()->json(['ok' => true, 'grant' => $grant], 201);
    }

    public function approve(string $id, Request $request, ChangeApprovalStore $store): JsonResponse
    {
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && AccessGuard::isAdmin($user) && $user !== null, 403);
        $res = $store->decide($id, (int) ($user->user_id ?? $user->id ?? 0), (string) ($user->username ?? 'admin'), true);
        $status = $res['ok'] ? 200 : (! empty($res['storage_error']) ? 503 : 422);

        return response()->json($res, $status);
    }

    public function deny(string $id, Request $request, ChangeApprovalStore $store): JsonResponse
    {
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && AccessGuard::isAdmin($user) && $user !== null, 403);
        $res = $store->decide($id, (int) ($user->user_id ?? $user->id ?? 0), (string) ($user->username ?? 'admin'), false);
        $status = $res['ok'] ? 200 : (! empty($res['storage_error']) ? 503 : 422);

        return response()->json($res, $status);
    }

    public function revoke(string $id, Request $request, ChangeApprovalStore $store): JsonResponse
    {
        $user = $request->user();
        abort_unless(WebSshServiceProvider::isEnabled() && AccessGuard::isAdmin($user) && $user !== null, 403);
        $res = $store->revoke($id, (int) ($user->user_id ?? $user->id ?? 0), (string) ($user->username ?? 'admin'));
        $status = $res['ok'] ? 200 : (! empty($res['storage_error']) ? 503 : 422);

        return response()->json($res, $status);
    }

    private static function parseUtcTimestamp(string $raw): ?int
    {
        $clean = trim($raw);
        if ($clean === '' || ! preg_match('/\A\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?(Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)?\z/', $clean)) {
            return null;
        }
        try {
            $dt = new DateTimeImmutable($clean, new DateTimeZone('UTC'));
            $errors = DateTimeImmutable::getLastErrors();
            if (is_array($errors) && ($errors['warning_count'] > 0 || $errors['error_count'] > 0)) {
                return null;
            }

            return $dt->getTimestamp();
        } catch (Throwable) {
            return null;
        }
    }
}
