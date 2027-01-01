<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use LibreNMS\Plugins\WebSsh\Services\AccessGuard;
use LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore;
use LibreNMS\Plugins\WebSsh\WebSshServiceProvider;
use RuntimeException;

/** Admin UI for second-person access approvals on sensitive device groups (Issue #11). */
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
}
