<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Http\Controllers;

use App\Models\Device;
use App\Models\Eventlog;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Log;
use LibreNMS\Plugins\WebSsh\Services\AccessGuard;
use LibreNMS\Plugins\WebSsh\Services\AuditLogReader;
use LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore;
use LibreNMS\Plugins\WebSsh\Services\CredentialBroker;
use LibreNMS\Plugins\WebSsh\Services\DeviceContext;
use LibreNMS\Plugins\WebSsh\Services\JumpHostStore;
use LibreNMS\Plugins\WebSsh\Services\KeyVault;
use LibreNMS\Plugins\WebSsh\Services\RedactionPolicy;
use LibreNMS\Plugins\WebSsh\Services\SessionInitProfiles;
use LibreNMS\Plugins\WebSsh\Services\TargetResolver;
use LibreNMS\Plugins\WebSsh\Services\TextLimit;
use LibreNMS\Plugins\WebSsh\Services\TicketSigner;
use LibreNMS\Plugins\WebSsh\Services\UserPreferences;
use LibreNMS\Plugins\WebSsh\Services\WebSshPolicy;
use LibreNMS\Plugins\WebSsh\Tabs\WebSshTab;
use LibreNMS\Plugins\WebSsh\WebSshServiceProvider;
use RuntimeException;
use Throwable;

final class WebSshDeviceController
{
    public function show(Device $device, Request $request, WebSshTab $tab): mixed
    {
        Gate::authorize('view', $device);
        abort_unless($tab->visible($device), 403);

        return view('device.tabs.webssh', [
            'device' => $device,
            'data' => $tab->data($device, $request),
        ]);
    }

    /**
     * Mint a short-lived, single-use HMAC-SHA256 ticket bound strictly to this device.
     * The browser never chooses the target host/IP.
     */
    public function ticket(Device $device, Request $request, TargetResolver $resolver): JsonResponse
    {
        Gate::authorize('view', $device);
        abort_unless(
            WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($request->user(), 'connect'),
            403
        );
        if (! AccessGuard::clientIpAllowed($request->ip())) {
            Log::warning('[WebSSH] Connection denied by WEBSSH_ALLOWED_CLIENT_CIDRS.', [
                'endpoint' => 'device.ticket',
                'device_id' => (int) $device->device_id,
                'user' => (string) ($request->user()?->username ?? ''),
                'ip' => (string) ($request->ip() ?? ''),
            ]);

            return response()->json(['error' => 'WebSSH connections are not allowed from your IP address.'], 403);
        }

        $target = $resolver->resolve($device);
        if ($target === null) {
            return response()->json(['error' => 'No resolvable IP or hostname for this device.'], 422);
        }

        $user = $request->user();
        $port = $target['port'];
        $reqPort = $request->input('port');
        if ($reqPort !== null && $reqPort !== '') {
            if (! is_numeric($reqPort) || (int) $reqPort < 1 || (int) $reqPort > 65535) {
                return response()->json(['error' => 'Invalid SSH port.'], 422);
            }
            $requestedPort = (int) $reqPort;
            if (! TargetResolver::isPortAllowed($requestedPort, (int) $target['port'], $user)) {
                return response()->json([
                    'error' => 'TCP port '.$requestedPort.' is not permitted by WEBSSH_ALLOWED_PORTS (configured port: '.$target['port'].').',
                ], 422);
            }
            $port = $requestedPort;
        }

        $legacy = $target['legacy'];
        $legacyPermitted = (bool) config('webssh.allow_legacy_crypto', false)
            || TargetResolver::isLegacyOs($device->os ?? null)
            || ! empty($target['legacy']);
        if ($request->has('legacy')) {
            $legacy = $legacyPermitted && filter_var($request->input('legacy'), FILTER_VALIDATE_BOOLEAN);
        }

        $cmdPolicy = WebSshPolicy::commandPolicyFor($user);
        if (is_array($cmdPolicy) && ! empty($cmdPolicy['invalid'])) {
            return response()->json([
                'error' => 'Invalid WEBSSH_COMMAND_POLICIES configuration for your role; connection refused (fail-closed).',
            ], 422);
        }

        $secret = (string) config('webssh.secret', '');
        $jumpClaim = null;
        $jumpId = trim((string) $request->input('jump_id', ''));
        if ($jumpId !== '') {
            $resolvedJump = app(JumpHostStore::class)->findForUser($user, $jumpId);
            if ($resolvedJump === null) {
                return response()->json(['error' => 'Selected jump host not found.'], 404);
            }
            $jScope = ($resolvedJump['scope'] ?? 'user') === 'global' ? 'global' : 'user';
            if ($jScope === 'user') {
                try {
                    $pinnedIp = JumpHostStore::assertUserJumpTargetSafe($resolvedJump['host'], (int) $resolvedJump['port']);
                } catch (\InvalidArgumentException $e) {
                    return response()->json(['error' => $e->getMessage()], 422);
                }
                $jumpClaim = [
                    'host' => $pinnedIp,
                    'display_host' => $resolvedJump['host'],
                    'port' => $resolvedJump['port'],
                    'scope' => $jScope,
                ];
            } else {
                $jumpClaim = [
                    'host' => $resolvedJump['host'],
                    'port' => $resolvedJump['port'],
                    'scope' => $jScope,
                ];
            }
        }

        // Server-side device-notes acknowledgement enforcement (Issue #19).
        $ctx = DeviceContext::forDevice($device);
        if (! empty($ctx['notes_required']) && ! filter_var($request->input('notes_ack', false), FILTER_VALIDATE_BOOLEAN)) {
            return response()->json([
                'error' => 'Please acknowledge the device notes before connecting.',
                'notes_ack_required' => true,
            ], 422);
        }

        $reason = trim((string) preg_replace('/[\x00-\x1f\x7f]/', '', (string) $request->input('reason', '')));
        if (strlen($reason) > 120) {
            $reason = TextLimit::bytes($reason, 120);
        }

        // Sensitive device group change approval / break-glass enforcement (Issues #11, #18, #19).
        $breakGlass = false;
        $approvalToConsume = null;
        $approvalApprover = '';
        $approvalExpiresAt = null;
        $approvalUid = (int) ($user?->user_id ?? $user?->id ?? 0);
        if (ChangeApprovalStore::isSensitiveDevice($device)) {
            $wantBreakGlass = filter_var($request->input('break_glass', false), FILTER_VALIDATE_BOOLEAN);
            $bgReason = trim((string) preg_replace('/[\x00-\x1f\x7f]/', '', (string) $request->input('break_glass_reason', '')));
            if ($wantBreakGlass) {
                if (! WebSshPolicy::allows($user, 'break_glass')) {
                    return response()->json([
                        'error' => 'Break-glass override is disabled or not permitted for your role.',
                        'sensitive_device' => true,
                        'reason_pattern' => (string) config('webssh.sensitive_reason_pattern', '^CHG-\d+'),
                    ], 403);
                }
                if ($bgReason === '') {
                    return response()->json(['error' => 'Break-glass override requires a justification reason.'], 422);
                }
                $breakGlass = true;
                $reason = TextLimit::bytes('[BREAK-GLASS] '.$bgReason, 120);
            } else {
                $pattern = (string) config('webssh.sensitive_reason_pattern', '^CHG-\d+');
                if (! ChangeApprovalStore::reasonMatchesPattern($reason)) {
                    return response()->json([
                        'error' => 'This device belongs to a sensitive group. Provide a reason matching '.$pattern.(WebSshPolicy::allows($user, 'break_glass') ? ' (or use break-glass).' : '.'),
                        'sensitive_device' => true,
                        'reason_pattern' => $pattern,
                        'can_break_glass' => WebSshPolicy::allows($user, 'break_glass'),
                    ], 422);
                }
                if (config('webssh.require_second_person', false)) {
                    $approvalStore = app(ChangeApprovalStore::class);
                    $approvalId = trim((string) $request->input('approval_id', ''));
                    try {
                        $approved = $approvalStore->isApprovedFor($approvalId, (int) $device->device_id, $approvalUid, $reason);
                        if (! $approved) {
                            $activeGrant = $approvalStore->findActiveGrantFor((int) $device->device_id, $approvalUid, $reason);
                            if ($activeGrant !== null) {
                                $approvalId = (string) ($activeGrant['id'] ?? '');
                                $approved = true;
                            }
                        }
                        if (! $approved) {
                            $pending = $approvalStore->createRequest(
                                (int) $device->device_id,
                                (string) ($device->hostname ?? $target['host']),
                                $approvalUid,
                                (string) ($user?->username ?? 'user'),
                                $reason
                            );

                            return response()->json([
                                'approval_required' => true,
                                'approval_id' => $pending['id'],
                                'reused' => ! empty($pending['reused']),
                                'status' => 'pending',
                                'message' => (! empty($pending['reused']) ? 'Pending approval already exists' : 'Second-person approval requested').' (ID: '.$pending['id'].'). Ask an administrator to approve at /plugin/webssh/approvals.',
                            ], 202);
                        }
                    } catch (RuntimeException) {
                        return response()->json(['error' => ChangeApprovalStore::STORAGE_ERROR_MESSAGE], 503);
                    }
                    $approvalToConsume = $approvalId;
                    $foundApproval = $approvalStore->find($approvalId);
                    $approvalApprover = (string) ($foundApproval['approver_user'] ?? '');
                    $foundExp = (int) ($foundApproval['expires_at'] ?? 0);
                    $approvalExpiresAt = $foundExp > 0 ? $foundExp : null;
                }
            }
        }

        $wantBroker = $request->input('saved_key_id', '') === ''
            && filter_var($request->input('use_broker', false), FILTER_VALIDATE_BOOLEAN)
            && CredentialBroker::isEnabled();
        if ($wantBroker) {
            if (! WebSshPolicy::allows($user, 'broker')) {
                return response()->json(['error' => 'Brokered credentials are not permitted for your role (WebSshPolicy: broker).'], 403);
            }
            if ($jumpClaim !== null && $jumpClaim['scope'] !== 'global') {
                return response()->json(['error' => 'Personal jump hosts cannot be used with brokered credentials. Select an admin-defined jump host.'], 403);
            }
        }

        // Remember the SSH username used for this device per user (never stores passwords).
        $reqSshUser = trim((string) $request->input('ssh_user', ''));
        $autoPaging = false;
        if ($user !== null) {
            $prefs = app(UserPreferences::class);
            if ($reqSshUser !== '' && ! $wantBroker) {
                $prefs->rememberDeviceUsername($user, (int) $device->device_id, $reqSshUser);
            }
            $prefs->recordRecentDevice($user, (int) $device->device_id);
            $userSettings = $prefs->getSettings($user);
            $autoPaging = ! empty($userSettings['auto_disable_paging']);
        }
        if ($request->has('auto_disable_paging')) {
            $autoPaging = filter_var($request->input('auto_disable_paging'), FILTER_VALIDATE_BOOLEAN);
        }
        $initCommand = $autoPaging ? SessionInitProfiles::resolve($device->os ?? null) : '';

        // Validate and retrieve saved keys BEFORE issuing ticket / logging Eventlog.
        $plainKey = null;
        $savedKeyId = trim((string) $request->input('saved_key_id', ''));
        if ($savedKeyId !== '') {
            if (! config('webssh.allow_saved_keys', true)) {
                return response()->json(['error' => 'Saved SSH keys are disabled.'], 403);
            }
            try {
                $plainKey = app(KeyVault::class)->retrievePlaintext($user, $savedKeyId);
            } catch (RuntimeException $e) {
                return response()->json(['error' => $e->getMessage()], 422);
            }
            if ($plainKey === null) {
                return response()->json(['error' => 'Saved SSH key not found.'], 404);
            }
        }

        $plainJumpKey = null;
        $savedJumpKeyId = trim((string) $request->input('saved_jump_key_id', ''));
        if ($jumpClaim !== null && $savedJumpKeyId !== '') {
            if (! config('webssh.allow_saved_keys', true)) {
                return response()->json(['error' => 'Saved SSH keys are disabled.'], 403);
            }
            try {
                $plainJumpKey = app(KeyVault::class)->retrievePlaintext($user, $savedJumpKeyId);
            } catch (RuntimeException $e) {
                return response()->json(['error' => $e->getMessage()], 422);
            }
            if ($plainJumpKey === null) {
                return response()->json(['error' => 'Saved jump host SSH key not found.'], 404);
            }
        }

        // Optional pluggable credential broker resolution (Issues #10, #17) — never returns secrets in plaintext.
        $credRef = '';
        $brokered = false;
        $brokerUser = null;
        $brokerPass = null;
        if ($wantBroker && $plainKey === null) {
            try {
                $resolvedCred = app(CredentialBroker::class)->resolve($device, $user);
            } catch (RuntimeException $e) {
                return response()->json(['error' => $e->getMessage()], 502);
            }
            if ($resolvedCred === null) {
                return response()->json(['error' => 'Credential broker returned no credentials for this device.'], 404);
            }
            $brokered = true;
            $credRef = $resolvedCred['ref'];
            $brokerUser = $resolvedCred['username'] !== '' ? $resolvedCred['username'] : null;
            if ($resolvedCred['private_key'] !== '') {
                $plainKey = $resolvedCred['private_key'];
            } elseif ($resolvedCred['password'] !== '') {
                $brokerPass = $resolvedCred['password'];
            }
        }

        // Consume single-use approval right before minting the ticket (after key/broker checks pass).
        if ($approvalToConsume !== null) {
            $consumeStatus = app(ChangeApprovalStore::class)->consumeForTicket($approvalToConsume, (int) $device->device_id, $approvalUid, null, $reason);
            if ($consumeStatus === 'storage_error') {
                return response()->json(['error' => ChangeApprovalStore::STORAGE_ERROR_MESSAGE], 503);
            }
            if ($consumeStatus !== 'ok') {
                return response()->json([
                    'error' => 'Approval request was already used, expired, or does not match this reason. Request a new approval.',
                    'sensitive_device' => true,
                ], 422);
            }
        }

        if ($breakGlass) {
            ChangeApprovalStore::notifyBreakGlass($device, $user, $reason);
        }

        try {
            $issued = TicketSigner::issue(
                [
                    'uid' => (int) ($user->user_id ?? $user->id ?? 0),
                    'user' => (string) ($user->username ?? 'user'),
                    'device_id' => (int) $device->device_id,
                    'hostname' => (string) ($device->hostname ?? $target['host']),
                    'host' => $target['host'],
                    'port' => $port,
                    'legacy' => $legacy,
                    'jump' => $jumpClaim,
                    'reason' => $reason,
                    'init_command' => $initCommand,
                    'allow_trust_new_hostkey' => WebSshPolicy::allows($user, 'trust_hostkey'),
                    'abilities' => WebSshPolicy::ticketAbilities($user),
                    'cmd_policy' => $cmdPolicy,
                    'cred_ref' => $credRef,
                    'brokered' => $brokered,
                    'broker_username' => $brokerUser ?? '',
                    'break_glass' => $breakGlass,
                    'approval_id' => $approvalToConsume ?? '',
                    'approver' => $approvalApprover,
                    'redact' => app(RedactionPolicy::class)->shouldRedact(),
                ],
                $secret,
                (int) config('webssh.ticket_ttl_seconds', 30),
                null,
                $approvalExpiresAt
            );
        } catch (\InvalidArgumentException) {
            return response()->json([
                'error' => 'Approval or grant window has expired. Request a new approval.',
                'sensitive_device' => true,
            ], 422);
        }

        $sealedKey = $plainKey !== null ? KeyVault::sealForProxy($plainKey, $secret, $issued['jti']) : null;
        $sealedPassword = $brokerPass !== null ? KeyVault::sealForProxy($brokerPass, $secret, $issued['jti']) : null;
        $sealedJumpKey = $plainJumpKey !== null ? KeyVault::sealForProxy($plainJumpKey, $secret, $issued['jti']) : null;

        // Log ticket issuance in LibreNMS's native device Eventlog (actual SSH start is logged by the proxy).
        if (config('webssh.eventlog_enabled', true) && class_exists(Eventlog::class)) {
            try {
                $via = $jumpClaim !== null ? ' via '.$jumpClaim['host'].':'.$jumpClaim['port'] : '';
                $reasonPart = $reason !== '' ? ' [Reason: '.$reason.']' : '';
                Eventlog::log(
                    'WebSSH ticket issued to '.((string) ($user->username ?? 'user')).' for '.$target['host'].':'.$port.$via.$reasonPart,
                    $device,
                    'webssh'
                );
            } catch (Throwable) {
                // Non-fatal if Eventlog schema differs.
            }
        }

        return response()->json([
            'ticket' => $issued['ticket'],
            'expires_at' => $issued['expires_at'],
            'ws_path' => (string) config('webssh.ws_path', '/plugin/webssh/ws'),
            'host' => $target['host'],
            'port' => $port,
            'jump' => $jumpClaim,
            'sealed_key' => $sealedKey,
            'sealed_password' => $sealedPassword,
            'broker_username' => $brokerUser,
            'cred_ref' => $credRef !== '' ? $credRef : null,
            'sealed_jump_key' => $sealedJumpKey,
        ]);
    }

    /** Return recent sessions for this device scoped to viewer permissions (JSON). */
    public function history(Device $device, Request $request, AuditLogReader $reader): JsonResponse
    {
        Gate::authorize('view', $device);
        abort_unless(
            WebSshServiceProvider::isEnabled()
            && config('webssh.audit_enabled', true)
            && WebSshPolicy::allows($request->user(), 'connect'),
            403
        );

        $rows = $reader->recent((int) $device->device_id, 30, $request->user());

        return response()->json(['rows' => $rows]);
    }

    /**
     * List devices the user can access so they can open another device in a new terminal tab.
     */
    public function searchDevices(Request $request, TargetResolver $resolver): JsonResponse
    {
        abort_unless(
            WebSshServiceProvider::isEnabled() && WebSshPolicy::allows($request->user(), 'connect'),
            403
        );

        $user = $request->user();
        $q = trim((string) $request->query('q', ''));
        $query = Device::query()
            ->with('location')
            ->select(['device_id', 'hostname', 'sysName', 'display', 'os', 'ip', 'location_id', 'status'])
            ->where('disabled', 0);
        if ($user !== null && method_exists(Device::class, 'scopeHasAccess')) {
            $query->hasAccess($user);
        }
        $query->orderBy('hostname')->limit(35);
        if ($q !== '') {
            $like = '%'.$q.'%';
            $binIp = filter_var($q, FILTER_VALIDATE_IP) !== false ? @inet_pton($q) : false;
            $query->where(static function ($sub) use ($like, $binIp): void {
                $sub->where('hostname', 'like', $like)
                    ->orWhere('sysName', 'like', $like)
                    ->orWhere('display', 'like', $like)
                    ->orWhere('os', 'like', $like)
                    ->orWhereHas('location', static function ($loc) use ($like): void {
                        $loc->where('location', 'like', $like);
                    });
                if ($binIp !== false) {
                    $sub->orWhere('ip', $binIp);
                }
            });
        }

        $prefs = app(UserPreferences::class);
        $devUsers = $prefs->getDeviceUsernames($user);
        $osRules = $prefs->getOsUsernames($user);
        $userSettings = $prefs->getSettings($user);
        $librenmsUser = (string) ($user?->username ?? '');
        $jumpHosts = app(JumpHostStore::class)->allForUser($user);

        $out = [];
        foreach ($query->get() as $dev) {
            if (! Gate::allows('view', $dev)) {
                continue;
            }
            $t = $resolver->resolve($dev);
            if ($t === null) {
                continue;
            }
            $defJump = $t['jump'] ?? JumpHostStore::matchAutoJump($jumpHosts, (string) $t['host']) ?? '';
            $resolvedUser = UserPreferences::resolveUsernameForDevice(
                $osRules,
                $userSettings,
                $dev->os ?? null,
                $librenmsUser,
                $t['username'] ?? null,
                $devUsers[(string) $dev->device_id] ?? null
            );
            $out[] = [
                'device_id' => (int) $dev->device_id,
                'hostname' => (string) $dev->hostname,
                'host' => $t['host'],
                'port' => $t['port'],
                'legacy' => (bool) ($t['legacy'] ?? false),
                'os' => (string) ($dev->os ?? ''),
                'location' => (string) ($dev->location?->location ?? ''),
                'status' => (bool) ($dev->status ?? true),
                'username' => $resolvedUser,
                'jump' => $defJump,
                'ticket_url' => route('device.webssh.ticket', ['device' => $dev->device_id]),
                'ssh_url' => route('device.webssh', ['device' => $dev->device_id]),
            ];
        }

        return response()->json(['devices' => $out]);
    }
}
