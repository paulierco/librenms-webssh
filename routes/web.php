<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshApprovalController;
use LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshAssetController;
use LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshAuditController;
use LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshBulkController;
use LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshDeviceController;
use LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshHostKeyController;
use LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshPreferencesController;
use LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshShareController;
use LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshStatusController;
use LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshWorkspaceController;

// Device tab view + short-lived signed WebSocket ticket endpoint.
Route::middleware(['web', 'auth'])->group(function (): void {
    Route::get('/device/{device}/webssh', [WebSshDeviceController::class, 'show'])
        ->whereNumber('device')
        ->name('device.webssh');

    Route::post('/device/{device}/webssh/ticket', [WebSshDeviceController::class, 'ticket'])
        ->middleware('throttle:60,1')
        ->whereNumber('device')
        ->name('device.webssh.ticket');

    Route::get('/device/{device}/webssh/history', [WebSshDeviceController::class, 'history'])
        ->whereNumber('device')
        ->name('device.webssh.history');

    Route::get('/plugin/webssh/proxy-status', [WebSshStatusController::class, 'show'])
        ->middleware('throttle:60,1')
        ->name('webssh.proxy_status');

    Route::get('/plugin/webssh/settings', [WebSshPreferencesController::class, 'index'])
        ->name('webssh.settings.index');

    Route::post('/plugin/webssh/settings', [WebSshPreferencesController::class, 'saveSettings'])
        ->name('webssh.settings.save');

    Route::post('/plugin/webssh/adhoc-policy', [WebSshPreferencesController::class, 'saveAdhocPolicy'])
        ->name('webssh.adhoc_policy.save');

    Route::post('/plugin/webssh/redaction-policy', [WebSshPreferencesController::class, 'saveRedactionPolicy'])
        ->name('webssh.redaction_policy.save');

    Route::get('/plugin/webssh/settings/export', [WebSshPreferencesController::class, 'export'])
        ->name('webssh.settings.export');

    Route::post('/plugin/webssh/settings/import', [WebSshPreferencesController::class, 'import'])
        ->name('webssh.settings.import');

    Route::post('/plugin/webssh/theme/iterm2', [WebSshPreferencesController::class, 'importIterm2Theme'])
        ->name('webssh.theme.iterm2');

    Route::get('/plugin/webssh/workspace', [WebSshWorkspaceController::class, 'index'])
        ->name('webssh.workspace.index');

    Route::get('/plugin/webssh/app', [WebSshWorkspaceController::class, 'app'])
        ->name('webssh.workspace.app');

    Route::get('/plugin/webssh/app/manifest.webmanifest', [WebSshWorkspaceController::class, 'manifest'])
        ->name('webssh.workspace.manifest');

    Route::get('/plugin/webssh/workspace/group/{group}', [WebSshWorkspaceController::class, 'groupDevices'])
        ->whereNumber('group')
        ->name('webssh.workspace.group');

    Route::get('/plugin/webssh/workspace/device/{device}/neighbors', [WebSshWorkspaceController::class, 'neighbors'])
        ->whereNumber('device')
        ->name('webssh.workspace.neighbors');

    Route::get('/plugin/webssh/workspace/device/{device}/snapshots', [WebSshWorkspaceController::class, 'listSnapshots'])
        ->whereNumber('device')
        ->name('webssh.workspace.snapshots.index');

    Route::post('/plugin/webssh/workspace/device/{device}/snapshots', [WebSshWorkspaceController::class, 'storeSnapshot'])
        ->whereNumber('device')
        ->name('webssh.workspace.snapshots.store');

    Route::delete('/plugin/webssh/workspace/snapshots/{id}', [WebSshWorkspaceController::class, 'destroySnapshot'])
        ->where('id', '[a-f0-9]{16}')
        ->name('webssh.workspace.snapshots.destroy');

    Route::post('/plugin/webssh/workspace/adhoc-ticket', [WebSshWorkspaceController::class, 'adhocTicket'])
        ->middleware('throttle:60,1')
        ->name('webssh.workspace.adhoc_ticket');

    Route::post('/plugin/webssh/workspace/favorites/{device}', [WebSshWorkspaceController::class, 'toggleFavorite'])
        ->whereNumber('device')
        ->name('webssh.workspace.favorite');

    Route::post('/plugin/webssh/workspace/layouts', [WebSshWorkspaceController::class, 'saveLayout'])
        ->name('webssh.workspace.save');

    Route::delete('/plugin/webssh/workspace/layouts/{id}', [WebSshWorkspaceController::class, 'destroyLayout'])
        ->where('id', '[a-f0-9]{12,24}')
        ->name('webssh.workspace.destroy');

    Route::get('/plugin/webssh/devices', [WebSshDeviceController::class, 'searchDevices'])
        ->name('webssh.devices.search');

    Route::get('/plugin/webssh/bulk', [WebSshBulkController::class, 'index'])
        ->name('webssh.bulk.index');

    Route::post('/plugin/webssh/bulk/jobs', [WebSshBulkController::class, 'startJob'])
        ->middleware('throttle:15,1')
        ->name('webssh.bulk.jobs.start');

    Route::get('/plugin/webssh/bulk/jobs/{jobId}', [WebSshBulkController::class, 'jobStatus'])
        ->where('jobId', '[a-f0-9]{16,40}')
        ->name('webssh.bulk.jobs.status');

    Route::post('/plugin/webssh/bulk/jobs/{jobId}/cancel', [WebSshBulkController::class, 'cancelJob'])
        ->where('jobId', '[a-f0-9]{16,40}')
        ->name('webssh.bulk.jobs.cancel');

    Route::post('/plugin/webssh/bulk/jobs/{jobId}/snapshot', [WebSshBulkController::class, 'saveSnapshot'])
        ->where('jobId', '[a-f0-9]{16,40}')
        ->name('webssh.bulk.jobs.snapshot');

    Route::post('/plugin/webssh/templates', [WebSshPreferencesController::class, 'storeTemplate'])
        ->name('webssh.templates.store');

    Route::post('/plugin/webssh/templates/{id}/apply', [WebSshPreferencesController::class, 'applyTemplate'])
        ->where('id', '[a-f0-9]{12,24}')
        ->name('webssh.templates.apply');

    Route::delete('/plugin/webssh/templates/{id}', [WebSshPreferencesController::class, 'destroyTemplate'])
        ->where('id', '[a-f0-9]{12,24}')
        ->name('webssh.templates.destroy');

    Route::post('/plugin/webssh/keys', [WebSshPreferencesController::class, 'storeKey'])
        ->middleware('throttle:30,1')
        ->name('webssh.keys.store');

    Route::delete('/plugin/webssh/keys/{id}', [WebSshPreferencesController::class, 'destroyKey'])
        ->where('id', '[a-f0-9]{12,24}')
        ->name('webssh.keys.destroy');

    Route::post('/plugin/webssh/jumps', [WebSshPreferencesController::class, 'storeJump'])
        ->name('webssh.jumps.store');

    Route::delete('/plugin/webssh/jumps/{id}', [WebSshPreferencesController::class, 'destroyJump'])
        ->where('id', 'user:[a-f0-9]{12,24}')
        ->name('webssh.jumps.destroy');

    Route::post('/plugin/webssh/os-usernames', [WebSshPreferencesController::class, 'storeOsUsername'])
        ->name('webssh.os_usernames.store');

    Route::delete('/plugin/webssh/os-usernames/{os}', [WebSshPreferencesController::class, 'destroyOsUsername'])
        ->where('os', '[a-z0-9][a-z0-9._-]{0,63}')
        ->name('webssh.os_usernames.destroy');

    Route::get('/plugin/webssh/history', [WebSshAuditController::class, 'index'])
        ->name('webssh.history');

    Route::get('/plugin/webssh/history/export.csv', [WebSshAuditController::class, 'exportCsv'])
        ->name('webssh.history.csv');

    Route::get('/plugin/webssh/active-sessions', [WebSshAuditController::class, 'activeSessions'])
        ->name('webssh.active_sessions');

    Route::post('/plugin/webssh/active-sessions/{session}/kill', [WebSshAuditController::class, 'killSession'])
        ->where('session', '[a-f0-9-]{16,64}')
        ->name('webssh.active_sessions.kill');

    Route::post('/plugin/webssh/active-sessions/{session}/watch', [WebSshAuditController::class, 'watchTicket'])
        ->middleware('throttle:60,1')
        ->where('session', '[a-f0-9-]{16,64}')
        ->name('webssh.active_sessions.watch');

    Route::post('/plugin/webssh/active-sessions/{session}/share', [WebSshShareController::class, 'createInvite'])
        ->middleware('throttle:15,1')
        ->where('session', '[a-f0-9-]{16,64}')
        ->name('webssh.share.create');

    Route::get('/plugin/webssh/join/{token}', [WebSshShareController::class, 'joinPage'])
        ->where('token', '[A-Za-z0-9._-]{20,2048}')
        ->name('webssh.share.join');

    Route::post('/plugin/webssh/join/{token}/ticket', [WebSshShareController::class, 'joinTicket'])
        ->middleware('throttle:60,1')
        ->where('token', '[A-Za-z0-9._-]{20,2048}')
        ->name('webssh.share.ticket');

    Route::get('/plugin/webssh/history/{session}/transcript', [WebSshAuditController::class, 'transcript'])
        ->where('session', '[a-f0-9-]{16,64}')
        ->name('webssh.transcript');

    Route::get('/plugin/webssh/history/{session}/details', [WebSshAuditController::class, 'details'])
        ->where('session', '[a-f0-9-]{16,64}')
        ->name('webssh.history.details');

    Route::get('/plugin/webssh/history/{session}/cast', [WebSshAuditController::class, 'cast'])
        ->where('session', '[a-f0-9-]{16,64}')
        ->name('webssh.cast');

    Route::get('/plugin/webssh/host-keys', [WebSshHostKeyController::class, 'index'])
        ->name('webssh.hostkeys.index');

    Route::post('/plugin/webssh/host-keys/approve', [WebSshHostKeyController::class, 'approve'])
        ->name('webssh.hostkeys.approve');

    Route::post('/plugin/webssh/host-keys/reject', [WebSshHostKeyController::class, 'reject'])
        ->name('webssh.hostkeys.reject');

    Route::post('/plugin/webssh/host-keys/scan', [WebSshHostKeyController::class, 'scan'])
        ->middleware('throttle:20,1')
        ->name('webssh.hostkeys.scan');

    Route::get('/plugin/webssh/approvals', [WebSshApprovalController::class, 'index'])
        ->name('webssh.approvals.index');

    Route::post('/plugin/webssh/approvals/grant', [WebSshApprovalController::class, 'grant'])
        ->name('webssh.approvals.grant');

    Route::post('/plugin/webssh/approvals/{id}/approve', [WebSshApprovalController::class, 'approve'])
        ->where('id', '[a-f0-9]{16}')
        ->name('webssh.approvals.approve');

    Route::post('/plugin/webssh/approvals/{id}/deny', [WebSshApprovalController::class, 'deny'])
        ->where('id', '[a-f0-9]{16}')
        ->name('webssh.approvals.deny');

    Route::post('/plugin/webssh/approvals/{id}/revoke', [WebSshApprovalController::class, 'revoke'])
        ->where('id', '[a-f0-9]{16}')
        ->name('webssh.approvals.revoke');

    // Locally bundled xterm.js assets (zero external CDN, zero vendor:publish needed).
    Route::get('/plugin/webssh/assets/{file}', WebSshAssetController::class)
        ->where('file', '[a-z0-9.-]+')
        ->name('webssh.asset');
});

// Internal token-authenticated ingest endpoint called by librenms-webssh-proxy (Issue #8).
Route::post('/plugin/webssh/internal/audit-ingest', [WebSshAuditController::class, 'ingest'])
    ->middleware('throttle:600,1')
    ->name('webssh.internal.audit_ingest');
