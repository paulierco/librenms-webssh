<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshAssetController;
use LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshAuditController;
use LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshDeviceController;

// Device tab view + short-lived signed WebSocket ticket endpoint.
Route::middleware(['web', 'auth'])->group(function (): void {
    Route::get('/device/{device}/webssh', [WebSshDeviceController::class, 'show'])
        ->whereNumber('device')
        ->name('device.webssh');

    Route::post('/device/{device}/webssh/ticket', [WebSshDeviceController::class, 'ticket'])
        ->whereNumber('device')
        ->name('device.webssh.ticket');

    Route::get('/plugin/webssh/history', [WebSshAuditController::class, 'index'])
        ->name('webssh.history');

    Route::get('/plugin/webssh/history/{session}/transcript', [WebSshAuditController::class, 'transcript'])
        ->where('session', '[a-f0-9-]{16,64}')
        ->name('webssh.transcript');

    // Locally bundled xterm.js assets (zero external CDN, zero vendor:publish needed).
    Route::get('/plugin/webssh/assets/{file}', WebSshAssetController::class)
        ->where('file', '[a-z0-9.-]+')
        ->name('webssh.asset');
});
