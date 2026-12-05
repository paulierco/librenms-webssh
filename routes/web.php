<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshAssetController;
use LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshAuditController;
use LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshDeviceController;
use LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshPreferencesController;

// Device tab view + short-lived signed WebSocket ticket endpoint.
Route::middleware(['web', 'auth'])->group(function (): void {
    Route::get('/device/{device}/webssh', [WebSshDeviceController::class, 'show'])
        ->whereNumber('device')
        ->name('device.webssh');

    Route::post('/device/{device}/webssh/ticket', [WebSshDeviceController::class, 'ticket'])
        ->whereNumber('device')
        ->name('device.webssh.ticket');

    Route::get('/device/{device}/webssh/history', [WebSshDeviceController::class, 'history'])
        ->whereNumber('device')
        ->name('device.webssh.history');

    Route::get('/plugin/webssh/settings', [WebSshPreferencesController::class, 'index'])
        ->name('webssh.settings.index');

    Route::post('/plugin/webssh/settings', [WebSshPreferencesController::class, 'saveSettings'])
        ->name('webssh.settings.save');

    Route::post('/plugin/webssh/snippets', [WebSshPreferencesController::class, 'storeSnippet'])
        ->name('webssh.snippets.store');

    Route::delete('/plugin/webssh/snippets/{id}', [WebSshPreferencesController::class, 'destroySnippet'])
        ->where('id', '[a-f0-9]{12,24}')
        ->name('webssh.snippets.destroy');

    Route::post('/plugin/webssh/keys', [WebSshPreferencesController::class, 'storeKey'])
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

    Route::get('/plugin/webssh/history/{session}/transcript', [WebSshAuditController::class, 'transcript'])
        ->where('session', '[a-f0-9-]{16,64}')
        ->name('webssh.transcript');

    // Locally bundled xterm.js assets (zero external CDN, zero vendor:publish needed).
    Route::get('/plugin/webssh/assets/{file}', WebSshAssetController::class)
        ->where('file', '[a-z0-9.-]+')
        ->name('webssh.asset');
});
