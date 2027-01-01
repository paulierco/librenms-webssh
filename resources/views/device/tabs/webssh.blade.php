@extends('layouts.librenmsv1')

@section('content')
<x-device.page :device="$device">
@php
    $target = $data['target'] ?? null;
    $userSettings = $data['userSettings'] ?? \LibreNMS\Plugins\WebSsh\Services\UserPreferences::defaults();
    $customTheme = $data['customTheme'] ?? null;
    $osUsernames = $data['osUsernames'] ?? [];
    $librenmsUser = (string) ($data['librenmsUser'] ?? '');
    $themes = $data['themes'] ?? \LibreNMS\Plugins\WebSsh\Services\UserPreferences::THEMES;
    $osGroups = $data['osGroups'] ?? \LibreNMS\Plugins\WebSsh\Services\UserPreferences::OS_GROUPS;
    $registeredOses = $data['registeredOses'] ?? [];
    $deviceOs = (string) ($data['deviceOs'] ?? '');
    $osLabels = array_merge($osGroups, $registeredOses);
    $history = $data['history'] ?? [];
    $defaultUser = $data['defaultUser'] ?? '';
    $wsPath = $data['wsPath'] ?? '/plugin/webssh/ws';
    $allowLegacy = !empty($data['allowLegacyCrypto']);
    $allowSavedKeys = !empty($data['allowSavedKeys']);
    $savedKeys = $data['savedKeys'] ?? [];
    $jumpHosts = $data['jumpHosts'] ?? [];
    $userJumpHosts = $data['userJumpHosts'] ?? [];
    $allowUserJumps = !empty($data['allowUserJumps']);
    $defaultJump = is_array($target) ? ($target['jump'] ?? '') : '';
    $auditEnabled = !empty($data['auditEnabled']);
    $isAdmin = !empty($data['isAdmin']);
    $canWatch = !empty($data['canWatch']) || $isAdmin;
    $allowShareRw = !empty($data['allowShareRw']);
    $canBreakGlass = !empty($data['canBreakGlass']);
    $isSensitiveDevice = !empty($data['isSensitiveDevice']);
    $sensitiveReasonPattern = (string) ($data['sensitiveReasonPattern'] ?? '^CHG-\d+');
    $deviceContext = is_array($data['deviceContext'] ?? null) ? $data['deviceContext'] : ['notes' => '', 'notes_required' => false, 'open_alerts' => 0, 'highest_severity' => 'ok', 'alerts_url' => '#'];
    $ctxNotes = (string) ($deviceContext['notes'] ?? '');
    $ctxAlerts = (int) ($deviceContext['open_alerts'] ?? 0);
    $ctxSev = (string) ($deviceContext['highest_severity'] ?? 'ok');
    $ctxReqAck = !empty($deviceContext['notes_required']);
    $ctxAlertsUrl = (string) ($deviceContext['alerts_url'] ?? '#');
@endphp
<link rel="stylesheet" href="{{ route('webssh.asset', ['file' => 'xterm.css', 'v' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion()]) }}">
<div class="row" data-webssh-root>
    <div class="col-md-12">
        @include('webssh::partials.styles')
        <style>
            .wssh-term-shell { border:1px solid #2b3240; border-radius:8px; overflow:hidden; background:#151921; position:relative; }
            .wssh-term-stage { position:relative; min-height:540px; background:#151921; }
            .wssh-term-shell.is-connected .wssh-term-stage { min-height:575px; }
            .wssh-term-shell.is-fullscreen .wssh-term-stage { flex:1; min-height:0; display:flex; flex-direction:column; }
            .wssh-adv-details .wssh-adv-caret { display:inline-block; transition:transform .15s ease; margin-right:4px; font-size:10px; }
            .wssh-adv-details[open] .wssh-adv-caret { transform:rotate(90deg); }
            .wssh-term-shell.is-fullscreen { position:fixed; inset:0; z-index:99999; border:0; border-radius:0; display:flex; flex-direction:column; box-shadow:none; }
            .wssh-term-bar { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:8px; padding:7px 12px; background:#1e2430; border-bottom:1px solid #2b3240; color:#c8d3e3; font-size:12px; }
            .wssh-term-bar-actions { display:flex; flex-wrap:wrap; gap:6px; align-items:center; }
            .wssh-search-bar { display:flex; flex-wrap:wrap; gap:6px; align-items:center; padding:6px 12px; background:#1a202c; border-bottom:1px solid #2b3240; color:#c8d3e3; font-size:12px; }
            .wssh-search-bar[hidden] { display:none!important; }
            .wssh-search-bar input { background:#151921; color:#dce4f0; border:1px solid #3a4457; border-radius:4px; padding:3px 8px; font-size:12px; width:220px; }
            .wssh-toast { font-size:11px; color:#62c462; margin-left:6px; opacity:0; transition:opacity .2s ease; }
            .wssh-toast.is-visible { opacity:1; }
            .wssh-timer { font-size:11px; opacity:.75; margin-left:8px; font-variant-numeric:tabular-nums; }
            .wssh-term-viewport { height:540px; padding:8px; }
            .wssh-term-shell.is-connected .wssh-term-viewport { height:575px; }
            .wssh-term-shell.is-split-active .wssh-term-viewport { height:540px; }
            .wssh-term-shell.is-fullscreen .wssh-term-viewport { flex:1; height:auto; min-height:0; }
            .wssh-term-viewport.is-split { display:grid; grid-template-columns:1fr 1fr; gap:6px; }
            .wssh-term-pane { position:relative; display:flex; flex-direction:column; width:100%; height:100%; min-width:0; min-height:0; overflow:hidden; }
            .wssh-term-host { flex:1; min-height:0; width:100%; overflow:hidden; }
            .wssh-term-viewport.is-split .wssh-term-pane { border:1px solid #2b3240; border-radius:4px; padding:4px; box-sizing:border-box; }
            .wssh-term-viewport.is-split .wssh-term-pane.is-focused { border-color:#58a6ff; }
            .wssh-session-strip { display:flex; align-items:center; gap:4px; padding:4px 10px; background:#141821; border-bottom:1px solid #2b3240; font-size:11px; }
            .wssh-session-tab { display:inline-flex; align-items:center; gap:6px; padding:3px 10px; border-radius:4px; border:1px solid transparent; background:transparent; color:#9aa7bd; cursor:pointer; }
            .wssh-session-tab.is-active { background:#232b3a; border-color:#3a4457; color:#eaf1fc; font-weight:600; }
            .wssh-session-tab .wssh-dot { width:7px; height:7px; border-radius:50%; background:#64748b; display:inline-block; }
            .wssh-session-tab[data-state="connected"] .wssh-dot { background:#22c55e; }
            .wssh-session-tab[data-state="connecting"] .wssh-dot { background:#f59e0b; }
            .wssh-session-tab[data-state="error"] .wssh-dot { background:#ef4444; }
            .wssh-sftp-drawer { padding:10px 12px; background:#1a202c; border-bottom:1px solid #2b3240; color:#dce4f0; font-size:12px; max-height:260px; overflow-y:auto; flex-shrink:0; position:relative; z-index:20; }
            .wssh-sftp-drawer[hidden] { display:none!important; }
            .wssh-sftp-drawer table { width:100%; font-size:11px; border-collapse:collapse; margin-top:6px; }
            .wssh-sftp-drawer th, .wssh-sftp-drawer td { padding:4px 6px; border-bottom:1px solid #2b3240; text-align:left; }
            .wssh-sftp-drawer a { color:#79b8ff; cursor:pointer; }
            .wssh-reconnect-bar { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:8px; padding:7px 12px; background:#231e24; border-bottom:1px solid #5a343b; color:#f3d2d6; font-size:12px; flex-shrink:0; position:relative; z-index:20; }
            .wssh-reconnect-bar[hidden] { display:none!important; }
            .wssh-dev-search-wrap { position:relative; display:inline-block; }
            .wssh-dev-results { position:absolute; top:100%; left:0; margin-top:3px; min-width:260px; max-height:240px; overflow-y:auto; background:#1e2430; border:1px solid #3a4457; border-radius:6px; box-shadow:0 8px 22px rgba(0,0,0,.45); z-index:100001; }
            .wssh-dev-results button { display:flex; width:100%; justify-content:space-between; align-items:center; gap:8px; padding:5px 9px; border:0; background:transparent; color:#dce4f0; font-size:11px; text-align:left; cursor:pointer; }
            .wssh-dev-results button:hover { background:#2c3649; }
        </style>

        <div class="wssh-wrap wssh-card" style="margin-top:12px">
            <div class="wssh-head">
                <div>
                    <h3><i class="fa fa-terminal wssh-head-icon" aria-hidden="true"></i>WebSSH Terminal</h3>
                    <div class="wssh-sub wssh-meta">
                        @if($target)<span>Target <code>{{ $target['host'] }}:{{ $target['port'] }}</code></span>@endif
                        @if($deviceOs !== '')<span class="label label-info">{{ $deviceOs }}</span>@endif
                        @if(!empty($device->hardware))<span class="label label-default">{{ $device->hardware }}</span>@endif
                    </div>
                </div>
                <div class="wssh-head-actions">
                    <span class="wssh-status" data-wssh-status data-state="idle">Disconnected</span>
                    @if($auditEnabled)
                        <a href="{{ route('webssh.history') }}" class="btn btn-default btn-xs"><i class="fa fa-history"></i> All sessions</a>
                    @endif
                </div>
            </div>
            <div>
                <div class="wssh-tabs" role="tablist">
                    <button type="button" role="tab" aria-selected="true" data-wssh-tab="terminal"><i class="fa fa-terminal"></i> Terminal</button>
                    @if($auditEnabled)
                        <button type="button" role="tab" aria-selected="false" data-wssh-tab="history"><i class="fa fa-history"></i> Session history (<span id="wssh-history-count">{{ count($history) }}</span>)</button>
                    @endif
                    <button type="button" role="tab" aria-selected="false" data-wssh-tab="settings"><i class="fa fa-sliders"></i> My settings</button>
                </div>

                {{-- Terminal pane --}}
                <div data-wssh-pane="terminal">
                    @if($target === null)
                        <div class="alert alert-warning">No resolvable management IP or hostname is configured for this device.</div>
                    @else
                        @if($isAdmin)
                            @include('webssh::partials.proxy-warning')
                        @endif
                        <div id="wssh-device-active-banner" class="wssh-banner" role="status" hidden></div>
                        @if($ctxNotes !== '' || $ctxAlerts > 0)
                            @php
                                $ctxAlertClass = $ctxSev === 'critical' ? 'alert-danger' : ($ctxAlerts > 0 || $ctxNotes !== '' ? 'alert-warning' : 'alert-info');
                                $ctxBadgeClass = $ctxSev === 'critical' ? 'label-danger' : 'label-warning';
                            @endphp
                            <div id="wssh-device-context-banner" class="alert {{ $ctxAlertClass }}" style="padding:9px 12px;margin-bottom:10px;font-size:12px">
                                <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:6px">
                                    <strong><i class="fa fa-exclamation-triangle"></i> Pre-connection notices</strong>
                                    @if($ctxAlerts > 0)
                                        <a href="{{ $ctxAlertsUrl }}" class="label {{ $ctxBadgeClass }}" style="text-decoration:none">
                                            {{ $ctxAlerts }} open alert{{ $ctxAlerts === 1 ? '' : 's' }} ({{ ucfirst($ctxSev) }})
                                        </a>
                                    @endif
                                </div>
                                @if($ctxNotes !== '')
                                    <div style="margin-top:4px;white-space:pre-wrap;word-break:break-word">{{ $ctxNotes }}</div>
                                    @if($ctxReqAck)
                                        <label style="display:inline-flex;align-items:center;gap:6px;margin-top:6px;font-weight:600;cursor:pointer">
                                            <input type="checkbox" id="wssh-notes-ack"> I have read the device notes above and want to connect
                                        </label>
                                        <div class="wssh-field-err" id="wssh-err-notes" role="alert" aria-live="assertive" hidden></div>
                                    @endif
                                @endif
                            </div>
                        @endif

                        <div class="wssh-term-shell" id="wssh-shell">
                            <div class="wssh-session-strip" id="wssh-session-strip">
                                <span id="wssh-session-tabs" style="display:inline-flex;gap:4px;flex-wrap:wrap"></span>
                                <button type="button" id="wssh-new-session" class="btn btn-default btn-xs" style="padding:1px 7px;font-size:11px" title="Open another terminal tab on this device"><i class="fa fa-plus"></i> New tab</button>
                                <button type="button" id="wssh-split-toggle" class="btn btn-default btn-xs" style="padding:1px 7px;font-size:11px" title="Toggle side-by-side split-screen view"><i class="fa fa-columns"></i> Split</button>
                                <div class="wssh-dev-search-wrap">
                                    <input type="text" id="wssh-device-search" name="wssh_dev_lookup" class="form-control input-sm" autocomplete="off" readonly onfocus="this.removeAttribute('readonly')" placeholder="+ Search device…" style="height:22px;padding:0 7px;font-size:11px;width:165px;background:#1e2430;color:#dce4f0;border-color:#3a4457" title="Search any LibreNMS device by hostname, sysName, or OS to open in a new tab">
                                    <div id="wssh-device-results" class="wssh-dev-results" hidden></div>
                                </div>
                                <label id="wssh-broadcast-wrap" style="margin:0 0 0 auto;font-size:11px;color:#93c5fd;cursor:pointer;font-weight:normal" hidden title="Send keystrokes to all connected terminal tabs simultaneously">
                                    <input id="wssh-broadcast" type="checkbox" style="vertical-align:middle;margin:0 4px 0 0"> Broadcast input
                                </label>
                            </div>
                            <div class="wssh-term-bar">
                                <span>
                                    <i class="fa fa-terminal"></i>
                                    <strong id="wssh-bar-hostname" style="margin-left:4px">{{ $device->hostname }}</strong>
                                    <span id="wssh-bar-host" style="opacity:.65;margin-left:6px">{{ $target['host'] }}</span>
                                    <span id="wssh-jump-badge" class="label label-info" style="font-size:10px;margin-left:6px" hidden></span>
                                    <span id="wssh-hk-badge" class="label label-success" style="font-size:10px;margin-left:6px;cursor:pointer" hidden></span>
                                    <span id="wssh-watchers-badge" class="label label-warning" style="font-size:10px;margin-left:6px" hidden></span>
                                    <span class="wssh-timer" id="wssh-timer" hidden>00:00</span>
                                    <span class="wssh-toast" id="wssh-toast" aria-live="polite"></span>
                                </span>
                                <div class="wssh-term-bar-actions">
                                    <button type="button" class="btn btn-default btn-xs" id="wssh-search-toggle" title="Find in terminal (Ctrl+F)"><i class="fa fa-search"></i></button>
                                    <button type="button" class="btn btn-default btn-xs" id="wssh-copy-toggle" aria-pressed="{{ !empty($userSettings['copy_on_select']) ? 'true' : 'false' }}" title="Automatically copy highlighted terminal text">Copy-on-select: {{ !empty($userSettings['copy_on_select']) ? 'On' : 'Off' }}</button>
                                    <button type="button" class="btn btn-default btn-xs" id="wssh-paste" title="Paste clipboard into terminal"><i class="fa fa-clipboard"></i> Paste</button>
                                    <button type="button" class="btn btn-default btn-xs" id="wssh-font-dec" title="Decrease font size">A−</button>
                                    <button type="button" class="btn btn-default btn-xs" id="wssh-font-inc" title="Increase font size">A+</button>
                                    <button type="button" class="btn btn-default btn-xs" id="wssh-sftp-toggle" hidden title="Browse / transfer files over SFTP"><i class="fa fa-folder-open"></i> Files</button>
                                    <button type="button" class="btn btn-default btn-xs" id="wssh-clear" title="Clear screen">Clear</button>
                                    <button type="button" class="btn btn-default btn-xs" id="wssh-download" title="Download current terminal output"><i class="fa fa-download"></i> Log</button>
                                    <button type="button" class="btn btn-default btn-xs" id="wssh-fullscreen" title="Toggle fullscreen"><i class="fa fa-arrows-alt"></i></button>
                                    <button type="button" class="btn btn-primary btn-xs" id="wssh-bar-reconnect" hidden title="Reconnect SSH session"><i class="fa fa-refresh"></i> Reconnect</button>
                                    <button type="button" class="btn btn-danger btn-xs" id="wssh-bar-disconnect" hidden title="Disconnect SSH session"><i class="fa fa-power-off"></i> Disconnect</button>
                                </div>
                            </div>
                            <div class="wssh-sftp-drawer" id="wssh-sftp-drawer" hidden>
                                <div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;justify-content:space-between">
                                    <div style="display:flex;gap:6px;align-items:center;flex:1;min-width:220px">
                                        <button type="button" class="btn btn-default btn-xs" id="wssh-sftp-up" title="Parent directory"><i class="fa fa-level-up"></i> Up</button>
                                        <input type="text" id="wssh-sftp-path" value="." class="form-control input-sm" style="height:24px;font-size:11px;background:#151921;color:#dce4f0;border-color:#3a4457;max-width:340px">
                                        <button type="button" class="btn btn-default btn-xs" id="wssh-sftp-go">Go</button>
                                    </div>
                                    <div style="display:flex;gap:6px;align-items:center">
                                        <input type="file" id="wssh-sftp-file" style="font-size:11px;max-width:190px;color:#dce4f0">
                                        <button type="button" class="btn btn-primary btn-xs" id="wssh-sftp-upload"><i class="fa fa-upload"></i> Upload</button>
                                        <button type="button" class="btn btn-default btn-xs" id="wssh-sftp-close">×</button>
                                    </div>
                                </div>
                                <div id="wssh-sftp-status" style="font-size:11px;margin-top:4px;color:#93c5fd"></div>
                                <div id="wssh-sftp-list"></div>
                            </div>
                            <div class="wssh-search-bar" id="wssh-search-bar" hidden>
                                <input type="search" id="wssh-search-input" placeholder="Search terminal output…" aria-label="Search terminal output">
                                <button type="button" class="btn btn-default btn-xs" id="wssh-search-prev" title="Previous match">▲ Prev</button>
                                <button type="button" class="btn btn-default btn-xs" id="wssh-search-next" title="Next match">▼ Next</button>
                                <button type="button" class="btn btn-default btn-xs" id="wssh-search-close" title="Close search (Esc)">×</button>
                            </div>
                            <div class="wssh-term-stage">
                                <div id="wssh-terminal" class="wssh-term-viewport"></div>
                                <div id="wssh-signin-overlay" class="wssh-signin-overlay">
                                    <form id="wssh-connect-form" class="wssh-signin-card" autocomplete="on" novalidate>
                                        <h4 class="wssh-signin-title" id="wssh-signin-title">Sign in to {{ $device->hostname }}</h4>

                                        <div id="wssh-error" class="alert alert-danger" role="alert" aria-live="assertive" style="padding:8px 10px;margin-bottom:12px;font-size:12px" hidden></div>
                                        <div id="wssh-approval-banner" class="alert alert-warning" role="alert" aria-live="assertive" style="padding:8px 10px;margin-bottom:12px;font-size:12px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px" hidden>
                                            <span id="wssh-approval-msg"></span>
                                            <button type="button" id="wssh-approval-retry" class="btn btn-primary btn-xs"><i class="fa fa-refresh"></i> Retry with approval</button>
                                        </div>
                                        <div id="wssh-hostkey-banner" class="alert alert-danger" role="alert" aria-live="assertive" style="padding:8px 10px;margin-bottom:12px;font-size:12px;display:flex;flex-direction:column;align-items:flex-start;gap:8px" hidden>
                                            <span id="wssh-hostkey-msg" style="word-break:break-word"></span>
                                            <button type="button" id="wssh-trust-new-key" class="btn btn-warning btn-xs"><i class="fa fa-shield"></i> Trust new key &amp; reconnect</button>
                                        </div>

                                        <div id="wssh-otp-box" class="wssh-otp-box" role="region" aria-label="One-time verification code" hidden>
                                            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:6px">
                                                <strong id="wssh-otp-title" style="font-size:13px">Verification code</strong>
                                                <span id="wssh-otp-timer" style="font-size:11px;color:var(--wssh-muted);font-variant-numeric:tabular-nums"></span>
                                            </div>
                                            <p id="wssh-otp-instructions" style="font-size:12px;margin:0 0 8px;white-space:pre-wrap;color:var(--wssh-muted)" hidden></p>
                                            <div id="wssh-otp-fields"></div>
                                            <div style="display:flex;gap:8px;margin-top:8px">
                                                <button type="button" id="wssh-otp-submit" class="btn btn-primary btn-sm" style="flex:1">Verify</button>
                                                <button type="button" id="wssh-otp-cancel" class="btn btn-default btn-sm">Cancel</button>
                                            </div>
                                        </div>

                                        <div id="wssh-signin-fields">
                                            <div class="wssh-auth-seg" role="group" aria-label="Sign-in method" style="grid-template-columns:repeat({{ $allowSavedKeys ? 3 : 2 }}, 1fr)">
                                                <button type="button" data-wssh-auth-btn="password" aria-pressed="true">Password</button>
                                                @if($allowSavedKeys)
                                                    <button type="button" data-wssh-auth-btn="saved_key" aria-pressed="false">Saved key</button>
                                                @endif
                                                <button type="button" data-wssh-auth-btn="key" aria-pressed="false">Paste key</button>
                                            </div>
                                            <select id="wssh-auth-mode" class="form-control input-sm" hidden aria-hidden="true" tabindex="-1">
                                                <option value="password" selected>Password</option>
                                                @if($allowSavedKeys)
                                                    <option value="saved_key">Saved SSH Key</option>
                                                @endif
                                                <option value="key">SSH Private Key (paste)</option>
                                            </select>

                                            <div class="wssh-signin-field">
                                                <label for="wssh-user">Username</label>
                                                <input id="wssh-user" name="username" type="text" class="form-control input-sm" value="{{ $defaultUser }}" placeholder="admin" maxlength="128" autocomplete="username" required>
                                                <div class="wssh-field-err" id="wssh-err-user" role="alert" aria-live="assertive" hidden></div>
                                            </div>

                                            <div class="wssh-signin-field" data-wssh-pw-wrap>
                                                <label for="wssh-pass">Password</label>
                                                <input id="wssh-pass" name="password" type="password" class="form-control input-sm" placeholder="Session password" autocomplete="current-password">
                                                <div class="wssh-field-err" id="wssh-err-pass" role="alert" aria-live="assertive" hidden></div>
                                            </div>

                                            @if($allowSavedKeys)
                                                <div class="wssh-signin-field" data-wssh-saved-key-wrap hidden>
                                                    <label for="wssh-saved-key">Saved key</label>
                                                    <select id="wssh-saved-key" class="form-control input-sm">
                                                        <option value="">Select saved key…</option>
                                                        @foreach($savedKeys as $sk)
                                                            <option value="{{ $sk['id'] }}">{{ $sk['name'] }} ({{ $sk['fingerprint'] }})</option>
                                                        @endforeach
                                                    </select>
                                                    <div class="wssh-field-err" id="wssh-err-saved-key" role="alert" aria-live="assertive" hidden></div>
                                                </div>
                                                <div class="wssh-signin-field" data-wssh-saved-pass-wrap hidden>
                                                    <label for="wssh-saved-passphrase">Key passphrase (if any)</label>
                                                    <input id="wssh-saved-passphrase" type="password" class="form-control input-sm" placeholder="Optional" autocomplete="off">
                                                </div>
                                            @endif

                                            <div data-wssh-key-wrap hidden>
                                                <div class="wssh-signin-field">
                                                    <label for="wssh-key">Private key (PEM / OpenSSH)</label>
                                                    <textarea id="wssh-key" class="form-control input-sm" rows="4" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" autocomplete="off"></textarea>
                                                    <div class="wssh-field-err" id="wssh-err-key" role="alert" aria-live="assertive" hidden></div>
                                                </div>
                                                <div class="wssh-signin-field">
                                                    <label for="wssh-passphrase">Key passphrase (optional)</label>
                                                    <input id="wssh-passphrase" type="password" class="form-control input-sm" placeholder="Passphrase" autocomplete="off">
                                                </div>
                                                @if($allowSavedKeys)
                                                    <div class="wssh-signin-field">
                                                        <label style="font-weight:normal;display:inline-flex;align-items:center;gap:6px;cursor:pointer">
                                                            <input id="wssh-save-key-check" type="checkbox" style="margin:0"> Save encrypted key to my account
                                                        </label>
                                                        <input id="wssh-save-key-name" type="text" class="form-control input-sm" maxlength="64" placeholder="Key name (e.g. Core switches)" style="margin-top:6px" hidden>
                                                    </div>
                                                @endif
                                            </div>

                                            @if($isSensitiveDevice)
                                                <div class="wssh-signin-field" id="wssh-reason-field">
                                                    <label for="wssh-reason">Reason / Ticket (required)</label>
                                                    <input id="wssh-reason" type="text" class="form-control input-sm" maxlength="120" placeholder="Matches {{ $sensitiveReasonPattern }}">
                                                    <small id="wssh-reason-hint" class="text-warning" style="display:block;font-size:10px;margin-top:3px">Required pattern: <code>{{ $sensitiveReasonPattern }}</code></small>
                                                    <div class="wssh-field-err" id="wssh-err-reason" role="alert" aria-live="assertive" hidden></div>
                                                </div>
                                                @if($canBreakGlass)
                                                    <div class="wssh-signin-field" id="wssh-break-glass-wrap" style="display:flex;flex-direction:column;gap:6px">
                                                        <label style="display:inline-flex;align-items:center;gap:6px;font-size:12px;margin:0;color:var(--wssh-err);cursor:pointer" title="Emergency bypass (logged and notifies admins)">
                                                            <input id="wssh-break-glass" type="checkbox" style="margin:0"> Emergency access (break-glass)
                                                        </label>
                                                        <input id="wssh-break-glass-reason" type="text" class="form-control input-sm" maxlength="100" placeholder="Emergency justification" style="display:none">
                                                    </div>
                                                @endif
                                            @endif

                                            <button type="submit" id="wssh-btn-connect" class="btn btn-primary wssh-signin-submit"><i class="fa fa-plug"></i> Connect</button>
                                            <button type="button" id="wssh-btn-disconnect" class="btn btn-danger wssh-signin-submit" style="margin-top:6px" hidden><i class="fa fa-power-off"></i> Disconnect</button>

                                            <details class="wssh-adv-details" id="wssh-advanced-details" @if($defaultJump !== '') open @endif>
                                                <summary><i class="fa fa-chevron-right wssh-adv-caret" aria-hidden="true"></i> Port, jump host and reason</summary>
                                                <div class="wssh-adv-body">
                                                    <div class="wssh-signin-field">
                                                        <label for="wssh-port">Port</label>
                                                        <input id="wssh-port" type="number" class="form-control input-sm" min="1" max="65535" value="{{ $target['port'] }}">
                                                        <div class="wssh-field-err" id="wssh-err-port" role="alert" aria-live="assertive" hidden></div>
                                                    </div>
                                                    @if(count($jumpHosts) > 0 || $allowUserJumps)
                                                        <div class="wssh-signin-field">
                                                            <label for="wssh-jump">Jump host</label>
                                                            <select id="wssh-jump" class="form-control input-sm">
                                                                <option value="">Direct (no jump)</option>
                                                                @foreach($jumpHosts as $jh)
                                                                    <option value="{{ $jh['id'] }}" data-default-user="{{ $jh['username'] ?? '' }}" data-saved-key="{{ $jh['saved_key_id'] ?? '' }}" @selected($defaultJump === $jh['id'])>
                                                                        {{ $jh['name'] }} ({{ $jh['host'] }}:{{ $jh['port'] }})
                                                                    </option>
                                                                @endforeach
                                                            </select>
                                                            <div class="wssh-field-err" id="wssh-err-jump" role="alert" aria-live="assertive" hidden></div>
                                                        </div>
                                                        <div class="wssh-key-box" data-wssh-jump-auth-wrap @if($defaultJump === '') hidden @endif style="margin-top:0">
                                                            <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:6px">
                                                                <strong style="font-size:12px"><i class="fa fa-random"></i> Jump host login</strong>
                                                                <label style="font-size:11px;margin:0;font-weight:normal;cursor:pointer">
                                                                    <input id="wssh-jump-same" type="checkbox" checked> Reuse device login
                                                                </label>
                                                            </div>
                                                            <div data-wssh-jump-creds hidden style="margin-top:8px">
                                                                <div class="wssh-signin-field">
                                                                    <label for="wssh-jump-auth-mode">Jump auth</label>
                                                                    <select id="wssh-jump-auth-mode" class="form-control input-sm">
                                                                        <option value="password" selected>Password</option>
                                                                        @if($allowSavedKeys)
                                                                            <option value="saved_key">Saved SSH Key</option>
                                                                        @endif
                                                                        <option value="key">SSH Private Key (paste)</option>
                                                                    </select>
                                                                </div>
                                                                <div class="wssh-signin-field">
                                                                    <label for="wssh-jump-user">Jump username</label>
                                                                    <input id="wssh-jump-user" type="text" class="form-control input-sm" value="{{ $defaultUser }}" placeholder="bastion-user" maxlength="128" autocomplete="off">
                                                                </div>
                                                                <div class="wssh-signin-field" data-wssh-jump-pw-wrap>
                                                                    <label for="wssh-jump-pass">Jump password</label>
                                                                    <input id="wssh-jump-pass" type="password" class="form-control input-sm" placeholder="Jump password" autocomplete="off">
                                                                </div>
                                                                @if($allowSavedKeys)
                                                                    <div class="wssh-signin-field" data-wssh-jump-saved-key-wrap hidden>
                                                                        <label for="wssh-jump-saved-key">Jump saved key</label>
                                                                        <select id="wssh-jump-saved-key" class="form-control input-sm">
                                                                            <option value="">Select saved key…</option>
                                                                            @foreach($savedKeys as $sk)
                                                                                <option value="{{ $sk['id'] }}">{{ $sk['name'] }} ({{ $sk['fingerprint'] }})</option>
                                                                            @endforeach
                                                                        </select>
                                                                    </div>
                                                                    <div class="wssh-signin-field" data-wssh-jump-saved-pass-wrap hidden>
                                                                        <label for="wssh-jump-saved-passphrase">Key passphrase</label>
                                                                        <input id="wssh-jump-saved-passphrase" type="password" class="form-control input-sm" placeholder="Optional" autocomplete="off">
                                                                    </div>
                                                                @endif
                                                                <div data-wssh-jump-key-wrap hidden>
                                                                    <div class="wssh-signin-field">
                                                                        <label for="wssh-jump-key">Jump private key (PEM / OpenSSH)</label>
                                                                        <textarea id="wssh-jump-key" class="form-control input-sm" rows="3" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" autocomplete="off"></textarea>
                                                                    </div>
                                                                    <div class="wssh-signin-field">
                                                                        <label for="wssh-jump-passphrase">Jump key passphrase (optional)</label>
                                                                        <input id="wssh-jump-passphrase" type="password" class="form-control input-sm" placeholder="Passphrase" autocomplete="off">
                                                                    </div>
                                                                </div>
                                                                <div class="wssh-field-err" id="wssh-err-jump-creds" role="alert" aria-live="assertive" hidden></div>
                                                            </div>
                                                        </div>
                                                    @endif
                                                    @if(!$isSensitiveDevice)
                                                        <div class="wssh-signin-field" id="wssh-reason-field">
                                                            <label for="wssh-reason">Reason / Ticket (optional)</label>
                                                            <input id="wssh-reason" type="text" class="form-control input-sm" maxlength="120" placeholder="e.g. CHG-1245">
                                                            <small id="wssh-reason-hint" class="text-warning" style="display:none;font-size:10px;margin-top:3px">Required pattern: <code>{{ $sensitiveReasonPattern }}</code></small>
                                                            <div class="wssh-field-err" id="wssh-err-reason" role="alert" aria-live="assertive" hidden></div>
                                                        </div>
                                                        @if($canBreakGlass)
                                                            <div class="wssh-signin-field" id="wssh-break-glass-wrap" style="display:none;flex-direction:column;gap:6px">
                                                                <label style="display:inline-flex;align-items:center;gap:6px;font-size:12px;margin:0;color:var(--wssh-err);cursor:pointer" title="Emergency bypass (logged and notifies admins)">
                                                                    <input id="wssh-break-glass" type="checkbox" style="margin:0"> Emergency access (break-glass)
                                                                </label>
                                                                <input id="wssh-break-glass-reason" type="text" class="form-control input-sm" maxlength="100" placeholder="Emergency justification" style="display:none">
                                                            </div>
                                                        @endif
                                                    @endif
                                                    @if($allowLegacy)
                                                        <div class="wssh-signin-field" style="margin-bottom:4px">
                                                            <label style="display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:normal;margin:0;cursor:pointer" title="Enable legacy SSH KEX/ciphers for older network switches">
                                                                <input id="wssh-legacy" type="checkbox" style="margin:0" @checked(!empty($target['legacy']))> Older encryption (legacy SSH)
                                                            </label>
                                                        </div>
                                                    @endif
                                                </div>
                                            </details>
                                        </div>

                                        <p class="wssh-signin-note">
                                            Your password is used for this session only. It is never saved. Idle timeout: {{ round(($data['idleTimeout'] ?? 3600) / 60) }} min.
                                        </p>
                                    </form>
                                </div>
                            </div>
                        </div>
                    @endif
                </div>

                {{-- Device session history pane --}}
                @if($auditEnabled)
                <div data-wssh-pane="history" hidden>
                    <p class="text-muted" style="font-size:12px;margin-bottom:10px">
                        {{ $isAdmin ? 'Admin view: showing all users’ recorded sessions on this device.' : 'Showing your recorded sessions on this device.' }}
                    </p>
                    <div id="wssh-history-container">
                        @if(count($history) === 0)
                            <p class="text-muted">No recorded SSH sessions for this device yet.</p>
                        @else
                            <div class="table-responsive">
                                <table class="wssh-table">
                                    <thead>
                                        <tr>
                                            <th>Started (UTC)</th>
                                            <th>LibreNMS user</th>
                                            <th>SSH user</th>
                                            <th>Target</th>
                                            <th>Auth</th>
                                            <th>Duration</th>
                                            <th>Status</th>
                                            <th class="text-right">Transcript</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        @foreach($history as $row)
                                            @php
                                                $dur = (int) ($row['duration_s'] ?? 0);
                                                $durLabel = $dur >= 3600
                                                    ? sprintf('%dh %dm', intdiv($dur, 3600), intdiv($dur % 3600, 60))
                                                    : ($dur >= 60 ? sprintf('%dm %ds', intdiv($dur, 60), $dur % 60) : $dur.'s');
                                            @endphp
                                            <tr>
                                                <td class="text-nowrap">{{ isset($row['started_at']) ? str_replace(['T', 'Z'], [' ', ''], substr((string) $row['started_at'], 0, 19)) : '—' }}</td>
                                                <td>{{ $row['user'] ?? '—' }}</td>
                                                <td><code>{{ $row['ssh_user'] ?? '—' }}</code></td>
                                                <td>
                                                    <code>{{ ($row['host'] ?? '').':'.($row['port'] ?? 22) }}</code>
                                                    @if(!empty($row['jump_host']))
                                                        <br><small class="text-muted">via {{ $row['jump_host'] }}</small>
                                                    @endif
                                                </td>
                                                <td>{{ $row['auth_method'] ?? '—' }}</td>
                                                <td class="text-nowrap">{{ $durLabel }}</td>
                                                <td>{{ $row['status'] ?? '—' }}</td>
                                                <td class="text-right text-nowrap">
                                                    @if(!empty($row['has_transcript']) && !empty($row['session_id']))
                                                        <button type="button" class="btn btn-default btn-xs"
                                                                data-wssh-view-transcript
                                                                data-url="{{ route('webssh.transcript', ['session' => $row['session_id']]) }}"
                                                                data-download="{{ route('webssh.transcript', ['session' => $row['session_id'], 'download' => 1]) }}"
                                                                data-label="{{ $device->hostname.' · '.($row['user'] ?? '').' · '.substr((string) ($row['started_at'] ?? ''), 0, 19) }}">View</button>
                                                        <a class="btn btn-default btn-xs" href="{{ route('webssh.transcript', ['session' => $row['session_id'], 'download' => 1]) }}">Download</a>
                                                    @else
                                                        <span class="text-muted">—</span>
                                                    @endif
                                                </td>
                                            </tr>
                                        @endforeach
                                    </tbody>
                                </table>
                            </div>
                        @endif
                    </div>
                </div>
                @endif

                {{-- Per-user settings pane --}}
                <div data-wssh-pane="settings" hidden>
                    <div class="wssh-settings-card">
                        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:4px">
                            <h4 style="margin:0">My terminal preferences</h4>
                            <a href="{{ route('webssh.settings.index') }}" class="btn btn-default btn-xs"><i class="fa fa-external-link"></i> Full settings (Backup, Templates &amp; iTerm2 import)</a>
                        </div>
                        <p class="text-muted" style="font-size:12px;margin-bottom:10px">Saved to your LibreNMS account so they follow you across browsers. Passwords and key passphrases are never stored.</p>
                        <form id="wssh-prefs-form" class="form-inline" style="display:flex;flex-wrap:wrap;gap:10px 14px;align-items:flex-end">
                            <div class="form-group">
                                <label for="wssh-pref-user" style="display:block;font-size:11px">Default SSH username</label>
                                <input id="wssh-pref-user" type="text" class="form-control input-sm" maxlength="128" value="{{ $userSettings['default_username'] }}" placeholder="Leave blank for LibreNMS username" style="width:210px">
                            </div>
                            <div class="form-group">
                                <label for="wssh-pref-theme" style="display:block;font-size:11px">Terminal color theme</label>
                                <select id="wssh-pref-theme" class="form-control input-sm">
                                    @foreach($themes as $themeKey => $themeLabel)
                                        <option value="{{ $themeKey }}" @selected(($userSettings['theme'] ?? 'tokyo-night') === $themeKey)>{{ $themeLabel }}</option>
                                    @endforeach
                                </select>
                            </div>
                            <div class="form-group">
                                <label for="wssh-pref-font" style="display:block;font-size:11px">Font size (px)</label>
                                <input id="wssh-pref-font" type="number" class="form-control input-sm" min="10" max="22" value="{{ (int) ($userSettings['font_size'] ?? 13) }}" style="width:85px">
                            </div>
                            <div class="form-group">
                                <label for="wssh-pref-scrollback" style="display:block;font-size:11px">Scrollback (lines)</label>
                                <input id="wssh-pref-scrollback" type="number" class="form-control input-sm" min="1000" max="50000" step="1000" value="{{ (int) ($userSettings['scrollback'] ?? 20000) }}" style="width:105px">
                            </div>
                            <div class="checkbox" style="margin-bottom:5px">
                                <label style="font-size:12px">
                                    <input id="wssh-pref-copy" type="checkbox" @checked(!empty($userSettings['copy_on_select']))> Copy on select
                                </label>
                            </div>
                            <div class="checkbox" style="margin-bottom:5px">
                                <label style="font-size:12px" title="Ask for confirmation before sending destructive commands like reload, reboot, write erase, or rm -rf">
                                    <input id="wssh-pref-danger" type="checkbox" @checked($userSettings['danger_guard'] ?? true)> Confirm dangerous commands
                                </label>
                            </div>
                            <button type="submit" class="btn btn-primary btn-sm">Save preferences</button>
                            <span id="wssh-prefs-msg" class="text-success" style="font-size:12px"></span>
                        </form>
                    </div>

                    <div class="wssh-settings-card">
                        <h4>SSH username by device OS</h4>
                        <p class="text-muted" style="font-size:12px;margin-bottom:10px">Override your default SSH username per LibreNMS OS (for example: use your LibreNMS / RADIUS username <code>{{ $librenmsUser !== '' ? $librenmsUser : 'your-user' }}</code> on switches and a custom username like <code>root</code> on Linux servers).</p>
                        <form id="wssh-osuser-form" class="form-inline" style="display:flex;flex-wrap:wrap;gap:8px 10px;align-items:flex-end;margin-bottom:12px">
                            <div class="form-group">
                                <label for="wssh-ou-os" style="display:block;font-size:11px">Device OS</label>
                                <select id="wssh-ou-os" class="form-control input-sm">
                                    @if(count($registeredOses) > 0)
                                        <optgroup label="Registered LibreNMS device OSes">
                                            @foreach($registeredOses as $osSlug => $osLabel)
                                                <option value="{{ $osSlug }}" @selected($deviceOs !== '' && $deviceOs === $osSlug)>{{ $osLabel }}</option>
                                            @endforeach
                                        </optgroup>
                                    @endif
                                    <optgroup label="OS families (all variants)">
                                        @foreach($osGroups as $osKey => $osLabel)
                                            @if($osKey !== 'all')
                                                <option value="{{ $osKey }}">{{ $osLabel }}</option>
                                            @endif
                                        @endforeach
                                    </optgroup>
                                </select>
                            </div>
                            <div class="form-group">
                                <label for="wssh-ou-mode" style="display:block;font-size:11px">SSH username</label>
                                <select id="wssh-ou-mode" class="form-control input-sm">
                                    <option value="librenms" selected>Use my LibreNMS username ({{ $librenmsUser !== '' ? $librenmsUser : 'current user' }})</option>
                                    <option value="custom">Custom username…</option>
                                </select>
                            </div>
                            <div class="form-group" data-wssh-ou-custom-wrap hidden>
                                <label for="wssh-ou-user" style="display:block;font-size:11px">Custom username</label>
                                <input id="wssh-ou-user" type="text" class="form-control input-sm" maxlength="128" placeholder="e.g. admin or root" style="width:165px">
                            </div>
                            <button type="submit" class="btn btn-primary btn-sm"><i class="fa fa-plus"></i> Save rule</button>
                            <span id="wssh-ou-msg" style="font-size:12px"></span>
                        </form>
                        <div class="table-responsive">
                            <table class="wssh-table" id="wssh-osuser-table">
                                <thead>
                                    <tr><th>Device OS</th><th>SSH username</th><th class="text-right">Action</th></tr>
                                </thead>
                                <tbody>
                                    @forelse($osUsernames as $rule)
                                        <tr data-osuser-row="{{ $rule['os'] }}">
                                            <td>{{ $osLabels[$rule['os']] ?? $rule['os'] }}</td>
                                            <td>
                                                @if($rule['mode'] === 'librenms')
                                                    <span class="label label-info">LibreNMS user</span> <code>{{ $librenmsUser }}</code>
                                                @else
                                                    <code>{{ $rule['username'] }}</code>
                                                @endif
                                            </td>
                                            <td class="text-right">
                                                <button type="button" class="btn btn-danger btn-xs" data-wssh-del-osuser="{{ $rule['os'] }}">Delete</button>
                                            </td>
                                        </tr>
                                    @empty
                                        <tr data-osuser-empty><td colspan="3" class="text-muted">No per-OS username rules saved yet.</td></tr>
                                    @endforelse
                                </tbody>
                            </table>
                        </div>
                    </div>

                    @if($allowSavedKeys)
                    <div class="wssh-settings-card">
                        <h4>My saved SSH keys</h4>
                        <p class="text-muted" style="font-size:12px;margin-bottom:10px">Private keys are encrypted at rest with AES-256-GCM bound to your LibreNMS account and are never returned to the browser. Passphrases are never stored.</p>
                        <form id="wssh-vault-form" style="margin-bottom:12px">
                            <div class="row">
                                <div class="col-md-4" style="margin-bottom:8px">
                                    <label for="wssh-vault-name" style="font-size:11px">Key name</label>
                                    <input id="wssh-vault-name" type="text" class="form-control input-sm" maxlength="64" placeholder="e.g. Network switches ed25519" required>
                                </div>
                                <div class="col-md-8" style="margin-bottom:8px">
                                    <label for="wssh-vault-pem" style="font-size:11px">Private key (PEM / OpenSSH)</label>
                                    <textarea id="wssh-vault-pem" class="form-control input-sm" rows="3" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" required></textarea>
                                </div>
                            </div>
                            <button type="submit" class="btn btn-primary btn-sm"><i class="fa fa-lock"></i> Save encrypted key</button>
                            <span id="wssh-vault-msg" style="font-size:12px;margin-left:8px"></span>
                        </form>
                        <div class="table-responsive">
                            <table class="wssh-table" id="wssh-saved-keys-table">
                                <thead>
                                    <tr><th>Name</th><th>Fingerprint</th><th>Passphrase</th><th>Added</th><th class="text-right">Action</th></tr>
                                </thead>
                                <tbody>
                                    @forelse($savedKeys as $sk)
                                        <tr data-key-row="{{ $sk['id'] }}">
                                            <td><strong>{{ $sk['name'] }}</strong></td>
                                            <td><code>{{ $sk['fingerprint'] }}</code></td>
                                            <td>{{ !empty($sk['encrypted']) ? 'Prompt on connect' : 'None' }}</td>
                                            <td class="text-nowrap">{{ $sk['created_at'] ?: '—' }}</td>
                                            <td class="text-right">
                                                <button type="button" class="btn btn-danger btn-xs" data-wssh-del-key="{{ $sk['id'] }}">Delete</button>
                                            </td>
                                        </tr>
                                    @empty
                                        <tr data-key-empty><td colspan="5" class="text-muted">No saved SSH keys yet.</td></tr>
                                    @endforelse
                                </tbody>
                            </table>
                        </div>
                    </div>
                    @endif

                    @if($allowUserJumps)
                    <div class="wssh-settings-card">
                        <h4>My jump hosts (bastions)</h4>
                        <p class="text-muted" style="font-size:12px;margin-bottom:10px">Configure personal SSH jump servers (ProxyJump) to reach devices on isolated management networks. Admins can also define shared jump hosts via <code>WEBSSH_JUMP_HOSTS</code>.</p>
                        <form id="wssh-jump-form" class="form-inline" style="display:flex;flex-wrap:wrap;gap:8px 10px;align-items:flex-end;margin-bottom:12px">
                            <input id="wssh-jh-id" type="hidden" value="">
                            <div class="form-group">
                                <label for="wssh-jh-name" style="display:block;font-size:11px">Name</label>
                                <input id="wssh-jh-name" type="text" class="form-control input-sm" maxlength="64" placeholder="e.g. DC1 Bastion" required style="width:155px">
                            </div>
                            <div class="form-group">
                                <label for="wssh-jh-host" style="display:block;font-size:11px">Host / IP</label>
                                <input id="wssh-jh-host" type="text" class="form-control input-sm" maxlength="253" placeholder="10.0.0.1 or bastion.local" required style="width:200px">
                            </div>
                            <div class="form-group">
                                <label for="wssh-jh-port" style="display:block;font-size:11px">Port</label>
                                <input id="wssh-jh-port" type="number" class="form-control input-sm" min="1" max="65535" value="22" style="width:78px">
                            </div>
                            <div class="form-group">
                                <label for="wssh-jh-user" style="display:block;font-size:11px">Default username (optional)</label>
                                <input id="wssh-jh-user" type="text" class="form-control input-sm" maxlength="128" placeholder="bastion-user" style="width:140px">
                            </div>
                            @if($allowSavedKeys)
                            <div class="form-group">
                                <label for="wssh-jh-key" style="display:block;font-size:11px">Default saved key</label>
                                <select id="wssh-jh-key" class="form-control input-sm" style="max-width:165px">
                                    <option value="">None</option>
                                    @foreach($savedKeys as $sk)
                                        <option value="{{ $sk['id'] }}">{{ $sk['name'] }}</option>
                                    @endforeach
                                </select>
                            </div>
                            @endif
                            <div class="form-group">
                                <label for="wssh-jh-subnets" style="display:block;font-size:11px">Auto-jump subnets (CIDR)</label>
                                <input id="wssh-jh-subnets" type="text" class="form-control input-sm" maxlength="256" placeholder="10.50.0.0/16" style="width:165px">
                            </div>
                            <button type="submit" id="wssh-jh-submit" class="btn btn-primary btn-sm"><i class="fa fa-plus"></i> Add jump host</button>
                            <button type="button" id="wssh-jh-cancel" class="btn btn-default btn-sm" hidden>Cancel</button>
                            <span id="wssh-jh-msg" style="font-size:12px"></span>
                        </form>
                        <div class="table-responsive">
                            <table class="wssh-table" id="wssh-jumps-table">
                                <thead>
                                    <tr><th>Name</th><th>Host</th><th>Default user</th><th>Auto-jump subnets</th><th class="text-right">Action</th></tr>
                                </thead>
                                <tbody>
                                    @forelse($userJumpHosts as $jh)
                                        <tr data-jump-row="{{ $jh['id'] }}">
                                            <td><strong>{{ $jh['name'] }}</strong></td>
                                            <td><code>{{ $jh['host'] }}:{{ $jh['port'] }}</code></td>
                                            <td>{{ $jh['username'] !== '' ? $jh['username'] : '—' }}@if(!empty($jh['saved_key_id'])) <span class="label label-default">Saved key</span>@endif</td>
                                            <td>@if(!empty($jh['auto_subnets']))<code>{{ $jh['auto_subnets'] }}</code>@else<span class="text-muted">—</span>@endif</td>
                                            <td class="text-right text-nowrap">
                                                <button type="button" class="btn btn-default btn-xs" data-wssh-edit-jump='@json($jh)'>Edit</button>
                                                <button type="button" class="btn btn-danger btn-xs" data-wssh-del-jump="{{ $jh['id'] }}">Delete</button>
                                            </td>
                                        </tr>
                                    @empty
                                        <tr data-jump-empty><td colspan="5" class="text-muted">No personal jump hosts saved yet.</td></tr>
                                    @endforelse
                                </tbody>
                            </table>
                        </div>
                    </div>
                    @endif
                </div>
            </div>
        </div>
    </div>
</div>

@include('webssh::partials.transcript-modal')
<div id="wssh-watch-modal" style="position:fixed;inset:0;z-index:100000;background:rgba(15,20,30,.72);display:none;align-items:center;justify-content:center;padding:20px">
    <div style="width:min(1040px,96vw);background:#15191f;color:#dce4f0;border:1px solid #3a4457;border-radius:8px;overflow:hidden;display:flex;flex-direction:column">
        <div style="padding:10px 14px;background:#1e2430;border-bottom:1px solid #2b3240;display:flex;justify-content:space-between;align-items:center;gap:8px;flex-shrink:0">
            <span><i class="fa fa-eye"></i> <strong id="wssh-watch-title">Live Read-Only Monitor</strong> <span class="label label-info" style="margin-left:6px">Read-only</span></span>
            <button type="button" id="wssh-watch-close" class="btn btn-default btn-xs">Close</button>
        </div>
        <div style="height:min(540px,76vh);padding:10px 12px 14px;box-sizing:border-box;background:#15191f">
            <div id="wssh-watch-term" style="width:100%;height:100%"></div>
        </div>
    </div>
</div>
<script src="{{ route('webssh.asset', ['file' => 'xterm.min.js', 'v' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion()]) }}"></script>
<script src="{{ route('webssh.asset', ['file' => 'xterm-addon-fit.min.js', 'v' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion()]) }}"></script>
<script src="{{ route('webssh.asset', ['file' => 'xterm-addon-search.min.js', 'v' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion()]) }}"></script>
<script src="{{ route('webssh.asset', ['file' => 'webssh-common.js', 'v' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion()]) }}"></script>
<script src="{{ route('webssh.asset', ['file' => 'webssh-core.js', 'v' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion()]) }}"></script>
<script src="{{ route('webssh.asset', ['file' => 'webssh-terminal.js', 'v' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion()]) }}"></script>
<script>
(function () {
    'use strict';
    const root = document.querySelector('[data-webssh-root]');
    if (!root) return;

    const csrfToken = @json(csrf_token());
    const ticketUrl = @json(route('device.webssh.ticket', ['device' => $device->device_id]));
    const historyUrl = @json(route('device.webssh.history', ['device' => $device->device_id]));
    const transcriptBaseUrl = @json(url('/plugin/webssh/history'));
    const saveSettingsUrl = @json(route('webssh.settings.save'));
    const storeKeyUrl = @json(route('webssh.keys.store'));
    const deleteKeyBaseUrl = @json(url('/plugin/webssh/keys'));
    const storeJumpUrl = @json(route('webssh.jumps.store'));
    const deleteJumpBaseUrl = @json(url('/plugin/webssh/jumps'));
    const storeOsUserUrl = @json(route('webssh.os_usernames.store'));
    const deleteOsUserBaseUrl = @json(url('/plugin/webssh/os-usernames'));
    const searchDevicesUrl = @json(route('webssh.devices.search'));
    const activeSessionsUrl = @json(route('webssh.active_sessions'));
    const proxyStatusUrl = @json(route('webssh.proxy_status'));
    const watchBaseUrl = @json(url('/plugin/webssh/active-sessions'));
    const isAdminUser = @json($isAdmin);
    const canWatchUser = @json($canWatch);
    const librenmsUser = @json($librenmsUser);
    const deviceName = @json((string) $device->hostname);
    const defaultHost = @json(is_array($target) ? (string) ($target['host'] ?? '') : '');
    const defaultPort = @json(is_array($target) ? (int) ($target['port'] ?? 22) : 22);
    const deviceId = @json((int) $device->device_id);
    const deviceOs = @json($deviceOs);
    const osGroupLabels = @json($osLabels);
    const serverSettings = @json($userSettings);
    const customThemeData = @json($customTheme);

    const WSSH = window.WebSshCommon;
    const THEME_PALETTES = WSSH.resolveThemes(customThemeData);

    // Sub-tab switching.
    const tabBtns = Array.from(root.querySelectorAll('[data-wssh-tab]'));
    const panes = Array.from(root.querySelectorAll('[data-wssh-pane]'));
    tabBtns.forEach((btn) => {
        btn.addEventListener('click', () => {
            const target = btn.dataset.wsshTab;
            tabBtns.forEach((b) => b.setAttribute('aria-selected', String(b === btn)));
            panes.forEach((p) => { p.hidden = p.dataset.wsshPane !== target; });
            if (target === 'terminal' && fitAddon) {
                setTimeout(() => fitAddon.fit(), 30);
            } else if (target === 'history') {
                refreshHistory();
            }
        });
    });

    // Live device session history refresh (delegated to WebSshCommon).
    const fmtDuration = WSSH.fmtDuration;
    const cssEsc = WSSH.cssEsc;
    const copyTextFallback = WSSH.copyText;
    const execCopy = WSSH.execCopy;
    const escHtml = WSSH.escHtml;
    function clearConnectSecrets() {
        WSSH.clearInputs(['wssh-pass', 'wssh-key', 'wssh-passphrase', 'wssh-saved-passphrase', 'wssh-jump-pass', 'wssh-jump-key', 'wssh-jump-passphrase', 'wssh-jump-saved-passphrase']);
        document.querySelectorAll('#wssh-otp-fields input, .wssh-pane-otp input, .wssh-rb-pass').forEach((el) => { el.value = ''; });
    }
    async function refreshHistory() {
        const container = document.getElementById('wssh-history-container');
        const countEl = document.getElementById('wssh-history-count');
        if (!container) return;
        try {
            const resp = await fetch(historyUrl, { headers: { 'Accept': 'application/json' } });
            if (!resp.ok) return;
            const json = await resp.json();
            const rows = Array.isArray(json.rows) ? json.rows : [];
            if (countEl) countEl.textContent = String(rows.length);
            if (!rows.length) {
                container.innerHTML = '<p class="text-muted">No recorded SSH sessions for this device yet.</p>';
                return;
            }
            const body = rows.map((r) => {
                const started = r.started_at ? String(r.started_at).slice(0, 19).replace('T', ' ') : '—';
                const sid = r.session_id ? encodeURIComponent(r.session_id) : '';
                const txUrl = transcriptBaseUrl + '/' + sid + '/transcript';
                const txHtml = (r.has_transcript && sid)
                    ? `<button type="button" class="btn btn-default btn-xs" data-wssh-view-transcript data-url="${escHtml(txUrl)}" data-download="${escHtml(txUrl + '?download=1')}" data-label="${escHtml(deviceName + ' · ' + (r.user || '') + ' · ' + started)}">View</button> <a class="btn btn-default btn-xs" href="${escHtml(txUrl + '?download=1')}">Download</a>`
                    : '<span class="text-muted">—</span>';
                return `<tr>
                    <td class="text-nowrap">${escHtml(started)}</td>
                    <td>${escHtml(r.user || '—')}</td>
                    <td><code>${escHtml(r.ssh_user || '—')}</code></td>
                    <td><code>${escHtml((r.host || '') + ':' + (r.port || 22))}</code>${r.jump_host ? '<br><small class="text-muted">via ' + escHtml(r.jump_host) + '</small>' : ''}</td>
                    <td>${escHtml(r.auth_method || '—')}</td>
                    <td class="text-nowrap">${escHtml(fmtDuration(r.duration_s))}</td>
                    <td>${escHtml(r.status || '—')}</td>
                    <td class="text-right text-nowrap">${txHtml}</td>
                </tr>`;
            }).join('');
            container.innerHTML = `<div class="table-responsive"><table class="wssh-table">
                <thead><tr><th>Started (UTC)</th><th>LibreNMS user</th><th>SSH user</th><th>Target</th><th>Auth</th><th>Duration</th><th>Status</th><th class="text-right">Transcript</th></tr></thead>
                <tbody>${body}</tbody>
            </table></div>`;
        } catch (e) {}
    }

    const termEl = document.getElementById('wssh-terminal');
    const form = document.getElementById('wssh-connect-form');
    const statusEl = root.querySelector('[data-wssh-status]');
    const errEl = document.getElementById('wssh-error');
    const btnConnect = document.getElementById('wssh-btn-connect');
    const btnDisconnect = document.getElementById('wssh-btn-disconnect');
    const barDisconnect = document.getElementById('wssh-bar-disconnect');
    const barReconnect = document.getElementById('wssh-bar-reconnect');
    const signinOverlay = document.getElementById('wssh-signin-overlay');
    const signinTitleEl = document.getElementById('wssh-signin-title');
    const signinFieldsEl = document.getElementById('wssh-signin-fields');
    const advDetailsEl = document.getElementById('wssh-advanced-details');
    const otpBox = document.getElementById('wssh-otp-box');
    const otpTitleEl = document.getElementById('wssh-otp-title');
    const otpInstrEl = document.getElementById('wssh-otp-instructions');
    const otpTimerEl = document.getElementById('wssh-otp-timer');
    const otpFieldsEl = document.getElementById('wssh-otp-fields');
    const otpSubmitBtn = document.getElementById('wssh-otp-submit');
    const otpCancelBtn = document.getElementById('wssh-otp-cancel');
    const authSegBtns = Array.from(root.querySelectorAll('[data-wssh-auth-btn]'));
    const sftpToggleBtn = document.getElementById('wssh-sftp-toggle');
    const sftpDrawer = document.getElementById('wssh-sftp-drawer');
    const sftpPathInput = document.getElementById('wssh-sftp-path');
    const sftpStatusEl = document.getElementById('wssh-sftp-status');
    const sftpListEl = document.getElementById('wssh-sftp-list');
    const hkBanner = document.getElementById('wssh-hostkey-banner');
    const hkMsg = document.getElementById('wssh-hostkey-msg');
    const hkBadge = document.getElementById('wssh-hk-badge');
    const jumpBadge = document.getElementById('wssh-jump-badge');
    const watchersBadge = document.getElementById('wssh-watchers-badge');
    const sessionTabsEl = document.getElementById('wssh-session-tabs');
    const newSessionBtn = document.getElementById('wssh-new-session');
    const splitToggleBtn = document.getElementById('wssh-split-toggle');
    const authMode = document.getElementById('wssh-auth-mode');
    const pwWrap = root.querySelector('[data-wssh-pw-wrap]');
    const keyWrap = root.querySelector('[data-wssh-key-wrap]');
    const savedKeyWrap = root.querySelector('[data-wssh-saved-key-wrap]');
    const savedPassWrap = root.querySelector('[data-wssh-saved-pass-wrap]');
    const savedKeySelect = document.getElementById('wssh-saved-key');
    const saveKeyCheck = document.getElementById('wssh-save-key-check');
    const saveKeyName = document.getElementById('wssh-save-key-name');
    const jumpSelect = document.getElementById('wssh-jump');
    const jumpAuthWrap = root.querySelector('[data-wssh-jump-auth-wrap]');
    const jumpSameCheck = document.getElementById('wssh-jump-same');
    const jumpCredsWrap = root.querySelector('[data-wssh-jump-creds]');
    const jumpAuthMode = document.getElementById('wssh-jump-auth-mode');
    const jumpPwWrap = root.querySelector('[data-wssh-jump-pw-wrap]');
    const jumpKeyWrap = root.querySelector('[data-wssh-jump-key-wrap]');
    const jumpSavedKeyWrap = root.querySelector('[data-wssh-jump-saved-key-wrap]');
    const jumpSavedPassWrap = root.querySelector('[data-wssh-jump-saved-pass-wrap]');
    const jumpSavedKeySelect = document.getElementById('wssh-jump-saved-key');
    const shellEl = document.getElementById('wssh-shell');
    const userInput = document.getElementById('wssh-user');
    const toastEl = document.getElementById('wssh-toast');
    const timerEl = document.getElementById('wssh-timer');
    const copyToggleBtn = document.getElementById('wssh-copy-toggle');
    const searchBar = document.getElementById('wssh-search-bar');
    const searchInput = document.getElementById('wssh-search-input');

    let fontSize = Number(serverSettings.font_size) || 13;
    let scrollbackLines = Number(serverSettings.scrollback) || 20000;
    let copyOnSelect = serverSettings.copy_on_select !== false;
    let dangerGuard = serverSettings.danger_guard !== false;
    let currentTheme = THEME_PALETTES[serverSettings.theme] ? serverSettings.theme : 'tokyo-night';

    let term = null;
    let fitAddon = null;
    let searchAddon = null;
    let ws = null;
    let sessionLog = [];
    let sessionTimerId = null;
    let sessionStartedMs = 0;

    let toastTimer = null;
    function flashToast(text) {
        if (!toastEl) return;
        toastEl.textContent = text;
        toastEl.classList.add('is-visible');
        if (toastTimer) clearTimeout(toastTimer);
        toastTimer = setTimeout(() => toastEl.classList.remove('is-visible'), 1600);
    }

    function syncCopyToggle() {
        if (!copyToggleBtn) return;
        copyToggleBtn.setAttribute('aria-pressed', String(copyOnSelect));
        copyToggleBtn.textContent = copyOnSelect ? 'Copy-on-select: On' : 'Copy-on-select: Off';
    }
    syncCopyToggle();

    function applyTheme(name) {
        const pal = THEME_PALETTES[name] || THEME_PALETTES['tokyo-night'];
        currentTheme = THEME_PALETTES[name] ? name : 'tokyo-night';
        if (term) term.options.theme = pal;
        if (shellEl) shellEl.style.background = pal.background;
    }

    function startTimer() {
        stopTimer();
        sessionStartedMs = Date.now();
        if (timerEl) { timerEl.hidden = false; timerEl.textContent = '00:00'; }
        sessionTimerId = setInterval(() => {
            if (!timerEl) return;
            const sec = Math.floor((Date.now() - sessionStartedMs) / 1000);
            const m = String(Math.floor(sec / 60)).padStart(2, '0');
            const s = String(sec % 60).padStart(2, '0');
            timerEl.textContent = m + ':' + s;
        }, 1000);
    }
    function stopTimer() {
        if (sessionTimerId) { clearInterval(sessionTimerId); sessionTimerId = null; }
        if (timerEl) timerEl.hidden = true;
    }

    // Per-user settings form (saves to LibreNMS users_prefs).
    document.getElementById('wssh-prefs-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const msgEl = document.getElementById('wssh-prefs-msg');
        msgEl.textContent = 'Saving…';
        const payload = {
            default_username: document.getElementById('wssh-pref-user').value.trim(),
            theme: document.getElementById('wssh-pref-theme').value,
            font_size: Number(document.getElementById('wssh-pref-font').value) || 13,
            scrollback: Number(document.getElementById('wssh-pref-scrollback')?.value) || 20000,
            copy_on_select: document.getElementById('wssh-pref-copy').checked,
            danger_guard: document.getElementById('wssh-pref-danger')?.checked ?? true,
        };
        try {
            const resp = await fetch(saveSettingsUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
                body: JSON.stringify(payload),
            });
            const data = await resp.json();
            if (!resp.ok || !data.ok) throw new Error(data.error || 'Save failed');
            const s = data.settings;
            fontSize = s.font_size;
            scrollbackLines = s.scrollback || 20000;
            copyOnSelect = s.copy_on_select;
            dangerGuard = s.danger_guard !== false;
            sessions.forEach((item) => {
                item.term.options.fontSize = fontSize;
                item.term.options.scrollback = scrollbackLines;
            });
            applyTheme(s.theme);
            syncCopyToggle();
            if (s.default_username && userInput) userInput.value = s.default_username;
            msgEl.textContent = 'Saved!';
            setTimeout(() => { msgEl.textContent = ''; }, 2500);
        } catch (err) {
            msgEl.textContent = 'Error: ' + (err.message || 'unable to save');
        }
    });

    // Per-OS SSH username rules add/update/delete.
    const ouModeSelect = document.getElementById('wssh-ou-mode');
    const ouCustomWrap = root.querySelector('[data-wssh-ou-custom-wrap]');
    ouModeSelect?.addEventListener('change', () => {
        if (ouCustomWrap) ouCustomWrap.hidden = ouModeSelect.value !== 'custom';
    });

    function ruleMatchesCurrentOs(osSlug) {
        return (deviceOs !== '' && osSlug === deviceOs)
            || (osSlug === 'routeros' && (deviceOs.includes('routeros') || deviceOs.includes('mikrotik')))
            || (osSlug === 'aos' && (deviceOs.startsWith('aos') || deviceOs.includes('alcatel') || deviceOs.includes('omniswitch')))
            || (osSlug === 'ios' && (['ios', 'iosxe', 'iosxr', 'nxos', 'cisco'].includes(deviceOs) || deviceOs.startsWith('ios')))
            || (osSlug === 'junos' && deviceOs.includes('junos'))
            || (osSlug === 'linux' && ['linux', 'ubuntu', 'debian', 'centos', 'rhel', 'proxmox', 'freebsd'].includes(deviceOs));
    }

    document.getElementById('wssh-osuser-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const msgEl = document.getElementById('wssh-ou-msg');
        msgEl.className = 'text-muted';
        msgEl.textContent = 'Saving…';
        const os = document.getElementById('wssh-ou-os').value;
        const mode = ouModeSelect ? ouModeSelect.value : 'librenms';
        const username = mode === 'custom' ? (document.getElementById('wssh-ou-user')?.value || '').trim() : '';
        try {
            const resp = await fetch(storeOsUserUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
                body: JSON.stringify({ os, mode, username }),
            });
            const data = await resp.json();
            if (!resp.ok || !data.rule) throw new Error(data.error || 'Could not save rule');
            const rule = data.rule;
            if (document.getElementById('wssh-ou-user')) document.getElementById('wssh-ou-user').value = '';

            const tbody = document.querySelector('#wssh-osuser-table tbody');
            tbody?.querySelector('[data-osuser-empty]')?.remove();
            tbody?.querySelector('[data-osuser-row="' + cssEsc(rule.os) + '"]')?.remove();
            if (tbody) {
                const tr = document.createElement('tr');
                tr.dataset.osuserRow = rule.os;
                const userHtml = rule.mode === 'librenms'
                    ? `<span class="label label-info">LibreNMS user</span> <code>${escHtml(librenmsUser)}</code>`
                    : `<code>${escHtml(rule.username)}</code>`;
                tr.innerHTML = `<td>${escHtml(osGroupLabels[rule.os] || rule.os)}</td><td>${userHtml}</td><td class="text-right"><button type="button" class="btn btn-danger btn-xs" data-wssh-del-osuser="${escHtml(rule.os)}">Delete</button></td>`;
                tbody.appendChild(tr);
            }
            if (userInput && ruleMatchesCurrentOs(rule.os)) {
                userInput.value = rule.mode === 'librenms' ? librenmsUser : rule.username;
            }
            msgEl.className = 'text-success';
            msgEl.textContent = 'Saved!';
            setTimeout(() => { msgEl.textContent = ''; }, 2500);
        } catch (err) {
            msgEl.className = 'text-danger';
            msgEl.textContent = err.message || 'Failed to save rule';
        }
    });

    document.getElementById('wssh-osuser-table')?.addEventListener('click', async (e) => {
        const btn = e.target.closest ? e.target.closest('[data-wssh-del-osuser]') : null;
        if (!btn) return;
        const os = btn.dataset.wsshDelOsuser;
        try {
            const resp = await fetch(deleteOsUserBaseUrl + '/' + encodeURIComponent(os), {
                method: 'DELETE',
                headers: { 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
            });
            if (!resp.ok) return;
            document.querySelector('[data-osuser-row="' + cssEsc(os) + '"]')?.remove();
        } catch (err) {}
    });

    function appendSavedKeyUi(meta) {
        const tbody = document.querySelector('#wssh-saved-keys-table tbody');
        tbody?.querySelector('[data-key-empty]')?.remove();
        if (tbody) {
            const tr = document.createElement('tr');
            tr.dataset.keyRow = meta.id;
            tr.innerHTML = `<td><strong>${escHtml(meta.name)}</strong></td><td><code>${escHtml(meta.fingerprint)}</code></td><td>${meta.encrypted ? 'Prompt on connect' : 'None'}</td><td class="text-nowrap">${escHtml(meta.created_at || '—')}</td><td class="text-right"><button type="button" class="btn btn-danger btn-xs" data-wssh-del-key="${escHtml(meta.id)}">Delete</button></td>`;
            tbody.appendChild(tr);
        }
        [savedKeySelect, jumpSavedKeySelect].forEach((sel) => {
            if (!sel) return;
            const opt = document.createElement('option');
            opt.value = meta.id;
            opt.textContent = meta.name + ' (' + meta.fingerprint + ')';
            sel.appendChild(opt);
        });
    }

    document.getElementById('wssh-vault-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const msgEl = document.getElementById('wssh-vault-msg');
        msgEl.className = 'text-muted';
        msgEl.textContent = 'Encrypting & saving…';
        const name = document.getElementById('wssh-vault-name').value.trim();
        const privateKey = document.getElementById('wssh-vault-pem').value.trim();
        try {
            const resp = await fetch(storeKeyUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
                body: JSON.stringify({ name, private_key: privateKey }),
            });
            const data = await resp.json();
            if (!resp.ok || !data.key) throw new Error(data.error || 'Could not save key');
            document.getElementById('wssh-vault-name').value = '';
            document.getElementById('wssh-vault-pem').value = '';
            appendSavedKeyUi(data.key);
            msgEl.className = 'text-success';
            msgEl.textContent = 'Key saved (encrypted).';
            setTimeout(() => { msgEl.textContent = ''; }, 2500);
        } catch (err) {
            msgEl.className = 'text-danger';
            msgEl.textContent = err.message || 'Failed to save key';
        }
    });

    document.getElementById('wssh-saved-keys-table')?.addEventListener('click', async (e) => {
        const btn = e.target.closest ? e.target.closest('[data-wssh-del-key]') : null;
        if (!btn) return;
        const id = btn.dataset.wsshDelKey;
        try {
            const resp = await fetch(deleteKeyBaseUrl + '/' + encodeURIComponent(id), {
                method: 'DELETE',
                headers: { 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
            });
            if (!resp.ok) return;
            document.querySelector('[data-key-row="' + cssEsc(id) + '"]')?.remove();
            savedKeySelect?.querySelector('option[value="' + id + '"]')?.remove();
            jumpSavedKeySelect?.querySelector('option[value="' + id + '"]')?.remove();
        } catch (err) {}
    });

    function resetJumpForm() {
        if (document.getElementById('wssh-jh-id')) document.getElementById('wssh-jh-id').value = '';
        document.getElementById('wssh-jh-name').value = '';
        document.getElementById('wssh-jh-host').value = '';
        document.getElementById('wssh-jh-port').value = '22';
        document.getElementById('wssh-jh-user').value = '';
        if (document.getElementById('wssh-jh-key')) document.getElementById('wssh-jh-key').value = '';
        if (document.getElementById('wssh-jh-subnets')) document.getElementById('wssh-jh-subnets').value = '';
        const submitBtn = document.getElementById('wssh-jh-submit');
        if (submitBtn) submitBtn.innerHTML = '<i class="fa fa-plus"></i> Add jump host';
        const cancelBtn = document.getElementById('wssh-jh-cancel');
        if (cancelBtn) cancelBtn.hidden = true;
    }
    document.getElementById('wssh-jh-cancel')?.addEventListener('click', resetJumpForm);

    // Personal jump hosts add/edit/delete.
    document.getElementById('wssh-jump-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const msgEl = document.getElementById('wssh-jh-msg');
        msgEl.className = 'text-muted';
        msgEl.textContent = 'Saving…';
        const editId = document.getElementById('wssh-jh-id')?.value || '';
        const payload = {
            id: editId || undefined,
            name: document.getElementById('wssh-jh-name').value.trim(),
            host: document.getElementById('wssh-jh-host').value.trim(),
            port: Number(document.getElementById('wssh-jh-port').value) || 22,
            username: document.getElementById('wssh-jh-user').value.trim(),
            saved_key_id: document.getElementById('wssh-jh-key')?.value || '',
            auto_subnets: (document.getElementById('wssh-jh-subnets')?.value || '').trim(),
        };
        try {
            const resp = await fetch(storeJumpUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
                body: JSON.stringify(payload),
            });
            const data = await resp.json();
            if (!resp.ok || !data.jump) throw new Error(data.error || 'Could not save jump host');
            const jh = data.jump;
            resetJumpForm();

            const tbody = document.querySelector('#wssh-jumps-table tbody');
            tbody?.querySelector('[data-jump-empty]')?.remove();
            tbody?.querySelector('[data-jump-row="' + cssEsc(jh.id) + '"]')?.remove();
            if (tbody) {
                const tr = document.createElement('tr');
                tr.dataset.jumpRow = jh.id;
                const keyBadge = jh.saved_key_id ? ' <span class="label label-default">Saved key</span>' : '';
                const subHtml = jh.auto_subnets ? `<code>${escHtml(jh.auto_subnets)}</code>` : '<span class="text-muted">—</span>';
                tr.innerHTML = `<td><strong>${escHtml(jh.name)}</strong></td><td><code>${escHtml(jh.host + ':' + jh.port)}</code></td><td>${jh.username ? escHtml(jh.username) : '—'}${keyBadge}</td><td>${subHtml}</td><td class="text-right text-nowrap"><button type="button" class="btn btn-default btn-xs" data-wssh-edit-jump="${escHtml(JSON.stringify(jh))}">Edit</button> <button type="button" class="btn btn-danger btn-xs" data-wssh-del-jump="${escHtml(jh.id)}">Delete</button></td>`;
                tbody.appendChild(tr);
            }
            if (jumpSelect) {
                let opt = jumpSelect.querySelector('option[value="' + jh.id + '"]');
                if (!opt) {
                    opt = document.createElement('option');
                    opt.value = jh.id;
                    jumpSelect.appendChild(opt);
                }
                opt.dataset.defaultUser = jh.username || '';
                opt.dataset.savedKey = jh.saved_key_id || '';
                opt.textContent = jh.name + ' (' + jh.host + ':' + jh.port + ')';
            }
            msgEl.className = 'text-success';
            msgEl.textContent = editId ? 'Jump host updated.' : 'Jump host saved.';
            setTimeout(() => { msgEl.textContent = ''; }, 2500);
        } catch (err) {
            msgEl.className = 'text-danger';
            msgEl.textContent = err.message || 'Failed to save jump host';
        }
    });

    document.getElementById('wssh-jumps-table')?.addEventListener('click', async (e) => {
        const editBtn = e.target.closest ? e.target.closest('[data-wssh-edit-jump]') : null;
        if (editBtn) {
            try {
                const jh = JSON.parse(editBtn.dataset.wsshEditJump);
                if (document.getElementById('wssh-jh-id')) document.getElementById('wssh-jh-id').value = jh.id || '';
                document.getElementById('wssh-jh-name').value = jh.name || '';
                document.getElementById('wssh-jh-host').value = jh.host || '';
                document.getElementById('wssh-jh-port').value = String(jh.port || 22);
                document.getElementById('wssh-jh-user').value = jh.username || '';
                if (document.getElementById('wssh-jh-key')) document.getElementById('wssh-jh-key').value = jh.saved_key_id || '';
                if (document.getElementById('wssh-jh-subnets')) document.getElementById('wssh-jh-subnets').value = jh.auto_subnets || '';
                const submitBtn = document.getElementById('wssh-jh-submit');
                if (submitBtn) submitBtn.innerHTML = '<i class="fa fa-check"></i> Update jump host';
                const cancelBtn = document.getElementById('wssh-jh-cancel');
                if (cancelBtn) cancelBtn.hidden = false;
                document.getElementById('wssh-jh-name').focus();
            } catch {}
            return;
        }
        const btn = e.target.closest ? e.target.closest('[data-wssh-del-jump]') : null;
        if (!btn) return;
        const id = btn.dataset.wsshDelJump;
        try {
            const resp = await fetch(deleteJumpBaseUrl + '/' + encodeURIComponent(id), {
                method: 'DELETE',
                headers: { 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
            });
            if (!resp.ok) return;
            document.querySelector('[data-jump-row="' + cssEsc(id) + '"]')?.remove();
            if (jumpSelect) {
                jumpSelect.querySelector('option[value="' + id + '"]')?.remove();
                if (jumpSelect.value === '') {
                    if (jumpAuthWrap) jumpAuthWrap.hidden = true;
                }
            }
        } catch (err) {}
    });

    saveKeyCheck?.addEventListener('change', () => {
        if (saveKeyName) saveKeyName.hidden = !saveKeyCheck.checked;
    });

    if (!termEl || !form || typeof window.Terminal !== 'function') return;

    const FitCtor = window.FitAddon && window.FitAddon.FitAddon ? window.FitAddon.FitAddon : window.FitAddon;
    const SearchCtor = window.SearchAddon && window.SearchAddon.SearchAddon ? window.SearchAddon.SearchAddon : window.SearchAddon;
    const sessions = [];
    let activeSession = null;
    let secondarySession = null;
    let splitMode = false;
    let sessionSeq = 0;
    let pendingTrustNewHostKey = false;

    function createSessionTab(devOverride) {
        if (sessions.length >= 4) {
            flashToast('Max 4 tabs per window');
            return activeSession;
        }
        sessionSeq += 1;
        const tHostname = devOverride ? devOverride.hostname : deviceName;
        const tHost = devOverride ? devOverride.host : defaultHost;
        const tPort = devOverride ? (Number(devOverride.port) || 22) : defaultPort;
        const tTicketUrl = devOverride ? devOverride.ticket_url : ticketUrl;

        const pane = document.createElement('div');
        pane.className = 'wssh-term-pane';
        pane.hidden = true;
        termEl.appendChild(pane);

        // Compact reconnect bar above terminal output (shown after disconnect on a previously connected tab).
        const rb = document.createElement('div');
        rb.className = 'wssh-reconnect-bar';
        rb.hidden = true;
        const rbMsg = document.createElement('span');
        rbMsg.className = 'wssh-rb-reason';
        rbMsg.textContent = 'Session closed.';
        const rbCtrls = document.createElement('div');
        rbCtrls.className = 'wssh-rb-controls';
        const rbUser = document.createElement('input');
        rbUser.type = 'text';
        rbUser.className = 'form-control input-sm wssh-rb-user';
        rbUser.placeholder = 'Username';
        rbUser.autocomplete = 'username';
        rbUser.style.width = '115px';
        rbUser.value = userInput ? userInput.value : '';
        const rbPass = document.createElement('input');
        rbPass.type = 'password';
        rbPass.className = 'form-control input-sm wssh-rb-pass';
        rbPass.placeholder = 'Password';
        rbPass.autocomplete = 'current-password';
        rbPass.style.width = '135px';
        const rbKeyNote = document.createElement('span');
        rbKeyNote.className = 'text-muted';
        rbKeyNote.style.fontSize = '11px';
        rbKeyNote.hidden = true;
        rbKeyNote.textContent = 'Using key login';
        const rbGo = document.createElement('button');
        rbGo.type = 'button';
        rbGo.className = 'btn btn-primary btn-xs';
        rbGo.setAttribute('data-wssh-reconnect-go', '');
        rbGo.innerHTML = '<i class="fa fa-refresh"></i> Reconnect';
        const rbMore = document.createElement('button');
        rbMore.type = 'button';
        rbMore.className = 'btn btn-default btn-xs';
        rbMore.setAttribute('data-wssh-reconnect-more', '');
        rbMore.textContent = 'More options';
        rbCtrls.appendChild(rbUser);
        rbCtrls.appendChild(rbPass);
        rbCtrls.appendChild(rbKeyNote);
        rbCtrls.appendChild(rbGo);
        rbCtrls.appendChild(rbMore);
        rb.appendChild(rbMsg);
        rb.appendChild(rbCtrls);
        pane.appendChild(rb);

        const termHost = document.createElement('div');
        termHost.className = 'wssh-term-host';
        pane.appendChild(termHost);

        // Per-pane OTP overlay (so pane 2 can prompt for a code while pane 1 stays active & typeable).
        const otpPane = document.createElement('div');
        otpPane.className = 'wssh-pane-otp';
        otpPane.hidden = true;
        otpPane.setAttribute('role', 'region');
        otpPane.setAttribute('aria-label', 'One-time verification code');
        pane.appendChild(otpPane);

        // Clickable hint shown on an inactive never-connected pane in split view.
        const idleHint = document.createElement('button');
        idleHint.type = 'button';
        idleHint.className = 'wssh-pane-idle-hint';
        idleHint.hidden = true;
        idleHint.textContent = 'Sign in to ' + tHostname;
        pane.appendChild(idleHint);

        const t = new window.Terminal({
            cursorBlink: true,
            fontSize,
            fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
            theme: THEME_PALETTES[currentTheme],
            scrollback: scrollbackLines,
        });
        const fit = typeof FitCtor === 'function' ? new FitCtor() : null;
        if (fit) t.loadAddon(fit);
        const search = typeof SearchCtor === 'function' ? new SearchCtor() : null;
        if (search) t.loadAddon(search);
        t.open(termHost);
        t.writeln('\x1b[90mLibreNMS WebSSH ready (' + tHostname + ' · Tab #' + sessionSeq + '). Enter credentials above and click Connect.\x1b[0m');

        const s = {
            id: sessionSeq,
            label: devOverride ? tHostname : ('Terminal #' + sessionSeq),
            hostname: tHostname,
            host: tHost,
            port: tPort,
            ticketUrl: tTicketUrl,
            lineBuf: '',
            pane,
            termHost,
            reconnectBar: rb,
            rbMsg,
            rbUser,
            rbPass,
            rbKeyNote,
            otpPane,
            otpTimerId: null,
            idleHint,
            term: t,
            fitAddon: fit,
            searchAddon: search,
            ws: null,
            pingTimer: null,
            log: [],
            remoteSessionId: null,
            state: 'idle',
            statusText: 'Disconnected',
            disconnectReason: 'Session closed.',
            hostKeyText: '',
            hostKeyTitle: '',
            jumpBadgeText: '',
            jumpBadgeTitle: '',
            watchersText: '',
            lastUsername: '',
            rbUserDirty: false,
            otpPending: null,
            otpSubmitted: false,
            forceCard: false,
            hostkeyBannerVisible: false,
            approvalVisible: false,
            everConnected: false,
        };

        rbUser.addEventListener('input', () => { s.rbUserDirty = true; });
        const submitReconnect = () => {
            const typedUser = rbUser.value.trim();
            const typedPass = rbPass.value;
            if (authMode.value === 'password' && !typedPass) { rbPass.focus(); return; }
            if (typedUser !== s.lastUsername) s.rbUserDirty = true;
            if (activeSession !== s) selectSession(s);
            if (userInput) userInput.value = typedUser;
            rbUser.value = typedUser;
            const pwEl = document.getElementById('wssh-pass');
            if (authMode.value === 'password') {
                if (pwEl) pwEl.value = typedPass;
                rbPass.value = '';
            }
            s.forceCard = false;
            form.requestSubmit();
        };
        rbGo.addEventListener('click', submitReconnect);
        rbPass.addEventListener('keydown', (ev) => {
            if (ev.key === 'Enter') { ev.preventDefault(); submitReconnect(); }
        });
        rbUser.addEventListener('keydown', (ev) => {
            if (ev.key === 'Enter') { ev.preventDefault(); submitReconnect(); }
        });
        rbMore.addEventListener('click', () => {
            const typedUser = rbUser.value.trim();
            if (typedUser !== s.lastUsername) s.rbUserDirty = true;
            s.forceCard = true;
            if (activeSession !== s) selectSession(s);
            else syncActiveUi();
            if (userInput && typedUser) userInput.value = typedUser;
            if (authMode.value === 'password') document.getElementById('wssh-pass')?.focus();
        });
        idleHint.addEventListener('click', () => selectSession(s));

        t.onData((data) => {
            const broadcast = Boolean(document.getElementById('wssh-broadcast')?.checked);
            window.WebSshTerminal.handleTerminalData(data, {
                session: s,
                bufKey: 'lineBuf',
                dangerGuard,
                isSecretPrompt: () => (broadcast
                    ? sessions.some((x) => x.ws && x.ws.readyState === WebSocket.OPEN && window.WebSshTerminal.atSecretPrompt(x))
                    : window.WebSshTerminal.atSecretPrompt(s)),
                targetLabel: () => (broadcast ? (sessions.filter((x) => x.ws && x.ws.readyState === WebSocket.OPEN).length + ' connected tab(s)') : s.hostname),
                sendData: (payload) => {
                    if (broadcast) {
                        sessions.forEach((item) => {
                            if (item.ws && item.ws.readyState === WebSocket.OPEN) {
                                item.ws.send(JSON.stringify({ type: 'input', data: payload }));
                                window.WebSshTerminal.trackInput(item, payload);
                            }
                        });
                    } else if (s.ws && s.ws.readyState === WebSocket.OPEN) {
                        s.ws.send(JSON.stringify({ type: 'input', data: payload }));
                        window.WebSshTerminal.trackInput(s, payload);
                    }
                },
            });
        });
        t.onSelectionChange(() => {
            if (!copyOnSelect) return;
            const sel = t.getSelection();
            if (sel) copyTextFallback(sel).then((ok) => { if (ok) flashToast('Copied'); });
        });

        termHost.addEventListener('mousedown', () => {
            if (activeSession !== s) selectSession(s);
        });

        sessions.push(s);
        selectSession(s);
        return s;
    }

    function renderSessionTabs() {
        if (!sessionTabsEl) return;
        sessionTabsEl.innerHTML = '';
        sessions.forEach((s) => {
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'wssh-session-tab' + (s === activeSession ? ' is-active' : '');
            btn.dataset.state = s.state;
            btn.innerHTML = '<span class="wssh-dot"></span><span>' + escHtml(s.label) + '</span>'
                + (sessions.length > 1 ? '<span data-close-tab="' + s.id + '" style="margin-left:4px;opacity:.65" title="Close tab">×</span>' : '');
            btn.addEventListener('click', (ev) => {
                if (ev.target && ev.target.dataset && ev.target.dataset.closeTab) {
                    ev.stopPropagation();
                    closeSessionTab(s);
                    return;
                }
                selectSession(s);
            });
            sessionTabsEl.appendChild(btn);
        });
    }

    function updateSplitLayout() {
        if (splitMode && sessions.length < 2) {
            splitMode = false;
        }
        if (splitMode) {
            if (!secondarySession || secondarySession === activeSession || !sessions.includes(secondarySession)) {
                secondarySession = sessions.find((item) => item !== activeSession) || null;
            }
        } else {
            secondarySession = null;
        }
        termEl.classList.toggle('is-split', splitMode && secondarySession !== null);
        shellEl.classList.toggle('is-split-active', splitMode && secondarySession !== null);
        if (splitToggleBtn) {
            splitToggleBtn.classList.toggle('btn-primary', splitMode);
            splitToggleBtn.classList.toggle('btn-default', !splitMode);
        }
        sessions.forEach((item) => {
            const visible = item === activeSession || (splitMode && item === secondarySession);
            item.pane.hidden = !visible;
            item.pane.classList.toggle('is-focused', item === activeSession);
        });
    }

    function plainDisconnectReason(rawMessage) {
        const m = String(rawMessage || '').toLowerCase();
        if (!m || m.includes('remote ssh session closed') || m === 'closed' || m === 'client_closed') {
            return 'Session closed.';
        }
        if (m.includes('inactivity') || m.includes('idle')) return 'Closed: idle timeout.';
        if (m.includes('maximum session duration') || m.includes('max_duration')) return 'Closed: maximum duration reached.';
        if (m.includes('administrator') || m.includes('admin_killed')) return 'Disconnected by an admin.';
        if (m.includes('shutting down') || m.includes('proxy restarted') || m.includes('proxy_shutdown')) return 'Disconnected: proxy restarted.';
        if (m.includes('connection lost') || m.includes('ws_error')) return 'Connection lost.';
        return String(rawMessage);
    }

    function stopOtpTimer(s) {
        if (s && s.otpTimerId) { clearInterval(s.otpTimerId); s.otpTimerId = null; }
    }
    function hideOtpPrompt(s) {
        if (s) {
            stopOtpTimer(s);
            s.otpPending = null;
            if (s.otpPane) {
                s.otpPane.querySelectorAll('input').forEach((el) => { el.value = ''; });
                s.otpPane.textContent = '';
                s.otpPane.hidden = true;
            }
        }
        if (otpBox) otpBox.hidden = true;
        if (signinFieldsEl) signinFieldsEl.hidden = false;
    }
    function showOtpPrompt(s, msg) {
        if (!s || !s.otpPane) return;
        stopOtpTimer(s);
        const timeoutSec = Math.max(1, Number(msg.timeout_s || 60));
        const deadline = Date.now() + timeoutSec * 1000;
        s.otpPane.textContent = '';

        const card = document.createElement('div');
        card.className = 'wssh-pane-otp-card';
        const head = document.createElement('div');
        head.style.cssText = 'display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:6px';
        const title = document.createElement('strong');
        title.style.fontSize = '13px';
        title.textContent = msg.name || 'Verification code';
        const timer = document.createElement('span');
        timer.style.cssText = 'font-size:11px;color:var(--wssh-muted);font-variant-numeric:tabular-nums';
        head.appendChild(title);
        head.appendChild(timer);
        card.appendChild(head);

        if (msg.instructions) {
            const instr = document.createElement('p');
            instr.style.cssText = 'font-size:12px;margin:0 0 8px;white-space:pre-wrap;color:var(--wssh-muted)';
            instr.textContent = msg.instructions;
            card.appendChild(instr);
        }

        const fields = document.createElement('div');
        const prompts = Array.isArray(msg.prompts) ? msg.prompts : [];
        const inputs = [];
        const submitAnswers = () => {
            if (!s.otpPending || !s.ws || s.ws.readyState !== WebSocket.OPEN) {
                hideOtpPrompt(s);
                return;
            }
            const answers = inputs.map((el) => el.value);
            s.otpSubmitted = true;
            hideOtpPrompt(s);
            if (activeSession !== s) selectSession(s);
            s.ws.send(JSON.stringify({ type: 'kbd_interactive_response', responses: answers }));
            syncActiveUi();
        };
        const cancelAnswers = () => {
            const pending = s.otpPending;
            if (pending && s.ws && s.ws.readyState === WebSocket.OPEN) {
                s.ws.send(JSON.stringify({ type: 'kbd_interactive_response', responses: (pending.prompts || []).map(() => '') }));
            }
            hideOtpPrompt(s);
            syncActiveUi();
        };
        prompts.forEach((p, idx) => {
            const wrap = document.createElement('div');
            wrap.className = 'wssh-signin-field';
            wrap.style.marginBottom = '8px';
            const lbl = document.createElement('label');
            lbl.htmlFor = 'wssh-otp-input-' + s.id + '-' + idx;
            lbl.textContent = p.prompt || 'Code';
            const inp = document.createElement('input');
            inp.id = 'wssh-otp-input-' + s.id + '-' + idx;
            inp.type = p.echo ? 'text' : 'password';
            inp.className = 'form-control input-sm';
            inp.autocomplete = 'one-time-code';
            inp.addEventListener('keydown', (ev) => {
                if (ev.key === 'Enter') {
                    ev.preventDefault();
                    if (idx < inputs.length - 1) inputs[idx + 1].focus();
                    else submitAnswers();
                } else if (ev.key === 'Escape') {
                    ev.preventDefault();
                    cancelAnswers();
                }
            });
            wrap.appendChild(lbl);
            wrap.appendChild(inp);
            fields.appendChild(wrap);
            inputs.push(inp);
        });
        card.appendChild(fields);

        const actions = document.createElement('div');
        actions.style.cssText = 'display:flex;gap:8px;margin-top:8px';
        const subBtn = document.createElement('button');
        subBtn.type = 'button';
        subBtn.className = 'btn btn-primary btn-sm';
        subBtn.style.flex = '1';
        subBtn.textContent = 'Verify';
        subBtn.addEventListener('click', submitAnswers);
        const canBtn = document.createElement('button');
        canBtn.type = 'button';
        canBtn.className = 'btn btn-default btn-sm';
        canBtn.textContent = 'Cancel';
        canBtn.addEventListener('click', cancelAnswers);
        actions.appendChild(subBtn);
        actions.appendChild(canBtn);
        card.appendChild(actions);

        s.otpPane.appendChild(card);
        s.otpPane.hidden = false;

        const updateTimer = () => {
            const rem = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
            timer.textContent = rem + 's left';
            if (rem <= 0) stopOtpTimer(s);
        };
        updateTimer();
        s.otpTimerId = setInterval(updateTimer, 500);
        if (s === activeSession && inputs[0]) inputs[0].focus();
    }

    const FIELD_ERROR_MAP = {
        user: { errId: 'wssh-err-user', inputId: 'wssh-user', adv: false },
        pass: { errId: 'wssh-err-pass', inputId: 'wssh-pass', adv: false },
        key: { errId: 'wssh-err-key', inputId: 'wssh-key', adv: false },
        saved_key: { errId: 'wssh-err-saved-key', inputId: 'wssh-saved-key', adv: false },
        port: { errId: 'wssh-err-port', inputId: 'wssh-port', adv: true },
        jump: { errId: 'wssh-err-jump', inputId: 'wssh-jump', adv: true },
        jump_creds: { errId: 'wssh-err-jump-creds', inputId: 'wssh-jump-user', adv: true },
        reason: { errId: 'wssh-err-reason', inputId: 'wssh-reason', adv: !document.getElementById('wssh-reason-field')?.closest('details') ? false : true },
        notes: { errId: 'wssh-err-notes', inputId: 'wssh-notes-ack', adv: false },
    };
    function clearFieldErrors() {
        Object.values(FIELD_ERROR_MAP).forEach((meta) => {
            const errNode = document.getElementById(meta.errId);
            if (errNode) { errNode.hidden = true; errNode.textContent = ''; }
            const inp = document.getElementById(meta.inputId);
            if (inp) inp.removeAttribute('aria-invalid');
        });
    }
    function showFieldError(field, msg) {
        clearFieldErrors();
        const meta = FIELD_ERROR_MAP[field];
        if (!meta) { showError(msg); return; }
        if (meta.adv && advDetailsEl) advDetailsEl.open = true;
        const errNode = document.getElementById(meta.errId);
        if (errNode) { errNode.textContent = msg; errNode.hidden = false; }
        const inp = document.getElementById(meta.inputId);
        if (inp) {
            inp.setAttribute('aria-invalid', 'true');
            inp.focus();
        }
    }

    function selectSession(s) {
        const wasVisible = !s.pane.hidden;
        if (splitMode && activeSession && activeSession !== s) {
            secondarySession = activeSession;
        }
        activeSession = s;
        term = s.term;
        fitAddon = s.fitAddon;
        searchAddon = s.searchAddon;
        ws = s.ws;
        sessionLog = s.log;
        if (s.lastUsername && userInput) userInput.value = s.lastUsername;
        updateSplitLayout();
        applyTheme(currentTheme);
        syncActiveUi();
        renderSessionTabs();
        if (s.state === 'connected') {
            if (!wasVisible) {
                setTimeout(() => { syncResize(); s.term.focus(); }, 25);
            } else {
                s.term.focus();
            }
        }
    }

    function closeSessionTab(s) {
        if (sessions.length <= 1) return;
        stopOtpTimer(s);
        if (signinOverlay && signinOverlay.parentElement === s.pane && termEl.parentElement) {
            termEl.parentElement.appendChild(signinOverlay);
            signinOverlay.hidden = true;
        }
        if (s.ws) { try { s.ws.close(); } catch {} s.ws = null; }
        try { s.term.dispose(); } catch {}
        s.pane.remove();
        const idx = sessions.indexOf(s);
        if (idx >= 0) sessions.splice(idx, 1);
        if (secondarySession === s) secondarySession = null;
        if (activeSession === s) {
            selectSession(sessions[Math.max(0, idx - 1)]);
        } else {
            updateSplitLayout();
            renderSessionTabs();
            setTimeout(syncResize, 25);
        }
    }

    function syncActiveUi() {
        if (!activeSession || !statusEl) return;
        const state = activeSession.state;
        statusEl.dataset.state = state;
        statusEl.textContent = activeSession.statusText;
        const active = (state === 'connected' || state === 'connecting');
        btnConnect.hidden = false;
        btnConnect.disabled = (state === 'connecting');
        btnConnect.innerHTML = state === 'connecting'
            ? '<i class="fa fa-spinner fa-spin"></i> Connecting…'
            : (activeSession.everConnected ? '<i class="fa fa-refresh"></i> Reconnect' : '<i class="fa fa-plug"></i> Connect');
        btnDisconnect.hidden = (state !== 'connecting');
        if (barDisconnect) barDisconnect.hidden = (state !== 'connected');
        const showReconnect = (!active && activeSession.everConnected);
        if (barReconnect) barReconnect.hidden = !showReconnect;
        if (sftpToggleBtn) sftpToggleBtn.hidden = (state !== 'connected');
        if (sftpDrawer && state !== 'connected') sftpDrawer.hidden = true;
        if (signinTitleEl) signinTitleEl.textContent = 'Sign in to ' + activeSession.hostname;

        // Item 2: mount the sign-in overlay inside the active pane so it never covers the other split pane.
        const prevOverlayHidden = signinOverlay ? signinOverlay.hidden : true;
        const needsCard = (state !== 'connected' && !activeSession.otpPending) && (
            !activeSession.everConnected
            || activeSession.forceCard
            || activeSession.hostkeyBannerVisible
            || activeSession.approvalVisible
        );
        if (signinOverlay) {
            if (signinOverlay.parentElement !== activeSession.pane) {
                activeSession.pane.appendChild(signinOverlay);
            }
            signinOverlay.hidden = !needsCard;
        }
        // Sync per-pane reconnect bars and inactive idle hints across all panes.
        const isPwMode = authMode.value === 'password';
        sessions.forEach((item) => {
            const itemDisconnectedAfterConn = item.everConnected && item.state !== 'connected' && item.state !== 'connecting';
            const showRb = itemDisconnectedAfterConn && !item.otpPending && !(item === activeSession && needsCard);
            item.reconnectBar.hidden = !showRb;
            if (showRb) {
                item.rbMsg.textContent = item.disconnectReason || 'Session closed.';
                if (item.lastUsername && !item.rbUserDirty) item.rbUser.value = item.lastUsername;
                item.rbPass.hidden = !isPwMode;
                item.rbKeyNote.hidden = isPwMode;
            }
            item.idleHint.hidden = !(item !== activeSession && !item.everConnected && item.state !== 'connected' && item.state !== 'connecting' && !item.otpPending);
        });
        form.hidden = false;
        const prevConnected = shellEl.classList.contains('is-connected');
        shellEl.classList.toggle('is-connected', state === 'connected');
        if (hkBadge) {
            hkBadge.hidden = !activeSession.hostKeyText;
            hkBadge.textContent = activeSession.hostKeyText;
            hkBadge.title = activeSession.hostKeyTitle || '';
            if (activeSession.hostKeyCls) hkBadge.className = activeSession.hostKeyCls;
        }
        if (jumpBadge) {
            jumpBadge.hidden = !activeSession.jumpBadgeText;
            jumpBadge.textContent = activeSession.jumpBadgeText;
            jumpBadge.title = activeSession.jumpBadgeTitle || '';
        }
        if (watchersBadge) {
            watchersBadge.hidden = !activeSession.watchersText;
            watchersBadge.textContent = activeSession.watchersText;
        }
        const barHostName = document.getElementById('wssh-bar-hostname');
        const barHostIp = document.getElementById('wssh-bar-host');
        if (barHostName) barHostName.textContent = activeSession.hostname;
        if (barHostIp) {
            barHostIp.textContent = activeSession.host;
            barHostIp.hidden = (activeSession.hostname === activeSession.host);
        }
        const bcWrap = document.getElementById('wssh-broadcast-wrap');
        if (bcWrap) bcWrap.hidden = sessions.filter((x) => x.state === 'connected').length < 2;
        if (state === 'connected') startTimer();
        else stopTimer();
        const nowHidden = signinOverlay ? signinOverlay.hidden : true;
        if ((prevOverlayHidden !== nowHidden || (!splitMode && prevConnected !== (state === 'connected'))) && fitAddon) {
            setTimeout(() => syncResize(), 30);
        }
    }

    newSessionBtn?.addEventListener('click', () => createSessionTab());
    splitToggleBtn?.addEventListener('click', () => {
        if (!splitMode && sessions.length < 2) {
            splitMode = true;
            createSessionTab();
            return;
        }
        splitMode = !splitMode;
        updateSplitLayout();
        setTimeout(syncResize, 30);
    });
    const devSearchInput = document.getElementById('wssh-device-search');
    const devResultsEl = document.getElementById('wssh-device-results');
    let devSearchTimer = null;
    let lastDevResults = [];

    function openDeviceFromResult(dev) {
        if (!dev) return;
        if (devResultsEl) devResultsEl.hidden = true;
        if (devSearchInput) devSearchInput.value = '';
        createSessionTab(dev);
        const portEl = document.getElementById('wssh-port');
        if (portEl) portEl.value = String(dev.port || 22);
        if (dev.username && userInput) userInput.value = dev.username;
    }

    async function runDeviceSearch(q) {
        if (!devResultsEl) return;
        try {
            const resp = await fetch(searchDevicesUrl + '?q=' + encodeURIComponent(q), { headers: { 'Accept': 'application/json' } });
            if (!resp.ok) return;
            const data = await resp.json();
            lastDevResults = Array.isArray(data.devices) ? data.devices : [];
            if (!lastDevResults.length) {
                devResultsEl.innerHTML = '<div style="padding:6px 9px;color:#9aa7bd;font-size:11px">No matching devices found.</div>';
            } else {
                devResultsEl.innerHTML = lastDevResults.map((dev, idx) =>
                    `<button type="button" data-dev-idx="${idx}"><span><strong>${escHtml(dev.hostname)}</strong> <span style="opacity:.65">${escHtml(dev.host)}</span></span><span style="opacity:.7">${escHtml(dev.os || '')}</span></button>`
                ).join('');
            }
            devResultsEl.hidden = false;
        } catch (e) {}
    }

    devSearchInput?.addEventListener('input', () => {
        if (devSearchTimer) clearTimeout(devSearchTimer);
        const q = devSearchInput.value.trim();
        devSearchTimer = setTimeout(() => runDeviceSearch(q), 180);
    });
    devSearchInput?.addEventListener('focus', () => {
        runDeviceSearch(devSearchInput.value.trim());
    });
    devSearchInput?.addEventListener('keydown', (e) => {
        if (e.key === 'Escape' && devResultsEl) {
            devResultsEl.hidden = true;
        } else if (e.key === 'Enter' && lastDevResults.length > 0) {
            e.preventDefault();
            openDeviceFromResult(lastDevResults[0]);
        }
    });
    devResultsEl?.addEventListener('click', (e) => {
        const btn = e.target.closest ? e.target.closest('[data-dev-idx]') : null;
        if (!btn) return;
        openDeviceFromResult(lastDevResults[Number(btn.dataset.devIdx)]);
    });
    document.addEventListener('click', (e) => {
        if (devResultsEl && !devResultsEl.hidden && !e.target.closest?.('.wssh-dev-search-wrap')) {
            devResultsEl.hidden = true;
        }
    });
    createSessionTab();

    function syncResize() {
        sessions.forEach((s) => {
            if (s.pane.hidden) return;
            if (s.fitAddon) s.fitAddon.fit();
            if (s.ws && s.ws.readyState === WebSocket.OPEN) {
                s.ws.send(JSON.stringify({ type: 'resize', cols: s.term.cols, rows: s.term.rows }));
            }
        });
    }
    window.addEventListener('resize', syncResize);

    function setSessionStatus(s, state, text) {
        s.state = state;
        s.statusText = text;
        if (state === 'connected') s.everConnected = true;
        renderSessionTabs();
        if (s === activeSession) syncActiveUi();
    }

    function showError(msg) {
        if (!errEl) return;
        if (!msg) { errEl.hidden = true; errEl.textContent = ''; return; }
        errEl.textContent = msg;
        errEl.hidden = false;
    }

    const buildWsUrl = WSSH.buildWsUrl;

    window.addEventListener('beforeunload', (e) => {
        if (sessions.some((s) => s.ws && s.ws.readyState === WebSocket.OPEN)) {
            e.preventDefault();
            e.returnValue = '';
        }
    });

    function syncAuthSeg(mode) {
        authMode.value = mode;
        authSegBtns.forEach((b) => {
            b.setAttribute('aria-pressed', String(b.getAttribute('data-wssh-auth-btn') === mode));
        });
        pwWrap.hidden = mode !== 'password';
        keyWrap.hidden = mode !== 'key';
        if (savedKeyWrap) savedKeyWrap.hidden = mode !== 'saved_key';
        if (savedPassWrap) savedPassWrap.hidden = mode !== 'saved_key';
        clearFieldErrors();
    }
    authSegBtns.forEach((b) => {
        b.addEventListener('click', () => syncAuthSeg(b.getAttribute('data-wssh-auth-btn') || 'password'));
    });
    authMode.addEventListener('change', () => syncAuthSeg(authMode.value));

    function applyJumpDefaults() {
        if (!jumpSelect) return;
        const selected = jumpSelect.value !== '';
        if (jumpAuthWrap) jumpAuthWrap.hidden = !selected;
        if (!selected) return;
        const opt = jumpSelect.options[jumpSelect.selectedIndex];
        const defUser = opt?.dataset?.defaultUser || '';
        const defKey = opt?.dataset?.savedKey || '';
        const jUserEl = document.getElementById('wssh-jump-user');
        if (defUser && jUserEl) jUserEl.value = defUser;
        if (defKey && jumpSavedKeySelect && jumpSameCheck && jumpAuthMode) {
            jumpSameCheck.checked = false;
            if (jumpCredsWrap) jumpCredsWrap.hidden = false;
            jumpAuthMode.value = 'saved_key';
            jumpAuthMode.dispatchEvent(new Event('change'));
            jumpSavedKeySelect.value = defKey;
        }
    }
    jumpSelect?.addEventListener('change', applyJumpDefaults);
    jumpSameCheck?.addEventListener('change', () => {
        if (jumpCredsWrap) jumpCredsWrap.hidden = jumpSameCheck.checked;
    });
    jumpAuthMode?.addEventListener('change', () => {
        const jm = jumpAuthMode.value;
        if (jumpPwWrap) jumpPwWrap.hidden = jm !== 'password';
        if (jumpKeyWrap) jumpKeyWrap.hidden = jm !== 'key';
        if (jumpSavedKeyWrap) jumpSavedKeyWrap.hidden = jm !== 'saved_key';
        if (jumpSavedPassWrap) jumpSavedPassWrap.hidden = jm !== 'saved_key';
    });
    if (jumpSelect && jumpSelect.value !== '') applyJumpDefaults();

    copyToggleBtn?.addEventListener('click', () => {
        copyOnSelect = !copyOnSelect;
        syncCopyToggle();
    });
    document.getElementById('wssh-paste')?.addEventListener('click', async () => {
        if (!activeSession || !activeSession.ws || activeSession.ws.readyState !== WebSocket.OPEN) return;
        try {
            if (!navigator.clipboard || !navigator.clipboard.readText) {
                flashToast('Use Ctrl+Shift+V to paste');
                return;
            }
            const text = await navigator.clipboard.readText();
            if (text) {
                if (!window.WebSshTerminal.confirmSafePaste(text, dangerGuard, activeSession)) {
                    return;
                }
                window.WebSshTerminal.handleTerminalData(text, {
                    session: activeSession,
                    bufKey: 'lineBuf',
                    dangerGuard,
                    targetLabel: () => activeSession.hostname,
                    sendData: (payload) => {
                        if (activeSession && activeSession.ws && activeSession.ws.readyState === WebSocket.OPEN) {
                            activeSession.ws.send(JSON.stringify({ type: 'input', data: payload }));
                            window.WebSshTerminal.trackInput(activeSession, payload);
                        }
                    },
                });
                activeSession.term.focus();
            }
        } catch (e) {
            flashToast('Clipboard blocked — use Ctrl+Shift+V');
        }
    });

    // SFTP file drawer actions.
    function requestSftpList(path) {
        if (!activeSession || !activeSession.ws || activeSession.ws.readyState !== WebSocket.OPEN) return;
        if (sftpStatusEl) sftpStatusEl.textContent = 'Loading directory…';
        activeSession.ws.send(JSON.stringify({ type: 'sftp_list', path: path || '.' }));
    }
    sftpToggleBtn?.addEventListener('click', () => {
        if (!sftpDrawer) return;
        sftpDrawer.hidden = !sftpDrawer.hidden;
        if (!sftpDrawer.hidden) requestSftpList(sftpPathInput?.value || '.');
        setTimeout(syncResize, 30);
    });
    document.getElementById('wssh-sftp-close')?.addEventListener('click', () => {
        if (sftpDrawer) sftpDrawer.hidden = true;
        setTimeout(syncResize, 30);
    });
    document.getElementById('wssh-sftp-go')?.addEventListener('click', () => requestSftpList(sftpPathInput?.value || '.'));
    document.getElementById('wssh-sftp-up')?.addEventListener('click', () => {
        const cur = (sftpPathInput?.value || '/').replace(/\/+$/, '');
        const parent = cur.includes('/') ? (cur.slice(0, cur.lastIndexOf('/')) || '/') : '..';
        requestSftpList(parent);
    });
    document.getElementById('wssh-sftp-upload')?.addEventListener('click', async () => {
        if (!activeSession || !activeSession.ws || activeSession.ws.readyState !== WebSocket.OPEN) return;
        const fileEl = document.getElementById('wssh-sftp-file');
        const file = fileEl?.files?.[0];
        if (!file) { if (sftpStatusEl) sftpStatusEl.textContent = 'Choose a file first.'; return; }
        if (file.size > 10 * 1024 * 1024) { if (sftpStatusEl) sftpStatusEl.textContent = 'Max upload size is 10 MB.'; return; }
        const dest = window.WebSshCore.joinRemotePath(sftpPathInput?.value || '.', file.name);
        try {
            const b64 = await window.WebSshCore.readFileAsBase64(file);
            if (sftpStatusEl) sftpStatusEl.textContent = 'Uploading ' + file.name + '…';
            activeSession.ws.send(JSON.stringify({ type: 'sftp_upload', path: dest, data: b64 }));
            fileEl.value = '';
        } catch (err) {
            if (sftpStatusEl) sftpStatusEl.textContent = 'Error: ' + (err.message || 'Failed to read file');
        }
    });
    sftpListEl?.addEventListener('click', (e) => {
        const dirLink = e.target.closest ? e.target.closest('[data-sftp-dir]') : null;
        if (dirLink) { requestSftpList(dirLink.dataset.sftpDir); return; }
        const dlBtn = e.target.closest ? e.target.closest('[data-sftp-dl]') : null;
        if (dlBtn && activeSession?.ws?.readyState === WebSocket.OPEN) {
            if (sftpStatusEl) sftpStatusEl.textContent = 'Downloading…';
            activeSession.ws.send(JSON.stringify({ type: 'sftp_download', path: dlBtn.dataset.sftpDl }));
        }
    });

    function openSearch() {
        if (!searchBar || !searchInput) return;
        searchBar.hidden = false;
        searchInput.focus();
        searchInput.select();
    }
    function closeSearch() {
        if (!searchBar) return;
        searchBar.hidden = true;
        activeSession?.term?.focus();
    }
    document.getElementById('wssh-search-toggle')?.addEventListener('click', () => {
        if (searchBar && !searchBar.hidden) closeSearch(); else openSearch();
    });
    document.getElementById('wssh-search-close')?.addEventListener('click', closeSearch);
    document.getElementById('wssh-search-next')?.addEventListener('click', () => {
        if (activeSession?.searchAddon && searchInput.value) activeSession.searchAddon.findNext(searchInput.value);
    });
    document.getElementById('wssh-search-prev')?.addEventListener('click', () => {
        if (activeSession?.searchAddon && searchInput.value) activeSession.searchAddon.findPrevious(searchInput.value);
    });
    searchInput?.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' && activeSession?.searchAddon && searchInput.value) {
            e.preventDefault();
            if (e.shiftKey) activeSession.searchAddon.findPrevious(searchInput.value);
            else activeSession.searchAddon.findNext(searchInput.value);
        } else if (e.key === 'Escape') {
            e.preventDefault();
            closeSearch();
        }
    });
    document.addEventListener('keydown', (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'f') {
            const pane = root.querySelector('[data-wssh-pane="terminal"]');
            if (pane && !pane.hidden) {
                e.preventDefault();
                openSearch();
            }
        }
    });

    document.getElementById('wssh-font-dec')?.addEventListener('click', () => {
        fontSize = Math.max(10, fontSize - 1);
        sessions.forEach((s) => { s.term.options.fontSize = fontSize; });
        syncResize();
    });
    document.getElementById('wssh-font-inc')?.addEventListener('click', () => {
        fontSize = Math.min(22, fontSize + 1);
        sessions.forEach((s) => { s.term.options.fontSize = fontSize; });
        syncResize();
    });
    document.getElementById('wssh-clear')?.addEventListener('click', () => activeSession?.term?.clear());
    const fsBtn = document.getElementById('wssh-fullscreen');
    fsBtn?.addEventListener('click', () => {
        const isFs = shellEl.classList.toggle('is-fullscreen');
        document.body.style.overflow = isFs ? 'hidden' : '';
        fsBtn.innerHTML = isFs ? '<i class="fa fa-compress"></i> Exit fullscreen' : '<i class="fa fa-arrows-alt"></i>';
        fsBtn.title = isFs ? 'Exit fullscreen' : 'Toggle fullscreen';
        setTimeout(syncResize, 40);
    });
    document.getElementById('wssh-download')?.addEventListener('click', () => {
        const log = activeSession ? activeSession.log : [];
        const blob = new Blob([log.join('')], { type: 'text/plain;charset=utf-8' });
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = deviceName + '-ssh-' + new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-') + '.txt';
        a.click();
        URL.revokeObjectURL(a.href);
    });

    function doDisconnect() {
        if (!activeSession) return;
        const s = activeSession;
        hideOtpPrompt(s);
        clearConnectSecrets();
        s.forceCard = false;
        s.disconnectReason = 'Session closed.';
        if (s.ws) { s.ws.close(); s.ws = null; }
        ws = null;
        setSessionStatus(s, 'idle', 'Disconnected');
        if (s.everConnected && authMode.value === 'password') {
            setTimeout(() => { if (s === activeSession && !s.reconnectBar.hidden) s.rbPass.focus(); }, 20);
        }
        setTimeout(refreshHistory, 400);
    }
    btnDisconnect.addEventListener('click', doDisconnect);
    barDisconnect?.addEventListener('click', doDisconnect);
    function triggerReconnect() {
        clearConnectSecrets();
        if (!activeSession) return;
        if (activeSession.lastUsername && userInput) userInput.value = activeSession.lastUsername;
        if (activeSession.everConnected && !activeSession.reconnectBar.hidden && authMode.value === 'password') {
            activeSession.rbPass.focus();
            return;
        }
        activeSession.forceCard = true;
        syncActiveUi();
        if (authMode.value === 'password') document.getElementById('wssh-pass')?.focus();
        else if (authMode.value === 'saved_key') savedKeySelect?.focus();
        else document.getElementById('wssh-key')?.focus();
    }
    barReconnect?.addEventListener('click', triggerReconnect);
    document.getElementById('wssh-trust-new-key')?.addEventListener('click', () => {
        pendingTrustNewHostKey = true;
        if (activeSession) activeSession.hostkeyBannerVisible = false;
        if (hkBanner) hkBanner.hidden = true;
        if (activeSession) activeSession.forceCard = true;
        syncActiveUi();
        if (authMode.value === 'saved_key' && savedKeySelect?.value) {
            form.requestSubmit();
        } else {
            flashToast('Enter credentials & click Connect to trust new host key');
            document.getElementById('wssh-pass')?.focus();
        }
    });

    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        showError('');
        clearFieldErrors();
        const notesAckEl = document.getElementById('wssh-notes-ack');
        if (notesAckEl && !notesAckEl.checked) {
            showFieldError('notes', 'Please acknowledge the device notes above before connecting.');
            return;
        }
        if (hkBanner) hkBanner.hidden = true;
        const s = activeSession || createSessionTab();
        s.hostkeyBannerVisible = false;
        s.approvalVisible = false;
        const username = document.getElementById('wssh-user').value.trim();
        const mode = authMode.value;
        const password = document.getElementById('wssh-pass').value;
        const privateKey = document.getElementById('wssh-key').value.trim();
        const passphrase = mode === 'saved_key'
            ? (document.getElementById('wssh-saved-passphrase')?.value || '')
            : (document.getElementById('wssh-passphrase')?.value || '');
        const savedKeyId = mode === 'saved_key' ? (savedKeySelect?.value || '') : '';
        const port = Number(document.getElementById('wssh-port').value) || 0;
        const legacyEl = document.getElementById('wssh-legacy');
        const legacy = legacyEl ? legacyEl.checked : false;
        const reason = (document.getElementById('wssh-reason')?.value || '').trim();
        const jumpId = jumpSelect ? jumpSelect.value : '';
        const jumpSame = !jumpSameCheck || jumpSameCheck.checked;
        const jumpMode = jumpAuthMode ? jumpAuthMode.value : 'password';
        const jumpUser = (document.getElementById('wssh-jump-user')?.value || '').trim();
        const jumpPass = document.getElementById('wssh-jump-pass')?.value || '';
        const jumpPrivateKey = (document.getElementById('wssh-jump-key')?.value || '').trim();
        const jumpPassphrase = jumpMode === 'saved_key'
            ? (document.getElementById('wssh-jump-saved-passphrase')?.value || '')
            : (document.getElementById('wssh-jump-passphrase')?.value || '');
        const savedJumpKeyId = (jumpId && !jumpSame && jumpMode === 'saved_key')
            ? (jumpSavedKeySelect?.value || '')
            : '';

        if (!username) { showFieldError('user', 'Enter an SSH username.'); return; }
        if (mode === 'password' && !password) { showFieldError('pass', 'Enter a session password.'); return; }
        if (mode === 'key' && !privateKey) { showFieldError('key', 'Paste an SSH private key.'); return; }
        if (mode === 'saved_key' && !savedKeyId) { showFieldError('saved_key', 'Select a saved SSH key (or add one under My settings).'); return; }
        if (!port || port < 1 || port > 65535) { showFieldError('port', 'Enter a valid port (1–65535).'); return; }
        if (jumpId && !jumpSame) {
            if (!jumpUser) { showFieldError('jump_creds', 'Enter a jump host SSH username.'); return; }
            if (jumpMode === 'password' && !jumpPass) { showFieldError('jump_creds', 'Enter a jump host password.'); return; }
            if (jumpMode === 'key' && !jumpPrivateKey) { showFieldError('jump_creds', 'Paste a jump host SSH private key.'); return; }
            if (jumpMode === 'saved_key' && !savedJumpKeyId) { showFieldError('jump_creds', 'Select a saved SSH key for the jump host.'); return; }
        }
        s.lastUsername = username;

        if (s.ws) { s.ws.close(); s.ws = null; }
        setSessionStatus(s, 'connecting', 'Connecting…');
        s.log = [];
        if (s === activeSession) sessionLog = s.log;
        const trustFlag = pendingTrustNewHostKey;
        pendingTrustNewHostKey = false;

        try {
            if (mode === 'key' && saveKeyCheck && saveKeyCheck.checked) {
                const kName = (saveKeyName?.value || '').trim() || (deviceName + ' key');
                const saveResp = await fetch(storeKeyUrl, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
                    body: JSON.stringify({ name: kName, private_key: privateKey }),
                });
                const saveData = await saveResp.json().catch(() => ({}));
                if (saveResp.ok && saveData.key) {
                    appendSavedKeyUi(saveData.key);
                    saveKeyCheck.checked = false;
                    if (saveKeyName) { saveKeyName.value = ''; saveKeyName.hidden = true; }
                }
            }

            const approvalBanner = document.getElementById('wssh-approval-banner');
            const approvalMsgEl = document.getElementById('wssh-approval-msg');
            const reasonHintEl = document.getElementById('wssh-reason-hint');
            const bgCb = document.getElementById('wssh-break-glass');
            const bgReasonEl = document.getElementById('wssh-break-glass-reason');
            const resp = await fetch(s.ticketUrl || ticketUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
                body: JSON.stringify({
                    port,
                    legacy,
                    reason,
                    ssh_user: username,
                    saved_key_id: savedKeyId || null,
                    jump_id: jumpId || null,
                    saved_jump_key_id: savedJumpKeyId || null,
                    notes_ack: Boolean(notesAckEl && notesAckEl.checked),
                    approval_id: s.approvalId || '',
                    break_glass: Boolean(bgCb && bgCb.checked),
                    break_glass_reason: bgReasonEl ? bgReasonEl.value.trim() : '',
                }),
            });
            const data = await resp.json().catch(() => ({}));
            if (resp.status === 202 && data.approval_required) {
                s.approvalId = data.approval_id || '';
                s.approvalVisible = true;
                if (approvalMsgEl) approvalMsgEl.textContent = data.message || ('Second-person approval required (ID: ' + s.approvalId + ').');
                if (approvalBanner) approvalBanner.hidden = false;
                setSessionStatus(s, 'idle', 'Awaiting approval');
                return;
            }
            s.approvalVisible = false;
            if (approvalBanner) approvalBanner.hidden = true;
            if (!resp.ok || !data.ticket) {
                if (data.sensitive_device && reasonHintEl) {
                    reasonHintEl.innerHTML = 'Required pattern: <code>' + escHtml(data.reason_pattern || '^CHG-\\d+') + '</code>';
                    reasonHintEl.style.display = 'block';
                    const bgWrap = document.getElementById('wssh-break-glass-wrap');
                    if (bgWrap && data.can_break_glass) bgWrap.style.display = 'flex';
                    if (advDetailsEl) advDetailsEl.open = true;
                    showFieldError('reason', data.error || 'A valid reason/ticket is required for this device.');
                    setSessionStatus(s, 'idle', 'Disconnected');
                    return;
                }
                throw new Error(data.error || ('Ticket request failed (HTTP ' + resp.status + ')'));
            }
            s.approvalId = '';

            const wsUrl = buildWsUrl(data.ws_path || @json($wsPath), data.ticket);
            const sock = new WebSocket(wsUrl);
            s.ws = sock;
            if (s === activeSession) ws = sock;

            sock.onmessage = (ev) => {
                if (s.ws !== sock) return;
                let msg;
                try { msg = JSON.parse(ev.data); } catch { return; }
                if (msg.type === 'ready') {
                    s.remoteSessionId = msg.session_id || null;
                    const authPayload = {
                        type: 'auth',
                        username,
                        password: mode === 'password' ? password : '',
                        privateKey: mode === 'key' ? privateKey : '',
                        sealedKey: mode === 'saved_key' ? (data.sealed_key || '') : '',
                        passphrase: mode === 'password' ? '' : passphrase,
                        trustNewHostKey: trustFlag,
                        cols: s.term.cols,
                        rows: s.term.rows,
                    };
                    if (jumpId) {
                        authPayload.jumpAuth = jumpSame
                            ? { sameAsTarget: true }
                            : {
                                sameAsTarget: false,
                                username: jumpUser,
                                password: jumpMode === 'password' ? jumpPass : '',
                                privateKey: jumpMode === 'key' ? jumpPrivateKey : '',
                                sealedKey: jumpMode === 'saved_key' ? (data.sealed_jump_key || '') : '',
                                passphrase: jumpMode === 'password' ? '' : jumpPassphrase,
                            };
                    }
                    sock.send(JSON.stringify(authPayload));
                    clearConnectSecrets();
                } else if (msg.type === 'kbd_interactive' && Array.isArray(msg.prompts)) {
                    s.otpPending = msg;
                    showOtpPrompt(s, msg);
                    syncActiveUi();
                } else if (msg.type === 'hostkey') {
                    const badge = window.WebSshTerminal.formatHostKeyBadge(msg.status, msg.fingerprint, msg.error);
                    s.hostKeyText = badge.text;
                    s.hostKeyTitle = badge.title;
                    s.hostKeyCls = badge.cls;
                    s.hostKeyFp = msg.fingerprint || '';
                    if (s === activeSession && hkBadge) {
                        hkBadge.hidden = false;
                        hkBadge.textContent = s.hostKeyText;
                        hkBadge.title = s.hostKeyTitle;
                        hkBadge.className = s.hostKeyCls;
                    }
                    if (msg.status === 'error' || msg.status === 'unknown' || msg.status === 'rejected') {
                        s.hostkeyBannerVisible = true;
                        if (s === activeSession && hkBanner && hkMsg) {
                            hkMsg.textContent = msg.error || (msg.status === 'rejected'
                                ? 'SSH host key was rejected by an administrator. Approve or pre-seed it on the Host Keys page.'
                                : 'SSH host key verification failed.');
                            const trustBtn = document.getElementById('wssh-trust-new-key');
                            if (trustBtn) trustBtn.hidden = (msg.status === 'rejected' || msg.status === 'error');
                            hkBanner.hidden = false;
                        }
                        if (s === activeSession) showError('');
                    } else if (msg.status === 'changed') {
                        s.hostkeyBannerVisible = true;
                        if (hkBanner && hkMsg) {
                            const trustBtn = document.getElementById('wssh-trust-new-key');
                            if (trustBtn) trustBtn.hidden = false;
                            hkMsg.textContent = 'WARNING: SSH host key changed! Previous: ' + (msg.previousFingerprint || '?') + ' · New: ' + (msg.fingerprint || '?');
                            hkBanner.hidden = false;
                        }
                        if (s === activeSession) showError('');
                    }
                } else if (msg.type === 'watchers') {
                    const count = Number(msg.count) || 0;
                    const users = Array.isArray(msg.users) ? msg.users : [];
                    s.watchersText = count > 0
                        ? ('👁 Watched by: ' + (users.length ? users.join(', ') : (count + ' viewer(s)')))
                        : '';
                    if (s === activeSession && watchersBadge) {
                        watchersBadge.hidden = !s.watchersText;
                        watchersBadge.textContent = s.watchersText;
                        if (count > 0) flashToast(s.watchersText);
                    }
                } else if (msg.type === 'connected') {
                    const wasOtp = s.otpSubmitted;
                    s.otpSubmitted = false;
                    s.rbUserDirty = false;
                    hideOtpPrompt(s);
                    s.forceCard = false;
                    s.hostkeyBannerVisible = false;
                    s.approvalVisible = false;
                    clearConnectSecrets();
                    if (wasOtp && activeSession !== s) {
                        selectSession(s);
                    }
                    const jumpOptText = jumpId && jumpSelect ? (jumpSelect.options[jumpSelect.selectedIndex]?.textContent || '').trim() : '';
                    const shortJump = jumpOptText ? jumpOptText.replace(/\s*\([^)]*\)\s*$/, '') : (data.jump ? data.jump.host : '');
                    const via = data.jump ? (' via ' + data.jump.host + ':' + data.jump.port) : '';
                    s.jumpBadgeText = data.jump ? ('⇄ via ' + shortJump) : '';
                    s.jumpBadgeTitle = data.jump ? ('Jump host: ' + (jumpOptText || (data.jump.host + ':' + data.jump.port))) : '';
                    setSessionStatus(s, 'connected', 'Connected (' + data.host + ':' + data.port + via + ')');
                    if (s.pingTimer) clearInterval(s.pingTimer);
                    s.pingTimer = setInterval(() => {
                        if (s.ws && s.ws.readyState === WebSocket.OPEN) {
                            s.ws.send(JSON.stringify({ type: 'ping' }));
                        }
                    }, 25000);
                    window.WebSshTerminal.resetPromptState(s);
                    s.lineBuf = '';
                    s.term.reset();
                    if (s === activeSession) {
                        requestAnimationFrame(() => {
                            if (s === activeSession) {
                                syncResize();
                                s.term.focus();
                            }
                        });
                    }
                } else if (msg.type === 'output' && typeof msg.data === 'string') {
                    s.term.write(msg.data);
                    window.WebSshTerminal.trackOutput(s, msg.data, 'lineBuf');
                    s.log.push(msg.data.replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, ''));
                    if (s.log.length > 5000) s.log.splice(0, s.log.length - 5000);
                } else if (msg.type === 'sftp_list' && s === activeSession) {
                    if (sftpPathInput) sftpPathInput.value = msg.path || '.';
                    if (sftpStatusEl) sftpStatusEl.textContent = (msg.entries || []).length + ' item(s) in ' + (msg.path || '.');
                    if (sftpListEl) {
                        const base = (msg.path || '').replace(/\/+$/, '');
                        const rows = (msg.entries || []).map((item) => {
                            const full = (base === '' ? '' : base + '/') + item.name;
                            const nameCell = item.isDir
                                ? `<a data-sftp-dir="${escHtml(full)}"><i class="fa fa-folder"></i> ${escHtml(item.name)}/</a>`
                                : `<i class="fa fa-file-o"></i> ${escHtml(item.name)}`;
                            const actCell = item.isDir
                                ? ''
                                : `<button type="button" class="btn btn-default btn-xs" data-sftp-dl="${escHtml(full)}" style="padding:1px 6px;font-size:10px"><i class="fa fa-download"></i> Download</button>`;
                            return `<tr><td>${nameCell}</td><td>${item.isDir ? '—' : escHtml(item.size + ' B')}</td><td style="text-align:right">${actCell}</td></tr>`;
                        }).join('');
                        sftpListEl.innerHTML = rows
                            ? `<table><thead><tr><th>Name</th><th>Size</th><th style="text-align:right">Action</th></tr></thead><tbody>${rows}</tbody></table>`
                            : '<span style="opacity:.7">Empty directory.</span>';
                    }
                } else if (window.WebSshCore.dispatchWsMessage(msg, {
                    sftp_file: (m) => {
                        if (s !== activeSession) return;
                        const fname = window.WebSshCore.saveSftpFile(m, WSSH);
                        if (sftpStatusEl) sftpStatusEl.textContent = 'Downloaded ' + fname;
                    },
                    sftp_uploaded: (m) => {
                        if (s !== activeSession) return;
                        if (sftpStatusEl) sftpStatusEl.textContent = 'Uploaded ' + m.path + ' (' + m.size + ' B)';
                        requestSftpList(sftpPathInput?.value || '.');
                    },
                    sftp_error: (m) => {
                        if (s !== activeSession) return;
                        if (sftpStatusEl) sftpStatusEl.textContent = 'Error: ' + (m.message || 'SFTP error');
                    },
                    error: (m) => {
                        hideOtpPrompt(s);
                        clearConnectSecrets();
                        s.disconnectReason = plainDisconnectReason(m.message || 'SSH session error.');
                        if (!s.hostkeyBannerVisible) {
                            showError(m.message || 'SSH session error');
                        } else {
                            showError('');
                        }
                        setSessionStatus(s, 'error', 'Error');
                        if (s === activeSession && !s.hostkeyBannerVisible && authMode.value === 'password') {
                            if (s.everConnected && !s.reconnectBar.hidden) s.rbPass.focus();
                            else if (signinOverlay && !signinOverlay.hidden) document.getElementById('wssh-pass')?.focus();
                        }
                    },
                    closed: (m) => {
                        hideOtpPrompt(s);
                        clearConnectSecrets();
                        s.disconnectReason = plainDisconnectReason(m.message || 'Session closed.');
                        s.term.writeln('\r\n\x1b[90m[' + (m.message || 'Session closed') + ']\x1b[0m');
                        setSessionStatus(s, 'idle', 'Disconnected');
                        if (s === activeSession && s.everConnected && authMode.value === 'password') {
                            setTimeout(() => { if (!s.reconnectBar.hidden) s.rbPass.focus(); }, 20);
                        }
                        setTimeout(refreshHistory, 400);
                    },
                })) {
                    // handled via WebSshCore.dispatchWsMessage
                }
            };

            sock.onerror = () => {
                if (s.ws !== sock) return;
                const checking = 'Connection failed. Checking the WebSSH proxy…';
                showError(checking);
                WSSH.explainConnectionFailure(proxyStatusUrl).then((message) => {
                    if (errEl && !errEl.hidden && errEl.textContent === checking) showError(message);
                });
                s.disconnectReason = 'Connection lost.';
                setSessionStatus(s, 'error', 'Connection failed');
            };
            sock.onclose = () => {
                if (s.ws !== sock) return;
                if (s.pingTimer) { clearInterval(s.pingTimer); s.pingTimer = null; }
                hideOtpPrompt(s);
                clearConnectSecrets();
                if (s.state !== 'error') {
                    if (!s.disconnectReason) s.disconnectReason = 'Session closed.';
                    setSessionStatus(s, 'idle', 'Disconnected');
                }
                s.ws = null;
                s.remoteSessionId = null;
                s.jumpBadgeText = '';
                s.watchersText = '';
                if (s === activeSession) {
                    ws = null;
                    if (jumpBadge) jumpBadge.hidden = true;
                    if (watchersBadge) watchersBadge.hidden = true;
                    if (s.everConnected && !s.reconnectBar.hidden && authMode.value === 'password') {
                        setTimeout(() => s.rbPass.focus(), 20);
                    }
                }
                setTimeout(refreshHistory, 400);
            };
        } catch (err) {
            clearConnectSecrets();
            showError(err.message || 'Unable to start SSH session.');
            setSessionStatus(s, 'error', 'Error');
        }
    });

    // Live indicator of other active SSH sessions on this device + Read-only Watch monitor.
    const activeBanner = document.getElementById('wssh-device-active-banner');
    const watchModal = document.getElementById('wssh-watch-modal');
    const watchTermEl = document.getElementById('wssh-watch-term');
    const watchTitleEl = document.getElementById('wssh-watch-title');
    let watchWs = null;
    let watchTerm = null;

    function closeWatchModal() {
        if (watchWs) { try { watchWs.close(); } catch {} watchWs = null; }
        if (watchTerm) { try { watchTerm.dispose(); } catch {} watchTerm = null; }
        if (watchTermEl) watchTermEl.innerHTML = '';
        if (watchModal) watchModal.style.display = 'none';
    }
    document.getElementById('wssh-watch-close')?.addEventListener('click', closeWatchModal);

    async function pollDeviceActiveSessions() {
        if (!activeBanner) return;
        try {
            const resp = await fetch(activeSessionsUrl + '?device_id=' + encodeURIComponent(String(deviceId)), {
                headers: { 'Accept': 'application/json' },
            });
            if (!resp.ok) return;
            const data = await resp.json();
            const myIds = new Set(sessions.map((x) => x.remoteSessionId).filter(Boolean));
            const others = (Array.isArray(data.sessions) ? data.sessions : [])
                .filter((item) => !item.session_id || !myIds.has(item.session_id));
            if (!others.length) {
                activeBanner.hidden = true;
                activeBanner.innerHTML = '';
                return;
            }
            const lines = others.map((item) => {
                const dur = fmtDuration(item.duration_s);
                const reason = item.reason ? ' · <em>' + escHtml(item.reason) + '</em>' : '';
                const watchBtn = (canWatchUser && item.can_watch && item.session_id)
                    ? ` <button type="button" class="btn btn-info btn-xs" style="margin-left:8px" data-wssh-watch-live="${escHtml(item.session_id)}" data-label="${escHtml((item.user || '') + ' @ ' + deviceName)}"><i class="fa fa-eye"></i> Watch live (Read-only)</button>`
                    : '';
                return `<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:6px;margin:2px 0">
                    <span><i class="fa fa-user-circle"></i> <strong>${escHtml(item.user || 'Another user')}</strong> is currently connected (<code>${escHtml(item.ssh_user || 'ssh')}</code> · ${escHtml(dur)})${reason}</span>
                    <span>${watchBtn}</span>
                </div>`;
            }).join('');
            activeBanner.innerHTML = lines;
            activeBanner.hidden = false;
        } catch (e) {}
    }

    let watchSeq = 0;
    activeBanner?.addEventListener('click', async (e) => {
        const btn = e.target.closest ? e.target.closest('[data-wssh-watch-live]') : null;
        if (!btn || typeof window.Terminal !== 'function') return;
        closeWatchModal();
        const mySeq = ++watchSeq;
        const sid = btn.dataset.wsshWatchLive;
        if (watchTitleEl) watchTitleEl.textContent = 'Monitoring: ' + (btn.dataset.label || deviceName);
        if (watchModal) watchModal.style.display = 'flex';
        watchTerm = new window.Terminal({
            disableStdin: true,
            cursorBlink: false,
            fontSize,
            theme: THEME_PALETTES[currentTheme] || THEME_PALETTES['iterm2-dark'],
            scrollback: 3000,
        });
        const fit = typeof FitCtor === 'function' ? new FitCtor() : null;
        if (fit) watchTerm.loadAddon(fit);
        watchTerm.open(watchTermEl);
        if (fit) {
            fit.fit();
            requestAnimationFrame(() => { try { fit.fit(); watchTerm?.scrollToBottom(); } catch {} });
            setTimeout(() => { try { fit.fit(); watchTerm?.scrollToBottom(); } catch {} }, 80);
        }
        try {
            const resp = await fetch(watchBaseUrl + '/' + encodeURIComponent(sid) + '/watch', {
                method: 'POST',
                headers: { 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
            });
            if (mySeq !== watchSeq || watchModal.style.display === 'none') return;
            const data = await resp.json();
            if (!resp.ok || !data.ticket) throw new Error('Unable to start watch session');
            if (mySeq !== watchSeq || watchModal.style.display === 'none') return;
            watchWs = window.WebSshCore.attachWatchStream({
                wsPath: data.ws_path || @json($wsPath),
                ticket: data.ticket,
                term: watchTerm,
                isCurrent: (s) => watchWs === s,
            });
        } catch (err) {
            if (mySeq === watchSeq && watchTerm) watchTerm.writeln('\x1b[31mFailed to attach read-only monitor stream.\x1b[0m');
        }
    });

    hkBadge?.addEventListener('click', () => {
        const fp = activeSession && activeSession.hostKeyFp;
        if (fp) copyTextFallback(fp).then((ok) => { if (ok) flashToast('Fingerprint copied'); });
    });
    document.getElementById('wssh-break-glass')?.addEventListener('change', (e) => {
        const bgR = document.getElementById('wssh-break-glass-reason');
        if (bgR) bgR.style.display = e.target.checked ? '' : 'none';
    });
    document.getElementById('wssh-approval-retry')?.addEventListener('click', () => {
        form?.dispatchEvent(new Event('submit', { cancelable: true }));
    });
    pollDeviceActiveSessions();
    setInterval(() => { if (!document.hidden) pollDeviceActiveSessions(); }, 10000);
})();
</script>
</x-device.page>
@endsection
