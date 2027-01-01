@extends('layouts.librenmsv1')

@section('content')
@php
    $osLabels = array_merge($osGroups, $registeredOses);
@endphp
@include('webssh::partials.styles')
<div class="container-fluid wssh-wrap wssh-page" style="max-width:1200px" data-webssh-settings-page>
    @if(!empty($isAdmin))
        @include('webssh::partials.proxy-warning')
    @endif
    <div id="wssh-settings-notice" class="alert alert-warning" role="status" hidden style="margin-bottom:12px"></div>
    <div class="wssh-card">
        <div class="wssh-head">
            <h3><i class="fa fa-sliders wssh-head-icon" aria-hidden="true"></i>WebSSH — My Settings</h3>
            @if(!empty($auditEnabled))
                <a href="{{ route('webssh.history') }}" class="btn btn-default btn-xs"><i class="fa fa-history"></i> Session History</a>
            @endif
        </div>
        <div>
            {{-- 1. Terminal preferences --}}
            <div class="wssh-settings-card">
                <h4>My terminal preferences</h4>
                <p class="text-muted" style="font-size:12px;margin-bottom:10px">Saved to your LibreNMS account so they follow you across browsers.</p>
                <form id="wssh-prefs-form" class="form-inline" style="display:flex;flex-wrap:wrap;gap:10px 14px;align-items:flex-end">
                    <div class="form-group">
                        <label for="wssh-pref-user" style="display:block;font-size:11px">Default SSH username</label>
                        <input id="wssh-pref-user" type="text" class="form-control input-sm" maxlength="128" value="{{ $userSettings['default_username'] }}" placeholder="Leave blank for LibreNMS username" style="width:220px">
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
                        <label style="font-size:12px" title="Prompt for confirmation before sending destructive commands like reload, reboot, write erase, or rm -rf">
                            <input id="wssh-pref-danger" type="checkbox" @checked($userSettings['danger_guard'] ?? true)> Confirm dangerous commands
                        </label>
                    </div>
                    <div class="checkbox" style="margin-bottom:5px">
                        <label style="font-size:12px" title="Automatically send OS-specific disable-paging command (e.g. terminal length 0, no page, set cli screen-length 0) on SSH connect">
                            <input id="wssh-pref-paging" type="checkbox" @checked(!empty($userSettings['auto_disable_paging']))> Auto-disable pagination
                        </label>
                    </div>
                    <div class="form-group">
                        <label for="wssh-pref-bell" style="display:block;font-size:11px">Bell notifications</label>
                        <select id="wssh-pref-bell" class="form-control input-sm">
                            <option value="off" @selected(($userSettings['bell_mode'] ?? 'visual') === 'off')>Off</option>
                            <option value="visual" @selected(($userSettings['bell_mode'] ?? 'visual') === 'visual')>Visual tab flash</option>
                            <option value="sound" @selected(($userSettings['bell_mode'] ?? 'visual') === 'sound')>Visual + subtle beep</option>
                        </select>
                    </div>
                    <button type="submit" class="btn btn-primary btn-sm">Save preferences</button>
                    <span id="wssh-prefs-msg" class="text-success" style="font-size:12px"></span>
                </form>
                <form id="wssh-iterm-form" class="form-inline" style="display:flex;flex-wrap:wrap;gap:8px;align-items:flex-end;margin-top:12px;padding-top:10px;border-top:1px solid var(--wssh-border)">
                    <div class="form-group">
                        <label for="wssh-iterm-file" style="display:block;font-size:11px">Import custom iTerm2 theme (.json)@if(!empty($customTheme)) · Current: <strong>{{ $customTheme['name'] ?? 'Custom' }}</strong>@endif</label>
                        <input id="wssh-iterm-file" type="file" accept=".json,application/json" class="form-control input-sm" required style="max-width:250px">
                    </div>
                    <button type="submit" class="btn btn-default btn-sm"><i class="fa fa-paint-brush"></i> Import iTerm2 theme</button>
                    <span id="wssh-iterm-msg" style="font-size:12px"></span>
                </form>
            </div>

            {{-- 2. SSH username by device OS --}}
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
                                        <option value="{{ $osSlug }}">{{ $osLabel }}</option>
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

            {{-- 3. Saved SSH keys --}}
            @if(!empty($allowSavedKeys))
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

            {{-- 5. Jump hosts --}}
            @if(!empty($allowUserJumps))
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
                    @if(!empty($allowSavedKeys))
                    <div class="form-group">
                        <label for="wssh-jh-key" style="display:block;font-size:11px">Default saved key (optional)</label>
                        <select id="wssh-jh-key" class="form-control input-sm" style="max-width:170px">
                            <option value="">None</option>
                            @foreach($savedKeys as $sk)
                                <option value="{{ $sk['id'] }}">{{ $sk['name'] }}</option>
                            @endforeach
                        </select>
                    </div>
                    @endif
                    <div class="form-group">
                        <label for="wssh-jh-subnets" style="display:block;font-size:11px">Auto-jump subnets (CIDR, optional)</label>
                        <input id="wssh-jh-subnets" type="text" class="form-control input-sm" maxlength="256" placeholder="10.50.0.0/16, 192.168.4.0/24" style="width:205px">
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

            {{-- 6. Backup, Import & Shared Team Templates --}}
            <div class="wssh-settings-card">
                <h4>Backup, import &amp; shared team templates</h4>
                <p class="text-muted" style="font-size:12px;margin-bottom:10px">Export or import your terminal preferences, per-OS username rules, and jump host definitions as JSON, or apply a shared team template. <strong>Private SSH keys and passwords are never included.</strong></p>

                <div style="display:flex;flex-wrap:wrap;gap:10px 14px;align-items:flex-end;margin-bottom:14px">
                    <div>
                        <a href="{{ route('webssh.settings.export') }}" class="btn btn-default btn-sm"><i class="fa fa-download"></i> Export my settings (.json)</a>
                    </div>
                    <form id="wssh-import-form" class="form-inline" style="display:flex;flex-wrap:wrap;gap:8px;align-items:flex-end">
                        <div class="form-group">
                            <label for="wssh-import-file" style="display:block;font-size:11px">Import backup (.json)</label>
                            <input id="wssh-import-file" type="file" accept=".json,application/json" class="form-control input-sm" required style="max-width:230px">
                        </div>
                        <div class="form-group">
                            <label for="wssh-import-mode" style="display:block;font-size:11px">Mode</label>
                            <select id="wssh-import-mode" class="form-control input-sm">
                                <option value="merge" selected>Merge (keep mine + add)</option>
                                <option value="replace">Replace all settings</option>
                            </select>
                        </div>
                        <button type="submit" class="btn btn-primary btn-sm"><i class="fa fa-upload"></i> Import</button>
                        <span id="wssh-import-msg" style="font-size:12px"></span>
                    </form>
                </div>

                @if(!empty($isAdmin))
                    <form id="wssh-tpl-form" class="form-inline" style="display:flex;flex-wrap:wrap;gap:8px 10px;align-items:flex-end;margin-bottom:14px;padding-top:10px;border-top:1px solid var(--wssh-border)">
                        <div class="form-group">
                            <label for="wssh-tpl-name" style="display:block;font-size:11px">Save my current settings as shared template (Admin)</label>
                            <input id="wssh-tpl-name" type="text" class="form-control input-sm" maxlength="64" placeholder="e.g. NetOps Standard" required style="width:210px">
                        </div>
                        <div class="form-group">
                            <label for="wssh-tpl-desc" style="display:block;font-size:11px">Description (optional)</label>
                            <input id="wssh-tpl-desc" type="text" class="form-control input-sm" maxlength="200" placeholder="RADIUS usernames + jump host defaults" style="width:280px">
                        </div>
                        <button type="submit" class="btn btn-success btn-sm"><i class="fa fa-share-alt"></i> Save shared template</button>
                        <span id="wssh-tpl-msg" style="font-size:12px"></span>
                    </form>
                @endif

                <div class="table-responsive">
                    <table class="wssh-table" id="wssh-templates-table">
                        <thead>
                            <tr><th>Shared template</th><th>Contents</th><th>Updated</th><th class="text-right">Action</th></tr>
                        </thead>
                        <tbody>
                            @forelse($templates as $tpl)
                                @php
                                    $b = $tpl['bundle'] ?? [];
                                    $summary = sprintf(
                                        '%d OS rules · %d jump hosts',
                                        count($b['os_usernames'] ?? []),
                                        count($b['jump_hosts'] ?? [])
                                    );
                                @endphp
                                <tr data-tpl-row="{{ $tpl['id'] }}">
                                    <td>
                                        <strong>{{ $tpl['name'] }}</strong>
                                        @if($tpl['description'] !== '')
                                            <br><small class="text-muted">{{ $tpl['description'] }}</small>
                                        @endif
                                    </td>
                                    <td class="text-muted">{{ $summary }}</td>
                                    <td class="text-nowrap">{{ $tpl['updated_at'] }} @if($tpl['created_by'] !== '')<br><small class="text-muted">by {{ $tpl['created_by'] }}</small>@endif</td>
                                    <td class="text-right text-nowrap">
                                        <button type="button" class="btn btn-primary btn-xs" data-wssh-apply-tpl="{{ $tpl['id'] }}" data-mode="merge" title="Merge template into your current settings">Apply (Merge)</button>
                                        <button type="button" class="btn btn-default btn-xs" data-wssh-apply-tpl="{{ $tpl['id'] }}" data-mode="replace" title="Replace your settings with this template">Replace</button>
                                        @if(!empty($isAdmin))
                                            <button type="button" class="btn btn-danger btn-xs" data-wssh-del-tpl="{{ $tpl['id'] }}">Delete</button>
                                        @endif
                                    </td>
                                </tr>
                            @empty
                                <tr data-tpl-empty><td colspan="4" class="text-muted">No shared team templates saved yet.@if(!empty($isAdmin)) Save your current settings above so other users can apply them in one click.@endif</td></tr>
                            @endforelse
                        </tbody>
                    </table>
                </div>
            </div>

            @if(!empty($isAdmin))
            {{-- 7. Admin: Ad-hoc Quick Connect Policy --}}
            <div class="wssh-settings-card" id="wssh-adhoc-policy-card">
                <h4>Ad-hoc Quick Connect policy (Admin)</h4>
                <p class="text-muted" style="font-size:12px;margin-bottom:10px">
                    Allow authorized engineers to SSH into non-LibreNMS IPs/hostnames (such as Day-0 switches or OOB devices) from the <strong>Network SSH Workspace</strong>.
                    Disabled by default. Loopback (<code>127.0.0.0/8</code>, <code>::1</code>) and link-local/metadata (<code>169.254.0.0/16</code>, <code>fe80::/10</code>) ranges are always blocked, and DNS is pinned server-side before minting tickets.
                </p>
                <form id="wssh-adhoc-policy-form" class="form-inline" style="display:flex;flex-wrap:wrap;gap:10px;align-items:flex-end">
                    <div class="checkbox" style="margin-bottom:5px;width:100%">
                        <label style="font-size:12px;font-weight:600">
                            <input id="wssh-adhoc-enabled" type="checkbox" @checked(!empty($adhocPolicy['enabled']))>
                            Enable Ad-hoc Quick Connect in Network SSH Workspace
                        </label>
                    </div>
                    <div class="form-group">
                        <label for="wssh-adhoc-cidrs" style="display:block;font-size:11px">Allowed target CIDRs (required when enabled)</label>
                        <input id="wssh-adhoc-cidrs" type="text" class="form-control input-sm" value="{{ $adhocPolicy['allowed_cidrs'] ?? '' }}" placeholder="e.g. 10.0.0.0/8, 192.168.4.0/24" style="width:290px">
                    </div>
                    <div class="form-group">
                        <label for="wssh-adhoc-ports" style="display:block;font-size:11px">Allowed TCP ports</label>
                        <input id="wssh-adhoc-ports" type="text" class="form-control input-sm" value="{{ $adhocPolicy['allowed_ports'] ?? '22' }}" placeholder="22, 2222" style="width:120px">
                    </div>
                    <div class="form-group">
                        <label for="wssh-adhoc-roles" style="display:block;font-size:11px">Allowed LibreNMS roles</label>
                        <input id="wssh-adhoc-roles" type="text" class="form-control input-sm" value="{{ $adhocPolicy['allowed_roles'] ?? 'admin' }}" placeholder="admin" style="width:140px">
                    </div>
                    <div class="checkbox" style="margin-bottom:5px">
                        <label style="font-size:12px">
                            <input id="wssh-adhoc-reason" type="checkbox" @checked(!empty($adhocPolicy['require_reason']))> Require Reason / Ticket
                        </label>
                    </div>
                    <button type="submit" class="btn btn-primary btn-sm"><i class="fa fa-shield"></i> Save policy</button>
                    <span id="wssh-adhoc-msg" style="font-size:12px"></span>
                </form>
            </div>

            {{-- 8. Admin: Recordings redaction policy --}}
            @php
                $redPol = $redactionPolicy ?? ['redact_secrets' => true, 'updated_by' => null, 'updated_at' => null, 'storage_error' => false];
                $redactOn = ! array_key_exists('redact_secrets', $redPol) || $redPol['redact_secrets'] !== false;
            @endphp
            <div class="wssh-settings-card" id="wssh-recordings-policy-card">
                <h4>Recordings</h4>
                <p class="text-muted" style="font-size:12px;margin-bottom:10px">
                    Replaces known passwords, SNMP communities and keys with <code>[REDACTED]</code> before they are saved. The live terminal always shows everything. Existing recordings do not change.
                </p>
                @if(!empty($redPol['storage_error']))
                    <div class="alert alert-danger" id="wssh-redact-storage-error" style="padding:8px 12px;margin-bottom:10px;font-size:12px">
                        {{ \LibreNMS\Plugins\WebSsh\Services\RedactionPolicy::STORAGE_ERROR_MESSAGE }}
                    </div>
                @endif
                <div class="alert alert-warning" id="wssh-redact-off-warning" style="padding:8px 12px;margin-bottom:10px;font-size:12px;{{ $redactOn ? 'display:none;' : '' }}">
                    <i class="fa fa-exclamation-triangle"></i> <strong>Warning:</strong> Passwords and SNMP communities are currently saved in readable text in new recordings and snapshots.
                </div>
                <form id="wssh-redaction-policy-form" class="form-inline" style="display:flex;flex-wrap:wrap;gap:12px;align-items:center">
                    <div class="checkbox" style="margin:0">
                        <label style="font-size:12px;font-weight:600">
                            <input id="wssh-redact-secrets" type="checkbox" @checked($redactOn)>
                            Hide secrets in recordings and snapshots
                        </label>
                    </div>
                    <button type="submit" class="btn btn-primary btn-sm"><i class="fa fa-save"></i> Save</button>
                    <span id="wssh-redact-msg" style="font-size:12px"></span>
                </form>
                <div id="wssh-redact-meta" class="text-muted" style="font-size:11px;margin-top:8px">
                    @if(!empty($redPol['updated_by']))
                        Last changed by <strong>{{ $redPol['updated_by'] }}</strong>{{ !empty($redPol['updated_at']) ? ' at '.str_replace(['T', 'Z'], [' ', ''], substr((string) $redPol['updated_at'], 0, 19)).' UTC' : '' }}.
                    @else
                        Using default setting.
                    @endif
                </div>
            </div>
            @endif
            @if(!empty($permissionMatrix))
            {{-- Read-only Effective Permissions Matrix (Issue #7) --}}
            <div class="wssh-settings-card" id="wssh-policy-matrix-card">
                <h4>My effective permissions</h4>
                @if(isset($abilityPolicyStatus) && empty($abilityPolicyStatus['valid']))
                    <div class="alert alert-danger" id="wssh-ability-roles-error" style="padding:8px 12px;margin-bottom:10px;font-size:12px">
                        <strong>Configuration error:</strong> {{ $abilityPolicyStatus['error'] ?? 'WEBSSH_ABILITY_ROLES is malformed; all abilities are denied (fail-closed).' }}
                    </div>
                @elseif(!empty($abilityPolicyStatus['unknown']))
                    <div class="alert alert-warning" id="wssh-ability-roles-warning" style="padding:8px 12px;margin-bottom:10px;font-size:12px">
                        <strong>Warning:</strong> Unknown ability name(s) in <code>WEBSSH_ABILITY_ROLES</code>: <code>{{ implode(', ', $abilityPolicyStatus['unknown']) }}</code>.
                    </div>
                @endif
                <p class="text-muted" style="font-size:12px;margin-bottom:10px">
                    Resolved server-side from <code>WebSshPolicy</code> (configure overrides with <code>WEBSSH_ABILITY_ROLES</code> and per-role command rules with <code>WEBSSH_COMMAND_POLICIES</code>).
                    @if(!empty($commandPolicy))
                        @if(!empty($commandPolicy['invalid']))
                            <br><span class="text-danger"><strong>Command guardrail misconfigured (fail-closed):</strong> {{ $commandPolicy['error'] ?? 'Invalid WEBSSH_COMMAND_POLICIES regex' }}</span>
                        @else
                            <br><strong>Active command guardrail (role: <code>{{ $commandPolicy['role'] }}</code> — accident prevention only; use device TACACS+/RBAC for authoritative control):</strong>
                            @if(!empty($commandPolicy['allow'])) allow <code>{{ $commandPolicy['allow'] }}</code>@endif
                            @if(!empty($commandPolicy['deny'])) deny <code>{{ $commandPolicy['deny'] }}</code>@endif
                        @endif
                    @endif
                </p>
                <div class="table-responsive">
                    <table class="wssh-table">
                        <thead>
                            <tr><th>Ability</th><th>Description</th><th>Configured roles</th><th>Your access</th></tr>
                        </thead>
                        <tbody>
                            @foreach($permissionMatrix as $pm)
                                <tr>
                                    <td><code>{{ $pm['ability'] }}</code></td>
                                    <td>{{ $pm['label'] }}</td>
                                    <td class="text-muted"><code>{{ $pm['roles'] }}</code></td>
                                    <td>
                                        <span class="label {{ !empty($pm['allowed']) ? 'label-success' : 'label-default' }}">
                                            {{ !empty($pm['allowed']) ? 'Allowed' : 'Denied' }}
                                        </span>
                                    </td>
                                </tr>
                            @endforeach
                        </tbody>
                    </table>
                </div>
            </div>
            @endif
        </div>
    </div>
</div>

<script>
(function () {
    'use strict';
    const root = document.querySelector('[data-webssh-settings-page]');
    if (!root) return;

    const csrfToken = @json(csrf_token());
    const saveSettingsUrl = @json(route('webssh.settings.save'));
    const saveAdhocPolicyUrl = @json(route('webssh.adhoc_policy.save'));
    const saveRedactionPolicyUrl = @json(route('webssh.redaction_policy.save'));
    const storeOsUserUrl = @json(route('webssh.os_usernames.store'));
    const deleteOsUserBaseUrl = @json(url('/plugin/webssh/os-usernames'));
    const storeKeyUrl = @json(route('webssh.keys.store'));
    const deleteKeyBaseUrl = @json(url('/plugin/webssh/keys'));
    const storeJumpUrl = @json(route('webssh.jumps.store'));
    const deleteJumpBaseUrl = @json(url('/plugin/webssh/jumps'));
    const importSettingsUrl = @json(route('webssh.settings.import'));
    const importItermUrl = @json(route('webssh.theme.iterm2'));
    const storeTemplateUrl = @json(route('webssh.templates.store'));
    const templateBaseUrl = @json(url('/plugin/webssh/templates'));
    const osLabels = @json($osLabels);
    const librenmsUser = @json($librenmsUser);

    function escHtml(v) {
        return String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    }

    const noticeEl = document.getElementById('wssh-settings-notice');
    function showNotice(text) {
        if (!noticeEl || !text) return;
        noticeEl.textContent = text;
        noticeEl.hidden = false;
    }
    try {
        const savedNotice = window.sessionStorage.getItem('wssh_settings_notice');
        if (savedNotice) {
            window.sessionStorage.removeItem('wssh_settings_notice');
            showNotice(savedNotice);
        }
    } catch (_) {}
    function skippedJumpMessage(prefix, skipped) {
        const n = Number(skipped || 0);
        if (n <= 0) return '';
        return prefix + ' ' + n + ' jump ' + (n === 1 ? 'host was' : 'hosts were') + ' skipped because their details are not valid.';
    }

    document.getElementById('wssh-prefs-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const msgEl = document.getElementById('wssh-prefs-msg');
        msgEl.textContent = 'Saving…';
        try {
            const resp = await fetch(saveSettingsUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
                body: JSON.stringify({
                    default_username: document.getElementById('wssh-pref-user').value.trim(),
                    theme: document.getElementById('wssh-pref-theme').value,
                    font_size: Number(document.getElementById('wssh-pref-font').value) || 13,
                    scrollback: Number(document.getElementById('wssh-pref-scrollback')?.value) || 20000,
                    copy_on_select: document.getElementById('wssh-pref-copy').checked,
                    danger_guard: document.getElementById('wssh-pref-danger')?.checked ?? true,
                    auto_disable_paging: document.getElementById('wssh-pref-paging')?.checked ?? false,
                    bell_mode: document.getElementById('wssh-pref-bell')?.value || 'visual',
                }),
            });
            const data = await resp.json();
            if (!resp.ok || !data.ok) throw new Error(data.error || 'Save failed');
            msgEl.textContent = 'Saved!';
            setTimeout(() => { msgEl.textContent = ''; }, 2500);
        } catch (err) {
            msgEl.textContent = 'Error: ' + (err.message || 'unable to save');
        }
    });

    document.getElementById('wssh-adhoc-policy-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const msgEl = document.getElementById('wssh-adhoc-msg');
        msgEl.className = 'text-muted';
        msgEl.textContent = 'Saving…';
        try {
            const resp = await fetch(saveAdhocPolicyUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
                body: JSON.stringify({
                    enabled: document.getElementById('wssh-adhoc-enabled')?.checked ?? false,
                    allowed_cidrs: document.getElementById('wssh-adhoc-cidrs')?.value.trim() || '',
                    allowed_ports: document.getElementById('wssh-adhoc-ports')?.value.trim() || '22',
                    allowed_roles: document.getElementById('wssh-adhoc-roles')?.value.trim() || 'admin',
                    require_reason: document.getElementById('wssh-adhoc-reason')?.checked ?? false,
                }),
            });
            const data = await resp.json();
            if (!resp.ok || !data.ok) throw new Error(data.error || 'Failed to save policy');
            msgEl.className = 'text-success';
            msgEl.textContent = data.policy.enabled ? 'Policy saved (Ad-hoc Quick Connect enabled).' : 'Policy saved (Ad-hoc Quick Connect disabled).';
        } catch (err) {
            msgEl.className = 'text-danger';
            msgEl.textContent = err.message || 'Error saving policy';
        }
    });

    (function initRedactionPolicyForm() {
        const form = document.getElementById('wssh-redaction-policy-form');
        const checkbox = document.getElementById('wssh-redact-secrets');
        const msgEl = document.getElementById('wssh-redact-msg');
        const warnEl = document.getElementById('wssh-redact-off-warning');
        const metaEl = document.getElementById('wssh-redact-meta');
        if (!form || !checkbox) return;
        let savedState = Boolean(checkbox.checked);

        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            const nextState = Boolean(checkbox.checked);
            if (savedState && !nextState) {
                const confirmed = window.confirm('Passwords and SNMP communities will be saved in readable text in new recordings and snapshots. Anyone who can open them can read them.');
                if (!confirmed) {
                    checkbox.checked = true;
                    return;
                }
            }
            msgEl.className = 'text-muted';
            msgEl.textContent = 'Saving…';
            try {
                const resp = await fetch(saveRedactionPolicyUrl, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
                    body: JSON.stringify({ redact_secrets: nextState }),
                });
                const data = await resp.json();
                if (!resp.ok || !data.ok) throw new Error(data.error || 'Failed to save setting');
                savedState = Boolean(data.policy.redact_secrets);
                checkbox.checked = savedState;
                if (warnEl) warnEl.style.display = savedState ? 'none' : '';
                if (metaEl && data.policy.updated_by) {
                    const when = String(data.policy.updated_at || '').replace('T', ' ').replace('Z', '').slice(0, 19);
                    metaEl.textContent = '';
                    metaEl.append('Last changed by ');
                    const strong = document.createElement('strong');
                    strong.textContent = String(data.policy.updated_by);
                    metaEl.append(strong);
                    if (when) metaEl.append(' at ' + when + ' UTC');
                    metaEl.append('.');
                }
                const storErr = document.getElementById('wssh-redact-storage-error');
                if (storErr) storErr.style.display = 'none';
                msgEl.className = 'text-success';
                msgEl.textContent = savedState ? 'Saved (secrets are hidden in new recordings).' : 'Saved (secrets are not hidden in new recordings).';
            } catch (err) {
                checkbox.checked = savedState;
                msgEl.className = 'text-danger';
                msgEl.textContent = err.message || 'Error saving setting';
            }
        });
    })();

    document.getElementById('wssh-iterm-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const msgEl = document.getElementById('wssh-iterm-msg');
        const file = document.getElementById('wssh-iterm-file')?.files?.[0];
        if (!file) return;
        msgEl.className = 'text-muted';
        msgEl.textContent = 'Importing…';
        try {
            const profile = JSON.parse(await file.text());
            const resp = await fetch(importItermUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
                body: JSON.stringify({ profile }),
            });
            const data = await resp.json();
            if (!resp.ok || !data.ok) throw new Error(data.error || 'Import failed');
            document.getElementById('wssh-pref-theme').value = 'custom';
            msgEl.className = 'text-success';
            msgEl.textContent = 'Imported "' + (data.theme?.name || 'Custom') + '" & activated!';
        } catch (err) {
            msgEl.className = 'text-danger';
            msgEl.textContent = err.message || 'Invalid iTerm2 JSON';
        }
    });

    const ouMode = document.getElementById('wssh-ou-mode');
    const ouCustomWrap = root.querySelector('[data-wssh-ou-custom-wrap]');
    ouMode?.addEventListener('change', () => {
        if (ouCustomWrap) ouCustomWrap.hidden = ouMode.value !== 'custom';
    });

    document.getElementById('wssh-osuser-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const msgEl = document.getElementById('wssh-ou-msg');
        msgEl.className = 'text-muted';
        msgEl.textContent = 'Saving…';
        const os = document.getElementById('wssh-ou-os').value;
        const mode = ouMode ? ouMode.value : 'librenms';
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
            tbody?.querySelector('[data-osuser-row="' + rule.os + '"]')?.remove();
            if (tbody) {
                const tr = document.createElement('tr');
                tr.dataset.osuserRow = rule.os;
                const userHtml = rule.mode === 'librenms'
                    ? `<span class="label label-info">LibreNMS user</span> <code>${escHtml(librenmsUser)}</code>`
                    : `<code>${escHtml(rule.username)}</code>`;
                tr.innerHTML = `<td>${escHtml(osLabels[rule.os] || rule.os)}</td><td>${userHtml}</td><td class="text-right"><button type="button" class="btn btn-danger btn-xs" data-wssh-del-osuser="${escHtml(rule.os)}">Delete</button></td>`;
                tbody.appendChild(tr);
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
            if (resp.ok) document.querySelector('[data-osuser-row="' + os + '"]')?.remove();
        } catch (err) {}
    });

    document.getElementById('wssh-vault-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const msgEl = document.getElementById('wssh-vault-msg');
        msgEl.className = 'text-muted';
        msgEl.textContent = 'Encrypting & saving…';
        try {
            const resp = await fetch(storeKeyUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
                body: JSON.stringify({
                    name: document.getElementById('wssh-vault-name').value.trim(),
                    private_key: document.getElementById('wssh-vault-pem').value.trim(),
                }),
            });
            const data = await resp.json();
            if (!resp.ok || !data.key) throw new Error(data.error || 'Could not save key');
            const meta = data.key;
            document.getElementById('wssh-vault-name').value = '';
            document.getElementById('wssh-vault-pem').value = '';
            const tbody = document.querySelector('#wssh-saved-keys-table tbody');
            tbody?.querySelector('[data-key-empty]')?.remove();
            if (tbody) {
                const tr = document.createElement('tr');
                tr.dataset.keyRow = meta.id;
                tr.innerHTML = `<td><strong>${escHtml(meta.name)}</strong></td><td><code>${escHtml(meta.fingerprint)}</code></td><td>${meta.encrypted ? 'Prompt on connect' : 'None'}</td><td class="text-nowrap">${escHtml(meta.created_at || '—')}</td><td class="text-right"><button type="button" class="btn btn-danger btn-xs" data-wssh-del-key="${escHtml(meta.id)}">Delete</button></td>`;
                tbody.appendChild(tr);
            }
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
            if (resp.ok) document.querySelector('[data-key-row="' + id + '"]')?.remove();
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

    document.getElementById('wssh-jump-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const msgEl = document.getElementById('wssh-jh-msg');
        msgEl.className = 'text-muted';
        msgEl.textContent = 'Saving…';
        const editId = document.getElementById('wssh-jh-id')?.value || '';
        try {
            const resp = await fetch(storeJumpUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
                body: JSON.stringify({
                    id: editId || undefined,
                    name: document.getElementById('wssh-jh-name').value.trim(),
                    host: document.getElementById('wssh-jh-host').value.trim(),
                    port: Number(document.getElementById('wssh-jh-port').value) || 22,
                    username: document.getElementById('wssh-jh-user').value.trim(),
                    saved_key_id: document.getElementById('wssh-jh-key')?.value || '',
                    auto_subnets: (document.getElementById('wssh-jh-subnets')?.value || '').trim(),
                }),
            });
            const data = await resp.json();
            if (!resp.ok || !data.jump) throw new Error(data.error || 'Could not save jump host');
            const jh = data.jump;
            resetJumpForm();
            const tbody = document.querySelector('#wssh-jumps-table tbody');
            tbody?.querySelector('[data-jump-empty]')?.remove();
            tbody?.querySelector('[data-jump-row="' + jh.id + '"]')?.remove();
            if (tbody) {
                const tr = document.createElement('tr');
                tr.dataset.jumpRow = jh.id;
                const keyBadge = jh.saved_key_id ? ' <span class="label label-default">Saved key</span>' : '';
                const subHtml = jh.auto_subnets ? `<code>${escHtml(jh.auto_subnets)}</code>` : '<span class="text-muted">—</span>';
                tr.innerHTML = `<td><strong>${escHtml(jh.name)}</strong></td><td><code>${escHtml(jh.host + ':' + jh.port)}</code></td><td>${jh.username ? escHtml(jh.username) : '—'}${keyBadge}</td><td>${subHtml}</td><td class="text-right text-nowrap"><button type="button" class="btn btn-default btn-xs" data-wssh-edit-jump="${escHtml(JSON.stringify(jh))}">Edit</button> <button type="button" class="btn btn-danger btn-xs" data-wssh-del-jump="${escHtml(jh.id)}">Delete</button></td>`;
                tbody.appendChild(tr);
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
            if (resp.ok) document.querySelector('[data-jump-row="' + id + '"]')?.remove();
        } catch (err) {}
    });

    document.getElementById('wssh-import-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const msgEl = document.getElementById('wssh-import-msg');
        const fileInput = document.getElementById('wssh-import-file');
        const mode = document.getElementById('wssh-import-mode')?.value || 'merge';
        const file = fileInput?.files?.[0];
        if (!file) return;
        msgEl.className = 'text-muted';
        msgEl.textContent = 'Importing…';
        try {
            const text = await file.text();
            const bundle = JSON.parse(text);
            const resp = await fetch(importSettingsUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
                body: JSON.stringify({ bundle, mode }),
            });
            const data = await resp.json();
            if (!resp.ok || !data.ok) throw new Error(data.error || 'Import failed');
            const skipMsg = skippedJumpMessage('Imported.', data.skipped_jump_hosts);
            if (skipMsg) {
                try { window.sessionStorage.setItem('wssh_settings_notice', skipMsg); } catch (_) {}
                showNotice(skipMsg);
            }
            msgEl.className = skipMsg ? 'text-warning' : 'text-success';
            msgEl.textContent = skipMsg ? (skipMsg + ' Reloading…') : 'Imported! Reloading…';
            setTimeout(() => window.location.reload(), 600);
        } catch (err) {
            msgEl.className = 'text-danger';
            msgEl.textContent = err.message || 'Invalid JSON file';
        }
    });

    document.getElementById('wssh-tpl-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const msgEl = document.getElementById('wssh-tpl-msg');
        msgEl.className = 'text-muted';
        msgEl.textContent = 'Saving…';
        try {
            const resp = await fetch(storeTemplateUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
                body: JSON.stringify({
                    name: document.getElementById('wssh-tpl-name').value.trim(),
                    description: document.getElementById('wssh-tpl-desc').value.trim(),
                }),
            });
            const data = await resp.json();
            if (!resp.ok || !data.template) throw new Error(data.error || 'Could not save template');
            msgEl.className = 'text-success';
            msgEl.textContent = 'Template saved! Reloading…';
            setTimeout(() => window.location.reload(), 600);
        } catch (err) {
            msgEl.className = 'text-danger';
            msgEl.textContent = err.message || 'Failed to save template';
        }
    });

    document.getElementById('wssh-templates-table')?.addEventListener('click', async (e) => {
        const applyBtn = e.target.closest ? e.target.closest('[data-wssh-apply-tpl]') : null;
        if (applyBtn) {
            const id = applyBtn.dataset.wsshApplyTpl;
            const mode = applyBtn.dataset.mode || 'merge';
            if (mode === 'replace' && !window.confirm('Replace all your current WebSSH settings, OS username rules, and jump hosts with this template? (Saved SSH keys are not affected.)')) {
                return;
            }
            applyBtn.disabled = true;
            try {
                const resp = await fetch(templateBaseUrl + '/' + encodeURIComponent(id) + '/apply', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
                    body: JSON.stringify({ mode }),
                });
                const data = await resp.json();
                if (!resp.ok || !data.ok) throw new Error(data.error || 'Apply failed');
                const skipMsg = skippedJumpMessage('Template applied.', data.counts?.skipped_jump_hosts);
                if (skipMsg) {
                    try { window.sessionStorage.setItem('wssh_settings_notice', skipMsg); } catch (_) {}
                    showNotice(skipMsg);
                }
                window.location.reload();
            } catch (err) {
                applyBtn.disabled = false;
                window.alert(err.message || 'Failed to apply template');
            }
            return;
        }

        const delBtn = e.target.closest ? e.target.closest('[data-wssh-del-tpl]') : null;
        if (delBtn) {
            const id = delBtn.dataset.wsshDelTpl;
            try {
                const resp = await fetch(templateBaseUrl + '/' + encodeURIComponent(id), {
                    method: 'DELETE',
                    headers: { 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
                });
                if (resp.ok) document.querySelector('[data-tpl-row="' + id + '"]')?.remove();
            } catch (err) {}
        }
    });
})();
</script>
@endsection
