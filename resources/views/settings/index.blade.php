@extends('layouts.librenmsv1')

@section('content')
@php
    $osLabels = array_merge($osGroups, $registeredOses);
    $sys = is_array($systemStatus ?? null) ? $systemStatus : null;
@endphp
@include('webssh::partials.styles')
<div class="container-fluid wssh-wrap wssh-page" style="max-width:1200px" data-webssh-settings-page>
    @include('webssh::partials.nav', ['active' => 'settings'])
    @if(!empty($isAdmin))
        @include('webssh::partials.proxy-warning')
    @endif
    <div id="wssh-settings-notice" class="alert alert-warning" role="status" hidden style="margin-bottom:12px"></div>

    <div class="wssh-card">
        <div class="wssh-settings-layout">
            <nav class="wssh-settings-side" aria-label="Settings sections">
                <div class="wssh-settings-group">My settings</div>
                <a href="#terminal" class="wssh-settings-link" data-settings-nav="terminal">Terminal</a>
                <a href="#usernames" class="wssh-settings-link" data-settings-nav="usernames">Usernames</a>
                @if(!empty($allowSavedKeys))
                    <a href="#keys" class="wssh-settings-link" data-settings-nav="keys">SSH keys</a>
                @endif
                @if(!empty($allowUserJumps))
                    <a href="#jumps" class="wssh-settings-link" data-settings-nav="jumps">Jump hosts</a>
                @endif
                <a href="#backup" class="wssh-settings-link" data-settings-nav="backup">Backup and templates</a>
                @if(!empty($permissionMatrix))
                    <a href="#permissions" class="wssh-settings-link" data-settings-nav="permissions">Permissions</a>
                @endif

                @if(!empty($isAdmin))
                    <div class="wssh-settings-group">For everyone (admin)</div>
                    <a href="#recordings" class="wssh-settings-link" data-settings-nav="recordings">Recording and privacy</a>
                    <a href="#adhoc" class="wssh-settings-link" data-settings-nav="adhoc">Quick Connect</a>
                    <a href="#system" class="wssh-settings-link" data-settings-nav="system">System status</a>
                @endif
            </nav>

            <div class="wssh-settings-main">
                {{-- 1. Terminal --}}
                <section class="wssh-settings-section" data-settings-section="terminal">
                    <h3>Terminal</h3>
                    <div class="wssh-sub">Saved to your LibreNMS account so they follow you across browsers.</div>
                    <div class="wssh-settings-card">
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
                </section>

                {{-- 2. Usernames --}}
                <section class="wssh-settings-section" data-settings-section="usernames" hidden>
                    <h3>Usernames</h3>
                    <div class="wssh-sub">Override your default SSH username per LibreNMS OS (for example: use <code>{{ $librenmsUser !== '' ? $librenmsUser : 'your-user' }}</code> on switches and <code>root</code> on Linux servers).</div>
                    <div class="wssh-settings-card">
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
                                                <button type="button" class="btn btn-danger btn-xs" data-wssh-del-osuser="{{ $rule['os'] }}" data-wssh-del-label="{{ $osLabels[$rule['os']] ?? $rule['os'] }}">Delete</button>
                                            </td>
                                        </tr>
                                    @empty
                                        <tr data-osuser-empty><td colspan="3" class="text-muted">No per-OS username rules saved yet.</td></tr>
                                    @endforelse
                                </tbody>
                            </table>
                        </div>
                    </div>
                </section>

                {{-- 3. SSH keys --}}
                @if(!empty($allowSavedKeys))
                <section class="wssh-settings-section" data-settings-section="keys" hidden>
                    <h3>SSH keys</h3>
                    <div class="wssh-sub">Private keys are encrypted at rest with AES-256-GCM bound to your LibreNMS account and are never returned to the browser. Passphrases are never stored.</div>
                    <div class="wssh-settings-card">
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
                                                <button type="button" class="btn btn-danger btn-xs" data-wssh-del-key="{{ $sk['id'] }}" data-wssh-del-label="{{ $sk['name'] }}">Delete</button>
                                            </td>
                                        </tr>
                                    @empty
                                        <tr data-key-empty><td colspan="5" class="text-muted">No saved SSH keys yet.</td></tr>
                                    @endforelse
                                </tbody>
                            </table>
                        </div>
                    </div>
                </section>
                @endif

                {{-- 4. Jump hosts --}}
                @if(!empty($allowUserJumps))
                <section class="wssh-settings-section" data-settings-section="jumps" hidden>
                    <h3>Jump hosts</h3>
                    <div class="wssh-sub">Personal SSH jump servers (ProxyJump) to reach devices on isolated management networks. Admins can also define shared jump hosts via <code>WEBSSH_JUMP_HOSTS</code>.</div>
                    <div class="wssh-settings-card">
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
                                                <button type="button" class="btn btn-danger btn-xs" data-wssh-del-jump="{{ $jh['id'] }}" data-wssh-del-label="{{ $jh['name'] }}">Delete</button>
                                            </td>
                                        </tr>
                                    @empty
                                        <tr data-jump-empty><td colspan="5" class="text-muted">No personal jump hosts saved yet.</td></tr>
                                    @endforelse
                                </tbody>
                            </table>
                        </div>
                    </div>
                </section>
                @endif

                {{-- 5. Backup and templates --}}
                <section class="wssh-settings-section" data-settings-section="backup" hidden>
                    <h3>Backup and templates</h3>
                    <div class="wssh-sub">Export or import your terminal preferences, per-OS username rules, and jump host definitions as JSON, or apply a shared team template. <strong>Private SSH keys and passwords are never included.</strong></div>
                    <div class="wssh-settings-card">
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
                                                    <button type="button" class="btn btn-danger btn-xs" data-wssh-del-tpl="{{ $tpl['id'] }}" data-wssh-del-label="{{ $tpl['name'] }}">Delete</button>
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
                </section>

                {{-- 6. Permissions (visible to all users for their own access) --}}
                @if(!empty($permissionMatrix))
                <section class="wssh-settings-section" data-settings-section="permissions" hidden>
                    <h3>Permissions</h3>
                    <div class="wssh-sub">Your effective access resolved server-side from <code>WebSshPolicy</code>.</div>
                    <div class="wssh-settings-card" id="wssh-policy-matrix-card">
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
                            Configure overrides with <code>WEBSSH_ABILITY_ROLES</code> and per-role command rules with <code>WEBSSH_COMMAND_POLICIES</code>.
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
                </section>
                @endif

                {{-- ADMIN-ONLY SECTIONS (not rendered at all for non-admins) --}}
                @if(!empty($isAdmin))
                {{-- 7. Recording and privacy --}}
                @php
                    $redPol = $redactionPolicy ?? ['redact_secrets' => true, 'updated_by' => null, 'updated_at' => null, 'storage_error' => false];
                    $redactOn = ! array_key_exists('redact_secrets', $redPol) || $redPol['redact_secrets'] !== false;
                @endphp
                <section class="wssh-settings-section" data-settings-section="recordings" hidden>
                    <h3>Recording and privacy</h3>
                    <div class="wssh-sub">These settings apply to every user. Changes start with the next session.</div>
                    <div id="wssh-recordings-policy-card">
                        <div class="wssh-set-row" style="flex-direction:column;gap:10px">
                            <form id="wssh-redaction-policy-form" style="display:flex;justify-content:space-between;align-items:flex-start;gap:16px;width:100%">
                                <div>
                                    <div class="wssh-set-row-title">Hide secrets in recordings and snapshots</div>
                                    <p class="wssh-set-row-desc">Replaces known passwords, SNMP communities and keys with <code>[REDACTED]</code> before they are saved. The live terminal always shows everything. Existing recordings do not change.</p>
                                </div>
                                <label class="wssh-switch" aria-label="Hide secrets in recordings and snapshots">
                                    <input id="wssh-redact-secrets" type="checkbox" @checked($redactOn)>
                                    <span class="wssh-switch-track"></span>
                                </label>
                            </form>
                            @if(!empty($redPol['storage_error']))
                                <div class="alert alert-danger" id="wssh-redact-storage-error" style="padding:8px 12px;margin:0;font-size:12px;width:100%">
                                    {{ \LibreNMS\Plugins\WebSsh\Services\RedactionPolicy::STORAGE_ERROR_MESSAGE }}
                                </div>
                            @endif
                            <div class="alert alert-warning" id="wssh-redact-off-warning" style="padding:8px 12px;margin:0;font-size:12px;width:100%;{{ $redactOn ? 'display:none;' : '' }}">
                                <i class="fa fa-exclamation-triangle"></i> <strong>Warning:</strong> Passwords and SNMP communities are currently saved in readable text in new recordings and snapshots.
                            </div>
                            <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;width:100%;padding-top:8px;border-top:1px solid var(--wssh-rule)">
                                <div id="wssh-redact-meta" class="text-muted" style="font-size:11px">
                                    @if(!empty($redPol['updated_by']))
                                        Last changed by <strong>{{ $redPol['updated_by'] }}</strong>{{ !empty($redPol['updated_at']) ? ' at '.str_replace(['T', 'Z'], [' ', ''], substr((string) $redPol['updated_at'], 0, 19)).' UTC' : '' }}.
                                    @else
                                        On by default. Nobody has changed this setting.
                                    @endif
                                </div>
                                <div style="display:flex;align-items:center;gap:8px">
                                    <span id="wssh-redact-msg" style="font-size:12px"></span>
                                    <button type="submit" form="wssh-redaction-policy-form" class="btn btn-primary btn-sm"><i class="fa fa-save"></i> Save</button>
                                </div>
                            </div>
                        </div>

                        <div class="wssh-set-row">
                            <div>
                                <div class="wssh-set-row-title">Session recordings</div>
                                <p class="wssh-set-row-desc" id="wssh-sys-recordings-desc">Checking proxy setting (<code>WEBSSH_RECORD_TRANSCRIPTS</code>)…</p>
                            </div>
                            <span id="wssh-sys-recordings-badge" class="label label-default">Checking…</span>
                        </div>

                        <div class="wssh-set-row">
                            <div>
                                <div class="wssh-set-row-title">History in the database</div>
                                <p class="wssh-set-row-desc">{{ !empty($sys['audit_db_available']) ? 'Database audit table is available.' : 'Not set up. Older history disappears from the page when log files rotate.' }}</p>
                            </div>
                            <span class="label {{ !empty($sys['audit_db_available']) ? 'label-success' : 'label-warning' }}">{{ !empty($sys['audit_db_available']) ? 'Ready' : 'Not set up' }}</span>
                        </div>
                    </div>
                </section>

                {{-- 8. Quick Connect --}}
                <section class="wssh-settings-section" data-settings-section="adhoc" hidden>
                    <h3>Quick Connect</h3>
                    <div class="wssh-sub">Allow authorized engineers to SSH into non-LibreNMS IPs or hostnames from the Network SSH Workspace. Loopback and link-local/metadata ranges are always blocked.</div>
                    <div class="wssh-settings-card" id="wssh-adhoc-policy-card">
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
                </section>

                {{-- 9. System status (admin-only; no secrets, tokens, or full config values) --}}
                <section class="wssh-settings-section" data-settings-section="system" hidden>
                    <h3>System status</h3>
                    <div class="wssh-sub">High-level plugin and proxy status. Secrets, tokens, and full configuration values are never shown here.</div>
                    <div class="wssh-set-row">
                        <div>
                            <div class="wssh-set-row-title">WebSSH proxy</div>
                            <p class="wssh-set-row-desc" id="wssh-sys-proxy-desc">Checking proxy status…</p>
                        </div>
                        <span id="wssh-sys-proxy-badge" class="label label-default">Checking…</span>
                    </div>
                    <div class="wssh-settings-card" id="wssh-system-status-card">
                        <div class="table-responsive">
                            <table class="wssh-table">
                                <thead>
                                    <tr><th>Check</th><th class="text-right">Status</th></tr>
                                </thead>
                                <tbody>
                                    <tr><td>Plugin version</td><td class="text-right"><code>{{ $sys['plugin_version'] ?? '' }}</code></td></tr>
                                    <tr><td>Session History pages <small class="text-muted">(<code>WEBSSH_AUDIT_ENABLED</code>)</small></td><td class="text-right"><span class="label {{ !empty($sys['audit_enabled']) ? 'label-success' : 'label-default' }}">{{ !empty($sys['audit_enabled']) ? 'On' : 'Off' }}</span></td></tr>
                                    <tr><td>Audit database table</td><td class="text-right"><span class="label {{ !empty($sys['audit_db_available']) ? 'label-success' : 'label-warning' }}">{{ !empty($sys['audit_db_available']) ? 'Available' : 'Not set up' }}</span></td></tr>
                                    <tr><td>Strict host key checking <small class="text-muted">(proxy)</small></td><td class="text-right"><span id="wssh-sys-strict-badge" class="label label-default">Checking…</span></td></tr>
                                    <tr><td>Session recordings <small class="text-muted">(proxy)</small></td><td class="text-right"><span id="wssh-sys-recordings-table-badge" class="label label-default">Checking…</span></td></tr>
                                    <tr><td>Legacy SSH crypto globally allowed @if(!empty($sys['legacy_os_configured']))<small class="text-muted">(per-OS rules set)</small>@endif</td><td class="text-right"><span id="wssh-sys-legacy-badge" class="label {{ !empty($sys['allow_legacy_crypto']) ? 'label-warning' : 'label-default' }}">{{ !empty($sys['allow_legacy_crypto']) ? 'On' : 'Off' }}</span></td></tr>
                                    <tr><td>Saved SSH keys</td><td class="text-right"><span class="label {{ !empty($sys['allow_saved_keys']) ? 'label-success' : 'label-default' }}">{{ !empty($sys['allow_saved_keys']) ? 'On' : 'Off' }}</span></td></tr>
                                    <tr><td>Personal jump hosts</td><td class="text-right"><span class="label {{ !empty($sys['allow_user_jump_hosts']) ? 'label-warning' : 'label-default' }}">{{ !empty($sys['allow_user_jump_hosts']) ? 'On' : 'Off' }}</span></td></tr>
                                    <tr><td>Bulk Runner</td><td class="text-right"><span class="label {{ !empty($sys['allow_bulk']) ? 'label-success' : 'label-default' }}">{{ !empty($sys['allow_bulk']) ? 'On' : 'Off' }}</span></td></tr>
                                    <tr><td>Broadcast input</td><td class="text-right"><span class="label {{ !empty($sys['allow_broadcast']) ? 'label-success' : 'label-default' }}">{{ !empty($sys['allow_broadcast']) ? 'On' : 'Off' }}</span></td></tr>
                                    <tr><td>Read-write session sharing</td><td class="text-right"><span id="wssh-sys-share-rw-badge" class="label {{ !empty($sys['allow_share_rw']) ? 'label-warning' : 'label-default' }}">{{ !empty($sys['allow_share_rw']) ? 'On' : 'Off' }}</span></td></tr>
                                    <tr><td>Second-person approval</td><td class="text-right"><span class="label {{ !empty($sys['require_second_person']) ? 'label-success' : 'label-default' }}">{{ !empty($sys['require_second_person']) ? 'Required' : 'Off' }}</span></td></tr>
                                </tbody>
                            </table>
                        </div>
                    </div>
                </section>
                @endif
            </div>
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
    const proxyStatusUrl = @json(route('webssh.proxy_status'));
    const osLabels = @json($osLabels);
    const librenmsUser = @json($librenmsUser);

    function escHtml(v) {
        return String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    }

    // ---- Hash-routed sections & unsaved-changes guard (4.7) ----
    const HASH_ALIASES = {
        'wssh-recordings-policy-card': 'recordings',
        'wssh-adhoc-policy-card': 'adhoc',
        'wssh-policy-matrix-card': 'permissions',
    };
    const navLinks = Array.from(root.querySelectorAll('[data-settings-nav]'));
    const sections = Array.from(root.querySelectorAll('[data-settings-section]'));
    const availableIds = new Set(sections.map((s) => s.getAttribute('data-settings-section')));
    const dirtySections = new Set();
    let currentSection = '';
    let proxyStatusChecked = false;

    function resolveHashSection(rawHash) {
        const clean = String(rawHash || '').replace(/^#/, '').trim();
        const mapped = HASH_ALIASES[clean] || clean;
        if (mapped && availableIds.has(mapped)) return mapped;
        return sections[0] ? sections[0].getAttribute('data-settings-section') : 'terminal';
    }

    function applyTriStateBadge(elNode, val, onClass, offClass) {
        if (!elNode) return;
        if (val === true) {
            elNode.className = 'label ' + (onClass || 'label-success');
            elNode.textContent = 'On';
        } else if (val === false) {
            elNode.className = 'label ' + (offClass || 'label-default');
            elNode.textContent = 'Off';
        } else {
            elNode.className = 'label label-default';
            elNode.textContent = 'Unknown';
        }
    }

    async function loadSystemProxyStatus() {
        if (proxyStatusChecked) return;
        const badgeEl = document.getElementById('wssh-sys-proxy-badge');
        const descEl = document.getElementById('wssh-sys-proxy-desc');
        const recBadge = document.getElementById('wssh-sys-recordings-badge');
        const recDesc = document.getElementById('wssh-sys-recordings-desc');
        const recTableBadge = document.getElementById('wssh-sys-recordings-table-badge');
        const strictBadge = document.getElementById('wssh-sys-strict-badge');
        const legacyBadge = document.getElementById('wssh-sys-legacy-badge');
        const shareRwBadge = document.getElementById('wssh-sys-share-rw-badge');
        if (!badgeEl && !recBadge) return;
        proxyStatusChecked = true;
        const setUnknownFlags = (reasonText) => {
            applyTriStateBadge(strictBadge, null, 'label-success', 'label-warning');
            applyTriStateBadge(recBadge, null, 'label-success', 'label-default');
            applyTriStateBadge(recTableBadge, null, 'label-success', 'label-default');
            if (recDesc) recDesc.textContent = reasonText;
        };
        try {
            const resp = await fetch(proxyStatusUrl, { headers: { Accept: 'application/json' } });
            if (!resp.ok) throw new Error('HTTP ' + resp.status);
            const data = await resp.json();
            const flags = (data && data.proxy_flags && typeof data.proxy_flags === 'object') ? data.proxy_flags : {};
            if (data && data.running) {
                if (badgeEl && descEl) {
                    if (data.versions_match) {
                        badgeEl.className = 'label label-success';
                        badgeEl.textContent = 'Running';
                        descEl.textContent = 'Proxy is answering (version ' + (data.proxy_version || 'unknown') + ').';
                    } else {
                        badgeEl.className = 'label label-warning';
                        badgeEl.textContent = 'Version mismatch';
                        descEl.textContent = 'Proxy version ' + (data.proxy_version || 'older') + ' does not match plugin version ' + (data.plugin_version || '') + '.';
                    }
                }
                applyTriStateBadge(strictBadge, flags.strict_hostkey, 'label-success', 'label-warning');
                applyTriStateBadge(recBadge, flags.record_transcripts, 'label-success', 'label-default');
                applyTriStateBadge(recTableBadge, flags.record_transcripts, 'label-success', 'label-default');
                if (recDesc) {
                    if (flags.record_transcripts === true) {
                        recDesc.textContent = 'On. Controlled by WEBSSH_RECORD_TRANSCRIPTS in the proxy.';
                    } else if (flags.record_transcripts === false) {
                        recDesc.textContent = 'Off. Controlled by WEBSSH_RECORD_TRANSCRIPTS in the proxy.';
                    } else {
                        recDesc.textContent = 'Unknown. Update the proxy to report WEBSSH_RECORD_TRANSCRIPTS.';
                    }
                }
                if (flags.allow_legacy_crypto === false && legacyBadge) {
                    legacyBadge.className = 'label label-default';
                    legacyBadge.textContent = 'Off (blocked by proxy)';
                }
                if (flags.allow_share_rw === false && shareRwBadge) {
                    shareRwBadge.className = 'label label-default';
                    shareRwBadge.textContent = 'Off (blocked by proxy)';
                }
            } else {
                if (badgeEl && descEl) {
                    badgeEl.className = 'label label-danger';
                    badgeEl.textContent = 'Offline';
                    descEl.textContent = 'Proxy did not answer.';
                }
                setUnknownFlags('Unknown — proxy did not answer.');
            }
        } catch (_) {
            if (badgeEl && descEl) {
                badgeEl.className = 'label label-danger';
                badgeEl.textContent = 'Unavailable';
                descEl.textContent = 'Could not check proxy status.';
            }
            setUnknownFlags('Unknown — could not check proxy status.');
        }
    }

    function activateSection(id, updateHash) {
        const target = availableIds.has(id) ? id : resolveHashSection('');
        currentSection = target;
        sections.forEach((s) => {
            s.hidden = s.getAttribute('data-settings-section') !== target;
        });
        navLinks.forEach((a) => {
            const active = a.getAttribute('data-settings-nav') === target;
            a.classList.toggle('is-active', active);
            if (active) a.setAttribute('aria-current', 'page');
            else a.removeAttribute('aria-current');
        });
        if (updateHash && window.history && window.history.replaceState) {
            window.history.replaceState(null, '', '#' + target);
        }
        if (target === 'system' || target === 'recordings') loadSystemProxyStatus();
    }

    sections.forEach((sec) => {
        const sid = sec.getAttribute('data-settings-section');
        sec.querySelectorAll('form').forEach((f) => {
            f.addEventListener('input', () => dirtySections.add(sid));
            f.addEventListener('change', () => dirtySections.add(sid));
        });
    });

    navLinks.forEach((link) => {
        link.addEventListener('click', (e) => {
            e.preventDefault();
            const next = link.getAttribute('data-settings-nav');
            if (next === currentSection) return;
            if (dirtySections.has(currentSection) && !window.confirm('You have unsaved changes in this section. Leave without saving?')) {
                return;
            }
            dirtySections.delete(currentSection);
            activateSection(next, true);
        });
    });

    window.addEventListener('hashchange', () => {
        const next = resolveHashSection(window.location.hash);
        if (next === currentSection) return;
        if (dirtySections.has(currentSection) && !window.confirm('You have unsaved changes in this section. Leave without saving?')) {
            if (window.history && window.history.replaceState) {
                window.history.replaceState(null, '', '#' + currentSection);
            }
            return;
        }
        dirtySections.delete(currentSection);
        activateSection(next, false);
    });

    activateSection(resolveHashSection(window.location.hash), false);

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
            dirtySections.delete('terminal');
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
            dirtySections.delete('adhoc');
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
                    dirtySections.delete('recordings');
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
                dirtySections.delete('recordings');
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
            dirtySections.delete('terminal');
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
            dirtySections.delete('usernames');
            const tbody = document.querySelector('#wssh-osuser-table tbody');
            tbody?.querySelector('[data-osuser-empty]')?.remove();
            tbody?.querySelector('[data-osuser-row="' + rule.os + '"]')?.remove();
            if (tbody) {
                const tr = document.createElement('tr');
                tr.dataset.osuserRow = rule.os;
                const label = osLabels[rule.os] || rule.os;
                const userHtml = rule.mode === 'librenms'
                    ? `<span class="label label-info">LibreNMS user</span> <code>${escHtml(librenmsUser)}</code>`
                    : `<code>${escHtml(rule.username)}</code>`;
                tr.innerHTML = `<td>${escHtml(label)}</td><td>${userHtml}</td><td class="text-right"><button type="button" class="btn btn-danger btn-xs" data-wssh-del-osuser="${escHtml(rule.os)}" data-wssh-del-label="${escHtml(label)}">Delete</button></td>`;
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
        const label = btn.dataset.wsshDelLabel || os;
        if (!window.confirm('Delete SSH username rule for "' + label + '"?')) return;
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
            dirtySections.delete('keys');
            const meta = data.key;
            const tbody = document.querySelector('#wssh-saved-keys-table tbody');
            tbody?.querySelector('[data-key-empty]')?.remove();
            if (tbody) {
                const tr = document.createElement('tr');
                tr.dataset.keyRow = meta.id;
                tr.innerHTML = `<td><strong>${escHtml(meta.name)}</strong></td><td><code>${escHtml(meta.fingerprint)}</code></td><td>${meta.encrypted ? 'Prompt on connect' : 'None'}</td><td class="text-nowrap">${escHtml(meta.created_at || '—')}</td><td class="text-right"><button type="button" class="btn btn-danger btn-xs" data-wssh-del-key="${escHtml(meta.id)}" data-wssh-del-label="${escHtml(meta.name)}">Delete</button></td>`;
                tbody.appendChild(tr);
            }
            const jhKey = document.getElementById('wssh-jh-key');
            if (jhKey) {
                const opt = document.createElement('option');
                opt.value = meta.id;
                opt.textContent = meta.name;
                jhKey.appendChild(opt);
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
        const label = btn.dataset.wsshDelLabel || id;
        if (!window.confirm('Delete saved SSH key "' + label + '"?')) return;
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
        dirtySections.delete('jumps');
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
                tr.innerHTML = `<td><strong>${escHtml(jh.name)}</strong></td><td><code>${escHtml(jh.host + ':' + jh.port)}</code></td><td>${jh.username ? escHtml(jh.username) : '—'}${keyBadge}</td><td>${subHtml}</td><td class="text-right text-nowrap"><button type="button" class="btn btn-default btn-xs" data-wssh-edit-jump="${escHtml(JSON.stringify(jh))}">Edit</button> <button type="button" class="btn btn-danger btn-xs" data-wssh-del-jump="${escHtml(jh.id)}" data-wssh-del-label="${escHtml(jh.name)}">Delete</button></td>`;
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
        const label = btn.dataset.wsshDelLabel || id;
        if (!window.confirm('Delete jump host "' + label + '"?')) return;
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
            dirtySections.delete('backup');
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
            dirtySections.delete('backup');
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
            const label = delBtn.dataset.wsshDelLabel || id;
            if (!window.confirm('Delete shared template "' + label + '"?')) return;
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
