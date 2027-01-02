@extends('layouts.librenmsv1')

@section('content')
@include('webssh::partials.styles')
<div class="container-fluid wssh-wrap wssh-page" style="max-width:1350px" data-wssh-history-root data-details-base="{{ route('webssh.history.details', ['session' => '__SESSION__']) }}">
    @include('webssh::partials.nav', ['active' => 'history'])
    @if(!empty($isAdmin))
        @include('webssh::partials.proxy-warning')
        @if(isset($redactionPolicy['redact_secrets']) && $redactionPolicy['redact_secrets'] === false)
            <div class="alert alert-warning" id="wssh-history-redact-warning" role="alert" style="margin-bottom:12px">
                <i class="fa fa-exclamation-triangle"></i> <strong>Warning:</strong> Hide secrets in recordings and snapshots is turned off. New recordings may contain readable passwords and SNMP communities.
                <a href="{{ route('webssh.settings.index') }}#wssh-recordings-policy-card" style="margin-left:6px">Open Settings</a>
            </div>
        @endif
    @endif
    {{-- Live Active SSH Sessions panel --}}
    <div class="wssh-card" id="wssh-active-panel">
        <div class="wssh-head">
            <h3><span class="wssh-live-dot" id="wssh-active-dot" aria-hidden="true"></span>Active SSH Sessions (<span id="wssh-active-count">0</span>)</h3>
            <button type="button" id="wssh-active-refresh" class="btn btn-default btn-xs"><i class="fa fa-refresh"></i> Refresh</button>
        </div>
        <div id="wssh-active-body">
            <span class="text-muted" style="font-size:12px">Loading active sessions…</span>
        </div>
    </div>

    <div class="wssh-card">
        @php
            $evtFilter = $eventFilter ?? 'sessions';
            $uFilter = $userFilter ?? '';
            $dFilter = $deviceFilter ?? '';
            $fFilter = $fromFilter ?? '';
            $tFilter = $toFilter ?? '';
            $pOnly = !empty($problemsOnly);
            $baseParams = array_filter([
                'q' => $search,
                'event' => $evtFilter !== 'sessions' ? $evtFilter : '',
                'user' => $uFilter,
                'device' => $dFilter,
                'from' => $fFilter,
                'to' => $tFilter,
                'problems' => $pOnly ? '1' : '',
            ]);
            $eventOptions = [
                'sessions' => 'Sessions (completed)',
                'session_start' => 'Session starts',
                'bulk_exec' => 'Bulk commands',
                'sftp' => 'SFTP transfers',
                'collab' => 'Collaboration events',
                'watch' => 'Watch events',
                'approvals' => 'Approvals',
                'hostkey' => 'Host keys',
                'policy' => 'Blocked commands',
                'commands' => 'Submitted commands',
                'all' => 'All events',
            ];
        @endphp
        <div class="wssh-head">
            <div>
                <h3><i class="fa fa-history wssh-head-icon" aria-hidden="true"></i>Session history</h3>
                <div class="wssh-sub">Who connected, when, and what happened</div>
            </div>
            <div class="wssh-head-actions">
                <span class="label {{ !empty($isAdmin) ? 'label-info' : 'label-default' }}">
                    {{ !empty($isAdmin) ? 'Admin view · All users' : 'Your sessions only' }}
                </span>
                <a href="{{ route('webssh.history.csv', $baseParams) }}" class="btn btn-default btn-sm"><i class="fa fa-file-excel-o"></i> Export CSV</a>
            </div>
        </div>
        <div>
            @if(!empty($warnings))
                @foreach($warnings as $warnMsg)
                    <div class="alert alert-warning" role="alert" style="margin-bottom:12px">{{ $warnMsg }}</div>
                @endforeach
            @endif
            @if(!empty($truncated))
                <div class="alert alert-warning" role="status" style="margin-bottom:12px">
                    Older log files reached the search limit. Narrow the date range or enable the database audit table to search everything.
                </div>
            @endif
            <form method="GET" action="{{ route('webssh.history') }}" class="wssh-hist-filters">
                <label class="sr-only" for="wssh-audit-q">Filter text</label>
                <input id="wssh-audit-q" type="search" name="q" value="{{ $search }}" maxlength="80" class="form-control input-sm wssh-hf-grow" placeholder="Device, user, command or ID…">
                <label class="sr-only" for="wssh-audit-event">Event type</label>
                <select id="wssh-audit-event" name="event" class="form-control input-sm wssh-hf-sel">
                    @foreach($eventOptions as $optVal => $optLabel)
                        <option value="{{ $optVal }}" {{ $evtFilter === $optVal ? 'selected' : '' }}>{{ $optLabel }}</option>
                    @endforeach
                </select>
                @if(!empty($isAdmin))
                    <label class="sr-only" for="wssh-audit-user">User</label>
                    <input id="wssh-audit-user" type="text" name="user" value="{{ $uFilter }}" maxlength="64" class="form-control input-sm wssh-hf-sel" placeholder="User" style="width:110px">
                @endif
                <label class="sr-only" for="wssh-audit-device">Device</label>
                <input id="wssh-audit-device" type="text" name="device" value="{{ $dFilter }}" maxlength="80" class="form-control input-sm wssh-hf-sel" placeholder="Device or ID" style="width:115px">
                <label for="wssh-audit-from" class="sr-only">From date (UTC)</label>
                <input id="wssh-audit-from" type="date" name="from" value="{{ $fFilter }}" class="form-control input-sm wssh-hf-date" title="From date (UTC)" aria-label="From date (UTC)">
                <label for="wssh-audit-to" class="sr-only">To date (UTC)</label>
                <input id="wssh-audit-to" type="date" name="to" value="{{ $tFilter }}" class="form-control input-sm wssh-hf-date" title="To date (UTC)" aria-label="To date (UTC)">
                <span class="text-muted" style="font-size:10px;white-space:nowrap" title="Date filters use UTC">UTC</span>
                <label style="font-size:12px;font-weight:normal;margin:0;white-space:nowrap;cursor:pointer">
                    <input type="checkbox" name="problems" value="1" {{ $pOnly ? 'checked' : '' }}> Only problems
                </label>
                <button type="submit" class="btn btn-primary btn-sm">Filter</button>
                @if($baseParams !== [])
                    <a href="{{ route('webssh.history') }}" class="btn btn-default btn-sm">Reset</a>
                @endif
            </form>

            <div id="wssh-hist-layout" class="wssh-hist-layout no-details">
                <div class="table-responsive">
                    <table class="wssh-table">
                        <thead>
                            <tr>
                                <th>Started</th>
                                <th>Device</th>
                                <th>User</th>
                                <th>Duration</th>
                                <th>Result</th>
                            </tr>
                        </thead>
                        <tbody>
                            @forelse($rows as $row)
                                @php
                                    $evtName = (string) ($row['event'] ?? 'session_end');
                                    $rowSessionId = (string) ($row['session_id'] ?? '');
                                    $dur = (int) ($row['duration_s'] ?? 0);
                                    $durLabel = $dur >= 3600
                                        ? sprintf('%dh %dm', intdiv($dur, 3600), intdiv($dur % 3600, 60))
                                        : ($dur >= 60 ? sprintf('%dm %ds', intdiv($dur, 60), $dur % 60) : $dur.'s');
                                    $rawStatus = (string) ($row['status'] ?? '');
                                    $statusMap = [
                                        'client_closed' => ['Closed', 'label-default'],
                                        'closed' => ['Closed', 'label-default'],
                                        'connected' => ['Active', 'label-success'],
                                        'idle_timeout' => ['Idle timeout', 'label-warning'],
                                        'max_duration' => ['Max duration', 'label-warning'],
                                        'auth_timeout' => ['Auth timeout', 'label-warning'],
                                        'auth_cooldown' => ['Paused (cooldown)', 'label-warning'],
                                        'connect_timeout' => ['Connect timeout', 'label-warning'],
                                        'ki_timeout' => ['Code timeout', 'label-warning'],
                                        'login_timeout' => ['Login timeout', 'label-warning'],
                                        'ssh_error' => ['SSH error', 'label-danger'],
                                        'shell_error' => ['Shell error', 'label-danger'],
                                        'ws_error' => ['Connection lost', 'label-danger'],
                                        'proxy_shutdown' => ['Proxy restarted', 'label-warning'],
                                        'admin_killed' => ['Admin killed', 'label-danger'],
                                        'jump_error' => ['Jump error', 'label-danger'],
                                        'interrupted' => ['Interrupted', 'label-danger'],
                                        'cancelled' => ['Cancelled', 'label-default'],
                                        'aborted' => ['Aborted', 'label-warning'],
                                        'pending' => ['Pending', 'label-warning'],
                                        'approved' => ['Approved', 'label-success'],
                                        'denied' => ['Denied', 'label-danger'],
                                        'used' => ['Used', 'label-info'],
                                    ];
                                    if ($rawStatus === 'auth_cooldown') {
                                        $statusInfo = $statusMap['auth_cooldown'];
                                    } elseif (($evtName === 'session_end' || ! isset($row['event'])) && array_key_exists('ssh_authenticated', $row) && $row['ssh_authenticated'] === false) {
                                        $statusInfo = ['Login failed', 'label-danger'];
                                    } elseif ($rawStatus !== '') {
                                        $statusInfo = $statusMap[$rawStatus] ?? [$rawStatus, 'label-default'];
                                    } elseif (isset($row['ok'])) {
                                        $statusInfo = $row['ok'] ? ['OK', 'label-success'] : [(($row['error'] ?? '') === 'interrupted' ? 'Interrupted' : 'Failed'), 'label-danger'];
                                    } elseif ($evtName === 'session_start') {
                                        $statusInfo = ['Started', 'label-info'];
                                    } elseif ($evtName === 'hostkey_replaced') {
                                        $statusInfo = ['Replaced', 'label-warning'];
                                    } elseif ($evtName === 'hostkey_rejected') {
                                        $statusInfo = ['Rejected', 'label-danger'];
                                    } elseif ($evtName === 'hostkey_scanned' || $evtName === 'hostkey_seeded') {
                                        $statusInfo = ['Added', 'label-info'];
                                    } else {
                                        $statusInfo = ['—', 'label-default'];
                                    }
                                    $evtBadge = match (true) {
                                        $evtName === 'bulk_start' => ['Bulk start', 'label-info'],
                                        $evtName === 'bulk_exec' => ['Bulk', 'label-primary'],
                                        $evtName === 'bulk_cancel' => ['Bulk cancel', 'label-warning'],
                                        $evtName === 'sftp_upload' => ['SFTP ↑', 'label-info'],
                                        $evtName === 'sftp_download' => ['SFTP ↓', 'label-info'],
                                        $evtName === 'session_start' => ['Start', 'label-info'],
                                        $evtName === 'watch_start' => ['Watch start', 'label-info'],
                                        $evtName === 'watch_end' => ['Watch end', 'label-default'],
                                        $evtName === 'hostkey_replaced' => ['Host key', 'label-warning'],
                                        $evtName === 'hostkey_rejected' => ['Key rejected', 'label-danger'],
                                        $evtName === 'hostkey_scanned' => ['Key scanned', 'label-info'],
                                        $evtName === 'hostkey_seeded' => ['Key added', 'label-info'],
                                        $evtName === 'approval_requested' => ['Approval req', 'label-warning'],
                                        $evtName === 'approval_approved' => ['Approved', 'label-success'],
                                        $evtName === 'approval_denied' => ['Denied', 'label-danger'],
                                        $evtName === 'approval_used' => ['Approval used', 'label-info'],
                                        $evtName === 'command_blocked' => ['Blocked', 'label-danger'],
                                        $evtName === 'command_submitted' => [! empty($row['approximate']) ? 'Submitted (approx.)' : 'Submitted', 'label-info'],
                                        $evtName === 'setting_changed' => ['Setting', 'label-warning'],
                                        str_starts_with($evtName, 'collab_') => [str_replace('collab_', 'Collab ', $evtName), 'label-default'],
                                        default => null,
                                    };
                                    $rowTone = match (true) {
                                        $statusInfo[1] === 'label-danger' || ($evtBadge && $evtBadge[1] === 'label-danger') => 'err',
                                        $statusInfo[1] === 'label-warning' => 'warn',
                                        default => '',
                                    };
                                    $tsRaw = (string) ($row['started_at'] ?? $row['at'] ?? '');
                                    $tsUtcText = $tsRaw !== '' ? str_replace(['T', 'Z'], [' ', ''], substr($tsRaw, 0, 19)).' UTC' : '—';
                                    $actorDisplay = (string) ($row['user'] ?? '');
                                    if (str_starts_with($evtName, 'collab_')) {
                                        $ownerU = (string) ($row['owner_user'] ?? '');
                                        $collabU = (string) ($row['collab_user'] ?? '');
                                        $actorDisplay = trim(($ownerU !== '' ? $ownerU : '—').' → '.($collabU !== '' ? $collabU : '—'));
                                    } elseif ($evtName === 'watch_start' || $evtName === 'watch_end') {
                                        $wUser = (string) ($row['watcher_user'] ?? '');
                                        $actorDisplay = $wUser !== '' ? ($wUser.' watching '.$actorDisplay) : $actorDisplay;
                                    }
                                    $approverName = (string) ($row['approver'] ?? $row['approver_user'] ?? '');
                                    $durDisplay = $dur > 0 ? $durLabel : (isset($row['duration_ms']) ? ((int) $row['duration_ms']).'ms' : ($evtName === 'session_end' || !isset($row['event']) ? $durLabel : '—'));
                                @endphp
                                <tr class="{{ $rowSessionId !== '' ? 'wssh-hist-row' : '' }}" data-wssh-tone="{{ $rowTone }}" @if($rowSessionId !== '') data-session-id="{{ $rowSessionId }}" tabindex="0" aria-selected="false" @endif>
                                    <td class="text-nowrap">
                                        @if($tsRaw !== '')
                                            <time datetime="{{ $tsRaw }}" data-wssh-utc="{{ $tsRaw }}" title="{{ $tsUtcText }}">{{ str_replace(['T', 'Z'], [' ', ''], substr($tsRaw, 0, 19)) }}</time>
                                        @else
                                            —
                                        @endif
                                    </td>
                                    <td>
                                        @if(!empty($row['device_id']))
                                            <a href="{{ route('device.webssh', ['device' => $row['device_id']]) }}">{{ $row['hostname'] ?? ('Device #'.$row['device_id']) }}</a>
                                        @else
                                            {{ $row['hostname'] ?? ($row['host'] ?? '—') }}
                                        @endif
                                        @if($rowSessionId === '' && !empty($row['host']))
                                            <br><code>{{ $row['host'].':'.($row['port'] ?? 22) }}</code>
                                        @endif
                                        @if(!empty($row['jump_host']))
                                            <br><small class="text-muted">via {{ $row['jump_host'] }}</small>
                                        @endif
                                        @if(!empty($row['reason']))
                                            <br><small class="text-muted"><i class="fa fa-tag"></i> {{ $row['reason'] }}</small>
                                        @endif
                                        @if(!empty($row['approval_id']))
                                            <br><small class="text-muted">Approval: <code>{{ $row['approval_id'] }}</code></small>
                                        @endif
                                        @if(in_array($evtName, ['bulk_start', 'bulk_exec', 'bulk_cancel', 'command_blocked', 'command_submitted'], true) && isset($row['command']))
                                            <br><code>{{ \Illuminate\Support\Str::limit((string) $row['command'], 64) }}</code>
                                        @elseif(($evtName === 'sftp_upload' || $evtName === 'sftp_download') && isset($row['path']))
                                            <br><code>{{ (string) $row['path'] }}</code>@if(isset($row['size'])) <small class="text-muted">({{ number_format((int) $row['size']) }} B)</small>@endif
                                        @elseif(!empty($row['previous_fingerprint']) || !empty($row['new_fingerprint']) || !empty($row['fingerprint']))
                                            <br><small>
                                                @if(!empty($row['previous_fingerprint']) && !empty($row['new_fingerprint']))
                                                    <code style="word-break:break-all">{{ substr((string) $row['previous_fingerprint'], 0, 24) }}</code> &rarr; <code style="word-break:break-all">{{ substr((string) $row['new_fingerprint'], 0, 24) }}</code>
                                                @else
                                                    <code style="word-break:break-all">{{ substr((string) ($row['new_fingerprint'] ?? $row['fingerprint']), 0, 28) }}</code>
                                                @endif
                                            </small>
                                        @elseif($evtName === 'setting_changed')
                                            <br><small class="text-muted">Hide secrets: {{ !empty($row['old_value']) ? 'On' : 'Off' }} &rarr; {{ !empty($row['new_value']) ? 'On' : 'Off' }}</small>
                                        @elseif($rowSessionId === '' && !empty($row['auth_method']))
                                            <br><small class="text-muted">{{ $row['auth_method'] }}</small>
                                        @endif
                                    </td>
                                    <td>
                                        {{ $actorDisplay !== '' ? $actorDisplay : '—' }}
                                        @if($evtBadge !== null)
                                            <span class="label {{ $evtBadge[1] }}" style="margin-left:4px">{{ $evtBadge[0] }}</span>
                                        @endif
                                        @if($rowSessionId === '' && !empty($row['ssh_user']))
                                            <br><code>{{ $row['ssh_user'] }}</code>
                                        @endif
                                        @if(!empty($row['killed_by']))
                                            <br><small class="text-danger">by {{ $row['killed_by'] }}</small>
                                        @elseif($evtName === 'approval_denied' && $approverName !== '')
                                            <br><small class="text-danger">Denied by {{ $approverName }}</small>
                                        @elseif($evtName !== 'approval_requested' && $approverName !== '')
                                            <br><small class="text-muted">Approved by {{ $approverName }}</small>
                                        @endif
                                    </td>
                                    <td class="text-nowrap">{{ $durDisplay }}</td>
                                    <td>
                                        <span class="label {{ $statusInfo[1] }}">{{ $statusInfo[0] }}</span>
                                        @if(!empty($row['error']))
                                            <br><small class="text-danger" style="word-break:break-word">{{ $row['error'] }}</small>
                                        @endif
                                        @if(!empty($row['cast_truncated']))
                                            <br><small class="text-warning"><i class="fa fa-scissors"></i> Recording cut</small>
                                        @endif
                                        @if(array_key_exists('redacted', $row) && $row['redacted'] === false && (!empty($row['has_transcript']) || !empty($row['has_cast'])))
                                            <br><span class="label label-warning" title="Saved while hiding secrets was turned off">Not redacted</span>
                                        @endif
                                        @if(!empty($row['recording_deleted_days']))
                                            <br><small class="text-muted">Recording deleted after {{ (int) $row['recording_deleted_days'] }} days</small>
                                        @endif
                                    </td>
                                </tr>
                            @empty
                                <tr><td colspan="5"><div class="wssh-empty">
                                    <div class="wssh-empty-icon"><i class="fa fa-history" aria-hidden="true"></i></div>
                                    <div>
                                        <div class="wssh-empty-title">No matching sessions</div>
                                        <div class="wssh-empty-body">New sessions appear here. If you set a filter, try resetting it.</div>
                                    </div>
                                </div></td></tr>
                            @endforelse
                        </tbody>
                    </table>
                </div>

                <aside id="wssh-hist-details" class="wssh-hist-details" hidden aria-live="polite" aria-label="Session details">
                    <div class="wssh-hist-details-head">
                        <h4 id="wssh-hd-title">Session</h4>
                        <button type="button" id="wssh-hd-close" class="btn btn-default btn-xs" aria-label="Close session details">×</button>
                    </div>
                    <div id="wssh-hd-sub" class="wssh-hist-details-sub"></div>
                    <div id="wssh-hd-actions" class="wssh-hist-actions"></div>
                    <div id="wssh-hd-body"></div>
                </aside>
            </div>

            @if(!empty($hasNewer) || !empty($hasOlder))
                <div class="wssh-hist-pager">
                    <div>
                        @if(!empty($hasNewer) && !empty($prevCursor))
                            <a href="{{ route('webssh.history', array_merge($baseParams, ['cursor' => $prevCursor, 'dir' => 'newer'])) }}" class="btn btn-default btn-sm">&larr; Newer</a>
                        @endif
                    </div>
                    <div>
                        @if(!empty($hasOlder) && !empty($nextCursor))
                            <a href="{{ route('webssh.history', array_merge($baseParams, ['cursor' => $nextCursor, 'dir' => 'older'])) }}" class="btn btn-default btn-sm">Older &rarr;</a>
                        @endif
                    </div>
                </div>
            @endif
        </div>
    </div>
</div>
@include('webssh::partials.transcript-modal')
<link rel="stylesheet" href="{{ route('webssh.asset', ['file' => 'xterm.css', 'v' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion()]) }}">
<div id="wssh-watch-modal" style="position:fixed;inset:0;z-index:100000;background:rgba(15,20,30,.72);display:none;align-items:center;justify-content:center;padding:20px">
    <div style="width:min(1040px,96vw);background:#15191f;color:#dce4f0;border:1px solid #3a4457;border-radius:8px;overflow:hidden;display:flex;flex-direction:column">
        <div style="padding:10px 14px;background:#1e2430;border-bottom:1px solid #2b3240;display:flex;justify-content:space-between;align-items:center;gap:8px;flex-shrink:0">
            <span><i class="fa fa-eye"></i> <strong id="wssh-watch-title">Live Read-Only Watch</strong> <span class="label label-info" style="margin-left:6px">Read-only</span></span>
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
<script src="{{ route('webssh.asset', ['file' => 'webssh-history.js', 'v' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion()]) }}"></script>
<script>
(function () {
    'use strict';
    const activeUrl = @json(route('webssh.active_sessions'));
    const killBaseUrl = @json(url('/plugin/webssh/active-sessions'));
    const csrfToken = @json(csrf_token());
    const canWatch = @json(!empty($canWatch));
    const canKill = @json(!empty($canKill));
    const bodyEl = document.getElementById('wssh-active-body');
    const countEl = document.getElementById('wssh-active-count');
    const watchModal = document.getElementById('wssh-watch-modal');
    const watchTermEl = document.getElementById('wssh-watch-term');
    const watchTitleEl = document.getElementById('wssh-watch-title');
    let watchWs = null;
    let watchTerm = null;
    if (!bodyEl) return;

    const WSSH = window.WebSshCommon;
    const esc = WSSH.escHtml;
    const fmtDur = WSSH.fmtDuration;
    function closeWatch() {
        if (watchWs) { try { watchWs.close(); } catch {} watchWs = null; }
        if (watchTerm) { try { watchTerm.dispose(); } catch {} watchTerm = null; }
        if (watchTermEl) watchTermEl.innerHTML = '';
        if (watchModal) watchModal.style.display = 'none';
    }
    document.getElementById('wssh-watch-close')?.addEventListener('click', closeWatch);

    async function loadActive() {
        try {
            const resp = await fetch(activeUrl, { headers: { 'Accept': 'application/json' } });
            if (!resp.ok) return;
            const data = await resp.json();
            const list = Array.isArray(data.sessions) ? data.sessions : [];
            if (countEl) countEl.textContent = String(list.length);
            document.getElementById('wssh-active-dot')?.classList.toggle('is-live', list.length > 0);
            if (!list.length) {
                bodyEl.innerHTML = '<span class="text-muted" style="font-size:12px">No active SSH sessions right now.</span>';
                return;
            }
            const rows = list.map((s) => {
                const via = s.jump_host ? '<br><small class="text-muted">via ' + esc(s.jump_host) + '</small>' : '';
                const reason = s.reason ? '<br><small class="text-muted">' + esc(s.reason) + '</small>' : '';
                const btns = [];
                if (canWatch && s.can_watch !== false && s.session_id) {
                    btns.push(`<button type="button" class="btn btn-info btn-xs" data-wssh-watch="${esc(s.session_id)}" data-label="${esc((s.user || '') + ' @ ' + (s.hostname || ''))}"><i class="fa fa-eye"></i> Watch</button>`);
                }
                if (canKill && s.can_kill !== false && s.session_id) {
                    btns.push(`<button type="button" class="btn btn-danger btn-xs" data-wssh-kill="${esc(s.session_id)}"><i class="fa fa-power-off"></i> Disconnect</button>`);
                }
                const act = btns.length ? btns.join(' ') : '<span class="label label-success">Active</span>';
                return `<tr>
                    <td>${esc(s.user || '—')}</td>
                    <td><code>${esc(s.ssh_user || '—')}</code></td>
                    <td><strong>${esc(s.hostname || '—')}</strong>${reason}</td>
                    <td><code>${esc((s.host || '') + ':' + (s.port || 22))}</code>${via}</td>
                    <td class="text-nowrap">${esc(fmtDur(s.duration_s))}</td>
                    <td class="text-right text-nowrap">${act}</td>
                </tr>`;
            }).join('');
            bodyEl.innerHTML = `<div class="table-responsive"><table class="wssh-table">
                <thead><tr><th>LibreNMS user</th><th>SSH user</th><th>Device</th><th>Target</th><th>Elapsed</th><th class="text-right">Action</th></tr></thead>
                <tbody>${rows}</tbody>
            </table></div>`;
        } catch (e) {}
    }

    let watchSeq = 0;
    bodyEl.addEventListener('click', async (e) => {
        const watchBtn = e.target.closest ? e.target.closest('[data-wssh-watch]') : null;
        if (watchBtn && typeof window.Terminal === 'function') {
            closeWatch();
            const mySeq = ++watchSeq;
            const sid = watchBtn.dataset.wsshWatch;
            if (watchTitleEl) watchTitleEl.textContent = 'Watching: ' + (watchBtn.dataset.label || sid);
            if (watchModal) watchModal.style.display = 'flex';
            watchTerm = new window.Terminal({
                disableStdin: true,
                cursorBlink: false,
                fontSize: 13,
                theme: { background: '#15191f', foreground: '#dcdcdc' },
                scrollback: 3000,
            });
            const FitCtor = window.FitAddon && window.FitAddon.FitAddon ? window.FitAddon.FitAddon : window.FitAddon;
            const fit = typeof FitCtor === 'function' ? new FitCtor() : null;
            if (fit) watchTerm.loadAddon(fit);
            watchTerm.open(watchTermEl);
            if (fit) {
                fit.fit();
                requestAnimationFrame(() => { try { fit.fit(); watchTerm?.scrollToBottom(); } catch {} });
                setTimeout(() => { try { fit.fit(); watchTerm?.scrollToBottom(); } catch {} }, 80);
            }
            try {
                const resp = await fetch(killBaseUrl + '/' + encodeURIComponent(sid) + '/watch', {
                    method: 'POST',
                    headers: { 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
                });
                if (mySeq !== watchSeq || watchModal.style.display === 'none') return;
                const data = await resp.json();
                if (!resp.ok || !data.ticket) throw new Error('Unable to start watch session');
                if (mySeq !== watchSeq || watchModal.style.display === 'none') return;
                const sock = window.WebSshCore.attachWatchStream({
                    wsPath: data.ws_path || '/plugin/webssh/ws',
                    ticket: data.ticket,
                    term: watchTerm,
                    container: watchTermEl,
                    isCurrent: (s) => watchWs === s,
                });
                watchWs = sock;
            } catch (err) {
                if (mySeq === watchSeq && watchTerm) watchTerm.writeln('\x1b[31mFailed to attach watch stream.\x1b[0m');
            }
            return;
        }

        const btn = e.target.closest ? e.target.closest('[data-wssh-kill]') : null;
        if (!btn) return;
        const sid = btn.dataset.wsshKill;
        if (!window.confirm('Force-disconnect this active SSH session?')) return;
        btn.disabled = true;
        try {
            await fetch(killBaseUrl + '/' + encodeURIComponent(sid) + '/kill', {
                method: 'POST',
                headers: { 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
            });
            setTimeout(loadActive, 300);
        } catch (err) {
            btn.disabled = false;
        }
    });

    document.getElementById('wssh-active-refresh')?.addEventListener('click', loadActive);
    loadActive();
    setInterval(() => { if (!document.hidden) loadActive(); }, 5000);
})();
</script>

{{-- Asciicast v2 Session Replay Modal (Issue #13) --}}
<div id="wssh-replay-modal" style="position:fixed;inset:0;z-index:100001;background:rgba(15,20,30,.78);display:none;align-items:center;justify-content:center;padding:20px">
    <div style="width:min(1040px,96vw);background:#15191f;color:#dce4f0;border:1px solid #3a4457;border-radius:8px;overflow:hidden;display:flex;flex-direction:column">
        <div style="padding:10px 14px;background:#1e2430;border-bottom:1px solid #2b3240;display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
            <span><i class="fa fa-play-circle"></i> <strong id="wssh-replay-title">Session Replay</strong> <span class="label label-primary" style="margin-left:6px">asciicast v2</span></span>
            <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap">
                <button type="button" id="wssh-replay-play" class="btn btn-primary btn-xs"><i class="fa fa-play"></i> Play</button>
                <button type="button" id="wssh-replay-restart" class="btn btn-default btn-xs"><i class="fa fa-fast-backward"></i></button>
                <select id="wssh-replay-speed" class="form-control input-sm" style="width:70px;height:24px;padding:1px 4px;font-size:11px">
                    <option value="0.5">0.5×</option>
                    <option value="1" selected>1×</option>
                    <option value="2">2×</option>
                    <option value="4">4×</option>
                    <option value="8">8×</option>
                </select>
                <label style="font-size:11px;font-weight:normal;margin:0;color:#dce4f0;white-space:nowrap">
                    <input type="checkbox" id="wssh-replay-skip-pauses" checked> Skip pauses
                </label>
                <input type="search" id="wssh-replay-search" class="form-control input-sm" placeholder="Search…" style="width:130px;height:24px;padding:2px 6px;font-size:11px">
                <button type="button" id="wssh-replay-search-next" class="btn btn-default btn-xs">Next</button>
                <span id="wssh-replay-search-msg" style="font-size:11px;color:#9aa7bd"></span>
                <span id="wssh-replay-time" style="font-size:11px;font-variant-numeric:tabular-nums;color:#9aa7bd">0:00 / 0:00</span>
                <button type="button" id="wssh-replay-close" class="btn btn-default btn-xs">Close</button>
            </div>
        </div>
        <div style="padding:6px 14px;background:#1a202c;border-bottom:1px solid #2b3240">
            <input id="wssh-replay-scrub" type="range" min="0" max="1000" value="0" style="width:100%">
        </div>
        <div style="height:min(520px,72vh);padding:10px 12px 14px;box-sizing:border-box;background:#15191f">
            <div id="wssh-replay-term" style="width:100%;height:100%"></div>
        </div>
    </div>
</div>
<script>
(function () {
    'use strict';
    const modal = document.getElementById('wssh-replay-modal');
    const termEl = document.getElementById('wssh-replay-term');
    const titleEl = document.getElementById('wssh-replay-title');
    const playBtn = document.getElementById('wssh-replay-play');
    const restartBtn = document.getElementById('wssh-replay-restart');
    const speedSel = document.getElementById('wssh-replay-speed');
    const skipBox = document.getElementById('wssh-replay-skip-pauses');
    const searchInput = document.getElementById('wssh-replay-search');
    const searchNextBtn = document.getElementById('wssh-replay-search-next');
    const searchMsg = document.getElementById('wssh-replay-search-msg');
    const scrub = document.getElementById('wssh-replay-scrub');
    const timeEl = document.getElementById('wssh-replay-time');
    if (!modal || !termEl) return;

    let term = null;
    let searchAddon = null;
    let rawEvents = [];
    let events = [];
    let initCols = 120;
    let initRows = 32;
    let duration = 0;
    let idx = 0;
    let elapsed = 0;
    let playing = false;
    let timer = null;
    let lastTick = 0;
    let lastMatchIdx = -1;
    let lastQuery = '';

    function fmtTime(sec) {
        const s = Math.max(0, Math.floor(sec));
        return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0');
    }
    function buildTimeline() {
        const skip = !skipBox || skipBox.checked;
        const maxGap = 2.0;
        events = [];
        let prevRaw = 0;
        let acc = 0;
        for (let i = 0; i < rawEvents.length; i++) {
            const ev = rawEvents[i];
            const rawT = ev[0];
            const dt = Math.max(0, rawT - prevRaw);
            prevRaw = rawT;
            acc += (skip && dt > maxGap) ? maxGap : dt;
            events.push([acc, ev[1], ev[2]]);
        }
        duration = events.length ? events[events.length - 1][0] : 0;
    }
    function applyResize(cols, rows) {
        if (!term) return;
        if (window.WebSshCore && window.WebSshCore.scaleTermToFit) {
            window.WebSshCore.scaleTermToFit(term, termEl, cols, rows);
        } else {
            try { term.resize(Math.min(400, cols), Math.min(160, rows)); } catch {}
        }
    }
    function applyEvent(ev) {
        if (!term) return;
        if (ev[1] === 'r') {
            const parts = String(ev[2] || '').split('x');
            if (parts.length === 2) applyResize(Number(parts[0]) || initCols, Number(parts[1]) || initRows);
        } else {
            term.write(String(ev[2] ?? ''));
        }
    }
    function updateHud() {
        if (timeEl) timeEl.textContent = fmtTime(elapsed) + ' / ' + fmtTime(duration);
        if (scrub) scrub.value = duration > 0 ? String(Math.round((elapsed / duration) * 1000)) : '0';
        if (playBtn) playBtn.innerHTML = playing ? '<i class="fa fa-pause"></i> Pause' : '<i class="fa fa-play"></i> Play';
    }
    function stop() {
        playing = false;
        if (timer) { clearInterval(timer); timer = null; }
        updateHud();
    }
    function seekTo(targetSec) {
        if (!term) return;
        term.reset();
        applyResize(initCols, initRows);
        idx = 0;
        elapsed = Math.max(0, Math.min(duration, targetSec));
        while (idx < events.length && events[idx][0] <= elapsed) {
            applyEvent(events[idx]);
            idx += 1;
        }
        updateHud();
    }
    function start() {
        if (!term || !events.length) return;
        if (elapsed >= duration) seekTo(0);
        playing = true;
        lastTick = Date.now();
        if (timer) clearInterval(timer);
        timer = setInterval(() => {
            if (!playing) return;
            const now = Date.now();
            const dt = ((now - lastTick) / 1000) * (Number(speedSel?.value) || 1);
            lastTick = now;
            elapsed = Math.min(duration, elapsed + dt);
            while (idx < events.length && events[idx][0] <= elapsed) {
                applyEvent(events[idx]);
                idx += 1;
            }
            updateHud();
            if (idx >= events.length) stop();
        }, 40);
        updateHud();
    }
    function findNext() {
        const q = String(searchInput?.value || '').trim().toLowerCase();
        if (!q || !events.length) {
            if (searchMsg) searchMsg.textContent = '';
            return;
        }
        if (q !== lastQuery) {
            lastQuery = q;
            lastMatchIdx = -1;
        }
        let found = -1;
        for (let step = 1; step <= events.length; step++) {
            const candidate = (lastMatchIdx + step) % events.length;
            const ev = events[candidate];
            if (ev[1] === 'o' && String(ev[2] || '').toLowerCase().includes(q)) {
                found = candidate;
                break;
            }
        }
        if (found < 0) {
            if (searchMsg) searchMsg.textContent = 'No match';
            return;
        }
        lastMatchIdx = found;
        stop();
        seekTo(events[found][0]);
        if (searchAddon && typeof searchAddon.findNext === 'function') {
            try { searchAddon.findNext(searchInput.value.trim()); } catch {}
        }
        if (searchMsg) searchMsg.textContent = 'at ' + fmtTime(events[found][0]);
    }
    let replaySeq = 0;
    let scrubRaf = null;
    function closeReplay() {
        replaySeq += 1;
        if (scrubRaf) { cancelAnimationFrame(scrubRaf); scrubRaf = null; }
        stop();
        if (term) { try { term.dispose(); } catch {} term = null; }
        searchAddon = null;
        termEl.innerHTML = '';
        rawEvents = [];
        events = [];
        duration = 0;
        lastMatchIdx = -1;
        lastQuery = '';
        if (searchMsg) searchMsg.textContent = '';
        modal.style.display = 'none';
    }

    document.getElementById('wssh-replay-close')?.addEventListener('click', closeReplay);
    playBtn?.addEventListener('click', () => (playing ? stop() : start()));
    restartBtn?.addEventListener('click', () => { stop(); seekTo(0); start(); });
    skipBox?.addEventListener('change', () => {
        const wasPlaying = playing;
        stop();
        const pct = duration > 0 ? elapsed / duration : 0;
        buildTimeline();
        seekTo(pct * duration);
        if (wasPlaying) start();
    });
    searchNextBtn?.addEventListener('click', findNext);
    searchInput?.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
            e.preventDefault();
            findNext();
        }
    });
    scrub?.addEventListener('input', () => {
        if (scrubRaf) return;
        scrubRaf = requestAnimationFrame(() => {
            scrubRaf = null;
            const target = (Number(scrub.value) / 1000) * duration;
            seekTo(target);
        });
    });
    scrub?.addEventListener('change', () => {
        if (scrubRaf) { cancelAnimationFrame(scrubRaf); scrubRaf = null; }
        const target = (Number(scrub.value) / 1000) * duration;
        seekTo(target);
    });

    document.addEventListener('click', async (e) => {
        const btn = e.target.closest ? e.target.closest('[data-wssh-replay]') : null;
        if (!btn || typeof window.Terminal !== 'function') return;
        closeReplay();
        const mySeq = ++replaySeq;
        if (titleEl) titleEl.textContent = 'Replay: ' + (btn.dataset.label || '');
        modal.style.display = 'flex';
        term = new window.Terminal({
            disableStdin: true,
            cursorBlink: false,
            fontSize: 13,
            theme: { background: '#15191f', foreground: '#dcdcdc' },
            scrollback: 5000,
        });
        const FitCtor = window.FitAddon && window.FitAddon.FitAddon ? window.FitAddon.FitAddon : window.FitAddon;
        const fit = typeof FitCtor === 'function' ? new FitCtor() : null;
        if (fit) term.loadAddon(fit);
        const SearchCtor = window.SearchAddon && window.SearchAddon.SearchAddon ? window.SearchAddon.SearchAddon : window.SearchAddon;
        if (typeof SearchCtor === 'function') {
            searchAddon = new SearchCtor();
            term.loadAddon(searchAddon);
        }
        term.open(termEl);
        if (fit) {
            fit.fit();
            requestAnimationFrame(() => { try { fit.fit(); } catch {} });
        }
        try {
            const resp = await fetch(btn.dataset.castUrl, { headers: { 'Accept': 'application/x-asciicast,text/plain' } });
            if (mySeq !== replaySeq || !term) return;
            if (!resp.ok) throw new Error('Recording unavailable (HTTP ' + resp.status + ')');
            const raw = await resp.text();
            if (mySeq !== replaySeq || !term) return;
            const lines = raw.split(/\r?\n/).filter((l) => l.trim() !== '');
            if (lines.length < 1) throw new Error('Empty recording');
            let header = {};
            try { header = JSON.parse(lines[0]); } catch {}
            initCols = Math.max(20, Math.min(400, Number(header.width) || 120));
            initRows = Math.max(5, Math.min(160, Number(header.height) || 32));
            rawEvents = [];
            for (let i = 1; i < lines.length; i++) {
                try {
                    const row = JSON.parse(lines[i]);
                    if (Array.isArray(row) && row.length >= 3 && (row[1] === 'o' || row[1] === 'r')) {
                        rawEvents.push([Number(row[0]) || 0, row[1], String(row[2])]);
                    }
                } catch {}
            }
            buildTimeline();
            applyResize(initCols, initRows);
            elapsed = 0;
            idx = 0;
            start();
        } catch (err) {
            if (mySeq === replaySeq && term) {
                term.writeln('\x1b[31mFailed to load recording: ' + (err.message || 'error') + '\x1b[0m');
            }
        }
    });
})();
</script>
@endsection
