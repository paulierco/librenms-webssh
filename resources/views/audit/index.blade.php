@extends('layouts.librenmsv1')

@section('content')
<div class="container-fluid" style="max-width:1350px;margin:22px auto">
    {{-- Live Active SSH Sessions panel --}}
    <div class="panel panel-default" id="wssh-active-panel">
        <div class="panel-heading" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">
            <strong><i class="fa fa-circle text-success"></i> Active SSH Sessions (<span id="wssh-active-count">0</span>)</strong>
            <button type="button" id="wssh-active-refresh" class="btn btn-default btn-xs"><i class="fa fa-refresh"></i> Refresh</button>
        </div>
        <div class="panel-body" id="wssh-active-body" style="padding:10px 14px">
            <span class="text-muted" style="font-size:12px">Loading active sessions…</span>
        </div>
    </div>

    <div class="panel panel-default">
        <div class="panel-heading" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">
            <strong>WebSSH — Session History &amp; Audit Log</strong>
            <div style="display:flex;align-items:center;gap:8px">
                <span class="label {{ !empty($isAdmin) ? 'label-info' : 'label-default' }}">
                    {{ !empty($isAdmin) ? 'Admin view · All users' : 'Your sessions only' }}
                </span>
                <a href="{{ route('webssh.settings.index') }}" class="btn btn-default btn-xs"><i class="fa fa-sliders"></i> My Settings</a>
            </div>
        </div>
        <div class="panel-body">
            @php
                $evtFilter = $eventFilter ?? 'sessions';
                $csvParams = array_filter(['q' => $search, 'event' => $evtFilter !== 'sessions' ? $evtFilter : '']);
                $eventOptions = [
                    'sessions' => 'Sessions (completed)',
                    'session_start' => 'Session starts',
                    'bulk_exec' => 'Bulk commands',
                    'sftp' => 'SFTP transfers',
                    'collab' => 'Collaboration events',
                    'hostkey' => 'Host key replacements',
                    'all' => 'All events',
                ];
            @endphp
            <form method="GET" action="{{ route('webssh.history') }}" class="form-inline" style="margin-bottom:14px;display:flex;flex-wrap:wrap;gap:8px;align-items:center">
                <label class="sr-only" for="wssh-audit-event">Event type</label>
                <select id="wssh-audit-event" name="event" class="form-control">
                    @foreach($eventOptions as $optVal => $optLabel)
                        <option value="{{ $optVal }}" {{ $evtFilter === $optVal ? 'selected' : '' }}>{{ $optLabel }}</option>
                    @endforeach
                </select>
                <label class="sr-only" for="wssh-audit-q">Filter sessions</label>
                <input id="wssh-audit-q" type="search" name="q" value="{{ $search }}" maxlength="80" class="form-control" placeholder="Filter by device, IP, username, command, or path…" style="min-width:260px">
                <button type="submit" class="btn btn-primary">Filter</button>
                @if($search !== '' || $evtFilter !== 'sessions')
                    <a href="{{ route('webssh.history') }}" class="btn btn-default">Reset</a>
                @endif
                <a href="{{ route('webssh.history.csv', $csvParams) }}" class="btn btn-default"><i class="fa fa-file-excel-o"></i> Export CSV</a>
            </form>
            <div class="table-responsive">
                <table class="table table-striped table-hover">
                    <thead>
                        <tr>
                            <th>Timestamp (UTC)</th>
                            <th>Event</th>
                            <th>LibreNMS user</th>
                            <th>SSH user</th>
                            <th>Device</th>
                            <th>Target</th>
                            <th>Details</th>
                            <th>Duration</th>
                            <th>Status</th>
                            <th class="text-right">Transcript</th>
                        </tr>
                    </thead>
                    <tbody>
                        @forelse($rows as $row)
                            @php
                                $evtName = (string) ($row['event'] ?? 'session_end');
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
                                    'ssh_error' => ['SSH error', 'label-danger'],
                                    'shell_error' => ['Shell error', 'label-danger'],
                                    'admin_killed' => ['Admin killed', 'label-danger'],
                                    'jump_error' => ['Jump error', 'label-danger'],
                                ];
                                if ($rawStatus !== '') {
                                    $statusInfo = $statusMap[$rawStatus] ?? [$rawStatus, 'label-default'];
                                } elseif (isset($row['ok'])) {
                                    $statusInfo = $row['ok'] ? ['OK', 'label-success'] : ['Failed', 'label-danger'];
                                } elseif ($evtName === 'session_start') {
                                    $statusInfo = ['Started', 'label-info'];
                                } elseif ($evtName === 'hostkey_replaced') {
                                    $statusInfo = ['Replaced', 'label-warning'];
                                } else {
                                    $statusInfo = ['—', 'label-default'];
                                }
                                $evtBadge = match (true) {
                                    $evtName === 'bulk_exec' => ['Bulk', 'label-primary'],
                                    $evtName === 'sftp_upload' => ['SFTP ↑', 'label-info'],
                                    $evtName === 'sftp_download' => ['SFTP ↓', 'label-info'],
                                    $evtName === 'session_start' => ['Start', 'label-info'],
                                    $evtName === 'hostkey_replaced' => ['Host key', 'label-warning'],
                                    str_starts_with($evtName, 'collab_') => [str_replace('collab_', 'Collab ', $evtName), 'label-default'],
                                    default => ['Session', 'label-default'],
                                };
                                $tsRaw = (string) ($row['started_at'] ?? $row['at'] ?? '');
                            @endphp
                            <tr>
                                <td class="text-nowrap">{{ $tsRaw !== '' ? str_replace(['T', 'Z'], [' ', ''], substr($tsRaw, 0, 19)) : '—' }}</td>
                                <td class="text-nowrap"><span class="label {{ $evtBadge[1] }}">{{ $evtBadge[0] }}</span></td>
                                <td>{{ $row['user'] ?? '—' }}</td>
                                <td><code>{{ $row['ssh_user'] ?? '—' }}</code></td>
                                <td>
                                    @if(!empty($row['device_id']))
                                        <a href="{{ route('device.webssh', ['device' => $row['device_id']]) }}">{{ $row['hostname'] ?? ('Device #'.$row['device_id']) }}</a>
                                    @else
                                        {{ $row['hostname'] ?? '—' }}
                                    @endif
                                    @if(!empty($row['reason']))
                                        <br><small class="text-muted"><i class="fa fa-tag"></i> {{ $row['reason'] }}</small>
                                    @endif
                                </td>
                                <td>
                                    <code>{{ ($row['host'] ?? '').':'.($row['port'] ?? 22) }}</code>
                                    @if(!empty($row['jump_host']))
                                        <br><small class="text-muted">via {{ $row['jump_host'] }}</small>
                                    @endif
                                </td>
                                <td style="max-width:260px;word-break:break-word">
                                    @if($evtName === 'bulk_exec' && isset($row['command']))
                                        <code>{{ \Illuminate\Support\Str::limit((string) $row['command'], 80) }}</code>
                                    @elseif(($evtName === 'sftp_upload' || $evtName === 'sftp_download') && isset($row['path']))
                                        <code>{{ (string) $row['path'] }}</code>
                                        @if(isset($row['size'])) <small class="text-muted">({{ number_format((int) $row['size']) }} B)</small>@endif
                                    @elseif(!empty($row['auth_method']))
                                        {{ $row['auth_method'] }}
                                    @elseif(!empty($row['new_fingerprint']))
                                        <small><code>{{ substr((string) $row['new_fingerprint'], 0, 24) }}</code></small>
                                    @else
                                        <span class="text-muted">—</span>
                                    @endif
                                </td>
                                <td class="text-nowrap">{{ $dur > 0 ? $durLabel : (isset($row['duration_ms']) ? ((int) $row['duration_ms']).'ms' : ($evtName === 'session_end' || !isset($row['event']) ? $durLabel : '—')) }}</td>
                                <td><span class="label {{ $statusInfo[1] }}">{{ $statusInfo[0] }}</span></td>
                                <td class="text-right text-nowrap">
                                    @if(!empty($row['has_transcript']) && !empty($row['session_id']))
                                        <button type="button" class="btn btn-default btn-xs"
                                                data-wssh-view-transcript
                                                data-url="{{ route('webssh.transcript', ['session' => $row['session_id']]) }}"
                                                data-download="{{ route('webssh.transcript', ['session' => $row['session_id'], 'download' => 1]) }}"
                                                data-label="{{ ($row['hostname'] ?? 'Device').' · '.($row['user'] ?? '').' · '.substr($tsRaw, 0, 19) }}">View</button>
                                        <a class="btn btn-default btn-xs" href="{{ route('webssh.transcript', ['session' => $row['session_id'], 'download' => 1]) }}">Download</a>
                                    @else
                                        <span class="text-muted">—</span>
                                    @endif
                                </td>
                            </tr>
                        @empty
                            <tr><td colspan="10" class="text-muted">No recorded WebSSH audit entries found.</td></tr>
                        @endforelse
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>
@include('webssh::partials.transcript-modal')
<link rel="stylesheet" href="{{ route('webssh.asset', ['file' => 'xterm.css']) }}">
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
<script src="{{ route('webssh.asset', ['file' => 'xterm.min.js']) }}"></script>
<script src="{{ route('webssh.asset', ['file' => 'xterm-addon-fit.min.js']) }}"></script>
<script src="{{ route('webssh.asset', ['file' => 'webssh-common.js']) }}?v=0.16.0"></script>
<script>
(function () {
    'use strict';
    const activeUrl = @json(route('webssh.active_sessions'));
    const killBaseUrl = @json(url('/plugin/webssh/active-sessions'));
    const csrfToken = @json(csrf_token());
    const isAdmin = @json(!empty($isAdmin));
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
    const buildWsUrl = WSSH.buildWsUrl;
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
            if (!list.length) {
                bodyEl.innerHTML = '<span class="text-muted" style="font-size:12px">No active SSH sessions right now.</span>';
                return;
            }
            const rows = list.map((s) => {
                const via = s.jump_host ? '<br><small class="text-muted">via ' + esc(s.jump_host) + '</small>' : '';
                const reason = s.reason ? '<br><small class="text-muted">' + esc(s.reason) + '</small>' : '';
                const act = isAdmin
                    ? `<button type="button" class="btn btn-info btn-xs" data-wssh-watch="${esc(s.session_id)}" data-label="${esc((s.user || '') + ' @ ' + (s.hostname || ''))}"><i class="fa fa-eye"></i> Watch</button> <button type="button" class="btn btn-danger btn-xs" data-wssh-kill="${esc(s.session_id)}"><i class="fa fa-power-off"></i> Disconnect</button>`
                    : '<span class="label label-success">Active</span>';
                return `<tr>
                    <td>${esc(s.user || '—')}</td>
                    <td><code>${esc(s.ssh_user || '—')}</code></td>
                    <td><strong>${esc(s.hostname || '—')}</strong>${reason}</td>
                    <td><code>${esc((s.host || '') + ':' + (s.port || 22))}</code>${via}</td>
                    <td class="text-nowrap">${esc(fmtDur(s.duration_s))}</td>
                    <td class="text-right text-nowrap">${act}</td>
                </tr>`;
            }).join('');
            bodyEl.innerHTML = `<div class="table-responsive"><table class="table table-condensed table-hover" style="margin:0;font-size:12px">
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
                const sock = new WebSocket(buildWsUrl(data.ws_path || '/plugin/webssh/ws', data.ticket));
                watchWs = sock;
                sock.onmessage = (ev) => {
                    if (watchWs !== sock) return;
                    try {
                        const m = JSON.parse(ev.data);
                        if (m.type === 'output' && typeof m.data === 'string') {
                            watchTerm.write(m.data, () => watchTerm?.scrollToBottom());
                        } else if (m.type === 'closed' || m.type === 'error') {
                            watchTerm.writeln('\r\n\x1b[90m[' + (m.message || 'Ended') + ']\x1b[0m');
                        }
                    } catch {}
                };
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
@endsection
