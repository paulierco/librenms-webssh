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
            <form method="GET" action="{{ route('webssh.history') }}" class="form-inline" style="margin-bottom:14px;display:flex;flex-wrap:wrap;gap:8px;align-items:center">
                <label class="sr-only" for="wssh-audit-q">Filter sessions</label>
                <input id="wssh-audit-q" type="search" name="q" value="{{ $search }}" maxlength="80" class="form-control" placeholder="Filter by device, IP, or username…" style="min-width:260px">
                <button type="submit" class="btn btn-primary">Filter</button>
                @if($search !== '')
                    <a href="{{ route('webssh.history') }}" class="btn btn-default">Reset</a>
                @endif
            </form>
            <div class="table-responsive">
                <table class="table table-striped table-hover">
                    <thead>
                        <tr>
                            <th>Started (UTC)</th>
                            <th>LibreNMS user</th>
                            <th>SSH user</th>
                            <th>Device</th>
                            <th>Target</th>
                            <th>Auth</th>
                            <th>Duration</th>
                            <th>Status</th>
                            <th class="text-right">Transcript</th>
                        </tr>
                    </thead>
                    <tbody>
                        @forelse($rows as $row)
                            @php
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
                                    'auth_timeout' => ['Auth timeout', 'label-warning'],
                                    'ssh_error' => ['SSH error', 'label-danger'],
                                    'shell_error' => ['Shell error', 'label-danger'],
                                    'admin_killed' => ['Admin killed', 'label-danger'],
                                    'jump_error' => ['Jump error', 'label-danger'],
                                ];
                                $statusInfo = $statusMap[$rawStatus] ?? [$rawStatus !== '' ? $rawStatus : '—', 'label-default'];
                            @endphp
                            <tr>
                                <td class="text-nowrap">{{ isset($row['started_at']) ? str_replace(['T', 'Z'], [' ', ''], substr((string) $row['started_at'], 0, 19)) : '—' }}</td>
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
                                <td>{{ $row['auth_method'] ?? '—' }}</td>
                                <td class="text-nowrap">{{ $durLabel }}</td>
                                <td><span class="label {{ $statusInfo[1] }}">{{ $statusInfo[0] }}</span></td>
                                <td class="text-right text-nowrap">
                                    @if(!empty($row['has_transcript']) && !empty($row['session_id']))
                                        <button type="button" class="btn btn-default btn-xs"
                                                data-wssh-view-transcript
                                                data-url="{{ route('webssh.transcript', ['session' => $row['session_id']]) }}"
                                                data-download="{{ route('webssh.transcript', ['session' => $row['session_id'], 'download' => 1]) }}"
                                                data-label="{{ ($row['hostname'] ?? 'Device').' · '.($row['user'] ?? '').' · '.substr((string) ($row['started_at'] ?? ''), 0, 19) }}">View</button>
                                        <a class="btn btn-default btn-xs" href="{{ route('webssh.transcript', ['session' => $row['session_id'], 'download' => 1]) }}">Download</a>
                                    @else
                                        <span class="text-muted">—</span>
                                    @endif
                                </td>
                            </tr>
                        @empty
                            <tr><td colspan="9" class="text-muted">No recorded WebSSH sessions found.</td></tr>
                        @endforelse
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>
@include('webssh::partials.transcript-modal')
<script>
(function () {
    'use strict';
    const activeUrl = @json(route('webssh.active_sessions'));
    const killBaseUrl = @json(url('/plugin/webssh/active-sessions'));
    const csrfToken = @json(csrf_token());
    const isAdmin = @json(!empty($isAdmin));
    const bodyEl = document.getElementById('wssh-active-body');
    const countEl = document.getElementById('wssh-active-count');
    if (!bodyEl) return;

    function esc(v) {
        return String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    }
    function fmtDur(sec) {
        const s = Math.max(0, Number(sec) || 0);
        return s >= 60 ? Math.floor(s / 60) + 'm ' + (s % 60) + 's' : s + 's';
    }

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
                    ? `<button type="button" class="btn btn-danger btn-xs" data-wssh-kill="${esc(s.session_id)}"><i class="fa fa-power-off"></i> Disconnect</button>`
                    : '<span class="label label-success">Active</span>';
                return `<tr>
                    <td>${esc(s.user || '—')}</td>
                    <td><code>${esc(s.ssh_user || '—')}</code></td>
                    <td><strong>${esc(s.hostname || '—')}</strong>${reason}</td>
                    <td><code>${esc((s.host || '') + ':' + (s.port || 22))}</code>${via}</td>
                    <td class="text-nowrap">${esc(fmtDur(s.duration_s))}</td>
                    <td class="text-right">${act}</td>
                </tr>`;
            }).join('');
            bodyEl.innerHTML = `<div class="table-responsive"><table class="table table-condensed table-hover" style="margin:0;font-size:12px">
                <thead><tr><th>LibreNMS user</th><th>SSH user</th><th>Device</th><th>Target</th><th>Elapsed</th><th class="text-right">Action</th></tr></thead>
                <tbody>${rows}</tbody>
            </table></div>`;
        } catch (e) {}
    }

    bodyEl.addEventListener('click', async (e) => {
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
    setInterval(loadActive, 5000);
})();
</script>
@endsection
