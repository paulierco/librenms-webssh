@extends('layouts.librenmsv1')

@section('content')
<div class="container-fluid" style="max-width:1280px;margin:22px auto" data-webssh-hostkeys-page>
    <div class="panel panel-default">
        <div class="panel-heading" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">
            <strong><i class="fa fa-key"></i> WebSSH — Trusted SSH Host Keys &amp; Pending Changes</strong>
            <div style="display:flex;gap:6px;align-items:center">
                <span class="label {{ !empty($dbEnabled) ? 'label-success' : 'label-default' }}">
                    {{ !empty($dbEnabled) ? 'DB synced' : 'Proxy known_hosts.json' }}
                </span>
                <a href="{{ route('webssh.history') }}" class="btn btn-default btn-xs"><i class="fa fa-history"></i> Session History</a>
            </div>
        </div>
        <div class="panel-body">
            @if(!empty($error))
                <div class="alert alert-danger">{{ $error }}</div>
            @endif

            <form id="wssh-hk-scan-form" class="form-inline" style="display:flex;flex-wrap:wrap;gap:8px;align-items:flex-end;margin-bottom:14px">
                <div class="form-group">
                    <label for="wssh-hk-host" style="display:block;font-size:11px">Pre-seed via ssh-keyscan (host/IP)</label>
                    <input id="wssh-hk-host" type="text" class="form-control input-sm" placeholder="10.0.1.1" style="width:200px" required>
                </div>
                <div class="form-group">
                    <label for="wssh-hk-port" style="display:block;font-size:11px">Port</label>
                    <input id="wssh-hk-port" type="number" class="form-control input-sm" value="22" min="1" max="65535" style="width:76px">
                </div>
                <div class="form-group">
                    <label for="wssh-hk-scope" style="display:block;font-size:11px">Jump scope (optional)</label>
                    <input id="wssh-hk-scope" type="text" class="form-control input-sm" placeholder="bastion:22" style="width:150px">
                </div>
                <button type="submit" class="btn btn-primary btn-sm"><i class="fa fa-download"></i> Scan &amp; trust</button>
                <span id="wssh-hk-msg" style="font-size:12px"></span>
            </form>

            <div class="table-responsive">
                <table class="table table-striped table-hover">
                    <thead>
                        <tr>
                            <th>Status</th>
                            <th>Host / Port</th>
                            <th>Scope</th>
                            <th>Trusted Fingerprint</th>
                            <th>Pending / Previous</th>
                            <th>Approved by</th>
                            <th>Last seen</th>
                            <th class="text-right">Action</th>
                        </tr>
                    </thead>
                    <tbody>
                        @forelse($keys as $row)
                            @php $isPending = ($row['status'] ?? '') === 'pending' && !empty($row['pending_fingerprint']); @endphp
                            <tr data-hk-row="{{ $row['key'] }}">
                                <td>
                                    <span class="label {{ $isPending ? 'label-warning' : 'label-success' }}">
                                        {{ $isPending ? 'Pending change' : 'Verified' }}
                                    </span>
                                </td>
                                <td><code>{{ ($row['host'] ?? '').':'.($row['port'] ?? 22) }}</code></td>
                                <td>{{ ($row['scope'] ?? '') !== '' ? $row['scope'] : 'direct' }}</td>
                                <td><code style="font-size:11px">{{ $row['fingerprint'] ?? '—' }}</code></td>
                                <td style="font-size:11px">
                                    @if($isPending)
                                        <div><span class="text-warning"><strong>New:</strong></span> <code>{{ $row['pending_fingerprint'] }}</code></div>
                                    @endif
                                    @if(!empty($row['previous_fingerprint']))
                                        <div class="text-muted">Prev: <code>{{ $row['previous_fingerprint'] }}</code></div>
                                    @endif
                                    @if(!$isPending && empty($row['previous_fingerprint']))
                                        <span class="text-muted">—</span>
                                    @endif
                                </td>
                                <td>{{ $row['approved_by'] ?? 'TOFU' }}</td>
                                <td class="text-nowrap">{{ isset($row['last_seen']) ? str_replace(['T', 'Z'], [' ', ''], substr((string) $row['last_seen'], 0, 19)) : '—' }}</td>
                                <td class="text-right text-nowrap">
                                    @if($isPending)
                                        <button type="button" class="btn btn-success btn-xs" data-hk-action="approve" data-key="{{ $row['key'] }}">Approve</button>
                                        <button type="button" class="btn btn-danger btn-xs" data-hk-action="reject" data-key="{{ $row['key'] }}">Reject</button>
                                    @else
                                        <span class="text-muted">—</span>
                                    @endif
                                </td>
                            </tr>
                        @empty
                            <tr><td colspan="8" class="text-muted">No SSH host keys recorded yet.</td></tr>
                        @endforelse
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>
<script>
(function () {
    'use strict';
    const root = document.querySelector('[data-webssh-hostkeys-page]');
    if (!root) return;
    const csrfToken = @json(csrf_token());
    const approveUrl = @json(route('webssh.hostkeys.approve'));
    const rejectUrl = @json(route('webssh.hostkeys.reject'));
    const scanUrl = @json(route('webssh.hostkeys.scan'));
    const msgEl = document.getElementById('wssh-hk-msg');

    root.addEventListener('click', async (e) => {
        const btn = e.target.closest ? e.target.closest('[data-hk-action]') : null;
        if (!btn) return;
        const action = btn.dataset.hkAction;
        const key = btn.dataset.key;
        if (!window.confirm((action === 'approve' ? 'Approve and globally trust' : 'Reject pending change for') + ' ' + key + '?')) return;
        btn.disabled = true;
        try {
            const resp = await fetch(action === 'approve' ? approveUrl : rejectUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
                body: JSON.stringify({ key }),
            });
            if (resp.ok) window.location.reload();
            else {
                const d = await resp.json().catch(() => ({}));
                if (msgEl) msgEl.textContent = d.error || 'Action failed';
                btn.disabled = false;
            }
        } catch (_) { btn.disabled = false; }
    });

    document.getElementById('wssh-hk-scan-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        if (msgEl) msgEl.textContent = 'Scanning…';
        try {
            const resp = await fetch(scanUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
                body: JSON.stringify({
                    host: document.getElementById('wssh-hk-host').value.trim(),
                    port: Number(document.getElementById('wssh-hk-port').value) || 22,
                    scope: document.getElementById('wssh-hk-scope').value.trim(),
                }),
            });
            const d = await resp.json().catch(() => ({}));
            if (resp.ok) window.location.reload();
            else if (msgEl) msgEl.textContent = d.error || 'Scan failed';
        } catch (_) { if (msgEl) msgEl.textContent = 'Network error'; }
    });
})();
</script>
@endsection
