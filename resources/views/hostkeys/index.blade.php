@extends('layouts.librenmsv1')

@section('content')
@include('webssh::partials.styles')
<div class="container-fluid wssh-wrap wssh-page" style="max-width:1280px" data-webssh-hostkeys-page>
    <div class="wssh-card">
        <div class="wssh-head">
            <div>
                <h3><i class="fa fa-key wssh-head-icon" aria-hidden="true"></i>WebSSH — SSH Host Keys</h3>
                <div class="wssh-sub">Trusted keys, and changes waiting for approval</div>
            </div>
            <div class="wssh-head-actions">
                <span class="label {{ !empty($dbEnabled) ? 'label-success' : 'label-default' }}">
                    {{ !empty($dbEnabled) ? 'DB synced' : 'Proxy known_hosts.json' }}
                </span>
                <a href="{{ route('webssh.history') }}" class="btn btn-default btn-xs"><i class="fa fa-history"></i> Session History</a>
            </div>
        </div>
        <div>
            @if(!empty($error))
                <div class="alert alert-danger">{{ $error }}</div>
            @endif

            <form id="wssh-hk-scan-form" class="form-inline" style="display:flex;flex-wrap:wrap;gap:8px;align-items:flex-end;margin-bottom:14px">
                <div class="form-group">
                    <label for="wssh-hk-host" style="display:block;font-size:11px">Pre-seed host keys (host/IP)</label>
                    <input id="wssh-hk-host" type="text" class="form-control input-sm" placeholder="10.0.1.1" style="width:190px" required>
                </div>
                <div class="form-group">
                    <label for="wssh-hk-port" style="display:block;font-size:11px">Port</label>
                    <input id="wssh-hk-port" type="number" class="form-control input-sm" value="22" min="1" max="65535" style="width:74px">
                </div>
                <div class="form-group">
                    <label for="wssh-hk-scope" style="display:block;font-size:11px">Connection / Jump host</label>
                    <select id="wssh-hk-scope" class="form-control input-sm" style="width:185px">
                        <option value="">Direct (from proxy)</option>
                        @foreach(($jumpHosts ?? []) as $jh)
                            <option value="{{ $jh['id'] }}">{{ $jh['name'] }} ({{ $jh['host'] }}:{{ $jh['port'] }})</option>
                        @endforeach
                    </select>
                </div>
                <div class="form-group wssh-hk-jump-auth" style="display:none">
                    <label for="wssh-hk-juser" style="display:block;font-size:11px">Jump user</label>
                    <input id="wssh-hk-juser" type="text" class="form-control input-sm" placeholder="bastion-user" style="width:120px" autocomplete="off">
                </div>
                <div class="form-group wssh-hk-jump-auth" style="display:none">
                    <label for="wssh-hk-jpass" style="display:block;font-size:11px">Jump password</label>
                    <input id="wssh-hk-jpass" type="password" class="form-control input-sm" placeholder="••••••••" style="width:120px" autocomplete="new-password">
                </div>
                <button type="submit" class="btn btn-primary btn-sm"><i class="fa fa-download"></i> Scan &amp; trust</button>
                <span id="wssh-hk-msg" style="font-size:12px"></span>
            </form>

            <div class="table-responsive">
                <table class="wssh-table">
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
                            @php
                                $hkStatus = (string) ($row['status'] ?? '');
                                $isPending = $hkStatus === 'pending' && !empty($row['pending_fingerprint']);
                                $isRejected = ! $isPending && ($hkStatus === 'rejected' || empty($row['fingerprint']));
                                $isTofu = ! $isPending && ! $isRejected && ($hkStatus === 'tofu' || empty($row['approved_by']));
                            @endphp
                            <tr data-hk-row="{{ $row['key'] }}" data-wssh-tone="{{ $isPending ? 'warn' : ($isRejected ? 'err' : '') }}">
                                <td>
                                    <span class="label {{ $isPending ? 'label-warning' : ($isRejected ? 'label-danger' : ($isTofu ? 'label-info' : 'label-success')) }}">
                                        {{ $isPending ? 'Pending approval' : ($isRejected ? 'Rejected' : ($isTofu ? 'TOFU (first contact)' : 'Verified')) }}
                                    </span>
                                </td>
                                <td><code>{{ ($row['host'] ?? '').':'.($row['port'] ?? 22) }}</code></td>
                                <td>{{ ($row['scope'] ?? '') !== '' ? $row['scope'] : 'direct' }}</td>
                                <td>
                                    @php $fps = is_array($row['fingerprints'] ?? null) && $row['fingerprints'] ? $row['fingerprints'] : (!empty($row['fingerprint']) ? [$row['fingerprint']] : []); @endphp
                                    @forelse($fps as $fpItem)
                                        <div><code class="wssh-fingerprint">{{ $fpItem }}</code></div>
                                    @empty
                                        <span class="text-muted">—</span>
                                    @endforelse
                                </td>
                                <td style="font-size:11px">
                                    @php $rejFps = is_array($row['rejected_fingerprints'] ?? null) ? $row['rejected_fingerprints'] : []; @endphp
                                    @if($isPending)
                                        <div><span class="text-warning"><strong>New:</strong></span> <code class="wssh-fingerprint">{{ $row['pending_fingerprint'] }}</code></div>
                                    @endif
                                    @if(!empty($row['previous_fingerprint']))
                                        <div class="text-muted">Prev: <code class="wssh-fingerprint">{{ $row['previous_fingerprint'] }}</code></div>
                                    @endif
                                    @foreach($rejFps as $rfp)
                                        <div><span class="text-danger"><strong>Rejected:</strong></span> <code class="wssh-fingerprint">{{ $rfp }}</code></div>
                                    @endforeach
                                    @if(!$isPending && empty($row['previous_fingerprint']) && empty($rejFps))
                                        <span class="text-muted">—</span>
                                    @endif
                                </td>
                                <td>{{ $isRejected ? '—' : ($row['approved_by'] ?? 'TOFU') }}</td>
                                <td class="text-nowrap">{{ isset($row['last_seen']) ? str_replace(['T', 'Z'], [' ', ''], substr((string) $row['last_seen'], 0, 19)) : '—' }}</td>
                                <td class="text-right text-nowrap">
                                    @if($isPending)
                                        <button type="button" class="btn btn-success btn-xs" data-hk-action="approve" data-key="{{ $row['key'] }}" data-fingerprint="{{ $row['pending_fingerprint'] }}">Approve</button>
                                        <button type="button" class="btn btn-danger btn-xs" data-hk-action="reject" data-key="{{ $row['key'] }}" data-fingerprint="{{ $row['pending_fingerprint'] }}">Reject</button>
                                    @elseif(!empty($rejFps))
                                        <button type="button" class="btn btn-default btn-xs" data-hk-action="approve" data-key="{{ $row['key'] }}" data-fingerprint="{{ end($rejFps) }}" title="Explicitly approve and clear rejection for this fingerprint">Approve rejected</button>
                                    @else
                                        <span class="text-muted">—</span>
                                    @endif
                                </td>
                            </tr>
                        @empty
                            <tr><td colspan="8"><div class="wssh-empty">
                    <div class="wssh-empty-icon"><i class="fa fa-key" aria-hidden="true"></i></div>
                    <div>
                        <div class="wssh-empty-title">No host keys yet</div>
                        <div class="wssh-empty-body">A key is saved when you first connect to a device, or when you scan one above.</div>
                    </div>
                </div></td></tr>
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
        const fingerprint = btn.dataset.fingerprint || '';
        const fpHint = fingerprint ? ('\nFingerprint: ' + fingerprint) : '';
        if (!window.confirm((action === 'approve' ? 'Approve and globally trust' : 'Reject pending change for') + ' ' + key + '?' + fpHint)) return;
        btn.disabled = true;
        try {
            const resp = await fetch(action === 'approve' ? approveUrl : rejectUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
                body: JSON.stringify(action === 'approve' ? { key, fingerprint } : { key }),
            });
            if (resp.ok) window.location.reload();
            else {
                const d = await resp.json().catch(() => ({}));
                if (msgEl) msgEl.textContent = d.error || 'Action failed';
                btn.disabled = false;
            }
        } catch (_) { btn.disabled = false; }
    });

    const scopeSel = document.getElementById('wssh-hk-scope');
    const toggleJumpFields = () => {
        const show = Boolean(scopeSel && scopeSel.value);
        root.querySelectorAll('.wssh-hk-jump-auth').forEach((el) => { el.style.display = show ? '' : 'none'; });
    };
    scopeSel?.addEventListener('change', toggleJumpFields);
    toggleJumpFields();

    document.getElementById('wssh-hk-scan-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        if (msgEl) msgEl.textContent = 'Scanning…';
        const scopeVal = scopeSel ? scopeSel.value : '';
        const payload = {
            host: document.getElementById('wssh-hk-host').value.trim(),
            port: Number(document.getElementById('wssh-hk-port').value) || 22,
            scope: scopeVal,
        };
        if (scopeVal) {
            payload.jump_username = document.getElementById('wssh-hk-juser').value.trim();
            payload.jump_password = document.getElementById('wssh-hk-jpass').value;
        }
        try {
            const resp = await fetch(scanUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
                body: JSON.stringify(payload),
            });
            const d = await resp.json().catch(() => ({}));
            if (resp.ok) window.location.reload();
            else if (msgEl) msgEl.textContent = d.error || 'Scan failed';
        } catch (_) { if (msgEl) msgEl.textContent = 'Network error'; }
        const jp = document.getElementById('wssh-hk-jpass');
        if (jp) jp.value = '';
    });
})();
</script>
@endsection
