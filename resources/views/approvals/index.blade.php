@extends('layouts.librenmsv1')

@section('content')
@include('webssh::partials.styles')
<div class="container-fluid wssh-wrap wssh-page" style="max-width:1200px" data-webssh-approvals-page>
    @include('webssh::partials.nav', ['active' => 'approvals'])
    <div class="wssh-card">
        <div class="wssh-head">
            <h3><i class="fa fa-shield wssh-head-icon" aria-hidden="true"></i>WebSSH — Change Approvals</h3>
        </div>
        <div>
            @if(!empty($storageError))
                <div class="alert alert-danger" role="alert" style="margin-bottom:12px">{{ $storageError }}</div>
            @endif
            <p class="text-muted" style="font-size:12px">
                Sensitive groups: <code>{{ $sensitiveGroups !== '' ? $sensitiveGroups : 'none configured (WEBSSH_SENSITIVE_GROUPS)' }}</code> ·
                Reason regex: <code>{{ $reasonPattern }}</code> ·
                Second-person approval: <strong>{{ $requireSecondPerson ? 'Required' : 'Off' }}</strong> ·
                Break-glass: <strong>{{ $allowBreakGlass ? 'Allowed (audited)' : 'Disabled' }}</strong>
            </p>
            <div class="panel panel-default" style="margin-bottom:16px">
                <div class="panel-heading"><strong>Create scheduled access grant</strong></div>
                <div class="panel-body">
                    <form id="wssh-grant-form" class="row" style="row-gap:8px">
                        <div class="col-sm-3">
                            <label class="control-label" for="wssh-grant-user" style="font-size:12px">LibreNMS user (name or ID)</label>
                            <input id="wssh-grant-user" name="user" type="text" class="form-control input-sm" placeholder="e.g. netops" required>
                        </div>
                        <div class="col-sm-2">
                            <label class="control-label" for="wssh-grant-device" style="font-size:12px">Device ID</label>
                            <input id="wssh-grant-device" name="device_id" type="number" min="1" class="form-control input-sm" placeholder="e.g. 42" required>
                        </div>
                        <div class="col-sm-3">
                            <label class="control-label" for="wssh-grant-reason" style="font-size:12px">Reason</label>
                            <input id="wssh-grant-reason" name="reason" type="text" maxlength="120" class="form-control input-sm" placeholder="CHG-12345" required>
                        </div>
                        <div class="col-sm-2">
                            <label class="control-label" for="wssh-grant-starts" style="font-size:12px">Starts (UTC)</label>
                            <input id="wssh-grant-starts" name="starts_at" type="datetime-local" class="form-control input-sm" required>
                        </div>
                        <div class="col-sm-2">
                            <label class="control-label" for="wssh-grant-ends" style="font-size:12px">Ends (UTC)</label>
                            <input id="wssh-grant-ends" name="expires_at" type="datetime-local" class="form-control input-sm" required>
                        </div>
                        <div class="col-sm-12" style="margin-top:8px;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px">
                            <label style="font-size:12px;font-weight:normal;margin:0">
                                <input id="wssh-grant-multi" name="multi_use" type="checkbox" checked> Allow multiple connections during this window (max 30 days)
                            </label>
                            <button type="submit" class="btn btn-primary btn-sm" id="wssh-grant-submit">Create grant</button>
                        </div>
                    </form>
                    <p class="text-muted" style="font-size:11px;margin:8px 0 0">
                        Grants apply only to existing LibreNMS users who can already view the device. No shareable links are generated. Times are interpreted as UTC.
                    </p>
                </div>
            </div>
            <div class="table-responsive">
                <table class="wssh-table">
                    <thead>
                        <tr><th>Status</th><th>Device</th><th>User</th><th>Reason</th><th>Starts (UTC)</th><th>Expires (UTC)</th><th>Reviewer</th><th class="text-right">Action</th></tr>
                    </thead>
                    <tbody>
                        @forelse($requests as $req)
                            @php
                                $st = (string) ($req['status'] ?? 'pending');
                                $ws = (string) ($req['window_state'] ?? $st);
                                $isGrant = ($req['kind'] ?? '') === 'grant';
                                $startsAt = (int) ($req['starts_at'] ?? 0);
                                $cls = match ($ws) {
                                    'approved', 'active' => 'label-success',
                                    'scheduled' => 'label-info',
                                    'denied', 'revoked' => 'label-danger',
                                    'expired', 'used' => 'label-default',
                                    default => 'label-warning',
                                };
                                $badge = $isGrant && $ws === 'active' ? 'Active' : ucfirst($ws);
                                $tone = match ($ws) {
                                    'approved', 'active' => 'ok',
                                    'denied', 'revoked' => 'err',
                                    'pending', 'scheduled' => 'warn',
                                    default => '',
                                };
                            @endphp
                            <tr data-wssh-tone="{{ $tone }}">
                                <td>
                                    <span class="label {{ $cls }}">{{ $badge }}</span>
                                    @if($isGrant)
                                        <span class="text-muted" style="font-size:11px;margin-left:4px">Grant</span>
                                    @endif
                                </td>
                                <td><strong>{{ $req['hostname'] ?? '' }}</strong></td>
                                <td>{{ $req['requester_user'] ?? '' }}</td>
                                <td><code>{{ $req['reason'] ?? '' }}</code></td>
                                <td>{{ $startsAt > 0 ? gmdate('Y-m-d H:i', $startsAt) : '—' }}</td>
                                <td>{{ gmdate('Y-m-d H:i', (int) ($req['expires_at'] ?? 0)) }}</td>
                                <td>{{ $req['revoked_by_user'] ?? ($req['approver_user'] ?? '—') }}</td>
                                <td class="text-right text-nowrap">
                                    @if($st === 'pending')
                                        <button type="button" class="btn btn-success btn-xs" data-app-act="approve" data-id="{{ $req['id'] }}">Approve</button>
                                        <button type="button" class="btn btn-danger btn-xs" data-app-act="deny" data-id="{{ $req['id'] }}">Deny</button>
                                    @elseif($st === 'approved' && $ws !== 'expired')
                                        <button type="button" class="btn btn-danger btn-xs" data-app-act="revoke" data-id="{{ $req['id'] }}">Revoke</button>
                                    @else
                                        <span class="text-muted">—</span>
                                    @endif
                                </td>
                            </tr>
                        @empty
                            <tr><td colspan="8"><div class="wssh-empty">
                    <div class="wssh-empty-icon"><i class="fa fa-shield" aria-hidden="true"></i></div>
                    <div>
                        <div class="wssh-empty-title">No approval requests or grants</div>
                        <div class="wssh-empty-body">Requests for sensitive devices and scheduled access grants appear here.</div>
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
    const root = document.querySelector('[data-webssh-approvals-page]');
    if (!root) return;
    const base = @json(url('/plugin/webssh/approvals'));
    const csrf = @json(csrf_token());
    root.addEventListener('click', async (e) => {
        const btn = e.target.closest ? e.target.closest('[data-app-act]') : null;
        if (!btn) return;
        const act = btn.dataset.appAct;
        const id = btn.dataset.id;
        const label = act === 'approve' ? 'Approve' : (act === 'revoke' ? 'Revoke' : 'Deny');
        if (!window.confirm(label + ' access record ' + id + '?')) return;
        btn.disabled = true;
        try {
            const resp = await fetch(base + '/' + encodeURIComponent(id) + '/' + act, {
                method: 'POST',
                headers: { 'Accept': 'application/json', 'X-CSRF-TOKEN': csrf },
            });
            const d = await resp.json().catch(() => ({}));
            if (resp.ok) window.location.reload();
            else { window.alert(d.error || 'Action failed'); btn.disabled = false; }
        } catch (_) { btn.disabled = false; }
    });
    const form = document.getElementById('wssh-grant-form');
    if (form) {
        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            const submit = document.getElementById('wssh-grant-submit');
            if (submit) submit.disabled = true;
            try {
                const payload = {
                    user: document.getElementById('wssh-grant-user').value.trim(),
                    device_id: Number(document.getElementById('wssh-grant-device').value),
                    reason: document.getElementById('wssh-grant-reason').value.trim(),
                    starts_at: document.getElementById('wssh-grant-starts').value,
                    expires_at: document.getElementById('wssh-grant-ends').value,
                    multi_use: !!document.getElementById('wssh-grant-multi').checked,
                };
                const resp = await fetch(base + '/grant', {
                    method: 'POST',
                    headers: {
                        'Accept': 'application/json',
                        'Content-Type': 'application/json',
                        'X-CSRF-TOKEN': csrf,
                    },
                    body: JSON.stringify(payload),
                });
                const d = await resp.json().catch(() => ({}));
                if (resp.ok) window.location.reload();
                else { window.alert(d.error || 'Failed to create access grant'); if (submit) submit.disabled = false; }
            } catch (_) {
                window.alert('Network error while creating access grant.');
                if (submit) submit.disabled = false;
            }
        });
    }
})();
</script>
@endsection
