@extends('layouts.librenmsv1')

@section('content')
@include('webssh::partials.styles')
<div class="container-fluid wssh-wrap wssh-page" style="max-width:1200px" data-webssh-approvals-page>
    <div class="wssh-card">
        <div class="wssh-head">
            <h3><i class="fa fa-shield wssh-head-icon" aria-hidden="true"></i>WebSSH — Change Approvals</h3>
            <a href="{{ route('webssh.history') }}" class="btn btn-default btn-xs"><i class="fa fa-history"></i> Session History</a>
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
            <div class="table-responsive">
                <table class="wssh-table">
                    <thead>
                        <tr><th>Status</th><th>Device</th><th>Requester</th><th>Reason</th><th>Expires (UTC)</th><th>Reviewer</th><th class="text-right">Action</th></tr>
                    </thead>
                    <tbody>
                        @forelse($requests as $req)
                            @php
                                $st = (string) ($req['status'] ?? 'pending');
                                $cls = match ($st) {
                                    'approved' => 'label-success',
                                    'denied' => 'label-danger',
                                    'expired' => 'label-default',
                                    default => 'label-warning',
                                };
                            @endphp
                            <tr data-wssh-tone="{{ ['approved' => 'ok', 'denied' => 'err', 'pending' => 'warn'][$st] ?? '' }}">
                                <td><span class="label {{ $cls }}">{{ ucfirst($st) }}</span></td>
                                <td><strong>{{ $req['hostname'] ?? '' }}</strong></td>
                                <td>{{ $req['requester_user'] ?? '' }}</td>
                                <td><code>{{ $req['reason'] ?? '' }}</code></td>
                                <td>{{ gmdate('Y-m-d H:i', (int) ($req['expires_at'] ?? 0)) }}</td>
                                <td>{{ $req['approver_user'] ?? '—' }}</td>
                                <td class="text-right text-nowrap">
                                    @if($st === 'pending')
                                        <button type="button" class="btn btn-success btn-xs" data-app-act="approve" data-id="{{ $req['id'] }}">Approve</button>
                                        <button type="button" class="btn btn-danger btn-xs" data-app-act="deny" data-id="{{ $req['id'] }}">Deny</button>
                                    @else
                                        <span class="text-muted">—</span>
                                    @endif
                                </td>
                            </tr>
                        @empty
                            <tr><td colspan="7"><div class="wssh-empty">
                    <div class="wssh-empty-icon"><i class="fa fa-shield" aria-hidden="true"></i></div>
                    <div>
                        <div class="wssh-empty-title">No approval requests</div>
                        <div class="wssh-empty-body">Requests for sensitive devices appear here.</div>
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
        if (!window.confirm((act === 'approve' ? 'Approve' : 'Deny') + ' access request ' + id + '?')) return;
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
})();
</script>
@endsection
