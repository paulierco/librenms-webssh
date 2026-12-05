@extends('layouts.librenmsv1')

@section('content')
<div class="container-fluid" style="max-width:1350px;margin:22px auto">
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
@endsection
