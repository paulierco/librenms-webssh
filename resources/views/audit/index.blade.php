@extends('layouts.librenmsv1')

@section('content')
<div class="container-fluid" style="max-width:1350px;margin:22px auto">
    <div class="panel panel-default">
        <div class="panel-heading"><strong>WebSSH — Session History &amp; Audit Log</strong></div>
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
                                <td><code>{{ ($row['host'] ?? '').':'.($row['port'] ?? 22) }}</code></td>
                                <td>{{ $row['auth_method'] ?? '—' }}</td>
                                <td class="text-nowrap">{{ (int) ($row['duration_s'] ?? 0) }}s</td>
                                <td>{{ $row['status'] ?? '—' }}</td>
                                <td class="text-right text-nowrap">
                                    @if(!empty($row['has_transcript']) && !empty($row['session_id']))
                                        <a class="btn btn-default btn-xs" target="_blank" rel="noopener noreferrer" href="{{ route('webssh.transcript', ['session' => $row['session_id']]) }}">View</a>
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
@endsection
