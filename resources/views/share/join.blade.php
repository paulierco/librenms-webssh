@extends('layouts.librenmsv1')

@section('content')
<link rel="stylesheet" href="{{ route('webssh.asset', ['file' => 'xterm.css', 'v' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion()]) }}">
<div class="container-fluid" style="max-width:1280px;margin:18px auto" data-webssh-collab-page>
    <div class="panel panel-default" style="background:#141821;border-color:#2b3240;color:#dce4f0">
        <div class="panel-heading" style="background:#1b212d;border-color:#2b3240;color:#f1f5f9;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">
            <div>
                <strong><i class="fa fa-users" style="color:#58a6ff"></i> Shared SSH Session</strong>
                <span style="margin-left:8px">{{ $hostname }}</span>
                <span class="label {{ $access === 'rw' ? 'label-warning' : 'label-info' }}" style="margin-left:6px">
                    {{ $access === 'rw' ? 'Read-Write' : 'Read-Only' }}
                </span>
                <small style="color:#8b9bb4;margin-left:6px">Owner: {{ $owner }}</small>
            </div>
            <div style="display:flex;gap:8px;align-items:center">
                <span id="wssh-collab-status" class="label label-default">Ready</span>
                <button type="button" id="wssh-collab-join" class="btn btn-primary btn-xs"><i class="fa fa-sign-in"></i> Request to join</button>
                <button type="button" id="wssh-collab-leave" class="btn btn-danger btn-xs" disabled><i class="fa fa-power-off"></i> Leave</button>
            </div>
        </div>
        <div class="panel-body" style="padding:10px;background:#151921">
            <div id="wssh-collab-term" style="height:560px;width:100%"></div>
        </div>
    </div>
</div>

<script src="{{ route('webssh.asset', ['file' => 'xterm.min.js', 'v' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion()]) }}"></script>
<script src="{{ route('webssh.asset', ['file' => 'xterm-addon-fit.min.js', 'v' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion()]) }}"></script>
<script src="{{ route('webssh.asset', ['file' => 'webssh-common.js', 'v' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion()]) }}"></script>
<script src="{{ route('webssh.asset', ['file' => 'webssh-core.js', 'v' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion()]) }}"></script>
<script>
(function () {
    'use strict';
    const root = document.querySelector('[data-webssh-collab-page]');
    if (!root) return;

    const ticketUrl = @json(route('webssh.share.ticket', ['token' => $token]));
    const csrfToken = @json(csrf_token());
    const defaultWsPath = @json($wsPath);
    const accessMode = @json($access);

    const statusEl = document.getElementById('wssh-collab-status');
    const joinBtn = document.getElementById('wssh-collab-join');
    const leaveBtn = document.getElementById('wssh-collab-leave');

    const term = new window.Terminal({
        cursorBlink: accessMode === 'rw',
        disableStdin: accessMode !== 'rw',
        fontSize: 13,
        theme: { background: '#151921', foreground: '#dce4f0', cursor: '#58a6ff' },
    });
    const fitAddon = new window.FitAddon.FitAddon();
    term.loadAddon(fitAddon);
    const termContainer = document.getElementById('wssh-collab-term');
    term.open(termContainer);
    fitAddon.fit();
    let sessionCols = 0;
    let sessionRows = 0;
    const applyFit = () => {
        if (sessionCols > 0 && sessionRows > 0 && window.WebSshCore && window.WebSshCore.scaleTermToFit) {
            window.WebSshCore.scaleTermToFit(term, termContainer, sessionCols, sessionRows);
        } else {
            fitAddon.fit();
        }
    };
    window.addEventListener('resize', applyFit);

    let ws = null;
    let pingTimer = null;

    term.onData((data) => {
        if (accessMode === 'rw' && ws && ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'input', data }));
        }
    });

    function disconnect() {
        clearInterval(pingTimer);
        pingTimer = null;
        if (ws) {
            try { ws.close(); } catch (_) {}
            ws = null;
        }
        joinBtn.disabled = false;
        leaveBtn.disabled = true;
    }

    const WSSH = window.WebSshCommon;
    const buildWsUrl = WSSH.buildWsUrl;

    joinBtn.addEventListener('click', async () => {
        disconnect();
        joinBtn.disabled = true;
        statusEl.textContent = 'Requesting approval…';
        statusEl.className = 'label label-warning';
        term.writeln('\x1b[36mRequesting approval from session owner…\x1b[0m');
        try {
            const resp = await fetch(ticketUrl, {
                method: 'POST',
                headers: { 'X-CSRF-TOKEN': csrfToken, 'Accept': 'application/json' },
            });
            const data = await resp.json();
            if (!resp.ok || !data.ticket) throw new Error(data.error || 'Unable to request join');

            const sock = new WebSocket(buildWsUrl(data.ws_path || defaultWsPath, data.ticket));
            ws = sock;
            leaveBtn.disabled = false;
            sock.addEventListener('message', (ev) => {
                if (ws !== sock) return;
                let msg;
                try { msg = JSON.parse(ev.data); } catch { return; }
                if (msg.type === 'collab_waiting') {
                    term.writeln('\x1b[33m' + (msg.message || 'Waiting for owner approval…') + '\x1b[0m');
                } else if (msg.type === 'collab_joined') {
                    statusEl.textContent = 'Joined (' + (msg.access === 'rw' ? 'Read-Write' : 'Read-Only') + ')';
                    statusEl.className = 'label label-success';
                    term.reset();
                    if (msg.cols && msg.rows) {
                        sessionCols = Number(msg.cols);
                        sessionRows = Number(msg.rows);
                        applyFit();
                    }
                    term.focus();
                    pingTimer = setInterval(() => {
                        if (ws === sock && sock.readyState === WebSocket.OPEN) sock.send(JSON.stringify({ type: 'ping' }));
                    }, 25000);
                } else if (msg.type === 'resize' && msg.cols && msg.rows) {
                    sessionCols = Number(msg.cols);
                    sessionRows = Number(msg.rows);
                    applyFit();
                } else if (msg.type === 'output' && typeof msg.data === 'string') {
                    term.write(msg.data);
                } else if (msg.type === 'error' || msg.type === 'closed') {
                    statusEl.textContent = 'Disconnected';
                    statusEl.className = 'label label-danger';
                    term.writeln('\r\n\x1b[31m[' + (msg.message || 'Session ended') + ']\x1b[0m');
                    disconnect();
                }
            });
            sock.addEventListener('close', () => {
                if (ws !== sock) return;
                disconnect();
            });
        } catch (err) {
            statusEl.textContent = 'Failed';
            statusEl.className = 'label label-danger';
            term.writeln('\r\n\x1b[31m[' + (err.message || 'Join failed') + ']\x1b[0m');
            disconnect();
        }
    });

    leaveBtn.addEventListener('click', () => {
        statusEl.textContent = 'Left session';
        statusEl.className = 'label label-default';
        disconnect();
    });
})();
</script>
@endsection
