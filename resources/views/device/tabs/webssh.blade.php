@extends('layouts.librenmsv1')

@section('content')
<x-device.page :device="$device">
@php
    $target = $data['target'] ?? null;
    $snippets = $data['snippets'] ?? [];
    $history = $data['history'] ?? [];
    $defaultUser = $data['defaultUser'] ?? '';
    $wsPath = $data['wsPath'] ?? '/plugin/webssh/ws';
    $allowLegacy = !empty($data['allowLegacyCrypto']);
    $auditEnabled = !empty($data['auditEnabled']);
@endphp
<link rel="stylesheet" href="{{ route('webssh.asset', ['file' => 'xterm.css']) }}">
<div class="row" data-webssh-root>
    <div class="col-md-12">
        <style>
            .wssh-wrap { --wssh-border:#e5eaf2; --wssh-card:#fff; --wssh-muted:#68758a; --wssh-ink:#1f2d42; --wssh-stripe:#f6f8fb; --wssh-hover:#edf4fd; margin-top:12px; }
            .dark .wssh-wrap { --wssh-border:#3e444c; --wssh-card:#2e3338; --wssh-muted:#7a8288; --wssh-ink:#c8c8c8; --wssh-stripe:#353a41; --wssh-hover:#3b4450; }
            .wssh-head { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; }
            .wssh-status { display:inline-flex; align-items:center; gap:6px; padding:3px 10px; border-radius:999px; font-size:12px; font-weight:600; background:rgba(128,128,128,.14); color:var(--wssh-muted); }
            .wssh-status[data-state="connected"] { background:rgba(24,119,59,.15); color:#18773b; }
            .dark .wssh-status[data-state="connected"] { color:#62c462; }
            .wssh-status[data-state="connecting"] { background:rgba(217,130,43,.16); color:#b4690e; }
            .wssh-status[data-state="error"] { background:rgba(201,48,44,.15); color:#c9302c; }
            .wssh-tabs { display:flex; gap:8px; margin-bottom:12px; border-bottom:1px solid var(--wssh-border); padding-bottom:8px; }
            .wssh-tabs button { padding:6px 13px; border:1px solid var(--wssh-border); background:var(--wssh-card); color:var(--wssh-ink); border-radius:6px; font-weight:600; font-size:12px; cursor:pointer; }
            .wssh-tabs button[aria-selected="true"] { background:#eaf4ff; border-color:#84baf2; color:#146bad; }
            .dark .wssh-tabs button[aria-selected="true"] { background:#3e444c; border-color:#4f565d; color:#f9fafb; }
            .wssh-connect-bar { display:flex; flex-wrap:wrap; gap:8px 10px; align-items:flex-end; margin-bottom:10px; }
            .wssh-connect-bar label { display:block; font-size:11px; margin-bottom:2px; color:var(--wssh-muted); }
            .wssh-key-box { margin:8px 0 10px; padding:10px; border:1px solid var(--wssh-border); border-radius:6px; background:var(--wssh-stripe); }
            .wssh-term-shell { border:1px solid #2b3240; border-radius:8px; overflow:hidden; background:#151921; }
            .wssh-term-shell.is-fullscreen { position:fixed; inset:0; z-index:99999; border:0; border-radius:0; display:flex; flex-direction:column; box-shadow:none; }
            .wssh-term-bar { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:8px; padding:7px 12px; background:#1e2430; border-bottom:1px solid #2b3240; color:#c8d3e3; font-size:12px; }
            .wssh-term-bar-actions { display:flex; flex-wrap:wrap; gap:6px; align-items:center; }
            .wssh-search-bar { display:flex; flex-wrap:wrap; gap:6px; align-items:center; padding:6px 12px; background:#1a202c; border-bottom:1px solid #2b3240; color:#c8d3e3; font-size:12px; }
            .wssh-search-bar[hidden] { display:none!important; }
            .wssh-search-bar input { background:#151921; color:#dce4f0; border:1px solid #3a4457; border-radius:4px; padding:3px 8px; font-size:12px; width:220px; }
            .wssh-toast { font-size:11px; color:#62c462; margin-left:4px; opacity:0; transition:opacity .2s ease; }
            .wssh-toast.is-visible { opacity:1; }
            .wssh-term-viewport { height:520px; padding:8px; }
            .wssh-term-shell.is-connected .wssh-term-viewport { height:575px; }
            .wssh-term-shell.is-fullscreen .wssh-term-viewport { flex:1; height:auto; }
            .wssh-table { width:100%; font-size:12px; border-collapse:separate; border-spacing:0; }
            .wssh-table th { padding:7px 10px; border-bottom:1px solid var(--wssh-border); color:var(--wssh-muted); font-size:11px; text-align:left; }
            .wssh-table td { padding:7px 10px; border:0; }
            .wssh-table tbody tr:nth-child(even) td { background:var(--wssh-stripe); }
            .wssh-table tbody tr:hover td { background:var(--wssh-hover); }
            .wssh-table tbody tr td:first-child { border-radius:5px 0 0 5px; }
            .wssh-table tbody tr td:last-child { border-radius:0 5px 5px 0; }
        </style>

        <div class="panel panel-default wssh-wrap">
            <div class="panel-heading wssh-head">
                <div>
                    <strong>WebSSH Terminal</strong>
                    <small class="text-muted" style="margin-left:6px">{{ $device->hostname }}@if($target) · <code>{{ $target['host'] }}:{{ $target['port'] }}</code>@endif</small>
                </div>
                <div style="display:flex;align-items:center;gap:8px">
                    <span class="wssh-status" data-wssh-status data-state="idle">● Disconnected</span>
                    @if($auditEnabled)
                        <a href="{{ route('webssh.history') }}" class="btn btn-default btn-xs"><i class="fa fa-history"></i> All sessions</a>
                    @endif
                </div>
            </div>
            <div class="panel-body">
                <div class="wssh-tabs" role="tablist">
                    <button type="button" role="tab" aria-selected="true" data-wssh-tab="terminal"><i class="fa fa-terminal"></i> Terminal</button>
                    @if($auditEnabled)
                        <button type="button" role="tab" aria-selected="false" data-wssh-tab="history"><i class="fa fa-history"></i> Session history ({{ count($history) }})</button>
                    @endif
                </div>

                {{-- Terminal pane --}}
                <div data-wssh-pane="terminal">
                    @if($target === null)
                        <div class="alert alert-warning">No resolvable management IP or hostname is configured for this device.</div>
                    @else
                        <form id="wssh-connect-form" autocomplete="off">
                            <div class="wssh-connect-bar">
                                <div>
                                    <label for="wssh-auth-mode">Auth</label>
                                    <select id="wssh-auth-mode" class="form-control input-sm">
                                        <option value="password" selected>Password</option>
                                        <option value="key">SSH Private Key</option>
                                    </select>
                                </div>
                                <div>
                                    <label for="wssh-user">SSH Username</label>
                                    <input id="wssh-user" type="text" class="form-control input-sm" value="{{ $defaultUser }}" placeholder="admin" maxlength="128" required style="width:160px">
                                </div>
                                <div data-wssh-pw-wrap>
                                    <label for="wssh-pass">Password</label>
                                    <input id="wssh-pass" type="password" class="form-control input-sm" placeholder="Session password" autocomplete="current-password" style="width:180px">
                                </div>
                                <div>
                                    <label for="wssh-port">Port</label>
                                    <input id="wssh-port" type="number" class="form-control input-sm" min="1" max="65535" value="{{ $target['port'] }}" style="width:80px">
                                </div>
                                @if($allowLegacy)
                                    <div class="checkbox" style="margin-bottom:5px">
                                        <label style="display:inline;font-size:12px" title="Enable legacy SSH KEX/ciphers for older network switches">
                                            <input id="wssh-legacy" type="checkbox" @checked(!empty($target['legacy']))> Legacy switch crypto
                                        </label>
                                    </div>
                                @endif
                                <div>
                                    <button type="submit" id="wssh-btn-connect" class="btn btn-primary btn-sm"><i class="fa fa-plug"></i> Connect</button>
                                    <button type="button" id="wssh-btn-disconnect" class="btn btn-danger btn-sm" hidden><i class="fa fa-power-off"></i> Disconnect</button>
                                </div>
                            </div>
                            <div class="wssh-key-box" data-wssh-key-wrap hidden>
                                <div class="row">
                                    <div class="col-md-9">
                                        <label for="wssh-key" style="font-size:11px">Private key (PEM / OpenSSH — sent only for this session, never stored)</label>
                                        <textarea id="wssh-key" class="form-control input-sm" rows="4" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea>
                                    </div>
                                    <div class="col-md-3">
                                        <label for="wssh-passphrase" style="font-size:11px">Key passphrase (optional)</label>
                                        <input id="wssh-passphrase" type="password" class="form-control input-sm" placeholder="Passphrase">
                                    </div>
                                </div>
                            </div>
                        </form>

                        <div id="wssh-error" class="alert alert-danger" style="padding:8px 12px;margin-bottom:10px" hidden></div>

                        <div class="wssh-term-shell" id="wssh-shell">
                            <div class="wssh-term-bar">
                                <span>
                                    <i class="fa fa-terminal"></i>
                                    <strong style="margin-left:4px">{{ $device->hostname }}</strong>
                                    <span style="opacity:.65;margin-left:6px">{{ $target['host'] }}</span>
                                    <span class="wssh-toast" id="wssh-toast" aria-live="polite"></span>
                                </span>
                                <div class="wssh-term-bar-actions">
                                    @if(count($snippets) > 0)
                                        <select id="wssh-snippet" class="form-control input-sm" style="height:26px;padding:2px 6px;font-size:11px;width:auto;background:#151921;color:#d6e0f0;border-color:#3a4457" title="Send a quick diagnostic command">
                                            <option value="">Quick commands…</option>
                                            @foreach($snippets as $snip)
                                                <option value="{{ $snip['command'] }}">{{ $snip['label'] }} — {{ $snip['command'] }}</option>
                                            @endforeach
                                        </select>
                                    @endif
                                    <button type="button" class="btn btn-default btn-xs" id="wssh-search-toggle" title="Find in terminal (Ctrl+F)"><i class="fa fa-search"></i></button>
                                    <button type="button" class="btn btn-default btn-xs" id="wssh-copy-toggle" aria-pressed="true" title="Automatically copy highlighted terminal text">Copy-on-select: On</button>
                                    <button type="button" class="btn btn-default btn-xs" id="wssh-paste" title="Paste clipboard into terminal"><i class="fa fa-clipboard"></i> Paste</button>
                                    <button type="button" class="btn btn-default btn-xs" id="wssh-font-dec" title="Decrease font size">A−</button>
                                    <button type="button" class="btn btn-default btn-xs" id="wssh-font-inc" title="Increase font size">A+</button>
                                    <button type="button" class="btn btn-default btn-xs" id="wssh-clear" title="Clear screen">Clear</button>
                                    <button type="button" class="btn btn-default btn-xs" id="wssh-download" title="Download current terminal output"><i class="fa fa-download"></i> Log</button>
                                    <button type="button" class="btn btn-default btn-xs" id="wssh-fullscreen" title="Toggle fullscreen"><i class="fa fa-arrows-alt"></i></button>
                                    <button type="button" class="btn btn-danger btn-xs" id="wssh-bar-disconnect" hidden title="Disconnect SSH session"><i class="fa fa-power-off"></i> Disconnect</button>
                                </div>
                            </div>
                            <div class="wssh-search-bar" id="wssh-search-bar" hidden>
                                <input type="search" id="wssh-search-input" placeholder="Search terminal output…" aria-label="Search terminal output">
                                <button type="button" class="btn btn-default btn-xs" id="wssh-search-prev" title="Previous match">▲ Prev</button>
                                <button type="button" class="btn btn-default btn-xs" id="wssh-search-next" title="Next match">▼ Next</button>
                                <button type="button" class="btn btn-default btn-xs" id="wssh-search-close" title="Close search (Esc)">×</button>
                            </div>
                            <div id="wssh-terminal" class="wssh-term-viewport"></div>
                        </div>
                        <p class="text-muted" style="font-size:11px;margin:8px 0 0">
                            Credentials are sent directly over WSS for this session only and are never saved in LibreNMS. Idle timeout: {{ round(($data['idleTimeout'] ?? 900) / 60) }} min.
                        </p>
                    @endif
                </div>

                {{-- Device session history pane --}}
                @if($auditEnabled)
                <div data-wssh-pane="history" hidden>
                    @if(count($history) === 0)
                        <p class="text-muted">No recorded SSH sessions for this device yet.</p>
                    @else
                        <div class="table-responsive">
                            <table class="wssh-table">
                                <thead>
                                    <tr>
                                        <th>Started (UTC)</th>
                                        <th>LibreNMS user</th>
                                        <th>SSH user</th>
                                        <th>Target</th>
                                        <th>Auth</th>
                                        <th>Duration</th>
                                        <th>Status</th>
                                        <th class="text-right">Transcript</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    @foreach($history as $row)
                                        <tr>
                                            <td class="text-nowrap">{{ isset($row['started_at']) ? str_replace(['T', 'Z'], [' ', ''], substr((string) $row['started_at'], 0, 19)) : '—' }}</td>
                                            <td>{{ $row['user'] ?? '—' }}</td>
                                            <td><code>{{ $row['ssh_user'] ?? '—' }}</code></td>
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
                                    @endforeach
                                </tbody>
                            </table>
                        </div>
                    @endif
                </div>
                @endif
            </div>
        </div>
    </div>
</div>

<script src="{{ route('webssh.asset', ['file' => 'xterm.min.js']) }}"></script>
<script src="{{ route('webssh.asset', ['file' => 'xterm-addon-fit.min.js']) }}"></script>
<script src="{{ route('webssh.asset', ['file' => 'xterm-addon-search.min.js']) }}"></script>
<script>
(function () {
    'use strict';
    const root = document.querySelector('[data-webssh-root]');
    if (!root) return;

    // Sub-tab switching.
    const tabBtns = Array.from(root.querySelectorAll('[data-wssh-tab]'));
    const panes = Array.from(root.querySelectorAll('[data-wssh-pane]'));
    tabBtns.forEach((btn) => {
        btn.addEventListener('click', () => {
            const target = btn.dataset.wsshTab;
            tabBtns.forEach((b) => b.setAttribute('aria-selected', String(b === btn)));
            panes.forEach((p) => { p.hidden = p.dataset.wsshPane !== target; });
            if (target === 'terminal' && fitAddon) {
                setTimeout(() => fitAddon.fit(), 30);
            }
        });
    });

    const termEl = document.getElementById('wssh-terminal');
    const form = document.getElementById('wssh-connect-form');
    if (!termEl || !form || typeof window.Terminal !== 'function') return;

    const ticketUrl = @json(route('device.webssh.ticket', ['device' => $device->device_id]));
    const csrfToken = @json(csrf_token());
    const deviceName = @json((string) $device->hostname);
    const deviceId = @json((int) $device->device_id);
    const statusEl = root.querySelector('[data-wssh-status]');
    const errEl = document.getElementById('wssh-error');
    const btnConnect = document.getElementById('wssh-btn-connect');
    const btnDisconnect = document.getElementById('wssh-btn-disconnect');
    const barDisconnect = document.getElementById('wssh-bar-disconnect');
    const authMode = document.getElementById('wssh-auth-mode');
    const pwWrap = root.querySelector('[data-wssh-pw-wrap]');
    const keyWrap = root.querySelector('[data-wssh-key-wrap]');
    const snippetSelect = document.getElementById('wssh-snippet');
    const shellEl = document.getElementById('wssh-shell');
    const userInput = document.getElementById('wssh-user');
    const toastEl = document.getElementById('wssh-toast');
    const copyToggleBtn = document.getElementById('wssh-copy-toggle');
    const searchBar = document.getElementById('wssh-search-bar');
    const searchInput = document.getElementById('wssh-search-input');

    // Restore non-sensitive UI preferences from localStorage (never passwords/keys).
    let fontSize = 13;
    let copyOnSelect = true;
    try {
        const savedSize = Number(localStorage.getItem('wssh_font_size'));
        if (Number.isInteger(savedSize) && savedSize >= 10 && savedSize <= 22) fontSize = savedSize;
        if (localStorage.getItem('wssh_copy_on_select') === '0') copyOnSelect = false;
        const savedUser = localStorage.getItem('wssh_user_' + deviceId) || localStorage.getItem('wssh_last_user');
        if (savedUser && userInput) userInput.value = savedUser;
    } catch (e) {}

    let toastTimer = null;
    function flashToast(text) {
        if (!toastEl) return;
        toastEl.textContent = text;
        toastEl.classList.add('is-visible');
        if (toastTimer) clearTimeout(toastTimer);
        toastTimer = setTimeout(() => toastEl.classList.remove('is-visible'), 1600);
    }

    function syncCopyToggle() {
        if (!copyToggleBtn) return;
        copyToggleBtn.setAttribute('aria-pressed', String(copyOnSelect));
        copyToggleBtn.textContent = copyOnSelect ? 'Copy-on-select: On' : 'Copy-on-select: Off';
    }
    syncCopyToggle();

    const term = new window.Terminal({
        cursorBlink: true,
        fontSize,
        fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
        theme: {
            background: '#151921',
            foreground: '#dce4f0',
            cursor: '#58a6ff',
            selectionBackground: 'rgba(88, 166, 255, 0.35)',
        },
        scrollback: 5000,
    });
    const FitCtor = window.FitAddon && window.FitAddon.FitAddon ? window.FitAddon.FitAddon : window.FitAddon;
    const fitAddon = typeof FitCtor === 'function' ? new FitCtor() : null;
    if (fitAddon) term.loadAddon(fitAddon);
    const SearchCtor = window.SearchAddon && window.SearchAddon.SearchAddon ? window.SearchAddon.SearchAddon : window.SearchAddon;
    const searchAddon = typeof SearchCtor === 'function' ? new SearchCtor() : null;
    if (searchAddon) term.loadAddon(searchAddon);
    term.open(termEl);
    if (fitAddon) fitAddon.fit();
    term.writeln('\x1b[90mLibreNMS WebSSH ready. Enter credentials above and click Connect.\x1b[0m');

    let ws = null;
    let sessionLog = [];

    function setStatus(state, text) {
        if (!statusEl) return;
        statusEl.dataset.state = state;
        statusEl.textContent = '● ' + text;
        const active = (state === 'connected' || state === 'connecting');
        btnConnect.hidden = active;
        btnDisconnect.hidden = !active;
        if (barDisconnect) barDisconnect.hidden = (state !== 'connected');
        form.hidden = (state === 'connected');
        shellEl.classList.toggle('is-connected', state === 'connected');
        if (fitAddon) setTimeout(() => syncResize(), 30);
    }

    // Warn before accidentally navigating away or closing an active SSH session.
    window.addEventListener('beforeunload', (e) => {
        if (ws && ws.readyState === WebSocket.OPEN) {
            e.preventDefault();
            e.returnValue = '';
        }
    });

    // Copy-on-select helper (since Ctrl+C sends SIGINT to the remote shell).
    term.onSelectionChange(() => {
        if (!copyOnSelect) return;
        const sel = term.getSelection();
        if (sel && navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(sel).then(() => flashToast('Copied')).catch(() => {});
        }
    });
    copyToggleBtn?.addEventListener('click', () => {
        copyOnSelect = !copyOnSelect;
        try { localStorage.setItem('wssh_copy_on_select', copyOnSelect ? '1' : '0'); } catch (e) {}
        syncCopyToggle();
    });
    document.getElementById('wssh-paste')?.addEventListener('click', async () => {
        if (!ws || ws.readyState !== WebSocket.OPEN) return;
        try {
            if (!navigator.clipboard || !navigator.clipboard.readText) {
                flashToast('Use Ctrl+Shift+V to paste');
                return;
            }
            const text = await navigator.clipboard.readText();
            if (text) {
                ws.send(JSON.stringify({ type: 'input', data: text }));
                term.focus();
            }
        } catch (e) {
            flashToast('Clipboard blocked — use Ctrl+Shift+V');
        }
    });

    // In-terminal search bar (Ctrl+F).
    function openSearch() {
        if (!searchBar || !searchInput) return;
        searchBar.hidden = false;
        searchInput.focus();
        searchInput.select();
    }
    function closeSearch() {
        if (!searchBar) return;
        searchBar.hidden = true;
        term.focus();
    }
    document.getElementById('wssh-search-toggle')?.addEventListener('click', () => {
        if (searchBar && !searchBar.hidden) closeSearch(); else openSearch();
    });
    document.getElementById('wssh-search-close')?.addEventListener('click', closeSearch);
    document.getElementById('wssh-search-next')?.addEventListener('click', () => {
        if (searchAddon && searchInput.value) searchAddon.findNext(searchInput.value);
    });
    document.getElementById('wssh-search-prev')?.addEventListener('click', () => {
        if (searchAddon && searchInput.value) searchAddon.findPrevious(searchInput.value);
    });
    searchInput?.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' && searchAddon && searchInput.value) {
            e.preventDefault();
            if (e.shiftKey) searchAddon.findPrevious(searchInput.value);
            else searchAddon.findNext(searchInput.value);
        } else if (e.key === 'Escape') {
            e.preventDefault();
            closeSearch();
        }
    });
    document.addEventListener('keydown', (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'f') {
            const pane = root.querySelector('[data-wssh-pane="terminal"]');
            if (pane && !pane.hidden) {
                e.preventDefault();
                openSearch();
            }
        }
    });

    function showError(msg) {
        if (!errEl) return;
        if (!msg) { errEl.hidden = true; errEl.textContent = ''; return; }
        errEl.textContent = msg;
        errEl.hidden = false;
    }

    function buildWsUrl(wsPath, ticket) {
        if (/^wss?:\/\//i.test(wsPath)) {
            const u = new URL(wsPath);
            u.searchParams.set('ticket', ticket);
            return u.toString();
        }
        const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        const u = new URL(wsPath, proto + '//' + window.location.host);
        u.searchParams.set('ticket', ticket);
        return u.toString();
    }

    authMode.addEventListener('change', () => {
        const isKey = authMode.value === 'key';
        pwWrap.hidden = isKey;
        keyWrap.hidden = !isKey;
    });

    term.onData((data) => {
        if (ws && ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'input', data }));
        }
    });

    function syncResize() {
        if (fitAddon) fitAddon.fit();
        if (ws && ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
        }
    }
    window.addEventListener('resize', syncResize);

    document.getElementById('wssh-font-dec')?.addEventListener('click', () => {
        fontSize = Math.max(10, fontSize - 1);
        term.options.fontSize = fontSize;
        try { localStorage.setItem('wssh_font_size', String(fontSize)); } catch (e) {}
        syncResize();
    });
    document.getElementById('wssh-font-inc')?.addEventListener('click', () => {
        fontSize = Math.min(22, fontSize + 1);
        term.options.fontSize = fontSize;
        try { localStorage.setItem('wssh_font_size', String(fontSize)); } catch (e) {}
        syncResize();
    });
    document.getElementById('wssh-clear')?.addEventListener('click', () => term.clear());
    const fsBtn = document.getElementById('wssh-fullscreen');
    fsBtn?.addEventListener('click', () => {
        const isFs = shellEl.classList.toggle('is-fullscreen');
        document.body.style.overflow = isFs ? 'hidden' : '';
        fsBtn.innerHTML = isFs ? '<i class="fa fa-compress"></i> Exit fullscreen' : '<i class="fa fa-arrows-alt"></i>';
        fsBtn.title = isFs ? 'Exit fullscreen' : 'Toggle fullscreen';
        setTimeout(syncResize, 40);
    });
    document.getElementById('wssh-download')?.addEventListener('click', () => {
        const blob = new Blob([sessionLog.join('')], { type: 'text/plain;charset=utf-8' });
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = deviceName + '-ssh-' + new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-') + '.txt';
        a.click();
        URL.revokeObjectURL(a.href);
    });
    snippetSelect?.addEventListener('change', () => {
        const cmd = snippetSelect.value;
        snippetSelect.value = '';
        if (cmd && ws && ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'input', data: cmd + '\n' }));
            term.focus();
        }
    });

    function doDisconnect() {
        if (ws) { ws.close(); ws = null; }
        setStatus('idle', 'Disconnected');
    }
    btnDisconnect.addEventListener('click', doDisconnect);
    barDisconnect?.addEventListener('click', doDisconnect);

    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        showError('');
        const username = document.getElementById('wssh-user').value.trim();
        try {
            if (username) {
                localStorage.setItem('wssh_user_' + deviceId, username);
                localStorage.setItem('wssh_last_user', username);
            }
        } catch (err) {}
        const isKey = authMode.value === 'key';
        const password = document.getElementById('wssh-pass').value;
        const privateKey = document.getElementById('wssh-key').value.trim();
        const passphrase = document.getElementById('wssh-passphrase').value;
        const port = Number(document.getElementById('wssh-port').value) || 22;
        const legacyEl = document.getElementById('wssh-legacy');
        const legacy = legacyEl ? legacyEl.checked : false;

        if (!username || (!isKey && !password) || (isKey && !privateKey)) {
            showError('Enter an SSH username and password (or private key).');
            return;
        }

        if (ws) { ws.close(); ws = null; }
        setStatus('connecting', 'Connecting…');
        sessionLog = [];

        try {
            const resp = await fetch(ticketUrl, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Accept': 'application/json',
                    'X-CSRF-TOKEN': csrfToken,
                },
                body: JSON.stringify({ port, legacy }),
            });
            const data = await resp.json().catch(() => ({}));
            if (!resp.ok || !data.ticket) {
                throw new Error(data.error || ('Ticket request failed (HTTP ' + resp.status + ')'));
            }

            const wsUrl = buildWsUrl(data.ws_path || @json($wsPath), data.ticket);
            ws = new WebSocket(wsUrl);

            ws.onmessage = (ev) => {
                let msg;
                try { msg = JSON.parse(ev.data); } catch { return; }
                if (msg.type === 'ready') {
                    ws.send(JSON.stringify({
                        type: 'auth',
                        username,
                        password: isKey ? '' : password,
                        privateKey: isKey ? privateKey : '',
                        passphrase: isKey ? passphrase : '',
                        cols: term.cols,
                        rows: term.rows,
                    }));
                    // Clear sensitive fields from DOM after handing off to WSS.
                    document.getElementById('wssh-pass').value = '';
                    document.getElementById('wssh-passphrase').value = '';
                } else if (msg.type === 'connected') {
                    setStatus('connected', 'Connected (' + data.host + ':' + data.port + ')');
                    term.reset();
                    term.focus();
                } else if (msg.type === 'output' && typeof msg.data === 'string') {
                    term.write(msg.data);
                    sessionLog.push(msg.data.replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, ''));
                } else if (msg.type === 'error') {
                    showError(msg.message || 'SSH session error');
                    setStatus('error', 'Error');
                } else if (msg.type === 'closed') {
                    term.writeln('\r\n\x1b[90m[' + (msg.message || 'Session closed') + ']\x1b[0m');
                    setStatus('idle', 'Disconnected');
                }
            };

            ws.onerror = () => {
                showError('WebSocket connection failed. Verify librenms-webssh-proxy and Nginx/Apache proxy config.');
                setStatus('error', 'Connection failed');
            };
            ws.onclose = () => {
                if (statusEl && statusEl.dataset.state !== 'error') {
                    setStatus('idle', 'Disconnected');
                }
                ws = null;
            };
        } catch (err) {
            showError(err.message || 'Unable to start SSH session.');
            setStatus('error', 'Error');
        }
    });
})();
</script>
</x-device.page>
@endsection
