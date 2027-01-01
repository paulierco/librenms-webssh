@extends('layouts.librenmsv1')

@section('content')
@include('webssh::partials.styles')
<div class="container-fluid wssh-wrap wssh-page" style="max-width:1300px" data-webssh-bulk-page>
    @include('webssh::partials.nav', ['active' => 'bulk'])
    <div class="wssh-card">
        <div class="wssh-head">
            <div>
                <h3><i class="fa fa-tasks wssh-head-icon" aria-hidden="true"></i>WebSSH — Bulk Command Runner</h3>
                <div class="wssh-sub">Run one command on up to {{ $maxDevices }} devices</div>
            </div>
        </div>
        <div>
            <form id="wssh-bulk-form" autocomplete="off">
                <div class="row">
                    <div class="col-md-5">
                        <label style="font-size:12px">1. Select devices (max {{ $maxDevices }})</label>
                        <div style="display:flex;gap:6px;margin-bottom:8px;flex-wrap:wrap">
                            @if(count($groups) > 0)
                                <select id="wssh-bulk-group" class="form-control input-sm" style="flex:1;min-width:140px">
                                    <option value="">Select by Device Group…</option>
                                    @foreach($groups as $grp)
                                        <option value="{{ $grp['id'] }}">{{ $grp['name'] }} ({{ count($grp['device_ids']) }})</option>
                                    @endforeach
                                </select>
                            @endif
                            <input id="wssh-bulk-filter" type="search" class="form-control input-sm" placeholder="Filter hostname or OS…" style="flex:1;min-width:140px">
                            <button type="button" id="wssh-bulk-clear-sel" class="btn btn-default btn-xs">Clear</button>
                        </div>
                        <div id="wssh-bulk-devices" class="wssh-list-box">
                            @forelse($devices as $dev)
                                <label class="wssh-bulk-dev-row" data-hostname="{{ strtolower($dev['hostname']) }}" data-os="{{ strtolower($dev['os']) }}" style="display:flex;justify-content:space-between;align-items:center;font-weight:normal;margin:2px 0;cursor:pointer">
                                    <span>
                                        <input type="checkbox" class="wssh-bulk-cb" value="{{ $dev['device_id'] }}">
                                        <strong>{{ $dev['hostname'] }}</strong>
                                    </span>
                                    <small class="text-muted">{{ $dev['os'] ?: 'unknown' }}</small>
                                </label>
                            @empty
                                <span class="text-muted">No accessible devices found.</span>
                            @endforelse
                        </div>
                        <p class="text-muted" style="font-size:11px;margin-top:4px">Selected: <strong id="wssh-bulk-sel-count">0</strong> / {{ $maxDevices }}</p>
                    </div>

                    <div class="col-md-7">
                        <label style="font-size:12px">2. Credentials &amp; Command</label>
                        <div style="display:flex;flex-wrap:wrap;gap:8px;align-items:flex-end;margin-bottom:10px">
                            <div>
                                <label for="wssh-bulk-auth" style="display:block;font-size:11px">Auth</label>
                                <select id="wssh-bulk-auth" class="form-control input-sm">
                                    <option value="password" selected>Password</option>
                                    @if($allowSavedKeys)
                                        <option value="saved_key">Saved SSH Key</option>
                                    @endif
                                    <option value="key">Private Key (paste)</option>
                                </select>
                            </div>
                            <div>
                                <label for="wssh-bulk-user" style="display:block;font-size:11px">SSH Username</label>
                                <input id="wssh-bulk-user" type="text" class="form-control input-sm" value="{{ $defaultUser }}" required style="width:145px">
                            </div>
                            <div data-bulk-pw>
                                <label for="wssh-bulk-pass" style="display:block;font-size:11px">Password</label>
                                <input id="wssh-bulk-pass" type="password" class="form-control input-sm" placeholder="Session password" style="width:165px">
                            </div>
                            @if($allowSavedKeys)
                                <div data-bulk-saved hidden>
                                    <label for="wssh-bulk-saved-key" style="display:block;font-size:11px">Saved key</label>
                                    <select id="wssh-bulk-saved-key" class="form-control input-sm" style="min-width:155px">
                                        <option value="">Select saved key…</option>
                                        @foreach($savedKeys as $sk)
                                            <option value="{{ $sk['id'] }}">{{ $sk['name'] }}</option>
                                        @endforeach
                                    </select>
                                </div>
                            @endif
                            @if(count($jumpHosts) > 0)
                                <div>
                                    <label for="wssh-bulk-jump" style="display:block;font-size:11px">Jump host</label>
                                    <select id="wssh-bulk-jump" class="form-control input-sm" style="max-width:165px">
                                        <option value="">Direct</option>
                                        @foreach($jumpHosts as $jh)
                                            <option value="{{ $jh['id'] }}">{{ $jh['name'] }}</option>
                                        @endforeach
                                    </select>
                                </div>
                            @endif
                        </div>

                        <div data-bulk-key hidden style="margin-bottom:10px">
                            <textarea id="wssh-bulk-privkey" class="form-control input-sm" rows="3" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea>
                        </div>
                        <div data-bulk-passphrase hidden style="margin-bottom:10px">
                            <input id="wssh-bulk-passphrase" type="password" class="form-control input-sm" placeholder="Key passphrase (optional)" style="max-width:240px">
                        </div>

                        <div style="margin-bottom:10px">
                            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px">
                                <label for="wssh-bulk-cmd" style="font-size:11px;margin:0">Command to execute</label>
                            </div>
                            <textarea id="wssh-bulk-cmd" class="form-control input-sm" rows="3" maxlength="1024" placeholder="e.g. show version  or  uname -a" required></textarea>
                            <input id="wssh-bulk-reason" type="text" class="form-control input-sm" maxlength="120" placeholder="Reason / Ticket (required for sensitive groups, e.g. CHG-1234)" style="margin-top:6px;max-width:420px">
                        </div>

                        <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
                            <select id="wssh-bulk-mode" class="form-control input-sm" style="width:auto" title="Execution mode: Auto tries SSH exec and falls back to interactive shell with --More-- auto-advance for switches">
                                <option value="auto" selected>Mode: Auto (exec → shell)</option>
                                <option value="shell">Mode: Interactive shell (switches)</option>
                                <option value="exec">Mode: SSH exec only</option>
                            </select>
                            <label style="font-size:12px;font-weight:normal;margin:0" title="Send OS-specific disable-paging command (terminal length 0, no page, etc.) in shell mode">
                                <input id="wssh-bulk-autopaging" type="checkbox" checked> Auto-disable pagination
                            </label>
                            @if($allowLegacyCrypto)
                                <label style="font-size:12px;font-weight:normal;margin:0">
                                    <input id="wssh-bulk-legacy" type="checkbox" checked> Legacy switch crypto
                                </label>
                            @endif
                            @if(!empty($canTrustHostKey))
                                <label style="font-size:12px;font-weight:normal;margin:0" title="By default, Bulk Runner refuses unknown SSH host keys before sending credentials. Check only if you explicitly want to trust first-contact host keys.">
                                    <input id="wssh-bulk-allow-tofu" type="checkbox"> Trust unknown host keys (TOFU)
                                </label>
                            @endif
                            <button type="submit" id="wssh-bulk-run-btn" class="btn btn-primary btn-sm"><i class="fa fa-play"></i> Run on selected devices</button>
                            <button type="button" id="wssh-bulk-cancel-btn" class="btn btn-danger btn-sm" hidden><i class="fa fa-stop"></i> Cancel</button>
                            <button type="button" id="wssh-bulk-export" class="btn btn-default btn-sm" hidden><i class="fa fa-download"></i> Export results (.txt)</button>
                            <span id="wssh-bulk-status" class="text-muted" style="font-size:12px"></span>
                        </div>
                    </div>
                </div>
            </form>

            <div id="wssh-bulk-error" class="alert alert-danger" style="margin-top:12px;padding:8px 12px" hidden></div>
            <div id="wssh-bulk-retry-panel" class="wssh-bulk-retry-panel" hidden></div>
            <div id="wssh-bulk-results" style="margin-top:16px"></div>
        </div>
    </div>
</div>

<script src="{{ route('webssh.asset', ['file' => 'webssh-common.js', 'v' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion()]) }}"></script>
<script src="{{ route('webssh.asset', ['file' => 'webssh-bulk-ui.js', 'v' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion()]) }}"></script>
<script>
(function () {
    'use strict';
    const root = document.querySelector('[data-webssh-bulk-page]');
    if (!root) return;

    const jobsStartUrl = @json(route('webssh.bulk.jobs.start'));
    const jobsBaseUrl = @json(url('/plugin/webssh/bulk/jobs'));
    const searchDevicesUrl = @json(route('webssh.devices.search'));
    const groupBaseUrl = @json(url('/plugin/webssh/workspace/group'));
    const csrfToken = @json(csrf_token());
    const groups = @json($groups);
    const maxDevices = @json($maxDevices);

    const authSel = document.getElementById('wssh-bulk-auth');
    const pwWrap = root.querySelector('[data-bulk-pw]');
    const savedWrap = root.querySelector('[data-bulk-saved]');
    const keyWrap = root.querySelector('[data-bulk-key]');
    const passWrap = root.querySelector('[data-bulk-passphrase]');
    const selCountEl = document.getElementById('wssh-bulk-sel-count');
    const resultsEl = document.getElementById('wssh-bulk-results');
    const exportBtn = document.getElementById('wssh-bulk-export');
    const errEl = document.getElementById('wssh-bulk-error');
    const statusEl = document.getElementById('wssh-bulk-status');
    let lastResults = [];

    const WSSH = window.WebSshCommon;
    const esc = WSSH.escHtml;
    let jobActive = false;
    function selectedCount() {
        return root.querySelectorAll('.wssh-bulk-cb:checked').length;
    }
    function syncRunButton() {
        const runBtn = document.getElementById('wssh-bulk-run-btn');
        if (runBtn) runBtn.disabled = jobActive || selectedCount() > maxDevices;
    }
    function renderSkipped(skipped) {
        if (!resultsEl || !Array.isArray(skipped) || skipped.length === 0) return;
        const skipBox = document.createElement('div');
        skipBox.className = 'alert alert-warning';
        skipBox.style.marginBottom = '10px';
        const items = skipped.map((sk) => {
            const who = sk.hostname ? esc(sk.hostname) + ' (#' + Number(sk.device_id) + ')' : 'Device #' + Number(sk.device_id);
            return who + ': ' + esc(sk.reason || 'skipped');
        });
        skipBox.innerHTML = '<strong>Skipped ' + skipped.length + ' device(s):</strong> ' + items.join(', ');
        resultsEl.appendChild(skipBox);
    }
    function updateCount() {
        const count = selectedCount();
        if (selCountEl) selCountEl.textContent = String(count);
        syncRunButton();
        if (errEl) {
            if (count > maxDevices) {
                errEl.textContent = 'You selected ' + count + ' devices. The limit is ' + maxDevices + '.';
                errEl.hidden = false;
            } else if (errEl.textContent.startsWith('You selected ') && errEl.textContent.includes('The limit is ')) {
                errEl.hidden = true;
                errEl.textContent = '';
            }
        }
    }

    authSel?.addEventListener('change', () => {
        const m = authSel.value;
        if (pwWrap) pwWrap.hidden = m !== 'password';
        if (savedWrap) savedWrap.hidden = m !== 'saved_key';
        if (keyWrap) keyWrap.hidden = m !== 'key';
        if (passWrap) passWrap.hidden = m !== 'key' && m !== 'saved_key';
    });

    document.getElementById('wssh-bulk-devices')?.addEventListener('change', updateCount);
    document.getElementById('wssh-bulk-clear-sel')?.addEventListener('click', () => {
        root.querySelectorAll('.wssh-bulk-cb').forEach((cb) => { cb.checked = false; });
        updateCount();
    });
    function ensureDeviceCheckbox(dev) {
        const box = document.getElementById('wssh-bulk-devices');
        if (!box) return null;
        const existing = box.querySelector('.wssh-bulk-cb[value="' + Number(dev.device_id) + '"]');
        if (existing) return existing;
        const lbl = document.createElement('label');
        lbl.className = 'wssh-bulk-dev-row';
        lbl.dataset.hostname = String(dev.hostname || '').toLowerCase();
        lbl.dataset.os = String(dev.os || '').toLowerCase();
        lbl.style.cssText = 'display:flex;justify-content:space-between;align-items:center;font-weight:normal;margin:2px 0;cursor:pointer';
        lbl.innerHTML = `<span><input type="checkbox" class="wssh-bulk-cb" value="${Number(dev.device_id)}"> <strong>${esc(dev.hostname)}</strong></span><small class="text-muted">${esc(dev.os || 'unknown')}</small>`;
        box.appendChild(lbl);
        return lbl.querySelector('.wssh-bulk-cb');
    }

    document.getElementById('wssh-bulk-group')?.addEventListener('change', async (e) => {
        const gid = Number(e.target.value);
        e.target.value = '';
        if (!gid) return;
        let selected = root.querySelectorAll('.wssh-bulk-cb:checked').length;
        try {
            const resp = await fetch(groupBaseUrl + '/' + encodeURIComponent(gid), { headers: { 'Accept': 'application/json' } });
            if (resp.ok) {
                const data = await resp.json();
                const list = data.devices || [];
                let added = 0;
                for (const dev of list) {
                    if (selected >= maxDevices) break;
                    const cb = ensureDeviceCheckbox(dev);
                    if (cb && !cb.checked) {
                        cb.checked = true;
                        selected += 1;
                        added += 1;
                    }
                }
                updateCount();
                const totalInGroup = Number(data.total ?? list.length);
                if (statusEl && totalInGroup > maxDevices) {
                    statusEl.textContent = 'Selected ' + Math.min(added, maxDevices) + ' of ' + totalInGroup + ' devices in this group.';
                }
                return;
            }
        } catch {}
        const grp = groups.find((g) => g.id === gid);
        if (!grp) return;
        const set = new Set(grp.device_ids);
        root.querySelectorAll('.wssh-bulk-cb').forEach((cb) => {
            if (set.has(Number(cb.value)) && !cb.checked && selected < maxDevices) {
                cb.checked = true;
                selected += 1;
            }
        });
        updateCount();
    });
    let bulkSearchTimer = null;
    document.getElementById('wssh-bulk-filter')?.addEventListener('input', (e) => {
        const q = e.target.value.trim().toLowerCase();
        root.querySelectorAll('.wssh-bulk-dev-row').forEach((row) => {
            const match = !q || row.dataset.hostname.includes(q) || row.dataset.os.includes(q);
            row.style.display = match ? 'flex' : 'none';
        });
        if (bulkSearchTimer) clearTimeout(bulkSearchTimer);
        if (q.length >= 2) {
            bulkSearchTimer = setTimeout(async () => {
                try {
                    const resp = await fetch(searchDevicesUrl + '?q=' + encodeURIComponent(q), { headers: { 'Accept': 'application/json' } });
                    if (!resp.ok) return;
                    const data = await resp.json();
                    const box = document.getElementById('wssh-bulk-devices');
                    if (!box) return;
                    (data.devices || []).forEach((dev) => {
                        if (box.querySelector('.wssh-bulk-cb[value="' + dev.device_id + '"]')) return;
                        const lbl = document.createElement('label');
                        lbl.className = 'wssh-bulk-dev-row';
                        lbl.dataset.hostname = String(dev.hostname || '').toLowerCase();
                        lbl.dataset.os = String(dev.os || '').toLowerCase();
                        lbl.style.cssText = 'display:flex;justify-content:space-between;align-items:center;font-weight:normal;margin:2px 0;cursor:pointer';
                        lbl.innerHTML = `<span><input type="checkbox" class="wssh-bulk-cb" value="${Number(dev.device_id)}"> <strong>${esc(dev.hostname)}</strong></span><small class="text-muted">${esc(dev.os || 'unknown')}</small>`;
                        box.appendChild(lbl);
                    });
                } catch {}
            }, 220);
        }
    });

    const cancelBtn = document.getElementById('wssh-bulk-cancel-btn');
    const retryPanelEl = document.getElementById('wssh-bulk-retry-panel');
    const BulkUI = window.WebSshBulkUI;
    let activeJobId = null;
    let pollTimer = null;
    let lastCommandText = '';
    let lastReasonText = '';
    let lastUsernameText = '';
    let lastJumpId = '';
    let lastLegacy = false;
    let lastAllowTofu = false;
    let lastExecMode = 'auto';
    let lastAutoPaging = true;
    let lastAuthMode = 'password';
    let lastSavedKeyId = '';
    let lastSavedKeyName = '';
    let lastUsedPassphrase = false;
    let currentAttempt = 0;
    let resultsByDevice = new Map();
    let attemptLog = [];
    let activeGroupKey = '';
    let activeDeviceId = null;
    let showExactOutput = false;
    let expandedFullIds = new Set();
    let savedSnapIds = new Set();
    let lastResultsSig = '';
    let skippedListCache = [];

    function el(tag, cls, text) {
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    function openRetryPanel(grouped) {
        if (!retryPanelEl) return;
        const canRetry = grouped.retryFailed.length > 0 || grouped.retryUnknown.length > 0;
        if (!canRetry) { retryPanelEl.hidden = true; return; }
        retryPanelEl.textContent = '';
        retryPanelEl.hidden = false;

        const heading = el('div', '', '');
        heading.style.cssText = 'display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px';
        heading.appendChild(el('strong', '', 'Retry devices'));
        const closeB = el('button', 'btn btn-default btn-xs', 'Cancel');
        closeB.type = 'button';
        closeB.addEventListener('click', () => { retryPanelEl.hidden = true; });
        heading.appendChild(closeB);
        retryPanelEl.appendChild(heading);

        const listWrap = el('div', '', '');
        listWrap.style.marginBottom = '10px';
        if (grouped.retryFailed.length > 0) {
            listWrap.appendChild(el('div', '', 'Command not started (selected):'));
            grouped.retryFailed.forEach((r) => {
                const lbl = el('label', '', '');
                lbl.style.cssText = 'display:flex;align-items:center;gap:6px;font-weight:normal;font-size:12px;margin:3px 0;cursor:pointer';
                const cb = document.createElement('input');
                cb.type = 'checkbox';
                cb.checked = true;
                cb.value = String(r.device_id);
                cb.className = 'wssh-retry-cb';
                cb.setAttribute('data-retry-kind', 'not_started');
                lbl.appendChild(cb);
                lbl.appendChild(el('span', '', (r.hostname || r.host) + ' (' + BulkUI.failureCategory(r).label + ')'));
                listWrap.appendChild(lbl);
            });
        }
        if (grouped.retryUnknown.length > 0) {
            const hasSent = grouped.retryUnknown.some((r) => r.command_sent === true);
            const warnText = hasSent
                ? 'The command was sent. It may already have changed something.'
                : 'Result unknown — the command may already have changed something.';
            const warn = el('div', 'alert alert-warning', warnText + ' Select only if you want to run it again.');
            warn.style.cssText = 'padding:6px 10px;font-size:12px;margin:8px 0 4px';
            listWrap.appendChild(warn);
            grouped.retryUnknown.forEach((r) => {
                const lbl = el('label', '', '');
                lbl.style.cssText = 'display:flex;align-items:center;gap:6px;font-weight:normal;font-size:12px;margin:3px 0;cursor:pointer';
                const cb = document.createElement('input');
                cb.type = 'checkbox';
                cb.checked = false;
                cb.value = String(r.device_id);
                cb.className = 'wssh-retry-cb';
                cb.setAttribute('data-retry-kind', r.command_sent === true ? 'sent' : 'unknown');
                lbl.appendChild(cb);
                const reasonLabel = r.truncated
                    ? 'Output cut off'
                    : BulkUI.failureCategory(r).label;
                lbl.appendChild(el('span', '', (r.hostname || r.host) + ' (' + reasonLabel + ') — ' + BulkUI.retryReasonText(r)));
                listWrap.appendChild(lbl);
            });
        }
        retryPanelEl.appendChild(listWrap);

        // Always use the login method of the ORIGINAL run, never whatever is currently selected in the form.
        const mode = lastAuthMode || 'password';
        const credRow = el('div', '', '');
        credRow.style.cssText = 'display:flex;flex-wrap:wrap;gap:8px;align-items:center';
        const uInp = document.createElement('input');
        uInp.type = 'text';
        uInp.className = 'form-control input-sm';
        uInp.style.width = '145px';
        uInp.placeholder = 'SSH username';
        uInp.value = lastUsernameText || (document.getElementById('wssh-bulk-user')?.value || '');
        uInp.id = 'wssh-retry-user';
        credRow.appendChild(uInp);
        let pInp = null;
        let kInp = null;
        let ppInp = null;
        if (mode === 'password') {
            pInp = document.createElement('input');
            pInp.type = 'password';
            pInp.className = 'form-control input-sm';
            pInp.style.width = '170px';
            pInp.placeholder = 'Enter password again';
            pInp.autocomplete = 'current-password';
            pInp.id = 'wssh-retry-pass';
            credRow.appendChild(pInp);
        } else if (mode === 'key') {
            kInp = document.createElement('textarea');
            kInp.className = 'form-control input-sm';
            kInp.rows = 3;
            kInp.style.cssText = 'width:100%;max-width:460px';
            kInp.placeholder = 'Paste private key again (-----BEGIN OPENSSH PRIVATE KEY-----)';
            kInp.id = 'wssh-retry-privkey';
            retryPanelEl.appendChild(kInp);
            ppInp = document.createElement('input');
            ppInp.type = 'password';
            ppInp.className = 'form-control input-sm';
            ppInp.style.width = '200px';
            ppInp.placeholder = lastUsedPassphrase ? 'Enter key passphrase again' : 'Key passphrase (optional)';
            ppInp.id = 'wssh-retry-passphrase';
            credRow.appendChild(ppInp);
        } else if (mode === 'saved_key') {
            credRow.appendChild(el('span', 'text-muted', 'Saved key: ' + (lastSavedKeyName || lastSavedKeyId)));
            ppInp = document.createElement('input');
            ppInp.type = 'password';
            ppInp.className = 'form-control input-sm';
            ppInp.style.width = '210px';
            ppInp.placeholder = lastUsedPassphrase ? 'Enter key passphrase again' : 'Key passphrase (optional)';
            ppInp.id = 'wssh-retry-passphrase';
            credRow.appendChild(ppInp);
        }
        const goBtn = el('button', 'btn btn-primary btn-sm', 'Run retry');
        goBtn.type = 'button';
        goBtn.id = 'wssh-retry-run-btn';
        goBtn.addEventListener('click', () => {
            const ids = Array.from(retryPanelEl.querySelectorAll('.wssh-retry-cb:checked')).map((c) => Number(c.value));
            if (!ids.length) return;
            if (pInp && !pInp.value) { pInp.focus(); return; }
            if (kInp && !kInp.value.trim()) { kInp.focus(); return; }
            if (ppInp && lastUsedPassphrase && !ppInp.value) { ppInp.focus(); return; }
            if (WSSH.DANGER_RE.test(lastCommandText) && !window.confirm('WARNING: This command looks destructive and will run on ' + ids.length + ' device(s):\n\n' + lastCommandText + '\n\nContinue?')) {
                return;
            }
            const passVal = pInp ? pInp.value : '';
            const keyVal = kInp ? kInp.value.trim() : '';
            const ppVal = ppInp ? ppInp.value : '';
            if (pInp) pInp.value = '';
            if (kInp) kInp.value = '';
            if (ppInp) ppInp.value = '';
            retryPanelEl.hidden = true;
            startBulkJob({
                isRetry: true,
                deviceIds: ids,
                command: lastCommandText,
                reason: lastReasonText,
                username: uInp.value.trim(),
                authMode: mode,
                password: passVal,
                savedKeyId: mode === 'saved_key' ? lastSavedKeyId : '',
                savedKeyName: mode === 'saved_key' ? lastSavedKeyName : '',
                privateKey: keyVal,
                passphrase: ppVal,
                jumpId: lastJumpId,
                legacy: lastLegacy,
                allowTofu: lastAllowTofu,
                execMode: lastExecMode,
                autoPaging: lastAutoPaging,
            });
        });
        credRow.appendChild(goBtn);
        retryPanelEl.appendChild(credRow);
        if (pInp) pInp.focus();
        else if (kInp) kInp.focus();
        else if (ppInp) ppInp.focus();
    }

    function renderResults(results) {
        if (!resultsEl) return;
        const grouped = BulkUI.groupResults(results);
        const sig = JSON.stringify([
            activeJobId,
            currentAttempt,
            activeGroupKey,
            activeDeviceId,
            showExactOutput,
            Array.from(expandedFullIds),
            Array.from(savedSnapIds),
            results.map((r) => [r.device_id, r.attempt || 1, r.job_id || '', r.ok, r.status, r.command_sent, r.truncated, r.duration_ms, (r.stdout || '').length, (r.stderr || '').length]),
        ]);
        if (sig === lastResultsSig) return;
        lastResultsSig = sig;

        resultsEl.textContent = '';
        if (skippedListCache.length > 0) {
            renderSkipped(skippedListCache);
        }
        if (results.length === 0) return;

        if (!grouped.groups.some((g) => g.key === activeGroupKey)) {
            activeGroupKey = grouped.groups[0].key;
        }
        const activeGroup = grouped.groups.find((g) => g.key === activeGroupKey) || grouped.groups[0];
        if (!activeGroup.items.some((it) => Number(it.device_id) === Number(activeDeviceId))) {
            activeDeviceId = activeGroup.items[0].device_id;
        }
        const activeItem = activeGroup.items.find((it) => Number(it.device_id) === Number(activeDeviceId)) || activeGroup.items[0];
        const maxAttempt = results.reduce((m, r) => Math.max(m, Number(r.attempt || 1)), 1);

        // Header bar: command + counts + Retry + Export + New command
        const headRow = el('div', 'wssh-head', '');
        headRow.style.marginBottom = '6px';
        const leftHead = el('div', '', '');
        const cmdTitle = el('h4', '', lastCommandText || 'Bulk command results');
        cmdTitle.style.cssText = 'margin:0;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:15px;font-weight:700;word-break:break-word';
        leftHead.appendChild(cmdTitle);
        const subParts = ['Ran on ' + grouped.counts.total + ' device(s)'];
        if (lastUsernameText) subParts[0] += ' as ' + lastUsernameText;
        if (maxAttempt > 1) subParts.push(maxAttempt + ' attempts');
        if (lastReasonText) subParts.push(lastReasonText);
        leftHead.appendChild(el('div', 'wssh-sub', subParts.join(', ')));
        headRow.appendChild(leftHead);

        const acts = el('div', 'wssh-head-actions', '');
        const expClone = el('button', 'btn btn-default btn-sm', 'Export');
        expClone.type = 'button';
        expClone.addEventListener('click', () => exportBtn?.click());
        acts.appendChild(expClone);
        const retryCount = grouped.retryFailed.length + grouped.retryUnknown.length;
        if (retryCount > 0 && !jobActive) {
            const retryLabel = grouped.retryFailed.length > 0
                ? ('Retry ' + grouped.retryFailed.length + ' not started')
                : 'Retry (0 not started)';
            const retryBtn = el('button', 'btn btn-default btn-sm', retryLabel);
            retryBtn.type = 'button';
            retryBtn.id = 'wssh-bulk-retry-btn';
            retryBtn.addEventListener('click', () => openRetryPanel(grouped));
            acts.appendChild(retryBtn);
        }
        const newCmdBtn = el('button', 'btn btn-primary btn-sm', 'New command');
        newCmdBtn.type = 'button';
        newCmdBtn.addEventListener('click', () => {
            document.getElementById('wssh-bulk-cmd')?.focus();
            document.getElementById('wssh-bulk-form')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
        });
        acts.appendChild(newCmdBtn);
        headRow.appendChild(acts);
        resultsEl.appendChild(headRow);

        // Proportional summary bar
        const total = Math.max(1, grouped.counts.total);
        const bar = el('div', 'wssh-bulk-summary-bar', '');
        if (grouped.counts.same > 0) {
            const sSeg = el('div', 'wssh-bulk-seg-same', '');
            sSeg.style.width = ((grouped.counts.same / total) * 100) + '%';
            bar.appendChild(sSeg);
        }
        if (grouped.counts.different > 0) {
            const dSeg = el('div', 'wssh-bulk-seg-diff', '');
            dSeg.style.width = ((grouped.counts.different / total) * 100) + '%';
            bar.appendChild(dSeg);
        }
        if (grouped.counts.failed > 0) {
            const fSeg = el('div', 'wssh-bulk-seg-fail', '');
            fSeg.style.width = ((grouped.counts.failed / total) * 100) + '%';
            bar.appendChild(fSeg);
        }
        resultsEl.appendChild(bar);

        const counts = el('div', 'wssh-bulk-counts', '');
        const c1 = el('span', '', '');
        c1.appendChild(el('strong', '', String(grouped.counts.same)));
        c1.append(' gave the same answer');
        counts.appendChild(c1);
        const c2 = el('span', '', '');
        c2.appendChild(el('strong', '', String(grouped.counts.different)));
        c2.append(' gave a different answer');
        counts.appendChild(c2);
        const c3 = el('span', '', '');
        c3.appendChild(el('strong', '', String(grouped.counts.failed)));
        c3.append(' failed');
        counts.appendChild(c3);
        if (grouped.counts.truncated > 0) {
            const c4 = el('span', 'text-warning', '');
            c4.appendChild(el('strong', '', String(grouped.counts.truncated)));
            c4.append(' cut off');
            counts.appendChild(c4);
        }
        resultsEl.appendChild(counts);

        // Two-column layout: group list | dark output/diff panel
        const grid = el('div', 'wssh-bulk-grid', '');
        const groupList = el('div', 'wssh-bulk-groups', '');
        grouped.groups.forEach((g) => {
            const btn = el('button', 'wssh-bulk-group-btn' + (g.key === activeGroup.key ? ' is-active' : ''), '');
            btn.type = 'button';
            btn.setAttribute('data-bulk-group', g.key);
            const tCls = 'wssh-bulk-group-title' + (g.kind === 'fail' ? ' is-err' : (g.kind === 'truncated' || g.kind === 'unknown' ? ' is-warn' : ''));
            const title = el('div', tCls, g.label + ', ' + g.items.length + (g.items.length === 1 ? ' device' : ' devices'));
            btn.appendChild(title);
            btn.appendChild(el('div', 'wssh-bulk-group-hosts', BulkUI.compactHostList(g.items)));
            btn.addEventListener('click', () => {
                activeGroupKey = g.key;
                activeDeviceId = g.items[0].device_id;
                renderResults(lastResults);
            });
            groupList.appendChild(btn);
        });
        grid.appendChild(groupList);

        // Right detail panel
        const detail = el('div', 'wssh-bulk-detail', '');
        detail.setAttribute('data-bulk-dev', String(activeItem.device_id));
        const dHead = el('div', 'wssh-bulk-detail-head', '');
        const dTitleWrap = el('span', '', '');
        dTitleWrap.appendChild(el('strong', '', activeItem.hostname || activeItem.host));
        if (maxAttempt > 1) {
            const attBadge = el('span', 'label label-default', 'Attempt ' + Number(activeItem.attempt || 1));
            attBadge.style.marginLeft = '6px';
            dTitleWrap.appendChild(attBadge);
        }
        if (activeGroup.kind === 'diff') {
            dTitleWrap.append(' compared with the ' + activeGroup.baselineCount + ' matching device' + (activeGroup.baselineCount === 1 ? '' : 's'));
        } else if (activeItem.host) {
            dTitleWrap.append(' · ' + activeItem.host + ' · ' + activeItem.duration_ms + ' ms');
        }
        dHead.appendChild(dTitleWrap);

        const dBtns = el('div', '', '');
        dBtns.style.cssText = 'display:flex;gap:6px;flex-wrap:wrap;align-items:center';
        const exactBtn = el('button', 'btn btn-default btn-xs', showExactOutput ? 'Show grouped / diff' : 'Show exact output');
        exactBtn.type = 'button';
        exactBtn.id = 'wssh-bulk-exact-toggle';
        exactBtn.addEventListener('click', () => {
            showExactOutput = !showExactOutput;
            renderResults(lastResults);
        });
        dBtns.appendChild(exactBtn);
        const itemJobId = activeItem.job_id || activeJobId;
        const snapKey = itemJobId + ':' + Number(activeItem.device_id);
        if (itemJobId && activeItem.ok && activeItem.stdout) {
            const snapBtn = el('button', 'btn btn-default btn-xs', savedSnapIds.has(snapKey) ? '✓ Saved' : 'Save snapshot');
            snapBtn.type = 'button';
            snapBtn.setAttribute('data-bulk-snap', String(activeItem.device_id));
            snapBtn.setAttribute('data-bulk-job', String(itemJobId));
            if (savedSnapIds.has(snapKey)) snapBtn.disabled = true;
            dBtns.appendChild(snapBtn);
        }
        dHead.appendChild(dBtns);
        detail.appendChild(dHead);

        if (activeGroup.items.length > 1) {
            const pills = el('div', 'wssh-bulk-dev-pills', '');
            activeGroup.items.forEach((it) => {
                const pillLabel = (it.hostname || it.host) + (maxAttempt > 1 ? (' (Attempt ' + Number(it.attempt || 1) + ')') : '');
                const pill = el('button', 'wssh-bulk-dev-pill' + (Number(it.device_id) === Number(activeItem.device_id) ? ' is-active' : ''), pillLabel);
                pill.type = 'button';
                pill.addEventListener('click', () => {
                    activeDeviceId = it.device_id;
                    renderResults(lastResults);
                });
                pills.appendChild(pill);
            });
            detail.appendChild(pills);
        }

        const rawOut = (activeItem.stdout || '') + (activeItem.stderr ? '\n[stderr]\n' + activeItem.stderr : '');
        const pre = el('pre', 'wssh-bulk-pre', '');
        let footNote = '';
        if (activeItem.truncated) {
            footNote = 'Output was cut off by the size limit; this device is kept separate from complete answers.';
        } else if (activeGroup.kind === 'unknown' || (!activeItem.ok && activeItem.command_sent !== false)) {
            footNote = BulkUI.retryReasonText(activeItem);
        }

        if (activeGroup.kind === 'diff' && !showExactOutput) {
            const devNorm = BulkUI.normalizeForCompare(rawOut, activeItem.exec_mode, activeItem.detected_prompt);
            const diff = BulkUI.computeBoundedDiff(grouped.baselineNorm, devNorm);
            const frag = document.createDocumentFragment();
            if (diff.diffAfterLine && diff.afterLineContext) {
                const note = el('div', 'wssh-diff-line wssh-diff-add', 'The first difference is after line ' + (diff.diffAfterLine - 1) + '.\n\n');
                frag.appendChild(note);
                const ctx = diff.afterLineContext;
                const before = ctx.beforeCount || 0;
                for (let b = 0; b < before; b++) {
                    const lineNum = ctx.startLine + b;
                    const sp = document.createElement('span');
                    sp.className = 'wssh-diff-line';
                    sp.textContent = '  ' + lineNum + ': ' + ctx.baseLines[b] + '\n';
                    frag.appendChild(sp);
                }
                if (ctx.aAtDiff !== null) {
                    const spD = document.createElement('span');
                    spD.className = 'wssh-diff-line wssh-diff-del';
                    spD.textContent = '- ' + ctx.line + ': ' + ctx.aAtDiff + '\n';
                    frag.appendChild(spD);
                }
                if (ctx.bAtDiff !== null) {
                    const spA = document.createElement('span');
                    spA.className = 'wssh-diff-line wssh-diff-add';
                    spA.textContent = '+ ' + ctx.line + ': ' + ctx.bAtDiff + '\n';
                    frag.appendChild(spA);
                }
                for (let after = before + 1; after < ctx.devLines.length; after++) {
                    const lineNum = ctx.startLine + after;
                    const sp = document.createElement('span');
                    sp.className = 'wssh-diff-line';
                    sp.textContent = '  ' + lineNum + ': ' + ctx.devLines[after] + '\n';
                    frag.appendChild(sp);
                }
                pre.appendChild(frag);
                footNote = 'The first difference is after line ' + (diff.diffAfterLine - 1) + '. Click "Show exact output" for full text.';
            } else {
                diff.ops.forEach((op) => {
                    const sp = document.createElement('span');
                    sp.className = 'wssh-diff-line' + (op.type === 'del' ? ' wssh-diff-del' : (op.type === 'add' ? ' wssh-diff-add' : ''));
                    sp.textContent = (op.type === 'del' ? '- ' : (op.type === 'add' ? '+ ' : '  ')) + op.line + '\n';
                    frag.appendChild(sp);
                });
                pre.appendChild(frag);
                footNote = 'Red lines are what the other ' + activeGroup.baselineCount + ' device(s) show. Blue lines are what this device shows.';
                if (diff.capped) footNote += ' Diff capped to first 2,000 lines / 256 KB — click "Show exact output" for full text.';
            }
        } else {
            const textToShow = showExactOutput ? (rawOut || '(no output)') : (BulkUI.normalizeForCompare(rawOut, activeItem.exec_mode, activeItem.detected_prompt) || '(no output)');
            const devIdNum = Number(activeItem.device_id);
            if (!expandedFullIds.has(devIdNum) && textToShow.length > BulkUI.MAX_PREVIEW_BYTES) {
                pre.textContent = textToShow.slice(0, BulkUI.MAX_PREVIEW_BYTES) + '\n… (preview capped at 256 KB of ' + (textToShow.length / 1048576).toFixed(1) + ' MB)';
                const moreBtn = el('button', 'btn btn-default btn-xs', 'Show full output (' + (textToShow.length / 1048576).toFixed(1) + ' MB)');
                moreBtn.type = 'button';
                moreBtn.style.margin = '0 14px 10px';
                moreBtn.addEventListener('click', () => {
                    expandedFullIds.add(devIdNum);
                    renderResults(lastResults);
                });
                detail.appendChild(pre);
                detail.appendChild(moreBtn);
            } else {
                pre.textContent = textToShow;
                detail.appendChild(pre);
            }
        }
        if (!pre.parentElement) detail.appendChild(pre);
        if (footNote) {
            detail.appendChild(el('div', 'wssh-bulk-detail-foot', footNote));
        }

        grid.appendChild(detail);
        resultsEl.appendChild(grid);
    }

    resultsEl?.addEventListener('click', async (e) => {
        const snapBtn = e.target.closest ? e.target.closest('[data-bulk-snap]') : null;
        if (!snapBtn) return;
        const jobId = snapBtn.dataset.bulkJob || activeJobId;
        if (!jobId) return;
        e.preventDefault();
        e.stopPropagation();
        const devId = Number(snapBtn.dataset.bulkSnap);
        const snapKey = jobId + ':' + devId;
        snapBtn.disabled = true;
        try {
            const resp = await fetch(jobsBaseUrl + '/' + encodeURIComponent(jobId) + '/snapshot', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
                body: JSON.stringify({ device_id: devId, tag: 'baseline' }),
            });
            if (resp.ok) {
                savedSnapIds.add(snapKey);
                snapBtn.textContent = '✓ Saved';
            } else {
                snapBtn.textContent = 'Error';
            }
        } catch (_) {
            snapBtn.textContent = 'Error';
        }
    });

    cancelBtn?.addEventListener('click', async () => {
        if (!activeJobId) return;
        cancelBtn.disabled = true;
        try {
            const resp = await fetch(jobsBaseUrl + '/' + encodeURIComponent(activeJobId) + '/cancel', {
                method: 'POST',
                headers: { 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
            });
            const body = await resp.json().catch(() => ({}));
            if (statusEl) {
                statusEl.textContent = body.message || 'Cancelled. Commands that had already started may still finish.';
            }
        } catch (_) {}
    });

    async function startBulkJob(opts) {
        if (errEl) { errEl.hidden = true; errEl.textContent = ''; }
        if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; }
        activeJobId = null;
        const isRetry = Boolean(opts.isRetry);
        const mode = isRetry ? (opts.authMode || lastAuthMode || 'password') : (authSel?.value || 'password');
        const savedKeySel = document.getElementById('wssh-bulk-saved-key');
        const savedKeyId = isRetry
            ? (opts.savedKeyId || '')
            : (mode === 'saved_key' ? (savedKeySel?.value || '') : '');
        const savedKeyName = isRetry
            ? (opts.savedKeyName || '')
            : (mode === 'saved_key' && savedKeySel && savedKeySel.selectedIndex >= 0
                ? (savedKeySel.options[savedKeySel.selectedIndex]?.text || '')
                : '');
        const privateKeyVal = isRetry
            ? (opts.privateKey || '')
            : (mode === 'key' ? (document.getElementById('wssh-bulk-privkey')?.value || '').trim() : '');
        const passphraseVal = isRetry
            ? (opts.passphrase || '')
            : ((mode === 'key' || mode === 'saved_key') ? (document.getElementById('wssh-bulk-passphrase')?.value || '') : '');

        lastCommandText = opts.command;
        lastReasonText = opts.reason;
        lastUsernameText = opts.username;
        lastJumpId = opts.jumpId;
        lastLegacy = opts.legacy;
        lastAllowTofu = opts.allowTofu;
        lastExecMode = opts.execMode;
        lastAutoPaging = opts.autoPaging;
        if (!isRetry) {
            lastAuthMode = mode;
            lastSavedKeyId = savedKeyId;
            lastSavedKeyName = savedKeyName;
            lastUsedPassphrase = Boolean(passphraseVal);
            currentAttempt = 1;
            resultsByDevice = new Map();
            attemptLog = [];
            savedSnapIds = new Set();
            skippedListCache = [];
            if (resultsEl) resultsEl.textContent = '';
            if (exportBtn) exportBtn.hidden = true;
        } else {
            currentAttempt += 1;
            if (passphraseVal) lastUsedPassphrase = true;
        }
        activeGroupKey = '';
        activeDeviceId = null;
        showExactOutput = false;
        expandedFullIds = new Set();
        lastResultsSig = '';
        const attemptNum = currentAttempt;

        jobActive = true;
        syncRunButton();
        if (cancelBtn) { cancelBtn.hidden = true; cancelBtn.disabled = false; }
        if (retryPanelEl) retryPanelEl.hidden = true;
        if (statusEl) statusEl.textContent = (isRetry ? ('Retrying (attempt ' + attemptNum + ') ') : 'Starting background job for ') + opts.deviceIds.length + ' device(s)…';

        try {
            const resp = await fetch(jobsStartUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
                body: JSON.stringify({
                    device_ids: opts.deviceIds,
                    command: opts.command,
                    reason: opts.reason,
                    username: opts.username,
                    password: mode === 'password' ? opts.password : '',
                    saved_key_id: mode === 'saved_key' ? savedKeyId : '',
                    private_key: mode === 'key' ? privateKeyVal : '',
                    passphrase: (mode === 'key' || mode === 'saved_key') ? passphraseVal : '',
                    jump_id: opts.jumpId,
                    legacy: opts.legacy,
                    allow_tofu: opts.allowTofu,
                    exec_mode: opts.execMode,
                    auto_disable_paging: opts.autoPaging,
                }),
            });
            const started = await resp.json();
            if (!resp.ok || !started.job_id) {
                if (!isRetry) {
                    skippedListCache = Array.isArray(started.skipped) ? started.skipped : [];
                    renderSkipped(skippedListCache);
                }
                throw new Error(started.error || 'Failed to start bulk job');
            }
            const myJobId = started.job_id;
            activeJobId = myJobId;
            if (!isRetry) {
                skippedListCache = Array.isArray(started.skipped) ? started.skipped : [];
                renderSkipped(skippedListCache);
            }
            if (cancelBtn) cancelBtn.hidden = false;

            const mergeAttemptResults = (rawRows) => {
                const tagged = (Array.isArray(rawRows) ? rawRows : []).map((r) => ({
                    ...r,
                    attempt: attemptNum,
                    job_id: myJobId,
                }));
                tagged.forEach((r) => {
                    resultsByDevice.set(Number(r.device_id), r);
                });
                let logEntry = attemptLog.find((a) => a.job_id === myJobId);
                if (!logEntry) {
                    logEntry = { attempt: attemptNum, job_id: myJobId, results: [] };
                    attemptLog.push(logEntry);
                }
                logEntry.results = tagged;
                lastResults = Array.from(resultsByDevice.values());
                return tagged;
            };

            let retryDelay = 1000;
            const scheduleNext = (delay) => {
                if (myJobId !== activeJobId) return;
                pollTimer = setTimeout(pollOnce, delay);
            };
            const pollOnce = async () => {
                if (myJobId !== activeJobId) return;
                try {
                    const pr = await fetch(jobsBaseUrl + '/' + encodeURIComponent(myJobId), { headers: { 'Accept': 'application/json' } });
                    if (myJobId !== activeJobId) return;
                    if (pr.status === 403 || pr.status === 404) {
                        const errBody = await pr.json().catch(() => ({}));
                        pollTimer = null;
                        activeJobId = null;
                        if (cancelBtn) cancelBtn.hidden = true;
                        jobActive = false;
                        syncRunButton();
                        if (errEl) { errEl.textContent = errBody.error || ('Job tracking stopped (HTTP ' + pr.status + ')'); errEl.hidden = false; }
                        return;
                    }
                    if (!pr.ok) {
                        retryDelay = Math.min(8000, retryDelay * 2);
                        if (statusEl) statusEl.textContent = 'Transient error (HTTP ' + pr.status + '), retrying in ' + (retryDelay / 1000) + 's…';
                        scheduleNext(retryDelay);
                        return;
                    }
                    const job = await pr.json();
                    if (myJobId !== activeJobId) return;
                    retryDelay = 1000;
                    if (errEl) { errEl.hidden = true; errEl.textContent = ''; }
                    const thisAttemptRows = mergeAttemptResults(job.results);
                    if (job.status === 'running') {
                        const okCount = lastResults.filter((r) => r.ok && !r.truncated).length;
                        if (statusEl) statusEl.textContent = 'Running: ' + job.completed + '/' + job.total + ' done (' + okCount + ' ok)…';
                        renderResults(lastResults);
                        if (exportBtn) exportBtn.hidden = lastResults.length === 0;
                        scheduleNext(1000);
                    } else {
                        pollTimer = null;
                        if (cancelBtn) cancelBtn.hidden = true;
                        jobActive = false;
                        syncRunButton();
                        const okCount = lastResults.filter((r) => r.ok && !r.truncated).length;
                        if (job.aborted_reason && errEl) {
                            errEl.textContent = job.aborted_reason;
                            errEl.hidden = false;
                        }
                        const label = job.status === 'cancelled'
                            ? 'Cancelled. Commands that had already started may still finish.'
                            : (job.status === 'aborted' ? 'Aborted' : 'Done');
                        if (statusEl) {
                            statusEl.textContent = job.status === 'cancelled'
                                ? label + ' (' + okCount + '/' + lastResults.length + ' succeeded.)'
                                : (label + ': ' + okCount + '/' + lastResults.length + ' succeeded' + (isRetry ? (' (attempt ' + attemptNum + ' ran on ' + thisAttemptRows.length + ' device(s)).') : '.'));
                        }
                        renderResults(lastResults);
                        if (exportBtn) exportBtn.hidden = lastResults.length === 0;
                    }
                } catch (_) {
                    if (myJobId !== activeJobId) return;
                    retryDelay = Math.min(8000, retryDelay * 2);
                    if (statusEl) statusEl.textContent = 'Network glitch while polling, retrying in ' + (retryDelay / 1000) + 's…';
                    scheduleNext(retryDelay);
                }
            };
            await pollOnce();
        } catch (err) {
            if (errEl) { errEl.textContent = err.message || 'Execution failed'; errEl.hidden = false; }
            if (statusEl) statusEl.textContent = '';
            if (cancelBtn) cancelBtn.hidden = true;
            jobActive = false;
            syncRunButton();
        } finally {
            ['wssh-bulk-pass', 'wssh-bulk-privkey', 'wssh-bulk-passphrase'].forEach((id) => {
                const elNode = document.getElementById(id);
                if (elNode) elNode.value = '';
            });
        }
    }

    document.getElementById('wssh-bulk-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const deviceIds = Array.from(root.querySelectorAll('.wssh-bulk-cb:checked')).map((cb) => Number(cb.value));
        if (!deviceIds.length) {
            if (errEl) { errEl.textContent = 'Select at least one device.'; errEl.hidden = false; }
            return;
        }
        const cmd = document.getElementById('wssh-bulk-cmd').value.trim();
        if (WSSH.DANGER_RE.test(cmd) && !window.confirm('WARNING: This command looks destructive and will run on ' + deviceIds.length + ' device(s):\n\n' + cmd + '\n\nContinue?')) {
            return;
        }
        await startBulkJob({
            deviceIds,
            command: cmd,
            reason: (document.getElementById('wssh-bulk-reason')?.value || '').trim(),
            username: document.getElementById('wssh-bulk-user').value.trim(),
            password: document.getElementById('wssh-bulk-pass').value,
            jumpId: document.getElementById('wssh-bulk-jump')?.value || '',
            legacy: document.getElementById('wssh-bulk-legacy')?.checked ?? false,
            allowTofu: document.getElementById('wssh-bulk-allow-tofu')?.checked ?? false,
            execMode: document.getElementById('wssh-bulk-mode')?.value || 'auto',
            autoPaging: document.getElementById('wssh-bulk-autopaging')?.checked ?? true,
        });
    });

    exportBtn?.addEventListener('click', () => {
        const blocks = [];
        const list = attemptLog.length > 0 ? attemptLog : [{ attempt: 1, job_id: activeJobId || '', results: lastResults }];
        list.forEach((entry) => {
            (entry.results || []).forEach((r) => {
                const st = r.ok ? 'OK' : (r.status === 'incomplete' || r.status === 'timeout' ? 'TIMED OUT' : 'FAILED');
                const att = list.length > 1 ? (' [Attempt ' + entry.attempt + ']') : '';
                blocks.push(
                    '=== ' + r.hostname + ' (' + r.host + ')' + att + ' [' + st + '] ===\n'
                    + (r.stdout || '') + (r.stderr ? '\n[stderr]\n' + r.stderr : '') + '\n'
                );
            });
        });
        const text = blocks.join('\n');
        const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = 'webssh-bulk-' + new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-') + '.txt';
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    });
})();
</script>
@endsection
