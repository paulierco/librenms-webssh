@extends('layouts.librenmsv1')

@section('content')
@include('webssh::partials.styles')
<div class="container-fluid wssh-wrap wssh-page" style="max-width:1300px" data-webssh-bulk-page>
    <div class="wssh-card">
        <div class="wssh-head">
            <div>
                <h3><i class="fa fa-tasks wssh-head-icon" aria-hidden="true"></i>WebSSH — Bulk Command Runner</h3>
                <div class="wssh-sub">Run one command on up to {{ $maxDevices }} devices</div>
            </div>
            <div class="wssh-head-actions">
                <a href="{{ route('webssh.history') }}" class="btn btn-default btn-xs"><i class="fa fa-history"></i> Session History</a>
                <a href="{{ route('webssh.settings.index') }}" class="btn btn-default btn-xs"><i class="fa fa-sliders"></i> My Settings</a>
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
            <div id="wssh-bulk-results" style="margin-top:16px"></div>
        </div>
    </div>
</div>

<script src="{{ route('webssh.asset', ['file' => 'webssh-common.js', 'v' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion()]) }}"></script>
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
    let activeJobId = null;
    let pollTimer = null;

    function buildRowHtml(r) {
        let badge;
        if (r.ok) {
            badge = r.status === 'unknown'
                ? '<span class="label label-default" title="Interactive shell mode has no numeric exit code">Completed (unverified)</span>'
                : '<span class="label label-success">OK</span>';
        } else if (r.status === 'incomplete') {
            badge = '<span class="label label-warning" title="Command timed out before the device prompt returned; output may be partial">Incomplete</span>';
        } else if (r.status === 'cancelled') {
            badge = '<span class="label label-default" title="Cancelled before command started">Cancelled</span>';
        } else {
            badge = '<span class="label label-danger">' + (r.status === 'disconnected' ? 'Disconnected' : (r.status === 'signal' ? 'Terminated' : 'Failed')) + '</span>';
        }
        const truncBadge = r.truncated ? ' <span class="label label-warning">Truncated</span>' : '';
        const snapBtn = (activeJobId && r.ok && r.stdout)
            ? `<button type="button" class="btn btn-default btn-xs" data-bulk-snap="${esc(r.device_id)}" style="margin-left:8px"><i class="fa fa-camera"></i> Save snapshot</button>`
            : '';
        const outText = (r.stdout || '') + (r.stderr ? '\n[stderr]\n' + r.stderr : '');
        return `<summary style="cursor:pointer;display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
                <span><strong>${esc(r.hostname)}</strong> <code style="margin-left:6px">${esc(r.host)}</code> ${badge}${truncBadge}${snapBtn}</span>
                <small class="text-muted">${esc(r.duration_ms)} ms</small>
            </summary>
            <pre style="margin:8px 0 0;max-height:260px;overflow:auto;background:#15191f;color:#dcdcdc;font-size:11px;padding:8px 10px;border-radius:4px">${esc(outText.trim() || '(no output)')}</pre>`;
    }

    // Incrementally patch rows by device_id so open/closed <details>, <pre> scrollTop,
    // and "✓ Saved" buttons are preserved across polls (Issue #22).
    function renderResults(results) {
        if (!resultsEl) return;
        for (const r of results) {
            const devKey = String(r.device_id);
            const sig = JSON.stringify([r.ok, r.status, r.exit_code, r.truncated, r.duration_ms, (r.stdout || '').length, (r.stderr || '').length]);
            let el = resultsEl.querySelector('details[data-bulk-dev="' + devKey + '"]');
            if (!el) {
                el = document.createElement('details');
                el.open = true;
                el.dataset.bulkDev = devKey;
                el.dataset.bulkSig = sig;
                el.className = 'wssh-result';
                el.innerHTML = buildRowHtml(r);
                resultsEl.appendChild(el);
            } else if (el.dataset.bulkSig !== sig) {
                const prevPre = el.querySelector('pre');
                const scrollTop = prevPre ? prevPre.scrollTop : 0;
                const savedBtn = el.querySelector('[data-bulk-snap]');
                const wasSaved = savedBtn && savedBtn.textContent.includes('Saved');
                el.dataset.bulkSig = sig;
                el.innerHTML = buildRowHtml(r);
                const nextPre = el.querySelector('pre');
                if (nextPre && scrollTop > 0) nextPre.scrollTop = scrollTop;
                const nextSnap = el.querySelector('[data-bulk-snap]');
                if (nextSnap && wasSaved) { nextSnap.disabled = true; nextSnap.textContent = '✓ Saved'; }
            }
        }
    }

    resultsEl?.addEventListener('click', async (e) => {
        const snapBtn = e.target.closest ? e.target.closest('[data-bulk-snap]') : null;
        if (!snapBtn || !activeJobId) return;
        e.preventDefault();
        e.stopPropagation();
        snapBtn.disabled = true;
        try {
            const resp = await fetch(jobsBaseUrl + '/' + encodeURIComponent(activeJobId) + '/snapshot', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
                body: JSON.stringify({ device_id: Number(snapBtn.dataset.bulkSnap), tag: 'baseline' }),
            });
            snapBtn.textContent = resp.ok ? '✓ Saved' : 'Error';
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

    document.getElementById('wssh-bulk-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        if (errEl) { errEl.hidden = true; errEl.textContent = ''; }
        if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; }
        activeJobId = null;
        const deviceIds = Array.from(root.querySelectorAll('.wssh-bulk-cb:checked')).map((cb) => Number(cb.value));
        if (!deviceIds.length) {
            if (errEl) { errEl.textContent = 'Select at least one device.'; errEl.hidden = false; }
            return;
        }
        const cmd = document.getElementById('wssh-bulk-cmd').value.trim();
        if (WSSH.DANGER_RE.test(cmd) && !window.confirm('WARNING: This command looks destructive and will run on ' + deviceIds.length + ' device(s):\n\n' + cmd + '\n\nContinue?')) {
            return;
        }

        jobActive = true;
        syncRunButton();
        if (cancelBtn) { cancelBtn.hidden = true; cancelBtn.disabled = false; }
        if (statusEl) statusEl.textContent = 'Starting background job for ' + deviceIds.length + ' device(s)…';
        if (resultsEl) resultsEl.innerHTML = '';
        if (exportBtn) exportBtn.hidden = true;

        try {
            const mode = authSel.value;
            const resp = await fetch(jobsStartUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-TOKEN': csrfToken },
                body: JSON.stringify({
                    device_ids: deviceIds,
                    command: cmd,
                    reason: (document.getElementById('wssh-bulk-reason')?.value || '').trim(),
                    username: document.getElementById('wssh-bulk-user').value.trim(),
                    password: mode === 'password' ? document.getElementById('wssh-bulk-pass').value : '',
                    saved_key_id: mode === 'saved_key' ? (document.getElementById('wssh-bulk-saved-key')?.value || '') : '',
                    private_key: mode === 'key' ? (document.getElementById('wssh-bulk-privkey')?.value || '').trim() : '',
                    passphrase: (mode === 'key' || mode === 'saved_key') ? (document.getElementById('wssh-bulk-passphrase')?.value || '') : '',
                    jump_id: document.getElementById('wssh-bulk-jump')?.value || '',
                    legacy: document.getElementById('wssh-bulk-legacy')?.checked ?? false,
                    allow_tofu: document.getElementById('wssh-bulk-allow-tofu')?.checked ?? false,
                    exec_mode: document.getElementById('wssh-bulk-mode')?.value || 'auto',
                    auto_disable_paging: document.getElementById('wssh-bulk-autopaging')?.checked ?? true,
                }),
            });
            const started = await resp.json();
            if (!resp.ok || !started.job_id) {
                renderSkipped(started.skipped);
                throw new Error(started.error || 'Failed to start bulk job');
            }
            const myJobId = started.job_id;
            activeJobId = myJobId;
            renderSkipped(started.skipped);
            if (cancelBtn) cancelBtn.hidden = false;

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
                    lastResults = Array.isArray(job.results) ? job.results : [];
                    renderResults(lastResults);
                    if (exportBtn) exportBtn.hidden = lastResults.length === 0;
                    const okCount = lastResults.filter((r) => r.ok).length;
                    if (job.status === 'running') {
                        if (statusEl) statusEl.textContent = 'Running: ' + job.completed + '/' + job.total + ' done (' + okCount + ' ok)…';
                        scheduleNext(1000);
                    } else {
                        pollTimer = null;
                        if (cancelBtn) cancelBtn.hidden = true;
                        jobActive = false;
                        syncRunButton();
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
                                : (label + ': ' + okCount + '/' + lastResults.length + ' succeeded.');
                        }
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
                const el = document.getElementById(id);
                if (el) el.value = '';
            });
        }
    });

    exportBtn?.addEventListener('click', () => {
        const text = lastResults.map((r) =>
            '=== ' + r.hostname + ' (' + r.host + ') [' + (r.ok ? 'OK' : (r.status === 'incomplete' ? 'INCOMPLETE' : 'FAILED')) + '] ===\n'
            + (r.stdout || '') + (r.stderr ? '\n[stderr]\n' + r.stderr : '') + '\n'
        ).join('\n');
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
