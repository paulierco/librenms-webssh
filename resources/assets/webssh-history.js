(function () {
    'use strict';

    const root = document.querySelector('[data-wssh-history-root]');
    if (!root) return;

    const detailsBaseUrl = root.getAttribute('data-details-base') || '';
    const layoutEl = document.getElementById('wssh-hist-layout');
    const panelEl = document.getElementById('wssh-hist-details');
    const titleEl = document.getElementById('wssh-hd-title');
    const subEl = document.getElementById('wssh-hd-sub');
    const actionsEl = document.getElementById('wssh-hd-actions');
    const bodyEl = document.getElementById('wssh-hd-body');
    const closeBtn = document.getElementById('wssh-hd-close');

    const STATUS_MAP = {
        client_closed: { text: 'Closed', tone: '' },
        closed: { text: 'Closed', tone: '' },
        disconnected: { text: 'Disconnected', tone: '' },
        connected: { text: 'Active', tone: '' },
        idle_timeout: { text: 'Closed after idle timeout', tone: 'warn' },
        max_duration: { text: 'Closed at max duration', tone: 'warn' },
        auth_timeout: { text: 'Auth timeout', tone: 'warn' },
        auth_cooldown: { text: 'Paused (login cooldown)', tone: 'warn' },
        connect_timeout: { text: 'Connect timeout', tone: 'warn' },
        ki_timeout: { text: 'Code timeout', tone: 'warn' },
        login_timeout: { text: 'Login timeout', tone: 'warn' },
        ssh_error: { text: 'SSH error', tone: 'err' },
        shell_error: { text: 'Shell error', tone: 'err' },
        ws_error: { text: 'Connection lost', tone: 'err' },
        proxy_shutdown: { text: 'Proxy restarted', tone: 'warn' },
        admin_killed: { text: 'Admin killed', tone: 'err' },
        jump_error: { text: 'Jump error', tone: 'err' },
        interrupted: { text: 'Interrupted', tone: 'err' },
        cancelled: { text: 'Cancelled', tone: '' },
        aborted: { text: 'Aborted', tone: 'warn' },
        error: { text: 'Error', tone: 'err' },
        timeout: { text: 'Timed out', tone: 'warn' },
        incomplete: { text: 'Incomplete', tone: 'warn' },
        signal: { text: 'Ended by signal', tone: 'err' },
        unknown: { text: 'Unknown result', tone: 'warn' },
        changed: { text: 'Host key changed', tone: 'warn' },
        ok: { text: 'OK', tone: '' },
    };

    function fmtLocal(iso, includeDate) {
        if (!iso) return '—';
        const d = new Date(iso);
        if (Number.isNaN(d.getTime())) return String(iso).replace('T', ' ').replace('Z', '');
        const otherYear = d.getFullYear() !== (new Date()).getFullYear();
        if (includeDate) {
            const opts = { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false };
            if (otherYear) opts.year = 'numeric';
            return d.toLocaleString(undefined, opts);
        }
        return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', hour12: false });
    }

    function localDayKey(iso) {
        if (!iso) return '';
        const d = new Date(iso);
        if (Number.isNaN(d.getTime())) return '';
        return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
    }

    function fmtUtcLabel(iso) {
        if (!iso) return '';
        const d = new Date(iso);
        if (Number.isNaN(d.getTime())) return String(iso);
        return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    }

    // Convert server UTC timestamps in the table to browser local time (UTC stays in title on hover).
    root.querySelectorAll('time[data-wssh-utc]').forEach((el) => {
        const iso = el.getAttribute('data-wssh-utc') || '';
        if (!iso) return;
        el.textContent = fmtLocal(iso, true);
        el.setAttribute('title', fmtUtcLabel(iso));
    });

    function clear(node) {
        while (node.firstChild) node.removeChild(node.firstChild);
    }

    function updateUrlSession(sessionId) {
        if (!window.history || !window.history.replaceState) return;
        const u = new URL(window.location.href);
        if (sessionId) {
            u.searchParams.set('session', sessionId);
        } else {
            u.searchParams.delete('session');
        }
        window.history.replaceState(null, '', u.toString());
    }

    function eventDescription(evt) {
        const name = String(evt.event || 'session_end');
        const errSuffix = evt.error ? (': ' + evt.error) : '';
        if (name === 'approval_requested') {
            return { text: 'Approval requested by ' + (evt.user || 'user') + (evt.reason ? ' (' + evt.reason + ')' : ''), tone: 'warn' };
        }
        if (name === 'approval_approved') {
            return { text: 'Approved by ' + (evt.approver_user || evt.approver || 'admin'), tone: '' };
        }
        if (name === 'approval_denied') {
            return { text: 'Denied by ' + (evt.approver_user || evt.approver || 'admin'), tone: 'err' };
        }
        if (name === 'approval_used') {
            return { text: 'Approval used to connect', tone: '' };
        }
        if (name === 'session_start') {
            const auth = evt.auth_method ? (' with ' + evt.auth_method) : '';
            const via = evt.jump_host ? (' via ' + evt.jump_host) : '';
            return { text: 'Connected' + auth + via, tone: '' };
        }
        if (name === 'sftp_upload') {
            const ok = evt.ok !== false;
            const sz = (evt.size !== undefined && evt.size !== null) ? (' (' + evt.size + ' B)') : '';
            return { text: (ok ? 'Uploaded ' : 'Upload failed: ') + (evt.path || '') + sz + (evt.error ? ' (' + evt.error + ')' : ''), tone: ok ? '' : 'err' };
        }
        if (name === 'sftp_download') {
            const ok = evt.ok !== false;
            const sz = (evt.size !== undefined && evt.size !== null) ? (' (' + evt.size + ' B)') : '';
            return { text: (ok ? 'Downloaded ' : 'Download failed: ') + (evt.path || '') + sz + (evt.error ? ' (' + evt.error + ')' : ''), tone: ok ? '' : 'err' };
        }
        if (name === 'auth_failed') {
            const who = evt.ssh_user ? (' for ' + evt.ssh_user) : '';
            const scope = evt.scope === 'jump' ? ' (jump host)' : '';
            return { text: 'Authentication failed' + who + scope + (evt.cooldown_triggered ? ' — login paused' : ''), tone: 'err' };
        }
        if (name === 'auth_cooldown') {
            const who = evt.ssh_user ? (' for ' + evt.ssh_user) : '';
            const scope = evt.scope === 'jump' ? ' (jump host)' : '';
            const wait = evt.retry_after_s ? (' (retry in ' + evt.retry_after_s + 's)') : '';
            return { text: 'Login paused by cooldown' + who + scope + wait, tone: 'warn' };
        }
        if (name === 'command_blocked') {
            return { text: 'Blocked: ' + (evt.command || '') + (evt.reason ? ' (' + evt.reason + ')' : ''), tone: 'err' };
        }
        if (name === 'command_submitted') {
            const label = evt.approximate ? 'Submitted (approx.): ' : 'Submitted: ';
            return { text: label + (evt.command || ''), tone: '' };
        }
        if (name === 'watch_start') {
            return { text: (evt.watcher_user || 'Admin') + ' started watching', tone: 'warn' };
        }
        if (name === 'watch_end') {
            return { text: (evt.watcher_user || 'Admin') + ' stopped watching', tone: '' };
        }
        if (name === 'collab_request') {
            return { text: (evt.collab_user || 'Colleague') + ' requested to join', tone: 'warn' };
        }
        if (name === 'collab_joined' || name === 'collab_approved') {
            return { text: (evt.collab_user || 'Colleague') + ' joined the session', tone: '' };
        }
        if (name === 'collab_denied') {
            return { text: 'Join request denied for ' + (evt.collab_user || 'colleague'), tone: 'err' };
        }
        if (name === 'collab_timeout') {
            return { text: 'Join request timed out for ' + (evt.collab_user || 'colleague'), tone: 'warn' };
        }
        if (name === 'collab_revoked' || name === 'collab_left') {
            return { text: (evt.collab_user || 'Colleague') + ' left the session', tone: '' };
        }
        if (name === 'bulk_start') {
            return { text: 'Bulk command started: ' + (evt.command || ''), tone: '' };
        }
        if (name === 'bulk_exec') {
            const ok = evt.ok !== false;
            return { text: 'Bulk command ' + (ok ? 'finished: ' : 'failed: ') + (evt.command || '') + errSuffix, tone: ok ? '' : 'err' };
        }
        if (name === 'bulk_cancel') {
            return { text: 'Bulk command cancelled' + (evt.command ? ': ' + evt.command : ''), tone: 'warn' };
        }
        if (name === 'hostkey_replaced') {
            const fp = evt.previous_fingerprint && evt.new_fingerprint
                ? (evt.previous_fingerprint + ' → ' + evt.new_fingerprint)
                : (evt.new_fingerprint || evt.fingerprint || '');
            return { text: 'Host key replaced' + (evt.host ? ' for ' + evt.host : '') + (fp ? ': ' + fp : ''), tone: 'warn' };
        }
        if (name === 'hostkey_rejected') {
            const fp = evt.fingerprint || evt.new_fingerprint || '';
            return { text: 'Host key rejected' + (evt.host ? ' for ' + evt.host : '') + (fp ? ': ' + fp : ''), tone: 'err' };
        }
        if (name === 'hostkey_scanned') {
            return { text: 'Host key scanned' + (evt.host ? ' for ' + evt.host : '') + (evt.fingerprint ? ': ' + evt.fingerprint : ''), tone: '' };
        }
        if (name === 'hostkey_seeded') {
            return { text: 'Host key added' + (evt.host ? ' for ' + evt.host : '') + (evt.fingerprint ? ': ' + evt.fingerprint : ''), tone: '' };
        }
        if (name === 'setting_changed') {
            return { text: 'Hide secrets in recordings: ' + (evt.old_value ? 'On' : 'Off') + ' → ' + (evt.new_value ? 'On' : 'Off'), tone: 'warn' };
        }
        if (name === 'session_end' || !evt.event) {
            const st = String(evt.status || '');
            if (st === 'auth_cooldown') {
                const entry = STATUS_MAP.auth_cooldown;
                return { text: entry.text + errSuffix, tone: entry.tone };
            }
            if (evt.ssh_authenticated === false) {
                return { text: 'Login failed' + errSuffix, tone: 'err' };
            }
            if (st === 'client_closed') {
                return { text: 'Closed' + (evt.user ? ' by ' + evt.user : ''), tone: '' };
            }
            if (st === 'admin_killed') {
                return { text: 'Disconnected by ' + (evt.killed_by || 'admin') + errSuffix, tone: 'err' };
            }
            if (Object.prototype.hasOwnProperty.call(STATUS_MAP, st)) {
                const entry = STATUS_MAP[st];
                return { text: entry.text + errSuffix, tone: entry.tone };
            }
            if (st !== '') {
                return { text: st + errSuffix, tone: '' };
            }
            return { text: 'Closed' + errSuffix, tone: '' };
        }
        return { text: name.replace(/_/g, ' ') + errSuffix, tone: '' };
    }

    function selectRowVisual(sessionId) {
        root.querySelectorAll('.wssh-hist-row').forEach((tr) => {
            const match = Boolean(sessionId) && tr.getAttribute('data-session-id') === sessionId;
            tr.classList.toggle('is-selected', match);
            tr.setAttribute('aria-selected', match ? 'true' : 'false');
        });
    }

    function closePanel() {
        if (panelEl) panelEl.hidden = true;
        if (layoutEl) layoutEl.classList.add('no-details');
        selectRowVisual('');
        updateUrlSession('');
    }

    function showPanelMessage(heading, message) {
        if (!panelEl || !layoutEl) return;
        panelEl.hidden = false;
        layoutEl.classList.remove('no-details');
        titleEl.textContent = heading;
        subEl.textContent = '';
        clear(actionsEl);
        clear(bodyEl);
        const p = document.createElement('p');
        p.className = 'text-muted';
        p.style.fontSize = '12px';
        p.style.margin = '0';
        p.textContent = message;
        bodyEl.appendChild(p);
    }

    let loadSeq = 0;
    async function openDetails(sessionId, updateUrl) {
        const cleanId = String(sessionId || '').trim();
        if (!cleanId) {
            closePanel();
            return;
        }
        if (updateUrl) updateUrlSession(cleanId);
        selectRowVisual(cleanId);
        if (!/^[a-f0-9-]{16,64}$/i.test(cleanId)) {
            showPanelMessage('Session unavailable', 'This session link is not valid.');
            return;
        }

        const mySeq = ++loadSeq;
        showPanelMessage('Loading…', 'Fetching session details.');

        try {
            const url = detailsBaseUrl.replace('__SESSION__', encodeURIComponent(cleanId));
            const resp = await fetch(url, { headers: { Accept: 'application/json' } });
            if (mySeq !== loadSeq) return;
            if (!resp.ok) {
                showPanelMessage('Session not found', resp.status === 404
                    ? 'This session does not exist or you do not have access to it.'
                    : 'Could not load session details.');
                return;
            }
            const data = await resp.json();
            if (mySeq !== loadSeq) return;

            const rec = data.session || {};
            const links = data.links || {};
            const timeline = Array.isArray(data.timeline) ? data.timeline : [];

            titleEl.textContent = rec.hostname || rec.host || 'Session';
            const parts = [];
            if (rec.user) parts.push(rec.user + (rec.ssh_user ? ' signed in as ' + rec.ssh_user : ''));
            if (rec.reason) parts.push(rec.reason);
            subEl.textContent = parts.join(', ');

            clear(actionsEl);
            if (links.cast) {
                const replayBtn = document.createElement('button');
                replayBtn.type = 'button';
                replayBtn.className = 'btn btn-primary btn-sm';
                replayBtn.setAttribute('data-wssh-replay', '');
                replayBtn.setAttribute('data-cast-url', links.cast);
                replayBtn.setAttribute('data-label', (rec.hostname || 'Device') + ' · ' + (rec.user || ''));
                replayBtn.textContent = 'Replay';
                actionsEl.appendChild(replayBtn);
            }
            if (links.transcript) {
                const readBtn = document.createElement('button');
                readBtn.type = 'button';
                readBtn.className = 'btn btn-default btn-sm';
                readBtn.setAttribute('data-wssh-view-transcript', '');
                readBtn.setAttribute('data-url', links.transcript);
                readBtn.setAttribute('data-download', links.download || links.transcript);
                readBtn.setAttribute('data-label', (rec.hostname || 'Device') + ' · ' + (rec.user || ''));
                readBtn.textContent = 'Read';
                actionsEl.appendChild(readBtn);
            }
            if (links.download) {
                const dlLink = document.createElement('a');
                dlLink.className = 'btn btn-default btn-sm';
                dlLink.href = links.download;
                dlLink.textContent = 'Download';
                actionsEl.appendChild(dlLink);
            }

            clear(bodyEl);
            if (rec.redacted === false && (rec.has_transcript || rec.has_cast)) {
                const warn = document.createElement('div');
                warn.className = 'alert alert-warning';
                warn.style.padding = '6px 10px';
                warn.style.fontSize = '11px';
                warn.style.marginBottom = '10px';
                warn.textContent = 'Not redacted: saved while hiding secrets was turned off.';
                bodyEl.appendChild(warn);
            }

            // Item 6: session metadata (address/port, SSH user, login method, jump host, approver, reason, error)
            const metaRows = [];
            if (rec.host) metaRows.push(['Address', rec.host + ':' + (rec.port || 22) + (rec.jump_host ? ' via ' + rec.jump_host : '')]);
            if (rec.ssh_user) metaRows.push(['SSH user', rec.ssh_user]);
            if (rec.auth_method) metaRows.push(['Login method', rec.auth_method]);
            const approver = rec.approver_user || rec.approver || '';
            if (approver) metaRows.push(['Approver', approver]);
            if (rec.reason) metaRows.push(['Reason', rec.reason]);
            if (rec.error) metaRows.push(['Error', rec.error]);
            if (metaRows.length > 0) {
                const dl = document.createElement('dl');
                dl.className = 'wssh-hd-meta';
                metaRows.forEach((pair) => {
                    const dt = document.createElement('dt');
                    dt.textContent = pair[0];
                    const dd = document.createElement('dd');
                    dd.textContent = pair[1];
                    dl.appendChild(dt);
                    dl.appendChild(dd);
                });
                bodyEl.appendChild(dl);
            }

            const tlTitle = document.createElement('div');
            tlTitle.className = 'wssh-tl-title';
            tlTitle.textContent = 'What happened';
            bodyEl.appendChild(tlTitle);

            if (timeline.length === 0) {
                const empty = document.createElement('p');
                empty.className = 'text-muted';
                empty.style.fontSize = '12px';
                empty.textContent = 'No events recorded for this session.';
                bodyEl.appendChild(empty);
            } else {
                // Item 5: include date on timeline entries when events span more than one local day.
                const daySet = new Set();
                timeline.forEach((evt) => {
                    const tIso = (evt.event === 'session_end' && evt.ended_at) ? evt.ended_at : (evt.at || evt.started_at || '');
                    const dk = localDayKey(tIso);
                    if (dk) daySet.add(dk);
                });
                const showDate = daySet.size > 1;
                const ul = document.createElement('ul');
                ul.className = 'wssh-tl' + (showDate ? ' has-date' : '');
                timeline.forEach((evt) => {
                    const li = document.createElement('li');
                    li.className = 'wssh-tl-row';
                    const tIso = (evt.event === 'session_end' && evt.ended_at) ? evt.ended_at : (evt.at || evt.started_at || '');
                    const timeSpan = document.createElement('span');
                    timeSpan.className = 'wssh-tl-time';
                    timeSpan.textContent = fmtLocal(tIso, showDate);
                    timeSpan.setAttribute('title', fmtUtcLabel(tIso));

                    const info = eventDescription(evt);
                    const msgSpan = document.createElement('span');
                    msgSpan.className = 'wssh-tl-msg' + (info.tone === 'err' ? ' is-err' : (info.tone === 'warn' ? ' is-warn' : ''));
                    msgSpan.textContent = info.text;

                    li.appendChild(timeSpan);
                    li.appendChild(msgSpan);
                    ul.appendChild(li);
                });
                bodyEl.appendChild(ul);
            }

            // Item 4: clearly report when only the first 200 events are shown.
            if (data.truncated === true) {
                const truncP = document.createElement('p');
                truncP.className = 'text-muted';
                truncP.style.fontSize = '11px';
                truncP.style.margin = '10px 0 0';
                truncP.textContent = 'Only the first 200 events are shown.';
                bodyEl.appendChild(truncP);
            }

            if (links.device) {
                const devP = document.createElement('div');
                devP.style.marginTop = '14px';
                const devA = document.createElement('a');
                devA.href = links.device;
                devA.textContent = 'Open this device';
                devP.appendChild(devA);
                bodyEl.appendChild(devP);
            }
        } catch (_) {
            if (mySeq !== loadSeq) return;
            showPanelMessage('Session unavailable', 'Could not load session details.');
        }
    }

    root.addEventListener('click', (e) => {
        const interactive = e.target.closest('a, button');
        if (interactive) return;
        const row = e.target.closest('.wssh-hist-row');
        if (!row) return;
        const sid = row.getAttribute('data-session-id') || '';
        if (sid) openDetails(sid, true);
    });

    root.addEventListener('keydown', (e) => {
        if (e.key !== 'Enter' && e.key !== ' ') return;
        const row = e.target.closest ? e.target.closest('.wssh-hist-row') : null;
        if (!row || e.target !== row) return;
        e.preventDefault();
        const sid = row.getAttribute('data-session-id') || '';
        if (sid) openDetails(sid, true);
    });

    if (closeBtn) {
        closeBtn.addEventListener('click', closePanel);
    }

    // Auto-open session details if ?session=... is in the URL (shareable link / reload).
    const initialSession = new URL(window.location.href).searchParams.get('session');
    if (initialSession) {
        openDetails(initialSession, false);
    }
})();
