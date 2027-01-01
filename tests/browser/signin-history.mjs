/**
 * Real headless Chrome + real proxy + real ssh2 server browser test for PR 4b (v0.35.0):
 *   - 4.4 Device tab sign-in card (device/tabs/webssh.blade.php)
 *   - 4.5 Session History with lazy details panel (audit/index.blade.php + webssh-history.js)
 *
 * Dev/CI only — zero production dependencies. Uses Node 22 built-in WebSocket + fetch.
 */
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(__dirname, '../..');
const PROXY_DIR = path.join(REPO, 'proxy');
const ASSETS_DIR = path.join(REPO, 'resources/assets');

const requireFromProxy = createRequire(path.join(PROXY_DIR, 'package.json'));
const { Server: SshServer } = requireFromProxy('ssh2');
const { createProxyServer } = await import(path.join(PROXY_DIR, 'src/server.js'));
const { signTicket } = await import(path.join(PROXY_DIR, 'src/ticket.js'));

const SECRET = 'browser-test-signin-secret-0123456789abcdefghijklmnopqrstuvwxyz';
const SHOT_DIR = process.env.WSSH_SHOT_DIR || '';
if (SHOT_DIR) fs.mkdirSync(SHOT_DIR, { recursive: true });

function findChrome() {
  for (const cand of [process.env.CHROME_BIN, 'google-chrome', 'chromium', 'chromium-browser']) {
    if (!cand) continue;
    try {
      const p = execFileSync('which', [cand], { stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim();
      if (p) return p;
    } catch {}
  }
  throw new Error('No Chrome/Chromium binary found (set CHROME_BIN).');
}

function stripBladeWrapper(raw) {
  return raw
    .replace(/\{\{--[\s\S]*?--\}\}/g, '')
    .replace(/@extends\([^)]*\)/g, '')
    .replace(/@section\('content'\)/g, '')
    .replace(/@endsection/g, '')
    .replace(/<x-device\.page[^>]*>/g, '')
    .replace(/<\/x-device\.page>/g, '');
}

function escHtml(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function buildDeviceTabHtml(origin, opts = {}) {
  const stylesRaw = fs.readFileSync(path.join(REPO, 'resources/views/partials/styles.blade.php'), 'utf8')
    .replace(/\{\{--[\s\S]*?--\}\}/g, '');
  let raw = stripBladeWrapper(fs.readFileSync(path.join(REPO, 'resources/views/device/tabs/webssh.blade.php'), 'utf8'));

  // Remove the @php ... @endphp block at the top and history/settings panes for clean standalone rendering.
  raw = raw
    .replace(/@php[\s\S]*?@endphp/, '')
    .replace(/@include\('webssh::partials\.styles'\)/g, stylesRaw)
    .replace(/@include\('webssh::partials\.proxy-warning'\)/g, '')
    .replace(/\{\{\s*route\('webssh\.asset',\s*\['file'\s*=>\s*'([^']+)'[^\]]*\]\)\s*\}\}/g, `${origin}/assets/$1`)
    .replace(/\{\{\s*route\('webssh\.history'\)\s*\}\}/g, `${origin}/history`)
    .replace(/\{\{\s*route\('webssh\.settings\.index'\)\s*\}\}/g, `${origin}/settings`)
    .replace(/@json\(csrf_token\(\)\)/g, JSON.stringify('test-csrf'))
    .replace(/@json\(route\('device\.webssh\.ticket',\s*\['device' => \$device->device_id\]\)\)/g, JSON.stringify(`${origin}/api/ticket`))
    .replace(/@json\(route\('device\.webssh\.history',\s*\['device' => \$device->device_id\]\)\)/g, JSON.stringify(`${origin}/api/device-history`))
    .replace(/@json\(url\('\/plugin\/webssh\/history'\)\)/g, JSON.stringify(`${origin}/history`))
    .replace(/@json\(route\('webssh\.settings\.save'\)\)/g, JSON.stringify(`${origin}/api/settings`))
    .replace(/@json\(route\('webssh\.keys\.store'\)\)/g, JSON.stringify(`${origin}/api/keys`))
    .replace(/@json\(url\('\/plugin\/webssh\/keys'\)\)/g, JSON.stringify(`${origin}/api/keys`))
    .replace(/@json\(route\('webssh\.jumps\.store'\)\)/g, JSON.stringify(`${origin}/api/jumps`))
    .replace(/@json\(url\('\/plugin\/webssh\/jumps'\)\)/g, JSON.stringify(`${origin}/api/jumps`))
    .replace(/@json\(route\('webssh\.os_usernames\.store'\)\)/g, JSON.stringify(`${origin}/api/os-users`))
    .replace(/@json\(url\('\/plugin\/webssh\/os-usernames'\)\)/g, JSON.stringify(`${origin}/api/os-users`))
    .replace(/@json\(route\('webssh\.devices\.search'\)\)/g, JSON.stringify(`${origin}/api/devices`))
    .replace(/@json\(route\('webssh\.active_sessions'\)\)/g, JSON.stringify(`${origin}/api/active`))
    .replace(/@json\(route\('webssh\.proxy_status'\)\)/g, JSON.stringify(`${origin}/api/status`))
    .replace(/@json\(url\('\/plugin\/webssh\/active-sessions'\)\)/g, JSON.stringify(`${origin}/api/active`))
    .replace(/@json\(\$wsPath\)/g, JSON.stringify('/plugin/webssh/ws'))
    .replace(/@json\(\$isAdmin\)/g, 'true')
    .replace(/@json\(\$canWatch\)/g, 'true')
    .replace(/@json\(\$librenmsUser\)/g, JSON.stringify('admin'))
    .replace(/@json\(\(string\) \$device->hostname\)/g, JSON.stringify(opts.hostname || 'core-sw01.example'))
    .replace(/@json\(is_array\(\$target\) \? \(string\) \(\$target\['host'\] \?\? ''\) : ''\)/g, JSON.stringify('127.0.0.1'))
    .replace(/@json\(is_array\(\$target\) \? \(int\) \(\$target\['port'\] \?\? 22\) : 22\)/g, JSON.stringify(opts.sshPort || 22))
    .replace(/@json\(\(int\) \$device->device_id\)/g, '10')
    .replace(/@json\(\$deviceOs\)/g, JSON.stringify('ios'))
    .replace(/@json\(\$osLabels\)/g, '{}')
    .replace(/@json\(\$userSettings\)/g, JSON.stringify({ default_username: 'admin', font_size: 13, scrollback: 5000, theme: 'tokyo-night', copy_on_select: false, danger_guard: false }))
    .replace(/@json\(\$customTheme\)/g, 'null');

  // Substitute simple scalar Blade expressions & conditionals for the sign-in card.
  raw = raw
    .replace(/\{\{\s*\$device->hostname\s*\}\}/g, opts.hostname || 'core-sw01.example')
    .replace(/\{\{\s*\$device->hardware\s*\}\}/g, 'C9300-48P')
    .replace(/\{\{\s*\$deviceOs\s*\}\}/g, 'ios')
    .replace(/\{\{\s*\$target\['host'\]\s*\}\}/g, '127.0.0.1')
    .replace(/\{\{\s*\$target\['port'\]\s*\}\}/g, String(opts.sshPort || 22))
    .replace(/\{\{\s*\$defaultUser\s*\}\}/g, 'admin')
    .replace(/\{\{\s*\$allowSavedKeys \? 3 : 2\s*\}\}/g, '3')
    .replace(/\{\{\s*\$sensitiveReasonPattern\s*\}\}/g, '^CHG-\\d+')
    .replace(/\{\{\s*round\(\(\$data\['idleTimeout'\] \?\? 3600\) \/ 60\)\s*\}\}/g, '60')
    .replace(/\{\{\s*count\(\$history\)\s*\}\}/g, '0')
    .replace(/\{\{\s*\$ctxAlerts\s*\}\}/g, '2')
    .replace(/\{\{\s*\$ctxAlerts === 1 \? '' : 's'\s*\}\}/g, 's')
    .replace(/\{\{\s*ucfirst\(\$ctxSev\)\s*\}\}/g, 'Warning')
    .replace(/\{\{\s*\$ctxAlertsUrl\s*\}\}/g, '#alerts')
    .replace(/\{\{\s*\$ctxAlertClass\s*\}\}/g, 'alert-warning')
    .replace(/\{\{\s*\$ctxBadgeClass\s*\}\}/g, 'label-warning')
    .replace(/\{\{\s*\$ctxNotes\s*\}\}/g, 'Maintenance window tonight 22:00 UTC.')
    .replace(/\{\{\s*!empty\(\$userSettings\['copy_on_select'\]\) \? 'true' : 'false'\s*\}\}/g, 'false')
    .replace(/\{\{\s*!empty\(\$userSettings\['copy_on_select'\]\) \? 'On' : 'Off'\s*\}\}/g, 'Off');

  // Drop the history/settings panes & unused loops so there are no leftover Blade tokens.
  raw = raw
    .replace(/\{\{--[\s\S]*?--\}\}/g, '')
    .replace(/<div data-wssh-pane="history"[\s\S]*?<\/div>\s*<\/div>\s*@endif/g, '')
    .replace(/<div data-wssh-pane="settings"[\s\S]*?<div id="wssh-watch-modal"/g, '<div id="wssh-watch-modal"')
    .replace(/@if\(\$target === null\)[\s\S]*?@else([\s\S]*?)@endif(?=\s*<\/div>\s*<div id="wssh-watch-modal")/g, '$1')
    .replace(/@if\(\$target === null\)[\s\S]*?@else/g, '')
    .replace(/@if\(\$isAdmin\)([\s\S]*?)@endif/g, '')
    .replace(/@if\(\$ctxNotes !== '' \|\| \$ctxAlerts > 0\)/g, '')
    .replace(/@if\(\$ctxAlerts > 0\)/g, '')
    .replace(/@if\(\$ctxNotes !== ''\)/g, '')
    .replace(/@if\(\$ctxReqAck\)/g, '')
    .replace(/@if\(\$allowSavedKeys\)/g, '')
    .replace(/@if\(\$isSensitiveDevice\)[\s\S]*?@endif/g, '')
    .replace(/@if\(!\$isSensitiveDevice\)/g, '')
    .replace(/@if\(\$canBreakGlass\)/g, '')
    .replace(/@if\(\$allowLegacy\)/g, '')
    .replace(/<div class="wssh-signin-field">\s*<label for="wssh-jump">[\s\S]*?(?=@if\(!\$isSensitiveDevice\))/, '')
    .replace(/@if\(\$defaultJump !== ''\)\s*open\s*@endif/g, '')
    .replace(/@if\(\$defaultJump === ''\)\s*hidden\s*@endif/g, 'hidden')
    .replace(/@if\(count\(\$jumpHosts\) > 0 \|\| \$allowUserJumps\)[\s\S]*?@endif/g, '')
    .replace(/@if\(\$auditEnabled\)/g, '')
    .replace(/@if\(\$deviceOs !== ''\)/g, '')
    .replace(/@if\(!empty\(\$device->hardware\)\)/g, '')
    .replace(/@if\(\$target\)/g, '')
    .replace(/@foreach\([\s\S]*?@endforeach/g, '')
    .replace(/@checked\([^)]*\)/g, '')
    .replace(/@selected\([^)]*\)/g, '')
    .replace(/@php[\s\S]*?@endphp/g, '')
    .replace(/@endif/g, '')
    .replace(/@else/g, '')
    .replace(/\{\{[\s\S]*?\}\}/g, '');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Device Tab Sign-In Browser Test</title>
<style>
* { box-sizing: border-box; }
body { margin: 0; padding: 12px; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f3f5f8; color: #1f2d3d; }
body.dark { background: #1d2125; color: #d0d3d6; }
.form-control { display: block; width: 100%; height: 32px; padding: 4px 10px; font-size: 13px; border: 1px solid #cbd5e1; border-radius: 5px; background: #fff; color: #1f2d3d; }
body.dark .form-control { background: #262a2f; border-color: #464e57; color: #e2e8f0; }
.btn { display: inline-flex; align-items: center; justify-content: center; gap: 5px; border: 1px solid #cbd5e1; border-radius: 5px; padding: 5px 10px; font-size: 12px; font-weight: 600; cursor: pointer; background: #fff; color: #1f2d3d; text-decoration: none; }
.btn-primary { background: #337ab7; border-color: #2e6da4; color: #fff; }
.btn-danger { background: #c9302c; border-color: #ac2925; color: #fff; }
.btn-warning { background: #d97706; border-color: #b45309; color: #fff; }
.btn-xs { padding: 2px 7px; font-size: 11px; }
.btn-sm { padding: 4px 10px; font-size: 12px; }
.alert { padding: 9px 12px; border-radius: 6px; border: 1px solid transparent; }
.alert-warning { background: #fdf1df; border-color: #f3d29c; color: #7c4a03; }
.alert-danger { background: #fbe9e8; border-color: #f1bbb9; color: #991b1b; }
body.dark .alert-warning { background: #3f311c; border-color: #6b532c; color: #f6c478; }
body.dark .alert-danger { background: #452325; border-color: #7a3438; color: #f98e8b; }
.label { display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 11px; font-weight: 600; }
.label-info { background: #e5f0fb; color: #1f65a3; }
.label-default { background: #edf0f4; color: #475569; }
.label-warning { background: #fdf1df; color: #8a5000; }
.sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0,0,0,0); }
</style>
</head>
<body>${raw}</body>
</html>`;
}

function buildHistoryPageHtml(origin, rows) {
  const stylesRaw = fs.readFileSync(path.join(REPO, 'resources/views/partials/styles.blade.php'), 'utf8')
    .replace(/\{\{--[\s\S]*?--\}\}/g, '');

  const rowsHtml = rows.map((row) => {
    const sid = row.session_id || '';
    const tsRaw = row.started_at || row.at || '';
    const tsUtcText = tsRaw ? tsRaw.slice(0, 19).replace('T', ' ') + ' UTC' : '—';
    const dur = Number(row.duration_s || 0);
    const durLabel = dur >= 60 ? `${Math.floor(dur / 60)}m ${dur % 60}s` : `${dur}s`;
    const isFail = row.ssh_authenticated === false;
    const statusLabel = isFail ? 'Login failed' : (row.status === 'admin_killed' ? 'Admin killed' : 'Closed');
    const statusCls = (isFail || row.status === 'admin_killed') ? 'label-danger' : 'label-default';
    const tone = statusCls === 'label-danger' ? 'err' : '';
    const notRedacted = row.redacted === false && (row.has_transcript || row.has_cast)
      ? '<br><span class="label label-warning" title="Saved while hiding secrets was turned off">Not redacted</span>'
      : '';
    return `<tr class="wssh-hist-row" data-wssh-tone="${tone}" data-session-id="${escHtml(sid)}" tabindex="0" aria-selected="false">
      <td class="text-nowrap"><time datetime="${escHtml(tsRaw)}" data-wssh-utc="${escHtml(tsRaw)}" title="${escHtml(tsUtcText)}">${escHtml(tsRaw.slice(0, 19).replace('T', ' '))}</time></td>
      <td><a href="${origin}/device/${row.device_id || 10}">${escHtml(row.hostname || '—')}</a>${row.reason ? `<br><small class="text-muted">${escHtml(row.reason)}</small>` : ''}</td>
      <td>${escHtml(row.user || '—')}</td>
      <td class="text-nowrap">${escHtml(durLabel)}</td>
      <td><span class="label ${statusCls}">${escHtml(statusLabel)}</span>${notRedacted}</td>
    </tr>`;
  }).join('');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Session History Browser Test</title>
${stylesRaw}
<style>
* { box-sizing: border-box; }
body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f3f5f8; color: #1f2d3d; }
body.dark { background: #1d2125; color: #d0d3d6; }
.container-fluid { max-width: 1350px; margin: 0 auto; padding: 0 14px; }
.table-responsive { overflow-x: auto; }
.form-control { display: block; height: 32px; padding: 4px 10px; font-size: 13px; border: 1px solid #cbd5e1; border-radius: 5px; background: #fff; color: #1f2d3d; }
body.dark .form-control { background: #262a2f; border-color: #464e57; color: #e2e8f0; }
.btn { display: inline-flex; align-items: center; justify-content: center; gap: 5px; border: 1px solid #cbd5e1; border-radius: 5px; padding: 5px 10px; font-size: 12px; font-weight: 600; cursor: pointer; background: #fff; color: #1f2d3d; text-decoration: none; }
.btn-primary { background: #337ab7; border-color: #2e6da4; color: #fff; }
.btn-xs { padding: 2px 7px; font-size: 11px; }
.btn-sm { padding: 4px 10px; font-size: 12px; }
.alert { padding: 9px 12px; border-radius: 6px; border: 1px solid transparent; }
.alert-warning { background: #fdf1df; border-color: #f3d29c; color: #7c4a03; }
body.dark .alert-warning { background: #3f311c; border-color: #6b532c; color: #f6c478; }
.sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0,0,0,0); }
</style>
</head>
<body>
<div class="container-fluid wssh-wrap wssh-page" data-wssh-history-root data-details-base="${origin}/api/history/__SESSION__/details">
  <nav class="wssh-nav" aria-label="WebSSH navigation">
    <a href="#ws" class="wssh-nav-item"><span>Workspace</span></a>
    <a href="#bulk" class="wssh-nav-item"><span>Bulk Runner</span></a>
    <a href="${origin}/history" class="wssh-nav-item" aria-current="page"><span>History</span></a>
    <a href="#set" class="wssh-nav-item"><span>Settings</span></a>
  </nav>
  <div class="wssh-card">
    <div class="wssh-head">
      <div><h3>Session history</h3><div class="wssh-sub">Who connected, when, and what happened</div></div>
      <div class="wssh-head-actions">
        <span class="label label-info">Admin view · All users</span>
        <a href="${origin}/history/csv" class="btn btn-default btn-sm">Export CSV</a>
      </div>
    </div>
    <form method="GET" action="${origin}/history" class="wssh-hist-filters">
      <input id="wssh-audit-q" type="search" name="q" class="form-control input-sm wssh-hf-grow" placeholder="Device, user, command or ID…">
      <select id="wssh-audit-event" name="event" class="form-control input-sm wssh-hf-sel"><option value="sessions">Sessions (completed)</option></select>
      <input id="wssh-audit-user" type="text" name="user" class="form-control input-sm wssh-hf-sel" placeholder="User" style="width:110px">
      <input id="wssh-audit-device" type="text" name="device" class="form-control input-sm wssh-hf-sel" placeholder="Device or ID" style="width:115px">
      <input id="wssh-audit-from" type="date" name="from" class="form-control input-sm wssh-hf-date" title="From date (UTC)" aria-label="From date (UTC)">
      <input id="wssh-audit-to" type="date" name="to" class="form-control input-sm wssh-hf-date" title="To date (UTC)" aria-label="To date (UTC)">
      <span class="text-muted" style="font-size:10px;white-space:nowrap" title="Date filters use UTC">UTC</span>
      <label style="font-size:12px;font-weight:normal;margin:0;white-space:nowrap"><input type="checkbox" name="problems" value="1"> Only problems</label>
      <button type="submit" class="btn btn-primary btn-sm">Filter</button>
    </form>
    <div id="wssh-hist-layout" class="wssh-hist-layout no-details">
      <div class="table-responsive">
        <table class="wssh-table">
          <thead><tr><th>Started</th><th>Device</th><th>User</th><th>Duration</th><th>Result</th></tr></thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      </div>
      <aside id="wssh-hist-details" class="wssh-hist-details" hidden aria-live="polite" aria-label="Session details">
        <div class="wssh-hist-details-head">
          <h4 id="wssh-hd-title">Session</h4>
          <button type="button" id="wssh-hd-close" class="btn btn-default btn-xs" aria-label="Close session details">×</button>
        </div>
        <div id="wssh-hd-sub" class="wssh-hist-details-sub"></div>
        <div id="wssh-hd-actions" class="wssh-hist-actions"></div>
        <div id="wssh-hd-body"></div>
      </aside>
    </div>
    <div class="wssh-hist-pager"><div></div><div><a href="#older" class="btn btn-default btn-sm">Older →</a></div></div>
  </div>
</div>
<script src="${origin}/assets/webssh-history.js"></script>
</body>
</html>`;
}

async function createSshTarget(hostKey, opts = {}) {
  const resizeEvents = [];
  const authUsers = [];
  const server = new SshServer({ hostKeys: [hostKey] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => {
      if (ctx.username) authUsers.push(ctx.username);
      if (opts.mode === 'otp' && ctx.method === 'keyboard-interactive') {
        ctx.prompt([{ prompt: 'Verification code: ', echo: false }], (answers) => {
          if (answers && answers[0] === '654321') ctx.accept();
          else ctx.reject();
        });
        return;
      }
      if (opts.mode === 'otp' && ctx.method === 'password') {
        ctx.reject(['keyboard-interactive']);
        return;
      }
      if (ctx.method === 'password' && ctx.password === 'goodpass') {
        ctx.accept();
        return;
      }
      ctx.reject(['password']);
    });
    client.on('ready', () => {
      client.on('session', (accept) => {
        const s = accept();
        s.on('pty', (a, _r, info) => {
          resizeEvents.push({ type: 'pty', cols: info.cols, rows: info.rows });
          a?.();
        });
        s.on('window-change', (a, _r, info) => {
          resizeEvents.push({ type: 'resize', cols: info.cols, rows: info.rows });
          a?.();
        });
        s.on('shell', (a) => {
          const ch = a();
          ch.write('core-sw01# ');
          ch.on('data', (d) => ch.write(d));
        });
      });
    });
  });
  const listenPort = opts.listenPort || 0;
  await new Promise((r) => server.listen(listenPort, '127.0.0.1', r));
  return {
    port: server.address().port,
    resizeEvents,
    authUsers,
    close: () => {
      try { server.closeAllConnections?.(); } catch {}
      return new Promise((r) => {
        const t = setTimeout(r, 500);
        server.close(() => { clearTimeout(t); r(); });
      });
    },
  };
}

class CdpClient {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.nextId = 1;
    this.pending = new Map();
    this.errors = [];
    this.ready = new Promise((resolve, reject) => {
      this.ws.addEventListener('open', resolve);
      this.ws.addEventListener('error', reject);
    });
    this.ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message || JSON.stringify(msg.error)));
        else resolve(msg.result);
      } else if (msg.method === 'Runtime.exceptionThrown') {
        this.errors.push(msg.params?.exceptionDetails?.text || 'exception');
      }
    });
  }
  async send(method, params = {}) {
    await this.ready;
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async eval(expression) {
    const res = await this.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (res.exceptionDetails) {
      throw new Error(`Eval error: ${res.exceptionDetails.text}`);
    }
    return res.result?.value;
  }
  async waitFor(expression, label, timeoutMs = 8000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (await this.eval(expression)) return;
      await new Promise((r) => setTimeout(r, 80));
    }
    throw new Error(`Timed out waiting for: ${label}`);
  }
  async shot(name) {
    if (!SHOT_DIR) return;
    const res = await this.send('Page.captureScreenshot', { format: 'png' });
    fs.writeFileSync(path.join(SHOT_DIR, `${name}.png`), Buffer.from(res.data, 'base64'));
  }
  close() {
    try { this.ws.close(); } catch {}
  }
}

async function main() {
  const { privateKey: keyA } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
  });
  const { privateKey: keyB } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
  });

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wssh-browser4b-'));
  const sshMain = await createSshTarget(keyA, { mode: 'password' });
  const sshOtp = await createSshTarget(keyA, { mode: 'otp' });
  let sshChanged = null;

  let currentSshPort = sshMain.port;
  const { httpServer: proxyServer, shutdown: proxyShutdown } = createProxyServer({
    secret: SECRET,
    auditDir: tmpDir,
    strictHostKey: false,
    allowLegacyCrypto: false,
    idleTimeoutSeconds: 60,
    maxSessions: 20,
    wsPingIntervalMs: 30000,
    rateLimitMax: 200,
  });
  await new Promise((r) => proxyServer.listen(0, '127.0.0.1', r));
  const proxyPort = proxyServer.address().port;

  const sid1 = 'aaaaaaaa-bbbb-4ccc-8ddd-000000000001';
  const sidXss = 'aaaaaaaa-bbbb-4ccc-8ddd-000000000002';
  const sidOldYear = 'aaaaaaaa-bbbb-4ccc-8ddd-000000000003';
  const currentYear = new Date().getFullYear();
  const prevYear = currentYear - 1;
  const historyRows = [
    {
      session_id: sid1,
      device_id: 10,
      hostname: 'core-sw01.example',
      host: '10.0.0.10',
      port: 2222,
      jump_host: 'bastion.example',
      user: 'alice',
      ssh_user: 'netops',
      auth_method: 'saved_key',
      approver_user: 'secadmin',
      reason: 'CHG-4501',
      started_at: `${currentYear}-10-01T14:20:00Z`,
      ended_at: `${currentYear}-10-01T14:25:10Z`,
      duration_s: 310,
      status: 'client_closed',
      has_transcript: true,
      has_cast: true,
      redacted: false,
    },
    {
      session_id: sidXss,
      device_id: 11,
      hostname: '<img src=x onerror=window.__xss=1>',
      host: '10.0.0.11',
      port: 22,
      user: 'bob',
      ssh_user: 'admin',
      auth_method: 'password',
      reason: '<script>window.__xss=2</script>',
      started_at: `${currentYear}-10-01T12:00:00Z`,
      ended_at: `${currentYear}-10-01T12:01:00Z`,
      duration_s: 60,
      status: 'admin_killed',
      has_transcript: false,
      has_cast: false,
      redacted: true,
    },
    {
      session_id: sidOldYear,
      device_id: 12,
      hostname: 'old-sw01.example',
      host: '10.0.0.12',
      port: 22,
      user: 'ana',
      ssh_user: 'ops',
      auth_method: 'password',
      started_at: `${prevYear}-12-28T12:20:00Z`,
      ended_at: `${prevYear}-12-29T08:05:00Z`,
      duration_s: 71100,
      status: 'ws_error',
      error: 'socket reset',
      has_transcript: false,
      has_cast: false,
      redacted: true,
    },
  ];
  const detailsMap = {
    [sid1]: {
      session: historyRows[0],
      timeline: [
        { event: 'approval_requested', at: `${currentYear}-10-01T14:18:00Z`, user: 'alice', reason: 'CHG-4501' },
        { event: 'approval_approved', at: `${currentYear}-10-01T14:19:00Z`, approver_user: 'secadmin' },
        { event: 'session_start', at: `${currentYear}-10-01T14:20:00Z`, auth_method: 'saved_key' },
        { event: 'session_end', ended_at: `${currentYear}-10-01T14:25:10Z`, user: 'alice', status: 'client_closed' },
      ],
      truncated: true,
      links: { cast: '#cast', transcript: '#transcript', download: '#download', device: '#device' },
    },
    [sidXss]: {
      session: historyRows[1],
      timeline: [
        { event: 'session_start', at: `${currentYear}-10-01T12:00:00Z`, auth_method: 'password' },
        { event: 'session_end', ended_at: `${currentYear}-10-01T12:01:00Z`, user: 'bob', status: 'admin_killed', killed_by: '<img src=x onerror=window.__xss=3>' },
      ],
      truncated: false,
      links: { cast: null, transcript: null, download: null, device: '#device' },
    },
    [sidOldYear]: {
      session: historyRows[2],
      timeline: [
        { event: 'session_start', at: `${prevYear}-12-28T12:20:00Z`, auth_method: 'password' },
        { event: 'session_end', ended_at: `${prevYear}-12-29T08:05:00Z`, user: 'ana', status: 'ws_error', error: 'socket reset' },
      ],
      truncated: false,
      links: { cast: null, transcript: null, download: null, device: '#device' },
    },
  };

  let origin = '';
  const webServer = http.createServer((req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    if (u.pathname.startsWith('/assets/')) {
      const f = path.basename(u.pathname);
      const full = path.join(ASSETS_DIR, f);
      if (!fs.existsSync(full)) { res.writeHead(404); res.end(); return; }
      const mime = f.endsWith('.css') ? 'text/css' : 'application/javascript';
      res.writeHead(200, { 'Content-Type': mime });
      fs.createReadStream(full).pipe(res);
      return;
    }
    if (u.pathname === '/device') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(buildDeviceTabHtml(origin, { sshPort: currentSshPort }));
      return;
    }
    if (u.pathname === '/history') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(buildHistoryPageHtml(origin, historyRows));
      return;
    }
    if (u.pathname === '/api/ticket' && req.method === 'POST') {
      const now = Math.floor(Date.now() / 1000);
      const tok = signTicket({
        typ: 'ssh',
        jti: crypto.randomBytes(12).toString('hex'),
        uid: 1,
        user: 'admin',
        device_id: 10,
        hostname: 'core-sw01.example',
        host: '127.0.0.1',
        port: currentSshPort,
        legacy: false,
        allow_trust_new_hostkey: false,
        iat: now,
        exp: now + 60,
      }, SECRET);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ticket: tok, ws_path: '/plugin/webssh/ws', host: '127.0.0.1', port: currentSshPort }));
      return;
    }
    if (u.pathname.startsWith('/api/history/') && u.pathname.endsWith('/details')) {
      const sid = u.pathname.split('/')[3];
      if (detailsMap[sid]) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(detailsMap[sid]));
      } else {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Session not found.' }));
      }
      return;
    }
    if (u.pathname === '/api/active' || u.pathname === '/api/device-history') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ sessions: [], rows: [] }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{}');
  });

  // Forward WebSocket upgrade /plugin/webssh/ws directly to our real proxy server.
  webServer.on('upgrade', (req, socket, head) => {
    const net = requireFromProxy('node:net');
    const upstream = net.connect(proxyPort, '127.0.0.1', () => {
      upstream.write(`${req.method} ${req.url} HTTP/1.1\r\nHost: 127.0.0.1:${proxyPort}\r\n`);
      for (let i = 0; i < req.rawHeaders.length; i += 2) {
        if (req.rawHeaders[i].toLowerCase() !== 'host') {
          upstream.write(`${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}\r\n`);
        }
      }
      upstream.write('\r\n');
      if (head && head.length) upstream.write(head);
      socket.pipe(upstream).pipe(socket);
    });
    upstream.on('error', () => socket.destroy());
    socket.on('error', () => upstream.destroy());
  });

  await new Promise((r) => webServer.listen(0, '127.0.0.1', r));
  const webPort = webServer.address().port;
  origin = `http://127.0.0.1:${webPort}`;

  const chromeBin = findChrome();
  const chromeProc = spawn(chromeBin, [
    '--headless=new',
    '--no-sandbox',
    '--disable-gpu',
    '--remote-debugging-port=0',
    `--user-data-dir=${path.join(tmpDir, 'chrome')}`,
    'about:blank',
  ], { stdio: ['ignore', 'ignore', 'pipe'] });

  const devToolsUrl = await new Promise((resolve, reject) => {
    let buf = '';
    const timer = setTimeout(() => reject(new Error('Chrome DevTools startup timeout')), 10000);
    chromeProc.stderr.on('data', (chunk) => {
      buf += chunk.toString();
      const m = buf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (m) { clearTimeout(timer); resolve(m[1]); }
    });
  });

  const targetsResp = await fetch(devToolsUrl.replace(/^ws:/, 'http:').replace(/\/devtools\/browser\/.*$/, '/json/list'));
  const targets = await targetsResp.json();
  const pageTarget = targets.find((t) => t.type === 'page') || targets[0];
  const cdp = new CdpClient(pageTarget.webSocketDebuggerUrl);
  await cdp.send('Runtime.enable');
  await cdp.send('Page.enable');

  try {
    // ── PART 1: Device tab sign-in card (1280px light/dark + 390px light/dark) ──
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 820, deviceScaleFactor: 1, mobile: false });
    await cdp.send('Page.navigate', { url: `${origin}/device` });
    // Wait until initial document & scripts are ready
    await cdp.waitFor('document.readyState === "complete" && Boolean(document.getElementById("wssh-otp-box")) && Boolean(document.getElementById("wssh-signin-overlay"))', 'device tab loaded');

    // Password manager attributes present
    const pmAttrs = await cdp.eval(`({
      uName: document.getElementById('wssh-user').getAttribute('name'),
      uAuto: document.getElementById('wssh-user').getAttribute('autocomplete'),
      pName: document.getElementById('wssh-pass').getAttribute('name'),
      pAuto: document.getElementById('wssh-pass').getAttribute('autocomplete'),
      notesAboveCard: Boolean(document.getElementById('wssh-device-context-banner').compareDocumentPosition(document.getElementById('wssh-signin-overlay')) & Node.DOCUMENT_POSITION_FOLLOWING),
    })`);
    assert.equal(pmAttrs.uName, 'username');
    assert.equal(pmAttrs.uAuto, 'username');
    assert.equal(pmAttrs.pName, 'password');
    assert.equal(pmAttrs.pAuto, 'current-password');
    assert.equal(pmAttrs.notesAboveCard, true, 'pre-connection banner must appear above the sign-in card');

    await cdp.shot('device-signin-1280-light');
    await cdp.eval('document.body.classList.add("dark")');
    await cdp.shot('device-signin-1280-dark');
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await cdp.shot('device-signin-390-dark');
    await cdp.eval('document.body.classList.remove("dark")');
    await cdp.shot('device-signin-390-light');
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 820, deviceScaleFactor: 1, mobile: false });
    console.log('PASS Device tab sign-in card layout, password-manager attributes, and screenshots');

    // Wrong password → inline error inside card, password cleared AND focus returns to password input
    await cdp.eval(`
      document.getElementById('wssh-notes-ack').checked = true;
      document.getElementById('wssh-user').value = 'admin';
      document.getElementById('wssh-pass').value = 'wrongpass';
      document.getElementById('wssh-connect-form').requestSubmit();
    `);
    await cdp.waitFor('!document.getElementById("wssh-error").hidden && !document.getElementById("wssh-error").textContent.includes("Ticket request") && /auth|password|failed|denied/i.test(document.getElementById("wssh-error").textContent)', 'wrong password SSH auth error shown');
    const pwAfterErr = await cdp.eval('({ val: document.getElementById("wssh-pass").value, activeId: document.activeElement?.id || "" })');
    assert.equal(pwAfterErr.val, '', 'password must be cleared after failed login');
    assert.equal(pwAfterErr.activeId, 'wssh-pass', 'Item 1: focus must return to password field after wrong password');
    console.log('PASS Wrong password shows inline error in card, clears password, and focuses password field');

    // Correct login → overlay hidden, terminal focused, first resize sent to real SSH server
    await cdp.eval(`
      document.getElementById('wssh-pass').value = 'goodpass';
      document.getElementById('wssh-connect-form').requestSubmit();
    `);
    await cdp.waitFor('document.getElementById("wssh-signin-overlay").hidden === true', 'connected hides overlay');
    await new Promise((r) => setTimeout(r, 300));
    const afterConn = await cdp.eval(`({
      pwEmpty: document.getElementById('wssh-pass').value === '',
      termFocused: Boolean(document.activeElement && document.activeElement.closest('.wssh-term-pane')),
      status: document.querySelector('[data-wssh-status]').getAttribute('data-state'),
    })`);
    assert.equal(afterConn.pwEmpty, true, 'password cleared after connecting');
    assert.equal(afterConn.termFocused, true, 'terminal must receive focus after connecting');
    assert.ok(sshMain.resizeEvents.length > 0 && sshMain.resizeEvents[0].cols >= 20 && sshMain.resizeEvents[0].rows >= 5,
      `SSH server must receive first resize, got ${JSON.stringify(sshMain.resizeEvents)}`);
    console.log('PASS Correct login hides card, clears password, focuses terminal, and sends first resize');

    // Item 1: Disconnect → terminal stays visible (overlay hidden!), compact reconnect bar ABOVE terminal,
    // same username, empty password, password input focused, "More options" opens full card.
    await cdp.eval('document.getElementById("wssh-bar-disconnect").click()');
    await cdp.waitFor('document.querySelector("[data-wssh-status]").getAttribute("data-state") === "idle"', 'disconnect finishes');
    await new Promise((r) => setTimeout(r, 150));
    const afterDisc = await cdp.eval(`(() => {
      const ov = document.getElementById('wssh-signin-overlay');
      const bar = document.querySelector('.wssh-reconnect-bar:not([hidden])');
      const pw = bar ? bar.querySelector('input[type="password"]') : null;
      const usr = bar ? bar.querySelector('input[type="text"]') : null;
      const more = bar ? bar.querySelector('[data-wssh-reconnect-more]') : null;
      const btn = bar ? bar.querySelector('[data-wssh-reconnect-go]') : null;
      return {
        overlayHidden: Boolean(ov && ov.hidden),
        hasBar: Boolean(bar),
        barText: bar ? bar.textContent : '',
        user: usr ? usr.value : '',
        pw: pw ? pw.value : 'MISSING',
        pwFocused: Boolean(pw && document.activeElement === pw),
        hasMore: Boolean(more),
        btnText: btn ? btn.textContent.trim() : '',
      };
    })()`);
    assert.equal(afterDisc.overlayHidden, true, 'Item 1: overlay must stay hidden after disconnect so last output remains readable');
    assert.equal(afterDisc.hasBar, true, 'Item 1: compact reconnect bar must appear above terminal after disconnect');
    assert.equal(afterDisc.user, 'admin', 'Item 1: username kept for reconnect');
    assert.equal(afterDisc.pw, '', 'Item 1: password stays empty after disconnect');
    assert.equal(afterDisc.pwFocused, true, 'Item 1: focus moves to password field in reconnect bar');
    assert.equal(afterDisc.hasMore, true, 'Item 1: reconnect bar includes More options button');
    assert.match(afterDisc.btnText, /Reconnect/i, 'Item 1: button shows Reconnect');
    assert.match(afterDisc.barText, /closed/i, 'Item 1: plain-language reason shown');
    await cdp.shot('device-disconnected-1280-light');
    await cdp.eval('document.body.classList.add("dark")');
    await cdp.shot('device-disconnected-1280-dark');
    await cdp.eval('document.body.classList.remove("dark")');
    console.log('PASS Item 1: Disconnect keeps terminal visible with compact reconnect bar, reason, password focus, and screenshots');

    // Open "More options" from reconnect bar → opens full card for Changed host key test
    await cdp.eval('document.querySelector(".wssh-reconnect-bar:not([hidden]) [data-wssh-reconnect-more]").click()');
    await cdp.waitFor('document.getElementById("wssh-signin-overlay").hidden === false', 'More options opens full card');

    // Item 7: Changed host key → replace sshMain with keyB on the SAME port so known_hosts detects a key change.
    // Must show ONLY hostkey banner (no duplicate #wssh-error!) and wrap long fingerprints inside the card.
    const savedPort = sshMain.port;
    await sshMain.close();
    sshChanged = await createSshTarget(keyB, { mode: 'password', listenPort: savedPort });
    currentSshPort = savedPort;
    await cdp.eval(`
      document.getElementById('wssh-pass').value = 'goodpass';
      document.getElementById('wssh-connect-form').requestSubmit();
    `);
    await cdp.waitFor('!document.getElementById("wssh-hostkey-banner").hidden && document.getElementById("wssh-hostkey-msg").textContent.includes("changed")', 'changed host key banner shown');
    await new Promise((r) => setTimeout(r, 150));
    const hkCheck = await cdp.eval(`(() => {
      const b = document.getElementById('wssh-hostkey-banner');
      const m = document.getElementById('wssh-hostkey-msg');
      const e = document.getElementById('wssh-error');
      return {
        inCard: Boolean(b.closest('#wssh-connect-form')),
        errHidden: Boolean(e.hidden),
        overflows: m.scrollWidth > b.clientWidth + 1,
      };
    })()`);
    assert.equal(hkCheck.inCard, true, 'changed host key banner must appear inside the sign-in card');
    assert.equal(hkCheck.errHidden, true, 'Item 7: duplicate #wssh-error must NOT appear alongside host key banner');
    assert.equal(hkCheck.overflows, false, 'Item 7: long fingerprints must wrap cleanly inside host key banner');
    console.log('PASS Item 7: Changed host key shows single wrapped warning banner inside sign-in card');

    // Item 2: Split view — pane 1 connected & pane 2 new (and reverse, plus OTP in pane 2 while pane 1 stays in use)
    const sshSplit = await createSshTarget(keyA, { mode: 'password' });
    currentSshPort = sshSplit.port;
    await cdp.send('Page.navigate', { url: `${origin}/device` });
    await cdp.waitFor('document.readyState === "complete" && Boolean(document.getElementById("wssh-notes-ack")) && Boolean(document.getElementById("wssh-otp-box"))', 'device tab reloaded for split test');
    await cdp.eval(`
      document.getElementById('wssh-notes-ack').checked = true;
      document.getElementById('wssh-user').value = 'admin';
      document.getElementById('wssh-pass').value = 'goodpass';
      document.getElementById('wssh-connect-form').requestSubmit();
    `);
    await cdp.waitFor('document.getElementById("wssh-signin-overlay").hidden === true', 'pane 1 connected');
    await cdp.eval('document.getElementById("wssh-split-toggle").click()');
    await cdp.waitFor('document.querySelectorAll(".wssh-term-pane").length === 2 && document.getElementById("wssh-signin-overlay").hidden === false', 'split opened pane 2 with sign-in card');
    const splitDir1 = await cdp.eval(`(() => {
      const panes = Array.from(document.querySelectorAll('.wssh-term-pane'));
      const ov = document.getElementById('wssh-signin-overlay');
      const r1 = panes[0].getBoundingClientRect();
      const ovR = ov.getBoundingClientRect();
      return {
        paneCount: panes.length,
        ovInsidePane2: panes[1].contains(ov),
        ovCoversPane1: ovR.left < r1.right - 5,
      };
    })()`);
    assert.equal(splitDir1.ovInsidePane2, true, 'Item 2: sign-in card must mount inside pane 2');
    assert.equal(splitDir1.ovCoversPane1, false, 'Item 2: sign-in card in pane 2 must NOT cover connected pane 1');
    await cdp.shot('device-split-1280-light');
    await cdp.eval('document.body.classList.add("dark")');
    await cdp.shot('device-split-1280-dark');
    await cdp.eval('document.body.classList.remove("dark")');

    // Start OTP login in pane 2, switch back to pane 1 while pane 2 shows its own OTP box!
    currentSshPort = sshOtp.port;
    await cdp.eval(`
      document.getElementById('wssh-user').value = 'admin';
      document.getElementById('wssh-pass').value = 'unused';
      document.getElementById('wssh-connect-form').requestSubmit();
    `);
    await cdp.waitFor('Boolean(document.querySelectorAll(".wssh-term-pane")[1].querySelector(".wssh-pane-otp:not([hidden])"))', 'Item 2: OTP box visible inside pane 2');
    // Click inside pane 1's terminal host and verify pane 1 accepts focus while pane 2 still shows its OTP box.
    await cdp.eval('document.querySelectorAll(".wssh-term-pane")[0].querySelector(".wssh-term-host").dispatchEvent(new MouseEvent("mousedown", { bubbles: true }))');
    await new Promise((r) => setTimeout(r, 120));
    const splitOtpCheck = await cdp.eval(`(() => {
      const panes = Array.from(document.querySelectorAll('.wssh-term-pane'));
      const otpIn2 = panes[1].querySelector('.wssh-pane-otp:not([hidden])');
      const ov = document.getElementById('wssh-signin-overlay');
      return {
        pane1Focused: Boolean(document.activeElement && panes[0].contains(document.activeElement)),
        ovHidden: Boolean(ov.hidden),
        otpStillInPane2: Boolean(otpIn2),
      };
    })()`);
    assert.equal(splitOtpCheck.pane1Focused, true, 'Item 2: pane 1 must stay typeable while pane 2 waits for OTP');
    assert.equal(splitOtpCheck.ovHidden, true, 'Item 2: sign-in overlay must hide when switching back to connected pane 1');
    assert.equal(splitOtpCheck.otpStillInPane2, true, 'Item 2: pane 2 OTP prompt stays visible in pane 2');

    // v0.36.0 reconnect bug test: finish OTP in inactive pane 2 → pane 2 becomes active & its terminal gets focus!
    await cdp.eval(`
      const otpBox2 = document.querySelectorAll('.wssh-term-pane')[1].querySelector('.wssh-pane-otp');
      otpBox2.querySelector('input').value = '654321';
      otpBox2.querySelector('button.btn-primary').click();
    `);
    await cdp.waitFor('!document.querySelectorAll(".wssh-term-pane")[1].querySelector(".wssh-pane-otp:not([hidden])")', 'pane 2 OTP finished');
    await new Promise((r) => setTimeout(r, 200));
    const afterInactiveOtp = await cdp.eval(`(() => {
      const p2 = document.querySelectorAll('.wssh-term-pane')[1];
      return {
        p2Active: p2.classList.contains('is-focused'),
        p2Focused: Boolean(document.activeElement && p2.contains(document.activeElement)),
      };
    })()`);
    assert.equal(afterInactiveOtp.p2Active, true, 'v0.36.0: completing OTP in inactive pane 2 must make pane 2 active');
    assert.equal(afterInactiveOtp.p2Focused, true, 'v0.36.0: completing OTP in inactive pane 2 must focus pane 2 terminal');

    // Now disconnect pane 2, switch focus to pane 1, type a DIFFERENT username in pane 2's reconnect bar,
    // press Reconnect while pane 1 is active, and verify SSH server receives NEW username "netops3" (not "admin").
    currentSshPort = sshSplit.port;
    sshSplit.authUsers.length = 0;
    await cdp.eval('document.getElementById("wssh-bar-disconnect").click()');
    await cdp.waitFor('!document.querySelectorAll(".wssh-term-pane")[1].querySelector(".wssh-reconnect-bar").hidden', 'pane 2 disconnected with reconnect bar');
    await cdp.eval('document.querySelectorAll(".wssh-term-pane")[0].querySelector(".wssh-term-host").dispatchEvent(new MouseEvent("mousedown", { bubbles: true }))');
    await new Promise((r) => setTimeout(r, 80));
    await cdp.eval(`
      const rb2 = document.querySelectorAll('.wssh-term-pane')[1].querySelector('.wssh-reconnect-bar');
      rb2.querySelector('.wssh-rb-user').value = 'netops3';
      rb2.querySelector('.wssh-rb-user').dispatchEvent(new Event('input', { bubbles: true }));
      rb2.querySelector('.wssh-rb-pass').value = 'goodpass';
      rb2.querySelector('[data-wssh-reconnect-go]').click();
    `);
    await cdp.waitFor('document.querySelector("[data-wssh-status]").getAttribute("data-state") === "connected" && document.querySelectorAll(".wssh-term-pane")[1].querySelector(".wssh-reconnect-bar").hidden === true && document.getElementById("wssh-signin-overlay").hidden === true', 'pane 2 reconnected with new username');
    assert.ok(sshSplit.authUsers.includes('netops3'), `v0.36.0: SSH server must receive new username netops3, got ${JSON.stringify(sshSplit.authUsers)}`);

    // Disconnect again, switch focus to pane 1, change username to "netops2", click "More options" → card keeps "netops2"!
    await cdp.eval('document.getElementById("wssh-bar-disconnect").click()');
    await cdp.waitFor('!document.querySelectorAll(".wssh-term-pane")[1].querySelector(".wssh-reconnect-bar").hidden', 'pane 2 disconnected for More options test');
    await cdp.eval('document.querySelectorAll(".wssh-term-pane")[0].querySelector(".wssh-term-host").dispatchEvent(new MouseEvent("mousedown", { bubbles: true }))');
    await new Promise((r) => setTimeout(r, 80));
    await cdp.eval(`
      const rb2b = document.querySelectorAll('.wssh-term-pane')[1].querySelector('.wssh-reconnect-bar');
      rb2b.querySelector('.wssh-rb-user').value = 'netops2';
      rb2b.querySelector('.wssh-rb-user').dispatchEvent(new Event('input', { bubbles: true }));
      rb2b.querySelector('[data-wssh-reconnect-more]').click();
    `);
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(await cdp.eval('document.getElementById("wssh-user").value'), 'netops2', 'v0.36.0: More options must keep changed username');
    console.log('PASS v0.36.0 reconnect bug: changed username preserved in Reconnect + More options, and inactive OTP focuses its pane');

    // Item 2 (reverse direction): pane 1 new (never connected), pane 2 connected → card covers ONLY pane 1!
    currentSshPort = sshSplit.port;
    await cdp.send('Page.navigate', { url: `${origin}/device` });
    await cdp.waitFor('document.readyState === "complete" && Boolean(document.getElementById("wssh-notes-ack")) && Boolean(document.getElementById("wssh-split-toggle"))', 'device tab reloaded for reverse split');
    await cdp.eval(`
      document.getElementById('wssh-notes-ack').checked = true;
      document.getElementById('wssh-split-toggle').click();
    `);
    await cdp.waitFor('document.querySelectorAll(".wssh-term-pane").length === 2', 'two panes opened for reverse split');
    await cdp.eval(`
      document.getElementById('wssh-user').value = 'admin';
      document.getElementById('wssh-pass').value = 'goodpass';
      document.getElementById('wssh-connect-form').requestSubmit();
    `);
    await cdp.waitFor('document.getElementById("wssh-signin-overlay").hidden === true', 'pane 2 connected in reverse split');
    // Switch back to pane 1 (never connected) → overlay must mount inside pane 1 and NOT cover pane 2!
    await cdp.eval('document.querySelectorAll(".wssh-term-pane")[0].querySelector(".wssh-pane-idle-hint").click()');
    await cdp.waitFor('!document.getElementById("wssh-signin-overlay").hidden', 'pane 1 card shown in reverse split');
    const splitDir2 = await cdp.eval(`(() => {
      const panes = Array.from(document.querySelectorAll('.wssh-term-pane'));
      const ov = document.getElementById('wssh-signin-overlay');
      const r2 = panes[1].getBoundingClientRect();
      const ovR = ov.getBoundingClientRect();
      return {
        ovInsidePane1: panes[0].contains(ov),
        ovCoversPane2: ovR.right > r2.left + 5,
      };
    })()`);
    assert.equal(splitDir2.ovInsidePane1, true, 'Item 2 reverse: sign-in card must mount inside pane 1');
    assert.equal(splitDir2.ovCoversPane2, false, 'Item 2 reverse: sign-in card in pane 1 must NOT cover connected pane 2');
    await sshSplit.close();
    console.log('PASS Item 2: Split view keeps connected pane visible/typeable in BOTH directions and isolates OTP per pane');

    // One-time code (keyboard-interactive) → inline OTP box inside card (no window.prompt!)
    currentSshPort = sshOtp.port;
    // Navigate fresh to reset trusted host key warning and connect to OTP server
    await cdp.send('Page.navigate', { url: `${origin}/device` });
    await cdp.waitFor('document.readyState === "complete" && Boolean(document.getElementById("wssh-notes-ack")) && Boolean(document.getElementById("wssh-otp-box")) && Boolean(document.getElementById("wssh-terminal").querySelector(".xterm"))', 'device tab reloaded for OTP');
    await cdp.eval(`
      window.__promptCalled = false;
      window.prompt = () => { window.__promptCalled = true; return '000000'; };
      document.getElementById('wssh-notes-ack').checked = true;
      document.getElementById('wssh-user').value = 'admin';
      document.getElementById('wssh-pass').value = 'unused';
      document.getElementById('wssh-connect-form').requestSubmit();
    `);
    await cdp.waitFor('Boolean(document.querySelector(".wssh-pane-otp:not([hidden]) input"))', 'inline OTP prompt shown');
    assert.equal(await cdp.eval('window.__promptCalled'), false, 'must use inline OTP box instead of window.prompt');
    await cdp.eval(`
      const box = document.querySelector('.wssh-pane-otp:not([hidden])');
      box.querySelector('input').value = '654321';
      box.querySelector('button.btn-primary').click();
    `);
    await cdp.waitFor('document.getElementById("wssh-signin-overlay").hidden === true && !document.querySelector(".wssh-pane-otp:not([hidden])")', 'OTP login connected');
    console.log('PASS Inline one-time code prompt connects without window.prompt()');

    // ── PART 2: Session History + details panel (1280px light/dark + 390px light/dark) ──
    await cdp.send('Page.navigate', { url: `${origin}/history` });
    await cdp.waitFor('document.readyState === "complete" && Boolean(document.querySelector(".wssh-hist-row"))', 'history page loaded');

    // Local time shown, UTC in title
    const timeCheck = await cdp.eval(`(() => {
      const t = document.querySelector('time[data-wssh-utc]');
      return { text: t ? t.textContent : '', title: t ? t.getAttribute('title') : '' };
    })()`);
    assert.ok(timeCheck.title.endsWith('UTC'), `time title must show UTC, got ${timeCheck.title}`);
    assert.ok(timeCheck.text.length > 0 && !timeCheck.text.includes('T'), `time text must be formatted local time, got ${timeCheck.text}`);

    // Click row → details panel opens with timeline, Replay/Read/Download, Not redacted warning
    await cdp.eval('document.querySelector(".wssh-hist-row").click()');
    await cdp.waitFor('!document.getElementById("wssh-hist-details").hidden && document.querySelectorAll(".wssh-tl-row").length === 4', 'details panel opened with 4 timeline rows');
    const detCheck = await cdp.eval(`({
      title: document.getElementById('wssh-hd-title').textContent,
      actions: document.getElementById('wssh-hd-actions').textContent,
      body: document.getElementById('wssh-hd-body').textContent,
      urlHasSession: new URL(window.location.href).searchParams.get('session'),
    })`);
    assert.equal(detCheck.title, 'core-sw01.example');
    assert.match(detCheck.actions, /Replay/);
    assert.match(detCheck.actions, /Read/);
    assert.match(detCheck.actions, /Download/);
    assert.match(detCheck.body, /Not redacted/);
    assert.match(detCheck.body, /Approval requested/);
    assert.match(detCheck.body, /Only the first 200 events are shown\./, 'Item 4: truncated notice must be rendered');
    assert.match(detCheck.body, /10\.0\.0\.10:2222/, 'Item 6: address and port shown in details');
    assert.match(detCheck.body, /saved_key/, 'Item 6: login method shown in details');
    assert.match(detCheck.body, /secadmin/, 'Item 6: approver shown in details');
    assert.equal(detCheck.urlHasSession, sid1);

    await cdp.shot('history-details-1280-light');
    await cdp.eval('document.body.classList.add("dark")');
    await cdp.shot('history-details-1280-dark');
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await cdp.shot('history-details-390-dark');
    await cdp.eval('document.body.classList.remove("dark")');
    await cdp.shot('history-details-390-light');
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 820, deviceScaleFactor: 1, mobile: false });
    console.log('PASS History details panel opens on row click with local time, UTC hover, timeline, metadata, truncated notice, and screenshots');

    // Item 5 + Item 3: Previous-year session shows year in list, date in multi-day timeline, and clear ws_error text
    await cdp.send('Page.navigate', { url: `${origin}/history?session=${sidOldYear}` });
    await cdp.waitFor('document.readyState === "complete" && Boolean(document.getElementById("wssh-hist-details")) && !document.getElementById("wssh-hist-details").hidden && document.getElementById("wssh-hd-title").textContent === "old-sw01.example"', 'old-year session loaded');
    const oldCheck = await cdp.eval(`({
      rowTime: document.querySelector('[data-session-id="${sidOldYear}"] time')?.textContent || '',
      tlText: document.getElementById('wssh-hd-body')?.textContent || '',
    })`);
    assert.ok(oldCheck.rowTime.includes(String(prevYear)), `Item 5: previous-year row must include ${prevYear}, got "${oldCheck.rowTime}"`);
    assert.match(oldCheck.tlText, /Dec|12\/28|28/, 'Item 5: multi-day timeline must show date on events');
    assert.match(oldCheck.tlText, /Connection lost/i, 'Item 3: ws_error must show Connection lost');
    assert.match(oldCheck.tlText, /socket reset/i, 'Item 3: error text appended');
    assert.ok(!oldCheck.tlText.includes('Closed by ana'), 'Item 3: ws_error must not show Closed by ana');
    console.log('PASS Item 5 & 3: Previous-year dates show year, multi-day timeline shows dates, and ws_error renders properly');

    // Reload with ?session=<sid1> → auto-opens details
    await cdp.send('Page.navigate', { url: `${origin}/history?session=${sid1}` });
    await cdp.waitFor('document.readyState === "complete" && Boolean(document.getElementById("wssh-hist-details")) && !document.getElementById("wssh-hist-details").hidden && document.getElementById("wssh-hd-title").textContent === "core-sw01.example"', 'reload with ?session= auto-opens');
    console.log('PASS Reloading ?session=<id> reopens session details');

    // Unknown session ID → short message inside panel (not error page)
    await cdp.send('Page.navigate', { url: `${origin}/history?session=ffffffff-ffff-4fff-8fff-ffffffffffff` });
    await cdp.waitFor('document.readyState === "complete" && Boolean(document.getElementById("wssh-hist-details")) && !document.getElementById("wssh-hist-details").hidden && document.getElementById("wssh-hd-body").textContent.includes("does not exist")', 'unknown session shows short message');
    console.log('PASS Unknown ?session=<id> shows short message in details panel');

    // XSS literal text check (both table and details panel)
    await cdp.send('Page.navigate', { url: `${origin}/history?session=${sidXss}` });
    await cdp.waitFor('document.readyState === "complete" && Boolean(document.getElementById("wssh-hist-details")) && !document.getElementById("wssh-hist-details").hidden && document.getElementById("wssh-hd-title").textContent.includes("<img")', 'XSS session rendered literally');
    const xssVal = await cdp.eval('window.__xss || 0');
    assert.equal(xssVal, 0, 'XSS payload must never execute');
    console.log('PASS XSS strings render strictly as text in table and details panel');

    assert.equal(cdp.errors.length, 0, `Unexpected browser JS errors: ${cdp.errors.join('; ')}`);
    console.log('ALL PR 4b browser tests passed with 0 JS errors.');
  } finally {
    cdp.close();
    chromeProc.kill('SIGTERM');
    await new Promise((r) => setTimeout(r, 250));
    try { chromeProc.kill('SIGKILL'); } catch {}
    await webServer.close?.();
    if (typeof proxyShutdown === 'function') await proxyShutdown();
    else proxyServer.close();
    try { await sshMain.close(); } catch {}
    await sshOtp.close();
    if (sshChanged) await sshChanged.close();
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
