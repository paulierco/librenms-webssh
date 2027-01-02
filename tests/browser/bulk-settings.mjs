/**
 * Real headless Chrome + real proxy + multiple real recording SSH servers browser test
 * for PR 4c (v0.36.0) + PR #45 review fixes (items 1-6):
 *   - 4.6 Bulk Runner grouped results, distinct answer groups, no prompt guessing,
 *     exact command_sent retry safety, attempt history & export, job-specific Save snapshot,
 *     original auth method + pasted/saved key re-prompt on retry, DANGER_RE confirm on retry,
 *     differences after line 2,000, XSS safety, and 1280/390 light/dark screenshots.
 *   - 4.7 Settings hash-routed sections, legacy #wssh-recordings-policy-card link, non-admin
 *     exclusion of admin sections, unsaved-changes guard, delete confirm naming item,
 *     secret-free System status with Unknown (never On/Off) when proxy offline or older,
 *     real proxy flags via /internal/status, and 1280/390 light/dark screenshots.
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
const { Server: SshServer, utils: sshUtils } = requireFromProxy('ssh2');
const { createProxyServer } = await import(path.join(PROXY_DIR, 'src/server.js'));
const { HostKeyStore } = await import(path.join(PROXY_DIR, 'src/hostkeys.js'));

const SECRET = 'browser-test-bulk-secret-0123456789abcdefghijklmnopqrstuvwxyz';
const INTERNAL_TOKEN = 'browser-test-internal-tok-0123456789abcdef';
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

function escHtml(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

async function createExecSshServer(hostKey, opts) {
  const execCommands = [];
  const server = new SshServer({ hostKeys: [hostKey] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => {
      if (opts.rejectAuth) { ctx.reject(['password']); return; }
      if (opts.acceptAnyAuth) { ctx.accept(); return; }
      if (ctx.method === 'password' && ctx.password === 'bulkpass') { ctx.accept(); return; }
      if (ctx.method === 'publickey') { ctx.accept(); return; }
      ctx.reject(['password']);
    });
    client.on('ready', () => {
      client.on('session', (accept) => {
        const s = accept();
        s.on('pty', (acc) => acc());
        s.on('exec', (acceptExec, _rej, info) => {
          execCommands.push(info.command);
          const ch = acceptExec();
          if (opts.delayMs) {
            setTimeout(() => {
              try {
                ch.write(opts.output || '');
                ch.exit(opts.exitCode ?? 0);
                ch.end();
              } catch {}
            }, opts.delayMs);
            return;
          }
          const outVal = typeof opts.outputFn === 'function' ? opts.outputFn(info.command, execCommands.length) : (opts.output || '');
          ch.write(outVal);
          if (opts.stderr) ch.stderr.write(opts.stderr);
          ch.exit(opts.exitCode ?? 0);
          ch.end();
        });
      });
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return {
    port: server.address().port,
    execCommands,
    close: () => {
      try { server.closeAllConnections?.(); } catch {}
      return new Promise((r) => {
        const t = setTimeout(r, 400);
        server.close(() => { clearTimeout(t); r(); });
      });
    },
  };
}

function buildBulkHtml(origin, devices) {
  const stylesRaw = fs.readFileSync(path.join(REPO, 'resources/views/partials/styles.blade.php'), 'utf8')
    .replace(/\{\{--[\s\S]*?--\}\}/g, '');
  let raw = fs.readFileSync(path.join(REPO, 'resources/views/bulk/index.blade.php'), 'utf8')
    .replace(/\{\{--[\s\S]*?--\}\}/g, '')
    .replace(/@extends\([^)]*\)/g, '')
    .replace(/@section\('content'\)/g, '')
    .replace(/@endsection/g, '')
    .replace(/@include\('webssh::partials\.styles'\)/g, stylesRaw)
    .replace(/@include\('webssh::partials\.nav'[^)]*\)/g, '<nav class="wssh-nav" aria-label="WebSSH navigation"><a href="#ws" class="wssh-nav-item"><span>Workspace</span></a><a href="#bulk" class="wssh-nav-item" aria-current="page"><span>Bulk Runner</span></a><a href="#hist" class="wssh-nav-item"><span>History</span></a><a href="#set" class="wssh-nav-item"><span>Settings</span></a></nav>')
    .replace(/\{\{\s*route\('webssh\.asset',\s*\['file'\s*=>\s*'([^']+)'[^\]]*\]\)\s*\}\}/g, `${origin}/assets/$1`)
    .replace(/@json\(route\('webssh\.bulk\.jobs\.start'\)\)/g, JSON.stringify(`${origin}/api/bulk/jobs`))
    .replace(/@json\(url\('\/plugin\/webssh\/bulk\/jobs'\)\)/g, JSON.stringify(`${origin}/api/bulk/jobs`))
    .replace(/@json\(route\('webssh\.devices\.search'\)\)/g, JSON.stringify(`${origin}/api/devices`))
    .replace(/@json\(url\('\/plugin\/webssh\/workspace\/group'\)\)/g, JSON.stringify(`${origin}/api/group`))
    .replace(/@json\(csrf_token\(\)\)/g, JSON.stringify('test-csrf'))
    .replace(/@json\(\$groups\)/g, '[]')
    .replace(/@json\(\$maxDevices\)/g, '25')
    .replace(/\{\{\s*\$maxDevices\s*\}\}/g, '25')
    .replace(/\{\{\s*\$defaultUser\s*\}\}/g, 'netops')
    .replace(/@if\(count\(\$groups\) > 0\)[\s\S]*?@endif/g, '')
    .replace(/@if\(count\(\$jumpHosts\) > 0\)[\s\S]*?@endif/g, '')
    .replace(/@if\(\$allowLegacyCrypto\)[\s\S]*?@endif/g, '')
    .replace(/@foreach\(\$savedKeys as \$sk\)[\s\S]*?@endforeach/g, '<option value="sk1">Ops Saved Key</option>')
    .replace(/@if\(\$allowSavedKeys\)([\s\S]*?)@endif/g, '$1')
    .replace(/@if\(!empty\(\$canTrustHostKey\)\)([\s\S]*?)@endif/g, '$1');

  const devHtml = devices.map((d) =>
    `<label class="wssh-bulk-dev-row" data-hostname="${escHtml(d.hostname.toLowerCase())}" data-os="${escHtml((d.os || 'ios').toLowerCase())}" style="display:flex;justify-content:space-between;align-items:center;font-weight:normal;margin:2px 0;cursor:pointer">
      <span><input type="checkbox" class="wssh-bulk-cb" value="${d.device_id}"> <strong>${escHtml(d.hostname)}</strong></span>
      <small class="text-muted">${escHtml(d.os || 'ios')}</small>
    </label>`
  ).join('');
  raw = raw.replace(/@forelse\(\$devices as \$dev\)[\s\S]*?@endforelse/, devHtml);

  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Bulk Runner Test</title>
<style>
* { box-sizing: border-box; }
body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f3f5f8; color: #1f2d3d; }
body.dark { background: #1d2125; color: #d0d3d6; }
.container-fluid { margin: 0 auto; padding: 0 14px; }
.row { display: flex; flex-wrap: wrap; gap: 16px; }
.col-md-5 { flex: 1 1 300px; max-width: 420px; }
.col-md-7 { flex: 2 1 400px; }
.form-control { display: block; height: 32px; padding: 4px 10px; font-size: 13px; border: 1px solid #cbd5e1; border-radius: 5px; background: #fff; color: #1f2d3d; width: 100%; }
textarea.form-control { height: auto; }
body.dark .form-control { background: #262a2f; border-color: #464e57; color: #e2e8f0; }
.btn { display: inline-flex; align-items: center; justify-content: center; gap: 5px; border: 1px solid #cbd5e1; border-radius: 5px; padding: 5px 10px; font-size: 12px; font-weight: 600; cursor: pointer; background: #fff; color: #1f2d3d; text-decoration: none; }
.btn-primary { background: #337ab7; border-color: #2e6da4; color: #fff; }
.btn-danger { background: #c9302c; border-color: #ac2925; color: #fff; }
.btn-xs { padding: 2px 7px; font-size: 11px; }
.btn-sm { padding: 4px 10px; font-size: 12px; }
.alert { padding: 8px 12px; border-radius: 6px; border: 1px solid transparent; }
.alert-warning { background: #fdf1df; border-color: #f3d29c; color: #7c4a03; }
.alert-danger { background: #fbe9e8; border-color: #f1bbb9; color: #991b1b; }
body.dark .alert-warning { background: #3f311c; border-color: #6b532c; color: #f6c478; }
body.dark .alert-danger { background: #452325; border-color: #7a3438; color: #f98e8b; }
</style></head><body>${raw}</body></html>`;
}

function buildSettingsHtml(origin, isAdmin) {
  const stylesRaw = fs.readFileSync(path.join(REPO, 'resources/views/partials/styles.blade.php'), 'utf8')
    .replace(/\{\{--[\s\S]*?--\}\}/g, '');
  let raw = fs.readFileSync(path.join(REPO, 'resources/views/settings/index.blade.php'), 'utf8')
    .replace(/\{\{--[\s\S]*?--\}\}/g, '')
    .replace(/@extends\([^)]*\)/g, '')
    .replace(/@section\('content'\)/g, '')
    .replace(/@endsection/g, '')
    .replace(/@include\('webssh::partials\.styles'\)/g, stylesRaw)
    .replace(/@include\('webssh::partials\.nav'[^)]*\)/g, '<nav class="wssh-nav" aria-label="WebSSH navigation"><a href="#ws" class="wssh-nav-item"><span>Workspace</span></a><a href="#bulk" class="wssh-nav-item"><span>Bulk Runner</span></a><a href="#hist" class="wssh-nav-item"><span>History</span></a><a href="#set" class="wssh-nav-item" aria-current="page"><span>Settings</span></a></nav>')
    .replace(/@include\('webssh::partials\.proxy-warning'\)/g, '')
    .replace(/@php[\s\S]*?@endphp/g, '')
    .replace(/@json\(csrf_token\(\)\)/g, JSON.stringify('test-csrf'))
    .replace(/@json\(route\('webssh\.settings\.save'\)\)/g, JSON.stringify(`${origin}/api/settings`))
    .replace(/@json\(route\('webssh\.adhoc_policy\.save'\)\)/g, JSON.stringify(`${origin}/api/adhoc`))
    .replace(/@json\(route\('webssh\.redaction_policy\.save'\)\)/g, JSON.stringify(`${origin}/api/redaction`))
    .replace(/@json\(route\('webssh\.os_usernames\.store'\)\)/g, JSON.stringify(`${origin}/api/os-users`))
    .replace(/@json\(url\('\/plugin\/webssh\/os-usernames'\)\)/g, JSON.stringify(`${origin}/api/os-users`))
    .replace(/@json\(route\('webssh\.keys\.store'\)\)/g, JSON.stringify(`${origin}/api/keys`))
    .replace(/@json\(url\('\/plugin\/webssh\/keys'\)\)/g, JSON.stringify(`${origin}/api/keys`))
    .replace(/@json\(route\('webssh\.jumps\.store'\)\)/g, JSON.stringify(`${origin}/api/jumps`))
    .replace(/@json\(url\('\/plugin\/webssh\/jumps'\)\)/g, JSON.stringify(`${origin}/api/jumps`))
    .replace(/@json\(route\('webssh\.settings\.import'\)\)/g, JSON.stringify(`${origin}/api/import`))
    .replace(/@json\(route\('webssh\.theme\.iterm2'\)\)/g, JSON.stringify(`${origin}/api/iterm`))
    .replace(/@json\(route\('webssh\.templates\.store'\)\)/g, JSON.stringify(`${origin}/api/templates`))
    .replace(/@json\(url\('\/plugin\/webssh\/templates'\)\)/g, JSON.stringify(`${origin}/api/templates`))
    .replace(/@json\(route\('webssh\.proxy_status'\)\)/g, JSON.stringify(`${origin}/api/proxy-status`))
    .replace(/@json\(\$osLabels\)/g, '{}')
    .replace(/@json\(\$librenmsUser\)/g, JSON.stringify('alice'))
    .replace(/\{\{\s*route\('webssh\.settings\.export'\)\s*\}\}/g, `${origin}/api/export`);

  if (!isAdmin) {
    raw = raw.replace(/<div class="wssh-settings-group">For everyone \(admin\)<\/div>[\s\S]*?(?=<\/nav>)/, '');
    raw = raw.replace(/<form id="wssh-tpl-form"[\s\S]*?<\/form>/, '');
    raw = raw.replace(/<section class="wssh-settings-section" data-settings-section="recordings"[\s\S]*?<section class="wssh-settings-section" data-settings-section="system"[\s\S]*?<\/section>/, '');
  }

  raw = raw
    .replace(/@forelse\(\$savedKeys as \$sk\)[\s\S]*?@endforelse/,
      '<tr data-key-row="k1"><td><strong>Core ed25519</strong></td><td><code>SHA256:abc123</code></td><td>None</td><td>2027-01-01</td><td class="text-right"><button type="button" class="btn btn-danger btn-xs" data-wssh-del-key="k1" data-wssh-del-label="Core ed25519">Delete</button></td></tr>')
    .replace(/@forelse\(\$osUsernames as \$rule\)[\s\S]*?@endforelse/, '')
    .replace(/@forelse\(\$userJumpHosts as \$jh\)[\s\S]*?@endforelse/, '')
    .replace(/@forelse\(\$templates as \$tpl\)[\s\S]*?@endforelse/, '')
    .replace(/@foreach\(\$themes as \$themeKey => \$themeLabel\)[\s\S]*?@endforeach/, '<option value="tokyo-night" selected>Tokyo Night</option>')
    .replace(/@foreach\(\$permissionMatrix as \$pm\)[\s\S]*?@endforeach/, '<tr><td><code>connect</code></td><td>Connect</td><td><code>user</code></td><td><span class="label label-success">Allowed</span></td></tr>')
    .replace(/@foreach\([\s\S]*?@endforeach/g, '')
    .replace(/@if\(!empty\([^)]*\)\)/g, '')
    .replace(/@if\(count\([^)]*\) > 0\)/g, '')
    .replace(/@if\(isset\([^)]*\) && empty\([^)]*\)\)/g, '')
    .replace(/@elseif\(!empty\([^)]*\)\)/g, '')
    .replace(/@if\([^)]*\)/g, '')
    .replace(/@elseif\([^)]*\)/g, '')
    .replace(/@else/g, '')
    .replace(/@endif/g, '')
    .replace(/@checked\([^)]*\)/g, 'checked')
    .replace(/@selected\([^)]*\)/g, '')
    .replace(/\{\{\s*\$userSettings\['default_username'\]\s*\}\}/g, 'alice')
    .replace(/\{\{\s*\$sys\['plugin_version'\]\s*\?\?\s*''\s*\}\}/g, '0.36.0')
    .replace(/\{\{[\s\S]*?\}\}/g, '');

  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Settings Test</title>
${stylesRaw}
<style>
* { box-sizing: border-box; }
body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f3f5f8; color: #1f2d3d; }
body.dark { background: #1d2125; color: #d0d3d6; }
.container-fluid { margin: 0 auto; padding: 0 14px; }
.form-control { display: block; height: 32px; padding: 4px 10px; font-size: 13px; border: 1px solid #cbd5e1; border-radius: 5px; background: #fff; color: #1f2d3d; }
textarea.form-control { height: auto; }
body.dark .form-control { background: #262a2f; border-color: #464e57; color: #e2e8f0; }
.btn { display: inline-flex; align-items: center; justify-content: center; gap: 5px; border: 1px solid #cbd5e1; border-radius: 5px; padding: 5px 10px; font-size: 12px; font-weight: 600; cursor: pointer; background: #fff; color: #1f2d3d; text-decoration: none; }
.btn-primary { background: #337ab7; border-color: #2e6da4; color: #fff; }
.btn-danger { background: #c9302c; border-color: #ac2925; color: #fff; }
.btn-xs { padding: 2px 7px; font-size: 11px; }
.btn-sm { padding: 4px 10px; font-size: 12px; }
.alert { padding: 8px 12px; border-radius: 6px; border: 1px solid transparent; }
.alert-warning { background: #fdf1df; border-color: #f3d29c; color: #7c4a03; }
body.dark .alert-warning { background: #3f311c; border-color: #6b532c; color: #f6c478; }
</style></head><body>${raw}</body></html>`;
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
    if (res.exceptionDetails) throw new Error(`Eval error: ${res.exceptionDetails.text}`);
    return res.result?.value;
  }
  async waitFor(expression, label, timeoutMs = 12000) {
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
  close() { try { this.ws.close(); } catch {} }
}

async function readJsonBody(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
}

async function main() {
  const { privateKey: hostKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
  });

  // Real recording SSH servers:
  // 1 & 2: identical exec output (differing only by trailing space)
  // 3: different exec output with XSS string
  // 4: third distinct exec output (CPU 95%)
  // 5: exits 1 after partial output with "rejected" in stderr (command WAS sent!)
  // 6: rejects auth (command NOT sent!)
  // 7: closed port (command NOT sent!)
  // 8: slow exec (for cancel test)
  // 9 & 10: 2100-line output differing only at line 2055
  const longBase = Array.from({ length: 2100 }, (_, i) => `line ${i + 1}`).join('\n');
  const longDiffArr = longBase.split('\n');
  longDiffArr[2054] = 'line 2055 CHANGED_HERE';
  const longDiff = longDiffArr.join('\n');

  const swSame1 = await createExecSshServer(hostKey, { output: 'NTP client enabled  \nClock synchronized\nCPU 12%\n' });
  const swSame2 = await createExecSshServer(hostKey, { output: 'NTP client enabled\nClock synchronized \nCPU 12%\n' });
  const swDiff = await createExecSshServer(hostKey, { output: 'NTP client enabled\nClock not synchronized <img src=x onerror=window.__bulkXss=1>\nCPU 12%\n' });
  const swCpu95 = await createExecSshServer(hostKey, { output: 'NTP client enabled  \nClock synchronized\nCPU 95%\n' });
  const swExit1 = await createExecSshServer(hostKey, { output: 'step 1 done\n', stderr: 'rejected by switch cli\n', exitCode: 1 });
  const swFail = await createExecSshServer(hostKey, { rejectAuth: true });
  const swSlow = await createExecSshServer(hostKey, { output: 'slow-ok\n', delayMs: 2500 });
  const swLong1 = await createExecSshServer(hostKey, { output: longBase });
  const swLong2 = await createExecSshServer(hostKey, { output: longDiff });
  const swKeyRetry = await createExecSshServer(hostKey, { acceptAnyAuth: true, output: 'key-ok\n' });

  const deadServer = http.createServer();
  await new Promise((r) => deadServer.listen(0, '127.0.0.1', r));
  const deadPort = deadServer.address().port;
  await new Promise((r) => deadServer.close(r));

  const devices = [
    { device_id: 1, hostname: 'sw-same-1', host: '127.0.0.1', port: swSame1.port, os: 'ios' },
    { device_id: 2, hostname: 'sw-same-2', host: '127.0.0.1', port: swSame2.port, os: 'ios' },
    { device_id: 3, hostname: 'sw-diff', host: '127.0.0.1', port: swDiff.port, os: 'ios' },
    { device_id: 4, hostname: 'sw-cpu95', host: '127.0.0.1', port: swCpu95.port, os: 'ios' },
    { device_id: 5, hostname: 'sw-exit1', host: '127.0.0.1', port: swExit1.port, os: 'ios' },
    { device_id: 6, hostname: 'sw-auth-fail', host: '127.0.0.1', port: swFail.port, os: 'ios' },
    { device_id: 7, hostname: 'sw-unreachable', host: '127.0.0.1', port: deadPort, os: 'ios' },
    { device_id: 8, hostname: 'sw-slow', host: '127.0.0.1', port: swSlow.port, os: 'ios' },
    { device_id: 9, hostname: 'sw-long-1', host: '127.0.0.1', port: swLong1.port, os: 'ios' },
    { device_id: 10, hostname: 'sw-long-2', host: '127.0.0.1', port: swLong2.port, os: 'ios' },
    { device_id: 11, hostname: 'sw-key-1', host: '127.0.0.1', port: swKeyRetry.port, os: 'ios' },
  ];

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wssh-browser4c-'));
  const hkStore = new HostKeyStore({ auditDir: tmpDir });
  const parsedHostKey = sshUtils.parseKey(hostKey);
  const hostFp = HostKeyStore.fingerprint(parsedHostKey.getPublicSSH());
  for (const d of devices) {
    hkStore.seedFingerprint(d.host, d.port, hostFp, '', 'test');
  }
  const { httpServer: proxyServer } = createProxyServer({
    secret: SECRET,
    internalToken: INTERNAL_TOKEN,
    auditDir: tmpDir,
    hostKeys: hkStore,
    strictHostKey: true,
    recordTranscripts: false,
    allowLegacyCrypto: false,
    idleTimeoutSeconds: 60,
    authCooldownMaxFailures: 0,
    bulkConcurrency: 4,
    bulkTimeoutSeconds: 6,
  });
  await new Promise((r) => proxyServer.listen(0, '127.0.0.1', r));
  const proxyPort = proxyServer.address().port;

  let proxyStatusMode = 'offline'; // 'offline' | 'older' | 'online'
  const snapshotPosts = [];
  const jobPosts = [];
  let origin = '';
  const webServer = http.createServer(async (req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    if (u.pathname.startsWith('/assets/')) {
      const f = path.basename(u.pathname);
      const full = path.join(ASSETS_DIR, f);
      if (!fs.existsSync(full)) { res.writeHead(404); res.end(); return; }
      res.writeHead(200, { 'Content-Type': f.endsWith('.css') ? 'text/css' : 'application/javascript' });
      fs.createReadStream(full).pipe(res);
      return;
    }
    if (u.pathname === '/bulk') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(buildBulkHtml(origin, devices));
      return;
    }
    if (u.pathname === '/settings') {
      const isAdmin = u.searchParams.get('admin') !== '0';
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(buildSettingsHtml(origin, isAdmin));
      return;
    }
    if (u.pathname === '/api/bulk/jobs' && req.method === 'POST') {
      const body = await readJsonBody(req);
      jobPosts.push({ ...body, password: body.password ? '[set]' : '', private_key: body.private_key ? '[set]' : '', passphrase: body.passphrase ? '[set]' : '' });
      const targets = (body.device_ids || [])
        .map((id) => devices.find((d) => d.device_id === Number(id)))
        .filter(Boolean)
        .map((d) => ({ device_id: d.device_id, hostname: d.hostname, host: d.host, port: d.port, os: d.os }));
      const pr = await fetch(`http://127.0.0.1:${proxyPort}/internal/bulk/jobs`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-WebSSH-Internal-Token': INTERNAL_TOKEN },
        body: JSON.stringify({
          targets,
          command: body.command,
          username: body.username,
          password: body.password || (body.saved_key_id ? 'bulkpass' : ''),
          privateKey: body.private_key || undefined,
          passphrase: body.passphrase || undefined,
          mode: body.exec_mode || 'exec',
          allowTofu: true,
          ownerUid: 1,
          ownerUser: 'admin',
        }),
      });
      res.writeHead(pr.status, { 'Content-Type': 'application/json' });
      res.end(await pr.text());
      return;
    }
    if (u.pathname.startsWith('/api/bulk/jobs/') && u.pathname.endsWith('/snapshot') && req.method === 'POST') {
      const jobId = u.pathname.split('/')[4];
      const body = await readJsonBody(req);
      snapshotPosts.push({ jobId, device_id: body.device_id });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    if (u.pathname.startsWith('/api/bulk/jobs/') && u.pathname.endsWith('/cancel') && req.method === 'POST') {
      const jobId = u.pathname.split('/')[4];
      const pr = await fetch(`http://127.0.0.1:${proxyPort}/internal/bulk/jobs/${jobId}/cancel`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-WebSSH-Internal-Token': INTERNAL_TOKEN },
        body: JSON.stringify({ cancelled_by: 'admin', cancelled_by_uid: 1 }),
      });
      res.writeHead(pr.status, { 'Content-Type': 'application/json' });
      res.end(await pr.text());
      return;
    }
    if (u.pathname.startsWith('/api/bulk/jobs/') && req.method === 'GET') {
      const jobId = u.pathname.split('/')[4];
      const pr = await fetch(`http://127.0.0.1:${proxyPort}/internal/bulk/jobs/${jobId}`, {
        headers: { 'X-WebSSH-Internal-Token': INTERNAL_TOKEN },
      });
      res.writeHead(pr.status, { 'Content-Type': 'application/json' });
      res.end(await pr.text());
      return;
    }
    if (u.pathname === '/api/proxy-status') {
      if (proxyStatusMode === 'offline') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ running: false, plugin_version: '0.36.0', proxy_version: '', versions_match: false, proxy_flags: { strict_hostkey: null, record_transcripts: null } }));
        return;
      }
      if (proxyStatusMode === 'older') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ running: true, plugin_version: '0.36.0', proxy_version: '0.35.0', versions_match: false, proxy_flags: { strict_hostkey: null, record_transcripts: null } }));
        return;
      }
      // Real internal status query to our proxy
      const pr = await fetch(`http://127.0.0.1:${proxyPort}/internal/status`, {
        headers: { 'X-WebSSH-Internal-Token': INTERNAL_TOKEN },
      });
      const flags = await pr.json();
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        running: true,
        plugin_version: '0.36.0',
        proxy_version: '0.36.0',
        versions_match: true,
        proxy_flags: {
          strict_hostkey: flags.strict_hostkey,
          record_transcripts: flags.record_transcripts,
          allow_legacy_crypto: flags.allow_legacy_crypto,
          allow_share_rw: flags.allow_share_rw,
        },
      }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  await new Promise((r) => webServer.listen(0, '127.0.0.1', r));
  origin = `http://127.0.0.1:${webServer.address().port}`;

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
    const timer = setTimeout(() => reject(new Error('Chrome startup timeout')), 10000);
    chromeProc.stderr.on('data', (chunk) => {
      buf += chunk.toString();
      const m = buf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (m) { clearTimeout(timer); resolve(m[1]); }
    });
  });
  const targets = await (await fetch(devToolsUrl.replace(/^ws:/, 'http:').replace(/\/devtools\/browser\/.*$/, '/json/list'))).json();
  const cdp = new CdpClient((targets.find((t) => t.type === 'page') || targets[0]).webSocketDebuggerUrl);
  await cdp.send('Runtime.enable');
  await cdp.send('Page.enable');

  try {
    // ── PART 1: Bulk Runner grouped results + PR #45 items 1, 2, 3 ──
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 860, deviceScaleFactor: 1, mobile: false });
    await cdp.send('Page.navigate', { url: `${origin}/bulk` });
    await cdp.waitFor('document.readyState === "complete" && Boolean(document.getElementById("wssh-bulk-form"))', 'bulk page loaded');

    // Run on devices 1..7 (2 same, 1 diff+XSS, 1 CPU 95%, 1 exit1-sent, 1 auth-fail, 1 unreachable)
    await cdp.eval(`
      [1,2,3,4,5,6,7].forEach((id) => {
        const cb = document.querySelector('.wssh-bulk-cb[value="' + id + '"]');
        cb.checked = true;
        cb.dispatchEvent(new Event('change', { bubbles: true }));
      });
      document.getElementById('wssh-bulk-mode').value = 'exec';
      document.getElementById('wssh-bulk-user').value = 'netops';
      document.getElementById('wssh-bulk-pass').value = 'bulkpass';
      document.getElementById('wssh-bulk-cmd').value = 'show ntp status';
      document.getElementById('wssh-bulk-form').requestSubmit();
    `);
    await cdp.waitFor('Boolean(document.getElementById("wssh-bulk-retry-btn")) && document.getElementById("wssh-bulk-status").textContent.startsWith("Done")', 'bulk job finished', 15000);

    const bulkCheck = await cdp.eval(`(() => ({
      counts: document.querySelector('.wssh-bulk-counts')?.textContent || '',
      groups: Array.from(document.querySelectorAll('[data-bulk-group]')).map((b) => ({ key: b.dataset.bulkGroup, text: b.textContent })),
      retryBtn: document.getElementById('wssh-bulk-retry-btn')?.textContent || '',
      xss: window.__bulkXss || 0,
      hasExact: Boolean(document.getElementById('wssh-bulk-exact-toggle')),
    }))()`);
    assert.match(bulkCheck.counts, /2 gave the same answer/, `expected 2 same, got ${bulkCheck.counts}`);
    assert.match(bulkCheck.counts, /2 gave a different answer/, `expected 2 distinct diffs (sw-diff + sw-cpu95), got ${bulkCheck.counts}`);
    assert.match(bulkCheck.counts, /3 failed/, `expected 3 failed (exit1 + auth + unreachable), got ${bulkCheck.counts}`);
    assert.equal(bulkCheck.xss, 0, 'XSS in device output must NEVER execute');
    assert.equal(bulkCheck.hasExact, true, 'Show exact output toggle must exist');
    assert.equal(bulkCheck.retryBtn, 'Retry 2 not started', `retry button must count only command_sent===false, got ${bulkCheck.retryBtn}`);
    // Verify 3 separate answer groups sorted largest first
    const ansGroupTexts = bulkCheck.groups.filter((g) => g.key === 'same' || g.key.startsWith('diff-')).map((g) => g.text);
    assert.equal(ansGroupTexts.length, 3, `expected 3 separate answer groups, got ${JSON.stringify(ansGroupTexts)}`);
    assert.match(ansGroupTexts[0], /2 devices/, 'largest group must be first');
    // Verify sw-exit1 stderr word "rejected" did NOT classify it as hostkey!
    assert.ok(!bulkCheck.groups.some((g) => g.key === 'hostkey'), `device stderr "rejected" must NOT create hostkey group: ${JSON.stringify(bulkCheck.groups)}`);
    assert.ok(bulkCheck.groups.some((g) => g.key === 'cmd_error'), `exit1 with command_sent:true must group as cmd_error: ${JSON.stringify(bulkCheck.groups)}`);

    // Click into first diff group and verify red/blue diff lines
    await cdp.eval('document.querySelector(\'[data-bulk-group="diff-1"]\').click()');
    const diffCounts = await cdp.eval('({ del: document.querySelectorAll(".wssh-diff-del").length, add: document.querySelectorAll(".wssh-diff-add").length })');
    assert.ok(diffCounts.del >= 1 && diffCounts.add >= 1, 'diff view must highlight red and blue lines');

    await cdp.shot('bulk-results-1280-light');
    await cdp.eval('document.body.classList.add("dark")');
    await cdp.shot('bulk-results-1280-dark');
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await cdp.shot('bulk-results-390-dark');
    await cdp.eval('document.body.classList.remove("dark")');
    await cdp.shot('bulk-results-390-light');
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 860, deviceScaleFactor: 1, mobile: false });

    // Record snapshot on run 1 device 1
    await cdp.eval('document.querySelector(\'[data-bulk-group="same"]\').click()');
    await cdp.eval('document.querySelector(\'[data-bulk-snap="1"]\').click()');
    await cdp.waitFor('document.querySelector(\'[data-bulk-snap="1"]\').textContent.includes("Saved")', 'run1 snap saved');
    const run1JobId = snapshotPosts[0]?.jobId;
    assert.ok(run1JobId, 'Save snapshot must include run 1 jobId');

    // Toggle "Show exact output"
    await cdp.eval('document.getElementById("wssh-bulk-exact-toggle").click()');
    const exactText = await cdp.eval('document.querySelector(".wssh-bulk-pre").textContent');
    assert.ok(exactText.includes('NTP client enabled  '), 'Show exact output must reveal trailing spaces');
    console.log('PASS PR45 items 1-3: exact command_sent grouping, 3 distinct answer groups, no prompt guessing, diff, zero XSS');

    // Change main form auth dropdown to "key" BEFORE clicking Retry — Retry MUST still ask for PASSWORD (original run!)
    const before1 = swSame1.execCommands.length;
    const before5 = swExit1.execCommands.length;
    await cdp.eval(`
      document.getElementById('wssh-bulk-auth').value = 'key';
      document.getElementById('wssh-bulk-auth').dispatchEvent(new Event('change'));
      document.getElementById('wssh-bulk-retry-btn').click();
    `);
    await cdp.waitFor('!document.getElementById("wssh-bulk-retry-panel").hidden && Boolean(document.getElementById("wssh-retry-pass"))', 'retry panel uses original password method');
    const retryState = await cdp.eval(`(() => ({
      ticked: Array.from(document.querySelectorAll('.wssh-retry-cb:checked')).map((c) => Number(c.value)).sort(),
      unticked: Array.from(document.querySelectorAll('.wssh-retry-cb:not(:checked)')).map((c) => Number(c.value)).sort(),
      text: document.getElementById('wssh-bulk-retry-panel').textContent,
    }))()`);
    assert.deepEqual(retryState.ticked, [6, 7], 'ONLY command_sent===false devices (6, 7) may be ticked');
    assert.deepEqual(retryState.unticked, [5], 'exit1 device 5 (command_sent===true) must be unticked');
    assert.ok(retryState.text.includes('The command was sent. It may already have changed something.'), 'must show exact sent warning');
    assert.equal(await cdp.eval('document.getElementById("wssh-retry-pass").value'), '', 'Retry must ask for password again');

    await cdp.eval(`
      document.getElementById('wssh-retry-pass').value = 'bulkpass';
      document.getElementById('wssh-retry-run-btn').click();
    `);
    await cdp.waitFor('/^(Done|Aborted):/.test(document.getElementById("wssh-bulk-status").textContent) && document.getElementById("wssh-bulk-status").textContent.includes("attempt 2")', 'retry attempt 2 finished', 15000);
    assert.equal(swSame1.execCommands.length, before1, 'succeeded device 1 must NOT receive command a second time');
    assert.equal(swExit1.execCommands.length, before5, 'sent-but-failed device 5 must NOT be retried when unticked');

    // Run 1 results MUST still be displayed with Attempt 1 / Attempt 2 counts!
    const afterRetryInfo = await cdp.eval(`(() => ({
      counts: document.querySelector('.wssh-bulk-counts')?.textContent || '',
      sub: document.querySelector('#wssh-bulk-results .wssh-sub')?.textContent || '',
      snapJobId: document.querySelector('[data-bulk-snap="1"]')?.dataset?.bulkJob || '',
    }))()`);
    assert.match(afterRetryInfo.counts, /2 gave the same answer/, 'Run 1 results must remain visible after retry');
    assert.equal(afterRetryInfo.snapJobId, run1JobId, 'Run 1 device Save snapshot must keep its original job_id after retry');
    assert.match(afterRetryInfo.sub, /2 attempts/, 'Header must note multiple attempts');
    console.log('PASS PR45 item 4: Retry preserves run 1 results, uses original auth method, keeps original job_id, never re-runs succeeded or sent devices');

    // Test DANGER_RE confirmation on retry + pasted key re-prompt + saved key passphrase re-prompt
    await cdp.eval(`
      window.__confirms = [];
      window.confirm = (m) => { window.__confirms.push(m); return true; };
      document.querySelectorAll('.wssh-bulk-cb').forEach((c) => { c.checked = false; });
      document.querySelector('.wssh-bulk-cb[value="6"]').checked = true;
      document.getElementById('wssh-bulk-auth').value = 'key';
      document.getElementById('wssh-bulk-auth').dispatchEvent(new Event('change'));
      document.getElementById('wssh-bulk-privkey').value = '-----BEGIN TEST KEY-----\\nabc\\n-----END TEST KEY-----';
      document.getElementById('wssh-bulk-passphrase').value = 'kpw';
      document.getElementById('wssh-bulk-cmd').value = 'reload';
      document.getElementById('wssh-bulk-form').requestSubmit();
    `);
    await cdp.waitFor('Boolean(document.getElementById("wssh-bulk-retry-btn")) && /^(Done|Aborted):/.test(document.getElementById("wssh-bulk-status").textContent)', 'pasted key job done', 15000);
    await cdp.eval(`
      window.__confirms = [];
      window.confirm = (m) => { window.__confirms.push(m); return false; };
      document.getElementById('wssh-bulk-retry-btn').click();
    `);
    await cdp.waitFor('Boolean(document.getElementById("wssh-retry-privkey")) && Boolean(document.getElementById("wssh-retry-passphrase"))', 'pasted key retry re-prompts key and passphrase');
    await cdp.eval(`
      document.getElementById('wssh-retry-privkey').value = '-----BEGIN TEST KEY-----\\nabc\\n-----END TEST KEY-----';
      document.getElementById('wssh-retry-passphrase').value = 'kpw';
      document.getElementById('wssh-retry-run-btn').click();
    `);
    const dangerConfirms = await cdp.eval('window.__confirms');
    assert.ok(dangerConfirms.some((m) => /destructive/i.test(m) && /1 device/.test(m)), `Retry of dangerous command must confirm with device count, got ${JSON.stringify(dangerConfirms)}`);

    // Saved key retry asks for passphrase again
    await cdp.eval(`
      document.querySelectorAll('.wssh-bulk-cb').forEach((c) => { c.checked = false; });
      document.querySelector('.wssh-bulk-cb[value="6"]').checked = true;
      document.getElementById('wssh-bulk-auth').value = 'saved_key';
      document.getElementById('wssh-bulk-auth').dispatchEvent(new Event('change'));
      document.getElementById('wssh-bulk-saved-key').value = 'sk1';
      document.getElementById('wssh-bulk-passphrase').value = 'skpass';
      document.getElementById('wssh-bulk-cmd').value = 'show version';
      document.getElementById('wssh-bulk-form').requestSubmit();
    `);
    await cdp.waitFor('Boolean(document.getElementById("wssh-bulk-retry-btn")) && /^(Done|Aborted):/.test(document.getElementById("wssh-bulk-status").textContent)', 'saved key job done', 15000);
    await cdp.eval('document.getElementById("wssh-bulk-retry-btn").click()');
    await cdp.waitFor('Boolean(document.getElementById("wssh-retry-passphrase")) && !document.getElementById("wssh-retry-privkey")', 'saved key retry asks for passphrase');
    console.log('PASS PR45 item 4b: DANGER_RE confirm on retry, pasted-key re-prompt, and saved-key passphrase re-prompt');

    // Item 5: Difference after line 2,000
    await cdp.eval(`
      document.querySelectorAll('.wssh-bulk-cb').forEach((c) => { c.checked = false; });
      document.querySelector('.wssh-bulk-cb[value="9"]').checked = true;
      document.querySelector('.wssh-bulk-cb[value="10"]').checked = true;
      document.getElementById('wssh-bulk-auth').value = 'password';
      document.getElementById('wssh-bulk-auth').dispatchEvent(new Event('change'));
      document.getElementById('wssh-bulk-pass').value = 'bulkpass';
      document.getElementById('wssh-bulk-cmd').value = 'show running-config';
      document.getElementById('wssh-bulk-form').requestSubmit();
    `);
    await cdp.waitFor('document.getElementById("wssh-bulk-status").textContent.startsWith("Done") && Boolean(document.querySelector("[data-bulk-group=diff-1]"))', 'long diff job finished', 15000);
    await cdp.eval('document.querySelector(\'[data-bulk-group="diff-1"]\').click()');
    const longPre = await cdp.eval('document.querySelector(".wssh-bulk-pre").textContent');
    assert.ok(longPre.includes('The first difference is after line 2054.'), `expected after-line notice, got: ${longPre.slice(0, 300)}`);
    assert.ok(longPre.includes('line 2055 CHANGED_HERE'), 'must show differing line context');
    console.log('PASS PR45 item 5: difference after line 2,000 reports line number and context');

    // Cancel test on slow device
    await cdp.eval(`
      document.querySelectorAll('.wssh-bulk-cb').forEach((c) => { c.checked = false; });
      document.querySelector('.wssh-bulk-cb[value="8"]').checked = true;
      document.getElementById('wssh-bulk-pass').value = 'bulkpass';
      document.getElementById('wssh-bulk-cmd').value = 'show tech-support';
      document.getElementById('wssh-bulk-form').requestSubmit();
    `);
    await cdp.waitFor('!document.getElementById("wssh-bulk-cancel-btn").hidden', 'cancel button visible');
    await cdp.eval('document.getElementById("wssh-bulk-cancel-btn").click()');
    await cdp.waitFor('/cancel/i.test(document.getElementById("wssh-bulk-status").textContent)', 'cancel status shown', 10000);
    console.log('PASS Cancel stops running bulk job cleanly');

    // ── PART 2: Settings in sections + PR #45 item 6 ──
    // Non-admin: admin sections are NOT in the DOM at all!
    await cdp.send('Page.navigate', { url: `${origin}/settings?admin=0` });
    await cdp.waitFor('document.readyState === "complete" && Boolean(document.querySelector("[data-settings-nav=terminal]"))', 'non-admin settings loaded');
    const nonAdminDom = await cdp.eval(`({
      hasRecordings: Boolean(document.querySelector('[data-settings-section="recordings"]')),
      hasAdhoc: Boolean(document.querySelector('[data-settings-section="adhoc"]')),
      hasSystem: Boolean(document.querySelector('[data-settings-section="system"]')),
    })`);
    assert.deepEqual(nonAdminDom, { hasRecordings: false, hasAdhoc: false, hasSystem: false }, 'Admin sections must not exist in DOM for non-admins');
    console.log('PASS Non-admin Settings excludes all admin sections from DOM');

    // 6a: Proxy offline → Strict host key & Session recordings MUST show "Unknown", never On/Off
    proxyStatusMode = 'offline';
    await cdp.send('Page.navigate', { url: `${origin}/settings#wssh-recordings-policy-card` });
    await cdp.waitFor('document.readyState === "complete" && document.getElementById("wssh-sys-recordings-badge").textContent === "Unknown"', 'recordings badge shows Unknown when proxy offline');
    assert.equal(await cdp.eval('document.querySelector("[data-settings-section=recordings]").hidden'), false, 'Legacy hash must open #recordings');
    await cdp.eval('document.querySelector("[data-settings-nav=system]").click()');
    await cdp.waitFor('document.getElementById("wssh-sys-proxy-badge").textContent === "Offline"', 'System status shows proxy offline');
    assert.equal(await cdp.eval('document.getElementById("wssh-sys-strict-badge").textContent'), 'Unknown');
    assert.equal(await cdp.eval('document.getElementById("wssh-sys-recordings-table-badge").textContent'), 'Unknown');
    const sysText = await cdp.eval('document.querySelector("[data-settings-section=system]").textContent');
    assert.ok(!sysText.includes(SECRET) && !sysText.includes(INTERNAL_TOKEN), 'System status must never leak secrets or tokens');

    // 6b: Proxy older (no proxy_flags) → MUST show "Unknown", never On/Off
    proxyStatusMode = 'older';
    await cdp.send('Page.navigate', { url: `${origin}/settings?m=older#system` });
    await cdp.waitFor('document.getElementById("wssh-sys-proxy-badge").textContent === "Version mismatch"', 'older proxy status loaded');
    assert.equal(await cdp.eval('document.getElementById("wssh-sys-strict-badge").textContent'), 'Unknown');
    assert.equal(await cdp.eval('document.getElementById("wssh-sys-recordings-badge").textContent'), 'Unknown');
    assert.equal(await cdp.eval('document.getElementById("wssh-sys-recordings-table-badge").textContent'), 'Unknown');

    // 6c: Proxy online (real /internal/status: strictHostKey=true, recordTranscripts=false)
    proxyStatusMode = 'online';
    await cdp.send('Page.navigate', { url: `${origin}/settings?m=online#system` });
    await cdp.waitFor('document.getElementById("wssh-sys-proxy-badge").textContent === "Running"', 'live proxy status loaded');
    assert.equal(await cdp.eval('document.getElementById("wssh-sys-strict-badge").textContent'), 'On');
    assert.equal(await cdp.eval('document.getElementById("wssh-sys-recordings-badge").textContent'), 'Off');
    assert.equal(await cdp.eval('document.getElementById("wssh-sys-recordings-table-badge").textContent'), 'Off');
    console.log('PASS PR45 item 6: System status & Recordings show Unknown when offline/older and exact proxy values when online');

    await cdp.eval('document.querySelector("[data-settings-nav=recordings]").click()');
    await cdp.shot('settings-recordings-1280-light');
    await cdp.eval('document.body.classList.add("dark")');
    await cdp.shot('settings-recordings-1280-dark');
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await cdp.shot('settings-recordings-390-dark');
    await cdp.eval('document.body.classList.remove("dark")');
    await cdp.shot('settings-recordings-390-light');
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 860, deviceScaleFactor: 1, mobile: false });

    // Unsaved-changes guard when leaving section
    await cdp.eval('document.querySelector("[data-settings-nav=terminal]").click()');
    await cdp.eval(`
      window.__confirms = [];
      window.confirm = (m) => { window.__confirms.push(m); return false; };
      const u = document.getElementById('wssh-pref-user');
      u.value = 'changed-user';
      u.dispatchEvent(new Event('input', { bubbles: true }));
      document.querySelector('[data-settings-nav=usernames]').click();
    `);
    assert.equal(await cdp.eval('document.querySelector("[data-settings-section=terminal]").hidden'), false, 'Declining unsaved confirm must stay on Terminal');
    assert.match(await cdp.eval('window.__confirms[0] || ""'), /unsaved/i, 'Unsaved changes prompt must warn user');

    // Delete confirm names the item
    await cdp.eval(`
      window.__confirms = [];
      window.confirm = (m) => { window.__confirms.push(m); return false; };
      document.querySelector('[data-settings-nav=keys]').click();
    `);
    await cdp.eval(`
      window.confirm = (m) => { window.__confirms.push(m); return false; };
      document.querySelector('[data-wssh-del-key="k1"]').click();
    `);
    const delMsgs = await cdp.eval('window.__confirms');
    assert.ok(delMsgs.some((m) => m.includes('Core ed25519')), `Delete confirm must name item, got ${JSON.stringify(delMsgs)}`);
    console.log('PASS Admin Settings: legacy hash, secret-free System status, unsaved guard, delete name confirm, and screenshots');

    assert.equal(cdp.errors.length, 0, `Unexpected browser JS errors: ${cdp.errors.join('; ')}`);
    console.log('ALL PR 4c browser tests passed with 0 JS errors.');
  } finally {
    cdp.close();
    chromeProc.kill('SIGTERM');
    await new Promise((r) => setTimeout(r, 200));
    try { chromeProc.kill('SIGKILL'); } catch {}
    await webServer.close?.();
    await new Promise((r) => proxyServer.close(r));
    await swSame1.close();
    await swSame2.close();
    await swDiff.close();
    await swCpu95.close();
    await swExit1.close();
    await swFail.close();
    await swSlow.close();
    await swLong1.close();
    await swLong2.close();
    await swKeyRetry.close();
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
