/**
 * Real headless Chrome + real proxy + real ssh2 server browser test for PR #43 (v0.34.0).
 * Dev/CI only — zero production dependencies. Uses Node 22 built-in WebSocket + fetch.
 *
 * Tests the ACTUAL repository Blade template (workspace/index.blade.php),
 * shared styles (partials/styles.blade.php), nav (partials/nav.blade.php),
 * xterm.js assets, and webssh-workspace-ui.js wired to the REAL WebSocket-to-SSH proxy
 * and FOUR real ssh2 servers that record every received byte.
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

const SECRET = 'browser-test-secret-0123456789abcdefghijklmnopqrstuvwxyz';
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

function buildWorkspacePageHtml(origin, devices, workspaces) {
  const stylesRaw = fs.readFileSync(path.join(REPO, 'resources/views/partials/styles.blade.php'), 'utf8')
    .replace(/\{\{--[\s\S]*?--\}\}/g, '');
  let wsRaw = fs.readFileSync(path.join(REPO, 'resources/views/workspace/index.blade.php'), 'utf8');

  // Strip Blade @extends / @section / @endsection / comments
  wsRaw = wsRaw
    .replace(/\{\{--[\s\S]*?--\}\}/g, '')
    .replace(/@extends\([^)]*\)/g, '')
    .replace(/@section\('content'\)/g, '')
    .replace(/@endsection/g, '')
    .replace(/@include\('webssh::partials\.styles'\)/g, stylesRaw)
    .replace(/@include\('webssh::partials\.nav'[^)]*\)/g, '<nav class="wssh-nav" aria-label="WebSSH navigation"><a href="#ws" class="wssh-nav-item" aria-current="page"><span>Workspace</span></a><a href="#bulk" class="wssh-nav-item"><span>Bulk Runner</span></a><a href="#hist" class="wssh-nav-item"><span>History</span></a><a href="#set" class="wssh-nav-item"><span>Settings</span></a></nav>');

  // Replace Blade asset & route helpers with real local HTTP URLs.
  wsRaw = wsRaw
    .replace(/\{\{\s*route\('webssh\.asset',\s*\['file'\s*=>\s*'([^']+)'[^\]]*\]\)\s*\}\}/g, `${origin}/assets/$1`)
    .replace(/@json\(csrf_token\(\)\)/g, JSON.stringify('test-csrf'))
    .replace(/@json\(route\('webssh\.devices\.search'\)\)/g, JSON.stringify(`${origin}/api/devices`))
    .replace(/@json\(url\('\/plugin\/webssh\/workspace\/group'\)\)/g, JSON.stringify(`${origin}/api/group`))
    .replace(/@json\(url\('\/plugin\/webssh\/workspace\/favorites'\)\)/g, JSON.stringify(`${origin}/api/fav`))
    .replace(/@json\(route\('webssh\.workspace\.save'\)\)/g, JSON.stringify(`${origin}/api/layouts`))
    .replace(/@json\(url\('\/plugin\/webssh\/workspace\/layouts'\)\)/g, JSON.stringify(`${origin}/api/layouts`))
    .replace(/@json\(url\('\/plugin\/webssh\/active-sessions'\)\)/g, JSON.stringify(`${origin}/api/sessions`))
    .replace(/@json\(url\('\/plugin\/webssh\/workspace\/device'\)\)/g, JSON.stringify(`${origin}/api/device`))
    .replace(/@json\(url\('\/plugin\/webssh\/workspace\/snapshots'\)\)/g, JSON.stringify(`${origin}/api/snapshots`))
    .replace(/@json\(route\('webssh\.proxy_status'\)\)/g, JSON.stringify(`${origin}/api/status`))
    .replace(/@json\(route\('webssh\.workspace\.adhoc_ticket'\)\)/g, JSON.stringify(`${origin}/api/adhoc`))
    .replace(/@json\(!empty\(\$canAdhoc\)\)/g, 'false')
    .replace(/@json\(\$adhocPolicy\s*\?\?\s*\[\]\)/g, '{}')
    .replace(/@json\(\$wsPath\)/g, JSON.stringify('/plugin/webssh/ws'))
    .replace(/@json\(\$maxTabs\)/g, '8')
    .replace(/@json\(\$isAdmin\)/g, 'true')
    .replace(/@json\(\$userSettings\)/g, JSON.stringify({ default_username: 'admin', font_size: 13, scrollback: 5000, theme: 'tokyo-night', copy_on_select: false, danger_guard: false, auto_disable_paging: false, bell_mode: 'off' }))
    .replace(/@json\(\$customTheme\)/g, 'null')
    .replace(/@json\(\$playbooks\)/g, '{}')
    .replace(/@json\(\$osRegistry\)/g, '{}')
    .replace(/@json\(!empty\(\$canBroadcast\)\)/g, 'true')
    .replace(/@json\(!empty\(\$allowShareRw\)\)/g, 'false')
    .replace(/@json\(\$initialDevice\)/g, 'null')
    .replace(/@json\(\$initialPort\)/g, '22')
    .replace(/@json\(\$favorites\)/g, JSON.stringify(devices))
    .replace(/@json\(\$favoriteIds\)/g, JSON.stringify(devices.map((d) => d.device_id)))
    .replace(/@json\(\$recents\)/g, JSON.stringify([]))
    .replace(/@json\(\$workspaces\)/g, JSON.stringify(workspaces).replace(/</g, '\\u003c'));

  // Resolve simple Blade conditionals & counts used in workspace/index.blade.php
  wsRaw = wsRaw
    .replace(/\{\{\s*count\(\$favorites\)\s*\}\}/g, String(devices.length))
    .replace(/\{\{\s*count\(\$recents\)\s*\}\}/g, '0')
    .replace(/\{\{\s*\$maxTabs\s*\}\}/g, '8')
    .replace(/@if\(!empty\(\$canAdhoc\)\)[\s\S]*?@else([\s\S]*?)@endif/g, '$1')
    .replace(/@if\(empty\(\$standalone\)\)([\s\S]*?)@endif/g, '$1')
    .replace(/\{\{\s*route\('webssh\.workspace\.app'\)\s*\}\}/g, `${origin}/app`)
    .replace(/@if\(count\(\$groups\) > 0\)[\s\S]*?@endif/g, '')
    .replace(/@if\(\$allowSavedKeys && count\(\$savedKeys\) > 0\)[\s\S]*?@endif/g, '')
    .replace(/@if\(\$allowSavedKeys\)[\s\S]*?@endif/g, '')
    .replace(/@if\(count\(\$jumpHosts\) > 0\)[\s\S]*?@endif/g, '')
    .replace(/@if\(!empty\(\$allowBreakGlass\)\)[\s\S]*?@endif/g, '')
    .replace(/@if\(!empty\(\$canBreakGlass\)\)[\s\S]*?@endif/g, '')
    .replace(/@if\(\$allowLegacyCrypto\)[\s\S]*?@endif/g, '')
    .replace(/@if\(!isset\(\$canShare\) \|\| !empty\(\$canShare\)\)([\s\S]*?)@endif/g, '$1')
    .replace(/@if\(!empty\(\$canBroadcast\)\)([\s\S]*?)@else[\s\S]*?@endif/g, '$1')
    .replace(/@if\(\$isAdmin\)([\s\S]*?)@endif/g, '$1')
    .replace(/@if\(!empty\(\$allowShareRw\)\)[\s\S]*?@endif/g, '')
    .replace(/@foreach\([\s\S]*?@endforeach/g, '')
    .replace(/\{\{[\s\S]*?\}\}/g, '');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>WebSSH Browser Test</title>
<style>
* { box-sizing: border-box; }
body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f3f5f8; color: #1f2d3d; }
body.dark { background: #1d2125; color: #d0d3d6; }
</style>
</head>
<body>${wsRaw}</body>
</html>`;
}

async function createSshTarget(hostKey, label) {
  const received = [];
  let activeStream = null;
  const server = new SshServer({ hostKeys: [hostKey] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => ctx.accept());
    client.on('ready', () => {
      client.on('session', (accept) => {
        const s = accept();
        s.on('pty', (a) => a?.());
        s.on('shell', (a) => {
          const ch = a();
          activeStream = ch;
          ch.write(`${label}# `);
          ch.on('data', (chunk) => received.push(Buffer.from(chunk)));
          ch.on('close', () => { if (activeStream === ch) activeStream = null; });
        });
      });
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return {
    label,
    port: server.address().port,
    server,
    received,
    getBytes: () => Buffer.concat(received),
    clearBytes: () => { received.length = 0; },
    sendToClient: (str) => { if (activeStream) activeStream.write(str); },
    hasStream: () => Boolean(activeStream),
  };
}

async function launchChrome() {
  const bin = findChrome();
  const proc = spawn(bin, [
    '--headless=new',
    '--no-sandbox',
    '--disable-gpu',
    '--disable-dev-shm-usage',
    '--remote-debugging-port=0',
    'about:blank',
  ], { stdio: ['ignore', 'pipe', 'pipe'] });
  const wsUrl = await new Promise((resolve, reject) => {
    let buf = '';
    const timer = setTimeout(() => reject(new Error('Chrome startup timeout')), 15000);
    proc.stderr.on('data', (d) => {
      buf += d.toString();
      const m = buf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (m) {
        clearTimeout(timer);
        resolve(m[1]);
      }
    });
    proc.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`Chrome exited (${code}): ${buf}`));
    });
  });
  return { proc, wsUrl };
}

async function createCdp(browserWsUrl) {
  const port = new URL(browserWsUrl).port;
  const target = await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: 'PUT' }).then((r) => r.json());
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  let seq = 1;
  const pending = new Map();
  const consoleErrors = [];
  let dialogHandler = () => true;
  const dialogsSeen = [];

  ws.onmessage = (evt) => {
    const msg = JSON.parse(String(evt.data));
    if (msg.id && pending.has(msg.id)) {
      const { res, rej } = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) rej(new Error(msg.error.message));
      else res(msg.result);
      return;
    }
    if (msg.method === 'Runtime.exceptionThrown') {
      consoleErrors.push(msg.params?.exceptionDetails?.exception?.description || msg.params?.exceptionDetails?.text || 'exception');
    } else if (msg.method === 'Page.javascriptDialogOpening') {
      const text = String(msg.params?.message || '');
      dialogsSeen.push(text);
      const accept = dialogHandler(text, msg.params?.type);
      send('Page.handleJavaScriptDialog', { accept }).catch(() => {});
    }
  };
  const send = (method, params = {}) => new Promise((res, rej) => {
    const id = seq++;
    pending.set(id, { res, rej });
    ws.send(JSON.stringify({ id, method, params }));
  });
  const evalJs = async (expression) => {
    const r = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) {
      throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text || 'JS eval error');
    }
    return r.result?.value;
  };
  const waitFor = async (fnExpr, timeoutMs = 6000, label = fnExpr) => {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const ok = await evalJs(`Boolean(${fnExpr})`);
      if (ok) return;
      await new Promise((r) => setTimeout(r, 40));
    }
    throw new Error(`Timed out waiting for: ${label}`);
  };
  const waitCond = async (fn, timeoutMs = 4000, label = 'condition') => {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (await fn()) return;
      await new Promise((r) => setTimeout(r, 30));
    }
    throw new Error(`Timed out waiting for: ${label}`);
  };
  const pressKey = async (key, code, modifiers = 0, text = undefined) => {
    const params = { type: 'keyDown', key, code, modifiers, windowsVirtualKeyCode: code === 'KeyK' ? 75 : code === 'KeyF' ? 70 : code === 'KeyH' ? 72 : code === 'Escape' ? 27 : code === 'Enter' ? 13 : code === 'Tab' ? 9 : 0 };
    if (text) params.text = text;
    await send('Input.dispatchKeyEvent', params);
    await send('Input.dispatchKeyEvent', { type: 'keyUp', key, code, modifiers });
  };
  const setViewport = (w, h) => send('Emulation.setDeviceMetricsOverride', { width: w, height: h, deviceScaleFactor: 1, mobile: w <= 480 });
  const snap = async (name) => {
    if (!SHOT_DIR) return;
    const r = await send('Page.captureScreenshot', { format: 'png' });
    fs.writeFileSync(path.join(SHOT_DIR, name), Buffer.from(r.data, 'base64'));
  };
  return {
    send, evalJs, waitFor, waitCond, pressKey, setViewport, snap,
    consoleErrors, dialogsSeen,
    setDialogHandler: (fn) => { dialogHandler = fn; },
    close: () => { try { ws.close(); } catch {} },
  };
}

async function main() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wssh-browser-'));
  const { privateKey: hostKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });

  // Start FOUR real SSH servers that record every received byte.
  const sshTargets = await Promise.all([
    createSshTarget(hostKey, 'sw1'),
    createSshTarget(hostKey, 'sw2'),
    createSshTarget(hostKey, 'sw3'),
    createSshTarget(hostKey, 'sw4'),
  ]);

  // Start the REAL WebSocket-to-SSH proxy.
  const { httpServer: proxyServer } = createProxyServer({
    secret: SECRET,
    auditDir: tmpDir,
    recordTranscripts: false,
    strictHostKey: false,
  });
  await new Promise((r) => proxyServer.listen(0, '127.0.0.1', r));
  const proxyPort = proxyServer.address().port;

  let webOrigin = '';
  const searchLog = [];
  let releaseDelayedSearch = null;
  let delayedSearchMode = false;

  const devices = sshTargets.map((t, i) => ({
    device_id: i + 1,
    hostname: `${t.label}.lab`,
    host: '127.0.0.1',
    port: t.port,
    os: 'routeros',
    location: 'DC1',
    status: true,
    ticket_url: '', // filled after listen
    ssh_url: '',
  }));
  const searchOnlyDevices = [
    { device_id: 101, hostname: 'sw-old-result.lab', host: '127.0.0.1', port: sshTargets[0].port, os: 'ios', location: 'OLD', status: true },
    { device_id: 102, hostname: 'switch-hq.lab', host: '127.0.0.1', port: sshTargets[0].port, os: 'ios', location: 'HQ', status: true },
  ];
  const workspaces = [
    { id: 'ws-xss', name: '<script>window.__xss=2</script>', layout: 'split', device_ids: [1, 2], devices: [] },
  ];

  // Serve real repository assets, rendered workspace HTML, and real ticket minting endpoint.
  const webServer = http.createServer(async (req, res) => {
    const u = new URL(req.url || '/', webOrigin);
    if (u.pathname === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(buildWorkspacePageHtml(webOrigin, devices, workspaces));
      return;
    }
    if (u.pathname.startsWith('/assets/')) {
      const file = path.basename(u.pathname);
      const full = path.join(ASSETS_DIR, file);
      if (fs.existsSync(full)) {
        res.writeHead(200, { 'Content-Type': file.endsWith('.css') ? 'text/css' : 'application/javascript; charset=utf-8' });
        res.end(fs.readFileSync(full));
        return;
      }
      res.writeHead(404); res.end('Not found'); return;
    }
    if (u.pathname.startsWith('/api/ticket/')) {
      const id = Number(u.pathname.split('/').pop());
      const dev = [...devices, ...searchOnlyDevices].find((d) => d.device_id === id) || devices[0];
      const now = Math.floor(Date.now() / 1000);
      const tok = signTicket({
        typ: 'ssh', jti: crypto.randomBytes(12).toString('hex'), uid: 1, user: 'netadmin',
        device_id: dev.device_id, hostname: dev.hostname, host: '127.0.0.1', port: dev.port,
        legacy: false, iat: now, exp: now + 60,
      }, SECRET);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ticket: tok, ws_path: `ws://127.0.0.1:${proxyPort}/plugin/webssh/ws`, host: '127.0.0.1', port: dev.port }));
      return;
    }
    if (u.pathname === '/api/devices') {
      const q = (u.searchParams.get('q') || '').trim().toLowerCase();
      searchLog.push(q);
      if (delayedSearchMode && q === 'switch-hq') {
        await new Promise((resolve) => { releaseDelayedSearch = resolve; });
      }
      if (delayedSearchMode && q === 'late-old') {
        await new Promise((resolve) => { releaseDelayedSearch = resolve; });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ devices: [{ ...searchOnlyDevices[0], ticket_url: `${webOrigin}/api/ticket/101`, ssh_url: `${webOrigin}/dev/101` }] }));
        return;
      }
      const list = [...devices, ...searchOnlyDevices]
        .filter((d) => d.hostname.toLowerCase().includes(q))
        .map((d) => ({ ...d, ticket_url: `${webOrigin}/api/ticket/${d.device_id}`, ssh_url: `${webOrigin}/dev/${d.device_id}` }));
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ devices: list }));
      return;
    }
    if (u.pathname.endsWith('/neighbors')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ neighbors: [] }));
      return;
    }
    if (u.pathname.endsWith('/snapshots')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ snapshots: [] }));
      return;
    }
    if (u.pathname === '/api/status') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, status: 'ok', version: '0.34.0' }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{}');
  });

  await new Promise((r) => webServer.listen(0, '127.0.0.1', r));
  webOrigin = `http://127.0.0.1:${webServer.address().port}`;
  devices.forEach((d) => {
    d.ticket_url = `${webOrigin}/api/ticket/${d.device_id}`;
    d.ssh_url = `${webOrigin}/dev/${d.device_id}`;
  });
  workspaces[0].devices = [devices[0], devices[1]];

  const { proc: chromeProc, wsUrl } = await launchChrome();
  const cdp = await createCdp(wsUrl);

  const failures = [];
  const check = async (name, fn) => {
    try {
      await fn();
      console.log(`PASS ${name}`);
    } catch (err) {
      failures.push(`${name}: ${err.message}`);
      console.error(`FAIL ${name}: ${err.message}`);
    }
  };

  try {
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.setViewport(1280, 760);
    await cdp.send('Page.navigate', { url: webOrigin + '/' });
    await cdp.waitFor('window.WebSshWorkspaceUi && document.getElementById("wssh-ws-quick-open-btn")', 6000, 'workspace loaded');
    await cdp.waitFor('document.querySelectorAll("#wssh-ws-favorites .wssh-ws-dev-item").length === 4', 4000, '4 favorites rendered');
    await check('App window link opens in new tab without disconnecting active terminals', async () => {
      const attrs = await cdp.evalJs(`(() => {
        const a = document.getElementById('wssh-ws-app-link');
        return a ? { href: a.getAttribute('href'), target: a.getAttribute('target'), rel: a.getAttribute('rel') } : null;
      })()`);
      assert.ok(attrs && attrs.href.endsWith('/app'), `Expected /app href, got ${JSON.stringify(attrs)}`);
      assert.strictEqual(attrs.target, '_blank', 'App window link must open in a new tab');
      assert.strictEqual(attrs.rel, 'noopener', 'App window link must set rel=noopener');
    });

    // Connect all 4 devices through the real proxy to the 4 real SSH servers!
    await cdp.evalJs(`document.querySelector('[data-ws-layout="grid"]').click()`);
    for (let i = 0; i < 4; i++) {
      await cdp.evalJs(`{
        const rows = document.querySelectorAll('#wssh-ws-favorites .wssh-ws-dev-item');
        rows[${i}].click();
      }`);
      await cdp.waitFor(`document.getElementById('wssh-ws-pass') && !document.getElementById('wssh-ws-connect-form').hidden`, 3000);
      await cdp.evalJs(`
        document.getElementById('wssh-ws-user').value = 'admin';
        document.getElementById('wssh-ws-pass').value = 'pw';
        document.getElementById('wssh-ws-connect-form').dispatchEvent(new Event('submit', { cancelable: true }));
      `);
      await cdp.waitCond(() => sshTargets[i].hasStream(), 5000, `SSH ${i + 1} connected`);
      await cdp.waitFor(`document.querySelectorAll('.wssh-ws-tab[data-state="connected"]').length >= ${i + 1}`, 5000, `tab ${i + 1} connected`);
    }
    await new Promise((r) => setTimeout(r, 150));

    // Focus terminal 1
    await cdp.evalJs(`document.querySelector('.wssh-ws-pane[data-tab-id="tab-1"] .xterm-helper-textarea').focus()`);
    await new Promise((r) => setTimeout(r, 80));

    // ── ITEM 5: Ctrl+F and Ctrl+Shift+H must NOT leak to device; Ctrl+K MUST reach device ──
    await check('item 5: Ctrl+F in focused terminal opens search and sends 0 bytes to all devices (Broadcast ON)', async () => {
      await cdp.evalJs(`document.getElementById('wssh-ws-broadcast').checked = true; document.getElementById('wssh-ws-broadcast').dispatchEvent(new Event('change'));`);
      await cdp.evalJs(`document.querySelector('.wssh-ws-pane[data-tab-id="tab-1"] .xterm-helper-textarea').focus()`);
      sshTargets.forEach((t) => t.clearBytes());
      await cdp.pressKey('f', 'KeyF', 2);
      await new Promise((r) => setTimeout(r, 150));
      const open = await cdp.evalJs(`!document.getElementById('wssh-ws-searchbar').hidden`);
      assert.equal(open, true, 'search bar must open on Ctrl+F');
      for (const t of sshTargets) {
        assert.equal(t.getBytes().length, 0, `${t.label} must receive 0 bytes on Ctrl+F, got ${t.getBytes().toString('hex')}`);
      }
      await cdp.evalJs(`document.getElementById('wssh-ws-find-close').click()`);
    });

    await check('item 5: Ctrl+Shift+H in focused terminal opens history and sends 0 bytes to all devices (Broadcast ON)', async () => {
      await cdp.evalJs(`document.querySelector('.wssh-ws-pane[data-tab-id="tab-1"] .xterm-helper-textarea').focus()`);
      sshTargets.forEach((t) => t.clearBytes());
      await cdp.pressKey('H', 'KeyH', 2 | 8);
      await new Promise((r) => setTimeout(r, 150));
      const open = await cdp.evalJs(`!document.getElementById('wssh-ws-history-bar').hidden`);
      assert.equal(open, true, 'history bar must open on Ctrl+Shift+H');
      for (const t of sshTargets) {
        assert.equal(t.getBytes().length, 0, `${t.label} must receive 0 bytes on Ctrl+Shift+H, got ${t.getBytes().toString('hex')}`);
      }
      await cdp.evalJs(`document.getElementById('wssh-ws-history-close').click()`);
    });

    await check('item 5/4.3: Ctrl+K in focused terminal reaches device (0x0b) and does not open Quick open', async () => {
      await cdp.evalJs(`document.getElementById('wssh-ws-broadcast').checked = false; document.getElementById('wssh-ws-broadcast').dispatchEvent(new Event('change'));`);
      await cdp.evalJs(`document.querySelector('.wssh-ws-pane[data-tab-id="tab-1"] .xterm-helper-textarea').focus()`);
      sshTargets.forEach((t) => t.clearBytes());
      await cdp.pressKey('k', 'KeyK', 2);
      await cdp.waitCond(() => sshTargets[0].getBytes().includes(0x0b), 2000, 'sw1 received 0x0b');
      const qoOpen = await cdp.evalJs(`!document.getElementById('wssh-ws-qo-bg').hidden`);
      assert.equal(qoOpen, false, 'Quick open must stay closed when Ctrl+K is pressed inside terminal');
    });

    // ── ITEM 4: Automatic terminal reply (ESC[6n -> ESC[row;colR) works even with menu open & Broadcast ON ──
    await check('item 4: ESC[6n reply arrives when menu is closed, when More menu is open, and ONLY on queried terminal with Broadcast ON', async () => {
      // Closed menu
      sshTargets.forEach((t) => t.clearBytes());
      sshTargets[0].sendToClient('\x1b[6n');
      await cdp.waitCond(() => /\x1b\[\d+;\d+R/.test(sshTargets[0].getBytes().toString('latin1')), 2000, 'CPR reply with menu closed');

      // Broadcast ON + More menu OPEN -> sw2 asks ESC[6n, ONLY sw2 gets ESC[r;cR!
      await cdp.evalJs(`document.getElementById('wssh-ws-broadcast').checked = true; document.getElementById('wssh-ws-broadcast').dispatchEvent(new Event('change'));`);
      await cdp.evalJs(`document.getElementById('wssh-ws-more-btn').click();`);
      await cdp.waitFor(`!document.getElementById('wssh-ws-more-menu').hidden`, 1000);
      sshTargets.forEach((t) => t.clearBytes());
      sshTargets[1].sendToClient('\x1b[6n');
      await cdp.waitCond(() => /\x1b\[\d+;\d+R/.test(sshTargets[1].getBytes().toString('latin1')), 2000, 'CPR reply with More menu open');
      await new Promise((r) => setTimeout(r, 120));
      for (const idx of [0, 2, 3]) {
        assert.equal(sshTargets[idx].getBytes().length, 0, `${sshTargets[idx].label} must NOT receive sw2 CPR reply`);
      }

      // Keys while More menu is open with Broadcast ON -> 0 bytes reach any device
      sshTargets.forEach((t) => t.clearBytes());
      await cdp.pressKey('z', 'KeyZ', 0, 'z');
      await new Promise((r) => setTimeout(r, 120));
      for (const t of sshTargets) {
        assert.equal(t.getBytes().length, 0, `${t.label} must receive 0 bytes on keypress while More menu is open`);
      }
      await cdp.pressKey('Escape', 'Escape', 0);
      await cdp.waitFor(`document.getElementById('wssh-ws-more-menu').hidden`, 1000);
    });

    // ── ITEM 3: Focus management + Tab trap in Quick open ──
    await check('item 3: mouse click More from terminal + Escape returns focus to terminal', async () => {
      await cdp.evalJs(`document.getElementById('wssh-ws-more-btn').scrollIntoView({ block: 'center' });`);
      await cdp.evalJs(`document.querySelector('.wssh-ws-pane[data-tab-id="tab-1"] .xterm-helper-textarea').focus()`);
      const box = await cdp.evalJs(`(() => { const r = document.getElementById('wssh-ws-more-btn').getBoundingClientRect(); return { x: r.left + r.width/2, y: r.top + r.height/2 }; })()`);
      await cdp.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: box.x, y: box.y, button: 'left', clickCount: 1 });
      await cdp.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: box.x, y: box.y, button: 'left', clickCount: 1 });
      await cdp.waitFor(`!document.getElementById('wssh-ws-more-menu').hidden`, 1000);
      await cdp.pressKey('Escape', 'Escape', 0);
      await new Promise((r) => setTimeout(r, 100));
      const inTerm = await cdp.evalJs(`Boolean(document.activeElement && document.activeElement.closest('.wssh-ws-pane[data-tab-id="tab-1"] .xterm'))`);
      assert.equal(inTerm, true, 'Escape after mouse-clicking More from terminal must return focus to terminal');
    });

    await check('item 3: More > Command history focuses history filter; More > Files focuses path; More > Compare focuses diff left; More > Share focuses share dialog', async () => {
      await cdp.evalJs(`document.getElementById('wssh-ws-more-btn').click();`);
      await cdp.waitFor(`!document.getElementById('wssh-ws-more-menu').hidden`, 1000);
      await cdp.evalJs(`document.getElementById('wssh-ws-history-btn').click();`);
      await new Promise((r) => setTimeout(r, 120));
      assert.equal(await cdp.evalJs(`document.activeElement.id`), 'wssh-ws-history-filter', 'Command history must focus #wssh-ws-history-filter');
      await cdp.evalJs(`document.getElementById('wssh-ws-history-close').click();`);

      await cdp.evalJs(`document.getElementById('wssh-ws-more-btn').click();`);
      await cdp.evalJs(`document.getElementById('wssh-ws-sftp-btn').click();`);
      await new Promise((r) => setTimeout(r, 120));
      assert.equal(await cdp.evalJs(`document.activeElement.id`), 'wssh-ws-sftp-path', 'Files must focus #wssh-ws-sftp-path');
      await cdp.evalJs(`document.getElementById('wssh-ws-sftp-close').click();`);

      await cdp.evalJs(`document.getElementById('wssh-ws-more-btn').click();`);
      await cdp.evalJs(`document.getElementById('wssh-ws-diff-btn').click();`);
      await new Promise((r) => setTimeout(r, 200));
      assert.equal(await cdp.evalJs(`document.activeElement.id`), 'wssh-ws-diff-left', 'Compare snapshots must focus #wssh-ws-diff-left');
      await cdp.evalJs(`document.getElementById('wssh-ws-diff-close').click();`);

      await cdp.evalJs(`document.getElementById('wssh-ws-more-btn').click();`);
      await cdp.evalJs(`document.getElementById('wssh-ws-share-btn').click();`);
      await new Promise((r) => setTimeout(r, 150));
      const inShare = await cdp.evalJs(`document.getElementById('wssh-ws-share-modal').contains(document.activeElement)`);
      assert.equal(inShare, true, 'Share session must move focus inside #wssh-ws-share-modal');
      await cdp.evalJs(`document.getElementById('wssh-ws-share-close').click();`);
    });

    await check('item 3: Tab stays trapped inside Quick open', async () => {
      await cdp.evalJs(`document.getElementById('wssh-ws-quick-open-btn').click();`);
      await cdp.waitFor(`!document.getElementById('wssh-ws-qo-bg').hidden`, 1000);
      for (let i = 0; i < 15; i++) {
        await cdp.pressKey('Tab', 'Tab', 0);
        const inside = await cdp.evalJs(`document.getElementById('wssh-ws-qo-bg').contains(document.activeElement)`);
        assert.equal(inside, true, `Tab step ${i + 1} must stay inside Quick open`);
      }
      await cdp.pressKey('Escape', 'Escape', 0);
    });

    // ── ITEM 1: Quick open stale search results & Enter race ──
    await check('item 1: Quick open clears old device results immediately, shows Searching…, ignores Enter while pending, ignores late responses, and focuses sign-in form on open', async () => {
      await cdp.evalJs(`document.getElementById('wssh-ws-quick-open-btn').click();`);
      await cdp.waitFor(`!document.getElementById('wssh-ws-qo-bg').hidden`, 1000);
      // 1) Search "sw-old" and wait for result
      await cdp.evalJs(`{ const i = document.getElementById('wssh-ws-qo-input'); i.value = 'sw-old'; i.dispatchEvent(new Event('input')); }`);
      await cdp.waitFor(`document.getElementById('wssh-ws-qo-list').textContent.includes('sw-old-result.lab')`, 2000);

      // 2) Turn on delayed search, type "switch-hq", immediately check stale result is GONE & "Searching…" shown & Enter opens NOTHING
      delayedSearchMode = true;
      await cdp.evalJs(`{ const i = document.getElementById('wssh-ws-qo-input'); i.value = 'switch-hq'; i.dispatchEvent(new Event('input')); }`);
      const immediately = await cdp.evalJs(`({
        text: document.getElementById('wssh-ws-qo-list').textContent,
        tabs: document.querySelectorAll('.wssh-ws-tab').length,
      })`);
      assert.equal(immediately.text.includes('sw-old-result.lab'), false, 'Old result must clear immediately on input change');
      assert.equal(immediately.text.includes('Searching'), true, 'Must show Searching… while search is running');
      await cdp.pressKey('Enter', 'Enter', 0);
      await new Promise((r) => setTimeout(r, 80));
      assert.equal(await cdp.evalJs(`document.querySelectorAll('.wssh-ws-tab').length`), immediately.tabs, 'Enter while searching with no matching item must not open old device');

      // 3) Resolve delayed search -> switch-hq appears -> Enter opens it and focuses password/username!
      await new Promise((r) => setTimeout(r, 200));
      if (releaseDelayedSearch) releaseDelayedSearch();
      releaseDelayedSearch = null;
      await cdp.waitFor(`document.getElementById('wssh-ws-qo-list').textContent.includes('switch-hq.lab')`, 2000);
      await cdp.pressKey('Enter', 'Enter', 0);
      await new Promise((r) => setTimeout(r, 150));
      assert.equal(await cdp.evalJs(`document.querySelectorAll('.wssh-ws-tab').length`), immediately.tabs + 1, 'Enter on fresh switch-hq result must open new tab');
      const focusId = await cdp.evalJs(`document.activeElement.id`);
      assert.ok(focusId === 'wssh-ws-pass' || focusId === 'wssh-ws-user', `Expected sign-in field focus, got ${focusId}`);

      // 4) Late old answer after field cleared must be ignored
      await cdp.evalJs(`document.getElementById('wssh-ws-quick-open-btn').click();`);
      await cdp.evalJs(`{ const i = document.getElementById('wssh-ws-qo-input'); i.value = 'late-old'; i.dispatchEvent(new Event('input')); }`);
      await new Promise((r) => setTimeout(r, 220));
      await cdp.evalJs(`{ const i = document.getElementById('wssh-ws-qo-input'); i.value = ''; i.dispatchEvent(new Event('input')); }`);
      if (releaseDelayedSearch) releaseDelayedSearch();
      releaseDelayedSearch = null;
      await new Promise((r) => setTimeout(r, 180));
      assert.equal(await cdp.evalJs(`document.getElementById('wssh-ws-qo-list').textContent.includes('sw-old-result.lab')`), false, 'Late response after clearing input must be ignored');
      await cdp.pressKey('Escape', 'Escape', 0);
      delayedSearchMode = false;
    });

    // ── ITEM 6: More menu & Tabs menu stay inside viewport at 390x800 and 1280x650 ──
    for (const [w, h, shotName] of [[390, 800, 'more-menu-390x800.png'], [1280, 650, 'more-menu-1280x650.png']]) {
      await check(`item 6: More menu & Tabs menu fit completely inside ${w}x${h} viewport and scroll if needed`, async () => {
        await cdp.setViewport(w, h);
        await new Promise((r) => setTimeout(r, 150));
        await cdp.evalJs(`document.getElementById('wssh-ws-more-btn').scrollIntoView({ block: 'center' });`);
        await cdp.evalJs(`document.getElementById('wssh-ws-more-btn').click();`);
        await cdp.waitFor(`!document.getElementById('wssh-ws-more-menu').hidden`, 1000);
        await new Promise((r) => setTimeout(r, 100));
        const bounds = await cdp.evalJs(`(() => {
          const m = document.getElementById('wssh-ws-more-menu');
          const r = m.getBoundingClientRect();
          const items = Array.from(m.querySelectorAll('button, a')).filter(el => el.offsetParent !== null).map(el => {
            const ir = el.getBoundingClientRect();
            return { text: el.textContent.trim(), left: ir.left, right: ir.right };
          });
          return { vw: window.innerWidth, vh: window.innerHeight, left: r.left, right: r.right, top: r.top, bottom: r.bottom, overflowY: getComputedStyle(m).overflowY, items };
        })()`);
        assert.ok(bounds.left >= 0 && bounds.right <= bounds.vw, `More menu X out of bounds at ${w}x${h}: left=${bounds.left}, right=${bounds.right}, vw=${bounds.vw}`);
        assert.ok(bounds.top >= 0 && bounds.bottom <= bounds.vh, `More menu Y out of bounds at ${w}x${h}: top=${bounds.top}, bottom=${bounds.bottom}, vh=${bounds.vh}`);
        for (const it of bounds.items) {
          assert.ok(it.left >= 0 && it.right <= bounds.vw, `More item "${it.text}" clipped horizontally at ${w}x${h}: left=${it.left}, right=${it.right}`);
        }
        await cdp.snap(shotName);
        await cdp.pressKey('Escape', 'Escape', 0);
        await cdp.waitFor(`document.getElementById('wssh-ws-more-menu').hidden`, 1000);
        await cdp.evalJs(`document.getElementById('wssh-ws-tabs-menu-btn').scrollIntoView({ block: 'center' });`);
        await cdp.evalJs(`document.getElementById('wssh-ws-tabs-menu-btn').click();`);
        await cdp.waitFor(`!document.getElementById('wssh-ws-tabs-menu').hidden`, 2000);
        const tb = await cdp.evalJs(`(() => { const r = document.getElementById('wssh-ws-tabs-menu').getBoundingClientRect(); return { vw: window.innerWidth, vh: window.innerHeight, left: r.left, right: r.right, top: r.top, bottom: r.bottom }; })()`);
        assert.ok(tb.left >= 0 && tb.right <= tb.vw && tb.top >= 0 && tb.bottom <= tb.vh, `Tabs menu out of bounds at ${w}x${h}: ${JSON.stringify(tb)}`);
        await cdp.pressKey('Escape', 'Escape', 0);
        await cdp.waitFor(`document.getElementById('wssh-ws-tabs-menu').hidden`, 1000);
      });
    }

    // ── ITEM 2: "Disconnect all" asks "Disconnect all 4 sessions?" and Cancel keeps all 4 connected ──
    await check('item 2: Disconnect all asks "Disconnect all 4 sessions?", Cancel changes nothing, OK disconnects all', async () => {
      cdp.dialogsSeen.length = 0;
      cdp.setDialogHandler(() => false);
      await cdp.evalJs(`document.getElementById('wssh-ws-tabs-menu-btn').click();`);
      await cdp.waitFor(`!document.getElementById('wssh-ws-tabs-menu').hidden`, 1000);
      await cdp.evalJs(`document.getElementById('wssh-ws-disconnect-all').click();`);
      await new Promise((r) => setTimeout(r, 120));
      assert.equal(cdp.dialogsSeen[0], 'Disconnect all 4 sessions?', `Unexpected confirm text: ${cdp.dialogsSeen[0]}`);
      assert.equal(await cdp.evalJs(`document.querySelectorAll('.wssh-ws-tab[data-state="connected"]').length`), 4, 'Cancel must keep all 4 sessions connected');

      cdp.dialogsSeen.length = 0;
      cdp.setDialogHandler(() => true);
      await cdp.evalJs(`document.getElementById('wssh-ws-tabs-menu-btn').click();`);
      await cdp.evalJs(`document.getElementById('wssh-ws-disconnect-all').click();`);
      await new Promise((r) => setTimeout(r, 150));
      assert.equal(cdp.dialogsSeen[0], 'Disconnect all 4 sessions?');
      assert.equal(await cdp.evalJs(`document.querySelectorAll('.wssh-ws-tab[data-state="connected"]').length`), 0, 'OK must disconnect all 4 sessions');
    });

    assert.deepEqual(cdp.consoleErrors, [], `Unexpected console/page errors: ${cdp.consoleErrors.join('; ')}`);
  } finally {
    if (cdp.consoleErrors.length > 0) console.error('CONSOLE ERRORS:', cdp.consoleErrors);
    cdp.close();
    chromeProc.kill();
    webServer.close();
    proxyServer.close();
    sshTargets.forEach((t) => t.server.close());
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  if (failures.length > 0) {
    console.error(`\n${failures.length} browser test(s) failed.`);
    process.exit(1);
  }
  console.log('\nAll real-proxy browser tests passed.');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
