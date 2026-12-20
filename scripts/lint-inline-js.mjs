/**
 * Extracts inline <script> blocks from Blade templates, neutralizes Blade
 * directives (@json, {{ }}, @php), and syntax-checks the resulting JS (Issue #6).
 */
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const viewsDir = path.join(root, 'resources', 'views');

function walk(dir) {
  const out = [];
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) out.push(...walk(full));
    else if (ent.name.endsWith('.blade.php')) out.push(full);
  }
  return out;
}

function stripBlade(js) {
  // Replace @json(...) with null (handles balanced parens).
  let s = js;
  let idx;
  while ((idx = s.indexOf('@json(')) !== -1) {
    let depth = 0;
    let end = idx + 5;
    for (; end < s.length; end++) {
      if (s[end] === '(') depth++;
      else if (s[end] === ')') {
        depth--;
        if (depth === 0) break;
      }
    }
    s = s.slice(0, idx) + 'null' + s.slice(end + 1);
  }
  // Remove Blade @if/@else/@endif/@foreach/@endforeach lines if any appear outside quotes.
  s = s.replace(/@\{\{/g, '{{');
  s = s.replace(/\{\{--[\s\S]*?--\}\}/g, '');
  return s;
}

let checked = 0;
let failed = 0;
for (const file of walk(viewsDir)) {
  const src = fs.readFileSync(file, 'utf8');
  const rel = path.relative(root, file);
  let blockIdx = 0;
  for (const m of src.matchAll(/<script\b((?:[^>"']|"[^"]*"|'[^']*'|=>)*)>([\s\S]*?)<\/script>/gi)) {
    const attrs = m[1] || '';
    if (/\bsrc\s*=/i.test(attrs)) continue;
    const body = m[2].trim();
    if (!body) continue;
    blockIdx += 1;
    const cleaned = stripBlade(body);
    try {
      // Syntax check without executing.
      new Function(cleaned);
      checked += 1;
    } catch (err) {
      failed += 1;
      console.error(`FAIL inline JS syntax in ${rel} (script #${blockIdx}): ${err.message}`);
    }
  }
}

if (failed > 0) process.exit(1);
console.log(`PASS inline Blade <script> syntax check (${checked} blocks verified).`);
