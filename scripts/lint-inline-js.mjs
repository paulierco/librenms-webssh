/**
 * Extracts inline <script> blocks from Blade templates, fails on any unescaped
 * `{{` or `{!!` Blade echo (except `@{{`), neutralizes safe Blade directives
 * (`@json(...)`, `@if`/`@else`/`@endif`, `@foreach`/`@endforeach`, `@php`/`@endphp`),
 * syntax-checks the resulting JS, and lints with ESLint if installed (Issue #23).
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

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

function findUnescapedBladeEchoes(js) {
  const hits = [];
  // Strip Blade comments and escaped `@{{` first.
  const scrubbed = js
    .replace(/\{\{--[\s\S]*?--\}\}/g, '')
    .replace(/@\{\{/g, '__ESCAPED_BRACES__');
  const re = /(\{\{|\{!!)/g;
  let m;
  while ((m = re.exec(scrubbed)) !== null) {
    const line = scrubbed.slice(0, m.index).split('\n').length;
    hits.push({ token: m[1], line });
  }
  return hits;
}

function stripBlade(js) {
  let s = js;
  // Remove Blade comments and convert escaped @{{ to literal {{.
  s = s.replace(/\{\{--[\s\S]*?--\}\}/g, '');
  s = s.replace(/@\{\{/g, '{{');
  // Replace @json(...) with null (handles balanced parens).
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
  // Neutralize standalone @php ... @endphp and block directives on their own lines.
  s = s.replace(/@php\b[\s\S]*?@endphp/g, '');
  s = s.replace(/^\s*@(?:if|elseif|else|endif|unless|endunless|foreach|endforeach|forelse|empty|endforelse|isset|endisset)\b[^\n]*$/gm, '');
  return s;
}

const eslintBin = path.join(root, 'proxy', 'node_modules', '.bin', 'eslint');
const hasEslint = fs.existsSync(eslintBin);
const extractedBlocks = [];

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

    const echoes = findUnescapedBladeEchoes(body);
    if (echoes.length > 0) {
      failed += 1;
      for (const h of echoes) {
        console.error(`FAIL unescaped Blade echo "${h.token}" inside <script> in ${rel} (script #${blockIdx}, line ${h.line})`);
      }
      continue;
    }

    const cleaned = stripBlade(body);
    try {
      new Function(cleaned);
      checked += 1;
      extractedBlocks.push({ rel, blockIdx, cleaned });
    } catch (err) {
      failed += 1;
      console.error(`FAIL inline JS syntax in ${rel} (script #${blockIdx}): ${err.message}`);
    }
  }
}

if (hasEslint && failed === 0 && extractedBlocks.length > 0) {
  for (const blk of extractedBlocks) {
    try {
      execFileSync(eslintBin, [
        '--no-config-lookup',
        '--stdin',
        '--stdin-filename',
        `${blk.rel}#${blk.blockIdx}.js`,
        '--rule', 'no-dupe-keys:error',
        '--rule', 'no-unreachable:error',
        '--rule', 'no-duplicate-case:error',
      ], { input: blk.cleaned, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] });
    } catch (err) {
      failed += 1;
      console.error(`FAIL ESLint on inline JS in ${blk.rel} (script #${blk.blockIdx}):\n${err.stdout || err.stderr || err.message}`);
    }
  }
}

if (failed > 0) process.exit(1);
console.log(`PASS inline Blade <script> syntax check (${checked} blocks verified${hasEslint ? ', ESLint clean' : ''}).`);
