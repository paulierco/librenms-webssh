(function (root) {
    'use strict';

    // Conservative prompt matcher for trailing/leading shell prompt lines only.
    const PROMPT_RE = /^[A-Za-z0-9._:/@()[\]~ -]{1,80}[#>$%]\s*$/;
    const MAX_DIFF_LINES = 2000;
    const MAX_DIFF_BYTES = 256 * 1024;
    const MAX_PREVIEW_BYTES = 256 * 1024;

    function normalizeForCompare(raw) {
        const text = String(raw || '').replace(/\r\n?/g, '\n');
        const lines = text.split('\n').map((l) => l.replace(/[ \t]+$/, ''));
        // Strip leading blank lines
        while (lines.length && lines[0] === '') lines.shift();
        // Strip trailing blank lines
        while (lines.length && lines[lines.length - 1] === '') lines.pop();
        // Strip a single trailing prompt line (if any) so "sw1#" vs "sw2#" match cleanly.
        if (lines.length && PROMPT_RE.test(lines[lines.length - 1])) {
            lines.pop();
            while (lines.length && lines[lines.length - 1] === '') lines.pop();
        }
        return lines.join('\n');
    }

    // Fast single-pass 64-bit string hash (two independent 32-bit FNV-1a lanes) so grouping
    // 50 x 1 MB outputs takes tens of milliseconds without allocating copies.
    function fastHash(str) {
        let h1 = 0x811c9dc5;
        let h2 = 0x01000193 ^ str.length;
        for (let i = 0; i < str.length; i++) {
            const c = str.charCodeAt(i);
            h1 ^= c;
            h1 = Math.imul(h1, 0x01000193);
            h2 ^= c + (i & 255);
            h2 = Math.imul(h2, 0x85ebca6b);
        }
        return str.length + ':' + (h1 >>> 0).toString(16) + ':' + (h2 >>> 0).toString(16);
    }

    function isUnknownOutcome(r) {
        if (!r) return false;
        if (r.status === 'incomplete' || r.status === 'interrupted' || r.status === 'timeout') return true;
        if (!r.ok && r.status === 'disconnected') return true;
        if (!r.ok && r.status === 'unknown') return true;
        // Shell-mode ok:true with status:'unknown' has no numeric exit code, so treat it as
        // complete for grouping only if not truncated — it still succeeded in shell mode.
        return false;
    }

    function failureCategory(r) {
        const msg = String((r && (r.stderr || r.error)) || '').toLowerCase();
        if (r.status === 'cancelled') return { key: 'cancelled', label: 'Cancelled' };
        if (msg.includes('host key') || msg.includes('hostkey') || msg.includes('known_hosts') || msg.includes('rejected')) {
            return { key: 'hostkey', label: 'Host key not trusted' };
        }
        if (msg.includes('blocked by policy') || msg.includes('command policy')) {
            return { key: 'blocked', label: 'Blocked by command policy' };
        }
        if (r.status === 'incomplete' || r.status === 'timeout') {
            return { key: 'timeout', label: 'Timed out (result unknown)' };
        }
        if (r.status === 'disconnected' || r.status === 'interrupted' || r.status === 'unknown') {
            return { key: 'unknown', label: 'Connection lost (result unknown)' };
        }
        if (msg.includes('auth') || msg.includes('password') || msg.includes('permission denied')) {
            return { key: 'auth', label: 'Login failed' };
        }
        if (msg.includes('refused') || msg.includes('unreachable') || msg.includes('enotfound') || msg.includes('econn') || msg.includes('etimedout')) {
            return { key: 'connect', label: 'Could not connect' };
        }
        return { key: 'failed', label: 'Failed' };
    }

    /**
     * Group bulk job results strictly:
     * - Only complete, non-truncated, succeeded (r.ok === true) outputs enter Same/Different groups.
     * - Truncated outputs are placed in their own group and NEVER merged with complete outputs.
     * - Failed, cancelled, timed out, blocked, and unknown devices are NEVER counted as "same answer".
     */
    function groupResults(results) {
        const list = Array.isArray(results) ? results : [];
        const completeBuckets = new Map();
        const truncatedList = [];
        const failedBuckets = new Map();

        let sameCount = 0;
        let diffCount = 0;
        let failCount = 0;
        let unknownCount = 0;

        for (let i = 0; i < list.length; i++) {
            const r = list[i];
            const rawCombined = (r.stdout || '') + (r.stderr ? '\n[stderr]\n' + r.stderr : '');
            if (r.ok && !r.truncated && r.status !== 'incomplete') {
                const norm = normalizeForCompare(rawCombined);
                const hash = fastHash(norm);
                let bucket = completeBuckets.get(hash);
                if (!bucket) {
                    bucket = { hash, sampleNorm: norm, items: [] };
                    completeBuckets.set(hash, bucket);
                }
                bucket.items.push(r);
            } else if (r.truncated) {
                failCount += 1;
                truncatedList.push(r);
            } else {
                const cat = failureCategory(r);
                if (cat.key === 'unknown' || cat.key === 'timeout') {
                    unknownCount += 1;
                }
                failCount += 1;
                let fb = failedBuckets.get(cat.key);
                if (!fb) {
                    fb = { key: cat.key, label: cat.label, items: [] };
                    failedBuckets.set(cat.key, fb);
                }
                fb.items.push(r);
            }
        }

        const bucketsArr = Array.from(completeBuckets.values()).sort((a, b) => b.items.length - a.items.length);
        const groups = [];
        let baselineNorm = '';

        if (bucketsArr.length > 0) {
            const largest = bucketsArr[0];
            baselineNorm = largest.sampleNorm;
            sameCount = largest.items.length;

            if (bucketsArr.length > 1) {
                const diffItems = [];
                for (let b = 1; b < bucketsArr.length; b++) {
                    for (const it of bucketsArr[b].items) diffItems.push(it);
                }
                diffCount = diffItems.length;
                groups.push({
                    key: 'different',
                    kind: 'diff',
                    label: 'Different answer',
                    items: diffItems,
                    baselineCount: largest.items.length,
                });
            }

            groups.push({
                key: 'same',
                kind: 'same',
                label: largest.items.length > 1 ? 'Same answer' : 'Answered',
                items: largest.items,
            });
        }

        if (truncatedList.length > 0) {
            groups.push({
                key: 'truncated',
                kind: 'truncated',
                label: 'Output cut off',
                items: truncatedList,
            });
        }

        const order = ['connect', 'hostkey', 'auth', 'blocked', 'timeout', 'unknown', 'cancelled', 'failed'];
        order.forEach((k) => {
            const fb = failedBuckets.get(k);
            if (fb && fb.items.length > 0) {
                groups.push({
                    key: fb.key,
                    kind: (fb.key === 'timeout' || fb.key === 'unknown') ? 'unknown' : 'fail',
                    label: fb.label,
                    items: fb.items,
                });
            }
        });

        // Split retry candidates: clearly failed (safe to pre-check) vs unknown/incomplete (unchecked by default).
        const retryFailed = [];
        const retryUnknown = [];
        for (const r of list) {
            if (r.ok && !r.truncated) continue;
            if (r.truncated || isUnknownOutcome(r)) {
                retryUnknown.push(r);
            } else {
                retryFailed.push(r);
            }
        }

        return {
            groups,
            baselineNorm,
            counts: {
                total: list.length,
                same: sameCount,
                different: diffCount,
                failed: failCount,
                unknown: unknownCount,
                truncated: truncatedList.length,
            },
            retryFailed,
            retryUnknown,
        };
    }

    /**
     * Bounded line-by-line diff (safe for 1 MB+ outputs without freezing the tab).
     * Red ('-') = baseline (other matching devices), Blue ('+') = this device.
     */
    function computeBoundedDiff(baseText, devText) {
        const bSlice = baseText.length > MAX_DIFF_BYTES ? baseText.slice(0, MAX_DIFF_BYTES) : baseText;
        const dSlice = devText.length > MAX_DIFF_BYTES ? devText.slice(0, MAX_DIFF_BYTES) : devText;
        const capped = baseText.length > MAX_DIFF_BYTES || devText.length > MAX_DIFF_BYTES;

        const a = bSlice.split('\n');
        const b = dSlice.split('\n');
        const n = Math.min(a.length, MAX_DIFF_LINES);
        const m = Math.min(b.length, MAX_DIFF_LINES);
        const wasLineCapped = capped || a.length > MAX_DIFF_LINES || b.length > MAX_DIFF_LINES;

        // Simple O(n+m) anchor-aligned diff using lookahead window so it never goes quadratic.
        const ops = [];
        let i = 0;
        let j = 0;
        const LOOK = 12;
        while (i < n && j < m) {
            if (a[i] === b[j]) {
                ops.push({ type: 'eq', line: b[j] });
                i += 1;
                j += 1;
                continue;
            }
            let foundInB = -1;
            let foundInA = -1;
            for (let k = 1; k <= LOOK; k++) {
                if (foundInB < 0 && j + k < m && a[i] === b[j + k]) foundInB = k;
                if (foundInA < 0 && i + k < n && a[i + k] === b[j]) foundInA = k;
                if (foundInB >= 0 && foundInA >= 0) break;
            }
            if (foundInB >= 0 && (foundInA < 0 || foundInB <= foundInA)) {
                for (let k = 0; k < foundInB; k++) ops.push({ type: 'add', line: b[j + k] });
                j += foundInB;
            } else if (foundInA >= 0) {
                for (let k = 0; k < foundInA; k++) ops.push({ type: 'del', line: a[i + k] });
                i += foundInA;
            } else {
                ops.push({ type: 'del', line: a[i] });
                ops.push({ type: 'add', line: b[j] });
                i += 1;
                j += 1;
            }
        }
        while (i < n) { ops.push({ type: 'del', line: a[i++] }); }
        while (j < m) { ops.push({ type: 'add', line: b[j++] }); }

        return { ops, capped: wasLineCapped };
    }

    function compactHostList(items) {
        if (!Array.isArray(items) || items.length === 0) return '';
        const names = items.map((x) => x.hostname || x.host || ('#' + x.device_id));
        if (names.length <= 4) return names.join(', ');
        return names.slice(0, 4).join(', ') + ' +' + (names.length - 4) + ' more';
    }

    const api = {
        normalizeForCompare,
        fastHash,
        failureCategory,
        isUnknownOutcome,
        groupResults,
        computeBoundedDiff,
        compactHostList,
        MAX_PREVIEW_BYTES,
    };

    if (typeof module !== 'undefined' && module.exports) {
        module.exports = api;
    } else {
        root.WebSshBulkUI = api;
    }
})(typeof window !== 'undefined' ? window : globalThis);
