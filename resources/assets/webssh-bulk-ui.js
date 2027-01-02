(function (root) {
    'use strict';

    const MAX_DIFF_LINES = 2000;
    const MAX_DIFF_BYTES = 256 * 1024;
    const MAX_PREVIEW_BYTES = 256 * 1024;
    const DIFF_CONTEXT_LINES = 2;

    /**
     * Normalize command output for comparison WITHOUT guessing prompts:
     * - Normalize CRLF/CR to LF and strip trailing spaces/tabs on each line.
     * - In exec mode (or when detectedPrompt is missing/empty), remove nothing else.
     * - In shell mode with an exact detectedPrompt from the proxy, remove the final line
     *   ONLY if it is strictly equal to that detected prompt.
     */
    function normalizeForCompare(raw, execMode, detectedPrompt) {
        const text = String(raw || '').replace(/\r\n?/g, '\n');
        const lines = text.split('\n').map((l) => l.replace(/[ \t]+$/, ''));

        if (execMode === 'shell' && typeof detectedPrompt === 'string' && detectedPrompt.trim() !== '') {
            const promptClean = detectedPrompt.replace(/\r\n?/g, '\n').replace(/[ \t]+$/, '');
            // Ignore trailing blank lines only when checking whether the final non-empty line
            // equals the exact proxy-detected prompt for this device.
            let lastNonEmpty = lines.length - 1;
            while (lastNonEmpty >= 0 && lines[lastNonEmpty] === '') lastNonEmpty -= 1;
            if (lastNonEmpty >= 0 && lines[lastNonEmpty] === promptClean) {
                lines.splice(lastNonEmpty);
                while (lines.length && lines[lines.length - 1] === '') lines.pop();
            }
        }
        return lines.join('\n');
    }

    // Fast single-pass 64-bit string hash (two independent 32-bit FNV-1a lanes) so grouping
    // 50 x 1 MB outputs takes tens of milliseconds without allocating copies.
    // Callers MUST verify full string equality on bucket collision.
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

    /**
     * Classify a non-OK bulk result strictly by structured proxy status/fields.
     * Never inspects stderr/error text from the device, so device output such as
     * "rejected" or "permission denied" cannot change the group.
     */
    function failureCategory(r) {
        const st = r && r.status ? String(r.status) : '';
        if (st === 'cancelled') return { key: 'cancelled', label: 'Cancelled' };
        if (st === 'aborted') return { key: 'aborted', label: 'Skipped after login failure' };
        if (st === 'policy_blocked') return { key: 'blocked', label: 'Blocked by command policy' };
        if (st === 'host_key_error') return { key: 'hostkey', label: 'Host key not trusted' };
        if (st === 'missing_credentials') return { key: 'credentials', label: 'Missing credentials' };
        if (st === 'auth_cooldown') return { key: 'auth_cooldown', label: 'Login paused (cooldown)' };
        if (st === 'auth_failed' || (r && (r.auth_failed === true || r.auth_state === 'failed'))) {
            return { key: 'auth', label: 'Login failed' };
        }
        if (st === 'timeout' || st === 'incomplete') return { key: 'timeout', label: 'Timed out' };
        if (st === 'signal') return { key: 'signal', label: 'Ended by signal' };
        if (st === 'disconnected') return { key: 'disconnected', label: 'Connection lost' };
        if (st === 'proxy_shutdown') return { key: 'shutdown', label: 'Proxy shut down' };
        if (st === 'connect_error') return { key: 'connect', label: 'Could not connect' };
        if (st === 'error' && r && r.command_sent === true) return { key: 'cmd_error', label: 'Command error' };
        return { key: 'failed', label: 'Failed' };
    }

    function isUnknownOutcome(r) {
        if (!r || r.ok) return false;
        return r.command_sent !== false;
    }

    function isCommandSent(r) {
        return Boolean(r && r.command_sent === true);
    }

    function retryReasonText(r) {
        if (r && r.command_sent === true) {
            return 'The command was sent. It may already have changed something.';
        }
        return 'Result unknown — the command may already have changed something.';
    }

    function combineRawOutput(r) {
        return (r.stdout || '') + (r.stderr ? '\n[stderr]\n' + r.stderr : '');
    }

    /**
     * Group bulk job results strictly:
     * - Only complete, non-truncated, succeeded (r.ok === true) outputs enter answer groups.
     * - Each distinct answer gets its own group, sorted largest first.
     * - Hash collisions are resolved by comparing the full normalized text.
     * - Truncated outputs stay in their own group and NEVER merge with complete outputs.
     * - Failed, cancelled, timed out, blocked, and unknown devices are NEVER counted as "same answer".
     * - Retry preselects ONLY results where command_sent === false; missing counts as unknown.
     */
    function groupResults(results, opts) {
        const list = Array.isArray(results) ? results : [];
        const hashFn = (opts && typeof opts.hashFn === 'function') ? opts.hashFn : fastHash;
        const hashMap = new Map();
        const bucketsArr = [];
        const truncatedList = [];
        const failedBuckets = new Map();

        let sameCount = 0;
        let diffCount = 0;
        let failCount = 0;
        let unknownCount = 0;

        for (let i = 0; i < list.length; i++) {
            const r = list[i];
            const rawCombined = combineRawOutput(r);
            if (r.ok && !r.truncated && r.status !== 'incomplete') {
                const norm = normalizeForCompare(rawCombined, r.exec_mode, r.detected_prompt);
                const hash = hashFn(norm);
                let candidates = hashMap.get(hash);
                let matched = null;
                if (candidates) {
                    for (let c = 0; c < candidates.length; c++) {
                        if (candidates[c].sampleNorm === norm) {
                            matched = candidates[c];
                            break;
                        }
                    }
                } else {
                    candidates = [];
                    hashMap.set(hash, candidates);
                }
                if (!matched) {
                    matched = { hash, sampleNorm: norm, items: [] };
                    candidates.push(matched);
                    bucketsArr.push(matched);
                }
                matched.items.push(r);
            } else if (r.truncated) {
                failCount += 1;
                if (r.command_sent !== false) unknownCount += 1;
                truncatedList.push(r);
            } else {
                const cat = failureCategory(r);
                if (r.command_sent !== false) unknownCount += 1;
                failCount += 1;
                let fb = failedBuckets.get(cat.key);
                if (!fb) {
                    fb = { key: cat.key, label: cat.label, items: [] };
                    failedBuckets.set(cat.key, fb);
                }
                fb.items.push(r);
            }
        }

        bucketsArr.sort((a, b) => b.items.length - a.items.length);
        const groups = [];
        let baselineNorm = '';

        if (bucketsArr.length > 0) {
            const largest = bucketsArr[0];
            baselineNorm = largest.sampleNorm;
            sameCount = largest.items.length;

            groups.push({
                key: 'same',
                kind: 'same',
                label: largest.items.length > 1 ? 'Same answer' : 'Answer 1',
                items: largest.items,
                baselineCount: largest.items.length,
                bucketNorm: largest.sampleNorm,
            });

            for (let b = 1; b < bucketsArr.length; b++) {
                diffCount += bucketsArr[b].items.length;
                groups.push({
                    key: 'diff-' + b,
                    kind: 'diff',
                    label: bucketsArr.length === 2 ? 'Different answer' : ('Answer ' + (b + 1)),
                    items: bucketsArr[b].items,
                    baselineCount: largest.items.length,
                    bucketNorm: bucketsArr[b].sampleNorm,
                });
            }
        }

        if (truncatedList.length > 0) {
            groups.push({
                key: 'truncated',
                kind: 'truncated',
                label: 'Output cut off',
                items: truncatedList,
            });
        }

        const order = ['connect', 'hostkey', 'credentials', 'auth', 'auth_cooldown', 'blocked', 'timeout', 'signal', 'disconnected', 'shutdown', 'cmd_error', 'aborted', 'cancelled', 'failed'];
        order.forEach((k) => {
            const fb = failedBuckets.get(k);
            if (fb && fb.items.length > 0) {
                const hasSentOrUnknown = fb.items.some((x) => x.command_sent !== false);
                groups.push({
                    key: fb.key,
                    kind: hasSentOrUnknown && (fb.key === 'timeout' || fb.key === 'signal' || fb.key === 'disconnected' || fb.key === 'shutdown' || fb.key === 'cmd_error')
                        ? 'unknown'
                        : 'fail',
                    label: fb.label,
                    items: fb.items,
                });
            }
        });

        // Preselect ONLY results where the proxy confirmed command_sent === false.
        // Anything else (true or missing) goes into retryUnknown (unchecked).
        const retryFailed = [];
        const retryUnknown = [];
        for (const r of list) {
            if (r.ok && !r.truncated) continue;
            if (r.command_sent === false) {
                retryFailed.push(r);
            } else {
                retryUnknown.push(r);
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

    function readLineAt(str, start) {
        const idx = str.indexOf('\n', start);
        if (idx < 0) return { line: str.slice(start), next: -1 };
        return { line: str.slice(start, idx), next: idx + 1 };
    }

    function findFirstDiffLine(baseText, devText) {
        let posA = 0;
        let posB = 0;
        let lineNo = 1;
        const ringA = [];
        const ringB = [];
        const pushRing = (ring, line) => {
            ring.push({ lineNo, line });
            if (ring.length > DIFF_CONTEXT_LINES) ring.shift();
        };
        while (posA >= 0 || posB >= 0) {
            const hasA = posA >= 0;
            const hasB = posB >= 0;
            const curA = hasA ? readLineAt(baseText, posA) : { line: null, next: -1 };
            const curB = hasB ? readLineAt(devText, posB) : { line: null, next: -1 };
            if (hasA !== hasB || curA.line !== curB.line) {
                const startLine = ringA.length ? ringA[0].lineNo : (ringB.length ? ringB[0].lineNo : lineNo);
                const baseLines = ringA.map((x) => x.line);
                const devLines = ringB.map((x) => x.line);
                if (hasA) baseLines.push(curA.line);
                if (hasB) devLines.push(curB.line);
                let nA = curA.next;
                let nB = curB.next;
                for (let k = 0; k < DIFF_CONTEXT_LINES; k++) {
                    if (nA >= 0) {
                        const r = readLineAt(baseText, nA);
                        baseLines.push(r.line);
                        nA = r.next;
                    }
                    if (nB >= 0) {
                        const r = readLineAt(devText, nB);
                        devLines.push(r.line);
                        nB = r.next;
                    }
                }
                return { line: lineNo, startLine, baseLines, devLines, hasDiffAtLine: true, aAtDiff: curA.line, bAtDiff: curB.line, beforeCount: ringA.length };
            }
            pushRing(ringA, curA.line);
            pushRing(ringB, curB.line);
            posA = curA.next;
            posB = curB.next;
            lineNo += 1;
        }
        return null;
    }

    /**
     * Bounded line-by-line diff (safe for 1 MB+ outputs without freezing the tab).
     * When the bounded window matches but the full texts differ later, locate the
     * exact first differing line and return surrounding context lines.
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
        let hasWindowDiff = false;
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
            hasWindowDiff = true;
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
        while (i < n) { hasWindowDiff = true; ops.push({ type: 'del', line: a[i++] }); }
        while (j < m) { hasWindowDiff = true; ops.push({ type: 'add', line: b[j++] }); }

        let diffAfterLine = null;
        let afterLineContext = null;
        if (!hasWindowDiff && baseText !== devText) {
            afterLineContext = findFirstDiffLine(baseText, devText);
            if (afterLineContext) diffAfterLine = afterLineContext.line;
        }

        return { ops, capped: wasLineCapped, diffAfterLine, afterLineContext };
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
        isCommandSent,
        retryReasonText,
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
