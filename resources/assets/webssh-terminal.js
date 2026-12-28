/**
 * Shared terminal input, danger-guard, host-key badge, and bell module shared
 * by both the LibreNMS Device SSH tab and Network SSH Workspace (v0.25.0+).
 * Loaded locally via webssh.asset route — zero external CDN dependencies.
 */
(function (root) {
    'use strict';

    function getDangerRe() {
        return (root.WebSshCommon && root.WebSshCommon.DANGER_RE)
            || /(?:^|[\r\n])\s*(?:rel(?:o(?:ad)?)?|wr(?:i(?:te?)?)?\s+er(?:a(?:se?)?)?)(?=\s|[\r\n]|$)|\b(?:reboot|shutdown|poweroff|halt|erase\s+startup|format\b|delete\s+(?:\/force|flash:|bootflash:)|rm\s+-rf|mkfs\b|dd\s+if=|request\s+system\s+(?:reboot|halt|zeroize)|\/system\s+(?:reboot|shutdown|reset-configuration))\b/i;
    }

    function playBellChime() {
        try {
            const Ctx = root.AudioContext || root.webkitAudioContext;
            if (!Ctx) return;
            const ctx = new Ctx();
            const osc = ctx.createOscillator();
            const gain = ctx.createGain();
            osc.type = 'sine';
            osc.frequency.value = 660;
            gain.gain.value = 0.04;
            osc.connect(gain);
            gain.connect(ctx.destination);
            osc.start();
            osc.stop(ctx.currentTime + 0.12);
        } catch (_) {}
    }

    const SECRET_PROMPT_RE = /\b(?:password|passcode|passphrase|secret|pin|otp|token|verification\s+code)\b[^\r\n]*:\s*$/i;

    function stripTerminalEscapes(str) {
        return String(str || '')
            .replace(/\u001b\[20[01]~/g, '')
            .replace(/\u001b\[[0-?]*[ -/]*[@-~]/g, '')
            .replace(/\u001bO[A-Za-z]/g, '')
            .replace(/\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)/g, '')
            .replace(/\u001b[@-Z\\-_]/g, '');
    }

    /**
     * Incrementally track the last unterminated output line (after the latest CR or LF)
     * with ANSI escape codes stripped.
     */
    function updateOutputTail(prevTail, chunk) {
        const combined = String(prevTail || '') + stripTerminalEscapes(chunk);
        const cut = Math.max(combined.lastIndexOf('\n'), combined.lastIndexOf('\r'));
        const tail = cut >= 0 ? combined.slice(cut + 1) : combined;
        return tail.slice(-512);
    }

    /**
     * Return true when the last unterminated output line looks like an interactive
     * secret prompt (password, passcode, passphrase, PIN, OTP, token, verification code)
     * ending with ":" plus optional trailing whitespace.
     */
    function isSecretPrompt(text) {
        const stripped = stripTerminalEscapes(text);
        const cut = Math.max(stripped.lastIndexOf('\n'), stripped.lastIndexOf('\r'));
        const lastLine = cut >= 0 ? stripped.slice(cut + 1) : stripped;
        if (!lastLine) return false;
        return SECRET_PROMPT_RE.test(lastLine);
    }

    function normalizePasteCompare(str) {
        return stripTerminalEscapes(str).replace(/\r\n?/g, '\n');
    }

    function consumePasteConfirmation(session, cleanedText) {
        if (!session || !session._pasteConfirmed) return false;
        const rec = session._pasteConfirmed;
        if (Date.now() - rec.at > 2000) {
            session._pasteConfirmed = null;
            return false;
        }
        if (rec.text === normalizePasteCompare(cleanedText)) {
            session._pasteConfirmed = null;
            return true;
        }
        return false;
    }

    function confirmSafePaste(text, dangerGuard, session) {
        const str = String(text || '');
        const lines = str.split(/\r?\n/);
        if (dangerGuard && getDangerRe().test(str)) {
            const ok = root.confirm(
                'WARNING: Pasted text contains a potentially destructive command (' + lines.length + ' lines).\n\nPreview:\n'
                + lines.slice(0, 4).join('\n')
                + '\n\nPaste anyway?'
            );
            if (ok && session) {
                session._pasteConfirmed = { text: normalizePasteCompare(str), at: Date.now() };
            }
            return ok;
        }
        if (lines.length > 5 || str.length > 500) {
            const ok = root.confirm(
                'Large multi-line paste (' + lines.length + ' lines, ' + str.length + ' chars).\n\nPreview:\n'
                + lines.slice(0, 4).join('\n')
                + '\n…\n\nPaste into terminal?'
            );
            if (ok && session) {
                session._pasteConfirmed = { text: normalizePasteCompare(str), at: Date.now() };
            }
            return ok;
        }
        return true;
    }

    /**
     * Unified terminal input handler shared by Device tab and Workspace.
     * Cancelling a danger-guard prompt ALWAYS sends Ctrl-C (\x03) to clear the remote line.
     */
    function handleTerminalData(data, opts) {
        const bufKey = opts.bufKey || 'cmdBuf';
        const session = opts.session;
        const dangerGuard = Boolean(opts.dangerGuard);
        const sendData = opts.sendData;
        const dangerRe = getDangerRe();
        const atSecretPrompt = typeof opts.isSecretPrompt === 'function'
            ? Boolean(opts.isSecretPrompt())
            : (opts.isSecretPrompt !== undefined
                ? Boolean(opts.isSecretPrompt)
                : Boolean(session && isSecretPrompt(session.lastOutputLine)));

        if (atSecretPrompt) {
            session[bufKey] = '';
            const rawStr = String(data || '');
            if (rawStr === '\r' || rawStr === '\n') {
                if (session) session.lastOutputLine = '';
                if (typeof sendData === 'function') sendData(data);
                return true;
            }
            const firstNlIdx = rawStr.search(/[\r\n]/);
            if (firstNlIdx !== -1) {
                // Multi-line paste at a secret prompt: only pass through up to the first newline
                // unfiltered; process any remaining lines normally so dangerous commands aren't missed.
                let splitAt = firstNlIdx + 1;
                if (rawStr[firstNlIdx] === '\r' && rawStr[firstNlIdx + 1] === '\n') {
                    splitAt = firstNlIdx + 2;
                }
                const secretPart = rawStr.slice(0, splitAt);
                const restPart = rawStr.slice(splitAt);
                if (session) session.lastOutputLine = '';
                if (typeof sendData === 'function') sendData(secretPart);
                if (restPart) {
                    return handleTerminalData(restPart, {
                        ...opts,
                        isSecretPrompt: false,
                    });
                }
                return true;
            }
            if (typeof sendData === 'function') sendData(data);
            return true;
        }

        if (data === '\r' || data === '\n') {
            const typed = String(session[bufKey] || '').trim();
            session[bufKey] = '';
            if (dangerGuard && typed && dangerRe.test(typed)) {
                const label = typeof opts.targetLabel === 'function' ? opts.targetLabel() : (opts.targetLabel || 'device');
                if (!root.confirm('SAFETY GUARD: Potentially destructive command detected:\n\n' + typed + '\n\nSend to ' + label + '?')) {
                    if (typeof sendData === 'function') sendData('\x03');
                    return false;
                }
            }
            if (typed && typeof opts.onCommand === 'function') {
                opts.onCommand(typed);
            }
        } else if (data === '\x7f' || data === '\b') {
            session[bufKey] = String(session[bufKey] || '').slice(0, -1);
        } else if (data === '\x03' || data === '\x15') {
            session[bufKey] = '';
        } else {
            const cleaned = stripTerminalEscapes(data);
            const alreadyConfirmed = consumePasteConfirmation(session, cleaned);
            if (cleaned.includes('\n') || cleaned.includes('\r')) {
                const combined = String(session[bufKey] || '') + cleaned;
                if (!alreadyConfirmed && dangerGuard && dangerRe.test(combined)) {
                    const label = typeof opts.targetLabel === 'function' ? opts.targetLabel() : (opts.targetLabel || 'device');
                    if (!root.confirm('SAFETY GUARD: Pasted text contains a potentially destructive command. Send to ' + label + '?')) {
                        if (String(session[bufKey] || '').trim() && typeof sendData === 'function') {
                            sendData('\x03');
                        }
                        session[bufKey] = '';
                        return false;
                    }
                }
                const trailing = cleaned.split(/[\r\n]/).pop() || '';
                const trailingPrintable = trailing.replace(/[^\x20-\x7e]/g, '');
                session[bufKey] = alreadyConfirmed ? '' : trailingPrintable.slice(-300);
            } else if (!alreadyConfirmed) {
                const printable = cleaned.replace(/[^\x20-\x7e]/g, '');
                if (printable.length > 0) {
                    session[bufKey] = (String(session[bufKey] || '') + printable).slice(-300);
                }
            }
        }

        if (typeof sendData === 'function') sendData(data);
        return true;
    }

    /**
     * Format a compact host-key badge (Verified / First use / Changed / Error)
     * keeping the full SHA256 fingerprint cleanly in the hover tooltip.
     */
    function formatHostKeyBadge(status, fingerprint, errorMsg) {
        const fp = String(fingerprint || '');
        if (status === 'rejected') {
            return {
                text: '⚠ Key rejected',
                title: errorMsg || ('Rejected SSH host key (admin approval required): ' + fp),
                cls: 'label label-danger',
            };
        }
        if (status === 'error') {
            return {
                text: '⚠ Host key error',
                title: errorMsg || 'SSH host key verification error',
                cls: 'label label-danger',
            };
        }
        if (status === 'unknown') {
            return {
                text: '⚠ Unverified key',
                title: errorMsg || ('Unknown SSH host key: ' + fp),
                cls: 'label label-warning',
            };
        }
        if (status === 'changed') {
            return {
                text: '⚠ Key changed',
                title: 'SSH host key changed: ' + fp,
                cls: 'label label-danger',
            };
        }
        if (status === 'tofu') {
            return {
                text: '✓ First use',
                title: 'Trusted on first use (click to copy): ' + fp,
                cls: 'label label-info',
            };
        }
        return {
            text: '✓ Verified',
            title: 'Verified SSH host key (click to copy): ' + fp,
            cls: 'label label-success',
        };
    }

    root.WebSshTerminal = {
        playBellChime: playBellChime,
        confirmSafePaste: confirmSafePaste,
        handleTerminalData: handleTerminalData,
        formatHostKeyBadge: formatHostKeyBadge,
        isSecretPrompt: isSecretPrompt,
        updateOutputTail: updateOutputTail,
    };
})(window);
