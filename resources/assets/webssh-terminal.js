/**
 * Shared terminal input, danger-guard, host-key badge, and bell module shared
 * by both the LibreNMS Device SSH tab and Network SSH Workspace (v0.25.0+).
 * Loaded locally via webssh.asset route — zero external CDN dependencies.
 */
(function (root) {
    'use strict';

    function getDangerRe() {
        return (root.WebSshCommon && root.WebSshCommon.DANGER_RE)
            || /\b(?:reload|reboot|shutdown|poweroff|halt|write\s+erase|erase\s+startup|format\b|delete\s+(?:\/force|flash:|bootflash:)|rm\s+-rf|mkfs\b|dd\s+if=|request\s+system\s+(?:reboot|halt|zeroize)|\/system\s+(?:reboot|shutdown|reset-configuration))\b/i;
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

    const SECRET_PROMPT_RE = /(?:\b(?:password|passcode|passphrase|secret|pin|otp|token|verification\s+code)\b[^\r\n]*:|(?:^|\s)password\s*>)\s*$/i;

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
     * secret prompt (password, passcode, passphrase, secret, PIN, OTP, token,
     * verification code ending with ":", or "password>" ending with ">").
     */
    function isSecretPrompt(text) {
        const stripped = stripTerminalEscapes(text);
        const cut = Math.max(stripped.lastIndexOf('\n'), stripped.lastIndexOf('\r'));
        const lastLine = cut >= 0 ? stripped.slice(cut + 1) : stripped;
        if (!lastLine) return false;
        return SECRET_PROMPT_RE.test(lastLine);
    }

    /**
     * Record device output on a session and update atSecretPrompt only when the
     * current input line is clean (lineDirty === false), so echoed user input
     * cannot spoof a secret prompt and disable the danger guard.
     */
    function handleTerminalOutput(session, chunk) {
        if (!session) return false;
        session.lastOutputLine = updateOutputTail(session.lastOutputLine, chunk);
        session.atSecretPrompt = !session.lineDirty && isSecretPrompt(session.lastOutputLine);
        return session.atSecretPrompt;
    }

    function isSessionAtSecretPrompt(session) {
        if (!session || session.lineDirty) return false;
        return isSecretPrompt(session.lastOutputLine);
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
                : isSessionAtSecretPrompt(session));

        if (atSecretPrompt) {
            session[bufKey] = '';
            const rawStr = String(data || '');
            const breakIdx = rawStr.search(/[\r\n\x03\x15]/);
            if (breakIdx !== -1) {
                const breakCh = rawStr[breakIdx];
                let splitAt = breakIdx + 1;
                if (breakCh === '\r' && rawStr[breakIdx + 1] === '\n') {
                    splitAt = breakIdx + 2;
                }
                const secretPart = rawStr.slice(0, splitAt);
                const restPart = rawStr.slice(splitAt);
                if (session) {
                    session.lastOutputLine = '';
                    session.atSecretPrompt = false;
                    // Ctrl-C / Ctrl-U end passthrough and mark line dirty; Enter clears lineDirty.
                    session.lineDirty = (breakCh === '\x03' || breakCh === '\x15');
                }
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
                    if (session) {
                        session.lineDirty = true;
                        session.atSecretPrompt = false;
                    }
                    if (typeof sendData === 'function') sendData('\x03');
                    return false;
                }
            }
            if (session) {
                session.lineDirty = false;
                session.atSecretPrompt = false;
                session.lastOutputLine = '';
            }
            if (typed && typeof opts.onCommand === 'function') {
                opts.onCommand(typed);
            }
        } else if (data === '\x7f' || data === '\b') {
            session[bufKey] = String(session[bufKey] || '').slice(0, -1);
            if (session) {
                session.lineDirty = true;
                session.atSecretPrompt = false;
            }
        } else if (data === '\x03' || data === '\x15') {
            session[bufKey] = '';
            if (session) {
                session.lineDirty = true;
                session.atSecretPrompt = false;
            }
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
                        if (session) {
                            session.lineDirty = true;
                            session.atSecretPrompt = false;
                        }
                        return false;
                    }
                }
                const trailing = cleaned.split(/[\r\n]/).pop() || '';
                const trailingPrintable = trailing.replace(/[^\x20-\x7e]/g, '');
                session[bufKey] = alreadyConfirmed ? '' : trailingPrintable.slice(-300);
                if (session) {
                    session.lineDirty = trailing.length > 0;
                    session.atSecretPrompt = false;
                    session.lastOutputLine = '';
                }
            } else {
                if (!alreadyConfirmed) {
                    const printable = cleaned.replace(/[^\x20-\x7e]/g, '');
                    if (printable.length > 0) {
                        session[bufKey] = (String(session[bufKey] || '') + printable).slice(-300);
                    }
                }
                if (session && String(data || '').length > 0) {
                    session.lineDirty = true;
                    session.atSecretPrompt = false;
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
        handleTerminalOutput: handleTerminalOutput,
        isSessionAtSecretPrompt: isSessionAtSecretPrompt,
        formatHostKeyBadge: formatHostKeyBadge,
        isSecretPrompt: isSecretPrompt,
        updateOutputTail: updateOutputTail,
    };
})(window);
