/**
 * Shared WebSocket protocol, SFTP transfer, and Watch modal helpers for
 * LibreNMS WebSSH frontend views (Issue #5).
 * Loaded locally via webssh.asset route — zero external CDN dependencies.
 */
(function (root) {
    'use strict';

    function decodeBase64ToBlob(b64, mimeType) {
        const binary = atob(String(b64 || ''));
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }
        return new Blob([bytes], { type: mimeType || 'application/octet-stream' });
    }

    function saveSftpFile(msg, commonHelper) {
        const blob = decodeBase64ToBlob(msg && msg.data, 'application/octet-stream');
        const filename = (msg && (msg.filename || msg.name)) || 'download.bin';
        if (commonHelper && typeof commonHelper.downloadBlob === 'function') {
            commonHelper.downloadBlob(blob, filename, 1000);
            return filename;
        }
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
        return filename;
    }

    function readFileAsBase64(file) {
        return new Promise(function (resolve, reject) {
            const reader = new FileReader();
            reader.onload = function () {
                const res = String(reader.result || '');
                const comma = res.indexOf(',');
                resolve(comma >= 0 ? res.slice(comma + 1) : res);
            };
            reader.onerror = function () { reject(new Error('Failed to read file')); };
            reader.readAsDataURL(file);
        });
    }

    function joinRemotePath(dir, name) {
        const cleanDir = String(dir || '.').replace(/\/+$/, '');
        const cleanName = String(name || '').replace(/^\/+/, '');
        if (!cleanDir || cleanDir === '.') return cleanName || '.';
        return cleanDir + '/' + cleanName;
    }

    /**
     * Dispatch a parsed WebSocket JSON message to registered typed handlers.
     * Returns true when a handler existed for msg.type.
     */
    function dispatchWsMessage(msg, handlers) {
        if (!msg || typeof msg !== 'object' || typeof msg.type !== 'string') return false;
        const fn = handlers && handlers[msg.type];
        if (typeof fn === 'function') {
            fn(msg);
            return true;
        }
        return false;
    }

    /**
     * Resize an xterm instance to the session's (cols, rows) and scale fontSize to fit its container.
     */
    function scaleTermToFit(term, container, cols, rows) {
        if (!term || !container) return;
        const c = Math.max(20, Math.min(400, Number(cols) || 120));
        const r = Math.max(5, Math.min(160, Number(rows) || 32));
        try { term.resize(c, r); } catch (_) {}
        const w = container.clientWidth || 0;
        const h = container.clientHeight || 0;
        if (w <= 0 || h <= 0) return;
        // Rough monospace glyph ratios (~0.62 width, ~1.28 line height).
        const maxFontW = w / (c * 0.62);
        const maxFontH = h / (r * 1.28);
        const nextSize = Math.max(7, Math.min(14, Math.floor(Math.min(maxFontW, maxFontH) * 10) / 10));
        try {
            term.options.fontSize = nextSize;
            term.refresh(0, Math.max(0, term.rows - 1));
        } catch (_) {}
    }

    /**
     * Open a read-only live watch WebSocket stream attached to an xterm instance.
     * Automatically guards stale socket callbacks and follows session resize events.
     */
    function attachWatchStream(opts) {
        const C = root.WebSshCommon;
        const wsUrl = C ? C.buildWsUrl(opts.wsPath || '/plugin/webssh/ws', opts.ticket) : opts.wsPath;
        const sock = new WebSocket(wsUrl);
        sock.onmessage = function (ev) {
            if (typeof opts.isCurrent === 'function' && !opts.isCurrent(sock)) return;
            let m;
            try { m = JSON.parse(ev.data); } catch (_) { return; }
            if (m.type === 'watching' && opts.term && opts.container && m.cols && m.rows) {
                scaleTermToFit(opts.term, opts.container, m.cols, m.rows);
            } else if (m.type === 'resize' && opts.term && opts.container && m.cols && m.rows) {
                scaleTermToFit(opts.term, opts.container, m.cols, m.rows);
            } else if (m.type === 'output' && typeof m.data === 'string' && opts.term) {
                opts.term.write(m.data, function () {
                    try { opts.term.scrollToBottom(); } catch (_) {}
                });
            } else if ((m.type === 'closed' || m.type === 'error') && opts.term) {
                opts.term.writeln('\r\n\x1b[90m[' + (m.message || 'Ended') + ']\x1b[0m');
            }
        };
        sock.onerror = function () {
            if (typeof opts.isCurrent === 'function' && !opts.isCurrent(sock)) return;
            if (opts.term) opts.term.writeln('\r\n\x1b[31m[Watch WebSocket error]\x1b[0m');
        };
        return sock;
    }

    root.WebSshCore = {
        decodeBase64ToBlob: decodeBase64ToBlob,
        saveSftpFile: saveSftpFile,
        readFileAsBase64: readFileAsBase64,
        joinRemotePath: joinRemotePath,
        dispatchWsMessage: dispatchWsMessage,
        scaleTermToFit: scaleTermToFit,
        attachWatchStream: attachWatchStream,
    };
})(window);
