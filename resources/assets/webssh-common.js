/**
 * Shared frontend helpers for LibreNMS WebSSH plugin views (v0.16.0).
 * Loaded locally via webssh.asset route — zero external CDN dependencies.
 */
(function (root) {
    'use strict';

    const THEME_PALETTES = {
        'tokyo-night': {
            background: '#151921',
            foreground: '#dce4f0',
            cursor: '#58a6ff',
            selectionBackground: 'rgba(88, 166, 255, 0.35)',
        },
        'iterm2-dark': {
            background: '#15191f',
            foreground: '#dcdcdc',
            cursor: '#ffffff',
            cursorAccent: '#000000',
            selectionBackground: '#b3d7ff',
            selectionForeground: '#000000',
            black: '#14191e',
            red: '#b43c2a',
            green: '#00c200',
            yellow: '#c7c400',
            blue: '#2744c7',
            magenta: '#c040be',
            cyan: '#00c5c7',
            white: '#c7c7c7',
            brightBlack: '#686868',
            brightRed: '#dd7975',
            brightGreen: '#58e790',
            brightYellow: '#ece100',
            brightBlue: '#a7abf2',
            brightMagenta: '#e17ee1',
            brightCyan: '#60fdff',
            brightWhite: '#ffffff',
        },
        'classic-black': {
            background: '#000000',
            foreground: '#e5e5e5',
            cursor: '#00ff00',
            selectionBackground: 'rgba(255, 255, 255, 0.25)',
        },
        'solarized-dark': {
            background: '#002b36',
            foreground: '#93a1a1',
            cursor: '#268bd2',
            selectionBackground: 'rgba(38, 139, 210, 0.35)',
        },
        'light': {
            background: '#ffffff',
            foreground: '#1f2d42',
            cursor: '#286fbc',
            selectionBackground: 'rgba(40, 111, 188, 0.22)',
        },
    };

    const DANGER_RE = /(?:^|[\r\n])\s*(?:rel(?:o(?:ad)?)?|wr(?:i(?:te?)?)?\s+er(?:a(?:se?)?)?)(?=\s|[\r\n]|$)|\b(reboot|shutdown|poweroff|halt|erase\s+startup(?:-config)?|format(?:\s+flash|\s+)|rm\s+-rf|mkfs|dd\s+if=|factory-reset|reset-configuration|delete\s+(?:flash|\/force))\b/i;

    function resolveThemes(customThemeData) {
        const themes = Object.assign({}, THEME_PALETTES);
        if (customThemeData && customThemeData.background && customThemeData.foreground) {
            const pal = Object.assign({}, customThemeData);
            delete pal.name;
            themes.custom = pal;
        }
        return themes;
    }

    function escHtml(v) {
        return String(v == null ? '' : v).replace(/[&<>"']/g, function (c) {
            return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
        });
    }

    function cssEsc(v) {
        return (root.CSS && typeof root.CSS.escape === 'function')
            ? root.CSS.escape(String(v))
            : String(v).replace(/["\\]/g, '\\$&');
    }

    function fmtDuration(sec) {
        const s = Math.max(0, Number(sec) || 0);
        if (s >= 3600) return Math.floor(s / 3600) + 'h ' + Math.floor((s % 3600) / 60) + 'm';
        if (s >= 60) return Math.floor(s / 60) + 'm ' + (s % 60) + 's';
        return s + 's';
    }

    function buildWsUrl(wsPath, ticket) {
        const path = String(wsPath || '/plugin/webssh/ws');
        if (/^wss?:\/\//i.test(path)) {
            const u = new URL(path);
            u.searchParams.set('ticket', ticket);
            return u.toString();
        }
        const proto = root.location.protocol === 'https:' ? 'wss:' : 'ws:';
        const u = new URL(path, proto + '//' + root.location.host);
        u.searchParams.set('ticket', ticket);
        return u.toString();
    }

    function execCopy(text) {
        try {
            const ta = document.createElement('textarea');
            ta.value = text;
            ta.setAttribute('readonly', '');
            ta.style.cssText = 'position:fixed;top:-9999px;left:-9999px;opacity:0';
            document.body.appendChild(ta);
            ta.select();
            const ok = document.execCommand('copy');
            ta.remove();
            return ok;
        } catch (_) {
            return false;
        }
    }

    function copyText(text) {
        if (!text) return Promise.resolve(false);
        if (root.navigator && root.navigator.clipboard && root.navigator.clipboard.writeText) {
            return root.navigator.clipboard.writeText(text).then(function () {
                return true;
            }).catch(function () {
                return execCopy(text);
            });
        }
        return Promise.resolve(execCopy(text));
    }

    function clearInputs(ids) {
        (ids || []).forEach(function (id) {
            const el = document.getElementById(id);
            if (el) el.value = '';
        });
    }

    function downloadBlob(blob, filename, delayMs) {
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename || 'download.txt';
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(function () {
            URL.revokeObjectURL(url);
        }, typeof delayMs === 'number' ? delayMs : 1000);
    }

    /** Ask LibreNMS why a connection failed. Always resolves to a readable message. */
    function explainConnectionFailure(statusUrl) {
        const fallback = 'Could not connect to the WebSSH proxy. Ask your LibreNMS administrator to check it.';
        return root.fetch(statusUrl, { headers: { 'Accept': 'application/json' } })
            .then(function (r) { return r.ok ? r.json() : null; })
            .then(function (d) { return (d && d.message) || fallback; })
            .catch(function () { return fallback; });
    }

    root.WebSshCommon = {
        THEME_PALETTES: THEME_PALETTES,
        DANGER_RE: DANGER_RE,
        resolveThemes: resolveThemes,
        escHtml: escHtml,
        cssEsc: cssEsc,
        fmtDuration: fmtDuration,
        buildWsUrl: buildWsUrl,
        execCopy: execCopy,
        copyText: copyText,
        clearInputs: clearInputs,
        downloadBlob: downloadBlob,
        explainConnectionFailure: explainConnectionFailure,
    };
})(window);
