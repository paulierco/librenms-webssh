(function (globalScope) {
    'use strict';

    const openOverlays = new Set();

    function isTerminalElement(el) {
        if (!el || typeof el.closest !== 'function') return false;
        return Boolean(el.closest('.xterm, .wssh-ws-pane-term'));
    }

    function isTerminalFocused(eventTarget) {
        if (isTerminalElement(eventTarget)) return true;
        if (typeof document !== 'undefined' && isTerminalElement(document.activeElement)) return true;
        return false;
    }

    function isAnyOverlayOpen() {
        return openOverlays.size > 0;
    }

    function isAutoTerminalReply(data) {
        if (typeof data !== 'string' || !data.startsWith('\x1b')) return false;
        // CPR (reply to ESC[6n), DA1/DA2 (ESC[c / ESC[>c), DSR status (ESC[5n), OSC 10/11/12 color replies, XTVERSION.
        return /^\x1b\[\d+;\d+R$/.test(data)
            || /^\x1b\[[?>]?[\d;]*c$/.test(data)
            || /^\x1b\[[03]n$/.test(data)
            || /^\x1b\](?:10|11|12);[^\x07\x1b]*(?:\x07|\x1b\\)$/.test(data)
            || /^\x1bP>\|[^\x1b]*\x1b\\$/.test(data);
    }

    function getFocusableItems(container) {
        if (!container) return [];
        return Array.from(container.querySelectorAll('a[href], button:not([disabled]), select:not([disabled]), input:not([disabled])'))
            .filter((el) => !el.hidden && el.offsetParent !== null);
    }

    function positionMenuInViewport(triggerEl, menuEl) {
        if (!triggerEl || !menuEl) return;
        const margin = 8;
        const vw = window.innerWidth || document.documentElement.clientWidth || 1024;
        const vh = window.innerHeight || document.documentElement.clientHeight || 768;
        const rect = triggerEl.getBoundingClientRect();

        menuEl.style.position = 'fixed';
        menuEl.style.right = 'auto';
        menuEl.style.bottom = 'auto';
        menuEl.style.maxWidth = Math.max(160, vw - margin * 2) + 'px';
        menuEl.style.overflowY = 'auto';

        const spaceBelow = vh - rect.bottom - margin - 4;
        const spaceAbove = rect.top - margin - 4;
        const openAbove = spaceBelow < 180 && spaceAbove > spaceBelow;
        const availH = Math.max(120, Math.floor(openAbove ? spaceAbove : spaceBelow));
        menuEl.style.maxHeight = availH + 'px';

        // Temporarily measure menu width with visibility preserved inside viewport.
        menuEl.style.left = margin + 'px';
        menuEl.style.top = margin + 'px';
        const mRect = menuEl.getBoundingClientRect();
        const menuW = Math.min(mRect.width || 220, vw - margin * 2);
        const menuH = Math.min(mRect.height || 200, availH);

        // Prefer right-aligned with trigger; clamp strictly inside [margin, vw - menuW - margin].
        let left = rect.right - menuW;
        if (left + menuW > vw - margin) left = vw - menuW - margin;
        if (left < margin) left = margin;

        let top = openAbove ? (rect.top - menuH - 4) : (rect.bottom + 4);
        if (top + menuH > vh - margin) top = Math.max(margin, vh - menuH - margin);
        if (top < margin) top = margin;

        menuEl.style.left = Math.round(left) + 'px';
        menuEl.style.top = Math.round(top) + 'px';
    }

    function createMenuController(opts) {
        const triggerEl = opts.triggerEl;
        const menuEl = opts.menuEl;
        const id = opts.id || ('menu-' + Math.random().toString(36).slice(2, 8));
        if (!triggerEl || !menuEl) {
            return { isOpen: () => false, open: () => {}, close: () => {}, toggle: () => {} };
        }
        let openState = false;
        let returnFocusTo = null;
        let prePointerFocus = null;

        const onViewportChange = () => {
            if (openState) positionMenuInViewport(triggerEl, menuEl);
        };

        // Remember focused element BEFORE a mouse press moves focus onto the trigger button.
        triggerEl.addEventListener('pointerdown', () => {
            const active = document.activeElement;
            prePointerFocus = (active instanceof HTMLElement && active !== document.body && active !== triggerEl)
                ? active
                : null;
        });

        function setOpen(next, restoreFocus, customFocusTarget) {
            if (next === openState) return;
            openState = next;
            if (next) {
                if (customFocusTarget instanceof HTMLElement) {
                    returnFocusTo = customFocusTarget;
                } else {
                    returnFocusTo = (document.activeElement instanceof HTMLElement && document.activeElement !== document.body)
                        ? document.activeElement
                        : triggerEl;
                }
                openOverlays.add(id);
                menuEl.hidden = false;
                triggerEl.setAttribute('aria-expanded', 'true');
                positionMenuInViewport(triggerEl, menuEl);
                window.addEventListener('resize', onViewportChange);
                window.addEventListener('scroll', onViewportChange, true);
                const items = getFocusableItems(menuEl);
                if (items.length > 0) {
                    requestAnimationFrame(() => items[0].focus());
                }
                if (typeof opts.onOpen === 'function') opts.onOpen();
            } else {
                openOverlays.delete(id);
                menuEl.hidden = true;
                triggerEl.setAttribute('aria-expanded', 'false');
                window.removeEventListener('resize', onViewportChange);
                window.removeEventListener('scroll', onViewportChange, true);
                if (typeof opts.onClose === 'function') opts.onClose();
                if (restoreFocus) {
                    const target = (returnFocusTo && document.contains(returnFocusTo)) ? returnFocusTo : triggerEl;
                    returnFocusTo = null;
                    if (target && typeof target.focus === 'function') {
                        requestAnimationFrame(() => target.focus());
                    }
                } else {
                    returnFocusTo = null;
                }
            }
        }

        triggerEl.addEventListener('click', (e) => {
            e.preventDefault();
            e.stopPropagation();
            const savedPre = prePointerFocus;
            prePointerFocus = null;
            if (!openState) {
                setOpen(true, false, savedPre || triggerEl);
            } else {
                setOpen(false, true);
            }
        });

        triggerEl.addEventListener('keydown', (e) => {
            if (e.key === 'ArrowDown' || e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                e.stopPropagation();
                prePointerFocus = null;
                if (!openState) setOpen(true, false, triggerEl);
            }
        });

        menuEl.addEventListener('keydown', (e) => {
            if (!openState) return;
            const items = getFocusableItems(menuEl);
            if (e.key === 'Escape') {
                e.preventDefault();
                e.stopPropagation();
                setOpen(false, true);
                return;
            }
            if (e.key === 'Tab') {
                setOpen(false, false);
                return;
            }
            if (items.length === 0) return;
            const idx = items.indexOf(document.activeElement);
            if (e.key === 'ArrowDown') {
                e.preventDefault();
                e.stopPropagation();
                items[(idx + 1 + items.length) % items.length].focus();
            } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                e.stopPropagation();
                items[(idx - 1 + items.length) % items.length].focus();
            } else if (e.key === 'Home') {
                e.preventDefault();
                e.stopPropagation();
                items[0].focus();
            } else if (e.key === 'End') {
                e.preventDefault();
                e.stopPropagation();
                items[items.length - 1].focus();
            }
        });

        menuEl.addEventListener('click', (e) => {
            const btn = e.target && e.target.closest ? e.target.closest('[data-wssh-menu-close]') : null;
            if (btn) {
                // Items marked data-wssh-menu-focus="self" open their own bar/modal/form and manage focus themselves.
                const keepsOwnFocus = btn.getAttribute('data-wssh-menu-focus') === 'self';
                setOpen(false, !keepsOwnFocus);
            }
        });

        document.addEventListener('mousedown', (e) => {
            if (!openState) return;
            if (menuEl.contains(e.target) || triggerEl.contains(e.target)) return;
            setOpen(false, true);
        });

        return {
            isOpen: () => openState,
            open: () => setOpen(true, false),
            close: (restoreFocus = true) => setOpen(false, restoreFocus),
            toggle: () => setOpen(!openState, true),
        };
    }

    function createQuickOpenController(opts) {
        const bgEl = opts.bgEl;
        const inputEl = opts.inputEl;
        const listEl = opts.listEl;
        const closeBtn = opts.closeBtn;
        const id = 'quick-open';
        if (!bgEl || !inputEl || !listEl) {
            return { isOpen: () => false, open: () => {}, close: () => {} };
        }

        let openState = false;
        let returnFocusTo = null;
        let flatItems = [];
        let selectedIdx = 0;
        let deviceResults = [];
        let deviceResultsQuery = '';
        let searching = false;
        let searchTimer = null;
        let searchSeq = 0;

        function clearNode(node) {
            while (node.firstChild) node.removeChild(node.firstChild);
        }

        function buildGroups(query) {
            const q = String(query || '').trim().toLowerCase();
            const match = (text) => !q || String(text || '').toLowerCase().includes(q);
            const groups = [];

            const tabs = (typeof opts.getTabs === 'function' ? opts.getTabs() : [])
                .filter((t) => match(t.label) || match(t.meta));
            if (tabs.length > 0) {
                groups.push({
                    title: 'Open terminals',
                    items: tabs.map((t) => ({
                        kind: 'tab',
                        label: String(t.label || ''),
                        meta: String(t.meta || ''),
                        badge: t.state === 'connected' ? 'Connected' : (t.state || 'Tab'),
                        handlesFocus: true,
                        run: t.run,
                    })),
                });
            }

            const workspaces = (typeof opts.getWorkspaces === 'function' ? opts.getWorkspaces() : [])
                .filter((w) => match(w.name));
            if (workspaces.length > 0) {
                groups.push({
                    title: 'Saved workspaces',
                    items: workspaces.map((w) => ({
                        kind: 'workspace',
                        label: String(w.name || ''),
                        meta: String(w.meta || ''),
                        badge: 'Workspace',
                        handlesFocus: true,
                        run: w.run,
                    })),
                });
            }

            const actions = (typeof opts.getActions === 'function' ? opts.getActions() : [])
                .filter((a) => match(a.label) || match(a.meta));
            if (actions.length > 0) {
                groups.push({
                    title: 'Actions',
                    items: actions.map((a) => ({
                        kind: 'action',
                        label: String(a.label || ''),
                        meta: String(a.meta || ''),
                        badge: a.badge ? String(a.badge) : 'Action',
                        handlesFocus: Boolean(a.handlesFocus),
                        run: a.run,
                    })),
                });
            }

            if (q && searching) {
                groups.push({ title: 'Devices', loading: true, items: [] });
            } else if (q && deviceResultsQuery === q && deviceResults.length > 0) {
                groups.push({
                    title: 'Devices',
                    items: deviceResults.map((d) => ({
                        kind: 'device',
                        query: q,
                        label: String(d.hostname || d.host || ''),
                        meta: [d.ip || d.host || '', d.os || '', d.location || ''].filter(Boolean).join(' · '),
                        badge: 'Open',
                        handlesFocus: true,
                        run: () => {
                            if (typeof opts.onOpenDevice === 'function') opts.onOpenDevice(d);
                        },
                    })),
                });
            }

            return groups;
        }

        function renderSelection() {
            const btns = listEl.querySelectorAll('.wssh-qo-item');
            btns.forEach((btn, i) => {
                const active = i === selectedIdx;
                btn.classList.toggle('is-selected', active);
                btn.setAttribute('aria-selected', active ? 'true' : 'false');
                if (active && typeof btn.scrollIntoView === 'function') {
                    btn.scrollIntoView({ block: 'nearest' });
                }
            });
        }

        function renderList() {
            clearNode(listEl);
            flatItems = [];
            const groups = buildGroups(inputEl.value);
            if (groups.length === 0) {
                const empty = document.createElement('div');
                empty.className = 'wssh-qo-empty';
                empty.textContent = 'No matching terminals, workspaces, actions, or devices.';
                listEl.appendChild(empty);
                selectedIdx = 0;
                return;
            }
            groups.forEach((grp) => {
                const heading = document.createElement('div');
                heading.className = 'wssh-qo-group';
                heading.textContent = grp.title;
                listEl.appendChild(heading);
                if (grp.loading) {
                    const msg = document.createElement('div');
                    msg.className = 'wssh-qo-empty';
                    msg.textContent = 'Searching…';
                    listEl.appendChild(msg);
                    return;
                }
                grp.items.forEach((item) => {
                    const idx = flatItems.length;
                    flatItems.push(item);
                    const btn = document.createElement('button');
                    btn.type = 'button';
                    btn.className = 'wssh-qo-item';
                    btn.setAttribute('role', 'option');

                    const main = document.createElement('span');
                    main.className = 'wssh-qo-item-main';
                    const title = document.createElement('span');
                    title.className = 'wssh-qo-item-title';
                    title.textContent = item.label;
                    main.appendChild(title);
                    if (item.meta) {
                        const meta = document.createElement('span');
                        meta.className = 'wssh-qo-item-meta';
                        meta.textContent = item.meta;
                        main.appendChild(meta);
                    }
                    btn.appendChild(main);

                    if (item.badge) {
                        const badge = document.createElement('span');
                        badge.className = 'wssh-qo-item-badge';
                        badge.textContent = item.badge;
                        btn.appendChild(badge);
                    }

                    btn.addEventListener('mouseenter', () => {
                        selectedIdx = idx;
                        renderSelection();
                    });
                    btn.addEventListener('click', (e) => {
                        e.preventDefault();
                        e.stopPropagation();
                        executeItem(item);
                    });
                    listEl.appendChild(btn);
                });
            });
            if (selectedIdx >= flatItems.length) selectedIdx = 0;
            renderSelection();
        }

        function executeItem(item) {
            if (!item) return;
            if (item.kind === 'device') {
                const curQ = String(inputEl.value || '').trim().toLowerCase();
                if (searching || item.query !== curQ) return;
            }
            const restoreFocus = !item.handlesFocus;
            close(restoreFocus);
            if (typeof item.run === 'function') {
                item.run();
            }
        }

        function scheduleDeviceSearch() {
            if (searchTimer) {
                clearTimeout(searchTimer);
                searchTimer = null;
            }
            searchSeq += 1;
            const q = String(inputEl.value || '').trim();
            const qNorm = q.toLowerCase();
            // Always clear stale results immediately when text changes.
            deviceResults = [];
            deviceResultsQuery = '';
            if (!q || typeof opts.searchDevices !== 'function') {
                searching = false;
                renderList();
                return;
            }
            searching = true;
            renderList();
            const mySeq = searchSeq;
            searchTimer = setTimeout(async () => {
                try {
                    const list = await opts.searchDevices(q);
                    if (mySeq !== searchSeq || !openState || String(inputEl.value || '').trim().toLowerCase() !== qNorm) return;
                    searching = false;
                    deviceResults = Array.isArray(list) ? list.slice(0, 12) : [];
                    deviceResultsQuery = qNorm;
                    selectedIdx = 0;
                    renderList();
                } catch (_) {
                    if (mySeq !== searchSeq || !openState) return;
                    searching = false;
                    deviceResults = [];
                    deviceResultsQuery = '';
                    renderList();
                }
            }, 140);
        }

        function open() {
            if (openState) return;
            returnFocusTo = document.activeElement instanceof HTMLElement ? document.activeElement : null;
            openState = true;
            openOverlays.add(id);
            bgEl.hidden = false;
            inputEl.value = '';
            deviceResults = [];
            deviceResultsQuery = '';
            searching = false;
            selectedIdx = 0;
            renderList();
            inputEl.focus();
            requestAnimationFrame(() => { if (openState) inputEl.focus(); });
        }

        function close(restoreFocus = true) {
            if (!openState) return;
            openState = false;
            openOverlays.delete(id);
            if (searchTimer) {
                clearTimeout(searchTimer);
                searchTimer = null;
            }
            searchSeq += 1;
            searching = false;
            deviceResults = [];
            deviceResultsQuery = '';
            bgEl.hidden = true;
            if (restoreFocus) {
                const target = returnFocusTo && document.contains(returnFocusTo) ? returnFocusTo : opts.fallbackFocusEl;
                returnFocusTo = null;
                if (target && typeof target.focus === 'function') {
                    requestAnimationFrame(() => target.focus());
                }
            } else {
                returnFocusTo = null;
            }
        }

        inputEl.addEventListener('input', () => {
            selectedIdx = 0;
            scheduleDeviceSearch();
        });

        bgEl.addEventListener('keydown', (e) => {
            if (!openState) return;
            if (e.key === 'Escape') {
                e.preventDefault();
                e.stopPropagation();
                close(true);
                return;
            }
            if (e.key === 'Tab') {
                const items = getFocusableItems(bgEl);
                if (items.length === 0) {
                    e.preventDefault();
                    return;
                }
                const cur = items.indexOf(document.activeElement);
                e.preventDefault();
                e.stopPropagation();
                const nextIdx = e.shiftKey
                    ? ((cur <= 0 ? items.length : cur) - 1)
                    : ((cur + 1) % items.length);
                items[nextIdx].focus();
                return;
            }
            if (e.target !== inputEl) return;
            if (e.key === 'ArrowDown') {
                e.preventDefault();
                e.stopPropagation();
                if (flatItems.length > 0) {
                    selectedIdx = (selectedIdx + 1) % flatItems.length;
                    renderSelection();
                }
            } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                e.stopPropagation();
                if (flatItems.length > 0) {
                    selectedIdx = (selectedIdx - 1 + flatItems.length) % flatItems.length;
                    renderSelection();
                }
            } else if (e.key === 'Enter') {
                e.preventDefault();
                e.stopPropagation();
                if (flatItems[selectedIdx]) {
                    executeItem(flatItems[selectedIdx]);
                }
            }
        });

        bgEl.addEventListener('mousedown', (e) => {
            if (e.target === bgEl) {
                close(true);
            }
        });

        if (closeBtn) {
            closeBtn.addEventListener('click', () => close(true));
        }

        return {
            isOpen: () => openState,
            open,
            close,
        };
    }

    function computeBroadcastTargets(visibleSessions) {
        if (!Array.isArray(visibleSessions)) return [];
        return visibleSessions.filter((s) => s && s.state === 'connected' && s.ws && s.ws.readyState === 1);
    }

    globalScope.WebSshWorkspaceUi = {
        isTerminalFocused,
        isAnyOverlayOpen,
        isAutoTerminalReply,
        createMenuController,
        createQuickOpenController,
        computeBroadcastTargets,
    };
})(typeof window !== 'undefined' ? window : globalThis);
