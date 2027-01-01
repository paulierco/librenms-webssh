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

    function getFocusableItems(container) {
        if (!container) return [];
        return Array.from(container.querySelectorAll('a[href], button:not([disabled]), select:not([disabled]), input:not([disabled])'))
            .filter((el) => !el.hidden && el.offsetParent !== null);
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

        function setOpen(next, restoreFocus) {
            if (next === openState) return;
            openState = next;
            if (next) {
                returnFocusTo = document.activeElement instanceof HTMLElement ? document.activeElement : triggerEl;
                openOverlays.add(id);
                menuEl.hidden = false;
                triggerEl.setAttribute('aria-expanded', 'true');
                const items = getFocusableItems(menuEl);
                if (items.length > 0) {
                    requestAnimationFrame(() => items[0].focus());
                }
                if (typeof opts.onOpen === 'function') opts.onOpen();
            } else {
                openOverlays.delete(id);
                menuEl.hidden = true;
                triggerEl.setAttribute('aria-expanded', 'false');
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
            setOpen(!openState, true);
        });

        triggerEl.addEventListener('keydown', (e) => {
            if (e.key === 'ArrowDown' || e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                e.stopPropagation();
                if (!openState) setOpen(true, false);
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
                setOpen(false, true);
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
                        run: a.run,
                    })),
                });
            }

            if (deviceResults.length > 0) {
                groups.push({
                    title: 'Devices',
                    items: deviceResults.map((d) => ({
                        kind: 'device',
                        label: String(d.hostname || d.host || ''),
                        meta: [d.ip || d.host || '', d.os || '', d.location || ''].filter(Boolean).join(' · '),
                        badge: 'Open',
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
            close(true);
            if (item && typeof item.run === 'function') {
                item.run();
            }
        }

        function scheduleDeviceSearch() {
            if (searchTimer) clearTimeout(searchTimer);
            const q = String(inputEl.value || '').trim();
            if (!q || typeof opts.searchDevices !== 'function') {
                deviceResults = [];
                renderList();
                return;
            }
            const mySeq = ++searchSeq;
            searchTimer = setTimeout(async () => {
                try {
                    const list = await opts.searchDevices(q);
                    if (mySeq !== searchSeq || !openState) return;
                    deviceResults = Array.isArray(list) ? list.slice(0, 12) : [];
                    selectedIdx = 0;
                    renderList();
                } catch (_) {
                    if (mySeq !== searchSeq || !openState) return;
                    deviceResults = [];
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
            selectedIdx = 0;
            renderList();
            requestAnimationFrame(() => inputEl.focus());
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
            renderList();
            scheduleDeviceSearch();
        });

        inputEl.addEventListener('keydown', (e) => {
            if (!openState) return;
            if (e.key === 'Escape') {
                e.preventDefault();
                e.stopPropagation();
                close(true);
            } else if (e.key === 'ArrowDown') {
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
        createMenuController,
        createQuickOpenController,
        computeBroadcastTargets,
    };
})(typeof window !== 'undefined' ? window : globalThis);
