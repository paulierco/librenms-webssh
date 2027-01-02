@extends($wsLayout ?? 'layouts.librenmsv1')

@section('content')
@include('webssh::partials.styles')
<link rel="stylesheet" href="{{ route('webssh.asset', ['file' => 'xterm.css', 'v' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion()]) }}">
<div class="container-fluid wssh-wrap" style="padding:10px 14px" data-webssh-workspace>
    @include('webssh::partials.nav', ['active' => 'workspace'])
    <style>
        .wssh-ws-wrap { --ws-border:#2b3240; --ws-bg:#141821; --ws-sidebar:#11151d; --ws-panel:#1a202c; --ws-ink:#dce4f0; --ws-muted:#8b9bb4; --ws-accent:#58a6ff; --ws-hover:#232b3a; color:var(--ws-ink); background:var(--ws-bg); border:1px solid var(--ws-border); border-radius:10px; overflow:hidden; display:flex; flex-direction:column; height:calc(100vh - 96px); min-height:600px; }
        .wssh-ws-wrap.is-fullscreen { position:fixed; inset:0; z-index:99999; height:100vh; border-radius:0; border:0; }
        .wssh-ws-topbar { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:8px; padding:8px 12px; background:#1b212d; border-bottom:1px solid var(--ws-border); flex-shrink:0; }
        .wssh-ws-topbar-group { display:flex; flex-wrap:wrap; align-items:center; gap:6px; }
        .wssh-ws-title { font-size:14px; font-weight:700; color:#f1f5f9; display:inline-flex; align-items:center; gap:7px; margin-right:4px; }
        .wssh-ws-btn { background:#232b3a; color:#dce4f0; border:1px solid #364154; border-radius:5px; padding:4px 9px; font-size:12px; cursor:pointer; display:inline-flex; align-items:center; gap:5px; text-decoration:none; line-height:1.3; }
        .wssh-ws-btn:hover { background:#2d374a; color:#fff; text-decoration:none; }
        .wssh-ws-btn.is-active { background:#1f4b82; border-color:#58a6ff; color:#fff; }
        .wssh-ws-btn.is-danger { background:#3b1f24; border-color:#7a333c; color:#f8b4bc; }
        .wssh-ws-btn.is-danger:hover { background:#59252d; color:#fff; }
        .wssh-ws-btn:disabled { opacity:.45; cursor:not-allowed; }
        .wssh-ws-select, .wssh-ws-input { background:#11151d; color:#dce4f0; border:1px solid #364154; border-radius:5px; padding:4px 8px; font-size:12px; }
        .wssh-ws-badge { display:inline-flex; align-items:center; gap:5px; padding:3px 9px; border-radius:999px; font-size:11px; font-weight:600; background:rgba(34,197,94,.14); color:#4ade80; border:1px solid rgba(34,197,94,.3); }
        .wssh-ws-badge.is-idle { background:rgba(148,163,184,.12); color:#94a3b8; border-color:rgba(148,163,184,.25); }
        .wssh-ws-body { display:flex; flex:1; min-height:0; overflow:hidden; }
        .wssh-ws-sidebar { width:268px; flex-shrink:0; background:var(--ws-sidebar); border-right:1px solid var(--ws-border); display:flex; flex-direction:column; min-height:0; }
        .wssh-ws-sidebar.is-collapsed { display:none; }
        .wssh-ws-side-head { padding:10px 10px 8px; border-bottom:1px solid var(--ws-border); }
        .wssh-ws-side-scroll { flex:1; overflow-y:auto; padding:8px 8px 14px; }
        .wssh-ws-sec-title { font-size:10px; font-weight:700; letter-spacing:.07em; text-transform:uppercase; color:var(--ws-muted); margin:10px 4px 5px; display:flex; justify-content:space-between; align-items:center; }
        .wssh-ws-sec-title:first-child { margin-top:2px; }
        .wssh-ws-dev-item { display:flex; align-items:center; justify-content:space-between; gap:6px; padding:5px 7px; border-radius:5px; cursor:pointer; font-size:12px; color:#d7e0ee; user-select:none; }
        .wssh-ws-dev-item:hover { background:var(--ws-hover); }
        .wssh-ws-dev-main { display:flex; align-items:center; gap:7px; min-width:0; flex:1; }
        .wssh-ws-dev-name { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; font-weight:500; }
        .wssh-ws-dev-meta { font-size:10px; color:var(--ws-muted); overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
        .wssh-ws-status-dot { width:7px; height:7px; border-radius:50%; flex-shrink:0; background:#22c55e; }
        .wssh-ws-status-dot.is-down { background:#ef4444; }
        .wssh-ws-star { background:none; border:0; color:#64748b; cursor:pointer; padding:1px 3px; font-size:12px; flex-shrink:0; }
        .wssh-ws-star:hover, .wssh-ws-star.is-fav { color:#f59e0b; }
        .wssh-ws-group { margin:2px 0; }
        .wssh-ws-group summary { list-style:none; cursor:pointer; padding:5px 7px; border-radius:5px; font-size:12px; color:#cbd5e1; display:flex; align-items:center; justify-content:space-between; gap:6px; }
        .wssh-ws-group summary::-webkit-details-marker { display:none; }
        .wssh-ws-group summary:hover { background:var(--ws-hover); }
        .wssh-ws-group-list { padding-left:10px; margin-top:2px; border-left:1px solid #262e3d; margin-left:9px; }
        .wssh-ws-main { flex:1; display:flex; flex-direction:column; min-width:0; min-height:0; background:#151921; }
        .wssh-ws-tabs-row { display:flex; align-items:center; justify-content:space-between; gap:6px; padding:4px 8px; background:#11151d; border-bottom:1px solid var(--ws-border); flex-shrink:0; min-height:38px; flex-wrap:wrap; }
        .wssh-ws-tabs { display:flex; align-items:center; gap:4px; overflow-x:auto; flex:1; min-width:0; padding:1px 0; }
        .wssh-ws-tabs-right { display:inline-flex; align-items:center; gap:4px; flex-shrink:0; }
        .wssh-ws-tabs-row .wssh-menu { background:#1a202c; color:#dce4f0; border-color:#364154; }
        .wssh-ws-tabs-row .wssh-menu-item { color:#dce4f0; }
        .wssh-ws-tabs-row .wssh-menu-item:hover, .wssh-ws-tabs-row .wssh-menu-item:focus-visible { background:#2d374a; color:#fff; }
        .wssh-ws-tabs-row .wssh-menu-item.is-danger { color:#f8b4bc; }
        .wssh-ws-tabs-row .wssh-menu-sep { background:#2b3240; }
        .wssh-ws-termbar .wssh-menu { background:#1a202c; color:#dce4f0; border-color:#364154; min-width:230px; }
        .wssh-ws-termbar .wssh-menu-item { color:#dce4f0; }
        .wssh-ws-termbar .wssh-menu-item:hover, .wssh-ws-termbar .wssh-menu-item:focus-visible { background:#2d374a; color:#fff; }
        .wssh-ws-termbar .wssh-menu-item.is-danger { color:#f8b4bc; }
        .wssh-ws-termbar .wssh-menu-sep { background:#2b3240; }
        .wssh-ws-side-workspaces { border-bottom:1px solid var(--ws-border); padding:8px 10px; display:flex; flex-direction:column; gap:6px; }
        .wssh-ws-side-ws-row { display:flex; align-items:center; gap:4px; }
        .wssh-ws-bcast-toggle { display:inline-flex; align-items:center; gap:6px; font-size:12px; font-weight:600; color:#e2e8f0; margin:0; cursor:pointer; padding:2px 8px; border-radius:5px; border:1px solid #364154; background:#191f2b; }
        .wssh-ws-bcast-toggle.is-on { border-color:#f59e0b; background:#451a03; color:#fef3c7; }
        .wssh-ws-tab { display:inline-flex; align-items:center; gap:6px; padding:4px 8px; border-radius:5px; border:1px solid transparent; background:#191f2b; color:#9aa7bd; font-size:12px; cursor:grab; white-space:nowrap; user-select:none; }
        .wssh-ws-tab:hover { background:#232b3a; color:#dce4f0; }
        .wssh-ws-tab.is-active { background:#232c3e; border-color:#58a6ff; color:#fff; font-weight:600; }
        .wssh-ws-tab.is-bell { animation:wsshBellPulse 1s ease-in-out 3; border-color:#f59e0b; }
        @keyframes wsshBellPulse { 0%,100% { background:#191f2b; } 50% { background:#4b3614; } }
        .wssh-ws-rtt { font-size:10px; padding:1px 6px; border-radius:999px; background:#14281d; color:#4ade80; font-variant-numeric:tabular-nums; }
        .wssh-ws-rtt.is-warn { background:#332611; color:#fbbf24; }
        .wssh-ws-rtt.is-slow { background:#3b181d; color:#f87171; }
        .wssh-ws-histbar { display:flex; flex-wrap:wrap; align-items:center; gap:6px; padding:6px 12px; background:#161c27; border-bottom:1px solid var(--ws-border); font-size:12px; flex-shrink:0; }
        .wssh-ws-histbar[hidden] { display:none!important; }
        .wssh-ws-hist-list { display:flex; flex-wrap:wrap; gap:4px; max-height:74px; overflow-y:auto; width:100%; }
        .wssh-ws-hist-pill { background:#232b3a; color:#dce4f0; border:1px solid #364154; border-radius:4px; padding:2px 7px; font-size:11px; font-family:monospace; cursor:pointer; }
        .wssh-ws-hist-pill:hover { background:#2f3c52; border-color:#58a6ff; }
        .wssh-ws-modal-bg { position:fixed; inset:0; background:rgba(0,0,0,.72); z-index:100005; display:flex; align-items:center; justify-content:center; padding:18px; }
        .wssh-ws-modal-bg[hidden] { display:none!important; }
        .wssh-ws-modal { background:#141821; border:1px solid #364154; border-radius:10px; width:min(1180px,96vw); max-height:88vh; display:flex; flex-direction:column; overflow:hidden; color:#dce4f0; }
        .wssh-ws-diff-grid { display:grid; grid-template-columns:1fr 1fr; gap:8px; overflow:auto; padding:10px 12px; font-family:Menlo,Monaco,Consolas,monospace; font-size:11px; line-height:1.45; flex:1; }
        .wssh-ws-diff-col { background:#0f131b; border:1px solid #262e3d; border-radius:6px; overflow:auto; padding:6px 0; }
        .wssh-ws-diff-line { padding:1px 8px; white-space:pre-wrap; word-break:break-all; }
        .wssh-ws-diff-line.is-add { background:rgba(34,197,94,.16); color:#86efac; }
        .wssh-ws-diff-line.is-del { background:rgba(239,68,68,.16); color:#fca5a5; }
        .wssh-ws-diff-line.is-empty { color:#475569; }
        .wssh-ws-tab.is-drag-over { border-color:#f59e0b; box-shadow:inset 2px 0 0 #f59e0b; }
        .wssh-ws-tab .wssh-dot { width:7px; height:7px; border-radius:50%; background:#64748b; display:inline-block; }
        .wssh-ws-tab[data-state="connected"] .wssh-dot { background:#22c55e; }
        .wssh-ws-tab[data-state="connecting"] .wssh-dot { background:#f59e0b; }
        .wssh-ws-tab[data-state="error"] .wssh-dot { background:#ef4444; }
        .wssh-ws-tab-act { background:none; border:0; color:#8b9bb4; cursor:pointer; padding:0 2px; font-size:11px; line-height:1; }
        .wssh-ws-tab-act:hover { color:#fff; }
        .wssh-ws-connect { display:flex; flex-wrap:wrap; align-items:flex-end; gap:8px; padding:8px 12px; background:#181e29; border-bottom:1px solid var(--ws-border); flex-shrink:0; }
        .wssh-ws-connect[hidden] { display:none!important; }
        .wssh-ws-connect label { display:block; font-size:10px; color:var(--ws-muted); margin-bottom:2px; }
        .wssh-ws-termbar { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:8px; padding:6px 10px; background:#1e2430; border-bottom:1px solid var(--ws-border); font-size:12px; flex-shrink:0; }
        .wssh-ws-termbar[hidden] { display:none!important; }
        .wssh-ws-banner { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:8px; padding:7px 12px; background:#231e24; border-bottom:1px solid #5a343b; color:#f3d2d6; font-size:12px; flex-shrink:0; position:relative; z-index:20; }
        .wssh-ws-banner[hidden] { display:none!important; }
        .wssh-ws-diag { padding:10px 14px; background:#141821; border-bottom:1px solid #2b3240; color:#dce4f0; font-size:12px; flex-shrink:0; max-height:260px; overflow-y:auto; }
        .wssh-ws-diag[hidden] { display:none!important; }
        .wssh-ws-diag-step { display:flex; align-items:flex-start; gap:8px; padding:3px 0; }
        .wssh-ws-diag-icon { width:16px; text-align:center; flex-shrink:0; font-weight:700; }
        .wssh-ws-diag-icon.is-ok { color:#22c55e; }
        .wssh-ws-diag-icon.is-error { color:#ef4444; }
        .wssh-ws-diag-hint { margin-top:8px; padding:8px 10px; background:#1e1b22; border:1px solid #5a343b; border-radius:6px; color:#f3d2d6; font-size:11px; }
        .wssh-ws-sftp { padding:8px 12px; background:#1a202c; border-bottom:1px solid var(--ws-border); max-height:220px; overflow-y:auto; font-size:12px; flex-shrink:0; position:relative; z-index:20; }
        .wssh-ws-sftp[hidden] { display:none!important; }
        .wssh-ws-sftp table { width:100%; font-size:11px; border-collapse:collapse; margin-top:6px; }
        .wssh-ws-sftp th, .wssh-ws-sftp td { padding:3px 6px; border-bottom:1px solid #2b3240; text-align:left; }
        .wssh-ws-sftp a { color:#79b8ff; cursor:pointer; }
        .wssh-ws-searchbar { display:flex; flex-wrap:wrap; align-items:center; gap:6px; padding:6px 12px; background:#1a202c; border-bottom:1px solid var(--ws-border); font-size:12px; flex-shrink:0; }
        .wssh-ws-searchbar[hidden] { display:none!important; }
        .wssh-ws-viewport { flex:1; min-height:0; padding:6px; display:flex; position:relative; overflow:hidden; }
        .wssh-ws-viewport.layout-split { display:grid; grid-template-columns:1fr 1fr; gap:6px; }
        .wssh-ws-viewport.layout-grid { display:grid; grid-template-columns:1fr 1fr; grid-template-rows:1fr 1fr; gap:6px; }
        .wssh-ws-pane { display:flex; flex-direction:column; width:100%; height:100%; min-width:0; min-height:0; border:1px solid #262e3d; border-radius:6px; overflow:hidden; background:#151921; }
        .wssh-ws-pane.is-focused { border-color:#58a6ff; }
        .wssh-ws-pane.is-broadcast-target { border:2px solid #f59e0b; box-shadow:inset 0 0 0 1px rgba(245,158,11,.65); }
        .wssh-ws-pane-bcast { display:none; font-size:10px; font-weight:700; letter-spacing:.03em; padding:1px 6px; border-radius:4px; background:#78350f; color:#fde68a; }
        .wssh-ws-pane.is-broadcast-target .wssh-ws-pane-bcast { display:inline-block; }
        .wssh-ws-bcast-banner { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:8px; padding:6px 12px; background:#451a03; border-bottom:1px solid #d97706; color:#fef3c7; font-size:12px; flex-shrink:0; }
        .wssh-ws-bcast-banner[hidden] { display:none!important; }
        .wssh-ws-pane.is-dragging { opacity:.45; outline:2px solid #58a6ff; outline-offset:-2px; }
        .wssh-ws-pane.is-drop-target { outline:2px dashed #f59e0b; outline-offset:-2px; background:#1c2333; }
        .wssh-ws-resizer { position:absolute; z-index:15; background:transparent; transition:background .15s ease; }
        .wssh-ws-resizer:hover, .wssh-ws-resizer.is-active { background:rgba(88,166,255,.55); }
        .wssh-ws-resizer-x { top:6px; bottom:6px; width:8px; cursor:col-resize; border-radius:4px; }
        .wssh-ws-resizer-y { left:6px; right:6px; height:8px; cursor:row-resize; border-radius:4px; }
        .wssh-ws-resizer[hidden] { display:none!important; }
        .wssh-ws-pane-head { display:none; align-items:center; justify-content:space-between; gap:6px; padding:4px 8px; background:#1a202c; border-bottom:1px solid #262e3d; font-size:11px; color:#cbd5e1; flex-shrink:0; cursor:grab; user-select:none; }
        .wssh-ws-pane-head:active { cursor:grabbing; }
        .wssh-ws-viewport.layout-split .wssh-ws-pane-head, .wssh-ws-viewport.layout-grid .wssh-ws-pane-head, .wssh-ws-pane.is-broadcast-target .wssh-ws-pane-head { display:flex; }
        .wssh-ws-pane-term { flex:1; min-height:0; padding:4px 6px; overflow:hidden; }
        .wssh-ws-empty { margin:auto; text-align:center; color:var(--ws-muted); max-width:440px; padding:24px; }
        .wssh-ws-footer { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:8px; padding:5px 12px; background:#11151d; border-top:1px solid var(--ws-border); font-size:11px; color:var(--ws-muted); flex-shrink:0; }
        .wssh-ws-toast { color:#4ade80; font-size:11px; margin-left:6px; opacity:0; transition:opacity .2s ease; }
        .wssh-ws-toast.is-visible { opacity:1; }
        .wssh-ws-share-card { width:min(520px, 94vw); background:#161b22; border:1px solid #30363d; border-radius:8px; padding:16px 18px; color:#e6edf3; box-shadow:0 16px 40px rgba(0,0,0,.6); }
        .wssh-ws-share-actions { display:flex; flex-wrap:wrap; gap:8px; justify-content:flex-end; margin-top:14px; }
        .wssh-ws-share-result { margin-top:12px; display:flex; flex-direction:column; gap:6px; }
        .wssh-ws-share-url-row { display:flex; gap:6px; align-items:center; }
        .wssh-ws-share-url-row input { flex:1; min-width:0; font-family:monospace; }
        @media (max-width: 720px) {
            .wssh-ws-wrap { height:auto; min-height:560px; }
            .wssh-ws-sidebar { width:100%; max-height:300px; border-right:0; border-bottom:1px solid var(--ws-border); }
            .wssh-ws-body { flex-direction:column; }
            .wssh-ws-viewport.layout-split, .wssh-ws-viewport.layout-grid { grid-template-columns:1fr; grid-template-rows:auto; }
        }
    </style>

    <div class="wssh-ws-wrap" id="wssh-ws-shell">
        {{-- Top Workspace Header (calmer bar: sidebar toggle, title, status, Quick open) --}}
        <div class="wssh-ws-topbar">
            <div class="wssh-ws-topbar-group">
                <button type="button" class="wssh-ws-btn" id="wssh-ws-toggle-sidebar" title="Toggle Device Explorer sidebar" aria-label="Toggle Device Explorer sidebar">
                    <i class="fa fa-bars"></i>
                </button>
                <span class="wssh-ws-title"><i class="fa fa-terminal" style="color:#58a6ff"></i> Network SSH Workspace</span>
                <span class="wssh-ws-badge is-idle" id="wssh-ws-connected-badge">0 connected</span>
                <span class="wssh-ws-toast" id="wssh-ws-toast" role="status" aria-live="polite"></span>
            </div>

            <div class="wssh-ws-topbar-group">
                @if(empty($standalone))
                    <a href="{{ route('webssh.workspace.app') }}" target="_blank" rel="noopener" class="wssh-ws-btn" id="wssh-ws-app-link" title="Open standalone app window in a new tab (installable on Windows, macOS and Linux)" aria-label="Open standalone app window">
                        <i class="fa fa-window-restore"></i> <span>App window</span>
                    </a>
                @endif
                <button type="button" class="wssh-ws-btn" id="wssh-ws-quick-open-btn" title="Quick open (Ctrl+K when terminal is not focused)" aria-label="Quick open">
                    <i class="fa fa-search"></i> <span>Quick open</span> <kbd style="font-size:10px;padding:0 5px;border:1px solid #364154;border-radius:3px;background:#11151d;color:#8b9bb4">Ctrl+K</kbd>
                </button>
            </div>
        </div>

        <div class="wssh-ws-body">
            {{-- Left Persistent Device Explorer Sidebar --}}
            <aside class="wssh-ws-sidebar" id="wssh-ws-sidebar">
                <div class="wssh-ws-side-head">
                    <div style="font-size:11px;font-weight:700;color:#cbd5e1;margin-bottom:6px;display:flex;justify-content:space-between;align-items:center;gap:6px">
                        <span>Device Explorer</span>
                        @if(!empty($canAdhoc))
                            <button type="button" class="wssh-ws-btn" id="wssh-ws-adhoc-btn" style="padding:2px 7px;font-size:10px" title="Quick Connect to a non-LibreNMS IP/hostname allowed by admin policy"><i class="fa fa-bolt"></i> Quick Connect</button>
                        @else
                            <span style="font-size:10px;color:#64748b">Max {{ $maxTabs }} tabs</span>
                        @endif
                    </div>
                    <input id="wssh-ws-search" type="text" class="wssh-ws-input" style="width:100%"
                           placeholder="Search IP, hostname, location, OS…" aria-label="Search LibreNMS devices"
                           autocomplete="off" readonly onfocus="this.removeAttribute('readonly')">
                </div>
                <div class="wssh-ws-side-scroll">
                    <div id="wssh-ws-search-section" hidden>
                        <div class="wssh-ws-sec-title"><span>Search Results</span><button type="button" id="wssh-ws-clear-search" style="background:none;border:0;color:#79b8ff;cursor:pointer;font-size:10px">Clear</button></div>
                        <div id="wssh-ws-search-results"></div>
                    </div>

                    <div class="wssh-ws-sec-title"><span>★ Favorites</span><span id="wssh-ws-fav-count">{{ count($favorites) }}</span></div>
                    <div id="wssh-ws-favorites"></div>

                    <div class="wssh-ws-sec-title"><span>Recent Devices</span><span>{{ count($recents) }}</span></div>
                    <div id="wssh-ws-recents"></div>

                    <div class="wssh-ws-sec-title"><span>Saved workspaces</span></div>
                    <div class="wssh-ws-side-workspaces" style="padding:4px 2px 8px;border-bottom:0">
                        <div class="wssh-ws-side-ws-row">
                            <select id="wssh-ws-saved" class="wssh-ws-select" title="Restore a saved workspace layout (does not auto-reconnect)" aria-label="Saved workspaces" style="flex:1;min-width:0">
                                <option value="">Workspaces…</option>
                            </select>
                            <button type="button" class="wssh-ws-btn is-danger" id="wssh-ws-del-layout" title="Delete selected workspace" aria-label="Delete selected workspace" disabled>
                                <i class="fa fa-trash"></i>
                            </button>
                        </div>
                        <button type="button" class="wssh-ws-btn" id="wssh-ws-save-layout" style="justify-content:center;width:100%" title="Save open tabs and layout as a named workspace" aria-label="Save open tabs as a workspace">
                            <i class="fa fa-save"></i> Save open tabs as a workspace
                        </button>
                    </div>

                    <div id="wssh-ws-neighbors-section" hidden>
                        <details class="wssh-ws-group" id="wssh-ws-neighbors-details">
                            <summary style="font-size:11px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;color:#8b9bb4">
                                <span><i class="fa fa-sitemap" style="color:#58a6ff;margin-right:5px"></i><span id="wssh-ws-nbr-title">LLDP Neighbors</span></span>
                                <span id="wssh-ws-nbr-count" style="font-size:10px;color:#64748b">0</span>
                            </summary>
                            <div class="wssh-ws-group-list" id="wssh-ws-neighbors"></div>
                        </details>
                    </div>

                    @if(count($groups) > 0)
                        <div class="wssh-ws-sec-title"><span>Device Groups</span><span>{{ count($groups) }}</span></div>
                        <div id="wssh-ws-groups">
                            @foreach($groups as $grp)
                                <details class="wssh-ws-group" data-group-id="{{ $grp['id'] }}">
                                    <summary>
                                        <span><i class="fa fa-folder-o" style="color:#f59e0b;margin-right:5px"></i>{{ $grp['name'] }}</span>
                                        <span style="font-size:10px;color:#64748b">{{ $grp['count'] }}</span>
                                    </summary>
                                    <div class="wssh-ws-group-list" data-group-body="{{ $grp['id'] }}">
                                        <div style="font-size:11px;color:#64748b;padding:4px 6px">Click to load…</div>
                                    </div>
                                </details>
                            @endforeach
                        </div>
                    @endif
                </div>
            </aside>

            {{-- Right Multi-Terminal Workspace --}}
            <section class="wssh-ws-main">
                {{-- Draggable Tab Strip + Layout (1, 2, 4), Fullscreen, and Tabs menu --}}
                <div class="wssh-ws-tabs-row">
                    <div class="wssh-ws-tabs" id="wssh-ws-tabs" role="tablist"></div>
                    <div class="wssh-ws-tabs-right">
                        <div role="group" aria-label="Pane layout" style="display:inline-flex;gap:2px">
                            <button type="button" class="wssh-ws-btn is-active" data-ws-layout="single" title="1 pane" aria-label="1 pane layout">1</button>
                            <button type="button" class="wssh-ws-btn" data-ws-layout="split" title="2 panes side by side" aria-label="2 pane layout">2</button>
                            <button type="button" class="wssh-ws-btn" data-ws-layout="grid" title="4 panes (2×2 grid)" aria-label="4 pane layout">4</button>
                        </div>
                        <button type="button" class="wssh-ws-btn" id="wssh-ws-fullscreen" title="Full screen" aria-label="Toggle full screen"><i class="fa fa-expand"></i></button>
                        <div class="wssh-menu-wrap">
                            <button type="button" class="wssh-ws-btn" id="wssh-ws-tabs-menu-btn" aria-haspopup="menu" aria-expanded="false" aria-controls="wssh-ws-tabs-menu" title="Tabs actions" aria-label="Tabs menu">
                                <i class="fa fa-ellipsis-h"></i>
                            </button>
                            <div class="wssh-menu" id="wssh-ws-tabs-menu" role="menu" hidden>
                                <button type="button" class="wssh-menu-item is-danger" role="menuitem" id="wssh-ws-disconnect-all" data-wssh-menu-close>
                                    <i class="fa fa-power-off"></i> <span>Disconnect all</span>
                                </button>
                                <button type="button" class="wssh-menu-item is-danger" role="menuitem" id="wssh-ws-close-all" data-wssh-menu-close>
                                    <i class="fa fa-times"></i> <span>Close all</span>
                                </button>
                            </div>
                        </div>
                    </div>
                </div>

                {{-- Device Notes & Open Alerts Context Banner (Issue #15) --}}
                <div id="wssh-ws-context-banner" style="display:none;margin:0 0 8px;padding:8px 12px;border-radius:6px;border:1px solid #d97706;background:#352408;color:#fde68a;font-size:12px"></div>

                {{-- Connect Bar for Active Tab --}}
                <form class="wssh-ws-connect" id="wssh-ws-connect-form" autocomplete="off" hidden>
                    <div>
                        <label for="wssh-ws-auth">Auth</label>
                        <select id="wssh-ws-auth" class="wssh-ws-select">
                            <option value="password">Password</option>
                            @if($allowSavedKeys && count($savedKeys) > 0)
                                <option value="saved_key">Saved SSH key</option>
                            @endif
                            <option value="key">Private key</option>
                        </select>
                    </div>
                    <div>
                        <label for="wssh-ws-user">Username</label>
                        <input id="wssh-ws-user" type="text" class="wssh-ws-input" style="width:125px" required>
                    </div>
                    <div id="wssh-ws-pw-wrap">
                        <label for="wssh-ws-pass">Password</label>
                        <input id="wssh-ws-pass" type="password" class="wssh-ws-input" style="width:140px" autocomplete="current-password">
                    </div>
                    @if($allowSavedKeys && count($savedKeys) > 0)
                    <div id="wssh-ws-savedkey-wrap" hidden>
                        <label for="wssh-ws-savedkey">Saved key</label>
                        <select id="wssh-ws-savedkey" class="wssh-ws-select" style="max-width:160px">
                            @foreach($savedKeys as $sk)
                                <option value="{{ $sk['id'] }}" data-encrypted="{{ !empty($sk['encrypted']) ? '1' : '0' }}">{{ $sk['name'] }}</option>
                            @endforeach
                        </select>
                    </div>
                    @endif
                    <div id="wssh-ws-pem-wrap" hidden>
                        <label for="wssh-ws-pem">Private key (PEM)</label>
                        <textarea id="wssh-ws-pem" class="wssh-ws-input" rows="1" style="width:200px;resize:vertical" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea>
                    </div>
                    <div id="wssh-ws-passphrase-wrap" hidden>
                        <label for="wssh-ws-passphrase">Key passphrase</label>
                        <input id="wssh-ws-passphrase" type="password" class="wssh-ws-input" style="width:125px">
                    </div>
                    <div>
                        <label for="wssh-ws-port">Port</label>
                        <input id="wssh-ws-port" type="number" min="1" max="65535" value="22" class="wssh-ws-input" style="width:68px">
                    </div>
                    @if(count($jumpHosts) > 0)
                    <div>
                        <label for="wssh-ws-jump">Jump host</label>
                        <select id="wssh-ws-jump" class="wssh-ws-select" style="max-width:155px">
                            <option value="">Direct</option>
                            @foreach($jumpHosts as $jh)
                                <option value="{{ $jh['id'] }}"
                                        data-user="{{ $jh['default_username'] ?? '' }}"
                                        data-key="{{ $jh['default_key_id'] ?? '' }}">
                                    {{ $jh['name'] }} ({{ $jh['host'] }}:{{ $jh['port'] }})
                                </option>
                            @endforeach
                        </select>
                    </div>
                    <div id="wssh-ws-jump-creds" hidden style="display:flex;gap:6px;align-items:flex-end">
                        <div>
                            <label for="wssh-ws-jump-user">Jump user</label>
                            <input id="wssh-ws-jump-user" type="text" class="wssh-ws-input" style="width:105px">
                        </div>
                        <div>
                            <label for="wssh-ws-jump-pass">Jump password</label>
                            <input id="wssh-ws-jump-pass" type="password" class="wssh-ws-input" style="width:115px">
                        </div>
                        @if($allowSavedKeys && count($savedKeys) > 0)
                        <div>
                            <label for="wssh-ws-jump-key">Jump key</label>
                            <select id="wssh-ws-jump-key" class="wssh-ws-select" style="max-width:130px">
                                <option value="">None (password)</option>
                                @foreach($savedKeys as $sk)
                                    <option value="{{ $sk['id'] }}">{{ $sk['name'] }}</option>
                                @endforeach
                            </select>
                        </div>
                        @endif
                    </div>
                    @endif
                    <div>
                        <label for="wssh-ws-reason">Reason / Ticket</label>
                        <input id="wssh-ws-reason" type="text" maxlength="120" class="wssh-ws-input" style="width:135px" placeholder="Optional">
                        <small id="wssh-ws-reason-hint" style="display:none;color:#fbbf24;font-size:10px"></small>
                    </div>
                    @if(!empty($canBreakGlass))
                    <div id="wssh-ws-bg-wrap" style="display:none;align-items:flex-end;gap:4px">
                        <label style="display:inline-flex;align-items:center;gap:4px;font-size:11px;color:#f87171;margin:0 0 5px;cursor:pointer">
                            <input type="checkbox" id="wssh-ws-break-glass" style="margin:0"> Break-glass
                        </label>
                        <input id="wssh-ws-bg-reason" type="text" maxlength="100" class="wssh-ws-input" style="width:140px;display:none" placeholder="Justification">
                    </div>
                    @endif
                    @if($allowLegacyCrypto)
                    <label style="display:inline-flex;align-items:center;gap:4px;font-size:11px;color:#cbd5e1;margin:0 4px 5px;cursor:pointer">
                        <input type="checkbox" id="wssh-ws-legacy" style="margin:0"> Legacy SSH
                    </label>
                    @endif
                    <button type="submit" class="wssh-ws-btn is-active" id="wssh-ws-connect-btn">
                        <i class="fa fa-plug"></i> Connect
                    </button>
                </form>

                {{-- Active Terminal Bar --}}
                <div class="wssh-ws-termbar" id="wssh-ws-termbar" hidden>
                    <div class="wssh-ws-topbar-group">
                        <strong id="wssh-ws-active-host" style="color:#f1f5f9"></strong>
                        <span id="wssh-ws-active-meta" style="color:#8b9bb4;font-size:11px"></span>
                        <span id="wssh-ws-jump-badge" class="label label-info" style="display:none;font-size:10px"></span>
                        <span id="wssh-ws-fp-badge" class="label label-success" style="display:none;font-size:10px;cursor:pointer"></span>
                        <span id="wssh-ws-rtt-badge" class="wssh-ws-rtt" style="display:none" title="WebSocket/proxy round-trip latency"></span>
                        <span id="wssh-ws-watch-badge" class="label label-warning" style="display:none;font-size:10px"></span>
                        <span id="wssh-ws-collab-badge" class="label label-success" style="display:none;font-size:10px"></span>
                        <button type="button" class="wssh-ws-btn is-danger" id="wssh-ws-collab-revoke" style="display:none;padding:2px 6px;font-size:10px" title="Immediately disconnect all collaborators">Revoke sharing</button>
                        <span id="wssh-ws-timer" style="font-size:11px;color:#8b9bb4;font-variant-numeric:tabular-nums"></span>
                    </div>
                    <div class="wssh-ws-topbar-group">
                        <select id="wssh-ws-playbooks" class="wssh-ws-select" style="max-width:155px" title="Run vendor-aware read-only troubleshooting playbook for this device OS" aria-label="Troubleshooting playbooks">
                            <option value="">Playbooks…</option>
                        </select>
                        <button type="button" class="wssh-ws-btn" id="wssh-ws-snap-btn" title="Capture troubleshooting output snapshot (Before/After)" aria-label="Capture output snapshot"><i class="fa fa-camera"></i> <span>Snapshot</span></button>
                        <button type="button" class="wssh-ws-btn" id="wssh-ws-find-btn" title="Search terminal or all open tabs (Ctrl+F)" aria-label="Search terminal"><i class="fa fa-search"></i> <span>Find</span></button>
                        <div class="wssh-menu-wrap">
                            <button type="button" class="wssh-ws-btn" id="wssh-ws-more-btn" aria-haspopup="menu" aria-expanded="false" aria-controls="wssh-ws-more-menu" title="More terminal actions" aria-label="More actions">
                                <span>More</span> <i class="fa fa-caret-down"></i>
                            </button>
                            <div class="wssh-menu" id="wssh-ws-more-menu" role="menu" hidden>
                                <button type="button" class="wssh-menu-item" role="menuitem" id="wssh-ws-sftp-btn" data-wssh-menu-close data-wssh-menu-focus="self">
                                    <i class="fa fa-folder-open-o"></i> <span>Files</span>
                                </button>
                                @if(!isset($canShare) || !empty($canShare))
                                    <button type="button" class="wssh-menu-item" role="menuitem" id="wssh-ws-share-btn" data-wssh-menu-close data-wssh-menu-focus="self">
                                        <i class="fa fa-share-alt"></i> <span>Share session</span>
                                    </button>
                                @endif
                                <div class="wssh-menu-sep" role="separator"></div>
                                <button type="button" class="wssh-menu-item" role="menuitem" id="wssh-ws-diff-btn" data-wssh-menu-close data-wssh-menu-focus="self">
                                    <i class="fa fa-columns"></i> <span>Compare snapshots</span>
                                </button>
                                <button type="button" class="wssh-menu-item" role="menuitem" id="wssh-ws-saved-snaps-btn" data-wssh-menu-close data-wssh-menu-focus="self">
                                    <i class="fa fa-camera-retro"></i> <span>Saved snapshots</span>
                                </button>
                                <button type="button" class="wssh-menu-item" role="menuitem" id="wssh-ws-history-btn" data-wssh-menu-close data-wssh-menu-focus="self">
                                    <i class="fa fa-history"></i> <span>Command history</span>
                                </button>
                                <button type="button" class="wssh-menu-item" role="menuitem" id="wssh-ws-bookmark-btn" data-wssh-menu-close>
                                    <i class="fa fa-bookmark-o"></i> <span>Bookmark line</span>
                                </button>
                                <div class="wssh-menu-row" id="wssh-ws-bookmarks-wrap" style="display:none">
                                    <select id="wssh-ws-bookmarks" class="wssh-ws-select" style="width:100%" title="Jump to bookmarked output line" aria-label="Bookmarked terminal lines">
                                        <option value="">Bookmarks…</option>
                                    </select>
                                </div>
                                <div class="wssh-menu-sep" role="separator"></div>
                                <button type="button" class="wssh-menu-item" role="menuitem" id="wssh-ws-paste-btn" data-wssh-menu-close>
                                    <i class="fa fa-clipboard"></i> <span>Paste</span>
                                </button>
                                <button type="button" class="wssh-menu-item" role="menuitem" id="wssh-ws-font-inc">
                                    <i class="fa fa-search-plus"></i> <span>Larger text</span>
                                </button>
                                <button type="button" class="wssh-menu-item" role="menuitem" id="wssh-ws-font-dec">
                                    <i class="fa fa-search-minus"></i> <span>Smaller text</span>
                                </button>
                                <button type="button" class="wssh-menu-item" role="menuitem" id="wssh-ws-ts-btn">
                                    <i class="fa fa-clock-o"></i> <span>Timestamps in log</span>
                                </button>
                                <button type="button" class="wssh-menu-item" role="menuitem" id="wssh-ws-clear-btn" data-wssh-menu-close>
                                    <i class="fa fa-eraser"></i> <span>Clear screen</span>
                                </button>
                                <button type="button" class="wssh-menu-item" role="menuitem" id="wssh-ws-log-btn" data-wssh-menu-close>
                                    <i class="fa fa-download"></i> <span>Download log</span>
                                </button>
                                <div class="wssh-menu-sep" role="separator"></div>
                                <a href="#" class="wssh-menu-item" role="menuitem" id="wssh-ws-open-device-link" data-wssh-menu-close data-wssh-menu-focus="self" hidden>
                                    <i class="fa fa-desktop"></i> <span>Open device page</span>
                                </a>
                                <button type="button" class="wssh-menu-item" role="menuitem" id="wssh-ws-popout-btn" data-wssh-menu-close data-wssh-menu-focus="self">
                                    <i class="fa fa-external-link"></i> <span>Open in new window</span>
                                </button>
                            </div>
                        </div>
                        <button type="button" class="wssh-ws-btn is-danger" id="wssh-ws-disconnect-btn" title="Disconnect active tab" aria-label="Disconnect active session"><i class="fa fa-power-off"></i> <span>Disconnect</span></button>
                    </div>
                </div>

                {{-- Terminal Search Bar (current tab + across all open tabs) --}}
                <div class="wssh-ws-searchbar" id="wssh-ws-searchbar" hidden>
                    <input id="wssh-ws-find-input" type="text" class="wssh-ws-input" placeholder="Search terminal output…" style="width:220px">
                    <button type="button" class="wssh-ws-btn" id="wssh-ws-find-prev">Prev</button>
                    <button type="button" class="wssh-ws-btn" id="wssh-ws-find-next">Next</button>
                    <button type="button" class="wssh-ws-btn" id="wssh-ws-find-all" title="Search across all open terminal tabs">Search all tabs</button>
                    <button type="button" class="wssh-ws-btn" id="wssh-ws-find-close">×</button>
                    <div id="wssh-ws-find-all-results" style="display:flex;flex-wrap:wrap;gap:4px;width:100%" hidden></div>
                </div>

                {{-- Searchable Command History Bar --}}
                <div class="wssh-ws-histbar" id="wssh-ws-history-bar" hidden>
                    <input id="wssh-ws-history-filter" type="text" class="wssh-ws-input" placeholder="Filter command history…" style="width:220px">
                    <span style="font-size:11px;color:#8b9bb4">Click a command to run it on the active tab</span>
                    <button type="button" class="wssh-ws-btn" id="wssh-ws-history-close" style="margin-left:auto">×</button>
                    <div class="wssh-ws-hist-list" id="wssh-ws-history-list"></div>
                </div>

                {{-- SFTP Drawer --}}
                <div class="wssh-ws-sftp" id="wssh-ws-sftp-drawer" hidden>
                    <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
                        <div style="display:flex;align-items:center;gap:6px">
                            <button type="button" class="wssh-ws-btn" id="wssh-ws-sftp-up">↑ Up</button>
                            <input id="wssh-ws-sftp-path" type="text" class="wssh-ws-input" value="." style="width:260px">
                            <button type="button" class="wssh-ws-btn" id="wssh-ws-sftp-go">Go</button>
                            <span id="wssh-ws-sftp-status" style="font-size:11px;color:#8b9bb4"></span>
                        </div>
                        <div style="display:flex;align-items:center;gap:6px">
                            <label class="wssh-ws-btn" style="margin:0;cursor:pointer">
                                <i class="fa fa-upload"></i> Upload
                                <input type="file" id="wssh-ws-sftp-upload" style="display:none">
                            </label>
                            <button type="button" class="wssh-ws-btn" id="wssh-ws-sftp-close">×</button>
                        </div>
                    </div>
                    <table>
                        <thead><tr><th>Name</th><th>Size</th><th>Modified</th><th>Action</th></tr></thead>
                        <tbody id="wssh-ws-sftp-tbody"></tbody>
                    </table>
                </div>

                {{-- Broadcast Active Operational Warning Banner --}}
                <div class="wssh-ws-bcast-banner" id="wssh-ws-broadcast-banner" hidden>
                    <span id="wssh-ws-broadcast-msg"></span>
                    <button type="button" class="wssh-ws-btn is-danger" id="wssh-ws-broadcast-stop"><i class="fa fa-ban"></i> Stop broadcast</button>
                </div>

                {{-- Collaborative Join Consent Banner (Owner-only) --}}
                <div class="wssh-ws-banner" id="wssh-ws-collab-req-bar" style="background:#1c2536;border-color:#3b82f6;color:#dbeafe" hidden>
                    <span id="wssh-ws-collab-req-msg"></span>
                    <div style="display:flex;gap:6px">
                        <button type="button" class="wssh-ws-btn is-active" id="wssh-ws-collab-approve"><i class="fa fa-check"></i> Approve</button>
                        <button type="button" class="wssh-ws-btn is-danger" id="wssh-ws-collab-deny"><i class="fa fa-times"></i> Deny</button>
                    </div>
                </div>

                {{-- Reconnect Banner --}}
                <div class="wssh-ws-banner" id="wssh-ws-reconnect-bar" hidden>
                    <span id="wssh-ws-reconnect-msg">Session disconnected.</span>
                    <div style="display:flex;gap:6px">
                        <button type="button" class="wssh-ws-btn" id="wssh-ws-diag-toggle"><i class="fa fa-stethoscope"></i> Diagnostics</button>
                        <button type="button" class="wssh-ws-btn is-active" id="wssh-ws-reconnect-btn"><i class="fa fa-refresh"></i> Reconnect</button>
                    </div>
                </div>

                {{-- Connection Diagnostics Timeline --}}
                <div class="wssh-ws-diag" id="wssh-ws-diag-card" hidden>
                    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">
                        <strong style="font-size:12px"><i class="fa fa-stethoscope" style="color:#58a6ff"></i> Connection Diagnostics — <span id="wssh-ws-diag-host"></span></strong>
                        <button type="button" class="wssh-ws-btn" id="wssh-ws-diag-close">×</button>
                    </div>
                    <div id="wssh-ws-diag-steps"></div>
                    <div class="wssh-ws-diag-hint" id="wssh-ws-diag-hint" hidden></div>
                </div>

                {{-- Host Key Mismatch Banner --}}
                <div class="wssh-ws-banner" id="wssh-ws-hostkey-bar" hidden>
                    <span id="wssh-ws-hostkey-msg">SSH host key mismatch detected!</span>
                    @if($isAdmin)
                        <button type="button" class="wssh-ws-btn is-danger" id="wssh-ws-trust-hostkey">Trust new host key & reconnect</button>
                    @endif
                </div>

                {{-- Approval required banner (Issue #18) --}}
                <div id="wssh-ws-approval-banner" style="display:none;padding:8px 12px;background:#3b2f0b;border-bottom:1px solid #92400e;color:#fde68a;font-size:12px;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">
                    <span id="wssh-ws-approval-msg"></span>
                    <button type="button" class="wssh-ws-btn is-active" id="wssh-ws-approval-retry"><i class="fa fa-refresh"></i> Retry with approval</button>
                </div>
                {{-- Multi-Pane Terminal Viewport --}}
                <div class="wssh-ws-viewport" id="wssh-ws-viewport">
                    <div class="wssh-ws-resizer wssh-ws-resizer-x" id="wssh-ws-resizer-x" title="Drag to resize columns (double-click to reset 50/50)" hidden></div>
                    <div class="wssh-ws-resizer wssh-ws-resizer-y" id="wssh-ws-resizer-y" title="Drag to resize rows (double-click to reset 50/50)" hidden></div>
                    <div class="wssh-ws-empty" id="wssh-ws-empty">
                        <i class="fa fa-terminal" style="font-size:32px;color:#364154;margin-bottom:10px"></i>
                        <h4 style="color:#e2e8f0;margin:0 0 6px">Network SSH Workspace</h4>
                        <p style="font-size:12px;margin:0">Click any device in the <strong>Device Explorer</strong> sidebar to open a terminal tab, or select a saved workspace above.</p>
                    </div>
                </div>

                {{-- Footer Status Bar + Broadcast Toggle --}}
                <div class="wssh-ws-footer">
                    <div style="display:flex;flex-wrap:wrap;align-items:center;gap:10px">
                        @if(!empty($canBroadcast))
                            <label class="wssh-ws-bcast-toggle" id="wssh-ws-broadcast-label" title="Send keystrokes to all visible connected terminals">
                                <input type="checkbox" id="wssh-ws-broadcast" style="margin:0" aria-label="Type in all visible terminals">
                                <span>Type in all visible terminals</span>
                            </label>
                        @else
                            <input type="checkbox" id="wssh-ws-broadcast" hidden disabled>
                        @endif
                        <span id="wssh-ws-footer-summary">0 active sessions · Broadcast off</span>
                    </div>
                    <span>Drag tabs to reorder · <code>Ctrl+F</code> find · <code>Ctrl+K</code> quick open · Max {{ $maxTabs }} tabs</span>
                </div>
            </section>
        </div>
    </div>

    {{-- Side-by-Side Output Diff Modal --}}
    <div class="wssh-ws-modal-bg" id="wssh-ws-diff-modal" hidden>
        <div class="wssh-ws-modal">
            <div class="wssh-ws-topbar">
                <div class="wssh-ws-topbar-group">
                    <strong style="font-size:13px"><i class="fa fa-columns" style="color:#58a6ff"></i> Historical &amp; Live Comparison</strong>
                    <select id="wssh-ws-diff-left" class="wssh-ws-select" style="max-width:230px"></select>
                    <span style="color:#8b9bb4">vs</span>
                    <select id="wssh-ws-diff-right" class="wssh-ws-select" style="max-width:230px"></select>
                    <label style="display:inline-flex;align-items:center;gap:4px;font-size:11px;color:#cbd5e1;margin:0;cursor:pointer">
                        <input type="checkbox" id="wssh-ws-diff-norm" checked style="margin:0"> Normalize timestamps &amp; counters
                    </label>
                    <span id="wssh-ws-diff-stats" style="font-size:11px;color:#8b9bb4"></span>
                </div>
                <div class="wssh-ws-topbar-group">
                    <button type="button" class="wssh-ws-btn" id="wssh-ws-diff-export" title="Download side-by-side diff report (.txt)"><i class="fa fa-download"></i> Export diff</button>
                    <button type="button" class="wssh-ws-btn is-danger" id="wssh-ws-diff-del-left" title="Delete left saved snapshot" hidden><i class="fa fa-trash"></i></button>
                    <button type="button" class="wssh-ws-btn" id="wssh-ws-diff-close">×</button>
                </div>
            </div>
            <div class="wssh-ws-diff-grid">
                <div class="wssh-ws-diff-col" id="wssh-ws-diff-col-a"></div>
                <div class="wssh-ws-diff-col" id="wssh-ws-diff-col-b"></div>
            </div>
        </div>
    </div>

    {{-- Accessible Share Session Modal (explicit Read-Only / Read-Write / Cancel buttons) --}}
    <div class="wssh-ws-modal-bg" id="wssh-ws-share-modal" role="dialog" aria-modal="true" aria-labelledby="wssh-ws-share-title" hidden>
        <div class="wssh-ws-share-card">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px">
                <strong id="wssh-ws-share-title" style="font-size:14px"><i class="fa fa-share-alt" style="color:#58a6ff"></i> Share Active SSH Session</strong>
                <button type="button" class="wssh-ws-btn" id="wssh-ws-share-close" aria-label="Close share dialog">×</button>
            </div>
            <p style="font-size:12px;color:#94a3b8;margin:0 0 10px">
                Generate a temporary 30-minute invite link for <strong id="wssh-ws-share-host" style="color:#e2e8f0"></strong>.
                Colleagues must be signed in to LibreNMS with access to this device, and you must approve each join request live.
            </p>
            <div class="wssh-ws-share-result" id="wssh-ws-share-result" hidden>
                <div id="wssh-ws-share-status" style="font-size:11px;color:#cbd5e1"></div>
                <div class="wssh-ws-share-url-row">
                    <input type="text" id="wssh-ws-share-url" class="wssh-ws-input" readonly aria-label="Generated share invite URL">
                    <button type="button" class="wssh-ws-btn is-active" id="wssh-ws-share-copy" aria-label="Copy share invite URL">Copy</button>
                </div>
            </div>
            <div class="wssh-ws-share-actions">
                <button type="button" class="wssh-ws-btn" id="wssh-ws-share-cancel">Cancel</button>
                <button type="button" class="wssh-ws-btn is-active" id="wssh-ws-share-ro"><i class="fa fa-eye"></i> Create Read-Only link</button>
                @if(!empty($allowShareRw))
                    <button type="button" class="wssh-ws-btn is-danger" id="wssh-ws-share-rw"><i class="fa fa-pencil"></i> Create Read-Write link</button>
                @endif
            </div>
        </div>
    </div>

    {{-- Quick open (Ctrl+K) dialog (4.3) --}}
    <div class="wssh-qo-bg" id="wssh-ws-qo-bg" role="dialog" aria-modal="true" aria-label="Quick open" hidden>
        <div class="wssh-qo-dialog">
            <div class="wssh-qo-head">
                <i class="fa fa-search" style="color:var(--wssh-muted)" aria-hidden="true"></i>
                <input id="wssh-ws-qo-input" type="text" class="wssh-qo-input" placeholder="Switch terminal, open workspace, run action, or search devices…" autocomplete="off" aria-label="Quick open search">
                <button type="button" class="wssh-qo-kbd" id="wssh-ws-qo-close" style="cursor:pointer" aria-label="Close quick open">Esc</button>
            </div>
            <div class="wssh-qo-list" id="wssh-ws-qo-list" role="listbox"></div>
            <div class="wssh-qo-foot">
                <span><kbd class="wssh-qo-kbd">↑↓</kbd> move · <kbd class="wssh-qo-kbd">Enter</kbd> open · <kbd class="wssh-qo-kbd">Esc</kbd> close</span>
                <span>Ctrl+K works when a terminal does not have focus</span>
            </div>
        </div>
    </div>
</div>

<script src="{{ route('webssh.asset', ['file' => 'xterm.min.js', 'v' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion()]) }}"></script>
<script src="{{ route('webssh.asset', ['file' => 'xterm-addon-fit.min.js', 'v' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion()]) }}"></script>
<script src="{{ route('webssh.asset', ['file' => 'xterm-addon-search.min.js', 'v' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion()]) }}"></script>
<script src="{{ route('webssh.asset', ['file' => 'webssh-common.js', 'v' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion()]) }}"></script>
<script src="{{ route('webssh.asset', ['file' => 'webssh-core.js', 'v' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion()]) }}"></script>
<script src="{{ route('webssh.asset', ['file' => 'webssh-terminal.js', 'v' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion()]) }}"></script>
<script src="{{ route('webssh.asset', ['file' => 'webssh-workspace-ui.js', 'v' => \LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion()]) }}"></script>
<script>
(function () {
    'use strict';
    const root = document.querySelector('[data-webssh-workspace]');
    if (!root) return;

    const csrfToken = @json(csrf_token());
    const searchDevicesUrl = @json(route('webssh.devices.search'));
    const groupBaseUrl = @json(url('/plugin/webssh/workspace/group'));
    const favoriteBaseUrl = @json(url('/plugin/webssh/workspace/favorites'));
    const saveLayoutUrl = @json(route('webssh.workspace.save'));
    const deleteLayoutBaseUrl = @json(url('/plugin/webssh/workspace/layouts'));
    const shareBaseUrl = @json(url('/plugin/webssh/active-sessions'));
    const neighborsBaseUrl = @json(url('/plugin/webssh/workspace/device'));
    const deleteSnapshotBaseUrl = @json(url('/plugin/webssh/workspace/snapshots'));
    const proxyStatusUrl = @json(route('webssh.proxy_status'));
    const adhocTicketUrl = @json(route('webssh.workspace.adhoc_ticket'));
    const canAdhoc = @json(!empty($canAdhoc));
    const adhocPolicy = @json($adhocPolicy ?? []);
    const defaultWsPath = @json($wsPath);
    const maxTabs = @json($maxTabs);
    const isAdmin = @json($isAdmin);
    const serverSettings = @json($userSettings);
    const customThemeData = @json($customTheme);
    const playbooksCatalog = @json($playbooks);
    const osRegistry = @json($osRegistry);
    const canBroadcast = @json(!empty($canBroadcast));
    const allowShareRw = @json(!empty($allowShareRw));
    const initialDevice = @json($initialDevice);
    const initialPort = @json($initialPort);

    let favoritesList = @json($favorites);
    let favoriteIdSet = new Set(@json($favoriteIds));
    const recentsList = @json($recents);
    let savedWorkspaces = @json($workspaces);

    const WSSH = window.WebSshCommon;
    const WSUI = window.WebSshWorkspaceUi;
    const THEME_PALETTES = WSSH.THEME_PALETTES;
    const DANGER_RE = WSSH.DANGER_RE;
    const copyTextFallback = WSSH.copyText;
    const execCopy = WSSH.execCopy;
    const buildWsUrl = WSSH.buildWsUrl;

    let currentFontSize = Number(serverSettings.font_size || 13);
    const scrollbackLines = Number(serverSettings.scrollback || 20000);
    const copyOnSelect = Boolean(serverSettings.copy_on_select ?? true);
    const dangerGuard = Boolean(serverSettings.danger_guard ?? true);
    const bellMode = String(serverSettings.bell_mode || 'visual');
    let timestampLogs = false;
    const TAB_COLORS = ['', '#ef4444', '#f59e0b', '#22c55e', '#3b82f6', '#a855f7'];
    let cmdHistory = [];
    // Clear any legacy localStorage command history on page load and keep history in memory only.
    try { localStorage.removeItem('webssh_cmd_history'); } catch {}
    function recordCommandHistory(cmd) {
        const clean = String(cmd || '').trim();
        if (!clean || clean.length < 2 || clean.length > 300) return;
        if (/(password|secret|passphrase|token)/i.test(clean)) return;
        cmdHistory = [clean, ...cmdHistory.filter(c => c !== clean)].slice(0, 150);
    }
    const playBellChime = () => window.WebSshTerminal.playBellChime();
    const confirmSafePaste = (text, s) => window.WebSshTerminal.confirmSafePaste(text, dangerGuard, s);
    const themeKey = String(serverSettings.theme || 'iterm2-dark');
    const activeTheme = (themeKey === 'custom' && customThemeData) ? customThemeData : (THEME_PALETTES[themeKey] || THEME_PALETTES['iterm2-dark']);

    const shellEl = document.getElementById('wssh-ws-shell');
    const sidebarEl = document.getElementById('wssh-ws-sidebar');
    const tabsEl = document.getElementById('wssh-ws-tabs');
    const viewportEl = document.getElementById('wssh-ws-viewport');
    const emptyEl = document.getElementById('wssh-ws-empty');
    const connectForm = document.getElementById('wssh-ws-connect-form');
    const termBar = document.getElementById('wssh-ws-termbar');
    const reconnectBar = document.getElementById('wssh-ws-reconnect-bar');
    const reconnectMsg = document.getElementById('wssh-ws-reconnect-msg');
    const hostkeyBar = document.getElementById('wssh-ws-hostkey-bar');
    const hostkeyMsg = document.getElementById('wssh-ws-hostkey-msg');
    const searchBar = document.getElementById('wssh-ws-searchbar');
    const sftpDrawer = document.getElementById('wssh-ws-sftp-drawer');
    const savedSelect = document.getElementById('wssh-ws-saved');
    const delLayoutBtn = document.getElementById('wssh-ws-del-layout');
    const broadcastCb = document.getElementById('wssh-ws-broadcast');
    const connectedBadge = document.getElementById('wssh-ws-connected-badge');
    const footerSummary = document.getElementById('wssh-ws-footer-summary');
    const toastEl = document.getElementById('wssh-ws-toast');

    let sessions = [];
    let activeId = null;
    let nextTabSeq = 1;
    let layoutMode = 'single'; // single | split | grid
    let splitColPct = 50;
    let splitRowPct = 50;
    let dragSrcId = null;
    let toastTimer = null;
    let snapshots = [];
    const neighborsCache = new Map();
    let lastNeighborsDevId = 0;

    let lastBroadcastTargetsSig = '';

    function connectedBroadcastTargets() {
        return WSUI.computeBroadcastTargets(visibleSessions());
    }

    function cancelBroadcastIfTargetsChanged(reason) {
        if (!broadcastCb || !broadcastCb.checked) return;
        const targets = connectedBroadcastTargets();
        const sig = targets.map(s => s.id).join(',');
        if (sig !== lastBroadcastTargetsSig) {
            broadcastCb.checked = false;
            lastBroadcastTargetsSig = '';
            showToast('Broadcast automatically paused: ' + (reason || 'connected target set changed'));
        }
    }

    function playbookProfile(os) {
        const k = String(os || '').toLowerCase().trim();
        if (!k) return 'generic';
        if (osRegistry && osRegistry[k]) return osRegistry[k];
        if (k.includes('aoscx') || k.includes('arubaos-cx')) return 'aoscx';
        if (k.includes('procurve') || k.includes('aruba')) return 'procurve';
        if (k === 'aos6' || k.startsWith('aos6')) return 'aos6';
        if (k.startsWith('aos7') || k.startsWith('aos8') || k.includes('alcatel') || k.includes('omniswitch')) return 'aos8';
        if (k.includes('nxos')) return 'nxos';
        if (k.includes('iosxr')) return 'iosxr';
        if (k.startsWith('ios')) return 'ios';
        if (k.includes('arista')) return 'eos';
        if (k.includes('junos')) return 'junos';
        if (k.includes('routeros') || k.includes('mikrotik')) return 'routeros';
        return 'generic';
    }

    function populatePlaybooksFor(os) {
        const sel = document.getElementById('wssh-ws-playbooks');
        if (!sel) return;
        const prof = playbookProfile(os);
        const list = (playbooksCatalog && playbooksCatalog[prof]) || (playbooksCatalog && playbooksCatalog.generic) || [];
        sel.innerHTML = '<option value="">Playbooks (' + prof.toUpperCase() + ')…</option>';
        list.forEach((pb) => {
            const opt = document.createElement('option');
            opt.value = JSON.stringify(pb.commands || []);
            opt.textContent = pb.label;
            sel.appendChild(opt);
        });
    }

    async function loadNeighborsFor(devId) {
        const sec = document.getElementById('wssh-ws-neighbors-section');
        const listEl = document.getElementById('wssh-ws-neighbors');
        const cntEl = document.getElementById('wssh-ws-nbr-count');
        if (!sec || !listEl) return;
        if (!devId) { sec.hidden = true; return; }
        if (devId === lastNeighborsDevId && neighborsCache.has(devId)) return;
        lastNeighborsDevId = devId;
        const render = (items) => {
            if (!items || items.length === 0) { sec.hidden = true; return; }
            sec.hidden = false;
            if (cntEl) cntEl.textContent = String(items.length);
            const active = getActive();
            const titleEl = document.getElementById('wssh-ws-nbr-title');
            if (titleEl && active) titleEl.textContent = 'Neighbors · ' + active.device.hostname;
            listEl.innerHTML = '';
            items.forEach((nbr) => {
                const row = renderDeviceRow(nbr);
                if (nbr.remote_port) {
                    const meta = row.querySelector('.wssh-ws-dev-meta');
                    if (meta) meta.textContent = (nbr.protocol || 'LLDP') + ' · ' + nbr.remote_port + (nbr.os ? ' · ' + nbr.os : '');
                }
                listEl.appendChild(row);
            });
        };
        if (neighborsCache.has(devId)) {
            render(neighborsCache.get(devId));
            return;
        }
        try {
            const resp = await fetch(neighborsBaseUrl + '/' + encodeURIComponent(devId) + '/neighbors', { headers: { 'Accept': 'application/json' } });
            if (!resp.ok) { sec.hidden = true; return; }
            const data = await resp.json();
            const items = Array.isArray(data.neighbors) ? data.neighbors : [];
            neighborsCache.set(devId, items);
            if (lastNeighborsDevId === devId) render(items);
        } catch (_) {
            sec.hidden = true;
        }
    }

    function showToast(msg) {
        if (!toastEl) return;
        toastEl.textContent = msg;
        toastEl.classList.add('is-visible');
        clearTimeout(toastTimer);
        toastTimer = setTimeout(() => toastEl.classList.remove('is-visible'), 2600);
    }

    const escapeHtml = WSSH.escHtml;

    function getActive() {
        return sessions.find(s => s.id === activeId) || null;
    }

    function updateStatusBadges() {
        const connCount = sessions.filter(s => s.state === 'connected').length;
        connectedBadge.textContent = connCount + ' connected · ' + sessions.length + '/' + maxTabs + ' tabs';
        connectedBadge.classList.toggle('is-idle', connCount === 0);
        footerSummary.textContent = connCount + ' active session' + (connCount === 1 ? '' : 's') +
            ' · ' + sessions.length + ' open tab' + (sessions.length === 1 ? '' : 's') +
            ' · Broadcast ' + (broadcastCb.checked ? 'ON' : 'off');
    }

    function renderDeviceRow(dev) {
        const isFav = favoriteIdSet.has(Number(dev.device_id));
        const row = document.createElement('div');
        row.className = 'wssh-ws-dev-item';
        row.title = (dev.hostname || '') + ' (' + (dev.host || '') + ')' + (dev.location ? ' · ' + dev.location : '');
        row.innerHTML =
            '<div class="wssh-ws-dev-main">' +
                '<span class="wssh-ws-status-dot' + (dev.status === false ? ' is-down' : '') + '"></span>' +
                '<div style="min-width:0;flex:1">' +
                    '<div class="wssh-ws-dev-name">' + escapeHtml(dev.hostname) + '</div>' +
                    '<div class="wssh-ws-dev-meta">' + escapeHtml([dev.os || 'unknown', dev.host || '', dev.location || ''].filter(Boolean).join(' · ')) + '</div>' +
                '</div>' +
            '</div>' +
            '<button type="button" class="wssh-ws-star' + (isFav ? ' is-fav' : '') + '" title="' + (isFav ? 'Remove from Favorites' : 'Pin to Favorites') + '" data-star-id="' + Number(dev.device_id) + '">' + (isFav ? '★' : '☆') + '</button>';

        row.addEventListener('click', (e) => {
            if (e.target.closest('[data-star-id]')) return;
            openDeviceTab(dev, true);
        });
        row.querySelector('[data-star-id]').addEventListener('click', (e) => {
            e.stopPropagation();
            toggleFavorite(dev);
        });
        return row;
    }

    function renderSidebarLists() {
        const favEl = document.getElementById('wssh-ws-favorites');
        const favCount = document.getElementById('wssh-ws-fav-count');
        favEl.innerHTML = '';
        if (favoritesList.length === 0) {
            favEl.innerHTML = '<div style="font-size:11px;color:#64748b;padding:4px 7px">Click ☆ on any device to pin it here.</div>';
        } else {
            favoritesList.forEach(d => favEl.appendChild(renderDeviceRow(d)));
        }
        if (favCount) favCount.textContent = String(favoritesList.length);

        const recEl = document.getElementById('wssh-ws-recents');
        recEl.innerHTML = '';
        if (recentsList.length === 0) {
            recEl.innerHTML = '<div style="font-size:11px;color:#64748b;padding:4px 7px">No recent SSH devices yet.</div>';
        } else {
            recentsList.forEach(d => recEl.appendChild(renderDeviceRow(d)));
        }

        // Refresh star state in any loaded group folders or search results
        root.querySelectorAll('[data-star-id]').forEach(btn => {
            const id = Number(btn.getAttribute('data-star-id'));
            const fav = favoriteIdSet.has(id);
            btn.classList.toggle('is-fav', fav);
            btn.textContent = fav ? '★' : '☆';
        });
    }

    async function toggleFavorite(dev) {
        try {
            const res = await fetch(favoriteBaseUrl + '/' + encodeURIComponent(dev.device_id), {
                method: 'POST',
                headers: { 'X-CSRF-TOKEN': csrfToken, 'Accept': 'application/json' },
            });
            const data = await res.json();
            if (!res.ok || !data.ok) return;
            if (data.favorited) {
                favoriteIdSet.add(Number(dev.device_id));
                favoritesList = [data.device || dev, ...favoritesList.filter(x => Number(x.device_id) !== Number(dev.device_id))];
                showToast('Pinned ' + dev.hostname);
            } else {
                favoriteIdSet.delete(Number(dev.device_id));
                favoritesList = favoritesList.filter(x => Number(x.device_id) !== Number(dev.device_id));
                showToast('Unpinned ' + dev.hostname);
            }
            renderSidebarLists();
        } catch (err) {
            showToast('Failed to update favorite');
        }
    }

    function renderSavedWorkspacesDropdown(selectedId) {
        const cur = selectedId !== undefined ? selectedId : savedSelect.value;
        savedSelect.innerHTML = '<option value="">Workspaces…</option>';
        savedWorkspaces.forEach(ws => {
            const opt = document.createElement('option');
            opt.value = ws.id;
            opt.textContent = ws.name + ' (' + (ws.devices ? ws.devices.length : ws.device_ids.length) + ' · ' + ws.layout + ')';
            if (ws.id === cur) opt.selected = true;
            savedSelect.appendChild(opt);
        });
        delLayoutBtn.disabled = !savedSelect.value;
    }

    function openDeviceTab(dev, focusIt) {
        const existing = dev.ad_hoc
            ? sessions.find(s => s.device.ad_hoc && s.device.host === dev.host && Number(s.device.port) === Number(dev.port))
            : sessions.find(s => !s.device.ad_hoc && Number(s.device.device_id) === Number(dev.device_id));
        if (existing) {
            if (focusIt) {
                activeId = existing.id;
                syncUi();
            }
            return existing;
        }
        if (sessions.length >= maxTabs) {
            showToast('Maximum of ' + maxTabs + ' open tabs reached (WEBSSH_WORKSPACE_MAX_TABS).');
            return null;
        }

        const id = 'tab-' + (nextTabSeq++);
        const paneEl = document.createElement('div');
        paneEl.className = 'wssh-ws-pane';
        paneEl.dataset.tabId = id;
        paneEl.innerHTML =
            '<div class="wssh-ws-pane-head" draggable="true" title="Drag pane header onto another pane to rearrange">' +
                '<span style="display:inline-flex;align-items:center;gap:6px"><i class="fa fa-th" style="color:#64748b;font-size:10px"></i><strong class="wssh-pane-title">' + escapeHtml(dev.hostname) + '</strong> <span style="color:#8b9bb4">· ' + escapeHtml(dev.os || dev.host) + '</span><span class="wssh-ws-pane-bcast">Receiving input</span></span>' +
                '<span style="display:inline-flex;gap:6px;align-items:center">' +
                    '<a href="' + escapeHtml(dev.ssh_url) + '" target="_blank" rel="noopener" class="wssh-ws-tab-act" title="Open in separate window"><i class="fa fa-external-link"></i></a>' +
                '</span>' +
            '</div>' +
            '<div class="wssh-ws-pane-term"></div>';

        const termContainer = paneEl.querySelector('.wssh-ws-pane-term');
        const term = new window.Terminal({
            cursorBlink: true,
            fontSize: currentFontSize,
            scrollback: scrollbackLines,
            theme: activeTheme,
            fontFamily: 'Menlo, Monaco, Consolas, "Liberation Mono", monospace',
        });
        const fitAddon = new window.FitAddon.FitAddon();
        const searchAddon = new window.SearchAddon.SearchAddon();
        term.loadAddon(fitAddon);
        term.loadAddon(searchAddon);

        const session = {
            id,
            device: Object.assign({}, dev),
            state: 'idle',
            ws: null,
            pingTimer: null,
            term,
            fitAddon,
            searchAddon,
            paneEl,
            termContainer,
            opened: false,
            connectedAt: null,
            hostKeyFp: '',
            jumpLabel: '',
            watchers: [],
            collaborators: [],
            pendingCollabReq: null,
            sessionId: '',
            transcript: '',
            timestampedLines: [],
            customLabel: '',
            tabColor: '',
            bellActive: false,
            rttMs: null,
            lastPingAt: 0,
            bookmarks: [],
            cmdBuf: '',
            lastReason: '',
            lastError: '',
            diagSteps: [],
            diagHint: '',
            diagOpen: false,
            pendingHostKey: null,
            lastConnectPayload: null,
            sftpPath: '.',
            sftpPendingUpload: null,
        };

        paneEl.addEventListener('mousedown', () => {
            if (activeId !== session.id) {
                activeId = session.id;
                syncUi();
            }
        });

        // Drag-and-drop pane rearrangement (Split & 2x2 Grid — swap/move without detaching xterm DOM)
        const paneHead = paneEl.querySelector('.wssh-ws-pane-head');
        paneHead.addEventListener('dragstart', (e) => {
            dragSrcId = session.id;
            e.dataTransfer.effectAllowed = 'move';
            e.dataTransfer.setData('text/plain', session.id);
            if (typeof e.dataTransfer.setDragImage === 'function') {
                e.dataTransfer.setDragImage(paneEl, 24, 16);
            }
            paneEl.classList.add('is-dragging');
        });
        paneHead.addEventListener('dragend', () => {
            dragSrcId = null;
            paneEl.classList.remove('is-dragging');
            viewportEl.querySelectorAll('.is-drop-target').forEach(el => el.classList.remove('is-drop-target'));
        });
        paneEl.addEventListener('dragover', (e) => {
            if (!dragSrcId || dragSrcId === session.id) return;
            e.preventDefault();
            e.dataTransfer.dropEffect = 'move';
            paneEl.classList.add('is-drop-target');
        });
        paneEl.addEventListener('dragleave', (e) => {
            if (!paneEl.contains(e.relatedTarget)) paneEl.classList.remove('is-drop-target');
        });
        paneEl.addEventListener('drop', (e) => {
            e.preventDefault();
            paneEl.classList.remove('is-drop-target');
            if (!dragSrcId || dragSrcId === session.id) return;
            const fromIdx = sessions.findIndex(x => x.id === dragSrcId);
            const toIdx = sessions.findIndex(x => x.id === session.id);
            if (fromIdx === -1 || toIdx === -1) return;
            const tmp = sessions[fromIdx];
            sessions[fromIdx] = sessions[toIdx];
            sessions[toIdx] = tmp;
            dragSrcId = null;
            syncUi();
        });

        term.attachCustomKeyEventHandler((e) => {
            if (e.type !== 'keydown') return true;
            if (WSUI.isAnyOverlayOpen()) return false;
            const mod = e.ctrlKey || e.metaKey;
            const key = String(e.key || '').toLowerCase();
            if (mod && !e.shiftKey && !e.altKey && key === 'f') return false;
            if (mod && e.shiftKey && !e.altKey && key === 'h') return false;
            return true;
        });

        term.onData((data) => {
            // Always send automatic terminal replies (e.g. RouterOS ESC[6n -> ESC[row;colR)
            // ONLY to the queried terminal, never to broadcast targets and never blocked by menus.
            if (WSUI.isAutoTerminalReply(data)) {
                if (session.state === 'connected' && session.ws && session.ws.readyState === WebSocket.OPEN) {
                    session.ws.send(JSON.stringify({ type: 'input', data }));
                }
                return;
            }
            if (WSUI.isAnyOverlayOpen()) {
                return;
            }
            window.WebSshTerminal.handleTerminalData(data, {
                session,
                bufKey: 'cmdBuf',
                dangerGuard,
                isSecretPrompt: () => (broadcastCb.checked
                    ? connectedBroadcastTargets().some((t) => window.WebSshTerminal.atSecretPrompt(t))
                    : window.WebSshTerminal.atSecretPrompt(session)),
                targetLabel: () => (broadcastCb.checked
                    ? (connectedBroadcastTargets().length + ' visible device(s)')
                    : (session.customLabel || session.device.hostname)),
                onCommand: (typed) => recordCommandHistory(typed),
                sendData: (payload) => {
                    if (broadcastCb.checked) {
                        connectedBroadcastTargets().forEach((s) => {
                            s.ws.send(JSON.stringify({ type: 'input', data: payload }));
                            window.WebSshTerminal.trackInput(s, payload);
                        });
                    } else if (session.state === 'connected' && session.ws && session.ws.readyState === WebSocket.OPEN) {
                        session.ws.send(JSON.stringify({ type: 'input', data: payload }));
                        window.WebSshTerminal.trackInput(session, payload);
                    }
                },
            });
        });

        term.onBell(() => {
            if (bellMode === 'off') return;
            if (session.id !== activeId) {
                session.bellActive = true;
                renderTabs();
            }
            if (bellMode === 'sound') playBellChime();
        });

        term.onSelectionChange(() => {
            if (!copyOnSelect) return;
            const sel = term.getSelection();
            if (sel) copyTextFallback(sel);
        });

        sessions.push(session);
        viewportEl.appendChild(paneEl);
        if (focusIt || !activeId) {
            activeId = session.id;
        }
        syncUi();
        return session;
    }

    function disconnectSession(s) {
        if (!s) return;
        clearInterval(s.pingTimer);
        s.pingTimer = null;
        if (s.ws) {
            try { s.ws.close(1000, 'user_disconnect'); } catch (_) {}
            s.ws = null;
        }
        if (s.state === 'connected' || s.state === 'connecting') {
            s.state = 'idle';
            s.connectedAt = null;
            s.watchers = [];
            s.term.writeln('\r\n\x1b[33m[Disconnected]\x1b[0m');
        }
    }

    function closeSession(id) {
        const idx = sessions.findIndex(s => s.id === id);
        if (idx === -1) return;
        const s = sessions[idx];
        disconnectSession(s);
        try { s.term.dispose(); } catch (_) {}
        s.paneEl.remove();
        sessions.splice(idx, 1);
        if (activeId === id) {
            activeId = sessions[Math.max(0, idx - 1)]?.id || sessions[0]?.id || null;
        }
        syncUi();
    }

    function visibleSessions() {
        if (sessions.length === 0) return [];
        const active = getActive() || sessions[0];
        if (layoutMode === 'single') return [active];
        const cap = layoutMode === 'split' ? 2 : 4;
        const list = sessions.slice(0, cap);
        if (!list.includes(active)) {
            list[list.length - 1] = active;
        }
        return list;
    }

    function renderTabs() {
        tabsEl.innerHTML = '';
        sessions.forEach(s => {
            const tab = document.createElement('div');
            tab.className = 'wssh-ws-tab' + (s.id === activeId ? ' is-active' : '') + (s.bellActive ? ' is-bell' : '');
            tab.dataset.state = s.state;
            tab.dataset.tabId = s.id;
            if (s.tabColor) tab.style.borderTop = '2px solid ' + s.tabColor;
            tab.setAttribute('draggable', 'true');
            tab.setAttribute('role', 'tab');
            tab.title = 'Double-click to rename or recolor tab';
            tab.innerHTML =
                '<span class="wssh-dot"></span>' +
                '<span>' + escapeHtml(s.customLabel || s.device.hostname) + '</span>' +
                '<a href="' + escapeHtml(s.device.ssh_url) + '" target="_blank" rel="noopener" class="wssh-ws-tab-act" title="Open in separate browser window"><i class="fa fa-external-link"></i></a>' +
                '<button type="button" class="wssh-ws-tab-act" data-close-tab="' + s.id + '" title="Close tab">×</button>';

            tab.addEventListener('click', (e) => {
                if (e.target.closest('a') || e.target.closest('[data-close-tab]')) return;
                activeId = s.id;
                s.bellActive = false;
                syncUi();
            });
            tab.addEventListener('dblclick', (e) => {
                if (e.target.closest('a') || e.target.closest('[data-close-tab]')) return;
                const nextName = window.prompt('Custom tab name (leave blank for hostname):', s.customLabel || s.device.hostname);
                if (nextName !== null) {
                    s.customLabel = nextName.trim() === s.device.hostname ? '' : nextName.trim().slice(0, 40);
                }
                const nextIdx = (TAB_COLORS.indexOf(s.tabColor) + 1) % TAB_COLORS.length;
                s.tabColor = TAB_COLORS[nextIdx];
                renderTabs();
            });
            tab.querySelector('[data-close-tab]').addEventListener('click', (e) => {
                e.stopPropagation();
                closeSession(s.id);
            });

            // Drag-and-drop tab reordering
            tab.addEventListener('dragstart', (e) => {
                dragSrcId = s.id;
                e.dataTransfer.effectAllowed = 'move';
                e.dataTransfer.setData('text/plain', s.id);
            });
            tab.addEventListener('dragover', (e) => {
                e.preventDefault();
                e.dataTransfer.dropEffect = 'move';
                if (dragSrcId && dragSrcId !== s.id) tab.classList.add('is-drag-over');
            });
            tab.addEventListener('dragleave', () => tab.classList.remove('is-drag-over'));
            tab.addEventListener('drop', (e) => {
                e.preventDefault();
                tab.classList.remove('is-drag-over');
                if (!dragSrcId || dragSrcId === s.id) return;
                const fromIdx = sessions.findIndex(x => x.id === dragSrcId);
                const toIdx = sessions.findIndex(x => x.id === s.id);
                if (fromIdx === -1 || toIdx === -1) return;
                const [moved] = sessions.splice(fromIdx, 1);
                sessions.splice(toIdx, 0, moved);
                dragSrcId = null;
                syncUi();
            });
            tab.addEventListener('dragend', () => {
                dragSrcId = null;
                tabsEl.querySelectorAll('.is-drag-over').forEach(el => el.classList.remove('is-drag-over'));
            });

            tabsEl.appendChild(tab);
        });
    }

    function populateConnectFormFor(s) {
        document.getElementById('wssh-ws-user').value = s.device.username || '';
        document.getElementById('wssh-ws-port').value = s.device.port || 22;
        const legacyCb = document.getElementById('wssh-ws-legacy');
        if (legacyCb) legacyCb.checked = Boolean(s.device.legacy);
        const jumpSel = document.getElementById('wssh-ws-jump');
        if (jumpSel) {
            jumpSel.value = s.device.jump || '';
            syncJumpCredsVisibility();
        }
    }

    function syncUi() {
        renderTabs();
        updateStatusBadges();
        emptyEl.style.display = sessions.length === 0 ? '' : 'none';

        viewportEl.classList.remove('layout-split', 'layout-grid');
        const resX = document.getElementById('wssh-ws-resizer-x');
        const resY = document.getElementById('wssh-ws-resizer-y');
        if (layoutMode === 'split') {
            viewportEl.classList.add('layout-split');
            viewportEl.style.gridTemplateColumns = 'calc(' + splitColPct + '% - 3px) 1fr';
            viewportEl.style.gridTemplateRows = '';
            if (resX) { resX.hidden = sessions.length < 2; resX.style.left = 'calc(' + splitColPct + '% - 4px)'; }
            if (resY) resY.hidden = true;
        } else if (layoutMode === 'grid') {
            viewportEl.classList.add('layout-grid');
            viewportEl.style.gridTemplateColumns = 'calc(' + splitColPct + '% - 3px) 1fr';
            viewportEl.style.gridTemplateRows = 'calc(' + splitRowPct + '% - 3px) 1fr';
            if (resX) { resX.hidden = sessions.length < 2; resX.style.left = 'calc(' + splitColPct + '% - 4px)'; }
            if (resY) { resY.hidden = sessions.length < 3; resY.style.top = 'calc(' + splitRowPct + '% - 4px)'; }
        } else {
            viewportEl.style.gridTemplateColumns = '';
            viewportEl.style.gridTemplateRows = '';
            if (resX) resX.hidden = true;
            if (resY) resY.hidden = true;
        }

        const vis = visibleSessions();
        const active = getActive();

        cancelBroadcastIfTargetsChanged('visible target set changed');
        const bcastOn = Boolean(canBroadcast && broadcastCb && broadcastCb.checked);
        const bcastLabel = document.getElementById('wssh-ws-broadcast-label');
        if (bcastLabel) bcastLabel.classList.toggle('is-on', bcastOn);
        const bcastTargets = bcastOn ? connectedBroadcastTargets() : [];
        const bcastTargetIds = new Set(bcastTargets.map((t) => t.id));
        const bcastBanner = document.getElementById('wssh-ws-broadcast-banner');
        const bcastMsg = document.getElementById('wssh-ws-broadcast-msg');
        if (bcastBanner && bcastMsg) {
            if (bcastOn && bcastTargets.length > 0) {
                const names = bcastTargets.map(x => x.customLabel || x.device.hostname).join(', ');
                bcastMsg.textContent = '';
                const strong = document.createElement('strong');
                strong.textContent = '⚠ BROADCAST ACTIVE (' + bcastTargets.length + ' visible device' + (bcastTargets.length === 1 ? '' : 's') + '): ';
                bcastMsg.appendChild(strong);
                bcastMsg.appendChild(document.createTextNode(names));
                bcastBanner.hidden = false;
            } else {
                bcastBanner.hidden = true;
            }
        }

        sessions.forEach(s => {
            const visIdx = vis.indexOf(s);
            const isVis = visIdx !== -1;
            s.paneEl.style.display = isVis ? '' : 'none';
            s.paneEl.style.order = isVis ? String(visIdx) : '';
            s.paneEl.classList.toggle('is-focused', active && s.id === active.id);
            s.paneEl.classList.toggle('is-broadcast-target', bcastOn && bcastTargetIds.has(s.id));
            const titleEl = s.paneEl.querySelector('.wssh-pane-title');
            if (titleEl) titleEl.textContent = s.customLabel || s.device.hostname;
            if (isVis && !s.opened) {
                s.term.open(s.termContainer);
                s.opened = true;
                s.term.writeln('\x1b[90mReady to connect to ' + s.device.hostname + ' (' + s.device.host + ':' + s.device.port + ')\x1b[0m');
            }
        });

        if (!active) {
            const cb = document.getElementById('wssh-ws-context-banner');
            if (cb) { cb.style.display = 'none'; cb.innerHTML = ''; }
            connectForm.hidden = true;
            termBar.hidden = true;
            reconnectBar.hidden = true;
            hostkeyBar.hidden = true;
            sftpDrawer.hidden = true;
            searchBar.hidden = true;
            return;
        }

        const anyVisDisconnected = vis.some(s => s.state !== 'connected' && s.state !== 'connecting');
        const activeDisconnected = active.state !== 'connected' && active.state !== 'connecting';
        const showConnect = (layoutMode === 'single') ? activeDisconnected : anyVisDisconnected;
        connectForm.hidden = !showConnect;
        const connectBtn = document.getElementById('wssh-ws-connect-btn');
        if (showConnect) {
            populateConnectFormFor(active);
            const ctxBanner = document.getElementById('wssh-ws-context-banner');
            if (ctxBanner) {
                const ctx = active.device && active.device.context ? active.device.context : null;
                const notes = ctx && ctx.notes ? String(ctx.notes).trim() : '';
                const alertCount = ctx ? Number(ctx.open_alerts || 0) : 0;
                const sev = ctx && ctx.highest_severity ? String(ctx.highest_severity) : 'ok';
                const reqAck = Boolean(ctx && ctx.notes_required && notes);
                if (activeDisconnected && (notes || alertCount > 0)) {
                    const isCrit = sev === 'critical';
                    ctxBanner.style.borderColor = isCrit ? '#dc2626' : '#d97706';
                    ctxBanner.style.background = isCrit ? '#3b1014' : '#352408';
                    ctxBanner.style.color = isCrit ? '#fecaca' : '#fde68a';
                    const alertBadge = alertCount > 0
                        ? '<a href="' + escapeHtml(ctx.alerts_url || '#') + '" target="_blank" rel="noopener" style="padding:1px 7px;border-radius:3px;font-size:11px;font-weight:600;color:#fff;text-decoration:none;background:' + (isCrit ? '#dc2626' : '#d97706') + '">' + alertCount + ' open alert' + (alertCount === 1 ? '' : 's') + ' (' + escapeHtml(sev) + ')</a>'
                        : '';
                    const ackKey = 'ack-' + (active.device.device_id || active.id);
                    const ackChecked = Boolean(active._notesAcked);
                    const notesHtml = notes
                        ? '<div style="margin-top:4px;white-space:pre-wrap;word-break:break-word">' + escapeHtml(notes) + '</div>'
                            + (reqAck ? '<label style="display:inline-flex;align-items:center;gap:6px;margin-top:6px;font-weight:600;cursor:pointer"><input type="checkbox" id="wssh-ws-notes-ack" data-ack-key="' + escapeHtml(ackKey) + '"' + (ackChecked ? ' checked' : '') + '> I have read the device notes and want to connect</label>' : '')
                        : '';
                    ctxBanner.innerHTML = '<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:6px"><strong><i class="fa fa-exclamation-triangle"></i> Pre-connection notices — ' + escapeHtml(active.device.hostname || '') + '</strong>' + alertBadge + '</div>' + notesHtml;
                    ctxBanner.style.display = 'block';
                    const ackCb = document.getElementById('wssh-ws-notes-ack');
                    if (ackCb) {
                        ackCb.addEventListener('change', () => { active._notesAcked = ackCb.checked; });
                    }
                } else {
                    ctxBanner.style.display = 'none';
                    ctxBanner.innerHTML = '';
                }
            }
            if (connectBtn) {
                connectBtn.disabled = !activeDisconnected;
                connectBtn.innerHTML = activeDisconnected
                    ? '<i class="fa fa-plug"></i> Connect ' + escapeHtml(active.customLabel || active.device.hostname)
                    : '<i class="fa fa-check"></i> Connected';
            }
        } else {
            const cb = document.getElementById('wssh-ws-context-banner');
            if (cb) { cb.style.display = 'none'; cb.innerHTML = ''; }
        }

        termBar.hidden = false;
        document.getElementById('wssh-ws-active-host').textContent = active.device.hostname;
        const metaHost = active.device.host && active.device.host !== active.device.hostname ? active.device.host + ':' + active.device.port : '';
        document.getElementById('wssh-ws-active-meta').textContent = [metaHost, active.device.os].filter(Boolean).join(' · ');
        const jb = document.getElementById('wssh-ws-jump-badge');
        if (active.jumpLabel) { jb.textContent = '⇄ via ' + active.jumpLabel; jb.title = 'Jump host: ' + active.jumpLabel; jb.style.display = ''; } else { jb.style.display = 'none'; }
        const fb = document.getElementById('wssh-ws-fp-badge');
        if (active.hostKeyFp || active.hostKeyError) {
            const badge = window.WebSshTerminal.formatHostKeyBadge(active.hostKeyStatus || 'verified', active.hostKeyFp, active.hostKeyError);
            fb.textContent = badge.text;
            fb.title = badge.title;
            fb.className = badge.cls;
            fb.style.display = '';
        } else {
            fb.style.display = 'none';
        }
        const rb = document.getElementById('wssh-ws-rtt-badge');
        if (rb) {
            if (active.state === 'connected' && active.rttMs !== null) {
                rb.textContent = active.rttMs + ' ms';
                rb.className = 'wssh-ws-rtt' + (active.rttMs >= 150 ? ' is-slow' : (active.rttMs >= 60 ? ' is-warn' : ''));
                rb.style.display = '';
            } else {
                rb.style.display = 'none';
            }
        }
        const bmSel = document.getElementById('wssh-ws-bookmarks');
        const bmWrap = document.getElementById('wssh-ws-bookmarks-wrap');
        if (bmSel) {
            if (active.bookmarks.length > 0) {
                bmSel.style.display = '';
                if (bmWrap) bmWrap.style.display = '';
                bmSel.innerHTML = '<option value="">Bookmarks (' + active.bookmarks.length + ')…</option>' +
                    active.bookmarks.map((b, i) => '<option value="' + i + '">' + escapeHtml(b.label) + '</option>').join('');
            } else {
                bmSel.style.display = 'none';
                if (bmWrap) bmWrap.style.display = 'none';
            }
        }
        const openDevLink = document.getElementById('wssh-ws-open-device-link');
        if (openDevLink) {
            if (!active.device.ad_hoc && active.device.ssh_url) {
                openDevLink.href = String(active.device.ssh_url);
                openDevLink.hidden = false;
            } else {
                openDevLink.hidden = true;
            }
        }
        const wb = document.getElementById('wssh-ws-watch-badge');
        if (active.watchers.length > 0) { wb.textContent = '👁 ' + active.watchers.join(', '); wb.style.display = ''; } else { wb.style.display = 'none'; }
        const cb = document.getElementById('wssh-ws-collab-badge');
        const revokeBtn = document.getElementById('wssh-ws-collab-revoke');
        if (cb && revokeBtn) {
            if (active.collaborators.length > 0) {
                cb.textContent = '👥 ' + active.collaborators.map(c => c.user + ' (' + c.access.toUpperCase() + ')').join(', ');
                cb.style.display = '';
                revokeBtn.style.display = '';
            } else {
                cb.style.display = 'none';
                revokeBtn.style.display = 'none';
            }
        }
        const reqBar = document.getElementById('wssh-ws-collab-req-bar');
        if (reqBar) {
            if (active.pendingCollabReq) {
                document.getElementById('wssh-ws-collab-req-msg').textContent =
                    active.pendingCollabReq.user + ' requests to join this session (' +
                    (active.pendingCollabReq.access === 'rw' ? 'Read-Write' : 'Read-Only') + ').';
                reqBar.hidden = false;
            } else {
                reqBar.hidden = true;
            }
        }
        document.getElementById('wssh-ws-disconnect-btn').disabled = active.state !== 'connected' && active.state !== 'connecting';
        document.getElementById('wssh-ws-sftp-btn').disabled = active.state !== 'connected';
        const shareBtn = document.getElementById('wssh-ws-share-btn');
        if (shareBtn) shareBtn.disabled = active.state !== 'connected' || !active.sessionId;
        populatePlaybooksFor(active.device.os);
        loadNeighborsFor(Number(active.device.device_id));

        if (active.lastError && active.state === 'error') {
            reconnectMsg.textContent = active.lastError;
            reconnectBar.hidden = false;
        } else {
            reconnectBar.hidden = true;
        }

        const diagCard = document.getElementById('wssh-ws-diag-card');
        if (diagCard) {
            diagCard.hidden = !active.diagOpen || active.diagSteps.length === 0;
            if (!diagCard.hidden) {
                document.getElementById('wssh-ws-diag-host').textContent = active.device.hostname + ' (' + active.device.host + ':' + active.device.port + ')';
                document.getElementById('wssh-ws-diag-steps').innerHTML = active.diagSteps.map(st =>
                    '<div class="wssh-ws-diag-step">' +
                        '<span class="wssh-ws-diag-icon ' + (st.status === 'error' ? 'is-error' : 'is-ok') + '">' + (st.status === 'error' ? '✗' : '✓') + '</span>' +
                        '<div><strong>' + escapeHtml(st.label) + '</strong> <span style="color:#8b9bb4">(' + Number(st.ms || 0) + ' ms)</span>' +
                        (st.detail ? '<div style="color:#94a3b8;font-size:11px">' + escapeHtml(st.detail) + '</div>' : '') + '</div>' +
                    '</div>'
                ).join('');
                const hintEl = document.getElementById('wssh-ws-diag-hint');
                if (active.diagHint) {
                    hintEl.innerHTML = '<strong>Possible cause:</strong> ' + escapeHtml(active.diagHint);
                    hintEl.hidden = false;
                } else {
                    hintEl.hidden = true;
                }
            }
        }

        if (active.pendingHostKey) {
            hostkeyMsg.textContent = 'Host key mismatch for ' + active.device.host + ' — expected ' + active.pendingHostKey.expected + ', got ' + active.pendingHostKey.actual;
            hostkeyBar.hidden = false;
        } else {
            hostkeyBar.hidden = true;
        }

        requestAnimationFrame(() => fitVisiblePanes());
    }

    function fitVisiblePanes() {
        visibleSessions().forEach(s => {
            if (!s.opened) return;
            try {
                s.fitAddon.fit();
                if (s.state === 'connected' && s.ws && s.ws.readyState === WebSocket.OPEN) {
                    s.ws.send(JSON.stringify({ type: 'resize', cols: s.term.cols, rows: s.term.rows }));
                }
            } catch (_) {}
        });
    }

    function syncAuthFields() {
        const mode = document.getElementById('wssh-ws-auth').value;
        document.getElementById('wssh-ws-pw-wrap').hidden = mode !== 'password';
        const skWrap = document.getElementById('wssh-ws-savedkey-wrap');
        if (skWrap) skWrap.hidden = mode !== 'saved_key';
        document.getElementById('wssh-ws-pem-wrap').hidden = mode !== 'key';
        // Always show optional passphrase for both pasted and saved keys so legacy-saved encrypted OpenSSH keys still work.
        const showPassphrase = mode === 'key' || mode === 'saved_key';
        const ppWrap = document.getElementById('wssh-ws-passphrase-wrap');
        const ppInput = document.getElementById('wssh-ws-passphrase');
        if (ppWrap) ppWrap.hidden = !showPassphrase;
        if (ppInput && mode === 'saved_key') {
            const sel = document.getElementById('wssh-ws-savedkey');
            const opt = sel && sel.options[sel.selectedIndex];
            ppInput.placeholder = (opt && opt.dataset.encrypted === '1') ? 'Passphrase required' : 'Optional';
        } else if (ppInput) {
            ppInput.placeholder = 'Optional';
        }
    }

    function syncJumpCredsVisibility() {
        const jumpSel = document.getElementById('wssh-ws-jump');
        const box = document.getElementById('wssh-ws-jump-creds');
        if (!jumpSel || !box) return;
        const val = jumpSel.value;
        box.hidden = !val;
        if (val) {
            const opt = jumpSel.options[jumpSel.selectedIndex];
            const ju = document.getElementById('wssh-ws-jump-user');
            if (ju && opt.dataset.user && !ju.value) ju.value = opt.dataset.user;
            const jk = document.getElementById('wssh-ws-jump-key');
            if (jk && opt.dataset.key) jk.value = opt.dataset.key;
        }
    }

    async function connectActive(trustNewHostKey) {
        const s = getActive();
        if (!s) return;
        const ctx = s.device && s.device.context ? s.device.context : null;
        if (ctx && ctx.notes_required && ctx.notes && !s._notesAcked) {
            const ackCb = document.getElementById('wssh-ws-notes-ack');
            if (!ackCb || !ackCb.checked) {
                showToast('Please acknowledge the device notes above before connecting.');
                ackCb?.focus();
                return;
            }
            s._notesAcked = true;
        }

        const authMode = document.getElementById('wssh-ws-auth').value;
        const sshUser = document.getElementById('wssh-ws-user').value.trim();
        const password = document.getElementById('wssh-ws-pass').value;
        const savedKeyId = authMode === 'saved_key' ? (document.getElementById('wssh-ws-savedkey')?.value || '') : '';
        const privateKey = authMode === 'key' ? document.getElementById('wssh-ws-pem').value : '';
        const passphrase = document.getElementById('wssh-ws-passphrase').value;
        const port = Number(document.getElementById('wssh-ws-port').value || s.device.port || 22);
        const jumpId = document.getElementById('wssh-ws-jump')?.value || '';
        const jumpUser = document.getElementById('wssh-ws-jump-user')?.value.trim() || sshUser;
        const jumpPassword = document.getElementById('wssh-ws-jump-pass')?.value || password;
        const savedJumpKeyId = document.getElementById('wssh-ws-jump-key')?.value || '';
        const reason = document.getElementById('wssh-ws-reason').value.trim();
        const legacy = Boolean(document.getElementById('wssh-ws-legacy')?.checked);

        if (!sshUser) {
            showToast('Enter an SSH username.');
            return;
        }

        disconnectSession(s);
        s.state = 'connecting';
        s.lastError = '';
        s.diagSteps = [];
        s.diagHint = '';
        s.diagOpen = false;
        s.pendingHostKey = null;
        s.device.username = sshUser;
        s.device.port = port;
        s.device.jump = jumpId;
        s.device.legacy = legacy;
        syncUi();
        s.term.writeln('\x1b[36mConnecting to ' + s.device.hostname + ' (' + s.device.host + ':' + port + ')…\x1b[0m');

        const authStartMs = Date.now();
        try {
            const wsBgCb = document.getElementById('wssh-ws-break-glass');
            const wsBgReasonEl = document.getElementById('wssh-ws-bg-reason');
            const wsApprovalBanner = document.getElementById('wssh-ws-approval-banner');
            const wsApprovalMsg = document.getElementById('wssh-ws-approval-msg');
            const wsReasonHint = document.getElementById('wssh-ws-reason-hint');
            const ackCb = document.getElementById('wssh-ws-notes-ack');
            const ticketBody = {
                port,
                legacy,
                ssh_user: sshUser,
                jump_id: jumpId,
                saved_key_id: savedKeyId,
                saved_jump_key_id: savedJumpKeyId,
                reason,
                notes_ack: Boolean(s._notesAcked || (ackCb && ackCb.checked)),
                approval_id: s.approvalId || '',
                break_glass: Boolean(wsBgCb && wsBgCb.checked),
                break_glass_reason: wsBgReasonEl ? wsBgReasonEl.value.trim() : '',
            };
            if (s.device.ad_hoc) {
                ticketBody.host = s.device.host;
            }
            const ticketRes = await fetch(s.device.ticket_url, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'X-CSRF-TOKEN': csrfToken, 'Accept': 'application/json' },
                body: JSON.stringify(ticketBody),
            });
            const tData = await ticketRes.json().catch(() => ({}));
            if (ticketRes.status === 202 && tData.approval_required) {
                s.approvalId = tData.approval_id || '';
                s.state = 'idle';
                if (wsApprovalMsg) wsApprovalMsg.textContent = tData.message || ('Second-person approval required (ID: ' + s.approvalId + ').');
                if (wsApprovalBanner) wsApprovalBanner.style.display = 'flex';
                s.term.writeln('\x1b[33m' + (tData.message || ('Approval required: ' + s.approvalId)) + '\x1b[0m');
                syncUi();
                return;
            }
            if (wsApprovalBanner) wsApprovalBanner.style.display = 'none';
            if (!ticketRes.ok || !tData.ticket) {
                if (tData.sensitive_device && wsReasonHint) {
                    wsReasonHint.textContent = 'Pattern: ' + (tData.reason_pattern || '^CHG-\\d+');
                    wsReasonHint.style.display = 'block';
                    const bgWrap = document.getElementById('wssh-ws-bg-wrap');
                    if (bgWrap && tData.can_break_glass) bgWrap.style.display = 'inline-flex';
                }
                s.diagSteps.push({ step: 'authz', label: 'LibreNMS authorization', status: 'error', ms: Date.now() - authStartMs, detail: tData.error || ('HTTP ' + ticketRes.status) });
                s.diagHint = 'Verify your LibreNMS role permissions and WEBSSH_SECRET configuration.';
                s.diagOpen = true;
                throw new Error(tData.error || ('Ticket request failed (HTTP ' + ticketRes.status + ')'));
            }
            s.approvalId = '';
            s.diagSteps.push({ step: 'authz', label: 'LibreNMS authorization', status: 'ok', ms: Date.now() - authStartMs, detail: 'Ticket minted' });

            const wsStartMs = Date.now();
            const wsUrl = buildWsUrl(tData.ws_path || defaultWsPath, tData.ticket);
            const ws = new WebSocket(wsUrl);
            s.ws = ws;
            s.jumpLabel = tData.jump ? (tData.jump.host + ':' + tData.jump.port) : '';

            let opened = false;
            ws.addEventListener('open', () => {
                opened = true;
                if (s.ws !== ws) return;
                s.diagSteps.push({ step: 'ws', label: 'WebSocket handshake', status: 'ok', ms: Date.now() - wsStartMs, detail: 'Connected to proxy' });
            });

            ws.addEventListener('message', (ev) => {
                if (s.ws !== ws) return;
                let msg;
                try { msg = JSON.parse(ev.data); } catch (_) { return; }
                if (msg.type === 'ready') {
                    s.fitAddon.fit();
                    const authMsg = {
                        type: 'auth',
                        username: sshUser,
                        cols: s.term.cols || 120,
                        rows: s.term.rows || 32,
                        trustNewHostKey: Boolean(trustNewHostKey),
                    };
                    if (authMode === 'password') authMsg.password = password;
                    if (authMode === 'key') { authMsg.privateKey = privateKey; if (passphrase) authMsg.passphrase = passphrase; }
                    if (authMode === 'saved_key') { authMsg.sealedKey = tData.sealed_key; if (passphrase) authMsg.passphrase = passphrase; }
                    if (tData.jump) {
                        const sameCreds = !savedJumpKeyId && jumpUser === sshUser && jumpPassword === password && authMode === 'password';
                        authMsg.jumpAuth = sameCreds
                            ? { sameAsTarget: true }
                            : {
                                sameAsTarget: false,
                                username: jumpUser,
                                password: savedJumpKeyId ? '' : jumpPassword,
                                sealedKey: tData.sealed_jump_key || '',
                            };
                    }
                    ws.send(JSON.stringify(authMsg));
                    clearWorkspaceSecrets();
                    s.pingTimer = setInterval(() => {
                        if (s.ws === ws && ws.readyState === WebSocket.OPEN) {
                            s.lastPingAt = performance.now();
                            ws.send(JSON.stringify({ type: 'ping' }));
                        }
                    }, 15000);
                } else if (msg.type === 'pong') {
                    if (s.lastPingAt > 0) {
                        s.rttMs = Math.max(1, Math.round(performance.now() - s.lastPingAt));
                        if (s.id === activeId) syncUi();
                    }
                } else if (msg.type === 'kbd_interactive' && Array.isArray(msg.prompts)) {
                    const timeoutSec = Math.max(1, Number(msg.timeout_s || 60));
                    const deadline = Date.now() + timeoutSec * 1000;
                    const header = [msg.name, msg.instructions].filter(Boolean).join('\n');
                    let cancelled = false;
                    const answers = msg.prompts.map((p) => {
                        if (cancelled) return '';
                        const rem = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
                        const label = (header ? header + '\n\n' : '') + (p.prompt || 'Authentication prompt:') + ' (' + rem + 's remaining)';
                        const ans = window.prompt(label, '');
                        if (ans === null) {
                            cancelled = true;
                            return '';
                        }
                        return ans;
                    });
                    if (cancelled) {
                        ws.send(JSON.stringify({ type: 'kbd_interactive_cancel' }));
                    } else {
                        ws.send(JSON.stringify({ type: 'kbd_interactive_response', responses: answers }));
                    }
                } else if (msg.type === 'output' && typeof msg.data === 'string') {
                    s.term.write(msg.data);
                    window.WebSshTerminal.trackOutput(s, msg.data, 'cmdBuf');
                    s.transcript += msg.data;
                    if (s.transcript.length > 500000) s.transcript = s.transcript.slice(-500000);
                    const nowStr = new Date().toTimeString().slice(0, 8);
                    const cleanChunk = msg.data.replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '').replace(/\r/g, '');
                    cleanChunk.split('\n').forEach((ln) => {
                        if (ln !== '') s.timestampedLines.push('[' + nowStr + '] ' + ln);
                    });
                    if (s.timestampedLines.length > 10000) s.timestampedLines = s.timestampedLines.slice(-10000);
                } else if (msg.type === 'connected') {
                    s.state = 'connected';
                    s.connectedAt = Date.now();
                    s.sessionId = msg.session_id || '';
                    window.WebSshTerminal.resetPromptState(s);
                    s.cmdBuf = '';
                    s.term.reset();
                    s.lastPingAt = performance.now();
                    if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'ping' }));
                    syncUi();
                    s.term.focus();
                } else if (msg.type === 'hostkey') {
                    s.hostKeyStatus = msg.status || 'verified';
                    if (msg.status === 'error' || msg.status === 'unknown' || msg.status === 'rejected') {
                        s.hostKeyFp = msg.fingerprint || '';
                        s.hostKeyError = msg.error || (msg.status === 'rejected'
                            ? 'SSH host key was rejected by an administrator. Approve or pre-seed it in Host Keys.'
                            : 'SSH host key verification failed.');
                        s.pendingHostKey = null;
                        s.term.writeln('\r\n\x1b[31m[' + (msg.status === 'rejected' ? 'Host key rejected: ' : 'Host key verification error: ') + s.hostKeyError + ']\x1b[0m');
                    } else if (msg.status === 'changed') {
                        s.hostKeyError = '';
                        s.pendingHostKey = { expected: msg.previousFingerprint || 'unknown', actual: msg.fingerprint || 'unknown' };
                        if (msg.fingerprint) s.hostKeyFp = msg.fingerprint;
                        s.term.writeln('\r\n\x1b[31m[Host key mismatch! Expected ' + s.pendingHostKey.expected + ', got ' + s.pendingHostKey.actual + ']\x1b[0m');
                    } else {
                        s.hostKeyError = '';
                        if (msg.fingerprint) s.hostKeyFp = msg.fingerprint;
                    }
                    if (s.id === activeId) syncUi();
                } else if (msg.type === 'watchers') {
                    s.watchers = Array.isArray(msg.users) ? msg.users : [];
                    if (s.id === activeId) syncUi();
                } else if (msg.type === 'collaborators') {
                    s.collaborators = Array.isArray(msg.list) ? msg.list : [];
                    if (s.id === activeId) syncUi();
                } else if (msg.type === 'collab_request') {
                    s.pendingCollabReq = { req_id: msg.req_id, user: msg.user || 'colleague', access: msg.access || 'ro' };
                    activeId = s.id;
                    syncUi();
                    showToast((msg.user || 'Someone') + ' wants to join ' + s.device.hostname);
                } else if (msg.type === 'sftp_list') {
                    if (s.id === activeId) renderSftpList(s, msg);
                } else if (msg.type === 'sftp_file') {
                    triggerSftpDownload(msg);
                } else if (msg.type === 'sftp_uploaded') {
                    document.getElementById('wssh-ws-sftp-status').textContent = 'Uploaded ' + (msg.path || 'file') + (msg.size ? ' (' + msg.size + ' B)' : '');
                    requestSftpList(s, s.sftpPath);
                } else if (msg.type === 'sftp_error') {
                    document.getElementById('wssh-ws-sftp-status').textContent = 'SFTP error: ' + (msg.message || 'failed');
                } else if (msg.type === 'diag') {
                    s.diagSteps.push({ step: msg.step, label: msg.label, status: msg.status, ms: msg.ms, detail: msg.detail });
                    if (msg.hint) s.diagHint = msg.hint;
                    if (msg.status === 'error') s.diagOpen = true;
                    if (s.id === activeId) syncUi();
                } else if (msg.type === 'error') {
                    s.state = 'error';
                    s.lastError = msg.message || 'SSH connection error.';
                    if (msg.hint) s.diagHint = msg.hint;
                    s.diagOpen = true;
                    s.term.writeln('\r\n\x1b[31m[Error: ' + s.lastError + ']\x1b[0m');
                    syncUi();
                } else if (msg.type === 'closed') {
                    clearInterval(s.pingTimer);
                    s.pingTimer = null;
                    if (s.state !== 'error') {
                        s.state = 'idle';
                        s.term.writeln('\r\n\x1b[33m[' + (msg.message || 'Session closed') + ']\x1b[0m');
                    }
                    s.connectedAt = null;
                    s.watchers = [];
                    syncUi();
                }
            });

            ws.addEventListener('close', () => {
                if (s.ws !== ws) return;
                clearInterval(s.pingTimer);
                s.pingTimer = null;
                s.ws = null;
                if (!opened) {
                    s.state = 'error';
                    s.lastError = 'Connection failed';
                    syncUi();
                    WSSH.explainConnectionFailure(proxyStatusUrl).then((message) => {
                        if (s.ws || s.state !== 'error') return;
                        s.lastError = message;
                        s.term.writeln('\r\n\x1b[31m[' + message + ']\x1b[0m');
                        syncUi();
                    });
                } else if (s.state === 'connected' || s.state === 'connecting') {
                    s.state = 'idle';
                    s.connectedAt = null;
                    s.watchers = [];
                    s.term.writeln('\r\n\x1b[33m[Connection closed]\x1b[0m');
                    syncUi();
                }
            });
        } catch (err) {
            clearWorkspaceSecrets();
            s.state = 'error';
            s.lastError = err.message || 'Failed to connect.';
            s.term.writeln('\r\n\x1b[31m[' + s.lastError + ']\x1b[0m');
            syncUi();
        }
    }

    function clearWorkspaceSecrets() {
        WSSH.clearInputs(['wssh-ws-pass', 'wssh-ws-pem', 'wssh-ws-passphrase', 'wssh-ws-jump-pass']);
    }

    // SFTP helpers
    function requestSftpList(s, path) {
        if (!s || s.state !== 'connected' || !s.ws) return;
        s.sftpPath = path || '.';
        document.getElementById('wssh-ws-sftp-path').value = s.sftpPath;
        document.getElementById('wssh-ws-sftp-status').textContent = 'Loading…';
        s.ws.send(JSON.stringify({ type: 'sftp_list', path: s.sftpPath }));
    }

    function renderSftpList(s, msg) {
        s.sftpPath = msg.path || s.sftpPath;
        document.getElementById('wssh-ws-sftp-path').value = s.sftpPath;
        document.getElementById('wssh-ws-sftp-status').textContent = (msg.entries || []).length + ' items';
        const tbody = document.getElementById('wssh-ws-sftp-tbody');
        tbody.innerHTML = '';
        (msg.entries || []).forEach(entry => {
            const tr = document.createElement('tr');
            const fullPath = (s.sftpPath === '/' ? '' : s.sftpPath.replace(/\/$/, '')) + '/' + entry.name;
            tr.innerHTML =
                '<td>' + (entry.isDir ? '<i class="fa fa-folder-o" style="color:#f59e0b"></i> <a data-sftp-dir="' + escapeHtml(fullPath) + '">' + escapeHtml(entry.name) + '</a>' : '<i class="fa fa-file-o"></i> ' + escapeHtml(entry.name)) + '</td>' +
                '<td>' + (entry.isDir ? '—' : escapeHtml(String(entry.size ?? ''))) + '</td>' +
                '<td>' + escapeHtml(entry.mtime ? new Date(entry.mtime * 1000).toLocaleString() : '—') + '</td>' +
                '<td>' + (entry.isDir ? '' : '<a data-sftp-dl="' + escapeHtml(fullPath) + '">Download</a>') + '</td>';
            tbody.appendChild(tr);
        });
        tbody.querySelectorAll('[data-sftp-dir]').forEach(a => a.addEventListener('click', () => requestSftpList(s, a.dataset.sftpDir)));
        tbody.querySelectorAll('[data-sftp-dl]').forEach(a => a.addEventListener('click', () => {
            document.getElementById('wssh-ws-sftp-status').textContent = 'Downloading…';
            s.ws.send(JSON.stringify({ type: 'sftp_download', path: a.dataset.sftpDl }));
        }));
    }

    function triggerSftpDownload(msg) {
        try {
            const fname = window.WebSshCore.saveSftpFile(msg, WSSH);
            document.getElementById('wssh-ws-sftp-status').textContent = 'Downloaded ' + fname;
        } catch (_) {}
    }

    // Event bindings
    document.getElementById('wssh-ws-toggle-sidebar').addEventListener('click', () => {
        sidebarEl.classList.toggle('is-collapsed');
        requestAnimationFrame(fitVisiblePanes);
    });

    document.getElementById('wssh-ws-adhoc-btn')?.addEventListener('click', () => {
        if (!canAdhoc) return;
        const targetRaw = window.prompt('Quick Connect target IP or hostname (allowed CIDRs: ' + (adhocPolicy.allowed_cidrs || 'none') + '):', '');
        if (!targetRaw || !targetRaw.trim()) return;
        const raw = targetRaw.trim();
        let host = raw;
        let port = 22;
        const colonIdx = raw.lastIndexOf(':');
        if (colonIdx > 0 && raw.indexOf(':') === colonIdx && /^\d+$/.test(raw.slice(colonIdx + 1))) {
            host = raw.slice(0, colonIdx).trim();
            port = Number(raw.slice(colonIdx + 1)) || 22;
        }
        openDeviceTab({
            device_id: 0,
            ad_hoc: true,
            hostname: host,
            host: host,
            port: port,
            legacy: false,
            os: 'ad-hoc',
            location: '',
            status: true,
            username: serverSettings.default_username || '',
            jump: '',
            ticket_url: adhocTicketUrl,
            ssh_url: '#',
        }, true);
        showToast('Opened ad-hoc tab for ' + host + ':' + port);
    });

    document.getElementById('wssh-ws-fp-badge')?.addEventListener('click', () => {
        const s = getActive();
        if (s && s.hostKeyFp) copyTextFallback(s.hostKeyFp).then((ok) => { if (ok) showToast('Fingerprint copied'); });
    });
    document.getElementById('wssh-ws-break-glass')?.addEventListener('change', (e) => {
        const bgR = document.getElementById('wssh-ws-bg-reason');
        if (bgR) bgR.style.display = e.target.checked ? '' : 'none';
    });
    document.getElementById('wssh-ws-approval-retry')?.addEventListener('click', () => {
        document.getElementById('wssh-ws-connect-form')?.dispatchEvent(new Event('submit', { cancelable: true }));
    });
    root.querySelectorAll('[data-ws-layout]').forEach(btn => {
        btn.addEventListener('click', () => {
            layoutMode = btn.dataset.wsLayout;
            root.querySelectorAll('[data-ws-layout]').forEach(b => b.classList.toggle('is-active', b === btn));
            syncUi();
        });
    });

    broadcastCb.addEventListener('change', () => {
        if (!canBroadcast) {
            broadcastCb.checked = false;
            return;
        }
        if (broadcastCb.checked) {
            const targets = connectedBroadcastTargets();
            if (targets.length < 2) {
                broadcastCb.checked = false;
                showToast('Connect at least 2 terminals before enabling Broadcast.');
                return;
            }
            lastBroadcastTargetsSig = targets.map(s => s.id).join(',');
            showToast('Broadcast ON (' + targets.length + ' devices)');
        } else {
            lastBroadcastTargetsSig = '';
            showToast('Broadcast OFF');
        }
        syncUi();
    });
    document.getElementById('wssh-ws-broadcast-stop')?.addEventListener('click', () => {
        broadcastCb.checked = false;
        lastBroadcastTargetsSig = '';
        syncUi();
        showToast('Broadcast OFF');
    });

    document.getElementById('wssh-ws-fullscreen').addEventListener('click', () => {
        shellEl.classList.toggle('is-fullscreen');
        requestAnimationFrame(fitVisiblePanes);
    });

    document.getElementById('wssh-ws-disconnect-all').addEventListener('click', () => {
        const count = sessions.filter(s => s.state === 'connected' || s.state === 'connecting').length;
        if (count === 0) return;
        if (!window.confirm('Disconnect all ' + count + ' session' + (count === 1 ? '' : 's') + '?')) return;
        sessions.forEach(disconnectSession);
        syncUi();
        showToast('Disconnected ' + count + ' session' + (count === 1 ? '' : 's'));
    });

    document.getElementById('wssh-ws-close-all').addEventListener('click', () => {
        if (sessions.length === 0) return;
        if (sessions.some(s => s.state === 'connected') && !window.confirm('Disconnect and close all ' + sessions.length + ' open terminal tabs?')) {
            return;
        }
        [...sessions].forEach(s => closeSession(s.id));
        showToast('Closed all tabs');
    });

    // Saved workspaces (restore WITHOUT auto-reconnecting)
    savedSelect.addEventListener('change', () => {
        const id = savedSelect.value;
        delLayoutBtn.disabled = !id;
        if (!id) return;
        const ws = savedWorkspaces.find(w => w.id === id);
        if (!ws) return;
        if (sessions.some(s => s.state === 'connected') && !window.confirm('Replace open tabs with workspace "' + ws.name + '"? Active sessions will be disconnected.')) {
            savedSelect.value = '';
            delLayoutBtn.disabled = true;
            return;
        }
        [...sessions].forEach(s => closeSession(s.id));
        layoutMode = ['single', 'split', 'grid'].includes(ws.layout) ? ws.layout : 'single';
        root.querySelectorAll('[data-ws-layout]').forEach(b => b.classList.toggle('is-active', b.dataset.wsLayout === layoutMode));
        (ws.devices || []).slice(0, maxTabs).forEach((dev, i) => openDeviceTab(dev, i === 0));
        showToast('Restored "' + ws.name + '" (click Connect on each tab when ready)');
    });

    document.getElementById('wssh-ws-save-layout').addEventListener('click', async () => {
        if (sessions.length === 0) {
            showToast('Open at least one device tab first.');
            return;
        }
        const currentWs = savedWorkspaces.find(w => w.id === savedSelect.value);
        const name = window.prompt('Workspace name:', currentWs ? currentWs.name : '');
        if (!name || !name.trim()) return;
        try {
            const res = await fetch(saveLayoutUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'X-CSRF-TOKEN': csrfToken, 'Accept': 'application/json' },
                body: JSON.stringify({
                    name: name.trim(),
                    layout: layoutMode,
                    device_ids: sessions.map(s => Number(s.device.device_id)),
                }),
            });
            const data = await res.json();
            if (!res.ok || !data.ok) {
                showToast(data.error || 'Failed to save workspace');
                return;
            }
            const enriched = Object.assign({}, data.workspace, { devices: sessions.map(s => Object.assign({}, s.device)) });
            const idx = savedWorkspaces.findIndex(w => w.id === enriched.id);
            if (idx >= 0) savedWorkspaces[idx] = enriched; else savedWorkspaces.push(enriched);
            renderSavedWorkspacesDropdown(enriched.id);
            showToast('Saved workspace "' + enriched.name + '"');
        } catch (_) {
            showToast('Failed to save workspace');
        }
    });

    delLayoutBtn.addEventListener('click', async () => {
        const id = savedSelect.value;
        if (!id) return;
        const ws = savedWorkspaces.find(w => w.id === id);
        if (!window.confirm('Delete saved workspace "' + (ws ? ws.name : id) + '"?')) return;
        try {
            const res = await fetch(deleteLayoutBaseUrl + '/' + encodeURIComponent(id), {
                method: 'DELETE',
                headers: { 'X-CSRF-TOKEN': csrfToken, 'Accept': 'application/json' },
            });
            if (res.ok) {
                savedWorkspaces = savedWorkspaces.filter(w => w.id !== id);
                renderSavedWorkspacesDropdown('');
                showToast('Deleted workspace');
            }
        } catch (_) {}
    });

    // Live device search (hostname, IP, location, OS)
    const searchInput = document.getElementById('wssh-ws-search');
    const searchSection = document.getElementById('wssh-ws-search-section');
    const searchResultsEl = document.getElementById('wssh-ws-search-results');
    let searchTimer = null;
    searchInput.addEventListener('input', () => {
        clearTimeout(searchTimer);
        const q = searchInput.value.trim();
        if (!q) {
            searchSection.hidden = true;
            searchResultsEl.innerHTML = '';
            return;
        }
        searchTimer = setTimeout(async () => {
            searchSection.hidden = false;
            searchResultsEl.innerHTML = '<div style="font-size:11px;color:#64748b;padding:4px 7px">Searching…</div>';
            try {
                const res = await fetch(searchDevicesUrl + '?q=' + encodeURIComponent(q), { headers: { 'Accept': 'application/json' } });
                const data = await res.json();
                searchResultsEl.innerHTML = '';
                const list = data.devices || [];
                if (list.length === 0) {
                    searchResultsEl.innerHTML = '<div style="font-size:11px;color:#64748b;padding:4px 7px">No matching devices.</div>';
                    return;
                }
                list.forEach(d => searchResultsEl.appendChild(renderDeviceRow(d)));
            } catch (_) {
                searchResultsEl.innerHTML = '<div style="font-size:11px;color:#ef4444;padding:4px 7px">Search failed.</div>';
            }
        }, 220);
    });
    document.getElementById('wssh-ws-clear-search').addEventListener('click', () => {
        searchInput.value = '';
        searchSection.hidden = true;
        searchResultsEl.innerHTML = '';
    });

    // Lazy-load Device Group folders on expand
    root.querySelectorAll('.wssh-ws-group').forEach(det => {
        det.addEventListener('toggle', async () => {
            if (!det.open || det.dataset.loaded === '1') return;
            det.dataset.loaded = '1';
            const gid = det.dataset.groupId;
            const body = det.querySelector('[data-group-body]');
            body.innerHTML = '<div style="font-size:11px;color:#64748b;padding:4px 6px">Loading…</div>';
            try {
                const res = await fetch(groupBaseUrl + '/' + encodeURIComponent(gid), { headers: { 'Accept': 'application/json' } });
                const data = await res.json();
                body.innerHTML = '';
                const list = data.devices || [];
                if (list.length === 0) {
                    body.innerHTML = '<div style="font-size:11px;color:#64748b;padding:4px 6px">No accessible devices.</div>';
                    return;
                }
                list.forEach(d => body.appendChild(renderDeviceRow(d)));
            } catch (_) {
                det.dataset.loaded = '0';
                body.innerHTML = '<div style="font-size:11px;color:#ef4444;padding:4px 6px">Failed to load group.</div>';
            }
        });
    });

    // Connect form & terminal toolbar bindings
    document.getElementById('wssh-ws-auth').addEventListener('change', syncAuthFields);
    document.getElementById('wssh-ws-savedkey')?.addEventListener('change', syncAuthFields);
    document.getElementById('wssh-ws-jump')?.addEventListener('change', syncJumpCredsVisibility);
    connectForm.addEventListener('submit', (e) => { e.preventDefault(); connectActive(false); });
    document.getElementById('wssh-ws-reconnect-btn').addEventListener('click', () => connectActive(false));
    document.getElementById('wssh-ws-diag-toggle')?.addEventListener('click', () => { const s = getActive(); if (s) { s.diagOpen = !s.diagOpen; syncUi(); } });
    document.getElementById('wssh-ws-diag-close')?.addEventListener('click', () => { const s = getActive(); if (s) { s.diagOpen = false; syncUi(); } });
    document.getElementById('wssh-ws-trust-hostkey')?.addEventListener('click', () => connectActive(true));
    document.getElementById('wssh-ws-disconnect-btn').addEventListener('click', () => { disconnectSession(getActive()); syncUi(); });
    const shareModal = document.getElementById('wssh-ws-share-modal');
    const shareHostEl = document.getElementById('wssh-ws-share-host');
    const shareResultEl = document.getElementById('wssh-ws-share-result');
    const shareStatusEl = document.getElementById('wssh-ws-share-status');
    const shareUrlInput = document.getElementById('wssh-ws-share-url');
    const shareCopyBtn = document.getElementById('wssh-ws-share-copy');
    const shareRoBtn = document.getElementById('wssh-ws-share-ro');
    const shareRwBtn = document.getElementById('wssh-ws-share-rw');
    function closeShareModal() {
        if (shareModal) shareModal.hidden = true;
    }
    async function createWorkspaceShare(access) {
        const s = getActive();
        if (!s || s.state !== 'connected' || !s.sessionId) return;
        const mode = (access === 'rw' && allowShareRw) ? 'rw' : 'ro';
        if (shareRoBtn) shareRoBtn.disabled = true;
        if (shareRwBtn) shareRwBtn.disabled = true;
        try {
            const resp = await fetch(shareBaseUrl + '/' + encodeURIComponent(s.sessionId) + '/share', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'X-CSRF-TOKEN': csrfToken, 'Accept': 'application/json' },
                body: JSON.stringify({ access: mode, ttl_minutes: 30 }),
            });
            const data = await resp.json();
            if (!resp.ok || !data.share_url) {
                showToast(data.error || 'Unable to create share link');
                if (shareStatusEl) shareStatusEl.textContent = data.error || 'Unable to create share link';
                if (shareResultEl) shareResultEl.hidden = false;
                return;
            }
            if (shareUrlInput) shareUrlInput.value = data.share_url;
            if (shareStatusEl) shareStatusEl.textContent = 'Share link created (' + (mode === 'rw' ? 'Read-Write' : 'Read-Only') + ', expires in 30 min):';
            if (shareResultEl) shareResultEl.hidden = false;
            if (shareCopyBtn) shareCopyBtn.textContent = 'Copy';
            copyTextFallback(data.share_url);
            showToast('Share link created (' + (mode === 'rw' ? 'Read-Write' : 'Read-Only') + ')');
        } catch (_) {
            showToast('Failed to create share link');
        } finally {
            if (shareRoBtn) shareRoBtn.disabled = false;
            if (shareRwBtn) shareRwBtn.disabled = false;
        }
    }
    document.getElementById('wssh-ws-share-btn')?.addEventListener('click', () => {
        const s = getActive();
        if (!s || s.state !== 'connected' || !s.sessionId || !shareModal) return;
        if (shareHostEl) shareHostEl.textContent = s.customLabel || s.device.hostname || 'active device';
        if (shareResultEl) shareResultEl.hidden = true;
        if (shareUrlInput) shareUrlInput.value = '';
        shareModal.hidden = false;
        requestAnimationFrame(() => (shareRoBtn || document.getElementById('wssh-ws-share-close'))?.focus());
    });
    document.getElementById('wssh-ws-share-cancel')?.addEventListener('click', closeShareModal);
    document.getElementById('wssh-ws-share-close')?.addEventListener('click', closeShareModal);
    shareModal?.addEventListener('click', (e) => { if (e.target === shareModal) closeShareModal(); });
    shareRoBtn?.addEventListener('click', () => createWorkspaceShare('ro'));
    shareRwBtn?.addEventListener('click', () => createWorkspaceShare('rw'));
    shareCopyBtn?.addEventListener('click', () => {
        if (!shareUrlInput || !shareUrlInput.value) return;
        const val = shareUrlInput.value;
        shareUrlInput.focus();
        shareUrlInput.select();
        const markCopied = () => {
            shareCopyBtn.textContent = '✓ Copied';
            setTimeout(() => { shareCopyBtn.textContent = 'Copy'; }, 1800);
        };
        let syncOk = false;
        try { syncOk = document.execCommand('copy'); } catch (_) {}
        if (!syncOk) syncOk = execCopy(val);
        if (navigator.clipboard && window.isSecureContext) {
            navigator.clipboard.writeText(val).then(markCopied).catch(() => {
                if (syncOk) markCopied();
            });
            if (syncOk) markCopied();
            return;
        }
        if (syncOk) markCopied();
    });
    document.getElementById('wssh-ws-collab-approve')?.addEventListener('click', () => {
        const s = getActive();
        if (!s || !s.pendingCollabReq || !s.ws) return;
        s.ws.send(JSON.stringify({ type: 'collab_decision', req_id: s.pendingCollabReq.req_id, approve: true }));
        s.pendingCollabReq = null;
        syncUi();
    });
    document.getElementById('wssh-ws-collab-deny')?.addEventListener('click', () => {
        const s = getActive();
        if (!s || !s.pendingCollabReq || !s.ws) return;
        s.ws.send(JSON.stringify({ type: 'collab_decision', req_id: s.pendingCollabReq.req_id, approve: false }));
        s.pendingCollabReq = null;
        syncUi();
    });
    document.getElementById('wssh-ws-collab-revoke')?.addEventListener('click', () => {
        const s = getActive();
        if (!s || !s.ws) return;
        s.ws.send(JSON.stringify({ type: 'collab_revoke_all' }));
        showToast('Revoked all collaborative access');
    });
    document.getElementById('wssh-ws-popout-btn').addEventListener('click', () => {
        const s = getActive();
        if (s && s.device.ssh_url) window.open(s.device.ssh_url, '_blank', 'noopener');
    });

    document.getElementById('wssh-ws-playbooks')?.addEventListener('change', (e) => {
        const raw = e.target.value;
        e.target.value = '';
        if (!raw) return;
        const s = getActive();
        if (!s || s.state !== 'connected' || !s.ws) {
            showToast('Connect to the device first.');
            return;
        }
        let cmds;
        try { cmds = JSON.parse(raw); } catch { return; }
        if (!Array.isArray(cmds) || cmds.length === 0) return;
        const needPort = cmds.some(c => c.includes('@{{port}}'.replace('@', '')));
        let portVal = initialPort || '';
        if (needPort) {
            const ans = window.prompt('Interface / port name (e.g. Gi1/0/24 or 1/1/1):', portVal);
            if (ans === null || !ans.trim()) return;
            portVal = ans.trim();
        }
        const resolved = cmds.map(c => c.split('@{{port}}'.replace('@', '')).join(portVal));
        if (dangerGuard && resolved.some(c => DANGER_RE.test(c))) {
            if (!window.confirm('SAFETY GUARD: Playbook contains a potentially destructive command:\n\n' + resolved.join('\n') + '\n\nSend anyway?')) {
                return;
            }
        }
        resolved.forEach((cmd, idx) => {
            setTimeout(() => {
                if (s.state === 'connected' && s.ws && s.ws.readyState === WebSocket.OPEN) {
                    recordCommandHistory(cmd);
                    s.ws.send(JSON.stringify({ type: 'input', data: cmd + '\n' }));
                    window.WebSshTerminal.trackInput(s, cmd + '\n');
                }
            }, idx * 350);
        });
        showToast('Running playbook (' + resolved.length + ' commands)');
        s.term.focus();
    });

    // Historical Diagnostic Snapshots & Side-by-Side Diff
    let lastDiffReport = '';
    function cleanTranscriptText(raw) {
        return String(raw || '').replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '').replace(/\r/g, '');
    }
    function normalizeDiffLine(line) {
        return line
            .replace(/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b/g, '<TS>')
            .replace(/\b\d{2}:\d{2}:\d{2}\b/g, '<TIME>')
            .replace(/\b\d+\s+(?:packets|bytes|errors|drops|days|hours|mins|seconds)\b/gi, '<CTR>');
    }
    async function loadSavedSnapshotsForOpenDevices() {
        const devIds = [...new Set(sessions.map(s => Number(s.device.device_id)).filter(id => id > 0))];
        const merged = [];
        const seen = new Set();
        for (const devId of devIds) {
            try {
                const resp = await fetch(neighborsBaseUrl + '/' + encodeURIComponent(devId) + '/snapshots', { headers: { 'Accept': 'application/json' } });
                if (!resp.ok) continue;
                const data = await resp.json();
                (data.snapshots || []).forEach((sn) => {
                    if (sn && sn.id && !seen.has(sn.id)) {
                        seen.add(sn.id);
                        merged.push(sn);
                    }
                });
            } catch (_) {}
        }
        snapshots = merged;
    }
    function renderDiffModal() {
        const leftSel = document.getElementById('wssh-ws-diff-left');
        const rightSel = document.getElementById('wssh-ws-diff-right');
        const normCb = document.getElementById('wssh-ws-diff-norm');
        const colA = document.getElementById('wssh-ws-diff-col-a');
        const colB = document.getElementById('wssh-ws-diff-col-b');
        const statsEl = document.getElementById('wssh-ws-diff-stats');
        const delLeftBtn = document.getElementById('wssh-ws-diff-del-left');
        const sources = [
            ...snapshots.map((sn) => ({
                key: 'snap:' + sn.id,
                id: sn.id,
                label: '📷 [' + String(sn.tag || 'other').toUpperCase() + '] ' + (sn.hostname || '') + ' · ' + sn.label + ' (' + (sn.created_at || '') + ')',
                text: String(sn.text || ''),
            })),
            ...sessions.map((s) => ({
                key: 'tab:' + s.id,
                id: null,
                label: '💻 Live: ' + (s.customLabel || s.device.hostname),
                text: cleanTranscriptText(s.transcript),
            })),
        ];
        const prevL = leftSel.value;
        const prevR = rightSel.value;
        leftSel.innerHTML = sources.map(x => '<option value="' + escapeHtml(x.key) + '">' + escapeHtml(x.label) + '</option>').join('');
        rightSel.innerHTML = leftSel.innerHTML;
        if (sources.some(x => x.key === prevL)) leftSel.value = prevL;
        else if (sources[0]) leftSel.value = sources[0].key;
        if (sources.some(x => x.key === prevR)) rightSel.value = prevR;
        else if (sources[1]) rightSel.value = sources[1].key;
        else if (sources[0]) rightSel.value = sources[0].key;

        const aObj = sources.find(x => x.key === leftSel.value);
        const bObj = sources.find(x => x.key === rightSel.value);
        if (delLeftBtn) delLeftBtn.hidden = !(aObj && aObj.id);
        const aLines = (aObj ? aObj.text : '').split('\n');
        const bLines = (bObj ? bObj.text : '').split('\n');
        const norm = normCb.checked;
        const aNormSet = new Set(aLines.map(l => norm ? normalizeDiffLine(l) : l));
        const bNormSet = new Set(bLines.map(l => norm ? normalizeDiffLine(l) : l));
        const maxLen = Math.max(aLines.length, bLines.length);
        let htmlA = '';
        let htmlB = '';
        let delCount = 0;
        let addCount = 0;
        const reportLines = ['=== Left: ' + (aObj ? aObj.label : '') + ' ===', '=== Right: ' + (bObj ? bObj.label : '') + ' ===', ''];
        for (let i = 0; i < maxLen; i++) {
            const la = i < aLines.length ? aLines[i] : null;
            const lb = i < bLines.length ? bLines[i] : null;
            const ka = la !== null ? (norm ? normalizeDiffLine(la) : la) : null;
            const kb = lb !== null ? (norm ? normalizeDiffLine(lb) : lb) : null;
            const clsA = la === null ? 'is-empty' : (kb === ka || bNormSet.has(ka) ? '' : 'is-del');
            const clsB = lb === null ? 'is-empty' : (ka === kb || aNormSet.has(kb) ? '' : 'is-add');
            if (clsA === 'is-del') { delCount += 1; reportLines.push('- ' + la); }
            if (clsB === 'is-add') { addCount += 1; reportLines.push('+ ' + lb); }
            if (clsA === '' && la !== null && clsB === '') reportLines.push('  ' + la);
            htmlA += '<div class="wssh-ws-diff-line ' + clsA + '">' + (la === null ? ' ' : (clsA === 'is-del' ? '- ' : '  ') + escapeHtml(la)) + '</div>';
            htmlB += '<div class="wssh-ws-diff-line ' + clsB + '">' + (lb === null ? ' ' : (clsB === 'is-add' ? '+ ' : '  ') + escapeHtml(lb)) + '</div>';
        }
        lastDiffReport = reportLines.join('\n');
        if (statsEl) statsEl.innerHTML = '<span style="color:#86efac">+' + addCount + '</span> / <span style="color:#fca5a5">-' + delCount + '</span> diff lines';
        colA.innerHTML = htmlA || '<div class="wssh-ws-diff-line is-empty">(empty)</div>';
        colB.innerHTML = htmlB || '<div class="wssh-ws-diff-line is-empty">(empty)</div>';
    }
    document.getElementById('wssh-ws-snap-btn')?.addEventListener('click', async () => {
        const s = getActive();
        if (!s) return;
        const clean = cleanTranscriptText(s.transcript);
        if (!clean.trim()) {
            showToast('No terminal output to snapshot yet.');
            return;
        }
        const ts = new Date().toTimeString().slice(0, 8);
        const label = window.prompt('Save historical diagnostic snapshot label (e.g. "Before firmware upgrade", "Pre-SFP swap"):', (s.customLabel || s.device.hostname) + ' @ ' + ts);
        if (label === null || !label.trim()) return;
        const tag = window.prompt('Tag (before / after / baseline / incident / recovery / other):', 'before') || 'other';
        try {
            const resp = await fetch(neighborsBaseUrl + '/' + encodeURIComponent(s.device.device_id) + '/snapshots', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'X-CSRF-TOKEN': csrfToken, 'Accept': 'application/json' },
                body: JSON.stringify({ label: label.trim().slice(0, 80), tag: tag.trim().toLowerCase(), text: clean }),
            });
            const data = await resp.json();
            if (!resp.ok || !data.ok) throw new Error(data.error || 'Failed to save snapshot');
            snapshots.unshift(data.snapshot);
            showToast('Saved persistent snapshot "' + data.snapshot.label + '"');
        } catch (err) {
            showToast(err.message || 'Failed to save snapshot');
        }
    });
    const diffModal = document.getElementById('wssh-ws-diff-modal');
    document.getElementById('wssh-ws-diff-btn')?.addEventListener('click', async () => {
        if (sessions.length < 1 && snapshots.length < 1) { showToast('Open a device tab first.'); return; }
        await loadSavedSnapshotsForOpenDevices();
        renderDiffModal();
        diffModal.hidden = false;
        requestAnimationFrame(() => document.getElementById('wssh-ws-diff-left')?.focus());
    });
    document.getElementById('wssh-ws-saved-snaps-btn')?.addEventListener('click', async () => {
        if (sessions.length < 1 && snapshots.length < 1) { showToast('Open a device tab first.'); return; }
        await loadSavedSnapshotsForOpenDevices();
        renderDiffModal();
        diffModal.hidden = false;
        requestAnimationFrame(() => document.getElementById('wssh-ws-diff-left')?.focus());
    });
    document.getElementById('wssh-ws-diff-export')?.addEventListener('click', () => {
        if (!lastDiffReport) return;
        const blob = new Blob([lastDiffReport], { type: 'text/plain;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'webssh-diagnostic-diff.txt';
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
    document.getElementById('wssh-ws-diff-del-left')?.addEventListener('click', async () => {
        const val = document.getElementById('wssh-ws-diff-left')?.value || '';
        if (!val.startsWith('snap:')) return;
        const id = val.slice(5);
        if (!window.confirm('Delete this saved historical snapshot?')) return;
        try {
            const resp = await fetch(deleteSnapshotBaseUrl + '/' + encodeURIComponent(id), {
                method: 'DELETE',
                headers: { 'X-CSRF-TOKEN': csrfToken, 'Accept': 'application/json' },
            });
            if (resp.ok) {
                snapshots = snapshots.filter(sn => sn.id !== id);
                renderDiffModal();
                showToast('Deleted snapshot');
            }
        } catch (_) {}
    });
    document.getElementById('wssh-ws-diff-close')?.addEventListener('click', () => { diffModal.hidden = true; });
    document.getElementById('wssh-ws-diff-left')?.addEventListener('change', renderDiffModal);
    document.getElementById('wssh-ws-diff-right')?.addEventListener('change', renderDiffModal);
    document.getElementById('wssh-ws-diff-norm')?.addEventListener('change', renderDiffModal);

    document.getElementById('wssh-ws-paste-btn').addEventListener('click', async () => {
        const s = getActive();
        if (!s || s.state !== 'connected' || !s.ws) return;
        try {
            const text = await navigator.clipboard.readText();
            if (!text) return;
            if (!confirmSafePaste(text, s)) return;
            window.WebSshTerminal.handleTerminalData(text, {
                session: s,
                bufKey: 'cmdBuf',
                dangerGuard,
                targetLabel: () => (s.customLabel || s.device.hostname),
                sendData: (payload) => {
                    if (s.state === 'connected' && s.ws && s.ws.readyState === WebSocket.OPEN) {
                        s.ws.send(JSON.stringify({ type: 'input', data: payload }));
                        window.WebSshTerminal.trackInput(s, payload);
                    }
                },
            });
            s.term.focus();
        } catch (_) {
            showToast('Clipboard permission denied.');
        }
    });

    // Guard direct browser paste into terminal viewport for large multi-line or dangerous pastes
    viewportEl.addEventListener('paste', (e) => {
        const text = e.clipboardData ? e.clipboardData.getData('text') : '';
        if (!text) return;
        const lines = text.split(/\r?\n/);
        if ((lines.length > 5 || text.length > 500 || (dangerGuard && DANGER_RE.test(text))) && !confirmSafePaste(text, getActive())) {
            e.preventDefault();
            e.stopPropagation();
        }
    }, true);

    document.getElementById('wssh-ws-bookmark-btn').addEventListener('click', () => {
        const s = getActive();
        if (!s || !s.opened) return;
        const line = s.term.buffer.active.baseY + s.term.buffer.active.cursorY;
        const ts = new Date().toTimeString().slice(0, 8);
        const label = window.prompt('Bookmark label:', 'Marker @ ' + ts);
        if (label === null) return;
        s.bookmarks.push({ line, label: (label.trim() || ('Marker @ ' + ts)).slice(0, 48) });
        syncUi();
        showToast('Bookmarked line ' + line);
    });
    document.getElementById('wssh-ws-bookmarks').addEventListener('change', (e) => {
        const idx = Number(e.target.value);
        e.target.value = '';
        const s = getActive();
        if (!s || Number.isNaN(idx) || !s.bookmarks[idx]) return;
        s.term.scrollToLine(s.bookmarks[idx].line);
        s.term.focus();
    });

    document.getElementById('wssh-ws-ts-btn').addEventListener('click', (e) => {
        timestampLogs = !timestampLogs;
        e.currentTarget.classList.toggle('is-active', timestampLogs);
        showToast(timestampLogs ? 'Timestamped log export ON' : 'Timestamped log export OFF');
    });

    // Searchable command history bar
    const histBar = document.getElementById('wssh-ws-history-bar');
    const histFilter = document.getElementById('wssh-ws-history-filter');
    const histList = document.getElementById('wssh-ws-history-list');
    function renderCommandHistory() {
        const q = (histFilter.value || '').trim().toLowerCase();
        const items = cmdHistory.filter(c => !q || c.toLowerCase().includes(q)).slice(0, 40);
        histList.innerHTML = '';
        if (items.length === 0) {
            histList.innerHTML = '<span style="font-size:11px;color:#64748b">No matching commands yet.</span>';
            return;
        }
        items.forEach((cmd) => {
            const b = document.createElement('button');
            b.type = 'button';
            b.className = 'wssh-ws-hist-pill';
            b.textContent = cmd;
            b.addEventListener('click', () => {
                const s = getActive();
                if (!s || s.state !== 'connected' || !s.ws) { showToast('Connect to a device first.'); return; }
                if (dangerGuard && DANGER_RE.test(cmd) && !window.confirm('Run potentially dangerous command?\n\n' + cmd)) return;
                s.ws.send(JSON.stringify({ type: 'input', data: cmd + '\n' }));
                window.WebSshTerminal.trackInput(s, cmd + '\n');
                histBar.hidden = true;
                s.term.focus();
            });
            histList.appendChild(b);
        });
    }
    document.getElementById('wssh-ws-history-btn').addEventListener('click', () => {
        histBar.hidden = !histBar.hidden;
        if (!histBar.hidden) {
            renderCommandHistory();
            requestAnimationFrame(() => histFilter.focus());
        }
    });
    document.getElementById('wssh-ws-history-close').addEventListener('click', () => { histBar.hidden = true; });
    histFilter.addEventListener('input', renderCommandHistory);

    document.getElementById('wssh-ws-font-dec').addEventListener('click', () => {
        currentFontSize = Math.max(10, currentFontSize - 1);
        sessions.forEach(s => { s.term.options.fontSize = currentFontSize; });
        fitVisiblePanes();
    });
    document.getElementById('wssh-ws-font-inc').addEventListener('click', () => {
        currentFontSize = Math.min(22, currentFontSize + 1);
        sessions.forEach(s => { s.term.options.fontSize = currentFontSize; });
        fitVisiblePanes();
    });
    document.getElementById('wssh-ws-clear-btn').addEventListener('click', () => { const s = getActive(); if (s) s.term.clear(); });
    document.getElementById('wssh-ws-log-btn').addEventListener('click', () => {
        const s = getActive();
        if (!s) return;
        const selected = s.term.getSelection();
        const isSel = Boolean(selected && selected.trim());
        const content = isSel
            ? selected
            : (timestampLogs && s.timestampedLines.length > 0
                ? s.timestampedLines.join('\n')
                : s.transcript.replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, ''));
        const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = (s.customLabel || s.device.hostname || 'session') + (isSel ? '-selection.log' : (timestampLogs ? '-timestamped.log' : '-webssh.log'));
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        showToast(isSel ? 'Downloaded selected output' : 'Downloaded session log');
    });

    // Terminal search (current tab + across all open tabs)
    const findInput = document.getElementById('wssh-ws-find-input');
    const findAllRes = document.getElementById('wssh-ws-find-all-results');
    document.getElementById('wssh-ws-find-btn').addEventListener('click', () => { searchBar.hidden = !searchBar.hidden; if (!searchBar.hidden) findInput.focus(); });
    document.getElementById('wssh-ws-find-close').addEventListener('click', () => { searchBar.hidden = true; findAllRes.hidden = true; });
    document.getElementById('wssh-ws-find-next').addEventListener('click', () => { const s = getActive(); if (s && findInput.value) s.searchAddon.findNext(findInput.value); });
    document.getElementById('wssh-ws-find-prev').addEventListener('click', () => { const s = getActive(); if (s && findInput.value) s.searchAddon.findPrevious(findInput.value); });
    document.getElementById('wssh-ws-find-all').addEventListener('click', () => {
        const q = (findInput.value || '').trim().toLowerCase();
        if (!q) return;
        findAllRes.innerHTML = '';
        let totalTabs = 0;
        sessions.forEach((s) => {
            const plain = s.transcript.replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '').toLowerCase();
            let count = 0;
            let pos = 0;
            while ((pos = plain.indexOf(q, pos)) !== -1) { count += 1; pos += q.length; }
            if (count > 0) {
                totalTabs += 1;
                const btn = document.createElement('button');
                btn.type = 'button';
                btn.className = 'wssh-ws-hist-pill';
                btn.textContent = (s.customLabel || s.device.hostname) + ' (' + count + ')';
                btn.addEventListener('click', () => {
                    activeId = s.id;
                    syncUi();
                    requestAnimationFrame(() => s.searchAddon.findNext(findInput.value));
                });
                findAllRes.appendChild(btn);
            }
        });
        if (totalTabs === 0) {
            findAllRes.innerHTML = '<span style="font-size:11px;color:#8b9bb4">No matches across open tabs.</span>';
        }
        findAllRes.hidden = false;
    });
    findInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') { const s = getActive(); if (s && findInput.value) s.searchAddon.findNext(findInput.value); }
        if (e.key === 'Escape') { searchBar.hidden = true; findAllRes.hidden = true; }
    });
    const tabsMenuCtrl = WSUI.createMenuController({
        id: 'ws-tabs-menu',
        triggerEl: document.getElementById('wssh-ws-tabs-menu-btn'),
        menuEl: document.getElementById('wssh-ws-tabs-menu'),
    });
    const moreMenuCtrl = WSUI.createMenuController({
        id: 'ws-more-menu',
        triggerEl: document.getElementById('wssh-ws-more-btn'),
        menuEl: document.getElementById('wssh-ws-more-menu'),
    });
    const quickOpenCtrl = WSUI.createQuickOpenController({
        bgEl: document.getElementById('wssh-ws-qo-bg'),
        inputEl: document.getElementById('wssh-ws-qo-input'),
        listEl: document.getElementById('wssh-ws-qo-list'),
        closeBtn: document.getElementById('wssh-ws-qo-close'),
        fallbackFocusEl: document.getElementById('wssh-ws-quick-open-btn'),
        getTabs: () => sessions.map((s) => ({
            label: s.customLabel || s.device.hostname,
            meta: (s.device.host || '') + (s.device.os ? ' · ' + s.device.os : ''),
            state: s.state,
            run: () => {
                activeId = s.id;
                syncUi();
                if (s.opened) requestAnimationFrame(() => s.term.focus());
            },
        })),
        getWorkspaces: () => savedWorkspaces.map((ws) => ({
            name: ws.name,
            meta: (ws.devices ? ws.devices.length : 0) + ' devices · ' + (ws.layout || 'single'),
            run: () => {
                savedSelect.value = ws.id;
                savedSelect.dispatchEvent(new Event('change'));
            },
        })),
        getActions: () => {
            const list = [
                { label: 'Toggle Device Explorer sidebar', badge: 'View', run: () => document.getElementById('wssh-ws-toggle-sidebar')?.click() },
                { label: 'Layout: 1 pane', badge: 'Layout', run: () => root.querySelector('[data-ws-layout="single"]')?.click() },
                { label: 'Layout: 2 panes', badge: 'Layout', run: () => root.querySelector('[data-ws-layout="split"]')?.click() },
                { label: 'Layout: 4 panes (2×2)', badge: 'Layout', run: () => root.querySelector('[data-ws-layout="grid"]')?.click() },
                { label: 'Toggle full screen', badge: 'View', run: () => document.getElementById('wssh-ws-fullscreen')?.click() },
                { label: 'Save open tabs as a workspace', badge: 'Workspace', run: () => document.getElementById('wssh-ws-save-layout')?.click() },
            ];
            document.querySelectorAll('.wssh-nav a.wssh-nav-item').forEach((link) => {
                const label = (link.textContent || '').trim();
                if (label) {
                    list.push({ label: 'Go to ' + label, badge: 'Page', run: () => { window.location.href = link.href; } });
                }
            });
            return list;
        },
        searchDevices: async (q) => {
            const res = await fetch(searchDevicesUrl + '?q=' + encodeURIComponent(q), { headers: { 'Accept': 'application/json' } });
            if (!res.ok) return [];
            const data = await res.json();
            return Array.isArray(data.devices) ? data.devices : [];
        },
        onOpenDevice: (dev) => {
            const s = openDeviceTab(dev, true);
            if (s && s.state !== 'connected' && s.state !== 'connecting') {
                requestAnimationFrame(() => {
                    const userEl = document.getElementById('wssh-ws-user');
                    const passEl = document.getElementById('wssh-ws-pass');
                    const authEl = document.getElementById('wssh-ws-auth');
                    if (authEl && authEl.value === 'password' && userEl && userEl.value.trim() && passEl && !passEl.hidden) {
                        passEl.focus();
                    } else if (userEl) {
                        userEl.focus();
                    }
                });
            }
        },
    });

    document.getElementById('wssh-ws-quick-open-btn')?.addEventListener('click', () => {
        tabsMenuCtrl.close(false);
        moreMenuCtrl.close(false);
        quickOpenCtrl.open();
    });

    // Capture-phase guard: block keys reaching any terminal while an overlay (Quick open / More / Tabs menu) is open,
    // and catch Ctrl+K only when a terminal does NOT have focus (so Ctrl+K still reaches the device shell).
    document.addEventListener('keydown', (e) => {
        if (WSUI.isAnyOverlayOpen()) {
            const inQo = document.getElementById('wssh-ws-qo-bg')?.contains(e.target);
            const inMore = document.getElementById('wssh-ws-more-menu')?.contains(e.target);
            const inTabs = document.getElementById('wssh-ws-tabs-menu')?.contains(e.target);
            if (!inQo && !inMore && !inTabs) {
                e.preventDefault();
                e.stopPropagation();
                if (e.key === 'Escape') {
                    if (quickOpenCtrl.isOpen()) quickOpenCtrl.close(true);
                    if (moreMenuCtrl.isOpen()) moreMenuCtrl.close(true);
                    if (tabsMenuCtrl.isOpen()) tabsMenuCtrl.close(true);
                } else if (e.key === 'Tab' && quickOpenCtrl.isOpen()) {
                    document.getElementById('wssh-ws-qo-input')?.focus();
                }
            }
            return;
        }
        if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 'k') {
            if (!WSUI.isTerminalFocused(e.target)) {
                e.preventDefault();
                e.stopPropagation();
                quickOpenCtrl.open();
            }
            return;
        }
        if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'h' && getActive()) {
            e.preventDefault();
            e.stopPropagation();
            histBar.hidden = !histBar.hidden;
            if (!histBar.hidden) { renderCommandHistory(); requestAnimationFrame(() => histFilter.focus()); }
            return;
        }
        if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 'f' && getActive()) {
            e.preventDefault();
            e.stopPropagation();
            searchBar.hidden = false;
            requestAnimationFrame(() => findInput.focus());
        }
    }, true);

    // Block paste and IME text entry into terminals while an overlay menu or Quick open is open.
    ['paste', 'beforeinput', 'compositionend'].forEach((evtName) => {
        document.addEventListener(evtName, (e) => {
            if (WSUI.isAnyOverlayOpen() && WSUI.isTerminalFocused(e.target)) {
                e.preventDefault();
                e.stopPropagation();
            }
        }, true);
    });

    // SFTP bindings
    document.getElementById('wssh-ws-sftp-btn').addEventListener('click', () => {
        const s = getActive();
        if (!s || s.state !== 'connected') return;
        sftpDrawer.hidden = !sftpDrawer.hidden;
        if (!sftpDrawer.hidden) {
            requestSftpList(s, s.sftpPath || '.');
            requestAnimationFrame(() => document.getElementById('wssh-ws-sftp-path')?.focus());
        }
        requestAnimationFrame(fitVisiblePanes);
    });
    document.getElementById('wssh-ws-sftp-close').addEventListener('click', () => { sftpDrawer.hidden = true; requestAnimationFrame(fitVisiblePanes); });
    document.getElementById('wssh-ws-sftp-go').addEventListener('click', () => requestSftpList(getActive(), document.getElementById('wssh-ws-sftp-path').value.trim() || '.'));
    document.getElementById('wssh-ws-sftp-up').addEventListener('click', () => {
        const s = getActive();
        if (!s) return;
        const cur = (s.sftpPath || '.').replace(/\/+$/, '');
        const parent = cur.includes('/') ? (cur.slice(0, cur.lastIndexOf('/')) || '/') : '..';
        requestSftpList(s, parent);
    });
    document.getElementById('wssh-ws-sftp-upload').addEventListener('change', (e) => {
        const file = e.target.files && e.target.files[0];
        e.target.value = '';
        const s = getActive();
        if (!file || !s || s.state !== 'connected' || !s.ws) return;
        if (file.size > 10 * 1024 * 1024) {
            showToast('Max SFTP upload size is 10 MB.');
            return;
        }
        const reader = new FileReader();
        reader.onload = () => {
            const bytes = new Uint8Array(reader.result);
            let bin = '';
            for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
            const targetPath = (s.sftpPath === '/' ? '' : s.sftpPath.replace(/\/$/, '')) + '/' + file.name;
            document.getElementById('wssh-ws-sftp-status').textContent = 'Uploading ' + file.name + '…';
            s.ws.send(JSON.stringify({ type: 'sftp_upload', path: targetPath, data: btoa(bin) }));
        };
        reader.readAsArrayBuffer(file);
    });

    // Session timer & resize observer
    setInterval(() => {
        const s = getActive();
        const el = document.getElementById('wssh-ws-timer');
        if (!el) return;
        if (!s || !s.connectedAt || s.state !== 'connected') {
            el.textContent = '';
            return;
        }
        const sec = Math.max(0, Math.floor((Date.now() - s.connectedAt) / 1000));
        const mm = String(Math.floor(sec / 60)).padStart(2, '0');
        const ss = String(sec % 60).padStart(2, '0');
        el.textContent = mm + ':' + ss;
    }, 1000);

    window.addEventListener('resize', () => fitVisiblePanes());

    // Draggable pane resizers (Split & 2x2 Grid)
    function bindResizer(el, axis) {
        if (!el) return;
        let dragging = false;
        let rafPending = false;
        el.addEventListener('mousedown', (e) => {
            e.preventDefault();
            dragging = true;
            el.classList.add('is-active');
            document.body.style.cursor = axis === 'x' ? 'col-resize' : 'row-resize';
        });
        el.addEventListener('dblclick', () => {
            if (axis === 'x') splitColPct = 50; else splitRowPct = 50;
            syncUi();
        });
        window.addEventListener('mousemove', (e) => {
            if (!dragging) return;
            const rect = viewportEl.getBoundingClientRect();
            if (axis === 'x' && rect.width > 0) {
                splitColPct = Math.max(20, Math.min(80, Math.round(((e.clientX - rect.left) / rect.width) * 1000) / 10));
            } else if (axis === 'y' && rect.height > 0) {
                splitRowPct = Math.max(20, Math.min(80, Math.round(((e.clientY - rect.top) / rect.height) * 1000) / 10));
            }
            if (!rafPending) {
                rafPending = true;
                requestAnimationFrame(() => {
                    rafPending = false;
                    syncUi();
                });
            }
        });
        window.addEventListener('mouseup', () => {
            if (!dragging) return;
            dragging = false;
            el.classList.remove('is-active');
            document.body.style.cursor = '';
            fitVisiblePanes();
        });
    }
    bindResizer(document.getElementById('wssh-ws-resizer-x'), 'x');
    bindResizer(document.getElementById('wssh-ws-resizer-y'), 'y');

    // Initial render (+ optional ?device=&port= deep-link)
    renderSidebarLists();
    renderSavedWorkspacesDropdown('');
    syncAuthFields();
    if (initialDevice && initialDevice.device_id) {
        openDeviceTab(initialDevice, true);
        if (initialPort) showToast('Port context loaded: ' + initialPort);
    } else {
        syncUi();
    }
})();
</script>
@endsection
