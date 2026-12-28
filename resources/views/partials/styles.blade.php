{{-- Shared WebSSH stylesheet for the device tab and the admin pages. Everything is scoped to .wssh-ui.
     The Workspace and the shared-session page keep their own dark terminal look. --}}
<style>
/* ---- Design tokens: status colours follow the LibreNMS / Bootstrap meaning ---- */
.wssh-ui {
    --wssh-border:#e3e8ef; --wssh-card:#fff; --wssh-muted:#6b7785; --wssh-ink:#1f2d3d; --wssh-stripe:#f7f9fb;
    --wssh-hover:#eef4fb; --wssh-rule:#edf0f4;
    --wssh-accent:#337ab7; --wssh-accent-soft:rgba(51,122,183,.12);
    --wssh-ok:#3c873c; --wssh-info:#2f7fc1; --wssh-warn:#c27a12; --wssh-err:#c9302c; --wssh-idle:#9aa5b1;
    --wssh-ok-bg:#e9f5ea; --wssh-ok-ink:#2f6f2f; --wssh-info-bg:#e5f0fb; --wssh-info-ink:#1f65a3;
    --wssh-warn-bg:#fdf1df; --wssh-warn-ink:#8a5000; --wssh-err-bg:#fbe9e8; --wssh-err-ink:#a8231f;
    --wssh-code-bg:#f1f4f8; --wssh-code-ink:#34495e;
    --wssh-radius:8px; --wssh-radius-sm:6px;
    color:var(--wssh-ink);
}
.dark .wssh-ui {
    --wssh-border:#3e444c; --wssh-card:#2e3338; --wssh-muted:#9aa3ad; --wssh-ink:#d0d3d6; --wssh-stripe:#33383e;
    --wssh-hover:#3a414a; --wssh-rule:#3e444c;
    --wssh-accent:#5fa2dd; --wssh-accent-soft:rgba(95,162,221,.16);
    --wssh-ok:#62c462; --wssh-info:#7cc0ff; --wssh-warn:#f0b35a; --wssh-err:#f07c78; --wssh-idle:#6f7780;
    --wssh-ok-bg:#243c2b; --wssh-ok-ink:#62c462; --wssh-info-bg:#23384d; --wssh-info-ink:#7cc0ff;
    --wssh-warn-bg:#42341e; --wssh-warn-ink:#f6c478; --wssh-err-bg:#452325; --wssh-err-ink:#f98e8b;
    --wssh-code-bg:#262a2f; --wssh-code-ink:#d0d3d6;
}
.wssh-ui [hidden] { display:none !important; }
.wssh-ui code { color:var(--wssh-code-ink); background:var(--wssh-code-bg); border:1px solid var(--wssh-border); border-radius:4px; padding:0 5px; font-size:.92em; }
.wssh-ui .text-muted { color:var(--wssh-muted); }
.wssh-ui .text-danger { color:var(--wssh-err); }
.wssh-ui .text-warning { color:var(--wssh-warn); }
.wssh-ui .alert { border-radius:var(--wssh-radius-sm); }
.wssh-ui .btn:focus-visible, .wssh-ui button:focus-visible, .wssh-ui summary:focus-visible { outline:2px solid var(--wssh-accent); outline-offset:2px; }

/* ---- Cards & page header ---- */
.wssh-ui .panel.panel-default { border:1px solid var(--wssh-border); border-radius:var(--wssh-radius); background:var(--wssh-card); color:var(--wssh-ink); box-shadow:none; margin-bottom:14px; }
.wssh-ui .panel.panel-default > .panel-heading { background:transparent; border:0; color:var(--wssh-ink); padding:16px 18px 0; }
.wssh-ui .panel.panel-default > .panel-body { background:transparent; padding:14px 18px 16px; }
.wssh-head { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; }
.wssh-head-actions { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
.wssh-title { margin:0; font-size:16px; font-weight:600; letter-spacing:.1px; color:inherit; }
.wssh-title > .fa { color:var(--wssh-accent); margin-right:6px; font-size:15px; }
.wssh-sub { display:flex; align-items:center; gap:6px; flex-wrap:wrap; color:var(--wssh-muted); font-size:12px; margin-top:3px; }
.wssh-settings-card { border:1px solid var(--wssh-border); border-radius:var(--wssh-radius-sm); padding:14px 16px; margin-bottom:14px; background:var(--wssh-card); }
.wssh-settings-card h4 { margin:0 0 10px; font-size:14px; font-weight:600; }

/* ---- Status pill & dots ---- */
.wssh-dot-live { width:8px; height:8px; border-radius:50%; background:var(--wssh-ok); display:inline-block; margin-right:7px; vertical-align:middle; animation:wssh-pulse 1.6s ease-in-out infinite; }
.wssh-status { display:inline-flex; align-items:center; gap:6px; padding:3px 10px; border-radius:999px; font-size:12px; font-weight:600; border:1px solid var(--wssh-border); background:var(--wssh-stripe); color:var(--wssh-muted); }
.wssh-status::before { content:""; width:7px; height:7px; border-radius:50%; background:currentColor; flex:0 0 auto; }
.wssh-status[data-state="connected"] { background:var(--wssh-ok-bg); color:var(--wssh-ok-ink); border-color:transparent; }
.wssh-status[data-state="connecting"] { background:var(--wssh-warn-bg); color:var(--wssh-warn-ink); border-color:transparent; }
.wssh-status[data-state="connecting"]::before { animation:wssh-pulse 1.6s ease-in-out infinite; }
.wssh-status[data-state="error"] { background:var(--wssh-err-bg); color:var(--wssh-err-ink); border-color:transparent; }
@keyframes wssh-pulse { 0%,100% { opacity:1; } 50% { opacity:.35; } }
@media (prefers-reduced-motion: reduce) { .wssh-dot-live, .wssh-status::before { animation:none !important; } }

/* ---- Badges: also covers Bootstrap labels created by the page scripts ---- */
.wssh-ui .label { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:600; line-height:1.5; }
.wssh-ui .label-default { background:var(--wssh-stripe); color:var(--wssh-muted); box-shadow:inset 0 0 0 1px var(--wssh-border); }
.wssh-ui .label-success { background:var(--wssh-ok-bg); color:var(--wssh-ok-ink); }
.wssh-ui .label-info, .wssh-ui .label-primary { background:var(--wssh-info-bg); color:var(--wssh-info-ink); }
.wssh-ui .label-warning { background:var(--wssh-warn-bg); color:var(--wssh-warn-ink); }
.wssh-ui .label-danger { background:var(--wssh-err-bg); color:var(--wssh-err-ink); }

/* ---- Section tabs: underline style, like the LibreNMS device tab bar ---- */
.wssh-tabs { display:flex; flex-wrap:wrap; gap:2px; align-items:flex-end; margin-bottom:14px; border-bottom:1px solid var(--wssh-border); }
.wssh-tabs button { border:0; border-bottom:2px solid transparent; background:transparent; color:var(--wssh-muted); padding:7px 12px 8px; margin-bottom:-1px; font-size:12px; font-weight:600; cursor:pointer; }
.wssh-tabs button:hover { color:var(--wssh-ink); border-bottom-color:var(--wssh-border); }
.wssh-tabs button[aria-selected="true"] { color:var(--wssh-accent); border-bottom-color:var(--wssh-accent); }

/* ---- Tables: a stripe on the left shows the row's status ---- */
.wssh-ui .wssh-table { width:100%; margin:0; font-size:12px; border-collapse:separate; border-spacing:0; }
.wssh-ui .wssh-table > thead > tr > th { padding:8px 10px; border:0; border-bottom:1px solid var(--wssh-border); color:var(--wssh-muted); font-size:11px; font-weight:600; text-align:left; text-transform:uppercase; letter-spacing:.4px; }
.wssh-ui .wssh-table > thead > tr > th.text-right { text-align:right; }
.wssh-ui .wssh-table > tbody > tr > td { padding:8px 10px; border:0; border-bottom:1px solid var(--wssh-rule); vertical-align:middle; }
.wssh-ui .wssh-table > tbody > tr:last-child > td { border-bottom:0; }
.wssh-ui .wssh-table > tbody > tr:hover > td { background:var(--wssh-hover); }
.wssh-ui .wssh-table > tbody > tr:has(.label-success) > td:first-child { box-shadow:inset 3px 0 0 var(--wssh-ok); }
.wssh-ui .wssh-table > tbody > tr:has(.label-warning) > td:first-child { box-shadow:inset 3px 0 0 var(--wssh-warn); }
.wssh-ui .wssh-table > tbody > tr:has(.label-danger) > td:first-child { box-shadow:inset 3px 0 0 var(--wssh-err); }
.wssh-ui .wssh-table > tbody > tr:has(.wssh-empty):hover > td { background:transparent; }
.wssh-ui .wssh-table td code { border-color:transparent; }
[data-webssh-hostkeys-page] .wssh-table td:nth-child(4) code, [data-webssh-hostkeys-page] .wssh-table td:nth-child(5) code { overflow-wrap:anywhere; }
[data-webssh-hostkeys-page] .wssh-table td:nth-child(4), [data-webssh-hostkeys-page] .wssh-table td:nth-child(5) { min-width:190px; }

/* ---- Empty states ---- */
.wssh-empty { display:flex; gap:14px; align-items:flex-start; padding:18px; margin:4px 0; border:1px dashed var(--wssh-border); border-radius:var(--wssh-radius); background:var(--wssh-stripe); }
.wssh-empty-icon { width:36px; height:36px; border-radius:50%; background:var(--wssh-accent-soft); color:var(--wssh-accent); display:flex; align-items:center; justify-content:center; font-size:16px; flex:0 0 auto; }
.wssh-empty-title { font-weight:600; font-size:13px; margin-bottom:3px; }
.wssh-empty-body { color:var(--wssh-muted); font-size:12px; line-height:1.5; }
</style>
