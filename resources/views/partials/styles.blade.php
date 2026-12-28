{{-- Shared WebSSH stylesheet for the light/dark LibreNMS pages (same design tokens as librenms-semaphore).
     Included once per page. The terminal itself keeps its own dark styles. --}}
<style>
/* ---- Design tokens ------------------------------------------------- */
.wssh-wrap {
    --wssh-border:#e3e8ef; --wssh-card:#fff; --wssh-muted:#667280; --wssh-ink:#1f2d3d; --wssh-stripe:#f7f9fb;
    --wssh-hover:#eef4fb; --wssh-rule:#edf0f4;
    --wssh-accent:#337ab7; --wssh-accent-soft:rgba(51,122,183,.12);
    --wssh-ok:#3c873c; --wssh-info:#2f7fc1; --wssh-warn:#c27a12; --wssh-err:#c9302c;
    --wssh-code-bg:#f1f4f8; --wssh-code-ink:#34495e;
    --wssh-radius:8px; --wssh-radius-sm:6px;
    color:var(--wssh-ink);
}
.dark .wssh-wrap {
    --wssh-border:#3e444c; --wssh-card:#2e3338; --wssh-muted:#9aa2aa; --wssh-ink:#d0d3d6; --wssh-stripe:#33383e;
    --wssh-hover:#3a414a; --wssh-rule:#3e444c;
    --wssh-accent:#5fa2dd; --wssh-accent-soft:rgba(95,162,221,.16);
    --wssh-ok:#62c462; --wssh-info:#7cc0ff; --wssh-warn:#f0b35a; --wssh-err:#f07c78;
    --wssh-code-bg:#262a2f; --wssh-code-ink:#d0d3d6;
}
.wssh-page { margin:22px auto; }
.wssh-wrap [hidden] { display:none !important; }
.wssh-wrap .alert { border-radius:var(--wssh-radius-sm); }
.wssh-wrap .text-muted { color:var(--wssh-muted); }
.wssh-wrap .btn:focus-visible, .wssh-wrap button:focus-visible, .wssh-wrap summary:focus-visible { outline:2px solid var(--wssh-accent); outline-offset:2px; }
.wssh-wrap code { color:var(--wssh-code-ink); background:var(--wssh-code-bg); border:1px solid var(--wssh-border); border-radius:4px; padding:0 5px; font-size:.92em; }

/* ---- Cards & page header --------------------------------------------- */
.wssh-card { border:1px solid var(--wssh-border); background:var(--wssh-card); border-radius:var(--wssh-radius); padding:16px 18px; margin-bottom:14px; }
.wssh-head { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin-bottom:14px; }
.wssh-head h3 { margin:0; font-size:16px; font-weight:600; letter-spacing:.1px; line-height:1.4; }
.wssh-head-icon { color:var(--wssh-accent); margin-right:6px; font-size:15px; }
.wssh-sub { color:var(--wssh-muted); font-size:12px; margin-top:3px; }
.wssh-meta { display:flex; align-items:center; gap:6px; flex-wrap:wrap; }
.wssh-head-actions { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }

/* ---- Status pill & dot ------------------------------------------------ */
.wssh-status { display:inline-flex; align-items:center; gap:6px; padding:3px 10px; border-radius:999px; font-size:12px; font-weight:600; border:1px solid var(--wssh-border); background:var(--wssh-stripe); color:var(--wssh-muted); }
.wssh-status::before, .wssh-live-dot { content:""; width:7px; height:7px; border-radius:50%; background:currentColor; display:inline-block; flex:0 0 auto; }
.wssh-status[data-state="connected"] { background:rgba(60,135,60,.10); border-color:rgba(60,135,60,.22); color:var(--wssh-ok); }
.wssh-status[data-state="connecting"] { background:rgba(194,122,18,.10); border-color:rgba(194,122,18,.25); color:var(--wssh-warn); }
.wssh-status[data-state="error"] { background:rgba(201,48,44,.09); border-color:rgba(201,48,44,.22); color:var(--wssh-err); }
.wssh-live-dot { color:var(--wssh-muted); margin-right:8px; vertical-align:middle; }
.wssh-live-dot.is-live { color:var(--wssh-ok); }
.wssh-live-dot.is-live, .wssh-status[data-state="connecting"]::before { animation:wssh-pulse 1.6s ease-in-out infinite; }
@keyframes wssh-pulse { 0%,100% { opacity:1; } 50% { opacity:.35; } }
@media (prefers-reduced-motion: reduce) { .wssh-live-dot.is-live, .wssh-status[data-state="connecting"]::before { animation:none; } }

/* ---- Inline banner ---------------------------------------------------- */
.wssh-banner { padding:8px 12px; border-radius:var(--wssh-radius-sm); font-size:12px; margin-bottom:12px; border:1px solid rgba(47,127,193,.25); background:var(--wssh-accent-soft); color:var(--wssh-info); }

/* ---- Section navigation ------------------------------------------------ */
.wssh-tabs { display:flex; flex-wrap:wrap; gap:2px; align-items:flex-end; margin-bottom:14px; border-bottom:1px solid var(--wssh-border); }
.wssh-tabs button { border:0; border-bottom:2px solid transparent; border-radius:0; background:transparent; color:var(--wssh-muted); padding:7px 12px 8px; margin-bottom:-1px; font-size:12px; font-weight:600; cursor:pointer; }
.wssh-tabs button:hover { color:var(--wssh-ink); border-bottom-color:var(--wssh-border); }
.wssh-tabs button[aria-selected="true"] { color:var(--wssh-accent); border-bottom-color:var(--wssh-accent); }

/* ---- Forms -------------------------------------------------------------- */
.wssh-connect-bar { display:flex; flex-wrap:wrap; gap:8px 10px; align-items:flex-end; margin-bottom:12px; }
.wssh-connect-bar label { display:block; font-size:11px; margin-bottom:2px; color:var(--wssh-muted); }
.wssh-key-box { margin:8px 0 12px; padding:10px 12px; border:1px solid var(--wssh-border); border-radius:var(--wssh-radius-sm); background:var(--wssh-stripe); }
.wssh-settings-card { border:1px solid var(--wssh-border); border-radius:var(--wssh-radius-sm); padding:14px 16px; margin-bottom:12px; background:var(--wssh-stripe); }
.wssh-settings-card:last-child { margin-bottom:0; }
.wssh-settings-card h4 { margin:0 0 10px; font-size:13px; font-weight:650; }

/* ---- Tables --------------------------------------------------------------- */
.wssh-table { width:100%; font-size:12px; border-collapse:separate; border-spacing:0; }
.wssh-table th { padding:8px 10px; border-bottom:1px solid var(--wssh-border); color:var(--wssh-muted); font-size:11px; font-weight:600; text-align:left; text-transform:uppercase; letter-spacing:.4px; white-space:nowrap; }
.wssh-table th.text-right { text-align:right; }
.wssh-table td { padding:8px 10px; border:0; border-bottom:1px solid var(--wssh-rule); vertical-align:middle; }
.wssh-table tbody tr:last-child td { border-bottom:0; }
.wssh-table tbody tr:hover td { background:var(--wssh-hover); }
.wssh-table td code { border-color:transparent; }
.wssh-table .wssh-fingerprint { font-size:11px; white-space:normal; word-break:break-all; }
.wssh-table tbody tr:has(.wssh-empty):hover td { background:transparent; }
/* Coloured edge on rows that need a look */
.wssh-table tr[data-wssh-tone="ok"] td:first-child { box-shadow:inset 3px 0 0 var(--wssh-ok); }
.wssh-table tr[data-wssh-tone="warn"] td:first-child { box-shadow:inset 3px 0 0 var(--wssh-warn); }
.wssh-table tr[data-wssh-tone="err"] td:first-child { box-shadow:inset 3px 0 0 var(--wssh-err); }

/* ---- Badges (soft versions of the Bootstrap labels, not inside the terminal) ---- */
.wssh-card .label:not(.wssh-term-shell *) { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:600; line-height:1.5; box-shadow:none; text-shadow:none; }
.wssh-card .label-default:not(.wssh-term-shell *) { background:var(--wssh-stripe); color:var(--wssh-muted); box-shadow:inset 0 0 0 1px var(--wssh-border); }
.wssh-card .label-success:not(.wssh-term-shell *) { background:#e9f5ea; color:#2f6f2f; }
.wssh-card .label-info:not(.wssh-term-shell *), .wssh-card .label-primary:not(.wssh-term-shell *) { background:#e5f0fb; color:#1f65a3; }
.wssh-card .label-warning:not(.wssh-term-shell *) { background:#fdf1df; color:#8a5000; }
.wssh-card .label-danger:not(.wssh-term-shell *) { background:#fbe9e8; color:#a8231f; }
.dark .wssh-card .label-success:not(.wssh-term-shell *) { background:#243c2b; color:#62c462; }
.dark .wssh-card .label-info:not(.wssh-term-shell *), .dark .wssh-card .label-primary:not(.wssh-term-shell *) { background:#23384d; color:#7cc0ff; }
.dark .wssh-card .label-warning:not(.wssh-term-shell *) { background:#42341e; color:#f6c478; }
.dark .wssh-card .label-danger:not(.wssh-term-shell *) { background:#452325; color:#f98e8b; }

.dark .wssh-card .label:not(.label-default):not(.wssh-term-shell *) { box-shadow:none; }

/* ---- Empty states ----------------------------------------------------------- */
.wssh-empty { display:flex; gap:14px; align-items:center; padding:18px; border:1px dashed var(--wssh-border); border-radius:var(--wssh-radius); background:var(--wssh-stripe); }
.wssh-empty-icon { width:36px; height:36px; border-radius:50%; background:var(--wssh-accent-soft); color:var(--wssh-accent); display:flex; align-items:center; justify-content:center; font-size:16px; flex:0 0 auto; }
.wssh-empty-title { font-weight:650; font-size:13px; }
.wssh-empty-body { color:var(--wssh-muted); font-size:12px; line-height:1.5; }

/* ---- Bulk Runner --------------------------------------------------------------- */
.wssh-list-box { max-height:270px; overflow-y:auto; border:1px solid var(--wssh-border); border-radius:var(--wssh-radius-sm); padding:4px; font-size:12px; }
.wssh-list-box .wssh-bulk-dev-row { padding:3px 8px; border-radius:4px; }
.wssh-list-box .wssh-bulk-dev-row:hover { background:var(--wssh-hover); }
.wssh-result { border:1px solid var(--wssh-border); border-radius:var(--wssh-radius-sm); margin-bottom:10px; padding:8px 12px; }
</style>
