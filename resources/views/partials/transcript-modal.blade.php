<style>
    .wssh-modal-backdrop { position:fixed; inset:0; z-index:100000; background:rgba(10,14,22,.72); display:flex; align-items:center; justify-content:center; padding:18px; }
    .wssh-modal-backdrop[hidden] { display:none!important; }
    .wssh-modal { width:100%; max-width:980px; max-height:86vh; display:flex; flex-direction:column; background:#151921; color:#dce4f0; border:1px solid #2e3748; border-radius:8px; overflow:hidden; box-shadow:0 16px 48px rgba(0,0,0,.55); }
    .wssh-modal-head { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:8px; padding:10px 14px; background:#1e2430; border-bottom:1px solid #2e3748; font-size:12px; }
    .wssh-modal-tools { display:flex; flex-wrap:wrap; gap:6px; align-items:center; }
    .wssh-modal-tools input { background:#151921; color:#dce4f0; border:1px solid #3a4457; border-radius:4px; padding:3px 8px; font-size:12px; width:210px; }
    .wssh-modal-body { flex:1; overflow:auto; padding:12px 14px; margin:0; font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace; font-size:12px; line-height:1.5; white-space:pre-wrap; word-break:break-word; background:#151921; color:#dce4f0; border:0; }
</style>
<div class="wssh-modal-backdrop" id="wssh-transcript-modal" hidden role="dialog" aria-modal="true" aria-labelledby="wssh-modal-title">
    <div class="wssh-modal">
        <div class="wssh-modal-head">
            <div>
                <strong id="wssh-modal-title">Session transcript</strong>
                <span id="wssh-modal-count" style="opacity:.65;margin-left:8px"></span>
            </div>
            <div class="wssh-modal-tools">
                <input type="search" id="wssh-modal-filter" placeholder="Filter lines…" aria-label="Filter transcript lines">
                <a id="wssh-modal-raw" class="btn btn-default btn-xs" target="_blank" rel="noopener noreferrer" href="#">Open raw</a>
                <a id="wssh-modal-dl" class="btn btn-default btn-xs" href="#"><i class="fa fa-download"></i> Download</a>
                <button type="button" class="btn btn-default btn-xs" id="wssh-modal-close" title="Close (Esc)">×</button>
            </div>
        </div>
        <pre class="wssh-modal-body" id="wssh-modal-body">Loading…</pre>
    </div>
</div>
<script>
(function () {
    'use strict';
    const backdrop = document.getElementById('wssh-transcript-modal');
    if (!backdrop || backdrop.dataset.bound === '1') return;
    backdrop.dataset.bound = '1';
    const titleEl = document.getElementById('wssh-modal-title');
    const countEl = document.getElementById('wssh-modal-count');
    const filterEl = document.getElementById('wssh-modal-filter');
    const rawLink = document.getElementById('wssh-modal-raw');
    const dlLink = document.getElementById('wssh-modal-dl');
    const bodyEl = document.getElementById('wssh-modal-body');
    let fullLines = [];

    function renderLines() {
        const q = (filterEl.value || '').trim().toLowerCase();
        if (!q) {
            bodyEl.textContent = fullLines.join('\n');
            countEl.textContent = fullLines.length + ' lines';
            return;
        }
        const matched = fullLines.filter((line) => line.toLowerCase().includes(q));
        bodyEl.textContent = matched.length ? matched.join('\n') : '(No matching lines)';
        countEl.textContent = matched.length + ' / ' + fullLines.length + ' lines';
    }

    function closeModal() {
        backdrop.hidden = true;
        fullLines = [];
    }

    document.getElementById('wssh-modal-close')?.addEventListener('click', closeModal);
    backdrop.addEventListener('click', (e) => { if (e.target === backdrop) closeModal(); });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !backdrop.hidden) closeModal(); });
    filterEl?.addEventListener('input', renderLines);

    document.addEventListener('click', async (e) => {
        const btn = e.target.closest ? e.target.closest('[data-wssh-view-transcript]') : null;
        if (!btn) return;
        e.preventDefault();
        const url = btn.dataset.url || '';
        const dl = btn.dataset.download || url;
        titleEl.textContent = btn.dataset.label || 'Session transcript';
        rawLink.href = url;
        dlLink.href = dl;
        filterEl.value = '';
        countEl.textContent = '';
        bodyEl.textContent = 'Loading transcript…';
        backdrop.hidden = false;
        try {
            const resp = await fetch(url, { headers: { 'Accept': 'text/plain' } });
            if (!resp.ok) throw new Error('HTTP ' + resp.status);
            const text = await resp.text();
            fullLines = text.split('\n');
            renderLines();
        } catch (err) {
            bodyEl.textContent = 'Unable to load transcript (' + (err.message || 'error') + ').';
        }
    });
})();
</script>
