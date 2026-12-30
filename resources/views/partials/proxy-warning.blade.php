{{-- Admin-only warning: the proxy is down or does not match the plugin version. Loaded after the page. --}}
<div class="alert alert-warning" id="wssh-proxy-warning" role="alert" hidden></div>
<script>
(function () {
    const box = document.getElementById('wssh-proxy-warning');
    if (!box) return;
    fetch(@json(route('webssh.proxy_status')), { headers: { 'Accept': 'application/json' } })
        .then((r) => (r.ok ? r.json() : null))
        .then((d) => {
            if (!d || !d.warning) return;
            box.textContent = d.warning;
            box.hidden = false;
        })
        .catch(() => {});
})();
</script>
