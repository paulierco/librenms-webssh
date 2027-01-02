{{-- Unified navigation bar shared across all WebSSH plugin pages.
     Shows only pages the current user may open, marks current page with aria-current="page",
     and shows waiting approvals count for admins. --}}
@php
    $navActive = (string) ($active ?? '');
    $navUser = auth()->user();
    $navCanConnect = \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::allows($navUser, 'connect');
    $navCanBulk = \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::allows($navUser, 'bulk');
    $navAuditEnabled = (bool) config('webssh.audit_enabled', true);
    $navIsAdmin = \LibreNMS\Plugins\WebSsh\Services\AccessGuard::isAdmin($navUser);
    $navCanSettings = \LibreNMS\Plugins\WebSsh\Services\AccessGuard::canUse($navUser);
    $navPendingApprovals = 0;
    if ($navIsAdmin) {
        try {
            $navAllApprovals = app(\LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore::class)->listAll();
            $navNow = time();
            foreach ($navAllApprovals as $navReq) {
                if (($navReq['status'] ?? '') === 'pending' && (int) ($navReq['expires_at'] ?? 0) > $navNow) {
                    $navPendingApprovals++;
                }
            }
        } catch (\Throwable) {
            $navPendingApprovals = 0;
        }
    }
@endphp
<nav class="wssh-nav" aria-label="WebSSH navigation">
    @if($navCanConnect)
        <a href="{{ !empty($standalone) ? route('webssh.workspace.app') : route('webssh.workspace.index') }}" class="wssh-nav-item" @if($navActive === 'workspace') aria-current="page" @endif>
            <i class="fa fa-terminal" aria-hidden="true"></i> <span>Workspace</span>
        </a>
    @endif
    @if($navCanBulk)
        <a href="{{ route('webssh.bulk.index') }}" class="wssh-nav-item" @if($navActive === 'bulk') aria-current="page" @endif>
            <i class="fa fa-tasks" aria-hidden="true"></i> <span>Bulk Runner</span>
        </a>
    @endif
    @if($navCanConnect && $navAuditEnabled)
        <a href="{{ route('webssh.history') }}" class="wssh-nav-item" @if($navActive === 'history') aria-current="page" @endif>
            <i class="fa fa-history" aria-hidden="true"></i> <span>History</span>
        </a>
    @endif
    @if($navIsAdmin)
        <a href="{{ route('webssh.approvals.index') }}" class="wssh-nav-item" @if($navActive === 'approvals') aria-current="page" @endif>
            <i class="fa fa-shield" aria-hidden="true"></i> <span>Approvals</span>
            @if($navPendingApprovals > 0)
                <span class="wssh-nav-badge" aria-label="{{ $navPendingApprovals }} waiting approval">{{ $navPendingApprovals }}</span>
            @endif
        </a>
        <a href="{{ route('webssh.hostkeys.index') }}" class="wssh-nav-item" @if($navActive === 'hostkeys') aria-current="page" @endif>
            <i class="fa fa-key" aria-hidden="true"></i> <span>Host keys</span>
        </a>
    @endif
    @if($navCanSettings)
        <a href="{{ route('webssh.settings.index') }}" class="wssh-nav-item" @if($navActive === 'settings') aria-current="page" @endif>
            <i class="fa fa-sliders" aria-hidden="true"></i> <span>Settings</span>
        </a>
    @endif
</nav>
