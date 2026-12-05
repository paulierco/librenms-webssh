<?php

declare(strict_types=1);

require_once __DIR__.'/../src/Services/AccessGuard.php';
require_once __DIR__.'/../src/Services/TargetResolver.php';
require_once __DIR__.'/../src/Services/TicketSigner.php';
require_once __DIR__.'/../src/Services/CommandSnippets.php';
require_once __DIR__.'/../src/Services/AuditLogReader.php';

use LibreNMS\Plugins\WebSsh\Services\AccessGuard;
use LibreNMS\Plugins\WebSsh\Services\AuditLogReader;
use LibreNMS\Plugins\WebSsh\Services\CommandSnippets;
use LibreNMS\Plugins\WebSsh\Services\TargetResolver;
use LibreNMS\Plugins\WebSsh\Services\TicketSigner;

$GLOBALS['wssh_cfg'] = [
    'webssh.secret' => str_repeat('s', 40),
    'webssh.allowed_roles' => 'admin',
    'webssh.allowed_users' => 'netops',
    'webssh.default_port' => 22,
    'webssh.allow_legacy_crypto' => true,
    'webssh.device_map' => '{"12":{"host":"198.51.100.12","port":2222,"legacy":false}}',
];

function config(string $key, mixed $default = null): mixed
{
    return $GLOBALS['wssh_cfg'][$key] ?? $default;
}

function ok(bool $cond, string $label): void
{
    if (! $cond) {
        fwrite(STDERR, "FAIL {$label}\n");
        exit(1);
    }
    echo "PASS {$label}\n";
}

// 1. AccessGuard RBAC.
$admin = new class {
    public string $username = 'alice';
    public function hasRole(string $r): bool { return $r === 'admin'; }
};
$viewer = new class {
    public string $username = 'bob';
    public function hasRole(string $r): bool { return $r === 'global-read'; }
};
$explicitUser = new class {
    public string $username = 'NetOps';
    public function hasRole(string $r): bool { return false; }
};
ok(AccessGuard::canUse($admin) === true, 'admin role allowed');
ok(AccessGuard::canUse($viewer) === false, 'read-only user denied');
ok(AccessGuard::canUse($explicitUser) === true, 'explicit allowed user permitted');
ok(AccessGuard::canUse(null) === false, 'unauthenticated user denied');

$GLOBALS['wssh_cfg']['webssh.secret'] = 'too-short';
ok(AccessGuard::canUse($admin) === false, 'disabled when WEBSSH_SECRET is too short');
$GLOBALS['wssh_cfg']['webssh.secret'] = str_repeat('s', 40);

// 2. TargetResolver.
$resolver = new TargetResolver();
$t1 = $resolver->resolve((object) ['device_id' => 12, 'hostname' => 'sw12', 'ip' => inet_pton('192.0.2.12')]);
ok($t1 !== null && $t1['host'] === '198.51.100.12' && $t1['port'] === 2222 && $t1['legacy'] === false,
    'explicit device map overrides host, port, and legacy flag');

$t2 = $resolver->resolve((object) ['device_id' => 55, 'hostname' => 'sw55.lab', 'ip' => inet_pton('192.0.2.55')]);
ok($t2 !== null && $t2['host'] === '192.0.2.55' && $t2['port'] === 22 && $t2['legacy'] === true,
    'binary inet_pton device IP decoded cleanly');

$t3 = $resolver->resolve((object) ['device_id' => 56, 'hostname' => 'router1.example.net', 'ip' => null]);
ok($t3 !== null && $t3['host'] === 'router1.example.net', 'falls back to valid hostname when IP absent');

ok($resolver->resolve((object) ['device_id' => 57, 'hostname' => 'bad host;rm', 'ip' => null]) === null,
    'rejects invalid hostname');

// 3. TicketSigner.
$now = 1_700_000_000;
$issued = TicketSigner::issue([
    'uid' => 1,
    'user' => 'alice',
    'device_id' => 55,
    'hostname' => 'sw55.lab',
    'host' => '192.0.2.55',
    'port' => 22,
    'legacy' => true,
], str_repeat('s', 40), 30, $now);
$verified = TicketSigner::verify($issued['ticket'], str_repeat('s', 40), $now + 5);
ok($verified['host'] === '192.0.2.55' && $verified['device_id'] === 55 && $verified['exp'] === $now + 30,
    'TicketSigner issues and verifies HMAC-SHA256 ticket');

try {
    TicketSigner::verify($issued['ticket'], str_repeat('s', 40), $now + 31);
    ok(false, 'expired ticket rejected');
} catch (InvalidArgumentException) {
    ok(true, 'expired ticket rejected');
}

// 4. CommandSnippets.
$ros = CommandSnippets::forOs('routeros');
$aos = CommandSnippets::forOs('aos8');
ok(str_contains($ros[0]['command'], '/system') && str_contains($aos[1]['command'], 'show interfaces status'),
    'OS-aware command snippets resolve for MikroTik and OmniSwitch');

// 5. AuditLogReader + path traversal guard.
$tmp = sys_get_temp_dir().'/wssh-test-'.bin2hex(random_bytes(4));
mkdir($tmp.'/transcripts', 0750, true);
file_put_contents($tmp.'/audit.jsonl',
    json_encode(['session_id' => '11111111-2222-3333-4444-555555555555', 'device_id' => 10, 'user' => 'alice'])."\n".
    json_encode(['session_id' => 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee', 'device_id' => 20, 'user' => 'bob'])."\n"
);
file_put_contents($tmp.'/transcripts/11111111-2222-3333-4444-555555555555.log', "show version\nOK\n");

$reader = new AuditLogReader($tmp);
$all = $reader->recent(null, 10);
$dev10 = $reader->recent(10, 10);
ok(count($all) === 2 && $all[0]['device_id'] === 20 && count($dev10) === 1 && $dev10[0]['user'] === 'alice',
    'AuditLogReader returns newest-first records and filters by device_id');
ok(str_contains((string) $reader->readTranscript('11111111-2222-3333-4444-555555555555'), 'show version'),
    'AuditLogReader reads valid transcript');
ok($reader->readTranscript('../../etc/passwd') === null && $reader->readTranscript('../audit.jsonl') === null,
    'AuditLogReader blocks path traversal');

@unlink($tmp.'/transcripts/11111111-2222-3333-4444-555555555555.log');
@unlink($tmp.'/audit.jsonl');
@rmdir($tmp.'/transcripts');
@rmdir($tmp);

// 6. Bundled xterm assets present.
foreach (['xterm.min.js', 'xterm-addon-fit.min.js', 'xterm-addon-search.min.js', 'xterm.css'] as $asset) {
    ok(is_file(__DIR__.'/../resources/assets/'.$asset) && filesize(__DIR__.'/../resources/assets/'.$asset) > 500,
        "bundled asset {$asset} exists");
}

// 7. v0.2.0 UI structural checks.
$blade = (string) file_get_contents(__DIR__.'/../resources/views/device/tabs/webssh.blade.php');
ok(str_contains($blade, 'wssh-bar-disconnect') && str_contains($blade, 'wssh-search-bar')
    && str_contains($blade, 'wssh-copy-toggle') && str_contains($blade, 'wssh-paste')
    && str_contains($blade, 'beforeunload') && str_contains($blade, 'wssh_font_size'),
    'v0.2.0 terminal UX controls present (auto-collapse disconnect, search, copy-on-select, paste, leave guard, preferences)');

echo "All librenms-webssh PHP unit tests passed.\n";
