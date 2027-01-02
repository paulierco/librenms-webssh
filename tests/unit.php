<?php

declare(strict_types=1);

require_once __DIR__.'/../src/Services/TextLimit.php';
require_once __DIR__.'/../src/Services/AccessGuard.php';
require_once __DIR__.'/../src/Services/WebSshPolicy.php';
require_once __DIR__.'/../src/Services/AdhocPolicyStore.php';
require_once __DIR__.'/../src/Services/TargetResolver.php';
require_once __DIR__.'/../src/Services/TicketSigner.php';
require_once __DIR__.'/../src/Services/AuditDbStore.php';
require_once __DIR__.'/../src/Services/AuditLogReader.php';
require_once __DIR__.'/../src/Services/UserPreferences.php';
require_once __DIR__.'/../src/Services/KeyVault.php';
require_once __DIR__.'/../src/Services/JumpHostStore.php';
require_once __DIR__.'/../src/Services/SessionInitProfiles.php';
require_once __DIR__.'/../src/Services/SettingsTemplates.php';
require_once __DIR__.'/../src/Services/RedactionPolicy.php';
require_once __DIR__.'/../src/Services/SnapshotStore.php';
require_once __DIR__.'/../src/Services/TroubleshootingPlaybooks.php';

use LibreNMS\Plugins\WebSsh\Services\AccessGuard;
use LibreNMS\Plugins\WebSsh\Services\AdhocPolicyStore;
use LibreNMS\Plugins\WebSsh\Services\AuditLogReader;
use LibreNMS\Plugins\WebSsh\Services\JumpHostStore;
use LibreNMS\Plugins\WebSsh\Services\KeyVault;
use LibreNMS\Plugins\WebSsh\Services\SessionInitProfiles;
use LibreNMS\Plugins\WebSsh\Services\SettingsTemplates;
use LibreNMS\Plugins\WebSsh\Services\SnapshotStore;
use LibreNMS\Plugins\WebSsh\Services\TargetResolver;
use LibreNMS\Plugins\WebSsh\Services\TicketSigner;
use LibreNMS\Plugins\WebSsh\Services\TroubleshootingPlaybooks;
use LibreNMS\Plugins\WebSsh\Services\UserPreferences;

$GLOBALS['wssh_cfg'] = [
    'webssh.secret' => str_repeat('s', 40),
    'webssh.allowed_roles' => 'admin',
    'webssh.allowed_users' => 'netops',
    'webssh.default_port' => 22,
    'webssh.allow_legacy_crypto' => true,
    'webssh.device_map' => '{"12":{"host":"198.51.100.12","port":2222,"legacy":false,"jump":"dc1"}}',
    'webssh.jump_hosts' => '{"dc1":{"name":"DC1 Bastion","host":"10.0.0.1","port":2222,"username":"bastion"}}',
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

// 7. v0.3.0: Admin vs non-admin session visibility + UserPreferences validation & OS filtering.
$nonAdmin = new class {
    public int $user_id = 5;
    public string $username = 'netops';
    public function hasRole(string $r): bool { return false; }
};
$aliceSession = ['uid' => 1, 'user' => 'alice', 'session_id' => '11111111-2222-3333-4444-555555555555'];
$netopsSession = ['uid' => 5, 'user' => 'netops', 'session_id' => '22222222-2222-3333-4444-555555555555'];
ok(AccessGuard::isAdmin($admin) === true && AccessGuard::isAdmin($nonAdmin) === false,
    'AccessGuard distinguishes admin vs non-admin WebSSH users');
ok(AccessGuard::canViewSession($admin, $netopsSession) === true
    && AccessGuard::canViewSession($nonAdmin, $netopsSession) === true
    && AccessGuard::canViewSession($nonAdmin, $aliceSession) === false,
    'admins see all sessions while non-admins see only their own');

$normSettings = UserPreferences::normalizeSettings([
    'default_username' => '  opsadmin ',
    'font_size' => 99,
    'theme' => 'solarized-dark',
    'copy_on_select' => false,
]);
ok($normSettings['default_username'] === 'opsadmin' && $normSettings['font_size'] === 22
    && $normSettings['theme'] === 'solarized-dark' && $normSettings['copy_on_select'] === false,
    'UserPreferences::normalizeSettings clamps font size and validates theme/username');

// 8. v0.2.0 / v0.3.0 UI structural checks.
$blade = (string) file_get_contents(__DIR__.'/../resources/views/device/tabs/webssh.blade.php');
$modalBlade = (string) file_get_contents(__DIR__.'/../resources/views/partials/transcript-modal.blade.php');
ok(str_contains($blade, 'wssh-bar-disconnect') && str_contains($blade, 'wssh-search-bar')
    && str_contains($blade, 'wssh-copy-toggle') && str_contains($blade, 'wssh-paste')
    && str_contains($blade, 'beforeunload') && str_contains($blade, 'wssh-prefs-form')
    && str_contains($blade, 'wssh-timer')
    && str_contains($modalBlade, 'wssh-transcript-modal'),
    'v0.3.0 UI controls present (My settings, themes, timer, live history, transcript modal)');

// 9. v0.4.0: KeyVault AES-256-GCM encryption, AAD binding, and key validation.
$fakePem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----";
$meta = KeyVault::validateKeyMaterial('Core switch key', $fakePem);
ok($meta['name'] === 'Core switch key' && str_starts_with($meta['fingerprint'], 'sha256:') && $meta['encrypted'] === false,
    'KeyVault validates OpenSSH private key material');
$enc = KeyVault::encryptBlob($fakePem, str_repeat('s', 40), 'webssh-key-vault-v1', 'uid:1:key:abc');
ok(KeyVault::decryptBlob($enc, str_repeat('s', 40), 'webssh-key-vault-v1', 'uid:1:key:abc') === $fakePem,
    'KeyVault AES-256-GCM round-trips cleanly');
try {
    KeyVault::decryptBlob($enc, str_repeat('s', 40), 'webssh-key-vault-v1', 'uid:2:key:abc');
    ok(false, 'KeyVault rejects mismatched user AAD');
} catch (RuntimeException) {
    ok(true, 'KeyVault rejects mismatched user AAD');
}
ok(str_contains($blade, 'wssh-vault-form') && str_contains($blade, 'wssh-saved-key') && str_contains($blade, 'wssh-save-key-check'),
    'v0.4.0 Saved SSH Key UI and encrypted key manager present');

// 10. v0.5.0: JumpHostStore validation, global jump hosts, ticket jump claim, and TargetResolver default jump.
$origAp10 = $GLOBALS['wssh_cfg']['webssh.allowed_ports'] ?? '22';
$GLOBALS['wssh_cfg']['webssh.allowed_ports'] = '22,2222';
$vJump = JumpHostStore::validate(['name' => 'Core Bastion', 'host' => '10.10.0.1', 'port' => 2222, 'username' => 'netops']);
$GLOBALS['wssh_cfg']['webssh.allowed_ports'] = $origAp10;
ok($vJump['name'] === 'Core Bastion' && $vJump['host'] === '10.10.0.1' && $vJump['port'] === 2222 && $vJump['username'] === 'netops',
    'JumpHostStore::validate normalizes valid jump host');
try {
    JumpHostStore::validate(['name' => 'Bad', 'host' => 'bad host!!', 'port' => 22]);
    ok(false, 'JumpHostStore rejects invalid hostname');
} catch (InvalidArgumentException) {
    ok(true, 'JumpHostStore rejects invalid hostname');
}
$gJumps = (new JumpHostStore())->globalHosts();
ok(count($gJumps) === 1 && $gJumps[0]['id'] === 'global:dc1' && $gJumps[0]['port'] === 2222,
    'JumpHostStore::globalHosts parses WEBSSH_JUMP_HOSTS');
$jumpTicket = TicketSigner::issue([
    'uid' => 1, 'user' => 'admin', 'device_id' => 12, 'hostname' => 'sw1',
    'host' => '198.51.100.12', 'port' => 2222, 'legacy' => false,
    'jump' => ['host' => '10.0.0.1', 'port' => 2222],
], $GLOBALS['wssh_cfg']['webssh.secret'], 30);
$verifiedJump = TicketSigner::verify($jumpTicket['ticket'], $GLOBALS['wssh_cfg']['webssh.secret']);
ok(is_array($verifiedJump) && ($verifiedJump['jump']['host'] ?? '') === '10.0.0.1' && ($verifiedJump['jump']['port'] ?? 0) === 2222,
    'TicketSigner signs and verifies optional jump host claim');
$mappedDev = new stdClass();
$mappedDev->device_id = 12;
$mappedDev->hostname = 'sw12';
$mappedDev->os = 'ios';
$resolvedMapped = (new TargetResolver())->resolve($mappedDev);
ok(($resolvedMapped['jump'] ?? '') === 'global:dc1', 'TargetResolver picks up default jump host from WEBSSH_DEVICE_MAP');
ok(str_contains($blade, 'wssh-jump') && str_contains($blade, 'wssh-jump-form') && str_contains($blade, 'wssh-jump-same'),
    'v0.5.0 Jump Host selector, credentials panel, and My jump hosts manager present');

// 11. v0.5.1: Registered LibreNMS device OS list includes current device OS.
$regList = (new UserPreferences())->registeredOsList('fortigate');
ok(isset($regList['fortigate']), 'UserPreferences::registeredOsList includes current device OS');
ok(str_contains($blade, 'Registered LibreNMS device OSes'), 'v0.5.1 registered OS optgroup present in OS username form');

// 12. v0.5.2: Per-OS & per-device SSH username resolution rules.
$rAos = UserPreferences::validateOsUsernameRule(['os' => 'aos', 'mode' => 'librenms']);
$rLinux = UserPreferences::validateOsUsernameRule(['os' => 'linux', 'mode' => 'custom', 'username' => 'root']);
$rAos8 = UserPreferences::validateOsUsernameRule(['os' => 'aos8', 'mode' => 'custom', 'username' => 'switchadmin']);
$baseSettings = UserPreferences::normalizeSettings(['default_username' => 'fallbackuser']);
ok(UserPreferences::resolveUsernameForDevice([$rAos, $rLinux], $baseSettings, 'aos6', 'paul.radius') === 'paul.radius',
    'OS family librenms-user rule resolves to logged-in LibreNMS/RADIUS username');
ok(UserPreferences::resolveUsernameForDevice([$rAos, $rLinux, $rAos8], $baseSettings, 'aos8', 'paul.radius') === 'switchadmin',
    'Exact OS username rule takes priority over OS family rule');
ok(UserPreferences::resolveUsernameForDevice([$rAos, $rLinux], $baseSettings, 'linux', 'paul.radius') === 'root',
    'Custom OS username rule resolves to configured custom username');
ok(UserPreferences::resolveUsernameForDevice([], $baseSettings, 'junos', 'paul.radius', '@librenms') === 'paul.radius',
    'WEBSSH_DEVICE_MAP @librenms username override resolves to logged-in LibreNMS username');
ok(UserPreferences::resolveUsernameForDevice([], $baseSettings, 'junos', 'paul.radius') === 'fallbackuser',
    'Falls back to user default SSH username when no OS or device rule matches');
ok(str_contains($blade, 'wssh-osuser-form') && str_contains($blade, 'wssh-ou-mode'),
    'v0.5.2 SSH username by device OS UI present');

// 13. v0.5.3: Standalone WebSSH — My Settings page and Overview -> Plugins menu hook.
$settingsBlade = (string) file_get_contents(__DIR__.'/../resources/views/settings/index.blade.php');
$menuSettingsBlade = (string) file_get_contents(__DIR__.'/../resources/views/hooks/menu-settings.blade.php');
ok(str_contains($settingsBlade, 'data-webssh-settings-page')
    && str_contains($settingsBlade, 'wssh-osuser-form')
    && str_contains($settingsBlade, 'wssh-vault-form')
    && str_contains($settingsBlade, 'wssh-jump-form')
    && str_contains($menuSettingsBlade, 'WebSSH — My Settings'),
    'v0.5.3 standalone WebSSH — My Settings page and Plugins menu entry present');

// 14. v0.6.0: Settings backup/import validation and shared team templates CRUD.
$tplFile = sys_get_temp_dir().'/webssh-tpl-test-'.bin2hex(random_bytes(4)).'.json';
$tplSvc = new SettingsTemplates();
$sampleBundle = [
    'schema' => SettingsTemplates::SCHEMA,
    'settings' => ['theme' => 'solarized-dark', 'font_size' => 14, 'copy_on_select' => true, 'default_username' => ''],
    'os_usernames' => [['os' => 'aos', 'mode' => 'librenms'], ['os' => 'linux', 'mode' => 'custom', 'username' => 'root']],
    'jump_hosts' => [['name' => 'DC1', 'host' => '10.0.0.1', 'port' => 22, 'username' => 'netops']],
];
$validatedBundle = SettingsTemplates::validateBundle($sampleBundle);
ok(count($validatedBundle['os_usernames']) === 2 && count($validatedBundle['jump_hosts']) === 1,
    'SettingsTemplates::validateBundle validates settings, OS rules, and jump hosts');
$savedTpl = $tplSvc->saveTemplate('NetOps Standard', 'RADIUS + switch commands', 'admin', $sampleBundle, $tplFile);
$listedTpls = $tplSvc->listTemplates($tplFile);
ok(count($listedTpls) === 1 && $listedTpls[0]['name'] === 'NetOps Standard' && $tplSvc->findTemplate($savedTpl['id'], $tplFile) !== null,
    'SettingsTemplates saves, lists, and finds shared team templates');
ok($tplSvc->deleteTemplate($savedTpl['id'], $tplFile) === true && count($tplSvc->listTemplates($tplFile)) === 0,
    'SettingsTemplates deletes shared team templates cleanly');
@unlink($tplFile);
ok(str_contains($settingsBlade, 'wssh-import-form') && str_contains($settingsBlade, 'wssh-tpl-form') && str_contains($settingsBlade, 'wssh-templates-table'),
    'v0.6.0 Backup, Import & Shared Team Templates UI present');

$itermSettings = UserPreferences::normalizeSettings(['theme' => 'iterm2-dark']);
ok($itermSettings['theme'] === 'iterm2-dark' && str_contains($blade, "'iterm2-dark'"),
    'v0.6.1 iTerm2 Dark 16-color terminal theme supported');

// 15. v0.7.0: Auto-jump CIDR matching, jump saved_key_id, ticket reason claim, and UI structural checks.
$jhAuto = JumpHostStore::validate([
    'name' => 'DC2 Bastion', 'host' => '10.0.0.2', 'port' => 22,
    'username' => 'netops', 'saved_key_id' => 'abcdef0123456789', 'auto_subnets' => '10.50.0.0/16, 192.168.4.0/24',
]);
ok($jhAuto['saved_key_id'] === 'abcdef0123456789' && $jhAuto['auto_subnets'] === '10.50.0.0/16, 192.168.4.0/24',
    'JumpHostStore validates saved_key_id and auto_subnets CIDR list');
ok(JumpHostStore::matchAutoJump([$jhAuto], '10.50.12.34') === $jhAuto['id']
    && JumpHostStore::matchAutoJump([$jhAuto], '192.168.4.247') === $jhAuto['id']
    && JumpHostStore::matchAutoJump([$jhAuto], '172.16.1.1') === null,
    'JumpHostStore::matchAutoJump matches target IPv4 against CIDR subnets');
$reasonTicket = TicketSigner::issue([
    'uid' => 1, 'user' => 'paul', 'device_id' => 42, 'hostname' => 'sw42',
    'host' => '10.50.12.34', 'port' => 22, 'legacy' => false, 'reason' => 'CHG-1245',
], $GLOBALS['wssh_cfg']['webssh.secret'], 30);
$verifiedReason = TicketSigner::verify($reasonTicket['ticket'], $GLOBALS['wssh_cfg']['webssh.secret']);
ok(($verifiedReason['reason'] ?? '') === 'CHG-1245', 'TicketSigner signs and verifies optional reason/ticket claim');
$auditBlade = (string) file_get_contents(__DIR__.'/../resources/views/audit/index.blade.php');
ok(str_contains($blade, 'wssh-reason') && str_contains($blade, 'wssh-hostkey-banner')
    && str_contains($blade, 'wssh-session-strip') && str_contains($blade, 'wssh-sftp-drawer')
    && str_contains($blade, 'wssh-bar-reconnect') && str_contains($auditBlade, 'wssh-active-panel'),
    'v0.7.0 UI controls present (reason, TOFU hostkey banner, multi-tab, reconnect, SFTP drawer, active sessions)');

// 16. v0.8.0: iTerm2 JSON theme parser, danger_guard setting, watch ticket, and bulk/watch/CSV UI checks.
$parsedIterm = UserPreferences::parseIterm2Json([
    'Name' => 'My Dark',
    'Background Color (Dark)' => ['Red Component' => 0.080688, 'Green Component' => 0.099111, 'Blue Component' => 0.121033],
    'Foreground Color (Dark)' => ['Red Component' => 0.861979, 'Green Component' => 0.861999, 'Blue Component' => 0.861989],
    'Ansi 2 Color (Dark)' => ['Red Component' => 0, 'Green Component' => 0.760784, 'Blue Component' => 0],
]);
ok($parsedIterm['background'] === '#15191f' && $parsedIterm['foreground'] === '#dcdcdc' && $parsedIterm['green'] === '#00c200' && $parsedIterm['name'] === 'My Dark',
    'UserPreferences::parseIterm2Json converts iTerm2 sRGB profile into xterm.js hex palette');
$dgSettings = UserPreferences::normalizeSettings(['danger_guard' => false]);
ok($dgSettings['danger_guard'] === false && UserPreferences::defaults()['danger_guard'] === true,
    'UserPreferences danger_guard defaults to true and respects boolean toggle');
$watchTkt = TicketSigner::issueWatchTicket(1, 'admin', '12345678-1234-1234-1234-1234567890ab', $GLOBALS['wssh_cfg']['webssh.secret'], 30);
$verifiedWatch = TicketSigner::verify($watchTkt['ticket'], $GLOBALS['wssh_cfg']['webssh.secret']);
ok(($verifiedWatch['mode'] ?? '') === 'watch' && ($verifiedWatch['watch_session_id'] ?? '') === '12345678-1234-1234-1234-1234567890ab',
    'TicketSigner::issueWatchTicket signs and verifies admin watch ticket');
$bulkBlade = (string) file_get_contents(__DIR__.'/../resources/views/bulk/index.blade.php');
ok(str_contains($blade, 'wssh-device-search') && str_contains($blade, 'wssh-broadcast')
    && str_contains($blade, 'handleTerminalData') && str_contains($settingsBlade, 'wssh-iterm-form')
    && str_contains($auditBlade, 'wssh-watch-modal') && str_contains($auditBlade, 'Export CSV')
    && str_contains($bulkBlade, 'wssh-bulk-form'),
    'v0.8.0 UI controls present (multi-device search, broadcast, danger guard, iTerm2 importer, live watch, CSV export, bulk runner)');

ok(str_contains($blade, 'wssh-device-active-banner') && str_contains($blade, 'wssh-watch-modal') && str_contains($blade, 'Watch live (Read-only)'),
    'v0.8.1 device SSH tab active-session banner and read-only Watch monitor present');
ok(str_contains($blade, 'wssh-split-toggle') && str_contains($blade, 'updateSplitLayout'),
    'v0.8.5 side-by-side split-screen terminal toggle present');
$sbSettings = UserPreferences::normalizeSettings(['scrollback' => 999999]);
ok($sbSettings['scrollback'] === 50000 && UserPreferences::defaults()['scrollback'] === 20000,
    'v0.8.6 configurable scrollback defaults to 20000 and clamps to 1000..50000');
ok(UserPreferences::resolveUsernameForDevice([$rAos], $baseSettings, 'aos6', 'paul.radius', null, 'custom-sw-user') === 'custom-sw-user',
    'v0.8.10 remembered per-device username takes top priority over OS/default rules');

$adminTrustTicket = TicketSigner::issue([
    'uid' => 1, 'user' => 'admin', 'device_id' => 42, 'hostname' => 'sw42',
    'host' => '10.0.0.1', 'port' => 22, 'legacy' => false, 'allow_trust_new_hostkey' => true,
], $GLOBALS['wssh_cfg']['webssh.secret'], 30);
$verifiedTrust = TicketSigner::verify($adminTrustTicket['ticket'], $GLOBALS['wssh_cfg']['webssh.secret']);
ok(! empty($verifiedTrust['allow_trust_new_hostkey']),
    'v0.8.20 TicketSigner encodes server-side allow_trust_new_hostkey claim');

// 17. v0.9.0: Global Network SSH Workspace layout validation and UI checks.
$wsValid = UserPreferences::validateWorkspace([
    'name' => 'Core Routers',
    'layout' => 'grid',
    'device_ids' => [10, '20', 0, -5, 30],
]);
ok($wsValid['name'] === 'Core Routers' && $wsValid['layout'] === 'grid' && $wsValid['device_ids'] === [10, 20, 30] && preg_match('/\A[a-f0-9]{16}\z/', $wsValid['id']) === 1,
    'v0.9.0 UserPreferences::validateWorkspace validates named workspace layout and device IDs');
$wsBadThrown = false;
try {
    UserPreferences::validateWorkspace(['name' => 'Empty', 'layout' => 'split', 'device_ids' => []]);
} catch (InvalidArgumentException) {
    $wsBadThrown = true;
}
ok($wsBadThrown, 'v0.9.0 UserPreferences::validateWorkspace rejects workspace with zero devices');
$wsFallbackLayout = UserPreferences::validateWorkspace(['name' => 'Fallback', 'layout' => 'bogus', 'device_ids' => [1]]);
ok($wsFallbackLayout['layout'] === 'single', 'v0.9.0 UserPreferences::validateWorkspace falls back unknown layout to single');

$wsBlade = (string) file_get_contents(__DIR__.'/../resources/views/workspace/index.blade.php');
ok(str_contains($wsBlade, 'data-webssh-workspace')
    && str_contains($wsBlade, 'wssh-ws-sidebar')
    && str_contains($wsBlade, 'wssh-ws-tabs')
    && str_contains($wsBlade, 'wssh-ws-saved')
    && str_contains($wsBlade, 'wssh-ws-disconnect-all')
    && str_contains($wsBlade, 'wssh-ws-close-all')
    && str_contains($wsBlade, 'draggable')
    && str_contains($wsBlade, "type: 'input'")
    && str_contains($wsBlade, "msg.type === 'output'")
    && str_contains($wsBlade, "msg.type === 'connected'")
    && str_contains($wsBlade, 'kbd_interactive_response'),
    'v0.9.1 Network SSH Workspace view contains sidebar, draggable tabs, named workspaces, WS protocol alignment, and OTP prompt handler');
ok(str_contains($bulkBlade, 'groupBaseUrl') && str_contains($bulkBlade, 'ensureDeviceCheckbox'),
    'v0.9.1 Bulk Runner dynamically fetches Device Group members server-side beyond the initial 400 devices');

// 18. v0.10.0: Auto-pagination OS profiles, Bulk shell mode, and Enhanced SSH Diagnostics Timeline.
ok(SessionInitProfiles::resolve('ios') === 'terminal length 0'
    && SessionInitProfiles::resolve('junos') === 'set cli screen-length 0'
    && SessionInitProfiles::resolve('procurve') === 'no page'
    && SessionInitProfiles::resolve('fortigate') === ''
    && SessionInitProfiles::resolve('aos8', ['aos8' => 'no paging']) === 'no paging',
    'v0.10.0 SessionInitProfiles resolves safe OS pagination-disable commands and supports overrides');
$pSettings = UserPreferences::normalizeSettings(['auto_disable_paging' => true, 'bell_mode' => 'sound']);
ok($pSettings['auto_disable_paging'] === true && $pSettings['bell_mode'] === 'sound',
    'v0.10.0 UserPreferences normalizes auto_disable_paging and bell_mode');
ok(str_contains($bulkBlade, 'wssh-bulk-mode') && str_contains($bulkBlade, 'wssh-bulk-autopaging')
    && str_contains($wsBlade, 'wssh-ws-diag-card') && str_contains($wsBlade, 'Possible cause:'),
    'v0.10.0 UI includes Bulk execution mode / auto-pagination and Workspace Connection Diagnostics Timeline');

// 19. v0.11.0: Terminal UX Pack checks.
ok(str_contains($wsBlade, 'confirmSafePaste')
    && str_contains($wsBlade, 'wssh-ws-rtt-badge')
    && str_contains($wsBlade, 'wssh-ws-find-all')
    && str_contains($wsBlade, 'wssh-ws-history-bar')
    && str_contains($wsBlade, 'wssh-ws-bookmark-btn')
    && str_contains($wsBlade, 'wssh-ws-ts-btn')
    && str_contains($wsBlade, 'playBellChime')
    && str_contains($wsBlade, '-selection.log'),
    'v0.11.0 Terminal UX Pack controls present (paste guard, RTT badge, all-tabs search, history, bookmarks, timestamps, bell, selection export)');

// 20. v0.12.0: Collaborative session sharing tickets and explicit consent UI.
$shareInv = TicketSigner::issueShareInvite(1, 'paul', '12345678-1234-1234-1234-1234567890ab', 42, 'core-sw1', 'rw', $GLOBALS['wssh_cfg']['webssh.secret'], 1800);
$verifiedInv = TicketSigner::verify($shareInv['token'], $GLOBALS['wssh_cfg']['webssh.secret']);
ok(($verifiedInv['mode'] ?? '') === 'share_invite' && ($verifiedInv['access'] ?? '') === 'rw' && ($verifiedInv['device_id'] ?? 0) === 42,
    'v0.12.0 TicketSigner::issueShareInvite signs and verifies temporary share invite token');
$collabTkt = TicketSigner::issueCollabTicket(7, 'colleague', '12345678-1234-1234-1234-1234567890ab', 'ro', $GLOBALS['wssh_cfg']['webssh.secret'], 30);
$verifiedCollab = TicketSigner::verify($collabTkt['ticket'], $GLOBALS['wssh_cfg']['webssh.secret']);
ok(($verifiedCollab['mode'] ?? '') === 'collab' && ($verifiedCollab['access'] ?? '') === 'ro',
    'v0.12.0 TicketSigner::issueCollabTicket signs and verifies single-use collaborative WS ticket');
$joinBlade = (string) file_get_contents(__DIR__.'/../resources/views/share/join.blade.php');
ok(str_contains($joinBlade, 'data-webssh-collab-page') && str_contains($wsBlade, 'wssh-ws-share-btn')
    && str_contains($wsBlade, 'wssh-ws-collab-approve') && str_contains($wsBlade, 'wssh-ws-collab-revoke'),
    'v0.12.0 Collaborative sharing UI includes Share link, explicit owner Approve/Deny consent, Revoke, and join page');

// 21. v0.13.0: Vendor-aware troubleshooting playbooks, LLDP neighbors, snapshots & diff, port deep-link.
ok(TroubleshootingPlaybooks::profileForOs('aos6') === 'aos6'
    && TroubleshootingPlaybooks::profileForOs('aos8') === 'aos8'
    && TroubleshootingPlaybooks::profileForOs('iosxe') === 'ios'
    && TroubleshootingPlaybooks::profileForOs('junos') === 'junos'
    && TroubleshootingPlaybooks::profileForOs('routeros') === 'routeros',
    'v0.13.0 TroubleshootingPlaybooks separates AOS 6 vs AOS 8, Cisco IOS, Junos, and RouterOS');
$aos6Pb = TroubleshootingPlaybooks::forOs('aos6');
$aos8Pb = TroubleshootingPlaybooks::forOs('aos8');
ok(count($aos6Pb) === 8 && count($aos8Pb) === 8
    && str_contains(implode(' ', $aos6Pb[1]['commands']), '802.1x')
    && str_contains(implode(' ', $aos8Pb[1]['commands']), 'unp'),
    'v0.13.0 AOS 6 and AOS 8 have distinct NAC/802.1X vs UNP troubleshooting commands');
ok(str_contains($wsBlade, 'wssh-ws-playbooks')
    && str_contains($wsBlade, 'wssh-ws-neighbors-section')
    && str_contains($wsBlade, 'wssh-ws-snap-btn')
    && str_contains($wsBlade, 'wssh-ws-diff-modal')
    && str_contains($wsBlade, 'normalizeDiffLine'),
    'v0.13.0 Workspace UI includes playbooks, LLDP neighbors sidebar, snapshots, and side-by-side diff modal');

// 22. v0.13.4: Explicit OS registry regression matrix (aoscx/nxos/iosxr/eos) + broadcast permission & safety controls.
$osMatrix = [
    'aos6' => 'aos6',
    'aos7' => 'aos8',
    'aos8' => 'aos8',
    'aoscx' => 'aoscx',
    'arubaos-cx' => 'aoscx',
    'procurve' => 'procurve',
    'ios' => 'ios',
    'iosxe' => 'ios',
    'iosxr' => 'iosxr',
    'nxos' => 'nxos',
    'arista_eos' => 'eos',
    'eos' => 'eos',
    'junos' => 'junos',
    'routeros' => 'routeros',
    'linux' => 'linux',
    'ubuntu' => 'linux',
    'proxmox' => 'linux',
    'fortigate' => 'generic',
];
foreach ($osMatrix as $osSlug => $expectedProfile) {
    ok(TroubleshootingPlaybooks::profileForOs($osSlug) === $expectedProfile,
        "v0.13.4 OS registry maps {$osSlug} -> {$expectedProfile}");
}
ok(! UserPreferences::osMatchesFamily('aos', 'aoscx') && ! UserPreferences::osMatchesFamily('aos', 'arubaos-cx'),
    'v0.13.4 UserPreferences::osMatchesFamily does not match Aruba AOS-CX as Alcatel AOS');
$GLOBALS['wssh_cfg']['webssh.allow_broadcast'] = false;
ok(! AccessGuard::canBroadcast($admin), 'v0.13.4 AccessGuard::canBroadcast respects WEBSSH_ALLOW_BROADCAST=false');
$GLOBALS['wssh_cfg']['webssh.allow_broadcast'] = true;
$GLOBALS['wssh_cfg']['webssh.broadcast_roles'] = 'admin';
ok(AccessGuard::canBroadcast($admin) && ! AccessGuard::canBroadcast($explicitUser),
    'v0.13.4 AccessGuard::canBroadcast enforces WEBSSH_BROADCAST_ROLES');
ok(str_contains($wsBlade, 'wssh-ws-broadcast-banner')
    && str_contains($wsBlade, 'is-broadcast-target')
    && str_contains($wsBlade, 'cancelBroadcastIfTargetsChanged'),
    'v0.13.4 Workspace includes persistent Broadcast warning banner, per-pane indicators, and auto-cancel on target change');

// 23. v0.14.0: Persistent Historical Diagnostic Snapshots (SnapshotStore) and Diff Export UI.
$snapTmp = sys_get_temp_dir().'/webssh-snap-test-'.bin2hex(random_bytes(4));
$snapStore = new SnapshotStore($snapTmp);
$snapBefore = $snapStore->save([
    'device_id' => 77, 'hostname' => 'core-sw1', 'os' => 'aos8',
    'label' => 'Before firmware 8.9R4', 'tag' => 'before', 'uid' => 1, 'user' => 'paul',
    'text' => "\x1b[32mSystem: 8.8R1\x1b[0m\r\nVLAN 100 active\r\n",
]);
$snapAfter = $snapStore->save([
    'device_id' => 77, 'hostname' => 'core-sw1', 'os' => 'aos8',
    'label' => 'After firmware 8.9R4', 'tag' => 'after', 'uid' => 1, 'user' => 'paul',
    'text' => "System: 8.9R4\nVLAN 100 active\n",
]);
$snapList = $snapStore->listForDevice(77);
ok(count($snapList) === 2 && $snapBefore['text'] === "System: 8.8R1\nVLAN 100 active\n" && $snapStore->find('../etc/passwd') === null,
    'v0.14.0 SnapshotStore persists ANSI-stripped snapshots, lists per device, and blocks path traversal');
ok($snapStore->delete($snapBefore['id']) && count($snapStore->listForDevice(77)) === 1,
    'v0.14.0 SnapshotStore deletes snapshots cleanly');
@unlink($snapTmp.'/'.$snapAfter['id'].'.json');
@rmdir($snapTmp);
ok(str_contains($wsBlade, 'loadSavedSnapshotsForOpenDevices')
    && str_contains($wsBlade, 'wssh-ws-diff-export')
    && str_contains($wsBlade, 'wssh-ws-diff-del-left')
    && str_contains($wsBlade, 'wssh-ws-diff-stats'),
    'v0.14.0 Workspace UI loads historical server snapshots, shows diff stats, exports diff, and deletes snapshots');

// 24. v0.15.0: Admin-configurable Ad-hoc Quick Connect Policy (CIDR, port, loopback/metadata block, DNS pinning).
$adhocFile = sys_get_temp_dir().'/webssh-adhoc-test-'.bin2hex(random_bytes(4)).'.json';
$adhocStore = new AdhocPolicyStore($adhocFile);
ok($adhocStore->get()['enabled'] === false && ! $adhocStore->canUser($admin),
    'v0.15.0 AdhocPolicyStore is disabled by default');
$savedAdhoc = $adhocStore->save([
    'enabled' => true,
    'allowed_cidrs' => '10.0.0.0/8, 192.168.4.0/24',
    'allowed_ports' => '22, 2222',
    'allowed_roles' => 'admin',
    'require_reason' => true,
]);
ok($savedAdhoc['enabled'] === true && $adhocStore->canUser($admin) && ! $adhocStore->canUser($explicitUser),
    'v0.15.0 AdhocPolicyStore saves policy and enforces allowed_roles');
$validTarget = $adhocStore->validateTarget('192.168.4.55', 2222, $savedAdhoc);
ok($validTarget['ip'] === '192.168.4.55' && $validTarget['port'] === 2222,
    'v0.15.0 AdhocPolicyStore allows IP inside configured CIDR and port allowlist');
$blockedOutside = false;
try { $adhocStore->validateTarget('8.8.8.8', 22, $savedAdhoc); } catch (InvalidArgumentException) { $blockedOutside = true; }
ok($blockedOutside, 'v0.15.0 AdhocPolicyStore blocks IP outside allowed CIDRs');
$blockedLoopback = false;
try {
    $adhocStore->validateTarget('127.0.0.1', 22, array_merge($savedAdhoc, ['allowed_cidrs' => '0.0.0.0/0']));
} catch (InvalidArgumentException) { $blockedLoopback = true; }
ok($blockedLoopback, 'v0.15.0 AdhocPolicyStore always hard-blocks loopback even under 0.0.0.0/0');
$blockedMeta = false;
try {
    $adhocStore->validateTarget('evil.local', 22, array_merge($savedAdhoc, ['allowed_cidrs' => '0.0.0.0/0']), static fn (): array => ['169.254.169.254']);
} catch (InvalidArgumentException) { $blockedMeta = true; }
ok($blockedMeta, 'v0.15.0 AdhocPolicyStore blocks DNS resolving to cloud metadata 169.254.169.254');
$blockedPort = false;
try { $adhocStore->validateTarget('10.1.1.1', 23, $savedAdhoc); } catch (InvalidArgumentException) { $blockedPort = true; }
ok($blockedPort, 'v0.15.0 AdhocPolicyStore rejects disallowed TCP ports');
@unlink($adhocFile);
ok(str_contains($settingsBlade, 'wssh-adhoc-policy-form') && str_contains($wsBlade, 'wssh-ws-adhoc-btn'),
    'v0.15.0 Admin Ad-hoc Policy settings card and Workspace Quick Connect button present');

// 25. v0.15.1: F2 fixes, S1 port allowlist, S2 bulk gate, IPv4-mapped loopback block, R2/R3/R5 hygiene.
ok(str_contains($wsBlade, "msg.type === 'sftp_file'") && str_contains($wsBlade, "msg.type === 'sftp_uploaded'")
    && ! str_contains($wsBlade, "msg.type === 'sftp_download'") && ! str_contains($wsBlade, "msg.type === 'sftp_upload_ok'"),
    'v0.15.1 F2 workspace SFTP handlers match proxy message types');
$GLOBALS['wssh_cfg']['webssh.allowed_ports'] = '22,2222';
ok(TargetResolver::isPortAllowed(22, 22, $explicitUser)
    && TargetResolver::isPortAllowed(2222, 22, $explicitUser)
    && TargetResolver::isPortAllowed(2200, 2200, $explicitUser)
    && ! TargetResolver::isPortAllowed(3306, 22, $explicitUser)
    && TargetResolver::isPortAllowed(3306, 22, $admin),
    'v0.15.1 S1 TargetResolver::isPortAllowed blocks arbitrary port overrides for non-admins');
$GLOBALS['wssh_cfg']['webssh.broadcast_roles'] = 'admin';
$GLOBALS['wssh_cfg']['webssh.bulk_roles'] = '';
ok(AccessGuard::canBulk($admin) && ! AccessGuard::canBulk($explicitUser),
    'v0.15.1 S2 AccessGuard::canBulk inherits WEBSSH_BROADCAST_ROLES');
$GLOBALS['wssh_cfg']['webssh.bulk_roles'] = 'netops';
$GLOBALS['wssh_cfg']['webssh.broadcast_roles'] = 'admin';
ok(! AccessGuard::canBulk($admin),
    'v0.15.1 S2 AccessGuard::canBulk honors explicit WEBSSH_BULK_ROLES');
$GLOBALS['wssh_cfg']['webssh.bulk_roles'] = '';
$GLOBALS['wssh_cfg']['webssh.broadcast_roles'] = '';
ok(AdhocPolicyStore::isHardBlockedIp('::ffff:127.0.0.1') && AdhocPolicyStore::isHardBlockedIp('::ffff:169.254.169.254'),
    'v0.15.1 AdhocPolicyStore hard-blocks IPv4-mapped IPv6 loopback and metadata addresses');
$repoRoot = dirname(__DIR__);
$commonJsPath = $repoRoot.'/resources/assets/webssh-common.js';
$commonJs = is_file($commonJsPath) ? (string) file_get_contents($commonJsPath) : '';
ok(str_contains($blade, 'if (s.ws !== sock) return;')
    && str_contains($wsBlade, 'if (s.ws !== ws) return;')
    && str_contains($commonJs, "execCommand('copy')")
    && str_contains($wsBlade, 'WSSH.copyText')
    && str_contains($blade, 'WSSH.copyText')
    && str_contains($blade, 'clearConnectSecrets')
    && str_contains($wsBlade, 'clearWorkspaceSecrets'),
    'v0.15.1 R2/R3/R5 reconnect guards, secret clearing, and plain-HTTP copy fallback present');

// 26. v0.16.0: S4 audit event filtering, S5 vault key & ticket typ, R1 config & route throttling, shared JS asset.
$auditS4Dir = sys_get_temp_dir().'/webssh-audit-s4-'.bin2hex(random_bytes(4));
mkdir($auditS4Dir, 0700, true);
$s4Lines = [
    json_encode(['event' => 'session_start', 'session_id' => '11111111-1111-1111-1111-111111111111', 'uid' => 1, 'user' => 'admin', 'device_id' => 5, 'hostname' => 'sw1', 'started_at' => '2026-12-20T10:00:00Z']),
    json_encode(['event' => 'session_end', 'session_id' => '11111111-1111-1111-1111-111111111111', 'uid' => 1, 'user' => 'admin', 'device_id' => 5, 'hostname' => 'sw1', 'duration_s' => 42, 'status' => 'client_closed', 'started_at' => '2026-12-20T10:00:00Z']),
    json_encode(['session_id' => '22222222-2222-2222-2222-222222222222', 'uid' => 2, 'user' => 'bob', 'device_id' => 5, 'hostname' => 'sw1', 'duration_s' => 10, 'status' => 'closed']),
    json_encode(['event' => 'bulk_exec', 'uid' => 1, 'user' => 'admin', 'device_id' => 5, 'hostname' => 'sw1', 'command' => 'show version', 'ok' => true]),
    json_encode(['event' => 'sftp_upload', 'session_id' => '11111111-1111-1111-1111-111111111111', 'uid' => 1, 'user' => 'admin', 'device_id' => 5, 'path' => '/tmp/a', 'size' => 12, 'ok' => true]),
    json_encode(['event' => 'sftp_download', 'session_id' => '11111111-1111-1111-1111-111111111111', 'uid' => 1, 'user' => 'admin', 'device_id' => 5, 'path' => '/tmp/b', 'size' => 34, 'ok' => true]),
    json_encode(['event' => 'collab_approved', 'uid' => 1, 'user' => 'admin', 'device_id' => 5, 'collab_user' => 'bob']),
    json_encode(['event' => 'hostkey_replaced', 'uid' => 1, 'user' => 'admin', 'device_id' => 5, 'new_fingerprint' => 'SHA256:abc']),
];
file_put_contents($auditS4Dir.'/audit.jsonl', implode("\n", $s4Lines)."\n");
$s4Reader = new AuditLogReader($auditS4Dir);
ok(count($s4Reader->recent(null, 50, null, 'sessions')) === 2, 'v0.16.0 S4 default sessions filter includes legacy + session_end only');
ok(count($s4Reader->recent(null, 50, null, 'session_start')) === 1, 'v0.16.0 S4 session_start filter works');
ok(count($s4Reader->recent(null, 50, null, 'bulk_exec')) === 1, 'v0.16.0 S4 bulk_exec filter works');
ok(count($s4Reader->recent(null, 50, null, 'sftp')) === 2, 'v0.16.0 S4 sftp filter returns upload+download');
ok(count($s4Reader->recent(null, 50, null, 'collab')) === 1, 'v0.16.0 S4 collab filter works');
ok(count($s4Reader->recent(null, 50, null, 'hostkey')) === 1, 'v0.16.0 S4 hostkey filter works');
ok(count($s4Reader->recent(null, 50, null, 'all')) === 8, 'v0.16.0 S4 all filter returns all records');
$foundEnd = $s4Reader->findSession('11111111-1111-1111-1111-111111111111');
ok(($foundEnd['event'] ?? '') === 'session_end' && (int) ($foundEnd['duration_s'] ?? 0) === 42, 'v0.16.0 S4 findSession prefers session_end record');
@unlink($auditS4Dir.'/audit.jsonl');
@rmdir($auditS4Dir);
ok(is_file($repoRoot.'/deploy/logrotate-webssh'), 'v0.16.0 S4 deploy/logrotate-webssh exists');

// S5: separate WEBSSH_VAULT_KEY & explicit TicketSigner typ claims.
$origSec = $GLOBALS['wssh_cfg']['webssh.secret'] ?? '';
$origVault = $GLOBALS['wssh_cfg']['webssh.vault_key'] ?? '';
$vaultSecretA = str_repeat('v', 40);
$hmacSecretB = str_repeat('s', 40);
$GLOBALS['wssh_cfg']['webssh.secret'] = $hmacSecretB;
$GLOBALS['wssh_cfg']['webssh.vault_key'] = '';
ok(KeyVault::vaultSecret() === $hmacSecretB, 'v0.16.0 S5 vaultSecret falls back to WEBSSH_SECRET when unset');
$GLOBALS['wssh_cfg']['webssh.vault_key'] = $vaultSecretA;
ok(KeyVault::vaultSecret() === $vaultSecretA, 'v0.16.0 S5 vaultSecret uses WEBSSH_VAULT_KEY when configured');
$GLOBALS['wssh_cfg']['webssh.secret'] = $origSec;
$GLOBALS['wssh_cfg']['webssh.vault_key'] = $origVault;

$tSsh = TicketSigner::issue(['uid' => 1, 'user' => 'admin', 'device_id' => 1, 'hostname' => 'sw1', 'host' => '10.0.0.1', 'port' => 22, 'legacy' => false], $hmacSecretB);
$tWatch = TicketSigner::issueWatchTicket(1, 'admin', '11111111-1111-1111-1111-111111111111', $hmacSecretB);
$tInvite = TicketSigner::issueShareInvite(1, 'admin', '11111111-1111-1111-1111-111111111111', 1, 'sw1', 'ro', $hmacSecretB);
$tCollab = TicketSigner::issueCollabTicket(2, 'bob', '11111111-1111-1111-1111-111111111111', 'ro', $hmacSecretB);
ok((TicketSigner::verify($tSsh['ticket'], $hmacSecretB, null, 'ssh')['typ'] ?? '') === 'ssh', 'v0.16.0 S5 ssh ticket has typ=ssh');
ok((TicketSigner::verify($tWatch['ticket'], $hmacSecretB, null, 'watch')['typ'] ?? '') === 'watch', 'v0.16.0 S5 watch ticket has typ=watch');
ok((TicketSigner::verify($tInvite['token'], $hmacSecretB, null, 'share_invite')['typ'] ?? '') === 'share_invite', 'v0.16.0 S5 share_invite token has typ=share_invite');
ok((TicketSigner::verify($tCollab['ticket'], $hmacSecretB, null, 'collab')['typ'] ?? '') === 'collab', 'v0.16.0 S5 collab ticket has typ=collab');
$typMismatchCaught = false;
try {
    TicketSigner::verify($tInvite['token'], $hmacSecretB, null, 'ssh');
} catch (InvalidArgumentException) {
    $typMismatchCaught = true;
}
ok($typMismatchCaught, 'v0.16.0 S5 TicketSigner::verify rejects mismatched typ');

$cfgSrc = (string) file_get_contents($repoRoot.'/config/webssh.php');
$routesSrc = (string) file_get_contents($repoRoot.'/routes/web.php');
ok(str_contains($cfgSrc, "'vault_key'")
    && str_contains($cfgSrc, "'bulk_concurrency'")
    && str_contains($cfgSrc, "'bulk_timeout_seconds'"),
    'v0.16.0 config/webssh.php defines vault_key, bulk_concurrency, and bulk_timeout_seconds');
ok(str_contains($routesSrc, "throttle:60,1") && str_contains($routesSrc, "throttle:15,1"),
    'v0.16.0 routes/web.php applies throttle middleware to ticket, share, and bulk routes');

$assetCtrlSrc = (string) file_get_contents($repoRoot.'/src/Http/Controllers/WebSshAssetController.php');
$auditBlade = (string) file_get_contents($repoRoot.'/resources/views/audit/index.blade.php');
$bulkBlade = (string) file_get_contents($repoRoot.'/resources/views/bulk/index.blade.php');
$joinBlade = (string) file_get_contents($repoRoot.'/resources/views/share/join.blade.php');
ok(is_file($commonJsPath)
    && str_contains($assetCtrlSrc, "'webssh-common.js'")
    && str_contains($blade, "file' => 'webssh-common.js'")
    && str_contains($wsBlade, "file' => 'webssh-common.js'")
    && str_contains($auditBlade, "file' => 'webssh-common.js'")
    && str_contains($bulkBlade, "file' => 'webssh-common.js'")
    && str_contains($joinBlade, "file' => 'webssh-common.js'"),
    'v0.16.0 shared webssh-common.js asset exists, is allowlisted, and is loaded in all 5 views');

// 27. v0.17.0: issues #2, #4, #5, #14, #15, #16.
require_once $repoRoot.'/src/Services/DeviceContext.php';
$origIntTok = $GLOBALS['wssh_cfg']['webssh.internal_token'] ?? '';
$GLOBALS['wssh_cfg']['webssh.secret'] = $hmacSecretB;
$GLOBALS['wssh_cfg']['webssh.internal_token'] = '';
ok(TicketSigner::internalToken() === $hmacSecretB, 'v0.17.0 #2 internalToken falls back to WEBSSH_SECRET when unset');
$intTok = str_repeat('t', 40);
$GLOBALS['wssh_cfg']['webssh.internal_token'] = $intTok;
ok(TicketSigner::internalToken() === $intTok, 'v0.17.0 #2 internalToken uses WEBSSH_INTERNAL_TOKEN when configured');
$GLOBALS['wssh_cfg']['webssh.internal_token'] = $origIntTok;

$oldSec = str_repeat('o', 40);
$rotToken = TicketSigner::issue(['uid' => 1, 'user' => 'admin', 'device_id' => 1, 'hostname' => 'sw1', 'host' => '10.0.0.1', 'port' => 22, 'legacy' => false], $oldSec);
ok((TicketSigner::verify($rotToken['ticket'], $hmacSecretB, null, 'ssh', $oldSec)['typ'] ?? '') === 'ssh',
    'v0.17.0 #2 TicketSigner::verify accepts WEBSSH_SECRET_PREVIOUS during rotation');

ok(str_contains($routesSrc, "webssh.active_sessions.watch")
    && substr_count($routesSrc, 'throttle:60,1') >= 4
    && str_contains($routesSrc, 'throttle:30,1'),
    'v0.17.0 #4 watch and keys.store routes are rate-limited');

$ctxCrit = \LibreNMS\Plugins\WebSsh\Services\DeviceContext::summarize('Maintenance window!', 3, 'critical', true);
ok($ctxCrit['notes_required'] === true && $ctxCrit['open_alerts'] === 3 && $ctxCrit['highest_severity'] === 'critical',
    'v0.17.0 #15 DeviceContext::summarize formats notes ack and alert severity');
ok(str_contains($blade, 'wssh-device-context-banner')
    && str_contains($blade, 'wssh-notes-ack')
    && str_contains($wsBlade, 'wssh-ws-context-banner')
    && str_contains($wsBlade, 'wssh-ws-notes-ack'),
    'v0.17.0 #15 Device tab and Workspace render pre-connection notes/alerts banner');

$origAllowLegacy = $GLOBALS['wssh_cfg']['webssh.allow_legacy_crypto'] ?? false;
$origLegacyOs = $GLOBALS['wssh_cfg']['webssh.legacy_os'] ?? '';
$GLOBALS['wssh_cfg']['webssh.allow_legacy_crypto'] = false;
$GLOBALS['wssh_cfg']['webssh.legacy_os'] = 'aos6,routeros';
ok(TargetResolver::isLegacyOs('aos6') && TargetResolver::isLegacyOs('RouterOS') && ! TargetResolver::isLegacyOs('ios'),
    'v0.17.0 #16 TargetResolver::isLegacyOs matches WEBSSH_LEGACY_OS allowlist');
$legacyResolved = (new TargetResolver())->resolve((object) ['device_id' => 999, 'hostname' => 'old-sw', 'ip' => '10.9.9.9', 'os' => 'aos6']);
$modernResolved = (new TargetResolver())->resolve((object) ['device_id' => 998, 'hostname' => 'new-sw', 'ip' => '10.9.9.8', 'os' => 'linux']);
ok(($legacyResolved['legacy'] ?? false) === true && ($modernResolved['legacy'] ?? true) === false,
    'v0.17.0 #16 legacy crypto defaults off except OS in WEBSSH_LEGACY_OS or device map');
$GLOBALS['wssh_cfg']['webssh.allow_legacy_crypto'] = $origAllowLegacy;
$GLOBALS['wssh_cfg']['webssh.legacy_os'] = $origLegacyOs;

ok(str_contains($cfgSrc, "env('WEBSSH_ALLOW_LEGACY_CRYPTO', false)")
    && str_contains($cfgSrc, "env('WEBSSH_ALLOW_SHARE_RW', false)")
    && str_contains($cfgSrc, "'secret_previous'")
    && str_contains($cfgSrc, "'internal_token'")
    && str_contains($cfgSrc, "'legacy_os'")
    && str_contains($cfgSrc, "'require_notes_ack'"),
    'v0.17.0 config/webssh.php sets safe defaults and exposes #2/#15/#16 env vars');

// 28. v0.18.0: issues #6, #7 (WebSshPolicy), #12 (command policies), #13 (asciicast v2).
require_once $repoRoot.'/src/Services/WebSshPolicy.php';
$origAb = $GLOBALS['wssh_cfg']['webssh.ability_roles'] ?? '';
$origCp = $GLOBALS['wssh_cfg']['webssh.command_policies'] ?? '';
$GLOBALS['wssh_cfg']['webssh.ability_roles'] = json_encode(['sftp' => 'admin', 'bulk' => 'netops']);
ok(count(\LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::ABILITIES) === 15, 'v0.18.0/v0.22.0 #7/#17/#19 WebSshPolicy defines all 15 abilities');
ok(\LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::allows($admin, 'sftp')
    && ! \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::allows($explicitUser, 'sftp')
    && ! \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::allows($admin, 'bulk'),
    'v0.18.0 #7 WebSshPolicy enforces WEBSSH_ABILITY_ROLES overrides');
$tAb = \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::ticketAbilities($admin);
ok($tAb['sftp'] === true && $tAb['trust_hostkey'] === true, 'v0.18.0 #7 ticketAbilities exports capability claims');
$matrix = \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::matrixForUser($admin);
ok(count($matrix) === 15, 'v0.18.0/v0.22.0 #7/#17/#19 matrixForUser returns 15 rows');

$GLOBALS['wssh_cfg']['webssh.command_policies'] = json_encode(['admin' => ['allow' => '^(show|ping)\\b', 'deny' => '\\breload\\b']]);
$cmdPol = \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::commandPolicyFor($admin);
ok(is_array($cmdPol) && ($cmdPol['role'] ?? '') === 'admin' && isset($cmdPol['allow'], $cmdPol['deny']),
    'v0.18.0 #12 WebSshPolicy::commandPolicyFor resolves validated allow/deny regex policy');
$tPol = TicketSigner::issue([
    'uid' => 1, 'user' => 'admin', 'device_id' => 1, 'hostname' => 'sw1', 'host' => '10.0.0.1', 'port' => 22, 'legacy' => false,
    'abilities' => $tAb, 'cmd_policy' => $cmdPol,
], $hmacSecretB);
$vPol = TicketSigner::verify($tPol['ticket'], $hmacSecretB, null, 'ssh');
ok(($vPol['abilities']['sftp'] ?? false) === true && ($vPol['cmd_policy']['allow'] ?? '') === '^(show|ping)\\b',
    'v0.18.0 #7/#12 TicketSigner embeds abilities and cmd_policy claims');
$GLOBALS['wssh_cfg']['webssh.ability_roles'] = $origAb;
$GLOBALS['wssh_cfg']['webssh.command_policies'] = $origCp;

$castDir = sys_get_temp_dir().'/webssh-cast-'.bin2hex(random_bytes(4));
mkdir($castDir.'/transcripts', 0700, true);
$castId = '33333333-3333-3333-3333-333333333333';
file_put_contents($castDir.'/transcripts/'.$castId.'.cast', "{\"version\":2,\"width\":120,\"height\":32}\n[0.1,\"o\",\"hi\"]\n");
$castReader = new AuditLogReader($castDir);
ok(str_contains((string) $castReader->readCast($castId), '"version":2') && $castReader->readCast('../etc/passwd') === null,
    'v0.18.0 #13 AuditLogReader::readCast reads valid .cast and blocks path traversal');
@unlink($castDir.'/transcripts/'.$castId.'.cast');
@rmdir($castDir.'/transcripts');
@rmdir($castDir);

$ciSrc = (string) file_get_contents($repoRoot.'/.github/workflows/ci.yml');
$settingsBladeSrc = (string) file_get_contents($repoRoot.'/resources/views/settings/index.blade.php');
ok(str_contains($ciSrc, 'node --check')
    && str_contains($settingsBladeSrc, 'wssh-policy-matrix-card')
    && str_contains($auditBlade, 'wssh-replay-modal')
    && str_contains($routesSrc, "webssh.cast"),
    'v0.18.0 #6/#7/#13 CI syntax check, Settings permissions matrix, and Audit replay modal present');

// 29. v0.19.0: issues #3 (bulk jobs), #5 (webssh-core.js), #6 (phpstan/eslint/inline JS linter).
$coreJsPath = $repoRoot.'/resources/assets/webssh-core.js';
ok(is_file($coreJsPath)
    && str_contains($assetCtrlSrc, "'webssh-core.js'")
    && str_contains($blade, "file' => 'webssh-core.js'")
    && str_contains($wsBlade, "file' => 'webssh-core.js'")
    && str_contains($auditBlade, "file' => 'webssh-core.js'"),
    'v0.19.0 #5 shared webssh-core.js exists, is allowlisted, and is loaded in device, workspace, and audit views');
ok(str_contains($routesSrc, 'webssh.bulk.jobs.start')
    && str_contains($routesSrc, 'webssh.bulk.jobs.status')
    && str_contains($routesSrc, 'webssh.bulk.jobs.cancel')
    && str_contains($routesSrc, 'webssh.bulk.jobs.snapshot')
    && str_contains($bulkBlade, 'wssh-bulk-cancel-btn')
    && str_contains($bulkBlade, 'data-bulk-snap'),
    'v0.19.0 #3 background bulk job routes, cancel button, and snapshot save button present');
ok(is_file($repoRoot.'/phpstan.neon.dist')
    && is_file($repoRoot.'/tests/phpstan-bootstrap.php')
    && is_file($repoRoot.'/proxy/eslint.config.js')
    && is_file($repoRoot.'/scripts/lint-inline-js.mjs')
    && str_contains($ciSrc, 'lint-inline-js.mjs'),
    'v0.19.0 #6 PHPStan, ESLint, and inline Blade JS linter present and wired in CI');

// 30. v0.20.0: issues #8 (DB audit store) and #9 (central host-key store & approval UI).
require_once $repoRoot.'/src/Services/AuditDbStore.php';
require_once $repoRoot.'/src/Services/HostKeyDbStore.php';
$h1 = \LibreNMS\Plugins\WebSsh\Services\AuditDbStore::eventHash(['b' => 2, 'a' => 1]);
$h2 = \LibreNMS\Plugins\WebSsh\Services\AuditDbStore::eventHash(['a' => 1, 'b' => 2]);
ok($h1 === $h2 && strlen($h1) === 64, 'v0.20.0 #8 AuditDbStore::eventHash is deterministic and order-independent');
$sampleKeyscan = '10.0.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyDataForTesting1234567890abcdef';
$parsedFp = \LibreNMS\Plugins\WebSsh\Services\HostKeyDbStore::fingerprintFromKeyscanLine($sampleKeyscan);
ok(is_string($parsedFp) && str_starts_with($parsedFp, 'SHA256:'), 'v0.20.0 #9 HostKeyDbStore parses ssh-keyscan fingerprints cleanly');
ok(is_file($repoRoot.'/database/migrations/2026_12_20_000001_create_webssh_audit_events_table.php')
    && is_file($repoRoot.'/database/migrations/2026_12_20_000002_create_webssh_host_keys_table.php')
    && is_file($repoRoot.'/src/Console/ImportAuditJsonlCommand.php')
    && is_file($repoRoot.'/resources/views/hostkeys/index.blade.php')
    && str_contains($routesSrc, 'webssh.internal.audit_ingest')
    && str_contains($routesSrc, 'webssh.hostkeys.index'),
    'v0.20.0 #8/#9 migrations, importer command, ingest route, and host-key approval UI present');

// 31. v0.21.0: issues #10 (credential broker) and #11 (sensitive group approvals / break-glass).
require_once $repoRoot.'/src/Contracts/CredentialProvider.php';
require_once $repoRoot.'/src/Services/CredentialBroker.php';
require_once $repoRoot.'/src/Services/ChangeApprovalStore.php';
$origCp = $GLOBALS['wssh_cfg']['webssh.credential_provider'] ?? 'none';
$origCm = $GLOBALS['wssh_cfg']['webssh.credential_map'] ?? '';
$GLOBALS['wssh_cfg']['webssh.credential_provider'] = 'librenms';
$GLOBALS['wssh_cfg']['webssh.credential_map'] = json_encode(['os:aos8' => ['ref' => 'librenms:aos8-ro', 'username' => 'netops', 'password' => 'broker-secret']]);
$broker = new \LibreNMS\Plugins\WebSsh\Services\CredentialBroker();
$resolved = $broker->resolve((object) ['device_id' => 55, 'os' => 'aos8'], null);
ok($resolved !== null && $resolved['ref'] === 'librenms:aos8-ro' && $resolved['username'] === 'netops' && $resolved['password'] === 'broker-secret',
    'v0.21.0 #10 CredentialBroker resolves map provider credentials server-side');
$GLOBALS['wssh_cfg']['webssh.credential_provider'] = $origCp;
$GLOBALS['wssh_cfg']['webssh.credential_map'] = $origCm;

$appFile = sys_get_temp_dir().'/webssh-approvals-'.bin2hex(random_bytes(4)).'.json';
$appStore = new \LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore($appFile);
$GLOBALS['wssh_cfg']['webssh.sensitive_groups'] = 'core,dc-spine';
$GLOBALS['wssh_cfg']['webssh.sensitive_reason_pattern'] = '^CHG-\d+';
ok(\LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore::isSensitiveDevice((object) ['device_id' => 1, 'groups' => [(object) ['id' => 3, 'name' => 'Core']]]),
    'v0.21.0 #11 detects sensitive device group membership');
ok(\LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore::reasonMatchesPattern('CHG-12345')
    && ! \LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore::reasonMatchesPattern('testing'),
    'v0.21.0 #11 validates reason against WEBSSH_SENSITIVE_REASON_PATTERN');
$req = $appStore->createRequest(10, 'core-01', 2, 'alice', 'CHG-1001');
ok($appStore->decide($req['id'], 2, 'alice', true)['ok'] === false, 'v0.21.0 #11 blocks self-approval');
ok($appStore->decide($req['id'], 1, 'admin', true)['ok'] === true, 'v0.21.0 #11 allows second-person approval');
ok($appStore->isApprovedFor($req['id'], 10, 2) === true && $appStore->isApprovedFor($req['id'], 10, 3) === false,
    'v0.21.0 #11 approval strictly bound to requester and device');
@unlink($appFile);
$tBr = TicketSigner::issue(['uid' => 2, 'user' => 'alice', 'device_id' => 10, 'hostname' => 'core-01', 'host' => '10.0.0.1', 'port' => 22, 'legacy' => false, 'cred_ref' => 'vault:secret/core-01', 'break_glass' => true], $hmacSecretB);
$vBr = TicketSigner::verify($tBr['ticket'], $hmacSecretB, null, 'ssh');
ok(($vBr['cred_ref'] ?? '') === 'vault:secret/core-01' && ($vBr['break_glass'] ?? false) === true,
    'v0.21.0 #10/#11 TicketSigner embeds cred_ref and break_glass claims');
ok(is_file($repoRoot.'/resources/views/approvals/index.blade.php') && str_contains($routesSrc, 'webssh.approvals.index'),
    'v0.21.0 #11 Approvals UI and routes present');

// 32. v0.22.0: security fixes #17, #19, #20, #21 (plus ChangeApprovalStore locking/dedup/single-use/delimiter).
$tSec = TicketSigner::issue([
    'uid' => 2,
    'user' => 'alice',
    'device_id' => 10,
    'hostname' => 'core-01',
    'host' => '10.0.0.1',
    'port' => 22,
    'legacy' => false,
    'jump' => ['host' => '10.9.9.1', 'port' => 22, 'scope' => 'global'],
    'brokered' => true,
    'broker_username' => 'svc-net',
    'cred_ref' => 'vault:core-01',
], $hmacSecretB);
$vSec = TicketSigner::verify($tSec['ticket'], $hmacSecretB, null, 'ssh');
ok(($vSec['brokered'] ?? false) === true
    && ($vSec['broker_username'] ?? '') === 'svc-net'
    && ($vSec['jump']['scope'] ?? '') === 'global',
    'v0.22.0 #17 TicketSigner embeds brokered, broker_username, and jump.scope claims');

$adminObj = new class {
    public int $user_id = 1;
    public string $username = 'admin';
    public function hasRole(string $r): bool { return $r === 'admin'; }
};
$viewerObj = new class {
    public int $user_id = 2;
    public string $username = 'bob';
    public function hasRole(string $r): bool { return $r === 'viewer'; }
};
$origRoles = $GLOBALS['wssh_cfg']['webssh.allowed_roles'] ?? 'admin';
$origBg = $GLOBALS['wssh_cfg']['webssh.allow_break_glass'] ?? false;
$origPol = $GLOBALS['wssh_cfg']['webssh.command_policies'] ?? '';
$GLOBALS['wssh_cfg']['webssh.allowed_roles'] = 'admin,viewer';
$GLOBALS['wssh_cfg']['webssh.allow_break_glass'] = false;
ok(\LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::allows($adminObj, 'broker') === true && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::allows($viewerObj, 'broker') === false,
    'v0.22.0 #17 broker ability defaults to admin');
ok(\LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::allows($adminObj, 'bulk.sensitive') === true && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::allows($viewerObj, 'bulk.sensitive') === false,
    'v0.22.0 #19 bulk.sensitive ability defaults to admin');
ok(\LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::allows($adminObj, 'break_glass') === false,
    'v0.22.0 #19 break_glass disabled when allow_break_glass=false');
$GLOBALS['wssh_cfg']['webssh.allow_break_glass'] = true;
ok(\LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::allows($adminObj, 'break_glass') === true && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::allows($viewerObj, 'break_glass') === false,
    'v0.22.0 #19 break_glass gated by break_glass_roles when enabled');
$GLOBALS['wssh_cfg']['webssh.command_policies'] = json_encode(['viewer' => ['allow' => '^show\\b']]);
ok(\LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::ticketAbilities($viewerObj)['sftp'] === false && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::ticketAbilities($adminObj)['sftp'] === true,
    'v0.22.0 #20 command policy forces sftp=false in ticket abilities');
$GLOBALS['wssh_cfg']['webssh.allowed_roles'] = $origRoles;
$GLOBALS['wssh_cfg']['webssh.allow_break_glass'] = $origBg;
$GLOBALS['wssh_cfg']['webssh.command_policies'] = $origPol;

$GLOBALS['wssh_cfg']['webssh.sensitive_reason_pattern'] = '^CHG/2026/\d+';
ok(\LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore::reasonMatchesPattern('CHG/2026/42') === true
    && \LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore::reasonMatchesPattern('CHG-2026-42') === false,
    'v0.22.0/#24 reasonMatchesPattern supports slashes safely via ~ delimiter');
$GLOBALS['wssh_cfg']['webssh.sensitive_reason_pattern'] = '^CHG-\d+';

$appFile2 = sys_get_temp_dir().'/webssh-approvals2-'.bin2hex(random_bytes(4)).'.json';
$appStore2 = new \LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore($appFile2);
$r1 = $appStore2->createRequest(20, 'core-02', 5, 'carol', 'CHG-2001');
$r2 = $appStore2->createRequest(20, 'core-02', 5, 'carol', 'CHG-2001');
ok($r1['id'] === $r2['id'] && ! empty($r2['reused']), 'v0.22.0/#18 duplicate pending request reused');
ok($appStore2->decide($r1['id'], 1, 'admin', true)['ok'] === true, 'v0.22.0/#24 second-person approval succeeds under flock');
ok($appStore2->consumeIfApproved($r1['id'], 20, 5, true) === true, 'v0.22.0/#24 single-use approval consumed once');
ok($appStore2->consumeIfApproved($r1['id'], 20, 5, true) === false, 'v0.22.0/#24 consumed approval cannot be reused');
@unlink($appFile2);
@unlink($appFile2.'.lock');

$multiKs = "10.0.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyDataForTesting1234567890abcdef\n"
    ."10.0.0.1 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDMockRsaKeyDataForTesting1234567890ab\n"
    ."10.0.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyDataForTesting1234567890abcdef\n";
$fps = \LibreNMS\Plugins\WebSsh\Services\HostKeyDbStore::fingerprintsFromKeyscanOutput($multiKs);
ok(count($fps) === 2, 'v0.22.0 #21 fingerprintsFromKeyscanOutput deduplicates and returns all key types');

// 33. v0.23.0: #18 approval UI, #22 bulk polling, #23 CI linters, #24 minor fixes.
$devBlade = (string) file_get_contents($repoRoot.'/resources/views/device/tabs/webssh.blade.php');
$wsBlade = (string) file_get_contents($repoRoot.'/resources/views/workspace/index.blade.php');
$bulkBlade = (string) file_get_contents($repoRoot.'/resources/views/bulk/index.blade.php');
$auditBlade = (string) file_get_contents($repoRoot.'/resources/views/audit/index.blade.php');
$appBlade = (string) file_get_contents($repoRoot.'/resources/views/approvals/index.blade.php');
ok(str_contains($devBlade, 'approval_required') && str_contains($devBlade, 'wssh-approval-retry')
    && str_contains($wsBlade, 'approval_required') && str_contains($wsBlade, 'wssh-ws-approval-retry'),
    'v0.23.0 #18 Device tab and Workspace handle 202 approval_required with Retry');
ok(str_contains($bulkBlade, 'setTimeout(pollOnce') && ! str_contains($bulkBlade, 'setInterval(pollOnce')
    && str_contains($bulkBlade, 'data-bulk-dev'),
    'v0.23.0 #22 Bulk job UI uses chained setTimeout and incremental row patching');
ok(str_contains((string) file_get_contents($repoRoot.'/composer.json'), 'phpstan/phpstan')
    && str_contains((string) file_get_contents($repoRoot.'/proxy/package.json'), '"eslint"')
    && str_contains((string) file_get_contents($repoRoot.'/.github/workflows/ci.yml'), 'phpstan analyse')
    && str_contains((string) file_get_contents($repoRoot.'/.github/workflows/ci.yml'), 'npx eslint src test'),
    'v0.23.0 #23 PHPStan and ESLint declared as dev deps and wired in CI');
ok(str_contains($appBlade, 'window.confirm')
    && str_contains($auditBlade, 'replaySeq')
    && str_contains($auditBlade, 'requestAnimationFrame')
    && str_contains((string) file_get_contents($repoRoot.'/src/Services/DeviceContext.php'), "function_exists('url')")
    && str_contains($devBlade, 'WebSshCore.readFileAsBase64')
    && str_contains($devBlade, 'WebSshCore.joinRemotePath')
    && str_contains($devBlade, 'WebSshCore.attachWatchStream')
    && str_contains($devBlade, 'WebSshCore.dispatchWsMessage'),
    'v0.23.0 #24 approvals confirm, replay race guard/rAF, url() alerts_url, and webssh-core.js wired');

// 34. v0.24.0: security hardening, governance enforcement, and bug fixes.
$origPol24 = $GLOBALS['wssh_cfg']['webssh.command_policies'] ?? '';
$origAllowRoles24 = $GLOBALS['wssh_cfg']['webssh.allowed_roles'] ?? 'admin';
$GLOBALS['wssh_cfg']['webssh.allowed_roles'] = 'admin,operator';
$opUser = new class {
    public int $user_id = 42;
    public string $username = 'op';
    public function hasRole(string $r): bool { return $r === 'operator'; }
};
// RouterOS slash regex works with ~ delimiter.
$GLOBALS['wssh_cfg']['webssh.command_policies'] = json_encode(['operator' => ['allow' => '^/(interface|ip) .*print']]);
$rosPol = \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::commandPolicyFor($opUser);
ok(is_array($rosPol) && empty($rosPol['invalid'])
    && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::evaluateCommand('/interface ethernet print', $rosPol)['allowed'] === true
    && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::evaluateCommand('/system reboot', $rosPol)['allowed'] === false,
    'v0.24.0 RouterOS slash regex works with ~ delimiter and blocks disallowed bulk/shell commands');
// PCRE-only (?i) and broken regex must fail CLOSED.
$GLOBALS['wssh_cfg']['webssh.command_policies'] = json_encode(['operator' => ['allow' => '(?i)^show']]);
$pcrePol = \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::commandPolicyFor($opUser);
ok(is_array($pcrePol) && ! empty($pcrePol['invalid'])
    && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::evaluateCommand('show version', $pcrePol)['allowed'] === false,
    'v0.24.0 PCRE-only (?i) command policy fails CLOSED');
$GLOBALS['wssh_cfg']['webssh.command_policies'] = '{not-json';
$badJsonPol = \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::commandPolicyFor($opUser);
ok(is_array($badJsonPol) && ! empty($badJsonPol['invalid']),
    'v0.24.0 malformed WEBSSH_COMMAND_POLICIES JSON fails CLOSED');
$GLOBALS['wssh_cfg']['webssh.command_policies'] = $origPol24;
$GLOBALS['wssh_cfg']['webssh.allowed_roles'] = $origAllowRoles24;

// Reason-bound approvals (CHG-1 cannot be reused for CHG-2).
$appFile24 = sys_get_temp_dir().'/webssh-app24-'.bin2hex(random_bytes(4)).'.json';
$appStore24 = new \LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore($appFile24);
$reqA = $appStore24->createRequest(99, 'core-99', 7, 'bob', 'CHG-1');
$appStore24->decide($reqA['id'], 1, 'admin', true);
ok($appStore24->isApprovedFor($reqA['id'], 99, 7, 'CHG-2') === false
    && $appStore24->isApprovedFor($reqA['id'], 99, 7, 'CHG-1') === true
    && $appStore24->consumeIfApproved($reqA['id'], 99, 7, true, 'CHG-2') === false
    && $appStore24->consumeIfApproved($reqA['id'], 99, 7, true, 'CHG-1') === true,
    'v0.24.0 approvals are strictly bound to their approved reason');
@unlink($appFile24);
@unlink($appFile24.'.lock');

// Personal jump host SSRF + port + CIDR checks.
$ssrfBlocked = false;
try {
    \LibreNMS\Plugins\WebSsh\Services\JumpHostStore::assertUserJumpTargetSafe('127.0.0.1', 22);
} catch (InvalidArgumentException) {
    $ssrfBlocked = true;
}
$metaBlocked = false;
try {
    \LibreNMS\Plugins\WebSsh\Services\JumpHostStore::assertUserJumpTargetSafe('169.254.169.254', 22);
} catch (InvalidArgumentException) {
    $metaBlocked = true;
}
$portBlocked = false;
try {
    \LibreNMS\Plugins\WebSsh\Services\JumpHostStore::assertUserJumpTargetSafe('10.10.0.5', 8080);
} catch (InvalidArgumentException) {
    $portBlocked = true;
}
ok($ssrfBlocked && $metaBlocked && $portBlocked,
    'v0.24.0 user jump hosts block loopback, metadata IPs, and disallowed ports');

// CSV formula injection neutralization.
require_once $repoRoot.'/src/Http/Controllers/WebSshAuditController.php';
ok(\LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshAuditController::csvSafe('=CMD|"/C calc"!A0') === '\'=CMD|"/C calc"!A0'
    && \LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshAuditController::csvSafe('+1+1') === '\'+1+1'
    && \LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshAuditController::csvSafe('CHG-1234') === 'CHG-1234',
    'v0.24.0 csvSafe neutralizes spreadsheet formula injection');

// Snapshot secret redaction + private-by-default visibility.
$redactedSnap = \LibreNMS\Plugins\WebSsh\Services\SnapshotStore::redactSecrets("snmp-server community SuperSecret RO\nenable secret 5 \$1\$hash\nusername netops password 7 012345\n");
ok(! str_contains($redactedSnap, 'SuperSecret') && ! str_contains($redactedSnap, '$1$hash') && str_contains($redactedSnap, '[REDACTED]'),
    'v0.24.0 SnapshotStore::redactSecrets scrubs network device secrets');

// OpenSSH encrypted key detection + real public-key blob SHA256 fingerprint.
$pubBlob = pack('N', 11).'ssh-ed25519'.pack('N', 32).str_repeat('A', 32);
$packStr = static fn (string $s): string => pack('N', strlen($s)).$s;
$encBin = "openssh-key-v1\0".$packStr('aes256-ctr').$packStr('bcrypt').$packStr('opts').pack('N', 1).$packStr($pubBlob);
$encPem = "-----BEGIN OPENSSH PRIVATE KEY-----\n".chunk_split(base64_encode($encBin), 64, "\n")."-----END OPENSSH PRIVATE KEY-----";
$keyMeta = \LibreNMS\Plugins\WebSsh\Services\KeyVault::inspectKey($encPem);
$expectedFp = 'SHA256:'.rtrim(base64_encode(hash('sha256', $pubBlob, true)), '=');
ok($keyMeta['encrypted'] === true && $keyMeta['fingerprint'] === $expectedFp,
    'v0.24.0 KeyVault::inspectKey detects OpenSSH bcrypt encryption and computes real SHA256 fingerprint');

// Verify WebSshPolicy enforcement wired across controllers, shared Ctrl-C cancel module, 80-char bulk label, LICENSE & SECURITY.md.
$bulkCtrlSrc = (string) file_get_contents($repoRoot.'/src/Http/Controllers/WebSshBulkController.php');
$shareCtrlSrc = (string) file_get_contents($repoRoot.'/src/Http/Controllers/WebSshShareController.php');
$auditCtrlSrc = (string) file_get_contents($repoRoot.'/src/Http/Controllers/WebSshAuditController.php');
$prefCtrlSrc = (string) file_get_contents($repoRoot.'/src/Http/Controllers/WebSshPreferencesController.php');
$termJsSrc = (string) file_get_contents($repoRoot.'/resources/assets/webssh-terminal.js');
$tabBladeSrc = (string) file_get_contents($repoRoot.'/resources/views/device/tabs/webssh.blade.php');
$assetCtrlSrc = (string) file_get_contents($repoRoot.'/src/Http/Controllers/WebSshAssetController.php');
ok(str_contains($bulkCtrlSrc, "WebSshPolicy::allows(\$user, 'bulk')")
    && str_contains($bulkCtrlSrc, 'WebSshPolicy::evaluateCommand')
    && str_contains($bulkCtrlSrc, 'require_second_person')
    && str_contains($bulkCtrlSrc, ", 80)")
    && str_contains($shareCtrlSrc, "WebSshPolicy::allows(\$user, 'share.rw')")
    && str_contains($auditCtrlSrc, "WebSshPolicy::allows(\$request->user(), 'kill')")
    && str_contains($auditCtrlSrc, "WebSshPolicy::allows(\$user, 'watch')")
    && str_contains($prefCtrlSrc, "WebSshPolicy::allows(\$request->user(), 'templates.manage')")
    && str_contains($termJsSrc, "sendData('\\x03')")
    && is_file($repoRoot.'/LICENSE')
    && is_file($repoRoot.'/SECURITY.md'),
    'v0.24.0 policy enforcement, shared Ctrl-C cancel, 80-char snapshot label, LICENSE, and SECURITY.md present');

// 35. v0.25.0/v0.26.0 shared terminal module, compact host-key badge, Quick Commands removed, inline toolbar buttons restored
$bulkBladeSrc = (string) file_get_contents($repoRoot.'/resources/views/bulk/index.blade.php');
ok(str_contains($assetCtrlSrc, "'webssh-terminal.js'")
    && str_contains($termJsSrc, 'formatHostKeyBadge')
    && str_contains($termJsSrc, 'handleTerminalData')
    && str_contains($tabBladeSrc, 'webssh-terminal.js')
    && str_contains($tabBladeSrc, 'WebSshTerminal.handleTerminalData')
    && str_contains($tabBladeSrc, 'WebSshTerminal.formatHostKeyBadge')
    && str_contains($wsBlade, 'webssh-terminal.js')
    && str_contains($wsBlade, 'WebSshTerminal.handleTerminalData')
    && str_contains($wsBlade, 'WebSshTerminal.formatHostKeyBadge')
    && is_file($repoRoot.'/tests/integration.php')
    && ! is_file($repoRoot.'/src/Services/CommandSnippets.php')
    && ! str_contains($tabBladeSrc, 'wssh-snippet')
    && ! str_contains($tabBladeSrc, 'wssh-more-toggle')
    && ! str_contains($wsBlade, 'wssh-ws-snippets')
    && str_contains($wsBlade, 'wssh-ws-more-btn')
    && ! str_contains($settingsBlade, 'wssh-snippet-form')
    && ! str_contains($bulkBladeSrc, 'wssh-bulk-snip')
    && str_contains($tabBladeSrc, 'id="wssh-font-dec"')
    && str_contains($tabBladeSrc, 'id="wssh-paste"')
    && str_contains($tabBladeSrc, 'id="wssh-clear"')
    && str_contains($tabBladeSrc, 'id="wssh-download"')
    && str_contains($tabBladeSrc, 'id="wssh-fullscreen"'),
    'v0.27.0 Quick Commands completely removed, inline terminal toolbar restored, and shared webssh-terminal.js intact');

// 36. v0.26.0: command chaining, fail-closed sensitive lookup, canary auth detection, unified menu/view policies, and Workspace Share modal/ARIA.
$allowPol26 = ['role' => 'readonly', 'allow' => '^(show|ping)\\b', 'deny' => ''];
ok(\LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::evaluateCommand('show version', $allowPol26)['allowed'] === true
    && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::evaluateCommand('show clock ; reload', $allowPol26)['allowed'] === false
    && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::evaluateCommand('show ver && reboot', $allowPol26)['allowed'] === false
    && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::evaluateCommand('show $(reload)', $allowPol26)['allowed'] === false
    && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::evaluateCommand('show `reload`', $allowPol26)['allowed'] === false,
    'v0.26.0 evaluateCommand blocks command chaining and substitution under allow rules');

$denyPol26 = ['role' => 'operator', 'allow' => '', 'deny' => '\\b(reload|reboot|wr(?:i(?:te?)?)?\\s+er(?:a(?:se?)?)?|conf(?:i(?:g(?:u(?:re?)?)?)?)?\\s+t(?:erm(?:inal)?)?)\\b'];
ok(\LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::evaluateCommand('wr er', $denyPol26)['allowed'] === false
    && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::evaluateCommand('conf t', $denyPol26)['allowed'] === false
    && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::evaluateCommand('show ip int brief', $denyPol26)['allowed'] === true,
    'v0.26.0 README hardened deny rule blocks Cisco abbreviations (wr er, conf t)');

$origSensGroups26 = $GLOBALS['wssh_cfg']['webssh.sensitive_groups'] ?? '';
$GLOBALS['wssh_cfg']['webssh.sensitive_groups'] = 'core,dc-spine';
$brokenDevice = new class {
    public int $device_id = 777;
    public function __isset(string $name): bool
    {
        if ($name === 'groups') {
            throw new RuntimeException('Simulated DB error');
        }

        return false;
    }
};
$brokenIterDevice = (object) [
    'device_id' => 778,
    'groups' => new class implements IteratorAggregate {
        public function getIterator(): Traversable
        {
            throw new RuntimeException('Simulated iterator DB error');
        }
    },
];
ok(\LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore::isSensitiveDevice($brokenDevice) === true
    && \LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore::isSensitiveDevice($brokenIterDevice) === true,
    'v0.26.0 isSensitiveDevice fails CLOSED (true) when group lookup throws');
$GLOBALS['wssh_cfg']['webssh.sensitive_groups'] = $origSensGroups26;

require_once $repoRoot.'/src/Http/Controllers/WebSshBulkController.php';
ok(! method_exists(\LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshBulkController::class, 'isAuthFailureMessage')
    && method_exists(\LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshBulkController::class, 'startJob')
    && ! method_exists(\LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshBulkController::class, 'run'),
    'v0.29.0 WebSshBulkController exposes single startJob() bulk path with run() and isAuthFailureMessage() removed');

$bulkMenuSrc = (string) file_get_contents($repoRoot.'/src/Hooks/WebSshBulkMenu.php');
$wsMenuSrc = (string) file_get_contents($repoRoot.'/src/Hooks/WebSshWorkspaceMenu.php');
$hostkeysBlade = (string) file_get_contents($repoRoot.'/resources/views/hostkeys/index.blade.php');
$auditDbSrc = (string) file_get_contents($repoRoot.'/src/Services/AuditDbStore.php');
$auditReaderSrc = (string) file_get_contents($repoRoot.'/src/Services/AuditLogReader.php');
ok(str_contains($bulkMenuSrc, "WebSshPolicy::allows(\$current, 'bulk')")
    && str_contains($wsMenuSrc, "WebSshPolicy::allows(\$current, 'connect')")
    && str_contains($auditDbSrc, 'function findSession(')
    && str_contains($auditReaderSrc, 'findSession(')
    && str_contains($tabBladeSrc, 'canWatchUser')
    && str_contains($wsBlade, 'wssh-ws-share-modal')
    && ! str_contains($wsBlade, 'Click OK for Read-Write')
    && substr_count($wsBlade, 'aria-label=') >= 20
    && str_contains($hostkeysBlade, 'TOFU (first contact)')
    && str_contains($bulkBlade, 'wssh-bulk-allow-tofu')
    && str_contains($bulkBlade, 'aborted_reason')
    && str_contains($auditBlade, '$canWatch')
    && str_contains($auditBlade, '$canKill'),
    'v0.26.0 menus, merged audit history, Share modal, ARIA labels, TOFU Host Keys label, and Bulk safety UI present');

// 37. v0.29.0 Item 3: Shared command-policy JSON fixture (identical to Node evaluateCommandPolicy).
$cmdPolicyFixture = json_decode((string) file_get_contents($repoRoot.'/tests/fixtures/command-policy.json'), true);
$cmdPolicyFixtureOk = is_array($cmdPolicyFixture) && count($cmdPolicyFixture) >= 15;
foreach ($cmdPolicyFixture as $tc) {
    $res = \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::evaluateCommand((string) $tc['command'], (array) $tc['policy']);
    if (($res['allowed'] ?? null) !== (bool) $tc['allowed']) {
        $cmdPolicyFixtureOk = false;
        fwrite(STDERR, "PHP command-policy mismatch [{$tc['name']}]: command=".json_encode($tc['command']).' got='.json_encode($res['allowed'] ?? null).' expected='.json_encode($tc['allowed'])."\n");
    }
}
ok($cmdPolicyFixtureOk, 'v0.29.0 Item 3: WebSshPolicy::evaluateCommand matches shared command-policy JSON fixture');

// 38. v0.31.1 PR 1: TextLimit UTF-8-safe truncation (Romanian, Chinese, emoji) & TicketSigner policy length check.
$roLong = 'CHG-12 '.str_repeat('ș', 80);
$zhLong = str_repeat('更', 100);
$emojiLong = str_repeat('🔒', 60);
foreach ([$roLong, $zhLong, $emojiLong, "bad\x80\xffutf8".str_repeat('é', 50)] as $sample) {
    $cut = \LibreNMS\Plugins\WebSsh\Services\TextLimit::bytes($sample, 120);
    $tail = \LibreNMS\Plugins\WebSsh\Services\TextLimit::tailBytes($sample, 120);
    ok(strlen($cut) <= 120 && mb_check_encoding($cut, 'UTF-8'), 'v0.31.1 1.1: TextLimit::bytes keeps valid UTF-8 <= 120 bytes');
    ok(strlen($tail) <= 120 && mb_check_encoding($tail, 'UTF-8'), 'v0.31.1 1.1: TextLimit::tailBytes keeps valid UTF-8 <= 120 bytes');
}
$longTicket = TicketSigner::issue([
    'uid' => 1, 'user' => $roLong, 'device_id' => 1, 'hostname' => $zhLong,
    'host' => '10.0.0.1', 'port' => 22, 'legacy' => false, 'reason' => $roLong,
    'init_command' => $emojiLong,
], str_repeat('s', 40), 30, $now);
$decLong = TicketSigner::verify($longTicket['ticket'], str_repeat('s', 40), $now);
ok(is_string($decLong['reason'] ?? null) && mb_check_encoding($decLong['reason'], 'UTF-8'),
    'v0.31.1 1.1: TicketSigner::issue handles long multi-byte UTF-8 fields cleanly');
$polRefused = false;
try {
    TicketSigner::issue([
        'uid' => 1, 'user' => 'u', 'device_id' => 1, 'hostname' => 'h',
        'host' => '10.0.0.1', 'port' => 22, 'legacy' => false,
        'cmd_policy' => ['role' => 'r', 'allow' => '^show\\s+'.str_repeat('a', 260)],
    ], str_repeat('s', 40), 30, $now);
} catch (InvalidArgumentException) {
    $polRefused = true;
}
ok($polRefused, 'v0.31.1 1.1: TicketSigner::issue refuses command policy pattern > 256 bytes');

// 39. v0.31.1 PR 1: JumpHostStore survives temporary DNS failure (1.3).
$GLOBALS['wssh_cfg']['webssh.allow_user_jump_hosts'] = true;
$GLOBALS['wssh_cfg']['webssh.allowed_ports'] = '22';
$jumpPrefs = [];
$jumpUser = new class($jumpPrefs) {
    public int $user_id = 42;
    public string $username = 'jtest';
    public function __construct(public array &$prefs) {}
};
// Check real JumpHostStore via UserPref stub only when not already loaded.
if (! class_exists(\App\Models\UserPref::class)) {
    eval('namespace App\Models; class User {} class UserPref { public static array $data = []; public static function getPref($u, $k) { return self::$data[$k] ?? null; } public static function setPref($u, $k, $v) { self::$data[$k] = $v; } }');
}
JumpHostStore::setDnsResolver(static fn (string $h): array => ['10.20.30.40']);
$jStore = new JumpHostStore();
$savedA = $jStore->validate(['name' => 'A', 'host' => 'a.example.test', 'port' => 22], 'user', true);
$savedB = $jStore->validate(['name' => 'B', 'host' => 'b.example.test', 'port' => 22], 'user', true);
\App\Models\UserPref::$data[JumpHostStore::PREF_KEY] = [$savedA, $savedB];
JumpHostStore::setDnsResolver(static fn (string $h): array => $h === 'c.example.test' ? ['10.20.30.50'] : []);
$listDuringOutage = (new JumpHostStore())->userHosts(new \App\Models\User());
// Simulate saving C while A and B fail DNS (must keep A, B, AND C).
$validBundle = SettingsTemplates::validateBundle([
    'schema' => SettingsTemplates::SCHEMA,
    'jump_hosts' => [
        ['name' => 'A', 'host' => 'a.example.test', 'port' => 22],
        ['name' => 'Bad', 'host' => 'invalid host!', 'port' => 22],
    ],
]);
JumpHostStore::setDnsResolver(null);
ok(count($listDuringOutage) === 2
    && count($validBundle['jump_hosts']) === 1
    && $validBundle['skipped_jump_hosts'] === 1,
    'v0.31.1 1.3: JumpHostStore keeps saved hosts during DNS failure and SettingsTemplates reports skipped_jump_hosts');

// 40. Standalone installable Workspace PWA (no service worker, no offline cache).
$pwaRoutesSrc = (string) file_get_contents($repoRoot.'/routes/web.php');
$pwaAssetSrc = (string) file_get_contents($repoRoot.'/src/Http/Controllers/WebSshAssetController.php');
$pwaWsCtrlSrc = (string) file_get_contents($repoRoot.'/src/Http/Controllers/WebSshWorkspaceController.php');
$pwaLayoutSrc = (string) file_get_contents($repoRoot.'/resources/views/layouts/standalone.blade.php');
$pwaNavSrc = (string) file_get_contents($repoRoot.'/resources/views/partials/nav.blade.php');
$pwaWsBladeSrc = (string) file_get_contents($repoRoot.'/resources/views/workspace/index.blade.php');
require_once $repoRoot.'/src/Http/Controllers/WebSshWorkspaceController.php';
ok(\LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshWorkspaceController::manifestScope('/plugin/webssh/app') === '/plugin/webssh/'
    && \LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshWorkspaceController::manifestScope('/librenms/plugin/webssh/app') === '/librenms/plugin/webssh/'
    && \LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshWorkspaceController::manifestScope('/app') === '/',
    'PWA: manifestScope() preserves subpath prefixes and root installs');
ok(str_contains($pwaRoutesSrc, "'/plugin/webssh/app'")
    && str_contains($pwaRoutesSrc, "'/plugin/webssh/app/manifest.webmanifest'")
    && str_contains($pwaAssetSrc, "'webssh-icon.svg'")
    && str_contains($pwaAssetSrc, "'webssh-icon-192.png'")
    && str_contains($pwaAssetSrc, "'webssh-icon-512.png'")
    && is_file($repoRoot.'/resources/assets/webssh-icon.svg')
    && is_file($repoRoot.'/resources/assets/webssh-icon-192.png')
    && is_file($repoRoot.'/resources/assets/webssh-icon-512.png')
    && str_contains($pwaWsCtrlSrc, 'function app(')
    && str_contains($pwaWsCtrlSrc, 'function manifest(')
    && str_contains($pwaWsCtrlSrc, 'application/manifest+json')
    && str_contains($pwaWsCtrlSrc, 'private, max-age=300')
    && str_contains($pwaLayoutSrc, 'rel="manifest"')
    && str_contains($pwaLayoutSrc, 'webssh.workspace.manifest')
    && str_contains($pwaLayoutSrc, ':not(.is-fullscreen)')
    && str_contains($pwaLayoutSrc, '$assetVersion')
    && ! str_contains($pwaLayoutSrc, '!important') // flex sizing avoids overriding fullscreen/mobile
    && ! str_contains($pwaLayoutSrc, 'serviceWorker')
    && str_contains($pwaNavSrc, "!empty(\$standalone) ? route('webssh.workspace.app') : route('webssh.workspace.index')")
    && str_contains($pwaWsBladeSrc, "\$wsLayout ?? 'layouts.librenmsv1'")
    && str_contains($pwaWsBladeSrc, "route('webssh.workspace.app')")
    && str_contains($pwaWsBladeSrc, 'target="_blank" rel="noopener"'),
    'PWA: standalone Workspace app route, auth-gated manifest, icons, safe link, nav, and layout present without service worker');

// 41. Command-level audit event filter wired cleanly in AuditLogReader.
ok(in_array('commands', AuditLogReader::EVENT_FILTERS, true),
    'AuditLogReader::EVENT_FILTERS includes commands for submitted-command filtering and CSV export');

// 42. Trusted client source-IP CIDR allowlist (AccessGuard::clientIpAllowed).
$origClientCidrs = $GLOBALS['wssh_cfg']['webssh.allowed_client_cidrs'] ?? null;
$GLOBALS['wssh_cfg']['webssh.allowed_client_cidrs'] = '';
ok(AccessGuard::clientIpAllowed('203.0.113.5') && AccessGuard::clientIpAllowed(null),
    'clientIpAllowed allows all IPs when WEBSSH_ALLOWED_CLIENT_CIDRS is empty');

$GLOBALS['wssh_cfg']['webssh.allowed_client_cidrs'] = '10.0.0.0/8, 192.0.2.55, 2001:db8::/32, 2001:0db8:abcd::1';
ok(AccessGuard::clientIpAllowed('10.20.30.40')
    && AccessGuard::clientIpAllowed('192.0.2.55')
    && AccessGuard::clientIpAllowed('2001:db8::1')
    && AccessGuard::clientIpAllowed('2001:db8:abcd::1')
    && ! AccessGuard::clientIpAllowed('198.51.100.10')
    && ! AccessGuard::clientIpAllowed('2001:db9::1')
    && ! AccessGuard::clientIpAllowed('')
    && ! AccessGuard::clientIpAllowed('not-an-ip')
    && ! AccessGuard::clientIpAllowed(null),
    'clientIpAllowed enforces IPv4/IPv6 bare IPs and CIDRs and fails closed on empty/invalid client IP');

$GLOBALS['wssh_cfg']['webssh.allowed_client_cidrs'] = '10.0.0.0/8, bad-cidr/99';
ok(! AccessGuard::clientIpAllowed('10.0.0.5'),
    'clientIpAllowed fails closed when any configured entry is malformed');

$GLOBALS['wssh_cfg']['webssh.allowed_client_cidrs'] = ' , ; ';
ok(! AccessGuard::clientIpAllowed('10.0.0.5'),
    'clientIpAllowed fails closed when non-empty setting parses to no valid entries');

$GLOBALS['wssh_cfg']['webssh.allowed_client_cidrs'] = false;
ok(! AccessGuard::clientIpAllowed('10.0.0.5'),
    'clientIpAllowed fails closed when config value is boolean false (Laravel env conversion)');

$GLOBALS['wssh_cfg']['webssh.allowed_client_cidrs'] = true;
ok(! AccessGuard::clientIpAllowed('10.0.0.5'),
    'clientIpAllowed fails closed when config value is boolean true');

$GLOBALS['wssh_cfg']['webssh.allowed_client_cidrs'] = 12345;
ok(! AccessGuard::clientIpAllowed('10.0.0.5'),
    'clientIpAllowed fails closed when config value is non-string scalar');

$GLOBALS['wssh_cfg']['webssh.allowed_client_cidrs'] = ['10.0.0.0/8'];
ok(! AccessGuard::clientIpAllowed('10.0.0.5'),
    'clientIpAllowed fails closed when config value is an array');

$GLOBALS['wssh_cfg']['webssh.allowed_client_cidrs'] = null;
ok(AccessGuard::clientIpAllowed('10.0.0.5'),
    'clientIpAllowed allows all IPs when config value is null');

if ($origClientCidrs === null) {
    unset($GLOBALS['wssh_cfg']['webssh.allowed_client_cidrs']);
} else {
    $GLOBALS['wssh_cfg']['webssh.allowed_client_cidrs'] = $origClientCidrs;
}

// 43. Scheduled access grants in ChangeApprovalStore (window checks, multi-use, prune preservation, revoke).
$grantFile = sys_get_temp_dir().'/webssh-grants-'.bin2hex(random_bytes(4)).'.json';
$origReq2p = $GLOBALS['wssh_cfg']['webssh.require_second_person'] ?? null;
$GLOBALS['wssh_cfg']['webssh.require_second_person'] = false;
$grantStore = new \LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore($grantFile);

$selfGrant = $grantStore->createGrant(10, 'core-1', 5, 'admin', 5, 'admin', 'CHG-9000', time() - 60, time() + 3600, true);
ok($grantStore->isApprovedFor($selfGrant['id'], 10, 5, 'CHG-9000'),
    'Self-grant works while require_second_person is disabled');

$GLOBALS['wssh_cfg']['webssh.require_second_person'] = true;
ok(! $grantStore->isApprovedFor($selfGrant['id'], 10, 5, 'CHG-9000')
    && $grantStore->findActiveGrantFor(10, 5, 'CHG-9000') === null
    && $grantStore->consumeForTicket($selfGrant['id'], 10, 5, null, 'CHG-9000') === 'invalid',
    'Existing self-grant is blocked once require_second_person is enabled');

$selfGrantRefused = false;
try {
    $grantStore->createGrant(10, 'core-1', 5, 'admin', 5, 'admin', 'CHG-9001', time() + 60, time() + 3600);
} catch (InvalidArgumentException) {
    $selfGrantRefused = true;
}
ok($selfGrantRefused, 'createGrant enforces second-person rule when require_second_person is enabled');

$overMaxRefused = false;
try {
    $grantStore->createGrant(10, 'core-1', 7, 'netops', 5, 'admin', 'CHG-9001', time(), time() + 31 * 86400);
} catch (InvalidArgumentException) {
    $overMaxRefused = true;
}
ok($overMaxRefused, 'createGrant rejects windows exceeding 30 days');

$futureGrant = $grantStore->createGrant(10, 'core-1', 7, 'netops', 5, 'admin', 'CHG-9002', time() + 3600, time() + 7200, true);
ok(! $grantStore->isApprovedFor($futureGrant['id'], 10, 7, 'CHG-9002')
    && $grantStore->findActiveGrantFor(10, 7, 'CHG-9002') === null
    && $grantStore->consumeForTicket($futureGrant['id'], 10, 7, null, 'CHG-9002') === 'invalid',
    'Scheduled future grant is rejected before starts_at');

$activeGrant = $grantStore->createGrant(10, 'core-1', 7, 'netops', 5, 'admin', 'CHG-9003', time() - 60, time() + 3600, true);
ok($grantStore->isApprovedFor($activeGrant['id'], 10, 7, 'CHG-9003')
    && ($grantStore->findActiveGrantFor(10, 7, 'chg-9003')['id'] ?? '') === $activeGrant['id']
    && $grantStore->consumeForTicket($activeGrant['id'], 10, 7, null, 'CHG-9003') === 'ok'
    && $grantStore->consumeForTicket($activeGrant['id'], 10, 7, null, 'CHG-9003') === 'ok',
    'Active multi-use grant matches case-insensitively and allows repeated connects during window');

// Old created_at (>24h ago) future/active grants survive prune().
$oldCreated = time() - 100000;
$seedAll = json_decode((string) file_get_contents($grantFile), true);
$seedAll[] = [
    'id' => 'aaaaaaaaaaaaaaaa',
    'kind' => 'grant',
    'device_id' => 11,
    'hostname' => 'core-2',
    'requester_uid' => 7,
    'requester_user' => 'netops',
    'reason' => 'CHG-9004',
    'status' => 'approved',
    'approver_uid' => 5,
    'approver_user' => 'admin',
    'created_at' => $oldCreated,
    'starts_at' => $oldCreated,
    'expires_at' => time() + 3600,
    'single_use' => false,
];
file_put_contents($grantFile, json_encode($seedAll, JSON_PRETTY_PRINT));
$grantStore->createGrant(12, 'core-3', 7, 'netops', 5, 'admin', 'CHG-9005', time() - 10, time() + 600, false);
ok($grantStore->find('aaaaaaaaaaaaaaaa') !== null,
    'prune() preserves active/future grants even when created_at is older than 24 hours');

$singleGrant = $grantStore->createGrant(13, 'core-4', 7, 'netops', 5, 'admin', 'CHG-9006', time() - 10, time() + 600, false);
ok($grantStore->consumeForTicket($singleGrant['id'], 13, 7, null, 'CHG-9006') === 'ok'
    && $grantStore->consumeForTicket($singleGrant['id'], 13, 7, null, 'CHG-9006') === 'invalid',
    'Single-use grant is consumed after first ticket');

// Exclusive expiry boundary: expires_at === now must not be accepted or consumed.
$boundaryNow = time();
$seedBoundary = json_decode((string) file_get_contents($grantFile), true);
$seedBoundary[] = [
    'id' => 'bbbbbbbbbbbbbbbb',
    'kind' => 'grant',
    'device_id' => 14,
    'hostname' => 'core-5',
    'requester_uid' => 7,
    'requester_user' => 'netops',
    'reason' => 'CHG-9007',
    'status' => 'approved',
    'approver_uid' => 5,
    'approver_user' => 'admin',
    'created_at' => $boundaryNow - 60,
    'starts_at' => $boundaryNow - 60,
    'expires_at' => $boundaryNow,
    'single_use' => true,
];
file_put_contents($grantFile, json_encode($seedBoundary, JSON_PRETTY_PRINT));
ok(! $grantStore->isApprovedFor('bbbbbbbbbbbbbbbb', 14, 7, 'CHG-9007')
    && $grantStore->findActiveGrantFor(14, 7, 'CHG-9007') === null
    && $grantStore->consumeForTicket('bbbbbbbbbbbbbbbb', 14, 7, null, 'CHG-9007') === 'invalid'
    && ($grantStore->find('bbbbbbbbbbbbbbbb')['status'] ?? '') === 'approved',
    'Grant at exact expiry boundary (expires_at <= now) is rejected without consuming');

$rev = $grantStore->revoke($activeGrant['id'], 5, 'admin');
ok(($rev['ok'] ?? false) === true
    && ! $grantStore->isApprovedFor($activeGrant['id'], 10, 7, 'CHG-9003')
    && $grantStore->findActiveGrantFor(10, 7, 'CHG-9003') === null,
    'Revoking an active grant immediately blocks future connections');

$listStates = [];
foreach ($grantStore->listAll() as $row) {
    $listStates[$row['id']] = $row['window_state'] ?? '';
}
ok(($listStates[$futureGrant['id']] ?? '') === 'scheduled'
    && ($listStates[$activeGrant['id']] ?? '') === 'revoked'
    && ($listStates['aaaaaaaaaaaaaaaa'] ?? '') === 'active',
    'listAll() exposes scheduled, active, and revoked window_state labels');

if ($origReq2p === null) {
    unset($GLOBALS['wssh_cfg']['webssh.require_second_person']);
} else {
    $GLOBALS['wssh_cfg']['webssh.require_second_person'] = $origReq2p;
}
@unlink($grantFile);
@unlink($grantFile.'.lock');

// 44. TicketSigner::issue caps ticket expiration at grant deadline.
$capNow = 1_767_000_000;
$cappedTicket = TicketSigner::issue([
    'uid' => 7, 'user' => 'netops', 'device_id' => 10, 'hostname' => 'core-1',
    'host' => '10.0.0.1', 'port' => 22, 'legacy' => false,
], str_repeat('s', 40), 30, $capNow, $capNow + 5);
ok($cappedTicket['expires_at'] === $capNow + 5,
    'TicketSigner::issue caps expires_at at grant deadline when shorter than TTL');

$expiredCapRefused = false;
try {
    TicketSigner::issue([
        'uid' => 7, 'user' => 'netops', 'device_id' => 10, 'hostname' => 'core-1',
        'host' => '10.0.0.1', 'port' => 22, 'legacy' => false,
    ], str_repeat('s', 40), 30, $capNow, $capNow);
} catch (InvalidArgumentException) {
    $expiredCapRefused = true;
}
ok($expiredCapRefused, 'TicketSigner::issue refuses ticket when grant deadline has already passed');

echo "All librenms-webssh PHP unit tests passed.\n";
