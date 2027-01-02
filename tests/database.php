<?php

declare(strict_types=1);

/**
 * Real Illuminate Database integration tests (runs against MariaDB 10.11 in CI,
 * or SQLite file locally when DB_CONNECTION is unset).
 *
 * Uses separate PHP subprocesses before and after migration #2 so Eloquent's
 * process-wide column cache mirrors real PHP-FPM requests.
 */

require_once __DIR__.'/../vendor/autoload.php';

use Illuminate\Container\Container;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Support\Facades\Facade;
use Illuminate\Support\Facades\Schema;
use LibreNMS\Plugins\WebSsh\Services\AuditDbStore;
use LibreNMS\Plugins\WebSsh\Services\AuditLogReader;

$phase = 'all';
$auditDirArg = '';
$sqliteFileArg = '';
foreach (array_slice($argv, 1) as $arg) {
    if (str_starts_with($arg, '--phase=')) {
        $phase = substr($arg, 8);
    } elseif (str_starts_with($arg, '--audit-dir=')) {
        $auditDirArg = substr($arg, 12);
    } elseif (str_starts_with($arg, '--sqlite=')) {
        $sqliteFileArg = substr($arg, 9);
    }
}

$dbDriver = (string) (getenv('DB_CONNECTION') ?: 'sqlite');
$GLOBALS['wssh_test_cfg'] = [
    'webssh.audit_dir' => $auditDirArg !== '' ? $auditDirArg : sys_get_temp_dir(),
    'webssh.secret' => str_repeat('s', 40),
    'webssh.allowed_roles' => 'admin,operator',
    'webssh.allowed_users' => '',
    'webssh.audit_db_retention_days' => 30,
];

if (! function_exists('config')) {
    function config(string $key, mixed $default = null): mixed
    {
        return array_key_exists($key, $GLOBALS['wssh_test_cfg']) ? $GLOBALS['wssh_test_cfg'][$key] : $default;
    }
}

function bootCapsule(string $driver, string $sqlitePath): Capsule
{
    $capsule = new Capsule();
    if ($driver === 'mysql' || $driver === 'mariadb') {
        $capsule->addConnection([
            'driver' => 'mysql',
            'host' => (string) (getenv('DB_HOST') ?: '127.0.0.1'),
            'port' => (int) (getenv('DB_PORT') ?: 3306),
            'database' => (string) (getenv('DB_DATABASE') ?: 'webssh_test'),
            'username' => (string) (getenv('DB_USERNAME') ?: 'root'),
            'password' => (string) (getenv('DB_PASSWORD') ?: ''),
            'charset' => 'utf8mb4',
            'collation' => 'utf8mb4_unicode_ci',
            'prefix' => '',
            'strict' => true,
        ]);
    } else {
        $capsule->addConnection([
            'driver' => 'sqlite',
            'database' => $sqlitePath,
            'prefix' => '',
        ]);
    }

    $container = new Container();
    $capsule->setAsGlobal();
    $capsule->bootEloquent();
    if ($driver === 'sqlite') {
        $capsule->getConnection()->statement('PRAGMA synchronous = OFF');
    }
    $container->instance('db', $capsule->getDatabaseManager());
    $container->instance('db.schema', $capsule->schema());
    Facade::setFacadeApplication($container);
    Container::setInstance($container);

    return $capsule;
}

$dbOkCount = 0;
function dbOk(bool $cond, string $label): void
{
    global $dbOkCount;
    if (! $cond) {
        fwrite(STDERR, "DB FAIL: {$label}\n");
        exit(1);
    }
    $dbOkCount++;
    echo "OK: {$label}\n";
}

function makeUser(int $id, string $name, bool $admin = false): object
{
    return new class($id, $name, $admin) {
        public function __construct(public int $user_id, public string $username, private bool $admin) {}
        public function hasRole(string $r): bool { return $this->admin ? $r === 'admin' : $r === 'operator'; }
        public function isAdmin(): bool { return $this->admin; }
    };
}

function runSubphase(string $phase, string $auditDir, string $sqlitePath): void
{
    $cmd = escapeshellarg(PHP_BINARY)
        .' -d zend.assertions=1 -d assert.exception=1 -d memory_limit=128M '
        .escapeshellarg(__FILE__)
        .' --phase='.escapeshellarg($phase)
        .' --audit-dir='.escapeshellarg($auditDir)
        .' --sqlite='.escapeshellarg($sqlitePath);
    passthru($cmd, $code);
    if ($code !== 0) {
        fwrite(STDERR, "DB SUBPHASE FAILED: {$phase} (exit {$code})\n");
        exit($code);
    }
}

$mig1Path = __DIR__.'/../database/migrations/2026_12_20_000001_create_webssh_audit_events_table.php';
$mig2Path = __DIR__.'/../database/migrations/2027_01_01_000001_add_event_id_to_webssh_audit_events_table.php';

if ($phase === 'all') {
    $tmpDir = sys_get_temp_dir().'/webssh-dbtest-'.bin2hex(random_bytes(4));
    mkdir($tmpDir, 0700, true);
    $sqlitePath = $tmpDir.'/test.sqlite';
    if ($dbDriver === 'sqlite') {
        touch($sqlitePath);
    }

    try {
        // Subprocess 1: migrate #1 up/down on empty table, leave #1 migrated, ingest pre-event_id row.
        runSubphase('pre-migration', $tmpDir, $sqlitePath);
        // Subprocess 2: migrate #2 up on populated table, test down() + up(), verify event_id saved!
        runSubphase('migrate-two', $tmpDir, $sqlitePath);
        // Subprocess 3: full filter/escape/paging/CSV/TZ/isolation/prune tests with fresh Eloquent cache.
        runSubphase('post-migration', $tmpDir, $sqlitePath);
        // Subprocess 4: peak memory & truncation check on 40,000 records (~19 MB) with 128 MB limit!
        runSubphase('memory-and-trunc', $tmpDir, $sqlitePath);
    } finally {
        foreach (glob($tmpDir.'/*') ?: [] as $f) {
            @unlink($f);
        }
        @rmdir($tmpDir);
    }

    echo "All real-database ({$dbDriver}) phases passed.\n";
    exit(0);
}

$capsule = bootCapsule($dbDriver, $sqliteFileArg);
AuditDbStore::resetCache();

if ($phase === 'pre-migration') {
    $mig1 = require $mig1Path;
    $mig1->down();
    $mig1->up();
    dbOk(Schema::hasTable('webssh_audit_events'), 'Migration 1 up() creates webssh_audit_events');
    $mig1->down();
    dbOk(! Schema::hasTable('webssh_audit_events'), 'Migration 1 down() drops webssh_audit_events');
    $mig1->up();

    // Test empty table + populated audit.jsonl before migration 2
    $auditFile = $auditDirArg.'/audit.jsonl';
    $lines = [];
    for ($i = 1; $i <= 180; $i++) {
        $sid = sprintf('10000000-0000-4000-8000-%012d', $i);
        $lines[] = json_encode([
            'event' => 'session_end', 'session_id' => $sid, 'uid' => 1, 'user' => 'netadmin',
            'device_id' => 10, 'hostname' => 'empty-db-sw-'.$i, 'host' => '10.0.0.1', 'port' => 22,
            'status' => 'client_closed', 'started_at' => gmdate('Y-m-d\TH:i:s\Z', 1700000000 + $i * 60),
        ]);
    }
    file_put_contents($auditFile, implode("\n", $lines)."\n");
    $admin = makeUser(1, 'netadmin', true);
    $reader = new AuditLogReader();
    $p1 = $reader->queryFiltered(['event' => 'sessions', 'limit' => 50], $admin);
    dbOk(count($p1['rows']) === 50 && $p1['has_older'] === true && $p1['source'] === 'combined',
        'Empty DB + 180 file rows: page 1 has 50 rows and has_older=true');
    $csvCount = 0;
    $reader->streamFiltered(['event' => 'sessions'], $admin, static function () use (&$csvCount): void { $csvCount++; });
    dbOk($csvCount === 180, 'Empty DB + 180 file rows: CSV exports all 180 rows (got '.$csvCount.')');

    // Ingest a legacy row (without event_id) before migration 2
    $legacy = [
        'event' => 'session_end', 'session_id' => '99999999-0000-4000-8000-000000000001',
        'uid' => 20, 'user' => 'alice', 'device_id' => 10, 'hostname' => 'legacy-row',
        'host' => '10.0.0.9', 'port' => 22, 'status' => 'client_closed',
        'started_at' => '2026-01-10T10:00:00Z',
    ];
    dbOk(AuditDbStore::ingest($legacy) && AuditDbStore::ingest($legacy), 'Pre-migration ingest deduplicates legacy row without event_id');
    dbOk((int) Capsule::table('webssh_audit_events')->count() === 1, 'Exactly 1 row before migration 2');
    exit(0);
}

if ($phase === 'migrate-two') {
    $mig2 = require $mig2Path;
    $mig2->up();
    dbOk(Schema::hasColumn('webssh_audit_events', 'event_id'), 'Migration 2 up() adds event_id to populated table');
    dbOk((int) Capsule::table('webssh_audit_events')->count() === 1, 'Migration 2 preserves existing rows');
    $mig2->down();
    dbOk(! Schema::hasColumn('webssh_audit_events', 'event_id'), 'Migration 2 down() removes event_id cleanly');
    $mig2->up();
    dbOk(Schema::hasColumn('webssh_audit_events', 'event_id'), 'Migration 2 re-applies cleanly');
    exit(0);
}

if ($phase === 'post-migration') {
    $admin = makeUser(1, 'netadmin', true);
    $aliceOld = makeUser(20, 'alice', false);
    $aliceNew = makeUser(99, 'alice', false);
    $bob = makeUser(30, 'bob', false);
    $reader = new AuditLogReader();
    $auditFile = $auditDirArg.'/audit.jsonl';

    // Reset table and file for controlled post-migration tests
    Capsule::table('webssh_audit_events')->truncate();
    file_put_contents($auditFile, '');

    // 1. Ingest with & without event_id, and duplicate ingest
    $evId1 = 'aaaaaaaa-1111-4111-8111-000000000001';
    $withId = [
        'event' => 'session_end', 'event_id' => $evId1, 'session_id' => 'bbbbbbbb-1111-4111-8111-000000000001',
        'uid' => 20, 'user' => 'alice', 'ssh_user' => 'ops', 'device_id' => 10, 'hostname' => 'core-sw01',
        'host' => '10.10.0.1', 'port' => 22, 'status' => 'client_closed', 'started_at' => '2026-06-01T10:00:00Z',
        'reason' => 'special %_\\!"\' chars',
    ];
    dbOk(AuditDbStore::ingest($withId), 'ingest() saves row with event_id');
    dbOk(AuditDbStore::ingest($withId), 'ingest() duplicate with same event_id succeeds idempotently');
    $withIdTrimmed = $withId;
    $withIdTrimmed['reason'] = null;
    dbOk(AuditDbStore::ingest($withIdTrimmed), 'ingest() duplicate with trimmed/null field deduped by event_id');
    $rowCount = (int) Capsule::table('webssh_audit_events')->count();
    $storedEvtId = (string) Capsule::table('webssh_audit_events')->value('event_id');
    dbOk($rowCount === 1 && $storedEvtId === $evId1, 'event_id column persisted and deduplicated (count=1)');

    // 2. Special character searches on real SQL engine (Item 1: ESCAPE '!')
    foreach (['%_\\!"\'', '%_', 'a\\b', '!', "'", '"', 'core-sw'] as $needle) {
        $probe = $withId;
        $probe['event_id'] = AuditDbStore::uuidV4();
        $probe['hostname'] = 'host-'.$needle;
        $probe['reason'] = 'hit '.$needle;
        $probe['started_at'] = '2026-06-01T11:00:00Z';
        if ($needle === 'a\\b') {
            AuditDbStore::ingest($probe);
        }
        $qRes = $reader->queryFiltered(['event' => 'sessions', 'q' => $needle], $admin);
        dbOk(is_array($qRes['rows']), "q filter executes without SQL error for {$needle}");
        if ($needle === '%_' || $needle === 'a\\b' || $needle === '!' || $needle === "'" || $needle === '"') {
            dbOk(count($qRes['rows']) >= 1, "q filter literally matches {$needle}");
        }
    }
    $devNameRes = $reader->queryFiltered(['event' => 'sessions', 'device' => 'core-sw'], $admin);
    $devIdRes = $reader->queryFiltered(['event' => 'sessions', 'device' => '10'], $admin);
    $userRes = $reader->queryFiltered(['event' => 'sessions', 'user' => 'alice'], $admin);
    $noWildcard = $reader->queryFiltered(['event' => 'sessions', 'q' => 'core%'], $admin);
    dbOk(count($devNameRes['rows']) >= 1 && count($devIdRes['rows']) >= 1 && count($userRes['rows']) >= 1 && count($noWildcard['rows']) === 0,
        'device name, device ID, user filter work and unescaped % is treated literally');

    // 3. Every event type filter works without SQL errors (incl. collab_ and approval_ ESCAPE '!')
    $extraEvents = [
        ['event' => 'session_start', 'uid' => 20, 'user' => 'alice', 'device_id' => 10, 'hostname' => 's1', 'started_at' => '2026-06-02T01:00:00Z'],
        ['event' => 'bulk_start', 'uid' => 30, 'user' => 'bob', 'device_id' => 10, 'hostname' => 'b1', 'command' => 'show ver', 'at' => '2026-06-02T02:00:00Z'],
        ['event' => 'sftp_upload', 'uid' => 30, 'user' => 'bob', 'device_id' => 10, 'hostname' => 'u1', 'path' => '/tmp/x', 'ok' => false, 'error' => 'interrupted', 'at' => '2026-06-02T03:00:00Z'],
        ['event' => 'collab_request', 'owner_uid' => 20, 'owner_user' => 'alice', 'collab_user' => 'bob', 'device_id' => 10, 'hostname' => 'c1', 'at' => '2026-06-02T04:00:00Z'],
        ['event' => 'watch_start', 'uid' => 20, 'user' => 'alice', 'watcher_uid' => 1, 'watcher_user' => 'netadmin', 'device_id' => 10, 'hostname' => 'w1', 'at' => '2026-06-02T05:00:00Z'],
        ['event' => 'approval_denied', 'uid' => 20, 'user' => 'alice', 'approver_user' => 'netadmin', 'device_id' => 10, 'hostname' => 'a1', 'at' => '2026-06-02T06:00:00Z'],
        ['event' => 'hostkey_rejected', 'uid' => 1, 'user' => 'netadmin', 'device_id' => 0, 'hostname' => 'h1', 'host' => '10.0.0.5', 'at' => '2026-06-02T07:00:00Z'],
        ['event' => 'command_blocked', 'uid' => 30, 'user' => 'bob', 'device_id' => 10, 'hostname' => 'p1', 'command' => 'reload', 'at' => '2026-06-02T08:00:00Z'],
        ['event' => 'command_submitted', 'uid' => 30, 'user' => 'bob', 'device_id' => 10, 'hostname' => 'p1', 'command' => 'show version', 'approximate' => false, 'at' => '2026-06-02T08:30:00Z'],
    ];
    foreach ($extraEvents as $e) {
        $e['event_id'] = AuditDbStore::uuidV4();
        AuditDbStore::ingest($e);
    }
    foreach (AuditLogReader::EVENT_FILTERS as $mode) {
        $mr = $reader->queryFiltered(['event' => $mode], $admin);
        dbOk(count($mr['rows']) >= 1, "Event filter '{$mode}' returns rows on real DB");
    }
    $probRes = $reader->queryFiltered(['event' => 'all', 'problems' => true], $admin);
    dbOk(count($probRes['rows']) >= 4, 'problems filter matches interrupted, denied, rejected, and blocked events');

    // 4. Two users + reused username isolation on real DB
    $aliceNewRow = [
        'event' => 'session_end', 'event_id' => AuditDbStore::uuidV4(), 'session_id' => 'cccccccc-1111-4111-8111-000000000001',
        'uid' => 99, 'user' => 'alice', 'device_id' => 10, 'hostname' => 'alice-new-only',
        'host' => '10.9.0.1', 'port' => 22, 'status' => 'client_closed', 'started_at' => '2026-06-03T10:00:00Z',
    ];
    AuditDbStore::ingest($aliceNewRow);
    $newView = $reader->queryFiltered(['event' => 'all', 'user' => 'alice'], $aliceNew);
    $bobView = $reader->queryFiltered(['event' => 'sessions'], $bob);
    $oldView = $reader->queryFiltered(['event' => 'sessions'], $aliceOld);
    dbOk(count($newView['rows']) === 1 && ($newView['rows'][0]['hostname'] ?? '') === 'alice-new-only',
        'Reused username (uid=99) sees ONLY uid=99 rows on real DB');
    dbOk(count($bobView['rows']) === 0 && count($oldView['rows']) >= 1,
        'Non-admin users never see each other rows on real DB');

    // 5. Combined paging: 120 DB rows + 60 newer file rows + 10 duplicates + same-second border rows!
    Capsule::table('webssh_audit_events')->truncate();
    $allExpected = [];
    $sameSecTs = '2026-07-01T12:00:00Z';
    $fileRows = [];
    for ($i = 1; $i <= 120; $i++) {
        $ts = ($i >= 45 && $i <= 58) ? $sameSecTs : gmdate('Y-m-d\TH:i:s\Z', strtotime('2026-07-01T10:00:00Z') + $i * 60);
        $ev = [
            'event' => 'session_end', 'event_id' => sprintf('d0000000-0000-4000-8000-%012d', $i),
            'session_id' => sprintf('e0000000-0000-4000-8000-%012d', $i),
            'uid' => 1, 'user' => 'netadmin', 'device_id' => 10, 'hostname' => 'db-'.$i,
            'host' => '10.1.0.1', 'port' => 22, 'status' => 'client_closed', 'started_at' => $ts,
        ];
        AuditDbStore::ingest($ev);
        $allExpected[$ev['event_id']] = true;
        if ($i > 110) {
            $fileRows[] = json_encode($ev); // 10 duplicates in both DB and file!
        }
    }
    for ($i = 1; $i <= 60; $i++) {
        $ts = gmdate('Y-m-d\TH:i:s\Z', strtotime('2026-07-01T14:00:00Z') + $i * 60);
        $ev = [
            'event' => 'session_end', 'event_id' => sprintf('f0000000-0000-4000-8000-%012d', $i),
            'session_id' => sprintf('f1000000-0000-4000-8000-%012d', $i),
            'uid' => 1, 'user' => 'netadmin', 'device_id' => 10, 'hostname' => 'file-'.$i,
            'host' => '10.2.0.1', 'port' => 22, 'status' => 'client_closed', 'started_at' => $ts,
        ];
        $fileRows[] = json_encode($ev);
        $allExpected[$ev['event_id']] = true;
    }
    file_put_contents($auditFile, implode("\n", $fileRows)."\n");

    // Walk forward with Older
    $walkForward = [];
    $cursor = null;
    $lastPrev = null;
    $pages = 0;
    do {
        $pg = $reader->queryFiltered(['event' => 'sessions', 'limit' => 50, 'cursor' => $cursor, 'dir' => 'older'], $admin);
        $pages++;
        foreach ($pg['rows'] as $r) {
            $walkForward[] = $r['event_id'];
        }
        $lastPrev = $pg['prev_cursor'];
        $cursor = $pg['next_cursor'];
    } while ($pg['has_older'] && $pages < 10);
    dbOk(count($walkForward) === 180 && count(array_unique($walkForward)) === 180,
        'Walking Older across 120 DB + 60 file + 10 dupes + same-second border yields all 180 unique rows exactly once');

    // Walk backward with Newer
    $walkBack = [];
    $cursor = $lastPrev;
    $backPages = 0;
    while ($cursor !== null && $backPages < 10) {
        $pg = $reader->queryFiltered(['event' => 'sessions', 'limit' => 50, 'cursor' => $cursor, 'dir' => 'newer'], $admin);
        $backPages++;
        $walkBack = array_merge(array_column($pg['rows'], 'event_id'), $walkBack);
        if (! $pg['has_newer']) {
            break;
        }
        $cursor = $pg['prev_cursor'];
    }
    $combinedBack = array_unique(array_merge(array_slice($walkForward, -30), $walkBack));
    dbOk(count($combinedBack) === 180,
        'Walking back with Newer recovers every single record across DB + file borders ('.count($combinedBack).'/180)');

    // Combined CSV export
    $csvIds = [];
    $reader->streamFiltered(['event' => 'sessions'], $admin, static function (array $r) use (&$csvIds): void {
        $csvIds[] = $r['event_id'];
    });
    dbOk(count($csvIds) === 180 && count(array_unique($csvIds)) === 180,
        'Combined CSV streams all 180 unique rows with zero duplicates');

    // 5b. CSV order with DB + plain + .gz (exact match to walking all history pages + 12-row limit)
    Capsule::table('webssh_audit_events')->truncate();
    file_put_contents($auditFile, '');
    $gzPath2 = $auditDirArg.'/audit.jsonl.2.gz';
    $gz2 = gzopen($gzPath2, 'wb');
    $plain15 = [];
    for ($i = 0; $i <= 14; $i++) {
        $ev = [
            'event' => 'session_end', 'event_id' => sprintf('c5000000-0000-4000-8000-%012d', $i),
            'session_id' => sprintf('c6000000-0000-4000-8000-%012d', $i),
            'uid' => 1, 'user' => 'netadmin', 'device_id' => 10, 'hostname' => 'n'.$i,
            'host' => '10.4.0.1', 'port' => 22, 'status' => 'client_closed',
            'started_at' => gmdate('Y-m-d\TH:i:s\Z', strtotime('2026-08-01T10:00:00Z') + $i * 60),
        ];
        if ($i <= 4) {
            gzwrite($gz2, json_encode($ev)."\n");
        } elseif ($i <= 9) {
            $plain15[] = json_encode($ev);
        } else {
            AuditDbStore::ingest($ev);
        }
    }
    gzclose($gz2);
    file_put_contents($auditFile, implode("\n", $plain15)."\n");

    $expected15 = array_map(static fn (int $i): string => 'n'.$i, range(14, 0));
    $csvAll15 = [];
    $reader->streamFiltered(['event' => 'sessions'], $admin, static function (array $r) use (&$csvAll15): void {
        $csvAll15[] = $r['hostname'];
    });
    $csvLim12 = [];
    $limRes = $reader->streamFiltered(['event' => 'sessions'], $admin, static function (array $r) use (&$csvLim12): void {
        $csvLim12[] = $r['hostname'];
    }, 12);
    $pageOrder = [];
    $pCur = null;
    do {
        $pg = $reader->queryFiltered(['event' => 'sessions', 'limit' => 4, 'cursor' => $pCur, 'dir' => 'older'], $admin);
        foreach ($pg['rows'] as $row) {
            $pageOrder[] = $row['hostname'];
        }
        $pCur = $pg['next_cursor'];
    } while ($pg['has_older']);
    @unlink($gzPath2);
    dbOk($csvAll15 === $expected15 && $csvAll15 === $pageOrder,
        'CSV order across DB + plain + .gz is strictly newest-first and matches history pages: '.implode(' ', $csvAll15));
    dbOk($csvLim12 === array_slice($expected15, 0, 12) && $limRes['truncated'] === true,
        'CSV 12-row limit keeps n14..n3 and drops n2..n0: '.implode(' ', $csvLim12));

    // 5c. PR #44 item 4: Session with 231 events in MariaDB keeps session_start & session_end and sets truncated=true.
    Capsule::table('webssh_audit_events')->truncate();
    file_put_contents($auditFile, '');
    $bigSid = 'dddddddd-1111-4111-8111-000000000231';
    AuditDbStore::ingest([
        'event' => 'session_start', 'event_id' => AuditDbStore::uuidV4(), 'session_id' => $bigSid,
        'uid' => 20, 'user' => 'alice', 'ssh_user' => 'netops', 'device_id' => 10, 'hostname' => 'big-sw01',
        'host' => '10.0.0.231', 'port' => 22, 'auth_method' => 'password',
        'started_at' => '2026-08-01T10:00:00Z', 'at' => '2026-08-01T10:00:00Z',
    ]);
    for ($i = 1; $i <= 229; $i++) {
        AuditDbStore::ingest([
            'event' => 'command_blocked', 'event_id' => AuditDbStore::uuidV4(), 'session_id' => $bigSid,
            'uid' => 20, 'user' => 'alice', 'device_id' => 10, 'hostname' => 'big-sw01',
            'command' => 'reload '.$i, 'reason' => 'policy',
            'at' => gmdate('Y-m-d\TH:i:s\Z', strtotime('2026-08-01T10:00:00Z') + $i),
        ]);
    }
    AuditDbStore::ingest([
        'event' => 'session_end', 'event_id' => AuditDbStore::uuidV4(), 'session_id' => $bigSid,
        'uid' => 20, 'user' => 'alice', 'ssh_user' => 'netops', 'device_id' => 10, 'hostname' => 'big-sw01',
        'host' => '10.0.0.231', 'port' => 22, 'auth_method' => 'password',
        'started_at' => '2026-08-01T10:00:00Z', 'ended_at' => '2026-08-01T10:10:00Z',
        'duration_s' => 600, 'status' => 'client_closed', 'has_transcript' => false, 'has_cast' => false,
    ]);
    $bigDet = $reader->findSessionDetails($bigSid, $aliceOld);
    $bigEvents = array_map(static fn (array $e): string => (string) ($e['event'] ?? ''), $bigDet['timeline'] ?? []);
    dbOk($bigDet !== null
        && count($bigDet['timeline']) === 200
        && $bigDet['truncated'] === true
        && in_array('session_start', $bigEvents, true)
        && in_array('session_end', $bigEvents, true),
        'PR #44 item 4: 231-event session returns 200 rows, truncated=true, and preserves session_start + session_end');
    // Also verify session_start + session_end come back even when they have LATER timestamps than the first 200 events.
    Capsule::table('webssh_audit_events')->truncate();
    $bigSidLate = 'dddddddd-1111-4111-8111-000000000232';
    for ($i = 1; $i <= 229; $i++) {
        AuditDbStore::ingest([
            'event' => 'command_blocked', 'event_id' => AuditDbStore::uuidV4(), 'session_id' => $bigSidLate,
            'uid' => 20, 'user' => 'alice', 'device_id' => 10, 'hostname' => 'big-sw02',
            'command' => 'reload '.$i, 'reason' => 'policy',
            'at' => gmdate('Y-m-d\TH:i:s\Z', strtotime('2026-08-02T09:00:00Z') + $i),
        ]);
    }
    AuditDbStore::ingest([
        'event' => 'session_start', 'event_id' => AuditDbStore::uuidV4(), 'session_id' => $bigSidLate,
        'uid' => 20, 'user' => 'alice', 'ssh_user' => 'netops', 'device_id' => 10, 'hostname' => 'big-sw02',
        'host' => '10.0.0.232', 'port' => 22, 'auth_method' => 'password',
        'started_at' => '2026-08-02T10:00:00Z', 'at' => '2026-08-02T10:00:00Z',
    ]);
    AuditDbStore::ingest([
        'event' => 'session_end', 'event_id' => AuditDbStore::uuidV4(), 'session_id' => $bigSidLate,
        'uid' => 20, 'user' => 'alice', 'ssh_user' => 'netops', 'device_id' => 10, 'hostname' => 'big-sw02',
        'host' => '10.0.0.232', 'port' => 22, 'auth_method' => 'password',
        'started_at' => '2026-08-02T10:00:00Z', 'ended_at' => '2026-08-02T10:10:00Z',
        'duration_s' => 600, 'status' => 'client_closed', 'has_transcript' => false, 'has_cast' => false,
    ]);
    $bigDetLate = $reader->findSessionDetails($bigSidLate, $aliceOld);
    $bigLateEvents = array_map(static fn (array $e): string => (string) ($e['event'] ?? ''), $bigDetLate['timeline'] ?? []);
    dbOk($bigDetLate !== null
        && count($bigDetLate['timeline']) === 200
        && $bigDetLate['truncated'] === true
        && in_array('session_start', $bigLateEvents, true)
        && in_array('session_end', $bigLateEvents, true),
        'PR #44 item 4: 231-event session with session_start/end past row 200 still returns 200 rows, truncated=true, and preserves both');

    // 6. Timezone tests: Europe/Bucharest & America/New_York around midnight & DST change
    foreach (['Europe/Bucharest' => ['2026-12-31T22:30:00Z', '2026-03-29T00:30:00Z'], 'America/New_York' => ['2026-12-31T22:30:00Z', '2026-11-01T05:30:00Z']] as $tz => $timestamps) {
        date_default_timezone_set($tz);
        Capsule::table('webssh_audit_events')->truncate();
        file_put_contents($auditFile, '');
        $tzFileLines = [];
        foreach ($timestamps as $idx => $ts) {
            $ev = [
                'event' => 'session_end', 'event_id' => AuditDbStore::uuidV4(),
                'session_id' => sprintf('70000000-0000-4000-8000-%012d', $idx + 1),
                'uid' => 1, 'user' => 'netadmin', 'device_id' => 10, 'hostname' => 'tz-'.$idx,
                'host' => '10.3.0.1', 'port' => 22, 'status' => 'client_closed', 'started_at' => $ts,
            ];
            AuditDbStore::ingest($ev);
            $tzFileLines[] = json_encode($ev);
        }
        file_put_contents($auditFile, implode("\n", $tzFileLines)."\n");
        $dbMidnight = AuditDbStore::queryFiltered(['event' => 'sessions', 'from' => '2026-12-31', 'to' => '2026-12-31'], $admin);
        $fileReaderOnly = new AuditLogReader($auditDirArg);
        $fileMidnight = $fileReaderOnly->queryFiltered(['event' => 'sessions', 'from' => '2026-12-31', 'to' => '2026-12-31'], $admin);
        dbOk(count($dbMidnight['rows']) === 1 && count($fileMidnight['rows']) === 1
            && ($dbMidnight['rows'][0]['started_at'] ?? '') === '2026-12-31T22:30:00Z',
            "Timezone {$tz}: 2026-12-31T22:30Z matches UTC date 2026-12-31 identically in DB and file");

        $dstDay = substr($timestamps[1], 0, 10);
        $dbDst = AuditDbStore::queryFiltered(['event' => 'sessions', 'from' => $dstDay, 'to' => $dstDay], $admin);
        $fileDst = $fileReaderOnly->queryFiltered(['event' => 'sessions', 'from' => $dstDay, 'to' => $dstDay], $admin);
        dbOk(count($dbDst['rows']) === 1 && count($fileDst['rows']) === 1,
            "Timezone {$tz}: DST transition timestamp matches UTC date {$dstDay} in DB and file");
    }

    // 7. Prune dry-run & real delete in timezone Europe/Bucharest
    date_default_timezone_set('Europe/Bucharest');
    Capsule::table('webssh_audit_events')->truncate();
    AuditDbStore::ingest(['event' => 'session_end', 'event_id' => AuditDbStore::uuidV4(), 'uid' => 1, 'user' => 'a', 'started_at' => gmdate('Y-m-d\TH:i:s\Z', time() - 40 * 86400)]);
    AuditDbStore::ingest(['event' => 'session_end', 'event_id' => AuditDbStore::uuidV4(), 'uid' => 1, 'user' => 'a', 'started_at' => gmdate('Y-m-d\TH:i:s\Z', time() - 29 * 86400 - 3600)]);
    $dry = AuditDbStore::pruneOlderThan(30, 500, true);
    $real = AuditDbStore::pruneOlderThan(30, 500, false);
    dbOk($dry['deleted'] === 1 && $real['deleted'] === 1 && (int) Capsule::table('webssh_audit_events')->count() === 1,
        'pruneOlderThan() deletes only rows older than UTC cutoff even under Europe/Bucharest timezone');

    exit(0);
}

if ($phase === 'memory-and-trunc') {
    $admin = makeUser(1, 'netadmin', true);
    $bigDir = $auditDirArg.'/big';
    mkdir($bigDir, 0700, true);
    $bigFile = $bigDir.'/audit.jsonl';
    $fp = fopen($bigFile, 'wb');
    $firstSid = '';
    for ($i = 1; $i <= 40000; $i++) {
        $sid = sprintf('80000000-0000-4000-8000-%012d', $i);
        if ($i === 1) {
            $firstSid = $sid;
        }
        fwrite($fp, json_encode([
            'event' => 'session_end', 'event_id' => $sid, 'session_id' => $sid,
            'uid' => 1, 'user' => 'netadmin', 'device_id' => 1,
            'hostname' => 'mem-sw-'.$i, 'host' => '10.0.0.1', 'port' => 22,
            'status' => 'client_closed', 'started_at' => gmdate('Y-m-d\TH:i:s\Z', 1700000000 + $i),
            'reason' => str_repeat('x', 220),
        ])."\n");
    }
    fclose($fp);
    $mb = round(filesize($bigFile) / 1048576, 2);

    $reader = new AuditLogReader($bigDir);
    $pg = $reader->queryFiltered(['event' => 'sessions', 'limit' => 50], $admin);
    $peakQueryMb = round(memory_get_peak_usage(true) / 1048576, 2);
    dbOk(count($pg['rows']) === 50 && $pg['truncated'] === true && $peakQueryMb < 64.0,
        "40k records ({$mb} MB) queryFiltered: truncated=true, peak={$peakQueryMb} MB (< 64 MB)");

    $foundOld = $reader->findSession($firstSid);
    dbOk($foundOld !== null && ($foundOld['hostname'] ?? '') === 'mem-sw-1',
        "findSession() locates oldest record in {$mb} MB file with no size limit");

    // .gz archive newest record inclusion check
    $gzDir = $auditDirArg.'/gzcheck';
    mkdir($gzDir, 0700, true);
    $gz = gzopen($gzDir.'/audit.jsonl.1.gz', 'wb');
    for ($i = 1; $i <= 5000; $i++) {
        gzwrite($gz, json_encode([
            'event' => 'session_end', 'event_id' => sprintf('90000000-0000-4000-8000-%012d', $i),
            'session_id' => sprintf('91000000-0000-4000-8000-%012d', $i),
            'uid' => 1, 'user' => 'netadmin', 'device_id' => 1,
            'hostname' => 'gz-sw-'.$i, 'host' => '10.0.0.1', 'port' => 22,
            'status' => 'client_closed', 'started_at' => gmdate('Y-m-d\TH:i:s\Z', 1600000000 + $i),
        ])."\n");
    }
    gzclose($gz);
    $gzReader = new AuditLogReader($gzDir);
    $gzPg = $gzReader->queryFiltered(['event' => 'sessions', 'limit' => 5], $admin);
    dbOk(($gzPg['rows'][0]['hostname'] ?? '') === 'gz-sw-5000',
        '.gz streaming reader returns the NEWEST record (gz-sw-5000), not oldest');

    // PR #42 review item 3: overlapping sessions (out-of-order started_at), cross-file long session, and DST fall-back hour.
    $ovDir = $auditDirArg.'/overlap';
    mkdir($ovDir, 0700, true);
    $ovRows = [
        ['name' => 's1030', 'start' => '2026-10-20T10:30:00Z', 'end' => '2026-10-20T10:35:00Z'],
        ['name' => 's1100', 'start' => '2026-10-20T11:00:00Z', 'end' => '2026-10-20T11:10:00Z'],
        ['name' => 's1000', 'start' => '2026-10-20T10:00:00Z', 'end' => '2026-10-20T12:00:00Z'],
        ['name' => 's1230', 'start' => '2026-10-20T12:30:00Z', 'end' => '2026-10-20T12:35:00Z'],
    ];
    $ovLines = '';
    foreach ($ovRows as $idx => $ov) {
        $ovLines .= json_encode([
            'event' => 'session_end', 'event_id' => sprintf('a0000000-0000-4000-8000-%012d', $idx + 1),
            'session_id' => sprintf('a1000000-0000-4000-8000-%012d', $idx + 1),
            'uid' => 1, 'user' => 'netadmin', 'device_id' => 1,
            'hostname' => $ov['name'], 'host' => '10.0.0.1', 'port' => 22,
            'status' => 'client_closed', 'started_at' => $ov['start'], 'ended_at' => $ov['end'],
        ])."\n";
    }
    file_put_contents($ovDir.'/audit.jsonl', $ovLines);
    $ovReader = new AuditLogReader($ovDir);
    $ovHist = array_map(static fn (array $r): string => (string) $r['hostname'], $ovReader->queryFiltered(['event' => 'sessions', 'limit' => 50], $admin)['rows']);
    $ovCsv = [];
    $ovReader->streamFiltered(['event' => 'sessions'], $admin, static function (array $r) use (&$ovCsv): void { $ovCsv[] = (string) $r['hostname']; });
    $ovCsvLim3 = [];
    $ovReader->streamFiltered(['event' => 'sessions'], $admin, static function (array $r) use (&$ovCsvLim3): void { $ovCsvLim3[] = (string) $r['hostname']; }, 3);
    dbOk($ovHist === ['s1230', 's1100', 's1030', 's1000']
        && $ovCsv === $ovHist
        && $ovCsvLim3 === ['s1230', 's1100', 's1030'],
        'PR #42 item 3: overlapping sessions CSV matches history order (all: '.implode(' ', $ovCsv).', lim3: '.implode(' ', $ovCsvLim3).')');

    // Cross-file long session: started before neighbors in audit.jsonl.1, ended later in audit.jsonl.
    $cfDir = $auditDirArg.'/crossfile';
    mkdir($cfDir, 0700, true);
    file_put_contents($cfDir.'/audit.jsonl.1',
        json_encode(['event' => 'session_end', 'event_id' => 'b0000000-0000-4000-8000-000000000001', 'session_id' => 'b1000000-0000-4000-8000-000000000001', 'uid' => 1, 'user' => 'netadmin', 'device_id' => 1, 'hostname' => 'nb-1030', 'host' => '10.0.0.1', 'port' => 22, 'status' => 'client_closed', 'started_at' => '2026-10-20T10:30:00Z', 'ended_at' => '2026-10-20T10:35:00Z'])."\n"
        .json_encode(['event' => 'session_end', 'event_id' => 'b0000000-0000-4000-8000-000000000002', 'session_id' => 'b1000000-0000-4000-8000-000000000002', 'uid' => 1, 'user' => 'netadmin', 'device_id' => 1, 'hostname' => 'nb-1100', 'host' => '10.0.0.1', 'port' => 22, 'status' => 'client_closed', 'started_at' => '2026-10-20T11:00:00Z', 'ended_at' => '2026-10-20T11:10:00Z'])."\n"
    );
    file_put_contents($cfDir.'/audit.jsonl',
        json_encode(['event' => 'session_end', 'event_id' => 'b0000000-0000-4000-8000-000000000003', 'session_id' => 'b1000000-0000-4000-8000-000000000003', 'uid' => 1, 'user' => 'netadmin', 'device_id' => 1, 'hostname' => 'long-1000', 'host' => '10.0.0.1', 'port' => 22, 'status' => 'client_closed', 'started_at' => '2026-10-20T10:00:00Z', 'ended_at' => '2026-10-20T12:00:00Z'])."\n"
        .json_encode(['event' => 'session_end', 'event_id' => 'b0000000-0000-4000-8000-000000000004', 'session_id' => 'b1000000-0000-4000-8000-000000000004', 'uid' => 1, 'user' => 'netadmin', 'device_id' => 1, 'hostname' => 'nb-1230', 'host' => '10.0.0.1', 'port' => 22, 'status' => 'client_closed', 'started_at' => '2026-10-20T12:30:00Z', 'ended_at' => '2026-10-20T12:35:00Z'])."\n"
    );
    $cfReader = new AuditLogReader($cfDir);
    $cfHist = array_map(static fn (array $r): string => (string) $r['hostname'], $cfReader->queryFiltered(['event' => 'sessions', 'limit' => 50], $admin)['rows']);
    $cfCsv = [];
    $cfReader->streamFiltered(['event' => 'sessions'], $admin, static function (array $r) use (&$cfCsv): void { $cfCsv[] = (string) $r['hostname']; });
    dbOk($cfHist === ['nb-1230', 'nb-1100', 'nb-1030', 'long-1000'] && $cfCsv === $cfHist,
        'PR #42 item 3: cross-file long session CSV matches history order ('.implode(' ', $cfCsv).')');

    // DB rows across Europe/Bucharest DST fall-back hour (2026-10-25: 00:30Z -> 03:30 EEST, 01:15Z -> 03:15 EET, 01:45Z -> 03:45 EET).
    $prevTz = date_default_timezone_get();
    date_default_timezone_set('Europe/Bucharest');
    Capsule::table('webssh_audit_events')->truncate();
    $dstRows = [
        ['name' => 'dst-0030z', 'ts' => '2026-10-25T00:30:00Z', 'id' => 'c0000000-0000-4000-8000-000000000001'],
        ['name' => 'dst-0115z', 'ts' => '2026-10-25T01:15:00Z', 'id' => 'c0000000-0000-4000-8000-000000000002'],
        ['name' => 'dst-0145z', 'ts' => '2026-10-25T01:45:00Z', 'id' => 'c0000000-0000-4000-8000-000000000003'],
    ];
    foreach ($dstRows as $dr) {
        AuditDbStore::ingest([
            'event' => 'session_end', 'event_id' => $dr['id'], 'session_id' => str_replace('c000', 'c100', $dr['id']),
            'uid' => 1, 'user' => 'netadmin', 'device_id' => 1,
            'hostname' => $dr['name'], 'host' => '10.0.0.1', 'port' => 22,
            'status' => 'client_closed', 'started_at' => $dr['ts'], 'ended_at' => $dr['ts'],
        ]);
    }
    $dstReader = new AuditLogReader(null);
    $dstHist = array_map(static fn (array $r): string => (string) $r['hostname'], $dstReader->queryFiltered(['event' => 'sessions', 'from' => '2026-10-25', 'to' => '2026-10-25', 'limit' => 50], $admin)['rows']);
    $dstCsv = [];
    $dstReader->streamFiltered(['event' => 'sessions', 'from' => '2026-10-25', 'to' => '2026-10-25'], $admin, static function (array $r) use (&$dstCsv): void { $dstCsv[] = (string) $r['hostname']; });
    date_default_timezone_set($prevTz);
    dbOk($dstHist === ['dst-0145z', 'dst-0115z', 'dst-0030z'] && $dstCsv === $dstHist,
        'PR #42 item 3: DST fall-back DB CSV matches history order ('.implode(' ', $dstCsv).')');

    // Clean up extra test dirs
    foreach ([$ovDir, $cfDir] as $d) {
        foreach (glob($d.'/*') ?: [] as $f) { @unlink($f); }
        @rmdir($d);
    }

    // PR #42 review item 1: php -S early disconnect and 1s max_execution_time leave 0 temp files.
    $leakDir = $auditDirArg.'/leaktest';
    $leakTmp = $leakDir.'/tmp';
    mkdir($leakTmp, 0700, true);
    $leakRouter = $leakDir.'/router.php';
    $rootDir = dirname(__DIR__);
    file_put_contents($leakRouter, "<?php\n"
        ."function config(string \$k, mixed \$d = null): mixed { return \$k === 'webssh.secret' ? str_repeat('s', 40) : \$d; }\n"
        .'require '.var_export($rootDir.'/src/Services/TextLimit.php', true).";\n"
        .'require '.var_export($rootDir.'/src/Services/AccessGuard.php', true).";\n"
        .'require '.var_export($rootDir.'/src/Services/AuditDbStore.php', true).";\n"
        .'require '.var_export($rootDir.'/src/Services/AuditLogReader.php', true).";\n"
        .'$r = new \\LibreNMS\\Plugins\\WebSsh\\Services\\AuditLogReader('.var_export($gzDir, true).");\n"
        ."header('Content-Type: text/csv');\n"
        ."\$slow = isset(\$_GET['slow']);\n"
        ."if (\$slow) { set_time_limit(1); }\n"
        ."\$admin = new class { public int \$user_id = 1; public string \$username = 'netadmin'; public function hasRole(string \$r): bool { return \$r === 'admin'; } };\n"
        ."\$res = \$r->streamFiltered(['event' => 'sessions'], \$admin, function (\$row) use (\$slow): void {\n"
        ."    echo \$row['hostname'].\"\\n\"; @ob_flush(); @flush();\n"
        ."    if (\$slow) { \$t = microtime(true); while (microtime(true) - \$t < 0.005) {} }\n"
        ."});\n"
        .'file_put_contents('.var_export($leakDir.'/done.txt', true).", json_encode(\$res));\n");
    $leakEnv = array_merge($_ENV, ['TMPDIR' => $leakTmp, 'PATH' => (string) getenv('PATH')]);
    $leakPort = 18940 + random_int(0, 40);
    $leakProc = proc_open([PHP_BINARY, '-d', 'max_execution_time=1', '-S', '127.0.0.1:'.$leakPort, $leakRouter], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $leakPipes, null, $leakEnv);
    if (is_resource($leakProc)) {
        usleep(400000);
        $sock = @stream_socket_client('tcp://127.0.0.1:'.$leakPort, $en, $es, 2);
        if (is_resource($sock)) {
            fwrite($sock, "GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n");
            fread($sock, 512);
            fclose($sock);
        }
        usleep(600000);
        $leftDisc = array_values(array_diff(scandir($leakTmp) ?: [], ['.', '..']));
        @unlink($leakDir.'/done.txt');
        @file_get_contents('http://127.0.0.1:'.$leakPort.'/?slow=1', false, stream_context_create(['http' => ['timeout' => 5]]));
        usleep(400000);
        $leftTime = array_values(array_diff(scandir($leakTmp) ?: [], ['.', '..']));
        $leakFinished = file_exists($leakDir.'/done.txt');
        proc_terminate($leakProc);
        proc_close($leakProc);
        dbOk(count($leftDisc) === 0 && count($leftTime) === 0 && ! $leakFinished,
            'PR #42 item 1: php -S leaves 0 temp files on early disconnect and 1s max_execution_time abort');
    }
    foreach (glob($leakTmp.'/*') ?: [] as $f) { @unlink($f); }
    @unlink($leakDir.'/done.txt');
    @unlink($leakRouter);
    @rmdir($leakTmp);
    @rmdir($leakDir);

    @unlink($bigFile);
    @rmdir($bigDir);
    @unlink($gzDir.'/audit.jsonl.1.gz');
    @rmdir($gzDir);
    exit(0);
}
