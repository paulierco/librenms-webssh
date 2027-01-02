<?php

declare(strict_types=1);

/**
 * Standalone controller, route, and role-matrix integration tests for librenms-webssh (v0.25.0).
 *
 * Exercises real PHP controllers directly against realistic LibreNMS / Laravel request,
 * Gate, Http, Device, and User stubs — catching missing policy checks, governance bypasses,
 * approval-binding regressions, and controller wiring errors that unit/grep tests miss.
 *
 * Run: php -d zend.assertions=1 -d assert.exception=1 tests/integration.php
 */

namespace Illuminate\Console {
    class Command
    {
        /** @var string */
        protected $signature = '';
        /** @var string */
        protected $description = '';
        /** @var list<string> */
        public array $messages = [];

        public function info(string $msg): void { $this->messages[] = 'INFO: '.$msg; }
        public function error(string $msg): void { $this->messages[] = 'ERROR: '.$msg; }
        public function warn(string $msg): void { $this->messages[] = 'WARN: '.$msg; }
    }
}

namespace Illuminate\Support {
    class ServiceProvider
    {
        protected mixed $app = null;
        protected function mergeConfigFrom(string $path, string $key): void {}
        protected function loadViewsFrom(string $path, string $namespace): void {}
        protected function loadRoutesFrom(string $path): void {}
        protected function loadMigrationsFrom(string $path): void {}
        /** @param list<string> $commands */
        protected function commands(array $commands): void {}
    }
}

namespace Illuminate\Http {
    class Request
    {
        private ?object $userObj;
        /** @var array<string, mixed> */
        private array $inputs;
        /** @var array<string, mixed> */
        private array $queries;
        /** @var array<string, string> */
        private array $headers;
        private ?string $ipAddr;

        /**
         * @param array<string, mixed> $inputs
         * @param array<string, mixed> $queries
         * @param array<string, string> $headers
         */
        public function __construct(?object $user = null, array $inputs = [], array $queries = [], array $headers = [], ?string $ip = '127.0.0.1')
        {
            $this->userObj = $user;
            $this->inputs = $inputs;
            $this->queries = $queries;
            $this->headers = $headers;
            $this->ipAddr = $ip;
        }

        public function ip(): ?string
        {
            return $this->ipAddr;
        }

        public function user(): ?object
        {
            return $this->userObj;
        }

        public function input(?string $key = null, mixed $default = null): mixed
        {
            if ($key === null) {
                return $this->inputs;
            }

            return array_key_exists($key, $this->inputs) ? $this->inputs[$key] : $default;
        }

        public function has(string $key): bool
        {
            return array_key_exists($key, $this->inputs);
        }

        /**
         * @param list<string> $keys
         * @return array<string, mixed>
         */
        public function only(array $keys): array
        {
            $out = [];
            foreach ($keys as $k) {
                if (array_key_exists($k, $this->inputs)) {
                    $out[$k] = $this->inputs[$k];
                }
            }

            return $out;
        }

        public function query(?string $key = null, mixed $default = null): mixed
        {
            if ($key === null) {
                return $this->queries;
            }

            return array_key_exists($key, $this->queries) ? $this->queries[$key] : $default;
        }

        public function header(string $key, ?string $default = null): ?string
        {
            foreach ($this->headers as $k => $v) {
                if (strcasecmp($k, $key) === 0) {
                    return $v;
                }
            }

            return $default;
        }

        public function json(): object
        {
            $data = $this->inputs;

            return new class($data) {
                /** @param array<string, mixed> $data */
                public function __construct(private readonly array $data) {}
                /** @return array<string, mixed> */
                public function all(): array { return $this->data; }
            };
        }
    }

    class Response
    {
        /** @param array<string, string> $headers */
        public function __construct(
            public readonly string $content = '',
            public readonly int $status = 200,
            public readonly array $headers = []
        ) {}

        public function getStatusCode(): int { return $this->status; }
        public function getContent(): string { return $this->content; }
    }

    class JsonResponse extends Response
    {
        /** @param array<string, mixed> $payload */
        public function __construct(
            public readonly array $payload = [],
            int $status = 200,
            array $headers = []
        ) {
            parent::__construct((string) json_encode($payload), $status, $headers);
        }
    }
}

namespace Illuminate\Http\Client {
    class Response
    {
        /** @param array<string, mixed> $body */
        public function __construct(
            private readonly int $statusCode = 200,
            private readonly array $body = []
        ) {}

        public function status(): int { return $this->statusCode; }
        public function ok(): bool { return $this->statusCode === 200; }
        public function successful(): bool { return $this->statusCode >= 200 && $this->statusCode < 300; }

        public function json(?string $key = null, mixed $default = null): mixed
        {
            if ($key === null) {
                return $this->body;
            }

            return array_key_exists($key, $this->body) ? $this->body[$key] : $default;
        }
    }

    class PendingRequest
    {
        /** @var array<string, string> */
        private array $headers = [];
        private string $poolKey = '';

        public function timeout(int $seconds): self { return $this; }
        public function as(string $key): self { $this->poolKey = $key; return $this; }
        /** @param array<string, string> $headers */
        public function withHeaders(array $headers): self { $this->headers = array_merge($this->headers, $headers); return $this; }

        public function get(string $url): Response
        {
            return $this->dispatch('GET', $url, []);
        }

        /** @param array<string, mixed> $payload */
        public function post(string $url, array $payload = []): Response
        {
            return $this->dispatch('POST', $url, $payload);
        }

        /** @param array<string, mixed> $payload */
        private function dispatch(string $method, string $url, array $payload): Response
        {
            $GLOBALS['wssh_http_calls'][] = ['method' => $method, 'url' => $url, 'payload' => $payload, 'headers' => $this->headers];
            $handler = $GLOBALS['wssh_http_handler'] ?? null;
            if (is_callable($handler)) {
                $res = $handler($method, $url, $payload, $this->headers);
                if ($res instanceof Response) {
                    return $res;
                }
            }

            return new Response(200, ['ok' => true]);
        }

        public function poolKey(): string { return $this->poolKey; }
    }

    class Pool
    {
        /** @var array<string, Response> */
        public array $results = [];

        public function as(string $key): object
        {
            $pool = $this;

            return new class($pool, $key) {
                /** @var array<string, string> */
                private array $headers = [];

                public function __construct(private readonly Pool $pool, private readonly string $key) {}
                public function timeout(int $seconds): self { return $this; }
                /** @param array<string, string> $headers */
                public function withHeaders(array $headers): self { $this->headers = array_merge($this->headers, $headers); return $this; }
                /** @param array<string, mixed> $payload */
                public function post(string $url, array $payload = []): Response
                {
                    $req = (new PendingRequest())->withHeaders($this->headers);
                    $resp = $req->post($url, $payload);
                    $this->pool->results[$this->key] = $resp;

                    return $resp;
                }
            };
        }
    }
}

namespace Illuminate\Support\Facades {
    use Illuminate\Http\Client\PendingRequest;
    use Illuminate\Http\Client\Pool;
    use Illuminate\Http\Client\Response;

    class Gate
    {
        public static function allows(string $ability, mixed $model = null): bool
        {
            $cb = $GLOBALS['wssh_gate'] ?? null;
            if (is_callable($cb)) {
                return (bool) $cb($ability, $model);
            }

            return true;
        }

        public static function authorize(string $ability, mixed $model = null): void
        {
            if (! self::allows($ability, $model)) {
                throw new \TestHttpException(403, 'Gate denied: '.$ability);
            }
        }
    }

    class Http
    {
        public static function timeout(int $seconds): PendingRequest
        {
            return (new PendingRequest())->timeout($seconds);
        }

        /** @return array<string, Response> */
        public static function pool(callable $callback): array
        {
            $pool = new Pool();
            $callback($pool);

            return $pool->results;
        }
    }

    class Log
    {
        public static function critical(string $msg, array $ctx = []): void
        {
            $GLOBALS['wssh_logs'][] = ['level' => 'critical', 'msg' => $msg, 'ctx' => $ctx];
        }

        public static function error(string $msg, array $ctx = []): void
        {
            $GLOBALS['wssh_logs'][] = ['level' => 'error', 'msg' => $msg, 'ctx' => $ctx];
        }

        public static function warning(string $msg, array $ctx = []): void
        {
            $GLOBALS['wssh_logs'][] = ['level' => 'warning', 'msg' => $msg, 'ctx' => $ctx];
        }
    }

    class Mail
    {
        public static function raw(string $text, callable $cb): void {}
    }

    class Schema
    {
        public static function hasTable(string $table): bool
        {
            return (bool) ($GLOBALS['wssh_tables'][$table] ?? false);
        }

        public static function hasColumn(string $table, string $column): bool { return false; }
    }

    class DB
    {
        public static function table(string $table): object
        {
            return new class {
                public function where(mixed ...$args): self { return $this; }
                public function value(string $col): mixed { return null; }
                public function count(): int { return 0; }
            };
        }
    }

    class Cache
    {
        public static function get(string $key, mixed $default = null): mixed
        {
            if (! empty($GLOBALS['wssh_cache_throw'])) {
                throw new \RuntimeException('Simulated cache unavailable');
            }
            $entry = $GLOBALS['wssh_cache'][$key] ?? null;
            if (! is_array($entry)) {
                return $default;
            }
            if (($entry['expires'] ?? 0) <= time()) {
                unset($GLOBALS['wssh_cache'][$key]);

                return $default;
            }

            return $entry['value'];
        }

        public static function put(string $key, mixed $value, int $ttl): bool
        {
            if (! empty($GLOBALS['wssh_cache_throw'])) {
                throw new \RuntimeException('Simulated cache unavailable');
            }
            $GLOBALS['wssh_cache'][$key] = ['value' => $value, 'ttl' => $ttl, 'expires' => time() + $ttl];
            $GLOBALS['wssh_cache_puts'][] = ['key' => $key, 'value' => $value, 'ttl' => $ttl];

            return true;
        }
    }
}

namespace LibreNMS\Interfaces\UI {
    use App\Models\Device;
    use Illuminate\Http\Request;

    interface DeviceTab
    {
        public function visible(Device $device): bool;
        public function slug(): string;
        public function icon(): string;
        public function name(): string;
        /** @return array<string, mixed> */
        public function data(Device $device, Request $request): array;
    }
}

namespace App\Plugins\Hooks {
    abstract class MenuEntryHook {}
}

namespace LibreNMS\Plugins\WebSsh\Models {
    class WebSshAuditEvent
    {
        /** @var array<string, mixed> */
        public array $payload = [];

        /** @param array<string, mixed> $payload */
        public function __construct(array $payload = []) { $this->payload = $payload; }
        /** @return array<string, mixed> */
        public function toArray(): array { return $this->payload; }

        public static function query(): object
        {
            $rows = array_values($GLOBALS['wssh_db_audit_rows'] ?? []);

            return new class($rows) {
                /** @var list<array<string, mixed>> */
                private array $rows;
                /** @param list<array<string, mixed>> $rows */
                public function __construct(array $rows) { $this->rows = $rows; }
                public function orderBy(string $col, string $dir = 'asc'): self { return $this; }
                public function orderByDesc(string $col): self { return $this; }
                public function where(mixed ...$args): self
                {
                    if (count($args) === 2 && is_string($args[0])) {
                        $col = $args[0];
                        $val = $args[1];
                        $this->rows = array_values(array_filter(
                            $this->rows,
                            static fn (array $r): bool => ($r[$col] ?? null) === $val
                        ));
                    } elseif (count($args) === 3 && is_string($args[0]) && strtolower((string) $args[1]) === 'like') {
                        $col = $args[0];
                        $needle = trim((string) $args[2], '%');
                        $this->rows = array_values(array_filter(
                            $this->rows,
                            static function (array $r) use ($col, $needle): bool {
                                $hay = $col === 'payload' ? (json_encode($r) ?: '') : (string) ($r[$col] ?? '');

                                return $needle === '' || str_contains($hay, $needle);
                            }
                        ));
                    }

                    return $this;
                }
                public function whereIn(string $col, array $vals): self
                {
                    $this->rows = array_values(array_filter(
                        $this->rows,
                        static fn (array $r): bool => in_array($r[$col] ?? '', $vals, true)
                    ));

                    return $this;
                }
                public function limit(int $n): self { $this->rows = array_slice($this->rows, 0, $n); return $this; }
                /** @return list<WebSshAuditEvent> */
                public function get(): array
                {
                    return array_map(static fn (array $r): WebSshAuditEvent => new WebSshAuditEvent($r), $this->rows);
                }
            };
        }
    }
}

namespace App\Models {
    class User
    {
        public int $user_id;
        public int $id;
        public string $username;
        private bool $adminFlag;
        private bool $globalReadFlag;
        /** @var list<string> */
        private array $roles;

        /** @param list<string> $roles */
        public function __construct(int $id, string $username, bool $isAdmin = false, array $roles = [], bool $globalRead = false)
        {
            $this->user_id = $id;
            $this->id = $id;
            $this->username = $username;
            $this->adminFlag = $isAdmin;
            $this->roles = $roles;
            $this->globalReadFlag = $globalRead;
        }

        public function isAdmin(): bool { return $this->adminFlag; }
        public function hasGlobalRead(): bool { return $this->globalReadFlag; }
        public function hasRole(string $role): bool { return in_array($role, $this->roles, true); }

        public static function query(): object
        {
            return new class {
                private ?string $whereCol = null;
                private mixed $whereVal = null;

                public function find(int $id): ?User
                {
                    return $GLOBALS['wssh_users'][$id] ?? null;
                }

                public function where(string $col, mixed $val): self
                {
                    $this->whereCol = $col;
                    $this->whereVal = $val;

                    return $this;
                }

                public function first(): ?User
                {
                    foreach ($GLOBALS['wssh_users'] ?? [] as $u) {
                        if ($this->whereCol === 'username' && ($u->username ?? null) === $this->whereVal) {
                            return $u;
                        }
                    }

                    return null;
                }
            };
        }
    }

    class UserPref
    {
        /** @var array<string, mixed> */
        public static array $store = [];

        public static function getPref(object $user, string $pref, mixed $default = null): mixed
        {
            $k = ((int) ($user->user_id ?? $user->id ?? 0)).':'.$pref;

            return array_key_exists($k, self::$store) ? self::$store[$k] : $default;
        }

        public static function setPref(object $user, string $pref, mixed $val): void
        {
            $k = ((int) ($user->user_id ?? $user->id ?? 0)).':'.$pref;
            self::$store[$k] = $val;
        }

        public static function query(): object
        {
            return new class {
                private string $prefFilter = '';

                public function where(string $col, mixed $val): self
                {
                    if ($col === 'pref') {
                        $this->prefFilter = (string) $val;
                    }

                    return $this;
                }

                public function pluck(string $col): object
                {
                    $ids = [];
                    foreach (array_keys(UserPref::$store) as $k) {
                        [$uid, $pref] = array_pad(explode(':', $k, 2), 2, '');
                        if ($this->prefFilter === '' || $pref === $this->prefFilter) {
                            $ids[] = (int) $uid;
                        }
                    }

                    return new class($ids) {
                        /** @param list<int> $ids */
                        public function __construct(private readonly array $ids) {}
                        public function unique(): self { return new self(array_values(array_unique($this->ids))); }
                        /** @return list<int> */
                        public function all(): array { return $this->ids; }
                    };
                }
            };
        }
    }

    class Eventlog
    {
        /** @var list<string> */
        public static array $entries = [];

        public static function log(string $message, mixed $device = null, string $type = 'system'): void
        {
            self::$entries[] = $message;
        }
    }

    class Device
    {
        public int $device_id;
        public string $hostname;
        public string $ip;
        public string $os;
        public int $disabled;
        public int $status;
        public string $notes;
        /** @var list<object> */
        public array $groups;
        /** @var array<string, mixed> */
        private array $attribs;

        /** @var list<string> */
        public array $ipv4Addresses = [];
        /** @var list<string> */
        public array $ipv6Addresses = [];

        /**
         * @param list<object> $groups
         * @param array<string, mixed> $attribs
         * @param list<string> $ipv4Addresses
         * @param list<string> $ipv6Addresses
         */
        public function __construct(
            int $id,
            string $hostname,
            string $ip,
            string $os = 'ios',
            int $disabled = 0,
            string $notes = '',
            array $groups = [],
            array $attribs = [],
            array $ipv4Addresses = [],
            array $ipv6Addresses = []
        ) {
            $this->device_id = $id;
            $this->hostname = $hostname;
            $this->ip = $ip;
            $this->os = $os;
            $this->disabled = $disabled;
            $this->status = 1;
            $this->notes = $notes;
            $this->groups = $groups;
            $this->attribs = $attribs;
            $this->ipv4Addresses = $ipv4Addresses;
            $this->ipv6Addresses = $ipv6Addresses;
        }

        public function getAttrib(string $key): mixed
        {
            return $this->attribs[$key] ?? null;
        }

        public static function query(): object
        {
            $GLOBALS['wssh_device_query_count'] = (int) ($GLOBALS['wssh_device_query_count'] ?? 0) + 1;
            if (! empty($GLOBALS['wssh_device_query_throw'])) {
                throw new \RuntimeException('Simulated LibreNMS database connection error');
            }
            $devices = array_values($GLOBALS['wssh_devices'] ?? []);

            return new class($devices) {
                /** @var list<Device> */
                private array $rows;
                /** @var list<array{col:string,val:mixed}> */
                private array $orConds = [];
                /** @var list<string>|null */
                private ?array $selectedCols = null;

                /** @param list<Device> $rows */
                public function __construct(array $rows) { $this->rows = $rows; }

                public function whereHas(string $relation, callable $cb): self
                {
                    if ($relation === 'ipv4' || $relation === 'ipv6') {
                        $addrCollector = new class {
                            /** @var list<string> */
                            public array $vals = [];

                            public function where(string $col, mixed $val = null): self
                            {
                                if (is_string($val)) {
                                    $this->vals[] = strtolower($val);
                                }

                                return $this;
                            }

                            /** @param list<mixed> $vals */
                            public function whereIn(string $col, array $vals): self
                            {
                                foreach ($vals as $v) {
                                    $this->vals[] = strtolower((string) $v);
                                }

                                return $this;
                            }
                        };
                        $cb($addrCollector);
                        $this->rows = array_values(array_filter($this->rows, static function (Device $d) use ($relation, $addrCollector): bool {
                            $list = $relation === 'ipv4' ? $d->ipv4Addresses : $d->ipv6Addresses;
                            foreach ($list as $addr) {
                                if (in_array(strtolower($addr), $addrCollector->vals, true)) {
                                    return true;
                                }
                            }

                            return false;
                        }));

                        return $this;
                    }
                    if ($relation !== 'groups') {
                        return $this;
                    }
                    $collector = new class {
                        /** @var list<string> */
                        public array $names = [];
                        /** @var list<int> */
                        public array $ids = [];

                        public function where(callable|string $col, mixed $val = null): self
                        {
                            if (is_callable($col)) {
                                $col($this);
                            }

                            return $this;
                        }

                        /** @param list<mixed> $bindings */
                        public function whereRaw(string $sql, array $bindings = []): self
                        {
                            foreach ($bindings as $b) {
                                $this->names[] = strtolower((string) $b);
                            }

                            return $this;
                        }

                        /** @param list<mixed> $vals */
                        public function whereIn(string $col, array $vals): self
                        {
                            foreach ($vals as $v) {
                                if (str_contains($col, 'id')) {
                                    $this->ids[] = (int) $v;
                                } else {
                                    $this->names[] = strtolower((string) $v);
                                }
                            }

                            return $this;
                        }

                        /** @param list<mixed> $vals */
                        public function orWhereIn(string $col, array $vals): self
                        {
                            return $this->whereIn($col, $vals);
                        }
                    };
                    $cb($collector);
                    $this->rows = array_values(array_filter($this->rows, static function (Device $d) use ($collector): bool {
                        foreach ($d->groups as $g) {
                            $gName = strtolower(trim((string) ($g->name ?? '')));
                            $gId = (int) ($g->id ?? 0);
                            if (($gName !== '' && in_array($gName, $collector->names, true)) || ($gId > 0 && in_array($gId, $collector->ids, true))) {
                                return true;
                            }
                        }

                        return false;
                    }));

                    return $this;
                }

                /** @param list<int> $ids */
                public function whereIn(string $col, array $ids): self
                {
                    $this->rows = array_values(array_filter($this->rows, static fn (Device $d): bool => in_array($d->{$col} ?? null, $ids, true)));

                    return $this;
                }

                public function where(string|callable $col, mixed $val = null): self
                {
                    if (is_callable($col)) {
                        $col($this);

                        return $this;
                    }
                    if ($col === 'hostname') {
                        $this->orConds[] = ['col' => 'hostname', 'val' => $val];

                        return $this;
                    }
                    $this->rows = array_values(array_filter($this->rows, static fn (Device $d): bool => ($d->{$col} ?? null) === $val));

                    return $this;
                }

                public function orWhere(string $col, mixed $val): self
                {
                    $this->orConds[] = ['col' => $col, 'val' => $val];

                    return $this;
                }

                public function orderBy(string $col): self { return $this; }
                public function limit(int $n): self { return $this; }
                /** @param list<string> $cols */
                public function select(array $cols): self { $this->selectedCols = $cols; return $this; }
                public function with(string $rel): self { return $this; }

                public function find(int $id): ?Device
                {
                    foreach ($this->rows as $d) {
                        if ($d->device_id === $id) {
                            return $d;
                        }
                    }

                    return null;
                }

                public function first(): ?Device
                {
                    $all = $this->get();

                    return $all[0] ?? null;
                }

                /** @return list<Device> */
                public function get(): array
                {
                    if ($this->orConds === []) {
                        $out = $this->rows;
                    } else {
                        $conds = $this->orConds;
                        $out = array_values(array_filter($this->rows, static function (Device $d) use ($conds): bool {
                            foreach ($conds as $c) {
                                if ($c['col'] === 'hostname' && $d->hostname === $c['val']) {
                                    return true;
                                }
                                if ($c['col'] === 'ip') {
                                    $bin = @inet_pton($d->ip);
                                    if ($d->ip === $c['val'] || ($bin !== false && $bin === $c['val'])) {
                                        return true;
                                    }
                                }
                            }

                            return false;
                        }));
                    }
                    $GLOBALS['wssh_device_rows_loaded'] = (int) ($GLOBALS['wssh_device_rows_loaded'] ?? 0) + count($out);
                    if ($this->selectedCols !== null) {
                        $GLOBALS['wssh_device_last_select'] = $this->selectedCols;
                    }

                    return $out;
                }
            };
        }
    }
}

namespace {
    use App\Models\Device;
    use App\Models\User;
    use App\Models\UserPref;
    use Illuminate\Http\Client\Response as HttpClientResponse;
    use Illuminate\Http\JsonResponse;
    use Illuminate\Http\Request;
    use Illuminate\Http\Response;
    use LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshApprovalController;
    use LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshAuditController;
    use LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshBulkController;
    use LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshDeviceController;
    use LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshHostKeyController;
    use LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshPreferencesController;
    use LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshShareController;
    use LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshWorkspaceController;
    use LibreNMS\Plugins\WebSsh\Services\AdhocPolicyStore;
    use LibreNMS\Plugins\WebSsh\Services\AuditLogReader;
    use LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore;
    use LibreNMS\Plugins\WebSsh\Services\CredentialBroker;
    use LibreNMS\Plugins\WebSsh\Services\JumpHostStore;
    use LibreNMS\Plugins\WebSsh\Services\KeyVault;
    use LibreNMS\Plugins\WebSsh\Services\SettingsTemplates;
    use LibreNMS\Plugins\WebSsh\Services\TargetResolver;
    use LibreNMS\Plugins\WebSsh\Services\UserPreferences;
    use LibreNMS\Plugins\WebSsh\Tabs\WebSshTab;

    final class TestHttpException extends RuntimeException
    {
        public function __construct(public readonly int $status, string $message = '')
        {
            parent::__construct($message !== '' ? $message : 'HTTP '.$status, $status);
        }
    }

    $tmpBase = sys_get_temp_dir().'/webssh-int-'.bin2hex(random_bytes(4));
    mkdir($tmpBase, 0700, true);
    $auditDir = $tmpBase.'/audit';
    mkdir($auditDir, 0700, true);

    $GLOBALS['wssh_cfg'] = [
        'webssh.secret' => 'integration-test-secret-0123456789abcdef',
        'webssh.secret_previous' => '',
        'webssh.vault_key' => '',
        'webssh.device_tab' => true,
        'webssh.audit_enabled' => true,
        'webssh.audit_dir' => $auditDir,
        'webssh.eventlog_enabled' => true,
        'webssh.allow_saved_keys' => true,
        'webssh.allow_user_jump_hosts' => false,
        'webssh.allow_legacy_crypto' => false,
        'webssh.allow_share_rw' => false,
        'webssh.allow_break_glass' => true,
        'webssh.allowed_roles' => 'admin,operator',
        'webssh.ability_roles' => '',
        'webssh.command_policies' => '',
        'webssh.allowed_ports' => '22',
        'webssh.default_port' => 22,
        'webssh.jump_hosts' => '',
        'webssh.jump_allowed_cidrs' => '',
        'webssh.sensitive_groups' => 'core-prod',
        'webssh.sensitive_reason_pattern' => '^CHG-\d+',
        'webssh.require_second_person' => false,
        'webssh.require_notes_ack' => false,
        'webssh.credential_provider' => 'none',
        'webssh.approvals_file' => $tmpBase.'/approvals.json',
        'webssh.adhoc_policy_file' => $tmpBase.'/adhoc.json',
        'webssh.templates_file' => $tmpBase.'/templates.json',
        'webssh.snapshots_dir' => $tmpBase.'/snapshots',
        'webssh.proxy_internal_url' => 'http://127.0.0.1:8765',
        'webssh.ws_path' => '/plugin/webssh/ws',
        'webssh.ticket_ttl_seconds' => 30,
        'webssh.bulk_concurrency' => 5,
        'webssh.bulk_timeout_seconds' => 15,
    ];
    $GLOBALS['wssh_auth_user'] = null;
    $GLOBALS['wssh_app'] = [];
    $GLOBALS['wssh_devices'] = [];
    $GLOBALS['wssh_gate'] = null;
    $GLOBALS['wssh_http_handler'] = null;
    $GLOBALS['wssh_http_calls'] = [];
    $GLOBALS['wssh_logs'] = [];

    function config(string $key, mixed $default = null): mixed
    {
        return array_key_exists($key, $GLOBALS['wssh_cfg']) ? $GLOBALS['wssh_cfg'][$key] : $default;
    }

    function app(?string $class = null): mixed
    {
        if ($class === null) {
            return null;
        }
        if (isset($GLOBALS['wssh_app'][$class])) {
            return $GLOBALS['wssh_app'][$class];
        }

        return new $class();
    }

    function auth(): object
    {
        return new class {
            public function user(): ?object { return $GLOBALS['wssh_auth_user']; }
        };
    }

    function response(?string $content = null, int $status = 200, array $headers = []): mixed
    {
        if ($content !== null) {
            return new Response($content, $status, $headers);
        }

        return new class {
            /** @param array<string, mixed> $data */
            public function json(array $data = [], int $status = 200, array $headers = []): JsonResponse
            {
                return new JsonResponse($data, $status, $headers);
            }
        };
    }

    function abort(int $code, string $message = ''): never
    {
        throw new TestHttpException($code, $message);
    }

    function abort_unless(bool $condition, int $code, string $message = ''): void
    {
        if (! $condition) {
            throw new TestHttpException($code, $message);
        }
    }

    function abort_if(bool $condition, int $code, string $message = ''): void
    {
        if ($condition) {
            throw new TestHttpException($code, $message);
        }
    }

    function route(string $name, array $params = []): string
    {
        return '/route/'.$name.'?'.http_build_query($params);
    }

    function url(string $path = ''): string
    {
        return 'http://localhost'.$path;
    }

    function storage_path(string $path = ''): string
    {
        global $tmpBase;

        return $tmpBase.'/'.$path;
    }

    function view(string $name, array $data = []): array
    {
        return ['view' => $name, 'data' => $data];
    }

    // Load all plugin PHP sources (contracts, services, provider, tab, controllers).
    $repoRoot = dirname(__DIR__);
    foreach (glob($repoRoot.'/src/Contracts/*.php') ?: [] as $f) {
        require_once $f;
    }
    foreach (glob($repoRoot.'/src/Services/*.php') ?: [] as $f) {
        require_once $f;
    }
    require_once $repoRoot.'/src/WebSshServiceProvider.php';
    require_once $repoRoot.'/src/Tabs/WebSshTab.php';
    require_once $repoRoot.'/src/Hooks/WebSshBulkMenu.php';
    foreach (glob($repoRoot.'/src/Console/*.php') ?: [] as $f) {
        require_once $f;
    }
    foreach (glob($repoRoot.'/src/Http/Controllers/*.php') ?: [] as $f) {
        require_once $f;
    }

    $passed = 0;
    function itOk(bool $cond, string $label): void
    {
        global $passed;
        if (! $cond) {
            fwrite(STDERR, "INTEGRATION FAIL: {$label}\n");
            exit(1);
        }
        $passed++;
        echo "OK: {$label}\n";
    }

    /** @return array{status:int,payload:array<string,mixed>,content:string,error:string} */
    function callCtrl(callable $fn): array
    {
        try {
            $res = $fn();
            if ($res instanceof JsonResponse) {
                return ['status' => $res->status, 'payload' => $res->payload, 'content' => $res->content, 'error' => (string) ($res->payload['error'] ?? '')];
            }
            if ($res instanceof Response) {
                return ['status' => $res->status, 'payload' => [], 'content' => $res->content, 'error' => ''];
            }

            return ['status' => 200, 'payload' => is_array($res) ? $res : [], 'content' => '', 'error' => ''];
        } catch (TestHttpException $e) {
            return ['status' => $e->status, 'payload' => [], 'content' => '', 'error' => $e->getMessage()];
        }
    }

    $admin = new User(1, 'netadmin', true, ['admin']);
    $operator = new User(2, 'bob', false, ['operator']);
    $viewer = new User(3, 'readonly_user', false, ['user'], true);

    $normalDev = new Device(10, 'access-sw01', '10.10.1.10', 'ios', 0, 'Verify uplink before reboot');
    $sensitiveDev = new Device(20, 'core-rtr01', '10.20.1.1', 'ios', 0, '', [(object) ['id' => 5, 'name' => 'core-prod']]);
    $disabledDev = new Device(30, 'retired-sw01', '10.10.1.30', 'ios', 1);
    $GLOBALS['wssh_devices'] = [10 => $normalDev, 20 => $sensitiveDev, 30 => $disabledDev];

    $resolver = new TargetResolver();
    $vault = new KeyVault();
    $jumps = new JumpHostStore();
    $prefs = new UserPreferences();
    $templates = new SettingsTemplates($GLOBALS['wssh_cfg']['webssh.templates_file']);
    $approvalStore = new ChangeApprovalStore($GLOBALS['wssh_cfg']['webssh.approvals_file']);
    $adhocStore = new AdhocPolicyStore($GLOBALS['wssh_cfg']['webssh.adhoc_policy_file']);
    $GLOBALS['wssh_app'][ChangeApprovalStore::class] = $approvalStore;
    $GLOBALS['wssh_app'][AdhocPolicyStore::class] = $adhocStore;
    $GLOBALS['wssh_app'][JumpHostStore::class] = $jumps;
    $GLOBALS['wssh_app'][UserPreferences::class] = $prefs;
    $GLOBALS['wssh_app'][KeyVault::class] = $vault;
    $GLOBALS['wssh_app'][TargetResolver::class] = $resolver;

    // ── 1. Bulk Runner permission matrix, command policies, sensitive-device & second-person checks ──
    $bulkCtrl = new WebSshBulkController();

    // 1a. {"bulk":"none"} blocks startJob() with HTTP 403.
    $GLOBALS['wssh_cfg']['webssh.ability_roles'] = '{"bulk":"none"}';
    $r2 = callCtrl(fn () => $bulkCtrl->startJob(new Request($operator, ['device_ids' => [10], 'command' => 'show version', 'username' => 'ops', 'password' => 'pw']), $resolver, $vault, $jumps));
    itOk($r2['status'] === 403, 'Bulk startJob() enforces ability_roles {"bulk":"none"} (403)');
    $GLOBALS['wssh_cfg']['webssh.ability_roles'] = '';

    // 1b. Command policy allow-list blocks "reload" on startJob().
    $GLOBALS['wssh_cfg']['webssh.command_policies'] = '{"operator":{"allow":"^(show|/(interface|ip) .*print)\\b"}}';
    $rReloadJob = callCtrl(fn () => $bulkCtrl->startJob(new Request($operator, ['device_ids' => [10], 'command' => 'reload', 'username' => 'ops', 'password' => 'pw']), $resolver, $vault, $jumps));
    itOk($rReloadJob['status'] === 403, 'Bulk startJob() enforces WEBSSH_COMMAND_POLICIES allow-list (blocks reload with 403)');

    // 1c. Invalid PCRE-only (?i) command policy fails CLOSED in Bulk Runner.
    $GLOBALS['wssh_cfg']['webssh.command_policies'] = '{"operator":{"allow":"(?i)^show"}}';
    $rBadPolBulk = callCtrl(fn () => $bulkCtrl->startJob(new Request($operator, ['device_ids' => [10], 'command' => 'show version', 'username' => 'ops', 'password' => 'pw']), $resolver, $vault, $jumps));
    itOk($rBadPolBulk['status'] === 403, 'Bulk startJob() fails CLOSED on invalid PCRE-only (?i) policy (403)');
    $GLOBALS['wssh_cfg']['webssh.command_policies'] = '';

    // 1d. Bulk targeting sensitive device as operator (lacks bulk.sensitive) -> 403; as admin under require_second_person=true -> 422.
    $rSensOp = callCtrl(fn () => $bulkCtrl->startJob(new Request($operator, ['device_ids' => [20], 'command' => 'show ver', 'username' => 'ops', 'password' => 'pw', 'reason' => 'CHG-100']), $resolver, $vault, $jumps));
    itOk($rSensOp['status'] === 403, 'Bulk startJob() blocks non-admin on sensitive device lacking bulk.sensitive (403)');

    $GLOBALS['wssh_cfg']['webssh.require_second_person'] = true;
    $rSens2p = callCtrl(fn () => $bulkCtrl->startJob(new Request($admin, ['device_ids' => [20], 'command' => 'show ver', 'username' => 'ops', 'password' => 'pw', 'reason' => 'CHG-100']), $resolver, $vault, $jumps));
    itOk($rSens2p['status'] === 422, 'Bulk startJob() refuses sensitive devices when WEBSSH_REQUIRE_SECOND_PERSON=true (422)');
    $GLOBALS['wssh_cfg']['webssh.require_second_person'] = false;

    // 1e. Disabled device excluded from bulk execution.
    $GLOBALS['wssh_http_calls'] = [];
    $rDisabled = callCtrl(fn () => $bulkCtrl->startJob(new Request($admin, ['device_ids' => [30], 'command' => 'show ver', 'username' => 'ops', 'password' => 'pw']), $resolver, $vault, $jumps));
    itOk($rDisabled['status'] === 422 && count($GLOBALS['wssh_http_calls']) === 0, 'Bulk startJob() excludes disabled devices and makes zero proxy calls (422)');

    // ── 2. Device ticket() controller: connect matrix, notes_ack, port guard, command policy, second-person reason-bound approval, broker ──
    $devCtrl = new WebSshDeviceController();
    $approvalCtrl = new WebSshApprovalController();

    // 2a. {"connect":"none"} denies ticket() and hides WebSshTab::visible().
    $GLOBALS['wssh_cfg']['webssh.ability_roles'] = '{"connect":"none"}';
    $GLOBALS['wssh_auth_user'] = $operator;
    $tab = new WebSshTab();
    $rConnDeny = callCtrl(fn () => $devCtrl->ticket($normalDev, new Request($operator), $resolver));
    itOk($rConnDeny['status'] === 403 && $tab->visible($normalDev) === false, 'Device ticket() (403) and WebSshTab::visible() (false) enforce {"connect":"none"}');
    $GLOBALS['wssh_cfg']['webssh.ability_roles'] = '';
    itOk($tab->visible($normalDev) === true, 'WebSshTab::visible() returns true when connect ability is permitted');

    // 2b. Port override outside WEBSSH_ALLOWED_PORTS -> 422.
    $rBadPort = callCtrl(fn () => $devCtrl->ticket($normalDev, new Request($operator, ['port' => 2222]), $resolver));
    itOk($rBadPort['status'] === 422, 'Device ticket() rejects port override outside WEBSSH_ALLOWED_PORTS (422)');

    // 2c. Invalid WEBSSH_COMMAND_POLICIES fails CLOSED in Device ticket() -> 422.
    $GLOBALS['wssh_cfg']['webssh.command_policies'] = '{"operator":{"allow":"(?i)^show"}}';
    $rBadPolDev = callCtrl(fn () => $devCtrl->ticket($normalDev, new Request($operator), $resolver));
    itOk($rBadPolDev['status'] === 422, 'Device ticket() refuses connection on invalid command policy (422)');
    $GLOBALS['wssh_cfg']['webssh.command_policies'] = '';

    // 2d. Device notes acknowledgement enforcement (422 without ack, 200 with ack).
    $GLOBALS['wssh_cfg']['webssh.require_notes_ack'] = true;
    $rNoAck = callCtrl(fn () => $devCtrl->ticket($normalDev, new Request($operator), $resolver));
    $rWithAck = callCtrl(fn () => $devCtrl->ticket($normalDev, new Request($operator, ['notes_ack' => true]), $resolver));
    itOk($rNoAck['status'] === 422 && ! empty($rNoAck['payload']['notes_ack_required']) && $rWithAck['status'] === 200 && ! empty($rWithAck['payload']['ticket']),
        'Device ticket() enforces notes_ack=true (422 without, 200 with)');
    $GLOBALS['wssh_cfg']['webssh.require_notes_ack'] = false;

    // 2e. Sensitive device + second-person approval full lifecycle (create -> dedupe -> self-approve rejected -> admin approve -> mismatched reason rejected -> exact reason succeeds -> replay rejected).
    $GLOBALS['wssh_cfg']['webssh.require_second_person'] = true;
    $rNoReason = callCtrl(fn () => $devCtrl->ticket($sensitiveDev, new Request($operator, ['reason' => 'no-ticket']), $resolver));
    itOk($rNoReason['status'] === 422, 'Sensitive device rejects reason not matching pattern (422)');

    $rPend1 = callCtrl(fn () => $devCtrl->ticket($sensitiveDev, new Request($operator, ['reason' => 'CHG-100']), $resolver));
    $rPend2 = callCtrl(fn () => $devCtrl->ticket($sensitiveDev, new Request($operator, ['reason' => 'CHG-100']), $resolver));
    $appId = (string) ($rPend1['payload']['approval_id'] ?? '');
    itOk($rPend1['status'] === 202 && $appId !== '' && ($rPend2['payload']['approval_id'] ?? '') === $appId && ! empty($rPend2['payload']['reused']),
        'Second-person approval returns 202 and deduplicates repeated pending requests');

    // Non-admin cannot approve (403); admin approves (200); self-approval rejected (422).
    $rOpApprove = callCtrl(fn () => $approvalCtrl->approve($appId, new Request($operator), $approvalStore));
    itOk($rOpApprove['status'] === 403, 'ApprovalController::approve() rejects non-admin (403)');
    $rAdminApprove = callCtrl(fn () => $approvalCtrl->approve($appId, new Request($admin), $approvalStore));
    itOk($rAdminApprove['status'] === 200, 'ApprovalController::approve() approves pending request as admin (200)');

    // Mismatched reason CHG-999 MUST NOT accept approval for CHG-100!
    $rWrongReason = callCtrl(fn () => $devCtrl->ticket($sensitiveDev, new Request($operator, ['reason' => 'CHG-999', 'approval_id' => $appId]), $resolver));
    itOk($rWrongReason['status'] === 202 && ($rWrongReason['payload']['approval_id'] ?? '') !== $appId,
        'Approval for CHG-100 is rejected when reused for CHG-999 (reason-bound)');

    // Matching reason CHG-100 succeeds (200) and consumes single-use approval so immediate replay returns 202.
    $rRightReason = callCtrl(fn () => $devCtrl->ticket($sensitiveDev, new Request($operator, ['reason' => 'CHG-100', 'approval_id' => $appId]), $resolver));
    $rReplay = callCtrl(fn () => $devCtrl->ticket($sensitiveDev, new Request($operator, ['reason' => 'CHG-100', 'approval_id' => $appId]), $resolver));
    itOk($rRightReason['status'] === 200 && ! empty($rRightReason['payload']['ticket']) && $rReplay['status'] === 202,
        'Matching reason CHG-100 consumes single-use approval (200) and blocks replay (202)');
    $GLOBALS['wssh_cfg']['webssh.require_second_person'] = false;

    // 2f. Credential broker: operator denied by default policy (403), admin blocked from pairing broker with personal jump host (403).
    $GLOBALS['wssh_cfg']['webssh.credential_provider'] = 'librenms';
    $rBrokerOp = callCtrl(fn () => $devCtrl->ticket($normalDev, new Request($operator, ['use_broker' => true]), $resolver));
    itOk($rBrokerOp['status'] === 403, 'Device ticket() blocks operator from brokered credentials by default (403)');
    $GLOBALS['wssh_cfg']['webssh.allow_user_jump_hosts'] = true;
    $storedUserJump = $jumps->store($admin, ['name' => 'My Bastion', 'host' => '10.99.0.10', 'port' => 22, 'username' => 'ops']);
    $rBrokerUserJump = callCtrl(fn () => $devCtrl->ticket($normalDev, new Request($admin, ['use_broker' => true, 'jump_id' => $storedUserJump['id']]), $resolver));
    itOk($rBrokerUserJump['status'] === 403, 'Device ticket() refuses pairing brokered credentials with personal jump host (403)');
    $GLOBALS['wssh_cfg']['webssh.allow_user_jump_hosts'] = false;
    $GLOBALS['wssh_cfg']['webssh.credential_provider'] = 'none';

    // ── 3. AuditController: kill/watch ability enforcement & CSV formula escaping ──
    $auditCtrl = new WebSshAuditController();
    $GLOBALS['wssh_cfg']['webssh.ability_roles'] = '{"kill":"none","watch":"none"}';
    $rKillDeny = callCtrl(fn () => $auditCtrl->killSession('sess-1', new Request($admin)));
    $rWatchDeny = callCtrl(fn () => $auditCtrl->watchTicket('sess-1', new Request($admin)));
    itOk($rKillDeny['status'] === 403 && $rWatchDeny['status'] === 403, 'AuditController killSession() and watchTicket() enforce ability_roles {"kill":"none","watch":"none"} (403)');
    $GLOBALS['wssh_cfg']['webssh.ability_roles'] = '';

    file_put_contents($auditDir.'/audit.jsonl', json_encode([
        'event' => 'session_end', 'started_at' => '2026-01-01T00:00:00Z', 'ended_at' => '2026-01-01T00:01:00Z',
        'uid' => 1, 'user' => 'netadmin', 'ssh_user' => 'admin', 'hostname' => 'sw1', 'host' => '10.0.0.1', 'port' => 22,
        'reason' => '=HYPERLINK("http://evil.test","click")', 'duration_s' => 60, 'session_id' => 'sid-csv-1',
    ])."\n");
    $rCsv = callCtrl(fn () => $auditCtrl->exportCsv(new Request($admin), new AuditLogReader($auditDir)));
    itOk($rCsv['status'] === 200 && str_contains($rCsv['content'], "'=HYPERLINK("), 'AuditController::exportCsv() neutralizes formula injection in untrusted reason field');

    // ── 4. ShareController: share.ro / share.rw ability enforcement ──
    $shareCtrl = new WebSshShareController();
    $GLOBALS['wssh_http_handler'] = static fn (string $m, string $u): HttpClientResponse => new HttpClientResponse(200, [
        'sessions' => [['session_id' => 'sess-bob', 'uid' => 2, 'device_id' => 10, 'hostname' => 'access-sw01']],
    ]);
    $GLOBALS['wssh_cfg']['webssh.ability_roles'] = '{"share.ro":"none","share.rw":"none"}';
    $rShareRo = callCtrl(fn () => $shareCtrl->createInvite('sess-bob', new Request($operator, ['access' => 'ro'])));
    $rShareRw = callCtrl(fn () => $shareCtrl->createInvite('sess-bob', new Request($operator, ['access' => 'rw'])));
    itOk($rShareRo['status'] === 403 && $rShareRw['status'] === 403, 'ShareController::createInvite() enforces share.ro and share.rw policies (403)');
    $GLOBALS['wssh_cfg']['webssh.ability_roles'] = '';

    // ── 5. PreferencesController: templates.manage & allow_user_jump_hosts default-off ──
    $prefCtrl = new WebSshPreferencesController();
    $GLOBALS['wssh_cfg']['webssh.ability_roles'] = '{"templates.manage":"none"}';
    $rTplStore = callCtrl(fn () => $prefCtrl->storeTemplate(new Request($admin, ['name' => 'Base']), $prefs, $jumps, $templates));
    $rTplDel = callCtrl(fn () => $prefCtrl->destroyTemplate('tpl-1', new Request($admin), $templates));
    itOk($rTplStore['status'] === 403 && $rTplDel['status'] === 403, 'PreferencesController enforces templates.manage on storeTemplate() and destroyTemplate() (403)');
    $GLOBALS['wssh_cfg']['webssh.ability_roles'] = '';

    $rJumpOff = callCtrl(fn () => $prefCtrl->storeJump(new Request($operator, ['name' => 'Bastion', 'host' => '10.10.0.5', 'port' => 22]), $jumps));
    itOk($rJumpOff['status'] === 403, 'PreferencesController::storeJump() rejects personal jump hosts when allow_user_jump_hosts=false (403)');

    // ── 6. HostKeyController: trust_hostkey policy & required SHA256 fingerprint against TOCTOU ──
    $hkCtrl = new WebSshHostKeyController();
    $GLOBALS['wssh_cfg']['webssh.ability_roles'] = '{"trust_hostkey":"none"}';
    $rHkDeny = callCtrl(fn () => $hkCtrl->approve(new Request($admin, ['key' => '10.0.0.1:22', 'fingerprint' => 'SHA256:'.str_repeat('A', 43)])));
    itOk($rHkDeny['status'] === 403, 'HostKeyController::approve() enforces trust_hostkey policy (403)');
    $GLOBALS['wssh_cfg']['webssh.ability_roles'] = '';

    $rHkNoFp = callCtrl(fn () => $hkCtrl->approve(new Request($admin, ['key' => '10.0.0.1:22'])));
    itOk($rHkNoFp['status'] === 422, 'HostKeyController::approve() requires pending SHA256 fingerprint (422 without)');

    // ── 7. WorkspaceController::adhocTicket(): role policy & blocking sensitive LibreNMS devices ──
    $wsCtrl = new WebSshWorkspaceController();
    $adhocStore->save(['enabled' => true, 'allowed_cidrs' => '10.0.0.0/8', 'allowed_ports' => '22', 'allowed_roles' => 'admin,operator', 'require_reason' => false]);
    $GLOBALS['wssh_cfg']['webssh.ability_roles'] = '{"adhoc":"none"}';
    $rAdhocDeny = callCtrl(fn () => $wsCtrl->adhocTicket(new Request($operator, ['host' => '10.10.1.50', 'port' => 22]), $adhocStore, $jumps, $vault));
    itOk($rAdhocDeny['status'] === 403, 'WorkspaceController::adhocTicket() enforces {"adhoc":"none"} (403)');
    $GLOBALS['wssh_cfg']['webssh.ability_roles'] = '';

    $rAdhocSens = callCtrl(fn () => $wsCtrl->adhocTicket(new Request($admin, ['host' => '10.20.1.1', 'port' => 22]), $adhocStore, $jumps, $vault));
    itOk($rAdhocSens['status'] === 403 && ! empty($rAdhocSens['payload']['sensitive_device']),
        'WorkspaceController::adhocTicket() blocks connecting to sensitive LibreNMS device IP (403)');

    $rAdhocOk = callCtrl(fn () => $wsCtrl->adhocTicket(new Request($admin, ['host' => '10.10.1.50', 'port' => 22]), $adhocStore, $jumps, $vault));
    itOk($rAdhocOk['status'] === 200 && ! empty($rAdhocOk['payload']['ticket']),
        'WorkspaceController::adhocTicket() issues ticket for permitted non-sensitive host (200)');

    // ── 8. v0.26.0: Bulk command chaining 403, non-admin allow_tofu stripped, and canary auth abort ──
    $GLOBALS['wssh_cfg']['webssh.command_policies'] = '{"operator":{"allow":"^show\\b"}}';
    $rChainBulk = callCtrl(fn () => $bulkCtrl->startJob(new Request($operator, ['device_ids' => [10], 'command' => 'show clock ; reload', 'username' => 'ops', 'password' => 'pw']), $resolver, $vault, $jumps));
    itOk($rChainBulk['status'] === 403, 'Bulk startJob() blocks chained command "show clock ; reload" under allow policy (403)');
    $GLOBALS['wssh_cfg']['webssh.command_policies'] = '';

    $GLOBALS['wssh_http_calls'] = [];
    $GLOBALS['wssh_http_handler'] = static fn (string $m, string $u, array $body): HttpClientResponse => new HttpClientResponse(200, ['job_id' => 'job-v26', 'status' => 'running', 'total' => 1]);
    $rNonAdminTofu = callCtrl(fn () => $bulkCtrl->startJob(new Request($operator, [
        'device_ids' => [10], 'command' => 'show version', 'username' => 'ops', 'password' => 'pw', 'allow_tofu' => true, 'reason' => 'CHG-2600',
    ]), $resolver, $vault, $jumps));
    $sentBulkPayload = $GLOBALS['wssh_http_calls'][0]['payload'] ?? [];
    itOk($rNonAdminTofu['status'] === 202 && ($sentBulkPayload['allowTofu'] ?? true) === false && ($sentBulkPayload['reason'] ?? '') === 'CHG-2600',
        'Bulk startJob() strips allowTofu for non-admins and forwards reason to proxy');

    $normalDev2 = new Device(11, 'access-sw02', '10.10.1.11', 'ios', 0);
    $GLOBALS['wssh_devices'][11] = $normalDev2;
    $GLOBALS['wssh_http_calls'] = [];
    $GLOBALS['wssh_http_handler'] = static fn (string $m, string $u, array $body): HttpClientResponse => new HttpClientResponse(200, [
        'job_id' => 'job-canary', 'status' => 'running', 'total' => count((array) ($body['targets'] ?? [])),
    ]);
    $rCanaryJob = callCtrl(fn () => $bulkCtrl->startJob(new Request($admin, [
        'device_ids' => [10, 11], 'command' => 'show version', 'username' => 'ops', 'password' => 'wrongpw',
    ]), $resolver, $vault, $jumps));
    $canaryPayload = $GLOBALS['wssh_http_calls'][0]['payload'] ?? [];
    itOk($rCanaryJob['status'] === 202
        && count($GLOBALS['wssh_http_calls']) === 1
        && str_ends_with((string) ($GLOBALS['wssh_http_calls'][0]['url'] ?? ''), '/internal/bulk/jobs')
        && count((array) ($canaryPayload['targets'] ?? [])) === 2
        && ($canaryPayload['skipCanary'] ?? false) === false,
        'Bulk startJob() dispatches multi-device job to proxy with canary protection enabled (single async path)');

    // ── 9. v0.28.0 Item 1: Bulk command policy bypass (CR, Ctrl-U, ;, &, ||, ?, BS, backtick, $()) ──
    $GLOBALS['wssh_cfg']['webssh.command_policies'] = '{"operator":{"allow":"^show\\\\b"}}';
    $bypassCmds = [
        "show x\rreload",
        "show x\x15reload",
        'show x; reload',
        'show x & reload',
        'show x || reload',
        "show ?????\x7f\x7f\x7f\x7f\x7freload",
        'show `reload`',
        'show $(reload)',
    ];
    $allBypassBlocked = true;
    foreach ($bypassCmds as $badCmd) {
        $rB = callCtrl(fn () => $bulkCtrl->startJob(new Request($operator, ['device_ids' => [10], 'command' => $badCmd, 'username' => 'ops', 'password' => 'pw']), $resolver, $vault, $jumps));
        if ($rB['status'] !== 403) {
            $allBypassBlocked = false;
            fwrite(STDERR, 'Bypass NOT blocked: '.json_encode($badCmd)." job={$rB['status']}\n");
        }
    }
    $GLOBALS['wssh_http_calls'] = [];
    $GLOBALS['wssh_http_handler'] = static fn (string $m, string $u): HttpClientResponse => new HttpClientResponse(200, ['ok' => true, 'exit_code' => 0, 'stdout' => 'ok', 'stderr' => '', 'job_id' => 'j-ok', 'status' => 'running', 'total' => 1]);
    $rPipeOk = callCtrl(fn () => $bulkCtrl->startJob(new Request($operator, ['device_ids' => [10], 'command' => 'show run | include x', 'username' => 'ops', 'password' => 'pw']), $resolver, $vault, $jumps));
    $rShowOk = callCtrl(fn () => $bulkCtrl->startJob(new Request($operator, ['device_ids' => [10], 'command' => 'show version', 'username' => 'ops', 'password' => 'pw']), $resolver, $vault, $jumps));
    $GLOBALS['wssh_cfg']['webssh.command_policies'] = '{"operator":{"deny":"\\\\breload\\\\b"}}';
    $rDenyQJob = callCtrl(fn () => $bulkCtrl->startJob(new Request($operator, ['device_ids' => [10], 'command' => 'relo?ad', 'username' => 'ops', 'password' => 'pw']), $resolver, $vault, $jumps));
    itOk($allBypassBlocked && $rPipeOk['status'] === 202 && $rShowOk['status'] === 202 && $rDenyQJob['status'] === 403,
        'Item 1: Bulk startJob() blocks control chars, ?, ;, &, ||, backtick, $() while allowing "show version" and single pipe');
    $GLOBALS['wssh_cfg']['webssh.command_policies'] = '';

    // ── 10. v0.28.0 Item 2: Cross-engine regex allowlist (reject \A, POSIX [:space:], possessive, atomic; accept README & RouterOS) ──
    itOk(
        \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::isValidCrossEngineRegex('\Areload') === false
        && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::isValidCrossEngineRegex('^[[:space:]]*reload') === false
        && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::isValidCrossEngineRegex('^a++') === false
        && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::isValidCrossEngineRegex('(?>reload)') === false
        && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::isValidCrossEngineRegex('(?<=show) x') === false
        && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::isValidCrossEngineRegex('^(show|display|get|ping|traceroute)\b') === true
        && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::isValidCrossEngineRegex('\b(reload|reboot|wr(?:i(?:te?)?)?\s+er(?:a(?:se?)?)?|conf(?:i(?:g(?:u(?:re?)?)?)?)?\s+t(?:erm(?:inal)?)?|write\s+erase|rm\s+-rf|delete\s+/force|format)\b') === true
        && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::isValidCrossEngineRegex('^/(interface|ip) .*print') === true,
        'Item 2: isValidCrossEngineRegex rejects \\A, POSIX classes, possessive/atomic/lookbehind and accepts README & RouterOS rules'
    );

    // ── 11. v0.28.0 Item 3: Global off switches win over WEBSSH_ABILITY_ROLES overrides; bulk.sensitive requires bulk; WebSshBulkMenu uses WebSshPolicy ──
    $GLOBALS['wssh_cfg']['webssh.ability_roles'] = '{"bulk":"operator","bulk.sensitive":"operator","broadcast":"operator","share.rw":"operator","adhoc":"operator","break_glass":"operator"}';
    $GLOBALS['wssh_cfg']['webssh.allow_bulk'] = false;
    $GLOBALS['wssh_cfg']['webssh.allow_broadcast'] = false;
    $GLOBALS['wssh_cfg']['webssh.allow_share_rw'] = false;
    $GLOBALS['wssh_cfg']['webssh.allow_break_glass'] = false;
    $adhocStore->save(['enabled' => false, 'allowed_cidrs' => '10.0.0.0/8', 'allowed_ports' => '22', 'allowed_roles' => 'admin,operator', 'require_reason' => false]);
    $switchesWin = \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::allows($operator, 'bulk') === false
        && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::allows($operator, 'bulk.sensitive') === false
        && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::allows($operator, 'broadcast') === false
        && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::allows($operator, 'share.rw') === false
        && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::allows($operator, 'adhoc') === false
        && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::allows($operator, 'break_glass') === false;
    $GLOBALS['wssh_cfg']['webssh.allow_bulk'] = true;
    $GLOBALS['wssh_cfg']['webssh.allow_broadcast'] = true;
    $GLOBALS['wssh_cfg']['webssh.ability_roles'] = '{"bulk":"none","bulk.sensitive":"admin"}';
    $sensRequiresBulk = \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::allows($admin, 'bulk.sensitive') === false;
    $GLOBALS['wssh_auth_user'] = $admin;
    $bulkMenu = new \LibreNMS\Plugins\WebSsh\Hooks\WebSshBulkMenu();
    $menuObeysPolicy = $bulkMenu->authorize($admin) === false;
    $GLOBALS['wssh_cfg']['webssh.ability_roles'] = '';
    $GLOBALS['wssh_cfg']['webssh.allow_break_glass'] = true;
    $adhocStore->save(['enabled' => true, 'allowed_cidrs' => '10.0.0.0/8', 'allowed_ports' => '22', 'allowed_roles' => 'admin,operator', 'require_reason' => false]);
    itOk($switchesWin && $sensRequiresBulk && $menuObeysPolicy,
        'Item 3: Global off switches defeat WEBSSH_ABILITY_ROLES overrides, bulk.sensitive requires bulk, WebSshBulkMenu honors WebSshPolicy');

    // ── 12. v0.28.0 Item 4: Malformed WEBSSH_ABILITY_ROLES fails CLOSED (denies all abilities, logs error, shows warning on Settings) ──
    $GLOBALS['wssh_logs'] = [];
    $GLOBALS['wssh_cfg']['webssh.ability_roles'] = '{"bulk":"none",}';
    $allDeniedOnMalformed = true;
    foreach (array_keys(\LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::ABILITIES) as $ab) {
        if (\LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::allows($admin, $ab) !== false) {
            $allDeniedOnMalformed = false;
        }
    }
    $malformedLogged = count(array_filter($GLOBALS['wssh_logs'], static fn (array $l): bool => $l['level'] === 'error')) > 0;
    $settingsViewBad = $prefCtrl->index(new Request($admin), $prefs, $vault, $jumps, $templates);
    $badStatus = $settingsViewBad['data']['abilityPolicyStatus'] ?? null;
    $GLOBALS['wssh_cfg']['webssh.ability_roles'] = '{"bulk_typo":"admin"}';
    $settingsViewUnk = $prefCtrl->index(new Request($admin), $prefs, $vault, $jumps, $templates);
    $unkStatus = $settingsViewUnk['data']['abilityPolicyStatus'] ?? null;
    $GLOBALS['wssh_cfg']['webssh.ability_roles'] = '';
    $emptyKeepsDefaults = \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::allows($admin, 'connect') === true
        && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::allows($admin, 'bulk') === true;
    itOk($allDeniedOnMalformed && $malformedLogged && is_array($badStatus) && ($badStatus['valid'] ?? true) === false
        && is_array($unkStatus) && in_array('bulk_typo', $unkStatus['unknown'] ?? [], true)
        && $emptyKeepsDefaults,
        'Item 4: Malformed WEBSSH_ABILITY_ROLES fails closed (denies all abilities, logs error, warns on Settings); unknown ability warns; empty keeps defaults');

    // ── 13. v0.28.0 Item 7: Bulk break-glass notifies once per sensitive device after validation and forwards reason + break_glass ──
    $GLOBALS['wssh_cfg']['webssh.require_second_person'] = true;
    $GLOBALS['wssh_cfg']['webssh.allow_break_glass'] = true;
    $sensitiveDev2 = new Device(21, 'core-rtr02', '10.20.1.2', 'ios', 0, '', [(object) ['id' => 5, 'name' => 'core-prod']]);
    $GLOBALS['wssh_devices'][21] = $sensitiveDev2;
    $GLOBALS['wssh_logs'] = [];
    $GLOBALS['wssh_http_calls'] = [];
    $GLOBALS['wssh_http_handler'] = static fn (string $m, string $u): HttpClientResponse => new HttpClientResponse(200, ['ok' => true, 'exit_code' => 0, 'stdout' => 'ok', 'stderr' => '', 'job_id' => 'j-bg', 'status' => 'running', 'total' => 2]);
    $rBgJob = callCtrl(fn () => $bulkCtrl->startJob(new Request($admin, [
        'device_ids' => [20, 21], 'command' => 'show version', 'username' => 'ops', 'password' => 'pw',
        'break_glass' => true, 'break_glass_reason' => 'INC-777 outage',
    ]), $resolver, $vault, $jumps));
    $bgJobAlerts = count(array_filter($GLOBALS['wssh_logs'], static fn (array $l): bool => $l['level'] === 'critical' && str_contains($l['msg'], 'BREAK-GLASS')));
    $bgJobPayload = $GLOBALS['wssh_http_calls'][0]['payload'] ?? [];

    $GLOBALS['wssh_logs'] = [];
    $GLOBALS['wssh_http_calls'] = [];
    $rBgFailVal = callCtrl(fn () => $bulkCtrl->startJob(new Request($admin, [
        'device_ids' => [20, 21], 'command' => 'show version', 'username' => 'ops', 'password' => '',
        'break_glass' => true, 'break_glass_reason' => 'INC-779 outage',
    ]), $resolver, $vault, $jumps));
    $bgFailAlerts = count(array_filter($GLOBALS['wssh_logs'], static fn (array $l): bool => $l['level'] === 'critical' && str_contains($l['msg'], 'BREAK-GLASS')));

    $GLOBALS['wssh_cfg']['webssh.require_second_person'] = false;
    itOk($rBgJob['status'] === 202 && $bgJobAlerts === 2 && ($bgJobPayload['break_glass'] ?? false) === true && str_contains((string) ($bgJobPayload['reason'] ?? ''), 'INC-777')
        && $rBgFailVal['status'] === 422 && $bgFailAlerts === 0,
        'Item 7: Bulk startJob() notifies break-glass once per sensitive device after validation and forwards reason + break_glass');

    // ── 14. v0.28.0 Item 8: Quick Connect sensitive-device check fails CLOSED (503) on DB error, blocks WEBSSH_DEVICE_MAP & DNS matches, isSensitiveDevice fails closed ──
    $GLOBALS['wssh_device_query_throw'] = true;
    $GLOBALS['wssh_logs'] = [];
    $rAdhocDbErr = callCtrl(fn () => $wsCtrl->adhocTicket(new Request($admin, ['host' => '10.10.1.50', 'port' => 22]), $adhocStore, $jumps, $vault));
    $GLOBALS['wssh_device_query_throw'] = false;
    $adhocErrLogged = count(array_filter($GLOBALS['wssh_logs'], static fn (array $l): bool => $l['level'] === 'error')) > 0;

    $GLOBALS['wssh_cfg']['webssh.device_map'] = json_encode(['20' => ['host' => '10.50.9.9', 'port' => 22]]);
    $rAdhocMapSens = callCtrl(fn () => $wsCtrl->adhocTicket(new Request($admin, ['host' => '10.50.9.9', 'port' => 22]), $adhocStore, $jumps, $vault));
    $GLOBALS['wssh_cfg']['webssh.device_map'] = '{}';

    $dnsSensDev = new Device(22, 'core-dns.corp.test', '', 'ios', 0, '', [(object) ['id' => 5, 'name' => 'core-prod']]);
    $GLOBALS['wssh_devices'][22] = $dnsSensDev;
    JumpHostStore::setDnsResolver(static fn (string $h): array => $h === 'core-dns.corp.test' ? ['10.50.8.8'] : []);
    $rAdhocDnsSens = callCtrl(fn () => $wsCtrl->adhocTicket(new Request($admin, ['host' => '10.50.8.8', 'port' => 22]), $adhocStore, $jumps, $vault));
    JumpHostStore::setDnsResolver(null);
    unset($GLOBALS['wssh_devices'][22]);

    $throwingDev = new class {
        public int $device_id = 99;
        public function __isset(string $name): bool { return $name === 'groups'; }
        public function __get(string $name): mixed { throw new \RuntimeException('DB relation error'); }
    };
    $sensFailClosed = \LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore::isSensitiveDevice($throwingDev);
    itOk($rAdhocDbErr['status'] === 503 && $adhocErrLogged
        && $rAdhocMapSens['status'] === 403 && ! empty($rAdhocMapSens['payload']['sensitive_device'])
        && $rAdhocDnsSens['status'] === 403 && ! empty($rAdhocDnsSens['payload']['sensitive_device'])
        && $sensFailClosed === true,
        'Item 8: Quick Connect refuses 503 on DB error, blocks WEBSSH_DEVICE_MAP & DNS sensitive matches (403), isSensitiveDevice fails closed');

    // ── 15. v0.28.0 Item 9: Shared secret-redaction JSON fixture passes in PHP SnapshotStore::redactSecrets() ──
    $redFixture = json_decode((string) file_get_contents($repoRoot.'/tests/fixtures/secret-redaction.json'), true);
    $redPhpOk = is_array($redFixture) && count($redFixture) >= 10;
    foreach ($redFixture as $tc) {
        $got = \LibreNMS\Plugins\WebSsh\Services\SnapshotStore::redactSecrets((string) $tc['input']);
        if ($got !== (string) $tc['expected']) {
            $redPhpOk = false;
            fwrite(STDERR, "PHP redact mismatch [{$tc['name']}]: got=".json_encode($got).' expected='.json_encode($tc['expected'])."\n");
        }
    }
    itOk($redPhpOk, 'Item 9: SnapshotStore::redactSecrets matches all shared JSON fixture cases (RouterOS, Junos, Alcatel, Cisco)');

    // ── 16. v0.28.0 Item 10: KeyVault transparently re-encrypts rotated keys & webssh:rekey-vault command rekeys all users ──
    $origSec10 = $GLOBALS['wssh_cfg']['webssh.secret'];
    $origPrev10 = $GLOBALS['wssh_cfg']['webssh.secret_previous'];
    $secA = 'rotation-secret-A-0123456789abcdef01';
    $secB = 'rotation-secret-B-fedcba987654321098';
    $GLOBALS['wssh_users'] = [$admin->id => $admin, $operator->id => $operator];
    $GLOBALS['wssh_cfg']['webssh.secret'] = $secA;
    $GLOBALS['wssh_cfg']['webssh.secret_previous'] = '';
    $sampleKeyPem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----";
    $storedK = $vault->store($operator, 'RotKey', $sampleKeyPem);
    $storedKCmd = $vault->store($admin, 'CmdRotKey', $sampleKeyPem);
    $GLOBALS['wssh_cfg']['webssh.secret'] = $secB;
    $GLOBALS['wssh_cfg']['webssh.secret_previous'] = $secA;
    $readRotated = $vault->retrievePlaintext($operator, $storedK['id']);
    // Now run RekeyVaultCommand to re-encrypt admin's untouched key too.
    $rekeyCmd = new \LibreNMS\Plugins\WebSsh\Console\RekeyVaultCommand();
    $rekeyExit = $rekeyCmd->handle($vault);
    $GLOBALS['wssh_cfg']['webssh.secret_previous'] = '';
    $readAfterDropPrev = $vault->retrievePlaintext($operator, $storedK['id']);
    $readCmdAfterDropPrev = $vault->retrievePlaintext($admin, $storedKCmd['id']);
    $GLOBALS['wssh_cfg']['webssh.secret'] = $origSec10;
    $GLOBALS['wssh_cfg']['webssh.secret_previous'] = $origPrev10;
    itOk($readRotated === $sampleKeyPem && $readAfterDropPrev === $sampleKeyPem
        && $rekeyExit === 0 && $readCmdAfterDropPrev === $sampleKeyPem
        && count(array_filter($rekeyCmd->messages, static fn (string $m): bool => str_contains($m, 're-encrypted'))) === 1,
        'Item 10: KeyVault re-encrypts keys on read after rotation and webssh:rekey-vault rekeys all users');

    // ── 17. v0.28.0 Item 11: Personal jump host refuses unresolvable DNS and pins validated IP in ticket; admin jump host unchanged ──
    $unresBlocked = false;
    try {
        JumpHostStore::assertUserJumpTargetSafe('unresolvable.invalid', 22, static fn (string $h): array => []);
    } catch (\InvalidArgumentException) {
        $unresBlocked = true;
    }
    $pinnedRes = JumpHostStore::assertUserJumpTargetSafe('bastion.corp.test', 22, static fn (string $h): array => ['10.88.1.5']);
    $GLOBALS['wssh_cfg']['webssh.allow_user_jump_hosts'] = true;
    $GLOBALS['wssh_cfg']['webssh.jump_hosts'] = json_encode(['corp' => ['name' => 'Admin Bastion', 'host' => 'admin-jump.corp.test', 'port' => 22, 'username' => 'ops']]);
    JumpHostStore::setDnsResolver(static fn (string $h): array => $h === 'bastion.corp.test' ? ['10.88.1.5'] : []);
    $hostJump = $jumps->store($operator, ['name' => 'Corp Bastion', 'host' => 'bastion.corp.test', 'port' => 22, 'username' => 'ops']);
    $rPinnedTkt = callCtrl(fn () => $devCtrl->ticket($normalDev, new Request($operator, ['jump_id' => $hostJump['id']]), $resolver));
    $rAdminJumpTkt = callCtrl(fn () => $devCtrl->ticket($normalDev, new Request($operator, ['jump_id' => 'global:corp']), $resolver));
    JumpHostStore::setDnsResolver(null);
    $GLOBALS['wssh_cfg']['webssh.allow_user_jump_hosts'] = false;
    $GLOBALS['wssh_cfg']['webssh.jump_hosts'] = '{}';
    $decodedPin = ($rPinnedTkt['status'] === 200 && ! empty($rPinnedTkt['payload']['ticket']))
        ? \LibreNMS\Plugins\WebSsh\Services\TicketSigner::verify((string) $rPinnedTkt['payload']['ticket'], (string) $GLOBALS['wssh_cfg']['webssh.secret'])
        : null;
    $decodedAdminJump = ($rAdminJumpTkt['status'] === 200 && ! empty($rAdminJumpTkt['payload']['ticket']))
        ? \LibreNMS\Plugins\WebSsh\Services\TicketSigner::verify((string) $rAdminJumpTkt['payload']['ticket'], (string) $GLOBALS['wssh_cfg']['webssh.secret'])
        : null;
    itOk($unresBlocked && $pinnedRes === '10.88.1.5'
        && is_array($decodedPin)
        && ($decodedPin['jump']['host'] ?? '') === '10.88.1.5'
        && ($decodedPin['jump']['display_host'] ?? '') === 'bastion.corp.test'
        && is_array($decodedAdminJump)
        && ($decodedAdminJump['jump']['host'] ?? '') === 'admin-jump.corp.test',
        'Item 11: Personal jump host refuses unresolvable DNS and pins validated IP in ticket while admin jump hosts remain unchanged');

    // ── 18. v0.28.0 Item 12: AuditLogReader merges DB + newer JSONL rows without duplicates ──
    $oldEvt = ['event' => 'session_end', 'session_id' => '11111111-1111-1111-1111-111111111111', 'uid' => 1, 'user' => 'netadmin', 'device_id' => 10, 'hostname' => 'sw1', 'host' => '10.0.0.1', 'port' => 22, 'started_at' => '2026-01-01T10:00:00Z', 'duration_s' => 10];
    $newEvt = ['event' => 'session_end', 'session_id' => '22222222-2222-2222-2222-222222222222', 'uid' => 1, 'user' => 'netadmin', 'device_id' => 10, 'hostname' => 'sw1', 'host' => '10.0.0.1', 'port' => 22, 'started_at' => '2026-01-02T10:00:00Z', 'duration_s' => 20];
    file_put_contents($auditDir.'/audit.jsonl', json_encode($oldEvt)."\n".json_encode($newEvt)."\n");
    $GLOBALS['wssh_tables']['webssh_audit_events'] = true;
    $GLOBALS['wssh_db_audit_rows'] = [$oldEvt];
    \LibreNMS\Plugins\WebSsh\Services\AuditDbStore::resetCache();
    $mergedAudit = (new AuditLogReader())->recent(null, 10, $admin, 'sessions');
    $GLOBALS['wssh_tables']['webssh_audit_events'] = false;
    $GLOBALS['wssh_db_audit_rows'] = [];
    \LibreNMS\Plugins\WebSsh\Services\AuditDbStore::resetCache();
    itOk(count($mergedAudit) === 2
        && ($mergedAudit[0]['session_id'] ?? '') === '22222222-2222-2222-2222-222222222222'
        && ($mergedAudit[1]['session_id'] ?? '') === '11111111-1111-1111-1111-111111111111',
        'Item 12: AuditLogReader::recent() merges DB + newer JSONL events newest-first without duplicates');

    // ── 19. v0.29.0 Item 12: Synchronous WebSshBulkController::run() and fragile isAuthFailureMessage() removed; startJob() is sole bulk path ──
    $bulkDevs = [
        new Device(301, 'b-01-down', '10.30.1.1', 'ios', 0),
        new Device(302, 'b-02-badauth', '10.30.1.2', 'ios', 0),
        new Device(303, 'b-03-untouched', '10.30.1.3', 'ios', 0),
        new Device(304, 'b-04-untouched', '10.30.1.4', 'ios', 0),
    ];
    foreach ($bulkDevs as $bd) {
        $GLOBALS['wssh_devices'][$bd->device_id] = $bd;
    }
    $GLOBALS['wssh_http_calls'] = [];
    $GLOBALS['wssh_http_handler'] = static fn (string $m, string $u, array $body): HttpClientResponse => new HttpClientResponse(200, [
        'job_id' => 'job-single-path', 'status' => 'running', 'total' => count((array) ($body['targets'] ?? [])),
    ]);
    $rMultiJob = callCtrl(fn () => $bulkCtrl->startJob(new Request($admin, [
        'device_ids' => [301, 302, 303, 304], 'command' => 'show version', 'username' => 'ops', 'password' => 'wrong',
    ]), $resolver, $vault, $jumps));
    $multiJobPayload = $GLOBALS['wssh_http_calls'][0]['payload'] ?? [];
    foreach ($bulkDevs as $bd) {
        unset($GLOBALS['wssh_devices'][$bd->device_id]);
    }
    itOk($rMultiJob['status'] === 202
        && count((array) ($multiJobPayload['targets'] ?? [])) === 4
        && ! method_exists(WebSshBulkController::class, 'run')
        && ! method_exists(WebSshBulkController::class, 'isAuthFailureMessage'),
        'v0.29.0 Item 12: Bulk startJob() is the single bulk path (4 targets forwarded to proxy canary manager); run() and isAuthFailureMessage() removed');

    // ── 20. v0.28.1 Item 7: Quick Connect loads only 2 sensitive devices out of 1000 in 1 query, avoids DNS on IP match, caches DNS 60s, warns on unresolvable ──
    $savedDevs7 = $GLOBALS['wssh_devices'];
    $GLOBALS['wssh_devices'] = [];
    for ($i = 1; $i <= 998; $i++) {
        $GLOBALS['wssh_devices'][$i] = new Device($i, "access-sw-{$i}", '10.40.'.intdiv($i, 250).'.'.(($i % 250) + 1), 'ios', 0);
    }
    $GLOBALS['wssh_devices'][999] = new Device(999, 'core-sens-ip.corp.test', '10.99.1.1', 'ios', 0, '', [(object) ['id' => 5, 'name' => 'Core-Prod']]);
    $GLOBALS['wssh_devices'][1000] = new Device(1000, 'core-sens-dns.corp.test', '', 'ios', 0, '', [(object) ['id' => 5, 'name' => 'Core-Prod']]);
    $GLOBALS['wssh_cache'] = [];
    $GLOBALS['wssh_cache_puts'] = [];
    $GLOBALS['wssh_cache_throw'] = false;
    $dnsCalls7 = 0;
    JumpHostStore::setDnsResolver(static function (string $h) use (&$dnsCalls7): array {
        $dnsCalls7++;
        if ($h === 'core-sens-ip.corp.test') {
            return ['10.99.1.1'];
        }
        if ($h === 'core-sens-dns.corp.test') {
            return ['10.99.1.2'];
        }

        return [];
    });
    // Pass 1: stored IP match -> 1 query, only 2 rows loaded, 0 DNS calls!
    $GLOBALS['wssh_device_query_count'] = 0;
    $GLOBALS['wssh_device_rows_loaded'] = 0;
    $rScaleIp = callCtrl(fn () => $wsCtrl->adhocTicket(new Request($admin, ['host' => '10.99.1.1', 'port' => 22]), $adhocStore, $jumps, $vault));
    $qCountIp = $GLOBALS['wssh_device_query_count'];
    $rowsLoadedIp = $GLOBALS['wssh_device_rows_loaded'];
    $dnsCallsOnIpMatch = $dnsCalls7;

    // Pass 2: non-matching IP triggers 1 DNS lookup for core-sens-dns.corp.test, cached on second call (0 extra DNS calls).
    $GLOBALS['wssh_device_query_count'] = 0;
    $GLOBALS['wssh_device_rows_loaded'] = 0;
    $rScaleMiss1 = callCtrl(fn () => $wsCtrl->adhocTicket(new Request($admin, ['host' => '10.99.9.9', 'port' => 22]), $adhocStore, $jumps, $vault));
    $dnsAfterMiss1 = $dnsCalls7;
    $rScaleMiss2 = callCtrl(fn () => $wsCtrl->adhocTicket(new Request($admin, ['host' => '10.99.9.10', 'port' => 22]), $adhocStore, $jumps, $vault));
    $dnsAfterMiss2 = $dnsCalls7;

    // Pass 3: unresolvable sensitive device with no stored IP logs a warning.
    $GLOBALS['wssh_devices'][1000] = new Device(1000, 'core-unresolvable.corp.test', '', 'ios', 0, '', [(object) ['id' => 5, 'name' => 'Core-Prod']]);
    $GLOBALS['wssh_cache'] = [];
    $GLOBALS['wssh_cache_puts'] = [];
    $GLOBALS['wssh_logs'] = [];
    $rScaleUnres = callCtrl(fn () => $wsCtrl->adhocTicket(new Request($admin, ['host' => '10.99.9.11', 'port' => 22]), $adhocStore, $jumps, $vault));
    $warnedUnres = count(array_filter($GLOBALS['wssh_logs'], static fn (array $l): bool => $l['level'] === 'warning')) > 0;

    JumpHostStore::setDnsResolver(null);
    $GLOBALS['wssh_devices'] = $savedDevs7;
    itOk($rScaleIp['status'] === 403 && $qCountIp === 2 && $rowsLoadedIp === 2 && $dnsCallsOnIpMatch === 0
        && $rScaleMiss1['status'] === 200 && $rScaleMiss2['status'] === 200
        && $dnsAfterMiss1 >= 1 && $dnsAfterMiss2 === $dnsAfterMiss1
        && $rScaleUnres['status'] === 200 && $warnedUnres,
        'v0.28.1 Item 7: Quick Connect loads only 2 sensitive devices out of 1000 in 1 interface query + 1 sensitive query, avoids DNS on IP match, caches DNS 60s, warns on unresolvable');

    // ── 21. v0.28.1 Item 9: documented WEBSSH_COMMAND_POLICIES example allows safe RouterOS print & blocks comment=print and /system reboot ──
    $readmeText = (string) file_get_contents($repoRoot.'/docs/CONFIGURATION.md');
    $readmePolMatch = preg_match("/WEBSSH_COMMAND_POLICIES='([^']+)'/", $readmeText, $rm) === 1 ? $rm[1] : '';
    $GLOBALS['wssh_cfg']['webssh.command_policies'] = $readmePolMatch;
    $roUser = new User(99, 'ro_netops', false, ['readonly']);
    $roPol = \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::commandPolicyFor($roUser);
    $GLOBALS['wssh_cfg']['webssh.command_policies'] = '';
    itOk($readmePolMatch !== '' && is_array($roPol) && empty($roPol['invalid'])
        && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::evaluateCommand('/interface print', $roPol)['allowed'] === true
        && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::evaluateCommand('/ip firewall filter print stats', $roPol)['allowed'] === true
        && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::evaluateCommand('/interface set ether1 disabled=yes comment=print', $roPol)['allowed'] === false
        && \LibreNMS\Plugins\WebSsh\Services\WebSshPolicy::evaluateCommand('/system reboot', $roPol)['allowed'] === false,
        'v0.28.1 Item 9: documented WEBSSH_COMMAND_POLICIES example allows safe RouterOS print commands and blocks comment=print and /system reboot');

    // ── 22. v0.29.0 Item 1: ShareController::joinTicket embeds joiner cmd_policy, refuses invalid policy, downgrades RW without share.rw ──
    $GLOBALS['wssh_cfg']['webssh.allow_share_rw'] = true;
    $GLOBALS['wssh_cfg']['webssh.ability_roles'] = '';
    $GLOBALS['wssh_cfg']['webssh.command_policies'] = '{"operator":{"allow":"^show\\\\b"}}';
    $GLOBALS['wssh_gate'] = null;
    $rwInvite = \LibreNMS\Plugins\WebSsh\Services\TicketSigner::issueShareInvite(
        1, 'netadmin', '11111111-1111-4111-8111-111111111111', 10, 'access-sw01', 'rw', (string) $GLOBALS['wssh_cfg']['webssh.secret'], 600
    );
    $rJoinPol = callCtrl(fn () => $shareCtrl->joinTicket($rwInvite['token'], new Request($operator)));
    $decodedJoin = ($rJoinPol['status'] === 200 && ! empty($rJoinPol['payload']['ticket']))
        ? \LibreNMS\Plugins\WebSsh\Services\TicketSigner::verify((string) $rJoinPol['payload']['ticket'], (string) $GLOBALS['wssh_cfg']['webssh.secret'])
        : null;
    itOk(
        $rJoinPol['status'] === 200
        && is_array($decodedJoin)
        && ($decodedJoin['access'] ?? '') === 'rw'
        && ($decodedJoin['cmd_policy']['role'] ?? '') === 'operator'
        && ($decodedJoin['cmd_policy']['allow'] ?? '') === '^show\b',
        'v0.29.0 Item 1a: ShareController::joinTicket embeds joiner commandPolicy into signed collab ticket'
    );

    // Invalid joiner command policy refuses join with 422.
    $GLOBALS['wssh_cfg']['webssh.command_policies'] = '{"operator":{"allow":"(?i)^show"}}';
    $rJoinBadPol = callCtrl(fn () => $shareCtrl->joinTicket($rwInvite['token'], new Request($operator)));
    itOk($rJoinBadPol['status'] === 422, 'v0.29.0 Item 1b: ShareController::joinTicket refuses invalid joiner command policy (422)');
    $GLOBALS['wssh_cfg']['webssh.command_policies'] = '';

    // Joiner lacking share.rw (restricted to admin via ability_roles) is downgraded to RO even on RW invite.
    $GLOBALS['wssh_cfg']['webssh.ability_roles'] = '{"share.rw":"admin"}';
    $rJoinDowngrade = callCtrl(fn () => $shareCtrl->joinTicket($rwInvite['token'], new Request($operator)));
    $decodedDown = ($rJoinDowngrade['status'] === 200 && ! empty($rJoinDowngrade['payload']['ticket']))
        ? \LibreNMS\Plugins\WebSsh\Services\TicketSigner::verify((string) $rJoinDowngrade['payload']['ticket'], (string) $GLOBALS['wssh_cfg']['webssh.secret'])
        : null;
    $GLOBALS['wssh_cfg']['webssh.ability_roles'] = '';
    $GLOBALS['wssh_cfg']['webssh.allow_share_rw'] = false;
    itOk(
        $rJoinDowngrade['status'] === 200
        && ($rJoinDowngrade['payload']['access'] ?? '') === 'ro'
        && is_array($decodedDown)
        && ($decodedDown['access'] ?? '') === 'ro',
        'v0.29.0 Item 1c: ShareController::joinTicket downgrades joiner without share.rw to RO'
    );

    // ── 23. v0.29.0 Item 2: watch/kill/activeSessions enforce device-level authorization, ad-hoc ownership, 404/403, and proxy failure refusal ──
    $GLOBALS['wssh_cfg']['webssh.ability_roles'] = '{"watch":"admin,operator","kill":"admin,operator"}';
    $GLOBALS['wssh_gate'] = static function (string $ability, mixed $model): bool {
        // Operator can view device 10 only (NOT device 20).
        return $model instanceof Device && $model->device_id === 10;
    };
    $liveRows = [
        ['session_id' => 'aaaa1111-1111-4111-8111-111111111111', 'uid' => 1, 'user' => 'netadmin', 'device_id' => 10, 'hostname' => 'access-sw01'],
        ['session_id' => 'bbbb2222-2222-4222-8222-222222222222', 'uid' => 1, 'user' => 'netadmin', 'device_id' => 20, 'hostname' => 'core-rtr01'],
        ['session_id' => 'cccc3333-3333-4333-8333-333333333333', 'uid' => 1, 'user' => 'netadmin', 'device_id' => 0, 'hostname' => 'adhoc-admin'],
        ['session_id' => 'dddd4444-4444-4444-8444-444444444444', 'uid' => 2, 'user' => 'bob', 'device_id' => 0, 'hostname' => 'adhoc-bob'],
    ];
    $GLOBALS['wssh_http_handler'] = static function (string $m, string $u) use ($liveRows): HttpClientResponse {
        if (str_ends_with($u, '/internal/sessions')) {
            return new HttpClientResponse(200, ['sessions' => $liveRows]);
        }

        return new HttpClientResponse(200, ['ok' => true]);
    };

    $rActOp = callCtrl(fn () => $auditCtrl->activeSessions(new Request($operator)));
    $actIds = array_column((array) ($rActOp['payload']['sessions'] ?? []), 'session_id');
    itOk(
        $rActOp['status'] === 200
        && in_array('aaaa1111-1111-4111-8111-111111111111', $actIds, true)
        && in_array('dddd4444-4444-4444-8444-444444444444', $actIds, true)
        && ! in_array('bbbb2222-2222-4222-8222-222222222222', $actIds, true)
        && ! in_array('cccc3333-3333-4333-8333-333333333333', $actIds, true),
        'v0.29.0 Item 2a: activeSessions() filters forbidden devices and other users ad-hoc sessions for non-admin with watch/kill'
    );

    $rWatchAllowed = callCtrl(fn () => $auditCtrl->watchTicket('aaaa1111-1111-4111-8111-111111111111', new Request($operator)));
    $rWatchForbidden = callCtrl(fn () => $auditCtrl->watchTicket('bbbb2222-2222-4222-8222-222222222222', new Request($operator)));
    $rWatchAdhocOther = callCtrl(fn () => $auditCtrl->watchTicket('cccc3333-3333-4333-8333-333333333333', new Request($operator)));
    $rWatchAdhocOwn = callCtrl(fn () => $auditCtrl->watchTicket('dddd4444-4444-4444-8444-444444444444', new Request($operator)));
    $rWatchUnknown = callCtrl(fn () => $auditCtrl->watchTicket('ffff9999-9999-4999-8999-999999999999', new Request($operator)));

    $rKillAllowed = callCtrl(fn () => $auditCtrl->killSession('aaaa1111-1111-4111-8111-111111111111', new Request($operator)));
    $rKillForbidden = callCtrl(fn () => $auditCtrl->killSession('bbbb2222-2222-4222-8222-222222222222', new Request($operator)));
    $rKillAdhocOther = callCtrl(fn () => $auditCtrl->killSession('cccc3333-3333-4333-8333-333333333333', new Request($operator)));
    $rKillAdhocOwn = callCtrl(fn () => $auditCtrl->killSession('dddd4444-4444-4444-8444-444444444444', new Request($operator)));
    $rKillUnknown = callCtrl(fn () => $auditCtrl->killSession('ffff9999-9999-4999-8999-999999999999', new Request($operator)));

    // Proxy failure must refuse watch & kill (502).
    $GLOBALS['wssh_http_handler'] = static fn (string $m, string $u): HttpClientResponse => new HttpClientResponse(503, []);
    $rWatchProxyFail = callCtrl(fn () => $auditCtrl->watchTicket('aaaa1111-1111-4111-8111-111111111111', new Request($operator)));
    $rKillProxyFail = callCtrl(fn () => $auditCtrl->killSession('aaaa1111-1111-4111-8111-111111111111', new Request($operator)));
    $GLOBALS['wssh_gate'] = null;
    $GLOBALS['wssh_cfg']['webssh.ability_roles'] = '';
    itOk(
        $rWatchAllowed['status'] === 200 && $rWatchForbidden['status'] === 403
        && $rWatchAdhocOther['status'] === 403 && $rWatchAdhocOwn['status'] === 200 && $rWatchUnknown['status'] === 404
        && $rKillAllowed['status'] === 200 && $rKillForbidden['status'] === 403
        && $rKillAdhocOther['status'] === 403 && $rKillAdhocOwn['status'] === 200 && $rKillUnknown['status'] === 404
        && $rWatchProxyFail['status'] >= 500 && $rKillProxyFail['status'] >= 500,
        'v0.29.0 Item 2b: watchTicket() and killSession() enforce device Gate, ad-hoc ownership, 404 unknown, 403 forbidden, and fail closed on proxy error'
    );

    // ── 24. v0.30.1: bulk_start matches bulk_exec filter in AuditLogReader and AuditDbStore ──
    $bulkStartRec = ['event' => 'bulk_start', 'device_id' => 1, 'hostname' => 'sw1', 'reason' => 'CHG-301', 'break_glass' => true, 'at' => gmdate('c')];
    $bulkExecRec = ['event' => 'bulk_exec', 'device_id' => 1, 'hostname' => 'sw1', 'status' => 'proxy_shutdown', 'ok' => false, 'reason' => 'CHG-301', 'break_glass' => true, 'at' => gmdate('c')];
    $GLOBALS['wssh_tables']['webssh_audit_events'] = true;
    $GLOBALS['wssh_db_audit_rows'] = [$bulkStartRec, $bulkExecRec];
    \LibreNMS\Plugins\WebSsh\Services\AuditDbStore::resetCache();
    $dbBulkRows = \LibreNMS\Plugins\WebSsh\Services\AuditDbStore::recent(null, 20, $admin, 'bulk_exec');
    $GLOBALS['wssh_tables']['webssh_audit_events'] = false;
    $GLOBALS['wssh_db_audit_rows'] = [];
    \LibreNMS\Plugins\WebSsh\Services\AuditDbStore::resetCache();
    itOk(AuditLogReader::matchesEventFilter($bulkStartRec, 'bulk_exec') === true
        && count($dbBulkRows) === 2,
        'v0.30.1: AuditLogReader and AuditDbStore include bulk_start in bulk_exec filter');

    // ── 25. v0.30.1: Quick Connect DNS cache uses Laravel Cache facade (60s TTL), skips empty results, and falls back when Cache unavailable ──
    $savedDevs6 = $GLOBALS['wssh_devices'];
    $GLOBALS['wssh_devices'] = [
        601 => new Device(601, 'fpm-sens-dns.corp.test', '', 'ios', 0, '', [(object) ['id' => 5, 'name' => 'Core-Prod']]),
    ];
    $GLOBALS['wssh_cache'] = [];
    $GLOBALS['wssh_cache_puts'] = [];
    $GLOBALS['wssh_cache_throw'] = false;
    $dnsCalls6 = 0;
    JumpHostStore::setDnsResolver(static function (string $h) use (&$dnsCalls6): array {
        $dnsCalls6++;
        if ($h === 'fpm-sens-dns.corp.test') {
            return ['10.88.1.5'];
        }

        return [];
    });
    $wsCtrlA = new WebSshWorkspaceController();
    $wsCtrlB = new WebSshWorkspaceController();
    $rFpm1 = callCtrl(fn () => $wsCtrlA->adhocTicket(new Request($admin, ['host' => '10.88.9.1', 'port' => 22]), $adhocStore, $jumps, $vault));
    $rFpm2 = callCtrl(fn () => $wsCtrlB->adhocTicket(new Request($admin, ['host' => '10.88.9.2', 'port' => 22]), $adhocStore, $jumps, $vault));
    $putsAfterFpm = $GLOBALS['wssh_cache_puts'];
    $dnsAfterTwoRequests = $dnsCalls6;

    $GLOBALS['wssh_devices'] = [
        602 => new Device(602, 'fpm-empty-dns.corp.test', '', 'ios', 0, '', [(object) ['id' => 5, 'name' => 'Core-Prod']]),
    ];
    $GLOBALS['wssh_cache'] = [];
    $GLOBALS['wssh_cache_puts'] = [];
    $dnsCallsEmptyStart = $dnsCalls6;
    $rEmpty1 = callCtrl(fn () => $wsCtrlA->adhocTicket(new Request($admin, ['host' => '10.88.9.3', 'port' => 22]), $adhocStore, $jumps, $vault));
    $rEmpty2 = callCtrl(fn () => $wsCtrlB->adhocTicket(new Request($admin, ['host' => '10.88.9.4', 'port' => 22]), $adhocStore, $jumps, $vault));
    $dnsEmptyCalls = $dnsCalls6 - $dnsCallsEmptyStart;
    $emptyCachePuts = count($GLOBALS['wssh_cache_puts']);

    $GLOBALS['wssh_devices'] = [
        601 => new Device(601, 'fpm-sens-dns.corp.test', '', 'ios', 0, '', [(object) ['id' => 5, 'name' => 'Core-Prod']]),
    ];
    $GLOBALS['wssh_cache_throw'] = true;
    $rCacheDown = callCtrl(fn () => $wsCtrlA->adhocTicket(new Request($admin, ['host' => '10.88.1.5', 'port' => 22]), $adhocStore, $jumps, $vault));
    $GLOBALS['wssh_cache_throw'] = false;

    JumpHostStore::setDnsResolver(null);
    $GLOBALS['wssh_devices'] = $savedDevs6;
    itOk($rFpm1['status'] === 200 && $rFpm2['status'] === 200
        && $dnsAfterTwoRequests === 1
        && count($putsAfterFpm) === 1 && ($putsAfterFpm[0]['ttl'] ?? 0) === 60
        && $rEmpty1['status'] === 200 && $rEmpty2['status'] === 200
        && $dnsEmptyCalls === 2 && $emptyCachePuts === 0
        && $rCacheDown['status'] === 403,
        'v0.30.1: Quick Connect DNS cache uses Laravel Cache (60s TTL) across controller instances, skips empty results, and resolves directly when Cache throws');

    // ── 26. v0.30.2 (PR #31 review 1f): SnapshotStore::save() resolves redrawn \r\x1b[K RouterOS prompts before redacting ──
    $snapStore302 = new \LibreNMS\Plugins\WebSsh\Services\SnapshotStore($tmpBase.'/snaps-v302');
    $savedRedraw = $snapStore302->save([
        'device_id' => 10,
        'hostname' => 'r1',
        'os' => 'routeros',
        'label' => 'RouterOS redraw test',
        'tag' => 'other',
        'uid' => 1,
        'user' => 'netadmin',
        'text' => "[admin@R1] > \r\x1b[K[admin@R1] > /snmp\r\x1b[K[admin@R1] > /snmp/community/print\r\n"
            ."Columns: NAME, ADDRESSES\r\n"
            ."#   NAME    ADDRESSES\r\n"
            ."0 * SECRET_REDRAW  10.0.0.0/8\r\n"
            ."[admin@R1] > /interface/print\r\n"
            ."Columns: NAME, TYPE\r\n"
            ."#   NAME    TYPE\r\n"
            ."0 R ether1  ether\r\n",
    ]);
    $savedRedrawText = (string) ($savedRedraw['text'] ?? '');
    itOk(! str_contains($savedRedrawText, 'SECRET_REDRAW')
        && str_contains($savedRedrawText, '0 * [REDACTED]  10.0.0.0/8')
        && str_contains($savedRedrawText, '0 R ether1  ether'),
        'v0.30.2 (1f): SnapshotStore::save() resolves redrawn \\r\\x1b[K RouterOS prompts and redacts SNMP community table while leaving /interface/print unchanged');

    // ── 27. v0.30.2 (PR #31 reg 1): SnapshotStore bounds cursor movement (C/G) and preserves long normal text ──
    $digits400 = str_repeat('9', 400);
    $oomCases = [
        "\x1b[999999999Cx\n",
        "\x1b[999999999Gx\n",
        "\x1b[{$digits400}Cx\n",
        "\x1b[{$digits400}Gx\n",
        str_repeat("\x1b[9999C", 5000)."x\n",
    ];
    $oomOk = true;
    foreach ($oomCases as $oomInput) {
        $t0 = microtime(true);
        $rendered = \LibreNMS\Plugins\WebSsh\Services\SnapshotStore::renderTerminalText($oomInput);
        $out = \LibreNMS\Plugins\WebSsh\Services\SnapshotStore::redactSecrets($oomInput);
        $elapsed = microtime(true) - $t0;
        if ($elapsed >= 1.0 || strlen($rendered) > 4200 || strlen($out) > 4200 || ! str_contains($rendered, 'x') || ! str_contains($out, 'x')) {
            $oomOk = false;
        }
    }
    $longNormal = str_repeat('A', 6000);
    $longRender = \LibreNMS\Plugins\WebSsh\Services\SnapshotStore::renderTerminalText("\x1b[32m{$longNormal}\x1b[0m\r\n");
    $longOut = \LibreNMS\Plugins\WebSsh\Services\SnapshotStore::redactSecrets("\x1b[32m{$longNormal}\x1b[0m\r\n");
    itOk($oomOk && $longRender === $longNormal."\n" && $longOut === $longNormal."\n",
        'v0.30.2 (PR #31 reg 1): SnapshotStore bounds cursor movement C/G for huge/repeated counts and preserves long normal text');

    // ── 28. v0.30.2 (PR #31 reg 2): SnapshotStore two-form check catches erased secrets and keeps overwritten non-secret text ──
    $erase45 = str_repeat("\x08 \x08", 45);
    $erasedInput = "sw(config)#snmp-server community SECRET_E1 RO\r\x1b[Ksw(config)#show version\r\n"
        ."sw# username bob password SECRET_E2\r\x1b[Ksw# show clock\r\n"
        ."sw(config)#snmp-server community SECRET_E3 RO{$erase45}exit\r\n"
        ."[admin@R1] > /ppp secret add name=x password=SECRET_E4\r\x1b[K[admin@R1] > /ip address print\r\n"
        ."sw# show interface brief\r\x1b[Ksw# show clock\r\n";
    $savedErased = $snapStore302->save([
        'device_id' => 10,
        'hostname' => 'sw1',
        'os' => 'ios',
        'label' => 'Erased secret check',
        'tag' => 'other',
        'uid' => 1,
        'user' => 'netadmin',
        'text' => $erasedInput,
    ]);
    $savedErasedText = (string) ($savedErased['text'] ?? '');
    $erasedOk = ! str_contains($savedErasedText, 'SECRET_E1')
        && ! str_contains($savedErasedText, 'SECRET_E2')
        && ! str_contains($savedErasedText, 'SECRET_E3')
        && ! str_contains($savedErasedText, 'SECRET_E4')
        && str_contains($savedErasedText, 'sw(config)#snmp-server community [REDACTED] RO')
        && str_contains($savedErasedText, 'sw# username bob password [REDACTED]')
        && str_contains($savedErasedText, 'password=[REDACTED]')
        && str_contains($savedErasedText, 'sw# show interface brief')
        && str_contains($savedErasedText, 'sw# show clock');
    itOk($erasedOk,
        'v0.30.2 (PR #31 reg 2): SnapshotStore::save() redacts erased secrets while keeping overwritten text visible');

    // ── 29. v0.30.3: proxy status explains failed connections and version mismatches ──
    $statusCtrl = new \LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshStatusController();
    $health = new \LibreNMS\Plugins\WebSsh\Services\ProxyHealth('1.2.3');
    $savedHandler = $GLOBALS['wssh_http_handler'] ?? null;
    $proxyStatus = static function (?object $who, callable $handler) use ($statusCtrl, $health): array {
        $GLOBALS['wssh_http_handler'] = $handler;

        return callCtrl(fn () => $statusCtrl->show(new Request($who), $health));
    };
    $healthz = static fn (array $body, int $code = 200): callable => static fn (): HttpClientResponse => new HttpClientResponse($code, $body);
    $refused = static function (): never { throw new \RuntimeException('cURL error 7: Connection refused'); };

    $rDown = $proxyStatus($admin, $refused);
    itOk($rDown['status'] === 200 && $rDown['payload']['running'] === false && str_contains($rDown['payload']['warning'], 'not running')
        && $rDown['payload']['message'] === $rDown['payload']['warning'], 'v0.30.3: admin is told the proxy is not running');
    $r502 = $proxyStatus($admin, $healthz(['ok' => true], 502));
    itOk($r502['payload']['running'] === false, 'v0.30.3: an error answer does not count as running');
    $rSame = $proxyStatus($admin, $healthz(['ok' => true, 'version' => '1.2.3']));
    itOk($rSame['payload']['running'] === true && $rSame['payload']['warning'] === '' && str_contains($rSame['payload']['message'], 'WEBSSH_ALLOWED_ORIGIN'),
        'v0.30.3: matching versions give no warning, and a failed connection points to the web server settings');
    $rOld = $proxyStatus($admin, $healthz(['ok' => true, 'version' => '1.2.2']));
    itOk(str_contains($rOld['payload']['warning'], '1.2.3') && str_contains($rOld['payload']['warning'], '1.2.2'), 'v0.30.3: version mismatch names both versions');
    $rNoVer = $proxyStatus($admin, $healthz(['ok' => true, 'active_sessions' => 0]));
    itOk(str_contains($rNoVer['payload']['warning'], 'an older version'), 'v0.30.3: a proxy that reports no version is treated as older');
    $rUser = $proxyStatus($operator, $healthz(['ok' => true, 'version' => '1.2.2']));
    $rUserDown = $proxyStatus($operator, $refused);
    itOk(array_keys($rUser['payload']) === ['running', 'message'] && ! str_contains((string) json_encode($rUser['payload']), '1.2.')
        && str_contains($rUserDown['payload']['message'], 'administrator') && ! str_contains($rUserDown['payload']['message'], 'journalctl'),
        'v0.30.3: normal users get a simple message without versions or commands');
    $rDenied = $proxyStatus($viewer, $refused);
    itOk($rDenied['status'] === 403, 'v0.30.3: users without WebSSH access cannot read the proxy status');
    itOk(\LibreNMS\Plugins\WebSsh\Services\ProxyHealth::installedVersion() === json_decode((string) file_get_contents($repoRoot.'/proxy/package.json'), true)['version'],
        'v0.30.3: plugin version is read from the shipped proxy files');
    $GLOBALS['wssh_http_handler'] = $savedHandler;

    // ── 30. v0.31.1 1.1 & 1.2: ChangeApprovalStore UTF-8 safety, read-only fail-closed, corrupt JSON refusal, SnapshotStore tail, DeviceContext notes ──
    $apFile311 = $tmpBase.'/approvals-v311/approvals.json';
    @mkdir(dirname($apFile311), 0755, true);
    $apStore311 = new \LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore($apFile311);
    $roReason = 'CHG-12 '.str_repeat('ș', 80);
    $ap1 = $apStore311->createRequest(1, 'sw1', 10, 'alice', 'CHG-100 valid');
    $ap2 = $apStore311->createRequest(2, 'sw2', 11, 'bob', $roReason);
    $allAfterUtf8 = $apStore311->listAll();
    itOk(count($allAfterUtf8) === 2 && mb_check_encoding((string) $ap2['reason'], 'UTF-8') && strlen((string) $ap2['reason']) <= 120,
        'v0.31.1 1.1: ChangeApprovalStore preserves existing approvals and handles multi-byte UTF-8 reasons');

    $apRoDir = $tmpBase.'/approvals-ro';
    @mkdir($apRoDir, 0755, true);
    $apRoFile = $apRoDir.'/approvals.json';
    $apRoStore = new \LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore($apRoFile);
    $apRoReq = $apRoStore->createRequest(1, 'sw1', 10, 'alice', 'CHG-200');
    $apRoStore->decide($apRoReq['id'], 99, 'admin', true);
    $apRoPending = $apRoStore->createRequest(2, 'sw2', 10, 'alice', 'CHG-201');
    chmod($apRoDir, 0555);
    $roC1 = $apRoStore->consumeIfApproved($apRoReq['id'], 1, 10, true, 'CHG-200');
    $roC2 = $apRoStore->consumeIfApproved($apRoReq['id'], 1, 10, true, 'CHG-200');
    $roDecide = $apRoStore->decide($apRoPending['id'], 99, 'admin', false);
    chmod($apRoDir, 0755);
    itOk($roC1 === false && $roC2 === false && ($roDecide['ok'] ?? true) === false && ! empty($roDecide['storage_error']),
        'v0.31.1 1.2: ChangeApprovalStore fails closed on read-only folder (no double-consume, returns storage_error)');

    file_put_contents($apFile311, '{corrupt json');
    $corruptThrew = false;
    try {
        $apStore311->listAll();
    } catch (\RuntimeException) {
        $corruptThrew = true;
    }
    itOk($corruptThrew && file_get_contents($apFile311) === '{corrupt json',
        'v0.31.1 1.2: ChangeApprovalStore refuses corrupt JSON without overwriting file');

    $savedUtf8Tail = $snapStore302->save([
        'device_id' => 10, 'hostname' => 'sw1', 'os' => 'ios',
        'label' => 'UTF-8 tail test', 'tag' => 'other', 'uid' => 1, 'user' => 'u',
        'text' => str_repeat('更', 100000),
    ]);
    itOk(mb_check_encoding((string) $savedUtf8Tail['text'], 'UTF-8') && strlen((string) $savedUtf8Tail['text']) <= \LibreNMS\Plugins\WebSsh\Services\SnapshotStore::MAX_TEXT_BYTES,
        'v0.31.1 1.1: SnapshotStore::save() tail-truncates multi-byte UTF-8 without breaking JSON');

    $ctxNotes = \LibreNMS\Plugins\WebSsh\Services\DeviceContext::forDevice((object) ['device_id' => 1, 'notes' => 'a'.str_repeat('ș', 600)]);
    itOk(json_encode($ctxNotes) !== false && mb_check_encoding($ctxNotes['notes'], 'UTF-8'),
        'v0.31.1 1.1: DeviceContext::forDevice() truncates multi-byte UTF-8 notes cleanly');

    // ── 31. v0.31.1 1.7: Bulk Runner rejects > 25 devices (422) and returns skipped list ──
    $tooManyIds = range(1, 30);
    $rTooMany = callCtrl(fn () => $bulkCtrl->startJob(new Request($admin, [
        'device_ids' => $tooManyIds, 'command' => 'show version', 'username' => 'ops', 'password' => 'pw',
    ]), $resolver, $vault, $jumps));
    itOk($rTooMany['status'] === 422 && str_contains((string) ($rTooMany['payload']['error'] ?? ''), 'You selected 30 devices. The limit is 25.'),
        'v0.31.1 1.7: Bulk startJob() rejects >25 devices with 422 and exact message');

    $GLOBALS['wssh_http_handler'] = static fn (): HttpClientResponse => new HttpClientResponse(202, ['job_id' => 'j-skip', 'status' => 'running', 'total' => 1, 'completed' => 0, 'results' => []]);
    $GLOBALS['wssh_devices'][901] = new Device(901, 'disabled-sw', '10.9.9.1', 'ios', 1);
    $GLOBALS['wssh_devices'][902] = new Device(902, 'ok-sw', '10.9.9.2', 'ios', 0);
    $rWithSkip = callCtrl(fn () => $bulkCtrl->startJob(new Request($admin, [
        'device_ids' => [901, 902, 999999], 'command' => 'show version', 'username' => 'ops', 'password' => 'pw',
    ]), $resolver, $vault, $jumps));
    $skippedList = $rWithSkip['payload']['skipped'] ?? [];
    unset($GLOBALS['wssh_devices'][901], $GLOBALS['wssh_devices'][902]);
    $GLOBALS['wssh_http_handler'] = $savedHandler;
    itOk($rWithSkip['status'] === 202 && count($skippedList) === 2
        && count(array_filter($skippedList, static fn ($s): bool => (int) $s['device_id'] === 901 && $s['reason'] === 'disabled')) === 1
        && count(array_filter($skippedList, static fn ($s): bool => (int) $s['device_id'] === 999999 && $s['hostname'] === '' && $s['reason'] === 'not available')) === 1,
        'v0.31.1 1.7: Bulk startJob() reports skipped disabled/missing devices using "not available" without leaking invisible hostnames');

    // All-skipped 422 includes skipped list and uses "not available" for both missing and forbidden devices.
    $GLOBALS['wssh_devices'][903] = new Device(903, 'hidden-sw', '10.9.9.3', 'ios', 0);
    $GLOBALS['wssh_gate'] = static fn (string $ability, object $d): bool => (int) $d->device_id !== 903;
    $rAllSkip = callCtrl(fn () => $bulkCtrl->startJob(new Request($operator, [
        'device_ids' => [903, 999998], 'command' => 'show version', 'username' => 'ops', 'password' => 'pw',
    ]), $resolver, $vault, $jumps));
    $GLOBALS['wssh_gate'] = null;
    unset($GLOBALS['wssh_devices'][903]);
    $allSkipList = $rAllSkip['payload']['skipped'] ?? [];
    itOk($rAllSkip['status'] === 422 && count($allSkipList) === 2
        && ($allSkipList[0]['reason'] ?? '') === 'not available' && ($allSkipList[0]['hostname'] ?? '') === ''
        && ($allSkipList[1]['reason'] ?? '') === 'not available' && ($allSkipList[1]['hostname'] ?? '') === '',
        'v0.31.1 PR #36 item 5: all-skipped Bulk 422 returns skipped list with identical "not available" reason for forbidden and missing IDs');

    // ── 32. v0.31.1 1.8: HostKeyController::scan() pins personal jump host IP for both connection and scope ──
    $GLOBALS['wssh_cfg']['webssh.allow_user_jump_hosts'] = true;
    \LibreNMS\Plugins\WebSsh\Services\JumpHostStore::setDnsResolver(static fn (string $h): array => $h === 'bastion.example.test' ? ['10.20.30.99'] : []);
    $savedUserJump = $jumps->store($admin, ['name' => 'MyBastion', 'host' => 'bastion.example.test', 'port' => 22]);
    $capturedScanPayload = null;
    $GLOBALS['wssh_http_handler'] = static function (string $m, string $u, array $body = []) use (&$capturedScanPayload): HttpClientResponse {
        $capturedScanPayload = $body;

        return new HttpClientResponse(200, ['ok' => true, 'fingerprint' => 'SHA256:abc', 'fingerprints' => ['SHA256:abc'], 'entry' => ['host' => '10.0.0.5']]);
    };
    $hkCtrl311 = new \LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshHostKeyController();
    $rScanPinned = callCtrl(fn () => $hkCtrl311->scan(new Request($admin, [
        'host' => '10.0.0.5', 'port' => 22, 'scope' => $savedUserJump['id'],
        'jump_username' => 'juser', 'jump_password' => 'jpass',
    ])));
    \LibreNMS\Plugins\WebSsh\Services\JumpHostStore::setDnsResolver(null);
    $GLOBALS['wssh_http_handler'] = $savedHandler;
    itOk($rScanPinned['status'] === 200
        && ($capturedScanPayload['scope'] ?? '') === '10.20.30.99:22'
        && ($capturedScanPayload['jump']['host'] ?? '') === '10.20.30.99',
        'v0.31.1 1.8: HostKeyController::scan() pins personal jump host IP for both connection and scope');

    // ── 33. v0.31.1 1.10.7: CredentialBroker distinguishes 404 (not found) from unreachable / HTTP error ──
    $GLOBALS['wssh_cfg']['webssh.credential_provider'] = 'vault';
    $GLOBALS['wssh_cfg']['webssh.vault_addr'] = 'http://vault.test:8200';
    $GLOBALS['wssh_cfg']['webssh.vault_token'] = 'secret-vault-token';
    $broker311 = new \LibreNMS\Plugins\WebSsh\Services\CredentialBroker();
    $GLOBALS['wssh_http_handler'] = static fn (): HttpClientResponse => new HttpClientResponse(404, ['errors' => []]);
    $res404 = $broker311->resolve($normalDev, $admin);
    $GLOBALS['wssh_http_handler'] = static fn (): HttpClientResponse => new HttpClientResponse(503, ['errors' => ['sealed-body-secret']]);
    $GLOBALS['wssh_logs'] = [];
    $threw503 = false;
    try {
        $broker311->resolve($normalDev, $admin);
    } catch (\RuntimeException $e) {
        $threw503 = str_contains($e->getMessage(), 'HTTP 503');
    }
    $logDump = json_encode($GLOBALS['wssh_logs']);
    $GLOBALS['wssh_cfg']['webssh.credential_provider'] = 'none';
    $GLOBALS['wssh_http_handler'] = $savedHandler;
    itOk($res404 === null && $threw503 && ! str_contains((string) $logDump, 'sealed-body-secret') && ! str_contains((string) $logDump, 'secret-vault-token'),
        'v0.31.1 1.10.7: CredentialBroker returns null on 404, throws on 503, and never logs response body or token');

    // ── 34. v0.31.1 1.9: Quick Connect blocks sensitive devices reached via secondary IPv4 or IPv6 interface address ──
    $savedDevs19 = $GLOBALS['wssh_devices'];
    $GLOBALS['wssh_devices'][950] = new Device(
        950, 'core-multi-ip', '10.60.0.1', 'ios', 0, '',
        [(object) ['id' => 5, 'name' => 'Core-Prod']], [],
        ['10.60.0.2', '10.60.1.254'],
        ['2001:db8:cafe::1']
    );
    $GLOBALS['wssh_devices'][951] = new Device(
        951, 'access-multi-ip', '10.61.0.1', 'ios', 0, '',
        [], [],
        ['10.61.0.2'],
        ['2001:db8:beef::1']
    );
    $adhocStore->save(['enabled' => true, 'allowed_cidrs' => '10.0.0.0/8, 2001:db8::/32', 'allowed_ports' => '22', 'allowed_roles' => 'admin,operator', 'require_reason' => false]);
    $rAltV4 = callCtrl(fn () => $wsCtrl->adhocTicket(new Request($admin, ['host' => '10.60.1.254', 'port' => 22]), $adhocStore, $jumps, $vault));
    $rAltV6 = callCtrl(fn () => $wsCtrl->adhocTicket(new Request($admin, ['host' => '2001:0db8:cafe:0000:0000:0000:0000:0001', 'port' => 22]), $adhocStore, $jumps, $vault));
    $rAltOk = callCtrl(fn () => $wsCtrl->adhocTicket(new Request($admin, ['host' => '10.61.0.2', 'port' => 22]), $adhocStore, $jumps, $vault));
    $GLOBALS['wssh_device_query_throw'] = true;
    $rAltErr = callCtrl(fn () => $wsCtrl->adhocTicket(new Request($admin, ['host' => '10.61.0.2', 'port' => 22]), $adhocStore, $jumps, $vault));
    $GLOBALS['wssh_device_query_throw'] = false;
    $GLOBALS['wssh_devices'] = $savedDevs19;
    $adhocStore->save(['enabled' => true, 'allowed_cidrs' => '10.0.0.0/8', 'allowed_ports' => '22', 'allowed_roles' => 'admin,operator', 'require_reason' => false]);
    itOk($rAltV4['status'] === 403 && ! empty($rAltV4['payload']['sensitive_device'])
        && $rAltV6['status'] === 403 && ! empty($rAltV6['payload']['sensitive_device'])
        && $rAltOk['status'] === 200
        && $rAltErr['status'] === 503,
        'v0.31.1 1.9: Quick Connect blocks secondary IPv4 and IPv6 addresses of sensitive devices, allows non-sensitive, and fails closed on DB error');

    // ── 35. v0.31.1 PR #36 item 2 & 3: empty/whitespace approvals file, damaged file in ticket()/ApprovalController::index(), read-only consume 503 ──
    $emptyApFile = $tmpBase.'/approvals-empty.json';
    file_put_contents($emptyApFile, '');
    $emptyApStore = new \LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore($emptyApFile);
    $emptyOk = $emptyApStore->listAll() === [];
    file_put_contents($emptyApFile, "\n  \t\n");
    $wsOk = $emptyApStore->listAll() === [];
    $savedAfterEmpty = $emptyApStore->createRequest(1, 'sw1', 10, 'alice', 'CHG-301');
    file_put_contents($emptyApFile, '{bad');
    $badThrew = false;
    try {
        $emptyApStore->listAll();
    } catch (\RuntimeException) {
        $badThrew = true;
    }
    itOk($emptyOk && $wsOk && ! empty($savedAfterEmpty['id']) && $badThrew && file_get_contents($emptyApFile) === '{bad',
        'v0.31.1 PR #36 item 2: ChangeApprovalStore treats 0-byte and whitespace-only files as empty and still refuses "{bad"');

    // Real controller checks with damaged file and read-only file.
    $oldApFile = $GLOBALS['wssh_cfg']['webssh.approvals_file'] ?? '';
    $oldReq2p = $GLOBALS['wssh_cfg']['webssh.require_second_person'] ?? false;
    $oldAllowBg = $GLOBALS['wssh_cfg']['webssh.allow_break_glass'] ?? true;
    $GLOBALS['wssh_cfg']['webssh.require_second_person'] = true;
    $GLOBALS['wssh_cfg']['webssh.allow_break_glass'] = false;

    $badApFile = $tmpBase.'/approvals-ctrl-bad.json';
    file_put_contents($badApFile, '{bad');
    $badStore311 = new \LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore($badApFile);
    $GLOBALS['wssh_cfg']['webssh.approvals_file'] = $badApFile;
    $GLOBALS['wssh_app'][ChangeApprovalStore::class] = $badStore311;
    $rTicketBadCheck = callCtrl(fn () => $devCtrl->ticket($sensitiveDev, new Request($operator, [
        'reason' => 'CHG-400', 'approval_id' => '0123456789abcdef',
    ]), $resolver));
    $rTicketBadCreate = callCtrl(fn () => $devCtrl->ticket($sensitiveDev, new Request($operator, [
        'reason' => 'CHG-401',
    ]), $resolver));
    $apCtrl311 = new \LibreNMS\Plugins\WebSsh\Http\Controllers\WebSshApprovalController();
    $apIdxBad = $apCtrl311->index(new Request($admin), $badStore311);
    itOk($rTicketBadCheck['status'] === 503
        && ($rTicketBadCheck['payload']['error'] ?? '') === \LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore::STORAGE_ERROR_MESSAGE
        && $rTicketBadCreate['status'] === 503
        && ($rTicketBadCreate['payload']['error'] ?? '') === \LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore::STORAGE_ERROR_MESSAGE
        && is_array($apIdxBad)
        && ($apIdxBad['data']['requests'] ?? null) === []
        && ($apIdxBad['data']['storageError'] ?? '') === \LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore::STORAGE_ERROR_MESSAGE,
        'v0.31.1 PR #36 item 3: ticket() returns 503 on damaged approvals file (check & create) and Approvals page shows storageError with empty list');

    $roApDir2 = $tmpBase.'/approvals-ctrl-ro';
    @mkdir($roApDir2, 0755, true);
    $roApFile2 = $roApDir2.'/approvals.json';
    $roStore2 = new \LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore($roApFile2);
    $roReq2 = $roStore2->createRequest(20, 'core-rtr01', 2, 'netop', 'CHG-500');
    $roStore2->decide($roReq2['id'], 1, 'netadmin', true);
    $GLOBALS['wssh_cfg']['webssh.approvals_file'] = $roApFile2;
    $GLOBALS['wssh_app'][ChangeApprovalStore::class] = $roStore2;
    chmod($roApDir2, 0555);
    $rTicketRoConsume = callCtrl(fn () => $devCtrl->ticket($sensitiveDev, new Request($operator, [
        'reason' => 'CHG-500', 'approval_id' => $roReq2['id'],
    ]), $resolver));
    chmod($roApDir2, 0755);
    $GLOBALS['wssh_app'][ChangeApprovalStore::class] = $approvalStore;
    $GLOBALS['wssh_cfg']['webssh.approvals_file'] = $oldApFile;
    $GLOBALS['wssh_cfg']['webssh.require_second_person'] = $oldReq2p;
    $GLOBALS['wssh_cfg']['webssh.allow_break_glass'] = $oldAllowBg;
    itOk($rTicketRoConsume['status'] === 503
        && ($rTicketRoConsume['payload']['error'] ?? '') === \LibreNMS\Plugins\WebSsh\Services\ChangeApprovalStore::STORAGE_ERROR_MESSAGE,
        'v0.31.1 PR #36 item 3: ticket() returns 503 STORAGE_ERROR_MESSAGE (not "already used") when consume hits read-only storage');

    // ── v0.32.0 PR 2: Audit log & Session History tests ──
    $v320AuditDir = $tmpBase.'/audit-v320';
    @mkdir($v320AuditDir.'/transcripts', 0700, true);
    $v320Reader = new AuditLogReader($v320AuditDir);
    $aliceOld = new User(20, 'alice', false, ['operator']);
    $aliceNew = new User(99, 'alice', false, ['operator']); // reused username of deleted user!
    $bobUser = new User(30, 'bob_ops', false, ['operator']);

    // Build 120 records spanning current audit.jsonl, rotated audit.jsonl.1, and audit.jsonl.1.gz
    // including v0.31.0-style rows without event_id.
    $oldSid = 'aaaaaaa1-1111-1111-1111-111111111111';
    $oldAliceSid = 'aaaaaaa2-2222-2222-2222-222222222222';
    $oldBobSid = 'aaaaaaa3-3333-3333-3333-333333333333';
    file_put_contents($v320AuditDir.'/transcripts/'.$oldAliceSid.'.log', 'old alice transcript');
    file_put_contents($v320AuditDir.'/transcripts/'.$oldBobSid.'.log', 'old bob transcript');
    $gzLines = [
        json_encode(['event' => 'session_end', 'session_id' => $oldAliceSid, 'uid' => 20, 'user' => 'alice', 'device_id' => 10, 'hostname' => 'old-gz-alice', 'host' => '10.0.0.1', 'port' => 22, 'status' => 'client_closed', 'started_at' => '2026-01-05T10:00:00Z', 'at' => '2026-01-05T10:00:00Z', 'has_transcript' => true]),
        json_encode(['event' => 'session_end', 'session_id' => $oldBobSid, 'uid' => 30, 'user' => 'bob_ops', 'device_id' => 10, 'hostname' => 'old-gz-bob', 'host' => '10.0.0.2', 'port' => 22, 'status' => 'ssh_error', 'started_at' => '2026-01-06T10:00:00Z', 'at' => '2026-01-06T10:00:00Z', 'has_transcript' => true]),
    ];
    file_put_contents($v320AuditDir.'/audit.jsonl.1.gz', gzencode(implode("\n", $gzLines)."\n"));

    $rot1Lines = [];
    for ($i = 1; $i <= 55; $i++) {
        $ts = gmdate('Y-m-d\TH:i:s\Z', strtotime('2026-02-01T00:00:00Z') + $i * 60);
        $rot1Lines[] = json_encode([
            'event' => 'session_end', 'event_id' => sprintf('00000000-0000-4000-8000-%012d', $i),
            'session_id' => sprintf('bbbbbbb0-0000-0000-0000-%012d', $i),
            'uid' => 20, 'user' => 'alice', 'device_id' => 10, 'hostname' => 'rot-sw-'.$i,
            'host' => '10.1.0.'.$i, 'port' => 22, 'status' => $i === 10 ? 'ws_error' : 'client_closed',
            'started_at' => $ts, 'at' => $ts, 'reason' => $i === 5 ? '50%_match_literal' : '',
        ]);
    }
    file_put_contents($v320AuditDir.'/audit.jsonl.1', implode("\n", $rot1Lines)."\n");

    $curLines = [
        json_encode(['event' => 'session_end', 'event_id' => '11111111-1111-4111-8111-111111111111', 'session_id' => $oldSid, 'uid' => 99, 'user' => 'alice', 'device_id' => 10, 'hostname' => 'new-alice-sw', 'host' => '10.2.0.1', 'port' => 22, 'status' => 'client_closed', 'started_at' => '2026-03-01T12:00:00Z', 'at' => '2026-03-01T12:00:00Z']),
        json_encode(['event' => 'approval_requested', 'event_id' => '22222222-2222-4222-8222-222222222222', 'uid' => 99, 'user' => 'alice', 'device_id' => 20, 'hostname' => 'core-rtr01', 'approval_id' => 'abcdef0123456789', 'reason' => 'CHG-900', 'at' => '2026-03-01T12:05:00Z']),
        json_encode(['event' => 'watch_start', 'event_id' => '33333333-3333-4333-8333-333333333333', 'uid' => 30, 'user' => 'bob_ops', 'watcher_uid' => 1, 'watcher_user' => 'netadmin', 'device_id' => 10, 'hostname' => 'bob-sw', 'at' => '2026-03-01T12:10:00Z']),
        json_encode(['event' => 'session_end', 'event_id' => '44444444-4444-4444-8444-444444444444', 'session_id' => 'ccccccc1-0000-0000-0000-000000000001', 'uid' => 30, 'user' => 'bob_ops', 'device_id' => 10, 'hostname' => 'bob-live-sw', 'host' => '10.2.0.9', 'port' => 22, 'status' => 'connect_timeout', 'started_at' => '2026-03-01T12:15:00Z', 'at' => '2026-03-01T12:15:00Z']),
    ];
    file_put_contents($v320AuditDir.'/audit.jsonl', implode("\n", $curLines)."\n");

    // 2.3: queryFiltered exists, searches rotated .1 and .gz logs, paginates 50/page, isolates reused username
    $pg1 = $v320Reader->queryFiltered(['event' => 'sessions', 'limit' => 50], $admin);
    $pg2 = $v320Reader->queryFiltered(['event' => 'sessions', 'limit' => 50, 'cursor' => $pg1['next_cursor']], $admin);
    itOk(count($pg1['rows']) === 50 && $pg1['has_older'] === true && count($pg2['rows']) === 9 && $pg2['has_older'] === false && $pg2['has_newer'] === true,
        'v0.32.0 2.3: AuditLogReader paginates across audit.jsonl, .1, and .1.gz (50 + 9)');

    // New user with same username as deleted user sees ONLY their own 1 row, NOT deleted alice's 56 rows!
    $newAliceRes = $v320Reader->queryFiltered(['event' => 'all', 'user' => 'alice'], $aliceNew);
    itOk(count($newAliceRes['rows']) === 2 && ! array_filter($newAliceRes['rows'], static fn (array $r): bool => (int) ($r['uid'] ?? 0) === 20),
        'v0.32.0 2.3: new user with reused username never sees deleted user records');

    // Old recording in .gz is found by findSession() and accessible to its owner, denied to reused username & bob
    $foundOldAlice = $v320Reader->findSession($oldAliceSid);
    itOk($foundOldAlice !== null && ($foundOldAlice['hostname'] ?? '') === 'old-gz-alice',
        'v0.32.0 2.3: findSession() finds v0.31.0 record inside rotated audit.jsonl.1.gz');
    $oldAuditDirCfg = $GLOBALS['wssh_cfg']['webssh.audit_dir'];
    $GLOBALS['wssh_cfg']['webssh.audit_dir'] = $v320AuditDir;
    $rTxOldOk = callCtrl(fn () => $auditCtrl->transcript($oldAliceSid, new Request($aliceOld), $v320Reader));
    $rTxReused = callCtrl(fn () => $auditCtrl->transcript($oldAliceSid, new Request($aliceNew), $v320Reader));
    $rTxBob = callCtrl(fn () => $auditCtrl->transcript($oldAliceSid, new Request($bobUser), $v320Reader));
    itOk($rTxOldOk['status'] === 200 && $rTxReused['status'] === 403 && $rTxBob['status'] === 403,
        'v0.32.0 2.3: old .gz transcript opens for owner (200), denied for reused username & other user (403)');

    // Literal % and _ search + problems filter + event filters (approvals, watch)
    $pctSearch = $v320Reader->queryFiltered(['event' => 'sessions', 'q' => '50%_match'], $admin);
    $probSearch = $v320Reader->queryFiltered(['event' => 'sessions', 'problems' => true], $admin);
    $appSearch = $v320Reader->queryFiltered(['event' => 'approvals'], $admin);
    $watchSearch = $v320Reader->queryFiltered(['event' => 'watch'], $admin);
    itOk(count($pctSearch['rows']) === 1 && ($pctSearch['rows'][0]['hostname'] ?? '') === 'rot-sw-5',
        'v0.32.0 2.3: literal % and _ text search matches exact rotated record');
    itOk(count($probSearch['rows']) === 3 && count($appSearch['rows']) === 1 && count($watchSearch['rows']) === 1,
        'v0.32.0 2.3: problems, approvals, and watch filters work across rotated logs');

    // CSV export uses same filters & isolates reused username
    $rCsvNewAlice = callCtrl(fn () => $auditCtrl->exportCsv(new Request($aliceNew, ['event' => 'all', 'q' => 'bob']), $v320Reader));
    $rCsvReused = callCtrl(fn () => $auditCtrl->exportCsv(new Request($aliceNew, ['event' => 'sessions']), $v320Reader));
    itOk($rCsvNewAlice['status'] === 200 && ! str_contains($rCsvNewAlice['content'], 'bob-live-sw') && ! str_contains($rCsvReused['content'], 'rot-sw-1') && str_contains($rCsvReused['content'], 'new-alice-sw'),
        'v0.32.0 2.3: exportCsv() enforces uid-first non-admin isolation and filters');

    // 2.1: killSession sends killed_by/killed_by_uid; cancelJob sends cancelled_by/cancelled_by_uid + message
    $GLOBALS['wssh_http_calls'] = [];
    $GLOBALS['wssh_http_handler'] = static function (string $method, string $url): HttpClientResponse {
        if (str_contains($url, '/internal/sessions')) {
            return new HttpClientResponse(200, ['sessions' => [['session_id' => '0123456789abcdef0123', 'uid' => 2, 'device_id' => 10, 'hostname' => 'access-sw01']]]);
        }
        if (str_contains($url, '/internal/bulk/jobs/')) {
            return new HttpClientResponse(200, ['job_id' => 'abcdef0123456789', 'uid' => 1, 'status' => 'cancelled']);
        }
        return new HttpClientResponse(201, ['ok' => true]);
    };
    $rKillMeta = callCtrl(fn () => $auditCtrl->killSession('0123456789abcdef0123', new Request($admin)));
    $killCall = array_values(array_filter($GLOBALS['wssh_http_calls'], static fn (array $c): bool => str_ends_with($c['url'], '/kill')))[0] ?? null;
    itOk($rKillMeta['status'] === 200 && $killCall !== null && ($killCall['payload']['killed_by'] ?? '') === 'netadmin' && (int) ($killCall['payload']['killed_by_uid'] ?? 0) === 1,
        'v0.32.0 2.1: killSession() sends killed_by and killed_by_uid to proxy');

    $rCancelMeta = callCtrl(fn () => $bulkCtrl->cancelJob('abcdef0123456789', new Request($admin)));
    $cancelCall = array_values(array_filter($GLOBALS['wssh_http_calls'], static fn (array $c): bool => str_ends_with($c['url'], '/cancel')))[0] ?? null;
    itOk($rCancelMeta['status'] === 200 && $cancelCall !== null && ($cancelCall['payload']['cancelled_by'] ?? '') === 'netadmin' && str_contains((string) ($rCancelMeta['payload']['message'] ?? ''), 'may still finish'),
        'v0.32.0 2.1: cancelJob() sends cancelled_by/uid and returns in-flight warning message');

    // 2.1: Approval lifecycle emits approval_* events via proxy /internal/audit when DB unavailable, with zero secrets
    $GLOBALS['wssh_http_calls'] = [];
    $GLOBALS['wssh_cfg']['webssh.require_second_person'] = true;
    $apAuditFile = $tmpBase.'/approvals-v320.json';
    $apAuditStore = new ChangeApprovalStore($apAuditFile);
    $GLOBALS['wssh_cfg']['webssh.approvals_file'] = $apAuditFile;
    $GLOBALS['wssh_app'][ChangeApprovalStore::class] = $apAuditStore;
    $reqA = $apAuditStore->createRequest(20, 'core-rtr01', 2, 'bob', 'CHG-777');
    $apAuditStore->decide($reqA['id'], 1, 'netadmin', true);
    $rTkApproved = callCtrl(fn () => $devCtrl->ticket($sensitiveDev, new Request($operator, ['reason' => 'CHG-777', 'approval_id' => $reqA['id']]), $resolver));
    $tkParts = explode('.', (string) ($rTkApproved['payload']['ticket'] ?? ''));
    $tkClaims = json_decode((string) base64_decode(strtr($tkParts[0] ?? '', '-_', '+/')), true);
    $audCalls = array_values(array_filter($GLOBALS['wssh_http_calls'], static fn (array $c): bool => str_ends_with($c['url'], '/internal/audit')));
    $audEvts = array_map(static fn (array $c): string => (string) ($c['payload']['event'] ?? ''), $audCalls);
    $GLOBALS['wssh_cfg']['webssh.require_second_person'] = false;
    $GLOBALS['wssh_cfg']['webssh.approvals_file'] = $oldApFile;
    $GLOBALS['wssh_app'][ChangeApprovalStore::class] = $approvalStore;
    $GLOBALS['wssh_cfg']['webssh.audit_dir'] = $oldAuditDirCfg;
    itOk($rTkApproved['status'] === 200
        && ($tkClaims['approval_id'] ?? '') === $reqA['id']
        && ($tkClaims['approver'] ?? '') === 'netadmin'
        && in_array('approval_requested', $audEvts, true)
        && in_array('approval_approved', $audEvts, true)
        && in_array('approval_used', $audEvts, true),
        'v0.32.0 2.1: approvals emit requested/approved/used events via /internal/audit and include approval_id/approver in ticket');

    // 2.5: event_id dedup beats Laravel trimming/null conversion; stripSensitive drops secret fields
    $d1 = \LibreNMS\Plugins\WebSsh\Services\AuditDbStore::dedupKey(['event_id' => 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', 'reason' => 'CHG-1 ']);
    $d2 = \LibreNMS\Plugins\WebSsh\Services\AuditDbStore::dedupKey(['event_id' => 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', 'reason' => null]);
    $stripped = \LibreNMS\Plugins\WebSsh\Services\AuditDbStore::stripSensitive(['event' => 'approval_requested', 'password' => 'x', 'otp' => '123', 'code' => '456', 'input' => 'cmd']);
    itOk($d1 === $d2 && ! array_key_exists('password', $stripped) && ! array_key_exists('otp', $stripped) && ! array_key_exists('code', $stripped) && ! array_key_exists('input', $stripped),
        'v0.32.0 2.5: event_id dedup matches across trimmed/null fields and stripSensitive removes secret keys');

    // Also test DB-side uid-first isolation: new user alice (uid=99) vs deleted alice (uid=20)
    $GLOBALS['wssh_tables']['webssh_audit_events'] = true;
    \LibreNMS\Plugins\WebSsh\Services\AuditDbStore::resetCache();
    $dbResOld = \LibreNMS\Plugins\WebSsh\Services\AuditDbStore::queryFiltered(['event' => 'all'], $aliceNew);
    $GLOBALS['wssh_tables']['webssh_audit_events'] = false;
    \LibreNMS\Plugins\WebSsh\Services\AuditDbStore::resetCache();
    itOk(is_array($dbResOld) && isset($dbResOld['rows'], $dbResOld['has_older'], $dbResOld['has_newer']),
        'v0.32.0 2.3: AuditDbStore::queryFiltered() returns paginated shape safely without event_id column');

    // ── PR 3 (v0.33.0): Admin switch for "Hide secrets in recordings and snapshots" ──
    $redFile = $tmpBase.'/redaction-policy.json';
    $oldRedFile = $GLOBALS['wssh_cfg']['webssh.redaction_policy_file'] ?? null;
    $oldRedEnv = $GLOBALS['wssh_cfg']['webssh.redact_secrets'] ?? null;
    $GLOBALS['wssh_cfg']['webssh.redaction_policy_file'] = $redFile;
    unset($GLOBALS['wssh_cfg']['webssh.redact_secrets']);
    $redPolicy = new \LibreNMS\Plugins\WebSsh\Services\RedactionPolicy($redFile);
    $GLOBALS['wssh_app'][\LibreNMS\Plugins\WebSsh\Services\RedactionPolicy::class] = $redPolicy;

    // Priority 3: missing file & unset env -> default ON (true)
    itOk($redPolicy->shouldRedact() === true && $redPolicy->get()['storage_error'] === false,
        'v0.33.0: RedactionPolicy defaults to true when file missing and env unset');

    // Priority 2: missing file & env false -> false
    $GLOBALS['wssh_cfg']['webssh.redact_secrets'] = false;
    itOk($redPolicy->shouldRedact() === false,
        'v0.33.0: RedactionPolicy falls back to WEBSSH_REDACT_SECRETS=false when file missing');

    // Priority 1: saved file overrides env
    $redPolicy->save(true, $admin);
    itOk($redPolicy->shouldRedact() === true,
        'v0.33.0: RedactionPolicy saved true overrides WEBSSH_REDACT_SECRETS=false');
    $GLOBALS['wssh_cfg']['webssh.redact_secrets'] = true;
    $redPolicy->save(false, $admin);
    itOk($redPolicy->shouldRedact() === false,
        'v0.33.0: RedactionPolicy saved false overrides WEBSSH_REDACT_SECRETS=true');

    // Corrupt / invalid schema file -> fail closed to true and log error
    $GLOBALS['wssh_logs'] = [];
    file_put_contents($redFile, '{not valid json');
    $corruptState = $redPolicy->get();
    itOk($corruptState['redact_secrets'] === true && $corruptState['storage_error'] === true && count($GLOBALS['wssh_logs']) > 0,
        'v0.33.0: RedactionPolicy fails closed to true and logs error on corrupt JSON');

    $GLOBALS['wssh_logs'] = [];
    file_put_contents($redFile, json_encode(['redact_secrets' => 'false']));
    $badSchemaState = $redPolicy->get();
    itOk($badSchemaState['redact_secrets'] === true && $badSchemaState['storage_error'] === true && count($GLOBALS['wssh_logs']) > 0,
        'v0.33.0: RedactionPolicy fails closed to true on non-boolean schema');

    // Unwritable target fails closed (throws RuntimeException)
    $blockerFile = $tmpBase.'/blocker-file';
    file_put_contents($blockerFile, 'x');
    $unwritable = new \LibreNMS\Plugins\WebSsh\Services\RedactionPolicy($blockerFile.'/policy.json');
    $writeFailed = false;
    try {
        $unwritable->save(false, $admin);
    } catch (\RuntimeException) {
        $writeFailed = true;
    }
    itOk($writeFailed, 'v0.33.0: RedactionPolicy::save() throws when target cannot be written');

    // Non-admin gets HTTP 403 on saveRedactionPolicy()
    @unlink($redFile);
    $rRedNonAdmin = callCtrl(fn () => $prefCtrl->saveRedactionPolicy(new Request($operator, ['redact_secrets' => false]), $redPolicy));
    itOk($rRedNonAdmin['status'] === 403 && ! is_file($redFile),
        'v0.33.0: saveRedactionPolicy() rejects non-admin with 403');

    // Admin save persists, records who/when, and emits setting_changed via AuditDbStore::recordEvent()
    $GLOBALS['wssh_http_calls'] = [];
    $GLOBALS['wssh_http_handler'] = static fn (string $m, string $u): HttpClientResponse => new HttpClientResponse(200, ['ok' => true]);
    $rRedSaveOff = callCtrl(fn () => $prefCtrl->saveRedactionPolicy(new Request($admin, ['redact_secrets' => false]), $redPolicy));
    $scCalls = array_values(array_filter($GLOBALS['wssh_http_calls'], static fn (array $c): bool => str_ends_with($c['url'], '/internal/audit') && ($c['payload']['event'] ?? '') === 'setting_changed'));
    $savedMeta = $redPolicy->get();
    itOk($rRedSaveOff['status'] === 200
        && $savedMeta['redact_secrets'] === false
        && $savedMeta['updated_by'] === 'netadmin'
        && ! empty($savedMeta['updated_at'])
        && count($scCalls) === 1
        && ($scCalls[0]['payload']['old_value'] ?? null) === true
        && ($scCalls[0]['payload']['new_value'] ?? null) === false
        && ($scCalls[0]['payload']['user'] ?? '') === 'netadmin',
        'v0.33.0: admin saveRedactionPolicy() persists setting, records actor/timestamp, and emits setting_changed');

    // Device ticket() and Quick Connect adhocTicket() include redact=false when off
    $rDevOff = callCtrl(fn () => $devCtrl->ticket($normalDev, new Request($operator), $resolver));
    $devClaimsOff = \LibreNMS\Plugins\WebSsh\Services\TicketSigner::verify((string) ($rDevOff['payload']['ticket'] ?? ''), $GLOBALS['wssh_cfg']['webssh.secret']);
    $rAdhocOff = callCtrl(fn () => $wsCtrl->adhocTicket(new Request($admin, ['host' => '10.10.1.50', 'port' => 22]), $adhocStore, $jumps, $vault));
    $adhocClaimsOff = \LibreNMS\Plugins\WebSsh\Services\TicketSigner::verify((string) ($rAdhocOff['payload']['ticket'] ?? ''), $GLOBALS['wssh_cfg']['webssh.secret']);
    itOk(array_key_exists('redact', $devClaimsOff) && $devClaimsOff['redact'] === false
        && array_key_exists('redact', $adhocClaimsOff) && $adhocClaimsOff['redact'] === false,
        'v0.33.0: device ticket() and adhocTicket() both carry redact=false when switch is off');

    // SnapshotStore follows RedactionPolicy (off -> keeps secret; on -> redacts secret)
    $snapRedStore = new \LibreNMS\Plugins\WebSsh\Services\SnapshotStore($tmpBase.'/snaps-v330');
    $snapSecret = 'S3cr3tSnapComm77';
    $snapOff = $snapRedStore->save(['device_id' => 10, 'hostname' => 'sw1', 'label' => 'off', 'text' => "snmp-server community {$snapSecret} RO\n"]);
    $redPolicy->save(true, $admin);
    $snapOn = $snapRedStore->save(['device_id' => 10, 'hostname' => 'sw1', 'label' => 'on', 'text' => "snmp-server community {$snapSecret} RO\n"]);
    $rDevOn = callCtrl(fn () => $devCtrl->ticket($normalDev, new Request($operator), $resolver));
    $devClaimsOn = \LibreNMS\Plugins\WebSsh\Services\TicketSigner::verify((string) ($rDevOn['payload']['ticket'] ?? ''), $GLOBALS['wssh_cfg']['webssh.secret']);
    itOk(str_contains($snapOff['text'], $snapSecret)
        && ! str_contains($snapOn['text'], $snapSecret)
        && str_contains($snapOn['text'], '[REDACTED]')
        && ($devClaimsOn['redact'] ?? null) === true,
        'v0.33.0: SnapshotStore and tickets follow RedactionPolicy changes live');

    // TicketSigner::issue omits redact when not provided and fails closed on non-bool
    $tkOmit = \LibreNMS\Plugins\WebSsh\Services\TicketSigner::issue(['uid' => 1, 'user' => 'a', 'device_id' => 1, 'hostname' => 'h', 'host' => '10.0.0.1', 'port' => 22, 'legacy' => false], $GLOBALS['wssh_cfg']['webssh.secret']);
    $tkOmitClaims = \LibreNMS\Plugins\WebSsh\Services\TicketSigner::verify($tkOmit['ticket'], $GLOBALS['wssh_cfg']['webssh.secret']);
    $tkNonBool = \LibreNMS\Plugins\WebSsh\Services\TicketSigner::issue(['uid' => 1, 'user' => 'a', 'device_id' => 1, 'hostname' => 'h', 'host' => '10.0.0.1', 'port' => 22, 'legacy' => false, 'redact' => 'false'], $GLOBALS['wssh_cfg']['webssh.secret']);
    $tkNonBoolClaims = \LibreNMS\Plugins\WebSsh\Services\TicketSigner::verify($tkNonBool['ticket'], $GLOBALS['wssh_cfg']['webssh.secret']);
    itOk(! array_key_exists('redact', $tkOmitClaims) && ($tkNonBoolClaims['redact'] ?? null) === true,
        'v0.33.0: TicketSigner omits redact when unset and fails closed to true on non-boolean');

    // PR #42 review item 2: saveRedactionPolicy() accepts ONLY real JSON booleans (missing, null, "", "false", 0, 1, [] -> 422).
    $redPolicy->save(true, $admin);
    $badInputs = [
        'missing' => [],
        'null' => ['redact_secrets' => null],
        'empty_string' => ['redact_secrets' => ''],
        'string_false' => ['redact_secrets' => 'false'],
        'string_true' => ['redact_secrets' => 'true'],
        'int_zero' => ['redact_secrets' => 0],
        'int_one' => ['redact_secrets' => 1],
        'array' => ['redact_secrets' => [false]],
    ];
    $badAllRejected = true;
    $GLOBALS['wssh_http_calls'] = [];
    foreach ($badInputs as $bLabel => $bPayload) {
        $bResp = callCtrl(fn () => $prefCtrl->saveRedactionPolicy(new Request($admin, $bPayload), $redPolicy));
        if ($bResp['status'] !== 422 || $redPolicy->shouldRedact() !== true) {
            $badAllRejected = false;
            fwrite(STDERR, "  bad input '{$bLabel}' got status {$bResp['status']} redacted=".var_export($redPolicy->shouldRedact(), true)."\n");
        }
    }
    $badAuditCalls = array_values(array_filter($GLOBALS['wssh_http_calls'], static fn (array $c): bool => str_ends_with($c['url'], '/internal/audit')));
    itOk($badAllRejected && $badAuditCalls === [],
        'v0.33.0 PR #42 item 2: saveRedactionPolicy() rejects missing/null/empty/string/int/array with 422 without changing file or auditing');

    // PR #42 review item 4: "Not redacted" badge renders ONLY when the session has a recording (.log or .cast).
    $auditBlade = (string) file_get_contents(__DIR__.'/../resources/views/audit/index.blade.php');
    $condPos = preg_match('/@if\(([^\n]*redacted[^\n]*)\)\s*<br><span[^>]*>Not redacted<\/span>\s*@endif/', $auditBlade, $bm) === 1;
    // Actually execute the extracted Blade @if condition on real row arrays.
    $evalNotRedacted = static function (array $row) use ($bm): bool {
        if (! isset($bm[1])) {
            return false;
        }
        return (bool) eval('return ('.$bm[1].');');
    };
    $showNoRec = $condPos && $evalNotRedacted(['redacted' => false, 'has_transcript' => false, 'has_cast' => false]);
    $showLogOnly = $condPos && $evalNotRedacted(['redacted' => false, 'has_transcript' => true, 'has_cast' => false]);
    $showCastOnly = $condPos && $evalNotRedacted(['redacted' => false, 'has_transcript' => false, 'has_cast' => true]);
    $showRedacted = $condPos && $evalNotRedacted(['redacted' => true, 'has_transcript' => true, 'has_cast' => true]);
    itOk($condPos && ! $showNoRec && $showLogOnly && $showCastOnly && ! $showRedacted,
        'v0.33.0 PR #42 item 4: "Not redacted" badge shows only when redacted===false and a recording exists');

    // ── 27. v0.35.0: Session details endpoint permissions, combined DB+file timeline, and sensitive field stripping ──
    $v350Dir = $tmpBase.'/v350-audit';
    @mkdir($v350Dir.'/transcripts', 0750, true);
    $v350Sid = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0035';
    $v350Aid = '11223344556677889900aabbccddeeff';
    file_put_contents($v350Dir.'/transcripts/'.$v350Sid.'.log', "sw# show version\n");
    file_put_contents($v350Dir.'/transcripts/'.$v350Sid.'.cast', "{\"version\":2,\"width\":80,\"height\":24}\n[0.1,\"o\",\"sw# \"]\n");

    $v350Start = [
        'event' => 'session_start',
        'event_id' => 'evt-v350-start',
        'session_id' => $v350Sid,
        'uid' => 42,
        'user' => 'alice',
        'ssh_user' => 'netops',
        'device_id' => 10,
        'hostname' => 'core-01.example',
        'host' => '10.0.0.10',
        'port' => 22,
        'auth_method' => 'password',
        'approval_id' => $v350Aid,
        'started_at' => '2026-10-01T10:00:05Z',
        'at' => '2026-10-01T10:00:05Z',
        'password' => 'MUST-NOT-LEAK',
    ];
    $v350End = [
        'event' => 'session_end',
        'event_id' => 'evt-v350-end',
        'session_id' => $v350Sid,
        'uid' => 42,
        'user' => 'alice',
        'ssh_user' => 'netops',
        'device_id' => 10,
        'hostname' => 'core-01.example',
        'host' => '10.0.0.10',
        'port' => 22,
        'auth_method' => 'password',
        'approval_id' => $v350Aid,
        'started_at' => '2026-10-01T10:00:05Z',
        'ended_at' => '2026-10-01T10:05:00Z',
        'duration_s' => 295,
        'status' => 'client_closed',
        'has_transcript' => true,
        'has_cast' => true,
        'redacted' => true,
        'input' => 'secret typed input',
    ];
    $v350ApprovalReq = [
        'event' => 'approval_requested',
        'event_id' => 'evt-v350-app-req',
        'approval_id' => $v350Aid,
        'user' => 'alice',
        'reason' => 'CHG-350',
        'at' => '2026-10-01T09:58:00Z',
    ];
    $v350ApprovalOk = [
        'event' => 'approval_approved',
        'event_id' => 'evt-v350-app-ok',
        'approval_id' => $v350Aid,
        'user' => 'alice',
        'approver_user' => 'admin',
        'at' => '2026-10-01T09:59:00Z',
    ];
    $v350Sftp = [
        'event' => 'sftp_upload',
        'event_id' => 'evt-v350-sftp',
        'session_id' => $v350Sid,
        'user' => 'alice',
        'path' => '/tmp/cfg.txt',
        'ok' => true,
        'at' => '2026-10-01T10:02:00Z',
    ];

    // Write file-based events (session_end duplicated in DB & file; sftp only in file).
    file_put_contents(
        $v350Dir.'/audit.jsonl',
        json_encode($v350Start)."\n".json_encode($v350Sftp)."\n".json_encode($v350End)."\n"
    );
    $v350Reader = new AuditLogReader($v350Dir);
    $aliceOwner = new \App\Models\User(42, 'alice', false, ['operator']);
    $aliceReused = new \App\Models\User(99, 'alice', false, ['operator']);
    $bobOther = new \App\Models\User(77, 'bob', false, ['operator']);

    $rDetAdmin = callCtrl(fn () => $auditCtrl->details($v350Sid, new Request($admin), $v350Reader));
    $rDetOwner = callCtrl(fn () => $auditCtrl->details($v350Sid, new Request($aliceOwner), $v350Reader));
    $rDetOther = callCtrl(fn () => $auditCtrl->details($v350Sid, new Request($bobOther), $v350Reader));
    $rDetReused = callCtrl(fn () => $auditCtrl->details($v350Sid, new Request($aliceReused), $v350Reader));
    $rDetMissing = callCtrl(fn () => $auditCtrl->details('ffffffff-ffff-4fff-8fff-ffffffffffff', new Request($admin), $v350Reader));
    $rDetBad = callCtrl(fn () => $auditCtrl->details('not-a-uuid', new Request($admin), $v350Reader));

    $detJson = $rDetOwner['payload'] ?? [];
    $rawDet = json_encode($detJson) ?: '';
    itOk($rDetAdmin['status'] === 200
        && $rDetOwner['status'] === 200
        && $rDetOther['status'] === 404
        && $rDetReused['status'] === 404
        && $rDetMissing['status'] === 404
        && $rDetBad['status'] === 404
        && $rDetOther['payload'] === $rDetMissing['payload']
        && $rDetReused['payload'] === $rDetMissing['payload']
        && ! str_contains($rawDet, 'MUST-NOT-LEAK')
        && ! str_contains($rawDet, 'secret typed input')
        && count($detJson['timeline'] ?? []) === 3
        && ! empty($detJson['links']['cast'])
        && ! empty($detJson['links']['transcript'])
        && ! empty($detJson['links']['download']),
        'v0.35.0 details() enforces identical 404 for missing/forbidden/reused-username and strips sensitive keys');

    // Also test DB + file merge with duplicate session_end and linked approval events via default auditDir.
    $oldAuditDir350 = $GLOBALS['wssh_cfg']['webssh.audit_dir'] ?? null;
    $oldDbRows350 = $GLOBALS['wssh_db_audit_rows'] ?? [];
    $oldTables350 = $GLOBALS['wssh_tables']['webssh_audit_events'] ?? false;
    $GLOBALS['wssh_cfg']['webssh.audit_dir'] = $v350Dir;
    $GLOBALS['wssh_db_audit_rows'] = [$v350ApprovalReq, $v350ApprovalOk, $v350End];
    $GLOBALS['wssh_tables']['webssh_audit_events'] = true;
    \LibreNMS\Plugins\WebSsh\Services\AuditDbStore::resetCache();

    $rDetCombined = callCtrl(fn () => $auditCtrl->details($v350Sid, new Request($admin), new AuditLogReader()));
    $combEvents = array_map(static fn (array $e): string => (string) ($e['event'] ?? ''), $rDetCombined['payload']['timeline'] ?? []);
    itOk($rDetCombined['status'] === 200
        && $combEvents === ['approval_requested', 'approval_approved', 'session_start', 'sftp_upload', 'session_end'],
        'v0.35.0 details() merges DB + file timeline chronologically with linked approvals and zero duplicates');

    // Also test when session events are ONLY in audit.jsonl and approval events are ONLY in DB.
    $GLOBALS['wssh_db_audit_rows'] = [$v350ApprovalReq, $v350ApprovalOk];
    $rDetSplit = callCtrl(fn () => $auditCtrl->details($v350Sid, new Request($admin), new AuditLogReader()));
    $splitEvents = array_map(static fn (array $e): string => (string) ($e['event'] ?? ''), $rDetSplit['payload']['timeline'] ?? []);
    itOk($rDetSplit['status'] === 200
        && $splitEvents === ['approval_requested', 'approval_approved', 'session_start', 'sftp_upload', 'session_end'],
        'v0.35.0 details() pulls linked DB approval events even when session records live only in audit.jsonl');

    // PR #44 item 4: 231 DB events where session_start and session_end are after row 200 -> still 200, keeps both, truncated=true.
    $bigSid350 = 'dddddddd-1111-4111-8111-000000000231';
    $bigRows350 = [];
    for ($i = 1; $i <= 229; $i++) {
        $bigRows350[] = [
            'event' => 'command_blocked', 'event_id' => 'cb-'.$i, 'session_id' => $bigSid350,
            'uid' => 42, 'user' => 'alice', 'device_id' => 10, 'hostname' => 'big-sw01',
            'command' => 'reload '.$i, 'reason' => 'policy',
            'at' => gmdate('Y-m-d\TH:i:s\Z', strtotime('2026-08-01T10:00:00Z') + $i),
        ];
    }
    $bigRows350[] = [
        'event' => 'session_start', 'event_id' => 'bs-1', 'session_id' => $bigSid350,
        'uid' => 42, 'user' => 'alice', 'ssh_user' => 'netops', 'device_id' => 10, 'hostname' => 'big-sw01',
        'host' => '10.0.0.231', 'port' => 22, 'auth_method' => 'password',
        'started_at' => '2026-08-01T10:00:00Z', 'at' => '2026-08-01T10:00:00Z',
    ];
    $bigRows350[] = [
        'event' => 'session_end', 'event_id' => 'be-1', 'session_id' => $bigSid350,
        'uid' => 42, 'user' => 'alice', 'ssh_user' => 'netops', 'device_id' => 10, 'hostname' => 'big-sw01',
        'host' => '10.0.0.231', 'port' => 22, 'auth_method' => 'password',
        'started_at' => '2026-08-01T10:00:00Z', 'ended_at' => '2026-08-01T10:10:00Z',
        'duration_s' => 600, 'status' => 'client_closed', 'has_transcript' => false, 'has_cast' => false,
    ];
    $GLOBALS['wssh_db_audit_rows'] = $bigRows350;
    $rDetBig = callCtrl(fn () => $auditCtrl->details($bigSid350, new Request($aliceOwner), new AuditLogReader()));
    $bigEvtList = array_map(static fn (array $e): string => (string) ($e['event'] ?? ''), $rDetBig['payload']['timeline'] ?? []);
    itOk($rDetBig['status'] === 200
        && count($rDetBig['payload']['timeline'] ?? []) === 200
        && ($rDetBig['payload']['truncated'] ?? false) === true
        && in_array('session_start', $bigEvtList, true)
        && in_array('session_end', $bigEvtList, true),
        'PR #44 item 4: 231-event session keeps session_start & session_end, returns 200 rows, and sets truncated=true');

    $GLOBALS['wssh_db_audit_rows'] = $oldDbRows350;
    $GLOBALS['wssh_tables']['webssh_audit_events'] = $oldTables350;
    \LibreNMS\Plugins\WebSsh\Services\AuditDbStore::resetCache();
    if ($oldAuditDir350 === null) {
        unset($GLOBALS['wssh_cfg']['webssh.audit_dir']);
    } else {
        $GLOBALS['wssh_cfg']['webssh.audit_dir'] = $oldAuditDir350;
    }

    // ── PWA routes: app() layout selection, auth gate, manifest headers, scope/start_url & icons ──
    $rAppDeny = callCtrl(fn () => $wsCtrl->app(new Request($viewer), $prefs, $vault, $jumps, $resolver));
    itOk($rAppDeny['status'] === 403, 'WorkspaceController::app() denies unauthorized user (403)');

    $oldPrefsPwa = \App\Models\UserPref::$store;
    \App\Models\UserPref::$store = [];
    $rAppOk = callCtrl(fn () => $wsCtrl->app(new Request($admin), $prefs, $vault, $jumps, $resolver));
    $rIdxOk = callCtrl(fn () => $wsCtrl->index(new Request($admin), $prefs, $vault, $jumps, $resolver));
    \App\Models\UserPref::$store = $oldPrefsPwa;
    itOk($rAppOk['status'] === 200
        && ($rAppOk['payload']['view'] ?? '') === 'webssh::workspace.index'
        && ($rAppOk['payload']['data']['standalone'] ?? false) === true
        && ($rAppOk['payload']['data']['wsLayout'] ?? '') === 'webssh::layouts.standalone'
        && $rIdxOk['status'] === 200
        && ($rIdxOk['payload']['view'] ?? '') === 'webssh::workspace.index'
        && ($rIdxOk['payload']['data']['standalone'] ?? true) === false
        && ($rIdxOk['payload']['data']['wsLayout'] ?? '') === 'layouts.librenmsv1',
        'WorkspaceController::app() selects standalone layout while index() keeps layouts.librenmsv1');

    $rManifestDeny = callCtrl(fn () => $wsCtrl->manifest(new Request($viewer)));
    itOk($rManifestDeny['status'] === 403, 'WorkspaceController::manifest() denies unauthorized user (403)');

    $manifestRes = $wsCtrl->manifest(new Request($admin));
    $manifestJson = json_decode($manifestRes->content, true);
    $manifestIcons = is_array($manifestJson['icons'] ?? null) ? $manifestJson['icons'] : [];
    itOk($manifestRes->status === 200
        && ($manifestRes->headers['Content-Type'] ?? '') === 'application/manifest+json; charset=UTF-8'
        && ($manifestRes->headers['Cache-Control'] ?? '') === 'private, max-age=300'
        && ($manifestRes->headers['X-Content-Type-Options'] ?? '') === 'nosniff'
        && is_array($manifestJson)
        && ($manifestJson['display'] ?? '') === 'standalone'
        && ($manifestJson['id'] ?? '') === '/route/webssh.workspace.app'
        && ($manifestJson['start_url'] ?? '') === '/route/webssh.workspace.app'
        && ($manifestJson['scope'] ?? '') === '/route/'
        && str_starts_with((string) $manifestJson['start_url'], (string) $manifestJson['scope'])
        && count($manifestIcons) === 3
        && ($manifestIcons[0]['type'] ?? '') === 'image/png'
        && ($manifestIcons[0]['sizes'] ?? '') === '192x192'
        && ($manifestIcons[0]['purpose'] ?? '') === 'any'
        && str_contains((string) ($manifestIcons[0]['src'] ?? ''), 'webssh-icon-192.png')
        && ($manifestIcons[1]['type'] ?? '') === 'image/png'
        && ($manifestIcons[1]['sizes'] ?? '') === '512x512'
        && ($manifestIcons[1]['purpose'] ?? '') === 'any'
        && str_contains((string) ($manifestIcons[1]['src'] ?? ''), 'webssh-icon-512.png')
        && ($manifestIcons[2]['type'] ?? '') === 'image/svg+xml'
        && ($manifestIcons[2]['sizes'] ?? '') === 'any'
        && ($manifestIcons[2]['purpose'] ?? '') === 'any'
        && str_contains((string) ($manifestIcons[2]['src'] ?? ''), 'webssh-icon.svg'),
        'WorkspaceController::manifest() returns private standalone manifest with exact URLs, scope, and icons');

    // ── Access windows (scheduled grants + revoke) and client source-IP CIDR gate ──
    $oldClientCidrs = $GLOBALS['wssh_cfg']['webssh.allowed_client_cidrs'] ?? null;
    $oldUsersAW = $GLOBALS['wssh_users'] ?? [];
    $oldReq2pAW = $GLOBALS['wssh_cfg']['webssh.require_second_person'] ?? false;
    $GLOBALS['wssh_users'] = [$admin->id => $admin, $operator->id => $operator, $viewer->id => $viewer];
    $GLOBALS['wssh_cfg']['webssh.allowed_client_cidrs'] = '10.10.0.0/16';
    $rDevIpDeny = callCtrl(fn () => $devCtrl->ticket($normalDev, new Request($admin, ['ssh_user' => 'admin'], [], [], '203.0.113.9'), $resolver));
    $rAdhocIpDeny = callCtrl(fn () => $wsCtrl->adhocTicket(new Request($admin, ['host' => '10.10.1.50', 'port' => 22], [], [], '203.0.113.9'), $adhocStore, $jumps, $vault));
    $rBulkIpDeny = callCtrl(fn () => $bulkCtrl->startJob(new Request($admin, ['device_ids' => [10], 'command' => 'show ver', 'username' => 'u', 'password' => 'p'], [], [], '203.0.113.9'), $resolver, $vault, $jumps));
    $rShareIpDeny = callCtrl(fn () => $shareCtrl->joinTicket('invalid-token-value-123456', new Request($admin, [], [], [], '203.0.113.9')));
    $rWatchIpDeny = callCtrl(fn () => $auditCtrl->watchTicket('aaaaaaaaaaaaaaaa', new Request($admin, [], [], [], '203.0.113.9')));
    $hostKeyCtrlAW = new WebSshHostKeyController();
    $rScanIpDeny = callCtrl(fn () => $hostKeyCtrlAW->scan(new Request($admin, ['host' => '10.10.1.10', 'port' => 22], [], [], '203.0.113.9')));
    $rApIdxOutside = callCtrl(fn () => $approvalCtrl->index(new Request($admin, [], [], [], '203.0.113.9'), $approvalStore));
    $rDevIpOk = callCtrl(fn () => $devCtrl->ticket($normalDev, new Request($admin, ['ssh_user' => 'admin'], [], [], '10.10.1.5'), $resolver));
    itOk($rDevIpDeny['status'] === 403
        && $rAdhocIpDeny['status'] === 403
        && $rBulkIpDeny['status'] === 403
        && $rShareIpDeny['status'] === 403
        && $rWatchIpDeny['status'] === 403
        && $rScanIpDeny['status'] === 403
        && $rApIdxOutside['status'] === 200
        && $rDevIpOk['status'] === 200,
        'WEBSSH_ALLOWED_CLIENT_CIDRS blocks ticket/adhoc/bulk/share/watch/scan outside CIDR while keeping admin Approvals page accessible');
    if ($oldClientCidrs === null) {
        unset($GLOBALS['wssh_cfg']['webssh.allowed_client_cidrs']);
    } else {
        $GLOBALS['wssh_cfg']['webssh.allowed_client_cidrs'] = $oldClientCidrs;
    }

    $grantStart = gmdate('Y-m-d\TH:i', time() - 60);
    $grantEnd = gmdate('Y-m-d\TH:i', time() + 3600);
    $rGrantNonAdmin = callCtrl(fn () => $approvalCtrl->grant(new Request($operator, [
        'user' => $operator->username, 'device_id' => 20, 'reason' => 'CHG-7777', 'starts_at' => $grantStart, 'expires_at' => $grantEnd,
    ]), $approvalStore));
    $rGrantBadUser = callCtrl(fn () => $approvalCtrl->grant(new Request($admin, [
        'user' => 'nonexistent_user_xyz', 'device_id' => 20, 'reason' => 'CHG-7777', 'starts_at' => $grantStart, 'expires_at' => $grantEnd,
    ]), $approvalStore));
    $rGrantBadDate = callCtrl(fn () => $approvalCtrl->grant(new Request($admin, [
        'user' => $operator->username, 'device_id' => 20, 'reason' => 'CHG-7777', 'starts_at' => '2027-02-31T12:00', 'expires_at' => $grantEnd,
    ]), $approvalStore));
    $rGrantBadOffset = callCtrl(fn () => $approvalCtrl->grant(new Request($admin, [
        'user' => $operator->username, 'device_id' => 20, 'reason' => 'CHG-7777', 'starts_at' => $grantStart.'+01:99', 'expires_at' => $grantEnd,
    ]), $approvalStore));
    $numericUser = new User(99, (string) $operator->id, false, ['operator']);
    $GLOBALS['wssh_users'][$numericUser->id] = $numericUser;
    $rGrantAmbiguousUser = callCtrl(fn () => $approvalCtrl->grant(new Request($admin, [
        'user' => (string) $operator->id, 'device_id' => 20, 'reason' => 'CHG-7777', 'starts_at' => $grantStart, 'expires_at' => $grantEnd,
    ]), $approvalStore));
    unset($GLOBALS['wssh_users'][$numericUser->id]);
    $GLOBALS['wssh_cfg']['webssh.require_second_person'] = true;
    $rPendingFirst = callCtrl(fn () => $devCtrl->ticket($sensitiveDev, new Request($operator, ['ssh_user' => 'ops', 'reason' => 'CHG-7777']), $resolver));
    $stalePendingId = (string) ($rPendingFirst['payload']['approval_id'] ?? '');
    $rGrantOk = callCtrl(fn () => $approvalCtrl->grant(new Request($admin, [
        'user' => $operator->username, 'device_id' => 20, 'reason' => 'CHG-7777', 'starts_at' => $grantStart, 'expires_at' => $grantEnd, 'multi_use' => true,
    ]), $approvalStore));
    $grantId = (string) ($rGrantOk['payload']['grant']['id'] ?? '');
    $rGrantTicket1 = callCtrl(fn () => $devCtrl->ticket($sensitiveDev, new Request($operator, ['ssh_user' => 'ops', 'reason' => 'CHG-7777', 'approval_id' => $stalePendingId]), $resolver));
    $rGrantTicket2 = callCtrl(fn () => $devCtrl->ticket($sensitiveDev, new Request($operator, ['ssh_user' => 'ops', 'reason' => 'CHG-7777']), $resolver));
    $rRevokeNonAdmin = callCtrl(fn () => $approvalCtrl->revoke($grantId, new Request($operator), $approvalStore));
    $rRevokeOk = callCtrl(fn () => $approvalCtrl->revoke($grantId, new Request($admin), $approvalStore));
    $rGrantAfterRevoke = callCtrl(fn () => $devCtrl->ticket($sensitiveDev, new Request($operator, ['ssh_user' => 'ops', 'reason' => 'CHG-7777']), $resolver));
    $GLOBALS['wssh_cfg']['webssh.require_second_person'] = $oldReq2pAW;
    $GLOBALS['wssh_users'] = $oldUsersAW;
    itOk($rGrantNonAdmin['status'] === 403
        && $rGrantBadUser['status'] === 422
        && $rGrantBadDate['status'] === 422
        && $rGrantBadOffset['status'] === 422
        && str_contains($rGrantBadOffset['error'], 'UTC start and end timestamps')
        && $rGrantAmbiguousUser['status'] === 422
        && str_contains($rGrantAmbiguousUser['error'], 'Ambiguous user identifier')
        && $rPendingFirst['status'] === 202
        && $stalePendingId !== ''
        && $rGrantOk['status'] === 201
        && $grantId !== ''
        && $rGrantTicket1['status'] === 200
        && $rGrantTicket2['status'] === 200
        && $rRevokeNonAdmin['status'] === 403
        && $rRevokeOk['status'] === 200
        && ($rRevokeOk['payload']['request']['status'] ?? '') === 'revoked'
        && $rGrantAfterRevoke['status'] === 202,
        'WebSshApprovalController::grant() and revoke() enforce admin auth, real/unambiguous LibreNMS users, strict UTC dates/offsets, stale pending ID fallback, multi-use ticket issuance, and immediate revocation');

    if ($oldRedFile === null) {
        unset($GLOBALS['wssh_cfg']['webssh.redaction_policy_file']);
    } else {
        $GLOBALS['wssh_cfg']['webssh.redaction_policy_file'] = $oldRedFile;
    }
    if ($oldRedEnv === null) {
        unset($GLOBALS['wssh_cfg']['webssh.redact_secrets']);
    } else {
        $GLOBALS['wssh_cfg']['webssh.redact_secrets'] = $oldRedEnv;
    }

    // Cleanup temp directory.
    foreach (glob($tmpBase.'/*/*/*') ?: [] as $f) { @unlink($f); }
    foreach (glob($tmpBase.'/*/*') ?: [] as $f) { is_dir($f) ? @rmdir($f) : @unlink($f); }
    foreach (glob($tmpBase.'/*') ?: [] as $f) { is_dir($f) ? @rmdir($f) : @unlink($f); }
    @rmdir($tmpBase);

    echo "All {$passed} librenms-webssh PHP controller integration tests passed.\n";
}
