<?php

declare(strict_types=1);

// Host LibreNMS / Laravel stubs used solely for static analysis without a full LibreNMS checkout.

namespace App\Models {
    class Device
    {
        public int $device_id = 0;
        public ?string $hostname = null;
        public ?string $sysName = null;
        public ?string $display = null;
        public ?string $os = null;
        public ?string $ip = null;
        public ?int $port = null;
        public ?int $location_id = null;
        public ?object $location = null;
        public int|bool|null $status = 0;
        public int|bool|null $disabled = 0;
        public ?string $notes = null;
        /** @var iterable<int, DeviceGroup>|null */
        public ?iterable $groups = null;
        /** @return mixed */
        public static function query() { return null; }
        /** @return $this */
        public function loadMissing(mixed $relations) { return $this; }
    }

    class User
    {
        public ?int $user_id = null;
        public ?int $id = null;
        public ?string $username = null;
        public int $level = 0;
        public function hasRole(string $role): bool { return false; }
        public function isAdmin(): bool { return false; }
        /** @return mixed */
        public static function query() { return null; }
    }

    class UserPref
    {
        public static function getPref(mixed $user, string $pref, mixed $default = null): mixed { return $default; }
        public static function setPref(mixed $user, string $pref, mixed $value): void {}
        /** @return mixed */
        public static function query() { return null; }
    }

    class DeviceGroup
    {
        public int $id = 0;
        public string $name = '';
        public ?int $devices_count = null;
        /** @var mixed */
        public mixed $devices = null;
        /** @return mixed */
        public static function query() { return null; }
        /** @return mixed */
        public function devices() { return null; }
    }

    class Eventlog
    {
        public static function log(string $text, mixed $device = null, string $type = 'system', int $severity = 2): void {}
    }

    class Link
    {
        public int $local_device_id = 0;
        public int $remote_device_id = 0;
        public ?string $remote_hostname = null;
        public ?string $remote_port = null;
        public ?string $protocol = null;
        /** @return mixed */
        public static function query() { return null; }
    }
}

namespace App\View\Components\Device {
    class PageTabs
    {
        /** @var array<int|string, class-string> */
        public static array $tabsClasses = [];
    }
}

namespace App\Plugins\Hooks {
    abstract class MenuEntryHook
    {
        /** @return array<string, mixed> */
        public function data(): array { return []; }
        public function authorize(\App\Models\User $user): bool { return false; }
    }
}

namespace LibreNMS\Interfaces\UI {
    interface DeviceTab
    {
        public function visible(\App\Models\Device $device): bool;
        public function slug(): string;
        public function icon(): string;
        public function name(): string;
        /** @return array<string, mixed> */
        public function data(\App\Models\Device $device, \Illuminate\Http\Request $request): array;
    }
}

namespace Illuminate\Database\Eloquent {
    class Model
    {
        /** @return mixed */
        public static function query() { return null; }
        /** @return mixed */
        public static function create(array $attributes = []) { return new static(); }
        /** @return mixed */
        public static function updateOrCreate(array $attributes, array $values = []) { return new static(); }
        /** @return mixed */
        public function save(array $options = []) { return true; }
    }
}

namespace Illuminate\Console {
    class Command
    {
        /** @var string */
        protected $signature = '';
        /** @var string */
        protected $description = '';
        public function argument(string $key): mixed { return null; }
        public function option(string $key): mixed { return null; }
        public function info(string $string): void {}
        public function warn(string $string): void {}
        public function error(string $string): void {}
        public function line(string $string): void {}
        public const SUCCESS = 0;
        public const FAILURE = 1;
    }
}

namespace Illuminate\Database\Query {
    class Builder
    {
        /** @return mixed */
        public function where(mixed ...$args) { return $this; }
    }
}

namespace Illuminate\Support\Facades {
    class Log
    {
        public static function critical(string $message, array $context = []): void {}
        public static function error(string $message, array $context = []): void {}
        public static function warning(string $message, array $context = []): void {}
        public static function info(string $message, array $context = []): void {}
    }
    class Mail
    {
        public static function raw(string $text, callable $callback): void {}
    }
    class Schema
    {
        public static function hasTable(string $table): bool { return false; }
        public static function hasColumn(string $table, string $column): bool { return false; }
    }
    class DB
    {
        public static function table(string $table): mixed { return null; }
    }
    class Cache
    {
        public static function get(string $key, mixed $default = null): mixed { return $default; }
        public static function put(string $key, mixed $value, int $ttl): bool { return true; }
    }
}
