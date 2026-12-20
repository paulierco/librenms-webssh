<?php

declare(strict_types=1);

// Minimal bootstrap stubs so PHPStan can analyze src/ without a full LibreNMS install.
if (! function_exists('config')) {
    function config(string $key, mixed $default = null): mixed { return $default; }
}
if (! function_exists('app')) {
    function app(string $abstract = ''): mixed { return null; }
}
if (! function_exists('route')) {
    function route(string $name, array $params = []): string { return '/'.$name; }
}
if (! function_exists('url')) {
    function url(string $path = ''): string { return '/'.$path; }
}
if (! function_exists('view')) {
    function view(string $name, array $data = []): mixed { return null; }
}
if (! function_exists('response')) {
    function response(mixed $content = '', int $status = 200, array $headers = []): mixed { return null; }
}
if (! function_exists('abort_unless')) {
    function abort_unless(bool $condition, int $code, string $message = ''): void {}
}
if (! function_exists('abort_if')) {
    function abort_if(bool $condition, int $code, string $message = ''): void {}
}
if (! function_exists('abort')) {
    function abort(int $code, string $message = ''): never { throw new RuntimeException($message, $code); }
}
if (! function_exists('csrf_token')) {
    function csrf_token(): string { return ''; }
}
if (! function_exists('auth')) {
    function auth(): mixed { return null; }
}
if (! function_exists('storage_path')) {
    function storage_path(string $path = ''): string { return '/tmp/'.$path; }
}
