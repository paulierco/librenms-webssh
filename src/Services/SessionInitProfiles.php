<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

/**
 * Safe, ephemeral per-session pagination-disable commands keyed by LibreNMS device OS.
 * Never includes config-mutating commands (such as FortiGate `config system console`).
 */
final class SessionInitProfiles
{
    /** @var array<string, string> */
    public const DEFAULTS = [
        'ios' => 'terminal length 0',
        'iosxe' => 'terminal length 0',
        'iosxr' => 'terminal length 0',
        'nxos' => 'terminal length 0',
        'cisco' => 'terminal length 0',
        'asa' => 'terminal pager 0',
        'arista_eos' => 'terminal length 0',
        'eos' => 'terminal length 0',
        'dellos10' => 'terminal length 0',
        'dnos' => 'terminal length 0',
        'ftos' => 'terminal length 0',
        'junos' => 'set cli screen-length 0',
        'arubaos-cx' => 'no page',
        'aoscx' => 'no page',
        'procurve' => 'no page',
        'arubaos' => 'no paging',
        'vrp' => 'screen-length 0 temporary',
        'huawei' => 'screen-length 0 temporary',
        'comware' => 'screen-length disable',
        'aos8' => 'session cli-paging disable',
        'aos7' => 'session cli-paging disable',
    ];

    /**
     * Parse WEBSSH_OS_INIT_COMMANDS JSON override string into a normalized map.
     *
     * @return array<string, string>
     */
    public static function parseOverrides(mixed $raw): array
    {
        if (is_string($raw)) {
            $trim = trim($raw);
            if ($trim === '') {
                return [];
            }
            $decoded = json_decode($trim, true);
            $raw = is_array($decoded) ? $decoded : [];
        }
        if (! is_array($raw)) {
            return [];
        }
        $out = [];
        foreach ($raw as $os => $cmd) {
            $k = strtolower(trim((string) $os));
            if ($k === '' || ! preg_match('/\A[a-z0-9][a-z0-9._-]{0,63}\z/', $k)) {
                continue;
            }
            $c = trim((string) preg_replace('/[\x00-\x1f\x7f]/', '', (string) $cmd));
            if (strlen($c) > 128) {
                $c = TextLimit::bytes($c, 128);
            }
            $out[$k] = $c;
        }

        return $out;
    }

    /**
     * Resolve the ephemeral disable-paging init command for a LibreNMS device OS.
     *
     * @param array<string, string>|null $overrides
     */
    public static function resolve(?string $deviceOs, ?array $overrides = null): string
    {
        $os = strtolower(trim((string) $deviceOs));
        if ($os === '') {
            return '';
        }

        $map = self::DEFAULTS;
        $cfgOverrides = $overrides ?? self::parseOverrides(function_exists('config') ? config('webssh.os_init_commands', '') : '');
        foreach ($cfgOverrides as $k => $v) {
            $map[$k] = $v;
        }

        if (array_key_exists($os, $map)) {
            return $map[$os];
        }
        if (str_starts_with($os, 'ios')) {
            return $map['ios'] ?? 'terminal length 0';
        }
        if (str_contains($os, 'junos')) {
            return $map['junos'] ?? 'set cli screen-length 0';
        }
        if (str_contains($os, 'procurve') || str_contains($os, 'aoscx') || str_contains($os, 'arubaos-cx')) {
            return $map['procurve'] ?? 'no page';
        }
        if (str_contains($os, 'vrp') || str_contains($os, 'huawei')) {
            return $map['vrp'] ?? 'screen-length 0 temporary';
        }

        return '';
    }
}
