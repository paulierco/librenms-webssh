<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

/**
 * OS-aware read-only quick diagnostic commands for the WebSSH terminal toolbar.
 */
final class CommandSnippets
{
    /**
     * @return list<array{label:string,command:string}>
     */
    public static function forOs(?string $os): array
    {
        $key = strtolower(trim((string) $os));

        if (str_contains($key, 'routeros') || str_contains($key, 'mikrotik')) {
            return [
                ['label' => 'System resource', 'command' => '/system resource print'],
                ['label' => 'Interfaces', 'command' => '/interface print stats'],
                ['label' => 'IP addresses', 'command' => '/ip address print'],
                ['label' => 'Routing table', 'command' => '/ip route print'],
                ['label' => 'Recent logs', 'command' => '/log print'],
                ['label' => 'Neighbors', 'command' => '/ip neighbor print'],
            ];
        }

        if (! str_contains($key, 'aoscx') && ! str_contains($key, 'aruba') && (str_starts_with($key, 'aos') || str_contains($key, 'alcatel') || str_contains($key, 'omniswitch'))) {
            return [
                ['label' => 'System info', 'command' => 'show system'],
                ['label' => 'Interface status', 'command' => 'show interfaces status'],
                ['label' => 'Link aggregates', 'command' => 'show linkagg'],
                ['label' => 'VLANs', 'command' => 'show vlan'],
                ['label' => 'LLDP neighbors', 'command' => 'show lldp remote-system'],
                ['label' => 'Recent logs', 'command' => 'show log swlog'],
            ];
        }

        if (in_array($key, ['ios', 'iosxe', 'iosxr', 'nxos', 'cisco'], true) || str_starts_with($key, 'ios')) {
            return [
                ['label' => 'Version', 'command' => 'show version'],
                ['label' => 'IP interfaces', 'command' => 'show ip interface brief'],
                ['label' => 'Interface status', 'command' => 'show interfaces status'],
                ['label' => 'CDP/LLDP neighbors', 'command' => 'show lldp neighbors'],
                ['label' => 'Recent logs', 'command' => 'show logging last 40'],
            ];
        }

        if (str_contains($key, 'junos')) {
            return [
                ['label' => 'Version', 'command' => 'show version'],
                ['label' => 'Interfaces terse', 'command' => 'show interfaces terse'],
                ['label' => 'Route summary', 'command' => 'show route summary'],
                ['label' => 'LLDP neighbors', 'command' => 'show lldp neighbors'],
            ];
        }

        if (in_array($key, ['linux', 'ubuntu', 'debian', 'centos', 'rhel', 'proxmox', 'freebsd'], true)) {
            return [
                ['label' => 'Uptime & load', 'command' => 'uptime'],
                ['label' => 'IP addresses', 'command' => 'ip -br addr'],
                ['label' => 'Routing table', 'command' => 'ip route'],
                ['label' => 'Disk usage', 'command' => 'df -h'],
                ['label' => 'Memory usage', 'command' => 'free -h'],
            ];
        }

        return [
            ['label' => 'Show version', 'command' => 'show version'],
            ['label' => 'Show interfaces', 'command' => 'show interfaces'],
            ['label' => 'Uptime', 'command' => 'uptime'],
        ];
    }
}
