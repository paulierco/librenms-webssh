<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

/**
 * Vendor-aware, read-only troubleshooting playbooks keyed by LibreNMS device OS.
 * Maintains separate command sets for Alcatel AOS 6 vs AOS 8, Cisco IOS, Junos,
 * HP ProCurve/Aruba, MikroTik RouterOS, and Linux.
 */
final class TroubleshootingPlaybooks
{
    /** @var array<string, string> */
    public const SCENARIOS = [
        'port' => 'Port troubleshooting',
        'nac' => 'NAC / 802.1X troubleshooting',
        'lacp' => 'LACP / Link aggregation',
        'stp' => 'Spanning Tree (STP)',
        'optics' => 'Optical / SFP transceivers',
        'vlan' => 'VLANs & MAC table',
        'health' => 'Device health',
        'neighbors' => 'LLDP / CDP neighbors',
    ];

    /**
     * Normalize a LibreNMS OS slug into a playbook profile key.
     */
    public static function profileForOs(?string $deviceOs): string
    {
        $os = strtolower(trim((string) $deviceOs));
        if ($os === '') {
            return 'generic';
        }
        if ($os === 'aos6' || str_starts_with($os, 'aos6')) {
            return 'aos6';
        }
        if ($os === 'aos8' || $os === 'aos7' || str_starts_with($os, 'aos') || str_contains($os, 'alcatel') || str_contains($os, 'omniswitch')) {
            return 'aos8';
        }
        if (in_array($os, ['ios', 'iosxe', 'iosxr', 'nxos', 'cisco', 'arista_eos', 'eos'], true) || str_starts_with($os, 'ios')) {
            return 'ios';
        }
        if (str_contains($os, 'junos')) {
            return 'junos';
        }
        if (str_contains($os, 'procurve') || str_contains($os, 'aruba') || str_contains($os, 'aoscx')) {
            return 'procurve';
        }
        if (str_contains($os, 'routeros') || str_contains($os, 'mikrotik')) {
            return 'routeros';
        }
        if (in_array($os, ['linux', 'ubuntu', 'debian', 'centos', 'rhel', 'proxmox', 'freebsd'], true)) {
            return 'linux';
        }

        return 'generic';
    }

    /**
     * Return all playbooks for a specific OS profile.
     *
     * @return list<array{id:string,label:string,commands:list<string>}>
     */
    public static function forProfile(string $profile): array
    {
        $map = self::allProfiles();
        $chosen = $map[$profile] ?? $map['generic'];
        $out = [];
        foreach (self::SCENARIOS as $id => $label) {
            if (! empty($chosen[$id])) {
                $out[] = [
                    'id' => $id,
                    'label' => $label,
                    'commands' => $chosen[$id],
                ];
            }
        }

        return $out;
    }

    /**
     * Return playbooks for a LibreNMS device OS slug.
     *
     * @return list<array{id:string,label:string,commands:list<string>}>
     */
    public static function forOs(?string $deviceOs): array
    {
        return self::forProfile(self::profileForOs($deviceOs));
    }

    /**
     * Full catalog indexed by profile key for client-side Workspace switching.
     *
     * @return array<string, list<array{id:string,label:string,commands:list<string>}>>
     */
    public static function catalog(): array
    {
        $out = [];
        foreach (array_keys(self::allProfiles()) as $profile) {
            $out[$profile] = self::forProfile($profile);
        }

        return $out;
    }

    /** @return array<string, array<string, list<string>>> */
    private static function allProfiles(): array
    {
        return [
            'ios' => [
                'port' => ['show interface {{port}}', 'show interface {{port}} counters errors', 'show running-config interface {{port}}'],
                'nac' => ['show authentication sessions interface {{port}} details', 'show dot1x interface {{port}} details', 'show mab interface {{port}} details'],
                'lacp' => ['show etherchannel summary', 'show lacp neighbor'],
                'stp' => ['show spanning-tree root', 'show spanning-tree summary', 'show spanning-tree inconsistentports'],
                'optics' => ['show interfaces transceiver detail'],
                'vlan' => ['show vlan brief', 'show mac address-table'],
                'health' => ['show processes cpu history', 'show processes memory sorted | head 20', 'show environment all', 'show version | include uptime'],
                'neighbors' => ['show lldp neighbors detail', 'show cdp neighbors detail'],
            ],
            'aos6' => [
                'port' => ['show interfaces {{port}}', 'show interfaces {{port}} counters errors', 'show configuration snapshot vlan'],
                'nac' => ['show 802.1x users', 'show aaa-device all-servers', 'show mac-address-table {{port}}'],
                'lacp' => ['show linkagg', 'show linkagg port'],
                'stp' => ['show spantree', 'show spantree ports'],
                'optics' => ['show interfaces ddm'],
                'vlan' => ['show vlan', 'show mac-address-table'],
                'health' => ['show health', 'show temperature', 'show system'],
                'neighbors' => ['show lldp remote-system'],
            ],
            'aos8' => [
                'port' => ['show interfaces port {{port}}', 'show interfaces {{port}} counters errors', 'show configuration snapshot port {{port}}'],
                'nac' => ['show unp user port {{port}}', 'show unp user', 'show aaa server'],
                'lacp' => ['show linkagg', 'show linkagg port'],
                'stp' => ['show spantree', 'show spantree ports'],
                'optics' => ['show interfaces transceiver'],
                'vlan' => ['show vlan', 'show mac-learning'],
                'health' => ['show health', 'show temperature', 'show system'],
                'neighbors' => ['show lldp remote-system'],
            ],
            'junos' => [
                'port' => ['show interfaces {{port}} extensive', 'show configuration interfaces {{port}}'],
                'nac' => ['show dot1x interface {{port}} detail', 'show ethernet-switching table interface {{port}}'],
                'lacp' => ['show lacp interfaces', 'show interfaces ae* terse'],
                'stp' => ['show spanning-tree bridge', 'show spanning-tree interface'],
                'optics' => ['show interfaces diagnostics optics'],
                'vlan' => ['show vlans', 'show ethernet-switching table'],
                'health' => ['show chassis routing-engine', 'show chassis environment', 'show system uptime'],
                'neighbors' => ['show lldp neighbors'],
            ],
            'procurve' => [
                'port' => ['show interfaces {{port}}', 'show interfaces counters {{port}}', 'show running-config interface {{port}}'],
                'nac' => ['show port-access clients interface {{port}} detail', 'show aaa authentication port-access'],
                'lacp' => ['show lacp', 'show trunks'],
                'stp' => ['show spanning-tree', 'show spanning-tree detail'],
                'optics' => ['show interfaces transceiver detail'],
                'vlan' => ['show vlans', 'show mac-address'],
                'health' => ['show system', 'show cpu', 'show system temperature'],
                'neighbors' => ['show lldp info remote-device detail'],
            ],
            'routeros' => [
                'port' => ['/interface print detail where name="{{port}}"', '/interface ethernet monitor {{port}} once'],
                'lacp' => ['/interface bonding print detail', '/interface bonding monitor [find] once'],
                'stp' => ['/interface bridge print', '/interface bridge port print'],
                'optics' => ['/interface ethernet monitor [find] once'],
                'vlan' => ['/interface bridge vlan print', '/interface bridge host print'],
                'health' => ['/system resource print', '/system health print'],
                'neighbors' => ['/ip neighbor print detail'],
            ],
            'linux' => [
                'port' => ['ip -s link show {{port}}', 'ethtool {{port}}'],
                'lacp' => ['cat /proc/net/bonding/* 2>/dev/null || teamdctl --help'],
                'vlan' => ['ip -br addr', 'bridge fdb show 2>/dev/null | head -n 40'],
                'health' => ['uptime', 'free -h', 'df -h'],
                'neighbors' => ['lldpctl 2>/dev/null || ip neigh show'],
            ],
            'generic' => [
                'port' => ['show interface {{port}}'],
                'vlan' => ['show vlan'],
                'health' => ['show version', 'uptime'],
                'neighbors' => ['show lldp neighbors'],
            ],
        ];
    }
}
