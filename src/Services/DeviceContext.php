<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Throwable;

/**
 * Fetches optional LibreNMS device notes and open alert counts/severity
 * displayed before opening an SSH connection (Issue #15).
 *
 * All DB lookups are guarded for schema compatibility across LibreNMS versions.
 */
final class DeviceContext
{
    /** @var array<string, bool> */
    private static array $columnCache = [];

    /**
     * @return array{notes:string,notes_required:bool,open_alerts:int,highest_severity:string,alerts_url:string}
     */
    public static function forDevice(object $device): array
    {
        $deviceId = (int) ($device->device_id ?? 0);
        $notes = '';
        if (isset($device->notes) && is_string($device->notes)) {
            $notes = trim($device->notes);
        } elseif ($deviceId > 0 && self::hasColumn('devices', 'notes')) {
            try {
                $val = DB::table('devices')->where('device_id', $deviceId)->value('notes');
                $notes = is_string($val) ? trim($val) : '';
            } catch (Throwable) {
                $notes = '';
            }
        }
        if (strlen($notes) > 1000) {
            $notes = TextLimit::bytes($notes, 1000).'…';
        }

        $openAlerts = 0;
        $highestSeverity = 'ok';
        if ($deviceId > 0 && self::hasColumn('alerts', 'device_id') && self::hasColumn('alerts', 'state')) {
            try {
                $hasRuleTable = self::hasColumn('alert_rules', 'id') && self::hasColumn('alert_rules', 'severity');
                if ($hasRuleTable && self::hasColumn('alerts', 'rule_id')) {
                    $rows = DB::table('alerts')
                        ->leftJoin('alert_rules', 'alerts.rule_id', '=', 'alert_rules.id')
                        ->where('alerts.device_id', $deviceId)
                        ->where('alerts.state', '>', 0)
                        ->get(['alert_rules.severity']);
                    $openAlerts = $rows->count();
                    foreach ($rows as $row) {
                        $sev = strtolower((string) ($row->severity ?? 'warning'));
                        if ($sev === 'critical') {
                            $highestSeverity = 'critical';
                            break;
                        }
                        if ($sev === 'warning' || $highestSeverity === 'ok') {
                            $highestSeverity = 'warning';
                        }
                    }
                } else {
                    $openAlerts = (int) DB::table('alerts')
                        ->where('device_id', $deviceId)
                        ->where('state', '>', 0)
                        ->count();
                    if ($openAlerts > 0) {
                        $highestSeverity = 'warning';
                    }
                }
            } catch (Throwable) {
                $openAlerts = 0;
                $highestSeverity = 'ok';
            }
        }

        $alertsPath = '/device/device='.$deviceId.'/tab=alerts/';
        $alertsUrl = $deviceId > 0 ? (function_exists('url') ? url($alertsPath) : $alertsPath) : '#';

        return [
            'notes' => $notes,
            'notes_required' => $notes !== '' && (bool) config('webssh.require_notes_ack', false),
            'open_alerts' => $openAlerts,
            'highest_severity' => $highestSeverity,
            'alerts_url' => $alertsUrl,
        ];
    }

    /** Pure helper for formatting alert summary in unit tests and views. */
    public static function summarize(string $notes, int $openAlerts, string $severity, bool $requireAck): array
    {
        $cleanNotes = trim($notes);
        $sev = in_array($severity, ['critical', 'warning', 'ok'], true) ? $severity : ($openAlerts > 0 ? 'warning' : 'ok');

        return [
            'notes' => $cleanNotes,
            'notes_required' => $cleanNotes !== '' && $requireAck,
            'open_alerts' => max(0, $openAlerts),
            'highest_severity' => $openAlerts > 0 ? $sev : 'ok',
        ];
    }

    private static function hasColumn(string $table, string $column): bool
    {
        $key = $table.'.'.$column;
        if (array_key_exists($key, self::$columnCache)) {
            return self::$columnCache[$key];
        }
        try {
            if (! class_exists(Schema::class)) {
                return self::$columnCache[$key] = false;
            }
            $exists = Schema::hasColumn($table, $column);
        } catch (Throwable) {
            $exists = false;
        }

        return self::$columnCache[$key] = $exists;
    }
}
