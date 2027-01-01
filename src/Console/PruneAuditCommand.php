<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Console;

use Illuminate\Console\Command;
use LibreNMS\Plugins\WebSsh\Services\AuditDbStore;

/** Prunes old rows from webssh_audit_events in small batches using WEBSSH_AUDIT_DB_RETENTION_DAYS. */
final class PruneAuditCommand extends Command
{
    protected $signature = 'webssh:prune-audit {--dry-run : Show how many rows would be deleted without deleting} {--days= : Override WEBSSH_AUDIT_DB_RETENTION_DAYS} {--batch=500 : Delete batch size}';

    protected $description = 'Delete old WebSSH database audit events in small batches';

    public function handle(): int
    {
        if (! AuditDbStore::isAvailable()) {
            $this->error('Table webssh_audit_events does not exist. Run php artisan migrate first.');

            return 1;
        }

        $daysOpt = $this->option('days');
        $days = ($daysOpt !== null && $daysOpt !== '')
            ? max(0, (int) $daysOpt)
            : max(0, (int) config('webssh.audit_db_retention_days', 0));
        if ($days <= 0) {
            $this->info('WEBSSH_AUDIT_DB_RETENTION_DAYS is 0 (keep forever). Nothing to prune.');

            return 0;
        }

        $dryRun = (bool) $this->option('dry-run');
        $batch = max(10, min(5000, (int) $this->option('batch')));
        $res = AuditDbStore::pruneOlderThan($days, $batch, $dryRun);
        if ($res['error'] !== null) {
            $this->error($res['error']);

            return 1;
        }
        if ($dryRun) {
            $this->info('[dry-run] Would delete '.$res['deleted'].' audit row(s) older than '.$days.' days (cutoff '.$res['cutoff'].').');
        } else {
            $this->info('Deleted '.$res['deleted'].' audit row(s) older than '.$days.' days (cutoff '.$res['cutoff'].').');
        }

        return 0;
    }
}
