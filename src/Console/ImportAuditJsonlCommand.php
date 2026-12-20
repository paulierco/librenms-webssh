<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Console;

use Illuminate\Console\Command;
use LibreNMS\Plugins\WebSsh\Services\AuditDbStore;

/** One-time idempotent importer for existing audit.jsonl into webssh_audit_events (Issue #8). */
final class ImportAuditJsonlCommand extends Command
{
    protected $signature = 'webssh:import-audit {path? : Optional path to audit.jsonl}';

    protected $description = 'Import WebSSH audit.jsonl records into the webssh_audit_events database table';

    public function handle(): int
    {
        $path = (string) ($this->argument('path') ?: rtrim((string) config('webssh.audit_dir', '/var/log/librenms-webssh'), '/').'/audit.jsonl');
        if (! AuditDbStore::isAvailable()) {
            $this->error('Table webssh_audit_events does not exist. Run php artisan migrate first.');

            return 1;
        }
        $res = AuditDbStore::importJsonl($path);
        if ($res['error'] !== null) {
            $this->error($res['error']);

            return 1;
        }
        $this->info('Imported '.$res['imported'].' record(s) (skipped '.$res['skipped'].').');

        return 0;
    }
}
