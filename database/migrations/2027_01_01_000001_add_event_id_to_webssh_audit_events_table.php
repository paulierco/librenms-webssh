<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        if (! Schema::hasTable('webssh_audit_events')) {
            return;
        }
        Schema::table('webssh_audit_events', function (Blueprint $table): void {
            if (! Schema::hasColumn('webssh_audit_events', 'event_id')) {
                $table->string('event_id', 64)->nullable()->unique()->after('event_hash');
            }
        });
        try {
            Schema::table('webssh_audit_events', function (Blueprint $table): void {
                $table->index(['occurred_at', 'id'], 'webssh_audit_occurred_id_idx');
            });
        } catch (Throwable) {
            // Index already exists on upgraded databases.
        }
    }

    public function down(): void
    {
        if (! Schema::hasTable('webssh_audit_events')) {
            return;
        }
        try {
            Schema::table('webssh_audit_events', function (Blueprint $table): void {
                $table->dropIndex('webssh_audit_occurred_id_idx');
            });
        } catch (Throwable) {
        }
        try {
            Schema::table('webssh_audit_events', function (Blueprint $table): void {
                $table->dropUnique('webssh_audit_events_event_id_unique');
            });
        } catch (Throwable) {
        }
        Schema::table('webssh_audit_events', function (Blueprint $table): void {
            if (Schema::hasColumn('webssh_audit_events', 'event_id')) {
                $table->dropColumn('event_id');
            }
        });
    }
};
