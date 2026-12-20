<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        if (Schema::hasTable('webssh_host_keys')) {
            return;
        }
        Schema::create('webssh_host_keys', function (Blueprint $table): void {
            $table->bigIncrements('id');
            $table->string('lookup_key', 320)->unique();
            $table->string('host', 255)->index();
            $table->unsignedInteger('port')->default(22);
            $table->string('scope', 255)->default('');
            $table->string('fingerprint', 128);
            $table->string('previous_fingerprint', 128)->nullable();
            $table->string('pending_fingerprint', 128)->nullable();
            $table->string('status', 24)->default('verified')->index();
            $table->string('approved_by', 128)->nullable();
            $table->timestamp('first_seen_at')->nullable();
            $table->timestamp('last_seen_at')->nullable();
            $table->json('history_json')->nullable();
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('webssh_host_keys');
    }
};
