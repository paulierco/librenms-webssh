<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        if (Schema::hasTable('webssh_audit_events')) {
            return;
        }
        Schema::create('webssh_audit_events', function (Blueprint $table): void {
            $table->bigIncrements('id');
            $table->string('event', 48)->default('session_end')->index();
            $table->string('session_id', 64)->nullable()->index();
            $table->unsignedBigInteger('uid')->default(0)->index();
            $table->string('user', 128)->default('')->index();
            $table->string('ssh_user', 128)->nullable();
            $table->unsignedBigInteger('device_id')->default(0)->index();
            $table->string('hostname', 255)->default('')->index();
            $table->string('host', 255)->default('');
            $table->unsignedInteger('port')->default(22);
            $table->string('jump_host', 255)->nullable();
            $table->string('status', 48)->nullable();
            $table->integer('duration_s')->default(0);
            $table->text('command')->nullable();
            $table->string('path', 512)->nullable();
            $table->string('event_hash', 64)->unique();
            $table->json('payload');
            $table->timestamp('occurred_at')->nullable()->index();
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('webssh_audit_events');
    }
};
