<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Models;

use Illuminate\Database\Eloquent\Model;

final class WebSshAuditEvent extends Model
{
    protected $table = 'webssh_audit_events';

    protected $guarded = ['id'];

    protected $casts = [
        'payload' => 'array',
        'occurred_at' => 'datetime',
    ];
}
