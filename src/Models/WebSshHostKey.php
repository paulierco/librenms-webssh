<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Models;

use Illuminate\Database\Eloquent\Model;

final class WebSshHostKey extends Model
{
    protected $table = 'webssh_host_keys';

    protected $guarded = ['id'];

    protected $casts = [
        'history_json' => 'array',
        'first_seen_at' => 'datetime',
        'last_seen_at' => 'datetime',
    ];
}
