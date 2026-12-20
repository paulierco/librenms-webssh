<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Contracts;

/**
 * Pluggable server-side SSH credential provider interface (Issue #10).
 * Implementations return secrets strictly server-side; callers seal them into
 * a single-use jti-bound AES-256-GCM envelope and never return plaintext to browsers.
 */
interface CredentialProvider
{
    /**
     * @return null|array{ref:string,username:string,password:string,private_key:string}
     */
    public function resolve(object $device, ?object $user): ?array;
}
