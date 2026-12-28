<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Console;

use App\Models\User;
use App\Models\UserPref;
use Illuminate\Console\Command;
use LibreNMS\Plugins\WebSsh\Services\KeyVault;
use Throwable;

/** Re-encrypt all users' saved WebSSH private keys onto the active vault key before removing WEBSSH_SECRET_PREVIOUS. */
final class RekeyVaultCommand extends Command
{
    protected $signature = 'webssh:rekey-vault';

    protected $description = 'Re-encrypt all users\' saved WebSSH SSH keys with the current WEBSSH_VAULT_KEY / WEBSSH_SECRET';

    public function handle(KeyVault $vault): int
    {
        if (strlen(KeyVault::vaultSecret()) < 32) {
            $this->error('WEBSSH_VAULT_KEY or WEBSSH_SECRET must be configured (at least 32 characters).');

            return 1;
        }

        $totalRekeyed = 0;
        $totalCurrent = 0;
        $totalFailed = 0;
        $usersScanned = 0;

        try {
            $userIds = UserPref::query()
                ->where('pref', KeyVault::PREF_KEY)
                ->pluck('user_id')
                ->unique()
                ->all();
        } catch (Throwable $e) {
            $this->error('Failed to query users_prefs: '.$e->getMessage());

            return 1;
        }

        foreach ($userIds as $uid) {
            $user = User::query()->find((int) $uid);
            if ($user === null) {
                continue;
            }
            $usersScanned++;
            $res = $vault->rekeyUser($user);
            $totalRekeyed += $res['rekeyed'];
            $totalCurrent += $res['already_current'];
            $totalFailed += $res['failed'];
        }

        $this->info(sprintf(
            'WebSSH vault rekey complete: %d user(s) scanned, %d key(s) re-encrypted, %d already current, %d failed.',
            $usersScanned,
            $totalRekeyed,
            $totalCurrent,
            $totalFailed
        ));

        return $totalFailed > 0 ? 1 : 0;
    }
}
