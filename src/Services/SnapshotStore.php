<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

use InvalidArgumentException;

/**
 * Persistent per-device diagnostic snapshot storage for historical Before/After comparison.
 * Stores ANSI-stripped snapshots in storage/app/webssh-snapshots using atomic writes.
 */
final class SnapshotStore
{
    public const MAX_TEXT_BYTES = 262144; // 256 KB
    public const MAX_PER_DEVICE = 50;
    public const MAX_TERMINAL_COL = 4096;
    public const TAGS = ['baseline', 'before', 'after', 'incident', 'recovery', 'other'];

    private string $dir;

    public function __construct(?string $dir = null)
    {
        if ($dir !== null && $dir !== '') {
            $this->dir = rtrim($dir, '/');
        } else {
            $cfg = function_exists('config') ? (string) config('webssh.snapshots_dir', '') : '';
            if ($cfg !== '') {
                $this->dir = rtrim($cfg, '/');
            } elseif (function_exists('storage_path')) {
                $this->dir = rtrim(storage_path('app/webssh-snapshots'), '/');
            } else {
                $this->dir = rtrim(sys_get_temp_dir(), '/').'/librenms-webssh-snapshots';
            }
        }
    }

    /**
     * Validate and persist a new diagnostic snapshot.
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function save(array $input): array
    {
        $deviceId = (int) ($input['device_id'] ?? 0);
        if ($deviceId <= 0) {
            throw new InvalidArgumentException('Valid device_id is required.');
        }

        $label = trim((string) preg_replace('/[\x00-\x1f\x7f]/', '', (string) ($input['label'] ?? '')));
        if ($label === '' || strlen($label) > 80) {
            throw new InvalidArgumentException('Snapshot label must be 1–80 printable characters.');
        }

        $tag = strtolower(trim((string) ($input['tag'] ?? 'other')));
        if (! in_array($tag, self::TAGS, true)) {
            $tag = 'other';
        }

        $rawText = (string) ($input['text'] ?? '');
        // Check both rendered and v0.30.1 forms when redacting so erased and paged secrets are caught
        // while keeping overwritten non-secret text visible.
        $shouldRedact = class_exists(RedactionPolicy::class)
            ? (function_exists('app') ? app(RedactionPolicy::class)->shouldRedact() : (new RedactionPolicy())->shouldRedact())
            : (! function_exists('config') || (bool) config('webssh.redact_secrets', true));
        if ($shouldRedact) {
            $clean = self::redactSecrets($rawText);
        } else {
            $clean = self::stripAnsiRaw($rawText);
        }
        if (strlen($clean) > self::MAX_TEXT_BYTES) {
            $clean = TextLimit::tailBytes($clean, self::MAX_TEXT_BYTES);
        }
        if (trim($clean) === '') {
            throw new InvalidArgumentException('Cannot save an empty diagnostic snapshot.');
        }

        $id = bin2hex(random_bytes(8));
        $record = [
            'id' => $id,
            'device_id' => $deviceId,
            'hostname' => TextLimit::bytes(trim((string) ($input['hostname'] ?? 'device')), 255),
            'os' => TextLimit::bytes(trim((string) ($input['os'] ?? '')), 64),
            'label' => $label,
            'tag' => $tag,
            'uid' => (int) ($input['uid'] ?? 0),
            'user' => TextLimit::bytes(trim((string) ($input['user'] ?? 'user')), 128),
            'created_at' => gmdate('Y-m-d H:i:s').' UTC',
            'created_ts' => time(),
            'size_bytes' => strlen($clean),
            'text' => $clean,
        ];

        $json = json_encode($record, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        $this->ensureDir();
        $path = $this->filePath($id);
        $tmp = $path.'.'.bin2hex(random_bytes(4)).'.tmp';
        if (@file_put_contents($tmp, $json, LOCK_EX) === false || ! @rename($tmp, $path)) {
            @unlink($tmp);
            throw new InvalidArgumentException('Failed to persist diagnostic snapshot.');
        }

        $this->pruneDevice($deviceId);

        return $record;
    }

    /** Best-effort redaction of common network device secret patterns before saving snapshots. */
    public static function redactSecrets(string $text): string
    {
        $norm = str_replace("\r\n", "\n", $text);
        $joined = (string) preg_replace('/\\\\\n[ \t]*/', '', $norm);
        $lines = explode("\n", $joined);
        $lineCount = str_ends_with($joined, "\n") ? count($lines) - 1 : count($lines);
        $state = [
            'inRouterOsSnmpCommunity' => false,
            'inRouterOsSnmpPrint' => false,
            'routerOsSnmpNameCol' => 0,
            'routerOsSnmpColCount' => 0,
            'inCiscoAaaServerBlock' => false,
        ];
        for ($i = 0; $i < $lineCount; $i++) {
            $lines[$i] = self::evaluateLineTwoForms($lines[$i], $state);
        }

        return implode("\n", $lines);
    }

    /**
     * Evaluate one logical line in both its rendered form (which updates `$state`)
     * and its v0.30.1 form (which runs on a copy of the pre-line state).
     *
     * @param array{
     *     inRouterOsSnmpCommunity: bool,
     *     inRouterOsSnmpPrint: bool,
     *     routerOsSnmpNameCol: int,
     *     routerOsSnmpColCount: int,
     *     inCiscoAaaServerBlock: bool,
     * } $state
     */
    private static function evaluateLineTwoForms(string $rawLine, array &$state): string
    {
        $preStateCopy = $state;
        $rawPlain = self::stripAnsiRaw($rawLine);
        $renderedPlain = self::renderTerminalLine($rawLine);

        $redactedRendered = self::redactPlainLines($renderedPlain, $state);
        $renderedHadSecret = $redactedRendered !== $renderedPlain;

        if ($rawPlain === $renderedPlain) {
            return $redactedRendered;
        }

        $redactedRaw = self::redactPlainLines($rawPlain, $preStateCopy);
        $rawHadSecret = $redactedRaw !== $rawPlain;

        if (! $renderedHadSecret) {
            return $rawHadSecret ? $redactedRaw : $rawPlain;
        }
        if (! $rawHadSecret) {
            return $redactedRendered;
        }
        // Re-check redactedRaw starting from pre-line state to catch any backspace-hidden secret.
        $recheckState = $preStateCopy;
        $recheckRendered = self::renderTerminalText($redactedRaw);
        $recheckRedacted = self::redactPlainLines($recheckRendered, $recheckState);

        return $recheckRedacted === $recheckRendered ? $redactedRaw : $recheckRedacted;
    }

    /**
     * Apply secret-redaction rules and multi-line vendor state tracking to plain `\n`-delimited lines.
     *
     * @param array{
     *     inRouterOsSnmpCommunity: bool,
     *     inRouterOsSnmpPrint: bool,
     *     routerOsSnmpNameCol: int,
     *     routerOsSnmpColCount: int,
     *     inCiscoAaaServerBlock: bool,
     * } $state
     */
    private static function redactPlainLines(string $plainText, array &$state): string
    {
        $patterns = [
            // Cisco / IOS / NX-OS / IOS-XR / Arista
            '/(\bsnmp-server\s+community\s+)(\S+)/i' => '$1[REDACTED]',
            '/(\bsnmp-server\s+host\s+(?:vrf\s+\S+\s+)?\S+(?:\s+(?:vrf\s+\S+|traps|informs|version\s+(?:1|2c)|encrypted|clear))*\s+)(?!(?:vrf|traps|informs|version|encrypted|clear)(?:\s|$))(")([^"\n]*)(")/i' => '$1$2[REDACTED]$4',
            '/(\bsnmp-server\s+host\s+(?:vrf\s+\S+\s+)?\S+(?:\s+(?:vrf\s+\S+|traps|informs|version\s+(?:1|2c)|encrypted|clear))*\s+)(?!(?:vrf|traps|informs|version|encrypted|clear)(?:\s|$))([^\s"\n]+)/i' => '$1[REDACTED]',
            '/(\bneighbor\s+\S+\s+password\s+(?:\d+\s+)?)(")([^"\n]*)(")/i' => '$1$2[REDACTED]$4',
            '/(\bneighbor\s+\S+\s+password\s+(?:\d+\s+)?)([^\s"\n]+)/i' => '$1[REDACTED]',
            '/(\b(?:enable|line|tacacs-server|radius-server|ntp|crypto\s+isakmp|aaa)\b[^\n]*?\b(?:secret|password|key|pre-shared-key|shared-secret)\s+(?:\d+\s+)?)(\S+)/i' => '$1[REDACTED]',
            '/(\busername\s+\S+[^\n]*?\b(?:secret|password)\s+(?:\d+\s+)?)(\S+)/i' => '$1[REDACTED]',
            // Junos (set snmp community ..., set system root-authentication encrypted-password "...", set ... secret/password)
            '/(\bset\s+snmp\s+community\s+)(")([^"\n]*)(")/i' => '$1$2[REDACTED]$4',
            '/(\bset\s+snmp\s+community\s+)([^\s"\n]+)/i' => '$1[REDACTED]',
            '/(\bset\s+[^\n]*?\b(?:encrypted-password|plain-text-password|authentication-key|pre-shared-key|psksecret|password|secret)\s+(?:ENC\s+)?)(")([^"\n]*)(")/i' => '$1$2[REDACTED]$4',
            '/(\bset\s+[^\n]*?\b(?:encrypted-password|plain-text-password|authentication-key|pre-shared-key|psksecret|password|secret)\s+(?:ENC\s+)?)([^\s"\n]+)/i' => '$1[REDACTED]',
            // RouterOS (/ppp secret, /interface wireguard, /snmp community and v7 /snmp/community)
            '/(\b(?:password|secret|private-key|preshared-key|authentication-password|encryption-password)\s*=\s*)(")([^"\n]*)(")/i' => '$1$2[REDACTED]$4',
            '/(\b(?:password|secret|private-key|preshared-key|authentication-password|encryption-password)\s*=\s*)([^\s"\n]+)/i' => '$1[REDACTED]',
            '/(\/snmp(?:\/|\s+)community(?:\/|\s+)(?:add|set)\b[^\n]*?\bname=)(")([^"\n]*)(")/i' => '$1$2[REDACTED]$4',
            '/(\/snmp(?:\/|\s+)community(?:\/|\s+)(?:add|set)\b[^\n]*?\bname=)([^\s"\n]+)/i' => '$1[REDACTED]',
            // Alcatel-Lucent OmniSwitch (snmp community map / snmp community-map, quoted & unquoted, user <name> password <pw>)
            '/(\bsnmp\s+community[\s-]+map\s+)(")([^"\n]*)(")/i' => '$1$2[REDACTED]$4',
            '/(\bsnmp\s+community[\s-]+map\s+)([^\s"\n]+)/i' => '$1[REDACTED]',
            '/(\buser\s+\S+\s+password\s+)(")([^"\n]*)(")/i' => '$1$2[REDACTED]$4',
            '/(\buser\s+\S+\s+password\s+)([^\s"\n]+)/i' => '$1[REDACTED]',
            // Huawei / H3C / Comware (snmp-agent community read|write [cipher|simple] <secret>)
            '/(\bsnmp-agent\s+community\s+(?:read|write)\s+(?:(?:cipher|simple)\s+)?)(\S+)/i' => '$1[REDACTED]',
            // Generic key/secret/token pairs (quoted with spaces before unquoted)
            '/(\b(?:pre-shared-key|shared-secret|wpa-psk|passphrase)\s*[:= ]\s*(?:0|7|ascii|hex)?\s*)(")([^"\n]*)(")/i' => '$1$2[REDACTED]$4',
            '/(\b(?:pre-shared-key|shared-secret|wpa-psk|passphrase)\s*[:= ]\s*(?:0|7|ascii|hex)?\s*)([^\s"\n]+)/i' => '$1[REDACTED]',
            '/(Authorization:\s*Bearer\s+)(\S+)/i' => '$1[REDACTED]',
        ];

        $lines = explode("\n", $plainText);
        $lineCount = str_ends_with($plainText, "\n") ? count($lines) - 1 : count($lines);
        for ($idx = 0; $idx < $lineCount; $idx++) {
            $line = $lines[$idx];
            $trimmed = trim($line);

            // Multi-line Cisco `tacacs server <name>` / `radius server <name>` block context.
            $ciscoAaaPrompt = null;
            if (preg_match('/^([A-Za-z0-9_.:()-]+\(config[^)]*(?:tacacs|radius)[^)]*\)[#>])\s*(.*)$/i', $trimmed, $cap) === 1) {
                $ciscoAaaPrompt = $cap;
            }
            if (preg_match('/^(?:tacacs|radius)\s+server\s+\S+/i', $line) === 1
                || preg_match('/^[A-Za-z0-9_.:()-]+(?:\([^)]*\))?[#>]\s*(?:tacacs|radius)\s+server\s+\S+/i', $trimmed) === 1) {
                $state['inCiscoAaaServerBlock'] = true;
            } elseif ($ciscoAaaPrompt !== null) {
                $subCmd = trim($ciscoAaaPrompt[2]);
                if (preg_match('/^(?:exit|end)\b/i', $subCmd) === 1) {
                    $state['inCiscoAaaServerBlock'] = false;
                } else {
                    $state['inCiscoAaaServerBlock'] = true;
                    if (preg_match('/^key\s+/i', $subCmd) === 1) {
                        $line = (string) preg_replace('/^(\s*[A-Za-z0-9_.:()-]+\(config[^)]*(?:tacacs|radius)[^)]*\)[#>]\s*key\s+(?:[067]\s+)?)(")([^"\n]*)(")/i', '$1$2[REDACTED]$4', $line);
                        $line = (string) preg_replace('/^(\s*[A-Za-z0-9_.:()-]+\(config[^)]*(?:tacacs|radius)[^)]*\)[#>]\s*key\s+(?:[067]\s+)?)([^\s"\n]+)/i', '$1[REDACTED]', $line);
                    }
                }
            } elseif ($state['inCiscoAaaServerBlock']) {
                if (preg_match('/^[ \t]+\S/', $line) === 1) {
                    if (preg_match('/^[ \t]+key\s+/i', $line) === 1) {
                        $line = (string) preg_replace('/^([ \t]+key\s+(?:[067]\s+)?)(")([^"\n]*)(")/i', '$1$2[REDACTED]$4', $line);
                        $line = (string) preg_replace('/^([ \t]+key\s+(?:[067]\s+)?)([^\s"\n]+)/i', '$1[REDACTED]', $line);
                    }
                } elseif (preg_match('/^--More--(?:\s|$)/i', $trimmed) === 1) {
                    // Stay inside block across standalone pager lines.
                } else {
                    $state['inCiscoAaaServerBlock'] = false;
                }
            }

            // RouterOS prompt, `/snmp/community` section, and `/snmp/community/print` table/terse context.
            if (preg_match('/^\[[^\]]+\]\s*(.*?)\s*>(.*)$/', $trimmed, $pm) === 1) {
                $state['inRouterOsSnmpPrint'] = false;
                $state['routerOsSnmpNameCol'] = 0;
                $state['routerOsSnmpColCount'] = 0;
                $promptPath = trim($pm[1]);
                $afterPrompt = trim($pm[2]);
                $rosAction = self::parseRouterOsSnmpAction($promptPath, $afterPrompt);
                if ($rosAction === 'print') {
                    $state['inRouterOsSnmpPrint'] = true;
                    $state['inRouterOsSnmpCommunity'] = false;
                } elseif ($rosAction === 'modify') {
                    $state['inRouterOsSnmpCommunity'] = self::parseRouterOsSnmpAction($promptPath, '') === 'enter';
                    $bracketEnd = strpos($line, ']');
                    $gtIdx = strpos($line, '>', $bracketEnd !== false ? $bracketEnd : 0);
                    if ($gtIdx !== false) {
                        $prefix = substr($line, 0, $gtIdx + 1);
                        $rest = substr($line, $gtIdx + 1);
                        $rest = (string) preg_replace('/(\bname=)(")([^"\n]*)(")/i', '$1$2[REDACTED]$4', $rest);
                        $rest = (string) preg_replace('/(\bname=)([^\s"\n]+)/i', '$1[REDACTED]', $rest);
                        $line = $prefix.$rest;
                    }
                } elseif ($rosAction === 'enter') {
                    $state['inRouterOsSnmpCommunity'] = true;
                } else {
                    $state['inRouterOsSnmpCommunity'] = false;
                }
            } elseif (str_starts_with($trimmed, '/')) {
                $state['inRouterOsSnmpPrint'] = false;
                $state['routerOsSnmpNameCol'] = 0;
                $state['routerOsSnmpColCount'] = 0;
                $rosAction = self::parseRouterOsSnmpAction('', $trimmed);
                if ($rosAction === 'print') {
                    $state['inRouterOsSnmpPrint'] = true;
                    $state['inRouterOsSnmpCommunity'] = false;
                } elseif ($rosAction === 'enter') {
                    $state['inRouterOsSnmpCommunity'] = true;
                } elseif ($rosAction === 'modify') {
                    $state['inRouterOsSnmpCommunity'] = false;
                    $line = (string) preg_replace('/(\bname=)(")([^"\n]*)(")/i', '$1$2[REDACTED]$4', $line);
                    $line = (string) preg_replace('/(\bname=)([^\s"\n]+)/i', '$1[REDACTED]', $line);
                } else {
                    $state['inRouterOsSnmpCommunity'] = false;
                }
            } elseif ($state['inRouterOsSnmpPrint']) {
                if (preg_match('/^Columns:\s*(.+)$/i', $trimmed, $cm) === 1) {
                    $cols = array_values(array_filter(array_map(static fn (string $s): string => strtoupper(trim($s)), explode(',', $cm[1]))));
                    $nameIdx = array_search('NAME', $cols, true);
                    if ($nameIdx !== false) {
                        $state['routerOsSnmpNameCol'] = (int) $nameIdx;
                        $state['routerOsSnmpColCount'] = count($cols);
                    }
                } elseif (preg_match('/^Flags:\s/i', $trimmed) === 1 || preg_match('/^--More--(?:\s|$)/i', $trimmed) === 1) {
                    // Stay inside RouterOS print output.
                } elseif (preg_match('/^#\s+(.+)$/', $trimmed, $hm) === 1) {
                    $cols = array_values(array_filter(array_map('strtoupper', preg_split('/\s+/', trim($hm[1])) ?: [])));
                    $nameIdx = array_search('NAME', $cols, true);
                    if ($nameIdx !== false) {
                        $state['routerOsSnmpNameCol'] = (int) $nameIdx;
                        $state['routerOsSnmpColCount'] = count($cols);
                    }
                } elseif (preg_match('/^\s*\d+(?:\s+|$)/', $line) === 1) {
                    if (preg_match('/\bname=/i', $line) === 1) {
                        $line = (string) preg_replace('/(\bname=)(")([^"\n]*)(")/i', '$1$2[REDACTED]$4', $line);
                        $line = (string) preg_replace('/(\bname=)([^\s"\n]+)/i', '$1[REDACTED]', $line);
                    } else {
                        $line = self::redactRouterOsTableColumn($line, $state['routerOsSnmpNameCol'], $state['routerOsSnmpColCount']);
                    }
                } elseif (preg_match('/^[ \t]+\S/', $line) === 1 && preg_match('/\bname=/i', $line) === 1) {
                    $line = (string) preg_replace('/(\bname=)(")([^"\n]*)(")/i', '$1$2[REDACTED]$4', $line);
                    $line = (string) preg_replace('/(\bname=)([^\s"\n]+)/i', '$1[REDACTED]', $line);
                } elseif ($trimmed !== '') {
                    $state['inRouterOsSnmpPrint'] = false;
                    $state['routerOsSnmpNameCol'] = 0;
                    $state['routerOsSnmpColCount'] = 0;
                }
            } elseif ($state['inRouterOsSnmpCommunity'] && preg_match('/^(?:add|set)\b/i', $trimmed) === 1) {
                $line = (string) preg_replace('/(\bname=)(")([^"\n]*)(")/i', '$1$2[REDACTED]$4', $line);
                $line = (string) preg_replace('/(\bname=)([^\s"\n]+)/i', '$1[REDACTED]', $line);
            }

            // Cisco / NX-OS SNMPv3 `snmp-server user ... auth <alg> <secret> priv [<alg>] <secret>`
            if (preg_match('/\bsnmp-server\s+user\b/i', $line) === 1) {
                $line = (string) preg_replace('/(\bauth\s+(?:md5|sha(?:-?2\s+(?:224|256|384|512)|-?(?:224|256|384|512))?)\s+(?:encrypted\s+)?)(")([^"\n]*)(")/i', '$1$2[REDACTED]$4', $line);
                $line = (string) preg_replace('/(\bauth\s+(?:md5|sha(?:-?2\s+(?:224|256|384|512)|-?(?:224|256|384|512))?)\s+(?:encrypted\s+)?)([^\s"\n]+)/i', '$1[REDACTED]', $line);
                $line = (string) preg_replace('/(\bpriv\s+(?:(?:3?des|aes(?:\s+(?:128|192|256)|-?(?:128|192|256))?)\s+)?(?:encrypted\s+)?)(")([^"\n]*)(")/i', '$1$2[REDACTED]$4', $line);
                $line = (string) preg_replace('/(\bpriv\s+(?:(?:3?des|aes(?:\s+(?:128|192|256)|-?(?:128|192|256))?)\s+)?(?:encrypted\s+)?)([^\s"\n]+)/i', '$1[REDACTED]', $line);
            }

            foreach ($patterns as $re => $rep) {
                $line = (string) preg_replace($re, $rep, $line);
            }
            $lines[$idx] = $line;
        }

        return implode("\n", $lines);
    }

    /** v0.30.1 form: remove ANSI escape sequences and convert single `\r` to `\n` without dropping erased text. */
    private static function stripAnsiRaw(string $text): string
    {
        $stripped = (string) preg_replace('/(?:\x1b\[[0-?]*[ -\/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\\\)|\x1b[@-Z\\\\-_])/', '', $text);

        return str_replace("\r", "\n", str_replace("\r\n", "\n", $stripped));
    }

    /**
     * Render ANSI escape codes, carriage returns (\r), backspaces (\b), and erase-line
     * sequences (\x1b[K / \x1b[2K) with bounded cursor movement into plain lines.
     */
    public static function renderTerminalText(string $text): string
    {
        $norm = str_replace("\r\n", "\n", $text);
        if (! str_contains($norm, "\x1b") && ! str_contains($norm, "\r") && ! str_contains($norm, "\x08")) {
            return $norm;
        }
        $lines = explode("\n", $norm);
        foreach ($lines as $idx => $line) {
            $lines[$idx] = self::renderTerminalLine($line);
        }

        return implode("\n", $lines);
    }

    private static function parseCsiCount(string $param, int $max = self::MAX_TERMINAL_COL): int
    {
        if ($param === '' || preg_match('/^(\d+)/', $param, $m) !== 1) {
            return 1;
        }
        $digits = ltrim($m[1], '0');
        if ($digits === '') {
            return 1;
        }
        if (strlen($digits) > 9) {
            return $max;
        }

        return min((int) $digits, $max);
    }

    private static function renderTerminalLine(string $line): string
    {
        if (! str_contains($line, "\x1b") && ! str_contains($line, "\r") && ! str_contains($line, "\x08")) {
            return $line;
        }
        $pattern = '/\x1b\[([0-?]*)([ -\/]*)([@-~])|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\\\)|\x1b[@-Z\\\\-_]|[\r\x08]|[^\x1b\r\x08]+/';
        $matches = [];
        $count = preg_match_all($pattern, $line, $matches, PREG_SET_ORDER);
        if ($count === false || $count === 0) {
            return $line;
        }
        $chars = [];
        $cursor = 0;
        foreach ($matches as $m) {
            $tok = $m[0];
            if ($tok === "\r") {
                $cursor = 0;
            } elseif ($tok === "\x08") {
                if ($cursor > 0) {
                    $cursor--;
                }
            } elseif (str_starts_with($tok, "\x1b")) {
                $finalCh = $m[3] ?? '';
                $inter = $m[2] ?? '';
                if ($finalCh !== '' && $inter === '') {
                    $param = $m[1] ?? '';
                    if ($finalCh === 'K') {
                        if ($param === '' || $param === '0') {
                            if ($cursor < count($chars)) {
                                array_splice($chars, $cursor);
                            }
                        } elseif ($param === '2') {
                            $chars = [];
                        } elseif ($param === '1') {
                            $limit = min($cursor + 1, count($chars));
                            for ($k = 0; $k < $limit; $k++) {
                                $chars[$k] = ' ';
                            }
                        }
                    } elseif ($finalCh === 'G') {
                        $cursor = min(self::MAX_TERMINAL_COL, max(0, self::parseCsiCount($param, self::MAX_TERMINAL_COL + 1) - 1));
                    } elseif ($finalCh === 'D') {
                        $cursor = max(0, $cursor - self::parseCsiCount($param, max($cursor, self::MAX_TERMINAL_COL)));
                    } elseif ($finalCh === 'C') {
                        $cursor = min(self::MAX_TERMINAL_COL, $cursor + self::parseCsiCount($param, self::MAX_TERMINAL_COL));
                    }
                }
            } else {
                if ($cursor > count($chars)) {
                    $padTarget = min($cursor, self::MAX_TERMINAL_COL);
                    while (count($chars) < $padTarget) {
                        $chars[] = ' ';
                    }
                    $cursor = count($chars);
                }
                if (preg_match('/[\x80-\xff]/', $tok) === 1) {
                    $parts = @preg_split('//u', $tok, -1, PREG_SPLIT_NO_EMPTY);
                    if (! is_array($parts)) {
                        $parts = str_split($tok);
                    }
                    foreach ($parts as $ch) {
                        $chars[$cursor] = $ch;
                        $cursor++;
                    }
                } else {
                    $len = strlen($tok);
                    for ($i = 0; $i < $len; $i++) {
                        $chars[$cursor] = $tok[$i];
                        $cursor++;
                    }
                }
            }
        }
        while (count($chars) > $cursor && $chars[count($chars) - 1] === ' ') {
            array_pop($chars);
        }

        return implode('', $chars);
    }

    private static function isRouterOsAbbrev(string $word, string $full, int $minLen = 1): bool
    {
        $w = strtolower($word);

        return strlen($w) >= $minLen && strlen($w) <= strlen($full) && str_starts_with($full, $w);
    }

    /**
     * Resolve a RouterOS prompt path + typed command into an SNMP community action:
     * 'print', 'modify' (add/set), 'enter' (/snmp/community section), or null.
     */
    private static function parseRouterOsSnmpAction(string $promptPath, string $typedCmd): ?string
    {
        $promptSegs = array_values(array_filter(preg_split('/[\s\/]+/', $promptPath) ?: [], static fn (string $s): bool => $s !== ''));
        $cmd = trim($typedCmd);
        $isAbsolute = str_starts_with($cmd, '/');
        $segments = $isAbsolute ? [] : $promptSegs;
        $hasExtraTokens = false;

        if ($cmd !== '') {
            $tokens = preg_split('/\s+/', $cmd) ?: [];
            foreach ($tokens as $tok) {
                if (preg_match('/^\/?(?:[a-z][a-z0-9-]*|\.\.)(?:\/(?:[a-z][a-z0-9-]*|\.\.))*\/?$/i', $tok) !== 1) {
                    $hasExtraTokens = true;
                    break;
                }
                foreach (explode('/', $tok) as $part) {
                    if ($part === '') {
                        continue;
                    }
                    if ($part === '..') {
                        array_pop($segments);
                    } else {
                        $segments[] = $part;
                    }
                }
            }
        }

        if (count($segments) < 2) {
            return null;
        }
        if (! self::isRouterOsAbbrev($segments[0], 'snmp', 2) || ! self::isRouterOsAbbrev($segments[1], 'community', 1)) {
            return null;
        }
        if (count($segments) === 2) {
            return $hasExtraTokens ? null : 'enter';
        }
        $action = $segments[2];
        if (self::isRouterOsAbbrev($action, 'print', 1)) {
            return 'print';
        }
        if (self::isRouterOsAbbrev($action, 'add', 1) || self::isRouterOsAbbrev($action, 'set', 1)) {
            return 'modify';
        }

        return null;
    }

    private static function redactRouterOsTableColumn(string $line, int $nameColIdx, int $colCount): string
    {
        if (preg_match('/^(\s*\d+\s+)/', $line, $pm) !== 1) {
            return $line;
        }
        $offset = strlen($pm[1]);
        $rest = substr($line, $offset);
        if (preg_match_all('/"[^"\n]*"|\S+/', $rest, $matches, PREG_OFFSET_CAPTURE) <= 0) {
            return $line;
        }
        $tokens = $matches[0];
        $dataStart = 0;
        if (count($tokens) > 1) {
            $first = $tokens[0][0];
            if (
                ($colCount > 0 && count($tokens) > $colCount && preg_match('/^[*A-Z]{1,4}$/', $first) === 1)
                || preg_match('/^\*+$/', $first) === 1
                || ($colCount === 0 && str_contains($first, '*') && preg_match('/^[*A-Z]{1,4}$/', $first) === 1)
            ) {
                $dataStart = 1;
            }
        }
        $targetIdx = $dataStart + $nameColIdx;
        if (! isset($tokens[$targetIdx])) {
            return $line;
        }
        $val = $tokens[$targetIdx][0];
        $start = $offset + $tokens[$targetIdx][1];
        $len = strlen($val);
        $replacement = (str_starts_with($val, '"') && str_ends_with($val, '"')) ? '"[REDACTED]"' : '[REDACTED]';

        return substr($line, 0, $start).$replacement.substr($line, $start + $len);
    }

    /**
     * List snapshots for a device (newest first).
     * Private to author + admins unless WEBSSH_SHARED_SNAPSHOTS=true.
     *
     * @return list<array<string, mixed>>
     */
    public function listForDevice(int $deviceId, ?object $viewer = null): array
    {
        if ($deviceId <= 0 || ! is_dir($this->dir)) {
            return [];
        }
        $shared = function_exists('config') ? (bool) config('webssh.shared_snapshots', false) : false;
        $viewerIsAdmin = $viewer !== null && AccessGuard::isAdmin($viewer);
        $viewerUid = $viewer !== null ? (int) ($viewer->user_id ?? $viewer->id ?? -1) : -1;
        $rows = [];
        foreach (glob($this->dir.'/*.json') ?: [] as $file) {
            $raw = @file_get_contents($file);
            if ($raw === false) {
                continue;
            }
            $data = json_decode($raw, true);
            if (! is_array($data) || (int) ($data['device_id'] ?? 0) !== $deviceId) {
                continue;
            }
            if ($viewer !== null && ! $shared && ! $viewerIsAdmin && (int) ($data['uid'] ?? -2) !== $viewerUid) {
                continue;
            }
            $rows[] = $data;
        }
        usort($rows, static fn (array $a, array $b): int => ((int) ($b['created_ts'] ?? 0)) <=> ((int) ($a['created_ts'] ?? 0)));

        return $rows;
    }

    /** @return array<string, mixed>|null */
    public function find(string $id): ?array
    {
        if (! preg_match('/\A[a-f0-9]{16}\z/', $id)) {
            return null;
        }
        $path = $this->filePath($id);
        if (! is_file($path)) {
            return null;
        }
        $raw = @file_get_contents($path);
        if ($raw === false) {
            return null;
        }
        $data = json_decode($raw, true);

        return is_array($data) ? $data : null;
    }

    public function delete(string $id): bool
    {
        if (! preg_match('/\A[a-f0-9]{16}\z/', $id)) {
            return false;
        }
        $path = $this->filePath($id);
        if (! is_file($path)) {
            return false;
        }

        return @unlink($path);
    }

    private function pruneDevice(int $deviceId): void
    {
        $all = $this->listForDevice($deviceId);
        if (count($all) <= self::MAX_PER_DEVICE) {
            return;
        }
        foreach (array_slice($all, self::MAX_PER_DEVICE) as $old) {
            if (! empty($old['id']) && is_string($old['id'])) {
                $this->delete($old['id']);
            }
        }
    }

    private function ensureDir(): void
    {
        if (! is_dir($this->dir)) {
            @mkdir($this->dir, 0750, true);
        }
    }

    private function filePath(string $id): string
    {
        return $this->dir.'/'.$id.'.json';
    }
}
