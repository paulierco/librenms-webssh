<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

/**
 * UTF-8-safe byte-length truncation helpers.
 * Scrubs invalid byte sequences and never splits multi-byte characters.
 */
final class TextLimit
{
    /** Keep at most $max bytes from the start of $text without splitting a UTF-8 character. */
    public static function bytes(string $text, int $max): string
    {
        if ($max <= 0 || $text === '') {
            return '';
        }
        $clean = self::scrub($text);
        if (strlen($clean) <= $max) {
            return $clean;
        }
        if (function_exists('mb_strcut')) {
            return mb_strcut($clean, 0, $max, 'UTF-8');
        }

        // Fallback if mbstring is unavailable: walk back past UTF-8 continuation bytes.
        $cut = substr($clean, 0, $max);
        while ($cut !== '' && (ord($cut[strlen($cut) - 1]) & 0xC0) === 0x80) {
            $cut = substr($cut, 0, -1);
        }
        if ($cut !== '' && (ord($cut[strlen($cut) - 1]) & 0xC0) === 0xC0) {
            $cut = substr($cut, 0, -1);
        }

        return $cut;
    }

    /** Keep at most $max bytes from the end of $text without splitting a UTF-8 character. */
    public static function tailBytes(string $text, int $max): string
    {
        if ($max <= 0 || $text === '') {
            return '';
        }
        $clean = self::scrub($text);
        $len = strlen($clean);
        if ($len <= $max) {
            return $clean;
        }
        $start = $len - $max;
        // Advance past any UTF-8 continuation bytes (0x80..0xBF) so we start on a character boundary.
        while ($start < $len && (ord($clean[$start]) & 0xC0) === 0x80) {
            $start++;
        }

        return substr($clean, $start);
    }

    private static function scrub(string $text): string
    {
        if (function_exists('mb_scrub')) {
            return mb_scrub($text, 'UTF-8');
        }

        return (string) iconv('UTF-8', 'UTF-8//IGNORE', $text);
    }
}
