<?php

declare(strict_types=1);

namespace LibreNMS\Plugins\WebSsh\Services;

use Illuminate\Support\Facades\Log;
use Throwable;

/**
 * Reads append-only JSONL audit records (including rotated .1 and .gz logs)
 * and sanitized session transcripts written by librenms-webssh-proxy.
 *
 * Streams files line-by-line (reverse-chunked for plain files, streaming for .gz)
 * so memory stays bounded even on large logs, and always combines database + file
 * sources with one unified (UTC timestamp, dedupKey) cursor when the DB table exists.
 */
final class AuditLogReader
{
    public const MAX_FILE_READ_BYTES = 16 * 1024 * 1024;
    public const MAX_FILE_RECORDS = 50000;

    /** Supported event filter categories for audit views and exports. */
    public const EVENT_FILTERS = ['sessions', 'session_start', 'bulk_exec', 'sftp', 'collab', 'hostkey', 'policy', 'commands', 'approvals', 'watch', 'all'];

    public function __construct(private readonly ?string $auditDir = null) {}

    /**
     * Return newest-first audit records, optionally filtered by device_id, viewer permissions, and event type.
     *
     * @return list<array<string,mixed>>
     */
    public function recent(?int $deviceId = null, int $limit = 50, ?object $viewer = null, ?string $eventFilter = null): array
    {
        $res = $this->queryFiltered([
            'device_id' => $deviceId,
            'limit' => $limit,
            'event' => $eventFilter ?? 'sessions',
        ], $viewer);

        return $res['rows'];
    }

    /**
     * Search, filter, and paginate audit records across DB (when migrated) AND current/rotated log files.
     *
     * @param array<string, mixed> $filters
     * @return array{rows:list<array<string,mixed>>,has_older:bool,has_newer:bool,next_cursor:?string,prev_cursor:?string,truncated:bool,source:string,warnings:list<string>}
     */
    public function queryFiltered(array $filters = [], ?object $viewer = null): array
    {
        $limit = max(1, min(500, (int) ($filters['limit'] ?? 50)));
        $mode = strtolower(trim((string) ($filters['event'] ?? 'sessions')));
        if (! in_array($mode, self::EVENT_FILTERS, true)) {
            $mode = 'sessions';
        }
        $filters['event'] = $mode;
        $filters['limit'] = $limit;

        $direction = ($filters['dir'] ?? 'older') === 'newer' ? 'newer' : 'older';
        $isNewer = $direction === 'newer';
        $cursor = AuditDbStore::decodeCursor(isset($filters['cursor']) ? (string) $filters['cursor'] : null);
        $needed = $limit + 1;
        $warnings = [];
        $truncated = false;
        $useDb = ($this->auditDir === null && AuditDbStore::isAvailable());

        $combined = []; // dedupKey => ['ts'=>int, 'key'=>string, 'entry'=>array]
        $fileOk = false;
        $dbOk = false;
        $fileHasMore = false;
        $dbHasMore = false;

        // 1. Stream matching candidates from current & rotated JSONL/.gz files (bounded memory).
        try {
            $fileRes = $this->collectFileCandidates($filters, $viewer, $cursor, $direction, $needed);
            $fileOk = true;
            $truncated = $fileRes['truncated'];
            $fileHasMore = $fileRes['has_more'];
            foreach ($fileRes['items'] as $item) {
                $combined[$item['key']] = $item;
            }
        } catch (Throwable $e) {
            self::logSourceError('file', $e);
            $warnings[] = 'Audit log files could not be read; showing database records only.';
        }

        // 2. Always combine with database rows when webssh_audit_events exists.
        if ($useDb) {
            try {
                // First pull $needed rows from DB without excluding file keys so sorting is exact.
                $dbRes = AuditDbStore::fetchCandidates($filters, $viewer, $cursor, $direction, $needed);
                $dbOk = true;
                $dbHasMore = $dbRes['has_more'];
                foreach ($dbRes['items'] as $item) {
                    if (! isset($combined[$item['key']])) {
                        $combined[$item['key']] = $item;
                    }
                }
                // If duplicates kept the combined count below $needed and DB might have more rows,
                // keep pulling DB rows excluding already-collected keys so pages are never shortened!
                if (count($combined) < $needed && ($dbRes['has_more'] || count($dbRes['items']) >= $needed)) {
                    $exclude = array_fill_keys(array_keys($combined), true);
                    $extraDb = AuditDbStore::fetchCandidates($filters, $viewer, $cursor, $direction, $needed - count($combined), $exclude);
                    $dbHasMore = $dbHasMore || $extraDb['has_more'];
                    foreach ($extraDb['items'] as $item) {
                        if (! isset($combined[$item['key']])) {
                            $combined[$item['key']] = $item;
                        }
                    }
                }
                // Same safeguard if files had more unique rows behind duplicates.
                if ($fileOk && count($combined) < $needed && $fileHasMore) {
                    $exclude = array_fill_keys(array_keys($combined), true);
                    $extraFiles = $this->collectFileCandidates($filters, $viewer, $cursor, $direction, $needed - count($combined), $exclude);
                    $truncated = $truncated || $extraFiles['truncated'];
                    $fileHasMore = $extraFiles['has_more'];
                    foreach ($extraFiles['items'] as $item) {
                        if (! isset($combined[$item['key']])) {
                            $combined[$item['key']] = $item;
                        }
                    }
                }
            } catch (Throwable $e) {
                self::logSourceError('database', $e);
                $warnings[] = 'Audit database query failed; showing log file records only.';
            }
        }

        $items = array_values($combined);
        usort($items, $isNewer
            ? static fn (array $a, array $b): int => ($a['ts'] <=> $b['ts']) ?: strcmp($a['key'], $b['key'])
            : static fn (array $a, array $b): int => ($b['ts'] <=> $a['ts']) ?: strcmp($b['key'], $a['key']));

        $hasMore = count($items) > $limit || ($dbHasMore && count($items) >= $limit) || ($fileHasMore && count($items) >= $limit);
        if (count($items) > $limit) {
            $items = array_slice($items, 0, $limit);
        }
        if ($isNewer) {
            $items = array_reverse($items);
        }

        $first = $items[0] ?? null;
        $last = $items[count($items) - 1] ?? null;
        $source = ($dbOk && $fileOk) ? 'combined' : ($dbOk ? 'db' : 'files');

        return [
            'rows' => array_map(static fn (array $x): array => $x['entry'], $items),
            'has_older' => $isNewer ? true : $hasMore,
            'has_newer' => $isNewer ? $hasMore : ($cursor !== null),
            'prev_cursor' => $first !== null ? AuditDbStore::encodeCursor($first['ts'], $first['key']) : null,
            'next_cursor' => $last !== null ? AuditDbStore::encodeCursor($last['ts'], $last['key']) : null,
            'truncated' => $truncated,
            'source' => $source,
            'warnings' => $warnings,
        ];
    }

    /**
     * Stream matching rows for CSV export (up to $maxRows) in exact (ts DESC, key DESC) order
     * matching queryFiltered() across database, plain logs, and .gz logs — even when sessions
     * overlap or database rows span a DST fall-back hour.
     *
     * Uses tmpfile() handles for .gz decompression so PHP always deletes temporary files even
     * if the client disconnects early or max_execution_time fires.
     *
     * @param array<string, mixed> $filters
     * @param callable(array<string,mixed>):void $onRow
     * @return array{count:int,truncated:bool,warnings:list<string>}
     */
    public function streamFiltered(array $filters, ?object $viewer, callable $onRow, int $maxRows = 50000): array
    {
        $mode = strtolower(trim((string) ($filters['event'] ?? 'sessions')));
        if (! in_array($mode, self::EVENT_FILTERS, true)) {
            $mode = 'sessions';
        }
        $filters['event'] = $mode;

        $count = 0;
        $truncated = false;
        $warnings = [];
        $seenHashes = []; // compact 16-byte binary hash => true
        $index = []; // sortKey (8-byte BE ts + dedupKey) => packed (uint16 srcIdx, uint64 pos, uint32 len)
        $handles = []; // srcIdx (1..N) => open stream resource (closed in finally; tmpfile() auto-unlinks always)
        $dbSrcIdx = 0;

        $addIndexEntry = static function (int $ts, string $key, int $srcIdx, int $pos, int $len) use (&$index, &$seenHashes): void {
            $bin = substr(hash('sha256', $key, true), 0, 16);
            if (isset($seenHashes[$bin])) {
                return;
            }
            $seenHashes[$bin] = true;
            $sortKey = pack('J', max(0, $ts + 1000000000000)).$key;
            $index[$sortKey] = pack('nJN', $srcIdx, $pos, $len);
        };

        $useDb = ($this->auditDir === null && AuditDbStore::isAvailable());
        try {
            if ($useDb) {
                try {
                    $dbTruncated = false;
                    foreach (AuditDbStore::iterateFilteredIndex($filters, $viewer, $maxRows, $dbTruncated) as $row) {
                        $addIndexEntry($row['ts'], $row['key'], $dbSrcIdx, $row['id'], 0);
                        if (count($index) > $maxRows + 5000) {
                            krsort($index, SORT_STRING);
                            $index = array_slice($index, 0, $maxRows, true);
                            $truncated = true;
                        }
                    }
                    if ($dbTruncated) {
                        $truncated = true;
                    }
                } catch (Throwable $e) {
                    self::logSourceError('database', $e);
                    $warnings[] = 'Audit database query failed; exported log file records only.';
                }
            }

            $files = [];
            try {
                $files = $this->listAuditFiles();
            } catch (Throwable $e) {
                self::logSourceError('file', $e);
                $warnings[] = 'Audit log files could not be read; exported database records only.';
            }

            $totalBytes = 0;
            $recordsRead = 0;
            $nextSrcIdx = 1;
            foreach ($files as $f) {
                $remaining = self::MAX_FILE_READ_BYTES - $totalBytes;
                if ($remaining <= 0 || $recordsRead >= self::MAX_FILE_RECORDS) {
                    $truncated = true;
                    break;
                }
                if ($nextSrcIdx > 65535) {
                    $truncated = true;
                    break;
                }
                $isGz = str_ends_with($f, '.gz');
                $fp = $isGz ? $this->decompressGzToTempFile($f) : @fopen($f, 'rb');
                if ($fp === false || $fp === null) {
                    if ($isGz) {
                        $truncated = true;
                        $warnings[] = 'A compressed audit log could not be read completely.';
                    }
                    continue;
                }
                $srcIdx = $nextSrcIdx++;
                $handles[$srcIdx] = $fp;

                try {
                    $skipped = false;
                    $this->indexHandleReverse($fp, $filters, $viewer, $remaining, $totalBytes, $recordsRead, $skipped, static function (int $ts, string $key, int $offset, int $len) use ($addIndexEntry, $srcIdx): void {
                        $addIndexEntry($ts, $key, $srcIdx, $offset, $len);
                    });
                    if ($skipped) {
                        $truncated = true;
                    }
                } catch (Throwable $e) {
                    self::logSourceError('file', $e);
                    $warnings[] = 'Audit log files could not be read; exported remaining records.';
                }
            }

            // Free deduplication table before sorting & emitting.
            $seenHashes = [];

            krsort($index, SORT_STRING);
            $refs = array_values($index);
            $index = [];

            if (count($refs) > $maxRows) {
                $truncated = true;
                $refs = array_slice($refs, 0, $maxRows);
            }

            $totalRefs = count($refs);
            /** @var array<int, array<string, mixed>> $dbBuf */
            $dbBuf = [];
            $dbPrefetchUntil = 0;

            for ($i = 0; $i < $totalRefs; $i++) {
                $unpacked = unpack('nsrc/Jpos/Nlen', $refs[$i]);
                if (! is_array($unpacked)) {
                    continue;
                }
                $srcIdx = (int) $unpacked['src'];
                $pos = (int) $unpacked['pos'];
                $len = (int) $unpacked['len'];

                if ($srcIdx === $dbSrcIdx) {
                    if (! isset($dbBuf[$pos]) && $i >= $dbPrefetchUntil) {
                        $batchIds = [];
                        $j = $i;
                        while ($j < $totalRefs && count($batchIds) < 500) {
                            $u = unpack('nsrc/Jpos/Nlen', $refs[$j]);
                            if (is_array($u) && (int) $u['src'] === $dbSrcIdx) {
                                $batchIds[] = (int) $u['pos'];
                            }
                            $j++;
                        }
                        $dbPrefetchUntil = $j;
                        try {
                            $dbBuf = AuditDbStore::fetchByIds($batchIds);
                        } catch (Throwable $e) {
                            self::logSourceError('database', $e);
                            $warnings[] = 'Audit database fetch ended early.';
                            $dbBuf = [];
                        }
                    }
                    if (isset($dbBuf[$pos])) {
                        $onRow($dbBuf[$pos]);
                        unset($dbBuf[$pos]);
                        $count += 1;
                    }
                    continue;
                }

                $fp = $handles[$srcIdx] ?? null;
                if (! is_resource($fp) || $len <= 0) {
                    continue;
                }
                if (fseek($fp, $pos) !== 0) {
                    continue;
                }
                $rawLine = fread($fp, $len);
                if (! is_string($rawLine) || $rawLine === '') {
                    continue;
                }
                $entry = json_decode(trim($rawLine), true);
                if (is_array($entry)) {
                    $onRow($entry);
                    $count += 1;
                }
            }
        } finally {
            foreach ($handles as $fp) {
                if (is_resource($fp)) {
                    @fclose($fp);
                }
            }
        }

        return ['count' => $count, 'truncated' => $truncated, 'warnings' => $warnings];
    }

    /**
     * Scan an open file handle backwards from EOF (up to $maxBytes / $maxRecords) and invoke
     * $onMatch($ts, $key, $byteOffset, $byteLength) for each line matching $filters & $viewer.
     *
     * @param resource $fp
     * @param array<string, mixed> $filters
     * @param callable(int, string, int, int):void $onMatch
     */
    private function indexHandleReverse($fp, array $filters, ?object $viewer, int $maxBytes, int &$totalBytes, int &$recordsRead, bool &$skipped, callable $onMatch): void
    {
        $stat = fstat($fp);
        $size = is_array($stat) ? (int) $stat['size'] : 0;
        if ($size <= 0) {
            return;
        }
        $pos = $size;
        $bytesThisFile = 0;
        $carry = '';
        $chunkSize = 65536;

        while ($pos > 0) {
            if ($bytesThisFile >= $maxBytes || $recordsRead >= self::MAX_FILE_RECORDS) {
                $skipped = true;
                break;
            }
            $toRead = min($chunkSize, $pos, $maxBytes - $bytesThisFile);
            $pos -= $toRead;
            fseek($fp, $pos);
            $chunk = fread($fp, $toRead);
            if ($chunk === false || $chunk === '') {
                break;
            }
            $chunkLen = strlen($chunk);
            $bytesThisFile += $chunkLen;
            $totalBytes += $chunkLen;

            $buf = $chunk.$carry;
            $parts = explode("\n", $buf);
            if ($pos > 0) {
                $carry = (string) array_shift($parts);
                $lineStartOffset = $pos + strlen($carry) + 1;
            } else {
                $carry = '';
                $lineStartOffset = 0;
            }

            // Precompute exact byte offset of each segment so we can iterate backwards.
            $offsets = [];
            $cursor = $lineStartOffset;
            foreach ($parts as $p) {
                $pLen = strlen($p);
                $offsets[] = [$cursor, $pLen];
                $cursor += $pLen + 1;
            }

            for ($i = count($parts) - 1; $i >= 0; $i--) {
                $trimmed = trim($parts[$i]);
                if ($trimmed === '') {
                    continue;
                }
                $recordsRead += 1;
                $entry = json_decode($trimmed, true);
                if (is_array($entry) && self::matchesFilters($entry, $filters, $viewer)) {
                    $onMatch(self::entryTimestamp($entry), AuditDbStore::dedupKey($entry), $offsets[$i][0], $offsets[$i][1]);
                }
                if ($recordsRead >= self::MAX_FILE_RECORDS) {
                    $skipped = ($pos > 0 || $i > 0);
                    return;
                }
            }
        }

        if ($pos === 0 && $carry !== '') {
            $trimmed = trim($carry);
            if ($trimmed !== '') {
                $recordsRead += 1;
                $entry = json_decode($trimmed, true);
                if (is_array($entry) && self::matchesFilters($entry, $filters, $viewer)) {
                    $onMatch(self::entryTimestamp($entry), AuditDbStore::dedupKey($entry), 0, strlen($carry));
                }
            }
        } elseif ($pos > 0 && $bytesThisFile >= $maxBytes) {
            $skipped = true;
        }
    }

    /**
     * Decompress a .gz audit log into an anonymous tmpfile() handle in 64 KB chunks.
     * PHP guarantees tmpfile() is closed and unlinked even on client disconnect or max_execution_time.
     * Short fwrite() calls are retried until complete; 0 or false fails closed.
     *
     * @return resource|null
     */
    private function decompressGzToTempFile(string $gzPath)
    {
        if (! function_exists('gzopen')) {
            return null;
        }
        $gz = @gzopen($gzPath, 'rb');
        if ($gz === false) {
            return null;
        }
        $tmp = @tmpfile();
        if ($tmp === false) {
            gzclose($gz);

            return null;
        }
        try {
            while (! gzeof($gz)) {
                $chunk = gzread($gz, 65536);
                if ($chunk === false) {
                    throw new \RuntimeException('Failed reading compressed audit log.');
                }
                if ($chunk !== '' && ! self::writeAll($tmp, $chunk)) {
                    throw new \RuntimeException('Failed writing temporary audit log.');
                }
            }
        } catch (Throwable $e) {
            self::logSourceError('file', $e);
            @fclose($tmp);
            gzclose($gz);

            return null;
        }
        gzclose($gz);

        return $tmp;
    }

    /**
     * Write all bytes in $data to $handle, handling short writes.
     *
     * @param resource $handle
     */
    private static function writeAll($handle, string $data): bool
    {
        $len = strlen($data);
        $written = 0;
        while ($written < $len) {
            $n = @fwrite($handle, $written === 0 ? $data : substr($data, $written));
            if ($n === false || $n === 0) {
                return false;
            }
            $written += $n;
        }

        return true;
    }

    /**
     * Collect up to $needed top matching unique items from current + rotated log files
     * while streaming line-by-line with bounded memory.
     *
     * @param array<string, mixed> $filters
     * @param array{ts:int,k:string}|null $cursor
     * @param array<string, true> $excludeKeys
     * @return array{items:list<array{ts:int,key:string,entry:array<string,mixed>}>,has_more:bool,truncated:bool}
     */
    private function collectFileCandidates(
        array $filters,
        ?object $viewer,
        ?array $cursor,
        string $direction,
        int $needed,
        array $excludeKeys = []
    ): array {
        $isNewer = $direction === 'newer';
        $items = [];
        $seenHashes = [];
        $hasMore = false;
        $truncated = false;
        $totalBytes = 0;
        $recordsRead = 0;

        $consider = static function (array $entry) use (&$items, &$seenHashes, &$hasMore, $filters, $viewer, $cursor, $isNewer, $needed, $excludeKeys): void {
            if (! self::matchesFilters($entry, $filters, $viewer)) {
                return;
            }
            $ts = self::entryTimestamp($entry);
            $key = AuditDbStore::dedupKey($entry);
            if ($cursor !== null) {
                $cmp = ($ts <=> $cursor['ts']) ?: strcmp($key, $cursor['k']);
                if ($isNewer ? ($cmp <= 0) : ($cmp >= 0)) {
                    return;
                }
            }
            if (isset($excludeKeys[$key])) {
                return;
            }
            $bin = substr(hash('sha256', $key, true), 0, 16);
            if (isset($seenHashes[$bin])) {
                return;
            }
            $seenHashes[$bin] = true;

            $candidate = ['ts' => $ts, 'key' => $key, 'entry' => $entry];
            if (count($items) < $needed) {
                $items[] = $candidate;
                if (count($items) === $needed) {
                    usort($items, $isNewer
                        ? static fn (array $a, array $b): int => ($a['ts'] <=> $b['ts']) ?: strcmp($a['key'], $b['key'])
                        : static fn (array $a, array $b): int => ($b['ts'] <=> $a['ts']) ?: strcmp($b['key'], $a['key']));
                }

                return;
            }
            $worst = $items[$needed - 1];
            $cmp = ($candidate['ts'] <=> $worst['ts']) ?: strcmp($candidate['key'], $worst['key']);
            if ($isNewer ? ($cmp < 0) : ($cmp > 0)) {
                $items[$needed - 1] = $candidate;
                usort($items, $isNewer
                    ? static fn (array $a, array $b): int => ($a['ts'] <=> $b['ts']) ?: strcmp($a['key'], $b['key'])
                    : static fn (array $a, array $b): int => ($b['ts'] <=> $a['ts']) ?: strcmp($b['key'], $a['key']));
            }
            $hasMore = true;
        };

        foreach ($this->listAuditFiles() as $file) {
            $remaining = self::MAX_FILE_READ_BYTES - $totalBytes;
            if ($remaining <= 0 || $recordsRead >= self::MAX_FILE_RECORDS) {
                $truncated = true;
                break;
            }
            $skipped = false;
            $gen = str_ends_with($file, '.gz')
                ? $this->streamGzFile($file, $remaining, $totalBytes, $recordsRead, $skipped)
                : $this->streamPlainFileReverse($file, $remaining, $totalBytes, $recordsRead, $skipped);

            foreach ($gen as $line) {
                $entry = json_decode($line, true);
                if (! is_array($entry)) {
                    continue;
                }
                $consider($entry);
            }
            if ($skipped) {
                $truncated = true;
                break;
            }
        }

        usort($items, $isNewer
            ? static fn (array $a, array $b): int => ($a['ts'] <=> $b['ts']) ?: strcmp($a['key'], $b['key'])
            : static fn (array $a, array $b): int => ($b['ts'] <=> $a['ts']) ?: strcmp($b['key'], $a['key']));

        return ['items' => $items, 'has_more' => $hasMore, 'truncated' => $truncated];
    }

    /**
     * Stream a plain JSONL file backwards in 64 KB chunks (newest line first).
     * Sets $skipped = true explicitly if we could not read all the way back to byte 0.
     *
     * @return \Generator<int, string>
     */
    private function streamPlainFileReverse(string $file, ?int $maxBytes, int &$totalBytes, int &$recordsRead, bool &$skipped, ?int $maxRecords = self::MAX_FILE_RECORDS): \Generator
    {
        $fp = @fopen($file, 'rb');
        if ($fp === false) {
            return;
        }
        try {
            $size = filesize($file);
            if ($size === false || $size <= 0) {
                return;
            }
            $pos = $size;
            $bytesThisFile = 0;
            $carry = '';
            $chunkSize = 65536;

            while ($pos > 0) {
                if ($maxBytes !== null && $bytesThisFile >= $maxBytes) {
                    $skipped = true;
                    break;
                }
                if ($maxRecords !== null && $recordsRead >= $maxRecords) {
                    $skipped = true;
                    break;
                }
                $toRead = min($chunkSize, $pos);
                if ($maxBytes !== null) {
                    $left = $maxBytes - $bytesThisFile;
                    if ($left < $toRead) {
                        $toRead = $left;
                    }
                }
                $pos -= $toRead;
                fseek($fp, $pos);
                $chunk = fread($fp, $toRead);
                if ($chunk === false || $chunk === '') {
                    break;
                }
                $bytesThisFile += strlen($chunk);
                $totalBytes += strlen($chunk);

                $buf = $chunk.$carry;
                $parts = explode("\n", $buf);
                // If we haven't reached byte 0 yet, the first segment is incomplete; carry it to next iteration.
                $carry = ($pos > 0) ? (string) array_shift($parts) : '';

                for ($i = count($parts) - 1; $i >= 0; $i--) {
                    $trimmed = trim($parts[$i]);
                    if ($trimmed === '') {
                        continue;
                    }
                    $recordsRead += 1;
                    yield $trimmed;
                    if ($maxRecords !== null && $recordsRead >= $maxRecords) {
                        $skipped = ($pos > 0 || $i > 0);
                        return;
                    }
                }
            }

            if ($pos === 0 && $carry !== '') {
                $trimmed = trim($carry);
                if ($trimmed !== '') {
                    $recordsRead += 1;
                    yield $trimmed;
                }
            } elseif ($pos > 0 && ($maxBytes !== null && $bytesThisFile >= $maxBytes)) {
                $skipped = true;
            }
        } finally {
            fclose($fp);
        }
    }

    /**
     * Stream an entire .gz JSONL file line-by-line (forward) without loading it into memory,
     * so the newest part at the end of the archive is always included.
     *
     * @return \Generator<int, string>
     */
    private function streamGzFile(string $file, ?int $maxBytes, int &$totalBytes, int &$recordsRead, bool &$skipped, ?int $maxRecords = self::MAX_FILE_RECORDS): \Generator
    {
        if (! function_exists('gzopen')) {
            return;
        }
        $gz = @gzopen($file, 'rb');
        if ($gz === false) {
            return;
        }
        try {
            $bytesThisFile = 0;
            while (! gzeof($gz)) {
                $line = gzgets($gz);
                if ($line === false) {
                    break;
                }
                $len = strlen($line);
                $bytesThisFile += $len;
                $totalBytes += $len;
                $trimmed = trim($line);
                if ($trimmed === '') {
                    continue;
                }
                $recordsRead += 1;
                yield $trimmed;
                if ($maxRecords !== null && $recordsRead >= $maxRecords) {
                    if (! gzeof($gz)) {
                        $skipped = true;
                    }
                    break;
                }
                // For .gz we still stream to the END so the newest lines are never dropped;
                // only record $skipped when maxBytes is exceeded (caller decides via bounded top-K).
                if ($maxBytes !== null && $bytesThisFile > $maxBytes) {
                    $skipped = true;
                }
            }
        } finally {
            gzclose($gz);
        }
    }

    /** @param array<string,mixed> $entry @param array<string,mixed> $filters */
    public static function matchesFilters(array $entry, array $filters, ?object $viewer = null): bool
    {
        $mode = (string) ($filters['event'] ?? 'sessions');
        if (! self::matchesEventFilter($entry, $mode)) {
            return false;
        }
        if (isset($filters['device_id']) && (int) $filters['device_id'] > 0 && (int) ($entry['device_id'] ?? 0) !== (int) $filters['device_id']) {
            return false;
        }
        if ($viewer !== null && ! AccessGuard::canViewSession($viewer, $entry)) {
            return false;
        }
        if (! empty($filters['user'])) {
            $uNeedle = strtolower(trim((string) $filters['user']));
            $uHit = str_contains(strtolower((string) ($entry['user'] ?? '')), $uNeedle)
                || str_contains(strtolower((string) ($entry['ssh_user'] ?? '')), $uNeedle)
                || str_contains(strtolower((string) ($entry['owner_user'] ?? '')), $uNeedle)
                || str_contains(strtolower((string) ($entry['collab_user'] ?? '')), $uNeedle)
                || str_contains(strtolower((string) ($entry['watcher_user'] ?? '')), $uNeedle)
                || str_contains(strtolower((string) ($entry['approver_user'] ?? '')), $uNeedle);
            if (! $uHit) {
                return false;
            }
        }
        if (! empty($filters['device'])) {
            $dev = trim((string) $filters['device']);
            if (ctype_digit($dev)) {
                if ((int) ($entry['device_id'] ?? 0) !== (int) $dev) {
                    return false;
                }
            } else {
                $dNeedle = strtolower($dev);
                if (! str_contains(strtolower((string) ($entry['hostname'] ?? '')), $dNeedle)
                    && ! str_contains(strtolower((string) ($entry['host'] ?? '')), $dNeedle)) {
                    return false;
                }
            }
        }
        $ts = self::entryTimestamp($entry);
        if (! empty($filters['from']) && preg_match('/\A\d{4}-\d{2}-\d{2}\z/', (string) $filters['from']) === 1) {
            $fromTs = strtotime($filters['from'].' 00:00:00 UTC');
            if ($fromTs !== false && $ts < $fromTs) {
                return false;
            }
        }
        if (! empty($filters['to']) && preg_match('/\A\d{4}-\d{2}-\d{2}\z/', (string) $filters['to']) === 1) {
            $toTs = strtotime($filters['to'].' 23:59:59 UTC');
            if ($toTs !== false && $ts > $toTs) {
                return false;
            }
        }
        if (! empty($filters['problems']) && ! self::isProblemEntry($entry)) {
            return false;
        }
        if (! empty($filters['q'])) {
            $needle = strtolower(trim((string) $filters['q']));
            $hay = [
                (string) ($entry['hostname'] ?? ''),
                (string) ($entry['host'] ?? ''),
                (string) ($entry['user'] ?? ''),
                (string) ($entry['ssh_user'] ?? ''),
                (string) ($entry['owner_user'] ?? ''),
                (string) ($entry['collab_user'] ?? ''),
                (string) ($entry['watcher_user'] ?? ''),
                (string) ($entry['approver_user'] ?? ''),
                (string) ($entry['killed_by'] ?? ''),
                (string) ($entry['reason'] ?? ''),
                (string) ($entry['command'] ?? ''),
                (string) ($entry['path'] ?? ''),
                (string) ($entry['event'] ?? ''),
                (string) ($entry['approval_id'] ?? ''),
                (string) ($entry['session_id'] ?? ''),
                (string) ($entry['error'] ?? ''),
            ];
            $hit = false;
            foreach ($hay as $field) {
                if ($field !== '' && str_contains(strtolower($field), $needle)) {
                    $hit = true;
                    break;
                }
            }
            if (! $hit) {
                return false;
            }
        }

        return true;
    }

    /** @param array<string,mixed> $entry */
    public static function isProblemEntry(array $entry): bool
    {
        $evt = strtolower((string) ($entry['event'] ?? ''));
        if (in_array($evt, AuditDbStore::PROBLEM_EVENTS, true)) {
            return true;
        }
        $status = strtolower((string) ($entry['status'] ?? ''));
        if ($status !== '' && in_array($status, AuditDbStore::PROBLEM_STATUSES, true)) {
            return true;
        }
        if (array_key_exists('ok', $entry) && $entry['ok'] === false) {
            return true;
        }
        if (array_key_exists('ssh_authenticated', $entry) && $entry['ssh_authenticated'] === false) {
            return true;
        }

        return false;
    }

    /** @param array<string,mixed> $entry */
    public static function matchesEventFilter(array $entry, string $mode): bool
    {
        $evt = isset($entry['event']) ? (string) $entry['event'] : '';

        return match ($mode) {
            'all' => true,
            'session_start' => $evt === 'session_start',
            'bulk_exec' => $evt === 'bulk_exec' || $evt === 'bulk_start' || $evt === 'bulk_cancel',
            'sftp' => $evt === 'sftp_download' || $evt === 'sftp_upload',
            'collab' => str_starts_with($evt, 'collab_'),
            'hostkey' => in_array($evt, ['hostkey_replaced', 'hostkey_rejected', 'hostkey_scanned', 'hostkey_seeded'], true),
            'policy' => $evt === 'command_blocked',
            'commands' => $evt === 'command_submitted',
            'approvals' => str_starts_with($evt, 'approval_'),
            'watch' => $evt === 'watch_start' || $evt === 'watch_end',
            default => $evt === '' || $evt === 'session_end',
        };
    }

    /**
     * Find the audit record for a specific session UUID.
     * Checks DB first when available, then scans current and rotated files line by line
     * with NO size limit (checking session ID as plain text before JSON decoding).
     */
    public function findSession(string $sessionId): ?array
    {
        if (! preg_match('/\A[a-f0-9-]{16,64}\z/i', $sessionId)) {
            return null;
        }
        if ($this->auditDir === null && AuditDbStore::isAvailable()) {
            $dbHit = AuditDbStore::findSession($sessionId);
            if ($dbHit !== null) {
                return $dbHit;
            }
        }
        $fallback = null;
        $dummyBytes = 0;
        $dummyRecs = 0;
        $dummySkipped = false;
        foreach ($this->listAuditFiles() as $file) {
            $gen = str_ends_with($file, '.gz')
                ? $this->streamGzFile($file, null, $dummyBytes, $dummyRecs, $dummySkipped, null)
                : $this->streamPlainFileReverse($file, null, $dummyBytes, $dummyRecs, $dummySkipped, null);
            foreach ($gen as $line) {
                if (! str_contains($line, $sessionId)) {
                    continue;
                }
                $entry = json_decode($line, true);
                if (! is_array($entry) || ($entry['session_id'] ?? '') !== $sessionId) {
                    continue;
                }
                $evt = isset($entry['event']) ? (string) $entry['event'] : '';
                if ($evt === '' || $evt === 'session_end') {
                    return $entry;
                }
                if ($fallback === null && $evt === 'session_start') {
                    $fallback = $entry;
                }
            }
        }

        return $fallback;
    }

    /**
     * Collect full deduplicated session details and chronological timeline from BOTH
     * the database and all log files (streaming line-by-line, checking session ID as text
     * before JSON decoding so memory stays flat even on 50,000+ record logs).
     *
     * Returns null if the session does not exist OR the viewer is not allowed to see it.
     *
     * @return array{session:array<string,mixed>,timeline:list<array<string,mixed>>,truncated:bool}|null
     */
    public function findSessionDetails(string $sessionId, ?object $viewer): ?array
    {
        if (! preg_match('/\A[a-f0-9-]{16,64}\z/i', $sessionId)) {
            return null;
        }

        $maxTimeline = 200;
        $seen = [];
        $events = [];
        $primary = null;
        $startFallback = null;
        $truncated = false;
        $approvalIds = [];

        $addEvent = static function (array $entry) use (&$seen, &$events, &$primary, &$startFallback, &$truncated, &$approvalIds, $sessionId, $maxTimeline): void {
            $clean = AuditDbStore::stripSensitive($entry);
            $evt = (string) ($clean['event'] ?? '');
            $aid = isset($clean['approval_id']) && is_string($clean['approval_id']) ? trim($clean['approval_id']) : '';
            $isSessionMatch = (string) ($clean['session_id'] ?? '') === $sessionId;
            $isApprovalMatch = $aid !== '' && isset($approvalIds[$aid]) && str_starts_with($evt, 'approval_');
            if (! $isSessionMatch && ! $isApprovalMatch) {
                return;
            }
            $key = AuditDbStore::dedupKey($clean);
            $bin = substr(hash('sha256', $key, true), 0, 16);
            if (isset($seen[$bin])) {
                return;
            }
            $seen[$bin] = true;

            if ($isSessionMatch) {
                if ($evt === '' || $evt === 'session_end') {
                    $primary = $clean;
                } elseif ($evt === 'session_start' && $startFallback === null) {
                    $startFallback = $clean;
                }
                if ($aid !== '' && preg_match('/\A[a-f0-9]{16,64}\z/i', $aid) === 1) {
                    $approvalIds[$aid] = true;
                }
            }

            if (count($events) < $maxTimeline) {
                $events[] = ['ts' => self::eventTimelineTimestamp($clean), 'key' => $key, 'entry' => $clean];
            } else {
                $truncated = true;
            }
        };

        // 1. Database events first (if table is available and using default audit dir).
        $dbEnabled = ($this->auditDir === null && AuditDbStore::isAvailable());
        $dbApprovalIds = [];
        if ($dbEnabled) {
            foreach (AuditDbStore::findSessionTimeline($sessionId) as $dbEvt) {
                $addEvent($dbEvt);
            }
            $dbApprovalIds = $approvalIds;
        }

        // 2. Stream all current and rotated log files line-by-line (plain text substring check before JSON decode).
        $dummyBytes = 0;
        $dummyRecs = 0;
        $dummySkipped = false;
        foreach ($this->listAuditFiles() as $file) {
            $gen = str_ends_with($file, '.gz')
                ? $this->streamGzFile($file, null, $dummyBytes, $dummyRecs, $dummySkipped, null)
                : $this->streamPlainFileReverse($file, null, $dummyBytes, $dummyRecs, $dummySkipped, null);
            foreach ($gen as $line) {
                $hit = str_contains($line, $sessionId);
                if (! $hit && $approvalIds !== []) {
                    foreach (array_keys($approvalIds) as $aid) {
                        if (str_contains($line, $aid)) {
                            $hit = true;
                            break;
                        }
                    }
                }
                if (! $hit) {
                    continue;
                }
                $entry = json_decode($line, true);
                if (is_array($entry)) {
                    $addEvent($entry);
                }
            }
        }

        // 3. If file records revealed approval IDs not yet queried from DB (e.g. session events only in file,
        //    approval events only in DB), fetch those linked approval events from DB too.
        if ($dbEnabled && $approvalIds !== []) {
            $missingAids = array_values(array_diff(array_keys($approvalIds), array_keys($dbApprovalIds)));
            if ($missingAids !== []) {
                foreach (AuditDbStore::findApprovalEvents($missingAids) as $appEvt) {
                    $addEvent($appEvt);
                }
            }
        }

        $session = $primary ?? $startFallback;
        if ($session === null) {
            return null;
        }
        if (! AccessGuard::isAdmin($viewer) && ! AccessGuard::canViewSession($viewer, $session)) {
            return null;
        }

        $session['has_cast'] = ! empty($session['has_cast']) && $this->recordingExists($sessionId, 'cast');
        $session['has_transcript'] = ! empty($session['has_transcript']) && $this->recordingExists($sessionId, 'log');

        // Ensure session_start and session_end are always present in the returned slice even if truncated at 200.
        if ($truncated) {
            $ensureEdges = [];
            if ($startFallback !== null) {
                $ensureEdges[] = ['ts' => self::eventTimelineTimestamp($startFallback), 'key' => AuditDbStore::dedupKey($startFallback), 'entry' => $startFallback];
            }
            if ($primary !== null) {
                $ensureEdges[] = ['ts' => self::eventTimelineTimestamp($primary), 'key' => AuditDbStore::dedupKey($primary), 'entry' => $primary];
            }
            $presentKeys = [];
            foreach ($events as $item) {
                $presentKeys[$item['key']] = true;
            }
            foreach ($ensureEdges as $edge) {
                if (! isset($presentKeys[$edge['key']])) {
                    $events[] = $edge;
                    $presentKeys[$edge['key']] = true;
                }
            }
            usort($events, static fn (array $a, array $b): int => ($a['ts'] <=> $b['ts']) ?: strcmp($a['key'], $b['key']));
            if (count($events) > $maxTimeline) {
                // Trim middle events first so session_start and session_end stay in the 200-event window.
                $edgeKeys = array_flip(array_map(static fn (array $e): string => $e['key'], $ensureEdges));
                $kept = [];
                foreach ($events as $item) {
                    if (isset($edgeKeys[$item['key']])) {
                        $kept[] = $item;
                    }
                }
                foreach ($events as $item) {
                    if (count($kept) >= $maxTimeline) {
                        break;
                    }
                    if (! isset($edgeKeys[$item['key']])) {
                        $kept[] = $item;
                    }
                }
                $events = $kept;
                usort($events, static fn (array $a, array $b): int => ($a['ts'] <=> $b['ts']) ?: strcmp($a['key'], $b['key']));
            }
        } else {
            usort($events, static fn (array $a, array $b): int => ($a['ts'] <=> $b['ts']) ?: strcmp($a['key'], $b['key']));
        }

        return [
            'session' => $session,
            'timeline' => array_map(static fn (array $x): array => $x['entry'], $events),
            'truncated' => $truncated,
        ];
    }

    /** @param array<string, mixed> $entry */
    private static function eventTimelineTimestamp(array $entry): int
    {
        $evt = (string) ($entry['event'] ?? '');
        if ($evt === 'session_end' && ! empty($entry['ended_at'])) {
            return strtotime((string) $entry['ended_at']) ?: 0;
        }
        $raw = (string) ($entry['at'] ?? $entry['started_at'] ?? $entry['ended_at'] ?? '');

        return $raw !== '' ? (strtotime($raw) ?: 0) : 0;
    }

    /** Check whether a session's transcript (.log) or recording (.cast) file exists on disk. */
    public function recordingExists(string $sessionId, string $ext): bool
    {
        if (! in_array($ext, ['log', 'cast'], true) || ! preg_match('/\A[a-f0-9-]{16,64}\z/i', $sessionId)) {
            return false;
        }
        $dir = realpath($this->baseDir().'/transcripts');
        if ($dir === false || ! is_dir($dir)) {
            return false;
        }
        $target = realpath($dir.'/'.$sessionId.'.'.$ext);

        return $target !== false && str_starts_with($target, $dir.DIRECTORY_SEPARATOR) && is_file($target) && is_readable($target);
    }

    /**
     * List audit.jsonl and rotated files (audit.jsonl.1, .2, .gz) ordered newest-first.
     *
     * @return list<string>
     */
    private function listAuditFiles(): array
    {
        $base = $this->baseDir();
        $files = [];
        $current = $base.'/audit.jsonl';
        if (is_file($current) && is_readable($current)) {
            $files[] = $current;
        }
        $rotated = [];
        foreach (glob($base.'/audit.jsonl.*') ?: [] as $path) {
            if (! is_file($path) || ! is_readable($path)) {
                continue;
            }
            $name = basename($path);
            if (preg_match('/\Aaudit\.jsonl\.(\d+)(\.gz)?\z/', $name, $m) === 1) {
                $rotated[] = ['num' => (int) $m[1], 'gz' => isset($m[2]) ? 1 : 0, 'path' => $path];
            }
        }
        usort($rotated, static fn (array $a, array $b): int => ($a['num'] <=> $b['num']) ?: ($a['gz'] <=> $b['gz']));
        foreach ($rotated as $r) {
            $files[] = $r['path'];
        }

        return $files;
    }

    /** @param array<string,mixed> $entry */
    private static function entryTimestamp(array $entry): int
    {
        $raw = (string) ($entry['started_at'] ?? $entry['at'] ?? '');

        return $raw !== '' ? (strtotime($raw) ?: 0) : 0;
    }

    private static function logSourceError(string $source, Throwable $e): void
    {
        $msg = '[WebSSH] Audit '.$source.' source failed: '.$e->getMessage();
        try {
            if (class_exists(Log::class)) {
                Log::warning($msg);
                return;
            }
        } catch (Throwable) {
        }
        error_log($msg);
    }

    /** Safely read a sanitized session transcript by session UUID. */
    public function readTranscript(string $sessionId): ?string
    {
        if (! preg_match('/\A[a-f0-9-]{16,64}\z/i', $sessionId)) {
            return null;
        }
        $dir = realpath($this->baseDir().'/transcripts');
        if ($dir === false || ! is_dir($dir)) {
            return null;
        }
        $target = realpath($dir.'/'.$sessionId.'.log');
        if ($target === false || ! str_starts_with($target, $dir.DIRECTORY_SEPARATOR) || ! is_file($target) || ! is_readable($target)) {
            return null;
        }

        $content = @file_get_contents($target, false, null, 0, 5 * 1024 * 1024);

        return is_string($content) ? $content : null;
    }

    /** Safely read a timed asciicast v2 (.cast) session recording by session UUID. */
    public function readCast(string $sessionId): ?string
    {
        if (! preg_match('/\A[a-f0-9-]{16,64}\z/i', $sessionId)) {
            return null;
        }
        $dir = realpath($this->baseDir().'/transcripts');
        if ($dir === false || ! is_dir($dir)) {
            return null;
        }
        $target = realpath($dir.'/'.$sessionId.'.cast');
        if ($target === false || ! str_starts_with($target, $dir.DIRECTORY_SEPARATOR) || ! is_file($target) || ! is_readable($target)) {
            return null;
        }

        $content = @file_get_contents($target, false, null, 0, 5 * 1024 * 1024);

        return is_string($content) ? $content : null;
    }

    private function baseDir(): string
    {
        return rtrim($this->auditDir ?? (string) config('webssh.audit_dir', '/var/log/librenms-webssh'), '/');
    }
}
