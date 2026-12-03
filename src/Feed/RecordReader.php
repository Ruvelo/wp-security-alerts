<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts\Feed;

use Generator;
use RuntimeException;

/**
 * Reads the records of a large JSON feed one at a time, so a feed of
 * hundreds of megabytes never has to fit in memory. The file may be
 * gzip-compressed or plain.
 *
 * It accepts a top-level object of records ({"id": {...}, ...}) or a
 * top-level array of records ([{...}, ...]); each record must be an object.
 */
final class RecordReader
{
    /** @var resource */
    private $handle;

    private string $buffer = '';

    private int $pos = 0;

    private bool $eof = false;

    /** @var int<16, max> */
    private readonly int $chunk;

    private function __construct(string $path, int $chunk)
    {
        $this->chunk = max(16, $chunk);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Streaming a temporary download; WP_Filesystem can't stream.
        $handle = @fopen((extension_loaded('zlib') ? 'compress.zlib://' : '').$path, 'rb');
        if ($handle === false) {
            throw new RuntimeException('The downloaded feed could not be opened.');
        }
        $this->handle = $handle;
    }

    /**
     * @return Generator<int, array<mixed>> Each decoded record
     */
    public static function records(string $path, int $chunk = 1048576): Generator
    {
        $reader = new self($path, $chunk);
        try {
            yield from $reader->read();
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
            fclose($reader->handle);
        }
    }

    /**
     * @return Generator<int, array<mixed>>
     */
    private function read(): Generator
    {
        $open = $this->next();
        if ($open !== '{' && $open !== '[') {
            throw new RuntimeException('The feed is not a JSON object or array.');
        }
        $close = $open === '{' ? '}' : ']';
        $this->pos++;

        while (true) {
            $char = $this->next();
            if ($char === $close) {
                return;
            }
            if ($char === ',') {
                $this->pos++;

                continue;
            }
            if ($open === '{') {
                $this->skipString();
                if ($this->next() !== ':') {
                    throw new RuntimeException('The feed is malformed: a key without a value.');
                }
                $this->pos++;
                $this->next();
            }
            $json = $this->object();
            $record = json_decode($json, true);
            if (is_array($record)) {
                yield $record;
            }
            $this->compact();
        }
    }

    /**
     * The next character that isn't whitespace, without consuming it.
     */
    private function next(): string
    {
        while (true) {
            $this->pos += strspn($this->buffer, " \t\r\n", $this->pos);
            if ($this->pos < strlen($this->buffer)) {
                return $this->buffer[$this->pos];
            }
            if (! $this->fill()) {
                throw new RuntimeException('The feed ended too early.');
            }
        }
    }

    private function skipString(): void
    {
        if ($this->next() !== '"') {
            throw new RuntimeException('The feed is malformed: expected a key.');
        }
        $i = $this->pos + 1;
        while (true) {
            while ($i >= strlen($this->buffer)) {
                if (! $this->fill()) {
                    throw new RuntimeException('The feed ended inside a key.');
                }
            }
            $i += strcspn($this->buffer, '"\\', $i);
            if ($i >= strlen($this->buffer)) {
                continue;
            }
            if ($this->buffer[$i] === '\\') {
                $i += 2;

                continue;
            }
            $this->pos = $i + 1;

            return;
        }
    }

    /**
     * The raw JSON of the object starting at the current position.
     */
    private function object(): string
    {
        if ($this->next() !== '{') {
            throw new RuntimeException('The feed is malformed: a record is not an object.');
        }
        $start = $this->pos;
        $i = $start;
        $depth = 0;
        $inString = false;

        while (true) {
            while ($i >= strlen($this->buffer)) {
                if (! $this->fill()) {
                    throw new RuntimeException('The feed ended inside a record.');
                }
            }
            $i += strcspn($this->buffer, $inString ? '"\\' : '{}"', $i);
            if ($i >= strlen($this->buffer)) {
                continue;
            }
            $char = $this->buffer[$i];
            if ($inString) {
                if ($char === '\\') {
                    $i += 2;

                    continue;
                }
                $inString = false;
            } elseif ($char === '"') {
                $inString = true;
            } elseif ($char === '{') {
                $depth++;
            } elseif (--$depth === 0) {
                $this->pos = $i + 1;

                return substr($this->buffer, $start, $i - $start + 1);
            }
            $i++;
        }
    }

    private function fill(): bool
    {
        if ($this->eof) {
            return false;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
        $data = fread($this->handle, $this->chunk);
        if ($data === false || $data === '') {
            $this->eof = true;

            return false;
        }
        $this->buffer .= $data;

        return true;
    }

    /**
     * Drops what has been read, between records only, so positions inside
     * a record never move.
     */
    private function compact(): void
    {
        if ($this->pos > $this->chunk) {
            $this->buffer = substr($this->buffer, $this->pos);
            $this->pos = 0;
        }
    }
}
