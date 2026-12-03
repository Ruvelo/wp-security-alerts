<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts\Tests\Feature;

use RuntimeException;
use Ruvelo\WP\SecurityAlerts\Feed\RecordReader;
use Ruvelo\WP\SecurityAlerts\Tests\TestCase;

final class FeedTest extends TestCase
{
    private string $file = '';

    public function tear_down(): void
    {
        if ($this->file !== '' && file_exists($this->file)) {
            unlink($this->file);
        }
        parent::tear_down();
    }

    /**
     * @return list<array<mixed>>
     */
    private function read(string $json, int $chunk = 1048576): array
    {
        $this->file = (string) tempnam(sys_get_temp_dir(), 'ruvelo-feed');
        file_put_contents($this->file, $json);

        return iterator_to_array(RecordReader::records($this->file, $chunk), false);
    }

    public function test_it_reads_every_record_of_an_object_map_in_tiny_chunks(): void
    {
        $json = (string) file_get_contents(dirname(__DIR__).'/fixtures/wordfence.json');
        $expected = array_values((array) json_decode($json, true));

        $this->assertSame($expected, $this->read($json, 16));
        $this->assertSame($expected, $this->read($json));
    }

    public function test_it_reads_a_top_level_array(): void
    {
        $this->assertSame([['id' => 'a'], ['id' => 'b', 'x' => ['y' => '}{"']]], $this->read('[ {"id":"a"} , {"id":"b","x":{"y":"}{\""}} ]', 16));
    }

    public function test_keys_with_escaped_quotes_are_skipped_correctly(): void
    {
        $this->assertSame([['id' => 'a']], $this->read('{"we\"ird\\\\": {"id":"a"}}', 16));
    }

    public function test_an_empty_feed_has_no_records(): void
    {
        $this->assertSame([], $this->read('{}'));
    }

    public function test_a_truncated_feed_fails(): void
    {
        $this->expectException(RuntimeException::class);
        $this->read('{"a": {"id": "a"}, "b": {"id": "b"');
    }

    public function test_something_else_fails(): void
    {
        $this->expectException(RuntimeException::class);
        $this->read('<!doctype html>');
    }
}
