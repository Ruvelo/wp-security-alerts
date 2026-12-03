<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts\Tests\Feature;

use Ruvelo\WP\SecurityAlerts\Tests\TestCase;
use Ruvelo\WP\SecurityAlerts\Versions;

final class VersionsTest extends TestCase
{
    /**
     * @return array<string, array{string, array<string, mixed>, bool}>
     */
    public static function ranges(): array
    {
        $upTo = ['from_version' => '*', 'from_inclusive' => true, 'to_version' => '5.8.1', 'to_inclusive' => true];
        $below = ['from_version' => '6.9', 'from_inclusive' => true, 'to_version' => '6.9.1', 'to_inclusive' => false];

        return [
            'below the top, inclusive' => ['5.8.0', $upTo, true],
            'at the top, inclusive' => ['5.8.1', $upTo, true],
            'above the top' => ['5.8.2', $upTo, false],
            'at the bottom, inclusive' => ['6.9', $below, true],
            'below the bottom' => ['6.8.3', $below, false],
            'at the top, exclusive' => ['6.9.1', $below, false],
            'between' => ['6.9.0', $below, true],
            'everything' => ['1.0', ['from_version' => '*', 'from_inclusive' => true, 'to_version' => '*', 'to_inclusive' => true], true],
            'exclusive bottom' => ['2.0', ['from_version' => '2.0', 'from_inclusive' => false, 'to_version' => '*', 'to_inclusive' => true], false],
        ];
    }

    /**
     * @dataProvider ranges
     *
     * @param array<string, mixed> $range
     */
    public function test_ranges(string $version, array $range, bool $expected): void
    {
        $this->assertSame($expected, Versions::inRange($version, $range));
    }

    public function test_the_fix_is_the_smallest_newer_patched_version(): void
    {
        $this->assertSame('5.8.2', Versions::fixedIn('5.8.1', ['5.8.4', '5.8.2', '4.9.9']));
        $this->assertSame('6.0', Versions::fixedIn('5.9', ['6.0']));
        $this->assertNull(Versions::fixedIn('5.9', ['5.8']));
        $this->assertNull(Versions::fixedIn('5.9', []));
    }
}
