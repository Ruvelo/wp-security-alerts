<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts;

/**
 * Version ranges as Wordfence Intelligence writes them: from_version and
 * to_version, each inclusive or not, "*" for unbounded. Compared the way
 * WordPress and Wordfence's own scanner compare versions: version_compare().
 */
final class Versions
{
    public const ANY = '*';

    /**
     * @param array<mixed> $range One entry of a software's "affected_versions"
     */
    public static function inRange(string $version, array $range): bool
    {
        $from = is_string($range['from_version'] ?? null) ? trim($range['from_version']) : self::ANY;
        $to = is_string($range['to_version'] ?? null) ? trim($range['to_version']) : self::ANY;
        $fromInclusive = ($range['from_inclusive'] ?? true) === true;
        $toInclusive = ($range['to_inclusive'] ?? true) === true;

        if ($from !== self::ANY && $from !== '') {
            $cmp = version_compare($version, $from);
            if ($cmp < 0 || ($cmp === 0 && ! $fromInclusive)) {
                return false;
            }
        }
        if ($to !== self::ANY && $to !== '') {
            $cmp = version_compare($version, $to);
            if ($cmp > 0 || ($cmp === 0 && ! $toInclusive)) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param array<mixed> $ranges A software's "affected_versions"
     */
    public static function affected(string $version, array $ranges): bool
    {
        foreach ($ranges as $range) {
            if (is_array($range) && self::inRange($version, $range)) {
                return true;
            }
        }

        return false;
    }

    /**
     * The first patched version above the one installed: the smallest
     * update that fixes it. Null when no patched version is newer.
     *
     * @param array<mixed> $patched A software's "patched_versions"
     */
    public static function fixedIn(string $installed, array $patched): ?string
    {
        $candidates = array_values(array_filter($patched, static fn ($v): bool => is_string($v) && trim($v) !== '' && version_compare(trim($v), $installed, '>')));
        if ($candidates === []) {
            return null;
        }
        $candidates = array_map('trim', $candidates);
        usort($candidates, static fn (string $a, string $b): int => version_compare($a, $b));

        return $candidates[0];
    }
}
