<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts;

/**
 * Where results live: site options (network-wide on multisite), none of
 * them autoloaded, so ordinary page loads never read them.
 *
 * @phpstan-import-type Finding from Scanner
 *
 * @phpstan-type Problem array{source: string, reason: string, detail: string}
 * @phpstan-type Report array{state: string, checked_at: int|null, attempted_at: int|null, findings: list<Finding>, problems: list<Problem>, components: array<string, int>}
 * @phpstan-type Data array{records: array<string, array<string, mixed>>, kev: array<string, array{date_added: string, due_date: string|null, ransomware: bool}>, keys: list<string>, downloaded_at: int|null}
 */
final class Store
{
    public const REPORT = 'ruvelo_security_alerts_report';

    public const DATA = 'ruvelo_security_alerts_data';

    public const SEEN = 'ruvelo_security_alerts_seen';

    /**
     * The latest report. State is "never" (no check yet), "no_key", "ok",
     * "stale" (the last download failed; findings are from an earlier one)
     * or "failed" (no download has ever worked).
     *
     * @return Report
     */
    public static function report(): array
    {
        $report = get_site_option(self::REPORT);
        if (! is_array($report) || ! isset($report['state'], $report['findings'])) {
            return ['state' => 'never', 'checked_at' => null, 'attempted_at' => null, 'findings' => [], 'problems' => [], 'components' => []];
        }

        /** @var Report $report */
        return $report;
    }

    /**
     * @param Report $report
     */
    public static function saveReport(array $report): void
    {
        self::save(self::REPORT, $report);
    }

    /**
     * The feed's records about installed software, and their CISA KEV entries.
     *
     * @return Data
     */
    public static function data(): array
    {
        $data = get_site_option(self::DATA);
        if (! is_array($data) || ! isset($data['records'], $data['keys'])) {
            return ['records' => [], 'kev' => [], 'keys' => [], 'downloaded_at' => null];
        }

        /** @var Data $data */
        return $data;
    }

    /**
     * @param Data $data
     */
    public static function saveData(array $data): void
    {
        self::save(self::DATA, $data);
    }

    /**
     * Finding keys already reported, so each one is emailed at most once.
     *
     * @return list<string>
     */
    public static function seen(): array
    {
        $seen = get_site_option(self::SEEN, []);

        return is_array($seen) ? array_values(array_filter($seen, 'is_string')) : [];
    }

    /**
     * @param list<string> $keys
     */
    public static function saveSeen(array $keys): void
    {
        self::save(self::SEEN, array_values(array_unique($keys)));
    }

    public static function delete(): void
    {
        foreach ([self::REPORT, self::DATA, self::SEEN] as $option) {
            delete_site_option($option);
        }
    }

    /**
     * Site options can't be told not to autoload; on a single site, plain
     * options can, so they are written that way.
     */
    private static function save(string $option, mixed $value): void
    {
        if (is_multisite()) {
            update_site_option($option, $value);

            return;
        }
        update_option($option, $value, false);
    }
}
