<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts;

use Ruvelo\WP\SecurityAlerts\Feed\FeedError;
use Ruvelo\WP\SecurityAlerts\Feed\KevCatalogue;
use Ruvelo\WP\SecurityAlerts\Feed\WordfenceFeed;

/**
 * Runs the checks. A full check downloads the feeds (WP-Cron, daily, or
 * "Check now"); a rematch reuses what was downloaded when something is
 * installed, updated or removed, without any request.
 *
 * Nothing here runs during an ordinary admin page load.
 *
 * @phpstan-import-type Report from Store
 * @phpstan-import-type Data from Store
 * @phpstan-import-type Problem from Store
 * @phpstan-import-type Component from Inventory
 */
final class Checker
{
    public const CRON = 'ruvelo_security_alerts_check';

    private const LOCK = 'ruvelo_security_alerts_running';

    private static bool $rematchQueued = false;

    /**
     * Downloads the feeds and checks everything installed.
     *
     * @return Report
     */
    public static function run(): array
    {
        if (get_site_transient(self::LOCK) !== false) {
            return Store::report();
        }
        set_site_transient(self::LOCK, time(), 15 * MINUTE_IN_SECONDS);

        try {
            return self::check();
        } finally {
            delete_site_transient(self::LOCK);
        }
    }

    public static function running(): bool
    {
        return get_site_transient(self::LOCK) !== false;
    }

    /**
     * @return Report
     */
    private static function check(): array
    {
        // The download can take a few minutes on a slow connection.
        if (function_exists('set_time_limit')) {
            set_time_limit(10 * MINUTE_IN_SECONDS); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- Runs only in WP-Cron or WP-CLI.
        }
        $components = Inventory::collect();
        $key = Settings::wordfenceKey();

        if ($key === '') {
            return self::finish($components, ['records' => [], 'kev' => [], 'keys' => [], 'downloaded_at' => null], 'no_key', []);
        }

        $data = Store::data();
        $problems = [];
        try {
            $records = WordfenceFeed::fetch($key, Inventory::keys($components));
        } catch (FeedError $e) {
            $problems[] = ['source' => 'wordfence', 'reason' => $e->reason, 'detail' => $e->getMessage()];

            return self::finish($components, $data, $data['downloaded_at'] === null ? 'failed' : 'stale', $problems);
        }

        $cves = array_values(array_filter(array_map(static fn (array $r) => is_string($r['cve'] ?? null) ? $r['cve'] : null, $records)));
        $kev = $data['kev'];
        if ($cves !== []) {
            try {
                $kev = KevCatalogue::lookup($cves);
            } catch (FeedError $e) {
                $problems[] = ['source' => 'kev', 'reason' => $e->reason, 'detail' => $e->getMessage()];
            }
        }

        $data = ['records' => $records, 'kev' => $kev, 'keys' => Inventory::keys($components), 'downloaded_at' => time()];
        Store::saveData($data);

        return self::finish($components, $data, 'ok', $problems);
    }

    /**
     * Matches again without downloading anything, after plugins, themes or
     * WordPress changed. Software the last download didn't cover gets a full
     * check, a minute later, in the background.
     *
     * @return Report
     */
    public static function rematch(): array
    {
        $report = Store::report();
        $data = Store::data();
        if ($data['downloaded_at'] === null || Settings::wordfenceKey() === '') {
            return $report;
        }

        $components = Inventory::collect();
        if (array_diff(Inventory::keys($components), $data['keys']) !== []) {
            self::schedule(MINUTE_IN_SECONDS);
        }

        return self::finish($components, $data, $report['state'] === 'never' ? 'ok' : $report['state'], $report['problems'], false);
    }

    /**
     * Rematches once, at the end of the request that changed something
     * (when WordPress's own caches are up to date).
     */
    public static function queueRematch(): void
    {
        if (self::$rematchQueued) {
            return;
        }
        self::$rematchQueued = true;
        add_action('shutdown', [self::class, 'runQueuedRematch']);
    }

    public static function runQueuedRematch(): void
    {
        remove_action('shutdown', [self::class, 'runQueuedRematch']);
        self::$rematchQueued = false;
        self::rematch();
    }

    /**
     * A full check in the background, soon, unless one is already queued.
     */
    public static function schedule(int $delay = 0): void
    {
        // One check covers a whole network, so it always runs on the main site.
        $switched = is_multisite() && ! is_main_site() && switch_to_blog(get_main_site_id());
        if (wp_next_scheduled(self::CRON, ['single']) === false) {
            wp_schedule_single_event(time() + $delay, self::CRON, ['single']);
        }
        if ($switched) {
            restore_current_blog();
        }
    }

    /**
     * "Check now": queue a check and nudge WP-Cron to run it straight away,
     * in its own request.
     */
    public static function checkNow(): void
    {
        self::schedule();
        if (! (defined('RUVELO_SECURITY_ALERTS_TESTS') && RUVELO_SECURITY_ALERTS_TESTS)) {
            spawn_cron();
        }
    }

    /**
     * @param list<Component> $components
     * @param Data $data
     * @param list<Problem> $problems
     * @return Report
     */
    private static function finish(array $components, array $data, string $state, array $problems, bool $attempted = true): array
    {
        $previous = Store::report();
        $findings = Scanner::match($components, $data['records'], $data['kev']);
        $counts = array_count_values(array_column($components, 'type'));

        $report = [
            'state' => $state,
            'checked_at' => $data['downloaded_at'],
            'attempted_at' => $attempted ? time() : $previous['attempted_at'],
            'findings' => $findings,
            'problems' => $problems,
            'components' => $counts,
        ];
        Store::saveReport($report);
        Notifications::notify($findings);

        /**
         * Fires after every check, with the report.
         *
         * @param Report $report
         */
        do_action('ruvelo_security_alerts_checked', $report);

        return $report;
    }
}
