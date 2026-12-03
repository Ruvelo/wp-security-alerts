<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts;

/**
 * Activation schedules the daily check and a first one right away, in the
 * background. Deactivation unschedules them; uninstall.php deletes the rest.
 */
final class Install
{
    public static function activate(): void
    {
        self::schedule();
        Checker::schedule();
    }

    public static function deactivate(): void
    {
        wp_clear_scheduled_hook(Checker::CRON);
        wp_clear_scheduled_hook(Checker::CRON, ['single']);
    }

    /**
     * The daily check, at a random minute so sites don't all ask at once.
     * On multisite, only the main site schedules it: one check covers the
     * whole network.
     */
    public static function schedule(): void
    {
        if (is_multisite() && ! is_main_site()) {
            return;
        }
        if (wp_next_scheduled(Checker::CRON) === false) {
            wp_schedule_event(time() + wp_rand(HOUR_IN_SECONDS, DAY_IN_SECONDS), 'daily', Checker::CRON);
        }
    }
}
