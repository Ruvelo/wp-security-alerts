<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts\Tests\Feature;

use Ruvelo\WP\SecurityAlerts\Checker;
use Ruvelo\WP\SecurityAlerts\Install;
use Ruvelo\WP\SecurityAlerts\Settings;
use Ruvelo\WP\SecurityAlerts\Store;
use Ruvelo\WP\SecurityAlerts\Tests\TestCase;

final class LifecycleTest extends TestCase
{
    public function test_activation_schedules_a_first_check_and_a_daily_one(): void
    {
        Install::activate();

        $this->assertNotFalse(wp_next_scheduled(Checker::CRON, ['single']));
        $this->assertSame('daily', wp_get_schedule(Checker::CRON));
        $this->assertSame([], $this->requests, 'Activation itself makes no request.');
    }

    public function test_deactivation_unschedules_everything(): void
    {
        Install::activate();

        Install::deactivate();

        $this->assertFalse(wp_next_scheduled(Checker::CRON));
        $this->assertFalse(wp_next_scheduled(Checker::CRON, ['single']));
    }

    public function test_installing_or_updating_rematches_at_the_end_of_the_request(): void
    {
        $this->withKey();
        Checker::run();
        $this->installed[1]['version'] = '5.8.4';

        do_action('activated_plugin', 'contact-form-7/wp-contact-form-7.php', false);
        $this->assertCount(3, Store::report()['findings'], 'Not in the middle of the change.');
        $this->assertNotFalse(has_action('shutdown', [Checker::class, 'runQueuedRematch']));
        Checker::runQueuedRematch();

        $this->assertCount(2, Store::report()['findings']);
    }

    public function test_results_are_not_autoloaded(): void
    {
        if (is_multisite()) {
            $this->markTestSkipped('Site options have no autoload flag.');
        }
        $this->withKey();
        Checker::run();
        wp_cache_delete('alloptions', 'options');

        $autoloaded = wp_load_alloptions();
        foreach ([Store::REPORT, Store::DATA, Store::SEEN] as $option) {
            $this->assertArrayNotHasKey($option, $autoloaded);
        }
    }

    public function test_uninstall_deletes_everything(): void
    {
        Install::activate();
        $this->withKey();
        Settings::update(['email' => true]);
        Checker::run();

        if (! defined('WP_UNINSTALL_PLUGIN')) {
            define('WP_UNINSTALL_PLUGIN', 'ruvelo-security-alerts/ruvelo-security-alerts.php');
        }
        include dirname(__DIR__, 2).'/uninstall.php';

        foreach ([Settings::OPTION, Store::REPORT, Store::DATA, Store::SEEN] as $option) {
            $this->assertFalse(get_site_option($option), $option);
        }
        $this->assertFalse(wp_next_scheduled(Checker::CRON));
        $this->assertFalse(wp_next_scheduled(Checker::CRON, ['single']));
    }
}
