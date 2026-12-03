<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts\Tests\Feature;

use Ruvelo\WP\SecurityAlerts\Checker;
use Ruvelo\WP\SecurityAlerts\Install;
use Ruvelo\WP\SecurityAlerts\Plugin;
use Ruvelo\WP\SecurityAlerts\Settings;
use Ruvelo\WP\SecurityAlerts\Store;
use Ruvelo\WP\SecurityAlerts\Tests\TestCase;

/**
 * Run with WP_MULTISITE=1 (CI does).
 */
final class MultisiteTest extends TestCase
{
    public function set_up(): void
    {
        parent::set_up();
        if (! is_multisite()) {
            $this->markTestSkipped('Multisite only: run with WP_MULTISITE=1.');
        }
    }

    public function test_the_screen_lives_in_the_network_admin(): void
    {
        $this->assertStringContainsString('/wp-admin/network/index.php?page=ruvelo-security-alerts', Plugin::pageUrl());
    }

    public function test_one_check_covers_the_network_and_runs_on_the_main_site(): void
    {
        $site = self::factory()->blog->create();
        switch_to_blog($site);

        Install::schedule();
        $this->assertFalse(wp_next_scheduled(Checker::CRON), 'Sub-sites schedule nothing.');

        Checker::schedule();
        $this->assertFalse(wp_next_scheduled(Checker::CRON, ['single']));
        restore_current_blog();

        $this->assertNotFalse(wp_next_scheduled(Checker::CRON, ['single']), 'Queued on the main site.');
    }

    public function test_settings_and_results_are_network_wide(): void
    {
        $site = self::factory()->blog->create();
        switch_to_blog($site);
        $this->withKey('network-key');
        Checker::run();
        restore_current_blog();

        $this->assertSame('network-key', Settings::wordfenceKey());
        $this->assertCount(3, Store::report()['findings']);
    }

    public function test_only_super_admins_see_findings(): void
    {
        wp_set_current_user(self::factory()->user->create(['role' => 'administrator']));
        $this->assertFalse(Plugin::canView());

        $this->admin();
        $this->assertTrue(Plugin::canView());
        $this->assertTrue(Plugin::canManage());
    }
}
