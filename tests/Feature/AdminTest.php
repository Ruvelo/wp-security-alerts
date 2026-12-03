<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts\Tests\Feature;

use Ruvelo\WP\SecurityAlerts\Admin\Admin;
use Ruvelo\WP\SecurityAlerts\Admin\Dashboard;
use Ruvelo\WP\SecurityAlerts\Admin\Page;
use Ruvelo\WP\SecurityAlerts\Admin\SiteHealth;
use Ruvelo\WP\SecurityAlerts\Checker;
use Ruvelo\WP\SecurityAlerts\Settings;
use Ruvelo\WP\SecurityAlerts\Tests\TestCase;
use WPDieException;

final class AdminTest extends TestCase
{
    private string $redirect = '';

    public function set_up(): void
    {
        parent::set_up();
        $this->redirect = '';
        add_filter('wp_redirect', function (string $location): string {
            $this->redirect = $location;

            return '';
        });
    }

    public function tear_down(): void
    {
        $_POST = [];
        $_GET = [];
        $_REQUEST = [];
        parent::tear_down();
    }

    private function capture(callable $render): string
    {
        ob_start();
        $render();

        return (string) ob_get_clean();
    }

    public function test_without_a_key_the_screen_explains_how_to_get_one(): void
    {
        $this->admin();

        $html = $this->capture([Page::class, 'render']);

        $this->assertStringContainsString('Add your free Wordfence Intelligence API key', $html);
        $this->assertStringContainsString('name="ruvelo_wordfence_key"', $html);
        $this->assertStringNotContainsString('Check now', $html);
        $this->assertSame([], $this->requests);
    }

    public function test_the_screen_lists_findings_without_any_request(): void
    {
        $this->withKey();
        Checker::run();
        $this->requests = [];
        $this->admin();

        $html = $this->capture([Page::class, 'render']);

        $this->assertSame([], $this->requests, 'Admin screens never make a request.');
        $this->assertStringContainsString('Exploited in the wild', $html);
        $this->assertStringContainsString('Contact Form 7 &lt;= 5.8.1', $html);
        $this->assertStringContainsString('Fixed in 5.8.2', $html);
        $this->assertStringContainsString('<th scope="col">', $html);
        $this->assertStringContainsString('Copyright 1999-2099 The MITRE Corporation', $html);
        $this->assertLessThan(strpos($html, 'WordPress Core &lt; 6.9.1'), strpos($html, 'Contact Form 7 &lt;= 5.8.1'));
        $this->assertStringContainsString('Check now', $html);
        $this->assertStringNotContainsString('test-key-123', $html, 'The key is never printed.');
    }

    public function test_update_now_is_one_click_when_wordpress_knows_an_update(): void
    {
        $this->withKey();
        Checker::run();
        $this->admin();
        set_site_transient('update_plugins', (object) ['response' => ['contact-form-7/wp-contact-form-7.php' => (object) ['slug' => 'contact-form-7', 'new_version' => '5.8.4']], 'no_update' => []]);

        $html = $this->capture([Page::class, 'render']);

        $this->assertStringContainsString('update.php?action=upgrade-plugin&#038;plugin=contact-form-7%2Fwp-contact-form-7.php&#038;_wpnonce=', $html);
        $this->assertStringContainsString('Update now', $html);
    }

    public function test_people_who_cannot_update_plugins_cannot_see_it(): void
    {
        wp_set_current_user(self::factory()->user->create(['role' => 'editor']));

        $this->expectException(WPDieException::class);
        Page::render();
    }

    public function test_the_widget_shows_the_worst_first(): void
    {
        $this->withKey();
        Checker::run();
        $this->requests = [];
        $this->admin();

        $html = $this->capture([Dashboard::class, 'render']);

        $this->assertSame([], $this->requests);
        $this->assertStringContainsString('3 known vulnerabilities, 1 exploited in the wild', $html);
        $this->assertStringContainsString('Contact Form 7', $html);
    }

    public function test_the_widget_asks_for_a_key(): void
    {
        $this->admin();

        $this->assertStringContainsString('Add your free key', $this->capture([Dashboard::class, 'render']));
    }

    public function test_site_health(): void
    {
        $this->assertSame('recommended', SiteHealth::test()['status']);

        $this->withKey();
        $this->assertSame('recommended', SiteHealth::test()['status'], 'Not checked yet.');

        Checker::run();
        $this->assertSame('critical', SiteHealth::test()['status']);

        $this->installed = array_slice($this->installed, 2, 1);
        Checker::rematch();
        $this->assertSame('good', SiteHealth::test()['status']);

        $tests = SiteHealth::register(['direct' => []]);
        $this->assertArrayHasKey('ruvelo_security_alerts', $tests['direct']);
    }

    public function test_check_now_queues_a_background_check(): void
    {
        $this->admin();
        $_REQUEST['_wpnonce'] = wp_create_nonce(Admin::CHECK_ACTION);

        Admin::handleCheck();

        $this->assertNotFalse(wp_next_scheduled(Checker::CRON, ['single']));
        $this->assertSame([], $this->requests, 'The check runs in WP-Cron, not in this request.');
        $this->assertStringContainsString('checking=1', $this->redirect);
    }

    public function test_check_now_needs_a_nonce(): void
    {
        $this->admin();

        $this->expectException(WPDieException::class);
        Admin::handleCheck();
    }

    public function test_saving_a_key_starts_a_check_and_keeps_the_key_private(): void
    {
        $this->admin();
        $_REQUEST['_wpnonce'] = wp_create_nonce(Admin::SAVE_ACTION);
        $_POST = ['ruvelo_wordfence_key' => ' new-key ', 'ruvelo_email' => '1', 'ruvelo_email_to' => 'ops@example.org'];

        Admin::handleSave();

        $this->assertSame('new-key', Settings::wordfenceKey());
        $this->assertTrue(Settings::emailEnabled());
        $this->assertSame(['ops@example.org'], Settings::recipients());
        $this->assertNotFalse(wp_next_scheduled(Checker::CRON, ['single']));
    }

    public function test_an_empty_key_field_keeps_the_saved_key(): void
    {
        $this->withKey('kept');
        $this->admin();
        $_REQUEST['_wpnonce'] = wp_create_nonce(Admin::SAVE_ACTION);
        $_POST = ['ruvelo_wordfence_key' => ''];

        Admin::handleSave();

        $this->assertSame('kept', Settings::wordfenceKey());
        $this->assertFalse(Settings::emailEnabled());
    }

    public function test_the_key_can_be_removed(): void
    {
        $this->withKey('gone');
        $this->admin();
        $_REQUEST['_wpnonce'] = wp_create_nonce(Admin::SAVE_ACTION);
        $_POST = ['ruvelo_wordfence_key' => '', 'ruvelo_remove_key' => '1'];

        Admin::handleSave();

        $this->assertSame('', Settings::wordfenceKey());
    }

    public function test_only_administrators_change_settings(): void
    {
        wp_set_current_user(self::factory()->user->create(['role' => 'editor']));
        $_REQUEST['_wpnonce'] = wp_create_nonce(Admin::SAVE_ACTION);
        $_POST = ['ruvelo_email' => '1'];

        try {
            Admin::handleSave();
            $this->fail('Expected wp_die().');
        } catch (WPDieException) {
            $this->assertFalse(Settings::emailEnabled());
        }
    }
}
