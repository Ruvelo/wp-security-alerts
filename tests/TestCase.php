<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts\Tests;

use Ruvelo\WP\SecurityAlerts\Checker;
use Ruvelo\WP\SecurityAlerts\Feed\KevCatalogue;
use Ruvelo\WP\SecurityAlerts\Feed\WordfenceFeed;
use Ruvelo\WP\SecurityAlerts\Settings;
use Ruvelo\WP\SecurityAlerts\Store;
use WP_UnitTestCase;

abstract class TestCase extends WP_UnitTestCase
{
    /** @var list<array{url: string, args: array<string, mixed>}> Every outgoing request */
    protected array $requests = [];

    /** @var array<string, array{status: int, body: string}|\WP_Error> Fake answers by URL */
    protected array $responses = [];

    /** @var list<array<string, string>> What's "installed" */
    protected array $installed = [];

    public function set_up(): void
    {
        parent::set_up();
        Store::delete();
        delete_site_option(Settings::OPTION);
        delete_site_transient('ruvelo_security_alerts_running');
        wp_clear_scheduled_hook(Checker::CRON);
        wp_clear_scheduled_hook(Checker::CRON, ['single']);
        reset_phpmailer_instance();

        $this->requests = [];
        $this->responses = [
            WordfenceFeed::URL => ['status' => 200, 'body' => (string) file_get_contents(__DIR__.'/fixtures/wordfence.json')],
            KevCatalogue::URL => ['status' => 200, 'body' => (string) file_get_contents(__DIR__.'/fixtures/kev.json')],
        ];
        $this->installed = [
            ['type' => 'core', 'slug' => 'wordpress', 'name' => 'WordPress', 'version' => '6.9.0', 'file' => ''],
            ['type' => 'plugin', 'slug' => 'contact-form-7', 'name' => 'Contact Form 7', 'version' => '5.8.1', 'file' => 'contact-form-7/wp-contact-form-7.php'],
            ['type' => 'plugin', 'slug' => 'akismet', 'name' => 'Akismet Anti-spam', 'version' => '5.3', 'file' => 'akismet/akismet.php'],
            ['type' => 'theme', 'slug' => 'twentytwentyfive', 'name' => 'Twenty Twenty-Five', 'version' => '1.2', 'file' => 'twentytwentyfive'],
        ];

        add_filter('pre_http_request', [$this, 'fakeHttp'], 10, 3);
        add_filter('ruvelo_security_alerts_inventory', fn (): array => $this->installed);
    }

    /**
     * Answers requests from $this->responses; a streamed download is
     * written to its file, as WordPress would.
     *
     * @param false|array<string, mixed>|\WP_Error $pre
     * @param array<string, mixed> $args
     * @return array<string, mixed>|\WP_Error
     */
    public function fakeHttp($pre, array $args, string $url)
    {
        $this->requests[] = ['url' => $url, 'args' => $args];
        $answer = $this->responses[$url] ?? ['status' => 404, 'body' => ''];
        if (is_wp_error($answer)) {
            return $answer;
        }
        if (! empty($args['stream']) && is_string($args['filename'] ?? null)) {
            file_put_contents($args['filename'], $answer['body']);
        }

        return [
            'headers' => [],
            'body' => ! empty($args['stream']) ? '' : $answer['body'],
            'response' => ['code' => $answer['status'], 'message' => ''],
            'cookies' => [],
            'filename' => $args['filename'] ?? null,
        ];
    }

    protected function withKey(string $key = 'test-key-123'): void
    {
        Settings::update(['wordfence_key' => $key]);
    }

    protected function admin(): int
    {
        $id = self::factory()->user->create(['role' => 'administrator']);
        if (is_multisite()) {
            grant_super_admin($id);
        }
        wp_set_current_user($id);

        return $id;
    }

    /**
     * @return list<string>
     */
    protected function requestedUrls(): array
    {
        return array_column($this->requests, 'url');
    }
}
