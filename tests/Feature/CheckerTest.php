<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts\Tests\Feature;

use Ruvelo\WP\SecurityAlerts\Checker;
use Ruvelo\WP\SecurityAlerts\Feed\KevCatalogue;
use Ruvelo\WP\SecurityAlerts\Feed\WordfenceFeed;
use Ruvelo\WP\SecurityAlerts\Store;
use Ruvelo\WP\SecurityAlerts\Tests\TestCase;
use WP_Error;

final class CheckerTest extends TestCase
{
    public function test_without_a_key_nothing_is_requested(): void
    {
        $report = Checker::run();

        $this->assertSame('no_key', $report['state']);
        $this->assertSame([], $report['findings']);
        $this->assertSame([], $this->requests);
    }

    public function test_exploited_flaws_come_first_then_by_severity(): void
    {
        $this->withKey();

        $report = Checker::run();

        $this->assertSame('ok', $report['state']);
        $this->assertSame([], $report['problems']);
        $this->assertSame(['contact-form-7', 'wordpress', 'twentytwentyfive'], array_column($report['findings'], 'slug'));

        [$cf7, $core, $theme] = $report['findings'];
        $this->assertSame(['date_added' => '2099-01-05', 'due_date' => '2099-01-26', 'ransomware' => true], $cf7['exploited']);
        $this->assertSame('high', $cf7['severity']);
        $this->assertSame('5.8.2', $cf7['fixed']);
        $this->assertSame('CVE-2099-0001', $cf7['cve']);
        $this->assertStringStartsWith('https://www.wordfence.com/', (string) $cf7['link']);

        $this->assertNull($core['exploited']);
        $this->assertSame('critical', $core['severity']);
        $this->assertSame('6.9.1', $core['fixed']);

        $this->assertSame('medium', $theme['severity']);
        $this->assertNull($theme['fixed']);
        $this->assertFalse($theme['patched']);

        $this->assertSame(['core' => 1, 'plugin' => 2, 'theme' => 1], $report['components']);
        $this->assertEquals($report, Store::report());
    }

    public function test_only_the_api_key_leaves_the_site(): void
    {
        $this->withKey('abc-123');

        Checker::run();

        $this->assertSame([WordfenceFeed::URL, KevCatalogue::URL], $this->requestedUrls());
        [$feed, $kev] = $this->requests;
        $this->assertSame('Bearer abc-123', $feed['args']['headers']['Authorization']);
        $this->assertArrayNotHasKey('Authorization', $kev['args']['headers']);
        foreach ($this->requests as $request) {
            $this->assertSame('GET', $request['args']['method']);
            $this->assertEmpty($request['args']['body']);
            $this->assertStringNotContainsString((string) wp_parse_url(home_url(), PHP_URL_HOST), $request['args']['user-agent']);
            $this->assertStringNotContainsString('contact-form-7', $request['url']);
        }
    }

    public function test_the_downloaded_feed_is_deleted(): void
    {
        $this->withKey();
        Checker::run();

        $this->assertFileDoesNotExist((string) $this->requests[0]['args']['filename']);
    }

    public function test_a_gzipped_feed_is_read(): void
    {
        $this->withKey();
        $this->responses[WordfenceFeed::URL]['body'] = (string) gzencode((string) file_get_contents(dirname(__DIR__).'/fixtures/wordfence.json'));

        $this->assertCount(3, Checker::run()['findings']);
    }

    public function test_a_refused_key_is_reported_and_nothing_else_is_requested(): void
    {
        $this->withKey();
        $this->responses[WordfenceFeed::URL] = ['status' => 401, 'body' => '{"errors":[]}'];

        $report = Checker::run();

        $this->assertSame('failed', $report['state']);
        $this->assertSame('unauthorized', $report['problems'][0]['reason']);
        $this->assertSame([WordfenceFeed::URL], $this->requestedUrls());
    }

    public function test_a_failed_download_keeps_the_last_results(): void
    {
        $this->withKey();
        Checker::run();
        $this->responses[WordfenceFeed::URL] = new WP_Error('http_request_failed', 'cURL error 28: timed out');

        $report = Checker::run();

        $this->assertSame('stale', $report['state']);
        $this->assertSame('http', $report['problems'][0]['reason']);
        $this->assertCount(3, $report['findings']);
    }

    public function test_rate_limiting_is_named(): void
    {
        $this->withKey();
        $this->responses[WordfenceFeed::URL] = ['status' => 429, 'body' => ''];

        $this->assertSame('rate_limited', Checker::run()['problems'][0]['reason']);
    }

    public function test_an_unreadable_feed_is_a_problem_not_a_crash(): void
    {
        $this->withKey();
        $this->responses[WordfenceFeed::URL] = ['status' => 200, 'body' => '<html>Not JSON</html>'];

        $report = Checker::run();

        $this->assertSame('failed', $report['state']);
        $this->assertSame('unreadable', $report['problems'][0]['reason']);
    }

    public function test_without_cisa_the_findings_are_still_shown(): void
    {
        $this->withKey();
        $this->responses[KevCatalogue::URL] = ['status' => 503, 'body' => ''];

        $report = Checker::run();

        $this->assertSame('ok', $report['state']);
        $this->assertSame('kev', $report['problems'][0]['source']);
        $this->assertCount(3, $report['findings']);
        $this->assertSame([null, null, null], array_column($report['findings'], 'exploited'));
        $this->assertSame('wordpress', $report['findings'][0]['slug'], 'Critical first when nothing is known to be exploited.');
    }

    public function test_only_records_about_installed_software_are_kept(): void
    {
        $this->withKey();
        Checker::run();

        $this->assertEqualsCanonicalizing(
            ['11111111-1111-4111-8111-111111111111', '22222222-2222-4222-8222-222222222222', '33333333-3333-4333-8333-333333333333', '44444444-4444-4444-8444-444444444444'],
            array_keys(Store::data()['records'])
        );
    }

    public function test_updating_a_plugin_rematches_without_any_request(): void
    {
        $this->withKey();
        Checker::run();
        $this->requests = [];
        $this->installed[1]['version'] = '5.8.4';

        $report = Checker::rematch();

        $this->assertSame([], $this->requests);
        $this->assertSame(['wordpress', 'twentytwentyfive'], array_column($report['findings'], 'slug'));
        $this->assertFalse(wp_next_scheduled(Checker::CRON, ['single']));
    }

    public function test_installing_something_new_schedules_a_full_check(): void
    {
        $this->withKey();
        Checker::run();
        $this->installed[] = ['type' => 'plugin', 'slug' => 'brand-new', 'name' => 'Brand New', 'version' => '1.0', 'file' => 'brand-new/brand-new.php'];

        Checker::rematch();

        $this->assertNotFalse(wp_next_scheduled(Checker::CRON, ['single']));
    }

    public function test_the_cron_hook_runs_a_check(): void
    {
        $this->withKey();

        do_action(Checker::CRON, 'single');

        $this->assertSame('ok', Store::report()['state']);
    }

    public function test_two_checks_never_run_at_once(): void
    {
        $this->withKey();
        set_site_transient('ruvelo_security_alerts_running', time(), 60);

        Checker::run();

        $this->assertSame([], $this->requests);
    }

    public function test_the_key_can_come_from_a_filter(): void
    {
        add_filter('ruvelo_security_alerts_wordfence_key', static fn (): string => 'from-filter');

        Checker::run();

        $this->assertSame('Bearer from-filter', $this->requests[0]['args']['headers']['Authorization']);
    }
}
