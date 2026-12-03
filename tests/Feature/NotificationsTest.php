<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts\Tests\Feature;

use Ruvelo\WP\SecurityAlerts\Checker;
use Ruvelo\WP\SecurityAlerts\Settings;
use Ruvelo\WP\SecurityAlerts\Tests\TestCase;

final class NotificationsTest extends TestCase
{
    /**
     * @return list<object>
     */
    private function sent(): array
    {
        return tests_retrieve_phpmailer_instance()->mock_sent;
    }

    public function test_email_is_off_by_default(): void
    {
        $this->withKey();

        Checker::run();

        $this->assertFalse(Settings::emailEnabled());
        $this->assertSame([], $this->sent());
    }

    public function test_one_email_lists_the_new_findings_exploited_first(): void
    {
        $this->withKey();
        Settings::update(['email' => true]);

        Checker::run();

        $this->assertCount(1, $this->sent());
        $mail = tests_retrieve_phpmailer_instance()->get_sent();
        $this->assertSame(get_option('admin_email'), $mail->to[0][0]);
        $this->assertStringContainsString('3 new vulnerabilities, 1 exploited in the wild', $mail->subject);
        $this->assertLessThan(strpos($mail->body, 'WordPress 6.9.0'), strpos($mail->body, 'Contact Form 7 5.8.1'));
        $this->assertStringContainsString('Fixed in 5.8.2', $mail->body);
    }

    public function test_the_same_finding_is_never_emailed_twice(): void
    {
        $this->withKey();
        Settings::update(['email' => true]);
        Checker::run();
        reset_phpmailer_instance();

        Checker::run();
        Checker::rematch();

        $this->assertSame([], $this->sent());
    }

    public function test_only_what_is_new_is_emailed(): void
    {
        $this->withKey();
        Settings::update(['email' => true]);
        $theme = array_pop($this->installed);
        Checker::run();
        reset_phpmailer_instance();
        $this->installed[] = $theme;

        Checker::run();

        $mail = tests_retrieve_phpmailer_instance()->get_sent();
        $this->assertStringContainsString('1 new vulnerability', $mail->subject);
        $this->assertStringContainsString('Twenty Twenty-Five', $mail->body);
        $this->assertStringNotContainsString('Contact Form 7', $mail->body);
    }

    public function test_findings_seen_while_email_was_off_are_not_sent_later(): void
    {
        $this->withKey();
        Checker::run();
        Settings::update(['email' => true]);

        Checker::run();

        $this->assertSame([], $this->sent());
    }

    public function test_recipients_can_be_set(): void
    {
        $this->withKey();
        Settings::update(['email' => true, 'email_to' => 'ops@example.org, not-an-email, sec@example.org']);

        Checker::run();

        $mail = tests_retrieve_phpmailer_instance()->get_sent();
        $this->assertSame(['ops@example.org', 'sec@example.org'], array_column($mail->to, 0));
    }

    public function test_new_findings_fire_an_action_even_without_email(): void
    {
        $this->withKey();
        $new = [];
        add_action('ruvelo_security_alerts_new_findings', static function (array $findings) use (&$new): void {
            $new = $findings;
        });

        Checker::run();

        $this->assertCount(3, $new);
    }
}
