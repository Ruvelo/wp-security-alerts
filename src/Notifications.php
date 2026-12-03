<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts;

/**
 * The optional email: one message listing the findings that are new since
 * the last check, exploited first. Off by default. Each finding is emailed
 * at most once; if it goes away (the plugin is updated) and comes back, it
 * is new again.
 *
 * @phpstan-import-type Finding from Scanner
 */
final class Notifications
{
    /**
     * @param list<Finding> $findings Every current finding
     */
    public static function notify(array $findings): void
    {
        $seen = array_fill_keys(Store::seen(), true);
        $new = array_values(array_filter($findings, static fn (array $f): bool => ! isset($seen[$f['key']])));
        Store::saveSeen(array_column($findings, 'key'));

        if ($new === []) {
            return;
        }

        /**
         * Fires once for the findings a check sees for the first time,
         * whether or not the email is on: hook other channels here.
         *
         * @param list<Finding> $new
         */
        do_action('ruvelo_security_alerts_new_findings', $new);

        if (Settings::emailEnabled()) {
            self::send($new);
        }
    }

    /**
     * @param list<Finding> $findings
     */
    public static function send(array $findings): bool
    {
        $to = Settings::recipients();
        if ($to === [] || $findings === []) {
            return false;
        }

        $site = wp_specialchars_decode(is_multisite() ? (string) get_network()?->site_name : get_bloginfo('name'), ENT_QUOTES);
        $exploited = count(array_filter($findings, static fn (array $f): bool => $f['exploited'] !== null));
        $subject = $exploited > 0
            /* translators: 1: site name, 2: number of new vulnerabilities, 3: how many of them are exploited */
            ? sprintf(_n('[%1$s] %2$d new vulnerability, %3$d exploited in the wild', '[%1$s] %2$d new vulnerabilities, %3$d exploited in the wild', count($findings), 'ruvelo-security-alerts'), $site, count($findings), $exploited)
            /* translators: 1: site name, 2: number of new vulnerabilities */
            : sprintf(_n('[%1$s] %2$d new vulnerability in your plugins, themes or WordPress', '[%1$s] %2$d new vulnerabilities in your plugins, themes or WordPress', count($findings), 'ruvelo-security-alerts'), $site, count($findings));

        $lines = [
            __('A daily check found new known vulnerabilities in software installed on your site.', 'ruvelo-security-alerts'),
            '',
        ];
        foreach ($findings as $finding) {
            $lines[] = '* '.Format::headline($finding);
            $lines[] = '  '.$finding['title'];
            $lines[] = '  '.Format::fix($finding);
            if ($finding['link'] !== null) {
                $lines[] = '  '.$finding['link'];
            }
            $lines[] = '';
        }
        /* translators: %s: link to the Security alerts screen */
        $lines[] = sprintf(__('Update links and every open finding: %s', 'ruvelo-security-alerts'), Plugin::pageUrl());
        $lines[] = '';
        $lines[] = __('Vulnerability data: Wordfence Intelligence. Exploited in the wild: CISA KEV.', 'ruvelo-security-alerts');
        /* translators: %s: link to the settings */
        $lines[] = sprintf(__('You get this email because security alert emails are on. Turn them off: %s', 'ruvelo-security-alerts'), Plugin::pageUrl().'#settings');

        /**
         * Filters the email before it is sent.
         *
         * @param array{to: list<string>, subject: string, message: string} $email
         * @param list<Finding> $findings
         */
        $email = apply_filters('ruvelo_security_alerts_email', ['to' => $to, 'subject' => $subject, 'message' => implode("\n", $lines)], $findings);

        return wp_mail($email['to'], $email['subject'], $email['message']);
    }
}
