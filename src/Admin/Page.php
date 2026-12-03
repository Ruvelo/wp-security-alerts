<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts\Admin;

use Ruvelo\WP\SecurityAlerts\Checker;
use Ruvelo\WP\SecurityAlerts\Format;
use Ruvelo\WP\SecurityAlerts\Plugin;
use Ruvelo\WP\SecurityAlerts\Settings;
use Ruvelo\WP\SecurityAlerts\Store;

/**
 * Tools › Security alerts (network Dashboard › Security alerts on
 * multisite): every open finding, the last check, and the settings.
 *
 * @phpstan-import-type Report from Store
 */
final class Page
{
    public const KEY_HELP = 'https://www.wordfence.com/help/wordfence-intelligence/v3-accessing-and-consuming-the-vulnerability-data-feed/';

    public static function render(): void
    {
        if (! Plugin::canView()) {
            wp_die(esc_html__('Sorry, you are not allowed to view security alerts.', 'ruvelo-security-alerts'), 403);
        }
        $report = Store::report();
        // phpcs:disable WordPress.Security.NonceVerification.Recommended -- Display-only flags set by our own redirects.
        $checking = isset($_GET['checking']) || Checker::running();
        $saved = isset($_GET['saved']);
        // phpcs:enable

        echo '<div class="wrap ruvelo-sa">';
        echo '<h1>'.esc_html__('Security alerts', 'ruvelo-security-alerts').'</h1>';

        if ($saved) {
            echo '<div class="notice notice-success"><p>'.esc_html__('Settings saved.', 'ruvelo-security-alerts').'</p></div>';
        }
        if ($checking) {
            echo '<div class="notice notice-info" role="status"><p>'.esc_html__('Checking in the background. Reload this page in a minute to see the results.', 'ruvelo-security-alerts').'</p></div>';
        }

        echo '<div class="ruvelo-sa-head"><p class="ruvelo-sa-status">'.esc_html(View::status($report)).'</p>';
        if (Settings::wordfenceKey() !== '') {
            echo '<form method="post" action="'.esc_url(admin_url('admin-post.php')).'">';
            echo '<input type="hidden" name="_wpnonce" value="'.esc_attr(wp_create_nonce(Admin::CHECK_ACTION)).'">';
            echo '<input type="hidden" name="action" value="'.esc_attr(Admin::CHECK_ACTION).'"><button type="submit" class="button">'.esc_html__('Check now', 'ruvelo-security-alerts').'</button></form>';
        }
        echo '</div>';

        if (Settings::wordfenceKey() === '') {
            self::keyPanel();
        }
        foreach ($report['problems'] as $problem) {
            echo '<div class="notice notice-warning inline"><p>'.esc_html(Format::problem($problem));
            if ($report['state'] === 'stale') {
                echo ' '.esc_html__('The results below are from the last check that worked.', 'ruvelo-security-alerts');
            }
            echo '</p></div>';
        }

        if (in_array($report['state'], ['ok', 'stale'], true)) {
            echo View::counts($report); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- View escapes.
            self::findings($report);
        }

        self::settings();
        self::credits($report);
        echo '</div>';
    }

    private static function keyPanel(): void
    {
        echo '<div class="ruvelo-sa-panel ruvelo-sa-panel--accent"><h2>'.esc_html__('Add your free Wordfence Intelligence API key', 'ruvelo-security-alerts').'</h2>';
        echo '<p>'.esc_html__('Vulnerability data comes from Wordfence Intelligence, which is free, including for commercial use, but needs an API key. It takes a minute:', 'ruvelo-security-alerts').'</p><ol>';
        echo '<li>'.wp_kses(sprintf(
            /* translators: %s: link to Wordfence */
            __('Sign in or create a free account at %s.', 'ruvelo-security-alerts'),
            '<a href="https://www.wordfence.com/">wordfence.com</a>'
        ), ['a' => ['href' => []]]).'</li>';
        echo '<li>'.esc_html__('In your account, open Integrations and create a Wordfence Intelligence API key.', 'ruvelo-security-alerts').'</li>';
        echo '<li>'.wp_kses(__('Paste it in <a href="#settings">Settings</a> below. The first check starts right away.', 'ruvelo-security-alerts'), ['a' => ['href' => []]]).'</li>';
        echo '</ol><p><a href="'.esc_url(self::KEY_HELP).'">'.esc_html__('Wordfence’s guide to the API', 'ruvelo-security-alerts').'</a></p></div>';
    }

    /**
     * @param Report $report
     */
    private static function findings(array $report): void
    {
        $findings = $report['findings'];
        if ($findings === []) {
            echo '<div class="ruvelo-sa-panel ruvelo-sa-panel--ok"><p><strong>'.esc_html__('No known vulnerabilities.', 'ruvelo-security-alerts').'</strong> '.esc_html__('Nothing installed matches a vulnerability in the feed. The next check runs within a day.', 'ruvelo-security-alerts').'</p></div>';

            return;
        }

        echo '<table class="widefat striped ruvelo-sa-table"><caption class="screen-reader-text">'.esc_html__('Known vulnerabilities, exploited first, then by severity', 'ruvelo-security-alerts').'</caption><thead><tr>';
        foreach ([__('Software', 'ruvelo-security-alerts'), __('Vulnerability', 'ruvelo-security-alerts'), __('Fix', 'ruvelo-security-alerts'), __('Action', 'ruvelo-security-alerts')] as $heading) {
            echo '<th scope="col">'.esc_html($heading).'</th>';
        }
        echo '</tr></thead><tbody>';
        foreach ($findings as $finding) {
            echo '<tr'.($finding['exploited'] !== null ? ' class="is-exploited"' : '').'>';
            echo '<th scope="row">'.View::software($finding).'</th>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- View escapes.
            echo '<td><div class="ruvelo-sa-badges">'.View::badges($finding).'</div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- View escapes.
            echo $finding['link'] !== null
                ? '<a href="'.esc_url($finding['link']).'">'.esc_html($finding['title']).'</a>'
                : esc_html($finding['title']);
            if ($finding['cve'] !== null) {
                echo ' <span class="ruvelo-sa-quiet">'.esc_html($finding['cve']).'</span>';
            }
            if ($finding['exploited'] !== null) {
                echo '<p class="ruvelo-sa-exploited">'.esc_html(Format::exploited($finding)).'</p>';
            }
            echo '</td><td>'.esc_html(Format::fix($finding)).'</td>';
            echo '<td>'.View::action($finding).'</td></tr>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- View escapes.
        }
        echo '</tbody></table>';
    }

    private static function settings(): void
    {
        $settings = Settings::all();
        $canManage = Plugin::canManage();
        echo '<h2 id="settings">'.esc_html__('Settings', 'ruvelo-security-alerts').'</h2>';
        if (! $canManage) {
            echo '<p class="ruvelo-sa-quiet">'.esc_html__('Only administrators can change these settings.', 'ruvelo-security-alerts').'</p>';

            return;
        }

        echo '<form method="post" action="'.esc_url(admin_url('admin-post.php')).'" class="ruvelo-sa-settings">';
        echo '<input type="hidden" name="_wpnonce" value="'.esc_attr(wp_create_nonce(Admin::SAVE_ACTION)).'">';
        echo '<input type="hidden" name="action" value="'.esc_attr(Admin::SAVE_ACTION).'">';
        echo '<table class="form-table" role="presentation"><tbody>';

        echo '<tr><th scope="row"><label for="ruvelo-wordfence-key">'.esc_html__('Wordfence Intelligence API key', 'ruvelo-security-alerts').'</label></th><td>';
        if (Settings::keyFromConstant()) {
            echo '<p>'.wp_kses(sprintf(
                /* translators: %s: a PHP constant name */
                __('Set in wp-config.php with %s.', 'ruvelo-security-alerts'),
                '<code>'.esc_html(Settings::KEY_CONSTANT).'</code>'
            ), ['code' => []]).'</p>';
        } else {
            $has = $settings['wordfence_key'] !== '';
            echo '<input type="password" id="ruvelo-wordfence-key" name="ruvelo_wordfence_key" class="regular-text" autocomplete="off" spellcheck="false" value="" aria-describedby="ruvelo-wordfence-key-help"'
                .($has ? ' placeholder="'.esc_attr__('Saved. Paste a new key to replace it.', 'ruvelo-security-alerts').'"' : '').'>';
            echo '<p class="description" id="ruvelo-wordfence-key-help">'.esc_html__('Free from your Wordfence account (Integrations). It is only sent to Wordfence, to download the feed.', 'ruvelo-security-alerts').'</p>';
            if ($has) {
                echo '<p><label><input type="checkbox" name="ruvelo_remove_key" value="1"> '.esc_html__('Remove the saved key', 'ruvelo-security-alerts').'</label></p>';
            }
        }
        echo '</td></tr>';

        echo '<tr><th scope="row">'.esc_html__('Email', 'ruvelo-security-alerts').'</th><td><fieldset><legend class="screen-reader-text">'.esc_html__('Email', 'ruvelo-security-alerts').'</legend>';
        echo '<label><input type="checkbox" name="ruvelo_email" value="1"'.checked($settings['email'], true, false).'> '.esc_html__('Email me when a check finds a new vulnerability', 'ruvelo-security-alerts').'</label>';
        echo '<p class="description">'.esc_html__('One email per check that finds something new, never the same finding twice.', 'ruvelo-security-alerts').'</p>';
        echo '<p><label for="ruvelo-email-to">'.esc_html__('Send to', 'ruvelo-security-alerts').'</label><br><input type="text" id="ruvelo-email-to" name="ruvelo_email_to" class="regular-text" value="'.esc_attr($settings['email_to']).'" placeholder="'.esc_attr((string) get_site_option('admin_email')).'" aria-describedby="ruvelo-email-to-help"></p>';
        echo '<p class="description" id="ruvelo-email-to-help">'.esc_html__('Leave empty for the administration email address. Separate several addresses with commas.', 'ruvelo-security-alerts').'</p>';
        echo '</fieldset></td></tr>';

        echo '</tbody></table>';
        submit_button(__('Save changes', 'ruvelo-security-alerts'));
        echo '</form>';
    }

    /**
     * @param Report $report
     */
    private static function credits(array $report): void
    {
        echo '<div class="ruvelo-sa-credits"><p>'.wp_kses(
            __('Vulnerability data: <a href="https://www.wordfence.com/threat-intel/">Wordfence Intelligence</a>, under the <a href="https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/">Wordfence Intelligence terms</a>. Exploited in the wild: CISA’s <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">Known Exploited Vulnerabilities catalogue</a>. Only the API key is sent; your plugins, themes and versions are matched on this server.', 'ruvelo-security-alerts'),
            ['a' => ['href' => []]]
        ).'</p>';

        $notices = [];
        $data = Store::data();
        foreach ($report['findings'] as $finding) {
            foreach ((array) ($data['records'][$finding['id']]['copyrights'] ?? []) as $copyright) {
                if (is_array($copyright) && is_string($copyright['notice'] ?? null)) {
                    $notices[$copyright['notice']] = is_string($copyright['license_url'] ?? null) ? $copyright['license_url'] : '';
                }
            }
        }
        foreach ($notices as $notice => $url) {
            echo '<p>'.esc_html($notice);
            if ($url !== '') {
                echo ' <a href="'.esc_url($url).'">'.esc_html__('License', 'ruvelo-security-alerts').'</a>';
            }
            echo '</p>';
        }
        echo '</div>';
    }
}
