<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts\Admin;

use Ruvelo\WP\SecurityAlerts\Plugin;
use Ruvelo\WP\SecurityAlerts\Settings;
use Ruvelo\WP\SecurityAlerts\Store;

/**
 * The Security alerts dashboard widget: the counts and the worst findings,
 * from the stored report. No request, no work beyond reading one option.
 */
final class Dashboard
{
    private const SHOWN = 3;

    public static function register(): void
    {
        if (! Plugin::canView()) {
            return;
        }
        wp_add_dashboard_widget('ruvelo_security_alerts', __('Security alerts', 'ruvelo-security-alerts'), [self::class, 'render']);
    }

    public static function render(): void
    {
        $report = Store::report();
        echo '<div class="ruvelo-sa ruvelo-sa-widget">';

        if (Settings::wordfenceKey() === '') {
            echo '<p>'.esc_html__('Add your free Wordfence Intelligence API key to start checking WordPress, your plugins and themes for known vulnerabilities.', 'ruvelo-security-alerts').'</p>';
            echo '<p><a class="button button-primary" href="'.esc_url(Plugin::pageUrl().'#settings').'">'.esc_html__('Add your free key', 'ruvelo-security-alerts').'</a></p></div>';

            return;
        }

        $summary = View::summary($report);
        if ($summary !== '') {
            echo '<p class="ruvelo-sa-summary'.($report['findings'] !== [] ? ' has-findings' : '').'"><strong>'.esc_html($summary).'</strong></p>';
        }
        if ($report['findings'] !== []) {
            echo View::counts($report); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- View escapes.
            echo '<ul class="ruvelo-sa-widget-list">';
            foreach (array_slice($report['findings'], 0, self::SHOWN) as $finding) {
                echo '<li><div>'.View::software($finding).'</div><div class="ruvelo-sa-badges">'.View::badges($finding).'</div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- View escapes.
                echo '<div class="ruvelo-sa-widget-title">'.esc_html($finding['title']).'</div>';
                echo '<div class="ruvelo-sa-widget-action">'.View::action($finding).'</div></li>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- View escapes.
            }
            echo '</ul>';
        }
        echo '<p class="ruvelo-sa-quiet">'.esc_html(View::status($report)).'</p>';

        $more = count($report['findings']) - self::SHOWN;
        $label = $more > 0
            /* translators: %s: number of other findings */
            ? sprintf(_n('See %s more', 'See all %s more', $more, 'ruvelo-security-alerts'), number_format_i18n($more))
            : __('Open Security alerts', 'ruvelo-security-alerts');
        echo '<p class="ruvelo-sa-widget-foot"><a href="'.esc_url(Plugin::pageUrl()).'">'.esc_html($label).'</a></p></div>';
    }
}
