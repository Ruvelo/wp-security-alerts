<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts\Admin;

use Ruvelo\WP\SecurityAlerts\Checker;
use Ruvelo\WP\SecurityAlerts\Format;
use Ruvelo\WP\SecurityAlerts\Links;
use Ruvelo\WP\SecurityAlerts\Scanner;
use Ruvelo\WP\SecurityAlerts\Severity;
use Ruvelo\WP\SecurityAlerts\Store;

/**
 * Markup shared by the screen and the dashboard widget. Every method
 * returns escaped HTML.
 *
 * @phpstan-import-type Finding from Scanner
 * @phpstan-import-type Report from Store
 */
final class View
{
    /**
     * @param Finding $finding
     */
    public static function badges(array $finding): string
    {
        $html = '';
        if ($finding['exploited'] !== null) {
            $html .= '<span class="ruvelo-sa-badge ruvelo-sa-tone-exploited">'.esc_html__('Exploited in the wild', 'ruvelo-security-alerts').'</span> ';
        }
        $severity = Severity::from($finding['severity']);
        $label = $severity->label();
        if ($finding['score'] !== null) {
            $label .= ' '.number_format_i18n($finding['score'], 1);
        }

        return $html.'<span class="ruvelo-sa-badge ruvelo-sa-tone-'.esc_attr($severity->value).'">'.esc_html($label).'</span>';
    }

    /**
     * @param Finding $finding
     */
    public static function software(array $finding): string
    {
        $name = $finding['type'] === 'core' ? 'WordPress' : $finding['name'];

        return '<strong>'.esc_html($name).'</strong> <span class="ruvelo-sa-quiet">'.esc_html($finding['installed']).' · '.esc_html(Format::type($finding)).'</span>';
    }

    /**
     * @param Finding $finding
     */
    public static function action(array $finding, bool $primary = true): string
    {
        $action = Links::action($finding);
        if ($action === null) {
            return '';
        }
        $class = $primary && ($finding['fixed'] !== null || $finding['patched']) ? 'button button-primary' : 'button';

        return '<a class="'.esc_attr($class).'" href="'.esc_url($action['url']).'">'.esc_html($action['label'])
            .'<span class="screen-reader-text"> '.esc_html(Format::headline($finding)).'</span></a>';
    }

    /**
     * @param Report $report
     */
    public static function counts(array $report): string
    {
        $counts = Scanner::counts($report['findings']);
        $labels = [
            'exploited' => __('Exploited', 'ruvelo-security-alerts'),
            'critical' => __('Critical', 'ruvelo-security-alerts'),
            'high' => __('High', 'ruvelo-security-alerts'),
            'medium' => __('Medium', 'ruvelo-security-alerts'),
            'low' => __('Low or not rated', 'ruvelo-security-alerts'),
        ];
        $counts['low'] += $counts['not_rated'];

        $html = '<ul class="ruvelo-sa-tiles">';
        foreach ($labels as $key => $label) {
            $tone = $counts[$key] > 0 ? ' ruvelo-sa-tile--'.$key : '';
            $html .= '<li class="ruvelo-sa-tile'.esc_attr($tone).'"><span class="ruvelo-sa-tile-n">'.esc_html(number_format_i18n($counts[$key])).'</span><span class="ruvelo-sa-tile-l">'.esc_html($label).'</span></li>';
        }

        return $html.'</ul>';
    }

    /**
     * One sentence on when the last check ran and what it covered.
     *
     * @param Report $report
     */
    public static function status(array $report): string
    {
        $c = $report['components'];
        $what = sprintf(
            /* translators: 1: number of plugins, 2: number of themes */
            __('WordPress, %1$s and %2$s', 'ruvelo-security-alerts'),
            /* translators: %s: number of plugins */
            sprintf(_n('%s plugin', '%s plugins', (int) ($c['plugin'] ?? 0), 'ruvelo-security-alerts'), number_format_i18n((int) ($c['plugin'] ?? 0))),
            /* translators: %s: number of themes */
            sprintf(_n('%s theme', '%s themes', (int) ($c['theme'] ?? 0), 'ruvelo-security-alerts'), number_format_i18n((int) ($c['theme'] ?? 0)))
        );

        return match ($report['state']) {
            /* translators: 1: what was checked, 2: how long ago */
            'ok', 'stale' => sprintf(__('Checked %1$s %2$s.', 'ruvelo-security-alerts'), $what, Format::ago($report['checked_at'])),
            'no_key' => __('Not checked yet: add your free Wordfence Intelligence API key.', 'ruvelo-security-alerts'),
            'failed' => __('Not checked yet: the vulnerability feed couldn’t be downloaded.', 'ruvelo-security-alerts'),
            default => Checker::running() || wp_next_scheduled(Checker::CRON, ['single']) !== false
                ? __('The first check is running in the background.', 'ruvelo-security-alerts')
                : __('Not checked yet.', 'ruvelo-security-alerts'),
        };
    }

    /**
     * The worst news, for a one-line summary.
     *
     * @param Report $report
     */
    public static function summary(array $report): string
    {
        $count = count($report['findings']);
        if ($count === 0) {
            return in_array($report['state'], ['ok', 'stale'], true) ? __('No known vulnerabilities.', 'ruvelo-security-alerts') : '';
        }
        $exploited = Scanner::counts($report['findings'])['exploited'];
        if ($exploited > 0) {
            /* translators: 1: number of vulnerabilities, 2: number exploited */
            return sprintf(_n('%1$s known vulnerability, %2$s exploited in the wild. Update today.', '%1$s known vulnerabilities, %2$s exploited in the wild. Update today.', $count, 'ruvelo-security-alerts'), number_format_i18n($count), number_format_i18n($exploited));
        }

        /* translators: %s: number of vulnerabilities */
        return sprintf(_n('%s known vulnerability.', '%s known vulnerabilities.', $count, 'ruvelo-security-alerts'), number_format_i18n($count));
    }
}
