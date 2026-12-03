<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts\Admin;

use Ruvelo\WP\SecurityAlerts\Plugin;
use Ruvelo\WP\SecurityAlerts\Scanner;
use Ruvelo\WP\SecurityAlerts\Settings;
use Ruvelo\WP\SecurityAlerts\Store;

/**
 * A Site Health test that reads the last check's report: critical for
 * exploited, critical or high findings, recommended for the rest or when
 * no check has worked yet.
 */
final class SiteHealth
{
    /**
     * @param array<string, mixed> $tests
     * @return array<string, mixed>
     */
    public static function register(array $tests): array
    {
        $tests['direct']['ruvelo_security_alerts'] = [
            'label' => __('Known vulnerabilities in WordPress, plugins and themes', 'ruvelo-security-alerts'),
            'test' => [self::class, 'test'],
        ];

        return $tests;
    }

    /**
     * @return array{label: string, status: string, badge: array{label: string, color: string}, description: string, actions: string, test: string}
     */
    public static function test(): array
    {
        $report = Store::report();
        $findings = $report['findings'];
        $counts = Scanner::counts($findings);
        $link = '<p><a href="'.esc_url(Plugin::pageUrl()).'">'.esc_html__('Open Security alerts', 'ruvelo-security-alerts').'</a></p>';
        $result = [
            'label' => __('No known vulnerabilities in WordPress, plugins or themes', 'ruvelo-security-alerts'),
            'status' => 'good',
            'badge' => ['label' => __('Security', 'ruvelo-security-alerts'), 'color' => 'blue'],
            'description' => '<p>'.esc_html(View::status($report)).'</p>',
            'actions' => $link,
            'test' => 'ruvelo_security_alerts',
        ];

        if (Settings::wordfenceKey() === '') {
            return ['label' => __('Vulnerability checks need a free Wordfence Intelligence API key', 'ruvelo-security-alerts'), 'status' => 'recommended',
                'description' => '<p>'.esc_html__('Ruvelo Security Alerts checks WordPress, plugins and themes against Wordfence Intelligence, which needs a free API key.', 'ruvelo-security-alerts').'</p>',
                'actions' => '<p><a href="'.esc_url(Plugin::pageUrl().'#settings').'">'.esc_html__('Add your free key', 'ruvelo-security-alerts').'</a></p>'] + $result;
        }

        if ($findings !== []) {
            $serious = $counts['exploited'] + $counts['critical'] + $counts['high'] > 0;
            $result['status'] = $serious ? 'critical' : 'recommended';
            $result['badge']['color'] = $serious ? 'red' : 'orange';
            $result['label'] = $counts['exploited'] > 0
                ? __('A plugin, theme or WordPress itself has a vulnerability that is being exploited', 'ruvelo-security-alerts')
                : __('A plugin, theme or WordPress itself has a known vulnerability', 'ruvelo-security-alerts');
            $result['description'] = '<p>'.esc_html(View::summary($report)).'</p><p>'.esc_html(View::status($report)).'</p>';

            return $result;
        }

        if (! in_array($report['state'], ['ok', 'stale'], true)) {
            $result['status'] = 'recommended';
            $result['label'] = __('WordPress, plugins and themes haven’t been checked for vulnerabilities yet', 'ruvelo-security-alerts');
        }

        return $result;
    }
}
