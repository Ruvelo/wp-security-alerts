<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts\Cli;

use Ruvelo\WP\SecurityAlerts\Checker;
use Ruvelo\WP\SecurityAlerts\Format;
use Ruvelo\WP\SecurityAlerts\Scanner;
use Ruvelo\WP\SecurityAlerts\Store;
use WP_CLI;

/**
 * Checks WordPress, plugins and themes for known vulnerabilities.
 *
 * @phpstan-import-type Report from Store
 */
final class Command
{
    public static function register(): void
    {
        WP_CLI::add_command('ruvelo-security-alerts', self::class);
    }

    /**
     * Downloads the feeds now and checks everything installed.
     *
     * ## OPTIONS
     *
     * [--format=<format>]
     * : table, json or csv.
     * ---
     * default: table
     * ---
     *
     * @param list<string> $args
     * @param array<string, string> $assoc
     */
    public function check(array $args, array $assoc): void
    {
        $this->show(Checker::run(), $assoc['format'] ?? 'table');
    }

    /**
     * Lists what the last check found, without downloading anything.
     *
     * ## OPTIONS
     *
     * [--format=<format>]
     * : table, json or csv.
     * ---
     * default: table
     * ---
     *
     * @subcommand list
     *
     * @param list<string> $args
     * @param array<string, string> $assoc
     */
    public function list_(array $args, array $assoc): void
    {
        $this->show(Store::report(), $assoc['format'] ?? 'table');
    }

    /**
     * @param Report $report
     */
    private function show(array $report, string $format): void
    {
        foreach ($report['problems'] as $problem) {
            WP_CLI::warning(Format::problem($problem));
        }
        if ($report['state'] === 'failed') {
            WP_CLI::error('No results yet: the vulnerability feed couldn’t be downloaded.');
        }
        if ($report['state'] === 'no_key') {
            WP_CLI::error('Add your free Wordfence Intelligence API key first: Tools › Security alerts, or define RUVELO_SECURITY_ALERTS_WORDFENCE_KEY.');
        }

        $rows = array_map(static fn (array $f): array => [
            'software' => $f['type'] === 'core' ? 'WordPress' : $f['name'],
            'type' => $f['type'],
            'installed' => $f['installed'],
            'severity' => $f['severity'],
            'exploited' => $f['exploited'] !== null ? $f['exploited']['date_added'] : '',
            'fixed' => $f['fixed'] ?? '',
            'cve' => $f['cve'] ?? '',
            'title' => $f['title'],
        ], $report['findings']);

        if ($rows === [] && $format === 'table') {
            WP_CLI::success(in_array($report['state'], ['ok', 'stale'], true) ? 'No known vulnerabilities.' : 'Nothing checked yet.');

            return;
        }
        WP_CLI\Utils\format_items($format, $rows, ['software', 'type', 'installed', 'severity', 'exploited', 'fixed', 'cve', 'title']);
        if ($format === 'table') {
            $counts = Scanner::counts($report['findings']);
            WP_CLI::log(sprintf('%d findings, %d exploited in the wild.', count($rows), $counts['exploited']));
        }
    }
}
