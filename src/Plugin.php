<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts;

/**
 * Wires the plugin into WordPress. The only outgoing requests are the
 * feed downloads in Checker, and they only ever run from WP-Cron or WP-CLI.
 */
final class Plugin
{
    public const SLUG = 'ruvelo-security-alerts';

    private static bool $booted = false;

    public static function boot(): void
    {
        if (self::$booted) {
            return;
        }
        self::$booted = true;

        add_action(Checker::CRON, [self::class, 'cron']);
        add_action('init', [Install::class, 'schedule']);

        // Something was installed, updated or removed: match again, locally.
        foreach (['upgrader_process_complete', 'activated_plugin', 'deleted_plugin', 'switch_theme', 'deleted_theme', '_core_updated_successfully'] as $hook) {
            add_action($hook, [Checker::class, 'queueRematch']);
        }

        add_filter('site_status_tests', [Admin\SiteHealth::class, 'register']);

        if (is_admin()) {
            Admin\Admin::register();
        }
        if (defined('WP_CLI') && WP_CLI) {
            Cli\Command::register();
        }
    }

    public static function cron(): void
    {
        Checker::run();
    }

    /**
     * Who sees the findings: whoever can update plugins (on multisite,
     * super admins).
     */
    public static function canView(): bool
    {
        return current_user_can('update_plugins');
    }

    /**
     * Who can change the settings.
     */
    public static function canManage(): bool
    {
        return current_user_can(is_multisite() ? 'manage_network_options' : 'manage_options');
    }

    /**
     * Tools › Security alerts; on multisite, the network admin's Dashboard.
     */
    public static function pageUrl(): string
    {
        return is_multisite()
            ? network_admin_url('index.php?page='.self::SLUG)
            : admin_url('tools.php?page='.self::SLUG);
    }
}
