<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts\Admin;

use Ruvelo\WP\SecurityAlerts\Checker;
use Ruvelo\WP\SecurityAlerts\Plugin;
use Ruvelo\WP\SecurityAlerts\Settings;

/**
 * The admin side: the Security alerts screen, the dashboard widget, and the
 * two form handlers ("Check now" and the settings). Screens only read what
 * the last check stored; they never make a request.
 */
final class Admin
{
    public const CHECK_ACTION = 'ruvelo_security_alerts_check';

    public const SAVE_ACTION = 'ruvelo_security_alerts_settings';

    private static string $hook = '';

    public static function register(): void
    {
        add_action(is_multisite() ? 'network_admin_menu' : 'admin_menu', [self::class, 'menu']);
        add_action('wp_dashboard_setup', [Dashboard::class, 'register']);
        add_action('wp_network_dashboard_setup', [Dashboard::class, 'register']);
        add_action('admin_enqueue_scripts', [self::class, 'assets']);
        add_action('admin_post_'.self::CHECK_ACTION, [self::class, 'handleCheck']);
        add_action('admin_post_'.self::SAVE_ACTION, [self::class, 'handleSave']);
        add_filter((is_multisite() ? 'network_admin_' : '').'plugin_action_links_'.plugin_basename(RUVELO_SECURITY_ALERTS_FILE), [self::class, 'actionLinks']);
    }

    public static function menu(): void
    {
        $title = __('Security alerts', 'ruvelo-security-alerts');
        if (is_multisite()) {
            self::$hook = (string) add_submenu_page('index.php', $title, $title, 'update_plugins', Plugin::SLUG, [Page::class, 'render']);

            return;
        }
        self::$hook = (string) add_management_page($title, $title, 'update_plugins', Plugin::SLUG, [Page::class, 'render']);
    }

    public static function assets(string $hook): void
    {
        if ($hook !== 'index.php' && $hook !== self::$hook) {
            return;
        }
        wp_enqueue_style(Plugin::SLUG, RUVELO_SECURITY_ALERTS_URL.'assets/css/admin.css', [], RUVELO_SECURITY_ALERTS_VERSION);
    }

    /**
     * @param array<string, string> $links
     * @return array<string, string>
     */
    public static function actionLinks(array $links): array
    {
        return ['ruvelo_security_alerts' => '<a href="'.esc_url(Plugin::pageUrl()).'">'.esc_html__('Security alerts', 'ruvelo-security-alerts').'</a>'] + $links;
    }

    public static function handleCheck(): void
    {
        check_admin_referer(self::CHECK_ACTION);
        if (! Plugin::canView()) {
            wp_die(esc_html__('Sorry, you are not allowed to run security checks.', 'ruvelo-security-alerts'), 403);
        }
        Checker::checkNow();
        self::redirect(['checking' => 1]);
    }

    public static function handleSave(): void
    {
        check_admin_referer(self::SAVE_ACTION);
        if (! Plugin::canManage()) {
            wp_die(esc_html__('Sorry, you are not allowed to change these settings.', 'ruvelo-security-alerts'), 403);
        }

        $before = Settings::wordfenceKey();
        $values = [
            'email' => isset($_POST['ruvelo_email']),
            'email_to' => isset($_POST['ruvelo_email_to']) ? sanitize_text_field(wp_unslash($_POST['ruvelo_email_to'])) : '',
        ];
        $key = isset($_POST['ruvelo_wordfence_key']) ? sanitize_text_field(wp_unslash($_POST['ruvelo_wordfence_key'])) : '';
        if ($key !== '') {
            $values['wordfence_key'] = $key;
        }
        if (isset($_POST['ruvelo_remove_key'])) {
            $values['wordfence_key'] = '';
        }
        Settings::update($values);

        $args = ['saved' => 1];
        if (Settings::wordfenceKey() !== $before) {
            // A new key: check with it straight away.
            Checker::checkNow();
            $args['checking'] = 1;
        }
        self::redirect($args);
    }

    /**
     * @param array<string, int> $args
     */
    private static function redirect(array $args): void
    {
        wp_safe_redirect(add_query_arg($args, Plugin::pageUrl()));
        if (! (defined('RUVELO_SECURITY_ALERTS_TESTS') && RUVELO_SECURITY_ALERTS_TESTS)) {
            exit;
        }
    }
}
