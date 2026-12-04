<?php

/**
 * Plugin Name:       Ruvelo Security Alerts
 * Plugin URI:        https://github.com/Ruvelo/wp-security-alerts
 * Description:       Know when WordPress, a plugin or a theme on your site has a known vulnerability. Exploited flaws first, each with the version that fixes it.
 * Version:           1.0.0
 * Requires at least: 7.0
 * Requires PHP:      8.2
 * Author:            Ruvelo
 * Author URI:        https://github.com/Ruvelo
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       ruvelo-security-alerts
 * Domain Path:       /languages
 * Network:           true
 */

declare(strict_types=1);
use Ruvelo\WP\SecurityAlerts\Install;
use Ruvelo\WP\SecurityAlerts\Plugin;

if (! defined('ABSPATH')) {
    exit;
}

define('RUVELO_SECURITY_ALERTS_VERSION', '1.0.0');
define('RUVELO_SECURITY_ALERTS_FILE', __FILE__);
define('RUVELO_SECURITY_ALERTS_DIR', plugin_dir_path(__FILE__));
define('RUVELO_SECURITY_ALERTS_URL', plugin_dir_url(__FILE__));

// A tiny PSR-4 loader, so the plugin works from a zip without Composer.
spl_autoload_register(static function (string $class): void {
    $prefix = 'Ruvelo\\WP\\SecurityAlerts\\';
    if (! str_starts_with($class, $prefix)) {
        return;
    }
    $file = RUVELO_SECURITY_ALERTS_DIR.'src/'.str_replace('\\', '/', substr($class, strlen($prefix))).'.php';
    if (is_readable($file)) {
        require $file;
    }
});

register_activation_hook(__FILE__, [Install::class, 'activate']);
register_deactivation_hook(__FILE__, [Install::class, 'deactivate']);

Plugin::boot();
