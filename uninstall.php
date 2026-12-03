<?php

/**
 * Runs when the plugin is deleted from the Plugins screen: removes the
 * schedule, the settings and every stored result. Nothing is kept.
 */

declare(strict_types=1);

if (! defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

wp_clear_scheduled_hook('ruvelo_security_alerts_check');
wp_clear_scheduled_hook('ruvelo_security_alerts_check', ['single']);

foreach (['ruvelo_security_alerts_settings', 'ruvelo_security_alerts_report', 'ruvelo_security_alerts_data', 'ruvelo_security_alerts_seen'] as $ruvelo_option) {
    delete_site_option($ruvelo_option);
}
delete_site_transient('ruvelo_security_alerts_running');
