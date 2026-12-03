<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts;

/**
 * The one-click action for a finding: WordPress's own "update now" link
 * when it knows an update, else the screen where it can be found.
 *
 * @phpstan-import-type Finding from Scanner
 */
final class Links
{
    /**
     * @param Finding $finding
     * @return array{url: string, label: string}|null Null when the current user can't act on it
     */
    public static function action(array $finding): ?array
    {
        $admin = static fn (string $path): string => is_multisite() ? network_admin_url($path) : admin_url($path);

        if ($finding['type'] === 'core') {
            return current_user_can('update_core')
                ? ['url' => $admin('update-core.php'), 'label' => __('Update WordPress', 'ruvelo-security-alerts')]
                : null;
        }

        $isPlugin = $finding['type'] === 'plugin';
        if (! current_user_can($isPlugin ? 'update_plugins' : 'update_themes')) {
            return null;
        }

        $updates = get_site_transient($isPlugin ? 'update_plugins' : 'update_themes');
        $available = is_object($updates) && isset($updates->response) && is_array($updates->response) && isset($updates->response[$finding['file']]);

        if ($available) {
            $url = $isPlugin
                ? wp_nonce_url($admin('update.php?action=upgrade-plugin&plugin='.rawurlencode($finding['file'])), 'upgrade-plugin_'.$finding['file'])
                : wp_nonce_url($admin('update.php?action=upgrade-theme&theme='.rawurlencode($finding['file'])), 'upgrade-theme_'.$finding['file']);

            return ['url' => $url, 'label' => __('Update now', 'ruvelo-security-alerts')];
        }

        if ($finding['fixed'] !== null || $finding['patched']) {
            return ['url' => $admin('update-core.php'), 'label' => __('Check for updates', 'ruvelo-security-alerts')];
        }

        return ['url' => $admin($isPlugin ? 'plugins.php' : 'themes.php'), 'label' => $isPlugin ? __('Manage plugins', 'ruvelo-security-alerts') : __('Manage themes', 'ruvelo-security-alerts')];
    }
}
