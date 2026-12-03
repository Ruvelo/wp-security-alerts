<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts;

/**
 * What is installed: WordPress itself, every plugin and every theme, active
 * or not (an inactive plugin's files can still be reached). This never
 * leaves the server: findings are matched locally.
 *
 * @phpstan-type Component array{type: string, slug: string, name: string, version: string, file: string}
 */
final class Inventory
{
    /**
     * @return list<Component>
     */
    public static function collect(): array
    {
        if (! function_exists('get_plugins')) {
            require_once ABSPATH.'wp-admin/includes/plugin.php';
        }

        $components = [[
            'type' => 'core',
            'slug' => 'wordpress',
            'name' => 'WordPress',
            'version' => (string) wp_get_wp_version(),
            'file' => '',
        ]];

        $updates = get_site_transient('update_plugins');
        foreach (get_plugins() as $file => $data) {
            $components[] = [
                'type' => 'plugin',
                'slug' => self::pluginSlug((string) $file, $updates),
                'name' => (string) ($data['Name'] ?? $file),
                'version' => (string) ($data['Version'] ?? ''),
                'file' => (string) $file,
            ];
        }

        foreach (wp_get_themes() as $stylesheet => $theme) {
            $components[] = [
                'type' => 'theme',
                'slug' => (string) $stylesheet,
                'name' => (string) $theme->get('Name'),
                'version' => (string) $theme->get('Version'),
                'file' => (string) $stylesheet,
            ];
        }

        /**
         * Filters what is checked: add software WordPress doesn't list, or
         * leave something out.
         *
         * @param list<Component> $components
         */
        $components = apply_filters('ruvelo_security_alerts_inventory', $components);

        $clean = [];
        foreach (is_array($components) ? $components : [] as $component) {
            if (! is_array($component) || ! in_array($component['type'] ?? null, ['core', 'plugin', 'theme'], true)) {
                continue;
            }
            $slug = strtolower(trim((string) ($component['slug'] ?? '')));
            $version = trim((string) ($component['version'] ?? ''));
            if ($slug === '' || $version === '') {
                continue;
            }
            $clean[] = [
                'type' => (string) $component['type'],
                'slug' => $slug,
                'name' => (string) ($component['name'] ?? $slug),
                'version' => $version,
                'file' => (string) ($component['file'] ?? ''),
            ];
        }

        return $clean;
    }

    /**
     * "type:slug" for each component, the keys used to keep only the
     * feed's records that concern this site.
     *
     * @param list<Component> $components
     * @return list<string>
     */
    public static function keys(array $components): array
    {
        return array_values(array_unique(array_map(static fn (array $c): string => $c['type'].':'.$c['slug'], $components)));
    }

    /**
     * The WordPress.org slug, which is what Wordfence uses: from the update
     * check when WordPress knows it, else the plugin's folder (or file) name.
     */
    private static function pluginSlug(string $file, mixed $updates): string
    {
        if (is_object($updates)) {
            foreach (['response', 'no_update'] as $list) {
                $item = $updates->{$list}[$file] ?? null;
                if (is_object($item) && isset($item->slug) && is_string($item->slug) && $item->slug !== '') {
                    return $item->slug;
                }
                if (is_array($item) && is_string($item['slug'] ?? null) && $item['slug'] !== '') {
                    return $item['slug'];
                }
            }
        }
        $dir = dirname($file);

        return $dir !== '.' ? $dir : basename($file, '.php');
    }
}
