<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts;

/**
 * The plugin's few settings. They are network-wide on multisite, because
 * plugins and themes are too, so they live in site options (which are plain
 * options on a single site).
 */
final class Settings
{
    public const OPTION = 'ruvelo_security_alerts_settings';

    /** Define this in wp-config.php to keep the key out of the database. */
    public const KEY_CONSTANT = 'RUVELO_SECURITY_ALERTS_WORDFENCE_KEY';

    /**
     * @return array{wordfence_key: string, email: bool, email_to: string}
     */
    public static function all(): array
    {
        $stored = get_site_option(self::OPTION, []);
        $stored = is_array($stored) ? $stored : [];

        return [
            'wordfence_key' => is_string($stored['wordfence_key'] ?? null) ? $stored['wordfence_key'] : '',
            'email' => ! empty($stored['email']),
            'email_to' => is_string($stored['email_to'] ?? null) ? $stored['email_to'] : '',
        ];
    }

    /**
     * @param array<string, mixed> $values
     */
    public static function update(array $values): void
    {
        $settings = self::all();
        if (array_key_exists('wordfence_key', $values)) {
            $settings['wordfence_key'] = self::cleanKey((string) $values['wordfence_key']);
        }
        if (array_key_exists('email', $values)) {
            $settings['email'] = (bool) $values['email'];
        }
        if (array_key_exists('email_to', $values)) {
            $settings['email_to'] = self::cleanEmails((string) $values['email_to']);
        }
        update_site_option(self::OPTION, $settings);
    }

    /**
     * The Wordfence Intelligence API key: the constant wins over the setting.
     */
    public static function wordfenceKey(): string
    {
        if (defined(self::KEY_CONSTANT)) {
            $key = constant(self::KEY_CONSTANT);

            return is_string($key) ? self::cleanKey($key) : '';
        }

        /**
         * Lets a site supply the key from elsewhere (an environment variable, a secrets manager).
         *
         * @param string $key
         */
        $key = apply_filters('ruvelo_security_alerts_wordfence_key', self::all()['wordfence_key']);

        return is_string($key) ? self::cleanKey($key) : '';
    }

    public static function keyFromConstant(): bool
    {
        return defined(self::KEY_CONSTANT);
    }

    public static function emailEnabled(): bool
    {
        return self::all()['email'];
    }

    /**
     * Who gets the email: the addresses in the settings, or the site's
     * (the network's, on multisite) administration email address.
     *
     * @return list<string>
     */
    public static function recipients(): array
    {
        $configured = self::all()['email_to'];
        $list = $configured !== '' ? explode(',', $configured) : [(string) get_site_option('admin_email')];
        $list = array_values(array_filter(array_map('trim', $list), static fn (string $email): bool => is_email($email) !== false));

        /**
         * Filters who gets the security alerts email.
         *
         * @param list<string> $list
         */
        $list = apply_filters('ruvelo_security_alerts_email_recipients', $list);

        return is_array($list) ? array_values(array_filter($list, 'is_string')) : [];
    }

    private static function cleanKey(string $key): string
    {
        return (string) preg_replace('/[^A-Za-z0-9._\-]/', '', trim($key));
    }

    private static function cleanEmails(string $value): string
    {
        $emails = array_filter(array_map(static fn (string $email): string => sanitize_email(trim($email)), explode(',', $value)));

        return implode(', ', array_unique($emails));
    }
}
