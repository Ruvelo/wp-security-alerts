<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts;

/**
 * Words for findings and problems, shared by the screens and the email.
 *
 * @phpstan-import-type Finding from Scanner
 * @phpstan-import-type Problem from Store
 */
final class Format
{
    /**
     * @param Finding $finding
     */
    public static function type(array $finding): string
    {
        return match ($finding['type']) {
            'core' => __('WordPress', 'ruvelo-security-alerts'),
            'theme' => __('Theme', 'ruvelo-security-alerts'),
            default => __('Plugin', 'ruvelo-security-alerts'),
        };
    }

    /**
     * "Exploited in the wild · Critical · Contact Form 7 5.8.1 (plugin)".
     *
     * @param Finding $finding
     */
    public static function headline(array $finding): string
    {
        $parts = [];
        if ($finding['exploited'] !== null) {
            $parts[] = __('Exploited in the wild', 'ruvelo-security-alerts');
        }
        $parts[] = Severity::from($finding['severity'])->label();
        if ($finding['type'] === 'core') {
            $parts[] = 'WordPress '.$finding['installed'];
        } else {
            /* translators: 1: plugin or theme name, 2: installed version, 3: "plugin" or "theme" */
            $parts[] = sprintf(__('%1$s %2$s (%3$s)', 'ruvelo-security-alerts'), $finding['name'], $finding['installed'], strtolower(self::type($finding)));
        }

        return implode(' · ', $parts);
    }

    /**
     * What to do about it.
     *
     * @param Finding $finding
     */
    public static function fix(array $finding): string
    {
        if ($finding['fixed'] !== null) {
            /* translators: %s: version number */
            return sprintf(__('Fixed in %s. Update to it or later.', 'ruvelo-security-alerts'), $finding['fixed']);
        }
        if ($finding['patched']) {
            return __('A fix is available. Update to the latest version.', 'ruvelo-security-alerts');
        }

        return $finding['type'] === 'core'
            ? __('No fix yet. Keep WordPress updated and watch for a release.', 'ruvelo-security-alerts')
            : __('No fix yet. Consider deactivating and deleting it until there is one.', 'ruvelo-security-alerts');
    }

    /**
     * @param Finding $finding
     */
    public static function exploited(array $finding): string
    {
        if ($finding['exploited'] === null) {
            return '';
        }
        $date = mysql2date(get_option('date_format'), $finding['exploited']['date_added'].' 00:00:00');
        /* translators: %s: date */
        $text = sprintf(__('Attackers are using this flaw. CISA listed it on %s.', 'ruvelo-security-alerts'), $date);
        if ($finding['exploited']['ransomware']) {
            $text .= ' '.__('Known to be used in ransomware campaigns.', 'ruvelo-security-alerts');
        }

        return $text;
    }

    /**
     * @param Problem $problem
     */
    public static function problem(array $problem): string
    {
        if ($problem['source'] === 'kev') {
            return __('CISA’s catalogue of exploited vulnerabilities couldn’t be read, so exploited flaws may not be marked. The next check tries again.', 'ruvelo-security-alerts');
        }

        return match ($problem['reason']) {
            'unauthorized' => __('Wordfence refused the API key. Check that it is copied in full, or create a new one in your Wordfence account.', 'ruvelo-security-alerts'),
            'rate_limited' => __('Wordfence asked to slow down (too many requests). The next daily check tries again.', 'ruvelo-security-alerts'),
            'unreadable' => __('The Wordfence feed was downloaded but couldn’t be read. The next check tries again.', 'ruvelo-security-alerts'),
            default => __('Wordfence couldn’t be reached from this server. The next check tries again; if it keeps failing, ask your host whether outgoing requests to www.wordfence.com are allowed.', 'ruvelo-security-alerts'),
        };
    }

    public static function ago(?int $time): string
    {
        if ($time === null) {
            return __('never', 'ruvelo-security-alerts');
        }

        /* translators: %s: a time difference, like "3 hours" */
        return sprintf(__('%s ago', 'ruvelo-security-alerts'), human_time_diff($time, time()));
    }
}
