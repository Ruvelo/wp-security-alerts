<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts\Feed;

/**
 * What every request this plugin makes has in common. WordPress's default
 * user agent carries the site's address; this one doesn't.
 */
final class Http
{
    public static function userAgent(): string
    {
        return 'ruvelo-security-alerts/'.RUVELO_SECURITY_ALERTS_VERSION.' (WordPress plugin; +https://github.com/Ruvelo/wp-security-alerts)';
    }

    /**
     * @param array<string, mixed>|\WP_Error $response
     */
    public static function fail(array|\WP_Error $response, string $source): FeedError
    {
        if (is_wp_error($response)) {
            return new FeedError('http', $source.': '.$response->get_error_message());
        }
        $status = (int) wp_remote_retrieve_response_code($response);

        return match (true) {
            $status === 401 || $status === 403 => new FeedError('unauthorized', $source.': HTTP '.$status),
            $status === 429 => new FeedError('rate_limited', $source.': HTTP 429'),
            default => new FeedError('http', $source.': HTTP '.$status),
        };
    }
}
