<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts\Feed;

use RuntimeException;

/**
 * Wordfence Intelligence's vulnerability data feed (API v3, "production"
 * variant): every known vulnerability in WordPress core, plugins and themes.
 *
 * The whole feed is downloaded to a temporary file and read one record at a
 * time, keeping only records about software installed here. So the only
 * thing sent is the API key: never the site's address, plugins or versions.
 *
 * @see https://www.wordfence.com/help/wordfence-intelligence/v3-accessing-and-consuming-the-vulnerability-data-feed/
 */
final class WordfenceFeed
{
    public const URL = 'https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production';

    /**
     * @param list<string> $keys "type:slug" of everything installed
     * @return array<string, array<string, mixed>> The matching records, trimmed, by ID
     *
     * @throws FeedError
     */
    public static function fetch(string $apiKey, array $keys): array
    {
        if (! function_exists('wp_tempnam')) {
            require_once ABSPATH.'wp-admin/includes/file.php';
        }
        $file = wp_tempnam('ruvelo-security-alerts-feed');

        try {
            /**
             * Filters the feed URL, e.g. to use a mirror.
             *
             * @param string $url
             */
            $url = (string) apply_filters('ruvelo_security_alerts_wordfence_url', self::URL);
            $response = wp_remote_get($url, [
                'timeout' => 300,
                'stream' => true,
                'filename' => $file,
                'user-agent' => Http::userAgent(),
                'headers' => [
                    'Authorization' => 'Bearer '.$apiKey,
                    'Accept' => 'application/json',
                    'Accept-Encoding' => 'gzip',
                ],
            ]);
            if (is_wp_error($response) || (int) wp_remote_retrieve_response_code($response) !== 200) {
                throw Http::fail($response, 'Wordfence Intelligence');
            }

            return self::read($file, $keys);
        } finally {
            wp_delete_file($file);
        }
    }

    /**
     * @param list<string> $keys
     * @return array<string, array<string, mixed>>
     *
     * @throws FeedError
     */
    public static function read(string $file, array $keys): array
    {
        $wanted = array_fill_keys($keys, true);
        $records = [];
        $seen = 0;

        try {
            foreach (RecordReader::records($file) as $record) {
                $seen++;
                $trimmed = self::trim($record, $wanted);
                if ($trimmed !== null) {
                    $records[$trimmed['id']] = $trimmed;
                }
            }
        } catch (RuntimeException $e) {
            throw new FeedError('unreadable', 'Wordfence Intelligence: '.$e->getMessage()); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Never printed: screens show Format::problem().
        }

        if ($seen === 0) {
            throw new FeedError('unreadable', 'Wordfence Intelligence: the feed is empty.');
        }

        return $records;
    }

    /**
     * Keeps what the alerts show, and only the software entries installed here.
     *
     * @param array<mixed> $record
     * @param array<string, true> $wanted
     * @return array<string, mixed>|null
     */
    private static function trim(array $record, array $wanted): ?array
    {
        if (! is_string($record['id'] ?? null) || ! is_array($record['software'] ?? null) || ($record['informational'] ?? false) === true) {
            return null;
        }

        $software = [];
        foreach ($record['software'] as $item) {
            if (! is_array($item) || ! is_string($item['type'] ?? null) || ! is_string($item['slug'] ?? null)) {
                continue;
            }
            $type = $item['type'];
            $slug = strtolower($item['slug']);
            if (! isset($wanted[$type.':'.$slug]) && ! ($type === 'core' && isset($wanted['core:wordpress']))) {
                continue;
            }
            $software[] = [
                'type' => $type,
                'slug' => $type === 'core' ? 'wordpress' : $slug,
                'affected_versions' => is_array($item['affected_versions'] ?? null) ? array_values($item['affected_versions']) : [],
                'patched' => ($item['patched'] ?? false) === true,
                'patched_versions' => is_array($item['patched_versions'] ?? null) ? array_values(array_filter($item['patched_versions'], 'is_string')) : [],
                'remediation' => is_string($item['remediation'] ?? null) ? $item['remediation'] : '',
            ];
        }
        if ($software === []) {
            return null;
        }

        $cvss = is_array($record['cvss'] ?? null) ? $record['cvss'] : [];
        $references = is_array($record['references'] ?? null) ? array_values(array_filter($record['references'], 'is_string')) : [];

        return [
            'id' => $record['id'],
            'title' => is_string($record['title'] ?? null) ? $record['title'] : $record['id'],
            'cve' => is_string($record['cve'] ?? null) && $record['cve'] !== '' ? strtoupper($record['cve']) : null,
            'score' => is_numeric($cvss['score'] ?? null) ? (float) $cvss['score'] : null,
            'rating' => is_string($cvss['rating'] ?? null) ? $cvss['rating'] : null,
            'link' => self::link($references),
            'copyrights' => self::copyrights($record['copyrights'] ?? null),
            'software' => $software,
        ];
    }

    /**
     * Wordfence's own page about the flaw, else the first reference.
     *
     * @param list<string> $references
     */
    private static function link(array $references): ?string
    {
        foreach ($references as $url) {
            if (wp_parse_url($url, PHP_URL_HOST) === 'www.wordfence.com') {
                return $url;
            }
        }

        return $references[0] ?? null;
    }

    /**
     * The attribution each record asks for: Wordfence's, or MITRE's for
     * CVE data.
     *
     * @return list<array{notice: string, license_url: string}>
     */
    private static function copyrights(mixed $copyrights): array
    {
        $out = [];
        foreach (is_array($copyrights) ? $copyrights : [] as $key => $item) {
            if ($key === 'message' || ! is_array($item) || ! is_string($item['notice'] ?? null)) {
                continue;
            }
            $out[] = [
                'notice' => $item['notice'],
                'license_url' => is_string($item['license_url'] ?? null) ? $item['license_url'] : '',
            ];
        }

        return $out;
    }
}
