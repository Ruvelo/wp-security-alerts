<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts\Feed;

/**
 * CISA's Known Exploited Vulnerabilities catalogue: CVEs attackers are using
 * in the wild right now. Public, no key; the whole list is downloaded, so
 * nothing about the site is sent.
 *
 * @see https://www.cisa.gov/known-exploited-vulnerabilities-catalog
 */
final class KevCatalogue
{
    public const URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

    /**
     * The catalogue's entries for the given CVEs.
     *
     * @param list<string> $cves
     * @return array<string, array{date_added: string, due_date: string|null, ransomware: bool}>
     *
     * @throws FeedError
     */
    public static function lookup(array $cves): array
    {
        /**
         * Filters the catalogue URL, e.g. to use a mirror.
         *
         * @param string $url
         */
        $url = (string) apply_filters('ruvelo_security_alerts_kev_url', self::URL);
        $response = wp_remote_get($url, [
            'timeout' => 60,
            'user-agent' => Http::userAgent(),
            'headers' => ['Accept' => 'application/json'],
        ]);
        if (is_wp_error($response) || (int) wp_remote_retrieve_response_code($response) !== 200) {
            throw Http::fail($response, 'CISA KEV'); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Never printed: screens show Format::problem().
        }

        $data = json_decode(wp_remote_retrieve_body($response), true);
        if (! is_array($data) || ! is_array($data['vulnerabilities'] ?? null)) {
            throw new FeedError('unreadable', 'CISA KEV: its answer has no "vulnerabilities" list.');
        }

        $wanted = array_fill_keys(array_map('strtoupper', $cves), true);
        $found = [];
        foreach ($data['vulnerabilities'] as $item) {
            $cve = is_array($item) && is_string($item['cveID'] ?? null) ? strtoupper(trim($item['cveID'])) : '';
            $added = is_array($item) && is_string($item['dateAdded'] ?? null) ? $item['dateAdded'] : '';
            if ($cve === '' || ! isset($wanted[$cve]) || preg_match('/^\d{4}-\d{2}-\d{2}$/', $added) !== 1) {
                continue;
            }
            $due = is_string($item['dueDate'] ?? null) && preg_match('/^\d{4}-\d{2}-\d{2}$/', $item['dueDate']) === 1 ? $item['dueDate'] : null;
            $found[$cve] = [
                'date_added' => $added,
                'due_date' => $due,
                'ransomware' => strtolower((string) ($item['knownRansomwareCampaignUse'] ?? '')) === 'known',
            ];
        }

        return $found;
    }
}
