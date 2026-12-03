<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts;

/**
 * Matches the feed's records against what is installed. Pure and local:
 * no requests, no storage.
 *
 * @phpstan-import-type Component from Inventory
 *
 * @phpstan-type Exploited array{date_added: string, due_date: string|null, ransomware: bool}
 * @phpstan-type Finding array{key: string, id: string, title: string, type: string, slug: string, name: string, file: string, installed: string, fixed: string|null, patched: bool, remediation: string, severity: string, score: float|null, cve: string|null, link: string|null, exploited: Exploited|null}
 */
final class Scanner
{
    /**
     * @param list<Component> $components
     * @param array<string, array<string, mixed>> $records
     * @param array<string, Exploited> $kev
     * @return list<Finding> Exploited first, then by severity
     */
    public static function match(array $components, array $records, array $kev): array
    {
        $installed = [];
        foreach ($components as $component) {
            $installed[$component['type'].':'.$component['slug']][] = $component;
        }

        $findings = [];
        foreach ($records as $record) {
            foreach ((array) ($record['software'] ?? []) as $software) {
                if (! is_array($software)) {
                    continue;
                }
                foreach ($installed[($software['type'] ?? '').':'.($software['slug'] ?? '')] ?? [] as $component) {
                    if (! Versions::affected($component['version'], (array) ($software['affected_versions'] ?? []))) {
                        continue;
                    }
                    $cve = is_string($record['cve'] ?? null) ? $record['cve'] : null;
                    $id = (string) $record['id'];
                    $key = $id.'|'.$component['type'].'|'.$component['slug'];
                    $findings[$key] = [
                        'key' => $key,
                        'id' => $id,
                        'title' => (string) ($record['title'] ?? $id),
                        'type' => $component['type'],
                        'slug' => $component['slug'],
                        'name' => $component['name'],
                        'file' => $component['file'],
                        'installed' => $component['version'],
                        'fixed' => Versions::fixedIn($component['version'], (array) ($software['patched_versions'] ?? [])),
                        'patched' => ($software['patched'] ?? false) === true,
                        'remediation' => (string) ($software['remediation'] ?? ''),
                        'severity' => Severity::parse($record['rating'] ?? null)->value,
                        'score' => is_float($record['score'] ?? null) ? $record['score'] : null,
                        'cve' => $cve,
                        'link' => is_string($record['link'] ?? null) ? $record['link'] : null,
                        'exploited' => $cve !== null ? ($kev[$cve] ?? null) : null,
                    ];
                }
            }
        }

        $findings = array_values($findings);
        usort($findings, [self::class, 'compare']);

        return $findings;
    }

    /**
     * Exploited in the wild first (most recently listed first), then by
     * severity, then score, then name.
     *
     * @param Finding $a
     * @param Finding $b
     */
    public static function compare(array $a, array $b): int
    {
        return [$b['exploited'] !== null, $b['exploited']['date_added'] ?? '', Severity::from($b['severity'])->rank(), $b['score'] ?? -1.0]
            <=> [$a['exploited'] !== null, $a['exploited']['date_added'] ?? '', Severity::from($a['severity'])->rank(), $a['score'] ?? -1.0]
            ?: strcasecmp($a['name'], $b['name'])
            ?: strcmp($a['id'], $b['id']);
    }

    /**
     * @param list<Finding> $findings
     * @return array{exploited: int, critical: int, high: int, medium: int, low: int, not_rated: int}
     */
    public static function counts(array $findings): array
    {
        $counts = ['exploited' => 0, 'critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'not_rated' => 0];
        foreach ($findings as $finding) {
            if ($finding['exploited'] !== null) {
                $counts['exploited']++;
            }
            match ($finding['severity']) {
                'critical' => $counts['critical']++,
                'high' => $counts['high']++,
                'medium' => $counts['medium']++,
                'low' => $counts['low']++,
                default => $counts['not_rated']++,
            };
        }

        return $counts;
    }
}
