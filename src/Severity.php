<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts;

/**
 * How bad an advisory says it is, from its CVSS rating. NotRated sits
 * between medium and low: a flaw without a score is not evidence that it
 * is harmless.
 */
enum Severity: string
{
    case Critical = 'critical';
    case High = 'high';
    case Medium = 'medium';
    case Low = 'low';
    case NotRated = 'not_rated';

    public static function parse(mixed $value): self
    {
        return match (strtolower(trim(is_string($value) ? $value : ''))) {
            'critical' => self::Critical,
            'high' => self::High,
            'medium', 'moderate' => self::Medium,
            'low' => self::Low,
            default => self::NotRated,
        };
    }

    /**
     * Higher is worse.
     */
    public function rank(): int
    {
        return match ($this) {
            self::Critical => 4,
            self::High => 3,
            self::Medium => 2,
            self::NotRated => 1,
            self::Low => 0,
        };
    }

    public function label(): string
    {
        return match ($this) {
            self::Critical => __('Critical', 'ruvelo-security-alerts'),
            self::High => __('High', 'ruvelo-security-alerts'),
            self::Medium => __('Medium', 'ruvelo-security-alerts'),
            self::Low => __('Low', 'ruvelo-security-alerts'),
            self::NotRated => __('Not rated', 'ruvelo-security-alerts'),
        };
    }
}
