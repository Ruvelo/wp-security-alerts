<?php

declare(strict_types=1);

namespace Ruvelo\WP\SecurityAlerts\Feed;

use RuntimeException;

/**
 * A feed couldn't be read. The reason is a short code the admin screens turn
 * into a sentence: unauthorized, rate_limited, http or unreadable.
 */
final class FeedError extends RuntimeException
{
    public function __construct(public readonly string $reason, string $detail = '')
    {
        parent::__construct($detail !== '' ? $detail : $reason);
    }
}
