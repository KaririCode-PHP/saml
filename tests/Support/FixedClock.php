<?php

declare(strict_types=1);

namespace KaririCode\Saml\Tests\Support;

use DateTimeImmutable;
use DateTimeZone;
use Psr\Clock\ClockInterface;

/** A clock the test sets. */
final class FixedClock implements ClockInterface
{
    private DateTimeImmutable $now;

    public function __construct(string $now = '2026-12-17T10:00:00Z')
    {
        $this->now = new DateTimeImmutable($now, new DateTimeZone('UTC'));
    }

    public function now(): DateTimeImmutable
    {
        return $this->now;
    }

    public function advance(int $seconds): void
    {
        $this->now = $this->now->modify(($seconds >= 0 ? '+' : '') . $seconds . ' seconds');
    }
}
