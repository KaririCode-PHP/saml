<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core;

use DateTimeImmutable;
use DateTimeZone;
use Override;
use Psr\Clock\ClockInterface;

// ── Core: SystemClock ────────────────────────────────────────────────
// The clock of the machine, in UTC.
// ─────────────────────────────────────────────────────────────────────

/**
 * The clock the service provider reads when none is given. Keep the
 * machine synchronized (NTP): the validity windows of SAML are a few
 * minutes wide, and the policy's clock skew only absorbs a small drift.
 *
 * Preconditions: none.
 *
 * Thread-safety: stateless.
 *
 * Side effects: reads the system time.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Saml\Core\SystemClock;
 *
 * $now = (new SystemClock())->now();
 *
 * assert(abs($now->getTimestamp() - time()) <= 1);
 * ```
 *
 * References: PSR-20.
 *
 * @api
 */
final readonly class SystemClock implements ClockInterface
{
    #[Override]
    public function now(): DateTimeImmutable
    {
        return new DateTimeImmutable('now', new DateTimeZone('UTC'));
    }
}
