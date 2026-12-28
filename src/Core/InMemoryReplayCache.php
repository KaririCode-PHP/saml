<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core;

use DateTimeImmutable;
use KaririCode\Saml\Contract\ReplayCache;
use Override;
use Psr\Clock\ClockInterface;

// ── Core: InMemoryReplayCache ────────────────────────────────────────
// A replay cache in the memory of one PHP process.
// ─────────────────────────────────────────────────────────────────────

/**
 * Remembers the assertions already used, in the memory of one process.
 * Enough for tests and for one long-running worker; under PHP-FPM every
 * request starts empty, so a production service provider needs a shared
 * ReplayCache. Expired IDs are dropped as new ones arrive. It is the one
 * mutable class of the package: a cache is state by definition.
 *
 * Preconditions: none.
 *
 * Thread-safety: not shared between processes or threads.
 *
 * Side effects: keeps the IDs in memory.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Saml\Core\InMemoryReplayCache;
 * use KaririCode\Saml\Core\SystemClock;
 *
 * $cache = new InMemoryReplayCache(new SystemClock());
 * $expiresAt = new DateTimeImmutable('+5 minutes');
 *
 * assert($cache->consume('_assertion1', $expiresAt));
 * assert(!$cache->consume('_assertion1', $expiresAt));   // the same assertion again is a replay
 * ```
 *
 * References: ADR-004; SAML profiles §4.1.4.5.
 *
 * @api
 */
final class InMemoryReplayCache implements ReplayCache
{
    /** @var array<string, int> expiry timestamps by ID */
    private array $ids = [];

    public function __construct(private readonly ClockInterface $clock) {}

    #[Override]
    public function consume(string $id, DateTimeImmutable $expiresAt): bool
    {
        $now = $this->clock->now()->getTimestamp();
        $this->ids = array_filter($this->ids, static fn(int $expiry): bool => $expiry > $now);

        if (isset($this->ids[$id])) {
            return false;
        }

        $this->ids[$id] = $expiresAt->getTimestamp();

        return true;
    }
}
