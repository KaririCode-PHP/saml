<?php

declare(strict_types=1);

namespace KaririCode\Saml\Contract;

use DateTimeImmutable;

// ── Contract: ReplayCache ────────────────────────────────────────────
// Remembers the assertions already used, so none is accepted twice.
// ─────────────────────────────────────────────────────────────────────

/**
 * Stops a captured sign-in from being used a second time. SAML profiles
 * §4.1.4.5 asks the service provider to keep the ID of every
 * bearer assertion it accepted for as long as the assertion is valid, and
 * to refuse it a second time. consume() must be atomic: with several
 * servers behind one entity ID, back it with a shared store that records
 * and checks in one operation (Redis SET NX with an expiry, a unique key in
 * a database), not a read followed by a write.
 *
 * Preconditions: $expiresAt already includes the clock skew. A store that
 * cannot answer throws, so that the login is refused; it never returns true.
 *
 * Thread-safety: implementations decide; the shared ones must be atomic.
 *
 * Side effects: records the ID.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Saml\Contract\ReplayCache;
 *
 * $cache = new class implements ReplayCache {
 *     // a shared store in production
 *     private array $seen = [];
 *
 *     public function consume(string $id, DateTimeImmutable $expiresAt): bool
 *     {
 *         return !isset($this->seen[$id]) && ($this->seen[$id] = $expiresAt) !== null;
 *     }
 * };
 * $expiresAt = new DateTimeImmutable('+5 minutes');
 *
 * assert($cache->consume('_assertion1', $expiresAt));
 * assert(!$cache->consume('_assertion1', $expiresAt));
 * ```
 *
 * References: ADR-004; SAML profiles §4.1.4.5.
 *
 * @api
 */
interface ReplayCache
{
    /**
     * Records the ID until $expiresAt. Returns false when it was already
     * recorded and has not expired.
     */
    public function consume(string $id, DateTimeImmutable $expiresAt): bool;
}
