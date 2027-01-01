<?php

declare(strict_types=1);

namespace KaririCode\Saml\ValueObject;

use DateTimeImmutable;

// ── ValueObject: PendingRequest ──────────────────────────────────────
// A request the service provider sent and still waits an answer for.
// ─────────────────────────────────────────────────────────────────────

/**
 * Ties the identity provider's answer to the request this browser started.
 * Keep it in the user's session between sending a request and reading
 * the answer: the answer must carry its ID in InResponseTo, so an answer
 * to someone else's request, or to no request, is refused (SAML profiles
 * §4.1.4.3). It holds no secret.
 *
 * Preconditions: the ID of a request the service provider built.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Saml\ValueObject\PendingRequest;
 *
 * $issuedAt = new DateTimeImmutable('2026-12-28T10:00:00Z');
 * $pending = new PendingRequest('_request1', $issuedAt, '/orders');
 *
 * // it holds no secret and can be kept in the session between the two requests
 * $restored = unserialize(serialize($pending));
 *
 * assert($restored->id === '_request1' && $restored->relayState === '/orders');
 * ```
 *
 * References: ADR-004; SAML profiles §4.1.4.3.
 *
 * @api
 */
final readonly class PendingRequest
{
    public function __construct(
        public string $id,
        public DateTimeImmutable $issuedAt,
        public ?string $relayState = null,
        public bool $forceAuthn = false,
    ) {}
}
