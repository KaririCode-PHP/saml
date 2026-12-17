<?php

declare(strict_types=1);

namespace KaririCode\Saml\ValueObject;

use DateTimeImmutable;

// ── ValueObject: PendingRequest ──────────────────────────────────────
// A request the service provider sent and still waits an answer for.
// ─────────────────────────────────────────────────────────────────────

/**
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
 *     $_SESSION['saml'] = $redirect->pending;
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
    ) {}
}
