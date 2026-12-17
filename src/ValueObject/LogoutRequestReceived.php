<?php

declare(strict_types=1);

namespace KaririCode\Saml\ValueObject;

// ── ValueObject: LogoutRequestReceived ───────────────────────────────
// A logout the identity provider asks the service provider to do.
// ─────────────────────────────────────────────────────────────────────

/**
 * The signature, the issuer, the Destination and the validity of the
 * request were checked. End the local sessions of $nameId — only those
 * with one of $sessionIndexes when the list is not empty — then answer
 * with ServiceProvider::logoutResponse().
 *
 * Preconditions: none; the service provider builds it.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $sessions->endFor($request->nameId->value, $request->sessionIndexes);
 *
 * References: ADR-005; SAML core §3.7.1, §3.7.3.
 *
 * @api
 */
final readonly class LogoutRequestReceived
{
    /**
     * @param list<string> $sessionIndexes
     */
    public function __construct(
        public string $id,
        public NameId $nameId,
        public array $sessionIndexes = [],
        public ?string $relayState = null,
    ) {}
}
