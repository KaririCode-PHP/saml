<?php

declare(strict_types=1);

namespace KaririCode\Saml\ValueObject;

// ── ValueObject: LogoutRequestReceived ───────────────────────────────
// A logout the identity provider asks the service provider to do.
// ─────────────────────────────────────────────────────────────────────

/**
 * A sign-out the identity provider started and your application must carry
 * out. The signature, the issuer, the Destination and the validity of the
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
 * ```php
 * use KaririCode\Saml\ValueObject\LogoutRequestReceived;
 * use KaririCode\Saml\ValueObject\NameId;
 *
 * $request = new LogoutRequestReceived('_l1', new NameId('ana@example.com'), ['_session1']);
 * $sessions = ['_session1' => 'ana@example.com', '_session2' => 'ana@example.com'];
 *
 * // end only the sessions the identity provider names
 * $sessions = array_diff_key($sessions, array_flip($request->sessionIndexes));
 *
 * assert(array_keys($sessions) === ['_session2']);
 * ```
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
