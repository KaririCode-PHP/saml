<?php

declare(strict_types=1);

namespace KaririCode\Saml\ValueObject;

use DateTimeImmutable;

// ── ValueObject: Login ───────────────────────────────────────────────
// What an accepted response says about the user who signed in.
// ─────────────────────────────────────────────────────────────────────

/**
 * Who signed in, and what the identity provider states about that person.
 * Built only after the signature, the decryption, every rule of the Web
 * Browser SSO profile and the replay check passed. Keep the NameID and the
 * session index to send a logout request later; end the local session no
 * later than $sessionNotOnOrAfter when it is set (SAML profiles
 * §4.1.4.3).
 *
 * Preconditions: none; the reader builds it.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Saml\ValueObject\Attribute;
 * use KaririCode\Saml\ValueObject\Login;
 * use KaririCode\Saml\ValueObject\NameId;
 *
 * $login = new Login(
 *     issuer: 'https://idp.example',
 *     nameId: new NameId('ana@example.com'),
 *     authnInstant: new DateTimeImmutable('2026-12-28T10:00:00Z'),
 *     attributes: ['groups' => new Attribute('groups', ['staff', 'admins'])],
 *     assertionId: '_a1',
 *     responseId: '_r1',
 *     sessionIndex: '_session1',
 * );
 *
 * assert($login->first('groups') === 'staff' && $login->values('mail') === []);
 * ```
 *
 * References: ADR-004; SAML core §2.7.2; SAML profiles §4.1.4.3.
 *
 * @api
 */
final readonly class Login
{
    /**
     * @param array<string, Attribute> $attributes by name
     */
    public function __construct(
        public string $issuer,
        public NameId $nameId,
        public DateTimeImmutable $authnInstant,
        public array $attributes,
        public string $assertionId,
        public string $responseId,
        public ?string $sessionIndex = null,
        public ?DateTimeImmutable $sessionNotOnOrAfter = null,
        public ?string $authnContextClassRef = null,
        public ?string $inResponseTo = null,
        public ?string $relayState = null,
    ) {}

    /**
     * Every value of the attribute, or none when the assertion does not carry it.
     *
     * @return list<string>
     */
    public function values(string $name): array
    {
        return isset($this->attributes[$name]) ? $this->attributes[$name]->values : [];
    }

    /** The first value of the attribute, or null. */
    public function first(string $name): ?string
    {
        return $this->values($name)[0] ?? null;
    }
}
