<?php

declare(strict_types=1);

namespace KaririCode\Saml\ValueObject;

// ── ValueObject: NameId ──────────────────────────────────────────────
// The identifier the identity provider gives the subject.
// ─────────────────────────────────────────────────────────────────────

/**
 * The saml:NameID of a subject: its value with the format and the
 * qualifiers the identity provider stated. A logout request sends it back
 * as it came, so every attribute is kept.
 *
 * Preconditions: a non-empty value.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Saml\ValueObject\NameId;
 *
 * $nameId = new NameId(
 *     'ana@example.com',
 *     format: 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
 * );
 *
 * assert($nameId->value === 'ana@example.com' && $nameId->spNameQualifier === null);
 * ```
 *
 * References: SAML core §2.2.2, §2.2.3.
 *
 * @api
 */
final readonly class NameId
{
    public function __construct(
        public string $value,
        public ?string $format = null,
        public ?string $nameQualifier = null,
        public ?string $spNameQualifier = null,
    ) {}
}
