<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core\Message;

use DateTimeImmutable;
use KaririCode\Saml\ValueObject\Attribute;
use KaririCode\Saml\ValueObject\NameId;

// ── Core: AssertionFacts ─────────────────────────────────────────────
// What an assertion that passed every check states.
// ─────────────────────────────────────────────────────────────────────

/**
 * The reader of the assertion hands these to the reader of the response,
 * which adds what the response says and builds the Login. $keepUntil is
 * how long the replay cache must remember the assertion's ID.
 *
 * Preconditions: none; AssertionReader builds it.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $facts->nameId->value;
 *
 * References: ADR-004.
 *
 * @internal
 */
final readonly class AssertionFacts
{
    /**
     * @param array<string, Attribute> $attributes
     */
    public function __construct(
        public string $id,
        public string $issuer,
        public NameId $nameId,
        public DateTimeImmutable $authnInstant,
        public array $attributes,
        public DateTimeImmutable $keepUntil,
        public ?string $sessionIndex,
        public ?DateTimeImmutable $sessionNotOnOrAfter,
        public ?string $authnContextClassRef,
    ) {}
}
