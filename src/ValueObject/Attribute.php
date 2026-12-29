<?php

declare(strict_types=1);

namespace KaririCode\Saml\ValueObject;

// ── ValueObject: Attribute ───────────────────────────────────────────
// One attribute of the subject, with all its values.
// ─────────────────────────────────────────────────────────────────────

/**
 * A saml:Attribute of the assertion: its name, the name format and the
 * friendly name the identity provider gave, and every value as text.
 *
 * Preconditions: a non-empty name.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Saml\ValueObject\Attribute;
 *
 * $groups = new Attribute('groups', ['staff', 'admins']);
 *
 * assert(in_array('admins', $groups->values, true));
 * ```
 *
 * References: SAML core §2.7.3.1.
 *
 * @api
 */
final readonly class Attribute
{
    /**
     * @param list<string> $values
     */
    public function __construct(
        public string $name,
        public array $values,
        public ?string $nameFormat = null,
        public ?string $friendlyName = null,
    ) {}
}
