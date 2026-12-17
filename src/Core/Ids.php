<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core;

// ── Core: Ids ────────────────────────────────────────────────────────
// Generates the IDs of the messages the service provider sends.
// ─────────────────────────────────────────────────────────────────────

/**
 * An ID is "_" and 160 random bits in hexadecimal: an xs:ID (it cannot
 * start with a digit) with more than the 128 bits of randomness SAML core
 * §1.3.4 asks for, so another party cannot guess it.
 *
 * Preconditions: none.
 *
 * Thread-safety: stateless; random_bytes() is the CSPRNG.
 *
 * Side effects: reads the system's random source.
 *
 * Example:
 *
 *     Ids::generate(); // '_9f2c…'
 *
 * References: SAML core §1.3.4.
 *
 * @internal
 */
final readonly class Ids
{
    public static function generate(): string
    {
        return '_' . bin2hex(random_bytes(20));
    }
}
