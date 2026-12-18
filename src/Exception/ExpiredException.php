<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: ExpiredException ──────────────────────────────────────
// Conditions, an authentication statement or a logout request whose
// NotOnOrAfter is past, beyond the clock skew.
// ─────────────────────────────────────────────────────────────────────

/**
 * Conditions, an authentication statement or a logout request whose
 * NotOnOrAfter is past, beyond the clock skew.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Unauthenticated, code 4857 (SamlCode::Expired). Its
 * private constructor fixes the code; each named constructor states one
 * rule. It implements LoginRejectedException, so a catch of that name
 * takes it with the other failures of its block.
 *
 * Preconditions: built only by its named constructors; a message names
 * the rule and the names SAML gives elements, attributes and settings,
 * never a URL, an entity ID, an ID or a value the message gave: what
 * varies is typed data on the failure (E-047).
 *
 * Thread-safety: an exception is not shared.
 *
 * Side effects: none.
 *
 * Example: conditions that ended yesterday throw
 * element('saml:Conditions').
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf
 *
 * @api
 */
final class ExpiredException extends UnauthenticatedException implements LoginRejectedException
{
    /** The element whose validity window has ended. */
    public private(set) string $element = '';

    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::Expired, message: $message);
    }

    public static function element(string $element): self
    {
        $failure = new self(self::quote($element) . ' is no longer valid.');
        $failure->element = $element;

        return $failure;
    }
}
