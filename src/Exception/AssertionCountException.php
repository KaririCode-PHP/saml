<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: AssertionCountException ───────────────────────────────
// A response that does not carry exactly one assertion.
// ─────────────────────────────────────────────────────────────────────

/**
 * A response that does not carry exactly one assertion.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Unauthenticated, code 4855 (SamlCode::AssertionCount).
 * Its private constructor fixes the code; each named constructor states
 * one rule. It implements LoginRejectedException, so a catch of that name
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
 * Example: a response with two assertions throws notOne(2).
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf
 *
 * @api
 */
final class AssertionCountException extends UnauthenticatedException implements LoginRejectedException
{
    /** The assertions the response carries. */
    public private(set) int $count = 0;

    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::AssertionCount, message: $message);
    }

    public static function notOne(int $count): self
    {
        $failure = new self('The response must carry exactly one assertion.');
        $failure->count = $count;

        return $failure;
    }
}
