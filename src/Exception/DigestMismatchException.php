<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: DigestMismatchException ───────────────────────────────
// A signed element that changed after it was signed.
// ─────────────────────────────────────────────────────────────────────

/**
 * A signed element that changed after it was signed.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Unauthenticated, code 4822 (SamlCode::DigestMismatch).
 * Its private constructor fixes the code; each named constructor states
 * one rule. It implements SignatureRejectedException, so a catch of that
 * name takes it with the other failures of its block.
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
 * Example: an assertion whose NameID was edited after signing throws
 * changedAfterSigning().
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://www.w3.org/TR/xmldsig-core1/
 *
 * @api
 */
final class DigestMismatchException extends UnauthenticatedException implements SignatureRejectedException
{
    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::DigestMismatch, message: $message);
    }

    public static function changedAfterSigning(): self
    {
        return new self('The signed element changed after it was signed: its digest does not match.');
    }
}
