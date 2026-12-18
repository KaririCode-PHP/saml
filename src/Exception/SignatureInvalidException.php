<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: SignatureInvalidException ─────────────────────────────
// A signature that no configured certificate of the identity provider
// verifies.
// ─────────────────────────────────────────────────────────────────────

/**
 * A signature that no configured certificate of the identity provider
 * verifies.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Unauthenticated, code 4821
 * (SamlCode::SignatureInvalid). Its private constructor fixes the code;
 * each named constructor states one rule. It implements
 * SignatureRejectedException, so a catch of that name takes it with the
 * other failures of its block.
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
 * Example: a response signed by another key throws
 * noCertificateVerifies().
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://www.w3.org/TR/xmldsig-core1/
 *
 * @api
 */
final class SignatureInvalidException extends UnauthenticatedException implements SignatureRejectedException
{
    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::SignatureInvalid, message: $message);
    }

    public static function noCertificateVerifies(): self
    {
        return new self('The signature does not verify with any configured certificate of the identity provider.');
    }
}
