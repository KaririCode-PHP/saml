<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: EncryptionRequiredException ───────────────────────────
// An assertion in the clear when the service provider asks for
// encrypted assertions.
// ─────────────────────────────────────────────────────────────────────

/**
 * An assertion in the clear when the service provider asks for encrypted
 * assertions.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Unauthenticated, code 4828
 * (SamlCode::EncryptionRequired). Its private constructor fixes the code;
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
 * Example: a saml:Assertion where saml:EncryptedAssertion is required
 * throws inTheClear().
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf
 *
 * @api
 */
final class EncryptionRequiredException extends UnauthenticatedException implements SignatureRejectedException
{
    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::EncryptionRequired, message: $message);
    }

    public static function inTheClear(): self
    {
        return new self('The assertion must be encrypted for this service provider.');
    }
}
