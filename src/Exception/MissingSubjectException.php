<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: MissingSubjectException ───────────────────────────────
// An assertion or a logout request without a subject the service
// provider can read.
// ─────────────────────────────────────────────────────────────────────

/**
 * An assertion or a logout request without a subject the service provider
 * can read.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Unauthenticated, code 4863 (SamlCode::MissingSubject).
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
 * Example: a subject with saml:EncryptedID throws
 * otherIdentifier('saml:EncryptedID'). a subject without NameID throws
 * noNameId(). an empty saml:NameID throws emptyNameId(). a
 * samlp:LogoutRequest without saml:NameID throws logoutWithoutNameId().
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf
 *
 * @api
 */
final class MissingSubjectException extends UnauthenticatedException implements LoginRejectedException
{
    /** The identifier the subject carries instead of saml:NameID, for otherIdentifier(). */
    public private(set) ?string $element = null;

    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::MissingSubject, message: $message);
    }

    public static function otherIdentifier(string $element): self
    {
        $failure = new self('The assertion names no subject: ' . self::quote($element) . ' is not read, only "saml:NameID".');
        $failure->element = $element;

        return $failure;
    }

    public static function noNameId(): self
    {
        return new self('The assertion names no subject: saml:Subject holds no saml:NameID.');
    }

    public static function emptyNameId(): self
    {
        return new self('The assertion names no subject: saml:NameID is empty.');
    }

    public static function logoutWithoutNameId(): self
    {
        return new self('The logout request names no subject: it holds no saml:NameID.');
    }
}
