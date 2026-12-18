<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: IssuerMismatchException ───────────────────────────────
// A message or an assertion issued by another entity than the identity
// provider, or whose issuer is not of the entity format.
// ─────────────────────────────────────────────────────────────────────

/**
 * A message or an assertion issued by another entity than the identity
 * provider, or whose issuer is not of the entity format.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Unauthenticated, code 4851 (SamlCode::IssuerMismatch).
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
 * Example: an assertion issued by https://other.example throws
 * notTheIdentityProvider($idp, 'https://other.example'). an issuer of the
 * email format throws notAnEntity($format).
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf
 *
 * @api
 */
final class IssuerMismatchException extends UnauthenticatedException implements LoginRejectedException
{
    /** The entity ID of the identity provider. */
    public private(set) ?string $expected = null;

    /** The issuer the message names. */
    public private(set) ?string $found = null;

    /** The Format of the issuer, for notAnEntity(). */
    public private(set) ?string $format = null;

    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::IssuerMismatch, message: $message);
    }

    public static function notTheIdentityProvider(string $expected, string $found): self
    {
        $failure = new self('The issuer is not the identity provider.');
        $failure->expected = $expected;
        $failure->found = $found;

        return $failure;
    }

    public static function notAnEntity(string $format): self
    {
        $failure = new self('The issuer must be of the entity format.');
        $failure->format = $format;

        return $failure;
    }
}
