<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: NoAuthnStatementException ─────────────────────────────
// An assertion without an authentication statement.
// ─────────────────────────────────────────────────────────────────────

/**
 * An assertion without an authentication statement.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Unauthenticated, code 4861
 * (SamlCode::NoAuthnStatement). Its private constructor fixes the code;
 * each named constructor states one rule. It implements
 * LoginRejectedException, so a catch of that name takes it with the other
 * failures of its block.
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
 * Example:
 *
 * ```php
 * use KaririCode\Saml\Exception\NoAuthnStatementException;
 * use KaririCode\Saml\Exception\SamlCode;
 *
 * // acceptLogin() throws it for a signed assertion that only carries attributes
 * $refused = NoAuthnStatementException::none();
 *
 * assert($refused->errorCode === SamlCode::NoAuthnStatement);
 * ```
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf
 *
 * @api
 */
final class NoAuthnStatementException extends UnauthenticatedException implements LoginRejectedException
{
    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::NoAuthnStatement, message: $message);
    }

    public static function none(): self
    {
        return new self('The assertion carries no authentication statement.');
    }
}
