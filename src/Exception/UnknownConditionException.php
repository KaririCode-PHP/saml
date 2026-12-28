<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: UnknownConditionException ─────────────────────────────
// A condition this service provider cannot evaluate, which SAML core
// asks it to treat as invalid.
// ─────────────────────────────────────────────────────────────────────

/**
 * A condition this service provider cannot evaluate, which SAML core asks
 * it to treat as invalid.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Unauthenticated, code 4862
 * (SamlCode::UnknownCondition). Its private constructor fixes the code;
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
 * use KaririCode\Saml\Exception\UnknownConditionException;
 *
 * // acceptLogin() throws it for a signed assertion with a condition of a custom type
 * $refused = UnknownConditionException::cannotEvaluate('saml:Condition');
 *
 * assert($refused->condition === 'saml:Condition');
 * ```
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf
 *
 * @api
 */
final class UnknownConditionException extends UnauthenticatedException implements LoginRejectedException
{
    /** The condition, as the assertion names it. */
    public private(set) string $condition = '';

    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::UnknownCondition, message: $message);
    }

    public static function cannotEvaluate(string $condition): self
    {
        $failure = new self('A condition of the assertion is not one this service provider can evaluate.');
        $failure->condition = $condition;

        return $failure;
    }
}
