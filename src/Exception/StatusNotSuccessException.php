<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: StatusNotSuccessException ─────────────────────────────
// A response whose status is not Success: the identity provider
// refused.
// ─────────────────────────────────────────────────────────────────────

/**
 * A response whose status is not Success: the identity provider refused.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Unauthenticated, code 4850
 * (SamlCode::StatusNotSuccess). Its private constructor fixes the code;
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
 * Example: a status Responder/AuthnFailed throws answered([$responder,
 * $authnFailed], 'Wrong password').
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf
 *
 * @api
 */
final class StatusNotSuccessException extends UnauthenticatedException implements LoginRejectedException
{
    /** @var list<string> the status codes, top level first */
    public private(set) array $statusCodes = [];

    /** The StatusMessage the identity provider wrote, null when none. */
    public private(set) ?string $statusMessage = null;

    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::StatusNotSuccess, message: $message);
    }

    /**
     * @param list<string> $statusCodes
     */
    public static function answered(array $statusCodes, ?string $statusMessage): self
    {
        $failure = new self('The identity provider answered with a status other than Success.');
        $failure->statusCodes = $statusCodes;
        $failure->statusMessage = $statusMessage;

        return $failure;
    }
}
