<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: UnsolicitedResponseException ──────────────────────────
// A response that answers no request of the service provider, when the
// security policy refuses unsolicited responses.
// ─────────────────────────────────────────────────────────────────────

/**
 * A response that answers no request of the service provider, when the
 * security policy refuses unsolicited responses.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Unauthenticated, code 4854
 * (SamlCode::UnsolicitedResponse). Its private constructor fixes the code;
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
 * Example: a response without a pending request throws notAccepted().
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf
 *
 * @api
 */
final class UnsolicitedResponseException extends UnauthenticatedException implements LoginRejectedException
{
    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::UnsolicitedResponse, message: $message);
    }

    public static function notAccepted(): self
    {
        return new self('The response answers no request of this service provider, and unsolicited responses are not accepted.');
    }
}
