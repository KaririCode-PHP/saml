<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: NoBearerConfirmationException ─────────────────────────
// A subject without a bearer confirmation that holds for this response.
// ─────────────────────────────────────────────────────────────────────

/**
 * A subject without a bearer confirmation that holds for this response.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Unauthenticated, code 4859
 * (SamlCode::NoBearerConfirmation). Its private constructor fixes the
 * code; each named constructor states one rule. It implements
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
 * Example: a subject confirmed by holder-of-key only throws none(). a
 * bearer confirmation without SubjectConfirmationData throws noData(). a
 * confirmation for another endpoint throws otherRecipient(). a
 * confirmation without NotOnOrAfter throws noNotOnOrAfter(). a
 * confirmation with NotBefore throws carriesNotBefore(). a confirmation
 * whose NotOnOrAfter is past throws expired(). a confirmation whose
 * InResponseTo is another request throws otherRequest().
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf
 *
 * @api
 */
final class NoBearerConfirmationException extends UnauthenticatedException implements LoginRejectedException
{
    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::NoBearerConfirmation, message: $message);
    }

    public static function none(): self
    {
        return new self('No bearer subject confirmation holds: the subject has no bearer confirmation.');
    }

    public static function noData(): self
    {
        return new self('No bearer subject confirmation holds: the bearer confirmation has no data.');
    }

    public static function otherRecipient(): self
    {
        return new self('No bearer subject confirmation holds: its Recipient is not this assertion consumer service.');
    }

    public static function noNotOnOrAfter(): self
    {
        return new self('No bearer subject confirmation holds: it carries no NotOnOrAfter.');
    }

    public static function carriesNotBefore(): self
    {
        return new self('No bearer subject confirmation holds: it carries NotBefore, which a bearer confirmation must not.');
    }

    public static function expired(): self
    {
        return new self('No bearer subject confirmation holds: it expired.');
    }

    public static function otherRequest(): self
    {
        return new self('No bearer subject confirmation holds: it answers another request.');
    }
}
