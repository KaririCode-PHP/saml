<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: AudienceMismatchException ─────────────────────────────
// An assertion that is not addressed to this service provider.
// ─────────────────────────────────────────────────────────────────────

/**
 * An assertion that is not addressed to this service provider.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Unauthenticated, code 4858
 * (SamlCode::AudienceMismatch). Its private constructor fixes the code;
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
 * use KaririCode\Saml\Exception\AudienceMismatchException;
 * use KaririCode\Saml\Exception\SamlCode;
 *
 * // acceptLogin() throws it for a signed assertion that names another service provider
 * $refused = AudienceMismatchException::otherAudience('https://sp.example/saml');
 *
 * assert($refused->entityId === 'https://sp.example/saml');
 * assert($refused->errorCode === SamlCode::AudienceMismatch);
 * ```
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf
 *
 * @api
 */
final class AudienceMismatchException extends UnauthenticatedException implements LoginRejectedException
{
    /** The entity ID of this service provider. */
    public private(set) string $entityId = '';

    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::AudienceMismatch, message: $message);
    }

    public static function otherAudience(string $entityId): self
    {
        $failure = new self('The assertion is not addressed to this service provider.');
        $failure->entityId = $entityId;

        return $failure;
    }

    public static function noAudienceRestriction(string $entityId): self
    {
        $failure = new self('The assertion names no audience; it must be addressed to this service provider.');
        $failure->entityId = $entityId;

        return $failure;
    }
}
