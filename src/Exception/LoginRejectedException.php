<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: LoginRejectedException ────────────────────────────────
// A signed message that breaks a rule of the profile.
// ─────────────────────────────────────────────────────────────────────

/**
 * The message is authentic but does not establish a login or a logout:
 * the identity provider answered with an error status, or the response or
 * its assertion breaks a rule of the Web Browser SSO profile or of single
 * logout (issuer, destination, InResponseTo, the validity window, the
 * audience, the bearer confirmation, replay).
 *
 * Preconditions: none.
 *
 * Thread-safety: an exception is not shared.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     throw LoginRejectedException::expired('saml:Conditions');
 *
 * References: ADR-004; SAML profiles §4.1.4.3, §4.1.4.5; ASVS 5.0 V9.2.1, V9.2.3.
 *
 * @api
 */
final class LoginRejectedException extends UnauthenticatedException implements SamlException
{
    /**
     * @param list<string> $statusCodes the status codes, top level first, when the identity provider refused
     */
    private function __construct(
        SamlCode $code,
        string $message,
        public readonly array $statusCodes = [],
    ) {
        parent::__construct(errorCode: $code, message: $message);
    }

    /**
     * @param list<string> $statusCodes
     */
    public static function status(array $statusCodes, ?string $statusMessage): self
    {
        $codes = implode(' / ', array_map(self::quote(...), $statusCodes));
        $detail = $statusMessage === null ? '' : ': ' . self::quote($statusMessage);

        return new self(
            code: SamlCode::StatusNotSuccess,
            message: "The identity provider answered {$codes}{$detail}.",
            statusCodes: $statusCodes,
        );
    }

    public static function issuer(string $expected, string $found): self
    {
        return new self(SamlCode::IssuerMismatch, 'The issuer is ' . self::quote($found) . ', not the identity provider ' . self::quote($expected) . '.');
    }

    public static function destination(string $expected, string $found): self
    {
        return new self(SamlCode::DestinationMismatch, 'The message was sent to ' . self::quote($found) . ' but arrived at ' . self::quote($expected) . '.');
    }

    public static function missingDestination(): self
    {
        return new self(SamlCode::DestinationMismatch, 'A signed message must name its Destination (SAML bindings §3.5.5.2).');
    }

    public static function inResponseTo(string $expected, ?string $found): self
    {
        $answer = $found === null ? 'answers no request' : 'answers ' . self::quote($found);

        return new self(SamlCode::InResponseToMismatch, "The message {$answer}; the pending request is " . self::quote($expected) . '.');
    }

    public static function unsolicited(): self
    {
        return new self(SamlCode::UnsolicitedResponse, 'The response answers no request of this service provider, and unsolicited responses are not accepted.');
    }

    public static function solicited(string $found): self
    {
        return new self(SamlCode::InResponseToMismatch, 'The response answers the request ' . self::quote($found) . ', but no request is pending.');
    }

    public static function assertionCount(int $count): self
    {
        return new self(SamlCode::AssertionCount, "The response must carry exactly one assertion; it carries {$count}.");
    }

    public static function notYetValid(string $element): self
    {
        return new self(SamlCode::NotYetValid, self::quote($element) . ' is not valid yet.');
    }

    public static function expired(string $element): self
    {
        return new self(SamlCode::Expired, self::quote($element) . ' is no longer valid.');
    }

    public static function audience(string $entityId): self
    {
        return new self(SamlCode::AudienceMismatch, 'The assertion is not addressed to this service provider ' . self::quote($entityId) . '.');
    }

    public static function noBearerConfirmation(string $reason): self
    {
        return new self(SamlCode::NoBearerConfirmation, "No bearer subject confirmation holds: {$reason}.");
    }

    public static function replayed(string $id): self
    {
        return new self(SamlCode::Replayed, 'The assertion ' . self::quote($id) . ' was already used.');
    }

    public static function noAuthnStatement(): self
    {
        return new self(SamlCode::NoAuthnStatement, 'The assertion carries no authentication statement.');
    }

    public static function unknownCondition(string $condition): self
    {
        return new self(SamlCode::UnknownCondition, 'The condition ' . self::quote($condition) . ' is not one this service provider can evaluate.');
    }

    public static function missingSubject(string $reason): self
    {
        return new self(SamlCode::MissingSubject, "The assertion names no subject: {$reason}.");
    }
}
