<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core\Message;

use DOMElement;
use KaririCode\Saml\Core\Instant;
use KaririCode\Saml\Core\Xml\Xml;
use KaririCode\Saml\Exception\DestinationMismatchException;
use KaririCode\Saml\Exception\IssuerMismatchException;
use KaririCode\Saml\Exception\StatusNotSuccessException;
use KaririCode\Saml\Exception\UnexpectedElementException;
use KaririCode\Saml\Exception\UnsupportedVersionException;

// ── Core: MessageReader ──────────────────────────────────────────────
// The checks every SAML message and assertion shares.
// ─────────────────────────────────────────────────────────────────────

/**
 * Version must be "2.0"; IssueInstant a UTC time; the issuer, when the
 * element carries one, the identity provider with no Format or the entity
 * format (SAML core §2.2.5, §8.3.6); Destination, when present, the URL
 * the message arrived at, and present whenever the message is signed
 * (SAML bindings §3.4.5.2, §3.5.5.2); the status, Success.
 *
 * Preconditions: none.
 *
 * Thread-safety: stateless.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     MessageReader::destination($response, $acsUrl, signed: true);
 *
 * References: ADR-004; SAML core §2.2.5, §3.2.2; SAML bindings §3.4.5.2,
 * §3.5.5.2.
 *
 * @internal
 */
final readonly class MessageReader
{
    public static function version(DOMElement $element): void
    {
        $version = Xml::attribute($element, 'Version');

        if ($version !== '2.0') {
            throw UnsupportedVersionException::notSaml20(Xml::name($element), $version);
        }
    }

    /** ID, Version and IssueInstant of a protocol message; returns the ID. */
    public static function header(DOMElement $message): string
    {
        $id = Xml::attribute($message, 'ID');
        self::version($message);
        Instant::parse(Xml::attribute($message, 'IssueInstant'), 'IssueInstant');

        return $id;
    }

    public static function issuer(DOMElement $element, string $expected, bool $required): string
    {
        $issuer = Xml::optional(parent: $element, namespace: Xml::ASSERTION, name: 'Issuer');

        if ($issuer === null) {
            return $required ? throw UnexpectedElementException::notExactlyOne('saml:Issuer', Xml::name($element)) : $expected;
        }

        $value = Xml::text($issuer);
        $format = Xml::optionalAttribute($issuer, 'Format');

        if ($value !== $expected) {
            throw IssuerMismatchException::notTheIdentityProvider($expected, $value);
        }

        if ($format !== null && $format !== Xml::ENTITY_FORMAT) {
            throw IssuerMismatchException::notAnEntity($format);
        }

        return $value;
    }

    public static function destination(DOMElement $message, string $url, bool $signed): void
    {
        $destination = Xml::optionalAttribute($message, 'Destination');

        if ($destination === null) {
            if ($signed) {
                throw DestinationMismatchException::missing();
            }

            return;
        }

        if ($destination !== $url) {
            throw DestinationMismatchException::elsewhere($url, $destination);
        }
    }

    public static function status(DOMElement $message): void
    {
        $status = Xml::one(parent: $message, namespace: Xml::PROTOCOL, name: 'Status');
        $code = Xml::one(parent: $status, namespace: Xml::PROTOCOL, name: 'StatusCode');
        $codes = [];

        for ($current = $code; $current !== null; $current = Xml::optional(parent: $current, namespace: Xml::PROTOCOL, name: 'StatusCode')) {
            $codes[] = Xml::attribute($current, 'Value');
        }

        if ($codes[0] !== Xml::SUCCESS) {
            $message = Xml::optional(parent: $status, namespace: Xml::PROTOCOL, name: 'StatusMessage');

            throw StatusNotSuccessException::answered($codes, $message === null ? null : Xml::text($message));
        }
    }
}
