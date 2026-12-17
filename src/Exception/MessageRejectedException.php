<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\ProtocolException;

// ── Exception: MessageRejectedException ──────────────────────────────
// A message the service provider cannot read.
// ─────────────────────────────────────────────────────────────────────

/**
 * The message is not a SAML message the package reads: empty, too large,
 * not well-formed XML, with a document type declaration, in another
 * encoding than UTF-8, missing an element or an attribute, or carried by
 * the binding in a form it does not define. Nothing in it was trusted.
 *
 * Preconditions: none.
 *
 * Thread-safety: an exception is not shared.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     throw MessageRejectedException::tooLarge(262144);
 *
 * References: ADR-002; ADR-006; ASVS 5.0 V1.5.1.
 *
 * @api
 */
final class MessageRejectedException extends ProtocolException implements SamlException
{
    private function __construct(SamlCode $code, string $message)
    {
        parent::__construct(errorCode: $code, message: $message);
    }

    public static function empty(): self
    {
        return new self(SamlCode::EmptyMessage, 'The SAML message is empty.');
    }

    public static function tooLarge(int $limit): self
    {
        return new self(SamlCode::MessageTooLarge, "The SAML message is larger than {$limit} bytes.");
    }

    public static function malformed(string $reason): self
    {
        return new self(SamlCode::MalformedXml, "The SAML message is not well-formed XML: {$reason}.");
    }

    public static function documentType(): self
    {
        return new self(SamlCode::DocumentTypeDeclaration, 'The SAML message carries a document type declaration; SAML messages never do.');
    }

    public static function encoding(): self
    {
        return new self(SamlCode::UnexpectedEncoding, 'The SAML message must be UTF-8 and start with "<".');
    }

    public static function unexpectedElement(string $expected, string $found): self
    {
        return new self(SamlCode::UnexpectedElement, 'Expected ' . self::quote($expected) . ', found ' . self::quote($found) . '.');
    }

    public static function missingElement(string $element, string $parent): self
    {
        return new self(SamlCode::UnexpectedElement, self::quote($parent) . ' must contain exactly one ' . self::quote($element) . '.');
    }

    public static function missingAttribute(string $attribute, string $element): self
    {
        return new self(SamlCode::MissingAttribute, self::quote($element) . ' must carry the attribute ' . self::quote($attribute) . '.');
    }

    public static function invalidEncoding(string $what): self
    {
        return new self(SamlCode::InvalidEncoding, "The {$what} is not valid in its encoding.");
    }

    public static function bindingParameter(string $parameter, string $rule): self
    {
        return new self(SamlCode::BindingParameter, 'The parameter ' . self::quote($parameter) . " {$rule}.");
    }

    public static function relayStateTooLong(): self
    {
        return new self(SamlCode::RelayStateTooLong, 'RelayState must not exceed 80 bytes (SAML bindings §3.4.3).');
    }

    public static function unsupportedVersion(string $element, string $version): self
    {
        return new self(SamlCode::UnsupportedVersion, self::quote($element) . ' has Version ' . self::quote($version) . '; only "2.0" is read.');
    }

    public static function invalidTimestamp(string $attribute, string $value): self
    {
        return new self(SamlCode::InvalidTimestamp, self::quote($attribute) . ' is not a UTC dateTime: ' . self::quote($value) . '.');
    }
}
