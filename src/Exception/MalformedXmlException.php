<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\ProtocolException;

// ── Exception: MalformedXmlException ─────────────────────────────────
// A SAML message that is not well-formed XML.
// ─────────────────────────────────────────────────────────────────────

/**
 * A SAML message that is not well-formed XML.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Protocol, code 4802 (SamlCode::MalformedXml). Its
 * private constructor fixes the code; each named constructor states one
 * rule. It implements MessageRejectedException, so a catch of that name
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
 * Example: a response cut in the middle of a tag throws notWellFormed(73,
 * 1), with the code and the line libxml reported.
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://www.w3.org/TR/xml/#sec-well-formed
 *
 * @api
 */
final class MalformedXmlException extends ProtocolException implements MessageRejectedException
{
    /** The code of the error libxml reported, null when it reported none. */
    public private(set) ?int $libxmlCode = null;

    /** The line libxml reported the error at, null when it reported none. */
    public private(set) ?int $libxmlLine = null;

    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::MalformedXml, message: $message);
    }

    public static function notWellFormed(?int $libxmlCode, ?int $libxmlLine): self
    {
        $failure = new self('The SAML message is not well-formed XML.');
        $failure->libxmlCode = $libxmlCode;
        $failure->libxmlLine = $libxmlLine;

        return $failure;
    }
}
