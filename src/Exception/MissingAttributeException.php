<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\ProtocolException;

// ── Exception: MissingAttributeException ─────────────────────────────
// An element without an attribute SAML requires, or with that attribute
// empty.
// ─────────────────────────────────────────────────────────────────────

/**
 * An element without an attribute SAML requires, or with that attribute
 * empty.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Protocol, code 4806 (SamlCode::MissingAttribute). Its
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
 * Example: a samlp:Response without ID throws on('ID', 'samlp:Response').
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf
 *
 * @api
 */
final class MissingAttributeException extends ProtocolException implements MessageRejectedException
{
    /** The missing attribute. */
    public private(set) string $attribute = '';

    /** The element that lacks it. */
    public private(set) string $element = '';

    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::MissingAttribute, message: $message);
    }

    public static function on(string $attribute, string $element): self
    {
        $failure = new self(self::quote($element) . ' must carry the attribute ' . self::quote($attribute) . '.');
        $failure->attribute = $attribute;
        $failure->element = $element;

        return $failure;
    }
}
