<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: DuplicateIdException ──────────────────────────────────
// An ID that appears on more than one element, the ground of a
// signature wrapping attack.
// ─────────────────────────────────────────────────────────────────────

/**
 * An ID that appears on more than one element, the ground of a signature
 * wrapping attack.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Unauthenticated, code 4825 (SamlCode::DuplicateId). Its
 * private constructor fixes the code; each named constructor states one
 * rule. It implements SignatureRejectedException, so a catch of that name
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
 * Example: two elements with ID="_a" throw onSeveralElements('_a').
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://www.w3.org/TR/xmldsig-core1/
 *
 * @api
 */
final class DuplicateIdException extends UnauthenticatedException implements SignatureRejectedException
{
    /** The repeated ID. */
    public private(set) string $id = '';

    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::DuplicateId, message: $message);
    }

    public static function onSeveralElements(string $id): self
    {
        $failure = new self('An ID appears on more than one element.');
        $failure->id = $id;

        return $failure;
    }
}
