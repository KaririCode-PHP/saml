<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\ProtocolException;

// ── Exception: MessageTooLargeException ──────────────────────────────
// A SAML message larger than the limit of
// SecurityPolicy::$maxMessageBytes.
// ─────────────────────────────────────────────────────────────────────

/**
 * A SAML message larger than the limit of
 * SecurityPolicy::$maxMessageBytes.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Protocol, code 4801 (SamlCode::MessageTooLarge). Its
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
 * Example: a response of 2 MiB with maxMessageBytes 262144 throws
 * beyond(262144).
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf
 *
 * @api
 */
final class MessageTooLargeException extends ProtocolException implements MessageRejectedException
{
    /** The most bytes a message may take. */
    public private(set) int $limit = 0;

    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::MessageTooLarge, message: $message);
    }

    public static function beyond(int $limit): self
    {
        $failure = new self("The SAML message is larger than {$limit} bytes.");
        $failure->limit = $limit;

        return $failure;
    }
}
