<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: AssertionReplayedException ────────────────────────────
// An assertion this service provider has already accepted.
// ─────────────────────────────────────────────────────────────────────

/**
 * An assertion this service provider has already accepted.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Unauthenticated, code 4860 (SamlCode::Replayed). Its
 * private constructor fixes the code; each named constructor states one
 * rule. It implements LoginRejectedException, so a catch of that name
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
 * Example:
 *
 * ```php
 * use KaririCode\Saml\Core\InMemoryReplayCache;
 * use KaririCode\Saml\Core\SystemClock;
 * use KaririCode\Saml\Exception\AssertionReplayedException;
 *
 * $cache = new InMemoryReplayCache(new SystemClock());
 * $expiresAt = new DateTimeImmutable('+5 minutes');
 * $cache->consume('_a1', $expiresAt);
 *
 * // acceptLogin() does this for a signed response that is posted a second time
 * try {
 *     $cache->consume('_a1', $expiresAt) || throw AssertionReplayedException::alreadyUsed('_a1');
 * } catch (AssertionReplayedException $refused) {
 *     assert($refused->id === '_a1');
 * }
 * assert(isset($refused));
 * ```
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf
 *
 * @api
 */
final class AssertionReplayedException extends UnauthenticatedException implements LoginRejectedException
{
    /** The ID of the assertion. */
    public private(set) string $id = '';

    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::Replayed, message: $message);
    }

    public static function alreadyUsed(string $id): self
    {
        $failure = new self('The assertion was already used.');
        $failure->id = $id;

        return $failure;
    }
}
