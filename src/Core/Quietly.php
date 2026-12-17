<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core;

use Closure;

// ── Core: Quietly ────────────────────────────────────────────────────
// Runs a PHP function whose failure is a warning, and reads its result.
// ─────────────────────────────────────────────────────────────────────

/**
 * openssl_x509_read() and inflate_add() report bad input with E_WARNING
 * as well as with their return value. The package reads the return value
 * and throws its own exception; the warning would only reach the log of
 * the application with the attacker's bytes in it. The handler is
 * installed for the call alone and always removed.
 *
 * Preconditions: an operation that signals failure by its return value.
 *
 * Thread-safety: changes the error handler for the duration of the call.
 *
 * Side effects: none beyond the operation's.
 *
 * Example:
 *
 *     $certificate = Quietly::run(static fn(): mixed => openssl_x509_read($pem));
 *
 * References: ADR-002.
 *
 * @internal
 */
final readonly class Quietly
{
    /**
     * @template T
     * @param Closure(): T $operation
     * @return T
     */
    public static function run(Closure $operation): mixed
    {
        set_error_handler(static fn(): bool => true, E_WARNING | E_NOTICE);

        try {
            return $operation();
        } finally {
            restore_error_handler();
        }
    }
}
