<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\ErrorCode;
use Throwable;

// ── Exception: SamlException ─────────────────────────────────────────
// The marker every exception of the package carries.
// ─────────────────────────────────────────────────────────────────────

/**
 * Catch this type to handle every failure of the package in one place.
 * Its code is one of {@see SamlCode}; the family of the concrete class
 * (protocol, unauthenticated, configuration) says who has to act.
 *
 * Preconditions: none.
 *
 * Thread-safety: an exception is not shared.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     try {
 *         $login = $serviceProvider->acceptLogin($request, $pending);
 *     } catch (SamlException $error) {
 *         $log->warning($error->getMessage(), ['code' => $error->errorCode->value]);
 *     }
 *
 * References: ADR-006.
 *
 * @api
 */
interface SamlException extends Throwable
{
    public ErrorCode $errorCode { get; }
}
