<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: SignatureRejectedException ────────────────────────────
// A signature or an encryption the service provider does not accept.
// ─────────────────────────────────────────────────────────────────────

/**
 * The message is not proven to come from the identity provider: a
 * signature is missing, does not verify with a configured certificate,
 * covers another element than the one read, uses an algorithm outside the
 * allowlist, or the encrypted assertion does not decrypt. Every decryption
 * failure carries the same code and message, so a caller cannot learn why
 * (ADR-003).
 *
 * Preconditions: none.
 *
 * Thread-safety: an exception is not shared.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     throw SignatureRejectedException::missing('saml:Assertion');
 *
 * References: ADR-002; ADR-003; ASVS 5.0 V9.1.1, V9.1.2, V9.1.3.
 *
 * @api
 */
final class SignatureRejectedException extends UnauthenticatedException implements SamlException
{
    private function __construct(SamlCode $code, string $message)
    {
        parent::__construct(errorCode: $code, message: $message);
    }

    public static function missing(string $element): self
    {
        return new self(SamlCode::SignatureMissing, self::quote($element) . ' must be signed by the identity provider.');
    }

    public static function invalid(): self
    {
        return new self(SamlCode::SignatureInvalid, 'The signature does not verify with any configured certificate of the identity provider.');
    }

    public static function digestMismatch(): self
    {
        return new self(SamlCode::DigestMismatch, 'The signed element changed after it was signed: its digest does not match.');
    }

    public static function algorithmNotAllowed(string $kind, string $algorithm): self
    {
        return new self(SamlCode::AlgorithmNotAllowed, "The {$kind} " . self::quote($algorithm) . ' is not allowed.');
    }

    public static function referenceMismatch(): self
    {
        return new self(SamlCode::ReferenceMismatch, 'The signature must reference the element that carries it, and nothing else.');
    }

    public static function duplicateId(string $id): self
    {
        return new self(SamlCode::DuplicateId, 'The ID ' . self::quote($id) . ' appears on more than one element.');
    }

    public static function malformed(string $reason): self
    {
        return new self(SamlCode::MalformedSignature, "The signature is malformed: {$reason}.");
    }

    public static function decryptionFailed(): self
    {
        return new self(SamlCode::DecryptionFailed, 'The encrypted assertion could not be decrypted.');
    }

    public static function encryptionRequired(): self
    {
        return new self(SamlCode::EncryptionRequired, 'The assertion must be encrypted for this service provider.');
    }
}
