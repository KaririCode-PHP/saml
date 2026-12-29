<?php

declare(strict_types=1);

namespace KaririCode\Saml\Enum;

// ── Enum: SignatureAlgorithm ─────────────────────────────────────────
// The signature algorithms the package accepts and produces.
// ─────────────────────────────────────────────────────────────────────

/**
 * RSA (PKCS #1 v1.5) and ECDSA over SHA-256 and SHA-512, by their URIs in
 * RFC 9231 §2.3. SHA-1 and every other algorithm are refused: the
 * allowlist of a service provider is a subset of these cases (ADR-002).
 *
 * Backed (ARFA 1.3 E-003): the value is the URI that names the signature
 * algorithm in SAML messages and metadata, read and written as it is.
 *
 * Preconditions: none.
 *
 * Thread-safety: an enum.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Saml\Enum\SignatureAlgorithm;
 *
 * $algorithm = SignatureAlgorithm::EcdsaSha256;
 *
 * assert($algorithm->hash() === 'sha256' && $algorithm->isEcdsa());
 * assert(SignatureAlgorithm::tryFrom('http://www.w3.org/2000/09/xmldsig#rsa-sha1') === null);
 * ```
 *
 * References: ADR-002; RFC 9231 §2.3; XML Signature 1.1 §6.4.
 *
 * @api
 */
enum SignatureAlgorithm: string
{
    case RsaSha256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';
    case RsaSha512 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha512';
    case EcdsaSha256 = 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256';
    case EcdsaSha512 = 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512';

    /** The OpenSSL digest name the signature is computed over. */
    public function hash(): string
    {
        return match ($this) {
            self::RsaSha256, self::EcdsaSha256 => 'sha256',
            self::RsaSha512, self::EcdsaSha512 => 'sha512',
        };
    }

    /** Whether the key is an elliptic-curve key; an RSA key otherwise. */
    public function isEcdsa(): bool
    {
        return $this === self::EcdsaSha256 || $this === self::EcdsaSha512;
    }
}
