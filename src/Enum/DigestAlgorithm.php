<?php

declare(strict_types=1);

namespace KaririCode\Saml\Enum;

// ── Enum: DigestAlgorithm ────────────────────────────────────────────
// The digests a signature reference may use.
// ─────────────────────────────────────────────────────────────────────

/**
 * SHA-256 and SHA-512 by their URIs in XML Encryption 1.1 §5.8. SHA-1 is
 * refused (ADR-002).
 *
 * Backed (ARFA 1.3 E-003): the value is the URI that names the digest in
 * SAML messages and metadata, read and written as it is.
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
 * use KaririCode\Saml\Enum\DigestAlgorithm;
 *
 * $digest = DigestAlgorithm::from('http://www.w3.org/2001/04/xmlenc#sha256');
 *
 * assert($digest->hash() === 'sha256');
 * assert(DigestAlgorithm::tryFrom('http://www.w3.org/2000/09/xmldsig#sha1') === null);
 * ```
 *
 * References: ADR-002; XML Encryption 1.1 §5.8.2, §5.8.4.
 *
 * @api
 */
enum DigestAlgorithm: string
{
    case Sha256 = 'http://www.w3.org/2001/04/xmlenc#sha256';
    case Sha512 = 'http://www.w3.org/2001/04/xmlenc#sha512';

    /** The name hash() takes. */
    public function hash(): string
    {
        return $this === self::Sha256 ? 'sha256' : 'sha512';
    }
}
