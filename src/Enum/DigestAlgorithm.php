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
 * Preconditions: none.
 *
 * Thread-safety: an enum.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     DigestAlgorithm::Sha256->hash(); // 'sha256'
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
