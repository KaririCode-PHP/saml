<?php

declare(strict_types=1);

namespace KaririCode\Saml\Enum;

// ── Enum: BlockCipher ────────────────────────────────────────────────
// The ciphers an encrypted assertion may be encrypted with.
// ─────────────────────────────────────────────────────────────────────

/**
 * AES-GCM (XML Encryption 1.1 §5.2.4) is accepted by default; AES-CBC
 * (§5.2.3) only when the security policy allows it, since CBC without a
 * signature on the plaintext is open to the padding-oracle attack on XML
 * Encryption (ADR-003).
 *
 * Backed (ARFA 1.3 E-003): the value is the URI that names the block
 * cipher in SAML messages and metadata, read and written as it is.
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
 * use KaririCode\Saml\Enum\BlockCipher;
 *
 * $cipher = BlockCipher::Aes256Gcm;
 *
 * assert($cipher->keyLength() === 32 && $cipher->isGcm());
 * assert($cipher->openssl() === 'aes-256-gcm');
 * ```
 *
 * References: ADR-003; XML Encryption 1.1 §5.2.1, §5.2.3, §5.2.4.
 *
 * @api
 */
enum BlockCipher: string
{
    case Aes128Gcm = 'http://www.w3.org/2009/xmlenc11#aes128-gcm';
    case Aes192Gcm = 'http://www.w3.org/2009/xmlenc11#aes192-gcm';
    case Aes256Gcm = 'http://www.w3.org/2009/xmlenc11#aes256-gcm';
    case Aes128Cbc = 'http://www.w3.org/2001/04/xmlenc#aes128-cbc';
    case Aes192Cbc = 'http://www.w3.org/2001/04/xmlenc#aes192-cbc';
    case Aes256Cbc = 'http://www.w3.org/2001/04/xmlenc#aes256-cbc';

    /** The key length in bytes. */
    public function keyLength(): int
    {
        return match ($this) {
            self::Aes128Gcm, self::Aes128Cbc => 16,
            self::Aes192Gcm, self::Aes192Cbc => 24,
            self::Aes256Gcm, self::Aes256Cbc => 32,
        };
    }

    /** Whether the cipher authenticates the plaintext (GCM). */
    public function isGcm(): bool
    {
        return $this === self::Aes128Gcm || $this === self::Aes192Gcm || $this === self::Aes256Gcm;
    }

    /** The cipher name openssl_decrypt() takes. */
    public function openssl(): string
    {
        return 'aes-' . ($this->keyLength() * 8) . ($this->isGcm() ? '-gcm' : '-cbc');
    }
}
