<?php

declare(strict_types=1);

namespace KaririCode\Saml\Enum;

// ── Enum: KeyTransport ───────────────────────────────────────────────
// How the key of an encrypted assertion is wrapped for the SP.
// ─────────────────────────────────────────────────────────────────────

/**
 * RSA-OAEP, by the URI of XML Encryption 1.0 (MGF1 with SHA-1) and of 1.1;
 * both are read with SHA-1 as the OAEP digest and as the MGF1 digest,
 * which is what PHP 8.4's OpenSSL binding decrypts. RSA PKCS #1 v1.5 key
 * transport is refused (ADR-003).
 *
 * Backed (ARFA 1.3 E-003): the value is the URI that names the key
 * transport in SAML messages and metadata, read and written as it is.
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
 * use KaririCode\Saml\Enum\KeyTransport;
 *
 * $oaep = KeyTransport::from('http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p');
 *
 * assert($oaep === KeyTransport::RsaOaepMgf1p);
 * assert(KeyTransport::tryFrom('http://www.w3.org/2001/04/xmlenc#rsa-1_5') === null);
 * ```
 *
 * References: ADR-003; XML Encryption 1.1 §5.5.2.
 *
 * @api
 */
enum KeyTransport: string
{
    case RsaOaepMgf1p = 'http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p';
    case RsaOaep = 'http://www.w3.org/2009/xmlenc11#rsa-oaep';
}
