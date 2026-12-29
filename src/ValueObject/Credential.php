<?php

declare(strict_types=1);

namespace KaririCode\Saml\ValueObject;

use KaririCode\Saml\Exception\InvalidPrivateKeyException;

// ── ValueObject: Credential ──────────────────────────────────────────
// A private key with the certificate that publishes its public half.
// ─────────────────────────────────────────────────────────────────────

/**
 * What the service provider signs or decrypts with, and the certificate
 * its metadata publishes for the identity provider. The two must pair: a
 * certificate for another key is refused when the credential is built.
 *
 * Preconditions: the certificate's public key is the private key's.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Saml\ValueObject\Certificate;
 * use KaririCode\Saml\ValueObject\Credential;
 * use KaririCode\Saml\ValueObject\PrivateKey;
 *
 * $key = openssl_pkey_new(['private_key_bits' => 2048]);
 * $csr = openssl_csr_new(['commonName' => 'sp.example'], $key);
 * openssl_x509_export(openssl_csr_sign($csr, null, $key, 365), $pem);
 * openssl_pkey_export($key, $keyPem);
 *
 * $credential = new Credential(PrivateKey::fromPem($keyPem), Certificate::fromPem($pem));
 *
 * assert($credential->certificate->pairsWith($credential->privateKey));
 * ```
 *
 * References: ADR-002; SAML metadata §2.4.1.1.
 *
 * @api
 */
final readonly class Credential
{
    public function __construct(
        public PrivateKey $privateKey,
        public Certificate $certificate,
    ) {
        if (!$certificate->pairsWith($privateKey)) {
            throw InvalidPrivateKeyException::notOfCertificate();
        }
    }
}
