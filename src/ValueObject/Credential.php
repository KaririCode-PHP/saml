<?php

declare(strict_types=1);

namespace KaririCode\Saml\ValueObject;

use KaririCode\Saml\Exception\SamlConfigurationException;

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
 *     $credential = new Credential(PrivateKey::fromPem($keyPem), Certificate::fromPem($certificatePem));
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
            throw SamlConfigurationException::invalidPrivateKey('the certificate does not publish this key');
        }
    }
}
