<?php

declare(strict_types=1);

namespace KaririCode\Saml\ValueObject;

use KaririCode\Saml\Core\KeyFacts;
use KaririCode\Saml\Core\Quietly;
use KaririCode\Saml\Core\Xml\EcdsaSignature;
use KaririCode\Saml\Enum\SignatureAlgorithm;
use KaririCode\Saml\Exception\SamlConfigurationException;
use OpenSSLAsymmetricKey;
use OpenSSLCertificate;

// ── ValueObject: Certificate ─────────────────────────────────────────
// An X.509 certificate whose public key verifies signatures.
// ─────────────────────────────────────────────────────────────────────

/**
 * A certificate configured for a party: the identity provider's signing
 * certificates, or the service provider's own. Only its public key is
 * used, pinned by configuration; the validity period and the issuer chain
 * are not checked, as with keys pinned in SAML metadata (ADR-002). The key
 * must be RSA of at least 2048 bits or ECDSA on P-256, P-384 or P-521.
 *
 * Preconditions: a PEM certificate or the base64 of its DER encoding, the
 * form SAML metadata and ds:X509Certificate carry.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $certificate = Certificate::fromPem(file_get_contents('idp.crt'));
 *
 * References: ADR-002; ASVS 5.0 V9.1.3, V11.6.1.
 *
 * @api
 */
final readonly class Certificate
{
    /** The base64 of the DER encoding, without line breaks: the content of ds:X509Certificate. */
    public string $base64;

    /** The SHA-256 fingerprint of the DER encoding, lowercase hexadecimal. */
    public string $fingerprint;

    private OpenSSLAsymmetricKey $publicKey;

    private int $keyType;

    /** The octet length of r and s for an EC key, 0 for RSA. */
    private int $ecSize;

    private function __construct(string $der)
    {
        $pem = "-----BEGIN CERTIFICATE-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END CERTIFICATE-----\n";
        $certificate = Quietly::run(static fn(): mixed => openssl_x509_read($pem));
        $key = $certificate instanceof OpenSSLCertificate ? openssl_pkey_get_public($certificate) : false;

        if ($key === false) {
            throw SamlConfigurationException::invalidCertificate('it is not an X.509 certificate');
        }

        $facts = KeyFacts::of($key) ?? throw SamlConfigurationException::invalidCertificate('the key must be RSA of at least 2048 bits or ECDSA on P-256, P-384 or P-521');
        [$this->keyType, $this->ecSize] = $facts;
        $this->publicKey = $key;
        $this->base64 = base64_encode($der);
        $this->fingerprint = hash('sha256', $der);
    }

    public static function fromPem(string $pem): self
    {
        if (preg_match('/-----BEGIN CERTIFICATE-----([A-Za-z0-9+\/=\s]+)-----END CERTIFICATE-----/', $pem, $match) !== 1) {
            throw SamlConfigurationException::invalidCertificate('no PEM certificate block was found');
        }

        return self::fromBase64($match[1]);
    }

    public static function fromBase64(string $base64): self
    {
        $der = base64_decode((string) preg_replace('/\s+/', '', $base64), true);

        if ($der === false || $der === '') {
            throw SamlConfigurationException::invalidCertificate('it is not base64');
        }

        return new self($der);
    }

    /**
     * Verifies a signature made with this certificate's key. An ECDSA
     * signature is given as XML Signature carries it: r and s concatenated.
     */
    public function verifies(string $data, string $signature, SignatureAlgorithm $algorithm): bool
    {
        if ($algorithm->isEcdsa() !== ($this->keyType === OPENSSL_KEYTYPE_EC)) {
            return false;
        }

        if ($algorithm->isEcdsa()) {
            if (strlen($signature) !== 2 * $this->ecSize) {
                return false;
            }

            $signature = EcdsaSignature::toDer($signature);
        }

        return openssl_verify($data, $signature, $this->publicKey, $algorithm->hash()) === 1;
    }

    /** Whether this certificate's key pairs with the given private key. */
    public function pairsWith(PrivateKey $key): bool
    {
        return $key->matches($this->publicKey);
    }
}
