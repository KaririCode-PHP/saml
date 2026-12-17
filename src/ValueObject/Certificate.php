<?php

declare(strict_types=1);

namespace KaririCode\Saml\ValueObject;

use KaririCode\Saml\Core\Xml\EcdsaSignature;
use KaririCode\Saml\Enum\SignatureAlgorithm;
use KaririCode\Saml\Exception\SamlConfigurationException;
use OpenSSLAsymmetricKey;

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
 * References: ADR-002; ASVS 5.0 V9.1.3, V11.
 *
 * @api
 */
final readonly class Certificate
{
    private const array CURVES = ['prime256v1' => 32, 'secp384r1' => 48, 'secp521r1' => 66];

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
        $certificate = openssl_x509_read($pem);
        $key = $certificate === false ? false : openssl_pkey_get_public($certificate);

        if ($key === false) {
            throw SamlConfigurationException::invalidCertificate('it is not an X.509 certificate');
        }

        $details = openssl_pkey_get_details($key);
        [$this->keyType, $this->ecSize] = self::checkKey(is_array($details) ? $details : []);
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

    /**
     * @param array<array-key, mixed> $details
     * @return array{int, int}
     */
    private static function checkKey(array $details): array
    {
        $type = $details['type'] ?? null;

        if ($type === OPENSSL_KEYTYPE_RSA) {
            if (!is_int($details['bits'] ?? null) || $details['bits'] < 2048) {
                throw SamlConfigurationException::invalidCertificate('an RSA key must have at least 2048 bits');
            }

            return [OPENSSL_KEYTYPE_RSA, 0];
        }

        $curve = is_array($details['ec'] ?? null) ? ($details['ec']['curve_name'] ?? null) : null;

        if ($type === OPENSSL_KEYTYPE_EC && is_string($curve) && isset(self::CURVES[$curve])) {
            return [OPENSSL_KEYTYPE_EC, self::CURVES[$curve]];
        }

        throw SamlConfigurationException::invalidCertificate('the key must be RSA or ECDSA on P-256, P-384 or P-521');
    }
}
