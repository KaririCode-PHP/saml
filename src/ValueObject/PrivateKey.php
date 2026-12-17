<?php

declare(strict_types=1);

namespace KaririCode\Saml\ValueObject;

use KaririCode\Saml\Core\Xml\EcdsaSignature;
use KaririCode\Saml\Enum\SignatureAlgorithm;
use KaririCode\Saml\Exception\SamlConfigurationException;
use OpenSSLAsymmetricKey;
use SensitiveParameter;

// ── ValueObject: PrivateKey ──────────────────────────────────────────
// The service provider's private key, for signing and decryption.
// ─────────────────────────────────────────────────────────────────────

/**
 * Signs the requests the service provider sends and unwraps the keys of
 * the assertions encrypted for it. The key never leaves the object: it is
 * not exported, printed or serialized. It must be RSA of at least 2048
 * bits or ECDSA on P-256, P-384 or P-521; decryption needs RSA. An
 * OpenSSL key cannot be serialized, so neither can this object.
 *
 * Preconditions: a PEM private key, optionally encrypted with a passphrase.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $key = PrivateKey::fromPem(file_get_contents('sp.key'));
 *
 * References: ADR-002; ADR-003; ASVS 5.0 V11.
 *
 * @api
 */
final readonly class PrivateKey
{
    private const array CURVES = ['prime256v1' => 32, 'secp384r1' => 48, 'secp521r1' => 66];

    private OpenSSLAsymmetricKey $key;

    private int $keyType;

    /** The octet length of r and s for an EC key, 0 for RSA. */
    private int $ecSize;

    private string $publicPem;

    private function __construct(OpenSSLAsymmetricKey $key)
    {
        $details = openssl_pkey_get_details($key);
        $details = is_array($details) ? $details : [];
        $type = $details['type'] ?? null;
        $curve = is_array($details['ec'] ?? null) ? ($details['ec']['curve_name'] ?? null) : null;

        if ($type === OPENSSL_KEYTYPE_RSA && is_int($details['bits'] ?? null) && $details['bits'] >= 2048) {
            $this->keyType = OPENSSL_KEYTYPE_RSA;
            $this->ecSize = 0;
        } elseif ($type === OPENSSL_KEYTYPE_EC && is_string($curve) && isset(self::CURVES[$curve])) {
            $this->keyType = OPENSSL_KEYTYPE_EC;
            $this->ecSize = self::CURVES[$curve];
        } else {
            throw SamlConfigurationException::invalidPrivateKey('it must be RSA of at least 2048 bits or ECDSA on P-256, P-384 or P-521');
        }

        $this->key = $key;
        $this->publicPem = is_string($details['key'] ?? null) ? $details['key'] : '';
    }

    public static function fromPem(#[SensitiveParameter] string $pem, #[SensitiveParameter] ?string $passphrase = null): self
    {
        $key = openssl_pkey_get_private($pem, $passphrase);

        if ($key === false) {
            throw SamlConfigurationException::invalidPrivateKey('it is not a PEM private key, or the passphrase is wrong');
        }

        return new self($key);
    }

    /** Whether the key signs with the given algorithm (RSA or ECDSA). */
    public function supports(SignatureAlgorithm $algorithm): bool
    {
        return $algorithm->isEcdsa() === ($this->keyType === OPENSSL_KEYTYPE_EC);
    }

    /**
     * Signs the data; an ECDSA signature comes back as XML Signature carries
     * it, r and s concatenated.
     */
    public function sign(string $data, SignatureAlgorithm $algorithm): string
    {
        if (!$this->supports($algorithm)) {
            throw SamlConfigurationException::invalidSetting('signatureAlgorithm', 'must match the type of the private key');
        }

        $signature = '';

        if (!openssl_sign($data, $signature, $this->key, $algorithm->hash())) {
            throw SamlConfigurationException::invalidPrivateKey('OpenSSL could not sign with it'); // @codeCoverageIgnore
        }

        return $algorithm->isEcdsa() ? EcdsaSignature::fromDer($signature, $this->ecSize) : $signature;
    }

    /**
     * Unwraps a key encrypted to this key with RSA-OAEP (SHA-1, MGF1 with
     * SHA-1). Returns null when it does not decrypt: the caller turns every
     * failure into the same error.
     */
    public function unwrap(string $wrapped): ?string
    {
        if ($this->keyType !== OPENSSL_KEYTYPE_RSA) {
            return null;
        }

        $key = '';

        return openssl_private_decrypt($wrapped, $key, $this->key, OPENSSL_PKCS1_OAEP_PADDING) && is_string($key) ? $key : null;
    }

    /** Whether the public half of this key is the given public key. */
    public function matches(OpenSSLAsymmetricKey $publicKey): bool
    {
        $details = openssl_pkey_get_details($publicKey);

        return is_array($details) && is_string($details['key'] ?? null) && hash_equals($this->publicPem, $details['key']);
    }

}
