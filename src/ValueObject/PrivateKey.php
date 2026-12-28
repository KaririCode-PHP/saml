<?php

declare(strict_types=1);

namespace KaririCode\Saml\ValueObject;

use KaririCode\Saml\Core\KeyFacts;
use KaririCode\Saml\Core\Xml\EcdsaSignature;
use KaririCode\Saml\Enum\SignatureAlgorithm;
use KaririCode\Saml\Exception\InvalidPrivateKeyException;
use KaririCode\Saml\Exception\InvalidSettingException;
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
 * ```php
 * use KaririCode\Saml\Enum\SignatureAlgorithm;
 * use KaririCode\Saml\ValueObject\PrivateKey;
 *
 * $key = openssl_pkey_new(['private_key_bits' => 2048]);
 * openssl_pkey_export($key, $pem, 'correct horse');
 *
 * $private = PrivateKey::fromPem($pem, 'correct horse');
 * $signature = $private->sign('SAMLRequest=fZA', SignatureAlgorithm::RsaSha256);
 *
 * assert(strlen($signature) === 256);
 * assert(!$private->supports(SignatureAlgorithm::EcdsaSha256));
 * ```
 *
 * References: ADR-002; ADR-003; ASVS 5.0 V11.3.1, V11.6.1.
 *
 * @api
 */
final readonly class PrivateKey
{
    private OpenSSLAsymmetricKey $key;

    private int $keyType;

    /** The octet length of r and s for an EC key, 0 for RSA. */
    private int $ecSize;

    private string $publicPem;

    private function __construct(OpenSSLAsymmetricKey $key)
    {
        $facts = KeyFacts::of($key) ?? throw InvalidPrivateKeyException::weakKey();
        [$this->keyType, $this->ecSize, $this->publicPem] = $facts;
        $this->key = $key;
    }

    public static function fromPem(#[SensitiveParameter] string $pem, #[SensitiveParameter] ?string $passphrase = null): self
    {
        $key = openssl_pkey_get_private($pem, $passphrase);

        if ($key === false) {
            throw InvalidPrivateKeyException::notPem();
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
            throw InvalidSettingException::algorithmOfAnotherKey();
        }

        $signature = '';

        if (!openssl_sign($data, $signature, $this->key, $algorithm->hash())) {
            throw InvalidPrivateKeyException::cannotSign(); // @codeCoverageIgnore
        }

        return $algorithm->isEcdsa() ? EcdsaSignature::fromDer(self::text($signature), $this->ecSize) : self::text($signature);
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

        return openssl_private_decrypt($wrapped, $key, $this->key, OPENSSL_PKCS1_OAEP_PADDING) ? self::text($key) : null;
    }

    /** Whether the public half of this key is the given public key. */
    public function matches(OpenSSLAsymmetricKey $publicKey): bool
    {
        $facts = KeyFacts::of($publicKey);

        return $facts !== null && hash_equals($this->publicPem, $facts[2]);
    }

    /** The by-reference result of an OpenSSL call, as a string. */
    private static function text(mixed $value): string
    {
        return is_string($value) ? $value : '';
    }

}
