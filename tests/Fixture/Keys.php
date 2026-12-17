<?php

declare(strict_types=1);

namespace KaririCode\Saml\Tests\Fixture;

use KaririCode\Saml\ValueObject\Certificate;
use KaririCode\Saml\ValueObject\Credential;
use KaririCode\Saml\ValueObject\PrivateKey;

/**
 * Key pairs and self-signed certificates, generated once per process so no
 * private key is committed.
 */
final class Keys
{
    /** @var array<string, array{string, string}> */
    private static array $pairs = [];

    /**
     * @return array{string, string} the private key PEM and the certificate PEM
     */
    public static function rsa(string $name, int $bits = 2048): array
    {
        return self::$pairs["rsa-{$name}-{$bits}"] ??= self::pair($name, ['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => $bits]);
    }

    /**
     * @return array{string, string}
     */
    public static function ec(string $name, string $curve = 'prime256v1'): array
    {
        return self::$pairs["ec-{$name}-{$curve}"] ??= self::pair($name, ['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $curve]);
    }

    /**
     * A DSA pair, a key type SAML signs with nowhere.
     *
     * @return array{string, string}
     */
    public static function dsa(string $name): array
    {
        return self::$pairs["dsa-{$name}"] ??= self::pair($name, ['private_key_type' => OPENSSL_KEYTYPE_DSA, 'private_key_bits' => 1024]);
    }

    public static function credential(string $name, bool $ec = false, string $curve = 'prime256v1'): Credential
    {
        [$key, $certificate] = $ec ? self::ec($name, $curve) : self::rsa($name);

        return new Credential(PrivateKey::fromPem($key), Certificate::fromPem($certificate));
    }

    public static function certificate(string $name, bool $ec = false, string $curve = 'prime256v1'): Certificate
    {
        return Certificate::fromPem(($ec ? self::ec($name, $curve) : self::rsa($name))[1]);
    }

    /**
     * @param array<string, int|string> $options
     * @return array{string, string}
     */
    private static function pair(string $name, array $options): array
    {
        $key = openssl_pkey_new($options);
        \assert($key !== false);
        $signer = $key;
        $csr = openssl_csr_new(['commonName' => $name . '.example'], $signer, ['digest_alg' => 'sha256']);
        \assert($csr !== false && $csr !== true);
        $certificate = openssl_csr_sign($csr, null, $key, 36500, ['digest_alg' => 'sha256']);
        \assert($certificate !== false);
        openssl_pkey_export($key, $keyPem);
        openssl_x509_export($certificate, $certificatePem);
        \assert(\is_string($keyPem) && \is_string($certificatePem));

        return [$keyPem, $certificatePem];
    }
}
