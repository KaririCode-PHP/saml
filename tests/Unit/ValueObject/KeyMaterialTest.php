<?php

declare(strict_types=1);

namespace KaririCode\Saml\Tests\Unit\ValueObject;

use KaririCode\Saml\Core\KeyFacts;
use KaririCode\Saml\Core\Xml\EcdsaSignature;
use KaririCode\Saml\Enum\SignatureAlgorithm;
use KaririCode\Saml\Exception\SamlCode;
use KaririCode\Saml\Exception\SamlConfigurationException;
use KaririCode\Saml\Tests\Fixture\Keys;
use KaririCode\Saml\Tests\Support\Rejection;
use KaririCode\Saml\ValueObject\Certificate;
use KaririCode\Saml\ValueObject\Credential;
use KaririCode\Saml\ValueObject\PrivateKey;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(Certificate::class)]
#[CoversClass(PrivateKey::class)]
#[CoversClass(Credential::class)]
#[CoversClass(KeyFacts::class)]
#[CoversClass(EcdsaSignature::class)]
#[CoversClass(SamlConfigurationException::class)]
final class KeyMaterialTest extends TestCase
{
    #[Test]
    public function aCertificateIsReadFromPemOrBase64(): void
    {
        [, $pem] = Keys::rsa('idp');
        $certificate = Certificate::fromPem("text before\n" . $pem . "text after");
        self::assertSame(1, preg_match('/-----BEGIN CERTIFICATE-----(.+)-----END CERTIFICATE-----/s', $pem, $match));
        $der = (string) base64_decode((string) preg_replace('/\s+/', '', $match[1] ?? ''), true);

        self::assertSame(base64_encode($der), $certificate->base64);
        self::assertSame(hash('sha256', $der), $certificate->fingerprint);
        self::assertSame($certificate->fingerprint, Certificate::fromBase64(chunk_split($certificate->base64, 64, "\n"))->fingerprint);
    }

    /** @return iterable<string, array{\Closure(): Certificate}> */
    public static function badCertificates(): iterable
    {
        yield 'no PEM block' => [static fn(): Certificate => Certificate::fromPem('-----BEGIN PUBLIC KEY-----AAAA-----END PUBLIC KEY-----')];
        yield 'no base64' => [static fn(): Certificate => Certificate::fromBase64('not base64!')];
        yield 'nothing' => [static fn(): Certificate => Certificate::fromBase64(" \n")];
        yield 'not a certificate' => [static fn(): Certificate => Certificate::fromBase64(base64_encode('not a certificate'))];
        yield 'an RSA key of 1024 bits' => [static fn(): Certificate => Certificate::fromPem(Keys::rsa('weak', 1024)[1])];
        yield 'a curve outside the allowlist' => [static fn(): Certificate => Certificate::fromPem(Keys::ec('k1', 'secp256k1')[1])];
        yield 'a DSA key' => [static fn(): Certificate => Certificate::fromPem(Keys::dsa('dsa')[1])];
    }

    /** @param \Closure(): Certificate $read */
    #[Test]
    #[DataProvider('badCertificates')]
    public function aCertificateMustBeX509WithAStrongKey(\Closure $read): void
    {
        Rejection::expect(SamlCode::InvalidCertificate, $read, SamlConfigurationException::class);
    }

    #[Test]
    public function aCertificateVerifiesOnlyTheAlgorithmsOfItsKey(): void
    {
        $rsa = Keys::credential('idp');
        $ec = Keys::credential('idp-ec', ec: true);

        self::assertTrue($rsa->certificate->verifies('data', $rsa->privateKey->sign('data', SignatureAlgorithm::RsaSha256), SignatureAlgorithm::RsaSha256));
        self::assertFalse($rsa->certificate->verifies('data', $rsa->privateKey->sign('data', SignatureAlgorithm::RsaSha256), SignatureAlgorithm::RsaSha512));
        self::assertFalse($rsa->certificate->verifies('data', $rsa->privateKey->sign('data', SignatureAlgorithm::RsaSha256), SignatureAlgorithm::EcdsaSha256));
        self::assertFalse($rsa->certificate->verifies('other', $rsa->privateKey->sign('data', SignatureAlgorithm::RsaSha256), SignatureAlgorithm::RsaSha256));

        $raw = $ec->privateKey->sign('data', SignatureAlgorithm::EcdsaSha256);
        self::assertSame(64, \strlen($raw), 'r and s of P-256, 32 bytes each');
        self::assertTrue($ec->certificate->verifies('data', $raw, SignatureAlgorithm::EcdsaSha256));
        self::assertFalse($ec->certificate->verifies('data', $raw, SignatureAlgorithm::RsaSha256));
        self::assertFalse($ec->certificate->verifies('data', substr($raw, 1), SignatureAlgorithm::EcdsaSha256));
        self::assertFalse($ec->certificate->verifies('data', $raw . "\0", SignatureAlgorithm::EcdsaSha256));
        self::assertFalse($ec->certificate->verifies('data', strrev($raw), SignatureAlgorithm::EcdsaSha256));

        $key = openssl_pkey_get_private(Keys::ec('idp-ec')[0]);
        \assert($key !== false);
        self::assertTrue(openssl_sign('data', $der, $key, 'sha256'));
        self::assertIsString($der);
        self::assertFalse($ec->certificate->verifies('data', $der, SignatureAlgorithm::RsaSha256), 'an EC key verifies no RSA algorithm');
    }

    #[Test]
    public function ecdsaSignaturesHaveTheSizeOfTheirCurve(): void
    {
        foreach (['prime256v1' => 64, 'secp384r1' => 96, 'secp521r1' => 132] as $curve => $size) {
            $credential = Keys::credential('ec-' . $curve, ec: true, curve: $curve);

            for ($i = 0; $i < 8; ++$i) {
                $raw = $credential->privateKey->sign("data {$i}", SignatureAlgorithm::EcdsaSha512);
                self::assertSame($size, \strlen($raw));
                self::assertTrue($credential->certificate->verifies("data {$i}", $raw, SignatureAlgorithm::EcdsaSha512));
            }
        }
    }

    #[Test]
    public function aPrivateKeyIsReadFromPemWithItsPassphrase(): void
    {
        [$pem] = Keys::rsa('idp');
        $key = openssl_pkey_get_private($pem);
        \assert($key !== false);
        openssl_pkey_export($key, $encrypted, 'secret');
        \assert(\is_string($encrypted));

        self::assertTrue(PrivateKey::fromPem($encrypted, 'secret')->supports(SignatureAlgorithm::RsaSha256));
        self::assertStringContainsString('passphrase', Rejection::expect(SamlCode::InvalidPrivateKey, static fn(): PrivateKey => PrivateKey::fromPem($encrypted, 'wrong'))->getMessage());
        Rejection::expect(SamlCode::InvalidPrivateKey, static fn(): PrivateKey => PrivateKey::fromPem('not a key'));
        Rejection::expect(SamlCode::InvalidPrivateKey, static fn(): PrivateKey => PrivateKey::fromPem(Keys::rsa('weak', 1024)[0]));
        Rejection::expect(SamlCode::InvalidPrivateKey, static fn(): PrivateKey => PrivateKey::fromPem(Keys::ec('k1', 'secp256k1')[0]));
    }

    #[Test]
    public function aPrivateKeySignsAndUnwrapsWithItsOwnAlgorithms(): void
    {
        $rsa = Keys::credential('idp')->privateKey;
        $ec = Keys::credential('idp-ec', ec: true)->privateKey;

        self::assertTrue($rsa->supports(SignatureAlgorithm::RsaSha512));
        self::assertFalse($rsa->supports(SignatureAlgorithm::EcdsaSha256));
        self::assertTrue($ec->supports(SignatureAlgorithm::EcdsaSha512));
        self::assertFalse($ec->supports(SignatureAlgorithm::RsaSha256));
        Rejection::expect(SamlCode::InvalidSetting, static fn(): string => $ec->sign('data', SignatureAlgorithm::RsaSha256));

        $public = openssl_pkey_get_public('-----BEGIN CERTIFICATE-----' . "\n" . chunk_split(Keys::credential('idp')->certificate->base64, 64, "\n") . '-----END CERTIFICATE-----');
        \assert($public !== false);
        openssl_public_encrypt('content key', $wrapped, $public, OPENSSL_PKCS1_OAEP_PADDING);
        \assert(\is_string($wrapped));

        self::assertSame('content key', $rsa->unwrap($wrapped));
        self::assertNull($rsa->unwrap('garbage'));
        self::assertNull($ec->unwrap($wrapped));
        self::assertNull(Keys::credential('other')->privateKey->unwrap($wrapped));
    }

    #[Test]
    public function aCredentialPairsAKeyWithItsCertificate(): void
    {
        $rsa = Keys::credential('idp');
        $credential = new Credential($rsa->privateKey, $rsa->certificate);

        self::assertSame($rsa->certificate, $credential->certificate);
        self::assertStringContainsString('does not publish this key', Rejection::expect(SamlCode::InvalidPrivateKey, static fn(): Credential => new Credential($rsa->privateKey, Keys::certificate('other')))->getMessage());
        Rejection::expect(SamlCode::InvalidPrivateKey, static fn(): Credential => new Credential(Keys::credential('idp-ec', ec: true)->privateKey, $rsa->certificate));
    }

    #[Test]
    public function derAndRawEcdsaSignaturesConvert(): void
    {
        self::assertSame("\x30\x06\x02\x01\x01\x02\x01\x02", EcdsaSignature::toDer("\x00\x01\x00\x02"));
        self::assertSame("\x30\x08\x02\x02\x00\x80\x02\x02\x00\xFF", EcdsaSignature::toDer("\x80\xFF"));
        self::assertSame("\x30\x06\x02\x01\x00\x02\x01\x00", EcdsaSignature::toDer("\x00\x00"));
        self::assertSame("\x00\x01\x00\x02", EcdsaSignature::fromDer("\x30\x06\x02\x01\x01\x02\x01\x02", 2));
        self::assertSame("\x00\x80\x00\xFF", EcdsaSignature::fromDer("\x30\x08\x02\x02\x00\x80\x02\x02\x00\xFF", 2));

        $half = "\x00\x00\x00\x00" . str_repeat("\x01", 62);
        self::assertSame("\x30\x81\x80\x02\x3E", substr(EcdsaSignature::toDer($half . $half), 0, 5), 'a length of 128 takes the long form');

        $long = str_repeat("\x7F", 66) . str_repeat("\x01", 66);
        $der = EcdsaSignature::toDer($long);
        self::assertSame("\x30\x81\x88\x02\x42", substr($der, 0, 5));
        self::assertSame($long, EcdsaSignature::fromDer($der, 66));

        foreach (['', "\x01", str_repeat("\x01", 134)] as $raw) {
            Rejection::expect(SamlCode::MalformedSignature, static fn(): string => EcdsaSignature::toDer($raw));
        }

        foreach (['', "\x31\x00", "\x30\x06\x03\x01\x01\x02\x01\x02", "\x30\x06\x02\x01\x01\x04\x01\x02"] as $der) {
            Rejection::expect(SamlCode::MalformedSignature, static fn(): string => EcdsaSignature::fromDer($der, 2));
        }
    }
}
