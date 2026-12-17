<?php

declare(strict_types=1);

namespace KaririCode\Saml\Tests\Unit\Exception;

use KaririCode\Exception\Contract\ErrorCode;
use KaririCode\Saml\Enum\Binding;
use KaririCode\Saml\Enum\BlockCipher;
use KaririCode\Saml\Enum\DigestAlgorithm;
use KaririCode\Saml\Enum\KeyTransport;
use KaririCode\Saml\Enum\SignatureAlgorithm;
use KaririCode\Saml\Exception\LoginRejectedException;
use KaririCode\Saml\Exception\MessageRejectedException;
use KaririCode\Saml\Exception\SamlCode;
use KaririCode\Saml\Exception\SamlConfigurationException;
use KaririCode\Saml\Exception\SamlException;
use KaririCode\Saml\Exception\SignatureRejectedException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(SamlCode::class)]
#[CoversClass(MessageRejectedException::class)]
#[CoversClass(SignatureRejectedException::class)]
#[CoversClass(LoginRejectedException::class)]
#[CoversClass(SamlConfigurationException::class)]
#[CoversClass(Binding::class)]
#[CoversClass(BlockCipher::class)]
#[CoversClass(DigestAlgorithm::class)]
#[CoversClass(SignatureAlgorithm::class)]
final class ExceptionTest extends TestCase
{
    #[Test]
    public function theCodesAreTheSamlBlock(): void
    {
        self::assertSame('SAML', SamlCode::prefix());
        self::assertSame([4800, 4899], [SamlCode::block()->first, SamlCode::block()->last]);
        self::assertInstanceOf(ErrorCode::class, SamlCode::Replayed);

        foreach (SamlCode::cases() as $code) {
            self::assertGreaterThanOrEqual(4800, $code->value);
            self::assertLessThanOrEqual(4899, $code->value);
        }

        self::assertCount(\count(SamlCode::cases()), array_unique(array_map(static fn(SamlCode $code): int => $code->value, SamlCode::cases())));
    }

    #[Test]
    public function everyRefusalNamesItsCodeAndKeepsQuotesSafe(): void
    {
        $refusals = [
            [MessageRejectedException::empty(), SamlCode::EmptyMessage, 'The SAML message is empty.'],
            [MessageRejectedException::tooLarge(10), SamlCode::MessageTooLarge, 'The SAML message is larger than 10 bytes.'],
            [MessageRejectedException::malformed('x'), SamlCode::MalformedXml, 'The SAML message is not well-formed XML: x.'],
            [MessageRejectedException::documentType(), SamlCode::DocumentTypeDeclaration, 'The SAML message carries a document type declaration; SAML messages never do.'],
            [MessageRejectedException::encoding(), SamlCode::UnexpectedEncoding, 'The SAML message must be UTF-8 and start with "<".'],
            [MessageRejectedException::unexpectedElement('a', 'b"c'), SamlCode::UnexpectedElement, 'Expected "a", found "b\"c".'],
            [MessageRejectedException::invalidEncoding('x'), SamlCode::InvalidEncoding, 'The x is not valid in its encoding.'],
            [MessageRejectedException::bindingParameter('p', 'r'), SamlCode::BindingParameter, 'The parameter "p" r.'],
            [MessageRejectedException::relayStateTooLong(), SamlCode::RelayStateTooLong, 'RelayState must not exceed 80 bytes (SAML bindings §3.4.3).'],
            [MessageRejectedException::unsupportedVersion('e', '1.1'), SamlCode::UnsupportedVersion, null],
            [MessageRejectedException::invalidTimestamp('a', 'v'), SamlCode::InvalidTimestamp, null],
            [SignatureRejectedException::missing('e'), SamlCode::SignatureMissing, '"e" must be signed by the identity provider.'],
            [SignatureRejectedException::encryptionRequired(), SamlCode::EncryptionRequired, 'The assertion must be encrypted for this service provider.'],
            [LoginRejectedException::destination('a', 'b'), SamlCode::DestinationMismatch, 'The message was sent to "b" but arrived at "a".'],
            [LoginRejectedException::inResponseTo('a', null), SamlCode::InResponseToMismatch, 'The message answers no request; the pending request is "a".'],
            [LoginRejectedException::inResponseTo('a', 'b'), SamlCode::InResponseToMismatch, 'The message answers "b"; the pending request is "a".'],
            [LoginRejectedException::solicited('b'), SamlCode::InResponseToMismatch, 'The response answers the request "b", but no request is pending.'],
            [LoginRejectedException::assertionCount(2), SamlCode::AssertionCount, 'The response must carry exactly one assertion; it carries 2.'],
            [LoginRejectedException::status(['urn:x'], null), SamlCode::StatusNotSuccess, 'The identity provider answered "urn:x".'],
            [SamlConfigurationException::invalidMetadata('r'), SamlCode::InvalidMetadata, 'The metadata cannot be used: r.'],
        ];

        foreach ($refusals as [$exception, $code, $message]) {
            self::assertInstanceOf(SamlException::class, $exception);
            self::assertSame($code, $exception->errorCode);

            if ($message !== null) {
                self::assertSame('[SAML_' . $code->value . '] ' . $message, $exception->getMessage());
            }
        }

        self::assertSame([], LoginRejectedException::issuer('a', 'b')->statusCodes);
        self::assertSame(['urn:a', 'urn:b'], LoginRejectedException::status(['urn:a', 'urn:b'], 'm')->statusCodes);
    }

    #[Test]
    public function theAlgorithmsMapToTheirPrimitives(): void
    {
        self::assertSame(['sha256', 'sha512', 'sha256', 'sha512'], array_map(static fn(SignatureAlgorithm $algorithm): string => $algorithm->hash(), SignatureAlgorithm::cases()));
        self::assertSame([false, false, true, true], array_map(static fn(SignatureAlgorithm $algorithm): bool => $algorithm->isEcdsa(), SignatureAlgorithm::cases()));
        self::assertSame(['sha256', 'sha512'], array_map(static fn(DigestAlgorithm $digest): string => $digest->hash(), DigestAlgorithm::cases()));
        self::assertSame([16, 24, 32, 16, 24, 32], array_map(static fn(BlockCipher $cipher): int => $cipher->keyLength(), BlockCipher::cases()));
        self::assertSame(['aes-128-gcm', 'aes-192-gcm', 'aes-256-gcm', 'aes-128-cbc', 'aes-192-cbc', 'aes-256-cbc'], array_map(static fn(BlockCipher $cipher): string => $cipher->openssl(), BlockCipher::cases()));
        self::assertSame([true, true, true, false, false, false], array_map(static fn(BlockCipher $cipher): bool => $cipher->isGcm(), BlockCipher::cases()));
        self::assertSame(2, \count(KeyTransport::cases()));
        self::assertSame('urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST', Binding::HttpPost->value);

        foreach (BlockCipher::cases() as $cipher) {
            self::assertContains($cipher->openssl(), openssl_get_cipher_methods());
        }
    }
}
