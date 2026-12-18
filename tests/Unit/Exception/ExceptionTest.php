<?php

declare(strict_types=1);

namespace KaririCode\Saml\Tests\Unit\Exception;

use KaririCode\Exception\ErrorCode;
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
use ReflectionClass;

#[CoversClass(SamlCode::class)]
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
    public function eachCodeHasOneFinalClassAndTheNamesOf1xStillCatchTheirBlocks(): void
    {
        $classes = [];

        foreach (NamedConstructorsTest::namedConstructors() as [$build]) {
            $failure = $build();
            self::assertInstanceOf(SamlException::class, $failure);
            $code = $failure->errorCode;
            self::assertInstanceOf(SamlCode::class, $code);
            $classes[$code->value][$failure::class] = $failure;
        }

        ksort($classes);
        self::assertSame(array_map(static fn(SamlCode $code): int => $code->value, SamlCode::cases()), array_keys($classes), 'every code is thrown');

        foreach ($classes as $code => $failures) {
            self::assertCount(1, $failures, $code . ' has one class (ADR-007)');
            $failure = array_values($failures)[0];
            $class = new ReflectionClass($failure);

            self::assertTrue($class->isFinal(), $class->getShortName());
            self::assertSame($code < 4820, $failure instanceof MessageRejectedException, $class->getShortName() . ': a message that cannot be read');
            self::assertSame($code >= 4820 && $code < 4850, $failure instanceof SignatureRejectedException, $class->getShortName() . ': a signature or an encryption');
            self::assertSame($code >= 4850 && $code < 4880, $failure instanceof LoginRejectedException, $class->getShortName() . ': a rule of the profile');
            self::assertSame($code >= 4880, $failure instanceof SamlConfigurationException, $class->getShortName() . ': the configuration');
        }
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
