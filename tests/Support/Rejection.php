<?php

declare(strict_types=1);

namespace KaririCode\Saml\Tests\Support;

use KaririCode\Saml\Exception\SamlCode;
use KaririCode\Saml\Exception\SamlException;
use PHPUnit\Framework\Assert;

/** Asserts that a call is refused with one code. */
final class Rejection
{
    /**
     * @template T of SamlException
     * @param callable(): mixed $call
     * @param class-string<T> $class
     * @return T
     */
    public static function expect(SamlCode $code, callable $call, string $class = SamlException::class): SamlException
    {
        try {
            $call();
        } catch (SamlException $exception) {
            Assert::assertSame($code, $exception->errorCode, $exception->getMessage());
            Assert::assertInstanceOf($class, $exception);

            return $exception;
        }

        Assert::fail("Expected the refusal {$code->name}.");
    }
}
