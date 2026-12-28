<?php

declare(strict_types=1);

namespace KaririCode\Saml\Tests\Unit\Core;

use KaririCode\Saml\Configuration\IdentityProviderSettings;
use KaririCode\Saml\Core\InMemoryReplayCache;
use KaririCode\Saml\Core\Message\LoginResponseReader;
use KaririCode\Saml\Core\ServiceProvider;
use KaririCode\Saml\Core\Xml\SignatureVerifier;
use KaririCode\Saml\Exception\SamlCode;
use KaririCode\Saml\Tests\Support\FixedClock;
use KaririCode\Saml\Tests\Support\Idp;
use KaririCode\Saml\Tests\Support\Rejection;
use KaririCode\Saml\ValueObject\Certificate;
use KaririCode\Saml\ValueObject\Login;
use KaririCode\Saml\ValueObject\PendingRequest;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * Responses whose assertion another implementation signed: signxml 5.4.0
 * on lxml 6.1.3 (Python), enveloped, exclusive canonicalization, SHA-256,
 * the signature after the issuer. The fixtures hold certificates only;
 * the private keys were thrown away.
 */
#[CoversClass(ServiceProvider::class)]
#[CoversClass(LoginResponseReader::class)]
#[CoversClass(SignatureVerifier::class)]
final class InteropTest extends TestCase
{
    /** @return iterable<string, array{string, string}> */
    public static function fixtures(): iterable
    {
        yield 'RSA SHA-256' => ['response-signxml-rsa.xml', 'idp-rsa.crt'];
        yield 'ECDSA P-256 SHA-256' => ['response-signxml-ec.xml', 'idp-ec.crt'];
    }

    #[Test]
    #[DataProvider('fixtures')]
    public function aResponseSignedBySignxmlIsAccepted(string $response, string $certificate): void
    {
        $login = self::accept(self::fixture($response), $certificate);

        self::assertSame('ana@example.com', $login->nameId->value);
        self::assertSame(['staff', 'admins'], $login->values('groups'));
    }

    #[Test]
    #[Group('fail-closed')]
    #[DataProvider('fixtures')]
    public function aResponseSignedBySignxmlIsRefusedOnceChanged(string $response, string $certificate): void
    {
        $changed = str_replace('>ana@example.com</saml:NameID>', '>admin@example.com</saml:NameID>', self::fixture($response));

        self::assertNotSame(self::fixture($response), $changed);
        Rejection::expect(SamlCode::DigestMismatch, static fn(): Login => self::accept($changed, $certificate));
        Rejection::expect(SamlCode::SignatureInvalid, static fn(): Login => self::accept(self::fixture($response), 'attacker-rsa.crt'));
    }

    private static function accept(string $xml, string $certificate): Login
    {
        $clock = new FixedClock();
        $idp = new IdentityProviderSettings(Idp::ENTITY, Idp::SSO, [Certificate::fromPem(self::fixture($certificate))]);
        $provider = new ServiceProvider(Idp::sp(), $idp, new InMemoryReplayCache($clock), $clock);

        return $provider->acceptLogin(base64_encode($xml), null, new PendingRequest(Idp::REQUEST, $clock->now()));
    }

    private static function fixture(string $name): string
    {
        return (string) file_get_contents(\dirname(__DIR__, 2) . '/Fixture/Interop/' . $name);
    }
}
