<?php

declare(strict_types=1);

namespace KaririCode\Saml\Tests\Unit\Configuration;

use Closure;
use KaririCode\Saml\Configuration\IdentityProviderSettings;
use KaririCode\Saml\Configuration\SecurityPolicy;
use KaririCode\Saml\Configuration\ServiceProviderSettings;
use KaririCode\Saml\Core\Url;
use KaririCode\Saml\Enum\Binding;
use KaririCode\Saml\Enum\BlockCipher;
use KaririCode\Saml\Enum\DigestAlgorithm;
use KaririCode\Saml\Enum\SignatureAlgorithm;
use KaririCode\Saml\Exception\SamlCode;
use KaririCode\Saml\Tests\Fixture\Keys;
use KaririCode\Saml\Tests\Support\Idp;
use KaririCode\Saml\Tests\Support\Rejection;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(SecurityPolicy::class)]
#[CoversClass(ServiceProviderSettings::class)]
#[CoversClass(IdentityProviderSettings::class)]
#[CoversClass(Url::class)]
final class SettingsTest extends TestCase
{
    #[Test]
    public function theDefaultPolicyIsStrict(): void
    {
        $policy = new SecurityPolicy();

        self::assertSame([SignatureAlgorithm::RsaSha256, SignatureAlgorithm::RsaSha512, SignatureAlgorithm::EcdsaSha256, SignatureAlgorithm::EcdsaSha512], $policy->signatureAlgorithms);
        self::assertSame([DigestAlgorithm::Sha256, DigestAlgorithm::Sha512], $policy->digestAlgorithms);
        self::assertSame([BlockCipher::Aes128Gcm, BlockCipher::Aes192Gcm, BlockCipher::Aes256Gcm], $policy->blockCiphers);
        self::assertSame([120, 262144, true, false, false], [$policy->clockSkew, $policy->maxMessageBytes, $policy->wantAssertionsSigned, $policy->wantAssertionsEncrypted, $policy->allowUnsolicited]);

        $edges = new SecurityPolicy(clockSkew: 0, maxMessageBytes: 4096);
        self::assertSame([0, 4096], [$edges->clockSkew, $edges->maxMessageBytes]);
        $edges = new SecurityPolicy(clockSkew: 300, maxMessageBytes: 10485760);
        self::assertSame([300, 10485760], [$edges->clockSkew, $edges->maxMessageBytes]);
    }

    /** @return iterable<string, array{string, Closure(): mixed}> */
    public static function badSettings(): iterable
    {
        yield 'no signature algorithm' => ['signatureAlgorithms', static fn(): SecurityPolicy => new SecurityPolicy(signatureAlgorithms: [])];
        // @phpstan-ignore argument.type (the wrong type on purpose)
        yield 'a signature algorithm given by its URI' => ['signatureAlgorithms', static fn(): SecurityPolicy => new SecurityPolicy(signatureAlgorithms: [SignatureAlgorithm::RsaSha256->value])];
        // @phpstan-ignore argument.type (the wrong type on purpose)
        yield 'a map of signature algorithms' => ['signatureAlgorithms', static fn(): SecurityPolicy => new SecurityPolicy(signatureAlgorithms: ['a' => SignatureAlgorithm::RsaSha256])];
        yield 'no digest' => ['digestAlgorithms', static fn(): SecurityPolicy => new SecurityPolicy(digestAlgorithms: [])];
        // @phpstan-ignore argument.type (the wrong type on purpose)
        yield 'a digest of the wrong type' => ['digestAlgorithms', static fn(): SecurityPolicy => new SecurityPolicy(digestAlgorithms: [SignatureAlgorithm::RsaSha256])];
        yield 'no cipher' => ['blockCiphers', static fn(): SecurityPolicy => new SecurityPolicy(blockCiphers: [])];
        yield 'a negative clock skew' => ['clockSkew', static fn(): SecurityPolicy => new SecurityPolicy(clockSkew: -1)];
        yield 'a clock skew over five minutes' => ['clockSkew', static fn(): SecurityPolicy => new SecurityPolicy(clockSkew: 301)];
        yield 'a message limit under 4 KiB' => ['maxMessageBytes', static fn(): SecurityPolicy => new SecurityPolicy(maxMessageBytes: 4095)];
        yield 'a message limit over 10 MiB' => ['maxMessageBytes', static fn(): SecurityPolicy => new SecurityPolicy(maxMessageBytes: 10485761)];
        yield 'an empty entity ID' => ['entityId', static fn(): ServiceProviderSettings => new ServiceProviderSettings('', Idp::ACS)];
        yield 'an entity ID of 1025 characters' => ['entityId', static fn(): ServiceProviderSettings => new ServiceProviderSettings(str_repeat('é', 1025), Idp::ACS)];
        yield 'an entity ID with a space inside' => ['entityId', static fn(): ServiceProviderSettings => new ServiceProviderSettings('https://sp.example/a b', Idp::ACS)];
        yield 'an entity ID with a tab inside' => ['entityId', static fn(): IdentityProviderSettings => new IdentityProviderSettings("https://idp\t.example", Idp::SSO, [Idp::certificate()])];
        yield 'an entity ID with spaces around' => ['entityId', static fn(): ServiceProviderSettings => new ServiceProviderSettings(' https://sp.example ', Idp::ACS)];
        yield 'a relative consumer service' => ['assertionConsumerServiceUrl', static fn(): ServiceProviderSettings => new ServiceProviderSettings(Idp::SP_ENTITY, '/acs')];
        yield 'a consumer service of another scheme' => ['assertionConsumerServiceUrl', static fn(): ServiceProviderSettings => new ServiceProviderSettings(Idp::SP_ENTITY, 'ftp://sp.example/acs')];
        yield 'a consumer service without host' => ['assertionConsumerServiceUrl', static fn(): ServiceProviderSettings => new ServiceProviderSettings(Idp::SP_ENTITY, 'https:///acs')];
        yield 'a consumer service with a quote' => ['assertionConsumerServiceUrl', static fn(): ServiceProviderSettings => new ServiceProviderSettings(Idp::SP_ENTITY, 'https://sp.example/a"cs')];
        yield 'a consumer service with a space' => ['assertionConsumerServiceUrl', static fn(): ServiceProviderSettings => new ServiceProviderSettings(Idp::SP_ENTITY, 'https://sp.example/a cs')];
        yield 'a consumer service with an angle bracket' => ['assertionConsumerServiceUrl', static fn(): ServiceProviderSettings => new ServiceProviderSettings(Idp::SP_ENTITY, 'https://sp.example/<acs>')];
        yield 'a relative logout service' => ['singleLogoutServiceUrl', static fn(): ServiceProviderSettings => new ServiceProviderSettings(Idp::SP_ENTITY, Idp::ACS, '/slo', Keys::credential('sp'))];
        yield 'signed requests without key' => ['signingCredential', static fn(): ServiceProviderSettings => new ServiceProviderSettings(Idp::SP_ENTITY, Idp::ACS, signAuthnRequests: true)];
        yield 'logout without key' => ['signingCredential', static fn(): ServiceProviderSettings => new ServiceProviderSettings(Idp::SP_ENTITY, Idp::ACS, Idp::SP_SLO)];
        yield 'an RSA algorithm for an EC key' => ['requestSignatureAlgorithm', static fn(): ServiceProviderSettings => new ServiceProviderSettings(Idp::SP_ENTITY, Idp::ACS, signingCredential: Keys::credential('sp-ec', ec: true))];
        // @phpstan-ignore argument.type (the wrong type on purpose)
        yield 'decryption keys in a map' => ['decryptionCredentials', static fn(): ServiceProviderSettings => new ServiceProviderSettings(Idp::SP_ENTITY, Idp::ACS, decryptionCredentials: ['a' => Keys::credential('sp')])];
        // @phpstan-ignore argument.type (the wrong type on purpose)
        yield 'a decryption key of the wrong type' => ['decryptionCredentials', static fn(): ServiceProviderSettings => new ServiceProviderSettings(Idp::SP_ENTITY, Idp::ACS, decryptionCredentials: [Keys::certificate('sp')])];
        yield 'encryption required without decryption key' => ['decryptionCredentials', static fn(): ServiceProviderSettings => new ServiceProviderSettings(Idp::SP_ENTITY, Idp::ACS, security: new SecurityPolicy(wantAssertionsEncrypted: true))];
        yield 'an identity provider without entity ID' => ['entityId', static fn(): IdentityProviderSettings => new IdentityProviderSettings('', Idp::SSO, [Idp::certificate()])];
        yield 'an identity provider entity ID with a newline' => ['entityId', static fn(): IdentityProviderSettings => new IdentityProviderSettings("https://idp.example\n", Idp::SSO, [Idp::certificate()])];
        yield 'a relative sign-on service' => ['singleSignOnServiceUrl', static fn(): IdentityProviderSettings => new IdentityProviderSettings(Idp::ENTITY, 'sso', [Idp::certificate()])];
        yield 'a relative identity provider logout service' => ['singleLogoutServiceUrl', static fn(): IdentityProviderSettings => new IdentityProviderSettings(Idp::ENTITY, Idp::SSO, [Idp::certificate()], singleLogoutServiceUrl: 'slo')];
        yield 'a relative logout response service' => ['singleLogoutResponseUrl', static fn(): IdentityProviderSettings => new IdentityProviderSettings(Idp::ENTITY, Idp::SSO, [Idp::certificate()], singleLogoutResponseUrl: 'slo')];
        yield 'no signing certificate' => ['signingCertificates', static fn(): IdentityProviderSettings => new IdentityProviderSettings(Idp::ENTITY, Idp::SSO, [])];
        // @phpstan-ignore argument.type (the wrong type on purpose)
        yield 'signing certificates in a map' => ['signingCertificates', static fn(): IdentityProviderSettings => new IdentityProviderSettings(Idp::ENTITY, Idp::SSO, ['a' => Idp::certificate()])];
        // @phpstan-ignore argument.type (the wrong type on purpose)
        yield 'a signing certificate of the wrong type' => ['signingCertificates', static fn(): IdentityProviderSettings => new IdentityProviderSettings(Idp::ENTITY, Idp::SSO, [Idp::certificate(), 'pem'])];
    }

    /** @param Closure(): mixed $build */
    #[Test]
    #[DataProvider('badSettings')]
    public function aBadSettingIsNamed(string $setting, Closure $build): void
    {
        self::assertStringContainsString('"' . $setting . '"', Rejection::expect(SamlCode::InvalidSetting, $build)->getMessage());
    }

    #[Test]
    public function aListSettingNamesTheTypeItWants(): void
    {
        self::assertSame(
            '[SAML_4880] The setting "signatureAlgorithms" must be a non-empty list of SignatureAlgorithm cases.',
            Rejection::expect(SamlCode::InvalidSetting, static fn(): SecurityPolicy => new SecurityPolicy(signatureAlgorithms: []))->getMessage(),
        );
        self::assertSame(str_repeat('é', 1024), (new IdentityProviderSettings(str_repeat('é', 1024), Idp::SSO, [Idp::certificate()]))->entityId);
        self::assertSame('urn:example:idp', (new IdentityProviderSettings('urn:example:idp', Idp::SSO, [Idp::certificate()]))->entityId);
    }

    #[Test]
    public function theServiceProviderSettingsKeepWhatTheyAreGiven(): void
    {
        $ec = Keys::credential('sp-ec', ec: true);
        $settings = new ServiceProviderSettings(
            entityId: str_repeat('é', 1024),
            assertionConsumerServiceUrl: 'http://localhost:8080/acs',
            singleLogoutServiceUrl: Idp::SP_SLO,
            signingCredential: $ec,
            decryptionCredentials: [Keys::credential('sp'), Keys::credential('old')],
            nameIdFormat: 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient',
            signAuthnRequests: true,
            requestSignatureAlgorithm: SignatureAlgorithm::EcdsaSha256,
            security: new SecurityPolicy(wantAssertionsEncrypted: true),
        );

        self::assertSame($ec, $settings->signingCredential);
        self::assertCount(2, $settings->decryptionCredentials);
        self::assertSame(SignatureAlgorithm::EcdsaSha256, $settings->requestSignatureAlgorithm);
        self::assertSame('urn:oasis:names:tc:SAML:2.0:nameid-format:transient', $settings->nameIdFormat);
        self::assertTrue($settings->security->wantAssertionsEncrypted);

        $plain = new ServiceProviderSettings(Idp::SP_ENTITY, Idp::ACS);
        self::assertSame([null, null, [], null, false, SignatureAlgorithm::RsaSha256], [$plain->singleLogoutServiceUrl, $plain->signingCredential, $plain->decryptionCredentials, $plain->nameIdFormat, $plain->signAuthnRequests, $plain->requestSignatureAlgorithm]);
    }

    #[Test]
    public function theLogoutResponseGoesToItsOwnServiceOrTheLogoutService(): void
    {
        $plain = new IdentityProviderSettings(Idp::ENTITY, Idp::SSO, [Idp::certificate()]);
        $logout = new IdentityProviderSettings(Idp::ENTITY, Idp::SSO, [Idp::certificate()], singleLogoutServiceUrl: Idp::SLO);
        $both = new IdentityProviderSettings(Idp::ENTITY, Idp::SSO, [Idp::certificate()], Binding::HttpPost, Idp::SLO, 'https://idp.example/slo/response', true);

        self::assertNull($plain->logoutResponseUrl());
        self::assertSame([Binding::HttpRedirect, false], [$plain->singleSignOnBinding, $plain->wantAuthnRequestsSigned]);
        self::assertSame(Idp::SLO, $logout->logoutResponseUrl());
        self::assertSame('https://idp.example/slo/response', $both->logoutResponseUrl());
        self::assertSame([Binding::HttpPost, true], [$both->singleSignOnBinding, $both->wantAuthnRequestsSigned]);
    }
}
