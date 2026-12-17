<?php

declare(strict_types=1);

use KaririCode\Saml\Configuration\IdentityProviderSettings;
use KaririCode\Saml\Configuration\ServiceProviderSettings;
use KaririCode\Saml\Core\InMemoryReplayCache;
use KaririCode\Saml\Core\ServiceProvider;
use KaririCode\Saml\Core\SystemClock;
use KaririCode\Saml\ValueObject\Certificate;
use KaririCode\Saml\ValueObject\Credential;
use KaririCode\Saml\ValueObject\PrivateKey;

/** The service provider of the README's Usage section, for the examples after it. */
final class DemoSetup
{
    public static function serviceProvider(): ServiceProvider
    {
        return new ServiceProvider(sp: self::spSettings(), idp: self::idpSettings(), replays: new InMemoryReplayCache(new SystemClock()));
    }

    public static function spSettings(): ServiceProviderSettings
    {
        return new ServiceProviderSettings(
            entityId: 'https://sp.example/saml',
            assertionConsumerServiceUrl: 'https://sp.example/saml/acs',
            singleLogoutServiceUrl: 'https://sp.example/saml/slo',
            signingCredential: new Credential(
                PrivateKey::fromPem(DemoIdentityProvider::serviceProviderKeyPem()),
                Certificate::fromPem(DemoIdentityProvider::serviceProviderCertificatePem()),
            ),
        );
    }

    public static function idpSettings(): IdentityProviderSettings
    {
        return new IdentityProviderSettings(
            entityId: 'https://idp.example/saml',
            singleSignOnServiceUrl: 'https://idp.example/sso',
            signingCertificates: [Certificate::fromPem(DemoIdentityProvider::certificatePem())],
            singleLogoutServiceUrl: 'https://idp.example/slo',
        );
    }
}
