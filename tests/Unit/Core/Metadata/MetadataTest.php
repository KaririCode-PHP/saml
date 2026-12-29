<?php

declare(strict_types=1);

namespace KaririCode\Saml\Tests\Unit\Core\Metadata;

use DOMDocument;
use DOMXPath;
use KaririCode\Saml\Configuration\IdentityProviderSettings;
use KaririCode\Saml\Configuration\SecurityPolicy;
use KaririCode\Saml\Configuration\ServiceProviderSettings;
use KaririCode\Saml\Core\Metadata\MetadataReader;
use KaririCode\Saml\Core\Metadata\MetadataWriter;
use KaririCode\Saml\Enum\Binding;
use KaririCode\Saml\Enum\BlockCipher;
use KaririCode\Saml\Exception\SamlCode;
use KaririCode\Saml\Exception\SamlConfigurationException;
use KaririCode\Saml\Tests\Fixture\Keys;
use KaririCode\Saml\Tests\Support\Idp;
use KaririCode\Saml\Tests\Support\Rejection;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/** SAML metadata §2.4.3 and §2.4.4. */
#[CoversClass(MetadataReader::class)]
#[CoversClass(MetadataWriter::class)]
final class MetadataTest extends TestCase
{
    private const string REDIRECT = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect';
    private const string POST = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST';

    #[Test]
    public function anIdentityProviderIsReadFromItsMetadata(): void
    {
        $settings = (new MetadataReader())->identityProvider(self::idp());

        self::assertSame(Idp::ENTITY, $settings->entityId);
        self::assertSame(Idp::SSO, $settings->singleSignOnServiceUrl);
        self::assertSame(Binding::HttpRedirect, $settings->singleSignOnBinding);
        self::assertSame(Idp::SLO, $settings->singleLogoutServiceUrl);
        self::assertSame('https://idp.example/slo/response', $settings->singleLogoutResponseUrl);
        self::assertTrue($settings->wantAuthnRequestsSigned);
        self::assertSame([Idp::certificate()->fingerprint, Keys::certificate('next')->fingerprint], array_map(static fn($certificate): string => $certificate->fingerprint, $settings->signingCertificates));
    }

    #[Test]
    public function postIsUsedWhenTheIdentityProviderOffersNoRedirect(): void
    {
        $xml = self::idp(sso: '<md:SingleSignOnService Binding="' . self::POST . '" Location="https://idp.example/sso/post"/>', slo: '<md:SingleLogoutService Binding="' . self::POST . '" Location="https://idp.example/slo/post"/>', wants: '');
        $settings = (new MetadataReader())->identityProvider($xml);

        self::assertSame('https://idp.example/sso/post', $settings->singleSignOnServiceUrl);
        self::assertSame(Binding::HttpPost, $settings->singleSignOnBinding);
        self::assertNull($settings->singleLogoutServiceUrl);
        self::assertNull($settings->singleLogoutResponseUrl);
        self::assertFalse($settings->wantAuthnRequestsSigned);
    }

    /** @return iterable<string, array{string, bool}> */
    public static function booleans(): iterable
    {
        yield 'true' => ['true', true];
        yield 'one' => ['1', true];
        yield 'white space around, which xs:boolean collapses' => [' 1 ', true];
        yield 'false' => ['false', false];
        yield 'zero' => ['0', false];
        yield 'upper case, which is no xs:boolean' => ['TRUE', false];
        yield 'empty' => ['', false];
    }

    #[Test]
    #[DataProvider('booleans')]
    public function theWishForSignedRequestsIsAnXmlBoolean(string $value, bool $wanted): void
    {
        $xml = self::idp(wants: ' WantAuthnRequestsSigned="' . $value . '"');

        self::assertSame($wanted, (new MetadataReader())->identityProvider($xml)->wantAuthnRequestsSigned);
    }

    #[Test]
    public function oneEntityIsChosenFromAnAggregate(): void
    {
        $other = str_replace([Idp::ENTITY, 'https://idp.example/sso'], ['https://other.example/idp', 'https://other.example/sso'], self::entity());
        $aggregate = '<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">' . self::entity() . $other . '</md:EntitiesDescriptor>';

        self::assertSame('https://other.example/sso', (new MetadataReader())->identityProvider($aggregate, 'https://other.example/idp')->singleSignOnServiceUrl);
        self::assertSame(Idp::SSO, (new MetadataReader())->identityProvider($aggregate, Idp::ENTITY)->singleSignOnServiceUrl);
        self::assertStringContainsString('several entities', Rejection::expect(SamlCode::InvalidMetadata, static fn(): IdentityProviderSettings => (new MetadataReader())->identityProvider($aggregate))->getMessage());
        self::assertSame('[SAML_4883] The metadata cannot be used: it describes no SAML 2.0 identity provider with that entity ID.', Rejection::expect(SamlCode::InvalidMetadata, static fn(): IdentityProviderSettings => (new MetadataReader())->identityProvider($aggregate, 'https://missing.example'))->getMessage());
        self::assertSame(Idp::SSO, (new MetadataReader())->identityProvider(self::idp(), Idp::ENTITY)->singleSignOnServiceUrl);
    }

    /** @return iterable<string, array{SamlCode, string}> */
    public static function badMetadata(): iterable
    {
        yield 'not XML' => [SamlCode::InvalidMetadata, 'not xml'];
        yield 'a document type' => [SamlCode::InvalidMetadata, '<!DOCTYPE x><x/>'];
        yield 'another root' => [SamlCode::InvalidMetadata, '<md:SPSSODescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"/>'];
        yield 'a service provider only' => [SamlCode::InvalidMetadata, str_replace('IDPSSODescriptor', 'SPSSODescriptor', self::idp())];
        yield 'SAML 1.1 only' => [SamlCode::InvalidMetadata, str_replace('urn:oasis:names:tc:SAML:2.0:protocol', 'urn:oasis:names:tc:SAML:1.1:protocol', self::idp())];
        yield 'no sign-on service' => [SamlCode::InvalidMetadata, self::idp(sso: '')];
        yield 'a sign-on service over SOAP only' => [SamlCode::InvalidMetadata, self::idp(sso: '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://idp.example/soap"/>')];
        yield 'no signing certificate' => [SamlCode::InvalidMetadata, self::idp(keys: '<md:KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>' . Keys::certificate('enc')->base64 . '</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>')];
        yield 'a key descriptor without key info' => [SamlCode::InvalidMetadata, self::idp(keys: '<md:KeyDescriptor use="signing"/>')];
        yield 'no entity ID' => [SamlCode::InvalidMetadata, str_replace('entityID="' . Idp::ENTITY . '"', '', self::idp())];
        yield 'a sign-on service at a relative URL' => [SamlCode::InvalidSetting, self::idp(sso: '<md:SingleSignOnService Binding="' . self::REDIRECT . '" Location="/sso"/>')];
        yield 'a certificate that is no certificate' => [SamlCode::InvalidCertificate, self::idp(keys: '<md:KeyDescriptor><ds:KeyInfo><ds:X509Data><ds:X509Certificate>AAAA</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>')];
    }

    #[Test]
    #[Group('fail-closed')]
    #[DataProvider('badMetadata')]
    public function badMetadataIsAConfigurationError(SamlCode $code, string $xml): void
    {
        Rejection::expect($code, static fn(): IdentityProviderSettings => (new MetadataReader())->identityProvider($xml), SamlConfigurationException::class);
    }

    #[Test]
    public function metadataLargerThanTheLimitIsRefused(): void
    {
        Rejection::expect(SamlCode::InvalidMetadata, static fn(): IdentityProviderSettings => (new MetadataReader(4096))->identityProvider(self::idp() . str_repeat(' ', 4096)));
        self::assertSame(Idp::ENTITY, (new MetadataReader(\strlen(self::idp())))->identityProvider(self::idp())->entityId);
    }

    #[Test]
    public function theServiceProviderPublishesItsEndpointsAndKeys(): void
    {
        $sp = new ServiceProviderSettings(
            entityId: Idp::SP_ENTITY,
            assertionConsumerServiceUrl: Idp::ACS,
            singleLogoutServiceUrl: Idp::SP_SLO,
            signingCredential: Keys::credential('sp'),
            decryptionCredentials: [Keys::credential('sp'), Keys::credential('next-sp')],
            nameIdFormat: 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent',
            signAuthnRequests: true,
            security: new SecurityPolicy(blockCiphers: [BlockCipher::Aes256Gcm, BlockCipher::Aes128Cbc], wantAssertionsSigned: false),
        );
        $xpath = self::xpath((new MetadataWriter())->serviceProvider($sp));

        self::assertSame(Idp::SP_ENTITY, $xpath->evaluate('string(/md:EntityDescriptor/@entityID)'));
        self::assertSame('urn:oasis:names:tc:SAML:2.0:protocol', $xpath->evaluate('string(//md:SPSSODescriptor/@protocolSupportEnumeration)'));
        self::assertSame(['true', 'false'], [$xpath->evaluate('string(//md:SPSSODescriptor/@AuthnRequestsSigned)'), $xpath->evaluate('string(//md:SPSSODescriptor/@WantAssertionsSigned)')]);
        self::assertSame(
            ['KeyDescriptor', 'KeyDescriptor', 'KeyDescriptor', 'SingleLogoutService', 'NameIDFormat', 'AssertionConsumerService'],
            array_map(static fn(\DOMNode|\DOMNameSpaceNode $node): string => (string) $node->localName, iterator_to_array(self::nodes($xpath, '//md:SPSSODescriptor/*'))),
            'the order of the schema',
        );
        self::assertSame(['signing', 'encryption', 'encryption'], array_map(static fn(\DOMNode|\DOMNameSpaceNode $node): string => (string) $node->nodeValue, iterator_to_array(self::nodes($xpath, '//md:KeyDescriptor/@use'))));
        self::assertSame(Keys::certificate('next-sp')->base64, $xpath->evaluate('string(//md:KeyDescriptor[3]//ds:X509Certificate)'));
        self::assertSame(
            [BlockCipher::Aes256Gcm->value, BlockCipher::Aes128Cbc->value, 'http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p'],
            array_map(static fn(\DOMNode|\DOMNameSpaceNode $node): string => (string) $node->nodeValue, iterator_to_array(self::nodes($xpath, '//md:KeyDescriptor[2]/md:EncryptionMethod/@Algorithm'))),
        );
        self::assertSame([self::REDIRECT, Idp::SP_SLO], [$xpath->evaluate('string(//md:SingleLogoutService/@Binding)'), $xpath->evaluate('string(//md:SingleLogoutService/@Location)')]);
        self::assertSame('urn:oasis:names:tc:SAML:2.0:nameid-format:persistent', $xpath->evaluate('string(//md:NameIDFormat)'));
        self::assertSame([self::POST, Idp::ACS, '0', 'true'], [
            $xpath->evaluate('string(//md:AssertionConsumerService/@Binding)'),
            $xpath->evaluate('string(//md:AssertionConsumerService/@Location)'),
            $xpath->evaluate('string(//md:AssertionConsumerService/@index)'),
            $xpath->evaluate('string(//md:AssertionConsumerService/@isDefault)'),
        ]);
    }

    #[Test]
    public function aPlainServiceProviderPublishesItsConsumerServiceOnly(): void
    {
        $xpath = self::xpath((new MetadataWriter())->serviceProvider(new ServiceProviderSettings(Idp::SP_ENTITY, Idp::ACS)));

        self::assertSame(['AssertionConsumerService'], array_map(static fn(\DOMNode|\DOMNameSpaceNode $node): string => (string) $node->localName, iterator_to_array(self::nodes($xpath, '//md:SPSSODescriptor/*'))));
        self::assertSame(['false', 'true'], [$xpath->evaluate('string(//md:SPSSODescriptor/@AuthnRequestsSigned)'), $xpath->evaluate('string(//md:SPSSODescriptor/@WantAssertionsSigned)')]);
    }

    #[Test]
    public function signingKeysAreFoundAfterAnEncryptionKey(): void
    {
        $key = static fn(string $use, string $name): string => '<md:KeyDescriptor use="' . $use . '"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>' . Keys::certificate($name)->base64 . '</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>';
        $settings = (new MetadataReader())->identityProvider(self::idp(keys: $key('encryption', 'enc') . $key('signing', 'idp')));

        self::assertSame([Idp::certificate()->fingerprint], array_map(static fn($certificate): string => $certificate->fingerprint, $settings->signingCertificates));
    }

    private static function xpath(string $xml): DOMXPath
    {
        $document = new DOMDocument();
        $document->loadXML($xml);
        $xpath = new DOMXPath($document);
        $xpath->registerNamespace('md', 'urn:oasis:names:tc:SAML:2.0:metadata');
        $xpath->registerNamespace('ds', 'http://www.w3.org/2000/09/xmldsig#');

        return $xpath;
    }

    /** @return \DOMNodeList<\DOMNameSpaceNode|\DOMNode> */
    private static function nodes(DOMXPath $xpath, string $query): \DOMNodeList
    {
        $nodes = $xpath->query($query);
        \assert($nodes !== false);

        return $nodes;
    }

    private static function idp(?string $sso = null, ?string $slo = null, ?string $keys = null, string $wants = ' WantAuthnRequestsSigned="true"'): string
    {
        return '<?xml version="1.0" encoding="UTF-8"?>' . self::entity($sso, $slo, $keys, $wants, ' xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"');
    }

    private static function entity(?string $sso = null, ?string $slo = null, ?string $keys = null, string $wants = ' WantAuthnRequestsSigned="true"', string $namespaces = ''): string
    {
        $certificate = static fn(string $use, string $base64): string => '<md:KeyDescriptor' . $use . '><ds:KeyInfo><ds:KeyName>k</ds:KeyName><ds:X509Data><ds:X509Certificate>' . chunk_split($base64, 64, "\n") . '</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>';

        return '<md:EntityDescriptor' . $namespaces . ' entityID="' . Idp::ENTITY . '">'
            . '<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:1.1:protocol  urn:oasis:names:tc:SAML:2.0:protocol"' . $wants . '>'
            . ($keys ?? $certificate(' use="signing"', Idp::certificate()->base64) . $certificate('', Keys::certificate('next')->base64) . $certificate(' use="encryption"', Keys::certificate('enc')->base64))
            . ($slo ?? '<md:SingleLogoutService Binding="' . self::POST . '" Location="https://idp.example/slo/post"/><md:SingleLogoutService Binding="' . self::REDIRECT . '" Location="' . Idp::SLO . '" ResponseLocation="https://idp.example/slo/response"/>')
            . ($sso ?? '<md:SingleSignOnService Binding="' . self::POST . '" Location="https://idp.example/sso/post"/><md:SingleSignOnService Binding="' . self::REDIRECT . '" Location="' . Idp::SSO . '"/>')
            . '</md:IDPSSODescriptor></md:EntityDescriptor>';
    }
}
