<?php

declare(strict_types=1);

namespace KaririCode\Saml\Tests\Support;

use Closure;
use DateTimeImmutable;
use DOMDocument;
use DOMElement;
use KaririCode\Saml\Configuration\IdentityProviderSettings;
use KaririCode\Saml\Configuration\SecurityPolicy;
use KaririCode\Saml\Configuration\ServiceProviderSettings;
use KaririCode\Saml\Core\Instant;
use KaririCode\Saml\Core\Xml\Xml;
use KaririCode\Saml\Core\Xml\XmlSigner;
use KaririCode\Saml\Enum\Binding;
use KaririCode\Saml\Enum\SignatureAlgorithm;
use KaririCode\Saml\Tests\Fixture\Keys;
use KaririCode\Saml\ValueObject\Certificate;
use KaririCode\Saml\ValueObject\Credential;

/**
 * Plays the identity provider in the tests: builds the samlp:Response the
 * service provider reads, lets a test change it before or after signing,
 * signs it with the identity provider's key and encrypts the assertion for
 * the service provider.
 */
final class Idp
{
    public const string ENTITY = 'https://idp.example/saml';
    public const string SSO = 'https://idp.example/sso';
    public const string SLO = 'https://idp.example/slo';
    public const string SP_ENTITY = 'https://sp.example/saml';
    public const string ACS = 'https://sp.example/saml/acs';
    public const string SP_SLO = 'https://sp.example/saml/slo';
    public const string REQUEST = '_request1';

    public static function credential(): Credential
    {
        return Keys::credential('idp');
    }

    public static function certificate(): Certificate
    {
        return Keys::certificate('idp');
    }

    public static function settings(bool $slo = true, Binding $binding = Binding::HttpRedirect, bool $wantAuthnRequestsSigned = false, ?string $sso = null): IdentityProviderSettings
    {
        return new IdentityProviderSettings(
            entityId: self::ENTITY,
            singleSignOnServiceUrl: $sso ?? self::SSO,
            signingCertificates: [self::certificate()],
            singleSignOnBinding: $binding,
            singleLogoutServiceUrl: $slo ? self::SLO : null,
            wantAuthnRequestsSigned: $wantAuthnRequestsSigned,
        );
    }

    public static function sp(SecurityPolicy $security = new SecurityPolicy(), bool $decrypt = false, bool $slo = true, bool $signRequests = false): ServiceProviderSettings
    {
        return new ServiceProviderSettings(
            entityId: self::SP_ENTITY,
            assertionConsumerServiceUrl: self::ACS,
            singleLogoutServiceUrl: $slo ? self::SP_SLO : null,
            signingCredential: Keys::credential('sp'),
            decryptionCredentials: $decrypt ? [Keys::credential('sp')] : [],
            signAuthnRequests: $signRequests,
            security: $security,
        );
    }

    /**
     * The response as base64, the form field the service provider reads.
     *
     * @param Closure(DOMElement): void|null $assertion changes the assertion before it is signed
     * @param Closure(DOMElement): void|null $response changes the response before it is signed
     * @param Closure(DOMDocument): void|null $after changes the document after every signature
     */
    public static function response(
        DateTimeImmutable $now,
        bool $signAssertion = true,
        bool $signResponse = false,
        ?string $encrypt = null,
        ?Closure $assertion = null,
        ?Closure $response = null,
        ?Closure $after = null,
        SignatureAlgorithm $algorithm = SignatureAlgorithm::RsaSha256,
        ?Credential $signer = null,
        ?Credential $recipient = null,
    ): string {
        return base64_encode(self::xml($now, $signAssertion, $signResponse, $encrypt, $assertion, $response, $after, $algorithm, $signer, $recipient));
    }

    /**
     * @param Closure(DOMElement): void|null $assertion
     * @param Closure(DOMElement): void|null $response
     * @param Closure(DOMDocument): void|null $after
     */
    public static function xml(
        DateTimeImmutable $now,
        bool $signAssertion = true,
        bool $signResponse = false,
        ?string $encrypt = null,
        ?Closure $assertion = null,
        ?Closure $response = null,
        ?Closure $after = null,
        SignatureAlgorithm $algorithm = SignatureAlgorithm::RsaSha256,
        ?Credential $signer = null,
        ?Credential $recipient = null,
    ): string {
        $document = new DOMDocument();
        $document->loadXML(self::template($now));
        $root = $document->documentElement;
        \assert($root instanceof DOMElement);
        $element = Xml::one($root, Xml::ASSERTION, 'Assertion');
        $signer ??= self::credential();

        if ($assertion !== null) {
            $assertion($element);
        }

        if ($signAssertion) {
            (new XmlSigner())->sign($element, $signer, $algorithm);
        }

        if ($encrypt !== null) {
            Encryption::replace($element, $encrypt, ($recipient ?? Keys::credential('sp'))->certificate);
        }

        if ($response !== null) {
            $response($root);
        }

        if ($signResponse) {
            (new XmlSigner())->sign($root, $signer, $algorithm);
        }

        if ($after !== null) {
            $after($document);
        }

        return (string) $document->saveXML();
    }

    /**
     * The raw query string of a message the identity provider sends over
     * HTTP-Redirect, signed with its key unless $signer is false.
     */
    public static function redirect(string $xml, string $parameter, ?string $relayState = null, Credential|false|null $signer = null, SignatureAlgorithm $algorithm = SignatureAlgorithm::RsaSha256): string
    {
        $query = $parameter . '=' . rawurlencode(base64_encode((string) gzdeflate($xml)));

        if ($relayState !== null) {
            $query .= '&RelayState=' . rawurlencode($relayState);
        }

        if ($signer === false) {
            return $query;
        }

        $query .= '&SigAlg=' . rawurlencode($algorithm->value);

        return $query . '&Signature=' . rawurlencode(base64_encode(($signer ?? self::credential())->privateKey->sign($query, $algorithm)));
    }

    /** A samlp:LogoutResponse of the identity provider. */
    public static function logoutResponse(DateTimeImmutable $now, string $inResponseTo, string $status = 'urn:oasis:names:tc:SAML:2.0:status:Success', string $destination = self::SP_SLO, string $issuer = self::ENTITY): string
    {
        return '<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"'
            . ' ID="_logout-response1" Version="2.0" IssueInstant="' . Instant::format($now) . '" Destination="' . $destination . '" InResponseTo="' . $inResponseTo . '">'
            . '<saml:Issuer>' . $issuer . '</saml:Issuer>'
            . '<samlp:Status><samlp:StatusCode Value="' . $status . '"/></samlp:Status>'
            . '</samlp:LogoutResponse>';
    }

    /** A samlp:LogoutRequest of the identity provider. */
    public static function logoutRequest(DateTimeImmutable $now, string $extra = '', string $nameId = '<saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" NameQualifier="https://idp.example/saml" SPNameQualifier="https://sp.example/saml">ana</saml:NameID>'): string
    {
        return '<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"'
            . ' ID="_logout-request1" Version="2.0" IssueInstant="' . Instant::format($now) . '" Destination="' . self::SP_SLO . '"' . $extra . '>'
            . '<saml:Issuer>' . self::ENTITY . '</saml:Issuer>'
            . $nameId
            . '<samlp:SessionIndex>_session1</samlp:SessionIndex><samlp:SessionIndex>_session2</samlp:SessionIndex>'
            . '</samlp:LogoutRequest>';
    }

    private static function template(DateTimeImmutable $now): string
    {
        $at = static fn(string $shift): string => Instant::format($now->modify($shift));

        return '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"'
            . ' ID="_response1" Version="2.0" IssueInstant="' . $at('+0 seconds') . '" Destination="' . self::ACS . '" InResponseTo="' . self::REQUEST . '">'
            . '<saml:Issuer>' . self::ENTITY . '</saml:Issuer>'
            . '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
            . '<saml:Assertion ID="_assertion1" Version="2.0" IssueInstant="' . $at('+0 seconds') . '">'
            . '<saml:Issuer>' . self::ENTITY . '</saml:Issuer>'
            . '<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" NameQualifier="' . self::ENTITY . '" SPNameQualifier="' . self::SP_ENTITY . '">ana@example.com</saml:NameID>'
            . '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
            . '<saml:SubjectConfirmationData Recipient="' . self::ACS . '" NotOnOrAfter="' . $at('+5 minutes') . '" InResponseTo="' . self::REQUEST . '"/>'
            . '</saml:SubjectConfirmation></saml:Subject>'
            . '<saml:Conditions NotBefore="' . $at('-1 minute') . '" NotOnOrAfter="' . $at('+5 minutes') . '">'
            . '<saml:AudienceRestriction><saml:Audience>' . self::SP_ENTITY . '</saml:Audience></saml:AudienceRestriction>'
            . '</saml:Conditions>'
            . '<saml:AuthnStatement AuthnInstant="' . $at('-10 seconds') . '" SessionIndex="_session1" SessionNotOnOrAfter="' . $at('+8 hours') . '">'
            . '<saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>'
            . '</saml:AuthnStatement>'
            . '<saml:AttributeStatement>'
            . '<saml:Attribute Name="mail" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic" FriendlyName="Mail"><saml:AttributeValue>ana@example.com</saml:AttributeValue></saml:Attribute>'
            . '<saml:Attribute Name="groups"><saml:AttributeValue>staff</saml:AttributeValue><saml:AttributeValue>admins</saml:AttributeValue></saml:Attribute>'
            . '</saml:AttributeStatement>'
            . '</saml:Assertion></samlp:Response>';
    }
}
