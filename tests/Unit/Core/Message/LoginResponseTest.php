<?php

declare(strict_types=1);

namespace KaririCode\Saml\Tests\Unit\Core\Message;

use Closure;
use DateTimeImmutable;
use DOMDocument;
use DOMElement;
use DOMNode;
use ErrorException;
use KaririCode\Saml\Configuration\SecurityPolicy;
use KaririCode\Saml\Contract\ReplayCache;
use KaririCode\Saml\Core\InMemoryReplayCache;
use KaririCode\Saml\Core\Instant;
use KaririCode\Saml\Core\Message\AssertionFacts;
use KaririCode\Saml\Core\Message\AssertionReader;
use KaririCode\Saml\Core\Message\LoginResponseReader;
use KaririCode\Saml\Core\Message\MessageReader;
use KaririCode\Saml\Core\ServiceProvider;
use KaririCode\Saml\Core\Xml\Xml;
use KaririCode\Saml\Enum\BlockCipher;
use KaririCode\Saml\Exception\DecryptionFailedException;
use KaririCode\Saml\Exception\LoginRejectedException;
use KaririCode\Saml\Exception\SamlCode;
use KaririCode\Saml\Exception\StatusNotSuccessException;
use KaririCode\Saml\Exception\UnexpectedElementException;
use KaririCode\Saml\Tests\Fixture\Keys;
use KaririCode\Saml\Tests\Support\Dom;
use KaririCode\Saml\Tests\Support\Encryption;
use KaririCode\Saml\Tests\Support\FixedClock;
use KaririCode\Saml\Tests\Support\Idp;
use KaririCode\Saml\Tests\Support\Rejection;
use KaririCode\Saml\ValueObject\Attribute;
use KaririCode\Saml\ValueObject\Login;
use KaririCode\Saml\ValueObject\NameId;
use KaririCode\Saml\ValueObject\PendingRequest;
use Override;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * The web browser SSO profile (SAML profiles §4.1.4) as the service
 * provider applies it to a samlp:Response.
 */
#[CoversClass(LoginResponseReader::class)]
#[CoversClass(AssertionReader::class)]
#[CoversClass(AssertionFacts::class)]
#[CoversClass(MessageReader::class)]
#[CoversClass(Login::class)]
#[CoversClass(NameId::class)]
#[CoversClass(Attribute::class)]
final class LoginResponseTest extends TestCase
{
    private const string GCM = 'http://www.w3.org/2009/xmlenc11#aes256-gcm';
    private const string CBC = 'http://www.w3.org/2001/04/xmlenc#aes128-cbc';

    /**
     * @return iterable<string, array{SamlCode, Closure(DateTimeImmutable): string, 2?: SecurityPolicy}>
     */
    public static function refusals(): iterable
    {
        // The response.
        yield 'not a response' => [SamlCode::UnexpectedElement, static fn(DateTimeImmutable $now): string => base64_encode(Idp::logoutResponse($now, Idp::REQUEST))];
        yield 'a response without ID' => [SamlCode::MissingAttribute, static fn(DateTimeImmutable $now): string => Idp::response($now, response: Dom::attribute('Response', 'ID', null))];
        yield 'a SAML 1.1 response' => [SamlCode::UnsupportedVersion, static fn(DateTimeImmutable $now): string => Idp::response($now, response: Dom::attribute('Response', 'Version', '1.1'))];
        yield 'an IssueInstant in local time' => [SamlCode::InvalidTimestamp, static fn(DateTimeImmutable $now): string => Idp::response($now, response: Dom::attribute('Response', 'IssueInstant', '2026-12-17T10:00:00-03:00'))];
        yield 'an IssueInstant that is no date' => [SamlCode::InvalidTimestamp, static fn(DateTimeImmutable $now): string => Idp::response($now, response: Dom::attribute('Response', 'IssueInstant', '2026-02-30T10:00:00Z'))];
        yield 'another destination' => [SamlCode::DestinationMismatch, static fn(DateTimeImmutable $now): string => Idp::response($now, response: Dom::attribute('Response', 'Destination', 'https://sp.example/other'))];
        yield 'a signed response without destination' => [SamlCode::DestinationMismatch, static fn(DateTimeImmutable $now): string => Idp::response($now, signResponse: true, response: Dom::attribute('Response', 'Destination', null))];
        yield 'another issuer of the response' => [SamlCode::IssuerMismatch, static fn(DateTimeImmutable $now): string => Idp::response($now, response: Dom::text('Issuer', 'https://evil.example'))];
        yield 'an issuer of another format' => [SamlCode::IssuerMismatch, static fn(DateTimeImmutable $now): string => Idp::response($now, response: Dom::attribute('Issuer', 'Format', 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified'))];
        yield 'an issuer holding an element' => [SamlCode::UnexpectedElement, static fn(DateTimeImmutable $now): string => Idp::response($now, response: Dom::append('Issuer', '<other:x/>'))];
        yield 'a failed status' => [SamlCode::StatusNotSuccess, static fn(DateTimeImmutable $now): string => Idp::response($now, response: Dom::attribute('StatusCode', 'Value', 'urn:oasis:names:tc:SAML:2.0:status:Requester'))];
        yield 'no status' => [SamlCode::UnexpectedElement, static fn(DateTimeImmutable $now): string => Idp::response($now, response: Dom::remove('Status'))];
        yield 'a status code without value' => [SamlCode::MissingAttribute, static fn(DateTimeImmutable $now): string => Idp::response($now, response: Dom::attribute('StatusCode', 'Value', null))];
        yield 'an answer to another request' => [SamlCode::InResponseToMismatch, static fn(DateTimeImmutable $now): string => Idp::response($now, response: Dom::attribute('Response', 'InResponseTo', '_other'))];
        yield 'an answer to no request' => [SamlCode::InResponseToMismatch, static fn(DateTimeImmutable $now): string => Idp::response($now, response: Dom::attribute('Response', 'InResponseTo', null))];

        // The assertions the response carries.
        yield 'no assertion' => [SamlCode::AssertionCount, static fn(DateTimeImmutable $now): string => Idp::response($now, signAssertion: false, response: Dom::remove('Assertion'))];
        yield 'two assertions' => [SamlCode::AssertionCount, static fn(DateTimeImmutable $now): string => Idp::response($now, after: self::copyAssertionInto('Response'))];
        yield 'a signed assertion hidden in samlp:Extensions' => [SamlCode::AssertionCount, static fn(DateTimeImmutable $now): string => Idp::response($now, response: Dom::before('Status', '<samlp:Extensions/>'), after: self::copyAssertionInto('Extensions', evil: true))];
        yield 'a signed assertion hidden in the advice of another' => [SamlCode::AssertionCount, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::before('AttributeStatement', '<saml:Advice/>'), after: self::copyAssertionInto('Advice', evil: true))];
        yield 'an encrypted and a plain assertion' => [SamlCode::AssertionCount, static fn(DateTimeImmutable $now): string => Idp::response($now, encrypt: self::GCM, response: Dom::append('Response', '<saml:Assertion ID="_plain" Version="2.0"/>'))];
        yield 'a plain assertion when encryption is required' => [SamlCode::EncryptionRequired, static fn(DateTimeImmutable $now): string => Idp::response($now), new SecurityPolicy(wantAssertionsEncrypted: true)];
        yield 'nothing signed' => [SamlCode::SignatureMissing, static fn(DateTimeImmutable $now): string => Idp::response($now, signAssertion: false)];
        yield 'only the response signed, signed assertions wanted' => [SamlCode::SignatureMissing, static fn(DateTimeImmutable $now): string => Idp::response($now, signAssertion: false, signResponse: true)];
        yield 'an assertion signed by another key' => [SamlCode::SignatureInvalid, static fn(DateTimeImmutable $now): string => Idp::response($now, signer: Keys::credential('attacker'))];
        yield 'a response signed by another key' => [SamlCode::SignatureInvalid, static fn(DateTimeImmutable $now): string => Idp::response($now, signAssertion: false, signResponse: true, signer: Keys::credential('attacker')), new SecurityPolicy(wantAssertionsSigned: false)];
        yield 'a subject changed after signing' => [SamlCode::DigestMismatch, static fn(DateTimeImmutable $now): string => Idp::response($now, after: static fn(DOMDocument $document) => Dom::text('NameID', 'admin@example.com')(self::root($document)))];
        yield 'an attribute of the signed response changed after signing' => [SamlCode::DigestMismatch, static fn(DateTimeImmutable $now): string => Idp::response($now, signResponse: true, after: static fn(DOMDocument $document) => Dom::attribute('Response', 'InResponseTo', Idp::REQUEST . ' ')(self::root($document)))];
        yield 'an unsigned AES-CBC assertion' => [SamlCode::DecryptionFailed, static fn(DateTimeImmutable $now): string => Idp::response($now, signAssertion: false, signResponse: true, encrypt: self::CBC), new SecurityPolicy(blockCiphers: [BlockCipher::Aes128Cbc], wantAssertionsSigned: false)];

        // The assertion.
        yield 'an assertion without ID' => [SamlCode::MissingAttribute, static fn(DateTimeImmutable $now): string => Idp::response($now, signAssertion: false, signResponse: true, assertion: Dom::attribute('Assertion', 'ID', null)), new SecurityPolicy(wantAssertionsSigned: false)];
        yield 'a SAML 1.1 assertion' => [SamlCode::UnsupportedVersion, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::attribute('Assertion', 'Version', '1.1'))];
        yield 'an assertion IssueInstant that is no date' => [SamlCode::InvalidTimestamp, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::attribute('Assertion', 'IssueInstant', 'yesterday'))];
        yield 'an assertion without issuer' => [SamlCode::UnexpectedElement, static fn(DateTimeImmutable $now): string => Idp::response($now, signAssertion: false, signResponse: true, assertion: Dom::remove('Issuer')), new SecurityPolicy(wantAssertionsSigned: false)];
        yield 'an assertion of another issuer' => [SamlCode::IssuerMismatch, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::text('Issuer', 'https://evil.example'))];
        yield 'no subject' => [SamlCode::UnexpectedElement, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::remove('Subject'))];
        yield 'an encrypted identifier' => [SamlCode::MissingSubject, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::before('NameID', '<saml:EncryptedID/>'))];
        yield 'a base identifier' => [SamlCode::MissingSubject, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::before('NameID', '<saml:BaseID/>'))];
        yield 'no name identifier' => [SamlCode::MissingSubject, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::remove('NameID'))];
        yield 'an empty name identifier' => [SamlCode::MissingSubject, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::text('NameID', '  '))];
        yield 'a name identifier holding an element' => [SamlCode::UnexpectedElement, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::append('NameID', '<other:x>admin</other:x>'))];
        yield 'no subject confirmation' => [SamlCode::NoBearerConfirmation, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::remove('SubjectConfirmation'))];
        yield 'a holder-of-key confirmation only' => [SamlCode::NoBearerConfirmation, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::attribute('SubjectConfirmation', 'Method', 'urn:oasis:names:tc:SAML:2.0:cm:holder-of-key'))];
        yield 'a bearer confirmation without data' => [SamlCode::NoBearerConfirmation, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::remove('SubjectConfirmationData'))];
        yield 'a bearer confirmation for another recipient' => [SamlCode::NoBearerConfirmation, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::attribute('SubjectConfirmationData', 'Recipient', 'https://evil.example/acs'))];
        yield 'a bearer confirmation without end' => [SamlCode::NoBearerConfirmation, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::attribute('SubjectConfirmationData', 'NotOnOrAfter', null))];
        yield 'a bearer confirmation with a start' => [SamlCode::NoBearerConfirmation, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::attribute('SubjectConfirmationData', 'NotBefore', Instant::format($now)))];
        yield 'an expired bearer confirmation' => [SamlCode::NoBearerConfirmation, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::attribute('SubjectConfirmationData', 'NotOnOrAfter', '2026-12-17T09:58:00Z'))];
        yield 'a bearer confirmation for another request' => [SamlCode::NoBearerConfirmation, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::attribute('SubjectConfirmationData', 'InResponseTo', '_other'))];
        yield 'a bearer confirmation for no request' => [SamlCode::NoBearerConfirmation, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::attribute('SubjectConfirmationData', 'InResponseTo', null))];
        yield 'a bearer confirmation ending on no date' => [SamlCode::InvalidTimestamp, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::attribute('SubjectConfirmationData', 'NotOnOrAfter', 'soon'))];
        yield 'no conditions' => [SamlCode::UnexpectedElement, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::remove('Conditions'))];
        yield 'conditions not valid yet' => [SamlCode::NotYetValid, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::attribute('Conditions', 'NotBefore', '2026-12-17T10:02:01Z'))];
        yield 'expired conditions' => [SamlCode::Expired, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::attribute('Conditions', 'NotOnOrAfter', '2026-12-17T09:58:00Z'))];
        yield 'no audience restriction' => [SamlCode::AudienceMismatch, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::remove('AudienceRestriction'))];
        yield 'another audience' => [SamlCode::AudienceMismatch, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::text('Audience', 'https://other.example/sp'))];
        yield 'a second restriction without this audience' => [SamlCode::AudienceMismatch, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::append('Conditions', '<saml:AudienceRestriction><saml:Audience>https://other.example/sp</saml:Audience></saml:AudienceRestriction>'))];
        yield 'an unknown condition' => [SamlCode::UnknownCondition, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::append('Conditions', '<saml:Condition/>'))];
        yield 'a condition of another namespace' => [SamlCode::UnknownCondition, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::append('Conditions', '<other:OneTimeUse/>'))];
        yield 'no authentication statement' => [SamlCode::NoAuthnStatement, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::remove('AuthnStatement'))];
        yield 'an authentication statement without instant' => [SamlCode::MissingAttribute, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::attribute('AuthnStatement', 'AuthnInstant', null))];
        yield 'an ended session' => [SamlCode::Expired, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::attribute('AuthnStatement', 'SessionNotOnOrAfter', '2026-12-17T09:58:00Z'))];
        yield 'an attribute without name' => [SamlCode::MissingAttribute, static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::attribute('Attribute', 'Name', null))];
    }

    /**
     * @param Closure(DateTimeImmutable): string $response
     */
    #[Test]
    #[Group('fail-closed')]
    #[DataProvider('refusals')]
    public function theResponseIsRefused(SamlCode $code, Closure $response, SecurityPolicy $policy = new SecurityPolicy()): void
    {
        $clock = new FixedClock();
        $provider = self::provider($clock, $policy);

        Rejection::expect($code, static fn(): Login => $provider->acceptLogin($response($clock->now()), null, new PendingRequest(Idp::REQUEST, $clock->now())));
    }

    /**
     * The refusals whose code several rules share, with the rule each one
     * names (ADR-007).
     *
     * @return iterable<string, array{string, SamlCode, Closure(DateTimeImmutable): string, 3?: SecurityPolicy}>
     */
    public static function rules(): iterable
    {
        $messages = [
            'not a response' => '[SAML_4805] The SAML message must be "samlp:Response", and it is another element.',
            'an IssueInstant in local time' => '[SAML_4811] "IssueInstant" is not a dateTime in UTC.',
            'an IssueInstant that is no date' => '[SAML_4811] "IssueInstant" names a date that does not exist.',
            'another destination' => '[SAML_4852] The message was sent to another destination than the endpoint it arrived at.',
            'a signed response without destination' => '[SAML_4852] A signed message must name its Destination (SAML bindings §3.5.5.2).',
            'another issuer of the response' => '[SAML_4851] The issuer is not the identity provider.',
            'an issuer of another format' => '[SAML_4851] The issuer must be of the entity format.',
            'an issuer holding an element' => '[SAML_4805] "saml:Issuer" must hold text, and it holds an element.',
            'no status' => '[SAML_4805] "samlp:Response" must contain exactly one "Status".',
            'an answer to another request' => '[SAML_4853] The message answers another request than the pending one.',
            'an answer to no request' => '[SAML_4853] The message answers no request, and a request is pending.',
            'an encrypted identifier' => '[SAML_4863] The assertion names no subject: "saml:EncryptedID" is not read, only "saml:NameID".',
            'a base identifier' => '[SAML_4863] The assertion names no subject: "saml:BaseID" is not read, only "saml:NameID".',
            'no name identifier' => '[SAML_4863] The assertion names no subject: saml:Subject holds no saml:NameID.',
            'an empty name identifier' => '[SAML_4863] The assertion names no subject: saml:NameID is empty.',
            'no subject confirmation' => '[SAML_4859] No bearer subject confirmation holds: the subject has no bearer confirmation.',
            'a holder-of-key confirmation only' => '[SAML_4859] No bearer subject confirmation holds: the subject has no bearer confirmation.',
            'a bearer confirmation without data' => '[SAML_4859] No bearer subject confirmation holds: the bearer confirmation has no data.',
            'a bearer confirmation for another recipient' => '[SAML_4859] No bearer subject confirmation holds: its Recipient is not this assertion consumer service.',
            'a bearer confirmation without end' => '[SAML_4859] No bearer subject confirmation holds: it carries no NotOnOrAfter.',
            'a bearer confirmation with a start' => '[SAML_4859] No bearer subject confirmation holds: it carries NotBefore, which a bearer confirmation must not.',
            'an expired bearer confirmation' => '[SAML_4859] No bearer subject confirmation holds: it expired.',
            'a bearer confirmation for another request' => '[SAML_4859] No bearer subject confirmation holds: it answers another request.',
            'a bearer confirmation for no request' => '[SAML_4859] No bearer subject confirmation holds: it answers another request.',
            'no audience restriction' => '[SAML_4858] The assertion names no audience; it must be addressed to this service provider.',
            'another audience' => '[SAML_4858] The assertion is not addressed to this service provider.',
            'expired conditions' => '[SAML_4857] "saml:Conditions" is no longer valid.',
            'an ended session' => '[SAML_4857] "saml:AuthnStatement" is no longer valid.',
        ];
        $refusals = iterator_to_array(self::refusals());

        foreach ($messages as $case => $message) {
            yield $case => [$message, ...$refusals[$case]];
        }
    }

    /**
     * @param Closure(DateTimeImmutable): string $response
     */
    #[Test]
    #[DataProvider('rules')]
    public function theRefusalNamesItsRule(string $message, SamlCode $code, Closure $response, SecurityPolicy $policy = new SecurityPolicy()): void
    {
        $clock = new FixedClock();
        $provider = self::provider($clock, $policy);

        $refusal = Rejection::expect($code, static fn(): Login => $provider->acceptLogin($response($clock->now()), null, new PendingRequest(Idp::REQUEST, $clock->now())));

        self::assertSame($message, $refusal->getMessage());
    }

    /**
     * @return iterable<string, array{Closure(DateTimeImmutable): string, 1?: SecurityPolicy}>
     */
    public static function acceptances(): iterable
    {
        yield 'a response without issuer' => [static fn(DateTimeImmutable $now): string => Idp::response($now, response: Dom::remove('Issuer'))];
        yield 'an unsigned response without destination' => [static fn(DateTimeImmutable $now): string => Idp::response($now, response: Dom::attribute('Response', 'Destination', null))];
        yield 'an issuer in the entity format' => [static fn(DateTimeImmutable $now): string => Idp::response($now, response: Dom::attribute('Issuer', 'Format', 'urn:oasis:names:tc:SAML:2.0:nameid-format:entity'))];
        yield 'fractional seconds' => [static fn(DateTimeImmutable $now): string => Idp::response($now, response: Dom::attribute('Response', 'IssueInstant', '2026-12-17T10:00:00.123456Z'))];
        yield 'a signed response and a signed assertion' => [static fn(DateTimeImmutable $now): string => Idp::response($now, signResponse: true)];
        yield 'only the response signed, when the policy allows it' => [static fn(DateTimeImmutable $now): string => Idp::response($now, signAssertion: false, signResponse: true), new SecurityPolicy(wantAssertionsSigned: false)];
        yield 'an encrypted assertion' => [static fn(DateTimeImmutable $now): string => Idp::response($now, encrypt: self::GCM), new SecurityPolicy(wantAssertionsEncrypted: true)];
        yield 'an unsigned AES-GCM assertion in a signed response' => [static fn(DateTimeImmutable $now): string => Idp::response($now, signAssertion: false, signResponse: true, encrypt: self::GCM), new SecurityPolicy(wantAssertionsSigned: false)];
        yield 'a signed AES-CBC assertion, when the policy allows the cipher' => [static fn(DateTimeImmutable $now): string => Idp::response($now, encrypt: self::CBC), new SecurityPolicy(blockCiphers: [BlockCipher::Aes128Cbc])];
        yield 'a holder-of-key confirmation before the bearer one' => [static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::before('SubjectConfirmation', '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:holder-of-key"/>'))];
        yield 'a bearer confirmation without data before one that holds' => [static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::before('SubjectConfirmation', '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"/>'))];
        yield 'a failing bearer confirmation before one that holds' => [static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::before('SubjectConfirmation', '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData Recipient="https://evil.example/acs" NotOnOrAfter="2026-12-17T10:05:00Z" InResponseTo="_request1"/></saml:SubjectConfirmation>'))];
        yield 'a bearer confirmation ending within the clock skew' => [static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::attribute('SubjectConfirmationData', 'NotOnOrAfter', '2026-12-17T09:58:01Z'))];
        yield 'conditions starting within the clock skew' => [static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::attribute('Conditions', 'NotBefore', '2026-12-17T10:02:00Z'))];
        yield 'conditions ending within the clock skew' => [static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::attribute('Conditions', 'NotOnOrAfter', '2026-12-17T09:58:01Z'))];
        yield 'conditions without bounds' => [static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::all(Dom::attribute('Conditions', 'NotBefore', null), Dom::attribute('Conditions', 'NotOnOrAfter', null)))];
        yield 'several audiences, one of them this one' => [static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::before('Audience', '<saml:Audience>https://other.example/sp</saml:Audience>'))];
        yield 'the conditions the profile knows' => [static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::append('Conditions', '<saml:OneTimeUse/><saml:ProxyRestriction Count="0"/><!-- note -->'))];
        yield 'a session ending within the clock skew' => [static fn(DateTimeImmutable $now): string => Idp::response($now, assertion: Dom::attribute('AuthnStatement', 'SessionNotOnOrAfter', '2026-12-17T09:58:01Z'))];
    }

    /**
     * @param Closure(DateTimeImmutable): string $response
     */
    #[Test]
    #[DataProvider('acceptances')]
    public function theResponseIsAccepted(Closure $response, SecurityPolicy $policy = new SecurityPolicy()): void
    {
        $clock = new FixedClock();
        $login = self::provider($clock, $policy)->acceptLogin($response($clock->now()), null, new PendingRequest(Idp::REQUEST, $clock->now()));

        self::assertSame('ana@example.com', $login->nameId->value);
        self::assertSame('_assertion1', $login->assertionId);
    }

    #[Test]
    #[Group('fail-closed')]
    public function theStatusOfAFailedLoginIsKept(): void
    {
        $clock = new FixedClock();
        $response = Idp::response($clock->now(), response: Dom::content('Status', '<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder"><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:AuthnFailed"/></samlp:StatusCode><samlp:StatusMessage>Wrong password</samlp:StatusMessage>'));

        $exception = Rejection::expect(SamlCode::StatusNotSuccess, static fn(): Login => self::provider($clock)->acceptLogin($response, null, new PendingRequest(Idp::REQUEST, $clock->now())), StatusNotSuccessException::class);

        self::assertInstanceOf(LoginRejectedException::class, $exception);
        self::assertSame(['urn:oasis:names:tc:SAML:2.0:status:Responder', 'urn:oasis:names:tc:SAML:2.0:status:AuthnFailed'], $exception->statusCodes);
        self::assertSame('Wrong password', $exception->statusMessage);
        self::assertSame('[SAML_4850] The identity provider answered with a status other than Success.', $exception->getMessage(), 'what the identity provider wrote is data, not text of the message (E-047)');
    }

    #[Test]
    #[Group('fail-closed')]
    public function anUnsolicitedResponseIsAcceptedOnlyWhenThePolicyAllowsIt(): void
    {
        $clock = new FixedClock();
        $unsolicited = Idp::response($clock->now(), assertion: Dom::attribute('SubjectConfirmationData', 'InResponseTo', null), response: Dom::attribute('Response', 'InResponseTo', null));

        Rejection::expect(SamlCode::UnsolicitedResponse, static fn(): Login => self::provider($clock)->acceptLogin($unsolicited));
        $login = self::provider($clock, new SecurityPolicy(allowUnsolicited: true))->acceptLogin($unsolicited, 'deep-link');
        self::assertNull($login->inResponseTo);
        self::assertSame('deep-link', $login->relayState);

        $solicited = Idp::response($clock->now());
        Rejection::expect(SamlCode::InResponseToMismatch, static fn(): Login => self::provider($clock, new SecurityPolicy(allowUnsolicited: true))->acceptLogin($solicited));
    }

    #[Test]
    #[Group('fail-closed')]
    public function anAssertionIsUsedOnceAndRememberedUntilItCanNoLongerBeAccepted(): void
    {
        $clock = new FixedClock();
        $cache = new class implements ReplayCache {
            /** @var array<string, DateTimeImmutable> */
            public array $consumed = [];

            #[Override]
            public function consume(string $id, DateTimeImmutable $expiresAt): bool
            {
                if (isset($this->consumed[$id])) {
                    return false;
                }

                $this->consumed[$id] = $expiresAt;

                return true;
            }
        };
        $provider = new ServiceProvider(Idp::sp(), Idp::settings(), $cache, $clock);
        $pending = new PendingRequest(Idp::REQUEST, $clock->now());
        $provider->acceptLogin(Idp::response($clock->now()), null, $pending);

        self::assertSame('2026-12-17T10:07:00Z', Instant::format($cache->consumed['_assertion1']));
        Rejection::expect(SamlCode::Replayed, static fn(): Login => $provider->acceptLogin(Idp::response($clock->now(), signResponse: true), null, $pending), LoginRejectedException::class);

        $later = Idp::response($clock->now(), assertion: Dom::all(Dom::attribute('Assertion', 'ID', '_assertion2'), Dom::attribute('Conditions', 'NotOnOrAfter', '2026-12-17T11:00:00Z')));
        $provider->acceptLogin($later, null, $pending);
        self::assertSame('2026-12-17T11:02:00Z', Instant::format($cache->consumed['_assertion2']));

        $open = Idp::response($clock->now(), assertion: Dom::all(Dom::attribute('Assertion', 'ID', '_assertion3'), Dom::attribute('Conditions', 'NotOnOrAfter', null)));
        $provider->acceptLogin($open, null, $pending);
        self::assertSame('2026-12-17T10:07:00Z', Instant::format($cache->consumed['_assertion3']));

        $confirmation = static fn(string $id, string $recipient, string $end): Closure => Dom::all(
            Dom::attribute('Assertion', 'ID', $id),
            Dom::attribute('Conditions', 'NotOnOrAfter', null),
            Dom::append('Subject', '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData Recipient="' . $recipient . '" NotOnOrAfter="' . $end . '" InResponseTo="' . Idp::REQUEST . '"/></saml:SubjectConfirmation>'),
        );
        $provider->acceptLogin(Idp::response($clock->now(), assertion: $confirmation('_assertion4', Idp::ACS, '2026-12-17T11:00:00Z')), null, $pending);
        self::assertSame('2026-12-17T11:02:00Z', Instant::format($cache->consumed['_assertion4']), 'the second confirmation lives longer');

        $provider->acceptLogin(Idp::response($clock->now(), assertion: $confirmation('_assertion5', Idp::ACS, '2026-12-17T10:01:00Z')), null, $pending);
        self::assertSame('2026-12-17T10:07:00Z', Instant::format($cache->consumed['_assertion5']), 'the first confirmation lives longer');

        $provider->acceptLogin(Idp::response($clock->now(), assertion: $confirmation('_assertion6', 'https://other.example/acs', '2026-12-17T11:00:00Z')), null, $pending);
        self::assertSame('2026-12-17T10:07:00Z', Instant::format($cache->consumed['_assertion6']), 'the second confirmation is for somebody else');
    }

    #[Test]
    public function aCommentInTheNameIdentifierDoesNotTruncateIt(): void
    {
        // Duo Security, DUO-PSA-2017-003: the signature covers the text
        // without the comment, so the name is read whole.
        $clock = new FixedClock();
        $response = Idp::response($clock->now(), assertion: Dom::content('NameID', 'admin@example.com<!-- -->.evil.example'));
        $login = self::provider($clock)->acceptLogin($response, null, new PendingRequest(Idp::REQUEST, $clock->now()));

        self::assertSame('admin@example.com.evil.example', $login->nameId->value);
    }

    #[Test]
    #[Group('fail-closed')]
    public function aForcedLoginRequiresFreshAuthenticationBeforeReplayReservation(): void
    {
        $clock = new FixedClock();
        $provider = self::provider($clock, new SecurityPolicy(clockSkew: 10));
        $pending = new PendingRequest(id: Idp::REQUEST, issuedAt: $clock->now(), forceAuthn: true);
        $older = Idp::response($clock->now(), assertion: Dom::attribute('AuthnStatement', 'AuthnInstant', '2026-12-17T09:59:49Z'));
        Rejection::expect(SamlCode::Expired, static fn(): Login => $provider->acceptLogin($older, null, $pending), LoginRejectedException::class);
        $login = $provider->acceptLogin(Idp::response($clock->now()), null, $pending);
        self::assertSame(Idp::REQUEST, $login->inResponseTo);
    }

    #[Test]
    public function structuredAttributeValuesAreNeverFlattenedIntoScalarClaims(): void
    {
        $clock = new FixedClock();
        $response = Idp::response($clock->now(), assertion: Dom::append('AttributeStatement', '<saml:Attribute Name="extra"><saml:AttributeValue><saml:NameID>nested</saml:NameID></saml:AttributeValue><saml:AttributeValue>plain</saml:AttributeValue></saml:Attribute>'));
        $login = self::provider($clock)->acceptLogin($response, null, new PendingRequest(Idp::REQUEST, $clock->now()));
        self::assertSame(['plain'], $login->values('extra'));
        self::assertSame('ana@example.com', $login->first('mail'));
    }

    #[Test]
    public function attributesOfTheSameNameAreMerged(): void
    {
        $clock = new FixedClock();
        $response = Idp::response($clock->now(), assertion: Dom::all(
            Dom::append('AttributeStatement', '<saml:Attribute Name="groups" NameFormat="urn:other"><saml:AttributeValue>ops</saml:AttributeValue></saml:Attribute>'),
            Dom::append('Assertion', '<saml:AttributeStatement><saml:Attribute Name="groups" FriendlyName="Groups"><saml:AttributeValue>  sre </saml:AttributeValue><saml:AttributeValue/></saml:Attribute><saml:Attribute Name="empty"/></saml:AttributeStatement>'),
        ));
        $login = self::provider($clock)->acceptLogin($response, null, new PendingRequest(Idp::REQUEST, $clock->now()));

        self::assertSame(['staff', 'admins', 'ops', 'sre', ''], $login->values('groups'));
        self::assertNull($login->attributes['groups']->nameFormat);
        self::assertNull($login->attributes['groups']->friendlyName);
        self::assertSame([], $login->values('empty'));
        self::assertSame(['mail', 'groups', 'empty'], array_keys($login->attributes));
    }

    #[Test]
    public function theOptionalPartsOfTheStatementMayBeAbsent(): void
    {
        $clock = new FixedClock();
        $response = Idp::response($clock->now(), assertion: Dom::all(
            Dom::attribute('AuthnStatement', 'SessionIndex', null),
            Dom::attribute('AuthnStatement', 'SessionNotOnOrAfter', null),
            Dom::remove('AuthnContext'),
            Dom::remove('AttributeStatement'),
            Dom::attribute('NameID', 'Format', null),
            Dom::attribute('NameID', 'NameQualifier', null),
            Dom::attribute('NameID', 'SPNameQualifier', null),
        ));
        $login = self::provider($clock)->acceptLogin($response, null, new PendingRequest(Idp::REQUEST, $clock->now()));

        self::assertNull($login->sessionIndex);
        self::assertNull($login->sessionNotOnOrAfter);
        self::assertNull($login->authnContextClassRef);
        self::assertSame([], $login->attributes);
        self::assertNull($login->nameId->format);
        self::assertNull($login->nameId->nameQualifier);
        self::assertNull($login->nameId->spNameQualifier);

        $declared = Idp::response($clock->now(), assertion: Dom::all(Dom::attribute('Assertion', 'ID', '_a2'), Dom::content('AuthnContext', '<saml:AuthnContextDeclRef>urn:example:decl</saml:AuthnContextDeclRef>')));
        self::assertNull(self::provider($clock)->acceptLogin($declared, null, new PendingRequest(Idp::REQUEST, $clock->now()))->authnContextClassRef);
    }

    #[Test]
    public function whiteSpaceAndCommentsBetweenConditionsAreSkipped(): void
    {
        $clock = new FixedClock();
        $conditions = "\n  <!-- audience -->\n  <saml:AudienceRestriction>\n    <saml:Audience>" . Idp::SP_ENTITY . "</saml:Audience>\n  </saml:AudienceRestriction>\n";
        $response = Idp::response($clock->now(), assertion: Dom::content('Conditions', $conditions));

        self::assertSame('_assertion1', self::provider($clock)->acceptLogin($response, null, new PendingRequest(Idp::REQUEST, $clock->now()))->assertionId);
    }

    #[Test]
    #[Group('fail-closed')]
    public function aMessageOfAnotherKindIsNamedInTheRefusal(): void
    {
        $clock = new FixedClock();
        $logout = base64_encode(Idp::logoutResponse($clock->now(), Idp::REQUEST));

        $exception = Rejection::expect(SamlCode::UnexpectedElement, static fn(): Login => self::provider($clock)->acceptLogin($logout, null, new PendingRequest(Idp::REQUEST, $clock->now())));
        self::assertSame('[SAML_4805] The SAML message must be "samlp:Response", and it is another element.', $exception->getMessage());
        self::assertInstanceOf(UnexpectedElementException::class, $exception);
        self::assertSame('samlp:LogoutResponse', $exception->found);
    }

    /** @return iterable<string, array{Closure(DateTimeImmutable): string}> */
    public static function untrustedEncryptedAssertions(): iterable
    {
        foreach (['AES-CBC' => self::CBC, 'AES-GCM' => self::GCM] as $name => $cipher) {
            yield "{$name}: unsigned" => [static fn(DateTimeImmutable $now): string => Idp::response($now, signAssertion: false, encrypt: $cipher)];
            yield "{$name}: signed by another key" => [static fn(DateTimeImmutable $now): string => Idp::response($now, encrypt: $cipher, signer: Keys::credential('attacker'))];
            yield "{$name}: changed after signing" => [self::encryptedAfter($cipher, Dom::text('NameID', 'admin@example.com'))];
            yield "{$name}: another ID than the signed one" => [self::encryptedAfter($cipher, Dom::attribute('Assertion', 'ID', '_other'))];
            yield "{$name}: the signed ID twice" => [self::encryptedAfter($cipher, Dom::attribute('Subject', 'ID', '_assertion1'))];
            yield "{$name}: a signature without its value" => [self::encryptedAfter($cipher, Dom::remove('SignatureValue'))];
            yield "{$name}: a signature without its digest" => [self::encryptedAfter($cipher, Dom::remove('DigestValue'))];
            yield "{$name}: a signature algorithm out of the policy" => [self::encryptedAfter($cipher, Dom::attribute('SignatureMethod', 'Algorithm', 'http://www.w3.org/2000/09/xmldsig#rsa-sha1'))];
        }

        yield 'AES-CBC: ciphertext changed into bytes that are no XML' => [self::cbcStartingWith('not XML')];
        yield 'AES-CBC: ciphertext changed into another assertion' => [self::cbcStartingWith('<x:Assertion/>')];
    }

    /**
     * What an encrypted assertion says is unknown to its sender until its
     * signature holds, so no refusal before that may tell one plaintext
     * from another (ADR-008).
     *
     * @param Closure(DateTimeImmutable): string $response
     */
    #[Test]
    #[Group('fail-closed')]
    #[DataProvider('untrustedEncryptedAssertions')]
    public function anEncryptedAssertionIsRefusedAlikeUntilItsSignatureHolds(Closure $response): void
    {
        $clock = new FixedClock();
        $provider = self::provider($clock, new SecurityPolicy(blockCiphers: BlockCipher::cases()));

        $refusal = Rejection::expect(SamlCode::DecryptionFailed, static fn(): Login => $provider->acceptLogin($response($clock->now()), null, new PendingRequest(Idp::REQUEST, $clock->now())), DecryptionFailedException::class);

        self::assertSame(DecryptionFailedException::couldNotDecrypt()->getMessage(), $refusal->getMessage());
        self::assertNull($refusal->getPrevious(), 'the cause would tell what the uniform refusal hides');
    }

    #[Test]
    #[Group('fail-closed')]
    public function anEncryptedAssertionWithAValidSignatureIsRefusedByItsOwnRule(): void
    {
        $clock = new FixedClock();
        $provider = self::provider($clock, new SecurityPolicy(blockCiphers: BlockCipher::cases()));

        foreach ([self::CBC, self::GCM] as $cipher) {
            $response = Idp::response($clock->now(), encrypt: $cipher, assertion: Dom::text('Audience', 'https://other.example/sp'));

            Rejection::expect(SamlCode::AudienceMismatch, static fn(): Login => $provider->acceptLogin($response, null, new PendingRequest(Idp::REQUEST, $clock->now())));
        }
    }

    /** @return iterable<string, array{SamlCode, Closure(DateTimeImmutable): string}> */
    public static function relativeNamespaces(): iterable
    {
        yield 'plain, in scope at the signature' => [SamlCode::SignatureInvalid, static fn(DateTimeImmutable $now): string => Idp::response($now, after: static fn(DOMDocument $document) => self::declareRelativeNamespace($document, 'Assertion'))];
        yield 'plain, in the content only' => [SamlCode::SignatureInvalid, static fn(DateTimeImmutable $now): string => Idp::response($now, after: static fn(DOMDocument $document) => self::declareRelativeNamespace($document, 'NameID'))];

        foreach (['AES-CBC' => self::CBC, 'AES-GCM' => self::GCM] as $name => $cipher) {
            foreach (['Assertion', 'NameID'] as $place) {
                yield "{$name}, on {$place}" => [SamlCode::DecryptionFailed, self::encryptedAfter($cipher, static fn(DOMElement $assertion) => self::declareRelativeNamespace($assertion, $place))];
            }
        }
    }

    /**
     * Canonicalization reports a relative namespace with a PHP warning,
     * which many applications turn into an exception of their own.
     *
     * @param Closure(DateTimeImmutable): string $response
     */
    #[Test]
    #[Group('fail-closed')]
    #[DataProvider('relativeNamespaces')]
    public function aRelativeNamespaceIsRefusedWithoutAPhpWarning(SamlCode $code, Closure $response): void
    {
        $clock = new FixedClock();
        $provider = self::provider($clock, new SecurityPolicy(blockCiphers: BlockCipher::cases()));
        $message = $response($clock->now());
        set_error_handler(static fn(int $severity, string $warning): never => throw new ErrorException($warning, 0, $severity));

        try {
            $refusal = Rejection::expect($code, static fn(): Login => $provider->acceptLogin($message, null, new PendingRequest(Idp::REQUEST, $clock->now())));
        } finally {
            restore_error_handler();
        }

        self::assertNull($refusal->getPrevious());
    }

    private static function declareRelativeNamespace(DOMNode $root, string $localName): void
    {
        Dom::find($root, $localName)->setAttributeNS('http://www.w3.org/2000/xmlns/', 'xmlns:relative', 'relative');
    }

    private static function provider(FixedClock $clock, SecurityPolicy $policy = new SecurityPolicy()): ServiceProvider
    {
        return new ServiceProvider(Idp::sp($policy, decrypt: true), Idp::settings(), new InMemoryReplayCache($clock), $clock);
    }

    private static function root(DOMDocument $document): DOMElement
    {
        $root = $document->documentElement;
        \assert($root !== null);

        return $root;
    }

    /**
     * A response whose assertion is changed between signing and encryption.
     *
     * @param Closure(DOMElement): void $change
     * @return Closure(DateTimeImmutable): string
     */
    private static function encryptedAfter(string $cipher, Closure $change): Closure
    {
        return static fn(DateTimeImmutable $now): string => Idp::response($now, after: static function (DOMDocument $document) use ($cipher, $change): void {
            $assertion = Dom::find($document, 'Assertion');
            $change($assertion);
            Encryption::replace($assertion, $cipher, Keys::certificate('sp'));
        });
    }

    /**
     * A response whose AES-CBC content was cut to its first block, with the
     * initialization vector changed so that the block reads as $start.
     *
     * @return Closure(DateTimeImmutable): string
     */
    private static function cbcStartingWith(string $start): Closure
    {
        return static fn(DateTimeImmutable $now): string => Idp::response($now, encrypt: self::CBC, after: static function (DOMDocument $document) use ($start): void {
            self::root($document)->setAttributeNS('http://www.w3.org/2000/xmlns/', 'xmlns:x', Xml::ASSERTION);
            $value = $document->getElementsByTagNameNS(Xml::XENC, 'CipherValue')->item(1);
            \assert($value !== null);
            $content = (string) base64_decode($value->textContent, true);
            $padding = 16 - \strlen($start);
            $wanted = $start . str_repeat(\chr($padding), $padding);
            $value->textContent = base64_encode((substr($content, 0, 16) ^ '<saml:Assertion ' ^ $wanted) . substr($content, 16, 16));
        });
    }

    /**
     * Copies the signed assertion into the element; with $evil, the
     * original then names another subject (a signature wrapping attack).
     *
     * @return Closure(DOMDocument): void
     */
    private static function copyAssertionInto(string $localName, bool $evil = false): Closure
    {
        return static function (DOMDocument $document) use ($localName, $evil): void {
            $assertion = Dom::find($document, 'Assertion');
            Dom::find($document, $localName)->appendChild($assertion->cloneNode(true));

            if ($evil) {
                Xml::one(Xml::one($assertion, Xml::ASSERTION, 'Subject'), Xml::ASSERTION, 'NameID')->textContent = 'admin@example.com';
            }
        };
    }
}
