<?php

declare(strict_types=1);

namespace KaririCode\Saml\Tests\Unit\Core;

use DOMDocument;
use DOMElement;
use KaririCode\Saml\Configuration\ServiceProviderSettings;
use KaririCode\Saml\Core\Binding\PostBinding;
use KaririCode\Saml\Core\Binding\RedirectBinding;
use KaririCode\Saml\Core\InMemoryReplayCache;
use KaririCode\Saml\Core\Message\LogoutReader;
use KaririCode\Saml\Core\Message\MessageFactory;
use KaririCode\Saml\Core\ServiceProvider;
use KaririCode\Saml\Core\Xml\SignatureVerifier;
use KaririCode\Saml\Core\Xml\Xml;
use KaririCode\Saml\Enum\Binding;
use KaririCode\Saml\Enum\DigestAlgorithm;
use KaririCode\Saml\Enum\SignatureAlgorithm;
use KaririCode\Saml\Exception\InResponseToMismatchException;
use KaririCode\Saml\Exception\LoginRejectedException;
use KaririCode\Saml\Exception\MessageRejectedException;
use KaririCode\Saml\Exception\SamlCode;
use KaririCode\Saml\Exception\SamlConfigurationException;
use KaririCode\Saml\Exception\SignatureRejectedException;
use KaririCode\Saml\Exception\UnexpectedElementException;
use KaririCode\Saml\Tests\Fixture\Keys;
use KaririCode\Saml\Tests\Support\FixedClock;
use KaririCode\Saml\Tests\Support\Idp;
use KaririCode\Saml\Tests\Support\Rejection;
use KaririCode\Saml\ValueObject\Attribute;
use KaririCode\Saml\ValueObject\Login;
use KaririCode\Saml\ValueObject\LogoutRequestReceived;
use KaririCode\Saml\ValueObject\NameId;
use KaririCode\Saml\ValueObject\OutboundMessage;
use KaririCode\Saml\ValueObject\PendingRequest;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(ServiceProvider::class)]
#[CoversClass(MessageFactory::class)]
#[CoversClass(LogoutReader::class)]
#[CoversClass(RedirectBinding::class)]
#[CoversClass(PostBinding::class)]
#[CoversClass(Login::class)]
#[CoversClass(NameId::class)]
#[CoversClass(Attribute::class)]
#[CoversClass(PendingRequest::class)]
#[CoversClass(LogoutRequestReceived::class)]
#[CoversClass(OutboundMessage::class)]
final class ServiceProviderTest extends TestCase
{
    private FixedClock $clock;

    protected function setUp(): void
    {
        $this->clock = new FixedClock();
    }

    #[Test]
    public function loginRedirectsToTheIdentityProviderWithAnAuthnRequest(): void
    {
        $message = $this->provider()->login('state-1');
        $query = self::query($message->url);
        $request = self::inflate($query['SAMLRequest']);

        self::assertSame(Binding::HttpRedirect, $message->binding);
        self::assertStringStartsWith(Idp::SSO . '?SAMLRequest=', $message->url);
        self::assertSame([], $message->fields);
        self::assertSame('state-1', $query['RelayState']);
        self::assertArrayNotHasKey('Signature', $query);
        self::assertNotNull($message->pending);
        self::assertSame('state-1', $message->pending->relayState);
        self::assertEquals($this->clock->now(), $message->pending->issuedAt);
        self::assertTrue(Xml::is($request, Xml::PROTOCOL, 'AuthnRequest'));
        self::assertSame($message->pending->id, $request->getAttribute('ID'));
        self::assertMatchesRegularExpression('/\A_[0-9a-f]{40}\z/', $message->pending->id);
        self::assertSame(['2.0', '2026-12-17T10:00:00Z', Idp::SSO, Idp::ACS, Binding::HttpPost->value], [
            $request->getAttribute('Version'),
            $request->getAttribute('IssueInstant'),
            $request->getAttribute('Destination'),
            $request->getAttribute('AssertionConsumerServiceURL'),
            $request->getAttribute('ProtocolBinding'),
        ]);
        self::assertFalse($request->hasAttribute('ForceAuthn'));
        self::assertFalse($request->hasAttribute('IsPassive'));
        self::assertSame(Idp::SP_ENTITY, Xml::text(Xml::one($request, Xml::ASSERTION, 'Issuer')));
        $policy = Xml::one($request, Xml::PROTOCOL, 'NameIDPolicy');
        self::assertSame('true', $policy->getAttribute('AllowCreate'));
        self::assertFalse($policy->hasAttribute('Format'));
    }

    #[Test]
    public function loginAsksForForcedOrPassiveAuthenticationAndANameIdFormat(): void
    {
        $sp = new ServiceProviderSettings(entityId: Idp::SP_ENTITY, assertionConsumerServiceUrl: Idp::ACS, nameIdFormat: 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent');
        $message = (new ServiceProvider($sp, Idp::settings(), new InMemoryReplayCache($this->clock), $this->clock))->login(forceAuthn: true, isPassive: true);
        $query = self::query($message->url);
        $request = self::inflate($query['SAMLRequest']);

        self::assertArrayNotHasKey('RelayState', $query);
        self::assertNull($message->pending?->relayState);
        self::assertTrue($message->pending?->forceAuthn);
        self::assertSame('true', $request->getAttribute('ForceAuthn'));
        self::assertSame('true', $request->getAttribute('IsPassive'));
        self::assertSame('urn:oasis:names:tc:SAML:2.0:nameid-format:persistent', Xml::one($request, Xml::PROTOCOL, 'NameIDPolicy')->getAttribute('Format'));
    }

    #[Test]
    public function aSignedRedirectLoginCarriesTheQuerySignature(): void
    {
        foreach ([[true, false], [false, true]] as [$spSigns, $idpWants]) {
            $provider = new ServiceProvider(Idp::sp(signRequests: $spSigns), Idp::settings(wantAuthnRequestsSigned: $idpWants), new InMemoryReplayCache($this->clock), $this->clock);
            $url = $provider->login('s')->url;
            $raw = (string) parse_url($url, PHP_URL_QUERY);
            [$signed, $signature] = explode('&Signature=', $raw);

            self::assertSame(SignatureAlgorithm::RsaSha256->value, self::query($url)['SigAlg']);
            self::assertTrue(Keys::certificate('sp')->verifies($signed, (string) base64_decode(rawurldecode($signature), true), SignatureAlgorithm::RsaSha256));
        }
    }

    #[Test]
    public function aPostLoginIsAnAutoSubmittedFormAndCanBeSignedInTheXml(): void
    {
        $unsigned = (new ServiceProvider(Idp::sp(), Idp::settings(binding: Binding::HttpPost), new InMemoryReplayCache($this->clock), $this->clock))->login('s');
        $request = self::decoded($unsigned->fields['SAMLRequest']);

        self::assertSame(Binding::HttpPost, $unsigned->binding);
        self::assertSame(Idp::SSO, $unsigned->url);
        self::assertSame('s', $unsigned->fields['RelayState']);
        self::assertSame($unsigned->pending?->id, $request->getAttribute('ID'));
        self::assertSame([], Xml::all($request, Xml::DSIG, 'Signature'));

        $signed = (new ServiceProvider(Idp::sp(signRequests: true), Idp::settings(binding: Binding::HttpPost), new InMemoryReplayCache($this->clock), $this->clock))->login();
        $verifier = new SignatureVerifier([SignatureAlgorithm::RsaSha256], [DigestAlgorithm::Sha256]);

        self::assertArrayNotHasKey('RelayState', $signed->fields);
        self::assertTrue($verifier->verify(self::decoded($signed->fields['SAMLRequest']), [Keys::certificate('sp')]));
    }

    #[Test]
    public function signingARequestNeedsASigningCredential(): void
    {
        $sp = new ServiceProviderSettings(entityId: Idp::SP_ENTITY, assertionConsumerServiceUrl: Idp::ACS);
        $provider = new ServiceProvider($sp, Idp::settings(wantAuthnRequestsSigned: true), new InMemoryReplayCache($this->clock), $this->clock);

        $exception = Rejection::expect(SamlCode::InvalidSetting, static fn(): OutboundMessage => $provider->login(), SamlConfigurationException::class);
        self::assertStringContainsString('signingCredential', $exception->getMessage());

        $post = new ServiceProvider($sp, Idp::settings(binding: Binding::HttpPost, wantAuthnRequestsSigned: true), new InMemoryReplayCache($this->clock), $this->clock);
        self::assertStringContainsString('"signingCredential"', Rejection::expect(SamlCode::InvalidSetting, static fn(): OutboundMessage => $post->login(), SamlConfigurationException::class)->getMessage());
    }

    #[Test]
    public function acceptLoginReturnsTheLogin(): void
    {
        $login = $this->provider()->acceptLogin(Idp::response($this->clock->now()), 'state', $this->pending('state'));

        self::assertSame(Idp::ENTITY, $login->issuer);
        self::assertEquals(new NameId('ana@example.com', 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress', Idp::ENTITY, Idp::SP_ENTITY), $login->nameId);
        self::assertSame('2026-12-17T09:59:50Z', $login->authnInstant->format('Y-m-d\TH:i:s\Z'));
        self::assertSame(['mail', 'groups'], array_keys($login->attributes));
        self::assertSame(['staff', 'admins'], $login->values('groups'));
        self::assertSame('ana@example.com', $login->first('mail'));
        self::assertSame('Mail', $login->attributes['mail']->friendlyName);
        self::assertSame('urn:oasis:names:tc:SAML:2.0:attrname-format:basic', $login->attributes['mail']->nameFormat);
        self::assertSame([], $login->values('absent'));
        self::assertNull($login->first('absent'));
        self::assertSame(['_assertion1', '_response1', '_session1', Idp::REQUEST, 'state'], [$login->assertionId, $login->responseId, $login->sessionIndex, $login->inResponseTo, $login->relayState]);
        self::assertSame('2026-12-17T18:00:00Z', $login->sessionNotOnOrAfter?->format('Y-m-d\TH:i:s\Z'));
        self::assertSame('urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport', $login->authnContextClassRef);
    }

    #[Test]
    #[Group('fail-closed')]
    public function theRelayStateMustBeTheOneOfThePendingRequest(): void
    {
        $provider = $this->provider();
        $response = Idp::response($this->clock->now());

        Rejection::expect(SamlCode::BindingParameter, fn(): mixed => $provider->acceptLogin($response, 'other', $this->pending('state')), MessageRejectedException::class);
        Rejection::expect(SamlCode::BindingParameter, fn(): mixed => $provider->acceptLogin($response, null, $this->pending('state')), MessageRejectedException::class);
        Rejection::expect(SamlCode::BindingParameter, fn(): mixed => $provider->acceptLogin($response, 'state', $this->pending(null)), MessageRejectedException::class);
        Rejection::expect(SamlCode::BindingParameter, fn(): mixed => $provider->acceptLogin($response, '', $this->pending('state')), MessageRejectedException::class);
        self::assertNull($provider->acceptLogin($response, null, $this->pending(null))->relayState);
        self::assertNull($this->provider()->acceptLogin($response, '', $this->pending(null))->relayState);
    }

    #[Test]
    public function logoutSendsASignedLogoutRequestForTheSubject(): void
    {
        $nameId = new NameId('ana', 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent', Idp::ENTITY, Idp::SP_ENTITY);
        $message = $this->provider()->logout($nameId, '_session1', 'back');
        $query = self::query($message->url);
        $request = self::inflate($query['SAMLRequest']);
        $element = Xml::one($request, Xml::ASSERTION, 'NameID');

        self::assertSame(Binding::HttpRedirect, $message->binding);
        self::assertStringStartsWith(Idp::SLO . '?SAMLRequest=', $message->url);
        self::assertSame(['back', SignatureAlgorithm::RsaSha256->value], [$query['RelayState'], $query['SigAlg']]);
        self::assertArrayHasKey('Signature', $query);
        self::assertTrue(Xml::is($request, Xml::PROTOCOL, 'LogoutRequest'));
        self::assertSame($message->pending?->id, $request->getAttribute('ID'));
        self::assertSame('back', $message->pending?->relayState);
        self::assertSame(Idp::SLO, $request->getAttribute('Destination'));
        self::assertSame(['ana', 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent', Idp::ENTITY, Idp::SP_ENTITY], [Xml::text($element), $element->getAttribute('Format'), $element->getAttribute('NameQualifier'), $element->getAttribute('SPNameQualifier')]);
        self::assertSame('_session1', Xml::text(Xml::one($request, Xml::PROTOCOL, 'SessionIndex')));

        $bare = self::inflate(self::query($this->provider()->logout(new NameId('ana'))->url)['SAMLRequest']);
        $element = Xml::one($bare, Xml::ASSERTION, 'NameID');
        self::assertFalse($element->hasAttribute('Format') || $element->hasAttribute('NameQualifier') || $element->hasAttribute('SPNameQualifier'));
        self::assertNull(Xml::optional($bare, Xml::PROTOCOL, 'SessionIndex'));
    }

    #[Test]
    public function logoutNeedsBothLogoutServices(): void
    {
        $nameId = new NameId('ana');
        $noIdpSlo = new ServiceProvider(Idp::sp(), Idp::settings(slo: false), new InMemoryReplayCache($this->clock), $this->clock);
        $noSpSlo = new ServiceProvider(Idp::sp(slo: false), Idp::settings(), new InMemoryReplayCache($this->clock), $this->clock);

        self::assertStringContainsString('of the identity provider', Rejection::expect(SamlCode::InvalidSetting, static fn(): mixed => $noIdpSlo->logout($nameId))->getMessage());
        self::assertStringContainsString('of the service provider', Rejection::expect(SamlCode::InvalidSetting, static fn(): mixed => $noSpSlo->logout($nameId))->getMessage());
        $request = new LogoutRequestReceived('_r', $nameId);
        self::assertStringContainsString('of the identity provider', Rejection::expect(SamlCode::InvalidSetting, static fn(): mixed => $noIdpSlo->logoutResponse($request))->getMessage());
        self::assertStringContainsString('of the service provider', Rejection::expect(SamlCode::InvalidSetting, static fn(): mixed => $noSpSlo->logoutResponse($request))->getMessage());
    }

    #[Test]
    #[Group('fail-closed')]
    public function acceptLogoutResponseChecksTheAnswerToThePendingLogout(): void
    {
        $provider = $this->provider();
        $now = $this->clock->now();
        $pending = new PendingRequest('_logout1', $now, 'back');
        $accept = static function (string $query) use ($provider, $pending): bool {
            $provider->acceptLogoutResponse($query, $pending);

            return true;
        };

        $accept(Idp::redirect(Idp::logoutResponse($now, '_logout1'), 'SAMLResponse', 'back'));
        Rejection::expect(SamlCode::BindingParameter, static fn(): bool => $accept(Idp::redirect(Idp::logoutResponse($now, '_logout1'), 'SAMLResponse', 'other')));
        Rejection::expect(SamlCode::BindingParameter, static fn(): bool => $accept(Idp::redirect(Idp::logoutResponse($now, '_logout1'), 'SAMLResponse')));
        $another = Rejection::expect(SamlCode::InResponseToMismatch, static fn(): bool => $accept(Idp::redirect(Idp::logoutResponse($now, '_other'), 'SAMLResponse', 'back')), InResponseToMismatchException::class);
        self::assertSame(['[SAML_4853] The message answers another request than the pending one.', '_logout1', '_other'], [$another->getMessage(), $another->expected, $another->found]);
        self::assertInstanceOf(LoginRejectedException::class, $another);
        $none = Rejection::expect(SamlCode::InResponseToMismatch, static fn(): bool => $accept(Idp::redirect(str_replace(' InResponseTo="_logout1"', '', Idp::logoutResponse($now, '_logout1')), 'SAMLResponse', 'back')), InResponseToMismatchException::class);
        self::assertSame(['[SAML_4853] The message answers no request, and a request is pending.', '_logout1', null], [$none->getMessage(), $none->expected, $none->found]);
        Rejection::expect(SamlCode::StatusNotSuccess, static fn(): bool => $accept(Idp::redirect(Idp::logoutResponse($now, '_logout1', 'urn:oasis:names:tc:SAML:2.0:status:Responder'), 'SAMLResponse', 'back')));
        Rejection::expect(SamlCode::SignatureMissing, static fn(): bool => $accept(Idp::redirect(Idp::logoutResponse($now, '_logout1'), 'SAMLResponse', 'back', signer: false)), SignatureRejectedException::class);
        Rejection::expect(SamlCode::SignatureInvalid, static fn(): bool => $accept(Idp::redirect(Idp::logoutResponse($now, '_logout1'), 'SAMLResponse', 'back', signer: Keys::credential('attacker'))));
        Rejection::expect(SamlCode::DestinationMismatch, static fn(): bool => $accept(Idp::redirect(Idp::logoutResponse($now, '_logout1', destination: 'https://sp.example/other'), 'SAMLResponse', 'back')));
        Rejection::expect(SamlCode::IssuerMismatch, static fn(): bool => $accept(Idp::redirect(Idp::logoutResponse($now, '_logout1', issuer: 'https://evil.example'), 'SAMLResponse', 'back')));
        $other = Rejection::expect(SamlCode::UnexpectedElement, static fn(): bool => $accept(Idp::redirect(Idp::logoutRequest($now), 'SAMLResponse', 'back')), UnexpectedElementException::class);
        self::assertSame(['samlp:LogoutResponse', 'samlp:LogoutRequest'], [$other->element, $other->found]);
    }

    #[Test]
    public function acceptLogoutRequestReadsTheIdentityProvidersLogout(): void
    {
        $provider = $this->provider();
        $now = $this->clock->now();
        $request = $provider->acceptLogoutRequest(Idp::redirect(Idp::logoutRequest($now, ' NotOnOrAfter="2026-12-17T10:05:00Z"'), 'SAMLRequest', 'rs'));

        self::assertSame('_logout-request1', $request->id);
        self::assertEquals(new NameId('ana', 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent', Idp::ENTITY, Idp::SP_ENTITY), $request->nameId);
        self::assertSame(['_session1', '_session2'], $request->sessionIndexes);
        self::assertSame('rs', $request->relayState);
        self::assertNull($provider->acceptLogoutRequest(Idp::redirect(Idp::logoutRequest($now), 'SAMLRequest'))->relayState);
        self::assertSame('_logout-request1', $provider->acceptLogoutRequest(Idp::redirect(Idp::logoutRequest($now, ' NotOnOrAfter="2026-12-17T09:58:01Z"'), 'SAMLRequest'))->id);
    }

    #[Test]
    #[Group('fail-closed')]
    public function aLogoutRequestThatIsExpiredUnsignedOrForgedIsRefused(): void
    {
        $provider = $this->provider();
        $now = $this->clock->now();

        Rejection::expect(SamlCode::Expired, static fn(): mixed => $provider->acceptLogoutRequest(Idp::redirect(Idp::logoutRequest($now, ' NotOnOrAfter="2026-12-17T09:58:00Z"'), 'SAMLRequest')));
        Rejection::expect(SamlCode::MissingSubject, static fn(): mixed => $provider->acceptLogoutRequest(Idp::redirect(Idp::logoutRequest($now, nameId: ''), 'SAMLRequest')));
        Rejection::expect(SamlCode::SignatureMissing, static fn(): mixed => $provider->acceptLogoutRequest(Idp::redirect(Idp::logoutRequest($now), 'SAMLRequest', signer: false)));
        Rejection::expect(SamlCode::UnexpectedElement, static fn(): mixed => $provider->acceptLogoutRequest(Idp::redirect(Idp::logoutResponse($now, '_x'), 'SAMLRequest')));
        Rejection::expect(SamlCode::SignatureInvalid, static fn(): mixed => $provider->acceptLogoutRequest(Idp::redirect(Idp::logoutRequest($now), 'SAMLRequest', signer: Keys::credential('attacker'))));
    }

    #[Test]
    public function logoutResponseAnswersTheIdentityProvider(): void
    {
        $request = new LogoutRequestReceived('_logout-request1', new NameId('ana'), relayState: 'rs');
        $message = $this->provider()->logoutResponse($request);
        $query = self::query($message->url);
        $response = self::inflate($query['SAMLResponse']);

        self::assertSame(Binding::HttpRedirect, $message->binding);
        self::assertNull($message->pending);
        self::assertStringStartsWith(Idp::SLO . '?SAMLResponse=', $message->url);
        self::assertSame('rs', $query['RelayState']);
        self::assertArrayHasKey('Signature', $query);
        self::assertSame(['_logout-request1', Idp::SLO], [$response->getAttribute('InResponseTo'), $response->getAttribute('Destination')]);
        $code = Xml::one(Xml::one($response, Xml::PROTOCOL, 'Status'), Xml::PROTOCOL, 'StatusCode');
        self::assertSame('urn:oasis:names:tc:SAML:2.0:status:Success', $code->getAttribute('Value'));
        self::assertNull(Xml::optional($code, Xml::PROTOCOL, 'StatusCode'));

        $failed = self::inflate(self::query($this->provider()->logoutResponse(new LogoutRequestReceived('_r', new NameId('ana')), success: false)->url)['SAMLResponse']);
        $code = Xml::one(Xml::one($failed, Xml::PROTOCOL, 'Status'), Xml::PROTOCOL, 'StatusCode');
        self::assertSame('urn:oasis:names:tc:SAML:2.0:status:Responder', $code->getAttribute('Value'));
        self::assertSame('urn:oasis:names:tc:SAML:2.0:status:PartialLogout', Xml::one($code, Xml::PROTOCOL, 'StatusCode')->getAttribute('Value'));
    }

    #[Test]
    public function metadataDescribesTheServiceProvider(): void
    {
        $document = new DOMDocument();
        $document->loadXML($this->provider()->metadata());

        self::assertSame(Idp::SP_ENTITY, $document->documentElement?->getAttribute('entityID'));
    }

    #[Test]
    #[Group('fail-closed')]
    public function aLogoutMessageNamesItsIssuerAndDestinationAndIsSaml2(): void
    {
        $provider = $this->provider();
        $now = $this->clock->now();
        $request = Idp::logoutRequest($now);
        $read = static fn(string $xml): LogoutRequestReceived => $provider->acceptLogoutRequest(Idp::redirect($xml, 'SAMLRequest'));

        Rejection::expect(SamlCode::UnexpectedElement, static fn(): LogoutRequestReceived => $read((string) preg_replace('#<saml:Issuer>[^<]*</saml:Issuer>#', '', $request)));
        Rejection::expect(SamlCode::DestinationMismatch, static fn(): LogoutRequestReceived => $read(str_replace(' Destination="' . Idp::SP_SLO . '"', '', $request)));
        Rejection::expect(SamlCode::UnsupportedVersion, static fn(): LogoutRequestReceived => $read(str_replace('Version="2.0"', 'Version="1.1"', $request)));
        Rejection::expect(SamlCode::MissingAttribute, static fn(): LogoutRequestReceived => $read(str_replace('ID="_logout-request1"', '', $request)));
        self::assertSame('[SAML_4805] The SAML message must be "samlp:LogoutRequest", and it is another element.', Rejection::expect(SamlCode::UnexpectedElement, static fn(): LogoutRequestReceived => $read(Idp::logoutResponse($now, '_x')))->getMessage());
    }

    private function provider(): ServiceProvider
    {
        return new ServiceProvider(Idp::sp(), Idp::settings(), new InMemoryReplayCache($this->clock), $this->clock);
    }

    private function pending(?string $relayState): PendingRequest
    {
        return new PendingRequest(Idp::REQUEST, $this->clock->now(), $relayState);
    }

    /** @return array<string, string> */
    private static function query(string $url): array
    {
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);

        /** @var array<string, string> $query */
        return $query;
    }

    private static function inflate(string $value): DOMElement
    {
        $document = new DOMDocument();
        $document->loadXML((string) gzinflate((string) base64_decode($value, true)));
        \assert($document->documentElement !== null);

        return $document->documentElement;
    }

    private static function decoded(string $value): DOMElement
    {
        $document = new DOMDocument();
        $document->loadXML((string) base64_decode($value, true));
        \assert($document->documentElement !== null);

        return $document->documentElement;
    }
}
