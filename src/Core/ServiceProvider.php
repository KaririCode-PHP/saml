<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core;

use KaririCode\Saml\Configuration\IdentityProviderSettings;
use KaririCode\Saml\Configuration\ServiceProviderSettings;
use KaririCode\Saml\Contract\ReplayCache;
use KaririCode\Saml\Core\Binding\PostBinding;
use KaririCode\Saml\Core\Binding\RedirectBinding;
use KaririCode\Saml\Core\Message\AssertionReader;
use KaririCode\Saml\Core\Message\LoginResponseReader;
use KaririCode\Saml\Core\Message\LogoutReader;
use KaririCode\Saml\Core\Message\MessageFactory;
use KaririCode\Saml\Core\Metadata\MetadataWriter;
use KaririCode\Saml\Core\Xml\AssertionDecrypter;
use KaririCode\Saml\Core\Xml\SignatureVerifier;
use KaririCode\Saml\Core\Xml\XmlLoader;
use KaririCode\Saml\Core\Xml\XmlSigner;
use KaririCode\Saml\Enum\Binding;
use KaririCode\Saml\Exception\BindingParameterException;
use KaririCode\Saml\Exception\InvalidSettingException;
use KaririCode\Saml\ValueObject\Credential;
use KaririCode\Saml\ValueObject\Login;
use KaririCode\Saml\ValueObject\LogoutRequestReceived;
use KaririCode\Saml\ValueObject\NameId;
use KaririCode\Saml\ValueObject\OutboundMessage;
use KaririCode\Saml\ValueObject\PendingRequest;
use Psr\Clock\ClockInterface;

// ── Core: ServiceProvider ────────────────────────────────────────────
// The SAML 2.0 service provider: login, logout and metadata.
// ─────────────────────────────────────────────────────────────────────

/**
 * Signs the users of your application in and out through a company's SAML
 * 2.0 identity provider. login() builds the AuthnRequest
 * over the identity provider's binding; acceptLogin() reads the
 * samlp:Response posted to the assertion consumer service and returns the
 * Login, or throws; logout(), acceptLogoutResponse(), acceptLogoutRequest()
 * and logoutResponse() run single logout over HTTP-Redirect; metadata()
 * publishes the service provider. A message from the network is trusted
 * only after its signature verified with a configured certificate.
 *
 * Preconditions: valid settings; a ReplayCache shared by every server of
 * the service provider.
 *
 * Thread-safety: immutable; the replay cache records.
 *
 * Side effects: acceptLogin() records the assertion ID in the replay
 * cache; login() and logout() read the random source.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Saml\Configuration\IdentityProviderSettings;
 * use KaririCode\Saml\Configuration\ServiceProviderSettings;
 * use KaririCode\Saml\Core\InMemoryReplayCache;
 * use KaririCode\Saml\Core\ServiceProvider;
 * use KaririCode\Saml\Core\SystemClock;
 * use KaririCode\Saml\ValueObject\Certificate;
 *
 * $key = openssl_pkey_new(['private_key_bits' => 2048]);
 * $csr = openssl_csr_new(['commonName' => 'idp.example'], $key);
 * openssl_x509_export(openssl_csr_sign($csr, null, $key, 365), $pem);
 * $sp = new ServiceProvider(
 *     new ServiceProviderSettings('https://sp.example/saml', 'https://sp.example/acs'),
 *     new IdentityProviderSettings('https://idp.example', 'https://idp.example/sso', [
 *         Certificate::fromPem($pem),
 *     ]),
 *     new InMemoryReplayCache(new SystemClock()),
 * );
 *
 * $redirect = $sp->login(relayState: '/orders');
 *
 * // send the browser to $redirect->url and keep $redirect->pending in the session
 * assert(str_starts_with($redirect->url, 'https://idp.example/sso?SAMLRequest='));
 * assert($redirect->pending?->relayState === '/orders');
 * ```
 *
 * References: ADR-001; ADR-004; ADR-005; SAML profiles §4.1, §4.4.
 *
 * @api
 */
final readonly class ServiceProvider
{
    private MessageFactory $messages;

    private RedirectBinding $redirect;

    private PostBinding $post;

    private LoginResponseReader $responses;

    private LogoutReader $logouts;

    private ClockInterface $clock;

    public function __construct(
        private ServiceProviderSettings $sp,
        private IdentityProviderSettings $idp,
        ReplayCache $replays,
        ?ClockInterface $clock = null,
    ) {
        $policy = $sp->security;
        $loader = new XmlLoader($policy->maxMessageBytes);
        $verifier = new SignatureVerifier($policy->signatureAlgorithms, $policy->digestAlgorithms);
        $this->clock = $clock ?? new SystemClock();
        $this->messages = new MessageFactory($sp, $idp);
        $this->redirect = new RedirectBinding(
            loader: $loader,
            maxBytes: $policy->maxMessageBytes,
            algorithms: $policy->signatureAlgorithms,
            signer: $sp->signingCredential,
            signatureAlgorithm: $sp->requestSignatureAlgorithm,
        );
        $this->post = new PostBinding(loader: $loader, maxBytes: $policy->maxMessageBytes);
        $this->logouts = new LogoutReader(sp: $sp, idp: $idp, clock: $this->clock);
        $this->responses = new LoginResponseReader(
            sp: $sp,
            idp: $idp,
            verifier: $verifier,
            decrypter: new AssertionDecrypter(credentials: $sp->decryptionCredentials, ciphers: $policy->blockCiphers, loader: $loader),
            assertions: new AssertionReader($sp, $idp),
            replays: $replays,
            clock: $this->clock,
        );
    }

    /** The AuthnRequest, over the identity provider's single sign-on binding; keep its pending request. */
    public function login(?string $relayState = null, bool $forceAuthn = false, bool $isPassive = false): OutboundMessage
    {
        $pending = new PendingRequest(id: Ids::generate(), issuedAt: $this->clock->now(), relayState: $relayState, forceAuthn: $forceAuthn);
        $request = $this->messages->authnRequest(pending: $pending, forceAuthn: $forceAuthn, isPassive: $isPassive);
        $sign = $this->sp->signAuthnRequests || $this->idp->wantAuthnRequestsSigned;
        $url = $this->idp->singleSignOnServiceUrl;

        if ($this->idp->singleSignOnBinding === Binding::HttpRedirect) {
            $location = $this->redirect->encode(message: $request, destination: $url, relayState: $relayState, sign: $sign);

            return new OutboundMessage(binding: Binding::HttpRedirect, url: $location, pending: $pending);
        }

        if ($sign && $request->documentElement !== null) {
            (new XmlSigner())->sign(element: $request->documentElement, credential: $this->signing(), algorithm: $this->sp->requestSignatureAlgorithm);
        }

        return $this->post->encode(message: $request, destination: $url, relayState: $relayState, pending: $pending);
    }

    /**
     * Reads the SAMLResponse posted to the assertion consumer service.
     * Pass the pending request of the login(), or null to accept an
     * unsolicited response when the policy allows it.
     */
    public function acceptLogin(string $samlResponse, ?string $relayState = null, ?PendingRequest $pending = null): Login
    {
        // Some providers post an empty field when the request sent none.
        if ($pending !== null && $pending->relayState === null && $relayState === '') {
            $relayState = null;
        }
        if ($pending !== null && $relayState !== $pending->relayState) {
            throw BindingParameterException::relayStateMismatch();
        }

        return $this->responses->read(document: $this->post->decode($samlResponse), pending: $pending, relayState: $relayState);
    }

    /** A LogoutRequest for the subject of a login, over HTTP-Redirect; keep its pending request. */
    public function logout(NameId $nameId, ?string $sessionIndex = null, ?string $relayState = null): OutboundMessage
    {
        $url = $this->idp->singleLogoutServiceUrl ?? throw InvalidSettingException::idpLogoutUrlRequired();
        $this->requireLogout();
        $pending = new PendingRequest(id: Ids::generate(), issuedAt: $this->clock->now(), relayState: $relayState);
        $request = $this->messages->logoutRequest(pending: $pending, destination: $url, nameId: $nameId, sessionIndex: $sessionIndex);
        $location = $this->redirect->encode(message: $request, destination: $url, relayState: $relayState, sign: true);

        return new OutboundMessage(binding: Binding::HttpRedirect, url: $location, pending: $pending);
    }

    /** Reads the identity provider's answer to logout(), from the raw query string of the request. */
    public function acceptLogoutResponse(string $rawQuery, PendingRequest $pending): void
    {
        [$document, $relayState] = $this->redirect->decode(rawQuery: $rawQuery, parameter: 'SAMLResponse', certificates: $this->idp->signingCertificates);

        if ($relayState !== $pending->relayState) {
            throw BindingParameterException::relayStateMismatch();
        }

        $this->logouts->response($document, $pending);
    }

    /** Reads a logout the identity provider asks for, from the raw query string of the request. */
    public function acceptLogoutRequest(string $rawQuery): LogoutRequestReceived
    {
        [$document, $relayState] = $this->redirect->decode(rawQuery: $rawQuery, parameter: 'SAMLRequest', certificates: $this->idp->signingCertificates);

        return $this->logouts->request($document, $relayState);
    }

    /** The answer to a logout request of the identity provider, over HTTP-Redirect. */
    public function logoutResponse(LogoutRequestReceived $request, bool $success = true): OutboundMessage
    {
        $url = $this->idp->logoutResponseUrl() ?? throw InvalidSettingException::idpLogoutUrlRequired();
        $this->requireLogout();
        $response = $this->messages->logoutResponse(now: $this->clock->now(), destination: $url, request: $request, success: $success);
        $location = $this->redirect->encode(message: $response, destination: $url, relayState: $request->relayState, sign: true);

        return new OutboundMessage(binding: Binding::HttpRedirect, url: $location);
    }

    /** The service provider's metadata, for the identity provider to import. */
    public function metadata(): string
    {
        return (new MetadataWriter())->serviceProvider($this->sp);
    }

    private function signing(): Credential
    {
        return $this->sp->signingCredential ?? throw InvalidSettingException::signingCredentialRequired();
    }

    /** Logout needs the service provider's logout service; its settings then hold a signing credential. */
    private function requireLogout(): void
    {
        if ($this->sp->singleLogoutServiceUrl === null) {
            throw InvalidSettingException::spLogoutUrlRequired();
        }
    }
}
