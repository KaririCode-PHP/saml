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
use KaririCode\Saml\Exception\MessageRejectedException;
use KaririCode\Saml\Exception\SamlConfigurationException;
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
 * The one entry point of the package. login() builds the AuthnRequest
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
 *     $sp = new ServiceProvider($spSettings, $idpSettings, $replayCache);
 *     $login = $sp->acceptLogin($_POST['SAMLResponse'], $_POST['RelayState'] ?? null, $pending);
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
        $this->redirect = new RedirectBinding($loader, $policy->maxMessageBytes, $policy->signatureAlgorithms);
        $this->post = new PostBinding($loader, $policy->maxMessageBytes);
        $this->logouts = new LogoutReader($sp, $idp, $this->clock);
        $this->responses = new LoginResponseReader(
            sp: $sp,
            idp: $idp,
            verifier: $verifier,
            decrypter: new AssertionDecrypter($sp->decryptionCredentials, $policy->blockCiphers, $loader),
            assertions: new AssertionReader($sp, $idp),
            replays: $replays,
            clock: $this->clock,
        );
    }

    /** The AuthnRequest, over the identity provider's single sign-on binding; keep its pending request. */
    public function login(?string $relayState = null, bool $forceAuthn = false, bool $isPassive = false): OutboundMessage
    {
        $id = Ids::generate();
        $now = $this->clock->now();
        $request = $this->messages->authnRequest($id, $now, $forceAuthn, $isPassive);
        $pending = new PendingRequest($id, $now, $relayState);
        $credential = $this->sp->signAuthnRequests || $this->idp->wantAuthnRequestsSigned ? $this->signing() : null;
        $url = $this->idp->singleSignOnServiceUrl;

        if ($this->idp->singleSignOnBinding === Binding::HttpRedirect) {
            $location = $this->redirect->encode($request, 'SAMLRequest', $url, $relayState, $credential, $this->sp->requestSignatureAlgorithm);

            return new OutboundMessage(binding: Binding::HttpRedirect, url: $location, pending: $pending);
        }

        if ($credential !== null && $request->documentElement !== null) {
            (new XmlSigner())->sign($request->documentElement, $credential, $this->sp->requestSignatureAlgorithm);
        }

        return $this->post->encode($request, 'SAMLRequest', $url, $relayState, $pending);
    }

    /**
     * Reads the SAMLResponse posted to the assertion consumer service.
     * Pass the pending request of the login(), or null to accept an
     * unsolicited response when the policy allows it.
     */
    public function acceptLogin(string $samlResponse, ?string $relayState = null, ?PendingRequest $pending = null): Login
    {
        if ($pending !== null && $relayState !== $pending->relayState) {
            throw MessageRejectedException::bindingParameter('RelayState', 'does not match the pending request');
        }

        return $this->responses->read($this->post->decode($samlResponse), $pending, $relayState);
    }

    /** A LogoutRequest for the subject of a login, over HTTP-Redirect; keep its pending request. */
    public function logout(NameId $nameId, ?string $sessionIndex = null, ?string $relayState = null): OutboundMessage
    {
        $url = $this->idp->singleLogoutServiceUrl ?? throw SamlConfigurationException::invalidSetting('singleLogoutServiceUrl', 'of the identity provider is required for logout');
        $credential = $this->logoutCredential();
        $id = Ids::generate();
        $now = $this->clock->now();
        $request = $this->messages->logoutRequest($id, $now, $url, $nameId, $sessionIndex);
        $location = $this->redirect->encode($request, 'SAMLRequest', $url, $relayState, $credential, $this->sp->requestSignatureAlgorithm);

        return new OutboundMessage(binding: Binding::HttpRedirect, url: $location, pending: new PendingRequest($id, $now, $relayState));
    }

    /** Reads the identity provider's answer to logout(), from the raw query string of the request. */
    public function acceptLogoutResponse(string $rawQuery, PendingRequest $pending): void
    {
        [$document, $relayState] = $this->redirect->decode($rawQuery, 'SAMLResponse', $this->idp->signingCertificates);

        if ($relayState !== $pending->relayState) {
            throw MessageRejectedException::bindingParameter('RelayState', 'does not match the pending request');
        }

        $this->logouts->response($document, $pending);
    }

    /** Reads a logout the identity provider asks for, from the raw query string of the request. */
    public function acceptLogoutRequest(string $rawQuery): LogoutRequestReceived
    {
        [$document, $relayState] = $this->redirect->decode($rawQuery, 'SAMLRequest', $this->idp->signingCertificates);

        return $this->logouts->request($document, $relayState);
    }

    /** The answer to a logout request of the identity provider, over HTTP-Redirect. */
    public function logoutResponse(LogoutRequestReceived $request, bool $success = true): OutboundMessage
    {
        $url = $this->idp->logoutResponseUrl() ?? throw SamlConfigurationException::invalidSetting('singleLogoutServiceUrl', 'of the identity provider is required for logout');
        $response = $this->messages->logoutResponse(Ids::generate(), $this->clock->now(), $url, $request->id, $success);
        $location = $this->redirect->encode($response, 'SAMLResponse', $url, $request->relayState, $this->logoutCredential(), $this->sp->requestSignatureAlgorithm);

        return new OutboundMessage(binding: Binding::HttpRedirect, url: $location);
    }

    /** The service provider's metadata, for the identity provider to import. */
    public function metadata(): string
    {
        return (new MetadataWriter())->serviceProvider($this->sp);
    }

    private function signing(): Credential
    {
        return $this->sp->signingCredential ?? throw SamlConfigurationException::invalidSetting('signingCredential', 'is required to sign requests');
    }

    private function logoutCredential(): Credential
    {
        if ($this->sp->singleLogoutServiceUrl === null) {
            throw SamlConfigurationException::invalidSetting('singleLogoutServiceUrl', 'of the service provider is required for logout');
        }

        return $this->signing();
    }
}
