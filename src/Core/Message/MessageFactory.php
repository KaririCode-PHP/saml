<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core\Message;

use DateTimeImmutable;
use DOMDocument;
use DOMElement;
use KaririCode\Saml\Configuration\IdentityProviderSettings;
use KaririCode\Saml\Configuration\ServiceProviderSettings;
use KaririCode\Saml\Core\Ids;
use KaririCode\Saml\Core\Instant;
use KaririCode\Saml\Core\Xml\Xml;
use KaririCode\Saml\Enum\Binding;
use KaririCode\Saml\ValueObject\LogoutRequestReceived;
use KaririCode\Saml\ValueObject\NameId;
use KaririCode\Saml\ValueObject\PendingRequest;

// ── Core: MessageFactory ─────────────────────────────────────────────
// Builds the protocol messages the service provider sends.
// ─────────────────────────────────────────────────────────────────────

/**
 * samlp:AuthnRequest asks for the answer at the assertion consumer
 * service over HTTP-POST; samlp:LogoutRequest names the subject and the
 * session as the login gave them; samlp:LogoutResponse answers a logout
 * request of the identity provider. Every message carries an ID, Version
 * 2.0, its IssueInstant, the Destination it is sent to and the service
 * provider as saml:Issuer, in the schema order (SAML core §3.2.1).
 *
 * Preconditions: an ID from Ids::generate() and the current time.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $request = $factory->authnRequest(Ids::generate(), $clock->now(), forceAuthn: false, isPassive: false);
 *
 * References: ADR-005; SAML core §3.2.1, §3.4.1, §3.7.1, §3.7.2.
 *
 * @internal
 */
final readonly class MessageFactory
{
    private const string SUCCESS = 'urn:oasis:names:tc:SAML:2.0:status:Success';
    private const string RESPONDER = 'urn:oasis:names:tc:SAML:2.0:status:Responder';
    private const string PARTIAL_LOGOUT = 'urn:oasis:names:tc:SAML:2.0:status:PartialLogout';

    public function __construct(
        private ServiceProviderSettings $sp,
        private IdentityProviderSettings $idp,
    ) {}

    public function authnRequest(PendingRequest $pending, bool $forceAuthn, bool $isPassive): DOMDocument
    {
        [$document, $request] = $this->message(name: 'samlp:AuthnRequest', id: $pending->id, now: $pending->issuedAt, destination: $this->idp->singleSignOnServiceUrl);
        $request->setAttribute('AssertionConsumerServiceURL', $this->sp->assertionConsumerServiceUrl);
        $request->setAttribute('ProtocolBinding', Binding::HttpPost->value);

        if ($forceAuthn) {
            $request->setAttribute('ForceAuthn', 'true');
        }

        if ($isPassive) {
            $request->setAttribute('IsPassive', 'true');
        }

        $policy = Xml::append(parent: $request, namespace: Xml::PROTOCOL, qualifiedName: 'samlp:NameIDPolicy');

        if ($this->sp->nameIdFormat !== null) {
            $policy->setAttribute('Format', $this->sp->nameIdFormat);
        }

        $policy->setAttribute('AllowCreate', 'true');

        return $document;
    }

    public function logoutRequest(PendingRequest $pending, string $destination, NameId $nameId, ?string $sessionIndex): DOMDocument
    {
        [$document, $request] = $this->message(name: 'samlp:LogoutRequest', id: $pending->id, now: $pending->issuedAt, destination: $destination);
        $element = Xml::append(parent: $request, namespace: Xml::ASSERTION, qualifiedName: 'saml:NameID', text: $nameId->value);

        foreach (['Format' => $nameId->format, 'NameQualifier' => $nameId->nameQualifier, 'SPNameQualifier' => $nameId->spNameQualifier] as $attribute => $value) {
            if ($value !== null) {
                $element->setAttribute($attribute, $value);
            }
        }

        if ($sessionIndex !== null) {
            Xml::append(parent: $request, namespace: Xml::PROTOCOL, qualifiedName: 'samlp:SessionIndex', text: $sessionIndex);
        }

        return $document;
    }

    public function logoutResponse(DateTimeImmutable $now, string $destination, LogoutRequestReceived $request, bool $success): DOMDocument
    {
        [$document, $response] = $this->message(name: 'samlp:LogoutResponse', id: Ids::generate(), now: $now, destination: $destination);
        $response->setAttribute('InResponseTo', $request->id);
        $code = Xml::append(parent: Xml::append(parent: $response, namespace: Xml::PROTOCOL, qualifiedName: 'samlp:Status'), namespace: Xml::PROTOCOL, qualifiedName: 'samlp:StatusCode');
        $code->setAttribute('Value', $success ? self::SUCCESS : self::RESPONDER);

        if (!$success) {
            Xml::append(parent: $code, namespace: Xml::PROTOCOL, qualifiedName: 'samlp:StatusCode')->setAttribute('Value', self::PARTIAL_LOGOUT);
        }

        return $document;
    }

    /**
     * @return array{DOMDocument, DOMElement}
     */
    private function message(string $name, string $id, DateTimeImmutable $now, string $destination): array
    {
        $document = new DOMDocument('1.0', 'UTF-8');
        $message = $document->createElementNS(Xml::PROTOCOL, $name);
        $document->appendChild($message);
        $message->setAttributeNS(namespace: 'http://www.w3.org/2000/xmlns/', qualifiedName: 'xmlns:saml', value: Xml::ASSERTION);
        $message->setAttribute('ID', $id);
        $message->setAttribute('Version', '2.0');
        $message->setAttribute('IssueInstant', Instant::format($now));
        $message->setAttribute('Destination', $destination);
        Xml::append(parent: $message, namespace: Xml::ASSERTION, qualifiedName: 'saml:Issuer', text: $this->sp->entityId);

        return [$document, $message];
    }
}
