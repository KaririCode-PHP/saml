<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core\Message;

use DOMDocument;
use DOMElement;
use KaririCode\Saml\Configuration\IdentityProviderSettings;
use KaririCode\Saml\Configuration\ServiceProviderSettings;
use KaririCode\Saml\Contract\ReplayCache;
use KaririCode\Saml\Core\Xml\AssertionDecrypter;
use KaririCode\Saml\Core\Xml\SignatureVerifier;
use KaririCode\Saml\Core\Xml\Xml;
use KaririCode\Saml\Exception\LoginRejectedException;
use KaririCode\Saml\Exception\MessageRejectedException;
use KaririCode\Saml\Exception\SignatureRejectedException;
use KaririCode\Saml\ValueObject\Login;
use KaririCode\Saml\ValueObject\PendingRequest;
use Psr\Clock\ClockInterface;

// ── Core: LoginResponseReader ────────────────────────────────────────
// Turns a samlp:Response into a Login, or refuses it.
// ─────────────────────────────────────────────────────────────────────

/**
 * The order is the one SAML core §6.2 and the profile impose: the
 * response's own signature first; then its Destination, issuer, status
 * and InResponseTo; then the single assertion, decrypted when encrypted,
 * and its signature; then every rule of the assertion; the replay cache
 * last, so a refused assertion does not use up its ID. The document must
 * hold exactly one assertion, plain or encrypted, and it must be a child
 * of the response: an assertion anywhere else is a wrapping attempt.
 * At least one valid signature always covers the assertion; the assertion
 * must carry its own unless the policy waives it, and always when it was
 * encrypted with AES-CBC (ADR-003).
 *
 * Preconditions: the parsed samlp:Response; the pending request, or null
 * for an unsolicited response.
 *
 * Thread-safety: immutable, but the replay cache records.
 *
 * Side effects: records the assertion's ID in the replay cache.
 *
 * Example:
 *
 *     $login = $reader->read($document, $pending, $relayState);
 *
 * References: ADR-002; ADR-003; ADR-004; SAML core §3.2.2, §6.2; SAML
 * profiles §4.1.4.2, §4.1.4.3, §4.1.4.5.
 *
 * @internal
 */
final readonly class LoginResponseReader
{
    public function __construct(
        private ServiceProviderSettings $sp,
        private IdentityProviderSettings $idp,
        private SignatureVerifier $verifier,
        private AssertionDecrypter $decrypter,
        private AssertionReader $assertions,
        private ReplayCache $replays,
        private ClockInterface $clock,
    ) {}

    public function read(DOMDocument $document, ?PendingRequest $pending, ?string $relayState): Login
    {
        $response = $document->documentElement;

        if ($response === null || !Xml::is(node: $response, namespace: Xml::PROTOCOL, name: 'Response')) {
            throw MessageRejectedException::unexpectedElement('samlp:Response', $response === null ? '' : Xml::name($response));
        }

        $responseId = MessageReader::header($response);
        $responseSigned = $this->verifier->verify($response, $this->idp->signingCertificates);
        MessageReader::destination(message: $response, url: $this->sp->assertionConsumerServiceUrl, signed: $responseSigned);
        MessageReader::issuer(element: $response, expected: $this->idp->entityId, required: false);
        MessageReader::status($response);
        $inResponseTo = $this->inResponseTo($response, $pending);
        $assertion = $this->assertion(document: $document, response: $response, responseSigned: $responseSigned);
        $facts = $this->assertions->read(assertion: $assertion, inResponseTo: $inResponseTo, now: $this->clock->now());

        if (!$this->replays->consume($facts->id, $facts->keepUntil)) {
            throw LoginRejectedException::replayed($facts->id);
        }

        return new Login(
            issuer: $facts->issuer,
            nameId: $facts->nameId,
            authnInstant: $facts->authnInstant,
            attributes: $facts->attributes,
            assertionId: $facts->id,
            responseId: $responseId,
            sessionIndex: $facts->sessionIndex,
            sessionNotOnOrAfter: $facts->sessionNotOnOrAfter,
            authnContextClassRef: $facts->authnContextClassRef,
            inResponseTo: $inResponseTo,
            relayState: $relayState,
        );
    }

    private function inResponseTo(DOMElement $response, ?PendingRequest $pending): ?string
    {
        $found = Xml::optionalAttribute($response, 'InResponseTo');

        if ($pending !== null) {
            return $found === $pending->id ? $found : throw LoginRejectedException::inResponseTo($pending->id, $found);
        }

        if (!$this->sp->security->allowUnsolicited) {
            throw LoginRejectedException::unsolicited();
        }

        return $found === null ? null : throw LoginRejectedException::solicited($found);
    }

    /** The one assertion, decrypted and verified. */
    private function assertion(DOMDocument $document, DOMElement $response, bool $responseSigned): DOMElement
    {
        $plain = Xml::all(parent: $response, namespace: Xml::ASSERTION, name: 'Assertion');
        $encrypted = Xml::all(parent: $response, namespace: Xml::ASSERTION, name: 'EncryptedAssertion');
        $total = $document->getElementsByTagNameNS(Xml::ASSERTION, 'Assertion')->length
            + $document->getElementsByTagNameNS(Xml::ASSERTION, 'EncryptedAssertion')->length;

        if (count($plain) + count($encrypted) !== 1 || $total !== 1) {
            throw LoginRejectedException::assertionCount($total);
        }

        if ($encrypted === [] && $this->sp->security->wantAssertionsEncrypted) {
            throw SignatureRejectedException::encryptionRequired();
        }

        [$assertion, $cipher] = $encrypted === [] ? [$plain[0], null] : $this->decrypter->decrypt($encrypted[0]);
        $assertionSigned = $this->verifier->verify($assertion, $this->idp->signingCertificates);
        $mustBeSigned = $this->sp->security->wantAssertionsSigned || !$responseSigned || ($cipher !== null && !$cipher->isGcm());

        if ($mustBeSigned && !$assertionSigned) {
            throw SignatureRejectedException::missing('saml:Assertion');
        }

        return $assertion;
    }
}
