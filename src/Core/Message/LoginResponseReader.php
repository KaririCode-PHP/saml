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
use KaririCode\Saml\Enum\BlockCipher;
use KaririCode\Saml\Exception\AssertionCountException;
use KaririCode\Saml\Exception\AssertionReplayedException;
use KaririCode\Saml\Exception\DecryptionFailedException;
use KaririCode\Saml\Exception\EncryptionRequiredException;
use KaririCode\Saml\Exception\ExpiredException;
use KaririCode\Saml\Exception\InResponseToMismatchException;
use KaririCode\Saml\Exception\SamlException;
use KaririCode\Saml\Exception\SignatureMissingException;
use KaririCode\Saml\Exception\UnexpectedElementException;
use KaririCode\Saml\Exception\UnsolicitedResponseException;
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
 * encrypted with AES-CBC. An encrypted assertion whose signature is
 * missing or does not hold is refused as one that does not decrypt, with
 * nothing that tells the two apart (ADR-003, ADR-008).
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
 * References: ADR-002; ADR-003; ADR-004; ADR-008; SAML core §3.2.2, §6.2; SAML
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
            throw UnexpectedElementException::notTheMessage('samlp:Response', $response === null ? '' : Xml::name($response));
        }

        $responseId = MessageReader::header($response);
        $responseSigned = $this->verifier->verify($response, $this->idp->signingCertificates);
        MessageReader::destination(message: $response, url: $this->sp->assertionConsumerServiceUrl, signed: $responseSigned);
        MessageReader::issuer(element: $response, expected: $this->idp->entityId, required: false);
        MessageReader::status($response);
        $inResponseTo = $this->inResponseTo($response, $pending);
        $assertion = $this->assertion(document: $document, response: $response, responseSigned: $responseSigned);
        $facts = $this->assertions->read(assertion: $assertion, inResponseTo: $inResponseTo, now: $this->clock->now());

        // The request carries whole seconds. Check freshness before reserving the assertion ID.
        if ($pending !== null && $pending->forceAuthn && $facts->authnInstant->getTimestamp() < $pending->issuedAt->getTimestamp() - $this->sp->security->clockSkew) {
            throw ExpiredException::element('saml:AuthnStatement');
        }

        if (!$this->replays->consume($facts->id, $facts->keepUntil)) {
            throw AssertionReplayedException::alreadyUsed($facts->id);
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
            if ($found === $pending->id) {
                return $found;
            }

            throw $found === null ? InResponseToMismatchException::answersNoRequest($pending->id) : InResponseToMismatchException::answersAnotherRequest($pending->id, $found);
        }

        if (!$this->sp->security->allowUnsolicited) {
            throw UnsolicitedResponseException::notAccepted();
        }

        return $found === null ? null : throw InResponseToMismatchException::noPendingRequest($found);
    }

    /** The one assertion, decrypted and verified; an encrypted one is refused alike until its signature holds (ADR-008). */
    private function assertion(DOMDocument $document, DOMElement $response, bool $responseSigned): DOMElement
    {
        [$assertion, $cipher] = $this->open(self::onlyAssertion(document: $document, response: $response));

        try {
            $this->checkSignature(assertion: $assertion, required: $this->mustBeSigned(responseSigned: $responseSigned, cipher: $cipher));
        } catch (SamlException $refusal) {
            throw $cipher === null ? $refusal : DecryptionFailedException::couldNotDecrypt();
        }

        return $assertion;
    }

    private function checkSignature(DOMElement $assertion, bool $required): void
    {
        if (!$this->verifier->verify(element: $assertion, trusted: $this->idp->signingCertificates) && $required) {
            throw SignatureMissingException::on('saml:Assertion');
        }
    }

    /** The one saml:Assertion or saml:EncryptedAssertion of the whole document, a child of the response. */
    private static function onlyAssertion(DOMDocument $document, DOMElement $response): DOMElement
    {
        $children = [...Xml::all(parent: $response, namespace: Xml::ASSERTION, name: 'Assertion'), ...Xml::all(parent: $response, namespace: Xml::ASSERTION, name: 'EncryptedAssertion')];
        $total = $document->getElementsByTagNameNS(Xml::ASSERTION, 'Assertion')->length
            + $document->getElementsByTagNameNS(Xml::ASSERTION, 'EncryptedAssertion')->length;

        return $total === 1 && count($children) === 1 ? $children[0] : throw AssertionCountException::notOne($total);
    }

    /**
     * The assertion, decrypted when it is encrypted, and the cipher it was encrypted with.
     *
     * @return array{DOMElement, ?BlockCipher}
     */
    private function open(DOMElement $assertion): array
    {
        if ($assertion->localName === 'EncryptedAssertion') {
            return $this->decrypter->decrypt($assertion);
        }

        if ($this->sp->security->wantAssertionsEncrypted) {
            throw EncryptionRequiredException::inTheClear();
        }

        return [$assertion, null];
    }

    /** Whether the assertion must carry its own signature: by policy, without a signed response, or after AES-CBC. */
    private function mustBeSigned(bool $responseSigned, ?BlockCipher $cipher): bool
    {
        return $this->sp->security->wantAssertionsSigned || !$responseSigned || ($cipher !== null && !$cipher->isGcm());
    }
}
