<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core\Message;

use DOMDocument;
use DOMElement;
use KaririCode\Saml\Configuration\IdentityProviderSettings;
use KaririCode\Saml\Configuration\ServiceProviderSettings;
use KaririCode\Saml\Core\Instant;
use KaririCode\Saml\Core\Xml\Xml;
use KaririCode\Saml\Exception\ExpiredException;
use KaririCode\Saml\Exception\InResponseToMismatchException;
use KaririCode\Saml\Exception\MissingSubjectException;
use KaririCode\Saml\Exception\UnexpectedElementException;
use KaririCode\Saml\ValueObject\LogoutRequestReceived;
use KaririCode\Saml\ValueObject\NameId;
use KaririCode\Saml\ValueObject\PendingRequest;
use Psr\Clock\ClockInterface;

// ── Core: LogoutReader ───────────────────────────────────────────────
// Reads the logout messages of the identity provider.
// ─────────────────────────────────────────────────────────────────────

/**
 * Runs after the HTTP-Redirect binding verified the query signature. A
 * samlp:LogoutResponse must answer the pending logout request and report
 * Success; a samlp:LogoutRequest must name a subject in a plain
 * saml:NameID and, when it carries NotOnOrAfter, still be valid. Both must
 * come from the identity provider and, when they name a Destination, name
 * this service provider's single logout service.
 *
 * Preconditions: a decoded message whose signature was verified.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $request = $reader->request($document, $relayState);
 *
 * References: ADR-005; SAML core §3.7.1, §3.7.2, §3.7.3; SAML profiles
 * §4.4.4.
 *
 * @internal
 */
final readonly class LogoutReader
{
    public function __construct(
        private ServiceProviderSettings $sp,
        private IdentityProviderSettings $idp,
        private ClockInterface $clock,
    ) {}

    public function response(DOMDocument $document, PendingRequest $pending): void
    {
        $response = $this->message($document, 'LogoutResponse');
        $found = Xml::optionalAttribute($response, 'InResponseTo');

        if ($found !== $pending->id) {
            throw $found === null ? InResponseToMismatchException::answersNoRequest($pending->id) : InResponseToMismatchException::answersAnotherRequest($pending->id, $found);
        }

        MessageReader::status($response);
    }

    public function request(DOMDocument $document, ?string $relayState): LogoutRequestReceived
    {
        $request = $this->message($document, 'LogoutRequest');
        $notOnOrAfter = Xml::optionalAttribute($request, 'NotOnOrAfter');
        $skew = $this->sp->security->clockSkew;

        if ($notOnOrAfter !== null && $this->clock->now()->modify("-{$skew} seconds") >= Instant::parse($notOnOrAfter, 'NotOnOrAfter')) {
            throw ExpiredException::element('samlp:LogoutRequest');
        }

        $element = Xml::optional(parent: $request, namespace: Xml::ASSERTION, name: 'NameID') ?? throw MissingSubjectException::logoutWithoutNameId();

        return new LogoutRequestReceived(
            id: Xml::attribute($request, 'ID'),
            nameId: new NameId(
                value: Xml::text($element),
                format: Xml::optionalAttribute($element, 'Format'),
                nameQualifier: Xml::optionalAttribute($element, 'NameQualifier'),
                spNameQualifier: Xml::optionalAttribute($element, 'SPNameQualifier'),
            ),
            sessionIndexes: array_map(Xml::text(...), Xml::all(parent: $request, namespace: Xml::PROTOCOL, name: 'SessionIndex')),
            relayState: $relayState,
        );
    }

    private function message(DOMDocument $document, string $name): DOMElement
    {
        $message = $document->documentElement;

        if ($message === null || !Xml::is(node: $message, namespace: Xml::PROTOCOL, name: $name)) {
            throw UnexpectedElementException::notTheMessage('samlp:' . $name, $message === null ? '' : Xml::name($message));
        }

        MessageReader::header($message);
        MessageReader::issuer(element: $message, expected: $this->idp->entityId, required: true);
        MessageReader::destination(message: $message, url: (string) $this->sp->singleLogoutServiceUrl, signed: true);

        return $message;
    }
}
