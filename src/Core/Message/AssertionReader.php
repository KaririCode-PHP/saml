<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core\Message;

use DateTimeImmutable;
use DOMElement;
use KaririCode\Saml\Configuration\IdentityProviderSettings;
use KaririCode\Saml\Configuration\ServiceProviderSettings;
use KaririCode\Saml\Core\Instant;
use KaririCode\Saml\Core\Xml\Xml;
use KaririCode\Saml\Exception\AudienceMismatchException;
use KaririCode\Saml\Exception\ExpiredException;
use KaririCode\Saml\Exception\MissingSubjectException;
use KaririCode\Saml\Exception\NoAuthnStatementException;
use KaririCode\Saml\Exception\NoBearerConfirmationException;
use KaririCode\Saml\Exception\NotYetValidException;
use KaririCode\Saml\Exception\UnknownConditionException;
use KaririCode\Saml\ValueObject\Attribute;
use KaririCode\Saml\ValueObject\NameId;

// ── Core: AssertionReader ────────────────────────────────────────────
// Checks a verified assertion against the Web Browser SSO profile.
// ─────────────────────────────────────────────────────────────────────

/**
 * Reads only the assertion element it is given, whose signature (or its
 * response's) was already verified. The issuer must be the identity
 * provider; the subject a plain saml:NameID; at least one bearer subject
 * confirmation must name this service provider's assertion consumer
 * service as Recipient, carry NotOnOrAfter and no NotBefore, and answer
 * the pending request; the conditions must hold now, within the clock
 * skew, with every AudienceRestriction naming this service provider; a
 * condition the reader does not know makes the assertion invalid (SAML
 * core §2.5.1); at least one saml:AuthnStatement must be present.
 *
 * Preconditions: a verified saml:Assertion.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $facts = $reader->read($assertion, $pending?->id, $now);
 *
 * References: ADR-004; SAML core §2.3.3, §2.4, §2.5, §2.7.2, §2.7.3;
 * SAML profiles §4.1.4.2, §4.1.4.3; ASVS 5.0 V9.2.1, V9.2.3.
 *
 * @internal
 */
final readonly class AssertionReader
{
    private const array KNOWN_CONDITIONS = ['AudienceRestriction', 'OneTimeUse', 'ProxyRestriction'];

    public function __construct(
        private ServiceProviderSettings $sp,
        private IdentityProviderSettings $idp,
    ) {}

    public function read(DOMElement $assertion, ?string $inResponseTo, DateTimeImmutable $now): AssertionFacts
    {
        $id = Xml::attribute($assertion, 'ID');
        MessageReader::version($assertion);
        Instant::parse(Xml::attribute($assertion, 'IssueInstant'), 'IssueInstant');
        $issuer = MessageReader::issuer(element: $assertion, expected: $this->idp->entityId, required: true);
        $subject = Xml::one(parent: $assertion, namespace: Xml::ASSERTION, name: 'Subject');
        $nameId = self::nameId($subject);
        $confirmedUntil = $this->bearer(subject: $subject, inResponseTo: $inResponseTo, now: $now);
        $validUntil = $this->conditions(Xml::one(parent: $assertion, namespace: Xml::ASSERTION, name: 'Conditions'), $now);
        [$authnInstant, $sessionIndex, $sessionEnd, $context] = $this->authnStatement($assertion, $now);

        return new AssertionFacts(
            id: $id,
            issuer: $issuer,
            nameId: $nameId,
            authnInstant: $authnInstant,
            attributes: self::attributes($assertion),
            keepUntil: max($confirmedUntil, $validUntil ?? $confirmedUntil)->modify('+' . $this->sp->security->clockSkew . ' seconds'),
            sessionIndex: $sessionIndex,
            sessionNotOnOrAfter: $sessionEnd,
            authnContextClassRef: $context,
        );
    }

    private static function nameId(DOMElement $subject): NameId
    {
        foreach (['EncryptedID', 'BaseID'] as $other) {
            if (Xml::optional(parent: $subject, namespace: Xml::ASSERTION, name: $other) !== null) {
                throw MissingSubjectException::otherIdentifier('saml:' . $other);
            }
        }

        $element = Xml::optional(parent: $subject, namespace: Xml::ASSERTION, name: 'NameID') ?? throw MissingSubjectException::noNameId();
        $value = Xml::text($element);

        if ($value === '') {
            throw MissingSubjectException::emptyNameId();
        }

        return new NameId(
            value: $value,
            format: Xml::optionalAttribute($element, 'Format'),
            nameQualifier: Xml::optionalAttribute($element, 'NameQualifier'),
            spNameQualifier: Xml::optionalAttribute($element, 'SPNameQualifier'),
        );
    }

    /** The latest NotOnOrAfter among the bearer confirmations that hold: until then the assertion can be used. */
    private function bearer(DOMElement $subject, ?string $inResponseTo, DateTimeImmutable $now): DateTimeImmutable
    {
        $reason = 'none';
        $until = null;

        foreach (Xml::all(parent: $subject, namespace: Xml::ASSERTION, name: 'SubjectConfirmation') as $confirmation) {
            if ($confirmation->getAttribute('Method') !== Xml::BEARER) {
                continue;
            }

            $data = Xml::optional(parent: $confirmation, namespace: Xml::ASSERTION, name: 'SubjectConfirmationData');

            if ($data === null) {
                $reason = 'noData';

                continue;
            }

            $failure = $this->bearerFails(data: $data, inResponseTo: $inResponseTo, now: $now);

            if ($failure === null) {
                $end = Instant::parse($data->getAttribute('NotOnOrAfter'), 'NotOnOrAfter');
                $until = max($until ?? $end, $end);

                continue;
            }

            $reason = $failure;
        }

        return $until ?? throw match ($reason) {
            'none' => NoBearerConfirmationException::none(),
            'noData' => NoBearerConfirmationException::noData(),
            'otherRecipient' => NoBearerConfirmationException::otherRecipient(),
            'noNotOnOrAfter' => NoBearerConfirmationException::noNotOnOrAfter(),
            'carriesNotBefore' => NoBearerConfirmationException::carriesNotBefore(),
            'expired' => NoBearerConfirmationException::expired(),
            default => NoBearerConfirmationException::otherRequest(),
        };
    }

    /** The rule the confirmation data breaks, or null when it holds. */
    private function bearerFails(DOMElement $data, ?string $inResponseTo, DateTimeImmutable $now): ?string
    {
        $skew = $this->sp->security->clockSkew;
        $notOnOrAfter = Xml::optionalAttribute($data, 'NotOnOrAfter');

        return match (true) {
            $data->getAttribute('Recipient') !== $this->sp->assertionConsumerServiceUrl => 'otherRecipient',
            $notOnOrAfter === null => 'noNotOnOrAfter',
            $data->hasAttribute('NotBefore') => 'carriesNotBefore',
            $now->modify("-{$skew} seconds") >= Instant::parse($notOnOrAfter, 'NotOnOrAfter') => 'expired',
            Xml::optionalAttribute($data, 'InResponseTo') !== $inResponseTo => 'otherRequest',
            default => null,
        };
    }

    /** The NotOnOrAfter of the conditions, when they set one. */
    private function conditions(DOMElement $conditions, DateTimeImmutable $now): ?DateTimeImmutable
    {
        $skew = $this->sp->security->clockSkew;
        $notBefore = Xml::optionalAttribute($conditions, 'NotBefore');
        $notOnOrAfter = Xml::optionalAttribute($conditions, 'NotOnOrAfter');

        if ($notBefore !== null && $now->modify("+{$skew} seconds") < Instant::parse($notBefore, 'NotBefore')) {
            throw NotYetValidException::element('saml:Conditions');
        }

        $until = $notOnOrAfter === null ? null : Instant::parse($notOnOrAfter, 'NotOnOrAfter');

        if ($until !== null && $now->modify("-{$skew} seconds") >= $until) {
            throw ExpiredException::element('saml:Conditions');
        }

        $this->audiences($conditions);

        return $until;
    }

    private function audiences(DOMElement $conditions): void
    {
        $restricted = false;

        foreach ($conditions->childNodes as $condition) {
            if (!$condition instanceof DOMElement) {
                continue;
            }

            if ($condition->namespaceURI !== Xml::ASSERTION || !in_array(needle: $condition->localName, haystack: self::KNOWN_CONDITIONS, strict: true)) {
                throw UnknownConditionException::cannotEvaluate($condition->nodeName);
            }

            if ($condition->localName === 'AudienceRestriction') {
                $restricted = true;
                $audiences = array_map(Xml::text(...), Xml::all(parent: $condition, namespace: Xml::ASSERTION, name: 'Audience'));

                if (!in_array(needle: $this->sp->entityId, haystack: $audiences, strict: true)) {
                    throw AudienceMismatchException::otherAudience($this->sp->entityId);
                }
            }
        }

        if (!$restricted) {
            throw AudienceMismatchException::noAudienceRestriction($this->sp->entityId);
        }
    }

    /**
     * @return array{DateTimeImmutable, ?string, ?DateTimeImmutable, ?string}
     */
    private function authnStatement(DOMElement $assertion, DateTimeImmutable $now): array
    {
        $statement = Xml::all(parent: $assertion, namespace: Xml::ASSERTION, name: 'AuthnStatement')[0] ?? throw NoAuthnStatementException::none();
        $instant = Instant::parse(Xml::attribute($statement, 'AuthnInstant'), 'AuthnInstant');
        $end = Xml::optionalAttribute($statement, 'SessionNotOnOrAfter');
        $sessionEnd = $end === null ? null : Instant::parse($end, 'SessionNotOnOrAfter');

        if ($sessionEnd !== null && $now->modify('-' . $this->sp->security->clockSkew . ' seconds') >= $sessionEnd) {
            throw ExpiredException::element('saml:AuthnStatement');
        }

        $context = Xml::optional(parent: $statement, namespace: Xml::ASSERTION, name: 'AuthnContext');
        $classRef = $context === null ? null : Xml::optional(parent: $context, namespace: Xml::ASSERTION, name: 'AuthnContextClassRef');

        return [$instant, Xml::optionalAttribute($statement, 'SessionIndex'), $sessionEnd, $classRef === null ? null : Xml::text($classRef)];
    }

    /**
     * @return array<string, Attribute>
     */
    private static function attributes(DOMElement $assertion): array
    {
        $attributes = [];

        foreach (Xml::all(parent: $assertion, namespace: Xml::ASSERTION, name: 'AttributeStatement') as $statement) {
            foreach (Xml::all(parent: $statement, namespace: Xml::ASSERTION, name: 'Attribute') as $element) {
                $name = Xml::attribute($element, 'Name');
                $values = self::textValues($element);
                $known = $attributes[$name] ?? null;

                $attributes[$name] = new Attribute(
                    name: $name,
                    values: [...($known === null ? [] : $known->values), ...$values],
                    nameFormat: $known === null ? Xml::optionalAttribute($element, 'NameFormat') : $known->nameFormat,
                    friendlyName: $known === null ? Xml::optionalAttribute($element, 'FriendlyName') : $known->friendlyName,
                );
            }
        }

        return $attributes;
    }

    /** @return list<string> */
    private static function textValues(DOMElement $attribute): array
    {
        // Only expose simple text. Flattening structured values could invent a scalar claim.
        $values = [];
        foreach (Xml::all(parent: $attribute, namespace: Xml::ASSERTION, name: 'AttributeValue') as $value) {
            if ($value->childElementCount === 0) {
                $values[] = Xml::text($value);
            }
        }

        return $values;
    }
}
