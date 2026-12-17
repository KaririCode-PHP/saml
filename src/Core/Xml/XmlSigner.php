<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core\Xml;

use DOMDocument;
use DOMElement;
use KaririCode\Saml\Enum\DigestAlgorithm;
use KaririCode\Saml\Enum\SignatureAlgorithm;
use KaririCode\Saml\Exception\SamlConfigurationException;
use KaririCode\Saml\ValueObject\Credential;

// ── Core: XmlSigner ──────────────────────────────────────────────────
// Signs an element with an enveloped signature, as SAML core §5.4 asks.
// ─────────────────────────────────────────────────────────────────────

/**
 * Builds the one signature shape the verifier accepts: a ds:Signature
 * placed right after the element's saml:Issuer (the schema order of every
 * SAML message and of metadata), one reference to the element's ID, the
 * enveloped-signature and exclusive canonicalization transforms, a
 * SHA-256 digest, and the signing certificate in ds:KeyInfo for the
 * identity provider's convenience.
 *
 * Preconditions: the element carries an ID and is attached to its final
 * document, since exclusive canonicalization reads the namespaces in
 * scope.
 *
 * Thread-safety: immutable; it changes the element it signs.
 *
 * Side effects: inserts ds:Signature into the element.
 *
 * Example:
 *
 *     (new XmlSigner())->sign($authnRequest, $credential, SignatureAlgorithm::RsaSha256);
 *
 * References: ADR-002; SAML core §5.4; XML Signature 1.1 §3.1.
 *
 * @internal
 */
final readonly class XmlSigner
{
    public function sign(DOMElement $element, Credential $credential, SignatureAlgorithm $algorithm): void
    {
        $document = $element->ownerDocument ?? throw SamlConfigurationException::invalidSetting('element', 'must belong to a document');
        $digest = base64_encode(hash('sha256', (string) $element->C14N(exclusive: true, withComments: false), true));

        $signature = $document->createElementNS(Xml::DSIG, 'ds:Signature');
        $signedInfo = self::add($document, $signature, 'SignedInfo');
        self::add($document, $signedInfo, 'CanonicalizationMethod')->setAttribute('Algorithm', Xml::EXC_C14N);
        self::add($document, $signedInfo, 'SignatureMethod')->setAttribute('Algorithm', $algorithm->value);
        $reference = self::add($document, $signedInfo, 'Reference');
        $reference->setAttribute('URI', '#' . $element->getAttribute('ID'));
        $transforms = self::add($document, $reference, 'Transforms');
        self::add($document, $transforms, 'Transform')->setAttribute('Algorithm', Xml::ENVELOPED);
        self::add($document, $transforms, 'Transform')->setAttribute('Algorithm', Xml::EXC_C14N);
        self::add($document, $reference, 'DigestMethod')->setAttribute('Algorithm', DigestAlgorithm::Sha256->value);
        self::add($document, $reference, 'DigestValue', $digest);

        $issuer = Xml::optional($element, Xml::ASSERTION, 'Issuer');
        $element->insertBefore($signature, $issuer === null ? $element->firstChild : $issuer->nextSibling);

        $value = $credential->privateKey->sign((string) $signedInfo->C14N(exclusive: true, withComments: false), $algorithm);
        self::add($document, $signature, 'SignatureValue', base64_encode($value));
        $data = self::add($document, self::add($document, $signature, 'KeyInfo'), 'X509Data');
        self::add($document, $data, 'X509Certificate', $credential->certificate->base64);
    }

    private static function add(DOMDocument $document, DOMElement $parent, string $name, string $text = ''): DOMElement
    {
        $child = $document->createElementNS(Xml::DSIG, 'ds:' . $name);

        if ($text !== '') {
            $child->appendChild($document->createTextNode($text));
        }

        $parent->appendChild($child);

        return $child;
    }
}
