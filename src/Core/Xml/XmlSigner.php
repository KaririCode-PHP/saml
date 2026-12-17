<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core\Xml;

use DOMDocument;
use DOMElement;
use KaririCode\Saml\Enum\DigestAlgorithm;
use KaririCode\Saml\Enum\SignatureAlgorithm;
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
        $document = Xml::document($element);
        $digest = base64_encode(hash('sha256', (string) $element->C14N(exclusive: true, withComments: false), true));

        $signature = $document->createElementNS(Xml::DSIG, 'ds:Signature');
        $signedInfo = self::add(document: $document, parent: $signature, name: 'SignedInfo');
        self::add(document: $document, parent: $signedInfo, name: 'CanonicalizationMethod')->setAttribute('Algorithm', Xml::EXC_C14N);
        self::add(document: $document, parent: $signedInfo, name: 'SignatureMethod')->setAttribute('Algorithm', $algorithm->value);
        $reference = self::add(document: $document, parent: $signedInfo, name: 'Reference');
        $reference->setAttribute('URI', '#' . $element->getAttribute('ID'));
        $transforms = self::add(document: $document, parent: $reference, name: 'Transforms');
        self::add(document: $document, parent: $transforms, name: 'Transform')->setAttribute('Algorithm', Xml::ENVELOPED);
        self::add(document: $document, parent: $transforms, name: 'Transform')->setAttribute('Algorithm', Xml::EXC_C14N);
        self::add(document: $document, parent: $reference, name: 'DigestMethod')->setAttribute('Algorithm', DigestAlgorithm::Sha256->value);
        self::add(document: $document, parent: $reference, name: 'DigestValue', text: $digest);

        $issuer = Xml::optional(parent: $element, namespace: Xml::ASSERTION, name: 'Issuer');
        $element->insertBefore($signature, $issuer === null ? $element->firstChild : $issuer->nextSibling);

        $value = $credential->privateKey->sign((string) $signedInfo->C14N(exclusive: true, withComments: false), $algorithm);
        self::add(document: $document, parent: $signature, name: 'SignatureValue', text: base64_encode($value));
        $data = self::add(document: $document, parent: self::add(document: $document, parent: $signature, name: 'KeyInfo'), name: 'X509Data');
        self::add(document: $document, parent: $data, name: 'X509Certificate', text: $credential->certificate->base64);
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
