<?php

declare(strict_types=1);

namespace KaririCode\Saml\Tests\Support;

use DOMElement;
use KaririCode\Saml\Core\Xml\Xml;
use KaririCode\Saml\Enum\SignatureAlgorithm;
use KaririCode\Saml\ValueObject\Certificate;
use KaririCode\Saml\ValueObject\Credential;

/**
 * Writes an enveloped signature with every part under the test's control,
 * including the parts a verifier must refuse.
 */
final class Forge
{
    public const string INCLUSIVE_C14N = 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315';
    public const string XPATH = 'http://www.w3.org/TR/1999/REC-xpath-19991116';
    public const string RSA_SHA1 = 'http://www.w3.org/2000/09/xmldsig#rsa-sha1';
    public const string SHA1 = 'http://www.w3.org/2000/09/xmldsig#sha1';
    public const string SHA256 = 'http://www.w3.org/2001/04/xmlenc#sha256';

    /**
     * @param array{
     *     canonicalization?: string,
     *     signedInfoPrefixes?: list<string>,
     *     signatureMethod?: string,
     *     transforms?: list<string>,
     *     transformPrefixes?: list<string>,
     *     digestMethod?: string,
     *     hash?: string,
     *     uri?: string,
     *     credential?: Credential,
     *     algorithm?: SignatureAlgorithm,
     *     signedInfoXml?: string,
     *     referenceXml?: string,
     *     signatureXml?: string,
     *     keyInfo?: Certificate,
     *     comment?: bool,
     *     digestValue?: string,
     *     signatureValue?: string,
     * } $options
     */
    public static function sign(DOMElement $element, array $options = []): DOMElement
    {
        $document = Xml::document($element);
        $canonicalization = $options['canonicalization'] ?? Xml::EXC_C14N;
        $transforms = $options['transforms'] ?? [Xml::ENVELOPED, Xml::EXC_C14N];
        $credential = $options['credential'] ?? Idp::credential();
        $algorithm = $options['algorithm'] ?? SignatureAlgorithm::RsaSha256;
        $digest = $options['digestValue'] ?? base64_encode(hash($options['hash'] ?? 'sha256', (string) $element->C14N(exclusive: true, withComments: false, nsPrefixes: $options['transformPrefixes'] ?? null), true));

        $xml = '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#"><ds:SignedInfo>'
            . (($options['comment'] ?? false) ? '<!-- signed info -->' : '')
            . '<ds:CanonicalizationMethod Algorithm="' . $canonicalization . '">' . self::inclusive($options['signedInfoPrefixes'] ?? null) . '</ds:CanonicalizationMethod>'
            . '<ds:SignatureMethod Algorithm="' . ($options['signatureMethod'] ?? $algorithm->value) . '"/>'
            . '<ds:Reference URI="' . ($options['uri'] ?? '#' . $element->getAttribute('ID')) . '"><ds:Transforms>';

        foreach ($transforms as $index => $transform) {
            $last = $index === array_key_last($transforms);
            $xml .= '<ds:Transform Algorithm="' . $transform . '">' . ($last ? self::inclusive($options['transformPrefixes'] ?? null) : '') . '</ds:Transform>';
        }

        $xml .= '</ds:Transforms><ds:DigestMethod Algorithm="' . ($options['digestMethod'] ?? self::SHA256) . '"/>'
            . '<ds:DigestValue>' . $digest . '</ds:DigestValue>' . ($options['referenceXml'] ?? '') . '</ds:Reference>'
            . ($options['signedInfoXml'] ?? '') . '</ds:SignedInfo><ds:SignatureValue/>'
            . (isset($options['keyInfo']) ? '<ds:KeyInfo><ds:X509Data><ds:X509Certificate>' . $options['keyInfo']->base64 . '</ds:X509Certificate></ds:X509Data></ds:KeyInfo>' : '')
            . ($options['signatureXml'] ?? '') . '</ds:Signature>';

        $issuer = Xml::optional($element, Xml::ASSERTION, 'Issuer');
        Dom::insert($element, $xml, $issuer === null ? $element->firstChild : $issuer->nextSibling);
        $signature = Xml::all($element, Xml::DSIG, 'Signature')[0];
        $signedInfo = Xml::one($signature, Xml::DSIG, 'SignedInfo');
        $canonical = (string) $signedInfo->C14N(exclusive: true, withComments: $canonicalization === Xml::EXC_C14N_COMMENTS, nsPrefixes: $options['signedInfoPrefixes'] ?? null);
        $value = $options['signatureValue'] ?? base64_encode($credential->privateKey->sign($canonical, $algorithm));
        Xml::one($signature, Xml::DSIG, 'SignatureValue')->appendChild($document->createTextNode($value));

        return $signature;
    }

    /**
     * @param list<string>|null $prefixes
     */
    private static function inclusive(?array $prefixes): string
    {
        return $prefixes === null ? '' : '<ec:InclusiveNamespaces PrefixList="' . implode(' ', $prefixes) . '"/>';
    }
}
