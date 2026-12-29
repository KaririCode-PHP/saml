<?php

declare(strict_types=1);

namespace KaririCode\Saml\Tests\Unit\Core\Xml;

use Closure;
use DOMDocument;
use DOMElement;
use KaririCode\Saml\Core\Xml\EcdsaSignature;
use KaririCode\Saml\Core\Xml\SignatureVerifier;
use KaririCode\Saml\Core\Xml\Xml;
use KaririCode\Saml\Core\Xml\XmlSigner;
use KaririCode\Saml\Enum\DigestAlgorithm;
use KaririCode\Saml\Enum\SignatureAlgorithm;
use KaririCode\Saml\Exception\AlgorithmNotAllowedException;
use KaririCode\Saml\Exception\SamlCode;
use KaririCode\Saml\Exception\SignatureRejectedException;
use KaririCode\Saml\Tests\Fixture\Keys;
use KaririCode\Saml\Tests\Support\Dom;
use KaririCode\Saml\Tests\Support\Forge;
use KaririCode\Saml\Tests\Support\Idp;
use KaririCode\Saml\Tests\Support\Rejection;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(SignatureVerifier::class)]
#[CoversClass(XmlSigner::class)]
#[CoversClass(EcdsaSignature::class)]
final class SignatureVerifierTest extends TestCase
{
    private const string ASSERTION = '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xs="http://www.w3.org/2001/XMLSchema"'
        . ' xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" ID="_a1" Version="2.0" IssueInstant="2026-12-17T10:00:00Z">'
        . '<saml:Issuer>https://idp.example/saml</saml:Issuer><saml:Subject><saml:NameID>ana</saml:NameID></saml:Subject>'
        . '<saml:AttributeStatement><saml:Attribute Name="n"><saml:AttributeValue xsi:type="xs:string">v</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>'
        . '</saml:Assertion>';

    #[Test]
    public function anElementWithoutSignatureIsUnsigned(): void
    {
        self::assertFalse(self::verifier()->verify(self::element(), [Idp::certificate()]));

        $nested = self::element();
        Forge::sign(Dom::find($nested, 'Subject'));
        self::assertFalse(self::verifier()->verify($nested, [Idp::certificate()]), 'only a direct child signs the element');
    }

    /** @return iterable<string, array{Closure(): array{SignatureAlgorithm, \KaririCode\Saml\ValueObject\Credential}}> */
    public static function algorithms(): iterable
    {
        yield 'RSA SHA-256' => [static fn(): array => [SignatureAlgorithm::RsaSha256, Idp::credential()]];
        yield 'RSA SHA-512' => [static fn(): array => [SignatureAlgorithm::RsaSha512, Idp::credential()]];
        yield 'ECDSA P-256 SHA-256' => [static fn(): array => [SignatureAlgorithm::EcdsaSha256, Keys::credential('idp-ec', ec: true)]];
        yield 'ECDSA P-521 SHA-512' => [static fn(): array => [SignatureAlgorithm::EcdsaSha512, Keys::credential('idp-ec', ec: true, curve: 'secp521r1')]];
    }

    /** @param Closure(): array{SignatureAlgorithm, \KaririCode\Saml\ValueObject\Credential} $setup */
    #[Test]
    #[DataProvider('algorithms')]
    public function aSignatureOfTheSignerVerifies(Closure $setup): void
    {
        [$algorithm, $credential] = $setup();
        $element = self::element();
        (new XmlSigner())->sign($element, $credential, $algorithm);
        $signature = Xml::all($element, Xml::DSIG, 'Signature')[0];

        self::assertSame($signature, Dom::find($element, 'Issuer')->nextSibling, 'the signature follows the issuer');
        self::assertSame($credential->certificate->base64, Dom::find($signature, 'X509Certificate')->textContent);
        self::assertTrue(self::verifier()->verify($element, [Keys::certificate('other'), $credential->certificate]));
        Rejection::expect(SamlCode::SignatureInvalid, static fn(): bool => self::verifier()->verify($element, [Keys::certificate('other')]));
    }

    #[Test]
    public function theSignerPutsTheSignatureFirstWhenThereIsNoIssuer(): void
    {
        $element = self::element(Dom::remove('Issuer'));
        (new XmlSigner())->sign($element, Idp::credential(), SignatureAlgorithm::RsaSha256);

        self::assertTrue(Xml::is(Xml::firstElement($element) ?? $element, Xml::DSIG, 'Signature'));
        self::assertTrue(self::verifier()->verify($element, [Idp::certificate()]));
    }

    #[Test]
    #[Group('fail-closed')]
    public function theKeyInTheMessageIsIgnored(): void
    {
        $element = self::element();
        Forge::sign($element, ['credential' => Keys::credential('attacker'), 'keyInfo' => Keys::certificate('attacker')]);

        Rejection::expect(SamlCode::SignatureInvalid, static fn(): bool => self::verifier()->verify($element, [Idp::certificate()]), SignatureRejectedException::class);
    }

    #[Test]
    public function inclusiveNamespacesAreHonoured(): void
    {
        $element = self::element();
        Forge::sign($element, ['transformPrefixes' => ['xs'], 'signedInfoPrefixes' => ['ds']]);
        $xml = (string) Xml::document($element)->saveXML();

        self::assertTrue(self::verifier()->verify($element, [Idp::certificate()]));
        $moved = self::load(str_replace('xmlns:xs="http://www.w3.org/2001/XMLSchema"', 'xmlns:xs="urn:example:other"', $xml));
        Rejection::expect(SamlCode::DigestMismatch, static fn(): bool => self::verifier()->verify($moved, [Idp::certificate()]));

        $empty = self::element();
        Forge::sign($empty, ['transformPrefixes' => [], 'signedInfoPrefixes' => []]);
        self::assertTrue(self::verifier()->verify($empty, [Idp::certificate()]));
    }

    #[Test]
    public function signedInfoWithCommentsKeepsItsComments(): void
    {
        $element = self::element();
        $signature = Forge::sign($element, ['canonicalization' => Xml::EXC_C14N_COMMENTS, 'comment' => true]);

        self::assertTrue(self::verifier()->verify($element, [Idp::certificate()]));
        $signedInfo = Xml::one($signature, Xml::DSIG, 'SignedInfo');
        \assert($signedInfo->firstChild !== null);
        $signedInfo->removeChild($signedInfo->firstChild);
        Rejection::expect(SamlCode::SignatureInvalid, static fn(): bool => self::verifier()->verify($element, [Idp::certificate()]));

        $plain = self::element();
        $signature = Forge::sign($plain, ['comment' => true]);
        $signedInfo = Xml::one($signature, Xml::DSIG, 'SignedInfo');
        \assert($signedInfo->firstChild !== null);
        $signedInfo->removeChild($signedInfo->firstChild);
        self::assertTrue(self::verifier()->verify($plain, [Idp::certificate()]), 'without comments, a comment is not signed');
    }

    #[Test]
    public function commentsInTheContentAreNotDigested(): void
    {
        $element = self::element();
        Forge::sign($element, ['transforms' => [Xml::ENVELOPED, Xml::EXC_C14N_COMMENTS]]);
        Dom::find($element, 'NameID')->appendChild(Xml::document($element)->createComment(' added '));

        self::assertTrue(self::verifier()->verify($element, [Idp::certificate()]));
    }

    /**
     * @return iterable<string, array{SamlCode, Closure(DOMElement): mixed}>
     */
    public static function forgeries(): iterable
    {
        yield 'two signatures' => [SamlCode::MalformedSignature, static function (DOMElement $element): void {
            Forge::sign($element);
            Forge::sign($element);
        }];
        yield 'an object in the signature' => [SamlCode::MalformedSignature, static fn(DOMElement $element) => Forge::sign($element, ['signatureXml' => '<ds:Object/>'])];
        yield 'a signature without value' => [SamlCode::MalformedSignature, static fn(DOMElement $element) => Dom::remove('SignatureValue')(Forge::sign($element))];
        yield 'two references' => [SamlCode::MalformedSignature, static fn(DOMElement $element) => Forge::sign($element, ['signedInfoXml' => '<ds:Reference URI="#_a1"/>'])];
        yield 'an element of another namespace in the signed info' => [SamlCode::MalformedSignature, static fn(DOMElement $element) => Forge::sign($element, ['signedInfoXml' => '<other:x/>'])];
        yield 'an inclusive canonicalization' => [SamlCode::AlgorithmNotAllowed, static fn(DOMElement $element) => Forge::sign($element, ['canonicalization' => Forge::INCLUSIVE_C14N])];
        yield 'an RSA SHA-1 signature' => [SamlCode::AlgorithmNotAllowed, static fn(DOMElement $element) => Forge::sign($element, ['signatureMethod' => Forge::RSA_SHA1])];
        yield 'a signature method with parameters' => [SamlCode::AlgorithmNotAllowed, static function (DOMElement $element): void {
            $signature = Forge::sign($element);
            Dom::insert(Dom::find($signature, 'SignatureMethod'), '<ds:HMACOutputLength>80</ds:HMACOutputLength>', null);
        }];
        yield 'a reference to the whole document' => [SamlCode::ReferenceMismatch, static fn(DOMElement $element) => Forge::sign($element, ['uri' => ''])];
        yield 'a reference to another element' => [SamlCode::ReferenceMismatch, static fn(DOMElement $element) => Forge::sign($element, ['uri' => '#_other'])];
        yield 'a reference by XPointer' => [SamlCode::ReferenceMismatch, static fn(DOMElement $element) => Forge::sign($element, ['uri' => "#xpointer(id('_a1'))"])];
        yield 'an ID that is no NCName' => [SamlCode::ReferenceMismatch, static function (DOMElement $element): void {
            $element->setAttribute('ID', "x' or '1'='1");
            Forge::sign($element);
        }];
        yield 'an element without ID' => [SamlCode::ReferenceMismatch, static function (DOMElement $element): void {
            $element->removeAttribute('ID');
            Forge::sign($element, ['uri' => '#']);
        }];
        yield 'the ID twice' => [SamlCode::DuplicateId, self::duplicate('ID')];
        yield 'the ID twice, once as Id' => [SamlCode::DuplicateId, self::duplicate('Id')];
        yield 'the ID twice, once as id' => [SamlCode::DuplicateId, self::duplicate('id')];
        yield 'the ID twice, once as xml:id' => [SamlCode::DuplicateId, static function (DOMElement $element): void {
            Dom::find($element, 'NameID')->setAttributeNS('http://www.w3.org/XML/1998/namespace', 'xml:id', '_a1');
            Forge::sign($element);
        }];
        yield 'the enveloped transform alone' => [SamlCode::AlgorithmNotAllowed, static fn(DOMElement $element) => Forge::sign($element, ['transforms' => [Xml::ENVELOPED]])];
        yield 'no enveloped transform' => [SamlCode::AlgorithmNotAllowed, static fn(DOMElement $element) => Forge::sign($element, ['transforms' => [Xml::EXC_C14N]])];
        yield 'the transforms in another order' => [SamlCode::AlgorithmNotAllowed, static fn(DOMElement $element) => Forge::sign($element, ['transforms' => [Xml::EXC_C14N, Xml::ENVELOPED]])];
        yield 'an XPath transform' => [SamlCode::AlgorithmNotAllowed, static fn(DOMElement $element) => Forge::sign($element, ['transforms' => [Xml::ENVELOPED, Forge::XPATH, Xml::EXC_C14N]])];
        yield 'an inclusive canonicalization transform' => [SamlCode::AlgorithmNotAllowed, static fn(DOMElement $element) => Forge::sign($element, ['transforms' => [Xml::ENVELOPED, Forge::INCLUSIVE_C14N]])];
        yield 'an enveloped transform with content' => [SamlCode::AlgorithmNotAllowed, static function (DOMElement $element): void {
            $signature = Forge::sign($element);
            Dom::insert(Dom::find($signature, 'Transform'), '<ds:XPath>1</ds:XPath>', null);
        }];
        yield 'a canonicalization with other content' => [SamlCode::MalformedSignature, static function (DOMElement $element): void {
            $signature = Forge::sign($element);
            Dom::insert(Dom::find($signature, 'CanonicalizationMethod'), '<other:x/>', null);
        }];
        yield 'no transforms' => [SamlCode::UnexpectedElement, static function (DOMElement $element): void {
            $signature = Forge::sign($element);
            Dom::remove('Transforms')($signature);
        }];
        yield 'a SHA-1 digest' => [SamlCode::AlgorithmNotAllowed, static fn(DOMElement $element) => Forge::sign($element, ['digestMethod' => Forge::SHA1, 'hash' => 'sha1'])];
        yield 'a digest that is no base64' => [SamlCode::MalformedSignature, static fn(DOMElement $element) => Forge::sign($element, ['digestValue' => '!!'])];
        yield 'an empty signature value' => [SamlCode::MalformedSignature, static fn(DOMElement $element) => Forge::sign($element, ['signatureValue' => ''])];
        yield 'a signature value that is no base64' => [SamlCode::MalformedSignature, static fn(DOMElement $element) => Forge::sign($element, ['signatureValue' => 'a*b'])];
        yield 'content changed after signing' => [SamlCode::DigestMismatch, static function (DOMElement $element): void {
            Forge::sign($element);
            Dom::text('NameID', 'admin')($element);
        }];
        yield 'a digest of other content' => [SamlCode::DigestMismatch, static fn(DOMElement $element) => Forge::sign($element, ['digestValue' => base64_encode(hash('sha256', 'other', true))])];
        yield 'a signed info changed after signing' => [SamlCode::SignatureInvalid, static function (DOMElement $element): void {
            $signature = Forge::sign($element);
            Dom::find($signature, 'Reference')->setAttribute('Type', 'urn:example');
        }];
        yield 'a signature of another key' => [SamlCode::SignatureInvalid, static fn(DOMElement $element) => Forge::sign($element, ['credential' => Keys::credential('attacker')])];
        yield 'an ECDSA signature value of the wrong length' => [SamlCode::SignatureInvalid, static fn(DOMElement $element) => Forge::sign($element, ['signatureMethod' => SignatureAlgorithm::EcdsaSha256->value, 'signatureValue' => base64_encode(str_repeat("\1", 63))])];
    }

    /**
     * @param Closure(DOMElement): mixed $forge
     */
    #[Test]
    #[Group('fail-closed')]
    #[DataProvider('forgeries')]
    public function aForgedSignatureIsRefused(SamlCode $code, Closure $forge): void
    {
        $element = self::element();
        $forge($element);

        Rejection::expect($code, static fn(): bool => self::verifier()->verify($element, [Idp::certificate(), Keys::certificate('idp-ec', ec: true)]));
    }

    /**
     * Whoever sends a message chooses what its canonicalization costs, so
     * the content is canonicalized only under a signature that holds.
     */
    #[Test]
    #[Group('fail-closed')]
    public function theContentIsNotDigestedUntilTheSignatureHolds(): void
    {
        $element = self::element();
        Forge::sign($element, ['credential' => Keys::credential('attacker'), 'digestValue' => base64_encode('other')]);

        Rejection::expect(SamlCode::SignatureInvalid, static fn(): bool => self::verifier()->verify($element, [Idp::certificate()]));
    }

    #[Test]
    public function aSignatureVerifiesUpToTheNamespaceLimits(): void
    {
        $prefixes = self::prefixes(16);
        $long = [str_repeat('n', 256)];
        $declaration = ' xmlns:p="u:1"';
        $text = '<!-- a-b <a' . $declaration . '> --><![CDATA[ ]] > <a' . $declaration . '> ]]><?p ? > <a' . $declaration . '> ?>';
        $attribute = '<a title=" xmlns:p=\'u:1\' xmlns:q=" lang="\'"/>';
        $siblings = '<a' . $declaration . '/><a' . $declaration . '>x</a>';

        self::assertTrue(self::verifier()->verify(self::signed('v', ['signedInfoPrefixes' => $prefixes, 'transformPrefixes' => $prefixes]), [Idp::certificate()]));
        self::assertTrue(self::verifier()->verify(self::signed('v', ['signedInfoPrefixes' => $long, 'transformPrefixes' => $long]), [Idp::certificate()]), 'a PrefixList of 256 bytes');
        self::assertTrue(self::verifier()->verify(self::signed(self::nested(61)), [Idp::certificate()]), 'the assertion itself declares three');
        self::assertTrue(self::verifier()->verify(self::signed(str_repeat($text . $attribute . $siblings, 65)), [Idp::certificate()]), 'only the way to one element counts');
    }

    /** @return iterable<string, array{string, array{signedInfoPrefixes?: list<string>, transformPrefixes?: list<string>}, string}> */
    public static function namespacesOverTheLimits(): iterable
    {
        $prefixes = 'an InclusiveNamespaces names more than 16 prefixes.';
        $list = 'PrefixList is longer than 256 bytes.';
        $declarations = 'an element has more than 64 namespace declarations between itself and the root.';

        yield 'prefixes for the signed info' => ['v', ['signedInfoPrefixes' => self::prefixes(17)], $prefixes];
        yield 'prefixes for the content' => ['v', ['transformPrefixes' => self::prefixes(17)], $prefixes];
        yield 'a long list for the signed info' => ['v', ['signedInfoPrefixes' => [str_repeat('n', 257)]], $list];
        yield 'a long list for the content' => ['v', ['transformPrefixes' => [str_repeat('n', 257)]], $list];
        yield 'one prefix declared again by each nested element' => [self::nested(62), [], $declarations];
        yield 'declarations of one element' => ['<a xmlns:' . implode('="u:1" xmlns:', self::prefixes(62)) . '="u:1"/>', [], $declarations];
    }

    /**
     * Whoever sends a message chooses its namespaces, and a canonicalization
     * walks through them before any signature holds.
     *
     * @param array{signedInfoPrefixes?: list<string>, transformPrefixes?: list<string>} $options
     */
    #[Test]
    #[Group('fail-closed')]
    #[DataProvider('namespacesOverTheLimits')]
    public function moreNamespacesThanTheLimitsAreRefused(string $content, array $options, string $reason): void
    {
        $element = self::signed($content, $options);

        self::assertSame('[SAML_4826] The signature is malformed: ' . $reason, Rejection::expect(SamlCode::MalformedSignature, static fn(): bool => self::verifier()->verify($element, [Idp::certificate()]))->getMessage());
    }

    /**
     * ds:SignedInfo is canonicalized before any signature holds, so it has a
     * size limit of its own, however large the message may be.
     */
    #[Test]
    #[Group('fail-closed')]
    public function aSignedInfoAtTheSizeLimitVerifiesAndOneByteMoreIsRefused(): void
    {
        $signedInfo = Dom::find(self::signed('v'), 'SignedInfo');
        $room = 8192 - strlen((string) Xml::document($signedInfo)->saveXML($signedInfo));
        $longer = self::signed('v', ['signedInfoXml' => str_repeat(' ', $room + 1)]);

        self::assertTrue(self::verifier()->verify(self::signed('v', ['signedInfoXml' => str_repeat(' ', $room)]), [Idp::certificate()]));
        self::assertSame('[SAML_4826] The signature is malformed: ds:SignedInfo is longer than 8192 bytes.', Rejection::expect(SamlCode::MalformedSignature, static fn(): bool => self::verifier()->verify($longer, [Idp::certificate()]))->getMessage());
    }

    #[Test]
    #[Group('fail-closed')]
    public function theAlgorithmsAreThoseOfThePolicy(): void
    {
        $element = self::element();
        Forge::sign($element, ['algorithm' => SignatureAlgorithm::RsaSha512, 'digestMethod' => DigestAlgorithm::Sha512->value, 'hash' => 'sha512']);
        $narrow = new SignatureVerifier([SignatureAlgorithm::RsaSha256], [DigestAlgorithm::Sha256, DigestAlgorithm::Sha512]);
        $noSha512 = new SignatureVerifier([SignatureAlgorithm::RsaSha512], [DigestAlgorithm::Sha256]);

        self::assertTrue(self::verifier()->verify($element, [Idp::certificate()]));
        $signature = Rejection::expect(SamlCode::AlgorithmNotAllowed, static fn(): bool => $narrow->verify($element, [Idp::certificate()]), AlgorithmNotAllowedException::class);
        $digest = Rejection::expect(SamlCode::AlgorithmNotAllowed, static fn(): bool => $noSha512->verify($element, [Idp::certificate()]), AlgorithmNotAllowedException::class);

        self::assertSame([SignatureAlgorithm::RsaSha512->value, '[SAML_4823] The signature algorithm of the message is not allowed.'], [$signature->algorithm, $signature->getMessage()]);
        self::assertSame([DigestAlgorithm::Sha512->value, '[SAML_4823] The digest algorithm of the message is not allowed.'], [$digest->algorithm, $digest->getMessage()]);
    }

    #[Test]
    public function theSignatureCoversTheElementWhereverItSits(): void
    {
        $document = new DOMDocument();
        $document->loadXML('<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r">' . substr(self::ASSERTION, 0, -strlen('</saml:Assertion>')) . '</saml:Assertion></samlp:Response>');
        $element = Dom::find($document, 'Assertion');
        (new XmlSigner())->sign($element, Idp::credential(), SignatureAlgorithm::RsaSha256);
        $alone = self::load((string) $document->saveXML($element));

        self::assertTrue(self::verifier()->verify($element, [Idp::certificate()]));
        self::assertTrue(self::verifier()->verify($alone, [Idp::certificate()]), 'exclusive canonicalization ignores the context');
    }

    #[Test]
    public function theSignerDigestsWithoutCommentsAndWritesTheDsPrefix(): void
    {
        $element = self::element();
        Dom::find($element, 'NameID')->appendChild(Xml::document($element)->createComment(' a note '));
        (new XmlSigner())->sign($element, Idp::credential(), SignatureAlgorithm::RsaSha256);

        self::assertTrue(self::verifier()->verify($element, [Idp::certificate()]));
        self::assertSame(['ds:Signature', 'ds:SignedInfo', 'ds:SignatureValue', 'ds:KeyInfo'], [
            Xml::all($element, Xml::DSIG, 'Signature')[0]->nodeName,
            Dom::find($element, 'SignedInfo')->nodeName,
            Dom::find($element, 'SignatureValue')->nodeName,
            Dom::find($element, 'KeyInfo')->nodeName,
        ]);
    }

    #[Test]
    #[Group('fail-closed')]
    public function aValueThatIsNoBase64IsNamed(): void
    {
        $element = self::element();
        Forge::sign($element, ['digestValue' => '!!']);

        self::assertSame('[SAML_4826] The signature is malformed: ds:DigestValue is not base64.', Rejection::expect(SamlCode::MalformedSignature, static fn(): bool => self::verifier()->verify($element, [Idp::certificate()]))->getMessage());
    }

    /** @return list<string> */
    private static function prefixes(int $count): array
    {
        return array_map(static fn(int $index): string => 'n' . $index, range(1, $count));
    }

    private static function nested(int $depth): string
    {
        return str_repeat('<a xmlns:p="u:1">', $depth) . str_repeat('</a>', $depth);
    }

    /** @param array{signedInfoPrefixes?: list<string>, transformPrefixes?: list<string>, signedInfoXml?: string} $options */
    private static function signed(string $content, array $options = []): DOMElement
    {
        $element = self::load(str_replace('>v<', '>' . $content . '<', self::ASSERTION));
        Forge::sign($element, $options);

        return $element;
    }

    /** @return Closure(DOMElement): mixed */
    private static function duplicate(string $attribute): Closure
    {
        return static function (DOMElement $element) use ($attribute): void {
            Dom::find($element, 'NameID')->setAttribute($attribute, '_a1');
            Forge::sign($element);
        };
    }

    private static function verifier(): SignatureVerifier
    {
        return new SignatureVerifier(SignatureAlgorithm::cases(), DigestAlgorithm::cases());
    }

    /** @param Closure(DOMElement): void|null $edit */
    private static function element(?Closure $edit = null): DOMElement
    {
        $element = self::load(self::ASSERTION);

        if ($edit !== null) {
            $edit($element);
        }

        return $element;
    }

    private static function load(string $xml): DOMElement
    {
        $document = new DOMDocument();
        $document->loadXML($xml);
        \assert($document->documentElement !== null);

        return $document->documentElement;
    }
}
