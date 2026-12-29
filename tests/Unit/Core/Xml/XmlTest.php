<?php

declare(strict_types=1);

namespace KaririCode\Saml\Tests\Unit\Core\Xml;

use DOMDocument;
use DOMElement;
use KaririCode\Saml\Core\Instant;
use KaririCode\Saml\Core\Xml\Xml;
use KaririCode\Saml\Core\Xml\XmlLoader;
use KaririCode\Saml\Exception\MalformedXmlException;
use KaririCode\Saml\Exception\SamlCode;
use KaririCode\Saml\Tests\Support\Rejection;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(Xml::class)]
#[CoversClass(XmlLoader::class)]
#[CoversClass(Instant::class)]
final class XmlTest extends TestCase
{
    private const string MESSAGE = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r">'
        . '<saml:Issuer> https://idp.example </saml:Issuer><!-- c --><samlp:Status/><saml:Issuer>second</saml:Issuer><other xmlns="urn:other"/></samlp:Response>';

    #[Test]
    public function aMessageNamesAnElementByItsNamespaceNotByThePrefixTheSenderChose(): void
    {
        $document = new DOMDocument();
        $document->loadXML('<p:Response xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol"><a:Issuer xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion"/><Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion"/><x:Other xmlns:x="urn:example"/><Plain/></p:Response>');
        $root = $document->documentElement;
        self::assertNotNull($root);
        $names = [];

        foreach ($root->childNodes as $child) {
            if ($child instanceof DOMElement) {
                $names[] = Xml::name($child);
            }
        }

        self::assertSame(['saml:Issuer', 'saml:Assertion', 'Other', 'Plain'], $names);
        self::assertSame('samlp:Response', Xml::name($root));
    }

    #[Test]
    public function childrenAreFoundByNamespaceAndName(): void
    {
        $root = self::root(self::MESSAGE);

        self::assertCount(2, Xml::all($root, Xml::ASSERTION, 'Issuer'));
        self::assertSame([], Xml::all($root, Xml::PROTOCOL, 'Issuer'));
        self::assertSame('https://idp.example', Xml::text(Xml::all($root, Xml::ASSERTION, 'Issuer')[0]));
        self::assertNull(Xml::optional($root, Xml::ASSERTION, 'Subject'));
        self::assertSame('Status', Xml::one($root, Xml::PROTOCOL, 'Status')->localName);
        self::assertSame('saml:Issuer', Xml::name(Xml::all($root, Xml::ASSERTION, 'Issuer')[0]));
        self::assertSame('Issuer', Xml::firstElement($root)?->localName, 'comments and text are skipped');
        self::assertNull(Xml::firstElement(Xml::one($root, Xml::PROTOCOL, 'Status')));
        self::assertTrue(Xml::is($root, Xml::PROTOCOL, 'Response'));
        self::assertFalse(Xml::is($root, Xml::ASSERTION, 'Response'));
        self::assertFalse(Xml::is($root, Xml::PROTOCOL, 'Status'));
        self::assertFalse(Xml::is($root->ownerDocument ?? $root, Xml::PROTOCOL, 'Response'));
    }

    #[Test]
    #[Group('fail-closed')]
    public function exactlyOneMeansExactlyOne(): void
    {
        $root = self::root(self::MESSAGE);

        self::assertStringContainsString('"samlp:Response" must contain exactly one "Issuer"', Rejection::expect(SamlCode::UnexpectedElement, static fn(): DOMElement => Xml::one($root, Xml::ASSERTION, 'Issuer'))->getMessage());
        Rejection::expect(SamlCode::UnexpectedElement, static fn(): ?DOMElement => Xml::optional($root, Xml::ASSERTION, 'Issuer'));
        Rejection::expect(SamlCode::UnexpectedElement, static fn(): DOMElement => Xml::one($root, Xml::ASSERTION, 'Subject'));
    }

    #[Test]
    public function aRequiredAttributeIsNotEmpty(): void
    {
        $root = self::root('<x a="1" b=""/>');

        self::assertSame('1', Xml::attribute($root, 'a'));
        Rejection::expect(SamlCode::MissingAttribute, static fn(): string => Xml::attribute($root, 'b'));
        self::assertSame('', Xml::optionalAttribute($root, 'b'));
        self::assertNull(Xml::optionalAttribute($root, 'c'));
        self::assertStringContainsString('"x" must carry the attribute "c"', Rejection::expect(SamlCode::MissingAttribute, static fn(): string => Xml::attribute($root, 'c'))->getMessage());
    }

    #[Test]
    public function textIsTrimmedAndMayNotHoldElements(): void
    {
        self::assertSame('a b', Xml::text(self::root("<x>\n a <!-- c -->b\t</x>")));
        self::assertSame('a&b', Xml::text(self::root('<x><![CDATA[a&b]]></x>')));
        Rejection::expect(SamlCode::UnexpectedElement, static fn(): string => Xml::text(self::root('<x>a<y/></x>')));
    }

    #[Test]
    public function elementsAreAppendedInTheirNamespace(): void
    {
        $root = self::root('<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>');
        Xml::append($root, Xml::ASSERTION, 'saml:NameID', 'a<b');
        Xml::append($root, Xml::PROTOCOL, 'samlp:Extensions');

        self::assertSame('<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">a&lt;b</saml:NameID><samlp:Extensions/></samlp:LogoutRequest>', Xml::document($root)->saveXML($root));
    }

    /** @return iterable<string, array{SamlCode, string, 2?: int}> */
    public static function badMessages(): iterable
    {
        yield 'nothing' => [SamlCode::EmptyMessage, ''];
        yield 'one byte over the limit' => [SamlCode::MessageTooLarge, '<x>' . str_repeat('a', 4090) . '</x>'];
        yield 'text before the root' => [SamlCode::UnexpectedEncoding, 'a<x/>'];
        yield 'a byte order mark' => [SamlCode::UnexpectedEncoding, "\xEF\xBB\xBF<x/>"];
        yield 'a NUL byte' => [SamlCode::UnexpectedEncoding, "<x>\0</x>"];
        yield 'Latin-1 bytes' => [SamlCode::UnexpectedEncoding, "<x>\xE9</x>"];
        yield 'a declared Latin-1 encoding' => [SamlCode::UnexpectedEncoding, '<?xml version="1.0" encoding="ISO-8859-1"?><x/>'];
        yield 'a declared UTF-16 encoding' => [SamlCode::UnexpectedEncoding, "<?xml version='1.0' encoding='UTF-16'?><x/>"];
        yield 'a document type' => [SamlCode::DocumentTypeDeclaration, '<!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>'];
        yield 'a document type in lower case' => [SamlCode::DocumentTypeDeclaration, '<!doctype x><x/>'];
        yield 'an external entity' => [SamlCode::DocumentTypeDeclaration, '<!DOCTYPE x SYSTEM "file:///etc/passwd"><x/>'];
        yield 'an entity declaration in text' => [SamlCode::DocumentTypeDeclaration, '<x><![CDATA[<!ENTITY]]></x>'];
        yield 'an unclosed element' => [SamlCode::MalformedXml, '<x>'];
        yield 'an unbound prefix' => [SamlCode::MalformedXml, '<a:x/>'];
        yield 'two roots' => [SamlCode::MalformedXml, '<x/><y/>'];
        yield 'an undefined entity' => [SamlCode::MalformedXml, '<x>&a;</x>'];
    }

    #[Test]
    #[Group('fail-closed')]
    #[DataProvider('badMessages')]
    public function theLoaderRefusesWhatSamlNeverSends(SamlCode $code, string $xml): void
    {
        Rejection::expect($code, static fn(): DOMDocument => (new XmlLoader(4096))->load($xml));
    }

    #[Test]
    public function theLoaderReadsPlainUtf8(): void
    {
        $loader = new XmlLoader(4096);

        self::assertSame('x', $loader->load(" \r\n\t<x/>")->documentElement?->localName);
        self::assertSame('é', $loader->load('<?xml version="1.0" encoding="utf-8"?><x>é</x>')->documentElement?->textContent);
        self::assertSame('x', $loader->load('<?xml version="1.0"?><x/>')->documentElement?->localName);
        self::assertSame(4096, \strlen('<x>' . str_repeat('a', 4089) . '</x>'));
        self::assertSame(4089, \strlen((string) $loader->load('<x>' . str_repeat('a', 4089) . '</x>')->documentElement?->textContent));
        $before = libxml_use_internal_errors(false);
        Rejection::expect(SamlCode::MalformedXml, static fn(): DOMDocument => $loader->load('<x>'));
        self::assertFalse(libxml_use_internal_errors($before), 'the error mode is restored');
        self::assertSame([], libxml_get_errors());
    }

    /** @return iterable<string, array{string}> */
    public static function badInstants(): iterable
    {
        yield 'a time zone offset' => ['2026-12-17T10:00:00+00:00'];
        yield 'no zone' => ['2026-12-17T10:00:00'];
        yield 'a space' => ['2026-12-17 10:00:00Z'];
        yield 'no seconds' => ['2026-12-17T10:00Z'];
        yield 'an empty fraction' => ['2026-12-17T10:00:00.Z'];
        yield 'ten fractional digits' => ['2026-12-17T10:00:00.1234567890Z'];
        yield 'the 30th of February' => ['2026-02-30T10:00:00Z'];
        yield 'hour 24' => ['2026-12-17T24:00:00Z'];
        yield 'a leap second' => ['2026-12-31T23:59:60Z'];
        yield 'a trailing newline' => ["2026-12-17T10:00:00Z\n"];
    }

    #[Test]
    #[Group('fail-closed')]
    #[DataProvider('badInstants')]
    public function anInstantIsUtcWithTheZ(string $value): void
    {
        self::assertStringContainsString('"NotBefore"', Rejection::expect(SamlCode::InvalidTimestamp, static fn(): mixed => Instant::parse($value, 'NotBefore'))->getMessage());
    }

    #[Test]
    public function anInstantKeepsWholeSeconds(): void
    {
        self::assertSame('2026-12-17T10:00:00Z', Instant::format(Instant::parse('2026-12-17T10:00:00.999999999Z', 'x')));
        self::assertSame('UTC', Instant::parse('2026-12-17T10:00:00Z', 'x')->getTimezone()->getName());
        self::assertSame('000000', Instant::parse('2026-12-17T10:00:00.5Z', 'x')->format('u'));
        self::assertSame('2026-12-17T13:00:00Z', Instant::format(new \DateTimeImmutable('2026-12-17T10:00:00-03:00')));
    }

    #[Test]
    public function theLoaderAcceptsUtf8InAnyCaseAndQuote(): void
    {
        $loader = new XmlLoader(4096);

        foreach (['<?xml version="1.0" encoding="UTF-8"?><x/>', "<?xml version='1.0' encoding='Utf-8'?><x/>"] as $xml) {
            self::assertSame('x', $loader->load($xml)->documentElement?->localName);
        }
    }

    #[Test]
    public function theLoaderNeitherReadsNorLeavesOtherErrors(): void
    {
        $before = libxml_use_internal_errors(true);

        try {
            (new DOMDocument())->loadXML('<unclosed>');
            self::assertNotSame([], libxml_get_errors(), 'an error of someone else is pending');
            self::assertSame('x', (new XmlLoader(4096))->load('<x/>')->documentElement?->localName);

            $refusal = Rejection::expect(SamlCode::MalformedXml, static fn(): DOMDocument => (new XmlLoader(4096))->load('<x>'), MalformedXmlException::class);
            self::assertSame([], libxml_get_errors(), 'the loader clears what it caused');
            self::assertSame('[SAML_4802] The SAML message is not well-formed XML.', $refusal->getMessage(), 'what libxml said is data, not text of the message (E-047)');
            self::assertGreaterThan(0, $refusal->libxmlCode);
            self::assertSame(1, $refusal->libxmlLine);
        } finally {
            libxml_clear_errors();
            libxml_use_internal_errors($before);
        }
    }

    private static function root(string $xml): DOMElement
    {
        $document = new DOMDocument();
        $document->loadXML($xml);
        \assert($document->documentElement !== null);

        return $document->documentElement;
    }
}
