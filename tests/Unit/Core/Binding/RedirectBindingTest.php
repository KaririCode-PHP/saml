<?php

declare(strict_types=1);

namespace KaririCode\Saml\Tests\Unit\Core\Binding;

use DOMDocument;
use KaririCode\Saml\Core\Binding\RedirectBinding;
use KaririCode\Saml\Core\Quietly;
use KaririCode\Saml\Core\Xml\XmlLoader;
use KaririCode\Saml\Enum\SignatureAlgorithm;
use KaririCode\Saml\Exception\SamlCode;
use KaririCode\Saml\Tests\Fixture\Keys;
use KaririCode\Saml\Tests\Support\Idp;
use KaririCode\Saml\Tests\Support\Rejection;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/** SAML bindings §3.4: HTTP-Redirect with DEFLATE encoding. */
#[CoversClass(RedirectBinding::class)]
#[CoversClass(Quietly::class)]
final class RedirectBindingTest extends TestCase
{
    private const string MESSAGE = '<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r1" Version="2.0"/>';

    #[Test]
    public function aSignedMessageTravelsInTheQuery(): void
    {
        $url = self::binding()->encode(self::document(), 'SAMLResponse', 'https://sp.example/slo?tenant=a', 'state/1 é', Idp::credential(), SignatureAlgorithm::RsaSha512);
        $query = (string) parse_url($url, PHP_URL_QUERY);

        self::assertStringStartsWith('https://sp.example/slo?tenant=a&SAMLResponse=', $url);
        self::assertMatchesRegularExpression('/\Atenant=a&SAMLResponse=[^&]+&RelayState=state%2F1%20%C3%A9&SigAlg=http%3A%2F%2Fwww\.w3\.org%2F2001%2F04%2Fxmldsig-more%23rsa-sha512&Signature=[^&]+\z/', $query);

        [$document, $relayState] = self::binding()->decode($query, 'SAMLResponse', [Keys::certificate('other'), Idp::certificate()]);
        self::assertSame('_r1', $document->documentElement?->getAttribute('ID'));
        self::assertSame('state/1 é', $relayState);
    }

    #[Test]
    public function anUnsignedMessageIsWrittenButNeverRead(): void
    {
        $url = self::binding()->encode(self::document(), 'SAMLRequest', 'https://idp.example/sso', null, null, SignatureAlgorithm::RsaSha256);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);

        self::assertSame(['SAMLRequest'], array_keys($query));
        self::assertIsString($query['SAMLRequest']);
        self::assertSame(self::MESSAGE, gzinflate((string) base64_decode($query['SAMLRequest'], true)));
        Rejection::expect(SamlCode::SignatureMissing, static fn(): array => self::binding()->decode((string) parse_url($url, PHP_URL_QUERY), 'SAMLRequest', [Idp::certificate()]));
    }

    #[Test]
    public function theRedirectBindingSignsWithRsaOnly(): void
    {
        Rejection::expect(SamlCode::InvalidSetting, static fn(): string => self::binding()->encode(self::document(), 'SAMLRequest', 'https://idp.example/sso', null, Keys::credential('ec', ec: true), SignatureAlgorithm::EcdsaSha256));
    }

    #[Test]
    public function theRelayStateIsAtMost80Bytes(): void
    {
        self::assertStringContainsString('RelayState=' . str_repeat('a', 80) . '&', self::binding()->encode(self::document(), 'SAMLRequest', 'https://idp.example/sso', str_repeat('a', 80), Idp::credential(), SignatureAlgorithm::RsaSha256));
        Rejection::expect(SamlCode::RelayStateTooLong, static fn(): string => self::binding()->encode(self::document(), 'SAMLRequest', 'https://idp.example/sso', str_repeat('é', 41), null, SignatureAlgorithm::RsaSha256));

        $query = Idp::redirect(self::MESSAGE, 'SAMLResponse');
        $long = $query . '&RelayState=' . str_repeat('a', 81);
        Rejection::expect(SamlCode::RelayStateTooLong, static fn(): array => self::binding()->decode($long, 'SAMLResponse', [Idp::certificate()]));
    }

    /** @return iterable<string, array{SamlCode, \Closure(string): string}> */
    public static function tampering(): iterable
    {
        yield 'the message missing' => [SamlCode::BindingParameter, static fn(string $query): string => (string) preg_replace('/\ASAMLResponse=[^&]+&/', '', $query)];
        yield 'the message twice' => [SamlCode::BindingParameter, static fn(string $query): string => $query . '&SAMLResponse=x'];
        yield 'the signature twice' => [SamlCode::BindingParameter, static fn(string $query): string => $query . '&Signature=x'];
        yield 'the relay state twice, encoded' => [SamlCode::BindingParameter, static fn(string $query): string => $query . '&Relay%53tate=x&RelayState=y'];
        yield 'no signature' => [SamlCode::SignatureMissing, static fn(string $query): string => (string) preg_replace('/&Signature=[^&]+/', '', $query)];
        yield 'no signature algorithm' => [SamlCode::SignatureMissing, static fn(string $query): string => (string) preg_replace('/&SigAlg=[^&]+/', '', $query)];
        yield 'an ECDSA algorithm' => [SamlCode::AlgorithmNotAllowed, static fn(string $query): string => str_replace(rawurlencode(SignatureAlgorithm::RsaSha256->value), rawurlencode(SignatureAlgorithm::EcdsaSha256->value), $query)];
        yield 'RSA SHA-1' => [SamlCode::AlgorithmNotAllowed, static fn(string $query): string => str_replace(rawurlencode(SignatureAlgorithm::RsaSha256->value), rawurlencode('http://www.w3.org/2000/09/xmldsig#rsa-sha1'), $query)];
        yield 'another algorithm than signed' => [SamlCode::SignatureInvalid, static fn(string $query): string => str_replace(rawurlencode(SignatureAlgorithm::RsaSha256->value), rawurlencode(SignatureAlgorithm::RsaSha512->value), $query)];
        yield 'another relay state' => [SamlCode::SignatureInvalid, static fn(string $query): string => str_replace('RelayState=rs', 'RelayState=evil', $query)];
        yield 'the relay state removed' => [SamlCode::SignatureInvalid, static fn(string $query): string => str_replace('&RelayState=rs', '', $query)];
        yield 'the relay state differently encoded' => [SamlCode::SignatureInvalid, static fn(string $query): string => str_replace('RelayState=rs', 'RelayState=%72s', $query)];
        yield 'a signature that is no base64' => [SamlCode::SignatureInvalid, static fn(string $query): string => (string) preg_replace('/&Signature=[^&]+/', '&Signature=%2A%2A', $query)];
        yield 'a message that is no base64' => [SamlCode::InvalidEncoding, static fn(string $query): string => self::signed('SAMLResponse=%2A%2A&RelayState=rs')];
        yield 'an empty message' => [SamlCode::InvalidEncoding, static fn(string $query): string => self::signed('SAMLResponse=&RelayState=rs')];
        yield 'a message that is not DEFLATE' => [SamlCode::InvalidEncoding, static fn(string $query): string => self::signed('SAMLResponse=' . rawurlencode(base64_encode('plain text')) . '&RelayState=rs')];
        yield 'a truncated DEFLATE stream' => [SamlCode::InvalidEncoding, static fn(string $query): string => self::signed('SAMLResponse=' . rawurlencode(base64_encode(substr((string) gzdeflate(self::MESSAGE), 0, -4))) . '&RelayState=rs')];
        yield 'a DEFLATE bomb' => [SamlCode::InvalidEncoding, static fn(string $query): string => self::signed('SAMLResponse=' . rawurlencode(base64_encode((string) gzdeflate(self::MESSAGE . str_repeat(' ', 300000)))) . '&RelayState=rs')];
        yield 'a message with a document type' => [SamlCode::DocumentTypeDeclaration, static fn(string $query): string => self::signed('SAMLResponse=' . rawurlencode(base64_encode((string) gzdeflate('<!DOCTYPE x>' . self::MESSAGE))) . '&RelayState=rs')];
    }

    /**
     * @param \Closure(string): string $tamper
     */
    #[Test]
    #[DataProvider('tampering')]
    public function aTamperedQueryIsRefused(SamlCode $code, \Closure $tamper): void
    {
        $query = $tamper(Idp::redirect(self::MESSAGE, 'SAMLResponse', 'rs'));

        Rejection::expect($code, static fn(): array => self::binding()->decode($query, 'SAMLResponse', [Idp::certificate()]));
    }

    #[Test]
    public function otherParametersAreIgnoredAndTheSignatureMayComeFirst(): void
    {
        $query = Idp::redirect(self::MESSAGE, 'SAMLResponse', 'rs');
        self::assertSame(1, preg_match('/&(Signature=[^&]+)/', $query, $signature));
        $reordered = 'tenant=a&' . ($signature[1] ?? '') . '&' . (string) preg_replace('/&Signature=[^&]+/', '', $query) . '&utm=b&novalue';

        self::assertSame('rs', self::binding()->decode($reordered, 'SAMLResponse', [Idp::certificate()])[1]);
    }

    #[Test]
    public function aMessageAtTheSizeLimitIsReadAndOneByteMoreIsNot(): void
    {
        $limit = 4096;
        $binding = new RedirectBinding(new XmlLoader($limit), $limit, [SignatureAlgorithm::RsaSha256]);
        $padding = $limit - \strlen(self::MESSAGE);
        $fits = (string) preg_replace('#/>\z#', str_repeat(' ', $padding) . '/>', self::MESSAGE);
        $over = (string) preg_replace('#/>\z#', str_repeat(' ', $padding + 1) . '/>', self::MESSAGE);

        self::assertSame($limit, \strlen($fits));
        self::assertSame('_r1', $binding->decode(self::signed('SAMLResponse=' . rawurlencode(base64_encode((string) gzdeflate($fits)))), 'SAMLResponse', [Idp::certificate()])[0]->documentElement?->getAttribute('ID'));
        Rejection::expect(SamlCode::InvalidEncoding, static fn(): array => $binding->decode(self::signed('SAMLResponse=' . rawurlencode(base64_encode((string) gzdeflate($over)))), 'SAMLResponse', [Idp::certificate()]));
    }

    #[Test]
    public function aLongCompressedMessageIsInflatedInPieces(): void
    {
        $text = '';

        for ($i = 0; $i < 3000; ++$i) {
            $text .= bin2hex(random_bytes(8));
        }

        $xml = '<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r1" Version="2.0">' . $text . '</samlp:LogoutResponse>';
        $query = self::signed('SAMLResponse=' . rawurlencode(base64_encode((string) gzdeflate($xml))));

        self::assertGreaterThan(1024 * 3, \strlen((string) gzdeflate($xml)));
        [$document] = self::binding()->decode($query, 'SAMLResponse', [Idp::certificate()]);
        self::assertSame($xml, $document->saveXML($document->documentElement));
    }

    #[Test]
    public function equalsSignsInAValueAreKept(): void
    {
        $xml = self::MESSAGE;

        while (!str_ends_with(base64_encode((string) gzdeflate($xml)), '=')) {
            $xml = str_replace('/>', ' />', $xml);
        }

        $raw = 'SAMLResponse=' . str_replace('%3D', '=', rawurlencode(base64_encode((string) gzdeflate($xml)))) . '&RelayState=a=b';
        [$document, $relayState] = self::binding()->decode(self::signed($raw), 'SAMLResponse', [Idp::certificate()]);

        self::assertSame('_r1', $document->documentElement?->getAttribute('ID'));
        self::assertSame('a=b', $relayState);
    }

    private static function binding(): RedirectBinding
    {
        return new RedirectBinding(new XmlLoader(262144), 262144, [SignatureAlgorithm::RsaSha256, SignatureAlgorithm::RsaSha512, SignatureAlgorithm::EcdsaSha256]);
    }

    private static function document(): DOMDocument
    {
        $document = new DOMDocument();
        $document->loadXML(self::MESSAGE);

        return $document;
    }

    /** Signs a query the test wrote, as the identity provider would. */
    private static function signed(string $query): string
    {
        $query .= '&SigAlg=' . rawurlencode(SignatureAlgorithm::RsaSha256->value);

        return $query . '&Signature=' . rawurlencode(base64_encode(Idp::credential()->privateKey->sign($query, SignatureAlgorithm::RsaSha256)));
    }
}
