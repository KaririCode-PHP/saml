<?php

declare(strict_types=1);

namespace KaririCode\Saml\Tests\Unit\Core\Binding;

use DOMDocument;
use KaririCode\Saml\Core\Binding\PostBinding;
use KaririCode\Saml\Core\Xml\XmlLoader;
use KaririCode\Saml\Enum\Binding;
use KaririCode\Saml\Exception\SamlCode;
use KaririCode\Saml\Tests\Support\Rejection;
use KaririCode\Saml\ValueObject\OutboundMessage;
use KaririCode\Saml\ValueObject\PendingRequest;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/** SAML bindings §3.5: HTTP-POST. */
#[CoversClass(PostBinding::class)]
#[CoversClass(OutboundMessage::class)]
final class PostBindingTest extends TestCase
{
    private const string MESSAGE = '<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_q1" Version="2.0"/>';

    #[Test]
    public function aMessageIsAFormOfBase64Fields(): void
    {
        $pending = new PendingRequest('_q1', new \DateTimeImmutable('2026-12-17T10:00:00Z'));
        $message = self::binding()->encode(self::document(), 'https://idp.example/sso?a=1&b="2"', '<state>', $pending);

        self::assertSame(Binding::HttpPost, $message->binding);
        self::assertSame(['SAMLRequest' => base64_encode(self::MESSAGE), 'RelayState' => '<state>'], $message->fields);
        self::assertSame($pending, $message->pending);
        self::assertSame(
            '<!DOCTYPE html><html><head><meta charset="utf-8"><title>SAML</title></head><body>'
            . '<form method="post" action="https://idp.example/sso?a=1&amp;b=&quot;2&quot;">'
            . '<input type="hidden" name="SAMLRequest" value="' . base64_encode(self::MESSAGE) . '">'
            . '<input type="hidden" name="RelayState" value="&lt;state&gt;">'
            . '<button type="submit">Continue</button></form><script nonce="n&quot;1">document.forms[0].submit();</script></body></html>',
            $message->html('n"1'),
        );
        self::assertStringContainsString('<script>document.forms[0].submit();</script>', $message->html());
        self::assertSame(['SAMLRequest'], array_keys(self::binding()->encode(self::document(), 'https://idp.example/sso', null, null)->fields));
        $response = new DOMDocument();
        $response->loadXML('<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>');
        self::assertSame(['SAMLResponse'], array_keys(self::binding()->encode($response, 'https://idp.example/slo', null, null)->fields), 'a response travels as SAMLResponse');
    }

    #[Test]
    public function aRedirectIsALinkWhenScriptsAreOff(): void
    {
        $message = new OutboundMessage(Binding::HttpRedirect, 'https://idp.example/sso?SAMLRequest=a&RelayState=<b>');

        self::assertSame('<!DOCTYPE html><html><head><meta charset="utf-8"><title>SAML</title></head><body><p><a href="https://idp.example/sso?SAMLRequest=a&amp;RelayState=&lt;b&gt;">Continue</a></p></body></html>', $message->html('nonce'));
        self::assertNull($message->pending);
        self::assertSame([], $message->fields);
    }

    #[Test]
    public function theRelayStateIsAtMost80Bytes(): void
    {
        self::assertSame(str_repeat('a', 80), self::binding()->encode(self::document(), 'https://idp.example/sso', str_repeat('a', 80), null)->fields['RelayState']);
        Rejection::expect(SamlCode::RelayStateTooLong, static fn(): OutboundMessage => self::binding()->encode(self::document(), 'https://idp.example/sso', str_repeat('a', 81), null));
    }

    #[Test]
    public function theFieldIsStrictBase64WithLineBreaksAllowed(): void
    {
        $wrapped = chunk_split(base64_encode(self::MESSAGE), 76, "\r\n") . " \t";

        self::assertSame('_q1', self::binding()->decode($wrapped)->documentElement?->getAttribute('ID'));
        Rejection::expect(SamlCode::InvalidEncoding, static fn(): DOMDocument => self::binding()->decode('PHN*'));
        Rejection::expect(SamlCode::EmptyMessage, static fn(): DOMDocument => self::binding()->decode(''));
    }

    #[Test]
    #[Group('fail-closed')]
    public function aFieldLargerThanTheLimitIsRefused(): void
    {
        $binding = new PostBinding(new XmlLoader(4096), 4096);
        $limit = intdiv(4096 * 4, 3) + 4096;

        Rejection::expect(SamlCode::MessageTooLarge, static fn(): DOMDocument => $binding->decode(str_repeat('A', $limit + 1)));
        Rejection::expect(SamlCode::MessageTooLarge, static fn(): DOMDocument => $binding->decode(str_repeat('AAAA', intdiv($limit, 4))));
    }

    #[Test]
    #[Group('fail-closed')]
    public function theSizeIsCheckedBeforeTheFieldIsDecoded(): void
    {
        $binding = new PostBinding(new XmlLoader(4096), 4096);
        $limit = intdiv(4096 * 4, 3) + 4096;

        Rejection::expect(SamlCode::MessageTooLarge, static fn(): DOMDocument => $binding->decode(str_repeat('*', $limit + 1)));
        Rejection::expect(SamlCode::InvalidEncoding, static fn(): DOMDocument => $binding->decode(str_repeat('*', $limit)));
    }

    #[Test]
    public function theFormEscapesQuotesAndBrokenUtf8(): void
    {
        $message = new OutboundMessage(Binding::HttpPost, 'https://idp.example/sso', ['RelayState' => "a'b\xE9"]);

        self::assertStringContainsString("name=\"RelayState\" value=\"a&apos;b\u{FFFD}\"", $message->html());
    }

    private static function binding(): PostBinding
    {
        return new PostBinding(new XmlLoader(262144), 262144);
    }

    private static function document(): DOMDocument
    {
        $document = new DOMDocument();
        $document->loadXML(self::MESSAGE);

        return $document;
    }
}
