<?php

declare(strict_types=1);

namespace KaririCode\Saml\Tests\Unit\Core\Xml;

use DOMDocument;
use DOMElement;
use KaririCode\Saml\Core\Xml\AssertionDecrypter;
use KaririCode\Saml\Core\Xml\Xml;
use KaririCode\Saml\Core\Xml\XmlLoader;
use KaririCode\Saml\Enum\BlockCipher;
use KaririCode\Saml\Exception\DecryptionFailedException;
use KaririCode\Saml\Exception\SamlCode;
use KaririCode\Saml\Exception\SignatureRejectedException;
use KaririCode\Saml\Tests\Fixture\Keys;
use KaririCode\Saml\Tests\Support\Encryption;
use KaririCode\Saml\Tests\Support\Rejection;
use KaririCode\Saml\ValueObject\Credential;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(AssertionDecrypter::class)]
final class AssertionDecrypterTest extends TestCase
{
    private const string ASSERTION = '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a1" Version="2.0"><saml:Issuer>https://idp.example/saml</saml:Issuer></saml:Assertion>';
    private const string RSA_OAEP = 'http://www.w3.org/2009/xmlenc11#rsa-oaep';
    private const string MGF1_SHA1 = 'http://www.w3.org/2009/xmlenc11#mgf1sha1';

    /** @return iterable<string, array{BlockCipher}> */
    public static function ciphers(): iterable
    {
        foreach (BlockCipher::cases() as $cipher) {
            yield $cipher->name => [$cipher];
        }
    }

    #[Test]
    #[DataProvider('ciphers')]
    public function everyAllowedCipherDecrypts(BlockCipher $cipher): void
    {
        [$assertion, $used] = self::decrypter()->decrypt(self::encrypted(self::ASSERTION, $cipher->value));

        self::assertSame($cipher, $used);
        self::assertTrue(Xml::is($assertion, Xml::ASSERTION, 'Assertion'));
        self::assertSame('_a1', $assertion->getAttribute('ID'));
        self::assertSame('Plaintext', $assertion->parentNode?->localName, 'the assertion is read in a document of its own');
    }

    #[Test]
    public function theKeyMayFollowTheDataAndUseTheNewerOaepIdentifier(): void
    {
        $sibling = self::encrypted(self::ASSERTION, BlockCipher::Aes128Gcm->value, ['keyPlacement' => 'sibling']);
        $newer = self::encrypted(self::ASSERTION, BlockCipher::Aes128Gcm->value, ['keyTransport' => self::RSA_OAEP, 'mgf' => self::MGF1_SHA1]);
        $defaults = self::encrypted(self::ASSERTION, BlockCipher::Aes128Gcm->value, ['digest' => null, 'type' => null]);

        foreach ([$sibling, $newer, $defaults] as $encrypted) {
            self::assertSame('_a1', self::decrypter()->decrypt($encrypted)[0]->getAttribute('ID'));
        }
    }

    #[Test]
    public function theNextKeyIsTriedWhenOneDoesNotUnwrap(): void
    {
        $decrypter = new AssertionDecrypter([Keys::credential('old'), Keys::credential('sp')], BlockCipher::cases(), new XmlLoader(262144));

        self::assertSame('_a1', $decrypter->decrypt(self::encrypted(self::ASSERTION, BlockCipher::Aes256Gcm->value))[0]->getAttribute('ID'));
    }

    #[Test]
    public function thePlaintextIsReadUnderTheNamespacesInScope(): void
    {
        $plaintext = '<?xml version="1.0" encoding="UTF-8"?> <saml:Assertion ID="_a1" Version="2.0"><saml:Issuer>x</saml:Issuer><saml:AttributeStatement><saml:Attribute Name="n"><saml:AttributeValue xsi:type="xs:string">v</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>  ';
        $encrypted = self::encrypted($plaintext, BlockCipher::Aes256Gcm->value, [], ' xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:q="urn:x?a=1&amp;b=2"');
        [$assertion] = self::decrypter()->decrypt($encrypted);
        $value = $assertion->getElementsByTagNameNS(Xml::ASSERTION, 'AttributeValue')->item(0);

        self::assertInstanceOf(DOMElement::class, $value);
        self::assertSame('xs:string', $value->getAttributeNS('http://www.w3.org/2001/XMLSchema-instance', 'type'));
        self::assertSame('http://www.w3.org/2001/XMLSchema', $value->lookupNamespaceURI('xs'));
        self::assertSame($encrypted->lookupNamespaceURI('q'), $value->lookupNamespaceURI('q'), 'as libxml reads it in the response');
    }

    #[Test]
    public function anXmlDeclarationBeforeTheAssertionIsSkipped(): void
    {
        $declarations = [
            '<?xml version="1.0"?>',
            "\n<?xml version = '1.1'  encoding = 'us-ascii'\tstandalone = 'no' ?>\n",
            '<?xml encoding="UTF-8"?>',
            '<?xml version="1.0" standalone="yes"?>',
        ];

        foreach ($declarations as $declaration) {
            self::assertSame('_a1', self::decrypter()->decrypt(self::encrypted($declaration . self::ASSERTION, BlockCipher::Aes256Gcm->value))[0]->getAttribute('ID'), $declaration);
        }
    }

    /** @return iterable<string, array{SamlCode, string, array<string, mixed>, 3?: list<BlockCipher>}> */
    public static function refusals(): iterable
    {
        yield 'content of a cipher the policy does not allow' => [SamlCode::AlgorithmNotAllowed, BlockCipher::Aes128Cbc->value, [], [BlockCipher::Aes128Gcm]];
        yield 'content of an unknown cipher' => [SamlCode::AlgorithmNotAllowed, 'http://www.w3.org/2001/04/xmlenc#tripledes-cbc', []];
        yield 'encrypted content instead of an element' => [SamlCode::AlgorithmNotAllowed, BlockCipher::Aes128Gcm->value, ['type' => 'http://www.w3.org/2001/04/xmlenc#Content']];
        yield 'a key wrapped with RSA PKCS#1 v1.5' => [SamlCode::AlgorithmNotAllowed, BlockCipher::Aes128Gcm->value, ['keyTransport' => 'http://www.w3.org/2001/04/xmlenc#rsa-1_5']];
        yield 'a key wrapped with OAEP over SHA-256' => [SamlCode::AlgorithmNotAllowed, BlockCipher::Aes128Gcm->value, ['digest' => 'http://www.w3.org/2001/04/xmlenc#sha256']];
        yield 'a key wrapped with MGF1 over SHA-256' => [SamlCode::AlgorithmNotAllowed, BlockCipher::Aes128Gcm->value, ['keyTransport' => self::RSA_OAEP, 'mgf' => 'http://www.w3.org/2009/xmlenc11#mgf1sha256']];
        yield 'no encrypted key' => [SamlCode::UnexpectedElement, BlockCipher::Aes128Gcm->value, ['keyPlacement' => 'none']];
        yield 'two encrypted keys' => [SamlCode::UnexpectedElement, BlockCipher::Aes128Gcm->value, ['keyPlacement' => 'both']];
        yield 'content that is no base64' => [SamlCode::InvalidEncoding, BlockCipher::Aes128Gcm->value, ['content' => '']];
    }

    /**
     * @param array<string, mixed> $options
     * @param list<BlockCipher> $ciphers
     */
    #[Test]
    #[Group('fail-closed')]
    #[DataProvider('refusals')]
    public function theEncryptionIsRefusedBeforeAnyKeyIsUsed(SamlCode $code, string $cipher, array $options, array $ciphers = []): void
    {
        $decrypter = new AssertionDecrypter([Keys::credential('sp')], $ciphers === [] ? BlockCipher::cases() : $ciphers, new XmlLoader(262144));
        $encrypted = self::encrypted(self::ASSERTION, $cipher, $options);

        Rejection::expect($code, static fn(): array => $decrypter->decrypt($encrypted));
    }

    /** @return iterable<string, array{string, array<string, mixed>, 2?: list<Credential>|null}> */
    public static function failures(): iterable
    {
        $gcm = BlockCipher::Aes256Gcm->value;
        $cbc = BlockCipher::Aes128Cbc->value;
        $key = str_repeat("\x2A", 16);

        yield 'a key for another recipient' => [$gcm, ['recipient' => 'attacker']];
        yield 'no decryption key' => [$gcm, [], []];
        yield 'a key of the wrong length' => [$gcm, ['key' => $key]];
        yield 'a changed tag' => [$gcm, ['flip' => -1]];
        yield 'a changed ciphertext' => [$gcm, ['flip' => 20]];
        yield 'content shorter than an IV and a tag' => [$gcm, ['content' => str_repeat("\0", 27)]];
        yield 'content of a cipher block only' => [$cbc, ['key' => $key, 'content' => str_repeat("\0", 16)]];
        yield 'content that is not whole blocks' => [$cbc, ['key' => $key, 'content' => str_repeat("\0", 40)]];
        yield 'a zero padding byte' => [$cbc, ['key' => $key, 'content' => self::cbc($key, str_repeat('a', 15) . "\x00")]];
        yield 'a padding byte over the block size' => [$cbc, ['key' => $key, 'content' => self::cbc($key, str_repeat('a', 15) . "\x11")]];
        yield 'a plaintext that is not XML' => [$gcm, ['plaintext' => 'not xml <']];
        yield 'a plaintext that is not an assertion' => [$gcm, ['plaintext' => '<saml:Issuer>x</saml:Issuer>']];
        yield 'a plaintext of two assertions' => [$gcm, ['plaintext' => self::ASSERTION . self::ASSERTION]];
        yield 'a plaintext with text beside the assertion' => [$gcm, ['plaintext' => 'text' . self::ASSERTION]];
        yield 'an empty plaintext' => [$gcm, ['plaintext' => ' ']];
        yield 'a plaintext with an entity declaration' => [$gcm, ['plaintext' => '<!ENTITY x "y">' . self::ASSERTION]];
        yield 'a plaintext with other bytes in its XML declaration' => [$gcm, ['plaintext' => "<?xml version=\"1.0\" \x01\xFF<&?>" . self::ASSERTION]];
        yield 'a plaintext with words in its XML declaration' => [$gcm, ['plaintext' => '<?xml version="1.0" words?>' . self::ASSERTION]];
        yield 'a plaintext that is not UTF-8' => [$gcm, ['plaintext' => "<saml:Assertion ID=\"\xE9\"/>"]];
    }

    /**
     * @param array<string, mixed> $options
     * @param list<Credential>|null $credentials
     */
    #[Test]
    #[Group('fail-closed')]
    #[DataProvider('failures')]
    public function everyFailureAfterTheAlgorithmCheckLooksTheSame(string $cipher, array $options, ?array $credentials = null): void
    {
        $decrypter = new AssertionDecrypter($credentials ?? [Keys::credential('sp')], BlockCipher::cases(), new XmlLoader(262144));
        $encrypted = self::encrypted(\is_string($options['plaintext'] ?? null) ? $options['plaintext'] : self::ASSERTION, $cipher, $options);

        $exception = Rejection::expect(SamlCode::DecryptionFailed, static fn(): array => $decrypter->decrypt($encrypted), SignatureRejectedException::class);
        self::assertSame(DecryptionFailedException::couldNotDecrypt()->getMessage(), $exception->getMessage());
        self::assertInstanceOf(DecryptionFailedException::class, $exception);
    }

    #[Test]
    #[Group('fail-closed')]
    public function anEncryptedAssertionMustHoldEncryptedData(): void
    {
        $document = new DOMDocument();
        $document->loadXML('<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/>');
        \assert($document->documentElement !== null);

        Rejection::expect(SamlCode::UnexpectedElement, static fn(): array => self::decrypter()->decrypt($document->documentElement));
    }

    #[Test]
    public function cbcPaddingOfOneAndOfAWholeBlockIsRemoved(): void
    {
        foreach ([15 => 1, 0 => 16] as $remainder => $padding) {
            $plaintext = self::ASSERTION . str_repeat(' ', (16 + $remainder - \strlen(self::ASSERTION) % 16) % 16);
            self::assertSame($remainder, \strlen($plaintext) % 16);
            [$assertion] = self::decrypter()->decrypt(self::encrypted($plaintext, BlockCipher::Aes128Cbc->value));

            self::assertSame('_a1', $assertion->getAttribute('ID'), "a padding of {$padding}");
        }
    }

    private static function decrypter(): AssertionDecrypter
    {
        return new AssertionDecrypter([Keys::credential('sp')], BlockCipher::cases(), new XmlLoader(262144));
    }

    /**
     * The saml:EncryptedAssertion inside a samlp:Response.
     *
     * @param array<string, mixed> $options
     */
    private static function encrypted(string $plaintext, string $cipher, array $options = [], string $namespaces = ''): DOMElement
    {
        $recipient = Keys::certificate(\is_string($options['recipient'] ?? null) ? $options['recipient'] : 'sp');
        $settings = array_intersect_key($options, array_flip(['keyTransport', 'digest', 'mgf', 'type', 'keyPlacement', 'key', 'content']));
        /** @var array{keyTransport?: string, digest?: string|null, mgf?: string|null, type?: string|null, keyPlacement?: string, key?: string, content?: string} $settings */
        $xml = Encryption::encrypted($plaintext, $cipher, $recipient, $settings);

        $document = new DOMDocument();
        $document->loadXML('<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"' . $namespaces . '>' . $xml . '</samlp:Response>');
        $encrypted = $document->getElementsByTagNameNS(Xml::ASSERTION, 'EncryptedAssertion')->item(0);
        \assert($encrypted instanceof DOMElement);

        if (\is_int($options['flip'] ?? null)) {
            $value = $encrypted->getElementsByTagNameNS(Xml::XENC, 'CipherValue')->item(1);
            \assert($value !== null);
            $bytes = (string) base64_decode($value->textContent, true);
            $offset = $options['flip'] < 0 ? \strlen($bytes) + $options['flip'] : $options['flip'];
            $bytes[$offset] = \chr(\ord($bytes[$offset]) ^ 1);
            $value->textContent = base64_encode($bytes);
        }

        return $encrypted;
    }

    /** AES-128-CBC with the padding chosen by the test. */
    private static function cbc(string $key, string $block): string
    {
        $iv = str_repeat("\x01", 16);
        $ciphertext = openssl_encrypt($block, 'aes-128-cbc', $key, OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING, $iv);
        \assert(\is_string($ciphertext));

        return $iv . $ciphertext;
    }
}
