<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core\Xml;

use DOMElement;
use DOMXPath;
use KaririCode\Saml\Enum\BlockCipher;
use KaririCode\Saml\Enum\KeyTransport;
use KaririCode\Saml\Exception\AlgorithmNotAllowedException;
use KaririCode\Saml\Exception\DecryptionFailedException;
use KaririCode\Saml\Exception\InvalidEncodingException;
use KaririCode\Saml\Exception\MessageRejectedException;
use KaririCode\Saml\Exception\UnexpectedElementException;
use KaririCode\Saml\ValueObject\Credential;

// ── Core: AssertionDecrypter ─────────────────────────────────────────
// Decrypts saml:EncryptedAssertion for the service provider.
// ─────────────────────────────────────────────────────────────────────

/**
 * Unwraps the content key with RSA-OAEP and one of the service provider's
 * keys, then decrypts the assertion with AES-GCM, or with AES-CBC when the
 * policy allows it. The cipher is checked against the allowlist before any
 * key is used. Every failure after that check — a key that does not
 * unwrap, a key of the wrong length, a tag or a padding that does not
 * hold, a plaintext that is not one saml:Assertion — throws the same
 * exception with the same message, so the service provider cannot be used
 * as a decryption oracle (ADR-003). The plaintext is parsed under the
 * namespaces in scope at the encrypted element, as XML Encryption §4.4
 * asks for an Element type, and with the same limits as any message; of
 * what stands around the assertion only a well-formed XML declaration, white
 * space and nodes without content are skipped (ADR-008).
 *
 * Preconditions: the service provider's decryption credentials; the
 * allowed ciphers.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     [$assertion, $cipher] = $decrypter->decrypt($encryptedAssertion);
 *
 * References: ADR-003; ADR-008; SAML core §2.3.4, §6; XML Encryption 1.1 §4.4,
 * §5.2.1, §5.2.3, §5.2.4, §5.5.2; Jager and Somorovsky, "How to Break XML
 * Encryption", CCS 2011.
 *
 * @internal
 */
final readonly class AssertionDecrypter
{
    private const string ELEMENT_TYPE = 'http://www.w3.org/2001/04/xmlenc#Element';
    private const string SHA1 = 'http://www.w3.org/2000/09/xmldsig#sha1';
    private const string MGF1_SHA1 = 'http://www.w3.org/2009/xmlenc11#mgf1sha1';

    /** A well-formed XML declaration; a malformed one is not skipped, so the assertion is refused (ADR-008). */
    private const string DECLARATION = '/\A\s*<\?xml(?:\s+version\s*=\s*(["\'])1\.[0-9]\1)?(?:\s+encoding\s*=\s*(["\'])[A-Za-z][A-Za-z0-9._-]{0,39}\2)?(?:\s+standalone\s*=\s*(["\'])(?:yes|no)\3)?\s*\?>/';

    /**
     * @param list<Credential> $credentials
     * @param list<BlockCipher> $ciphers
     */
    public function __construct(
        private array $credentials,
        private array $ciphers,
        private XmlLoader $loader,
    ) {}

    /**
     * @return array{DOMElement, BlockCipher} the decrypted assertion, in a document of its own, and the cipher
     */
    public function decrypt(DOMElement $encrypted): array
    {
        $data = Xml::one(parent: $encrypted, namespace: Xml::XENC, name: 'EncryptedData');
        $type = Xml::optionalAttribute($data, 'Type');

        if ($type !== null && $type !== self::ELEMENT_TYPE) {
            throw AlgorithmNotAllowedException::encryptedDataType($type);
        }

        $cipher = $this->cipher($data);
        $encryptedKey = $this->encryptedKey($encrypted, $data);
        $wrapped = self::cipherValue($encryptedKey);
        $content = self::cipherValue($data);

        foreach ($this->credentials as $credential) {
            $key = $credential->privateKey->unwrap($wrapped);

            if ($key !== null && strlen($key) === $cipher->keyLength()) {
                return [$this->assertion($encrypted, self::open(cipher: $cipher, key: $key, content: $content)), $cipher];
            }
        }

        throw DecryptionFailedException::couldNotDecrypt();
    }

    private function cipher(DOMElement $data): BlockCipher
    {
        $method = Xml::one(parent: $data, namespace: Xml::XENC, name: 'EncryptionMethod');
        $cipher = BlockCipher::tryFrom($method->getAttribute('Algorithm'));

        if ($cipher === null || !in_array(needle: $cipher, haystack: $this->ciphers, strict: true)) {
            throw AlgorithmNotAllowedException::encryptionAlgorithm($method->getAttribute('Algorithm'));
        }

        return $cipher;
    }

    /** xenc:EncryptedKey, inside ds:KeyInfo or next to xenc:EncryptedData. */
    private function encryptedKey(DOMElement $encrypted, DOMElement $data): DOMElement
    {
        $keyInfo = Xml::optional(parent: $data, namespace: Xml::DSIG, name: 'KeyInfo');
        $keys = [
            ...($keyInfo === null ? [] : Xml::all(parent: $keyInfo, namespace: Xml::XENC, name: 'EncryptedKey')),
            ...Xml::all(parent: $encrypted, namespace: Xml::XENC, name: 'EncryptedKey'),
        ];

        if (count($keys) !== 1) {
            throw UnexpectedElementException::notExactlyOne('xenc:EncryptedKey', 'saml:EncryptedAssertion');
        }

        $method = Xml::one(parent: $keys[0], namespace: Xml::XENC, name: 'EncryptionMethod');
        $transport = KeyTransport::tryFrom($method->getAttribute('Algorithm'));
        $digest = Xml::optional(parent: $method, namespace: Xml::DSIG, name: 'DigestMethod');
        $mgf = Xml::optional(parent: $method, namespace: Xml::XENC11, name: 'MGF');

        if (
            $transport === null
            || ($digest !== null && $digest->getAttribute('Algorithm') !== self::SHA1)
            || ($mgf !== null && $mgf->getAttribute('Algorithm') !== self::MGF1_SHA1)
        ) {
            throw AlgorithmNotAllowedException::keyTransport($method->getAttribute('Algorithm'));
        }

        return $keys[0];
    }

    private static function open(BlockCipher $cipher, string $key, string $content): ?string
    {
        if ($cipher->isGcm()) {
            $length = strlen($content) - 28;
            $plaintext = $length < 0 ? false : openssl_decrypt(substr($content, 12, $length), $cipher->openssl(), $key, OPENSSL_RAW_DATA, substr($content, 0, 12), substr($content, -16));

            return is_string($plaintext) ? $plaintext : null;
        }

        $length = strlen($content) - 16;

        if ($length < 16 || $length % 16 !== 0) {
            return null;
        }

        $plaintext = openssl_decrypt(substr($content, 16), $cipher->openssl(), $key, OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING, substr($content, 0, 16));
        $pad = is_string($plaintext) ? ord($plaintext[-1]) : 0;

        return is_string($plaintext) && $pad >= 1 && $pad <= 16 ? substr($plaintext, 0, -$pad) : null;
    }

    private function assertion(DOMElement $encrypted, ?string $plaintext): DOMElement
    {
        $plaintext = $plaintext === null ? '' : (string) preg_replace(self::DECLARATION, '', $plaintext);

        try {
            $root = $this->loader->load('<saml:Plaintext' . self::namespaces($encrypted) . '>' . $plaintext . '</saml:Plaintext>')->documentElement;
        } catch (MessageRejectedException) {
            throw DecryptionFailedException::couldNotDecrypt();
        }

        $assertion = null;

        foreach ($root === null ? [] : $root->childNodes as $node) {
            if (!$node instanceof DOMElement && trim((string) $node->nodeValue) === '') {
                continue;
            }

            if ($assertion !== null || !Xml::is(node: $node, namespace: Xml::ASSERTION, name: 'Assertion')) {
                throw DecryptionFailedException::couldNotDecrypt();
            }

            $assertion = $node;
        }

        return $assertion instanceof DOMElement ? $assertion : throw DecryptionFailedException::couldNotDecrypt();
    }

    /** The namespace declarations in scope at the encrypted element, saml included. */
    private static function namespaces(DOMElement $element): string
    {
        $declarations = ['saml' => ' xmlns:saml="' . Xml::ASSERTION . '"'];
        $nodes = (new DOMXPath(Xml::document($element)))->query('namespace::*', $element);

        foreach ($nodes === false ? [] : $nodes as $node) {
            $attribute = $node->nodeName;

            if ($attribute !== 'xmlns:xml' && $attribute !== 'xmlns:saml') {
                $declarations[$attribute] = ' ' . $attribute . '="' . htmlspecialchars((string) $node->nodeValue, ENT_XML1 | ENT_QUOTES) . '"';
            }
        }

        return implode('', $declarations);
    }

    private static function cipherValue(DOMElement $element): string
    {
        $value = Xml::one(parent: Xml::one(parent: $element, namespace: Xml::XENC, name: 'CipherData'), namespace: Xml::XENC, name: 'CipherValue');
        $decoded = base64_decode((string) preg_replace('/\s+/', '', $value->textContent), true);

        if ($decoded === false || $decoded === '') {
            throw InvalidEncodingException::of('xenc:CipherValue');
        }

        return $decoded;
    }
}
