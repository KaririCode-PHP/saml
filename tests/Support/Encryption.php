<?php

declare(strict_types=1);

namespace KaririCode\Saml\Tests\Support;

use DOMDocument;
use DOMElement;
use KaririCode\Saml\Core\Xml\Xml;
use KaririCode\Saml\Enum\BlockCipher;
use KaririCode\Saml\ValueObject\Certificate;

/**
 * XML Encryption on the identity provider's side, written for the tests
 * with OpenSSL directly: AES-GCM or AES-CBC for the assertion, RSA-OAEP for
 * the key.
 */
final class Encryption
{
    /**
     * Replaces the assertion with saml:EncryptedAssertion.
     *
     * @param array{keyTransport?: string, digest?: string|null, mgf?: string|null, type?: string|null, keyPlacement?: string, plaintext?: string, key?: string, content?: string, wrapped?: string} $options
     */
    public static function replace(DOMElement $assertion, string $cipher, Certificate $recipient, array $options = []): void
    {
        $document = Xml::document($assertion);
        $xml = self::encrypted($options['plaintext'] ?? (string) $document->saveXML($assertion), $cipher, $recipient, $options);
        $fragment = new DOMDocument();
        $fragment->loadXML($xml);
        \assert($fragment->documentElement !== null);
        $parent = $assertion->parentNode;
        \assert($parent !== null);
        $parent->replaceChild($document->importNode($fragment->documentElement, true), $assertion);
    }

    /**
     * @param array{keyTransport?: string, digest?: string|null, mgf?: string|null, type?: string|null, keyPlacement?: string, key?: string, content?: string, wrapped?: string} $options
     */
    public static function encrypted(string $plaintext, string $cipher, Certificate $recipient, array $options = []): string
    {
        $block = BlockCipher::tryFrom($cipher);
        $length = $block?->keyLength() ?? 32;
        $key = $options['key'] ?? random_bytes(max(1, $length));
        $content = $options['content'] ?? self::content($plaintext, $block ?? BlockCipher::Aes256Gcm, $key);
        $wrapped = $options['wrapped'] ?? self::wrap($key, $recipient);
        $transport = $options['keyTransport'] ?? 'http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p';
        $digest = \array_key_exists('digest', $options) ? $options['digest'] : 'http://www.w3.org/2000/09/xmldsig#sha1';
        $mgf = $options['mgf'] ?? null;
        $type = \array_key_exists('type', $options) ? $options['type'] : 'http://www.w3.org/2001/04/xmlenc#Element';

        $encryptedKey = '<xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="' . $transport . '">'
            . ($digest === null ? '' : '<ds:DigestMethod Algorithm="' . $digest . '"/>')
            . ($mgf === null ? '' : '<xenc11:MGF Algorithm="' . $mgf . '"/>')
            . '</xenc:EncryptionMethod><xenc:CipherData><xenc:CipherValue>' . base64_encode($wrapped) . '</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey>';
        $placement = $options['keyPlacement'] ?? 'keyinfo';

        return '<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" xmlns:xenc11="http://www.w3.org/2009/xmlenc11#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
            . '<xenc:EncryptedData' . ($type === null ? '' : ' Type="' . $type . '"') . '>'
            . '<xenc:EncryptionMethod Algorithm="' . $cipher . '"/>'
            . ($placement === 'keyinfo' || $placement === 'both' ? '<ds:KeyInfo>' . $encryptedKey . '</ds:KeyInfo>' : '')
            . '<xenc:CipherData><xenc:CipherValue>' . base64_encode($content) . '</xenc:CipherValue></xenc:CipherData>'
            . '</xenc:EncryptedData>'
            . ($placement === 'sibling' || $placement === 'both' ? $encryptedKey : '')
            . '</saml:EncryptedAssertion>';
    }

    public static function content(string $plaintext, BlockCipher $cipher, string $key): string
    {
        if ($cipher->isGcm()) {
            $iv = random_bytes(12);
            $tag = '';
            $ciphertext = openssl_encrypt($plaintext, $cipher->openssl(), $key, OPENSSL_RAW_DATA, $iv, $tag, '', 16);
            \assert(\is_string($ciphertext) && \is_string($tag));

            return $iv . $ciphertext . $tag;
        }

        $iv = random_bytes(16);
        $ciphertext = openssl_encrypt($plaintext, $cipher->openssl(), $key, OPENSSL_RAW_DATA, $iv);
        \assert(\is_string($ciphertext));

        return $iv . $ciphertext;
    }

    public static function wrap(string $key, Certificate $recipient): string
    {
        $public = openssl_pkey_get_public("-----BEGIN CERTIFICATE-----\n" . chunk_split($recipient->base64, 64, "\n") . "-----END CERTIFICATE-----\n");
        \assert($public !== false);
        openssl_public_encrypt($key, $wrapped, $public, OPENSSL_PKCS1_OAEP_PADDING);
        \assert(\is_string($wrapped));

        return $wrapped;
    }
}
