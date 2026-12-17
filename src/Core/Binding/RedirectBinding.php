<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core\Binding;

use DOMDocument;
use KaririCode\Saml\Core\Quietly;
use KaririCode\Saml\Core\Xml\XmlLoader;
use KaririCode\Saml\Enum\SignatureAlgorithm;
use KaririCode\Saml\Exception\MessageRejectedException;
use KaririCode\Saml\Exception\SamlConfigurationException;
use KaririCode\Saml\Exception\SignatureRejectedException;
use KaririCode\Saml\ValueObject\Certificate;
use KaririCode\Saml\ValueObject\Credential;

// ── Core: RedirectBinding ────────────────────────────────────────────
// Encodes and decodes messages of the HTTP-Redirect binding.
// ─────────────────────────────────────────────────────────────────────

/**
 * A message travels DEFLATE-compressed (RFC 1951), base64-encoded and
 * URL-encoded in SAMLRequest or SAMLResponse, with RelayState, SigAlg and
 * Signature; the signature covers "SAMLRequest=…&RelayState=…&SigAlg=…"
 * built from the values exactly as they arrived, never re-encoded (SAML
 * bindings §3.4.4.1). A parameter given twice is refused, the inflated
 * message is bounded like any other, and only RSA signatures are read or
 * written, since implementations disagree on how ECDSA is encoded in a
 * query string (ADR-005).
 *
 * Preconditions: the size limit of a message; the allowed algorithms; the
 * service provider's signing credential and algorithm to sign.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $url = $binding->encode($logoutRequest, $idpLogoutUrl, relayState: null, sign: true);
 *     [$document, $relayState] = $binding->decode($rawQuery, 'SAMLResponse', $certificates);
 *
 * References: ADR-005; SAML bindings §3.4; RFC 1951; RFC 3986 §2.1.
 *
 * @internal
 */
final readonly class RedirectBinding
{
    /**
     * @param list<SignatureAlgorithm> $algorithms the algorithms a received message may be signed with
     */
    public function __construct(
        private XmlLoader $loader,
        private int $maxBytes,
        private array $algorithms,
        private ?Credential $signer = null,
        private SignatureAlgorithm $signatureAlgorithm = SignatureAlgorithm::RsaSha256,
    ) {}

    /** The URL that carries the message to $destination, signed with the signer when $sign. */
    public function encode(DOMDocument $message, string $destination, ?string $relayState, bool $sign): string
    {
        $query = self::parameter($message) . '=' . rawurlencode(base64_encode((string) gzdeflate((string) $message->saveXML($message->documentElement))));

        if ($relayState !== null) {
            $query .= '&RelayState=' . rawurlencode(self::relayState($relayState));
        }

        if ($sign) {
            $signer = $this->signer ?? throw SamlConfigurationException::invalidSetting('signingCredential', 'is required to sign requests and logout messages');

            if ($this->signatureAlgorithm->isEcdsa()) {
                throw SamlConfigurationException::invalidSetting('requestSignatureAlgorithm', 'must be RSA for the HTTP-Redirect binding');
            }

            $query .= '&SigAlg=' . rawurlencode($this->signatureAlgorithm->value);
            $query .= '&Signature=' . rawurlencode(base64_encode($signer->privateKey->sign($query, $this->signatureAlgorithm)));
        }

        return $destination . (str_contains($destination, '?') ? '&' : '?') . $query;
    }

    /** SAMLResponse for a response, SAMLRequest for a request (SAML bindings §3.4.4). */
    public static function parameter(DOMDocument $message): string
    {
        return str_ends_with((string) $message->documentElement?->localName, 'Response') ? 'SAMLResponse' : 'SAMLRequest';
    }

    /**
     * Decodes and, when signed, verifies the message; a missing signature
     * is refused. Returns the document and the RelayState.
     *
     * @param list<Certificate> $certificates
     * @return array{DOMDocument, ?string}
     */
    public function decode(string $rawQuery, string $parameter, array $certificates): array
    {
        $raw = self::parameters($rawQuery, $parameter);
        $message = $raw[$parameter] ?? throw MessageRejectedException::bindingParameter($parameter, 'is missing');
        $relayState = isset($raw['RelayState']) ? self::relayState(rawurldecode($raw['RelayState'])) : null;
        $this->verify(raw: $raw, parameter: $parameter, certificates: $certificates);

        $compressed = base64_decode(rawurldecode($message), true);
        $xml = $compressed === false || $compressed === '' ? null : $this->inflate($compressed);

        return [$this->loader->load($xml ?? throw MessageRejectedException::invalidEncoding($parameter)), $relayState];
    }

    /** Raw DEFLATE, inflated in steps so a small message cannot unpack into a large one. */
    private function inflate(string $compressed): ?string
    {
        return Quietly::run(function () use ($compressed): ?string {
            $context = inflate_init(ZLIB_ENCODING_RAW);
            $xml = '';

            foreach (str_split($compressed, 1024) as $chunk) {
                $part = $context === false ? false : inflate_add($context, $chunk, ZLIB_SYNC_FLUSH);

                if ($part === false || strlen($xml) + strlen($part) > $this->maxBytes) {
                    return null;
                }

                $xml .= $part;
            }

            return $context !== false && inflate_get_status($context) === ZLIB_STREAM_END ? $xml : null;
        });
    }

    /**
     * @param array<string, string> $raw
     * @param list<Certificate> $certificates
     */
    private function verify(array $raw, string $parameter, array $certificates): void
    {
        if (!isset($raw['SigAlg'], $raw['Signature'])) {
            throw SignatureRejectedException::missing($parameter);
        }

        $algorithm = SignatureAlgorithm::tryFrom(rawurldecode($raw['SigAlg']));

        if ($algorithm === null || $algorithm->isEcdsa() || !in_array(needle: $algorithm, haystack: $this->algorithms, strict: true)) {
            throw SignatureRejectedException::algorithmNotAllowed('signature algorithm', rawurldecode($raw['SigAlg']));
        }

        $signed = $parameter . '=' . $raw[$parameter]
            . (isset($raw['RelayState']) ? '&RelayState=' . $raw['RelayState'] : '')
            . '&SigAlg=' . $raw['SigAlg'];
        $signature = base64_decode(rawurldecode($raw['Signature']), true);

        foreach ($certificates as $certificate) {
            if (is_string($signature) && $certificate->verifies(data: $signed, signature: $signature, algorithm: $algorithm)) {
                return;
            }
        }

        throw SignatureRejectedException::invalid();
    }

    /**
     * The binding's parameters as they arrived, still URL-encoded.
     *
     * @return array<string, string>
     */
    private static function parameters(string $rawQuery, string $parameter): array
    {
        $raw = [];

        foreach (explode('&', $rawQuery) as $pair) {
            [$name, $value] = array_pad(explode('=', $pair, 2), 2, '');
            $name = rawurldecode($name);

            if (!in_array(needle: $name, haystack: [$parameter, 'RelayState', 'SigAlg', 'Signature'], strict: true)) {
                continue;
            }

            if (isset($raw[$name])) {
                throw MessageRejectedException::bindingParameter($name, 'is given more than once');
            }

            $raw[$name] = $value;
        }

        return $raw;
    }

    private static function relayState(string $relayState): string
    {
        if (strlen($relayState) > 80) {
            throw MessageRejectedException::relayStateTooLong();
        }

        return $relayState;
    }
}
