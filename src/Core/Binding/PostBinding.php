<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core\Binding;

use DOMDocument;
use KaririCode\Saml\Core\Xml\XmlLoader;
use KaririCode\Saml\Enum\Binding;
use KaririCode\Saml\Exception\InvalidEncodingException;
use KaririCode\Saml\Exception\MessageTooLargeException;
use KaririCode\Saml\Exception\RelayStateTooLongException;
use KaririCode\Saml\ValueObject\OutboundMessage;
use KaririCode\Saml\ValueObject\PendingRequest;

// ── Core: PostBinding ────────────────────────────────────────────────
// Encodes and decodes messages of the HTTP-POST binding.
// ─────────────────────────────────────────────────────────────────────

/**
 * A message travels base64-encoded in the form field SAMLRequest or
 * SAMLResponse, with RelayState in its own field; its signature, when it
 * has one, is inside the XML (SAML bindings §3.5). Line breaks inside the
 * base64 are allowed; anything else that is not base64 is refused, and
 * the encoded size is bounded before decoding.
 *
 * Preconditions: the size limit of a message.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $document = $binding->decode($_POST['SAMLResponse']);
 *
 * References: ADR-005; SAML bindings §3.5; RFC 2045 §6.8.
 *
 * @internal
 */
final readonly class PostBinding
{
    public function __construct(
        private XmlLoader $loader,
        private int $maxBytes,
    ) {}

    public function encode(DOMDocument $message, string $destination, ?string $relayState, ?PendingRequest $pending): OutboundMessage
    {
        $fields = [RedirectBinding::parameter($message) => base64_encode((string) $message->saveXML($message->documentElement))];

        if ($relayState !== null) {
            if (strlen($relayState) > 80) {
                throw RelayStateTooLongException::beyond80Bytes();
            }

            $fields['RelayState'] = $relayState;
        }

        return new OutboundMessage(binding: Binding::HttpPost, url: $destination, fields: $fields, pending: $pending);
    }

    public function decode(string $encoded): DOMDocument
    {
        if (strlen($encoded) > intdiv($this->maxBytes * 4, 3) + 4096) {
            throw MessageTooLargeException::beyond($this->maxBytes);
        }

        $xml = base64_decode((string) preg_replace('/[\r\n\t ]+/', '', $encoded), true);

        if ($xml === false) {
            throw InvalidEncodingException::of('SAMLResponse');
        }

        return $this->loader->load($xml);
    }
}
