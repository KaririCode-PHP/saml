<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core\Xml;

use DOMDocument;
use KaririCode\Saml\Exception\DocumentTypeDeclarationException;
use KaririCode\Saml\Exception\EmptyMessageException;
use KaririCode\Saml\Exception\MalformedXmlException;
use KaririCode\Saml\Exception\MessageTooLargeException;
use KaririCode\Saml\Exception\UnexpectedEncodingException;

// ── Core: XmlLoader ──────────────────────────────────────────────────
// Parses a SAML message with the most restrictive libxml settings.
// ─────────────────────────────────────────────────────────────────────

/**
 * Reads a message only when it is UTF-8, starts with "<", is within the
 * size limit and carries no document type declaration: no DTD means no
 * entity of any kind, internal or external, and no network access
 * (LIBXML_NONET). The byte checks run before libxml sees the message, so
 * an encoding that hides "<!DOCTYPE" from them (UTF-16, EBCDIC) never
 * reaches the parser.
 *
 * Preconditions: a limit of at least 1 byte.
 *
 * Thread-safety: immutable; libxml's error buffer is restored after each
 * call.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $document = (new XmlLoader(262144))->load($xml);
 *
 * References: ADR-002; ASVS 5.0 V1.5.1; OWASP XML External Entity
 * Prevention Cheat Sheet.
 *
 * @internal
 */
final readonly class XmlLoader
{
    public function __construct(private int $maxBytes) {}

    public function load(string $xml): DOMDocument
    {
        $this->screen($xml);
        $previous = libxml_use_internal_errors(true);
        libxml_clear_errors();

        try {
            $document = new DOMDocument();
            $loaded = $document->loadXML($xml, LIBXML_NONET);
            $error = libxml_get_last_error();
        } finally {
            libxml_clear_errors();
            libxml_use_internal_errors($previous);
        }

        if (!$loaded || $error !== false) {
            throw MalformedXmlException::notWellFormed($error === false ? null : $error->code, $error === false ? null : $error->line);
        }

        // The screen refuses the declaration first; this holds if it ever
        // reaches the parser.
        if ($document->doctype !== null) {
            throw DocumentTypeDeclarationException::declared(); // @codeCoverageIgnore
        }

        return $document;
    }

    private function screen(string $xml): void
    {
        if ($xml === '') {
            throw EmptyMessageException::noContent();
        }

        if (strlen($xml) > $this->maxBytes) {
            throw MessageTooLargeException::beyond($this->maxBytes);
        }

        if (!str_starts_with(ltrim($xml, " \t\r\n"), '<') || str_contains($xml, "\0") || preg_match('//u', $xml) !== 1) {
            throw UnexpectedEncodingException::notUtf8Markup();
        }

        if (preg_match('/\A\s*<\?xml[^>]*\bencoding\s*=\s*["\'](?!utf-8["\'])/i', $xml) === 1) {
            throw UnexpectedEncodingException::otherEncodingDeclared();
        }

        if (stripos($xml, '<!DOCTYPE') !== false || stripos($xml, '<!ENTITY') !== false) {
            throw DocumentTypeDeclarationException::declared();
        }
    }
}
