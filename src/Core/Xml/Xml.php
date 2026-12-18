<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core\Xml;

use DOMDocument;
use DOMElement;
use DOMNode;
use KaririCode\Saml\Exception\MissingAttributeException;
use KaririCode\Saml\Exception\UnexpectedElementException;

// ── Core: Xml ────────────────────────────────────────────────────────
// The namespaces of SAML and strict accessors for its elements.
// ─────────────────────────────────────────────────────────────────────

/**
 * Reads elements by namespace and local name among the children of one
 * element, never by a search across the document: what the package reads
 * is always a fixed path from an element it already trusts (ADR-002). A
 * child the schema allows once is rejected when it appears twice, and the
 * text of an element is its whole text content, so a comment inside a
 * NameID cannot cut its value short.
 *
 * Preconditions: none.
 *
 * Thread-safety: stateless.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $issuer = Xml::text(Xml::one($response, Xml::ASSERTION, 'Issuer'));
 *
 * References: ADR-002; SAML core §2, §3; Duo Labs, DUO-PSA-2017-003.
 *
 * @internal
 */
final readonly class Xml
{
    public const string PROTOCOL = 'urn:oasis:names:tc:SAML:2.0:protocol';
    public const string ASSERTION = 'urn:oasis:names:tc:SAML:2.0:assertion';
    public const string METADATA = 'urn:oasis:names:tc:SAML:2.0:metadata';
    public const string DSIG = 'http://www.w3.org/2000/09/xmldsig#';
    public const string XENC = 'http://www.w3.org/2001/04/xmlenc#';
    public const string XENC11 = 'http://www.w3.org/2009/xmlenc11#';
    public const string EXC_C14N = 'http://www.w3.org/2001/10/xml-exc-c14n#';
    public const string EXC_C14N_COMMENTS = 'http://www.w3.org/2001/10/xml-exc-c14n#WithComments';
    public const string ENVELOPED = 'http://www.w3.org/2000/09/xmldsig#enveloped-signature';
    public const string SUCCESS = 'urn:oasis:names:tc:SAML:2.0:status:Success';
    public const string BEARER = 'urn:oasis:names:tc:SAML:2.0:cm:bearer';
    public const string ENTITY_FORMAT = 'urn:oasis:names:tc:SAML:2.0:nameid-format:entity';

    /** The prefixes SAML and XML Signature documents use for their namespaces. */
    private const array PREFIXES = [
        self::PROTOCOL => 'samlp',
        self::ASSERTION => 'saml',
        self::METADATA => 'md',
        self::DSIG => 'ds',
        self::XENC => 'xenc',
        self::XENC11 => 'xenc11',
    ];

    /** @return list<DOMElement> the element children of $parent in $namespace named $name */
    public static function all(DOMElement $parent, string $namespace, string $name): array
    {
        $found = [];

        foreach ($parent->childNodes as $child) {
            if ($child instanceof DOMElement && $child->namespaceURI === $namespace && $child->localName === $name) {
                $found[] = $child;
            }
        }

        return $found;
    }

    /** The only such child, or null; two of them are a malformed message. */
    public static function optional(DOMElement $parent, string $namespace, string $name): ?DOMElement
    {
        $found = self::all(parent: $parent, namespace: $namespace, name: $name);

        if (count($found) > 1) {
            throw UnexpectedElementException::notExactlyOne($name, self::name($parent));
        }

        return $found[0] ?? null;
    }

    /** The only such child; none or two of them are a malformed message. */
    public static function one(DOMElement $parent, string $namespace, string $name): DOMElement
    {
        return self::optional(parent: $parent, namespace: $namespace, name: $name) ?? throw UnexpectedElementException::notExactlyOne($name, self::name($parent));
    }

    /** The first element child, or null. */
    public static function firstElement(DOMElement $parent): ?DOMElement
    {
        foreach ($parent->childNodes as $child) {
            if ($child instanceof DOMElement) {
                return $child;
            }
        }

        return null;
    }

    /** Whether the element is $namespace:$name. */
    public static function is(DOMNode $node, string $namespace, string $name): bool
    {
        return $node instanceof DOMElement && $node->namespaceURI === $namespace && $node->localName === $name;
    }

    /** The whole text of an element that holds text only; comments add nothing and cut nothing. */
    public static function text(DOMElement $element): string
    {
        foreach ($element->childNodes as $child) {
            if ($child instanceof DOMElement) {
                throw UnexpectedElementException::textExpected(self::name($element), self::name($child));
            }
        }

        return trim($element->textContent);
    }

    /** A required attribute, non-empty. */
    public static function attribute(DOMElement $element, string $name): string
    {
        $value = $element->getAttribute($name);

        if ($value === '') {
            throw MissingAttributeException::on($name, self::name($element));
        }

        return $value;
    }

    /** An optional attribute: null when absent. */
    public static function optionalAttribute(DOMElement $element, string $name): ?string
    {
        return $element->hasAttribute($name) ? $element->getAttribute($name) : null;
    }

    /** The document an element belongs to; an element always belongs to one. */
    public static function document(DOMElement $element): DOMDocument
    {
        /** @var DOMDocument */
        return $element->ownerDocument;
    }

    /** Appends a child element, with its text as a text node so it is escaped. */
    public static function append(DOMElement $parent, string $namespace, string $qualifiedName, ?string $text = null): DOMElement
    {
        $document = self::document($parent);
        $child = $document->createElementNS($namespace, $qualifiedName);

        if ($text !== null) {
            $child->appendChild($document->createTextNode($text));
        }

        $parent->appendChild($child);

        return $child;
    }

    /**
     * The name to show in a message: the prefix SAML documents give its
     * namespace and its local name, whatever prefix the message chose, so a
     * message never repeats what the sender wrote (E-047); an element of
     * another namespace is named by its local name.
     */
    public static function name(DOMElement $element): string
    {
        $prefix = self::PREFIXES[$element->namespaceURI ?? ''] ?? null;
        $colon = strpos($element->nodeName, ':');
        $local = $colon === false ? $element->nodeName : substr($element->nodeName, $colon + 1);

        return $prefix === null ? $local : $prefix . ':' . $local;
    }
}
