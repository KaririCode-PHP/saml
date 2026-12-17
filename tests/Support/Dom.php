<?php

declare(strict_types=1);

namespace KaririCode\Saml\Tests\Support;

use Closure;
use DOMDocument;
use DOMElement;
use DOMNode;
use DOMXPath;

/**
 * Edits of a message for the tests. Each edit is a closure over the root
 * it receives (the assertion or the response); elements are found by
 * local name, the first one in document order.
 */
final class Dom
{
    private const string NAMESPACES = 'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"'
        . ' xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:other="urn:example:other"';

    public static function find(DOMNode $root, string $localName, int $index = 0): DOMElement
    {
        $document = $root instanceof DOMDocument ? $root : $root->ownerDocument;
        \assert($document instanceof DOMDocument);
        $nodes = (new DOMXPath($document))->query("descendant-or-self::*[local-name()='{$localName}']", $root);
        $node = $nodes === false ? null : $nodes->item($index);
        \assert($node instanceof DOMElement, "no element {$localName}");

        return $node;
    }

    /** @return Closure(DOMElement): void */
    public static function attribute(string $localName, string $name, ?string $value): Closure
    {
        return static function (DOMElement $root) use ($localName, $name, $value): void {
            $element = self::find($root, $localName);
            $value === null ? $element->removeAttribute($name) : $element->setAttribute($name, $value);
        };
    }

    /** @return Closure(DOMElement): void */
    public static function remove(string $localName): Closure
    {
        return static function (DOMElement $root) use ($localName): void {
            $element = self::find($root, $localName);
            $element->parentNode?->removeChild($element);
        };
    }

    /** @return Closure(DOMElement): void */
    public static function text(string $localName, string $text): Closure
    {
        return static function (DOMElement $root) use ($localName, $text): void {
            self::find($root, $localName)->textContent = $text;
        };
    }

    /**
     * Replaces the children of the element with the XML fragment.
     *
     * @return Closure(DOMElement): void
     */
    public static function content(string $localName, string $xml): Closure
    {
        return static function (DOMElement $root) use ($localName, $xml): void {
            $element = self::find($root, $localName);

            while ($element->firstChild !== null) {
                $element->removeChild($element->firstChild);
            }

            self::insert($element, $xml, null);
        };
    }

    /** @return Closure(DOMElement): void */
    public static function append(string $localName, string $xml): Closure
    {
        return static function (DOMElement $root) use ($localName, $xml): void {
            self::insert(self::find($root, $localName), $xml, null);
        };
    }

    /** @return Closure(DOMElement): void */
    public static function before(string $localName, string $xml): Closure
    {
        return static function (DOMElement $root) use ($localName, $xml): void {
            $element = self::find($root, $localName);
            $parent = $element->parentNode;
            \assert($parent instanceof DOMElement);
            self::insert($parent, $xml, $element);
        };
    }

    /**
     * @param Closure(DOMElement): void ...$edits
     * @return Closure(DOMElement): void
     */
    public static function all(Closure ...$edits): Closure
    {
        return static function (DOMElement $root) use ($edits): void {
            foreach ($edits as $edit) {
                $edit($root);
            }
        };
    }

    public static function insert(DOMElement $parent, string $xml, ?DOMNode $before): void
    {
        $fragment = new DOMDocument();
        $fragment->loadXML('<wrapper ' . self::NAMESPACES . '>' . $xml . '</wrapper>');
        $wrapper = $fragment->documentElement;
        \assert($wrapper !== null);
        $document = $parent->ownerDocument;
        \assert($document !== null);

        foreach (iterator_to_array($wrapper->childNodes) as $child) {
            $parent->insertBefore($document->importNode($child, true), $before);
        }
    }
}
