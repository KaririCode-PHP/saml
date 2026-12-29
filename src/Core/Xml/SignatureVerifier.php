<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core\Xml;

use DOMDocument;
use DOMElement;
use DOMXPath;
use KaririCode\Saml\Core\Quietly;
use KaririCode\Saml\Enum\DigestAlgorithm;
use KaririCode\Saml\Enum\SignatureAlgorithm;
use KaririCode\Saml\Exception\AlgorithmNotAllowedException;
use KaririCode\Saml\Exception\DigestMismatchException;
use KaririCode\Saml\Exception\DuplicateIdException;
use KaririCode\Saml\Exception\MalformedSignatureException;
use KaririCode\Saml\Exception\ReferenceMismatchException;
use KaririCode\Saml\Exception\SignatureInvalidException;
use KaririCode\Saml\ValueObject\Certificate;

// ── Core: SignatureVerifier ──────────────────────────────────────────
// Verifies the enveloped XML signature of one element, strictly.
// ─────────────────────────────────────────────────────────────────────

/**
 * Accepts only the profile SAML core §5.4 describes, and nothing around
 * it: one ds:Signature, a direct child of the element it signs; one
 * ds:Reference whose URI is "#" and that element's ID; the ID present
 * once in the whole document; the enveloped-signature transform followed
 * by exclusive canonicalization; a digest and a signature algorithm from
 * the allowlists; no ds:Object. The key is one of the configured
 * certificates; ds:KeyInfo is never read. The signature is checked first,
 * the digest only once it holds. The caller then reads the very element it
 * passed, never a node found again by ID, which closes the signature
 * wrapping attacks (ADR-002). A message with more namespaces, a longer
 * PrefixList or a longer ds:SignedInfo than the limits below is refused
 * before its first canonicalization.
 *
 * Preconditions: non-empty allowlists and a non-empty list of trusted
 * certificates.
 *
 * Thread-safety: immutable; the element's document is not changed (the
 * digest is computed over a copy).
 *
 * Side effects: none; PHP warnings of the canonicalization are silenced.
 *
 * Example:
 *
 *     $signed = $verifier->verify($assertion, $idp->signingCertificates);
 *
 * References: ADR-002; SAML core §5.4; XML Signature 1.1 §3.2, §4.4.3.3;
 * Somorovsky et al., "On Breaking SAML: Be Whoever You Want to Be",
 * USENIX Security 2012; ASVS 5.0 V9.1.1, V9.1.2, V9.1.3.
 *
 * @internal
 */
final readonly class SignatureVerifier
{
    private const string ID = '/\A[A-Za-z_][A-Za-z0-9._-]{0,255}\z/';

    /** The most prefixes in one PrefixList; identity providers name fewer than ten. */
    private const int MAX_PREFIXES = 16;

    /** The most bytes in one PrefixList; identity providers write fewer than a hundred. */
    private const int MAX_PREFIX_LIST = 256;

    /** The most namespace declarations on the way from the root to an element. */
    private const int MAX_NAMESPACES = 64;

    /** The most bytes of ds:SignedInfo; identity providers write about a thousand. */
    private const int MAX_SIGNED_INFO = 8192;

    /** Text, then one comment, CDATA section, processing instruction or tag; a tag gives its slash and its attributes. */
    private const string MARKUP = '~\G[^<]*+<(?:!--(?:[^-]++|-(?!->))*+-->|!\[CDATA\[(?:[^]]++|](?!]>))*+]]>|\?(?:[^?]++|\?(?!>))*+\?>|(/?)[^\s/>!?]++((?:[^"\'>]++|"[^"]*+"|\'[^\']*+\')*+)>)~';

    /**
     * @param list<SignatureAlgorithm> $signatureAlgorithms
     * @param list<DigestAlgorithm> $digestAlgorithms
     */
    public function __construct(
        private array $signatureAlgorithms,
        private array $digestAlgorithms,
    ) {}

    /**
     * Verifies the signature $element carries. Returns false when it
     * carries none; throws when it carries one that does not verify.
     *
     * @param list<Certificate> $trusted
     */
    public function verify(DOMElement $element, array $trusted): bool
    {
        $signatures = Xml::all(parent: $element, namespace: Xml::DSIG, name: 'Signature');

        if ($signatures === []) {
            return false;
        }

        if (count($signatures) > 1) {
            throw MalformedSignatureException::severalSignatures();
        }

        [$signedInfo, $value] = $this->structure($signatures[0]);
        [$canonicalization, $prefixes, $algorithm, $reference] = $this->signedInfo($signedInfo);
        self::checkReference($element, $reference);
        $rules = $this->referenceRules($reference);
        self::checkSize($signedInfo);
        self::checkNamespaces(Xml::document($element));
        $canonical = self::canonical(element: $signedInfo, withComments: $canonicalization === Xml::EXC_C14N_COMMENTS, prefixes: $prefixes);

        foreach ($trusted as $certificate) {
            if ($canonical !== null && $certificate->verifies(data: $canonical, signature: $value, algorithm: $algorithm)) {
                self::checkDigest($element, ...$rules);

                return true;
            }
        }

        throw SignatureInvalidException::noCertificateVerifies();
    }

    /**
     * ds:SignedInfo, then ds:SignatureValue, then an optional ds:KeyInfo.
     *
     * @return array{DOMElement, string}
     */
    private function structure(DOMElement $signature): array
    {
        $names = [];

        foreach ($signature->childNodes as $child) {
            if ($child instanceof DOMElement) {
                $names[] = $child->namespaceURI === Xml::DSIG ? $child->localName : $child->nodeName;
            }
        }

        if ($names !== ['SignedInfo', 'SignatureValue'] && $names !== ['SignedInfo', 'SignatureValue', 'KeyInfo']) {
            throw MalformedSignatureException::signatureChildren();
        }

        $value = self::base64(Xml::one(parent: $signature, namespace: Xml::DSIG, name: 'SignatureValue'));

        return [Xml::one(parent: $signature, namespace: Xml::DSIG, name: 'SignedInfo'), $value];
    }

    /**
     * @return array{string, list<string>|null, SignatureAlgorithm, DOMElement}
     */
    private function signedInfo(DOMElement $signedInfo): array
    {
        $names = [];

        foreach ($signedInfo->childNodes as $child) {
            if ($child instanceof DOMElement) {
                $names[] = $child->namespaceURI === Xml::DSIG ? $child->localName : $child->nodeName;
            }
        }

        if ($names !== ['CanonicalizationMethod', 'SignatureMethod', 'Reference']) {
            throw MalformedSignatureException::signedInfoChildren();
        }

        $method = Xml::one(parent: $signedInfo, namespace: Xml::DSIG, name: 'CanonicalizationMethod');
        [$canonicalization, $prefixes] = self::canonicalization($method);
        $signatureMethod = Xml::one(parent: $signedInfo, namespace: Xml::DSIG, name: 'SignatureMethod');
        $algorithm = SignatureAlgorithm::tryFrom($signatureMethod->getAttribute('Algorithm'));

        if ($algorithm === null || !in_array(needle: $algorithm, haystack: $this->signatureAlgorithms, strict: true) || Xml::firstElement($signatureMethod) !== null) {
            throw AlgorithmNotAllowedException::signatureAlgorithm($signatureMethod->getAttribute('Algorithm'));
        }

        return [$canonicalization, $prefixes, $algorithm, Xml::one(parent: $signedInfo, namespace: Xml::DSIG, name: 'Reference')];
    }

    /**
     * The cost of a canonicalization grows faster than the size of what it
     * writes, and ds:SignedInfo is written before any signature holds: it
     * stays small, however large the message may be.
     */
    private static function checkSize(DOMElement $signedInfo): void
    {
        if (strlen((string) Xml::document($signedInfo)->saveXML($signedInfo)) > self::MAX_SIGNED_INFO) {
            throw MalformedSignatureException::tooLong('ds:SignedInfo', self::MAX_SIGNED_INFO);
        }
    }

    /**
     * For each element of the document and each prefix of a PrefixList, a
     * canonicalization walks the declarations up to the root, and the sender
     * chooses all of them before any signature holds. The size limit bounds
     * the elements and the parser their depth; this limit, MAX_PREFIXES and
     * MAX_PREFIX_LIST bound the rest. The declarations are counted in one
     * pass over the text, since asking libxml for those in scope walks up to
     * the root as well.
     */
    private static function checkNamespaces(DOMDocument $document): void
    {
        $xml = (string) $document->saveXML();
        $offset = 0;
        $count = 0;
        $outer = [];

        while (preg_match(self::MARKUP, $xml, $tag, 0, $offset) === 1) {
            $offset += strlen($tag[0]);

            if (!isset($tag[2])) {
                continue;
            }

            if ($tag[1] === '/') {
                $count = (int) array_pop($outer);

                continue;
            }

            $declared = $count + (int) preg_match_all('/(?:"[^"]*+"|\'[^\']*+\')(*SKIP)(*FAIL)|\sxmlns[:=]/', $tag[2]);

            if ($declared > self::MAX_NAMESPACES) {
                throw MalformedSignatureException::tooManyNamespaces(self::MAX_NAMESPACES);
            }

            if (!str_ends_with($tag[2], '/')) {
                $outer[] = $count;
                $count = $declared;
            }
        }

        if (strpos($xml, '<', $offset) !== false) {
            throw MalformedSignatureException::tooManyNamespaces(self::MAX_NAMESPACES); // @codeCoverageIgnore PCRE gave up
        }
    }

    private static function checkReference(DOMElement $element, DOMElement $reference): void
    {
        $id = $element->getAttribute('ID');

        if (preg_match(self::ID, $id) !== 1 || $reference->getAttribute('URI') !== '#' . $id) {
            throw ReferenceMismatchException::notTheSignedElement();
        }

        $matches = (new DOMXPath(Xml::document($element)))->query("//*[@ID='{$id}' or @Id='{$id}' or @id='{$id}' or @xml:id='{$id}']");

        if ($matches === false || $matches->length !== 1) {
            throw DuplicateIdException::onSeveralElements($id);
        }
    }

    /**
     * The ID of $element was checked to be a name and unique (checkReference()).
     *
     * @param list<string>|null $prefixes
     */
    private static function checkDigest(DOMElement $element, ?array $prefixes, DigestAlgorithm $digest, string $expected): void
    {
        $nodes = (new DOMXPath(clone Xml::document($element)))->query("//*[@ID='{$element->getAttribute('ID')}']");
        $target = $nodes === false ? null : $nodes->item(0);

        if (!$target instanceof DOMElement) {
            throw ReferenceMismatchException::notTheSignedElement(); // @codeCoverageIgnore
        }

        foreach (Xml::all(parent: $target, namespace: Xml::DSIG, name: 'Signature') as $signature) {
            $target->removeChild($signature);
        }

        // A same-document reference drops comments before the transforms
        // (XML Signature 1.1 §4.4.3.3), whatever the transform is called.
        $canonical = self::canonical(element: $target, withComments: false, prefixes: $prefixes);

        if ($canonical === null || !hash_equals($expected, hash($digest->hash(), $canonical, true))) {
            throw DigestMismatchException::changedAfterSigning();
        }
    }

    /**
     * Exactly the enveloped-signature transform, then exclusive
     * canonicalization; a digest from the allowlist, and its value.
     *
     * @return array{list<string>|null, DigestAlgorithm, string}
     */
    private function referenceRules(DOMElement $reference): array
    {
        $transforms = Xml::all(parent: Xml::one(parent: $reference, namespace: Xml::DSIG, name: 'Transforms'), namespace: Xml::DSIG, name: 'Transform');
        $algorithms = array_map(static fn(DOMElement $transform): string => $transform->getAttribute('Algorithm'), $transforms);

        if (count($transforms) !== 2 || $algorithms[0] !== Xml::ENVELOPED || Xml::firstElement($transforms[0]) !== null) {
            throw AlgorithmNotAllowedException::transformChain(implode(' ', $algorithms));
        }

        [, $prefixes] = self::canonicalization($transforms[1]);
        $method = Xml::one(parent: $reference, namespace: Xml::DSIG, name: 'DigestMethod');
        $digest = DigestAlgorithm::tryFrom($method->getAttribute('Algorithm'));

        if ($digest === null || !in_array(needle: $digest, haystack: $this->digestAlgorithms, strict: true)) {
            throw AlgorithmNotAllowedException::digestAlgorithm($method->getAttribute('Algorithm'));
        }

        return [$prefixes, $digest, self::base64(Xml::one(parent: $reference, namespace: Xml::DSIG, name: 'DigestValue'))];
    }

    /**
     * Exclusive canonicalization, with its optional InclusiveNamespaces.
     *
     * @return array{string, list<string>|null}
     */
    private static function canonicalization(DOMElement $method): array
    {
        $algorithm = $method->getAttribute('Algorithm');

        if ($algorithm !== Xml::EXC_C14N && $algorithm !== Xml::EXC_C14N_COMMENTS) {
            throw AlgorithmNotAllowedException::canonicalization($algorithm);
        }

        $inclusive = Xml::optional(parent: $method, namespace: Xml::EXC_C14N, name: 'InclusiveNamespaces');

        foreach ($method->childNodes as $child) {
            if ($child instanceof DOMElement && $child !== $inclusive) {
                throw MalformedSignatureException::inclusiveNamespacesOnly();
            }
        }

        return [$algorithm, $inclusive === null ? null : self::prefixes($inclusive)];
    }

    /**
     * @return list<string>|null
     */
    private static function prefixes(DOMElement $inclusive): ?array
    {
        $list = $inclusive->getAttribute('PrefixList');

        if (strlen($list) > self::MAX_PREFIX_LIST) {
            throw MalformedSignatureException::tooLong('PrefixList', self::MAX_PREFIX_LIST);
        }

        $prefixes = preg_split('/\s+/', $list, -1, PREG_SPLIT_NO_EMPTY);

        if ($prefixes === false || count($prefixes) > self::MAX_PREFIXES) {
            throw MalformedSignatureException::tooManyPrefixes(self::MAX_PREFIXES);
        }

        return $prefixes === [] ? null : $prefixes;
    }

    /**
     * The exclusive canonical form, or null when it has none: libxml
     * reports a relative namespace with a warning as well.
     *
     * @param list<string>|null $prefixes
     */
    private static function canonical(DOMElement $element, bool $withComments, ?array $prefixes): ?string
    {
        $canonical = Quietly::run(static fn(): string|false => $element->C14N(exclusive: true, withComments: $withComments, nsPrefixes: $prefixes));

        return $canonical === false ? null : $canonical;
    }

    private static function base64(DOMElement $element): string
    {
        $decoded = base64_decode((string) preg_replace('/\s+/', '', $element->textContent), true);

        if ($decoded === false || $decoded === '') {
            throw MalformedSignatureException::notBase64(Xml::name($element));
        }

        return $decoded;
    }
}
