<?php

declare(strict_types=1);

namespace KaririCode\Saml\Core\Xml;

use DOMElement;
use DOMXPath;
use KaririCode\Saml\Enum\DigestAlgorithm;
use KaririCode\Saml\Enum\SignatureAlgorithm;
use KaririCode\Saml\Exception\SignatureRejectedException;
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
 * certificates; ds:KeyInfo is never read. The caller then reads the very
 * element it passed, never a node found again by ID, which closes the
 * signature wrapping attacks (ADR-002).
 *
 * Preconditions: non-empty allowlists and a non-empty list of trusted
 * certificates.
 *
 * Thread-safety: immutable; the element's document is not changed (the
 * digest is computed over a copy).
 *
 * Side effects: none.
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
            throw SignatureRejectedException::malformed('the element carries more than one signature');
        }

        [$signedInfo, $value] = $this->structure($signatures[0]);
        [$canonicalization, $prefixes, $algorithm, $reference] = $this->signedInfo($signedInfo);
        $id = $this->checkReference($element, $reference);
        $this->checkDigest(element: $element, id: $id, reference: $reference);

        $canonical = $signedInfo->C14N(exclusive: true, withComments: $canonicalization === Xml::EXC_C14N_COMMENTS, nsPrefixes: $prefixes);

        foreach ($trusted as $certificate) {
            if (is_string($canonical) && $certificate->verifies(data: $canonical, signature: $value, algorithm: $algorithm)) {
                return true;
            }
        }

        throw SignatureRejectedException::invalid();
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
            throw SignatureRejectedException::malformed('ds:Signature must hold ds:SignedInfo, ds:SignatureValue and at most ds:KeyInfo');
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
            throw SignatureRejectedException::malformed('ds:SignedInfo must hold one canonicalization method, one signature method and one reference');
        }

        $method = Xml::one(parent: $signedInfo, namespace: Xml::DSIG, name: 'CanonicalizationMethod');
        [$canonicalization, $prefixes] = self::canonicalization($method);
        $signatureMethod = Xml::one(parent: $signedInfo, namespace: Xml::DSIG, name: 'SignatureMethod');
        $algorithm = SignatureAlgorithm::tryFrom($signatureMethod->getAttribute('Algorithm'));

        if ($algorithm === null || !in_array(needle: $algorithm, haystack: $this->signatureAlgorithms, strict: true) || Xml::firstElement($signatureMethod) !== null) {
            throw SignatureRejectedException::algorithmNotAllowed('signature algorithm', $signatureMethod->getAttribute('Algorithm'));
        }

        return [$canonicalization, $prefixes, $algorithm, Xml::one(parent: $signedInfo, namespace: Xml::DSIG, name: 'Reference')];
    }

    private function checkReference(DOMElement $element, DOMElement $reference): string
    {
        $id = $element->getAttribute('ID');

        if (preg_match(self::ID, $id) !== 1 || $reference->getAttribute('URI') !== '#' . $id) {
            throw SignatureRejectedException::referenceMismatch();
        }

        $matches = (new DOMXPath(Xml::document($element)))->query("//*[@ID='{$id}' or @Id='{$id}' or @id='{$id}' or @xml:id='{$id}']");

        if ($matches === false || $matches->length !== 1) {
            throw SignatureRejectedException::duplicateId($id);
        }

        return $id;
    }

    private function checkDigest(DOMElement $element, string $id, DOMElement $reference): void
    {
        [$prefixes, $digest] = $this->referenceRules($reference);
        $expected = self::base64(Xml::one(parent: $reference, namespace: Xml::DSIG, name: 'DigestValue'));
        $nodes = (new DOMXPath(clone Xml::document($element)))->query("//*[@ID='{$id}']");
        $target = $nodes === false ? null : $nodes->item(0);

        if (!$target instanceof DOMElement) {
            throw SignatureRejectedException::referenceMismatch(); // @codeCoverageIgnore
        }

        foreach (Xml::all(parent: $target, namespace: Xml::DSIG, name: 'Signature') as $signature) {
            $target->removeChild($signature);
        }

        // A same-document reference drops comments before the transforms
        // (XML Signature 1.1 §4.4.3.3), whatever the transform is called.
        $canonical = $target->C14N(exclusive: true, withComments: false, nsPrefixes: $prefixes);

        if (!is_string($canonical) || !hash_equals($expected, hash($digest->hash(), $canonical, true))) {
            throw SignatureRejectedException::digestMismatch();
        }
    }

    /**
     * Exactly the enveloped-signature transform, then exclusive
     * canonicalization; a digest from the allowlist.
     *
     * @return array{list<string>|null, DigestAlgorithm}
     */
    private function referenceRules(DOMElement $reference): array
    {
        $transforms = Xml::all(parent: Xml::one(parent: $reference, namespace: Xml::DSIG, name: 'Transforms'), namespace: Xml::DSIG, name: 'Transform');
        $algorithms = array_map(static fn(DOMElement $transform): string => $transform->getAttribute('Algorithm'), $transforms);

        if (count($transforms) !== 2 || $algorithms[0] !== Xml::ENVELOPED || Xml::firstElement($transforms[0]) !== null) {
            throw SignatureRejectedException::algorithmNotAllowed('transform chain', implode(' ', $algorithms));
        }

        [, $prefixes] = self::canonicalization($transforms[1]);
        $method = Xml::one(parent: $reference, namespace: Xml::DSIG, name: 'DigestMethod');
        $digest = DigestAlgorithm::tryFrom($method->getAttribute('Algorithm'));

        if ($digest === null || !in_array(needle: $digest, haystack: $this->digestAlgorithms, strict: true)) {
            throw SignatureRejectedException::algorithmNotAllowed('digest algorithm', $method->getAttribute('Algorithm'));
        }

        return [$prefixes, $digest];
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
            throw SignatureRejectedException::algorithmNotAllowed('canonicalization', $algorithm);
        }

        $inclusive = Xml::optional(parent: $method, namespace: Xml::EXC_C14N, name: 'InclusiveNamespaces');

        foreach ($method->childNodes as $child) {
            if ($child instanceof DOMElement && $child !== $inclusive) {
                throw SignatureRejectedException::malformed('a canonicalization method holds only InclusiveNamespaces');
            }
        }

        if ($inclusive === null) {
            return [$algorithm, null];
        }

        $prefixes = preg_split('/\s+/', trim($inclusive->getAttribute('PrefixList')), -1, PREG_SPLIT_NO_EMPTY);

        return [$algorithm, $prefixes === false || $prefixes === [] ? null : $prefixes];
    }

    private static function base64(DOMElement $element): string
    {
        $decoded = base64_decode((string) preg_replace('/\s+/', '', $element->textContent), true);

        if ($decoded === false || $decoded === '') {
            throw SignatureRejectedException::malformed(Xml::name($element) . ' is not base64');
        }

        return $decoded;
    }
}
