<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: MalformedSignatureException ───────────────────────────
// A signature that breaks the structure XML Signature and the profile
// ask for.
// ─────────────────────────────────────────────────────────────────────

/**
 * A signature that breaks the structure XML Signature and the profile ask
 * for.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Unauthenticated, code 4826
 * (SamlCode::MalformedSignature). Its private constructor fixes the code;
 * each named constructor states one rule. It implements
 * SignatureRejectedException, so a catch of that name takes it with the
 * other failures of its block.
 *
 * Preconditions: built only by its named constructors; a message names
 * the rule and the names SAML gives elements, attributes and settings,
 * never a URL, an entity ID, an ID or a value the message gave: what
 * varies is typed data on the failure (E-047).
 *
 * Thread-safety: an exception is not shared.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Saml\Configuration\IdentityProviderSettings;
 * use KaririCode\Saml\Configuration\ServiceProviderSettings;
 * use KaririCode\Saml\Core\InMemoryReplayCache;
 * use KaririCode\Saml\Core\ServiceProvider;
 * use KaririCode\Saml\Core\SystemClock;
 * use KaririCode\Saml\Exception\MalformedSignatureException;
 * use KaririCode\Saml\Exception\SamlCode;
 * use KaririCode\Saml\ValueObject\Certificate;
 *
 * $key = openssl_pkey_new(['private_key_bits' => 2048]);
 * $csr = openssl_csr_new(['commonName' => 'idp.example'], $key);
 * openssl_x509_export(openssl_csr_sign($csr, null, $key, 365), $pem);
 * $sp = new ServiceProvider(
 *     new ServiceProviderSettings('https://sp.example/saml', 'https://sp.example/acs'),
 *     new IdentityProviderSettings('https://idp.example', 'https://idp.example/sso', [
 *         Certificate::fromPem($pem),
 *     ]),
 *     new InMemoryReplayCache(new SystemClock()),
 * );
 * $signature = '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/>';
 * $xml = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"'
 *     . ' xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Version="2.0"'
 *     . ' ID="_r1" IssueInstant="2026-12-28T10:00:00Z">'
 *     . '' . $signature . $signature . ''
 *     . '</samlp:Response>';
 * try {
 *     $sp->acceptLogin(base64_encode($xml));
 * } catch (MalformedSignatureException $refused) {
 *     assert($refused->errorCode === SamlCode::MalformedSignature);
 * }
 * assert(isset($refused));
 * ```
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://www.w3.org/TR/xmldsig-core1/
 *
 * @api
 */
final class MalformedSignatureException extends UnauthenticatedException implements SignatureRejectedException
{
    /** The element that is not base64, for notBase64(). */
    public private(set) ?string $element = null;

    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::MalformedSignature, message: $message);
    }

    public static function severalSignatures(): self
    {
        return new self('The signature is malformed: the element carries more than one signature.');
    }

    public static function signatureChildren(): self
    {
        return new self('The signature is malformed: ds:Signature must hold ds:SignedInfo, ds:SignatureValue and at most ds:KeyInfo.');
    }

    public static function signedInfoChildren(): self
    {
        return new self('The signature is malformed: ds:SignedInfo must hold one canonicalization method, one signature method and one reference.');
    }

    public static function inclusiveNamespacesOnly(): self
    {
        return new self('The signature is malformed: a canonicalization method holds only InclusiveNamespaces.');
    }

    public static function tooManyPrefixes(int $limit): self
    {
        return new self("The signature is malformed: an InclusiveNamespaces names more than {$limit} prefixes.");
    }

    public static function tooManyNamespaces(int $limit): self
    {
        return new self("The signature is malformed: an element has more than {$limit} namespace declarations between itself and the root.");
    }

    /** $part is the name of an element or an attribute, as SAML documents write it. */
    public static function tooLong(string $part, int $limit): self
    {
        return new self("The signature is malformed: {$part} is longer than {$limit} bytes.");
    }

    public static function notBase64(string $element): self
    {
        $failure = new self("The signature is malformed: {$element} is not base64.");
        $failure->element = $element;

        return $failure;
    }

    public static function ecdsaLength(): self
    {
        return new self('The signature is malformed: the ECDSA signature value has the wrong length.');
    }

    public static function ecdsaNotDer(): self
    {
        return new self('The signature is malformed: the ECDSA signature is not DER.');
    }
}
