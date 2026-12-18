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
 * Example: an assertion with two ds:Signature children throws
 * severalSignatures(). a ds:Signature with a ds:Object throws
 * signatureChildren(). a ds:SignedInfo with two references throws
 * signedInfoChildren(). a canonicalization method with another child
 * throws inclusiveNamespacesOnly(). a ds:SignatureValue with a space
 * inside a quantum throws notBase64('ds:SignatureValue'). an ECDSA P-256
 * value of 63 bytes throws ecdsaLength(). a DER sequence with a trailing
 * byte throws ecdsaNotDer().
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
