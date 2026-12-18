<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\UnauthenticatedException;

// ── Exception: AlgorithmNotAllowedException ──────────────────────────
// An algorithm the security policy does not allow: a signature, a
// digest, a canonicalization, a transform chain, a key transport or a
// block cipher.
// ─────────────────────────────────────────────────────────────────────

/**
 * An algorithm the security policy does not allow: a signature, a digest,
 * a canonicalization, a transform chain, a key transport or a block
 * cipher.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Unauthenticated, code 4823
 * (SamlCode::AlgorithmNotAllowed). Its private constructor fixes the code;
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
 * Example: rsa-sha1 throws
 * signatureAlgorithm('http://www.w3.org/2000/09/xmldsig#rsa-sha1'). SHA-1
 * digests throw digestAlgorithm('http://www.w3.org/2000/09/xmldsig#sha1').
 * a canonicalization with comments throws canonicalization($algorithm). an
 * XPath transform throws transformChain($chain), the URIs of the chain
 * separated by spaces. EncryptedData of type Content throws
 * encryptedDataType($type). AES-CBC throws
 * encryptionAlgorithm($algorithm). RSA PKCS#1 v1.5 key transport throws
 * keyTransport($algorithm).
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://www.w3.org/TR/xmldsig-core1/
 *
 * @api
 */
final class AlgorithmNotAllowedException extends UnauthenticatedException implements SignatureRejectedException
{
    /** The algorithm URI the message names, or the URIs of a transform chain separated by spaces. */
    public private(set) string $algorithm = '';

    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::AlgorithmNotAllowed, message: $message);
    }

    public static function signatureAlgorithm(string $algorithm): self
    {
        $failure = new self('The signature algorithm of the message is not allowed.');
        $failure->algorithm = $algorithm;

        return $failure;
    }

    public static function digestAlgorithm(string $algorithm): self
    {
        $failure = new self('The digest algorithm of the message is not allowed.');
        $failure->algorithm = $algorithm;

        return $failure;
    }

    public static function canonicalization(string $algorithm): self
    {
        $failure = new self('The canonicalization of the message is not allowed.');
        $failure->algorithm = $algorithm;

        return $failure;
    }

    public static function transformChain(string $algorithm): self
    {
        $failure = new self('The transform chain of the message is not allowed.');
        $failure->algorithm = $algorithm;

        return $failure;
    }

    public static function encryptedDataType(string $algorithm): self
    {
        $failure = new self('The type of encrypted data of the message is not allowed.');
        $failure->algorithm = $algorithm;

        return $failure;
    }

    public static function encryptionAlgorithm(string $algorithm): self
    {
        $failure = new self('The encryption algorithm of the message is not allowed.');
        $failure->algorithm = $algorithm;

        return $failure;
    }

    public static function keyTransport(string $algorithm): self
    {
        $failure = new self('The key transport of the message is not allowed.');
        $failure->algorithm = $algorithm;

        return $failure;
    }
}
