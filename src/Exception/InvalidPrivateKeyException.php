<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\ConfigurationException;

// ── Exception: InvalidPrivateKeyException ────────────────────────────
// A private key the service provider cannot use to sign or decrypt.
// ─────────────────────────────────────────────────────────────────────

/**
 * A private key the service provider cannot use to sign or decrypt.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Configuration, code 4882 (SamlCode::InvalidPrivateKey).
 * Its private constructor fixes the code; each named constructor states
 * one rule. It implements SamlConfigurationException, so a catch of that
 * name takes it with the other failures of its block.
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
 * use KaririCode\Saml\Exception\InvalidPrivateKeyException;
 * use KaririCode\Saml\Exception\SamlCode;
 * use KaririCode\Saml\ValueObject\PrivateKey;
 *
 * try {
 *     PrivateKey::fromPem('not a key');
 * } catch (InvalidPrivateKeyException $refused) {
 *     assert($refused->errorCode === SamlCode::InvalidPrivateKey);
 * }
 * assert(isset($refused));
 * ```
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://www.rfc-editor.org/rfc/rfc5208
 *
 * @api
 */
final class InvalidPrivateKeyException extends ConfigurationException implements SamlConfigurationException
{
    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::InvalidPrivateKey, message: $message);
    }

    public static function notPem(): self
    {
        return new self('The private key cannot be used: it is not a PEM private key, or the passphrase is wrong.');
    }

    public static function weakKey(): self
    {
        return new self('The private key cannot be used: it must be RSA of at least 2048 bits or ECDSA on P-256, P-384 or P-521.');
    }

    public static function notOfCertificate(): self
    {
        return new self('The private key cannot be used: the certificate does not publish this key.');
    }

    public static function cannotSign(): self
    {
        return new self('The private key cannot be used: OpenSSL could not sign with it.');
    }
}
