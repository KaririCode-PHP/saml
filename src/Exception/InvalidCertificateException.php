<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\ConfigurationException;

// ── Exception: InvalidCertificateException ───────────────────────────
// A certificate the service provider cannot use to verify signatures.
// ─────────────────────────────────────────────────────────────────────

/**
 * A certificate the service provider cannot use to verify signatures.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Configuration, code 4881
 * (SamlCode::InvalidCertificate). Its private constructor fixes the code;
 * each named constructor states one rule. It implements
 * SamlConfigurationException, so a catch of that name takes it with the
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
 * use KaririCode\Saml\Exception\InvalidCertificateException;
 * use KaririCode\Saml\Exception\SamlCode;
 * use KaririCode\Saml\ValueObject\Certificate;
 *
 * try {
 *     Certificate::fromPem('hello');
 * } catch (InvalidCertificateException $refused) {
 *     assert($refused->errorCode === SamlCode::InvalidCertificate);
 * }
 * assert(isset($refused));
 * ```
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://www.rfc-editor.org/rfc/rfc5280
 *
 * @api
 */
final class InvalidCertificateException extends ConfigurationException implements SamlConfigurationException
{
    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::InvalidCertificate, message: $message);
    }

    public static function noPemBlock(): self
    {
        return new self('The certificate cannot be used: no PEM certificate block was found.');
    }

    public static function notBase64(): self
    {
        return new self('The certificate cannot be used: it is not base64.');
    }

    public static function notX509(): self
    {
        return new self('The certificate cannot be used: it is not an X.509 certificate.');
    }

    public static function weakKey(): self
    {
        return new self('The certificate cannot be used: the key must be RSA of at least 2048 bits or ECDSA on P-256, P-384 or P-521.');
    }
}
