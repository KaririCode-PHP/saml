<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\ConfigurationException;

// ── Exception: SamlConfigurationException ────────────────────────────
// A setting of the package given wrong.
// ─────────────────────────────────────────────────────────────────────

/**
 * A setting, a certificate, a private key or the identity provider's
 * metadata cannot be used. The fault is in the configuration of the
 * service provider, never in a message from the network.
 *
 * Preconditions: none.
 *
 * Thread-safety: an exception is not shared.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     throw SamlConfigurationException::invalidSetting('clockSkew', 'must be between 0 and 300 seconds');
 *
 * References: ADR-006.
 *
 * @api
 */
final class SamlConfigurationException extends ConfigurationException implements SamlException
{
    private function __construct(SamlCode $code, string $message)
    {
        parent::__construct(errorCode: $code, message: $message);
    }

    public static function invalidSetting(string $setting, string $rule): self
    {
        return new self(SamlCode::InvalidSetting, 'The setting ' . self::quote($setting) . " {$rule}.");
    }

    public static function invalidCertificate(string $reason): self
    {
        return new self(SamlCode::InvalidCertificate, "The certificate cannot be used: {$reason}.");
    }

    public static function invalidPrivateKey(string $reason): self
    {
        return new self(SamlCode::InvalidPrivateKey, "The private key cannot be used: {$reason}.");
    }

    public static function invalidMetadata(string $reason): self
    {
        return new self(SamlCode::InvalidMetadata, "The metadata cannot be used: {$reason}.");
    }
}
