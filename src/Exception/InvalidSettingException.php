<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\ConfigurationException;

// ── Exception: InvalidSettingException ───────────────────────────────
// A setting of the service provider, the identity provider or the
// security policy that cannot work.
// ─────────────────────────────────────────────────────────────────────

/**
 * A setting of the service provider, the identity provider or the security
 * policy that cannot work.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Configuration, code 4880 (SamlCode::InvalidSetting).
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
 * Example: an assertionConsumerServiceUrl of "/acs" throws
 * notAbsoluteUrl('assertionConsumerServiceUrl'). an entity ID with a space
 * throws malformedEntityId(). identity provider settings without
 * certificates throw noSigningCertificates(). signed requests without a
 * credential throw signingCredentialRequired(). an ECDSA algorithm with an
 * RSA key throws requestAlgorithmOfAnotherKey(). an ECDSA key on the
 * HTTP-Redirect binding throws redirectNeedsRsa(). an RSA algorithm for an
 * ECDSA key throws algorithmOfAnotherKey(). a decryption key given as a
 * string throws decryptionCredentialsNotCredentials(). required encryption
 * without a credential throws noDecryptionCredential(). a logout with an
 * identity provider that has no logout service throws
 * idpLogoutUrlRequired(). a logout request on a service provider without a
 * logout service throws spLogoutUrlRequired(). `new
 * SecurityPolicy(clockSkew: 600)` throws clockSkewOutOfRange(). `new
 * SecurityPolicy(maxMessageBytes: 1024)` throws
 * maxMessageBytesOutOfRange(). `new SecurityPolicy(signatureAlgorithms:
 * [])` throws notAListOf('signatureAlgorithms', 'SignatureAlgorithm').
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://github.com/KaririCode-PHP/saml/blob/main/docs/spec/SPEC-001-saml.md
 *
 * @api
 */
final class InvalidSettingException extends ConfigurationException implements SamlConfigurationException
{
    /** The setting that cannot work. */
    public private(set) string $setting = '';

    private function __construct(string $message)
    {
        parent::__construct(errorCode: SamlCode::InvalidSetting, message: $message);
    }

    public static function notAbsoluteUrl(string $setting): self
    {
        $failure = new self('The setting ' . self::quote($setting) . ' must be an absolute http or https URL.');
        $failure->setting = $setting;

        return $failure;
    }

    public static function malformedEntityId(): self
    {
        $failure = new self('The setting "entityId" must hold 1 to 1024 characters, without spaces or control characters.');
        $failure->setting = 'entityId';

        return $failure;
    }

    public static function noSigningCertificates(): self
    {
        $failure = new self('The setting "signingCertificates" must be a non-empty list of Certificate.');
        $failure->setting = 'signingCertificates';

        return $failure;
    }

    public static function signingCredentialRequired(): self
    {
        $failure = new self('The setting "signingCredential" is required to sign requests and logout messages.');
        $failure->setting = 'signingCredential';

        return $failure;
    }

    public static function requestAlgorithmOfAnotherKey(): self
    {
        $failure = new self('The setting "requestSignatureAlgorithm" must match the type of the signing key.');
        $failure->setting = 'requestSignatureAlgorithm';

        return $failure;
    }

    public static function redirectNeedsRsa(): self
    {
        $failure = new self('The setting "requestSignatureAlgorithm" must be RSA for the HTTP-Redirect binding.');
        $failure->setting = 'requestSignatureAlgorithm';

        return $failure;
    }

    public static function algorithmOfAnotherKey(): self
    {
        $failure = new self('The setting "signatureAlgorithm" must match the type of the private key.');
        $failure->setting = 'signatureAlgorithm';

        return $failure;
    }

    public static function decryptionCredentialsNotCredentials(): self
    {
        $failure = new self('The setting "decryptionCredentials" must be a list of Credential.');
        $failure->setting = 'decryptionCredentials';

        return $failure;
    }

    public static function noDecryptionCredential(): self
    {
        $failure = new self('The setting "decryptionCredentials" must hold at least one credential when assertions must be encrypted.');
        $failure->setting = 'decryptionCredentials';

        return $failure;
    }

    public static function idpLogoutUrlRequired(): self
    {
        $failure = new self('The setting "singleLogoutServiceUrl" of the identity provider is required for logout.');
        $failure->setting = 'singleLogoutServiceUrl';

        return $failure;
    }

    public static function spLogoutUrlRequired(): self
    {
        $failure = new self('The setting "singleLogoutServiceUrl" of the service provider is required for logout.');
        $failure->setting = 'singleLogoutServiceUrl';

        return $failure;
    }

    public static function clockSkewOutOfRange(): self
    {
        $failure = new self('The setting "clockSkew" must be between 0 and 300 seconds.');
        $failure->setting = 'clockSkew';

        return $failure;
    }

    public static function maxMessageBytesOutOfRange(): self
    {
        $failure = new self('The setting "maxMessageBytes" must be between 4096 and 10485760.');
        $failure->setting = 'maxMessageBytes';

        return $failure;
    }

    public static function notAListOf(string $setting, string $enum): self
    {
        $failure = new self('The setting ' . self::quote($setting) . " must be a non-empty list of {$enum} cases.");
        $failure->setting = $setting;

        return $failure;
    }
}
