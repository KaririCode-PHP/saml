<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

use KaririCode\Exception\ConfigurationException;
use Throwable;

// ── Exception: InvalidMetadataException ──────────────────────────────
// Identity provider metadata the service provider cannot configure
// itself from.
// ─────────────────────────────────────────────────────────────────────

/**
 * Identity provider metadata the service provider cannot configure itself
 * from.
 *
 * One final class per failure (KaririCode Specification 4.8.1 §8.4,
 * ADR-007): family Configuration, code 4883 (SamlCode::InvalidMetadata).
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
 * use KaririCode\Saml\Core\Metadata\MetadataReader;
 * use KaririCode\Saml\Exception\InvalidMetadataException;
 *
 * $xml = '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"'
 *     . ' entityID="https://sp.example/saml"/>';   // describes no identity provider
 *
 * try {
 *     (new MetadataReader())->identityProvider($xml, 'https://sp.example/saml');
 * } catch (InvalidMetadataException $refused) {
 *     assert($refused->entityId === 'https://sp.example/saml');
 * }
 * assert(isset($refused));
 * ```
 *
 * References: KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074;
 * ADR-006, ADR-007.
 *
 * @see https://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf
 *
 * @api
 */
final class InvalidMetadataException extends ConfigurationException implements SamlConfigurationException
{
    /** The entity ID asked for, for noSuchEntity(). */
    public private(set) ?string $entityId = null;

    private function __construct(string $message, ?Throwable $previous = null)
    {
        parent::__construct(errorCode: SamlCode::InvalidMetadata, message: $message, previous: $previous);
    }

    public static function noIdentityProvider(): self
    {
        return new self('The metadata cannot be used: it describes no SAML 2.0 identity provider.');
    }

    public static function noSuchEntity(string $entityId): self
    {
        $failure = new self('The metadata cannot be used: it describes no SAML 2.0 identity provider with that entity ID.');
        $failure->entityId = $entityId;

        return $failure;
    }

    public static function severalEntities(): self
    {
        return new self('The metadata cannot be used: it describes several entities; name the one to use.');
    }

    public static function noSingleSignOn(): self
    {
        return new self('The metadata cannot be used: it has no single sign-on service over HTTP-Redirect or HTTP-POST.');
    }

    public static function noSigningCertificate(): self
    {
        return new self('The metadata cannot be used: it publishes no signing certificate.');
    }

    public static function unreadable(SamlException $previous): self
    {
        return new self('The metadata cannot be used: it is not a SAML message the reader accepts.', $previous);
    }
}
