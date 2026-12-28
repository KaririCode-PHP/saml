<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

// ── Exception: SamlConfigurationException ────────────────────────────
// The marker of a configuration the service provider cannot work with.
// ─────────────────────────────────────────────────────────────────────

/**
 * A setting, a certificate, a private key or identity provider metadata
 * the service provider cannot work with (4880-4883). Thrown when the
 * settings are built, before any message is read.
 *
 * Implemented by the final classes of family Configuration:
 * InvalidCertificateException, InvalidMetadataException,
 * InvalidPrivateKeyException, InvalidSettingException. Since 2.0.0 it is
 * an interface: each failure is its own final class (ADR-007), and a catch
 * of this name keeps working.
 *
 * Preconditions: implemented only by the final exceptions of this
 * namespace.
 *
 * Thread-safety: an interface.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Saml\Core\Metadata\MetadataReader;
 * use KaririCode\Saml\Exception\SamlCode;
 * use KaririCode\Saml\Exception\SamlConfigurationException;
 *
 * try {
 *     (new MetadataReader())->identityProvider('<nothing/>');
 * } catch (SamlConfigurationException $refused) {
 *     assert($refused->errorCode === SamlCode::InvalidMetadata);   // fail the deploy
 * }
 * assert(isset($refused));
 * ```
 *
 * References: KaririCode Specification 4.8.1 §8.4; ADR-006, ADR-007.
 *
 * @see https://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf
 *
 * @api
 */
interface SamlConfigurationException extends SamlException {}
