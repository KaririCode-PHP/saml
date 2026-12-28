<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

// ── Exception: MessageRejectedException ──────────────────────────────
// The marker of a message the service provider cannot read.
// ─────────────────────────────────────────────────────────────────────

/**
 * A SAML message the service provider cannot read (4800-4811): empty, too
 * large, not well-formed or not UTF-8, with a DOCTYPE, an element or an
 * attribute where SAML names another, a binding parameter or an encoding
 * that is broken, another Version, a timestamp that is not UTC. Nothing of
 * it was trusted.
 *
 * Implemented by the final classes of family Protocol:
 * BindingParameterException, DocumentTypeDeclarationException,
 * EmptyMessageException, InvalidEncodingException,
 * InvalidTimestampException, MalformedXmlException,
 * MessageTooLargeException, MissingAttributeException,
 * RelayStateTooLongException, UnexpectedElementException,
 * UnexpectedEncodingException, UnsupportedVersionException. Since 2.0.0 it
 * is an interface: each failure is its own final class (ADR-007), and a
 * catch of this name keeps working.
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
 * use KaririCode\Saml\Configuration\IdentityProviderSettings;
 * use KaririCode\Saml\Configuration\ServiceProviderSettings;
 * use KaririCode\Saml\Core\InMemoryReplayCache;
 * use KaririCode\Saml\Core\ServiceProvider;
 * use KaririCode\Saml\Core\SystemClock;
 * use KaririCode\Saml\Exception\MessageRejectedException;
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
 *
 * try {
 *     $sp->acceptLogin('');
 * } catch (MessageRejectedException $refused) {
 *     assert($refused->errorCode === SamlCode::EmptyMessage);   // answer 400
 * }
 * assert(isset($refused));
 * ```
 *
 * References: KaririCode Specification 4.8.1 §8.4; ADR-006, ADR-007.
 *
 * @see https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf
 *
 * @api
 */
interface MessageRejectedException extends SamlException {}
