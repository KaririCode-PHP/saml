<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

// ── Exception: SignatureRejectedException ────────────────────────────
// The marker of a signature or an encryption that does not hold.
// ─────────────────────────────────────────────────────────────────────

/**
 * A message or an assertion whose signature or encryption does not hold
 * (4820-4828): unsigned, signed by another key, changed after signing,
 * with an algorithm the policy refuses, a reference to another element, a
 * repeated ID, a malformed signature, an assertion that does not decrypt
 * or that came in the clear.
 *
 * Implemented by the final classes of family Unauthenticated:
 * AlgorithmNotAllowedException, DecryptionFailedException,
 * DigestMismatchException, DuplicateIdException,
 * EncryptionRequiredException, MalformedSignatureException,
 * ReferenceMismatchException, SignatureInvalidException,
 * SignatureMissingException. Since 2.0.0 it is an interface: each failure
 * is its own final class (ADR-007), and a catch of this name keeps
 * working.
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
 * use KaririCode\Saml\Exception\SamlCode;
 * use KaririCode\Saml\Exception\SignatureRejectedException;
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
 *     $sp->acceptLogoutRequest('SAMLRequest=fZA');
 * } catch (SignatureRejectedException $refused) {
 *     assert($refused->errorCode === SamlCode::SignatureMissing);
 * }
 * assert(isset($refused));
 * ```
 *
 * References: KaririCode Specification 4.8.1 §8.4; ADR-006, ADR-007.
 *
 * @see https://www.w3.org/TR/xmldsig-core1/
 *
 * @api
 */
interface SignatureRejectedException extends SamlException {}
