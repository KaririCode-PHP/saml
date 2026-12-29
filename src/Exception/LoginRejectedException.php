<?php

declare(strict_types=1);

namespace KaririCode\Saml\Exception;

// ── Exception: LoginRejectedException ────────────────────────────────
// The marker of a signed message that breaks a rule of the profile.
// ─────────────────────────────────────────────────────────────────────

/**
 * The message is authentic but does not establish a login or a logout
 * (4850-4863): the identity provider answered with an error status, or the
 * response or its assertion breaks a rule of the Web Browser SSO profile
 * or of single logout (issuer, destination, InResponseTo, the validity
 * window, the audience, the bearer confirmation, replay).
 *
 * Implemented by the final classes of family Unauthenticated:
 * AssertionCountException, AssertionReplayedException,
 * AudienceMismatchException, DestinationMismatchException,
 * ExpiredException, InResponseToMismatchException,
 * IssuerMismatchException, MissingSubjectException,
 * NoAuthnStatementException, NoBearerConfirmationException,
 * NotYetValidException, StatusNotSuccessException,
 * UnknownConditionException, UnsolicitedResponseException. Since 2.0.0 it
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
 * use KaririCode\Saml\Exception\LoginRejectedException;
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
 * $xml = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"'
 *     . ' xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Version="2.0"'
 *     . ' ID="_r1" IssueInstant="2026-12-28T10:00:00Z">'
 *     . '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder"/>'
 *     . '</samlp:Status>'
 *     . '</samlp:Response>';
 * try {
 *     $sp->acceptLogin(base64_encode($xml));
 * } catch (LoginRejectedException $refused) {
 *     assert($refused->errorCode === SamlCode::StatusNotSuccess);   // answer 401
 * }
 * assert(isset($refused));
 * ```
 *
 * References: KaririCode Specification 4.8.1 §8.4; ADR-006, ADR-007.
 *
 * @see https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf
 *
 * @api
 */
interface LoginRejectedException extends SamlException {}
