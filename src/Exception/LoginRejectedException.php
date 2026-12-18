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
 *     try {
 *         $login = $serviceProvider->acceptLogin($samlResponse, $relayState, $pending);
 *     } catch (LoginRejectedException $e) {
 *         return $responses->unauthorized($e->errorCode);
 *     }
 *
 * References: KaririCode Specification 4.8.1 §8.4; ADR-006, ADR-007.
 *
 * @see https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf
 *
 * @api
 */
interface LoginRejectedException extends SamlException {}
