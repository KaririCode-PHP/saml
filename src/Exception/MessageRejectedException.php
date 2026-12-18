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
 *     try {
 *         $login = $serviceProvider->acceptLogin($samlResponse, $relayState, $pending);
 *     } catch (MessageRejectedException $e) {
 *         return $responses->badRequest($e->errorCode);
 *     }
 *
 * References: KaririCode Specification 4.8.1 §8.4; ADR-006, ADR-007.
 *
 * @see https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf
 *
 * @api
 */
interface MessageRejectedException extends SamlException {}
