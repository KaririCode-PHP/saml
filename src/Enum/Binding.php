<?php

declare(strict_types=1);

namespace KaririCode\Saml\Enum;

// ── Enum: Binding ────────────────────────────────────────────────────
// The two bindings the package speaks, by their SAML URIs.
// ─────────────────────────────────────────────────────────────────────

/**
 * HTTP-Redirect carries a message DEFLATE-compressed in the query string,
 * signed over the query parameters; HTTP-POST carries it base64-encoded
 * in an HTML form, signed inside the XML (SAML bindings §3.4, §3.5).
 *
 * Preconditions: none.
 *
 * Thread-safety: an enum.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     Binding::from('urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST'); // Binding::HttpPost
 *
 * References: ADR-005; SAML bindings §3.4, §3.5.
 *
 * @api
 */
enum Binding: string
{
    case HttpRedirect = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect';
    case HttpPost = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST';
}
