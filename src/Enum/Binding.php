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
 * Backed (ARFA 1.3 E-003): the value is the URI that names the binding in
 * SAML messages and metadata, read and written as it is.
 *
 * Preconditions: none.
 *
 * Thread-safety: an enum.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Saml\Enum\Binding;
 *
 * $binding = Binding::from('urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST');
 *
 * assert($binding === Binding::HttpPost);
 * ```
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
