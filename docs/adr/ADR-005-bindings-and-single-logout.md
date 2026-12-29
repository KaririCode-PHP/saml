# ADR-005 — Bindings and Single Logout

**Status:** Accepted
**Date:** 2026-12-17

## Context

SAML messages travel through the browser. HTTP-Redirect puts a message,
DEFLATE-compressed and base64-encoded, in the query string, with the
signature computed over the query parameters (SAML bindings §3.4);
HTTP-POST puts it base64-encoded in a form, signed inside the XML (§3.5).
Each binding has its traps: a query string may repeat a parameter, a
small compressed message may inflate to megabytes, and a signature over a
re-encoded query does not verify. For ECDSA, the bindings do not say how
the query signature is encoded, and implementations disagree.

## Decision

- **Requests** (`login()`) use the identity provider's single sign-on
  binding: HTTP-Redirect by default, HTTP-POST when configured or when its
  metadata offers only that. A signed request carries the query signature
  (Redirect) or an enveloped signature after `saml:Issuer` (POST). A request
  is signed when `signAuthnRequests` says so or when the identity provider's
  metadata asks for it: `WantAuthnRequestsSigned` is an `xs:boolean`, so `1`
  means `true`. 2.0.1 read `1` as false; since 2.1.0 `login()` needs a
  `signingCredential` for such metadata (SAML_4880). This is an exception to
  Specification 4.11.0 §32.3 that corrects a defect.
- **Responses** arrive over HTTP-POST: the field is size-checked before it
  is decoded, and must be strict base64.
- **Logout** runs over HTTP-Redirect both ways, and every logout message is
  signed: the service provider signs its LogoutRequest and LogoutResponse,
  and refuses unsigned ones from the identity provider.
- **Redirect signatures are RSA only.** A query signature with ECDSA is
  neither written nor accepted.
- Reading a Redirect message: the parameters `SAMLRequest`/`SAMLResponse`,
  `RelayState`, `SigAlg` and `Signature` are taken from the **raw** query
  string; a repeated one is refused; the signature is verified over the
  parameters as they arrived, in the order of §3.4.4.1, before anything is
  decoded; the message is inflated in steps of 1 KiB and refused once it
  passes the policy's size limit.
- `RelayState` is at most 80 bytes (§3.4.3, §3.5.3) and, for a login, must
  equal the pending request's.
- `OutboundMessage::html()` writes the page that sends a POST message: an
  escaped form, a submit button for browsers without scripts, and an
  inline script that takes the Content-Security-Policy nonce.

## Consequences

- Logout works with identity providers that support HTTP-Redirect for
  single logout, which the common ones do; front-channel logout over POST
  is not offered.
- A deployment whose service provider key is ECDSA signs its POST requests
  but cannot run logout until it adds an RSA key.
- The application passes `$_SERVER['QUERY_STRING']`, not `$_GET`: PHP's
  decoding of the query would lose the encoding the signature covers.

## Alternatives Considered

- **Verify the Redirect signature over a re-encoded query.** Fails with
  identity providers that encode differently (lower-case escapes, `+` for
  spaces), and invites canonicalization bugs.
- **Accept unsigned logout messages.** Lets any page log a user out, or
  end someone else's session by name.
- **DER-encoded ECDSA in the query.** One of two incompatible conventions
  in use; RSA avoids the choice.

## References

- OASIS, Bindings for the OASIS Security Assertion Markup Language (SAML)
  V2.0 (saml-bindings-2.0-os), §3.4, §3.4.3, §3.4.4.1, §3.5, §3.5.3,
  §3.5.5.2.
- OASIS, saml-profiles-2.0-os §4.4.
- W3C, Content Security Policy Level 3, `nonce-source`.
