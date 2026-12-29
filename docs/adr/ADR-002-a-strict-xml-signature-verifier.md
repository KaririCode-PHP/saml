# ADR-002 — A Strict XML Signature Verifier

**Status:** Accepted; the limits of the namespaces and of `ds:SignedInfo` were added in 2.1.0
**Date:** 2026-12-17

## Context

XML Signature lets a signature reference any part of a document, through
any chain of transforms, with the key described in the signature itself.
SAML uses one shape of it: an enveloped signature inside the element it
signs — the response or the assertion — referencing that element by its
ID, with exclusive canonicalization (SAML core §5.4). The attacks on SAML
signatures exploit the distance between that shape and what the
specification allows:

- **Signature wrapping (XSW).** The verifier checks a signed element while
  the application reads another one with the same ID, moved elsewhere in the
  document (Somorovsky et al., USENIX Security 2012).
- **Comments.** A canonicalization without comments signs `admin@ex.com`
  for `admin@ex.com<!---->.evil.com`; a reader that takes the first text
  node sees `admin@ex.com` (DUO-PSA-2017-003).
- **Key confusion.** A verifier that takes the key from `ds:KeyInfo`
  verifies the attacker's own signature.
- **Algorithm choice.** SHA-1 and transforms such as XPath or XSLT are the
  attacker's to pick when the verifier accepts what the message names.

## Decision

`SignatureVerifier` accepts exactly the SAML shape and nothing around it:

- The element carries at most one `ds:Signature`, as a direct child; none
  means unsigned, two are malformed. Only `ds:SignedInfo`,
  `ds:SignatureValue` and an optional `ds:KeyInfo` may be in it: no
  `ds:Object`, no manifest.
- `ds:SignedInfo` holds one canonicalization method, one signature method
  and **one** reference, in that order. The canonicalization is exclusive
  canonicalization, with or without comments, with its optional
  `InclusiveNamespaces`.
- The reference is `#ID` of the element that carries the signature; the ID
  must be an NCName of the ASCII set (which also keeps it out of the XPath
  that looks it up) and must appear **once** in the document, counting
  `ID`, `Id`, `id` and `xml:id`. The verified element is the element the
  reader then reads: the caller passes it, and nothing is looked up again.
- The transforms are exactly the enveloped-signature transform followed by
  exclusive canonicalization.
- The digest is SHA-256 or SHA-512 and the signature RSA or ECDSA over
  SHA-256 or SHA-512, each from the `SecurityPolicy` allowlist; SHA-1 is not
  in the enumerations at all. ECDSA values are `r || s` as XML Signature 1.1
  §6.4.3 carries them.
- A `PrefixList` names at most 16 prefixes in at most 256 bytes, at most 64
  namespace declarations lie between the root and any element, repeated ones
  included, and `ds:SignedInfo` has at most 8,192 bytes. All are checked before
  the first canonicalization, since the sender chooses them before any
  signature holds. The time of a canonicalization grows with the product of the
  elements of the document, the prefixes, and the ancestors and declarations
  above each element; with the size of `ds:SignedInfo` it grows faster than in
  proportion. The size limit of the message bounds the elements, and libxml
  refuses more than about 256 inside one another. Identity providers name fewer
  than ten prefixes and write about a thousand bytes of `ds:SignedInfo`. 2.0.1
  had no such limits; refusing such a message within 2.x is an exception to
  Specification 4.11.0 §32.3, made for security.
- The signature is verified first, and the digest is computed only once it
  holds: until then the content is anyone's. 2.0.1 computed the digest first,
  so a message that fails both had SAML_4822; since 2.1.0 it has SAML_4821.
- The digest is computed over a copy of the document with the signature
  removed, without comments, as XML Signature 1.1 §4.4.3.3 requires for a
  same-document reference. A comment therefore neither breaks a signature
  nor cuts a name: `Xml::text()` reads the whole text of an element.
- The key is one of the configured certificates. `ds:KeyInfo` is read by no
  one.
- `XmlSigner` writes the same shape for the service provider's own
  messages.
- Messages are loaded by `XmlLoader`: UTF-8 only, no NUL byte, no document
  type declaration and no entity (refused before parsing), no network, and
  the size limit of the policy.

## Consequences

- A signature from an identity provider that uses another shape — an
  inclusive canonicalization, a second reference, SHA-1 — is refused with
  `AlgorithmNotAllowed` or `MalformedSignature`. Every major identity
  provider signs with the SAML shape; SHA-1 needs a configuration change on
  their side.
- Within the limits a message of 256 KiB, the default, can still take a few
  seconds. With PHP 8.4 and libxml 2.9.14 the slowest ones measured took about
  four seconds of CPU time until they were refused, and about seven when the
  identity provider itself had signed them; an ordinary message of the same size
  takes less than a tenth of a second. The README says so under *Limits*.
- Wrapping attacks fail twice: the reference must name the element that
  carries the signature, and the response must hold exactly one assertion
  in the whole document (ADR-004).
- The verifier interoperates with independent implementations: the tests
  verify responses signed by signxml 5.4.0, and xmlsec1 1.2.39 verified the
  signer's output during development.
- RSA keys of 2048 bits are accepted because identity providers use them;
  ASVS 5.0 V11.2.3 (level 2) asks for 128 bits of security, which RSA
  reaches at 3072 bits. SECURITY.md records this as a known deviation.

## Alternatives Considered

- **Verify what the message references and let the reader find the
  element by ID.** The pattern behind every wrapping attack.
- **Allow inclusive canonicalization and more transforms for
  compatibility.** No identity provider in common use needs them for SAML.
- **Use the key in `ds:KeyInfo` when it matches a configured
  certificate.** A comparison that adds nothing to verifying with the
  configured certificates directly.

## References

- W3C, XML Signature Syntax and Processing Version 1.1, 11 April 2013,
  §3.2, §4.4.3.3, §6.4.3.
- W3C, Exclusive XML Canonicalization Version 1.0, 18 July 2002.
- RFC 9231, Additional XML Security Uniform Resource Identifiers (URIs).
- OASIS, saml-core-2.0-os §5.4.
- J. Somorovsky et al., "On Breaking SAML: Be Whoever You Want to Be",
  USENIX Security 2012.
- Duo Security, DUO-PSA-2017-003.
- OWASP ASVS 5.0 V1.5.1, V9.1.1, V9.1.2, V9.1.3, V11.6.1.
