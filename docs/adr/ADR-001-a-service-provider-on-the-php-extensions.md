# ADR-001 — A Service Provider on the PHP Extensions

**Status:** Accepted
**Date:** 2026-12-17

## Context

KaririCode applications need to sign users in through corporate identity
providers, and SAML 2.0 is still the protocol most of them offer. A SAML
deployment has two roles: the identity provider authenticates the user and
issues assertions; the service provider asks for them and decides whether
to trust them. Applications built on KaririCode are service providers.

The decision to trust is where SAML stacks fail. Published attacks broke
the signature check by moving the signed element (Somorovsky et al.,
USENIX Security 2012), by inserting comments into a signed name (Duo
Security, DUO-PSA-2017-003), by letting the message name its own key, and
by entities that read local files. Each was a gap between what a library
verified and what the application then read. A general XML security
library carries every option of the XML Signature and XML Encryption
specifications, and each option is a way to open such a gap again.

The PHP ecosystem offers such libraries (robrichards/xmlseclibs and the
SimpleSAMLphp stack). They are general, they follow `ds:KeyInfo`
optionally, and they would make the security of every KaririCode
application depend on their configuration surface.

## Decision

- The package is a SAML 2.0 **service provider** only: the Web Browser SSO
  profile (SAML profiles §4.1) with the HTTP-Redirect and HTTP-POST
  bindings for the request and HTTP-POST for the response, and the Single
  Logout profile (§4.4) over HTTP-Redirect. No identity provider, artifact
  binding, SOAP, ECP, attribute query or NameID management.
- XML, signatures, encryption and DEFLATE come from the PHP extensions:
  ext-dom and ext-libxml, ext-openssl and ext-zlib. Time comes from PSR-20,
  the container provider from kariricode/contract and the exception
  families from kariricode/exception. Nothing else is required.
- `ServiceProvider` is the one entry point; it takes `ServiceProviderSettings`,
  `IdentityProviderSettings`, a `ReplayCache` and a clock, and its methods
  read strings — a form field, a raw query string — so any framework can
  call them.
- Certificates are keys. The identity provider's certificates come from
  configuration or from its metadata (`MetadataReader`); their validity
  dates and issuers are not checked, as the SAML V2.0 Metadata
  Interoperability Profile prescribes. The metadata itself is read, not
  verified: the application obtains it over a channel it trusts.
- `MetadataWriter` publishes the service provider: its signing and
  encryption keys, its logout service, its name identifier format and its
  assertion consumer service.

## Consequences

- The attack surface is what this package reads, and the tests cover it:
  every refusal has a code and a test (SECURITY.md).
- A deployment that needs another profile or role uses another product;
  the package will not grow into a general SAML toolkit.
- Algorithms and options the package does not implement are refused rather
  than ignored, so an identity provider configured for them fails loudly at
  the first login.
- Applications depend on PHP's OpenSSL binding for RSA-OAEP, which reads
  SHA-1 as the OAEP digest only (ADR-003).

## Alternatives Considered

- **robrichards/xmlseclibs.** Mature and widely deployed, but general: it
  accepts many canonicalizations and transforms, can take the key from
  `ds:KeyInfo`, and leaves the choice of what to verify to the caller.
  Wrapping it strictly would still ship its whole surface.
- **SimpleSAMLphp's SAML2 library.** A complete toolkit for both roles,
  with its own dependencies and configuration model; far larger than a
  service provider needs.
- **An identity provider too.** Doubles the surface, and KaririCode
  applications have not needed it.

## References

- OASIS, Assertions and Protocols for the OASIS Security Assertion Markup
  Language (SAML) V2.0 (saml-core-2.0-os), 15 March 2005.
- OASIS, Profiles for the OASIS Security Assertion Markup Language (SAML)
  V2.0 (saml-profiles-2.0-os), §4.1 and §4.4.
- OASIS, Metadata for the OASIS Security Assertion Markup Language (SAML)
  V2.0 (saml-metadata-2.0-os).
- OASIS, SAML V2.0 Metadata Interoperability Profile Version 1.0, OASIS
  Standard, 24 October 2019.
- J. Somorovsky, A. Mayer, J. Schwenk, M. Kampmann, M. Jensen, "On Breaking
  SAML: Be Whoever You Want to Be", USENIX Security 2012.
- Duo Security, DUO-PSA-2017-003, February 2018.
- PSR-20 (Clock); KaririCode Specification 4.6.0 §31.
