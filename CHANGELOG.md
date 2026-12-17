# Changelog

All notable changes to this package are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the package
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] — 2026-12-17

The first release: a SAML 2.0 service provider on ext-dom and ext-openssl,
with a strict XML signature verifier and an assertion decrypter of its own.

### Added

- `ServiceProvider`: `login()` over HTTP-Redirect or HTTP-POST, signed when
  asked; `acceptLogin()` for the samlp:Response posted to the assertion
  consumer service; single logout over HTTP-Redirect both ways; the
  service provider's metadata
  ([ADR-001](docs/adr/ADR-001-a-service-provider-on-the-php-extensions.md)).
- The signature verifier: one enveloped signature over the element that
  carries it, by a unique ID, exclusive canonicalization, RSA and ECDSA over
  SHA-256 and SHA-512 from an allowlist, the configured keys only
  ([ADR-002](docs/adr/ADR-002-a-strict-xml-signature-verifier.md)).
- The decrypter: RSA-OAEP and AES-GCM, AES-CBC by choice and for signed
  assertions only, one failure for every decryption error
  ([ADR-003](docs/adr/ADR-003-assertion-decryption-without-an-oracle.md)).
- The rules of the Web Browser SSO profile, in order, and `ReplayCache`
  with `InMemoryReplayCache`
  ([ADR-004](docs/adr/ADR-004-the-web-browser-sso-profile-and-replay.md)).
- `RedirectBinding` and `PostBinding` with the size limits, the raw query
  signature and the bounded inflate
  ([ADR-005](docs/adr/ADR-005-bindings-and-single-logout.md)).
- `MetadataReader` and `MetadataWriter`.
- `SecurityPolicy`, `ServiceProviderSettings`, `IdentityProviderSettings`
  and the value objects of a login.
- `SamlCode` (SAML 4800–4899) and four exceptions in the families of
  kariricode/exception 2.1.13
  ([ADR-006](docs/adr/ADR-006-exceptions-and-the-saml-code-block.md)).
- `SamlServiceProvider` for a kariricode/contract container.
- The conformance suite: Specification 4.6.0 over `src/`, named arguments
  (§30), the project structure (§31) and the code block registry; the
  attack tests and the signxml interoperability fixtures.

[1.0.0]: https://github.com/KaririCode-PHP/saml/releases/tag/v1.0.0
