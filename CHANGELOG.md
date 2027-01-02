# Changelog

All notable changes to this package are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the package
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.2.0] — 2027-01-02

### Security

- After `login(forceAuthn: true)`, `acceptLogin()` refuses an authentication older
  than the request with `ExpiredException` (SAML_4857), within the clock skew.
  Before, an identity provider that ignored the flag signed the user in again with
  the old session, and nothing told the application. `PendingRequest` has a new
  field for it, `$forceAuthn`: **if your application stores the fields of the
  request in the session, store this one too**, or the check is not made.

### Fixed

- An attribute with a structured value, such as the `NameID` in
  `eduPersonTargetedID`, no longer refuses the whole login (SAML_4805). That value
  is left out of `Attribute::$values`, and the text ones beside it stay.
- An empty `RelayState` is accepted when the request had none. Some identity
  providers send the field back empty, and the login was refused (SAML_4808).

## [2.1.0] — 2026-12-28

### Security

- A signed message has new limits: 16 prefixes and 256 bytes in a `PrefixList`,
  64 namespace declarations between the root and any element, and 8,192 bytes in
  `ds:SignedInfo`. A message over one of them is refused with
  `MalformedSignatureException` (SAML_4826) before its first canonicalization;
  inside an encrypted assertion the code is SAML_4827, as the next entry says.
  Without these limits, anyone could send a message that kept a PHP process busy
  for a long time, so update soon. Identity providers stay far below all of them
  (ADR-002). *Limits* in the README says how long a message can still take.
- An encrypted assertion whose signature is missing, malformed or wrong is now
  refused with `DecryptionFailedException` (SAML_4827), the same answer as for
  one that does not decrypt. Before, it had the code of its own rule
  (SAML_4805, SAML_4820 to SAML_4826). Code that tells these refusals apart
  has to expect SAML_4827; a plain assertion keeps its codes. Update soon if
  your `blockCiphers` allows AES-CBC (ADR-008).
- An encrypted assertion that starts with a malformed XML declaration is
  refused with SAML_4827; before, the declaration was skipped without being
  checked. XML writers do not produce one (ADR-008).
- A message with a relative namespace URI is refused with a `SamlException`
  where the application turns PHP warnings into exceptions; before, the
  warning of the canonicalization left `acceptLogin()` as the application's
  own exception.
- The signature is verified before the digest of the content is computed. A
  message that fails both is refused with SAML_4821 instead of SAML_4822.
- The replay cache keeps an assertion until the last of its bearer
  confirmations ends; before, one with several confirmations could be used
  again after the first ended. All bearer confirmations are read now, so a
  malformed one after a valid one refuses the login: one that holds two
  `SubjectConfirmationData` (SAML_4805), or one for your service whose
  `NotOnOrAfter` is not a UTC instant (SAML_4811). See ADR-004.
- Three of these entries refuse something that 2.0.1 accepted: the limits of a
  signed message, the malformed XML declaration and the malformed confirmation.
  They are exceptions to the compatibility promise of 2.x, made for security.
  The README lists them under *Compatibility*, with the codes that changed.

### Fixed

- `MetadataReader` reads `WantAuthnRequestsSigned="1"` as true; before, such an
  identity provider got unsigned requests. `login()` now signs them, as it
  already did for `"true"`, so `ServiceProviderSettings` needs a
  `signingCredential`: without one, `login()` throws `InvalidSettingException`
  (SAML_4880). This too is an exception to the compatibility promise, because
  such a login worked in 2.0.1 when the identity provider took unsigned requests
  (ADR-005).
- `IdentityProviderSettings` names `singleLogoutResponseUrl` when that URL is
  not absolute, instead of `singleLogoutServiceUrl`.

### Changed

- **`kariricode/exception` ^3.0 is required.** 2.x is no longer accepted, because its support ends.
  Exception 3.0 changes no class, family, code or message of the exceptions of this package. Only code that
  uses `InvalidCodeBlockException`, `InvalidErrorCodeTableException` or `InvalidFailureException` of
  `kariricode/exception` may have to change: 3.0 replaces the last two by six classes, and every one is
  built by a named constructor. See its
  [upgrade guide](https://github.com/KaririCode-PHP/exception/blob/main/UPGRADE.md#upgrading-from-2x-to-30).
- The tests that refuse a hostile message form the group `fail-closed`, and
  `composer security` runs it.
- The package declares KaririCode Specification 4.11.0 (`extra.kariricode.spec`), and its quality
  record is [QD-V4110-COMPLIANCE](docs/quality/QD-V4110-COMPLIANCE.md). CI runs the gates with
  KaririCode DevKit 1.15.0, pinned by version and SHA-256.

### Documentation

- The README opens with what the library is for, its use cases and its
  feature families (Specification 4.11.0 §17.2, E-101).
- `SECURITY.md` says within how many days a confirmed vulnerability is corrected.

## [2.0.1] — 2026-12-20

### Documentation

- Route private vulnerability reports to security@kariricode.org and clarify the
  support boundaries in `SECURITY.md`. No runtime changes.

## [2.0.0] — 2026-12-18

Conformance with KaririCode Specification 4.8.1: one final class per
failure, one named constructor per rule, typed data instead of text, and no
message that repeats a URL, an ID or a value the message gave (ADR-007).
Codes and families keep their meaning; the README maps every 1.x factory to
its 2.0 named constructors.

### Changed

- **Breaking:** each `SamlCode` case has its own final class, whose private
  constructor fixes the code: 39 classes replace the shared
  `MessageRejectedException` (4800–4811), `SignatureRejectedException`
  (4820–4828), `LoginRejectedException` (4850–4863) and
  `SamlConfigurationException` (4880–4883), which become interfaces of
  `SamlException`, so a `catch` of them keeps working.
- **Breaking:** no named constructor takes the text of its message:
  `malformed($reason)`, `bindingParameter($parameter, $rule)`,
  `invalidEncoding($what)`, `noBearerConfirmation($reason)`,
  `missingSubject($reason)`, `invalidSetting($setting, $rule)`,
  `invalidCertificate($reason)`, `invalidPrivateKey($reason)` and
  `invalidMetadata($reason)` split into 95 named constructors in all, one
  per rule, such as `NoBearerConfirmationException::otherRecipient()` and
  `InvalidSettingException::clockSkewOutOfRange()`.
- **Breaking:** no message repeats what the message or the configuration
  gave: an issuer, a destination, the ID of a request or of an assertion, a
  status message, an algorithm URI, the text of libxml, a Version, a
  timestamp (E-047). They are typed data on the failure (`$expected`,
  `$found`, `$statusCodes`, `$statusMessage`, `$algorithm`, `$id`,
  `$version`, `$value`, `$libxmlCode`, `$libxmlLine`, `$entityId`, …); the
  status codes of a refused login are `StatusNotSuccessException::$statusCodes`.
- An element is named in a message by the prefix SAML documents give its
  namespace (`samlp:`, `saml:`, `ds:`, `xenc:`, `md:`) and its local name,
  whatever prefix the sender wrote.
- Texts that joined two rules are two rules each: an issuer that is not the
  identity provider or not of the entity format, an assertion addressed to
  another service provider or to none, a response that answers no request
  or another one, metadata without an identity provider or without the one
  asked for, a timestamp that is not UTC or names a date that does not
  exist, a message that is not UTF-8 markup or declares another encoding.
- Metadata that does not read keeps the refusal of the reader as its
  previous exception (`InvalidMetadataException::unreadable()`).
- Decryption failures keep one rule and one message (ADR-003).
- Tests carry `#[Test]` and no `test` prefix (§19.8); `ExceptionShapeTest`
  and `TestNamesTest` check §8.4 and §19.8, and `NamedConstructorsTest` the
  code, the message and the data of every named constructor.

### Added

- Devkit 1.9.0 in CI, pinned by its SHA-256.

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
