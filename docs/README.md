# KaririCode\Saml — Documentation

Where each decision about `kariricode/saml` 2.x is written down, and how to verify it. The package follows KaririCode Specification 4.11.0, ARFA 1.3 level 1 and ASVS 5.0 level 2, and builds on the PHP extensions, kariricode/exception and kariricode/contract.

## Architecture

```text
   login() ─▶ MessageFactory ─▶ RedirectBinding / PostBinding ─▶ OutboundMessage   ADR-005
       │                          XmlSigner when asked                           ADR-002
       ▼
   acceptLogin(SAMLResponse, RelayState, PendingRequest)
       ├─ PostBinding: size, strict base64 ─▶ XmlLoader: UTF-8, no DTD     ADR-002
       ├─ LoginResponseReader: header, signature, destination, issuer,       ADR-004
       │      status, InResponseTo, one assertion in the document
       │   ├─ SignatureVerifier: the configured certificates only          ADR-002
       │   ├─ AssertionDecrypter: RSA-OAEP, AES-GCM, one failure            ADR-003, ADR-008
       │   └─ AssertionReader: subject, bearer, conditions, audience,       ADR-004
       │          authentication statement, attributes
       └─ ReplayCache ─▶ Login
   logout(), acceptLogoutRequest(), acceptLogoutResponse(), logoutResponse()  ADR-005
   errors → SamlException: one final class per code, [SAML_48xx]       ADR-006, ADR-007
```

## Documents

| Document | Question it answers |
|---|---|
| [ADR-001](adr/ADR-001-a-service-provider-on-the-php-extensions.md) | Why a service provider only, on the PHP extensions, without an XML security library |
| [ADR-002](adr/ADR-002-a-strict-xml-signature-verifier.md) | Which signatures are accepted, and why everything else is refused |
| [ADR-003](adr/ADR-003-assertion-decryption-without-an-oracle.md) | How encrypted assertions are decrypted without a decryption oracle |
| [ADR-004](adr/ADR-004-the-web-browser-sso-profile-and-replay.md) | The rules of the Web Browser SSO profile, in order, and replay |
| [ADR-005](adr/ADR-005-bindings-and-single-logout.md) | How HTTP-Redirect and HTTP-POST are read and written, and how logout runs |
| [ADR-006](adr/ADR-006-exceptions-and-the-saml-code-block.md) | Which family each exception belongs to, and how the SAML block is laid out |
| [ADR-007](adr/ADR-007-one-class-per-failure.md) | Why each code has its own final class, each rule its named constructor, and no message repeats what the message gave |
| [ADR-008](adr/ADR-008-an-encrypted-assertion-is-refused-alike-until-its-signature-holds.md) | Why an encrypted assertion with a missing or wrong signature is refused as one that does not decrypt |
| [SPEC-001](spec/SPEC-001-saml.md) | Normative behaviour: the types, reading, signatures, encryption, login, logout, metadata and the known limits |
| [QD-V4110-COMPLIANCE](quality/QD-V4110-COMPLIANCE.md) | Gate results of 2.2.0 against Specification 4.11.0 |
| [QD-V480](quality/QD-V480-COMPLIANCE.md) | Specification 4.8.1 gate evidence, with its status |
| [QD-V460](quality/QD-V460-COMPLIANCE.md) | Specification 4.6.0 gate evidence, with its status |
| [EXCEPTION-3-COMPATIBILITY](quality/EXCEPTION-3-COMPATIBILITY.md) | Historical: the checks with `kariricode/exception` 2.x and 3.x, before 2.1.0 required 3.x |
| [SECURITY](../SECURITY.md) | How to report a vulnerability; the threat model and the ASVS map |

## ARFA 1.3 — declared level 1

| Principle | Status | Evidence |
|---|---|---|
| P1 Immutable State | met | every class but the exceptions and the in-memory replay cache is `final readonly`; settings are checked in their constructors, as SpecConformanceTest checks |
| P2 Reactive Flow | level 2 | not in this package: each call reads one message and returns |
| P3 Adaptive Context | level 2 | not in this package |
| P4 Protocol Agnosticism | met | the package reads strings — a form field, a query string — and needs no HTTP library |
| P5 Continuous Observability | not applicable | recommended at level 1; the package exports no telemetry, and every refusal carries a code |

## Layout

```text
kariricode-saml/
├── src/                     the roles of Specification §31
│   ├── Core/                ServiceProvider, InMemoryReplayCache, SystemClock, and helpers (@internal)
│   │   ├── Binding/         RedirectBinding, PostBinding (@internal)
│   │   ├── Message/         the readers and the factory of messages (@internal)
│   │   ├── Metadata/        MetadataReader, MetadataWriter
│   │   └── Xml/             XmlLoader, SignatureVerifier, XmlSigner, AssertionDecrypter (@internal)
│   ├── Configuration/       ServiceProviderSettings, IdentityProviderSettings, SecurityPolicy
│   ├── Contract/            ReplayCache
│   ├── Enum/                Binding, SignatureAlgorithm, DigestAlgorithm, BlockCipher, KeyTransport
│   ├── Exception/           SamlCode, SamlException, four block interfaces, one final class per code
│   ├── Provider/            SamlServiceProvider
│   └── ValueObject/         Login, NameId, Attribute, PendingRequest, OutboundMessage, keys
├── tests/
│   ├── Unit/                each part, the attacks, the interoperability fixtures
│   ├── Conformance/         Specification 4.11.0 rules over src/, §8.4, §19.8, §30 and §31, the code block registry
│   ├── Documentation/       the prelude and the demo identity provider of the README's examples
│   ├── Fixture/             keys made at run time; signxml-signed responses and their certificates
│   └── Support/             the identity provider of the tests
└── docs/                    ADRs, SPEC-001, the quality record
```

## Verifying

```bash
composer check                      # every gate, in CI order
kcode test --testsuite=unit         # the behaviour, rule by rule of SPEC-001
kcode test --testsuite=conformance  # Specification 4.11.0 over src/, §8.4, §19.8, §30, §31 and the registry
kcode docs:examples:run             # the PHP examples of the README
```
