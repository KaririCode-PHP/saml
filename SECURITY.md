# Security Policy

## Policy boundaries

This policy covers official KaririCode releases and this repository's
published material. An upstream flaw is in scope even if first found in a
downstream application. Use synthetic data in reports; do not send credentials,
customer data, or production dumps.

Application teams review their integrations and operate their own deployments.
This policy does not offer incident response for third-party systems, a fixed
service level, or any additional warranty. It does not change the applicable
license, separate written agreements, or rights and obligations under
applicable law. This policy is not permission to test any system.

## Supported versions

| Version | Supported |
|---|---|
| 2.x | yes |
| 1.x | no |

## Reporting a vulnerability

Report it privately through GitHub's
[security advisories](https://github.com/KaririCode-PHP/saml/security/advisories/new),
or by e-mail to [security@kariricode.org](mailto:security@kariricode.org). Please do not open a public
issue.

## Risk-based remediation targets

For supported releases, a confirmed vulnerability in this package, in a runtime
dependency or in the tools that build a release is corrected within these
calendar days, counted from the day its severity is confirmed (ASVS 5.0 V15.1.1):

| Priority | Remediation target |
|---|---|
| Critical or actively exploited | Immediate triage; within 7 days |
| High | Within 30 days |
| Medium | Within 90 days |
| Low | Within 180 days |

They are targets, not guarantees. Specification §24.6 applies as well: a report is
acknowledged within 7 days and triaged within 14, in private, and disclosure is
coordinated. A stricter deadline of another policy comes first. An exception
records its reason, the mitigation, an owner and an expiry date.

## Threat model

Everything that reaches the service provider through the browser is
controlled by whoever controls the browser: the SAMLResponse field, the
RelayState, and the query string of a logout. The attacker may hold a
valid assertion of their own, one issued for another service provider, or
an old one, and may change any byte of what they send. The package defends
these things:

| Threat | Defence |
|---|---|
| Signature wrapping: a signed element moved, another read | the reference must name the element that carries the signature; the ID must be unique in the document; the document must hold exactly one assertion (SAML_4824, SAML_4825, SAML_4855) |
| A name cut by a comment (DUO-PSA-2017-003) | digests exclude comments and text is read whole, so the name read is the name signed |
| The attacker's key in `ds:KeyInfo` | only the configured certificates verify (SAML_4821) |
| Weak or unexpected algorithms: SHA-1, XPath, inclusive canonicalization | allowlists in the policy; anything else is refused (SAML_4823) |
| XXE, entity expansion, network fetches | no DOCTYPE, no ENTITY, no network, UTF-8 only (SAML_4803, SAML_4804) |
| Work without bound: a huge field, a DEFLATE bomb, a costly canonicalization | size limits before decoding and while inflating (SAML_4801, SAML_4807); at most 16 inclusive prefixes in 256 bytes, 64 namespace declarations from the root to an element and 8,192 bytes of `ds:SignedInfo` (SAML_4826), and the content is digested only under a signature that holds. A message at the default size limit can still take a few seconds, so limit how often one client may post |
| A decryption oracle (CCS 2011, NDSS 2013) | AES-GCM by default, AES-CBC only by choice and only for signed assertions, RSA-OAEP only, one exception and message for every failure until the assertion's own signature holds (SAML_4827) |
| An assertion for another service provider | Recipient, Destination and audience must name this one (SAML_4852, SAML_4858, SAML_4859) |
| An old or early assertion | time windows with a clock skew of at most 300 s (SAML_4856, SAML_4857) |
| A replayed assertion | the replay cache, keyed by assertion ID (SAML_4860) |
| A response to another login, or to none | InResponseTo against the pending request; unsolicited responses off by default (SAML_4853, SAML_4854) |
| A forged logout | logout messages must be signed (SAML_4820) |
| Login CSRF through RelayState | the relay state must equal the pending request's (SAML_4808) |

Out of scope, by design:

- The application's session: create it from the `Login`, rotate its ID,
  and end it on logout.
- Open redirects: the relay state comes back from the browser; send the
  user only to paths of your own application.
- The trust of metadata: fetch it over a channel you trust, or verify its
  signature before reading it.
- Key storage: keep the private keys out of the repository and readable by
  the application only.
- Transport security: serve every endpoint over HTTPS.

## ASVS 5.0 requirement map

The target is level 2; ASVS verifies applications, so each row names what
the package does and what stays with the application. The requirement text
is summarized here; the authoritative wording is in
[OWASP ASVS 5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0).

| Requirement | Level | What the package does | Left to the application | Evidence |
|---|---|---|---|---|
| V1.5.1 XML parsers use a restrictive configuration; external entities are off | 1 | `XmlLoader` refuses DOCTYPE and ENTITY before parsing and parses without network | parse other XML the same way | `XmlTest`, `RedirectBindingTest` |
| V9.1.1 tokens are validated by their signature before their content is used | 1 | every message is verified before it is read; unsigned assertions are refused by default | — | `SignatureVerifierTest`, `LoginResponseTest` |
| V9.1.2 only allow-listed algorithms create and verify tokens | 1 | `SecurityPolicy` allowlists; SHA-1 is not implemented | keep the defaults unless an identity provider needs otherwise | `SignatureVerifierTest`, `RedirectBindingTest` |
| V9.1.3 key material comes from trusted, pre-configured sources | 1 | only configured certificates; `ds:KeyInfo` is ignored | obtain metadata over a trusted channel | `SignatureVerifierTest::theKeyInTheMessageIsIgnored`, `InteropTest` |
| V9.2.1 a token is accepted only within its validity time span | 1 | conditions, bearer confirmation and session end, with a bounded skew | — | `LoginResponseTest` |
| V9.2.2 a token is checked to be of the right type for its purpose | 2 | a `samlp:Response` with a bearer assertion and an authentication statement | — | `LoginResponseTest` |
| V9.2.3 only tokens intended for this service are accepted | 2 | audience, Recipient and Destination | — | `LoginResponseTest` |
| V11.3.1 no insecure modes or weak padding | 1 | no RSA PKCS #1 v1.5 key transport; no ECB | — | `AssertionDecrypterTest` |
| V11.3.2 only approved ciphers and modes | 1 | AES-GCM by default | — | `AssertionDecrypterTest` |
| V11.3.3 encrypted data is protected from modification | 2 | AES-GCM by default; **not met** when the policy allows AES-CBC | leave AES-CBC out unless an identity provider requires it | `AssertionDecrypterTest` |
| V11.2.5 failures do not enable padding oracles | 3 | one exception and message for every decryption failure and every signature that does not hold inside an encrypted assertion; with AES-CBC the time of a refusal can still differ | leave AES-CBC out unless an identity provider requires it | `AssertionDecrypterTest::everyFailureAfterTheAlgorithmCheckLooksTheSame`, `LoginResponseTest::anEncryptedAssertionIsRefusedAlikeUntilItsSignatureHolds` |
| V11.4.1 only approved hash functions for signatures | 1 | SHA-256 and SHA-512 | — | `SignatureVerifierTest` |
| V11.6.1 approved algorithms for signatures | 2 | RSA PKCS #1 v1.5 signatures and ECDSA on P-256, P-384, P-521 | — | `KeyMaterialTest` |
| V16.5.1 a generic message on security-sensitive errors | 2 | the codes say which rule failed; messages repeat no URL, entity ID, ID or value of the message, which are typed data on the exception (ADR-007) | show the user a generic page; log the exception | `NamedConstructorsTest`, `ExceptionShapeTest` |

**Known deviation — V11.2.3 (level 2): 128 bits of security.** RSA reaches
128 bits at 3072 bits; the package accepts RSA keys from 2048 bits (112
bits), because the identity providers in common use sign with 2048-bit
keys. A deployment that controls both sides meets V11.2.3 with RSA-3072 or
ECDSA keys.

## Supply chain

- Runtime dependencies: `kariricode/exception`, `kariricode/contract` and
  `psr/clock`; ext-dom, ext-libxml, ext-openssl and ext-zlib. No XML
  security library.
- `composer.lock` is committed. `composer security` validates the manifest,
  audits the runtime lock and the toolchain lock (`.kcode/composer.lock`)
  for advisories, scans the tree for secrets and runs the `fail-closed` tests.
- The tests make their private keys at run time; the repository holds
  certificates and signed fixtures only.
- `composer sbom` writes a CycloneDX document; CI keeps it as a build
  artifact.
- CI installs kcode with a verified checksum, pins every action by its full
  commit SHA, and runs the dependency review on pull requests.
- Release tags are created and signed by the maintainer (Specification 4.11.0
  §32.2).
