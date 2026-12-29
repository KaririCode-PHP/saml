# SPEC-001 — kariricode/saml 2.1.0

**Status:** Accepted
**Date:** 2026-12-18
**Specification:** KaririCode Specification 4.11.0, ARFA 1.3 level 1

The normative behaviour of the package. "MUST" and "MUST NOT" are used as in
RFC 2119; each rule names the test class that checks it.

## 1. Scope

The package is a SAML 2.0 service provider: it builds authentication and
logout requests, reads the identity provider's responses and logout
messages, and reads and writes metadata
([ADR-001](../adr/ADR-001-a-service-provider-on-the-php-extensions.md)). It
follows these editions:

| Document | Edition | Used for |
|---|---|---|
| SAML 2.0 Core (saml-core-2.0-os) | OASIS Standard, 15 March 2005, with the Approved Errata 2009 | messages, assertions, conditions, signatures (§5), encryption (§6) |
| SAML 2.0 Bindings (saml-bindings-2.0-os) | same | HTTP-Redirect (§3.4), HTTP-POST (§3.5) |
| SAML 2.0 Profiles (saml-profiles-2.0-os) | same | Web Browser SSO (§4.1), Single Logout (§4.4) |
| SAML 2.0 Metadata (saml-metadata-2.0-os) | same | entity descriptors |
| SAML V2.0 Metadata Interoperability Profile 1.0 | OASIS Standard, 24 October 2019 | keys in metadata |
| XML Signature Syntax and Processing 1.1 | W3C Recommendation, 11 April 2013 | signatures |
| Exclusive XML Canonicalization 1.0 | W3C Recommendation, 18 July 2002 | canonicalization |
| XML Encryption Syntax and Processing 1.1 | W3C Recommendation, 11 April 2013 | encrypted assertions |
| RFC 9231 | July 2022 | the URIs of RSA-SHA256/512 and ECDSA-SHA256/512 |
| PSR-20 | Clock | time |

## 2. Types

The `@api` types — the promise of §32.3 of the Specification — are:

| Namespace | Types |
|---|---|
| `Core` | `ServiceProvider`, `InMemoryReplayCache`, `SystemClock` |
| `Core\Metadata` | `MetadataReader`, `MetadataWriter` |
| `Configuration` | `ServiceProviderSettings`, `IdentityProviderSettings`, `SecurityPolicy` |
| `ValueObject` | `Login`, `NameId`, `Attribute`, `PendingRequest`, `OutboundMessage`, `LogoutRequestReceived`, `Certificate`, `PrivateKey`, `Credential` |
| `Enum` | `Binding`, `SignatureAlgorithm`, `DigestAlgorithm`, `BlockCipher`, `KeyTransport` |
| `Contract` | `ReplayCache` |
| `Exception` | `SamlCode`, `SamlException`, the interfaces `MessageRejectedException`, `SignatureRejectedException`, `LoginRejectedException` and `SamlConfigurationException`, and the 39 final exceptions of §9 |
| `Provider` | `SamlServiceProvider` |

The 19 types of `Core\Binding`, `Core\Message`, `Core\Xml`, and `Ids`,
`Instant`, `KeyFacts`, `Quietly` and `Url` of `Core` are `@internal`. Every
class is final and, except the exceptions and `InMemoryReplayCache`,
readonly (`SpecConformanceTest`).

## 3. Reading a message

1. A message MUST be refused before parsing when it is empty, larger than
   `maxMessageBytes`, not UTF-8, holds a NUL byte, does not start with `<`
   (after white space), declares an encoding other than UTF-8, or contains
   `<!DOCTYPE` or `<!ENTITY` in any case (`XmlTest`).
2. It MUST be parsed without network access, and any libxml error refuses
   it (`XmlTest`).
3. An element the schema puts once MUST appear once; a required attribute
   MUST be present and non-empty; a text-only element MUST NOT hold an
   element, and its text is read whole, comments excluded (`XmlTest`,
   `LoginResponseTest`).
4. Instants MUST be UTC `xs:dateTime` with the `Z`; fractions of a second
   are dropped (`XmlTest`).

## 4. Signatures

1. A signature MUST be a direct child of the element it signs, alone, and
   hold only `ds:SignedInfo`, `ds:SignatureValue` and an optional
   `ds:KeyInfo` (`SignatureVerifierTest`).
2. `ds:SignedInfo` MUST hold one exclusive canonicalization, one signature
   method of the policy and one reference to `#ID` of the signed element;
   the ID MUST be an ASCII NCName and appear once in the document as `ID`,
   `Id`, `id` or `xml:id` (`SignatureVerifierTest`).
3. The transforms MUST be the enveloped-signature transform and exclusive
   canonicalization, in that order; the digest MUST be in the policy
   (`SignatureVerifierTest`).
4. The digest MUST be computed without comments over the element with its
   signature removed; the signature MUST verify with one of the configured
   certificates, before the digest is computed; `ds:KeyInfo` MUST NOT be used
   (`SignatureVerifierTest`, `InteropTest`).
5. A `PrefixList` MUST NOT name more than 16 prefixes or be longer than 256
   bytes, no element may have more than 64 namespace declarations between
   itself and the root, and `ds:SignedInfo` MUST NOT be longer than 8,192
   bytes; all MUST be checked before the first canonicalization
   (`SignatureVerifierTest`).
6. The service provider signs with the same shape, SHA-256 as the digest
   ([ADR-002](../adr/ADR-002-a-strict-xml-signature-verifier.md)).

## 5. Encrypted assertions

1. The cipher MUST be in the policy and the key transport RSA-OAEP with
   SHA-1 for OAEP and MGF1, checked before any key is used
   (`AssertionDecrypterTest`).
2. Every later failure MUST throw `DecryptionFailed` with one message
   (`AssertionDecrypterTest`).
3. The plaintext MUST hold exactly one `saml:Assertion` and, apart from a
   well-formed XML declaration before it, white space and nodes without
   content, nothing else. It is parsed under the namespaces in scope and the
   limits of §3 (`AssertionDecrypterTest`).
4. An assertion encrypted with AES-CBC MUST carry its own valid signature
   ([ADR-003](../adr/ADR-003-assertion-decryption-without-an-oracle.md),
   `LoginResponseTest`).
5. Until the assertion's own signature has been verified, a missing,
   malformed or wrong signature of an encrypted assertion MUST be refused as
   rule 2 says, with no previous exception
   ([ADR-008](../adr/ADR-008-an-encrypted-assertion-is-refused-alike-until-its-signature-holds.md),
   `LoginResponseTest`).

## 6. Login

`acceptLogin()` MUST apply the rules of
[ADR-004](../adr/ADR-004-the-web-browser-sso-profile-and-replay.md) in
their order and return a `Login` only when all hold (`LoginResponseTest`,
`ServiceProviderTest`). In particular:

1. The relay state MUST equal the pending request's.
2. The document MUST hold exactly one assertion, counted everywhere.
3. With `wantAssertionsSigned`, the assertion MUST carry its own signature;
   otherwise a signed response suffices for a plain or AES-GCM assertion.
4. A bearer confirmation MUST name this consumer service, end in the
   future and answer the same request as the response; the conditions MUST
   hold an audience restriction naming this service provider; the
   assertion MUST carry an authentication statement.
5. The assertion ID MUST be consumed in the replay cache, kept until its
   last `NotOnOrAfter` plus the clock skew.

`login()` MUST create a fresh 160-bit ID, keep it with the instant and the
relay state in the `PendingRequest`, and sign the request when the service
provider or the identity provider asks for it (`ServiceProviderTest`).

## 7. Bindings and logout

1. A Redirect message MUST be read from the raw query string; a repeated
   parameter MUST be refused; the signature MUST be present, RSA, of the
   policy, and verified over the parameters as received before decoding;
   the inflated message MUST stay within the size limit
   (`RedirectBindingTest`).
2. A POST field MUST be strict base64 within the size limit
   (`PostBindingTest`).
3. `RelayState` MUST NOT exceed 80 bytes (`RedirectBindingTest`,
   `PostBindingTest`).
4. Logout messages MUST be signed both ways, carry the issuer and the
   destination of the parties, and a LogoutResponse MUST answer the pending
   request ([ADR-005](../adr/ADR-005-bindings-and-single-logout.md),
   `ServiceProviderTest`).

## 8. Metadata

1. `MetadataReader` MUST pick one SAML 2.0 identity provider descriptor,
   prefer HTTP-Redirect for single sign-on, read the signing keys (`use`
   absent or `signing`) and refuse metadata over its size limit; any
   failure is `InvalidMetadata`, `InvalidSetting` or `InvalidCertificate`
   (`MetadataTest`).
2. `MetadataWriter` MUST write the service provider's descriptor in the
   order of the schema (`MetadataTest`).

## 9. Errors

Every refusal throws a `SamlException` with a `SamlCode` from block
4800–4899 ([ADR-006](../adr/ADR-006-exceptions-and-the-saml-code-block.md),
`ExceptionTest`, `CodeBlockRegistryTest`). Each code MUST have one final
class whose private constructor fixes it, on the kariricode/exception base of
its family, and each rule one named constructor in a fixed text
([ADR-007](../adr/ADR-007-one-class-per-failure.md), `ExceptionShapeTest`,
`NamedConstructorsTest`):

| Codes | Interface (family) | Exceptions |
|---|---|---|
| 4800–4811 | `MessageRejectedException` (Protocol) | `EmptyMessageException`, `MessageTooLargeException`, `MalformedXmlException`, `DocumentTypeDeclarationException`, `UnexpectedEncodingException`, `UnexpectedElementException`, `MissingAttributeException`, `InvalidEncodingException`, `BindingParameterException`, `RelayStateTooLongException`, `UnsupportedVersionException`, `InvalidTimestampException` |
| 4820–4828 | `SignatureRejectedException` (Unauthenticated) | `SignatureMissingException`, `SignatureInvalidException`, `DigestMismatchException`, `AlgorithmNotAllowedException`, `ReferenceMismatchException`, `DuplicateIdException`, `MalformedSignatureException`, `DecryptionFailedException`, `EncryptionRequiredException` |
| 4850–4863 | `LoginRejectedException` (Unauthenticated) | `StatusNotSuccessException`, `IssuerMismatchException`, `DestinationMismatchException`, `InResponseToMismatchException`, `UnsolicitedResponseException`, `AssertionCountException`, `NotYetValidException`, `ExpiredException`, `AudienceMismatchException`, `NoBearerConfirmationException`, `AssertionReplayedException`, `NoAuthnStatementException`, `UnknownConditionException`, `MissingSubjectException` |
| 4880–4883 | `SamlConfigurationException` (Configuration) | `InvalidSettingException`, `InvalidCertificateException`, `InvalidPrivateKeyException`, `InvalidMetadataException` |

A message MUST name the rule and the names SAML gives elements, attributes,
parameters and settings, an element by the prefix SAML documents give its
namespace, and MUST NOT repeat a URL, an entity ID, an ID or a value the
message or the configuration gave (Specification E-047): what varies is
typed data on the failure. Decryption failures share one rule, so they tell
an attacker nothing ([ADR-003](../adr/ADR-003-assertion-decryption-without-an-oracle.md)).

## 10. Known limits

| Limit | Reason |
|---|---|
| Service provider only | ADR-001 |
| Logout over HTTP-Redirect, RSA query signatures only | the bindings leave the ECDSA query encoding open (ADR-005) |
| `saml:NameID` subjects only | `EncryptedID` and `BaseID` are rare and widen the surface |
| With AES-CBC, the time of a refusal can depend on the plaintext | a signature is verified only when there is one (ADR-008) |
| A message made to be slow takes a few seconds at the default size limit | what libxml needs for a message can grow faster than its size (ADR-002) |
| One `xenc:EncryptedKey`; OAEP with SHA-1 only | PHP 8.4's OpenSSL binding (ADR-003) |
| RSA of 2048 bits or more, ECDSA on P-256, P-384, P-521 | what identity providers use; 2048-bit RSA is below ASVS V11.2.3 (SECURITY.md) |
| Metadata is not verified | its trust is the channel the application fetches it over |
| `InMemoryReplayCache` is per process | shared deployments implement `ReplayCache` |

## 11. Conformance

`SpecConformanceTest`, `ProjectStructureTest`, `NamedArgumentsTest` and
`CodeBlockRegistryTest` measure the rules of the Specification over the
code; the quality record is
[QD-V4110-COMPLIANCE](../quality/QD-V4110-COMPLIANCE.md).
