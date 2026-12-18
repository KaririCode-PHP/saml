# ADR-007 — One Final Class per Failure

**Status:** Accepted; amends ADR-006 (the block, the families and the codes stay)
**Date:** 2026-12-18

## Context

ADR-006 put the 39 codes of block 4800–4899 on four exceptions:
`MessageRejectedException` served 12 codes, `SignatureRejectedException`
nine, `LoginRejectedException` 14 and `SamlConfigurationException` four,
and every constructor took the code. Ten named constructors carried part
of their message as text — `malformed($reason)` twice,
`bindingParameter($parameter, $rule)`, `invalidEncoding($what)`,
`noBearerConfirmation($reason)`, `missingSubject($reason)`,
`invalidSetting($setting, $rule)`, `invalidCertificate($reason)`,
`invalidPrivateKey($reason)` and `invalidMetadata($reason)` — and many of
the 110 throw sites repeated in the text what the message gave: the issuer, the
destination, the ID of a request or of an assertion, a status message, an
algorithm URI, the text of libxml, a Version, a timestamp, the prefixes the
sender chose for its elements.

KaririCode Specification 4.8.1 §8.4 asks for one final class per failure
whose private constructor fixes its code (E-073), one named constructor per
rule with no parameter that carries the text of the message (E-074), and
messages that name the rule, never a URL, an ID or a value the caller or a
message gave (E-047). ADR-006 already kept received text out of what a user
sees; this record keeps it out of the log line as well.

## Decision

- Each `SamlCode` case has one final class whose private constructor
  fixes it: 39 classes, on the base of the family ADR-006 chose for its
  block.
- Each rule has a named constructor in a fixed text: 95 in all, such as
  `InResponseToMismatchException::answersAnotherRequest($expected, $found)`,
  `NoBearerConfirmationException::otherRecipient()`,
  `AlgorithmNotAllowedException::digestAlgorithm($algorithm)` and
  `InvalidSettingException::clockSkewOutOfRange()`.
- A message names the rule and the names SAML gives elements, attributes,
  parameters and settings. What the message or the configuration gave is
  typed data on the failure: `$expected`, `$found`, `$statusCodes`,
  `$statusMessage`, `$algorithm`, `$id`, `$version`, `$value`,
  `$libxmlCode`, `$libxmlLine`, `$entityId`, `$setting`, ….
- An element is named by the prefix SAML documents give its namespace and
  its local name (`Xml::name()`), whatever prefix the sender wrote.
- Decryption keeps one rule, `DecryptionFailedException::couldNotDecrypt()`,
  so a failure tells an attacker nothing (ADR-003).
- Metadata that does not read keeps the refusal of the reader as its
  previous exception (`InvalidMetadataException::unreadable()`) instead of
  its text.
- `MessageRejectedException`, `SignatureRejectedException`,
  `LoginRejectedException` and `SamlConfigurationException` stay as
  interfaces of `SamlException`, so a `catch` of them keeps working.

## Consequences

- `catch` of the names of 1.x keeps working; the named constructors of 1.x
  do not, and the status codes of a refused login are
  `StatusNotSuccessException::$statusCodes`. The README maps each code to
  its class and each 1.x factory to its named constructors.
- Texts that joined two rules are two rules each: an issuer that is not the
  identity provider or not of the entity format, an assertion addressed to
  another service provider or to none, a response that answers no request
  or another one, metadata without an identity provider or without the one
  asked for, a timestamp that is not UTC or names a date that does not
  exist.
- A log line keeps the code and the rule; the values behind it are on the
  exception, for the handler that decides what to log.

## Alternatives Considered

| Alternative | Why not |
|---|---|
| Keep the shared classes and a constructor per code | a class fixes one code (E-073) |
| One class per rule | the code names the failure; its rules share its code and its data |
| Quote received values in the message, escaped | the message would repeat what the caller or the sender gave (E-047) |
| Split decryption failures by cause | a padding or tag oracle (ADR-003) |

## References

- KaririCode Specification 4.8.1 §8.4, E-047, E-073, E-074.
- ADR-003 (decryption without an oracle), ADR-006 (the block, the families and the codes).
