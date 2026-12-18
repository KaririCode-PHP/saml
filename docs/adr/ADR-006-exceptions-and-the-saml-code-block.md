# ADR-006 — Exceptions and the SAML Code Block

**Status:** Accepted; the block, the families and the codes stay; the classes and their named constructors amended by ADR-007 (one final class per failure, 2.0.0)
**Date:** 2026-12-17

## Context

A refused login has many causes, and the operator needs to know which: an
expired assertion, a wrong audience and a broken signature call for
different fixes, on different sides. kariricode/exception classifies
failures by family and gives each package a block of codes, recorded in
its `CODE-BLOCKS.md`. The user, on the other hand, should learn nothing
that helps an attacker, and nothing at all beyond "the login failed".

## Decision

- The package claims block 4800–4899 under the prefix SAML, registered in
  `CODE-BLOCKS.md` of kariricode/exception 2.1.13: 4800–4819 for a message
  the service provider cannot read, 4820–4849 for signatures and
  encryption, 4850–4879 for the rules of the Web Browser SSO profile and of
  logout, 4880–4899 for a setting of the package. A code is never
  renumbered or reused.
- `SamlCode` is the code table; every exception implements `SamlException`
  and extends the base of its family:
  - `MessageRejectedException` (Protocol): a message that cannot be read;
  - `SignatureRejectedException` (Unauthenticated): a signature or an
    encryption that does not hold;
  - `LoginRejectedException` (Unauthenticated): a rule of the profile that
    fails, with the identity provider's status codes when it answered with
    an error;
  - `SamlConfigurationException` (Configuration): a setting, a key, a
    certificate or metadata the package cannot use.
- Exceptions are built only by their named constructors; the constructors
  are private. A message names the rule; a value taken from the message is
  quoted and escaped.
- `MetadataReader` turns any failure while reading metadata into
  `InvalidMetadata`, since bad metadata is a configuration problem of the
  service provider, not a refused login.

## Consequences

- An application catches `SamlException` around `acceptLogin()` and shows
  one page; the log holds the code and the rule.
- Families let kariricode/http's problem details answer 400 for a message
  that cannot be read and 401 for one that cannot be trusted.
- Decryption failures share one code and one message (ADR-003); the
  operator reads the identity provider's logs for the detail.

## Alternatives Considered

- **One exception for every refusal.** Simpler to catch, impossible to
  diagnose.
- **An exception per code.** Forty classes to catch for no gain over the
  code.
- **Messages with the full received values.** Helpful in development; in
  production they write attacker-chosen text into logs and pages.

## References

- kariricode/exception 2.1.13, `CODE-BLOCKS.md`.
- KaririCode Specification 4.6.0, E-044 and E-047.
- OWASP ASVS 5.0 V16.5.1.
