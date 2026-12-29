# ADR-008 — An Encrypted Assertion Is Refused Alike Until Its Signature Holds

**Status:** Accepted; extends ADR-003 (its algorithms and its one failure stay)
**Date:** 2026-12-28

## Context

ADR-003 gives every failure to decrypt one exception and one message. It
stopped at the decrypter: an assertion that decrypted and then carried no
signature, or one that did not hold, was refused with the code of that rule
(SAML_4820 to SAML_4826, or SAML_4805). Until its own signature holds, the
content of an encrypted assertion comes from whoever sent the message, and
with AES-CBC a sender can change a ciphertext made by somebody else. A code
that depends on the decrypted content is then the oracle ADR-003 closes.

The decrypter also skipped an XML declaration before the assertion, and took
as one any run of bytes between `<?xml` and `?>`. Bytes that no check reads
are bytes a sender can change unseen.

## Decision

- From the first use of a key until the assertion's own signature has been
  verified, every refusal of an encrypted assertion is
  `DecryptionFailedException::couldNotDecrypt()`: the same class, code and
  message, with no previous exception. This covers a missing signature, a
  malformed one, one of an algorithm outside the policy, and one that does
  not verify.
- The rule is the same for AES-GCM and AES-CBC, and for a signed response.
- A refusal after the signature holds keeps its own code: the content is the
  identity provider's.
- A plain assertion keeps the code of each rule: its sender can read it.
- Before the assertion, the decrypter skips an XML declaration only when it is
  well formed. Around the assertion it also skips white space, comments and
  CDATA sections that hold nothing else, and processing instructions without
  data; anything else is refused.

## Consequences

- SAML_4827 no longer says that the key is wrong: an identity provider that
  encrypts an assertion without signing it gets the same answer. To tell the
  two apart, ask the identity provider for a response with the assertion in
  the clear.
- An encrypted assertion whose XML declaration is malformed is refused. No
  XML writer produces one. 2.0.1 accepted it; refusing it within 2.x is an
  exception to Specification 4.11.0 §32.3, made for security.
- For the same reason a refusal changes its code within 2.x: a caller that
  told a missing, malformed or wrong signature apart by SAML_4805 or SAML_4820
  to SAML_4826 gets SAML_4827 when the assertion was encrypted.
- Two things still depend on the plaintext: the time an answer takes, since a
  signature is only verified when there is one, and whether a changed message
  is accepted, since a signature does not cover the padding or its own
  `ds:KeyInfo`. AES-CBC therefore stays out of the defaults, and SECURITY.md
  still says that it does not meet ASVS 5.0 V11.3.3.

## Alternatives Considered

| Alternative | Why not |
|---|---|
| Keep the codes and ask the application to hide them | each application has to know it, and a log or a status code shows the difference |
| Keep the cause as the previous exception | a debug page or an error report prints the chain |
| Apply the rule to AES-CBC only | two behaviours for one failure, chosen by a value of the message |
| Remove AES-CBC | some identity providers encrypt with nothing else; removing a case of `BlockCipher` breaks callers |

## References

- ADR-003 (decryption without an oracle), ADR-004 (the order of the checks).
- OASIS, saml-core-2.0-os §6.2.
- W3C, XML Encryption Syntax and Processing Version 1.1, §5.2.1, §5.2.3.
- T. Jager, J. Somorovsky, "How to Break XML Encryption", ACM CCS 2011.
- OWASP ASVS 5.0 V11.2.5, V11.3.3.
