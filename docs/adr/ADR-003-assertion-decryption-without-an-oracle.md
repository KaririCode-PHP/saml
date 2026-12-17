# ADR-003 — Assertion Decryption Without an Oracle

**Status:** Accepted
**Date:** 2026-12-17

## Context

An identity provider may encrypt the assertion for the service provider
(`saml:EncryptedAssertion`): a content key wraps under the service
provider's RSA key, and the assertion is encrypted with that content key.
XML Encryption 1.0 used AES-CBC, whose ciphertext an attacker can change
without detection; a server that answers differently to a bad padding
than to bad XML decrypts any ciphertext, one query at a time (Jager and
Somorovsky, "How to Break XML Encryption", CCS 2011). RSA PKCS #1 v1.5 key
transport has the same weakness (Bleichenbacher). Offering CBC next to GCM
lets an attacker downgrade a GCM ciphertext to CBC and attack it with the
same key (Jager, Schinzel, Somorovsky, "One Bad Apple", NDSS 2013).

## Decision

- Key transport is RSA-OAEP only, by the identifiers of XML Encryption 1.0
  (`rsa-oaep-mgf1p`) and 1.1 (`rsa-oaep`), with SHA-1 as the OAEP digest
  and MGF1 with SHA-1 — what PHP 8.4's `openssl_private_decrypt()` with
  `OPENSSL_PKCS1_OAEP_PADDING` decrypts. Any other digest or mask function
  is refused. RSA PKCS #1 v1.5 is refused.
- The content cipher comes from `SecurityPolicy::blockCiphers`: AES-128,
  AES-192 and AES-256 in GCM by default (XML Encryption 1.1 §5.2.4: a
  12-byte IV, a 16-byte tag). AES-CBC (§5.2.3, with the padding of §5.2.1)
  is accepted only when the policy lists it, and then only for an
  assertion that carries its own valid signature, whatever
  `wantAssertionsSigned` says.
- The cipher and the key transport are checked against the allowlists
  **before** any key is used. After that, every failure — a key that does
  not unwrap, a key of the wrong length, a tag or a padding that does not
  hold, a plaintext that is not exactly one `saml:Assertion` — throws
  `DecryptionFailed` with the same message.
- The plaintext is parsed by `XmlLoader`, with the namespaces in scope at
  the encrypted element (XML Encryption 1.1 §4.4 for the `Element` type),
  and becomes a document of its own; it is then verified and read like a
  plain assertion.
- Several decryption credentials may be configured, for key rollover; each
  is tried in turn. One `xenc:EncryptedKey` is read, inside `ds:KeyInfo` or
  next to `xenc:EncryptedData`.

## Consequences

- With the defaults, a changed ciphertext fails the GCM tag and the
  service provider is no decryption oracle.
- An identity provider that only encrypts with AES-CBC works after the
  policy allows it, and then needs signed assertions; SECURITY.md notes
  that this configuration does not meet ASVS 5.0 V11.3.3.
- An identity provider that wraps with OAEP over SHA-256 is refused until
  PHP's binding exposes the digest; such configurations are rare in SAML.
- A message with several `xenc:EncryptedKey` elements, one per recipient,
  is refused.
- The tests decrypt assertions encrypted with every allowed cipher, and
  xmlsec1 1.2.39's AES-GCM and RSA-OAEP output decrypted during
  development.

## Alternatives Considered

- **Accept AES-CBC by default for compatibility.** Reopens the CCS 2011 and
  NDSS 2013 attacks for every deployment.
- **Distinct errors for each failure.** Useful for debugging, and exactly
  the oracle the attacks need; the message is uniform and the identity
  provider's logs hold the detail.
- **Implement OAEP with SHA-256 in PHP.** Hand-written RSA padding is
  harder to get right than to wait for the binding.

## References

- W3C, XML Encryption Syntax and Processing Version 1.1, 11 April 2013,
  §4.4, §5.2.1, §5.2.3, §5.2.4, §5.5.2.
- T. Jager, J. Somorovsky, "How to Break XML Encryption", ACM CCS 2011.
- T. Jager, S. Schinzel, J. Somorovsky, "One Bad Apple: Backwards
  Compatibility Attacks on State-of-the-Art Cryptography", NDSS 2013.
- OASIS, saml-core-2.0-os §2.3.4, §6.
- OWASP ASVS 5.0 V11.3.1, V11.3.2, V11.3.3.
