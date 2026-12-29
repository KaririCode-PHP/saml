# ADR-004 — The Web Browser SSO Profile and Replay

**Status:** Accepted; since 2.1.0 every bearer confirmation is read (rules 12 and 15)
**Date:** 2026-12-17

## Context

A valid signature says who wrote an assertion, not that it is meant for
this service provider, now, once. The Web Browser SSO profile (SAML
profiles §4.1.4) lists what the service provider must check; skipping one
of them is enough to log in with an assertion issued for another service,
an old one, or one already used.

## Decision

`LoginResponseReader` and `AssertionReader` apply the rules in this order,
and any failure throws:

1. The root is a `samlp:Response` with an `ID`, `Version="2.0"` and a UTC
   `IssueInstant`.
2. The response's own signature, when it has one, verifies (ADR-002).
3. `Destination` is the assertion consumer service; a signed response must
   carry it (SAML bindings §3.5.5.2).
4. The response's `Issuer`, when present, is the identity provider, in the
   entity format or without format.
5. The top-level status is Success; otherwise the status codes are kept on
   the exception (`statusCodes`).
6. `InResponseTo` is the ID of the pending request. Without a pending
   request the response is unsolicited: refused unless the policy allows
   it, and then it must answer no request.
7. The **document** holds exactly one assertion, plain or encrypted —
   counted everywhere, not just among the response's children, so no
   second assertion hides in an extension or an advice.
8. An encrypted assertion is decrypted (ADR-003); a plain one is refused
   when the policy wants encryption.
9. The assertion is signed when the policy wants signed assertions, when
   the response is unsigned, or when it was encrypted with AES-CBC.
10. The assertion has an `ID`, `Version="2.0"`, a UTC `IssueInstant` and
    the identity provider as `Issuer`.
11. The subject is a `saml:NameID` with text; `saml:EncryptedID` and
    `saml:BaseID` are refused.
12. A bearer `SubjectConfirmation` holds: its `Recipient` is the consumer
    service, it has `NotOnOrAfter` in the future (with the clock skew) and
    no `NotBefore`, and its `InResponseTo` matches the response's
    (profiles §4.1.4.2). One that holds is enough, but every one is read: a
    malformed one refuses the login wherever it stands.
13. `saml:Conditions` is present; `NotBefore` and `NotOnOrAfter` hold with
    the clock skew; every condition is one the service provider evaluates —
    `AudienceRestriction`, `OneTimeUse`, `ProxyRestriction` — and at least
    one `AudienceRestriction` exists, each naming this service provider
    (core §2.5.1).
14. An `AuthnStatement` exists, with an `AuthnInstant`, and its
    `SessionNotOnOrAfter`, when present, is in the future.
15. The assertion ID is consumed in the `ReplayCache` until the latest
    `NotOnOrAfter` of the conditions and of the confirmations that hold, plus
    the clock skew (profiles §4.1.4.5); a second use is `Replayed`.

The relay state must equal the pending request's; the clock skew is at
most 300 seconds (120 by default). Instants are UTC `xs:dateTime` with the
`Z`, fractions of a second dropped.

`ReplayCache` is a contract with one method, an atomic "add if absent".
`InMemoryReplayCache`, the one mutable class of the package, serves tests
and single long-running workers; deployments share one store.

## Consequences

- The checks are in one place and in a fixed order, each with its own
  code, so a refusal tells the operator which rule failed.
- `OneTimeUse` needs nothing more: every assertion is used once.
- 2.0.1 stopped at the first confirmation that held. An assertion with a later
  end in another confirmation could be used again after the cache had dropped
  it, so 2.1.0 reads them all. An assertion whose later confirmation holds two
  `SubjectConfirmationData` (SAML_4805), or names this service with an instant
  that is not UTC (SAML_4811), is therefore refused, which 2.0.1 accepted.
  Refusing it within 2.x is an exception to Specification 4.11.0 §32.3, made
  for security.
- An identity provider that sends `NotBefore` on a bearer confirmation, or
  an assertion without audience restriction, is refused; both break the
  profile.
- A deployment on several servers must implement `ReplayCache` on a shared
  store; with `InMemoryReplayCache` under PHP-FPM, replay protection is
  per request, which is none.

## Alternatives Considered

- **Count only the response's direct assertions.** Leaves room for an
  assertion inside an extension or an advice that a careless reader finds.
- **Make audience restriction optional.** SAML core allows conditions
  without one; an assertion without audience can be replayed to any
  service provider that trusts the same identity provider.
- **Store replayed IDs for a fixed time.** Either too short, reopening the
  window, or longer than needed.

## References

- OASIS, saml-profiles-2.0-os §4.1.4.2, §4.1.4.3, §4.1.4.5.
- OASIS, saml-core-2.0-os §2.3.3, §2.4.1, §2.5.1, §2.7.2, §3.2.2.
- OASIS, saml-bindings-2.0-os §3.5.5.2.
- OWASP ASVS 5.0 V9.2.1, V9.2.3.
