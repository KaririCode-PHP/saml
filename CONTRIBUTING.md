# Contributing

## Gates

```bash
composer install     # from composer.lock: kariricode/exception, kariricode/contract, psr/clock
kcode init           # install the toolchain pinned in devkit.php into .kcode/
composer check       # cs-check, phpstan (max), psalm (1), complexity, perf-audit, the suites, mutation
composer security    # audit of the runtime and the toolchain, secret scan, fail-closed tests
composer sbom        # CycloneDX 1.5 SBOM
kcode assure --profile=fast   # while working: style, analysis, complexity, loop audit
```

[KaririCode Devkit](https://github.com/KaririCode-PHP/devkit) (`kcode`) installs the tools and runs this repository's configs. Install, on PHP 8.4, the release that `.github/workflows/ci.yml` pins by version and SHA-256. Mutation testing needs pcov or Xdebug. `kcode assure --plan` prints the controls `devkit.php` selects for `kcode assure`.

The tests of the group `fail-closed` give a hostile message to each control of SECURITY.md and check that it is refused; run them with `kcode test --group=fail-closed`.

The suites need no service and no key file: `tests/Fixture/Keys` makes RSA and ECDSA key pairs and self-signed certificates at run time, `tests/Support/Idp` plays the identity provider, and `tests/Fixture/Interop` holds responses signed by signxml with their certificates only. Never commit a private key.

## Code rules (KaririCode Specification 4.11.0)

- **Files.** `declare(strict_types=1)`, one type per file, PSR-4, PER Coding Style.
- **Type docblocks.** Each states the domain role, its preconditions, thread-safety and side effects, a usage example and references (§17), and one tier of §32.3. The conformance suite checks the markers.
- **Prohibited.** Zero-argument getters, setters, `toArray()`/`fromArray()`, magic methods, static state, inheritance other than an exception's family base, error suppression with `@`, patterns anchored with `$`, positional arguments in a call of three or more.
- **Immutability.** Every class is final and readonly, but the exceptions and `InMemoryReplayCache` (ADR-004).
- **The standards.** A rule of SPEC-001 cites the section of SAML 2.0, XML Signature 1.1 or XML Encryption 1.1 it follows, and a test checks it.
- **Strictness.** What the package does not implement is refused, never ignored: an algorithm, a transform, a condition, a second assertion. A change that relaxes a check needs an ADR and an attack test that shows what it still refuses.
- **Exceptions.** One final class per code of `SamlCode`, whose private constructor fixes it; one named constructor per rule, in a fixed text that never repeats a URL, an ID or a value the message gave; what varies is typed data. A new code takes the next free number of its range (ADR-006, ADR-007; `ExceptionShapeTest`, `NamedConstructorsTest`). Decryption failures keep one rule and one message (ADR-003).
- **Complexity.** Cyclomatic ≤ 10, cognitive ≤ 15, nesting ≤ 3, parameters ≤ 4 (§13). `tools/complexity-baseline.json` lists accepted breaches with their reasons; it may only shrink.
- **Tests.** Every bug fix ships with a test that fails without it; every security fix, with the attack it stops.

## Decisions and releases

- **ADRs** go in `docs/adr/` with Status, Date, and the sections Context, Decision, Consequences, Alternatives Considered and References, in that order.
- **Commits** follow Conventional Commits.
- **Releases** follow Semantic Versioning. Tags should be signed (`git tag -s`).
