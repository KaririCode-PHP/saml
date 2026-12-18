# QD-V480-COMPLIANCE: kariricode/saml

Quality record against KaririCode Specification 4.8.1 (§29.4), written from
measured runs: the CI run of `main` at `74dc13a13254470437e3c13dffe2c243700c0131`
(2026-12-18), [run 50225167519](https://github.com/KaririCode-PHP/saml/actions/runs/50225167519), on PHP 8.4.29 with
KaririCode Devkit 1.9.0 (`kcode.phar`, SHA-256
`a60e91f4e53086d371afae19967cfca9de83092665de304c2cfe7f8d24176d4b`) and the
tools locked in `devkit.lock`. The component version is 2.0.0, released from this revision.

**Status: PASS** — every §29.1 check that applies ran and passed.

**Standards:** Specification 4.8.1; ARFA 1.3 level 1; ASVS 5.0 level 2 (`composer.json`, `extra.kariricode`).

## Gates (§29.1)

| Check | Command | Budget | Measured | Result |
|---|---|---|---|---|
| Code style | `composer cs-check` | 0 files to fix, @PER-CS3x0 | Found 0 of 121 files to fix | pass |
| Static analysis | `composer phpstan` | level max, 0 errors, no baseline | no errors | pass |
| Type coverage | `composer psalm` | error level 1, 0 errors, no baseline | no errors | pass |
| Complexity | `composer complexity` | §13 budgets | 289 methods within the §13 budgets of the Specification 4.8.0; 0 accepted breaches | pass |
| Algorithmic cost | `kcode perf:audit` | 0 findings outside the baseline | 88 file(s) in 146 ms, 0 finding(s), 0 accepted by the baseline | pass |
| Instruction counts | `kcode perf:cachegrind` | the declared benchmarks against their baseline | none declared: the README states no performance number, and the component is not on the request path: an application runs it on its login and logout endpoints, not on every request it serves (E-078) | not applicable |
| Unit tests | `composer test` | every suite passes, none skipped; failOn* set | 501 tests, 3042 assertions | pass |
| Mutation | `composer mutation` | MSI and covered MSI ≥ 80% | covered-code MSI 97%, mutation code coverage 100%, 36 escaped | pass |
| Security | `composer security` | no advisory; secret scan clean | no advisory, secret-scan: 0 finding(s) | pass |
| Specification | `kcode spec:check` | 0 failed | passed (7 passed, 1 warning(s), 0 failed, 0 incomplete) | pass |
| Examples (§17.3) | `kcode docs:examples:run` | 0 failed | 9 examples: 9 passed, 0 failed, 0 illustrative not run. | pass |
| SBOM | `composer sbom` | a CycloneDX 1.5 document | 114 components (3 runtime, 0 development, 112 toolchain), 0 unresolved requirements | pass |

PHPStan and Psalm run without a baseline, and the complexity baseline
(`tools/complexity-baseline.json`) and the `perf:audit` baseline are empty.
Every line of `src/` is covered by the tests that name its class; two
defensive branches that a valid key or the screen before parsing make
unreachable carry `@codeCoverageIgnore`. Mutation testing runs over the
unit suite. The mutants that escaped while the suite was written pointed at
missing cases — a logout message without issuer or destination, white
space between conditions, a bearer confirmation without data before one
that holds, an encryption key listed before the signing key, `UTF-8` in
upper case, AES-CBC paddings of one byte and of a block, an `=` left raw in
a query — which were added, or at redundant code, which was removed. In
2.0.0 the mutants of the rules that share a code (the bearer confirmations,
the subject, InResponseTo) pointed at refusals checked only by their code;
`LoginResponseTest::theRefusalNamesItsRule` now checks the rule of each.
The 36 that escape are equivalent: limits whose exact value changes no
outcome (the 1 KiB inflate step, the PEM line length), defensive checks on
values OpenSSL and libxml always return, namespace declarations libxml would
add anyway, and decryption failures that end in the same uniform exception.

## The documents

| Document | Edition | Checked by |
|---|---|---|
| SAML 2.0 Core, §2, §3.2, §5, §6 | OASIS Standard, 15 March 2005 | `LoginResponseTest`, `SignatureVerifierTest`, `AssertionDecrypterTest` |
| SAML 2.0 Bindings, §3.4, §3.5 | same | `RedirectBindingTest`, `PostBindingTest` |
| SAML 2.0 Profiles, §4.1, §4.4 | same | `LoginResponseTest`, `ServiceProviderTest` |
| SAML 2.0 Metadata | same | `MetadataTest` |
| XML Signature 1.1, Exclusive Canonicalization 1.0 | W3C, 11 April 2013; 18 July 2002 | `SignatureVerifierTest`, `InteropTest` (signxml 5.4.0) |
| XML Encryption 1.1 | W3C, 11 April 2013 | `AssertionDecrypterTest` |

## Reproduction

CI repeats every row above on each push to `main` and on pull requests,
and runs the suites on PHP 8.5 with the lowest dependencies.

## Not automated

Open, not scored (E-006):

- G2: the content criteria C1–C5 of the documentation, beyond the examples
  that run.
- G3: a manual review for P0 issues.
- The coverage floors of §19.5: CI does not publish a coverage report.
- Interoperability with xmlsec1 1.2.39 — its signatures of the service
  provider's messages and its AES-GCM and RSA-OAEP encryption of an
  assertion — was checked by hand during development; the suite keeps the
  signxml fixtures only, since an encryption fixture would need a committed
  private key.

## Open items

| Item | Owner |
|---|---|
| Signed tag for the release (§32.2) | author |
