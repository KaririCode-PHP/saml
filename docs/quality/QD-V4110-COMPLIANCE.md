# QD-V4110-COMPLIANCE: kariricode/saml

Quality record of version 2.1.0 against KaririCode Specification 4.11.0 (§29.4).
The gates ran on 2026-12-28 on revision [`b358b1455`](https://github.com/KaririCode-PHP/saml/commit/b358b145562e994382c6da9b54c6566048e30237),
with PHP 8.4.29, the official KaririCode DevKit 1.15.0 (`kcode.phar`, SHA-256
`27d68088e0d467b7c1f2a3349dab10608198415d88ef086192c7b56169a1bc9a`) and the tools locked in `devkit.lock`.
The next commit adds these results and changes nothing else.

- **Status: PASS** (G1, G4 and G5)

**Standards:** Specification 4.11.0; ARFA 1.3 level 1; ASVS 5.0 level 2 (`composer.json`, `extra.kariricode`).

G6, the security gate of §24, runs on the exact commit of the release, so its result cannot be
in this file: the GitHub release carries its evidence.

## Gates (§29.1)

| Check | Command | Budget | Measured | Result |
|---|---|---|---|---|
| Static analysis | `composer phpstan` | level max, no error, no baseline | no error | pass |
| Code style | `composer cs-check` | no file to fix (`@PER-CS3x0`) | 0 of 121 files | pass |
| Complexity | `composer complexity` | budgets of §13, cognitive complexity included | 297 methods within the budgets, 0 accepted | pass |
| Algorithmic cost | `composer perf-audit` | no finding outside the baseline (§13.3) | 88 files, 0 findings, 0 accepted | pass |
| Instruction counts | `kcode perf:cachegrind` | required on the request path or with a stated performance number (§13.4) | none declared: the README states no performance number, and an application runs it on its login and logout endpoints, not on every request (E-078) | not applicable |
| Unit tests | `composer test` | every suite passes; no failure, warning, deprecation or risky test | 549 tests, 3,217 assertions | pass |
| Coverage | `kcode test --coverage` | §19.5: 90% of the domain, 80% overall | lines: 99.91% (1,158 of 1,159), domain 99.88% (852 of 853); branches: 98.05% (1,054 of 1,075), domain 97.98% (824 of 841); counted on a copy of `src/` in which the 49 unqualified calls of functions such as `substr()` have a leading backslash, because PHP 8.4 compiles each of them to two paths and the second one, a function of that name in the namespace, does not exist | pass |
| Mutation | `composer mutation` | MSI and covered-code MSI at least 80% (§19.4) | covered-code MSI 97%, 1,619 mutants, 39 not detected | pass |
| Conformance | `composer test-conformance` | the rules of §29.2 pass | 35 tests, 630 assertions, part of the suite above | pass |
| Type coverage | `composer psalm` | error level 1, no error, no baseline | no error | pass |
| Security | `composer security` | no advisory, no secret, the fail-closed suite passes (§24) | no advisory in the project and toolchain locks, 0 secrets, 232 fail-closed tests | pass |
| Specification | `kcode spec:check` | nothing failed | 8 checks passed, 0 warnings | pass |
| Examples (§17.3) | `kcode docs:examples:run` | every example that is not illustrative runs | 78 run, 1 illustrative | pass |

## Reproduction

[CI run 52432256970](https://github.com/KaririCode-PHP/saml/actions/runs/52432256970) ran every check above except coverage,
which CI does not repeat. Coverage ran on the same revision in a container without network, with PCOV for lines and Xdebug for branches, PHP 8.4.27: `kcode test --coverage`, and PHPUnit with `--path-coverage`. Xdebug 3.4.5 had one correction there, a bounds check that it lacks when a generator resumes and without which it can end the process.

## Not automated

An independent reviewer decided these gates on 2026-12-28, on revision
`b358b145562e994382c6da9b54c6566048e30237`. The reviewer is an AI agent (Claude) that wrote
the correction that limits the size of `ds:SignedInfo` and of a `PrefixList` (commit `b358b1455`; the
coordinating agent read it line by line before it went in) and the wording of the corrections it
asked for, and none of the other changes. Another such agent had reviewed the library in depth before.

| Gate | Decision | What it rests on |
|---|---|---|
| G2, the content: C1–C5 of §17.1, the README rules of §17.2, and whether each document serves its kind (§17.6) | Accepted | This review read the 2.1.0 section of the changelog, the changed parts of the README, SECURITY.md and SPEC-001, and ADR-002, ADR-004, ADR-005 and ADR-008 against the code, and its 14 corrections are in this revision word for word. Each of the four things that 2.1.0 refuses and 2.0.1 accepted is now named in the changelog, in the README under Compatibility and in a decision record, as an exception to Specification 4.11.0 §32.3; the runnable examples pass. |
| G3: a manual review for P0 issues | Accepted, no P0 | No critical defect is known at this revision: ordinary messages are checked in less than a tenth of a second at the default size limit, and in 2,800 generated responses under three policies every login that 2.0.1 accepted and 2.1.0 refuses falls under a refusal that the changelog names. The first decision of this review had held the release, because the work before a signature holds was not limited in every case. The reviewer, an AI agent, wrote the correction, two size limits whose tests fail without it; the coordinator of the release, another AI agent, read it line by line before it was committed. |
| G4: the declared levels have evidence | Accepted | composer.json and the README declare ARFA 1.3 level 1 and ASVS 5.0 level 2, and SECURITY.md maps the ASVS requirements up to that level. Every test that the map and SPEC-001 name exists, and the whole suite passes (549 tests, 232 of them in the fail-closed group). |

This review measured with PHP 8.4.21 and libxml 2.9.14 only, used no message of a commercial identity provider, and ran mutation testing only on the two source files that the last correction changes. A message made to be slow can still take a few seconds of CPU time at the default size limit, and longer when an application raises that limit, as the README says under Limits. A malformed bearer confirmation refuses a login even when another one is valid, and a logout request is not recorded as used. A public issue keeps these points.
