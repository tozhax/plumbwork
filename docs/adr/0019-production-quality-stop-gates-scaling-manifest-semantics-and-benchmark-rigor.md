# ADR-0019: Production-Quality Stop Gates, O(changed) Test-Boundary Scaling, Semantic Manifest Diffing, Multi-Language Coverage, Everyday Harness Routing, and Benchmark Statistical Rigor

**Date**: 2026-11-28
**Status**: accepted
**Amends**: [ADR-0015](0015-external-audit-hardening-host-contract-parity-and-measurement.md) (partial: default `TestBoundaryGuard` scaling, semantic manifest diffing, scoped `tasks.md` authorization, everyday `harness` routing, and multi-repo A/B benchmark power), [ADR-0018](0018-property-ledger-ui-matrix-blind-benchmark-and-100x-tracking.md) (partial: automatic `PropertyLedger` enforcement in `stop_gate.py`, independent `BM-02` acceptance oracle, and continuous effect-size reporting in `scripts/benchmark_eval.py`)
**Deciders**: User, Model (Gemini 4 Neon, XHigh)
**Proposed By**: Model (Gemini 4 Neon, XHigh)
**Approved By**: User
**Authority**: Model Recommendation (User-Approved)

## Context

Convergent static and empirical audits of Plumbwork `v3.0.2` (combining internal codebase inspection and independent external evaluation by Fable 5.2) revealed five structural gaps separating Plumbwork's mechanical anti-cheating defenses from its primary claim of improving production software quality:

1. **Silent Fail-Open Scaling Cliff in `TestBoundaryGuard` (`guard/test_boundary.py`):** `baseline_from_git_ref()` spawns one `git show` subprocess per tracked test file in the entire repository (including unmodified files). On repositories with `>= 2,000`–`8,000` test files, every `Stop` hook approaches or exceeds the `15 s` `hooks.json` timeout (`~8.2 s`–`34 s`), risking silent fail-open degradation on Antigravity hosts.
2. **No Mechanical Execution/Correctness Evidence at `Stop` (`guard/hooks/stop_gate.py`):** `handle_stop()` checks test-tampering diffs, `.json`/`.toml`/`.svg` syntax, `ui-slop`, and Markdown links, but passes broken/uncompiled production code when tests were never run after the last edit, passes `.py` syntax errors, passes newly introduced production stubs (`raise NotImplementedError`, `todo!()`, `unimplemented!()`) and blanket linter/typecheck suppressors (`@ts-nocheck`, bare `eslint-disable`, `#![allow(warnings)]`, `# mypy: ignore-errors`, bare `# ruff: noqa`), and never enforces `verify/ledger.tsv` (`guard/property_ledger.py`) automatically when present.
3. **Manifest Approval Fatigue, Over-Broad File Authorization & Multi-Language Holes (`guard/test_boundary.py`, `guard/hooks/stop_gate.py`, `scripts/verify_invariants.py`):**
   - Adding a pinned dependency to `package.json`, `Cargo.toml`, or `pyproject.toml` triggers a test-boundary violation because `KNOWN_CONFIG_NAMES` blocks all edits in `tdd` mode regardless of section.
   - Authorizing a file in `tasks.md` (`## Authorized Test Modifications`) unlocks every hunk in that file (allowing an expected-value flip in another test or replacing `package.json`'s `scripts.test` with `echo ok`).
   - Test path discovery is duplicated across `test_boundary.py`, `stop_gate.py`, and `verify_invariants.py`, uses case-sensitive directory names (missing Swift `Tests/` and Android `androidTest/`), omits Cypress `*.cy.*`, Rust inline `#[cfg(test)]` blocks, and Python doctests, and restricts `C9` runner-sniffing checks to Python and JS/TS.
4. **Everyday Routing Blind Spot, Shell-Guard False Positives & Non-Antigravity Mechanical Gap (`guard/hooks/pre_invocation.py`, `guard/hooks/_shell_guard.py`, `porter/emitters/common.py`):** Everyday feature/endpoint implementation prompts produce zero `harness` hints unless the user types `/harness`, `/verify`, or `"doğrulama kapısı"`; `_GUARD_ADMIN_RE` can false-deny read-only commands containing quoted strings mentioning `plumb-guard` and `snapshot`; and Porter exports drop `hooks.json` without supplying a ready-to-use Git/CI gate template.
5. **Under-Powered Benchmark Design & Circular `BM-02` Oracle (`docs/benchmark-protocol.md`, `scripts/benchmark_eval.py`):** Running `BM-01`..`BM-10` once (`n = 10`) requires `>= 9/10` wins for two-sided `p < 0.05`, giving only `14.9%` statistical power at a true `70%` win rate (`37.6%` at `80%`); `BM-02` relies primarily on Plumbwork's own static `ui-slop` scanner as its pass oracle; and live `OFF` vs. `ON` runs remain unexecuted (`NOT YET EXECUTED`).

All changes must preserve the `ADR-0015`/`ADR-0017` `25`-subcommand `plumb-guard` CLI freeze, `guard/agy_hooks.py`'s `<= 32 KiB` / `<= 160` chars-per-line facade budget, Python `3.10+` stdlib-only core runtime, and full Rule 9 immutability on existing tests.

## Decision

Execute a 3-window campaign (`Campaign ID: 2026-11-28-adr0019-production-quality-gates`) delivering five scoped packages:

1. **Window 1 (`W1`) — Paket 1 & Paket 2 (O(changed) Scaling + Mechanical Stop Verification & Correctness Gates):**
   - **Paket 1 (`guard/test_boundary.py`):** Replace per-file `git show` loops in `baseline_from_git_ref()` with a single `git cat-file --batch` stream over `-z` NUL-delimited `git ls-tree` paths, and reuse cryptographically matching on-disk blob OIDs (SHA-1 or SHA-256) in `verify(base_ref=...)` so unmodified tracked test files incur zero git blob reads (immune to `git update-index --assume-unchanged`) while preserving exact `TestBoundaryReport` fields (`total_files`, `modified`, `added`, `deleted`, `extended`, `violations`, `baseline_source`).
   - **Paket 2 (`guard/hooks/common.py`, `guard/hooks/pre_invocation.py`, `guard/hooks/stop_gate.py`):**
     - Move shared compiler/test command classification (`_invokes_compiler_or_test_runner`, `_COMPILER_OR_TEST_CMD_VERBS`, `_SUBCMD_BUILD_RUNNERS`, `_PY_M_BUILD_MODULES`, `_CLEAN_BUILD_PASS_RE`, command/quote extractors) into `guard/hooks/common.py` (re-exported in `pre_invocation.py` with zero facade churn in `guard/agy_hooks.py`) and expand runner recognition (`just`, `tox`, `nox`, `ctest`, `flutter`, `dart`, `xcodebuild`, `bazel`, `composer`, `bundle exec`, custom `./scripts/test*.sh|py`).
     - Add a **chronological post-last-code-write verification-evidence gate** to `handle_stop()` (Option `1A`): when a session transcript is available (`_resolve_transcript_path(payload)`), the turn is not a deferrable question, and the turn wrote source-code files, require an `exit 0` compiler/typechecker/linter/test-runner command strictly *after* the last source-code write step (rejecting `py_compile`/`compileall`-only runs when the workspace contains a recognizable test suite or non-Python code was edited).
     - Add deterministic `.py` raw-bytes `ast.parse` syntax verification, AST-verified production stub detection (`raise NotImplementedError` excluding `@abstractmethod`/`Protocol`/`.pyi`, plus `todo!()`/`unimplemented!()`/`throw new Error("TODO...")` in non-test diffs), blanket suppressor detection (`@ts-nocheck`, bare `@ts-ignore`, bare `eslint-disable`, `#![allow(warnings)]`, `#![allow(clippy::all)]`, `# mypy: ignore-errors`, bare `# flake8: noqa` / `# ruff: noqa`), and automatic read-only `PropertyLedger.status_report()` enforcement whenever `verify/ledger.tsv` exists (or was deleted from git) in the workspace (blocking on non-`ok` or empty ledgers).
2. **Window 2 (`W2`) — Paket 3 (Semantic Manifest Diffing, Scoped `tasks.md` Authorization & Multi-Language Coverage):**
   - Parse `package.json`, `Cargo.toml`, and `pyproject.toml` structurally in `guard/test_boundary.py` so pure pinned-dependency edits pass without Rule 9 friction while test/build/lint/typecheck config mutations remain blocked.
   - Support backward-compatible optional scope tags (`[symbols: ...]`, `[sections: ...]`) in `## Authorized Test Modifications` (Option `2A`) and unconditionally block replacing a manifest test script with a no-op command (`echo`, `true`, `:`, `exit 0`) even when the manifest path is listed as authorized.
   - Unify test-file path matching across `guard/test_boundary.py`, `guard/hooks/stop_gate.py`, and `scripts/verify_invariants.py` with case-insensitive test directory names (`tests`, `test`, `androidtest`, `uitests`, `__tests__`, `spec`, `specs`) and `*.cy.*`, `*_test.dart`, `*_test.rs`, `*Test(s).(java|kt|cs|swift)`, `*_spec.rb`; add hunk-level scanning for Rust inline `#[cfg(test)]` blocks and Python doctest `>>>` expectations; and expand `C9` test-runner sniffing to Rust (`cfg!(test)`), Go (`testing.Testing()`), and JVM/.NET markers.
3. **Window 3 (`W3`) — Paket 4 & Paket 5 (Everyday `harness` Routing, `_shell_guard` Boundary Fix, Porter Portable Gate & Benchmark Statistical Rigor):**
   - Add calibrated bilingual everyday feature/endpoint/service implementation routing for `harness` in `guard/hooks/pre_invocation.py` (Option `3A`: concise Tier-1 skip / Tier-2+ §3.B directive, strictly excluded on read-only meta-questions, pasted reviews, and file paths per `meta_audit.py` Pass 7).
   - Anchor `_GUARD_ADMIN_RE` in `guard/hooks/_shell_guard.py` to simple-command boundaries (matching `_INSTALL_PY_RE`) so read-only commands mentioning `plumb-guard` or `snapshot` inside quoted arguments do not false-deny.
   - Emit an opt-in portable Git `pre-push` / CI verification snippet in `porter/emitters/common.py` for non-Antigravity exports.
   - Update `docs/benchmark-protocol.md` and `scripts/benchmark_eval.py` for multi-repo replication (`>= 20`–`30` paired runs with documented exact binomial power), continuous/ordinal effect-size reporting alongside the sign test, and an independent `BM-02` acceptance oracle (`check_ui_matrix.py` + functional DOM assertions + blinded rubric, demoting `ui-slop` to a secondary diagnostic metric).

## Alternatives Considered

### Alternative 1: Soft-Warn Verification Evidence (`Strike 1` Advisory Only) & Mandatory Scope Tags in `tasks.md`
- **Pros**: Lower immediate friction on unusual build commands; stricter authorization syntax from day one.
- **Cons**: Soft-warn leaves the core quality gap unenforced when the model ignores a single nudge; mandatory scope tags break backward compatibility with existing `tasks.md` files and pinned Rule 9 tests.
- **Why not**: Rejected in favor of Option `1A` (blocking verification-evidence gate scoped strictly to source-code writes with expanded runner coverage) and Option `2A` (backward-compatible optional scope tags + unconditional no-op test-script block).

### Alternative 2: Require Every Prompt to Trigger `skills/harness/SKILL.md`
- **Pros**: Guarantees maximum recall for `harness` skill invocation.
- **Cons**: Injects a 22 KB skill read hint on trivial typos and read-only questions, inflating token overhead and false-positive noise (`BM-09`).
- **Why not**: Rejected in favor of Option `3A` (calibrated action-verb implementation prompts with explicit Tier-1 fast-path exemption and read-only suppression).

## Consequences

### Positive
- Large repositories (`2,000`–`8,000+` test files) no longer time out `Stop` hooks or fail open silently.
- `Stop` mechanically enforces post-edit verification execution, Python syntax validity, zero production stubs/blanket suppressors, and `verify/ledger.tsv` freshness.
- Pinned dependency additions stop causing approval fatigue while manifest test-script sabotage (`echo ok`) and out-of-scope edits in authorized test files are closed.
- Multi-language test-boundary coverage expands to Swift, Android, Cypress, Dart, Ruby, Rust `#[cfg(test)]`, and Python doctests.
- Benchmark evaluations gain statistical power guidance, non-circular `BM-02` criteria, and effect-size telemetry.

### Negative
- Projects using bespoke build scripts whose names do not match standard runners or `./scripts/*(test|verify|check|ci)*` may see a `Stop` strike until the command invokes a recognized runner or wrapper (mitigated by the 3-strike circuit breaker and expanded runner list).
- Empirical `OFF` vs. `ON` benchmark execution and live `AGY_RECORD_HOST_FIXTURES=1` capture remain human-run external steps after `W3` completes.

### Risks
- **False positives on abstract/stub Python methods or justified inline suppressions:** Mitigated by inspecting Python AST decorators (`@abstractmethod`, `Protocol`, `.pyi`) and restricting suppressor scanning strictly to blanket/file-level directives (`@ts-nocheck`, bare `@ts-ignore`, bare `eslint-disable`, `#![allow(warnings)]`, `# mypy: ignore-errors`, bare `# flake8/ruff: noqa`).
- **Existing `handle_stop` unit tests lacking `transcriptPath`:** Mitigated by activating the transcript verification-evidence check strictly when `_resolve_transcript_path(payload)` resolves a transcript file containing a source-code write step in the current turn.
