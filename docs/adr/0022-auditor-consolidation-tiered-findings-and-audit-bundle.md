# ADR-0022: Auditor Consolidation, Severity-Tiered Findings, Selective Tier-3 Dispatch, and Mechanical `code-map audit-bundle`

**Date**: 2026-12-02
**Status**: accepted
**Amends**: [ADR-0004](0004-mcp-hook-policy-subagent-dual-read-and-system-package-init.md) (partial: read-only subagent catalog consolidated from `10 -> 9` agents while preserving `read_file`-only Antigravity allowlists), [ADR-0011](0011-governance-templates-rust-harden-and-simplicity-auditor.md) (partial: `simplicity-auditor` becomes part of the always-on Tier-3 core alongside `test-adequacy-auditor` and `silent-failure-hunter`), [ADR-0013](0013-swarm-orchestrator-hook-isolation-modularity-and-guard-hardening.md) (partial: extends portable `plumb-guard code-map` with deterministic `audit-bundle` subcommand), [ADR-0015](0015-external-audit-hardening-host-contract-parity-and-measurement.md) & [ADR-0017](0017-plumbwork-rebrand-and-ui-refinery-separation.md) (preserves the `25`-top-level-subcommand `plumb-guard` freeze, `5`-emitter Porter freeze, `guard/__init__.py` exports, and `guard/agy_hooks.py <= 32,768` B / `<= 160` chars-per-line budgets while updating subagent count `10 -> 9`)
**Deciders**: Human Operator (`tugay`), Plumbwork Maintainers
**Proposed By**: Model (Gemini 4 Neon, XHigh)
**Approved By**: User
**Authority**: User Constraint (ratified 4 architectural decisions including Option A tiered finding cap) & Model Recommendation

## Context

Plumbwork's read-only auditor architecture (`agents/*.md`, `tools: [read_file]`) accumulated four structural friction points as the harness scaled to `10` subagents (`8` auditors + `build-error-resolver` + `research`): (1) read-only auditors cannot execute `git` or shell search, forcing parent sessions to hand-assemble unified diffs, bounded untracked file slices, AST callers, and candidate test coordinates, which created recurring consumer/caller blind spots whenever manual assembly was incomplete; (2) `consistency-auditor` and `specification-gap-auditor` operated over the same formal specifications, ADRs, state machines, and Pre-Code Plan Gate targets, doubling prompt overhead without clean ownership separation; (3) every auditor enforced a flat `"Return at most 15 verified findings"` cap that risked silently dropping `CRITICAL` or `HIGH` defects behind 15 lower-severity or duplicated-root-cause rows; and (4) unconditional Tier-3 fan-out across all `8` auditors multiplied diff input tokens by ~`8×` even on internal refactors touching no security, contract, specification, or governance seams, while `silent-failure-hunter` and `security-boundary-verifier` overlapped ambiguously on silent authorization bypasses. The decision-driving constraint is **eliminating silent `CRITICAL`/`HIGH` truncation and read-only caller blind spots while reducing Tier-3 token multiplication and preserving `ADR-0015`/`ADR-0017` surface freezes (`25` top-level `plumb-guard` subcommands, `guard/__init__.py` untouched, `guard/agy_hooks.py <= 32,768` UTF-8 bytes and `<= 160` chars/line, Python `3.10+` stdlib-only core, fail-closed secret redaction with `0` leaked bytes, and `GEMINI.md` Rule 9 test immutability)**.

## Decision

We harden Plumbwork's read-only auditor architecture through four coordinated changes:

1. **Mechanical `plumb-guard code-map audit-bundle` (`scripts/code_map.py`):**
   - Add an `audit-bundle` subcommand inside `scripts/code_map.py` (invocable from any workspace via existing passthrough `plumb-guard code-map audit-bundle [--repo .] [--base-ref HEAD] [--out <path>] [--max-slice-bytes 51200] [--max-slice-lines 250] [--format markdown|json] [--json]`), keeping `guard/cli.py` frozen at `25` public top-level subcommands and leaving `guard/__init__.py` unchanged.
   - Deterministically produce Field 2 of the Zero-Reasoning Contract Injection (`skills/harness/references/multi-agent-orchestration.md` §2):
     - **(a) Exact Unified Diff:** `git diff --no-color <resolved_base> --` (resolving `<base_ref>` via `git merge-base <base_ref> HEAD` for non-`HEAD` branch refs so dirty working-tree changes are included without duplicating hunks, and automatically falling back to `git diff --cached` + unstaged `git diff` on an unborn `HEAD`). Secret-named diff paths (`.env*`, `*.pem`, `*.key`, etc.) emit metadata-only redaction markers with zero content bytes; `--base-ref` values starting with `-` are rejected to prevent git option injection.
     - **(b) Bounded Plain-Text Non-Secret Untracked Slices:** Enumerate via `git ls-files --others --exclude-standard -z` using `lstat` / `O_NOFOLLOW`. Binary, oversized (`> --max-slice-bytes`, default `51,200` B), vendor/build directory, symlink, non-regular, and secret-named (`.env*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa*`, `id_ed25519*`, `credentials.json`, etc.) files record path, byte size, and status only with **zero content bytes**; eligible plain-text files emit up to `--max-slice-lines` (default `250`) lines with an explicit `truncated_lines` count.
     - **(c) Changed Symbols, AST Callers & Candidate Tests:** Reuse `scripts/code_map.py`'s `build_code_index` in a single repository walk (`O(N)` files) plus deleted-symbol diff scanning to report changed/removed symbols, AST-verified `production_callers`, `test_callers`, `non_call_references`, and candidate test file coordinates (via AST test callers, modified test files, filename stem matches, and bounded test import/symbol scans), plus explicit `index_completeness` reporting for parse errors or unsupported languages.
     - **(d) Diff-Profile Flags & Mandatory Auditor Recommendation:** Emit `touched_files`, `added_lines`, `deleted_lines`, `net_lines`, `changed_lines`, `tier_recommendation` (`None` / `Tier 1` / `Tier 2` / `Tier 3`), boolean profile flags (`security`, `contract`, `spec`, `governance`) with exact `trigger_reasons`, `tier3_mandatory_auditors`, and `recommended_auditors`.
   - **Operational SLAs:** Pure Python `3.10+` stdlib, zero LLM tokens, `15 s` git subprocess timeout, `0` leaked secret bytes, symlink-safe atomic `--out` writes, and single-pass AST indexing completing in `<= 2 s` median on typical repositories (`<= 200` source files).

2. **Auditor Consolidation (`consistency-auditor` + `specification-gap-auditor` -> `spec-consistency-auditor`, `10 -> 9` Agents):**
   - Create `agents/spec-consistency-auditor.md` combining all non-overlapping verification vectors from both retired profiles: axiomatic contradictions & ADR alignment, `Claims to Falsify`, broken cross-references & undefined terms, state-machine/lifecycle cycles & 4-point transition completeness, register/counter mismatches, vagueness filter requiring measurable metrics (SLA/p99/QPS/error budget), omissions/missing error states, unhandled edge cases gated by the Pre-Code Plan Gate `YAGNI` Brake, and doc-to-code payload parity scoped explicitly apart from `contract-change-auditor`.
   - Retire `agents/consistency-auditor.md` and `agents/specification-gap-auditor.md` (`10 -> 9` total agents; `8 -> 7` read-only auditors alongside `build-error-resolver` and `research`).
   - Preserve MIT attribution in `THIRD_PARTY_NOTICES.md` (`bmad-code-org/BMAD-METHOD`), synchronize all active hooks (`guard/hooks/{common.py,pre_invocation.py,pre_tool_use.py}`), skills (`harness`, `audit`, `rustify`, `upstream-auditor`), `GEMINI.md`, `README.md`, `porter/analyzer.py`, and `.harness/manifest.json`.
   - Guarantee safe host upgrade pruning in `install.py` and `guard/cli.py` via `RETIRED_AGENT_FILES` and `can_retire_legacy_harness_agent_file` (`guard/environment.py`): retired agent files tracked in `install_receipt.json`, dangling repo symlinks, or verified Plumbwork-provenance copies move cleanly to `backups/` on upgrade while custom user-authored files in `~/.gemini/config/agents/` remain untouched.

3. **Option A Severity-Tiered Finding Policy Across All `7` Auditors & `multi-agent-orchestration.md`:**
   - Replace flat `"at most 15 verified findings"` caps uniformly across all `7` auditors (`security-boundary-verifier`, `silent-failure-hunter`, `test-adequacy-auditor`, `contract-change-auditor`, `simplicity-auditor`, `spec-consistency-auditor`, `meta-auditor`), `skills/harness/references/multi-agent-orchestration.md` §2, and `skills/audit/SKILL.md` §3.C:
     1. **`CRITICAL` and `HIGH` findings are uncapped:** never truncated, dropped, or displaced.
     2. **Strict severity sort (`CRITICAL -> HIGH -> MEDIUM -> LOW -> INFO`) and mandatory root-cause grouping** (`primary file:line (+N sites: file2:L10, file3:L22)`).
     3. **Soft cap on lower severities (`MEDIUM`/`LOW`/`INFO` `<= 15` rows by default)** without displacing `CRITICAL`/`HIGH`, paired with a mandatory overflow line whenever `<k> > 0` lower-severity findings are omitted (unless `"expand all"` is requested):
        `TRUNCATED: +<k> lower-severity findings omitted (<m> MEDIUM, <l> LOW, <i> INFO) — pass "expand all" to inspect.`
     4. **Deterministic header contract:** `FINDINGS: <reported>/<total> (<c> CRITICAL, <h> HIGH, <m> MEDIUM, <l> LOW, <i> INFO)` (or `FINDINGS: 0` / `No verification gaps found.` / `No contract breaks found.` when zero).

4. **Tier-3 Diff-Profile Selective Auditor Dispatch Matrix & Security/Silent-Failure Boundary:**
   - Replace unconditional all-auditor Tier-3 dispatch across `GEMINI.md` §3, `skills/harness/SKILL.md` §1 & §5.A, `skills/harness/references/multi-agent-orchestration.md` §1–3, `skills/audit/SKILL.md`, and `guard/hooks/pre_invocation.py` with a deterministic matrix driven directly by `plumb-guard code-map audit-bundle`:
     - **Always-on Tier-3 Core (3):** `test-adequacy-auditor`, `simplicity-auditor`, `silent-failure-hunter`.
     - **Conditional Mandatory Lenses:**
       - `+ contract-change-auditor` (`contract=true`: public API/types/CLI/config/wire formats/DB migrations),
       - `+ security-boundary-verifier` (`security=true`: auth/crypto/storage/financial/network/parsers/SQL/shell/Rust `unsafe`/FFI),
       - `+ spec-consistency-auditor` (`spec=true`: formal specs/ADRs/multi-doc contracts/state machines/Pre-Code Plan Gate/safety cores),
       - `+ meta-auditor` (`governance=true`: Rule 17 Plumbwork harness/governance/customization edits).
   - **Explicit `silent-failure-hunter` vs. `security-boundary-verifier` Ownership Boundary:** `silent-failure-hunter` owns general swallowed exceptions, empty catches, inadequate error logging, dangerous fallback returns, missing timeouts/rollbacks, and unexecuted negative checks; `security-boundary-verifier` owns authorization/privilege-bypass silent failures (`200 OK` on denied access, swallowed auth exceptions falling through into privileged branches) alongside IDOR, injection, SSRF, TOCTOU, token integrity, and Rust `unsafe` boundaries.

## Alternatives Considered

### Alternative 1: Add a 26th Top-Level `plumb-guard audit-bundle` Subcommand
- **Pros**: Shorter invocation (`plumb-guard audit-bundle` instead of `plumb-guard code-map audit-bundle`).
- **Cons**: Breaks the `ADR-0015`/`ADR-0017` `25`-subcommand Guard CLI freeze, expands `guard/cli.py`, `guard.py`, `README.md` CLI inventory, shell completions, and packaging parity checks, and duplicates `code_map.py`'s AST index discovery path.
- **Why not**: Rejected because the `25`-subcommand freeze is a binding architectural constraint and `audit-bundle` directly composes `code_map.py`'s existing AST index, caller matcher, and file-walker primitives.

### Alternative 2: Keep a Flat 15-Finding Cap or Remove All Caps Completely (Including `LOW`/`INFO`)
- **Pros**: Flat 15-cap keeps output strictly bounded; removing all caps prevents every possible truncation.
- **Cons**: A flat 15-cap violates fail-closed safety by allowing 15 `MEDIUM`/`INFO` style items or duplicated sites to silently hide a `CRITICAL` security or contract defect; uncapping `MEDIUM`/`LOW`/`INFO` floods parent context windows with dozens of minor nits on large diffs.
- **Why not**: Rejected on decision-driving safety and context-budget criteria; Option A guarantees zero `CRITICAL`/`HIGH` loss while bounding lower-severity noise via root-cause grouping, a `<= 15` lower-severity soft cap, and an explicit `TRUNCATED: +<k>` counter.

### Alternative 3: Keep `consistency-auditor` and `specification-gap-auditor` Split and Dispatch All 8 Auditors Unconditionally on Tier 3
- **Pros**: Zero churn to legacy tests, hooks, or installed agent files.
- **Cons**: Perpetuates ~`8×` diff input token multiplication on routine Tier-3 internal refactors and forces dual fresh-context dispatches (`consistency-auditor` + `specification-gap-auditor`) over identical specification/ADR/plan inputs.
- **Why not**: Rejected because merging overlapping spec/consistency lenses into `spec-consistency-auditor` and gating conditional lenses on mechanical diff-profile flags cuts Tier-3 fan-out from `8` down to `3–7` (`3` core on internal refactors, up to `7` only when all four conditional domains trigger) without weakening any Critical Exception.

## Consequences

### Positive
- Read-only (`tools: [read_file]`) auditors receive deterministic unified diffs, bounded plain-text non-secret untracked slices, AST callers, candidate test coordinates, and diff-profile metadata from a single zero-token `plumb-guard code-map audit-bundle` call.
- Zero `CRITICAL` or `HIGH` auditor findings can ever be silently dropped behind a flat row cap, and lower-severity overflows are explicitly declared with exact per-severity counts.
- Agent inventory shrinks from `10` to `9` (`8 -> 7` auditors), eliminating spec/consistency dispatch duplication while retaining `Claims to Falsify`, the Pre-Code Plan Gate `YAGNI` Brake, and MIT attribution.
- Tier-3 diff-profile selective dispatch lowers auditor token overhead on non-security/non-spec/non-governance changes while keeping every Critical Exception mandatory.
- Preserves `ADR-0015`/`ADR-0017` surface freezes (`25` top-level `plumb-guard` subcommands, `5` Porter emitters, untouched `guard/__init__.py`, and `guard/agy_hooks.py <= 32,768` B).

### Negative
- Existing hosts upgrading from `v3.2.3` retire `agents/consistency-auditor.md` and `agents/specification-gap-auditor.md` (moved non-destructively into `backups/`) and adopt `agents/spec-consistency-auditor.md`.
- Pre-existing unit tests asserting `10` agents or legacy names (`consistency-auditor`, `specification-gap-auditor`) require explicit Rule 9 operator authorization (`## Authorized Test Modifications` in `tasks.md`) to transition to `9` agents and `spec-consistency-auditor`.
- Diff-profile heuristics (`security`, `contract`, `spec`, `governance`) are conservative by design and may occasionally trigger a conditional lens when a path or changed line matches a security/contract keyword in comments or tests (safe false-positive bias; parent may inspect `trigger_reasons`).

### Risks
- **Secret leakage through untracked or staged files in `audit-bundle`:** Mitigated by checking secret path patterns via `lstat` before opening files, redacting secret-named unified diff hunks, opening files with `O_NOFOLLOW | O_NONBLOCK`, rejecting symlinks/non-regular files, and verifying zero leaked bytes in hermetic unit tests.
- **Accidentally deleting custom user agents during upgrade pruning:** Mitigated by `can_retire_legacy_harness_agent_file` in `guard/environment.py`, which retires only receipt-tracked entries, dangling repo symlinks, or verified Plumbwork-provenance copies of `RETIRED_AGENT_FILES`, verified by hermetic negative tests.
- **Git option injection via `--base-ref` or symlink overwrite via `--out`:** Mitigated by rejecting `--base-ref` values beginning with `-`, passing `--` pathspec delimiters to `git diff`, refusing symlink `--out` paths, and using atomic temp-file + `os.replace` writes.
- **Missed callers in unsupported languages or dynamic callback tables:** Mitigated by surfacing `index_completeness` (`parse_errors`, `unsupported_files`) and `non_call_references` directly inside the bundle so auditors record incomplete static boundaries under `GEMINI.md` Rule 8.

## Failure Modes & Rollback
- **Non-git directory, missing `git`, or invalid `--base-ref`:** `audit-bundle` exits non-zero (`2`) with an explicit structured error (`errors` list in JSON, `[ERROR]` message on stderr) rather than emitting a falsely clean empty bundle.
- **Unborn `HEAD` (fresh repository before first commit):** Automatically falls back to combining `git diff --cached` and unstaged `git diff` while tagging `unborn_head: true` and `diff_mode: "unborn_head_cached_and_unstaged"`.
- **Corrupt or oversized `--out` / symlink target:** Refuses symlink targets without writing and leaves any pre-existing target intact on write error.
- **Restoring retired agent files or reverting the release:** Upgraded hosts preserve backed-up `consistency-auditor.md` and `specification-gap-auditor.md` under `<state_dir>/backups/install_<timestamp>/agents/` (or `init_<timestamp>/agents/`). Rolling back to `v3.2.3` (`79ea69f`) restores the `10`-agent catalog, flat 15-cap rules, and pre-`audit-bundle` `scripts/code_map.py` cleanly with zero persistent state schema migrations.
