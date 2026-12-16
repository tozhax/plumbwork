# ADR-0029: External Audit Remediation: Hook Reliability, PostToolUse, Flight State Separation, and Contract Parity

**Date**: 2026-12-15
**Status**: accepted
**Amends**: [ADR-0005](0005-antigravity-v2-32-compatibility-and-hook-modernization.md) (adds narrow 5th `PostToolUse` hook for write/shell tools), [ADR-0019](0019-production-quality-stop-gates-scaling-manifest-semantics-and-benchmark-rigor.md) (tightens `tasks.md` Rule 9 authorization lifecycle with auto-expiry and mandatory scope tags; upgrades transcript verification to per-category latest-outcome tracking and byte-cap truncation propagation), [ADR-0022](0022-auditor-consolidation-tiered-findings-and-audit-bundle.md) (unifies Tier 3 classification across `GEMINI.md`, `skills/harness/SKILL.md`, and `scripts/code_map.py`), [ADR-0028](0028-hook-wire-stability-flight-reconciliation-and-midturn-handoff.md) (decouples heavy multi-commit reconciliation from `PreToolUse`, adds batch git blob reads and bounded `Stop` wall-clock budgets, separates flight-recorder state dimensions, and aligns `upstream_watcher.py` to strict once-per-change notification cadence)
**Deciders**: Human Operator (`tugay`), Plumbwork Maintainers
**Proposed By**: Human Operator (`tugay`) & Model (Gemini 4 Neon, XHigh)
**Approved By**: User
**Authority**: User Constraint (ratified `A1`-`A4` decisions) & Model Recommendation

## Context

An independent external audit (`/home/tugay/Belgeler/degerlendirme.md`), reproduced line-by-line against `main @ 3555370` (`tag: v3.4.1`), verified 15 structural and operational defects (`F-01`-`F-15`):

1. **Fail-Open Hook Timeouts & Stale Lineage Poisoning (`F-01`, `F-02`):** Antigravity treats hook timeouts as fail-open (`5s` on `PreToolUse`, `15s` on `Stop`). On a clean checkout with stale `flight_recorder.json` entries sharing `878a41fb..HEAD` (`116` files / `3.38 MB` diff), `PreToolUse` ran synchronous `verify_cleanly_resolved_unrecovered()` diffs + AST weakening scans (spawning `112` git subprocesses via per-file `ls-tree` + `cat-file blob` pairs and running `python_weakening()` twice across `21` test files), taking `8.4s`-`12.3s` and timing out before returning `allow`/`deny`/`force_ask`. Moreover, `_collect_workspace_diff_status_ex()` conflated working-tree cleanliness (`vs HEAD`) with multi-commit `base_head..HEAD` diffs, while the `40`-file Python syntax cap and historical unrecorded test edits prevented stale lineages from closing and caused them to poison new turns.
2. **Transcript Verification & Byte-Truncation Blind Spots (`F-03`, `F-04`):** `inspect_transcript_verification_evidence()` only tracked the latest passing verification command and ignored subsequent failures (`pytest pass -> pytest fail` and `ruff pass -> pytest fail` both returned `0` findings). `_iter_jsonl_tail_entries()` enforced a `2 MiB` byte cap without propagating `min_offset > 0` to `Stop`, causing transcripts with `< 400` entries exceeding `2 MiB` (`46` entries / `2.20 MB`) to silently pass with `0` findings.
3. **Rule 9 Authorization Persistence & Scope Leakage (`F-05`):** `## Authorized Test Modifications` entries in `tasks.md` stayed active indefinitely even after `HANDOFF.md` was sealed `[COMPLETE]` or the authorized test commit had landed cleanly on `HEAD`, and entries lacking `[symbols: ...]` / `[sections: ...]` silently granted whole-file blank checks.
4. **Hook Lifecycle, Shell Parity, Routing, Watchdog, Installer, Porter & Benchmark Gaps (`F-06`-`F-15`):** `Stop` strikes were scoped only to `conversationId` (`F-06`); `PreToolUse` and `Stop` diverged on 5 read-only Plumbwork audit/guard CLIs without a `PostToolUse` outcome hook (`F-07`); `PreInvocation` lacked negative-imperative filtering for Turkish/English prompts and suppressed short `Audit this` / `Full audit` via `MIN_PROMPT_CHARS = 15` (`F-08`); `GEMINI.md`, `skills/harness/SKILL.md`, and `scripts/code_map.py` disagreed on narrow SQL/auth/proto and greenfield boilerplate Tiers (`F-09`); untracked scan-cap overflow omitted `.json`, `.toml`, `.svg`, `.gd`, `.sql` (`F-10`); `upstream_watcher.py` ran network fetches inside `_state_file_lock()` and repeated `systemMessage` across sessions (`F-11`); `install.py` could lose partial OS write-locks on mid-install failure (`F-12`); `porter/sanitizer.py` emitted bare `skills/...` paths instead of target-specific directories (`F-13`); `_is_git_repo_workspace()` treated empty parent `.git` directories (e.g. `/tmp/.git`) as git repositories (`F-14`); and benchmark docs/scoring missed hybrid plugin isolation and quality-gated `ok` (`F-15`).

All surface freezes remain binding: zero third-party dependencies (`stdlib` only), `25`-subcommand `guard/cli.py`, `guard/agy_hooks.py <= 32,768` B and `<= 160` chars/line, `GEMINI.md <= 6,500` B, `SKILL.md` bodies `<= 24,000` B, `.harness/token_budget.json` ceilings, `10` read-only agents, and `inv=2` cold-start latency `< 100 ms`.

## Decision

We execute a 4-window remediation campaign (`2026-12-15-external-audit-remediation`) governed by four ratified operator decisions (`A1`-`A4`) and six architectural invariants:

1. **Fast-Path `PreToolUse`, Batched Git Blobs, Bounded `Stop` Budget & 3-Way Flight State Separation (`W1`, `F-01`, `F-02`):**
   - Remove synchronous multi-commit `verify_cleanly_resolved_unrecovered()` diff/AST scans and cross-conversation `base_head`/`touched_files` inheritance from `guard/hooks/pre_tool_use.py::_record_flight_pre_write()`. `PreToolUse` performs strictly per-call safety enforcement and lightweight current-turn baseline capture (`HEAD` + `pre_edit_stash`), completing in `< 1.0s` regardless of historical `flight_recorder.json` size.
   - Replace per-file `git ls-tree` + `git cat-file blob` subprocess loops inside `inspect_git_diff()` with batched lookup (`git ls-tree --full-tree -l -z <ref> -- <paths...>` + single `git cat-file --batch`), avoiding redundant subprocess churn and double AST passes.
   - Add an explicit internal wall-clock budget (`< 15s`, default `6.0s` reconciliation budget / `12.0s` overall `Stop` budget, reserving `6.0s` for current-turn diff and Rule 9 checks) in `guard/hooks/stop_gate.py` so `Stop` degrades visibly and deterministically before Antigravity kills the process fail-open.
   - Separate three flight-recorder state dimensions explicitly:
     1. **`workspace_clean` (vs `HEAD`):** computed strictly from `git status --porcelain --untracked-files=all` (clean working tree vs `HEAD`), never conflated with historical committed diffs (`base_head..HEAD`).
     2. **Current-turn diff (`base_head..worktree`):** each new conversation records its own `base_head` at turn start and is audited on its own diff without inheriting stale siblings' `base_head`.
     3. **Historical-lineage reconciliation (`reconciliation` provenance object):** unrecovered older siblings remain untouched in `conversations` until `Stop` verifies them under Lock-1 / out-of-lock verification / Lock-2 TOCTOU. Clean lineages close with explicit provenance (`state: "closed_verified"`, `closed_by`, `closed_at`, `verified_head`, `reason`); unverified/violating lineages stay `in_progress_blocked` with explicit provenance (`state: "rejected"` or `"budget_exceeded"`, `checked_head`, `checked_at`, `reason`) and memoized `checked_head` + auth/snapshot digest so unchanged historical lineages are neither silently discarded nor redundantly re-scanned on every turn. Historical clean-lineage reconciliation evaluates all changed Python files within the wall-clock budget instead of tripping the interactive `40`-file cap.
2. **Per-Category Transcript Verification & 3-State Byte-Truncation Propagation (`W1`, `F-03`, `F-04`):**
   - Classify verification commands in `guard/hooks/common.py::_VerificationCmdSpecs` into explicit categories (`syntax`, `typecheck`, `lint`, `test`, `build`, `verify`).
   - Track the latest post-last-code-write outcome (`passed` / `failed`) per category in `guard/hooks/stop_gate.py::inspect_transcript_verification_evidence()` (covering both synchronous commands and background task completions). A later failure in any category invalidates an earlier pass in that category, and a passing check in one category (e.g. `lint`) never masks a failure in another category (e.g. `test`).
   - Propagate byte-cap truncation (`min_offset > 0`) out of `guard/hooks/common.py::_iter_jsonl_tail_entries()` via optional `truncation_state` so `Stop` distinguishes `verified`, `failed`, and `insufficient_evidence` whenever either the `400`-entry limit or `2 MiB` byte limit clips a modified-code turn.
3. **Rule 9 Authorization Auto-Expiry & Mandatory Scope Tags (`W1`, `A2` / `F-05`):**
   - Require every active entry under `## Authorized Test Modifications` in `tasks.md` to declare an explicit scope tag: `[symbols: ...]`, `[sections: ...]`, or explicit whole-file opt-in `[scope: file]`. Unscoped bare entries fail closed (`missing_scope=True`, authorizing zero edits) while remaining visible to `parse_authorized_tasks_text()` so `_write_guard.py` continues gating `tasks.md` mutations and stale-campaign resets.
   - Auto-expire `tasks.md` authorizations when:
     - `HANDOFF.md` is `Status: [COMPLETE]` (unless `tasks.md` declares a newer, different `Campaign ID` superseding it), OR
     - the authorized modification to `<rel_path>` has already landed cleanly on `HEAD` (verified via explicit `[base: <sha>]` / `tasks.md` `**Base Commit:**`, tracked `tasks.md` commit ancestry, or post-authorization modifying commit on `HEAD`), while still honoring the authorization when verifying a historical diff `base_ref..HEAD` that includes that commit.
4. **Unified Untracked Scope & Structural `.git` Workspace Detection (`W1`, `F-10`, `F-14`):**
   - Derive `_INSCOPE_UNTRACKED_CODE_EXTS` from a single union of `_StopQualityRules.SOURCE_CODE_WRITE_EXTS`, `_UI_SLOP_EXTENSIONS`, and `_STRUCTURED_VALIDATE_EXTS` (`.json`, `.toml`, `.svg`), covering `.json`, `.toml`, `.svg`, `.gd`, `.sql` consistently at scan caps.
   - Upgrade `_is_git_repo_workspace()` to verify actual `.git` structure (git metadata markers `HEAD`/`objects`/`refs`/`config`/`index`/`commondir`/`packed-refs`, or a `gitdir:` file pointer, or corrupt direct workspace `.git` artifacts) so empty ancestor `.git` directories (such as `/tmp/.git`) return `False` while corrupt repositories still return `True` and fail closed.
5. **Narrow `PostToolUse` 5th Hook, Turn-Scoped `Stop` Strikes, Negation-Aware `PreInvocation` & Installer Lock Rollback (`W2`, `A1`, `F-06`, `F-07`, `F-08`, `F-12`):**
   - Register a 5th hook (`PostToolUse`, `timeout: 5`) in `hooks.json` with a narrow matcher covering write and shell execution tools only (never read-only tools), lazy-routed via `guard/agy_hooks.py` (`<= 32,768` B) to `guard/hooks/post_tool_use.py`, recording actual execution/verification outcomes keyed by `toolCall.id` and aligning read-only shell classification across `PreToolUse` and `Stop`.
   - Scope `Stop` circuit-breaker strikes to turn/epoch + finding fingerprint (`executionNum == 0` resets prior-turn trips for independent errors) and emit visible operator warnings on unexpected `Stop` exceptions.
   - Add a shared Turkish/English negation/intent pre-classifier in `guard/hooks/pre_invocation.py` and exempt short explicit `audit` phrases (`Audit this`, `Full audit`) from `MIN_PROMPT_CHARS = 15`.
   - Capture and restore full pre-install partial OS lock state inside `try/finally` in `install.py`.
6. **Single-Source Tier Policy, Lock-Free Watchdog Cadence, Porter Target Paths & Benchmark Rigor (`W3`, `A3`, `A4`, `F-09`, `F-11`, `F-13`, `F-15`):**
   - Align `GEMINI.md` (`<= 6,500` B), `skills/harness/SKILL.md`, and `scripts/code_map.py` on `A3`: structural schema redesigns, auth protocol overhauls, `>8` non-boilerplate files, or `docs/adr/` -> Tier 3; localized `<= 8`-file SQL/auth/proto edits -> Tier 2 with mandatory boundary/contract auditors; plain `>8`-file greenfield boilerplate scaffolds -> Tier 2 exemption in `code_map.py`.
   - Move `upstream_watcher.py` network fetches outside `_state_file_lock()`, bound lock waits, and emit both desktop and plain zero-`metadata` `systemMessage` notices strictly once per change signature until `--ack` (`A4`).
   - Make `porter/sanitizer.py` emit target-specific skill/agent paths (`.agents/skills/`, `.claude/skills/`, etc.) and upgrade `docs/benchmark-protocol.md` + `scripts/benchmark_eval.py` with hybrid plugin isolation, quality-gated `ok`, paired median token ratio, and `reasoning_effort` pairing.

## Alternatives Considered

### Alternative 1: Raise `PreToolUse` / `Stop` Host Timeouts Instead of Decoupling Reconciliation (`F-01`, `F-02`)
- **Pros**: Minimal code churn in `pre_tool_use.py` and `stop_gate.py`.
- **Cons**: Fails the decision-driving constraint: hook latency remains unbounded as historical diffs grow (`O(historical_files)` per first write), stalling every interactive edit by `8`-`15s+` and still risking fail-open host kills on large repositories.
- **Why not**: Rejected because `PreToolUse` must remain fast (`< 1s`) on every tool call; historical reconciliation belongs off the per-tool critical path with batched git reads and an explicit wall-clock budget.

### Alternative 2: Keep Unscoped `tasks.md` Authorizations as Implicit File-Wide Blank Checks (`F-05` / `A2`)
- **Pros**: Zero existing test fixture updates required.
- **Cons**: Directly preserves the verified `F-05` Rule 9 bypass where an expired or single-line authorization silently permits unrelated edits anywhere in the same test file (`tests/test_hybrid_plugins.py:110`).
- **Why not**: Rejected by ratified operator decision `A2`; genuine whole-file edits (such as renames) remain cleanly supported via explicit `[scope: file]`.

### Alternative 3: Attach `PostToolUse` Broadly to All Tools or Skip `PostToolUse` Entirely (`F-07` / `A1`)
- **Pros**: Broad matcher simplifies config; skipping `PostToolUse` keeps 4 hooks.
- **Cons**: Broad matching adds process-spawn latency to every `read_file`/`grep_search` call; skipping `PostToolUse` leaves `Stop` guessing whether planned writes or verification commands actually executed and succeeded without transcript scraping.
- **Why not**: Rejected by ratified operator decision `A1` in favor of a narrow write/shell-only `PostToolUse` hook (`timeout: 5`) correlating outcomes by `toolCall.id`.

## Consequences

### Positive
- Eliminates `PreToolUse` fail-open timeouts (`< 1.0s` even with `116`-file stale flight-recorder lineages) and cuts `Stop` git-blob overhead via single-batch `git cat-file --batch`.
- Prevents stale historical `base_head` lineages from poisoning new turns while preserving explicit audit provenance for every closed or rejected historical record.
- Closes verified Rule 8 / Rule 9 evasion gaps across post-edit verification (`F-03`), `> 2 MiB` transcript truncation (`F-04`), expired/unscoped `tasks.md` authorizations (`F-05`), untracked structured/SQL/GD files (`F-10`), and empty ancestor `.git` directories (`F-14`).
- Establishes single-source contract parity across `PreToolUse`/`PostToolUse`/`Stop`, Tier 3 rules, watchdog notices, Porter exports, and benchmark scoring across `W1`-`W3`.

### Negative
- Existing unit tests pinned to pre-`ADR-0029` contracts (synchronous `PreToolUse` reconciliation/lineage inheritance, unscoped `tasks.md` blank checks, 4-hook `hooks.json` count, repeat-session watchdog cadence, legacy `code_map` Tier fixtures, and `benchmark_eval` `ok` schema) require explicit Rule 9 operator-authorized updates under `## Authorized Test Modifications`.
- Genuine whole-file test refactors/renames now require writing explicit `[scope: file]` in `tasks.md` rather than omitting a scope tag.

### Risks
- **Over-aggressive commit-based expiry blocking active in-flight edits:** Mitigated by passing `base_ref` into `load_authorized_scopes_from_tasks_md()` so commits inside `base_ref..HEAD` remain authorized during that turn's verification, while post-commit edits on top of clean `HEAD` expire cleanly.
- **Wall-clock budget truncation on huge diffs:** Mitigated by emitting an explicit `Stop` finding (`budget_exceeded`) rather than silently passing when the internal budget expires before verification completes.

## Failure Modes & Rollback
- **Hook budget or git subprocess error:** Fails closed with explicit diagnostic status (`budget_exceeded` / `git_error`) in `Stop` and preserves unverified historical siblings in `flight_recorder.json` rather than deleting or marking them `turn_complete`.
- **Rollback:** All changes are isolated to repository Python/Markdown/JSON files with zero irreversible disk migrations; reverting the campaign commits restores `v3.4.1` (`3555370`) behavior cleanly, after which the human operator may run `python3 install.py` to refresh `~/.local/share/plumbwork/runtime/`.
