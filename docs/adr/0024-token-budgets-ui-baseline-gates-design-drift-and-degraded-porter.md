# ADR-0024: Token-Budget Audit Gate, UI Stop-Gate Pre-Edit Baselines, 2-Tier UI Slop & `DESIGN.md` Drift Linting, Visual Matrix Extensions, `ui-refinery` Playbooks, and Degraded Porter Subagents

**Date**: 2026-12-05
**Status**: accepted
**Deciders**: User (ratified `A1`–`A4`), Model (`Gemini 4 Neon, XHigh`)
**Proposed By**: Model (`Gemini 4 Neon, XHigh`)
**Approved By**: User (`A1`–`A4`, keeping synchronized version at `3.3.0` on top of uncommitted `ADR-0023` across 3 vertical-slice `/marathon` windows `W1`–`W3`)
**Authority**: User Ratification (`A1`–`A4` Frontier-Batch; Pre-Code Plan Gate `spec-consistency-auditor` 12/12 findings resolved)

## Context

An architectural comparison between Plumbwork `v3.3.0` and `pbakaus/impeccable` (Apache-2.0, `main` 2026-12-05) identified six concrete engineering gaps in Plumbwork's mechanical UI quality gates, context-budget enforcement, and multi-harness portability:

1. **Unbounded Skill/Reference Context Growth (`scripts/meta_audit.py`):** Existing Pass 2 enforces global caps on `GEMINI.md` (`<= 6,500` B in checkout, `20,000`/`24,000` B operational ceiling, Rule 15 `<= 550` B), individual `skills/*/SKILL.md` (`<= 40,960` B), and aggregate `SKILL.md` frontmatter (`<= 10,800` B; `meta_audit.py:812-821,1137-1206`), but does not assign individual per-file byte budgets to all 60 Markdown files under `skills/` and `agents/` (including `references/*.md` and `agents/*.md`), pre-edit workflow combinations, or Stop-gate UI feedback caps.
2. **Legacy-Debt False Blocks & Fail-Open Gaps in UI Stop-Gate (`guard/hooks/stop_gate.py`):** `validate_ui_slop_content` (`stop_gate.py:1902-1933`, invoked at `L2759` and `L3786`) scans the entire working-tree file content on Stop so touching a single line in a legacy UI file causes pre-existing slop on untouched lines to block termination, even though `PreToolUse` already captures pre-session `pre_edit_stash` snapshots (`pre_tool_use.py:219-289`). Meanwhile, `stop_gate.py:2723-2733` only fails closed on `oversized`/`symlink`/`error:` and `>20` cap overflow for `is_struct` (silently skipping `is_ui`), `inspect_git_diff` (`L2386-L2408`) discards rename source paths (`pending_old_file`), and `_inspect_non_git_touched_files` (`L3732`) silently skips symlinked UI files.
3. **Static UI Rule Coverage, `DESIGN.md` Drift, Ignores & CI Output (`skills/ui-refinery/scripts/check_ui_slop.py`):** `check_ui_slop.py` checks 10 rule families (`UI-1`–`UI-10`) without catching gradient text, side-stripe accent bars, skipped heading levels, extreme negative tracking / all-caps body prose, hard offset shadows, double border+wide-shadow elevation, eyebrow kickers, decorative grid/stripe backgrounds, or hardcoded deviations from a project's `DESIGN.md` tokens; it also lacks granular reasoned ignores, unused-ignore reporting, `--strict`, and SARIF output.
4. **Rendered Pixel Contrast & Visibility Blind Spots (`skills/ui-refinery/scripts/check_ui_matrix.py`):** `check_ui_matrix.py` validates 11 DOM geometry/layout checks (`CHECK_NAMES`, pinned by `tests/test_adr0018_ui_matrix.py:140`), but cannot detect low rendered contrast of text painted over gradients or images, sections stuck at `opacity: 0` waiting for scroll, occluded text, gray text on tinted surfaces, inverted heading spacing rhythm, or overly wide body line measure.
5. **Machine-Readable `DESIGN.md` Contract, Missing `ui-refinery` Playbooks & Staleness Checks (`DESIGN.md`, `skills/ui-refinery/`, `guard/doctor.py`):** Global `DESIGN.md` has no machine-readable YAML frontmatter or browser-surface styling rules (`::selection`, `caret-color`, scrollbar, `text-underline-offset`); `ui-refinery` lacks dedicated on-demand playbooks for production hardening, design-system documentation, cognitive-load/heuristic review, and single-move steering, plus explicit *The brief wins*, *Refinement preserves; redesign replaces*, and *Verdict Pass* guardrails; `guard/doctor.py` does not check project `DESIGN.md` staleness on non-global workspace roots.
6. **Subagent-Less Porter Export Degradation & Provider Hook Contract Tests (`porter/emitters/`):** Porter exports verbatim `agents/*.md` into non-subagent harnesses (`generic`, `aider`, `universal`, `cursor`) without generating build-time degraded inline-execution playbooks or verifying multi-provider hook payload contracts; all 5 emitters also embed `manifest.design_contract.get("raw", "")` mid-document without stripping YAML frontmatter via `skill_body()`.

## Architectural Invariants

- **Pure Python `3.10+` Stdlib Core:** Zero mandatory third-party packages; `check_ui_matrix.py` keeps Playwright strictly optional (no Pillow/Rust/WASM/npm runtime binary downloads; `GEMINI.md` Rule 12).
- **Zero Telemetry & Offline Operation:** No remote catalogs, cloud accounts, or network fetches during auditing or editing.
- **Backward Compatibility & Surface Freezes:** Preserve synchronized version `3.3.0` (`A1`), `guard/cli.py` `25`-subcommand freeze, `guard/agy_hooks.py` facade bounds (`<= 32,768` B, `<= 160` cols), `skills/ui-refinery/SKILL.md <= 40,960` B (all 40 `R-01`–`R-40` rules and `UI-1`–`UI-10` contract intact), `validate_ui_slop_content(norm_path, content)` 2-arg call compatibility, `check_ui_matrix.py:CHECK_NAMES` 11-element tuple compatibility, `meta_audit.py` Pass 4 lossless verbatim agent parity, and `README.md` test-count sync in every window (`meta_audit.py` Pass 5).
- **Clean-Room MIT Plugin Provenance (`guard/plugins.py:859-860,1948-1949`):** All new code is authored clean-room in Python without copying Apache-2.0 source; `pbakaus/impeccable` pattern inspiration is attributed in root `THIRD_PARTY_NOTICES.md` only and strictly excluded from `PLUGIN_CATALOG["ui-refinery"].third_party_upstreams`.
- **Cross-OS & Security Hygiene (`MISTAKES.md`):** No symlink traversal when reading ancestor `DESIGN.md` or `.plumbwork-ui-ignore.json`, bounded file reads (`DESIGN.md <= 256 KiB`, `.plumbwork-ui-ignore.json <= 64 KiB`), `Path(...).resolve()` in tests, explicit UTF-8 LF writes, and ReDoS-safe patterns (`< 1.0s` adversarial bound).

## Canonical `DESIGN.md` Optional YAML Frontmatter Schema (Locked Across `W1`–`W2`)

To stay 100% compatible with both `porter/frontmatter.py` (1-level nested mappings) and `PyYAML` (where unquoted `#RRGGBB` parses as a comment/`None`), Plumbwork's canonical `DESIGN.md` frontmatter uses 1-level mappings and explicitly double-quoted color strings:

```yaml
---
name: "Plumbwork Baseline Design Contract"
description: "Default high-contrast engineering design contract"
colors:
  light-canvas: "#FFFFFF"
  light-card: "#F8FAFC"
fonts:
  sans: "system-ui, -apple-system, sans-serif"
  mono: "ui-monospace, SFMono-Regular, monospace"
font-sizes:
  body: "16px"
  display: "56px"
rounded:
  sm: "4px"
  md: "8px"
spacing:
  xs: "4px"
  sm: "8px"
---
```

`check_ui_slop.py`'s standalone `DESIGN.md` parser additionally parses external 2-level Google Labs `DESIGN.md` frontmatter (`typography: { display: { fontFamily: ..., fontSize: ... } }`) so user repositories following that format work out of the box. All 5 Porter emitters strip optional YAML frontmatter via `skill_body()` before embedding `DESIGN.md` mid-document (`W2`), while preserving raw `DESIGN.md` inside `manifest.design_contract["raw"]`.

## Decision

Implement `ADR-0024` across three vertical-slice `/marathon` windows (`W1`–`W3`, ratified `A2`):

### Window 1 (`W1` — Mechanical Budget, Baseline & Static Scanner Foundation)
1. **Pass 8 Token-Budget Gate (`.harness/token_budget.json`, `scripts/meta_audit.py`):**
   - Store the budget contract at `.harness/token_budget.json` (already unconditionally protected under Rule 17 `.harness/` governance guards in `pre_tool_use.py`, `_shell_guard.py`, and `.agents/rules/harness-maintainer.md`) defining exact raw UTF-8 byte caps for every `.md` file under `skills/` and `agents/` (`files`, POSIX relative paths, excluding `SKIP_DIRS` and symlinks), named pre-edit workflow combinations (`workflows`), and Stop-gate UI feedback caps (`runtime_caps`: `stop_gate_ui_max_findings_per_file: 3`, `stop_gate_ui_finding_max_bytes: 320`).
   - Add `pass8_token_budgets()` to `MetaAuditEngine` (`--pass 8` and included in `run_all_passes()` `range(1, 9)`). Resolve strictly from `self.repo_root / ".harness" / "token_budget.json"` (never falling back to module `REPO_ROOT`). Skip cleanly ONLY when `not (self.repo_root / "scripts" / "meta_audit.py").is_file()` (preserving synthetic test mini-repos and split installed roots); inside a source checkout, missing or malformed `.harness/token_budget.json`, non-int or `bool` caps, uncapped `.md` files, over-cap files, missing workflow members, over-cap workflows, unparseable `guard/hooks/stop_gate.py`, or exceeded runtime caps fail `CRITICAL`; stale entries for deleted files fail `WARNING` (blocked under `--strict`).
2. **2-Tier `check_ui_slop.py` Rules, `DESIGN.md` Token-Drift, Reasoned Ignores & SARIF (`skills/ui-refinery/scripts/check_ui_slop.py`):**
   - Extend `RuleSpec` with `blocking: bool` (`A3`):
     - **Blocking (`blocking=True`, exit `1` by default):** existing `UI-1`–`UI-10` plus:
       - `UI-11` (`gradient-text`, `high`): `background-clip: text` / `-webkit-background-clip: text` / Tailwind `bg-clip-text` paired with a gradient (`linear-gradient`/`radial-gradient`/`conic-gradient` or `bg-gradient-to-*`/`bg-linear-to-*`).
       - `UI-12` (`side-tab`, `medium`): thick colored single-side accent border (`>= 3px` solid non-neutral `border-left`/`border-right` or Tailwind `border-l-4`/`border-l-8`/`border-r-4`/`border-r-8`/`border-l-[3..9]px`) paired with `border-radius`/`rounded*` on a container, exempting `blockquote` and `role="alert"`/`"status"`.
       - `UI-13` (`skipped-heading`, `high`): sequential heading hierarchy skip (`level > prev_level + 1` strictly after a prior heading appeared in the same markup file — fragments opening at `<h2>` without an earlier `<h1>` do NOT trigger).
       - `UI-14` (`typo-legibility`, `medium`): extreme negative tracking (`letter-spacing <= -0.05em` or Tailwind `tracking-[-0.05em]` or tighter) on non-heading elements/selectors (avoiding conflict with `SKILL.md:345` display heading tight tracking) OR body `<p>` all-caps prose (`uppercase`/`text-transform: uppercase` with `>= 60` visible chars).
     - **Advisory (`severity="advisory"`, `blocking=False`, exit `0` unless `--strict`, never blocks `stop_gate.py`):**
       - `UI-15` (`hard-offset-shadow`, `advisory`): zero-blur hard-offset drop shadow (`box-shadow: 4px 4px 0` / `shadow-[4px_4px_0...]`), exempt in `mode="game"`.
       - `UI-16` (`thin-border-wide-shadow`, `advisory`): `1px` border (`border` / `border-1` / `border: 1px solid`) paired with a wide soft shadow strictly `shadow-lg`/`shadow-xl`/`shadow-2xl` or CSS blur `>= 16px` (never `shadow-md`/`shadow-sm`).
       - `UI-17` (`kicker-eyebrow`, `advisory`): explicit eyebrow/kicker class (`eyebrow`/`kicker`/`hero-badge`/`section-badge`) or uppercase `rounded-full` `tracking-wider`/`tracking-widest` pill immediately preceding `<h1>`/`<h2>`/`<h3>`.
       - `UI-18` (`decorative-pattern-bg`, `advisory`): `repeating-linear-gradient` stripes or 2-axis orthogonal CSS grid backgrounds, exempt in `mode="game"`.
       - `UI-19` (`design-system-drift`, `advisory`): checks hardcoded CSS `color`/`background-color`/`border-color` hex literals, `font-family`, `border-radius` px, and `font-size` px/rem against explicit `--design-md` or bounded non-symlink ancestor `DESIGN.md` (`<= 256 KiB`, discovered ONLY when `design_md_path` / `project_root` is explicit OR `path` is an existing on-disk regular file — never on `"<stdin>"` or non-existent synthetic paths). Always allows `var(--*)`, `#fff`/`#ffffff`/`#000`/`#000000`/`transparent`/`inherit`/`currentColor`, and generic font families (`sans-serif`, `serif`, `monospace`, `system-ui`, `ui-sans-serif`, `ui-monospace`); applies RGB channel tolerance `<= 6` and px tolerance `<= 0.5px`; parses both 1-level/2-level YAML frontmatter and clause-aware positive/negative Markdown prose.
   - **Granular reasoned ignores & CLI exit contracts:**
     - Inline `plumbwork-ui-ignore-next-line <UI-N>: <reason>` and `plumbwork-ui-ignore-file <UI-N>: <reason>` require a valid specific rule ID (`UI-1`–`UI-19`) and non-empty reason (blank reasons or wildcards never suppress).
     - Optional regular non-symlink `.plumbwork-ui-ignore.json` (`<= 64 KiB`, discovered only for real on-disk files or explicit `project_root`) supports `ignoreValues` (`rule`, `value`, `reason`, optional `file` glob), `ignoreFiles` (`path`, `reason`), and `ignoreRules` (`rule`, `reason`). Neither `ignoreRules` nor `ignoreFiles` may blanket-suppress blocking `UI-1`–`UI-14` (only advisory `UI-15`–`UI-19` are eligible); `ignoreValues` requires an exact rule ID, non-empty value substring, and `>= 3`-char non-empty reason (and for blocking `UI-1`–`UI-14`, additionally requires a non-empty `file` glob and `>= 4`-char value containing at least one alphanumeric character, failing exit `2` on overly broad entries).
     - Unused ignores are recorded in `FileReport.unused_ignores` and enforced via `--check-unused-ignores` (exits `1` when stale ignores remain). `--no-ignores` bypasses all inline/config ignores.
     - Exit `2` on explicit missing/symlink/oversized/malformed `--design-md` or malformed/symlink `.plumbwork-ui-ignore.json`; exit `1` on blocking findings, on advisory findings with `--strict`, or on unused ignores with `--check-unused-ignores` (including under `--sarif` SARIF `2.1.0`, which is mutually exclusive with `--json` and `--summary`); `--summary` prints `Status: PASS (N advisory)` when `0` blocking + `N` advisory without `--strict`.
3. **Stop-Gate UI Pre-Edit Baseline Multiset Subtraction & Fail-Closed Parity (`guard/hooks/stop_gate.py`):**
   - Pin `_STOP_GATE_UI_MAX_FINDINGS_PER_FILE = 3` and `_STOP_GATE_UI_FINDING_MAX_BYTES = 320` (truncating only `matched_span`/`fix_hint` before formatting the balanced `(skills/harness/SKILL.md §3B Step 4b).` suffix so `_finding_structural_key` at `L3094` never breaks).
   - Extend `validate_ui_slop_content(norm_path, content, *, baseline_content=None)` to ALWAYS call `scan_text(..., use_ignores=False, load_design_system=False)` (closing self-authored inline/config ignore bypasses), filter strictly to blocking rules (`blocking=True` / `severity != "advisory"`), compute line-number-independent SHA-256 multiset counts over `(rule_id, matched_span)` when `baseline_content is not None`, and emit only findings exceeding baseline multiplicity.
   - Extend `inspect_git_diff(..., pre_edit_stash="")` to:
     - Track `rename_sources[current_file] = pending_old_file` (`L2386-L2408`) when `pending_old_file` differs from `new_file` and look up UI baseline at `rename_sources.get(norm_path, norm_path)`.
     - Fail closed on `is_ui` for `oversized`/`symlink`/`error:` and `>20` cap overflow (`L2723-L2733`), matching `is_struct`.
     - Read pre-session UI blob via `_StopQualityRules.read_git_blob_text_ex(workspace, pre_edit_stash or base_ref or "HEAD", baseline_path)` for non-new UI files; fail closed (`baseline_content=None`) when new, missing, oversized, or unreadable.
     - Wire `pre_edit_stash` at `L4140`, `L4210`, and resolve provenance `pre_edit_stash` when available at `L4188` (`explicit_diff`) and `L1102`.
   - In `_inspect_non_git_touched_files` (`L3732`): fail closed on symlinked non-test UI files instead of silently skipping.
   - Sync `README.md` test count (`meta_audit.py` Pass 5) and regenerate `.harness/manifest.json` in `W1`.

### Window 2 (`W2` — Visual Matrix, `DESIGN.md` Frontmatter, `ui-refinery` Playbooks & `doctor.py`)
4. **`check_ui_matrix.py` Rendered Visual & Typography Checks:** Keep `CHECK_NAMES` as the 11-element core tuple (`tests/test_adr0018_ui_matrix.py:140` preserved) and add `EXTENDED_CHECK_NAMES = ("pixelContrast", "contentHiddenAtRest", "textOcclusion", "grayOnColor", "headingRhythm", "lineLength")` + `ALL_CHECK_NAMES = CHECK_NAMES + EXTENDED_CHECK_NAMES` for `MatrixFinding` validation, using visibility-toggle PNG screenshots decoded on an isolated `about:blank` Playwright scratch page (`channel_delta >= 10`, zero extra Python deps) and pure-Python unit coverage.
5. **Global `DESIGN.md` Frontmatter + Browser Surfaces + Pass 6 Validation + Porter Strip (`A4`):** Update all 5 Porter emitters (`universal`, `claude`, `generic`, `aider`, `cursor`) to strip YAML frontmatter via `skill_body()` when embedding `DESIGN.md` mid-document; add canonical 1-level YAML frontmatter + Browser Surfaces (`::selection`, `caret-color`, scrollbar, `text-underline-offset`) to `DESIGN.md`; extend `meta_audit.py` Pass 6 to validate optional frontmatter schema/hex tokens alongside `Measured Contrast Pairs`.
6. **`ui-refinery` Playbooks & `doctor.py` `DESIGN.md` Staleness:** Add on-demand `skills/ui-refinery/references/{harden,document,critique-rubric,steering}.md` (referencing them by filename/concept with zero unregistered backticked `/slash` triggers so Pass 2/7 stay green), add *The brief wins*, *Refinement preserves; redesign replaces*, and *Verdict Pass* discipline to `skills/ui-refinery/SKILL.md` (`<= 40,960` B), update `.harness/token_budget.json`, `README.md` test count, and add `check_project_design_staleness(ws_root, warnings)` in `guard/doctor.py` scoped strictly to non-global workspace roots (`read_regular_file_nofollow`, `<= 256 KiB`).

### Window 3 (`W3` — Degraded Porter Subagents, Harness Matrix, Provider Hook Smoke & Tier-3 Audit)
7. **Build-Time Degraded Inline Subagents & Multi-Provider Verification:** Emit `<AGENTS_DIR>/degraded/<name>.md` wrappers (sanitized via `sanitize_for_export` + `inject_standalone_agent_baseline`, LF-only) in `porter/emitters/{universal,generic,aider,cursor}.py` alongside untouched verbatim `<AGENTS_DIR>/<name>.md` (Pass 4 lossless hash parity intact); add opt-in `degraded_agents_rel: Optional[str] = None` to `common.py:index_section()` (omitted by `ClaudeEmitter`, passed by `universal`, `generic`, `aider`, and `cursor`'s `99-harness-index.mdc`); add `skills/porter/references/harness-capabilities.md` + multi-provider hook payload smoke tests; update `CHANGELOG.md`, `README.md`, root `THIRD_PARTY_NOTICES.md` (excluding `PLUGIN_CATALOG["ui-refinery"]`), `.harness/token_budget.json`, and `.harness/manifest.json`; run full Tier-3 `code-map audit-bundle` + selective auditor matrix and seal `HANDOFF.md` `[COMPLETE]`.

## Alternatives Considered

### Alternative 1: Vendor or Invoke `pbakaus/impeccable` Rust/WASM Engine Directly
- **Pros:** Immediate access to all 62 rules and Chrome CDP visual engine.
- **Cons:** Introduces a compiled binary downloader or Cargo build chain, conflicts with Plumbwork's pure-Python stdlib core and Rule 12 zero-auto-download security posture, and couples Plumbwork hooks to external release lifecycles.
- **Why not:** Critical security-boundary and portability constraint outweighs convenience; clean-room Python stdlib implementation preserves auditability and zero runtime dependencies.

### Alternative 2: Honor Inline/Config UI Ignores Inside `stop_gate.py`
- **Pros:** Single ignore mechanism shared by CLI and Stop-Gate.
- **Cons:** An agent could insert `<!-- plumbwork-ui-ignore-next-line UI-5: temp -->` or edit `.plumbwork-ui-ignore.json` in the same edit to silence newly introduced blocking UI slop in `stop_gate.py`.
- **Why not:** Critical fail-open bypass outweighs convenience; `stop_gate.py` enforces `use_ignores=False, load_design_system=False` and relies exclusively on git pre-edit baseline multiset subtraction to ignore pre-existing debt.

### Alternative 3: Place `token_budget.json` Under `scripts/` Instead of `.harness/`
- **Pros:** Co-located beside `scripts/meta_audit.py`.
- **Cons:** `scripts/` is not a Rule 17 top-level directory, requiring redundant allowlist edits across `pre_tool_use.py`, `_shell_guard.py`, and `.agents/rules/harness-maintainer.md`.
- **Why not:** `.harness/token_budget.json` inherits Rule 17 Governance Shield protection automatically alongside `.harness/manifest.json`.

## Consequences

### Positive
- Context bloat across all 60+ skill/agent files becomes mechanically impossible to introduce silently (`meta_audit.py` Pass 8).
- Surgical edits to legacy UI files stop triggering unrelated pre-existing slop findings in `stop_gate.py`, while new slop and symlink/oversized fail-closed boundaries remain strictly enforced and immune to self-authored ignore bypasses.
- `check_ui_slop.py` and `check_ui_matrix.py` close major static typography/token-drift and rendered pixel-contrast blind spots with zero new mandatory dependencies.
- Exported non-subagent harnesses gain explicit inline execution contracts for Plumbwork's auditor roles without losing verbatim manifest parity.

### Negative
- Maintainers adding or expanding any skill/agent Markdown file must deliberately update `.harness/token_budget.json` (by design).
- `check_ui_slop.py` grows in internal complexity (frontmatter/prose `DESIGN.md` parser, ignore tracking, SARIF serializer); mitigated by keeping it pure stdlib, strictly bounded, and exhaustively tested.

### Risks
- **False positives on existing test fixtures or user codebases:** Mitigated by keeping `UI-15`–`UI-19` advisory, scoping `UI-13`/`UI-14`/`UI-16` narrowly, restricting auto-discovery to existing on-disk files, and validating against the full existing test suite + ReDoS timing checks.
- **Symlink / oversized-file traversal during ancestor `DESIGN.md` or `.plumbwork-ui-ignore.json` discovery:** Mitigated by explicit `is_symlink()` refusal, bounded project-root stopping (`.git`/`package.json`/`pyproject.toml`), and `64 KiB` / `256 KiB` read caps.
- **Cross-window drift across `W1`–`W3`:** Mitigated by locked `Campaign ID`, `AC-1..AC-7`, per-window green verification gates (including `README.md` test count sync), and `HANDOFF.md` cold-start contracts.
