# ADR-0027: Stratified Audit Remediation Policy, Pre-Seal Triage Gate, and Game Runtime Playability Verification (`v3.4.0`)

**Date**: 2026-12-11
**Status**: accepted
**Amends**: [ADR-0022](0022-auditor-consolidation-tiered-findings-and-audit-bundle.md) (partial: supplements Option A severity-tiered reporting with an explicit 4-tier remediation matrix and pre-seal operator triage gate while preserving `3` core Tier-3 auditors, `10` read-only agents, `25`-subcommand `guard/cli.py` freeze, and `guard/agy_hooks.py <= 32,768` B), [ADR-0024](0024-token-budgets-ui-baseline-gates-design-drift-and-degraded-porter.md) (partial: adjusts `.harness/token_budget.json` skill and reference file ceilings while keeping workflow ceilings unchanged and all `SKILL.md` bodies `<= 24,000` B), [ADR-0025](0025-game-studio-architecture-visual-auditor-and-hybrid-pipeline.md) (partial: upgrades `game_capture.py` from static single-frame capture to interactive play-observe-act scenarios, multi-frame motion bursts, software-renderer-aware budgets, and Godot 4 MovieWriter mode; extends `check_game_hygiene.py` with blocking `GAME-8` `.tscn`/`.tres` integrity checks; updates game references, `GAME_SPEC.template.md`, `game-director`, `game-visual-auditor`, and Sony ASWG-R001 loudness alignment while keeping `PLUGIN_CATALOG["game-engineering"].third_party_upstreams` strictly MIT-clean)
**Deciders**: Human Operator (`tugay`), Plumbwork Maintainers
**Proposed By**: Human Operator (`tugay`) & Model (Gemini 4 Neon, XHigh)
**Approved By**: User
**Authority**: User Constraint (ratified Option A severity remediation policy, `A1`–`A3` decisions, and Tier-3 `implementation_plan.md`) & Model Recommendation

## Context

Real-world production usage of Plumbwork `v3.3.3` (including multi-window Rust/Vulkan game builds) and an independent survey of game-agent verification literature exposed two distinct structural gaps:

1. **Lower-Severity Audit Triage Gap (Workstream A):** Under `ADR-0022`, Plumbwork enforced a strict `0`-unresolved gate on `CRITICAL` and `HIGH` findings and mandated `CONFIRMED`/`REFUTED`/`OPEN` verdicts (`No silent drops`), yet left confirmed `MEDIUM`, `LOW`, and `INFO` remediation policy unspecified. Combined with `marathon.md` §5's mid-marathon Scope Lock, orchestrators routinely fixed only `CRITICAL`/`HIGH` and sealed `HANDOFF.md` `Status: [COMPLETE]` while real `MEDIUM [FACT]` operational defects (gamma-vs-linear render mismatches, silent `allocator.free` drops, orphaned VRAM meshes, silent `0.0` fallbacks) and un-triaged `LOW`/`[OPEN QUESTION]` items were collapsed into a one-line footnote.
2. **Static-Snapshot Game Verification Blind Spots (Workstream B):** Under `ADR-0025`, `game_capture.py` fired static `keys`/`ticks` scripts for a single frame per scenario (with no mouse/pointer/touch inputs, no state-predicate waiting or assertions, and a built-in 1-tick `gameover` scenario that could pass without ever reaching a terminal state), lacked intra-scenario multi-frame motion evidence, penalized headless software WebGL renderers (`SwiftShader`/`llvmpipe`) with false `HIGH frameBudget` failures, ran `capture-godot` exclusively under `--headless` (where Godot 4 uses a dummy renderer incapable of visual frame capture), and did not lint Godot `.tscn`/`.tres` text scene resources for duplicate IDs or broken `res://` links. Meanwhile, game playbooks lacked universal playability invariants, honest human-playtest evidence separation, anchor-first single-sheet sprite alignment, `Phaser 4` updates, browser focus/blur input-trap guards, and industry-standard Sony ASWG-R001 game audio mix targets (`-24 LUFS` desktop / `-18 LUFS` mobile vs. streaming `-14 LUFS`).

The decision-driving constraints remain unchanged: **zero mandatory third-party dependencies (pure Python `3.10+` stdlib core), `25`-subcommand `guard/cli.py` freeze, `guard/agy_hooks.py <= 32,768` B, `GEMINI.md <= 6,500` B, aggregate skill frontmatter `<= 10,800` B, `SKILL.md` bodies `<= 24,000` B, `skills/harness/SKILL.md` lines `<= 220` chars, `10` read-only `read_file`-only agents, fail-closed path/symlink confinement, zero arbitrary JS `eval` from scenario files, and 100% clean-room MIT-compatible authoring.**

## Decision

We ship two coordinated upgrades across two marathon windows (`W1..W2`) as synchronized minor release **`v3.4.0`**:

1. **Stratified 4-Tier Audit Severity Remediation Matrix & Pre-Seal Operator Gate (Workstream A):**
   - Extend `skills/harness/references/multi-agent-orchestration.md` §4 (cross-referenced concisely in `skills/harness/SKILL.md` §1/`§5.E`, `skills/harness/references/marathon.md` §2/§4.B/§5, and post-audit handoff notes in `skills/audit/SKILL.md` §6 while preserving `/audit` §1 read-only semantics):
     - **Tier 1 (`CRITICAL` / `HIGH` — `CONFIRMED`):** Mandatory auto-fix (`0` unresolved blocker gate after Mutual Falsification).
     - **Tier 2 (`MEDIUM [FACT]` — `CONFIRMED` Defect):** Default in-band auto-fix for real defects (correctness, silent failure, security, memory/resource leak, visual/render divergence). Explicitly permitted in-band under `marathon.md` §5 without setting `[!] BLOCKED` (marking `[!] BLOCKED` only if unfixable/externally blocked); if context headroom is tight after `CRITICAL`/`HIGH` remediation, yield cleanly as `Wn (Resumed)` (`[~] IN-PROGRESS (PARTIAL)`) rather than sealing `[COMPLETE]`.
     - **Tier 3 (`MEDIUM [INFERENCE]` / `MEDIUM [OPEN QUESTION]` / Design Trade-Offs, `LOW`, and Actionable `INFO [OPEN QUESTION]`):** Zero silent drops. Trivial, zero-risk same-file cleanups may be folded in opportunistically; all remaining deferred items MUST be surfaced in a compact numbered **Deferred Findings & Open Questions** table via `marathon.md` §5's explicit **Pre-Seal Audit Triage Carve-Out** before marking `HANDOFF.md` `Status: [COMPLETE]` (keeping `HANDOFF.md` `Status: [IN-PROGRESS]` without a next-window `Ready-to-Use Prompt` and `tasks.md` terminal window `[~] IN-PROGRESS (PARTIAL)` until the operator picks `fix all`, `fix selected #`, `park to backlog`, or `ignore`). `--auto` mode pauses at this pre-seal gate under Hard Ask Class 2/3 when un-triaged items remain.
     - **Tier 4 (Pure Observational `INFO`):** Status confirmations or unproven theoretical notes remain a 1-line ledger entry only; never pause to ask the operator.

2. **Interactive Game Play-Observe-Act Capture, Motion Bursts, Software-Renderer Guard & Godot Movie Mode (`skills/game-engineering/scripts/game_capture.py`):**
   - Extend `capture-web` scenario JSON (100% backward compatible with legacy `keys`/`ticks`) with declarative `actions` (`key_down`, `key_up`, `key_press`, `click`, `move`, `drag`, `wheel`, `tap`, `wait_ticks`; mutually exclusive with `keys`+`ticks`, capped at `64` actions and `3,600` cumulative ticks/scenario, enabling Playwright `has_touch=True` when `tap` is present and releasing tracked `key_down` keys in a `finally` block), safe Python-only `wait_until` predicates over `__gameDebugState()` snapshots (zero JS `eval`, tick-0 pre-check, fast-fail on null state, `HIGH scenarioTimeout`), `assert_state` checks (`HIGH stateAssertion`), and fail-closed `expect_terminal_mode` on built-in `gameover` (`HIGH unverifiedTerminalState`).
   - Add multi-frame `burst_frames` (`1..8`; built-in `mid_action` captures `3` frames while inputs remain active before key release), canonical `"frames"` + `"frame"` deduplication and `declared_frame_entries` counting, unified `MAX_TOTAL_DECODED_FRAMES = MAX_SHEET_CELLS = 64` with auto-fit Contact Sheet grid sizing inside `evaluate_capture_bundle()`, and intra-burst motion MAD (`CRITICAL frozenBurst`).
   - Add ephemeral WebGL renderer probing (`UNMASKED_RENDERER_WEBGL` / `RENDERER` + immediate `loseContext()`) recording `renderer` and `software_renderer`; when `software_renderer: true`, suppress false `HIGH frameBudget` failures in favor of `frame_budget_status: "unmeasured_software_renderer"` plus a non-blocking `INFO` advisory in `result["advisories"]`.
   - Extend `capture-godot` with `--mode {smoke,movie}` (default `smoke`, requiring `--allow-empty-smoke` or `--require-scenarios ""` for bare CI runs without custom game-emitted scenarios), `--fps`, `--max-movie-frames`, `--use-xvfb`, `--require-scenarios`, and `--expect-motion`: `movie` mode runs Godot without `--headless` using `--write-movie <out>/movie/frame.png --fixed-fps <fps> --quit-after <frames> --disable-vsync` (auto-wrapping with trusted `xvfb-run -a --` on displayless Linux, cleaning stale outputs including `telemetry.json` safely via `dir_fd`, failing with `HIGH emptyMovieCapture` on 0 decoded frames, sampling keyframes into `contact_sheet.png`, and validating companion `frame.wav` via `O_NOFOLLOW` + RIFF header for optional `media_qc.py` mix measurement).

3. **Godot `.tscn`/`.tres` Structural Scene Linter (`skills/game-engineering/scripts/check_game_hygiene.py` `GAME-8`):**
   - Extend `GODOT_EXTENSIONS` to `{".gd", ".gdshader", ".tscn", ".tres"}` and add blocking, structural, non-ignorable rule **`GAME-8`** (`scan_godot_scene_text()`): two linear `O(N)` passes verifying unique word-bounded `id=` per namespace (`[ext_resource]` / `[sub_resource]`, immune to `uid="uid://..."`), strict `res://` / symlink / confinement / file existence on every `[ext_resource]` `path=` resolved against `--root` or nearest ancestor `project.godot`, and zero dangling `ExtResource(...)` / `SubResource(...)` references.

4. **Game Playbooks, Honest Playtest Evidence, Sony ASWG-R001 Audio Alignment, Clean-Room Attribution & `v3.4.0` Sync (`W2`):**
   - Update `skills/game-engineering/SKILL.md`, `skills/game-director/SKILL.md` (Lightweight Fast-Path), `agents/game-visual-auditor.md`, `templates/GAME_SPEC.template.md` (`[AUTOMATED]`/`[HUMAN-EYES]`, mandatory `"Not yet playtested by a human"` line, 4-bucket feedback triage, 5 universal playability probes), `skills/game-engineering/references/{web-2d-3d,godot4,art-pipeline,game-feel-and-level}.md` (`Phaser 4`, playable `__gameDebugState`, browser pre-release traps, anchor-first sprite sheets, quantified feel-trace checks, Sony ASWG-R001 `-24 LUFS` desktop / `-18 LUFS` mobile mix), and `skills/media-studio/SKILL.md` `§2.C` (`L88`) & `§4` (`L192-L194`).
   - Record clean-room conceptual pattern attributions in `THIRD_PARTY_NOTICES.md` while keeping `PLUGIN_CATALOG["game-engineering"].third_party_upstreams` strictly MIT-clean, skip `references/genres/` under YAGNI (`A1`), and bump synchronized Plumbwork version to **`3.4.0`** (`A3`).

## Alternatives Considered

### Alternative 1: Auto-Fix All `CRITICAL` Through `LOW` Unconditionally and Ask on Every `INFO`
- **Pros**: Maximizes automated cleanup in a single sweep.
- **Cons**: Blows past context-window budgets on large Tier-3 audits (e.g., 45+ lower-severity items on top of 20 blockers), introduces regression churn from micro-refactors, and causes operator alert fatigue on non-actionable observational `INFO` rows.
- **Why not**: Rejected in favor of the Stratified 4-Tier Matrix (`Option A`), which auto-fixes real `MEDIUM [FACT]` defects while putting design trade-offs, `LOW`, and actionable `[OPEN QUESTION]` items behind one compact pre-seal operator decision table.

### Alternative 2: Evaluate `wait_until` / `assert_state` via Arbitrary JavaScript Expressions in Scenario JSON
- **Pros**: Concise inline expressions in custom `--scenarios` files.
- **Cons**: Turns untrusted or generated scenario JSON into an arbitrary JS execution sink inside headless Chromium and breaks static input validation.
- **Why not**: Rejected in favor of a closed declarative Python predicate grammar over JSON `__gameDebugState()` snapshots (zero JS `eval`).

### Alternative 3: Ship Genre-Specific Reference Cards (`skills/game-engineering/references/genres/*.md`) in `v3.4.0`
- **Pros**: Ready-made convention checklists per game genre.
- **Cons**: Expands `.harness/token_budget.json`, standalone plugin packaging, and ongoing maintenance for genres the operator is not actively building.
- **Why not**: Rejected by operator decision `A1` under `GEMINI.md` Rule 4 (`YAGNI`); quantitative feel-trace checks live directly in `game-feel-and-level.md`.

## Consequences

### Positive
- Eliminates silent dropping of real `MEDIUM [FACT]` defects and gives operators transparent pre-seal control over `MEDIUM` trade-offs, `LOW` cleanups, and `[OPEN QUESTION]` items without alert fatigue.
- Transforms Web and Godot game verification from static single-frame snapshots into interactive play-observe-act sessions with motion-burst evidence, accurate software-renderer handling, Godot MovieWriter capture, and `.tscn`/`.tres` static integrity linting.
- Aligns game audio mastering across `game-engineering` and `media-studio` to Sony ASWG-R001 (`-24/-18 LUFS` gameplay mix) and updates Web guidance to stable `Phaser 4`.
- Preserves zero mandatory dependencies, all surface freezes, `<= 24,000 B` `SKILL.md` bodies, and MIT-clean standalone `game-engineering` plugin packs.

### Negative
- Increases `W2` audit/remediation wall-clock time slightly when `MEDIUM [FACT]` defects are present (mitigated by clean `Wn (Resumed)` handoff if headroom tightens).
- Two existing pinned version-sync assertions (`tests/test_hybrid_plugins.py` and `tests/test_adr0025_w3_governance_plugins_and_porter.py`) require operator-authorized updates from `"3.3.3"` to `"3.4.0"` under `GEMINI.md` Rule 9.

### Risks
- **False-positive `GAME-8` or `unverifiedTerminalState` findings:** Mitigated by strict `(?<![A-Za-z0-9_])id=` regexes immune to `uid://`, upward `project.godot` root discovery, and gating `unverifiedTerminalState` strictly on explicit `expect_terminal_mode: true`.
- **Contact Sheet overflow on multi-frame burst captures:** Mitigated by unifying `MAX_TOTAL_DECODED_FRAMES = MAX_SHEET_CELLS = 64` and auto-fitting `columns`/cell dimensions inside `evaluate_capture_bundle()` while preserving `compose_contact_sheet()` explicit API defaults.

## Failure Modes & Rollback
- **Missing Playwright, Godot, or `xvfb-run` during live capture:** Exits `2` (`blocked: True`) with explicit JSON/stderr diagnostics and never auto-installs dependencies (`GEMINI.md` Rule 12).
- **Godot `--mode movie` producing 0 frames:** Fails loudly with `HIGH emptyMovieCapture` (`exit 1`) rather than silently succeeding.
- **Rollback:** Reverting the `ADR-0027` commits cleanly restores `v3.3.3` with zero persistent state or database migrations.
