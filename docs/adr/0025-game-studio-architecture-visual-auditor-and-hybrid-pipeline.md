# ADR-0025: Hybrid Game Studio Architecture, Visual Auditor Subagent, Pre-Production Contract, and Multi-Engine Pipeline

**Date**: 2026-12-10
**Status**: accepted
**Amends**: [ADR-0004](0004-mcp-hook-policy-subagent-dual-read-and-system-package-init.md) (partial: read-only subagent catalog expands from `9 -> 10` agents while keeping `read_file`-only Antigravity allowlists), [ADR-0009](0009-cognitive-slimming-skill-consolidation-and-midturn-hook-silence.md) (partial: top-level skills expand `19 -> 20` within the `10,800`-byte aggregate frontmatter ceiling and `6,500`-byte `GEMINI.md` ceiling), [ADR-0016](0016-hybrid-modular-plugin-architecture.md) (partial: `PLUGIN_CATALOG["game-engineering"]` expands to `2` skills `("game-engineering", "game-director")` plus `GAME_SPEC.template.md` in `extra_files`, matching `ui-refinery` and `rust-suite` 2-skill symmetry), [ADR-0021](0021-skill-ecosystem-slimming-and-retro-cadence.md) (partial: top-level skill count `19 -> 20`), [ADR-0022](0022-auditor-consolidation-tiered-findings-and-audit-bundle.md) (partial: adds conditional 5th diff-profile lens `game` -> `game-visual-auditor` and `game_content_only` Tier-2 calibration while keeping `3` core Tier-3 auditors, Option A finding caps, `25`-subcommand `guard/cli.py` freeze, `guard/__init__.py`, and `guard/agy_hooks.py <= 32,768` B intact), [ADR-0024](0024-token-budgets-ui-baseline-gates-design-drift-and-degraded-porter.md) (partial: adds `.harness/token_budget.json` caps and `game-preprod`/`game-production` workflow bundles)
**Deciders**: Human Operator (`tugay`), Plumbwork Maintainers
**Proposed By**: Model (Gemini 4 Neon, XHigh)
**Approved By**: User
**Authority**: User Constraint (ratified decisions `A1`–`A4` and Tier-3 implementation plan) & Model Recommendation

## Context

Plumbwork `v3.3.1` ships a deterministic simulation foundation (`skills/game-engineering/SKILL.md`), game-aware media QC (`media_qc.py` `--game-sfx`, `--check-loop`, `--pixel-art`, `--sprite-atlas`), `MODE: GAME & INTERACTIVE` styling (`DESIGN.md`, `check_ui_slop.py --mode game`), and installed external tool integrations (`blender` MCP, `chrome-devtools-plugin`, `image-generator`). However, producing high-craft 2D and 3D games across hybrid targets (Web Canvas/PixiJS/Three.js/WebGPU plus native Godot 4, Unity, and Bevy/Rust) exposed four structural gaps:

1. **Visual & Playtest Blind Spot:** Headless `1,000+`-tick tests and static HTML/CSS scanning verify numeric invariants and markup cleanliness, yet miss rendered hitbox-sprite misalignment, figure-ground contrast collapse, HUD playfield occlusion, Z-order/clipping faults, blank or frozen active frames, missing hit-feedback visibility, and post-restart visual/entity leakage.
2. **SaaS-Biased Pre-Production & Scope Drift:** `skills/deep-grill/SKILL.md` probes auth, payments, and database migrations rather than 30-second core gameplay loops, camera/control feel, silhouette readability, vertical-slice boundaries, and asset manifests—leaving coding and visual auditing without a single authoritative `GAME_SPEC.md` contract.
3. **Fragmented Asset & Engine Execution:** `skills/game-engineering/SKILL.md` (`116` lines) summarizes four distinct engines generically with zero engine-specific playbooks, zero starter blueprints, zero static hot-loop/native-engine linter (outside HTML-only `check_ui_slop.py`), and no unified pipeline orchestrating `blender` MCP, `image-generator`, and `media-studio`.
4. **Tier-3 Content Friction & Rule 9 Tuning Rigidity:** Pure game content/asset/level tuning batches (`>8` data/asset files) triggered heavy Tier-3 architectural ADR gates, and literal pixel/stat assertions clashed with `GEMINI.md` Rule 9 during iterative game-feel balancing.

The decision-driving constraints are: **zero mandatory third-party dependencies (pure Python `3.10+` stdlib core), strict preservation of the `25`-subcommand `guard/cli.py` freeze, `guard/agy_hooks.py <= 32,768` B (`<= 160` cols), `GEMINI.md <= 6,500` B, aggregate skill frontmatter `<= 10,800` B, `read_file`-only read-only auditor allowlists, fail-closed path/symlink confinement, and zero disruption to non-game repositories.**

## Decision

We upgrade Plumbwork into a hybrid Web + Native game studio harness across four coordinated pillars delivered in three marathon windows (`W1`–`W3`):

1. **Two-Layer Visual & Playtest Verification (`agents/game-visual-auditor.md` + `skills/game-engineering/scripts/game_capture.py`):**
   - Add read-only subagent `agents/game-visual-auditor.md` (`9 -> 10` total agents, `7 -> 8` read-only auditors; `access: read-only`, `mainAgent: false`, `subagent: true`, `inheritMcp: false`, `tools: [read_file]`) following Option A severity-tiered reporting and `Shared Baseline`.
   - Separate capture from audit: `skills/game-engineering/scripts/game_capture.py` runs deterministically in two decoupled modes:
     - **Pure-stdlib `evaluate` & `compose`:** Decodes raw RGBA/RGB PNG frames via Python `zlib`/`struct`, enforces deterministic runtime/pixel checks (`blankFrame`, `frozenFrame`, `consoleErrors`, `frameBudget`, `entityCap`, `restartLeak`, `missingScenario`), and composes labeled grid Contact Sheet PNGs readable in one `read_file` call.
     - **Optional fail-loud live runners (`capture-web`, `capture-godot`):** Uses optional Python `playwright.sync_api` (behind a hardened loopback session-token HTTP server with `O_NOFOLLOW` confinement, mirroring `check_ui_matrix.py`) or local `godot`/`godot4` CLI without ever auto-installing packages (`GEMINI.md` Rule 12).
   - `game-visual-auditor` inspects the Contact Sheet PNG, JSON telemetry, `check_game_hygiene.py` output, and `GAME_SPEC.md` across 6 concrete, non-subjective verification vectors (spatial/hitbox alignment, figure-ground/HUD readability, lifecycle/restart hygiene, input feedback triad visibility, runtime telemetry/frame budget, and `GAME_SPEC.md` fidelity).

2. **Deterministic Multi-Engine Game Hygiene Scanner (`skills/game-engineering/scripts/check_game_hygiene.py`):**
   - Pure Python `3.10+` stdlib static scanner covering Web (`.js`/`.ts`/`.jsx`/`.tsx`/`.mjs`/`.html`) and Native (`.gd`, `.cs`, `.rs`, `.cpp`, `.hpp`, `.wgsl`, `.glsl`, `.gdshader`, `.hlsl`) code plus `assets/manifest.json` integrity (`GAME-1` unseeded RNG, `GAME-2` variable-delta physics outside fixed ticks, `GAME-3` hot-loop allocation/DOM/LINQ churn, `GAME-4` missing/escaping asset paths with fail-closed symlink confinement, `GAME-5` unclamped accumulators, `GAME-6` missing save/replay `schemaVersion`, `GAME-7` raw RGB/CMY programmer-art primaries in script files).
   - Lives inside `skills/game-engineering/scripts/` so `guard/cli.py` stays frozen at `25` top-level subcommands and standalone `game-engineering` plugins bundle both scripts automatically.

3. **Game-Native Pre-Production (`skills/game-director/SKILL.md` + `templates/GAME_SPEC.template.md`) & Modular Hybrid Engine/Art Playbooks (`skills/game-engineering/references/`):**
   - Add `skills/game-director/SKILL.md` (concise frontmatter `<= 400` B; owned by `PLUGIN_CATALOG["game-engineering"]` -> `2` skills per pack matching `ui-refinery` and `rust-suite`) plus `templates/GAME_SPEC.template.md` as the single source of truth for gameplay loops, feel constants, state machines, palette tokens, `assets/manifest.json`, capture scenarios, and invariant bounds.
   - Add 6 progressive-disclosure reference modules under `skills/game-engineering/references/`: `art-pipeline.md` (orchestrating installed `blender` MCP, `image-generator`, and `media-studio`), `web-2d-3d.md`, `godot4.md`, `unity.md`, `bevy-rust.md`, and `game-feel-and-level.md` (including vertical-slice starter blueprints, invariant-based Rule 9 testing, BFS/A* level solvability graphs, and Monte Carlo economy balancing).

4. **Conditional `code-map` Game Lens, Content Tier Calibration & Surgical Governance Sync:**
   - Extend `scripts/code_map.py` `_classify_diff_profile()` with conditional flag `game` (routing `game-visual-auditor` strictly on game engine/loop/scene/shader/spec diffs; `False` on non-game repos) and `game_content_only` metadata (calibrating pure game asset/level/tuning batches with `>8` files and zero code/spec/security/contract/governance changes to `Tier 2` + `game-visual-auditor` instead of spurious `Tier 3` ADR friction).
   - Apply minimal surgical updates to `GEMINI.md` §3 (`<= 6,500` B), `skills/harness/SKILL.md`, `skills/harness/references/multi-agent-orchestration.md`, `skills/deep-grill/SKILL.md`, `skills/audit/SKILL.md`, `guard/plugins.py`, `guard/hooks/{common,pre_invocation}.py`, `.harness/token_budget.json`, and `.harness/manifest.json` while keeping synchronized version pinned at `3.3.1`.

## Alternatives Considered

### Alternative 1: Give `game-visual-auditor` Direct Browser / Shell Execution Tools
- **Pros**: Single agent can launch the game, click around, and inspect frames interactively in one pass.
- **Cons**: Breaks Plumbwork's `VERIFIED_READONLY_AGENT_TOOLS` (`read_file`, `search_web`) security contract (`meta_audit.py` Pass 1), explodes token cost on exploratory clicks, creates non-deterministic audit outputs, and fails on native Godot/Unity/Bevy engines without Chrome.
- **Why not**: Rejected in favor of the decoupled `game_capture.py` (deterministic capture + Contact Sheet composer) + `read-only` `game-visual-auditor` design, which preserves zero-mutation security, runs deterministically across Web and native engines, and costs a single `read_file` image inspection.

### Alternative 2: Add `game-hygiene` and `game-capture` as Top-Level `plumb-guard` Subcommands and Spawn 5 Separate Game Subagents
- **Pros**: Shorter `plumb-guard game-hygiene` CLI spelling and dedicated personas for level design, audio, and shaders.
- **Cons**: Breaks the `ADR-0015`/`ADR-0017`/`ADR-0022` `25`-subcommand Guard CLI freeze, fragments design context across competing agents, and inflates Tier-3 dispatch cost.
- **Why not**: Rejected under YAGNI and surface-freeze constraints; placing scripts inside `skills/game-engineering/scripts/` mirrors `media_qc.py` and `check_ui_matrix.py`, while domain guidance lives cleanly in on-demand `skills/game-engineering/references/`.

### Alternative 3: Add 3 Top-Level Game Skills (`game-engineering`, `game-director`, `game-art-pipeline`)
- **Pros**: Dedicated `/game-art` slash trigger alongside `/game-director` and `/game-engineering`.
- **Cons**: Consumes ~`720` B of the remaining `1,511` B ADR-0009 frontmatter headroom (`9,289 / 10,800` B) and creates trigger overlap with `media-studio` and `game-engineering`.
- **Why not**: Rejected by operator decision `A3` in favor of `2` skills (`game-engineering`, `game-director`) with `art-pipeline.md` loaded progressively under `skills/game-engineering/references/`.

## Consequences

### Positive
- Game projects gain an end-to-end closed loop: `game-director` (`GAME_SPEC.md`) -> `game-engineering` + engine/art references -> `check_game_hygiene.py` + `game_capture.py` (Contact Sheet + telemetry) -> read-only `game-visual-auditor`.
- Non-game repositories incur zero extra auditor fan-out (`game=False`), zero extra CLI commands, and minimal frontmatter growth (`~360` B, preserving `> 1,100` B headroom below `10,800` B).
- Pure game content/asset/level tuning batches avoid unnecessary Tier-3 ADR friction while preserving mandatory visual/hygiene verification, and invariant-based tests preserve `GEMINI.md` Rule 9 during game-feel tuning.
- Both new verification scripts work standalone in pure Python `3.10+` stdlib and bundle cleanly into `dist/plugins/game-engineering*.zip`.

### Negative
- Existing pinned inventory tests asserting `9` agents, `19` top-level skills, or empty `PLUGIN_CATALOG["game-engineering"].extra_files` require explicit operator-authorized Rule 9 updates (`tasks.md` `## Authorized Test Modifications`).
- Live Web/Godot frame capture in `game_capture.py` depends on optional local Playwright or Godot binaries (gracefully failing loud with `BLOCKED` diagnostics when absent while keeping `evaluate`/`compose` 100% stdlib).

### Risks
- **False-positive `game=True` lens activation on non-game repos:** Mitigated by matching explicit game engine/shader/spec paths (`project.godot`, `*.gd`, `*.tscn`, `*.unity`, `*.wgsl`, `GAME_SPEC.md`) and scoping content regexes strictly to non-test, non-doc code files with unmistakable simulation/engine markers, pinned by regression tests against `test_adr0022` Cases A–C.
- **Path traversal or SSRF in `game_capture.py` / `check_game_hygiene.py`:** Mitigated by `O_NOFOLLOW` regular-file reads, strict root confinement rejecting `..` and escaping symlinks, loopback-only ephemeral HTTP serving with per-run session token, and bounded file/frame size ceilings.
- **Standalone plugin path drift or token-budget violations:** Mitigated by `rewrite_plugin_markdown()` depth-aware script/template path rewriting paired with `_rewrite_game_engineering_agy_guard()`, explicit `.harness/token_budget.json` caps for every new Markdown file, and `meta_audit.py --all --strict` + `build_plugins.py --validate --zip` gates.

## Failure Modes & Rollback
- **Missing Playwright or Godot binary during live capture:** `game_capture.py capture-web` / `capture-godot` exits `2` with an explicit JSON/stderr `BLOCKED` diagnostic naming the missing binary and never attempts remote package installation.
- **Corrupt, truncated, or unsupported PNG input to `game_capture.py compose`/`evaluate`:** Fails closed with structured error reporting (`exit 2`) rather than emitting silent black frames.
- **Rollback:** Reverting the `ADR-0025` commits cleanly restores the `9`-agent / `19`-skill catalog, `4`-flag `code_map.py` profile, and single-skill `PLUGIN_CATALOG["game-engineering"]` with zero persistent state schema migrations.
