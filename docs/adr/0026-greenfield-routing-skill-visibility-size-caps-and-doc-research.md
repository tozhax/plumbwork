# ADR-0026: Greenfield Routing, DB/Data Skill Visibility, Antigravity 24 KB / 46 KB Ceilings, and `doc-research` Coexistence

**Date**: 2026-12-11
**Status**: accepted
**Amends**: [ADR-0021](0021-skill-ecosystem-slimming-and-retro-cadence.md) (partial: restores passive model visibility on `data-analysis` and `database-migrations`, retaining `disable-model-invocation: true` on `audit`, `renew`, `retro`, and `upstream-auditor`), [ADR-0022](0022-auditor-consolidation-tiered-findings-and-audit-bundle.md) (partial: renames `agents/research.md` to `agents/doc-research.md` and adds `"research.md"` to `RETIRED_AGENT_FILES` while keeping `10` total read-only subagents), [ADR-0024](0024-token-budgets-ui-baseline-gates-design-drift-and-degraded-porter.md) (partial: enforces Antigravity's `<= 24,000`-byte `SKILL.md` body ceiling and `<= 46,080`-byte `references/**/*.md` single-read ceiling in `meta_audit.py` Pass 8 and `.harness/token_budget.json`)
**Deciders**: Human Operator (`tugay`), Plumbwork Maintainers
**Proposed By**: User (post-external-evaluation improvement package), refined with Model (`Gemini 4 Neon, XHigh`)
**Approved By**: User (`2026-12-11`, after 3-round `spec-consistency-auditor` Pre-Code Plan Gate)
**Authority**: User Ratification

## Context

An independent external evaluation of Plumbwork surfaced five concrete, non-benchmark friction points in everyday developer workflows:

1. **Greenfield & Inflected Turkish Routing Gaps (`guard/hooks/pre_invocation.py`, `GEMINI.md`, `skills/harness/SKILL.md`):** Inflected Turkish greenfield and crash prompts (`"yılan oyunu yap"`, `"web uygulaması oluştur"`, `"site kur"`, `"program yaz"`, `"uygulama çöküyor"`) missed `PreInvocation` patterns; pasted external review/bullet blocks lacking `---` separators leaked unrelated skill hints (e.g., `rustify`, `marathon`); `GEMINI.md` lacked a concise Greenfield Routing note distinguishing single-file prototypes (`vibecoder`), games (`game-engineering`/`game-director`), and multi-file apps/CLIs/sites (`harness`) without forcing plain `>8`-file greenfield scaffolds into heavy Tier-3 ADR/interview loops; and `skills/harness/SKILL.md`'s frontmatter `description` did not explicitly mention greenfield multi-file apps, CLIs, and sites.
2. **Hidden Everyday Domain Skills (`skills/database-migrations/SKILL.md`, `skills/data-analysis/SKILL.md`):** `ADR-0021` marked both skills `disable-model-invocation: true`, which hides them from passive host frontmatter discovery and requires exact slash commands in non-Antigravity exports (and missed colloquial Turkish column/table/data-transfer and CSV/Excel/sales-data analysis requests in `PreInvocation`).
3. **Antigravity File-Size Ceilings (`24,000 B` Skill Body / `46,080 B` `read_file` Cap):** Three top-level skills (`skills/ui-refinery/SKILL.md` at `39.8 KB` body, `skills/sweetspot/SKILL.md` at `28.1 KB` body, and `skills/rustify/SKILL.md` at `26.9 KB` body) exceeded Antigravity's `24,000`-byte ceiling, `ui-refinery/SKILL.md` buried its mandatory `## Delivery Gate` at line 378, and `skills/ui-refinery/references/copywriting.md` (`50.7 KB`) exceeded Antigravity's `46,080`-byte single `read_file` cap while `.harness/token_budget.json` and `meta_audit.py` Pass 8 did not enforce these two host ceilings.
4. **Built-in `research` Agent Shadowing (`agents/research.md`):** Naming Plumbwork's documentation-extraction agent `agents/research.md` shadowed Antigravity's built-in `research` subagent instead of coexisting cleanly beside it.
5. **Minor Repository Drift:** Legacy `hadbilen/plumbwork` header URLs remained on line 3 of four test modules, and `CONTRIBUTING.md:27` still referenced `v3.0.0`.

## Decision

We adopt five coordinated improvements preserving pure Python `3.10+` stdlib core, `25`-subcommand `guard/cli.py` freeze, `5`-emitter Porter freeze, `guard/agy_hooks.py <= 32,768 B`, `GEMINI.md <= 6,500 B`, and `skills/*/SKILL.md` aggregate frontmatter `<= 10,800 B`:

1. **Greenfield Routing, Inflected Turkish Hooks & Tightened Pasted-Review Stripping:**
   - Extend `guard/hooks/pre_invocation.py` with inflected Turkish greenfield/crash patterns (`oyun\w*\s+(?:uygulama\w*\s+)?yap...`, `uygulama\w*\s+(?:yap|yaz|oluştur)...`, `site\w*\s+(?:yap|kur|oluştur)...`, `program\w*\s+yaz...`, `çök\w*`) guarded with passive-voice and Turkish noun-stem exclusions (`yapısı`, `kuralları`, `yazısı`, `yazarı`) and short/polite request parity (`_SHORT_ACTION_INTENT_RE`, `_QUESTION_ONLY_ACTION_VERB_RE` requiring `mısın/misin(iz)` on `ar`/`er`/`abilir`/`ebilir` to keep 3rd-person meta-questions silent). Suppress implicit `harness` when `game-engineering`/`game-director` match without heavy-workflow prose (mirroring `vibecoder`).
   - Isolate backticked `` `<USER_REQUEST>...</USER_REQUEST>` `` in `guard/hooks/common.py:_extract_user_request_with_inline` (reused by `_extract_explicit_inline_command_tokens`), run `_strip_pasted_review_and_quote_blocks` on untruncated `prompt_with_inline` before stripping inline code and slicing `hint_scan_text` at `16,384` chars, and tighten `_strip_pasted_review_and_quote_blocks` to strip bold/plain report headers without `---`, numbered findings + indented sub-bullets, review-framed `>= 2`-signal bullet blocks, and unframed `>= 2`-item `file.ext:line` critique lists without harming genuine user action lists, diff-then-request prompts, read-only meta-questions, or file-path non-collision controls.
   - Add a 2-line **Greenfield Routing** bullet to `GEMINI.md` §3 (mirrored in `skills/harness/SKILL.md` §1) keeping plain `>8`-file greenfield boilerplate scaffolding at Tier 2 unless auth, schema, crypto, or protocol boundaries are present, and update `skills/harness/SKILL.md` frontmatter `description`.
2. **Restore `database-migrations` & `data-analysis` Model Visibility:**
   - Remove `disable-model-invocation: true` from `skills/database-migrations/SKILL.md` and `skills/data-analysis/SKILL.md`, retaining `disable-model-invocation: true` strictly on `audit`, `renew`, `retro`, and `upstream-auditor`.
   - Add natural Turkish column/table/data-transfer patterns to `database-migrations` (with a context disambiguation guard suppressing implicit matches on HTML/CSS/React/Excel/CSV/DataFrame prompts lacking explicit DB/SQL/migration keywords) and filename-aware Turkish CSV/Excel/sales-data patterns to `data-analysis` (staying silent on read-only theoretical questions).
3. **Antigravity Host Size Ceilings (`<= 24,000 B` Skill Body / `<= 46,080 B` Reference) & Lossless Progressive Disclosure:**
   - Move `## Delivery Gate` to the top of `skills/ui-refinery/SKILL.md` and extract Part 1 Slop Clusters, Craftsmanship `C-1..C-5` prose, extended rule fixes, Liveliness Levers/Design Reads, and Functional Patterns to `skills/ui-refinery/references/rules-and-liveliness.md` (preserving all 40 `R-01..R-40` IDs, checklists, and scanner contracts in `SKILL.md` at `<= 24,000 B`).
   - Extract deep 4-Axis Benchmark Sensors, Domain Playbooks `A`–`F`, and multi-row Experiment Ledger examples from `skills/sweetspot/SKILL.md` to `skills/sweetspot/references/domain-playbooks-and-sensors.md` (`SKILL.md <= 24,000 B`).
   - Tighten `skills/rustify/SKILL.md` to `<= 24,000 B` while preserving all 5 stages, Six Red Lines, Verification Tiers `V1`–`V3`, and every pinned ABI/Edition-2024/1.100.0/safety contract across `SKILL.md` and existing `references/{c-cpp-abi-and-embedded,managed-go-python}.md`.
   - Losslessly split `skills/ui-refinery/references/copywriting.md` (`50.7 KB`) into `copywriting.md` (core Tone & Voice, Honesty, Voice Calibration, Deterministic Scan CLI, Checklist) and `copywriting-patterns.md` (Rhythm & Structure, Hygiene & Markdown, Turkish `TR-1`–`TR-7`), each `<= 46,080 B`, with bidirectional cross-links.
   - Enforce `MAX_SKILL_BODY_BYTES = 24000` (with fail-closed `read_err`/`UnicodeDecodeError`/`FrontmatterError` `CRITICAL` checks) and `MAX_REFERENCE_FILE_BYTES = 46080` (both actual bytes and configured caps) in `scripts/meta_audit.py` Pass 8 and tighten `.harness/token_budget.json`.
4. **Rename `agents/research.md` -> `agents/doc-research.md` with Safe Legacy Pruning:**
   - Replace `agents/research.md` with `agents/doc-research.md` (`name: doc-research`, `tools: [read_file, search_web]`) coexisting alongside Antigravity's built-in `research` agent without shadowing it.
   - Register `"research.md"` in `guard/environment.py:RETIRED_AGENT_FILES` and `_RETIRED_AGENT_MARKERS` (extending `has_harness_marker` to cover pre-`v2.4` Plumbwork `research.md` provenance), register `"research"` -> `"doc-research"` in `porter/analyzer.py:_CONSOLIDATED_AGENT_DESCRIPTIONS`, emit `ADR-0026`-specific rejection guidance in `guard/porter_bridge.py` and `porter.py`, allow `(?<!(?i:built-in)\s)` in `scripts/meta_audit.py` Pass 2 `_extract_subagents`, keep both `"research"` and `"doc-research"` in read-only hook sets (`common.py`, `pre_tool_use.py`, `_workflow_ast.py`), and update `PreInvocation` routing, live docs, `.harness/token_budget.json`, and `.harness/manifest.json`.
5. **Minor Repository Cleanup:**
   - Update line-3 docstring URLs (`hadbilen/plumbwork` -> `tozhax/plumbwork`) in `tests/test_provenance.py`, `tests/test_test_boundary.py`, `tests/test_synthetic_markers.py`, and `tests/test_w4_preflight_remediation.py` (preserving intentional legacy fixtures at `L329–330`), and update `CONTRIBUTING.md:27` (`v3.0.0` -> `v3.x`).

## Alternatives Considered

### Alternative 1: Keep `agents/research.md` Shadowing Built-in `research`
- **Pros:** Zero reference or test transitions.
- **Cons:** Prevents users from reaching Antigravity's evolving native `research` agent and creates confusion between host-provided and Plumbwork-provided tool contracts.
- **Why not:** Clean namespacing (`doc-research`) plus fail-closed upgrade pruning (`RETIRED_AGENT_FILES`) gives users both capabilities with zero ambiguity.

### Alternative 2: Enforce `<= 24,000 B` on Raw `SKILL.md` Including Frontmatter Across All 20 Skills
- **Pros:** Slightly simpler `st_size` check without frontmatter parsing.
- **Cons:** Forces churn on untouched `skills/audit/SKILL.md` (`24,138 B` raw / `23,650 B` body) and `skills/media-studio/SKILL.md` (`24,015 B` raw / `23,461 B` body) even though their bodies already sit below `24,000 B`.
- **Why not:** Parsing frontmatter via `split_frontmatter` in Pass 8 accurately enforces Antigravity's `24,000 B` skill-body ceiling across all 20 skills while keeping `ui-refinery`, `sweetspot`, and `rustify` under `24,000 B` raw as well.

## Consequences

### Positive
- Natural inflected Turkish greenfield, crash, DB-migration, and data-analysis requests route accurately on first turn without false positives on meta-questions, noun forms, HTML tables, or pasted review lists lacking `---`.
- `database-migrations` and `data-analysis` are passively discoverable in Antigravity and exported Claude Code profiles again while staying well under the `10,800 B` aggregate frontmatter cap.
- Every `SKILL.md` body fits inside `24,000 B` (with `ui-refinery`'s Delivery Gate front-loaded), every `references/**/*.md` fits inside a single `46,080 B` `read_file` call, and Pass 8 mechanically prevents future regressions.
- `agents/doc-research.md` eliminates built-in `research` shadowing, and upgrading hosts safely back up and prune Plumbwork's legacy `agents/research.md` while preserving custom user files.

### Negative
- Active `dmi=false` frontmatter increases by `~980 B` (from `6,958 B` to `~7,940 B`, still well within the `10,800 B` Pass 2 budget).
- Existing callers referencing `TypeName="research"` for Plumbwork's custom contract should switch to `TypeName="doc-research"` (while built-in `research` continues to work with read-only hook protection).

### Risks
- **Over-aggressive pasted-review stripping hiding legitimate user instructions:** Mitigated by requiring either explicit report boundaries + tail signals, audit-finding prefixes, review-framing cues + `>= 2` items & `>= 2` critique signals, or `>= 2` consecutive `file.ext:line` critique bullets, pinned by positive and negative regression tests.
- **Accidental deletion of custom user-authored `agents/research.md` on upgrade:** Mitigated by `can_retire_legacy_harness_agent_file` requiring either `install_receipt.json` tracking or line-anchored `# Research & Heavy Ingestion Agent` / `name: research` plus Plumbwork provenance markers, always moving retired files into `<state_dir>/backups/install_<ts>/` (`install.py`) or `<state_dir>/backups/init_<ts>/` (`plumb-guard init`) first.

## Failure Modes & Rollback
- **Restoring a retired `agents/research.md`:** `install.py` archives retired agent files non-destructively into `<state_dir>/backups/install_<ts>/agents/research.md` and `plumb-guard init` archives them into `<state_dir>/backups/init_<ts>/agents/research.md` (`state_dir() / "backups"`, outside `<config_dir>`) before removal.
- **Re-hiding `database-migrations` / `data-analysis`:** Re-adding `disable-model-invocation: true` to either skill's YAML frontmatter reverts passive loading immediately without affecting slash or `PreInvocation` routing.
- **Rolling back `meta_audit.py` Pass 8 ceilings:** All per-file caps remain data-driven in `.harness/token_budget.json` alongside clean named ceiling constants in `scripts/meta_audit.py`.
