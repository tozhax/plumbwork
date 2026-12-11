---
name: porter
description: >-
  Bidirectional ecosystem adapter, suitability analyzer, and rule transpiler between Antigravity and external AI coding
  agents (Cursor, Claude Code, Codex, Cline, Windsurf, Aider, etc.). Invoke when porting, exporting, importing,
  converting, or syncing rules, instructions, or skills across AI tools. Not for upgrading application package
  dependencies or runtimes (use 'harness' dependency-upgrade).
---

# Porter: Universal AI Agent Bridge & Suitability Transpiler

A deterministic bidirectional bridge and compiler connecting Plumbwork with any external AI coding environment (Claude Code, Cursor, Windsurf, Hermes, Cline, Aider, Copilot, ChatGPT Codex, or emerging autonomous frameworks).

---

## Core Philosophy

1. **Pre-Flight Inspection Before Mutation:** Never write, copy, or mutate files blindly upon receiving an external rule. Always execute an analysis gate first.
2. **Constitutional Sanitization (Anti-Slop & Test Invariant):** Strip conversational fluff, forced sycophancy, and test-weakening instructions from incoming rules.
3. **Multi-Hop Lossless Manifest (`.harness/manifest.json`):** Prevent the "Telephone Game" (information decay across successive agent migrations A -> B -> C) by anchoring all exports and imports to a machine-readable canonical manifest.
4. **Natural Intent Agnosticism:** Works across any agent framework or custom workflow without requiring rigid keyword invocations.

---

## Operating Protocols

### Protocol 1: Inward Adaptation (Importing External Rules)

When a user provides an external file (e.g. `.mdc`, `.cursorrules`, `CLAUDE.md`, `AGENTS.md`), a local skill directory, a local `.zip` bundle, or a remote URL:

1. **Run Inspection (Dry-Run / Read-Only):**
   ```bash
   plumb-porter inspect <file_dir_zip_or_url>
   # Or from the repository checkout:
   python3 porter.py inspect <file_dir_zip_or_url>
   ```
   Local skill directories and `.zip` bundles are inspected strictly read-only without extraction, symlink traversal, or auto-staging into `rules/` (`GEMINI.md` Rule 16).
2. **Present the Suitability & Adaptability Report:**
   Output the formatted report to the user detailing:
   - Detected format and proposed classification (`skill`, `agent`, or project rule).
   - Constitutional score (0-100) and any flagged test-weakening or sycophantic directives.
   - Overlap check against every existing skill and subagent in the harness.
   - Clean preview of sanitized content.
   - **Optional Isolated Behavioral Probe (`Propose–Probe–Compose` Sandbox):** When an external rule carries `NEEDS_REVIEW` items or alters $\ge 1$ normative behavioral requirement whose runtime effect cannot be proven by lexical regexes alone, stage the sanitized preview in `<appDataDir>/brain/<conversation-id>/scratch/`, dispatch two isolated read-only subagent runs (`invoke_subagent` with `doc-research` or read-only `self`, passing the candidate clause in the parent-authorized `Task Objective` header, bounded to at most 3 attempts per `GEMINI.md` Rule 13) against a two-case micro-task fixture (one violating scenario and one clean control scenario, without copying literal candidate phrasing per `GEMINI.md` Rule 9 `C9`), and compose only clauses that catch $\ge 1$ target defect with $0$ new false positives and zero over-abstraction, scope inflation, or boundary erosion (`GEMINI.md` Rules 9 & 18).
3. **Interactive Decision Gate:**
   Ask the user how they wish to proceed:
   - `[1]` (Recommended) Sanitize and import as a new modular skill or subagent.
   - `[2]` Merge guidelines into an existing related skill.
   - `[3]` Cancel.
4. **Execute Mutation Upon User Confirmation:**
   ```bash
   plumb-porter import <file_or_url> --as-skill <name>
   # Or from the repository checkout:
   python3 porter.py import <file_or_url> --as-skill <name>
   # To stage into a live Guard-protected configuration (human confirmation required):
   plumb-guard porter stage <file_or_url> --name <name>
   ```

---

### Protocol 2: Outward Transpilation (Exporting to External Platforms)

When the user asks to prepare or export the project for teammates or external agents:

1. **Identify Target Format** (see [references/harness-capabilities.md](./references/harness-capabilities.md) for the full cross-harness capability, subagent degradation, and hook compatibility matrix):
   - `claude`: Generates `CLAUDE.md`, `.claude/skills/<name>/SKILL.md` (with support files), `.claude/agents/<name>.md` (native Claude Code subagents with `tools:` allow-lists, plus `.claude/harness/agents/<name>.md` verbatim), and `templates/`.
   - `cursor`: Generates `.cursor/rules/*.mdc` with glob frontmatter, plus `.cursor/skills/`, `.cursor/agents/` (verbatim + build-time inline fallback `.cursor/agents/degraded/<name>.md`), and `templates/`.
   - `universal`: Generates open-standard `AGENTS.md` (OpenAI, Codex, Copilot, DeepSeek, Gemini CLI) plus verbatim `.agents/skills/`, `.agents/agents/` (plus build-time inline fallback `.agents/agents/degraded/<name>.md`), and `templates/`.
   - `aider`: Generates `CONVENTIONS.md` and `.aider.conf.yml` plus `.aider/skills/`, `.aider/agents/` (plus build-time inline fallback `.aider/agents/degraded/<name>.md`), and `templates/`.
   - `generic`: Generates tool-agnostic `RULES.md` plus verbatim `skills/`, `agents/` (plus build-time inline fallback `agents/degraded/<name>.md`), and `templates/`.
   - `all`: Exports all supported targets simultaneously.
2. **Compile Manifest & Export:**
   ```bash
   plumb-porter export --target <target> --out <destination_directory>
   # Or from the repository checkout:
   python3 porter.py export --target <target> --out <destination_directory>
   ```
3. **Verify Zero Runtime Leaks:**
   Ensure no internal Antigravity tags (`<RULE[...]`, `<appDataDir>/brain/...`) or unresolvable internal tool names (`invoke_subagent`, `manage_task`) remain in synthesized rule files (`CLAUDE.md`, `.cursor/rules/*.mdc`, `AGENTS.md`, `CONVENTIONS.md`, `RULES.md`), Claude native subagents (`.claude/agents/*.md`), or compiled degraded inline wrappers (`<AGENTS_DIR>/degraded/*.md`), while verbatim support files (`skills/`, `<AGENTS_DIR>/<name>.md`, `templates/`) remain byte-identical for lossless hash parity.

---

### Protocol 3: Generating Universal Manifest

To generate or refresh the lossless machine-readable snapshot:
```bash
plumb-porter manifest
# Or from the repository checkout:
python3 porter.py manifest
```
This writes or updates `.harness/manifest.json`.
