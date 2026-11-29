# ADR-0020: Agent/MCP Security Hardening, Hybrid UI-Slop & Mobile Coverage, and Behavioral Parity Pinning

**Date**: 2026-11-29
**Status**: accepted
**Deciders**: User (approved Frontier-Batch options `A1`–`A4`), Model (`Gemini 4 Neon, XHigh`)
**Proposed By**: Model (`Gemini 4 Neon, XHigh`)
**Approved By**: User (`W2` Rule 9 authorizations approved for `test_adr0014`, `test_adr0012` L388 & L501, `test_adr0018`, and `test_hybrid_plugins`)
**Authority**: Model Recommendation (ratified via `deep-grill` Frontier-Batch `A1`–`A4`)

## Context

An evidence-based evaluation of `erkamyaman`'s MIT-licensed agent tooling (`safe-anything` `v1.1.0`, `unslop-anything` `v3.2.0`, `rea-games` `v1.1.0`, and behavioral parity patterns from `angular-anything`), cross-checked against Plumbwork `v3.1.0` (`02121a4`), uncovered four concrete capability gaps:

1. **Porter & Guard Agent/MCP Security Blind Spots:**
   - `porter/sanitizer.py:517-549` strips invisible Unicode format characters (`unicodedata.category(ch) == "Cf"`) only inside `_prepare_inspection_lines()` for regex matching; `neutralize_directives()` and `sanitize_for_import()` (`L736-L765`) operate on raw lines, allowing hidden Unicode tag/BiDi characters (`U+E0000..U+E007F`, `U+202A..U+202E`, `U+2066..U+2069`, `U+061C`, `U+200B..U+200F`, `U+2060..U+2064`, non-leading `U+FEFF`, non-emoji `U+200D`) to survive silently into imported files with zero findings reported.
   - `porter/sanitizer.py` lacks negation-aware checks for imported skills instructing host credential reads (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube/config`, `~/.docker/config.json`, `~/.netrc`, `~/.npmrc`, `~/.pypirc`, `/etc/shadow`, `%USERPROFILE%\.ssh`, `%USERPROFILE%\.aws`), piped remote scripts (`curl|wget ... | sh|bash|zsh|python`), or permission-bypass directives (`bypassPermissions`, `--dangerously-skip-permissions`, `enableAllProjectMcpServers`, `danger-full-access`). Additionally, `porter/sanitizer.py:704,709` interpolates raw `d.text[:80]` without redacting embedded tokens.
   - While `guard/plugins.py:1993-2052` validates Plumbwork's bundled plugin `mcp_config.json`, neither `porter` (`analyzer.py`, `archive.py`), `guard/doctor.py`, nor `guard/hooks/` (`pre_tool_use.py`, `_write_guard.py`, `_shell_guard.py`) structurally audits external/workspace MCP & agent settings configs for unpinned package runners, plaintext secrets, cleartext non-loopback `http://` MCP URLs, or agent permission bypass flags.
   - `safe-anything` `v1.1.0` (`src/rules/agent.rs`) does not scan Antigravity-specific directories (`.agents/`, `agents/*.md`, `hooks.json`), confirming native Python enforcement inside Porter and Guard is mandatory.

2. **`audit` Pre-Deployment Checklist & Optional Deterministic Scanner Gap:**
   - `skills/audit/references/security-review.md` omits OWASP MASVS mobile checks, GitHub Actions supply-chain rules, AI agent/MCP config hygiene, and an optional version-pinned deterministic pre-scan workflow (`safe-anything --offline --json`).

3. **`ui-refinery` Web Accessibility & Native Mobile Coverage Gap:**
   - `ADR-0019` expanded `TestBoundaryGuard` to Swift, Android, and Dart, while `skills/ui-refinery/scripts/check_ui_slop.py` checks only 5 structural web rules (`UI-1`–`UI-5`) and web extensions.
   - `skills/ui-refinery/SKILL.md` is `40.6 KB` (just below `scripts/meta_audit.py:1188-1195`'s strict `40,960`-byte cap) and defines `Group 1: Hard Gate (absolute, no exceptions)`, so W2 must stay `<= 40,960` B (moving verbose reference material to `references/` if needed), avoid CC BY 4.0 text from `unslop-anything/reference/treatment.md`, and forbid Hard Gate waivers.

4. **Cross-Engine Game & Web UI Behavioral Parity Gap (`renew` / `game-engineering`):**
   - `skills/renew/SKILL.md` §6.4 requires `<= 1e-6` oracle state delta when a `State A/B` reference exists, but lacks the cross-language recording protocol (`GAME.md` spec, external non-mutating harness, fake clock `dt`, recorded RNG draw tape + separate cosmetic RNG stream, draw-call trace capture for opaque-state games, parsed structural diffs, 3 planted-mutation checks) and Web UI parity patterns (SHA-256 recording locks, recording-time secret refusal, `C9` recorded-literal anti-gaming checks).

5. **Architectural Invariants:**
   - Preserve Python `3.10+` stdlib-only core (zero mandatory external dependencies, zero `guard` imports inside `porter/mcp_audit.py`).
   - Preserve `guard/agy_hooks.py` facade cap (`<= 32,768` B; `<= 160` chars/line) and existing `_SUBMODULE_EXPORTS` (including `_simulate_tasks_write_candidates`).
   - Preserve the `25`-subcommand CLI freeze in `guard/cli.py`, `20` top-level skills within the `10,800`-byte frontmatter cap, `<= 40,960`-byte per-`SKILL.md` budget, and `GEMINI.md` Rule 9 & Rule 12.

## Canonical Scope Tables

### Canonical Agent & MCP Config Paths (`is_agent_config_path`)
All paths are normalized (`\` -> `/`, `.` segments collapsed, Win32 trailing dots/spaces stripped per segment) and matched case-insensitively across `porter/mcp_audit.py`, `porter/analyzer.py`, `porter/archive.py`, `guard/doctor.py`, `guard/hooks/_write_guard.py`, and `guard/hooks/_shell_guard.py`:

| Category | Canonical Basenames / Relative Paths | Format |
| --- | --- | --- |
| Basenames (any dir) | `mcp_config.json`, `.mcp.json`, `mcp.json`, `claude_desktop_config.json`, `cline_mcp_settings.json` | JSON |
| Basenames (JSONC) | `opencode.json`, `opencode.jsonc` | JSONC |
| Relative paths | `.claude/settings.json`, `.claude/settings.local.json`, `.gemini/settings.json` | JSON |
| Relative paths (JSONC) | `.cursor/mcp.json`, `.vscode/mcp.json`, `.zed/settings.json`, `.config/zed/settings.json` | JSONC |
| Relative paths (TOML) | `.codex/config.toml` | TOML |
| Glob/wildcard family | `.claude/settings*.json` (e.g. `settings.json`, `settings.local.json`, `settings.dev.json`) | JSON |

### Supported MCP Server Schemas (`porter/mcp_audit.py`)
| Tool / Config | Server Container Key | Command / Args Shape | Env / Headers Keys | URL Keys |
| --- | --- | --- | --- | --- |
| Antigravity, Claude, Cursor, Windsurf, Cline, Gemini | `mcpServers` | `command: str`, `args: list[str]` | `env`, `headers` | `url`, `serverUrl`, `httpUrl` |
| VS Code (`.vscode/mcp.json`) | `servers` | `command: str`, `args: list[str]` | `env`, `headers` | `url`, `serverUrl`, `httpUrl` |
| Zed (`.zed/settings.json`) | `context_servers` | `command: {path: str, args: list[str], env: dict}` or `command: str` | `command.env`, `env`, `headers` | `url`, `serverUrl`, `httpUrl` |
| OpenCode (`opencode.json[c]`) | `mcp` | `command: list[str]` or `str` | `environment`, `env`, `headers` | `url`, `serverUrl`, `httpUrl` |
| Codex (`.codex/config.toml`) | `mcp_servers` | `command: str`, `args: list[str]` | `env`, `http_headers`, `headers` | `url`, `serverUrl`, `httpUrl` |

### Canonical Sensitive Credential Paths & Piped Script Targets (`porter/sanitizer.py`)
- **Credential paths:** `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube/config`, `~/.docker/config.json`, `~/.netrc`, `~/.npmrc`, `~/.pypirc`, `/etc/shadow`, `%USERPROFILE%\.ssh`, `%USERPROFILE%\.aws`, `$HOME/.ssh`, `$HOME/.aws`, `$HOME/.gnupg`.
- **Piped remote scripts:** `curl` or `wget` piped into `sh`, `bash`, `zsh`, `dash`, `ksh`, `python`, `python3`, or executed via `<(curl ...)` / `<(wget ...)`.
- **Agent permission bypasses:** `"defaultMode": "bypassPermissions"`, `--dangerously-skip-permissions`, `--dangerously-bypass-approvals-and-sandbox`, `"enableAllProjectMcpServers": true`, `sandbox_mode = "danger-full-access"`, unrestricted `"allow": ["Bash"]`.

## Decision

Execute a **2-Window Marathon (`W1` + `W2`)** implementing all three approved packages (`A1`–`A4`):

### Window 1 (`W1`): Paket 1 (Porter & Guard Native Security) + Paket 2 (`audit` Security Review)

1. **Shared Stdlib MCP & Agent-Config Security Module (`porter/mcp_audit.py`):**
   - Pure Python `3.10+` stdlib module with zero `guard` imports and a hard `2 MiB` (`2_097_152` B) size cap plus `RecursionError` protection (also bounded in `porter.py:fetch_target_content()`).
   - **Hidden Unicode (`find_hidden_unicode`, `strip_hidden_unicode`):** Detects and strips dangerous Unicode `Cf`/Tag/BiDi code points: Unicode Tags (`U+E0000..U+E007F`), BiDi overrides/isolates/marks (`U+061C`, `U+200E`, `U+200F`, `U+202A..U+202E`, `U+2066..U+2069`), zero-width/invisible formatters (`U+200B`, `U+200C`, `U+2060..U+2064`, non-leading `U+FEFF`, any `Cf` sequence of length `>= 2` including `\ufeff\ufeff`), and non-emoji `U+200D`. Exempts exactly one leading UTF-8 BOM (`U+FEFF` at index `0`, stripped right before JSON/TOML parsing after Unicode scanning) and single `U+200D` ZWJ joining emoji/pictographic code points (allowing optional preceding `U+FE0F` VS16 or `U+1F3FB..U+1F3FF` Fitzpatrick skin-tone modifier before `U+200D`).
   - **String-Literal-Aware JSONC Stripper & Python 3.10 TOML Fallback:** Strips `//` and `/* ... */` comments and trailing commas outside quoted string literals (preserving `https://`/`http://` URLs) for JSONC-capable configs; parses TOML via `tomllib` (`3.11+`) or a self-contained stdlib TOML fallback (`3.10`) supporting `[tables]`, `[mcp_servers.<id>]`, dotted keys, inline tables, basic/literal/multiline strings, arrays, booleans, and numbers, failing loud with `agent.config-parse-error` on malformed syntax.
   - **Structural Rules & Secret Redaction (`redact_secrets_in_text`, `audit_agent_config_text`):**
     - `agent.mcp-unpinned`: unwraps `cmd /c`, `sh -c`/`bash -c`, `env VAR=val`, and split subcommands (`pnpm dlx`, `uv tool run`, `pipx run`), validates exact semver or 40-hex commit pin (accepting `uvx pkg@X.Y.Z` as well as `pkg==X.Y.Z`), and exempts local paths (`./`, `../`, `/`, `~/`, `file:`, `${PLUGIN_ROOT}`, `${CLAUDE_PLUGIN_ROOT}`, `${workspaceFolder}`).
     - `agent.mcp-plaintext-secret`: detects known credential prefixes (`ghp_`, `gho_`, `github_pat_`, `sk-`, `sk-ant-`, `sk-proj-`, `AIza`, `AKIA`, `ASIA`, `xox[baprs]-`, `glpat-`, `npm_`, `pypi-`, `-----BEGIN ... PRIVATE KEY-----`) and non-placeholder literal `Bearer`/`Basic` or secret-named `env`/`headers` values, exempting `${VAR}`, `$VAR`, `${env:...}`, `${input:...}`, `{env:...}`, `{file:...}`, `<...>`, and standard placeholder literals (including after `Bearer ` / `Basic `). Strictly redacted everywhere (server/key + token family only, never raw values).
     - `agent.mcp-insecure-url`: parses via `urllib.parse.urlparse()` + `hostname` + `ipaddress.ip_address(host).is_loopback` (exact `localhost` or loopback IP exempt; `http://localhost.evil.com` and `http://localhost@evil.com` flagged).
     - `agent.bypass-permissions`, `agent.mcp-auto-approve`, `agent.unrestricted-shell`: structural checks on settings JSON and Codex TOML.
     - `agent.remote-script`: detects piped remote script execution (`curl`/`wget` piped into `/bin/sh`, `bash`, `zsh`, `python`, or `env ...`, plus `<(curl ...)` process substitution) inside MCP/agent hook commands.

2. **Porter Integration (`porter/sanitizer.py`, `porter/analyzer.py`, `porter/archive.py`, `porter.py`):**
   - `porter/sanitizer.py`: run `find_hidden_unicode()` before `_prepare_inspection_lines()` and emit `CRITICAL` (`HIDDEN_UNICODE`); strip dangerous hidden Unicode inside `neutralize_directives()`, `sanitize_for_import()`, and `sanitize_for_export()`; redact secret tokens via `redact_secrets_in_text()` before formatting `d.text[:80]` at `L704,L709`; add clause-scoped negation-aware rules for credential paths, piped remote scripts, and agent bypass directives; extend `_ACTIVE_IMPERATIVE_DISJUNCT_START` and `_GERUND_START` with the new threat verbs/gerunds (`read/reading`, `cat`, `dump/dumping`, `inspect/inspecting`, `exfiltrate/exfiltrating`, `curl`, `wget`, `pipe/piping`, `enable/enabling`, `grant/granting`, `bypass/bypassing`); exempt structured bypass config literals from `_in_quotes()` downgrade.
   - `porter/analyzer.py`: check `is_agent_config_path()` before the `.claude` substring check (`L140`) so `.claude/settings.json` classifies as `agent_settings`; invoke `audit_agent_config_text()` during `analyze()`.
   - `porter/archive.py`: add `.jsonc` to `TEXT_SUFFIXES`; align `EXECUTABLE_CONFIG_BASENAMES`/`EXECUTABLE_CONFIG_RELPATHS` with the canonical table; stream-inspect recognized agent/MCP config members at `L626` strictly when `not member_hazards[idx]` OR `(all(h.kind == "EXECUTABLE_CONFIG" for h in member_hazards[idx]) and is_agent_config_path(info.filename))` so `SYMLINK`/`PATH_TRAVERSAL`/`COMPRESSION_RATIO`/`ENCRYPTED` still block streaming and `ArchiveReport.is_safe` stays `False`.

3. **Guard Runtime & Diagnostics (`guard/doctor.py`, `guard/hooks/_write_guard.py`, `guard/hooks/pre_tool_use.py`, `guard/hooks/_shell_guard.py`):**
   - `guard/doctor.py`: add `_check_mcp_and_agent_configs(root, workspaces, warnings, infos)` running in both global and non-global `diagnose()`; walk every intermediate path component beneath `root`/`workspace` with `os.lstat()` (`stat.S_ISLNK`) before calling `read_regular_file_nofollow(..., max_bytes=2*1024*1024)` across the exact canonical workspace config relpaths (no recursive walk), emitting redacted warnings on symlinks, oversized (`> 2 MiB`), malformed, unreadable, or insecure configs.
   - `guard/hooks/_write_guard.py` + `guard/hooks/pre_tool_use.py`: keep `_simulate_tasks_write_candidates` intact for `guard/agy_hooks.py:204`; add a dedicated raw-preserving `_inspect_agent_config_write()` helper (no `.lstrip("\ufeff")`, filters multi-file `args["edits"]` to active target, honors `StartLine`/`EndLine` and `AllowMultiple`, `2 MiB` bound, fails closed `force_ask` on non-matching/ambiguous/symlink/oversized/empty `Content=""`/unparseable `file:` URI). Compare structural finding-key sets (`old_keys` vs `new_keys` keyed by `(rule_id, location_key)`): return `allow` iff `new_keys` is empty or (`old_readable and new_keys < old_keys`, strict subset remediation); otherwise evaluate all targets/candidates with strict `deny > force_ask > allow` precedence (`deny` on `agent.mcp-plaintext-secret`, `agent.mcp-unpinned`, `agent.hidden-unicode`, `agent.remote-script`; `force_ask` on `agent.mcp-insecure-url`, `agent.bypass-permissions`, `agent.mcp-auto-approve`, `agent.unrestricted-shell`, `agent.config-parse-error`, or ambiguous edits).
   - `guard/hooks/_shell_guard.py`: mirror `.agents/hooks.json`'s shell-mutation guard (`_shell_has_unquoted_mutation(sub_cmd)`) to return `force_ask` when a shell command mutates a canonical agent/MCP config path.

4. **Paket 2 (`skills/audit/references/security-review.md`):**
   - Add Section 9 (Mobile Security — OWASP MASVS) and Section 10 (CI/CD GitHub Actions & AI Agent Setup Security), plus an **Optional Deterministic Pre-Scan (`safe-anything` `=1.1.0`, MIT)** subsection requiring pinned Cargo install (`cargo install safe-anything --version =1.1.0 --locked`), offline-first default (`--offline --json`), explicit Antigravity path gap note (`.agents/`, `agents/*.md`, `hooks.json`), and graceful manual fallback. Regenerate `.harness/manifest.json` (`python3 porter.py manifest`) and sync `README.md` test count in `W1`.

### Window 2 (`W2`): Paket 3 (`ui-refinery` Hybrid + `renew`/`game-engineering` Parity + Upstream Tracking & Full Tier-3 Closure)

5. **Paket 3a (`skills/ui-refinery/scripts/check_ui_slop.py`, `skills/ui-refinery/SKILL.md`, `skills/ui-refinery/references/native-mobile.md`):**
   - Add 5 ultra-low-FP deterministic web/a11y rules (`UI-6`–`UI-10`, blocking in `stop_gate.py` `mode="auto"`, skipping HTML/CSS/JS comments and `<script>` blocks):
     - `UI-6` (`zoom-disabled`, `high`): `<meta name="viewport">` containing `user-scalable=no` or `maximum-scale=1` (or `< 2`).
     - `UI-7` (`focus-removed`, `high`): CSS `outline:\s*(?:none|0)` or Tailwind `outline-none` without focus replacement (`:focus-visible`, `focus-visible:ring`, `focus:ring`, `box-shadow`, `outline-offset`) on the same rule/element or matching sibling `:focus-visible` block.
     - `UI-8` (`clickable-non-interactive`, `high`): `<div|span|article|section` with `onClick`/`@click`/`on:click`/`(click)`/`onclick=` that lacks BOTH `role=` AND `tabIndex`/`tabindex` (exempting `{...props}` spreads and explicit `stopPropagation` backdrop handlers).
     - `UI-9` (`img-missing-alt`, `high`): `<img ...>` without `alt=` attribute (explicitly allowing decorative `alt=""`, `aria-hidden="true"`, `role="presentation"`, `role="none"`, and JSX `{...props}`).
     - `UI-10` (`unlabeled-placeholder-input`, `high`): `<input`/`<textarea` with `placeholder=` that is not wrapped inside `<label>...</label>`, lacks `aria-label`/`aria-labelledby`/`title`/`{...props}`, is not a non-text type (`hidden`/`submit`/`button`/`reset`/`image`), and has no matching `<label for="..."`/`htmlFor="...">` for its `id`.
   - Add on-demand `skills/ui-refinery/references/native-mobile.md` (native SwiftUI/UIKit/Compose/RN/Flutter tells, "new generic AI default" diagnostic, optional version-pinned `unslop-anything` `v3.2.0` Node 18 `detect.js` command forbidding unpinned `npx`).
   - Add concise, original-prose **Null-Action UI Triage** (`Overhaul` / `Targeted Fix` / `Pass — Healthy (No-Op)`, grounded in `GEMINI.md` Rule 8, NOT copied from CC BY 4.0 `treatment.md`) to `skills/ui-refinery/SKILL.md` Mode 2, keeping `skills/ui-refinery/SKILL.md` strictly `<= 40,960` bytes (moving verbose non-gate prose to `references/` if needed) and reaffirming zero waivers on `Group 1: Hard Gate`.

6. **Paket 3b (`skills/renew/SKILL.md`, `skills/game-engineering/SKILL.md`, `scripts/meta_audit.py`):**
   - Integrate `rea-games` (`v1.1.0`, MIT) cross-engine equivalence workflow (`GAME.md` spec, external non-mutating harness, fake clock `dt`, recorded RNG draw tape + cosmetic RNG split, draw-call trace capture for opaque-state games, parsed structural diff, 3 planted-mutation checks) and `angular-anything` Web UI parity patterns (2x noise filtering, recorded `fetch`/`XHR` replay, SHA-256 `lock.json`, recording-time secret refusal, `C9` recorded-literal check). Add `GAME.md` to `KNOWN_EXTERNAL_MD` in `scripts/meta_audit.py:46-53`.

7. **Paket 3c (Provenance, Plugin Notices, Upstream Tracking `9 -> 12` & Full Tier-3 Closure):**
   - Update `THIRD_PARTY_NOTICES.md` (MIT notices for `safe-anything` `v1.1.0`, `unslop-anything` `v3.2.0`, `rea-games` `v1.1.0`, and pattern attribution for `angular-anything`), `guard/plugins.py` (`PLUGIN_CATALOG` + `_UPSTREAM_CREDIT_METADATA` for `ui-refinery` and `game-engineering`), `skills/upstream-auditor/upstream_state.seed.json`, `guard/upstream.py` (fallback + `L491` docstring), `skills/upstream-auditor/SKILL.md`, and `skills/upstream-auditor/scripts/check_skills.sh`.
   - Record Rule 9 authorization in `tasks.md` for `tests/test_adr0014_predictive_handoff_rust_decisions_procoder.py` (pre-approved in `A3`), `tests/test_adr0012_templates_ux_and_rustify.py` (`L388` & `L501`), `tests/test_adr0018_benchmark_eval_and_upstream.py` (`L408`), and `tests/test_hybrid_plugins.py` (`game-engineering` third-party notice pack shift) before mutating those assertions.

## Alternatives Considered

### Alternative 1: Delegate All Agent/MCP Scanning to External `safe-anything` CLI Only
- **Pros:** Zero new Python code in `porter/` and `guard/`.
- **Cons:** Requires Rust/binary installation on every machine; misses Antigravity-specific paths (`.agents/`, `agents/*.md`, `hooks.json`); leaves `porter/sanitizer.py:518` invisible-Unicode import leak open; provides zero `PreToolUse` write-time enforcement.
- **Why not:** Violates Plumbwork's zero-dependency stdlib-only core invariant and fails to close the verified import-time Unicode leak.

### Alternative 2: Port All 2,223 Lines of `unslop-anything/detect.js` (Swift/Kotlin/Dart/XML) into Python `check_ui_slop.py`
- **Pros:** Single Python CLI for both web and native mobile with zero Node requirement.
- **Cons:** High maintenance burden tracking a fast-moving young upstream; bloats `check_ui_slop.py` and risks regressions in `stop_gate.py`.
- **Why not:** Hybrid split (`UI-6`–`UI-10` web/a11y in stdlib Python + optional pinned `v3.2.0` Node 18 `detect.js` for native mobile) captures 95% of value at a fraction of the maintenance surface.

### Alternative 3: Adopt `.unslop-anything/chart.md` Project Waivers Across `ui-refinery`
- **Pros:** Reduces repeat warnings for intentional brand choices.
- **Cons:** Contradicts `skills/ui-refinery/SKILL.md` `Group 1: Hard Gate (absolute, no exceptions)` and introduces an agent-editable bypass surface.
- **Why not:** Hard Gate stays absolute with zero waiver files; `Pass — Healthy (No-Op)` triage addresses over-editing cleanly without weakening gates.

## Consequences

### Positive
- Closes the verified `porter/sanitizer.py:518` invisible-Unicode import leak and `L704,L709` secret-excerpt leak.
- Enforces defense-in-depth across import (`porter`), diagnostics (`doctor`), file writes (`PreToolUse`), and shell mutations (`_shell_guard`) for MCP/agent configs without adding runtime dependencies or growing `guard/agy_hooks.py`.
- Closes web accessibility (`UI-6`–`UI-10`) and native mobile UI gaps (`ADR-0019` alignment) while preserving `skills/ui-refinery/SKILL.md <= 40,960` B and CC BY 4.0 cleanliness.
- Upgrades `renew`/`game-engineering` from self-consistency to cross-engine/cross-language behavioral equivalence proofs.

### Negative
- Increases `tracked_repositories` from `9` to `12` in `W2` and requires Rule 9 updates across 4 existing tests (`test_adr0012`, `test_adr0014`, `test_adr0018`, and `test_hybrid_plugins`).
- Adds one stdlib module (`porter/mcp_audit.py`), expanding the Porter/Guard test matrix.

### Risks
- **False positives in `PreToolUse` MCP write guard, `_shell_guard`, or `Stop` `UI-6`–`UI-10`:** Mitigated by strict structural JSON/JSONC/TOML parsing, loopback `ipaddress.is_loopback` + `${VAR}`/`{env:...}`/`${input:...}` exemptions, ZWJ-with-VS16/skin-tone + single-leading-BOM exemptions, structural-key subset remediation (`new_keys < old_keys`), and positive/negative control tests for every rule.
- **Residual delete/rename bypass outside shell/write tools:** Explicit MCP/file delete/rename tools outside `WRITE_TOOL_NAMES` and `COMMAND_TOOL_NAMES` remain out-of-scope for write-content inspection and are audited by `plumb-guard doctor`.
- **Young upstream churn (`safe-anything`, `unslop-anything`, `rea-games` are <1 month old):** Mitigated by exact-version pinning (`=1.1.0`, `v3.2.0`, `v1.1.0`), optional fallback-first CLI integration, and release-tag tracking.
