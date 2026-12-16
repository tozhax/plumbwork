# External Harness Capabilities & Degradation Matrix

> Part of `porter`. Load on demand alongside [SKILL.md](../SKILL.md) when selecting export targets, diagnosing subagent degradation in non-Antigravity runtimes, or verifying multi-provider hook and CI gate contracts.

## 1. Target Harness Capability Matrix

All five Porter emitters export skills, support files (preserving POSIX executable bits and in-skill symlinks), templates, and verbatim agent definitions as UTF-8 LF-only files checked by `plumb-guard self-audit` (`~/.local/share/plumbwork/runtime/scripts/meta_audit.py` Pass 4). Optional `DESIGN.md` YAML frontmatter is stripped via `skill_body()` (`sanitized_body()`) before mid-document embedding while raw `DESIGN.md` stays intact in `.harness/manifest.json`.

| Harness / Target | Entry Rule File(s) | Verbatim Support Trees | Subagent Execution Model | `hooks.json` & Mechanical Gates |
| :--- | :--- | :--- | :--- | :--- |
| **Antigravity (Native)** | `rules/plumbwork-constitution.md`, `DESIGN.md` | `~/.gemini/config/{skills,agents}/`, `templates/` | Native isolated subagents (`agents/*.md`, `tools:` allowlist) | Native `hooks.json` (`SessionStart` via `~/.gemini/config/skills/upstream-auditor/scripts/upstream_watcher.py`; `PreInvocation`, `PreToolUse`, `PostToolUse`, `Stop` via `~/.local/share/plumbwork/runtime/guard/agy_hooks.py`) |
| **Claude Code (`claude`)** | `CLAUDE.md` | `.claude/skills/`, `.claude/harness/agents/`, `templates/` | Native `.claude/agents/<name>.md` (`tools:` allowlist derived from `access:`); no `degraded/` wrappers emitted | `hooks.json` not exported; opt-in Git `pre-push` & CI snippets embedded in `CLAUDE.md` |
| **Cursor / Windsurf (`cursor`)** | `.cursor/rules/*.mdc` (incl. `99-harness-index.mdc`) | `.cursor/skills/`, `.cursor/agents/`, `templates/` | `.cursor/rules/agent-<name>.mdc` + compiled inline fallback `.cursor/agents/degraded/<name>.md` | `hooks.json` not exported; opt-in Git `pre-push` & CI snippets embedded in `99-harness-index.mdc` |
| **Universal (`universal`)** *(Codex, Copilot, Gemini CLI, OpenAI)* | `AGENTS.md` | `.agents/skills/`, `.agents/agents/`, `templates/` | Compiled inline fallback `.agents/agents/degraded/<name>.md` | `hooks.json` not exported; opt-in Git `pre-push` & CI snippets embedded in `AGENTS.md` |
| **Aider (`aider`)** | `CONVENTIONS.md`, `.aider.conf.yml` | `.aider/skills/`, `.aider/agents/`, `templates/` | Compiled inline fallback `.aider/agents/degraded/<name>.md` | `hooks.json` not exported; opt-in Git `pre-push` & CI snippets embedded in `CONVENTIONS.md` |
| **Generic (`generic`)** | `RULES.md` | `skills/`, `agents/`, `templates/` | Compiled inline fallback `agents/degraded/<name>.md` | `hooks.json` not exported; opt-in Git `pre-push` & CI snippets embedded in `RULES.md` |

## 2. Build-Time Degraded Inline Subagents (`<AGENTS_DIR>/degraded/`)

Harnesses without native isolated subagent spawning cannot dispatch `agents/*.md` as separate read-only workers. To prevent auditor roles from being silently ignored while preserving lossless parity:

1. **Verbatim Parity Preserved:** Every target keeps `<AGENTS_DIR>/<name>.md` byte-for-byte identical to the canonical manifest so `~/.local/share/plumbwork/runtime/scripts/meta_audit.py` Pass 4 hash parity remains 100% intact.
2. **Compiled Inline Wrappers (`universal`, `generic`, `aider`, `cursor`):** `plan_degraded_agents()` in `~/.local/share/plumbwork/runtime/porter/emitters/common.py` emits `<AGENTS_DIR>/degraded/<name>.md` at export time:
   - Validates and strips YAML frontmatter (fail-loud on malformed frontmatter), rejects unsafe path-traversal agent names, and writes UTF-8 LF-only output tracked in `.porter-export-receipt.json`.
   - Sanitizes role descriptions and bodies with `ConstitutionalSanitizer.sanitize_for_export(..., target=...)` (zero Antigravity runtime token leaks) and appends `inject_standalone_agent_baseline(...)` so prompt-defense and test-integrity invariants survive standalone execution.
   - Adds an inline execution protocol instructing the host agent to evaluate only the explicit diff, files, and objective (Zero-Reasoning Contract Injection), respect the declared `access` boundary, and verify `CRITICAL`/`HIGH` findings via Mutual Falsification before editing.
3. **Opt-In Index Wiring:** `index_section(..., degraded_agents_rel=...)` indexes `<AGENTS_DIR>/degraded/<name>.md` in `AGENTS.md`, `RULES.md`, `CONVENTIONS.md`, and `.cursor/rules/99-harness-index.mdc`. `ClaudeEmitter` intentionally omits `degraded_agents_rel` and `degraded/` wrappers because Claude Code executes `.claude/agents/<name>.md` natively.

## 3. Multi-Provider Hook Payload Compatibility (`~/.local/share/plumbwork/runtime/guard/agy_hooks.py`)

`hooks.json` is Antigravity-specific and is deliberately excluded from Porter exports (`NOT_PORTABLE` in `~/.local/share/plumbwork/runtime/porter/emitters/common.py`). For operators wiring `~/.local/share/plumbwork/runtime/guard/agy_hooks.py` manually into compatible hook runners or testing cross-provider envelopes, `agy_hooks.py` normalizes the following verified JSON payload shapes while always exiting `0` with an explicit JSON response on stdout (`decision` set to `allow`, `deny`, or `force_ask` on `PreToolUse`; `{}` on `PostToolUse` after persisting `toolCall.id` write/verify outcomes; `injectSteps` or `{}` on `PreInvocation`; `decision` set to `continue` with `reason`, or `{}`, on `Stop`; malformed/empty `PreToolUse` stdin fails closed with `deny` and malformed `Stop` stdin fails closed with `continue`):

| Lifecycle Surface | Verified Payload Aliases Accepted by `agy_hooks.py` | Provider Shapes Covered |
| :--- | :--- | :--- |
| **Event Routing** | CLI positional event (`pre-invocation`, `pre-tool-use`, `post-tool-use`, `stop`) or `hookEventName` JSON field | Antigravity, Claude Code, Gemini CLI, Cursor |
| **Session & Workspace** | `conversationId`, `conversation_id`, `sessionId`, `session_id`, `trajectoryId`, `cascadeId`; `workspacePaths`, `workspace_paths`, `workspacePath`, `workspace_path`, `worktreePath`, `cwd`, `workspace` | Antigravity, Claude Code, Gemini CLI, Cursor |
| **`PreInvocation` Prompt** | `lastUserInput`, `last_user_input`, `prompt`, `userPrompt`, `user_prompt` (plus transcript tail fallback) | Antigravity, Claude Code, Gemini CLI, Cursor |
| **`PreToolUse` / `PostToolUse` Envelope** | `toolCall: {id, name, args}` or flat `tool_name` / `toolName` + `tool_input` / `toolInput`; `PostToolUse` outcome aliases (`exitCode` / `exit_code`, `error`, `isError` / `is_error`, `stepIdx` / `step_idx`); command keys (`CommandLine`, `command`, plus `Input` / `input` for `send_command_input` / `manage_task`) and write path keys (`Path`, `TargetFile`, `file_path`, `path`, `edits[]`) | Antigravity (`run_command`, `write_file`), Claude Code (`Bash`, `Write`, `Edit`), Gemini CLI (`shell`, `write_file`), Cursor (`execute_command`, `edit_file`) |
| **`Stop` Gate Metadata** | `terminationReason`, `termination_reason`, `readOnly`, `read_only`, `diffText`, `executionNum` / `execution_num` | Antigravity, Claude Code, Gemini CLI, Cursor |

When native lifecycle hooks are unavailable in an exported repository, enforce Rule 9 test immutability, semantic manifest boundaries, and `PropertyLedger` freshness mechanically via the opt-in Git `pre-push` and CI snippets embedded by every Porter export (`plumb-guard test-boundary verify --mode tdd`, `plumb-guard verify-invariants --diff --mode tdd`, and `plumb-guard test-boundary ledger-status`).
