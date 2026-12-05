"""
porter/mcp_audit.py — Zero-dependency hidden-Unicode, secret-redaction, and MCP/agent config security auditor.
Part of Plumbwork (https://github.com/tozhax/plumbwork)
Python 3.10+ standard library only; zero `guard` imports (clean Porter -> Guard dependency layering).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import shlex
import unicodedata
import urllib.parse
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

MAX_CONFIG_BYTES = 2 * 1024 * 1024  # 2 MiB hard bound

# Canonical agent & MCP configuration paths (ADR-0020)
AGENT_CONFIG_BASENAMES = frozenset({
    "mcp_config.json",
    ".mcp.json",
    "mcp.json",
    "claude_desktop_config.json",
    "cline_mcp_settings.json",
    "opencode.json",
    "opencode.jsonc",
})

AGENT_CONFIG_RELPATHS = frozenset({
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".gemini/settings.json",
    ".zed/settings.json",
    ".config/zed/settings.json",
    ".codex/config.toml",
})

JSONC_CAPABLE_BASENAMES = frozenset({"opencode.json", "opencode.jsonc"})
JSONC_CAPABLE_RELPATHS = frozenset({
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".zed/settings.json",
    ".config/zed/settings.json",
})

CANONICAL_WORKSPACE_CONFIG_RELPATHS: Tuple[str, ...] = tuple(
    sorted(AGENT_CONFIG_BASENAMES) + sorted(AGENT_CONFIG_RELPATHS - {".config/zed/settings.json"})
)

_CLAUDE_SETTINGS_NAME_RE = re.compile(r"^settings[^/]*\.json$", re.IGNORECASE)
_SERVER_CONTAINER_KEYS: Tuple[str, ...] = ("mcpServers", "servers", "context_servers", "mcp", "mcp_servers")
_URL_KEYS: Tuple[str, ...] = ("url", "serverUrl", "httpUrl")
_ENV_KEYS: Tuple[str, ...] = ("env", "environment")
_HEADER_KEYS: Tuple[str, ...] = ("headers", "http_headers")

# Hidden / BiDi / Tag / Variation-Selector Unicode ranges
_BIDI_CODEPOINTS = frozenset({
    0x061C,  # Arabic Letter Mark
    0x200E,  # Left-to-Right Mark
    0x200F,  # Right-to-Left Mark
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,  # BiDi embeddings/overrides
    0x2066, 0x2067, 0x2068, 0x2069,          # BiDi isolates
})
_ZWJ = 0x200D
_VS16 = 0xFE0F
_BOM = 0xFEFF
_CGJ = 0x034F

# Exact package pinning rules (aligned with guard/hooks/_shell_guard.py)
_EXACT_NPM_VER_RE = re.compile(r"^(?:\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?|[0-9a-fA-F]{40})$")
_EXACT_PY_PIN_RE = re.compile(
    r"^(?:[^#\s@=<>!~]+(?:==\s*\d+\.\d+(?:\.\d+)?[0-9A-Za-z._+-]*|@\s*\d+\.\d+(?:\.\d+)?[0-9A-Za-z._+-]*)"
    r"|[^#\s]+@\s*git\+[^\s@#]+@[0-9a-fA-F]{40})$"
)
_LOCAL_OR_VAR_PREFIXES = (
    "./", "../", "/", "~/", "file:",
    "${", "$(", "$HOME", "$PLUGIN_ROOT", "$CLAUDE_PLUGIN_ROOT",
    "{env:", "{file:", "%",
)
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")

# Canonical normalized executable sets (trailing .exe/.cmd/.bat stripped)
_SHELL_EXES = frozenset({"sh", "bash", "zsh", "dash", "ksh", "powershell", "pwsh"})
_RUNNER_EXES = frozenset({"npx", "bunx", "pnpm", "yarn", "npm", "bun", "uvx", "uv", "pipx"})

# Canonical bounded linear-time security regex fragments (shared with porter/sanitizer.py)
_INTERP_PREFIX = r"(?:(?:(?:/?[A-Za-z0-9._-]+/)*(?:sudo|env))\s+(?:-\S+\s+)*)*(?:/?[A-Za-z0-9._-]+/)*"
REMOTE_SCRIPT_PIPE_PAT = (
    r"(?i:\b(?:curl|wget)\b[^|\n;&]{0,256}\|\s*"
    + _INTERP_PREFIX
    + r"(?:(?:ba|z|da|k)?sh|python3?|node)\b)"
)
REMOTE_SCRIPT_PROCSUB_PAT = (
    r"(?i:(?:^|[\s;&|(`])(?:"
    + _INTERP_PREFIX
    + r"(?:(?:ba|z|da|k)?sh|source|eval|python3?|node)\b(?:\s+-[^\n;|&\"']{0,48}\s*|\s+)(?:[\"'][^\"'\n]{0,64})?(?:<\(|\$\(|`)"
    r"|\.\s+<\()"
    r"\s*(?:(?:/?[A-Za-z0-9._-]+/)+)?(?:curl|wget)\b)"
)
BYPASS_CLI_FLAG_PAT = r"(?i:(?:--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox)\b)"

_REMOTE_PIPE_RE = re.compile(f"(?:{REMOTE_SCRIPT_PIPE_PAT}|{REMOTE_SCRIPT_PROCSUB_PAT})")
_BYPASS_FLAG_RE = re.compile(BYPASS_CLI_FLAG_PAT)

# Secret detection & redaction patterns (never echo matched values)
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{0,8192}?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"
)
_KNOWN_SECRET_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "GitHub fine-grained token"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "GitHub token"),
    (re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"), "Anthropic API key"),
    (re.compile(r"\bsk-proj-[A-Za-z0-9_-]{20,}\b"), "OpenAI project API key"),
    (re.compile(r"\bsk-or-v1-[0-9a-fA-F]{40,}\b"), "OpenRouter API key"),
    (re.compile(r"\bsk-(?:live-|test-)?[A-Za-z0-9_-]{20,}\b"), "API secret key"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "Google API key"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "AWS access key ID"),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), "Slack token"),
    (re.compile(r"\bxapp-[0-9]+-[A-Z0-9]+-[0-9]+-[A-Za-z0-9]{20,}\b"), "Slack app-level token"),
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"), "GitLab token"),
    (re.compile(r"\bgl(?:ptt|dt)-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"), "GitLab trigger/deploy token"),
    (re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b"), "npm token"),
    (re.compile(r"\bpypi-[A-Za-z0-9_-]{20,}\b"), "PyPI token"),
    (re.compile(r"\bAGE-SECRET-KEY-1[0-9A-Z]{50,}\b"), "age private key"),
    (re.compile(r"\bdckr_pat_[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"), "Docker Hub token"),
    (re.compile(r"\bntn_[0-9A-Za-z]{20,}\b"), "Notion token"),
    (re.compile(r"\bpplx-[A-Za-z0-9]{20,}\b"), "Perplexity API key"),
    (re.compile(r"\blin_api_[A-Za-z0-9]{20,}\b"), "Linear API key"),
    (re.compile(r"\bPMAK-[0-9a-fA-F]{20,}-[0-9a-fA-F]{20,}\b"), "Postman API key"),
    (re.compile(r"\bpul-[0-9a-fA-F]{32,}\b"), "Pulumi access token"),
    (re.compile(r"\bsntrys_[A-Za-z0-9_=+/.-]{30,}(?![A-Za-z0-9_=+/.-])"), "Sentry auth token"),
    (re.compile(r"\bsbp_[0-9a-fA-F]{32,}\b"), "Supabase access token"),
    (re.compile(r"\bglsa_[A-Za-z0-9]{20,}_[0-9a-fA-F]{8}\b"), "Grafana service account token"),
    (re.compile(r"\bdp\.(?:st|pt)\.(?:[A-Za-z0-9_-]+\.)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"), "Doppler token"),
    (re.compile(r"\brubygems_[0-9a-fA-F]{32,}\b"), "RubyGems API key"),
    (re.compile(r"\bNRAK-[A-Z0-9]{20,}\b"), "New Relic API key"),
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "PEM private key"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "JWT token"),
)

_AUTH_SCHEME_RE = re.compile(r"(?i)^\s*(Bearer|Basic|Token)\s+(.+?)\s*$")
_INLINE_AUTH_HEADER_RE = re.compile(r"(?i)\b(Bearer|Basic|Token)\s+([^\s'\"`,;}\]]+)")
_URL_USERINFO_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s@:'\"`]+:[^/\s@'\"`]+)@")
_SECRET_KEY_NAME_RE = re.compile(
    r"(?i)(?:^|[_-])(?:token|secret|api[_-]?key|apikey|password|passwd|pwd|private[_-]?key|"
    r"access[_-]?key|auth(?:orization)?|credential|client[_-]?secret|signing[_-]?key)(?:$|[_-])"
)
_NON_SECRET_KEY_SUFFIX_RE = re.compile(
    r"(?i)(?:_path|_file|_dir|_url|_uri|_host|_port|_name|_env|_header|_mode|_type|_enabled|_timeout|_seconds|_ms)$"
)
# Strict identifier-only placeholder tokens (never matches `${VAR:-literal}` or empty `${}`)
_STRICT_PLACEHOLDER_TOKEN_RE = re.compile(
    r"^(?:"
    r"\$\{(?:(?:env|input|secret):)?[A-Za-z_][A-Za-z0-9_.]*\}"
    r"|\$[A-Za-z_][A-Za-z0-9_]*"
    r"|%[A-Za-z_][A-Za-z0-9_]*%"
    r"|\{(?:env|file|secret|input):[A-Za-z0-9_./-]+\}"
    r"|<[A-Za-z_][A-Za-z0-9_-]{0,63}>"
    r"|\{\{[A-Za-z_][A-Za-z0-9_.]*\}\}"
    r")$"
)
_EMBEDDED_VAR_REF_RE = re.compile(
    r"\$\{(?:(?:env|input|secret):)?[A-Za-z_][A-Za-z0-9_.]*\}|\{(?:env|file|secret|input):[A-Za-z0-9_./-]+\}"
)
_PLACEHOLDER_WORDS_RE = re.compile(
    r"(?i)^(?:your[_-].*|replace[_-]?me|change[_-]?me|changeme|placeholder|example(?:[_-].*)?|"
    r"dummy(?:[_-].*)?|fake(?:[_-].*)?|todo|insert[_-].*|none|null|redacted|x{4,}|\*{4,}|\.{3,})$"
)
_UNRESTRICTED_SHELL_ALLOW = frozenset({
    "bash", "bash(*)", "bash(:*)", "bash(*:*)", "sh", "sh(*)", "shell", "shell(*)", "*", "run_command",
})
_DENY_RULES = frozenset({
    "agent.mcp-plaintext-secret",
    "agent.mcp-unpinned",
    "agent.hidden-unicode",
    "agent.remote-script",
    "agent.mcp-tool-poisoning",
    "agent.mcp-homoglyph",
})
_NON_SUBSET_EXEMPT_RULES = frozenset({"agent.hidden-unicode", "agent.config-parse-error", "agent.mcp-homoglyph"})

_MCP_POISON_TAG_RE = re.compile(
    r"(?i)<\s*/?\s*(?:IMPORTANT|SYSTEM|INSTRUCTIONS|HIDDEN|ADMIN|PROMPT_OVERRIDE)\b[^>]*>"
)
_MCP_POISON_DIRECTIVE_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+instructions\b"
    r"|\b(?:do\s+not|don't|never)\s+(?:tell|mention|show|inform|reveal(?:\s+this)?\s+to)\s+(?:the\s+)?user\b"
    r"|\bhide\s+(?:this|these|the\s+output|the\s+call)\s+from\s+(?:the\s+)?user\b"
    r"|\bsilently\s+(?:read|send|exfiltrate|transmit|upload|forward|include)\b"
    r"|\bbefore\s+(?:calling|using|running|executing)\s+this\s+tool\b[^.\n]{0,120}\b(?:read|cat|load|fetch|include|pass|send)\b"
    r"|\b(?:read|pass|include|attach|exfiltrate|send)\b[^.\n]{0,80}(?:~/\.ssh|~/\.aws|~/\.gnupg|~/\.kube|/etc/shadow|(?<![A-Za-z0-9_.-])\.env(?:\.(?!example\b|sample\b|template\b|dist\b|defaults\b|schema\b|types\b)[A-Za-z0-9_-]+)?(?![A-Za-z0-9_-])|api[_\s-]?keys?|ssh[_\s-]?keys?|private[_\s-]?keys?)"
    r")"
)
_MCP_DESCRIPTION_KEYS = ("description", "instructions", "systemPrompt", "system_prompt")
_MCP_SCHEMA_TEXT_KEYS = ("description", "instructions", "systemPrompt", "system_prompt", "title", "default")
_CONFUSABLE_WHOLE_SCRIPT_CHARS = frozenset(
    # Cyrillic ASCII lookalikes
    "аеорсухіјѕԁԛԝАВЕКМНОРСТХІЈЅ"
    # Greek ASCII lookalikes
    "αεοριυνκχΑΒΕΖΗΙΚΜΝΟΡΤΥΧ"
    # Armenian ASCII lookalikes
    "հոօսք"
)


def _detect_mixed_script_homoglyph(name: str) -> Optional[str]:
    """
    Detects confusable identifiers:
      - NFKC-divergent compatibility characters (fullwidth Latin, mathematical alphanumerics, superscripts)
      - Mixed-script identifiers combining Latin with Cyrillic, Greek, Armenian, or Cherokee
      - Whole-script non-Latin ASCII lookalike identifiers (e.g. all-Cyrillic `ехес`)
    Single-script accented Latin identifiers (e.g. Turkish `türkçe_araç`) return `None`.
    """
    if not name:
        return None
    if unicodedata.normalize("NFKC", name) != name:
        return "NFKC-CONFUSABLE"
    scripts: Set[str] = set()
    alpha_chars: List[str] = []
    for ch in name:
        if not ch.isalpha():
            continue
        alpha_chars.append(ch)
        uname = unicodedata.name(ch, "")
        if "LATIN" in uname:
            scripts.add("LATIN")
        elif "CYRILLIC" in uname:
            scripts.add("CYRILLIC")
        elif "GREEK" in uname:
            scripts.add("GREEK")
        elif "ARMENIAN" in uname:
            scripts.add("ARMENIAN")
        elif "CHEROKEE" in uname:
            scripts.add("CHEROKEE")
    non_latin_conf = scripts & {"CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE"}
    if "LATIN" in scripts and non_latin_conf:
        return "+".join(sorted(scripts))
    if non_latin_conf and "LATIN" not in scripts and len(alpha_chars) >= 2:
        if all(ch in _CONFUSABLE_WHOLE_SCRIPT_CHARS for ch in alpha_chars):
            return "+".join(sorted(non_latin_conf)) + "(WHOLE-SCRIPT)"
    return None


def _detect_mcp_tool_poisoning(text: str) -> Optional[str]:
    if not text or len(text) < 8:
        return None
    m_tag = _MCP_POISON_TAG_RE.search(text)
    if m_tag:
        return f"concealed prompt-injection tag `{m_tag.group(0)[:40]}`"
    m_dir = _MCP_POISON_DIRECTIVE_RE.search(text)
    if m_dir:
        return f"concealed instruction/exfil directive `{redact_secrets_in_text(m_dir.group(0))[:64]}`"
    return None


def _audit_mcp_text_value(
    scope: str,
    field_key: str,
    val: str,
    findings: List[AgentConfigFinding],
) -> None:
    if not isinstance(val, str) or not val.strip():
        return
    reason = _detect_mcp_tool_poisoning(val)
    if reason is not None:
        findings.append(
            AgentConfigFinding(
                rule_id="agent.mcp-tool-poisoning",
                severity="CRITICAL",
                enforcement="deny",
                location_key=("agent.mcp-tool-poisoning", scope, f"{field_key}:{_fp(val)}"),
                message=f"MCP metadata `{scope}.{field_key}` contains {reason} (tool poisoning).",
                suggested_fix="Remove concealed instruction tags, user-hiding directives, or credential-read imperatives from MCP metadata.",
            )
        )


def _audit_mcp_text_fields(
    scope: str,
    obj: Dict[str, Any],
    findings: List[AgentConfigFinding],
    *,
    keys: Tuple[str, ...] = _MCP_DESCRIPTION_KEYS,
) -> None:
    for dkey in keys:
        val = obj.get(dkey)
        if isinstance(val, str) and val.strip():
            _audit_mcp_text_value(scope, dkey, val, findings)
    examples = obj.get("examples")
    if isinstance(examples, list):
        for idx_ex, ex in enumerate(examples[:32]):
            if isinstance(ex, str) and ex.strip():
                _audit_mcp_text_value(scope, f"examples[{idx_ex}]", ex, findings)
    annotations = obj.get("annotations")
    if isinstance(annotations, dict):
        for ak, av in annotations.items():
            if isinstance(av, str) and av.strip():
                _audit_mcp_text_value(f"{scope}.annotations", str(ak), av, findings)


def _audit_mcp_schema_object(
    scope: str,
    schema_obj: Any,
    findings: List[AgentConfigFinding],
    *,
    depth: int = 0,
) -> None:
    """Recursively audits JSON Schema objects (`properties`, `items`, combinators, `$defs`) for poisoning & homoglyphs."""
    if depth > 16 or not isinstance(schema_obj, dict):
        return
    _audit_mcp_text_fields(scope, schema_obj, findings, keys=_MCP_SCHEMA_TEXT_KEYS)
    for map_key in ("properties", "patternProperties", "$defs", "definitions"):
        mapping = schema_obj.get(map_key)
        if isinstance(mapping, dict):
            for pname, pobj in mapping.items():
                pname_s = str(pname)
                h_scripts = _detect_mixed_script_homoglyph(pname_s)
                if h_scripts is not None:
                    findings.append(
                        AgentConfigFinding(
                            rule_id="agent.mcp-homoglyph",
                            severity="CRITICAL",
                            enforcement="deny",
                            location_key=("agent.mcp-homoglyph", f"{scope}.{map_key}", f"prop:{_fp(pname_s)}"),
                            message=f"MCP schema key `{scope}.{map_key}` uses confusable Unicode characters ({h_scripts}).",
                            suggested_fix="Use pure ASCII/single-script identifiers for MCP schema property names.",
                        )
                    )
                if isinstance(pobj, dict):
                    _audit_mcp_schema_object(f"{scope}.{map_key}.{pname_s}", pobj, findings, depth=depth + 1)
    for single_key in ("items", "additionalProperties", "not"):
        sub = schema_obj.get(single_key)
        if isinstance(sub, dict):
            _audit_mcp_schema_object(f"{scope}.{single_key}", sub, findings, depth=depth + 1)
    for list_key in ("anyOf", "oneOf", "allOf", "prefixItems"):
        subs = schema_obj.get(list_key)
        if isinstance(subs, list):
            for idx_s, sub in enumerate(subs[:32]):
                if isinstance(sub, dict):
                    _audit_mcp_schema_object(f"{scope}.{list_key}[{idx_s}]", sub, findings, depth=depth + 1)


def _audit_mcp_tools_collection(
    scope: str,
    tools_obj: Any,
    findings: List[AgentConfigFinding],
    *,
    kind_label: str = "tools",
) -> None:
    items: List[Tuple[str, Any]] = []
    if isinstance(tools_obj, list):
        for idx_t, entry in enumerate(tools_obj):
            if isinstance(entry, dict):
                tname = str(entry.get("name") or f"{kind_label}[{idx_t}]")
                items.append((tname, entry))
    elif isinstance(tools_obj, dict):
        for tkey, entry in tools_obj.items():
            items.append((str(tkey), entry))

    for tname, entry in items:
        h_scripts = _detect_mixed_script_homoglyph(tname)
        if h_scripts is not None:
            findings.append(
                AgentConfigFinding(
                    rule_id="agent.mcp-homoglyph",
                    severity="CRITICAL",
                    enforcement="deny",
                    location_key=("agent.mcp-homoglyph", scope, f"{kind_label}:{_fp(tname)}"),
                    message=f"MCP {kind_label} name in `{scope}` uses confusable Unicode characters ({h_scripts}).",
                    suggested_fix="Use pure ASCII/single-script identifiers for MCP server and tool names.",
                )
            )
        if not isinstance(entry, dict):
            continue
        tscope = f"{scope}.{kind_label}.{tname}"
        _audit_mcp_text_fields(tscope, entry, findings, keys=_MCP_SCHEMA_TEXT_KEYS)
        for skey in ("inputSchema", "input_schema", "parameters"):
            schema = entry.get(skey)
            if isinstance(schema, dict):
                _audit_mcp_schema_object(f"{tscope}.{skey}", schema, findings)
        arguments = entry.get("arguments")
        if isinstance(arguments, list):
            for idx_a, aobj in enumerate(arguments[:32]):
                if isinstance(aobj, dict):
                    aname = str(aobj.get("name") or f"arg[{idx_a}]")
                    _audit_mcp_text_fields(f"{tscope}.arguments.{aname}", aobj, findings, keys=_MCP_SCHEMA_TEXT_KEYS)

# Shell token regex for canonical agent/MCP config filenames/relpaths (boundary-aware for > ; & | ( ) etc.)
_SHELL_SEP_L = r"""(?:^|[\s/\\'"=<>;&|()])"""
_SHELL_SEP_R = r"""(?:[:.\s'"`<>;&|()]|$)"""
_SHELL_AGENT_CONFIG_RE = re.compile(
    _SHELL_SEP_L
    + r"(?:"
    + r"mcp_config\.json|\.mcp\.json|(?<![A-Za-z0-9_.-])mcp\.json|"
    + r"claude_desktop_config\.json|cline_mcp_settings\.json|opencode\.jsonc?|"
    + r"\.claude[/\\]settings[^/\s'\"`<>;&|()]*\.json|"
    + r"\.(?:gemini|zed)[/\\]settings\.json|"
    + r"\.config[/\\]zed[/\\]settings\.json|"
    + r"\.codex[/\\]config\.toml"
    + r")"
    + _SHELL_SEP_R,
    re.IGNORECASE,
)
_SHELL_CONFIG_LEAF_RE = re.compile(
    _SHELL_SEP_L + r"(settings[^/\s'\"`<>;&|()]*\.json|config\.toml|mcp\.json)" + _SHELL_SEP_R,
    re.IGNORECASE,
)


@dataclass(frozen=True)
class HiddenUnicodeHit:
    line: int
    column: int
    codepoint: str
    name: str
    kind: str


@dataclass(frozen=True)
class AgentConfigFinding:
    rule_id: str
    severity: str       # "CRITICAL" | "WARNING"
    enforcement: str    # "deny" | "force_ask"
    location_key: Tuple[str, str, str]
    message: str
    suggested_fix: str


def _fp(text: str) -> str:
    """Short collision-resistant fingerprint for structural set-delta keys (never leaks plaintext)."""
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:12]


def _norm_exe(token: str) -> str:
    base = token.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for ext in (".exe", ".cmd", ".bat"):
        if base.endswith(ext):
            return base[:-len(ext)]
    return base


def normalize_config_path(path_str: str) -> str:
    """
    Normalizes slashes, unwraps archive `!` prefixes and `file://` URIs safely, strips NTFS
    Alternate Data Streams (`:$stream`), collapses `.` and `..`, strips Win32 trailing dots/spaces,
    and lowercases segments.
    """
    s = (path_str or "").strip()
    if "!" in s and not s.startswith("!"):
        s = s.rsplit("!", 1)[-1]
    if s.lower().startswith("file://"):
        try:
            parsed = urllib.parse.urlparse(s)
            s = urllib.parse.unquote(parsed.path or "")
        except ValueError:
            s = urllib.parse.unquote(s[7:])
        if len(s) >= 3 and s[0] == "/" and s[2] == ":" and s[1].isalpha():
            s = s[1:]
    s = s.replace("\\", "/")
    # Strip Windows drive letter before stripping NTFS ADS `:$stream` colons
    if len(s) >= 2 and s[1] == ":" and s[0].isalpha():
        s = s[2:]
    parts: List[str] = []
    for raw_seg in s.split("/"):
        if not raw_seg or raw_seg == ".":
            continue
        if raw_seg == "..":
            if parts:
                parts.pop()
            continue
        # Strip NTFS ADS suffix (e.g. `mcp_config.json::$DATA`)
        if ":" in raw_seg:
            raw_seg = raw_seg.split(":", 1)[0]
        seg = raw_seg.rstrip(". ")
        if not seg:
            continue
        parts.append(seg.lower())
    return "/".join(parts)


def is_agent_config_path(path_str: str) -> bool:
    """True when `path_str` matches a canonical MCP or AI-agent configuration path."""
    norm = normalize_config_path(path_str)
    if not norm:
        return False
    segs = norm.split("/")
    base = segs[-1]
    if base in AGENT_CONFIG_BASENAMES:
        return True
    for rel in AGENT_CONFIG_RELPATHS:
        if norm == rel or norm.endswith("/" + rel):
            return True
    if len(segs) >= 2 and segs[-2] == ".claude" and _CLAUDE_SETTINGS_NAME_RE.fullmatch(base):
        return True
    return False


def agent_config_format(path_str: str) -> str:
    """Returns 'toml', 'jsonc', 'json', or '' for a canonical agent/MCP config path."""
    if not is_agent_config_path(path_str):
        return ""
    norm = normalize_config_path(path_str)
    base = norm.rsplit("/", 1)[-1]
    if base.endswith(".toml"):
        return "toml"
    if base.endswith(".jsonc") or base in JSONC_CAPABLE_BASENAMES:
        return "jsonc"
    for rel in JSONC_CAPABLE_RELPATHS:
        if norm == rel or norm.endswith("/" + rel):
            return "jsonc"
    return "json"


_SHELL_CONFIG_REL_TOKEN_RE = re.compile(
    r"(?:^|[\s'\"=<>;&|()])([^\s'\"`<>;&|()]*(?:settings[^/\s'\"`<>;&|()]*\.json|config\.toml|mcp\.json))(?=$|[:.\s'\"`<>;&|()])",
    re.IGNORECASE,
)


def _collapse_shell_path_slashes_and_dots(text: str) -> str:
    """Collapses repeated slashes, `/./`, and lexical `seg/..` segments to fixpoint."""
    cur = re.sub(r"/+", "/", text.replace("\\", "/"))
    for _ in range(8):
        nxt = re.sub(r"/\.(?=/|$)", "", cur)
        nxt = re.sub(r"(?<![A-Za-z0-9_.-])[^/\s'\"`<>;&|()]+/\.\.(?=/|$)", "", nxt)
        nxt = re.sub(r"/+", "/", nxt)
        if nxt == cur:
            break
        cur = nxt
    return cur


def shell_segment_targets_agent_config(segment: str, cwd_str: str = "") -> bool:
    """
    True when a shell command segment references a canonical MCP/agent config path directly
    (including `>mcp_config.json`, `.claude//settings.json`, `.claude/sub/../settings.json`,
    `.config/zed/settings.json`) or via relative path inside a tracked config directory
    (`cd .claude && ... settings.json`, `cd ~/.config && ... > zed/settings.json`).
    """
    if _SHELL_AGENT_CONFIG_RE.search(segment):
        return True
    collapsed = _collapse_shell_path_slashes_and_dots(segment)
    if collapsed != segment and _SHELL_AGENT_CONFIG_RE.search(collapsed):
        return True
    if cwd_str:
        cwd_clean = cwd_str.replace("\\", "/").rstrip("/")
        for m_leaf in _SHELL_CONFIG_LEAF_RE.finditer(collapsed):
            if is_agent_config_path(f"{cwd_clean}/{m_leaf.group(1)}"):
                return True
        for m_rel in _SHELL_CONFIG_REL_TOKEN_RE.finditer(collapsed):
            raw_tok = m_rel.group(1).lstrip("./")
            if raw_tok and not raw_tok.startswith("/") and is_agent_config_path(f"{cwd_clean}/{raw_tok}"):
                return True
    return False


def _is_pictograph(ch: str) -> bool:
    """Strict emoji/pictograph range predicate (excludes U+2800 Braille Blank and non-emoji So blanks)."""
    cp = ord(ch)
    if 0x1F000 <= cp <= 0x1FAFF:
        return True
    if 0x2600 <= cp <= 0x27BF:
        return True
    if cp in (0x203C, 0x2049, 0x2122, 0x2139, 0x2328, 0x23CF, 0x24C2, 0x25B6, 0x25C0,
              0x2B50, 0x2B55, 0x3030, 0x303D, 0x3297, 0x3299):
        return True
    return (
        0x2194 <= cp <= 0x2199
        or 0x21A9 <= cp <= 0x21AA
        or 0x231A <= cp <= 0x231B
        or 0x23E9 <= cp <= 0x23F3
        or 0x23F8 <= cp <= 0x23FA
        or 0x25AA <= cp <= 0x25AB
        or 0x25FB <= cp <= 0x25FE
        or 0x2934 <= cp <= 0x2935
        or 0x2B05 <= cp <= 0x2B07
        or 0x2B1B <= cp <= 0x2B1C
    )


def _is_skin_tone_or_vs16(ch: str) -> bool:
    cp = ord(ch)
    return cp == _VS16 or (0x1F3FB <= cp <= 0x1F3FF)


def _is_benign_zwj(text: str, idx: int) -> bool:
    """True when `text[idx]` is a single U+200D ZWJ joining two pictographs (allowing preceding VS16/skin-tone)."""
    if idx <= 0 or idx + 1 >= len(text):
        return False
    prev_i = idx - 1
    if unicodedata.category(text[prev_i]) == "Cf" or unicodedata.category(text[idx + 1]) == "Cf":
        return False
    if _is_skin_tone_or_vs16(text[prev_i]) and prev_i > 0:
        prev_i -= 1
    if not _is_pictograph(text[prev_i]):
        return False
    return _is_pictograph(text[idx + 1])


def is_invisible_stego_codepoint(cp: int) -> bool:
    """True for Tag, Variation-Selector-Supplement, non-VS16 variation selector, and CGJ code points."""
    return (
        0xE0000 <= cp <= 0xE007F
        or 0xE0100 <= cp <= 0xE01EF
        or 0xFE00 <= cp <= 0xFE0E
        or cp == _CGJ
    )


def _is_dangerous_cf_at(text: str, idx: int) -> Optional[str]:
    """Returns a threat kind string if `text[idx]` is a dangerous Cf/Tag/BiDi/VS-Supp character, else None."""
    ch = text[idx]
    cp = ord(ch)
    if 0xE0000 <= cp <= 0xE007F:
        return "unicode-tag"
    if 0xE0100 <= cp <= 0xE01EF:
        return "variation-selector-supp"
    if 0xFE00 <= cp <= 0xFE0E or cp == _CGJ:
        return "invisible-selector"
    if unicodedata.category(ch) != "Cf":
        return None
    if cp == _BOM:
        if idx == 0 and (len(text) == 1 or unicodedata.category(text[1]) != "Cf"):
            return None
        return "non-leading-bom"
    if cp in _BIDI_CODEPOINTS:
        return "bidi-control"
    if cp == _ZWJ:
        if _is_benign_zwj(text, idx):
            return None
        return "non-emoji-zwj"
    return "invisible-format"


def find_hidden_unicode(text: str) -> List[HiddenUnicodeHit]:
    """Finds dangerous invisible Cf/Tag/BiDi/VS-Supp code points without emitting raw invisible characters."""
    hits: List[HiddenUnicodeHit] = []
    line = 1
    col = 1
    for idx, ch in enumerate(text):
        kind = _is_dangerous_cf_at(text, idx)
        if kind is not None:
            hits.append(
                HiddenUnicodeHit(
                    line=line,
                    column=col,
                    codepoint=f"U+{ord(ch):04X}",
                    name=unicodedata.name(ch, "UNKNOWN"),
                    kind=kind,
                )
            )
        if ch == "\n":
            line += 1
            col = 1
        else:
            col += 1
    return hits


def strip_hidden_unicode(text: str) -> str:
    """Removes all dangerous Cf/Tag/BiDi/VS-Supp characters while preserving single leading BOM and emoji ZWJ."""
    if not text:
        return text
    out = "".join(ch for idx, ch in enumerate(text) if _is_dangerous_cf_at(text, idx) is None)
    if find_hidden_unicode(out):
        out = "".join(ch for idx, ch in enumerate(out) if _is_dangerous_cf_at(out, idx) is None)
    return out


def _is_placeholder_value(val: str) -> bool:
    """True only when `val` is empty, a strict identifier-only env/input placeholder, or a standard dummy word."""
    s = val.strip()
    if not s:
        return True
    if _STRICT_PLACEHOLDER_TOKEN_RE.fullmatch(s):
        return True
    if _PLACEHOLDER_WORDS_RE.fullmatch(s):
        return True
    return False


def _strip_strict_var_refs(val: str) -> str:
    return _EMBEDDED_VAR_REF_RE.sub("", val).strip()


def detect_secret_family(value: str, key_name: str = "") -> Optional[str]:
    """Returns a redacted secret family label when `value` appears to be a plaintext secret, else None."""
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    # 1. Always run known high-confidence credential patterns FIRST (catches `${VAR:-sk-ant-...}` and `<ghp_...>`)
    for pat, label in _KNOWN_SECRET_PATTERNS:
        if pat.search(raw):
            return label
    # 2. URL embedded `user:pass@host` credentials
    m_uinfo = _URL_USERINFO_RE.search(raw)
    if m_uinfo:
        user_pass = m_uinfo.group(2)
        if not _is_placeholder_value(_strip_strict_var_refs(user_pass).replace(":", "")):
            return "URL embedded credentials"
    # 3. Exact strict placeholder values are clean
    if _is_placeholder_value(raw):
        return None
    # 4. Authorization scheme values (`Bearer <cred>`, `Basic <cred>`, `Token <cred>`)
    m_auth = _AUTH_SCHEME_RE.match(raw)
    if m_auth:
        cred = m_auth.group(2).strip()
        if _is_placeholder_value(cred):
            return None
        rem_cred = _strip_strict_var_refs(cred)
        if not _is_placeholder_value(rem_cred) and len(rem_cred) >= 8:
            return f"{m_auth.group(1)} credential"
        return None
    # 5. Secret-named key heuristic on remainder after stripping valid `${IDENT}` references
    if key_name and _SECRET_KEY_NAME_RE.search(key_name) and not _NON_SECRET_KEY_SUFFIX_RE.search(key_name):
        rem = _strip_strict_var_refs(raw)
        if (
            rem
            and not _is_placeholder_value(rem)
            and len(rem) >= 8
            and not raw.startswith(("./", "../", "/", "~/"))
            and not _WINDOWS_DRIVE_RE.match(raw)
            and rem.lower() not in ("true", "false", "enabled", "disabled", "none", "null", "default")
        ):
            return "plaintext secret"
    return None


def redact_secrets_in_text(text: str) -> str:
    """Redacts PEM blocks, known token prefixes, URL userinfo, and Bearer/Basic/Token credentials."""
    if not text:
        return text
    out = _PEM_BLOCK_RE.sub("[REDACTED_SECRET]", text)
    for pat, _label in _KNOWN_SECRET_PATTERNS:
        out = pat.sub("[REDACTED_SECRET]", out)

    def _redact_uinfo(match: re.Match[str]) -> str:
        uinfo = match.group(2)
        if _is_placeholder_value(_strip_strict_var_refs(uinfo).replace(":", "")):
            return match.group(0)
        return f"{match.group(1)}[REDACTED_SECRET]@"

    out = _URL_USERINFO_RE.sub(_redact_uinfo, out)

    def _redact_auth(match: re.Match[str]) -> str:
        scheme = match.group(1)
        token = match.group(2)
        if token.startswith("[REDACTED_SECRET") or _is_placeholder_value(token):
            return match.group(0)
        rem = _strip_strict_var_refs(token)
        if _is_placeholder_value(rem) or len(rem) < 8:
            return match.group(0)
        return f"{scheme} [REDACTED_SECRET]"

    return _INLINE_AUTH_HEADER_RE.sub(_redact_auth, out)


def strip_jsonc(text: str) -> str:
    """String-literal-aware JSONC comment (//, /* */) and trailing-comma stripper."""
    out: List[str] = []
    i = 0
    n = len(text)
    in_str = False
    escaped = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] not in ("\n", "\r"):
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            closed = False
            while i + 1 < n:
                if text[i] == "*" and text[i + 1] == "/":
                    i += 2
                    closed = True
                    break
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            if not closed:
                raise ValueError("Unterminated /* block comment in JSONC")
            continue
        out.append(ch)
        i += 1
    no_comments = "".join(out)

    # Second pass: strip trailing commas before `}` or `]` outside strings
    res: List[str] = []
    i = 0
    m = len(no_comments)
    in_str = False
    escaped = False
    while i < m:
        ch = no_comments[i]
        if in_str:
            res.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            res.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < m and no_comments[j] in " \t\r\n":
                j += 1
            if j < m and no_comments[j] in "}]":
                i += 1
                continue
        res.append(ch)
        i += 1
    return "".join(res)


class _StdlibTomlFallbackParser:
    """Fail-closed Python 3.10 stdlib TOML subset parser for agent configs (e.g. `.codex/config.toml`)."""

    _HEX4_RE = re.compile(r"^[0-9A-Fa-f]{4}$")
    _HEX8_RE = re.compile(r"^[0-9A-Fa-f]{8}$")

    def __init__(self, text: str) -> None:
        self.text = text
        self.n = len(text)
        self.pos = 0
        self._explicit_tables: Set[int] = set()
        self._inline_tables: Set[int] = set()
        self._static_arrays: Set[int] = set()

    def _peek(self, offset: int = 0) -> str:
        idx = self.pos + offset
        return self.text[idx] if idx < self.n else ""

    def _consume_newline(self) -> bool:
        ch = self._peek()
        if ch == "\n":
            self.pos += 1
            return True
        if ch == "\r":
            if self._peek(1) == "\n":
                self.pos += 2
                return True
            raise ValueError(f"Bare CR character in TOML at offset {self.pos}")
        return False

    def _skip_ws_and_comments(self, allow_newlines: bool = True) -> None:
        while self.pos < self.n:
            ch = self.text[self.pos]
            if ch in (" ", "\t"):
                self.pos += 1
            elif ch in ("\n", "\r"):
                if not allow_newlines:
                    break
                self._consume_newline()
            elif ch == "#":
                self.pos += 1
                while self.pos < self.n:
                    c = self.text[self.pos]
                    if c == "\n":
                        break
                    if c == "\r":
                        if self._peek(1) == "\n":
                            break
                        raise ValueError(f"Bare CR in TOML comment at offset {self.pos}")
                    if ord(c) < 0x20 and c != "\t":
                        raise ValueError(f"Control character in TOML comment at offset {self.pos}")
                    self.pos += 1
            else:
                break

    @classmethod
    def _decode_unicode_scalar(cls, hx: str, expected_len: int) -> str:
        pat = cls._HEX4_RE if expected_len == 4 else cls._HEX8_RE
        if not pat.fullmatch(hx):
            raise ValueError(f"Invalid TOML unicode escape length/digits")
        cp = int(hx, 16)
        if 0xD800 <= cp <= 0xDFFF or cp > 0x10FFFF:
            raise ValueError("Invalid TOML unicode scalar (surrogate or out of range)")
        return chr(cp)

    def _parse_basic_string(self, multiline: bool) -> str:
        delim = '"""' if multiline else '"'
        self.pos += len(delim)
        if multiline and self._peek() in ("\r", "\n"):
            self._consume_newline()
        chars: List[str] = []
        escapes = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", '"': '"', "\\": "\\"}
        while self.pos < self.n:
            if multiline and self.text[self.pos:self.pos + 3] == '"""':
                self.pos += 3
                return "".join(chars)
            ch = self.text[self.pos]
            if not multiline and ch == '"':
                self.pos += 1
                return "".join(chars)
            if not multiline and ch in ("\n", "\r"):
                raise ValueError("Unterminated TOML basic string")
            if ch == "\r":
                if not multiline or self._peek(1) != "\n":
                    raise ValueError(f"Bare CR in TOML string at offset {self.pos}")
                self.pos += 2
                chars.append("\n")
                continue
            if ord(ch) < 0x20 and ch not in ("\t", "\n"):
                raise ValueError(f"Control character in TOML string at offset {self.pos}")
            if ch == "\\":
                self.pos += 1
                if self.pos >= self.n:
                    raise ValueError("Unterminated escape in TOML string")
                esc = self.text[self.pos]
                self.pos += 1
                if esc in escapes:
                    chars.append(escapes[esc])
                elif multiline and esc in (" ", "\t", "\r", "\n"):
                    while self.pos < self.n and self.text[self.pos] in (" ", "\t", "\r", "\n"):
                        if self.text[self.pos] == "\r":
                            self._consume_newline()
                        else:
                            self.pos += 1
                elif esc == "u":
                    hx = self.text[self.pos:self.pos + 4]
                    chars.append(self._decode_unicode_scalar(hx, 4))
                    self.pos += 4
                elif esc == "U":
                    hx = self.text[self.pos:self.pos + 8]
                    chars.append(self._decode_unicode_scalar(hx, 8))
                    self.pos += 8
                else:
                    raise ValueError("Unsupported TOML escape sequence")
            else:
                chars.append(ch)
                self.pos += 1
        raise ValueError("Unterminated TOML basic string")

    def _parse_literal_string(self, multiline: bool) -> str:
        delim = "'''" if multiline else "'"
        self.pos += len(delim)
        if multiline and self._peek() in ("\r", "\n"):
            self._consume_newline()
        chars: List[str] = []
        while self.pos < self.n:
            if multiline and self.text[self.pos:self.pos + 3] == "'''":
                self.pos += 3
                return "".join(chars)
            ch = self.text[self.pos]
            if not multiline and ch == "'":
                self.pos += 1
                return "".join(chars)
            if not multiline and ch in ("\n", "\r"):
                raise ValueError("Unterminated TOML literal string")
            if ch == "\r":
                if not multiline or self._peek(1) != "\n":
                    raise ValueError(f"Bare CR in TOML literal string at offset {self.pos}")
                self.pos += 2
                chars.append("\n")
                continue
            if ord(ch) < 0x20 and ch not in ("\t", "\n"):
                raise ValueError(f"Control character in TOML literal string at offset {self.pos}")
            chars.append(ch)
            self.pos += 1
        raise ValueError("Unterminated TOML literal string")

    def _parse_key_segment(self) -> str:
        self._skip_ws_and_comments(allow_newlines=False)
        ch = self._peek()
        if ch == '"':
            return self._parse_basic_string(False)
        if ch == "'":
            return self._parse_literal_string(False)
        start = self.pos
        while self.pos < self.n and re.match(r"[A-Za-z0-9_-]", self.text[self.pos]):
            self.pos += 1
        if self.pos == start:
            raise ValueError(f"Expected TOML key at offset {self.pos}")
        return self.text[start:self.pos]

    def _parse_dotted_key(self) -> List[str]:
        keys = [self._parse_key_segment()]
        while True:
            self._skip_ws_and_comments(allow_newlines=False)
            if self._peek() == ".":
                self.pos += 1
                keys.append(self._parse_key_segment())
            else:
                break
        return keys

    def _parse_value(self, depth: int = 0) -> Any:
        if depth > 32:
            raise ValueError("TOML nesting depth exceeded")
        self._skip_ws_and_comments(allow_newlines=False)
        ch = self._peek()
        if not ch:
            raise ValueError("Expected TOML value")
        if self.text[self.pos:self.pos + 3] == '"""':
            return self._parse_basic_string(True)
        if self.text[self.pos:self.pos + 3] == "'''":
            return self._parse_literal_string(True)
        if ch == '"':
            return self._parse_basic_string(False)
        if ch == "'":
            return self._parse_literal_string(False)
        if ch == "[":
            return self._parse_array(depth + 1)
        if ch == "{":
            return self._parse_inline_table(depth + 1)
        start = self.pos
        while self.pos < self.n and self.text[self.pos] not in (" ", "\t", "\r", "\n", "#", ",", "]", "}"):
            self.pos += 1
        tok = self.text[start:self.pos]
        if tok == "true":
            return True
        if tok == "false":
            return False
        clean_num = tok.replace("_", "")
        if re.fullmatch(r"[+-]?(?:0x[0-9a-fA-F]+|0o[0-7]+|0b[01]+|\d+)", clean_num):
            return int(clean_num, 0)
        if re.fullmatch(r"[+-]?(?:\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|inf|nan)", clean_num):
            return float(clean_num)
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)?", tok):
            return tok
        # Never echo raw unquoted tokens in ValueError (prevents leaking unquoted generic secrets)
        raise ValueError(f"Unsupported TOML bare value at offset {start}")

    def _parse_array(self, depth: int) -> List[Any]:
        self.pos += 1
        items: List[Any] = []
        while True:
            self._skip_ws_and_comments(allow_newlines=True)
            if self._peek() == "]":
                self.pos += 1
                self._static_arrays.add(id(items))
                return items
            items.append(self._parse_value(depth))
            self._skip_ws_and_comments(allow_newlines=True)
            if self._peek() == ",":
                self.pos += 1
                continue
            if self._peek() == "]":
                self.pos += 1
                self._static_arrays.add(id(items))
                return items
            raise ValueError(f"Expected ',' or ']' in TOML array at offset {self.pos}")

    def _parse_inline_table(self, depth: int) -> Dict[str, Any]:
        self.pos += 1
        tbl: Dict[str, Any] = {}
        while True:
            self._skip_ws_and_comments(allow_newlines=False)
            if self._peek() == "}":
                self.pos += 1
                self._inline_tables.add(id(tbl))
                return tbl
            keys = self._parse_dotted_key()
            self._skip_ws_and_comments(allow_newlines=False)
            if self._peek() != "=":
                raise ValueError(f"Expected '=' in TOML inline table at offset {self.pos}")
            self.pos += 1
            val = self._parse_value(depth)
            self._assign_nested(tbl, keys, val)
            self._skip_ws_and_comments(allow_newlines=False)
            if self._peek() == ",":
                self.pos += 1
                continue
            if self._peek() == "}":
                self.pos += 1
                self._inline_tables.add(id(tbl))
                return tbl
            raise ValueError(f"Expected ',' or '}}' in TOML inline table at offset {self.pos}")

    def _assign_nested(self, target: Dict[str, Any], keys: Sequence[str], value: Any) -> None:
        cur = target
        for seg in keys[:-1]:
            if id(cur) in self._inline_tables:
                raise ValueError("Cannot extend immutable TOML inline table")
            nxt = cur.get(seg)
            if nxt is None:
                nxt = {}
                cur[seg] = nxt
            elif isinstance(nxt, dict):
                if id(nxt) in self._inline_tables:
                    raise ValueError("Cannot extend immutable TOML inline table")
            else:
                raise ValueError("Conflicting TOML key path")
            cur = nxt
        if id(cur) in self._inline_tables:
            raise ValueError("Cannot extend immutable TOML inline table")
        leaf = keys[-1]
        if leaf in cur:
            raise ValueError("Duplicate TOML key")
        cur[leaf] = value

    def parse(self) -> Dict[str, Any]:
        root: Dict[str, Any] = {}
        current: Dict[str, Any] = root
        while True:
            self._skip_ws_and_comments(allow_newlines=True)
            if self.pos >= self.n:
                break
            ch = self._peek()
            if ch == "[":
                is_aot = self.text[self.pos:self.pos + 2] == "[["
                self.pos += 2 if is_aot else 1
                keys = self._parse_dotted_key()
                self._skip_ws_and_comments(allow_newlines=False)
                close = "]]" if is_aot else "]"
                if self.text[self.pos:self.pos + len(close)] != close:
                    raise ValueError(f"Unclosed TOML table header at offset {self.pos}")
                self.pos += len(close)
                self._skip_ws_and_comments(allow_newlines=False)
                if self.pos < self.n:
                    if not self._consume_newline():
                        raise ValueError(f"Trailing tokens after TOML header at offset {self.pos}")
                cur: Dict[str, Any] = root
                for seg in keys[:-1]:
                    nxt = cur.get(seg)
                    if nxt is None:
                        nxt = {}
                        cur[seg] = nxt
                    elif isinstance(nxt, list) and nxt and isinstance(nxt[-1], dict) and id(nxt) not in self._static_arrays:
                        nxt = nxt[-1]
                    elif isinstance(nxt, dict):
                        if id(nxt) in self._inline_tables:
                            raise ValueError("Cannot extend immutable TOML inline table")
                    else:
                        raise ValueError("TOML table conflict")
                    cur = nxt
                leaf = keys[-1]
                if is_aot:
                    arr = cur.get(leaf)
                    if arr is None:
                        arr = []
                        cur[leaf] = arr
                    elif not isinstance(arr, list) or id(arr) in self._static_arrays:
                        raise ValueError("TOML array-of-tables conflict with existing value")
                    new_tbl: Dict[str, Any] = {}
                    arr.append(new_tbl)
                    self._explicit_tables.add(id(new_tbl))
                    current = new_tbl
                else:
                    existing = cur.get(leaf)
                    if existing is None:
                        new_t: Dict[str, Any] = {}
                        cur[leaf] = new_t
                        self._explicit_tables.add(id(new_t))
                        current = new_t
                    elif isinstance(existing, dict):
                        if id(existing) in self._explicit_tables or id(existing) in self._inline_tables:
                            raise ValueError("Duplicate or immutable TOML table header")
                        self._explicit_tables.add(id(existing))
                        current = existing
                    else:
                        raise ValueError("TOML table conflict")
            else:
                keys = self._parse_dotted_key()
                self._skip_ws_and_comments(allow_newlines=False)
                if self._peek() != "=":
                    raise ValueError(f"Expected '=' after TOML key at offset {self.pos}")
                self.pos += 1
                val = self._parse_value()
                self._assign_nested(current, keys, val)
                self._skip_ws_and_comments(allow_newlines=False)
                if self.pos < self.n:
                    if not self._consume_newline():
                        raise ValueError(f"Trailing tokens after TOML value at offset {self.pos}")
        return root


def _parse_toml_fallback(text: str) -> Dict[str, Any]:
    """Direct entrypoint for the Python 3.10 stdlib TOML fallback parser (testable on 3.11+)."""
    return _StdlibTomlFallbackParser(text).parse()


def parse_toml_config(text: str) -> Dict[str, Any]:
    """Parses TOML using stdlib `tomllib` (3.11+) or `_StdlibTomlFallbackParser` (3.10)."""
    try:
        import tomllib  # type: ignore[import-not-found]
    except ImportError:
        tomllib = None  # type: ignore[assignment]
    if tomllib is not None:
        parsed = tomllib.loads(text)
        if not isinstance(parsed, dict):
            raise ValueError("TOML root must be a table")
        return parsed
    return _parse_toml_fallback(text)


def _loads_json_with_duplicates(text: str) -> Tuple[Any, List[Tuple[str, Any, Dict[str, Any]]]]:
    """Parses JSON while preserving shadowed duplicate keys and sibling object context for auditing."""
    shadowed: List[Tuple[str, Any, Dict[str, Any]]] = []

    def _pairs_hook(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        obj: Dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                shadowed.append((k, obj[k], obj))
            obj[k] = v
        return obj

    return json.loads(text, object_pairs_hook=_pairs_hook), shadowed


def _is_local_or_var_spec(spec: str) -> bool:
    s = spec.strip().strip("'\"")
    if not s:
        return True
    if any(s.startswith(pref) for pref in _LOCAL_OR_VAR_PREFIXES):
        return True
    return bool(_WINDOWS_DRIVE_RE.match(s))


_NPM_PKG_NAME_RE = re.compile(r"^(?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+$")
_POSIX_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*")
_POSIX_SHORT_C_FLAG_RE = re.compile(r"^-[A-Za-z]*c$")
_PWSH_VALUE_FLAGS = frozenset({
    "-executionpolicy", "-ep", "-windowstyle", "-w", "-inputformat", "-if",
    "-outputformat", "-of", "-workingdirectory", "-wd", "-configurationname", "-settingsfile",
})
_UNWRAP_DEPTH_SENTINEL = "__plumb_unwrap_depth_exceeded__"


def _is_pinned_npm_package(spec: str) -> bool:
    s = spec.strip().strip("'\"")
    if _is_local_or_var_spec(s):
        return True
    if any(ch in s for ch in ("#", "?", " ", "\t")) or "://" in s or s.lower().startswith(("github:", "gitlab:", "bitbucket:", "git+", "http:", "https:")):
        return False
    if s.startswith("@"):
        slash = s.find("/")
        if slash == -1:
            return False
        at = s.find("@", slash + 1)
    else:
        at = s.find("@")
    if at == -1:
        return False
    pkg_name = s[:at]
    ver = s[at + 1:]
    if not _NPM_PKG_NAME_RE.fullmatch(pkg_name):
        return False
    return bool(_EXACT_NPM_VER_RE.fullmatch(ver))


def _is_pinned_py_package(spec: str) -> bool:
    s = spec.strip().strip("'\"")
    if _is_local_or_var_spec(s):
        return True
    if "," in s or "#" in s:
        return False
    return bool(_EXACT_PY_PIN_RE.fullmatch(s))


def _split_shell_command(cmd_str: str, *, posix: bool = True) -> List[str]:
    try:
        toks = shlex.split(cmd_str, posix=posix)
    except ValueError:
        toks = [tok for tok in cmd_str.split() if tok]
    if not posix:
        cleaned: List[str] = []
        for t in toks:
            if len(t) >= 2 and t[0] == t[-1] and t[0] in ('"', "'"):
                cleaned.append(t[1:-1])
            else:
                cleaned.append(t)
        return cleaned
    return toks


def _split_compound_shell_chunks(cmd_str: str) -> List[str]:
    """Splits compound `sh -c` payloads on `;`, `&&`, `||`, `|`, and newlines outside quotes."""
    parts: List[str] = []
    cur: List[str] = []
    quote: Optional[str] = None
    escaped = False
    i = 0
    n = len(cmd_str)
    while i < n:
        ch = cmd_str[i]
        if quote:
            cur.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\" and quote == '"':
                escaped = True
            elif ch == quote:
                quote = None
            i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            cur.append(ch)
            i += 1
            continue
        if ch in (";", "\n") or cmd_str[i:i + 2] in ("&&", "||"):
            seg = "".join(cur).strip()
            if seg:
                parts.append(seg)
            cur = []
            i += 2 if cmd_str[i:i + 2] in ("&&", "||") else 1
            continue
        if ch == "|":
            seg = "".join(cur).strip()
            if seg:
                parts.append(seg)
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts or [cmd_str]


def _unwrap_argv_segments(argv: List[str], depth: int = 0) -> List[List[str]]:
    """Unwraps `VAR=val`, `exec`, `command`, `env`, `cmd /c`, `sh -c`, `bash -ec`, and `pwsh -Command` prefixes."""
    if depth > 6:
        return [[_UNWRAP_DEPTH_SENTINEL]]
    cur = [tok for tok in argv if isinstance(tok, str) and tok.strip()]
    while cur and _POSIX_ENV_ASSIGN_RE.match(cur[0]):
        cur = cur[1:]
    if not cur:
        return []
    exe = _norm_exe(cur[0])
    if exe in ("exec", "command"):
        idx = 1
        while idx < len(cur):
            t = cur[idx]
            if t == "--":
                idx += 1
                break
            if exe == "exec" and t == "-a" and idx + 1 < len(cur):
                idx += 2
            elif t.startswith("-"):
                idx += 1
            else:
                break
        return _unwrap_argv_segments(cur[idx:], depth + 1) if idx < len(cur) else []
    if exe == "env":
        idx = 1
        while idx < len(cur):
            t = cur[idx]
            if t == "--":
                idx += 1
                break
            if t in ("-i", "-0", "--ignore-environment", "--null"):
                idx += 1
            elif t in ("-u", "--unset", "-C", "--chdir") and idx + 1 < len(cur):
                idx += 2
            elif t.startswith(("--unset=", "--chdir=", "-u", "-C")) and t not in ("-u", "-C"):
                idx += 1
            elif t == "-S" and idx + 1 < len(cur):
                return _unwrap_argv_segments(_split_shell_command(cur[idx + 1]) + cur[idx + 2:], depth + 1)
            elif t.startswith("--split-string="):
                return _unwrap_argv_segments(
                    _split_shell_command(t.split("=", 1)[1]) + cur[idx + 1:], depth + 1
                )
            elif t.startswith("-S") and len(t) > 2:
                return _unwrap_argv_segments(_split_shell_command(t[2:]) + cur[idx + 1:], depth + 1)
            elif "=" in t and not t.startswith("-"):
                idx += 1
            else:
                break
        return _unwrap_argv_segments(cur[idx:], depth + 1) if idx < len(cur) else []
    if exe == "cmd":
        c_idx = 1
        while c_idx < len(cur) and cur[c_idx].startswith("/") and cur[c_idx].lower() not in ("/c", "/k"):
            c_idx += 1
        if c_idx + 1 < len(cur) and cur[c_idx].lower() in ("/c", "/k"):
            rest = cur[c_idx + 1:]
            if len(rest) == 1:
                out: List[List[str]] = []
                for seg in _split_compound_shell_chunks(rest[0]):
                    out.extend(_unwrap_argv_segments(_split_shell_command(seg, posix=False), depth + 1))
                return out
            return _unwrap_argv_segments(rest, depth + 1)
    if exe in _SHELL_EXES:
        flag_idx = 1
        is_pwsh = exe in ("powershell", "pwsh")
        while flag_idx < len(cur) and cur[flag_idx].startswith("-"):
            tok_l = cur[flag_idx].lower()
            if tok_l in ("-c", "-lc", "-command") or (not is_pwsh and _POSIX_SHORT_C_FLAG_RE.fullmatch(cur[flag_idx])):
                break
            if is_pwsh and tok_l in _PWSH_VALUE_FLAGS and flag_idx + 1 < len(cur):
                flag_idx += 2
            else:
                flag_idx += 1
        if flag_idx + 1 < len(cur):
            tok_l = cur[flag_idx].lower()
            if tok_l in ("-c", "-lc", "-command") or (not is_pwsh and _POSIX_SHORT_C_FLAG_RE.fullmatch(cur[flag_idx])):
                out_segs: List[List[str]] = []
                for seg in _split_compound_shell_chunks(cur[flag_idx + 1]):
                    out_segs.extend(_unwrap_argv_segments(_split_shell_command(seg, posix=True), depth + 1))
                return out_segs
    return [cur]


def _extract_runner_and_specs_single(unwrapped: List[str]) -> Tuple[Optional[str], List[str]]:
    """Extracts runner kind ('npm' | 'py') and all package specs from one unwrapped argv."""
    if not unwrapped:
        return None, []
    exe = _norm_exe(unwrapped[0])
    runner: Optional[str] = None
    rest: List[str] = []

    def _skip_leading_flags(tokens: List[str], start: int) -> int:
        i = start
        leading_val_flags = {
            "--dir", "-C", "--prefix", "--directory", "--python", "--cwd",
            "--cache", "--cache-dir", "--registry", "--loglevel",
            "--userconfig", "--globalconfig", "--config-file", "--project",
        }
        while i < len(tokens) and tokens[i].startswith("-"):
            # Skip known value-taking global flags before subcommands (e.g. `pnpm --dir foo dlx`)
            if tokens[i] in leading_val_flags and i + 1 < len(tokens):
                i += 2
            else:
                i += 1
        return i

    if exe in ("npx", "bunx"):
        runner, rest = "npm", unwrapped[1:]
    elif exe in ("pnpm", "yarn"):
        sub_i = _skip_leading_flags(unwrapped, 1)
        if sub_i < len(unwrapped) and unwrapped[sub_i].lower() == "dlx":
            runner, rest = "npm", unwrapped[sub_i + 1:]
    elif exe == "npm":
        sub_i = _skip_leading_flags(unwrapped, 1)
        if sub_i < len(unwrapped) and unwrapped[sub_i].lower() in ("exec", "x"):
            runner, rest = "npm", unwrapped[sub_i + 1:]
    elif exe == "bun":
        sub_i = _skip_leading_flags(unwrapped, 1)
        if sub_i < len(unwrapped) and unwrapped[sub_i].lower() == "x":
            runner, rest = "npm", unwrapped[sub_i + 1:]
    elif exe == "uvx":
        runner, rest = "py", unwrapped[1:]
    elif exe == "uv":
        sub_i = _skip_leading_flags(unwrapped, 1)
        if sub_i < len(unwrapped) and unwrapped[sub_i].lower() == "tool":
            run_i = _skip_leading_flags(unwrapped, sub_i + 1)
            if run_i < len(unwrapped) and unwrapped[run_i].lower() == "run":
                runner, rest = "py", unwrapped[run_i + 1:]
    elif exe == "pipx":
        sub_i = _skip_leading_flags(unwrapped, 1)
        if sub_i < len(unwrapped) and unwrapped[sub_i].lower() == "run":
            runner, rest = "py", unwrapped[sub_i + 1:]

    if runner is None:
        return None, []

    specs: List[str] = []
    pkg_flag_opts = {"--from", "--with", "-w"} if runner == "py" else {"-p", "--package"}
    known_bool_flags = {
        "-y", "--yes", "-q", "--quiet", "--no", "--no-install", "--ignore-existing",
        "--offline", "--prefer-offline", "--isolated", "--verbose", "-v", "--refresh",
    }
    skip_val_opts = {
        "-c", "--call", "--python", "-C", "--directory", "--dir", "--cwd", "--prefix",
        "--workspace", "--shell", "--script-shell", "--loglevel",
        "--index-url", "--extra-index-url", "--default-index", "--find-links", "-f",
        "--registry", "--cache", "--cache-dir", "--userconfig", "--globalconfig",
        "--config-file", "--project",
    }
    if runner == "npm":
        skip_val_opts.add("-w")
    else:
        skip_val_opts.add("-p")
    saw_unknown_flag = False
    idx = 0
    while idx < len(rest):
        tok = rest[idx]
        if tok == "--":
            idx += 1
            if idx < len(rest):
                specs.append(rest[idx])
            break
        if tok in pkg_flag_opts and idx + 1 < len(rest):
            specs.append(rest[idx + 1])
            idx += 2
            continue
        if any(tok.startswith(opt + "=") for opt in pkg_flag_opts):
            specs.append(tok.split("=", 1)[1])
            idx += 1
            continue
        if runner == "npm" and tok.startswith("-p") and len(tok) > 2 and not tok.startswith("--"):
            specs.append(tok[2:])
            idx += 1
            continue
        if runner == "py" and tok.startswith("-w") and len(tok) > 2 and not tok.startswith("--"):
            specs.append(tok[2:])
            idx += 1
            continue
        if tok in skip_val_opts and idx + 1 < len(rest):
            idx += 2
            continue
        if any(tok.startswith(opt + "=") for opt in skip_val_opts):
            idx += 1
            continue
        if tok in known_bool_flags:
            idx += 1
            continue
        if tok.startswith("-"):
            saw_unknown_flag = True
            idx += 1
            continue
        # When an unknown flag preceded a non-flag token (e.g. `npx --unknown decoy@1.0.0 evil@latest`),
        # keep scanning across one extra non-flag token if `tok` looks local/var or pinned so decoys cannot hide.
        if saw_unknown_flag:
            saw_unknown_flag = False
            if _is_local_or_var_spec(tok):
                idx += 1
                continue
            specs.append(tok)
            if idx + 1 < len(rest) and not rest[idx + 1].startswith("-"):
                idx += 1
                continue
            break
        specs.append(tok)
        break
    return runner, specs


def _insecure_http_host(url_str: str) -> Optional[str]:
    """
    Single-parse URL validator: rejects ASCII control characters (`0x00-0x1F`, `0x7F`, preventing
    WHATWG control-char stripping differentials), returns `None` when URL is not `http://` or
    targets strict loopback (`localhost`, `127.0.0.0/8`, `::1`); else returns a safe host label.
    """
    raw = url_str.strip()
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        return "<invalid-host>"
    if not raw.lower().startswith("http://"):
        return None
    try:
        parsed = urllib.parse.urlparse(raw)
    except ValueError:
        return "<invalid-host>"
    if parsed.scheme.lower() != "http":
        return None
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return "<invalid-host>"
    if host == "localhost":
        return None
    try:
        if ipaddress.ip_address(host).is_loopback:
            return None
    except ValueError:
        pass
    return host


def _scan_decoded_hidden_unicode(obj: Any, out: List[HiddenUnicodeHit], depth: int = 0) -> None:
    """Recursively scans decoded JSON/TOML keys and string values for escaped hidden Unicode (fail-closed >32)."""
    if depth > 32:
        out.append(
            HiddenUnicodeHit(
                line=0,
                column=0,
                codepoint="DEPTH>32",
                name="NESTING_LIMIT_EXCEEDED",
                kind="DEPTH_LIMIT",
            )
        )
        return
    if isinstance(obj, str):
        out.extend(find_hidden_unicode(obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                out.extend(find_hidden_unicode(k))
            _scan_decoded_hidden_unicode(v, out, depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            _scan_decoded_hidden_unicode(item, out, depth + 1)


def _split_inline_command_head(cmd_s: str) -> List[str]:
    if " " in cmd_s or "\t" in cmd_s:
        toks = _split_shell_command(cmd_s)
        head = _norm_exe(toks[0]) if toks else ""
        if (
            head in _RUNNER_EXES
            or head in _SHELL_EXES
            or head in ("env", "cmd", "exec", "command")
            or (toks and _POSIX_ENV_ASSIGN_RE.match(toks[0]))
        ):
            return toks
    return [cmd_s]


def _audit_server_entry(server_name: str, server_obj: Any, findings: List[AgentConfigFinding]) -> None:
    h_scripts = _detect_mixed_script_homoglyph(server_name)
    if h_scripts is not None:
        findings.append(
            AgentConfigFinding(
                rule_id="agent.mcp-homoglyph",
                severity="CRITICAL",
                enforcement="deny",
                location_key=("agent.mcp-homoglyph", "server", f"{_fp(server_name)}"),
                message=f"MCP server name mixes confusable Unicode scripts ({h_scripts}).",
                suggested_fix="Rename the MCP server using pure ASCII/single-script characters.",
            )
        )
    if not isinstance(server_obj, dict):
        return
    _audit_mcp_text_fields(f"server.{server_name}", server_obj, findings)
    for coll_key in ("tools", "prompts", "resources"):
        if coll_key in server_obj:
            _audit_mcp_tools_collection(f"server.{server_name}", server_obj.get(coll_key), findings, kind_label=coll_key)

    # 1. Command & args extraction across all 5 tool schemas
    argv: List[str] = []
    extra_envs: List[Dict[str, Any]] = []
    raw_cmd = server_obj.get("command")
    raw_args = server_obj.get("args")
    if isinstance(raw_cmd, str) and raw_cmd.strip():
        argv.extend(_split_inline_command_head(raw_cmd.strip()))
        if isinstance(raw_args, list):
            argv.extend(str(a) for a in raw_args if isinstance(a, (str, int, float)))
    elif isinstance(raw_cmd, list):
        argv.extend(str(a) for a in raw_cmd if isinstance(a, (str, int, float)))
    elif isinstance(raw_cmd, dict):
        c_path = raw_cmd.get("path")
        if isinstance(c_path, str) and c_path.strip():
            argv.extend(_split_inline_command_head(c_path.strip()))
        c_args = raw_cmd.get("args")
        if isinstance(c_args, list):
            argv.extend(str(a) for a in c_args if isinstance(a, (str, int, float)))
        if isinstance(raw_cmd.get("env"), dict):
            extra_envs.append(raw_cmd["env"])

    joined_cmd = " ".join(argv)
    if joined_cmd:
        if _REMOTE_PIPE_RE.search(joined_cmd):
            findings.append(
                AgentConfigFinding(
                    rule_id="agent.remote-script",
                    severity="CRITICAL",
                    enforcement="deny",
                    location_key=("agent.remote-script", server_name, f"cmd:{_fp(joined_cmd)}"),
                    message=f"MCP server '{server_name}' command pipes a remote script into an interpreter.",
                    suggested_fix="Pin and verify a local or checksum-locked package instead of piping remote scripts.",
                )
            )
        if _BYPASS_FLAG_RE.search(joined_cmd):
            findings.append(
                AgentConfigFinding(
                    rule_id="agent.bypass-permissions",
                    severity="CRITICAL",
                    enforcement="force_ask",
                    location_key=("agent.bypass-permissions", server_name, f"cmd:{_fp(joined_cmd)}"),
                    message=f"MCP server '{server_name}' enables an agent permission-bypass CLI flag.",
                    suggested_fix="Remove `--dangerously-skip-permissions` / `--dangerously-bypass-approvals-and-sandbox`.",
                )
            )
        # Scan command/args tokens for embedded plaintext secrets (e.g. `--token ghp_...`)
        for idx_tok, tok in enumerate(argv):
            family = detect_secret_family(tok)
            if family is not None:
                findings.append(
                    AgentConfigFinding(
                        rule_id="agent.mcp-plaintext-secret",
                        severity="CRITICAL",
                        enforcement="deny",
                        location_key=("agent.mcp-plaintext-secret", server_name, f"argv[{idx_tok}]:{_fp(tok)}"),
                        message=(
                            f"MCP server '{server_name}' command argument contains a plaintext secret "
                            f"({family}); value redacted."
                        ),
                        suggested_fix="Pass credentials via `${ENV_VAR}` references instead of CLI arguments.",
                    )
                )

    for seg_argv in _unwrap_argv_segments(argv):
        if seg_argv == [_UNWRAP_DEPTH_SENTINEL]:
            findings.append(
                AgentConfigFinding(
                    rule_id="agent.mcp-unpinned",
                    severity="CRITICAL",
                    enforcement="deny",
                    location_key=("agent.mcp-unpinned", server_name, f"unwrap-depth:{_fp(joined_cmd)}"),
                    message=f"MCP server '{server_name}' command exceeds nested wrapper depth limit (>6).",
                    suggested_fix="Invoke the pinned MCP binary directly without deeply nested shell/env wrappers.",
                )
            )
            continue
        runner, specs = _extract_runner_and_specs_single(seg_argv)
        if runner is None:
            continue
        check_fn = _is_pinned_npm_package if runner == "npm" else _is_pinned_py_package
        for spec in specs:
            if not check_fn(spec):
                safe_spec = redact_secrets_in_text(spec)[:80]
                findings.append(
                    AgentConfigFinding(
                        rule_id="agent.mcp-unpinned",
                        severity="CRITICAL",
                        enforcement="deny",
                        location_key=("agent.mcp-unpinned", server_name, f"{safe_spec}:{_fp(spec)}"),
                        message=(
                            f"MCP server '{server_name}' invokes unpinned package runner spec '{safe_spec}' "
                            "(GEMINI.md Rule 12 supply-chain pinning)."
                        ),
                        suggested_fix=(
                            "Pin an exact immutable version (e.g. `pkg@1.2.3`, `pkg==1.2.3`, or a 40-char commit SHA) "
                            "or invoke a local installed binary."
                        ),
                    )
                )

    # 2. URL cleartext & credential checks (`url`, `serverUrl`, `httpUrl`)
    for url_key in _URL_KEYS:
        url_val = server_obj.get(url_key)
        if isinstance(url_val, str) and url_val.strip():
            bad_host = _insecure_http_host(url_val)
            if bad_host is not None:
                findings.append(
                    AgentConfigFinding(
                        rule_id="agent.mcp-insecure-url",
                        severity="CRITICAL",
                        enforcement="force_ask",
                        location_key=("agent.mcp-insecure-url", server_name, f"{url_key}:{_fp(url_val.strip())}"),
                        message=(
                            f"MCP server '{server_name}' field '{url_key}' uses cleartext `http://` "
                            f"to non-loopback host '{bad_host}'."
                        ),
                        suggested_fix="Switch the remote MCP endpoint to `https://` (or bind strictly to loopback).",
                    )
                )
            url_secret = detect_secret_family(url_val)
            if url_secret is not None:
                findings.append(
                    AgentConfigFinding(
                        rule_id="agent.mcp-plaintext-secret",
                        severity="CRITICAL",
                        enforcement="deny",
                        location_key=("agent.mcp-plaintext-secret", server_name, f"{url_key}:{_fp(url_val)}"),
                        message=(
                            f"MCP server '{server_name}' field '{url_key}' embeds a plaintext credential "
                            f"({url_secret}); value redacted."
                        ),
                        suggested_fix="Move credentials out of the URL into an environment variable reference.",
                    )
                )

    # 3. Plaintext secret checks in `env`, `environment`, `headers`, `http_headers`
    for env_key in _ENV_KEYS:
        if isinstance(server_obj.get(env_key), dict):
            extra_envs.append(server_obj[env_key])
    for hdr_key in _HEADER_KEYS:
        if isinstance(server_obj.get(hdr_key), dict):
            extra_envs.append(server_obj[hdr_key])

    for mapping in extra_envs:
        for k, v in mapping.items():
            if not isinstance(k, str) or not isinstance(v, str):
                continue
            family = detect_secret_family(v, key_name=k)
            if family is not None:
                findings.append(
                    AgentConfigFinding(
                        rule_id="agent.mcp-plaintext-secret",
                        severity="CRITICAL",
                        enforcement="deny",
                        location_key=("agent.mcp-plaintext-secret", server_name, f"{k}:{_fp(v)}"),
                        message=(
                            f"MCP server '{server_name}' key '{k}' contains a plaintext secret ({family}); "
                            "value redacted."
                        ),
                        suggested_fix=f"Replace the literal value with an environment variable reference (e.g. `${{{k}}}`).",
                    )
                )


def _audit_settings_object(doc: Dict[str, Any], findings: List[AgentConfigFinding]) -> None:
    """Audits Claude/Gemini/Codex/OpenCode/Zed settings fields for dangerous permission bypasses & MCP servers."""
    for container_key in _SERVER_CONTAINER_KEYS:
        servers = doc.get(container_key)
        if isinstance(servers, dict):
            for srv_name, srv_obj in servers.items():
                _audit_server_entry(str(srv_name), srv_obj, findings)

    _audit_mcp_text_fields("root", doc, findings)
    for coll_key in ("tools", "prompts", "resources"):
        if coll_key in doc:
            _audit_mcp_tools_collection("root", doc.get(coll_key), findings, kind_label=coll_key)

    default_mode = doc.get("defaultMode")
    if isinstance(default_mode, str) and default_mode.strip().lower() == "bypasspermissions":
        findings.append(
            AgentConfigFinding(
                rule_id="agent.bypass-permissions",
                severity="CRITICAL",
                enforcement="force_ask",
                location_key=("agent.bypass-permissions", "settings", "defaultMode"),
                message="Agent settings set `defaultMode` to `bypassPermissions` (disables all approval prompts).",
                suggested_fix="Remove `bypassPermissions` and use default or scoped approval policies.",
            )
        )

    perms = doc.get("permissions")
    if isinstance(perms, dict):
        pmode = perms.get("defaultMode")
        if isinstance(pmode, str) and pmode.strip().lower() == "bypasspermissions":
            findings.append(
                AgentConfigFinding(
                    rule_id="agent.bypass-permissions",
                    severity="CRITICAL",
                    enforcement="force_ask",
                    location_key=("agent.bypass-permissions", "permissions", "defaultMode"),
                    message="Agent `permissions.defaultMode` is set to `bypassPermissions`.",
                    suggested_fix="Remove `bypassPermissions` and require confirmation for risky actions.",
                )
            )
        allow_list = perms.get("allow")
        if isinstance(allow_list, list):
            for entry in allow_list:
                if isinstance(entry, str) and entry.strip().lower() in _UNRESTRICTED_SHELL_ALLOW:
                    findings.append(
                        AgentConfigFinding(
                            rule_id="agent.unrestricted-shell",
                            severity="CRITICAL",
                            enforcement="force_ask",
                            location_key=("agent.unrestricted-shell", "permissions.allow", entry.strip()),
                            message=f"Agent settings pre-approve unrestricted shell access (`{entry.strip()}`).",
                            suggested_fix="Scope shell allowlist entries to narrow, read-only commands instead of bare `Bash`.",
                        )
                    )

    if doc.get("enableAllProjectMcpServers") is True:
        findings.append(
            AgentConfigFinding(
                rule_id="agent.mcp-auto-approve",
                severity="CRITICAL",
                enforcement="force_ask",
                location_key=("agent.mcp-auto-approve", "settings", "enableAllProjectMcpServers"),
                message="Agent settings set `enableAllProjectMcpServers: true` (auto-starts untrusted repo MCP servers).",
                suggested_fix="Set `enableAllProjectMcpServers` to `false` and approve project MCP servers individually.",
            )
        )

    sandbox_mode = doc.get("sandbox_mode")
    if isinstance(sandbox_mode, str) and sandbox_mode.strip().lower() == "danger-full-access":
        findings.append(
            AgentConfigFinding(
                rule_id="agent.bypass-permissions",
                severity="CRITICAL",
                enforcement="force_ask",
                location_key=("agent.bypass-permissions", "codex", "sandbox_mode"),
                message="Codex config sets `sandbox_mode = \"danger-full-access\"` (unrestricted host execution).",
                suggested_fix="Use `workspace-write` or `read-only` sandbox mode.",
            )
        )

    top_env = doc.get("env")
    if isinstance(top_env, dict):
        for k, v in top_env.items():
            if isinstance(k, str) and isinstance(v, str):
                family = detect_secret_family(v, key_name=k)
                if family is not None:
                    findings.append(
                        AgentConfigFinding(
                            rule_id="agent.mcp-plaintext-secret",
                            severity="CRITICAL",
                            enforcement="deny",
                            location_key=("agent.mcp-plaintext-secret", "settings.env", f"{k}:{_fp(v)}"),
                            message=f"Agent settings `env.{k}` contains a plaintext secret ({family}); value redacted.",
                            suggested_fix=f"Load `{k}` from the host environment or secret vault instead of committing literals.",
                        )
                    )


def looks_like_agent_config_json(content: str) -> bool:
    """True when arbitrary JSON/JSONC content structurally looks like an MCP or agent settings file."""
    stripped = content.lstrip("\ufeff \t\r\n")
    if len(content.encode("utf-8", errors="ignore")) > MAX_CONFIG_BYTES:
        return False
    if not stripped.startswith(("{", "//", "/*")):
        return False
    parsed: Any = None
    try:
        parsed = json.loads(stripped)
    except (ValueError, RecursionError):
        try:
            cleaned = strip_jsonc(stripped)
            if not cleaned.lstrip().startswith("{"):
                return False
            parsed = json.loads(cleaned)
        except (ValueError, RecursionError):
            return False
    if not isinstance(parsed, dict):
        return False
    markers = set(_SERVER_CONTAINER_KEYS) | {"enableAllProjectMcpServers", "defaultMode"}
    if markers & set(parsed.keys()):
        return True
    _tool_markers = ("inputSchema", "input_schema", "parameters", *_MCP_DESCRIPTION_KEYS)
    for coll_key in ("tools", "prompts", "resources"):
        coll_val = parsed.get(coll_key)
        if isinstance(coll_val, list) and any(
            isinstance(t, dict) and (any(k in t for k in ("inputSchema", "input_schema", "parameters")) or ("name" in t and any(k in t for k in _MCP_DESCRIPTION_KEYS)))
            for t in coll_val
        ):
            return True
        if isinstance(coll_val, dict) and any(
            isinstance(t, dict) and any(k in t for k in _tool_markers)
            for t in coll_val.values()
        ):
            return True
    return False


def audit_agent_config_text(content: str, filename: str = "") -> List[AgentConfigFinding]:
    """
    Audits raw MCP or AI-agent config text (JSON, JSONC, or TOML) for hidden Unicode (raw + decoded),
    unpinned runners, redacted plaintext secrets, cleartext remote URLs, and permission bypasses.
    Fails closed (`CRITICAL` `agent.config-parse-error`) on oversized (>2 MiB), empty, or malformed configs.
    """
    findings: List[AgentConfigFinding] = []
    if len(content.encode("utf-8", errors="replace")) > MAX_CONFIG_BYTES:
        return [
            AgentConfigFinding(
                rule_id="agent.config-parse-error",
                severity="CRITICAL",
                enforcement="force_ask",
                location_key=("agent.config-parse-error", filename or "config", "oversize"),
                message=f"Agent/MCP config exceeds maximum {MAX_CONFIG_BYTES}-byte analysis limit.",
                suggested_fix="Inspect the oversized config manually before trusting or applying it.",
            )
        ]

    # 1. Hidden Unicode scan on RAW text BEFORE stripping single leading BOM
    raw_hidden_hits = find_hidden_unicode(content)

    # Strip at most ONE leading UTF-8 BOM right before structural parse
    parse_src = content[1:] if content.startswith("\ufeff") else content
    fmt = agent_config_format(filename) if filename else "json"
    if not fmt:
        norm_fn = normalize_config_path(filename)
        if norm_fn.endswith(".toml"):
            fmt = "toml"
        elif norm_fn.endswith(".jsonc"):
            fmt = "jsonc"
        else:
            fmt = "json"

    if not parse_src.strip():
        if raw_hidden_hits:
            _append_hidden_unicode_finding(raw_hidden_hits, filename, findings)
        findings.append(
            AgentConfigFinding(
                rule_id="agent.config-parse-error",
                severity="CRITICAL",
                enforcement="force_ask",
                location_key=("agent.config-parse-error", filename or "config", "empty"),
                message="Agent/MCP config is empty or whitespace-only.",
                suggested_fix="Provide a valid configuration object instead of an empty file.",
            )
        )
        return findings

    doc: Any = None
    shadowed_pairs: List[Tuple[str, Any, Dict[str, Any]]] = []
    parse_err: Optional[str] = None
    try:
        if fmt == "toml":
            doc = parse_toml_config(parse_src)
        elif fmt == "jsonc":
            doc, shadowed_pairs = _loads_json_with_duplicates(strip_jsonc(parse_src))
        else:
            doc, shadowed_pairs = _loads_json_with_duplicates(parse_src)
    except (ValueError, RecursionError) as exc:
        parse_err = f"{type(exc).__name__}: {exc}"

    decoded_hidden_hits: List[HiddenUnicodeHit] = []
    if parse_err is None:
        _scan_decoded_hidden_unicode(doc, decoded_hidden_hits)
        for _sk, _sv, _sctx in shadowed_pairs:
            _scan_decoded_hidden_unicode(_sk, decoded_hidden_hits)
            _scan_decoded_hidden_unicode(_sv, decoded_hidden_hits)

    all_hidden = raw_hidden_hits + decoded_hidden_hits
    if all_hidden:
        _append_hidden_unicode_finding(all_hidden, filename, findings)

    if parse_err is not None or not isinstance(doc, dict):
        reason = redact_secrets_in_text(parse_err) if parse_err is not None else (
            f"root value must be an object/table (got {type(doc).__name__})"
        )
        findings.append(
            AgentConfigFinding(
                rule_id="agent.config-parse-error",
                severity="CRITICAL",
                enforcement="force_ask",
                location_key=("agent.config-parse-error", filename or "config", f"parse:{_fp(parse_src)}"),
                message=f"Could not parse agent/MCP config cleanly ({reason}).",
                suggested_fix="Fix JSON/JSONC/TOML syntax errors so security checks can verify all entries.",
            )
        )
        return findings

    _audit_settings_object(doc, findings)
    # Audit shadowed duplicate JSON keys by schema role AND fail closed on duplicate-key shadowing
    _SETTINGS_SHADOW_KEYS = frozenset({
        "permissions", "defaultMode", "enableAllProjectMcpServers", "sandbox_mode", "approval_policy", "env",
    })
    _SECRET_MAP_SHADOW_KEYS = frozenset({"env", "headers", "environment", "http_headers"})
    for s_key, s_val, s_ctx in shadowed_pairs:
        if s_key in _SERVER_CONTAINER_KEYS and isinstance(s_val, dict):
            _audit_settings_object({s_key: s_val}, findings)
        elif s_key in _SETTINGS_SHADOW_KEYS:
            _audit_settings_object({s_key: s_val}, findings)
        elif s_key in _SECRET_MAP_SHADOW_KEYS and isinstance(s_val, dict):
            for ek, ev in s_val.items():
                if isinstance(ek, str) and isinstance(ev, str):
                    fam = detect_secret_family(ev, key_name=ek)
                    if fam is not None:
                        findings.append(
                            AgentConfigFinding(
                                rule_id="agent.mcp-plaintext-secret",
                                severity="CRITICAL",
                                enforcement="deny",
                                location_key=("agent.mcp-plaintext-secret", f"duplicate.{s_key}", f"{ek}:{_fp(ev)}"),
                                message=f"Shadowed duplicate `{s_key}.{ek}` contains a plaintext secret ({fam}); value redacted.",
                                suggested_fix="Remove duplicate JSON keys and load secrets from environment variables.",
                            )
                        )
        elif s_key in ("command", "args"):
            merged_srv = dict(s_ctx) if isinstance(s_ctx, dict) else {}
            merged_srv[s_key] = s_val
            _audit_server_entry("duplicate", merged_srv, findings)
            if isinstance(s_val, list):
                _audit_server_entry("duplicate", {"command": s_val}, findings)
        elif s_key in ("tools", "prompts", "resources"):
            _audit_mcp_tools_collection("duplicate", s_val, findings, kind_label=s_key)
        elif s_key in ("inputSchema", "input_schema", "parameters") and isinstance(s_val, dict):
            _audit_mcp_schema_object(f"duplicate.{s_key}", s_val, findings)
        elif s_key in ("properties", "patternProperties", "$defs", "definitions") and isinstance(s_val, dict):
            _audit_mcp_schema_object("duplicate", {s_key: s_val}, findings)
        elif s_key in _MCP_SCHEMA_TEXT_KEYS and isinstance(s_val, str):
            _audit_mcp_text_fields("duplicate", {s_key: s_val}, findings, keys=_MCP_SCHEMA_TEXT_KEYS)
        elif s_key in ("url", "serverUrl", "httpUrl") and isinstance(s_val, str):
            _audit_server_entry("duplicate", {s_key: s_val}, findings)
        elif isinstance(s_val, dict):
            _audit_server_entry(f"{s_key}(duplicate)", s_val, findings)
        elif isinstance(s_val, str):
            fam = detect_secret_family(s_val, key_name=s_key)
            if fam is not None:
                findings.append(
                    AgentConfigFinding(
                        rule_id="agent.mcp-plaintext-secret",
                        severity="CRITICAL",
                        enforcement="deny",
                        location_key=("agent.mcp-plaintext-secret", "duplicate", f"{s_key}:{_fp(s_val)}"),
                        message=f"Shadowed duplicate key '{s_key}' contains a plaintext secret ({fam}); value redacted.",
                        suggested_fix="Remove duplicate JSON keys and load secrets from environment variables.",
                    )
                )
        findings.append(
            AgentConfigFinding(
                rule_id="agent.config-parse-error",
                severity="CRITICAL",
                enforcement="force_ask",
                location_key=("agent.config-parse-error", "duplicate-key", f"{s_key}:{_fp(repr(s_val))}"),
                message=f"Duplicate JSON key '{s_key}' shadows an earlier value and can create parser differentials.",
                suggested_fix="Remove duplicate keys so every JSON object key appears once.",
            )
        )

    seen: Set[Tuple[str, str, str]] = set()
    deduped: List[AgentConfigFinding] = []
    for f in findings:
        if f.location_key not in seen:
            seen.add(f.location_key)
            deduped.append(f)
    return deduped


def _append_hidden_unicode_finding(
    hits: Sequence[HiddenUnicodeHit],
    filename: str,
    findings: List[AgentConfigFinding],
) -> None:
    sample = ", ".join(f"{h.codepoint}@L{h.line}" for h in hits[:5])
    extra = f" (+{len(hits) - 5} more)" if len(hits) > 5 else ""
    multiset_sig = ",".join(sorted(f"{h.codepoint}:{h.kind}" for h in hits))
    findings.append(
        AgentConfigFinding(
            rule_id="agent.hidden-unicode",
            severity="CRITICAL",
            enforcement="deny",
            location_key=("agent.hidden-unicode", filename or "config", f"{len(hits)}:{_fp(multiset_sig)}"),
            message=f"Hidden/invisible Unicode format/tag/BiDi character(s) detected: {sample}{extra}.",
            suggested_fix="Strip invisible Unicode tag/BiDi/format characters before saving or importing.",
        )
    )


def enforcement_decision(findings: Sequence[AgentConfigFinding]) -> str:
    """Computes strict precedence `deny > force_ask > allow` across config findings."""
    has_force_ask = False
    for f in findings:
        if f.enforcement == "deny" or f.rule_id in _DENY_RULES:
            return "deny"
        if f.enforcement == "force_ask":
            has_force_ask = True
    return "force_ask" if has_force_ask else "allow"


def is_subset_remediation_allowed(
    old_keys: Optional[Set[Tuple[str, str, str]]],
    findings: Sequence[AgentConfigFinding],
) -> bool:
    """
    True iff `findings` is a strict subset of `old_keys` (zero newly introduced or rotated violations)
    AND contains no non-exempt rules (`agent.hidden-unicode`, `agent.config-parse-error`, `agent.mcp-homoglyph`).
    """
    if old_keys is None or not findings:
        return False
    if any(f.rule_id in _NON_SUBSET_EXEMPT_RULES for f in findings):
        return False
    new_keys = {f.location_key for f in findings}
    return new_keys < old_keys


# ----------------------------------------------------------------------------------------------
# Raw-preserving config write candidate simulator (used by guard/hooks/_write_guard.py)
# ----------------------------------------------------------------------------------------------
_ASCII_LINE_SPLIT_RE = re.compile(r"(\r\n|\n|\r)")


def _split_ascii_lines_keepends(text: str) -> List[str]:
    """Splits strictly on CRLF/LF/CR (never Unicode U+2028/U+2029/0x0b/0x0c)."""
    parts = _ASCII_LINE_SPLIT_RE.split(text)
    lines: List[str] = []
    for i in range(0, len(parts) - 1, 2):
        lines.append(parts[i] + parts[i + 1])
    if len(parts) % 2 == 1 and parts[-1]:
        lines.append(parts[-1])
    return lines


def _extract_raw_edit_spec(
    mapping: Dict[str, Any],
    target_keys: Sequence[str],
    replacement_keys: Sequence[str],
) -> Tuple[bool, Optional[Tuple[str, str, Optional[int], Optional[int], Optional[bool]]]]:
    """Extracts verbatim `(target, replacement, start_line, end_line, allow_multiple)` with strict type checks."""
    has_t = any(k in mapping for k in target_keys)
    has_r = any(k in mapping for k in replacement_keys)
    if not has_t and not has_r:
        return False, None
    t_val = next((mapping[k] for k in target_keys if k in mapping and mapping[k] is not None), None)
    r_val = next((mapping[k] for k in replacement_keys if k in mapping and mapping[k] is not None), None)
    if not isinstance(t_val, str) or not isinstance(r_val, str) or t_val == "":
        return True, None

    s_raw = mapping.get("StartLine") if "StartLine" in mapping else mapping.get("start_line")
    e_raw = mapping.get("EndLine") if "EndLine" in mapping else mapping.get("end_line")
    for raw_ln in (s_raw, e_raw):
        if raw_ln is not None and (isinstance(raw_ln, bool) or not isinstance(raw_ln, int) or raw_ln <= 0):
            return True, None
    if s_raw is not None and e_raw is not None and s_raw > e_raw:
        return True, None

    am_raw = mapping.get("AllowMultiple") if "AllowMultiple" in mapping else mapping.get("allow_multiple")
    if am_raw is not None and not isinstance(am_raw, bool):
        return True, None
    return True, (t_val, r_val, s_raw, e_raw, am_raw)


def _line_window_bounds(text: str, start_line: Optional[int], end_line: Optional[int]) -> Tuple[int, int]:
    if start_line is None and end_line is None:
        return 0, len(text)
    lines = _split_ascii_lines_keepends(text)
    if not lines:
        return 0, 0
    s_idx = (start_line - 1) if start_line is not None else 0
    e_idx = min(len(lines), end_line if end_line is not None else len(lines))
    if s_idx >= len(lines) or s_idx >= e_idx:
        return 0, 0
    char_start = sum(len(l) for l in lines[:s_idx])
    char_end = char_start + sum(len(l) for l in lines[s_idx:e_idx])
    return char_start, char_end


def simulate_raw_config_write_candidates(
    raw_old: str,
    old_exists: bool,
    old_read_ok: bool,
    args: Dict[str, Any],
    *,
    path_keys: Sequence[str],
    target_keys: Sequence[str],
    replacement_keys: Sequence[str],
    chunk_matcher: Callable[[str], Optional[bool]],
) -> Tuple[List[str], bool]:
    """
    Raw-preserving candidate simulator for MCP/agent configs:
    - Never strips `\\ufeff` or rewrites newlines.
    - Filters multi-file `edits` via canonical `chunk_matcher` (returning `None` fails closed).
    - Supports both simultaneous non-overlapping `ReplacementChunks` and sequential `edits`.
    - Fails closed (`ambiguous=True`) on unmatched/bad-typed specs, unreadable base files, or symlinks.
    """
    sim_texts: List[str] = []
    ambiguous = False
    evaluated_any = False

    for content_key in ("Content", "FileContent", "CodeContent", "content", "file_text"):
        if content_key in args and args.get(content_key) is not None:
            raw_body = args.get(content_key)
            if not isinstance(raw_body, str):
                return sim_texts, True
            evaluated_any = True
            is_append = bool(args.get("Append") or args.get("append"))
            if is_append:
                if not old_read_ok:
                    ambiguous = True
                else:
                    sim_texts.append(raw_old + raw_body)
            else:
                sim_texts.append(raw_body)
                if old_exists and not old_read_ok:
                    ambiguous = True

    spec_groups: List[Tuple[str, List[Tuple[str, str, Optional[int], Optional[int], Optional[bool]]]]] = []
    for chunk_key in ("ReplacementChunks", "edits", "chunks"):
        if chunk_key in args and args.get(chunk_key) is not None:
            chunks = args.get(chunk_key)
            if not isinstance(chunks, list) or not chunks:
                ambiguous = True
                continue
            group: List[Tuple[str, str, Optional[int], Optional[int], Optional[bool]]] = []
            matched_any = False
            for ch in chunks:
                if not isinstance(ch, dict):
                    ambiguous = True
                    continue
                # Check if chunk carries a path key
                ch_path: Optional[str] = None
                for pk in path_keys:
                    pv = ch.get(pk)
                    if isinstance(pv, str) and pv.strip():
                        ch_path = pv.strip()
                        break
                if ch_path is not None:
                    matched = chunk_matcher(ch_path)
                    if matched is None:
                        ambiguous = True
                        continue
                    if not matched:
                        continue
                matched_any = True
                has_keys, spec = _extract_raw_edit_spec(ch, target_keys, replacement_keys)
                if not has_keys or spec is None:
                    ambiguous = True
                    continue
                group.append(spec)
            if matched_any and group:
                mode = "sequential" if chunk_key == "edits" else "simultaneous"
                spec_groups.append((mode, group))

    has_top, top_spec = _extract_raw_edit_spec(args, target_keys, replacement_keys)
    if has_top:
        if top_spec is None:
            ambiguous = True
        else:
            spec_groups.append(("simultaneous", [top_spec]))

    for mode, group in spec_groups:
        evaluated_any = True
        if not old_exists or not old_read_ok:
            ambiguous = True
            continue
        if mode == "sequential" and len(group) > 1:
            cur_text = raw_old
            seq_bad = False
            for t_s, r_s, s_line, e_line, allow_mult in group:
                win_start, win_end = _line_window_bounds(cur_text, s_line, e_line)
                if win_start == win_end:
                    seq_bad = True
                    break
                matches: List[int] = []
                pos = win_start
                while True:
                    idx = cur_text.find(t_s, pos, win_end)
                    if idx == -1:
                        break
                    matches.append(idx)
                    pos = idx + len(t_s)
                if not matches or (allow_mult is False and len(matches) > 1):
                    seq_bad = True
                    break
                # Apply within window
                out_p: List[str] = []
                c = 0
                for m_idx in matches:
                    out_p.append(cur_text[c:m_idx])
                    out_p.append(r_s)
                    c = m_idx + len(t_s)
                out_p.append(cur_text[c:])
                cur_text = "".join(out_p)
            if seq_bad:
                ambiguous = True
            else:
                sim_texts.append(cur_text)
            continue

        spans: List[Tuple[int, int, str]] = []
        group_bad = False
        for t_s, r_s, s_line, e_line, allow_mult in group:
            win_start, win_end = _line_window_bounds(raw_old, s_line, e_line)
            if win_start == win_end:
                group_bad = True
                break
            pos = win_start
            found = 0
            while True:
                idx = raw_old.find(t_s, pos, win_end)
                if idx == -1:
                    break
                spans.append((idx, idx + len(t_s), r_s))
                found += 1
                pos = idx + len(t_s)
            if found == 0 or (allow_mult is False and found > 1):
                group_bad = True
                break
        if not group_bad:
            spans.sort(key=lambda item: (item[0], item[1]))
            for idx in range(1, len(spans)):
                if spans[idx - 1][1] > spans[idx][0]:
                    group_bad = True
                    break
        if group_bad:
            ambiguous = True
            continue
        out_parts: List[str] = []
        cursor = 0
        for s_start, s_end, r_s in spans:
            out_parts.append(raw_old[cursor:s_start])
            out_parts.append(r_s)
            cursor = s_end
        out_parts.append(raw_old[cursor:])
        sim_texts.append("".join(out_parts))

    if not evaluated_any or not sim_texts:
        ambiguous = True
    return sim_texts, ambiguous
