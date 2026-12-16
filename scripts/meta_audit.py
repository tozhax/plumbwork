#!/usr/bin/env python3
"""
scripts/meta_audit.py — Meta-Consistency & Self-Audit Engine (.agents/rules/harness-maintainer.md Rule 17)
Part of Plumbwork (https://github.com/tozhax/plumbwork)
Uses the Python standard library; uses PyYAML for frontmatter when it is installed.

Passes:
  1  Frontmatter schema: every skill/agent parses as YAML (what Antigravity needs to load it);
     an agent's optional `access` key is one of AGENT_ACCESS_LEVELS
  2  Cross-references: agents/templates named in GEMINI.md, relative Markdown links,
     backticked repository paths and bare *.md references resolve
  3  Mode isolation: mode skills declare an explicit mutual-exclusion section; tier
     thresholds agree across GEMINI.md and skills
  4  Porter parity: every emitter reproduces every skill, support file, link and agent
     verbatim (plus executable bits on POSIX and the portable templates); emitted frontmatter is valid YAML; committed manifest is current; the
     harness passes its own constitutional sanitizer
  5  CLI & documentation sync: README commands exist, README examples parse, numeric
     claims (subcommands, tests, skills, subagents) and policy names match the code
  6  Design contract: DESIGN.md optional YAML frontmatter/hex tokens and "Measured Contrast Pairs" (WCAG 2.x)
  7  Trigger specificity: every skill frontmatter description declares an explicit negative boundary
  8  Token & context budgets: .harness/token_budget.json caps every skill/agent Markdown file,
     pre-edit workflow bundle, and Stop-gate UI feedback bound

Usage:
  python3 scripts/meta_audit.py [--all] [--pass N ...] [--strict] [--json]
Exit status: 1 if any CRITICAL finding (or any WARNING with --strict), else 0.
"""

from __future__ import annotations

import argparse
import ast
import io
import json
import math
import os
import re
import shlex
import stat
import sys
import tempfile
import tokenize
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

MODE_SKILLS = ("marathon", "vibecoder")
KNOWN_EXTERNAL_MD = {
    "AGENTS.md", "CLAUDE.md", "CODEX.md", "CONVENTIONS.md", "RULES.md", "GATES.md", "HANDOFF.md",
    "tasks.md", "plan.md", "PLAN.md", "implementation_plan.md", "walkthrough.md", "SKILL.md",
    "MISTAKES.md", "GEMINI.md", "DESIGN.md", "README.md", "CHANGELOG.md", "SECURITY.md",
    "ARCHITECTURE.md", "SECURITY_POSTURE.md", "REPOSTATE.md", "DECISIONS.md",
    "CONTRIBUTING.md", "task.md", "spec.md", "todo.md", "backlog.md", "sprint.md", "ADR.md",
    "RELEASE.md", "template.md", "GLOSSARY.md", "PRODUCT.md", "GAME.md", "GAME_SPEC.md", "plumbwork-constitution.md",  # files created in user/config dirs
}
# `.claude` holds local agent worktrees (full repository copies) and is never harness content.
SKIP_DIRS = {".git", "node_modules", "export", "__pycache__", "dist", "build", ".harness", ".claude"}
_INSTALLED_RUNTIME_ROOT_DIRS = frozenset({"projects", "sidecars", "cache"})
# Custom subagents in Antigravity 2.0 are read-only (no shell execution tool in custom agent profiles).
AGENT_ACCESS_LEVELS = ("read-only",)
VERIFIED_READONLY_AGENT_TOOLS = frozenset({"read_file", "search_web"})
MAX_SKILL_BODY_BYTES = 24000
MAX_REFERENCE_FILE_BYTES = 46080
VALID_RULE_TRIGGERS = frozenset({"always_on", "model_decision", "glob", "manual"})
DEPRECATED_V1_TOOLS = {
    "view_file": "read_file",
    "grep_search": "run_command (ripgrep / grep / code_map.py)",
    "read_url_content": "search_web or python3 porter/net.py safe_fetch_url",
    "list_dir": "run_command or glob",
    "find_by_name": "run_command or glob",
    "replace_file_content": "edit_file",
    "multi_replace_file_content": "edit_file",
    "write_to_file": "write_file",
}
_DEPRECATED_V1_TOOL_RE = re.compile(r"\b(" + "|".join(re.escape(k) for k in DEPRECATED_V1_TOOLS) + r")\b")
_STALE_XDG_GUARD_RE = re.compile(r"~/\.(?:local/(?:share|state)|gemini)/antigravity-(?:guard|harness)\b")
_HISTORICAL_LEDGER_NAMES = {"HANDOFF.md", "tasks.md", "MISTAKES.md", "CHANGELOG.md"}
_BUILTIN_OR_IGNORED_SUBAGENTS = {
    "self",
    "image-generator",
    "subagent",
    "build",
    "fast-path",
    "rea-agents",
    "read-only",
    "write-enabled",
}
_LINE_ANCHOR_RE = re.compile(r"^L\d+(?:-L?\d+)?$", re.IGNORECASE)


def _extract_matcher_tools(py_text: str, const_name: str) -> Optional[Tuple[str, ...]]:
    """Extracts a string tuple constant (e.g. PRE_TOOL_USE_MATCHER_TOOLS) from guard/agy_hooks.py via AST."""
    try:
        tree = ast.parse(py_text)
    except SyntaxError:
        return None
    for node in tree.body:
        val_node = None
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id == const_name:
                    val_node = node.value
                    break
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.target.id == const_name:
                val_node = node.value
        if isinstance(val_node, (ast.Tuple, ast.List)):
            items: List[str] = []
            for elt in val_node.elts:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    items.append(elt.value)
                else:
                    return None
            return tuple(items) if items else None
    return None


def _extract_pre_tool_use_matcher_tools(py_text: str) -> Optional[Tuple[str, ...]]:
    """Extracts PRE_TOOL_USE_MATCHER_TOOLS string tuple from guard/agy_hooks.py via AST."""
    return _extract_matcher_tools(py_text, "PRE_TOOL_USE_MATCHER_TOOLS")


@dataclass
class AuditFinding:
    severity: str  # "CRITICAL", "WARNING", "INFO"
    pass_name: str
    target: str
    message: str
    suggested_fix: str

    def to_dict(self) -> Dict[str, str]:
        return asdict(self)


def _frontmatter_values_match(parsed: object, yaml_val: object) -> bool:
    """Checks strict structural/type parity between porter.frontmatter and PyYAML."""
    if type(parsed) is not type(yaml_val):
        return False
    if isinstance(parsed, dict):
        if set(parsed.keys()) != set(yaml_val.keys()):
            return False
        return all(_frontmatter_values_match(parsed[k], yaml_val[k]) for k in parsed)
    if isinstance(parsed, list):
        if len(parsed) != len(yaml_val):
            return False
        return all(_frontmatter_values_match(a, b) for a, b in zip(parsed, yaml_val))
    if isinstance(parsed, str):
        return parsed.strip() == yaml_val.strip()
    return parsed == yaml_val


def _load_yaml_frontmatter(text: str):
    """Returns (dict, error). Validates with both porter.frontmatter and PyYAML (when installed)."""
    if text.startswith("\ufeff"):
        text = text[1:]
    m = re.match(r"^---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", text, re.DOTALL)
    if not m:
        return None, "missing YAML frontmatter markers (---)"
    block = m.group(1)
    from porter.frontmatter import FrontmatterError, parse_frontmatter_block

    try:
        data = parse_frontmatter_block(block)
    except FrontmatterError as e:
        return None, f"invalid YAML frontmatter: {e}"
    try:
        import yaml  # type: ignore

        try:
            yaml_data = yaml.safe_load(block)
        except yaml.YAMLError as e:
            return None, f"invalid YAML frontmatter: {str(e).splitlines()[0]}"
        if not isinstance(yaml_data, dict):
            return None, "frontmatter is not a mapping"
        if not _frontmatter_values_match(data, yaml_data):
            return None, "frontmatter diverges between porter.frontmatter and PyYAML (quote ambiguous scalars such as yes/no, floats, or #values)"
    except ImportError:
        pass
    if not isinstance(data, dict):
        return None, "frontmatter is not a mapping"
    return data, None


def _luminance(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    if len(h) == 3:
        h = "".join(c * 2 for c in h)
    channels = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    lin = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def contrast_ratio(fg: str, bg: str) -> float:
    a, b = sorted((_luminance(fg), _luminance(bg)), reverse=True)
    return (a + 0.05) / (b + 0.05)


class MetaAuditEngine:
    """Deterministic meta-auditor verifying the harness's own integrity and consistency."""

    def __init__(self, repo_root: Optional[Path] = None):
        self.repo_root = Path(repo_root or REPO_ROOT).resolve()
        self.findings: List[AuditFinding] = []
        self._text_cache: Dict[Tuple[Path, int, int], str] = {}
        self._heading_cache: Dict[Path, Tuple[Set[str], Set[str]]] = {}

    def _add(self, severity: str, pass_name: str, target: str, message: str, fix: str) -> None:
        self.findings.append(AuditFinding(severity, pass_name, target, message, fix))

    def _rel(self, path: Path) -> str:
        try:
            return path.relative_to(self.repo_root).as_posix()
        except ValueError:
            return str(path)

    def _read_text(self, path: Path) -> str:
        try:
            st = path.stat()
            key = (path, st.st_mtime_ns, st.st_size)
            cached = self._text_cache.get(key)
            if cached is not None:
                return cached
            text = path.read_text(encoding="utf-8", errors="ignore")
            self._text_cache[key] = text
            return text
        except OSError:
            return path.read_text(encoding="utf-8", errors="ignore")

    def _heading_slugs_and_sections(self, md_path: Path) -> Tuple[Set[str], Set[str]]:
        """Returns (github_anchor_slugs, section_numbers) extracted from ATX headings in md_path."""
        resolved = md_path.resolve()
        cached = self._heading_cache.get(resolved)
        if cached is not None:
            return cached
        raw = self._read_text(resolved)
        if raw.startswith("\ufeff"):
            raw = raw[1:]
        raw = re.sub(r"^---\r?\n.*?\r?\n---\r?\n", "", raw, count=1, flags=re.DOTALL)
        slugs: Set[str] = set()
        slug_counts: Dict[str, int] = {}
        sections: Set[str] = set()
        parent_num: Optional[str] = None
        in_fence = False
        for line in raw.splitlines():
            if line.lstrip().startswith("```"):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            m = re.match(r"^(#{1,6})\s+(.+?)\s*#*\s*$", line)
            if not m:
                continue
            lvl = len(m.group(1))
            title = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", m.group(2))
            clean_for_slug = title.replace("`", "").replace("*", "").replace("_", "").replace("~", "")
            base_slug = re.sub(r"[^\w\s-]", "", clean_for_slug.lower(), flags=re.UNICODE)
            base_slug = re.sub(r"\s+", "-", base_slug.strip())
            if base_slug:
                count = slug_counts.get(base_slug, 0)
                slug_counts[base_slug] = count + 1
                slugs.add(base_slug if count == 0 else f"{base_slug}-{count}")

            clean_sec = clean_for_slug.strip()
            m_num = re.match(
                r"^(?:Section\s+|Mode\s+|Pass\s+|Stage\s+|Phase\s+|Step\s+)?(\d+(?:\.[A-Za-z0-9]+)*)\b",
                clean_sec,
                re.IGNORECASE,
            )
            if m_num:
                sec_id = m_num.group(1).upper()
                sections.add(sec_id)
                sections.add(sec_id.replace(".", ""))
                if lvl <= 2:
                    parent_num = sec_id.split(".", 1)[0]
            elif lvl >= 3 and parent_num:
                m_sub = re.match(r"^([A-Za-z0-9])\.", clean_sec)
                if m_sub:
                    sub = m_sub.group(1).upper()
                    sections.add(f"{parent_num}.{sub}")
                    sections.add(f"{parent_num}{sub}")
            elif lvl <= 2:
                parent_num = None
        res = (slugs, sections)
        self._heading_cache[resolved] = res
        return res

    def _is_installed_root(self) -> bool:
        return not (self.repo_root / "porter.py").is_file() and not (self.repo_root / "guard.py").is_file()

    def _is_hybrid_root(self) -> bool:
        from porter.manifest import is_installed_hybrid_root

        return is_installed_hybrid_root(self.repo_root)

    def _iter_plugin_skill_dirs(self) -> List[Tuple[str, Path, str]]:
        """Returns sorted `(skill_slug, skill_dir, pack_name)` tuples for installed harness plugin packs."""
        if not self._is_hybrid_root():
            return []
        from guard.plugins import HARNESS_PLUGIN_NAMES

        plugins_dir = self.repo_root / "plugins"
        if os.path.islink(plugins_dir) or not plugins_dir.is_dir():
            return []
        out: List[Tuple[str, Path, str]] = []
        for pack in sorted(HARNESS_PLUGIN_NAMES):
            pack_dir = plugins_dir / pack
            p_skills = pack_dir / "skills"
            if os.path.islink(pack_dir) or os.path.islink(p_skills) or not p_skills.is_dir():
                continue
            for item in sorted(p_skills.iterdir()):
                if item.is_dir() and not os.path.islink(item) and (item / "SKILL.md").is_file():
                    out.append((item.name, item, pack))
        return out

    def _skill_md_path(self, skill_slug: str) -> Optional[Path]:
        direct = self.repo_root / "skills" / skill_slug / "SKILL.md"
        if direct.is_file():
            return direct
        if self._is_hybrid_root():
            from guard.plugins import PLUGIN_SKILL_TO_PACK

            pack = PLUGIN_SKILL_TO_PACK.get(skill_slug)
            if pack:
                cand = self.repo_root / "plugins" / pack / "skills" / skill_slug / "SKILL.md"
                if cand.is_file():
                    return cand
        return None

    @staticmethod
    def _collect_basenames(root: Path) -> Set[str]:
        names: Set[str] = set()
        is_installed = not (root / "porter.py").is_file() and not (root / "guard.py").is_file()
        harness_packs: Set[str] = set()
        if is_installed:
            try:
                from guard.plugins import HARNESS_PLUGIN_NAMES

                harness_packs = set(HARNESS_PLUGIN_NAMES)
            except ImportError:
                pass
        root_res = root.resolve()
        plugins_res = (root / "plugins").resolve() if (root / "plugins").exists() else (root_res / "plugins")
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            cur = Path(dirpath)
            pruned = [d for d in dirnames if d not in SKIP_DIRS]
            if is_installed:
                if cur == root:
                    pruned = [
                        d for d in pruned
                        if d not in _INSTALLED_RUNTIME_ROOT_DIRS
                        and not (d == "plugins" and os.path.islink(cur / d))
                    ]
                elif cur == root / "plugins" or cur.resolve() == plugins_res:
                    pruned = [d for d in pruned if d in harness_packs and not os.path.islink(cur / d)]
            dirnames[:] = pruned
            names.update(dirnames)
            names.update(filenames)
        return names

    def _markdown_files(self) -> List[Path]:
        files: List[Path] = []
        is_installed = self._is_installed_root()
        harness_packs: Set[str] = set()
        if is_installed:
            try:
                from guard.plugins import HARNESS_PLUGIN_NAMES

                harness_packs = set(HARNESS_PLUGIN_NAMES)
            except ImportError:
                pass
        for dirpath, dirnames, filenames in os.walk(self.repo_root, followlinks=False):
            cur = Path(dirpath)
            pruned = sorted(d for d in dirnames if d not in SKIP_DIRS)
            if is_installed:
                if cur == self.repo_root:
                    pruned = [
                        d for d in pruned
                        if d not in _INSTALLED_RUNTIME_ROOT_DIRS
                        and not (d == "plugins" and os.path.islink(cur / d))
                    ]
                elif cur == self.repo_root / "plugins":
                    pruned = [d for d in pruned if d in harness_packs and not os.path.islink(cur / d)]
            dirnames[:] = pruned
            files.extend(Path(dirpath) / f for f in sorted(filenames) if f.endswith(".md"))
        return files

    def run_pass(self, number: int) -> List[AuditFinding]:
        {
            1: self.pass1_schema_validation,
            2: self.pass2_cross_references,
            3: self.pass3_directive_collision_and_mutex,
            4: self.pass4_porter_parity,
            5: self.pass5_cli_doc_sync,
            6: self.pass6_design_contract,
            7: self.pass7_trigger_specificity,
            8: self.pass8_token_budgets,
        }[number]()
        return self.findings

    def run_all_passes(self) -> List[AuditFinding]:
        self.findings = []
        for n in range(1, 9):
            self.run_pass(n)
        return self.findings

    # ------------------------------------------------------------------
    # Pass 1
    # ------------------------------------------------------------------
    def pass1_schema_validation(self) -> None:
        name = "Pass 1 (Schema Validation)"
        entries = []
        ref_md_files: List[Path] = []
        skills_dir = self.repo_root / "skills"
        if skills_dir.is_dir():
            for p in sorted(skills_dir.iterdir()):
                if not p.is_dir():
                    self._add(
                        "CRITICAL",
                        name,
                        f"skills/{p.name}",
                        f"Stray non-directory file '{p.name}' directly under skills/",
                        f"Move 'skills/{p.name}' into a skill directory or remove it.",
                    )
                    continue
                skill_file = p / "SKILL.md"
                if not skill_file.is_file():
                    self._add(
                        "CRITICAL",
                        name,
                        f"skills/{p.name}",
                        f"Missing SKILL.md in skill directory '{p.name}'",
                        f"Create skills/{p.name}/SKILL.md with valid YAML frontmatter.",
                    )
                    continue
                entries.append((skill_file, p.name))
                refs_dir = p / "references"
                if refs_dir.is_dir():
                    ref_md_files.extend(
                        sorted(
                            rf
                            for rf in refs_dir.rglob("*.md")
                            if rf.is_file() and not SKIP_DIRS.intersection(rf.relative_to(self.repo_root).parts)
                        )
                    )
        for p_slug, p_dir, _p_pack in self._iter_plugin_skill_dirs():
            p_skill_md = p_dir / "SKILL.md"
            entries.append((p_skill_md, p_slug))
            p_refs_dir = p_dir / "references"
            if p_refs_dir.is_dir():
                ref_md_files.extend(
                    sorted(
                        rf
                        for rf in p_refs_dir.rglob("*.md")
                        if rf.is_file() and not SKIP_DIRS.intersection(rf.relative_to(self.repo_root).parts)
                    )
                )
        agents_dir = self.repo_root / "agents"
        if agents_dir.is_dir():
            for p in sorted(agents_dir.iterdir()):
                if p.is_dir():
                    self._add(
                        "CRITICAL",
                        name,
                        f"agents/{p.name}",
                        f"Unexpected subdirectory '{p.name}' under agents/",
                        f"Flatten or remove 'agents/{p.name}' (agents/ only holds *.md profiles).",
                    )
                    continue
                if p.suffix.lower() != ".md":
                    self._add(
                        "CRITICAL",
                        name,
                        f"agents/{p.name}",
                        f"Stray non-Markdown file '{p.name}' under agents/",
                        f"Convert 'agents/{p.name}' to a valid .md agent profile or remove it.",
                    )
                    continue
                entries.append((p, p.stem))
        templates_dir = self.repo_root / "templates"
        if templates_dir.is_dir():
            for p in sorted(templates_dir.glob("*.SKILL.template.md")):
                if p.is_file():
                    expected_slug = p.name[: -len(".SKILL.template.md")]
                    entries.append((p, expected_slug))

        for path, expected in entries:
            data, err = _load_yaml_frontmatter(path.read_text(encoding="utf-8", errors="replace"))
            target = self._rel(path)
            if err:
                self._add("CRITICAL", name, target, f"Frontmatter error: {err} (the platform will not load this file)",
                          "Fix the YAML frontmatter (quote values containing ': ' or use a '>-' block).")
                continue
            if not data.get("name"):
                self._add("CRITICAL", name, target, "Frontmatter is missing required 'name' field", f"Add 'name: {expected}'.")
            elif str(data["name"]).strip() != expected:
                self._add("WARNING", name, target, f"name '{data['name']}' mismatches '{expected}'", f"Use name: {expected}")
            desc = data.get("description")
            if not isinstance(desc, str) or not desc.strip():
                self._add("WARNING", name, target, "Frontmatter has missing or empty 'description' field",
                          "Provide a descriptive summary of when to use it.")
            if "disable-model-invocation" in data and not isinstance(data.get("disable-model-invocation"), bool):
                self._add(
                    "CRITICAL",
                    name,
                    target,
                    f"Frontmatter 'disable-model-invocation' must be a YAML boolean (`true`/`false`), got {data.get('disable-model-invocation')!r}",
                    "Set `disable-model-invocation: true` or `false` (unquoted boolean).",
                )
            if path.parent.name == "agents":
                if "access" not in data:
                    self._add("WARNING", name, target, "Agent frontmatter is missing 'access' field",
                              f"Add 'access' ({', '.join(AGENT_ACCESS_LEVELS)}).")
                elif str(data["access"]).strip() not in AGENT_ACCESS_LEVELS:
                    self._add("WARNING", name, target, f"Unsupported 'access' value '{data['access']}' (Antigravity 2.0 custom subagents must be read-only)",
                              f"Use one of: {', '.join(AGENT_ACCESS_LEVELS)}.")
                if data.get("mainAgent") is not False:
                    self._add(
                        "WARNING",
                        name,
                        target,
                        "Agent frontmatter must set 'mainAgent: false' so read-only auditors do not appear as primary session agents",
                        "Add 'mainAgent: false' to the agent YAML frontmatter.",
                    )
                if data.get("subagent") is not True:
                    self._add(
                        "WARNING",
                        name,
                        target,
                        "Agent frontmatter must set 'subagent: true' for Antigravity subagent discovery",
                        "Add 'subagent: true' to the agent YAML frontmatter.",
                    )
                if data.get("inheritMcp") is not False:
                    self._add(
                        "WARNING",
                        name,
                        target,
                        "Agent frontmatter must set 'inheritMcp: false' so read-only auditors do not inherit mutating MCP tools",
                        "Add 'inheritMcp: false' to the agent YAML frontmatter.",
                    )
                if "tools" not in data:
                    self._add(
                        "WARNING",
                        name,
                        target,
                        "Agent frontmatter is missing required read-only 'tools' allowlist",
                        f"Add `tools: [read_file]` (allowed: {sorted(VERIFIED_READONLY_AGENT_TOOLS)}).",
                    )
                else:
                    raw_tools = data.get("tools")
                    tool_items = raw_tools if isinstance(raw_tools, list) else [raw_tools]
                    bad_tools = [
                        str(t) for t in tool_items
                        if not isinstance(t, str) or t.strip() not in VERIFIED_READONLY_AGENT_TOOLS
                    ]
                    if not tool_items or bad_tools:
                        self._add(
                            "CRITICAL",
                            name,
                            target,
                            f"Agent frontmatter 'tools' contains unmapped or disallowed tool(s): {bad_tools or raw_tools} "
                            f"(verified read-only Antigravity tools: {sorted(VERIFIED_READONLY_AGENT_TOOLS)})",
                            "Use only verified native read-only tool names (`read_file`, `search_web`) to avoid hangs or write exposure.",
                        )
            elif "access" in data and str(data["access"]).strip() not in AGENT_ACCESS_LEVELS:
                self._add("WARNING", name, target, f"Unsupported 'access' value '{data['access']}' (Antigravity 2.0 custom subagents must be read-only)",
                          f"Use one of: {', '.join(AGENT_ACCESS_LEVELS)}.")

            is_readonly_agent = (
                path.parent.name == "agents" and str(data.get("access", "")).strip() == "read-only"
            )
            full_text = path.read_text(encoding="utf-8", errors="replace")
            for lineno, line in enumerate(full_text.splitlines(), 1):
                for m_tool in _DEPRECATED_V1_TOOL_RE.finditer(line):
                    old_tool = m_tool.group(1)
                    if old_tool == "view_file" and is_readonly_agent:
                        continue
                    self._add(
                        "CRITICAL",
                        name,
                        f"{target}:{lineno}",
                        f"Deprecated Antigravity 1.x tool `{old_tool}` referenced in active instruction file",
                        f"Replace `{old_tool}` with `{DEPRECATED_V1_TOOLS[old_tool]}`.",
                    )

        for ref_md in ref_md_files:
            ref_target = self._rel(ref_md)
            ref_text = ref_md.read_text(encoding="utf-8", errors="replace")
            for lineno, line in enumerate(ref_text.splitlines(), 1):
                for m_tool in _DEPRECATED_V1_TOOL_RE.finditer(line):
                    old_tool = m_tool.group(1)
                    self._add(
                        "CRITICAL",
                        name,
                        f"{ref_target}:{lineno}",
                        f"Deprecated Antigravity 1.x tool `{old_tool}` referenced in skill reference file",
                        f"Replace `{old_tool}` with `{DEPRECATED_V1_TOOLS[old_tool]}`.",
                    )

        for rules_dir in (self.repo_root / ".agents" / "rules", self.repo_root / "rules"):
            if not rules_dir.is_dir():
                continue
            for rule_md in sorted(rules_dir.glob("*.md")):
                if not rule_md.is_file():
                    continue
                r_target = self._rel(rule_md)
                r_data, r_err = _load_yaml_frontmatter(rule_md.read_text(encoding="utf-8", errors="replace"))
                if r_err or not isinstance(r_data, dict):
                    self._add(
                        "CRITICAL",
                        name,
                        r_target,
                        f"Rule file frontmatter error: {r_err or 'not a mapping'} (Antigravity silently discards rules without valid frontmatter)",
                        "Add valid YAML frontmatter with a supported `trigger` (`always_on`, `model_decision`, `glob`, or `manual`).",
                    )
                    continue
                trig = str(r_data.get("trigger") or "").strip()
                if trig not in VALID_RULE_TRIGGERS:
                    self._add(
                        "CRITICAL",
                        name,
                        r_target,
                        f"Rule file declares unsupported trigger {trig!r} (Antigravity silently discards unrecognized triggers)",
                        f"Set `trigger` to one of: {', '.join(sorted(VALID_RULE_TRIGGERS))}.",
                    )
                elif trig == "model_decision" and not str(r_data.get("description") or "").strip():
                    self._add(
                        "WARNING",
                        name,
                        r_target,
                        "Rule file with `trigger: model_decision` is missing required `description`",
                        "Add a concise `description` string.",
                    )
                elif trig == "glob" and not str(r_data.get("globs") or r_data.get("glob") or "").strip():
                    self._add(
                        "WARNING",
                        name,
                        r_target,
                        "Rule file with `trigger: glob` is missing required `globs`",
                        "Add a comma-separated `globs` string.",
                    )

        self._check_test_hermetic_imports(name)

    def _check_test_hermetic_imports(self, pass_name: str) -> None:
        tests_dir = self.repo_root / "tests"
        if not tests_dir.is_dir():
            return
        sibling_helpers = {
            p.stem
            for p in tests_dir.rglob("*.py")
            if p.is_file() and p.stem not in ("__init__", "hermetic") and not p.stem.startswith("test_")
        }
        repo_pkgs = {"guard", "porter", "scripts", "install", "skills", "tests"} | sibling_helpers
        test_skip_dirs = {"__pycache__", ".git"}

        test_candidates: List[Path] = []
        for cand in sorted(tests_dir.rglob("*.py")):
            try:
                rel_parts = cand.relative_to(self.repo_root).parts
            except ValueError:
                continue
            if test_skip_dirs.intersection(rel_parts):
                continue
            if cand.name.startswith("test_") or cand.name.endswith("_test.py"):
                test_candidates.append(cand)

        for test_file in test_candidates:
            target = self._rel(test_file)
            if test_file.is_symlink() or not test_file.is_file():
                self._add(
                    "CRITICAL",
                    pass_name,
                    target,
                    f"Test module `{target}` is a symlink or non-regular file inside `tests/`",
                    f"Replace `{target}` with a regular Python test file importing `hermetic`.",
                )
                continue
            try:
                src = test_file.read_text(encoding="utf-8")
                tree = ast.parse(src, filename=str(test_file))
            except (OSError, SyntaxError, ValueError, RecursionError, MemoryError) as exc:
                self._add(
                    "CRITICAL",
                    pass_name,
                    target,
                    f"Test module `{target}` failed static AST parse for `hermetic` verification: {exc}",
                    f"Fix syntax/encoding in `{target}` and import `hermetic` at module top-level.",
                )
                continue

            def _is_top_hermetic_stmt(stmt: ast.stmt) -> bool:
                if isinstance(stmt, ast.Import):
                    return any(a.name in ("hermetic", "tests.hermetic") for a in stmt.names)
                if isinstance(stmt, ast.ImportFrom):
                    mod = stmt.module or ""
                    imported_names = {a.name for a in stmt.names}
                    return (
                        (stmt.level == 0 and mod in ("hermetic", "tests.hermetic"))
                        or (stmt.level == 0 and mod == "tests" and "hermetic" in imported_names)
                        or (
                            stmt.level >= 1
                            and (mod == "hermetic" or (not mod and "hermetic" in imported_names))
                        )
                    )
                return False

            hermetic_imported = False
            early_repo_imports: List[str] = []
            for stmt in tree.body:
                # Inspect nested imports/dynamic loads inside any statement executed before `hermetic`
                if not hermetic_imported and not isinstance(
                    stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
                ):
                    if _is_top_hermetic_stmt(stmt):
                        # Still check if the same `import guard, hermetic` line put a repo pkg first
                        if isinstance(stmt, ast.Import):
                            seen_h_in_stmt = False
                            for alias in stmt.names:
                                if alias.name in ("hermetic", "tests.hermetic"):
                                    seen_h_in_stmt = True
                                elif not seen_h_in_stmt and alias.name.split(".", 1)[0] in repo_pkgs:
                                    early_repo_imports.append(alias.name)
                        hermetic_imported = True
                        continue

                    for sub in ast.walk(stmt):
                        if isinstance(sub, ast.Import):
                            for alias in sub.names:
                                if alias.name not in ("hermetic", "tests.hermetic"):
                                    if alias.name.split(".", 1)[0] in repo_pkgs:
                                        early_repo_imports.append(alias.name)
                        elif isinstance(sub, ast.ImportFrom):
                            mod = sub.module or ""
                            imported_names = {a.name for a in sub.names}
                            is_h_sub = (
                                (sub.level == 0 and mod in ("hermetic", "tests.hermetic"))
                                or (sub.level == 0 and mod == "tests" and imported_names == {"hermetic"})
                                or (
                                    sub.level >= 1
                                    and (mod == "hermetic" or (not mod and imported_names == {"hermetic"}))
                                )
                            )
                            if not is_h_sub:
                                root_pkg = mod.split(".", 1)[0] if sub.level == 0 else "tests"
                                if root_pkg in repo_pkgs or sub.level >= 1:
                                    early_repo_imports.append(mod or ".")
                        elif isinstance(sub, ast.Call):
                            fn = sub.func
                            if isinstance(fn, ast.Name) and fn.id in ("__import__", "import_module", "exec_module"):
                                early_repo_imports.append(fn.id)
                            elif isinstance(fn, ast.Attribute) and fn.attr in ("import_module", "exec_module"):
                                early_repo_imports.append(fn.attr)

            if not hermetic_imported:
                self._add(
                    "CRITICAL",
                    pass_name,
                    target,
                    f"Test module `{target}` does not import `hermetic` at module top-level (standalone unittest runs may leak into real HOME/config/state directories)",
                    f"Add `import hermetic  # noqa: F401` near the top of `{target}` before importing `guard` or `porter`.",
                )
            elif early_repo_imports:
                self._add(
                    "CRITICAL",
                    pass_name,
                    target,
                    f"Test module `{target}` imports `{early_repo_imports[0]}` before `hermetic` at module top-level",
                    f"Move `import hermetic` above `{early_repo_imports[0]}` in `{target}` so environment isolation runs first.",
                )

    # ------------------------------------------------------------------
    # Pass 2
    # ------------------------------------------------------------------
    @staticmethod
    def _is_within(path: Path, root: Path) -> bool:
        try:
            path.resolve().relative_to(root.resolve())
            return True
        except ValueError:
            return False

    def pass2_cross_references(self) -> None:
        name = "Pass 2 (Cross-Reference Integrity)"
        is_hybrid = self._is_hybrid_root()
        plugin_skill_dirs = self._iter_plugin_skill_dirs()
        try:
            from guard.plugins import HARNESS_PLUGIN_NAMES, PLUGIN_OWNED_SKILL_SLUGS
        except ImportError:
            HARNESS_PLUGIN_NAMES = frozenset()
            PLUGIN_OWNED_SKILL_SLUGS = frozenset()
        agents_dir = self.repo_root / "agents"
        available_agents = {f.stem for f in agents_dir.glob("*.md")} if agents_dir.is_dir() else set()
        skills_dir = self.repo_root / "skills"
        available_skills = (
            {p.name for p in skills_dir.iterdir() if p.is_dir() and (p / "SKILL.md").is_file()}
            if skills_dir.is_dir()
            else set()
        )
        available_skills |= {slug for slug, _sdir, _pack in plugin_skill_dirs}

        def _extract_subagents(text_without_fences: str) -> Set[str]:
            explicit = set(re.findall(r"(?<!(?i:built-in)\s)`([a-z0-9-]+)`\s+(?:subagent|auditor|agent)", text_without_fences))
            suffixed = (
                set(re.findall(r"`([a-z0-9-]+-(?:auditor|verifier|hunter|resolver))`", text_without_fences))
                - available_skills
            )
            return (explicit | suffixed) - _BUILTIN_OR_IGNORED_SUBAGENTS

        constitution_md = self.repo_root / "GEMINI.md"
        if not constitution_md.is_file():
            alt_rule = self.repo_root / "rules" / "plumbwork-constitution.md"
            if alt_rule.is_file():
                constitution_md = alt_rule
        resolved_const_text: Optional[str] = None
        if constitution_md.is_file():
            const_rel = self._rel(constitution_md)
            if constitution_md.name == "plumbwork-constitution.md":
                from porter.manifest import _read_constitution_text

                resolved_const_text = _read_constitution_text(self.repo_root)
                if resolved_const_text is None:
                    self._add(
                        "CRITICAL",
                        name,
                        const_rel,
                        f"{const_rel} linked `@[...](...)` target is missing, symlinked, or outside allowed roots.",
                        "Re-run `python3 install.py` or fix the constitution rule target.",
                    )
                    content = ""
                else:
                    content = resolved_const_text
            else:
                content = constitution_md.read_text(encoding="utf-8", errors="ignore")
                resolved_const_text = content
            gemini_bytes = len(content.encode("utf-8"))
            if gemini_bytes > 24000:
                self._add(
                    "CRITICAL",
                    name,
                    const_rel,
                    f"{const_rel} is {gemini_bytes} UTF-8 bytes, exceeding Antigravity's 24,000-byte per-file rule cap.",
                    "Condense verbose guidance or offload procedures into skills/ while maintaining <= 20,000 bytes.",
                )
            elif gemini_bytes > 20000:
                self._add(
                    "WARNING",
                    name,
                    const_rel,
                    f"{const_rel} is {gemini_bytes} UTF-8 bytes, exceeding the 20,000-byte operational ceiling below Antigravity's 24,000-byte cap.",
                    "Trim redundant wording to preserve headroom under the 24,000-byte per-file rule cap.",
                )
            g_no_code = re.sub(r"```.*?```", "", content, flags=re.DOTALL)
            for agent in sorted(_extract_subagents(g_no_code)):
                if agent not in available_agents:
                    self._add("CRITICAL", name, const_rel,
                              f"{const_rel} mandates dispatch of `{agent}` subagent, but agents/{agent}.md is missing.",
                              f"Create agents/{agent}.md or update the reference.")
            for tmpl in re.findall(r"templates/([a-zA-Z0-9_.-]+)", content):
                if not (self.repo_root / "templates" / tmpl).exists():
                    self._add("CRITICAL", name, const_rel, f"{const_rel} references 'templates/{tmpl}', which does not exist.",
                              f"Create templates/{tmpl} or update the path.")

        if available_agents or agents_dir.is_dir():
            subagent_scan_files: List[Path] = []
            if skills_dir.is_dir():
                subagent_scan_files.extend(
                    sorted(
                        p
                        for p in skills_dir.rglob("*.md")
                        if not SKIP_DIRS.intersection(p.relative_to(self.repo_root).parts)
                    )
                )
            for _p_slug, p_sdir, _p_pack in plugin_skill_dirs:
                subagent_scan_files.extend(
                    sorted(
                        p
                        for p in p_sdir.rglob("*.md")
                        if not SKIP_DIRS.intersection(p.relative_to(self.repo_root).parts)
                    )
                )
            if agents_dir.is_dir():
                subagent_scan_files.extend(sorted(agents_dir.glob("*.md")))
            ws_rules_dir = self.repo_root / ".agents" / "rules"
            if ws_rules_dir.is_dir():
                subagent_scan_files.extend(sorted(ws_rules_dir.glob("*.md")))
            for doc_md in subagent_scan_files:
                s_text = re.sub(r"```.*?```", "", self._read_text(doc_md), flags=re.DOTALL)
                s_target = self._rel(doc_md)
                for agent in sorted(_extract_subagents(s_text)):
                    if doc_md.parent == agents_dir and agent == doc_md.stem:
                        continue
                    if agent not in available_agents:
                        self._add("WARNING", name, s_target,
                                  f"{s_target} references `{agent}` subagent, but agents/{agent}.md is missing.",
                                  f"Create agents/{agent}.md or update the reference.")

        top_dirs = {"skills", "agents", "scripts", "guard", "porter", "templates", "installers", "tests", "bin", "references", "assets"}
        config_mapped_heads = {"GEMINI.md", "DESIGN.md", "rules", "skills", "agents", "templates", "scripts", "guard", "porter"}
        if is_hybrid:
            top_dirs.add("plugins")
            config_mapped_heads.add("plugins")
        code_dirs = {"scripts", "guard", "porter", "tests"}
        is_split_layout = not (self.repo_root / "scripts").is_dir() and (
            (self.repo_root / "GEMINI.md").is_file() or (self.repo_root / "rules" / "plumbwork-constitution.md").is_file()
        )
        runtime_roots: List[Path] = []
        if is_split_layout:
            try:
                from guard.paths import data_dir
                rt = data_dir() / "runtime"
                if rt.is_dir():
                    runtime_roots.append(rt)
            except ImportError:
                pass
            for sys_lib in (
                self.repo_root.parent.parent / "lib" / "plumb-guard",
                Path("/usr/lib/plumb-guard"),
            ):
                if sys_lib.is_dir() and sys_lib not in runtime_roots and sys_lib != self.repo_root:
                    runtime_roots.append(sys_lib)
            if REPO_ROOT.is_dir() and REPO_ROOT not in runtime_roots and REPO_ROOT != self.repo_root:
                runtime_roots.append(REPO_ROOT)

        is_split_p2, managed_skills_p2, managed_agents_p2, _ = self._split_layout_managed_sets()
        hooks_py = self._resolve_hooks_py_for_audit(
            allow_split_fallback=bool(is_split_p2 and managed_agents_p2)
        )
        h_text = hooks_py.read_text(encoding="utf-8", errors="ignore") if hooks_py.is_file() else ""
        hooks_pkg_dir = hooks_py.parent / "hooks"
        if hooks_py.is_file() and "_SUBMODULE_EXPORTS" in h_text:
            declared_submods: Set[str] = set()
            try:
                h_tree = ast.parse(h_text, filename=str(hooks_py))
                for h_node in h_tree.body:
                    val_node = None
                    if isinstance(h_node, ast.Assign):
                        if any(isinstance(t, ast.Name) and t.id == "_SUBMODULE_EXPORTS" for t in h_node.targets):
                            val_node = h_node.value
                    elif (
                        isinstance(h_node, ast.AnnAssign)
                        and isinstance(h_node.target, ast.Name)
                        and h_node.target.id == "_SUBMODULE_EXPORTS"
                    ):
                        val_node = h_node.value
                    if isinstance(val_node, ast.Dict):
                        for k_node in val_node.keys:
                            if isinstance(k_node, ast.Constant) and isinstance(k_node.value, str):
                                declared_submods.add(f"{k_node.value}.py")
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                pass
            req_subs = list(
                dict.fromkeys(
                    ("__init__.py", "common.py", "pre_invocation.py", "pre_tool_use.py", "post_tool_use.py", "stop_gate.py")
                    + tuple(sorted(declared_submods))
                )
            )
            for req_sub in req_subs:
                if not (hooks_pkg_dir / req_sub).is_file():
                    self._add(
                        "CRITICAL",
                        name,
                        f"guard/hooks/{req_sub}",
                        f"guard/agy_hooks.py declares lazy submodule package, but guard/hooks/{req_sub} is missing.",
                        f"Restore guard/hooks/{req_sub} or synchronize _SUBMODULE_EXPORTS in guard/agy_hooks.py.",
                    )
        if available_agents or agents_dir.is_dir():
            hook_subagent_sources: List[Tuple[str, str]] = []
            if hooks_py.is_file():
                hook_subagent_sources.append(("guard/agy_hooks.py", h_text))
            if hooks_pkg_dir.is_dir():
                for sub_py in sorted(hooks_pkg_dir.glob("*.py")):
                    if sub_py.is_file():
                        hook_subagent_sources.append(
                            (f"guard/hooks/{sub_py.name}", sub_py.read_text(encoding="utf-8", errors="ignore"))
                        )
            for h_rel, src_text in hook_subagent_sources:
                for m in re.finditer(r"(?<!Built-in\s)Subagents?\s+((?:`[a-z0-9-]+`(?:\s*(?:&|,|and)\s*)?)+)", src_text):
                    for agent in re.findall(r"`([a-z0-9-]+)`", m.group(1)):
                        if agent in ("self",):
                            continue
                        if agent not in available_agents:
                            self._add("WARNING", name, h_rel,
                                      f"{h_rel} routes to repo Subagent `{agent}`, but agents/{agent}.md is missing (prefix with 'Built-in Subagent' if platform-provided).",
                                      f"Create agents/{agent}.md or label as 'Built-in Subagent `{agent}`'.")

        hooks_json = self.repo_root / "hooks.json"
        if hooks_json.is_file():
            try:
                hj_data = json.loads(hooks_json.read_text(encoding="utf-8"))
                if not isinstance(hj_data, dict):
                    self._add(
                        "CRITICAL",
                        name,
                        "hooks.json",
                        "hooks.json root must be a JSON object",
                        "Fix hooks.json top-level structure.",
                    )
                else:
                    uw_block = hj_data.get("upstream-watchdog")
                    if not isinstance(uw_block, dict) or not isinstance(uw_block.get("SessionStart"), list) or not uw_block.get("SessionStart"):
                        self._add(
                            "CRITICAL",
                            name,
                            "hooks.json",
                            "hooks.json is missing upstream-watchdog.SessionStart registration",
                            "Register SessionStart under upstream-watchdog in hooks.json.",
                        )
                    elif uw_block.get("PreInvocation"):
                        self._add(
                            "WARNING",
                            name,
                            "hooks.json",
                            "hooks.json still defines legacy upstream-watchdog.PreInvocation alongside SessionStart",
                            "Remove PreInvocation under upstream-watchdog so the watchdog runs once on SessionStart.",
                        )

                    gate_block = hj_data.get("harness-gate")
                    if not isinstance(gate_block, dict):
                        self._add(
                            "CRITICAL",
                            name,
                            "hooks.json",
                            "hooks.json is missing harness-gate block",
                            "Restore harness-gate block in hooks.json.",
                        )
                    else:
                        for ev_req in ("PreInvocation", "PreToolUse", "PostToolUse", "Stop"):
                            ev_val = gate_block.get(ev_req)
                            if not isinstance(ev_val, list) or not ev_val:
                                self._add(
                                    "CRITICAL",
                                    name,
                                    "hooks.json",
                                    f"hooks.json is missing harness-gate.{ev_req} registration",
                                    f"Restore {ev_req} under harness-gate in hooks.json.",
                                )

                    expected_tools: Optional[Tuple[str, ...]] = None
                    expected_post_tools: Optional[Tuple[str, ...]] = None
                    if hooks_py.is_file():
                        expected_tools = _extract_pre_tool_use_matcher_tools(h_text)
                        if expected_tools is None:
                            self._add(
                                "CRITICAL",
                                name,
                                "guard/agy_hooks.py",
                                "Could not extract PRE_TOOL_USE_MATCHER_TOOLS from guard/agy_hooks.py",
                                "Define PRE_TOOL_USE_MATCHER_TOOLS as a non-empty string tuple in guard/agy_hooks.py.",
                            )
                        expected_post_tools = _extract_matcher_tools(h_text, "POST_TOOL_USE_MATCHER_TOOLS")
                        if expected_post_tools is None and (
                            isinstance(gate_block, dict) and isinstance(gate_block.get("PostToolUse"), list)
                        ):
                            self._add(
                                "CRITICAL",
                                name,
                                "guard/agy_hooks.py",
                                "Could not extract POST_TOOL_USE_MATCHER_TOOLS from guard/agy_hooks.py",
                                "Define POST_TOOL_USE_MATCHER_TOOLS as a non-empty string tuple in guard/agy_hooks.py.",
                            )
                        elif expected_post_tools is not None:
                            readonly_forbidden = {
                                "*", ".*", "read_file", "view_file", "grep_search", "list_dir",
                                "find_by_name", "search_web", "read_url_content", "read_resource", "list_resources",
                            }
                            bad_post = [
                                t
                                for t in expected_post_tools
                                if t.strip().lower() in readonly_forbidden
                                or t.strip().lower().startswith("mcp_")
                                or bool(re.search(r"[.*+?\[\]()^$\\|]", t))
                            ]
                            if bad_post:
                                self._add(
                                    "CRITICAL",
                                    name,
                                    "guard/agy_hooks.py",
                                    f"POST_TOOL_USE_MATCHER_TOOLS must exclude read-only/wildcard tools (found: {', '.join(bad_post)})",
                                    "Keep PostToolUse narrowly scoped to literal write and shell execution tools only (ADR-0029 A1).",
                                )

                    for ev_key, const_name, exp_list in (
                        ("PreToolUse", "PRE_TOOL_USE_MATCHER_TOOLS", expected_tools),
                        ("PostToolUse", "POST_TOOL_USE_MATCHER_TOOLS", expected_post_tools),
                    ):
                        ev_list = gate_block.get(ev_key) if isinstance(gate_block, dict) else None
                        if isinstance(ev_list, list) and ev_list:
                            for m_idx, m_entry in enumerate(ev_list):
                                hj_matcher = m_entry.get("matcher") if isinstance(m_entry, dict) else None
                                if not isinstance(hj_matcher, str) or not hj_matcher.strip():
                                    self._add(
                                        "CRITICAL",
                                        name,
                                        "hooks.json",
                                        f"hooks.json is missing harness-gate.{ev_key}[{m_idx}].matcher",
                                        f"Restore {ev_key} matcher in hooks.json.",
                                    )
                                elif exp_list is not None:
                                    expected_matcher = "|".join(exp_list)
                                    if hj_matcher != expected_matcher:
                                        self._add(
                                            "CRITICAL",
                                            name,
                                            "hooks.json",
                                            f"hooks.json {ev_key}[{m_idx}] matcher differs from {const_name} in guard/agy_hooks.py (`{hj_matcher}` != `{expected_matcher}`)",
                                            f"Synchronize hooks.json {ev_key} matcher with {const_name} in guard/agy_hooks.py.",
                                        )

                    for grp_name, grp_events in (
                        ("upstream-watchdog", ("SessionStart",)),
                        ("harness-gate", ("PreInvocation", "PreToolUse", "PostToolUse", "Stop")),
                    ):
                        grp_obj = hj_data.get(grp_name)
                        if not isinstance(grp_obj, dict):
                            continue
                        for ev_name in grp_events:
                            ev_entries = grp_obj.get(ev_name)
                            if not isinstance(ev_entries, list):
                                continue
                            for e_idx, ev_item in enumerate(ev_entries):
                                if not isinstance(ev_item, dict):
                                    self._add(
                                        "CRITICAL",
                                        name,
                                        "hooks.json",
                                        f"hooks.json {grp_name}.{ev_name}[{e_idx}] must be an object",
                                        f"Provide a valid hook entry under {grp_name}.{ev_name}[{e_idx}].",
                                    )
                                    continue
                                if ev_name in ("PreToolUse", "PostToolUse") or "hooks" in ev_item:
                                    hooks_sub = ev_item.get("hooks")
                                    if not isinstance(hooks_sub, list) or not hooks_sub:
                                        self._add(
                                            "CRITICAL",
                                            name,
                                            "hooks.json",
                                            f"hooks.json {grp_name}.{ev_name}[{e_idx}] has missing or empty hooks list",
                                            f"Add at least one command hook entry under {grp_name}.{ev_name}[{e_idx}].",
                                        )
                                        continue
                                else:
                                    hooks_sub = [ev_item]
                                for h_idx, hook_item in enumerate(hooks_sub):
                                    cmd_str = hook_item.get("command") if isinstance(hook_item, dict) else None
                                    if not isinstance(cmd_str, str) or not cmd_str.strip():
                                        self._add(
                                            "CRITICAL",
                                            name,
                                            "hooks.json",
                                            f"hooks.json {grp_name}.{ev_name}[{e_idx}].hooks[{h_idx}] is missing a command string",
                                            f"Provide a valid command string under {grp_name}.{ev_name}[{e_idx}].hooks[{h_idx}].",
                                        )
                                        continue
                                    try:
                                        cmd_tokens = shlex.split(cmd_str, posix=(os.name != "nt"))
                                    except ValueError:
                                        cmd_tokens = cmd_str.split()
                                    if os.name == "nt":
                                        cmd_tokens = [
                                            t[1:-1] if len(t) >= 2 and t[0] == t[-1] and t[0] in ("'", '"') else t
                                            for t in cmd_tokens
                                        ]
                                    if grp_name == "harness-gate" and ev_name == "PostToolUse":
                                        hook_to = hook_item.get("timeout") if isinstance(hook_item, dict) else None
                                        if isinstance(hook_to, bool) or not isinstance(hook_to, int) or not (0 < hook_to <= 5):
                                            self._add(
                                                "CRITICAL",
                                                name,
                                                "hooks.json",
                                                f"hooks.json harness-gate.PostToolUse[{e_idx}].hooks[{h_idx}] timeout must be an integer in 1..5 (got {hook_to!r})",
                                                "Set PostToolUse hook timeout to 5 seconds per ADR-0029 A1.",
                                            )
                                        if not any(t.strip().lower().replace("_", "-") in ("post-tool-use", "posttooluse") for t in cmd_tokens):
                                            self._add(
                                                "CRITICAL",
                                                name,
                                                "hooks.json",
                                                f"hooks.json harness-gate.PostToolUse[{e_idx}].hooks[{h_idx}] command must invoke `post-tool-use` event",
                                                "Pass `post-tool-use` to guard/agy_hooks.py in hooks.json.",
                                            )
                                    for tok in cmd_tokens:
                                        if tok.startswith("-") or not tok.endswith((".py", ".sh", ".mjs")):
                                            continue
                                        script_p = Path(tok).expanduser()
                                        if not script_p.is_absolute():
                                            script_cands = [self.repo_root / script_p] + [rt / script_p for rt in runtime_roots]
                                            if not any(c.is_file() for c in script_cands):
                                                self._add(
                                                    "CRITICAL",
                                                    name,
                                                    "hooks.json",
                                                    f"hooks.json references missing hook script `{tok}` in {grp_name}.{ev_name}",
                                                    f"Restore `{tok}` or update the hook command in hooks.json.",
                                                )
                                        elif (
                                            not is_split_layout
                                            or self._is_within(script_p, self.repo_root)
                                            or any(self._is_within(script_p, rt) for rt in runtime_roots)
                                        ):
                                            if not script_p.is_file():
                                                self._add(
                                                    "CRITICAL",
                                                    name,
                                                    "hooks.json",
                                                    f"hooks.json references missing hook script `{tok}` in {grp_name}.{ev_name}",
                                                    f"Restore `{tok}` or update the hook command in hooks.json.",
                                                )
            except (OSError, ValueError) as exc:
                self._add(
                    "CRITICAL",
                    name,
                    "hooks.json",
                    f"hooks.json is not valid JSON: {exc}",
                    "Fix JSON syntax in hooks.json.",
                )

        if constitution_md.is_file() and resolved_const_text is not None:
            const_rel_b = self._rel(constitution_md)
            gemini_raw = resolved_const_text.encode("utf-8")
            if len(gemini_raw) > 6500:
                self._add(
                    "WARNING",
                    name,
                    const_rel_b,
                    f"{const_rel_b} exceeds ADR-0009 6,500-byte ceiling ({len(gemini_raw)} bytes)",
                    f"Trim {const_rel_b} back within the <= 6,500 UTF-8 byte budget.",
                )
        for r15_doc in (constitution_md, self.repo_root / ".agents" / "rules" / "harness-maintainer.md"):
            if not r15_doc.is_file():
                continue
            r15_rel = self._rel(r15_doc)
            if r15_doc == constitution_md and resolved_const_text is not None:
                r15_text = resolved_const_text
            else:
                try:
                    r15_text = r15_doc.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
            for gline in r15_text.splitlines():
                if re.match(r"^\s*(?:[*+-]\s+\*\*)?15\.\s+", gline):
                    r15_bytes = len(gline.encode("utf-8"))
                    if r15_bytes > 550:
                        self._add(
                            "WARNING",
                            name,
                            r15_rel,
                            f"{r15_rel} Rule 15 exceeds ADR-0009 550-byte ceiling ({r15_bytes} bytes)",
                            "Keep Rule 15 compact (<= 550 UTF-8 bytes) and move details to skills.",
                        )
                    break

        skills_root_p2 = self.repo_root / "skills"
        if skills_root_p2.is_dir() or plugin_skill_dirs:
            fm_total_bytes = 0
            skill_mds_p2: List[Path] = []
            if skills_root_p2.is_dir():
                for sk_md in sorted(skills_root_p2.glob("*/SKILL.md")):
                    if is_split_layout and managed_skills_p2 is not None and sk_md.parent.name not in managed_skills_p2:
                        continue
                    skill_mds_p2.append(sk_md)
            for _p_slug, p_sdir, _p_pack in plugin_skill_dirs:
                p_sk_md = p_sdir / "SKILL.md"
                if p_sk_md.is_file():
                    skill_mds_p2.append(p_sk_md)
            for sk_md in skill_mds_p2:
                sk_text = self._read_text(sk_md)
                try:
                    sk_bytes = sk_md.stat().st_size
                except OSError:
                    sk_bytes = len(sk_text.encode("utf-8"))
                if sk_bytes > 40960:
                    self._add(
                        "WARNING",
                        name,
                        self._rel(sk_md),
                        f"Skill file {self._rel(sk_md)} exceeds 40 KB progressive-disclosure ceiling ({sk_bytes} bytes > 40,960 bytes)",
                        "Extract detailed reference sections into skills/<name>/references/ so SKILL.md stays readable in one bounded read.",
                    )
                m_fm = re.match(r"\A---\r?\n.*?\r?\n---", sk_text, re.DOTALL)
                if m_fm:
                    fm_total_bytes += len(m_fm.group(0).encode("utf-8"))
            if fm_total_bytes > 10800:
                self._add(
                    "WARNING",
                    name,
                    "skills/",
                    f"Aggregate skills/*/SKILL.md frontmatter exceeds ADR-0009 10,800-byte ceiling ({fm_total_bytes} bytes)",
                    "Consolidate specialist supplements under references/ or tighten frontmatter descriptions.",
                )

        basenames = self._collect_basenames(self.repo_root)
        for rt in runtime_roots:
            basenames |= self._collect_basenames(rt)

        def _is_dead_hybrid_skill_rel(rel_p: str) -> bool:
            if not is_hybrid or not rel_p.startswith("skills/"):
                return False
            s_parts = rel_p.split("/")
            return len(s_parts) >= 2 and s_parts[1] in PLUGIN_OWNED_SKILL_SLUGS

        def _is_unmanaged_plugin_rel(rel_p: str) -> bool:
            if not rel_p.startswith("plugins/"):
                return False
            p_parts = rel_p.split("/")
            return len(p_parts) >= 2 and p_parts[1] not in HARNESS_PLUGIN_NAMES

        dead_hybrid_skill_re = (
            re.compile(
                r"(?:~/|\$HOME/)\.gemini/config/skills/("
                + "|".join(re.escape(s) for s in sorted(PLUGIN_OWNED_SKILL_SLUGS))
                + r")(?:/[A-Za-z0-9_./-]*|\b)"
            )
            if (is_hybrid and PLUGIN_OWNED_SKILL_SLUGS)
            else None
        )

        def _config_path_candidates(rel_cfg: str) -> List[Path]:
            if _is_dead_hybrid_skill_rel(rel_cfg):
                return [self.repo_root / rel_cfg]
            cands = [self.repo_root / rel_cfg] + [rt / rel_cfg for rt in runtime_roots]
            if rel_cfg == "rules/plumbwork-constitution.md":
                cands.append(self.repo_root / "GEMINI.md")
            elif rel_cfg == "GEMINI.md":
                cands.append(self.repo_root / "rules" / "plumbwork-constitution.md")
            return cands

        for md in self._markdown_files():
            text = self._read_text(md)
            target = self._rel(md)
            is_historical = md.name in _HISTORICAL_LEDGER_NAMES or target.startswith("docs/adr/")
            if not is_historical:
                for lineno, line in enumerate(text.splitlines(), 1):
                    m_stale = _STALE_XDG_GUARD_RE.search(line)
                    if m_stale:
                        self._add(
                            "WARNING",
                            name,
                            f"{target}:{lineno}",
                            f"Stale pre-v3.0 XDG path `{m_stale.group(0)}` referenced (v3.0 uses `plumbwork`)",
                            "Update XDG path to `plumbwork`.",
                        )
                    if dead_hybrid_skill_re is not None and not target.startswith("plugins/"):
                        for m_dead in dead_hybrid_skill_re.finditer(line):
                            self._add(
                                "CRITICAL",
                                name,
                                f"{target}:{lineno}",
                                f"Dead flat plugin-owned skill path `{m_dead.group(0).rstrip('.,:;)`')}` in installed hybrid core file",
                                "Rewrite via rewrite_core_for_hybrid() to `~/.gemini/config/plugins/<pack>/skills/<slug>/...` or re-run `install.py --plugins`.",
                            )
                    for m_rt in re.finditer(r"~/\.local/share/plumbwork/runtime/([A-Za-z0-9_./-]+)", line):
                        rel_rt = m_rt.group(1).rstrip(".,:;)`'\"")
                        if rel_rt and "." in rel_rt.rsplit("/", 1)[-1]:
                            rt_candidates = [self.repo_root / rel_rt] + [rt / rel_rt for rt in runtime_roots]
                            if not any(c.exists() for c in rt_candidates):
                                self._add(
                                    "WARNING",
                                    name,
                                    f"{target}:{lineno}",
                                    f"Referenced runtime path `~/.local/share/plumbwork/runtime/{rel_rt}` does not exist",
                                    f"Update the runtime path or restore `{rel_rt}`.",
                                )
                    for m_cfg in re.finditer(r"~/\.gemini/config/([A-Za-z0-9_./-]+)", line):
                        rel_cfg_line = m_cfg.group(1).rstrip(".,:;)`'\"")
                        cfg_head_line = rel_cfg_line.split("/", 1)[0]
                        if _is_dead_hybrid_skill_rel(rel_cfg_line) and not target.startswith("plugins/"):
                            continue
                        if _is_unmanaged_plugin_rel(rel_cfg_line):
                            continue
                        if rel_cfg_line and cfg_head_line in config_mapped_heads and "." in rel_cfg_line.rsplit("/", 1)[-1]:
                            if not any(c.exists() for c in _config_path_candidates(rel_cfg_line)):
                                self._add(
                                    "WARNING",
                                    name,
                                    f"{target}:{lineno}",
                                    f"Referenced config path `~/.gemini/config/{rel_cfg_line}` does not exist in repository",
                                    f"Update the config path or restore `{rel_cfg_line}`.",
                                )
            text_no_code = re.sub(r"```.*?```", "", text, flags=re.DOTALL)
            for link in re.findall(r'\]\(([^)\s]+)(?:\s+"[^"]*"|\s+\'[^\']*\')?\)', text_no_code):
                if re.match(r"^(https?:|mailto:|<|conversation:)", link) or "{" in link:
                    continue
                if link.startswith("#"):
                    frag = link[1:]
                    if not is_historical and frag and not _LINE_ANCHOR_RE.fullmatch(frag):
                        own_slugs, _ = self._heading_slugs_and_sections(md)
                        if frag.lower() not in own_slugs:
                            self._add(
                                "CRITICAL",
                                name,
                                target,
                                f"Broken Markdown heading anchor '{link}' in {target}",
                                "Update the #anchor fragment to match an actual ATX heading.",
                            )
                    continue
                if link.startswith("file://"):
                    path_and_frag = link[len("file://"):].split("#", 1)
                    parsed_path = path_and_frag[0]
                    frag = path_and_frag[1] if len(path_and_frag) > 1 else ""
                    if any(p in parsed_path for p in ("/path/to/", "/absolute/path", "<", ">")):
                        continue
                    resolved_file = Path(parsed_path) if parsed_path else None
                    if resolved_file and not resolved_file.exists():
                        self._add("WARNING", name, target, f"Broken file:// link '{link}'", "Fix the link target or use a relative link.")
                    elif (
                        not is_historical
                        and resolved_file
                        and resolved_file.is_file()
                        and resolved_file.suffix.lower() == ".md"
                        and frag
                        and not _LINE_ANCHOR_RE.fullmatch(frag)
                    ):
                        t_slugs, _ = self._heading_slugs_and_sections(resolved_file)
                        if frag.lower() not in t_slugs:
                            self._add(
                                "CRITICAL",
                                name,
                                target,
                                f"Broken Markdown heading anchor '#{frag}' in link '{link}'",
                                "Update the #anchor fragment to match an actual heading in the target file.",
                            )
                    continue
                rel_parts = link.split("#", 1)
                path_part = rel_parts[0]
                frag = rel_parts[1] if len(rel_parts) > 1 else ""
                resolved_rel = (md.parent / path_part) if path_part else md
                if path_part and not resolved_rel.exists():
                    self._add("WARNING", name, target, f"Broken relative link '{link}'", "Fix the link target or remove the link.")
                elif (
                    not is_historical
                    and resolved_rel.is_file()
                    and resolved_rel.suffix.lower() == ".md"
                    and frag
                    and not _LINE_ANCHOR_RE.fullmatch(frag)
                ):
                    t_slugs, _ = self._heading_slugs_and_sections(resolved_rel)
                    if frag.lower() not in t_slugs:
                        self._add(
                            "CRITICAL",
                            name,
                            target,
                            f"Broken Markdown heading anchor '#{frag}' in link '{link}'",
                            f"Update '#{frag}' to match an actual heading in {self._rel(resolved_rel)}.",
                        )

            if not is_historical and "§" in text_no_code:
                sec_atom = r"§\d+(?:\.[A-Za-z0-9]+)?(?:`?\s*\([^§)\n]{1,60}\))?"
                sec_chain_pat = rf"{sec_atom}(?:\s*(?:,|&|and|/|[–-])\s*`?{sec_atom})*"
                doc_sec_re = re.compile(
                    rf"(?:`(?:~/\.gemini/config/)?([A-Za-z0-9_./-]+\.md)`|(?<![/\w.-])(?:~/\.gemini/config/)?([A-Za-z0-9_./-]+\.md)|\[[^\]]+\]\((?:\./)?([A-Za-z0-9_./-]+\.md)(?:#[^)\s]*)?(?:\s+\"[^\"]*\"|\s+'[^']*')?\)|`([a-z][a-z0-9-]*)`)(?:\]\([^)]+\))?\s*(?:\(\s*)?`?({sec_chain_pat})"
                )
                in_fence_sec = False
                for lineno_s, line_s in enumerate(text.splitlines(), 1):
                    if line_s.lstrip().startswith("```"):
                        in_fence_sec = not in_fence_sec
                        continue
                    if in_fence_sec or "§" not in line_s:
                        continue
                    covered_spans: List[Tuple[int, int]] = []
                    for m_ds in doc_sec_re.finditer(line_s):
                        covered_spans.append(m_ds.span())
                        ref_md = m_ds.group(1) or m_ds.group(2) or m_ds.group(3)
                        ref_skill = m_ds.group(4)
                        sec_chain = m_ds.group(5)
                        cand_docs: List[Path] = []
                        ref_label = ref_md or ref_skill or ""
                        if ref_md:
                            cand_docs = [self.repo_root / ref_md, md.parent / ref_md]
                            if not _is_dead_hybrid_skill_rel(ref_md):
                                cand_docs.extend(rt / ref_md for rt in runtime_roots)
                        elif ref_skill and ref_skill in available_skills:
                            sk_doc = self._skill_md_path(ref_skill)
                            cand_docs = [sk_doc] if sk_doc is not None else [self.repo_root / "skills" / ref_skill / "SKILL.md"]
                        else:
                            continue
                        target_doc = next((c for c in cand_docs if c.is_file()), None)
                        if target_doc is None:
                            continue
                        _, doc_sections = self._heading_slugs_and_sections(target_doc)
                        for sec_tok in re.findall(r"§(\d+(?:\.[A-Za-z0-9]+)?)\b", sec_chain):
                            norm_sec = sec_tok.upper()
                            if norm_sec not in doc_sections and norm_sec.replace(".", "") not in doc_sections:
                                self._add(
                                    "CRITICAL",
                                    name,
                                    f"{target}:{lineno_s}",
                                    f"Broken section reference `{ref_label} §{sec_tok}` (section `{sec_tok}` not found in `{self._rel(target_doc)}`)",
                                    f"Update `§{sec_tok}` to match an actual numbered heading in `{self._rel(target_doc)}`.",
                                )
                    for m_own in re.finditer(r"§(\d+(?:\.[A-Za-z0-9]+)?)\b", line_s):
                        pos = m_own.start()
                        if any(s <= pos < e for s, e in covered_spans):
                            continue
                        prefix_tail = line_s[:pos][-40:]
                        if re.search(r"(?:\.md`?(?:\]\([^)]+\))?\s*\(?\s*|Rule\s+\d+\s*\(?\s*)$", prefix_tail):
                            continue
                        _, own_sections = self._heading_slugs_and_sections(md)
                        if own_sections:
                            norm_own = m_own.group(1).upper()
                            if norm_own not in own_sections and norm_own.replace(".", "") not in own_sections:
                                self._add(
                                    "CRITICAL",
                                    name,
                                    f"{target}:{lineno_s}",
                                    f"Broken internal section reference `§{m_own.group(1)}` in `{target}`",
                                    f"Update `§{m_own.group(1)}` to match an actual numbered heading in `{target}`.",
                                )
            if is_historical:
                continue
            for token in set(re.findall(r"`([^`\s]+)`", text_no_code)):
                clean = token.rstrip(".,:;)")
                if clean.startswith("~/.gemini/config/") and not any(c in clean for c in "<>*{}$"):
                    rel_cfg = clean[len("~/.gemini/config/"):].rstrip("/")
                    cfg_head = rel_cfg.split("/", 1)[0]
                    if _is_dead_hybrid_skill_rel(rel_cfg) and not target.startswith("plugins/"):
                        continue
                    if _is_unmanaged_plugin_rel(rel_cfg):
                        continue
                    if rel_cfg and cfg_head in config_mapped_heads and "." in rel_cfg.rsplit("/", 1)[-1]:
                        if not any(c.exists() for c in _config_path_candidates(rel_cfg)):
                            self._add("WARNING", name, target,
                                      f"Referenced config path `{clean}` does not exist in repository (`{rel_cfg}`)",
                                      "Update the config path or restore the file in the repository.")
                    continue
                if any(c in clean for c in "<>*{}$~") or clean.startswith(("/", "http")):
                    continue
                head = clean.split("/", 1)[0]
                if "/" in clean and head in top_dirs and "." in clean.rsplit("/", 1)[-1]:
                    if head == "plugins" and _is_unmanaged_plugin_rel(clean):
                        continue
                    parts = md.relative_to(self.repo_root).parts
                    if len(parts) > 4 and parts[0] == "plugins" and parts[2] == "skills":
                        skill_root = self.repo_root / parts[0] / parts[1] / parts[2] / parts[3]
                    elif len(parts) > 2 and parts[0] == "skills":
                        skill_root = self.repo_root / parts[0] / parts[1]
                    else:
                        skill_root = md.parent
                    candidates = [self.repo_root / clean, md.parent / clean, skill_root / clean]
                    if is_split_layout and head in code_dirs:
                        candidates.extend(rt / clean for rt in runtime_roots)
                        if head == "tests" and not any((r / "tests").is_dir() for r in [self.repo_root] + runtime_roots):
                            continue
                    if not any(c.exists() for c in candidates):
                        self._add("WARNING", name, target, f"Referenced repository path `{clean}` does not exist",
                                  "Update the path or restore the file.")
                elif re.fullmatch(r"[\w.-]+\.md", clean) and clean not in KNOWN_EXTERNAL_MD and clean not in basenames:
                    self._add("WARNING", name, target, f"Referenced file `{clean}` does not exist anywhere in the repository",
                              "Reference the real file path (e.g. skills/<name>/SKILL.md).")

        self._check_installed_layout_skill_paths(name, is_split_layout=is_split_p2, managed_skills=managed_skills_p2)
        self._check_slash_commands(name)

    _INSTALLED_BARE_SKILL_PATH_RE = re.compile(
        r"(?<![A-Za-z0-9_./~-])("
        r"templates/[A-Za-z0-9_.-]+\.md|"
        r"skills/[a-z0-9][a-z0-9_-]*/[A-Za-z0-9_./-]+|"
        r"agents/[a-z0-9][a-z0-9_-]*\.md|"
        r"porter/[A-Za-z0-9_./-]+\.py|"
        r"guard/(?:agy_hooks\.py|hooks/[A-Za-z0-9_.-]+\.py|[a-z_]+\.py)|"
        r"scripts/(?:meta_audit|code_map|verify_invariants|benchmark_eval|check_ui_slop|check_ui_matrix|check_game_hygiene|game_capture|check_synthetic_markers|contrast-check|contrast-mcp|media_qc|upstream_watcher)\.(?:py|sh)"
        r")"
    )

    def _check_installed_layout_skill_paths(
        self,
        name: str,
        *,
        is_split_layout: bool = False,
        managed_skills: Optional[Set[str]] = None,
    ) -> None:
        """Verifies globally installed skills, agents, and constitution avoid bare repo-relative harness paths."""
        scan_files: List[Path] = []
        skills_dir = self.repo_root / "skills"
        if skills_dir.is_dir():
            for md in sorted(skills_dir.rglob("*.md")):
                if not md.is_file() or SKIP_DIRS.intersection(md.relative_to(self.repo_root).parts):
                    continue
                rel_parts = md.relative_to(skills_dir).parts
                if is_split_layout and managed_skills is not None and rel_parts and rel_parts[0] not in managed_skills:
                    continue
                scan_files.append(md)
        for _slug, p_skill_dir, _pack_name in self._iter_plugin_skill_dirs():
            for md in sorted(p_skill_dir.rglob("*.md")):
                if md.is_file() and not os.path.islink(md) and not SKIP_DIRS.intersection(md.relative_to(self.repo_root).parts):
                    scan_files.append(md)
        agents_dir = self.repo_root / "agents"
        if agents_dir.is_dir():
            for md in sorted(agents_dir.glob("*.md")):
                if md.is_file():
                    scan_files.append(md)
        for const_rel in ("GEMINI.md", "rules/plumbwork-constitution.md"):
            cp = self.repo_root / const_rel
            if cp.is_file():
                scan_files.append(cp)

        for md in scan_files:
            raw = self._read_text(md)
            lines = raw.splitlines()
            in_fm = False
            in_fence = False
            target = self._rel(md)
            for lineno, line in enumerate(lines, 1):
                stripped = line.lstrip()
                if lineno == 1 and stripped.startswith("---"):
                    in_fm = True
                    continue
                if in_fm:
                    if stripped.startswith("---"):
                        in_fm = False
                    continue
                if stripped.startswith(("```", "~~~")):
                    in_fence = not in_fence
                    continue
                if in_fence:
                    continue
                for m in self._INSTALLED_BARE_SKILL_PATH_RE.finditer(line):
                    bare_path = m.group(1)
                    self._add(
                        "WARNING",
                        name,
                        f"{target}:{lineno}",
                        f"Repo-relative harness path `{bare_path}` inside installed governance file will not resolve in external workspaces",
                        "Prefix with `~/.gemini/config/` (skills/agents/templates), `~/.local/share/plumbwork/runtime/` (guard/porter/scripts), a `plumb-guard` CLI command, or a relative `./` link.",
                    )

    _SECTION_DECLARES = re.compile(r"(?i)invocation|trigger|slash|command")
    _LINE_DECLARES = re.compile(r"(?i)slash commands?|triggers?:|invoke with")

    @staticmethod
    def _code_spans(line: str) -> List[str]:
        """Inline code spans, paired left to right (so text between two spans is never taken as code)."""
        return re.findall(r"`([^`\n]*)`", line)

    @staticmethod
    def _frontmatter_slash_commands(text: str) -> Set[str]:
        if not text.startswith("---"):
            return set()
        parts = text.split("---", 2)
        return set(re.findall(r"(?<![\w/.])(/[a-z][a-z0-9-]*)", parts[1])) if len(parts) >= 3 else set()

    def _declared_slash_commands(self) -> Set[str]:
        """Commands a skill declares in its YAML frontmatter description."""
        declared: Set[str] = set()
        for skill_md in sorted((self.repo_root / "skills").glob("*/SKILL.md")):
            text = self._read_text(skill_md)
            declared |= self._frontmatter_slash_commands(text)
        for _p_slug, p_sdir, _p_pack in self._iter_plugin_skill_dirs():
            p_md = p_sdir / "SKILL.md"
            if p_md.is_file():
                declared |= self._frontmatter_slash_commands(self._read_text(p_md))
        return declared

    def _check_slash_commands(self, name: str) -> None:
        """Instructions must not point the agent or the user at slash commands no skill provides in frontmatter."""
        declared = self._declared_slash_commands()
        plugin_skill_dirs = self._iter_plugin_skill_dirs()
        try:
            from guard.plugins import HARNESS_PLUGIN_NAMES
        except ImportError:
            HARNESS_PLUGIN_NAMES = frozenset()
        sources = (
            [self.repo_root / "GEMINI.md", self.repo_root / "rules" / "plumbwork-constitution.md"]
            + sorted((self.repo_root / ".agents" / "rules").glob("*.md"))
            + sorted((self.repo_root / "agents").glob("*.md"))
            + sorted((self.repo_root / "templates").glob("*.md"))
            + sorted((self.repo_root / "skills").rglob("*.md"))
            + sorted(p for _slug, sdir, _pack in plugin_skill_dirs for p in sdir.rglob("*.md"))
        )
        for md in sources:
            if not md.is_file() or SKIP_DIRS.intersection(md.relative_to(self.repo_root).parts):
                continue
            text = self._read_text(md)
            rel_parts_sc = md.relative_to(self.repo_root).parts
            is_skill_root = md.name == "SKILL.md" and (
                (len(rel_parts_sc) == 3 and rel_parts_sc[0] == "skills")
                or (
                    len(rel_parts_sc) == 5
                    and rel_parts_sc[0] == "plugins"
                    and rel_parts_sc[1] in HARNESS_PLUGIN_NAMES
                    and rel_parts_sc[2] == "skills"
                )
            )
            own_fm_cmds = self._frontmatter_slash_commands(text) if is_skill_root else set()
            in_fence = False
            in_section = False
            for number, line in enumerate(text.splitlines(), 1):
                if line.lstrip().startswith("```"):
                    in_fence = not in_fence
                    continue
                if in_fence:
                    continue
                if line.startswith("#"):
                    in_section = bool(self._SECTION_DECLARES.search(line))
                declares_line = is_skill_root and (in_section or bool(self._LINE_DECLARES.search(line)))
                for span in self._code_spans(line):
                    m = re.match(r"(/[a-z][a-z0-9-]*)(?![/\w.])", span)
                    if not m:
                        continue
                    cmd = m.group(1)
                    if cmd not in declared:
                        self._add("WARNING", name, f"{self._rel(md)}:{number}",
                                  f"Slash command `{cmd}` is not provided by any skill's YAML frontmatter description",
                                  "Add the command to the skill's YAML frontmatter description or point to an existing skill.")
                    elif declares_line and cmd not in own_fm_cmds:
                        self._add("WARNING", name, f"{self._rel(md)}:{number}",
                                  f"Slash command `{cmd}` is declared in skill body but absent from YAML frontmatter description",
                                  "Add the command to this skill's YAML frontmatter description.")

    # ------------------------------------------------------------------
    # Pass 3
    # ------------------------------------------------------------------
    _CONSOLIDATED_MODE_SKILL_PATHS = {
        "marathon": "skills/harness/references/marathon.md",
    }
    _OPT_IN_MODE_TEMPLATE_PATHS = {
        "chisle": "templates/chisle.SKILL.template.md",
        "procoder": "templates/procoder.SKILL.template.md",
    }

    def pass3_directive_collision_and_mutex(self) -> None:
        name = "Pass 3 (Directive Collision & Mutex)"
        skills_dir = self.repo_root / "skills"
        mode_targets: List[Tuple[str, Path, str]] = []
        for skill in MODE_SKILLS:
            resolved_skill = self._skill_md_path(skill)
            if resolved_skill is not None:
                f = resolved_skill
                rel_f = self._rel(f)
            else:
                f = skills_dir / skill / "SKILL.md"
                rel_f = f"skills/{skill}/SKILL.md"
            if not f.is_file() and skill in self._CONSOLIDATED_MODE_SKILL_PATHS:
                rel_f = self._CONSOLIDATED_MODE_SKILL_PATHS[skill]
                f = self.repo_root / rel_f
            if not f.is_file():
                if (
                    skill in self._CONSOLIDATED_MODE_SKILL_PATHS
                    and (skills_dir / "harness" / "SKILL.md").is_file()
                ):
                    self._add(
                        "WARNING",
                        name,
                        rel_f,
                        f"Consolidated mode reference '{rel_f}' is missing while 'skills/harness/SKILL.md' is present.",
                        f"Restore '{rel_f}' or update _CONSOLIDATED_MODE_SKILL_PATHS in scripts/meta_audit.py.",
                    )
                continue
            mode_targets.append((skill, f, rel_f))
        for tmpl_slug, tmpl_rel in self._OPT_IN_MODE_TEMPLATE_PATHS.items():
            tmpl_f = self.repo_root / tmpl_rel
            if tmpl_f.is_file():
                mode_targets.append((tmpl_slug, tmpl_f, tmpl_rel))
        for skill, f, rel_f in mode_targets:
            content = self._read_text(f)
            section = re.search(r"(?ims)^#+\s*mutual exclusion[^\n]*\n(.*?)(?=^#+\s|\Z)", content)
            body = section.group(1) if section else ""
            missing = []
            if not section:
                missing.append("a '## Mutual Exclusion' section")
            else:
                if "harness" not in body:
                    missing.append("the partner skill 'harness'")
                if not re.search(r"(?i)\b(activat|trigger|exclusively|only when)", body):
                    missing.append("an activation condition")
                deact_re = rf"(?i)(?:\*\*deactivation[^*]*\*\*|\bdeactivation\s*:|\boff\s+only\s+when\b|\bends\s+when\b|(?<!do\snot\s)\bstop\s+{re.escape(skill)}\b)"
                if not re.search(deact_re, body):
                    missing.append("a deactivation condition")
            if missing:
                self._add("WARNING", name, rel_f,
                          f"Skill '{skill}' lacks an explicit mutual exclusion barrier with 'harness' (missing {', '.join(missing)}).",
                          "Add a '## Mutual Exclusion' section naming the trigger, the deactivation and 'harness'.")

        thresholds = {}
        from porter.manifest import _read_constitution_text

        for rel in ("GEMINI.md", "rules/plumbwork-constitution.md", "skills/harness/SKILL.md"):
            p = self.repo_root / rel
            if p.is_file():
                doc_txt = (
                    (_read_constitution_text(self.repo_root) or "")
                    if rel == "rules/plumbwork-constitution.md"
                    else self._read_text(p)
                )
                m = re.search(r"(?is)tier\s*3[^\n]*?\n?.{0,300}?(?:>\s*(\d+)\s*files|\b(\d+)\+\s*files)", doc_txt)
                if m:
                    thresholds[rel] = int(m.group(1) or m.group(2)) + (0 if m.group(1) else -1)
        for md in self._markdown_files():
            rel = self._rel(md)
            if rel in thresholds:
                continue
            for m in re.finditer(r"(?i)\btier\s*3\b[^\n]{0,120}?(?:>\s*(\d+)\s*files|\b(\d+)\+\s*files)", self._read_text(md)):
                thresholds[rel] = int(m.group(1) or m.group(2)) + (0 if m.group(1) else -1)
        if len(set(thresholds.values())) > 1:
            self._add("WARNING", name, ", ".join(thresholds),
                      f"Tier 3 file thresholds disagree: {thresholds} (as 'more than N files')",
                      "Use one threshold everywhere (GEMINI.md is the source of truth).")

    # ------------------------------------------------------------------
    # Pass 4
    # ------------------------------------------------------------------
    def pass4_porter_parity(self) -> None:
        name = "Pass 4 (Porter Parity)"
        try:
            from porter.emitters import EMITTERS
            from porter.manifest import ManifestEngine
            from porter.sanitizer import find_directives
        except Exception as e:
            self._add("CRITICAL", name, "porter", f"Porter could not be imported: {e}", "Resolve the import error.")
            return

        engine = ManifestEngine(harness_root=self.repo_root)
        is_hybrid = self._is_hybrid_root()
        committed = self.repo_root / ".harness" / "manifest.json"
        if is_hybrid:
            from guard.plugins import PLUGIN_CATALOG, validate_plugin_dir

            for pack_name in sorted(PLUGIN_CATALOG):
                pack_dir = self.repo_root / "plugins" / pack_name
                val = validate_plugin_dir(pack_dir, expected_pack=pack_name)
                if not val.ok:
                    for err_msg in list(val.errors) + list(val.warnings):
                        self._add(
                            "CRITICAL",
                            name,
                            f"plugins/{pack_name}",
                            f"Hybrid plugin pack '{pack_name}' failed validation: {err_msg}",
                            "Re-run 'python3 install.py --plugins' or 'plumb-guard init --plugins' to rebuild the pack.",
                        )
            if not committed.is_file():
                self._add(
                    "CRITICAL",
                    name,
                    ".harness/manifest.json",
                    "Installed hybrid profile is missing canonical .harness/manifest.json.",
                    "Re-run 'python3 install.py --plugins' or 'plumb-guard init --plugins' to restore it.",
                )
                return
            if not engine.is_up_to_date(committed, validate_packs=False):
                self._add(
                    "CRITICAL",
                    name,
                    ".harness/manifest.json",
                    "Installed hybrid profile core files or plugin packs diverge from canonical .harness/manifest.json.",
                    "Re-run 'python3 install.py --plugins' or 'plumb-guard init --plugins' to refresh installed assets.",
                )
            try:
                manifest = engine.load_manifest(committed)
            except (OSError, ValueError, TypeError) as exc:
                self._add(
                    "CRITICAL",
                    name,
                    ".harness/manifest.json",
                    f"Canonical .harness/manifest.json could not be loaded: {exc}",
                    "Re-run 'python3 install.py --plugins' to restore a valid canonical manifest.",
                )
                return
            if not manifest.constitution.get("raw"):
                self._add("CRITICAL", name, ".harness/manifest.json", "Canonical manifest is missing constitution raw text.", "Regenerate .harness/manifest.json from the source checkout.")
        else:
            manifest = engine.build_manifest(deterministic=True)
            if not manifest.constitution.get("raw"):
                self._add("CRITICAL", name, "porter/manifest.py", "Manifest failed to ingest GEMINI.md.", "Ensure GEMINI.md exists.")

            if committed.is_file():
                is_split, m_skills, m_agents, m_templates = self._split_layout_managed_sets(committed)
                check_manifest = manifest
                if is_split and m_skills is not None and m_agents is not None and m_templates is not None:
                    import copy

                    check_manifest = copy.copy(manifest)
                    check_manifest.skills = [s for s in manifest.skills if s.get("name") in m_skills]
                    check_manifest.agents = [a for a in manifest.agents if a.get("name") in m_agents]
                    check_manifest.templates = {k: v for k, v in manifest.templates.items() if k in m_templates}
                if not engine.is_up_to_date(committed, manifest=check_manifest):
                    sys_share = Path((os.environ.get("PLUMBWORK_SHARE_DIR") or "").strip() or "/usr/share/plumbwork")
                    if not (self.repo_root / "install.py").is_file() and (
                        "share/plumbwork" in self.repo_root.as_posix()
                        or sys_share.is_dir()
                        or not (REPO_ROOT / "install.py").is_file()
                    ):
                        fix_msg = "Run 'plumb-guard init' to refresh installed governance assets from /usr/share/plumbwork."
                    elif is_split:
                        fix_msg = "Re-run 'python3 install.py' from the source checkout to refresh installed governance assets."
                    else:
                        fix_msg = "Run 'python3 porter.py manifest' and commit the result."
                    self._add(
                        "CRITICAL",
                        name,
                        ".harness/manifest.json",
                        "Committed manifest is stale (content differs from a fresh build).",
                        fix_msg,
                    )

        readonly_agents: Set[str] = set()
        for agent in manifest.agents:
            a_fm, _ = _load_yaml_frontmatter(agent.get("raw", ""))
            if isinstance(a_fm, dict) and str(a_fm.get("access", "")).strip() == "read-only":
                readonly_agents.add(str(agent["name"]))

        leak_re = re.compile(r"<RULE\[|<appDataDir>|\binvoke_subagent\b|\bmanage_task\b")
        for target, emitter in EMITTERS.items():
            with tempfile.TemporaryDirectory(prefix=f"agy-parity-{target}-") as tmp:
                out = Path(tmp)
                try:
                    emitter.emit(manifest, out, force=True)
                except Exception as e:
                    self._add("CRITICAL", name, f"porter/emitters/{target}.py", f"Emitter crashed: {e}", "Fix the emitter.")
                    continue
                losses = []
                for skill in manifest.skills:
                    base = out / emitter.SKILLS_DIR / skill["name"]
                    try:
                        if (base / "SKILL.md").read_text(encoding="utf-8") != skill["raw"]:
                            losses.append(f"{skill['name']}/SKILL.md altered")
                    except OSError:
                        losses.append(f"{skill['name']}/SKILL.md missing")
                    for rel in skill.get("subfiles", {}):
                        if not (base / rel).is_file():
                            losses.append(f"{skill['name']}/{rel}")
                    for rel in skill.get("links", {}):
                        if not os.path.lexists(base / rel):
                            losses.append(f"{skill['name']}/{rel} (link)")
                    for rel in skill.get("executables", []) if os.name != "nt" else []:
                        if (base / rel).is_file() and not os.access(base / rel, os.X_OK):
                            losses.append(f"{skill['name']}/{rel} (executable bit)")
                for tmpl, tmpl_raw in (getattr(manifest, "templates", {}) or {}).items():
                    tp = out / "templates" / tmpl
                    if not tp.is_file() or (isinstance(tmpl_raw, str) and tp.read_text(encoding="utf-8") != tmpl_raw):
                        losses.append(f"templates/{tmpl}")
                for agent in manifest.agents:
                    p = out / emitter.AGENTS_DIR / f"{agent['name']}.md"
                    if not p.is_file() or p.read_text(encoding="utf-8") != agent["raw"]:
                        losses.append(f"agent {agent['name']}")
                if losses:
                    self._add("CRITICAL", name, f"porter/emitters/{target}.py",
                              f"Export to '{target}' lost {len(losses)} item(s): {', '.join(losses[:5])}",
                              "Emit every skill, support file, link and agent verbatim.")
                for f in sorted(out.rglob("*.mdc")):
                    _, err = _load_yaml_frontmatter(f.read_text(encoding="utf-8"))
                    if err:
                        self._add("CRITICAL", name, f"porter/emitters/{target}.py", f"{f.name}: {err}", "Emit frontmatter via dump_frontmatter().")
                if target == "claude":
                    claude_agents_dir = out / ".claude" / "agents"
                    for a_name in sorted(readonly_agents):
                        ca_file = claude_agents_dir / f"{a_name}.md"
                        if not ca_file.is_file():
                            self._add(
                                "CRITICAL",
                                name,
                                f"porter/emitters/{target}.py",
                                f".claude/agents/{a_name}.md missing for read-only agent",
                                "Emit native .claude/agents/<name>.md files for all agents.",
                            )
                    if claude_agents_dir.is_dir():
                        for ca_file in sorted(claude_agents_dir.glob("*.md")):
                            ca_data, ca_err = _load_yaml_frontmatter(ca_file.read_text(encoding="utf-8"))
                            if ca_err:
                                self._add(
                                    "CRITICAL",
                                    name,
                                    f"porter/emitters/{target}.py",
                                    f".claude/agents/{ca_file.name}: {ca_err}",
                                    "Emit valid frontmatter in .claude/agents/*.md.",
                                )
                            elif ca_file.stem in readonly_agents:
                                tools_val = ca_data.get("tools") if isinstance(ca_data, dict) else None
                                if not tools_val or (isinstance(tools_val, str) and not tools_val.strip()):
                                    self._add(
                                        "CRITICAL",
                                        name,
                                        f"porter/emitters/{target}.py",
                                        f".claude/agents/{ca_file.name}: missing 'tools' frontmatter allow-list for read-only agent",
                                        "Emit a read-only 'tools:' allow-list in Claude native subagent frontmatter.",
                                    )
                for top_rule in ("CLAUDE.md", "AGENTS.md", "CONVENTIONS.md", "RULES.md"):
                    top_path = out / top_rule
                    if top_path.is_file():
                        top_text = top_path.read_text(encoding="utf-8", errors="replace")
                        m_leak = leak_re.search(top_text)
                        if m_leak:
                            self._add(
                                "CRITICAL",
                                name,
                                f"porter/emitters/{target}.py",
                                f"{top_rule} contains leaked Antigravity runtime token `{m_leak.group(0)}`",
                                "Sanitize Antigravity-only tags and tool names before emitting portable rule files.",
                            )

        sources = [("GEMINI.md", manifest.constitution.get("raw", "")), ("DESIGN.md", manifest.design_contract.get("raw", ""))]
        sources += [(f"skills/{s['name']}/SKILL.md", s["raw"]) for s in manifest.skills]
        for s in manifest.skills:
            for sub_rel, sub_val in sorted((s.get("subfiles") or {}).items()):
                if str(sub_rel).lower().endswith(".md") and isinstance(sub_val, str):
                    sources.append((f"skills/{s['name']}/{sub_rel}", sub_val))
        sources += [(f"agents/{a['name']}.md", a["raw"]) for a in manifest.agents]
        sources += [
            (f"templates/{t_name}", t_raw)
            for t_name, t_raw in sorted((getattr(manifest, "templates", {}) or {}).items())
            if str(t_name).lower().endswith(".md") and isinstance(t_raw, str)
        ]
        if is_hybrid:
            from guard.plugins import PLUGIN_CATALOG

            for pack_name in sorted(PLUGIN_CATALOG):
                pdir = self.repo_root / "plugins" / pack_name
                if pdir.is_dir() and not os.path.islink(pdir):
                    for pmd in sorted(pdir.rglob("*.md")):
                        if pmd.is_file() and not os.path.islink(pmd):
                            sources.append((self._rel(pmd), self._read_text(pmd)))
        for rel, text in sources:
            hits = find_directives(text)
            if hits:
                self._add("CRITICAL", name, rel,
                          f"Harness content trips its own sanitizer at line {hits[0].line_start + 1}: \"{hits[0].text[:70]}\"",
                          "Rephrase as an explicit prohibition or fix the sanitizer false positive.")

    # ------------------------------------------------------------------
    # Pass 5
    # ------------------------------------------------------------------
    def pass5_cli_doc_sync(self) -> None:
        name = "Pass 5 (CLI & Doc Sync)"
        readme = self.repo_root / "README.md"
        cli = self.repo_root / "guard" / "cli.py"
        if not readme.is_file() or not cli.is_file():
            return
        text = readme.read_text(encoding="utf-8", errors="ignore")
        try:
            from guard.cli import build_parser
            from guard.environment import VALID_POLICIES
        except Exception as e:
            self._add("CRITICAL", name, "guard/cli.py", f"CLI parser could not be imported: {e}", "Fix guard/cli.py.")
            return
        parser = build_parser()
        sub_action = next(a for a in parser._actions if a.__class__.__name__ == "_SubParsersAction")
        commands = set(sub_action.choices)
        public = commands - {"lease-tick"}

        for cmd in sorted(public):
            if f"plumb-guard {cmd}" not in text and f"`{cmd}`" not in text:
                self._add("WARNING", name, "README.md", f"CLI subcommand '{cmd}' is not documented in README.md",
                          f"Document 'plumb-guard {cmd}'.")
        workflow_line = next((l for l in text.splitlines() if "Full CLI Workflow" in l), "")
        for m in re.finditer(r"`([a-z][a-z-]+)`", workflow_line.split(":", 1)[-1]):
            if m.group(1) not in commands:
                self._add("CRITICAL", name, "README.md", f"README lists CLI command '{m.group(1)}' which does not exist",
                          "Remove it or implement it.")

        valid_porter_cmds = {"inspect", "import", "export", "manifest", "--help", "-h", "--version"}
        for block in re.findall(r"```(?:bash|sh|shell)?\n(.*?)```", text, re.DOTALL):
            for line in block.splitlines():
                line = line.split(" #", 1)[0].strip()
                if line.startswith("plumb-guard "):
                    argv = shlex.split(line)[1:]
                    try:
                        parser.parse_args(argv)
                    except SystemExit:
                        self._add("CRITICAL", name, "README.md", f"README example does not parse: `{line}`",
                                  "Fix the example to match the CLI.")
                elif line.startswith(("python3 porter.py ", "porter.py ", "plumb-porter ")):
                    tokens = shlex.split(line)
                    porter_argv = tokens[2:] if tokens[0] == "python3" else tokens[1:]
                    if porter_argv and porter_argv[0] not in valid_porter_cmds:
                        self._add("CRITICAL", name, "README.md",
                                  f"README porter example uses unknown subcommand '{porter_argv[0]}': `{line}`",
                                  f"Use one of: {', '.join(sorted(valid_porter_cmds))}.")

        claims = {
            "subcommands": (r"\((\d+)\s+subcommands\)", len(public)),
            "tests": (r"\((\d+)\s+(?:passing\s+)?tests\)", self._count_tests()),
            "skills": (r"\b(\d+)\s+(?:modular\s+)?skills\b", self._count_dirs("skills")),
            "subagents": (r"\b(\d+)\s+(?:(?:autonomous|independent|read-only|auditor)\s+)*subagents?\b", self._count_agents()),
        }
        for label, (pattern, actual) in claims.items():
            for m in re.finditer(pattern, text):
                if int(m.group(1)) != actual:
                    self._add("WARNING", name, "README.md", f"README claims {m.group(1)} {label}; actual is {actual}",
                              f"Update the {label} count.")

        for m in re.finditer(r"(?i)policies\s*\(([^)]*)\)", text):
            names = re.findall(r"`([a-z_]+)`", m.group(1))
            unknown = [n for n in names if n not in VALID_POLICIES]
            if unknown:
                self._add("CRITICAL", name, "README.md", f"README names policies {unknown} that the code does not accept",
                          f"Use {', '.join(VALID_POLICIES)}.")

        guard_py = self.repo_root / "guard.py"
        if guard_py.is_file():
            doc = guard_py.read_text(encoding="utf-8", errors="ignore")
            for cmd in sorted(public):
                if cmd not in doc:
                    self._add("INFO", name, "guard.py", f"Subcommand '{cmd}' is not listed in the guard.py docstring",
                              f"Document 'python3 guard.py {cmd}'.")

        pkgbuild = self.repo_root / "installers" / "packaging" / "PKGBUILD"
        pkg_linux = self.repo_root / "installers" / "packaging" / "package_linux.py"
        if pkgbuild.is_file():
            pb_text = pkgbuild.read_text(encoding="utf-8", errors="ignore")
            for req_tok in ("porter.py", "plumb-porter", "hooks.json", ".harness/manifest.json", "bash-completion/completions/plumb-guard"):
                if req_tok not in pb_text:
                    self._add(
                        "WARNING",
                        name,
                        "installers/packaging/PKGBUILD",
                        f"PKGBUILD is missing required packaging artifact `{req_tok}`",
                        f"Install `{req_tok}` inside PKGBUILD package() to maintain parity with package_linux.py.",
                    )
        if pkg_linux.is_file():
            pl_text = pkg_linux.read_text(encoding="utf-8", errors="ignore")
            for req_tok in ("porter.py", "plumb-porter", "hooks.json", "manifest.json", "bash-completion"):
                if req_tok not in pl_text:
                    self._add(
                        "WARNING",
                        name,
                        "installers/packaging/package_linux.py",
                        f"package_linux.py is missing required packaging artifact `{req_tok}`",
                        f"Stage `{req_tok}` in LinuxPackager._prepare_payload.",
                    )

        # Cross-check CONSOLIDATED_SKILL_SLUGS & RETIRED_AGENT_FILES vs skills/agents & porter/analyzer.py
        if (self.repo_root / "guard" / "environment.py").is_file() and (self.repo_root / "porter" / "analyzer.py").is_file():
            try:
                from guard.environment import CONSOLIDATED_SKILL_SLUGS, RETIRED_AGENT_FILES
                from porter.analyzer import SuitabilityAnalyzer

                analyzer = SuitabilityAnalyzer(self.repo_root)
                skills_root = self.repo_root / "skills"
                for slug in CONSOLIDATED_SKILL_SLUGS:
                    if (skills_root / slug / "SKILL.md").is_file():
                        self._add(
                            "CRITICAL",
                            name,
                            f"skills/{slug}/SKILL.md",
                            f"Consolidated/archived slug '{slug}' still exists as a top-level global skill",
                            f"Remove `skills/{slug}/` or remove '{slug}' from `CONSOLIDATED_SKILL_SLUGS`.",
                        )
                    if slug not in analyzer.known_skills:
                        self._add(
                            "WARNING",
                            name,
                            "porter/analyzer.py",
                            f"CONSOLIDATED_SKILL_SLUGS entry '{slug}' is missing from SuitabilityAnalyzer.known_skills",
                            f"Register '{slug}' in `porter/analyzer.py` so `porter inspect` matches `porter import`.",
                        )
                agents_root = self.repo_root / "agents"
                for fname in sorted(RETIRED_AGENT_FILES):
                    slug = Path(fname).stem.lower()
                    if (agents_root / fname).is_file():
                        self._add(
                            "CRITICAL",
                            name,
                            f"agents/{fname}",
                            f"Retired agent '{fname}' still exists under `agents/` despite being listed in `RETIRED_AGENT_FILES`",
                            f"Remove `agents/{fname}` or remove '{fname}' from `RETIRED_AGENT_FILES`.",
                        )
                    if slug not in analyzer.known_agents:
                        self._add(
                            "WARNING",
                            name,
                            "porter/analyzer.py",
                            f"RETIRED_AGENT_FILES entry '{slug}' is missing from SuitabilityAnalyzer.known_agents",
                            f"Register '{slug}' in `porter/analyzer.py` so `porter inspect` matches `porter import`.",
                        )
            except Exception as exc:
                self._add(
                    "CRITICAL",
                    name,
                    "porter/analyzer.py",
                    f"CONSOLIDATED_SKILL_SLUGS / RETIRED_AGENT_FILES parity check failed ({type(exc).__name__}): {exc}",
                    "Fix import or syntax errors in `guard/environment.py` / `porter/analyzer.py`.",
                )

        seed_path = self.repo_root / "skills" / "upstream-auditor" / "upstream_state.seed.json"
        if seed_path.is_file() and (self.repo_root / "guard" / "upstream.py").is_file():
            try:
                seed_obj = json.loads(seed_path.read_text(encoding="utf-8"))
                from guard.upstream import DEFAULT_MODEL_COMPACTION_CEILINGS

                seed_mcc = seed_obj.get("model_compaction_ceilings")
                if isinstance(seed_mcc, dict) and seed_mcc != DEFAULT_MODEL_COMPACTION_CEILINGS:
                    self._add(
                        "WARNING",
                        name,
                        "guard/upstream.py",
                        "`DEFAULT_MODEL_COMPACTION_CEILINGS` in `guard/upstream.py` diverges from `upstream_state.seed.json`",
                        "Keep `DEFAULT_MODEL_COMPACTION_CEILINGS` synchronized with `skills/upstream-auditor/upstream_state.seed.json`.",
                    )
                watcher_path = self.repo_root / "skills" / "upstream-auditor" / "scripts" / "upstream_watcher.py"
                if watcher_path.is_file():
                    watcher_src = self._read_text(watcher_path)
                    if "prune_retired_tracked_repositories" not in watcher_src:
                        self._add(
                            "WARNING",
                            name,
                            "skills/upstream-auditor/scripts/upstream_watcher.py",
                            "`upstream_watcher.py` does not share `prune_retired_tracked_repositories` from `guard.upstream`",
                            "Import `prune_retired_tracked_repositories` from `guard.upstream` to avoid retired-repo list drift.",
                        )
            except Exception as exc:
                self._add(
                    "CRITICAL",
                    name,
                    "skills/upstream-auditor/upstream_state.seed.json",
                    f"Upstream compaction-ceiling parity check failed ({type(exc).__name__}): {exc}",
                    "Ensure `upstream_state.seed.json` is valid JSON and `guard/upstream.py` imports cleanly.",
                )

        if (self.repo_root / "guard" / "plugins.py").is_file():
            try:
                from guard.plugins import (
                    HARNESS_PLUGIN_NAMES,
                    PLUGIN_ASSET_FILENAMES,
                    PLUGIN_CATALOG,
                    PLUGIN_SKILL_TO_PACK,
                    validate_svg_logo,
                )

                seen_cat_skills: Set[str] = set()
                for pack_name, spec in sorted(PLUGIN_CATALOG.items()):
                    if spec.name != pack_name:
                        self._add(
                            "CRITICAL",
                            name,
                            "guard/plugins.py",
                            f"PLUGIN_CATALOG key '{pack_name}' mismatches PluginSpec.name '{spec.name}'",
                            "Align PLUGIN_CATALOG key and PluginSpec.name.",
                        )
                    for slug in spec.skills:
                        if slug in seen_cat_skills:
                            self._add(
                                "CRITICAL",
                                name,
                                "guard/plugins.py",
                                f"Skill '{slug}' is assigned to multiple packs in PLUGIN_CATALOG",
                                "Assign each plugin-owned skill to exactly one pack.",
                            )
                        seen_cat_skills.add(slug)
                        if not (self.repo_root / "skills" / slug / "SKILL.md").is_file():
                            self._add(
                                "CRITICAL",
                                name,
                                "guard/plugins.py",
                                f"PLUGIN_CATALOG pack '{pack_name}' references missing skill 'skills/{slug}/SKILL.md'",
                                f"Restore 'skills/{slug}/SKILL.md' or update PLUGIN_CATALOG.",
                            )
                    for src_rel, _dst_rel in spec.extra_files:
                        if not (self.repo_root / src_rel).is_file():
                            self._add(
                                "CRITICAL",
                                name,
                                "guard/plugins.py",
                                f"PLUGIN_CATALOG pack '{pack_name}' references missing extra file '{src_rel}'",
                                f"Restore '{src_rel}' or update PLUGIN_CATALOG.",
                            )
                    if spec.mcp_script_rel and not (self.repo_root / spec.mcp_script_rel).is_file():
                        self._add(
                            "CRITICAL",
                            name,
                            "guard/plugins.py",
                            f"PLUGIN_CATALOG pack '{pack_name}' references missing MCP script '{spec.mcp_script_rel}'",
                            f"Restore '{spec.mcp_script_rel}' or update PLUGIN_CATALOG.",
                        )

                assets_dir = self.repo_root / "guard" / "plugin_assets"
                expected_svgs = set(PLUGIN_ASSET_FILENAMES)
                actual_svgs = (
                    {p.name for p in assets_dir.iterdir() if p.is_file() and p.suffix.lower() == ".svg"}
                    if assets_dir.is_dir()
                    else set()
                )
                for missing_svg in sorted(expected_svgs - actual_svgs):
                    self._add(
                        "CRITICAL",
                        name,
                        f"guard/plugin_assets/{missing_svg}",
                        f"Plugin SVG logo '{missing_svg}' declared in PLUGIN_CATALOG is missing",
                        f"Create compliant 128x128 SVG logo at guard/plugin_assets/{missing_svg}.",
                    )
                for orphan_svg in sorted(actual_svgs - expected_svgs):
                    self._add(
                        "WARNING",
                        name,
                        f"guard/plugin_assets/{orphan_svg}",
                        f"Uncatalogued SVG logo '{orphan_svg}' in guard/plugin_assets/ not referenced by PLUGIN_CATALOG",
                        "Register it in PLUGIN_CATALOG or remove the orphaned SVG asset.",
                    )
                for svg_name in sorted(actual_svgs & expected_svgs):
                    for svg_err in validate_svg_logo(assets_dir / svg_name):
                        self._add(
                            "CRITICAL",
                            name,
                            f"guard/plugin_assets/{svg_name}",
                            f"Plugin SVG logo failed validation: {svg_err}",
                            f"Fix SVG compliance in guard/plugin_assets/{svg_name}.",
                        )

                if (self.repo_root / "installers" / "build_binaries.py").is_file():
                    from installers.build_binaries import PORTABLE_PLUGIN_ASSETS

                    exp_portable = {f"guard/plugin_assets/{fn}" for fn in PLUGIN_ASSET_FILENAMES}
                    if set(PORTABLE_PLUGIN_ASSETS) != exp_portable:
                        self._add(
                            "CRITICAL",
                            name,
                            "installers/build_binaries.py",
                            f"PORTABLE_PLUGIN_ASSETS diverges from PLUGIN_ASSET_FILENAMES ({sorted(PORTABLE_PLUGIN_ASSETS)} != {sorted(exp_portable)})",
                            "Synchronize PORTABLE_PLUGIN_ASSETS with PLUGIN_ASSET_FILENAMES in guard/plugins.py.",
                        )

                if (self.repo_root / "guard" / "hooks" / "common.py").is_file():
                    from guard.hooks.common import _HARNESS_PLUGIN_NAMES, _PLUGIN_SKILL_TO_PACK

                    if _HARNESS_PLUGIN_NAMES != HARNESS_PLUGIN_NAMES or _PLUGIN_SKILL_TO_PACK != PLUGIN_SKILL_TO_PACK:
                        self._add(
                            "CRITICAL",
                            name,
                            "guard/hooks/common.py",
                            "Hot-path plugin constants in guard/hooks/common.py diverge from guard/plugins.py PLUGIN_CATALOG",
                            "Synchronize _HARNESS_PLUGIN_NAMES and _PLUGIN_SKILL_TO_PACK with guard/plugins.py.",
                        )
            except Exception as exc:
                self._add(
                    "CRITICAL",
                    name,
                    "guard/plugins.py",
                    f"PLUGIN_CATALOG & SVG logo parity check failed ({type(exc).__name__}): {exc}",
                    "Ensure guard/plugins.py and guard/plugin_assets/*.svg are valid.",
                )

    def _count_tests(self) -> int:
        tests = self.repo_root / "tests"
        if not tests.is_dir():
            return 0
        return sum(len(re.findall(r"^\s+def (test_\w+)\(", f.read_text(encoding="utf-8", errors="ignore"), re.M))
                   for f in tests.glob("test_*.py"))

    def _count_dirs(self, rel: str) -> int:
        d = self.repo_root / rel
        return sum(1 for p in d.iterdir() if p.is_dir() and (p / "SKILL.md").is_file()) if d.is_dir() else 0

    def _count_agents(self) -> int:
        d = self.repo_root / "agents"
        return len(list(d.glob("*.md"))) if d.is_dir() else 0

    # ------------------------------------------------------------------
    # Pass 6
    # ------------------------------------------------------------------
    _DESIGN_UNQUOTED_HASH_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*:\s*(#[^\r\n]*)")
    _DESIGN_HEX_TOKEN_RE = re.compile(r"^#(?:[0-9A-Fa-f]{3}|[0-9A-Fa-f]{6}|[0-9A-Fa-f]{8})$")
    _DESIGN_HEX6_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")
    _DESIGN_MAX_BYTES = 256 * 1024

    def pass6_design_contract(self) -> None:
        name = "Pass 6 (Design Contract Measurements)"
        design = self.repo_root / "DESIGN.md"
        if not os.path.lexists(design):
            return
        if os.path.islink(design):
            self._add(
                "CRITICAL",
                name,
                "DESIGN.md",
                "DESIGN.md is a symlink; refusing symlinked design contract.",
                "Replace symlinked DESIGN.md with a regular UTF-8 file.",
            )
            return
        raw_bytes, read_err = self._read_regular_bytes_nofollow(design, max_bytes=self._DESIGN_MAX_BYTES)
        if read_err is not None or raw_bytes is None:
            self._add(
                "CRITICAL",
                name,
                "DESIGN.md",
                read_err or "Cannot read DESIGN.md.",
                "Ensure DESIGN.md is a readable regular UTF-8 file (<= 256 KiB).",
            )
            return

        try:
            text = raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            self._add("CRITICAL", name, "DESIGN.md", f"DESIGN.md is not valid UTF-8: {exc}", "Save DESIGN.md as valid UTF-8.")
            return

        src = text[1:] if text.startswith("\ufeff") else text
        body_text = src
        fm_colors_hex: Set[str] = set()

        # Optional YAML frontmatter validation (frontmatter-less DESIGN.md stays backward compatible)
        if re.match(r"^---[ \t]*(?:\r?\n|\Z)", src):
            m_fm = re.match(r"^---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", src, re.DOTALL)
            if not m_fm:
                self._add(
                    "CRITICAL",
                    name,
                    "DESIGN.md",
                    "Malformed DESIGN.md YAML frontmatter: opening '---' has no closing '---'.",
                    "Close the YAML frontmatter block with a terminating '---' line.",
                )
            else:
                fm_block = m_fm.group(1)
                body_text = src[m_fm.end():]
                for offset, raw_line in enumerate(fm_block.splitlines(), start=2):
                    m_unq = self._DESIGN_UNQUOTED_HASH_LINE_RE.match(raw_line)
                    if m_unq:
                        tok = m_unq.group(2).strip()
                        self._add(
                            "CRITICAL",
                            name,
                            f"DESIGN.md:{offset}",
                            f"Unquoted `#`-prefixed value `{tok}` for frontmatter key `{m_unq.group(1)}` "
                            "(YAML treats unquoted `#` as a comment; quote hex strings as \"#RRGGBB\").",
                            f'Double-quote the value (e.g. `{m_unq.group(1)}: "{tok}"`).',
                        )
                fm_data, fm_err = _load_yaml_frontmatter(src)
                if fm_err or not isinstance(fm_data, dict):
                    self._add(
                        "CRITICAL",
                        name,
                        "DESIGN.md",
                        f"Invalid DESIGN.md YAML frontmatter: {fm_err or 'frontmatter is not a mapping'}",
                        "Use canonical 1-level YAML mappings with double-quoted hex strings in DESIGN.md frontmatter.",
                    )
                else:
                    for meta_key in ("name", "description"):
                        if meta_key in fm_data:
                            val = fm_data[meta_key]
                            if not isinstance(val, str) or not val.strip():
                                self._add(
                                    "CRITICAL",
                                    name,
                                    "DESIGN.md",
                                    f"DESIGN.md frontmatter `{meta_key}` must be a non-empty string.",
                                    f"Set `{meta_key}` to a non-empty quoted string.",
                                )
                    if "colors" in fm_data:
                        colors_val = fm_data["colors"]
                        if not isinstance(colors_val, dict) or not colors_val:
                            self._add(
                                "CRITICAL",
                                name,
                                "DESIGN.md",
                                "DESIGN.md frontmatter `colors` must be a non-empty mapping of token -> quoted hex string.",
                                'Declare 1-level quoted hex colors under `colors:` (e.g. `light-canvas: "#FFFFFF"`).',
                            )
                        else:
                            for ck, cv in sorted(colors_val.items()):
                                if not isinstance(cv, str) or not self._DESIGN_HEX_TOKEN_RE.fullmatch(cv.strip()):
                                    self._add(
                                        "CRITICAL",
                                        name,
                                        "DESIGN.md",
                                        f"DESIGN.md frontmatter `colors.{ck}` has invalid hex color value {cv!r}.",
                                        f'Quote a valid #RGB/#RRGGBB/#RRGGBBAA hex string for `colors.{ck}`.',
                                    )
                                else:
                                    hx = cv.strip().lstrip("#").upper()
                                    if len(hx) == 3:
                                        hx = "".join(c * 2 for c in hx)
                                    if len(hx) == 6 or (len(hx) == 8 and hx[6:8] == "FF"):
                                        fm_colors_hex.add(f"#{hx[:6]}")
                    for map_key in ("fonts", "font-sizes", "rounded", "spacing"):
                        if map_key in fm_data:
                            sec_val = fm_data[map_key]
                            if not isinstance(sec_val, dict) or not sec_val:
                                self._add(
                                    "CRITICAL",
                                    name,
                                    "DESIGN.md",
                                    f"DESIGN.md frontmatter `{map_key}` must be a non-empty 1-level mapping.",
                                    f"Declare 1-level string entries under `{map_key}:`.",
                                )
                            else:
                                for tk, tv in sorted(sec_val.items()):
                                    if not isinstance(tv, str) or not tv.strip():
                                        self._add(
                                            "CRITICAL",
                                            name,
                                            "DESIGN.md",
                                            f"DESIGN.md frontmatter `{map_key}.{tk}` must be a non-empty string (got {tv!r}).",
                                            f"Quote a non-empty string value for `{map_key}.{tk}`.",
                                        )

        section = re.search(
            r"(?im)^#{1,6}[ \t]+measured contrast pairs[ \t]*\r?\n(.*?)(?=\r?\n#{1,6}[ \t]|\Z)",
            body_text,
            re.DOTALL,
        )
        if not section:
            if re.search(r"\b\d{1,3}\.\d{1,2}:1\b", body_text):
                self._add("WARNING", name, "DESIGN.md", "Contrast ratios are stated without a machine-checkable 'Measured Contrast Pairs' table.",
                          "Add the table (Pair | Foreground | Background | Ratio | Minimum).")
            return
        valid_rows = 0
        for row in section.group(1).splitlines():
            s_row = row.strip()
            if not s_row.startswith("|"):
                continue
            cells = [c.strip().strip("`") for c in s_row.strip("|").split("|")]
            if not cells:
                continue
            # Skip table header and Markdown separator rows only
            if cells[0].lower() == "pair" and len(cells) >= 3 and cells[1].lower() == "foreground":
                continue
            if all(re.fullmatch(r":?-{2,}:?", c.replace(" ", "")) for c in cells if c):
                continue
            if len(cells) < 5:
                self._add(
                    "CRITICAL",
                    name,
                    "DESIGN.md",
                    f"Malformed 'Measured Contrast Pairs' row (expected 5 columns, got {len(cells)}): {s_row[:80]}",
                    "Use 5 columns: | Pair | Foreground | Background | Ratio | Minimum |.",
                )
                continue
            pair, fg, bg, stated, minimum = cells[:5]
            if not self._DESIGN_HEX6_RE.fullmatch(fg) or not self._DESIGN_HEX6_RE.fullmatch(bg):
                self._add(
                    "CRITICAL",
                    name,
                    "DESIGN.md",
                    f"{pair}: invalid 6-digit hex color in Measured Contrast Pairs (fg={fg!r}, bg={bg!r}).",
                    "Use exact #RRGGBB hex codes for Foreground and Background.",
                )
                continue
            try:
                stated_v = float(stated.split(":", 1)[0])
                minimum_v = float(minimum.split(":", 1)[0])
            except ValueError:
                self._add(
                    "CRITICAL",
                    name,
                    "DESIGN.md",
                    f"{pair}: unparseable contrast ratio or minimum (stated={stated!r}, minimum={minimum!r}).",
                    "Format Ratio and Minimum as numeric `<val>:1` (e.g. `4.58:1`).",
                )
                continue
            if not (math.isfinite(stated_v) and math.isfinite(minimum_v)):
                self._add(
                    "CRITICAL",
                    name,
                    "DESIGN.md",
                    f"{pair}: non-finite contrast ratio or minimum (stated={stated!r}, minimum={minimum!r}).",
                    "Use finite numeric contrast values.",
                )
                continue
            valid_rows += 1
            actual = contrast_ratio(fg, bg)
            if abs(actual - stated_v) > 0.05:
                self._add("CRITICAL", name, "DESIGN.md", f"{pair}: stated {stated_v:.2f}:1 but {fg}/{bg} measures {actual:.2f}:1",
                          "Recompute with skills/ui-refinery/scripts/contrast-check.py.")
            if actual + 1e-9 < minimum_v:
                self._add("CRITICAL", name, "DESIGN.md", f"{pair}: {actual:.2f}:1 is below the required {minimum_v:.1f}:1",
                          "Choose a color pair that meets the minimum.")
            if fm_colors_hex:
                for role_lbl, col in (("foreground", fg.upper()), ("background", bg.upper())):
                    if col not in fm_colors_hex:
                        self._add(
                            "WARNING",
                            name,
                            "DESIGN.md",
                            f"{pair}: Measured Contrast Pairs {role_lbl} `{col}` is missing from DESIGN.md frontmatter `colors`.",
                            f'Add `{col}` to DESIGN.md YAML frontmatter `colors:` so machine-readable tokens stay synchronized.',
                        )
        if valid_rows == 0:
            self._add(
                "CRITICAL",
                name,
                "DESIGN.md",
                "'Measured Contrast Pairs' section contains zero valid contrast measurement rows.",
                "Add machine-checkable rows (Pair | Foreground | Background | Ratio | Minimum).",
            )

    def _split_layout_managed_sets(
        self, committed_manifest: Optional[Path] = None
    ) -> tuple[bool, Optional[set[str]], Optional[set[str]], Optional[set[str]]]:
        """On non-checkout split layouts, scope manifest/hint checks to harness-managed entries."""
        is_split = not (self.repo_root / "porter.py").is_file() and not (self.repo_root / "guard.py").is_file()
        if not is_split:
            return False, None, None, None
        m_path = committed_manifest or (self.repo_root / ".harness" / "manifest.json")
        managed_skills: set[str] = set()
        managed_agents: set[str] = set()
        managed_templates: set[str] = set()
        has_anchor = False
        if m_path.is_file():
            try:
                cdata = json.loads(m_path.read_text(encoding="utf-8"))
                if isinstance(cdata, dict):
                    has_anchor = True
                    for s in cdata.get("skills") or []:
                        if isinstance(s, dict) and s.get("name"):
                            managed_skills.add(str(s["name"]))
                    for a in cdata.get("agents") or []:
                        if isinstance(a, dict) and a.get("name"):
                            managed_agents.add(str(a["name"]))
                    t_map = cdata.get("templates")
                    if isinstance(t_map, dict):
                        managed_templates.update(str(k) for k in t_map)
            except (OSError, ValueError):
                pass
        try:
            from guard.paths import state_dir

            receipt_file = state_dir() / "install_receipt.json"
            if receipt_file.is_file():
                rdata = json.loads(receipt_file.read_text(encoding="utf-8"))
                if isinstance(rdata, dict) and rdata.get("target"):
                    if Path(str(rdata["target"])).expanduser().resolve() == self.repo_root.resolve():
                        has_anchor = True
                        for rel in rdata.get("installed") or []:
                            parts = str(rel).replace("\\", "/").split("/")
                            if len(parts) >= 2 and parts[0] == "skills":
                                managed_skills.add(parts[1])
                            elif len(parts) >= 2 and parts[0] == "agents":
                                managed_agents.add(Path(parts[1]).stem)
                            elif len(parts) >= 2 and parts[0] == "templates":
                                managed_templates.add(parts[1])
                        rec_plugins = rdata.get("installed_plugins")
                        if isinstance(rec_plugins, list):
                            try:
                                from guard.plugins import PLUGIN_CATALOG

                                for pack_name in rec_plugins:
                                    spec = PLUGIN_CATALOG.get(str(pack_name))
                                    if spec is not None:
                                        managed_skills.update(spec.skills)
                            except ImportError:
                                pass
        except Exception:
            pass
        if not has_anchor:
            return True, None, None, None
        return True, managed_skills, managed_agents, managed_templates

    # ------------------------------------------------------------------
    # Pass 7
    # ------------------------------------------------------------------
    _NEGATIVE_TRIGGER_RE = re.compile(
        r"(?i)\b(?:not\s+for\b|do\s+not\s+(?:use|co-load|invoke)\b|don't\s+use\s+(?:for|on|to|when)\b|skip\s+[^.;]{1,60}\bfor\b|(?:use|invoke)\s+(?:this\s+skill\s+)?exclusively\s+when\b|never\s+(?:use|invoke)\s+to\b)"
    )
    _HINT_STOP_WORDS = frozenset({
        "and", "the", "for", "with", "from", "into", "this", "our", "dan", "den", "tan", "ten",
        "ing", "ies", "imi", "leri", "sini", "http", "https", "true", "false",
    })

    @classmethod
    def _extract_standalone_literals(cls, pattern: str) -> Set[str]:
        words: Set[str] = set()
        for m in re.finditer(r"(?:(?<!\w)\(\?:|\|)([a-z][a-z0-9_-]{2,})(?:\\b)?(?=\||\))", pattern):
            rest = pattern[m.end():]
            if re.match(r"^(?:\|[a-z0-9_\\-]+)*\)\??(?=\\s)", rest):
                continue
            w = m.group(1)
            if w not in cls._HINT_STOP_WORDS:
                words.add(w)
        return words

    @staticmethod
    def _extract_pre_invocation_text(res: object) -> str:
        if not isinstance(res, dict):
            return ""
        parts: List[str] = []
        hso = res.get("hookSpecificOutput")
        if isinstance(hso, dict) and hso.get("additionalContext"):
            parts.append(str(hso["additionalContext"]))
        top_sm = res.get("systemMessage")
        if isinstance(top_sm, dict):
            if top_sm.get("systemMessage"):
                parts.append(str(top_sm["systemMessage"]))
        elif top_sm:
            parts.append(str(top_sm))
        inj = res.get("injectSteps")
        if isinstance(inj, list):
            for step in inj:
                if not isinstance(step, dict):
                    continue
                step_sm = step.get("systemMessage")
                if isinstance(step_sm, dict):
                    if step_sm.get("systemMessage"):
                        parts.append(str(step_sm["systemMessage"]))
                elif step_sm:
                    parts.append(str(step_sm))
                if step.get("ephemeralMessage"):
                    parts.append(str(step["ephemeralMessage"]))
        return "\n".join(parts)

    def _resolve_hooks_py_for_audit(self, allow_split_fallback: bool = False) -> Path:
        direct = self.repo_root / "guard" / "agy_hooks.py"
        if direct.is_file():
            return direct
        relocated = self.repo_root.parent.parent / "lib" / "plumb-guard" / "guard" / "agy_hooks.py"
        if relocated.is_file():
            return relocated
        if not allow_split_fallback:
            return direct
        candidates: List[Path] = []
        try:
            from guard.paths import data_dir

            candidates.append(data_dir() / "runtime" / "guard" / "agy_hooks.py")
        except Exception:
            pass
        candidates.extend([
            Path.home() / ".local" / "share" / "plumbwork" / "runtime" / "guard" / "agy_hooks.py",
            Path("/usr/lib/plumb-guard/guard/agy_hooks.py"),
            REPO_ROOT / "guard" / "agy_hooks.py",
        ])
        for cand in candidates:
            if cand.is_file():
                return cand
        return direct

    def pass7_trigger_specificity(self) -> None:
        name = "Pass 7 (Trigger Specificity)"
        skills_dir = self.repo_root / "skills"
        is_hybrid = self._is_hybrid_root()
        plugin_skill_dirs = self._iter_plugin_skill_dirs()
        if not skills_dir.is_dir() and not plugin_skill_dirs:
            return
        try:
            from guard.plugins import PLUGIN_SKILL_TO_PACK
        except ImportError:
            PLUGIN_SKILL_TO_PACK = {}
        is_split, managed_skills, _, _ = self._split_layout_managed_sets()
        hooks_py = self._resolve_hooks_py_for_audit(allow_split_fallback=bool(is_split and managed_skills is not None))
        hint_map: Dict[str, object] = {}
        eco_hints: List[Tuple[str, object, str]] = []
        hooks_mod = None
        pre_inv_fn = None
        h_p7_text = self._read_text(hooks_py) if hooks_py.is_file() else ""
        if hooks_py.is_file() and (
            "SKILL_HINTS" in h_p7_text
            or "ECOSYSTEM_ROUTING_HINTS" in h_p7_text
            or (hooks_py.parent / "hooks" / "pre_invocation.py").is_file()
        ):
            try:
                import importlib.util

                spec = importlib.util.spec_from_file_location("_meta_audit_agy_hooks", hooks_py)
                if spec and spec.loader:
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    hooks_mod = mod
                    has_lazy_facade = isinstance(mod.__dict__.get("_SYMBOL_TO_SUBMODULE"), dict)
                    raw_skill_hints = mod.SKILL_HINTS if (has_lazy_facade or "SKILL_HINTS" in mod.__dict__) else ()
                    for s_name, s_rel, s_rx, _reason in raw_skill_hints:
                        hint_map[s_name] = (s_rel, s_rx)
                        s_parts = str(s_rel).split("/")
                        s_parent = s_parts[1] if len(s_parts) >= 2 else ""
                        check_hint_file = (not is_split) or (
                            managed_skills is not None and s_parent in managed_skills
                        )
                        if check_hint_file and str(s_rel).startswith("skills/"):
                            if is_hybrid and s_parent in PLUGIN_SKILL_TO_PACK:
                                expected_hint_file = self.repo_root / "plugins" / PLUGIN_SKILL_TO_PACK[s_parent] / s_rel
                            else:
                                expected_hint_file = self.repo_root / s_rel
                            if not expected_hint_file.is_file():
                                self._add(
                                    "WARNING",
                                    name,
                                    "guard/agy_hooks.py",
                                    f"SKILL_HINTS entry `{s_name}` points to missing file `{s_rel}`",
                                    f"Restore `{s_rel}` or update SKILL_HINTS in guard/agy_hooks.py.",
                                )
                    raw_eco_hints = (
                        mod.ECOSYSTEM_ROUTING_HINTS
                        if (has_lazy_facade or "ECOSYSTEM_ROUTING_HINTS" in mod.__dict__)
                        else ()
                    )
                    for r_entry in raw_eco_hints:
                        if isinstance(r_entry, tuple) and len(r_entry) == 3:
                            eco_hints.append(r_entry)
                    pre_inv_fn = (
                        mod.handle_pre_invocation
                        if (has_lazy_facade or "handle_pre_invocation" in mod.__dict__)
                        else None
                    )
            except Exception as exc:
                self._add(
                    "CRITICAL",
                    name,
                    "guard/agy_hooks.py",
                    f"Could not load SKILL_HINTS from guard/agy_hooks.py: {exc}",
                    "Ensure guard/agy_hooks.py imports cleanly.",
                )

        if hooks_mod is not None and (hint_map or eco_hints):
            probe_slugs: Set[str] = set()
            for s_name, (_s_rel, s_rx) in hint_map.items():  # type: ignore[misc]
                probe_slugs.add(str(s_name))
                if isinstance(s_rx, re.Pattern):
                    probe_slugs.update(re.findall(r"/([a-z][a-z0-9-]*)", s_rx.pattern))
                    probe_slugs.update(self._extract_standalone_literals(s_rx.pattern))
            for r_key, r_rx, _r_dir in eco_hints:
                tail_slug = str(r_key).rsplit(":", 1)[-1]
                if tail_slug:
                    probe_slugs.add(tail_slug)
                if isinstance(r_rx, re.Pattern):
                    probe_slugs.update(re.findall(r"/([a-z][a-z0-9-]*)", r_rx.pattern))
                    probe_slugs.update(self._extract_standalone_literals(r_rx.pattern))

            sorted_probes = sorted(probe_slugs)
            for r_key, r_rx, _r_dir in eco_hints:
                if isinstance(r_rx, re.Pattern):
                    for p_slug in sorted_probes:
                        eco_probe = f"Inspect src/{p_slug}/worker.py and check the return value."
                        if r_rx.search(eco_probe):
                            self._add(
                                "CRITICAL",
                                name,
                                "guard/agy_hooks.py",
                                f"ECOSYSTEM_ROUTING_HINTS entry `{r_key}` falsely triggers on benign file path `{eco_probe}`",
                                "Guard trigger keywords and slash tokens with `_PATH_WORD_PRE`/`_PATH_WORD_POST` and `_SLASH_PRE`/`_SLASH_POST`.",
                            )
                            break

            if callable(pre_inv_fn):
                hint_headers = (
                    "[Harness Skill Hint]",
                    "[Harness Ecosystem Routing]",
                    "[Active Skill Hint]",
                    "[Ecosystem Routing Hint]",
                )
                env_keys = (
                    "HOME",
                    "XDG_STATE_HOME",
                    "XDG_DATA_HOME",
                    "PLUMB_GUARD_STATE_DIR",
                    "PLUMB_GUARD_DATA_DIR",
                    "PLUMB_GUARD_NOTIFY",
                    "PLUMB_GUARD_NO_TRAY",
                    "PLUMBWORK_SHARE_DIR",
                    "ANTIGRAVITY_STATE_DIR",
                    "ANTIGRAVITY_CONFIG_DIR",
                )
                saved_env = {k: os.environ.get(k) for k in env_keys}
                orig_mod_repo = getattr(hooks_mod, "REPO_ROOT", None)
                with tempfile.TemporaryDirectory(prefix="agy-p7-collision-") as tmp_col:
                    tmp_path = Path(tmp_col)
                    fake_home = tmp_path / "home"
                    fake_cfg = fake_home / ".gemini" / "config"
                    fake_state = tmp_path / "state"
                    fake_data = tmp_path / "data"
                    fake_ws = tmp_path / "ws"
                    fake_cfg.mkdir(parents=True, exist_ok=True)
                    fake_state.mkdir(parents=True, exist_ok=True)
                    fake_data.mkdir(parents=True, exist_ok=True)
                    fake_ws.mkdir(parents=True, exist_ok=True)
                    (fake_cfg / "GEMINI.md").write_text("# Test Constitution\n", encoding="utf-8")
                    try:
                        os.environ["HOME"] = str(fake_home)
                        os.environ["XDG_STATE_HOME"] = str(fake_state)
                        os.environ["XDG_DATA_HOME"] = str(fake_data)
                        os.environ["PLUMB_GUARD_STATE_DIR"] = str(fake_state)
                        os.environ["PLUMB_GUARD_DATA_DIR"] = str(fake_data)
                        os.environ["PLUMB_GUARD_NOTIFY"] = "off"
                        os.environ["PLUMB_GUARD_NO_TRAY"] = "1"
                        os.environ.pop("PLUMBWORK_SHARE_DIR", None)
                        os.environ["ANTIGRAVITY_STATE_DIR"] = str(fake_state)
                        os.environ["ANTIGRAVITY_CONFIG_DIR"] = str(fake_cfg)
                        if orig_mod_repo is not None:
                            hooks_mod.REPO_ROOT = self.repo_root  # type: ignore[attr-defined]
                        conv_idx = 0
                        for p_slug in sorted_probes:
                            for tmpl in (
                                f"Inspect src/{p_slug}/worker.py and check the return value.",
                                f"Open app/{p_slug}/runner.py and summarize its exports.",
                            ):
                                conv_idx += 1
                                res = pre_inv_fn(
                                    {"prompt": tmpl, "cwd": str(fake_ws), "conversation_id": f"p7-col-{conv_idx}"}
                                )
                                ctx_msg = self._extract_pre_invocation_text(res)
                                if any(hdr in ctx_msg for hdr in hint_headers):
                                    self._add(
                                        "CRITICAL",
                                        name,
                                        "guard/agy_hooks.py",
                                        f"Benign file-path prompt `{tmpl}` falsely triggered PreInvocation hint",
                                        "Add file-path boundary lookarounds (`_PATH_WORD_PRE`/`_PATH_WORD_POST`, `_SLASH_PRE`/`_SLASH_POST`) in guard/agy_hooks.py.",
                                    )
                                    break
                        res_plug = pre_inv_fn(
                            {
                                "prompt": "/rea inspect sample binary layout",
                                "cwd": str(fake_ws),
                                "conversation_id": "p7-plugin-check",
                            }
                        )
                        plug_msg = self._extract_pre_invocation_text(res_plug)
                        for m_pl in re.finditer(r"(plugins/[A-Za-z0-9_./-]+\.md)", plug_msg):
                            rel_pl = m_pl.group(1)
                            if not (fake_cfg / rel_pl).is_file() and not (self.repo_root / rel_pl).is_file():
                                self._add(
                                    "CRITICAL",
                                    name,
                                    "guard/agy_hooks.py",
                                    f"PreInvocation emitted a hint pointing to non-existent plugin file `{rel_pl}`",
                                    "Gate optional plugin hints with `_optional_plugin_skill_available` in guard/agy_hooks.py.",
                                )
                    finally:
                        if orig_mod_repo is not None:
                            hooks_mod.REPO_ROOT = orig_mod_repo  # type: ignore[attr-defined]
                        for k, v in saved_env.items():
                            if v is None:
                                os.environ.pop(k, None)
                            else:
                                os.environ[k] = v

        pos_clause_split = re.compile(
            r"(?i)\b(?:not\s+for\b|do\s+not\s+(?:use|co-load|invoke)\b|don't\s+use\s+(?:for|on|to|when)\b|skip\s+[^.;]{1,60}\bfor\b|never\s+(?:use|invoke)\s+to\b)"
        )
        all_skill_dirs: List[Tuple[str, Path]] = []
        if skills_dir.is_dir():
            all_skill_dirs.extend((p.name, p) for p in sorted(p for p in skills_dir.iterdir() if p.is_dir()))
        all_skill_dirs.extend((slug, sdir) for slug, sdir, _pack in plugin_skill_dirs)
        for skill_slug, d in all_skill_dirs:
            skill_file = d / "SKILL.md"
            if not skill_file.is_file():
                continue
            data, err = _load_yaml_frontmatter(skill_file.read_text(encoding="utf-8", errors="replace"))
            if err or not isinstance(data, dict):
                continue
            desc = data.get("description")
            if not isinstance(desc, str) or not desc.strip():
                continue
            if not self._NEGATIVE_TRIGGER_RE.search(desc):
                self._add(
                    "WARNING",
                    name,
                    self._rel(skill_file),
                    f"Skill '{skill_slug}' frontmatter description lacks an explicit negative trigger boundary ('Not for ...' / 'DO NOT ...' / 'Skip ...' / 'EXCLUSIVELY when ...')",
                    "Add a 'Not for ... (use <adjacent-skill>)' or 'DO NOT co-load/use when ...' clause to the YAML frontmatter description.",
                )
            if hint_map:
                if is_split and managed_skills is not None and skill_slug not in managed_skills:
                    continue
                if skill_slug not in hint_map:
                    self._add(
                        "WARNING",
                        name,
                        self._rel(skill_file),
                        f"Skill '{skill_slug}' is missing from SKILL_HINTS auto-routing table in guard/agy_hooks.py",
                        f"Register '{skill_slug}' in SKILL_HINTS inside guard/agy_hooks.py.",
                    )
                else:
                    candidate_rxs = [
                        cand_rx
                        for cand_name, (cand_rel, cand_rx) in hint_map.items()  # type: ignore[misc]
                        if cand_name == skill_slug or str(cand_rel).startswith(f"skills/{skill_slug}/")
                    ]
                    pos_desc = pos_clause_split.split(desc, maxsplit=1)[0]
                    for slash_cmd in sorted(set(re.findall(r"(?<![\w/.])(/[a-z][a-z0-9-]*)", pos_desc))):
                        if not any(cand_rx.search(slash_cmd) for cand_rx in candidate_rxs):  # type: ignore[union-attr]
                            self._add(
                                "WARNING",
                                name,
                                self._rel(skill_file),
                                f"Positive frontmatter slash trigger `{slash_cmd}` in '{skill_slug}' is not matched by SKILL_HINTS in guard/agy_hooks.py",
                                f"Add `{slash_cmd}` to the `{skill_slug}` trigger regex in guard/agy_hooks.py.",
                            )
                        path_probe = f"src{slash_cmd}/worker.py"
                        if any(cand_rx.search(path_probe) for cand_rx in candidate_rxs):  # type: ignore[union-attr]
                            self._add(
                                "WARNING",
                                name,
                                self._rel(skill_file),
                                f"Slash trigger `{slash_cmd}` in '{skill_slug}' lacks a left-side token boundary and false-triggers on file path `{path_probe}`",
                                "Guard slash commands in SKILL_HINTS with `(?:^|(?<=[\\s(\\[\\\"'«“]))` and right-side delimiter boundaries.",
                            )

    # ------------------------------------------------------------------
    # Pass 8
    # ------------------------------------------------------------------
    @staticmethod
    def _is_positive_int(value: object) -> bool:
        return isinstance(value, int) and not isinstance(value, bool) and value > 0

    @staticmethod
    def _has_symlink_segment(root: Path, rel_parts: Tuple[str, ...]) -> Optional[str]:
        """Checks every intermediate and leaf segment under root via os.lstat (no symlink traversal)."""
        cur = root
        for idx, part in enumerate(rel_parts):
            cur = cur / part
            try:
                st = os.lstat(cur)
            except OSError:
                return None
            if stat.S_ISLNK(st.st_mode):
                return "/".join(rel_parts[: idx + 1])
        return None

    @staticmethod
    def _read_regular_bytes_nofollow(
        path: Path, *, max_bytes: Optional[int] = None
    ) -> Tuple[Optional[bytes], Optional[str]]:
        flags = (
            os.O_RDONLY
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        try:
            fd = os.open(os.fspath(path), flags)
        except OSError as exc:
            return None, f"cannot open {path.name}: {exc}"
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return None, f"{path.name} is not a regular file"
            if max_bytes is not None and st.st_size > max_bytes:
                return None, f"{path.name} exceeds {max_bytes}-byte audit limit ({st.st_size} bytes)"
            chunks: List[bytes] = []
            total = 0
            while True:
                buf = os.read(fd, 65536)
                if not buf:
                    break
                total += len(buf)
                if max_bytes is not None and total > max_bytes:
                    return None, f"{path.name} exceeded {max_bytes}-byte audit limit while reading"
                chunks.append(buf)
            return b"".join(chunks), None
        except OSError as exc:
            return None, f"cannot read {path.name}: {exc}"
        finally:
            os.close(fd)

    @classmethod
    def _extract_top_level_int_constants(
        cls, py_path: Path, names: Set[str]
    ) -> Tuple[Optional[Dict[str, int]], Optional[str]]:
        """
        Single-read PEP 263 + AST extractor requiring each name in `names` to have
        exact binding/mutation count == 1 across the entire module and that single binding
        to be a top-level positive non-bool `ast.Constant(int)`.
        """
        raw, read_err = cls._read_regular_bytes_nofollow(py_path)
        if read_err is not None or raw is None:
            return None, read_err or f"cannot read {py_path.name}"
        try:
            enc, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
            source = raw.decode(enc)
            tree = ast.parse(source, filename=str(py_path))
        except (OSError, LookupError, UnicodeDecodeError, SyntaxError, ValueError, RecursionError) as exc:
            return None, f"cannot parse {py_path.name}: {exc}"

        top_nodes = {id(n) for n in tree.body}
        bind_counts: Dict[str, int] = {nm: 0 for nm in names}
        top_values: Dict[str, int] = {}

        def _collect_target_names(node: ast.AST) -> List[str]:
            if isinstance(node, ast.Name):
                return [node.id]
            if isinstance(node, (ast.Tuple, ast.List)):
                out: List[str] = []
                for elt in node.elts:
                    out.extend(_collect_target_names(elt))
                return out
            if isinstance(node, ast.Starred):
                return _collect_target_names(node.value)
            return []

        for node in ast.walk(tree):
            is_top = id(node) in top_nodes
            if isinstance(node, ast.Assign):
                all_targets: List[str] = []
                for tgt in node.targets:
                    all_targets.extend(_collect_target_names(tgt))
                for nm in all_targets:
                    if nm in names:
                        bind_counts[nm] += 1
                        if (
                            is_top
                            and len(node.targets) == 1
                            and isinstance(node.targets[0], ast.Name)
                            and isinstance(node.value, ast.Constant)
                            and cls._is_positive_int(node.value.value)
                        ):
                            top_values[nm] = node.value.value
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                nm = node.target.id
                if nm in names and node.value is not None:
                    bind_counts[nm] += 1
                    if is_top and isinstance(node.value, ast.Constant) and cls._is_positive_int(node.value.value):
                        top_values[nm] = node.value.value
            elif isinstance(node, ast.AugAssign):
                for nm in _collect_target_names(node.target):
                    if nm in names:
                        bind_counts[nm] += 1
            elif isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
                if node.target.id in names:
                    bind_counts[node.target.id] += 1
            elif isinstance(node, ast.Delete):
                for tgt in node.targets:
                    for nm in _collect_target_names(tgt):
                        if nm in names:
                            bind_counts[nm] += 1
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                for nm in _collect_target_names(node.target):
                    if nm in names:
                        bind_counts[nm] += 1
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if item.optional_vars is not None:
                        for nm in _collect_target_names(item.optional_vars):
                            if nm in names:
                                bind_counts[nm] += 1
            elif isinstance(node, ast.ExceptHandler) and node.name in names:
                bind_counts[node.name] += 1
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name in names:
                bind_counts[node.name] += 1
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    bound = alias.asname or alias.name.split(".", 1)[0]
                    if bound in names:
                        bind_counts[bound] += 1

        verified: Dict[str, int] = {}
        for nm in names:
            if bind_counts[nm] == 1 and nm in top_values:
                verified[nm] = top_values[nm]
            elif bind_counts[nm] > 1:
                return None, f"constant `{nm}` is rebound/mutated {bind_counts[nm]} times in {py_path.name} (must be a single top-level literal)"
        return verified, None

    def pass8_token_budgets(self) -> None:
        name = "Pass 8 (Token & Context Budgets)"
        # Only enforce repo-level token budgets inside a Plumbwork source checkout
        # (synthetic mini-repos and split installed roots without scripts/meta_audit.py skip cleanly).
        if not (self.repo_root / "scripts" / "meta_audit.py").is_file():
            return

        budget_rel = ".harness/token_budget.json"
        sym_seg = self._has_symlink_segment(self.repo_root, (".harness", "token_budget.json"))
        if sym_seg is not None:
            self._add(
                "CRITICAL",
                name,
                sym_seg,
                f"Symlinked segment `{sym_seg}` along `{budget_rel}` path inside source checkout.",
                "Replace symlinked `.harness` or `.harness/token_budget.json` with a regular directory/file.",
            )
            return

        budget_path = self.repo_root / ".harness" / "token_budget.json"
        if not budget_path.is_file():
            self._add(
                "CRITICAL",
                name,
                budget_rel,
                f"Missing token budget contract `{budget_rel}` inside source checkout.",
                "Create a regular `.harness/token_budget.json` capping all skills/ and agents/ Markdown files, workflows, and runtime_caps.",
            )
            return

        raw_budget, read_err = self._read_regular_bytes_nofollow(budget_path)
        if read_err is not None or raw_budget is None:
            self._add("CRITICAL", name, budget_rel, f"Failed to read `{budget_rel}`: {read_err}", "Ensure `.harness/token_budget.json` is a readable regular file.")
            return
        try:
            budget = json.loads(raw_budget.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            self._add(
                "CRITICAL",
                name,
                budget_rel,
                f"Failed to parse `{budget_rel}`: {exc}",
                "Fix the JSON syntax in `.harness/token_budget.json`.",
            )
            return

        if not isinstance(budget, dict):
            self._add("CRITICAL", name, budget_rel, "Root of `.harness/token_budget.json` must be a JSON object.", "Rewrite as a JSON object.")
            return

        schema_ver = budget.get("schema_version")
        if type(schema_ver) is not int or schema_ver != 1:
            self._add(
                "CRITICAL",
                name,
                budget_rel,
                f"Unsupported or missing `schema_version` in `{budget_rel}`: {schema_ver!r} (expected integer 1).",
                "Set `\"schema_version\": 1` in `.harness/token_budget.json`.",
            )
            if schema_ver is not None:
                return

        files_cfg = budget.get("files")
        workflows_cfg = budget.get("workflows")
        runtime_cfg = budget.get("runtime_caps")
        if not isinstance(files_cfg, dict):
            self._add("CRITICAL", name, budget_rel, "Missing or invalid `files` mapping in `.harness/token_budget.json`.", "Provide a `files` dict of rel_path -> positive int byte cap.")
            return
        if not isinstance(workflows_cfg, dict):
            self._add("CRITICAL", name, budget_rel, "Missing or invalid `workflows` mapping in `.harness/token_budget.json`.", "Provide a `workflows` dict of workflow -> {loads, max_bytes}.")
            return
        if not isinstance(runtime_cfg, dict):
            self._add("CRITICAL", name, budget_rel, "Missing or invalid `runtime_caps` mapping in `.harness/token_budget.json`.", "Provide a `runtime_caps` dict for Stop-gate UI feedback caps.")
            return

        # 1. Discover all regular .md files under skills/ and agents/ (fail CRITICAL on symlinks or walk errors)
        discovered: Dict[str, int] = {}
        walk_errors: List[str] = []

        def _on_walk_error(exc: OSError) -> None:
            walk_errors.append(str(exc))

        for top in ("skills", "agents"):
            top_dir = self.repo_root / top
            if top_dir.is_symlink():
                self._add("CRITICAL", name, top, f"Top-level directory `{top}/` is a symlink inside source checkout.", f"Replace symlink `{top}/` with a real directory.")
                continue
            if not top_dir.is_dir():
                self._add("CRITICAL", name, top, f"Required directory `{top}/` is missing inside source checkout.", f"Restore `{top}/`.")
                continue
            for dirpath, dirnames, filenames in os.walk(top_dir, followlinks=False, onerror=_on_walk_error):
                cur = Path(dirpath)
                kept_dirs: List[str] = []
                for d in sorted(dirnames):
                    if d in SKIP_DIRS:
                        continue
                    sub = cur / d
                    if sub.is_symlink():
                        rel_sub = sub.relative_to(self.repo_root).as_posix()
                        self._add("CRITICAL", name, rel_sub, f"Symlinked directory `{rel_sub}` under `{top}/` bypasses token-budget scanning.", f"Remove symlink `{rel_sub}`.")
                        continue
                    kept_dirs.append(d)
                dirnames[:] = kept_dirs
                for fname in sorted(filenames):
                    if not fname.endswith(".md"):
                        continue
                    fp = cur / fname
                    rel = fp.relative_to(self.repo_root).as_posix()
                    if fp.is_symlink():
                        self._add("CRITICAL", name, rel, f"Symlinked Markdown file `{rel}` under `{top}/` is prohibited.", f"Replace symlink `{rel}` with a regular file.")
                        continue
                    try:
                        st = os.lstat(fp)
                    except OSError as exc:
                        self._add("CRITICAL", name, rel, f"Could not stat `{rel}`: {exc}", "Verify file permissions.")
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        self._add("CRITICAL", name, rel, f"Non-regular Markdown entry `{rel}` under `{top}/` is prohibited.", f"Replace `{rel}` with a regular file.")
                        continue
                    discovered[rel] = st.st_size

        for werr in walk_errors:
            self._add("CRITICAL", name, budget_rel, f"Directory walk error while scanning skills/ and agents/: {werr}", "Fix directory permissions under skills/ and agents/.")

        # Validate per-file caps and Antigravity host ceilings (ADR-0026):
        #   - skills/*/SKILL.md UTF-8 body (post-frontmatter, raw bytes) <= MAX_SKILL_BODY_BYTES (24,000)
        #   - skills/*/references/**/*.md raw UTF-8 file & configured cap <= MAX_REFERENCE_FILE_BYTES (46,080)
        for rel, cap in sorted(files_cfg.items()):
            if not isinstance(rel, str) or not self._is_positive_int(cap):
                self._add(
                    "CRITICAL",
                    name,
                    budget_rel,
                    f"Invalid per-file byte cap for `{rel}`: {cap!r} (must be a positive non-bool integer).",
                    "Set a positive integer UTF-8 byte cap in `.harness/token_budget.json`.",
                )
                continue
            if rel not in discovered:
                self._add(
                    "WARNING",
                    name,
                    budget_rel,
                    f"Stale token budget entry `{rel}` does not match any Markdown file under skills/ or agents/.",
                    f"Remove stale `{rel}` from `.harness/token_budget.json` or restore the file.",
                )
            elif rel.startswith("skills/") and "/references/" in rel and cap > MAX_REFERENCE_FILE_BYTES:
                self._add(
                    "CRITICAL",
                    name,
                    budget_rel,
                    f"Reference cap for `{rel}` ({cap} bytes) exceeds Antigravity's {MAX_REFERENCE_FILE_BYTES}-byte single-read ceiling.",
                    f"Lower `{rel}` cap in `.harness/token_budget.json` to <= {MAX_REFERENCE_FILE_BYTES} bytes and split oversized references.",
                )

        from porter.frontmatter import FrontmatterError as _FmError, parse_frontmatter as _parse_fm

        for rel, size in sorted(discovered.items()):
            if rel not in files_cfg:
                self._add(
                    "CRITICAL",
                    name,
                    rel,
                    f"`{rel}` ({size} bytes) has no cap in `{budget_rel}`.",
                    f"Add an intentional byte cap for `{rel}` in `.harness/token_budget.json`.",
                )
                continue
            cap = files_cfg[rel]
            if self._is_positive_int(cap) and size > cap:
                self._add(
                    "CRITICAL",
                    name,
                    rel,
                    f"`{rel}` is {size} UTF-8 bytes, exceeding its {cap}-byte budget cap (+{size - cap} bytes).",
                    f"Trim `{rel}` or deliberately raise its cap in `.harness/token_budget.json` with rationale.",
                )
            if rel.startswith("skills/") and rel.endswith("/SKILL.md") and rel.count("/") == 2:
                raw_sk, sk_err = self._read_regular_bytes_nofollow(
                    self.repo_root / rel,
                    max_bytes=2 * 1024 * 1024,
                )
                if sk_err is not None or raw_sk is None:
                    self._add(
                        "CRITICAL",
                        name,
                        rel,
                        f"Failed to read `{rel}` for 24 KB body ceiling check: {sk_err}",
                        f"Ensure `{rel}` is a readable regular UTF-8 file.",
                    )
                else:
                    try:
                        raw_sk_text = raw_sk.decode("utf-8")
                        stripped_bom = raw_sk_text[1:] if raw_sk_text.startswith("\ufeff") else raw_sk_text
                        if stripped_bom.startswith("---"):
                            fm_meta, _sk_body_norm = _parse_fm(raw_sk_text)
                            if not isinstance(fm_meta, dict) or not fm_meta.get("name"):
                                raise _FmError("missing or incomplete YAML frontmatter (`name` required)")
                            fm_match = re.match(
                                r"^\ufeff?---[ \t]*\r?\n.*?\r?\n---[ \t]*(?:\r?\n|$)",
                                raw_sk_text,
                                re.DOTALL,
                            )
                            if fm_match is None:
                                raise _FmError("could not locate closing frontmatter delimiter")
                            body_bytes = len(raw_sk_text[fm_match.end():].encode("utf-8"))
                        else:
                            # Pass 1 enforces YAML frontmatter presence; when frontmatter is absent
                            # (e.g. standalone Pass 8 checks), measure the entire UTF-8 file as body.
                            body_bytes = len(raw_sk)
                    except (UnicodeDecodeError, _FmError) as exc:
                        self._add(
                            "CRITICAL",
                            name,
                            rel,
                            f"Invalid UTF-8 or frontmatter in `{rel}` during Pass 8 body ceiling check: {exc}",
                            f"Fix UTF-8 encoding and YAML frontmatter delimiters in `{rel}`.",
                        )
                    else:
                        if body_bytes > MAX_SKILL_BODY_BYTES:
                            self._add(
                                "CRITICAL",
                                name,
                                rel,
                                f"`{rel}` body is {body_bytes} UTF-8 bytes, exceeding Antigravity's {MAX_SKILL_BODY_BYTES}-byte skill-body ceiling (+{body_bytes - MAX_SKILL_BODY_BYTES} bytes).",
                                f"Extract deep tables/examples from `{rel}` into `references/` so the body stays <= {MAX_SKILL_BODY_BYTES} UTF-8 bytes.",
                            )
            elif rel.startswith("skills/") and "/references/" in rel and size > MAX_REFERENCE_FILE_BYTES:
                self._add(
                    "CRITICAL",
                    name,
                    rel,
                    f"Reference `{rel}` is {size} UTF-8 bytes, exceeding Antigravity's {MAX_REFERENCE_FILE_BYTES}-byte single-read ceiling (+{size - MAX_REFERENCE_FILE_BYTES} bytes).",
                    f"Split `{rel}` into focused reference files each <= {MAX_REFERENCE_FILE_BYTES} UTF-8 bytes.",
                )

        # 2. Validate pre-edit workflow combination caps
        for wname, wcfg in sorted(workflows_cfg.items()):
            if not isinstance(wcfg, dict):
                self._add("CRITICAL", name, budget_rel, f"Workflow `{wname}` must be an object with `loads` and `max_bytes`.", "Fix workflow entry schema.")
                continue
            loads = wcfg.get("loads")
            max_bytes = wcfg.get("max_bytes")
            if not isinstance(loads, list) or not loads or not all(isinstance(x, str) and x for x in loads):
                self._add("CRITICAL", name, budget_rel, f"Workflow `{wname}` has invalid `loads` list.", "Provide a non-empty list of repo-relative Markdown paths.")
                continue
            if not self._is_positive_int(max_bytes):
                self._add("CRITICAL", name, budget_rel, f"Workflow `{wname}` has invalid `max_bytes`: {max_bytes!r}.", "Set a positive integer `max_bytes`.")
                continue
            missing = [p for p in loads if p not in discovered]
            if missing:
                self._add(
                    "CRITICAL",
                    name,
                    budget_rel,
                    f"Workflow `{wname}` references missing/uncapped file(s): {', '.join(missing)}.",
                    "Update `loads` in `.harness/token_budget.json` to reference valid skills/ or agents/ Markdown files.",
                )
                continue
            total = sum(discovered[p] for p in loads)
            if total > max_bytes:
                self._add(
                    "CRITICAL",
                    name,
                    budget_rel,
                    f"Workflow `{wname}` loads {total} UTF-8 bytes ({' + '.join(loads)}), exceeding its {max_bytes}-byte cap.",
                    f"Slim one of the files in workflow `{wname}` or deliberately raise `max_bytes` in `.harness/token_budget.json`.",
                )

        # 3. Validate runtime Stop-gate UI feedback caps against guard/hooks/stop_gate.py
        req_caps = {
            "stop_gate_ui_max_findings_per_file": "_STOP_GATE_UI_MAX_FINDINGS_PER_FILE",
            "stop_gate_ui_finding_max_bytes": "_STOP_GATE_UI_FINDING_MAX_BYTES",
        }
        valid_caps = True
        for key in req_caps:
            if not self._is_positive_int(runtime_cfg.get(key)):
                self._add(
                    "CRITICAL",
                    name,
                    budget_rel,
                    f"`runtime_caps.{key}` must be a positive non-bool integer (got {runtime_cfg.get(key)!r}).",
                    f"Set `runtime_caps.{key}` in `.harness/token_budget.json`.",
                )
                valid_caps = False
        if not valid_caps:
            return

        sg_sym = self._has_symlink_segment(self.repo_root, ("guard", "hooks", "stop_gate.py"))
        if sg_sym is not None:
            self._add(
                "CRITICAL",
                name,
                sg_sym,
                f"Symlinked segment `{sg_sym}` along `guard/hooks/stop_gate.py` path.",
                "Replace symlinked segment with a real directory/file.",
            )
            return

        stop_gate_path = self.repo_root / "guard" / "hooks" / "stop_gate.py"
        if not stop_gate_path.is_file():
            self._add(
                "CRITICAL",
                name,
                "guard/hooks/stop_gate.py",
                "Cannot verify Stop-gate UI feedback runtime_caps: `guard/hooks/stop_gate.py` is missing.",
                "Restore `guard/hooks/stop_gate.py`.",
            )
            return
        consts, parse_err = self._extract_top_level_int_constants(stop_gate_path, set(req_caps.values()))
        if parse_err is not None or consts is None:
            self._add(
                "CRITICAL",
                name,
                "guard/hooks/stop_gate.py",
                f"Failed to verify `guard/hooks/stop_gate.py` runtime_caps: {parse_err}",
                "Fix syntax errors or constant rebindings in `guard/hooks/stop_gate.py`.",
            )
            return
        for key, const_name in req_caps.items():
            cap_val = runtime_cfg[key]
            actual_val = consts.get(const_name)
            if actual_val is None or actual_val <= 0:
                self._add(
                    "CRITICAL",
                    name,
                    "guard/hooks/stop_gate.py",
                    f"Missing or non-literal constant `{const_name}` in `guard/hooks/stop_gate.py` (required by `runtime_caps.{key}`).",
                    f"Define a single top-level `{const_name} = {cap_val}` in `guard/hooks/stop_gate.py`.",
                )
            elif actual_val > cap_val:
                self._add(
                    "CRITICAL",
                    name,
                    "guard/hooks/stop_gate.py",
                    f"`{const_name}` is {actual_val}, exceeding `.harness/token_budget.json` `runtime_caps.{key}` ({cap_val}).",
                    f"Reduce `{const_name}` to <= {cap_val} or update `.harness/token_budget.json` intentionally.",
                )


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="meta_audit", description="Meta-Consistency & Self-Audit Engine for Plumbwork")
    parser.add_argument("--all", action="store_true", help="Run all passes (default)")
    parser.add_argument("--pass", dest="passes", type=int, action="append", choices=range(1, 9), help="Run only pass N (repeatable)")
    parser.add_argument("--strict", action="store_true", help="Fail on WARNING findings too")
    parser.add_argument("--json", action="store_true", help="Output findings as structured JSON")
    parser.add_argument("--root", help="Harness root to audit (default: this repository)")
    args = parser.parse_args(argv)

    engine = MetaAuditEngine(repo_root=Path(args.root) if args.root else None)
    if args.passes:
        engine.findings = []
        for n in sorted(set(args.passes)):
            engine.run_pass(n)
        findings = engine.findings
    else:
        findings = engine.run_all_passes()

    criticals = [f for f in findings if f.severity == "CRITICAL"]
    warnings = [f for f in findings if f.severity == "WARNING"]
    infos = [f for f in findings if f.severity == "INFO"]
    failed = bool(criticals) or (args.strict and bool(warnings))

    if args.json:
        print(json.dumps({
            "is_valid": not failed,
            "total_findings": len(findings),
            "critical_count": len(criticals),
            "warning_count": len(warnings),
            "info_count": len(infos),
            "findings": [f.to_dict() for f in findings],
        }, indent=2))
        return 1 if failed else 0

    print("=" * 64)
    print("    Plumbwork - Meta-Audit & Self-Check    ")
    print("=" * 64)
    print(f"Target Repository: {engine.repo_root}")
    print(f"Results          : {len(criticals)} Critical, {len(warnings)} Warnings, {len(infos)} Info")
    print("-" * 64)
    for f in findings:
        print(f"[{f.severity}] {f.pass_name} -> {f.target}")
        print(f"   Message : {f.message}")
        print(f"   Fix     : {f.suggested_fix}")
        print("-" * 64)
    if failed:
        print("[FAIL] Meta-consistency violations detected. Blocking delivery.")
        return 1
    print("[PASS] Harness meta-consistency checks passed." + (" (with notices)" if findings else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
