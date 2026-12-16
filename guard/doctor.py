"""
guard/doctor.py — Health diagnosis for an environment's governance scope (headless, testable).
Part of Plumbwork (https://github.com/tozhax/plumbwork)
Zero external dependencies: uses strictly the Python standard library.

The CLI (`plumb-guard doctor`) only renders a DoctorReport; the checks live here so they can
be exercised without a terminal.
"""

from __future__ import annotations

import errno
import json
import os
import re
import shutil
import stat
import tempfile
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from guard.environment import (
    CONSTITUTION_RULE_REL,
    LEGACY_HARNESS_SKILL_SLUGS,
    AgentEnvironment,
    EnvironmentRegistry,
    RegistryError,
    is_harness_plugin_dir,
    is_legacy_harness_skill_dir,
    read_install_receipt,
)
from guard.integrity import FileIntegrityMonitor, IntegrityReport
from guard.notifier import load_settings
from guard.paths import (
    config_dir,
    data_dir,
    move_aside,
    read_json,
    read_regular_file_nofollow,
    state_dir,
    windows_launcher_dir,
)
from guard.plugins import HARNESS_PLUGIN_NAMES


def recover_or_load_registry(
    config_path: Optional[Path] = None,
    *,
    recover: bool = False,
    os_adapter=None,
) -> Tuple[EnvironmentRegistry, Optional[Path]]:
    """Loads EnvironmentRegistry; when `recover=True` and corrupt, quarantines via `move_aside` and re-initializes."""
    try:
        return EnvironmentRegistry(config_path=config_path, os_adapter=os_adapter), None
    except RegistryError as orig_err:
        if not recover:
            raise
        reg_path = Path(config_path).resolve() if config_path is not None else (state_dir() / "environments.json")
        legacy_path = Path.home() / ".gemini" / ".environments.json"
        target = reg_path if os.path.lexists(reg_path) else (legacy_path if os.path.lexists(legacy_path) else reg_path)
        if os.path.lexists(target) and not os.path.islink(target):
            try:
                os.chmod(target, 0o600)
            except OSError:
                pass
        quarantined = move_aside(target, tag="corrupt")
        if quarantined is None and os.path.lexists(target):
            raise orig_err
        reg = EnvironmentRegistry(config_path=config_path, os_adapter=os_adapter)
        reg.save()
        return reg, quarantined


@dataclass
class DoctorReport:
    env: AgentEnvironment
    root: Path
    monitor: FileIntegrityMonitor
    issues: List[str]
    report: IntegrityReport
    warnings: List[str] = field(default_factory=list)
    infos: List[str] = field(default_factory=list)

    @property
    def healthy(self) -> bool:
        return not self.issues and self.report.is_intact and not self.warnings


def world_writable_ancestors(path: Path, depth: int = 3) -> List[str]:
    """Ancestors (up to `depth`) that any local user may write to (sticky dirs such as /tmp excluded)."""
    if os.name == "nt":
        return []  # st_mode carries no ACL information on Windows; every path would look world-writable
    found = []
    current = Path(os.path.realpath(path))
    for _ in range(depth + 1):
        try:
            mode = os.stat(current).st_mode
            # Sticky world-writable dirs (/tmp) do not let other users replace our entries.
            if mode & stat.S_IWOTH and not mode & stat.S_ISVTX:
                found.append(str(current))
        except OSError:
            break
        if current.parent == current:
            break
        current = current.parent
    return found


def grant_statistics(config_json: Path) -> Optional[dict]:
    """Counts risky permission grants WITHOUT printing their contents."""
    try:
        data = json.loads(config_json.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    user_settings = data.get("userSettings")
    if user_settings is None:
        user_settings = {}
    elif not isinstance(user_settings, dict):
        return None
    grants = user_settings.get("globalPermissionGrants")
    if grants is None:
        grants = {}
    elif not isinstance(grants, dict):
        return None
    allow = grants.get("allow")
    if allow is None:
        allow = []
    elif not isinstance(allow, list):
        return None
    entries = [e if isinstance(e, str) else json.dumps(e) for e in allow]
    governance_markers = (".gemini/config", ".gemini/plumbwork", ".gemini/antigravity-harness")
    return {
        "total": len(entries),
        "governance_writes": sum(1 for e in entries if e.startswith("write_file") and any(m in e for m in governance_markers)),
        "secret_like": sum(1 for e in entries if re.search(r"(token|api[_-]?key|secret|password)=", e, re.I)),
        "unsandboxed": sum(1 for e in entries if e.startswith("unsandboxed")),
        "oversized": sum(1 for e in entries if len(e) > 500),
    }


_HOOK_SCRIPT_SUFFIXES = (".py", ".sh", ".mjs", ".js", ".cjs", ".ps1", ".bat", ".cmd")
_SCRIPT_INTERPRETERS = frozenset({"python", "python3", "py", "node", "bash", "sh", "zsh", "dash", "pwsh", "powershell"})


def _iter_hook_commands(node: object) -> List[str]:
    cmds: List[str] = []
    if isinstance(node, dict):
        cmd = node.get("command")
        if isinstance(cmd, str) and cmd.strip():
            cmds.append(cmd.strip())
        for v in node.values():
            cmds.extend(_iter_hook_commands(v))
    elif isinstance(node, list):
        for item in node:
            cmds.extend(_iter_hook_commands(item))
    return cmds


def _has_disabled_flag(node: object) -> bool:
    if isinstance(node, dict):
        if node.get("enabled") is False:
            return True
        return any(_has_disabled_flag(v) for v in node.values())
    if isinstance(node, list):
        return any(_has_disabled_flag(item) for item in node)
    return False


def _extract_hook_executable(tokens: List[str]) -> Tuple[Optional[str], int, List[str]]:
    """
    Returns `(executable, next_index, effective_tokens)`, skipping leading `env` wrappers
    (including `/usr/bin/env` and `-S <split-string>`) and `VAR=val` assignments.
    """
    eff_tokens = list(tokens)
    idx = 0
    while idx < len(eff_tokens):
        tok = eff_tokens[idx].strip("\"'")
        if not tok:
            idx += 1
            continue
        if Path(tok).name.lower() == "env" and idx + 1 < len(eff_tokens):
            idx += 1
            while idx < len(eff_tokens) and eff_tokens[idx].startswith("-"):
                flag = eff_tokens[idx]
                if flag in ("-S", "--split-string") and idx + 1 < len(eff_tokens):
                    raw_s = eff_tokens[idx + 1]
                    try:
                        import shlex as _shlex

                        sub_toks = _shlex.split(raw_s, posix=(os.name != "nt"))
                    except ValueError:
                        sub_toks = raw_s.split()
                    eff_tokens = eff_tokens[:idx] + sub_toks + eff_tokens[idx + 2 :]
                    continue
                if flag.startswith("--split-string="):
                    raw_s = flag.split("=", 1)[1]
                    try:
                        import shlex as _shlex

                        sub_toks = _shlex.split(raw_s, posix=(os.name != "nt"))
                    except ValueError:
                        sub_toks = raw_s.split()
                    eff_tokens = eff_tokens[:idx] + sub_toks + eff_tokens[idx + 1 :]
                    continue
                idx += 2 if flag in ("-u", "-C", "--unset", "--chdir") and idx + 1 < len(eff_tokens) else 1
            continue
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok):
            idx += 1
            continue
        return tok, idx + 1, eff_tokens
    return None, len(eff_tokens), eff_tokens


def _is_path_like_token(tok: str) -> bool:
    return (
        "/" in tok
        or "\\" in tok
        or tok.startswith(".")
        or tok.startswith("~")
        or (len(tok) >= 2 and tok[1] == ":")
    )


def _hook_executable_exists(exe: str, root: Path) -> bool:
    expanded = os.path.expanduser(exe)
    if _is_path_like_token(exe):
        exe_path = Path(expanded)
        if not exe_path.is_absolute():
            exe_path = root / exe_path
        if not exe_path.is_file():
            return False
        if os.name != "nt" and not os.access(exe_path, os.X_OK):
            return False
        return True
    if shutil.which(expanded):
        return True
    if os.name == "nt" and expanded == "python3":
        return bool(shutil.which("python") or shutil.which("py"))
    return False


def _collect_native_deny_rules(root: Path, warnings: Optional[List[str]] = None) -> List[str]:
    """Reads native Antigravity `deny` rules from App `config.json` and CLI `settings.json`."""
    entries: List[str] = []
    for cfg_path, check_global_grants in (
        (root / "config.json", True),
        (root.parent / "antigravity-cli" / "settings.json", False),
    ):
        if not cfg_path.is_file():
            continue
        raw_data = read_json(cfg_path, default=None)
        if raw_data is None:
            if warnings is not None:
                warnings.append(f"Native Antigravity settings file {cfg_path} could not be parsed as valid JSON.")
            continue
        if not isinstance(raw_data, dict):
            continue
        if check_global_grants:
            user_settings = raw_data.get("userSettings")
            if isinstance(user_settings, dict):
                grants = user_settings.get("globalPermissionGrants")
                if isinstance(grants, dict) and isinstance(grants.get("deny"), list):
                    entries.extend(str(e) for e in grants["deny"] if isinstance(e, str))
        perms = raw_data.get("permissions")
        if isinstance(perms, dict) and isinstance(perms.get("deny"), list):
            entries.extend(str(e) for e in perms["deny"] if isinstance(e, str))
    return entries


def _check_native_deny_rules(root: Path, infos: List[str], warnings: Optional[List[str]] = None) -> None:
    """Recommends native Antigravity `deny` rules (`plumb-guard unlock`, `--no-verify`) as INFO."""
    deny_entries = _collect_native_deny_rules(root, warnings=warnings)
    lowered = [e.lower() for e in deny_entries]
    has_unlock_deny = any("plumb-guard" in e and "unlock" in e for e in lowered)
    has_no_verify_deny = any("--no-verify" in e for e in lowered)
    missing_recs: List[str] = []
    if not has_unlock_deny:
        missing_recs.append("'plumb-guard unlock' (e.g. command(plumb-guard unlock))")
    if not has_no_verify_deny:
        missing_recs.append("'--no-verify' (e.g. command(regex:.*--no-verify.*))")
    if missing_recs:
        infos.append(
            "Native Antigravity deny rules recommended for defense-in-depth (in config.json "
            "userSettings.globalPermissionGrants.deny or ~/.gemini/antigravity-cli/settings.json "
            f"permissions.deny): {', '.join(missing_recs)}."
        )
    else:
        infos.append("Native Antigravity deny rules cover 'plumb-guard unlock' and '--no-verify'.")


def _is_harness_contrast_mcp_arg(arg: str, root: Optional[Path] = None) -> bool:
    from guard.environment import (
        RELOCATED_SKILL_SCRIPTS,
        is_harness_plugin_dir,
        is_legacy_harness_skill_dir,
    )
    from guard.plugins import PLUGIN_CATALOG

    ui_spec = PLUGIN_CATALOG.get("ui-refinery")
    canonical = (
        ui_spec.mcp_script_rel
        if (ui_spec and ui_spec.mcp_script_rel)
        else "skills/ui-refinery/scripts/contrast-mcp.py"
    )
    suffixes = {canonical.lower(), f"plugins/ui-refinery/{canonical}".lower()}
    for old_rel, new_rel in RELOCATED_SKILL_SCRIPTS.items():
        if new_rel == canonical:
            old_parts = old_rel.split("/")
            if root is not None and len(old_parts) >= 2 and old_parts[0] == "skills":
                old_dir = root / "skills" / old_parts[1]
                if os.path.lexists(old_dir) and not is_legacy_harness_skill_dir(old_dir):
                    continue
            suffixes.add(old_rel.lower())
    # Detect stale v2.4.0 contrast-mcp.py entries without falsely flagging third-party antislop installs
    legacy_skill_dir = (root / "skills" / "antislop") if root is not None else None
    if legacy_skill_dir is None or not os.path.lexists(legacy_skill_dir) or is_legacy_harness_skill_dir(legacy_skill_dir):
        suffixes.add("skills/antislop/scripts/contrast-mcp.py")
    legacy_plug_dir = (root / "plugins" / "antislop") if root is not None else None
    if legacy_plug_dir is None or not os.path.lexists(legacy_plug_dir) or is_harness_plugin_dir(
        legacy_plug_dir, expected_pack="antislop", allow_legacy_names=True
    ):
        suffixes.add("plugins/antislop/skills/antislop/scripts/contrast-mcp.py")
    norm = arg.strip().replace("\\", "/").lower()
    return any(norm == sfx or norm.endswith("/" + sfx) for sfx in suffixes)


_MAX_PLUGIN_MANIFEST_BYTES = 256 * 1024


def _strip_jsonc(raw: str) -> str:
    """Strips JSONC `//` / `/* */` comments and trailing commas outside string literals."""
    if raw.startswith("\ufeff"):
        raw = raw[1:]
    out: List[str] = []
    i = 0
    n = len(raw)
    in_str = False
    while i < n:
        ch = raw[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(raw[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt == "/":
                i += 2
                while i < n and raw[i] not in ("\n", "\r"):
                    i += 1
                continue
            if nxt == "*":
                end = raw.find("*/", i + 2)
                if end == -1:
                    raise ValueError("Unterminated block comment")
                out.append(" ")
                i = end + 2
                continue
        out.append(ch)
        i += 1

    no_comments = "".join(out)
    cleaned: List[str] = []
    i = 0
    m = len(no_comments)
    in_str = False
    prev_sig: Optional[str] = None
    while i < m:
        ch = no_comments[i]
        if in_str:
            cleaned.append(ch)
            if ch == "\\" and i + 1 < m:
                cleaned.append(no_comments[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
                prev_sig = '"'
            i += 1
            continue
        if ch == '"':
            in_str = True
            cleaned.append(ch)
            i += 1
            continue
        if ch == ",":
            if prev_sig not in (None, "[", "{", ",", ":"):
                j = i + 1
                while j < m and no_comments[j] in (" ", "\t", "\r", "\n"):
                    j += 1
                if j < m and no_comments[j] in ("}", "]"):
                    i += 1
                    continue
            cleaned.append(ch)
            prev_sig = ","
            i += 1
            continue
        cleaned.append(ch)
        if ch not in (" ", "\t", "\r", "\n"):
            prev_sig = ch
        i += 1
    return "".join(cleaned)


def _read_plugin_manifest_jsonc(
    manifest_path: Path,
    warnings: List[str],
    *,
    dir_fd: Optional[int] = None,
    display_path: Optional[Path] = None,
) -> Tuple[str, Optional[dict]]:
    """Safely reads a regular non-symlink `plugin.json` (<= 256 KiB) with JSONC support."""
    shown = display_path or manifest_path
    status, raw_bytes, detail = read_regular_file_nofollow(
        manifest_path,
        max_bytes=_MAX_PLUGIN_MANIFEST_BYTES,
        dir_fd=dir_fd,
    )
    if status == "missing":
        return "missing", None
    if status == "symlink":
        warnings.append(f"Refusing symlinked plugin manifest {shown}; skipped duplicate-name check.")
        return "invalid", None
    if status == "not_regular":
        warnings.append(f"Plugin manifest {shown} is not a regular file; skipped duplicate-name check.")
        return "invalid", None
    if status == "oversized":
        warnings.append(
            f"Plugin manifest {shown} exceeds 256 KiB size limit ({detail}); skipped duplicate-name check."
        )
        return "invalid", None
    if status != "ok" or raw_bytes is None:
        warnings.append(f"Could not read plugin manifest {shown} ({detail}).")
        return "invalid", None

    try:
        data = json.loads(_strip_jsonc(raw_bytes.decode("utf-8")))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        warnings.append(f"Plugin manifest {shown} is not valid JSON/JSONC ({exc}).")
        return "invalid", None

    if not isinstance(data, dict):
        warnings.append(f"Plugin manifest {shown} root must be a JSON object.")
        return "invalid", None
    return "ok", data


def _check_plugin_name_collisions(plugins_dir: Path, pack_dirs: List[Path], warnings: List[str]) -> None:
    """Warns when two or more plugin directories resolve to the same case-insensitive `plugin.json['name']`."""
    by_name: Dict[str, List[Tuple[str, str]]] = {}
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    use_dir_fd = hasattr(os, "O_DIRECTORY") and os.name != "nt"
    plugins_fd: Optional[int] = None
    if use_dir_fd:
        try:
            plugins_fd = os.open(os.fspath(plugins_dir), dir_flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                warnings.append(f"Refusing symlinked plugins directory {plugins_dir}; skipped duplicate-name check.")
            else:
                warnings.append(f"Could not open plugins directory {plugins_dir} ({exc}); skipped duplicate-name check.")
            return
    try:
        for pack_dir in pack_dirs:
            manifest_path = pack_dir / "plugin.json"
            if plugins_fd is not None:
                pack_fd = -1
                try:
                    pack_fd = os.open(pack_dir.name, dir_flags, dir_fd=plugins_fd)
                    status, data = _read_plugin_manifest_jsonc(
                        Path("plugin.json"),
                        warnings,
                        dir_fd=pack_fd,
                        display_path=manifest_path,
                    )
                except (FileNotFoundError, NotADirectoryError):
                    continue
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        warnings.append(f"Refusing symlinked plugin directory {pack_dir}; skipped duplicate-name check.")
                    else:
                        warnings.append(f"Could not inspect plugin directory {pack_dir} ({exc}).")
                    continue
                finally:
                    if pack_fd >= 0:
                        try:
                            os.close(pack_fd)
                        except OSError:
                            pass
            else:
                status, data = _read_plugin_manifest_jsonc(manifest_path, warnings)
            if status != "ok" or data is None:
                continue
            if "name" not in data:
                resolved_name = pack_dir.name
            else:
                raw_name = data["name"]
                if not isinstance(raw_name, str):
                    warnings.append(
                        f"Plugin manifest {manifest_path} has non-string 'name' ({type(raw_name).__name__}); "
                        "skipped duplicate-name check."
                    )
                    continue
                stripped = raw_name.strip()
                resolved_name = stripped if stripped else pack_dir.name
            by_name.setdefault(resolved_name.lower(), []).append((pack_dir.name, resolved_name))
    finally:
        if plugins_fd is not None:
            try:
                os.close(plugins_fd)
            except OSError:
                pass

    for key in sorted(by_name):
        entries = by_name[key]
        if len(entries) >= 2:
            locs = ", ".join(f"plugins/{dirname} (name='{raw}')" for dirname, raw in entries)
            warnings.append(
                f"Duplicate plugin.json 'name' collision for '{key}': {locs}. "
                f"Remove or rename the duplicate directory under {plugins_dir} so each plugin declares a unique 'name'."
            )


def _check_hybrid_plugins(root: Path, warnings: List[str], infos: List[str]) -> None:
    """Detects duplicate plugin names, duplicate skill shadowing, stale global contrast-mcp.py collisions, and emits optional `agy plugin` INFO."""
    plugins_dir = root / "plugins"
    try:
        if os.path.islink(plugins_dir) or not plugins_dir.is_dir():
            return
    except OSError as exc:
        warnings.append(f"Could not inspect plugins directory {plugins_dir} ({exc}); hybrid diagnostics incomplete.")
        return

    installed_harness_packs: List[str] = []
    valid_pack_dirs: List[Path] = []
    duplicates: List[Tuple[str, str]] = []
    skills_dir = root / "skills"
    try:
        check_skills = skills_dir.is_dir() and not os.path.islink(skills_dir)
    except OSError as exc:
        warnings.append(f"Could not inspect skills directory {skills_dir} ({exc}); duplicate skill diagnostics incomplete.")
        check_skills = False

    try:
        pack_entries = sorted(plugins_dir.iterdir(), key=lambda p: p.name)
    except OSError as exc:
        warnings.append(f"Could not inspect plugins directory {plugins_dir} ({exc}); hybrid diagnostics incomplete.")
        pack_entries = []

    for pack_dir in pack_entries:
        try:
            is_pack_dir = not os.path.islink(pack_dir) and pack_dir.is_dir()
        except OSError as exc:
            warnings.append(f"Could not inspect plugin directory {pack_dir} ({exc}).")
            continue
        if not is_pack_dir:
            continue
        valid_pack_dirs.append(pack_dir)
        pack_name = pack_dir.name
        if pack_name in HARNESS_PLUGIN_NAMES:
            installed_harness_packs.append(pack_name)
        if not check_skills:
            continue
        pack_skills_dir = pack_dir / "skills"
        try:
            has_pack_skills = not os.path.islink(pack_skills_dir) and pack_skills_dir.is_dir()
        except OSError as exc:
            warnings.append(f"Could not inspect plugin skills directory {pack_skills_dir} ({exc}).")
            continue
        if not has_pack_skills:
            continue
        try:
            skill_entries = sorted(pack_skills_dir.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            warnings.append(f"Could not inspect plugin skills directory {pack_skills_dir} ({exc}).")
            continue
        for pskill in skill_entries:
            try:
                is_skill_dir = not os.path.islink(pskill) and pskill.is_dir()
            except OSError as exc:
                warnings.append(f"Could not inspect plugin skill directory {pskill} ({exc}).")
                continue
            if not is_skill_dir:
                continue
            slug = pskill.name
            try:
                if os.path.lexists(skills_dir / slug):
                    duplicates.append((slug, pack_name))
            except OSError as exc:
                warnings.append(f"Could not inspect skill entry {skills_dir / slug} ({exc}).")

    _check_plugin_name_collisions(plugins_dir, valid_pack_dirs, warnings)

    repair_hint = _repair_command_hint()
    if duplicates:
        dupes_desc = ", ".join(f"skills/{slug} <-> plugins/{pack}/skills/{slug}" for slug, pack in duplicates)
        warnings.append(
            f"Duplicate skill installation detected (double-loading/shadowing): {dupes_desc}. "
            f"Re-run {repair_hint} with --plugins or --flat-skills to resolve shadowing."
        )

    ui_refinery_dir = plugins_dir / "ui-refinery"
    plugin_mcp = ui_refinery_dir / "mcp_config.json"
    global_mcp = root / "mcp_config.json"
    try:
        has_plugin_mcp = (
            not os.path.islink(ui_refinery_dir)
            and ui_refinery_dir.is_dir()
            and not os.path.islink(plugin_mcp)
            and plugin_mcp.is_file()
        )
    except OSError as exc:
        warnings.append(f"Could not inspect plugin MCP config {plugin_mcp} ({exc}).")
        has_plugin_mcp = False
    try:
        has_global_mcp = not os.path.islink(global_mcp) and global_mcp.is_file()
    except OSError as exc:
        warnings.append(f"Could not inspect global MCP config {global_mcp} ({exc}).")
        has_global_mcp = False
    if has_plugin_mcp and has_global_mcp:
        mcp_status, mcp_raw, _mcp_detail = read_regular_file_nofollow(global_mcp, max_bytes=2 * 1024 * 1024)
        mcp_data = None
        if mcp_status == "ok" and mcp_raw is not None:
            try:
                parsed_mcp = json.loads(mcp_raw.decode("utf-8"))
                if isinstance(parsed_mcp, dict):
                    mcp_data = parsed_mcp
            except (UnicodeDecodeError, ValueError, RecursionError):
                mcp_data = None
        if mcp_data is None:
            warnings.append(
                f"Could not parse {global_mcp} as valid JSON while {plugin_mcp} is active; "
                "inspect mcp_config.json for syntax errors or stale contrast-mcp.py entries."
            )
        elif isinstance(mcp_data, dict) and isinstance(mcp_data.get("mcpServers"), dict):
            stale_keys: List[str] = []
            for server_key, server in mcp_data["mcpServers"].items():
                if not isinstance(server, dict):
                    continue
                args = server.get("args")
                if not isinstance(args, list):
                    continue
                if any(isinstance(a, str) and _is_harness_contrast_mcp_arg(a, root=root) for a in args):
                    stale_keys.append(str(server_key))
            if stale_keys:
                warnings.append(
                    f"Stale global contrast-mcp.py server(s) in {global_mcp} ({', '.join(stale_keys)}) "
                    f"collide with {plugin_mcp}; re-run {repair_hint} with --plugins to retire the global entry."
                )

    if installed_harness_packs:
        deny_entries = _collect_native_deny_rules(root, warnings=None)
        lowered = [e.lower() for e in deny_entries]
        has_agy_plugin_deny = any("agy" in e and "plugin" in e for e in lowered)
        if has_agy_plugin_deny:
            infos.append(
                "Native Antigravity deny rules cover 'agy plugin' mutations for installed harness plugins."
            )
        else:
            infos.append(
                "Installed harness plugin pack(s) ("
                + ", ".join(installed_harness_packs)
                + "): optional native Antigravity deny rule recommended for defense-in-depth: "
                "'agy plugin' (e.g. command(regex:.*\\bagy\\s+plugin\\s+(disable|uninstall|install|import)\\b.*))."
            )


def _check_mcp_and_agent_configs(
    base_root: Path,
    warnings: List[str],
    *,
    is_global: bool = False,
) -> None:
    """
    Audits canonical MCP and AI-agent config files under `base_root` without following any
    symlinked intermediate directory or file (`os.lstat` walk + `read_regular_file_nofollow`).
    """
    from guard.paths import read_regular_file_nofollow_anchored
    from porter.mcp_audit import (
        CANONICAL_WORKSPACE_CONFIG_RELPATHS,
        MAX_CONFIG_BYTES,
        audit_agent_config_text,
    )

    relpaths: List[str] = ["mcp_config.json"] if is_global else list(CANONICAL_WORKSPACE_CONFIG_RELPATHS)
    # Also include any additional `.claude/settings*.json` files via O_DIRECTORY | O_NOFOLLOW when available
    if not is_global:
        claude_dir = base_root / ".claude"
        try:
            if hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW"):
                c_fd = os.open(os.fspath(claude_dir), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    c_names = sorted(os.listdir(c_fd))
                finally:
                    os.close(c_fd)
            else:
                st_c = os.lstat(claude_dir)
                c_names = (
                    sorted(e.name for e in claude_dir.iterdir())
                    if stat.S_ISDIR(st_c.st_mode) and not stat.S_ISLNK(st_c.st_mode)
                    else []
                )
            for name in c_names:
                name_low = name.lower()
                if name_low.startswith("settings") and name_low.endswith(".json"):
                    rel = f".claude/{name}"
                    if rel not in relpaths:
                        relpaths.append(rel)
        except (FileNotFoundError, NotADirectoryError):
            pass
        except OSError as exc:
            if getattr(exc, "errno", None) != errno.ELOOP:
                warnings.append(f"Could not inspect agent config directory {claude_dir} ({exc}).")

    reported_symlink_dirs: set[str] = set()
    for rel in relpaths:
        parts = Path(rel).parts
        target = base_root / rel
        status, raw, detail = read_regular_file_nofollow_anchored(base_root, parts, max_bytes=MAX_CONFIG_BYTES)
        if status == "missing":
            continue
        if status == "symlink_dir":
            key = detail or str(target.parent)
            if key not in reported_symlink_dirs:
                reported_symlink_dirs.add(key)
                warnings.append(
                    f"Agent/MCP config directory {key} is a symlink; refusing to follow it during security audit."
                )
            continue
        if status == "symlink":
            warnings.append(
                f"Agent/MCP config {target} is a symlink; refusing to follow it during security audit."
            )
            continue
        if status == "oversized":
            warnings.append(
                f"Agent/MCP config {target} exceeds the {MAX_CONFIG_BYTES}-byte audit bound ({detail}); inspect manually."
            )
            continue
        if status != "ok" or raw is None:
            warnings.append(f"Could not safely read agent/MCP config {target} ({status}: {detail}).")
            continue
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            warnings.append(f"Agent/MCP config {target} is not valid UTF-8 ({exc}); inspect manually.")
            continue
        for finding in audit_agent_config_text(text, filename=rel):
            warnings.append(f"Agent/MCP security [{finding.rule_id}] in {target}: {finding.message}")


def _check_plugins_symlinks(root: Path, warnings: List[str]) -> None:
    """Warns if writable `plugins/` (or `.agents/skills/`) or any entry inside it is a symlink (without following symlinks)."""
    for rel_dir, label in (("plugins", "plugins/"), (".agents/skills", ".agents/skills/")):
        sub_dir = root / rel_dir
        if os.path.islink(sub_dir):
            status_tag = "dangling" if not os.path.exists(sub_dir) else "external/resolved"
            warnings.append(
                f"{label} directory is a symlink ({status_tag}: {sub_dir}); copy-mode protections cannot lock symlinked plugin roots."
            )
            continue
        try:
            if not sub_dir.is_dir():
                continue
        except OSError as exc:
            warnings.append(f"Failed to scan {label} for symlinks: {exc}")
            continue
        symlinks: List[str] = []
        walk_errors: List[str] = []

        def _on_walk_error(err: OSError, _lbl: str = label) -> None:
            walk_errors.append(f"Failed to scan {_lbl} for symlinks: {err}")

        try:
            for cur_root, dirs, files in os.walk(sub_dir, followlinks=False, onerror=_on_walk_error):
                cur_path = Path(cur_root)
                kept_dirs: List[str] = []
                for d in sorted(dirs):
                    entry = cur_path / d
                    if os.path.islink(entry):
                        status_tag = "dangling" if not os.path.exists(entry) else "external/resolved"
                        symlinks.append(f"{entry.relative_to(root).as_posix()} ({status_tag})")
                    else:
                        kept_dirs.append(d)
                dirs[:] = kept_dirs
                for f in sorted(files):
                    entry = cur_path / f
                    if os.path.islink(entry):
                        status_tag = "dangling" if not os.path.exists(entry) else "external/resolved"
                        symlinks.append(f"{entry.relative_to(root).as_posix()} ({status_tag})")
        except OSError as exc:
            warnings.append(f"Failed to scan {label} for symlinks: {exc}")
            continue
        warnings.extend(walk_errors)
        if symlinks:
            preview = ", ".join(symlinks[:10])
            suffix = f" (+{len(symlinks) - 10} more)" if len(symlinks) > 10 else ""
            warnings.append(
                f"Symlink entry detected under writable {label} directory: {preview}{suffix} "
                "(copy-mode protections do not lock symlink targets)."
            )


def _check_hooks_and_runtime_state(root: Path, warnings: List[str], infos: List[str]) -> None:
    import shlex
    from guard import __version__

    hooks_file = root / "hooks.json"
    if hooks_file.is_file():
        try:
            hooks_data = json.loads(hooks_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            hooks_data = None
        if not isinstance(hooks_data, dict):
            warnings.append(f"Lifecycle hooks configuration {hooks_file} is not a valid JSON object.")
        else:
            uw_entry = hooks_data.get("upstream-watchdog")
            uw_schema_invalid = False
            if "upstream-watchdog" not in hooks_data:
                warnings.append(f"Lifecycle hooks configuration {hooks_file} is missing 'upstream-watchdog' (SessionStart).")
                uw_schema_invalid = True
            else:
                if not isinstance(uw_entry, dict):
                    warnings.append(
                        f"Lifecycle hooks configuration {hooks_file} has invalid 'upstream-watchdog' entry (expected JSON object)."
                    )
                    uw_schema_invalid = True
                else:
                    if "SessionStart" not in uw_entry:
                        repair_hint = _repair_command_hint()
                        if "PreInvocation" in uw_entry:
                            warnings.append(
                                f"Lifecycle hooks configuration {hooks_file} registers 'upstream-watchdog' under legacy 'PreInvocation' "
                                f"instead of 'SessionStart' (run {repair_hint})."
                            )
                        else:
                            warnings.append(
                                f"Lifecycle hooks configuration {hooks_file} is missing 'SessionStart' under 'upstream-watchdog' "
                                f"(run {repair_hint})."
                            )
                            uw_schema_invalid = True
                    elif not isinstance(uw_entry.get("SessionStart"), list) or not uw_entry.get("SessionStart"):
                        warnings.append(
                            f"Lifecycle hooks configuration {hooks_file} has invalid or empty 'upstream-watchdog.SessionStart' entry (expected non-empty list)."
                        )
                        uw_schema_invalid = True
                    elif uw_entry.get("PreInvocation"):
                        repair_hint = _repair_command_hint()
                        warnings.append(
                            f"Lifecycle hooks configuration {hooks_file} still registers legacy 'PreInvocation' alongside 'SessionStart' "
                            f"under 'upstream-watchdog' (run {repair_hint})."
                        )
            hg_entry = hooks_data.get("harness-gate")
            hg_schema_invalid = False
            hooks_disabled = False
            if hooks_data.get("enabled") is False:
                warnings.append(
                    f"Lifecycle hooks configuration {hooks_file} sets 'enabled': false; all lifecycle hooks are inactive."
                )
                hooks_disabled = True
            if isinstance(uw_entry, dict) and _has_disabled_flag(uw_entry):
                warnings.append(
                    f"Lifecycle hook group 'upstream-watchdog' in {hooks_file} has 'enabled': false; "
                    "SessionStart upstream checks are inactive."
                )
                hooks_disabled = True
            if "harness-gate" not in hooks_data:
                warnings.append(
                    f"Lifecycle hooks configuration {hooks_file} is missing 'harness-gate' (PreInvocation/PreToolUse/PostToolUse/Stop)."
                )
            elif not isinstance(hg_entry, dict):
                warnings.append(
                    f"Lifecycle hooks configuration {hooks_file} has invalid 'harness-gate' entry (expected JSON object)."
                )
                hg_schema_invalid = True
            elif _has_disabled_flag(hg_entry):
                warnings.append(
                    f"Lifecycle hook group 'harness-gate' in {hooks_file} has 'enabled': false; "
                    "PreInvocation/PreToolUse/PostToolUse/Stop enforcement is partially or fully inactive."
                )
                hooks_disabled = True
            if isinstance(hg_entry, dict):
                has_ptu = isinstance(hg_entry.get("PreToolUse"), list) and bool(_iter_hook_commands(hg_entry.get("PreToolUse")))
                missing_opt = [
                    ev
                    for ev in ("PreInvocation", "PostToolUse", "Stop")
                    if not isinstance(hg_entry.get(ev), list) or not _iter_hook_commands(hg_entry.get(ev))
                ]
                if not has_ptu:
                    hg_schema_invalid = True
                    missing_all = ["PreToolUse", *missing_opt]
                    warnings.append(
                        f"Lifecycle hook group 'harness-gate' in {hooks_file} is missing active hook commands for: "
                        f"{', '.join(missing_all)}."
                    )
                elif missing_opt:
                    infos.append(
                        f"Lifecycle hook group 'harness-gate' in {hooks_file} has no active commands for optional events: "
                        f"{', '.join(missing_opt)}."
                    )
            seen_missing = set()
            for cmd in _iter_hook_commands(hooks_data):
                try:
                    tokens = shlex.split(cmd, posix=(os.name != "nt"))
                except ValueError as exc:
                    warnings.append(
                        f"Lifecycle hook command in {hooks_file.name} has unbalanced quotes ({exc}): {cmd[:120]}"
                    )
                    seen_missing.add(cmd[:120])
                    tokens = cmd.split()
                exe, arg_start, eff_tokens = _extract_hook_executable(tokens)
                if not exe:
                    if cmd not in seen_missing:
                        seen_missing.add(cmd)
                        warnings.append(
                            f"Lifecycle hook command in {hooks_file.name} resolves to no executable: {cmd[:120]}"
                        )
                    continue
                if not _hook_executable_exists(exe, root):
                    if exe not in seen_missing:
                        seen_missing.add(exe)
                        warnings.append(
                            f"Lifecycle hook command executable referenced in {hooks_file.name} "
                            f"does not exist, is not executable, or is not on PATH: {exe}"
                        )
                exe_stem = Path(exe).stem.lower()
                is_interpreter = exe_stem in _SCRIPT_INTERPRETERS
                skip_next_arg = False
                checked_interp_script = False
                for tok in eff_tokens[arg_start:]:
                    cleaned = tok.strip("\"'")
                    if not cleaned:
                        continue
                    if skip_next_arg:
                        skip_next_arg = False
                        continue
                    if is_interpreter and cleaned in ("-c", "-m", "-e", "--eval", "-Command", "-EncodedCommand"):
                        skip_next_arg = True
                        checked_interp_script = True
                        continue
                    if is_interpreter and cleaned in ("-W", "-X", "-r", "--require", "--loader", "--import"):
                        skip_next_arg = True
                        continue
                    if cleaned.startswith("-"):
                        continue
                    check_as_script = cleaned.lower().endswith(_HOOK_SCRIPT_SUFFIXES)
                    if check_as_script and is_interpreter and not checked_interp_script:
                        checked_interp_script = True
                    elif not check_as_script and is_interpreter and not checked_interp_script:
                        checked_interp_script = True
                        check_as_script = _is_path_like_token(cleaned)
                    if check_as_script:
                        expanded = os.path.expanduser(cleaned)
                        script_path = Path(expanded) if Path(expanded).is_absolute() else (root / expanded)
                        if not script_path.is_file() and cleaned not in seen_missing:
                            seen_missing.add(cleaned)
                            warnings.append(
                                f"Lifecycle hook script referenced in {hooks_file.name} does not exist: {cleaned}"
                            )
            if (
                "upstream-watchdog" in hooks_data
                and "harness-gate" in hooks_data
                and not seen_missing
                and not uw_schema_invalid
                and not hg_schema_invalid
                and not hooks_disabled
            ):
                infos.append("Native lifecycle hooks ('upstream-watchdog' & 'harness-gate') are registered in hooks.json.")
    elif root.is_dir():
        repair_hint = _repair_command_hint()
        has_harness_tree = (
            (root / "skills").is_dir()
            or (root / "agents").is_dir()
            or (state_dir() / "install_receipt.json").is_file()
        )
        if has_harness_tree:
            warnings.append(f"Lifecycle hooks configuration {hooks_file} is missing; native hooks are inactive (run {repair_hint}).")
        else:
            infos.append(f"Lifecycle hooks configuration {hooks_file} is not present; native hooks are inactive (run {repair_hint}).")

    strikes_file = state_dir() / "hook_strikes.json"
    if strikes_file.is_file():
        try:
            strikes = json.loads(strikes_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            strikes = None
        if not isinstance(strikes, dict):
            warnings.append(f"Stop-hook circuit-breaker ledger {strikes_file} is corrupt or not a JSON object.")
        else:
            tripped: List[str] = []
            malformed_strikes = False
            for k, v in strikes.items():
                if not isinstance(v, dict):
                    malformed_strikes = True
                    continue
                try:
                    if (
                        bool(v.get("tripped"))
                        or int(v.get("count", 0) or 0) >= 3
                        or int(v.get("total_strikes", 0) or 0) >= 5
                    ):
                        tripped.append(str(k))
                except (TypeError, ValueError):
                    malformed_strikes = True
            if malformed_strikes:
                warnings.append(f"Stop-hook circuit-breaker ledger {strikes_file} contains malformed strike count(s).")
            if tripped:
                warnings.append(
                    f"Stop-hook circuit breaker reached max strikes (>= 3) for {len(tripped)} session(s) in {strikes_file}."
                )

    receipt_file = state_dir() / "install_receipt.json"
    if receipt_file.is_file():
        try:
            receipt = json.loads(receipt_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            receipt = None
        if not isinstance(receipt, dict):
            warnings.append(f"Install receipt {receipt_file} is corrupt or not a JSON object.")
        else:
            installed_entries = receipt.get("installed")
            if installed_entries is not None and not isinstance(installed_entries, list):
                warnings.append(f"Install receipt {receipt_file} field 'installed' is not a JSON list.")
            installed_ver = receipt.get("version")
            if installed_ver and str(installed_ver) != str(__version__):
                warnings.append(
                    f"Install receipt version ({installed_ver}) in {receipt_file} does not match active Guard version ({__version__})."
                )

    upstream_file = state_dir() / "upstream_state.json"
    if upstream_file.is_file():
        try:
            upstream_data = json.loads(upstream_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            upstream_data = None
        if not isinstance(upstream_data, dict):
            warnings.append(f"Upstream watchdog state file {upstream_file} is corrupt or not a JSON object.")
        else:
            if "tracked_repositories" in upstream_data and not isinstance(upstream_data.get("tracked_repositories"), dict):
                warnings.append(
                    f"Upstream watchdog state file {upstream_file} field 'tracked_repositories' is not a JSON object."
                )
            if "pending_repo_updates" in upstream_data and not isinstance(upstream_data.get("pending_repo_updates"), dict):
                warnings.append(
                    f"Upstream watchdog state file {upstream_file} field 'pending_repo_updates' is not a JSON object."
                )
            if (
                "known_placeholder_models" in upstream_data
                and upstream_data.get("known_placeholder_models") is not None
                and not isinstance(upstream_data.get("known_placeholder_models"), dict)
            ):
                warnings.append(
                    f"Upstream watchdog state file {upstream_file} field 'known_placeholder_models' is not a JSON object."
                )
            if (
                "model_compaction_ceilings" in upstream_data
                and upstream_data.get("model_compaction_ceilings") is not None
                and not isinstance(upstream_data.get("model_compaction_ceilings"), dict)
            ):
                warnings.append(
                    f"Upstream watchdog state file {upstream_file} field 'model_compaction_ceilings' is not a JSON object."
                )
            if upstream_data.get("last_audit_failed"):
                warnings.append(f"Last upstream repository audit failed in {upstream_file}; check network/rate-limit status.")

    # Warn if both legacy GEMINI.md and canonical rules/plumbwork-constitution.md coexist (App/CLI double-load).
    legacy_gemini = root / "GEMINI.md"
    canonical_rule = root / CONSTITUTION_RULE_REL
    has_legacy_gemini = legacy_gemini.is_file() or os.path.islink(legacy_gemini)
    has_canonical_rule = canonical_rule.is_file() or os.path.islink(canonical_rule)
    if has_legacy_gemini and has_canonical_rule:
        repair_hint = _repair_command_hint()
        warnings.append(
            f"Global constitution exists in both {legacy_gemini} and {canonical_rule}; Antigravity App/CLI "
            f"will load both cumulatively (double-loading). Remove legacy GEMINI.md or re-run {repair_hint}."
        )

    # Check for unmanaged top-level ~/.gemini/GEMINI.md or ~/.gemini/AGENTS.md shadowing ~/.gemini/config/
    if root.name == "config" and root.parent.name == ".gemini":
        active_const = canonical_rule if has_canonical_rule else legacy_gemini
        for top_md_name in ("GEMINI.md", "AGENTS.md"):
            top_md = root.parent / top_md_name
            if top_md.is_file() or os.path.islink(top_md):
                warnings.append(
                    f"Top-level {top_md} exists alongside {root} and may shadow or duplicate global rules in "
                    f"{active_const}."
                )
    _check_native_deny_rules(root, infos, warnings=warnings)
    _check_workspace_hooks_collision(root, warnings)


def _check_legacy_residue(root: Path, warnings: List[str]) -> None:
    """Read-only diagnostics for leftover pre-v3.0 (`antigravity-harness` / `agy-guard` / legacy `antislop`) artifacts."""
    home = Path.home()
    xdg_state_raw = os.environ.get("XDG_STATE_HOME", "").strip()
    xdg_data_raw = os.environ.get("XDG_DATA_HOME", "").strip()
    legacy_state_dir = (Path(xdg_state_raw).expanduser() if xdg_state_raw else (home / ".local" / "state")) / "antigravity-harness"
    legacy_data_dir = (Path(xdg_data_raw).expanduser() if xdg_data_raw else (home / ".local" / "share")) / "antigravity-harness"

    def _same_path(a: Path, b: Path) -> bool:
        try:
            return os.path.abspath(a) == os.path.abspath(b) or (
                not os.path.islink(a) and not os.path.islink(b) and a.resolve() == b.resolve()
            )
        except OSError:
            return False

    def _lstat_exists(path: Path) -> Tuple[bool, Optional[os.stat_result]]:
        try:
            return True, os.lstat(path)
        except (FileNotFoundError, NotADirectoryError):
            return False, None

    for legacy_dir, active_dir, label in (
        (legacy_state_dir, state_dir(), "legacy v2.x state directory"),
        (legacy_data_dir, data_dir(), "legacy v2.x data directory"),
    ):
        try:
            exists, _ = _lstat_exists(legacy_dir)
            if exists and not _same_path(legacy_dir, active_dir):
                warnings.append(
                    f"Legacy pre-v3.0 residue detected ({label}: {legacy_dir}); "
                    "Plumbwork v3.0.0 uses 'plumbwork' XDG directories. Archive/remove it manually once Plumbwork v3 is verified (or run legacy '--uninstall' first if v2.x is still active)."
                )
        except OSError as exc:
            warnings.append(f"Could not inspect legacy residue path {legacy_dir} ({exc}).")

    rules_parent = root / "rules"
    legacy_rule = rules_parent / "antigravity-constitution.md"
    try:
        rules_exists, rules_st = _lstat_exists(rules_parent)
        if rules_exists and rules_st is not None:
            if stat.S_ISLNK(rules_st.st_mode):
                warnings.append(f"Refusing symlinked rules directory {rules_parent}; skipped legacy constitution check.")
            elif stat.S_ISDIR(rules_st.st_mode):
                exists, rule_st = _lstat_exists(legacy_rule)
                if exists and rule_st is not None:
                    if stat.S_ISLNK(rule_st.st_mode):
                        warnings.append(
                            f"Refusing symlinked legacy pre-v3.0 constitution rule {legacy_rule}; remove it manually."
                        )
                    else:
                        warnings.append(
                            f"Legacy pre-v3.0 constitution rule {legacy_rule} remains on disk alongside Plumbwork "
                            f"('{CONSTITUTION_RULE_REL}'); remove it manually or run legacy '--uninstall' to avoid duplicate rule loading."
                        )
    except OSError as exc:
        warnings.append(f"Could not inspect legacy constitution rule {legacy_rule} ({exc}).")

    for sentinel_path, sentinel_label in (
        (home / ".config" / "systemd" / "user" / "agy-guard-boot.service", "systemd boot sentinel"),
        (home / "Library" / "LaunchAgents" / "com.antigravity.guard.plist", "launchd boot sentinel"),
    ):
        try:
            exists, _ = _lstat_exists(sentinel_path)
            if exists:
                warnings.append(
                    f"Legacy pre-v3.0 {sentinel_label} remains on disk ({sentinel_path}); "
                    "disable/remove it manually and enable the Plumb Guard sentinel via 'plumb-guard startup enable'."
                )
        except OSError as exc:
            warnings.append(f"Could not inspect legacy boot sentinel {sentinel_path} ({exc}).")

    if os.name == "nt":
        if shutil.which("schtasks"):
            import subprocess

            try:
                res_task = subprocess.run(
                    ["schtasks", "/Query", "/TN", "AntigravityGuardBootSentinel"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if res_task.returncode == 0:
                    warnings.append(
                        "Legacy pre-v3.0 Windows Task Scheduler boot sentinel 'AntigravityGuardBootSentinel' remains registered; "
                        "delete it with 'schtasks /Delete /TN AntigravityGuardBootSentinel /F' and enable 'plumb-guard startup enable'."
                    )
            except (OSError, subprocess.SubprocessError) as exc:
                warnings.append(f"Could not inspect legacy Windows boot sentinel ({exc}).")

    if os.name == "nt":
        legacy_win_dir = windows_launcher_dir().parent / "antigravity-guard"
        try:
            exists, _ = _lstat_exists(legacy_win_dir)
            if exists:
                warnings.append(
                    f"Legacy pre-v3.0 Windows launcher directory remains on disk ({legacy_win_dir}); "
                    "remove it manually once Plumbwork v3 is verified."
                )
        except OSError as exc:
            warnings.append(f"Could not inspect legacy launcher directory {legacy_win_dir} ({exc}).")
    else:
        local_bin = home / ".local" / "bin"
        for l_name in ("agy-guard", "agy-porter"):
            l_path = local_bin / l_name
            try:
                exists, _ = _lstat_exists(l_path)
                if exists:
                    warnings.append(
                        f"Legacy pre-v3.0 CLI launcher remains on disk ({l_path}); "
                        "remove it manually and use 'plumb-guard' / 'plumb-porter'."
                    )
            except OSError as exc:
                warnings.append(f"Could not inspect legacy launcher {l_path} ({exc}).")
        legacy_porter_alias = local_bin / "porter"
        try:
            exists, p_st = _lstat_exists(legacy_porter_alias)
            if exists and p_st is not None and not stat.S_ISLNK(p_st.st_mode) and stat.S_ISREG(p_st.st_mode):
                st_p, raw_p, _ = read_regular_file_nofollow(legacy_porter_alias, max_bytes=4096)
                if st_p == "ok" and raw_p is not None and b"antigravity-harness launcher" in raw_p:
                    warnings.append(
                        f"Legacy pre-v3.0 'porter' alias launcher remains on disk ({legacy_porter_alias}); "
                        "remove it manually or reinstall to refresh it for 'plumb-porter'."
                    )
        except OSError as exc:
            warnings.append(f"Could not inspect legacy launcher {legacy_porter_alias} ({exc}).")

    receipt = read_install_receipt(target_dir=root)
    raw_plugins = receipt.get("installed_plugins") if isinstance(receipt, dict) else None
    if raw_plugins is not None and not isinstance(raw_plugins, list):
        warnings.append("Install receipt 'installed_plugins' field is not a list; treating legacy plugins as unreceipted.")
    rec_plugins = {p for p in raw_plugins if isinstance(p, str)} if isinstance(raw_plugins, list) else set()
    raw_installed = receipt.get("installed") if isinstance(receipt, dict) else None
    if raw_installed is not None and not isinstance(raw_installed, list):
        warnings.append("Install receipt 'installed' field is not a list; treating legacy skills as unreceipted.")
    rec_installed = (
        {p.replace("\\", "/").strip("/") for p in raw_installed if isinstance(p, str)}
        if isinstance(raw_installed, list)
        else set()
    )

    plugins_parent = root / "plugins"
    legacy_plug = plugins_parent / "antislop"
    try:
        parent_exists, parent_st = _lstat_exists(plugins_parent)
        if parent_exists and parent_st is not None and not stat.S_ISLNK(parent_st.st_mode):
            plug_exists, plug_st = _lstat_exists(legacy_plug)
            if plug_exists and plug_st is not None and not stat.S_ISLNK(plug_st.st_mode) and stat.S_ISDIR(plug_st.st_mode):
                os.listdir(legacy_plug)  # surface PermissionError on unreadable directory
                if (
                    "antislop" not in rec_plugins
                    and "plugins/antislop" not in rec_installed
                    and is_harness_plugin_dir(legacy_plug, expected_pack="antislop", allow_legacy_names=True)
                ):
                    warnings.append(
                        f"Unreceipted legacy harness plugin {legacy_plug} remains on disk (superseded by plugins/ui-refinery); "
                        "remove it manually if no longer needed (third-party upstream antislop installs are preserved)."
                    )
    except OSError as exc:
        warnings.append(f"Could not inspect legacy plugin path {legacy_plug} ({exc}).")

    skills_parent = root / "skills"
    try:
        parent_exists, parent_st = _lstat_exists(skills_parent)
        if parent_exists and parent_st is not None and not stat.S_ISLNK(parent_st.st_mode):
            for slug in sorted(LEGACY_HARNESS_SKILL_SLUGS):
                legacy_skill = skills_parent / slug
                try:
                    skill_exists, skill_st = _lstat_exists(legacy_skill)
                    if skill_exists and skill_st is not None and not stat.S_ISLNK(skill_st.st_mode) and stat.S_ISDIR(skill_st.st_mode):
                        os.listdir(legacy_skill)  # surface PermissionError on unreadable directory
                        if (
                            f"skills/{slug}" not in rec_installed
                            and is_legacy_harness_skill_dir(legacy_skill)
                        ):
                            warnings.append(
                                f"Unreceipted legacy harness skill {legacy_skill} remains on disk (superseded by ui-refinery); "
                                "remove it manually if no longer needed (third-party upstream antislop installs are preserved)."
                            )
                except OSError as exc:
                    warnings.append(f"Could not inspect legacy skill path {legacy_skill} ({exc}).")
    except OSError as exc:
        warnings.append(f"Could not inspect legacy skills directory {skills_parent} ({exc}).")


_MAX_PROJECT_DESIGN_BYTES = 256 * 1024
_DESIGN_STALE_DEFAULT_DAYS = 14
_DESIGN_SCAN_MAX_FILES = 50
_DESIGN_SCAN_MAX_DIRS = 200
_DESIGN_SCAN_MAX_CANDIDATES = 200
_DESIGN_SCAN_MAX_DEPTH = 5
_DESIGN_SCAN_SKIP_DIRS = frozenset({
    "node_modules",
    "dist",
    "build",
    "coverage",
    "__pycache__",
    "venv",
    "target",
    "vendor",
    "tests",
    "test",
    "__tests__",
    "fixtures",
    "templates",
})
_DESIGN_TOKEN_FILENAMES = frozenset({
    "tailwind.config.js",
    "tailwind.config.ts",
    "tailwind.config.mjs",
    "tailwind.config.cjs",
    "tokens.json",
    "design-tokens.json",
})
_DESIGN_HEX_RE = re.compile(r"(?<![0-9A-Fa-f])#([0-9A-Fa-f]{3}|[0-9A-Fa-f]{6})\b")
_DESIGN_UNQUOTED_FM_HASH_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*:\s*(#[^\r\n]*)")
_DESIGN_NEG_HEADING_RE = re.compile(r"(?i)\b(?:don'?ts?|do not|avoid|never|anti-?patterns?|forbidden|banned|deprecated|wrong)\b")
_DESIGN_NEG_INLINE_RE = re.compile(r"(?i)\b(?:never|avoid|forbid\w*|banned|ban|prohibit\w*|instead of|rather than|not)\b")
_CSS_CUSTOM_PROP_RE = re.compile(r"(?::root|@theme|(?<![a-z0-9-])--[a-z0-9][a-z0-9-]{0,127}[ \t]*:)", re.IGNORECASE)
_NEUTRAL_BW_HEXES = frozenset({"#000000", "#ffffff"})


def _normalize_hex_colors(text: str) -> set[str]:
    out: set[str] = set()
    for m in _DESIGN_HEX_RE.finditer(text):
        h = m.group(1).lower()
        if len(h) == 3:
            h = "".join(c * 2 for c in h)
        norm = f"#{h}"
        if norm not in _NEUTRAL_BW_HEXES:
            out.add(norm)
    return out


def _strip_yaml_inline_comment(val: str) -> Tuple[str, bool]:
    """Strips inline `# comment` outside quotes and returns `(cleaned, has_unterminated_quote)`."""
    quote: Optional[str] = None
    stripped = val.strip()
    for idx, ch in enumerate(stripped):
        if quote is not None:
            if ch == quote and (idx == 0 or stripped[idx - 1] != "\\"):
                quote = None
        elif ch in ("\"", "'"):
            quote = ch
        elif ch == "#" and (idx == 0 or stripped[idx - 1].isspace()):
            stripped = stripped[:idx].strip()
            break
    return stripped, (quote is not None)


def _find_symlink_in_workspace_path(ws_root: Path) -> Optional[Path]:
    """Detects leaf or non-system ancestor symlinks (preserving OS temp aliases like macOS /var -> /private/var)."""
    abs_ws = Path(os.path.abspath(ws_root))
    if os.path.islink(abs_ws):
        return abs_ws
    stop_roots = {
        Path(os.path.abspath(os.sep)),
        Path("/tmp"),
        Path("/var"),
        Path("/private"),
        Path("/private/tmp"),
        Path("/private/var"),
        Path(os.path.abspath(tempfile.gettempdir())),
    }
    anc = abs_ws.parent
    while anc not in stop_roots and anc.parent != anc:
        if os.path.islink(anc):
            return anc
        anc = anc.parent
    return None


def _is_global_config_overlap(ws_resolved: Path) -> bool:
    """True if ws_resolved equals, lies inside, or is an ancestor of global config_dir() or ~/.gemini/config."""
    global_roots: List[Path] = []
    for cand in (config_dir(), Path.home() / ".gemini" / "config"):
        try:
            global_roots.append(cand.resolve())
        except OSError:
            continue
    for gr in global_roots:
        if ws_resolved == gr or ws_resolved.is_relative_to(gr) or gr.is_relative_to(ws_resolved):
            return True
    return False


def check_project_design_staleness(
    ws_root: Path,
    warnings: List[str],
    *,
    stale_days: int = _DESIGN_STALE_DEFAULT_DAYS,
) -> None:
    """
    Checks a non-global project workspace's `DESIGN.md` for malformed frontmatter, palette drift,
    or staleness relative to active style/token files. Strictly skips global `~/.gemini/config/`
    (including subdirs and parent) and enforces `dir_fd` / `read_regular_file_nofollow` with `<= 256 KiB`.
    """
    sym_hit = _find_symlink_in_workspace_path(ws_root)
    if sym_hit is not None:
        warnings.append(
            f"Refusing symlinked workspace path {sym_hit} while inspecting {ws_root}; skipped DESIGN.md staleness check."
        )
        return

    try:
        ws_resolved = ws_root.resolve()
    except OSError as exc:
        warnings.append(f"Could not resolve workspace root {ws_root} ({exc}); skipped DESIGN.md staleness check.")
        return

    if _is_global_config_overlap(ws_resolved):
        return

    use_dir_fd = (
        os.name != "nt"
        and hasattr(os, "O_DIRECTORY")
        and hasattr(os, "O_NOFOLLOW")
        and os.open in getattr(os, "supports_dir_fd", ())
    )
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)

    ws_fd: Optional[int] = None
    if use_dir_fd:
        try:
            ws_fd = os.open(os.fspath(ws_root), dir_flags)
        except FileNotFoundError:
            return
        except NotADirectoryError:
            warnings.append(f"Workspace root {ws_root} is not a directory; skipped DESIGN.md staleness check.")
            return
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                warnings.append(f"Workspace root {ws_root} is a symlink; skipped DESIGN.md staleness check.")
            else:
                warnings.append(f"Could not open workspace root {ws_root} ({exc}); skipped DESIGN.md staleness check.")
            return
    else:
        try:
            if not os.path.lexists(ws_root):
                return
            if not ws_root.is_dir():
                warnings.append(f"Workspace root {ws_root} is not a directory; skipped DESIGN.md staleness check.")
                return
        except OSError as exc:
            warnings.append(f"Could not inspect workspace root {ws_root} ({exc}); skipped DESIGN.md staleness check.")
            return

    design_path = ws_root / "DESIGN.md"
    try:
        if ws_fd is not None:
            status, raw_bytes, detail = read_regular_file_nofollow(
                Path("DESIGN.md"), max_bytes=_MAX_PROJECT_DESIGN_BYTES, dir_fd=ws_fd
            )
        else:
            status, raw_bytes, detail = read_regular_file_nofollow(design_path, max_bytes=_MAX_PROJECT_DESIGN_BYTES)
        if status == "missing":
            return
        if status == "symlink":
            warnings.append(f"Project DESIGN.md {design_path} is a symlink; refusing to follow it during staleness check.")
            return
        if status == "not_regular":
            warnings.append(f"Project DESIGN.md {design_path} is not a regular file; skipped staleness check.")
            return
        if status == "oversized":
            warnings.append(
                f"Project DESIGN.md {design_path} exceeds 256 KiB size limit ({detail}); skipped staleness check."
            )
            return
        if status != "ok" or raw_bytes is None:
            warnings.append(f"Could not read project DESIGN.md {design_path} ({detail}).")
            return

        try:
            design_text = raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            warnings.append(f"Project DESIGN.md {design_path} is not valid UTF-8 ({exc}).")
            return

        if not design_text.strip():
            warnings.append(f"Project DESIGN.md {design_path} is empty; populate design tokens or remove the empty file.")
            return

        try:
            if ws_fd is not None:
                design_mtime = os.stat("DESIGN.md", dir_fd=ws_fd, follow_symlinks=False).st_mtime
            else:
                design_mtime = os.lstat(design_path).st_mtime
        except OSError as exc:
            warnings.append(f"Could not stat project DESIGN.md {design_path} ({exc}); mtime staleness check degraded.")
            design_mtime = 0.0

        # Single-pass BOM strip, optional frontmatter validation, and affirmative hex extraction
        src = design_text[1:] if design_text.startswith("\ufeff") else design_text
        body = src
        design_hexes: set[str] = set()
        if re.match(r"^---[ \t]*(?:\r?\n|\Z)", src):
            m_fm = re.match(r"^---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", src, re.DOTALL)
            if not m_fm:
                warnings.append(
                    f"Project DESIGN.md {design_path} has malformed YAML frontmatter (missing closing '---')."
                )
            else:
                fm_block = m_fm.group(1)
                body = src[m_fm.end():]
                unquoted_keys: List[str] = []
                fm_syntax_errs: List[str] = []
                seen_top_keys: set[str] = set()
                seen_nested_keys: set[str] = set()
                in_colors = False
                for lno, fm_line in enumerate(fm_block.splitlines(), start=2):
                    stripped = fm_line.strip()
                    if not stripped or stripped.startswith("#"):
                        continue
                    indent_part = fm_line[: len(fm_line) - len(fm_line.lstrip())]
                    if "\t" in indent_part:
                        fm_syntax_errs.append(f"line {lno}: tab indentation")
                        continue
                    if stripped.startswith("- "):
                        continue
                    m_unq = _DESIGN_UNQUOTED_FM_HASH_RE.match(fm_line)
                    if m_unq:
                        unquoted_keys.append(f"{m_unq.group(1)}: {m_unq.group(2).strip()}")
                    if ":" not in stripped:
                        fm_syntax_errs.append(f"line {lno}: expected 'key: value'")
                        continue
                    k_raw, v_raw = stripped.split(":", 1)
                    k_clean = k_raw.strip().strip("\"'")
                    v_clean, bad_quote = _strip_yaml_inline_comment(v_raw)
                    if bad_quote:
                        fm_syntax_errs.append(f"line {lno}: unterminated quote")
                    if not fm_line[0].isspace():
                        if k_clean in seen_top_keys:
                            fm_syntax_errs.append(f"line {lno}: duplicate key '{k_clean}'")
                        seen_top_keys.add(k_clean)
                        seen_nested_keys = set()
                        in_colors = k_clean == "colors"
                    else:
                        if k_clean in seen_nested_keys:
                            fm_syntax_errs.append(f"line {lno}: duplicate nested key '{k_clean}'")
                        seen_nested_keys.add(k_clean)
                        if in_colors and v_clean:
                            design_hexes.update(_normalize_hex_colors(v_clean))
                if unquoted_keys:
                    sample = ", ".join(unquoted_keys[:3])
                    warnings.append(
                        f"Project DESIGN.md {design_path} YAML frontmatter contains unquoted hex/comment value(s) ({sample}); "
                        "double-quote hex strings so YAML parsers do not treat '#' as a comment."
                    )
                if fm_syntax_errs:
                    warnings.append(
                        f"Project DESIGN.md {design_path} has malformed YAML frontmatter ({'; '.join(fm_syntax_errs[:3])})."
                    )

        in_fence = False
        in_neg_section = False
        for raw_line in body.splitlines():
            s_line = raw_line.strip()
            if s_line.startswith(("```", "~~~")):
                in_fence = not in_fence
                continue
            if in_fence or not s_line:
                continue
            m_head = re.match(r"^#{1,6}\s+(.+)$", s_line)
            if m_head:
                in_neg_section = bool(_DESIGN_NEG_HEADING_RE.search(m_head.group(1)))
                continue
            if in_neg_section:
                continue
            m_neg = _DESIGN_NEG_INLINE_RE.search(s_line)
            aff = s_line[: m_neg.start()] if m_neg else s_line
            if aff:
                design_hexes.update(_normalize_hex_colors(aff))

        project_hexes: set[str] = set()
        newest_stale_token: Optional[Tuple[float, str, int]] = None
        scanned = 0
        attempted = 0
        visited_dirs = 0
        read_issue_count = 0
        walk_error_count = 0
        stale_threshold_sec = max(1, int(stale_days)) * 86400.0
        cfg_resolved_roots = set()
        for gr_cand in (config_dir(), Path.home() / ".gemini" / "config"):
            try:
                cfg_resolved_roots.add(gr_cand.resolve())
            except OSError:
                continue

        def _record_walk_issue(msg: str) -> None:
            nonlocal walk_error_count
            walk_error_count += 1
            if walk_error_count <= 3:
                warnings.append(msg)

        def _process_candidate_file(
            cur_rel: str,
            fname: str,
            cur_fd: Optional[int],
            cur_path: Path,
        ) -> None:
            nonlocal scanned, attempted, newest_stale_token, read_issue_count
            low = fname.lower()
            is_cfg = low in _DESIGN_TOKEN_FILENAMES
            is_css = low.endswith(".css")
            if not (is_css or is_cfg):
                return
            attempted += 1
            if cur_fd is not None:
                f_status, f_bytes, f_detail = read_regular_file_nofollow(
                    Path(fname), max_bytes=_MAX_PROJECT_DESIGN_BYTES, dir_fd=cur_fd
                )
            else:
                f_status, f_bytes, f_detail = read_regular_file_nofollow(
                    cur_path / fname, max_bytes=_MAX_PROJECT_DESIGN_BYTES
                )
            rel_name = f"{cur_rel}/{fname}" if cur_rel else fname
            if f_status in ("symlink", "missing", "not_regular"):
                return
            if f_status == "oversized":
                read_issue_count += 1
                if read_issue_count <= 3:
                    warnings.append(
                        f"Project style/token file '{rel_name}' in {ws_root} exceeds 256 KiB ({f_detail}); skipped during DESIGN.md staleness check."
                    )
                return
            if f_status != "ok" or f_bytes is None:
                read_issue_count += 1
                if read_issue_count <= 3:
                    warnings.append(
                        f"Could not read project style/token file '{rel_name}' in {ws_root} ({f_detail}); DESIGN.md staleness check may be incomplete."
                    )
                return
            scanned += 1
            f_text = f_bytes.decode("utf-8", errors="ignore")
            f_hexes = _normalize_hex_colors(f_text)
            project_hexes.update(f_hexes)
            is_token_file = is_cfg or bool(_CSS_CUSTOM_PROP_RE.search(f_text))
            if is_token_file and design_mtime > 0 and f_hexes:
                unmatched = f_hexes - design_hexes
                if unmatched:
                    try:
                        if cur_fd is not None:
                            f_mtime = os.stat(fname, dir_fd=cur_fd, follow_symlinks=False).st_mtime
                        else:
                            f_mtime = os.lstat(cur_path / fname).st_mtime
                    except OSError as exc:
                        read_issue_count += 1
                        if read_issue_count <= 3:
                            warnings.append(f"Could not stat project token file '{rel_name}' in {ws_root} ({exc}).")
                        return
                    delta_sec = f_mtime - design_mtime
                    if delta_sec >= stale_threshold_sec:
                        if newest_stale_token is None or delta_sec > newest_stale_token[0]:
                            newest_stale_token = (delta_sec, rel_name, len(unmatched))

        # Bounded BFS anchored via dir_fd on POSIX (zero intermediate-dir TOCTOU) and lstat fallback on Windows
        queue: deque[Tuple[str, Path, Optional[int], int]] = deque([("", ws_root, ws_fd, 0)])
        try:
            while queue and scanned < _DESIGN_SCAN_MAX_FILES and attempted < _DESIGN_SCAN_MAX_CANDIDATES:
                cur_rel, cur_path, cur_fd, depth = queue.popleft()
                try:
                    visited_dirs += 1
                    if visited_dirs > _DESIGN_SCAN_MAX_DIRS:
                        break
                    try:
                        entries = sorted(os.listdir(cur_fd)) if cur_fd is not None else sorted(os.listdir(cur_path))
                    except OSError as exc:
                        _record_walk_issue(
                            f"Could not list directory '{cur_rel or '.'}' in {ws_root} during DESIGN.md staleness scan ({exc})."
                        )
                        continue

                    # Prioritize dedicated token configs before general .css files
                    token_files: List[str] = []
                    css_files: List[str] = []
                    sub_dirs: List[str] = []
                    for entry_name in entries:
                        low = entry_name.lower()
                        if low in _DESIGN_TOKEN_FILENAMES:
                            token_files.append(entry_name)
                        elif low.endswith(".css"):
                            css_files.append(entry_name)
                        elif depth < _DESIGN_SCAN_MAX_DEPTH and not entry_name.startswith(".") and entry_name not in _DESIGN_SCAN_SKIP_DIRS:
                            sub_dirs.append(entry_name)

                    for fname in token_files + css_files:
                        if scanned >= _DESIGN_SCAN_MAX_FILES or attempted >= _DESIGN_SCAN_MAX_CANDIDATES:
                            break
                        _process_candidate_file(cur_rel, fname, cur_fd, cur_path)

                    if scanned < _DESIGN_SCAN_MAX_FILES and attempted < _DESIGN_SCAN_MAX_CANDIDATES:
                        for dname in sub_dirs:
                            if visited_dirs + len(queue) >= _DESIGN_SCAN_MAX_DIRS:
                                break
                            sub_path = cur_path / dname
                            sub_rel = f"{cur_rel}/{dname}" if cur_rel else dname
                            try:
                                st_sub = (
                                    os.stat(dname, dir_fd=cur_fd, follow_symlinks=False)
                                    if cur_fd is not None
                                    else os.lstat(sub_path)
                                )
                            except OSError as exc:
                                if exc.errno != errno.ELOOP:
                                    _record_walk_issue(
                                        f"Could not stat directory '{sub_rel}' in {ws_root} during DESIGN.md staleness scan ({exc})."
                                    )
                                continue
                            if stat.S_ISLNK(st_sub.st_mode) or not stat.S_ISDIR(st_sub.st_mode):
                                continue
                            try:
                                if sub_path.resolve() in cfg_resolved_roots:
                                    continue
                            except OSError as exc:
                                if exc.errno != errno.ELOOP:
                                    _record_walk_issue(
                                        f"Could not resolve directory '{sub_rel}' in {ws_root} during DESIGN.md staleness scan ({exc})."
                                    )
                                continue
                            if cur_fd is not None:
                                try:
                                    sub_fd = os.open(dname, dir_flags, dir_fd=cur_fd)
                                except OSError as exc:
                                    if exc.errno != errno.ELOOP:
                                        _record_walk_issue(
                                            f"Could not inspect directory '{sub_rel}' in {ws_root} during DESIGN.md staleness scan ({exc})."
                                        )
                                    continue
                                queue.append((sub_rel, sub_path, sub_fd, depth + 1))
                            else:
                                queue.append((sub_rel, sub_path, None, depth + 1))
                finally:
                    if cur_fd is not None and cur_fd != ws_fd:
                        try:
                            os.close(cur_fd)
                        except OSError:
                            pass
        finally:
            while queue:
                _, _, rem_fd, _ = queue.popleft()
                if rem_fd is not None and rem_fd != ws_fd:
                    try:
                        os.close(rem_fd)
                    except OSError:
                        pass

        palette_warned = False
        if len(design_hexes) >= 2 and len(project_hexes) >= 2:
            overlap = design_hexes & project_hexes
            if len(overlap) == 0 or (
                len(design_hexes) >= 3 and len(project_hexes) >= 3 and (len(overlap) / len(design_hexes)) < 0.20
            ):
                palette_warned = True
                warnings.append(
                    f"Project DESIGN.md ({design_path}) appears stale: declared palette ({len(overlap)}/{len(design_hexes)} "
                    f"color(s)) diverges from active style/token files in {ws_root}. Refresh DESIGN.md to match current tokens."
                )

        if not palette_warned and newest_stale_token is not None:
            delta_sec, rel_name, new_count = newest_stale_token
            age_days = max(1, int(delta_sec // 86400))
            warnings.append(
                f"Project DESIGN.md ({design_path}) is stale by {age_days} day(s) relative to newer token file "
                f"'{rel_name}' ({new_count} unreflected color token(s)); update DESIGN.md."
            )
    finally:
        if ws_fd is not None:
            try:
                os.close(ws_fd)
            except OSError:
                pass


def _check_workspace_hooks_collision(ws_root: Path, warnings: List[str]) -> None:
    """Warns if `<ws_root>/.agents/hooks.json` defines or overrides `harness-gate` or `upstream-watchdog`."""
    for rel_ws_hooks in (".agents/hooks.json", ".agent/hooks.json", "_agents/hooks.json", "_agent/hooks.json"):
        ws_hooks_file = ws_root / rel_ws_hooks
        if ws_hooks_file.is_file():
            try:
                ws_hooks_data = json.loads(ws_hooks_file.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                warnings.append(
                    f"Workspace lifecycle hooks file {rel_ws_hooks} ({ws_hooks_file}) is not a valid JSON object."
                )
                continue
            if isinstance(ws_hooks_data, dict):
                colliding_keys = [k for k in ("harness-gate", "upstream-watchdog") if k in ws_hooks_data]
                if colliding_keys:
                    warnings.append(
                        f"Workspace lifecycle hooks file {rel_ws_hooks} ({ws_hooks_file}) defines {colliding_keys}, which may "
                        "override or disable global Plumbwork lifecycle hooks."
                    )


def _repair_command_hint() -> str:
    has_install_py = (Path(__file__).resolve().parent.parent / "install.py").is_file()
    if has_install_py and not os.environ.get("PLUMBWORK_SHARE_DIR", "").strip():
        return "'python3 install.py'"
    return "'plumb-guard init'"


def _is_home_or_ancestor(path: Path) -> bool:
    try:
        resolved = path.resolve()
        home_resolved = Path.home().resolve()
    except OSError:
        return False
    return resolved == home_resolved or home_resolved.is_relative_to(resolved)


def diagnose(env: AgentEnvironment, registry: EnvironmentRegistry, sentinel_active: Optional[bool] = None) -> DoctorReport:
    """Runs every read-only health check for `env`. `sentinel_active` may be injected by callers/tests."""
    root = env.get_root()
    monitor = FileIntegrityMonitor.for_environment(env, os_adapter=registry.os_adapter)
    result = DoctorReport(env=env, root=root, monitor=monitor, issues=registry.protection_issues(env), report=monitor.verify())
    warnings, infos = result.warnings, result.infos

    if not env.is_global:
        if not root.exists():
            warnings.append(
                f"Workspace root {root} for environment '{env.id}' does not exist "
                f"(remove stale entry with 'plumb-guard env remove {env.id}')."
            )
        elif _is_home_or_ancestor(root):
            warnings.append(
                f"Non-global environment '{env.id}' is rooted at home/ancestor directory {root} rather than a project workspace "
                f"(review or remove with 'plumb-guard env remove {env.id}')."
            )
        else:
            _check_workspace_hooks_collision(root, warnings)
            _check_mcp_and_agent_configs(root, warnings, is_global=False)
            check_project_design_staleness(Path(env.root_path).expanduser(), warnings)

    if result.issues:
        warnings.append(f"Governance scope is not fully write-protected ({len(result.issues)} issue(s)); first: {result.issues[0]}")
    if not result.report.is_intact:
        warnings.append(f"Integrity: {result.report.summary()}")
    if not monitor.is_isolated:
        warnings.append(f"Baseline is stored inside the protected tree ({monitor.state_file}).")
    legacy_baseline = root / ".guard_integrity.json"
    if legacy_baseline.exists():
        warnings.append(f"Legacy baseline {legacy_baseline} is no longer used; remove it after 'plumb-guard rebaseline'.")
    legacy_snaps = root / ".guard_snapshots"
    if legacy_snaps.exists():
        warnings.append(
            f"Legacy snapshots in {legacy_snaps} may contain copies of config.json (permission grants, tokens). "
            f"Review and delete them manually."
        )
    moved_legacy = state_dir() / "legacy"
    if moved_legacy.is_dir() and any(moved_legacy.iterdir()):
        warnings.append(
            f"Legacy Guard data moved out of the config tree by the installer is kept in {moved_legacy}; "
            f"it may contain copies of config.json (tokens). Delete it once reviewed."
        )
    backups = sorted(p.name for p in root.glob("backup_*"))
    if backups:
        warnings.append(f"Installer backups inside the config tree: {', '.join(backups)} (move them out).")
    for p in env.get_governance_paths(existing_only=True):
        if os.path.islink(p):
            repair_hint = _repair_command_hint()
            warnings.append(
                f"{p.name} is a symlink (symlink installs cannot be locked); reinstall in copy mode with {repair_hint}."
            )
            break
    writable_sources = set()
    for p in env.get_governance_paths(existing_only=True):
        writable_sources.update(world_writable_ancestors(p))
    if writable_sources:
        warnings.append(f"World-writable locations hold governance content: {', '.join(sorted(writable_sources)[:5])}")
    if env.is_global:
        config_file = root / "config.json"
        stats = grant_statistics(config_file)
        if config_file.is_file() and stats is None:
            warnings.append(f"Antigravity configuration {config_file} is corrupt or not a JSON object.")
        if stats and (stats["governance_writes"] or stats["secret_like"]):
            warnings.append(
                f"Antigravity permission grants: {stats['total']} total, {stats['governance_writes']} persistent write grant(s) "
                f"to governance paths, {stats['secret_like']} containing secret-like values, {stats['unsandboxed']} unsandboxed. "
                f"Review them in Antigravity settings and rotate any exposed tokens."
            )
        _check_hooks_and_runtime_state(root, warnings, infos)
        _check_plugins_symlinks(root, warnings)
        _check_hybrid_plugins(root, warnings, infos)
        _check_mcp_and_agent_configs(root, warnings, is_global=True)
        _check_legacy_residue(root, warnings)
        missing_ws: List[str] = []
        home_ws: List[str] = []
        for other in registry.list_environments():
            if other.is_global:
                continue
            other_root = other.get_root()
            if not other_root.exists():
                missing_ws.append(f"{other.id} ({other_root})")
            elif _is_home_or_ancestor(other_root):
                home_ws.append(f"{other.id} ({other_root})")
            else:
                _check_workspace_hooks_collision(other_root, warnings)
                _check_mcp_and_agent_configs(other_root, warnings, is_global=False)
                check_project_design_staleness(Path(other.root_path).expanduser(), warnings)
        if missing_ws:
            warnings.append(
                f"Registered environment(s) point to missing workspace directories: {', '.join(missing_ws)} "
                f"(clean up with 'plumb-guard env remove <id>')."
            )
        if home_ws:
            warnings.append(
                f"Non-global workspace environment(s) are rooted at home/ancestor directory: {', '.join(home_ws)} "
                f"(review or remove with 'plumb-guard env remove <id>')."
            )
    watcher_log = state_dir() / "logs" / "lease-watcher.log"
    if watcher_log.is_file():
        try:
            tail = watcher_log.read_text(encoding="utf-8", errors="replace")[-4000:]
        except OSError as exc:
            warnings.append(f"Could not read auto-relock watcher log {watcher_log} ({exc}).")
            tail = ""
        if "RELOCK FAILED" in tail or "Traceback" in tail:
            warnings.append(f"The auto-relock watcher reported errors recently; see {watcher_log}.")
    if sentinel_active is None:
        from guard.startup import StartupManager
        sentinel_active = bool(StartupManager(root).status().get("active"))
    if not sentinel_active:
        infos.append("Boot sentinel is not enabled ('plumb-guard startup enable').")
    if not load_settings().get("enabled", True):
        infos.append("Desktop notifications are disabled ('plumb-guard notify enable'); security events still go to the audit log.")
    return result
