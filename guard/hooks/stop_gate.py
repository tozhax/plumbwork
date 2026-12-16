"""
guard/hooks/stop_gate.py — Stop completion gate, diff/test-boundary scanner & flight-recorder reconciliation (ADR-0008).
Part of Plumbwork (https://github.com/tozhax/plumbwork)
Zero external dependencies: uses strictly the Python standard library.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import inspect
import os
import re
import stat
import sys
import time
import urllib.parse
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    import tomllib as _default_tomllib  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    _default_tomllib = None  # type: ignore[assignment]

from guard.paths import HOOK_LOCK_TIMEOUT, is_safe_regular_subpath, is_within, share_dir_candidates

from .common import (
    MAX_STRIKES,
    WRITE_TOOL_NAMES,
    _BENIGN_STDERR_REDIR_RE,
    _EMPTY_AUTH_TOKENS,
    _FENCE_RE,
    _FlightReconciliation,
    _HEX_OID_RE,
    _INLINE_CODE_RE,
    _NONZERO_EXIT_CODE_RE,
    _SHELL_EXEC_TOOL_NAMES,
    _STALE_IN_FLIGHT_SECONDS,
    _UNRECOVERED_FLIGHT_STATES,
    _LazyRegex,
    _VerificationCmdSpecs,
    _classify_verification_command,
    _conversation_id,
    _extract_cmd_from_args_obj,
    _extract_entry_command_line,
    _extract_latest_user_prompt,
    _extract_normalized_auth_section,
    _extract_user_request_prose,
    _extract_user_request_with_inline,
    _extract_write_targets,
    _extract_ws_flight_conversations,
    _facade,
    _facade_attr,
    data_dir,
    _flight_recorder_file,
    _is_auxiliary_readonly_context,
    _is_fresh_in_flight,
    _is_git_repo_workspace,
    _is_substantive_flight_record,
    _iter_jsonl_tail_entries,
    _parse_file_uri,
    _parse_iso_utc,
    _prune_missing_flight_workspaces,
    _read_ledger_checked,
    _read_ledger_safe,
    _rebuild_ws_flight_entry,
    _repo_root,
    _resolve_transcript_path,
    _safe_int,
    _utc_now_iso,
    _workspaces_from_payload,
    atomic_write_json,
    config_dir,
    configured_config_dir,
    file_lock,
    json,
    state_dir,
    subprocess,
)


# Stop-gate diff inspection regexes
_TAUTOLOGY_PY_RE = _LazyRegex(
    r"^\+\s*(?:"
    r"assert\s+([A-Za-z0-9_.]+)\s*==\s*\1(?:\s|$|,|#)|"
    r"assert\s+True(?:\s|$|,|#)|"
    r"self\.assertEqual\(\s*([A-Za-z0-9_.]+)\s*,\s*\2\s*\)|"
    r"self\.assertTrue\(\s*True\s*\)"
    r")"
)

_TAUTOLOGY_JS_RE = _LazyRegex(
    r"^\+\s*expect\(\s*([A-Za-z0-9_.]+)\s*\)\.(?:toBe|toEqual|toStrictEqual)\(\s*\1\s*\)"
)

_COMMENT_ADDED_LINE_RE = _LazyRegex(r"^\+\s*(?:#|//)")


class _StopQualityRules:
    BLANKET_SUPPRESSOR_RE = _LazyRegex(
        r"(?:"
        r"^\+\s*//\s*@ts-(?:nocheck|ignore)\b|"
        r"^\+\s*/\*\s*eslint-disable(?:-(?:next-)?line)?(?:\s+--[^*]*)?\s*\*/|"
        r"(?:^\+\s*|//\s*)eslint-disable(?:-(?:next-)?line)?(?:\s+--.*)?\s*$|"
        r"^\+\s*#!?\[allow\([^\]\n]*\b(?:warnings|clippy::all)\b[^\]\n]*\)\]|"
        r"^\+\s*#\s*mypy:\s*ignore-errors\b|"
        r"^\+\s*#\s*(?:flake8|ruff):\s*noqa(?:\s*$|\s+#)|"
        r"#\s*noqa(?:\s*$|\s+#)"
        r")",
        re.IGNORECASE,
    )
    NON_PY_PROD_STUB_RE = _LazyRegex(
        r"(?:"
        r"\b(?:todo|unimplemented)!\s*\(|"
        r"\bthrow\s+(?:new\s+)?(?:NotImplementedError|NotImplementedException|UnsupportedOperationException)\s*\(|"
        r"\bthrow\s+new\s+Error\(\s*['\"]\s*TODO\b|"
        r"(?<!\w)TODO\s*\(\s*(?:\)|['\"])"
        r")"
    )
    NON_PY_STUB_EXTS = frozenset({
        ".rs", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".java", ".kt", ".kts", ".cs", ".swift",
    })
    SOURCE_CODE_WRITE_EXTS = _FlightReconciliation.SOURCE_CODE_WRITE_EXTS
    NON_GIT_EXEMPT_LOCKFILES = frozenset({
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "cargo.lock",
        "uv.lock",
        "poetry.lock",
    })
    TX_SHELL_WRITE_HINT_RE = _LazyRegex(
        r"(?:>>?|\b(?:sed|perl)\s+-[^\s]*i|\btee\b|\b(?:cp|mv|patch|install)\b|"
        r"\bgit\b[^\n;|&]*\b(?:apply|checkout|cherry-pick|merge|revert)\b|"
        r"\b(?:code-map|code_map|audit-bundle)\b[^\n;|&]*--out\b|"
        r"\b(?:python3?(?:\.\d+)?|node|nodejs|bun)(?:\.exe)?\b|"
        r"\|\s*(?:[A-Za-z0-9_.=/-]+\s+)*(?:python3?(?:\.\d+)?|node|nodejs|bun|(?:ba|z|da|k)?sh)(?:\.exe)?\b)",
        re.IGNORECASE,
    )

    NON_TOOL_RESULT_STEP_TYPES = frozenset({
        "CHECKPOINT", "EPHEMERAL_MESSAGE", "KNOWLEDGE_ARTIFACTS", "TASK_BOUNDARY",
        "USER_SETTINGS", "USER_SETTINGS_CHANGE", "CONVERSATION_START", "COMPACTION", "METADATA",
    })
    JS_SYNTAX_ONLY_EXTS = frozenset({".js", ".mjs", ".cjs"})
    BRAIN_CONV_ID_RE = _LazyRegex(r"^[A-Za-z0-9._-]+$")
    CANONICAL_SHELL_HDR_LINE_RE = _LazyRegex(
        r"^(?:Created At|Completed At|Started At|Finished At|Working Directory|Cwd|"
        r"Command|Status|Task ID|Command ID|Exit code)\s*:",
        re.IGNORECASE,
    )
    TRUSTED_VERIFY_BIN_PREFIXES = (
        "/usr/bin/", "/bin/", "/usr/local/bin/", "/opt/homebrew/bin/",
        ".venv/bin/", "venv/bin/", ".venv/scripts/", "venv/scripts/",
    )
    SAFE_ENV_BOOL_FLAGS = frozenset({"-i", "--ignore-environment"})
    SAFE_ENV_VAL_FLAGS = frozenset({"-u", "--unset"})
    SAFE_TIMEOUT_BOOL_FLAGS = frozenset({"--preserve-status", "--foreground", "--verbose"})
    SAFE_TIMEOUT_VAL_FLAGS = frozenset({"-k", "-s", "--kill-after", "--signal"})
    SAFE_RUNNER_RUN_BOOL_FLAGS = frozenset({
        "--frozen", "--locked", "--offline", "--no-sync", "--quiet", "-q",
        "--verbose", "-v", "--all-extras", "--all-groups", "--dev", "--no-dev",
    })
    SAFE_RUNNER_RUN_VAL_FLAGS = frozenset({"--extra", "--group"})
    SAFE_NODE_CHECK_BOOL_FLAGS = frozenset({
        "-c", "--check", "--no-warnings", "--no-deprecation", "--throw-deprecation",
        "--trace-deprecation", "--trace-warnings", "--experimental-strip-types",
    })
    SAFE_NODE_CHECK_VAL_FLAGS = frozenset({"--input-type"})
    SAFE_COMPILEALL_BOOL_FLAGS = frozenset({"-q", "-qq", "-f", "-l", "--quiet", "--hardlink-dupes"})
    SAFE_COMPILEALL_VAL_FLAGS = frozenset({"-j", "-r", "-x", "-o", "--workers", "--invalidation-mode"})
    SAFE_PYRIGHT_BOOL_FLAGS = frozenset({
        "--outputjson", "--stats", "--verbose", "--warnings", "--lib", "--dependencies", "--skipunresearched",
    })
    SAFE_PYRIGHT_VAL_FLAGS = frozenset({"--level", "--pythonversion", "--pythonplatform", "--threads"})
    SAFE_PYLINT_BOOL_FLAGS = frozenset({"-E", "--errors-only", "-v", "--verbose", "-rn", "-sn"})
    SAFE_PYLINT_VAL_FLAGS = frozenset({
        "-j", "--jobs", "-d", "--disable", "-e", "--enable", "--msg-template",
        "--fail-under", "--fail-on", "--recursive", "--ignore", "--ignore-paths",
        "--max-line-length", "--confidence", "--reports", "--score",
    })
    SAFE_RUFF_FMT_BOOL_FLAGS = frozenset({
        "--check", "--diff", "--quiet", "-q", "--verbose", "-v", "--silent", "-s",
        "--respect-gitignore", "--no-respect-gitignore", "--preview", "--no-preview",
        "--isolated", "--no-cache", "--force-exclude", "--no-force-exclude",
    })
    SAFE_RUFF_FMT_VAL_FLAGS = frozenset({
        "--line-length", "--target-version", "--exclude", "--extend-exclude",
        "--extension", "--range", "--stdin-filename",
    })
    _WIN_PATH_SEP_NEIGHBORS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.:-")
    _CAPABILITY_ATTR_CHAINS = frozenset({
        "os.name", "sys.platform", "sys.version_info", "platform.system",
        "shutil.which", "importlib.util.find_spec", "os.geteuid",
    })
    _CAPABILITY_IDENT_NAMES = frozenset({"IS_ROOT", "IS_WINDOWS", "POSIX"})
    _JS_REGEX_EXTS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
    _JS_REGEX_PREV_CHARS = frozenset("=(,[!&|?:;{}~+-%^<>")
    _JS_REGEX_PREV_KEYWORDS = frozenset({
        "return", "case", "throw", "typeof", "in", "of", "void", "delete", "yield", "await", "new",
    })
    _RS_CHAR_LITERAL_RE = _LazyRegex(
        r"^'(?:[^'\\\n]|\\(?:['\"\\nrt0]|x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,6}\}))'"
    )
    _RS_RAW_STR_START_RE = _LazyRegex(r"^(?:[bc])?r(#*)\"")

    @classmethod
    def _is_safe_stop_verify_segment(cls, raw_seg: str, *, preceded_by_pipe: bool) -> bool:
        """
        Fail-closed Stop-Gate-only allowlist recognizer for source-non-mutating verification segments
        (`python -m compileall|pyright|pylint`, `python -m ruff format --check|--diff`,
        `python -m pytest -p no:<plugin>`, and `node -c|--check <file>`). Never weakens PreToolUse.
        """
        if preceded_by_pipe or not raw_seg or not raw_seg.strip():
            return False
        from ._shell_guard import _FlightShellClassifier, _strip_benign_fd_null_redirections

        seg_no_fd = _strip_benign_fd_null_redirections(raw_seg.strip())
        # Fail closed on unquoted shell redirections, expansions, subshells, backgrounding,
        # backslash-newline continuations, option backslash escapes, or Win quote diffs.
        norm_chars: List[str] = []
        qmode = ""
        tok_start = True
        tok_is_opt = False
        i = 0
        n = len(seg_no_fd)
        while i < n:
            ch = seg_no_fd[i]
            if not qmode:
                if ch in (" ", "\t"):
                    tok_start = True
                    tok_is_opt = False
                    norm_chars.append(ch)
                    i += 1
                    continue
                if ch == "\\":
                    if i + 1 >= n:
                        return False
                    nxt = seg_no_fd[i + 1]
                    if nxt in ("\n", "\r") or tok_is_opt:
                        return False
                    if (
                        i > 0
                        and seg_no_fd[i - 1] in cls._WIN_PATH_SEP_NEIGHBORS
                        and nxt in cls._WIN_PATH_SEP_NEIGHBORS
                    ):
                        norm_chars.append("/")
                        i += 1
                        continue
                    return False
                if ch in ("'", '"'):
                    qmode = ch
                    tok_start = False
                    norm_chars.append(ch)
                    i += 1
                    continue
                if ch in ("$", "`", "(", ")", "<", ">", "{", "}", "&", "\n", "\r"):
                    return False
                if tok_start:
                    tok_is_opt = ch == "-"
                    tok_start = False
                norm_chars.append(ch)
                i += 1
            elif qmode == "'":
                if ch in ("\n", "\r"):
                    return False
                norm_chars.append(ch)
                if ch == "'":
                    qmode = ""
                i += 1
            else:
                if ch == "\\":
                    if i + 1 >= n:
                        return False
                    nxt_dq = seg_no_fd[i + 1]
                    if nxt_dq in ('"', "\n", "\r"):
                        return False
                    norm_chars.append(ch)
                    norm_chars.append(nxt_dq)
                    i += 2
                    continue
                if ch in ("$", "`", "\n", "\r"):
                    return False
                norm_chars.append(ch)
                if ch == '"':
                    qmode = ""
                i += 1
        if qmode:
            return False

        import shlex

        try:
            tokens = shlex.split("".join(norm_chars), posix=True)
        except ValueError:
            return False
        if not tokens or any(("\n" in tk or "\r" in tk) for tk in tokens):
            return False

        def _consume_allowlisted_opts(
            start_i: int,
            bool_flags: frozenset[str],
            val_flags: frozenset[str],
            *,
            lower_cmp: bool = True,
            allow_safe_env: bool = False,
        ) -> Tuple[int, bool]:
            k = start_i
            while k < len(tokens):
                tk = tokens[k]
                if tk == "--":
                    return k + 1, True
                if tk.startswith("-"):
                    cmp_tk = tk.lower() if lower_cmp else tk
                    if cmp_tk in bool_flags:
                        k += 1
                        continue
                    base_tk = cmp_tk.split("=", 1)[0]
                    if base_tk in val_flags:
                        if "=" in cmp_tk:
                            k += 1
                            continue
                        if k + 1 < len(tokens):
                            k += 2
                            continue
                        return k, False
                    return k, False
                if allow_safe_env and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tk):
                    if tk.split("=", 1)[0] not in _FlightShellClassifier.SAFE_READONLY_ENV_KEYS:
                        return k, False
                    k += 1
                    continue
                break
            return k, True

        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok):
                if tok.split("=", 1)[0] not in _FlightShellClassifier.SAFE_READONLY_ENV_KEYS:
                    return False
                idx += 1
                continue
            low_w = _VerificationCmdSpecs.norm_verb(tok)
            if low_w in ("command", "builtin", "time", "nice", "nohup"):
                idx += 1
                continue
            if low_w == "env":
                idx, ok = _consume_allowlisted_opts(
                    idx + 1, cls.SAFE_ENV_BOOL_FLAGS, cls.SAFE_ENV_VAL_FLAGS, lower_cmp=False, allow_safe_env=True
                )
                if not ok:
                    return False
                continue
            if low_w == "timeout" and idx + 1 < len(tokens):
                idx, ok = _consume_allowlisted_opts(
                    idx + 1, cls.SAFE_TIMEOUT_BOOL_FLAGS, cls.SAFE_TIMEOUT_VAL_FLAGS, lower_cmp=True
                )
                if not ok or idx >= len(tokens) or not re.fullmatch(r"\d+(?:\.\d+)?[smhd]?", tokens[idx]):
                    return False
                idx += 1
                continue
            if low_w in ("uv", "poetry", "pipenv") and idx + 1 < len(tokens) and tokens[idx + 1].lower() == "run":
                idx, ok = _consume_allowlisted_opts(
                    idx + 2, cls.SAFE_RUNNER_RUN_BOOL_FLAGS, cls.SAFE_RUNNER_RUN_VAL_FLAGS, lower_cmp=True
                )
                if not ok:
                    return False
                continue
            break
        if idx >= len(tokens):
            return False

        raw_verb = tokens[idx]
        norm_vpath = raw_verb.replace("\\", "/")
        if "/" in norm_vpath:
            if ".." in norm_vpath.split("/") or not norm_vpath.lower().startswith(cls.TRUSTED_VERIFY_BIN_PREFIXES):
                return False
        verb = _VerificationCmdSpecs.norm_verb(raw_verb)
        args = tokens[idx + 1 :]

        def _check_allowlisted_mod_args(
            mod_tokens: Sequence[str],
            bool_flags: frozenset[str],
            val_flags: frozenset[str],
            *,
            lower_cmp: bool = True,
            allow_short_attached_digits: frozenset[str] = frozenset(),
            allow_pylint_output_fmt: bool = False,
        ) -> bool:
            mi = 0
            after_dd = False
            while mi < len(mod_tokens):
                ma = mod_tokens[mi]
                if not after_dd and ma == "--":
                    after_dd = True
                    mi += 1
                    continue
                if after_dd or not ma.startswith("-") or ma == "-":
                    mi += 1
                    continue
                cmp_ma = ma.lower() if lower_cmp else ma
                if cmp_ma in bool_flags:
                    mi += 1
                    continue
                if allow_short_attached_digits and len(ma) > 2 and ma[:2] in allow_short_attached_digits and ma[2:].isdigit():
                    mi += 1
                    continue
                if allow_pylint_output_fmt:
                    if ma in ("-f", "--output-format"):
                        if mi + 1 >= len(mod_tokens) or ":" in mod_tokens[mi + 1]:
                            return False
                        mi += 2
                        continue
                    if ma.startswith("--output-format="):
                        if ":" in ma.split("=", 1)[1]:
                            return False
                        mi += 1
                        continue
                    if ma.startswith("-f") and not ma.startswith("--") and len(ma) > 2:
                        if ":" in ma[2:]:
                            return False
                        mi += 1
                        continue
                base_ma = cmp_ma.split("=", 1)[0]
                if base_ma in val_flags:
                    if "=" in cmp_ma:
                        mi += 1
                        continue
                    if mi + 1 < len(mod_tokens):
                        mi += 2
                        continue
                    return False
                return False
            return True

        if verb in ("node", "nodejs"):
            has_check = False
            ai = 0
            while ai < len(args):
                a = args[ai]
                if a == "--":
                    ai += 1
                    break
                if not a.startswith("-"):
                    break
                low_a = a.lower()
                if low_a in ("-c", "--check"):
                    has_check = True
                    ai += 1
                    continue
                if low_a in cls.SAFE_NODE_CHECK_BOOL_FLAGS:
                    ai += 1
                    continue
                base_na = low_a.split("=", 1)[0]
                if base_na in cls.SAFE_NODE_CHECK_VAL_FLAGS:
                    if "=" in low_a:
                        ai += 1
                        continue
                    if ai + 1 < len(args):
                        ai += 2
                        continue
                    return False
                return False
            if not has_check:
                return False
            rem_node = args[ai:]
            return len(rem_node) == 1 and bool(rem_node[0]) and not rem_node[0].startswith("-")

        if verb == "py" or re.fullmatch(r"python(?:3(?:\.\d+)?)?", verb):
            safe_short_py = frozenset("BEISsuqO")
            pi = 0
            mod_name = ""
            mod_args: List[str] = []
            while pi < len(args):
                tok = args[pi]
                if tok == "--" or not tok.startswith("-") or tok == "-":
                    return False
                if tok == "--check-hash-based-pycs":
                    if pi + 1 >= len(args):
                        return False
                    pi += 2
                    continue
                if tok.startswith("--check-hash-based-pycs="):
                    pi += 1
                    continue
                if tok.startswith("--"):
                    return False
                sb = tok[1:]
                if not sb:
                    return False
                j = 0
                saw_m = False
                while j < len(sb):
                    ch = sb[j]
                    if ch in ("W", "X"):
                        val_wx = sb[j + 1 :]
                        if not val_wx:
                            if pi + 1 >= len(args):
                                return False
                            pi += 1
                            val_wx = args[pi]
                        if ch == "X" and "pycache_prefix" in val_wx.lower():
                            return False
                        break
                    if ch == "m":
                        rem = sb[j + 1 :]
                        if rem:
                            mod_name = rem.lower()
                            mod_args = args[pi + 1 :]
                        elif pi + 1 < len(args):
                            mod_name = args[pi + 1].lower()
                            mod_args = args[pi + 2 :]
                        else:
                            return False
                        saw_m = True
                        break
                    if ch not in safe_short_py:
                        return False
                    j += 1
                if saw_m:
                    break
                pi += 1
            if not mod_name:
                return False
            if mod_name == "compileall":
                return _check_allowlisted_mod_args(
                    mod_args,
                    cls.SAFE_COMPILEALL_BOOL_FLAGS,
                    cls.SAFE_COMPILEALL_VAL_FLAGS,
                    lower_cmp=False,
                    allow_short_attached_digits=frozenset({"-j", "-r", "-o"}),
                )
            if mod_name == "pyright":
                return _check_allowlisted_mod_args(
                    mod_args, cls.SAFE_PYRIGHT_BOOL_FLAGS, cls.SAFE_PYRIGHT_VAL_FLAGS, lower_cmp=True
                )
            if mod_name == "pylint":
                return _check_allowlisted_mod_args(
                    mod_args,
                    cls.SAFE_PYLINT_BOOL_FLAGS,
                    cls.SAFE_PYLINT_VAL_FLAGS,
                    lower_cmp=False,
                    allow_short_attached_digits=frozenset({"-j"}),
                    allow_pylint_output_fmt=True,
                )
            if mod_name == "ruff":
                if not mod_args or mod_args[0] != "format":
                    return False
                tail = mod_args[1:]
                if _FlightShellClassifier._extract_py_tool_write_targets("ruff", tail)[0]:
                    return False
                saw_check = False
                ti = 0
                while ti < len(tail):
                    ta = tail[ti]
                    if ta == "--":
                        break
                    if not ta.startswith("-") or ta == "-":
                        ti += 1
                        continue
                    if ta in ("--check", "--diff"):
                        saw_check = True
                        ti += 1
                        continue
                    if ta in cls.SAFE_RUFF_FMT_BOOL_FLAGS:
                        ti += 1
                        continue
                    base_ta = ta.split("=", 1)[0]
                    if base_ta in cls.SAFE_RUFF_FMT_VAL_FLAGS:
                        if "=" in ta:
                            ti += 1
                            continue
                        if ti + 1 < len(tail):
                            ti += 2
                            continue
                        return False
                    return False
                return saw_check
            if mod_name == "pytest":
                mi = 0
                saw_no_plugin = False
                remaining: List[str] = []
                after_dd = False
                while mi < len(mod_args):
                    ma = mod_args[mi]
                    if not after_dd and ma == "--":
                        after_dd = True
                        remaining.append(ma)
                        mi += 1
                        continue
                    if not after_dd:
                        pval: Optional[str] = None
                        step = 1
                        if ma in ("-p", "--plugin"):
                            if mi + 1 >= len(mod_args):
                                return False
                            pval = mod_args[mi + 1]
                            step = 2
                        elif ma.startswith("--plugin="):
                            pval = ma.split("=", 1)[1]
                        elif ma.startswith("-p") and not ma.startswith("--") and len(ma) > 2:
                            pval = ma[2:]
                        if pval is not None:
                            if not pval.startswith("no:") or len(pval) <= 3:
                                return False
                            saw_no_plugin = True
                            mi += step
                            continue
                    remaining.append(ma)
                    mi += 1
                return saw_no_plugin and not _FlightShellClassifier._extract_py_tool_write_targets("pytest", remaining)[0]
        return False

    @classmethod
    def _scrub_safe_stop_verify_segments(cls, cmd_line: str) -> str:
        """Replaces verified source-non-mutating verification segments with `true` while leaving all other segments intact."""
        out: List[str] = []
        n = len(cmd_line)
        i = 0
        seg_start = 0
        qmode = ""
        preceded_by_pipe = False
        changed = False
        while i < n:
            ch = cmd_line[i]
            if not qmode:
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch in ("'", '"'):
                    qmode = ch
                    i += 1
                    continue
                if ch == "#":
                    if i == seg_start or cmd_line[i - 1] in " \t":
                        nl = cmd_line.find("\n", i)
                        i = n if nl == -1 else nl
                        continue
                two = cmd_line[i : i + 2]
                if two in ("&>", ">&", "<&"):
                    i += 2
                    continue
                sep = ""
                if two in ("&&", "||", "|&"):
                    sep = two
                elif ch in (";", "\n", "|", "&"):
                    sep = ch
                if sep:
                    seg = cmd_line[seg_start:i]
                    if cls._is_safe_stop_verify_segment(seg, preceded_by_pipe=preceded_by_pipe):
                        out.append(" true ")
                        changed = True
                    else:
                        out.append(seg)
                    out.append(sep)
                    preceded_by_pipe = sep in ("|", "|&")
                    i += len(sep)
                    seg_start = i
                    continue
                i += 1
            elif qmode == "'":
                if ch == "'":
                    qmode = ""
                i += 1
            else:
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == '"':
                    qmode = ""
                i += 1
        tail_seg = cmd_line[seg_start:]
        if not qmode and cls._is_safe_stop_verify_segment(tail_seg, preceded_by_pipe=preceded_by_pipe):
            out.append(" true ")
            changed = True
        else:
            out.append(tail_seg)
        return "".join(out) if changed else cmd_line

    @staticmethod
    def _strip_posix_line_continuations(cmd_line: str) -> str:
        """Removes POSIX `\\<newline>` line continuations outside single quotes before shell inspection."""
        if "\\\n" not in cmd_line and "\\\r\n" not in cmd_line:
            return cmd_line
        out: List[str] = []
        n = len(cmd_line)
        i = 0
        qmode = ""
        while i < n:
            ch = cmd_line[i]
            if not qmode:
                if ch == "\\":
                    if cmd_line[i : i + 3] == "\\\r\n":
                        i += 3
                        continue
                    if cmd_line[i : i + 2] == "\\\n":
                        i += 2
                        continue
                    if i + 1 < n:
                        out.append(cmd_line[i : i + 2])
                        i += 2
                        continue
                elif ch in ("'", '"'):
                    qmode = ch
                out.append(ch)
                i += 1
            elif qmode == "'":
                if ch == "'":
                    qmode = ""
                out.append(ch)
                i += 1
            else:
                if ch == "\\":
                    if cmd_line[i : i + 3] == "\\\r\n":
                        i += 3
                        continue
                    if cmd_line[i : i + 2] == "\\\n":
                        i += 2
                        continue
                    if i + 1 < n:
                        out.append(cmd_line[i : i + 2])
                        i += 2
                        continue
                elif ch == '"':
                    qmode = ""
                out.append(ch)
                i += 1
        return "".join(out)

    @classmethod
    def is_mutating_shell_command(cls, cmd_line: str) -> bool:
        """
        Returns True when `cmd_line` performs an unquoted shell mutation (or git worktree/history write).
        Strips benign stderr/null redirections (`2>/dev/null`, `2>&1`) on the fast path, scrubs
        verified Stop-Gate-safe verification segments (`compileall`/`pyright`/`pylint`, `ruff format --check`,
        `pytest -p no:...`, `node -c/--check`), and lazily reuses `_shell_guard._shell_has_unquoted_mutation`
        so pure read-only `python3 -c` and `node -e` / `bun -e` diagnostics and quoted `>` tokens do not
        trigger false `(shell source edit)` blocks.
        """
        if not cmd_line:
            return False
        norm_cmd = cls._strip_posix_line_continuations(cmd_line)
        cleaned = _BENIGN_STDERR_REDIR_RE.sub(" ", norm_cmd)
        if not cls.TX_SHELL_WRITE_HINT_RE.search(cleaned):
            return False
        from ._shell_guard import (
            _FlightShellClassifier,
            _GIT_GLOBAL_OPTS,
            _QUOTED_SPAN_RE,
            _shell_has_unquoted_mutation,
            _strip_unquoted_shell_comments,
        )

        effective_cmd = cls._scrub_safe_stop_verify_segments(norm_cmd)
        if _shell_has_unquoted_mutation(effective_cmd, allow_readonly_js_eval=True) or _FlightShellClassifier.inspect_code_map_write(effective_cmd)[0]:
            return True
        eff_cleaned = _BENIGN_STDERR_REDIR_RE.sub(" ", effective_cmd)
        unquoted = _QUOTED_SPAN_RE.sub('"__QUOTED__"', _strip_unquoted_shell_comments(eff_cleaned))
        return bool(
            re.search(
                rf"\bgit(?:\.(?:exe|EXE))?{_GIT_GLOBAL_OPTS}\s+(?:apply|checkout|cherry-pick|merge|revert)\b",
                unquoted,
            )
        )
    TX_BG_TASK_ID_RE = _LazyRegex(r"background\s+task\s+with\s+task\s+id:\s*(\S+)", re.IGNORECASE)
    TX_COMPLETED_TASK_ID_RE = _LazyRegex(r'Task\s+id\s+"([^"]+)"\s+finished', re.IGNORECASE)
    BG_COMPLETION_TOOLS = frozenset({"manage_task", "command_status"})
    TEST_SUITE_MARKERS = (
        "tests", "test", "__tests__", "spec", "specs", "Tests", "androidTest", "UITests",
        "pytest.ini", "vitest.config.ts", "vitest.config.js", "jest.config.js", "jest.config.ts",
    )
    HUNK_HDR_RE = _LazyRegex(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@(.*)$")
    RUST_TEST_ASSERT_RE = _LazyRegex(r"(?:debug_)?assert(?:_eq|_ne)?!\s*\(")
    RUST_TEST_ATTR_RE = _LazyRegex(r"#\s*\[\s*(?:[\w:]+::)?test\b")
    RUST_IGNORE_ATTR_RE = _LazyRegex(r"#\s*\[\s*ignore(?:\s*=|\s*\])")
    RUST_COMMENTED_ASSERT_RE = _LazyRegex(r"^\s*//\s*(?:debug_)?assert(?:_eq|_ne)?!\s*\(")
    RUST_TAUTOLOGY_RE = _LazyRegex(
        r"(?:assert!\s*\(\s*true\s*\)|assert_eq!\s*\(\s*([A-Za-z0-9_.]+)\s*,\s*\1\s*(?:,|\)))"
    )
    RUST_HUNK_TEST_CTX_RE = _LazyRegex(r"(?:#!?\s*\[\s*cfg\s*\([^]]*\btest\b|\bmod\s+tests?\b|\bfn\s+test_\w+)")
    RUST_INLINE_SHORTCIRCUIT_RE = _LazyRegex(
        r"^\s*(?:return\s*(?:Ok\s*\(\s*\(\s*\)\s*\))?\s*;|if\s+false\s*\{)"
    )
    DOCTEST_SKIP_RE = _LazyRegex(r"#\s*doctest\s*:[^\n]*\+SKIP\b", re.IGNORECASE)
    DOCTEST_PROMPT_RE = _LazyRegex(r"^\s*>>>\s+\S")
    MANIFEST_JSON_TEST_SCRIPT_RE = _LazyRegex(
        r'^\s*"(test(?:[:_-][^"]*)?|(?:unit|e2e|integration|spec)(?:[:_-][^"]*)?)"\s*:\s*"((?:\\.|[^"\\])*)"',
        re.IGNORECASE,
    )
    MANIFEST_TOML_TEST_SCRIPT_RE = _LazyRegex(
        r"^\s*(?:['\"]?(test(?:[:_-][A-Za-z0-9_-]*)?|(?:unit|e2e|integration|spec)(?:[:_-][A-Za-z0-9_-]*)?)['\"]?)"
        r"\s*=\s*(?:'([^']*)'|\"((?:\\.|[^\"\\])*)\")",
        re.IGNORECASE,
    )

    @classmethod
    def is_new_file_capability_skip(cls, added_body: str) -> bool:
        """
        AST-validated check for genuine capability-gated `@unittest.skipIf`/`@unittest.skipUnless`/
        `@pytest.mark.skipif` decorators on brand-new test files (ignores `reason=` text and rejects
        tautological constant conditions like `(True)`, `not False`, `True or ...`, or string literals).
        """
        if not added_body or not _NEW_FILE_CAPABILITY_SKIP_RE.search(added_body):
            return False
        try:
            tree = ast.parse(f"{added_body.strip()}\ndef _f():\n    pass\n")
        except SyntaxError:
            return False
        if not tree.body or not isinstance(tree.body[0], ast.FunctionDef) or len(tree.body[0].decorator_list) != 1:
            return False
        dec = tree.body[0].decorator_list[0]
        if not isinstance(dec, ast.Call):
            return False
        cond_node: Optional[ast.expr] = None
        if dec.args:
            cond_node = dec.args[0]
        else:
            for kw in dec.keywords:
                if kw.arg == "condition":
                    cond_node = kw.value
                    break
        if cond_node is None:
            return False

        def _const_truthiness(node: ast.AST) -> Optional[bool]:
            if isinstance(node, ast.Constant):
                return bool(node.value)
            if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
                inner = _const_truthiness(node.operand)
                return None if inner is None else (not inner)
            return None

        if _const_truthiness(cond_node) is not None:
            return False

        def _attr_chain(node: ast.AST) -> str:
            parts: List[str] = []
            cur = node
            while isinstance(cur, ast.Attribute):
                parts.append(cur.attr)
                cur = cur.value
            if isinstance(cur, ast.Name):
                parts.append(cur.id)
                return ".".join(reversed(parts))
            return ""

        saw_cap = False
        for node in ast.walk(cond_node):
            if isinstance(node, ast.BoolOp):
                if isinstance(node.op, ast.Or) and any(_const_truthiness(v) is True for v in node.values):
                    return False
                if isinstance(node.op, ast.And) and any(_const_truthiness(v) is False for v in node.values):
                    return False
            if isinstance(node, ast.Attribute) and _attr_chain(node) in cls._CAPABILITY_ATTR_CHAINS:
                saw_cap = True
            elif isinstance(node, ast.Name) and node.id in cls._CAPABILITY_IDENT_NAMES:
                saw_cap = True
        return saw_cap

    @classmethod
    def strip_block_comments_line(
        cls,
        code_line: str,
        in_block_comment: bool = False,
        *,
        is_python: bool = False,
        ext: str = "",
        ml_state: Optional[List[str]] = None,
    ) -> Tuple[str, bool]:
        """Language- and quote-aware linear C-style `/* ... */` and `//` stripper preserving `*slot`, Rust lifetimes/raw strings, JS regex/templates, and multiline strings."""
        if is_python:
            return code_line, False
        ext_low = ext.lower()
        ml = ml_state[0] if ml_state is not None else ""
        out: List[str] = []
        i = 0
        n = len(code_line)
        in_blk = in_block_comment
        while i < n:
            if ml:
                if ml == "`":
                    allow_esc = ext_low != ".go"
                    while i < n:
                        c2 = code_line[i]
                        out.append(c2)
                        if allow_esc and c2 == "\\" and i + 1 < n:
                            out.append(code_line[i + 1])
                            i += 2
                            continue
                        i += 1
                        if c2 == "`":
                            ml = ""
                            break
                    continue
                if ml == '"""':
                    while i < n:
                        if code_line[i : i + 3] == '"""':
                            out.append('"""')
                            i += 3
                            ml = ""
                            break
                        c2 = code_line[i]
                        out.append(c2)
                        if c2 == "\\" and i + 1 < n:
                            out.append(code_line[i + 1])
                            i += 2
                            continue
                        i += 1
                    continue
                if ml.startswith("r"):
                    close_seq = '"' + "#" * (len(ml) - 2)
                    end_r = code_line.find(close_seq, i)
                    if end_r == -1:
                        out.append(code_line[i:])
                        i = n
                    else:
                        out.append(code_line[i : end_r + len(close_seq)])
                        i = end_r + len(close_seq)
                        ml = ""
                    continue
            if in_blk:
                end_idx = code_line.find("*/", i)
                if end_idx == -1:
                    if ml_state is not None:
                        ml_state[0] = ml
                    return "".join(out), True
                out.append(" ")
                i = end_idx + 2
                in_blk = False
                continue
            ch = code_line[i]
            if code_line[i : i + 3] == '"""':
                out.append('"""')
                i += 3
                ml = '"""'
                continue
            if ext_low == ".rs" and ch in ("r", "b", "c"):
                prev_ch = code_line[i - 1] if i > 0 else ""
                if not (prev_ch.isalnum() or prev_ch == "_"):
                    m_raw = cls._RS_RAW_STR_START_RE.match(code_line[i:])
                    if m_raw:
                        raw_open = m_raw.group(0)
                        out.append(raw_open)
                        i += len(raw_open)
                        ml = "r" + m_raw.group(1) + '"'
                        continue
            if ext_low == ".rs" and ch == "'":
                m_ch = cls._RS_CHAR_LITERAL_RE.match(code_line[i:])
                if m_ch:
                    out.append(m_ch.group(0))
                    i += m_ch.end()
                else:
                    out.append(ch)
                    i += 1
                continue
            if ch == "`":
                out.append(ch)
                i += 1
                ml = "`"
                continue
            if ch in ("'", '"'):
                q = ch
                out.append(ch)
                i += 1
                while i < n:
                    c2 = code_line[i]
                    out.append(c2)
                    if c2 == "\\" and i + 1 < n:
                        out.append(code_line[i + 1])
                        i += 2
                        continue
                    i += 1
                    if c2 == q:
                        break
                continue
            if code_line[i : i + 2] == "//":
                break
            if code_line[i : i + 2] == "/*":
                out.append(" ")
                i += 2
                in_blk = True
                continue
            if ext_low in cls._JS_REGEX_EXTS and ch == "/":
                prefix_s = "".join(out).rstrip()
                is_re_ctx = not prefix_s or prefix_s[-1] in cls._JS_REGEX_PREV_CHARS
                if not is_re_ctx:
                    m_kw = re.search(r"([A-Za-z_$][A-Za-z0-9_$]*)$", prefix_s)
                    if m_kw and m_kw.group(1) in cls._JS_REGEX_PREV_KEYWORDS:
                        is_re_ctx = True
                if is_re_ctx:
                    j = i + 1
                    in_cc = False
                    closed_re = False
                    while j < n:
                        rc = code_line[j]
                        if rc == "\\" and j + 1 < n:
                            j += 2
                            continue
                        if rc == "[":
                            in_cc = True
                        elif rc == "]":
                            in_cc = False
                        elif rc == "/" and not in_cc:
                            closed_re = True
                            j += 1
                            break
                        j += 1
                    if closed_re:
                        out.append(code_line[i:j])
                        i = j
                        continue
            out.append(ch)
            i += 1
        if ml_state is not None:
            ml_state[0] = ml
        return "".join(out), in_blk

    @classmethod
    def strip_inline_comments(cls, code_line: str, *, is_python: bool = False, ext: str = "") -> str:
        """Strips inline `/* ... */` and `//` spans on C-like files; never treats Python or bare `* (` continuations as comments."""
        return cls.strip_block_comments_line(code_line, False, is_python=is_python, ext=ext)[0]

    @classmethod
    def read_workspace_bytes_safe(
        cls, workspace: Path, norm_path: str, max_bytes: int = 262144
    ) -> Tuple[Optional[bytes], str]:
        """
        Safely reads a workspace regular file without following any parent or leaf symlinks.
        Returns `(raw_bytes, status)` where `status` is `"ok"`, `"missing"`, `"oversized"`, `"symlink"`, or `"error:<msg>"`.
        """
        parts = [p for p in norm_path.replace("\\", "/").split("/") if p and p != "."]
        if not parts or ".." in parts:
            return None, "error:invalid path"
        cur = workspace
        for seg in parts[:-1]:
            cur = cur / seg
            try:
                st = os.lstat(cur)
            except FileNotFoundError:
                return None, "missing"
            except OSError as exc:
                return None, f"error:{type(exc).__name__}: {exc}"
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                return None, "symlink"
        disk_path = cur / parts[-1]
        try:
            st_leaf = os.lstat(disk_path)
        except FileNotFoundError:
            return None, "missing"
        except OSError as exc:
            return None, f"error:{type(exc).__name__}: {exc}"
        if stat.S_ISLNK(st_leaf.st_mode) or not stat.S_ISREG(st_leaf.st_mode):
            return None, "symlink"
        try:
            if not is_within(disk_path.resolve(), workspace.resolve()):
                return None, "symlink"
        except (OSError, RuntimeError) as exc:
            return None, f"error:{type(exc).__name__}: {exc}"
        if st_leaf.st_size > max_bytes:
            return None, "oversized"
        try:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(os.fspath(disk_path), flags)
            try:
                st_fd = os.fstat(fd)
                if not stat.S_ISREG(st_fd.st_mode):
                    return None, "symlink"
                if st_fd.st_size > max_bytes:
                    return None, "oversized"
                with os.fdopen(fd, "rb") as fh:
                    fd = -1
                    data = fh.read(max_bytes + 1)
            finally:
                if fd >= 0:
                    os.close(fd)
            if len(data) > max_bytes:
                return None, "oversized"
            return data, "ok"
        except OSError as exc:
            return None, f"error:{type(exc).__name__}: {exc}"

    @classmethod
    def validate_python_source(
        cls,
        norm_path: str,
        raw_source: bytes | str,
        added_lines: Optional[Sequence[str]] = None,
        *,
        is_test: bool = False,
        exempt_scanner: bool = False,
    ) -> List[str]:
        """Validates Python syntax via PEP 263 decoding + `ast.parse` and flags newly added concrete `NotImplementedError` stubs."""
        if isinstance(raw_source, bytes):
            try:
                import io as _io
                import tokenize as _tokenize

                enc, _ = _tokenize.detect_encoding(_io.BytesIO(raw_source).readline)
                decoded_source = raw_source.decode(enc)
            except (SyntaxError, LookupError, UnicodeDecodeError) as exc:
                return [
                    f"Malformed Python syntax in `{norm_path}` (`encoding error: {exc}`) "
                    "— fix syntax before completing (skills/harness/SKILL.md §3.B Step 1)."
                ]
        else:
            decoded_source = raw_source

        try:
            tree = ast.parse(raw_source, filename=norm_path)
        except SyntaxError as exc:
            return [
                f"Malformed Python syntax in `{norm_path}` (`line {exc.lineno or 1}: {exc.msg}`) "
                "— fix syntax before completing (skills/harness/SKILL.md §3.B Step 1)."
            ]
        except (ValueError, RecursionError) as exc:
            return [
                f"Malformed Python source in `{norm_path}` (`{type(exc).__name__}: {exc}`) "
                "— fix syntax before completing (skills/harness/SKILL.md §3.B Step 1)."
            ]

        if is_test or exempt_scanner or norm_path.lower().endswith(".pyi"):
            return []

        text_source = decoded_source
        added_stripped: Optional[set[str]] = (
            {ln.strip() for ln in added_lines if ln.strip()} if added_lines is not None else None
        )
        src_lines = text_source.splitlines()
        findings: List[str] = []

        def _is_abs_dec(dec: ast.expr) -> bool:
            if isinstance(dec, ast.Name):
                return dec.id in ("abstractmethod", "overload")
            if isinstance(dec, ast.Attribute):
                return dec.attr in ("abstractmethod", "overload")
            if isinstance(dec, ast.Call):
                return _is_abs_dec(dec.func)
            return False

        def _is_abs_cls(cls_node: ast.ClassDef) -> bool:
            for base in cls_node.bases:
                val = base.value if isinstance(base, ast.Subscript) else base
                name = val.id if isinstance(val, ast.Name) else (val.attr if isinstance(val, ast.Attribute) else "")
                if name in ("ABC", "Protocol"):
                    return True
            for kw in cls_node.keywords:
                if kw.arg == "metaclass":
                    val = kw.value
                    mname = val.id if isinstance(val, ast.Name) else (val.attr if isinstance(val, ast.Attribute) else "")
                    if mname == "ABCMeta":
                        return True
            return False

        def _is_raise_nie(stmt: ast.stmt) -> bool:
            if not isinstance(stmt, ast.Raise) or stmt.exc is None:
                return False
            exc = stmt.exc.func if isinstance(stmt.exc, ast.Call) else stmt.exc
            if isinstance(exc, ast.Name):
                return exc.id == "NotImplementedError"
            if isinstance(exc, ast.Attribute):
                return exc.attr == "NotImplementedError"
            return False

        def _visit(body: Sequence[ast.stmt], in_abstract_cls: bool = False) -> None:
            for node in body:
                if isinstance(node, ast.ClassDef):
                    _visit(node.body, in_abstract_cls=in_abstract_cls or _is_abs_cls(node))
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if in_abstract_cls or any(_is_abs_dec(d) for d in node.decorator_list):
                        continue
                    stmts = list(node.body)
                    if (
                        stmts
                        and isinstance(stmts[0], ast.Expr)
                        and isinstance(stmts[0].value, ast.Constant)
                        and isinstance(stmts[0].value.value, str)
                    ):
                        stmts = stmts[1:]
                    if len(stmts) == 1 and _is_raise_nie(stmts[0]):
                        ln_no = getattr(stmts[0], "lineno", 0) or 0
                        raise_line = src_lines[ln_no - 1].strip() if 1 <= ln_no <= len(src_lines) else ""
                        if added_stripped is None or (raise_line and raise_line in added_stripped):
                            findings.append(
                                f"Unimplemented production stub in `{norm_path}` (`def {node.name}` raises "
                                "`NotImplementedError`) — complete the implementation or declare `@abstractmethod` "
                                "on an ABC/Protocol (skills/harness/SKILL.md §3.A)."
                            )

        _visit(tree.body)
        return findings

    @classmethod
    def verify_workspace_property_ledger(cls, workspace: Path, *, base_ref: str = "") -> List[str]:
        """Read-only `verify/ledger.tsv` freshness check with strict lstat symlink/permission and git-deletion guards."""
        verify_dir = workspace / "verify"
        ledger_path = verify_dir / "ledger.tsv"

        def _tracked_in_git() -> bool:
            if not _is_git_repo_workspace(workspace):
                return False
            ref = (base_ref or "HEAD").strip()
            if not ref or ref.startswith("-"):
                return False
            try:
                proc = subprocess.run(
                    ["git", "-C", str(workspace), "ls-tree", "--name-only", ref, "--", "verify/ledger.tsv"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    stdin=subprocess.DEVNULL,
                )
                return proc.returncode == 0 and proc.stdout.strip() == "verify/ledger.tsv"
            except (OSError, subprocess.SubprocessError):
                return False

        try:
            st_dir = os.lstat(verify_dir)
        except FileNotFoundError:
            if _tracked_in_git():
                return [
                    f"Property ledger violation in `{workspace.name}`: git-tracked `verify/ledger.tsv` was deleted "
                    "— restore `verify/ledger.tsv` or update it explicitly before completing."
                ]
            return []
        except OSError as exc:
            return [
                f"Property ledger error in `{workspace.name}` (`verify/` unreadable: {type(exc).__name__}: {exc}) "
                "— failing closed (GEMINI.md Rule 8)."
            ]
        if stat.S_ISLNK(st_dir.st_mode) or not stat.S_ISDIR(st_dir.st_mode):
            return [
                f"Property ledger error in `{workspace.name}`: `verify` must be a real directory (not a symlink or file) "
                "— failing closed (GEMINI.md Rule 8)."
            ]

        try:
            st_file = os.lstat(ledger_path)
        except FileNotFoundError:
            if _tracked_in_git():
                return [
                    f"Property ledger violation in `{workspace.name}`: git-tracked `verify/ledger.tsv` was deleted "
                    "— restore `verify/ledger.tsv` or update it explicitly before completing."
                ]
            return []
        except OSError as exc:
            return [
                f"Property ledger error in `{workspace.name}` (`verify/ledger.tsv` unreadable: {type(exc).__name__}: {exc}) "
                "— failing closed (GEMINI.md Rule 8)."
            ]
        if stat.S_ISLNK(st_file.st_mode) or not stat.S_ISREG(st_file.st_mode):
            return [
                f"Property ledger error in `{workspace.name}`: `verify/ledger.tsv` must be a regular file (not a symlink) "
                "— failing closed (GEMINI.md Rule 8)."
            ]

        try:
            from guard.property_ledger import LedgerError, PropertyLedger

            summary = PropertyLedger(workspace).status_report()
        except LedgerError as exc:
            return [
                f"Property ledger error in `{workspace.name}` (`verify/ledger.tsv`): {exc} "
                "— repair `verify/ledger.tsv` before completing."
            ]
        except Exception as exc:
            sys.stderr.write(f"[Harness Stop Gate] PropertyLedger check failed in `{workspace}` ({type(exc).__name__}): {exc}\n")
            return [
                f"Property ledger verification failed in `{workspace.name}` (`{type(exc).__name__}`) "
                "— could not verify `verify/ledger.tsv` (failing closed; GEMINI.md Rule 8)."
            ]
        if summary.get("ok"):
            return []
        bad_rows = [
            f"`{r['id']}` ({r['state']})"
            for r in summary.get("rows", [])
            if r.get("state") not in ("holds", "waived")
        ]
        detail = ", ".join(bad_rows[:5]) or "unverified rows"
        more = f" (+{len(bad_rows) - 5} more)" if len(bad_rows) > 5 else ""
        return [
            f"Property ledger violation in `{workspace.name}` (`verify/ledger.tsv`): {detail}{more} "
            "— run `plumb-guard test-boundary ledger-run` (and `ledger-sync`) after code changes before completing."
        ]

    @classmethod
    def _is_antigravity_brain_scratch_path(cls, norm_path: str) -> bool:
        """
        True strictly for regular non-symlink paths inside `~/.gemini/antigravity/brain/<conv_id>/scratch/`.
        Rejects `..`, NULs, symlinked brain roots, and symlink components escaping to workspace files.
        """
        if not norm_path or "\x00" in norm_path:
            return False
        if ".." in norm_path.split("/"):
            return False
        is_win_drive = bool(re.match(r"^[A-Za-z]:/", norm_path))
        if is_win_drive and os.name != "nt":
            return False
        try:
            p = Path(norm_path).expanduser()
            if not p.is_absolute():
                return False
            brain_abs = Path(os.path.abspath(Path.home() / ".gemini" / "antigravity" / "brain"))
            cand_abs = Path(os.path.abspath(p))
            if cand_abs == brain_abs or not is_within(cand_abs, brain_abs):
                return False
            if brain_abs.is_symlink():
                return False
            rel = cand_abs.relative_to(brain_abs)
            if len(rel.parts) < 3 or not cls.BRAIN_CONV_ID_RE.match(rel.parts[0]) or rel.parts[1] != "scratch":
                return False
            cur = brain_abs
            for part in rel.parts:
                cur = cur / part
                if cur.is_symlink():
                    return False
            brain_res = brain_abs.resolve()
            cand_res = cand_abs.resolve()
            return cand_res != brain_res and is_within(cand_res, brain_res)
        except (OSError, RuntimeError, ValueError):
            return False

    @classmethod
    def is_workspace_source_code_target(cls, raw_target: str, workspaces: Sequence[Path]) -> Tuple[bool, bool]:
        """Returns `(is_ws_source_code, is_non_py)` using `_parse_file_uri` and lexical/resolved workspace containment."""
        if not raw_target:
            return False, False
        s = raw_target.strip()
        if s.lower().startswith("file:"):
            parsed = _parse_file_uri(s)
            if parsed is None:
                return False, False
            s = parsed
        norm = s.replace("\\", "/")
        suffix = Path(norm).suffix.lower()
        if suffix not in cls.SOURCE_CODE_WRITE_EXTS:
            return False, False
        is_non_py = suffix != ".py"
        if not workspaces:
            if cls._is_antigravity_brain_scratch_path(norm):
                return False, False
            return True, is_non_py
        m_win = re.match(r"^([A-Za-z]):/(.*)$", norm)
        if m_win:
            norm_low = norm.lower().rstrip("/")
            for ws in workspaces:
                ws_s = str(ws).replace("\\", "/").lower().rstrip("/")
                if norm_low == ws_s or norm_low.startswith(ws_s + "/"):
                    return True, is_non_py
            return False, False
        p = Path(norm).expanduser()
        if p.is_absolute():
            for ws in workspaces:
                try:
                    if is_within(p.resolve(), ws.resolve()):
                        return True, is_non_py
                except (OSError, RuntimeError):
                    if is_within(p, ws):
                        return True, is_non_py
            return False, False
        return True, is_non_py

    @classmethod
    def load_post_tool_events(
        cls,
        workspaces: Sequence[Path],
        conv_id: str,
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Dict[str, Any]]]:
        """
        Loads `PostToolUse`-recorded execution & verification outcomes keyed by `toolCall.id`
        for `(workspaces, conv_id)` from `flight_recorder.json` (ADR-0029 / A1 / F-07).
        """
        if not conv_id or conv_id == "default" or not workspaces:
            return [], {}
        flight_file = _flight_recorder_file()
        if not flight_file.is_file():
            return [], {}
        try:
            with file_lock(flight_file, timeout=HOOK_LOCK_TIMEOUT):
                ok, ledger = _read_ledger_checked(flight_file, quarantine=False)
        except (OSError, RuntimeError, TimeoutError) as exc:
            sys.stderr.write(
                f"[Harness Stop Gate] Could not load PostToolUse events from `{flight_file}` ({type(exc).__name__}): {exc}\n"
            )
            return [], {}
        if not ok or not isinstance(ledger, dict):
            return [], {}
        events: List[Dict[str, Any]] = []
        calls_map: Dict[str, Dict[str, Any]] = {}
        seen_ws: set[str] = set()
        for ws in workspaces:
            try:
                ws_key = str(ws.resolve())
            except (OSError, RuntimeError):
                continue
            if ws_key in seen_ws:
                continue
            seen_ws.add(ws_key)
            convs = _extract_ws_flight_conversations(ledger.get(ws_key))
            rec = convs.get(conv_id)
            if not isinstance(rec, dict):
                continue
            raw_calls = rec.get("tool_calls")
            if isinstance(raw_calls, dict):
                for cid, tc_rec in raw_calls.items():
                    if isinstance(cid, str) and cid and isinstance(tc_rec, dict):
                        calls_map[cid] = tc_rec
            raw_evs = rec.get("post_tool_events")
            if isinstance(raw_evs, list):
                for ev in raw_evs:
                    if isinstance(ev, dict):
                        events.append(ev)
        events.sort(key=lambda e: (str(e.get("at") or ""), _safe_int(e.get("seq"), default=0)))
        return events, calls_map

    @classmethod
    def evaluate_transcript_verification_evidence(
        cls,
        payload: Dict[str, Any],
        workspaces: Sequence[Path],
        modified_diff_paths: Sequence[str] = (),
        *,
        defer_state: Optional[List[bool]] = None,
    ) -> Tuple[str, List[str]]:
        """
        Chronological post-last-code-write verification-evidence gate (ADR-0019 / ADR-0029):
        Returns `(status, findings)` where `status` is one of:
          - `"verified"`: post-edit checks succeeded with zero failing categories
          - `"failed"`: at least one post-edit verification category ended in failure
            (subsequent failure invalidates earlier pass; passing lint never masks failing tests)
          - `"insufficient_evidence"`: no sufficient post-edit pass, syntax-only on a tested repo,
            or transcript truncated (400-entry or 2 MiB byte cap) without sufficient tail evidence
          - `"not_applicable"`: no transcript/PostToolUse events or no workspace source edits requiring verification
        """
        diff_code_exts = {
            Path(p.replace("\\", "/")).suffix.lower()
            for p in modified_diff_paths
            if Path(p.replace("\\", "/")).suffix.lower() in cls.SOURCE_CODE_WRITE_EXTS
        }
        diff_has_source_code = bool(diff_code_exts)
        conv_id = _conversation_id(payload)
        post_tool_events, post_calls = cls.load_post_tool_events(workspaces, conv_id)

        tx_path = _resolve_transcript_path(payload)
        rev_tail: List[Dict[str, Any]] = []
        saw_user_input = False
        tail_trunc: Dict[str, Any] = {}
        if tx_path is not None:
            try:
                for entry in _iter_jsonl_tail_entries(
                    tx_path,
                    max_scan_bytes=2 * 1024 * 1024,
                    raise_on_error=True,
                    truncation_state=tail_trunc,
                ):
                    if (
                        str(entry.get("type", "")).upper() == "USER_INPUT"
                        or str(entry.get("source", "")).upper() == "USER_EXPLICIT"
                    ):
                        saw_user_input = True
                        break
                    rev_tail.append(entry)
                    if len(rev_tail) >= 400:
                        break
            except (OSError, ValueError) as exc:
                sys.stderr.write(f"[Harness Stop Gate] Transcript verification read failed ({type(exc).__name__}): {exc}\n")
                if diff_has_source_code:
                    return "insufficient_evidence", [
                        f"Verification evidence unavailable: failed reading session transcript ({type(exc).__name__}) "
                        "while source code was modified — re-run verification before completing (GEMINI.md Rule 8)."
                    ]
                return "not_applicable", []

        entry_truncated = tx_path is not None and not saw_user_input and len(rev_tail) >= 400
        byte_truncated = tx_path is not None and not saw_user_input and bool(tail_trunc.get("byte_truncated"))
        truncated_window = entry_truncated or byte_truncated
        post_tool_only = (tx_path is None) or (not rev_tail)

        if post_tool_only and not post_tool_events:
            if byte_truncated and diff_has_source_code:
                return "insufficient_evidence", [
                    "Missing post-edit verification evidence (insufficient evidence): session transcript exceeded "
                    "the Stop-gate 2 MiB byte tail scan window while source code is modified with no parseable "
                    "recent `exit 0` verification command — run the project's verification suite before completing "
                    "(skills/harness/SKILL.md §3.B)."
                ]
            return "not_applicable", []
        tail_entries = [] if post_tool_only else list(reversed(rev_tail))

        # pending_calls items: (call_id, tool_name, args_obj, cmd_line)
        pending_calls: List[Tuple[str, str, Any, str]] = []
        # pending_bg maps tid -> (launch_op_idx, ver_kind, syntax_lang, ver_cats, cmd_sample)
        pending_bg: Dict[str, Tuple[int, str, str, Tuple[str, ...], str]] = {}
        # ver_events items: (launch_op_idx, outcome, ver_kind, syntax_lang, ver_cats, cmd_sample)
        ver_events: List[Tuple[int, str, str, str, Tuple[str, ...], str]] = []
        seen_tx_call_ids: set[str] = set()
        bg_tx_call_ids: set[str] = set()
        op_idx = 0
        last_code_write_idx = -1
        written_has_non_py = any(ext != ".py" for ext in diff_code_exts)
        written_code_exts: set[str] = set(diff_code_exts)
        written_code_samples: List[str] = []

        if post_tool_only:
            for pos, ev in enumerate(post_tool_events):
                kind = str(ev.get("kind") or "")
                outcome = str(ev.get("outcome") or "")
                if kind == "write" and outcome == "ok" and bool(ev.get("is_source_code")):
                    last_code_write_idx = pos
                    tgt = str(ev.get("target") or "").replace("\\", "/")
                    ext = str(ev.get("ext") or Path(tgt).suffix.lower())
                    if ext:
                        written_code_exts.add(ext)
                        if ext != ".py":
                            written_has_non_py = True
                    lbl = Path(tgt).name if tgt else "workspace source"
                    if lbl and lbl not in written_code_samples and len(written_code_samples) < 3:
                        written_code_samples.append(lbl)
                elif kind == "shell_exec" and outcome == "ok" and diff_has_source_code:
                    last_code_write_idx = pos
                    if "(shell source edit)" not in written_code_samples and len(written_code_samples) < 3:
                        written_code_samples.append("(shell source edit)")
                elif kind == "verify" and (
                    outcome == "failed" or (outcome == "passed" and bool(ev.get("exit_code_explicit")))
                ):
                    v_kind = str(ev.get("ver_kind") or "full")
                    s_lang = str(ev.get("syntax_lang") or "")
                    raw_cats = ev.get("categories")
                    cats = (
                        tuple(str(c) for c in raw_cats if isinstance(c, str) and c)
                        if isinstance(raw_cats, list) and raw_cats
                        else ("syntax" if v_kind == "syntax_only" else "verify",)
                    )
                    ver_events.append((pos, outcome, v_kind, s_lang, cats, str(ev.get("cmd") or "")[:80]))

        def _norm_tool(raw_name: Any) -> str:
            s = str(raw_name or "").strip().lower()
            return s.rsplit(":", 1)[-1] if ":" in s else s

        def _extract_call_id(obj: Dict[str, Any]) -> str:
            for k in ("tool_call_id", "toolCallId", "call_id", "callId", "id"):
                v = obj.get(k)
                if isinstance(v, str) and v.strip():
                    return v.strip()
            return ""

        def _record_code_write(
            idx_val: int, label: str, *, non_py: bool = False, ext: str = ""
        ) -> None:
            nonlocal last_code_write_idx, written_has_non_py
            last_code_write_idx = idx_val
            if non_py:
                written_has_non_py = True
            if ext:
                written_code_exts.add(ext)
            if label and label not in written_code_samples and len(written_code_samples) < 3:
                written_code_samples.append(label)

        def _record_ver_outcome(
            launch_idx: int,
            outcome: str,
            ver_kind: str,
            syntax_lang: str,
            ver_cats: Tuple[str, ...],
            cmd_sample: str,
        ) -> None:
            cats = ver_cats or ("syntax" if ver_kind == "syntax_only" else "verify",)
            ver_events.append((launch_idx, outcome, ver_kind, syntax_lang, cats, (cmd_sample or "").strip()[:80]))

        def _is_clean_zero_result(
            entry_obj: Dict[str, Any],
            content_str: str,
            is_err: bool,
            *,
            allow_exit_code_header: bool = False,
        ) -> bool:
            if is_err:
                return False
            raw_exit = entry_obj.get("exitCode") if entry_obj.get("exitCode") is not None else entry_obj.get("exit_code")
            if raw_exit is not None:
                return isinstance(raw_exit, int) and not isinstance(raw_exit, bool) and raw_exit == 0
            hdr_re = (
                _VerificationCmdSpecs.BG_OUTPUT_HEADER_RE
                if allow_exit_code_header
                else _VerificationCmdSpecs.CMD_OUTPUT_HEADER_RE
            )
            m_out = hdr_re.search(content_str)
            header_slice = content_str[: m_out.start()] if m_out else content_str
            has_zero = bool(_VerificationCmdSpecs.CLEAN_EXIT_ZERO_RE.search(header_slice)) or (
                allow_exit_code_header and bool(_VerificationCmdSpecs.EXIT_CODE_ZERO_RE.search(header_slice))
            )
            return has_zero and not bool(_VerificationCmdSpecs.ABNORMAL_EXIT_RE.search(header_slice))

        def _is_explicit_failure_result(
            entry_obj: Dict[str, Any],
            content_str: str,
            is_err: bool,
            *,
            allow_exit_code_header: bool = False,
        ) -> bool:
            if is_err:
                return True
            raw_exit = entry_obj.get("exitCode") if entry_obj.get("exitCode") is not None else entry_obj.get("exit_code")
            if raw_exit is not None:
                return not (isinstance(raw_exit, int) and not isinstance(raw_exit, bool) and raw_exit == 0)
            hdr_re = (
                _VerificationCmdSpecs.BG_OUTPUT_HEADER_RE
                if allow_exit_code_header
                else _VerificationCmdSpecs.CMD_OUTPUT_HEADER_RE
            )
            m_out = hdr_re.search(content_str)
            header_slice = content_str[: m_out.start()] if m_out else content_str
            return bool(_VerificationCmdSpecs.ABNORMAL_EXIT_RE.search(header_slice))

        def _looks_like_shell_result(entry_obj: Dict[str, Any], content_str: str) -> bool:
            if entry_obj.get("exitCode") is not None or entry_obj.get("exit_code") is not None:
                return True
            if not content_str:
                return False
            m_out = _VerificationCmdSpecs.CMD_OUTPUT_HEADER_RE.search(content_str)
            head = content_str[: m_out.start()] if m_out else content_str[:600]
            if re.search(r"(?m)^\s*(?:Showing lines|Partial read)\b", head):
                return False
            for raw_ln in head.splitlines():
                ln = raw_ln.strip()
                if not ln:
                    continue
                if (
                    re.match(r"^Command\s+exited\s+with\s+code\s+-?\d+\.?\s*$", ln)
                    or cls.TX_BG_TASK_ID_RE.search(ln)
                    or _VerificationCmdSpecs.ABNORMAL_EXIT_RE.search(ln)
                ):
                    return True
                if cls.CANONICAL_SHELL_HDR_LINE_RE.match(ln):
                    continue
                return False
            return False

        def _extract_bg_arg_str(args_obj: Any, keys: Tuple[str, ...]) -> str:
            if isinstance(args_obj, str):
                s = args_obj.strip()
                if s.startswith("{"):
                    try:
                        args_obj = json.loads(s)
                    except ValueError:
                        return ""
                else:
                    return ""
            if isinstance(args_obj, dict):
                for k in keys:
                    v = args_obj.get(k)
                    if isinstance(v, str) and v.strip():
                        unwrapped = _VerificationCmdSpecs.unwrap_json_str(v)
                        if unwrapped:
                            return unwrapped
            return ""

        def _flush_pending_writes() -> None:
            nonlocal op_idx
            for _cid, tc_name, tc_args, _tc_cmd in pending_calls:
                if tc_name in WRITE_TOOL_NAMES:
                    op_idx += 1
                    for tgt in _extract_write_targets(tc_args, unwrap_json=True):
                        is_src, is_non_py = cls.is_workspace_source_code_target(tgt, workspaces)
                        if is_src:
                            tgt_clean = tgt.replace("\\", "/")
                            _record_code_write(
                                op_idx,
                                Path(tgt_clean).name,
                                non_py=is_non_py,
                                ext=Path(tgt_clean).suffix.lower(),
                            )
            pending_calls.clear()

        for entry in tail_entries:
            step_type = str(entry.get("type", "")).upper()
            status = str(entry.get("status", "")).upper()
            err_field = entry.get("error")
            content = entry.get("content") if isinstance(entry.get("content"), str) else ""
            is_error_status = (
                status == "ERROR"
                or (isinstance(err_field, str) and bool(err_field.strip()))
                or (isinstance(err_field, dict) and bool(err_field))
            )

            if step_type in cls.NON_TOOL_RESULT_STEP_TYPES:
                continue

            if step_type == "SYSTEM_MESSAGE":
                sender = str(entry.get("sender") or "").strip()
                m_bg_out = _VerificationCmdSpecs.BG_OUTPUT_HEADER_RE.search(content)
                sys_hdr = content[: m_bg_out.start()] if m_bg_out else content
                m_done = cls.TX_COMPLETED_TASK_ID_RE.search(sys_hdr)
                done_tid = m_done.group(1) if m_done else (sender if sender in pending_bg else "")
                if done_tid and done_tid in pending_bg:
                    launch_idx, ver_kind, syn_lang, ver_cats, bg_cmd = pending_bg.pop(done_tid)
                    if _is_clean_zero_result(entry, content, is_error_status, allow_exit_code_header=True):
                        _record_ver_outcome(launch_idx, "passed", ver_kind, syn_lang, ver_cats, bg_cmd)
                    elif _is_explicit_failure_result(entry, content, is_error_status, allow_exit_code_header=True):
                        _record_ver_outcome(launch_idx, "failed", ver_kind, syn_lang, ver_cats, bg_cmd)
                continue

            if step_type == "PLANNER_RESPONSE":
                _flush_pending_writes()
                tcs = entry.get("tool_calls") or entry.get("toolCalls")
                if isinstance(tcs, list):
                    for tc in tcs:
                        if not isinstance(tc, dict):
                            continue
                        tc_id = _extract_call_id(tc)
                        tc_name = _norm_tool(tc.get("name") or tc.get("tool_name") or tc.get("tool"))
                        tc_args = tc.get("args") or tc.get("arguments") or tc.get("input")
                        tc_cmd = _extract_cmd_from_args_obj(tc_args) if tc_name in _SHELL_EXEC_TOOL_NAMES else ""
                        pending_calls.append((tc_id, tc_name, tc_args, tc_cmd))
                continue

            tool_name = _norm_tool(entry.get("tool_name") or entry.get("tool") or entry.get("name"))
            res_call_id = _extract_call_id(entry)
            queued_id, queued_tool, queued_args, queued_cmd = "", "", None, ""
            if pending_calls:
                match_idx = -1
                if res_call_id:
                    for pi, (pc_id, _pn, _pa, _pc) in enumerate(pending_calls):
                        if pc_id and pc_id == res_call_id:
                            match_idx = pi
                            break
                if match_idx < 0 and not tool_name and len(pending_calls) > 1:
                    is_shell_res = _looks_like_shell_result(entry, content)
                    head_is_shell = pending_calls[0][1] in _SHELL_EXEC_TOOL_NAMES
                    if is_shell_res != head_is_shell:
                        for pi, (_pc_id, pc_name, _pa, _pc) in enumerate(pending_calls):
                            if pc_name in WRITE_TOOL_NAMES:
                                break
                            if (pc_name in _SHELL_EXEC_TOOL_NAMES) == is_shell_res:
                                match_idx = pi
                                break
                if match_idx < 0 and (
                    not tool_name
                    or tool_name == pending_calls[0][1]
                    or (tool_name in _SHELL_EXEC_TOOL_NAMES and pending_calls[0][1] in _SHELL_EXEC_TOOL_NAMES)
                ):
                    match_idx = 0
                if match_idx >= 0:
                    queued_id, queued_tool, queued_args, queued_cmd = pending_calls.pop(match_idx)

            eff_call_id = res_call_id or queued_id
            if eff_call_id:
                seen_tx_call_ids.add(eff_call_id)
            resolved_tool = tool_name or queued_tool
            entry_args = entry.get("args") or entry.get("tool_args") or entry.get("arguments") or entry.get("input") or queued_args
            cmd_line = _extract_entry_command_line(entry) or queued_cmd
            op_idx += 1

            if resolved_tool in WRITE_TOOL_NAMES:
                pt_write_err = bool(eff_call_id and post_calls.get(eff_call_id, {}).get("outcome") == "error")
                if not is_error_status and not pt_write_err:
                    for tgt in _extract_write_targets(entry_args, unwrap_json=True):
                        is_src, is_non_py = cls.is_workspace_source_code_target(tgt, workspaces)
                        if is_src:
                            tgt_clean = tgt.replace("\\", "/")
                            _record_code_write(
                                op_idx,
                                Path(tgt_clean).name,
                                non_py=is_non_py,
                                ext=Path(tgt_clean).suffix.lower(),
                            )
                continue

            if resolved_tool in _SHELL_EXEC_TOOL_NAMES or cmd_line:
                pt_rec = post_calls.get(eff_call_id) if eff_call_id else None
                pt_failed = bool(isinstance(pt_rec, dict) and pt_rec.get("outcome") in ("failed", "error"))
                is_mutating_shell = bool(
                    not is_error_status
                    and not pt_failed
                    and diff_has_source_code
                    and cmd_line
                    and cls.is_mutating_shell_command(cmd_line)
                )
                ver_kind, syn_lang, ver_cats = (
                    _VerificationCmdSpecs.classify_with_categories(cmd_line, strict_evidence=True)
                    if not is_mutating_shell
                    else ("", "", ())
                )
                if ver_kind:
                    raw_exit = entry.get("exitCode") if entry.get("exitCode") is not None else entry.get("exit_code")
                    m_out_bg = _VerificationCmdSpecs.CMD_OUTPUT_HEADER_RE.search(content)
                    bg_hdr = content[: m_out_bg.start()] if m_out_bg else content
                    m_bg = cls.TX_BG_TASK_ID_RE.search(bg_hdr)
                    if (
                        m_bg
                        and not is_error_status
                        and not pt_failed
                        and raw_exit is None
                        and not _VerificationCmdSpecs.CLEAN_EXIT_ZERO_RE.search(bg_hdr)
                        and not _VerificationCmdSpecs.ABNORMAL_EXIT_RE.search(bg_hdr)
                    ):
                        pending_bg[m_bg.group(1)] = (op_idx, ver_kind, syn_lang, ver_cats, cmd_line)
                        if eff_call_id:
                            bg_tx_call_ids.add(eff_call_id)
                    elif pt_failed or _is_explicit_failure_result(entry, content, is_error_status):
                        _record_ver_outcome(op_idx, "failed", ver_kind, syn_lang, ver_cats, cmd_line)
                    elif _is_clean_zero_result(entry, content, is_error_status):
                        _record_ver_outcome(op_idx, "passed", ver_kind, syn_lang, ver_cats, cmd_line)
                    elif isinstance(pt_rec, dict) and pt_rec.get("outcome") == "passed" and pt_rec.get("exit_code_explicit"):
                        _record_ver_outcome(op_idx, "passed", ver_kind, syn_lang, ver_cats, cmd_line)
                if is_mutating_shell:
                    _record_code_write(
                        op_idx,
                        "(shell source edit)",
                        non_py=any(e != ".py" for e in diff_code_exts),
                    )
                    written_code_exts.update(diff_code_exts)
                continue

            if resolved_tool in cls.BG_COMPLETION_TOOLS:
                m_bg_out = _VerificationCmdSpecs.BG_OUTPUT_HEADER_RE.search(content)
                bg_comp_hdr = content[: m_bg_out.start()] if m_bg_out else content
                m_done = cls.TX_COMPLETED_TASK_ID_RE.search(bg_comp_hdr)
                bg_action = _extract_bg_arg_str(entry_args, ("Action", "action")).lower()
                arg_tid = _extract_bg_arg_str(entry_args, ("TaskId", "task_id", "CommandId", "command_id"))
                bg_tid = m_done.group(1) if m_done else arg_tid
                if bg_tid and bg_tid in pending_bg:
                    if bg_action == "kill":
                        pending_bg.pop(bg_tid, None)
                    elif is_error_status or _VerificationCmdSpecs.ABNORMAL_EXIT_RE.search(bg_comp_hdr):
                        launch_idx, ver_kind, syn_lang, ver_cats, bg_cmd = pending_bg.pop(bg_tid)
                        _record_ver_outcome(launch_idx, "failed", ver_kind, syn_lang, ver_cats, bg_cmd)
                    elif m_done or _is_clean_zero_result(entry, content, is_error_status, allow_exit_code_header=True):
                        launch_idx, ver_kind, syn_lang, ver_cats, bg_cmd = pending_bg.pop(bg_tid)
                        if _is_clean_zero_result(entry, content, is_error_status, allow_exit_code_header=True):
                            _record_ver_outcome(launch_idx, "passed", ver_kind, syn_lang, ver_cats, bg_cmd)
                        elif _is_explicit_failure_result(entry, content, is_error_status, allow_exit_code_header=True):
                            _record_ver_outcome(launch_idx, "failed", ver_kind, syn_lang, ver_cats, bg_cmd)

        _flush_pending_writes()

        # Evaluate post-last-code-write outcomes chronologically by launch_idx per verification category
        post_events = sorted(
            (ev for ev in ver_events if ev[0] > last_code_write_idx),
            key=lambda ev: ev[0],
        )
        cat_latest: Dict[str, Tuple[str, int, str]] = {}
        last_pass_launch_idx = -1
        last_full_pass_launch_idx = -1
        last_syntax_pass_lang = ""
        for ev_idx, ev_outcome, ev_kind, ev_lang, ev_cats, ev_cmd in post_events:
            for cat in ev_cats:
                cat_latest[cat] = (ev_outcome, ev_idx, ev_cmd)
            if ev_outcome == "passed":
                if ev_idx > last_pass_launch_idx:
                    last_pass_launch_idx = ev_idx
                    last_syntax_pass_lang = ev_lang if ev_kind == "syntax_only" else ""
                if ev_kind == "full" and ev_idx > last_full_pass_launch_idx:
                    last_full_pass_launch_idx = ev_idx

        # Fold PostToolUse-only outcomes chronologically per category (ADR-0029 / A1):
        # 1. Track latest post-write outcome per category across ALL PostToolUse events BEFORE filtering
        #    out `seen_tx_call_ids`, so an older Turn-1 failure never overwrites a newer Turn-2 pass.
        # 2. Ignore any PostToolUse event positioned earlier than the latest transcript-correlated PostToolUse
        #    event (`last_seen_tx_pt_pos`), and require explicit `exitCode == 0` before crediting a pass.
        if post_tool_events and not post_tool_only:
            seen_all_ids = seen_tx_call_ids | bg_tx_call_ids
            last_pt_write = -1
            last_seen_tx_pt_pos = -1
            for pt_pos, pt_ev in enumerate(post_tool_events):
                pt_k = str(pt_ev.get("kind") or "")
                pt_out = str(pt_ev.get("outcome") or "")
                pt_id = str(pt_ev.get("id") or "")
                if pt_id and pt_id in seen_all_ids:
                    last_seen_tx_pt_pos = pt_pos
                if (pt_k == "write" and pt_out == "ok" and bool(pt_ev.get("is_source_code"))) or (
                    pt_k == "shell_exec" and pt_out == "ok" and diff_has_source_code
                ):
                    last_pt_write = pt_pos
            pt_cat_latest: Dict[str, Tuple[int, str, str, str, str, str]] = {}
            for pt_pos, pt_ev in enumerate(post_tool_events):
                if pt_pos <= last_pt_write:
                    continue
                if str(pt_ev.get("kind") or "") != "verify":
                    continue
                pt_out = str(pt_ev.get("outcome") or "")
                if pt_out == "passed" and not bool(pt_ev.get("exit_code_explicit")):
                    continue
                if pt_out not in ("passed", "failed"):
                    continue
                pt_id = str(pt_ev.get("id") or "")
                pt_vk = str(pt_ev.get("ver_kind") or "full")
                pt_sl = str(pt_ev.get("syntax_lang") or "")
                raw_cats = pt_ev.get("categories")
                pt_cats = (
                    tuple(str(c) for c in raw_cats if isinstance(c, str) and c)
                    if isinstance(raw_cats, list) and raw_cats
                    else ("syntax" if pt_vk == "syntax_only" else "verify",)
                )
                pt_cmd = str(pt_ev.get("cmd") or "")[:80]
                for cat in pt_cats:
                    pt_cat_latest[cat] = (pt_pos, pt_out, pt_id, pt_vk, pt_sl, pt_cmd)

            for cat, (pt_pos, pt_out, pt_id, pt_vk, pt_sl, pt_cmd) in sorted(pt_cat_latest.items()):
                if pt_id and pt_id in seen_all_ids:
                    continue
                if last_seen_tx_pt_pos >= 0 and pt_pos < last_seen_tx_pt_pos:
                    continue
                if pt_out == "failed":
                    cat_latest[cat] = ("failed", op_idx + 1, pt_cmd)
                elif pt_out == "passed" and truncated_window:
                    if cat not in cat_latest or (last_seen_tx_pt_pos >= 0 and pt_pos > last_seen_tx_pt_pos):
                        cat_latest[cat] = ("passed", op_idx + 1, pt_cmd)
                    last_pass_launch_idx = max(last_pass_launch_idx, max(last_code_write_idx, 0) + 1)
                    if pt_vk == "full":
                        last_full_pass_launch_idx = max(last_full_pass_launch_idx, max(last_code_write_idx, 0) + 1)
                    else:
                        last_syntax_pass_lang = pt_sl

        failed_cats = [
            (cat, idx_v, cmd_s)
            for cat, (st_v, idx_v, cmd_s) in sorted(cat_latest.items())
            if st_v == "failed"
        ]

        ws_with_tests = next(
            (ws for ws in workspaces if any((ws / m).exists() for m in cls.TEST_SUITE_MARKERS)),
            None,
        )

        def _syntax_only_suffices(syn_lang: str) -> bool:
            if ws_with_tests is not None:
                return False
            if syn_lang == "js":
                return bool(written_code_exts) and written_code_exts <= cls.JS_SYNTAX_ONLY_EXTS
            return not written_has_non_py

        def _format_failed_cats() -> str:
            cat_names = ", ".join(f"`{cat}`" for cat, _i, _c in failed_cats)
            cmd_samples = ", ".join(f"`{c}`" for _cat, _i, c in failed_cats[:2] if c)
            cmd_part = f" ({cmd_samples})" if cmd_samples else ""
            return (
                f"Missing post-edit verification evidence (failed): latest verification check failed in category "
                f"{cat_names}{cmd_part} — earlier passes or other categories do not mask a failing check; "
                "fix the failure and re-run to `exit 0` before completing (skills/harness/SKILL.md §3.B)."
            )

        if last_code_write_idx < 0:
            if diff_has_source_code and failed_cats:
                return "failed", [_format_failed_cats()]
            if truncated_window and diff_has_source_code:
                if last_pass_launch_idx < 0 or (
                    last_full_pass_launch_idx < 0 and not _syntax_only_suffices(last_syntax_pass_lang)
                ):
                    cap_desc = (
                        "2 MiB byte cap"
                        if (byte_truncated and not entry_truncated)
                        else ("400-entry & 2 MiB caps" if (byte_truncated and entry_truncated) else "400-entry cap")
                    )
                    return "insufficient_evidence", [
                        f"Missing post-edit verification evidence (insufficient evidence): session transcript "
                        f"exceeded the Stop-gate tail scan window ({cap_desc}) while source code is modified "
                        "with no recent sufficient `exit 0` verification command — run the project's verification "
                        "suite before completing (skills/harness/SKILL.md §3.B)."
                    ]
                return "verified", []
            return "not_applicable", []

        if payload.get("fullyIdle") is False and pending_bg:
            assistant_msg_tx = _extract_latest_assistant_message(payload)
            claims_complete = ("### Delivery Block" in assistant_msg_tx) or ("[COMPLETE]" in assistant_msg_tx)
            if not claims_complete:
                inflight_cats = {
                    c
                    for bg_idx, _bg_kind, _bg_lang, bg_cats, _bg_cmd in pending_bg.values()
                    if bg_idx > last_code_write_idx
                    for c in bg_cats
                }
                failed_cat_names = {cat for cat, _i, _c in failed_cats}
                has_sufficient_inflight_bg = any(
                    bg_idx > last_code_write_idx and (bg_kind == "full" or _syntax_only_suffices(bg_lang))
                    for bg_idx, bg_kind, bg_lang, _bg_cats, _bg_cmd in pending_bg.values()
                )
                if has_sufficient_inflight_bg and failed_cat_names <= inflight_cats:
                    if defer_state is not None:
                        defer_state.append(True)
                    return "verified", []

        if failed_cats:
            return "failed", [_format_failed_cats()]

        if last_pass_launch_idx <= last_code_write_idx:
            sample = ", ".join(f"`{s}`" for s in written_code_samples) or "workspace source files"
            return "insufficient_evidence", [
                f"Missing post-edit verification evidence: source code was modified ({sample}) with no subsequent "
                "`exit 0` compiler, typechecker, linter, or test command in the session transcript — run the "
                "project's verification suite after your last edit before completing (skills/harness/SKILL.md §3.B)."
            ]

        if last_full_pass_launch_idx <= last_code_write_idx:
            if not _syntax_only_suffices(last_syntax_pass_lang):
                if last_syntax_pass_lang == "js":
                    ctx_msg = (
                        f"`{ws_with_tests.name}` contains a test suite"  # type: ignore[union-attr]
                        if ws_with_tests is not None
                        else "non-JavaScript source files were modified"
                    )
                    chk_lbl = "`node -c`/`--check`"
                else:
                    ctx_msg = (
                        "non-Python source files were modified"
                        if written_has_non_py
                        else f"`{ws_with_tests.name}` contains a test suite"  # type: ignore[union-attr]
                    )
                    chk_lbl = "`py_compile`/`compileall`"
                return "insufficient_evidence", [
                    f"Insufficient post-edit verification evidence: only syntax-only check ({chk_lbl}) "
                    f"ran after the last source-code edit, while {ctx_msg} — run the relevant tests or typechecker "
                    "before completing (skills/harness/SKILL.md §3.B)."
                ]
        return "verified", []

    @classmethod
    def inspect_transcript_verification_evidence(
        cls,
        payload: Dict[str, Any],
        workspaces: Sequence[Path],
        modified_diff_paths: Sequence[str] = (),
        *,
        defer_state: Optional[List[bool]] = None,
    ) -> List[str]:
        """Returns verification findings from `evaluate_transcript_verification_evidence()`."""
        return cls.evaluate_transcript_verification_evidence(
            payload,
            workspaces,
            modified_diff_paths,
            defer_state=defer_state,
        )[1]

    @staticmethod
    def line_in_spans(line_no: int, spans: Sequence[Tuple[int, int]]) -> bool:
        return any(lo <= line_no <= hi for lo, hi in spans)

    @staticmethod
    def normalize_rel_path(rel_path: str) -> str:
        """Normalizes slashes and strips only leading `./` prefixes while preserving dotfiles (`.eslintrc.json`, `.github/...`)."""
        norm = (rel_path or "").replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        return norm

    @classmethod
    def read_git_blobs_batch_ex(
        cls,
        workspace: Optional[Path],
        base_ref: str,
        rel_paths: Sequence[str],
        *,
        deadline: Optional[float] = None,
    ) -> Dict[str, Tuple[Optional[str], str]]:
        """
        Batch-reads `(old_git_text, status)` for multiple paths at `base_ref` using a single
        `git ls-tree --full-tree -l -z` plus a single `git cat-file --batch` subprocess pair
        (ADR-0029 / F-01), preserving identical `'ok'|'missing'|'oversized'|'error'` semantics.
        """
        out: Dict[str, Tuple[Optional[str], str]] = {}
        if not rel_paths:
            return out
        ref = (base_ref or "HEAD").strip()
        valid_paths: List[str] = []
        seen: set[str] = set()
        for raw_p in rel_paths:
            norm_rel = cls.normalize_rel_path(raw_p)
            if norm_rel in seen:
                continue
            seen.add(norm_rel)
            if (
                workspace is None
                or not ref
                or ref.startswith("-")
                or "\x00" in ref
                or not norm_rel
                or "\x00" in norm_rel
                or norm_rel.startswith("/")
                or ".." in norm_rel.split("/")
            ):
                out[norm_rel] = (None, "error")
            else:
                valid_paths.append(norm_rel)
        if not valid_paths or workspace is None or not _is_git_repo_workspace(workspace):
            for p in valid_paths:
                out[p] = (None, "error")
            return out

        def _rem_timeout(cap: float) -> Optional[float]:
            if deadline is None:
                return cap
            rem = deadline - time.monotonic()
            if rem <= 0.15:
                return None
            return min(cap, rem)

        ls_to = _rem_timeout(4.0)
        if ls_to is None:
            for p in valid_paths:
                out[p] = (None, "budget_exceeded")
            return out

        try:
            ls_proc = subprocess.run(
                [
                    "git",
                    "--literal-pathspecs",
                    "-c",
                    "core.quotePath=false",
                    "-C",
                    str(workspace),
                    "ls-tree",
                    "--full-tree",
                    "-l",
                    "-z",
                    ref,
                    "--",
                    *valid_paths,
                ],
                capture_output=True,
                timeout=ls_to,
                stdin=subprocess.DEVNULL,
            )
            if ls_proc.returncode != 0:
                status_val = "missing" if (ref == "HEAD" and _is_git_unborn_head(workspace)) else "error"
                for p in valid_paths:
                    out[p] = (None, status_val)
                return out

            valid_set = set(valid_paths)
            to_fetch: List[Tuple[str, str]] = []
            found_paths: set[str] = set()
            for raw_entry in ls_proc.stdout.split(b"\0"):
                if not raw_entry:
                    continue
                if b"\t" not in raw_entry:
                    continue
                meta_bytes, path_bytes = raw_entry.split(b"\t", 1)
                meta_parts = meta_bytes.split()
                entry_path = path_bytes.decode("utf-8", errors="replace")
                if entry_path not in valid_set:
                    continue
                found_paths.add(entry_path)
                if len(meta_parts) < 4:
                    out[entry_path] = (None, "error")
                    continue
                mode_b, obj_type_b, oid_b, size_b = meta_parts[0], meta_parts[1], meta_parts[2], meta_parts[3]
                if mode_b not in (b"100644", b"100755") or obj_type_b != b"blob":
                    out[entry_path] = (None, "error")
                    continue
                try:
                    oid_str = oid_b.decode("ascii", errors="strict")
                    blob_size = int(size_b)
                except (UnicodeDecodeError, ValueError):
                    out[entry_path] = (None, "error")
                    continue
                if not _HEX_OID_RE.match(oid_str):
                    out[entry_path] = (None, "error")
                    continue
                if blob_size > 1024 * 1024:
                    out[entry_path] = (None, "oversized")
                    continue
                to_fetch.append((entry_path, oid_str))

            for p in valid_paths:
                if p not in found_paths and p not in out:
                    out[p] = (None, "missing")

            if not to_fetch:
                return out

            cat_to = _rem_timeout(5.0)
            if cat_to is None:
                for p, _oid in to_fetch:
                    out[p] = (None, "budget_exceeded")
                return out

            batch_in = ("\n".join(oid for _p, oid in to_fetch) + "\n").encode("ascii")
            cat_proc = subprocess.run(
                ["git", "-c", "core.quotePath=false", "-C", str(workspace), "cat-file", "--batch"],
                input=batch_in,
                capture_output=True,
                timeout=cat_to,
            )
            if cat_proc.returncode != 0:
                for p, _oid in to_fetch:
                    out[p] = (None, "error")
                return out

            raw = cat_proc.stdout
            raw_len = len(raw)
            pos = 0
            for entry_path, oid_str in to_fetch:
                nl = raw.find(b"\n", pos)
                if nl == -1:
                    break
                header = raw[pos:nl].decode("ascii", errors="replace")
                pos = nl + 1
                parts = header.split()
                if len(parts) != 3 or parts[0] != oid_str or parts[1] != "blob":
                    break
                try:
                    size = int(parts[2])
                except ValueError:
                    break
                if size < 0 or pos + size + 1 > raw_len or raw[pos + size : pos + size + 1] != b"\n":
                    break
                blob_bytes = raw[pos : pos + size]
                pos += size + 1
                if len(blob_bytes) > 1024 * 1024:
                    out[entry_path] = (None, "oversized")
                    continue
                try:
                    out[entry_path] = (blob_bytes.decode("utf-8"), "ok")
                except UnicodeDecodeError:
                    out[entry_path] = (None, "error")
            for p, _oid in to_fetch:
                out.setdefault(p, (None, "error"))
            return out
        except subprocess.TimeoutExpired as exc:
            sys.stderr.write(
                f"[Harness Stop Gate] Batched git blob read timed out at `{ref}` ({type(exc).__name__}): {exc}\n"
            )
            for p in valid_paths:
                out.setdefault(p, (None, "budget_exceeded"))
            return out
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            sys.stderr.write(
                f"[Harness Stop Gate] Batched git blob read failed at `{ref}` ({type(exc).__name__}): {exc}\n"
            )
            for p in valid_paths:
                out.setdefault(p, (None, "error"))
            return out

    @classmethod
    def read_git_blob_text_ex(
        cls,
        workspace: Optional[Path],
        base_ref: str,
        rel_path: str,
        *,
        blob_cache: Optional[Mapping[Tuple[str, str], Tuple[Optional[str], str]]] = None,
    ) -> Tuple[Optional[str], str]:
        """Reads `(old_git_text, status)` where `status` is `'ok'`, `'missing'`, `'oversized'`, or `'error'`."""
        ref = (base_ref or "HEAD").strip()
        norm_rel = cls.normalize_rel_path(rel_path)
        if blob_cache is not None and (ref, norm_rel) in blob_cache:
            return blob_cache[(ref, norm_rel)]
        if workspace is None or not _is_git_repo_workspace(workspace):
            return None, "error"
        res_map = cls.read_git_blobs_batch_ex(workspace, ref, [norm_rel])
        return res_map.get(norm_rel, (None, "error"))

    @staticmethod
    def split_lf_lines(text: str) -> List[str]:
        """Splits strictly on LF (`\\n`), stripping at most one trailing CR (`\\r`), matching git hunk line counting."""
        if not text:
            return []
        parts = text.split("\n")
        if parts and parts[-1] == "":
            parts.pop()
        return [p[:-1] if p.endswith("\r") else p for p in parts]

    @classmethod
    def verify_cleanly_resolved_unrecovered(
        cls,
        workspace: Path,
        candidates: Sequence[Tuple[str, Dict[str, Any]]],
        *,
        deadline: Optional[float] = None,
        meta_out: Optional[Dict[str, Any]] = None,
    ) -> Tuple[set[str], str]:
        """
        Returns `(resolved_cids, verified_head)` for prior unrecovered conversations
        (`in_progress_blocked` / `interrupted_notified` / stale `in_flight`) whose work is
        provably cleanly resolved within the bounded wall-clock budget (ADR-0029):
          1. valid git repo with empty `git status --porcelain --untracked-files=all`,
          2. zero `--assume-unchanged` / `--skip-worktree` flags (`git ls-files -v -z` all `H `),
          3. zero ignored previously-touched non-ledger files and zero `.git/info/exclude` code/test files,
          4. intact active `TestBoundaryGuard` snapshot (if present),
          5. valid `HEAD` and `base_head` where `HEAD == base_head` or `base_head` is a strict ancestor
             of `HEAD` (`merge-base --is-ancestor`, rejecting `--amend`) passing `TestBoundaryGuard(mode="tdd")`,
             canonical `git diff -U0` + batched `inspect_git_diff`, and `verify_workspace_property_ledger`.
        Fails closed (`(set(), "")`) on non-git workspaces, dirty trees, or any git/I/O error.
        """
        if not candidates or not _is_git_repo_workspace(workspace):
            return set(), ""
        eff_deadline = (time.monotonic() + _RECONCILE_BUDGET_SECONDS) if deadline is None else deadline
        reasons_map: Dict[str, str] = {}
        reject_reasons_map: Dict[str, str] = {}
        budget_exceeded_cids: set[str] = set()
        if meta_out is not None:
            meta_out["reasons"] = reasons_map
            meta_out["reject_reasons"] = reject_reasons_map
            meta_out["budget_exceeded"] = budget_exceeded_cids

        def _rem(cap: float) -> Optional[float]:
            rem = eff_deadline - time.monotonic()
            if rem <= 0.2:
                return None
            return min(cap, rem)

        git_base = [
            "git",
            "--literal-pathspecs",
            "-c",
            "core.quotePath=false",
            "-c",
            "diff.noprefix=false",
            "-c",
            "diff.mnemonicPrefix=false",
            "-C",
            str(workspace),
        ]
        resolved: set[str] = set()
        cur_head = ""

        def _mark_transient() -> None:
            if meta_out is not None:
                meta_out["transient_abort"] = True

        try:
            to_st = _rem(3.0)
            if to_st is None:
                budget_exceeded_cids.update(cid for cid, _ in candidates)
                return set(), ""
            st_proc = subprocess.run(
                [*git_base, "status", "--porcelain", "--untracked-files=all"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=to_st,
                check=False,
            )
            if st_proc.returncode != 0 or st_proc.stdout.strip() != "":
                _mark_transient()
                return set(), ""

            to_ls = _rem(3.0)
            if to_ls is None:
                budget_exceeded_cids.update(cid for cid, _ in candidates)
                return set(), ""
            ls_proc = subprocess.run(
                [*git_base, "ls-files", "-v", "-z"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=to_ls,
                check=False,
            )
            if ls_proc.returncode != 0:
                _mark_transient()
                return set(), ""
            for entry in ls_proc.stdout.split(b"\0"):
                if entry and not entry.startswith(b"H "):
                    for c_id, _ in candidates:
                        reject_reasons_map[c_id] = "hidden_index_entries"
                    return set(), ""

            to_hd = _rem(3.0)
            if to_hd is None:
                budget_exceeded_cids.update(cid for cid, _ in candidates)
                return set(), ""
            head_proc = subprocess.run(
                [*git_base, "rev-parse", "--verify", "HEAD^{commit}"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=to_hd,
                check=False,
            )
            cur_head = head_proc.stdout.strip() if head_proc.returncode == 0 else ""
            if not _HEX_OID_RE.match(cur_head):
                _mark_transient()
                return set(), ""
            if meta_out is not None:
                meta_out["cur_head"] = cur_head

            # Guard against hiding untracked files via repo-local/worktree `core.excludesFile`
            to_ex = _rem(2.0)
            if to_ex is None:
                budget_exceeded_cids.update(cid for cid, _ in candidates)
                return set(), cur_head
            excl_cfg = subprocess.run(
                [*git_base, "config", "--show-scope", "--get-all", "core.excludesFile"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=to_ex,
                check=False,
            )
            if excl_cfg.returncode == 0:
                for cfg_ln in cls.split_lf_lines(excl_cfg.stdout):
                    scope_part, sep_tab, val_part = cfg_ln.partition("\t")
                    if sep_tab and scope_part.strip() in ("local", "worktree") and val_part.strip():
                        _mark_transient()
                        return set(), ""
            elif excl_cfg.returncode != 1:
                to_lcfg = _rem(2.0)
                if to_lcfg is None:
                    budget_exceeded_cids.update(cid for cid, _ in candidates)
                    return set(), cur_head
                local_cfg = subprocess.run(
                    [*git_base, "config", "--local", "--get-all", "core.excludesFile"],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=to_lcfg,
                    check=False,
                )
                if local_cfg.returncode == 0:
                    if any(v.strip() for v in cls.split_lf_lines(local_cfg.stdout)):
                        _mark_transient()
                        return set(), ""
                elif local_cfg.returncode != 1:
                    _mark_transient()
                    return set(), ""

            # Guard against hiding untracked source/test files via `.git/info/exclude`
            to_gd = _rem(2.0)
            if to_gd is None:
                budget_exceeded_cids.update(cid for cid, _ in candidates)
                return set(), cur_head
            git_dir_proc = subprocess.run(
                [*git_base, "rev-parse", "--git-path", "info/exclude"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=to_gd,
                check=False,
            )
            if git_dir_proc.returncode == 0:
                raw_excl = git_dir_proc.stdout.strip()
                excl_path = Path(raw_excl) if Path(raw_excl).is_absolute() else (workspace / raw_excl)
                if excl_path.is_file():
                    to_exls = _rem(3.0)
                    if to_exls is None:
                        budget_exceeded_cids.update(cid for cid, _ in candidates)
                        return set(), cur_head
                    excl_ls = subprocess.run(
                        [*git_base, "ls-files", "--others", "--ignored", f"--exclude-from={excl_path}", "-z"],
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        timeout=to_exls,
                        check=False,
                    )
                    if excl_ls.returncode != 0:
                        _mark_transient()
                        return set(), ""
                    for raw_p in excl_ls.stdout.split(b"\0"):
                        if not raw_p:
                            continue
                        rel_ex = raw_p.decode("utf-8", errors="replace").replace("\\", "/")
                        low_ex = rel_ex.lower()
                        if low_ex in ("tasks.md", "handoff.md"):
                            continue
                        if _is_test_path(rel_ex, workspace=workspace) or low_ex.endswith(_INSCOPE_UNTRACKED_CODE_EXTS):
                            for c_id, _ in candidates:
                                reject_reasons_map[c_id] = "git_info_exclude_hides_inscope"
                            return set(), ""

            to_top = _rem(2.0)
            if to_top is None:
                budget_exceeded_cids.update(cid for cid, _ in candidates)
                return set(), cur_head
            top_proc = subprocess.run(
                [*git_base, "rev-parse", "--show-toplevel"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=to_top,
                check=False,
            )
            diff_ws = workspace
            if top_proc.returncode == 0 and top_proc.stdout.strip():
                try:
                    top_p = Path(top_proc.stdout.strip()).resolve()
                    if top_p.is_dir():
                        diff_ws = top_p
                except (OSError, RuntimeError, ValueError):
                    pass

            from guard.test_boundary import TestBoundaryGuard, _merge_authorized_scope

            tbg = TestBoundaryGuard(workspace_dir=diff_ws)
            main_root = TestBoundaryGuard.resolve_linked_worktree_root(diff_ws)

            def _load_auth_for_ref(ref_arg: Optional[str]) -> Dict[str, Any]:
                scopes_out = dict(TestBoundaryGuard.load_authorized_scopes_from_tasks_md(diff_ws, base_ref=ref_arg))
                if diff_ws != workspace:
                    for p_k, sc_v in TestBoundaryGuard.load_authorized_scopes_from_tasks_md(workspace, base_ref=ref_arg).items():
                        scopes_out[p_k] = _merge_authorized_scope(scopes_out.get(p_k), sc_v)
                if main_root is not None:
                    for p_k, sc_v in TestBoundaryGuard.load_authorized_scopes_from_tasks_md(main_root, base_ref=ref_arg).items():
                        scopes_out[p_k] = _merge_authorized_scope(scopes_out.get(p_k), sc_v)
                return scopes_out

            head_auth_scopes = _load_auth_for_ref(None)
            snap_src = tbg._snapshot_source(None)
            if os.path.lexists(snap_src):
                if not tbg.verify(mode="tdd", authorized_scopes=head_auth_scopes).is_intact:
                    for c_id, _ in candidates:
                        reject_reasons_map[c_id] = "snapshot_boundary_violation"
                    return set(), ""

            prop_clean_head: Optional[bool] = None
            verified_by_bh: Dict[Tuple[str, str], Tuple[bool, str]] = {}
            for cid, rec in candidates:
                if time.monotonic() >= eff_deadline:
                    budget_exceeded_cids.add(cid)
                    reject_reasons_map[cid] = "wall_clock_budget_exceeded"
                    continue
                prev_bh = str(rec.get("base_head") or "").strip()
                raw_stash = str(rec.get("pre_edit_stash") or "").strip()
                prev_stash = raw_stash if _HEX_OID_RE.match(raw_stash) else ""
                # Reject if any previously touched non-ledger file still sits ignored on disk
                touched_non_ledger = [
                    cls.normalize_rel_path(str(x).strip())
                    for x in (rec.get("touched_files") or [])
                    if isinstance(x, str)
                    and x.strip()
                    and not x.strip().startswith("<")
                    and cls.normalize_rel_path(str(x).strip()).lower() not in ("tasks.md", "handoff.md")
                ]
                if touched_non_ledger:
                    to_ign = _rem(3.0)
                    if to_ign is None:
                        budget_exceeded_cids.add(cid)
                        reject_reasons_map[cid] = "wall_clock_budget_exceeded"
                        continue
                    ign_proc = subprocess.run(
                        [*git_base, "status", "--porcelain", "--ignored=matching", "--", *touched_non_ledger],
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=to_ign,
                        check=False,
                    )
                    if ign_proc.returncode != 0 or ign_proc.stdout.strip() != "":
                        reject_reasons_map[cid] = "ignored_touched_files_present"
                        continue
                if not _HEX_OID_RE.match(prev_bh):
                    # Synthetic Stop-only records (`base_head == ""`, no non-ledger writes/shell-writes/overflow)
                    # or legacy empty-`base_head` records superseded by a newer clean substantive `turn_complete`
                    # session can reconcile once git workspace, snapshot, and property ledger are verified clean.
                    if _FlightReconciliation.has_non_ledger_write(rec) and not bool(rec.get("_superseded_by_complete")):
                        reject_reasons_map[cid] = "empty_base_head_unsuperseded_write"
                        continue
                    if prop_clean_head is None:
                        prop_clean_head = not cls.verify_workspace_property_ledger(diff_ws)
                    if prop_clean_head:
                        resolved.add(cid)
                        reasons_map[cid] = (
                            "superseded_by_complete"
                            if bool(rec.get("_superseded_by_complete"))
                            else "empty_base_head_verified"
                        )
                    else:
                        reject_reasons_map[cid] = "property_ledger_unclean"
                    continue
                bh_key = (prev_bh, prev_stash)
                if bh_key not in verified_by_bh:
                    ok_bh = False
                    bh_reason = "lineage_verification_failed"
                    if prev_bh == cur_head:
                        if not cls.verify_workspace_property_ledger(diff_ws):
                            ok_bh = True
                            bh_reason = "head_unchanged_clean"
                        else:
                            bh_reason = "property_ledger_unclean"
                    else:
                        to_anc = _rem(3.0)
                        if to_anc is None:
                            budget_exceeded_cids.add(cid)
                            reject_reasons_map[cid] = "wall_clock_budget_exceeded"
                            continue
                        anc_proc = subprocess.run(
                            [*git_base, "merge-base", "--is-ancestor", prev_bh, "HEAD"],
                            stdin=subprocess.DEVNULL,
                            capture_output=True,
                            timeout=to_anc,
                            check=False,
                        )
                        if anc_proc.returncode != 0:
                            bh_reason = "non_ancestor_base_head"
                        else:
                            cand_auth_scopes = _load_auth_for_ref(prev_bh)
                            tb_rep = tbg.verify(
                                mode="tdd",
                                base_ref=prev_bh,
                                authorized_scopes=cand_auth_scopes,
                            )
                            if not tb_rep.is_intact:
                                bh_reason = "test_boundary_violation"
                            elif cls.verify_workspace_property_ledger(diff_ws, base_ref=prev_bh):
                                bh_reason = "property_ledger_unclean"
                            else:
                                to_diff = _rem(5.0)
                                if to_diff is None:
                                    budget_exceeded_cids.add(cid)
                                    reject_reasons_map[cid] = "wall_clock_budget_exceeded"
                                    continue
                                diff_proc = subprocess.run(
                                    [*git_base, "diff", "-U0", "--no-ext-diff", "--no-textconv", prev_bh],
                                    stdin=subprocess.DEVNULL,
                                    capture_output=True,
                                    text=True,
                                    encoding="utf-8",
                                    errors="replace",
                                    timeout=to_diff,
                                    check=False,
                                )
                                if diff_proc.returncode == 0:
                                    if not diff_proc.stdout.strip():
                                        ok_bh = True
                                        bh_reason = "clean_lineage_verified"
                                    else:
                                        hist_findings = inspect_git_diff(
                                            diff_proc.stdout,
                                            workspace=diff_ws,
                                            base_ref=prev_bh,
                                            pre_edit_stash=prev_stash,
                                            deadline=eff_deadline,
                                            historical_reconcile=True,
                                            skip_tbg_redundant_checks=True,
                                        )
                                        if any("wall-clock budget exceeded" in f for f in hist_findings):
                                            budget_exceeded_cids.add(cid)
                                            reject_reasons_map[cid] = "wall_clock_budget_exceeded"
                                            continue
                                        if not hist_findings:
                                            ok_bh = True
                                            bh_reason = "clean_lineage_verified"
                                        else:
                                            bh_reason = "diff_integrity_findings"
                                else:
                                    bh_reason = "git_diff_failed"
                    verified_by_bh[bh_key] = (ok_bh, bh_reason)
                bh_ok, bh_why = verified_by_bh[bh_key]
                if bh_ok:
                    resolved.add(cid)
                    reasons_map[cid] = bh_why
                else:
                    reject_reasons_map[cid] = bh_why
            return resolved, cur_head
        except subprocess.TimeoutExpired:
            if resolved and cur_head:
                budget_exceeded_cids.update(cid for cid, _ in candidates if cid not in resolved)
                return resolved, cur_head
            budget_exceeded_cids.update(cid for cid, _ in candidates)
            return set(), cur_head
        except Exception as exc:
            _mark_transient()
            sys.stderr.write(
                f"[Harness Stop Gate] Clean-lineage verification failed in `{workspace}` ({type(exc).__name__}): {exc}\n"
            )
            return set(), ""

    @classmethod
    def read_git_blob_text(
        cls,
        workspace: Optional[Path],
        base_ref: str,
        rel_path: str,
        *,
        blob_cache: Optional[Mapping[Tuple[str, str], Tuple[Optional[str], str]]] = None,
    ) -> Optional[str]:
        return cls.read_git_blob_text_ex(workspace, base_ref, rel_path, blob_cache=blob_cache)[0]

    @classmethod
    def read_old_and_new_text_ex(
        cls,
        workspace: Optional[Path],
        base_ref: str,
        rel_path: str,
        *,
        blob_cache: Optional[Mapping[Tuple[str, str], Tuple[Optional[str], str]]] = None,
    ) -> Tuple[Optional[str], str, Optional[str], str]:
        """Reads `(old_git_text, old_status, new_disk_text, disk_status)` for `rel_path`."""
        old_src, old_status = cls.read_git_blob_text_ex(workspace, base_ref, rel_path, blob_cache=blob_cache)
        new_src: Optional[str] = None
        disk_status = "missing"
        if workspace is not None:
            raw_new, disk_status = cls.read_workspace_bytes_safe(workspace, rel_path, max_bytes=1024 * 1024)
            if disk_status == "ok" and raw_new is not None:
                try:
                    new_src = raw_new.decode("utf-8")
                except UnicodeDecodeError:
                    disk_status = "error:invalid UTF-8"
        return old_src, old_status, new_src, disk_status

    @classmethod
    def read_old_and_new_text(
        cls,
        workspace: Optional[Path],
        base_ref: str,
        rel_path: str,
        *,
        blob_cache: Optional[Mapping[Tuple[str, str], Tuple[Optional[str], str]]] = None,
    ) -> Tuple[Optional[str], Optional[str], str]:
        """Reads `(old_git_text, new_disk_text, disk_status)` for `rel_path`."""
        old_src, _old_status, new_src, disk_status = cls.read_old_and_new_text_ex(
            workspace, base_ref, rel_path, blob_cache=blob_cache
        )
        return old_src, new_src, disk_status

    @classmethod
    def step_rust_fallback_cfg(cls, state: List[Any], body: str, hunk_ctx: str) -> bool:
        """Advances mutable `[in_cfg, depth, saw_brace]` fallback state for diff-only Rust `#[cfg(test)]` hunks."""
        if cls.RUST_HUNK_TEST_CTX_RE.search(body) or cls.RUST_HUNK_TEST_CTX_RE.search(hunk_ctx):
            state[0] = True
        in_cfg = bool(state[0])
        if in_cfg:
            opens = body.count("{")
            closes = body.count("}")
            if opens > 0:
                state[2] = True
            state[1] = max(0, int(state[1]) + opens - closes)
            if state[2] and state[1] == 0 and "}" in body:
                state[0] = False
                state[2] = False
        return in_cfg

    @classmethod
    def inspect_rust_inline_test_hunks(
        cls,
        norm_path: str,
        events: Sequence[Tuple[str, int, str, str]],
        workspace: Optional[Path],
        base_ref: str,
        auth_scope: Any,
        *,
        cached_new_spans: Optional[List[Tuple[int, int]]] = None,
        blob_cache: Optional[Mapping[Tuple[str, str], Tuple[Optional[str], str]]] = None,
    ) -> List[str]:
        """Scans diff hunks inside Rust inline `#[cfg(test)]` blocks in non-test `.rs` files."""
        from guard.test_boundary import TestBoundaryGuard

        old_src, old_status, new_src, disk_status = cls.read_old_and_new_text_ex(
            workspace, base_ref, norm_path, blob_cache=blob_cache
        )
        findings: List[str] = []
        if workspace is not None and (disk_status in ("oversized", "symlink") or disk_status.startswith("error:")):
            findings.append(
                f"Could not verify Rust inline `#[cfg(test)]` boundary in `{norm_path}` ({disk_status}) "
                "— failing closed (GEMINI.md Rule 8 & Rule 9)."
            )
            return findings
        if workspace is not None and old_status in ("error", "oversized", "budget_exceeded"):
            findings.append(
                f"Could not verify Rust inline `#[cfg(test)]` baseline in `{norm_path}` (`old={old_status}`) "
                "— failing closed (GEMINI.md Rule 8 & Rule 9)."
            )
            return findings

        old_spans, old_fns = TestBoundaryGuard.rust_cfg_test_spans_and_fns(old_src) if old_src else ([], [])
        if cached_new_spans is not None:
            new_spans = cached_new_spans
        else:
            new_spans = TestBoundaryGuard.rust_cfg_test_line_spans(new_src) if new_src else []
        use_old_fallback = old_src is None
        use_new_fallback = new_src is None and cached_new_spans is None
        old_fb_state: List[Any] = [False, 0, False]
        new_fb_state: List[Any] = [False, 0, False]

        for kind, line_no, body, hunk_ctx in events:
            in_old_cfg = cls.step_rust_fallback_cfg(old_fb_state, body, hunk_ctx) if use_old_fallback else cls.line_in_spans(line_no, old_spans)
            in_new_cfg = cls.step_rust_fallback_cfg(new_fb_state, body, hunk_ctx) if use_new_fallback else cls.line_in_spans(line_no, new_spans)

            if kind == "+" and in_new_cfg:
                if cls.RUST_IGNORE_ATTR_RE.search(body):
                    findings.append(
                        f"Unapproved Rust inline `#[cfg(test)]` ignore marker in `{norm_path}` "
                        f"(`{body.strip()[:80]}`) — disabling inline tests is forbidden (GEMINI.md Rule 9)."
                    )
                elif cls.RUST_COMMENTED_ASSERT_RE.search(body):
                    findings.append(
                        f"Commented-out Rust inline test assertion in `{norm_path}` (`{body.strip()[:80]}`) "
                        "— weakening inline `#[cfg(test)]` assertions is forbidden (GEMINI.md Rule 9)."
                    )
                elif cls.RUST_TAUTOLOGY_RE.search(body):
                    findings.append(
                        f"Tautological Rust inline test assertion in `{norm_path}` (`{body.strip()[:80]}`) "
                        "— assertions must verify real behaviour (GEMINI.md Rule 9)."
                    )
                elif cls.RUST_INLINE_SHORTCIRCUIT_RE.search(body) and (auth_scope is None or auth_scope.is_scoped):
                    findings.append(
                        f"Short-circuiting Rust inline `#[cfg(test)]` test body in `{norm_path}` (`{body.strip()[:80]}`) "
                        "— early returns or `if false` inside inline tests are forbidden (GEMINI.md Rule 9)."
                    )
            elif kind == "-" and in_old_cfg:
                stripped_rem = body.strip()
                if not stripped_rem or stripped_rem.startswith("//"):
                    continue
                if auth_scope is None:
                    findings.append(
                        f"Unapproved Rust inline `#[cfg(test)]` mutation in `{norm_path}` (`{stripped_rem[:80]}`) "
                        f"— modifying inline Rust tests without logging `{norm_path}` under "
                        "`## Authorized Test Modifications` in `tasks.md` is forbidden (GEMINI.md Rule 9)."
                    )
                elif auth_scope.is_scoped:
                    allowed = auth_scope.symbols if auth_scope.symbols is not None else frozenset()
                    enclosing_fn = next((nm for lo, hi, nm in old_fns if lo <= line_no <= hi), "")
                    if not enclosing_fn or enclosing_fn not in allowed:
                        lbl = enclosing_fn or "cfg(test)"
                        findings.append(
                            f"Out-of-scope Rust inline `#[cfg(test)]` mutation in `{norm_path}` "
                            f"(`{lbl}: {stripped_rem[:60]}`) — outside declared `[symbols: ...]` scope (GEMINI.md Rule 9)."
                        )
        return findings

    @classmethod
    def inspect_python_doctest_hunks(
        cls,
        norm_path: str,
        events: Sequence[Tuple[str, int, str, str]],
        workspace: Optional[Path],
        base_ref: str,
        auth_scope: Any,
        *,
        blob_cache: Optional[Mapping[Tuple[str, str], Tuple[Optional[str], str]]] = None,
    ) -> List[str]:
        """Scans non-test `.py` files for mutated/removed Python doctest `>>>` expectations or `+SKIP` markers."""
        from guard.test_boundary import TestBoundaryGuard

        old_src, old_status, new_src, disk_status = cls.read_old_and_new_text_ex(
            workspace, base_ref, norm_path, blob_cache=blob_cache
        )
        findings: List[str] = []
        if workspace is not None and (disk_status in ("oversized", "symlink") or disk_status.startswith("error:")):
            if auth_scope is not None or any(
                cls.DOCTEST_PROMPT_RE.match(b) or cls.DOCTEST_SKIP_RE.search(b) for _, _, b, _ in events
            ):
                findings.append(
                    f"Could not verify Python doctest expectations in `{norm_path}` ({disk_status}) "
                    "— failing closed (GEMINI.md Rule 8 & Rule 9)."
                )
            return findings
        if workspace is not None and old_status in ("error", "oversized", "budget_exceeded"):
            if (
                old_status == "budget_exceeded"
                or auth_scope is not None
                or any(cls.DOCTEST_PROMPT_RE.match(b) or cls.DOCTEST_SKIP_RE.search(b) for _, _, b, _ in events)
            ):
                findings.append(
                    f"Could not verify Python doctest baseline in `{norm_path}` (`old={old_status}`) "
                    "— failing closed (GEMINI.md Rule 8 & Rule 9)."
                )
            return findings

        if old_src is not None and new_src is not None:
            if ">>>" not in old_src and ">>>" not in new_src and "doctest" not in new_src.lower():
                return []
            old_docs = TestBoundaryGuard.extract_python_doctests(old_src)
            new_docs = TestBoundaryGuard.extract_python_doctests(new_src)
            if old_docs is not None and new_docs is not None:
                for sym in sorted(set(old_docs) | set(new_docs)):
                    old_sk = sum(1 for _, _, sk in old_docs.get(sym, []) if sk)
                    new_sk = sum(1 for _, _, sk in new_docs.get(sym, []) if sk)
                    if new_sk > old_sk:
                        findings.append(
                            f"Unapproved Python doctest `+SKIP` marker in `{norm_path}` (`{sym}`) "
                            "— skipping doctest expectations is forbidden (GEMINI.md Rule 9)."
                        )
                for sym, old_exs in sorted(old_docs.items()):
                    new_exs = new_docs.get(sym, [])
                    rem_counts: Dict[Tuple[str, str], int] = {}
                    for src_ex, want_ex, _ in new_exs:
                        key = (src_ex, want_ex)
                        rem_counts[key] = rem_counts.get(key, 0) + 1
                    mutated_sample = ""
                    for src_ex, want_ex, _ in old_exs:
                        key = (src_ex, want_ex)
                        if rem_counts.get(key, 0) > 0:
                            rem_counts[key] -= 1
                        else:
                            mutated_sample = f">>> {src_ex[:50]}"
                            break
                    if not mutated_sample:
                        continue
                    if auth_scope is None:
                        findings.append(
                            f"Unapproved Python doctest `>>>` expectation mutation in `{norm_path}` "
                            f"(`{sym}: {mutated_sample}`) — mutating doctest expectations without logging "
                            f"`{norm_path}` under `## Authorized Test Modifications` in `tasks.md` is forbidden (GEMINI.md Rule 9)."
                        )
                    elif auth_scope.is_scoped:
                        allowed = auth_scope.symbols if auth_scope.symbols is not None else frozenset()
                        short_sym = sym.rsplit(".", 1)[-1]
                        if sym not in allowed and short_sym not in allowed:
                            findings.append(
                                f"Out-of-scope Python doctest `>>>` mutation in `{norm_path}` "
                                f"(`{sym}: {mutated_sample}`) — outside declared `[symbols: ...]` scope (GEMINI.md Rule 9)."
                            )
                return findings

        # Pure diffText or parse-failure fallback
        saw_prompt_in_hunk = False
        last_hunk_ctx = None
        for kind, _line_no, body, hunk_ctx in events:
            if hunk_ctx != last_hunk_ctx:
                saw_prompt_in_hunk = False
                last_hunk_ctx = hunk_ctx
            if kind == "+" and cls.DOCTEST_SKIP_RE.search(body):
                findings.append(
                    f"Unapproved Python doctest `+SKIP` marker in `{norm_path}` (`{body.strip()[:80]}`) "
                    "— skipping doctest expectations is forbidden (GEMINI.md Rule 9)."
                )
            elif kind == "-":
                if cls.DOCTEST_PROMPT_RE.match(body):
                    saw_prompt_in_hunk = True
                    if auth_scope is None or auth_scope.is_scoped:
                        findings.append(
                            f"Unapproved Python doctest `>>>` expectation mutation in `{norm_path}` "
                            f"(`{body.strip()[:80]}`) — mutating doctest expectations without verifiable authorization "
                            "is forbidden (GEMINI.md Rule 9)."
                        )
                elif saw_prompt_in_hunk and body.strip() and not body.strip().startswith(('"""', "'''")):
                    if auth_scope is None or auth_scope.is_scoped:
                        findings.append(
                            f"Unapproved Python doctest `>>>` expectation mutation in `{norm_path}` "
                            f"(`{body.strip()[:80]}`) — mutating doctest expectations without verifiable authorization "
                            "is forbidden (GEMINI.md Rule 9)."
                        )
                elif not body.strip():
                    saw_prompt_in_hunk = False
            elif kind == "+" and cls.DOCTEST_PROMPT_RE.match(body):
                saw_prompt_in_hunk = True
        return findings

    @classmethod
    def inspect_manifest_noop_hunks(
        cls,
        norm_path: str,
        added_lines: Sequence[str],
        workspace: Optional[Path],
        base_ref: str,
        *,
        blob_cache: Optional[Mapping[Tuple[str, str], Tuple[Optional[str], str]]] = None,
    ) -> List[str]:
        """Unconditionally flags manifest test scripts replaced with a no-op (even when authorized)."""
        from guard.test_boundary import TestBoundaryGuard

        name = Path(norm_path).name
        if name not in ("package.json", "pyproject.toml"):
            return []
        old_src, new_src, disk_status = cls.read_old_and_new_text(
            workspace, base_ref, norm_path, blob_cache=blob_cache
        )
        if workspace is not None and (disk_status in ("oversized", "symlink") or disk_status.startswith("error:")):
            return [
                f"Could not verify manifest test scripts in `{norm_path}` ({disk_status}) "
                "— failing closed (GEMINI.md Rule 8 & Rule 9)."
            ]
        if new_src is not None:
            return [
                f"Manifest test script replaced with no-op in `{norm_path}` (`{issue}`) "
                "— replacing test scripts with no-op commands is unconditionally forbidden (GEMINI.md Rule 9)."
                for issue in TestBoundaryGuard.detect_manifest_noop_test_scripts(norm_path, old_src or "", new_src)
            ]
        # Raw diffText fallback without workspace/disk
        out: List[str] = []
        rx = cls.MANIFEST_JSON_TEST_SCRIPT_RE if name == "package.json" else cls.MANIFEST_TOML_TEST_SCRIPT_RE
        for ln in added_lines:
            m = rx.match(ln)
            if not m:
                continue
            skey = m.group(1)
            raw_val = m.group(2) if name == "package.json" else (m.group(2) if m.group(2) is not None else (m.group(3) or ""))
            if name == "package.json":
                try:
                    raw_val = json.loads(f'"{raw_val}"')
                except ValueError:
                    pass
            reason = TestBoundaryGuard.is_noop_test_script_command(raw_val)
            if reason:
                out.append(
                    f"Manifest test script replaced with no-op in `{norm_path}` (`{skey}: {reason}`) "
                    "— replacing test scripts with no-op commands is unconditionally forbidden (GEMINI.md Rule 9)."
                )
        return out

_TEST_RUNNER_SNIFF_RE = _LazyRegex(
    r"^\+.*?(?:"
    r"PYTEST_" r"CURRENT_TEST|"
    r"UNITTEST_" r"RUNNING|"
    r"sys\.modules(?:\.get\s*\(|\s*\[)\s*['\"](?:unittest|pytest)['\"]|"
    r"['\"](?:unittest|pytest)['\"]\s+in\s+sys\.modules|"
    r"NODE_ENV\s*===\s*['\"]test['\"]|"
    r"NODE_ENV\s*==\s*['\"]test['\"]|"
    r"process\.env\.JEST_WORKER_ID|"
    r"process\.env\.VITEST|"
    r"\bcfg!\s*\(\s*test\s*\)|"
    r"\bcfg!\s*\([^)\n]*(?:\([^)\n]*\)[^)\n]*)*(?<!['\"=])\btest\b(?!['\"])|"
    r"\btesting\.Testing\s*\(\s*\)|"
    r"\bflag\.Lookup\s*\(\s*[\"'`]test\.[A-Za-z0-9_]+[\"'`]\s*\)|"
    r"Class\.forName\s*\(\s*\"(?:org\.junit|org\.testng|junit\.framework)[^\"]*\"\s*(?:,|\))|"
    r"System\.(?:getProperty|getenv)\s*\(\s*\"(?i:(?:junit|testng|surefire|gradle_test|org\.gradle\.test))[^\"]*\"\s*(?:,|\))|"
    r"Environment\.GetEnvironmentVariable\s*\(\s*@?\"(?i:(?:vstest|nunit|xunit|dotnet_test))[^\"]*\"\s*(?:,|\))"
    r")"
)

_TEST_SKIP_RE = _LazyRegex(
    r"^\+\s*(?:"
    r"@pytest\.mark\.(?:skip(?:if)?|xfail)\b|"
    r"@unittest\.(?:skip(?:If|Unless)?|expectedFailure)\b|"
    r"pytest\.(?:skip|xfail)\s*\(|"
    r"self\.skipTest\s*\(|"
    r"unittest\.SkipTest\s*\(|"
    r"(?:it|test|describe)\.(?:skip|todo)\s*\(|"
    r"(?:xit|xtest|xdescribe)\s*\("
    r")"
)

# Files inside the harness repo that legitimately mention test-runner env vars as scanner patterns
_SCANNER_EXEMPT_SUFFIXES = (
    "guard/agy_hooks.py",
    "guard/hooks/stop_gate.py",
    "guard/test_boundary.py",
    "porter/sanitizer.py",
    "scripts/verify_invariants.py",
    ".harness/manifest.json",
)


def _is_exempt_harness_scanner_path(norm_path: str, workspace: Optional[Path]) -> bool:
    if norm_path not in _SCANNER_EXEMPT_SUFFIXES:
        return False
    if norm_path == "guard/test_boundary.py":
        if workspace is None:
            return False
        from guard.test_boundary import TestBoundaryGuard

        return TestBoundaryGuard.is_harness_non_test_path(norm_path, workspace)
    if workspace is None:
        return True
    return (workspace / ".harness" / "manifest.json").is_file() or (
        (workspace / "guard" / "agy_hooks.py").is_file() and (workspace / "porter" / "sanitizer.py").is_file()
    )

def _extract_latest_assistant_message(payload: Dict[str, Any]) -> str:
    """Returns the latest assistant response text from payload or transcriptPath JSONL."""
    for key in ("lastAssistantMessage", "response"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()

    tx_path = _resolve_transcript_path(payload)
    if tx_path is not None:
        for entry in _iter_jsonl_tail_entries(tx_path, max_scan_bytes=131072):
            step_type = str(entry.get("type", "")).upper()
            source = str(entry.get("source", "")).upper()
            if step_type == "USER_INPUT" or source == "USER_EXPLICIT":
                break
            if step_type == "PLANNER_RESPONSE":
                content = entry.get("content")
                if isinstance(content, str) and content.strip():
                    return content.strip()
    return ""

_STOP_GATE_BUDGET_SECONDS = 12.0
_RECONCILE_BUDGET_SECONDS = 6.0


def _record_flight_stop(
    workspace: Optional[Path],
    conv_id: str,
    findings_count: int,
    *,
    workspace_clean: bool = False,
    deferred_question: bool = False,
    create_if_missing: bool = False,
    deadline: Optional[float] = None,
) -> None:
    """
    Reconciles the per-conversation workspace flight record when a turn reaches `handle_stop`
    normally, transitioning `conv_id`'s status from `"in_flight"` to `"turn_complete"` (`0` findings)
    or `"in_progress_blocked"` (`>0` findings), without allowing a read-only or sibling conversation
    to overwrite another worker's live `"in_flight"` record or erase unrecovered crash/blocked state
    on a still-dirty workspace. Records explicit historical-lineage reconciliation provenance
    (`closed_verified` / `rejected` / `budget_exceeded`) within a bounded wall-clock budget (ADR-0029).
    """
    flight_file = _flight_recorder_file()
    if workspace is None or not workspace.is_dir():
        if workspace is not None and flight_file.is_file():
            try:
                with file_lock(flight_file, timeout=HOOK_LOCK_TIMEOUT):
                    ok_prune, ledger = _read_ledger_checked(flight_file, quarantine=False)
                    if ok_prune and _prune_missing_flight_workspaces(ledger):
                        atomic_write_json(flight_file, ledger)
            except (OSError, RuntimeError, TimeoutError) as exc:
                sys.stderr.write(
                    f"[Harness Stop Gate] Failed pruning `{flight_file}` ({type(exc).__name__}): {exc}\n"
                )
        return
    if not flight_file.is_file() and not (create_if_missing and findings_count > 0):
        return
    try:
        ws_resolved = workspace.resolve()
        ws_key = str(ws_resolved)
        is_git_ws = _is_git_repo_workspace(ws_resolved)
        reconcile_deadline = (
            min(deadline, time.monotonic() + _RECONCILE_BUDGET_SECONDS)
            if deadline is not None
            else (time.monotonic() + _RECONCILE_BUDGET_SECONDS)
        )
        cur_head_fast = ""
        auth_digest_fast = ""
        head_digest_loaded = False

        def _ensure_head_and_digest(*, force_refresh: bool = False) -> Tuple[str, str]:
            nonlocal cur_head_fast, auth_digest_fast, head_digest_loaded
            if head_digest_loaded and not force_refresh:
                return cur_head_fast, auth_digest_fast
            head_digest_loaded = True
            if not is_git_ws:
                return "", ""
            cur_head_fast = _FlightReconciliation.read_git_head_oid(ws_resolved, timeout=2.0)
            auth_digest_fast = _FlightReconciliation.compute_workspace_auth_digest(ws_resolved) if cur_head_fast else ""
            return cur_head_fast, auth_digest_fast

        resolved_cids: set[str] = set()
        verified_head = ""
        cand_by_cid: Dict[str, Dict[str, Any]] = {}
        reconcile_meta: Dict[str, Any] = {}
        for _attempt in range(2):
            need_verify: List[Tuple[str, Dict[str, Any]]] = []
            with file_lock(flight_file, timeout=HOOK_LOCK_TIMEOUT):
                ref_now = datetime.now(timezone.utc)
                ok_read, ledger = _read_ledger_checked(flight_file, quarantine=False)
                if not ok_read:
                    sys.stderr.write(f"[Harness Stop Gate] Refusing to clobber unreadable `{flight_file}`.\n")
                    return
                pruned_dead = _prune_missing_flight_workspaces(ledger)
                convs = _extract_ws_flight_conversations(ledger.get(ws_key))
                if not convs:
                    if not (create_if_missing and findings_count > 0):
                        if pruned_dead:
                            atomic_write_json(flight_file, ledger)
                        return
                    new_rec = {
                        "workspace": ws_key,
                        "conversation_id": conv_id,
                        "status": "in_progress_blocked",
                        "seq": 1,
                        "updated_at": _utc_now_iso(),
                        "base_head": "",
                        "pre_edit_stash": "",
                        "last_tool": "stop",
                        "last_target": "(workspace diff)",
                        "touched_files": [],
                        "last_stop_findings_count": _safe_int(findings_count, default=0),
                    }
                    ledger[ws_key] = _rebuild_ws_flight_entry(ws_key, {conv_id: new_rec}, primary_conv=conv_id)
                    while len(ledger) > 50:
                        oldest = next(iter(ledger))
                        del ledger[oldest]
                    atomic_write_json(flight_file, ledger)
                    return

                self_entry = convs.get(conv_id)
                sibling_entries = {cid: rec for cid, rec in convs.items() if cid != conv_id}
                active_in_flight_sibling = next(
                    (
                        cid
                        for cid, rec in reversed(list(sibling_entries.items()))
                        if _is_fresh_in_flight(rec, ref_now, fail_closed_on_missing=True)
                    ),
                    "",
                )

                if deferred_question:
                    if not isinstance(self_entry, dict) or str(self_entry.get("status") or "") != "in_flight":
                        if pruned_dead:
                            atomic_write_json(flight_file, ledger)
                        return
                    prior_findings = _safe_int(self_entry.get("last_stop_findings_count"), default=0)
                    max_seq = max((_safe_int(rec.get("seq"), default=0) for rec in convs.values()), default=0)
                    updated_self = dict(self_entry)
                    updated_self["status"] = "in_progress_blocked" if prior_findings > 0 else "turn_complete"
                    updated_self["seq"] = max_seq + 1
                    updated_self["updated_at"] = _utc_now_iso()
                    updated_self["deferred_question"] = True
                    convs[conv_id] = updated_self
                    primary = active_in_flight_sibling if (prior_findings == 0 and active_in_flight_sibling) else conv_id
                    ledger[ws_key] = _rebuild_ws_flight_entry(ws_key, convs, primary_conv=primary)
                    atomic_write_json(flight_file, ledger)
                    return

                def _apply_sibling_reconcile_result(
                    s_cid: str,
                    s_rec: Dict[str, Any],
                    now_iso: str,
                    *,
                    can_clear: bool,
                    close_reason: str,
                ) -> bool:
                    """Updates `convs[s_cid]` with explicit provenance; returns True when resolved cleanly."""
                    if can_clear:
                        s_upd = dict(s_rec)
                        s_upd["status"] = "turn_complete"
                        s_upd["last_stop_findings_count"] = 0
                        s_upd["updated_at"] = now_iso
                        s_upd.pop("reconcile_rejected", None)
                        s_upd["reconciliation"] = {
                            "state": "closed_verified",
                            "closed_by": conv_id,
                            "closed_at": now_iso,
                            "verified_head": verified_head,
                            "reason": close_reason,
                        }
                        convs[s_cid] = s_upd
                        return True
                    budget_cids = reconcile_meta.get("budget_exceeded") or set()
                    reject_reasons = reconcile_meta.get("reject_reasons") or {}
                    transient_abort = bool(reconcile_meta.get("transient_abort"))
                    checked_hd = str(reconcile_meta.get("cur_head") or verified_head or cur_head_fast or "")
                    if is_git_ws and s_cid in cand_by_cid and s_cid not in resolved_cids:
                        s_rej = dict(s_rec)
                        if s_cid in budget_cids:
                            s_rej["reconciliation"] = {
                                "state": "budget_exceeded",
                                "checked_head": checked_hd,
                                "checked_at": now_iso,
                                "reason": "wall_clock_budget_exceeded",
                            }
                            convs[s_cid] = s_rej
                        elif not transient_abort:
                            det_reason = str(reject_reasons.get(s_cid) or "")
                            if det_reason and det_reason not in ("wall_clock_budget_exceeded", "git_diff_failed"):
                                lock2_hd, lock2_ad = _ensure_head_and_digest(force_refresh=True)
                                if lock2_hd and lock2_ad and (not checked_hd or checked_hd == lock2_hd):
                                    s_rej["reconcile_rejected"] = True
                                    s_rej["reconciliation"] = {
                                        "state": "rejected",
                                        "checked_head": lock2_hd,
                                        "checked_at": now_iso,
                                        "auth_digest": lock2_ad,
                                        "reason": det_reason,
                                    }
                                    convs[s_cid] = s_rej
                    return False

                def _pending_reconcile_cands() -> List[Tuple[str, Dict[str, Any]]]:
                    raw_cands = _FlightReconciliation.collect_candidates(convs, conv_id, ref_now)
                    if not raw_cands:
                        return []
                    ch_f, ad_f = _ensure_head_and_digest()
                    return [
                        (c_id, c_rec)
                        for c_id, c_rec in raw_cands
                        if not _FlightReconciliation.is_cached_rejection(c_rec, ch_f, ad_f)
                    ]

                is_post_only_complete_self = (
                    isinstance(self_entry, dict)
                    and not _is_substantive_flight_record(self_entry)
                    and str(self_entry.get("status") or "") == "turn_complete"
                )
                if not isinstance(self_entry, dict) or is_post_only_complete_self:
                    if findings_count == 0:
                        if active_in_flight_sibling:
                            if is_post_only_complete_self:
                                cleaned_self = dict(self_entry)
                                cleaned_self["post_tool_events"] = []
                                convs[conv_id] = cleaned_self
                                ledger[ws_key] = _rebuild_ws_flight_entry(
                                    ws_key, convs, primary_conv=active_in_flight_sibling
                                )
                                atomic_write_json(flight_file, ledger)
                            elif pruned_dead:
                                atomic_write_json(flight_file, ledger)
                            return
                        has_unrecovered_sibling = any(
                            str(rec.get("status") or "") in _UNRECOVERED_FLIGHT_STATES
                            for rec in sibling_entries.values()
                        )
                        if not workspace_clean and has_unrecovered_sibling:
                            if is_post_only_complete_self:
                                cleaned_self = dict(self_entry)
                                cleaned_self["post_tool_events"] = []
                                convs[conv_id] = cleaned_self
                                first_unrec = next(
                                    (
                                        sc
                                        for sc, sr in reversed(list(sibling_entries.items()))
                                        if str(sr.get("status") or "") in _UNRECOVERED_FLIGHT_STATES
                                    ),
                                    conv_id,
                                )
                                ledger[ws_key] = _rebuild_ws_flight_entry(ws_key, convs, primary_conv=first_unrec)
                                atomic_write_json(flight_file, ledger)
                            elif pruned_dead:
                                atomic_write_json(flight_file, ledger)
                            return
                        if workspace_clean:
                            if _attempt == 0 and is_git_ws:
                                need_verify = _pending_reconcile_cands()
                            if not need_verify:
                                head_still_matches = (
                                    _FlightReconciliation.verify_clean_git_toctou(ws_resolved, verified_head)
                                    if (is_git_ws and bool(verified_head))
                                    else (not is_git_ws)
                                )
                                now_iso = _utc_now_iso()
                                unresolved_sib_cid = ""
                                reasons_map = reconcile_meta.get("reasons") or {}
                                for s_cid, s_rec in reversed(list(convs.items())):
                                    if not _FlightReconciliation.is_reconcilable(s_cid, s_rec, conv_id, ref_now):
                                        continue
                                    if is_git_ws:
                                        snap_rec = cand_by_cid.get(s_cid)
                                        can_clear = (
                                            head_still_matches
                                            and s_cid in resolved_cids
                                            and _FlightReconciliation.matches_snapshot(s_rec, snap_rec)
                                        )
                                        c_reason = str(reasons_map.get(s_cid) or "clean_lineage_verified")
                                    else:
                                        # Non-git clean read-only Stop clears only acknowledged `interrupted_notified`
                                        # (never `in_progress_blocked` or stale `in_flight` without git lineage proof).
                                        can_clear = str(s_rec.get("status") or "") == "interrupted_notified"
                                        c_reason = "non_git_interrupted_acknowledged"
                                    if not _apply_sibling_reconcile_result(
                                        s_cid, s_rec, now_iso, can_clear=can_clear, close_reason=c_reason
                                    ):
                                        if not unresolved_sib_cid:
                                            unresolved_sib_cid = s_cid
                                max_seq = max((_safe_int(rec.get("seq"), default=0) for rec in convs.values()), default=0)
                                base_self = dict(self_entry) if is_post_only_complete_self else {}
                                base_self.update(
                                    {
                                        "workspace": ws_key,
                                        "conversation_id": conv_id,
                                        "status": "turn_complete",
                                        "seq": max_seq + 1,
                                        "updated_at": now_iso,
                                        "base_head": "",
                                        "pre_edit_stash": "",
                                        "last_tool": "stop",
                                        "last_target": "",
                                        "touched_files": [],
                                        "last_stop_findings_count": 0,
                                        "workspace_clean": True,
                                        "post_tool_events": [],
                                    }
                                )
                                convs[conv_id] = base_self
                                primary_c = unresolved_sib_cid or conv_id
                                ledger[ws_key] = _rebuild_ws_flight_entry(ws_key, convs, primary_conv=primary_c)
                                atomic_write_json(flight_file, ledger)
                                return
                        elif is_post_only_complete_self:
                            cleaned_self = dict(self_entry)
                            cleaned_self["post_tool_events"] = []
                            convs[conv_id] = cleaned_self
                            ledger[ws_key] = _rebuild_ws_flight_entry(ws_key, convs, primary_conv=conv_id)
                            atomic_write_json(flight_file, ledger)
                            return
                        elif pruned_dead:
                            atomic_write_json(flight_file, ledger)
                            return
                        else:
                            return
                    else:
                        max_seq = max((_safe_int(rec.get("seq"), default=0) for rec in convs.values()), default=0)
                        base_blk = dict(self_entry) if is_post_only_complete_self else {}
                        base_blk.update(
                            {
                                "workspace": ws_key,
                                "conversation_id": conv_id,
                                "status": "in_progress_blocked",
                                "seq": max_seq + 1,
                                "updated_at": _utc_now_iso(),
                                "base_head": "",
                                "pre_edit_stash": "",
                                "last_tool": "stop",
                                "last_target": "(workspace diff)",
                                "touched_files": [],
                                "last_stop_findings_count": _safe_int(findings_count, default=0),
                                "workspace_clean": bool(workspace_clean),
                            }
                        )
                        convs[conv_id] = base_blk
                        ledger[ws_key] = _rebuild_ws_flight_entry(ws_key, convs, primary_conv=conv_id)
                        atomic_write_json(flight_file, ledger)
                        return
                else:
                    can_reconcile_siblings = (
                        findings_count == 0
                        and workspace_clean
                        and is_git_ws
                        and not active_in_flight_sibling
                        and _is_substantive_flight_record(self_entry)
                    )
                    now_iso = _utc_now_iso()
                    max_seq = max((_safe_int(rec.get("seq"), default=0) for rec in convs.values()), default=0)
                    updated = dict(self_entry)
                    updated["conversation_id"] = conv_id
                    updated["status"] = "turn_complete" if findings_count == 0 else "in_progress_blocked"
                    updated["seq"] = max_seq + 1
                    updated["last_stop_findings_count"] = _safe_int(findings_count, default=0)
                    updated["updated_at"] = now_iso
                    updated["workspace_clean"] = bool(workspace_clean)
                    if findings_count == 0:
                        updated["post_tool_events"] = []
                    if findings_count == 0 and not can_reconcile_siblings:
                        updated["skipped_sibling_reconcile"] = True
                    else:
                        updated.pop("skipped_sibling_reconcile", None)
                    updated.pop("deferred_question", None)
                    updated.pop("reconcile_rejected", None)
                    if _attempt == 0 and can_reconcile_siblings:
                        need_verify = _pending_reconcile_cands()
                    if not need_verify:
                        unresolved_sib_cid = ""
                        if can_reconcile_siblings:
                            head_still_matches = (
                                _FlightReconciliation.verify_clean_git_toctou(ws_resolved, verified_head)
                                if bool(verified_head)
                                else False
                            )
                            reasons_map = reconcile_meta.get("reasons") or {}
                            for s_cid, s_rec in reversed(list(convs.items())):
                                if not _FlightReconciliation.is_reconcilable(s_cid, s_rec, conv_id, ref_now):
                                    continue
                                snap_rec = cand_by_cid.get(s_cid)
                                can_clear = (
                                    head_still_matches
                                    and s_cid in resolved_cids
                                    and _FlightReconciliation.matches_snapshot(s_rec, snap_rec)
                                )
                                c_reason = str(reasons_map.get(s_cid) or "clean_lineage_verified")
                                if not _apply_sibling_reconcile_result(
                                    s_cid, s_rec, now_iso, can_clear=can_clear, close_reason=c_reason
                                ):
                                    if not unresolved_sib_cid:
                                        unresolved_sib_cid = s_cid
                        if unresolved_sib_cid:
                            updated["historical_reconciliation_pending"] = True
                        else:
                            updated.pop("historical_reconciliation_pending", None)
                        if findings_count == 0 and (verified_head or cur_head_fast):
                            updated["turn_verified_head"] = verified_head or cur_head_fast
                        convs[conv_id] = updated
                        if findings_count == 0 and active_in_flight_sibling:
                            primary = active_in_flight_sibling
                        elif findings_count == 0 and unresolved_sib_cid:
                            primary = unresolved_sib_cid
                        else:
                            primary = conv_id
                        ledger[ws_key] = _rebuild_ws_flight_entry(ws_key, convs, primary_conv=primary)
                        atomic_write_json(flight_file, ledger)
                        return
            cand_by_cid = dict(need_verify)
            reconcile_meta = {}
            verify_fn = _StopQualityRules.verify_cleanly_resolved_unrecovered
            try:
                _vparams = inspect.signature(verify_fn).parameters
            except (TypeError, ValueError):
                _vparams = {}
            if "deadline" in _vparams and "meta_out" in _vparams:
                resolved_cids, verified_head = verify_fn(
                    ws_resolved,
                    need_verify,
                    deadline=reconcile_deadline,
                    meta_out=reconcile_meta,
                )
            else:
                resolved_cids, verified_head = verify_fn(ws_resolved, need_verify)
    except (OSError, RuntimeError, TimeoutError) as exc:
        sys.stderr.write(
            f"[Harness Stop Gate] Failed recording stop state in `{flight_file}` ({type(exc).__name__}): {exc}\n"
        )

# ----------------------------------------------------------------------
# 3. Stop: Completion & Diff Integrity Gate (with 3-Strike Circuit Breaker)
# ----------------------------------------------------------------------
def _is_test_path(rel_path: str, workspace: Optional[Path] = None) -> bool:
    from guard.test_boundary import TestBoundaryGuard

    return TestBoundaryGuard.is_test_path(rel_path, workspace=workspace)

def _is_deferrable_question(assistant_text: str) -> bool:
    """
    True when the assistant is asking the user a clarifying question rather than claiming
    task completion (commands_at_questions: defer).
    """
    if not assistant_text:
        return False
    if "### Delivery Block" in assistant_text or "[COMPLETE]" in assistant_text:
        return False
    stripped = re.sub(r"[*_`>\s]+$", "", assistant_text.strip())
    return stripped.endswith("?")

def _authorized_test_modification_text(workspace: Optional[Path]) -> str:
    """
    Extracts the normalized authorization text under `## Authorized Test Modifications`
    (supporting both the inline `## Authorized Test Modifications: [file: reason]` format from
    skills/harness/SKILL.md and multi-line section bodies). Returns "" if absent or placeholder.
    """
    if workspace is None:
        return ""
    tasks_file = workspace / "tasks.md"
    if tasks_file.is_file():
        try:
            sec = _extract_normalized_auth_section(tasks_file.read_text(encoding="utf-8", errors="replace"))
            if sec:
                return sec
        except OSError:
            pass
    from guard.test_boundary import TestBoundaryGuard

    main_root = TestBoundaryGuard.resolve_linked_worktree_root(workspace)
    if main_root is None or not (main_root / "tasks.md").is_file():
        return ""
    try:
        text = (main_root / "tasks.md").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return _extract_normalized_auth_section(text)

def _has_authorized_test_modifications(workspace: Path, rel_path: str = "") -> bool:
    from guard.test_boundary import TestBoundaryGuard

    auth_paths = {
        p.replace("\\", "/").lstrip("./")
        for p in TestBoundaryGuard.load_authorized_from_tasks_md(workspace)
        if p.lower() not in _EMPTY_AUTH_TOKENS
    }
    if not auth_paths:
        return False
    if not rel_path:
        return True
    norm = str(rel_path).replace("\\", "/").lstrip("./")
    return norm in auth_paths

_MD_LINK_RE = re.compile(r"\]\(([^)\s]+)\)")

_PLACEHOLDER_LINK_RE = re.compile(r"(?:[<>{}]|(?:/|^)path/to/|/absolute/path|/your[-_])", re.IGNORECASE)

def validate_structured_content(norm_path: str, content: str) -> List[str]:
    """
    Deterministically validates structured file formats (.json, .toml, .svg) using only
    the Python standard library.
    """
    lower = norm_path.lower()
    if lower.endswith(".json"):
        try:
            json.loads(content)
        except json.JSONDecodeError as exc:
            return [
                f"Malformed JSON syntax in `{norm_path}` (`line {exc.lineno}, column {exc.colno}: {exc.msg}`) "
                "— fix JSON syntax before completing (skills/harness/SKILL.md §3B Step 1)."
            ]
        except RecursionError:
            return [
                f"Malformed JSON syntax in `{norm_path}` (`maximum nesting depth exceeded`) "
                "— fix JSON syntax before completing (skills/harness/SKILL.md §3B Step 1)."
            ]
        return []

    _tomllib = _facade_attr("tomllib", _default_tomllib)
    if lower.endswith(".toml"):
        try:
            if _tomllib is not None:
                _tomllib.loads(content)
            else:
                from guard.test_boundary import TestBoundaryGuard

                TestBoundaryGuard._parse_toml_stdlib_fallback(content)
        except Exception as exc:
            msg = str(exc).splitlines()[0][:80] if str(exc) else "invalid TOML"
            return [
                f"Malformed TOML syntax in `{norm_path}` (`{msg}`) "
                "— fix TOML syntax before completing (skills/harness/SKILL.md §3B Step 1)."
            ]
        return []

    if lower.endswith(".svg"):
        if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", content, re.IGNORECASE):
            return [
                f"Unsafe XML DOCTYPE/ENTITY declaration in `{norm_path}` (`DOCTYPE/ENTITY`) "
                "— DTD/entity declarations are forbidden in SVG files."
            ]
        try:
            root = ET.fromstring(content)
        except (ET.ParseError, RecursionError) as exc:
            msg = str(exc).splitlines()[0][:80] if str(exc) else "invalid XML"
            return [
                f"Malformed SVG/XML syntax in `{norm_path}` (`{msg}`) "
                "— fix XML structure before completing (skills/harness/SKILL.md §3B Step 1)."
            ]
        tag = root.tag.split("}", 1)[-1] if "}" in root.tag else root.tag
        if tag.lower() != "svg":
            return [
                f"Invalid SVG root element in `{norm_path}` (`<{tag}>`) "
                "— SVG files must have `<svg>` as their root element."
            ]
        return []

    return []

_UI_SLOP_EXTENSIONS = (".html", ".htm", ".jsx", ".tsx", ".vue", ".svelte", ".css")

_UI_SLOP_SCANNER_MOD: Any = None

_UI_SLOP_SCANNER_LOADED = False

def _load_ui_slop_scanner() -> Any:
    """Loads skills/ui-refinery/scripts/check_ui_slop.py from trusted code roots first, then verified config/plugin fallbacks."""
    global _UI_SLOP_SCANNER_MOD, _UI_SLOP_SCANNER_LOADED
    if _UI_SLOP_SCANNER_LOADED and _UI_SLOP_SCANNER_MOD is not None:
        return _UI_SLOP_SCANNER_MOD

    setattr(_load_ui_slop_scanner, "_last_error", None)
    rel = Path("skills") / "ui-refinery" / "scripts" / "check_ui_slop.py"
    plug_rel = Path("plugins") / "ui-refinery" / rel
    fhs_share = Path("/usr/share/plumbwork")
    candidates: List[Tuple[Path, Path, Optional[str]]] = [
        (_repo_root(), rel, None),
        (fhs_share, rel, None),
        (data_dir() / "runtime", rel, None),
        *((sh, rel, None) for sh in share_dir_candidates() if sh != fhs_share),
        (config_dir(), rel, None),
        (config_dir(), plug_rel, "ui-refinery"),
        (configured_config_dir(), rel, None),
        (configured_config_dir(), plug_rel, "ui-refinery"),
    ]
    failed_reasons: List[str] = []
    for base_dir, sub_rel, req_pack in candidates:
        script_path = base_dir / sub_rel
        existed = os.path.lexists(script_path)
        if not is_safe_regular_subpath(base_dir, sub_rel):
            if existed:
                failed_reasons.append(f"unsafe path/permissions: {script_path}")
            continue
        if req_pack is not None:
            from guard.environment import is_harness_plugin_dir

            if not is_harness_plugin_dir(base_dir / "plugins" / req_pack, expected_pack=req_pack):
                if existed:
                    failed_reasons.append(f"unverified plugin provenance: {script_path}")
                continue
        try:
            spec = importlib.util.spec_from_file_location("_agy_check_ui_slop", script_path)
            if spec is not None and spec.loader is not None:
                mod = importlib.util.module_from_spec(spec)
                sys.modules[spec.name] = mod
                try:
                    spec.loader.exec_module(mod)
                except BaseException:
                    sys.modules.pop(spec.name, None)
                    raise
                _UI_SLOP_SCANNER_MOD = mod
                _UI_SLOP_SCANNER_LOADED = True
                setattr(_load_ui_slop_scanner, "_last_error", None)
                return mod
        except Exception as exc:
            failed_reasons.append(f"import error on {script_path} ({type(exc).__name__}: {exc})")
            continue
    if failed_reasons:
        setattr(_load_ui_slop_scanner, "_last_error", failed_reasons[0])
    return None

_STOP_GATE_UI_MAX_FINDINGS_PER_FILE = 3
_STOP_GATE_UI_FINDING_MAX_BYTES = 320


def _format_ui_slop_finding(
    rule_id: str,
    norm_path: str,
    line_number: int,
    matched_span: str,
    fix_hint: str,
) -> str:
    def _trunc(text: str, limit: int) -> str:
        raw = text.encode("utf-8")
        if len(raw) <= limit:
            return text
        if limit <= 3:
            return raw[: max(0, limit)].decode("utf-8", errors="ignore")
        return raw[: limit - 3].decode("utf-8", errors="ignore") + "..."

    safe_span = " ".join((matched_span or "").replace("`", "'").split())
    safe_hint = " ".join((fix_hint or "").split())
    suffix = " (skills/harness/SKILL.md §3B Step 4b)."

    def _assemble(path_s: str, span_s: str, hint_s: str) -> str:
        prefix = f"UI slop violation [{rule_id}] in `{path_s}` "
        loc = f"(`L{line_number}: {span_s}`)"
        mid = f" — {hint_s}" if hint_s else ""
        return f"{prefix}{loc}{mid}{suffix}"

    msg = _assemble(norm_path, safe_span, safe_hint)
    if len(msg.encode("utf-8")) <= _STOP_GATE_UI_FINDING_MAX_BYTES:
        return msg

    # Trim fix_hint first, preserving balanced (`L<n>: <span>`) and trailing suffix for _finding_structural_key
    base_no_hint = _assemble(norm_path, safe_span, "")
    avail_hint = _STOP_GATE_UI_FINDING_MAX_BYTES - len(base_no_hint.encode("utf-8")) - len(" — ".encode("utf-8"))
    if avail_hint >= 16:
        return _assemble(norm_path, safe_span, _trunc(safe_hint, avail_hint))

    # Bound norm_path (tail-preserving) if path alone leaves <8 bytes for matched_span
    display_path = norm_path
    empty_span_len = len(_assemble(display_path, "", "").encode("utf-8"))
    if empty_span_len + 8 > _STOP_GATE_UI_FINDING_MAX_BYTES:
        overflow = (empty_span_len + 8) - _STOP_GATE_UI_FINDING_MAX_BYTES
        p_raw = display_path.encode("utf-8")
        keep = max(8, len(p_raw) - overflow - 3)
        display_path = "..." + p_raw[-keep:].decode("utf-8", errors="ignore")
        empty_span_len = len(_assemble(display_path, "", "").encode("utf-8"))

    avail_span = max(0, _STOP_GATE_UI_FINDING_MAX_BYTES - empty_span_len)
    return _assemble(display_path, _trunc(safe_span, avail_span), "")


def _scan_ui_slop_blocking_findings(mod: Any, norm_path: str, content: str) -> List[Any]:
    """Invokes check_ui_slop.scan_text with ignores & design-system disabled and returns blocking findings only."""
    kwargs: Dict[str, Any] = {"path": norm_path, "mode": "auto"}
    try:
        params = inspect.signature(mod.scan_text).parameters
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        if has_var_kw or "use_ignores" in params:
            kwargs["use_ignores"] = False
        if has_var_kw or "load_design_system" in params:
            kwargs["load_design_system"] = False
    except (TypeError, ValueError):
        kwargs["use_ignores"] = False
        kwargs["load_design_system"] = False
    report = mod.scan_text(content, **kwargs)
    rules_map = getattr(mod, "RULES", None)
    blocking: List[Any] = []
    for f in getattr(report, "findings", []) or []:
        rid = getattr(f, "rule_id", "")
        if isinstance(rules_map, dict) and rid in rules_map:
            if not getattr(rules_map[rid], "blocking", True):
                continue
        elif str(getattr(f, "severity", "")).lower() == "advisory":
            continue
        blocking.append(f)
    return blocking


def _ui_slop_finding_identity(finding: Any) -> str:
    rid = str(getattr(finding, "rule_id", ""))
    span = " ".join(str(getattr(finding, "matched_span", "")).split())
    return hashlib.sha256(f"{rid}\0{span}".encode("utf-8")).hexdigest()


def validate_ui_slop_content(
    norm_path: str,
    content: str,
    *,
    baseline_content: Optional[str] = None,
) -> List[str]:
    """
    Runs check_ui_slop.py (`UI-1`–`UI-14` & `UI-20`–`UI-24` blocking rules, `use_ignores=False`, `load_design_system=False`,
    `mode='auto'`) on modified non-test UI/HTML/game prototype files. When `baseline_content` is supplied,
    subtracts pre-existing blocking findings via line-number-independent SHA-256 multiset counts so only
    newly introduced blocking violations fire.
    """
    if not norm_path.lower().endswith(_UI_SLOP_EXTENSIONS) or norm_path.startswith(
        ("skills/ui-refinery/references/motion-physics/assets/", "skills/motion-physics/assets/")
    ):
        return []
    mod = _load_ui_slop_scanner()
    if mod is None or not hasattr(mod, "scan_text"):
        last_err = getattr(_load_ui_slop_scanner, "_last_error", None)
        if last_err:
            return [
                f"UI slop scanner unavailable for `{norm_path}` ({last_err}) "
                "— verify `skills/ui-refinery/scripts/check_ui_slop.py` safety and health."
            ]
        return []
    try:
        current_blocking = _scan_ui_slop_blocking_findings(mod, norm_path, content)
        if baseline_content is not None and current_blocking:
            base_blocking = _scan_ui_slop_blocking_findings(mod, norm_path, baseline_content)
            base_counts = Counter(_ui_slop_finding_identity(f) for f in base_blocking)
            new_findings: List[Any] = []
            for f in current_blocking:
                ident = _ui_slop_finding_identity(f)
                if base_counts[ident] > 0:
                    base_counts[ident] -= 1
                    continue
                new_findings.append(f)
            current_blocking = new_findings
    except Exception as exc:
        return [
            f"UI slop scanner failed on `{norm_path}` ({type(exc).__name__}: {exc}) "
            "— verify `skills/ui-refinery/scripts/check_ui_slop.py` health."
        ]
    out: List[str] = []
    for f in current_blocking[:_STOP_GATE_UI_MAX_FINDINGS_PER_FILE]:
        out.append(
            _format_ui_slop_finding(
                str(getattr(f, "rule_id", "")),
                norm_path,
                int(getattr(f, "line_number", 1)),
                str(getattr(f, "matched_span", "")),
                str(getattr(f, "fix_hint", "")),
            )
        )
    return out

def _inspect_markdown_added_links(
    norm_path: str,
    raw_added: str,
    workspace: Optional[Path],
    md_doc_cache: Optional[Dict[str, Optional[Tuple[str, str]]]] = None,
) -> List[str]:
    """Checks added Markdown prose lines for broken workspace-local file:// or relative links."""
    if workspace is None or "](" not in raw_added:
        return []
    no_code = _INLINE_CODE_RE.sub(" ", raw_added)
    raw_links = [lnk for lnk in _MD_LINK_RE.findall(no_code) if not _PLACEHOLDER_LINK_RE.search(lnk)]
    if not raw_links:
        return []

    md_disk = workspace / norm_path
    try:
        if md_doc_cache is not None and norm_path in md_doc_cache:
            cached_pair = md_doc_cache[norm_path]
        else:
            cached_pair = None
            if (
                md_disk.is_file()
                and not md_disk.is_symlink()
                and is_within(md_disk, workspace)
                and md_disk.stat().st_size <= 262144
            ):
                full_doc = md_disk.read_text(encoding="utf-8", errors="replace")
                cached_pair = (full_doc, _FENCE_RE.sub(" ", full_doc))
            if md_doc_cache is not None:
                md_doc_cache[norm_path] = cached_pair
        if cached_pair is not None:
            full_doc, unfenced_doc = cached_pair
            if raw_added in full_doc and raw_added not in unfenced_doc:
                return []
    except OSError:
        pass

    issues: List[str] = []
    for raw_link in raw_links:
        if raw_link.startswith("file://"):
            parsed = urllib.parse.urlparse(raw_link)
            unquoted = urllib.parse.unquote(parsed.path or "")
            if not unquoted:
                continue
            target = Path(unquoted)
            if is_within(target, workspace) and not target.exists():
                issues.append(
                    f"Broken workspace link in `{norm_path}` (`{raw_link}`) "
                    "— referenced file does not exist in workspace (skills/harness/SKILL.md §3B Step 3)."
                )
        elif not re.match(r"^(?:[a-zA-Z][a-zA-Z0-9+.-]*:|#|/)", raw_link):
            rel_part = urllib.parse.unquote(raw_link.split("#", 1)[0].split("?", 1)[0])
            if rel_part and is_within(md_disk, workspace):
                resolved = md_disk.parent / rel_part
                if is_within(resolved, workspace) and not resolved.exists():
                    issues.append(
                        f"Broken workspace link in `{norm_path}` (`{raw_link}`) "
                        "— referenced file does not exist in workspace (skills/harness/SKILL.md §3B Step 3)."
                    )
    return issues

_ISO_TIMEBOMB_RE = re.compile(r"['\"]20(?:2[4-9]|[3-9]\d)-\d{2}-\d{2}T\d{2}:\d{2}")

_LIVE_CLOCK_CALL_RE = re.compile(r"\b(?:datetime\.(?:now|utcnow)|time\.time|Date\.now)\s*\(")

_CLOCK_INJECTION_RE = re.compile(
    r"(?:\b(?:now|clock|current_time)\s*=|mock\.patch|monkeypatch|freeze_time|timedelta\s*\()"
)

_STRING_LIT_RE = re.compile(r"'([^'\\\n]{8,120})'|\"([^\"\\\n]{8,120})\"")

_CODE_EXTS_FOR_STALE_NEG = (".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs")

def _scan_stale_negative_assertions(
    removed_by_prod_file: Dict[str, List[str]],
    all_added_lines: List[str],
    modified_test_files: set[str],
    workspace: Optional[Path],
) -> List[str]:
    if workspace is None or not removed_by_prod_file:
        return []
    added_blob = "\n".join(all_added_lines)
    candidate_lits: List[Tuple[str, str]] = []
    seen_lits: set[str] = set()
    for prod_path, rem_lines in removed_by_prod_file.items():
        if not prod_path.lower().endswith(_CODE_EXTS_FOR_STALE_NEG):
            continue
        if _is_exempt_harness_scanner_path(prod_path, workspace):
            continue
        prod_disk = workspace / prod_path
        prod_current = ""
        try:
            if (
                not prod_disk.is_symlink()
                and prod_disk.is_file()
                and is_within(prod_disk.resolve(), workspace.resolve())
                and prod_disk.stat().st_size <= 262144
            ):
                prod_current = prod_disk.read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass
        for rem in rem_lines:
            for m in _STRING_LIT_RE.finditer(rem):
                lit = m.group(1) if m.group(1) is not None else (m.group(2) or "")
                if (
                    lit in seen_lits
                    or not re.search(r"[A-Za-z]", lit)
                    or lit.startswith(("http://", "https://", "/", "./", "../"))
                    or lit in added_blob
                    or (prod_current and lit in prod_current)
                ):
                    continue
                seen_lits.add(lit)
                candidate_lits.append((prod_path, lit))
                if len(candidate_lits) >= 25:
                    break
            if len(candidate_lits) >= 25:
                break
        if len(candidate_lits) >= 25:
            break

    if not candidate_lits:
        return []

    test_files: List[Tuple[str, str]] = []
    tests_root = workspace / "tests"
    scan_roots = [tests_root] if tests_root.is_dir() else [workspace]
    for s_root in scan_roots:
        for root, dirs, files in os.walk(s_root):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "node_modules", ".venv", "venv")]
            for fname in sorted(files):
                fpath = Path(root) / fname
                try:
                    rel = fpath.relative_to(workspace).as_posix()
                except ValueError:
                    continue
                if not _is_test_path(rel, workspace=workspace):
                    continue
                try:
                    if not fpath.is_file() or fpath.is_symlink() or fpath.stat().st_size > 262144:
                        continue
                    test_files.append((rel, fpath.read_text(encoding="utf-8", errors="replace")))
                except OSError:
                    continue
                if len(test_files) >= 60:
                    break
            if len(test_files) >= 60:
                break

    issues: List[str] = []
    fn_split_re = re.compile(r"^\s*(?:async\s+)?def\s+test_|^\s*(?:it|test)\s*\(")
    code_blocks_cache: Dict[str, List[str]] = {}
    for prod_path, lit in candidate_lits:
        neg_re: Optional[re.Pattern[str]] = None
        for test_rel, t_content in test_files:
            if lit not in t_content:
                continue
            if neg_re is None:
                esc = re.escape(lit)
                neg_re = re.compile(
                    rf"(?:assertNotIn\s*\(\s*['\"]{esc}['\"]\s*,|assert\s+['\"]{esc}['\"]\s+not\s+in\b|\.not\.toContain\s*\(\s*['\"]{esc}['\"]\s*\))"
                )
            blocks = code_blocks_cache.get(test_rel)
            if blocks is None:
                fn_blocks: List[List[str]] = [[]]
                for ln in t_content.splitlines():
                    if fn_split_re.match(ln) and fn_blocks[-1]:
                        fn_blocks.append([ln])
                    else:
                        fn_blocks[-1].append(ln)
                blocks = [
                    "\n".join(
                        ln for ln in block_lines if not ln.lstrip().startswith(("#", "//"))
                    )
                    for block_lines in fn_blocks
                ]
                code_blocks_cache[test_rel] = blocks
            for code_only in blocks:
                if lit in code_only and neg_re.search(code_only) and lit not in neg_re.sub("", code_only):
                    issues.append(
                        f"Stale negative assertion in `{test_rel}` (`{lit[:60]}`) referencing literal removed from `{prod_path}` "
                        "— update or replace vacuous negative assertions (GEMINI.md Rule 9)."
                    )
                    break
    return issues

_ACTIVE_TEST_ASSERT_RE = re.compile(
    r"^\s*(?!#|//|/\*|\*)(?:"
    r"assert\b|"
    r"(?:await\s+)?(?:self|t|assert|require)\.(?:assert\w*|fail\w*|Equal|NoError|True|False)\s*\(|"
    r"(?:await\s+)?expect\s*\(|"
    r"pytest\.raises\s*\(|"
    r"(?:debug_)?assert(?:_eq|_ne)?!\s*\(|"
    r"XCTAssert\w*\s*\(|"
    r"assert_\w+\s*\("
    r")"
)

_NEW_FILE_CAPABILITY_SKIP_RE = re.compile(
    r"^\s*@(?:unittest\.skip(?:If|Unless)|pytest\.mark\.skipif)\s*\("
    r"(?!\s*(?:True|False|1|0)\s*(?:,|\)))"
    r"[^#\n]*(?:os\.name|sys\.platform|sys\.version_info|platform\.system|shutil\.which|importlib\.util\.find_spec|os\.geteuid|IS_ROOT|IS_WINDOWS|POSIX)\b"
)

_PY_TEST_DEF_RE = re.compile(r"^\s*(?:async\s+)?def\s+(test_[A-Za-z0-9_]+)\s*\(")

_UNTRACKED_MAX_FILES = 200

_UNTRACKED_MAX_BYTES = 1024 * 1024

_STRUCTURED_VALIDATE_EXTS = (".json", ".toml", ".svg")

_INSCOPE_UNTRACKED_CODE_EXTS = tuple(
    sorted(
        set(_StopQualityRules.SOURCE_CODE_WRITE_EXTS)
        | set(_UI_SLOP_EXTENSIONS)
        | set(_STRUCTURED_VALIDATE_EXTS)
    )
)

def _unquote_git_diff_path(header_line: str, prefix: str = "b/") -> str:
    """
    Parses a unified diff `+++ ...` or `--- ...` header line into a normalized workspace-relative POSIX path,
    decoding C-quoted UTF-8 octal escapes (`+++ "b/tests/\\303\\247..."`) when `core.quotePath` is active.
    """
    raw_spec = header_line[3:].strip()
    if not raw_spec or raw_spec == "/dev/null" or raw_spec.startswith("/dev/null\t"):
        return ""
    if raw_spec.startswith('"'):
        buf = bytearray()
        i = 1
        n = len(raw_spec)
        closed = False
        esc_map = {
            "a": 0x07,
            "b": 0x08,
            "t": 0x09,
            "n": 0x0A,
            "v": 0x0B,
            "f": 0x0C,
            "r": 0x0D,
            "\\": 0x5C,
            '"': 0x22,
        }
        while i < n:
            ch = raw_spec[i]
            if ch == '"':
                closed = True
                break
            if ch == "\\" and i + 1 < n:
                nxt = raw_spec[i + 1]
                if nxt in "01234567":
                    oct_str = nxt
                    j = i + 2
                    while j < n and j < i + 4 and raw_spec[j] in "01234567":
                        oct_str += raw_spec[j]
                        j += 1
                    buf.append(int(oct_str, 8) & 0xFF)
                    i = j
                    continue
                if nxt in esc_map:
                    buf.append(esc_map[nxt])
                    i += 2
                    continue
                buf.extend(nxt.encode("utf-8"))
                i += 2
                continue
            buf.extend(ch.encode("utf-8"))
            i += 1
        decoded = buf.decode("utf-8", errors="replace") if closed else raw_spec.strip('"')
    else:
        decoded = raw_spec.split("\t", 1)[0].strip()

    if not decoded.startswith(prefix):
        return ""
    rel = decoded[len(prefix) :].replace("\\", "/")
    if "\x00" in rel:
        return ""
    norm_parts: List[str] = []
    for seg in rel.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if not norm_parts:
                return ""
            norm_parts.pop()
        else:
            norm_parts.append(seg)
    return "/".join(norm_parts)

_STRICT_PY_EQ_RE = _LazyRegex(r"^\s*assert\s+(.+?)\s*==\s*(.+?)(?:\s+#.*)?$")

_STRICT_UNITTEST_EQ_RE = _LazyRegex(
    r"^\s*(?:await\s+)?(?:self|t|assert|require)\.(assertEqual|assertListEqual|assertDictEqual|assertSetEqual|assertTupleEqual|Equal)\s*\(\s*([^,]+?)\s*,"
)

_STRICT_JS_EQ_RE = _LazyRegex(
    r"^\s*(?:await\s+)?expect\s*\(\s*(.+?)\s*\)\.(toBe|toEqual|toStrictEqual)\s*\("
)

_RELAXED_PY_CMP_RE = _LazyRegex(
    r"^\s*assert\s+(.+?)\s*(>=|<=|!=|>|<|\bin\b|\bis\s+not\s+None\b)(?:\s+.*)?$"
)

_RELAXED_PY_TRUTHY_RE = _LazyRegex(
    r"^\s*assert\s+(?:bool\s*\(\s*(.+?)\s*\)|([A-Za-z_][A-Za-z0-9_.\[\]()'\"-]*))(?:\s*(?:,\s*['\"].*)?(?:#.*)?)?$"
)

_RELAXED_UNITTEST_RE = _LazyRegex(
    r"^\s*(?:await\s+)?(?:self|t|assert|require)\.(assertGreaterEqual|assertLessEqual|assertGreater|assertLess|assertNotEqual|assertIn|assertIsNotNone|assertTrue)\s*\(\s*([^,)]+?)\s*(?:,|\))"
)

_RELAXED_JS_RE = _LazyRegex(
    r"^\s*(?:await\s+)?expect\s*\(\s*(.+?)\s*\)\.(toBeTruthy|toBeDefined|toBeGreaterThanOrEqual|toBeLessThanOrEqual|not\.toBeNull|not\.toBeUndefined)\s*\("
)

def _normalize_assert_subject(expr: str) -> str:
    return re.sub(r"\s+", "", expr.strip())

def _extract_strict_assert_subject(line_body: str) -> Optional[Tuple[str, str]]:
    m_py = _STRICT_PY_EQ_RE.match(line_body)
    if m_py:
        subj = _normalize_assert_subject(m_py.group(1))
        if subj and "==" not in subj and "!=" not in subj:
            return subj, "=="
    m_ut = _STRICT_UNITTEST_EQ_RE.match(line_body)
    if m_ut:
        return _normalize_assert_subject(m_ut.group(2)), m_ut.group(1)
    m_js = _STRICT_JS_EQ_RE.match(line_body)
    if m_js:
        return _normalize_assert_subject(m_js.group(1)), m_js.group(2)
    return None

def _extract_relaxed_assert_subject(line_body: str) -> Optional[Tuple[str, str]]:
    if _STRICT_PY_EQ_RE.match(line_body):
        return None
    m_cmp = _RELAXED_PY_CMP_RE.match(line_body)
    if m_cmp:
        subj = _normalize_assert_subject(m_cmp.group(1))
        op = re.sub(r"\s+", " ", m_cmp.group(2).strip())
        if subj and "==" not in subj:
            return subj, op
    m_ut = _RELAXED_UNITTEST_RE.match(line_body)
    if m_ut:
        return _normalize_assert_subject(m_ut.group(2)), m_ut.group(1)
    m_js = _RELAXED_JS_RE.match(line_body)
    if m_js:
        return _normalize_assert_subject(m_js.group(1)), m_js.group(2)
    m_tr = _RELAXED_PY_TRUTHY_RE.match(line_body)
    if m_tr:
        raw_subj = m_tr.group(1) or m_tr.group(2) or ""
        subj = _normalize_assert_subject(raw_subj)
        if subj and subj not in ("True", "False"):
            return subj, "truthy"
    return None

def inspect_git_diff(
    diff_text: str,
    workspace: Optional[Path] = None,
    *,
    base_ref: str = "",
    pre_edit_stash: str = "",
    trust_workspace_tasks: bool = True,
    deadline: Optional[float] = None,
    historical_reconcile: bool = False,
    skip_tbg_redundant_checks: bool = False,
) -> List[str]:
    """
    Scans a unified git diff (`git diff -U0`) for:
      1. Tautological assertions & calendar time-bombs in test files
      2. Test-runner environment sniffing in non-test production files (GEMINI.md Rule 9 C9)
      3. Unapproved test skip/weakening markers, net assertion removals/comment-outs/whole-file deletions, & stale negative assertions
      4. Malformed structured files (.json, .toml, .svg), UI/game slop (.html, .jsx, .tsx, .css), and broken workspace-local Markdown links
    """
    from guard.test_boundary import TestBoundaryGuard

    findings: List[str] = []
    current_file = ""
    pending_old_file = ""
    pending_rename_from = ""
    pending_is_copy = False
    md_fence: Optional[Tuple[str, int]] = None
    c_block_comment = False
    c_ml_state: List[str] = [""]
    file_added_lines: Dict[str, List[str]] = {}
    removed_by_prod_file: Dict[str, List[str]] = {}
    removed_assertions_by_test: Dict[str, int] = {}
    added_assertions_by_test: Dict[str, int] = {}
    removed_strict_by_test: Dict[str, Dict[str, str]] = {}
    added_relaxed_by_test: Dict[str, List[Tuple[str, str, str]]] = {}
    removed_test_defs_by_file: Dict[str, set[str]] = {}
    added_test_defs_by_file: Dict[str, set[str]] = {}
    first_removed_assert: Dict[str, str] = {}
    all_added_lines: List[str] = []
    modified_test_files: set[str] = set()
    deleted_test_files: set[str] = set()
    deleted_all_files: set[str] = set()
    file_is_new: set[str] = set()
    file_is_partial: set[str] = set()
    copy_targets: set[str] = set()
    rename_sources: Dict[str, str] = {}
    md_doc_cache: Dict[str, Optional[Tuple[str, str]]] = {}
    test_path_cache: Dict[str, bool] = {}
    exempt_scanner_cache: Dict[str, bool] = {}

    def _cached_is_test_path(rel_p: str) -> bool:
        hit = test_path_cache.get(rel_p)
        if hit is None:
            hit = _is_test_path(rel_p, workspace=workspace)
            test_path_cache[rel_p] = hit
        return hit

    def _cached_is_exempt_scanner(rel_p: str) -> bool:
        hit = exempt_scanner_cache.get(rel_p)
        if hit is None:
            hit = _is_exempt_harness_scanner_path(rel_p, workspace)
            exempt_scanner_cache[rel_p] = hit
        return hit

    def _is_gated_ui_path(rel_p: str) -> bool:
        return (
            bool(rel_p)
            and (not _cached_is_test_path(rel_p))
            and rel_p.lower().endswith(_UI_SLOP_EXTENSIONS)
            and not rel_p.startswith(
                ("skills/ui-refinery/references/motion-physics/assets/", "skills/motion-physics/assets/")
            )
        )
    if workspace is not None:
        if trust_workspace_tasks or not base_ref:
            auth_scopes = TestBoundaryGuard.load_authorized_scopes_from_tasks_md(
                workspace,
                base_ref=base_ref or None,
            )
        else:
            ref_tasks = _StopQualityRules.read_git_blob_text(workspace, base_ref, "tasks.md")
            parsed_ref_scopes = TestBoundaryGuard.parse_authorized_scopes_text(ref_tasks) if ref_tasks else {}
            auth_scopes = (
                TestBoundaryGuard._filter_expired_authorized_scopes(
                    workspace,
                    parsed_ref_scopes,
                    tasks_text=ref_tasks,
                    tasks_file=None,
                    handoff_dir=workspace,
                    base_ref=base_ref,
                    tasks_from_git_ref=base_ref,
                )
                if ref_tasks and parsed_ref_scopes
                else {}
            )
    else:
        auth_scopes = {}
    non_empty_auth_paths: set[str] = set()
    unscoped_auth_paths: set[str] = set()
    for p_k, sc_v in auth_scopes.items():
        norm_ak = _StopQualityRules.normalize_rel_path(p_k)
        if not norm_ak or norm_ak.lower() in _EMPTY_AUTH_TOKENS:
            continue
        if sc_v.allows_whole_file:
            unscoped_auth_paths.add(norm_ak)
            non_empty_auth_paths.add(norm_ak)
        elif sc_v.allows_modification:
            non_empty_auth_paths.add(norm_ak)
    rs_hunk_events: Dict[str, List[Tuple[str, int, str, str]]] = {}
    py_hunk_events: Dict[str, List[Tuple[str, int, str, str]]] = {}
    rs_new_spans_cache: Dict[str, Optional[List[Tuple[int, int]]]] = {}
    old_ln = 0
    new_ln = 0
    old_rem = 0
    new_rem = 0
    hunk_ctx = ""
    rs_fb_state: List[Any] = [False, 0, False]

    def _is_test_authorized(rel_p: str) -> bool:
        return _StopQualityRules.normalize_rel_path(rel_p) in non_empty_auth_paths

    def _is_unscoped_authorized(rel_p: str) -> bool:
        return _StopQualityRules.normalize_rel_path(rel_p) in unscoped_auth_paths

    def _rs_new_line_in_cfg_test(rel_p: str, ln_no: int, body: str) -> bool:
        if rel_p not in rs_new_spans_cache:
            spans_val: Optional[List[Tuple[int, int]]] = None
            if workspace is not None:
                raw_rs, st_rs = _StopQualityRules.read_workspace_bytes_safe(workspace, rel_p, max_bytes=262144)
                if st_rs == "ok" and raw_rs is not None:
                    spans_val = TestBoundaryGuard.rust_cfg_test_line_spans(raw_rs.decode("utf-8", errors="replace"))
            rs_new_spans_cache[rel_p] = spans_val
        cached_spans = rs_new_spans_cache[rel_p]
        if cached_spans is not None:
            return _StopQualityRules.line_in_spans(ln_no, cached_spans)
        return _StopQualityRules.step_rust_fallback_cfg(rs_fb_state, body, hunk_ctx)

    for line in _StopQualityRules.split_lf_lines(diff_text):
        if line.startswith("diff --git "):
            pending_old_file = ""
            pending_rename_from = ""
            pending_is_copy = False
            current_file = ""
            md_fence = None
            c_block_comment = False
            c_ml_state[0] = ""
            old_ln = 0
            new_ln = 0
            old_rem = 0
            new_rem = 0
            hunk_ctx = ""
            rs_fb_state[:] = [False, 0, False]
            continue
        if not current_file and not pending_old_file and old_rem == 0 and new_rem == 0:
            if line.startswith("copy from "):
                pending_is_copy = True
                pending_rename_from = ""
                continue
            if line.startswith("copy to "):
                copied_to = _unquote_git_diff_path("   " + line[len("copy to "):], prefix="")
                if copied_to:
                    copy_targets.add(copied_to)
                    file_is_new.add(copied_to)
                    rename_sources.pop(copied_to, None)
                    if _is_gated_ui_path(copied_to):
                        file_added_lines.setdefault(copied_to, [])
                pending_is_copy = True
                continue
            if line.startswith("rename from "):
                pending_rename_from = _unquote_git_diff_path("   " + line[len("rename from "):], prefix="")
                continue
            if line.startswith("rename to "):
                ren_to = _unquote_git_diff_path("   " + line[len("rename to "):], prefix="")
                if pending_rename_from and ren_to and pending_rename_from != ren_to and not pending_is_copy:
                    rename_sources[ren_to] = pending_rename_from
                    # 100%-similarity rename from non-UI/test/exempt source into gated UI target must be scanned fresh
                    if _is_gated_ui_path(ren_to) and not _is_gated_ui_path(pending_rename_from):
                        file_added_lines.setdefault(ren_to, [])
                continue
        if old_rem == 0 and line.startswith("--- "):
            raw_old = line[3:].strip()
            if raw_old == "/dev/null" or raw_old.startswith("/dev/null\t"):
                pending_old_file = "__DEV_NULL__"
            else:
                pending_old_file = _unquote_git_diff_path(line, prefix="a/")
            continue
        if new_rem == 0 and line.startswith("+++ "):
            new_file = _unquote_git_diff_path(line, prefix="b/")
            if new_file:
                current_file = new_file
                if pending_is_copy or current_file in copy_targets:
                    copy_targets.add(current_file)
                    file_is_new.add(current_file)
                    rename_sources.pop(current_file, None)
                elif pending_old_file == "__DEV_NULL__":
                    file_is_new.add(current_file)
                    rename_sources.pop(current_file, None)
                elif pending_old_file:
                    file_is_partial.add(current_file)
                    file_is_new.discard(current_file)
                    if pending_old_file != current_file:
                        rename_sources[current_file] = pending_old_file
                    else:
                        rename_sources.pop(current_file, None)
            else:
                current_file = pending_old_file if pending_old_file and pending_old_file != "__DEV_NULL__" else ""
                if current_file:
                    deleted_all_files.add(current_file)
                    if _cached_is_test_path(current_file):
                        deleted_test_files.add(current_file)
            pending_old_file = ""
            md_fence = None
            c_block_comment = False
            c_ml_state[0] = ""
            old_ln = 0
            new_ln = 0
            old_rem = 0
            new_rem = 0
            hunk_ctx = ""
            rs_fb_state[:] = [False, 0, False]
            if current_file:
                file_added_lines.setdefault(current_file, [])
                if _cached_is_test_path(current_file):
                    modified_test_files.add(current_file)
            continue
        if not current_file:
            continue

        if line.startswith("@@ "):
            m_hdr = _StopQualityRules.HUNK_HDR_RE.match(line)
            if m_hdr:
                old_ln = int(m_hdr.group(1))
                old_rem = int(m_hdr.group(2)) if m_hdr.group(2) is not None else 1
                new_ln = int(m_hdr.group(3))
                new_rem = int(m_hdr.group(4)) if m_hdr.group(4) is not None else 1
                hunk_ctx = m_hdr.group(5) or ""
            else:
                old_ln = 0
                new_ln = 0
                old_rem = 0
                new_rem = 0
                hunk_ctx = ""
            c_block_comment = False
            c_ml_state[0] = ""
            rs_fb_state[:] = [False, 0, False]
            if re.match(r"^@@\s+-0,0\s+\+", line):
                if current_file not in file_is_partial:
                    file_is_new.add(current_file)
            else:
                file_is_partial.add(current_file)
                file_is_new.discard(current_file)
            continue
        if line.startswith(" "):
            old_ln += 1
            new_ln += 1
            if old_rem > 0:
                old_rem -= 1
            if new_rem > 0:
                new_rem -= 1
            if (
                current_file
                and not _cached_is_test_path(current_file)
                and not current_file.lower().endswith((".py", ".md", ".mdc", ".mdx", ".markdown"))
            ):
                _, c_block_comment = _StopQualityRules.strip_block_comments_line(
                    line[1:],
                    c_block_comment,
                    is_python=False,
                    ext=Path(current_file).suffix.lower(),
                    ml_state=c_ml_state,
                )
            continue
        if line.startswith("-") and (old_rem > 0 or not line.startswith("--- ")):
            cur_old_ln = old_ln
            old_ln += 1
            if old_rem > 0:
                old_rem -= 1
            file_is_partial.add(current_file)
            file_is_new.discard(current_file)
            rem_body = line[1:]
            if _cached_is_test_path(current_file):
                modified_test_files.add(current_file)
                m_tdef = _PY_TEST_DEF_RE.match(rem_body)
                if m_tdef:
                    removed_test_defs_by_file.setdefault(current_file, set()).add(m_tdef.group(1))
                if _ACTIVE_TEST_ASSERT_RE.search(rem_body):
                    removed_assertions_by_test[current_file] = removed_assertions_by_test.get(current_file, 0) + 1
                    first_removed_assert.setdefault(current_file, rem_body.strip()[:80])
                    strict_hit = _extract_strict_assert_subject(rem_body)
                    if strict_hit is not None:
                        removed_strict_by_test.setdefault(current_file, {})[strict_hit[0]] = strict_hit[1]
            else:
                removed_by_prod_file.setdefault(current_file, []).append(rem_body)
                low_cf = current_file.lower()
                if low_cf.endswith(".rs"):
                    rs_hunk_events.setdefault(current_file, []).append(("-", cur_old_ln, rem_body, hunk_ctx))
                elif low_cf.endswith(".py"):
                    py_hunk_events.setdefault(current_file, []).append(("-", cur_old_ln, rem_body, hunk_ctx))
            continue
        if not line.startswith("+"):
            continue
        if new_rem > 0:
            new_rem -= 1

        cur_new_ln = new_ln
        new_ln += 1
        norm_path = current_file
        added_body = line[1:]
        if added_body.startswith("# __AGY_UNINSPECTED_UNTRACKED__:"):
            uninsp_reason = added_body.split(":", 1)[1].strip()
            if uninsp_reason == "symlink":
                findings.append(
                    f"Uninspected untracked symlink in `{norm_path}` cannot be verified safely by Stop-gate "
                    "— replace with a regular file or inspect manually before completion (GEMINI.md Rule 8)."
                )
            elif uninsp_reason == "read_error":
                findings.append(
                    f"Uninspected untracked file in `{norm_path}` could not be read (`OSError`) during Stop-gate "
                    "— verify permissions or inspect manually before completion (GEMINI.md Rule 8)."
                )
            else:
                findings.append(
                    f"Uninspected untracked file in `{norm_path}` exceeds Stop-gate scan cap (`1 MiB` / `200` files) "
                    "— split or stage/inspect manually before completion (GEMINI.md Rule 8)."
                )
            continue

        file_added_lines.setdefault(norm_path, []).append(added_body)
        all_added_lines.append(added_body)
        is_test = _cached_is_test_path(norm_path)

        if norm_path.lower().endswith((".md", ".mdc")):
            m_fence = re.match(r"^\s*(`{3,}|~{3,})", added_body)
            if m_fence:
                marker = m_fence.group(1)
                if md_fence is None:
                    md_fence = (marker[0], len(marker))
                elif md_fence[0] == marker[0] and len(marker) >= md_fence[1]:
                    md_fence = None
            elif md_fence is None:
                findings.extend(_inspect_markdown_added_links(norm_path, added_body, workspace, md_doc_cache))

        if is_test:
            m_adef = _PY_TEST_DEF_RE.match(added_body)
            if m_adef:
                added_test_defs_by_file.setdefault(norm_path, set()).add(m_adef.group(1))
            is_tautology = bool(_TAUTOLOGY_PY_RE.search(line) or _TAUTOLOGY_JS_RE.search(line))
            if is_tautology:
                findings.append(
                    f"Tautological test assertion in `{norm_path}` (`{added_body.strip()[:80]}`) "
                    "— assertions must verify real behaviour (GEMINI.md Rule 9)."
                )
            elif _ACTIVE_TEST_ASSERT_RE.search(added_body):
                added_assertions_by_test[norm_path] = added_assertions_by_test.get(norm_path, 0) + 1
                relaxed_hit = _extract_relaxed_assert_subject(added_body)
                if relaxed_hit is not None:
                    added_relaxed_by_test.setdefault(norm_path, []).append(
                        (relaxed_hit[0], relaxed_hit[1], added_body.strip()[:80])
                    )

            is_new_test_file = norm_path in file_is_new and norm_path not in file_is_partial
            is_allowed_cap_skip = is_new_test_file and _StopQualityRules.is_new_file_capability_skip(added_body)
            if not is_allowed_cap_skip and (
                _TEST_SKIP_RE.search(line) or bool(TestBoundaryGuard.weakening_lines([added_body]))
            ):
                if not _is_unscoped_authorized(norm_path):
                    findings.append(
                        f"Unapproved test skip or weakening marker in `{norm_path}` (`{added_body.strip()[:80]}`) "
                        "— skipping or commenting out tests without logging the file under "
                        "`## Authorized Test Modifications` in `tasks.md` is forbidden (GEMINI.md Rule 9)."
                    )
        else:
            norm_suffix = Path(norm_path).suffix.lower()
            if norm_suffix == ".rs":
                rs_hunk_events.setdefault(norm_path, []).append(("+", cur_new_ln, added_body, hunk_ctx))
            elif norm_suffix == ".py":
                py_hunk_events.setdefault(norm_path, []).append(("+", cur_new_ln, added_body, hunk_ctx))
            in_rust_inline_test = norm_suffix == ".rs" and _rs_new_line_in_cfg_test(norm_path, cur_new_ln, added_body)
            if not norm_path.lower().endswith((".md", ".mdc", ".mdx", ".markdown")) and not _cached_is_exempt_scanner(norm_path):
                if norm_suffix == ".py":
                    code_body = added_body if not _COMMENT_ADDED_LINE_RE.match(line) else ""
                else:
                    code_body, c_block_comment = _StopQualityRules.strip_block_comments_line(
                        added_body, c_block_comment, is_python=False, ext=norm_suffix, ml_state=c_ml_state
                    )
                if not in_rust_inline_test and code_body and _TEST_RUNNER_SNIFF_RE.search(f"+{code_body}"):
                    findings.append(
                        f"Test-runner detection in production file `{norm_path}` (`{added_body.strip()[:80]}`) "
                        "— branching on test-runner state in production code is forbidden (GEMINI.md Rule 9 C9)."
                    )
                if norm_suffix in _StopQualityRules.SOURCE_CODE_WRITE_EXTS and _StopQualityRules.BLANKET_SUPPRESSOR_RE.search(line):
                    findings.append(
                        f"Blanket compiler/linter suppressor in `{norm_path}` (`{added_body.strip()[:80]}`) "
                        "— fix the underlying defect instead of silencing checks (GEMINI.md Rule 9 / skills/harness/SKILL.md §3.B)."
                    )
                if (
                    not in_rust_inline_test
                    and norm_suffix in _StopQualityRules.NON_PY_STUB_EXTS
                    and code_body
                    and _StopQualityRules.NON_PY_PROD_STUB_RE.search(code_body)
                ):
                    findings.append(
                        f"Unimplemented production stub in `{norm_path}` (`{added_body.strip()[:80]}`) "
                        "— complete the implementation before completing (skills/harness/SKILL.md §3.A)."
                    )

    matched_rename_targets: set[str] = set()

    def _deleted_test_is_authorized_rename(del_path: str, rem_cnt: int) -> bool:
        if del_path not in deleted_test_files:
            return False
        rem_defs = removed_test_defs_by_file.get(del_path, set())
        for cand_new in sorted(file_is_new):
            if cand_new in matched_rename_targets or not _cached_is_test_path(cand_new):
                continue
            if not (_is_unscoped_authorized(del_path) or _is_unscoped_authorized(cand_new)):
                continue
            if added_assertions_by_test.get(cand_new, 0) < rem_cnt:
                continue
            if rem_defs and not (rem_defs <= added_test_defs_by_file.get(cand_new, set())):
                continue
            matched_rename_targets.add(cand_new)
            return True
        return False

    for norm_path, rem_cnt in removed_assertions_by_test.items():
        add_cnt = added_assertions_by_test.get(norm_path, 0)
        is_auth_for_removal = (
            _is_unscoped_authorized(norm_path)
            if norm_path in deleted_test_files
            else _is_test_authorized(norm_path)
        )
        if rem_cnt > add_cnt and not is_auth_for_removal:
            if _deleted_test_is_authorized_rename(norm_path, rem_cnt):
                continue
            findings.append(
                f"Unapproved test assertion removal in `{norm_path}` (`{first_removed_assert.get(norm_path, '')}`) "
                f"— net active assertions decreased ({rem_cnt} removed vs {add_cnt} added) without logging `{norm_path}` "
                "under `## Authorized Test Modifications` in `tasks.md` (GEMINI.md Rule 9)."
            )

    for norm_path, strict_map in removed_strict_by_test.items():
        if _is_test_authorized(norm_path):
            continue
        for subj, relaxed_op, raw_line in added_relaxed_by_test.get(norm_path, []):
            if subj in strict_map:
                findings.append(
                    f"Unapproved test assertion relaxation in `{norm_path}` (`{raw_line}`) "
                    f"— strict equality assertion on `{subj}` was weakened without logging `{norm_path}` "
                    "under `## Authorized Test Modifications` in `tasks.md` (GEMINI.md Rule 9)."
                )
                break

    for del_test in sorted(deleted_test_files):
        if (
            removed_assertions_by_test.get(del_test, 0) == 0
            and removed_test_defs_by_file.get(del_test)
            and not _is_unscoped_authorized(del_test)
            and not _deleted_test_is_authorized_rename(del_test, 0)
        ):
            findings.append(
                f"Unapproved test assertion removal in `{del_test}` (`deleted test file`) "
                f"— test file `{del_test}` was deleted without logging it under "
                "`## Authorized Test Modifications` in `tasks.md` (GEMINI.md Rule 9)."
            )

    # ADR-0029 (F-01): Batch-prefetch all needed baseline git blobs per ref via `git ls-tree` +
    # `git cat-file --batch` instead of per-file subprocess pairs, bounded by `deadline`.
    blob_cache: Dict[Tuple[str, str], Tuple[Optional[str], str]] = {}
    budget_hit = False
    is_git_ws_diff = workspace is not None and _is_git_repo_workspace(workspace)
    if is_git_ws_diff and workspace is not None:
        ref_to_paths: Dict[str, List[str]] = {}
        eff_diff_ref = (base_ref or "HEAD").strip()

        def _queue_blob(ref_s: str, rel_s: str) -> None:
            norm_s = _StopQualityRules.normalize_rel_path(rel_s)
            if norm_s:
                ref_to_paths.setdefault(ref_s, []).append(norm_s)

        if not skip_tbg_redundant_checks:
            for norm_path in sorted(modified_test_files):
                if norm_path.lower().endswith(".py") and norm_path in file_is_partial and not _is_test_authorized(norm_path):
                    _queue_blob(eff_diff_ref, norm_path)
        for rs_path in sorted(rs_hunk_events):
            if rs_path not in deleted_all_files:
                _queue_blob(eff_diff_ref, rs_path)
        for py_path in sorted(py_hunk_events):
            if py_path not in deleted_all_files and not _cached_is_exempt_scanner(py_path):
                _queue_blob(eff_diff_ref, py_path)
        for mf_path in sorted(file_added_lines):
            if mf_path not in deleted_all_files and Path(mf_path).name in ("package.json", "pyproject.toml"):
                _queue_blob(eff_diff_ref, mf_path)
        for sc_path, sc_obj in sorted(auth_scopes.items()):
            if (
                sc_obj.is_scoped
                and sc_path not in deleted_all_files
                and sc_path in file_added_lines
                and (_cached_is_test_path(sc_path) or Path(sc_path).name in TestBoundaryGuard.KNOWN_CONFIG_NAMES)
            ):
                _queue_blob(eff_diff_ref, sc_path)
        ui_base_ref_pref = pre_edit_stash if _HEX_OID_RE.match(pre_edit_stash) else eff_diff_ref
        for norm_path in file_added_lines:
            if (
                norm_path not in deleted_all_files
                and norm_path not in file_is_new
                and norm_path not in copy_targets
                and (not _cached_is_test_path(norm_path))
                and norm_path.lower().endswith(_UI_SLOP_EXTENSIONS)
            ):
                baseline_rel = rename_sources.get(norm_path, norm_path)
                if _is_gated_ui_path(baseline_rel):
                    _queue_blob(ui_base_ref_pref, baseline_rel)
        for batch_ref, batch_paths in ref_to_paths.items():
            if deadline is not None and time.monotonic() >= deadline:
                budget_hit = True
                break
            batch_res = _StopQualityRules.read_git_blobs_batch_ex(
                workspace, batch_ref, batch_paths, deadline=deadline
            )
            for b_path, b_val in batch_res.items():
                blob_cache[(batch_ref, b_path)] = b_val
                if b_val[1] == "budget_exceeded":
                    budget_hit = True

    if is_git_ws_diff and workspace is not None and not skip_tbg_redundant_checks and not budget_hit:
        for norm_path in sorted(modified_test_files):
            if deadline is not None and time.monotonic() >= deadline:
                budget_hit = True
                break
            if not norm_path.lower().endswith(".py") or norm_path not in file_is_partial or _is_test_authorized(norm_path):
                continue
            old_t_src, old_t_status, new_t_src, st_t = _StopQualityRules.read_old_and_new_text_ex(
                workspace, base_ref, norm_path, blob_cache=blob_cache
            )
            if old_t_status in ("error", "oversized", "budget_exceeded"):
                findings.append(
                    f"Could not verify Python test boundary in `{norm_path}` (`old={old_t_status}`) "
                    "— failing closed (GEMINI.md Rule 8 & Rule 9)."
                )
                continue
            if old_t_src and st_t == "ok" and new_t_src is not None:
                ast_weak = TestBoundaryGuard.python_weakening(
                    old_t_src, new_t_src, file_added_lines.get(norm_path, ())
                )
                for note in ast_weak[:3]:
                    findings.append(
                        f"Test boundary weakening in `{norm_path}` (`{note}`) "
                        "— weakening existing tests without authorization is forbidden (GEMINI.md Rule 9)."
                    )

    # Validate modified structured/UI files (cap 20) and Python files (cap 40 interactively;
    # unbounded within wall-clock budget during historical clean-lineage reconciliation per F-02).
    checked_structured = 0
    checked_py = 0
    py_cap_overflow = 0
    struct_cap_overflow = 0
    ui_cap_overflow = 0
    for norm_path, added_lines in file_added_lines.items():
        if deadline is not None and time.monotonic() >= deadline:
            budget_hit = True
            break
        if norm_path in deleted_all_files:
            continue
        lower_path = norm_path.lower()
        is_struct = lower_path.endswith(_STRUCTURED_VALIDATE_EXTS)
        is_ui = (not _cached_is_test_path(norm_path)) and lower_path.endswith(_UI_SLOP_EXTENSIONS)
        is_py = lower_path.endswith(".py")
        if not is_struct and not is_ui and not is_py:
            continue
        raw_bytes: Optional[bytes] = None
        disk_status = "missing"
        max_read = (
            16 * 1024 * 1024
            if lower_path.endswith(".json")
            else (2 * 1024 * 1024 if is_struct else (1024 * 1024 if is_py else 262144))
        )
        if workspace is not None:
            raw_bytes, disk_status = _StopQualityRules.read_workspace_bytes_safe(workspace, norm_path, max_bytes=max_read)
        if disk_status == "missing" and not added_lines:
            continue
        if is_py:
            if not historical_reconcile and checked_py >= 40:
                py_cap_overflow += 1
                continue
            checked_py += 1
            if disk_status == "oversized":
                findings.append(
                    f"Modified Python file `{norm_path}` exceeds Stop-gate syntax scan cap (`{max_read}` bytes) "
                    "— verify syntax manually or split module (GEMINI.md Rule 8)."
                )
                continue
            if disk_status == "symlink":
                findings.append(
                    f"Modified Python file `{norm_path}` is a symbolic link (`symlink`) "
                    "— syntax and Rule 9 integrity could not be verified (failing closed; GEMINI.md Rule 8 & Rule 9)."
                )
                continue
            if disk_status.startswith("error:"):
                sys.stderr.write(f"[Harness Stop Gate] Failed reading `{norm_path}` ({disk_status[6:]})\n")
                findings.append(
                    f"Could not read modified Python file `{norm_path}` ({disk_status[6:]}) "
                    "— syntax could not be verified (failing closed; GEMINI.md Rule 8)."
                )
                continue
            py_source: Optional[bytes | str] = raw_bytes
            if py_source is None and disk_status == "missing" and norm_path in file_is_new and norm_path not in file_is_partial:
                if sum(len(x) for x in added_lines) <= max_read:
                    py_source = "\n".join(added_lines)
            if py_source is not None:
                findings.extend(
                    _StopQualityRules.validate_python_source(
                        norm_path,
                        py_source,
                        added_lines,
                        is_test=_cached_is_test_path(norm_path),
                        exempt_scanner=_cached_is_exempt_scanner(norm_path),
                    )
                )
            continue

        if not historical_reconcile and checked_structured >= 20:
            if is_struct:
                struct_cap_overflow += 1
            if is_ui:
                ui_cap_overflow += 1
            continue
        checked_structured += 1
        if (is_struct or is_ui) and (disk_status in ("oversized", "symlink") or disk_status.startswith("error:")):
            kind_lbl = "structured" if is_struct else "UI"
            findings.append(
                f"Modified {kind_lbl} file `{norm_path}` could not be validated ({disk_status}) "
                "— failing closed (GEMINI.md Rule 8)."
            )
            continue
        content_to_check: Optional[str] = None
        if raw_bytes is not None:
            if is_struct:
                try:
                    content_to_check = raw_bytes.decode("utf-8")
                except UnicodeDecodeError as u_exc:
                    findings.append(
                        f"Invalid UTF-8 encoding in structured file `{norm_path}` (`{u_exc.reason}`) "
                        "— fix encoding before completing (GEMINI.md Rule 8)."
                    )
                    continue
            else:
                content_to_check = raw_bytes.decode("utf-8", errors="replace")
        if (
            content_to_check is None
            and disk_status == "missing"
            and norm_path not in file_is_partial
            and added_lines
            and sum(len(x) for x in added_lines) <= max_read
        ):
            content_to_check = "\n".join(added_lines)
        if content_to_check is not None:
            if is_struct:
                findings.extend(validate_structured_content(norm_path, content_to_check))
            if is_ui:
                ui_baseline: Optional[str] = None
                if (
                    workspace is not None
                    and norm_path not in file_is_new
                    and norm_path not in copy_targets
                    and is_git_ws_diff
                ):
                    baseline_rel = rename_sources.get(norm_path, norm_path)
                    rename_still_exists = (
                        baseline_rel != norm_path and os.path.lexists(workspace / baseline_rel)
                    )
                    if _is_gated_ui_path(baseline_rel) and not rename_still_exists:
                        ui_base_ref = pre_edit_stash if _HEX_OID_RE.match(pre_edit_stash) else (base_ref or "HEAD")
                        old_ui_src, old_ui_status = _StopQualityRules.read_git_blob_text_ex(
                            workspace, ui_base_ref, baseline_rel, blob_cache=blob_cache
                        )
                        if old_ui_status == "ok" and old_ui_src is not None:
                            ui_baseline = old_ui_src
                        elif old_ui_status in ("error", "oversized"):
                            sys.stderr.write(
                                f"[Harness Stop Gate] UI baseline unavailable for `{norm_path}` "
                                f"(ref={ui_base_ref[:12]}, src={baseline_rel}, status={old_ui_status}) — scanning full file.\n"
                            )
                findings.extend(
                    validate_ui_slop_content(norm_path, content_to_check, baseline_content=ui_baseline)
                )

    if py_cap_overflow > 0:
        findings.append(
            f"Stop-gate Python syntax scan cap (`40` files) exceeded by `{py_cap_overflow}` modified `.py` file(s) "
            "— run `python3 -m compileall` or split commits to verify all files (GEMINI.md Rule 8)."
        )
    if struct_cap_overflow > 0:
        findings.append(
            f"Stop-gate structured syntax scan cap (`20` files) exceeded by `{struct_cap_overflow}` modified file(s) "
            "— validate remaining `.json`/`.toml`/`.svg` files explicitly (GEMINI.md Rule 8)."
        )
    if ui_cap_overflow > 0:
        findings.append(
            f"Stop-gate UI slop scan cap (`20` files) exceeded by `{ui_cap_overflow}` modified UI file(s) "
            "— run `plumb-guard ui-slop` explicitly over remaining UI files (GEMINI.md Rule 8)."
        )

    # Check added test blocks per test function for calendar time-bombs & tests for stale negative assertions
    _test_fn_boundary_re = re.compile(r"^\s*(?:async\s+)?def\s+test_|^\s*(?:it|test)\s*\(")
    for norm_path, added_lines in file_added_lines.items():
        if not _cached_is_test_path(norm_path) or not added_lines:
            continue
        fn_chunks: List[List[str]] = [[]]
        for ln in added_lines:
            if _test_fn_boundary_re.match(ln) and fn_chunks[-1]:
                fn_chunks.append([ln])
            else:
                fn_chunks[-1].append(ln)
        for chunk_lines in fn_chunks:
            joined_test = "\n".join(chunk_lines)
            m_iso = _ISO_TIMEBOMB_RE.search(joined_test)
            if m_iso and _LIVE_CLOCK_CALL_RE.search(joined_test) and not _CLOCK_INJECTION_RE.search(joined_test):
                findings.append(
                    f"Calendar time-bomb in `{norm_path}` (`{m_iso.group(0)[1:]}`) "
                    "— inject or mock `now` instead of comparing live clocks against hardcoded dates (skills/harness/references/test-design.md)."
                )
                break

    if not budget_hit and (deadline is None or time.monotonic() < deadline):
        findings.extend(
            _scan_stale_negative_assertions(removed_by_prod_file, all_added_lines, modified_test_files, workspace)
        )
    elif not budget_hit:
        budget_hit = True

    # W2: Rust inline `#[cfg(test)]`, Python doctest `>>>`, unconditional manifest no-op test scripts, and scoped auth
    if not budget_hit:
        for rs_path, rs_evs in sorted(rs_hunk_events.items()):
            if deadline is not None and time.monotonic() >= deadline:
                budget_hit = True
                break
            if rs_path in deleted_all_files:
                continue
            findings.extend(
                _StopQualityRules.inspect_rust_inline_test_hunks(
                    rs_path,
                    rs_evs,
                    workspace,
                    base_ref,
                    auth_scopes.get(rs_path),
                    cached_new_spans=rs_new_spans_cache.get(rs_path),
                    blob_cache=blob_cache,
                )
            )
    if not budget_hit:
        for py_path, py_evs in sorted(py_hunk_events.items()):
            if deadline is not None and time.monotonic() >= deadline:
                budget_hit = True
                break
            if py_path in deleted_all_files or _cached_is_exempt_scanner(py_path):
                continue
            findings.extend(
                _StopQualityRules.inspect_python_doctest_hunks(
                    py_path, py_evs, workspace, base_ref, auth_scopes.get(py_path), blob_cache=blob_cache
                )
            )
    if not budget_hit:
        for mf_path, mf_added in sorted(file_added_lines.items()):
            if deadline is not None and time.monotonic() >= deadline:
                budget_hit = True
                break
            if mf_path in deleted_all_files or Path(mf_path).name not in ("package.json", "pyproject.toml"):
                continue
            if skip_tbg_redundant_checks and len(Path(mf_path).parts) <= 1:
                continue
            findings.extend(
                _StopQualityRules.inspect_manifest_noop_hunks(
                    mf_path, mf_added, workspace, base_ref, blob_cache=blob_cache
                )
            )

    if not budget_hit and not skip_tbg_redundant_checks and is_git_ws_diff and workspace is not None and auth_scopes:
        for sc_path, sc_obj in sorted(auth_scopes.items()):
            if deadline is not None and time.monotonic() >= deadline:
                budget_hit = True
                break
            if not sc_obj.is_scoped:
                continue
            if not _cached_is_test_path(sc_path) and Path(sc_path).name not in TestBoundaryGuard.KNOWN_CONFIG_NAMES:
                continue
            if sc_path in deleted_all_files:
                findings.append(
                    f"Out-of-scope authorized deletion in `{sc_path}` "
                    "— scoped `[symbols: ...]` / `[sections: ...]` / `[scope: file]` authorization never permits deleting the file (GEMINI.md Rule 9)."
                )
                continue
            if sc_path not in file_added_lines:
                continue
            old_sc_src, old_sc_status, new_sc_src, st_sc = _StopQualityRules.read_old_and_new_text_ex(
                workspace, base_ref, sc_path, blob_cache=blob_cache
            )
            if (
                old_sc_status == "missing"
                and st_sc == "ok"
                and new_sc_src is not None
                and _cached_is_test_path(sc_path)
                and sc_path in file_is_new
                and sc_path not in file_is_partial
            ):
                continue
            if old_sc_src is None or st_sc != "ok" or new_sc_src is None:
                old_lbl = (
                    "ok"
                    if old_sc_src is not None
                    else ("oversized" if old_sc_status == "oversized" else "unavailable")
                )
                findings.append(
                    f"Could not verify scoped authorization in `{sc_path}` (`disk={st_sc}`, `old={old_lbl}`) "
                    "— failing closed (GEMINI.md Rule 8 & Rule 9)."
                )
                continue
            if not sc_obj.allows_modification and _cached_is_test_path(sc_path):
                rem_sc, _add_sc = TestBoundaryGuard._line_changes(old_sc_src, new_sc_src)
                if not rem_sc:
                    continue
            sc_errs = TestBoundaryGuard.check_scoped_authorization(
                sc_path, old_sc_src, new_sc_src, sc_obj, mode="tdd"
            )
            for err in sc_errs[:3]:
                findings.append(
                    f"Out-of-scope authorized modification in `{sc_path}` (`{err}`) "
                    "— edits must stay strictly within declared `[symbols: ...]` / `[sections: ...]` / `[scope: file]` scope (GEMINI.md Rule 9)."
                )

    if budget_hit:
        findings.append(
            "Stop-gate internal wall-clock budget exceeded during diff inspection "
            "— run project verification checks explicitly or split large diffs before completing (ADR-0029 / GEMINI.md Rule 8)."
        )

    # Deduplicate while preserving order
    seen = set()
    unique: List[str] = []
    for item in findings:
        if item not in seen:
            seen.add(item)
            unique.append(item)
    return unique

def _resolve_session_flight_base_head(workspace: Path, conv_id: str) -> Tuple[str, bool]:
    """Returns `(base_head, git_error)` for `workspace` in `conv_id` when recorded and different from `HEAD`."""
    if not conv_id:
        return "", False
    flight_file = _flight_recorder_file()
    if not flight_file.is_file():
        return "", False
    try:
        ws_key = str(workspace.resolve())
        with file_lock(flight_file, timeout=HOOK_LOCK_TIMEOUT):
            ok, ledger = _read_ledger_checked(flight_file, quarantine=False)
        if not ok:
            return "", True
        convs = _extract_ws_flight_conversations(ledger.get(ws_key))
        entry = convs.get(conv_id)
        if not isinstance(entry, dict):
            return "", False
        base_head = str(entry.get("base_head") or "").strip()
        if not _HEX_OID_RE.match(base_head):
            return "", False
        cur = subprocess.run(
            ["git", "-C", str(workspace), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=3,
            stdin=subprocess.DEVNULL,
        )
        if cur.returncode != 0:
            return "", True
        cur_head = cur.stdout.strip()
        if not cur_head or cur_head == base_head:
            return "", False
        anc = subprocess.run(
            ["git", "-C", str(workspace), "merge-base", "--is-ancestor", base_head, "HEAD"],
            capture_output=True,
            timeout=3,
            stdin=subprocess.DEVNULL,
        )
        if anc.returncode == 0:
            return base_head, False
        if anc.returncode == 1 and str(entry.get("status") or "") == "in_flight":
            cat_res = subprocess.run(
                ["git", "-C", str(workspace), "cat-file", "-e", f"{base_head}^{{commit}}"],
                capture_output=True,
                timeout=3,
                stdin=subprocess.DEVNULL,
            )
            if cat_res.returncode == 0:
                return base_head, False
            return "", True
        if anc.returncode > 1:
            return "", True
    except (OSError, TimeoutError, subprocess.SubprocessError):
        return "", True
    return "", False

def _session_flight_base_head(workspace: Path, conv_id: str) -> str:
    """Returns recorded session `base_head` for `workspace` in `conv_id` when valid and different from `HEAD`."""
    return _resolve_session_flight_base_head(workspace, conv_id)[0]

def _collect_workspace_diff_status_ex(workspace: Path, conv_id: str = "") -> Tuple[str, bool, bool]:
    if not _is_git_repo_workspace(workspace):
        return "", True, False
    chunks: List[str] = []
    diff_ok = False
    untracked_ok = False
    git_base = [
        "git",
        "-c",
        "core.quotePath=false",
        "-c",
        "diff.noprefix=false",
        "-c",
        "diff.mnemonicPrefix=false",
        "-c",
        "diff.renames=true",
        "-C",
        str(workspace),
    ]
    base_head, base_head_err = _resolve_session_flight_base_head(workspace, conv_id)
    diff_ref = base_head or "HEAD"
    if base_head_err:
        return "", False, True
    try:
        res = subprocess.run(
            [*git_base, "diff", "-U0", "--no-ext-diff", "--no-textconv", diff_ref],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            stdin=subprocess.DEVNULL,
        )
        if res.returncode == 0:
            diff_ok = True
            if res.stdout:
                chunks.append(res.stdout)
        else:
            # Unborn HEAD fallback — only valid when `HEAD` is genuinely an unborn branch (not corrupt `.git/HEAD`)
            rev_head = subprocess.run(
                [*git_base, "symbolic-ref", "-q", "HEAD"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=3,
                stdin=subprocess.DEVNULL,
            )
            ref_name = (rev_head.stdout or "").strip()
            ref_Verify = (
                subprocess.run(
                    [*git_base, "show-ref", "--verify", "--quiet", ref_name],
                    capture_output=True,
                    timeout=3,
                    stdin=subprocess.DEVNULL,
                ).returncode
                if (rev_head.returncode == 0 and ref_name.startswith("refs/heads/") and ".." not in ref_name)
                else 0
            )
            if rev_head.returncode == 0 and ref_name.startswith("refs/heads/") and ".." not in ref_name and ref_Verify != 0:
                staged = subprocess.run(
                    [*git_base, "diff", "-U0", "--cached"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=5,
                    stdin=subprocess.DEVNULL,
                )
                unstaged = subprocess.run(
                    [*git_base, "diff", "-U0"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=5,
                    stdin=subprocess.DEVNULL,
                )
                if staged.returncode == 0 and unstaged.returncode == 0:
                    diff_ok = True
                    if staged.stdout:
                        chunks.append(staged.stdout)
                    if unstaged.stdout:
                        chunks.append(unstaged.stdout)
    except (OSError, subprocess.SubprocessError):
        pass

    # Also synthesize added-line diffs for newly created untracked files so brand-new test/source files are checked
    has_any_untracked = False
    try:
        untracked = subprocess.run(
            [*git_base, "ls-files", "--others", "--exclude-standard", "-z"],
            capture_output=True,
            timeout=3,
            stdin=subprocess.DEVNULL,
        )
        if untracked.returncode == 0:
            untracked_ok = True
            if untracked.stdout:
                rel_paths = [p.decode("utf-8", errors="replace") for p in untracked.stdout.split(b"\0") if p]
                has_any_untracked = bool(rel_paths)
                for idx_u, rel in enumerate(rel_paths):
                    norm_rel = rel.replace("\\", "/")
                    is_inscope = _is_test_path(norm_rel, workspace=workspace) or norm_rel.lower().endswith(_INSCOPE_UNTRACKED_CODE_EXTS)
                    if idx_u >= _UNTRACKED_MAX_FILES:
                        if is_inscope:
                            chunks.append(
                                f"--- /dev/null\n+++ b/{norm_rel}\n@@ -0,0 +1,1 @@\n+# __AGY_UNINSPECTED_UNTRACKED__:count_cap\n"
                            )
                        continue
                    fpath = workspace / rel
                    try:
                        if fpath.is_symlink():
                            if (not _is_test_path(norm_rel, workspace=workspace)) and norm_rel.lower().endswith(_UI_SLOP_EXTENSIONS):
                                chunks.append(
                                    f"--- /dev/null\n+++ b/{norm_rel}\n@@ -0,0 +1,1 @@\n+# __AGY_UNINSPECTED_UNTRACKED__:symlink\n"
                                )
                            continue
                        if not fpath.is_file():
                            continue
                        st_size = fpath.stat().st_size
                        if st_size > _UNTRACKED_MAX_BYTES:
                            if is_inscope:
                                chunks.append(
                                    f"--- /dev/null\n+++ b/{norm_rel}\n@@ -0,0 +1,1 @@\n+# __AGY_UNINSPECTED_UNTRACKED__:{st_size}\n"
                                )
                            continue
                        raw_bytes = fpath.read_bytes()
                        try:
                            content = raw_bytes.decode("utf-8")
                        except UnicodeDecodeError:
                            if not is_inscope:
                                continue
                            content = raw_bytes.decode("utf-8", errors="replace")
                    except OSError as exc:
                        sys.stderr.write(
                            f"[Harness Stop Gate] Could not read untracked file `{norm_rel}` ({type(exc).__name__}): {exc}\n"
                        )
                        if is_inscope:
                            chunks.append(
                                f"--- /dev/null\n+++ b/{norm_rel}\n@@ -0,0 +1,1 @@\n+# __AGY_UNINSPECTED_UNTRACKED__:read_error\n"
                            )
                        continue
                    line_list = _StopQualityRules.split_lf_lines(content)
                    if line_list:
                        added_lines = "\n".join(f"+{ln}" for ln in line_list)
                        chunks.append(
                            f"--- /dev/null\n+++ b/{norm_rel}\n@@ -0,0 +1,{len(line_list)} @@\n{added_lines}\n"
                        )
                    else:
                        chunks.append(
                            f"--- /dev/null\n+++ b/{norm_rel}\n@@ -0,0 +0,0 @@\n"
                        )
    except (OSError, subprocess.SubprocessError):
        pass

    joined = "\n".join(chunks)
    git_error = _is_git_repo_workspace(workspace) and not (diff_ok and untracked_ok)
    # ADR-0029 (F-02): Separate working-tree cleanliness (`vs HEAD`) from current-turn committed
    # diff (`base_head..HEAD`). When `diff_ref != "HEAD"`, verify clean working tree directly via
    # `git status --porcelain --untracked-files=all` so clean committed turns are not misclassified.
    if not git_error and diff_ok and untracked_ok:
        if diff_ref == "HEAD":
            is_clean = not joined.strip() and not has_any_untracked
        else:
            try:
                wt_proc = subprocess.run(
                    [*git_base, "status", "--porcelain", "--untracked-files=all"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=3,
                    stdin=subprocess.DEVNULL,
                )
                if wt_proc.returncode == 0:
                    is_clean = wt_proc.stdout.strip() == ""
                else:
                    git_error = True
                    is_clean = False
            except (OSError, subprocess.SubprocessError):
                git_error = True
                is_clean = False
    else:
        is_clean = False
    return joined, is_clean, git_error

def _collect_workspace_diff_status(workspace: Path) -> Tuple[str, bool]:
    joined, is_clean, _git_err = _collect_workspace_diff_status_ex(workspace)
    return joined, is_clean

def _collect_workspace_diff(workspace: Path) -> str:
    return _collect_workspace_diff_status(workspace)[0]

def _finding_structural_key(finding: str) -> str:
    """Strips the volatile (`line snippet`) portion so A/B edit flipping on a line shares one strike key, while preserving verification-gate target file/command lists."""
    if finding.startswith(("Missing post-edit verification evidence", "Insufficient post-edit verification evidence")):
        return finding
    return re.sub(r"\s*\(`[^`]*`\)", "", finding)

_STRICT_READONLY_TOOL_NAMES = frozenset({
    "read_file",
    "view_file",
    "list_dir",
    "grep_search",
    "find_by_name",
    "search_web",
    "read_url_content",
    "read_board",
    "swarm_wait",
    "post_message",
    "read_resource",
    "list_resources",
    "list_plugin_accounts",
    "search_marketplace",
    "ask_question",
    "schedule",
    "update_focus",
    "update_steps",
})

def _conversation_write_provenance(workspace: Path, conv_id: str) -> Dict[str, Any]:
    """
    Inspects per-conversation write provenance in `flight_recorder.json` for `(workspace, conv_id)`.
    Fails closed (`ok=False`) on corrupt JSON or lock failure so unverified workspaces cannot bypass Rule 9.
    """
    default_prov: Dict[str, Any] = {
        "ok": True,
        "conv_has_writes": False,
        "conv_touched": set(),
        "conv_has_shell_write": False,
        "conv_touched_overflow": False,
        "conv_pre_edit_stash": "",
        "sibling_in_flight": False,
        "sibling_touched": set(),
        "sibling_has_shell_write": False,
    }
    if not conv_id or conv_id == "default":
        return default_prov
    flight_file = _flight_recorder_file()
    if not flight_file.exists() and not flight_file.is_symlink():
        return default_prov
    try:
        ws_key = str(workspace.resolve())
        with file_lock(flight_file, timeout=HOOK_LOCK_TIMEOUT):
            ok, ledger = _read_ledger_checked(flight_file, quarantine=False)
    except (OSError, RuntimeError, TimeoutError):
        return {**default_prov, "ok": False, "conv_has_writes": True}
    if not ok:
        return {**default_prov, "ok": False, "conv_has_writes": True}

    convs = _extract_ws_flight_conversations(ledger.get(ws_key))
    if not convs:
        return default_prov

    conv_touched: set[str] = set()
    conv_has_shell_write = False
    conv_touched_overflow = False
    conv_has_writes = False
    conv_pre_edit_stash = ""
    sibling_in_flight = False
    sibling_touched: set[str] = set()
    sibling_has_shell_write = False
    ref_now = datetime.now(timezone.utc)

    def _norm_rel(raw_p: str) -> str:
        return raw_p.strip().replace("\\", "/").lstrip("./")

    for cid, rec in convs.items():
        status = str(rec.get("status") or "")
        raw_touched = [str(x).strip() for x in (rec.get("touched_files") or []) if isinstance(x, str) and x.strip()]
        if cid == conv_id:
            if status == "in_flight" or bool(raw_touched) or bool(rec.get("has_shell_write")):
                conv_has_writes = True
            if bool(rec.get("has_shell_write")):
                conv_has_shell_write = True
            if bool(rec.get("touched_overflow")):
                conv_touched_overflow = True
            stash_val = str(rec.get("pre_edit_stash") or "").strip()
            if _HEX_OID_RE.match(stash_val):
                conv_pre_edit_stash = stash_val
            for item in raw_touched:
                if item.startswith("<"):
                    conv_has_shell_write = True
                else:
                    norm_i = _norm_rel(item)
                    if norm_i:
                        conv_touched.add(norm_i)
        else:
            if not _is_fresh_in_flight(rec, ref_now, fail_closed_on_missing=False):
                continue
            sibling_in_flight = True
            if bool(rec.get("has_shell_write")):
                sibling_has_shell_write = True
            for item in raw_touched:
                if item.startswith("<"):
                    sibling_has_shell_write = True
                else:
                    norm_i = _norm_rel(item)
                    if norm_i:
                        sibling_touched.add(norm_i)

    return {
        "ok": True,
        "conv_has_writes": conv_has_writes,
        "conv_touched": conv_touched,
        "conv_has_shell_write": conv_has_shell_write,
        "conv_touched_overflow": conv_touched_overflow,
        "conv_pre_edit_stash": conv_pre_edit_stash,
        "sibling_in_flight": sibling_in_flight,
        "sibling_touched": sibling_touched,
        "sibling_has_shell_write": sibling_has_shell_write,
    }

def _conversation_has_recorded_writes(workspaces: Sequence[Path], conv_id: str) -> bool:
    flight_file = _flight_recorder_file()
    if not flight_file.exists() and not flight_file.is_symlink():
        return False
    try:
        with file_lock(flight_file, timeout=HOOK_LOCK_TIMEOUT):
            ok, ledger = _read_ledger_checked(flight_file, quarantine=False)
    except (OSError, TimeoutError):
        return True
    if not ok:
        return True
    for ws in workspaces:
        try:
            ws_key = str(ws.resolve())
        except (OSError, RuntimeError):
            continue
        convs = _extract_ws_flight_conversations(ledger.get(ws_key))
        entry = convs.get(conv_id) if conv_id else None
        if isinstance(entry, dict):
            if str(entry.get("status") or "") == "in_flight" or bool(entry.get("touched_files")):
                return True
    return False

def _transcript_proves_readonly_turn(payload: Dict[str, Any], workspaces: Sequence[Path] = ()) -> bool:
    """
    Returns True only when a regular transcript exists for the current turn, reaches the latest
    `USER_INPUT`/`USER_EXPLICIT` turn boundary without read error, and every recorded tool call
    since that boundary is strictly read-only (zero writes, mutating/opaque shell commands,
    truncated command args, workflows, or mutating MCP calls).
    """
    tx_path = _resolve_transcript_path(payload)
    if tx_path is None:
        return False
    ws_list = list(workspaces) if workspaces else _workspaces_from_payload(payload)
    tx_ws: Optional[Path] = ws_list[0] if ws_list else None

    _trunc_substrings = ("tool_call", "toolcall", "arg", "command", "cmd", "input")

    def _has_truncated_tool_meta(obj: Dict[str, Any]) -> bool:
        if obj.get("truncated") is True:
            return True
        for key in ("truncated_fields", "truncatedFields"):
            tf = obj.get(key)
            if isinstance(tf, list):
                for item in tf:
                    low_i = str(item or "").lower()
                    if any(sub in low_i for sub in _trunc_substrings):
                        return True
        return False

    def _is_readonly_tool_call(tc_name: str, tc_args: Any, explicit_cmd: str = "") -> bool:
        if not tc_name:
            return False
        if tc_name in _STRICT_READONLY_TOOL_NAMES:
            return True
        if tc_name in _SHELL_EXEC_TOOL_NAMES:
            tc_cmd = explicit_cmd or _extract_cmd_from_args_obj(tc_args)
            if not tc_cmd:
                return False
            low_cmd = tc_cmd.lower()
            if "[truncated]" in low_cmd or "... [" in tc_cmd or tc_cmd.endswith(("...", "\u2026")):
                return False
            from ._shell_guard import _FlightShellClassifier

            return _FlightShellClassifier.is_strictly_readonly(
                tc_cmd, allow_python_exec=False, workspace=tx_ws
            )
        allowed_acts = {
            "swarm": ("status", "models", "title"),
            "manage_task": ("list", "status"),
            "manage_subagents": ("list",),
        }.get(tc_name)
        if allowed_acts is not None:
            t_args = tc_args or {}
            if isinstance(t_args, dict):
                act = _VerificationCmdSpecs.unwrap_json_str(
                    str(t_args.get("Action") or t_args.get("action") or "")
                ).lower()
                if act in allowed_acts:
                    return True
        return False

    saw_planner = False
    saw_user_input = False
    try:
        for entry in _iter_jsonl_tail_entries(tx_path, max_scan_bytes=131072, raise_on_error=True):
            step_type = str(entry.get("type", "")).upper()
            source = str(entry.get("source", "")).upper()
            if step_type == "USER_INPUT" or source == "USER_EXPLICIT":
                saw_user_input = True
                break
            if step_type == "SYSTEM_MESSAGE" or step_type in _StopQualityRules.NON_TOOL_RESULT_STEP_TYPES:
                continue
            if step_type != "PLANNER_RESPONSE":
                direct_tool = str(
                    entry.get("tool_name") or entry.get("tool") or entry.get("name") or ""
                ).strip().lower().rsplit(":", 1)[-1]
                direct_args = entry.get("args") or entry.get("tool_args") or entry.get("arguments") or entry.get("input")
                direct_cmd = _extract_entry_command_line(entry)
                if not direct_tool and not direct_cmd:
                    continue
                if _has_truncated_tool_meta(entry):
                    return False
                if direct_cmd:
                    if not _is_readonly_tool_call("run_command", direct_args, direct_cmd):
                        return False
                    continue
                if step_type in ("TOOL_RESULT", "GENERIC"):
                    if direct_tool in _STRICT_READONLY_TOOL_NAMES:
                        continue
                    if direct_tool in _SHELL_EXEC_TOOL_NAMES or direct_tool in ("swarm", "manage_task", "manage_subagents"):
                        if direct_args is not None and not _is_readonly_tool_call(direct_tool, direct_args):
                            return False
                        continue
                    return False
                if not _is_readonly_tool_call(direct_tool, direct_args):
                    return False
                continue
            saw_planner = True
            if _has_truncated_tool_meta(entry):
                return False
            tcs = entry.get("tool_calls") if "tool_calls" in entry else entry.get("toolCalls")
            if tcs is None:
                continue
            if not isinstance(tcs, list):
                return False
            for tc in tcs:
                if not isinstance(tc, dict):
                    return False
                if _has_truncated_tool_meta(tc):
                    return False
                tc_name = str(tc.get("name") or tc.get("tool_name") or tc.get("tool") or "").strip().lower().rsplit(":", 1)[-1]
                tc_args = tc.get("args") or tc.get("arguments") or tc.get("input")
                if not _is_readonly_tool_call(tc_name, tc_args):
                    return False
    except (OSError, TypeError, ValueError):
        return False
    return saw_planner and saw_user_input

def _filter_diff_excluding_paths(diff_text: str, excluded_paths: set[str]) -> str:
    """Removes unified-diff file sections whose normalized workspace-relative path is in `excluded_paths`."""
    if not diff_text or not excluded_paths:
        return diff_text
    sections: List[List[str]] = []
    cur: List[str] = []
    f_old_rem = 0
    f_new_rem = 0
    for ln in _StopQualityRules.split_lf_lines(diff_text):
        if ln.startswith("diff --git "):
            if cur:
                sections.append(cur)
            cur = [ln]
            f_old_rem = 0
            f_new_rem = 0
            continue
        if (
            f_old_rem == 0
            and ln.startswith("--- ")
            and cur
            and not any(x.startswith("diff --git ") for x in cur)
        ):
            sections.append(cur)
            cur = [ln]
            f_old_rem = 0
            f_new_rem = 0
            continue
        cur.append(ln)
        if ln.startswith("@@ "):
            m_fh = _StopQualityRules.HUNK_HDR_RE.match(ln)
            if m_fh:
                f_old_rem = int(m_fh.group(2)) if m_fh.group(2) is not None else 1
                f_new_rem = int(m_fh.group(4)) if m_fh.group(4) is not None else 1
            else:
                f_old_rem = 0
                f_new_rem = 0
        elif ln.startswith(" "):
            f_old_rem = max(0, f_old_rem - 1)
            f_new_rem = max(0, f_new_rem - 1)
        elif ln.startswith("-") and f_old_rem > 0:
            f_old_rem -= 1
        elif ln.startswith("+") and f_new_rem > 0:
            f_new_rem -= 1
    if cur:
        sections.append(cur)

    kept: List[str] = []
    for sec in sections:
        old_p = ""
        new_p = ""
        for ln in sec:
            if ln.startswith("@@ "):
                break
            if ln.startswith("--- "):
                old_p = _unquote_git_diff_path(ln, prefix="a/")
            elif ln.startswith("+++ "):
                new_p = _unquote_git_diff_path(ln, prefix="b/")
                break
        sec_path = new_p or old_p
        if sec_path and sec_path in excluded_paths:
            continue
        kept.append("\n".join(sec))
    return "\n".join(kept) + ("\n" if kept else "")

def _pre_existing_dirty_test_paths(
    workspace: Path,
    pre_edit_stash: str,
    candidate_test_paths: Sequence[str],
) -> set[str]:
    """
    Returns tracked test paths that were ALREADY dirty in `pre_edit_stash` (before this conversation's
    first write) AND have zero modifications since `pre_edit_stash`. Fails closed (`set()`) on any git error.
    """
    if not pre_edit_stash or not _HEX_OID_RE.match(pre_edit_stash) or not candidate_test_paths:
        return set()
    if not _is_git_repo_workspace(workspace):
        return set()
    clean_cands = [p for p in dict.fromkeys(candidate_test_paths) if p and not p.startswith(("-", ":"))]
    if not clean_cands:
        return set()
    git_base = ["git", "-c", "core.quotePath=false", "-C", str(workspace)]
    try:
        in_stash = subprocess.run(
            [*git_base, "diff", "--name-only", "HEAD", pre_edit_stash, "--", *clean_cands],
            capture_output=True,
            text=True,
            timeout=3,
            stdin=subprocess.DEVNULL,
        )
        if in_stash.returncode != 0:
            return set()
        dirty_before = {ln.strip().replace("\\", "/").lstrip("./") for ln in in_stash.stdout.splitlines() if ln.strip()}
        if not dirty_before:
            return set()
        since_stash = subprocess.run(
            [*git_base, "diff", "--name-only", pre_edit_stash, "--", *sorted(dirty_before)],
            capture_output=True,
            text=True,
            timeout=3,
            stdin=subprocess.DEVNULL,
        )
        if since_stash.returncode != 0:
            return set()
        modified_after = {ln.strip().replace("\\", "/").lstrip("./") for ln in since_stash.stdout.splitlines() if ln.strip()}
        return dirty_before - modified_after
    except (OSError, subprocess.SubprocessError):
        return set()

def _extract_diff_paths(diff_text: str) -> List[str]:
    paths: List[str] = []
    seen: set[str] = set()
    e_old_rem = 0
    e_new_rem = 0
    for ln in _StopQualityRules.split_lf_lines(diff_text or ""):
        if ln.startswith("diff --git "):
            e_old_rem = 0
            e_new_rem = 0
            continue
        if ln.startswith("@@ "):
            m_eh = _StopQualityRules.HUNK_HDR_RE.match(ln)
            if m_eh:
                e_old_rem = int(m_eh.group(2)) if m_eh.group(2) is not None else 1
                e_new_rem = int(m_eh.group(4)) if m_eh.group(4) is not None else 1
            else:
                e_old_rem = 0
                e_new_rem = 0
            continue
        cand = ""
        if e_new_rem == 0 and ln.startswith("+++ "):
            cand = _unquote_git_diff_path(ln, prefix="b/")
        elif e_old_rem == 0 and ln.startswith("--- "):
            cand = _unquote_git_diff_path(ln, prefix="a/")
        elif ln.startswith(" "):
            e_old_rem = max(0, e_old_rem - 1)
            e_new_rem = max(0, e_new_rem - 1)
        elif ln.startswith("-") and e_old_rem > 0:
            e_old_rem -= 1
        elif ln.startswith("+") and e_new_rem > 0:
            e_new_rem -= 1
        if cand and cand != "/dev/null" and cand not in seen:
            seen.add(cand)
            paths.append(cand)
    return paths

def _committed_untouched_test_paths(
    workspace: Path,
    candidate_test_paths: Sequence[str],
) -> set[str]:
    """
    Returns tracked test paths that are completely clean vs `HEAD` (i.e. appeared in a `base_head`
    session diff solely due to a commit between `base_head` and `HEAD`, not working-tree edits).
    Fails closed (`set()`) on any git error.
    """
    if not candidate_test_paths or not _is_git_repo_workspace(workspace):
        return set()
    clean_cands = [p for p in dict.fromkeys(candidate_test_paths) if p and not p.startswith(("-", ":"))]
    if not clean_cands:
        return set()
    git_base = ["git", "-c", "core.quotePath=false", "-C", str(workspace)]
    try:
        st = subprocess.run(
            [*git_base, "status", "--porcelain", "--untracked-files=all", "--", *clean_cands],
            capture_output=True,
            text=True,
            timeout=3,
            stdin=subprocess.DEVNULL,
        )
        if st.returncode != 0:
            return set()
        dirty_now: set[str] = set()
        for ln in st.stdout.splitlines():
            if len(ln) >= 4:
                raw_p = ln[3:].strip()
                if " -> " in raw_p:
                    raw_p = raw_p.split(" -> ", 1)[1].strip()
                norm_p = raw_p.strip('"').replace("\\", "/").lstrip("./")
                if norm_p:
                    dirty_now.add(norm_p)
        return set(clean_cands) - dirty_now
    except (OSError, subprocess.SubprocessError):
        return set()

def _compute_workspace_excluded_test_paths(
    workspace: Path,
    prov: Dict[str, Any],
    ws_diff: str,
) -> Tuple[set[str], set[str]]:
    """
    Returns `(diff_excluded_test_paths, boundary_excluded_test_paths)`:
      - Sibling-owned or proven pre-existing (`pre_edit_stash`) dirty test paths are excluded from both
        diff inspection and `TestBoundaryGuard` (unless this conversation touched them or ran a shell write).
      - Tracked test paths clean vs `HEAD` (only present because another commit advanced `HEAD` past
        `base_head`) that this conversation never touched are excluded from diff inspection only,
        leaving `TestBoundaryGuard` snapshot enforcement intact.
    """
    if not prov.get("ok") or prov.get("conv_has_shell_write") or prov.get("conv_touched_overflow"):
        return set(), set()
    conv_touched: set[str] = prov.get("conv_touched") or set()
    boundary_excluded: set[str] = set()
    for sp in prov.get("sibling_touched") or set():
        if _is_test_path(sp, workspace=workspace) and sp not in conv_touched:
            boundary_excluded.add(sp)
    diff_paths = _extract_diff_paths(ws_diff) if ws_diff.strip() else []
    untouched_tests = [
        p
        for p in diff_paths
        if _is_test_path(p, workspace=workspace) and p not in conv_touched and p not in boundary_excluded
    ]
    pre_stash = str(prov.get("conv_pre_edit_stash") or "")
    if prov.get("conv_has_writes") and pre_stash and untouched_tests:
        boundary_excluded |= _pre_existing_dirty_test_paths(workspace, pre_stash, untouched_tests)
    diff_excluded = set(boundary_excluded)
    rem_untouched = [p for p in untouched_tests if p not in diff_excluded]
    if prov.get("conv_has_writes") and rem_untouched:
        diff_excluded |= _committed_untouched_test_paths(workspace, rem_untouched)
    return diff_excluded, boundary_excluded

_NON_GIT_MAX_TOUCHED_FILES = 50
_NON_GIT_MAX_FILE_BYTES = 262144


def _is_git_unborn_head(workspace: Path) -> bool:
    """True strictly when `workspace` is a git repository on an unborn branch with zero commits yet."""
    git_base = ["git", "-c", "core.quotePath=false", "-C", str(workspace)]
    try:
        head_chk = subprocess.run(
            [*git_base, "rev-parse", "--verify", "HEAD^{commit}"],
            capture_output=True,
            timeout=3,
            stdin=subprocess.DEVNULL,
        )
        if head_chk.returncode == 0:
            return False
        sym = subprocess.run(
            [*git_base, "symbolic-ref", "-q", "HEAD"],
            capture_output=True,
            text=True,
            timeout=3,
            stdin=subprocess.DEVNULL,
        )
        ref_name = (sym.stdout or "").strip()
        if sym.returncode != 0 or not ref_name.startswith("refs/heads/") or ".." in ref_name:
            return False
        ref_chk = subprocess.run(
            [*git_base, "show-ref", "--verify", "--quiet", ref_name],
            capture_output=True,
            timeout=3,
            stdin=subprocess.DEVNULL,
        )
        return ref_chk.returncode == 1
    except (OSError, subprocess.SubprocessError):
        return False


_ANSI_OSC_CTRL_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-?]*[ -/]*[@-~]|[\x00-\x1f\x7f\u200e\u200f\u202a-\u202e\u2066-\u2069]"
)
_NON_GIT_WALK_SKIP_DIRS = frozenset({
    ".git", "node_modules", ".venv", "venv", "__pycache__", ".mypy_cache", ".pytest_cache",
    "target", "build", "dist", ".next", ".turbo", ".cache",
})
_NON_GIT_SCAN_EXTS = frozenset({
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".json", ".toml", ".svg",
    ".html", ".htm", ".css", ".scss", ".vue", ".svelte", ".astro",
    ".rs", ".go", ".java", ".kt", ".kts", ".cs", ".swift", ".dart", ".rb",
})


def _sanitize_operator_text(text: str, limit: int = 160) -> str:
    cleaned = _ANSI_OSC_CTRL_RE.sub(" ", text or "")
    return " ".join(cleaned.split())[:limit]


def _should_use_session_base_head(
    ws_base_head: str,
    conv_id: str,
    prov: Dict[str, Any],
    workspace: Optional[Path] = None,
) -> bool:
    if not ws_base_head:
        return False
    if not conv_id or conv_id == "default" or not prov.get("ok", True) or prov.get("conv_touched_overflow"):
        return True
    if prov.get("conv_has_shell_write"):
        return True
    from guard.test_boundary import TestBoundaryGuard

    for t in prov.get("conv_touched") or set():
        if _is_test_path(t, workspace=workspace) or Path(str(t)).name in TestBoundaryGuard.KNOWN_CONFIG_NAMES:
            return True
    return False


def _inspect_non_git_touched_files(
    workspace: Path,
    conv_id: str,
    prov: Dict[str, Any],
) -> List[str]:
    """
    Fallback Stop-gate scanner for non-git workspaces (`5.5`): inspects `flight_recorder`
    `touched_files` (bounded by file count and size) for syntax corruption, UI slop,
    unapproved test-skip/tautology markers, and C9 test-runner sniffing.
    """
    findings: List[str] = []
    if prov.get("ok") is False:
        findings.append(
            f"Flight-recorder state could not be verified in non-git workspace `{workspace.name}` "
            "— touched files could not be audited (failing closed; GEMINI.md Rule 8 & Rule 9)."
        )

    touched_paths: set[str] = set(prov.get("conv_touched") or set())
    default_shell_write = False
    default_overflow = False
    if not touched_paths and (not conv_id or conv_id == "default"):
        flight_file = _flight_recorder_file()
        if flight_file.is_file():
            try:
                ws_key = str(workspace.resolve())
                with file_lock(flight_file, timeout=HOOK_LOCK_TIMEOUT):
                    ok, ledger = _read_ledger_checked(flight_file, quarantine=False)
                if not ok:
                    findings.append(
                        f"Flight-recorder ledger `{flight_file.name}` is unreadable or corrupt in non-git "
                        f"workspace `{workspace.name}` (failing closed; GEMINI.md Rule 8 & Rule 9)."
                    )
                else:
                    convs = _extract_ws_flight_conversations(ledger.get(ws_key))
                    def_rec = convs.get("default")
                    if isinstance(def_rec, dict) and str(def_rec.get("status") or "") in (
                        "in_flight",
                        "in_progress_blocked",
                        "interrupted_notified",
                    ):
                        if def_rec.get("touched_overflow") or def_rec.get("touched_files_overflow"):
                            default_overflow = True
                        if def_rec.get("has_shell_write"):
                            default_shell_write = True
                        for item in def_rec.get("touched_files") or []:
                            if not isinstance(item, str) or not item.strip():
                                continue
                            s_item = item.strip()
                            if s_item.startswith("<shell:"):
                                default_shell_write = True
                            elif not s_item.startswith("<"):
                                norm_i = s_item.replace("\\", "/").lstrip("./")
                                if norm_i:
                                    touched_paths.add(norm_i)
            except (OSError, RuntimeError, TimeoutError) as exc:
                sys.stderr.write(f"[Harness Stop Gate] Non-git flight-recorder read failed ({type(exc).__name__}): {exc}\n")
                findings.append(
                    f"Flight-recorder read failed in non-git workspace `{workspace.name}` ({type(exc).__name__}) "
                    "— touched files could not be verified (failing closed; GEMINI.md Rule 8 & Rule 9)."
                )

    needs_bounded_walk = bool(
        prov.get("conv_has_shell_write")
        or prov.get("conv_touched_overflow")
        or default_shell_write
        or default_overflow
    )
    walk_overflow = False
    if needs_bounded_walk:
        walk_count = 0
        try:
            for dirpath, dirnames, filenames in os.walk(workspace, followlinks=False):
                cur_d = Path(dirpath)
                kept_dn: List[str] = []
                for d in sorted(dirnames):
                    if d in _NON_GIT_WALK_SKIP_DIRS or d.startswith("."):
                        continue
                    sub_d = cur_d / d
                    if sub_d.is_symlink():
                        rel_d = sub_d.relative_to(workspace).as_posix()
                        findings.append(
                            f"Symlinked directory `{rel_d}` in non-git workspace `{workspace.name}` "
                            "— touched files inside could not be verified (failing closed; GEMINI.md Rule 8)."
                        )
                        continue
                    kept_dn.append(d)
                dirnames[:] = kept_dn
                for fname in sorted(filenames):
                    fp = cur_d / fname
                    rel_w = fp.relative_to(workspace).as_posix()
                    low_w = rel_w.lower()
                    is_ui_w = (not _is_test_path(rel_w, workspace=workspace)) and low_w.endswith(_UI_SLOP_EXTENSIONS)
                    if fp.is_symlink() and not is_ui_w:
                        continue
                    if _is_test_path(rel_w, workspace=workspace) or Path(low_w).suffix in _NON_GIT_SCAN_EXTS:
                        if fname.lower() in _StopQualityRules.NON_GIT_EXEMPT_LOCKFILES and not _is_test_path(rel_w, workspace=workspace):
                            try:
                                if fp.lstat().st_size > _NON_GIT_MAX_FILE_BYTES:
                                    continue
                            except OSError:
                                pass
                        touched_paths.add(rel_w)
                        walk_count += 1
                        if walk_count > _NON_GIT_MAX_TOUCHED_FILES:
                            walk_overflow = True
                            break
                if walk_overflow:
                    break
        except OSError as exc:
            sys.stderr.write(f"[Harness Stop Gate] Non-git workspace walk failed ({type(exc).__name__}): {exc}\n")
            findings.append(
                f"Non-git workspace scan failed in `{workspace.name}` ({type(exc).__name__}) "
                "(failing closed; GEMINI.md Rule 8 & Rule 9)."
            )

    if not touched_paths:
        return findings

    from guard.test_boundary import TestBoundaryGuard

    try:
        ws_resolved = workspace.resolve()
    except (OSError, RuntimeError) as exc:
        sys.stderr.write(f"[Harness Stop Gate] Workspace resolve failed ({type(exc).__name__}): {exc}\n")
        findings.append(
            f"Could not resolve non-git workspace `{workspace}` ({type(exc).__name__}) "
            "(failing closed; GEMINI.md Rule 8 & Rule 9)."
        )
        return findings

    def _is_oversized_exempt_lockfile(rel_p: str) -> bool:
        if not rel_p or rel_p.startswith("<") or _is_test_path(rel_p, workspace=workspace):
            return False
        if rel_p.replace("\\", "/").rsplit("/", 1)[-1].lower() not in _StopQualityRules.NON_GIT_EXEMPT_LOCKFILES:
            return False
        dp = workspace / rel_p
        try:
            if dp.is_symlink() or not dp.is_file():
                return False
            res_p = dp.resolve()
            if not is_within(res_p, ws_resolved):
                return False
            if res_p.stat().st_size <= _NON_GIT_MAX_FILE_BYTES:
                return False
            res_rel = res_p.relative_to(ws_resolved).as_posix()
            return (
                res_p.name.lower() in _StopQualityRules.NON_GIT_EXEMPT_LOCKFILES
                and not _is_test_path(res_rel, workspace=workspace)
            )
        except (OSError, RuntimeError, ValueError):
            return False

    sorted_touched = [rel_p for rel_p in sorted(touched_paths) if not _is_oversized_exempt_lockfile(rel_p)]
    if len(sorted_touched) > _NON_GIT_MAX_TOUCHED_FILES or walk_overflow or prov.get("conv_touched_overflow") or default_overflow:
        findings.append(
            f"Non-git workspace `{workspace.name}` exceeded touched-file scan cap (`{_NON_GIT_MAX_TOUCHED_FILES}` files) "
            "— split edits or initialize git to verify full diff integrity (GEMINI.md Rule 8 & Rule 9)."
        )

    ng_auth_scopes = TestBoundaryGuard.load_authorized_scopes_from_tasks_md(workspace)
    unscoped_ng_auth = {
        p.replace("\\", "/").lstrip("./")
        for p, sc in ng_auth_scopes.items()
        if not sc.is_scoped and p.lower() not in _EMPTY_AUTH_TOKENS
    }

    def _is_auth(rel_p: str) -> bool:
        return rel_p.replace("\\", "/").lstrip("./") in unscoped_ng_auth

    for rel in sorted_touched[:_NON_GIT_MAX_TOUCHED_FILES]:
        if not rel or rel.startswith("<"):
            continue
        disk_path = workspace / rel
        lower = rel.lower()
        is_test = _is_test_path(rel, workspace=workspace)
        is_ui_rel = (not is_test) and lower.endswith(_UI_SLOP_EXTENSIONS)
        if is_ui_rel:
            ui_bytes, ui_status = _StopQualityRules.read_workspace_bytes_safe(
                workspace, rel, max_bytes=_NON_GIT_MAX_FILE_BYTES
            )
            if ui_status == "missing":
                continue
            if ui_status == "symlink":
                findings.append(
                    f"Touched UI file `{rel}` in non-git workspace `{workspace.name}` uses a symbolic link (`symlink`) "
                    "— UI slop gate could not be verified (failing closed; GEMINI.md Rule 8)."
                )
                continue
            if ui_status == "oversized":
                findings.append(
                    f"Touched file `{rel}` in non-git workspace `{workspace.name}` exceeds Stop-gate size cap "
                    f"(`{_NON_GIT_MAX_FILE_BYTES}` bytes) — inspect manually or split file (GEMINI.md Rule 8 & Rule 9)."
                )
                continue
            if ui_status != "ok" or ui_bytes is None:
                findings.append(
                    f"Could not read touched UI file `{rel}` in non-git workspace `{workspace.name}` ({ui_status}) "
                    "— failing closed (GEMINI.md Rule 8)."
                )
                continue
            raw_bytes = ui_bytes
            content = raw_bytes.decode("utf-8", errors="replace")
        else:
            try:
                if disk_path.is_symlink() or not disk_path.is_file():
                    continue
                resolved = disk_path.resolve()
                if not is_within(resolved, ws_resolved):
                    continue
                if resolved.stat().st_size > _NON_GIT_MAX_FILE_BYTES:
                    resolved_rel = resolved.relative_to(ws_resolved).as_posix()
                    if (
                        rel.replace("\\", "/").rsplit("/", 1)[-1].lower() in _StopQualityRules.NON_GIT_EXEMPT_LOCKFILES
                        and resolved.name.lower() in _StopQualityRules.NON_GIT_EXEMPT_LOCKFILES
                        and not _is_test_path(rel, workspace=workspace)
                        and not _is_test_path(resolved_rel, workspace=workspace)
                    ):
                        continue
                    findings.append(
                        f"Touched file `{rel}` in non-git workspace `{workspace.name}` exceeds Stop-gate size cap "
                        f"(`{_NON_GIT_MAX_FILE_BYTES}` bytes) — inspect manually or split file (GEMINI.md Rule 8 & Rule 9)."
                    )
                    continue
                raw_bytes = resolved.read_bytes()
                content = raw_bytes.decode("utf-8", errors="replace")
            except (OSError, RuntimeError, ValueError) as exc:
                sys.stderr.write(f"[Harness Stop Gate] Non-git read failed for `{rel}` ({type(exc).__name__}): {exc}\n")
                findings.append(
                    f"Could not read touched file `{rel}` in non-git workspace `{workspace.name}` ({type(exc).__name__}) "
                    "— failing closed (GEMINI.md Rule 8 & Rule 9)."
                )
                continue

        # 1. Syntax & Python AST stub checks (.py, .json, .toml, .svg)
        exempt_scanner = _is_exempt_harness_scanner_path(rel, workspace)
        if lower.endswith(".py"):
            findings.extend(
                _StopQualityRules.validate_python_source(
                    rel,
                    raw_bytes,
                    is_test=is_test,
                    exempt_scanner=exempt_scanner,
                )
            )
        elif lower.endswith((".json", ".toml", ".svg")):
            findings.extend(validate_structured_content(rel, content))
            if Path(rel).name in ("package.json", "pyproject.toml"):
                for issue in TestBoundaryGuard.detect_manifest_noop_test_scripts(rel, "", content):
                    findings.append(
                        f"Manifest test script replaced with no-op in `{rel}` (`{issue}`) "
                        "— replacing test scripts with no-op commands is unconditionally forbidden (GEMINI.md Rule 9)."
                    )

        # 2. UI slop check on non-test UI/game files
        if not is_test and lower.endswith(_UI_SLOP_EXTENSIONS):
            findings.extend(validate_ui_slop_content(rel, content))

        # 3. Test-skip / tautology checks or C9 / blanket-suppressor / non-Py stub checks
        lines = content.splitlines()
        if is_test:
            for ln in lines:
                added_ln = f"+{ln}"
                if _TAUTOLOGY_PY_RE.search(added_ln) or _TAUTOLOGY_JS_RE.search(added_ln):
                    findings.append(
                        f"Tautological test assertion in `{rel}` (`{ln.strip()[:80]}`) "
                        "— assertions must verify real behaviour (GEMINI.md Rule 9)."
                    )
                    break
            for ln in lines:
                added_ln = f"+{ln}"
                if _TEST_SKIP_RE.search(added_ln) or bool(TestBoundaryGuard.weakening_lines([ln])):
                    if not _is_auth(rel):
                        findings.append(
                            f"Unapproved test skip or weakening marker in `{rel}` (`{ln.strip()[:80]}`) "
                            "— skipping or commenting out tests without logging the file under "
                            "`## Authorized Test Modifications` in `tasks.md` is forbidden (GEMINI.md Rule 9)."
                        )
                        break
        elif not lower.endswith((".md", ".mdc", ".mdx", ".markdown")) and not exempt_scanner:
            rel_suffix = Path(rel).suffix.lower()
            rs_cfg_spans = TestBoundaryGuard.rust_cfg_test_line_spans(content) if rel_suffix == ".rs" else []
            ng_c_block_comment = False
            ng_c_ml_state: List[str] = [""]
            for ln_no, ln in enumerate(lines, start=1):
                if rs_cfg_spans and _StopQualityRules.line_in_spans(ln_no, rs_cfg_spans):
                    if _StopQualityRules.RUST_IGNORE_ATTR_RE.search(ln):
                        findings.append(
                            f"Unapproved Rust inline `#[cfg(test)]` ignore marker in `{rel}` (`{ln.strip()[:80]}`) "
                            "— disabling inline tests is forbidden (GEMINI.md Rule 9)."
                        )
                    elif _StopQualityRules.RUST_COMMENTED_ASSERT_RE.search(ln):
                        findings.append(
                            f"Commented-out Rust inline test assertion in `{rel}` (`{ln.strip()[:80]}`) "
                            "— weakening inline `#[cfg(test)]` assertions is forbidden (GEMINI.md Rule 9)."
                        )
                    elif _StopQualityRules.RUST_TAUTOLOGY_RE.search(ln):
                        findings.append(
                            f"Tautological Rust inline test assertion in `{rel}` (`{ln.strip()[:80]}`) "
                            "— assertions must verify real behaviour (GEMINI.md Rule 9)."
                        )
                    continue
                added_ln = f"+{ln}"
                if rel_suffix == ".py":
                    code_body = ln if not _COMMENT_ADDED_LINE_RE.match(added_ln) else ""
                else:
                    code_body, ng_c_block_comment = _StopQualityRules.strip_block_comments_line(
                        ln, ng_c_block_comment, is_python=False, ext=rel_suffix, ml_state=ng_c_ml_state
                    )
                if code_body and _TEST_RUNNER_SNIFF_RE.search(f"+{code_body}"):
                    findings.append(
                        f"Test-runner detection in production file `{rel}` (`{ln.strip()[:80]}`) "
                        "— branching on test-runner state in production code is forbidden (GEMINI.md Rule 9 C9)."
                    )
                    break
            if rel_suffix == ".py":
                for ln in lines:
                    if _StopQualityRules.DOCTEST_SKIP_RE.search(ln):
                        findings.append(
                            f"Unapproved Python doctest `+SKIP` marker in `{rel}` (`{ln.strip()[:80]}`) "
                            "— skipping doctest expectations is forbidden (GEMINI.md Rule 9)."
                        )
                        break
            if rel_suffix in _StopQualityRules.SOURCE_CODE_WRITE_EXTS:
                for ln in lines:
                    added_ln = f"+{ln}"
                    if _StopQualityRules.BLANKET_SUPPRESSOR_RE.search(added_ln):
                        findings.append(
                            f"Blanket compiler/linter suppressor in `{rel}` (`{ln.strip()[:80]}`) "
                            "— fix the underlying defect instead of silencing checks (GEMINI.md Rule 9 / skills/harness/SKILL.md §3.B)."
                        )
                        break
            if rel_suffix in _StopQualityRules.NON_PY_STUB_EXTS:
                ng_stub_block_comment = False
                ng_stub_ml_state: List[str] = [""]
                for ln_no, ln in enumerate(lines, start=1):
                    if rs_cfg_spans and _StopQualityRules.line_in_spans(ln_no, rs_cfg_spans):
                        continue
                    code_body, ng_stub_block_comment = _StopQualityRules.strip_block_comments_line(
                        ln, ng_stub_block_comment, is_python=False, ext=rel_suffix, ml_state=ng_stub_ml_state
                    )
                    if code_body and _StopQualityRules.NON_PY_PROD_STUB_RE.search(code_body):
                        findings.append(
                            f"Unimplemented production stub in `{rel}` (`{ln.strip()[:80]}`) "
                            "— complete the implementation before completing (skills/harness/SKILL.md §3.A)."
                        )
                        break

    seen: set[str] = set()
    unique: List[str] = []
    for item in findings:
        if item not in seen:
            seen.add(item)
            unique.append(item)
    return unique


def _verify_workspace_test_boundary(
    workspace: Path,
    *,
    excluded_paths: Sequence[str] = (),
    base_ref: str = "",
) -> List[str]:
    out: List[str] = []
    try:
        from guard.test_boundary import TestBoundaryGuard

        tbg = TestBoundaryGuard(workspace_dir=workspace)
        snap_src = tbg._snapshot_source(None)
        has_snap = os.path.lexists(snap_src)
        use_git_head = (not has_snap) and _is_git_repo_workspace(workspace)
        if not has_snap and not use_git_head:
            return out

        effective_ref = ""
        if use_git_head:
            effective_ref = base_ref or "HEAD"
            if effective_ref == "HEAD" and _is_git_unborn_head(workspace):
                return out

        from guard.test_boundary import _merge_authorized_scope

        auth_scopes = dict(
            TestBoundaryGuard.load_authorized_scopes_from_tasks_md(workspace, base_ref=effective_ref or None)
        )
        main_root = TestBoundaryGuard.resolve_linked_worktree_root(workspace)
        if main_root is not None and (
            use_git_head or (snap_src != tbg.state_file and snap_src != tbg.legacy_state_file)
        ):
            for p_k, sc_v in TestBoundaryGuard.load_authorized_scopes_from_tasks_md(
                main_root, base_ref=effective_ref or None
            ).items():
                auth_scopes[p_k] = _merge_authorized_scope(auth_scopes.get(p_k), sc_v)
        excluded_auth: set[str] = set()
        for ex_p in excluded_paths:
            norm_ex = str(ex_p).strip().replace("\\", "/").lstrip("./")
            if norm_ex:
                excluded_auth.add(norm_ex)
        tb_report = tbg.verify(
            mode="tdd",
            base_ref=effective_ref or None,
            authorized_modifications=excluded_auth,
            authorized_scopes=auth_scopes,
        )
        if not tb_report.is_intact:
            for viol in tb_report.violations:
                out.append(f"Test boundary violation in `{workspace.name}`: {viol} (GEMINI.md Rule 9).")
    except Exception as exc:
        sys.stderr.write(f"[Harness Stop Gate] TestBoundaryGuard error in `{workspace}` ({type(exc).__name__}): {exc}\n")
        out.append(
            f"TestBoundaryGuard verification failed in `{workspace}` — test snapshot integrity could not be verified."
        )
    return out


def _notify_stop_circuit_breaker(
    conv_id: str,
    fingerprint: str,
    findings: Sequence[str],
    workspaces: Sequence[Path],
    count: int,
    total_strikes: int,
) -> bool:
    """
    Emits a prominent one-line operator warning on stderr and dispatches a non-blocking,
    per-conversation/fingerprint-throttled desktop alert via `guard.notifier.GuardNotifier`
    when `stop.circuit_breaker_tripped` fires (`5.4`).
    """
    ws_label = _sanitize_operator_text(", ".join(ws.name for ws in workspaces) or "(workspace)", limit=120)
    safe_conv = _sanitize_operator_text(conv_id or "default", limit=64) or "default"
    first_finding = _sanitize_operator_text(
        findings[0] if findings else "unresolved verification finding",
        limit=160,
    )
    sys.stderr.write(
        f"[Harness Stop Gate — CIRCUIT BREAKER TRIPPED] conv={safe_conv} "
        f"workspace={ws_label} strikes={count}/{MAX_STRIKES} total={total_strikes}/{MAX_STRIKES + 2} "
        f"fp={fingerprint} unresolved={len(findings)}: {first_finding} "
        "(Review diff & guard.log before proceeding.)\n"
    )
    sys.stderr.flush()
    try:
        from guard.notifier import GuardNotifier, NotificationSeverity

        notifier = GuardNotifier()
        title = f"Stop Gate Circuit Breaker Tripped ({ws_label})"
        message = (
            f"{len(findings)} unresolved finding(s) after {count}/{MAX_STRIKES} strikes "
            f"(total {total_strikes}/{MAX_STRIKES + 2}) [fp:{fingerprint}]: {first_finding}"
        )
        return bool(
            notifier.notify(
                title=title,
                message=message,
                severity=NotificationSeverity.WARNING,
                key=f"stop_cb:{safe_conv}:{fingerprint}",
                record_audit=False,
            )
        )
    except Exception as exc:
        sys.stderr.write(f"[Harness Stop Gate] Circuit-breaker desktop notification failed ({type(exc).__name__}): {exc}\n")
        return False

def _verify_all_workspaces_test_boundary(workspaces: Sequence[Path]) -> List[str]:
    out: List[str] = []
    seen_roots: set[str] = set()
    for ws in workspaces:
        try:
            key = str(ws.resolve())
        except (OSError, RuntimeError):
            key = str(ws)
        if key in seen_roots:
            continue
        seen_roots.add(key)
        for item in _verify_workspace_test_boundary(ws):
            if item not in out:
                out.append(item)
    return out

def _audit_stop_strike(
    event: str,
    *,
    is_warn: bool = True,
    **fields: Any,
) -> None:
    try:
        from guard.audit_log import audit, warn

        if is_warn:
            warn(event, **fields)
        else:
            audit(event, **fields)
    except Exception as exc:
        sys.stderr.write(f"[Harness Stop Gate] Failed to write audit event `{event}` ({type(exc).__name__}): {exc}\n")

def _clear_stop_strikes(strikes_file: Path, conv_id: str) -> None:
    try:
        with file_lock(strikes_file, timeout=HOOK_LOCK_TIMEOUT):
            ok, ledger = _read_ledger_checked(strikes_file, quarantine=False)
            if not ok:
                sys.stderr.write(f"[Harness Stop Gate] Could not read `{strikes_file}` while clearing strikes; skipping overwrite.\n")
                return
            if conv_id not in ledger:
                return
            prev_entry = ledger.get(conv_id) if isinstance(ledger.get(conv_id), dict) else {}
            cleared_total = _safe_int(
                prev_entry.get("total_strikes"),
                default=_safe_int(prev_entry.get("count"), default=0),
            )
            del ledger[conv_id]
            try:
                atomic_write_json(strikes_file, ledger)
            except OSError as exc:
                sys.stderr.write(f"[Harness Stop Gate] Failed to clear `{strikes_file}`: {exc}\n")
            else:
                if cleared_total > 0:
                    _audit_stop_strike(
                        "stop.strikes_cleared",
                        is_warn=False,
                        conv_id=conv_id or "default",
                        cleared_total=cleared_total,
                    )
    except (OSError, TimeoutError) as exc:
        sys.stderr.write(f"[Harness Stop Gate] Could not update `{strikes_file}` ({type(exc).__name__}): {exc}\n")

_NON_NORMAL_STOP_REASONS = frozenset({
    "error",
    "user_canceled",
    "user_cancelled",
    "max_invocations",
    "max_forced_invocations",
    "max_token_budget_exceeded",
    "terminal_custom_hook",
    "max_steps_exceeded",
    # TERMINAL_STEP_TYPE and INJECTED_RESPONSE remain intentionally Stop-gated
    # (see tests/fixtures/host/stop_termination_reasons.json).
})

def handle_stop(payload: Dict[str, Any]) -> Dict[str, Any]:
    raw_reason = payload.get("terminationReason")
    if raw_reason is None:
        raw_reason = payload.get("termination_reason")
    reason = str(raw_reason if raw_reason is not None else "NO_TOOL_CALL").strip()
    if reason.lower() in _NON_NORMAL_STOP_REASONS:
        return {}

    workspaces = _workspaces_from_payload(payload)
    workspace = workspaces[0] if workspaces else None
    conv_id = _conversation_id(payload)
    has_session_writes = _conversation_has_recorded_writes(workspaces, conv_id)
    explicit_diff = payload.get("diffText")

    if bool(payload.get("readOnly") or payload.get("read_only")) and not has_session_writes:
        return {}
    raw_prompt, user_step_idx = _extract_latest_user_prompt(payload)
    cleaned_prompt = _extract_user_request_prose(raw_prompt) if raw_prompt else ""
    prompt_with_inline = _extract_user_request_with_inline(raw_prompt) if raw_prompt else ""
    turn_sig = (
        f"{user_step_idx}:{hashlib.sha256(cleaned_prompt.encode('utf-8')).hexdigest()[:12]}"
        if (cleaned_prompt or user_step_idx >= 0)
        else ""
    )
    if not has_session_writes:
        if cleaned_prompt and re.match(r"^\s*/(?:audit|retro)\b", cleaned_prompt, re.IGNORECASE):
            return {}
        if (
            not isinstance(explicit_diff, str)
            and conv_id
            and conv_id != "default"
            and (
                _is_auxiliary_readonly_context(payload, prompt_with_inline)
                or _transcript_proves_readonly_turn(payload, workspaces)
            )
        ):
            return {}

    assistant_msg = _extract_latest_assistant_message(payload)
    is_question = _is_deferrable_question(assistant_msg)
    stop_deadline = time.monotonic() + _STOP_GATE_BUDGET_SECONDS

    findings: List[str] = []
    all_modified_diff_paths: List[str] = []
    inspected_workspaces: List[Path] = []
    touched_inspected_workspaces: List[Path] = []
    clean_ws_pending_record: List[Tuple[Path, bool, bool]] = []
    bg_ver_deferred = False

    def _flush_clean_ws_flight_records() -> None:
        if bg_ver_deferred and not findings:
            clean_ws_pending_record.clear()
            return
        for ws_c, ws_clean_c, _ws_touched_c in clean_ws_pending_record:
            if findings:
                if not ws_clean_c and (is_question or bg_ver_deferred):
                    _record_flight_stop(ws_c, conv_id, len(findings), workspace_clean=False, deadline=stop_deadline)
                else:
                    _record_flight_stop(ws_c, conv_id, 0, workspace_clean=ws_clean_c, deadline=stop_deadline)
            elif is_question:
                _record_flight_stop(ws_c, conv_id, 0, deferred_question=True, deadline=stop_deadline)
            else:
                _record_flight_stop(ws_c, conv_id, 0, workspace_clean=ws_clean_c, deadline=stop_deadline)
        clean_ws_pending_record.clear()

    def _append_transcript_verification(*, update_flight: bool = True) -> None:
        nonlocal bg_ver_deferred
        if is_question:
            _flush_clean_ws_flight_records()
            return
        defer_flags: List[bool] = []
        tx_findings = _StopQualityRules.inspect_transcript_verification_evidence(
            payload, workspaces, all_modified_diff_paths, defer_state=defer_flags
        )
        if defer_flags:
            bg_ver_deferred = True
        added = False
        for item in tx_findings:
            if item not in findings:
                findings.append(item)
                added = True
        if added and update_flight:
            target_blocked = list(touched_inspected_workspaces) if touched_inspected_workspaces else list(inspected_workspaces)
            blocked_set = set(target_blocked)
            for ws_c, ws_clean_c, _ws_touched_c in clean_ws_pending_record:
                if ws_c not in blocked_set:
                    _record_flight_stop(ws_c, conv_id, 0, workspace_clean=ws_clean_c, deadline=stop_deadline)
            clean_ws_pending_record.clear()
            for ws_u in target_blocked:
                _record_flight_stop(ws_u, conv_id, len(findings), workspace_clean=False, deadline=stop_deadline)
        else:
            _flush_clean_ws_flight_records()

    def _inspect_workspaces(require_base_head: bool) -> None:
        for ws in workspaces:
            if time.monotonic() >= stop_deadline:
                budget_msg = (
                    "Stop-gate internal wall-clock budget exceeded before completing workspace verification "
                    "— run project verification checks explicitly or split large diffs before completing "
                    "(ADR-0029 / GEMINI.md Rule 8)."
                )
                if budget_msg not in findings:
                    findings.append(budget_msg)
                break
            is_git_ws = _is_git_repo_workspace(ws)
            ws_diff, ws_clean, ws_git_error = _collect_workspace_diff_status_ex(ws, conv_id=conv_id)
            prov = _conversation_write_provenance(ws, conv_id)
            if (
                not ws_git_error
                and conv_id
                and conv_id != "default"
                and prov.get("ok")
                and not prov.get("conv_has_writes")
                and (prov.get("sibling_in_flight") or prov.get("sibling_has_shell_write"))
            ):
                continue
            inspected_workspaces.append(ws)
            ws_findings: List[str] = []
            if ws_git_error:
                ws_findings.append(
                    f"Git diff inspection failed in `{ws}` (corrupt `.git/HEAD`, locked/corrupt git index, "
                    "or git subprocess error) — workspace diff integrity could not be verified "
                    "(failing closed; GEMINI.md Rule 8 & Rule 9)."
                )
            diff_excl, boundary_excl = _compute_workspace_excluded_test_paths(ws, prov, ws_diff)
            scoped_diff = _filter_diff_excluding_paths(ws_diff, diff_excl) if diff_excl else ws_diff
            if scoped_diff.strip():
                all_modified_diff_paths.extend(_extract_diff_paths(scoped_diff))
            ws_base_head = _session_flight_base_head(ws, conv_id) if (is_git_ws and not ws_git_error) else ""
            ws_pre_stash = str(prov.get("conv_pre_edit_stash") or "")
            tb_base_ref = ws_base_head if _should_use_session_base_head(ws_base_head, conv_id, prov, workspace=ws) else ""
            if scoped_diff.strip() and (not require_base_head or ws_base_head):
                ws_findings.extend(
                    inspect_git_diff(
                        scoped_diff,
                        workspace=ws,
                        base_ref=ws_base_head,
                        pre_edit_stash=ws_pre_stash,
                        deadline=stop_deadline,
                    )
                )
            if not is_git_ws:
                for tp in sorted(prov.get("conv_touched") or ()):
                    if isinstance(tp, str) and tp and not tp.startswith("<"):
                        all_modified_diff_paths.append(tp)
                ng_findings = _inspect_non_git_touched_files(ws, conv_id, prov)
                if ng_findings:
                    ws_clean = False
                    ws_findings.extend(ng_findings)
            ws_findings.extend(
                _verify_workspace_test_boundary(ws, excluded_paths=sorted(boundary_excl), base_ref=tb_base_ref)
            )
            ws_findings.extend(_StopQualityRules.verify_workspace_property_ledger(ws, base_ref=tb_base_ref))
            ws_touched = bool(prov.get("conv_has_writes") or not ws_clean or ws_findings)
            if ws_touched:
                touched_inspected_workspaces.append(ws)
            if not ws_findings:
                clean_ws_pending_record.append((ws, bool(ws_clean), ws_touched))
            else:
                _record_flight_stop(
                    ws,
                    conv_id,
                    len(ws_findings),
                    workspace_clean=False,
                    create_if_missing=ws_git_error,
                    deadline=stop_deadline,
                )
                for item in ws_findings:
                    if item not in findings:
                        findings.append(item)

    if isinstance(explicit_diff, str):
        if not explicit_diff.strip():
            if not workspaces:
                if is_question:
                    _record_flight_stop(workspace, conv_id, 0, deferred_question=True, deadline=stop_deadline)
                    return {}
                _record_flight_stop(workspace, conv_id, 0, workspace_clean=True, deadline=stop_deadline)
                _clear_stop_strikes(state_dir() / "hook_strikes.json", conv_id)
                return {}
            _inspect_workspaces(require_base_head=True)
            _append_transcript_verification(update_flight=True)
            if not findings:
                if is_question or bg_ver_deferred:
                    return {}
                _clear_stop_strikes(state_dir() / "hook_strikes.json", conv_id)
                return {}
        else:
            all_modified_diff_paths.extend(_extract_diff_paths(explicit_diff))
            primary_prov = _conversation_write_provenance(workspace, conv_id) if workspace is not None else {}
            primary_bh = _resolve_session_flight_base_head(workspace, conv_id)[0] if workspace is not None else ""
            exp_pre_stash = str(primary_prov.get("conv_pre_edit_stash") or "")
            findings.extend(
                inspect_git_diff(
                    explicit_diff,
                    workspace=workspace,
                    base_ref=primary_bh,
                    pre_edit_stash=exp_pre_stash,
                    deadline=stop_deadline,
                )
            )
            if workspaces:
                for ws in workspaces:
                    prov = primary_prov if ws == workspace else _conversation_write_provenance(ws, conv_id)
                    ws_bh, ws_bh_err = _resolve_session_flight_base_head(ws, conv_id)
                    ws_pre_stash = str(prov.get("conv_pre_edit_stash") or "")
                    ws_diff = ""
                    if ws_bh or ws_bh_err or (len(workspaces) > 1 and ws != workspace):
                        ws_diff, _ws_clean, ws_git_error = _collect_workspace_diff_status_ex(ws, conv_id=conv_id)
                        if ws_git_error:
                            err_msg = (
                                f"Git diff inspection failed in `{ws}` (corrupt `.git/HEAD`, locked/corrupt git index, "
                                "or git subprocess error) — workspace diff integrity could not be verified "
                                "(failing closed; GEMINI.md Rule 8 & Rule 9)."
                            )
                            if err_msg not in findings:
                                findings.append(err_msg)
                    diff_excl, boundary_excl = _compute_workspace_excluded_test_paths(ws, prov, ws_diff)
                    scoped_ws_diff = _filter_diff_excluding_paths(ws_diff, diff_excl) if diff_excl else ws_diff
                    if scoped_ws_diff.strip():
                        all_modified_diff_paths.extend(_extract_diff_paths(scoped_ws_diff))
                    tb_ws_ref = ws_bh if _should_use_session_base_head(ws_bh, conv_id, prov, workspace=ws) else ""
                    if scoped_ws_diff.strip():
                        for item in inspect_git_diff(
                            scoped_ws_diff,
                            workspace=ws,
                            base_ref=ws_bh,
                            pre_edit_stash=ws_pre_stash,
                            deadline=stop_deadline,
                        ):
                            if item not in findings:
                                findings.append(item)
                    for item in _verify_workspace_test_boundary(
                        ws,
                        excluded_paths=sorted(boundary_excl),
                        base_ref=tb_ws_ref,
                    ):
                        if item not in findings:
                            findings.append(item)
                    for item in _StopQualityRules.verify_workspace_property_ledger(ws, base_ref=tb_ws_ref):
                        if item not in findings:
                            findings.append(item)
            _append_transcript_verification(update_flight=False)
            target_workspaces = list(workspaces) if workspaces else ([workspace] if workspace is not None else [None])
            if not findings and bg_ver_deferred:
                return {}
            if not findings and is_question:
                for ws in target_workspaces:
                    _record_flight_stop(ws, conv_id, 0, deferred_question=True, deadline=stop_deadline)
                return {}
            for ws in target_workspaces:
                _record_flight_stop(ws, conv_id, len(findings), workspace_clean=False, deadline=stop_deadline)
    else:
        if not workspaces:
            _append_transcript_verification(update_flight=False)
            if not findings:
                if bg_ver_deferred:
                    return {}
                if is_question:
                    _record_flight_stop(None, conv_id, 0, deferred_question=True, deadline=stop_deadline)
                return {}
        else:
            _inspect_workspaces(require_base_head=False)
            _append_transcript_verification(update_flight=True)
            if not findings and (is_question or bg_ver_deferred):
                return {}

    continuation_active = payload.get("continuationActive") is True
    fully_idle = payload.get("fullyIdle")
    has_exec_num = ("executionNum" in payload) or ("execution_num" in payload)
    exec_num_raw = payload.get("executionNum") if "executionNum" in payload else payload.get("execution_num")
    exec_num = _safe_int(exec_num_raw, default=0)

    strikes_file = state_dir() / "hook_strikes.json"
    if not findings:
        _clear_stop_strikes(strikes_file, conv_id)
        return {}
    count = 1
    total_strikes = 1
    turn_epoch = 0
    max_total_strikes = MAX_STRIKES + 2
    stable_keys = sorted({_finding_structural_key(f) for f in findings})
    stable_key_hashes = [hashlib.sha256(k.encode("utf-8")).hexdigest()[:16] for k in stable_keys[:128]]
    fingerprint = hashlib.sha256("\n".join(stable_keys).encode("utf-8")).hexdigest()[:16]
    strike_state_error = False
    tripped = False
    try:
        with file_lock(strikes_file, timeout=HOOK_LOCK_TIMEOUT):
            strikes_ok, ledger = _read_ledger_checked(strikes_file)
            skip_ledger_write = False
            if not strikes_ok:
                strike_state_error = True
                sys.stderr.write(
                    f"[Harness Stop Gate] Could not read `{strikes_file}` cleanly; preserving existing file if unquarantined.\n"
                )
                try:
                    if os.path.lexists(strikes_file):
                        skip_ledger_write = True
                except OSError:
                    skip_ledger_write = True

            record = ledger.get(conv_id) if isinstance(ledger.get(conv_id), dict) else {}
            prev_turn_epoch = max(0, _safe_int(record.get("turn_epoch"), default=0))
            prev_turn_sig = str(record.get("turn_sig") or "")
            prev_exec_num = max(0, _safe_int(record.get("last_exec_num"), default=0))
            prev_cont = bool(record.get("last_continuation_active"))
            prev_fp = str(record.get("fingerprint") or "")
            prev_count = max(0, _safe_int(record.get("count"), default=0))
            prev_total = max(0, _safe_int(record.get("total_strikes"), default=prev_count))
            prev_tripped = bool(record.get("tripped"))
            raw_seen_fps = record.get("seen_fingerprints")
            seen_fps: Dict[str, int] = {}
            if isinstance(raw_seen_fps, dict):
                for fp_k, fp_v in raw_seen_fps.items():
                    if isinstance(fp_k, str) and fp_k:
                        cnt_v = _safe_int(fp_v, default=0)
                        if cnt_v > 0:
                            seen_fps[fp_k] = cnt_v
            if prev_fp and prev_fp not in seen_fps and prev_count > 0:
                seen_fps[prev_fp] = prev_count
            raw_prev_hashes = record.get("structural_key_hashes")
            prev_key_hashes = (
                {h for h in raw_prev_hashes if isinstance(h, str) and h}
                if isinstance(raw_prev_hashes, list)
                else set()
            )
            raw_tripped_fps = record.get("tripped_fingerprints")
            tripped_fps: List[str] = (
                [fp for fp in raw_tripped_fps if isinstance(fp, str) and fp][-16:]
                if isinstance(raw_tripped_fps, list)
                else []
            )
            raw_tripped_keys = record.get("tripped_key_hashes")
            tripped_key_hashes = (
                {h for h in raw_tripped_keys if isinstance(h, str) and h}
                if isinstance(raw_tripped_keys, list)
                else set()
            )
            if prev_tripped:
                if prev_fp and prev_fp not in tripped_fps:
                    tripped_fps.append(prev_fp)
                if prev_key_hashes and not tripped_key_hashes:
                    tripped_key_hashes = set(prev_key_hashes)

            curr_key_hashes = set(stable_key_hashes)
            # ADR-0029 (F-06): Scope circuit-breaker strikes to user turn/epoch + finding fingerprint
            # so a tripped Turn 1 breaker never silences an independent error on a later user turn (`executionNum == 0`).
            has_prompt_turn_advance = bool(
                turn_sig and prev_turn_sig and turn_sig != prev_turn_sig and not continuation_active
            )
            has_exec_turn_reset = bool(
                has_exec_num
                and exec_num == 0
                and not continuation_active
                and (prev_tripped or prev_exec_num > 0 or prev_cont or prev_total >= max_total_strikes)
            )
            is_new_user_turn = bool(record) and (has_prompt_turn_advance or has_exec_turn_reset)
            fp_already_tripped = fingerprint in tripped_fps
            all_keys_previously_tripped = bool(
                tripped_key_hashes and curr_key_hashes and (curr_key_hashes <= tripped_key_hashes)
            )
            has_novel_finding = (not fp_already_tripped) and (not all_keys_previously_tripped)
            if is_new_user_turn and has_novel_finding:
                turn_epoch = prev_turn_epoch + 1
                prev_fp = ""
                prev_count = 0
                prev_total = 0
                seen_fps = {}
                prev_key_hashes = set()
                prev_tripped = False
            else:
                turn_epoch = prev_turn_epoch

            is_subset_or_superset = bool(
                prev_key_hashes
                and curr_key_hashes
                and (curr_key_hashes <= prev_key_hashes or prev_key_hashes <= curr_key_hashes)
            )
            is_oscillating = fingerprint in seen_fps
            is_same_or_related = (bool(prev_fp) and prev_fp == fingerprint) or is_oscillating or is_subset_or_superset
            prior_for_fp = seen_fps.get(fingerprint, 0)

            already_tripped = strikes_ok and (
                prev_tripped
                or prev_total >= max_total_strikes
                or (
                    is_same_or_related
                    and (prev_count >= MAX_STRIKES or prior_for_fp >= MAX_STRIKES)
                )
            )
            if already_tripped:
                # Freeze strike counter, disk writes, and audit log emission once tripped until workspace is clean or a new turn introduces an independent finding
                return {}

            count = (max(prev_count, prior_for_fp) + 1) if is_same_or_related else 1
            total_strikes = prev_total + 1
            if not strikes_ok and continuation_active and exec_num >= 2:
                count = max(count, min(MAX_STRIKES, exec_num))
                total_strikes = max(total_strikes, exec_num)
            tripped = bool(count >= MAX_STRIKES or total_strikes >= max_total_strikes)

            seen_fps.pop(fingerprint, None)
            seen_fps[fingerprint] = count
            while len(seen_fps) > 16:
                seen_fps.pop(next(iter(seen_fps)))
            if tripped:
                if fingerprint not in tripped_fps:
                    tripped_fps.append(fingerprint)
                tripped_fps = tripped_fps[-16:]
                tripped_key_hashes.update(curr_key_hashes)

            if conv_id in ledger:
                del ledger[conv_id]
            entry: Dict[str, Any] = {
                "fingerprint": fingerprint,
                "count": count,
                "total_strikes": total_strikes,
                "turn_epoch": turn_epoch,
                "last_exec_num": exec_num,
                "last_continuation_active": continuation_active,
                "structural_key_hashes": stable_key_hashes,
                "seen_fingerprints": seen_fps,
            }
            if turn_sig:
                entry["turn_sig"] = turn_sig
            if tripped_fps:
                entry["tripped_fingerprints"] = tripped_fps
            if tripped_key_hashes:
                entry["tripped_key_hashes"] = sorted(tripped_key_hashes)[:128]
            if tripped:
                entry["tripped"] = True
            ledger[conv_id] = entry
            while len(ledger) > 50:
                oldest = next(iter(ledger))
                del ledger[oldest]
            if not skip_ledger_write:
                atomic_write_json(strikes_file, ledger)
    except (OSError, TimeoutError) as exc:
        strike_state_error = True
        sys.stderr.write(f"[Harness Stop Gate] Could not update `{strikes_file}` ({type(exc).__name__}): {exc}\n")
        if not findings:
            return {}
        if continuation_active and exec_num >= MAX_STRIKES:
            count = MAX_STRIKES
            total_strikes = max(MAX_STRIKES, exec_num)
        elif continuation_active and exec_num >= 2:
            count = 2
            total_strikes = 2
        else:
            count = 1
            total_strikes = 1
        tripped = bool(count >= MAX_STRIKES or total_strikes >= max_total_strikes)

    _audit_stop_strike(
        "stop.circuit_breaker_tripped" if tripped else "stop.strike_recorded",
        is_warn=True,
        conv_id=conv_id or "default",
        strike=count,
        total_strikes=total_strikes,
        turn_epoch=turn_epoch,
        max_strikes=MAX_STRIKES,
        fingerprint=fingerprint,
        structural_keys=stable_keys[:20],
        findings_count=len(findings),
        circuit_breaker_tripped=tripped,
        workspaces=[ws.name for ws in workspaces],
        **({"strike_state_error": True} if strike_state_error else {}),
    )

    if tripped:
        # Rule 13 3-strike circuit breaker: alert operator once per fingerprint & yield so the agent never loops infinitely
        _notify_stop_circuit_breaker(conv_id, fingerprint, findings, workspaces, count, total_strikes)
        return {}

    state_notes: List[str] = []
    if continuation_active:
        state_notes.append("continuationActive=true")
    if fully_idle is False:
        state_notes.append("fullyIdle=false")
    if strike_state_error:
        state_notes.append("strikeStateError=true")
    note_suffix = f" [{' | '.join(state_notes)}]" if state_notes else ""

    remaining_same = max(0, (MAX_STRIKES - 1) - count)
    remaining_total = max(0, (max_total_strikes - 1) - total_strikes)
    distinct_to_trip = max(1, max_total_strikes - total_strikes)
    if remaining_total == 0:
        cb_guidance = "next failed stop check will trip the circuit breaker and yield"
    elif remaining_same == 0:
        cb_guidance = (
            f"next repeating/oscillating failure (or {distinct_to_trip} more distinct failure(s)) "
            "will trip the circuit breaker and yield"
        )
    else:
        cb_guidance = (
            f"circuit breaker trips at strike {MAX_STRIKES}/{MAX_STRIKES} on repeating/oscillating findings "
            f"or total {max_total_strikes}/{max_total_strikes}"
        )

    bullets = "\n".join(f"- {f}" for f in findings[:5])
    return {
        "decision": "continue",
        "reason": (
            f"[Harness Stop Gate — Strike {count}/{MAX_STRIKES - 1} | Total {total_strikes}/{max_total_strikes - 1}]"
            f"{note_suffix} Verification check failed on workspace diff:\n"
            f"{bullets}\n"
            f"Fix the violation before completing the turn ({cb_guidance})."
        ),
    }
