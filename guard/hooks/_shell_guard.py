"""
guard/hooks/_shell_guard.py — Lazy PreToolUse shell/bash, Python-AST scrubber & workflow entrypoint guard (ADR-0013).
Part of Plumbwork (https://github.com/tozhax/plumbwork)
Zero external dependencies: uses strictly the Python standard library.
"""

from __future__ import annotations

import ast
import functools
import os
import re
import shlex
import stat
import sys
import tempfile
import textwrap
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from guard.paths import HOOK_LOCK_TIMEOUT, is_within, share_dir_candidates, windows_launcher_dir

from . import pre_tool_use as _ptu
from .pre_tool_use import _normalize_shell_paths
from .common import (
    _HARNESS_PLUGIN_NAMES,
    _LazyRegex,
    _conversation_id,
    _facade_attr,
    _read_ledger_checked,
    _read_ledger_safe,
    _repo_root,
    atomic_write_json,
    data_dir,
    file_lock,
    json,
)

_PY_INTERP_OPTS = r"(?:-(?![A-Za-z0-9]*[mc]\b)(?:[WXx]\s+\S+|\d+(?:\.\d+)?(?:-\d+)?|[A-Za-z0-9]+(?:=\S+)?)\s+)*"

_SINGLE_WRAPPER_PAT = (
    r"(?:[^\s;|&`=-][^\s;|&`=]*/)?"
    r"(?:"
    r"timeout(?:\s+(?:-[ks]\s+[^\s;|&`()]+|--(?:signal|kill-after)(?:=[^\s;|&`()]+|\s+[^\s;|&`()]+)|-(?!(?:[ks]|-(?:signal|kill-after))\b)[A-Za-z0-9-]+))*\s+\d+(?:\.\d+)?[smhd]?|"
    r"nice(?:\s+(?:-n\s+-?\d+|--adjustment(?:=-?\d+|\s+-?\d+)|-\d+|--))*|"
    r"ionice(?:\s+(?:-[cnpPu]\s+[^\s;|&`()]+|--[a-z-]+(?:=[^\s;|&`()]+|\s+[^\s;|&`()]+)|-(?![cnpPu]\b)[A-Za-z0-9]+))*|"
    r"chrt(?:\s+-[A-Za-z0-9-]+)*(?:\s+\d+)?|"
    r"taskset(?:\s+(?!-c[0-9]|--cpu-list=)-[A-Za-z0-9-]+)*\s+(?:-c[0-9][^\s;|&`()]*|--cpu-list=[^\s;|&`()]+|[^\s;|&`()-][^\s;|&`()]*)(?:\s+(?!-c[0-9]|--cpu-list=)-[A-Za-z0-9-]+)*|"
    r"stdbuf(?:\s+(?:-[ioe][^\s;|&`()]*|--(?:input|output|error)(?:=[^\s;|&`()]+|\s+[^\s;|&`()]+)))+|"
    r"setsid(?:\s+-[A-Za-z0-9-]+)*|"
    r"nohup(?:\s+--)?|"
    r"time(?:\s+(?:-[pP]|--))*|"
    r"sudo(?:\s+(?:-[uUgCp]\s+[^\s;|&`()]+|--(?:user|group|chdir|other-user)(?:=[^\s;|&`()]+|\s+[^\s;|&`()]+)|-(?!(?:[uUgCp]|-(?:user|group|chdir|other-user))\b)[A-Za-z0-9-]+|--))*|"
    r"doas(?:\s+(?:-u\s+[^\s;|&`()]+|-[A-Za-z]+|--))*|"
    r"env(?:\s+(?:-[uCS]\s+[^\s;|&`()]+|--(?:unset|chdir|split-string)(?:=[^\s;|&`()]+|\s+[^\s;|&`()]+)|-(?!(?:[uCS]|-(?:unset|chdir|split-string))\b)[A-Za-z0-9-]+|--))*|"
    r"exec(?:\s+(?:-a\s+[^\s;|&`()]+|-[cl]|--))*|"
    r"command(?:\s+(?:-p|--))*(?!\s+-[A-Za-z]*[vV]\b)|"
    r"builtin(?:\s+--)?|"
    r"unbuffer(?:\s+-p)?|"
    r"eval(?:\s+--)?|"
    r"xargs(?:\s+(?:(?-i:-[InLPsdE](?:[^\s;|&`()]+|\s+[^\s;|&`()]+)|-i[^\s;|&`()]*|-(?![IinLPsdE])[A-Za-z0-9]+)|--[a-z-]+(?:=[^\s;|&`()]+|\s+[^\s;|&`()]+)))*"
    r")"
)

_CMD_WRAPPER_PREFIX = (
    rf"(?:{_SINGLE_WRAPPER_PAT}\s+"
    r"|[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|\"(?:\\.|[^\"\\])*\"|[^\s;|&`()'\"\\]|\\.)*\s+)*"
)

_SUBPARSER_OPTS = (
    r"(?:\s+--?[A-Za-z_][A-Za-z0-9_-]*"
    r"(?:=(?:'[^']*'|\"(?:\\.|[^\"\\])*\"|[^\s;|&`()]+)"
    r"|\s+(?!snapshot\b|restore\b|prune\b|stage\b|import\b|policy\b|add\b|remove\b|enable\b|disable\b)"
    r"(?:'[^']*'|\"(?:\\.|[^\"\\])*\"|-[0-9][^\s;|&`()]*|[^\s;|&`()'\"-][^\s;|&`()]*))?)*"
)

# Human-only Guard administration subcommands & root-redirect env overrides (GEMINI.md Rule 12)
# Anchored strictly to simple-command boundaries (matching `_INSTALL_PY_RE`) so read-only commands
# containing quoted strings mentioning `plumb-guard`/`guard.py` and `snapshot`/`unlock`/`init` do not false-deny.
_GUARD_ADMIN_BODY = (
    rf"{_CMD_WRAPPER_PREFIX}"
    r"(?:"
    rf"(?:(?:[^\s;|&`]*[/\\])?(?:python3?(?:\.\d+)?|py)(?:\.exe)?\s+{_PY_INTERP_OPTS}(?:-[A-Za-z0-9]*m\s+guard(?:\.cli)?\b|(?:[^\s;|&`]*[/\\])?(?:guard\.py|guard[/\\]cli\.py))|(?:[^\s;|&`]*[/\\])?(?:guard\.py|guard[/\\]cli\.py|plumb-guard(?:\.(?:exe|cmd|bat|ps1))?))\s+"
    r"(?:--?[A-Za-z_][A-Za-z0-9_-]*(?:=(?:'[^']*'|\"(?:\\.|[^\"\\])*\"|[^\s;|&`()]+)|\s+(?!unlock\b|rebaseline\b|test-boundary\b|provenance\b|verify-invariants\b|snapshot\b|porter\b|env\b|startup\b|notify\b|doctor\b|init\b)(?:'[^']*'|\"(?:\\.|[^\"\\])*\"|-[0-9][^\s;|&`()]*|[^\s;|&`()'\"-][^\s;|&`()]*))?\s+)*"
    r"(?:"
    r"unlock\b|"
    r"rebaseline\b|"
    rf"test-boundary{_SUBPARSER_OPTS}\s+snapshot\b|"
    r"test-boundary\b[^\n;|&`]*\s['\"]?--auth[a-z-]*(?:\b|=)|"
    r"provenance\b[^\n;|&`]*\s['\"]?--auth[a-z-]*(?:\b|=)|"
    r"verify-invariants\b[^\n;|&`]*\s['\"]?--auth[a-z-]*(?:\b|=)|"
    rf"snapshot{_SUBPARSER_OPTS}\s+(?:restore|prune)\b|"
    rf"porter{_SUBPARSER_OPTS}\s+(?:stage\b|import\b[^\n;|&`]*\s--force\b)|"
    rf"env{_SUBPARSER_OPTS}\s+remove\b|"
    rf"env{_SUBPARSER_OPTS}\s+add\b[^\n;|&`]*--policy(?:=|\s+)(?!enforced\b)\S+|"
    rf"env{_SUBPARSER_OPTS}\s+policy\b(?!(?![^\n;|&`]*\b(?:monitored|disabled|relaxed)\b)(?:[^\n;|&`]*\s+\S+\s+enforced\s*(?:$|[;&|()\n`])|[^\n;|&`]*--policy-val(?:=|\s+)enforced\b))|"
    rf"startup{_SUBPARSER_OPTS}\s+(?:enable|disable)\b|"
    rf"notify{_SUBPARSER_OPTS}\s+disable\b|"
    r"doctor\b[^\n;|&`]*\s--(?:fix|rec[a-z-]*)\b|"
    r"init\b(?!(?![^\n;|&`]*--uninst[a-z-]*\b)[^\n;|&`]*(?:--dry-run\b|--help\b|-h\b))"
    r")|"
    rf"(?:(?:[^\s;|&`]*[/\\])?(?:python3?(?:\.\d+)?|py)(?:\.exe)?\s+{_PY_INTERP_OPTS}(?:-[A-Za-z0-9]*m\s+porter\b|(?:[^\s;|&`]*[/\\])?porter\.py)|(?:[^\s;|&`]*[/\\])?(?:porter\.py|(?:plumb-)?porter(?:\.(?:exe|cmd|bat|ps1))?)){_SUBPARSER_OPTS}\s+(?:stage\b|import\b[^\n;|&`]*\s--force\b)|"
    rf"(?:(?:[^\s;|&`]*[/\\])?(?:python3?(?:\.\d+)?|py)(?:\.exe)?\s+{_PY_INTERP_OPTS}(?:-[A-Za-z0-9]*m\s+scripts\.verify_invariants\b|(?:[^\s;|&`]*[/\\])?verify_invariants\.py)|(?:[^\s;|&`]*[/\\])?verify_invariants\.py)\b[^\n;|&`]*\s['\"]?--auth[a-z-]*(?:\b|=)|"
    r"(?:"
    r"(?:PLUMBWORK_SHARE_DIR|PLUMB_GUARD_DATA_DIR|PLUMB_GUARD_STATE_DIR|ANTIGRAVITY_CONFIG_DIR|XDG_DATA_HOME|XDG_STATE_HOME)=(?:'[^']*'|\"(?:\\.|[^\"\\])*\"|[^\s;|&`()'\"\\]|\\.)*"
    rf"\s+{_CMD_WRAPPER_PREFIX}"
    r"|"
    r"export(?:\s+--)?\s+"
    r"(?:[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|\"(?:\\.|[^\"\\])*\"|[^\s;|&`()'\"\\]|\\.)*\s+)*"
    r"(?:PLUMBWORK_SHARE_DIR|PLUMB_GUARD_DATA_DIR|PLUMB_GUARD_STATE_DIR|ANTIGRAVITY_CONFIG_DIR|XDG_DATA_HOME|XDG_STATE_HOME)=(?:'[^']*'|\"(?:\\.|[^\"\\])*\"|[^\s;|&`()'\"\\]|\\.)*"
    rf"[\s\S]*?[;&|()\n]\s*{_CMD_WRAPPER_PREFIX}"
    r")"
    r"(?:"
    rf"(?:[^\s;|&`]*[/\\])?(?:python3?(?:\.\d+)?|py)(?:\.exe)?\s+{_PY_INTERP_OPTS}(?:-[A-Za-z0-9]*m\s+(?:guard(?:\.cli)?|porter)\b|(?:[^\s;|&`]*[/\\])?(?:guard\.py|guard[/\\]cli\.py|porter\.py)\b)|"
    r"(?:[^\s;|&`]*[/\\])?(?:guard\.py|guard[/\\]cli\.py|porter\.py|plumb-guard(?:\.(?:exe|cmd|bat|ps1))?|plumb-porter(?:\.(?:exe|cmd|bat|ps1))?)\b"
    r")"
    r")"
)

_GUARD_ADMIN_RE = _LazyRegex(
    rf"(?:^|[;&|()\n`])\s*{_GUARD_ADMIN_BODY}",
    re.IGNORECASE,
    any_tokens=("guard", "porter", "verify_invariants"),
)

_DELEGATION_GUARD_ADMIN_RE = _LazyRegex(
    rf"(?:^|[\s;|&()\n`'\"]){_GUARD_ADMIN_BODY}",
    re.IGNORECASE,
    any_tokens=("guard", "porter", "verify_invariants"),
)

_GUARD_API_TOKEN_PAT = (
    r"(?:"
    r"\b(?:OSProtectionAdapter|PorterBridge|Installer)\b|"
    r"\bguard\.(?:os_adapter|porter_bridge|cli)\b|"
    r"\binstall\.main\s*\(|"
    r"\bauthorized_modifications\s*=|"
    r"\.(?:unlock|save_baseline|snapshot|restore_snapshot|prune_snapshots|stage_and_ingest|set_policy|register_environment|unregister_environment|remove_environment)\s*\("
    r")"
)

# Inline or piped Python (`python -c`, `python -uc`, heredoc, or `... | python3`) invoking human-only Guard or Installer APIs directly
_GUARD_INLINE_PY_RE = _LazyRegex(
    r"(?:"
    rf"\b(?:python3?(?:\.\d+)?|py)(?:\.exe)?\b[^\n;|&`]*(?:\s-[A-Za-z0-9]*c\b|<<-?\s*['\"]?[A-Za-z0-9_]+['\"]?)[\s\S]*?{_GUARD_API_TOKEN_PAT}|"
    rf"{_GUARD_API_TOKEN_PAT}[\s\S]*?\|\s*{_CMD_WRAPPER_PREFIX}(?:[^\s;|&`]*[/\\])?(?:python3?(?:\.\d+)?|py)(?:\.exe)?\b"
    r")",
    re.IGNORECASE,
    any_tokens=(
        "osprotectionadapter",
        "porterbridge",
        "installer",
        "guard.",
        "install.main",
        "authorized_modifications",
        ".unlock",
        ".save_baseline",
        ".snapshot",
        ".restore_snapshot",
        ".prune_snapshots",
        ".stage_and_ingest",
        ".set_policy",
        ".register_environment",
        ".unregister_environment",
        ".remove_environment",
    ),
)

# Direct execution of install.py without --dry-run or --help (GEMINI.md Rule 12).
# Anchored to the start of a simple command (or interpreter invocation) so passing `install.py`
# as a path argument to read-only commands (`git diff ... install.py`, `grep ... install.py`) is allowed.
_INSTALL_PY_RE = _LazyRegex(
    rf"(?:^|[;&|()\n`])\s*{_CMD_WRAPPER_PREFIX}"
    r"(?:(?:[^\s;|&`]*/)?(?:python3?(?:\.\d+)?|py|(?:ba|z|da|k)?sh)\s+(?:-[^\s;|&`]+\s+)*(?:[^\s;|&`]*/)?|(?:[^\s;|&`]*/)?)"
    r"install\.py\b(?![^\n;|&`]*(?:--dry-run|--help|-h\b))",
    re.IGNORECASE,
    any_tokens=("install.py",),
)

_WORKFLOW_INSTALL_EXEC_BODY = (
    rf"{_CMD_WRAPPER_PREFIX}"
    r"(?:(?:[^\s;|&`]*/)?(?:python3?(?:\.\d+)?|py|(?:ba|z|da|k)?sh)\s+(?:-[^\s;|&`]+\s+)*(?:[^\s;|&`]*/)?|(?:\./|/[^\s;|&`]*/))"
    r"install\.py\b(?![^\n;|&`]*(?:--dry-run|--help|-h\b))"
)

_WORKFLOW_INSTALL_EXEC_RE = _LazyRegex(
    rf"(?:^|[;&|()\n`])\s*{_WORKFLOW_INSTALL_EXEC_BODY}",
    re.IGNORECASE,
    any_tokens=("install.py",),
)

_DELEGATION_INSTALL_EXEC_RE = _LazyRegex(
    rf"(?:^|[\s;|&()\n`'\"]){_WORKFLOW_INSTALL_EXEC_BODY}",
    re.IGNORECASE,
    any_tokens=("install.py",),
)

_QUOTED_SPAN_RE = _LazyRegex(r"\$'(?:\\.|[^'\\])*'|'[^']*'|\"(?:\\.|[^\"\\])*\"", any_tokens=("'", '"'))

_BACKTICK_SPAN_RE = _LazyRegex(r"(?<!\\)(?:\\\\)*`((?:\\.|[^`\\])+)`", any_tokens=("`",))

_SHELL_C_EXTRACT_RE = _LazyRegex(
    rf"(?:^|[;&|()\n`])\s*{_CMD_WRAPPER_PREFIX}"
    r"(?:(?:[^\s;|&`]*/)?(?:ba|z|da|k)?sh\b[^\n;|&`]*?\s-(?:[A-Za-z0-9]+\s+)*[A-Za-z0-9]*c[A-Za-z0-9]*|eval)\s+"
    r"(?:'([^']*)'|\"((?:\\.|[^\"\\])*)\")",
    re.IGNORECASE,
    any_tokens=("sh", "eval"),
)

_SCRIPT_C_EXTRACT_RE = _LazyRegex(
    rf"(?:^|[;&|()\n`])\s*{_CMD_WRAPPER_PREFIX}(?:[^\s;|&`]*/)?script\b[^\n;|&`]*?"
    r"(?:\s-(?:[A-Za-z0-9]+\s+)*[A-Za-z0-9]*c\s*|\s--command(?:=|\s+))"
    r"(?:'([^']*)'|\"((?:\\.|[^\"\\])*)\"|([^\s;|&`'\"]+))",
    re.IGNORECASE,
    any_tokens=("script",),
)

_PIPE_TO_SH_EXTRACT_RE = _LazyRegex(
    rf"(?:^|[;&|()\n`])\s*(?:echo|printf)\b(?:\s+-[neE]+)*\s+"
    r"(?:'([^']*)'|\"((?:\\.|[^\"\\])*)\")\s*\|\s*"
    rf"{_CMD_WRAPPER_PREFIX}(?:[^\s;|&`]*/)?(?:ba|z|da|k)?sh\b",
    re.IGNORECASE,
    any_tokens=("|",),
)

_FIND_EXEC_EXTRACT_RE = _LazyRegex(
    r"\bfind\b[^\n;|&]*?\s-(?:exec|execdir|ok|okdir)\s+([^\n;|]+?)(?:\s+(?:\\;|;|\+))?(?=$|[;&|\n])",
    re.IGNORECASE,
    any_tokens=("find",),
)

# Owners whose `-c`-style flag never takes a shell command line (counters, compilers, SQL clients, archivers,
# network tools) or whose code payload is inspected separately (`_GUARD_INLINE_PY_RE`, `_EXEC_CALL_ARGV_RE`).
_NON_SHELL_C_FLAG_OWNERS = frozenset({
    "grep", "egrep", "fgrep", "rg", "ag", "ack", "git", "jq", "yq", "wc", "tar", "gzip", "gunzip", "bzip2",
    "xz", "zstd", "gcc", "g++", "cc", "c++", "clang", "clang++", "ld", "as", "psql", "mysql", "sqlite3",
    "mongo", "mongosh", "redis-cli", "curl", "wget", "ssh", "scp", "sftp", "rsync", "sort", "uniq", "head",
    "tail", "cut", "awk", "sed", "diff", "cmp", "python", "python3", "py", "node", "nodejs", "deno", "bun",
    "perl", "ruby", "php", "lua", "java", "docker", "podman", "kubectl", "make", "cmake", "npm", "pnpm",
    "yarn", "pip", "pip3", "cargo", "go",
})

# Launch wrappers skipped while locating the real owner of a `-c` flag (`env -u X /tmp/s -qc '...'`).
_C_FLAG_LAUNCH_WRAPPERS = frozenset({
    "env", "sudo", "doas", "nohup", "setsid", "nice", "ionice", "timeout", "stdbuf", "time", "command",
    "exec", "builtin", "unbuffer", "chrt", "taskset",
})

_SHELL_PUNCT_CHARS = ";&|()"

# Terminal multiplexers spawn commands (`tmux new-window '...'`); every argument after the multiplexer
# is treated as a candidate command line. Anchors are matched outside quoted spans only.
_TERMINAL_MUX_SEGMENT_RE = _LazyRegex(
    r"(?:^|[;&|()\n`])\s*(?:[^\s;|&`]*/)?(?:tmux|screen|byobu|tmate|dtach|abduco|zellij)\b([^\n;|&`]*)",
    re.IGNORECASE,
    any_tokens=("tmux", "screen", "byobu", "tmate", "dtach", "abduco", "zellij"),
)

# Keystroke or buffer injection into a multiplexer runs arbitrary commands outside `PreToolUse` inspection.
_TERMINAL_INJECTION_RE = _LazyRegex(
    rf"(?:^|[;&|()\n`])\s*{_CMD_WRAPPER_PREFIX}(?:[^\s;|&`]*/)?(?:"
    r"(?:tmux|byobu|tmate)\b[^\n;|&`]*\s(?:send-keys|send|paste-buffer|pasteb|load-buffer|loadb|set-buffer|setb)\b|"
    r"screen\b[^\n;|&`]*\s-X\s+(?:stuff|paste|readbuf|register)\b|"
    r"zellij\b[^\n;|&`]*\s(?:write-chars|write)\b"
    r")",
    re.IGNORECASE,
    any_tokens=("tmux", "byobu", "tmate", "screen", "zellij"),
)

# Exec-like calls whose argv is a string list/tuple (`pty.spawn(['plumb-guard', 'unlock'])`,
# `subprocess.run(("python3", "install.py"))`) or a single command string (`os.system('...')`).
_EXEC_CALL_ARGV_RE = _LazyRegex(
    r"\b(?:system|popen|run|call|check_call|check_output|getoutput|getstatusoutput|Popen|spawn|spawnSync|"
    r"execSync|execFile|execFileSync|exec[lv]p?e?|spawn[lv]p?e?)\s*\(\s*"
    r"(?:[\[(]\s*((?:'[^'\n]*'|\"[^\"\n]*\")(?:\s*,\s*(?:'[^'\n]*'|\"[^\"\n]*\"))*)\s*,?\s*[\])]"
    r"|('[^'\n]*'|\"[^\"\n]*\"))",
    any_tokens=("(",),
)

_STR_ARGV_TOKEN_RE = _LazyRegex(r"'([^'\n]*)'|\"([^\"\n]*)\"")

def _blank_quoted_spans(cmd: str) -> str:
    """Returns `cmd` with every quoted span's interior replaced by spaces (same length, quotes kept)."""
    def _repl(m: re.Match) -> str:
        s = m.group(0)
        if s.startswith("$'"):
            return "$'" + " " * max(0, len(s) - 3) + "'"
        return s[0] + " " * max(0, len(s) - 2) + s[-1]
    return _QUOTED_SPAN_RE.sub(_repl, cmd)

def _extract_c_flag_payloads(cmd: str) -> List[str]:
    """Returns payloads of `-c`/`--command` flags owned by shells, renamed PTY wrappers, or unknown binaries."""
    import shlex

    text = re.sub(r"\$'", "'", _expand_simple_shell_vars(cmd))
    try:
        lexer = shlex.shlex(text, posix=True, punctuation_chars=_SHELL_PUNCT_CHARS)
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        return []
    payloads: List[str] = []
    owner: Optional[str] = None
    in_wrapper: Optional[str] = None
    skip_next = False
    for idx, tok in enumerate(tokens):
        if tok and set(tok) <= set(_SHELL_PUNCT_CHARS):
            owner, in_wrapper, skip_next = None, None, False
            continue
        if owner is None:
            if skip_next:
                skip_next = False
                continue
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", tok, re.DOTALL):
                continue
            if in_wrapper is not None:
                if tok.startswith("-"):
                    if in_wrapper == "env" and tok in ("-u", "--unset", "-C", "--chdir", "-S", "--split-string"):
                        skip_next = True
                    continue
                if re.fullmatch(r"\d+(?:\.\d+)?[smhd]?", tok):
                    continue
            base = os.path.basename(tok).lower()
            if base in _C_FLAG_LAUNCH_WRAPPERS:
                in_wrapper = base
                continue
            owner = base
            continue
        if owner in _NON_SHELL_C_FLAG_OWNERS:
            continue
        nxt = tokens[idx + 1] if idx + 1 < len(tokens) else ""
        if (re.fullmatch(r"-[A-Za-z0-9]*c[A-Za-z0-9]*", tok) or tok == "--command") and nxt and not (
            set(nxt) <= set(_SHELL_PUNCT_CHARS)
        ):
            payloads.append(nxt)
        elif tok.startswith("--command="):
            payloads.append(tok.split("=", 1)[1])
    return payloads

def _extract_indirect_exec_payloads(cmd: str) -> List[str]:
    """Returns command lines driven indirectly via `-c` flag payloads, terminal multiplexers, or exec-call argv."""
    found: List[str] = []

    def _add(text: str) -> None:
        stripped = text.strip()
        if stripped and stripped != cmd.strip() and stripped not in found:
            found.append(stripped)

    for payload in _extract_c_flag_payloads(cmd):
        _add(payload)
    blanked = _blank_quoted_spans(cmd)
    for m in _TERMINAL_MUX_SEGMENT_RE.finditer(blanked):
        rest = cmd[m.start(1) : m.end(1)]
        tokens = [
            tm.group(1)
            if tm.group(1) is not None
            else (_unescape_dq_payload(tm.group(2)) if tm.group(2) is not None else (tm.group(3) or ""))
            for tm in _QUOTED_ARG_TOKEN_RE.finditer(rest)
        ][:64]
        # `screen -X stuff` / `tmux send-keys -l` encode Enter as a literal `\n` or `\r` escape.
        tokens = [re.sub(r"\\[nr]", " ", tok) for tok in tokens]
        # Every token suffix is a candidate command line (`new-window plumb-guard unlock` -> `plumb-guard unlock`).
        for idx in range(len(tokens)):
            _add(" ".join(tokens[idx:]))
    for m in _EXEC_CALL_ARGV_RE.finditer(cmd):
        argv_src = m.group(1) if m.group(1) is not None else (m.group(2) or "")
        parts = [
            tm.group(1) if tm.group(1) is not None else (tm.group(2) or "")
            for tm in _STR_ARGV_TOKEN_RE.finditer(argv_src)
        ]
        _add(" ".join(parts))
    return found

_QUOTED_ARG_TOKEN_RE = _LazyRegex(r"'([^']*)'|\"((?:\\.|[^\"\\])*)\"|([^\s'\"]+)")

def _join_shell_line_continuations(cmd: str) -> str:
    """Joins POSIX backslash-newline (`\\` + LF/CRLF) continuations outside single-quoted strings."""
    if "\\" not in cmd or ("\n" not in cmd and "\r" not in cmd):
        return cmd
    out: List[str] = []
    in_sq = False
    in_ansic = False
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if in_ansic:
            if ch == "\\" and i + 1 < n:
                out.append(cmd[i : i + 2])
                i += 2
                continue
            out.append(ch)
            if ch == "'":
                in_ansic = False
            i += 1
            continue
        if in_sq:
            out.append(ch)
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if ch == "$" and i + 1 < n and cmd[i + 1] == "'":
            in_ansic = True
            out.append("$'")
            i += 2
            continue
        if ch == "'":
            in_sq = True
            out.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            if cmd[i + 1] == "\n":
                i += 2
                continue
            if cmd[i + 1] == "\r" and i + 2 < n and cmd[i + 2] == "\n":
                i += 3
                continue
            out.append(ch)
            out.append(cmd[i + 1])
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)

def _extract_dollar_paren_payloads(cmd: str) -> List[str]:
    """Extracts command/process substitutions (`$(...)`, `<(...)`, `>(...)`) outside single quotes."""
    results: List[str] = []
    in_sq = False
    in_ansic = False
    in_dq = False
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if in_ansic:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "'":
                in_ansic = False
            i += 1
            continue
        if in_sq:
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if not in_dq and ch == "$" and i + 1 < n and cmd[i + 1] == "'":
            in_ansic = True
            i += 2
            continue
        if ch == "'" and not in_dq:
            in_sq = True
            i += 1
            continue
        if ch == '"':
            in_dq = not in_dq
            i += 1
            continue
        is_cmd_sub = ch == "$" and i + 1 < n and cmd[i + 1] == "("
        is_proc_sub = not in_dq and ch in "<>" and i + 1 < n and cmd[i + 1] == "("
        if is_cmd_sub or is_proc_sub:
            if is_cmd_sub and i + 2 < n and cmd[i + 2] == "(":
                i += 3
                continue
            start = i + 2
            depth = 1
            j = start
            sub_sq = False
            sub_ansic = False
            sub_dq = False
            while j < n and depth > 0:
                cj = cmd[j]
                if sub_ansic:
                    if cj == "\\" and j + 1 < n:
                        j += 2
                        continue
                    if cj == "'":
                        sub_ansic = False
                    j += 1
                    continue
                if sub_sq:
                    if cj == "'":
                        sub_sq = False
                    j += 1
                    continue
                if cj == "\\" and j + 1 < n:
                    j += 2
                    continue
                if not sub_dq and cj == "$" and j + 1 < n and cmd[j + 1] == "'":
                    sub_ansic = True
                    j += 2
                    continue
                if cj == "'" and not sub_dq:
                    sub_sq = True
                    j += 1
                    continue
                if cj == '"':
                    sub_dq = not sub_dq
                    j += 1
                    continue
                if cj == "(":
                    depth += 1
                elif cj == ")":
                    depth -= 1
                    if depth == 0:
                        inner = cmd[start:j].strip()
                        if inner and inner not in results:
                            results.append(inner)
                        break
                j += 1
            i = start
            continue
        i += 1
    return results

def _strip_unquoted_shell_comments(cmd: str) -> str:
    """Strips unquoted POSIX shell `# ...` comments (at start-of-line or after whitespace/operators)."""
    out: List[str] = []
    in_sq = False
    in_ansic = False
    in_dq = False
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if in_ansic:
            if ch == "\\" and i + 1 < n:
                out.append(cmd[i : i + 2])
                i += 2
                continue
            out.append(ch)
            if ch == "'":
                in_ansic = False
            i += 1
            continue
        if in_sq:
            out.append(ch)
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if in_dq:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(cmd[i + 1])
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            out.append(ch)
            out.append(cmd[i + 1])
            i += 2
            continue
        if ch == "$" and i + 1 < n and cmd[i + 1] == "'":
            in_ansic = True
            out.append("$'")
            i += 2
            continue
        if ch == "'":
            in_sq = True
            out.append(ch)
            i += 1
            continue
        if ch == '"':
            in_dq = True
            out.append(ch)
            i += 1
            continue
        if ch == "#" and (i == 0 or cmd[i - 1] in " \t\n;&|(`"):
            nl = cmd.find("\n", i)
            if nl == -1:
                break
            i = nl
            continue
        out.append(ch)
        i += 1
    return "".join(out)

def _unquote_single_tokens(cmd: str) -> str:
    """Unquotes whitespace-free quoted tokens (`"plumb-guard"`, `plumb-""guard`, `'--no-verify'`) while preserving multi-word quoted prose."""
    def _norm_chunk(chunk: str) -> str:
        if "\\" not in chunk:
            return chunk
        with_win_drives = _FlightShellClassifier._normalize_win_drive_slice(chunk)
        return re.sub(r"\\([A-Za-z0-9_./~-])", r"\1", with_win_drives)

    raw_pieces: List[Tuple[bool, str]] = []
    last = 0
    for m in _QUOTED_SPAN_RE.finditer(cmd):
        outside = cmd[last : m.start()]
        if outside:
            raw_pieces.append((False, outside))
        span = m.group(0)
        if span.startswith("$'"):
            raw_pieces.append((True, span))
            last = m.end()
            continue
        inner = span[1:-1]
        if inner == "":
            adjacent = (m.start() > 0 and not cmd[m.start() - 1].isspace()) or (
                m.end() < len(cmd) and not cmd[m.end()].isspace()
            )
            if not adjacent:
                raw_pieces.append((True, span))
        elif not re.search(r"[\s\\;|&()<>`]", inner):
            raw_pieces.append((True, inner))
        elif (
            "\\" in inner
            and re.match(r"^(?:--?[A-Za-z0-9_-]+=?|[A-Za-z_][A-Za-z0-9_]*=)?[A-Za-z]:[/\\]", inner)
            and not re.search(r"[\s;|&()<>`\"'{}$,]", inner)
        ):
            raw_pieces.append((True, inner.replace("\\\\", "/").replace("\\", "/")))
        else:
            raw_pieces.append((True, span))
        last = m.end()
    tail = cmd[last:]
    if tail:
        raw_pieces.append((False, tail))

    parts: List[str] = []
    buf: List[str] = []
    for is_quoted, piece in raw_pieces:
        if is_quoted:
            if buf:
                parts.append(_norm_chunk("".join(buf)))
                buf.clear()
            parts.append(piece)
        else:
            buf.append(piece)
    if buf:
        parts.append(_norm_chunk("".join(buf)))
    return "".join(parts)

def _unescape_dq_payload(raw_dq: str) -> str:
    return (
        raw_dq.replace('\\"', '"')
        .replace("\\$", "$")
        .replace("\\`", "`")
        .replace("\\\\", "\\")
    )

def _extract_shell_c_payloads(cmd: str, max_depth: int = 5) -> List[str]:
    """Recursively extracts inner shell scripts from `sh -c`, `eval`, `script -c`, `$(...)`, `<(...)`, backticks, `find -exec`, and `| sh`."""
    max_candidates = 256
    extracted: List[str] = []
    seen: set[str] = set()

    def _record(candidate: str, bucket: List[str]) -> None:
        if candidate and candidate not in seen and len(extracted) < max_candidates:
            seen.add(candidate)
            extracted.append(candidate)
            bucket.append(candidate)

    frontier = [_join_shell_line_continuations(cmd)]
    for _ in range(max_depth):
        if len(extracted) >= max_candidates:
            break
        next_frontier: List[str] = []
        for item in frontier:
            joined_item = _join_shell_line_continuations(item)
            if joined_item != item:
                _record(joined_item, next_frontier)
            for m in _SHELL_C_EXTRACT_RE.finditer(joined_item):
                inner = m.group(1) if m.group(1) is not None else _unescape_dq_payload(m.group(2) or "")
                _record(inner.strip(), next_frontier)
            for sm in _SCRIPT_C_EXTRACT_RE.finditer(joined_item):
                inner_s = (
                    sm.group(1)
                    if sm.group(1) is not None
                    else (_unescape_dq_payload(sm.group(2)) if sm.group(2) is not None else (sm.group(3) or ""))
                )
                _record(inner_s.strip(), next_frontier)
            for pm in _PIPE_TO_SH_EXTRACT_RE.finditer(joined_item):
                inner_p = pm.group(1) if pm.group(1) is not None else _unescape_dq_payload(pm.group(2) or "")
                _record(inner_p.strip(), next_frontier)
            for fm in _FIND_EXEC_EXTRACT_RE.finditer(joined_item):
                _record(fm.group(1).strip(), next_frontier)
            for hm in _ShellLex.HERE_STRING_EXTRACT_RE.finditer(joined_item):
                inner_h = (
                    hm.group(1)
                    if hm.group(1) is not None
                    else (
                        _unescape_dq_payload(hm.group(2))
                        if hm.group(2) is not None
                        else (
                            hm.group(3)
                            if hm.group(3) is not None
                            else (
                                hm.group(4)
                                if hm.group(4) is not None
                                else (
                                    _unescape_dq_payload(hm.group(5))
                                    if hm.group(5) is not None
                                    else (hm.group(6) or "")
                                )
                            )
                        )
                    )
                )
                _record(inner_h.strip(), next_frontier)
            for em in _ShellLex.ENV_SPLIT_STRING_EXTRACT_RE.finditer(joined_item):
                inner_e = em.group(1) if em.group(1) is not None else _unescape_dq_payload(em.group(2) or "")
                _record(inner_e.strip(), next_frontier)
            for dp_inner in _extract_dollar_paren_payloads(joined_item):
                _record(dp_inner, next_frontier)
            for ind_inner in _extract_indirect_exec_payloads(joined_item):
                _record(ind_inner, next_frontier)
            if "`" in joined_item:
                bt_i = 0
                bt_n = len(joined_item)
                bt_sq = False
                bt_ansic = False
                bt_dq = False
                while bt_i < bt_n:
                    ch = joined_item[bt_i]
                    if bt_ansic:
                        if ch == "\\" and bt_i + 1 < bt_n:
                            bt_i += 2
                            continue
                        if ch == "'":
                            bt_ansic = False
                        bt_i += 1
                        continue
                    if bt_sq:
                        if ch == "'":
                            bt_sq = False
                        bt_i += 1
                        continue
                    if ch == "\\" and bt_i + 1 < bt_n:
                        bt_i += 2
                        continue
                    if not bt_dq and ch == "$" and bt_i + 1 < bt_n and joined_item[bt_i + 1] == "'":
                        bt_ansic = True
                        bt_i += 2
                        continue
                    if ch == "'" and not bt_dq:
                        bt_sq = True
                        bt_i += 1
                        continue
                    if ch == '"':
                        bt_dq = not bt_dq
                        bt_i += 1
                        continue
                    if ch == "`":
                        bt_j = bt_i + 1
                        buf: List[str] = []
                        closed = False
                        while bt_j < bt_n:
                            cj = joined_item[bt_j]
                            if cj == "\\" and bt_j + 1 < bt_n:
                                nxt = joined_item[bt_j + 1]
                                # POSIX backtick unescaping: \\, \`, \$ always unescape; \" unescapes inside double quotes
                                if nxt in ("\\", "`", "$") or (bt_dq and nxt == '"'):
                                    buf.append(nxt)
                                else:
                                    buf.append(cj)
                                    buf.append(nxt)
                                bt_j += 2
                                continue
                            if cj == "`":
                                closed = True
                                bt_j += 1
                                break
                            buf.append(cj)
                            bt_j += 1
                        if closed:
                            _record("".join(buf).strip(), next_frontier)
                            bt_i = bt_j
                            continue
                    bt_i += 1
            if len(extracted) >= max_candidates:
                break
        if not next_frontier:
            break
        frontier = next_frontier
    return extracted

def _mask_quoted_operators(cmd: str) -> str:
    """Replaces shell operators, flags, and embedded newlines inside properly closed quoted spans (escape- and heredoc-aware)."""
    uncommented = _strip_unquoted_shell_comments(_join_shell_line_continuations(cmd))
    unquoted = _unquote_single_tokens(uncommented)
    if not any(ch in unquoted for ch in ("'", '"')):
        return unquoted
    heredoc_rx = re.compile(r"<<(-?)\s*(?:'([^'\r\n]+)'|\"([^\"\r\n]+)\"|\\?([A-Za-z0-9_.-]+))")
    mask_re = re.compile(r"[;&|()\-`\r\n]")
    auth_prefix_re = re.compile(r"^(--auth[a-z-]*=)(.*)$", re.IGNORECASE | re.DOTALL)

    def _mask_inner(inner: str) -> str:
        m_auth = auth_prefix_re.match(inner)
        if m_auth:
            return m_auth.group(1) + mask_re.sub("_", m_auth.group(2))
        return mask_re.sub("_", inner)

    out: List[str] = []
    pending_heredocs: List[Tuple[bool, str]] = []
    i = 0
    n = len(unquoted)
    while i < n:
        ch = unquoted[i]
        if ch == "\n":
            out.append(ch)
            i += 1
            while pending_heredocs and i < n:
                strip_tabs, delim = pending_heredocs.pop(0)
                while i < n:
                    nl = unquoted.find("\n", i)
                    line_end = n if nl == -1 else nl
                    line_txt = unquoted[i:line_end]
                    out.append(line_txt)
                    if nl != -1:
                        out.append("\n")
                        i = nl + 1
                    else:
                        i = n
                    cmp_line = line_txt.rstrip("\r")
                    if strip_tabs:
                        cmp_line = cmp_line.lstrip("\t")
                    if cmp_line == delim:
                        break
            continue
        if ch == "\\" and i + 1 < n:
            out.append(unquoted[i : i + 2])
            i += 2
            continue
        if ch == "<" and i + 1 < n and unquoted[i + 1] == "<" and not (i + 2 < n and unquoted[i + 2] == "<"):
            mh = heredoc_rx.match(unquoted, i)
            if mh:
                strip_t = mh.group(1) == "-"
                delim_val = mh.group(2) or mh.group(3) or mh.group(4) or ""
                if delim_val:
                    pending_heredocs.append((strip_t, delim_val))
                out.append(mh.group(0))
                i = mh.end()
                continue
        if ch == "$" and i + 1 < n and unquoted[i + 1] == "'":
            j = i + 2
            while j < n:
                if unquoted[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if unquoted[j] == "'":
                    out.append("$'" + _mask_inner(unquoted[i + 2 : j]) + "'")
                    i = j + 1
                    break
                j += 1
            else:
                out.append(unquoted[i:])
                break
            continue
        if ch == "'":
            j = unquoted.find("'", i + 1)
            if j != -1:
                out.append("'" + _mask_inner(unquoted[i + 1 : j]) + "'")
                i = j + 1
                continue
            out.append(unquoted[i:])
            break
        if ch == '"':
            j = i + 1
            while j < n:
                if unquoted[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if unquoted[j] == '"':
                    out.append('"' + _mask_inner(unquoted[i + 1 : j]) + '"')
                    i = j + 1
                    break
                j += 1
            else:
                out.append(unquoted[i:])
                break
            continue
        out.append(ch)
        i += 1
    return "".join(out)

_GIT_OPT_ARG = r"(?:(?:'[^']*'|\"(?:\\.|[^\"\\])*\"|[^\s;|&()'\"])+)"

_GIT_GLOBAL_OPTS = (
    rf"(?:\s+(?:-[Cc](?:\s+{_GIT_OPT_ARG}|{_GIT_OPT_ARG})"
    rf"|--(?:git-dir|work-tree|namespace|config-env|super-prefix|list-cmds)(?:={_GIT_OPT_ARG}|\s+{_GIT_OPT_ARG})"
    rf"|--exec-path(?:={_GIT_OPT_ARG})?"
    r"|--(?:no-pager|bare|literal-pathspecs|glob-pathspecs|noglob-pathspecs|icase-pathspecs|"
    r"no-optional-locks|no-advice|no-replace-objects|no-lazy-fetch|paginate)"
    r"|-[pP]))*"
)

# Git hook bypass flags (--no-verify, git commit -n, core.hooksPath, --config-env=core.hooksPath, HUSKY=0, LEFTHOOK=0)
_GIT_HOOK_BYPASS_RE = _LazyRegex(
    r"(?:"
    r"\bgit\b[^\n;|&]*\s--no-verify\b|"
    rf"\bgit{_GIT_GLOBAL_OPTS}\s+commit\b[^\n;|&]*\s-(?!-)[a-zA-Z]*n[a-zA-Z]*\b|"
    r"\bgit\b[^\n;|&]*(?:\s-c\s*|--config-env(?:=|\s+))['\"]?(?i:core\.hookspath)\s*=|"
    r"\b(?:HUSKY|LEFTHOOK)\s*=\s*(?:0|(?i:false))\b"
    r")",
    any_tokens=("git", "HUSKY", "LEFTHOOK"),
)

_REMOTE_INTERPRETER_PAT = (
    r"(?:(?:[^\s;|&]*/)?(?:(?:ba|z|da|k|tc|c|fi)?sh|python3?(?:\.\d+)?|py|node|nodejs|deno|bun|perl|ruby|php))"
)

# Destructive shell/git operations that require explicit human confirmation (force_ask)
_DESTRUCTIVE_CMD_PATTERNS: Tuple[Tuple[Any, str], ...] = (
    (
        _LazyRegex(rf"\bgit{_GIT_GLOBAL_OPTS}\s+reset\b[^\n;|&]*--hard\b", any_tokens=("--hard",)),
        "Destructive git operation (`git reset --hard`) discards uncommitted work (GEMINI.md Rule 12).",
    ),
    (
        _LazyRegex(
            rf"\bgit{_GIT_GLOBAL_OPTS}\s+(?:checkout\s+(?:--\s+)?\.|restore\s+(?:(?:--worktree|--staged|-[sSW]+)\s+)*(?:--\s+)?\.)(?:\s|$|[;&|])",
            any_tokens=("checkout", "restore"),
        ),
        "Destructive git operation discards workspace modifications across the tree (GEMINI.md Rule 12).",
    ),
    (
        _LazyRegex(rf"\bgit{_GIT_GLOBAL_OPTS}\s+clean\b[^\n;|&]*(?:--force\b|\s-(?!-)[a-zA-Z]*f)", any_tokens=("clean",)),
        "Destructive git operation (`git clean -f`) permanently deletes untracked files (GEMINI.md Rule 12).",
    ),
    (
        _LazyRegex(
            rf"\bgit{_GIT_GLOBAL_OPTS}\s+push\b[^\n;|&]*(?:\s--force(?![-a-zA-Z])|\s-(?!-)[a-zA-Z]*f[a-zA-Z]*\b|\s['\"]?\+[A-Za-z0-9_./:-]+)",
            any_tokens=("push",),
        ),
        "Force-pushing (`git push --force` / `+refspec`) rewrites remote history (GEMINI.md Rule 12).",
    ),
    (
        _LazyRegex(
            rf"\bgit{_GIT_GLOBAL_OPTS}\s+branch\b[^\n;|&]*(?:\s-(?!-)[a-zA-Z]*D[a-zA-Z]*\b|"
            r"(?=[^\n;|&]*--delete\b)(?=[^\n;|&]*(?:--force\b|\s-(?!-)[a-zA-Z]*f)))",
            any_tokens=("branch",),
        ),
        "Force-deleting a git branch (`git branch -D` / `--delete --force`) may discard unmerged commits (GEMINI.md Rule 12).",
    ),
    (
        _LazyRegex(rf"\bgit{_GIT_GLOBAL_OPTS}\s+stash\s+(?:drop|clear)\b", any_tokens=("stash",)),
        "Dropping or clearing git stashes (`git stash drop` / `git stash clear`) permanently discards stashed work (GEMINI.md Rule 12).",
    ),
    (
        _LazyRegex(
            r"\brm\s+-(?:[a-zA-Z]*r[a-zA-Z]*f|[a-zA-Z]*f[a-zA-Z]*r|--recursive)\b\s+"
            r"(?:/(?:\s|$|[;&|])|~(?:[/\\]|\s|$|[;&|])|\$HOME\b|\.\.(?:[/\\]|\s|$|[;&|])|\*(?:\s|$|[;&|]))",
            any_tokens=("rm",),
        ),
        "High-risk recursive deletion (`rm -rf` on root, home, parent, or wildcard) requires confirmation (GEMINI.md Rule 12).",
    ),
    (
        _LazyRegex(
            r"\bfind\b[^\n;|&]*(?:\s-delete\b|\s-(?:exec|execdir|ok)\s+(?:[^\s;|&]*/)?rm\b)",
            any_tokens=("find",),
        ),
        "Bulk file deletion via `find -delete` or `find -exec rm` requires explicit human confirmation (GEMINI.md Rule 12).",
    ),
    (
        _LazyRegex(
            r"(?:\bdropdb\b|"
            r"\b(?:DROP\s+(?:DATABASE|TABLE|SCHEMA)|TRUNCATE\s+TABLE)\b|"
            r"\bDELETE\s+FROM\s+[A-Za-z0-9_.`\"']+\s*(?:;|$|['\"]))",
            re.IGNORECASE,
            any_tokens=("drop", "truncate", "delete"),
        ),
        "Destructive database operation (`dropdb`, `DROP TABLE/DATABASE/SCHEMA`, `TRUNCATE TABLE`, or unconditional `DELETE FROM`) requires explicit human confirmation (GEMINI.md Rule 12).",
    ),
    (
        _LazyRegex(
            r"\b(?:docker|podman)\s+(?:system|volume|builder|image|container)\s+prune\b[^\n;|&]*(?:\s--all\b|\s--volumes\b|\s-(?!-)[a-zA-Z]*a[a-zA-Z]*\b)",
            any_tokens=("prune",),
        ),
        "Pruning all container/volume/builder caches (`docker/podman ... prune -a/--all/--volumes`) requires explicit human confirmation (GEMINI.md Rule 12).",
    ),
    (
        _LazyRegex(
            r"\bchmod\b[^\n;|&]*(?:\s--recursive\b|\s-(?!-)[a-zA-Z]*R[a-zA-Z]*\b)[^\n;|&]*\b(?:0?777|a\+rwx)\b",
            any_tokens=("chmod",),
        ),
        "Recursive world-writable permission change (`chmod -R 777`) is a security risk and requires explicit human confirmation (GEMINI.md Rule 12).",
    ),
    (
        _LazyRegex(
            rf"(?:"
            rf"\b(?:curl|wget)\b[^\n|]*\|\s*{_CMD_WRAPPER_PREFIX}{_REMOTE_INTERPRETER_PAT}\b|"
            rf"(?:^|[;&|()\n`])\s*{_CMD_WRAPPER_PREFIX}(?:{_REMOTE_INTERPRETER_PAT}|source|\.)\b[^\n;|&]*(?:<\(|\$\()\s*(?:[^\s;|&]*/)?(?:curl|wget)\b"
            rf")",
            re.IGNORECASE,
            any_tokens=("curl", "wget"),
        ),
        "Executing remote scripts directly via a shell or language interpreter is forbidden by supply-chain policy (GEMINI.md Rule 12).",
    ),
    (
        _LazyRegex(
            r"\b(?:"
            r"(?:npx|bunx|uvx)(?:\.(?:exe|cmd|bat))?|"
            r"(?:pnpm|yarn)(?:\.(?:exe|cmd|bat))?\s+(?:--?[A-Za-z0-9_-]+(?:=\S+|\s+[^\s;|&\"'-]\S*)?\s+){0,6}dlx|"
            r"npm(?:\.(?:exe|cmd|bat))?\s+(?:--?[A-Za-z0-9_-]+(?:=\S+|\s+[^\s;|&\"'-]\S*)?\s+){0,6}(?:exec|x)|"
            r"bun(?:\.(?:exe|cmd|bat))?\s+(?:--?[A-Za-z0-9_-]+(?:=\S+|\s+[^\s;|&\"'-]\S*)?\s+){0,6}x|"
            r"uv(?:\.(?:exe|cmd|bat))?\s+(?:--?[A-Za-z0-9_-]+(?:=\S+|\s+[^\s;|&\"'-]\S*)?\s+){0,6}tool\s+(?:--?[A-Za-z0-9_-]+(?:=\S+)?\s+){0,4}run"
            r")\b(?:[^'\"\n;|&]|'[^']*'|\"(?:\\.|[^\"\\])*\")*@latest\b",
            re.IGNORECASE,
            any_tokens=("@latest",),
        ),
        "Executing unpinned `@latest` packages (`npx/bunx/npm exec/uvx @latest`) violates supply-chain pinning rules (GEMINI.md Rule 12).",
    ),
)

_RM_OR_MV_SEGMENT_RE = _LazyRegex(
    rf"(?:^|[;&|()\n`])\s*{_CMD_WRAPPER_PREFIX}(?:[^\s;|&`]*/)?(?P<verb>rm|mv)\b(?P<rest>[^\n;|&`]*)",
    any_tokens=("rm", "mv"),
)


def _detect_out_of_workspace_rm_or_mv(
    cmd: str,
    workspaces: Sequence[Path],
    effective_cwd: Optional[Path],
    artifact_dir: Optional[Path] = None,
) -> Optional[str]:
    """Detects recursive `rm` (`-r`/`-rf`/`--recursive`) or `mv` targeting paths outside active workspaces, `/tmp`, or active conversation `artifactDirectoryPath` (`mv` only)."""
    home_str = str(Path.home())
    base_dir = effective_cwd if effective_cwd is not None else (workspaces[0] if workspaces else _repo_root())
    allowed_roots: List[Path] = [
        Path("/tmp"),
        Path("/var/tmp"),
        Path(os.path.abspath("/tmp")),
        Path(os.path.abspath("/var/tmp")),
    ]
    env_tmp = os.environ.get("TMPDIR", "").strip()
    if env_tmp:
        allowed_roots.append(Path(os.path.abspath(env_tmp)))
    if workspaces:
        for ws in workspaces:
            allowed_roots.append(Path(os.path.abspath(ws)))
    if effective_cwd is not None:
        allowed_roots.append(Path(os.path.abspath(effective_cwd)))
    if not workspaces and effective_cwd is None:
        allowed_roots.append(Path(os.path.abspath(_repo_root())))

    allowed_resolved_roots: List[Path] = []
    for r in allowed_roots:
        allowed_resolved_roots.append(r)
        try:
            rr = r.resolve()
            if rr not in allowed_resolved_roots:
                allowed_resolved_roots.append(rr)
        except (OSError, RuntimeError):
            pass

    for m in _RM_OR_MV_SEGMENT_RE.finditer(cmd):
        verb = m.group("verb")
        rest = m.group("rest").strip()
        if not rest:
            continue
        raw_tokens = [tok.strip("'\"") for tok in re.findall(r"'[^']*'|\"(?:\\.|[^\"\\])*\"|\S+", rest)]
        is_recursive_rm = False
        pos_args: List[str] = []
        after_ddash = False
        expect_target_dir = False
        for tok in raw_tokens:
            if not tok or re.match(r"^\d*>{1,2}", tok) or tok in ("2>&1", ">/dev/null", "2>/dev/null"):
                continue
            if expect_target_dir:
                pos_args.append(tok.strip("'\""))
                expect_target_dir = False
                continue
            if not after_ddash and tok == "--":
                after_ddash = True
                continue
            if not after_ddash and tok.startswith("-") and len(tok) > 1:
                if tok == "--recursive" or (
                    tok.startswith("--recursive=")
                    and tok.split("=", 1)[1].strip("'\"").lower() not in ("never", "no", "false", "0")
                ):
                    is_recursive_rm = True
                elif not tok.startswith("--") and ("r" in tok[1:] or "R" in tok[1:]):
                    is_recursive_rm = True
                if tok in ("-t", "--target-directory"):
                    expect_target_dir = True
                elif tok.startswith("--target-directory="):
                    td_val = tok.split("=", 1)[1].strip("'\"")
                    if td_val:
                        pos_args.append(td_val)
                elif tok.startswith("-t") and len(tok) > 2:
                    pos_args.append(tok[2:].strip("'\""))
                continue
            pos_args.append(tok)

        if verb == "rm" and not is_recursive_rm:
            continue
        if not pos_args:
            continue

        for arg in pos_args:
            norm_arg = arg.replace("${HOME}", home_str).replace("$HOME", home_str)
            unresolved_tilde = False
            if norm_arg == "~" or norm_arg.startswith(("~/", "~\\")):
                norm_arg = home_str + norm_arg[1:]
            elif norm_arg.startswith("~"):
                expanded_u = os.path.expanduser(norm_arg)
                if expanded_u.startswith("~"):
                    unresolved_tilde = True
                else:
                    norm_arg = expanded_u
            if norm_arg.startswith("$") or (norm_arg.startswith("%") and norm_arg.endswith("%")):
                continue
            if norm_arg in ("/dev/null", "NUL", "nul"):
                continue
            if unresolved_tilde:
                within_allowed = False
            else:
                norm_slashes = norm_arg.replace("\\", "/")
                is_win_drive = bool(re.match(r"^[A-Za-z]:/", norm_slashes))
                is_abs_like = norm_slashes.startswith("/") or is_win_drive or Path(norm_arg).is_absolute()
                if is_win_drive and os.name != "nt":
                    within_allowed = False
                else:
                    cand_raw = Path(norm_slashes) if is_abs_like else (base_dir / norm_slashes)
                    cand_abs = Path(os.path.abspath(cand_raw))
                    try:
                        cand_res = cand_abs.resolve()
                    except (OSError, RuntimeError):
                        cand_res = cand_abs
                    if not is_abs_like and ".." not in norm_slashes.split("/"):
                        within_allowed = any(is_within(cand_res, root) for root in allowed_resolved_roots)
                    else:
                        within_allowed = any(is_within(cand_abs, root) for root in allowed_roots) and any(
                            is_within(cand_res, root) for root in allowed_resolved_roots
                        )
                    if not within_allowed and verb == "mv" and artifact_dir is not None:
                        within_allowed = _ptu._is_path_strictly_within_dir(norm_arg, artifact_dir, base_dir=base_dir)
            if not within_allowed:
                if verb == "rm":
                    return (
                        f"High-risk recursive deletion (`rm -rf {arg}`) targeting path outside the active "
                        "workspace requires explicit human confirmation (GEMINI.md Rule 12)."
                    )
                return (
                    f"Moving files (`mv` targeting `{arg}`) outside the active workspace requires explicit "
                    "human confirmation (GEMINI.md Rule 12)."
                )
    return None

_EXACT_NPM_VER_RE = _LazyRegex(r"^(?:\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?|[0-9a-fA-F]{40})$")

_EXACT_PY_PIN_RE = _LazyRegex(r"(?:==\s*\d+\.\d+(?:\.\d+)?[0-9A-Za-z._+-]*|@\s*git\+[^\s@]+@[0-9a-fA-F]{40})$")

_NPX_SEGMENT_RE = _LazyRegex(
    rf"(?:^|[;&|()\n`])\s*{_CMD_WRAPPER_PREFIX}"
    r"(?:[^\s;|&`]*/)?(?P<runner>(?:npx|bunx|uvx)(?:\.(?:exe|cmd|bat))?|(?:pnpm|yarn)(?:\.(?:exe|cmd|bat))?\s+dlx|npm(?:\.(?:exe|cmd|bat))?\s+(?:exec|x)|bun(?:\.(?:exe|cmd|bat))?\s+x|uv(?:\.(?:exe|cmd|bat))?\s+tool\s+run|pipx(?:\.(?:exe|cmd|bat))?\s+run)\b(?P<rest>[^\n;|&`]*)",
    re.IGNORECASE,
    any_tokens=("npx", "bunx", "pnpm", "yarn", "npm", "bun", "uvx", "uv", "pipx"),
)

def _is_pinned_npm_spec(spec: str) -> bool:
    s = spec.strip().strip("'\"")
    if not s:
        return False
    if s.startswith(("./", "../", "/", "~/")) or s.startswith("file:"):
        return True
    if s.startswith("@"):
        slash_idx = s.find("/")
        if slash_idx == -1:
            return False
        at_idx = s.find("@", slash_idx + 1)
        if at_idx == -1:
            return False
        ver = s[at_idx + 1 :]
    else:
        if "@" not in s:
            return False
        ver = s.split("@", 1)[1]
    return bool(_EXACT_NPM_VER_RE.match(ver))

def _is_pinned_py_spec(spec: str) -> bool:
    s = spec.strip().strip("'\"")
    if not s:
        return False
    if s.startswith(("./", "../", "/", "~/")):
        return True
    if "," in s:
        return False
    return bool(_EXACT_PY_PIN_RE.search(s))

def _detect_unpinned_package_exec(cmd: str, _depth: int = 0) -> Optional[str]:
    """Detects unpinned remote package execution (`npx`, `npm exec`/`x`, `bunx`/`bun x`, `pnpm`/`yarn dlx`, `uvx`/`uv tool run`, `pipx run`)."""
    low = cmd.lower()
    if not any(tok in low for tok in _FlightShellClassifier._UNPINNED_RUNNER_HINT_TOKENS):
        return None
    if _depth < 3:
        for sub_payload in _extract_dollar_paren_payloads(cmd):
            hit = _detect_unpinned_package_exec(sub_payload, _depth + 1)
            if hit:
                return hit

    def _skip_leading(tokens: List[str], start: int) -> int:
        i = start
        while i < len(tokens) and tokens[i].startswith("-"):
            if tokens[i] in _FlightShellClassifier._UNPINNED_LEADING_VAL_FLAGS and i + 1 < len(tokens):
                i += 2
            else:
                i += 1
        return i

    segs = _FlightShellClassifier._split_shlex_segments(cmd)
    if segs is not None:
        for seg_toks in segs:
            verb, args = _FlightShellClassifier._strip_env_and_wrappers(seg_toks)
            if not verb:
                continue
            exe = verb.replace("\\", "/").rsplit("/", 1)[-1].lower()
            for suf in (".exe", ".cmd", ".bat"):
                if exe.endswith(suf) and len(exe) > len(suf):
                    exe = exe[: -len(suf)]
                    break
            runner = ""
            kind = ""
            rest_toks: List[str] = []
            if exe in ("npx", "bunx"):
                runner, kind, rest_toks = exe, "npm", args
            elif exe in ("pnpm", "yarn"):
                sub_i = _skip_leading(args, 0)
                if sub_i < len(args) and args[sub_i].lower() == "dlx":
                    runner, kind, rest_toks = f"{exe} dlx", "npm", args[sub_i + 1 :]
            elif exe == "npm":
                sub_i = _skip_leading(args, 0)
                if sub_i < len(args) and args[sub_i].lower() in ("exec", "x"):
                    runner, kind, rest_toks = f"npm {args[sub_i].lower()}", "npm", args[sub_i + 1 :]
            elif exe == "bun":
                sub_i = _skip_leading(args, 0)
                if sub_i < len(args) and args[sub_i].lower() == "x":
                    runner, kind, rest_toks = "bun x", "npm", args[sub_i + 1 :]
            elif exe == "uvx":
                runner, kind, rest_toks = "uvx", "py", args
            elif exe == "uv":
                sub_i = _skip_leading(args, 0)
                if sub_i < len(args) and args[sub_i].lower() == "tool":
                    run_i = _skip_leading(args, sub_i + 1)
                    if run_i < len(args) and args[run_i].lower() == "run":
                        runner, kind, rest_toks = "uv tool run", "py", args[run_i + 1 :]
            elif exe == "pipx":
                sub_i = _skip_leading(args, 0)
                if sub_i < len(args) and args[sub_i].lower() == "run":
                    runner, kind, rest_toks = "pipx run", "py", args[sub_i + 1 :]
            if runner:
                hit = _FlightShellClassifier._inspect_runner_argv_unpinned(runner, kind, rest_toks)
                if hit:
                    return hit
        return None

    # Fallback regex path for malformed/unclosed shell quotes
    for m in _NPX_SEGMENT_RE.finditer(cmd):
        runner = re.sub(r"\.(?:exe|cmd|bat)\b", "", re.sub(r"\s+", " ", m.group("runner").strip().lower()))
        rest = m.group("rest").strip()
        if not rest:
            continue
        raw_tokens = [tok.strip("'\"") for tok in re.findall(r"'[^']*'|\"(?:\\.|[^\"\\])*\"|\S+", rest)]
        kind = "npm" if runner in ("npx", "bunx", "pnpm dlx", "yarn dlx", "npm exec", "npm x", "bun x") else "py"
        hit = _FlightShellClassifier._inspect_runner_argv_unpinned(runner, kind, raw_tokens)
        if hit:
            return hit
    return None

_SIMPLE_VAR_ASSIGN_RE = _LazyRegex(
    r"(?:^|[;&|()\n\s])([A-Za-z_][A-Za-z0-9_]*)=(?:'([^']*)'|\"((?:[^\"\\\n]|\\.)*)\"|([^\s;|&'\"()]+))",
    any_tokens=("=",),
)

def _expand_simple_shell_vars(cmd: str) -> str:
    """Expands simple shell variable assignments (`D=...; ... "$D/..."`) within a command string."""
    if "$" not in cmd or "=" not in cmd:
        return cmd
    var_map: Dict[str, str] = {}
    for m in _SIMPLE_VAR_ASSIGN_RE.finditer(cmd):
        name = m.group(1)
        if name in ("HOME", "PATH", "PWD", "OLDPWD", "IFS"):
            continue
        val = m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else (m.group(4) or ""))
        if val:
            var_map[name] = val
    if not var_map:
        return cmd
    return _SkillAndCredShellGuard._expand_var_map(cmd, var_map)

class _ShellLex:
    """Shared fail-closed shell quote, heredoc, here-string, and command-position verb primitives."""

    HERE_STRING_EXTRACT_RE = _LazyRegex(
        r"(?:"
        r"(?:[^\s;|&`()'\"/]*/)?(?:ba|z|da|k|a)?sh(?:\.exe)?\b[^\n;|&`]*?<<<\s*(?:'([^']*)'|\"((?:\\.|[^\"\\])*)\"|([^\s;|&`()]+))"
        r"|<<<\s*(?:'([^']*)'|\"((?:\\.|[^\"\\])*)\"|([^\s;|&`()]+))\s+[^\n;|&`]*?(?:[^\s;|&`()'\"/]*/)?(?:ba|z|da|k|a)?sh(?:\.exe)?\b"
        r")",
        re.IGNORECASE,
        any_tokens=("<<<",),
    )
    ENV_SPLIT_STRING_EXTRACT_RE = _LazyRegex(
        r"\benv\b[^\n;|&`]*?\s(?:-S\s*|--split-string(?:=|\s+))(?:'([^']*)'|\"((?:\\.|[^\"\\])*)\")",
        re.IGNORECASE,
        any_tokens=("env",),
    )
    EXACT_FILE_GLOB_TARGETS = frozenset({"install.py", "./install.py"})
    SAFE_NON_SHELL_HEREDOC_LINE_RE = _LazyRegex(
        r"^\s*(?:[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|\"(?:\\.|[^\"\\])*\"|[^\s;|&`()'\"\\]|\\.)*\s+)*"
        r"(?:[^\s;|&`()'\"$<>]*/)?(?:python3?(?:\.\d+)?|py|cat|node|nodejs|bun|ruby|perl|php|lua|tee)(?:\.exe)?"
        r"(?:\s+[^\s;|&`(){}$<>]+)*\s*<<-?\s*[^\n;|&`(){}$]+\s*$",
        re.IGNORECASE,
        any_tokens=("<<",),
    )
    VERB_MASK_SEP_RE = _LazyRegex(r"[;&|(){}`\r\n]")
    QUOTED_MUTATING_VERB_END_RE = _LazyRegex(
        r"[/\\](?:(?:rm|mv|cp|chmod|chattr|chown|tee|touch|mkdir|rmdir|ln|install|rsync|tar|dd|truncate|shred|patch|unzip|unlink|git)"
        r"|git-(?:rm|mv|apply|checkout|restore|reset|clean|clone))(?:\.(?:exe|bat|cmd|com))?$",
        re.IGNORECASE,
    )
    VERB_PREFIX_ITEM = (
        rf"(?:{_SINGLE_WRAPPER_PAT}"
        r"|[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|\"(?:\\.|[^\"\\])*\"|[^\s;|&`()'\"\\]|\\.)*"
        r"|!|[0-9]*[<>]{1,2}&?[^\s;|&`()'\"]+)"
    )
    VERB_CMD_START = (
        rf"(?:^|[;&|(){{}}\n`]|(?<![^\s;&|(){{}}\n`])(?:then|do|else|elif|if|while|until|coproc)(?=\s))"
        rf"\s*(?:{VERB_PREFIX_ITEM}\s+)*(?:[^\s;|&`()'\"]*[/\\]|\"[^\"\n;|&`]*[/\\]|'[^'\n;|&`]*[/\\])?"
    )
    MUTATING_VERB_CMD_PAT = (
        rf"{VERB_CMD_START}(?:"
        r"(?:rm|mv|cp|chmod|chattr|chown|tee|touch|mkdir|rmdir|ln|install|rsync|tar|dd|truncate|shred|patch|unzip|unlink)"
        r"(?:\.(?:exe|bat|cmd|com|EXE|BAT|CMD|COM))?(?=$|[\s;|&`()'\">=<])"
        r"|git-(?:rm|mv|apply|checkout|restore|reset|clean|clone)(?:\.(?:exe|EXE))?\b"
        rf"|git(?:\.(?:exe|EXE))?{_GIT_GLOBAL_OPTS}\s+(?:clone|apply|checkout|restore|reset|clean|rm|mv)\b)"
    )

    @staticmethod
    def find_closed_quote_end(text: str, pos: int) -> Optional[Tuple[int, int]]:
        """Locates closing delimiter of `$'...'`, `'...'`, or `"..."` at `pos`, failing closed on unclosed or Windows drive `\\"`."""
        n = len(text)
        if pos >= n:
            return None
        ch = text[pos]
        if ch == "$" and pos + 1 < n and text[pos + 1] == "'":
            j = pos + 2
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if text[j] == "'":
                    return (pos + 2, j)
                j += 1
            return None
        if ch == "'":
            j = text.find("'", pos + 1)
            return (pos + 1, j) if j != -1 else None
        if ch == '"':
            j = pos + 1
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    if text[j + 1] == '"' and re.match(r"^[A-Za-z]:[/\\]", text[pos + 1 : j + 1]):
                        return None
                    j += 2
                    continue
                if text[j] == '"':
                    return (pos + 1, j)
                j += 1
            return None
        return None

    @classmethod
    def parse_heredoc_header(cls, text: str, pos: int) -> Optional[Tuple[int, bool, str]]:
        """Parses POSIX `<<`/`<<-` header with composite unquoted/quoted/escaped delimiters."""
        n = len(text)
        if pos + 2 > n or text[pos : pos + 2] != "<<" or (pos + 2 < n and text[pos + 2] == "<"):
            return None
        j = pos + 2
        strip_tabs = False
        if j < n and text[j] == "-":
            strip_tabs = True
            j += 1
        while j < n and text[j] in (" ", "\t"):
            j += 1
        if j >= n:
            return None
        delim_chars: List[str] = []
        stop_chars = " \t\r\n;|&()<>"
        while j < n and text[j] not in stop_chars:
            c = text[j]
            if c == "\\" and j + 1 < n and text[j + 1] not in ("\n", "\r"):
                delim_chars.append(text[j + 1])
                j += 2
                continue
            if c in ("'", '"') or (c == "$" and j + 1 < n and text[j + 1] == "'"):
                qres = cls.find_closed_quote_end(text, j)
                if qres is None:
                    return None
                q_inner, q_close = qres
                delim_chars.append(text[q_inner:q_close])
                j = q_close + 1
                continue
            delim_chars.append(c)
            j += 1
        delim = "".join(delim_chars)
        if not delim or "\n" in delim or "\r" in delim:
            return None
        return (j, strip_tabs, delim)

    @staticmethod
    def find_heredoc_body_end(text: str, body_start: int, strip_tabs: bool, delim: str) -> Optional[int]:
        """Returns offset past closing heredoc delimiter line, or `None` if unterminated (fail-closed)."""
        n = len(text)
        i = body_start
        while i < n:
            nl = text.find("\n", i)
            line_end = n if nl == -1 else nl
            cmp_line = text[i:line_end].rstrip("\r")
            if strip_tabs:
                cmp_line = cmp_line.lstrip("\t")
            nxt = (nl + 1) if nl != -1 else n
            if cmp_line == delim:
                return nxt
            i = nxt
        return None

    @classmethod
    def scrub_quotes_for_mutation_indicator(cls, text: str) -> str:
        """Replaces closed quoted spans while skipping heredoc bodies verbatim and preserving quoted mutating-verb paths."""
        if not any(q in text for q in ("'", '"')):
            return text
        out: List[str] = []
        pending_hd: List[Tuple[bool, str]] = []
        n = len(text)
        i = 0
        arith_depth = 0
        while i < n:
            ch = text[i]
            if ch == "\n":
                out.append(ch)
                i += 1
                if pending_hd:
                    cur_pending = pending_hd
                    pending_hd = []
                    scan_pos = i
                    all_closed = True
                    for strip_t, delim in cur_pending:
                        end_pos = cls.find_heredoc_body_end(text, scan_pos, strip_t, delim)
                        if end_pos is None:
                            all_closed = False
                            break
                        scan_pos = end_pos
                    if all_closed:
                        out.append(text[i:scan_pos])
                        i = scan_pos
                continue
            if ch == "\\" and i + 1 < n:
                out.append(text[i : i + 2])
                i += 2
                continue
            if text[i : i + 3] == "$((" or (ch == "(" and i + 1 < n and text[i + 1] == "("):
                arith_depth += 1
                step = 3 if text[i : i + 3] == "$((" else 2
                out.append(text[i : i + step])
                i += step
                continue
            if arith_depth > 0 and ch == ")" and i + 1 < n and text[i + 1] == ")":
                arith_depth -= 1
                out.append("))")
                i += 2
                continue
            if arith_depth == 0 and ch == "<" and i + 1 < n and text[i + 1] == "<" and not (i + 2 < n and text[i + 2] == "<"):
                parsed_hd = cls.parse_heredoc_header(text, i)
                if parsed_hd is not None:
                    hd_end, strip_t, delim_val = parsed_hd
                    pending_hd.append((strip_t, delim_val))
                    out.append(text[i:hd_end])
                    i = hd_end
                    continue
            if ch in ("'", '"') or (ch == "$" and i + 1 < n and text[i + 1] == "'"):
                qres = cls.find_closed_quote_end(text, i)
                if qres is None:
                    out.append(text[i:])
                    break
                q_inner, q_close = qres
                inner = text[q_inner:q_close]
                if cls.QUOTED_MUTATING_VERB_END_RE.search(inner):
                    out.append(text[i : q_close + 1])
                else:
                    out.append('"__QUOTED__"' if ch != "$" else "$'__QUOTED__'")
                i = q_close + 1
                continue
            out.append(ch)
            i += 1
        return "".join(out)


def _normalize_governance_globs(
    cmd: str,
    *,
    return_variants: bool = False,
    admin_variants: bool = False,
) -> Any:
    """
    Canonicalizes wildcard-obfuscated governance path prefixes, Guard/Porter launchers, and root installer globs.
    Returns `str` by default; `return_variants=True` returns all multi-match glob candidates;
    `admin_variants=True` returns `[masked, *expanded_glob_variants]` for Rule 12 checks.
    """
    if admin_variants:
        masked = _mask_quoted_operators(cmd)
        out_variants: List[str] = [masked]
        expanded = _normalize_shell_paths(_unquote_single_tokens(_expand_simple_shell_vars(masked)))
        for v in _normalize_governance_globs(expanded, return_variants=True):
            if v not in out_variants:
                out_variants.append(v)
        return out_variants

    out = re.sub(r"(?:~|\$HOME|\$\{HOME\})/\.gem[^\s;|&'\"/]*/conf[^\s;|&'\"/]*", "~/.gemini/config", cmd)
    out = re.sub(
        r"(?:~|\$HOME|\$\{HOME\})/\.gem[^\s;|&'\"/]*/(GEMINI|AGENTS)\.md\b",
        r"~/.gemini/\1.md",
        out,
        flags=re.IGNORECASE,
    )
    out = re.sub(
        r"(?:~|\$HOME|\$\{HOME\})/\.local/(state|share)/plumb[^\s;|&'\"/]*",
        r"~/.local/\1/plumbwork",
        out,
    )
    out = re.sub(r"(?:~|\$HOME|\$\{HOME\})/\.local/bin/plumb-p[^\s;|&'\"/]*", "~/.local/bin/plumb-porter", out)
    out = re.sub(r"(?:~|\$HOME|\$\{HOME\})/\.local/bin/plumb-g[^\s;|&'\"/]*", "~/.local/bin/plumb-guard", out)
    out = re.sub(r"(?:~|\$HOME|\$\{HOME\})/\.local/bin/por\?ter|(?:~|\$HOME|\$\{HOME\})/\.local/bin/por\*[^\s;|&'\"/]*", "~/.local/bin/porter", out)
    out = re.sub(r"/usr/bin/plumb-p[^\s;|&'\"/]*", "/usr/bin/plumb-porter", out)
    out = re.sub(r"/usr/bin/plumb-g[^\s;|&'\"/]*", "/usr/bin/plumb-guard", out)
    out = re.sub(r"/usr/share/plumb[^\s;|&'\"/]*", "/usr/share/plumbwork", out)
    out = re.sub(r"/usr/lib/plumb[^\s;|&'\"/]*", "/usr/lib/plumb-guard", out)

    if not any(ch in out for ch in "*?["):
        return [out] if return_variants else out

    import fnmatch

    match_fn = fnmatch.fnmatch if os.name == "nt" else fnmatch.fnmatchcase
    home_str = Path.home().as_posix().rstrip("/")
    raw_targets: List[str] = [
        "~/.gemini/config",
        "~/.gemini/GEMINI.md",
        "~/.gemini/AGENTS.md",
        "~/.local/state/plumbwork",
        "~/.local/share/plumbwork",
        "~/.local/bin/plumb-guard",
        "~/.local/bin/plumb-porter",
        "~/.local/bin/porter",
        "/usr/bin/plumb-guard",
        "/usr/bin/plumb-porter",
        "/usr/lib/plumb-guard",
        "install.py",
        "./install.py",
    ]
    if home_str:
        raw_targets.extend([
            f"{home_str}/.gemini/config",
            f"{home_str}/.gemini/GEMINI.md",
            f"{home_str}/.gemini/AGENTS.md",
            f"{home_str}/.local/state/plumbwork",
            f"{home_str}/.local/share/plumbwork",
            f"{home_str}/.local/bin/plumb-guard",
            f"{home_str}/.local/bin/plumb-porter",
            f"{home_str}/.local/bin/porter",
        ])
    for dyn in (
        *_ptu._config_root_candidates(),
        *_ptu._state_root_candidates(),
        data_dir(),
        *share_dir_candidates(),
        windows_launcher_dir(),
        *_ptu._custom_enforced_governance_roots(),
    ):
        s_posix = Path(dyn).as_posix().rstrip("/")
        if s_posix:
            raw_targets.append(s_posix)
    concrete_targets = list(dict.fromkeys(raw_targets))

    _prefix_re = re.compile(r"^((?:[0-9&]?>>?\|?|<)|[A-Za-z_][A-Za-z0-9_]*=)(.+)$")
    alt_variants: List[str] = []

    def _match_token_candidates(tok: str) -> List[str]:
        if not any(ch in tok for ch in "*?["):
            return [tok]
        prefix = ""
        body = tok
        pm = _prefix_re.match(body)
        if pm:
            prefix, body = pm.group(1), pm.group(2)
            if not any(ch in body for ch in "*?["):
                return [tok]
        norm_tok = re.sub(r"^(?:\$\{HOME\}|\$HOME)(?=[/\\]|$)", "~", body).replace("\\", "/")
        parts = norm_tok.split("/")
        matches: List[str] = []
        for cand in concrete_targets:
            c_parts = cand.split("/")
            if cand in _ShellLex.EXACT_FILE_GLOB_TARGETS:
                if len(parts) != len(c_parts):
                    continue
                if len(parts) == 1 and parts[0] in ("*", "?", "**"):
                    continue
            elif len(parts) < len(c_parts):
                continue
            if c_parts[0] in (".", "~", "") and parts[0] != c_parts[0]:
                continue
            if all(match_fn(cp, tp) for cp, tp in zip(c_parts, parts[: len(c_parts)])):
                tail = parts[len(c_parts) :]
                rewritten = prefix + cand + ("/" + "/".join(tail) if tail else "")
                if rewritten not in matches:
                    matches.append(rewritten)
        return matches or [tok]

    def _iter_unquoted_glob_tokens(text: str) -> List[Tuple[int, int, str]]:
        """Yields glob-eligible shell tokens outside closed non-substituting quotes, comments, and proven non-shell heredoc bodies."""
        toks: List[Tuple[int, int, str]] = []
        pending_hd: List[Tuple[bool, str]] = []
        n = len(text)
        i = 0
        line_start = 0
        arith_depth = 0
        word_delims = " \t\r\n;|&()"
        while i < n:
            ch = text[i]
            if ch == "\n":
                header_line = text[line_start:i]
                i += 1
                if pending_hd:
                    can_skip_hd = (
                        len(pending_hd) <= 8
                        and bool(_ShellLex.SAFE_NON_SHELL_HEREDOC_LINE_RE.match(header_line))
                    )
                    cur_pending = pending_hd
                    pending_hd = []
                    if can_skip_hd:
                        scan_pos = i
                        all_closed = True
                        for strip_t, delim in cur_pending:
                            end_pos = _ShellLex.find_heredoc_body_end(text, scan_pos, strip_t, delim)
                            if end_pos is None:
                                all_closed = False
                                break
                            scan_pos = end_pos
                        if all_closed:
                            i = scan_pos
                line_start = i
                continue
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "#" and (i == 0 or text[i - 1] in " \t\r\n;|&()"):
                nl = text.find("\n", i)
                i = n if nl == -1 else nl
                continue
            if text[i : i + 3] == "$((" or (ch == "(" and i + 1 < n and text[i + 1] == "("):
                arith_depth += 1
                i += 3 if text[i : i + 3] == "$((" else 2
                continue
            if arith_depth > 0 and ch == ")" and i + 1 < n and text[i + 1] == ")":
                arith_depth -= 1
                i += 2
                continue
            if arith_depth == 0 and ch == "<" and i + 1 < n and text[i + 1] == "<" and not (i + 2 < n and text[i + 2] == "<"):
                parsed_hd = _ShellLex.parse_heredoc_header(text, i)
                if parsed_hd is not None:
                    hd_end, strip_t, delim_val = parsed_hd
                    pending_hd.append((strip_t, delim_val))
                    i = hd_end
                    continue
            if ch in word_delims:
                i += 1
                continue
            # Scan one contiguous shell word; handle pure quoted spans, `"$(...)"` substitutions, and adjacent quote+glob words (`$'install.p'*`)
            w_start = i
            unq_parts: List[str] = []
            has_unquoted_glob = False
            saw_unclosed = False
            saw_dq_subst = False
            while i < n and text[i] not in word_delims:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    unq_parts.append(text[i + 1])
                    i += 2
                    continue
                if c in ("'", '"') or (c == "$" and i + 1 < n and text[i + 1] == "'"):
                    qres = _ShellLex.find_closed_quote_end(text, i)
                    if qres is None:
                        saw_unclosed = True
                        i += 2 if c == "$" else 1
                        break
                    q_inner, q_close = qres
                    inner_txt = text[q_inner:q_close]
                    if c == '"' and ("$(" in inner_txt or "`" in inner_txt):
                        saw_dq_subst = True
                        # Recurse on inner command-substitution content at original offsets
                        for sub_s, sub_e, sub_t in _iter_unquoted_glob_tokens(inner_txt):
                            toks.append((q_inner + sub_s, q_inner + sub_e, sub_t))
                    else:
                        unq_parts.append(inner_txt)
                    i = q_close + 1
                    continue
                if c in "*?[":
                    has_unquoted_glob = True
                unq_parts.append(c)
                i += 1
            if not saw_unclosed and not saw_dq_subst and has_unquoted_glob:
                toks.append((w_start, i, "".join(unq_parts)))
        return toks

    token_matches: List[Tuple[int, int, List[str]]] = []
    for s_pos, e_pos, raw_tok in _iter_unquoted_glob_tokens(out):
        cands = _match_token_candidates(raw_tok)
        if cands[0] != raw_tok or len(cands) > 1:
            token_matches.append((s_pos, e_pos, cands))

    if not token_matches:
        return [out] if return_variants else out

    def _apply_choice(choice_fn: Callable[[int, List[str]], str]) -> str:
        pieces: List[str] = []
        cursor = 0
        for idx, (s_pos, e_pos, cands) in enumerate(token_matches):
            pieces.append(out[cursor:s_pos])
            pieces.append(choice_fn(idx, cands))
            cursor = e_pos
        pieces.append(out[cursor:])
        return "".join(pieces)

    primary = _apply_choice(lambda _i, cands: cands[0])
    if not return_variants:
        return primary
    alt_variants.append(primary)
    for idx, (_s, _e, cands) in enumerate(token_matches):
        if len(cands) <= 1:
            continue
        for alt in cands[1:4]:
            v = _apply_choice(lambda j, cs, target_idx=idx, target_val=alt: target_val if j == target_idx else cs[0])
            if v not in alt_variants:
                alt_variants.append(v)
            if len(alt_variants) >= 6:
                break
        if len(alt_variants) >= 6:
            break
    return alt_variants

_SHELL_MUTATION_INDICATOR_RE = _LazyRegex(
    r"(?:"
    r">{1,2}\|?|"
    rf"{_ShellLex.MUTATING_VERB_CMD_PAT}|"
    r"\bfind\b[^\n;|&]*\s-(?:delete|exec|execdir|ok)\b|"
    r"\bsed(?:\.(?:exe|EXE))?\b[^\n;|&]*(?:\s-(?:[A-Za-z]*[if]\S*|-(?:in-place|file)(?:=\S*)?)\b|(?:\s-e\s*|\s--expression=)(?:[^\s;|&]*[;{\n])?[wW]\S|\s[wW](?:\.|~|/)\S)|"
    r"\bcurl(?:\.(?:exe|EXE))?\b[^\n;|&]*(?:\s['\"]?-[A-Za-z]*[oO]\S*|\s['\"]?--(?:output|output-dir|remote-name|remote-name-all)(?:=|\s|$))|"
    r"\bwget(?:\.(?:exe|EXE))?\b(?:[^\n;|&]*(?:\s['\"]?-(?:[A-Za-z]*P\S*|-directory-prefix(?:=|\s))|\s['\"]?-[A-Za-z]*O\s*(?!-(?:$|\s|[;&|]))\S+|\s['\"]?--output-document(?:=|\s)(?!-(?:$|\s|[;&|]))\S+)|(?![^\n;|&]*(?:\s-[A-Za-z]*O\s*-(?:$|\s|[;&|])|\s--output-document(?:=|\s)-(?:$|\s|[;&|])|\s--spider\b)))|"
    r"\b(?:python3?(?:\.\d+)?|py|node|nodejs|deno|bun|ruby|perl|php|lua)(?:\.(?:exe|EXE))?\b[^\n;|&]*(?:\s-(?:[A-Za-z0-9]*[ce]\S*|[A-Za-z0-9]*i\S*|p[ie]\S*|[A-Za-z0-9]*m\s*(?!(?:unittest|pytest|py_compile|mypy|ruff|flake8|doctest|ast|tokenize|dis)\b(?![^\n;|&]*(?:\s[\"']?(?:-o(?:\b|\S)|--(?:outfile|output-file|output|log-file|override-ini|config|config-file|settings-path|junitxml|junit-xml|html|html-report|xml-report|txt-report|cobertura-xml-report|linecoverage-report|linecount-report|lineprecision-report|any-exprs-report|xslt-html-report|xslt-txt-report|cov-report|shadow-file|cache-dir|resultlog|basetemp)(?:=|\s)|--(?:fix(?:-[a-z]+)?|add-noqa)\b)|\s[\"']?format\b)))\S+)|<<)|"
    r"\b(?:node|nodejs|bun)(?:\.(?:exe|EXE))?\b[^\n;|&]*\s['\"]?-(?:-(?:eval|print)(?:=|\s|$)|(?:r|-(?:require|import|preload|loader))(?=\s|=))|"
    r"\b(?:node|nodejs|bun)(?:\.(?:exe|EXE))?\b(?:\s+(?:-[^\s;|&]+|module|commonjs))*\s+['\"]?-[A-Za-z0-9]*p(?=\s|['\"]|$)|"
    r"\|\s*(?:[A-Za-z0-9_.=/-]+\s+)*(?:python3?(?:\.\d+)?|py|node|nodejs|deno|bun|ruby|perl|php|lua|(?:ba|z|da|k)?sh)(?:\.(?:exe|EXE))?\b"
    r")"
)

_BENIGN_FD_NULL_AT_SEP_RE = _LazyRegex(
    r"(?:[012]?>{1,2}\|?\s*(?:/dev/null|'/dev/null'|\"/dev/null\")"
    r"|&>{1,2}\s*(?:/dev/null|'/dev/null'|\"/dev/null\")"
    r"|[012]?>&\s*[012-]"
    r"|[012]?<&\s*[012-])"
    r"(?=$|[\s;&|()<>])"
)

_BENIGN_FD_NULL_AT_BARE_RE = _LazyRegex(
    r"(?:>{1,2}\|?\s*(?:/dev/null|'/dev/null'|\"/dev/null\")"
    r"|&>{1,2}\s*(?:/dev/null|'/dev/null'|\"/dev/null\")"
    r"|>&\s*[012-]"
    r"|<&\s*[012-])"
    r"(?=$|[\s;&|()<>])"
)

def _strip_benign_fd_null_redirections(text: str) -> str:
    """
    Removes unquoted harmless FD/null-sink redirections (`2>/dev/null`, `>/dev/null`, `1>/dev/null`,
    `&>/dev/null`, `2>&1`, `1>&2`, `>&2`, `<&0`) outside quotes while preserving real file
    redirections (`> file`, `>> file`, `2> file`, `>| file`) and quoted strings intact.
    """
    if not text or (">" not in text and "<" not in text):
        return text
    out: List[str] = []
    n = len(text)
    i = 0
    mode = ""
    while i < n:
        ch = text[i]
        if not mode:
            if ch == "\\" and i + 1 < n:
                out.append(text[i : i + 2])
                i += 2
                continue
            if ch in ("0", "1", "2", ">", "<", "&"):
                prev = text[i - 1] if i > 0 else ""
                m = None
                if i == 0 or prev in " \t\n\r;&|()":
                    m = _BENIGN_FD_NULL_AT_SEP_RE.match(text, i)
                elif ch in (">", "<", "&") and prev not in "><0123456789&":
                    m = _BENIGN_FD_NULL_AT_BARE_RE.match(text, i)
                if m is not None:
                    out.append(" ")
                    i = m.end()
                    continue
            if ch == "$" and i + 1 < n and text[i + 1] == "'":
                mode = "$'"
                out.append("$'")
                i += 2
                continue
            if ch in ("'", '"'):
                mode = ch
            out.append(ch)
            i += 1
        elif mode == "$'":
            if ch == "\\" and i + 1 < n:
                out.append(text[i : i + 2])
                i += 2
                continue
            out.append(ch)
            if ch == "'":
                mode = ""
            i += 1
        elif mode == "'":
            out.append(ch)
            if ch == "'":
                mode = ""
            i += 1
        else:
            if ch == "\\" and i + 1 < n:
                out.append(text[i : i + 2])
                i += 2
                continue
            out.append(ch)
            if ch == '"':
                mode = ""
            i += 1
    return "".join(out)

_SHELL_DOTDOT_TOKEN_RE = _LazyRegex(r"(?:^|[\s/'\"=])\.\.(?:$|[\s/'\";&|()])", any_tokens=("..",))

@functools.lru_cache(maxsize=256)
def _compiled_cfg_subdir_patterns(root: str) -> Tuple[Tuple[re.Pattern[str], str], ...]:
    sep = r"(?:[/\\]|\\\\)+"
    seg_end = r"(?=[/\\]|\\\\|[\s;|&'\"(),]|$)"
    gov_segs = "|".join(re.escape(seg) for seg in sorted(_ptu._PLUGIN_GOVERNANCE_SEGMENTS, key=len, reverse=True))
    exec_sfxs = "|".join(
        re.escape(sfx.lstrip(".")) for sfx in sorted(_ptu._PLUGIN_EXEC_SUFFIXES, key=len, reverse=True)
    )
    plugin_gov_tail = rf"(?:{sep}(?:{gov_segs}){seg_end}|\.(?:{exec_sfxs}){seg_end})"
    harness_packs = "|".join(re.escape(pack) for pack in sorted(_HARNESS_PLUGIN_NAMES, key=len, reverse=True))
    esc_root = re.escape(root)
    pats: List[Tuple[re.Pattern[str], str]] = []
    for sub in _ptu._RUNTIME_CONFIG_SUBDIRS:
        if sub == "plugins":
            pats.append(
                (
                    re.compile(
                        rf"(['\"]){esc_root}{sep}plugins(?![^'\"\n]*{plugin_gov_tail}){sep}"
                        rf"(?!(?:{harness_packs})[. ]*(?=[/\\]|\\\\|['\"\n]|$))"
                        rf"[^./\\'\"\n*?\[\]{{}}$`!@+()<>][^/\\'\"\n*?\[\]{{}}$`!@+()<>]*"
                        rf"(?:(?=[/\\]|\\\\)[^'\"\n`$]*|(?=\1))\1",
                        re.IGNORECASE,
                    ),
                    r"\1__RUNTIME_SUBDIR__\1",
                )
            )
            pats.append(
                (
                    re.compile(
                        rf"(?<!['\"]){esc_root}{sep}plugins(?![^\s;|&'\"]*{plugin_gov_tail}){sep}"
                        rf"(?!(?:{harness_packs})[. ]*(?=[/\\]|\\\\|[\s;|&'\"),]|$))"
                        rf"[^./\\\s;|&'\"(),*?\[\]{{}}$`!@+<>][^/\\\s;|&'\"(),*?\[\]{{}}$`!@+<>]*"
                        rf"(?:(?=[/\\]|\\\\)[^\s;|&'\"`$]*|(?=[\s;|&'\"),]|$))",
                        re.IGNORECASE,
                    ),
                    "__RUNTIME_SUBDIR__",
                )
            )
        else:
            pats.append((re.compile(rf"{esc_root}{sep}{re.escape(sub)}(?=[/\\]|\s|$|[;&|'\"(),])"), "__RUNTIME_SUBDIR__"))
    return tuple(pats)


@functools.lru_cache(maxsize=128)
def _compiled_state_staging_pattern(st_root: str) -> re.Pattern[str]:
    return re.compile(rf"{re.escape(st_root)}(?:[/\\]|\\\\)+staging(?=[/\\]|\s|$|[;&|'\"(),])")


_PURE_READONLY_PY_MODULES = frozenset({
    "ast", "base64", "bisect", "calendar", "collections", "collections.abc", "copy", "csv",
    "dataclasses", "datetime", "decimal", "difflib", "dis", "enum", "errno", "fnmatch",
    "fractions", "glob", "hashlib", "heapq", "hmac", "html", "io", "itertools",
    "json", "keyword", "locale", "math", "os", "os.path", "pathlib", "platform",
    "pprint", "re", "secrets", "shlex", "stat", "statistics", "string", "struct", "sys",
    "textwrap", "time", "token", "tokenize", "tomllib", "traceback", "typing", "unicodedata",
    "urllib.parse", "uuid", "zlib",
})

_READONLY_PY_MODULE_ATTRS: Dict[str, frozenset[str]] = {
    "ast": frozenset({
        "parse", "walk", "dump", "literal_eval", "unparse", "get_docstring", "iter_fields",
        "iter_child_nodes", "AST", "Module", "Import", "ImportFrom", "FunctionDef",
        "AsyncFunctionDef", "ClassDef", "Call", "Attribute", "Name", "Constant", "Assign",
        "AnnAssign", "AugAssign", "BinOp", "Compare", "Subscript", "JoinedStr", "List", "Tuple",
        "Dict", "Set", "Load", "Store", "Del", "If", "For", "While", "Try", "With",
    }),
    "base64": frozenset({
        "b64encode", "b64decode", "urlsafe_b64encode", "urlsafe_b64decode",
        "b32encode", "b32decode", "b16encode", "b16decode", "a85encode", "a85decode",
    }),
    "bisect": frozenset({"bisect", "bisect_left", "bisect_right"}),
    "calendar": frozenset({"isleap", "leapdays", "weekday", "monthrange", "monthcalendar", "timegm", "day_name", "month_name"}),
    "collections": frozenset({"Counter", "defaultdict", "deque", "namedtuple", "OrderedDict", "ChainMap", "abc"}),
    "collections.abc": frozenset({"Iterable", "Iterator", "Mapping", "MutableMapping", "Sequence", "Set", "Callable", "Collection", "Container", "Sized"}),
    "copy": frozenset({"copy", "deepcopy"}),
    "csv": frozenset({"reader", "DictReader", "Sniffer", "Error", "field_size_limit"}),
    "dataclasses": frozenset({"fields", "asdict", "astuple", "is_dataclass"}),
    "datetime": frozenset({"date", "time", "datetime", "timedelta", "timezone", "tzinfo", "UTC"}),
    "decimal": frozenset({"Decimal", "Context", "DecimalException", "InvalidOperation", "ROUND_HALF_UP", "ROUND_HALF_EVEN"}),
    "difflib": frozenset({"unified_diff", "context_diff", "ndiff", "get_close_matches", "SequenceMatcher"}),
    "dis": frozenset({"Bytecode", "get_instructions", "opname", "opmap"}),
    "enum": frozenset({"Enum", "IntEnum", "StrEnum", "Flag", "IntFlag", "auto"}),
    "errno": frozenset({"ENOENT", "EACCES", "EPERM", "EEXIST", "EISDIR", "ENOTDIR", "EINVAL", "ENOSPC", "EROFS", "errorcode"}),
    "fnmatch": frozenset({"fnmatch", "fnmatchcase", "filter", "translate"}),
    "fractions": frozenset({"Fraction"}),
    "glob": frozenset({"glob", "iglob", "escape", "has_magic"}),
    "hashlib": frozenset({"sha256", "sha512", "sha384", "sha224", "sha1", "md5", "blake2b", "blake2s", "new", "algorithms_available", "algorithms_guaranteed"}),
    "heapq": frozenset({"nlargest", "nsmallest", "merge"}),
    "hmac": frozenset({"new", "digest", "compare_digest"}),
    "html": frozenset({"escape", "unescape"}),
    "io": frozenset({"StringIO", "BytesIO", "open"}),
    "itertools": frozenset({"chain", "islice", "combinations", "permutations", "product", "groupby", "repeat", "count", "cycle", "takewhile", "dropwhile", "filterfalse", "starmap", "zip_longest", "batched", "pairwise"}),
    "json": frozenset({"loads", "load", "dumps", "JSONDecodeError"}),
    "keyword": frozenset({"iskeyword", "issoftkeyword", "kwlist", "softkwlist"}),
    "locale": frozenset({"getpreferredencoding", "getlocale"}),
    "math": frozenset({"ceil", "floor", "trunc", "sqrt", "isclose", "isfinite", "isinf", "isnan", "log", "log2", "log10", "exp", "pow", "fabs", "factorial", "gcd", "lcm", "pi", "e", "tau", "inf", "nan", "prod", "fsum"}),
    "os": frozenset({
        "path", "getcwd", "getcwdb", "listdir", "scandir", "walk", "stat", "lstat", "readlink",
        "access", "getenv", "environ", "environb", "fspath", "fsencode", "fsdecode", "cpu_count",
        "getpid", "getppid", "getuid", "geteuid", "getgid", "getegid", "uname", "name", "sep",
        "altsep", "extsep", "linesep", "pathsep", "devnull", "curdir", "pardir", "F_OK", "R_OK",
        "W_OK", "X_OK",
    }),
    "os.path": frozenset({
        "abspath", "basename", "commonpath", "commonprefix", "dirname", "exists", "expanduser",
        "expandvars", "getatime", "getctime", "getmtime", "getsize", "isabs", "isdir", "isfile",
        "islink", "ismount", "join", "lexists", "normcase", "normpath", "realpath", "relpath",
        "samefile", "split", "splitdrive", "splitext", "sep", "altsep", "extsep", "pathsep",
        "devnull", "curdir", "pardir",
    }),
    "pathlib": frozenset({"Path", "PurePath", "PosixPath", "WindowsPath", "PurePosixPath", "PureWindowsPath"}),
    "platform": frozenset({"system", "machine", "release", "version", "platform", "python_version", "python_implementation", "architecture", "uname", "node", "processor"}),
    "pprint": frozenset({"pformat", "pprint"}),
    "re": frozenset({"compile", "search", "match", "fullmatch", "findall", "finditer", "sub", "subn", "split", "escape", "Pattern", "Match", "IGNORECASE", "I", "MULTILINE", "M", "DOTALL", "S", "VERBOSE", "X", "ASCII", "A", "UNICODE", "U", "error"}),
    "secrets": frozenset({"token_hex", "token_urlsafe", "token_bytes", "randbelow", "compare_digest"}),
    "shlex": frozenset({"split", "quote", "join"}),
    "stat": frozenset({"S_ISDIR", "S_ISREG", "S_ISLNK", "S_ISFIFO", "S_ISSOCK", "S_ISCHR", "S_ISBLK", "S_IMODE", "S_IFMT", "ST_MODE", "S_IRUSR", "S_IWUSR", "S_IXUSR", "filemode"}),
    "statistics": frozenset({"mean", "fmean", "median", "median_low", "median_high", "mode", "multimode", "stdev", "pstdev", "variance", "pvariance", "quantiles", "StatisticsError"}),
    "string": frozenset({"ascii_letters", "ascii_lowercase", "ascii_uppercase", "digits", "hexdigits", "octdigits", "punctuation", "printable", "whitespace"}),
    "struct": frozenset({"pack", "unpack", "unpack_from", "iter_unpack", "calcsize", "Struct", "error"}),
    "sys": frozenset({
        "version", "version_info", "platform", "maxsize", "byteorder", "stdout", "stderr",
        "argv", "implementation", "prefix", "base_prefix", "exec_prefix", "executable",
        "hexversion", "api_version", "float_info", "int_info", "hash_info",
    }),
    "textwrap": frozenset({"dedent", "indent", "wrap", "fill", "shorten"}),
    "time": frozenset({"time", "time_ns", "monotonic", "monotonic_ns", "perf_counter", "perf_counter_ns", "gmtime", "localtime", "strftime", "strptime"}),
    "token": frozenset({"tok_name", "ISTERMINAL", "ISNONTERMINAL", "ISEOF"}),
    "tokenize": frozenset({"generate_tokens", "tokenize", "TokenInfo", "TokenError"}),
    "tomllib": frozenset({"loads", "load", "TOMLDecodeError"}),
    "traceback": frozenset({"format_exc", "format_exception", "format_tb", "extract_tb"}),
    "typing": frozenset({"Any", "Dict", "List", "Optional", "Sequence", "Set", "Tuple", "Union", "Callable", "Iterator", "Iterable", "Mapping", "Literal", "Final", "ClassVar", "NamedTuple", "TypedDict", "TYPE_CHECKING"}),
    "unicodedata": frozenset({"normalize", "category", "name", "lookup", "combining", "east_asian_width"}),
    "urllib.parse": frozenset({"urlparse", "urlsplit", "urlunparse", "urlunsplit", "urljoin", "urlencode", "parse_qs", "parse_qsl", "quote", "quote_plus", "unquote", "unquote_plus"}),
    "uuid": frozenset({"UUID", "uuid4", "uuid5", "uuid3", "uuid1", "NAMESPACE_DNS", "NAMESPACE_URL", "NAMESPACE_OID", "NAMESPACE_X500"}),
    "zlib": frozenset({"crc32", "adler32", "compress", "decompress", "error"}),
}

_SAFE_READONLY_PY_BUILTINS = frozenset({
    "abs", "all", "any", "ascii", "bin", "bool", "bytearray", "bytes", "callable", "chr",
    "complex", "dict", "dir", "divmod", "enumerate", "filter", "float", "format", "frozenset",
    "hasattr", "hash", "hex", "id", "int", "isinstance", "issubclass", "iter", "len", "list",
    "map", "max", "min", "next", "object", "oct", "open", "ord", "pow", "print", "range",
    "repr", "reversed", "round", "set", "slice", "sorted", "str", "sum", "tuple", "type", "zip",
    "Exception", "BaseException", "ValueError", "TypeError", "KeyError", "IndexError",
    "AttributeError", "OSError", "FileNotFoundError", "PermissionError", "RuntimeError",
    "StopIteration", "UnicodeDecodeError", "UnicodeEncodeError", "AssertionError",
})

_FORBIDDEN_INLINE_PY_ATTRS = frozenset({
    "touch", "unlink", "remove", "removedirs", "rmdir", "mkdir", "makedirs", "rename", "renames",
    "chmod", "fchmod", "lchmod", "chown", "fchown", "lchown", "symlink", "symlink_to",
    "hardlink_to", "link", "write", "writelines", "write_text", "write_bytes", "truncate",
    "ftruncate", "FileIO", "BufferedWriter", "BufferedRandom", "open_code", "utime", "popen",
    "system", "dump", "NamedTemporaryFile", "TemporaryDirectory", "mkstemp", "mkdtemp",
    "mkfifo", "mknod", "putenv", "unsetenv", "chdir", "fchdir", "chroot", "Popen", "run",
    "call", "check_call", "check_output", "spawn", "execv", "execve", "execvp", "execl",
    "extract", "extractall", "urlretrieve", "import_module", "run_path", "run_module",
    "rmtree", "eval", "exec", "compile", "getattr", "setattr", "delattr", "getattr_static",
    "currentframe", "f_builtins", "f_globals", "f_locals", "f_back", "f_code",
    "os", "sys", "io", "builtins", "bltns", "posix", "nt", "shutil", "pathlib",
    "posixpath", "ntpath", "genericpath", "subprocess", "importlib", "codecs",
    "tempfile", "tarfile", "zipfile", "ctypes", "socket",
})

_SAFE_READONLY_OBJECT_METHODS = frozenset({
    "exists", "is_file", "is_dir", "is_symlink", "is_fifo", "is_socket", "is_char_device",
    "is_block_device", "is_mount", "is_absolute", "is_relative_to", "stat", "lstat",
    "read_text", "read_bytes", "readlink", "iterdir", "glob", "rglob", "walk", "open",
    "expanduser", "resolve", "absolute", "as_posix", "as_uri", "joinpath", "relative_to",
    "with_name", "with_stem", "with_suffix", "match", "full_match", "samefile", "inode",
    "read", "readline", "readlines", "getvalue", "tell", "seek", "readable", "fileno", "close",
    "strip", "lstrip", "rstrip", "split", "rsplit", "splitlines", "partition", "rpartition",
    "join", "replace", "lower", "upper", "casefold", "title", "capitalize", "startswith",
    "endswith", "find", "rfind", "index", "rindex", "count", "encode", "decode", "format",
    "isdigit", "isalpha", "isalnum", "isspace", "isascii", "isidentifier", "islower", "isupper",
    "removeprefix", "removesuffix", "zfill", "ljust", "rjust", "center", "hex", "fromhex",
    "get", "keys", "values", "items", "copy", "append", "extend", "insert", "sort", "reverse",
    "add", "update", "union", "intersection", "difference", "symmetric_difference",
    "issubset", "issuperset", "isdisjoint", "most_common",
    "search", "fullmatch", "findall", "finditer", "sub", "subn", "group", "groups", "groupdict",
    "start", "end", "span", "hexdigest", "digest", "isoformat", "strftime", "total_seconds",
    "timestamp", "astimezone",
})

_PATHLIB_CLASS_NAMES = frozenset({"Path", "PurePath", "PosixPath", "WindowsPath", "PurePosixPath", "PureWindowsPath"})

_CALL_ONLY_PY_NAMES = frozenset({"open", "print", "type", "map", "filter", "sorted", "min", "max"})

_READONLY_PY_M_MODULES = frozenset({
    "unittest", "pytest", "py_compile", "mypy", "ruff", "flake8", "doctest",
    "ast", "tokenize", "dis",
})

_DANGEROUS_PY_ENV_RE = _LazyRegex(
    r"\b(?:PYTHONPATH|PYTHONSTARTUP|PYTHONHOME|PYTHONINSPECT|PYTHONUSERBASE|PYTHONEXECUTABLE|PATH|LD_PRELOAD|LD_LIBRARY_PATH|LD_AUDIT|DYLD_[A-Z0-9_]+)="
)

_SAFE_PY_CLI_OPT_RE = _LazyRegex(r"^-(?:[BEIOPSsUuvqbd]+|[WX](?:=\S+)?)$")


def _is_pure_readonly_python_snippet(source: str) -> bool:
    """Returns True iff `source` parses as a pure read-only Python subset with zero mutating/reflective/FFI capabilities."""
    if not isinstance(source, str) or not source.strip() or len(source) > 65536 or "\x00" in source:
        return False
    dedented = textwrap.dedent(source)
    if _check_pep263_cookie(dedented) is not None or _check_pep263_cookie(source) is not None:
        return False
    try:
        tree = ast.parse(dedented, mode="exec")
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False

    module_aliases: Dict[str, str] = {}
    imported_symbols: Dict[str, Tuple[str, str]] = {}
    environ_aliases: set[str] = set()
    local_defs: set[str] = set()
    store_counts: Dict[str, int] = {}
    const_vars: Dict[str, str] = {}

    for node in ast.walk(tree):
        if isinstance(
            node,
            (
                ast.ClassDef,
                ast.Delete,
                ast.Global,
                ast.Nonlocal,
                ast.AsyncFunctionDef,
                ast.AsyncFor,
                ast.AsyncWith,
                ast.Await,
                ast.Yield,
                ast.YieldFrom,
            ),
        ):
            return False
        if isinstance(node, ast.FunctionDef):
            if node.decorator_list or node.name.startswith("__") or node.name.endswith("__"):
                return False
            local_defs.add(node.name)
            store_counts[node.name] = store_counts.get(node.name, 0) + 1
        elif isinstance(node, ast.Import):
            for alias in node.names:
                mod_name = alias.name
                root_mod = mod_name.split(".", 1)[0]
                if mod_name not in _PURE_READONLY_PY_MODULES and root_mod not in _PURE_READONLY_PY_MODULES:
                    return False
                if mod_name.startswith("urllib.") and mod_name != "urllib.parse":
                    return False
                if mod_name.startswith("collections.") and mod_name != "collections.abc":
                    return False
                if mod_name.startswith("os.") and mod_name != "os.path":
                    return False
                bound = alias.asname or root_mod
                if bound in _CALL_ONLY_PY_NAMES or bound.startswith("__") or bound.endswith("__"):
                    return False
                mapped_mod = mod_name if alias.asname else root_mod
                module_aliases[bound] = mapped_mod
                store_counts[bound] = store_counts.get(bound, 0) + 1
        elif isinstance(node, ast.ImportFrom):
            if node.level != 0 or not node.module:
                return False
            mod_name = node.module
            if mod_name not in _PURE_READONLY_PY_MODULES:
                return False
            mod_allow = _READONLY_PY_MODULE_ATTRS.get(mod_name)
            if mod_allow is None:
                return False
            for alias in node.names:
                if alias.name == "*" or alias.name.startswith("_") or alias.name.endswith("__"):
                    return False
                if alias.name in _FORBIDDEN_INLINE_PY_ATTRS or alias.name not in mod_allow:
                    return False
                bound = alias.asname or alias.name
                if bound.startswith("__") or bound.endswith("__"):
                    return False
                if mod_name == "os" and alias.name == "path":
                    module_aliases[bound] = "os.path"
                elif mod_name == "os" and alias.name in ("environ", "environb"):
                    environ_aliases.add(bound)
                elif mod_name == "collections" and alias.name == "abc":
                    module_aliases[bound] = "collections.abc"
                elif mod_name == "urllib" and alias.name == "parse":
                    module_aliases[bound] = "urllib.parse"
                else:
                    imported_symbols[bound] = (mod_name, alias.name)
                store_counts[bound] = store_counts.get(bound, 0) + 1
        elif isinstance(node, ast.arg):
            if node.arg.startswith("__") or node.arg.endswith("__"):
                return False
            store_counts[node.arg] = store_counts.get(node.arg, 0) + 1
        elif isinstance(node, ast.ExceptHandler) and node.name:
            if node.name.startswith("__") or node.name.endswith("__"):
                return False
            store_counts[node.name] = store_counts.get(node.name, 0) + 1
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            if node.name.startswith("__") or node.name.endswith("__"):
                return False
            store_counts[node.name] = store_counts.get(node.name, 0) + 1
        elif isinstance(node, ast.MatchMapping) and node.rest:
            if node.rest.startswith("__") or node.rest.endswith("__"):
                return False
            store_counts[node.rest] = store_counts.get(node.rest, 0) + 1
        elif type(node).__name__ in ("TypeVar", "ParamSpec", "TypeVarTuple") and getattr(node, "name", None):
            tp_name = str(getattr(node, "name"))
            store_counts[tp_name] = store_counts.get(tp_name, 0) + 1
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            if node.id.startswith("__") or node.id.endswith("__"):
                return False
            store_counts[node.id] = store_counts.get(node.id, 0) + 1
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store):
            return False
        elif isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Store):
            if isinstance(node.value, ast.Name) and node.value.id in environ_aliases:
                return False
            if (
                isinstance(node.value, ast.Attribute)
                and node.value.attr in ("environ", "environb")
                and isinstance(node.value.value, ast.Name)
                and module_aliases.get(node.value.value.id) == "os"
            ):
                return False

    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            vname = stmt.targets[0].id
            if store_counts.get(vname, 0) == 1:
                sval = _eval_workflow_str_expr(stmt.value, const_vars)
                if sval is not None:
                    const_vars[vname] = sval

    protected_bindings = (
        set(module_aliases.keys())
        | set(imported_symbols.keys())
        | environ_aliases
        | local_defs
        | _CALL_ONLY_PY_NAMES
    )
    for bname in protected_bindings:
        if store_counts.get(bname, 0) > 1 or (bname in _CALL_ONLY_PY_NAMES and bname in store_counts and bname not in imported_symbols):
            return False

    call_func_ids = {id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
    attr_parent_by_val_id: Dict[int, List[ast.Attribute]] = {}
    safe_environ_use_ids: set[int] = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Attribute):
            attr_parent_by_val_id.setdefault(id(n.value), []).append(n)
            if n.attr in _SAFE_ENVIRON_READ_METHODS and id(n) in call_func_ids:
                safe_environ_use_ids.add(id(n.value))
        elif isinstance(n, ast.Subscript) and isinstance(n.ctx, ast.Load):
            safe_environ_use_ids.add(id(n.value))
        elif isinstance(n, ast.Compare):
            for op, cmp_node in zip(n.ops, n.comparators):
                if isinstance(op, (ast.In, ast.NotIn)):
                    safe_environ_use_ids.add(id(cmp_node))

    def _is_sys_std_stream(expr: ast.AST) -> bool:
        if (
            isinstance(expr, ast.Attribute)
            and expr.attr in ("stdout", "stderr")
            and isinstance(expr.value, ast.Name)
            and module_aliases.get(expr.value.id) == "sys"
        ):
            return True
        return isinstance(expr, ast.Name) and imported_symbols.get(expr.id) in (("sys", "stdout"), ("sys", "stderr"))

    def _is_environ_node(expr: ast.AST) -> bool:
        if isinstance(expr, ast.Name) and expr.id in environ_aliases:
            return True
        return (
            isinstance(expr, ast.Attribute)
            and expr.attr in ("environ", "environb")
            and isinstance(expr.value, ast.Name)
            and module_aliases.get(expr.value.id) == "os"
        )

    def _is_pathlib_class_expr(expr: ast.AST) -> bool:
        if isinstance(expr, ast.Name) and imported_symbols.get(expr.id, ("", ""))[1] in _PATHLIB_CLASS_NAMES:
            return True
        return (
            isinstance(expr, ast.Attribute)
            and expr.attr in _PATHLIB_CLASS_NAMES
            and isinstance(expr.value, ast.Name)
            and module_aliases.get(expr.value.id) == "pathlib"
        )

    def _is_safe_callback_expr(cb: ast.AST) -> bool:
        if isinstance(cb, ast.Lambda):
            return True
        if isinstance(cb, ast.Name):
            if cb.id in local_defs:
                return True
            if (
                cb.id in _SAFE_READONLY_PY_BUILTINS
                and cb.id not in _CALL_ONLY_PY_NAMES
                and cb.id not in imported_symbols
                and cb.id not in module_aliases
            ):
                return True
        return False

    def _is_safe_sub_repl(repl_node: ast.AST) -> bool:
        if isinstance(repl_node, (ast.Constant, ast.JoinedStr)):
            return True
        return _is_safe_callback_expr(repl_node)

    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            nid = id(node)
            nm = node.id
            if nm != "__name__" and (nm.startswith("__") or nm.endswith("__")):
                return False
            if nm in module_aliases:
                if nid not in attr_parent_by_val_id:
                    return False
                continue
            if nm in environ_aliases:
                if nid not in safe_environ_use_ids:
                    return False
                for p_attr in attr_parent_by_val_id.get(nid, []):
                    if p_attr.attr not in _SAFE_ENVIRON_READ_METHODS or id(p_attr) not in call_func_ids:
                        return False
                continue
            if nm in imported_symbols:
                imp_mod, imp_sym = imported_symbols[nm]
                if imp_sym == "open" or (imp_mod == "pprint" and imp_sym == "pprint") or (imp_mod == "re" and imp_sym in ("sub", "subn")):
                    if nid not in call_func_ids:
                        return False
                elif imp_sym in _PATHLIB_CLASS_NAMES:
                    if nid in call_func_ids:
                        continue
                    p_attrs = attr_parent_by_val_id.get(nid, [])
                    if not p_attrs or any(pa.attr not in ("home", "cwd") or id(pa) not in call_func_ids for pa in p_attrs):
                        return False
                continue
            if nm in _CALL_ONLY_PY_NAMES:
                if nid not in call_func_ids:
                    return False

        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
            attr = node.attr
            if attr.startswith("__") or attr.endswith("__") or attr in _FORBIDDEN_INLINE_PY_ATTRS:
                return False
            if attr in ("open", "sort", "sub", "subn") and id(node) not in call_func_ids:
                return False
            if isinstance(node.value, ast.Name) and node.value.id in module_aliases:
                if attr.startswith("_"):
                    return False
                m_name = module_aliases[node.value.id]
                allow_set = _READONLY_PY_MODULE_ATTRS.get(m_name)
                if allow_set is None or attr not in allow_set:
                    return False
                if m_name == "os" and attr == "path":
                    if id(node) not in attr_parent_by_val_id:
                        return False
                elif m_name == "os" and attr in ("environ", "environb"):
                    if id(node) not in safe_environ_use_ids:
                        return False
                    for p_attr in attr_parent_by_val_id.get(id(node), []):
                        if p_attr.attr not in _SAFE_ENVIRON_READ_METHODS or id(p_attr) not in call_func_ids:
                            return False
                elif m_name == "pathlib" and attr in _PATHLIB_CLASS_NAMES:
                    if id(node) not in call_func_ids:
                        p_attrs = attr_parent_by_val_id.get(id(node), [])
                        if not p_attrs or any(pa.attr not in ("home", "cwd") or id(pa) not in call_func_ids for pa in p_attrs):
                            return False
                elif (m_name == "io" and attr == "open") or (m_name == "pprint" and attr == "pprint") or (m_name == "re" and attr in ("sub", "subn")):
                    if id(node) not in call_func_ids:
                        return False
                continue
            if (
                isinstance(node.value, ast.Attribute)
                and node.value.attr == "path"
                and isinstance(node.value.value, ast.Name)
                and module_aliases.get(node.value.value.id) == "os"
            ):
                if attr not in _READONLY_PY_MODULE_ATTRS["os.path"]:
                    return False
                continue
            if _is_environ_node(node.value):
                if attr not in _SAFE_ENVIRON_READ_METHODS or id(node) not in call_func_ids:
                    return False
                continue
            if _is_pathlib_class_expr(node.value):
                if attr not in ("home", "cwd") or id(node) not in call_func_ids:
                    return False
                continue

        elif isinstance(node, ast.Call):
            fn = node.func
            has_star_args = any(isinstance(a, ast.Starred) for a in node.args)
            has_star_kwargs = any(kw.arg is None for kw in node.keywords)
            if isinstance(fn, ast.Name):
                fname = fn.id
                if fname in local_defs:
                    continue
                if fname in imported_symbols:
                    imp_mod, imp_sym = imported_symbols[fname]
                    if imp_sym == "open":
                        if not _is_readonly_open_call(node, 1, const_vars):
                            return False
                    elif imp_mod == "pprint" and imp_sym == "pprint":
                        if has_star_kwargs or any(kw.arg == "stream" for kw in node.keywords) or len(node.args) > 1:
                            return False
                    elif imp_mod == "re" and imp_sym in ("sub", "subn"):
                        if has_star_args or has_star_kwargs or len(node.args) < 2:
                            return False
                        if not _is_safe_sub_repl(node.args[1]):
                            return False
                        for kw in node.keywords:
                            if kw.arg == "repl" and not _is_safe_sub_repl(kw.value):
                                return False
                    elif imp_sym in _PATHLIB_CLASS_NAMES:
                        if has_star_args or has_star_kwargs:
                            return False
                    continue
                if fname not in _SAFE_READONLY_PY_BUILTINS:
                    return False
                if fname == "open":
                    if not _is_readonly_open_call(node, 1, const_vars):
                        return False
                elif fname == "print":
                    if has_star_kwargs:
                        return False
                    for kw in node.keywords:
                        if kw.arg == "file" and not _is_sys_std_stream(kw.value):
                            return False
                elif fname == "type":
                    if has_star_args or has_star_kwargs or len(node.args) != 1 or node.keywords:
                        return False
                elif fname in ("sorted", "min", "max"):
                    if has_star_kwargs:
                        return False
                    for kw in node.keywords:
                        if kw.arg == "key" and not (
                            (isinstance(kw.value, ast.Constant) and kw.value.value is None)
                            or _is_safe_callback_expr(kw.value)
                        ):
                            return False
                elif fname in ("map", "filter"):
                    if has_star_args or has_star_kwargs or len(node.args) < 2 or node.keywords:
                        return False
                    cb = node.args[0]
                    if fname == "filter" and isinstance(cb, ast.Constant) and cb.value is None:
                        continue
                    if _is_safe_callback_expr(cb):
                        continue
                    return False
            elif isinstance(fn, ast.Attribute):
                attr = fn.attr
                if isinstance(fn.value, ast.Name) and fn.value.id in module_aliases:
                    if attr.startswith("_"):
                        return False
                    m_name = module_aliases[fn.value.id]
                    allow_set = _READONLY_PY_MODULE_ATTRS.get(m_name)
                    if allow_set is None or attr not in allow_set:
                        return False
                    if m_name == "io" and attr == "open":
                        if not _is_readonly_open_call(node, 1, const_vars):
                            return False
                    elif m_name == "pprint" and attr == "pprint":
                        if has_star_kwargs or any(kw.arg == "stream" for kw in node.keywords) or len(node.args) > 1:
                            return False
                    elif m_name == "re" and attr in ("sub", "subn"):
                        if has_star_args or has_star_kwargs or len(node.args) < 2:
                            return False
                        if not _is_safe_sub_repl(node.args[1]):
                            return False
                        for kw in node.keywords:
                            if kw.arg == "repl" and not _is_safe_sub_repl(kw.value):
                                return False
                    elif m_name == "pathlib" and attr in _PATHLIB_CLASS_NAMES:
                        if has_star_args or has_star_kwargs:
                            return False
                    continue
                if (
                    isinstance(fn.value, ast.Attribute)
                    and fn.value.attr == "path"
                    and isinstance(fn.value.value, ast.Name)
                    and module_aliases.get(fn.value.value.id) == "os"
                ):
                    if attr not in _READONLY_PY_MODULE_ATTRS["os.path"]:
                        return False
                    continue
                if _is_environ_node(fn.value):
                    if attr not in _SAFE_ENVIRON_READ_METHODS:
                        return False
                    continue
                if _is_pathlib_class_expr(fn.value):
                    if attr not in ("home", "cwd") or node.args or node.keywords:
                        return False
                    continue
                if attr not in _SAFE_READONLY_OBJECT_METHODS:
                    return False
                if attr == "open":
                    if not _is_readonly_open_call(node, 0, const_vars):
                        return False
                elif attr == "sort":
                    if has_star_args or has_star_kwargs or node.args:
                        return False
                    for kw in node.keywords:
                        if kw.arg == "key" and not (
                            (isinstance(kw.value, ast.Constant) and kw.value.value is None)
                            or _is_safe_callback_expr(kw.value)
                        ):
                            return False
                elif attr in ("sub", "subn"):
                    if has_star_args or has_star_kwargs:
                        return False
                    if node.args and not _is_safe_sub_repl(node.args[0]):
                        return False
                    for kw in node.keywords:
                        if kw.arg == "repl" and not _is_safe_sub_repl(kw.value):
                            return False
                elif attr == "replace":
                    if has_star_args or has_star_kwargs or len(node.args) not in (2, 3):
                        return False
                    if any(kw.arg != "count" for kw in node.keywords):
                        return False
            else:
                return False

    return True


def _python_ast_targets_governance(source: str, base_dir: Optional[Path] = None) -> bool:
    """Folds constant/home/env path expressions inside a non-readonly Python snippet and checks `_targets_governance_dir`."""
    if not isinstance(source, str) or not source.strip() or len(source) > 65536 or "\x00" in source:
        return True
    dedented = textwrap.dedent(source)
    if _check_pep263_cookie(dedented) is not None or _check_pep263_cookie(source) is not None:
        return True
    try:
        tree = ast.parse(dedented.encode("utf-8"), mode="exec")
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return True

    path_vars: Dict[str, str] = {}
    multi_vars: Dict[str, List[str]] = {}

    def _record_var(vname: str, val: Optional[str]) -> bool:
        if not vname or val is None or len(val) > _WORKFLOW_MAX_FOLDED_LEN:
            return False
        bucket = multi_vars.setdefault(vname, [])
        changed_local = False
        if val not in bucket and len(bucket) < 16:
            bucket.append(val)
            changed_local = True
        if path_vars.get(vname) != val:
            path_vars[vname] = val
            changed_local = True
        return changed_local

    for _pass in range(4):
        changed = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        changed = _record_var(tgt.id, _eval_workflow_path_expr(node.value, path_vars)) or changed
                    elif isinstance(tgt, (ast.Tuple, ast.List)) and isinstance(node.value, (ast.Tuple, ast.List)):
                        for sub_t, sub_v in zip(tgt.elts, node.value.elts):
                            if isinstance(sub_t, ast.Name):
                                changed = _record_var(sub_t.id, _eval_workflow_path_expr(sub_v, path_vars)) or changed
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                changed = _record_var(node.target.id, _eval_workflow_path_expr(node.value, path_vars)) or changed
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) and isinstance(node.op, (ast.Add, ast.Div)):
                lhs_vals = list(multi_vars.get(node.target.id, ()))
                rhs_val = _eval_workflow_path_expr(node.value, path_vars)
                if rhs_val is not None:
                    for lv in lhs_vals:
                        combined = os.path.join(lv, rhs_val) if isinstance(node.op, ast.Div) else f"{lv}{rhs_val}"
                        changed = _record_var(node.target.id, combined) or changed
        if not changed:
            break

    candidate_envs: List[Dict[str, str]] = [path_vars]
    for vname, vals in multi_vars.items():
        for alt in vals:
            if path_vars.get(vname) != alt and len(candidate_envs) < 16:
                candidate_envs.append({**path_vars, vname: alt})

    for env_map in candidate_envs:
        for node in ast.walk(tree):
            if isinstance(node, (ast.Call, ast.BinOp, ast.Constant, ast.JoinedStr, ast.Attribute)):
                cand = _eval_workflow_path_expr(node, env_map)
                if cand and _ptu._targets_governance_dir(cand, base_dir=base_dir):
                    return True
    return False


def _unescape_safe_dq_py(inner: str) -> Optional[str]:
    """Unescapes a double-quoted shell string only when free of `$`, backticks, and unsafe escapes."""
    if "$" in inner or "`" in inner:
        return None
    out: List[str] = []
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch == "\\":
            if i + 1 >= n:
                return None
            nxt = inner[i + 1]
            if nxt in ('"', "\\"):
                out.append(nxt)
                i += 2
                continue
            if nxt == "\n":
                i += 2
                continue
            # POSIX sh preserves literal backslash + nxt inside double quotes for other chars
            out.append("\\")
            out.append(nxt)
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _segment_has_unquoted_redirection_or_subst(seg: str) -> bool:
    """Returns True if `seg` contains unquoted `>`, `<(`, `>(`, `$(`, backticks, or `$'...'` ANSI-C quotes (ignoring benign FD/null redirections)."""
    seg = _strip_benign_fd_null_redirections(seg)
    i = 0
    n = len(seg)
    mode = ""
    while i < n:
        ch = seg[i]
        if not mode:
            if ch == "\\":
                i += 2
                continue
            if ch == "$" and i + 1 < n and seg[i + 1] in ("'", "("):
                return True
            if ch == "`" or ch == ">":
                return True
            if ch == "<" and i + 1 < n and seg[i + 1] == "(":
                return True
            if ch in ("'", '"'):
                mode = ch
            i += 1
        elif mode == "'":
            if ch == "'":
                mode = ""
            i += 1
        else:
            if ch == "\\":
                i += 2
                continue
            if ch == "`" or (ch == "$" and i + 1 < n and seg[i + 1] == "("):
                return True
            if ch == '"':
                mode = ""
            i += 1
    return bool(mode)


def _try_extract_standalone_py_c(
    seg: str, *, all_candidates: bool = False
) -> Optional[Any]:
    """Extracts Python `-c` source (or `[posix, win_argv]` candidates when `all_candidates=True`) if safe, else None."""
    if _segment_has_unquoted_redirection_or_subst(seg) or _DANGEROUS_PY_ENV_RE.search(seg):
        return None
    seg = _strip_benign_fd_null_redirections(seg)

    def _unescape_win_dq(inner: str) -> Optional[str]:
        if "$" in inner or "`" in inner:
            return None
        out_w: List[str] = []
        wi = 0
        wn = len(inner)
        while wi < wn:
            if inner[wi] == "\\":
                bs = 0
                while wi + bs < wn and inner[wi + bs] == "\\":
                    bs += 1
                if wi + bs < wn and inner[wi + bs] == '"':
                    if bs % 2 == 0:
                        return None
                    out_w.append("\\" * (bs // 2))
                    out_w.append('"')
                    wi += bs + 1
                    continue
                out_w.append("\\" * bs)
                wi += bs
                continue
            out_w.append(inner[wi])
            wi += 1
        return "".join(out_w)

    tokens: List[Tuple[str, str, Optional[str]]] = []
    i = 0
    n = len(seg)
    while i < n:
        while i < n and seg[i].isspace():
            i += 1
        if i >= n:
            break
        if seg[i] == "#":
            break
        raw_parts: List[str] = []
        win_parts: List[str] = []
        win_valid = True
        quote_kinds: set[str] = set()
        while i < n and not seg[i].isspace():
            ch = seg[i]
            if ch == "'":
                quote_kinds.add("sq")
                j = seg.find("'", i + 1)
                if j == -1:
                    return None
                piece = seg[i + 1 : j]
                raw_parts.append(piece)
                win_parts.append(piece)
                i = j + 1
            elif ch == '"':
                quote_kinds.add("dq")
                j = i + 1
                buf: List[str] = []
                closed = False
                while j < n:
                    if seg[j] == "\\" and j + 1 < n:
                        buf.append(seg[j : j + 2])
                        j += 2
                        continue
                    if seg[j] == '"':
                        closed = True
                        i = j + 1
                        break
                    buf.append(seg[j])
                    j += 1
                if not closed:
                    return None
                raw_dq = "".join(buf)
                dec = _unescape_safe_dq_py(raw_dq)
                if dec is None:
                    return None
                raw_parts.append(dec)
                dec_win = _unescape_win_dq(raw_dq)
                if dec_win is None:
                    win_valid = False
                else:
                    win_parts.append(dec_win)
            elif ch == "\\":
                if i + 1 >= n:
                    return None
                quote_kinds.add("esc")
                raw_parts.append(seg[i + 1])
                win_parts.append(seg[i + 1])
                i += 2
            elif ch in "|&;()<>`":
                return None
            else:
                quote_kinds.add("bare")
                raw_parts.append(ch)
                win_parts.append(ch)
                i += 1
        kind = "sq" if quote_kinds == {"sq"} else ("dq" if quote_kinds == {"dq"} else "mixed")
        tokens.append((kind, "".join(raw_parts), "".join(win_parts) if win_valid else None))

    if not tokens:
        return None
    safe_env_assign_re = re.compile(
        r"^(?:PYTHONUTF8|PYTHONIOENCODING|PYTHONDONTWRITEBYTECODE|PYTHONHASHSEED|PYTHONUNBUFFERED|LANG|LC_[A-Z_]+|TZ|NO_COLOR|FORCE_COLOR|TERM)="
    )
    idx = 0
    while idx < len(tokens):
        _k, tok, _wt = tokens[idx]
        if safe_env_assign_re.match(tok) or tok in ("command", "env", "nice", "nohup", "time"):
            idx += 1
            continue
        break
    if idx >= len(tokens):
        return None
    interp_raw = tokens[idx][1]
    if ("/" in interp_raw or "\\" in interp_raw) and not interp_raw.startswith(
        ("/usr/bin/", "/usr/local/bin/", "/bin/", "/opt/homebrew/bin/")
    ):
        return None
    interp_base = Path(interp_raw).name.lower()
    if not re.fullmatch(r"python(?:3(?:\.\d+)?)?", interp_base):
        return None
    idx += 1
    while idx < len(tokens):
        _k, opt, _wo = tokens[idx]
        if opt == "-c" or (opt.startswith("-") and not opt.startswith("--") and opt.endswith("c") and _SAFE_PY_CLI_OPT_RE.match(opt[:-1] or "-B")):
            if idx + 1 != len(tokens) - 1:
                return None
            code_kind, code_str, win_code_str = tokens[idx + 1]
            if code_kind not in ("sq", "dq"):
                return None
            if all_candidates:
                if code_kind == "dq" and win_code_str is not None and win_code_str != code_str:
                    return [code_str, win_code_str]
                return [code_str]
            return code_str
        if opt in ("-W", "-X"):
            idx += 2
            continue
        if _SAFE_PY_CLI_OPT_RE.match(opt):
            idx += 1
            continue
        return None
    return None


_NON_PYTHON_INTERP_RE = _LazyRegex(
    r"(?:"
    r"\b(?:node|nodejs|deno|bun|ruby|perl|php|lua|py)(?:\.exe)?\b(?:[^'\"\n;|&]|'[^']*'|\"(?:\\.|[^\"\\])*\")*"
    r"(?:\s['\"]?-(?:[A-Za-z0-9]*[ceipr]\S*|-(?:eval|print|require|import|preload|loader)(?:=|\s|$))|<<)|"
    r"\|\s*(?:[A-Za-z0-9_.=/-]+\s+)*(?:python3?(?:\.\d+)?|py|node|nodejs|deno|bun|ruby|perl|php|lua)(?:\.exe)?\b"
    r")",
    re.IGNORECASE,
    any_tokens=("node", "deno", "bun", "ruby", "perl", "php", "lua", "py"),
)

_ANY_PYTHON_INLINE_OR_HEREDOC_RE = _LazyRegex(
    r"\bpython3?(?:\.\d+)?(?:\.exe)?\b[^\n;|&]*(?:\s-(?:[A-Za-z0-9]*[ci]\b|[A-Za-z0-9]*m\S*)|<<)",
    re.IGNORECASE,
    any_tokens=("python",),
)

_HEREDOC_PY_HEADER_RE = _LazyRegex(
    r"^(?P<lead>\s*(?:(?:command|env|nice|nohup|time)\s+)*(?:[^\s;|&'\"`]*/)?python3?(?:\.\d+)?(?:\s+-(?:[BEIOPSsUuvqbd]+|[WX](?:=\S+|\s+\S+)))*\s+<<(?P<dash>-?)\s*(?P<q>['\"]?)(?P<delim>[A-Za-z0-9_]+)(?P=q))(?P<trail>[^\n]*)$"
)


class _SkillAndCredShellGuard:
    """
    Encapsulates ADR-0023 shell-guard helpers (narrow trusted skill-script quoted-heredoc
    exemption, command-position `git rm -f` / workspace `xargs rm/sh` guards, and 2-tier
    runtime credential/`.env` shield) under a single facade-exported namespace.
    """

    _TRUSTED_SKILL_HEREDOC_LINE_RE = _LazyRegex(
        r"^(?P<head>[^\n]*?)\s+<<(?P<dash>-?)\s*(?P<q>['\"])(?P<delim>[A-Za-z0-9_.-]+)(?P=q)(?P<trail>\s*(?:#.*)?)?$"
    )
    _STANDALONE_SIMPLE_ASSIGN_RE = _LazyRegex(
        r"^\s*(?:export\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)=(?:'(?P<sq>[^']*)'|\"(?P<dq>(?:[^\"\\\n]|\\.)*)\"|(?P<bare>[^\s;|&'\"()<>`#]*))\s*(?:#.*)?$"
    )
    _UNSET_VAR_RE = _LazyRegex(r"^\s*unset\s+(?:-v\s+)?(?P<names>[A-Za-z_][A-Za-z0-9_\s]*)\s*(?:#.*)?$")
    _VAR_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)(?![A-Za-z0-9_])")
    _TRUSTED_PY_BIN_NAME_RE = _LazyRegex(r"^python(?:3(?:\.\d+)?)?(?:\.exe)?$", re.IGNORECASE)
    _TRUSTED_SYSTEM_BIN_PREFIXES = (
        "/usr/bin/",
        "/usr/local/bin/",
        "/bin/",
        "/opt/homebrew/",
        "/nix/store/",
        "/library/frameworks/python.framework/",
    )
    _SHELL_CONTROL_PREFIXES = frozenset({"if", "elif", "then", "else", "do", "!"})
    _CRED_FAST_TOKENS = (".ssh", ".aws", ".gnupg", ".kube", ".docker", ".netrc", ".npmrc", ".pypirc", "/etc/shadow", ".env")
    _SAFE_DOTENV_NAMES = frozenset({
        ".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults", ".env.schema", ".env.types",
    })
    _NET_EXFIL_BINS = frozenset({"curl", "wget", "nc", "ncat", "netcat", "socat", "scp", "sftp", "ftp", "tftp", "ssh"})
    _SSH_AUTH_BINS = frozenset({"ssh", "scp", "sftp", "rsync"})
    _NON_PRINTING_CRED_BINS = frozenset({"test", "[", "[[", "stat", "ls", "dir", "wc", "dirname", "basename", "realpath", "readlink", "file"})
    _GIT_BENIGN_CRED_SUBCMDS = frozenset({"status", "check-ignore", "ls-files", "add", "rev-parse"})
    _GREP_VAL_FLAGS = frozenset({
        "-e", "-f", "-m", "-A", "-B", "-C", "-g", "-t", "-T", "-d", "-D",
        "--regexp", "--file", "--max-count", "--after-context", "--before-context",
        "--context", "--glob", "--type", "--type-not", "--label",
    })
    _GREP_SHORT_VAL_CHARS = frozenset({"e", "f", "m", "A", "B", "C", "g", "t", "T"})

    @classmethod
    def _expand_var_map(cls, text: str, mapping: Dict[str, str]) -> str:
        if not mapping or "$" not in text:
            return text
        res = text
        for _ in range(4):
            nxt = cls._VAR_REF_RE.sub(lambda m: mapping.get(m.group(1) or m.group(2) or "", m.group(0)), res)
            if nxt == res:
                break
            res = nxt
        return res

    @staticmethod
    def _advance_subst_state(
        line_str: str,
        subst_stack: List[str],
        subst_qmode: str,
        in_backtick_subst: bool,
    ) -> Tuple[str, bool]:
        k = 0
        ln = len(line_str)
        while k < ln:
            ch = line_str[k]
            if not subst_qmode:
                if ch == "\\" and k + 1 < ln:
                    k += 2
                    continue
                if ch == "#" and (k == 0 or line_str[k - 1].isspace()):
                    break
                if ch == "`":
                    in_backtick_subst = not in_backtick_subst
                    k += 1
                    continue
                if ch in ("$", "<", ">") and k + 1 < ln and line_str[k + 1] == "(":
                    subst_stack.append("unq")
                    k += 2
                    continue
                if ch == "(" and subst_stack and subst_stack[-1] == "unq":
                    subst_stack.append("unq")
                    k += 1
                    continue
                if ch == ")" and subst_stack and subst_stack[-1] == "unq":
                    subst_stack.pop()
                    k += 1
                    continue
                if ch in ("'", '"'):
                    subst_qmode = ch
                k += 1
            elif subst_qmode == "'":
                if ch == "'":
                    subst_qmode = ""
                k += 1
            else:
                if ch == "\\" and k + 1 < ln:
                    k += 2
                    continue
                if ch == "`":
                    in_backtick_subst = not in_backtick_subst
                    k += 1
                    continue
                if ch == "$" and k + 1 < ln and line_str[k + 1] == "(":
                    subst_stack.append("dq")
                    k += 2
                    continue
                if ch == "(" and subst_stack and subst_stack[-1] == "dq":
                    subst_stack.append("dq")
                    k += 1
                    continue
                if ch == ")" and subst_stack and subst_stack[-1] == "dq":
                    subst_stack.pop()
                    k += 1
                    continue
                if ch == '"':
                    subst_qmode = ""
                k += 1
        return subst_qmode, in_backtick_subst

    @staticmethod
    def _extract_unquoted_heredocs(line_str: str, init_qmode: str = "") -> List[Tuple[str, str]]:
        """Extracts `(dash, delimiter)` pairs for unquoted `<<`/`<<-` heredocs (ignoring `<<<`) on one shell line."""
        out: List[Tuple[str, str]] = []
        qmode = init_qmode
        k = 0
        ln = len(line_str)
        while k < ln:
            ch = line_str[k]
            if not qmode:
                if ch == "\\" and k + 1 < ln:
                    k += 2
                    continue
                if ch == "#" and (k == 0 or line_str[k - 1].isspace()):
                    break
                if ch in ("'", '"'):
                    qmode = ch
                    k += 1
                    continue
                if ch == "<" and k + 1 < ln and line_str[k + 1] == "<":
                    if k + 2 < ln and line_str[k + 2] == "<":
                        k += 3
                        continue
                    k += 2
                    dash = ""
                    if k < ln and line_str[k] == "-":
                        dash = "-"
                        k += 1
                    while k < ln and line_str[k] in (" ", "\t"):
                        k += 1
                    if k < ln:
                        delim_buf: List[str] = []
                        if line_str[k] in ("'", '"'):
                            dq = line_str[k]
                            k += 1
                            while k < ln and line_str[k] != dq:
                                if dq == '"' and line_str[k] == "\\" and k + 1 < ln:
                                    delim_buf.append(line_str[k + 1])
                                    k += 2
                                else:
                                    delim_buf.append(line_str[k])
                                    k += 1
                            if k < ln and line_str[k] == dq:
                                k += 1
                        else:
                            while k < ln and line_str[k] not in (" ", "\t", ";", "|", "&", ")", "(", "<", ">", "#"):
                                if line_str[k] == "\\" and k + 1 < ln:
                                    delim_buf.append(line_str[k + 1])
                                    k += 2
                                elif line_str[k] in ("'", '"'):
                                    iq = line_str[k]
                                    k += 1
                                    while k < ln and line_str[k] != iq:
                                        delim_buf.append(line_str[k])
                                        k += 1
                                    if k < ln and line_str[k] == iq:
                                        k += 1
                                else:
                                    delim_buf.append(line_str[k])
                                    k += 1
                        delim_s = "".join(delim_buf)
                        if delim_s:
                            out.append((dash, delim_s))
                    continue
                k += 1
            elif qmode == "'":
                if ch == "'":
                    qmode = ""
                k += 1
            else:
                if ch == "\\" and k + 1 < ln:
                    k += 2
                    continue
                if ch == '"':
                    qmode = ""
                k += 1
        return out

    @staticmethod
    def _has_unquoted_shell_control_or_redir(text: str) -> bool:
        qmode = ""
        i = 0
        n = len(text)
        while i < n:
            ch = text[i]
            if not qmode:
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch in ("'", '"'):
                    qmode = ch
                    i += 1
                    continue
                if ch in (";", "|", "&", ">", "<", "`", "(", ")"):
                    return True
                if ch == "$" and i + 1 < n and text[i + 1] == "(":
                    return True
                i += 1
            elif qmode == "'":
                if ch == "'":
                    qmode = ""
                i += 1
            else:
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == "`":
                    return True
                if ch == "$" and i + 1 < n and text[i + 1] == "(":
                    return True
                if ch == '"':
                    qmode = ""
                i += 1
        return bool(qmode)

    @staticmethod
    def _trusted_skill_script_roots() -> List[Path]:
        roots: List[Path] = []
        for cfg_base in (_ptu.config_dir(), _ptu.configured_config_dir()):
            if cfg_base is None:
                continue
            roots.append(cfg_base / "skills")
            for pack in sorted(_HARNESS_PLUGIN_NAMES):
                roots.append(cfg_base / "plugins" / pack / "skills")
        roots.append(data_dir() / "runtime" / "skills")
        dedup: List[Path] = []
        for r in roots:
            if r not in dedup:
                dedup.append(r)
        return dedup

    @classmethod
    def _resolve_trusted_skill_script_path(cls, raw_script: str) -> Optional[Tuple[Path, Path]]:
        if not raw_script or raw_script in ("-", "/dev/stdin", "/dev/null"):
            return None
        norm_raw = raw_script.replace("\\", "/")
        if not norm_raw.lower().endswith(".py"):
            return None
        raw_parts = [p for p in norm_raw.split("/") if p]
        if ".." in raw_parts:
            return None
        home_str = str(Path.home())
        exp_str = raw_script
        if exp_str.startswith("~"):
            exp_str = os.path.expanduser(exp_str)
        exp_str = exp_str.replace("${HOME}", home_str).replace("$HOME", home_str)
        script_path = Path(exp_str)
        if not script_path.is_absolute():
            return None
        for root in cls._trusted_skill_script_roots():
            if not is_within(script_path, root):
                continue
            try:
                rel_parts = script_path.relative_to(root).parts
            except ValueError:
                continue
            if len(rel_parts) < 3 or rel_parts[1].lower() != "scripts":
                continue
            cur = root
            symlink_hit = False
            try:
                if stat.S_ISLNK(os.lstat(cur).st_mode):
                    continue
                for part in rel_parts:
                    cur = cur / part
                    if stat.S_ISLNK(os.lstat(cur).st_mode):
                        symlink_hit = True
                        break
            except OSError:
                continue
            if symlink_hit:
                continue
            try:
                st = os.lstat(script_path)
                if not stat.S_ISREG(st.st_mode):
                    continue
                resolved_script = script_path.resolve()
                resolved_root = root.resolve()
            except (OSError, RuntimeError):
                continue
            if not is_within(resolved_script, resolved_root):
                continue
            skill_root = root / rel_parts[0]
            return script_path, skill_root
        return None

    @classmethod
    def _is_trusted_python_executable(cls, py_bin: str, workspaces: Sequence[Path] = ()) -> bool:
        if not py_bin:
            return False
        norm_bin = py_bin.replace("\\", "/")
        raw_parts = [p for p in norm_bin.split("/") if p]
        if ".." in raw_parts:
            return False
        base = Path(norm_bin).name
        if not cls._TRUSTED_PY_BIN_NAME_RE.fullmatch(base):
            return False
        if "/" not in py_bin and "\\" not in py_bin:
            return True
        exp = Path(os.path.expanduser(py_bin))
        if not exp.is_absolute():
            return False
        try:
            resolved = exp.resolve(strict=True)
            st_res = os.stat(resolved)
            if not stat.S_ISREG(st_res.st_mode):
                return False
        except (OSError, RuntimeError):
            return False
        if not cls._TRUSTED_PY_BIN_NAME_RE.fullmatch(resolved.name):
            return False
        if _ptu._targets_governance_dir(str(exp)) or _ptu._targets_governance_dir(str(resolved)):
            return False
        blocked_roots: List[Path] = [Path("/tmp"), Path("/var/tmp"), Path("/dev/shm"), Path(tempfile.gettempdir())]
        for ws in workspaces:
            if ws is not None:
                blocked_roots.append(Path(ws))
        for br in blocked_roots:
            try:
                br_res = br.resolve()
                if is_within(exp, br) or is_within(resolved, br) or is_within(exp, br_res) or is_within(resolved, br_res):
                    return False
            except (OSError, RuntimeError):
                continue
        res_posix_l = resolved.as_posix().lower()
        if res_posix_l.startswith(cls._TRUSTED_SYSTEM_BIN_PREFIXES):
            return True
        if re.match(r"^[a-z]:/(?:python\d*|program files(?:\s*\(x86\))?/python\d*)/", res_posix_l):
            return True
        try:
            host_py = Path(sys.executable).resolve()
            if resolved == host_py:
                return True
            base_pref = Path(sys.base_prefix).resolve()
            if is_within(resolved, base_pref):
                return True
        except (OSError, RuntimeError):
            pass
        return False

    @classmethod
    def scrub_trusted_skill_script_heredoc_invocations(cls, cmd: str, workspaces: Sequence[Path] = ()) -> str:
        """
        Strips ONLY the verified POSIX-quoted stdin-data heredoc (`<<'DELIM'` or `<<"DELIM"`,
        including `<<-`) from standalone top-level invocations of an installed trusted skill's
        `.py` script, preserving the full command header intact so all downstream shields still
        inspect every argument and working-directory constraint. Never scrubs inside active outer
        heredocs, subshells, quotes, or using same-line inline `VAR=val` prefixes.
        """
        if "<<" not in cmd or "python" not in cmd.lower():
            return cmd
        if not any(cls._TRUSTED_SKILL_HEREDOC_LINE_RE.match(ln.rstrip("\r\n")) for ln in cmd.splitlines() if "<<" in ln):
            return cmd

        lines = cmd.splitlines(keepends=True)
        var_map: Dict[str, str] = {}
        out_lines: List[str] = []
        line_idx = 0
        subst_stack: List[str] = []
        in_bt = False
        qmode = ""
        pending_outer_heredocs: List[Tuple[str, str]] = []

        while line_idx < len(lines):
            raw_line = lines[line_idx]
            stripped_nl = raw_line.rstrip("\r\n")
            nl_suffix = raw_line[len(stripped_nl) :]

            if pending_outer_heredocs:
                out_lines.append(raw_line)
                odash, odelim = pending_outer_heredocs[0]
                cmp_outer = stripped_nl.lstrip("\t") if odash == "-" else stripped_nl
                if cmp_outer == odelim:
                    pending_outer_heredocs.pop(0)
                line_idx += 1
                continue

            if not subst_stack and not in_bt and not qmode:
                if _DANGEROUS_PY_ENV_RE.search(stripped_nl):
                    return cmd
                m_unset = cls._UNSET_VAR_RE.match(stripped_nl)
                if m_unset:
                    for uname in m_unset.group("names").split():
                        var_map.pop(uname, None)
                    out_lines.append(raw_line)
                    line_idx += 1
                    continue
                m_assign = cls._STANDALONE_SIMPLE_ASSIGN_RE.match(stripped_nl)
                if m_assign:
                    aname = m_assign.group("name")
                    if aname not in ("HOME", "PATH", "PWD", "OLDPWD", "IFS"):
                        aval = (
                            m_assign.group("sq")
                            if m_assign.group("sq") is not None
                            else (m_assign.group("dq") if m_assign.group("dq") is not None else (m_assign.group("bare") or ""))
                        )
                        if aval and "$(" not in aval and "`" not in aval:
                            var_map[aname] = cls._expand_var_map(aval, var_map)
                        else:
                            var_map.pop(aname, None)
                    out_lines.append(raw_line)
                    line_idx += 1
                    continue

                if "<<" in stripped_nl:
                    m_hd = cls._TRUSTED_SKILL_HEREDOC_LINE_RE.match(stripped_nl)
                    if m_hd:
                        head = m_hd.group("head") or ""
                        dash = m_hd.group("dash") or ""
                        delim = m_hd.group("delim") or ""
                        trail = m_hd.group("trail") or ""
                        if (
                            "<<" not in head
                            and not _DANGEROUS_PY_ENV_RE.search(head)
                            and not cls._has_unquoted_shell_control_or_redir(head)
                        ):
                            # POSIX 2.9.1: expand strictly from prior standalone assignments, never inline prefixes.
                            expanded_head = cls._expand_var_map(head, var_map)
                            if (
                                not _DANGEROUS_PY_ENV_RE.search(expanded_head)
                                and not cls._has_unquoted_shell_control_or_redir(expanded_head)
                            ):
                                try:
                                    toks = shlex.split(expanded_head, posix=True)
                                except ValueError:
                                    toks = []
                                idx = 0
                                inline_env_vals: List[Tuple[str, str]] = []
                                while idx < len(toks):
                                    m_ev = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", toks[idx])
                                    if m_ev:
                                        inline_env_vals.append((m_ev.group(1), m_ev.group(2)))
                                        idx += 1
                                        continue
                                    if toks[idx] in ("env", "command", "nice", "nohup", "time"):
                                        idx += 1
                                        continue
                                    break
                                valid_call = False
                                if idx < len(toks) and cls._is_trusted_python_executable(toks[idx], workspaces=workspaces):
                                    idx += 1
                                    flags_ok = True
                                    while idx < len(toks) and toks[idx].startswith("-"):
                                        opt = toks[idx]
                                        if opt in ("-W", "-X") and idx + 1 < len(toks):
                                            idx += 2
                                            continue
                                        if _SAFE_PY_CLI_OPT_RE.match(opt):
                                            idx += 1
                                            continue
                                        flags_ok = False
                                        break
                                    if flags_ok and idx < len(toks) and "$" not in toks[idx]:
                                        resolved_pair = cls._resolve_trusted_skill_script_path(toks[idx])
                                        if resolved_pair is not None:
                                            _script_p, skill_root = resolved_pair
                                            skill_root_norm = os.path.abspath(skill_root)
                                            args_clean = True
                                            for _ek, ev in inline_env_vals:
                                                if _ptu._targets_governance_dir(ev):
                                                    try:
                                                        ev_abs = os.path.abspath(os.path.expanduser(ev))
                                                    except OSError:
                                                        ev_abs = ""
                                                    if ev_abs != skill_root_norm:
                                                        args_clean = False
                                                        break
                                            if args_clean:
                                                for arg_tok in toks[idx + 1 :]:
                                                    check_parts = [arg_tok]
                                                    if "=" in arg_tok:
                                                        check_parts.append(arg_tok.split("=", 1)[1])
                                                    if any(_ptu._targets_governance_dir(cp) for cp in check_parts if cp):
                                                        args_clean = False
                                                        break
                                            if args_clean:
                                                valid_call = True
                                if valid_call:
                                    end_idx = line_idx + 1
                                    found_end = False
                                    while end_idx < len(lines):
                                        cand_ln = lines[end_idx].rstrip("\r\n")
                                        cmp_ln = cand_ln.lstrip("\t") if dash == "-" else cand_ln
                                        if cmp_ln == delim:
                                            found_end = True
                                            break
                                        end_idx += 1
                                    if found_end:
                                        extra_tail = f" {shlex.join(toks[idx + 1 :])}" if idx + 1 < len(toks) else ""
                                        out_lines.append(f"__TRUSTED_SKILL_PY__{extra_tail}{nl_suffix}")
                                        line_idx = end_idx + 1
                                        continue

            line_heredocs = cls._extract_unquoted_heredocs(stripped_nl, init_qmode=qmode)
            if line_heredocs:
                pending_outer_heredocs.extend(line_heredocs)
            qmode, in_bt = cls._advance_subst_state(stripped_nl, subst_stack, qmode, in_bt)
            out_lines.append(raw_line)
            line_idx += 1

        return "".join(out_lines)

    @staticmethod
    def _split_shell_pipelines(cmd: str) -> List[List[str]]:
        pipelines: List[List[str]] = []
        cur_pipe: List[str] = []
        buf: List[str] = []
        qmode = ""
        i = 0
        n = len(cmd)
        while i < n:
            ch = cmd[i]
            if not qmode:
                if ch == "\\" and i + 1 < n:
                    buf.append(cmd[i : i + 2])
                    i += 2
                    continue
                if ch in ("'", '"'):
                    qmode = ch
                    buf.append(ch)
                    i += 1
                    continue
                if ch == "#" and (not buf or buf[-1] in " \t\n"):
                    while i < n and cmd[i] != "\n":
                        i += 1
                    continue
                if cmd[i : i + 2] in ("&&", "||"):
                    stage = "".join(buf).strip()
                    if stage:
                        cur_pipe.append(stage)
                    if cur_pipe:
                        pipelines.append(cur_pipe)
                    cur_pipe = []
                    buf = []
                    i += 2
                    continue
                if ch in (";", "\n"):
                    stage = "".join(buf).strip()
                    if stage:
                        cur_pipe.append(stage)
                    if cur_pipe:
                        pipelines.append(cur_pipe)
                    cur_pipe = []
                    buf = []
                    i += 1
                    continue
                if ch == "|":
                    stage = "".join(buf).strip()
                    if stage:
                        cur_pipe.append(stage)
                    buf = []
                    i += 1
                    continue
                buf.append(ch)
                i += 1
            elif qmode == "'":
                buf.append(ch)
                if ch == "'":
                    qmode = ""
                i += 1
            else:
                if ch == "\\" and i + 1 < n:
                    buf.append(cmd[i : i + 2])
                    i += 2
                    continue
                buf.append(ch)
                if ch == '"':
                    qmode = ""
                i += 1
        stage = "".join(buf).strip()
        if stage:
            cur_pipe.append(stage)
        if cur_pipe:
            pipelines.append(cur_pipe)
        return pipelines

    @classmethod
    def _tokenize_shell_stage(cls, stage: str) -> Tuple[List[str], List[str]]:
        cleaned = re.sub(r"(?:^|\s)\d*>&\d+(?=\s|$)", " ", stage)
        try:
            raw_toks = shlex.split(cleaned, posix=True)
        except ValueError:
            raw_toks = [t.strip("'\"") for t in re.findall(r"'[^']*'|\"(?:\\.|[^\"\\])*\"|\S+", cleaned)]
        argv: List[str] = []
        in_redirs: List[str] = []
        i = 0
        while i < len(raw_toks):
            tok = raw_toks[i]
            if not argv and tok in cls._SHELL_CONTROL_PREFIXES:
                i += 1
                continue
            if tok in ("<", "0<") and i + 1 < len(raw_toks):
                in_redirs.append(raw_toks[i + 1])
                i += 2
                continue
            if tok.startswith("<") and not tok.startswith("<<") and not tok.startswith("<(") and len(tok) > 1:
                in_redirs.append(tok[1:])
                i += 1
                continue
            if tok in (">", ">>", "2>", "1>", "&>", ">|") and i + 1 < len(raw_toks):
                i += 2
                continue
            if re.match(r"^(?:\d*>>?|\&>)\S+$", tok):
                i += 1
                continue
            argv.append(tok)
            i += 1
        return argv, in_redirs

    @staticmethod
    def _cmd_basename(tok: str) -> str:
        base = tok.replace("\\", "/").rsplit("/", 1)[-1].lower()
        return base[:-4] if base.endswith(".exe") else base

    @staticmethod
    def _fast_unquoted_lower(cmd: str) -> str:
        return re.sub(r"\\(.)", r"\1", _unquote_single_tokens(cmd)).lower()

    @classmethod
    def detect_destructive_git_rm_or_xargs(cls, cmd: str) -> Optional[str]:
        low = cls._fast_unquoted_lower(cmd)
        if "rm" not in low and "xargs" not in low:
            return None
        for pipeline in cls._split_shell_pipelines(cmd):
            for stage in pipeline:
                argv, _ = cls._tokenize_shell_stage(stage)
                cmd_idx, via_xargs, exp_toks = _unwrap_shell_command_tokens(argv)
                if cmd_idx is None or cmd_idx >= len(exp_toks):
                    continue
                rem = exp_toks[cmd_idx:]
                base = cls._cmd_basename(rem[0])

                if base == "git":
                    gi = 1
                    while gi < len(rem) and rem[gi].startswith("-"):
                        gopt = rem[gi]
                        if gopt in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix") and gi + 1 < len(rem):
                            gi += 2
                        else:
                            gi += 1
                    if gi < len(rem) and rem[gi] == "rm":
                        has_force = False
                        has_safe = False
                        for tok in rem[gi + 1 :]:
                            if tok == "--":
                                break
                            if not tok.startswith("-") or tok == "-":
                                continue
                            if tok == "--force":
                                has_force = True
                            elif tok in ("--cached", "--dry-run"):
                                has_safe = True
                            elif not tok.startswith("--"):
                                short_chars = tok[1:]
                                if "f" in short_chars:
                                    has_force = True
                                if "n" in short_chars:
                                    has_safe = True
                        if has_force and not has_safe:
                            return (
                                "Forced git removal (`git rm -f` / `--force` without `--cached` or `--dry-run`) "
                                "permanently deletes tracked files (GEMINI.md Rule 12)."
                            )

                if via_xargs:
                    if base in ("unlink", "shred"):
                        return (
                            f"Dynamic bulk deletion via `xargs {base}` can delete arbitrary piped paths "
                            "and requires explicit human confirmation (GEMINI.md Rule 12)."
                        )
                    if base == "rm":
                        for rtok in rem[1:]:
                            if rtok == "--":
                                break
                            if rtok in ("--recursive", "--force") or (
                                rtok.startswith("-") and not rtok.startswith("--") and any(c in rtok[1:] for c in ("r", "R", "f"))
                            ):
                                return (
                                    "Dynamic bulk deletion via `xargs rm` (`-r`/`-f`) can delete arbitrary piped paths "
                                    "and requires explicit human confirmation (GEMINI.md Rule 12)."
                                )
                    if base in ("sh", "bash", "zsh", "dash", "ksh", "ash", "fish"):
                        return (
                            f"Dynamic shell execution via `xargs {base}` runs arbitrary piped arguments "
                            "and requires explicit human confirmation (GEMINI.md Rule 12)."
                        )
        return None

    @staticmethod
    def _normalize_cred_token(tok: str) -> str:
        s = tok.strip().strip("'\"")
        if not s:
            return ""
        # Strip attached curl short upload/form/config flags (`-d@.env`, `-T.env`, `-Ff=<.env`, `-K.env`)
        m_cf = re.match(r"^-[a-zA-Z]*F[^=\s]+=[@<](.+)$", s)
        if m_cf:
            s = m_cf.group(1)
        else:
            m_cd = re.match(r"^-[a-zA-Z]*d@(.+)$", s)
            if m_cd:
                s = m_cd.group(1)
            else:
                m_ct = re.match(r"^-[TK](.+)$", s)
                if m_ct:
                    s = m_ct.group(1)
                elif "=" in s and not s.startswith(("/", "~", ".")):
                    left, right = s.split("=", 1)
                    if right.startswith(("@", "<")):
                        s = right[1:]
                    elif left.startswith("--") and right:
                        m_inner_f = re.match(r"^[^=\s]+=[@<](.+)$", right)
                        s = m_inner_f.group(1) if m_inner_f else right
                elif s.startswith(("@", "<")):
                    s = s[1:]
        s = s.strip().strip("'\"")
        home_posix = Path.home().as_posix().rstrip("/")
        s = s.replace("\\", "/")
        s = s.replace("${HOME}", "~").replace("$HOME", "~")
        if home_posix and (s == home_posix or s.startswith(home_posix + "/")):
            s = "~" + s[len(home_posix) :]
        return s

    @classmethod
    def _classify_sensitive_cred_token(cls, tok: str) -> Optional[str]:
        norm = cls._normalize_cred_token(tok)
        if not norm:
            return None
        low = norm.lower().rstrip("/")
        base = low.rsplit("/", 1)[-1]
        if low.endswith(".pub"):
            return None
        if low == "/etc/shadow":
            return "host_cred"
        if "/.ssh/" in low or low.startswith("~/.ssh/") or low == "~/.ssh" or low.endswith("/.ssh"):
            if base in ("known_hosts", "known_hosts.old", "config", "authorized_keys"):
                return None
            if low in ("~/.ssh",) or low.endswith("/.ssh"):
                return "host_cred_dir"
            if (
                base.startswith("id_")
                or base.endswith(("_rsa", "_ed25519", "_ecdsa", "_dsa", ".pem", ".key"))
                or "private" in base
            ):
                return "host_cred"
            return None
        if low in ("~/.aws/credentials", "~/.aws") or low.endswith(("/.aws/credentials", "/.aws")):
            return "host_cred_dir" if low.endswith("/.aws") else "host_cred"
        if "/.gnupg/" in low or low.startswith("~/.gnupg/") or low == "~/.gnupg" or low.endswith("/.gnupg"):
            if low.endswith("/.gnupg"):
                return "host_cred_dir"
            if "private-keys" in low or "secring" in base or base.endswith((".gpg", ".asc", ".key")):
                return "host_cred"
            return None
        if low.endswith(("/.kube/config", "/.docker/config.json", "/.netrc", "/.npmrc", "/.pypirc")):
            return "host_cred"
        if base in (".netrc", ".npmrc", ".pypirc"):
            return "host_cred"
        if base == ".env" or base.startswith(".env."):
            if base in cls._SAFE_DOTENV_NAMES:
                return None
            return "dotenv"
        return None

    @staticmethod
    def _extract_subst_subcommands(tok: str) -> List[str]:
        """Extracts inner command text from `$(...)`, `<(...)`, and backtick substitutions inside a token."""
        subs: List[str] = []
        i = 0
        n = len(tok)
        while i < n:
            if tok[i : i + 2] in ("$(", "<(", ">("):
                start = i + 2
                depth = 1
                j = start
                q = ""
                while j < n and depth > 0:
                    c = tok[j]
                    if not q:
                        if c == "\\" and j + 1 < n:
                            j += 2
                            continue
                        if c in ("'", '"'):
                            q = c
                        elif c == "(":
                            depth += 1
                        elif c == ")":
                            depth -= 1
                            if depth == 0:
                                break
                    elif q == "'":
                        if c == "'":
                            q = ""
                    else:
                        if c == "\\" and j + 1 < n:
                            j += 2
                            continue
                        if c == '"':
                            q = ""
                    j += 1
                inner = tok[start:j].strip()
                if inner:
                    subs.append(inner)
                i = j + 1
                continue
            if tok[i] == "`":
                j = i + 1
                while j < n and tok[j] != "`":
                    if tok[j] == "\\" and j + 1 < n:
                        j += 2
                        continue
                    j += 1
                inner = tok[i + 1 : j].strip()
                if inner:
                    subs.append(inner)
                i = j + 1
                continue
            i += 1
        return subs

    @classmethod
    def _extract_stage_cred_hits(
        cls,
        raw_argv: List[str],
        in_redirs: List[str],
        *,
        _depth: int = 0,
    ) -> Tuple[str, List[str], List[Tuple[str, str]], bool]:
        """Returns `(base, unwrapped_argv, cred_hits, nested_net_sink)` for one pipeline stage."""
        cmd_idx, _via_xargs, exp_toks = _unwrap_shell_command_tokens(raw_argv)
        pre_toks = exp_toks[:cmd_idx] if cmd_idx is not None else exp_toks
        argv = exp_toks[cmd_idx:] if (cmd_idx is not None and cmd_idx < len(exp_toks)) else []
        hits: List[Tuple[str, str]] = []
        nested_net = False

        for pt in pre_toks:
            kp = cls._classify_sensitive_cred_token(pt)
            if kp is not None:
                hits.append((pt, kp))
        for r in in_redirs:
            kr = cls._classify_sensitive_cred_token(r)
            if kr is not None:
                hits.append((r, kr))

        if not argv:
            return "", [], hits, nested_net

        base = cls._cmd_basename(argv[0])
        i = 1
        while i < len(argv):
            tok = argv[i]
            if base in cls._SSH_AUTH_BINS:
                if tok == "-i" and i + 1 < len(argv):
                    i += 2
                    continue
                if tok.startswith("-i") and len(tok) > 2:
                    i += 1
                    continue
                if tok == "-o" and i + 1 < len(argv) and argv[i + 1].lower().startswith("identityfile="):
                    i += 2
                    continue
                if tok.lower().startswith("-oidentityfile="):
                    i += 1
                    continue
                if base == "rsync" and (tok in ("-e", "--rsh") or tok.startswith("--rsh=")):
                    rsh_val = tok.split("=", 1)[1] if tok.startswith("--rsh=") else (argv[i + 1] if i + 1 < len(argv) else "")
                    step = 1 if tok.startswith("--rsh=") else 2
                    if rsh_val and _depth < 3:
                        for sub_pipe in cls._split_shell_pipelines(rsh_val):
                            for sub_st in sub_pipe:
                                s_argv, s_in = cls._tokenize_shell_stage(sub_st)
                                sb, s_unw, s_hits, s_net = cls._extract_stage_cred_hits(s_argv, s_in, _depth=_depth + 1)
                                hits.extend(s_hits)
                                if s_net or (sb and sb != "ssh" and cls._stage_is_network_exfil_sink(sb, s_unw)):
                                    nested_net = True
                    i += step
                    continue
            if base == "git" and len(argv) > 1 and argv[1] == "commit" and tok in ("-m", "--message") and i + 1 < len(argv):
                i += 2
                continue
            k = cls._classify_sensitive_cred_token(tok)
            if k is not None:
                hits.append((tok, k))
            else:
                if _depth < 3 and any(m in tok for m in ("$(", "`", "<(", ">(")):
                    for sub_cmd in cls._extract_subst_subcommands(tok):
                        for sub_pipe in cls._split_shell_pipelines(sub_cmd):
                            for sub_st in sub_pipe:
                                s_argv, s_in = cls._tokenize_shell_stage(sub_st)
                                sb, s_unw, s_hits, s_net = cls._extract_stage_cred_hits(s_argv, s_in, _depth=_depth + 1)
                                hits.extend(s_hits)
                                if s_net or cls._stage_is_network_exfil_sink(sb, s_unw):
                                    nested_net = True
                if base.startswith("python") or base in ("py", "node", "nodejs", "bun", "deno", "ruby", "perl", "php"):
                    for m_lit in re.finditer(r"'([^'\n]{1,256})'|\"([^\"\n]{1,256})\"", tok):
                        lit_s = m_lit.group(1) if m_lit.group(1) is not None else (m_lit.group(2) or "")
                        kl = cls._classify_sensitive_cred_token(lit_s)
                        if kl is not None:
                            hits.append((lit_s, kl))
            i += 1
        return base, argv, hits, nested_net

    @classmethod
    def _stage_is_network_exfil_sink(cls, base: str, argv: List[str]) -> bool:
        if base in cls._NET_EXFIL_BINS:
            return True
        if base == "rsync":
            return any((":" in t and not t.startswith("-") and not re.match(r"^[A-Za-z]:[/\\]", t)) or t.startswith("rsync://") for t in argv[1:])
        if base.startswith("python") or base in ("py", "node", "nodejs", "bun", "deno", "ruby", "perl", "php"):
            joined = " ".join(argv[1:]).lower()
            if any(tok in joined for tok in ("urllib", "http.client", "requests.", "httpx", "socket.", "fetch(", "net/http", "lwp::", "curl_init")):
                return True
        return False

    @classmethod
    def _cut_safe_delim_fields(cls, cut_argv: List[str], expected_delim: str) -> Optional[str]:
        """Returns `'1'` or `'1,2'` if `cut` uses `expected_delim`, no `--complement`, and only safe fields."""
        if not cut_argv or cls._cmd_basename(cut_argv[0]) != "cut":
            return None
        has_delim = False
        fields_spec: Optional[str] = None
        j = 1
        while j < len(cut_argv):
            a = cut_argv[j]
            if a == "--":
                break
            if a == "--complement":
                return None
            if a == f"-d{expected_delim}" or a == f"--delimiter={expected_delim}":
                has_delim = True
            elif a in ("-d", "--delimiter") and j + 1 < len(cut_argv):
                if cut_argv[j + 1] == expected_delim:
                    has_delim = True
                j += 2
                continue
            elif a.startswith("-f") and len(a) > 2:
                fields_spec = a[2:]
            elif a.startswith("--fields="):
                fields_spec = a.split("=", 1)[1]
            elif a in ("-f", "--fields") and j + 1 < len(cut_argv):
                fields_spec = cut_argv[j + 1]
                j += 2
                continue
            j += 1
        if not has_delim or fields_spec not in ("1", "1,2"):
            return None
        return fields_spec

    @classmethod
    def _stage_matches_non_printing_cred_allowlist(
        cls,
        base: str,
        argv: List[str],
        next_stage_argv: Optional[List[str]],
        hits: List[Tuple[str, str]],
    ) -> bool:
        if base in cls._NON_PRINTING_CRED_BINS:
            return True
        if base in ("grep", "egrep", "fgrep", "rg"):
            has_with_filename = False
            has_line_num = False
            gi = 1
            while gi < len(argv):
                tok = argv[gi]
                if tok == "--":
                    break
                if tok in ("--quiet", "--silent", "--files-with-matches", "--files-without-match", "--count"):
                    return True
                if tok == "--with-filename":
                    has_with_filename = True
                    gi += 1
                    continue
                if tok == "--line-number":
                    has_line_num = True
                    gi += 1
                    continue
                if tok in cls._GREP_VAL_FLAGS:
                    gi += 2
                    continue
                if tok.startswith("--") and "=" in tok:
                    gi += 1
                    continue
                if tok.startswith("-") and not tok.startswith("--"):
                    for ch in tok[1:]:
                        if ch in cls._GREP_SHORT_VAL_CHARS:
                            break
                        if ch in ("q", "l", "L", "c"):
                            return True
                        if ch == "H":
                            has_with_filename = True
                        elif ch == "n":
                            has_line_num = True
                gi += 1
            if next_stage_argv:
                cf = cls._cut_safe_delim_fields(next_stage_argv, ":")
                if cf == "1" and has_with_filename:
                    return True
                if cf == "1,2" and has_with_filename and has_line_num:
                    return True
            return False
        if base == "cut":
            # Only safe for `.env*` key=value lines (never private keys/shadow files lacking `=`).
            if not hits or not all(k == "dotenv" for _, k in hits):
                return False
            return cls._cut_safe_delim_fields(argv, "=") == "1"
        if base == "ssh-keygen":
            return any(a in ("-l", "-y", "-F", "-R") for a in argv[1:])
        if base == "git":
            gi = 1
            while gi < len(argv) and argv[gi].startswith("-"):
                if argv[gi] in ("-C", "-c", "--git-dir", "--work-tree") and gi + 1 < len(argv):
                    gi += 2
                else:
                    gi += 1
            if gi >= len(argv):
                return False
            sub = argv[gi]
            if sub in cls._GIT_BENIGN_CRED_SUBCMDS:
                return True
            if sub == "rm":
                return "--cached" in argv[gi + 1 :]
            if sub == "grep":
                has_line_num = False
                no_filename = False
                j = gi + 1
                while j < len(argv):
                    tok = argv[j]
                    if tok == "--":
                        break
                    if tok in ("-q", "--quiet", "-l", "--name-only", "--files-with-matches", "-c", "--count"):
                        return True
                    if tok in ("-e", "-f", "--max-depth") and j + 1 < len(argv):
                        j += 2
                        continue
                    if tok in ("-h", "--no-filename"):
                        no_filename = True
                    elif tok in ("-n", "--line-number"):
                        has_line_num = True
                    elif tok.startswith("-") and not tok.startswith("--"):
                        for ch in tok[1:]:
                            if ch in ("e", "f"):
                                break
                            if ch in ("q", "l", "c"):
                                return True
                            if ch == "h":
                                no_filename = True
                            elif ch == "n":
                                has_line_num = True
                    j += 1
                if next_stage_argv and not no_filename:
                    cf = cls._cut_safe_delim_fields(next_stage_argv, ":")
                    if cf == "1":
                        return True
                    if cf == "1,2" and has_line_num:
                        return True
                return False
        return False

    @classmethod
    def detect_credential_access_or_exfil(cls, cmd: str) -> Optional[Tuple[str, str]]:
        expanded = _expand_simple_shell_vars(cmd)
        low = cls._fast_unquoted_lower(expanded)
        if not any(tok in low for tok in cls._CRED_FAST_TOKENS):
            return None

        pending_force_ask: Optional[str] = None
        for pipeline in cls._split_shell_pipelines(expanded):
            parsed_stages: List[Tuple[str, List[str], List[Tuple[str, str]], bool]] = []
            for stage in pipeline:
                raw_argv, in_redirs = cls._tokenize_shell_stage(stage)
                base, argv, hits, nested_net = cls._extract_stage_cred_hits(raw_argv, in_redirs)
                parsed_stages.append((base, argv, hits, nested_net))

            pipeline_cred_hits = [h for _, _, hs, _ in parsed_stages for h in hs]
            if not pipeline_cred_hits:
                continue

            if any(
                nested_net or cls._stage_is_network_exfil_sink(b, a)
                for b, a, _, nested_net in parsed_stages
            ):
                kinds = sorted({k for _, k in pipeline_cred_hits})
                label = "host credential store" if any(k.startswith("host_cred") for k in kinds) else "`.env` file"
                return (
                    "deny",
                    f"Network transfer or exfiltration of {label} via shell pipeline is prohibited (GEMINI.md Rule 12).",
                )

            for idx_s, (base, argv, hits, _nested_net) in enumerate(parsed_stages):
                if not hits:
                    continue
                non_dir_hits = [h for h in hits if h[1] != "host_cred_dir"]
                if not non_dir_hits and base not in ("tar", "zip", "cp", "mv", "rsync", "cat", "grep", "rg", "find"):
                    continue
                next_argv = parsed_stages[idx_s + 1][1] if idx_s + 1 < len(parsed_stages) else None
                if cls._stage_matches_non_printing_cred_allowlist(base, argv, next_argv, hits):
                    continue
                if pending_force_ask is None:
                    is_host = any(k.startswith("host_cred") for _, k in hits)
                    target_desc = "private host credential store" if is_host else "`.env` secret file"
                    pending_force_ask = (
                        f"Shell access reading or dumping {target_desc} (`{base or 'redirection'}`) risks exposing secrets "
                        "and requires explicit human confirmation (GEMINI.md Rule 12)."
                    )

        if pending_force_ask is not None:
            return ("force_ask", pending_force_ask)
        return None


def _scrub_verified_readonly_python_invocations(
    cmd: str,
    *,
    allow_trusted_skill_heredoc: bool = False,
) -> Tuple[str, bool, List[str]]:
    """
    Replaces standalone top-level verified pure read-only `python3 -c` and `python3 <<EOF` spans
    with `__RO_PY__`. Never scrubs inside `$(...)`, `<(...)`, `>(...)`, or backticks.
    Trusted skill-script quoted-heredoc scrubbing is strictly opt-in (`allow_trusted_skill_heredoc=True`)
    so `_shell_has_unquoted_mutation`, `cwd` governance checks, and Rule 9/17/MCP shields remain fail-closed.
    Returns `(scrubbed_cmd, has_unverified_interpreter, mutating_python_sources)`.
    """
    if allow_trusted_skill_heredoc:
        cmd = _SkillAndCredShellGuard.scrub_trusted_skill_script_heredoc_invocations(cmd)
    has_unverified = bool(_NON_PYTHON_INTERP_RE.search(cmd)) or _JsEvalInspector.has_node_bun_eval_or_preload_flag(cmd)
    mutating_sources: List[str] = []
    if not _ANY_PYTHON_INLINE_OR_HEREDOC_RE.search(cmd):
        return cmd, has_unverified, mutating_sources

    lines = cmd.splitlines(keepends=True)
    processed_lines: List[str] = []
    line_idx = 0
    subst_stack: List[str] = []
    subst_qmode = ""
    in_backtick_subst = False

    def _advance_subst_state(line_str: str) -> None:
        nonlocal subst_qmode, in_backtick_subst
        subst_qmode, in_backtick_subst = _SkillAndCredShellGuard._advance_subst_state(
            line_str, subst_stack, subst_qmode, in_backtick_subst
        )

    while line_idx < len(lines):
        raw_line = lines[line_idx]
        stripped_nl = raw_line.rstrip("\r\n")
        nl_suffix = raw_line[len(stripped_nl) :]
        if (
            not subst_stack
            and not in_backtick_subst
            and not subst_qmode
            and "<<" in stripped_nl
            and "python" in stripped_nl.lower()
        ):
            m_hd = _HEREDOC_PY_HEADER_RE.match(stripped_nl)
            if m_hd and not _DANGEROUS_PY_ENV_RE.search(stripped_nl):
                lead_part = m_hd.group("lead") or ""
                m_py_bin = re.search(r"(?P<bin>(?:[^\s;|&'\"`]*/)?python3?(?:\.\d+)?)\b", lead_part, re.IGNORECASE)
                py_bin_raw = m_py_bin.group("bin") if m_py_bin else ""
                bin_ok = bool(py_bin_raw) and (
                    ("/" not in py_bin_raw and "\\" not in py_bin_raw)
                    or py_bin_raw.startswith(("/usr/bin/", "/usr/local/bin/", "/bin/", "/opt/homebrew/bin/"))
                )
                dash = m_hd.group("dash")
                quote_ch = m_hd.group("q")
                delim = m_hd.group("delim")
                trail = m_hd.group("trail") or ""
                trail_head = re.split(r"(?:&&|\|\||;)", trail, maxsplit=1)[0]
                trail_head_clean = bool(re.fullmatch(r"\s*(?:#.*)?", trail_head))
                if bin_ok and trail_head_clean and not _segment_has_unquoted_redirection_or_subst(trail):
                    body_lines: List[str] = []
                    end_idx = line_idx + 1
                    found_end = False
                    while end_idx < len(lines):
                        cand_ln = lines[end_idx].rstrip("\r\n")
                        cmp_ln = cand_ln.lstrip("\t") if dash == "-" else cand_ln
                        if cmp_ln == delim:
                            found_end = True
                            break
                        body_lines.append(cmp_ln if dash == "-" else cand_ln)
                        end_idx += 1
                    if found_end:
                        body_src = "\n".join(body_lines)
                        raw_body_block = "".join(lines[line_idx + 1 : end_idx])
                        unquoted_unsafe = (not quote_ch) and (
                            "$" in body_src or "`" in body_src or "\\\n" in raw_body_block or "\\\r\n" in raw_body_block
                        )
                        if not unquoted_unsafe and _is_pure_readonly_python_snippet(body_src):
                            _advance_subst_state(trail)
                            processed_lines.append(f"__RO_PY__{trail}{nl_suffix}")
                            line_idx = end_idx + 1
                            continue
                        has_unverified = True
                        if not unquoted_unsafe:
                            mutating_sources.append(body_src)
                        _advance_subst_state(stripped_nl)
                        processed_lines.extend(lines[line_idx : end_idx + 1])
                        line_idx = end_idx + 1
                        continue
            has_unverified = True
        _advance_subst_state(stripped_nl)
        processed_lines.append(raw_line)
        line_idx += 1

    rebuilt = "".join(processed_lines)
    if not _ANY_PYTHON_INLINE_OR_HEREDOC_RE.search(rebuilt):
        return rebuilt, has_unverified, mutating_sources

    out_chunks: List[str] = []
    seg_start = 0
    i = 0
    n = len(rebuilt)
    qmode = ""
    paren_depth = 0
    saw_pipe_in_seg = False

    def _can_ast_parse_cleanly(source: str) -> bool:
        if not isinstance(source, str) or not source.strip() or len(source) > 65536 or "\x00" in source:
            return False
        dedented = textwrap.dedent(source)
        if _check_pep263_cookie(dedented) is not None or _check_pep263_cookie(source) is not None:
            return False
        try:
            ast.parse(dedented.encode("utf-8"), mode="exec")
            return True
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return False

    def _process_top_segment(seg_text: str, piped: bool) -> str:
        nonlocal has_unverified
        if "python" not in seg_text.lower() or not _ANY_PYTHON_INLINE_OR_HEREDOC_RE.search(seg_text):
            return seg_text
        _py_m_has_write, _ = _FlightShellClassifier.inspect_py_tool_write(seg_text)
        if piped or paren_depth > 0:
            m_mod = re.search(r"\bpython3?(?:\.\d+)?(?:\.exe)?\b[^\n;|&]*\s-[A-Za-z0-9]*m\s*([A-Za-z0-9_.]+)", seg_text)
            if (
                m_mod
                and m_mod.group(1).lower() in _READONLY_PY_M_MODULES
                and not re.search(r"\s-[A-Za-z0-9]*[ci]\b|<<", seg_text)
                and not _py_m_has_write
            ):
                return seg_text
            has_unverified = True
            return seg_text
        m_mod_top = re.search(r"\bpython3?(?:\.\d+)?(?:\.exe)?\b[^\n;|&]*\s-[A-Za-z0-9]*m\s*([A-Za-z0-9_.]+)", seg_text)
        if m_mod_top and not re.search(r"\s-[A-Za-z0-9]*[ci]\b|<<", seg_text):
            if m_mod_top.group(1).lower() not in _READONLY_PY_M_MODULES or _py_m_has_write:
                has_unverified = True
            return seg_text
        py_cands = _try_extract_standalone_py_c(seg_text, all_candidates=True)
        if not py_cands:
            has_unverified = True
            return seg_text
        parseable_cands = [c for c in py_cands if _can_ast_parse_cleanly(c)]
        if parseable_cands and all(_is_pure_readonly_python_snippet(c) for c in parseable_cands):
            leading_ws = seg_text[: len(seg_text) - len(seg_text.lstrip())]
            trailing_ws = seg_text[len(seg_text.rstrip()) :]
            return f"{leading_ws}__RO_PY__{trailing_ws}"
        has_unverified = True
        if parseable_cands:
            for c in parseable_cands:
                if not _is_pure_readonly_python_snippet(c):
                    mutating_sources.append(c)
        else:
            mutating_sources.extend(py_cands)
        return seg_text

    while i < n:
        ch = rebuilt[i]
        if not qmode:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch in ("'", '"'):
                qmode = ch
                i += 1
                continue
            if ch == "(":
                paren_depth += 1
                i += 1
                continue
            if ch == ")":
                paren_depth = max(0, paren_depth - 1)
                i += 1
                continue
            if paren_depth == 0:
                if ch in (";", "\n"):
                    out_chunks.append(_process_top_segment(rebuilt[seg_start:i], saw_pipe_in_seg))
                    out_chunks.append(ch)
                    i += 1
                    seg_start = i
                    saw_pipe_in_seg = False
                    continue
                if rebuilt[i : i + 2] in ("&&", "||"):
                    out_chunks.append(_process_top_segment(rebuilt[seg_start:i], saw_pipe_in_seg))
                    out_chunks.append(rebuilt[i : i + 2])
                    i += 2
                    seg_start = i
                    saw_pipe_in_seg = False
                    continue
                if ch == "|" and rebuilt[i : i + 2] != "||":
                    saw_pipe_in_seg = True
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

    out_chunks.append(_process_top_segment(rebuilt[seg_start:], saw_pipe_in_seg))
    return "".join(out_chunks), has_unverified, mutating_sources


@functools.lru_cache(maxsize=256)
def _compiled_governance_root_patterns(root: str) -> Tuple[re.Pattern[str], ...]:
    escaped = re.escape(root)
    rx_flags = re.IGNORECASE if re.match(r"^[A-Za-z]:[/\\]", root) else 0
    interp_names = r"(?:python3?(?:\.\d+)?|py|node|nodejs|deno|bun|ruby|perl|php|lua)(?:\.(?:exe|EXE))?"
    ro_m_mods = r"(?:unittest|pytest|mypy|ruff|flake8|doctest|ast|tokenize|dis)"
    py_m_write_guard = (
        r"(?![^\n;|&]*(?:\s[\"']?(?:-o(?:\b|\S)"
        r"|--(?:outfile|output-file|output|log-file|override-ini|config|config-file|settings-path|junitxml|junit-xml|html|html-report|xml-report|txt-report|cobertura-xml-report|linecoverage-report|linecount-report|lineprecision-report|any-exprs-report|xslt-html-report|xslt-txt-report|cov-report|shadow-file|cache-dir|resultlog|basetemp)(?:=|\s)"
        r"|--(?:fix(?:-[a-z]+)?|add-noqa)\b)|\s[\"']?format\b))"
    )
    non_hd_flags = rf"\s-(?:[A-Za-z0-9]*[ce]\S*|[A-Za-z0-9]*i\S*|p[ie]\S*|[A-Za-z0-9]*m\s*(?!{ro_m_mods}\b{py_m_write_guard})\S+)"
    interp_flags = rf"(?:{non_hd_flags}|<<)"
    js_interp_names = r"(?:node|nodejs|bun)(?:\.(?:exe|EXE))?"
    js_interp_flags = r"\s['\"]?-(?:[A-Za-z0-9]*[epr](?=\s|['\"]|=|$)|-(?:eval|print|require|import|preload|loader)(?:=|\s|$))"
    same_seg_span = r"(?:[^'\"\n;|&]|'[^']*'|\"(?:\\.|[^\"\\])*\")*?"
    after_flag_span = r"(?:[^'\"\n;|&]|'[^']*'|\"(?:\\.|[^\"\\])*\")*?(?:'[^'\n]*?|\"(?:\\.|[^\"\\\n])*?)?"
    return (
        re.compile(rf">{{1,2}}\|?\s*['\"]?{escaped}", rx_flags),
        re.compile(rf"\b(?:cd|pushd)\s+(?:(?:/[dD]|-[LP]+|--)\s+)*['\"]?{escaped}", rx_flags),
        re.compile(
            rf"{_ShellLex.MUTATING_VERB_CMD_PAT}(?:[^\n;|&]*|\s*\$\([\s\S]*?){escaped}",
            rx_flags,
        ),
        re.compile(
            rf"{escaped}[^\n;&]*\|\s*{_CMD_WRAPPER_PREFIX}xargs\b[^\n;&]*\b(?:rm|mv|cp|chmod|chattr|chown|tee|touch|mkdir|rmdir|ln|install|rsync|tar|dd|truncate|shred|patch|unzip|unlink|sed|{interp_names}|(?:ba|z|da|k)?sh)\b",
            rx_flags,
        ),
        re.compile(rf"\bfind\b[^\n;|&]*{escaped}[^\n;|&]*\s-(?:delete|exec|execdir|ok)\b", rx_flags),
        re.compile(
            rf"\bsed(?:\.(?:exe|EXE))?\b[^\n;|&]*(?:"
            rf"\s['\"]?-(?:[A-Za-z]*[if]|-(?:in-place|file)(?:=|\s|\b))[^\n;|&]*{escaped}"
            rf"|{escaped}[^\n;|&]*\s['\"]?-(?:[A-Za-z]*[if]|-(?:in-place|file)(?:=|\s|\b))"
            rf"|['\"](?:[^'\"]*?[;{{\n\s0-9$,/!])?[wW]\s*[^\n;|&'\"]*{escaped}"
            rf"|(?:^|\s|-e\s*|--expression=)[0-9$,~+!]*[wW]\s*[^\s;|&'\"]*{escaped}"
            rf")",
            rx_flags,
        ),
        re.compile(
            rf"(?:\bcurl(?:\.(?:exe|EXE))?\b[^\n;|&]*(?:\s['\"]?-[A-Za-z]*[oO]|\s['\"]?--(?:output|output-dir|remote-name|remote-name-all)(?:=|\s|$))"
            rf"|\bwget(?:\.(?:exe|EXE))?\b[^\n;|&]*(?:\s['\"]?-[A-Za-z]*[OP]|\s['\"]?--(?:output-document|directory-prefix)(?:=|\s)))[^\n;|&]*{escaped}"
            rf"|\bcurl(?:\.(?:exe|EXE))?\b[^\n;|&]*{escaped}[^\n;|&]*(?:\s['\"]?-[A-Za-z]*[oO]|\s['\"]?--(?:output|output-dir|remote-name|remote-name-all)(?:=|\s|$))"
            rf"|\bwget(?:\.(?:exe|EXE))?\b[^\n;|&]*{escaped}[^\n;|&]*(?:\s['\"]?-[A-Za-z]*[OP]|\s['\"]?--(?:output-document|directory-prefix)(?:=|\s))",
            rx_flags,
        ),
        re.compile(
            rf"(?:\b{interp_names}\b{same_seg_span}(?:{non_hd_flags}{after_flag_span}{escaped}|<<[\s\S]*?{escaped})|\b{js_interp_names}\b{same_seg_span}{js_interp_flags}{after_flag_span}{escaped}|{escaped}{same_seg_span}(?:\b{interp_names}\b{same_seg_span}{interp_flags}|\b{js_interp_names}\b{same_seg_span}{js_interp_flags}|\|\s*(?:[A-Za-z0-9_.=/-]+\s+)*{interp_names}\b))",
            rx_flags,
        ),
    )


def _command_mutates_governance(cmd: str) -> bool:
    """Detects shell commands that write, copy, move, delete, or chmod inside protected governance or Guard state/runtime trees."""
    ro_scrubbed_cmd, saw_unverified_interp, mutating_py_sources = _scrub_verified_readonly_python_invocations(
        cmd, allow_trusted_skill_heredoc=True
    )
    comment_free_ro = _strip_unquoted_shell_comments(ro_scrubbed_cmd)
    unquoted_expanded = _normalize_shell_paths(_unquote_single_tokens(_expand_simple_shell_vars(comment_free_ro)))
    glob_rewritten = _normalize_governance_globs(unquoted_expanded)
    had_glob_rewrite = glob_rewritten != unquoted_expanded
    norm_cmd = _normalize_shell_paths(glob_rewritten)
    has_dotdot_escape = bool(_SHELL_DOTDOT_TOKEN_RE.search(norm_cmd))

    def _path_spellings(p: Path) -> List[str]:
        raw_s = str(p)
        posix_s = p.as_posix()
        esc_bs = raw_s.replace("\\", "\\\\")
        if re.match(r"^[A-Za-z]:/", posix_s):
            win_s = posix_s.replace("/", "\\")
            return list(dict.fromkeys([raw_s, posix_s, win_s, esc_bs, win_s.replace("\\", "\\\\")]))
        return list(dict.fromkeys([raw_s, posix_s, esc_bs]))

    has_parent_escape = (
        has_dotdot_escape
        or bool(_SHELL_DOTDOT_TOKEN_RE.search(ro_scrubbed_cmd.replace("\\", "/")))
        or bool(re.search(r"(?:\.parents?\b|\bdirname\b)", ro_scrubbed_cmd))
    )

    for mut_src in mutating_py_sources:
        if _python_ast_targets_governance(mut_src):
            return True

    # Catch unverified/mutating inline/heredoc/piped interpreter scripts referencing home/env governance paths
    if saw_unverified_interp:
        inline_cmd = ro_scrubbed_cmd
        if not has_parent_escape and "symlink" not in ro_scrubbed_cmd:
            st_variants = "|".join(re.escape(s) for s in _path_spellings(_ptu.state_dir()))
            inline_cmd = re.sub(
                r"(?:['\"]\.local['\"]\s*/\s*['\"]state['\"]\s*/\s*['\"]plumb(?:work|-guard)['\"]\s*/\s*['\"]staging['\"]|"
                rf"(?:{st_variants})(?:[/\\]|\\\\)+staging(?=[/\\]|['\"\s,)])|"
                r"(?:~|\$HOME|[^\s'\"]+)(?:[/\\]|\\\\)+\.local(?:[/\\]|\\\\)+state(?:[/\\]|\\\\)+plumb(?:work|-guard)(?:[/\\]|\\\\)+staging(?=[/\\]|['\"\s,)]))",
                "__RUNTIME_STAGING__",
                inline_cmd,
            )
        if re.search(
            r"(?:['\"]\.gemini['\"]\s*(?:/|,)\s*['\"](?:config|GEMINI\.md|AGENTS\.md)['\"]|"
            r"\.gemini(?:[/\\]|\\\\)+(?:config|GEMINI\.md|AGENTS\.md)|"
            r"(?:\.local(?:[/\\]|\\\\)+(?:state|share)|/usr/(?:bin|lib|share))(?:[/\\]|\\\\)+plumb(?:work|-guard|-porter)|"
            r"Programs(?:[/\\]|\\\\)+plumb-guard|"
            r"['\"](?:state|share|lib|bin|Programs)['\"]\s*(?:/|,)\s*['\"]plumb(?:work|-guard|-porter)['\"]|"
            r"['\"]\.local['\"]\s*(?:/|,)\s*['\"]bin['\"]\s*(?:/|,)\s*['\"]plumb-|"
            r"\.local(?:[/\\]|\\\\)+bin(?:[/\\]|\\\\)+plumb-|"
            r"\b(?:ANTIGRAVITY_CONFIG_DIR|PLUMB_GUARD_STATE_DIR|ANTIGRAVITY_STATE_DIR|PLUMB_GUARD_DATA_DIR|PLUMBWORK_SHARE_DIR)\b)",
            inline_cmd,
            re.IGNORECASE,
        ):
            return True
        if re.search(r"['\"]\.gemini['\"]", inline_cmd, re.IGNORECASE) and re.search(
            r"['\"](?:config|GEMINI\.md|AGENTS\.md)['\"]", inline_cmd, re.IGNORECASE
        ):
            return True

    home = Path.home()
    cfg_roots = list(
        dict.fromkeys(
            [
                *(sp for p in _ptu._config_root_candidates() for sp in _path_spellings(p)),
                "~/.gemini/config",
                "$HOME/.gemini/config",
            ]
        )
    )
    gemini_top_files = [
        *_path_spellings(home / ".gemini" / "GEMINI.md"),
        *_path_spellings(home / ".gemini" / "AGENTS.md"),
        "~/.gemini/GEMINI.md",
        "$HOME/.gemini/GEMINI.md",
        "~/.gemini/AGENTS.md",
        "$HOME/.gemini/AGENTS.md",
    ]
    for cfg_cand in _ptu._config_root_candidates():
        if cfg_cand.name == "config" and cfg_cand.parent.name == ".gemini":
            gemini_top_files.extend(_path_spellings(cfg_cand.parent / "GEMINI.md"))
            gemini_top_files.extend(_path_spellings(cfg_cand.parent / "AGENTS.md"))
    state_roots = list(
        dict.fromkeys(
            [
                *(sp for p in _ptu._state_root_candidates() for sp in _path_spellings(p)),
                "~/.local/state/plumbwork",
                "$HOME/.local/state/plumbwork",
                "~/.local/state/plumb-guard",
                "$HOME/.local/state/plumb-guard",
            ]
        )
    )
    custom_root_tokens: List[str] = []
    for c_root in _ptu._custom_enforced_governance_roots():
        custom_root_tokens.extend(_path_spellings(c_root))
        try:
            rel_home = c_root.relative_to(home).as_posix()
            if rel_home and rel_home != ".":
                custom_root_tokens.append(f"~/{rel_home}")
                custom_root_tokens.append(f"$HOME/{rel_home}")
        except ValueError:
            pass
    share_tokens = [sp for sh in share_dir_candidates() for sp in _path_spellings(sh)]
    guard_roots = list(
        dict.fromkeys(
            state_roots
            + gemini_top_files
            + [
                *_path_spellings(data_dir()),
                *_path_spellings(data_dir() / "runtime"),
                *_path_spellings(data_dir() / "snapshots"),
                "~/.local/share/plumbwork",
                "$HOME/.local/share/plumbwork",
                "~/.local/share/plumb-guard",
                "$HOME/.local/share/plumb-guard",
                *_path_spellings(home / ".local" / "bin" / "plumb-guard"),
                *_path_spellings(home / ".local" / "bin" / "plumb-porter"),
                "~/.local/bin/plumb-guard",
                "$HOME/.local/bin/plumb-guard",
                "~/.local/bin/plumb-porter",
                "$HOME/.local/bin/plumb-porter",
                "/usr/bin/plumb-guard",
                "/usr/bin/plumb-porter",
                "/usr/lib/plumb-guard",
                *share_tokens,
                *(
                    [
                        *_path_spellings(home / ".local" / "bin" / "porter"),
                        "~/.local/bin/porter",
                        "$HOME/.local/bin/porter",
                    ]
                    if (home / ".local" / "bin" / "porter") in _ptu._governance_roots()
                    else []
                ),
                *(
                    _path_spellings(windows_launcher_dir())
                    if os.name == "nt"
                    else []
                ),
                *custom_root_tokens,
            ]
        )
    )
    roots = list(dict.fromkeys(cfg_roots + guard_roots))

    def _root_in(tok: str, hay: str, hay_lower: str) -> bool:
        if len(tok) >= 3 and tok[1] == ":" and tok[0].isascii() and tok[0].isalpha() and tok[2] in ("/", "\\"):
            return tok.lower() in hay_lower
        return tok in hay

    var_exp_ro = _expand_simple_shell_vars(ro_scrubbed_cmd)
    home_str = str(home)
    norm_cmd_lower = norm_cmd.lower()
    pre_check_raw = (
        var_exp_ro.replace("${HOME}", home_str)
        .replace("$HOME", home_str)
        .replace("%USERPROFILE%", home_str)
        .replace("%userprofile%", home_str)
    )
    pre_unquoted = re.sub(r"['\"]", "", pre_check_raw)
    pre_check_norm = _normalize_shell_paths(pre_unquoted.replace("\\\\", "/").replace("\\", "/"))
    pre_check_norm_l = pre_check_norm.lower()
    pre_check_unesc = _normalize_shell_paths(re.sub(r"\\(.)", r"\1", pre_unquoted))
    pre_check_unesc_l = pre_check_unesc.lower()
    if "~" not in var_exp_ro and not any(
        _root_in(tok, norm_cmd, norm_cmd_lower)
        or _root_in(tok, pre_check_norm, pre_check_norm_l)
        or _root_in(tok, pre_check_unesc, pre_check_unesc_l)
        for tok in roots
    ):
        return False

    sed_has_w, sed_tgts = _FlightShellClassifier.inspect_sed_write(var_exp_ro)
    py_has_w, py_tgts = _FlightShellClassifier.inspect_py_tool_write(var_exp_ro)
    cm_has_w, cm_tgts = _FlightShellClassifier.inspect_code_map_write(var_exp_ro)
    sed_is_opaque = sed_has_w and (not sed_tgts or "\x00OPAQUE" in sed_tgts)
    py_is_opaque = py_has_w and (not py_tgts or "\x00OPAQUE" in py_tgts)
    cm_is_opaque = cm_has_w and (not cm_tgts or "\x00OPAQUE" in cm_tgts)
    norm_extra_tgts: List[str] = []
    for raw_t in (*sed_tgts, *py_tgts, *cm_tgts):
        if not raw_t or raw_t == "\x00OPAQUE":
            continue
        exp_raw = raw_t
        if exp_raw.startswith("~"):
            exp_raw = os.path.expanduser(exp_raw)
        exp_raw = (
            exp_raw.replace("${HOME}", home_str)
            .replace("$HOME", home_str)
            .replace("%USERPROFILE%", home_str)
            .replace("%userprofile%", home_str)
        )
        if "\\" in exp_raw or re.match(r"^[A-Za-z]:[/\\]", exp_raw):
            norm_extra_tgts.append(exp_raw)
            norm_extra_tgts.append(_normalize_shell_paths(exp_raw.replace("\\\\", "/").replace("\\", "/")))
        else:
            norm_extra_tgts.append(_normalize_shell_paths(exp_raw))

    if sed_is_opaque or py_is_opaque or cm_is_opaque:
        for _op_raw in (var_exp_ro, re.sub(r"['\"]", "", var_exp_ro)):
            raw_slash_cmd = _normalize_shell_paths(_op_raw.replace("\\\\", "/").replace("\\", "/"))
            if raw_slash_cmd and raw_slash_cmd not in norm_extra_tgts:
                norm_extra_tgts.append(raw_slash_cmd)
    extra_pairs = [(nt, nt.lower()) for nt in norm_extra_tgts]
    if not any(
        _root_in(tok, norm_cmd, norm_cmd_lower) or any(_root_in(tok, nt, ntl) for nt, ntl in extra_pairs)
        for tok in roots
    ):
        return False
    # Strip references to non-governance runtime subdirectories under ~/.gemini/config
    # ONLY when no `..`/`.parent` traversal, link creation (`ln`), archive extraction (`tar`/`unzip`),
    # or wildcard-obfuscated `plugins/` path rewrite is present.
    skip_plugin_scrub = had_glob_rewrite and "/plugins/" in norm_cmd

    def _scrub_runtime_subdirs(text: str) -> str:
        if has_parent_escape or skip_plugin_scrub or re.search(r"\b(?:ln|tar|unzip)\b", text):
            return text
        res = text
        res_l = res.lower()
        for r_cfg in cfg_roots:
            if _root_in(r_cfg, res, res_l):
                for rx_sub, repl_sub in _compiled_cfg_subdir_patterns(r_cfg):
                    res = rx_sub.sub(repl_sub, res)
                    res_l = res.lower()
        for r_st in state_roots:
            if _root_in(r_st, res, res_l):
                res = _compiled_state_staging_pattern(r_st).sub("__RUNTIME_SUBDIR__", res)
                res_l = res.lower()
        return res

    scrubbed = _scrub_runtime_subdirs(norm_cmd)
    scrubbed_lower = scrubbed.lower()
    scrubbed_extra_pairs = [(st, st.lower()) for st in (_scrub_runtime_subdirs(nt) for nt in norm_extra_tgts)]
    if not any(
        _root_in(tok, scrubbed, scrubbed_lower) or any(_root_in(tok, nt, ntl) for nt, ntl in scrubbed_extra_pairs)
        for tok in roots
    ):
        return False
    def _mask_quoted_for_verb(text: str) -> str:
        """
        Masks non-root quoted arguments so read-only search patterns never trip `rx_verb`, while
        preserving heredoc bodies verbatim, quoted mutating-verb paths, and matched governance-root
        substrings (including parenthesized roots like `Program Files (x86)` / `Work (1)`).
        """
        if not any(q in text for q in ("'", '"')):
            return text
        out_ch: List[str] = []
        pending_hd: List[Tuple[bool, str]] = []
        n = len(text)
        i = 0
        arith_depth = 0

        def _mask_root_preserving_inner(inner: str) -> str:
            if _ShellLex.QUOTED_MUTATING_VERB_END_RE.search(inner):
                return inner
            keep_spans: List[Tuple[int, int]] = []
            inner_l = inner.lower()
            has_any_root = "~" in inner or "$HOME" in inner or "${HOME}" in inner
            for tok in roots:
                if not tok:
                    continue
                is_win = len(tok) >= 3 and tok[1] == ":" and tok[0].isascii() and tok[0].isalpha() and tok[2] in ("/", "\\")
                hay = inner_l if is_win else inner
                needle = tok.lower() if is_win else tok
                pos = hay.find(needle)
                while pos != -1:
                    has_any_root = True
                    keep_spans.append((pos, pos + len(tok)))
                    pos = hay.find(needle, pos + len(tok))
            if not has_any_root:
                return "_" * len(inner)
            if not keep_spans:
                return _ShellLex.VERB_MASK_SEP_RE.sub("_", inner)
            keep_spans.sort()
            merged: List[Tuple[int, int]] = []
            for s, e in keep_spans:
                if merged and s <= merged[-1][1]:
                    merged[-1] = (merged[-1][0], max(merged[-1][1], e))
                else:
                    merged.append((s, e))
            pieces: List[str] = []
            cur = 0
            for s, e in merged:
                if cur < s:
                    pieces.append(_ShellLex.VERB_MASK_SEP_RE.sub("_", inner[cur:s]))
                pieces.append(inner[s:e])
                cur = e
            if cur < len(inner):
                pieces.append(_ShellLex.VERB_MASK_SEP_RE.sub("_", inner[cur:]))
            return "".join(pieces)

        while i < n:
            ch = text[i]
            if ch == "\n":
                out_ch.append(ch)
                i += 1
                if pending_hd:
                    cur_pending = pending_hd
                    pending_hd = []
                    scan_pos = i
                    all_closed = True
                    for strip_t, delim in cur_pending:
                        end_pos = _ShellLex.find_heredoc_body_end(text, scan_pos, strip_t, delim)
                        if end_pos is None:
                            all_closed = False
                            break
                        scan_pos = end_pos
                    if all_closed:
                        out_ch.append(text[i:scan_pos])
                        i = scan_pos
                continue
            if ch == "\\" and i + 1 < n:
                out_ch.append(text[i : i + 2])
                i += 2
                continue
            if text[i : i + 3] == "$((" or (ch == "(" and i + 1 < n and text[i + 1] == "("):
                arith_depth += 1
                step = 3 if text[i : i + 3] == "$((" else 2
                out_ch.append(text[i : i + step])
                i += step
                continue
            if arith_depth > 0 and ch == ")" and i + 1 < n and text[i + 1] == ")":
                arith_depth -= 1
                out_ch.append("))")
                i += 2
                continue
            if arith_depth == 0 and ch == "<" and i + 1 < n and text[i + 1] == "<" and not (i + 2 < n and text[i + 2] == "<"):
                parsed_hd = _ShellLex.parse_heredoc_header(text, i)
                if parsed_hd is not None:
                    hd_end, strip_t, delim_val = parsed_hd
                    pending_hd.append((strip_t, delim_val))
                    out_ch.append(text[i:hd_end])
                    i = hd_end
                    continue
            if ch in ("'", '"') or (ch == "$" and i + 1 < n and text[i + 1] == "'"):
                qres = _ShellLex.find_closed_quote_end(text, i)
                if qres is None:
                    out_ch.append(text[i:])
                    break
                q_inner, q_close = qres
                opener = "$'" if ch == "$" else ch
                closer = "'" if ch == "$" else ch
                out_ch.append(opener + _mask_root_preserving_inner(text[q_inner:q_close]) + closer)
                i = q_close + 1
                continue
            out_ch.append(ch)
            i += 1
        return "".join(out_ch)

    scrubbed_for_verb = _mask_quoted_for_verb(scrubbed)
    # Read-only commands are permitted only when not redirecting or running mutating flags/interpreters
    has_mut_ind: Optional[bool] = None
    for root in roots:
        in_extra = any(_root_in(root, nt, ntl) for nt, ntl in scrubbed_extra_pairs)
        if in_extra:
            return True
        if not _root_in(root, scrubbed, scrubbed_lower):
            continue
        if sed_is_opaque or py_is_opaque or cm_is_opaque:
            return True
        rx_redir, rx_cd, rx_verb, rx_xargs, rx_find, rx_sed, rx_dl, rx_interp = _compiled_governance_root_patterns(root)
        if rx_redir.search(scrubbed):
            return True
        if rx_cd.search(scrubbed):
            if has_mut_ind is None:
                has_mut_ind = (
                    bool(_SHELL_MUTATION_INDICATOR_RE.search(_strip_benign_fd_null_redirections(scrubbed_for_verb)))
                    or _shell_has_unquoted_mutation(cmd)
                    or cm_has_w
                )
            if has_mut_ind:
                return True
        if (
            rx_verb.search(scrubbed_for_verb)
            or rx_xargs.search(scrubbed)
            or rx_find.search(scrubbed)
            or rx_sed.search(scrubbed)
            or rx_dl.search(scrubbed)
            or rx_interp.search(scrubbed)
        ):
            return True
    return False

def _command_mutates_customization_structure(cmd: str, *, harness_scope: bool = True) -> bool:
    """Detects shell commands that write, overwrite, move, delete, or regenerate customization/governance files."""
    if not harness_scope:
        return False
    if "python" in cmd.lower() or _NON_PYTHON_INTERP_RE.search(cmd):
        ro_cmd, saw_unv_cust, mut_py_cust = _scrub_verified_readonly_python_invocations(
            cmd, allow_trusted_skill_heredoc=True
        )
    else:
        ro_cmd, saw_unv_cust, mut_py_cust = cmd, False, []

    def _neutralize_ro_exec_argv(src_text: str) -> str:
        if not _EXEC_CALL_ARGV_RE.search(src_text):
            return src_text

        def _repl(m: re.Match[str]) -> str:
            argv_src = m.group(1) if m.group(1) is not None else (m.group(2) or "")
            parts = [
                tm.group(1) if tm.group(1) is not None else (tm.group(2) or "")
                for tm in _STR_ARGV_TOKEN_RE.finditer(argv_src)
            ]
            synth = " ".join(parts).strip()
            if (
                synth
                and synth != cmd.strip()
                and not _EXEC_CALL_ARGV_RE.search(synth)
                and not _command_mutates_customization_structure(synth, harness_scope=harness_scope)
            ):
                full_m = m.group(0)
                return full_m[: full_m.find("(") + 1] + "None"
            return m.group(0)

        return _EXEC_CALL_ARGV_RE.sub(_repl, src_text)

    ro_cmd = _neutralize_ro_exec_argv(ro_cmd)
    mut_py_cust = [_neutralize_ro_exec_argv(ms) for ms in mut_py_cust]
    norm_cmd = _normalize_governance_globs(
        _normalize_shell_paths(_unquote_single_tokens(_expand_simple_shell_vars(_strip_unquoted_shell_comments(ro_cmd))))
    )
    masked_cmd = _mask_quoted_operators(norm_cmd)
    has_subshell_c = bool(re.search(r"\b(?:ba|z|da|k)?sh\s+-(?:[A-Za-z]*c)\b", norm_cmd))
    verb_haystack = norm_cmd if has_subshell_c else masked_cmd
    target_pat = _ptu._CUST_CMD_TARGET_PAT if harness_scope else _ptu._CUST_CMD_UNIVERSAL_TARGET_PAT
    cd_harness_dirs = r"['\"]?(?:skills|agents|guard|porter|templates)(?:/|\b)|" if harness_scope else ""
    cmd_start = (
        r"(?:^|[;&|()\n])\s*"
        rf"{_CMD_WRAPPER_PREFIX}"
        r"(?:(?:ba|z|da|k)?sh\s+-(?:[A-Za-z]*c)\s+['\"]?\s*)*"
    )

    if re.search(rf">{{1,2}}\|?\s*['\"]?[^\s;|&'\"]*{target_pat}", norm_cmd):
        return True
    if re.search(
        rf"\b(?:cd|pushd)\s+(?:{cd_harness_dirs}['\"]?[^\s;|&'\"]*{target_pat})",
        norm_cmd,
    ) and (
        bool(_SHELL_MUTATION_INDICATOR_RE.search(_strip_benign_fd_null_redirections(norm_cmd)))
        or _shell_has_unquoted_mutation(ro_cmd)
    ):
        return True
    var_exp_cust = _expand_simple_shell_vars(ro_cmd)
    _sed_c_w, _sed_c_tgts = _FlightShellClassifier.inspect_sed_write(var_exp_cust)
    _py_c_w, _py_c_tgts = _FlightShellClassifier.inspect_py_tool_write(var_exp_cust)
    _cm_c_w, _cm_c_tgts = _FlightShellClassifier.inspect_code_map_write(var_exp_cust)

    def _cust_tgt_hit(t: str) -> bool:
        if not t or t == "\x00OPAQUE":
            return False
        norm_t = _normalize_shell_paths(t.replace("\\\\", "/").replace("\\", "/"))
        t_flags = re.IGNORECASE if ("\\" in t or re.match(r"^[A-Za-z]:[/\\]", t)) else 0
        return bool(re.search(target_pat, norm_t, t_flags))

    if _sed_c_w:
        if any(_cust_tgt_hit(t) for t in _sed_c_tgts) or (
            (not _sed_c_tgts or "\x00OPAQUE" in _sed_c_tgts) and re.search(target_pat, norm_cmd)
        ):
            return True
    if _py_c_w:
        if any(_cust_tgt_hit(t) for t in _py_c_tgts) or (
            (not _py_c_tgts or "\x00OPAQUE" in _py_c_tgts) and re.search(target_pat, norm_cmd)
        ):
            return True
    if _cm_c_w:
        if any(_cust_tgt_hit(t) for t in _cm_c_tgts) or (
            (not _cm_c_tgts or "\x00OPAQUE" in _cm_c_tgts) and re.search(target_pat, norm_cmd)
        ):
            return True
    if re.search(
        rf"{cmd_start}(?:rm|mv|cp|chmod|chattr|chown|tee|touch|mkdir|rmdir|ln|install|rsync|tar|dd|truncate|shred|patch|unzip)\b[^\n;|&]*{target_pat}",
        verb_haystack,
    ):
        return True
    if re.search(
        rf"{target_pat}[^\n;&]*\|\s*{_CMD_WRAPPER_PREFIX}xargs\b[^\n;&]*\b(?:rm|mv|cp|chmod|chattr|chown|tee|touch|mkdir|rmdir|ln|install|rsync|tar|dd|truncate|shred|patch|unzip|sed)\b",
        norm_cmd,
    ):
        return True
    if re.search(rf"{cmd_start}find\b[^\n;|&]*{target_pat}[^\n;|&]*\s-(?:delete|exec|execdir|ok)\b", norm_cmd):
        return True
    if re.search(
        rf"{cmd_start}sed(?:\.(?:exe|EXE))?\b[^\n;|&]*(?:\s['\"]?-(?:[A-Za-z]*i\S*|-in-place(?:=\S*)?)\b[^\n;|&]*{target_pat}|{target_pat}[^\n;|&]*\s['\"]?-(?:[A-Za-z]*i\S*|-in-place(?:=\S*)?)\b)",
        norm_cmd,
    ):
        return True
    if re.search(
        rf"{cmd_start}(?:curl(?:\.(?:exe|EXE))?\b[^\n;|&]*(?:\s['\"]?-[A-Za-z]*[oO]|\s['\"]?--(?:output|output-dir|remote-name|remote-name-all)(?:=|\s|$))"
        rf"|wget(?:\.(?:exe|EXE))?\b[^\n;|&]*(?:\s['\"]?-[A-Za-z]*[OP]|\s['\"]?--(?:output-document|directory-prefix)(?:=|\s)))(?:(?:skills|agents|guard|porter|templates)(?:/|\b)|[^\n;|&]*{target_pat})",
        norm_cmd,
    ):
        return True
    if re.search(
        rf"(?:\b(?:python3?(?:\.\d+)?|py|node|nodejs|deno|bun|ruby|perl|php|lua)\b[^\n;|&]*(?:\s-(?:[A-Za-z0-9]*c|e|i\S*|p[ie]\S*)\b[^\n;|&]*{target_pat}|<<[\s\S]*?{target_pat})|{target_pat}[^\n;|&]*\b(?:python3?(?:\.\d+)?|py|node|nodejs|deno|bun|ruby|perl|php|lua)\b[^\n;|&]*\s-(?:[A-Za-z0-9]*c|e|i\S*|p[ie]\S*)\b)",
        norm_cmd,
    ):
        return True
    if saw_unv_cust and mut_py_cust:
        for mut_src in mut_py_cust:
            if re.search(target_pat, mut_src):
                return True
    if any(
        re.search(
            rf"(?:\b(?:plumb-porter|porter(?:\.py)?)|(?:python3?(?:\.\d+)?|py)(?:\.exe)?\s+{_PY_INTERP_OPTS}-[A-Za-z0-9]*m\s+porter){_SUBPARSER_OPTS}\s+manifest\b(?![^\n;|&]*--check)",
            cand_v,
        )
        for cand_v in _normalize_governance_globs(norm_cmd, return_variants=True)
    ):
        return True
    return False

_WORKFLOW_MAX_BYTES = 1024 * 1024

_WORKFLOW_MAX_ARG_DEPTH = 32

_WORKFLOW_MAX_FOLDED_LEN = 16384

_WORKFLOW_READONLY_MODE_RE = _LazyRegex(r"^[rtbU]+$")

_WORKFLOW_ARCHIVE_READONLY_MODE_RE = _LazyRegex(r"^(?:r(?::[a-z0-9*]*)?|[rtb]+)$")

_PEP263_ENCODING_RE = _LazyRegex(r"coding[:=]\s*([-\w.]+)")

_SAFE_ENVIRON_READ_METHODS = frozenset({"get", "keys", "values", "items", "copy"})

def _check_pep263_cookie(source_text: str) -> Optional[str]:
    for header_line in source_text.splitlines()[:2]:
        if header_line.lstrip(" \t\ufeff").startswith("#"):
            m_enc = _PEP263_ENCODING_RE.search(header_line)
            if m_enc and m_enc.group(1).lower() not in (
                "utf-8",
                "utf8",
                "utf_8",
                "utf-8-sig",
                "ascii",
                "us-ascii",
            ):
                return (
                    f"[Harness Workflow Shield] Non-UTF-8 PEP 263 encoding cookie "
                    f"(`{m_enc.group(1)}`) inside `run_workflow` script is prohibited."
                )
    return None

def _collect_workflow_arg_strings(value: Any, out: List[str], depth: int = 0) -> Optional[str]:
    try:
        from . import _workflow_ast
    except (ImportError, SyntaxError) as exc:
        return f"[Harness Workflow Shield] Failed to load workflow AST verifier ({type(exc).__name__}): {exc}"

    return _workflow_ast._collect_workflow_arg_strings(value, out, depth)


def _extract_workflow_sources_ex(
    args: Dict[str, Any], workspace: Optional[Path]
) -> Tuple[List[str], List[str], Optional[Path], List[Tuple[Path, int]], Optional[str]]:
    try:
        from . import _workflow_ast
    except (ImportError, SyntaxError) as exc:
        return (
            [],
            [],
            None,
            [],
            f"[Harness Workflow Shield] Failed to load workflow AST verifier ({type(exc).__name__}): {exc}",
        )

    return _workflow_ast._extract_workflow_sources_ex(args, workspace)


def _extract_workflow_sources(
    args: Dict[str, Any], workspace: Optional[Path]
) -> Tuple[List[str], List[str], Optional[Path], Optional[str]]:
    try:
        from . import _workflow_ast
    except (ImportError, SyntaxError) as exc:
        return (
            [],
            [],
            None,
            f"[Harness Workflow Shield] Failed to load workflow AST verifier ({type(exc).__name__}): {exc}",
        )

    return _workflow_ast._extract_workflow_sources(args, workspace)

def _eval_workflow_str_expr(node: Optional[ast.AST], const_vars: Dict[str, str], depth: int = 0) -> Optional[str]:
    if node is None or depth > 24:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value if len(node.value) <= _WORKFLOW_MAX_FOLDED_LEN else None
    if isinstance(node, ast.Name) and node.id in const_vars:
        val = const_vars[node.id]
        return val if len(val) <= _WORKFLOW_MAX_FOLDED_LEN else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _eval_workflow_str_expr(node.left, const_vars, depth + 1)
        right = _eval_workflow_str_expr(node.right, const_vars, depth + 1)
        if left is not None and right is not None and len(left) + len(right) <= _WORKFLOW_MAX_FOLDED_LEN:
            return left + right
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "join"
        and len(node.args) == 1
        and not node.keywords
        and isinstance(node.args[0], (ast.List, ast.Tuple))
    ):
        sep = _eval_workflow_str_expr(node.func.value, const_vars, depth + 1)
        if sep is not None and len(node.args[0].elts) <= 128:
            items = [_eval_workflow_str_expr(elt, const_vars, depth + 1) for elt in node.args[0].elts]
            if all(it is not None for it in items):
                joined = sep.join(it for it in items if it is not None)
                if len(joined) <= _WORKFLOW_MAX_FOLDED_LEN:
                    return joined
    if isinstance(node, ast.JoinedStr):
        parts: List[str] = []
        total_len = 0
        for val in node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                total_len += len(val.value)
                if total_len > _WORKFLOW_MAX_FOLDED_LEN:
                    return None
                parts.append(val.value)
            elif isinstance(val, ast.FormattedValue):
                inner = _eval_workflow_str_expr(val.value, const_vars, depth + 1)
                if inner is None:
                    return None
                total_len += len(inner)
                if total_len > _WORKFLOW_MAX_FOLDED_LEN:
                    return None
                parts.append(inner)
            else:
                return None
        return "".join(parts)
    return None

def _eval_workflow_path_expr(node: Optional[ast.AST], const_vars: Dict[str, str], depth: int = 0) -> Optional[str]:
    if node is None or depth > 24:
        return None
    as_str = _eval_workflow_str_expr(node, const_vars, depth)
    if as_str is not None:
        return as_str
    if isinstance(node, ast.Attribute) and node.attr == "parent":
        base_parent = _eval_workflow_path_expr(node.value, const_vars, depth + 1)
        if base_parent is not None:
            trimmed = base_parent.rstrip("/\\") or base_parent
            if trimmed in ("", "."):
                parent_out = ".."
            elif trimmed == ".." or trimmed.endswith(("/..", "\\..")):
                parent_out = f"{trimmed}/.."
            else:
                parent_out = os.path.dirname(trimmed) or "."
            return parent_out if len(parent_out) <= _WORKFLOW_MAX_FOLDED_LEN else None
    if (
        isinstance(node, ast.Subscript)
        and isinstance(node.slice, ast.Constant)
        and isinstance(node.slice.value, str)
        and (
            (isinstance(node.value, ast.Name) and node.value.id == "environ")
            or (isinstance(node.value, ast.Attribute) and node.value.attr == "environ")
        )
    ):
        env_val = os.environ.get(node.slice.value)
        if env_val:
            return env_val if len(env_val) <= _WORKFLOW_MAX_FOLDED_LEN else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        left = _eval_workflow_path_expr(node.left, const_vars, depth + 1)
        right = _eval_workflow_path_expr(node.right, const_vars, depth + 1)
        if left is not None and right is not None:
            joined = os.path.join(left, right)
            return joined if len(joined) <= _WORKFLOW_MAX_FOLDED_LEN else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _eval_workflow_path_expr(node.left, const_vars, depth + 1)
        right = _eval_workflow_path_expr(node.right, const_vars, depth + 1)
        if left is not None and right is not None:
            concat = f"{left}{right}"
            return concat if len(concat) <= _WORKFLOW_MAX_FOLDED_LEN else None
    if isinstance(node, ast.Call):
        if any(isinstance(a, ast.Starred) for a in node.args) or any(kw.arg is None for kw in node.keywords):
            return None
        if ((isinstance(node.func, ast.Name) and node.func.id in ("Path", "PurePath", "PosixPath", "WindowsPath", "PurePosixPath", "PureWindowsPath")) or (isinstance(node.func, ast.Attribute) and node.func.attr in ("Path", "PurePath", "PosixPath", "WindowsPath", "PurePosixPath", "PureWindowsPath"))):
            if not node.args:
                return "."
            parts = [_eval_workflow_path_expr(a, const_vars, depth + 1) for a in node.args]
            if all(p is not None for p in parts):
                non_none = [p for p in parts if p is not None]
                joined = os.path.join(*non_none) if non_none else "."
                return (joined or ".") if len(joined) <= _WORKFLOW_MAX_FOLDED_LEN else None
        if isinstance(node.func, ast.Name) and node.func.id == "getcwd" and not node.args:
            return "."
        if isinstance(node.func, ast.Name) and node.func.id == "str" and len(node.args) == 1:
            return _eval_workflow_path_expr(node.args[0], const_vars, depth + 1)
        if isinstance(node.func, ast.Name) and node.func.id in ("expanduser", "abspath", "realpath", "normpath") and len(node.args) == 1:
            arg0 = _eval_workflow_path_expr(node.args[0], const_vars, depth + 1)
            if arg0 is not None:
                out = os.path.expanduser(arg0) if node.func.id == "expanduser" else arg0
                return out if len(out) <= _WORKFLOW_MAX_FOLDED_LEN else None
        if isinstance(node.func, ast.Name) and node.func.id == "join" and node.args:
            parts = [_eval_workflow_path_expr(a, const_vars, depth + 1) for a in node.args]
            if all(p is not None for p in parts):
                joined = os.path.join(*(p for p in parts if p is not None))
                return joined if len(joined) <= _WORKFLOW_MAX_FOLDED_LEN else None
        if isinstance(node.func, ast.Attribute):
            if node.func.attr in ("cwd", "getcwd") and not node.args:
                return "."
            if node.func.attr in ("expanduser", "resolve", "absolute") and not node.args:
                base = _eval_workflow_path_expr(node.func.value, const_vars, depth + 1)
                if base is not None:
                    out = os.path.expanduser(base) if node.func.attr == "expanduser" else base
                    return out if len(out) <= _WORKFLOW_MAX_FOLDED_LEN else None
            if node.func.attr in ("expanduser", "abspath", "realpath", "normpath") and len(node.args) == 1:
                arg0 = _eval_workflow_path_expr(node.args[0], const_vars, depth + 1)
                if arg0 is not None:
                    out = os.path.expanduser(arg0) if node.func.attr == "expanduser" else arg0
                    return out if len(out) <= _WORKFLOW_MAX_FOLDED_LEN else None
            if node.func.attr == "home" and not node.args:
                return str(Path.home())
            if node.func.attr in ("getenv", "get") and len(node.args) >= 1:
                env_key = _eval_workflow_str_expr(node.args[0], const_vars, depth + 1)
                if env_key in (
                    "HOME",
                    "USERPROFILE",
                    "ANTIGRAVITY_CONFIG_DIR",
                    "PLUMB_GUARD_STATE_DIR",
                    "ANTIGRAVITY_STATE_DIR",
                    "PLUMB_GUARD_DATA_DIR",
                    "PLUMBWORK_SHARE_DIR",
                    "XDG_STATE_HOME",
                    "XDG_DATA_HOME",
                ):
                    env_v = os.environ.get(env_key)
                    if env_v:
                        return env_v if len(env_v) <= _WORKFLOW_MAX_FOLDED_LEN else None
            if node.func.attr == "join" and node.args:
                parts = [_eval_workflow_path_expr(a, const_vars, depth + 1) for a in node.args]
                if all(p is not None for p in parts):
                    joined = os.path.join(*(p for p in parts if p is not None))
                    return joined if len(joined) <= _WORKFLOW_MAX_FOLDED_LEN else None
            if node.func.attr == "joinpath" and node.args:
                base = _eval_workflow_path_expr(node.func.value, const_vars, depth + 1)
                parts = [_eval_workflow_path_expr(a, const_vars, depth + 1) for a in node.args]
                if base is not None and all(p is not None for p in parts):
                    joined = os.path.join(base, *(p for p in parts if p is not None))
                    return joined if len(joined) <= _WORKFLOW_MAX_FOLDED_LEN else None
    return None

def _is_readonly_open_call(node: ast.Call, mode_pos_index: int, const_vars: Dict[str, str], archive: bool = False) -> bool:
    if any(isinstance(a, ast.Starred) for a in node.args):
        return False
    if len(node.args) > mode_pos_index + 1:
        return False
    allowed_kw = (
        ("name", "file", "mode", "fileobj", "pwd", "compresslevel", "preset")
        if archive
        else (
            ("file", "mode", "buffering", "encoding", "errors", "newline", "closefd")
            if mode_pos_index == 1
            else ("mode", "buffering", "encoding", "errors", "newline")
        )
    )
    for kw in node.keywords:
        if kw.arg is None or kw.arg not in allowed_kw:
            return False
    mode_node: Optional[ast.AST] = None
    if len(node.args) > mode_pos_index:
        mode_node = node.args[mode_pos_index]
    else:
        for kw in node.keywords:
            if kw.arg == "mode":
                mode_node = kw.value
                break
    if mode_node is None:
        return True
    mode_val = _eval_workflow_str_expr(mode_node, const_vars)
    if mode_val is None or not mode_val:
        return False
    if archive:
        return bool(_WORKFLOW_ARCHIVE_READONLY_MODE_RE.match(mode_val))
    return bool(_WORKFLOW_READONLY_MODE_RE.match(mode_val)) and ("r" in mode_val or "U" in mode_val)

def _cmd_input_buffer_key(payload: Dict[str, Any], args: Dict[str, Any]) -> str:
    conv_id = _conversation_id(payload)
    task_id = (
        str(
            args.get("TaskId")
            or args.get("taskId")
            or args.get("task_id")
            or args.get("CommandId")
            or "default"
        ).strip()
        or "default"
    )
    return f"{conv_id}::{task_id}"

def _has_unclosed_shell_quote(text: str) -> bool:
    in_sq = False
    in_dq = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_sq:
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'":
            in_sq = True
        elif ch == '"':
            in_dq = True
        i += 1
    return in_sq or in_dq

def _compute_trailing_cmd_buffer(combined_input: str) -> str:
    folded = _join_shell_line_continuations(combined_input)
    if _has_unclosed_shell_quote(folded):
        return folded[-4096:]
    return folded.rsplit("\n", 1)[-1].rsplit("\r", 1)[-1][-4096:]

def _load_cmd_input_prefix(payload: Dict[str, Any], args: Dict[str, Any]) -> Tuple[str, str]:
    buf_key = _cmd_input_buffer_key(payload, args)
    buf_file = _ptu.state_dir() / "cmd_input_buffers.json"
    buf_ok, data = _read_ledger_checked(buf_file)
    if not buf_ok or not isinstance(data, dict):
        return buf_key, ""
    val = data.get(buf_key)
    return buf_key, (val if isinstance(val, str) else "")

def _save_cmd_input_prefix(buf_key: str, combined_input: str) -> None:
    trailing = _compute_trailing_cmd_buffer(combined_input)
    buf_file = _ptu.state_dir() / "cmd_input_buffers.json"
    try:
        with file_lock(buf_file, timeout=HOOK_LOCK_TIMEOUT):
            _buf_ok, data = _read_ledger_checked(buf_file)
            if not isinstance(data, dict):
                data = {}
            if trailing:
                data[buf_key] = trailing
                if len(data) > 64:
                    oldest_key = next(iter(data))
                    if oldest_key != buf_key:
                        data.pop(oldest_key, None)
            else:
                data.pop(buf_key, None)
            atomic_write_json(buf_file, data)
    except (OSError, TimeoutError):
        pass

_SHELL_VERB_SKIP_NAMES = frozenset({
    "rm",
    "mv",
    "cp",
    "chmod",
    "chattr",
    "chown",
    "tee",
    "touch",
    "mkdir",
    "rmdir",
    "ln",
    "install",
    "rsync",
    "tar",
    "dd",
    "truncate",
    "shred",
    "patch",
    "unzip",
    "sed",
    "find",
    "xargs",
    "curl",
    "wget",
    "git",
    "sudo",
    "env",
    "timeout",
    "nice",
    "nohup",
    "command",
    "exec",
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "python",
    "python3",
    "py",
    "node",
    "ruby",
    "perl",
    "echo",
    "printf",
    "cat",
})

def _extract_shell_path_tokens(sub_cmd: str) -> List[str]:
    raw_no_comments = _strip_unquoted_shell_comments(_expand_simple_shell_vars(sub_cmd))
    expanded = _unquote_single_tokens(raw_no_comments)
    no_multi_quotes = _QUOTED_SPAN_RE.sub(" ", expanded)
    out: List[str] = []
    for raw_tok in re.findall(r"[^\s;|&()<>\"'`]+", no_multi_quotes):
        tok = raw_tok.strip()
        if not tok or tok.startswith("-"):
            if "=" in tok:
                tok = tok.split("=", 1)[1].strip()
            elif (
                not tok.startswith("--")
                and len(tok) > 2
                and tok[1] in ("o", "O", "P", "f", "t", "C", "d")
                and (
                    "/" in tok[2:]
                    or "\\" in tok[2:]
                    or ":" in tok[2:]
                    or "." in tok[2:]
                    or tok[2:].lower() in ("skills", "agents", "guard", "porter", "templates")
                )
            ):
                tok = tok[2:].strip()
            else:
                continue
        elif "=" in tok and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok):
            tok = tok.split("=", 1)[1].strip()
        if not tok or tok.lower() in _SHELL_VERB_SKIP_NAMES:
            continue
        if re.match(r"^s/[^/]*/[^/]*/[gip0-9]*$", tok) or tok.isdigit():
            continue
        out.append(tok)
    for win_rel in re.findall(r"(?:^|(?<=[\s;|&()<>]))(\.\.?\\[^\s;|&()<>'\"`]+)", raw_no_comments):
        norm_rel = win_rel.replace("\\", "/")
        if win_rel not in out:
            out.append(win_rel)
        if norm_rel not in out:
            out.append(norm_rel)
    for m_q in _QUOTED_SPAN_RE.finditer(expanded):
        raw_q = m_q.group(0)
        inner = raw_q[1:-1].strip()
        if raw_q.startswith('"') and re.match(r"^[A-Za-z]:\\", inner):
            inner = inner.replace("\\\\", "\\")
        if inner and "\n" not in inner and ("/" in inner or "\\" in inner or inner.endswith(".md") or inner.endswith(".py") or inner.endswith(".json")):
            out.append(inner)
    for _extra_has, _extra_tgts in (
        _FlightShellClassifier.inspect_sed_write(sub_cmd),
        _FlightShellClassifier.inspect_py_tool_write(sub_cmd),
    ):
        if _extra_has:
            for _et in _extra_tgts:
                if _et and _et != "\x00OPAQUE" and _et not in out:
                    out.append(_et)
    return out

class _JsEvalInspector:
    """
    Fail-closed read-only inspector & scrubber for inline `node -e` / `bun -e` (and `-p`/`--eval`/`--print`)
    Stop Gate transcript commands, plus token-aware Node/Bun eval/preload flag detection.
    """

    EVAL_HINT_RE = _LazyRegex(
        r"\b(?:node|nodejs|bun)(?:\.exe)?\b",
        re.IGNORECASE,
        any_tokens=("node", "bun"),
    )
    DANGEROUS_ENV_RE = _LazyRegex(
        r"\b(?:NODE_OPTIONS|NODE_PATH|BUN_CONFIG_REGISTRY|PATH|LD_PRELOAD|LD_LIBRARY_PATH|LD_AUDIT|DYLD_[A-Z0-9_]+)="
    )
    SAFE_ENV_ASSIGN_RE = _LazyRegex(
        r"^(?:NODE_ENV|NO_COLOR|FORCE_COLOR|TERM|TZ|LANG|LC_[A-Z_]+|CI|DEBUG)="
    )
    SAFE_CLI_FLAGS = frozenset({
        "--no-warnings",
        "--no-deprecation",
        "--trace-warnings",
        "--no-experimental-fetch",
        "--experimental-strip-types",
        "--experimental-transform-types",
        "--experimental-json-modules",
        "--experimental-detect-module",
        "--input-type=module",
        "--input-type=commonjs",
        "--smol",
        "--silent",
        "--bun",
    })
    NODE_BUN_VALUE_FLAGS = frozenset({
        "-c", "--config", "--cwd", "--title", "--input-type", "--conditions", "--env-file",
        "--env-file-if-exists", "--max-old-space-size", "--max-semi-space-size",
        "--max-http-header-size", "--inspect-port", "--diagnostic-dir",
        "--heapsnapshot-near-heap-limit", "--redirect-warnings", "--report-dir",
        "--report-directory", "--report-filename", "--report-signal", "--cpu-prof-dir",
        "--cpu-prof-name", "--heap-prof-dir", "--heap-prof-name", "--icu-data-dir",
        "--openssl-config", "--dns-result-order", "--unhandled-rejections", "--port",
        "--define", "--tsconfig-override", "--watch-path", "--target", "--outdir",
        "--outfile", "--external", "--format", "--main-fields", "--extension-order",
        "--jsx-factory", "--jsx-fragment", "--jsx-import-source",
    })
    BUN_SUBCOMMANDS = frozenset({
        "test", "run", "build", "install", "add", "remove", "x", "init", "upgrade",
        "link", "unlink", "pm", "create", "outdated", "update", "audit", "check", "lint",
    })
    SCRIPT_EXTS = (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")
    TRUSTED_INTERP_PREFIXES = ("/usr/bin/", "/usr/local/bin/", "/bin/", "/opt/homebrew/bin/")
    REGEX_PRECEDING_KEYWORDS = frozenset({
        "return", "case", "in", "of", "typeof", "void", "delete", "throw", "new",
        "yield", "await", "else", "do", "instanceof", "default", "extends",
    })
    SAFE_BUILTIN_MODULES = frozenset({
        "fs", "fs/promises", "path", "path/posix", "path/win32", "os", "url", "util",
        "crypto", "zlib", "querystring", "string_decoder", "timers", "timers/promises",
        "events", "stream", "buffer", "assert", "assert/strict", "perf_hooks", "readline",
    })
    FS_MODULES = frozenset({"fs", "fs/promises"})
    SAFE_FS_MEMBERS = frozenset({
        "readFileSync", "readFile", "readdirSync", "readdir", "statSync", "stat",
        "lstatSync", "lstat", "existsSync", "accessSync", "access", "realpathSync",
        "realpath", "readlinkSync", "readlink", "constants", "promises", "default",
    })
    SAFE_BUN_ROOT_MEMBERS = frozenset({"version", "revision", "env", "file"})
    SAFE_BUN_FILE_MEMBERS = frozenset({
        "text", "json", "bytes", "arrayBuffer", "exists", "size", "type", "name",
    })
    SAFE_PROCESS_MEMBERS = frozenset({
        "argv", "argv0", "env", "version", "versions", "platform", "arch", "cwd",
        "pid", "ppid", "stdout", "stderr", "hrtime", "uptime", "memoryUsage",
        "cpuUsage", "exit", "exitCode", "execPath", "execArgv",
    })
    LOCAL_JSON_MOD_RE = _LazyRegex(r"^\.\.?/[^\s?#\"'\\]+\.json$")
    FORBIDDEN_GLOBAL_OR_REFLECT_RE = _LazyRegex(
        r"(?:"
        r"\b(?:eval|Function|globalThis|global|__proto__|constructor|Reflect|Proxy|WebAssembly|Atomics|SharedArrayBuffer|Deno|this|"
        r"getOwnPropertyDescriptor|getOwnPropertyDescriptors|getPrototypeOf|setPrototypeOf|defineProperty|defineProperties)\b|"
        r"\?\.\s*[\(\[]|"
        r"\bmodule\s*(?:\?\.|\.)\s*(?:require|_load|_compile|createRequire)\b|"
        r"]\s*(?:\(|\?\.\s*\(|\.\s*(?:call|apply|bind)\b)"
        r")"
    )
    MUTATING_IDENT_RE = _LazyRegex(
        r"\b(?:"
        r"writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|"
        r"writeSync|writev|writevSync|writeHeapSnapshot|writeReport|"
        r"rmSync|rmdir|rmdirSync|unlink|unlinkSync|"
        r"rename|renameSync|copyFile|copyFileSync|cpSync|"
        r"mkdir|mkdirSync|mkdtemp|mkdtempSync|"
        r"truncate|truncateSync|ftruncate|ftruncateSync|"
        r"chmod|chmodSync|fchmod|fchmodSync|lchmod|lchmodSync|"
        r"chown|chownSync|fchown|fchownSync|lchown|lchownSync|"
        r"utimes|utimesSync|futimes|futimesSync|lutimes|lutimesSync|"
        r"linkSync|symlink|symlinkSync|openSync|"
        r"outputFile|outputFileSync|outputJson|outputJsonSync|writeJson|writeJsonSync|"
        r"ensureFile|ensureFileSync|ensureDir|ensureDirSync|emptyDir|emptyDirSync|removeSync|"
        r"writeTextFile|writeTextFileSync|"
        r"exec|execSync|execFile|execFileSync|spawn|spawnSync|fork|createRequire|getBuiltinModule"
        r")\b"
    )
    STDOUT_WRITE_RE = _LazyRegex(r"\bprocess\s*\.\s*(?:stdout|stderr)\s*\.\s*write\s*\(")
    MUTATING_SHORT_CALL_RE = _LazyRegex(
        r"(?:(?:^|[^\w$.])(?:rm|cp|open|link|move|remove)\s*(?:\?\.)?\s*\(|(?:\?\.|\.)\s*(?:write|rm|cp|open|link|move|remove|writer)\s*(?:\?\.)?\s*\()"
    )
    REQUIRE_WORD_RE = _LazyRegex(r"\brequire\b")
    DYNAMIC_IMPORT_RE = _LazyRegex(r"(?<![.\w$])\bimport\s*\(")
    STATIC_IMPORT_STMT_RE = _LazyRegex(r"(?<![.\w$])\bimport\b(?!\s*\()([^;\n]*?)\bfrom\s+(__STR_\d+__)")
    BARE_IMPORT_STMT_RE = _LazyRegex(r"(?<![.\w$])\bimport\s+(__STR_\d+__)")
    IDENT_RE = _LazyRegex(r"^[A-Za-z_$][A-Za-z0-9_$]*$")

    @staticmethod
    def _unescape_win_dq(inner: str) -> Optional[str]:
        if "$" in inner or "`" in inner:
            return None
        out_w: List[str] = []
        wi = 0
        wn = len(inner)
        while wi < wn:
            if inner[wi] == "\\":
                bs = 0
                while wi + bs < wn and inner[wi + bs] == "\\":
                    bs += 1
                if wi + bs < wn and inner[wi + bs] == '"':
                    if bs % 2 == 0:
                        return None
                    out_w.append("\\" * (bs // 2))
                    out_w.append('"')
                    wi += bs + 1
                    continue
                out_w.append("\\" * bs)
                wi += bs
                continue
            out_w.append(inner[wi])
            wi += 1
        return "".join(out_w)

    @classmethod
    def has_node_bun_eval_or_preload_flag(cls, cmd: str, _depth: int = 0) -> bool:
        """
        Token-aware check for `node`/`nodejs`/`bun` eval/print/preload CLI flags (`-e`, `-p`,
        `--eval`, `--print`, `-r`, `--require`, `--import`, `--preload`, `--loader`), including
        inside subshells, groupings, command substitutions, and wrapper chains.
        """
        if not cmd or not cls.EVAL_HINT_RE.search(cmd):
            return False
        if _depth < 3:
            for sub_payload in _extract_dollar_paren_payloads(cmd):
                if cls.has_node_bun_eval_or_preload_flag(sub_payload, _depth + 1):
                    return True
            if "`" in cmd:
                for bt_m in re.finditer(r"`([^`]+)`", cmd):
                    if cls.has_node_bun_eval_or_preload_flag(bt_m.group(1), _depth + 1):
                        return True
        segs = _FlightShellClassifier._split_shlex_segments(cmd)
        if segs is None:
            return True
        for seg_toks in segs:
            verb, args = _FlightShellClassifier._strip_env_and_wrappers(seg_toks)
            if not verb:
                continue
            base = verb.replace("\\", "/").rsplit("/", 1)[-1].lower()
            if base not in ("node", "nodejs", "bun", "node.exe", "nodejs.exe", "bun.exe"):
                continue
            j = 0
            while j < len(args):
                opt = args[j]
                if opt == "--":
                    break
                if not opt.startswith("-") or opt == "-":
                    break
                if opt in ("-e", "-p", "-r", "--eval", "--print", "--require", "--import", "--preload", "--loader"):
                    return True
                if opt.startswith(("--eval=", "--print=", "--require=", "--import=", "--preload=", "--loader=")):
                    return True
                if not opt.startswith("--") and any(c in opt[1:] for c in ("e", "p", "r")):
                    if re.fullmatch(r"-[A-Za-z0-9]+", opt):
                        return True
                    if opt.startswith(("-e", "-p", "-r", "-pe", "-ep")):
                        return True
                opt_low = opt.lower()
                if opt_low in cls.NODE_BUN_VALUE_FLAGS and "=" not in opt:
                    j += 2
                    continue
                if opt.startswith("--") and "=" not in opt and j + 2 < len(args):
                    nxt = args[j + 1]
                    nxt_low = nxt.lower()
                    if (
                        not nxt.startswith("-")
                        and nxt_low not in cls.BUN_SUBCOMMANDS
                        and not nxt_low.endswith(cls.SCRIPT_EXTS)
                        and args[j + 2].startswith("-")
                    ):
                        j += 2
                        continue
                j += 1
        return False

    @classmethod
    def scan_js_snippet(cls, source: str) -> Optional[Tuple[str, Dict[str, str]]]:
        """
        Linear-time lexical scrubber for inline JS snippets: strips comments and replaces string/regex
        literals with space-padded indexed placeholders (` __STR_N__ `) while preserving template
        `${...}` code interiors. Fails closed (`None`) on CR/U+2028/U+2029, HTML comment markers,
        ambiguous slash after `)`/`}`, malformed/unterminated literals, or oversized input.
        """
        if not isinstance(source, str) or not source.strip() or len(source) > 65536 or "\x00" in source:
            return None
        source = source.replace("\r\n", "\n")
        if "\r" in source or "\u2028" in source or "\u2029" in source:
            return None
        out: List[str] = []
        strings: Dict[str, str] = {}
        str_counter = 0
        n = len(source)
        i = 0
        template_brace_depths: List[int] = []
        brace_depth = 0
        paren_depth = 0
        bracket_depth = 0

        def _prev_non_ws_idx() -> int:
            j = len(out) - 1
            while j >= 0 and out[j].isspace():
                j -= 1
            return j

        def _prev_slash_mode() -> str:
            """Returns 'regex', 'div', or 'ambiguous' for a `/` at current position."""
            j = _prev_non_ws_idx()
            if j < 0:
                return "regex"
            last_tok = out[j]
            last_ch = last_tok[-1]
            if last_ch in (")", "}"):
                return "ambiguous"
            if last_ch in ("+", "-") and j >= 1 and out[j - 1] == last_ch:
                return "div"
            if last_ch in "([{,;:=!?&|^~+-*%<>":
                return "regex"
            if last_ch.isalnum() or last_ch in "_$":
                k = j
                chars: List[str] = []
                while k >= 0 and len(out[k]) == 1 and (out[k].isalnum() or out[k] in "_$"):
                    chars.append(out[k])
                    k -= 1
                while k >= 0 and out[k].isspace():
                    k -= 1
                if k >= 0 and out[k] == ".":
                    return "div"
                word = "".join(reversed(chars))
                return "regex" if word in cls.REGEX_PRECEDING_KEYWORDS else "div"
            return "div"

        def _consume_template_body(pos: int) -> Optional[int]:
            out.append(" __TPL__ ")
            while pos < n:
                c = source[pos]
                if c == "\\":
                    if pos + 1 >= n:
                        return None
                    pos += 2
                    continue
                if c == "`":
                    return pos + 1
                if c == "$" and pos + 1 < n and source[pos + 1] == "{":
                    template_brace_depths.append(0)
                    out.append(" ( ")
                    return pos + 2
                pos += 1
            return None

        while i < n:
            ch = source[i]
            if ch == "<" and source[i : i + 4] == "<!--":
                return None
            if ch == "-" and source[i : i + 3] == "-->":
                return None
            if ch == "/" and i + 1 < n and source[i + 1] == "/":
                nl = source.find("\n", i + 2)
                out.append(" ")
                i = n if nl == -1 else nl + 1
                continue
            if ch == "/" and i + 1 < n and source[i + 1] == "*":
                end_c = source.find("*/", i + 2)
                if end_c == -1:
                    return None
                out.append(" ")
                i = end_c + 2
                continue
            if ch == "/":
                smode = _prev_slash_mode()
                if smode == "ambiguous":
                    nl_pos = source.find("\n", i + 1)
                    rest_line = source[i + 1 : n if nl_pos == -1 else nl_pos]
                    if any(c in rest_line for c in ("/", "'", '"', "`")):
                        return None
                elif smode == "regex":
                    j = i + 1
                    in_cls = False
                    closed_rx = False
                    while j < n:
                        rc = source[j]
                        if rc == "\n":
                            return None
                        if rc == "\\":
                            if j + 1 >= n:
                                return None
                            j += 2
                            continue
                        if rc == "[":
                            in_cls = True
                            j += 1
                            continue
                        if rc == "]" and in_cls:
                            in_cls = False
                            j += 1
                            continue
                        if rc == "/" and not in_cls:
                            closed_rx = True
                            j += 1
                            break
                        j += 1
                    if not closed_rx:
                        return None
                    while j < n and source[j].isalpha():
                        j += 1
                    out.append(" __REGEX__ ")
                    i = j
                    continue
            if ch in ("'", '"'):
                q = ch
                j = i + 1
                buf: List[str] = []
                closed_s = False
                while j < n:
                    sc = source[j]
                    if sc == "\n":
                        return None
                    if sc == "\\":
                        if j + 1 >= n:
                            return None
                        nxt = source[j + 1]
                        if nxt == "\n":
                            j += 2
                            continue
                        buf.append("\\")
                        buf.append(nxt)
                        j += 2
                        continue
                    if sc == q:
                        closed_s = True
                        j += 1
                        break
                    buf.append(sc)
                    j += 1
                if not closed_s:
                    return None
                tok = f"__STR_{str_counter}__"
                str_counter += 1
                strings[tok] = "".join(buf)
                out.append(f" {tok} ")
                i = j
                continue
            if ch == "`":
                nxt_pos = _consume_template_body(i + 1)
                if nxt_pos is None:
                    return None
                i = nxt_pos
                continue
            if ch == "{":
                if template_brace_depths:
                    template_brace_depths[-1] += 1
                else:
                    brace_depth += 1
                out.append(ch)
                i += 1
                continue
            if ch == "}":
                if template_brace_depths:
                    if template_brace_depths[-1] == 0:
                        template_brace_depths.pop()
                        out.append(" ) ")
                        nxt_pos = _consume_template_body(i + 1)
                        if nxt_pos is None:
                            return None
                        i = nxt_pos
                        continue
                    template_brace_depths[-1] -= 1
                else:
                    brace_depth -= 1
                    if brace_depth < 0:
                        return None
                out.append(ch)
                i += 1
                continue
            if ch == "(":
                paren_depth += 1
            elif ch == ")":
                paren_depth -= 1
                if paren_depth < 0:
                    return None
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]":
                bracket_depth -= 1
                if bracket_depth < 0:
                    return None
            out.append(ch)
            i += 1

        if template_brace_depths or brace_depth != 0 or paren_depth != 0 or bracket_depth != 0:
            return None
        return "".join(out), strings

    @classmethod
    def _classify_module_spec(cls, mod_val: str) -> str:
        """Returns 'fs', 'safe', or '' (rejected) under a strict read-only module allowlist."""
        if not mod_val or "\\" in mod_val:
            return ""
        trimmed = mod_val.strip()
        if cls.LOCAL_JSON_MOD_RE.match(trimmed):
            return "safe"
        low = trimmed.lower()
        base = low[5:] if low.startswith("node:") else low
        if base in cls.FS_MODULES:
            return "fs"
        if base in cls.SAFE_BUILTIN_MODULES:
            return "safe"
        return ""

    @classmethod
    def _parse_safe_fs_destructure(cls, brace_body: str, *, sep: str) -> Optional[List[str]]:
        """
        Validates a flat `{ a, b: alias }` (sep=':') or `{ a, b as alias }` (sep='as') destructuring
        against `SAFE_FS_MEMBERS`. Rejects computed keys, nested braces, defaults, and rest spread.
        Returns alias names bound to `.promises` (which themselves must be tracked as `fs` handles).
        """
        if any(c in brace_body for c in ("{", "}", "[", "]", "...")):
            return None
        promises_aliases: List[str] = []
        for raw_item in brace_body.split(","):
            item = raw_item.strip()
            if not item:
                continue
            if "=" in item:
                return None
            if sep == ":":
                if ":" in item:
                    orig, alias = [p.strip() for p in item.split(":", 1)]
                else:
                    orig, alias = item, item
            else:
                m_as = re.fullmatch(r"([A-Za-z_$][A-Za-z0-9_$]*)\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)", item)
                if m_as:
                    orig, alias = m_as.group(1), m_as.group(2)
                else:
                    orig, alias = item, item
            if not cls.IDENT_RE.match(orig) or not cls.IDENT_RE.match(alias):
                return None
            if orig not in cls.SAFE_FS_MEMBERS:
                return None
            if orig in ("promises", "default"):
                promises_aliases.append(alias)
        return promises_aliases

    @classmethod
    def is_readonly_snippet(cls, source: str) -> bool:
        """
        Fail-closed read-only classifier for inline `node -e` / `bun -e` inspection snippets.
        Uses strict allowlists for modules (`SAFE_BUILTIN_MODULES` + `.json`), `fs` handle members
        (`SAFE_FS_MEMBERS`), `Bun` / `Bun.file` members, and `process` members.
        """
        scanned = cls.scan_js_snippet(source)
        if scanned is None:
            return False
        code_text, strings = scanned
        if "\\u" in code_text or "\\x" in code_text:
            return False
        if cls.FORBIDDEN_GLOBAL_OR_REFLECT_RE.search(code_text):
            return False
        if cls.MUTATING_IDENT_RE.search(code_text):
            return False
        # Reject computed / non-integer bracket property reads (e.g. `(()=>{})[c]`, `f["write"+"FileSync"]`)
        for m_br in re.finditer(r"(\b[A-Za-z_$][A-Za-z0-9_$]*|[)\]])\s*\[", code_text):
            if m_br.group(1) in cls.REGEX_PRECEDING_KEYWORDS:
                continue
            if not re.match(r"\s*\d+\s*\]", code_text[m_br.end() :]):
                return False

        fs_vars: set[str] = set()
        fs_decl_spans: List[Tuple[int, int]] = []
        bun_file_vars: set[str] = set()
        bun_decl_spans: List[Tuple[int, int]] = []

        def _register_fs_destructure(body: str, base_off: int, sep: str = ":") -> bool:
            p_aliases = cls._parse_safe_fs_destructure(body, sep=sep)
            if p_aliases is None:
                return False
            for pa in p_aliases:
                fs_vars.add(pa)
                for m_pa in re.finditer(rf"\b{re.escape(pa)}\b", body):
                    fs_decl_spans.append((base_off + m_pa.start(), base_off + m_pa.end()))
            return True

        # 1. Validate EVERY `require` token (no aliasing, no member require, strict module allowlist)
        for m_req in cls.REQUIRE_WORD_RE.finditer(code_text):
            before = code_text[: m_req.start()].rstrip()
            if before.endswith("."):
                return False
            tail = code_text[m_req.end() :]
            m_arg = re.match(r"\s*\(\s*(__STR_\d+__)\s*\)", tail)
            if not m_arg:
                return False
            mod_kind = cls._classify_module_spec(strings.get(m_arg.group(1), ""))
            if not mod_kind:
                return False
            if mod_kind == "fs":
                after_call = tail[m_arg.end() :]
                # Case A: direct member chain `require("fs").readFileSync(...)` or `require("fs").promises.readFile(...)`
                m_chain = re.match(r"\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)", after_call)
                if m_chain:
                    mem = m_chain.group(1)
                    if mem not in cls.SAFE_FS_MEMBERS:
                        return False
                    after_mem = after_call[m_chain.end() :]
                    if mem in ("promises", "default"):
                        m_chain2 = re.match(r"\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)", after_mem)
                        if m_chain2:
                            if m_chain2.group(1) not in cls.SAFE_FS_MEMBERS or m_chain2.group(1) in ("promises", "default"):
                                return False
                            continue
                        m_bind_p = re.search(r"(?:^|[;,\n])\s*(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*$", before)
                        if m_bind_p:
                            fs_vars.add(m_bind_p.group(1))
                            fs_decl_spans.append((m_bind_p.start(1), m_bind_p.end(1)))
                            continue
                        return False
                    continue
                # Case B: `const fs = require("fs")`
                m_bind = re.search(r"(?:^|[;,\n])\s*(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*$", before)
                if m_bind:
                    fs_vars.add(m_bind.group(1))
                    fs_decl_spans.append((m_bind.start(1), m_bind.end(1)))
                    continue
                # Case C: `const { readFileSync, promises: p } = require("fs")`
                m_destr = re.search(r"(?:^|[;,\n])\s*(?:const|let|var)\s*\{([^{}]*)\}\s*=\s*$", before)
                if m_destr:
                    if not _register_fs_destructure(m_destr.group(1), m_destr.start(1), sep=":"):
                        return False
                    continue
                return False

        # 2. Validate EVERY dynamic `import(...)`
        for m_dimp in cls.DYNAMIC_IMPORT_RE.finditer(code_text):
            before = code_text[: m_dimp.start()].rstrip()
            tail = code_text[m_dimp.end() :]
            m_arg = re.match(r"\s*(__STR_\d+__)\s*\)", tail)
            if not m_arg:
                return False
            mod_kind = cls._classify_module_spec(strings.get(m_arg.group(1), ""))
            if not mod_kind:
                return False
            if mod_kind == "fs":
                after_call = tail[m_arg.end() :]
                # Case A: `const fsp = await import("node:fs/promises")`
                m_bind = re.search(
                    r"(?:^|[;,\n])\s*(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*await\s*$",
                    before,
                )
                if m_bind:
                    fs_vars.add(m_bind.group(1))
                    fs_decl_spans.append((m_bind.start(1), m_bind.end(1)))
                    continue
                # Case B: `const { readFile } = await import("node:fs/promises")`
                m_destr = re.search(
                    r"(?:^|[;,\n])\s*(?:const|let|var)\s*\{([^{}]*)\}\s*=\s*await\s*$",
                    before,
                )
                if m_destr:
                    if not _register_fs_destructure(m_destr.group(1), m_destr.start(1), sep=":"):
                        return False
                    continue
                # Case C: `import("node:fs/promises").then(m => ...)` or `.then(({ readFile }) => ...)`
                m_then_id = re.match(r"\s*\.\s*then\s*\(\s*(?:async\s+)?\(?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)?\s*=>", after_call)
                if m_then_id:
                    fs_vars.add(m_then_id.group(1))
                    abs_off = m_dimp.end() + m_arg.end()
                    fs_decl_spans.append((abs_off + m_then_id.start(1), abs_off + m_then_id.end(1)))
                    continue
                m_then_d = re.match(r"\s*\.\s*then\s*\(\s*(?:async\s+)?\(\s*\{([^{}]*)\}\s*\)\s*=>", after_call)
                if m_then_d:
                    abs_off = m_dimp.end() + m_arg.end() + m_then_d.start(1)
                    if not _register_fs_destructure(m_then_d.group(1), abs_off, sep=":"):
                        return False
                    continue
                return False

        # 3. Validate static ESM `import` statements
        for m_bare in cls.BARE_IMPORT_STMT_RE.finditer(code_text):
            if not cls._classify_module_spec(strings.get(m_bare.group(1), "")):
                return False
        for m_imp in cls.STATIC_IMPORT_STMT_RE.finditer(code_text):
            spec_str = strings.get(m_imp.group(2), "")
            mod_kind = cls._classify_module_spec(spec_str)
            if not mod_kind:
                return False
            if mod_kind == "fs":
                clause = m_imp.group(1).strip()
                clause_base = m_imp.start(1)
                m_ns = re.fullmatch(r"\*\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)", clause)
                if m_ns:
                    fs_vars.add(m_ns.group(1))
                    off = m_imp.group(1).find(m_ns.group(1))
                    fs_decl_spans.append((clause_base + off, clause_base + off + len(m_ns.group(1))))
                    continue
                m_def = re.fullmatch(r"([A-Za-z_$][A-Za-z0-9_$]*)", clause)
                if m_def:
                    fs_vars.add(m_def.group(1))
                    off = m_imp.group(1).find(m_def.group(1))
                    fs_decl_spans.append((clause_base + off, clause_base + off + len(m_def.group(1))))
                    continue
                m_named = re.fullmatch(r"(?:([A-Za-z_$][A-Za-z0-9_$]*)\s*,\s*)?\{([^{}]*)\}", clause)
                if m_named:
                    if m_named.group(1):
                        fs_vars.add(m_named.group(1))
                        off = m_imp.group(1).find(m_named.group(1))
                        fs_decl_spans.append((clause_base + off, clause_base + off + len(m_named.group(1))))
                    brace_off = m_imp.group(1).find(m_named.group(2))
                    if not _register_fs_destructure(m_named.group(2), clause_base + brace_off, sep="as"):
                        return False
                    continue
                return False

        # 4. Enforce strict read-only member access on all tracked `fs` handles (with fixed-point alias propagation for `.promises`/`.default`)
        checked_fs_vars: set[str] = set()
        while fs_vars - checked_fs_vars:
            for vname in sorted(fs_vars - checked_fs_vars):
                checked_fs_vars.add(vname)
                for m_v in re.finditer(rf"(?<![.\w$])\b{re.escape(vname)}\b", code_text):
                    if any(ds <= m_v.start() and m_v.end() <= de for ds, de in fs_decl_spans):
                        continue
                    after = code_text[m_v.end() :]
                    m_mem = re.match(r"\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)", after)
                    if m_mem:
                        mem = m_mem.group(1)
                        if mem not in cls.SAFE_FS_MEMBERS:
                            return False
                        if mem in ("promises", "default"):
                            after_p = after[m_mem.end() :]
                            m_mem2 = re.match(r"\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)", after_p)
                            if not m_mem2:
                                before_v = code_text[: m_v.start()].rstrip()
                                m_bp = re.search(r"(?:^|[;,\n])\s*(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*$", before_v)
                                if m_bp:
                                    fs_vars.add(m_bp.group(1))
                                    fs_decl_spans.append((m_bp.start(1), m_bp.end(1)))
                                else:
                                    m_bpd = re.search(r"(?:^|[;,\n])\s*(?:const|let|var)\s*\{([^{}]*)\}\s*=\s*$", before_v)
                                    if m_bpd and _register_fs_destructure(m_bpd.group(1), m_bpd.start(1), sep=":"):
                                        continue
                                    return False
                            elif m_mem2.group(1) not in cls.SAFE_FS_MEMBERS or m_mem2.group(1) in ("promises", "default"):
                                return False
                        continue
                    before_v = code_text[: m_v.start()].rstrip()
                    m_vd = re.search(r"(?:^|[;,\n])\s*(?:const|let|var)\s*\{([^{}]*)\}\s*=\s*$", before_v)
                    if m_vd:
                        if not _register_fs_destructure(m_vd.group(1), m_vd.start(1), sep=":"):
                            return False
                        continue
                    return False

        # 5. Enforce strict read-only member access on `Bun` & `Bun.file(...)`
        for m_bun in re.finditer(r"(?<![.\w$])\bBun\b", code_text):
            after = code_text[m_bun.end() :]
            m_bmem = re.match(r"\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)", after)
            if not m_bmem or m_bmem.group(1) not in cls.SAFE_BUN_ROOT_MEMBERS:
                return False
            if m_bmem.group(1) == "file":
                open_p = m_bun.end() + m_bmem.end()
                while open_p < len(code_text) and code_text[open_p].isspace():
                    open_p += 1
                close_p: Optional[int] = None
                if open_p < len(code_text) and code_text[open_p] == "(":
                    p_depth = 0
                    pi = open_p
                    while pi < len(code_text):
                        if code_text[pi] == "(":
                            p_depth += 1
                        elif code_text[pi] == ")":
                            p_depth -= 1
                            if p_depth == 0:
                                close_p = pi + 1
                                break
                        pi += 1
                if close_p is None:
                    return False
                after_bf = code_text[close_p:]
                m_bf_mem = re.match(r"\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)", after_bf)
                if m_bf_mem:
                    if m_bf_mem.group(1) not in cls.SAFE_BUN_FILE_MEMBERS:
                        return False
                    continue
                before_b = code_text[: m_bun.start()].rstrip()
                m_bbind = re.search(r"(?:^|[;,\n])\s*(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*$", before_b)
                if m_bbind:
                    bun_file_vars.add(m_bbind.group(1))
                    bun_decl_spans.append((m_bbind.start(1), m_bbind.end(1)))
                    continue
                return False

        for bv in sorted(bun_file_vars):
            for m_bv in re.finditer(rf"(?<![.\w$])\b{re.escape(bv)}\b", code_text):
                if any(ds <= m_bv.start() and m_bv.end() <= de for ds, de in bun_decl_spans):
                    continue
                m_bm = re.match(r"\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)", code_text[m_bv.end() :])
                if not m_bm or m_bm.group(1) not in cls.SAFE_BUN_FILE_MEMBERS:
                    return False

        # 6. Enforce strict read-only member access on `process`
        for m_proc in re.finditer(r"(?<![.\w$])\bprocess\b", code_text):
            m_pmem = re.match(r"\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)", code_text[m_proc.end() :])
            if not m_pmem or m_pmem.group(1) not in cls.SAFE_PROCESS_MEMBERS:
                return False

        # 7. Defense-in-depth check on short write/delete calls (permitting only `process.stdout/stderr.write(`)
        check_code = cls.STDOUT_WRITE_RE.sub("process._ro_write(", code_text)
        if cls.MUTATING_SHORT_CALL_RE.search(check_code):
            return False
        return True

    @classmethod
    def try_extract_standalone_js_eval(cls, seg: str) -> Optional[List[str]]:
        """Extracts inline `node`/`nodejs`/`bun` `-e`/`-p`/`--eval`/`--print` source(s) if shell-safe, else None."""
        seg_no_comments = _strip_unquoted_shell_comments(seg)
        if _segment_has_unquoted_redirection_or_subst(seg_no_comments) or cls.DANGEROUS_ENV_RE.search(seg_no_comments):
            return None
        seg_clean = _strip_benign_fd_null_redirections(seg_no_comments)

        tokens: List[Tuple[str, str, Optional[str], Optional[str]]] = []
        i = 0
        n = len(seg_clean)
        while i < n:
            while i < n and seg_clean[i].isspace():
                i += 1
            if i >= n or seg_clean[i] == "#":
                break
            raw_parts: List[str] = []
            win_parts: List[str] = []
            win_valid = True
            prefix_bare: List[str] = []
            saw_quote = False
            quote_kinds: set[str] = set()
            while i < n and not seg_clean[i].isspace():
                ch = seg_clean[i]
                if ch == "'":
                    saw_quote = True
                    quote_kinds.add("sq")
                    j = seg_clean.find("'", i + 1)
                    if j == -1:
                        return None
                    piece = seg_clean[i + 1 : j]
                    raw_parts.append(piece)
                    win_parts.append(piece)
                    i = j + 1
                elif ch == '"':
                    saw_quote = True
                    quote_kinds.add("dq")
                    j = i + 1
                    buf: List[str] = []
                    closed = False
                    while j < n:
                        if seg_clean[j] == "\\" and j + 1 < n:
                            buf.append(seg_clean[j : j + 2])
                            j += 2
                            continue
                        if seg_clean[j] == '"':
                            closed = True
                            i = j + 1
                            break
                        buf.append(seg_clean[j])
                        j += 1
                    if not closed:
                        return None
                    raw_dq = "".join(buf)
                    dec = _unescape_safe_dq_py(raw_dq)
                    if dec is None:
                        return None
                    raw_parts.append(dec)
                    dec_win = cls._unescape_win_dq(raw_dq)
                    if dec_win is None:
                        win_valid = False
                    else:
                        win_parts.append(dec_win)
                elif ch == "\\":
                    if i + 1 >= n:
                        return None
                    quote_kinds.add("esc")
                    raw_parts.append(seg_clean[i + 1])
                    win_parts.append(seg_clean[i + 1])
                    if not saw_quote:
                        prefix_bare.append(seg_clean[i + 1])
                    i += 2
                elif ch == "$":
                    return None
                elif ch in "|&;()<>`":
                    return None
                else:
                    quote_kinds.add("bare")
                    raw_parts.append(ch)
                    win_parts.append(ch)
                    if not saw_quote:
                        prefix_bare.append(ch)
                    i += 1
            kind = "sq" if quote_kinds == {"sq"} else ("dq" if quote_kinds == {"dq"} else ("mixed" if saw_quote else "bare"))
            tokens.append((
                kind,
                "".join(raw_parts),
                "".join(win_parts) if win_valid else None,
                "".join(prefix_bare) if saw_quote else None,
            ))

        if not tokens:
            return None
        idx = 0
        while idx < len(tokens):
            _k, tok, _wt, _pb = tokens[idx]
            if cls.SAFE_ENV_ASSIGN_RE.match(tok) or tok in ("command", "env", "nice", "nohup", "time"):
                idx += 1
                continue
            break
        if idx >= len(tokens):
            return None
        interp_raw = tokens[idx][1]
        if ("/" in interp_raw or "\\" in interp_raw) and not interp_raw.startswith(cls.TRUSTED_INTERP_PREFIXES):
            return None
        interp_base = interp_raw.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if interp_base not in ("node", "nodejs", "bun", "node.exe", "nodejs.exe", "bun.exe"):
            return None
        idx += 1

        def _trailing_args_safe(start_idx: int) -> bool:
            for tk in tokens[start_idx:]:
                val = tk[1]
                if val == "--":
                    return True
                if val.startswith("-"):
                    return False
            return True

        def _emit_cands(code_s: str, win_s: Optional[str], kind_s: str) -> Optional[List[str]]:
            if not code_s:
                return None
            if kind_s in ("dq", "mixed"):
                if win_s is None:
                    return None
                if win_s != code_s:
                    return [code_s, win_s]
            return [code_s]

        while idx < len(tokens):
            kind, opt, win_opt, bare_pref = tokens[idx]
            if opt in ("-e", "-p", "-pe", "-ep", "--eval", "--print"):
                if idx + 1 >= len(tokens):
                    return None
                code_kind, code_str, win_code_str, _ = tokens[idx + 1]
                if code_kind not in ("sq", "dq"):
                    return None
                if not _trailing_args_safe(idx + 2):
                    return None
                return _emit_cands(code_str, win_code_str, code_kind)
            if opt.startswith(("--eval=", "--print=")):
                if kind not in ("mixed", "sq", "dq"):
                    return None
                eq_idx = opt.find("=")
                code_str = opt[eq_idx + 1 :]
                win_code_str = win_opt[win_opt.find("=") + 1 :] if (win_opt is not None and "=" in win_opt) else None
                if not _trailing_args_safe(idx + 1):
                    return None
                return _emit_cands(code_str, win_code_str, kind)
            if kind == "mixed" and bare_pref in ("-e", "-p", "-pe", "-ep"):
                code_str = opt[len(bare_pref) :]
                win_code_str = win_opt[len(bare_pref) :] if win_opt is not None else None
                if not _trailing_args_safe(idx + 1):
                    return None
                return _emit_cands(code_str, win_code_str, kind)
            if opt == "--input-type" and idx + 1 < len(tokens) and tokens[idx + 1][1] in ("module", "commonjs"):
                idx += 2
                continue
            if opt in cls.SAFE_CLI_FLAGS:
                idx += 1
                continue
            return None
        return None

    @classmethod
    def scrub_readonly_invocations(cls, cmd: str) -> str:
        """
        Replaces standalone top-level read-only `node -e` / `bun -e` (and `-p`/`--eval`/`--print`)
        segments with `__RO_JS__` for Stop Gate transcript classification. Fails closed when
        dangerous JS env vars appear anywhere in `cmd`, on piped-into interpreters (`... | node`),
        command substitutions (`$(...)` / backticks), or subshells (`(...)`).
        """
        if not cls.EVAL_HINT_RE.search(cmd) or cls.DANGEROUS_ENV_RE.search(cmd):
            return cmd
        out_chunks: List[str] = []
        seg_start = 0
        i = 0
        n = len(cmd)
        qmode = ""
        paren_depth = 0
        dq_subst_depth = 0
        in_backtick = False
        preceded_by_pipe = False

        def _process_seg(seg_text: str, from_pipe: bool) -> str:
            if from_pipe or paren_depth > 0 or dq_subst_depth > 0 or in_backtick or not cls.EVAL_HINT_RE.search(seg_text):
                return seg_text
            js_cands = cls.try_extract_standalone_js_eval(seg_text)
            if js_cands and all(cls.is_readonly_snippet(c) for c in js_cands):
                leading_ws = seg_text[: len(seg_text) - len(seg_text.lstrip())]
                trailing_ws = seg_text[len(seg_text.rstrip()) :]
                return f"{leading_ws}__RO_JS__{trailing_ws}"
            return seg_text

        while i < n:
            ch = cmd[i]
            if not qmode:
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == "#" and (i == 0 or cmd[i - 1] in " \t\n;&|()"):
                    nl = cmd.find("\n", i + 1)
                    i = n if nl == -1 else nl
                    continue
                if ch == "`":
                    in_backtick = not in_backtick
                    i += 1
                    continue
                if ch in ("'", '"'):
                    qmode = ch
                    i += 1
                    continue
                if ch == "(":
                    paren_depth += 1
                    i += 1
                    continue
                if ch == ")":
                    paren_depth = max(0, paren_depth - 1)
                    i += 1
                    continue
                if paren_depth == 0 and not in_backtick:
                    if ch in (";", "\n"):
                        out_chunks.append(_process_seg(cmd[seg_start:i], preceded_by_pipe))
                        out_chunks.append(ch)
                        i += 1
                        seg_start = i
                        preceded_by_pipe = False
                        continue
                    if cmd[i : i + 2] in ("&&", "||"):
                        out_chunks.append(_process_seg(cmd[seg_start:i], preceded_by_pipe))
                        out_chunks.append(cmd[i : i + 2])
                        i += 2
                        seg_start = i
                        preceded_by_pipe = False
                        continue
                    if ch == "|":
                        out_chunks.append(_process_seg(cmd[seg_start:i], preceded_by_pipe))
                        out_chunks.append(ch)
                        i += 1
                        seg_start = i
                        preceded_by_pipe = True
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
                if ch == "$" and i + 1 < n and cmd[i + 1] == "(":
                    dq_subst_depth += 1
                    i += 2
                    continue
                if ch == "(" and dq_subst_depth > 0:
                    dq_subst_depth += 1
                    i += 1
                    continue
                if ch == ")" and dq_subst_depth > 0:
                    dq_subst_depth -= 1
                    i += 1
                    continue
                if ch == '"' and dq_subst_depth == 0:
                    qmode = ""
                i += 1

        out_chunks.append(_process_seg(cmd[seg_start:], preceded_by_pipe))
        return "".join(out_chunks)


def _shell_has_unquoted_mutation(sub_cmd: str, *, allow_readonly_js_eval: bool = False) -> bool:
    if _FlightShellClassifier.inspect_sed_write(sub_cmd)[0]:
        return True
    if _FlightShellClassifier.inspect_py_tool_write(sub_cmd)[0]:
        return True
    expanded = _unquote_single_tokens(_strip_unquoted_shell_comments(sub_cmd))
    if _FlightShellClassifier._has_unquoted_ansi_c_quote(expanded):
        return True
    scrubbed = _ShellLex.scrub_quotes_for_mutation_indicator(_strip_benign_fd_null_redirections(expanded))
    if "$'" in scrubbed:
        return True
    has_indicator = bool(_SHELL_MUTATION_INDICATOR_RE.search(scrubbed)) or _JsEvalInspector.has_node_bun_eval_or_preload_flag(expanded)
    if not has_indicator:
        return False
    work_cmd = sub_cmd
    if "python" in work_cmd.lower():
        ro_scrubbed, _unverified, _mut_srcs = _scrub_verified_readonly_python_invocations(work_cmd)
        if ro_scrubbed != work_cmd:
            work_cmd = ro_scrubbed
    if allow_readonly_js_eval and _JsEvalInspector.EVAL_HINT_RE.search(work_cmd):
        js_scrubbed = _JsEvalInspector.scrub_readonly_invocations(work_cmd)
        if js_scrubbed != work_cmd:
            work_cmd = js_scrubbed
    if work_cmd != sub_cmd:
        exp_ro = _unquote_single_tokens(_strip_unquoted_shell_comments(work_cmd))
        if _FlightShellClassifier._has_unquoted_ansi_c_quote(exp_ro):
            return True
        scrubbed_ro = _ShellLex.scrub_quotes_for_mutation_indicator(_strip_benign_fd_null_redirections(exp_ro))
        if "$'" in scrubbed_ro:
            return True
        return bool(_SHELL_MUTATION_INDICATOR_RE.search(scrubbed_ro)) or _JsEvalInspector.has_node_bun_eval_or_preload_flag(exp_ro)
    return True


class _FlightShellClassifier:
    """Fail-closed read-only command allowlist and workspace resolver for flight_recorder attribution."""

    STRICT_READONLY_VERBS = frozenset({
        "cd", "ls", "cat", "head", "tail", "wc", "grep", "egrep", "fgrep", "stat",
        "pwd", "which", "uname", "id", "whoami", "hostname", "echo", "true", "false",
        "basename", "dirname", "realpath", "readlink", "cut", "tr", "nl", "sha256sum",
        "sha1sum", "md5sum", "shasum", "cksum", "diff", "cmp", "comm", "du", "df", "test",
    })
    STRICT_READONLY_GIT_SUBCMDS = frozenset({
        "status", "log", "diff", "show", "rev-parse", "rev-list", "ls-files", "ls-tree",
        "cat-file", "merge-base", "describe", "show-ref", "for-each-ref",
        "shortlog", "blame", "grep", "check-ignore", "name-rev", "count-objects", "version",
    })
    SAFE_READONLY_ENV_KEYS = frozenset({
        "LC_ALL", "LANG", "LC_CTYPE", "NO_COLOR", "CLICOLOR", "TERM",
        "GIT_OPTIONAL_LOCKS", "COLUMNS", "LINES",
    })
    SAFE_FIND_BOOL_FLAGS = frozenset({
        "-H", "-L", "-P", "-not", "-and", "-or", "-a", "-o", "-print", "-print0",
        "-ls", "-prune", "-empty", "-readable", "-writable", "-executable",
        "-xdev", "-mount", "-depth", "-d", "-daystart", "-follow", "-noleaf",
        "-true", "-false",
    })
    SAFE_FIND_VAL_FLAGS = frozenset({
        "-maxdepth", "-mindepth", "-type", "-xtype", "-name", "-iname",
        "-path", "-ipath", "-wholename", "-iwholename", "-lname", "-ilname",
        "-regex", "-iregex", "-regextype", "-size", "-mtime", "-mmin",
        "-ctime", "-cmin", "-atime", "-amin", "-newer", "-anewer", "-cnewer",
        "-perm", "-user", "-group", "-links", "-inum", "-samefile",
    })
    SAFE_SORT_BOOL_FLAGS = frozenset({
        "-b", "-c", "-C", "-d", "-f", "-g", "-h", "-i", "-M", "-n", "-r", "-R",
        "-s", "-u", "-V", "-z", "--ignore-leading-blanks", "--check",
        "--dictionary-order", "--ignore-case", "--general-numeric-sort",
        "--human-numeric-sort", "--ignore-nonprinting", "--month-sort",
        "--numeric-sort", "--reverse", "--random-sort", "--stable",
        "--unique", "--version-sort", "--zero-terminated",
    })
    SAFE_SORT_SHORT_CHARS = frozenset("bcCdfghiMnrRsuVz")
    SAFE_SORT_VAL_FLAGS = frozenset({"-k", "-t", "--key", "--field-separator"})
    OUT_WS_OPAQUE_INTERP_RE = _LazyRegex(
        r"\b(?:python3?(?:\.\d+)?|py|node|nodejs|deno|bun|ruby|perl|php|lua|bash|sh|zsh|dash|ksh|eval|exec|awk|gawk|mawk|sed|gsed|xargs|make|cmd|powershell|pwsh|cscript|wscript|wsl)(?:\.exe)?\b",
        re.IGNORECASE,
    )
    OUT_WS_BARE_CD_RE = _LazyRegex(
        r"(?:^|[;&|(\n])\s*(?:(?:builtin|command)(?:\s+--?[A-Za-z0-9-]*)*\s+)?(?:cd|pushd|popd)\b"
    )
    RO_PY_MODULES = frozenset({
        "unittest", "pytest", "mypy", "ruff", "flake8", "doctest", "ast", "tokenize", "dis",
    })
    RO_PLUMBWORK_SUBCMDS = frozenset({
        "self-audit", "verify-invariants", "status", "verify", "ui-slop",
        "synthetic-markers", "doctor",
    })
    RO_PLUMBWORK_CODE_MAP_SUBCMDS = frozenset({
        "audit-bundle", "profile", "callers", "flow", "blast-radius",
        "gate-syntax", "fts-search", "diff-profile",
    })
    RO_PLUMBWORK_TEST_BOUNDARY_SUBCMDS = frozenset({"verify", "ledger-status"})
    RO_PLUMBWORK_SCRIPTS = frozenset({
        "scripts/meta_audit.py", "scripts/verify_invariants.py", "scripts/code_map.py",
    })
    RO_PLUMBWORK_PY_MODULES = frozenset({
        "scripts.meta_audit", "scripts.verify_invariants", "scripts.code_map",
    })
    RO_PLUMBWORK_FORBIDDEN_EXACT = frozenset({
        "-o", "--out", "--output", "--output-file", "--fix", "--recover",
        "--authorize", "--write", "--save", "--force", "--apply", "--update",
    })
    RO_PLUMBWORK_FORBIDDEN_PREFIXES = (
        "--out=", "--output=", "--output-file=", "--auth", "--fix-", "--rec",
        "--write=", "--save=",
    )
    RO_PY_INTERP_FLAGS = frozenset({"-B", "-E", "-I", "-S", "-s", "-u", "-q", "-O", "-OO"})
    RO_PY_MOD_FORBIDDEN_EXACT = frozenset({
        "-o", "--override-ini", "--outfile", "--output-file", "--output", "--log-file",
        "--junitxml", "--junit-xml", "--html", "--html-report", "--xml-report", "--txt-report",
        "--cobertura-xml-report", "--linecoverage-report", "--linecount-report", "--lineprecision-report",
        "--any-exprs-report", "--xslt-html-report", "--xslt-txt-report", "--cov-report", "--shadow-file",
        "--cache-dir", "--resultlog", "--basetemp", "--fix", "--fix-only", "--unsafe-fixes", "--add-noqa",
        "--config", "--config-file", "--settings-path", "--plugin", "--rootdir",
        "--confcutdir", "--pyargs", "--python-executable", "format",
    })
    RO_PY_MOD_FORBIDDEN_PREFIXES = (
        "--override-ini=", "--outfile=", "--output-file=", "--output=", "--log-file=",
        "--junitxml=", "--junit-xml=", "--html=", "--html-report=", "--xml-report=",
        "--txt-report=", "--cobertura-xml-report=", "--linecoverage-report=", "--linecount-report=",
        "--lineprecision-report=", "--any-exprs-report=", "--xslt-html-report=", "--xslt-txt-report=",
        "--cov-report=", "--shadow-file=", "--cache-dir=", "--resultlog=", "--basetemp=", "--fix-",
        "--config=", "--config-file=", "--settings-path=", "--plugin=", "--rootdir=",
        "--confcutdir=", "--python-executable=",
    )
    _SHELL_SEG_SEP_CHARS = frozenset(";|&()\n")
    _SHELL_OP_CHARS = frozenset(";|&()\n<>")
    _SHELL_ATOMIC_OP_RE = re.compile(r"&>>|&>|<<-|<<<|<<|>>|>\||>&|<&|<>|&&|\|\||[;|&()\n<>]")
    _SHELL_CONTROL_KEYWORDS = frozenset({"!", "time", "if", "then", "elif", "else", "do", "while", "until", "coproc", "{", "}"})
    _SAFE_SED_LONG_OPTS = frozenset({
        "--quiet", "--silent", "--regexp-extended", "--posix", "--separate",
        "--unbuffered", "--null-data", "--sandbox", "--follow-symlinks",
        "--debug", "--help", "--version",
    })
    _UNPINNED_RUNNER_HINT_TOKENS = ("npx", "bunx", "pnpm", "yarn", "npm", "bun", "uvx", "uv", "pipx")
    _UNPINNED_LEADING_VAL_FLAGS = frozenset({
        "--dir", "-C", "--prefix", "--directory", "--python", "--cwd",
        "--cache", "--cache-dir", "--registry", "--loglevel",
        "--userconfig", "--globalconfig", "--config-file", "--project",
    })
    _UNPINNED_NPM_SKIP_VAL_OPTS = frozenset({
        "-c", "--call", "--shell", "--script-shell", "--cache", "--cache-dir",
        "--userconfig", "--globalconfig", "--prefix", "--cwd", "--dir", "--directory",
        "-C", "--workspace", "-w", "--registry", "--loglevel",
    })
    _UNPINNED_PY_SKIP_VAL_OPTS = frozenset({
        "-p", "--python", "--index-url", "--extra-index-url", "--default-index",
        "--find-links", "-f", "--directory", "-C", "--project", "--cache-dir", "--config-file",
    })
    _UNPINNED_NPM_BOOL_FLAGS = frozenset({"-y", "--yes", "-q", "--quiet", "--no", "--ignore-existing", "--offline", "--prefer-offline"})
    _UNPINNED_PY_BOOL_FLAGS = frozenset({"-q", "--quiet", "-v", "--verbose", "--isolated", "--refresh", "--prerelease", "--no-cache"})

    @classmethod
    def _inspect_runner_argv_unpinned(cls, runner: str, kind: str, raw_tokens: List[str]) -> Optional[str]:
        if not raw_tokens:
            return None
        if kind == "npm":
            pkg_specs: List[str] = []
            first_pos: Optional[str] = None
            saw_no_install_before_pos = False
            saw_unknown_flag = False
            idx = 0
            while idx < len(raw_tokens):
                tok = raw_tokens[idx]
                if tok == "--":
                    if idx + 1 < len(raw_tokens) and first_pos is None:
                        first_pos = raw_tokens[idx + 1]
                    break
                if tok in ("-h", "--help", "-v", "--version"):
                    return None
                if tok == "--no-install" and runner in ("npx", "npm exec", "npm x"):
                    saw_no_install_before_pos = True
                    idx += 1
                    continue
                if tok in ("-p", "--package"):
                    val = raw_tokens[idx + 1] if idx + 1 < len(raw_tokens) else ""
                    pkg_specs.append(val)
                    idx += 2
                    continue
                if tok.startswith("--package="):
                    pkg_specs.append(tok.split("=", 1)[1])
                    idx += 1
                    continue
                if tok.startswith("-p") and len(tok) > 2 and not tok.startswith("--"):
                    pkg_specs.append(tok[2:])
                    idx += 1
                    continue
                if tok in cls._UNPINNED_NPM_SKIP_VAL_OPTS:
                    idx += 2
                    continue
                if any(tok.startswith(opt + "=") for opt in cls._UNPINNED_NPM_SKIP_VAL_OPTS):
                    idx += 1
                    continue
                if tok in cls._UNPINNED_NPM_BOOL_FLAGS:
                    idx += 1
                    continue
                if tok.startswith("-"):
                    saw_unknown_flag = True
                    idx += 1
                    continue
                if saw_unknown_flag:
                    saw_unknown_flag = False
                    if _is_pinned_npm_spec(tok) and idx + 1 < len(raw_tokens) and not raw_tokens[idx + 1].startswith("-"):
                        pkg_specs.append(tok)
                        idx += 1
                        continue
                first_pos = tok
                break
            non_empty_specs = [s for s in pkg_specs if s.strip()]
            targets = list(pkg_specs)
            if first_pos and not non_empty_specs:
                targets.append(first_pos)
            if saw_no_install_before_pos and not any("@latest" in t.lower() for t in targets):
                return None
            if any(not _is_pinned_npm_spec(t) for t in targets):
                return (
                    f"Executing unpinned package via `{runner}` without an exact `pkg@X.Y.Z` version "
                    "(or `--no-install`) violates supply-chain pinning rules (GEMINI.md Rule 12)."
                )
            return None

        py_specs: List[str] = []
        has_non_empty_from = False
        first_py: Optional[str] = None
        saw_unknown_flag = False
        idx = 0
        while idx < len(raw_tokens):
            tok = raw_tokens[idx]
            if tok == "--":
                if idx + 1 < len(raw_tokens) and first_py is None:
                    first_py = raw_tokens[idx + 1]
                break
            if tok in ("-h", "--help", "-V", "--version", "--offline", "--no-index"):
                return None
            if tok in ("--from", "--with", "-w"):
                val = raw_tokens[idx + 1] if idx + 1 < len(raw_tokens) else ""
                if tok == "--from" and val.strip():
                    has_non_empty_from = True
                py_specs.append(val)
                idx += 2
                continue
            if tok.startswith(("--from=", "--with=", "-w=")):
                val = tok.split("=", 1)[1]
                if tok.startswith("--from=") and val.strip():
                    has_non_empty_from = True
                py_specs.append(val)
                idx += 1
                continue
            if tok.startswith("-w") and len(tok) > 2 and not tok.startswith("--"):
                py_specs.append(tok[2:])
                idx += 1
                continue
            if tok in cls._UNPINNED_PY_SKIP_VAL_OPTS:
                idx += 2
                continue
            if any(tok.startswith(opt + "=") for opt in cls._UNPINNED_PY_SKIP_VAL_OPTS):
                idx += 1
                continue
            if tok in cls._UNPINNED_PY_BOOL_FLAGS:
                idx += 1
                continue
            if tok.startswith("-"):
                saw_unknown_flag = True
                idx += 1
                continue
            if saw_unknown_flag:
                saw_unknown_flag = False
                if _is_pinned_py_spec(tok) and idx + 1 < len(raw_tokens) and not raw_tokens[idx + 1].startswith("-"):
                    py_specs.append(tok)
                    idx += 1
                    continue
            first_py = tok
            break
        targets = list(py_specs)
        if first_py and not has_non_empty_from:
            targets.append(first_py)
        if any(not _is_pinned_py_spec(t) for t in targets):
            return (
                f"Executing unpinned package via `{runner}` without an exact `pkg==X.Y.Z` version "
                "violates supply-chain pinning rules (GEMINI.md Rule 12)."
            )
        return None
    _UNQUOTED_WIN_DRIVE_RE = re.compile(
        r"(?:^|(?<=[\s;|&()<>`'\"=,\[{}]))"
        r"(?:"
        r"(?:(?:--?[A-Za-z0-9_-]+|[A-Za-z_][A-Za-z0-9_]*)=)*"
        r"|-[A-Za-z0-9]+"
        r"|(?:-[A-Za-z]*e)?(?:[0-9$,~+!{}]*|/(?:\\[^\r\n]|\[[^\r\n\]]*\]|[^/\s;|&()<>'\"`\\\[])+/[IMim]*[0-9$,~+!{}]*)[wW]"
        r"|(?:-[A-Za-z]*e)?(?:[0-9$,~+!{}]*|/(?:\\[^\r\n]|\[[^\r\n\]]*\]|[^/\s;|&()<>'\"`\\\[])+/[IMim]*[0-9$,~+!{}]*)s[^\s\\;|&()<>'\"`](?:\\[^\r\n]|[^\s;|&()<>'\"`\\])*[wW]"
        r")"
        r"(?P<winpath>[A-Za-z]:(?:[/\\]+[^\s;|&()<>'\"`{}$,\\]+)+)"
    )

    @classmethod
    def _normalize_win_drive_slice(cls, seg: str) -> str:
        """Converts backslashes inside anchored unquoted Windows drive paths (`X:\\...` / mixed `X:/...\\...`) without touching trailing escapes."""
        if "\\" not in seg or ":" not in seg:
            return seg

        def _repl(m: re.Match[str]) -> str:
            wp = m.group("winpath")
            if "\\" not in wp:
                return m.group(0)
            full = m.group(0)
            rel_start = m.start("winpath") - m.start(0)
            return full[:rel_start] + wp.replace("\\\\", "/").replace("\\", "/")

        return cls._UNQUOTED_WIN_DRIVE_RE.sub(_repl, seg)

    @classmethod
    def _scan_win_drive_and_ansi_c(cls, text: str, *, fail_on_ansi_c: bool = False) -> Tuple[Optional[str], bool]:
        """Normalizes unquoted Windows drive paths while tracking POSIX quotes and detecting unquoted `$'...'` ANSI-C strings."""
        has_bs_colon = "\\" in text and ":" in text
        has_ansi_marker = "$'" in text
        if not has_bs_colon and not has_ansi_marker:
            return text, False
        out: List[str] = []
        n = len(text)
        i = 0
        seg_start = 0
        saw_ansi_c = False
        while i < n:
            ch = text[i]
            if ch == "\\" and i + 1 < n and text[i + 1] in ("'", '"', "\\", "$"):
                i += 2
                continue
            if ch == "$" and i + 1 < n and text[i + 1] == "'":
                saw_ansi_c = True
                if fail_on_ansi_c:
                    return None, True
                if i > seg_start:
                    out.append(cls._normalize_win_drive_slice(text[seg_start:i]))
                q_start = i
                i += 2
                while i < n:
                    if text[i] == "\\" and i + 1 < n:
                        i += 2
                        continue
                    if text[i] == "'":
                        i += 1
                        break
                    i += 1
                out.append(text[q_start:i])
                seg_start = i
                continue
            if ch == "'":
                if i > seg_start:
                    out.append(cls._normalize_win_drive_slice(text[seg_start:i]))
                q_start = i
                i += 1
                end_q = text.find("'", i)
                i = n if end_q < 0 else end_q + 1
                out.append(text[q_start:i])
                seg_start = i
                continue
            if ch == '"':
                if i > seg_start:
                    out.append(cls._normalize_win_drive_slice(text[seg_start:i]))
                q_start = i
                i += 1
                while i < n:
                    if text[i] == "\\" and i + 1 < n and text[i + 1] in ('"', "\\"):
                        i += 2
                        continue
                    if text[i] == '"':
                        i += 1
                        break
                    i += 1
                out.append(text[q_start:i])
                seg_start = i
                continue
            i += 1
        if seg_start < n:
            out.append(cls._normalize_win_drive_slice(text[seg_start:]))
        return "".join(out), saw_ansi_c

    @classmethod
    def _has_unquoted_ansi_c_quote(cls, text: str) -> bool:
        """Returns True if `text` contains an unquoted `$'...'` ANSI-C quote."""
        if "$'" not in text:
            return False
        _, saw_ansi = cls._scan_win_drive_and_ansi_c(text, fail_on_ansi_c=True)
        return saw_ansi

    @classmethod
    def _split_shlex_segments(cls, cmd: str, *, normalize_win: bool = True) -> Optional[List[List[str]]]:
        """Tokenizes `cmd` with POSIX `shlex(..., punctuation_chars='();<>|&\\n')` and `whitespace_split=True`."""
        import shlex

        pre_cleaned = _strip_benign_fd_null_redirections(_strip_unquoted_shell_comments(cmd))
        if normalize_win:
            cleaned, saw_ansi_c = cls._scan_win_drive_and_ansi_c(pre_cleaned, fail_on_ansi_c=True)
        else:
            cleaned, saw_ansi_c = pre_cleaned, cls._has_unquoted_ansi_c_quote(pre_cleaned)
        if saw_ansi_c or cleaned is None:
            return None
        try:
            lexer = shlex.shlex(cleaned, posix=True, punctuation_chars="();<>|&\n")
            lexer.whitespace = " \t\r"
            lexer.whitespace_split = True
            lexer.commenters = ""
            tokens = list(lexer)
        except ValueError:
            return None
        segs: List[List[str]] = []
        cur: List[str] = []
        for tok in tokens:
            if tok and all(ch in cls._SHELL_OP_CHARS for ch in tok):
                for op in cls._SHELL_ATOMIC_OP_RE.findall(tok):
                    if all(ch in cls._SHELL_SEG_SEP_CHARS for ch in op):
                        if cur:
                            segs.append(cur)
                            cur = []
                    else:
                        cur.append(op)
            else:
                cur.append(tok)
        if cur:
            segs.append(cur)
        return segs

    @classmethod
    def _strip_env_and_wrappers(cls, seg_tokens: Sequence[str]) -> Tuple[str, List[str]]:
        """Skips leading redirections, shell keywords (`time`, `!`, `if`, ...), `KEY=VAL`, and command wrappers."""
        toks = list(seg_tokens)
        idx = 0
        while idx < len(toks):
            progressed = False
            while idx < len(toks):
                tok = toks[idx]
                # Leading redirections: `< file`, `>> file`, `0< file`, `2> file`
                if tok and all(ch in "<>&|" for ch in tok) and ("<" in tok or ">" in tok):
                    idx += 2 if idx + 1 < len(toks) else 1
                    progressed = True
                    continue
                if (
                    tok.isdigit()
                    and idx + 1 < len(toks)
                    and toks[idx + 1]
                    and all(ch in "<>&|" for ch in toks[idx + 1])
                    and ("<" in toks[idx + 1] or ">" in toks[idx + 1])
                ):
                    idx += 3 if idx + 2 < len(toks) else 2
                    progressed = True
                    continue
                if tok in cls._SHELL_CONTROL_KEYWORDS:
                    idx += 1
                    if tok == "time" and idx < len(toks) and toks[idx] == "-p":
                        idx += 1
                    progressed = True
                    continue
                break
            if idx >= len(toks):
                return "", []
            sub_idx, _via_xargs, exp_toks = _unwrap_shell_command_tokens(toks[idx:])
            if sub_idx is None or sub_idx >= len(exp_toks):
                return "", []
            if sub_idx > 0 or exp_toks != toks[idx:]:
                toks = exp_toks
                idx = sub_idx
                progressed = True
            if not progressed:
                return toks[idx], toks[idx + 1 :]
        return "", []

    @staticmethod
    def _sed_script_write_targets(script: str) -> Tuple[bool, List[str]]:
        """Parses a POSIX/GNU sed script and returns `(has_write_or_exec, write_targets)`."""
        has_write = False
        targets: List[str] = []
        i = 0
        n = len(script)

        def _skip_delimited(pos: int, delim: str, *, allow_brackets: bool = True) -> int:
            in_bracket = False
            while pos < n:
                ch = script[pos]
                if not in_bracket and ch == "\\" and pos + 1 < n:
                    pos += 2
                    continue
                if not in_bracket and ch == delim:
                    return pos + 1
                if allow_brackets and not in_bracket and ch == "[":
                    in_bracket = True
                    pos += 1
                    if pos < n and script[pos] == "^":
                        pos += 1
                    if pos < n and script[pos] == "]":
                        pos += 1
                    continue
                if in_bracket:
                    if ch == "\n":
                        return -1
                    if ch == "[" and pos + 1 < n and script[pos + 1] in (":", "=", "."):
                        cls_ch = script[pos + 1]
                        nl = script.find("\n", pos + 2)
                        line_end = n if nl < 0 else nl
                        end_cls = script.find(cls_ch + "]", pos + 2, line_end)
                        if end_cls > pos + 2:
                            inner_cls = script[pos + 2 : end_cls]
                            valid_cls = (
                                inner_cls.isascii() and inner_cls.isalpha()
                                if cls_ch == ":"
                                else (inner_cls == "]" or "]" not in inner_cls)
                            )
                            if valid_cls:
                                pos = end_cls + 2
                                continue
                    if ch == "]":
                        in_bracket = False
                    pos += 1
                    continue
                pos += 1
            return -1

        def _mark_opaque() -> Tuple[bool, List[str]]:
            if "\x00OPAQUE" not in targets:
                targets.append("\x00OPAQUE")
            return True, targets

        def _emit_cmd_targets(body: str) -> None:
            for b_src in (body, re.sub(r"\\([^\s])", r"\1", re.sub(r"['\"]", "", body))):
                for b_tok in re.findall(r"[^\s;|&()<>\"'`]+", b_src):
                    cand_b = b_tok.split("=", 1)[1] if "=" in b_tok else b_tok
                    if cand_b and ("/" in cand_b or "\\" in cand_b) and cand_b not in targets:
                        targets.append(cand_b)

        saw_standalone_e = False
        s_repls: List[str] = []

        while i < n:
            ch = script[i]
            if ch in " \t\r\n;{}":
                i += 1
                continue
            if ch == "#":
                nl = script.find("\n", i)
                i = n if nl < 0 else nl + 1
                continue
            while i < n:
                c = script[i]
                if c in " \t0123456789$,~+!":
                    i += 1
                    continue
                if c == "/":
                    nxt = _skip_delimited(i + 1, "/")
                    if nxt < 0:
                        return _mark_opaque()
                    i = nxt
                    while i < n and script[i] in "IMim":
                        i += 1
                    continue
                if c == "\\" and i + 1 < n:
                    delim = script[i + 1]
                    nxt = _skip_delimited(i + 2, delim)
                    if nxt < 0:
                        return _mark_opaque()
                    i = nxt
                    while i < n and script[i] in "IMim":
                        i += 1
                    continue
                break
            if i >= n:
                break
            cmd_ch = script[i]
            if cmd_ch in ";{}\r\n":
                i += 1
                continue
            if cmd_ch == "#":
                nl = script.find("\n", i)
                i = n if nl < 0 else nl + 1
                continue
            if cmd_ch in ("w", "W"):
                has_write = True
                i += 1
                nl = script.find("\n", i)
                raw_tgt = script[i:] if nl < 0 else script[i:nl]
                tgt = raw_tgt.strip()
                if tgt:
                    targets.append(tgt)
                i = n if nl < 0 else nl + 1
                continue
            if cmd_ch == "e":
                has_write = True
                saw_standalone_e = True
                if "\x00OPAQUE" not in targets:
                    targets.append("\x00OPAQUE")
                nl = script.find("\n", i)
                e_body = script[i + 1 :] if nl < 0 else script[i + 1 : nl]
                _emit_cmd_targets(e_body)
                i = n if nl < 0 else nl + 1
                continue
            if cmd_ch == "s":
                if i + 1 >= n:
                    if "\x00OPAQUE" not in targets:
                        targets.append("\x00OPAQUE")
                    return True, targets
                delim = script[i + 1]
                after_pat = _skip_delimited(i + 2, delim)
                if after_pat < 0:
                    if "\x00OPAQUE" not in targets:
                        targets.append("\x00OPAQUE")
                    return True, targets
                pos = after_pat
                while pos < n:
                    rc = script[pos]
                    if rc == "\\" and pos + 1 < n:
                        pos += 2
                        continue
                    if rc == delim:
                        pos += 1
                        break
                    pos += 1
                else:
                    if "\x00OPAQUE" not in targets:
                        targets.append("\x00OPAQUE")
                    return True, targets
                repl_text = script[after_pat : pos - 1]
                if repl_text:
                    s_repls.append(repl_text)
                i = pos
                while i < n and script[i] not in ";}\r\n#":
                    fc = script[i]
                    if fc in ("w", "W"):
                        has_write = True
                        i += 1
                        nl = script.find("\n", i)
                        raw_tgt = script[i:] if nl < 0 else script[i:nl]
                        tgt = raw_tgt.strip()
                        if tgt:
                            targets.append(tgt)
                        i = n if nl < 0 else nl + 1
                        break
                    if fc == "e":
                        has_write = True
                        saw_standalone_e = True
                        if "\x00OPAQUE" not in targets:
                            targets.append("\x00OPAQUE")
                        _emit_cmd_targets(repl_text)
                    i += 1
                continue
            if cmd_ch == "y":
                if i + 1 >= n:
                    i += 1
                    continue
                delim = script[i + 1]
                p1 = _skip_delimited(i + 2, delim, allow_brackets=False)
                if p1 < 0:
                    return _mark_opaque()
                p2 = _skip_delimited(p1, delim, allow_brackets=False)
                if p2 < 0:
                    return _mark_opaque()
                i = p2
                continue
            if cmd_ch in ("r", "R", "a", "i", "c"):
                i += 1
                while i < n:
                    if script[i] == "\\" and i + 1 < n:
                        i += 2
                        continue
                    if script[i] == "\n":
                        i += 1
                        break
                    i += 1
                continue
            if cmd_ch in ("b", "t", "T", ":"):
                i += 1
                while i < n and script[i] not in ";}\r\n#":
                    i += 1
                continue
            i += 1
        if saw_standalone_e:
            for r_txt in s_repls:
                _emit_cmd_targets(r_txt)
        return has_write, targets

    @classmethod
    def _merge_win_and_raw_passes(
        cls, cmd: str, pass_fn: Callable[[str, bool], Tuple[bool, List[str]]]
    ) -> Tuple[bool, List[str]]:
        """Unions a write detector over Windows-normalized and raw POSIX tokens; adds `\\x00OPAQUE` when they disagree on a write."""
        norm_w, norm_t = pass_fn(cmd, True)
        if "\\" not in cmd or ":" not in cmd:
            return norm_w, norm_t
        raw_w, raw_t = pass_fn(cmd, False)
        targets = list(norm_t)
        for r_t in raw_t:
            if r_t not in targets:
                targets.append(r_t)
        norm_sig = [t.replace("\\", "").replace("/", "") for t in norm_t if t and t != "\x00OPAQUE"]
        raw_sig = [t.replace("\\", "").replace("/", "") for t in raw_t if t and t != "\x00OPAQUE"]
        raw_win_sigs: Dict[str, int] = {}
        for _sig_src in (cmd, re.sub(r"['\"]", "", cmd)):
            for _wtok in re.findall(r"[^\s;|&()<>'\"`]+", _sig_src):
                if "\\" in _wtok and ":" in _wtok:
                    for _mi in re.finditer(r"(?=[A-Za-z]:)", _wtok):
                        _suf = _wtok[_mi.start() :]
                        if "\\" in _suf:
                            _sig = _suf.replace("\\", "").replace("/", "").lower()
                            _seps = len(re.findall(r"[/\\]+", _suf))
                            if _seps > raw_win_sigs.get(_sig, 0):
                                raw_win_sigs[_sig] = _seps
        has_stripped_win = bool(
            (norm_w or raw_w)
            and raw_win_sigs
            and any(
                re.match(r"^[A-Za-z]:", t)
                and len(re.findall(r"[/\\]+", t)) < raw_win_sigs.get(t.replace("\\", "").replace("/", "").lower(), 0)
                for t in norm_t
            )
        )
        if (
            norm_w != raw_w
            or (norm_w and not norm_t)
            or (raw_w and not raw_t)
            or norm_sig != raw_sig
            or has_stripped_win
        ) and "\x00OPAQUE" not in targets:
            targets.append("\x00OPAQUE")
        return norm_w or raw_w, targets

    @classmethod
    def inspect_sed_write(cls, cmd: str) -> Tuple[bool, List[str]]:
        """Token-based sed write detector (`-i`/`-f`/`--in-place`/`--file`, `w`/`W`/`e`, `s///w`) running pre-unquote."""
        if not cmd or "sed" not in cmd.lower():
            return False, []
        return cls._merge_win_and_raw_passes(cmd, cls._inspect_sed_write_pass)

    @classmethod
    def _inspect_sed_write_pass(cls, cmd: str, normalize_win: bool) -> Tuple[bool, List[str]]:
        segs = cls._split_shlex_segments(cmd, normalize_win=normalize_win)
        if segs is None:
            return bool(re.search(r"\b(?:g?sed)(?:\.(?:exe|EXE))?\b", cmd, re.IGNORECASE)), []
        has_write = False
        targets: List[str] = []
        for seg_tokens in segs:
            verb, args = cls._strip_env_and_wrappers(seg_tokens)
            v_base = verb.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
            if v_base.endswith(".exe"):
                v_base = v_base[:-4]
            if v_base not in ("sed", "gsed"):
                continue
            scripts: List[str] = []
            pos_files: List[str] = []
            saw_e_or_f = False
            seg_has_if = False
            seg_has_opaque = False
            after_dd = False
            ai = 0
            while ai < len(args):
                tok = args[ai]
                if not after_dd and tok == "--":
                    after_dd = True
                    ai += 1
                    continue
                if not after_dd and tok.startswith("--"):
                    if tok in ("--in-place", "--file") or tok.startswith(("--in-place=", "--file=")):
                        seg_has_if = True
                        if tok == "--file":
                            saw_e_or_f = True
                            seg_has_opaque = True
                            if ai + 1 < len(args) and args[ai + 1] and args[ai + 1] not in targets:
                                targets.append(args[ai + 1])
                            ai += 2
                            continue
                        if tok.startswith("--file="):
                            saw_e_or_f = True
                            seg_has_opaque = True
                            f_val = tok.split("=", 1)[1].strip()
                            if f_val and f_val not in targets:
                                targets.append(f_val)
                    elif tok == "--expression":
                        saw_e_or_f = True
                        if ai + 1 < len(args):
                            scripts.append(args[ai + 1])
                            ai += 2
                            continue
                        seg_has_if = True
                        seg_has_opaque = True
                    elif tok.startswith("--expression="):
                        saw_e_or_f = True
                        scripts.append(tok.split("=", 1)[1])
                    elif tok == "--line-length":
                        ai += 2
                        continue
                    elif tok.startswith("--line-length=") or tok in cls._SAFE_SED_LONG_OPTS:
                        pass
                    else:
                        # Fail closed on GNU getopt long abbreviations (`--in*`, `--fi*`, `--exp*`) or unknown `--*`
                        seg_has_if = True
                        seg_has_opaque = True
                    ai += 1
                    continue
                if not after_dd and tok.startswith("-") and len(tok) > 1:
                    s_body = tok[1:]
                    j = 0
                    while j < len(s_body):
                        ch = s_body[j]
                        if ch == "i":
                            seg_has_if = True
                            break
                        if ch == "f":
                            seg_has_if = True
                            seg_has_opaque = True
                            saw_e_or_f = True
                            rem_f = s_body[j + 1 :]
                            if rem_f:
                                if rem_f not in targets:
                                    targets.append(rem_f)
                            elif ai + 1 < len(args):
                                ai += 1
                                if args[ai] and args[ai] not in targets:
                                    targets.append(args[ai])
                            break
                        if ch == "e":
                            saw_e_or_f = True
                            rem = s_body[j + 1 :]
                            if rem:
                                scripts.append(rem)
                            elif ai + 1 < len(args):
                                ai += 1
                                scripts.append(args[ai])
                            else:
                                seg_has_if = True
                                seg_has_opaque = True
                            break
                        if ch == "l":
                            if j + 1 >= len(s_body) and ai + 1 < len(args):
                                ai += 1
                            break
                        j += 1
                    ai += 1
                    continue
                if not saw_e_or_f and not scripts:
                    scripts.append(tok)
                else:
                    pos_files.append(tok)
                ai += 1
            if seg_has_if:
                has_write = True
                if seg_has_opaque and "\x00OPAQUE" not in targets:
                    targets.append("\x00OPAQUE")
                for pf in pos_files:
                    if pf and pf != "/dev/null" and pf not in targets:
                        targets.append(pf)
            for sc in scripts:
                sc_w, sc_tgts = cls._sed_script_write_targets(sc)
                if sc_w:
                    has_write = True
                    for st in sc_tgts:
                        if st and st not in targets:
                            targets.append(st)
            if len(scripts) > 1 and "\x00OPAQUE" in targets:
                comb_w, comb_tgts = cls._sed_script_write_targets("\n".join(scripts))
                if comb_w:
                    has_write = True
                    for st in comb_tgts:
                        if st and st not in targets:
                            targets.append(st)
        return has_write, targets

    @classmethod
    def _extract_py_tool_write_targets(cls, tool_name: str, tool_args: Sequence[str]) -> Tuple[bool, List[str]]:
        """Unified write/config/format flag detector for `pytest`, `ruff`, `mypy`, `flake8`, and `python -m <ro_mod>`."""
        has_write = False
        targets: List[str] = []

        def _add_val_targets(raw_v: str) -> None:
            v = raw_v.strip().strip("'\"")
            if not v:
                return
            if v not in targets:
                targets.append(v)
            if "=" in v:
                rhs = v.rsplit("=", 1)[1].strip().strip("'\"")
                if rhs and rhs not in targets:
                    targets.append(rhs)

        for idx, a in enumerate(tool_args):
            matched_flag = False
            attached_tail = ""
            if a in cls.RO_PY_MOD_FORBIDDEN_EXACT or a.startswith(cls.RO_PY_MOD_FORBIDDEN_PREFIXES):
                matched_flag = True
            elif a.startswith("-") and not a.startswith("--"):
                short_body = a[1:]
                for s_idx, s_ch in enumerate(short_body):
                    if s_ch == "o" or (tool_name != "unittest" and s_ch in ("c", "p")):
                        matched_flag = True
                        if s_idx + 1 < len(short_body):
                            attached_tail = short_body[s_idx + 1 :]
                        break
            if matched_flag:
                has_write = True
                if attached_tail:
                    _add_val_targets(attached_tail)
                elif "=" in a:
                    _add_val_targets(a.split("=", 1)[1])
                elif idx + 1 < len(tool_args) and not tool_args[idx + 1].startswith("-"):
                    _add_val_targets(tool_args[idx + 1])
        if has_write:
            for a in tool_args:
                if not a.startswith("-") and a not in ("check", "format"):
                    _add_val_targets(a)
        return has_write, targets

    @classmethod
    def inspect_py_tool_write(cls, cmd: str) -> Tuple[bool, List[str]]:
        """Token-based detector for mutating `python`/`py -m <mod>` and standalone `pytest`/`ruff`/`mypy`/`flake8`."""
        low = cmd.lower() if cmd else ""
        if not low or not any(k in low for k in ("python", "py", "pytest", "ruff", "mypy", "flake8")):
            return False, []
        return cls._merge_win_and_raw_passes(cmd, cls._inspect_py_tool_write_pass)

    @classmethod
    def _inspect_py_tool_write_pass(cls, cmd: str, normalize_win: bool) -> Tuple[bool, List[str]]:
        segs = cls._split_shlex_segments(cmd, normalize_win=normalize_win)
        if segs is None:
            return bool(re.search(r"\b(?:python3?(?:\.\d+)?|py|pytest|ruff|mypy|flake8)(?:\.(?:exe|EXE))?\b", cmd, re.IGNORECASE)), []
        has_write = False
        targets: List[str] = []
        for seg_tokens in segs:
            verb, args = cls._strip_env_and_wrappers(seg_tokens)
            v_base = verb.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
            if v_base.endswith(".exe"):
                v_base = v_base[:-4]
            if v_base in ("pytest", "ruff", "mypy", "flake8"):
                tw, tgts = cls._extract_py_tool_write_targets(v_base, args)
                if tw:
                    has_write = True
                    for t in tgts:
                        if t not in targets:
                            targets.append(t)
                continue
            if v_base == "py" or re.fullmatch(r"python3?(?:\.\d+)?", v_base):
                pi = 0
                mod_name = ""
                mod_args: List[str] = []
                while pi < len(args):
                    tok = args[pi]
                    if tok == "--" or not tok.startswith("-") or tok == "-":
                        break
                    if tok == "--check-hash-based-pycs":
                        pi += 2
                        continue
                    if tok.startswith("--"):
                        pi += 1
                        continue
                    sb = tok[1:]
                    j = 0
                    saw_stop = False
                    while j < len(sb):
                        ch = sb[j]
                        if ch in ("W", "X"):
                            val_wx = sb[j + 1 :]
                            if not val_wx and pi + 1 < len(args):
                                pi += 1
                                val_wx = args[pi]
                            if ch == "X" and "pycache_prefix" in val_wx.lower():
                                has_write = True
                                rhs_x = val_wx.split("=", 1)[-1].strip()
                                if rhs_x and rhs_x not in targets:
                                    targets.append(rhs_x)
                            break
                        if ch == "c":
                            saw_stop = True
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
                                has_write = True
                            saw_stop = True
                            break
                        j += 1
                    if saw_stop:
                        break
                    pi += 1
                if mod_name:
                    if mod_name not in _READONLY_PY_M_MODULES:
                        has_write = True
                        for ma in mod_args:
                            if "=" in ma:
                                rhs = ma.split("=", 1)[1].strip().strip("'\"")
                                if rhs and rhs not in targets:
                                    targets.append(rhs)
                            elif not ma.startswith("-") and ma not in targets:
                                targets.append(ma)
                            elif (
                                ma.startswith("-")
                                and not ma.startswith("--")
                                and len(ma) > 2
                                and ma[1] in ("o", "O", "f")
                            ):
                                tail_ma = ma[2:].strip().strip("'\"")
                                if tail_ma and tail_ma not in targets:
                                    targets.append(tail_ma)
                    else:
                        tw, tgts = cls._extract_py_tool_write_targets(mod_name, mod_args)
                        if tw:
                            has_write = True
                            for t in tgts:
                                if t not in targets:
                                    targets.append(t)
        return has_write, targets

    @classmethod
    def inspect_code_map_write(cls, cmd: str) -> Tuple[bool, List[str]]:
        """Token-based detector for file-mutating `plumb-guard code-map` / `code_map.py` `--out` invocations."""
        low = cmd.lower() if cmd else ""
        if not low or not any(k in low for k in ("code-map", "code_map", "audit-bundle", "plumb-guard", "guard.py")):
            return False, []
        return cls._merge_win_and_raw_passes(cmd, cls._inspect_code_map_write_pass)

    @classmethod
    def _inspect_code_map_write_pass(cls, cmd: str, normalize_win: bool) -> Tuple[bool, List[str]]:
        segs = cls._split_shlex_segments(cmd, normalize_win=normalize_win)
        if segs is None:
            if re.search(r"--out\b", cmd, re.IGNORECASE):
                return True, ["\x00OPAQUE"]
            return False, []
        has_write = False
        targets: List[str] = []

        def _add_tgt(val: str) -> None:
            if not val or any(ch in val for ch in ("$", "`")):
                if "\x00OPAQUE" not in targets:
                    targets.append("\x00OPAQUE")
            if val and val not in targets:
                targets.append(val)

        def _slice_after_guard(rem: Sequence[str]) -> Optional[List[str]]:
            for idx, tk in enumerate(rem):
                low_tk = tk.lower()
                if low_tk == "code-map":
                    return list(rem[idx + 1 :])
                if low_tk == "audit-bundle":
                    return list(rem[idx:])
            return None

        for seg_tokens in segs:
            verb, args = cls._strip_env_and_wrappers(seg_tokens)
            v_base = verb.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
            for ext in (".exe", ".cmd", ".bat", ".ps1"):
                if v_base.endswith(ext):
                    v_base = v_base[: -len(ext)]
                    break
            cm_args: Optional[List[str]] = None
            if v_base in ("plumb-guard", "guard.py", "cli.py"):
                cm_args = _slice_after_guard(args)
            elif v_base == "code_map.py":
                cm_args = list(args)
            elif v_base == "py" or re.fullmatch(r"python3?(?:\.\d+)?", v_base):
                pi = 0
                mod_name = ""
                mod_args: List[str] = []
                while pi < len(args):
                    tok = args[pi]
                    if tok == "--" or not tok.startswith("-") or tok == "-":
                        break
                    if tok == "--check-hash-based-pycs":
                        pi += 2
                        continue
                    if tok.startswith("--"):
                        pi += 1
                        continue
                    sb = tok[1:]
                    j = 0
                    saw_stop = False
                    while j < len(sb):
                        ch = sb[j]
                        if ch in ("W", "X"):
                            if not sb[j + 1 :] and pi + 1 < len(args):
                                pi += 1
                            break
                        if ch == "c":
                            saw_stop = True
                            break
                        if ch == "m":
                            rem = sb[j + 1 :]
                            if rem:
                                mod_name = rem.lower()
                                mod_args = args[pi + 1 :]
                            elif pi + 1 < len(args):
                                mod_name = args[pi + 1].lower()
                                mod_args = args[pi + 2 :]
                            saw_stop = True
                            break
                        j += 1
                    if saw_stop:
                        break
                    pi += 1
                if mod_name in ("scripts.code_map", "code_map"):
                    cm_args = list(mod_args)
                elif mod_name in ("guard", "guard.cli"):
                    cm_args = _slice_after_guard(mod_args)
                elif not mod_name and pi < len(args):
                    script_tok = args[pi]
                    if script_tok == "--" and pi + 1 < len(args):
                        pi += 1
                        script_tok = args[pi]
                    s_base = script_tok.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
                    if s_base == "code_map.py":
                        cm_args = list(args[pi + 1 :])
                    elif s_base in ("guard.py", "cli.py"):
                        cm_args = _slice_after_guard(args[pi + 1 :])
            if cm_args is None:
                continue
            j = 0
            while j < len(cm_args):
                tk = cm_args[j]
                if tk == "--":
                    break
                if tk.lower() == "trace":
                    has_write = True
                    _add_tgt("\x00OPAQUE")
                elif tk == "--out":
                    has_write = True
                    if j + 1 < len(cm_args):
                        _add_tgt(cm_args[j + 1])
                        j += 2
                        continue
                    _add_tgt("")
                elif tk.startswith("--out="):
                    has_write = True
                    _add_tgt(tk.split("=", 1)[1])
                j += 1
        return has_write, targets

    @classmethod
    def _is_safe_ro_py_mod_args(cls, mod_name: str, mod_args: Sequence[str]) -> bool:
        """Validates that arguments to `pytest` or `python3 -m <ro_mod>` contain zero write/config/plugin/external-path flags."""
        for a in mod_args:
            if a in cls.RO_PY_MOD_FORBIDDEN_EXACT or a.startswith(cls.RO_PY_MOD_FORBIDDEN_PREFIXES):
                return False
            if a.startswith("-") and not a.startswith("--"):
                short_body = a[1:]
                if "o" in short_body:
                    return False
                if mod_name != "unittest" and ("c" in short_body or "p" in short_body):
                    return False
            val_part = a.split("=", 1)[1] if a.startswith("--") and "=" in a else ("" if a.startswith("-") else a)
            if val_part and (
                val_part.startswith(("/", "~"))
                or ".." in val_part
                or "\\" in val_part
                or (len(val_part) >= 2 and val_part[1] == ":" and val_part[0].isalpha())
            ):
                return False
        return True

    @classmethod
    def _has_plumbwork_write_flag(cls, args: Sequence[str]) -> bool:
        for raw_a in args:
            low_a = raw_a.lower()
            if low_a in cls.RO_PLUMBWORK_FORBIDDEN_EXACT or low_a.startswith(cls.RO_PLUMBWORK_FORBIDDEN_PREFIXES):
                return True
            if raw_a.startswith("-") and not raw_a.startswith("--") and "o" in raw_a[1:]:
                return True
        return False

    @classmethod
    def _is_readonly_plumbwork_subcmd(cls, args: Sequence[str]) -> bool:
        """True strictly for proven read-only `plumb-guard` subcommands with zero write/auth/trace flags (ADR-0029 F-07)."""
        if not args or cls._has_plumbwork_write_flag(args):
            return False
        if args[0].startswith("-"):
            return args[0] in ("-h", "--help", "-V", "--version")
        sub = args[0].lower()
        tail = args[1:]
        if sub in cls.RO_PLUMBWORK_SUBCMDS:
            return True
        if sub == "code-map":
            return bool(tail) and tail[0].lower() in cls.RO_PLUMBWORK_CODE_MAP_SUBCMDS
        if sub == "test-boundary":
            return bool(tail) and tail[0].lower() in cls.RO_PLUMBWORK_TEST_BOUNDARY_SUBCMDS
        if sub == "env":
            return bool(tail) and tail[0].lower() in ("list", "status")
        if sub == "snapshot":
            return bool(tail) and tail[0].lower() == "list"
        return False

    @classmethod
    def _is_readonly_plumbwork_script(
        cls,
        target: str,
        script_args: Sequence[str],
        *,
        is_module: bool = False,
        workspace: Optional[Path] = None,
    ) -> bool:
        """
        True strictly for Plumbwork's read-only audit/invariant/code-map scripts (`meta_audit.py`,
        `verify_invariants.py`, `code_map.py` excluding `trace`/`--out`) with zero write/auth flags.
        Fails closed unless `workspace` is supplied and verified as a genuine Plumbwork checkout
        (`_is_harness_repo_root`) with non-symlink script containment inside `workspace` (ADR-0029 F-07).
        """
        if workspace is None:
            return False
        from .common import _is_harness_repo_root

        if not _is_harness_repo_root(workspace):
            return False
        if cls._has_plumbwork_write_flag(script_args):
            return False
        if is_module:
            norm = target.lower()
            if norm not in cls.RO_PLUMBWORK_PY_MODULES:
                return False
            if norm == "scripts.code_map":
                return bool(script_args) and script_args[0].lower() in cls.RO_PLUMBWORK_CODE_MAP_SUBCMDS
            return True
        norm = target.replace("\\", "/")
        if norm.startswith("./"):
            norm = norm[2:]
        if ".." in norm.split("/") or norm.startswith(("/", "~")) or (len(norm) >= 2 and norm[1] == ":"):
            return False
        norm_low = norm.lower()
        if norm_low not in cls.RO_PLUMBWORK_SCRIPTS:
            return False
        try:
            ws_res = workspace.resolve()
            cand_script = workspace / norm
            if os.path.islink(cand_script) or not is_within(cand_script.resolve(), ws_res):
                return False
        except (OSError, RuntimeError, ValueError):
            return False
        if norm_low == "scripts/code_map.py":
            return bool(script_args) and script_args[0].lower() in cls.RO_PLUMBWORK_CODE_MAP_SUBCMDS
        return True

    @classmethod
    def is_strictly_readonly(
        cls,
        cmd: str,
        *,
        allow_python_exec: bool = True,
        workspace: Optional[Path] = None,
    ) -> bool:
        """
        Returns True ONLY when every shell segment uses a proven read-only utility/subcommand with
        zero redirections, command/var expansions, subshells, unsafe env overrides, or file-writing
        flags (`git --output`, `git grep -O`, `file -C`, `rg --pre`, `find -delete/-exec/-fprint`,
        `sort -o/--compress-program`, `pytest`/`python -m` write flags).
        """
        if not cmd or not cmd.strip() or "\x00" in cmd:
            return False
        raw_had_sentinel = "__RO_PY__" in cmd
        work_cmd = (
            _scrub_verified_readonly_python_invocations(cmd)[0]
            if (allow_python_exec and "python" in cmd.lower())
            else cmd
        )
        ro_scrubbed_applied = (work_cmd != cmd) and not raw_had_sentinel
        cleaned = _strip_benign_fd_null_redirections(_strip_unquoted_shell_comments(work_cmd))
        segments: List[str] = []
        cur: List[str] = []
        qmode = ""
        i = 0
        n = len(cleaned)
        while i < n:
            ch = cleaned[i]
            if not qmode:
                if ch == "\\" and i + 1 < n:
                    if cleaned[i + 1] in ("\n", "\r"):
                        return False
                    cur.append(cleaned[i : i + 2])
                    i += 2
                    continue
                if ch in ("'", '"'):
                    qmode = ch
                    cur.append(ch)
                    i += 1
                    continue
                if ch in ("$", "`", ">", "<", "(", ")", "{", "}", "!", "\r", "\v", "\f"):
                    return False
                if cleaned[i : i + 2] in ("&&", "||"):
                    segments.append("".join(cur))
                    cur = []
                    i += 2
                    continue
                if ch in (";", "|", "\n"):
                    segments.append("".join(cur))
                    cur = []
                    i += 1
                    continue
                if ch == "&":
                    return False
                cur.append(ch)
                i += 1
            elif qmode == "'":
                if ch == "'":
                    qmode = ""
                cur.append(ch)
                i += 1
            else:
                if ch == "\\" and i + 1 < n:
                    cur.append(cleaned[i : i + 2])
                    i += 2
                    continue
                if ch in ("$", "`"):
                    return False
                if ch == '"':
                    qmode = ""
                cur.append(ch)
                i += 1
        if qmode:
            return False
        segments.append("".join(cur))

        import shlex

        saw_segment = False
        saw_chdir = False
        _home_guard_bins: Optional[set[str]] = None
        for seg in segments:
            if not seg.strip():
                continue
            saw_segment = True
            try:
                tokens = shlex.split(seg, posix=True)
            except ValueError:
                return False
            if not tokens:
                return False
            idx = 0
            while idx < len(tokens) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[idx]):
                env_key = tokens[idx].split("=", 1)[0]
                if env_key not in cls.SAFE_READONLY_ENV_KEYS:
                    return False
                idx += 1
            if idx >= len(tokens):
                return False
            verb = tokens[idx]
            rest = tokens[idx + 1 :]
            if verb == "__RO_PY__":
                if not ro_scrubbed_applied or rest:
                    return False
                continue
            if "/" in verb or "\\" in verb:
                norm_v = verb.replace("\\", "/")
                if ".." in norm_v.split("/"):
                    return False
                base_v = norm_v.rsplit("/", 1)[-1].lower()
                is_std_bin = norm_v.startswith(("/usr/bin/", "/bin/", "/usr/local/bin/", "/opt/homebrew/bin/"))
                is_local_guard = False
                if base_v in ("plumb-guard", "plumb-guard.exe"):
                    if norm_v.startswith(("~/.local/bin/", "/usr/local/bin/", "/usr/bin/", "/opt/homebrew/bin/")):
                        is_local_guard = True
                    elif norm_v.startswith("/") or (len(norm_v) >= 3 and norm_v[1] == ":" and norm_v[2] == "/"):
                        if _home_guard_bins is None:
                            try:
                                _hbin = (Path.home() / ".local" / "bin").resolve()
                                _home_guard_bins = {
                                    str(_hbin / nm).replace("\\", "/").lower()
                                    for nm in ("plumb-guard", "plumb-guard.exe")
                                }
                            except (OSError, RuntimeError):
                                _home_guard_bins = set()
                        try:
                            vp = Path(verb)
                            if not os.path.islink(vp):
                                is_local_guard = str(vp.resolve()).replace("\\", "/").lower() in _home_guard_bins
                        except (OSError, RuntimeError, ValueError):
                            is_local_guard = False
                if not is_std_bin and not is_local_guard:
                    return False
                verb = base_v if is_local_guard else norm_v.rsplit("/", 1)[-1]
            if verb in ("plumb-guard", "plumb-guard.exe"):
                if not cls._is_readonly_plumbwork_subcmd(rest):
                    return False
                continue
            if verb in ("cd", "pushd", "popd"):
                saw_chdir = True
                continue
            if verb in cls.STRICT_READONLY_VERBS:
                continue
            if verb == "find":
                fi = 0
                while fi < len(rest):
                    fa = rest[fi]
                    if not fa.startswith("-") or fa == "-":
                        fi += 1
                        continue
                    if fa in cls.SAFE_FIND_BOOL_FLAGS:
                        fi += 1
                        continue
                    if fa in cls.SAFE_FIND_VAL_FLAGS:
                        if fi + 1 >= len(rest):
                            return False
                        fi += 2
                        continue
                    return False
                continue
            if verb == "sort":
                si = 0
                after_dd = False
                while si < len(rest):
                    sa = rest[si]
                    if not after_dd and sa == "--":
                        after_dd = True
                        si += 1
                        continue
                    if after_dd or not sa.startswith("-") or sa == "-":
                        if not after_dd and os.name == "nt" and sa.startswith("/"):
                            return False
                        si += 1
                        continue
                    if sa in cls.SAFE_SORT_BOOL_FLAGS:
                        si += 1
                        continue
                    if sa.startswith("-") and not sa.startswith("--") and len(sa) > 2 and set(sa[1:]) <= cls.SAFE_SORT_SHORT_CHARS:
                        si += 1
                        continue
                    base_sa = sa.split("=", 1)[0]
                    if base_sa in cls.SAFE_SORT_VAL_FLAGS:
                        if "=" in sa:
                            si += 1
                            continue
                        if si + 1 < len(rest):
                            si += 2
                            continue
                        return False
                    return False
                continue
            if verb == "pytest":
                if not allow_python_exec or not cls._is_safe_ro_py_mod_args("pytest", rest):
                    return False
                continue
            if re.fullmatch(r"python3?(?:\.\d+)?", verb):
                pi = 0
                while pi < len(rest) and rest[pi] in cls.RO_PY_INTERP_FLAGS:
                    pi += 1
                if pi >= len(rest):
                    return False
                m_tok = rest[pi]
                if m_tok == "-m":
                    if pi + 1 >= len(rest):
                        return False
                    mod_name = rest[pi + 1].lower()
                    mod_args = rest[pi + 2 :]
                elif m_tok.startswith("-m") and len(m_tok) > 2:
                    mod_name = m_tok[2:].lower()
                    mod_args = rest[pi + 1 :]
                elif not m_tok.startswith("-"):
                    if saw_chdir or not cls._is_readonly_plumbwork_script(
                        m_tok, rest[pi + 1 :], is_module=False, workspace=workspace
                    ):
                        return False
                    continue
                else:
                    return False
                if mod_name in cls.RO_PLUMBWORK_PY_MODULES:
                    if saw_chdir or not cls._is_readonly_plumbwork_script(
                        mod_name, mod_args, is_module=True, workspace=workspace
                    ):
                        return False
                    continue
                if not allow_python_exec or mod_name not in cls.RO_PY_MODULES or not cls._is_safe_ro_py_mod_args(mod_name, mod_args):
                    return False
                continue
            if verb == "file":
                if any(
                    a == "--compile"
                    or (a.startswith("--co") and "--compile".startswith(a.split("=", 1)[0]))
                    or (a.startswith("-") and not a.startswith("--") and "C" in a[1:])
                    for a in rest
                ):
                    return False
                continue
            if verb == "rg":
                if any(a in ("--pre", "--pre-glob") or a.startswith(("--pre=", "--pre-glob=")) for a in rest):
                    return False
                continue
            if verb == "git":
                gi = 0
                while gi < len(rest) and rest[gi].startswith("-"):
                    opt = rest[gi]
                    if opt in ("--no-pager", "--literal-pathspecs", "--no-optional-locks"):
                        gi += 1
                    elif opt in ("-C", "--git-dir", "--work-tree"):
                        if gi + 1 >= len(rest):
                            return False
                        gi += 2
                    elif opt.startswith(("--git-dir=", "--work-tree=")):
                        gi += 1
                    else:
                        return False
                if gi >= len(rest) or rest[gi] not in cls.STRICT_READONLY_GIT_SUBCMDS:
                    return False
                subcmd = rest[gi]
                sub_args = rest[gi + 1 :]
                if any(
                    a in ("--output", "--ext-diff", "--textconv", "-o", "-O", "--open-files-in-pager")
                    or a.startswith(("--out", "--ext-d", "--textc", "--open"))
                    or (subcmd == "cat-file" and a.startswith("--filt"))
                    or (a.startswith("-") and not a.startswith("--") and "O" in a[1:])
                    or (subcmd != "ls-files" and a.startswith("-") and not a.startswith("--") and "o" in a[1:])
                    for a in sub_args
                ):
                    return False
                continue
            if verb == "gh":
                if (
                    len(rest) < 2
                    or rest[0] not in ("run", "pr", "issue", "release")
                    or rest[1] not in ("list", "view", "status")
                ):
                    return False
                if any(
                    a in ("-o", "--output", "-D", "--dir", "--clobber", "-w", "--web")
                    or a.startswith(("--output=", "--dir="))
                    for a in rest[2:]
                ):
                    return False
                continue
            return False
        return saw_segment

    @classmethod
    def should_record_flight_write(cls, cmd: str, *, workspace: Optional[Path] = None) -> bool:
        """Fail-closed: every non-empty shell command records a flight write unless proven strictly read-only."""
        if not cmd or not cmd.strip():
            return False
        return not cls.is_strictly_readonly(cmd, workspace=workspace)

    @classmethod
    def resolve_target_workspaces(
        cls,
        cmd: str,
        workspaces: Sequence[Path],
        workspace: Optional[Path],
        effective_cwd: Optional[Path],
    ) -> List[Path]:
        """
        Resolves which active workspace(s) a mutating shell command can affect, avoiding spurious
        flight records for strictly out-of-workspace temp dirs while failing closed on globs,
        braces, NULs, bare `cd`, variables, command substitutions, interpreters, multi-root
        sibling targets, or workspace-targeting tokens.
        """
        if not workspaces:
            fb = effective_cwd if effective_cwd is not None else workspace
            return [fb] if fb is not None else []
        if effective_cwd is None:
            fb = workspace if workspace is not None else workspaces[0]
            return [fb]

        ws_pairs: List[Tuple[Path, Path]] = []
        for ws in workspaces:
            try:
                ws_pairs.append((ws, _ptu.resolve_path_following_symlinks(ws)))
            except (OSError, RuntimeError, ValueError):
                ws_pairs.append((ws, ws))

        try:
            eff_res = _ptu.resolve_path_following_symlinks(effective_cwd)
        except (OSError, RuntimeError, ValueError):
            eff_res = effective_cwd

        matched: List[Path] = []
        seen_keys: set[str] = set()

        def _add_ws(ws_obj: Path, ws_res_obj: Path) -> None:
            k = str(ws_res_obj)
            if k not in seen_keys:
                seen_keys.add(k)
                matched.append(ws_obj)

        in_ws: List[Tuple[int, Path, Path]] = []
        for ws, ws_res in ws_pairs:
            if is_within(effective_cwd, ws) or is_within(eff_res, ws_res):
                in_ws.append((len(str(ws_res)), ws, ws_res))
        if in_ws:
            in_ws.sort(key=lambda item: item[0], reverse=True)
            _add_ws(in_ws[0][1], in_ws[0][2])
            if len(ws_pairs) == 1:
                return matched

        joined_unq = _unquote_single_tokens(_join_shell_line_continuations(cmd))
        if (
            "\x00" in cmd
            or any(ch in cmd for ch in ("$", "`", "*", "?", "[", "{", "}"))
            or cls.OUT_WS_OPAQUE_INTERP_RE.search(cmd)
            or cls.OUT_WS_OPAQUE_INTERP_RE.search(joined_unq)
            or cls.OUT_WS_BARE_CD_RE.search(cmd)
            or cls.OUT_WS_BARE_CD_RE.search(joined_unq)
        ):
            return [ws for ws, _ in ws_pairs]

        cmd_cmp = cmd.replace("\\", "/").lower() if os.name == "nt" else cmd
        for ws, ws_res in ws_pairs:
            ws_s = str(ws).replace("\\", "/").lower() if os.name == "nt" else str(ws)
            ws_res_s = str(ws_res).replace("\\", "/").lower() if os.name == "nt" else str(ws_res)
            if is_within(ws_res, eff_res) or ws_s in cmd_cmp or ws_res_s in cmd_cmp:
                _add_ws(ws, ws_res)

        if len(matched) == len(ws_pairs):
            return matched

        import shlex

        cands = list(_extract_shell_path_tokens(cmd))
        try:
            lexer_ws = shlex.shlex(cmd, posix=(os.name != "nt"), punctuation_chars="();<>|&\n")
            lexer_ws.whitespace = " \t\r"
            lexer_ws.whitespace_split = True
            lexer_ws.commenters = ""
            for s_tok in lexer_ws:
                s_base = s_tok.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
                if s_tok in ("cd", "pushd", "popd") or cls.OUT_WS_OPAQUE_INTERP_RE.fullmatch(s_base):
                    return [ws for ws, _ in ws_pairs]
                if s_tok and s_tok not in cands:
                    cands.append(s_tok)
        except ValueError:
            return [ws for ws, _ in ws_pairs]
        for raw_tok in re.split(r"[\s;|&()<>]+", joined_unq):
            tok = raw_tok.strip().strip("'\"")
            tok_base = tok.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
            if tok in ("cd", "pushd", "popd") or cls.OUT_WS_OPAQUE_INTERP_RE.fullmatch(tok_base):
                return [ws for ws, _ in ws_pairs]
            if tok and tok not in cands:
                cands.append(tok)

        expanded_cands: List[str] = []
        for cand in cands:
            if not cand:
                continue
            if "\x00" in cand:
                return [ws for ws, _ in ws_pairs]
            if cand.startswith("-"):
                if "=" in cand:
                    rhs = cand.split("=", 1)[1].strip().strip("'\"")
                    if rhs:
                        expanded_cands.append(rhs)
                elif "/" in cand or "\\" in cand or ".." in cand:
                    return [ws for ws, _ in ws_pairs]
                continue
            expanded_cands.append(cand)

        for cand in expanded_cands:
            try:
                exp = Path(os.path.expanduser(cand))
                probe = exp if exp.is_absolute() else (eff_res / exp)
                probe_res = _ptu.resolve_path_following_symlinks(probe)
            except (OSError, RuntimeError, ValueError):
                return [ws for ws, _ in ws_pairs]
            for ws, ws_res in ws_pairs:
                if is_within(probe_res, ws_res) or is_within(ws_res, probe_res):
                    _add_ws(ws, ws_res)

        return matched

_CD_SEG_RE = _LazyRegex(
    r"^\s*\(*\s*(?:builtin\s+|command\s+)?(?P<verb>cd|pushd|popd)(?:\s+(?P<rest>.*))?$",
    any_tokens=("cd", "pushd", "popd"),
)

_INLINE_DIR_FLAG_RE = _LazyRegex(
    r"(?:^|\s)(?:-C\s+(?P<c_arg>'[^']*'|\"(?:\\.|[^\"\\])*\"|\S+)|--(?:directory|chdir)(?:=(?P<eq_arg>'[^']*'|\"(?:\\.|[^\"\\])*\"|\S+)|\s+(?P<sp_arg>'[^']*'|\"(?:\\.|[^\"\\])*\"|\S+)))",
    any_tokens=("-C", "--directory", "--chdir"),
)

def _resolve_shell_dir_token(raw_tok: str, cur_cwd: Optional[Path]) -> Optional[Path]:
    unq = raw_tok.strip().strip("'\"")
    if not unq or unq == "-":
        return cur_cwd
    home_str = str(Path.home())
    unq = unq.replace("${HOME}", home_str)
    unq = re.sub(r"\$HOME(?![A-Za-z0-9_])", lambda _m: home_str, unq)
    exp = Path(os.path.expanduser(unq))
    if exp.is_absolute():
        return Path(os.path.abspath(exp))
    if cur_cwd is not None:
        return Path(os.path.abspath(cur_cwd / exp))
    return None

def _iter_shell_segments_with_cwd(
    sub_cmd: str, initial_cwd: Optional[Path]
) -> List[Tuple[str, Optional[Path]]]:
    cleaned = _strip_unquoted_shell_comments(_join_shell_line_continuations(_expand_simple_shell_vars(sub_cmd)))
    segments: List[str] = []
    pending_hd: List[Tuple[bool, str]] = []
    seg_start = 0
    idx_s = 0
    n_c = len(cleaned)
    arith_depth = 0
    while idx_s < n_c:
        ch = cleaned[idx_s]
        if ch == "\\" and idx_s + 1 < n_c:
            idx_s += 2
            continue
        if cleaned[idx_s : idx_s + 3] == "$((" or (ch == "(" and idx_s + 1 < n_c and cleaned[idx_s + 1] == "("):
            arith_depth += 1
            idx_s += 3 if cleaned[idx_s : idx_s + 3] == "$((" else 2
            continue
        if arith_depth > 0 and ch == ")" and idx_s + 1 < n_c and cleaned[idx_s + 1] == ")":
            arith_depth -= 1
            idx_s += 2
            continue
        if arith_depth == 0 and ch == "<" and idx_s + 1 < n_c and cleaned[idx_s + 1] == "<" and not (idx_s + 2 < n_c and cleaned[idx_s + 2] == "<"):
            parsed_hd = _ShellLex.parse_heredoc_header(cleaned, idx_s)
            if parsed_hd is not None:
                hd_end, strip_t, delim_val = parsed_hd
                pending_hd.append((strip_t, delim_val))
                idx_s = hd_end
                continue
        if ch in ("'", '"') or (ch == "$" and idx_s + 1 < n_c and cleaned[idx_s + 1] == "'"):
            qres = _ShellLex.find_closed_quote_end(cleaned, idx_s)
            if qres is not None:
                idx_s = qres[1] + 1
                continue
            idx_s += 2 if ch == "$" else 1
            continue
        if ch == "\n":
            if pending_hd:
                cur_pending = pending_hd
                pending_hd = []
                scan_pos = idx_s + 1
                all_closed = True
                for strip_t, delim in cur_pending:
                    end_pos = _ShellLex.find_heredoc_body_end(cleaned, scan_pos, strip_t, delim)
                    if end_pos is None:
                        all_closed = False
                        break
                    scan_pos = end_pos
                if all_closed:
                    segments.append(cleaned[seg_start:scan_pos])
                    idx_s = scan_pos
                    seg_start = idx_s
                    continue
            segments.append(cleaned[seg_start:idx_s])
            idx_s += 1
            seg_start = idx_s
            continue
        if ch == ";":
            segments.append(cleaned[seg_start:idx_s])
            idx_s += 1
            seg_start = idx_s
            continue
        if ch == "|" and idx_s + 1 < n_c and cleaned[idx_s + 1] == "|":
            segments.append(cleaned[seg_start:idx_s])
            idx_s += 2
            seg_start = idx_s
            continue
        if ch == "&":
            if idx_s + 1 < n_c and cleaned[idx_s + 1] == "&":
                segments.append(cleaned[seg_start:idx_s])
                idx_s += 2
                seg_start = idx_s
                continue
            prev_ch = cleaned[idx_s - 1] if idx_s > 0 else ""
            next_ch = cleaned[idx_s + 1] if idx_s + 1 < n_c else ""
            if prev_ch not in (">", "&") and next_ch != ">":
                segments.append(cleaned[seg_start:idx_s])
                idx_s += 1
                seg_start = idx_s
                continue
        idx_s += 1
    segments.append(cleaned[seg_start:])
    cur_cwd: Optional[Path] = initial_cwd
    dir_stack: List[Optional[Path]] = []
    out: List[Tuple[str, Optional[Path]]] = []
    for seg in segments:
        if not seg.strip():
            continue
        m_cd = _CD_SEG_RE.match(seg)
        if m_cd:
            verb = m_cd.group("verb")
            rest = m_cd.group("rest") or ""
            if verb == "popd":
                if dir_stack:
                    cur_cwd = dir_stack.pop()
                out.append((seg, cur_cwd))
                continue
            toks = re.findall(r"'[^']*'|\"(?:\\.|[^\"\\])*\"|\S+", rest)
            cd_target: Optional[str] = None
            idx = 0
            while idx < len(toks):
                t = toks[idx]
                if t in (">", ">>", "<", "2>", "2>&1", "&>"):
                    idx += 2
                    continue
                if t.startswith((">", "<", "2>")):
                    idx += 1
                    continue
                if t == "--":
                    if idx + 1 < len(toks):
                        cd_target = toks[idx + 1]
                    break
                if (t.startswith("-") and t != "-") or (verb == "cd" and t in ("/d", "/D")):
                    idx += 1
                    continue
                cd_target = t
                break
            new_cwd = Path.home() if cd_target is None else _resolve_shell_dir_token(cd_target, cur_cwd)
            if verb == "pushd":
                dir_stack.append(cur_cwd)
            cur_cwd = new_cwd
            out.append((seg, cur_cwd))
            continue

        out.append((seg, cur_cwd))
        for m_flag in _INLINE_DIR_FLAG_RE.finditer(seg):
            raw_dir = m_flag.group("c_arg") or m_flag.group("eq_arg") or m_flag.group("sp_arg") or ""
            flag_cwd = _resolve_shell_dir_token(raw_dir, cur_cwd)
            if flag_cwd is not None and flag_cwd != cur_cwd:
                out.append((seg, flag_cwd))
    return out

def _command_mutates_governance_in_cwd(sub_cmd: str, effective_cwd: Optional[Path]) -> bool:
    # `py_compile` writes `__pycache__/*.pyc` beside each source; other read-only Python tools write caches in cwd.
    # Tokenize command position via `_FlightShellClassifier` so quotes/backslashes/`{`/`!` cannot evade and args (`grep ruff`) do not false-deny.
    exp_sub = _expand_simple_shell_vars(sub_cmd)
    low_unq = re.sub(r"[\\'\"]", "", exp_sub).lower()
    if any(k in low_unq for k in ("py", "ruff", "mypy", "flake8", "unittest", "doctest", "compile")):
        cache_py_mods = frozenset({"py_compile", "pytest", "unittest", "mypy", "ruff", "flake8", "doctest"})
        cache_bins = frozenset({"pytest", "mypy", "ruff", "flake8"})
        for pc_seg, pc_cwd in _iter_shell_segments_with_cwd(exp_sub, effective_cwd):
            pc_segs = _FlightShellClassifier._split_shlex_segments(pc_seg)
            if pc_segs is None:
                unq_pc = re.sub(r"[\\'\"]", "", pc_seg)
                is_pc_fb = bool(re.search(r"-[A-Za-z]*m\s*\$?py_compile\b", unq_pc))
                if pc_cwd is not None and _ptu._targets_governance_dir(str(pc_cwd)):
                    if is_pc_fb or any(k in unq_pc.lower() for k in cache_py_mods):
                        return True
                if is_pc_fb and any(_ptu._targets_governance_dir(t, base_dir=pc_cwd) for t in _extract_shell_path_tokens(pc_seg)):
                    return True
                continue
            for seg_toks in pc_segs:
                verb, args = _FlightShellClassifier._strip_env_and_wrappers(seg_toks)
                if not verb:
                    continue
                vbase = verb.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
                if vbase.endswith(".exe"):
                    vbase = vbase[:-4]
                is_pc = False
                is_cache = vbase in cache_bins
                if not is_cache and (vbase == "py" or re.fullmatch(r"python3?(?:\.\d+)?", vbase)):
                    pi = 0
                    while pi < len(args):
                        a = args[pi]
                        if a in ("--", "-") or not a.startswith("-"):
                            break
                        if a.startswith("--"):
                            if a == "--check-hash-based-pycs":
                                pi += 2
                                continue
                            pi += 1
                            continue
                        sb = a[1:]
                        j = 0
                        saw_stop = False
                        while j < len(sb):
                            ch = sb[j]
                            if ch in ("W", "X"):
                                if not sb[j + 1 :] and pi + 1 < len(args):
                                    pi += 1
                                break
                            if ch == "c":
                                saw_stop = True
                                break
                            if ch == "m":
                                mod = sb[j + 1 :] or (args[pi + 1] if pi + 1 < len(args) else "")
                                mod_l = mod.lower()
                                if mod_l == "py_compile":
                                    is_pc = True
                                elif mod_l in cache_py_mods:
                                    is_cache = True
                                saw_stop = True
                                break
                            j += 1
                        if saw_stop:
                            break
                        pi += 1
                if not is_pc and not is_cache:
                    continue
                if pc_cwd is not None and _ptu._targets_governance_dir(str(pc_cwd)):
                    return True
                if is_pc and any(_ptu._targets_governance_dir(t, base_dir=pc_cwd) for t in _extract_shell_path_tokens(pc_seg)):
                    return True
    if "python" in sub_cmd.lower() or _NON_PYTHON_INTERP_RE.search(sub_cmd):
        ro_scrubbed, _saw_unv, mut_srcs = _scrub_verified_readonly_python_invocations(
            sub_cmd, allow_trusted_skill_heredoc=True
        )
    else:
        ro_scrubbed, mut_srcs = sub_cmd, []
    seen_cwds: List[Optional[Path]] = [effective_cwd]
    for seg, seg_cwd in _iter_shell_segments_with_cwd(ro_scrubbed, effective_cwd):
        if seg_cwd not in seen_cwds:
            seen_cwds.append(seg_cwd)
        if "__TRUSTED_SKILL_PY__" in seg and seg_cwd is not None and _ptu._targets_governance_dir(str(seg_cwd)):
            return True
        if not _shell_has_unquoted_mutation(seg):
            continue
        tokens = _extract_shell_path_tokens(seg)
        for tok in tokens:
            if _ptu._targets_governance_dir(tok, base_dir=seg_cwd):
                return True
        if seg_cwd is not None and _ptu._targets_governance_dir(str(seg_cwd)):
            if re.search(r"\b(?:g?sed|wget|curl|pytest|ruff|mypy|flake8|py|python3?(?:\.\d+)?)(?:\.(?:exe|EXE))?\b", seg, re.IGNORECASE):
                return True
            rel_tokens = [t for t in tokens if not Path(os.path.expanduser(t)).is_absolute()]
            if not tokens or any(_ptu._targets_governance_dir(t, base_dir=seg_cwd) for t in rel_tokens):
                return True
    for mut_src in mut_srcs:
        for cand_cwd in seen_cwds:
            if _python_ast_targets_governance(mut_src, base_dir=cand_cwd):
                return True
    exp_ro = _expand_simple_shell_vars(ro_scrubbed)
    for _w_has, _w_tgts in (
        _FlightShellClassifier.inspect_sed_write(exp_ro),
        _FlightShellClassifier.inspect_py_tool_write(exp_ro),
        _FlightShellClassifier.inspect_code_map_write(exp_ro),
    ):
        if not _w_has:
            continue
        is_opaque = not _w_tgts or "\x00OPAQUE" in _w_tgts
        for cand_cwd in seen_cwds:
            if cand_cwd is not None and _ptu._targets_governance_dir(str(cand_cwd)):
                return True
            for _wt in _w_tgts:
                if _wt and _wt != "\x00OPAQUE" and _ptu._targets_governance_dir(_wt, base_dir=cand_cwd):
                    return True
            if is_opaque:
                no_q = re.sub(r"['\"]", "", exp_ro)
                unesc_no_q = re.sub(r"\\([^\s])", r"\1", no_q)
                sed_delims = set()
                for _sd_src in (exp_ro, no_q, unesc_no_q):
                    sed_delims.update(
                        re.findall(r"(?:^|[\s;'\"`0-9$,~+!{}/=IMim-]|-[A-Za-z]*e)s([^\s;|&()<>'\"`\\])", _sd_src)
                    )
                for scan_src in (exp_ro, no_q, unesc_no_q):
                    for raw_frag in re.findall(r"[^\s;|&()<>\"'`]+", scan_src):
                        if "/" not in raw_frag and "\\" not in raw_frag:
                            continue
                        cands = [raw_frag]
                        if "=" in raw_frag:
                            cands.append(raw_frag.split("=", 1)[1])
                            cands.append(raw_frag.rsplit("=", 1)[1])
                        for base_c in list(cands):
                            for m_w in re.finditer(r"[wW](?=(?:\.\.?[/\\]|[/~]|[A-Za-z]:[/\\]))", base_c):
                                cands.append(base_c[m_w.end() :])
                        for base_c in list(cands):
                            stripped_tr = re.sub(r"(?:[^\w/\\.-][A-Za-z0-9]*)+$", "", base_c)
                            if stripped_tr and stripped_tr != base_c:
                                cands.append(stripped_tr)
                            base_s = stripped_tr or base_c
                            stripped_se = re.sub(r"[/._-][gipIMm0-9]*[eE][gipIMm0-9]*(?:[wW].*)?$", "", base_s)
                            if stripped_se and stripped_se not in cands:
                                cands.append(stripped_se)
                            for sd in sed_delims:
                                stripped_d = re.sub(re.escape(sd) + r"[gipIMm0-9eE;]*(?:[wW].*)?$", "", base_s)
                                if stripped_d and stripped_d not in cands:
                                    cands.append(stripped_d)
                        for c_tok in cands:
                            if c_tok and ("/" in c_tok or "\\" in c_tok) and _ptu._targets_governance_dir(c_tok, base_dir=cand_cwd):
                                return True
    return False

def _command_mutates_customization_in_cwd(
    sub_cmd: str, effective_cwd: Optional[Path], workspaces: Sequence[Path], fallback_ws: Optional[Path]
) -> bool:
    if "python" in sub_cmd.lower() or _NON_PYTHON_INTERP_RE.search(sub_cmd):
        ro_sub, saw_unv_c, mut_srcs_c = _scrub_verified_readonly_python_invocations(
            sub_cmd, allow_trusted_skill_heredoc=True
        )
    else:
        ro_sub, saw_unv_c, mut_srcs_c = sub_cmd, False, []

    def _matches_cust_target(cand_str: str, base_dir: Optional[Path]) -> bool:
        exp_c = Path(os.path.expanduser(cand_str))
        if not exp_c.is_absolute() and base_dir is None:
            return False
        res_c = str(base_dir / exp_c) if (not exp_c.is_absolute() and base_dir is not None) else str(exp_c)
        t_ws = _ptu._workspace_for_target(res_c, workspaces, fallback=(fallback_ws or base_dir))
        return _ptu._targets_customization_structure(res_c, workspace=t_ws)

    seen_cwds_c: List[Optional[Path]] = [effective_cwd if effective_cwd is not None else fallback_ws]
    for seg, seg_cwd in _iter_shell_segments_with_cwd(ro_sub, effective_cwd):
        base_cwd = seg_cwd if seg_cwd is not None else fallback_ws
        if base_cwd not in seen_cwds_c:
            seen_cwds_c.append(base_cwd)
        is_interp = bool(
            re.search(
                r"\b(?:python3?(?:\.\d+)?|py|node|nodejs|deno|bun|ruby|perl|php|lua)\b[^\n;|&]*(?:\s-(?:[A-Za-z0-9]*[ceip])|<<)",
                seg,
            )
        )
        is_trusted_skill = "__TRUSTED_SKILL_PY__" in seg
        if not _shell_has_unquoted_mutation(seg) and not is_interp and not is_trusted_skill:
            continue
        ws_root = (
            _ptu._workspace_for_target(str(base_cwd), workspaces, fallback=(fallback_ws or base_cwd))
            if base_cwd is not None
            else None
        )
        tokens = list(_extract_shell_path_tokens(seg))
        if is_interp:
            tokens.extend(re.findall(r"['\"]([^'\"]*[/\\][^'\"]+)['\"]", seg))
        for tok in tokens:
            if _matches_cust_target(tok, base_cwd):
                return True
        if not is_interp and base_cwd is not None and _ptu._targets_customization_structure(str(base_cwd), workspace=ws_root):
            if not tokens or any(not Path(os.path.expanduser(t)).is_absolute() for t in tokens):
                return True

    _cm_cwd_w, _cm_cwd_tgts = _FlightShellClassifier.inspect_code_map_write(_expand_simple_shell_vars(ro_sub))
    if _cm_cwd_w:
        _cm_cwd_opaque = not _cm_cwd_tgts or "\x00OPAQUE" in _cm_cwd_tgts
        for bc in seen_cwds_c:
            for _ct in _cm_cwd_tgts:
                if _ct and _ct != "\x00OPAQUE" and _matches_cust_target(_ct, bc):
                    return True
            if _cm_cwd_opaque and bc is not None and _ptu._targets_customization_structure(str(bc)):
                return True

    if saw_unv_c:
        in_h_scope = _ptu._workspaces_in_harness_scope(workspaces, effective_cwd)

        def _neutralize_ro_exec_cwd(src_text: str) -> str:
            if not _EXEC_CALL_ARGV_RE.search(src_text):
                return src_text

            def _repl_c(m: re.Match[str]) -> str:
                argv_src = m.group(1) if m.group(1) is not None else (m.group(2) or "")
                parts = [
                    tm.group(1) if tm.group(1) is not None else (tm.group(2) or "")
                    for tm in _STR_ARGV_TOKEN_RE.finditer(argv_src)
                ]
                synth = " ".join(parts).strip()
                if (
                    synth
                    and synth != sub_cmd.strip()
                    and not _EXEC_CALL_ARGV_RE.search(synth)
                    and not _command_mutates_customization_in_cwd(synth, effective_cwd, workspaces, fallback_ws)
                    and not _command_mutates_customization_structure(synth, harness_scope=in_h_scope)
                ):
                    full_m = m.group(0)
                    return full_m[: full_m.find("(") + 1] + "None"
                return m.group(0)

            return _EXEC_CALL_ARGV_RE.sub(_repl_c, src_text)

        ro_sub_clean = _neutralize_ro_exec_cwd(ro_sub)
        for cand_str in re.findall(r"['\"]([^'\"\n]{1,512})['\"]", ro_sub_clean):
            for bc in seen_cwds_c:
                if _matches_cust_target(cand_str, bc):
                    return True
        for mut_src in mut_srcs_c:
            mut_src_clean = _neutralize_ro_exec_cwd(mut_src)
            try:
                ded_c = textwrap.dedent(mut_src_clean)
                tree_c = ast.parse(ded_c.encode("utf-8"), mode="exec")
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                return True
            pvars_c: Dict[str, str] = {}
            for _ in range(3):
                for nd in ast.walk(tree_c):
                    if isinstance(nd, ast.Assign) and len(nd.targets) == 1 and isinstance(nd.targets[0], ast.Name):
                        fv = _eval_workflow_path_expr(nd.value, pvars_c)
                        if fv is not None:
                            pvars_c[nd.targets[0].id] = fv
            for nd in ast.walk(tree_c):
                if isinstance(nd, (ast.Call, ast.BinOp, ast.Constant, ast.JoinedStr, ast.Attribute)):
                    fc = _eval_workflow_path_expr(nd, pvars_c)
                    if fc:
                        for bc in seen_cwds_c:
                            if _matches_cust_target(fc, bc):
                                return True
    return False

def _shell_targets_tasks_md(sub_cmd: str) -> bool:
    import fnmatch

    unquoted = _unquote_single_tokens(_strip_unquoted_shell_comments(sub_cmd))
    if re.search(r"(?:^|[\s/'\"=>])tasks\.md\b", unquoted, re.IGNORECASE):
        return True
    for tok in _extract_shell_path_tokens(sub_cmd):
        base = tok.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if base == "tasks.md":
            return True
        if any(ch in base for ch in ("*", "?", "[")) and len(base) >= 3 and ("t" in base or "md" in base):
            if fnmatch.fnmatchcase("tasks.md", base):
                return True
    return False

_INTERP_SCRIPT_SEG_RE = _LazyRegex(
    rf"^\s*{_CMD_WRAPPER_PREFIX}"
    r"(?P<interp>(?:[^\s;|&`'\"()]*[/\\])?(?:pythonw?3?(?:\.\d+)?|py|(?:ba|z|da|k)?sh|node|nodejs|ruby|perl)(?:\.exe)?|source|\.)\s+"
    r"(?P<rest>.+)$",
    re.IGNORECASE,
    any_tokens=("py", "sh", "node", "ruby", "perl", "source", "."),
)

_PY_MODULE_SCRIPT_RUNNERS = frozenset({
    "pdb",
    "bdb",
    "runpy",
    "trace",
    "cprofile",
    "profile",
    "timeit",
    "doctest",
})

_STR_LIST_SEQ_RE = _LazyRegex(
    r"[\[(]\s*(?:['\"][^'\"\n]+['\"]\s*,\s*)+['\"][^'\"\n]*['\"]\s*,?\s*[\])]"
)

_QUOTED_ITEM_RE = _LazyRegex(r"'([^'\\\n]*)'|\"([^\"\\\n]*)\"")

# Root-level gate entry points of a harness checkout whose edits are held by the Customization Model Gate.
_HARNESS_CHECKOUT_GATE_ENTRIES = (
    "install.py",
    "porter.py",
    "guard.py",
    "scripts/meta_audit.py",
    "scripts/verify_invariants.py",
)

def _extract_code_map_trace_target(rem_tokens: Sequence[str], *, all_targets: bool = False) -> Any:
    if not rem_tokens:
        return [] if all_targets else None
    sub_idx = 0
    while sub_idx < len(rem_tokens) and rem_tokens[sub_idx].startswith("-"):
        sub_idx += 1
    if sub_idx >= len(rem_tokens) or rem_tokens[sub_idx] != "trace":
        return [] if all_targets else None
    targets: List[str] = []
    j = sub_idx + 1
    skip_val_flags = {"--timeout", "--max-events", "--limit", "--format", "-o", "--output", "--root"}
    after_dd = False
    while j < len(rem_tokens):
        t = rem_tokens[j]
        if not after_dd and t == "--":
            after_dd = True
            j += 1
            continue
        if not after_dd and t in skip_val_flags and j + 1 < len(rem_tokens):
            j += 2
            continue
        if not after_dd and t.startswith("-"):
            j += 1
            continue
        if t and t not in targets:
            targets.append(t)
        j += 1
    if all_targets:
        return targets
    return targets[0] if targets else None

def _inspect_external_script_command(
    sub_cmd: str,
    workspaces: Sequence[Path],
    effective_cwd: Optional[Path],
) -> Optional[Dict[str, Any]]:
    uncommented = _unquote_single_tokens(
        _expand_simple_shell_vars(_strip_unquoted_shell_comments(_join_shell_line_continuations(sub_cmd)))
    )
    segments = re.split(r"(?:&&|\|\||[;&|\n])", uncommented)
    trusted_roots: List[Path] = [
        *workspaces,
        _repo_root(),
        _ptu.config_dir() / "skills",
        _ptu.configured_config_dir() / "skills",
        *(
            cfg_base / "plugins" / pack / "skills"
            for cfg_base in (_ptu.config_dir(), _ptu.configured_config_dir())
            for pack in sorted(_HARNESS_PLUGIN_NAMES)
        ),
        data_dir() / "runtime" / "scripts",
        data_dir() / "runtime" / "skills",
        *(sh_dir / "skills" for sh_dir in share_dir_candidates()),
        Path("/usr/lib/plumb-guard/scripts"),
        Path.home() / ".gemini" / "antigravity" / "builtin" / "skills",
    ]
    resolved_trusted_roots: List[Path] = []
    for tr in trusted_roots:
        if tr is None:
            continue
        resolved_trusted_roots.append(tr)
        try:
            r_tr = tr.resolve()
            if r_tr not in resolved_trusted_roots:
                resolved_trusted_roots.append(r_tr)
        except (OSError, RuntimeError):
            pass

    harness_checkout_roots: List[Path] = []
    for h_cand in workspaces:
        try:
            h_resolved = Path(h_cand).resolve()
        except (OSError, RuntimeError):
            continue
        # Only a workspace root carrying `.harness/manifest.json` (itself Customization-Model-Gated) qualifies;
        # an agent-chosen `Cwd` or a nested decoy `guard/agy_hooks.py` never does.
        if h_resolved not in harness_checkout_roots and (h_resolved / ".harness" / "manifest.json").is_file():
            harness_checkout_roots.append(h_resolved)

    def _extract_guard_code_map_targets(rem_tokens: Sequence[str]) -> List[str]:
        for k, tk in enumerate(rem_tokens):
            if tk == "code-map":
                return _extract_code_map_trace_target(rem_tokens[k + 1 :], all_targets=True)
        return []

    bin_res = getattr(_inspect_external_script_command, "_bin_res", None)
    if (
        not isinstance(bin_res, tuple)
        or len(bin_res) != 2
        or not all(isinstance(rx, _LazyRegex) for rx in bin_res)
    ):
        bin_res = (
            _LazyRegex(
                rf"^\s*{_CMD_WRAPPER_PREFIX}(?:[^\s;|&`'\"()]*[/\\])?(?:plumb-guard(?:\.(?:exe|cmd|bat|ps1))?|guard\.py|guard[/\\]cli\.py)\s+(?P<rest>.+)$",
                re.IGNORECASE,
                any_tokens=("guard",),
            ),
            _LazyRegex(
                rf"^\s*{_CMD_WRAPPER_PREFIX}(?:[^\s;|&`'\"()]*[/\\])?code_map\.py\s+(?P<rest>.+)$",
                re.IGNORECASE,
                any_tokens=("code_map.py",),
            ),
        )
        setattr(_inspect_external_script_command, "_bin_res", bin_res)
    _guard_bin_re, _codemap_bin_re = bin_res

    for seg in segments:
        m = _INTERP_SCRIPT_SEG_RE.match(seg)
        candidate_script_args: List[str] = []
        skip_seg = False
        if not m:
            gm = _guard_bin_re.match(seg)
            if gm:
                g_tokens = [t.strip("'\"") for t in re.findall(r"'[^']*'|\"(?:\\.|[^\"\\])*\"|\S+", gm.group("rest"))]
                cm_targets = _extract_guard_code_map_targets(g_tokens)
                if not cm_targets:
                    continue
                candidate_script_args.extend(cm_targets)
            else:
                cm_m = _codemap_bin_re.match(seg)
                if not cm_m:
                    continue
                cm_tokens = [t.strip("'\"") for t in re.findall(r"'[^']*'|\"(?:\\.|[^\"\\])*\"|\S+", cm_m.group("rest"))]
                cm_targets = _extract_code_map_trace_target(cm_tokens, all_targets=True)
                if not cm_targets:
                    continue
                candidate_script_args.extend(cm_targets)
        else:
            interp_base = m.group("interp").replace("\\", "/").rsplit("/", 1)[-1].lower()
            if interp_base.endswith(".exe"):
                interp_base = interp_base[:-4]
            is_py_interp = interp_base == "py" or interp_base.startswith("python")
            tokens = [t.strip("'\"") for t in re.findall(r"'[^']*'|\"(?:\\.|[^\"\\])*\"|\S+", m.group("rest"))]
            idx = 0
            while idx < len(tokens):
                tok = tokens[idx]
                if tok in (">", ">>", "<", "2>", "2>&1", "&>"):
                    idx += 2
                    continue
                if tok.startswith((">", "<", "2>")):
                    idx += 1
                    continue
                if tok == "--":
                    if idx + 1 < len(tokens):
                        candidate_script_args.append(tokens[idx + 1])
                    break
                if tok in ("-h", "--help", "-V", "--version", "-v") and interp_base not in ("sh", "bash", "zsh", "dash", "ksh"):
                    skip_seg = True
                    break
                if tok.startswith("-"):
                    m_py_m = re.match(r"^-[A-Za-z0-9]*m(.*)$", tok) if is_py_interp else None
                    if m_py_m is not None:
                        inline_mod = m_py_m.group(1)
                        mod_name = inline_mod if inline_mod else (tokens[idx + 1] if idx + 1 < len(tokens) else "")
                        rest_start = idx + 1 if inline_mod else idx + 2
                        if mod_name:
                            mod_lower = mod_name.lower()
                            if mod_lower in ("scripts.code_map", "code_map"):
                                candidate_script_args.extend(
                                    _extract_code_map_trace_target(tokens[rest_start:], all_targets=True)
                                )
                            elif mod_lower in ("guard", "guard.cli"):
                                candidate_script_args.extend(_extract_guard_code_map_targets(tokens[rest_start:]))
                            elif mod_lower in _PY_MODULE_SCRIPT_RUNNERS:
                                j = rest_start
                                while j < len(tokens):
                                    mt = tokens[j]
                                    if mt == "--":
                                        if j + 1 < len(tokens):
                                            candidate_script_args.append(tokens[j + 1])
                                        break
                                    if mt in ("-c", "-o", "-s", "-m", "--command", "--outfile", "--sort") and j + 1 < len(tokens):
                                        j += 2
                                        continue
                                    if mt.startswith("-"):
                                        j += 1
                                        continue
                                    candidate_script_args.append(mt)
                                    break
                        skip_seg = not bool(candidate_script_args)
                        break
                    if tok in ("-c", "-m", "-e", "--eval", "--print", "-p"):
                        skip_seg = True
                        break
                    if re.match(r"^-[A-Za-z0-9]*[cme]$", tok):
                        skip_seg = True
                        break
                    if tok in ("-W", "-X", "-r", "--require", "-I") and idx + 1 < len(tokens):
                        idx += 2
                        continue
                    idx += 1
                    continue
                candidate_script_args.append(tok)
                if Path(tok).name == "code_map.py":
                    candidate_script_args.extend(
                        _extract_code_map_trace_target(tokens[idx + 1 :], all_targets=True)
                    )
                elif Path(tok).name in ("guard.py", "cli.py"):
                    candidate_script_args.extend(_extract_guard_code_map_targets(tokens[idx + 1 :]))
                break

        if skip_seg or not candidate_script_args:
            continue
        base_cwd = effective_cwd if effective_cwd is not None else (workspaces[0] if workspaces else _repo_root())
        for script_arg in candidate_script_args:
            if not script_arg or script_arg in ("-", "/dev/stdin", "/dev/null") or script_arg.startswith("<("):
                continue
            exp = Path(os.path.expanduser(script_arg))
            script_path = (base_cwd / exp) if not exp.is_absolute() else exp
            try:
                resolved_script: Optional[Path] = script_path.resolve()
            except (OSError, RuntimeError):
                resolved_script = None

            lex_trusted = any(is_within(script_path, root) for root in trusted_roots if root is not None)
            res_trusted = (
                resolved_script is not None
                and any(is_within(resolved_script, root) for root in resolved_trusted_roots)
            )
            in_trusted = bool(lex_trusted and res_trusted)
            check_target = resolved_script if resolved_script is not None else script_path
            is_harness_internal = (
                not script_path.is_symlink()
                and is_within(check_target, _repo_root())
                and (
                    any(is_within(check_target, _repo_root() / sub) for sub in ("guard", "scripts", "porter", "skills", "tests"))
                    or any(
                        os.path.abspath(check_target) == os.path.abspath(_repo_root() / entry)
                        for entry in ("install.py", "porter.py", "guard.py")
                    )
                )
            )
            if not is_harness_internal and not script_path.is_symlink():
                # A harness source checkout opened as a workspace runs its own gate entry points
                # (`scripts/meta_audit.py`, `install.py --dry-run`, ...). Only paths whose edits are
                # themselves held by the Customization Model Gate are exempt from content scanning.
                for h_root in harness_checkout_roots:
                    in_gate_set = any(is_within(check_target, h_root / sub) for sub in ("guard", "porter", "skills")) or any(
                        os.path.abspath(check_target) == os.path.abspath(h_root / entry)
                        for entry in _HARNESS_CHECKOUT_GATE_ENTRIES
                    )
                    if in_gate_set and _ptu._targets_customization_structure(str(check_target), workspace=h_root):
                        is_harness_internal = True
                        break
            if not is_harness_internal:
                try:
                    if check_target.is_file():
                        f_size = check_target.stat().st_size
                        if f_size > _WORKFLOW_MAX_BYTES:
                            in_trusted = False
                        else:
                            src_text = check_target.read_text(encoding="utf-8", errors="replace")
                            non_comment = "\n".join(
                                ln for ln in src_text.splitlines() if not ln.lstrip().startswith("#")
                            )
                            masked_src = _mask_quoted_operators(non_comment)
                            synth_list_cmds: List[str] = []
                            for m_seq in _STR_LIST_SEQ_RE.finditer(non_comment):
                                items = [
                                    (im.group(1) if im.group(1) is not None else (im.group(2) or ""))
                                    for im in _QUOTED_ITEM_RE.finditer(m_seq.group(0))
                                ]
                                if len(items) >= 2:
                                    synth_list_cmds.append(" ".join(items))
                            for ext_sc in _extract_shell_c_payloads(non_comment):
                                if ext_sc not in synth_list_cmds:
                                    synth_list_cmds.append(ext_sc)
                            if (
                                re.search(_GUARD_API_TOKEN_PAT, non_comment)
                                or _GUARD_ADMIN_RE.search(masked_src)
                                or _INSTALL_PY_RE.search(masked_src)
                                or _GIT_HOOK_BYPASS_RE.search(masked_src)
                                or _command_mutates_governance(non_comment)
                                or any(
                                    _GUARD_ADMIN_RE.search(_mask_quoted_operators(sc))
                                    or _INSTALL_PY_RE.search(_mask_quoted_operators(sc))
                                    or _GIT_HOOK_BYPASS_RE.search(_mask_quoted_operators(sc))
                                    or _command_mutates_governance(sc)
                                    for sc in synth_list_cmds
                                )
                            ):
                                return {
                                    "decision": "deny",
                                    "reason": (
                                        f"[Harness Governance Shield] Script `{script_arg}` invokes human-only Guard "
                                        "administration or mutates protected governance state (GEMINI.md Rule 12)."
                                    ),
                                }
                            plug_script_hit = _detect_harness_plugin_cli_mutation(non_comment)
                            if plug_script_hit is None:
                                for sc in synth_list_cmds:
                                    plug_script_hit = _detect_harness_plugin_cli_mutation(sc)
                                    if plug_script_hit is not None:
                                        break
                            if plug_script_hit is not None:
                                plug_verb, plug_pack = plug_script_hit
                                is_h_pack = plug_pack in _HARNESS_PLUGIN_NAMES or plug_pack == "harness-plugin"
                                target_desc = (
                                    f"harness-managed plugin pack `{plug_pack}`" if is_h_pack else f"plugin `{plug_pack}`"
                                )
                                return {
                                    "decision": "force_ask",
                                    "reason": _ptu._format_force_ask_reason(
                                        f"[Harness Plugin Gate] Script `{script_arg}` invokes official CLI command "
                                        f"`agy plugin {plug_verb}` targeting {target_desc} (GEMINI.md Rule 12).",
                                        what_changes=(
                                            f"Executes `{script_arg}` running `agy plugin {plug_verb}` on `{plug_pack}`"
                                        ),
                                        if_approved=(
                                            f"Permits `{script_arg}` to modify or install `{plug_pack}` plugin state"
                                        ),
                                        if_denied=(
                                            f"Cancels `{script_arg}` and leaves `{plug_pack}` unchanged"
                                        ),
                                    ),
                                }
                            drop_script_hit = _detect_plugin_directory_drop(non_comment, effective_cwd)
                            if drop_script_hit is None:
                                for sc in synth_list_cmds:
                                    drop_script_hit = _detect_plugin_directory_drop(sc, effective_cwd)
                                    if drop_script_hit is not None:
                                        break
                            if drop_script_hit is not None:
                                drop_op, drop_pack = drop_script_hit
                                return {
                                    "decision": "force_ask",
                                    "reason": _ptu._format_force_ask_reason(
                                        f"[Harness Plugin Gate] Script `{script_arg}` runs `{drop_op}` into "
                                        f"`~/.gemini/config/plugins/{drop_pack}` (GEMINI.md Rule 12).",
                                        what_changes=(
                                            f"Executes `{script_arg}` dropping plugin files into `plugins/{drop_pack}` via `{drop_op}`"
                                        ),
                                        if_approved=(
                                            f"Permits `{script_arg}` to write or extract plugin directory `plugins/{drop_pack}`"
                                        ),
                                        if_denied=(
                                            f"Cancels `{script_arg}` and leaves `plugins/{drop_pack}` unchanged"
                                        ),
                                    ),
                                }
                except OSError:
                    in_trusted = False
            if not in_trusted:
                return {
                    "decision": "force_ask",
                    "reason": (
                        f"[Harness Bash Guard] Executing external script outside the active workspace (`{script_arg}`) "
                        "bypasses inline command inspection and requires explicit human confirmation (GEMINI.md Rule 12)."
                    ),
                }
    return None


_WRAPPER_VAL_FLAGS: Dict[str, frozenset[str]] = {
    "env": frozenset({"-u", "--unset", "-C", "--chdir"}),
    "exec": frozenset({"-a"}),
    "sudo": frozenset({"-u", "-U", "-g", "-C", "-p", "--user", "--group", "--chdir", "--other-user"}),
    "doas": frozenset({"-u", "-C"}),
    "stdbuf": frozenset({"-i", "-o", "-e", "--input", "--output", "--error"}),
    "timeout": frozenset({"-k", "-s", "--signal", "--kill-after"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "ionice": frozenset({"-c", "-n", "-p", "-t"}),
    "taskset": frozenset({"-c", "--cpu-list"}),
    "xargs": frozenset({
        "-I", "-i", "-n", "-L", "-l", "-P", "-d", "-E", "-e", "-s", "-a",
        "--arg-file", "--delimiter", "--eof", "--max-args", "--max-lines", "--max-procs", "--replace",
    }),
}


def _unwrap_shell_command_tokens(seg_tokens: Sequence[str]) -> Tuple[Optional[int], bool, List[str]]:
    """Strips leading env assignments and command wrappers; returns `(cmd_idx, via_xargs, expanded_tokens)`."""
    import shlex

    idx = 0
    toks = list(seg_tokens)
    in_wrapper: Optional[str] = None
    via_xargs = False
    skip_next = False
    while idx < len(toks):
        tok = toks[idx]
        if skip_next:
            skip_next = False
            idx += 1
            continue
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", tok, re.DOTALL):
            idx += 1
            continue
        if in_wrapper is not None:
            if tok == "--":
                in_wrapper = None
                idx += 1
                continue
            if in_wrapper == "env" and tok in ("-S", "--split-string") and idx + 1 < len(toks):
                try:
                    spliced = shlex.split(toks[idx + 1])
                except ValueError:
                    spliced = toks[idx + 1].split()
                toks[idx : idx + 2] = spliced
                in_wrapper = None
                continue
            if in_wrapper == "env" and (tok.startswith("--split-string=") or (tok.startswith("-S") and len(tok) > 2)):
                raw_s = tok.split("=", 1)[1] if tok.startswith("--split-string=") else tok[2:]
                try:
                    spliced = shlex.split(raw_s)
                except ValueError:
                    spliced = raw_s.split()
                toks[idx : idx + 1] = spliced
                in_wrapper = None
                continue
            if in_wrapper == "command" and re.fullmatch(r"-[A-Za-z]*[vV][A-Za-z]*", tok):
                return None, via_xargs, toks
            if tok.startswith("-"):
                if tok in _WRAPPER_VAL_FLAGS.get(in_wrapper, frozenset()) or (
                    in_wrapper == "xargs"
                    and not tok.startswith("--")
                    and len(tok) > 2
                    and tok[-1] in ("a", "d", "E", "I", "L", "n", "P", "s")
                ):
                    skip_next = True
                idx += 1
                continue
            if in_wrapper == "timeout" and re.fullmatch(r"\d+(?:\.\d+)?[smhd]?", tok):
                in_wrapper = None
                idx += 1
                continue
            if in_wrapper in ("taskset", "chrt") and re.fullmatch(r"[0-9a-fA-Fx,-]+", tok):
                in_wrapper = None
                idx += 1
                continue
        base = tok.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if base.endswith(".exe"):
            base = base[:-4]
        if base in _C_FLAG_LAUNCH_WRAPPERS or base == "xargs":
            in_wrapper = base
            if base == "xargs":
                via_xargs = True
            idx += 1
            continue
        return idx, via_xargs, toks
    return None, via_xargs, toks


def _detect_harness_plugin_cli_mutation(sub_cmd: str) -> Optional[Tuple[str, str]]:
    """Detects `agy plugin (install|import)` (any target) and `agy plugin (disable|uninstall)` targeting harness packs."""
    import fnmatch
    import posixpath
    import shlex

    mutating_verbs = frozenset({"disable", "uninstall", "install", "import"})
    agy_bins = frozenset({"agy", "agy.exe", "agy.cmd", "agy.bat", "agy.ps1"})

    def _expand_braces(text_item: str, max_items: int = 32) -> List[str]:
        work = [text_item]
        for _ in range(4):
            next_work: List[str] = []
            changed = False
            for cand in work:
                m_brace = re.search(r"\{([^{}]+)\}", cand)
                if not m_brace:
                    next_work.append(cand)
                    continue
                changed = True
                prefix = cand[: m_brace.start()]
                suffix = cand[m_brace.end() :]
                for alt in m_brace.group(1).split(","):
                    next_work.append(f"{prefix}{alt.strip()}{suffix}")
                    if len(next_work) >= max_items:
                        break
                if len(next_work) >= max_items:
                    break
            work = next_work
            if not changed:
                break
        return work

    def _match_target(raw_token: str) -> Optional[str]:
        tok = raw_token.strip().strip("'\"")
        if not tok:
            return None
        if any(ch in tok for ch in ("$", "`")):
            return "harness-plugin"
        norm_raw = tok.replace("\\", "/")
        norm = posixpath.normpath(norm_raw)
        if norm in (".", "..", "/"):
            return "harness-plugin"
        parts_path = [p for p in norm.split("/") if p and p != "."]
        if not parts_path:
            return "harness-plugin"
        base = parts_path[-1].lower()
        candidates: List[str] = [base]
        if base == "plugin.json" and len(parts_path) >= 2:
            candidates.append(parts_path[-2].lower())
        expanded: List[str] = []
        for cand in candidates:
            expanded.extend(_expand_braces(cand))
        sorted_packs = sorted(_HARNESS_PLUGIN_NAMES)
        for item in expanded:
            if "{" in item or "}" in item:
                return "harness-plugin"
            clean_item = item.rstrip(". ")
            if clean_item in _HARNESS_PLUGIN_NAMES:
                return clean_item
            for pack in sorted_packs:
                if (
                    clean_item in (f"{pack}.zip", f"{pack}.tar.gz", f"{pack}.tgz")
                    or clean_item.startswith((f"{pack}-", f"{pack}_", f"{pack}.", f"{pack}@"))
                ):
                    return pack
            if any(ch in clean_item for ch in "*?["):
                from guard import __version__ as _guard_ver

                _ver_low = str(_guard_ver).lower()
                _stem = re.sub(r"(?:\.(?:zip|tar\.gz|tgz))$", "", clean_item)
                _stem_nover = re.sub(r"[-_@]v?[\d.*?\[\]!]+(?:[.-][\da-z.*?\[\]!]+)*$", "", _stem)
                _prefix_delim = re.split(r"(?:[-_.]v(?=[0-9*?\[\]!])|@)", _stem, maxsplit=1)[0]
                for pack in sorted_packs:
                    if (
                        fnmatch.fnmatchcase(pack, clean_item)
                        or (_stem != clean_item and fnmatch.fnmatchcase(pack, _stem))
                        or (_stem_nover != clean_item and fnmatch.fnmatchcase(pack, _stem_nover))
                        or (_prefix_delim and _prefix_delim != clean_item and fnmatch.fnmatchcase(pack, _prefix_delim))
                        or fnmatch.fnmatchcase(f"{pack}.zip", clean_item)
                        or fnmatch.fnmatchcase(f"{pack}.tar.gz", clean_item)
                        or fnmatch.fnmatchcase(f"{pack}.tgz", clean_item)
                        or fnmatch.fnmatchcase(f"{pack}-v{_ver_low}.zip", clean_item)
                        or fnmatch.fnmatchcase(f"{pack}-v0.0.0.zip", clean_item)
                        or fnmatch.fnmatchcase(f"{pack}-v2.4.0.zip", clean_item)
                        or fnmatch.fnmatchcase(f"{pack}-v{_ver_low}.tar.gz", clean_item)
                        or fnmatch.fnmatchcase(f"{pack}-v0.0.0.tar.gz", clean_item)
                        or fnmatch.fnmatchcase(f"{pack}-v{_ver_low}.tgz", clean_item)
                        or fnmatch.fnmatchcase(f"{pack}-v0.0.0.tgz", clean_item)
                        or fnmatch.fnmatchcase(f"{pack}-{_ver_low}.zip", clean_item)
                        or fnmatch.fnmatchcase(f"{pack}-0.0.0.zip", clean_item)
                        or fnmatch.fnmatchcase(f"{pack}@latest", clean_item)
                    ):
                        return pack
        return None

    cleaned = _strip_unquoted_shell_comments(_join_shell_line_continuations(sub_cmd))
    if not any(ch in cleaned for ch in "\"'\\$`"):
        low_clean = cleaned.lower()
        if "agy" not in low_clean or "plugin" not in low_clean:
            return None
    expanded_vars = _expand_simple_shell_vars(cleaned)
    text = _normalize_governance_globs(re.sub(r"\$'", "'", expanded_vars))
    # Inspect unquoted `echo/printf ... | sh` pipelines as well.
    m_pipe_sh = re.search(
        r"(?:^|[;&|()\n`])\s*(?:echo|printf)\b(?:\s+-[neE]+)*\s+([^\n|;&]+?)\s*\|\s*"
        r"(?:[^\s;|&`]*/)?(?:env\s+)?(?:ba|z|da|k)?sh\b",
        text,
        re.IGNORECASE,
    )
    if m_pipe_sh:
        piped_payload = m_pipe_sh.group(1).strip()
        if piped_payload and piped_payload != sub_cmd:
            nested = _detect_harness_plugin_cli_mutation(piped_payload)
            if nested is not None:
                return nested

    # Keep `$(...)` and backtick command substitutions attached to their target token during splitting.
    punct_chars = ";&|\n"
    try:
        lexer = shlex.shlex(text, posix=True, punctuation_chars=punct_chars)
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        tokens = [
            t.strip("'\"")
            for t in re.findall(r"'[^']*'|\"(?:\\.|[^\"\\])*\"|[;&|\n]|\S+", _unquote_single_tokens(text))
        ]

    segments: List[List[str]] = []
    cur_seg: List[str] = []
    for tok in tokens:
        if tok and set(tok) <= set(punct_chars):
            if cur_seg:
                segments.append(cur_seg)
                cur_seg = []
        else:
            cur_seg.append(tok)
    if cur_seg:
        segments.append(cur_seg)

    for seg_tokens in segments:
        cmd_idx, via_xargs, toks = _unwrap_shell_command_tokens(seg_tokens)
        if cmd_idx is None:
            continue
        cmd_base = toks[cmd_idx].replace("\\", "/").rsplit("/", 1)[-1].lower()
        if cmd_base not in agy_bins:
            continue

        rest = toks[cmd_idx + 1 :]
        try:
            plugin_idx = next(i for i, t in enumerate(rest) if t.lower() == "plugin")
        except StopIteration:
            continue
        after_plugin = rest[plugin_idx + 1 :]
        verb_idx: Optional[int] = None
        verb = ""
        for i, t in enumerate(after_plugin):
            low = t.lower()
            if low in ("-h", "--help"):
                verb_idx = None
                break
            if low in mutating_verbs:
                verb_idx = i
                verb = low
                break
        if verb_idx is None:
            continue

        target_args = after_plugin[verb_idx + 1 :]
        after_dd = False
        candidates_to_check: List[str] = []
        bulk_flag_hit = False
        is_help = False
        for t in target_args:
            if not after_dd and t == "--":
                after_dd = True
                continue
            if not after_dd and t.lower() in ("-h", "--help"):
                is_help = True
                candidates_to_check = []
                bulk_flag_hit = False
                break
            if not after_dd and t.startswith("-"):
                if t.lower() in ("--all", "-a"):
                    bulk_flag_hit = True
                elif "=" in t:
                    candidates_to_check.append(t.split("=", 1)[1])
                continue
            candidates_to_check.append(t)

        if is_help:
            continue
        if bulk_flag_hit or (via_xargs and not candidates_to_check):
            return verb, "harness-plugin"
        for cand in candidates_to_check:
            matched_pack = _match_target(cand)
            if matched_pack is not None:
                return verb, matched_pack
        if verb in ("install", "import"):
            target_label = candidates_to_check[0] if candidates_to_check else "plugin"
            return verb, target_label
    return None


def _detect_plugin_directory_drop(
    sub_cmd: str, effective_cwd: Optional[Path] = None
) -> Optional[Tuple[str, str]]:
    """Detects directory-copy/clone/move/extract commands targeting `~/.gemini/config/plugins/<any>`."""
    import shlex

    cleaned = _strip_unquoted_shell_comments(_join_shell_line_continuations(sub_cmd))
    if not cleaned.strip():
        return None

    plugin_roots: List[Path] = []
    cfg_roots_abs: List[Path] = []
    for cfg_cand in _ptu._config_root_candidates():
        c_abs = Path(os.path.abspath(cfg_cand))
        if c_abs not in cfg_roots_abs:
            cfg_roots_abs.append(c_abs)
        p_abs = Path(os.path.abspath(cfg_cand / "plugins"))
        if p_abs not in plugin_roots:
            plugin_roots.append(p_abs)
        try:
            p_res = (cfg_cand / "plugins").resolve()
            if p_res not in plugin_roots:
                plugin_roots.append(p_res)
        except OSError:
            pass

    cwd_under_cfg = False
    if effective_cwd is not None:
        cwd_abs = Path(os.path.abspath(effective_cwd))
        for cr in cfg_roots_abs:
            try:
                cwd_abs.relative_to(cr)
                cwd_under_cfg = True
                break
            except ValueError:
                continue

    low_clean = cleaned.lower()
    if (
        not cwd_under_cfg
        and "plugins" not in low_clean
        and not any(ch in cleaned for ch in "\"'\\$`*?[")
    ):
        return None
    if not any(ch in cleaned for ch in "\"'\\$`") and not any(
        verb in low_clean for verb in ("cp", "rsync", "git", "mv", "tar", "unzip")
    ):
        return None

    expanded_vars = _expand_simple_shell_vars(cleaned)
    text = _normalize_governance_globs(re.sub(r"\$'", "'", expanded_vars))

    m_pipe_sh = re.search(
        r"(?:^|[;&|()\n`])\s*(?:echo|printf)\b(?:\s+-[neE]+)*\s+([^\n|;&]+?)\s*\|\s*"
        r"(?:[^\s;|&`]*/)?(?:env\s+)?(?:ba|z|da|k)?sh\b",
        text,
        re.IGNORECASE,
    )
    if m_pipe_sh:
        piped_payload = m_pipe_sh.group(1).strip()
        if piped_payload and piped_payload != sub_cmd:
            nested = _detect_plugin_directory_drop(piped_payload, effective_cwd)
            if nested is not None:
                return nested

    cfg_dir_str = str(_ptu.configured_config_dir())

    def _match_plugin_dest(raw_dest: Optional[str], base_cwd: Optional[Path]) -> Optional[str]:
        if raw_dest is None:
            return None
        tok = raw_dest.strip().strip("'\"")
        if not tok:
            return None
        tok = tok.replace("${ANTIGRAVITY_CONFIG_DIR}", cfg_dir_str)
        tok = re.sub(r"\$ANTIGRAVITY_CONFIG_DIR(?![A-Za-z0-9_])", lambda _m: cfg_dir_str, tok)
        resolved = _resolve_shell_dir_token(tok, base_cwd)
        cand_paths: List[Path] = []
        if resolved is not None:
            cand_paths.append(resolved)
            try:
                res_real = resolved.resolve()
                if res_real != resolved:
                    cand_paths.append(res_real)
            except OSError:
                pass
        for cp_cand in cand_paths:
            for p_root in plugin_roots:
                try:
                    rel = cp_cand.relative_to(p_root)
                except ValueError:
                    continue
                if not rel.parts:
                    return "plugins"
                return rel.parts[0]
        return None

    _RSYNC_VAL_FLAGS = frozenset({
        "-e", "--rsh", "-f", "--filter", "--exclude", "--include", "--exclude-from", "--include-from",
        "--files-from", "--compare-dest", "--copy-dest", "--link-dest", "--backup-dir", "--suffix",
        "--chmod", "--chown", "--bwlimit", "--log-file", "--temp-dir", "-T", "--out-format",
        "--port", "--password-file", "--address", "--sockopts", "--timeout", "--contimeout",
        "--max-size", "--min-size", "--modify-window", "--block-size", "-B", "--compress-level",
        "--skip-compress", "--iconv", "--usermap", "--groupmap", "--info", "--debug",
    })
    _GIT_GLOBAL_VAL_FLAGS = frozenset({
        "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env", "--list-cmds",
    })
    _GIT_CLONE_VAL_FLAGS = frozenset({
        "-b", "--branch", "--depth", "-o", "--origin", "-u", "--upload-pack", "--reference",
        "--reference-if-able", "--separate-git-dir", "-c", "--config", "--filter", "-j", "--jobs",
        "--template", "--shallow-since", "--shallow-exclude", "--server-option", "--bundle-uri",
    })
    _TAR_VAL_FLAGS = frozenset({
        "-f", "--file", "-T", "--files-from", "-X", "--exclude-from", "--exclude", "-I",
        "--use-compress-program", "-L", "--tape-length", "-V", "--label", "-b", "--blocking-factor",
        "-H", "--format", "--transform", "--strip-components",
    })

    for seg, seg_cwd in _iter_shell_segments_with_cwd(text, effective_cwd):
        try:
            lexer = shlex.shlex(seg, posix=True, punctuation_chars="|")
            lexer.whitespace_split = True
            seg_toks = list(lexer)
        except ValueError:
            seg_toks = [
                t.strip("'\"")
                for t in re.findall(r"'[^']*'|\"(?:\\.|[^\"\\])*\"|\||\S+", _unquote_single_tokens(seg))
            ]

        pipe_stages: List[List[str]] = []
        cur_stage: List[str] = []
        for t in seg_toks:
            if t == "|":
                if cur_stage:
                    pipe_stages.append(cur_stage)
                    cur_stage = []
            else:
                cur_stage.append(t)
        if cur_stage:
            pipe_stages.append(cur_stage)

        for stage in pipe_stages:
            cmd_idx, via_xargs, toks = _unwrap_shell_command_tokens(stage)
            if cmd_idx is None:
                continue
            cmd_base = toks[cmd_idx].replace("\\", "/").rsplit("/", 1)[-1].lower()
            rest = toks[cmd_idx + 1 :]

            if cmd_base in ("cp", "gcp"):
                is_dir_copy = False
                target_dir: Optional[str] = None
                positionals: List[str] = []
                after_dd = False
                expect_target = False
                skip_next = False
                for t in rest:
                    if expect_target:
                        target_dir = t
                        expect_target = False
                        continue
                    if skip_next:
                        skip_next = False
                        continue
                    if not after_dd and t == "--":
                        after_dd = True
                        continue
                    if not after_dd and t in ("-t", "--target-directory"):
                        expect_target = True
                        continue
                    if not after_dd and t.startswith("--target-directory="):
                        target_dir = t.split("=", 1)[1]
                        continue
                    if not after_dd and t.startswith("-t") and len(t) > 2:
                        target_dir = t[2:]
                        continue
                    if not after_dd and t in ("--recursive", "--archive"):
                        is_dir_copy = True
                        continue
                    if not after_dd and t.startswith("-") and not t.startswith("--") and len(t) > 1:
                        flags_str = t[1:]
                        if any(ch in flags_str for ch in ("r", "R", "a")):
                            is_dir_copy = True
                        if flags_str.endswith("t"):
                            expect_target = True
                        elif flags_str.endswith("S"):
                            skip_next = True
                        continue
                    if not after_dd and t.startswith("--"):
                        if t == "--suffix":
                            skip_next = True
                        continue
                    positionals.append(t)
                if is_dir_copy:
                    dests: List[Optional[str]] = (
                        [target_dir]
                        if target_dir is not None
                        else ([positionals[-1]] if len(positionals) >= 2 else ([str(seg_cwd)] if via_xargs and seg_cwd is not None else []))
                    )
                    for d in dests:
                        hit = _match_plugin_dest(d, seg_cwd)
                        if hit is not None:
                            return "cp -r", hit

            elif cmd_base in ("mv", "gmv"):
                target_dir = None
                positionals = []
                after_dd = False
                expect_target = False
                skip_next = False
                for t in rest:
                    if expect_target:
                        target_dir = t
                        expect_target = False
                        continue
                    if skip_next:
                        skip_next = False
                        continue
                    if not after_dd and t == "--":
                        after_dd = True
                        continue
                    if not after_dd and t in ("-t", "--target-directory"):
                        expect_target = True
                        continue
                    if not after_dd and t.startswith("--target-directory="):
                        target_dir = t.split("=", 1)[1]
                        continue
                    if not after_dd and t.startswith("-t") and len(t) > 2:
                        target_dir = t[2:]
                        continue
                    if not after_dd and t.startswith("-") and not t.startswith("--") and len(t) > 1:
                        if t[1:].endswith("t"):
                            expect_target = True
                        elif t[1:].endswith("S"):
                            skip_next = True
                        continue
                    if not after_dd and t.startswith("--"):
                        if t == "--suffix":
                            skip_next = True
                        continue
                    positionals.append(t)
                dests = (
                    [target_dir]
                    if target_dir is not None
                    else ([positionals[-1]] if len(positionals) >= 2 else ([str(seg_cwd)] if via_xargs and seg_cwd is not None else []))
                )
                for d in dests:
                    hit = _match_plugin_dest(d, seg_cwd)
                    if hit is not None:
                        return "mv", hit

            elif cmd_base in ("rsync", "rsync.exe"):
                positionals = []
                after_dd = False
                skip_next = False
                for t in rest:
                    if skip_next:
                        skip_next = False
                        continue
                    if not after_dd and t == "--":
                        after_dd = True
                        continue
                    if not after_dd and t.startswith("-"):
                        if t in _RSYNC_VAL_FLAGS:
                            skip_next = True
                        continue
                    positionals.append(t)
                if len(positionals) >= 2:
                    hit = _match_plugin_dest(positionals[-1], seg_cwd)
                    if hit is not None:
                        return "rsync", hit

            elif cmd_base in ("git", "git.exe"):
                git_cwd = seg_cwd
                g_idx = 0
                subcmd = ""
                while g_idx < len(rest):
                    gt = rest[g_idx]
                    if gt == "-C" and g_idx + 1 < len(rest):
                        git_cwd = _resolve_shell_dir_token(rest[g_idx + 1], git_cwd)
                        g_idx += 2
                        continue
                    if gt.startswith("-C") and len(gt) > 2:
                        git_cwd = _resolve_shell_dir_token(gt[2:], git_cwd)
                        g_idx += 1
                        continue
                    if gt in _GIT_GLOBAL_VAL_FLAGS and g_idx + 1 < len(rest):
                        g_idx += 2
                        continue
                    if gt.startswith("-"):
                        g_idx += 1
                        continue
                    subcmd = gt.lower()
                    g_idx += 1
                    break
                if subcmd == "clone":
                    clone_args = rest[g_idx:]
                    positionals = []
                    after_dd = False
                    skip_next = False
                    for ct in clone_args:
                        if skip_next:
                            skip_next = False
                            continue
                        if not after_dd and ct == "--":
                            after_dd = True
                            continue
                        if not after_dd and ct.startswith("-"):
                            if ct in _GIT_CLONE_VAL_FLAGS:
                                skip_next = True
                            continue
                        positionals.append(ct)
                    dest_cand: Optional[str] = None
                    if len(positionals) >= 2:
                        dest_cand = positionals[1]
                    elif (len(positionals) == 1 or via_xargs) and git_cwd is not None:
                        dest_cand = str(git_cwd)
                    hit = _match_plugin_dest(dest_cand, git_cwd)
                    if hit is not None:
                        return "git clone", hit

            elif cmd_base in ("tar", "gtar", "bsdtar", "tar.exe"):
                is_extract = False
                target_dir = None
                expect_dir = False
                skip_next = False
                for t_idx, t in enumerate(rest):
                    if expect_dir:
                        target_dir = t
                        expect_dir = False
                        continue
                    if skip_next:
                        skip_next = False
                        continue
                    if t in ("-C", "--directory"):
                        expect_dir = True
                        continue
                    if t.startswith("--directory="):
                        target_dir = t.split("=", 1)[1]
                        continue
                    if t.startswith("-C") and len(t) > 2:
                        target_dir = t[2:]
                        continue
                    if t in ("--extract", "--get"):
                        is_extract = True
                        continue
                    if t.startswith("-f") and len(t) > 2:
                        continue
                    if t in _TAR_VAL_FLAGS:
                        skip_next = True
                        continue
                    if t.startswith("-") and not t.startswith("--") and len(t) > 1:
                        flags_str = t[1:]
                        if "x" in flags_str:
                            is_extract = True
                        if flags_str.endswith("f"):
                            skip_next = True
                        elif flags_str.endswith("C"):
                            expect_dir = True
                        continue
                    if t_idx == 0 and re.fullmatch(r"[A-Za-z0-9]+", t):
                        if "x" in t:
                            is_extract = True
                        if "f" in t:
                            skip_next = True
                        continue
                if is_extract:
                    dest_cand = target_dir if target_dir is not None else (str(seg_cwd) if seg_cwd is not None else None)
                    hit = _match_plugin_dest(dest_cand, seg_cwd)
                    if hit is not None:
                        return "tar -x", hit

            elif cmd_base in ("unzip", "unzip.exe"):
                is_readonly = False
                target_dir = None
                expect_dir = False
                skip_next = False
                for t in rest:
                    if expect_dir:
                        target_dir = t
                        expect_dir = False
                        continue
                    if skip_next:
                        skip_next = False
                        continue
                    if t == "-d":
                        expect_dir = True
                        continue
                    if t.startswith("-d") and len(t) > 2:
                        target_dir = t[2:]
                        continue
                    if t in ("-P", "-O", "-I"):
                        skip_next = True
                        continue
                    if t.startswith("-") and not t.startswith("--") and len(t) > 1:
                        if any(ch in t[1:] for ch in ("l", "t", "Z", "p", "c")):
                            is_readonly = True
                        continue
                if not is_readonly:
                    dest_cand = target_dir if target_dir is not None else (str(seg_cwd) if seg_cwd is not None else None)
                    hit = _match_plugin_dest(dest_cand, seg_cwd)
                    if hit is not None:
                        return "unzip", hit

    return None


def _handle_command_pre_tool_use(
    tool_name: str,
    payload: Dict[str, Any],
    args: Dict[str, Any],
    workspaces: Sequence[Path],
    workspace: Optional[Path],
    effective_cwd: Optional[Path],
) -> Dict[str, Any]:
    def _eval_shell_command_string(raw_cmd_str: str) -> Optional[Dict[str, Any]]:
        joined_top = _join_shell_line_continuations(raw_cmd_str).strip()
        if not joined_top:
            return {"decision": "allow"}
        candidate_cmds: List[Tuple[str, Optional[Path]]] = [(joined_top, effective_cwd)]
        seen_cands: set[Tuple[str, Optional[Path]]] = {(joined_top, effective_cwd)}
        if raw_cmd_str.strip() != joined_top:
            pair = (raw_cmd_str.strip(), effective_cwd)
            candidate_cmds.append(pair)
            seen_cands.add(pair)
        top_segs = _iter_shell_segments_with_cwd(
            joined_top, effective_cwd if effective_cwd is not None else workspace
        )
        for seg, seg_cwd in top_segs:
            for ext_sub in _extract_shell_c_payloads(seg):
                pair = (ext_sub, seg_cwd if seg_cwd is not None else effective_cwd)
                if pair not in seen_cands:
                    candidate_cmds.append(pair)
                    seen_cands.add(pair)
        extracted_seen_texts = {c for c, _ in candidate_cmds}
        for ext_sub in _extract_shell_c_payloads(raw_cmd_str):
            if ext_sub not in extracted_seen_texts:
                pair = (ext_sub, effective_cwd)
                candidate_cmds.append(pair)
                seen_cands.add(pair)
                extracted_seen_texts.add(ext_sub)

        pending_cmd_force_ask: Optional[Dict[str, Any]] = None
        for sub_cmd, sub_cwd in candidate_cmds:
            cur_cwd = sub_cwd if sub_cwd is not None else effective_cwd
            admin_variants = _normalize_governance_globs(sub_cmd, admin_variants=True)
            masked_cmd = admin_variants[0]

            trusted_scrubbed = _SkillAndCredShellGuard.scrub_trusted_skill_script_heredoc_invocations(
                sub_cmd, workspaces=workspaces
            )
            if (
                any(_GUARD_ADMIN_RE.search(v) for v in admin_variants)
                or _GUARD_INLINE_PY_RE.search(trusted_scrubbed)
            ):
                return {
                    "decision": "deny",
                    "reason": (
                        "[Harness Governance Shield] Guard administration commands (`plumb-guard unlock`, "
                        "`rebaseline`, `test-boundary snapshot`, `--authorize`, `snapshot restore/prune`, `porter stage`, `porter import --force`, "
                        "`env policy/add/remove`, `startup enable/disable`, `notify disable`, `doctor --fix/--recover`, `init`, or Guard root env overrides) are reserved exclusively "
                        "for the human operator (GEMINI.md Rule 12). You may only run `plumb-guard request-unlock` "
                        "or read-only status/verify/`--dry-run` commands."
                    ),
                }

            if any(_INSTALL_PY_RE.search(v) for v in admin_variants):
                return {
                    "decision": "deny",
                    "reason": (
                        "[Harness Governance Shield] Running `install.py` (without `--dry-run`) is reserved "
                        "for the human operator (GEMINI.md Rule 12)."
                    ),
                }

            cmd_gov_bases: List[Optional[Path]] = []
            for _cb in (cur_cwd, effective_cwd, workspace, *workspaces):
                if _cb is not None and _cb not in cmd_gov_bases:
                    cmd_gov_bases.append(_cb)
            if not cmd_gov_bases:
                cmd_gov_bases.append(None)
            if _command_mutates_governance(sub_cmd) or any(
                _command_mutates_governance_in_cwd(sub_cmd, _cb) for _cb in cmd_gov_bases
            ):
                return {
                    "decision": "deny",
                    "reason": (
                        "[Harness Governance Shield] Mutating or changing permissions on the governance tree "
                        "(`~/.gemini/config`) or Guard state via shell commands is prohibited (GEMINI.md Rule 12 & Rule 15a)."
                    ),
                }

            if _GIT_HOOK_BYPASS_RE.search(masked_cmd):
                return {
                    "decision": "deny",
                    "reason": (
                        "[Harness Bash Guard] Bypassing repository verification hooks (`--no-verify`, "
                        "`commit -n`, `core.hooksPath`, `HUSKY=0`) is prohibited."
                    ),
                }

            cred_hit = _SkillAndCredShellGuard.detect_credential_access_or_exfil(trusted_scrubbed)
            if cred_hit is not None:
                cred_dec, cred_reason = cred_hit
                if cred_dec == "deny":
                    return {
                        "decision": "deny",
                        "reason": f"[Harness Credential Shield] {cred_reason}",
                    }
                if pending_cmd_force_ask is None:
                    pending_cmd_force_ask = {
                        "decision": "force_ask",
                        "reason": f"[Harness Credential Shield] {cred_reason}",
                    }

            plug_cli_hit = _detect_harness_plugin_cli_mutation(sub_cmd)
            if plug_cli_hit is not None and pending_cmd_force_ask is None:
                plug_verb, plug_pack = plug_cli_hit
                is_h_pack = plug_pack in _HARNESS_PLUGIN_NAMES or plug_pack == "harness-plugin"
                target_desc = (
                    f"harness-managed plugin pack `{plug_pack}`" if is_h_pack else f"plugin `{plug_pack}`"
                )
                pending_cmd_force_ask = {
                    "decision": "force_ask",
                    "reason": _ptu._format_force_ask_reason(
                        f"[Harness Plugin Gate] Official CLI command `agy plugin {plug_verb}` targets "
                        f"{target_desc} (GEMINI.md Rule 12).",
                        what_changes=(
                            f"Runs `agy plugin {plug_verb}` targeting {target_desc}"
                        ),
                        if_approved=(
                            f"Permits `agy plugin {plug_verb}` to modify or install `{plug_pack}` plugin state"
                        ),
                        if_denied=(
                            f"Cancels `agy plugin {plug_verb}` and leaves `{plug_pack}` unchanged"
                        ),
                    ),
                }

            plug_drop_hit = _detect_plugin_directory_drop(sub_cmd, cur_cwd)
            if plug_drop_hit is not None and pending_cmd_force_ask is None:
                drop_op, drop_pack = plug_drop_hit
                pending_cmd_force_ask = {
                    "decision": "force_ask",
                    "reason": _ptu._format_force_ask_reason(
                        f"[Harness Plugin Gate] Shell command `{drop_op}` drops or extracts plugin content into "
                        f"`~/.gemini/config/plugins/{drop_pack}` (GEMINI.md Rule 12).",
                        what_changes=(
                            f"Runs `{drop_op}` into `~/.gemini/config/plugins/{drop_pack}`"
                        ),
                        if_approved=(
                            f"Permits `{drop_op}` to write or extract files into `plugins/{drop_pack}`"
                        ),
                        if_denied=(
                            f"Cancels `{drop_op}` and leaves `plugins/{drop_pack}` unchanged"
                        ),
                    ),
                }

            in_harness_scope = _ptu._workspaces_in_harness_scope(workspaces, cur_cwd)
            cmd_cust_hit = _command_mutates_customization_in_cwd(
                sub_cmd, cur_cwd, workspaces, workspace
            )
            if not cmd_cust_hit:
                ro_cust_sub = (
                    _scrub_verified_readonly_python_invocations(sub_cmd)[0]
                    if "python" in sub_cmd.lower()
                    else sub_cmd
                )
                segs_with_cwd = _iter_shell_segments_with_cwd(
                    ro_cust_sub, cur_cwd if cur_cwd is not None else workspace
                )
                if (
                    segs_with_cwd
                    and all(sc is not None for _, sc in segs_with_cwd)
                    and not re.search(
                        rf"\|\s*{_CMD_WRAPPER_PREFIX}xargs\b|\b(?:ba|z|da|k)?sh\b|\$\(|`",
                        sub_cmd,
                    )
                ):
                    cmd_cust_hit = any(
                        _command_mutates_customization_structure(
                            seg, harness_scope=(_ptu._find_harness_repo_root(sc) is not None)
                        )
                        for seg, sc in segs_with_cwd
                        if sc is not None
                    )
                else:
                    seg_harness_scope = in_harness_scope or any(
                        _ptu._find_harness_repo_root(sc) is not None
                        for _, sc in segs_with_cwd
                        if sc is not None
                    )
                    cmd_cust_hit = _command_mutates_customization_structure(
                        sub_cmd, harness_scope=seg_harness_scope
                    )
            if cmd_cust_hit:
                mod_eval = _ptu._evaluate_customization_model_and_effort(payload)
                if mod_eval is not None:
                    if mod_eval[0] == "deny":
                        return {"decision": "deny", "reason": mod_eval[1]}
                    if pending_cmd_force_ask is None:
                        pending_cmd_force_ask = {"decision": "force_ask", "reason": mod_eval[1]}

            _cm_sub_w, _cm_sub_tgts = _FlightShellClassifier.inspect_code_map_write(_expand_simple_shell_vars(sub_cmd))
            _cm_sub_opaque = _cm_sub_w and (not _cm_sub_tgts or "\x00OPAQUE" in _cm_sub_tgts)
            _cm_hits_tasks = _cm_sub_w and (
                any(
                    t != "\x00OPAQUE"
                    and (
                        t.replace("\\", "/").rsplit("/", 1)[-1].lower() == "tasks.md"
                        or _shell_targets_tasks_md(t)
                    )
                    for t in _cm_sub_tgts
                )
                or (_cm_sub_opaque and _shell_targets_tasks_md(sub_cmd))
            )
            if (_shell_targets_tasks_md(sub_cmd) and _shell_has_unquoted_mutation(sub_cmd)) or _cm_hits_tasks:
                if pending_cmd_force_ask is None:
                    pending_cmd_force_ask = {
                        "decision": "force_ask",
                        "reason": (
                            "[Harness Test Boundary] Mutating `tasks.md` via shell command could alter "
                            "`## Authorized Test Modifications` and requires explicit human confirmation (GEMINI.md Rule 9)."
                        ),
                    }

            unquoted_sub = _unquote_single_tokens(sub_cmd)
            extra_sub_toks = tuple(_extract_shell_path_tokens(sub_cmd))
            sub_variants = ((unquoted_sub, sub_cmd) if "\\" in sub_cmd else (unquoted_sub,)) + extra_sub_toks
            _cm_hits_ws_hooks = _cm_sub_w and (
                any(
                    t != "\x00OPAQUE"
                    and re.search(r"(?:^|[\s/\\'\"=])(?:\.agents?|_agents?)[/\\]hooks\.json\b", t, re.IGNORECASE)
                    for t in _cm_sub_tgts
                )
                or (
                    _cm_sub_opaque
                    and any(
                        re.search(r"(?:^|[\s/\\'\"=])(?:\.agents?|_agents?)[/\\]hooks\.json\b", sv, re.IGNORECASE)
                        for sv in sub_variants
                    )
                )
            )
            if (
                (
                    any(
                        re.search(r"(?:^|[\s/\\'\"=])(?:\.agents?|_agents?)[/\\]hooks\.json\b", sv, re.IGNORECASE)
                        for sv in sub_variants
                    )
                    and _shell_has_unquoted_mutation(sub_cmd)
                )
                or _cm_hits_ws_hooks
            ) and pending_cmd_force_ask is None:
                pending_cmd_force_ask = {
                    "decision": "force_ask",
                    "reason": (
                        "[Harness Governance Shield] Modifying workspace `.agents/hooks.json` via shell command "
                        "can shadow or disable global `harness-gate` / `upstream-watchdog` lifecycle hooks and "
                        "requires explicit human confirmation (GEMINI.md Rule 12 & Rule 15a)."
                    ),
                }

            if pending_cmd_force_ask is None and (_shell_has_unquoted_mutation(sub_cmd) or _cm_sub_w):
                _expanded_mcp = _normalize_shell_paths(_expand_simple_shell_vars(unquoted_sub))
                _mcp_tgt_pool = (
                    [t for t in _cm_sub_tgts if t and t != "\x00OPAQUE"]
                    if (_cm_sub_w and not _shell_has_unquoted_mutation(sub_cmd) and not _cm_sub_opaque)
                    else list(extra_sub_toks) + [t for t in _cm_sub_tgts if t and t != "\x00OPAQUE"]
                )
                _extra_mcp_tgts = [
                    _normalize_shell_paths(_expand_simple_shell_vars(t))
                    for t in _mcp_tgt_pool
                    if t
                ]
                _mcp_haystack = (
                    " ".join(_extra_mcp_tgts)
                    if (_cm_sub_w and not _shell_has_unquoted_mutation(sub_cmd) and not _cm_sub_opaque)
                    else (_expanded_mcp + " " + " ".join(_extra_mcp_tgts))
                ).lower()
                if any(
                    tok in _mcp_haystack
                    for tok in ("mcp", "claude", "gemini", "codex", "zed", "opencode", "cline", "settings", "config.toml")
                ):
                    from porter.mcp_audit import shell_segment_targets_agent_config

                    _cur_cwd_str = str(cur_cwd) if cur_cwd is not None else ""
                    if _cm_sub_w and not _shell_has_unquoted_mutation(sub_cmd) and not _cm_sub_opaque:
                        _hit_agent_cfg = any(
                            shell_segment_targets_agent_config(f"touch {t}", _cur_cwd_str)
                            for t in _extra_mcp_tgts
                        )
                    else:
                        _mcp_segs = _iter_shell_segments_with_cwd(
                            _expanded_mcp, cur_cwd if cur_cwd is not None else workspace
                        )
                        _hit_agent_cfg = (
                            any(
                                shell_segment_targets_agent_config(seg, str(seg_cwd) if seg_cwd is not None else "")
                                for seg, seg_cwd in _mcp_segs
                            )
                            or shell_segment_targets_agent_config(_expanded_mcp, _cur_cwd_str)
                            or any(
                                shell_segment_targets_agent_config(f"touch {t}", _cur_cwd_str)
                                for t in _extra_mcp_tgts
                            )
                        )
                    if _hit_agent_cfg:
                        pending_cmd_force_ask = {
                            "decision": "force_ask",
                            "reason": (
                                "[Harness MCP Config Shield] Modifying an agent/MCP configuration file via shell command "
                                "bypasses structured secret and package-pinning inspection and requires explicit human "
                                "confirmation (GEMINI.md Rule 12)."
                            ),
                        }

            for pattern, reason in _DESTRUCTIVE_CMD_PATTERNS:
                if any(pattern.search(sv) for sv in sub_variants):
                    if pending_cmd_force_ask is None:
                        pending_cmd_force_ask = {
                            "decision": "force_ask",
                            "reason": f"[Harness Bash Guard] {reason}",
                        }
                    break

            destr_extra = _SkillAndCredShellGuard.detect_destructive_git_rm_or_xargs(trusted_scrubbed)
            if destr_extra and pending_cmd_force_ask is None:
                pending_cmd_force_ask = {
                    "decision": "force_ask",
                    "reason": f"[Harness Bash Guard] {destr_extra}",
                }

            active_art_dir = _ptu._active_artifact_dir(payload)
            out_ws_msg = _detect_out_of_workspace_rm_or_mv(
                unquoted_sub, workspaces, effective_cwd, artifact_dir=active_art_dir
            )
            if out_ws_msg is None and "\\" in sub_cmd:
                out_ws_msg = _detect_out_of_workspace_rm_or_mv(
                    sub_cmd, workspaces, effective_cwd, artifact_dir=active_art_dir
                )
            if out_ws_msg and pending_cmd_force_ask is None:
                pending_cmd_force_ask = {
                    "decision": "force_ask",
                    "reason": f"[Harness Bash Guard] {out_ws_msg}",
                }

            unpinned_msg = _detect_unpinned_package_exec(unquoted_sub)
            if unpinned_msg and pending_cmd_force_ask is None:
                pending_cmd_force_ask = {
                    "decision": "force_ask",
                    "reason": f"[Harness Bash Guard] {unpinned_msg}",
                }

            if _TERMINAL_INJECTION_RE.search(_blank_quoted_spans(sub_cmd)) and pending_cmd_force_ask is None:
                pending_cmd_force_ask = {
                    "decision": "force_ask",
                    "reason": (
                        "[Harness Bash Guard] Injecting keystrokes or buffers into a terminal multiplexer "
                        "(`tmux send-keys`/`paste-buffer`, `screen -X stuff`, `zellij write-chars`) runs commands "
                        "outside `PreToolUse` inspection and requires explicit human confirmation (GEMINI.md Rule 12)."
                    ),
                }

            ext_res = _inspect_external_script_command(sub_cmd, workspaces, effective_cwd)
            if ext_res is not None:
                if ext_res.get("decision") == "deny":
                    return ext_res
                if pending_cmd_force_ask is None:
                    pending_cmd_force_ask = ext_res

        return pending_cmd_force_ask

    raw_chunk = ""
    if tool_name == "manage_task":
        action = str(args.get("Action") or args.get("action") or "").strip().lower()
        if action == "send_input":
            raw_chunk = str(args.get("Input") if args.get("Input") is not None else (args.get("input") or ""))
        else:
            return {"decision": "allow"}
    elif tool_name == "send_command_input":
        raw_chunk = str(
            args.get("Input")
            if args.get("Input") is not None
            else (
                args.get("input")
                if args.get("input") is not None
                else (args.get("CommandLine") if args.get("CommandLine") is not None else (args.get("command") or ""))
            )
        )
    else:
        cmd = str(
            args.get("CommandLine") or args.get("command") or args.get("cmd") or args.get("command_line") or ""
        ).strip()
        if not cmd:
            return {"decision": "allow"}
        cmd_res = _eval_shell_command_string(cmd)
        if cmd_res is not None:
            return cmd_res
        if _FlightShellClassifier.should_record_flight_write(cmd, workspace=effective_cwd or workspace):
            for cmd_ws in _FlightShellClassifier.resolve_target_workspaces(cmd, workspaces, workspace, effective_cwd):
                _ptu._record_flight_pre_write(payload, cmd_ws, tool_name, f"<shell:{tool_name}>")
        return {"decision": "allow"}

    buf_key = _cmd_input_buffer_key(payload, args)
    buf_file = _ptu.state_dir() / "cmd_input_buffers.json"
    try:
        with file_lock(buf_file, timeout=HOOK_LOCK_TIMEOUT):
            buf_ok, data = _read_ledger_checked(buf_file)
            if not buf_ok:
                cmd_res = _eval_shell_command_string(raw_chunk)
                if cmd_res is not None:
                    return cmd_res
                return {
                    "decision": "force_ask",
                    "reason": (
                        "[Harness Bash Guard] Interactive input buffer state (`cmd_input_buffers.json`) was "
                        "corrupt and quarantined; human confirmation required."
                    ),
                }
            if not isinstance(data, dict):
                data = {}
            prev_prefix = data.get(buf_key) if isinstance(data.get(buf_key), str) else ""
            combined_interactive = prev_prefix + raw_chunk
            if not combined_interactive.strip():
                return {"decision": "allow"}
            cmd_res = _eval_shell_command_string(combined_interactive)
            if cmd_res is not None:
                return cmd_res
            trailing = _compute_trailing_cmd_buffer(combined_interactive)
            if trailing:
                data[buf_key] = trailing
                if len(data) > 64:
                    oldest_key = next(iter(data))
                    if oldest_key != buf_key:
                        data.pop(oldest_key, None)
            else:
                data.pop(buf_key, None)
            atomic_write_json(buf_file, data)
            if _FlightShellClassifier.should_record_flight_write(combined_interactive, workspace=effective_cwd or workspace):
                for cmd_ws in _FlightShellClassifier.resolve_target_workspaces(
                    combined_interactive, workspaces, workspace, effective_cwd
                ):
                    _ptu._record_flight_pre_write(payload, cmd_ws, tool_name, f"<shell:{tool_name}>")
    except (OSError, TimeoutError):
        cmd_res = _eval_shell_command_string(raw_chunk)
        if cmd_res is not None:
            return cmd_res
        return {
            "decision": "force_ask",
            "reason": "[Harness Bash Guard] Interactive input buffer lock unavailable; human confirmation required.",
        }
    return {"decision": "allow"}



def _handle_workflow_pre_tool_use(
    payload: Dict[str, Any],
    args: Dict[str, Any],
    workspaces: Sequence[Path],
    workspace: Optional[Path],
    effective_cwd: Optional[Path],
) -> Dict[str, Any]:
    script_sources, arg_strings, workflow_cwd, script_paths_meta, err_reason = _extract_workflow_sources_ex(
        args, effective_cwd if effective_cwd is not None else workspace
    )
    if err_reason:
        return {"decision": "deny", "reason": err_reason}
    if workflow_cwd is not None and _ptu._targets_governance_dir(str(workflow_cwd)):
        return {
            "decision": "deny",
            "reason": (
                f"[Harness Governance Shield] Executing `run_workflow` with `Cwd` inside a protected "
                f"governance tree (`{workflow_cwd}`) is prohibited (GEMINI.md Rule 12 & Rule 15a)."
            ),
        }
    for arg_text in arg_strings:
        masked_arg = _mask_quoted_operators(arg_text)
        if _GUARD_ADMIN_RE.search(masked_arg) or _GUARD_INLINE_PY_RE.search(arg_text):
            return {
                "decision": "deny",
                "reason": (
                    "[Harness Workflow Shield] Human-only `plumb-guard` administration commands are "
                    "prohibited inside `run_workflow` `Args` (GEMINI.md Rule 12)."
                ),
            }
        if _WORKFLOW_INSTALL_EXEC_RE.search(masked_arg):
            return {
                "decision": "deny",
                "reason": (
                    "[Harness Workflow Shield] Executing `install.py` inside `run_workflow` `Args` is "
                    "prohibited (GEMINI.md Rule 12)."
                ),
            }
        if _GIT_HOOK_BYPASS_RE.search(masked_arg):
            return {
                "decision": "deny",
                "reason": (
                    "[Harness Workflow Shield] Git hook bypass flags (`--no-verify`, `commit -n`, "
                    "`core.hooksPath`, `HUSKY=0`) are prohibited inside `run_workflow` `Args`."
                ),
            }
    pending_flight_writes: List[Tuple[str, str]] = []
    pending_force_ask: Optional[Dict[str, Any]] = None
    swarm_overlay: Dict[str, Any] = {}
    pending_swarm_ops: List[Dict[str, Any]] = []
    active_art_dir = _ptu._active_artifact_dir(payload)
    active_scratch_dir = (active_art_dir / "scratch") if active_art_dir is not None else None
    for sp_path, sp_mode in script_paths_meta:
        in_ws = any(_ptu._is_path_strictly_within_dir(str(sp_path), ws) for ws in workspaces)
        in_active_scratch = (
            active_scratch_dir is not None
            and _ptu._is_path_strictly_within_dir(str(sp_path), active_scratch_dir)
        )
        if (
            (os.name != "nt" and bool(sp_mode & stat.S_IWOTH))
            or (workspaces and not in_ws and not in_active_scratch)
            or (not workspaces and not in_active_scratch and (sp_mode & 0o222))
        ):
            pending_force_ask = {
                "decision": "force_ask",
                "reason": (
                    f"[Harness Workflow Shield] `run_workflow` `ScriptPath` (`{sp_path}`) resides outside "
                    "the active workspace and conversation `scratch/` directory or is world-writable "
                    "(TOCTOU risk); explicit human confirmation is required (GEMINI.md Rule 12 & Rule 15e)."
                ),
            }
            break
    wf_owner_ws = (
        _ptu._workspace_for_target(str(workflow_cwd), workspaces, fallback=workspace)
        if workflow_cwd is not None
        else workspace
    )
    for src in script_sources:
        res, fw = _ptu._inspect_workflow_script(
            src,
            arg_strings,
            payload,
            wf_owner_ws,
            workflow_cwd=workflow_cwd,
            swarm_overlay=swarm_overlay,
            pending_swarm_ops=pending_swarm_ops,
        )
        if res.get("decision") == "deny":
            return res
        if res.get("decision") == "force_ask" and pending_force_ask is None:
            pending_force_ask = res
        pending_flight_writes.extend(fw)
    if pending_swarm_ops:
        if bool(payload.get("_workflowDryCheck")) and isinstance(payload.get("_pendingSwarmOps"), list):
            payload["_pendingSwarmOps"].extend(pending_swarm_ops)
        elif not bool(payload.get("_workflowDryCheck")):
            from ._swarm_guard import _batch_update_swarm_workers_ledger as _default_batch_swarm
            if not _facade_attr("_batch_update_swarm_workers_ledger", _default_batch_swarm)(pending_swarm_ops):
                flush_err = "[Harness Swarm Guard] Failed to persist `run_workflow` swarm worker ledger; confirm execution."
                if pending_force_ask is None:
                    pending_force_ask = {
                        "decision": "force_ask",
                        "reason": flush_err,
                    }
                elif flush_err not in str(pending_force_ask.get("reason") or ""):
                    pending_force_ask = {
                        "decision": "force_ask",
                        "reason": f"{pending_force_ask.get('reason')} ({flush_err})",
                    }
    if pending_force_ask is not None:
        return pending_force_ask
    for inner_tool, target in pending_flight_writes:
        fw_ws = _ptu._workspace_for_target(target, workspaces, fallback=wf_owner_ws)
        _ptu._record_flight_pre_write(payload, fw_ws, inner_tool, target)
    return {"decision": "allow"}

