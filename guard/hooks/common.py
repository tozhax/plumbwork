"""
guard/hooks/common.py — Shared primitives and dynamic facade collaborator proxies (ADR-0008).
Part of Plumbwork (https://github.com/tozhax/plumbwork)
Zero external dependencies: uses strictly the Python standard library.
"""

from __future__ import annotations

import bisect
import hashlib
import json as _stdlib_json
import os
import re
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from guard.paths import (
    HOOK_LOCK_TIMEOUT,
    CorruptStateError,
    atomic_write_json as _default_atomic_write_json,
    config_dir as _default_config_dir,
    configured_config_dir as _default_configured_config_dir,
    data_dir as _default_data_dir,
    file_lock as _default_file_lock,
    is_within,
    move_aside,
    read_json,
    read_json_strict,
    state_dir as _default_state_dir,
)

from . import _ACTIVE_FACADE

_DEFAULT_REPO_ROOT = Path(__file__).resolve().parents[2]

# Lightweight hot-path mirrors of guard/plugins.py (verified in scripts/meta_audit.py Pass 5)
# so PreInvocation and PreToolUse avoid importing xml/zipfile/porter.frontmatter (~120 ms).
_PLUGIN_SKILL_TO_PACK: Dict[str, str] = {
    "ui-refinery": "ui-refinery",
    "vibecoder": "ui-refinery",
    "rustify": "rust-suite",
    "rust-harden": "rust-suite",
    "media-studio": "media-studio",
    "game-engineering": "game-engineering",
    "game-director": "game-engineering",
}
_HARNESS_PLUGIN_NAMES = frozenset(_PLUGIN_SKILL_TO_PACK.values())


def _facade() -> Any:
    """Resolve the active facade module (`_ACTIVE_FACADE` ContextVar first, else `guard.agy_hooks`)."""
    active = _ACTIVE_FACADE.get()
    if active is not None:
        return active
    return sys.modules.get("guard.agy_hooks")


def _facade_attr(attr_name: str, default: Any) -> Any:
    """Resolve `attr_name` on `_facade()` without swallowing lazy submodule `AttributeError`s."""
    fac = _facade()
    if fac is None:
        return default
    fac_dict = getattr(fac, "_globals", None)
    if not isinstance(fac_dict, dict):
        fac_dict = getattr(fac, "__dict__", None)
    if isinstance(fac_dict, dict):
        if attr_name in fac_dict:
            return fac_dict[attr_name]
        sym_map = fac_dict.get("_SYMBOL_TO_SUBMODULE")
        if isinstance(sym_map, dict) and attr_name in sym_map:
            return getattr(fac, attr_name)
        return default
    return getattr(fac, attr_name, default)


def _repo_root() -> Path:
    fac = _facade()
    if fac is None:
        return _DEFAULT_REPO_ROOT
    repo_val = _facade_attr("REPO_ROOT", None)
    init_repo = _facade_attr("_INIT_REPO_ROOT", None)
    if repo_val is not None and (init_repo is None or Path(repo_val) != Path(init_repo)):
        return Path(repo_val)
    file_val = _facade_attr("__file__", None)
    init_file = _facade_attr("_INIT_FILE", None)
    if isinstance(file_val, (str, Path)) and init_file is not None and str(file_val) != str(init_file):
        return Path(file_val).resolve().parent.parent
    return Path(repo_val) if repo_val is not None else (Path(init_repo) if init_repo is not None else _DEFAULT_REPO_ROOT)


class _FacadeModuleProxy:
    """Forwards attribute lookups (`json.loads`, `subprocess.run`) through `_facade()`."""

    def __init__(self, attr_name: str, fallback: Any = None, fallback_module: Optional[str] = None) -> None:
        self._attr_name = attr_name
        self._fallback = fallback
        self._fallback_module = fallback_module

    def __getattr__(self, name: str) -> Any:
        target = _facade_attr(self._attr_name, None)
        if target is None:
            if self._fallback is None and self._fallback_module:
                self._fallback = __import__(self._fallback_module)
            target = self._fallback
        return getattr(target, name)


json: Any = _FacadeModuleProxy("json", _stdlib_json)
subprocess: Any = _FacadeModuleProxy("subprocess", None, "subprocess")


def atomic_write_json(*args: Any, **kwargs: Any) -> Any:
    return _facade_attr("atomic_write_json", _default_atomic_write_json)(*args, **kwargs)


def config_dir(*args: Any, **kwargs: Any) -> Path:
    return _facade_attr("config_dir", _default_config_dir)(*args, **kwargs)


def configured_config_dir(*args: Any, **kwargs: Any) -> Path:
    return _facade_attr("configured_config_dir", _default_configured_config_dir)(*args, **kwargs)


def data_dir(*args: Any, **kwargs: Any) -> Path:
    return _facade_attr("data_dir", _default_data_dir)(*args, **kwargs)


def state_dir(*args: Any, **kwargs: Any) -> Path:
    return _facade_attr("state_dir", _default_state_dir)(*args, **kwargs)


def file_lock(*args: Any, **kwargs: Any) -> Any:
    return _facade_attr("file_lock", _default_file_lock)(*args, **kwargs)


MAX_HINTS = 2

MAX_EXPLICIT_HINTS = 4

MAX_CONTEXT_SIGNALS = 2

MAX_STRIKES = 3

MIN_PROMPT_CHARS = 15

REHINT_TURN_GAP = 8

CONTINUATION_WORDS = frozenset({
    "devam",
    "devam et",
    "evet",
    "hayır",
    "hayir",
    "tamam",
    "peki",
    "olur",
    "ok",
    "okay",
    "yes",
    "no",
    "proceed",
    "continue",
    "go ahead",
    "uygula",
    "başla",
    "basla",
    "onaylıyorum",
    "onayliyorum",
})

class _LazyRegex:
    """Delays compilation of non-Pass-7 regexes until first match/search/sub/finditer call.

    Optional `any_tokens` supplies a tuple of ASCII literal substrings such that every possible
    match of `pattern` MUST contain at least one token (case-insensitive when `re.IGNORECASE`
    or inline `(?i` is present). Before `pattern` is compiled, lookup/transform methods
    short-circuit without compiling when none of the tokens appear. Non-ASCII inputs under
    case-insensitive matching bypass the prefilter fail-closed (for example, Unicode
    `re.IGNORECASE` folds Turkish dotless `\\u0131` to `i` while `str.casefold()` does not).
    """

    __slots__ = ("_pattern", "_flags", "_compiled", "_any_tokens", "_ignorecase")

    @staticmethod
    def _has_inline_ignorecase(pattern: Any) -> bool:
        if not isinstance(pattern, str):
            return False
        idx = pattern.find("(?")
        n = len(pattern)
        while idx != -1:
            j = idx + 2
            while j < n and pattern[j] in "aiLmsux":
                if pattern[j] == "i":
                    return True
                j += 1
            idx = pattern.find("(?", idx + 2)
        return False

    def __init__(
        self,
        pattern: str,
        flags: int = 0,
        *,
        any_tokens: Optional[Tuple[str, ...]] = None,
    ) -> None:
        self._pattern = pattern
        self._flags = flags
        self._compiled: Optional[re.Pattern[str]] = None
        self._ignorecase = bool(flags & re.IGNORECASE) or self._has_inline_ignorecase(pattern)
        if any_tokens is not None:
            if isinstance(any_tokens, (str, bytes)):
                raise TypeError("any_tokens must be a tuple of str literals, not a bare str/bytes")
            tokens = tuple(any_tokens)
            if not all(isinstance(t, str) and t for t in tokens):
                raise TypeError("any_tokens entries must be non-empty str literals")
        else:
            tokens = ()
        if tokens and (not self._ignorecase or all(t.isascii() for t in tokens)):
            self._any_tokens: Optional[Tuple[str, ...]] = tuple(
                t.lower() if self._ignorecase else t for t in tokens
            )
        else:
            self._any_tokens = None

    def _may_match(self, string: Any) -> bool:
        if self._compiled is not None or self._any_tokens is None or not isinstance(string, str):
            return True
        if self._ignorecase:
            if not string.isascii():
                return True
            haystack = string.lower()
        else:
            haystack = string
        return any(tok in haystack for tok in self._any_tokens)

    def _get(self) -> re.Pattern[str]:
        if self._compiled is None:
            self._compiled = re.compile(self._pattern, self._flags)
        return self._compiled

    def search(self, string: str, pos: int = 0, endpos: int = sys.maxsize) -> Optional[re.Match[str]]:
        if not self._may_match(string):
            return None
        return self._get().search(string, pos, endpos)

    def match(self, string: str, pos: int = 0, endpos: int = sys.maxsize) -> Optional[re.Match[str]]:
        if not self._may_match(string):
            return None
        return self._get().match(string, pos, endpos)

    def fullmatch(self, string: str, pos: int = 0, endpos: int = sys.maxsize) -> Optional[re.Match[str]]:
        if not self._may_match(string):
            return None
        return self._get().fullmatch(string, pos, endpos)

    def finditer(self, string: str, pos: int = 0, endpos: int = sys.maxsize) -> Iterator[re.Match[str]]:
        if not self._may_match(string):
            return iter(())
        return self._get().finditer(string, pos, endpos)

    def findall(self, string: str, pos: int = 0, endpos: int = sys.maxsize) -> List[Any]:
        if not self._may_match(string):
            return []
        return self._get().findall(string, pos, endpos)

    def sub(self, repl: Any, string: str, count: int = 0) -> str:
        if not self._may_match(string):
            return string
        return self._get().sub(repl, string, count)

    def subn(self, repl: Any, string: str, count: int = 0) -> Tuple[str, int]:
        if not self._may_match(string):
            return (string, 0)
        return self._get().subn(repl, string, count)

    def split(self, string: str, maxsplit: int = 0) -> List[Any]:
        if not self._may_match(string):
            return [string]
        return self._get().split(string, maxsplit)

    @property
    def pattern(self) -> str:
        return self._pattern

    @property
    def flags(self) -> int:
        return self._get().flags

    @property
    def groups(self) -> int:
        return self._get().groups

    @property
    def groupindex(self) -> Any:
        return self._get().groupindex


class _FenceStripper(_LazyRegex):
    """Linear-time fenced-code stripper preserving `_LazyRegex` API/flags parity (fixes O(N^2) backreference ReDoS)."""

    def sub(self, repl: Any, string: str, count: int = 0) -> str:
        if not isinstance(repl, str) or count != 0:
            return super().sub(repl, string, count)
        if not string or ("```" not in string and "~~~" not in string):
            return string
        lines = string.split("\n")
        if len(lines) < 2:
            return string
        openers: Dict[int, Tuple[str, int]] = {}
        closers: Dict[Tuple[str, int], List[int]] = {}
        for idx, line in enumerate(lines):
            n_line = len(line)
            if n_line < 3:
                continue
            i = 0
            while i < 3 and i < n_line and line[i] in (" ", "\t"):
                i += 1
            if i >= n_line:
                continue
            ch = line[i]
            if ch not in ("`", "~"):
                continue
            j = i
            while j < n_line and line[j] == ch:
                j += 1
            run_len = j - i
            if run_len < 3:
                continue
            key = (ch, run_len)
            openers[idx] = key
            if line[j:].strip(" \t") == "":
                closers.setdefault(key, []).append(idx)
        if not closers:
            return string
        out: List[str] = []
        n_lines = len(lines)
        idx = 0
        while idx < n_lines:
            key = openers.get(idx)
            if key is not None:
                cands = closers.get(key)
                if cands:
                    pos = bisect.bisect_right(cands, idx)
                    if pos < len(cands):
                        out.append(repl)
                        idx = cands[pos] + 1
                        continue
            out.append(lines[idx])
            idx += 1
        return "\n".join(out)


_FENCE_RE = _FenceStripper(r"(?ms)^[ \t]{0,3}(`{3,}(?!`)|~{3,}(?!~)).*?^[ \t]{0,3}\1[ \t]*$")


def _strip_html_comments(text: str, repl: str = " ") -> str:
    """Linear-time HTML comment stripper (`<!-- ... -->`) avoiding O(N^2) regex backtracking on unclosed openers."""
    if not text or "<!--" not in text:
        return text
    out: List[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        start = text.find("<!--", pos)
        if start == -1:
            out.append(text[pos:])
            break
        end = text.find("-->", start + 4)
        if end == -1:
            out.append(text[pos:])
            break
        out.append(text[pos:start])
        if repl:
            out.append(repl)
        pos = end + 3
    return "".join(out)


def _put_bounded_lru(ledger: Dict[str, Any], key: str, value: Any, max_entries: int = 50) -> None:
    """Upserts `key` as the most-recent entry in `ledger` and evicts oldest entries beyond `max_entries`."""
    ledger.pop(key, None)
    ledger[key] = value
    while len(ledger) > max_entries:
        del ledger[next(iter(ledger))]

_PASTED_RE = _LazyRegex(r"(?s)<pasted_content\b[^<>]*>.*?</pasted_content[^<>]*>")

_INLINE_CODE_RE = _LazyRegex(r"`[^`\n]+`")

_INLINE_TAG_CODE_RE = _LazyRegex(r"`[^`\n]*[<>][^`\n]*`")

_USER_REQUEST_TAG_RE = _LazyRegex(r"(?is)<user_request\b[^<>]*>(.*?)</user_request\b[^<>]*>")

_SLASH_PRE = r"(?=[/\$])(?:^|(?<=[\s(\[\"'«“]))"

_SLASH_POST = r"(?=$|[\s,!?;:)\]>\"'»”]|\.(?![A-Za-z0-9_]))"

_PATH_WORD_PRE = r"(?=[\w.$])(?<![/\w\\-])(?<!(?<!\.\.)\.)"

_PATH_WORD_POST = r"(?![/\w\\-])(?!\.[A-Za-z0-9_])"

_EXPLICIT_CMD_TOKEN_RE = _LazyRegex(
    rf"{_SLASH_PRE}[/\$][a-zA-Z][a-zA-Z0-9_-]{{1,63}}{_SLASH_POST}"
)

_VIABLE_HINT_TOKEN_RE = _LazyRegex(r"(?=[\w.$])(?<![/\w\\-])")

def _conversation_id(payload: Dict[str, Any]) -> str:
    for key in (
        "conversationId",
        "conversation_id",
        "sessionId",
        "session_id",
        "trajectoryId",
        "trajectory_id",
        "cascadeId",
        "cascade_id",
    ):
        val = payload.get(key)
        if isinstance(val, (str, int)) and not isinstance(val, bool):
            text = str(val).strip()
            if text:
                return text
    return "default"

def _safe_int(val: Any, default: int = 0) -> int:
    """Parses an integer safely while rejecting booleans, NaN/Inf, and malformed strings."""
    if isinstance(val, bool) or val is None:
        return default
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        try:
            return int(val)
        except (ValueError, OverflowError):
            return default
    if isinstance(val, str):
        stripped = val.strip()
        if not stripped:
            return default
        try:
            return int(stripped)
        except ValueError:
            return default
    return default

def _strip_non_user_prose(text: str, *, strip_inline_code: bool = True) -> str:
    """Removes pasted blocks, fenced code blocks, and optionally inline code from user text before matching."""
    cleaned = _PASTED_RE.sub(" ", text or "")
    cleaned = _FENCE_RE.sub(" ", cleaned)
    if strip_inline_code:
        cleaned = _INLINE_CODE_RE.sub(" ", cleaned)
    return cleaned

def _extract_user_request_prose(raw_prompt: str) -> str:
    """Strips pasted/fenced/inline-code blocks before extracting `<USER_REQUEST>` user prose."""
    sanitized = _strip_non_user_prose(raw_prompt or "", strip_inline_code=True)
    blocks = _USER_REQUEST_TAG_RE.findall(sanitized)
    return _strip_non_user_prose("\n".join(blocks), strip_inline_code=True) if blocks else sanitized


def _extract_user_request_with_inline(raw_prompt: str) -> str:
    """Strips pasted/fenced blocks while preserving inline backticks for turn-equality comparison."""
    sanitized = _strip_non_user_prose(raw_prompt or "", strip_inline_code=False)
    if "<user_request" not in sanitized.lower():
        return sanitized
    masked = _INLINE_CODE_RE.sub(
        lambda m: " "
        if (("<" in m.group(0) or ">" in m.group(0)) and "user_request" in m.group(0).lower())
        else m.group(0),
        sanitized,
    )
    blocks = _USER_REQUEST_TAG_RE.findall(masked)
    return _strip_non_user_prose("\n".join(blocks), strip_inline_code=False) if blocks else sanitized


_CONV_ID_FALLBACK_RE = _LazyRegex(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _resolve_transcript_path(payload: Dict[str, Any]) -> Optional[Path]:
    """Resolves a regular non-symlink transcript JSONL path from payload or active conversation brain dir."""
    transcript = payload.get("transcriptPath") or payload.get("transcript_path")
    if isinstance(transcript, str) and transcript.strip():
        raw_tx = transcript.strip()
        if "\x00" in raw_tx:
            return None
        try:
            cand = Path(raw_tx).expanduser()
            if not cand.is_symlink() and cand.is_file():
                if cand.name == "transcript.jsonl":
                    full_sib = cand.with_name("transcript_full.jsonl")
                    try:
                        if (
                            not full_sib.is_symlink()
                            and full_sib.is_file()
                            and full_sib.resolve().parent == cand.resolve().parent
                        ):
                            st_full = full_sib.stat()
                            st_cand = cand.stat()
                            if (
                                st_full.st_size > 0
                                and st_full.st_size >= st_cand.st_size
                                and st_full.st_mtime >= st_cand.st_mtime
                            ):
                                return full_sib
                    except (OSError, RuntimeError, ValueError):
                        pass
                return cand
        except (OSError, RuntimeError, ValueError):
            return None
        return None
    conv_id = _conversation_id(payload)
    if conv_id and conv_id != "default" and "\x00" not in conv_id and _CONV_ID_FALLBACK_RE.match(conv_id):
        try:
            brain_root = Path.home() / ".gemini" / "antigravity" / "brain"
            logs_dir = brain_root / conv_id / ".system_generated" / "logs"
            resolved_brain = brain_root.resolve()
        except (OSError, RuntimeError, ValueError):
            return None
        cand_stats: Dict[str, Tuple[Path, os.stat_result]] = {}
        for fname in ("transcript_full.jsonl", "transcript.jsonl"):
            fallback = logs_dir / fname
            try:
                if (
                    not fallback.is_symlink()
                    and fallback.is_file()
                    and is_within(fallback.resolve(), resolved_brain)
                ):
                    cand_stats[fname] = (fallback, fallback.stat())
            except (OSError, RuntimeError, ValueError):
                continue
        full_info = cand_stats.get("transcript_full.jsonl")
        compact_info = cand_stats.get("transcript.jsonl")
        if full_info and compact_info:
            full_p, st_full = full_info
            compact_p, st_compact = compact_info
            if (
                st_full.st_size > 0
                and st_full.st_size >= st_compact.st_size
                and st_full.st_mtime >= st_compact.st_mtime
            ):
                return full_p
            if st_compact.st_size > 0:
                return compact_p
            return full_p
        if full_info:
            return full_info[0]
        if compact_info:
            return compact_info[0]
    return None


def _scan_transcript_turn_window(
    tx_path: Path, explicit_step: int, max_scan_bytes: int
) -> Tuple[str, Optional[int], int, int, bool]:
    trailing_non_user = 0
    latest_text = ""
    latest_entry_step: Optional[int] = None
    user_input_count = 0
    found_user = False

    for entry in _iter_jsonl_tail_entries(tx_path, max_scan_bytes=max_scan_bytes):
        step_type = str(entry.get("type", "")).upper()
        source = str(entry.get("source", "")).upper()
        if step_type == "USER_INPUT" or source == "USER_EXPLICIT":
            user_input_count += 1
            if not found_user:
                found_user = True
                content = entry.get("content")
                if isinstance(content, str) and content.strip():
                    latest_text = content.strip()[:131072]
                raw_entry_step = entry.get("step_index")
                if raw_entry_step is None:
                    raw_entry_step = entry.get("stepIdx")
                if raw_entry_step is not None:
                    latest_entry_step = max(0, _safe_int(raw_entry_step, default=explicit_step))
        elif not found_user:
            trailing_non_user += 1
    return latest_text, latest_entry_step, user_input_count, trailing_non_user, found_user


def _inspect_transcript_turn_state_ex(payload: Dict[str, Any]) -> Tuple[str, int, bool, bool, bool]:
    """
    Inspects up to 128 KB (widening to 2 MiB on heavy mid-turn output) at the tail of `transcript.jsonl`:
      `(latest_user_text, resolved_step_idx, is_mid_turn_continuation, has_transcript, ends_with_user_input)`.
    `is_mid_turn_continuation` is True when `>= 1` non-`USER_INPUT` entries follow the latest `USER_INPUT`.
    `ends_with_user_input` is True strictly when `transcript.jsonl` contains a `USER_INPUT` entry with
    zero trailing non-user entries after it (anchoring new-turn detection independent of `invocationNum`).
    """
    step_raw = payload.get("stepIdx")
    if step_raw is None:
        step_raw = payload.get("initialNumSteps")
    explicit_step = max(0, _safe_int(step_raw, default=0))

    tx_path = _resolve_transcript_path(payload)
    if tx_path is None:
        return "", explicit_step, False, False, False

    latest_text, latest_entry_step, user_input_count, trailing_non_user, found_user = (
        _scan_transcript_turn_window(tx_path, explicit_step, max_scan_bytes=131072)
    )
    if not found_user:
        try:
            tx_size = tx_path.stat().st_size
        except OSError:
            tx_size = 0
        if trailing_non_user > 0 or tx_size > 131072:
            latest_text, latest_entry_step, user_input_count, trailing_non_user, found_user = (
                _scan_transcript_turn_window(tx_path, explicit_step, max_scan_bytes=2 * 1024 * 1024)
            )

    if not found_user:
        return "", explicit_step, trailing_non_user > 0, True, False

    explicit_prompt = ""
    for key in ("lastUserInput", "last_user_input", "prompt", "userPrompt", "user_prompt"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            explicit_prompt = val.strip()[:131072]
            break

    explicit_differs = False
    if explicit_prompt and latest_text:
        exp_clean = _extract_user_request_with_inline(explicit_prompt).strip()
        tx_clean = _extract_user_request_with_inline(latest_text).strip()
        if exp_clean != tx_clean:
            explicit_differs = True

    if explicit_step > 0:
        resolved_step = explicit_step
    elif latest_entry_step is not None and latest_entry_step > 0:
        resolved_step = latest_entry_step + (1 if explicit_differs else 0)
    else:
        resolved_step = user_input_count + (1 if explicit_differs else 0)
    ends_with_user = trailing_non_user == 0
    is_mid = (trailing_non_user > 0) and (not explicit_differs)
    return latest_text, resolved_step, is_mid, True, ends_with_user


def _inspect_transcript_turn_state(payload: Dict[str, Any]) -> Tuple[str, int, bool, bool]:
    """
    Inspects up to 128 KB (widening to 2 MiB on heavy mid-turn output) at the tail of `transcript.jsonl`:
      `(latest_user_text, resolved_step_idx, is_mid_turn_continuation, has_transcript)`.
    `is_mid_turn_continuation` is True when `>= 1` non-`USER_INPUT` entries follow the latest `USER_INPUT`.
    """
    return _inspect_transcript_turn_state_ex(payload)[:4]


def _extract_latest_user_prompt(
    payload: Dict[str, Any],
    *,
    _tx_state: Optional[Tuple[str, int, bool, bool]] = None,
) -> Tuple[str, int]:
    """
    Returns (user_text, step_idx) from explicit payload fields (`lastUserInput`, `last_user_input`, `prompt`, etc.)
    or from transcriptPath JSONL, incorporating transcript step progression when `stepIdx` is omitted.
    """
    step_raw = payload.get("stepIdx")
    if step_raw is None:
        step_raw = payload.get("initialNumSteps")
    explicit_step = max(0, _safe_int(step_raw, default=0))

    tx_text, tx_step, _tx_mid, has_tx = (
        _tx_state if _tx_state is not None else _inspect_transcript_turn_state(payload)
    )

    for key in ("lastUserInput", "last_user_input", "prompt", "userPrompt", "user_prompt"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            resolved = explicit_step if explicit_step > 0 else (tx_step if has_tx else 0)
            return val.strip()[:131072], resolved

    if has_tx and tx_text:
        return tx_text, tx_step
    return "", 0

_HEX_OID_RE = _LazyRegex(r"^[0-9a-fA-F]{40,64}$")

_UNRECOVERED_FLIGHT_STATES = frozenset({"in_flight", "interrupted_notified", "in_progress_blocked"})

_STALE_IN_FLIGHT_SECONDS = 1800

_AUXILIARY_READONLY_ROLE_NAMES = frozenset({
    "monitor",
    "swarm_monitor",
    "swarm-monitor",
    "narrator",
    "swarm_narrator",
    "swarm-narrator",
    "verifier",
    "research",
    "doc-research",
    "meta-auditor",
    "spec-consistency-auditor",
    "security-boundary-verifier",
    "silent-failure-hunter",
    "contract-change-auditor",
    "test-adequacy-auditor",
    "simplicity-auditor",
    "game-visual-auditor",
    "build-error-resolver",
})

_AUXILIARY_PROMPT_ROLE_RE = _LazyRegex(
    r"(?im)(?:^|\n)\s*(?:"
    r"you\s+are\s+(?:this\s+swarm'?s\s+|the\s+(?:swarm\s+)?)?(?:stall\s+)?(?:monitor|narrator|verifier)\b|"
    r"(?:swarm\s+)?role\s*:\s*(?:swarm[_-]?)?(?:monitor|narrator|verifier)\b|"
    r"(?:first\s+)?load\s+(?:the\s+)?`?swarm_(?:monitor|narrator)`?\s+skill\b|"
    r"access\s*:\s*read[- ]only\b"
    r")"
)

def _flight_recorder_file() -> Path:
    return state_dir() / "flight_recorder.json"

def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def _parse_iso_utc(ts: str) -> Optional[datetime]:
    """Parses an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ` or with offset) into an aware UTC datetime."""
    if not isinstance(ts, str) or not ts.strip():
        return None
    raw = ts.strip()
    try:
        if raw.endswith(("Z", "z")):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None

def _is_fresh_in_flight(
    rec: Any,
    ref_now: Optional[datetime] = None,
    *,
    fail_closed_on_missing: bool = False,
) -> bool:
    """
    True when `rec` has `status == 'in_flight'` and `updated_at` falls within
    `[-60s, _STALE_IN_FLIGHT_SECONDS)` of `ref_now` (rejecting future clock skew > 60s).
    When `updated_at` is missing or unparseable, returns `fail_closed_on_missing`.
    """
    if not isinstance(rec, dict) or str(rec.get("status") or "") != "in_flight":
        return False
    ts = _parse_iso_utc(str(rec.get("updated_at") or ""))
    if ts is None:
        return fail_closed_on_missing
    now_dt = ref_now if isinstance(ref_now, datetime) else datetime.now(timezone.utc)
    if now_dt.tzinfo is None:
        now_dt = now_dt.replace(tzinfo=timezone.utc)
    else:
        now_dt = now_dt.astimezone(timezone.utc)
    age_s = (now_dt - ts).total_seconds()
    return -60.0 <= age_s < _STALE_IN_FLIGHT_SECONDS


def _is_substantive_flight_record(rec: Any) -> bool:
    """True when `rec` records workspace writes, shell-write activity, or a concrete git `base_head`."""
    return bool(
        isinstance(rec, dict)
        and (
            rec.get("touched_files")
            or rec.get("has_shell_write")
            or _HEX_OID_RE.match(str(rec.get("base_head") or "").strip())
        )
    )


class _FlightReconciliation:
    """Shared flight-recorder sibling reconciliation, supersession, and Lock-2 TOCTOU helpers (ADR-0028)."""

    SHELL_TOOL_NAMES = frozenset({
        "run_command", "bash", "execute_command", "shell", "send_command_input", "manage_task",
    })
    SOURCE_CODE_WRITE_EXTS = frozenset({
        ".py", ".pyi", ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".rs", ".go",
        ".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx",
        ".java", ".kt", ".kts", ".cs", ".swift", ".dart", ".rb", ".php", ".scala",
        ".zig", ".ex", ".exs", ".erl", ".hs", ".ml", ".mli", ".vue", ".svelte", ".astro",
        ".sql", ".sh", ".bash", ".zsh", ".ps1", ".lua", ".gd", ".qml", ".sol",
    })

    @staticmethod
    def resolve_payload_cwd(
        payload: Dict[str, Any],
        args: Optional[Dict[str, Any]] = None,
        workspace: Optional[Path] = None,
    ) -> Optional[Path]:
        for container in ((args, payload) if isinstance(args, dict) else (payload,)):
            if not isinstance(container, dict):
                continue
            for key in ("cwd", "Cwd", "workingDirectory", "working_directory"):
                val = container.get(key)
                if isinstance(val, str) and val.strip():
                    raw_v = val.strip()
                    if os.name != "nt" and re.match(
                        r"^(?:~|\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})|%[A-Za-z_][A-Za-z0-9_]*%|[A-Za-z]:)\\",
                        raw_v,
                        re.IGNORECASE,
                    ):
                        raw_v = raw_v.replace("\\\\", "/").replace("\\", "/")
                    raw_v = re.sub(
                        r"^(?:\$HOME|\$\{HOME\}|%USERPROFILE%|\$USERPROFILE)(?=[/\\]|$)",
                        lambda _m: str(Path.home()),
                        raw_v,
                        flags=re.IGNORECASE,
                    )
                    if os.name != "nt" and re.match(r"^[A-Za-z]:\\", raw_v):
                        raw_v = raw_v.replace("\\\\", "/").replace("\\", "/")
                    p = Path(os.path.expanduser(raw_v))
                    return p if (p.is_absolute() or workspace is None) else (workspace / p)
        return workspace

    @staticmethod
    def resolve_workspace_target(
        raw_target: str,
        workspaces: Sequence[Path],
        fallback_ws: Optional[Path] = None,
        *,
        log_prefix: str = "",
    ) -> Tuple[Optional[Path], str]:
        cleaned = (raw_target or "").strip()
        if not cleaned or "\x00" in cleaned:
            return None, ""
        if cleaned.lower().startswith("file:"):
            parsed = _parse_file_uri(cleaned)
            if parsed is None:
                if log_prefix:
                    sys.stderr.write(f"{log_prefix} Skipping unparsable `file:` target `{raw_target}`.\n")
                return None, ""
            cleaned = parsed
        exp = Path(os.path.expanduser(cleaned))
        cand_list = list(workspaces) if workspaces else ([fallback_ws] if fallback_ws is not None else [])
        for ws in cand_list:
            if ws is None:
                continue
            try:
                if not ws.is_dir():
                    continue
            except (OSError, ValueError) as exc:
                if log_prefix:
                    sys.stderr.write(f"{log_prefix} Failed checking workspace directory `{ws}` ({type(exc).__name__}): {exc}\n")
                continue
            try:
                ws_res = ws.resolve()
                probe = exp if exp.is_absolute() else (ws_res / exp)
                probe_res = probe.resolve()
            except (OSError, RuntimeError, ValueError) as exc:
                if log_prefix:
                    sys.stderr.write(f"{log_prefix} Failed to resolve target `{raw_target}` in `{ws}` ({type(exc).__name__}): {exc}\n")
                continue
            if is_within(probe_res, ws_res):
                try:
                    rel = str(probe_res.relative_to(ws_res)).replace("\\", "/")
                except ValueError:
                    rel = cleaned.replace("\\", "/")
                if rel and rel != ".":
                    return ws_res, rel
        return None, ""

    @staticmethod
    def trim_touched_files(touched: List[str], limit: int = 30) -> Tuple[List[str], bool]:
        if len(touched) <= limit:
            return touched, False
        priority = [
            t
            for t in touched
            if t.startswith("<") or any(tok in t.lower() for tok in ("test", "spec", "tasks.md"))
        ]
        regular = [t for t in touched if t not in priority]
        keep_reg = max(0, limit - len(priority))
        return ((priority[-limit:] + regular[-keep_reg:]) if keep_reg > 0 else priority[-limit:]), True

    @staticmethod
    def read_git_head_oid(ws_resolved: Path, *, timeout: float = 2.0) -> str:
        """Reads current `HEAD^{commit}` full OID for `ws_resolved`, returning `""` on error or unborn HEAD."""
        if not _is_git_repo_workspace(ws_resolved):
            return ""
        try:
            hp = subprocess.run(
                ["git", "-C", str(ws_resolved), "rev-parse", "--verify", "HEAD^{commit}"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
            if hp.returncode == 0 and _HEX_OID_RE.match(hp.stdout.strip()):
                return hp.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass
        return ""

    @staticmethod
    def has_non_ledger_write(rec: Any) -> bool:
        if not isinstance(rec, dict):
            return False
        if rec.get("has_shell_write") or rec.get("touched_overflow") or rec.get("touched_files_overflow"):
            return True
        for raw_item in rec.get("touched_files") or ():
            if not isinstance(raw_item, str):
                continue
            s_item = raw_item.strip()
            if not s_item:
                continue
            if s_item.startswith("<"):
                return True
            norm_i = s_item.replace("\\", "/").lstrip("./").lower()
            if norm_i and norm_i not in ("tasks.md", "handoff.md"):
                return True
        return False

    @staticmethod
    def is_reconcilable(
        cid: str,
        rec: Any,
        self_conv_id: str,
        ref_now: datetime,
    ) -> bool:
        if cid == self_conv_id or not isinstance(rec, dict):
            return False
        st = str(rec.get("status") or "")
        if st in ("interrupted_notified", "in_progress_blocked"):
            return True
        return st == "in_flight" and not _is_fresh_in_flight(rec, ref_now, fail_closed_on_missing=True)

    @classmethod
    def is_superseded_by_complete(
        cls,
        rec: Dict[str, Any],
        convs: Dict[str, Dict[str, Any]],
        rec_cid: str = "",
    ) -> bool:
        """
        True strictly when `rec` was not explicitly rejected by reconciliation and another
        non-deferred substantive `turn_complete` sibling completed cleanly after `rec`
        (strictly higher `seq` AND non-older `updated_at`, with non-ledger writes or valid `base_head`).
        """
        reconc = rec.get("reconciliation") if isinstance(rec.get("reconciliation"), dict) else {}
        if rec.get("reconcile_rejected") or reconc.get("state") == "rejected":
            return False
        rec_has_bh = bool(_HEX_OID_RE.match(str(rec.get("base_head") or "").strip()))
        r_seq = _safe_int(rec.get("seq"), default=0)
        r_ts = _parse_iso_utc(str(rec.get("updated_at") or ""))
        for cid, c_rec in convs.items():
            if cid == rec_cid or not isinstance(c_rec, dict):
                continue
            if str(c_rec.get("status") or "") != "turn_complete":
                continue
            if (
                c_rec.get("deferred_question")
                or c_rec.get("workspace_clean") is False
                or c_rec.get("skipped_sibling_reconcile")
            ):
                continue
            if rec_has_bh and "workspace_clean" in c_rec:
                continue
            if not (cls.has_non_ledger_write(c_rec) or _HEX_OID_RE.match(str(c_rec.get("base_head") or "").strip())):
                continue
            c_seq = _safe_int(c_rec.get("seq"), default=0)
            if c_seq <= r_seq:
                continue
            c_ts = _parse_iso_utc(str(c_rec.get("updated_at") or ""))
            if c_ts is None:
                continue
            if r_ts is not None and c_ts < r_ts:
                continue
            return True
        return False

    @classmethod
    def collect_candidates(
        cls,
        convs: Dict[str, Dict[str, Any]],
        self_conv_id: str,
        ref_now: datetime,
    ) -> List[Tuple[str, Dict[str, Any]]]:
        out: List[Tuple[str, Dict[str, Any]]] = []
        for cid, rec in reversed(list(convs.items())):
            if cls.is_reconcilable(cid, rec, self_conv_id, ref_now):
                rec_copy = dict(rec)
                if cls.is_superseded_by_complete(rec, convs, cid):
                    rec_copy["_superseded_by_complete"] = True
                out.append((cid, rec_copy))
        return out

    @staticmethod
    def extract_tool_call_id(payload: Any) -> str:
        """Extracts Antigravity `toolCall.id` (or flat alias) for PreToolUse/PostToolUse/Stop correlation."""
        if not isinstance(payload, dict):
            return ""
        tc = payload.get("toolCall")
        if isinstance(tc, dict):
            for k in ("id", "callId", "call_id", "toolCallId", "tool_call_id"):
                v = tc.get(k)
                if isinstance(v, str) and v.strip():
                    return v.strip()[:128]
        for k in ("toolCallId", "tool_call_id", "callId", "call_id"):
            v = payload.get(k)
            if isinstance(v, str) and v.strip():
                return v.strip()[:128]
        return ""

    @staticmethod
    def matches_snapshot(rec: Any, snap_rec: Any) -> bool:
        if not isinstance(rec, dict) or not isinstance(snap_rec, dict):
            return False
        return (
            rec.get("status") == snap_rec.get("status")
            and rec.get("updated_at") == snap_rec.get("updated_at")
            and rec.get("seq") == snap_rec.get("seq")
            and rec.get("base_head") == snap_rec.get("base_head")
            and rec.get("last_stop_findings_count") == snap_rec.get("last_stop_findings_count")
            and rec.get("touched_files") == snap_rec.get("touched_files")
        )

    @staticmethod
    def compute_workspace_auth_digest(ws_resolved: Path) -> str:
        """
        Computes a fast content/stat fingerprint of workspace authorization & boundary state
        (`tasks.md`, `HANDOFF.md`, `verify/ledger.tsv`, and active TestBoundaryGuard snapshot)
        so previously rejected historical lineages skip redundant multi-commit re-scans while
        `HEAD` and authorization/boundary inputs remain unchanged (ADR-0029).
        """
        h = hashlib.sha256()
        candidates: List[Tuple[str, Path]] = [
            ("tasks", ws_resolved / "tasks.md"),
            ("handoff", ws_resolved / "HANDOFF.md"),
            ("ledger", ws_resolved / "verify" / "ledger.tsv"),
        ]
        try:
            from guard.test_boundary import TestBoundaryGuard

            tbg = TestBoundaryGuard(workspace_dir=ws_resolved)
            candidates.append(("snap", tbg._snapshot_source(None)))
            main_root = TestBoundaryGuard.resolve_linked_worktree_root(ws_resolved)
            if main_root is not None:
                candidates.append(("main_tasks", main_root / "tasks.md"))
                candidates.append(("main_handoff", main_root / "HANDOFF.md"))
        except Exception:
            h.update(b"tbg:err\n")
        excl_path = ws_resolved / ".git" / "info" / "exclude"
        if not excl_path.is_file():
            try:
                gp = subprocess.run(
                    ["git", "-C", str(ws_resolved), "rev-parse", "--git-path", "info/exclude"],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=1.5,
                    check=False,
                )
                if gp.returncode == 0 and gp.stdout.strip():
                    raw_ex = Path(gp.stdout.strip())
                    excl_path = raw_ex if raw_ex.is_absolute() else (ws_resolved / raw_ex)
            except (OSError, subprocess.SubprocessError):
                pass
        candidates.append(("git_exclude", excl_path))
        for label, p in candidates:
            try:
                st = os.lstat(p)
                h.update(f"{label}:{st.st_mode}:{st.st_size}:{st.st_mtime_ns}\n".encode("utf-8"))
                if stat.S_ISLNK(st.st_mode):
                    try:
                        h.update(f"{label}:symlink:{os.readlink(p)}\n".encode("utf-8", errors="replace"))
                    except OSError:
                        h.update(f"{label}:symlink\n".encode("utf-8"))
                elif stat.S_ISREG(st.st_mode) and st.st_size <= 262144:
                    h.update(p.read_bytes())
                    h.update(b"\n")
            except OSError:
                h.update(f"{label}:missing\n".encode("utf-8"))
        return h.hexdigest()[:16]

    @staticmethod
    def is_cached_rejection(rec: Any, cur_head: str, auth_digest: str) -> bool:
        """True when `rec` already failed reconciliation for the exact `(cur_head, auth_digest)` pair."""
        if not isinstance(rec, dict) or not cur_head or not auth_digest:
            return False
        reconc = rec.get("reconciliation")
        if not isinstance(reconc, dict):
            return False
        return (
            reconc.get("state") == "rejected"
            and str(reconc.get("checked_head") or "") == cur_head
            and str(reconc.get("auth_digest") or "") == auth_digest
        )

    @classmethod
    def verify_clean_git_toctou(cls, ws_resolved: Path, verified_head: str) -> bool:
        """Lock-2 TOCTOU re-check: HEAD matches, tree is clean, and zero index-hiding bits were set."""
        if not verified_head:
            return False
        if cls.read_git_head_oid(ws_resolved, timeout=2.0) != verified_head:
            return False
        try:
            sp = subprocess.run(
                ["git", "-C", str(ws_resolved), "status", "--porcelain", "--untracked-files=all"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=2,
                check=False,
            )
            if sp.returncode != 0 or sp.stdout.strip() != "":
                return False
            lp = subprocess.run(
                ["git", "-C", str(ws_resolved), "ls-files", "-v", "-z"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=2,
                check=False,
            )
            if lp.returncode != 0:
                return False
            for entry in lp.stdout.split(b"\0"):
                if entry and not entry.startswith(b"H "):
                    return False
            return True
        except (OSError, subprocess.SubprocessError):
            return False

def _extract_ws_flight_conversations(ws_entry: Any) -> Dict[str, Dict[str, Any]]:
    """
    Normalizes a workspace `flight_recorder.json` record into `{conv_id: record}`, migrating
    legacy single-entry workspace dicts cleanly without dropping fields.
    """
    if not isinstance(ws_entry, dict):
        return {}
    raw_convs = ws_entry.get("conversations")
    if isinstance(raw_convs, dict):
        out: Dict[str, Dict[str, Any]] = {}
        for cid, rec in raw_convs.items():
            if isinstance(cid, str) and cid.strip() and isinstance(rec, dict):
                clean = {k: v for k, v in rec.items() if k != "conversations"}
                clean.setdefault("conversation_id", cid)
                out[cid] = clean
        top_conv = str(ws_entry.get("conversation_id") or "").strip()
        top_status = str(ws_entry.get("status") or "").strip()
        top_updated = str(ws_entry.get("updated_at") or "").strip()
        if top_conv and top_conv in out and top_status:
            cur_rec = out[top_conv]
            cur_upd = str(cur_rec.get("updated_at") or "").strip()
            if cur_rec.get("status") != top_status and (not top_updated or not cur_upd or top_updated >= cur_upd):
                cur_rec["status"] = top_status
                if top_updated:
                    cur_rec["updated_at"] = top_updated
                if "last_stop_findings_count" in ws_entry:
                    cur_rec["last_stop_findings_count"] = ws_entry["last_stop_findings_count"]
        elif top_status == "turn_complete" and top_conv and top_conv not in out:
            top_ts = _parse_iso_utc(top_updated) if top_updated else None
            for rec in out.values():
                if str(rec.get("status") or "") in _UNRECOVERED_FLIGHT_STATES:
                    rec_ts = _parse_iso_utc(str(rec.get("updated_at") or ""))
                    if top_ts is None or rec_ts is None or rec_ts <= top_ts:
                        rec["status"] = "turn_complete"
                        rec["last_stop_findings_count"] = 0
                        if top_updated:
                            rec["updated_at"] = top_updated
        return out
    rec_conv = str(ws_entry.get("conversation_id") or "").strip() or "default"
    clean_legacy = {k: v for k, v in ws_entry.items() if k != "conversations"}
    if not clean_legacy:
        return {}
    clean_legacy.setdefault("conversation_id", rec_conv)
    return {rec_conv: clean_legacy}

def _rebuild_ws_flight_entry(
    ws_key: str,
    convs: Dict[str, Dict[str, Any]],
    primary_conv: str = "",
) -> Dict[str, Any]:
    """Builds a dual-view workspace flight entry (top-level summary + per-conversation `conversations` map)."""
    ordered: Dict[str, Dict[str, Any]] = {}
    for cid, rec in convs.items():
        if isinstance(cid, str) and cid.strip() and isinstance(rec, dict) and cid != primary_conv:
            ordered[cid] = {k: v for k, v in rec.items() if k != "conversations"}
    if primary_conv and isinstance(convs.get(primary_conv), dict):
        ordered[primary_conv] = {k: v for k, v in convs[primary_conv].items() if k != "conversations"}
    while len(ordered) > 32:
        oldest = next(iter(ordered))
        del ordered[oldest]
    if not ordered:
        return {}
    summary_cid = primary_conv if primary_conv in ordered else next(reversed(ordered))
    summary = dict(ordered[summary_cid])
    summary.setdefault("workspace", ws_key)
    summary["conversation_id"] = summary_cid
    summary["conversations"] = ordered
    return summary

def _is_auxiliary_readonly_context(payload: Dict[str, Any], cleaned_prompt: str = "") -> bool:
    """True for explicit read-only sessions or auxiliary swarm/subagent roles (`monitor`, `narrator`, `verifier`, auditors)."""
    if bool(payload.get("readOnly") or payload.get("read_only")):
        return True
    for key in (
        "role",
        "workerName",
        "worker_name",
        "subagentType",
        "subagent_type",
        "typeName",
        "type_name",
    ):
        val = payload.get(key)
        if not isinstance(val, str) or not val.strip():
            continue
        low = val.strip().lower()
        if low in _AUXILIARY_READONLY_ROLE_NAMES or low.startswith(
            ("monitor-", "narrator-", "verifier-", "swarm-monitor-", "swarm-narrator-", "swarm_monitor-", "swarm_narrator-")
        ):
            return True
    if cleaned_prompt and _AUXILIARY_PROMPT_ROLE_RE.search(cleaned_prompt[:4096]):
        return True
    return False

def _read_ledger_checked(
    path: Path,
    *,
    quarantine: bool = True,
    max_bytes: int = 2 * 1024 * 1024,
) -> Tuple[bool, Dict[str, Any]]:
    """Reads a bounded non-symlink JSON dict ledger, optionally quarantining corrupt state, and reports whether inspection succeeded."""
    try:
        path_str = os.fspath(path)
        if "\x00" in path_str:
            return False, {}
        lst = os.lstat(path_str)
    except FileNotFoundError:
        return True, {}
    except (OSError, TypeError, ValueError):
        return False, {}
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        return False, {}
    if lst.st_size > max_bytes:
        if quarantine:
            move_aside(path, tag="corrupt")
        return False, {}
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path_str, flags)
    except FileNotFoundError:
        return True, {}
    except (OSError, TypeError, ValueError):
        return False, {}
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            return False, {}
        fh = os.fdopen(fd, "rb")
    except OSError:
        try:
            os.close(fd)
        except OSError:
            pass
        return False, {}
    try:
        with fh:
            raw_bytes = fh.read(max_bytes + 1)
    except OSError:
        return False, {}
    if len(raw_bytes) > max_bytes:
        if quarantine:
            move_aside(path, tag="corrupt")
        return False, {}
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except (ValueError, RecursionError, UnicodeDecodeError):
        if quarantine:
            move_aside(path, tag="corrupt")
        return False, {}
    if not isinstance(data, dict):
        if quarantine:
            move_aside(path, tag="corrupt")
        return False, {}
    return True, data

def _read_ledger_safe(path: Path) -> Dict[str, Any]:
    """Reads a JSON dict ledger, quarantining (`move_aside`) corrupt state rather than silently wiping it."""
    return _read_ledger_checked(path)[1]

def _read_bounded_markdown_checked(path: Path, limit: int = 524288) -> Tuple[bool, str]:
    """Reads up to `limit` bytes from a non-symlink regular file and reports whether a regular read succeeded."""
    try:
        path_str = os.fspath(path)
        if "\x00" in path_str:
            return False, ""
        lst = os.lstat(path_str)
    except FileNotFoundError:
        return True, ""
    except (OSError, TypeError, ValueError):
        return False, ""
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        return True, ""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path_str, flags)
    except FileNotFoundError:
        return True, ""
    except (OSError, TypeError, ValueError):
        return False, ""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            return True, ""
        fh = os.fdopen(fd, "rb")
    except OSError:
        try:
            os.close(fd)
        except OSError:
            pass
        return False, ""
    try:
        with fh:
            return True, fh.read(limit).decode("utf-8", errors="replace")
    except OSError:
        return False, ""

def _read_bounded_markdown(path: Path, limit: int = 524288) -> str:
    """Reads up to `limit` bytes from a non-symlink regular file without skipping large logs."""
    return _read_bounded_markdown_checked(path, limit=limit)[1]

def _prune_missing_flight_workspaces(ledger: Dict[str, Any]) -> bool:
    """Removes orphaned flight-recorder entries whose workspace directory was deleted on disk."""
    pruned = False
    for k in list(ledger.keys()):
        if not isinstance(k, str) or not k.strip():
            continue
        try:
            if not Path(k).is_dir() and not os.path.lexists(k):
                del ledger[k]
                pruned = True
        except (OSError, ValueError):
            continue
    return pruned

def _workspaces_from_payload(payload: Dict[str, Any]) -> List[Path]:
    """Returns all valid workspace directories from multi-root or single-root hook payloads."""
    found: List[Path] = []
    seen: set[str] = set()

    def _add_ws(raw: Any) -> None:
        if not isinstance(raw, str) or not raw.strip():
            return
        raw_s = raw.strip()
        if os.name != "nt" and re.match(r"^(?:~|[A-Za-z]:)\\", raw_s):
            raw_s = raw_s.replace("\\\\", "/").replace("\\", "/")
        candidate = Path(raw_s).expanduser()
        cand_s = str(candidate)
        if not (
            candidate.is_absolute()
            or bool(re.match(r"^[A-Za-z]:[/\\]", cand_s))
            or cand_s.startswith("\\\\")
        ):
            return
        try:
            if not candidate.is_dir():
                return
            key = str(candidate.resolve())
        except (OSError, RuntimeError, ValueError):
            return
        if key not in seen:
            seen.add(key)
            found.append(candidate)

    paths = payload.get("workspacePaths") or payload.get("workspace_paths")
    if isinstance(paths, list):
        for entry in paths:
            _add_ws(entry)
    for key in ("workspacePath", "workspace_path", "worktreePath", "worktree_path", "cwd", "workspace"):
        _add_ws(payload.get(key))
    return found

def _workspace_from_payload(payload: Dict[str, Any]) -> Optional[Path]:
    workspaces = _workspaces_from_payload(payload)
    return workspaces[0] if workspaces else None

def _iter_jsonl_tail_entries(
    path: Path,
    *,
    max_scan_bytes: int = 2 * 1024 * 1024,
    max_line_bytes: int = 2 * 1024 * 1024,
    raise_on_error: bool = False,
    truncation_state: Optional[Dict[str, Any]] = None,
) -> Iterator[Dict[str, Any]]:
    """Yields valid JSON object lines from the tail of a regular non-symlink JSONL file, newest first."""
    try:
        path_str = os.fspath(path)
        if "\x00" in path_str or path.is_symlink() or not path.is_file():
            return
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path_str, flags)
    except (OSError, TypeError, ValueError):
        if raise_on_error:
            raise
        return
    fh = None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return
        fh = os.fdopen(fd, "rb")
        fd = -1
    except OSError:
        if raise_on_error:
            raise
        return
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
    try:
        with fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            chunk_size = 131072
            min_offset = max(0, size - max_scan_bytes)
            if truncation_state is not None:
                truncation_state["byte_truncated"] = bool(min_offset > 0)
                truncation_state["file_size"] = size
                truncation_state["min_offset"] = min_offset
            pos = size
            carry = b""
            while pos > min_offset:
                read_start = max(min_offset, pos - chunk_size)
                to_read = pos - read_start
                fh.seek(read_start, os.SEEK_SET)
                buf = fh.read(to_read) + carry
                pos = read_start
                if pos > min_offset:
                    nl_idx = buf.find(b"\n")
                    if nl_idx == -1:
                        if len(buf) > max_line_bytes:
                            if raise_on_error:
                                raise ValueError("JSONL line exceeds max_line_bytes")
                            carry = b""
                        else:
                            carry = buf
                        continue
                    carry = buf[:nl_idx]
                    complete_bytes = buf[nl_idx + 1 :]
                else:
                    if min_offset > 0:
                        nl_idx = buf.find(b"\n")
                        if nl_idx == -1:
                            break
                        complete_bytes = buf[nl_idx + 1 :]
                    else:
                        complete_bytes = buf
                    carry = b""

                lines = complete_bytes.decode("utf-8", errors="replace").split("\n")
                for raw in reversed(lines):
                    if raw.endswith("\r"):
                        raw = raw[:-1]
                    raw = raw.strip(" \t")
                    if not raw:
                        continue
                    if len(raw.encode("utf-8")) > max_line_bytes:
                        if raise_on_error:
                            raise ValueError("JSONL line exceeds max_line_bytes")
                        continue
                    if not raw.startswith("{"):
                        if raise_on_error:
                            raise ValueError("Malformed non-object JSONL line")
                        continue
                    try:
                        entry = json.loads(raw)
                    except ValueError:
                        if raise_on_error:
                            raise
                        continue
                    if isinstance(entry, dict):
                        yield entry
                    elif raise_on_error:
                        raise ValueError("Malformed non-dict JSONL entry")
    except OSError:
        if raise_on_error:
            raise
        return

def _is_harness_repo_root(root: Path) -> bool:
    return (root / ".harness" / "manifest.json").is_file() or (root / "guard" / "agy_hooks.py").is_file()

_UNICODE_NEWLINE_RE = _LazyRegex(r"\r\n|[\r\v\f\x1c\x1d\x1e\x85\u2028\u2029]")

_AUTH_HEADING_RE = _LazyRegex(
    r"(?ims)^[^\S\r\n]*#{1,6}[^\S\r\n]+Authorized\s+Test\s+Modifications(?:\s*:\s*([^\r\n]*))?[^\S\r\n]*\r?$(.*?)(?=^[^\S\r\n]*#{1,6}[^\S\r\n]+|\Z)"
)

_EMPTY_AUTH_TOKENS = frozenset({"", "none", "yok", "n/a", "na", "null", "nil", "false", "hayir", "hayır"})

def _normalize_markdown_newlines(text: str) -> str:
    return _UNICODE_NEWLINE_RE.sub("\n", (text or "").lstrip("\ufeff"))

def _extract_normalized_auth_section(text: str) -> str:
    sections: List[str] = []
    norm_text = _normalize_markdown_newlines(text)
    for match in _AUTH_HEADING_RE.finditer(norm_text):
        combined = f"{match.group(1) or ''}\n{match.group(2) or ''}".strip()
        cleaned = re.sub(r"[-*•\[\]\s.`_:;()]+", "", combined.lower())
        if cleaned not in _EMPTY_AUTH_TOKENS:
            sections.append(combined)
    return "\n".join(sections)

_GIT_DIR_STRUCTURE_MARKERS = (
    "HEAD",
    "objects",
    "refs",
    "config",
    "index",
    "commondir",
    "packed-refs",
)


def _git_marker_indicates_repo(git_entry: Path, *, is_direct_workspace: bool) -> bool:
    """
    Verifies whether `git_entry` (`<dir>/.git`) represents a valid git repository/worktree OR a
    corrupt git artifact (which must fail closed as a git workspace), while rejecting empty
    placeholder `.git` directories (e.g. `/tmp/.git`) and unrelated ancestor files (F-14 / ADR-0029).
    """
    try:
        st = os.lstat(git_entry)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        try:
            st = os.stat(git_entry)
        except OSError:
            return is_direct_workspace
    if stat.S_ISDIR(st.st_mode):
        for marker in _GIT_DIR_STRUCTURE_MARKERS:
            try:
                os.lstat(git_entry / marker)
                return True
            except (FileNotFoundError, NotADirectoryError):
                continue
            except OSError:
                if is_direct_workspace:
                    return True
                continue
        return False
    if stat.S_ISREG(st.st_mode):
        try:
            with open(git_entry, "rb") as fh:
                raw = fh.read(4096)
        except OSError:
            return is_direct_workspace
        text = raw.lstrip(b"\xef\xbb\xbf").decode("utf-8", errors="replace").strip()
        if not text:
            return is_direct_workspace
        first_line = text.splitlines()[0].strip()
        if first_line.lower().startswith("gitdir:"):
            return True
        return is_direct_workspace
    return is_direct_workspace


def _is_git_repo_workspace(workspace: Path) -> bool:
    cur = workspace
    try:
        cur = workspace.resolve()
    except (OSError, RuntimeError):
        pass
    for idx, candidate in enumerate((cur, *cur.parents)):
        try:
            if _git_marker_indicates_repo(candidate / ".git", is_direct_workspace=(idx == 0)):
                return True
        except OSError:
            continue
    return False

_HOST_FIXTURE_SECRET_KEY_SUBSTRS = (
    "apikey",
    "api_key",
    "token",
    "secret",
    "authorization",
    "password",
    "passwd",
    "cookie",
    "credential",
    "private_key",
    "privatekey",
)
_HOST_FIXTURE_SECRET_VAL_RE = re.compile(
    r"(?i)(?:\bBearer\s+[A-Za-z0-9._~+/=-]{8,}|\bANTIGRAVITY_CSRF_TOKEN\s*=\s*\S+|"
    r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{12,}|\bsk-[A-Za-z0-9_-]{16,}|\bAKIA[0-9A-Z]{16}\b)"
)


def _upstream_seed_candidates() -> List[Path]:
    from guard.paths import share_dir_candidates

    return [
        _repo_root() / "skills" / "upstream-auditor" / "upstream_state.seed.json",
        configured_config_dir() / "skills" / "upstream-auditor" / "upstream_state.seed.json",
        config_dir() / "skills" / "upstream-auditor" / "upstream_state.seed.json",
        *(sh / "skills" / "upstream-auditor" / "upstream_state.seed.json" for sh in share_dir_candidates()),
    ]


def _redact_fixture_str(val: str, limit: int = 512) -> str:
    redacted = _HOST_FIXTURE_SECRET_VAL_RE.sub("<redacted>", val)
    return redacted[:limit]


def _sanitize_host_fixture_payload(obj: Any, _depth: int = 0) -> Any:
    if _depth > 8:
        return "<truncated>"
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            k_norm = re.sub(r"[^a-z0-9_]+", "_", ks.lower())
            if any(tok in k_norm for tok in _HOST_FIXTURE_SECRET_KEY_SUBSTRS):
                out[ks] = "<redacted>"
            elif ks in ("prompt", "userPrompt", "user_prompt", "lastUserInput", "last_user_input", "lastAssistantMessage", "diffText") and isinstance(v, str):
                out[ks] = _redact_fixture_str(v, 512)
            else:
                out[ks] = _sanitize_host_fixture_payload(v, _depth + 1)
        return out
    if isinstance(obj, list):
        return [_sanitize_host_fixture_payload(item, _depth + 1) for item in obj[:20]]
    if isinstance(obj, str):
        return _redact_fixture_str(obj, 512)
    return obj

def _maybe_record_host_fixture(event: str, payload: Dict[str, Any]) -> None:
    if os.environ.get("AGY_RECORD_HOST_FIXTURES", "").strip() not in ("1", "true", "yes"):
        return
    try:
        cap_dir = state_dir() / "host_fixtures"
        cap_dir.mkdir(parents=True, exist_ok=True)
        norm_ev = re.sub(r"[^a-z0-9_-]+", "-", (event or "unknown").strip().lower()) or "unknown"
        out_file = cap_dir / f"latest_{norm_ev}.json"
        sanitized = _sanitize_host_fixture_payload(payload)
        atomic_write_json(out_file, {"hookEventName": event, "payload": sanitized})
    except Exception:
        pass


# ----------------------------------------------------------------------
# Shared write-tool, file-URI & shell/build/test helpers (ADR-0019)
# ----------------------------------------------------------------------
WRITE_TOOL_NAMES = frozenset({
    "write_to_file",
    "write_file",
    "replace_file_content",
    "multi_replace_file_content",
    "edit_file",
    "create_file",
    "write",
    "edit",
    "multiedit",
    "notebookedit",
})

_WRITE_TARGET_ARG_KEYS = (
    "TargetFile",
    "targetFile",
    "target_file",
    "Path",
    "file_path",
    "filePath",
    "path",
    "file",
    "File",
    "AbsolutePath",
    "absolute_path",
    "absolutePath",
    "notebook_path",
    "notebookPath",
    "filename",
    "CodeFile",
)


def _extract_write_targets(args: Any, *, unwrap_json: bool = False) -> List[str]:
    if isinstance(args, str):
        s = args.strip()
        if s.startswith("{"):
            try:
                args = json.loads(s)
            except ValueError:
                return []
        else:
            return []
    if not isinstance(args, dict):
        return []
    targets: List[str] = []
    for key in _WRITE_TARGET_ARG_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            norm_val = _VerificationCmdSpecs.unwrap_json_str(val) if unwrap_json else val.strip()
            if norm_val and norm_val not in targets:
                targets.append(norm_val)
    edits = args.get("edits")
    if isinstance(edits, list):
        for item in edits:
            if isinstance(item, dict):
                for key in _WRITE_TARGET_ARG_KEYS:
                    val = item.get(key)
                    if isinstance(val, str) and val.strip():
                        norm_val = _VerificationCmdSpecs.unwrap_json_str(val) if unwrap_json else val.strip()
                        if norm_val and norm_val not in targets:
                            targets.append(norm_val)
    return targets


def _parse_file_uri(raw_uri: str) -> Optional[str]:
    """Parses a local `file:` / `file://` URI (RFC 8089, POSIX, WSL, or Windows drive) into a filesystem path, or `None` if remote/malformed."""
    s = raw_uri.strip()
    if not s.lower().startswith("file:"):
        return None
    if "\x00" in s or "%00" in s.lower():
        return None
    import urllib.parse
    if s.lower().startswith("file://"):
        rest = s[7:].replace("\\", "/")
        raw_netloc, sep, raw_path = rest.partition("/")
        netloc = urllib.parse.unquote(raw_netloc).replace("\\", "/").strip()
        uri_path = ("/" + urllib.parse.unquote(raw_path).replace("\\", "/")) if sep else ""
        if "\x00" in netloc or "\x00" in uri_path:
            return None
        m_drive_auth = re.match(r"^([A-Za-z])[:|$](?:/(.*))?$", netloc)
        if m_drive_auth:
            drv = m_drive_auth.group(1)
            rem_auth = m_drive_auth.group(2)
            uri_path = f"{drv}:/{rem_auth}{uri_path}" if rem_auth is not None else f"{drv}:{uri_path}"
        elif netloc == "" or netloc.lower() in ("localhost", "localhost.", ".", "?", "[::1]") or bool(
            re.match(r"^127(?:\.\d{1,3}){3}$", netloc)
        ):
            pass
        elif netloc.lower() in ("wsl.localhost", "wsl$"):
            m_wsl = re.match(r"^/[^/]+(/.*)$", uri_path)
            if not m_wsl:
                return None
            uri_path = m_wsl.group(1)
        else:
            return None
        uri_path = re.sub(r"^/+([A-Za-z])[:|$](?=/|$)", r"\1:", uri_path)
        cleaned = uri_path.strip()
        return cleaned or None
    rest_single = urllib.parse.unquote(s[5:]).replace("\\", "/")
    if "\x00" in rest_single:
        return None
    rest_single = re.sub(r"^/+([A-Za-z])[:|$](?=/|$)", r"\1:", rest_single)
    rest_single = re.sub(r"^([A-Za-z])[|$](?=/|$)", r"\1:", rest_single)
    cleaned_single = rest_single.strip()
    return cleaned_single or None


_SHELL_EXEC_TOOL_NAMES = frozenset({"run_command", "bash", "execute_command", "shell"})
_BENIGN_STDERR_REDIR_RE = _LazyRegex(r"(?<!\w)(?:\d*>\s*&\d+|&>\s*/dev/null|\d*>\s*/dev/null)(?!\S)")
_NONZERO_EXIT_CODE_RE = _LazyRegex(r"\bCommand\s+exited\s+with\s+code\s+([1-9]\d*)\b")
_CLEAN_BUILD_PASS_RE = _LazyRegex(
    r"(?:Ran\s+\d+\s+tests?(?:\s+in\s+[^\n]+)?\s+\bOK\b|\b\d+\s+passed\b|\bFinished\s+`(?:dev|test|release)`|"
    r"\b0\s+errors?\b|Found\s+0\s+errors?|\bok\s+\S+\s+[0-9.]+s\b|Success:\s+no\s+issues\s+found\b|"
    r"All\s+checks?\s+passed\b)"
)

_COMPILER_OR_TEST_CMD_VERBS = frozenset({
    "tsc", "tsgo", "mypy", "pyright", "basedpyright", "pyre", "ty", "ruff", "flake8", "pylint", "pytest",
    "pytest-3", "py.test", "nosetests", "vitest", "jest", "mocha", "ava", "tap", "karma", "playwright",
    "cypress", "eslint", "biome", "oxlint", "rustc", "clippy-driver", "cargo-nextest", "nextest", "gcc",
    "g++", "clang", "clang++", "cc", "c++", "cmake", "ctest", "make", "gmake", "ninja", "meson", "javac",
    "kotlinc", "kotlinc-jvm", "scalac", "mvn", "mvnw", "gradle", "gradlew", "sbt", "ant", "msbuild", "csc",
    "fsc", "zig", "cabal", "stack", "ghc", "mix", "elixirc", "erlc", "phpunit", "pest", "behat", "codecept",
    "phpstan", "psalm", "rspec", "minitest", "rubocop", "luacheck", "shellcheck", "golangci-lint",
    "staticcheck", "tox", "nox", "swiftc", "nunit3-console", "vstest.console", "xunit.console", "pants",
    "buck", "buck2",
})

_SUBCMD_BUILD_RUNNERS: Dict[str, frozenset[str]] = {
    "cargo": frozenset({"build", "b", "check", "c", "test", "t", "clippy", "bench", "doc", "nextest"}),
    "go": frozenset({"build", "test", "vet", "install"}),
    "dotnet": frozenset({"build", "test", "publish", "pack"}),
    "swift": frozenset({"build", "test"}),
    "flutter": frozenset({"test", "analyze", "build", "drive"}),
    "dart": frozenset({"test", "analyze", "compile"}),
    "bazel": frozenset({"test", "build", "check"}),
    "bazelisk": frozenset({"test", "build", "check"}),
    "xcodebuild": frozenset({"build", "test", "analyze", "build-for-testing", "test-without-building"}),
    "composer": frozenset({"test", "check", "lint", "analyse", "analyze", "stan", "psalm"}),
    "just": frozenset({"test", "check", "lint", "build", "ci", "verify", "typecheck", "fmt-check"}),
    "npm": frozenset({"test", "t", "tst", "build", "check", "typecheck", "lint", "compile", "verify"}),
    "pnpm": frozenset({"test", "t", "build", "check", "typecheck", "lint", "compile", "verify"}),
    "yarn": frozenset({"test", "build", "check", "typecheck", "lint", "compile", "verify"}),
    "bun": frozenset({"test", "build", "check", "typecheck", "lint", "verify"}),
    "deno": frozenset({"test", "check", "lint", "compile"}),
}

_PY_M_BUILD_MODULES = frozenset({
    "unittest", "pytest", "mypy", "pyright", "ruff", "flake8", "pylint", "doctest", "compileall", "py_compile",
})


class _VerificationCmdSpecs:
    CLEAN_EXIT_ZERO_RE = _LazyRegex(r"(?m)^\s*Command\s+exited\s+with\s+code\s+0\.?\s*$")
    CLEAN_EXIT_ZERO_INLINE_RE = _LazyRegex(r"\bCommand\s+exited\s+with\s+code\s+0\b")
    EXIT_CODE_ZERO_RE = _LazyRegex(r"(?m)^\s*Exit\s+code:\s*0\.?\s*$")
    CMD_OUTPUT_HEADER_RE = _LazyRegex(r"(?im)^\s*Command\s+output\s*:\s*$")
    BG_OUTPUT_HEADER_RE = _LazyRegex(r"(?im)^\s*(?:Command\s+output|Output)\s*:\s*$")
    ABNORMAL_EXIT_RE = _LazyRegex(
        r"(?im)(?:^\s*(?:Exit\s+code:\s*-?[1-9]\d*|Terminated\s+by\s+signal|Killed|Timed\s+out)\b|"
        r"\bCommand\s+(?:exited\s+with\s+code\s+-?[1-9]\d*|timed\s+out|killed|terminated)\b)"
    )
    SYNTAX_ONLY_PY_MODULES = frozenset({"py_compile", "compileall"})
    CUSTOM_VERIFY_SCRIPT_RE = _LazyRegex(
        r"^(?:run[-_]?)?(?:tests?|verify(?:[-_]invariants)?|check|ci[-_]?check|meta[-_]audit|lint)"
        r"(?:[-_][A-Za-z0-9._-]+)?(?:\.(?:sh|bash|py|mjs|js|cjs|ps1|bat|cmd))?$",
        re.IGNORECASE,
    )
    SCRIPT_INTERP_VERBS = frozenset(
        {"sh", "bash", "zsh", "dash", "ksh", "node", "nodejs", "deno", "bun", "pwsh", "powershell"}
    )
    NOOP_FLAGS = frozenset({
        "--version", "-version", "--help", "--collect-only", "--co", "--no-run", "--allow-missing",
        "--dry-run", "--list-tests", "--show-config",
    })
    NOOP_SHORT_FLAGS = frozenset({"-V", "-h"})
    SHORT_V_VERSION_VERBS = frozenset({
        "tsc", "tsgo", "eslint", "vitest", "jest", "cypress", "make", "gmake",
        "mvn", "mvnw", "gradle", "gradlew", "mix", "rspec", "npm", "pnpm", "yarn",
        "rubocop", "luacheck", "meson", "elixirc", "tap", "clippy-driver", "swiftc",
    })
    LEADING_V_VERSION_VERBS = frozenset({"node", "nodejs", "bun", "deno", "pwsh", "powershell"})
    NODE_VALUE_FLAGS_LOWER = frozenset({
        "--title", "--input-type", "--conditions", "--env-file", "--env-file-if-exists",
        "--config", "-r", "--require", "--import", "--preload", "--loader",
        "--max-old-space-size", "--inspect-port", "--test-name-pattern", "--test-reporter",
        "--test-reporter-destination", "--test-concurrency", "--test-shard", "--test-timeout",
        "--watch-path",
    })
    LEADING_V_VALUE_FLAGS_LOWER = NODE_VALUE_FLAGS_LOWER | frozenset({
        "-c", "--cwd", "--eval", "-e", "--print", "-p", "--tsconfig-override",
        "--define", "--port", "-command", "-file", "-executionpolicy",
    })
    ENV_VALUE_FLAGS = frozenset({"-u", "-C", "--unset", "--chdir"})
    ENV_FORBIDDEN_FLAGS = frozenset({"-S", "--split-string"})
    TIMEOUT_VALUE_FLAGS = frozenset({"-k", "-s", "--kill-after", "--signal"})
    PKG_EXEC_VALUE_FLAGS = frozenset({"-p", "--package", "--from", "--with", "--python", "--spec"})
    RUNNER_RUN_VALUE_FLAGS = frozenset({
        "--extra", "--group", "--with", "--python", "-p", "--directory", "--project",
        "--package", "--env-file", "--from", "--cwd",
    })
    SUBCMD_VALUE_FLAGS: Dict[str, frozenset[str]] = {
        "pnpm": frozenset({"-F", "--filter", "--filter-prod", "-C", "--dir"}),
        "npm": frozenset({"--prefix", "-C", "--workspace", "-w"}),
        "yarn": frozenset({"--cwd"}),
        "bun": frozenset({"--cwd", "-c", "--config"}),
        "cargo": frozenset({"-C", "--manifest-path", "--config", "--color", "-Z"}),
        "go": frozenset({"-C"}),
        "just": frozenset({"-f", "--justfile", "-d", "--working-directory"}),
        "plumb-guard": frozenset({"--workspace", "-w"}),
    }
    SUBCMD_BOOL_FLAGS: Dict[str, frozenset[str]] = {
        "pnpm": frozenset({
            "-r", "--recursive", "-s", "--silent", "-w", "--workspace-root", "--if-present",
            "--no-bail", "--offline", "--prefer-offline", "--frozen-lockfile", "--aggregate-output",
            "--stream", "--parallel",
        }),
        "npm": frozenset({
            "-s", "--silent", "--workspaces", "--ws", "--if-present", "--offline",
            "--prefer-offline", "--no-audit", "--no-fund", "--quiet", "-q",
        }),
        "yarn": frozenset({
            "-s", "--silent", "--offline", "--prefer-offline", "--frozen-lockfile",
            "--immutable", "--no-progress",
        }),
        "bun": frozenset({
            "-s", "--silent", "--smol", "--hot", "--watch", "--bun", "-b",
            "--prefer-offline", "--frozen-lockfile",
        }),
        "cargo": frozenset({"-q", "--quiet", "--offline", "--frozen", "--locked", "--verbose", "-v", "-vv"}),
        "go": frozenset(),
        "just": frozenset({"-q", "--quiet", "-v", "--verbose", "--unsorted"}),
        "plumb-guard": frozenset({"-q", "--quiet", "--json", "--strict"}),
    }
    BARE_V_VERSION_COMPILERS = frozenset({"gcc", "g++", "clang", "clang++", "cc", "c++", "rustc"})
    COMPILER_VALUE_FLAGS = frozenset({
        "-I", "-L", "-D", "-U", "-B", "-x", "-o", "-l", "-C", "-A", "-W", "-F",
        "-include", "-isystem", "-iquote", "-idirafter", "-imacros", "-target",
        "-arch", "-sysroot", "--sysroot", "-isysroot", "-MF", "-MT", "-MQ",
        "--cfg", "--edition", "--crate-name", "--crate-type", "--out-dir", "--emit",
        "--target", "--extern", "--cap-lints",
    })
    SINGLE_DASH_LONG_FLAG_VERBS = frozenset({
        "go", "java", "javac", "kotlinc", "kotlinc-jvm", "scalac", "swift", "swiftc",
        "xcodebuild", "bazel", "bazelisk", "dart", "flutter", "dotnet", "msbuild", "csc", "fsc",
        "pwsh", "powershell", "gcc", "g++", "clang", "clang++", "cc", "c++", "ghc",
    })
    CONTROL_FLOW_KEYWORDS = frozenset({"if", "then", "elif", "else", "fi", "case", "esac", "while", "until"})
    SHELL_SEP_SPLIT_RE = _LazyRegex(r"(&&|\|\||&|;|\||\n)")
    PIPEFAIL_RE = _LazyRegex(r"\bset\s+(?:-[A-Za-z]*o\s+pipefail|-[A-Za-z]*e[A-Za-z]*o\s+pipefail)\b")
    WIN_EXEC_SUFFIXES = (".exe", ".cmd", ".bat")
    TEST_VERBS = frozenset({
        "pytest", "pytest-3", "py.test", "nosetests", "vitest", "jest", "mocha", "ava", "tap",
        "karma", "playwright", "cypress", "cargo-nextest", "nextest", "ctest", "phpunit", "pest",
        "behat", "codecept", "rspec", "minitest", "tox", "nox", "nunit3-console", "vstest.console",
        "xunit.console",
    })
    TYPECHECK_VERBS = frozenset({
        "tsc", "tsgo", "mypy", "pyright", "basedpyright", "pyre", "ty", "phpstan", "psalm",
    })
    LINT_VERBS = frozenset({
        "ruff", "flake8", "pylint", "eslint", "biome", "oxlint", "clippy-driver", "rubocop",
        "luacheck", "shellcheck", "golangci-lint", "staticcheck",
    })
    TEST_ARG_BUILD_VERBS = frozenset({"mvn", "mvnw", "gradle", "gradlew", "mix", "make", "gmake"})

    @classmethod
    def _category_for_verb(cls, verb: str, arg_tokens: Sequence[str]) -> str:
        if verb in cls.TEST_VERBS:
            return "test"
        if verb in cls.TYPECHECK_VERBS:
            return "typecheck"
        if verb in cls.LINT_VERBS:
            return "lint"
        if verb in cls.TEST_ARG_BUILD_VERBS:
            pos_low = [a.lower() for a in arg_tokens if a and not a.startswith("-")]
            if any(a == "test" or a.endswith(":test") or a.startswith("test") for a in pos_low):
                return "test"
        return "build"

    @staticmethod
    def _category_for_subcmd(sub: str) -> str:
        low = sub.lower()
        if low in ("test", "t", "tst", "nextest", "drive", "test-without-building", "bench") or low.startswith(("test:", "test-")):
            return "test"
        if low in ("lint", "clippy", "analyze", "analyse", "stan", "psalm", "fmt-check") or low.startswith(("lint:", "lint-")):
            return "lint"
        if low in ("typecheck", "vet", "check", "c") or low.startswith(("typecheck:", "check:", "check-")):
            return "typecheck"
        if low in ("build", "b", "compile", "install", "publish", "pack", "doc", "build-for-testing") or low.startswith("build:"):
            return "build"
        return "verify"

    @staticmethod
    def _category_for_py_module(mod: str) -> str:
        if mod in ("unittest", "pytest", "doctest"):
            return "test"
        if mod in ("mypy", "pyright"):
            return "typecheck"
        if mod in ("ruff", "flake8", "pylint"):
            return "lint"
        if mod in ("compileall", "py_compile"):
            return "syntax"
        return "verify"

    @staticmethod
    def _category_for_script_name(script_basename: str) -> str:
        low = script_basename.lower()
        if "test" in low:
            return "test"
        if "lint" in low or "audit" in low:
            return "lint"
        return "verify"

    @staticmethod
    def unwrap_json_str(raw_val: str) -> str:
        """Unwraps one layer of JSON string encoding (compact `transcript.jsonl` double-quoted args)."""
        s = raw_val.strip()
        if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
            try:
                decoded = json.loads(s)
            except ValueError:
                return s
            if isinstance(decoded, str):
                return decoded.strip()
        return s

    @classmethod
    def skip_opt_tokens(
        cls,
        tokens: Sequence[str],
        start: int,
        val_flags: frozenset[str],
        *,
        lower_match: bool = True,
        reject_flags: frozenset[str] = frozenset(),
        reject_short_chars: str = "",
        reject_noop: bool = False,
        allow_env_assign: bool = False,
    ) -> Tuple[int, bool]:
        """Skips wrapper CLI options up to `--` or first non-option; returns `(next_idx, rejected)`."""
        idx = start
        n = len(tokens)
        while idx < n:
            tk = tokens[idx]
            if tk == "--":
                idx += 1
                break
            if tk.startswith("-"):
                cmp_tk = tk.lower() if lower_match else tk
                base_tk = cmp_tk.split("=", 1)[0]
                if base_tk in reject_flags or (
                    reject_short_chars and not tk.startswith("--") and any(c in tk[1:] for c in reject_short_chars)
                ):
                    return idx, True
                if reject_noop:
                    if (
                        tk in cls.NOOP_SHORT_FLAGS
                        or tk.lower() in cls.NOOP_FLAGS
                        or tk == "-v"
                        or (re.fullmatch(r"-[A-Za-z]{2,}", tk) and any(c in tk[1:] for c in ("V", "h")))
                    ):
                        return idx, True
                if "=" not in tk and cmp_tk in val_flags and idx + 1 < n:
                    idx += 2
                else:
                    idx += 1
                continue
            if allow_env_assign and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tk):
                idx += 1
                continue
            break
        return idx, False

    @classmethod
    def segment_toggles_errexit(cls, raw_seg: str) -> Optional[bool]:
        """Returns True if a bare top-level `set` segment enables `errexit` (`-e`), False if it disables it (`+e`), else None."""
        s = (raw_seg or "").strip()
        if not s or any(ch in s for ch in "(){}"):
            return None
        toks = s.split()
        pos = 1 if toks and toks[0] == "builtin" else 0
        if pos >= len(toks) or toks[pos] != "set":
            return None
        toggled: Optional[bool] = None
        i = pos + 1
        while i < len(toks):
            tk = toks[i]
            if tk == "--":
                break
            if len(tk) > 1 and tk[0] in ("-", "+") and tk[1:].isalpha():
                enabling = tk[0] == "-"
                if "e" in tk[1:]:
                    toggled = enabling
                if tk.endswith("o") and i + 1 < len(toks):
                    if toks[i + 1] == "errexit":
                        toggled = enabling
                    i += 2
                    continue
            i += 1
        return toggled

    @classmethod
    def extract_subcmd_positionals(cls, verb: str, arg_tokens: List[str], *, strict: bool = False) -> List[str]:
        """Extracts lowercased positional subcommand tokens, skipping known runner global flags and `cargo +toolchain`."""
        val_flags = cls.SUBCMD_VALUE_FLAGS.get(verb, frozenset())
        bool_flags = cls.SUBCMD_BOOL_FLAGS.get(verb, frozenset())
        pos: List[str] = []
        i = 0
        n = len(arg_tokens)
        while i < n:
            tok = arg_tokens[i]
            if tok == "--":
                break
            pre_target = (not pos) or (verb in ("npm", "pnpm", "yarn", "bun") and pos == ["run"])
            if not pos and verb == "cargo" and tok.startswith("+") and len(tok) > 1:
                i += 1
                continue
            if tok.startswith("-"):
                if pre_target:
                    if "=" in tok:
                        i += 1
                        continue
                    if tok in val_flags:
                        if i + 1 < n:
                            i += 2
                            continue
                        return []
                    if not strict or tok in bool_flags:
                        i += 1
                        continue
                    return []
                i += 1
                continue
            pos.append(tok.lower())
            i += 1
        return pos

    @classmethod
    def strip_unquoted_comments(cls, scrubbed: str) -> str:
        out_lines: List[str] = []
        for ln in scrubbed.split("\n"):
            m = re.search(r"(?:^|[ \t;&|()])#", ln)
            out_lines.append(ln[: m.start()] if m else ln)
        return "\n".join(out_lines)

    @classmethod
    def norm_verb(cls, raw_tok: str) -> str:
        base = raw_tok.replace("\\", "/").rsplit("/", 1)[-1].lower()
        for suf in cls.WIN_EXEC_SUFFIXES:
            if base.endswith(suf) and len(base) > len(suf):
                return base[: -len(suf)]
        return base

    @classmethod
    def has_failure_masking(cls, cmd_line: str) -> bool:
        """Returns True when a command masks failure exit codes via `||`, `!`, pipes without pipefail, background `&`, or trailing `;`."""
        if not cmd_line or not cmd_line.strip():
            return False
        scrubbed = _scrub_shell_quotes_and_substitutions(cmd_line)
        if scrubbed is None:
            return True
        surface = cls.strip_unquoted_comments(_BENIGN_STDERR_REDIR_RE.sub(" ", scrubbed))
        parts = cls.SHELL_SEP_SPLIT_RE.split(surface)
        has_pipefail = bool(cls.PIPEFAIL_RE.search(surface))
        for tok in parts[1::2]:
            if tok in ("||", "&"):
                return True
            if tok == "|" and not has_pipefail:
                return True
        return False

    @classmethod
    def classify_with_categories(
        cls,
        cmd_line: str,
        *,
        strict_evidence: bool = True,
    ) -> Tuple[str, str, Tuple[str, ...]]:
        """
        Classifies a shell command as `(ver_kind, syn_lang, categories)` where `ver_kind` is
        `"full"`, `"syntax_only"`, or `""`, and `categories` is an ordered deduplicated tuple
        of verification categories (`"test"`, `"typecheck"`, `"lint"`, `"build"`, `"syntax"`, `"verify"`).
        """
        if not cmd_line or not cmd_line.strip():
            return "", "", ()
        scrubbed = _scrub_shell_quotes_and_substitutions(cmd_line)
        if scrubbed is None:
            if strict_evidence:
                return "", "", ()
            surface = _BENIGN_STDERR_REDIR_RE.sub(" ", cmd_line)
        else:
            surface = cls.strip_unquoted_comments(_BENIGN_STDERR_REDIR_RE.sub(" ", scrubbed))

        parts = cls.SHELL_SEP_SPLIT_RE.split(surface)
        segs: List[str] = [parts[i].strip() for i in range(0, len(parts), 2)]
        seps: List[str] = [parts[i] for i in range(1, len(parts), 2)]
        has_pipefail = bool(cls.PIPEFAIL_RE.search(surface))

        if strict_evidence:
            for sep in seps:
                if sep in ("||", "&"):
                    return "", "", ()
                if sep == "|" and not has_pipefail:
                    return "", "", ()

        credited: List[Tuple[int, str, str, str, bool]] = []
        errexit_active = False
        errexit_disabled_at: List[int] = []
        paren_depth = 0
        brace_depth = 0
        for seg_idx, seg in enumerate(segs):
            if not seg:
                continue
            prev_sep = seps[seg_idx - 1] if seg_idx > 0 else ""
            has_group_chars = any(ch in seg for ch in "(){}")
            at_top_level = paren_depth == 0 and brace_depth == 0 and not has_group_chars
            if at_top_level:
                raw_set_toks = seg.split()
                is_bare_set = bool(
                    raw_set_toks
                    and (
                        raw_set_toks[0] == "set"
                        or (raw_set_toks[0] == "builtin" and len(raw_set_toks) > 1 and raw_set_toks[1] == "set")
                    )
                )
                if is_bare_set:
                    toggled_e = cls.segment_toggles_errexit(seg)
                    if toggled_e is True:
                        if seg_idx == 0 or prev_sep in (";", "\n"):
                            errexit_active = True
                    elif toggled_e is False:
                        errexit_active = False
                        errexit_disabled_at.append(seg_idx)
                    continue
            paren_depth = max(0, paren_depth + seg.count("(") - seg.count(")"))
            brace_depth = max(0, brace_depth + seg.count("{") - seg.count("}"))

            tokens = [t.strip("()'\"{};") for t in seg.split() if t.strip("()'\"{};")]
            if not tokens:
                continue
            if errexit_active and any(cls.norm_verb(t) in ("set", "shopt") for t in tokens):
                errexit_active = False
                errexit_disabled_at.append(seg_idx)
            if strict_evidence and any(t.lower() in cls.CONTROL_FLOW_KEYWORDS for t in tokens):
                return "", "", ()
            idx = 0
            negated = False
            wrapper_rejected = False
            while idx < len(tokens):
                tok = tokens[idx]
                low_tok = cls.norm_verb(tok)
                if tok == "!":
                    negated = True
                    idx += 1
                    continue
                if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok) or low_tok in (
                    "command", "builtin", "nice", "nohup", "time", "sudo",
                ):
                    idx += 1
                    continue
                if low_tok == "env":
                    idx, wrapper_rejected = cls.skip_opt_tokens(
                        tokens,
                        idx + 1,
                        cls.ENV_VALUE_FLAGS,
                        lower_match=False,
                        reject_flags=cls.ENV_FORBIDDEN_FLAGS,
                        reject_short_chars="S" if strict_evidence else "",
                        reject_noop=strict_evidence,
                        allow_env_assign=True,
                    )
                    if wrapper_rejected:
                        break
                    continue
                if low_tok in ("npx", "bunx", "uvx"):
                    idx, wrapper_rejected = cls.skip_opt_tokens(
                        tokens,
                        idx + 1,
                        cls.PKG_EXEC_VALUE_FLAGS,
                        lower_match=True,
                        reject_noop=strict_evidence,
                    )
                    if wrapper_rejected:
                        break
                    continue
                if low_tok == "timeout" and idx + 1 < len(tokens):
                    idx, wrapper_rejected = cls.skip_opt_tokens(
                        tokens,
                        idx + 1,
                        cls.TIMEOUT_VALUE_FLAGS,
                        lower_match=True,
                        reject_noop=strict_evidence,
                    )
                    if wrapper_rejected:
                        break
                    if idx < len(tokens):
                        idx += 1  # consume duration operand
                    continue
                if low_tok in ("poetry", "pipenv", "uv") and idx + 1 < len(tokens) and tokens[idx + 1].lower() == "run":
                    idx, wrapper_rejected = cls.skip_opt_tokens(
                        tokens,
                        idx + 2,
                        cls.RUNNER_RUN_VALUE_FLAGS,
                        lower_match=True,
                        reject_noop=strict_evidence,
                    )
                    if wrapper_rejected:
                        break
                    continue
                if low_tok in ("bundle", "bundler") and idx + 1 < len(tokens) and tokens[idx + 1].lower() == "exec":
                    idx += 2
                    continue
                break
            if wrapper_rejected or idx >= len(tokens):
                continue
            raw_verb = tokens[idx]
            verb = cls.norm_verb(raw_verb)
            arg_tokens = tokens[idx + 1 :]
            if strict_evidence:
                allow_short_clusters = verb not in cls.SINGLE_DASH_LONG_FLAG_VERBS
                has_noop_flag = False
                for a in arg_tokens:
                    if a in cls.NOOP_SHORT_FLAGS or a.lower() in cls.NOOP_FLAGS:
                        has_noop_flag = True
                        break
                    if allow_short_clusters and re.fullmatch(r"-[A-Za-z]{2,}", a) and ("V" in a[1:] or "h" in a[1:]):
                        has_noop_flag = True
                        break
                if has_noop_flag:
                    continue
                pre_dd_args = arg_tokens[: arg_tokens.index("--")] if "--" in arg_tokens else arg_tokens
                if verb in cls.SHORT_V_VERSION_VERBS:
                    if any(
                        a == "-v" or (allow_short_clusters and re.fullmatch(r"-[A-Za-z]{2,}", a) and "v" in a[1:])
                        for a in pre_dd_args
                    ):
                        continue
                if verb in cls.LEADING_V_VERSION_VERBS:
                    saw_leading_v = False
                    k = 0
                    while k < len(pre_dd_args):
                        tok_a = pre_dd_args[k]
                        if tok_a == "-v" or (allow_short_clusters and re.fullmatch(r"-[A-Za-z]{2,}", tok_a) and "v" in tok_a[1:]):
                            saw_leading_v = True
                            break
                        if tok_a.startswith("-"):
                            if (
                                tok_a.lower() in cls.LEADING_V_VALUE_FLAGS_LOWER
                                and not (verb in ("node", "nodejs") and tok_a.lower() == "-c")
                                and "=" not in tok_a
                            ):
                                k += 2
                                continue
                            k += 1
                            continue
                        break
                    if saw_leading_v:
                        continue
                if verb in cls.BARE_V_VERSION_COMPILERS and "-v" in pre_dd_args:
                    has_source_operand = False
                    k = 0
                    while k < len(pre_dd_args):
                        tok_a = pre_dd_args[k]
                        if tok_a.startswith("-"):
                            if tok_a in cls.COMPILER_VALUE_FLAGS and "=" not in tok_a:
                                k += 2
                                continue
                            k += 1
                            continue
                        has_source_operand = True
                        break
                    if not has_source_operand:
                        continue

            seg_kind = ""
            seg_syn_lang = ""
            seg_cat = ""
            if verb in _COMPILER_OR_TEST_CMD_VERBS:
                seg_kind = "full"
                seg_cat = cls._category_for_verb(verb, arg_tokens)
            elif verb == "plumb-guard":
                rest = cls.extract_subcmd_positionals(verb, arg_tokens, strict=strict_evidence)
                if rest:
                    sub = rest[0]
                    if sub in ("verify-invariants", "self-audit"):
                        seg_kind = "full"
                        seg_cat = "lint"
                    elif sub == "test-boundary" and len(rest) > 1 and rest[1] in (
                        "verify", "run-reproducible", "ledger-run", "ledger-status",
                    ):
                        seg_kind = "full"
                        seg_cat = "test"
            elif verb in _SUBCMD_BUILD_RUNNERS:
                rest = cls.extract_subcmd_positionals(verb, arg_tokens, strict=strict_evidence)
                if rest:
                    sub = (
                        rest[1]
                        if (rest[0] == "run" and len(rest) > 1 and verb in ("npm", "pnpm", "yarn", "bun"))
                        else rest[0]
                    )
                    if sub in _SUBCMD_BUILD_RUNNERS[verb] or sub.startswith(
                        ("test:", "build:", "lint:", "typecheck:", "check:", "verify:", "test-", "check-", "lint-")
                    ):
                        seg_kind = "full"
                        seg_cat = cls._category_for_subcmd(sub)
            elif re.fullmatch(r"python(?:3(?:\.\d+)?)?|py", verb):
                j = idx + 1
                while j < len(tokens):
                    tok_j = tokens[j]
                    if tok_j == "-m" and j + 1 < len(tokens):
                        mod = tokens[j + 1].lower()
                        after_mod = tokens[j + 2 :]
                        if mod in cls.SYNTAX_ONLY_PY_MODULES:
                            if not strict_evidence or any(t for t in after_mod if not t.startswith("-")):
                                seg_kind = "syntax_only"
                                seg_syn_lang = "py"
                                seg_cat = "syntax"
                        elif mod in _PY_M_BUILD_MODULES:
                            seg_kind = "full"
                            seg_cat = cls._category_for_py_module(mod)
                        break
                    if tok_j in ("-W", "-X", "--check-hash-based-pycs"):
                        j += 2
                        continue
                    if not tok_j.startswith("-"):
                        base_s = tok_j.replace("\\", "/").rsplit("/", 1)[-1]
                        if cls.CUSTOM_VERIFY_SCRIPT_RE.match(base_s):
                            seg_kind = "full"
                            seg_cat = cls._category_for_script_name(base_s)
                        break
                    j += 1
            elif verb in cls.SCRIPT_INTERP_VERBS:
                if strict_evidence and verb in ("sh", "bash", "zsh", "dash", "ksh") and any(
                    re.fullmatch(r"-[A-Za-z]*n[A-Za-z]*", a) for a in arg_tokens
                ):
                    continue
                if verb in ("node", "nodejs"):
                    has_node_eval = False
                    has_node_test = False
                    has_node_check = False
                    first_script = ""
                    ni = 0
                    while ni < len(arg_tokens):
                        na = arg_tokens[ni]
                        if na == "--":
                            if ni + 1 < len(arg_tokens):
                                first_script = arg_tokens[ni + 1]
                            break
                        low_na = na.lower()
                        if low_na in ("-e", "--eval", "-p", "--print") or low_na.startswith(("--eval=", "--print=")):
                            has_node_eval = True
                            break
                        if re.fullmatch(r"-[A-Za-z]{2,}", na) and ("e" in na[1:] or "p" in na[1:]):
                            has_node_eval = True
                            break
                        if low_na == "--test":
                            has_node_test = True
                            ni += 1
                            continue
                        if low_na in ("-c", "--check"):
                            has_node_check = True
                            ni += 1
                            continue
                        if na.startswith("-"):
                            if "=" not in low_na and low_na in cls.NODE_VALUE_FLAGS_LOWER and ni + 1 < len(arg_tokens):
                                ni += 2
                            else:
                                ni += 1
                            continue
                        first_script = na
                        break
                    if not has_node_eval:
                        if has_node_test:
                            seg_kind = "full"
                            seg_cat = "test"
                        elif has_node_check and first_script:
                            seg_kind = "syntax_only"
                            seg_syn_lang = "js"
                            seg_cat = "syntax"
                        elif first_script:
                            base_s = first_script.replace("\\", "/").rsplit("/", 1)[-1]
                            if cls.CUSTOM_VERIFY_SCRIPT_RE.match(base_s):
                                seg_kind = "full"
                                seg_cat = cls._category_for_script_name(base_s)
                else:
                    for j in range(idx + 1, len(tokens)):
                        if not tokens[j].startswith("-"):
                            base_s = tokens[j].replace("\\", "/").rsplit("/", 1)[-1]
                            if cls.CUSTOM_VERIFY_SCRIPT_RE.match(base_s):
                                seg_kind = "full"
                                seg_cat = cls._category_for_script_name(base_s)
                            break
            else:
                base_v = raw_verb.replace("\\", "/").rsplit("/", 1)[-1]
                if cls.CUSTOM_VERIFY_SCRIPT_RE.match(base_v) and (
                    "/" in raw_verb or "\\" in raw_verb or raw_verb.startswith(".")
                ):
                    seg_kind = "full"
                    seg_cat = cls._category_for_script_name(base_v)

            if seg_kind:
                if strict_evidence and negated:
                    return "", "", ()
                credited.append((seg_idx, seg_kind, seg_syn_lang, seg_cat or "verify", errexit_active))

        if not credited:
            return "", "", ()
        if not strict_evidence:
            all_cats = tuple(dict.fromkeys(sc for _si, _sk, _sl, sc, _se in credited))
            for _si, sk, _sl, _sc, _se in reversed(credited):
                if sk == "full":
                    return "full", "", all_cats
            return credited[-1][1], credited[-1][2], all_cats

        surviving: List[Tuple[str, str, str]] = []
        for s_idx, s_kind, s_lang, s_cat, s_errexit in credited:
            masked = False
            for tail_idx in range(s_idx, len(seps)):
                if seps[tail_idx] in (";", "\n") and any(s for s in segs[tail_idx + 1 :]):
                    if not s_errexit or any(d > s_idx for d in errexit_disabled_at):
                        masked = True
                        break
                    if any(seps[k] == "&&" for k in range(s_idx, tail_idx)):
                        masked = True
                        break
                    # Check whether an earlier `&&` in the same `;`/`\n` clause suppresses `set -e`
                    k_back = s_idx - 1
                    while k_back >= 0 and seps[k_back] not in (";", "\n"):
                        if seps[k_back] == "&&":
                            masked = True
                            break
                        k_back -= 1
                    if masked:
                        break
            if not masked:
                surviving.append((s_kind, s_lang, s_cat))

        if not surviving:
            return "", "", ()
        surv_cats = tuple(dict.fromkeys(sc for _sk, _sl, sc in surviving))
        for sk, _sl, _sc in surviving:
            if sk == "full":
                return "full", "", surv_cats
        return surviving[-1][0], surviving[-1][1], surv_cats

    @classmethod
    def classify_with_lang(cls, cmd_line: str, *, strict_evidence: bool = True) -> Tuple[str, str]:
        """
        Classifies a shell command as `("full", "")`, `("syntax_only", "py"|"js")`, or `("", "")`.
        """
        kind, lang, _cats = cls.classify_with_categories(cmd_line, strict_evidence=strict_evidence)
        return kind, lang


def _extract_cmd_from_args_obj(args_obj: Any) -> str:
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
        for k in ("CommandLine", "command", "cmd", "command_line"):
            v = args_obj.get(k)
            if isinstance(v, str) and v.strip():
                unwrapped = _VerificationCmdSpecs.unwrap_json_str(v)
                if unwrapped:
                    return unwrapped
    return ""


def _extract_entry_command_line(entry: Dict[str, Any]) -> str:
    for k in ("CommandLine", "command", "cmd"):
        v = entry.get(k)
        if isinstance(v, str) and v.strip():
            unwrapped = _VerificationCmdSpecs.unwrap_json_str(v)
            if unwrapped:
                return unwrapped
    for ak in ("args", "tool_args", "arguments", "input"):
        c = _extract_cmd_from_args_obj(entry.get(ak))
        if c:
            return c
    return ""


def _scrub_shell_quotes_and_substitutions(cmd_line: str) -> Optional[str]:
    """Scrubs quoted literals and POSIX escaped metacharacters; returns None on command substitution or unclosed quotes.

    Single-token quoted literals free of whitespace and shell metacharacters (e.g. `"-v"`, `"--version"`)
    and backslash-escaped non-metacharacters (e.g. `\\-v`) are unquoted/unescaped so no-op flags cannot
    evade strict verification classification.
    """
    out: List[str] = []
    n = len(cmd_line)
    i = 0
    _meta_chars = set(" \t;|&<>()'\"$`\\#\n")
    while i < n:
        ch = cmd_line[i]
        if ch == "\\":
            if i + 1 >= n:
                return None
            nxt = cmd_line[i + 1]
            if nxt in _meta_chars:
                out.append("_")
                i += 2
            elif nxt == "-" or (out and out[-1] == "-" and nxt.isalpha()):
                out.append(nxt)
                i += 2
            else:
                out.append("\\")
                i += 1
            continue
        if ch == "`" or (ch == "$" and i + 1 < n and cmd_line[i + 1] == "("):
            return None
        if ch == "'":
            j = cmd_line.find("'", i + 1)
            if j == -1:
                return None
            inner = cmd_line[i + 1 : j]
            if inner and not any(c in _meta_chars for c in inner):
                out.append(inner)
            else:
                out.append("__Q__")
            i = j + 1
            continue
        if ch == '"':
            j = i + 1
            buf: List[str] = []
            closed = False
            while j < n:
                c = cmd_line[j]
                if c == "\\":
                    if j + 1 >= n:
                        return None
                    nxt_dq = cmd_line[j + 1]
                    if nxt_dq in ('"', "\\", "$", "`"):
                        buf.append(nxt_dq)
                    else:
                        buf.append("\\")
                        buf.append(nxt_dq)
                    j += 2
                    continue
                if c == "`" or (c == "$" and j + 1 < n and cmd_line[j + 1] == "("):
                    return None
                if c == '"':
                    closed = True
                    i = j + 1
                    break
                buf.append(c)
                j += 1
            if not closed:
                return None
            inner = "".join(buf)
            if inner and not any(c in _meta_chars for c in inner):
                out.append(inner)
            else:
                out.append("__Q__")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _classify_verification_command(cmd_line: str, *, strict_evidence: bool = True) -> str:
    """
    Classifies a shell command as `"full"` (compiler/typechecker/linter/test runner or repo verify script),
    `"syntax_only"` (`python -m py_compile` / `compileall` / `node -c` with explicit targets), or `""`.
    When `strict_evidence=True`, fails closed on unquoted comments, command substitution/unclosed quotes,
    failure-masking separators (`||`, `&`, pipes without `pipefail`, trailing `;`/`\n` without safe `set -e`),
    `!` negation, shell control flow (`if`/`case`/`while`/`until`), and no-op flags (`--version`, `--collect-only`, `--no-run`, `bash -n`).
    """
    return _VerificationCmdSpecs.classify_with_lang(cmd_line, strict_evidence=strict_evidence)[0]


def _invokes_compiler_or_test_runner(cmd_line: str) -> bool:
    """Returns True when any shell segment in `cmd_line` invokes a compiler, typechecker, linter, or test runner."""
    return bool(_classify_verification_command(cmd_line, strict_evidence=False))
