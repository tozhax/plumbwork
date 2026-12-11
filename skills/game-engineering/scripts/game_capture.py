#!/usr/bin/env python3
"""
skills/game-engineering/scripts/game_capture.py — Deterministic Game Visual Contact-Sheet Composer & Playtest Gate
Part of Plumbwork (https://github.com/tozhax/plumbwork)
Zero mandatory dependencies: pure Python 3.10+ stdlib PNG codec, Contact Sheet composer, and telemetry evaluator.
Optional live capture subcommands (`capture-web`, `capture-godot`) require local Python `playwright` or `godot`/`godot4`
and fail closed with `exit 2` when absent (never auto-installs packages per `GEMINI.md` Rule 12).

Subcommands:
  evaluate       Evaluate captured PNG frames + telemetry.json and optionally compose a labeled Contact Sheet PNG.
  compose        Compose labeled PNG files into a single grid Contact Sheet PNG readable by `game-visual-auditor`.
  capture-web    Run optional headless Playwright capture against a loopback game build, then evaluate + compose.
  capture-godot  Run optional Godot CLI capture against a Godot 4 project, then evaluate + compose.

Exit codes:
  0  All capture & telemetry gates passed
  1  One or more deterministic visual/runtime checks failed
  2  Argument, IO, corrupt PNG/JSON, confinement, or missing optional binary/library (`BLOCKED`)
"""

from __future__ import annotations

import argparse
import binascii
import http.cookies
import http.server
import json
import math
import mimetypes
import os
import re
import secrets
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import zlib
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

MAX_PNG_FILE_BYTES = 25 * 1024 * 1024
MAX_IMAGE_DIM = 4096
MIN_CELL_DIM = 16
MAX_DECOMPRESSED_BYTES = 64 * 1024 * 1024
MAX_TELEMETRY_BYTES = 4 * 1024 * 1024
MAX_SERVED_FILE_BYTES = 25 * 1024 * 1024
MAX_SCENARIOS = 64
MAX_SHEET_CELLS = 64
MAX_TOTAL_DECODED_FRAMES = 64
MAX_ACTIONS_PER_SCENARIO = 64
MAX_SCENARIO_TICKS = 3600
MAX_WAIT_UNTIL_POLLS = 120
MAX_TOTAL_RUN_TICKS = 14400
DEFAULT_WEB_CAPTURE_TIMEOUT_S = 180.0
MAX_BURST_FRAMES = 8
MAX_BURST_STEP_TICKS = 60
MAX_ASSERTIONS_PER_SCENARIO = 16
MAX_GODOT_FRAMES = 7200
MAX_GODOT_FPS = 240
MAX_MOVIE_SAMPLES = 8

DEFAULT_REQUIRED_SCENARIOS: Tuple[str, ...] = (
    "title",
    "play_start",
    "mid_action",
    "gameover",
    "post_restart",
)
DEFAULT_MAX_FRAME_MS = 16.67
DEFAULT_MIN_LUMA_STDDEV = 2.0
DEFAULT_MIN_MOTION_MAD = 0.5

_PNG_SIG = b"\x89PNG\r\n\x1a\n"
_SAFE_SCENARIO_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SAFE_FIELD_SEG_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_SOFTWARE_RENDERER_RE = re.compile(
    r"(?:swiftshader|llvmpipe|lavapipe|software|basic render driver|mesa offscreen)",
    re.IGNORECASE,
)
_TERMINAL_MODES: FrozenSet[str] = frozenset(
    {"gameover", "game_over", "dead", "defeat", "lost", "ended", "victory", "win"}
)
_VALID_PRED_OPS: FrozenSet[str] = frozenset({"eq", "ne", "gt", "gte", "lt", "lte", "in", "exists"})
_VALID_MOUSE_BUTTONS: FrozenSet[str] = frozenset({"left", "middle", "right"})
_VALID_ACTION_TYPES: FrozenSet[str] = frozenset(
    {"key_down", "key_up", "key_press", "click", "move", "drag", "wheel", "tap", "wait_ticks"}
)

# Minimal crisp 5x7 uppercase/digit/symbol bitmap font for Contact Sheet cell headers.
_FONT_5X7: Dict[str, Tuple[str, ...]] = {
    "A": ("01110", "10001", "10001", "11111", "10001", "10001", "10001"),
    "B": ("11110", "10001", "10001", "11110", "10001", "10001", "11110"),
    "C": ("01110", "10001", "10000", "10000", "10000", "10001", "01110"),
    "D": ("11100", "10010", "10001", "10001", "10001", "10010", "11100"),
    "E": ("11111", "10000", "10000", "11110", "10000", "10000", "11111"),
    "F": ("11111", "10000", "10000", "11110", "10000", "10000", "10000"),
    "G": ("01110", "10001", "10000", "10111", "10001", "10001", "01110"),
    "H": ("10001", "10001", "10001", "11111", "10001", "10001", "10001"),
    "I": ("01110", "00100", "00100", "00100", "00100", "00100", "01110"),
    "J": ("00111", "00010", "00010", "00010", "00010", "10010", "01100"),
    "K": ("10001", "10010", "10100", "11000", "10100", "10010", "10001"),
    "L": ("10000", "10000", "10000", "10000", "10000", "10000", "11111"),
    "M": ("10001", "11011", "10101", "10101", "10001", "10001", "10001"),
    "N": ("10001", "11001", "10101", "10011", "10001", "10001", "10001"),
    "O": ("01110", "10001", "10001", "10001", "10001", "10001", "01110"),
    "P": ("11110", "10001", "10001", "11110", "10000", "10000", "10000"),
    "Q": ("01110", "10001", "10001", "10001", "10101", "10010", "01101"),
    "R": ("11110", "10001", "10001", "11110", "10100", "10010", "10001"),
    "S": ("01111", "10000", "10000", "01110", "00001", "00001", "11110"),
    "T": ("11111", "00100", "00100", "00100", "00100", "00100", "00100"),
    "U": ("10001", "10001", "10001", "10001", "10001", "10001", "01110"),
    "V": ("10001", "10001", "10001", "10001", "10001", "01010", "00100"),
    "W": ("10001", "10001", "10001", "10101", "10101", "11011", "10001"),
    "X": ("10001", "10001", "01010", "00100", "01010", "10001", "10001"),
    "Y": ("10001", "10001", "01010", "00100", "00100", "00100", "00100"),
    "Z": ("11111", "00001", "00010", "00100", "01000", "10000", "11111"),
    "0": ("01110", "10011", "10101", "10101", "11001", "10001", "01110"),
    "1": ("00100", "01100", "00100", "00100", "00100", "00100", "01110"),
    "2": ("01110", "10001", "00001", "00110", "01000", "10000", "11111"),
    "3": ("11110", "00001", "00001", "01110", "00001", "00001", "11110"),
    "4": ("00010", "00110", "01010", "10010", "11111", "00010", "00010"),
    "5": ("11111", "10000", "11110", "00001", "00001", "10001", "01110"),
    "6": ("01110", "10000", "11110", "10001", "10001", "10001", "01110"),
    "7": ("11111", "00001", "00010", "00100", "01000", "01000", "01000"),
    "8": ("01110", "10001", "10001", "01110", "10001", "10001", "01110"),
    "9": ("01110", "10001", "10001", "01111", "00001", "00001", "01110"),
    "_": ("00000", "00000", "00000", "00000", "00000", "00000", "11111"),
    "-": ("00000", "00000", "00000", "11111", "00000", "00000", "00000"),
    "+": ("00000", "00100", "00100", "11111", "00100", "00100", "00000"),
    ":": ("00000", "00100", "00100", "00000", "00100", "00100", "00000"),
    ".": ("00000", "00000", "00000", "00000", "00000", "01100", "01100"),
    "[": ("01110", "01000", "01000", "01000", "01000", "01000", "01110"),
    "]": ("01110", "00010", "00010", "00010", "00010", "00010", "01110"),
    " ": ("00000", "00000", "00000", "00000", "00000", "00000", "00000"),
}


@dataclass(frozen=True)
class CaptureFinding:
    check: str
    severity: str
    scenario: str
    message: str
    detail: Dict[str, Any]


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant rejected: {token!r}")


def _loads_strict_json(raw_text: str) -> Any:
    return json.loads(raw_text, parse_constant=_reject_json_constant)


def _validate_scenario_name(raw_name: Any) -> str:
    if not isinstance(raw_name, str):
        raise ValueError(f"Scenario name must be a string, got {type(raw_name).__name__}")
    name = raw_name.strip()
    if not _SAFE_SCENARIO_NAME_RE.match(name) or ".." in name:
        raise ValueError(f"Unsafe or invalid scenario name rejected: {raw_name!r}")
    return name


def _parse_non_bool_int(val: Any, field_name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"`{field_name}` must be an integer (non-bool), got {val!r}")
    return val


def _parse_bounded_int(val: Any, field_name: str, min_val: int, max_val: int) -> int:
    parsed = _parse_non_bool_int(val, field_name)
    if parsed < min_val or parsed > max_val:
        raise ValueError(f"`{field_name}` must be in [{min_val}, {max_val}], got {parsed}")
    return parsed


def _parse_bounded_float(val: Any, field_name: str, min_val: float, max_val: float) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"`{field_name}` must be a finite number (non-bool), got {val!r}")
    fval = float(val)
    if not math.isfinite(fval) or fval < min_val or fval > max_val:
        raise ValueError(f"`{field_name}` must be finite in [{min_val}, {max_val}], got {val!r}")
    return fval


def _parse_strict_bool(val: Any, field_name: str) -> bool:
    if not isinstance(val, bool):
        raise ValueError(f"`{field_name}` must be a boolean, got {val!r}")
    return val


def _parse_key_name(val: Any, field_name: str) -> str:
    if not isinstance(val, str) or not (1 <= len(val) <= 32) or not all(32 <= ord(ch) <= 126 for ch in val):
        raise ValueError(f"`{field_name}` must be 1..32 printable ASCII chars, got {val!r}")
    return val


def _resolve_coord(raw_val: Any, limit: int, normalized: bool, field_name: str) -> float:
    if normalized:
        return _parse_bounded_float(raw_val, field_name, 0.0, 1.0) * float(limit)
    return _parse_bounded_float(raw_val, field_name, 0.0, float(limit))


def _validate_field_path(raw_field: Any, context: str) -> Tuple[str, ...]:
    if not isinstance(raw_field, str) or not raw_field.strip():
        raise ValueError(f"{context}: `field` must be a non-empty dotted path string")
    segs = tuple(raw_field.strip().split("."))
    if not (1 <= len(segs) <= 8):
        raise ValueError(f"{context}: `field` path depth must be 1..8, got {raw_field!r}")
    for seg in segs:
        if not _SAFE_FIELD_SEG_RE.match(seg) or seg.startswith("__"):
            raise ValueError(f"{context}: unsafe or invalid field segment {seg!r} in {raw_field!r}")
    return segs


def _validate_predicate(pred: Any, context: str) -> Dict[str, Any]:
    if not isinstance(pred, dict):
        raise ValueError(f"{context}: predicate must be an object")
    _validate_field_path(pred.get("field"), context)
    op = pred.get("op")
    if not isinstance(op, str) or op not in _VALID_PRED_OPS:
        raise ValueError(f"{context}: unsupported predicate `op` {op!r} (allowed: {sorted(_VALID_PRED_OPS)})")
    if op == "exists":
        want = True if "value" not in pred else _parse_strict_bool(pred["value"], f"{context}.value")
        return {"field": pred["field"].strip(), "op": op, "value": want}
    if "value" not in pred:
        raise ValueError(f"{context}: predicate `{op}` requires a `value` field")
    val = pred["value"]
    if op == "in":
        if not isinstance(val, list) or len(val) > 64:
            raise ValueError(f"{context}: predicate `in` requires a list `value` (<= 64 items)")
    elif op in ("gt", "gte", "lt", "lte"):
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)):
            raise ValueError(f"{context}: predicate `{op}` requires a finite non-bool numeric `value`")
    return {"field": pred["field"].strip(), "op": op, "value": val}


def _resolve_state_field(state_snap: Dict[str, Any], field_path: str) -> Tuple[bool, Any]:
    segs = _validate_field_path(field_path, "predicate")
    cur: Any = state_snap
    for seg in segs:
        if not isinstance(cur, dict) or seg not in cur:
            return False, None
        cur = cur[seg]
    return True, cur


def _bool_safe_equal(a: Any, b: Any, _depth: int = 0) -> bool:
    if _depth > 16:
        raise ValueError("Predicate comparison nesting exceeds maximum depth (16)")
    if isinstance(a, bool) != isinstance(b, bool):
        return False
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_bool_safe_equal(x, y, _depth + 1) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_bool_safe_equal(a[k], b[k], _depth + 1) for k in a)
    return bool(a == b)


def evaluate_state_predicate(state_snap: Any, pred: Dict[str, Any]) -> bool:
    """Evaluates a safe declarative predicate strictly in Python against a `__gameDebugState()` dict."""
    norm = _validate_predicate(pred, "predicate")
    if not isinstance(state_snap, dict):
        return False
    found, actual = _resolve_state_field(state_snap, norm["field"])
    op = norm["op"]
    expected = norm["value"]
    if op == "exists":
        return found is expected
    if not found:
        return False
    if op == "eq":
        return _bool_safe_equal(actual, expected)
    if op == "ne":
        return not _bool_safe_equal(actual, expected)
    if op == "in":
        return any(_bool_safe_equal(actual, item) for item in expected)
    if op in ("gt", "gte", "lt", "lte"):
        if isinstance(actual, bool) or not isinstance(actual, (int, float)) or not math.isfinite(float(actual)):
            return False
        af = float(actual)
        ef = float(expected)
        if op == "gt":
            return af > ef
        if op == "gte":
            return af >= ef
        if op == "lt":
            return af < ef
        return af <= ef
    return False


def _validate_web_scenario(sc: Any, width: int, height: int) -> Tuple[Dict[str, Any], bool]:
    """Validates a `capture-web` scenario object and returns `(normalized_scenario, uses_tap)`."""
    if not isinstance(sc, dict):
        raise ValueError("Each scenario entry in --scenarios must be an object.")
    sc_name = _validate_scenario_name(sc.get("name"))
    has_actions = "actions" in sc and sc["actions"] is not None
    has_legacy_keys = "keys" in sc and bool(sc["keys"])
    has_legacy_ticks = "ticks" in sc and sc["ticks"] is not None
    if has_actions and (has_legacy_keys or has_legacy_ticks):
        raise ValueError(f"Scenario `{sc_name}` cannot mix `actions` with legacy `keys`/`ticks`.")

    uses_tap = False
    total_ticks = 0
    norm_actions: Optional[List[Dict[str, Any]]] = None
    norm_keys: List[str] = []
    norm_ticks = 0

    if has_actions:
        raw_actions = sc["actions"]
        if not isinstance(raw_actions, list) or len(raw_actions) > MAX_ACTIONS_PER_SCENARIO:
            raise ValueError(
                f"Scenario `{sc_name}` `actions` must be a list of <= {MAX_ACTIONS_PER_SCENARIO} items."
            )
        norm_actions = []
        for idx, raw_act in enumerate(raw_actions):
            if not isinstance(raw_act, dict):
                raise ValueError(f"Scenario `{sc_name}` action[{idx}] must be an object.")
            atype = raw_act.get("type")
            if not isinstance(atype, str) or atype not in _VALID_ACTION_TYPES:
                raise ValueError(f"Scenario `{sc_name}` action[{idx}] unsupported type {atype!r}.")
            ctx = f"scenario `{sc_name}` action[{idx}]"
            if atype in ("key_down", "key_up", "key_press"):
                key = _parse_key_name(raw_act.get("key"), f"{ctx}.key")
                norm_actions.append({"type": atype, "key": key})
            elif atype == "wait_ticks":
                t = _parse_bounded_int(raw_act.get("ticks"), f"{ctx}.ticks", 1, 1200)
                total_ticks += t
                norm_actions.append({"type": atype, "ticks": t})
            elif atype == "wheel":
                dx = _parse_bounded_float(raw_act.get("dx", 0.0), f"{ctx}.dx", -10000.0, 10000.0)
                dy = _parse_bounded_float(raw_act.get("dy", 0.0), f"{ctx}.dy", -10000.0, 10000.0)
                norm_actions.append({"type": atype, "dx": dx, "dy": dy})
            elif atype in ("click", "move", "tap"):
                normalized = _parse_strict_bool(raw_act.get("normalized", False), f"{ctx}.normalized")
                x = _resolve_coord(raw_act.get("x"), width, normalized, f"{ctx}.x")
                y = _resolve_coord(raw_act.get("y"), height, normalized, f"{ctx}.y")
                entry: Dict[str, Any] = {"type": atype, "x": x, "y": y}
                if atype == "click":
                    btn = raw_act.get("button", "left")
                    if not isinstance(btn, str) or btn not in _VALID_MOUSE_BUTTONS:
                        raise ValueError(f"{ctx}.button must be one of {sorted(_VALID_MOUSE_BUTTONS)}")
                    entry["button"] = btn
                if atype == "tap":
                    uses_tap = True
                norm_actions.append(entry)
            elif atype == "drag":
                normalized = _parse_strict_bool(raw_act.get("normalized", False), f"{ctx}.normalized")
                fx = _resolve_coord(raw_act.get("from_x"), width, normalized, f"{ctx}.from_x")
                fy = _resolve_coord(raw_act.get("from_y"), height, normalized, f"{ctx}.from_y")
                tx = _resolve_coord(raw_act.get("to_x"), width, normalized, f"{ctx}.to_x")
                ty = _resolve_coord(raw_act.get("to_y"), height, normalized, f"{ctx}.to_y")
                steps = _parse_bounded_int(raw_act.get("steps", 5), f"{ctx}.steps", 1, 30)
                norm_actions.append(
                    {"type": atype, "from_x": fx, "from_y": fy, "to_x": tx, "to_y": ty, "steps": steps}
                )
    else:
        raw_keys = sc.get("keys", [])
        if not isinstance(raw_keys, list) or len(raw_keys) > 32:
            raise ValueError(f"Scenario `{sc_name}` `keys` must be a list of <= 32 key strings.")
        norm_keys = [_parse_key_name(k, f"{sc_name}.keys[{i}]") for i, k in enumerate(raw_keys)]
        norm_ticks = _parse_bounded_int(sc.get("ticks", 0), f"{sc_name}.ticks", 0, MAX_SCENARIO_TICKS)
        total_ticks += norm_ticks

    burst_frames = _parse_bounded_int(sc.get("burst_frames", 1), f"{sc_name}.burst_frames", 1, MAX_BURST_FRAMES)
    burst_step_ticks = _parse_bounded_int(
        sc.get("burst_step_ticks", 6), f"{sc_name}.burst_step_ticks", 1, MAX_BURST_STEP_TICKS
    )
    total_ticks += (burst_frames - 1) * burst_step_ticks

    norm_wait_until: Optional[Dict[str, Any]] = None
    if sc.get("wait_until") is not None:
        raw_wu = sc["wait_until"]
        if not isinstance(raw_wu, dict):
            raise ValueError(f"Scenario `{sc_name}` `wait_until` must be an object.")
        pred_wu = _validate_predicate(raw_wu, f"{sc_name}.wait_until")
        max_wu_ticks = _parse_bounded_int(
            raw_wu.get("max_ticks", 600), f"{sc_name}.wait_until.max_ticks", 1, MAX_SCENARIO_TICKS
        )
        step_chunk = _parse_bounded_int(
            raw_wu.get("step_chunk", 10), f"{sc_name}.wait_until.step_chunk", 1, 120
        )
        if math.ceil(max_wu_ticks / step_chunk) > MAX_WAIT_UNTIL_POLLS:
            raise ValueError(
                f"Scenario `{sc_name}` `wait_until` requires {math.ceil(max_wu_ticks / step_chunk)} polls "
                f"(cap {MAX_WAIT_UNTIL_POLLS}); increase `step_chunk` or lower `max_ticks`."
            )
        total_ticks += max_wu_ticks
        norm_wait_until = {**pred_wu, "max_ticks": max_wu_ticks, "step_chunk": step_chunk}

    if total_ticks > MAX_SCENARIO_TICKS:
        raise ValueError(
            f"Scenario `{sc_name}` cumulative tick budget ({total_ticks}) exceeds cap ({MAX_SCENARIO_TICKS})."
        )

    norm_asserts: List[Dict[str, Any]] = []
    if sc.get("assert_state") is not None:
        raw_as = sc["assert_state"]
        if not isinstance(raw_as, list) or len(raw_as) > MAX_ASSERTIONS_PER_SCENARIO:
            raise ValueError(
                f"Scenario `{sc_name}` `assert_state` must be a list of <= {MAX_ASSERTIONS_PER_SCENARIO} predicates."
            )
        norm_asserts = [_validate_predicate(a, f"{sc_name}.assert_state[{i}]") for i, a in enumerate(raw_as)]

    debug_overlay: Optional[bool] = None
    if sc.get("debug_overlay") is not None:
        debug_overlay = _parse_strict_bool(sc["debug_overlay"], f"{sc_name}.debug_overlay")
    input_injected = _parse_strict_bool(sc.get("input_injected", False), f"{sc_name}.input_injected")
    expect_terminal = _parse_strict_bool(
        sc.get("expect_terminal_mode", False), f"{sc_name}.expect_terminal_mode"
    )

    return (
        {
            "name": sc_name,
            "actions": norm_actions,
            "keys": norm_keys,
            "ticks": norm_ticks,
            "burst_frames": burst_frames,
            "burst_step_ticks": burst_step_ticks,
            "wait_until": norm_wait_until,
            "assert_state": norm_asserts,
            "debug_overlay": debug_overlay,
            "input_injected": input_injected,
            "expect_terminal_mode": expect_terminal,
        },
        uses_tap,
    )


def _emit_blocked(msg: str, as_json: bool) -> int:
    if as_json:
        print(json.dumps({"ok": False, "blocked": True, "error": msg}, indent=2))
    else:
        print(f"[BLOCKED] {msg}", file=sys.stderr)
    return 2


def _print_cli_findings_and_advisories(result: Dict[str, Any]) -> None:
    for f in result.get("findings", []):
        print(f"[{f['severity']}] {f['check']} ({f['scenario']}): {f['message']}")
    for adv in result.get("advisories", []):
        print(f"[{adv.get('severity', 'INFO')}] {adv.get('check', 'advisory')} ({adv.get('scenario', 'runtime')}): {adv.get('message', '')}")


def _reject_symlink_ancestors(path: Path, anchor: Optional[Path] = None) -> None:
    """Rejects `path` or any component below `anchor` (or `path` itself and existing ancestors) if symlinked."""
    lex = Path(os.path.abspath(str(path)))
    if anchor is not None:
        anchor_abs = Path(os.path.abspath(str(anchor)))
        try:
            rel = lex.relative_to(anchor_abs)
        except ValueError as exc:
            raise ValueError(f"Path `{path}` escapes anchor `{anchor}`") from exc
        cur = anchor_abs
        if cur.is_symlink():
            raise ValueError(f"Refusing symlink anchor: {cur}")
        for part in rel.parts:
            cur = cur / part
            if cur.is_symlink():
                raise ValueError(f"Refusing symlink component: {cur}")
        return

    # Check leaf and all user-level ancestor directories (skip OS top-level root aliases like /var, /tmp on macOS)
    cur = lex
    if cur.is_symlink():
        raise ValueError(f"Refusing symlink target: {cur}")
    anc = cur.parent
    while anc != anc.parent:
        if os.name != "nt" and len(anc.parts) <= 2:
            break
        if anc.is_symlink():
            raise ValueError(f"Refusing symlink ancestor directory: {anc}")
        anc = anc.parent


def _read_fd_bounded(fd: int, path_desc: str, max_bytes: int) -> bytes:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing non-regular file: {path_desc}")
    if st.st_size > max_bytes:
        raise ValueError(f"File exceeds {max_bytes}-byte cap: {path_desc} ({st.st_size} bytes)")
    chunks: List[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"File exceeded {max_bytes}-byte cap while reading: {path_desc}")
        chunks.append(chunk)
    return b"".join(chunks)


def _read_regular_bytes_nofollow(path: Path, max_bytes: int) -> bytes:
    _reject_symlink_ancestors(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(str(path), flags)
    try:
        return _read_fd_bounded(fd, str(path), max_bytes)
    finally:
        os.close(fd)


def _split_confined_rel_parts(rel_name: str, *, reject_dotfiles: bool = False) -> List[str]:
    if not isinstance(rel_name, str) or "\x00" in rel_name:
        raise ValueError(f"Invalid frame/asset path: {rel_name!r}")
    norm = rel_name.replace("\\", "/").strip()
    if not norm or norm.startswith(("/", "~")) or re.match(r"^[A-Za-z]:", norm) or "://" in norm:
        raise ValueError(f"Refusing non-relative path: {rel_name!r}")
    parts = [p for p in norm.split("/") if p and p != "."]
    if not parts or any(p == ".." for p in parts):
        raise ValueError(f"Refusing path traversal: {rel_name!r}")
    if reject_dotfiles and any(p.startswith(".") for p in parts):
        raise ValueError(f"Refusing dotfile/hidden path segment: {rel_name!r}")
    return parts


def _ensure_confined_file(base_dir: Path, rel_name: str, *, reject_dotfiles: bool = False) -> Path:
    parts = _split_confined_rel_parts(rel_name, reject_dotfiles=reject_dotfiles)
    base_abs = Path(os.path.abspath(str(base_dir)))
    if base_abs.is_symlink():
        raise ValueError(f"Refusing symlink base directory: {base_dir}")
    cur = base_abs
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"Refusing symlink component in path: {rel_name!r}")
    base_res = base_abs.resolve()
    cur_res = cur.resolve()
    cur_res.relative_to(base_res)
    return cur


def _read_confined_bytes_dirfd(
    base_dir: Path, rel_name: str, max_bytes: int, *, reject_dotfiles: bool = False
) -> Tuple[Path, bytes]:
    """Reads `rel_name` inside `base_dir` via step-by-step `O_DIRECTORY | O_NOFOLLOW` `dir_fd` on POSIX."""
    parts = _split_confined_rel_parts(rel_name, reject_dotfiles=reject_dotfiles)
    target = _ensure_confined_file(base_dir, rel_name, reject_dotfiles=reject_dotfiles)
    if hasattr(os, "O_DIRECTORY") and os.name != "nt":
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
        leaf_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        cur_fd = -1
        try:
            cur_fd = os.open(str(Path(os.path.abspath(str(base_dir)))), dir_flags)
            for seg in parts[:-1]:
                nxt = os.open(seg, dir_flags, dir_fd=cur_fd)
                os.close(cur_fd)
                cur_fd = nxt
            leaf_fd = os.open(parts[-1], leaf_flags, dir_fd=cur_fd)
            try:
                return target, _read_fd_bounded(leaf_fd, str(target), max_bytes)
            finally:
                os.close(leaf_fd)
        finally:
            if cur_fd >= 0:
                os.close(cur_fd)
    return target, _read_regular_bytes_nofollow(target, max_bytes)


def _atomic_write_bytes_safe(path: Path, payload: bytes, prefix: str, suffix: str) -> None:
    _reject_symlink_ancestors(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    _reject_symlink_ancestors(path)
    fd, tmp_name = tempfile.mkstemp(prefix=prefix, suffix=suffix, dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(payload)
            fh.flush()
        os.replace(tmp_name, path)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def decode_png_rgba_bytes(raw: bytes, source_desc: str = "<bytes>") -> Tuple[int, int, bytearray]:
    """Pure-stdlib 8-bit non-interlaced PNG decoder returning `(width, height, rgba_bytearray)`."""
    if len(raw) < 33 or raw[:8] != _PNG_SIG:
        raise ValueError(f"Invalid PNG signature: {source_desc}")

    pos = 8
    width = height = bit_depth = color_type = interlace = -1
    palette: Optional[bytes] = None
    trns: Optional[bytes] = None
    idat_parts: List[bytes] = []
    saw_iend = False

    while pos + 12 <= len(raw):
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        data_start = pos + 8
        data_end = data_start + length
        if data_end + 4 > len(raw):
            raise ValueError(f"Truncated PNG chunk {ctype!r}: {source_desc}")
        cdata = raw[data_start:data_end]
        expected_crc = struct.unpack(">I", raw[data_end : data_end + 4])[0]
        actual_crc = binascii.crc32(ctype + cdata) & 0xFFFFFFFF
        if actual_crc != expected_crc:
            raise ValueError(f"PNG CRC mismatch in {ctype!r}: {source_desc}")
        pos = data_end + 4

        if ctype == b"IHDR":
            if length != 13:
                raise ValueError(f"Invalid IHDR length: {source_desc}")
            width, height, bit_depth, color_type, comp, filt, interlace = struct.unpack(">IIBBBBB", cdata)
            if width <= 0 or height <= 0 or width > MAX_IMAGE_DIM or height > MAX_IMAGE_DIM:
                raise ValueError(f"Unsupported PNG dimensions {width}x{height}: {source_desc}")
            if bit_depth != 8 or comp != 0 or filt != 0 or interlace != 0:
                raise ValueError(
                    f"Unsupported PNG format (bit_depth={bit_depth}, interlace={interlace}): {source_desc}"
                )
        elif ctype == b"PLTE":
            palette = cdata
        elif ctype == b"tRNS":
            trns = cdata
        elif ctype == b"IDAT":
            idat_parts.append(cdata)
        elif ctype == b"IEND":
            saw_iend = True
            break

    if not saw_iend:
        raise ValueError(f"Truncated PNG missing IEND chunk: {source_desc}")
    if width <= 0 or height <= 0 or not idat_parts:
        raise ValueError(f"Incomplete PNG image: {source_desc}")

    channels_map = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    if color_type not in channels_map:
        raise ValueError(f"Unsupported PNG color_type={color_type}: {source_desc}")
    bpp = channels_map[color_type]
    stride = width * bpp
    expected_raw = height * (stride + 1)
    rgba_bytes = width * height * 4
    if expected_raw > MAX_DECOMPRESSED_BYTES or rgba_bytes > MAX_DECOMPRESSED_BYTES:
        raise ValueError(f"Decoded PNG exceeds {MAX_DECOMPRESSED_BYTES}-byte limit: {source_desc}")

    decomp = zlib.decompressobj()
    try:
        inflated = decomp.decompress(b"".join(idat_parts), expected_raw + 1)
        if len(inflated) > expected_raw or decomp.unconsumed_tail:
            raise ValueError(f"PNG zlib stream exceeded expected image payload ({expected_raw} B): {source_desc}")
        inflated += decomp.flush()
    except zlib.error as exc:
        raise ValueError(f"Corrupt PNG zlib stream in {source_desc}: {exc}") from exc

    if not decomp.eof:
        raise ValueError(f"Truncated PNG zlib stream (missing EOF/Adler-32): {source_desc}")
    if len(inflated) != expected_raw or len(inflated) > MAX_DECOMPRESSED_BYTES:
        raise ValueError(
            f"PNG image payload length mismatch in {source_desc}: got {len(inflated)}, expected {expected_raw}"
        )

    recon = bytearray(height * stride)
    prev_row = bytearray(stride)
    src_off = 0
    for y in range(height):
        ftype = inflated[src_off]
        src_off += 1
        row_in = inflated[src_off : src_off + stride]
        src_off += stride
        row_out = bytearray(stride)
        if ftype == 0:
            row_out[:] = row_in
        elif ftype == 1:
            for i in range(stride):
                left = row_out[i - bpp] if i >= bpp else 0
                row_out[i] = (row_in[i] + left) & 0xFF
        elif ftype == 2:
            for i in range(stride):
                row_out[i] = (row_in[i] + prev_row[i]) & 0xFF
        elif ftype == 3:
            for i in range(stride):
                left = row_out[i - bpp] if i >= bpp else 0
                row_out[i] = (row_in[i] + ((left + prev_row[i]) >> 1)) & 0xFF
        elif ftype == 4:
            for i in range(stride):
                left = row_out[i - bpp] if i >= bpp else 0
                up = prev_row[i]
                up_left = prev_row[i - bpp] if i >= bpp else 0
                p_val = left + up - up_left
                pa = abs(p_val - left)
                pb = abs(p_val - up)
                pc = abs(p_val - up_left)
                pred = left if (pa <= pb and pa <= pc) else (up if pb <= pc else up_left)
                row_out[i] = (row_in[i] + pred) & 0xFF
        else:
            raise ValueError(f"Unknown PNG filter byte {ftype} at row {y}: {source_desc}")
        recon[y * stride : (y + 1) * stride] = row_out
        prev_row = row_out

    if color_type == 6:
        return width, height, recon

    rgba = bytearray(rgba_bytes)
    if color_type == 2:
        for i in range(width * height):
            si = i * 3
            di = i * 4
            rgba[di] = recon[si]
            rgba[di + 1] = recon[si + 1]
            rgba[di + 2] = recon[si + 2]
            rgba[di + 3] = 255
    elif color_type == 0:
        for i in range(width * height):
            g = recon[i]
            di = i * 4
            rgba[di] = g
            rgba[di + 1] = g
            rgba[di + 2] = g
            rgba[di + 3] = 255
    elif color_type == 4:
        for i in range(width * height):
            g = recon[i * 2]
            a = recon[i * 2 + 1]
            di = i * 4
            rgba[di] = g
            rgba[di + 1] = g
            rgba[di + 2] = g
            rgba[di + 3] = a
    elif color_type == 3:
        if not palette or len(palette) % 3 != 0:
            raise ValueError(f"Indexed PNG missing valid PLTE chunk: {source_desc}")
        n_entries = len(palette) // 3
        for i in range(width * height):
            idx = recon[i]
            if idx >= n_entries:
                raise ValueError(f"Palette index out of range in {source_desc}: {idx}")
            di = i * 4
            rgba[di] = palette[idx * 3]
            rgba[di + 1] = palette[idx * 3 + 1]
            rgba[di + 2] = palette[idx * 3 + 2]
            rgba[di + 3] = trns[idx] if (trns is not None and idx < len(trns)) else 255
    return width, height, rgba


def read_png_rgba(path: Path) -> Tuple[int, int, bytearray]:
    return decode_png_rgba_bytes(_read_regular_bytes_nofollow(path, MAX_PNG_FILE_BYTES), str(path))


def _png_chunk(ctype: bytes, data: bytes) -> bytes:
    crc = binascii.crc32(ctype + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)


def write_png_rgba(path: Path, width: int, height: int, rgba: bytes | bytearray) -> None:
    """Atomically writes an 8-bit RGBA PNG file with strict dimension and symlink-ancestor guards."""
    if width <= 0 or height <= 0 or width > MAX_IMAGE_DIM or height > MAX_IMAGE_DIM:
        raise ValueError(f"Invalid PNG dimensions {width}x{height} (must be 1..{MAX_IMAGE_DIM})")
    if len(rgba) != width * height * 4:
        raise ValueError(f"RGBA buffer length mismatch: {len(rgba)} != {width * height * 4}")
    stride = width * 4
    raw_rows = bytearray(height * (stride + 1))
    for y in range(height):
        dst = y * (stride + 1)
        raw_rows[dst] = 0
        raw_rows[dst + 1 : dst + 1 + stride] = rgba[y * stride : (y + 1) * stride]
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    compressed = zlib.compress(bytes(raw_rows), level=6)
    png_bytes = _PNG_SIG + _png_chunk(b"IHDR", ihdr) + _png_chunk(b"IDAT", compressed) + _png_chunk(b"IEND", b"")
    _atomic_write_bytes_safe(path, png_bytes, prefix=".game_sheet_", suffix=".png")


def _resize_rgba_nearest(src: bytearray, sw: int, sh: int, dw: int, dh: int) -> bytearray:
    if sw == dw and sh == dh:
        return bytearray(src)
    dst = bytearray(dw * dh * 4)
    for dy in range(dh):
        sy = min(sh - 1, (dy * sh) // dh)
        srow = sy * sw * 4
        drow = dy * dw * 4
        for dx in range(dw):
            sx = min(sw - 1, (dx * sw) // dw)
            si = srow + sx * 4
            di = drow + dx * 4
            dst[di : di + 4] = src[si : si + 4]
    return dst


def _fill_rect(buf: bytearray, bw: int, bh: int, x: int, y: int, w: int, h: int, rgba: Tuple[int, int, int, int]) -> None:
    x0 = max(0, x)
    y0 = max(0, y)
    x1 = min(bw, x + w)
    y1 = min(bh, y + h)
    if x0 >= x1 or y0 >= y1:
        return
    row_bytes = bytes(rgba) * (x1 - x0)
    for ry in range(y0, y1):
        off = (ry * bw + x0) * 4
        buf[off : off + len(row_bytes)] = row_bytes


def _draw_text_rgba(
    buf: bytearray,
    bw: int,
    bh: int,
    x: int,
    y: int,
    text: str,
    rgba: Tuple[int, int, int, int],
    scale: int = 2,
) -> None:
    cx = x
    for ch in text.upper():
        glyph = _FONT_5X7.get(ch, _FONT_5X7[" "])
        if cx + 5 * scale > bw - 4:
            break
        for r_idx, row in enumerate(glyph):
            for c_idx, bit in enumerate(row):
                if bit == "1":
                    _fill_rect(buf, bw, bh, cx + c_idx * scale, y + r_idx * scale, scale, scale, rgba)
        cx += 6 * scale


def compose_contact_sheet(
    cells: Sequence[Tuple[str, Path, bool]],
    out_path: Path,
    *,
    cell_width: int = 360,
    cell_height: int = 220,
    columns: int = 3,
    frames_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Composes `(label, png_path, is_ok)` cells into one labeled Contact Sheet PNG."""
    if not cells:
        raise ValueError("Cannot compose Contact Sheet with 0 cells")
    if len(cells) > MAX_SHEET_CELLS:
        raise ValueError(f"Contact Sheet cell count {len(cells)} exceeds {MAX_SHEET_CELLS} cap")
    if cell_width < MIN_CELL_DIM or cell_width > MAX_IMAGE_DIM or cell_height < MIN_CELL_DIM or cell_height > MAX_IMAGE_DIM:
        raise ValueError(f"Invalid cell dimensions {cell_width}x{cell_height} (allowed {MIN_CELL_DIM}..{MAX_IMAGE_DIM})")
    if columns < 1:
        raise ValueError("columns must be >= 1")
    cols = min(columns, len(cells))
    rows = (len(cells) + cols - 1) // cols
    header_h = 26
    pad = 10
    total_w = pad + cols * (cell_width + pad)
    total_h = pad + rows * (cell_height + header_h + pad)
    if total_w > MAX_IMAGE_DIM or total_h > MAX_IMAGE_DIM or (total_w * total_h * 4) > MAX_DECOMPRESSED_BYTES:
        raise ValueError(f"Contact Sheet dimensions {total_w}x{total_h} exceed safety cap")

    canvas = bytearray(total_w * total_h * 4)
    _fill_rect(canvas, total_w, total_h, 0, 0, total_w, total_h, (11, 15, 25, 255))

    cell_meta: List[Dict[str, Any]] = []
    frames_dir_abs = Path(os.path.abspath(str(frames_dir))) if frames_dir is not None else None
    for idx, (label, png_path, is_ok) in enumerate(cells):
        if frames_dir_abs is not None:
            rel_cell = Path(os.path.abspath(str(png_path))).relative_to(frames_dir_abs).as_posix()
            _, raw_cell = _read_confined_bytes_dirfd(frames_dir_abs, rel_cell, MAX_PNG_FILE_BYTES)
            sw, sh, srgba = decode_png_rgba_bytes(raw_cell, str(png_path))
        else:
            sw, sh, srgba = read_png_rgba(png_path)
        scaled = _resize_rgba_nearest(srgba, sw, sh, cell_width, cell_height)
        r = idx // cols
        c = idx % cols
        ox = pad + c * (cell_width + pad)
        oy = pad + r * (cell_height + header_h + pad)
        border_col = (51, 65, 85, 255) if is_ok else (220, 38, 38, 255)
        header_col = (20, 27, 42, 255) if is_ok else (69, 10, 10, 255)
        _fill_rect(canvas, total_w, total_h, ox - 1, oy - 1, cell_width + 2, cell_height + header_h + 2, border_col)
        _fill_rect(canvas, total_w, total_h, ox, oy, cell_width, header_h, header_col)
        status_tag = "OK" if is_ok else "FAIL"
        _draw_text_rgba(canvas, total_w, total_h, ox + 6, oy + 6, f"{label} [{status_tag}]", (241, 245, 249, 255), scale=2)
        for sy in range(cell_height):
            s_off = sy * cell_width * 4
            d_off = ((oy + header_h + sy) * total_w + ox) * 4
            canvas[d_off : d_off + cell_width * 4] = scaled[s_off : s_off + cell_width * 4]
        cell_meta.append(
            {
                "label": label,
                "source": png_path.name,
                "source_dims": [sw, sh],
                "grid": [r, c],
                "ok": is_ok,
            }
        )

    write_png_rgba(out_path, total_w, total_h, canvas)
    return {"path": str(out_path), "width": total_w, "height": total_h, "cells": cell_meta}


def _compute_luma_stats(width: int, height: int, rgba: bytearray) -> Tuple[float, float]:
    stride_px = max(1, (width * height) // 4096)
    total = 0.0
    total_sq = 0.0
    count = 0
    for i in range(0, width * height, stride_px):
        off = i * 4
        y = 0.2126 * rgba[off] + 0.7152 * rgba[off + 1] + 0.0722 * rgba[off + 2]
        total += y
        total_sq += y * y
        count += 1
    if count == 0:
        return 0.0, 0.0
    mean = total / count
    var = max(0.0, (total_sq / count) - (mean * mean))
    return mean, math.sqrt(var)


def _compute_frame_mad(a: Tuple[int, int, bytearray], b: Tuple[int, int, bytearray]) -> float:
    aw, ah, argba = a
    bw, bh, brgba = b
    if aw != bw or ah != bh:
        brgba = _resize_rgba_nearest(brgba, bw, bh, aw, ah)
    stride_px = max(1, (aw * ah) // 4096)
    diff = 0.0
    count = 0
    for i in range(0, aw * ah, stride_px):
        off = i * 4
        diff += (
            abs(argba[off] - brgba[off])
            + abs(argba[off + 1] - brgba[off + 1])
            + abs(argba[off + 2] - brgba[off + 2])
        ) / 3.0
        count += 1
    return (diff / count) if count else 0.0


def evaluate_capture_bundle(
    telemetry: Dict[str, Any],
    frames_dir: Optional[Path] = None,
    *,
    required_scenarios: Sequence[str] = DEFAULT_REQUIRED_SCENARIOS,
    max_frame_ms: float = DEFAULT_MAX_FRAME_MS,
    min_luma_stddev: float = DEFAULT_MIN_LUMA_STDDEV,
    min_motion_mad: float = DEFAULT_MIN_MOTION_MAD,
    sheet_out: Optional[Path] = None,
) -> Dict[str, Any]:
    """Runs deterministic pixel & runtime checks over a captured game session (bounded streaming memory)."""
    max_frame_ms = _parse_bounded_float(max_frame_ms, "max_frame_ms", 0.0, 1e6)
    min_luma_stddev = _parse_bounded_float(min_luma_stddev, "min_luma_stddev", 0.0, 1e6)
    min_motion_mad = _parse_bounded_float(min_motion_mad, "min_motion_mad", 0.0, 1e6)
    if not isinstance(telemetry, dict):
        raise ValueError(f"Telemetry JSON root must be an object, got {type(telemetry).__name__}")
    scenarios_raw = telemetry.get("scenarios")
    if not isinstance(scenarios_raw, list):
        raise ValueError("Telemetry JSON must contain a `scenarios` list")
    if len(scenarios_raw) > MAX_SCENARIOS:
        raise ValueError(f"Scenario count {len(scenarios_raw)} exceeds {MAX_SCENARIOS} cap")

    findings: List[CaptureFinding] = []
    advisories: List[Dict[str, Any]] = []
    scenario_map: Dict[str, Dict[str, Any]] = {}
    ordered_names: List[str] = []
    scenario_cells: Dict[str, List[Tuple[str, Path]]] = {}
    frame_metrics: Dict[str, Dict[str, Any]] = {}
    scenario_ok: Dict[str, bool] = {}

    prev_name: Optional[str] = None
    prev_frame: Optional[Tuple[int, int, bytearray]] = None
    frames_decoded = 0
    declared_frame_entries = 0

    for entry in scenarios_raw:
        if not isinstance(entry, dict):
            raise ValueError("Every scenario entry must be a JSON object")
        name = _validate_scenario_name(entry.get("name"))
        if name in scenario_map:
            raise ValueError(f"Duplicate scenario name in telemetry: `{name}`")
        scenario_map[name] = entry
        ordered_names.append(name)
        scenario_ok[name] = True

        frame_rel = entry.get("frame")
        frames_raw = entry.get("frames")
        entry_frames: List[str] = []
        if frames_raw is not None:
            if not isinstance(frames_raw, list) or not frames_raw or len(frames_raw) > MAX_BURST_FRAMES:
                raise ValueError(
                    f"Scenario `{name}` `frames` must be a non-empty list of <= {MAX_BURST_FRAMES} frame paths"
                )
            for item in frames_raw:
                if not isinstance(item, str) or not item.strip():
                    raise ValueError(f"Scenario `{name}` `frames` entry must be a non-empty string, got {item!r}")
                entry_frames.append(item.strip())
        if isinstance(frame_rel, str) and frame_rel.strip():
            f_clean = frame_rel.strip()
            if f_clean not in entry_frames:
                entry_frames.append(f_clean)
        if len(entry_frames) > MAX_BURST_FRAMES:
            raise ValueError(
                f"Scenario `{name}` total burst frame entries ({len(entry_frames)}) exceed {MAX_BURST_FRAMES} cap"
            )
        declared_frame_entries += len(entry_frames)

        input_injected = (
            _parse_strict_bool(entry["input_injected"], f"{name}.input_injected")
            if entry.get("input_injected") is not None
            else False
        )
        record_motion_metric = (
            _parse_strict_bool(entry["record_motion_metric"], f"{name}.record_motion_metric")
            if entry.get("record_motion_metric") is not None
            else False
        )

        cur_frame: Optional[Tuple[int, int, bytearray]] = None
        if frames_dir is not None:
            if not entry_frames:
                scenario_ok[name] = False
                findings.append(
                    CaptureFinding(
                        check="missingFrame",
                        severity="HIGH",
                        scenario=name,
                        message=f"Scenario `{name}` omitted a valid `frame` filename while `--frames-dir` was supplied.",
                        detail={"frame": frame_rel},
                    )
                )
            else:
                decoded_paths: List[Path] = []
                prev_burst_frame: Optional[Tuple[int, int, bytearray]] = None
                cur_burst_frame: Optional[Tuple[int, int, bytearray]] = None
                intra_max_mad = 0.0
                last_luma = (0.0, 0.0)
                for b_idx, rel_f in enumerate(entry_frames):
                    if frames_decoded + 1 > MAX_TOTAL_DECODED_FRAMES:
                        raise ValueError(
                            f"Total decoded frame count exceeds unified {MAX_TOTAL_DECODED_FRAMES}-frame cap"
                        )
                    fpath, raw_png = _read_confined_bytes_dirfd(frames_dir, rel_f, MAX_PNG_FILE_BYTES)
                    w, h, rgba = decode_png_rgba_bytes(raw_png, str(fpath))
                    frame_tuple = (w, h, rgba)
                    if prev_burst_frame is not None:
                        pair_mad = _compute_frame_mad(prev_burst_frame, frame_tuple)
                        if pair_mad > intra_max_mad:
                            intra_max_mad = pair_mad
                    prev_burst_frame = frame_tuple
                    cur_burst_frame = frame_tuple
                    decoded_paths.append(fpath)
                    frames_decoded += 1
                    mean_luma, std_luma = _compute_luma_stats(w, h, rgba)
                    last_luma = (mean_luma, std_luma)
                    if std_luma < min_luma_stddev:
                        scenario_ok[name] = False
                        findings.append(
                            CaptureFinding(
                                check="blankFrame",
                                severity="CRITICAL",
                                scenario=name,
                                message=(
                                    f"Scenario `{name}` frame[{b_idx}] rendered a blank/flat frame "
                                    f"(luma stddev={std_luma:.2f} < {min_luma_stddev:.2f})."
                                ),
                                detail={
                                    "frame": rel_f,
                                    "frame_index": b_idx,
                                    "luma_stddev": round(std_luma, 3),
                                    "threshold": min_luma_stddev,
                                },
                            )
                        )
                assert cur_burst_frame is not None
                cur_frame = cur_burst_frame
                w_last, h_last, _ = cur_frame
                frame_metrics[name] = {
                    "width": w_last,
                    "height": h_last,
                    "luma_mean": round(last_luma[0], 3),
                    "luma_stddev": round(last_luma[1], 3),
                }
                if len(decoded_paths) == 1:
                    scenario_cells[name] = [(name, decoded_paths[0])]
                else:
                    scenario_cells[name] = [
                        (f"{name}:f{idx}", p) for idx, p in enumerate(decoded_paths)
                    ]
                    frame_metrics[name]["burst_frame_count"] = len(decoded_paths)
                    frame_metrics[name]["intra_burst_max_mad"] = round(intra_max_mad, 3)
                    if input_injected and intra_max_mad < min_motion_mad:
                        scenario_ok[name] = False
                        findings.append(
                            CaptureFinding(
                                check="frozenBurst",
                                severity="CRITICAL",
                                scenario=name,
                                message=(
                                    f"Scenario `{name}` burst ({len(decoded_paths)} frames) appears frozen "
                                    f"despite injected input (max intra-burst MAD={intra_max_mad:.3f} < {min_motion_mad:.3f})."
                                ),
                                detail={
                                    "burst_frame_count": len(decoded_paths),
                                    "intra_burst_max_mad": round(intra_max_mad, 3),
                                    "threshold": min_motion_mad,
                                },
                            )
                        )
                if prev_name is not None and prev_frame is not None:
                    mad = _compute_frame_mad(prev_frame, cur_frame)
                    if input_injected or record_motion_metric:
                        frame_metrics[name]["motion_mad_vs_prev"] = round(mad, 3)
                    if input_injected and mad < min_motion_mad:
                        scenario_ok[name] = False
                        findings.append(
                            CaptureFinding(
                                check="frozenFrame",
                                severity="CRITICAL",
                                scenario=name,
                                message=(
                                    f"Scenario `{name}` appears frozen relative to `{prev_name}` despite injected input "
                                    f"(pixel MAD={mad:.3f} < {min_motion_mad:.3f})."
                                ),
                                detail={"prev_scenario": prev_name, "mad": round(mad, 3), "threshold": min_motion_mad},
                            )
                        )

        # Scenario-level declarative wait_until / assert_state / expect_terminal_mode checks
        if entry.get("wait_until") is not None and entry.get("wait_until_met") is None:
            raise ValueError(f"Scenario `{name}` declares `wait_until` without a boolean `wait_until_met` result")
        if "wait_until_met" in entry and entry["wait_until_met"] is not None:
            wu_met = _parse_strict_bool(entry["wait_until_met"], f"{name}.wait_until_met")
            if not wu_met:
                scenario_ok[name] = False
                findings.append(
                    CaptureFinding(
                        check="scenarioTimeout",
                        severity="HIGH",
                        scenario=name,
                        message=f"Scenario `{name}` `wait_until` predicate was not satisfied within max_ticks.",
                        detail={
                            "wait_until": entry.get("wait_until"),
                            "wait_until_ticks": entry.get("wait_until_ticks"),
                        },
                    )
                )

        if "state_assertions" in entry and entry["state_assertions"] is not None:
            sa_list = entry["state_assertions"]
            if not isinstance(sa_list, list) or len(sa_list) > MAX_ASSERTIONS_PER_SCENARIO:
                raise ValueError(
                    f"Scenario `{name}` `state_assertions` must be a list of <= {MAX_ASSERTIONS_PER_SCENARIO} entries"
                )
            for a_idx, a_res in enumerate(sa_list):
                if not isinstance(a_res, dict) or "passed" not in a_res:
                    raise ValueError(f"Scenario `{name}` `state_assertions[{a_idx}]` must be an object with `passed`")
                passed = _parse_strict_bool(a_res["passed"], f"{name}.state_assertions[{a_idx}].passed")
                if not passed:
                    scenario_ok[name] = False
                    findings.append(
                        CaptureFinding(
                            check="stateAssertion",
                            severity="HIGH",
                            scenario=name,
                            message=(
                                f"Scenario `{name}` state assertion failed on `{a_res.get('field')}` "
                                f"({a_res.get('op')} {a_res.get('expected')!r}, actual={a_res.get('actual')!r})."
                            ),
                            detail=dict(a_res),
                        )
                    )

        if "expect_terminal_mode" in entry and entry["expect_terminal_mode"] is not None:
            exp_term = _parse_strict_bool(entry["expect_terminal_mode"], f"{name}.expect_terminal_mode")
            if exp_term:
                st_obj = entry.get("state")
                mode_val = st_obj.get("mode") if isinstance(st_obj, dict) else None
                if not isinstance(mode_val, str) or mode_val.strip().lower() not in _TERMINAL_MODES:
                    scenario_ok[name] = False
                    findings.append(
                        CaptureFinding(
                            check="unverifiedTerminalState",
                            severity="HIGH",
                            scenario=name,
                            message=(
                                f"Scenario `{name}` expected a terminal game mode ({sorted(_TERMINAL_MODES)}), "
                                f"but observed state.mode={mode_val!r}."
                            ),
                            detail={"observed_mode": mode_val, "allowed_modes": sorted(_TERMINAL_MODES)},
                        )
                    )

        prev_name = name
        prev_frame = cur_frame

    if frames_dir is None and declared_frame_entries > 0:
        raise ValueError(
            f"Telemetry declares {declared_frame_entries} frame file(s) but `--frames-dir` was omitted (refusing silent skip)."
        )

    # 1. Missing required scenarios
    for req in required_scenarios:
        if req not in scenario_map:
            findings.append(
                CaptureFinding(
                    check="missingScenario",
                    severity="HIGH",
                    scenario=req,
                    message=f"Required lifecycle scenario `{req}` is missing from capture bundle.",
                    detail={"required": list(required_scenarios)},
                )
            )

    # 2. Console / runtime errors
    console_errors = telemetry.get("console_errors")
    if console_errors is None:
        console_errors = []
    if not isinstance(console_errors, list):
        raise ValueError("`console_errors` must be a list when present")
    if console_errors:
        findings.append(
            CaptureFinding(
                check="consoleErrors",
                severity="CRITICAL",
                scenario="runtime",
                message=f"Captured {len(console_errors)} console/runtime error(s).",
                detail={"count": len(console_errors), "samples": [str(x)[:160] for x in console_errors[:5]]},
            )
        )

    # 3. Frame budget (p95 ms) — software-renderer-aware
    software_renderer = telemetry.get("software_renderer")
    if software_renderer is not None:
        software_renderer = _parse_strict_bool(software_renderer, "software_renderer")
    p95_ms = telemetry.get("frame_time_p95_ms")
    frame_budget_status = "unmeasured"
    if p95_ms is not None:
        if isinstance(p95_ms, bool) or not isinstance(p95_ms, (int, float)) or not math.isfinite(float(p95_ms)):
            raise ValueError("`frame_time_p95_ms` must be a finite number")
        if software_renderer is True:
            frame_budget_status = "unmeasured_software_renderer"
            advisories.append(
                {
                    "check": "frameBudget",
                    "severity": "INFO",
                    "scenario": "runtime",
                    "message": (
                        f"Software renderer detected ({telemetry.get('renderer')!r}); "
                        f"p95 frame time ({float(p95_ms):.2f} ms) recorded as unmeasured rather than failing GPU budget."
                    ),
                    "detail": {
                        "frame_time_p95_ms": round(float(p95_ms), 3),
                        "renderer": telemetry.get("renderer"),
                        "software_renderer": True,
                    },
                }
            )
        elif float(p95_ms) > max_frame_ms:
            frame_budget_status = "fail"
            findings.append(
                CaptureFinding(
                    check="frameBudget",
                    severity="HIGH",
                    scenario="runtime",
                    message=f"p95 frame time {float(p95_ms):.2f} ms exceeds {max_frame_ms:.2f} ms budget.",
                    detail={"frame_time_p95_ms": round(float(p95_ms), 3), "max_frame_ms": max_frame_ms},
                )
            )
        else:
            frame_budget_status = "pass"
    elif software_renderer is True:
        frame_budget_status = "unmeasured_software_renderer"

    # 4. Entity pool cap
    max_ent = telemetry.get("max_active_entities")
    cap_ent = telemetry.get("entity_pool_cap")
    if max_ent is not None and cap_ent is not None:
        max_i = _parse_non_bool_int(max_ent, "max_active_entities")
        cap_i = _parse_non_bool_int(cap_ent, "entity_pool_cap")
        if max_i > cap_i:
            findings.append(
                CaptureFinding(
                    check="entityCap",
                    severity="HIGH",
                    scenario="runtime",
                    message=f"Active entity count ({max_i}) exceeded configured pool ceiling ({cap_i}).",
                    detail={"max_active_entities": max_i, "entity_pool_cap": cap_i},
                )
            )

    # 5. Orphan nodes (Godot / native scene leak guard)
    orphan_nodes = telemetry.get("orphan_nodes")
    if orphan_nodes is not None:
        orph_i = _parse_non_bool_int(orphan_nodes, "orphan_nodes")
        if orph_i > 0:
            findings.append(
                CaptureFinding(
                    check="orphanNodes",
                    severity="HIGH",
                    scenario="runtime",
                    message=f"Detected {orph_i} leaked orphan scene node(s) during capture.",
                    detail={"orphan_nodes": orph_i},
                )
            )

    # 6. Post-restart state leak check
    if "play_start" in scenario_map and "post_restart" in scenario_map:
        s_start = scenario_map["play_start"].get("state")
        s_restart = scenario_map["post_restart"].get("state")
        if isinstance(s_start, dict) and isinstance(s_restart, dict):
            leaks: Dict[str, Dict[str, Any]] = {}
            for key in ("score", "active_entities", "active_projectiles", "active_enemies", "elapsed_ticks", "level"):
                if key in s_start and key in s_restart and s_restart[key] != s_start[key]:
                    leaks[key] = {"play_start": s_start[key], "post_restart": s_restart[key]}
            if leaks:
                scenario_ok["post_restart"] = False
                findings.append(
                    CaptureFinding(
                        check="restartLeak",
                        severity="CRITICAL",
                        scenario="post_restart",
                        message=f"Post-restart state diverged from clean `play_start` on {sorted(leaks.keys())}.",
                        detail={"divergent_fields": leaks},
                    )
                )

    sheet_info: Optional[Dict[str, Any]] = None
    if sheet_out is not None:
        ordered_cells: List[Tuple[str, Path, bool]] = []
        for name in ordered_names:
            if name in scenario_cells:
                ok_flag = scenario_ok.get(name, True)
                for lbl, fpath in scenario_cells[name]:
                    ordered_cells.append((lbl, fpath, ok_flag))
        if not ordered_cells:
            raise ValueError("`--sheet-out` was requested but zero PNG frames were decoded.")
        n_cells = len(ordered_cells)
        cols, cw, ch = (
            (3, 360, 220) if n_cells <= 18 else
            (4, 320, 196) if n_cells <= 32 else
            (6, 280, 172) if n_cells <= 48 else
            (8, 240, 150)
        )
        sheet_info = compose_contact_sheet(
            ordered_cells,
            sheet_out,
            cell_width=cw,
            cell_height=ch,
            columns=cols,
            frames_dir=frames_dir,
        )

    return {
        "ok": len(findings) == 0,
        "scenarios_evaluated": len(scenario_map),
        "frames_decoded": frames_decoded,
        "finding_count": len(findings),
        "findings": [asdict(f) for f in findings],
        "advisories": advisories,
        "frame_budget_status": frame_budget_status,
        "frame_metrics": frame_metrics,
        "contact_sheet": sheet_info,
    }


class _LoopbackGameServer:
    """Host-pinned, session-token-hardened, dotfile-blocking loopback HTTP server for local Web game capture."""

    def __init__(self, root_dir: Path) -> None:
        _reject_symlink_ancestors(root_dir)
        self.root_dir = Path(os.path.abspath(str(root_dir)))
        self.token = secrets.token_urlsafe(16)
        self.server_errors: List[str] = []
        self._httpd: Optional[http.server.ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.port = 0

    def __enter__(self) -> "_LoopbackGameServer":
        root_dir = self.root_dir
        token = self.token
        server_errors = self.server_errors
        server_ref = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                expected_host = f"127.0.0.1:{server_ref.port}"
                req_host = (self.headers.get("Host") or "").strip()
                if not secrets.compare_digest(req_host, expected_host):
                    server_errors.append(f"Rejected Host header: {req_host!r}")
                    self.send_error(403, "Forbidden")
                    return

                parsed = urllib.parse.urlsplit(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                q_tok = (qs.get("_tok") or [""])[0]
                c_tok = ""
                raw_cookie = self.headers.get("Cookie") or ""
                if raw_cookie:
                    jar = http.cookies.SimpleCookie()
                    try:
                        jar.load(raw_cookie)
                        if "game_cap_tok" in jar:
                            c_tok = jar["game_cap_tok"].value
                    except http.cookies.CookieError:
                        c_tok = ""
                has_token = (bool(q_tok) and secrets.compare_digest(q_tok, token)) or (
                    bool(c_tok) and secrets.compare_digest(c_tok, token)
                )
                if not has_token:
                    self.send_error(403, "Forbidden")
                    return

                rel = urllib.parse.unquote(parsed.path.lstrip("/")) or "index.html"
                try:
                    target, data = _read_confined_bytes_dirfd(
                        root_dir, rel, MAX_SERVED_FILE_BYTES, reject_dotfiles=True
                    )
                except (OSError, ValueError) as exc:
                    server_errors.append(f"Asset fetch rejected for `{rel}`: {exc}")
                    self.send_error(404, "Not Found")
                    return
                ctype, _ = mimetypes.guess_type(target.name)
                self.send_response(200)
                self.send_header("Content-Type", ctype or "application/octet-stream")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Set-Cookie", f"game_cap_tok={token}; Path=/; HttpOnly; SameSite=Strict")
                self.end_headers()
                self.wfile.write(data)

        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def url_for(self, entry_rel: str) -> str:
        return f"http://127.0.0.1:{self.port}/{entry_rel.lstrip('/')}?_tok={self.token}"

    def __exit__(self, *exc_info: Any) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=3.0)


def _find_trusted_binary(names: Sequence[str]) -> Optional[str]:
    """Resolves a binary from PATH while rejecting empty, relative, CWD, and world-writable directories."""
    raw_path = os.environ.get("PATH", "")
    cwd_res = Path.cwd().resolve()
    for entry in raw_path.split(os.pathsep):
        if not entry or not os.path.isabs(entry):
            continue
        d = Path(entry)
        try:
            st = d.stat()
            if not stat.S_ISDIR(st.st_mode):
                continue
            if os.name != "nt" and (st.st_mode & stat.S_IWOTH):
                continue
            if d.resolve() == cwd_res:
                continue
        except OSError:
            continue
        for name in names:
            cand = d / name
            try:
                cst = cand.stat()
                if not stat.S_ISREG(cst.st_mode) or not os.access(cand, os.X_OK):
                    continue
                if os.name != "nt" and (cst.st_mode & stat.S_IWOTH):
                    continue
                cand_res = cand.resolve()
                if cand_res.parent == cwd_res:
                    continue
                if os.name != "nt" and (cand_res.parent.stat().st_mode & stat.S_IWOTH):
                    continue
            except OSError:
                continue
            return str(cand)
    return None


def _step_web_ticks(page: Any, ticks: int) -> None:
    if ticks <= 0:
        return
    stepped = page.evaluate(
        "(n) => { const step = globalThis.__stepTick || globalThis.stepTick; "
        "if (typeof step === 'function') { for (let i = 0; i < n; i++) step(); return true; } return false; }",
        ticks,
    )
    if stepped:
        page.wait_for_timeout(max(20, min(120, ticks * 4)))
    else:
        page.wait_for_timeout(max(30, min(400, ticks * 10)))


def _probe_webgl_renderer(page: Any) -> Tuple[Optional[str], bool, Optional[str]]:
    """Probes WebGL renderer string on an ephemeral canvas and always releases its context."""
    raw = page.evaluate(
        """() => {
            let gl = null;
            try {
                const c = document.createElement('canvas');
                gl = c.getContext('webgl2') || c.getContext('webgl') || c.getContext('experimental-webgl');
                if (!gl) return { renderer: null, error: null };
                const dbg = gl.getExtension('WEBGL_debug_renderer_info');
                let name = dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : null;
                if (typeof name !== 'string' || !name.trim()) {
                    name = gl.getParameter(gl.RENDERER);
                }
                return { renderer: typeof name === 'string' ? name : null, error: null };
            } catch (e) {
                return { renderer: null, error: String(e) };
            } finally {
                try {
                    const lose = gl && gl.getExtension('WEBGL_lose_context');
                    if (lose) lose.loseContext();
                } catch (_ignore) {}
            }
        }"""
    )
    probe_error: Optional[str] = None
    if isinstance(raw, dict):
        renderer = raw.get("renderer")
        err_val = raw.get("error")
        if isinstance(err_val, str) and err_val.strip():
            probe_error = err_val.strip()[:200]
    else:
        renderer = raw
    if not isinstance(renderer, str) or not renderer.strip():
        return None, False, probe_error
    clean = renderer.strip()[:200]
    return clean, bool(_SOFTWARE_RENDERER_RE.search(clean)), probe_error


def _run_capture_web(args: argparse.Namespace) -> int:
    try:
        import playwright.sync_api as pw_sync_api  # type: ignore[import-not-found]
        sync_playwright = pw_sync_api.sync_playwright
    except (ImportError, AttributeError):
        return _emit_blocked(
            "BLOCKED: optional Python package `playwright` is not installed (never auto-installed per GEMINI.md Rule 12).",
            args.as_json,
        )
    pw_err_raw = getattr(pw_sync_api, "Error", None)
    pw_error_types: Tuple[type, ...] = (
        (pw_err_raw, TimeoutError)
        if isinstance(pw_err_raw, type) and issubclass(pw_err_raw, BaseException)
        else (TimeoutError,)
    )

    width = _parse_bounded_int(args.width, "width", 64, MAX_IMAGE_DIM)
    height = _parse_bounded_int(args.height, "height", 64, MAX_IMAGE_DIM)

    entry_path: Path = args.entry
    _reject_symlink_ancestors(entry_path)
    if not entry_path.exists():
        raise ValueError(f"Entry path does not exist: {entry_path}")
    root_dir = entry_path.parent if entry_path.is_file() else entry_path
    entry_rel = entry_path.name if entry_path.is_file() else "index.html"
    if not _ensure_confined_file(root_dir, entry_rel, reject_dotfiles=True).is_file():
        raise ValueError(f"Web entry file not found under `{root_dir}`: {entry_rel}")

    out_dir: Path = args.out_dir
    _reject_symlink_ancestors(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    frames_dir = out_dir / "frames"
    _reject_symlink_ancestors(frames_dir, anchor=out_dir)
    frames_dir.mkdir(parents=True, exist_ok=True)

    raw_scenarios: List[Dict[str, Any]] = [
        {"name": "title", "keys": [], "ticks": 0, "input_injected": False},
        {"name": "play_start", "keys": ["Enter"], "ticks": 5, "input_injected": False},
        {
            "name": "mid_action",
            "keys": ["ArrowRight", "Space"],
            "ticks": 14,
            "burst_frames": 3,
            "burst_step_ticks": 8,
            "input_injected": True,
        },
        {"name": "hitbox_overlay", "keys": [], "ticks": 2, "debug_overlay": True, "input_injected": False},
        {"name": "gameover", "keys": [], "ticks": 1, "input_injected": False, "expect_terminal_mode": True},
        {"name": "post_restart", "keys": ["Enter"], "ticks": 5, "input_injected": False},
    ]
    if args.scenarios is not None:
        raw_sc = _read_regular_bytes_nofollow(args.scenarios, MAX_TELEMETRY_BYTES)
        loaded = _loads_strict_json(raw_sc.decode("utf-8"))
        if not isinstance(loaded, list) or not loaded or len(loaded) > MAX_SCENARIOS:
            raise ValueError(f"Scenarios JSON must be a non-empty list of <= {MAX_SCENARIOS} scenario objects.")
        raw_scenarios = loaded

    scenarios_spec: List[Dict[str, Any]] = []
    uses_tap = False
    total_planned_frames = 0
    total_run_ticks = 0
    seen_sc_names: set[str] = set()
    seen_frame_names: set[str] = set()
    for sc in raw_scenarios:
        norm_sc, sc_uses_tap = _validate_web_scenario(sc, width, height)
        if norm_sc["name"] in seen_sc_names:
            raise ValueError(f"Duplicate scenario name in --scenarios: `{norm_sc['name']}`")
        seen_sc_names.add(norm_sc["name"])
        b_cnt = norm_sc["burst_frames"]
        planned_names = [f"{norm_sc['name']}.png"] if b_cnt == 1 else [f"{norm_sc['name']}_f{i}.png" for i in range(b_cnt)]
        for pf in planned_names:
            if pf in seen_frame_names:
                raise ValueError(f"Generated frame filename collision in --scenarios: `{pf}`")
            seen_frame_names.add(pf)
        sc_ticks = (
            sum(a["ticks"] for a in norm_sc["actions"] if a["type"] == "wait_ticks")
            if norm_sc["actions"] is not None
            else norm_sc["ticks"]
        )
        sc_ticks += (b_cnt - 1) * norm_sc["burst_step_ticks"]
        if norm_sc["wait_until"] is not None:
            sc_ticks += norm_sc["wait_until"]["max_ticks"]
        total_run_ticks += sc_ticks
        if total_run_ticks > MAX_TOTAL_RUN_TICKS:
            raise ValueError(
                f"Cumulative tick budget across scenarios ({total_run_ticks}) exceeds cap ({MAX_TOTAL_RUN_TICKS})."
            )
        uses_tap = uses_tap or sc_uses_tap
        total_planned_frames += b_cnt
        scenarios_spec.append(norm_sc)
    if total_planned_frames > MAX_TOTAL_DECODED_FRAMES:
        raise ValueError(
            f"Planned burst frames ({total_planned_frames}) exceed unified {MAX_TOTAL_DECODED_FRAMES}-frame cap."
        )

    console_errors: List[str] = []
    captured_scenarios: List[Dict[str, Any]] = []
    frame_times_ms: List[float] = []
    max_active_entities: Optional[int] = None
    renderer_name: Optional[str] = None
    software_renderer = False
    renderer_probe_error: Optional[str] = None
    deadline = time.monotonic() + DEFAULT_WEB_CAPTURE_TIMEOUT_S

    with _LoopbackGameServer(root_dir) as srv:
        target_url = srv.url_for(entry_rel)
        allowed_origin = f"http://127.0.0.1:{srv.port}/"
        try:
            with sync_playwright() as p:
                try:
                    browser = p.chromium.launch(headless=True)
                except pw_error_types as exc:
                    return _emit_blocked(f"BLOCKED: Playwright Chromium launch failed: {exc}", args.as_json)
                outer_exc: Optional[BaseException] = None
                try:
                    context = browser.new_context(
                        viewport={"width": width, "height": height},
                        has_touch=uses_tap,
                    )

                    def _route_guard(route: Any) -> None:
                        req_url = str(route.request.url)
                        if req_url.startswith(allowed_origin) or req_url.startswith(("data:", "blob:")):
                            route.continue_()
                        else:
                            console_errors.append(f"Blocked non-loopback request: {req_url[:160]}")
                            route.abort("blockedbyclient")

                    context.route("**/*", _route_guard)
                    page = context.new_page()
                    page.on("pageerror", lambda err: console_errors.append(str(err)))
                    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
                    page.goto(target_url, wait_until="networkidle", timeout=15000)

                    renderer_name, software_renderer, renderer_probe_error = _probe_webgl_renderer(page)

                    for sc in scenarios_spec:
                        if time.monotonic() > deadline:
                            raise TimeoutError(
                                f"Web capture exceeded {int(DEFAULT_WEB_CAPTURE_TIMEOUT_S)}s wall-clock deadline."
                            )
                        sc_name = sc["name"]
                        held_keys: List[str] = []
                        wait_until_met: Optional[bool] = None
                        wait_until_ticks: Optional[int] = None
                        burst_names: List[str] = []
                        sc_primary_exc: Optional[BaseException] = None

                        try:
                            if sc["debug_overlay"] is not None:
                                page.evaluate(
                                    "(flag) => { if (typeof globalThis.__setDebugOverlay === 'function') globalThis.__setDebugOverlay(!!flag); }",
                                    sc["debug_overlay"],
                                )

                            if sc["actions"] is not None:
                                for act in sc["actions"]:
                                    atype = act["type"]
                                    if atype == "key_down":
                                        page.keyboard.down(act["key"])
                                        if act["key"] not in held_keys:
                                            held_keys.append(act["key"])
                                    elif atype == "key_up":
                                        page.keyboard.up(act["key"])
                                        if act["key"] in held_keys:
                                            held_keys.remove(act["key"])
                                    elif atype == "key_press":
                                        page.keyboard.press(act["key"])
                                    elif atype == "click":
                                        page.mouse.click(act["x"], act["y"], button=act["button"])
                                    elif atype == "move":
                                        page.mouse.move(act["x"], act["y"])
                                    elif atype == "drag":
                                        page.mouse.move(act["from_x"], act["from_y"])
                                        page.mouse.down()
                                        drag_exc: Optional[BaseException] = None
                                        try:
                                            page.mouse.move(act["to_x"], act["to_y"], steps=act["steps"])
                                        except BaseException as exc:
                                            drag_exc = exc
                                            raise
                                        finally:
                                            try:
                                                page.mouse.up()
                                            except Exception:
                                                if drag_exc is None:
                                                    raise
                                    elif atype == "wheel":
                                        page.mouse.wheel(act["dx"], act["dy"])
                                    elif atype == "tap":
                                        page.touchscreen.tap(act["x"], act["y"])
                                    elif atype == "wait_ticks":
                                        _step_web_ticks(page, act["ticks"])
                            else:
                                for key in sc["keys"]:
                                    page.keyboard.down(key)
                                    if key not in held_keys:
                                        held_keys.append(key)
                                _step_web_ticks(page, sc["ticks"])

                            if sc["wait_until"] is not None:
                                wu = sc["wait_until"]
                                elapsed_wu = 0
                                snap = page.evaluate(
                                    "() => (typeof globalThis.__gameDebugState === 'function' ? globalThis.__gameDebugState() : null)"
                                )
                                if not isinstance(snap, dict):
                                    wait_until_met = False
                                    wait_until_ticks = 0
                                elif evaluate_state_predicate(snap, wu):
                                    wait_until_met = True
                                    wait_until_ticks = 0
                                else:
                                    wait_until_met = False
                                    while elapsed_wu < wu["max_ticks"]:
                                        if time.monotonic() > deadline:
                                            raise TimeoutError(
                                                f"Scenario `{sc_name}` `wait_until` exceeded wall-clock deadline."
                                            )
                                        chunk = min(wu["step_chunk"], wu["max_ticks"] - elapsed_wu)
                                        _step_web_ticks(page, chunk)
                                        elapsed_wu += chunk
                                        snap = page.evaluate(
                                            "() => (typeof globalThis.__gameDebugState === 'function' ? globalThis.__gameDebugState() : null)"
                                        )
                                        if not isinstance(snap, dict):
                                            break
                                        if evaluate_state_predicate(snap, wu):
                                            wait_until_met = True
                                            break
                                    wait_until_ticks = elapsed_wu

                            # Capture burst frames WHILE inputs remain active (before releasing held keys)
                            b_count = sc["burst_frames"]
                            for b_idx in range(b_count):
                                if b_idx > 0:
                                    _step_web_ticks(page, sc["burst_step_ticks"])
                                fname = f"{sc_name}.png" if b_count == 1 else f"{sc_name}_f{b_idx}.png"
                                shot_path = _ensure_confined_file(frames_dir, fname)
                                page.screenshot(path=str(shot_path))
                                burst_names.append(fname)
                        except BaseException as exc:
                            sc_primary_exc = exc
                            raise
                        finally:
                            cleanup_err: Optional[Exception] = None
                            for key in reversed(held_keys):
                                try:
                                    page.keyboard.up(key)
                                except Exception as exc:
                                    if cleanup_err is None:
                                        cleanup_err = exc
                            if cleanup_err is not None and sc_primary_exc is None:
                                raise cleanup_err

                        state_snap = page.evaluate(
                            "() => (typeof globalThis.__gameDebugState === 'function' ? globalThis.__gameDebugState() : null)"
                        )
                        if isinstance(state_snap, dict) and isinstance(state_snap.get("active_entities"), int) and not isinstance(state_snap.get("active_entities"), bool):
                            ent = state_snap["active_entities"]
                            max_active_entities = ent if max_active_entities is None else max(max_active_entities, ent)

                        assertion_results: List[Dict[str, Any]] = []
                        for pred in sc["assert_state"]:
                            found_val = _resolve_state_field(state_snap, pred["field"])[1] if isinstance(state_snap, dict) else None
                            assertion_results.append(
                                {
                                    "field": pred["field"],
                                    "op": pred["op"],
                                    "expected": pred["value"],
                                    "actual": found_val,
                                    "passed": evaluate_state_predicate(state_snap, pred),
                                }
                            )

                        sc_record: Dict[str, Any] = {
                            "name": sc_name,
                            "frame": burst_names[-1],
                            "input_injected": sc["input_injected"],
                            "state": state_snap if isinstance(state_snap, dict) else None,
                        }
                        if len(burst_names) > 1:
                            sc_record["frames"] = burst_names
                        if sc["wait_until"] is not None:
                            sc_record["wait_until"] = {
                                "field": sc["wait_until"]["field"],
                                "op": sc["wait_until"]["op"],
                                "value": sc["wait_until"]["value"],
                            }
                            sc_record["wait_until_met"] = wait_until_met
                            sc_record["wait_until_ticks"] = wait_until_ticks
                        if assertion_results:
                            sc_record["state_assertions"] = assertion_results
                        if sc["expect_terminal_mode"]:
                            sc_record["expect_terminal_mode"] = True
                        captured_scenarios.append(sc_record)

                    sample_ms = page.evaluate(
                        """() => new Promise(resolve => {
                            const times = []; let last = performance.now(); let n = 0; let done = false;
                            const finish = () => { if (!done) { done = true; clearTimeout(timer); resolve(times); } };
                            const timer = setTimeout(finish, 5000);
                            function step(now) {
                                if (done) return;
                                times.push(now - last); last = now;
                                if (++n >= 20) finish(); else requestAnimationFrame(step);
                            }
                            requestAnimationFrame(step);
                        })"""
                    )
                    if isinstance(sample_ms, list):
                        frame_times_ms = sorted(
                            float(x)
                            for x in sample_ms
                            if not isinstance(x, bool) and isinstance(x, (int, float)) and math.isfinite(float(x))
                        )
                except BaseException as exc:
                    outer_exc = exc
                    raise
                finally:
                    try:
                        browser.close()
                    except Exception:
                        if outer_exc is None:
                            raise
        except pw_error_types as exc:
            raise RuntimeError(f"Playwright web capture failed: {exc}") from exc
        console_errors.extend(srv.server_errors)

    p95 = frame_times_ms[min(len(frame_times_ms) - 1, int(len(frame_times_ms) * 0.95))] if frame_times_ms else None
    telemetry: Dict[str, Any] = {
        "engine": "web",
        "renderer": renderer_name,
        "software_renderer": software_renderer,
        "console_errors": console_errors,
        "frame_time_p95_ms": p95,
        "scenarios": captured_scenarios,
    }
    if max_active_entities is not None:
        telemetry["max_active_entities"] = max_active_entities
    if args.entity_pool_cap is not None:
        telemetry["entity_pool_cap"] = args.entity_pool_cap

    telemetry_path = out_dir / "telemetry.json"
    _atomic_write_bytes_safe(
        telemetry_path,
        (json.dumps(telemetry, indent=2) + "\n").encode("utf-8"),
        prefix=".telemetry_",
        suffix=".json",
    )
    req_list = [s["name"] for s in scenarios_spec]
    result = evaluate_capture_bundle(
        telemetry,
        frames_dir=frames_dir,
        required_scenarios=req_list,
        max_frame_ms=args.max_frame_ms,
        sheet_out=out_dir / "contact_sheet.png",
    )
    if renderer_probe_error is not None:
        result["advisories"].append(
            {
                "check": "rendererProbe",
                "severity": "INFO",
                "scenario": "runtime",
                "message": f"WebGL renderer probe failed ({renderer_probe_error}); hardware GPU budget assumed.",
                "detail": {"error": renderer_probe_error},
            }
        )
    if args.as_json:
        print(json.dumps(result, indent=2))
    else:
        _print_cli_findings_and_advisories(result)
        print(f"[{'PASS' if result['ok'] else 'FAIL'}] web capture -> {out_dir / 'contact_sheet.png'} ({result['finding_count']} findings)")
    return 0 if result["ok"] else 1


def _unlink_regular_in_dir_nofollow(dir_path: Path, predicate: Any, desc: str) -> None:
    """Removes matching regular files inside `dir_path` via `O_DIRECTORY | O_NOFOLLOW` `dir_fd`, refusing symlinks."""
    if hasattr(os, "O_DIRECTORY") and os.name != "nt":
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
        dir_fd = os.open(str(dir_path), dir_flags)
        try:
            for name in sorted(os.listdir(dir_fd)):
                if not predicate(name):
                    continue
                st = os.lstat(name, dir_fd=dir_fd)
                if stat.S_ISLNK(st.st_mode):
                    raise ValueError(f"Refusing symlink inside {desc}: {dir_path / name}")
                if stat.S_ISREG(st.st_mode):
                    os.unlink(name, dir_fd=dir_fd)
        finally:
            os.close(dir_fd)
        return
    if dir_path.is_symlink():
        raise ValueError(f"Refusing symlink {desc}: {dir_path}")
    for entry in sorted(dir_path.iterdir()):
        if not predicate(entry.name):
            continue
        if entry.is_symlink():
            raise ValueError(f"Refusing symlink inside {desc}: {entry}")
        if entry.is_file():
            entry.unlink()


def _clean_movie_dir(movie_dir: Path) -> None:
    """Removes stale regular `frame*.png` and `frame.wav` files from `movie_dir`, refusing symlinks."""
    _unlink_regular_in_dir_nofollow(
        movie_dir,
        lambda name: name == "frame.wav" or (name.startswith("frame") and name.endswith(".png")),
        "movie capture directory",
    )


def _clean_stale_godot_outputs(out_abs: Path) -> None:
    """Removes stale `telemetry.json`, `contact_sheet.png`, and tool-synthesized `frames/movie_*.png` pre-run."""
    _unlink_regular_in_dir_nofollow(
        out_abs,
        lambda name: name in ("telemetry.json", "contact_sheet.png"),
        "Godot capture output directory",
    )
    frames_dir = out_abs / "frames"
    if frames_dir.is_symlink():
        raise ValueError(f"Refusing symlink frames directory: {frames_dir}")
    if frames_dir.is_dir():
        _unlink_regular_in_dir_nofollow(
            frames_dir,
            lambda name: name.startswith("movie_") and name.endswith(".png"),
            "Godot frames directory",
        )


def _run_capture_godot(args: argparse.Namespace) -> int:
    mode = str(args.mode)
    frames_count = _parse_bounded_int(args.frames, "frames", 1, MAX_GODOT_FRAMES)
    fps = _parse_bounded_int(args.fps, "fps", 1, MAX_GODOT_FPS)
    max_movie_frames = _parse_bounded_int(args.max_movie_frames, "max_movie_frames", 1, MAX_MOVIE_SAMPLES)
    timeout_s = _parse_bounded_int(args.timeout, "timeout", 1, 3600)
    use_xvfb = bool(args.use_xvfb)
    expect_motion = bool(args.expect_motion)

    if args.godot_bin is not None:
        gpath = Path(args.godot_bin)
        _reject_symlink_ancestors(gpath)
        if not gpath.is_file() or not os.access(gpath, os.X_OK):
            raise ValueError(f"Explicit --godot-bin is not an executable regular file: {gpath}")
        godot_bin: Optional[str] = os.path.abspath(str(gpath))
    else:
        godot_bin = _find_trusted_binary(("godot4", "godot"))

    if not godot_bin:
        return _emit_blocked(
            "BLOCKED: neither `godot4` nor `godot` binary was found on trusted PATH (pass --godot-bin or install Godot 4).",
            args.as_json,
        )

    xvfb_bin: Optional[str] = None
    if mode == "movie":
        needs_xvfb = use_xvfb or (
            sys.platform.startswith("linux")
            and not os.environ.get("DISPLAY")
            and not os.environ.get("WAYLAND_DISPLAY")
        )
        if use_xvfb and not sys.platform.startswith("linux"):
            return _emit_blocked("BLOCKED: `--use-xvfb` is supported only on Linux hosts.", args.as_json)
        if needs_xvfb:
            xvfb_bin = _find_trusted_binary(("xvfb-run",))
            if not xvfb_bin:
                return _emit_blocked(
                    "BLOCKED: Godot `--mode movie` requires a graphical display (`DISPLAY`/`WAYLAND_DISPLAY`) "
                    "or trusted `xvfb-run` on PATH (never auto-installed per GEMINI.md Rule 12).",
                    args.as_json,
                )

    project_dir: Path = args.project
    _reject_symlink_ancestors(project_dir)
    project_file = project_dir / "project.godot"
    if project_file.is_symlink() or not project_file.is_file():
        raise ValueError(f"No regular project.godot found in `{project_dir}`")

    out_dir: Path = args.out_dir
    _reject_symlink_ancestors(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_abs = Path(os.path.abspath(str(out_dir)))
    proj_abs = str(Path(os.path.abspath(str(project_dir))))
    _clean_stale_godot_outputs(out_abs)

    movie_dir: Optional[Path] = None
    if mode == "movie":
        movie_dir = out_abs / "movie"
        _reject_symlink_ancestors(movie_dir, anchor=out_abs)
        movie_dir.mkdir(parents=True, exist_ok=True)
        _clean_movie_dir(movie_dir)
        cmd = [
            *([xvfb_bin, "-a", "--"] if xvfb_bin else []),
            str(godot_bin),
            "--path",
            proj_abs,
            "--write-movie",
            str(movie_dir / "frame.png"),
            "--fixed-fps",
            str(fps),
            "--quit-after",
            str(frames_count),
            "--disable-vsync",
            "--",
            "--capture-out",
            str(out_abs),
        ]
    else:
        cmd = [
            str(godot_bin),
            "--headless",
            "--path",
            proj_abs,
            "--quit-after",
            str(frames_count),
            "--",
            "--capture-out",
            str(out_abs),
        ]

    proc_popen = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=(os.name != "nt"),
    )
    try:
        out_str, err_str = proc_popen.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        if os.name != "nt":
            try:
                os.killpg(proc_popen.pid, signal.SIGKILL)
            except OSError:
                proc_popen.kill()
        else:
            proc_popen.kill()
        proc_popen.communicate()
        raise
    returncode = proc_popen.returncode
    combined_out = (out_str or "") + "\n" + (err_str or "")
    err_lines = [
        ln
        for ln in combined_out.splitlines()
        if any(tok in ln.lower() for tok in ("error", "script error", "assertion failed"))
    ]
    if returncode != 0:
        if not err_lines and err_str:
            tail_lines = [ln.strip()[:200] for ln in err_str.splitlines() if ln.strip()][-5:]
            err_lines.extend(tail_lines)
        err_lines.append(f"Godot exited with code {returncode}")

    telemetry_path = out_abs / "telemetry.json"
    game_supplied_scenarios = False
    if telemetry_path.exists() or telemetry_path.is_symlink():
        raw_t = _read_regular_bytes_nofollow(telemetry_path, MAX_TELEMETRY_BYTES)
        telemetry = _loads_strict_json(raw_t.decode("utf-8"))
        if not isinstance(telemetry, dict):
            raise ValueError("Godot telemetry.json root must be an object")
        existing_errs = telemetry.get("console_errors")
        if existing_errs is None:
            telemetry["console_errors"] = list(err_lines)
        elif isinstance(existing_errs, list):
            telemetry["console_errors"] = list(existing_errs) + err_lines
        else:
            raise ValueError("`console_errors` in Godot telemetry.json must be a list")
        game_supplied_scenarios = isinstance(telemetry.get("scenarios"), list) and len(telemetry["scenarios"]) > 0
    else:
        telemetry = {
            "engine": "godot4",
            "capture_mode": mode,
            "exit_code": returncode,
            "console_errors": err_lines,
            "scenarios": [],
        }

    telemetry["capture_mode"] = mode
    frames_dir = out_abs / "frames"
    movie_sampled_count = 0
    corrupt_audio_reason: Optional[str] = None
    if mode == "movie" and movie_dir is not None:
        telemetry["movie_fps"] = fps
        _reject_symlink_ancestors(movie_dir, anchor=out_abs)
        movie_png_payloads: List[Tuple[str, bytes]] = []
        if hasattr(os, "O_DIRECTORY") and os.name != "nt":
            dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
            leaf_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            movie_fd = os.open(str(movie_dir), dir_flags)
            try:
                names = sorted(os.listdir(movie_fd))
                if "frame.wav" in names:
                    st_wav = os.lstat("frame.wav", dir_fd=movie_fd)
                    if stat.S_ISLNK(st_wav.st_mode):
                        raise ValueError(f"Refusing symlink companion audio file: {movie_dir / 'frame.wav'}")
                    wfd = os.open("frame.wav", leaf_flags, dir_fd=movie_fd)
                    try:
                        wst = os.fstat(wfd)
                        if not stat.S_ISREG(wst.st_mode):
                            raise ValueError(f"Refusing non-regular companion audio file: {movie_dir / 'frame.wav'}")
                        hdr = os.read(wfd, 4)
                        if wst.st_size < 4 or hdr != b"RIFF":
                            corrupt_audio_reason = (
                                f"Companion `movie/frame.wav` is empty or lacks RIFF header ({wst.st_size} bytes)."
                            )
                        else:
                            telemetry["audio_capture_wav"] = str(movie_dir / "frame.wav")
                    finally:
                        os.close(wfd)

                png_names: List[str] = []
                for nm in names:
                    if not (nm.startswith("frame") and nm.endswith(".png")):
                        continue
                    stp = os.lstat(nm, dir_fd=movie_fd)
                    if stat.S_ISLNK(stp.st_mode):
                        raise ValueError(f"Refusing symlink movie frame: {movie_dir / nm}")
                    if stat.S_ISREG(stp.st_mode):
                        png_names.append(nm)

                if png_names and not game_supplied_scenarios:
                    k_samp = min(len(png_names), max_movie_frames)
                    picked = [0] if k_samp == 1 else [round(i * (len(png_names) - 1) / (k_samp - 1)) for i in range(k_samp)]
                    for src_idx in picked:
                        pnm = png_names[src_idx]
                        pfd = os.open(pnm, leaf_flags, dir_fd=movie_fd)
                        try:
                            movie_png_payloads.append((pnm, _read_fd_bounded(pfd, str(movie_dir / pnm), MAX_PNG_FILE_BYTES)))
                        finally:
                            os.close(pfd)
                    telemetry["movie_frames_total"] = len(png_names)
            finally:
                os.close(movie_fd)
        else:
            wav_path = movie_dir / "frame.wav"
            if wav_path.is_symlink():
                raise ValueError(f"Refusing symlink companion audio file: {wav_path}")
            if wav_path.is_file():
                wraw = _read_regular_bytes_nofollow(wav_path, 64)
                if len(wraw) < 4 or not wraw.startswith(b"RIFF"):
                    corrupt_audio_reason = f"Companion `movie/frame.wav` is empty or lacks RIFF header ({len(wraw)} bytes)."
                else:
                    telemetry["audio_capture_wav"] = str(wav_path)
            movie_pngs: List[Path] = []
            for entry in sorted(movie_dir.iterdir()):
                if not (entry.name.startswith("frame") and entry.name.endswith(".png")):
                    continue
                if entry.is_symlink():
                    raise ValueError(f"Refusing symlink movie frame: {entry}")
                if entry.is_file():
                    movie_pngs.append(entry)
            if movie_pngs and not game_supplied_scenarios:
                k_samp = min(len(movie_pngs), max_movie_frames)
                picked = [0] if k_samp == 1 else [round(i * (len(movie_pngs) - 1) / (k_samp - 1)) for i in range(k_samp)]
                for src_idx in picked:
                    src_p = movie_pngs[src_idx]
                    movie_png_payloads.append((src_p.name, _read_regular_bytes_nofollow(src_p, MAX_PNG_FILE_BYTES)))
                telemetry["movie_frames_total"] = len(movie_pngs)

        if movie_png_payloads and not game_supplied_scenarios:
            _reject_symlink_ancestors(frames_dir, anchor=out_abs)
            frames_dir.mkdir(parents=True, exist_ok=True)
            sampled_scenarios: List[Dict[str, Any]] = []
            for out_idx, (_src_name, raw_png) in enumerate(movie_png_payloads):
                dst_name = f"movie_{out_idx:02d}.png"
                dst_p = _ensure_confined_file(frames_dir, dst_name)
                _atomic_write_bytes_safe(dst_p, raw_png, prefix=".mframe_", suffix=".png")
                sampled_scenarios.append(
                    {
                        "name": f"movie_{out_idx:02d}",
                        "frame": dst_name,
                        "input_injected": bool(expect_motion and out_idx > 0),
                        "record_motion_metric": True,
                        "state": None,
                    }
                )
            movie_sampled_count = len(sampled_scenarios)
            telemetry["scenarios"] = sampled_scenarios
    else:
        telemetry.pop("audio_capture_wav", None)

    _atomic_write_bytes_safe(
        telemetry_path,
        (json.dumps(telemetry, indent=2) + "\n").encode("utf-8"),
        prefix=".telemetry_",
        suffix=".json",
    )

    has_frames_dir = frames_dir.is_dir() and not frames_dir.is_symlink()
    raw_req = args.require_scenarios
    if raw_req is not None:
        req_scenarios: Sequence[str] = [s.strip() for s in str(raw_req).split(",") if s.strip()]
    elif mode == "movie" or args.allow_empty_smoke:
        req_scenarios = ()
    else:
        req_scenarios = DEFAULT_REQUIRED_SCENARIOS

    result = evaluate_capture_bundle(
        telemetry,
        frames_dir=frames_dir if has_frames_dir else None,
        required_scenarios=req_scenarios,
        max_frame_ms=args.max_frame_ms,
        sheet_out=(out_abs / "contact_sheet.png") if (has_frames_dir and telemetry.get("scenarios")) else None,
    )
    if mode == "movie" and result["frames_decoded"] == 0:
        empty_finding = CaptureFinding(
            check="emptyMovieCapture",
            severity="HIGH",
            scenario="movie",
            message="Godot `--mode movie` exited without producing any decoded visual frames.",
            detail={"movie_dir": str(movie_dir), "exit_code": returncode},
        )
        result["findings"].append(asdict(empty_finding))
        result["finding_count"] = len(result["findings"])
        result["ok"] = False
    elif mode == "movie" and expect_motion and not game_supplied_scenarios and movie_sampled_count < 2:
        insuff_finding = CaptureFinding(
            check="insufficientMotionFrames",
            severity="HIGH",
            scenario="movie",
            message=(
                f"Godot `--mode movie --expect-motion` captured only {movie_sampled_count} frame(s); "
                "at least 2 frames are required to verify motion."
            ),
            detail={"sampled_frames": movie_sampled_count},
        )
        result["findings"].append(asdict(insuff_finding))
        result["finding_count"] = len(result["findings"])
        result["ok"] = False
    if corrupt_audio_reason is not None:
        audio_finding = CaptureFinding(
            check="corruptAudioCapture",
            severity="HIGH",
            scenario="movie",
            message=corrupt_audio_reason,
            detail={"audio_path": str(movie_dir / "frame.wav") if movie_dir else ""},
        )
        result["findings"].append(asdict(audio_finding))
        result["finding_count"] = len(result["findings"])
        result["ok"] = False
    if "audio_capture_wav" in telemetry:
        result["audio_capture_wav"] = telemetry["audio_capture_wav"]
    if returncode != 0:
        result["ok"] = False
    if args.as_json:
        print(json.dumps(result, indent=2))
    else:
        _print_cli_findings_and_advisories(result)
        print(
            f"[{'PASS' if result['ok'] else 'FAIL'}] godot capture "
            f"(mode={mode}, rc={returncode}, findings={result['finding_count']})"
        )
    return 0 if result["ok"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="game_capture.py",
        description="Deterministic game Contact Sheet composer and playtest telemetry evaluator.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_eval = sub.add_parser("evaluate", help="Evaluate telemetry JSON + PNG frames and optionally compose Contact Sheet.")
    p_eval.add_argument("--telemetry", type=Path, required=True, help="Path to telemetry.json.")
    p_eval.add_argument("--frames-dir", type=Path, default=None, help="Directory holding captured PNG frames.")
    p_eval.add_argument("--sheet-out", type=Path, default=None, help="Optional output path for labeled Contact Sheet PNG.")
    p_eval.add_argument(
        "--require-scenarios",
        default=",".join(DEFAULT_REQUIRED_SCENARIOS),
        help="Comma-separated required scenario names (pass empty string to disable).",
    )
    p_eval.add_argument("--max-frame-ms", type=float, default=DEFAULT_MAX_FRAME_MS)
    p_eval.add_argument("--min-luma-stddev", type=float, default=DEFAULT_MIN_LUMA_STDDEV)
    p_eval.add_argument("--min-motion-mad", type=float, default=DEFAULT_MIN_MOTION_MAD)
    p_eval.add_argument("--json", action="store_true", dest="as_json")

    p_comp = sub.add_parser("compose", help="Compose labeled PNG files into a single grid Contact Sheet PNG.")
    p_comp.add_argument("--out", type=Path, required=True, help="Output Contact Sheet PNG path.")
    p_comp.add_argument("--columns", type=int, default=3)
    p_comp.add_argument("--cell-width", type=int, default=360)
    p_comp.add_argument("--cell-height", type=int, default=220)
    p_comp.add_argument("frames", nargs="+", help="Labeled PNG entries formatted as `label=path.png` or `path.png`.")
    p_comp.add_argument("--json", action="store_true", dest="as_json")

    p_web = sub.add_parser("capture-web", help="Run optional headless Playwright Web game capture.")
    p_web.add_argument("--entry", type=Path, required=True, help="Path to game index.html or build directory.")
    p_web.add_argument("--out-dir", type=Path, required=True, help="Output directory for frames, telemetry, and Contact Sheet.")
    p_web.add_argument(
        "--scenarios",
        type=Path,
        default=None,
        help="Optional JSON scenario timeline file (built-in `gameover` enforces `expect_terminal_mode`; pass `--scenarios` to drive terminal state).",
    )
    p_web.add_argument("--width", type=int, default=960)
    p_web.add_argument("--height", type=int, default=540)
    p_web.add_argument("--max-frame-ms", type=float, default=DEFAULT_MAX_FRAME_MS)
    p_web.add_argument("--entity-pool-cap", type=int, default=None)
    p_web.add_argument("--json", action="store_true", dest="as_json")

    p_gd = sub.add_parser("capture-godot", help="Run optional Godot 4 headless smoke or MovieWriter frame capture.")
    p_gd.add_argument("--project", type=Path, required=True, help="Path to Godot 4 project directory containing project.godot.")
    p_gd.add_argument("--out-dir", type=Path, required=True, help="Output directory for telemetry and Contact Sheet.")
    p_gd.add_argument("--godot-bin", type=Path, default=None, help="Explicit path to godot4 binary.")
    p_gd.add_argument("--mode", choices=("smoke", "movie"), default="smoke", help="Capture mode: headless `smoke` or visual `--write-movie` `movie`.")
    p_gd.add_argument("--frames", type=int, default=120, help="Frames to step before quitting (1..7200).")
    p_gd.add_argument("--fps", type=int, default=60, help="Fixed FPS for `--mode movie` (1..240).")
    p_gd.add_argument("--max-movie-frames", type=int, default=6, help="Max keyframes sampled into Contact Sheet in `--mode movie` (1..8).")
    p_gd.add_argument("--use-xvfb", action="store_true", help="Explicitly wrap `--mode movie` with `xvfb-run -a` on Linux.")
    p_gd.add_argument("--require-scenarios", default=None, help="Optional comma-separated required scenario names.")
    p_gd.add_argument("--expect-motion", action="store_true", help="Fail `frozenFrame` if consecutive sampled `--mode movie` frames are static.")
    p_gd.add_argument("--timeout", type=int, default=60)
    p_gd.add_argument("--max-frame-ms", type=float, default=DEFAULT_MAX_FRAME_MS)
    p_gd.add_argument("--allow-empty-smoke", action="store_true", help="Allow 0-scenario headless smoke runs without missingScenario failure.")
    p_gd.add_argument("--json", action="store_true", dest="as_json")

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "evaluate":
            raw = _read_regular_bytes_nofollow(args.telemetry, MAX_TELEMETRY_BYTES)
            telemetry = _loads_strict_json(raw.decode("utf-8"))
            req = [s.strip() for s in args.require_scenarios.split(",") if s.strip()]
            result = evaluate_capture_bundle(
                telemetry,
                frames_dir=args.frames_dir,
                required_scenarios=req,
                max_frame_ms=args.max_frame_ms,
                min_luma_stddev=args.min_luma_stddev,
                min_motion_mad=args.min_motion_mad,
                sheet_out=args.sheet_out,
            )
            if args.as_json:
                print(json.dumps(result, indent=2))
            else:
                _print_cli_findings_and_advisories(result)
                status = "PASS" if result["ok"] else "FAIL"
                print(
                    f"[{status}] evaluated {result['scenarios_evaluated']} scenario(s), "
                    f"decoded {result['frames_decoded']} frame(s): {result['finding_count']} finding(s)"
                )
            return 0 if result["ok"] else 1

        if args.command == "compose":
            cells: List[Tuple[str, Path, bool]] = []
            for item in args.frames:
                if "=" in item:
                    lbl, raw_p = item.split("=", 1)
                    p = Path(raw_p)
                else:
                    p = Path(item)
                    lbl = p.stem
                cells.append((lbl.strip() or p.stem, p, True))
            info = compose_contact_sheet(
                cells,
                args.out,
                cell_width=args.cell_width,
                cell_height=args.cell_height,
                columns=args.columns,
            )
            if args.as_json:
                print(json.dumps({"ok": True, "contact_sheet": info}, indent=2))
            else:
                print(f"[PASS] composed {len(cells)} cell(s) -> {info['path']} ({info['width']}x{info['height']})")
            return 0

        if args.command == "capture-web":
            return _run_capture_web(args)

        if args.command == "capture-godot":
            return _run_capture_godot(args)

    except (OSError, ValueError, TypeError, RuntimeError, json.JSONDecodeError, subprocess.SubprocessError) as exc:
        if getattr(args, "as_json", False):
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    return 2


if __name__ == "__main__":
    sys.exit(main())
