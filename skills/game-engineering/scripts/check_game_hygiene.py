#!/usr/bin/env python3
"""
skills/game-engineering/scripts/check_game_hygiene.py — Multi-Engine Deterministic Game Hygiene Linter
Part of Plumbwork (https://github.com/tozhax/plumbwork)
Zero external dependencies: uses strictly the Python 3.10+ standard library.

Rule families:
  GAME-1  Unseeded RNG in simulation code       (Math.random(), global randf/randi, UnityEngine.Random, rand::random) [blocking]
  GAME-2  Variable frame-delta physics          (unaccumulated rAF physics, Godot _process physics, Unity Update RB)  [blocking]
  GAME-3  Hot-loop allocation / query churn     (.map/.filter/DOM/LINQ/GameObject.Find/Instantiate inside hot loops)  [advisory]
  GAME-4  Asset manifest integrity & escaping   (missing files, corrupt JSON, '..'/absolute/symlink escapes)          [blocking]
  GAME-5  Unclamped frame accumulator           (accumulator += dt without local upper delta clamp)                   [blocking]
  GAME-6  Save/replay schemaVersion missing     (save/replay persistence without schemaVersion / schema_version)      [advisory]
  GAME-7  Raw programmer-art RGB/CMY primaries  (#FF0000/#00FF00/#0000FF/Color.red in native/JS scripts)              [advisory]
  GAME-8  Godot .tscn/.tres scene integrity     (duplicate resource IDs, dangling ExtResource/SubResource, bad res://)[blocking]

Usage:
  python3 skills/game-engineering/scripts/check_game_hygiene.py PATH [PATH ...]
  python3 skills/game-engineering/scripts/check_game_hygiene.py src/ --profile auto --strict --json
  python3 skills/game-engineering/scripts/check_game_hygiene.py --manifest assets/manifest.json [--root .]
  python3 skills/game-engineering/scripts/check_game_hygiene.py . --no-ignores --summary

Exit codes:
  0  Clean (or advisory-only without --strict)
  1  Blocking findings (or advisory findings when --strict is set)
  2  Read, encoding, path, or argument error
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024
MAX_MANIFEST_BYTES = 2 * 1024 * 1024

SKIP_DIRS: FrozenSet[str] = frozenset({
    ".git",
    "node_modules",
    "dist",
    "build",
    "target",
    "vendor",
    "__pycache__",
    ".venv",
    "venv",
    ".godot",
    "Library",
    "Temp",
    "Obj",
    "Logs",
    "coverage",
    ".next",
    "tests",
    "test",
    "__tests__",
})

WEB_EXTENSIONS: FrozenSet[str] = frozenset({".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".html", ".htm"})
GODOT_EXTENSIONS: FrozenSet[str] = frozenset({".gd", ".gdshader", ".tscn", ".tres"})
GODOT_SCENE_EXTENSIONS: FrozenSet[str] = frozenset({".tscn", ".tres"})
UNITY_EXTENSIONS: FrozenSet[str] = frozenset({".cs", ".hlsl", ".shader"})
BEVY_NATIVE_EXTENSIONS: FrozenSet[str] = frozenset({".rs", ".cpp", ".cc", ".hpp", ".h", ".wgsl", ".glsl", ".vert", ".frag"})

_PROFILE_EXTENSIONS: Tuple[Tuple[str, FrozenSet[str]], ...] = (
    ("web", WEB_EXTENSIONS),
    ("godot", GODOT_EXTENSIONS),
    ("unity", UNITY_EXTENSIONS),
    ("bevy", BEVY_NATIVE_EXTENSIONS),
)
PROFILES = ("auto", "web", "godot", "unity", "bevy")


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    severity: str
    blocking: bool
    description: str
    fix_hint: str


RULES: Dict[str, RuleSpec] = {
    "GAME-1": RuleSpec(
        "GAME-1",
        "high",
        True,
        "Unseeded RNG call in simulation/gameplay code",
        "Route gameplay randomness through an explicit seeded PRNG stored in simulation state (or add reasoned `game-hygiene-ignore: GAME-1 (cosmetic-rng)` for purely cosmetic effects).",
    ),
    "GAME-2": RuleSpec(
        "GAME-2",
        "high",
        True,
        "Variable frame-delta physics/kinematics outside fixed simulation tick",
        "Advance physics and movement exclusively inside a fixed-timestep accumulator (`stepTick` / `_physics_process` / `FixedUpdate`).",
    ),
    "GAME-3": RuleSpec(
        "GAME-3",
        "medium",
        False,
        "Per-frame heap allocation, LINQ, or scene/DOM query inside hot simulation or render loop",
        "Pre-allocate scratch buffers/pools and cache node/DOM references outside hot loops.",
    ),
    "GAME-4": RuleSpec(
        "GAME-4",
        "high",
        True,
        "Broken, invalid, or root-escaping asset reference in asset manifest",
        "Ensure every asset path in `assets/manifest.json` is repo-relative, symlink-safe, and exists on disk.",
    ),
    "GAME-5": RuleSpec(
        "GAME-5",
        "high",
        True,
        "Unclamped frame accumulator delta (spiral-of-death freeze hazard)",
        "Clamp incoming frame delta locally before accumulating (for example `Math.min(frameDelta, 0.25)`).",
    ),
    "GAME-6": RuleSpec(
        "GAME-6",
        "medium",
        False,
        "Save or replay persistence missing explicit integer `schemaVersion` / `schema_version`",
        "Include an integer `schemaVersion` (or `schema_version`) field and migration/quarantine handling before deserializing.",
    ),
    "GAME-7": RuleSpec(
        "GAME-7",
        "medium",
        False,
        "Raw uncalibrated RGB/CMY programmer-art primary color in game script",
        "Use cohesive named palette tokens from `GAME_SPEC.md` / `DESIGN.md` rather than raw `#FF0000`/`#00FF00`/`#0000FF` or `Color.red`.",
    ),
    "GAME-8": RuleSpec(
        "GAME-8",
        "high",
        True,
        "Broken Godot .tscn/.tres scene or resource reference (duplicate ID, dangling ExtResource/SubResource, or invalid res:// path)",
        "Ensure every [ext_resource] and [sub_resource] declares a unique id, every ExtResource/SubResource matches a declared id, and every ext_resource path uses a valid in-project res:// file.",
    ),
}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    blocking: bool
    file: str
    line: int
    snippet: str
    message: str
    fix_hint: str


# Reasoned inline suppression: `// game-hygiene-ignore: GAME-1 (cosmetic-rng)` or `# game-hygiene-ignore: GAME-7 (debug-overlay)`
_INLINE_IGNORE_RE = re.compile(
    r"(?://|#)\s*game-hygiene-ignore\s*:\s*(GAME-[1-7])\s*\(([^()]{3,120})\)",
    re.IGNORECASE,
)

# GAME-1: Unseeded RNG patterns
_WEB_UNSEEDED_RNG_RE = re.compile(r"\bMath\.random\s*\(")
_GODOT_UNSEEDED_RNG_RE = re.compile(r"(?<![.\w])(?:randf|randi|randf_range|randi_range|randfn)\s*\(")
_UNITY_UNSEEDED_RNG_RE = re.compile(
    r"\b(?:UnityEngine\.)?Random\.(?:Range|value|insideUnitCircle|insideUnitSphere|onUnitSphere|rotation|ColorHSV)\b"
)
_RUST_UNSEEDED_RNG_RE = re.compile(r"\brand::(?:random|thread_rng)\b")

# GAME-2: Variable frame-delta physics (bounded character class to guarantee linear O(N) scan)
_RAF_RE = re.compile(r"\brequestAnimationFrame\s*\(")
_FIXED_STEP_MARKERS_RE = re.compile(
    r"\b(?:FIXED_DT|fixedDt|fixed_dt|FIXED_STEP|fixedStep|accumulator|accum|stepTick|__stepTick|substep)\b"
)
_WEB_VAR_PHYSICS_RE = re.compile(
    r"(?:\b(?:vx|vy|vz|velX|velY|velocity|posX|posY|gravity|accel)\b[^;\n]{0,200}(?:\*|\+=|-=)\s*(?:dt|delta|deltaTime|elapsed)\b|"
    r"\b(?:x|y|z)\s*(?:\+=|-=)\s*[^;\n]{0,200}\*\s*(?:dt|delta|deltaTime)\b)"
)
_GODOT_PROCESS_DEF_RE = re.compile(r"^(\s*)func\s+_process\s*\(")
_GODOT_PHYSICS_CALL_RE = re.compile(
    r"\b(?:move_and_slide|move_and_collide|apply_force|apply_central_force|apply_impulse|apply_central_impulse)\s*\(|"
    r"\bvelocity\s*(?:\+|-|\*|/)?="
)
_UNITY_UPDATE_DEF_RE = re.compile(r"\b(?:private\s+|protected\s+|public\s+|internal\s+)?void\s+Update\s*\(\s*\)")
_UNITY_PHYSICS_CALL_RE = re.compile(
    r"\b(?:AddForce|AddTorque|AddRelativeForce|MovePosition|MoveRotation)\s*\(|"
    r"\.(?:velocity|linearVelocity|angularVelocity)\s*(?:\+|-|\*|/)?="
)

# GAME-3: Hot-loop definitions & allocation / query smells (no overlapping quantifiers)
_HOT_LOOP_JS_DEF_RE = re.compile(
    r"(?:\bfunction\s+(?:update|stepTick|stepPhysics|resolveCollisions|render|renderWorld|draw|tick)\s*\(|"
    r"\b(?:update|stepTick|stepPhysics|resolveCollisions|render|renderWorld|draw|tick)\s*\([^)\n]{0,120}\)\s*(?::[^\{;\n]{1,64})?\{)"
)
_HOT_LOOP_GODOT_DEF_RE = re.compile(r"^(\s*)func\s+(?:_physics_process|_process|_draw|step_tick)\s*\(")
_HOT_LOOP_UNITY_DEF_RE = re.compile(
    r"\b(?:private\s+|protected\s+|public\s+|internal\s+)?void\s+(?:FixedUpdate|Update|LateUpdate)\s*\(\s*\)"
)
_WEB_HOT_ALLOC_RE = re.compile(
    r"(?:\.(?:map|filter|flatMap|slice)\s*\(|\bnew\s+(?:Array|Map|Set|Vec[23]|Vector[23])\s*\(|"
    r"\bdocument\.(?:querySelector(?:All)?|getElementById|createElement)\s*\()"
)
_UNITY_HOT_ALLOC_RE = re.compile(
    r"(?:\bGameObject\.Find(?:WithTag|GameObjectsWithTag)?\s*\(|\bFind(?:First|Any)?Object(?:s)?(?:OfType|ByType)\s*[<(]|"
    r"\bInstantiate\s*[<(]|\.(?:Where|Select|ToList|ToArray|OrderBy)\s*\()"
)
_GODOT_HOT_ALLOC_RE = re.compile(r"(?:\b(?<![.\w])load\s*\(|\bResourceLoader\.load\s*\(|\.\s*instantiate\s*\()")

# GAME-5: Unclamped accumulator
_ACCUM_ADD_RE = re.compile(r"\b(?:accumulator|accum|timeAccum|stepAccum)\s*\+=\s*[^;\n]{1,120}")
_DELTA_CLAMP_RE = re.compile(
    r"(?:\bMath\.min\s*\(|\bMathf\.(?:Min|Clamp)\s*\(|\bminf?\s*\(|\bclampf?\s*\(|\.\s*(?:min|clamp)\s*\()"
)

# GAME-6: Save / replay schemaVersion
_SAVE_CALL_RE = re.compile(
    r"(?:\blocalStorage\.setItem\s*\(|\bFileAccess\.open\s*\(|\bPlayerPrefs\.SetString\s*\(|"
    r"\bJsonUtility\.ToJson\s*\(|\bserde_json::to_(?:string|vec|writer)\b)"
)
_SAVE_CONTEXT_RE = re.compile(r"\b(?:save|replay|checkpoint|snapshot|saveData|saveGame)\b", re.IGNORECASE)
_SCHEMA_VERSION_RE = re.compile(r"\b(?:schemaVersion|schema_version)\b")

# GAME-7: Raw RGB/CMY programmer-art primaries in script files
_RAW_HEX_PRIMARY_RE = re.compile(
    r"""['"`](#(?:FF0000|00FF00|0000FF|FFFF00|FF00FF|00FFFF|F00|0F0|00F|FF0|F0F|0FF))['"`]""",
    re.IGNORECASE,
)
_RAW_ENGINE_PRIMARY_RE = re.compile(
    r"\bColor\.(?:red|green|blue|yellow|cyan|magenta|RED|GREEN|BLUE|YELLOW|CYAN|MAGENTA)\b|"
    r"\bColor::srgb\(\s*(?:1(?:\.0)?\s*,\s*0(?:\.0)?\s*,\s*0(?:\.0)?|0(?:\.0)?\s*,\s*1(?:\.0)?\s*,\s*0(?:\.0)?|0(?:\.0)?\s*,\s*0(?:\.0)?\s*,\s*1(?:\.0)?)\s*\)"
)
_DEBUG_DRAW_CONTEXT_RE = re.compile(r"(?:debug|hitbox|collider|gizmo|wireframe|\baabb\b|overlay|bounds)", re.IGNORECASE)

_COMMENT_LINE_RE = re.compile(r"^\s*(?://|#|/\*|\*)")

# GAME-8: Godot .tscn / .tres structural resource integrity (strictly linear O(N) patterns)
_GODOT_ATTR_ID_RE = re.compile(r'(?<![A-Za-z0-9_])id=(?:"([^"]+)"|(\d+))')
_GODOT_ATTR_PATH_RE = re.compile(r'(?<![A-Za-z0-9_])path="([^"]*)"')
_GODOT_EXT_REF_RE = re.compile(r'\bExtResource\(\s*(?:"([^"]*)"|(\d+)|())\s*\)')
_GODOT_SUB_REF_RE = re.compile(r'\bSubResource\(\s*(?:"([^"]*)"|(\d+)|())\s*\)')


def _parse_godot_resource_header(raw_line: str) -> Optional[Tuple[str, str]]:
    """Linear O(N) quote-aware parser for `[ext_resource ...]` / `[sub_resource ...]` headers (handles `]` in quotes & trailing `;` comments)."""
    s = raw_line.lstrip()
    if s.startswith("[ext_resource"):
        kind = "ext_resource"
        pos = len("[ext_resource")
    elif s.startswith("[sub_resource"):
        kind = "sub_resource"
        pos = len("[sub_resource")
    else:
        return None
    if pos >= len(s) or not (s[pos].isspace() or s[pos] == "]"):
        return None
    in_quote = False
    escaped = False
    close_idx = -1
    for i in range(pos, len(s)):
        ch = s[i]
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_quote = False
        else:
            if ch == '"':
                in_quote = True
            elif ch == "]":
                close_idx = i
                break
    if close_idx == -1:
        return None
    tail = s[close_idx + 1 :].lstrip()
    if tail and not tail.startswith(";"):
        return None
    return kind, s[pos:close_idx]


def _decode_source_bytes(raw: bytes) -> Tuple[Optional[str], Optional[str]]:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return raw.decode("utf-16"), None
        except UnicodeDecodeError as exc:
            return None, f"invalid UTF-16 encoding: {exc}"
    try:
        return raw.decode("utf-8-sig"), None
    except UnicodeDecodeError as exc:
        return None, f"invalid UTF-8 encoding: {exc}"


def _read_regular_text_nofollow(path: Path, max_bytes: int = MAX_SCAN_FILE_BYTES) -> Tuple[Optional[str], Optional[str]]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        return None, f"open failed: {exc}"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "not a regular file"
        if st.st_size > max_bytes:
            return None, f"exceeds {max_bytes}-byte scan cap ({st.st_size} bytes)"
        chunks: List[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None, f"exceeded {max_bytes}-byte scan cap while reading"
            chunks.append(chunk)
    except OSError as exc:
        return None, f"read failed: {exc}"
    finally:
        os.close(fd)
    return _decode_source_bytes(b"".join(chunks))


def _lexical_abs(path: Path) -> Path:
    """Normalizes `.` / `..` lexically without dereferencing symlinks."""
    return Path(os.path.abspath(str(path)))


def _has_symlink_ancestor(root: Path, target: Path) -> bool:
    """Lexically checks that `target` sits within `root` and no path segment between them is a symlink."""
    root_abs = _lexical_abs(root)
    target_abs = _lexical_abs(target)
    try:
        rel = target_abs.relative_to(root_abs)
    except ValueError:
        return True
    cur = root_abs
    if cur.is_symlink():
        return True
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def _verify_regular_file_dirfd(root: Path, rel_parts: Sequence[str]) -> Tuple[bool, str]:
    """Traverses `rel_parts` under `root` via `O_DIRECTORY | O_NOFOLLOW` on POSIX to block symlink TOCTOU."""
    if not rel_parts:
        return False, "empty path"
    if hasattr(os, "O_DIRECTORY") and os.name != "nt":
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
        leaf_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        cur_fd = -1
        try:
            cur_fd = os.open(str(root), dir_flags)
            for seg in rel_parts[:-1]:
                nxt = os.open(seg, dir_flags, dir_fd=cur_fd)
                os.close(cur_fd)
                cur_fd = nxt
            leaf_fd = os.open(rel_parts[-1], leaf_flags, dir_fd=cur_fd)
            try:
                st = os.fstat(leaf_fd)
                if not stat.S_ISREG(st.st_mode):
                    return False, "not a regular file"
                return True, ""
            finally:
                os.close(leaf_fd)
        except OSError as exc:
            return False, str(exc)
        finally:
            if cur_fd >= 0:
                os.close(cur_fd)

    # Portable fallback for platforms without O_DIRECTORY dir_fd
    target = root.joinpath(*rel_parts)
    if _has_symlink_ancestor(root, target):
        return False, "symlink ancestor"
    if not target.is_file():
        return False, "missing file"
    return True, ""


def _detect_profile_for_file(path: Path, forced_profile: str) -> Optional[str]:
    ext = path.suffix.lower()
    for prof_name, exts in _PROFILE_EXTENSIONS:
        if ext in exts:
            return prof_name if forced_profile in ("auto", prof_name) else None
    return None


def _line_ignored(lines: Sequence[str], idx0: int, rule_id: str, use_ignores: bool) -> bool:
    if not use_ignores:
        return False
    for i in (idx0, idx0 - 1) if idx0 > 0 else (idx0,):
        for m in _INLINE_IGNORE_RE.finditer(lines[i]):
            if m.group(1).upper() == rule_id and m.group(2).strip():
                return True
    return False


def _add_finding(
    findings: List[Finding],
    rule_id: str,
    rel_file: str,
    line_no: int,
    snippet: str,
    message: Optional[str] = None,
) -> None:
    spec = RULES[rule_id]
    findings.append(
        Finding(
            rule_id=spec.rule_id,
            severity=spec.severity,
            blocking=spec.blocking,
            file=rel_file,
            line=line_no,
            snippet=snippet.strip()[:140],
            message=message or spec.description,
            fix_hint=spec.fix_hint,
        )
    )


def _extract_html_scripts_linear(text: str) -> List[Tuple[int, str]]:
    """Extracts inline `<script>...</script>` blocks in O(N) time without regex backtracking."""
    segments: List[Tuple[int, str]] = []
    low = text.lower()
    pos = 0
    n = len(text)
    while pos < n:
        open_idx = low.find("<script", pos)
        if open_idx < 0:
            break
        after_tag = open_idx + 7
        if after_tag < n and (low[after_tag].isalnum() or low[after_tag] in ("_", "-")):
            pos = after_tag
            continue
        gt_idx = low.find(">", after_tag)
        if gt_idx < 0:
            break
        close_idx = low.find("</script", gt_idx + 1)
        if close_idx < 0:
            break
        body_start = gt_idx + 1
        start_line = text.count("\n", 0, body_start) + 1
        segments.append((start_line, text[body_start:close_idx]))
        end_gt = low.find(">", close_idx + 8)
        pos = (end_gt + 1) if end_gt >= 0 else (close_idx + 8)
    return segments


def _extract_brace_block_ranges(lines: Sequence[str], header_re: re.Pattern[str]) -> List[Tuple[int, int]]:
    ranges: List[Tuple[int, int]] = []
    n = len(lines)
    i = 0
    while i < n:
        line = lines[i]
        if not _COMMENT_LINE_RE.match(line) and header_re.search(line):
            depth = 0
            started = False
            j = i
            while j < n:
                ln = lines[j]
                if not _COMMENT_LINE_RE.match(ln):
                    depth += ln.count("{")
                    if ln.count("{") > 0:
                        started = True
                    depth -= ln.count("}")
                if started and depth <= 0:
                    ranges.append((i, j))
                    i = j
                    break
                j += 1
            else:
                if started:
                    ranges.append((i, n - 1))
        i += 1
    return ranges


def _extract_indent_block_ranges(lines: Sequence[str], header_re: re.Pattern[str]) -> List[Tuple[int, int]]:
    ranges: List[Tuple[int, int]] = []
    n = len(lines)
    i = 0
    while i < n:
        m = header_re.match(lines[i])
        if m:
            base_indent = len(m.group(1).expandtabs(4))
            j = i + 1
            while j < n:
                ln = lines[j]
                stripped = ln.strip()
                if stripped and not stripped.startswith("#"):
                    cur_indent = len(ln[: len(ln) - len(ln.lstrip())].expandtabs(4))
                    if cur_indent <= base_indent:
                        break
                j += 1
            ranges.append((i, j - 1))
            i = j
            continue
        i += 1
    return ranges


def _in_ranges(idx0: int, ranges: Sequence[Tuple[int, int]]) -> bool:
    return any(start <= idx0 <= end for start, end in ranges)


def _strip_line_comment(line: str, profile: str) -> str:
    if _COMMENT_LINE_RE.match(line):
        return ""
    code = re.sub(r"(?<!:)//.*$", "", line)
    if profile == "godot":
        code = re.sub(r"(?<!['\"])#.*$", "", code)
    return code


def scan_source_text(
    text: str,
    rel_file: str,
    profile: str,
    *,
    is_html: bool = False,
    use_ignores: bool = True,
) -> List[Finding]:
    """Scans a single source file's text and returns deterministic GAME-1..GAME-7 findings."""
    findings: List[Finding] = []
    if is_html:
        for start_line, body in _extract_html_scripts_linear(text):
            for f in scan_source_text(body, rel_file, "web", is_html=False, use_ignores=use_ignores):
                findings.append(replace(f, line=start_line + f.line - 1))
        return findings

    lines = text.splitlines()
    code_lines = [_strip_line_comment(ln, profile) for ln in lines]
    code_only_text = "\n".join(code_lines)

    has_fixed_step = bool(_FIXED_STEP_MARKERS_RE.search(code_only_text))
    has_raf = bool(_RAF_RE.search(code_only_text))
    has_schema_ver = bool(_SCHEMA_VERSION_RE.search(code_only_text))
    has_save_ctx = bool(_SAVE_CONTEXT_RE.search(code_only_text))

    if profile == "web":
        hot_ranges = _extract_brace_block_ranges(lines, _HOT_LOOP_JS_DEF_RE)
        godot_process_ranges: List[Tuple[int, int]] = []
        unity_update_ranges: List[Tuple[int, int]] = []
    elif profile == "godot":
        hot_ranges = _extract_indent_block_ranges(lines, _HOT_LOOP_GODOT_DEF_RE)
        godot_process_ranges = _extract_indent_block_ranges(lines, _GODOT_PROCESS_DEF_RE)
        unity_update_ranges = []
    elif profile == "unity":
        hot_ranges = _extract_brace_block_ranges(lines, _HOT_LOOP_UNITY_DEF_RE)
        godot_process_ranges = []
        unity_update_ranges = _extract_brace_block_ranges(lines, _UNITY_UPDATE_DEF_RE)
    else:
        hot_ranges = []
        godot_process_ranges = []
        unity_update_ranges = []

    emitted_game2 = False
    emitted_game5 = False
    emitted_game6 = False

    for idx0, line in enumerate(lines):
        lineno = idx0 + 1
        code_part = code_lines[idx0]
        if not code_part.strip():
            continue

        # GAME-1: Unseeded RNG
        rng_hit = (
            (profile == "web" and bool(_WEB_UNSEEDED_RNG_RE.search(code_part)))
            or (profile == "godot" and bool(_GODOT_UNSEEDED_RNG_RE.search(code_part)))
            or (profile == "unity" and bool(_UNITY_UNSEEDED_RNG_RE.search(code_part)))
            or (profile == "bevy" and bool(_RUST_UNSEEDED_RNG_RE.search(code_part)))
        )
        if rng_hit and not _line_ignored(lines, idx0, "GAME-1", use_ignores):
            _add_finding(findings, "GAME-1", rel_file, lineno, line)

        # GAME-2: Variable frame-delta physics outside fixed tick
        if not emitted_game2:
            if profile == "web" and has_raf and not has_fixed_step and _WEB_VAR_PHYSICS_RE.search(code_part):
                if not _line_ignored(lines, idx0, "GAME-2", use_ignores):
                    _add_finding(
                        findings,
                        "GAME-2",
                        rel_file,
                        lineno,
                        line,
                        "Variable frame delta mutates physics/kinematics under requestAnimationFrame without a fixed-timestep accumulator",
                    )
                    emitted_game2 = True
            elif profile == "godot" and _in_ranges(idx0, godot_process_ranges) and _GODOT_PHYSICS_CALL_RE.search(code_part):
                if not _line_ignored(lines, idx0, "GAME-2", use_ignores):
                    _add_finding(
                        findings,
                        "GAME-2",
                        rel_file,
                        lineno,
                        line,
                        "Godot physics/velocity mutation inside `_process` instead of `_physics_process`",
                    )
                    emitted_game2 = True
            elif profile == "unity" and _in_ranges(idx0, unity_update_ranges) and _UNITY_PHYSICS_CALL_RE.search(code_part):
                if not _line_ignored(lines, idx0, "GAME-2", use_ignores):
                    _add_finding(
                        findings,
                        "GAME-2",
                        rel_file,
                        lineno,
                        line,
                        "Unity Rigidbody/velocity mutation inside `Update()` instead of `FixedUpdate()`",
                    )
                    emitted_game2 = True

        # GAME-3: Hot-loop allocation / DOM / query churn
        if _in_ranges(idx0, hot_ranges):
            hot_hit = (
                (profile == "web" and bool(_WEB_HOT_ALLOC_RE.search(code_part)))
                or (profile == "unity" and bool(_UNITY_HOT_ALLOC_RE.search(code_part)))
                or (profile == "godot" and bool(_GODOT_HOT_ALLOC_RE.search(code_part)))
            )
            if hot_hit and not _line_ignored(lines, idx0, "GAME-3", use_ignores):
                _add_finding(findings, "GAME-3", rel_file, lineno, line)

        # GAME-5: Unclamped frame accumulator (check delta clamp locally within +/- 12 code lines)
        if not emitted_game5 and _ACCUM_ADD_RE.search(code_part):
            win_start = max(0, idx0 - 12)
            win_end = min(len(code_lines), idx0 + 6)
            local_window = "\n".join(code_lines[win_start:win_end])
            if not _DELTA_CLAMP_RE.search(local_window) and not _line_ignored(lines, idx0, "GAME-5", use_ignores):
                _add_finding(findings, "GAME-5", rel_file, lineno, line)
                emitted_game5 = True

        # GAME-6: Save/replay persistence without schemaVersion
        if not emitted_game6 and has_save_ctx and _SAVE_CALL_RE.search(code_part) and not has_schema_ver:
            if not _line_ignored(lines, idx0, "GAME-6", use_ignores):
                _add_finding(findings, "GAME-6", rel_file, lineno, line)
                emitted_game6 = True

        # GAME-7: Raw programmer-art primaries in script files (exempt explicit debug/hitbox overlays)
        if not _DEBUG_DRAW_CONTEXT_RE.search(line):
            raw_color_hit = bool(_RAW_HEX_PRIMARY_RE.search(code_part))
            if not raw_color_hit and profile in ("godot", "unity", "bevy"):
                raw_color_hit = bool(_RAW_ENGINE_PRIMARY_RE.search(code_part))
            if raw_color_hit and not _line_ignored(lines, idx0, "GAME-7", use_ignores):
                _add_finding(findings, "GAME-7", rel_file, lineno, line)

    return findings


def _extract_manifest_asset_entries(obj: Any) -> Tuple[List[str], List[str]]:
    """Returns `(valid_path_strings, invalid_entry_errors)`."""
    paths: List[str] = []
    invalid: List[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("path", "src", "file", "uri"):
                if isinstance(v, str) and v.strip():
                    paths.append(v.strip())
                else:
                    invalid.append(f"Invalid or empty asset `{k}` value: {v!r}")
            elif isinstance(v, (dict, list)):
                p_sub, i_sub = _extract_manifest_asset_entries(v)
                paths.extend(p_sub)
                invalid.extend(i_sub)
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, str):
                if item.strip():
                    paths.append(item.strip())
                else:
                    invalid.append("Empty string entry in asset manifest list")
            elif isinstance(item, (dict, list)):
                p_sub, i_sub = _extract_manifest_asset_entries(item)
                paths.extend(p_sub)
                invalid.extend(i_sub)
    return paths, invalid


def _find_godot_project_root(
    file_path: Path,
    base_root: Path,
    explicit_root: Optional[Path] = None,
    *,
    stop_at: Optional[Path] = None,
) -> Path:
    """Resolves Godot project root from explicit `--root` or nearest symlink-safe ancestor containing `project.godot`."""
    if explicit_root is not None:
        return _lexical_abs(explicit_root)
    stop_abs = _lexical_abs(stop_at) if stop_at is not None else None
    cur = _lexical_abs(file_path).parent
    for _ in range(32):
        try:
            if cur.is_symlink():
                break
            marker = cur / "project.godot"
            try:
                mst = os.lstat(str(marker))
                if not stat.S_ISLNK(mst.st_mode) and stat.S_ISREG(mst.st_mode):
                    return cur
            except FileNotFoundError:
                pass
        except OSError:
            break
        if stop_abs is not None and cur == stop_abs:
            break
        if cur.parent == cur:
            break
        cur = cur.parent
    return _lexical_abs(base_root)


def scan_godot_scene_text(
    text: str,
    rel_path: str,
    project_root: Optional[Path] = None,
) -> List[Finding]:
    """Two-pass linear O(N) Godot `.tscn`/`.tres` integrity checker (`GAME-8`, structural/non-ignorable)."""
    findings: List[Finding] = []
    lines = text.splitlines()
    ext_ids: Set[str] = set()
    sub_ids: Set[str] = set()
    header_lines: Set[int] = set()
    root_abs = _lexical_abs(project_root) if project_root is not None else None

    # Pass 1: Collect declared [ext_resource] and [sub_resource] IDs and validate ext_resource paths
    for idx0, raw_line in enumerate(lines):
        lineno = idx0 + 1
        hdr = _parse_godot_resource_header(raw_line)
        if hdr is not None and hdr[0] == "ext_resource":
            header_lines.add(idx0)
            attrs = hdr[1]
            m_id = _GODOT_ATTR_ID_RE.search(attrs)
            if m_id:
                res_id = m_id.group(1) if m_id.group(1) is not None else m_id.group(2)
                if res_id in ext_ids:
                    _add_finding(
                        findings,
                        "GAME-8",
                        rel_path,
                        lineno,
                        raw_line,
                        f"Duplicate `[ext_resource]` id `{res_id}` in Godot scene/resource.",
                    )
                else:
                    ext_ids.add(res_id)
            else:
                _add_finding(
                    findings,
                    "GAME-8",
                    rel_path,
                    lineno,
                    raw_line,
                    "`[ext_resource]` header is missing an `id` attribute.",
                )

            m_path = _GODOT_ATTR_PATH_RE.search(attrs)
            if not m_path:
                _add_finding(
                    findings,
                    "GAME-8",
                    rel_path,
                    lineno,
                    raw_line,
                    "`[ext_resource]` header is missing a `path` attribute.",
                )
            else:
                raw_res_path = m_path.group(1)
                if "\x00" in raw_res_path or not raw_res_path.startswith("res://"):
                    _add_finding(
                        findings,
                        "GAME-8",
                        rel_path,
                        lineno,
                        raw_line,
                        f"Non-`res://` or invalid `[ext_resource]` path rejected: `{raw_res_path}`.",
                    )
                else:
                    raw_inner = raw_res_path[len("res://") :].replace("\\", "/")
                    inner = raw_inner
                    if (
                        not inner
                        or inner != inner.strip()
                        or inner.startswith(("/", "~"))
                        or re.match(r"^[A-Za-z]:", inner)
                        or "://" in inner
                    ):
                        _add_finding(
                            findings,
                            "GAME-8",
                            rel_path,
                            lineno,
                            raw_line,
                            f"Malformed `res://` path in `[ext_resource]`: `{raw_res_path}`.",
                        )
                    else:
                        parts = [p for p in inner.split("/") if p and p != "."]
                        if not parts or any(p == ".." for p in parts):
                            _add_finding(
                                findings,
                                "GAME-8",
                                rel_path,
                                lineno,
                                raw_line,
                                f"Path traversal in `[ext_resource]` `res://` path rejected: `{raw_res_path}`.",
                            )
                        elif root_abs is not None:
                            target = root_abs.joinpath(*parts)
                            try:
                                is_sym = _has_symlink_ancestor(root_abs, target)
                            except OSError as exc:
                                _add_finding(
                                    findings,
                                    "GAME-8",
                                    rel_path,
                                    lineno,
                                    raw_line,
                                    f"Missing or unreadable `[ext_resource]` target `{raw_res_path}` ({exc}).",
                                )
                                continue
                            if is_sym:
                                _add_finding(
                                    findings,
                                    "GAME-8",
                                    rel_path,
                                    lineno,
                                    raw_line,
                                    f"`[ext_resource]` path `{raw_res_path}` traverses a symlink or escapes project root.",
                                )
                            else:
                                ok_file, err_detail = _verify_regular_file_dirfd(root_abs, parts)
                                if not ok_file:
                                    _add_finding(
                                        findings,
                                        "GAME-8",
                                        rel_path,
                                        lineno,
                                        raw_line,
                                        f"Missing or unreadable `[ext_resource]` target `{raw_res_path}` ({err_detail}).",
                                    )
            continue

        if hdr is not None and hdr[0] == "sub_resource":
            header_lines.add(idx0)
            attrs = hdr[1]
            m_id = _GODOT_ATTR_ID_RE.search(attrs)
            if m_id:
                res_id = m_id.group(1) if m_id.group(1) is not None else m_id.group(2)
                if res_id in sub_ids:
                    _add_finding(
                        findings,
                        "GAME-8",
                        rel_path,
                        lineno,
                        raw_line,
                        f"Duplicate `[sub_resource]` id `{res_id}` in Godot scene/resource.",
                    )
                else:
                    sub_ids.add(res_id)
            else:
                _add_finding(
                    findings,
                    "GAME-8",
                    rel_path,
                    lineno,
                    raw_line,
                    "`[sub_resource]` header is missing an `id` attribute.",
                )

    # Pass 2: Validate every ExtResource(...) and SubResource(...) reference against declared IDs
    for idx0, raw_line in enumerate(lines):
        if idx0 in header_lines:
            continue
        stripped = raw_line.lstrip()
        if not stripped or stripped.startswith(";"):
            continue
        lineno = idx0 + 1
        for m_ref in _GODOT_EXT_REF_RE.finditer(raw_line):
            ref_id = m_ref.group(1) if m_ref.group(1) is not None else (m_ref.group(2) if m_ref.group(2) is not None else "")
            if not ref_id or ref_id not in ext_ids:
                _add_finding(
                    findings,
                    "GAME-8",
                    rel_path,
                    lineno,
                    raw_line,
                    f"Dangling `ExtResource({ref_id!r})` references undeclared `[ext_resource]` id.",
                )
        for m_ref in _GODOT_SUB_REF_RE.finditer(raw_line):
            ref_id = m_ref.group(1) if m_ref.group(1) is not None else (m_ref.group(2) if m_ref.group(2) is not None else "")
            if not ref_id or ref_id not in sub_ids:
                _add_finding(
                    findings,
                    "GAME-8",
                    rel_path,
                    lineno,
                    raw_line,
                    f"Dangling `SubResource({ref_id!r})` references undeclared `[sub_resource]` id.",
                )

    return findings


def _derive_manifest_root(manifest_path: Path, explicit_root: Optional[Path] = None) -> Path:
    if explicit_root is not None:
        return _lexical_abs(explicit_root)
    m_abs = _lexical_abs(manifest_path)
    return m_abs.parent.parent if m_abs.parent.name.lower() == "assets" else m_abs.parent


def scan_asset_manifest(manifest_path: Path, project_root: Path) -> List[Finding]:
    """Validates `assets/manifest.json` JSON syntax, lexical symlink confinement, and file existence."""
    findings: List[Finding] = []
    root_abs = _lexical_abs(project_root)
    manifest_abs = _lexical_abs(manifest_path)
    try:
        rel_manifest = manifest_abs.relative_to(root_abs).as_posix()
    except ValueError:
        rel_manifest = manifest_path.name

    if _has_symlink_ancestor(root_abs, manifest_abs):
        _add_finding(
            findings,
            "GAME-4",
            rel_manifest,
            1,
            str(manifest_path),
            "Asset manifest path traverses a symlink or escapes project root (fail-closed).",
        )
        return findings

    raw_text, read_err = _read_regular_text_nofollow(manifest_abs, max_bytes=MAX_MANIFEST_BYTES)
    if read_err is not None or raw_text is None:
        _add_finding(
            findings,
            "GAME-4",
            rel_manifest,
            1,
            rel_manifest,
            f"Unable to read asset manifest: {read_err}",
        )
        return findings

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        _add_finding(
            findings,
            "GAME-4",
            rel_manifest,
            exc.lineno,
            rel_manifest,
            f"Malformed JSON in asset manifest: {exc.msg}",
        )
        return findings

    if not isinstance(data, (dict, list)):
        _add_finding(
            findings,
            "GAME-4",
            rel_manifest,
            1,
            rel_manifest,
            f"Asset manifest root must be a JSON object or array (got {type(data).__name__}).",
        )
        return findings

    asset_paths, invalid_entries = _extract_manifest_asset_entries(data)
    for inv in invalid_entries:
        _add_finding(findings, "GAME-4", rel_manifest, 1, rel_manifest, inv)

    manifest_dir_abs = manifest_abs.parent
    manifest_rel_dir_parts = manifest_dir_abs.relative_to(root_abs).parts

    for raw_entry in asset_paths:
        if "\x00" in raw_entry:
            _add_finding(
                findings,
                "GAME-4",
                rel_manifest,
                1,
                repr(raw_entry),
                "Null byte in asset manifest path rejected.",
            )
            continue
        norm = raw_entry.replace("\\", "/")
        if norm.startswith(("/", "~")) or re.match(r"^[A-Za-z]:", norm) or "://" in norm:
            _add_finding(
                findings,
                "GAME-4",
                rel_manifest,
                1,
                raw_entry,
                f"Non-relative or external asset path rejected: `{raw_entry}`",
            )
            continue
        parts = [p for p in norm.split("/") if p and p != "."]
        if not parts or any(p == ".." for p in parts):
            _add_finding(
                findings,
                "GAME-4",
                rel_manifest,
                1,
                raw_entry,
                f"Path traversal in asset manifest entry rejected: `{raw_entry}`",
            )
            continue

        # Check project_root-relative first, then manifest-directory-relative fallback
        cand_root_parts = tuple(parts)
        cand_local_parts = tuple(manifest_rel_dir_parts) + tuple(parts)
        cand_root_abs = root_abs.joinpath(*cand_root_parts)
        cand_local_abs = root_abs.joinpath(*cand_local_parts)

        if cand_root_abs.exists() or cand_root_abs.is_symlink():
            chosen_parts, chosen_abs = cand_root_parts, cand_root_abs
        else:
            chosen_parts, chosen_abs = cand_local_parts, cand_local_abs

        if _has_symlink_ancestor(root_abs, chosen_abs):
            _add_finding(
                findings,
                "GAME-4",
                rel_manifest,
                1,
                raw_entry,
                f"Asset path `{raw_entry}` traverses a symlink or escapes project root (fail-closed).",
            )
            continue

        ok_file, err_detail = _verify_regular_file_dirfd(root_abs, chosen_parts)
        if not ok_file:
            _add_finding(
                findings,
                "GAME-4",
                rel_manifest,
                1,
                raw_entry,
                f"Missing or unreadable declared asset `{raw_entry}` ({err_detail})",
            )
    return findings


def _collect_target_files(
    paths: Sequence[Path], forced_profile: str
) -> Tuple[List[Tuple[Path, str, Path]], List[Tuple[Path, Path]], List[str]]:
    """Returns `(files_to_scan, discovered_manifests, errors)` using lexical symlink-safe roots."""
    files: List[Tuple[Path, str, Path]] = []
    manifests: List[Tuple[Path, Path]] = []
    seen_files: Set[Path] = set()
    seen_manifests: Set[Path] = set()
    errors: List[str] = []

    for raw_p in paths:
        if not raw_p.exists() and not raw_p.is_symlink():
            errors.append(f"Path does not exist: {raw_p}")
            continue
        if raw_p.is_symlink():
            errors.append(f"Refusing top-level symlink target: {raw_p}")
            continue
        try:
            st = os.lstat(str(raw_p))
        except OSError as exc:
            errors.append(f"Cannot stat target {raw_p}: {exc}")
            continue

        if stat.S_ISREG(st.st_mode):
            prof = _detect_profile_for_file(raw_p, forced_profile)
            if prof is None:
                errors.append(f"Target file `{raw_p}` does not match profile `{forced_profile}`")
                continue
            lex = _lexical_abs(raw_p)
            if lex not in seen_files:
                seen_files.add(lex)
                files.append((lex, prof, lex.parent))
        elif stat.S_ISDIR(st.st_mode):
            base_root = _lexical_abs(raw_p)
            assets_dir = base_root / "assets"
            auto_manifest = assets_dir / "manifest.json"
            if assets_dir.is_symlink() or auto_manifest.exists() or auto_manifest.is_symlink():
                if auto_manifest not in seen_manifests:
                    seen_manifests.add(auto_manifest)
                    manifests.append((auto_manifest, base_root))
            for dirpath, dirnames, filenames in os.walk(
                base_root,
                followlinks=False,
                onerror=lambda exc: errors.append(f"Directory scan error: {exc}"),
            ):
                dirnames[:] = sorted(
                    d for d in dirnames if d not in SKIP_DIRS and not (Path(dirpath) / d).is_symlink()
                )
                for fname in sorted(filenames):
                    fp = Path(dirpath) / fname
                    if fp.is_symlink():
                        continue
                    prof = _detect_profile_for_file(fp, forced_profile)
                    if prof is None:
                        continue
                    if fp not in seen_files:
                        seen_files.add(fp)
                        files.append((fp, prof, base_root))
        else:
            errors.append(f"Refusing non-regular, non-directory target: {raw_p}")
    return files, manifests, errors


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="check_game_hygiene.py",
        description="Deterministic multi-engine game hygiene scanner (GAME-1..GAME-8).",
    )
    p.add_argument("paths", nargs="*", type=Path, help="Files or directories to scan (optional when --manifest is supplied).")
    p.add_argument("--profile", choices=PROFILES, default="auto", help="Engine profile filter (default: auto).")
    p.add_argument("--manifest", type=Path, default=None, help="Explicit path to assets/manifest.json.")
    p.add_argument("--root", type=Path, default=None, help="Optional project root used for manifest and Godot `res://` confinement.")
    p.add_argument("--strict", action="store_true", help="Treat advisory findings (GAME-3/6/7) as blocking (exit 1).")
    p.add_argument("--no-ignores", action="store_true", help="Ignore inline `game-hygiene-ignore` directives.")
    p.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    p.add_argument("--summary", action="store_true", help="Emit compact counts-only summary.")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.paths and args.manifest is None:
        parser.error("Provide at least one target path or --manifest <assets/manifest.json>.")

    files, discovered_manifests, errors = _collect_target_files(args.paths, args.profile)
    if errors:
        if args.as_json:
            print(json.dumps({"ok": False, "errors": errors, "findings": []}, indent=2))
        else:
            for e in errors:
                print(f"[ERROR] {e}", file=sys.stderr)
        return 2

    all_findings: List[Finding] = []
    read_errors: List[str] = []

    file_targets = {_lexical_abs(p) for p in args.paths}
    for fp, prof, base_root in files:
        text, err = _read_regular_text_nofollow(fp)
        if err is not None or text is None:
            read_errors.append(f"{fp}: {err}")
            continue
        if fp.suffix.lower() in GODOT_SCENE_EXTENSIONS:
            try:
                stop_bound = None if fp in file_targets else base_root
                gd_root = _find_godot_project_root(fp, base_root, args.root, stop_at=stop_bound)
                try:
                    rel = fp.relative_to(gd_root).as_posix()
                except ValueError:
                    rel = fp.name
                all_findings.extend(scan_godot_scene_text(text, rel, gd_root))
            except OSError as exc:
                read_errors.append(f"{fp}: {exc}")
            continue
        try:
            rel = fp.relative_to(base_root).as_posix()
        except ValueError:
            rel = fp.name
        is_html = fp.suffix.lower() in (".html", ".htm")
        all_findings.extend(
            scan_source_text(text, rel, prof, is_html=is_html, use_ignores=not args.no_ignores)
        )

    manifests_to_check: List[Tuple[Path, Path]] = []
    if args.manifest is not None:
        m_abs = _lexical_abs(args.manifest)
        m_root = _derive_manifest_root(m_abs, args.root)
        manifests_to_check.append((m_abs, m_root))
    else:
        manifests_to_check.extend(discovered_manifests)

    for m_path, m_root in manifests_to_check:
        all_findings.extend(scan_asset_manifest(m_path, m_root))

    blocking_count = sum(1 for f in all_findings if f.blocking or args.strict)
    advisory_count = len(all_findings) - blocking_count
    ok = (blocking_count == 0) and (len(read_errors) == 0)

    if args.as_json:
        payload = {
            "ok": ok,
            "files_scanned": len(files),
            "manifests_scanned": len(manifests_to_check),
            "blocking_count": blocking_count,
            "advisory_count": advisory_count,
            "errors": read_errors,
            "findings": [asdict(f) for f in all_findings],
        }
        print(json.dumps(payload, indent=2))
    elif args.summary:
        for e in read_errors:
            print(f"[ERROR] {e}", file=sys.stderr)
        status = "PASS" if ok else "FAIL"
        print(
            f"[{status}] files={len(files)} manifests={len(manifests_to_check)} "
            f"blocking={blocking_count} advisory={advisory_count} errors={len(read_errors)}"
        )
    else:
        for f in all_findings:
            tier = "BLOCK" if (f.blocking or args.strict) else "ADVISE"
            print(f"[{tier}] {f.rule_id} {f.file}:{f.line} — {f.message} | {f.snippet}")
        for e in read_errors:
            print(f"[ERROR] {e}", file=sys.stderr)
        status = "PASS" if ok else "FAIL"
        print(
            f"[{status}] scanned {len(files)} file(s), {len(manifests_to_check)} manifest(s): "
            f"{blocking_count} blocking, {advisory_count} advisory"
        )

    if read_errors:
        return 2
    return 0 if blocking_count == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
