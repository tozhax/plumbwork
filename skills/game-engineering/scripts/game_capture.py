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
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import urllib.parse
import zlib
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

MAX_PNG_FILE_BYTES = 25 * 1024 * 1024
MAX_IMAGE_DIM = 4096
MIN_CELL_DIM = 16
MAX_DECOMPRESSED_BYTES = 64 * 1024 * 1024
MAX_TELEMETRY_BYTES = 4 * 1024 * 1024
MAX_SERVED_FILE_BYTES = 25 * 1024 * 1024
MAX_SCENARIOS = 64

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

    # Check leaf and its existing parents up to anchorless existing path (skip OS root aliases like /var on macOS)
    cur = lex
    if cur.is_symlink():
        raise ValueError(f"Refusing symlink target: {cur}")
    if cur.parent.is_symlink():
        raise ValueError(f"Refusing symlink parent directory: {cur.parent}")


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
) -> Dict[str, Any]:
    """Composes `(label, png_path, is_ok)` cells into one labeled Contact Sheet PNG."""
    if not cells:
        raise ValueError("Cannot compose Contact Sheet with 0 cells")
    if len(cells) > MAX_SCENARIOS:
        raise ValueError(f"Contact Sheet cell count {len(cells)} exceeds {MAX_SCENARIOS} cap")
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
    for idx, (label, png_path, is_ok) in enumerate(cells):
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
    if not isinstance(telemetry, dict):
        raise ValueError(f"Telemetry JSON root must be an object, got {type(telemetry).__name__}")
    scenarios_raw = telemetry.get("scenarios")
    if not isinstance(scenarios_raw, list):
        raise ValueError("Telemetry JSON must contain a `scenarios` list")
    if len(scenarios_raw) > MAX_SCENARIOS:
        raise ValueError(f"Scenario count {len(scenarios_raw)} exceeds {MAX_SCENARIOS} cap")

    findings: List[CaptureFinding] = []
    scenario_map: Dict[str, Dict[str, Any]] = {}
    ordered_names: List[str] = []
    frame_paths: Dict[str, Path] = {}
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
        if isinstance(frame_rel, str) and frame_rel.strip():
            declared_frame_entries += 1

        cur_frame: Optional[Tuple[int, int, bytearray]] = None
        if frames_dir is not None:
            if not isinstance(frame_rel, str) or not frame_rel.strip():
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
                fpath, raw_png = _read_confined_bytes_dirfd(frames_dir, frame_rel, MAX_PNG_FILE_BYTES)
                w, h, rgba = decode_png_rgba_bytes(raw_png, str(fpath))
                cur_frame = (w, h, rgba)
                frames_decoded += 1
                frame_paths[name] = fpath
                mean_luma, std_luma = _compute_luma_stats(w, h, rgba)
                frame_metrics[name] = {
                    "width": w,
                    "height": h,
                    "luma_mean": round(mean_luma, 3),
                    "luma_stddev": round(std_luma, 3),
                }
                if std_luma < min_luma_stddev:
                    scenario_ok[name] = False
                    findings.append(
                        CaptureFinding(
                            check="blankFrame",
                            severity="CRITICAL",
                            scenario=name,
                            message=f"Scenario `{name}` rendered a blank/flat frame (luma stddev={std_luma:.2f} < {min_luma_stddev:.2f}).",
                            detail={"luma_stddev": round(std_luma, 3), "threshold": min_luma_stddev},
                        )
                    )
                if entry.get("input_injected") is True and prev_name is not None and prev_frame is not None:
                    mad = _compute_frame_mad(prev_frame, cur_frame)
                    frame_metrics[name]["motion_mad_vs_prev"] = round(mad, 3)
                    if mad < min_motion_mad:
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

    # 3. Frame budget (p95 ms)
    p95_ms = telemetry.get("frame_time_p95_ms")
    if p95_ms is not None:
        if isinstance(p95_ms, bool) or not isinstance(p95_ms, (int, float)) or not math.isfinite(float(p95_ms)):
            raise ValueError("`frame_time_p95_ms` must be a finite number")
        if float(p95_ms) > max_frame_ms:
            findings.append(
                CaptureFinding(
                    check="frameBudget",
                    severity="HIGH",
                    scenario="runtime",
                    message=f"p95 frame time {float(p95_ms):.2f} ms exceeds {max_frame_ms:.2f} ms budget.",
                    detail={"frame_time_p95_ms": round(float(p95_ms), 3), "max_frame_ms": max_frame_ms},
                )
            )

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
        ordered_cells = [
            (name, frame_paths[name], scenario_ok.get(name, True))
            for name in ordered_names
            if name in frame_paths
        ]
        if not ordered_cells:
            raise ValueError("`--sheet-out` was requested but zero PNG frames were decoded.")
        sheet_info = compose_contact_sheet(ordered_cells, sheet_out)

    return {
        "ok": len(findings) == 0,
        "scenarios_evaluated": len(scenario_map),
        "frames_decoded": frames_decoded,
        "finding_count": len(findings),
        "findings": [asdict(f) for f in findings],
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
            if os.name != "nt" and (st.st_mode & stat.S_IWOTH) and not (st.st_mode & stat.S_ISVTX):
                continue
            if d.resolve() == cwd_res:
                continue
        except OSError:
            continue
        for name in names:
            cand = d / name
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)
    return None


def _run_capture_web(args: argparse.Namespace) -> int:
    try:
        from playwright.sync_api import sync_playwright  # type: ignore[import-not-found]
    except ImportError:
        msg = "BLOCKED: optional Python package `playwright` is not installed (never auto-installed per GEMINI.md Rule 12)."
        if args.as_json:
            print(json.dumps({"ok": False, "blocked": True, "error": msg}, indent=2))
        else:
            print(f"[BLOCKED] {msg}", file=sys.stderr)
        return 2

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

    scenarios_spec: List[Dict[str, Any]] = [
        {"name": "title", "keys": [], "ticks": 0, "input_injected": False},
        {"name": "play_start", "keys": ["Enter"], "ticks": 5, "input_injected": False},
        {"name": "mid_action", "keys": ["ArrowRight", "Space"], "ticks": 30, "input_injected": True},
        {"name": "hitbox_overlay", "keys": [], "ticks": 2, "debug_overlay": True, "input_injected": False},
        {"name": "gameover", "keys": [], "ticks": 1, "input_injected": False},
        {"name": "post_restart", "keys": ["Enter"], "ticks": 5, "input_injected": False},
    ]
    if args.scenarios is not None:
        raw_sc = _read_regular_bytes_nofollow(args.scenarios, MAX_TELEMETRY_BYTES)
        loaded = json.loads(raw_sc.decode("utf-8"))
        if not isinstance(loaded, list) or not loaded or len(loaded) > MAX_SCENARIOS:
            raise ValueError(f"Scenarios JSON must be a non-empty list of <= {MAX_SCENARIOS} scenario objects.")
        for sc in loaded:
            if not isinstance(sc, dict):
                raise ValueError("Each scenario entry in --scenarios must be an object.")
            _validate_scenario_name(sc.get("name"))
        scenarios_spec = loaded

    console_errors: List[str] = []
    captured_scenarios: List[Dict[str, Any]] = []
    frame_times_ms: List[float] = []
    max_active_entities: Optional[int] = None

    with _LoopbackGameServer(root_dir) as srv:
        target_url = srv.url_for(entry_rel)
        allowed_origin = f"http://127.0.0.1:{srv.port}/"
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            try:
                context = browser.new_context(viewport={"width": args.width, "height": args.height})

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

                for sc in scenarios_spec:
                    sc_name = _validate_scenario_name(sc.get("name"))
                    if sc.get("debug_overlay") is not None:
                        page.evaluate(
                            "(flag) => { if (typeof globalThis.__setDebugOverlay === 'function') globalThis.__setDebugOverlay(!!flag); }",
                            bool(sc["debug_overlay"]),
                        )
                    for key in sc.get("keys", []):
                        page.keyboard.down(str(key))
                    ticks = int(sc.get("ticks", 0))
                    if ticks > 0:
                        page.evaluate(
                            "(n) => { const step = globalThis.__stepTick || globalThis.stepTick; if (typeof step === 'function') { for (let i = 0; i < n; i++) step(); } }",
                            ticks,
                        )
                        page.wait_for_timeout(max(60, min(500, ticks * 10)))
                    for key in sc.get("keys", []):
                        page.keyboard.up(str(key))
                    fname = f"{sc_name}.png"
                    shot_path = _ensure_confined_file(frames_dir, fname)
                    page.screenshot(path=str(shot_path))
                    state_snap = page.evaluate(
                        "() => (typeof globalThis.__gameDebugState === 'function' ? globalThis.__gameDebugState() : null)"
                    )
                    if isinstance(state_snap, dict) and isinstance(state_snap.get("active_entities"), int):
                        ent = state_snap["active_entities"]
                        max_active_entities = ent if max_active_entities is None else max(max_active_entities, ent)
                    captured_scenarios.append(
                        {
                            "name": sc_name,
                            "frame": fname,
                            "input_injected": bool(sc.get("input_injected", False)),
                            "state": state_snap if isinstance(state_snap, dict) else None,
                        }
                    )

                sample_ms = page.evaluate(
                    """() => new Promise(resolve => {
                        const times = []; let last = performance.now(); let n = 0;
                        function step(now) { times.push(now - last); last = now; if (++n >= 20) resolve(times); else requestAnimationFrame(step); }
                        requestAnimationFrame(step);
                    })"""
                )
                if isinstance(sample_ms, list):
                    frame_times_ms = sorted(float(x) for x in sample_ms if isinstance(x, (int, float)))
            finally:
                browser.close()
        console_errors.extend(srv.server_errors)

    p95 = frame_times_ms[int(len(frame_times_ms) * 0.95)] if frame_times_ms else None
    telemetry: Dict[str, Any] = {
        "engine": "web",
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
    req_list = [_validate_scenario_name(s["name"]) for s in scenarios_spec]
    result = evaluate_capture_bundle(
        telemetry,
        frames_dir=frames_dir,
        required_scenarios=req_list,
        max_frame_ms=args.max_frame_ms,
        sheet_out=out_dir / "contact_sheet.png",
    )
    if args.as_json:
        print(json.dumps(result, indent=2))
    else:
        print(f"[{'PASS' if result['ok'] else 'FAIL'}] web capture -> {out_dir / 'contact_sheet.png'} ({result['finding_count']} findings)")
    return 0 if result["ok"] else 1


def _run_capture_godot(args: argparse.Namespace) -> int:
    if args.godot_bin is not None:
        gpath = Path(args.godot_bin)
        _reject_symlink_ancestors(gpath)
        if not gpath.is_file() or not os.access(gpath, os.X_OK):
            raise ValueError(f"Explicit --godot-bin is not an executable regular file: {gpath}")
        godot_bin: Optional[str] = str(gpath)
    else:
        godot_bin = _find_trusted_binary(("godot4", "godot"))

    if not godot_bin:
        msg = "BLOCKED: neither `godot4` nor `godot` binary was found on trusted PATH (pass --godot-bin or install Godot 4)."
        if args.as_json:
            print(json.dumps({"ok": False, "blocked": True, "error": msg}, indent=2))
        else:
            print(f"[BLOCKED] {msg}", file=sys.stderr)
        return 2

    project_dir: Path = args.project
    _reject_symlink_ancestors(project_dir)
    if not (project_dir / "project.godot").is_file():
        raise ValueError(f"No project.godot found in `{project_dir}`")

    out_dir: Path = args.out_dir
    _reject_symlink_ancestors(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_abs = Path(os.path.abspath(str(out_dir)))

    cmd = [
        str(godot_bin),
        "--headless",
        "--path",
        str(Path(os.path.abspath(str(project_dir)))),
        "--quit-after",
        str(args.frames),
        "--",
        "--capture-out",
        str(out_abs),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=args.timeout, check=False)
    combined_out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    err_lines = [ln for ln in combined_out.splitlines() if "ERROR" in ln or "SCRIPT ERROR" in ln]
    if proc.returncode != 0:
        err_lines.append(f"Godot exited with code {proc.returncode}")

    telemetry_path = out_abs / "telemetry.json"
    if telemetry_path.exists() or telemetry_path.is_symlink():
        raw_t = _read_regular_bytes_nofollow(telemetry_path, MAX_TELEMETRY_BYTES)
        telemetry = json.loads(raw_t.decode("utf-8"))
        if not isinstance(telemetry, dict):
            raise ValueError("Godot telemetry.json root must be an object")
        existing_errs = telemetry.get("console_errors")
        if existing_errs is None:
            telemetry["console_errors"] = list(err_lines)
        elif isinstance(existing_errs, list):
            telemetry["console_errors"] = list(existing_errs) + err_lines
        else:
            raise ValueError("`console_errors` in Godot telemetry.json must be a list")
    else:
        telemetry = {
            "engine": "godot4",
            "exit_code": proc.returncode,
            "console_errors": err_lines,
            "scenarios": [],
        }
        _atomic_write_bytes_safe(
            telemetry_path,
            (json.dumps(telemetry, indent=2) + "\n").encode("utf-8"),
            prefix=".telemetry_",
            suffix=".json",
        )

    frames_dir = out_abs / "frames"
    has_frames_dir = frames_dir.is_dir() and not frames_dir.is_symlink()
    req_scenarios: Sequence[str] = () if args.allow_empty_smoke else DEFAULT_REQUIRED_SCENARIOS
    result = evaluate_capture_bundle(
        telemetry,
        frames_dir=frames_dir if has_frames_dir else None,
        required_scenarios=req_scenarios,
        max_frame_ms=args.max_frame_ms,
        sheet_out=(out_abs / "contact_sheet.png") if (has_frames_dir and telemetry.get("scenarios")) else None,
    )
    if proc.returncode != 0:
        result["ok"] = False
    if args.as_json:
        print(json.dumps(result, indent=2))
    else:
        print(f"[{'PASS' if result['ok'] else 'FAIL'}] godot capture (rc={proc.returncode}, findings={result['finding_count']})")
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
    p_web.add_argument("--scenarios", type=Path, default=None, help="Optional JSON scenario timeline file.")
    p_web.add_argument("--width", type=int, default=960)
    p_web.add_argument("--height", type=int, default=540)
    p_web.add_argument("--max-frame-ms", type=float, default=DEFAULT_MAX_FRAME_MS)
    p_web.add_argument("--entity-pool-cap", type=int, default=None)
    p_web.add_argument("--json", action="store_true", dest="as_json")

    p_gd = sub.add_parser("capture-godot", help="Run optional Godot 4 headless smoke & telemetry capture.")
    p_gd.add_argument("--project", type=Path, required=True, help="Path to Godot 4 project directory containing project.godot.")
    p_gd.add_argument("--out-dir", type=Path, required=True, help="Output directory for telemetry and Contact Sheet.")
    p_gd.add_argument("--godot-bin", type=Path, default=None, help="Explicit path to godot4 binary.")
    p_gd.add_argument("--frames", type=int, default=120, help="Frames to step before quitting.")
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
            telemetry = json.loads(raw.decode("utf-8"))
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
                for f in result["findings"]:
                    print(f"[{f['severity']}] {f['check']} ({f['scenario']}): {f['message']}")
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

    except (OSError, ValueError, TypeError, json.JSONDecodeError, subprocess.SubprocessError) as exc:
        if getattr(args, "as_json", False):
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    return 2


if __name__ == "__main__":
    sys.exit(main())
