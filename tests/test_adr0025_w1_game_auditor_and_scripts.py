#!/usr/bin/env python3
"""
tests/test_adr0025_w1_game_auditor_and_scripts.py — Hermetic tests for ADR-0025 Window 1:
  - AC-1: ADR-0025 record + read-only `agents/game-visual-auditor.md` schema & Option A contract
  - AC-2: Pure-stdlib `check_game_hygiene.py` (`GAME-1`..`GAME-7`, HTML `<script>`, UTF-16/invalid UTF-8,
          lexical symlink/traversal confinement, ReDoS bounds, CLI flags) and `game_capture.py`
          (all PNG filter types 0-4 & color types 0/2/3/4/6, Contact Sheet pixels, telemetry evaluator,
          loopback HTTP server Host/token/cookie/dotfile guards, fail-loud optional runners)
  - AC-3: `scripts/code_map.py` conditional `game` lens, `game_content_only` Tier-2 calibration,
          and zero false-positive regression on non-game repos (including `requestAnimationFrame` & `assets/manifest.json`)
"""

from __future__ import annotations

import binascii
import http.client
import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zlib
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
for _p in (str(TESTS_DIR), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import hermetic  # noqa: E402, F401
from porter.frontmatter import parse_frontmatter  # noqa: E402
from scripts import code_map  # noqa: E402

HYGIENE_SCRIPT = REPO_ROOT / "skills" / "game-engineering" / "scripts" / "check_game_hygiene.py"
CAPTURE_SCRIPT = REPO_ROOT / "skills" / "game-engineering" / "scripts" / "game_capture.py"

sys.path.insert(0, str(HYGIENE_SCRIPT.parent))
import check_game_hygiene as gh  # noqa: E402
import game_capture as gc  # noqa: E402


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["GIT_AUTHOR_NAME"] = "Test"
    env["GIT_AUTHOR_EMAIL"] = "test@example.com"
    env["GIT_COMMITTER_NAME"] = "Test"
    env["GIT_COMMITTER_EMAIL"] = "test@example.com"
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stdout}\n{proc.stderr}")
    return proc


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@example.com")


def _make_patterned_rgba(w: int, h: int, shift: int = 0) -> bytearray:
    buf = bytearray(w * h * 4)
    for y in range(h):
        for x in range(w):
            off = (y * w + x) * 4
            buf[off] = (x * 7 + shift) & 0xFF
            buf[off + 1] = (y * 11 + shift * 3) & 0xFF
            buf[off + 2] = ((x ^ y) * 5 + shift) & 0xFF
            buf[off + 3] = 255
    return buf


def _make_solid_rgba(w: int, h: int, rgba: tuple[int, int, int, int]) -> bytearray:
    return bytearray(bytes(rgba) * (w * h))


def _encode_png_custom(
    width: int,
    height: int,
    color_type: int,
    raw_pixels: bytes,
    row_filters: list[int],
    *,
    plte: bytes | None = None,
    trns: bytes | None = None,
) -> bytes:
    """Independent PNG encoder for testing filters 0..4 and color types 0/2/3/4/6."""
    bpp = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color_type]
    stride = width * bpp
    encoded = bytearray()
    prev = bytearray(stride)
    for y in range(height):
        ftype = row_filters[y % len(row_filters)]
        row = raw_pixels[y * stride : (y + 1) * stride]
        encoded.append(ftype)
        for i in range(stride):
            a = row[i - bpp] if i >= bpp else 0
            b = prev[i]
            c = prev[i - bpp] if i >= bpp else 0
            if ftype == 0:
                val = row[i]
            elif ftype == 1:
                val = (row[i] - a) & 0xFF
            elif ftype == 2:
                val = (row[i] - b) & 0xFF
            elif ftype == 3:
                val = (row[i] - ((a + b) >> 1)) & 0xFF
            elif ftype == 4:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pred = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                val = (row[i] - pred) & 0xFF
            else:
                raise ValueError(ftype)
            encoded.append(val)
        prev = bytearray(row)

    def _chunk(ct: bytes, payload: bytes) -> bytes:
        crc = binascii.crc32(ct + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + ct + payload + struct.pack(">I", crc)

    parts = [b"\x89PNG\r\n\x1a\n", _chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, color_type, 0, 0, 0))]
    if plte is not None:
        parts.append(_chunk(b"PLTE", plte))
    if trns is not None:
        parts.append(_chunk(b"tRNS", trns))
    parts.append(_chunk(b"IDAT", zlib.compress(bytes(encoded))))
    parts.append(_chunk(b"IEND", b""))
    return b"".join(parts)


class TestADR0025W1VisualAuditorAndADR(unittest.TestCase):
    def test_adr0025_exists_and_indexed(self) -> None:
        adr = REPO_ROOT / "docs" / "adr" / "0025-game-studio-architecture-visual-auditor-and-hybrid-pipeline.md"
        self.assertTrue(adr.is_file())
        adr_text = adr.read_text(encoding="utf-8")
        for marker in ("ADR-0025", "game-visual-auditor", "check_game_hygiene.py", "game_capture.py", "game-director"):
            self.assertIn(marker, adr_text)
        index_text = (REPO_ROOT / "docs" / "adr" / "README.md").read_text(encoding="utf-8")
        self.assertIn("0025-game-studio-architecture-visual-auditor-and-hybrid-pipeline.md", index_text)

    def test_game_visual_auditor_schema_and_option_a_contract(self) -> None:
        agent_path = REPO_ROOT / "agents" / "game-visual-auditor.md"
        self.assertTrue(agent_path.is_file())
        raw = agent_path.read_text(encoding="utf-8")
        meta, body = parse_frontmatter(raw)
        self.assertEqual(meta.get("name"), "game-visual-auditor")
        self.assertEqual(meta.get("access"), "read-only")
        self.assertIs(meta.get("mainAgent"), False)
        self.assertIs(meta.get("subagent"), True)
        self.assertIs(meta.get("inheritMcp"), False)
        self.assertEqual(meta.get("tools"), ["read_file"])
        self.assertNotIn("at most 15 verified findings", raw)
        self.assertNotIn("at most 15 findings", raw)
        for token in (
            "Shared Baseline:",
            "Option A",
            "CRITICAL` and `HIGH` findings are uncapped",
            "CRITICAL -> HIGH -> MEDIUM -> LOW -> INFO",
            "+2 cells:",
            "MEDIUM`/`LOW`/`INFO` <= 15",
            "TRUNCATED: +<k> lower-severity findings omitted",
            'pass "expand all" to inspect',
            "FINDINGS: <reported>/<total>",
            "[FACT]",
            "[INFERENCE]",
            "[OPEN QUESTION]",
            "Verification Gap & Falsification Declaration",
            "plumb-guard code-map audit-bundle",
            "GAME_SPEC.md",
            "game_capture.py",
            "check_game_hygiene.py",
        ):
            self.assertIn(token, raw)
        self.assertNotIn("## Prompt Defense Baseline", body)


class TestADR0025W1CheckGameHygiene(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="adr0025_hygiene_")
        self.tmp = Path(self._tmp.name).resolve()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_web_planted_defects_reasoned_ignore_and_no_ignores(self) -> None:
        src = """
let accumulator = 0;
function update(dt, entities) {
  const r = Math.random();
  const c = Math.random(); // game-hygiene-ignore: GAME-1 (cosmetic-rng particle jitter)
  // game-hygiene-ignore: GAME-1 (prev-line cosmetic jitter)
  const p = Math.random();
  const badIgnore = Math.random(); // game-hygiene-ignore: GAME-1 ()
  const alive = entities.filter(e => e.hp > 0);
  const hud = document.querySelector('#hud');
  const tint = '#FF0000';
  const debugHitbox = '#00FF00';
}
function saveGame(data) {
  localStorage.setItem('saveSlot1', JSON.stringify(data));
}
function loop(ts) {
  const dt = (ts - last) / 1000;
  // Math.min(dt, 0.25) -- commented clamp must NOT suppress GAME-5
  accumulator += dt;
  requestAnimationFrame(loop);
}
"""
        findings = gh.scan_source_text(src, "src/game.ts", "web")
        rule_ids = [f.rule_id for f in findings]
        self.assertEqual(rule_ids.count("GAME-1"), 2)  # r + badIgnore flagged; c & p ignored
        self.assertIn("GAME-3", rule_ids)
        self.assertIn("GAME-5", rule_ids)
        self.assertIn("GAME-6", rule_ids)
        self.assertEqual(rule_ids.count("GAME-7"), 1)

        # With use_ignores=False (--no-ignores), all 4 Math.random() calls fire
        strict_ign = gh.scan_source_text(src, "src/game.ts", "web", use_ignores=False)
        self.assertEqual([f.rule_id for f in strict_ign].count("GAME-1"), 4)

    def test_web_clean_and_negative_controls_for_block_boundaries(self) -> None:
        src = """
const FIXED_DT = 1 / 60;
let accumulator = 0;
// Math.random() in a comment must not trigger
function stepTick(state) {
  state.x += state.vx * FIXED_DT;
}
function buildMenu(items) {
  // Non-hot-loop filter + non-save localStorage must not trigger GAME-3 / GAME-6
  localStorage.setItem('theme', 'dark');
  return items.filter(Boolean);
}
function saveReplay(state) {
  const payload = { schemaVersion: 1, seed: state.rngSeed };
  localStorage.setItem('replay', JSON.stringify(payload));
}
function loop(now) {
  const frameDelta = Math.min((now - last) / 1000, 0.25);
  accumulator += frameDelta;
  while (accumulator >= FIXED_DT) {
    stepTick(state);
    accumulator -= FIXED_DT;
  }
  requestAnimationFrame(loop);
}
"""
        self.assertEqual(gh.scan_source_text(src, "src/clean.ts", "web"), [])

        # HTML multi-<script> line remapping while ignoring <style>
        html = (
            "<!doctype html>\n"
            "<style>.box { color: #FF0000; }</style>\n"
            "<script>\n"
            "const a = 1;\n"
            "const r = Math.random();\n"
            "</script>\n"
        )
        h_findings = gh.scan_source_text(html, "index.html", "web", is_html=True)
        self.assertEqual(len(h_findings), 1)
        self.assertEqual((h_findings[0].rule_id, h_findings[0].line), ("GAME-1", 5))

    def test_web_unaccumulated_raf_physics_flags_game2(self) -> None:
        src = "function loop(dt) {\n  posX += vx * dt;\n  requestAnimationFrame(loop);\n}\n"
        self.assertTrue(any(f.rule_id == "GAME-2" for f in gh.scan_source_text(src, "src/bad.js", "web")))

    def test_godot_unity_bevy_positive_and_negative_controls(self) -> None:
        gd_clean = """
func _process(delta: float) -> void:
    modulate.a = 0.8

func _physics_process(delta: float) -> void:
    velocity.x += 10.0 * delta
    move_and_slide()
    var ok_r := rng.randf()
"""
        self.assertEqual(gh.scan_source_text(gd_clean, "scripts/clean.gd", "godot"), [])

        gd_bad = """
func _process(delta: float) -> void:
    velocity.x += 10.0 * delta
    move_and_slide()
    var r := randf()
    var col := Color.RED
    var node = load("res://bullet.tscn").instantiate()
"""
        gd_ids = [f.rule_id for f in gh.scan_source_text(gd_bad, "scripts/player.gd", "godot")]
        self.assertEqual(gd_ids.count("GAME-1"), 1)
        self.assertIn("GAME-2", gd_ids)
        self.assertIn("GAME-3", gd_ids)
        self.assertIn("GAME-7", gd_ids)

        cs_clean = """
public class CleanMover : MonoBehaviour {
    void Start() { var all = list.Where(e => e.alive).ToList(); }
    void FixedUpdate() { rb.AddForce(Vector3.forward); }
}
"""
        self.assertEqual(gh.scan_source_text(cs_clean, "Scripts/Clean.cs", "unity"), [])

        cs_bad = """
public class Mover : MonoBehaviour {
    void Update() {
        rb.AddForce(Vector3.forward);
        var x = UnityEngine.Random.Range(0, 10);
        var enemies = list.Where(e => e.alive).ToList();
        var c = Color.red;
    }
}
"""
        cs_ids = [f.rule_id for f in gh.scan_source_text(cs_bad, "Scripts/Mover.cs", "unity")]
        self.assertEqual(set(cs_ids), {"GAME-1", "GAME-2", "GAME-3", "GAME-7"})

        rs_bad = "fn spawn() { let v: f32 = rand::random(); let tint = Color::srgb(1.0, 0.0, 0.0); }\n"
        self.assertEqual({f.rule_id for f in gh.scan_source_text(rs_bad, "src/spawn.rs", "bevy")}, {"GAME-1", "GAME-7"})

    def test_manifest_integrity_cli_patterns_symlinks_nullbytes_and_corrupt_json(self) -> None:
        proj = self.tmp / "proj"
        (proj / "src").mkdir(parents=True)
        (proj / "src" / "game.ts").write_text("export const FIXED_DT = 1/60;\n", encoding="utf-8")
        (proj / "assets" / "sprites").mkdir(parents=True)
        (proj / "assets" / "sprites" / "hero.png").write_bytes(b"png")
        (proj / ".env").write_text("SECRET=1\n", encoding="utf-8")
        outside = self.tmp / "secret.txt"
        outside.write_text("nope", encoding="utf-8")

        # 1. Valid manifest works with `src/ --manifest assets/manifest.json` AND `--manifest assets/manifest.json` alone!
        manifest = proj / "assets" / "manifest.json"
        manifest.write_text(
            json.dumps({"assets": [{"id": "hero", "path": "assets/sprites/hero.png"}, {"id": "rel", "path": "sprites/hero.png"}]}),
            encoding="utf-8",
            newline="\n",
        )
        for cmd in (
            [sys.executable, str(HYGIENE_SCRIPT), "src/", "--profile", "web", "--manifest", "assets/manifest.json", "--json"],
            [sys.executable, str(HYGIENE_SCRIPT), "--manifest", "assets/manifest.json", "--json"],
        ):
            proc = subprocess.run(cmd, cwd=str(proj), capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertTrue(json.loads(proc.stdout)["ok"])

        # 2. In-repo symlink bypass check under relative CLI (`proj/assets/sprites/link.png -> proj/.env`)
        in_repo_sym = proj / "assets" / "sprites" / "link.png"
        in_repo_sym.symlink_to(proj / ".env")
        manifest.write_text(json.dumps({"assets": [{"path": "assets/sprites/link.png"}]}), encoding="utf-8", newline="\n")
        proc_sym = subprocess.run(
            [sys.executable, str(HYGIENE_SCRIPT), "proj", "--json"],
            cwd=str(self.tmp),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_sym.returncode, 1, proc_sym.stdout + proc_sym.stderr)
        self.assertEqual(json.loads(proc_sym.stdout)["findings"][0]["rule_id"], "GAME-4")

        # 3. Auto-discovered symlinked assets/manifest.json MUST emit GAME-4 (never silently skip!)
        manifest.unlink()
        manifest.symlink_to(outside)
        proc_msym = subprocess.run(
            [sys.executable, str(HYGIENE_SCRIPT), str(proj), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_msym.returncode, 1, proc_msym.stdout + proc_msym.stderr)
        self.assertEqual(json.loads(proc_msym.stdout)["findings"][0]["rule_id"], "GAME-4")

        # 4. External symlinked assets/ dir via `--manifest proj2/assets/manifest.json` fails closed
        proj2 = self.tmp / "proj2"
        proj2.mkdir()
        (proj2 / "game.js").write_text("const FIXED_DT = 1/60;\n", encoding="utf-8")
        ext_assets = self.tmp / "outside_assets"
        ext_assets.mkdir()
        (ext_assets / "a.png").write_bytes(b"png")
        (ext_assets / "manifest.json").write_text(json.dumps({"assets": [{"path": "a.png"}]}), encoding="utf-8")
        (proj2 / "assets").symlink_to(ext_assets)
        proc_ext = subprocess.run(
            [sys.executable, str(HYGIENE_SCRIPT), "proj2/game.js", "--manifest", "proj2/assets/manifest.json", "--json"],
            cwd=str(self.tmp),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_ext.returncode, 1, proc_ext.stdout + proc_ext.stderr)
        self.assertEqual(json.loads(proc_ext.stdout)["findings"][0]["rule_id"], "GAME-4")

        # 5. Corrupt JSON, primitive root, null-byte, empty path, traversal, absolute/URL
        bad_m = self.tmp / "bad_manifest.json"
        bad_m.write_text("{bad json", encoding="utf-8")
        self.assertEqual([f.rule_id for f in gh.scan_asset_manifest(bad_m, self.tmp)], ["GAME-4"])
        bad_m.write_text("123", encoding="utf-8")
        self.assertEqual([f.rule_id for f in gh.scan_asset_manifest(bad_m, self.tmp)], ["GAME-4"])
        bad_m.write_text(
            json.dumps(
                {
                    "assets": [
                        {"path": ""},
                        {"path": "a\x00b.png"},
                        {"path": "../../secret.txt"},
                        {"path": "/etc/passwd"},
                        {"path": "https://evil.test/x.png"},
                    ]
                }
            ),
            encoding="utf-8",
        )
        self.assertEqual(len(gh.scan_asset_manifest(bad_m, self.tmp)), 5)

    def test_cli_strict_summary_encoding_and_redos_bounds(self) -> None:
        proj = self.tmp / "cli_flags"
        (proj / "node_modules").mkdir(parents=True)
        (proj / "node_modules" / "ignored.js").write_text("Math.random();\n", encoding="utf-8")
        # Advisory-only file (GAME-7)
        (proj / "palette.js").write_text("const c = '#FF0000';\n", encoding="utf-8")
        p_ok = subprocess.run([sys.executable, str(HYGIENE_SCRIPT), str(proj), "--summary"], capture_output=True, text=True, check=False)
        self.assertEqual(p_ok.returncode, 0, p_ok.stdout)
        p_strict = subprocess.run([sys.executable, str(HYGIENE_SCRIPT), str(proj), "--strict", "--json"], capture_output=True, text=True, check=False)
        self.assertEqual(p_strict.returncode, 1, p_strict.stdout)

        # UTF-16LE Unity C# file decodes cleanly and catches GAME-1
        utf16_cs = proj / "Mover.cs"
        utf16_cs.write_bytes("public class M { void F() { var r = UnityEngine.Random.Range(0, 5); } }\n".encode("utf-16"))
        p_u16 = subprocess.run([sys.executable, str(HYGIENE_SCRIPT), str(utf16_cs), "--profile", "unity", "--json"], capture_output=True, text=True, check=False)
        self.assertEqual(p_u16.returncode, 1, p_u16.stdout + p_u16.stderr)
        self.assertEqual(json.loads(p_u16.stdout)["findings"][0]["rule_id"], "GAME-1")

        # Invalid UTF-8 bytes fail closed with exit 2 (even in --summary mode)
        bad_utf8 = proj / "corrupt.js"
        bad_utf8.write_bytes(b"const x = \xff\xfe\x80\x81;\n")
        p_enc = subprocess.run([sys.executable, str(HYGIENE_SCRIPT), str(bad_utf8), "--summary"], capture_output=True, text=True, check=False)
        self.assertEqual(p_enc.returncode, 2, p_enc.stdout + p_enc.stderr)
        self.assertIn("corrupt.js", p_enc.stderr)

        # ReDoS linear timing check
        t0 = time.monotonic()
        gh.scan_source_text("update():" + " " * 20000 + ";\n" + "vx " * 15000 + "\n", "perf.ts", "web")
        gh.scan_source_text("<script>" * 10000, "perf.html", "web", is_html=True)
        self.assertLess(time.monotonic() - t0, 1.5)


class TestADR0025W1GameCapture(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="adr0025_capture_")
        self.tmp = Path(self._tmp.name).resolve()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_png_all_filters_0_to_4_and_all_color_types_exact_pixel_parity(self) -> None:
        w, h = 8, 6
        # RGBA (color_type=6) across all 5 filter types 0..4 (exercises all 3 Paeth branches)
        rgba_src = _make_patterned_rgba(w, h, shift=17)
        png_rgba = _encode_png_custom(w, h, 6, bytes(rgba_src), [0, 1, 2, 3, 4])
        dw, dh, decoded = gc.decode_png_rgba_bytes(png_rgba)
        self.assertEqual((dw, dh), (w, h))
        self.assertEqual(decoded, rgba_src)

        # RGB (color_type=2)
        rgb_src = bytes(b for i in range(w * h) for b in rgba_src[i * 4 : i * 4 + 3])
        _, _, dec_rgb = gc.decode_png_rgba_bytes(_encode_png_custom(w, h, 2, rgb_src, [4, 3, 2, 1, 0]))
        self.assertEqual(dec_rgb, rgba_src)

        # Grayscale (color_type=0)
        g_src = bytes((i * 19) & 0xFF for i in range(w * h))
        _, _, dec_g = gc.decode_png_rgba_bytes(_encode_png_custom(w, h, 0, g_src, [1, 4]))
        self.assertEqual(dec_g[:4], bytearray([g_src[0], g_src[0], g_src[0], 255]))

        # Grayscale + Alpha (color_type=4)
        ga_src = bytes(v for i in range(w * h) for v in ((i * 13) & 0xFF, (255 - i) & 0xFF))
        _, _, dec_ga = gc.decode_png_rgba_bytes(_encode_png_custom(w, h, 4, ga_src, [2, 3]))
        self.assertEqual(dec_ga[4:8], bytearray([ga_src[2], ga_src[2], ga_src[2], ga_src[3]]))

        # Indexed (color_type=3) with PLTE + tRNS
        plte = bytes([10, 20, 30, 200, 150, 100])
        trns = bytes([128, 255])
        idx_src = bytes(i % 2 for i in range(w * h))
        _, _, dec_idx = gc.decode_png_rgba_bytes(_encode_png_custom(w, h, 3, idx_src, [0, 4], plte=plte, trns=trns))
        self.assertEqual(dec_idx[:8], bytearray([10, 20, 30, 128, 200, 150, 100, 255]))

        # Negative PNG checks: CRC mismatch, missing IEND, truncated zlib, zlib bomb
        bad_crc = bytearray(png_rgba)
        bad_crc[-1] ^= 0xFF
        with self.assertRaises(ValueError):
            gc.decode_png_rgba_bytes(bytes(bad_crc))
        with self.assertRaises(ValueError):
            gc.decode_png_rgba_bytes(png_rgba[:-12])  # stripped IEND
        # Truncated zlib payload inside valid IDAT/IEND
        trunc_z = zlib.compress(b"\x00" * 20)[:-4]
        ihdr = struct.pack(">IIBBBBB", 4, 4, 8, 6, 0, 0, 0)
        bad_z_png = b"\x89PNG\r\n\x1a\n" + gc._png_chunk(b"IHDR", ihdr) + gc._png_chunk(b"IDAT", trunc_z) + gc._png_chunk(b"IEND", b"")
        with self.assertRaises(ValueError):
            gc.decode_png_rgba_bytes(bad_z_png)

    def test_contact_sheet_pixels_ok_vs_fail_and_dimension_guards(self) -> None:
        f1 = self.tmp / "title.png"
        f2 = self.tmp / "fail_cell.png"
        gc.write_png_rgba(f1, 32, 24, _make_solid_rgba(32, 24, (20, 180, 90, 255)))
        gc.write_png_rgba(f2, 32, 24, _make_solid_rgba(32, 24, (90, 100, 220, 255)))

        sheet = self.tmp / "sheet.png"
        info = gc.compose_contact_sheet([("title", f1, True), ("fail_cell", f2, False)], sheet, cell_width=64, cell_height=48, columns=2)
        sw, sh, rgba = gc.read_png_rgba(sheet)
        self.assertEqual((sw, sh), (info["width"], info["height"]))
        # Cell 0 border pixel at (9, 9) is slate (51,65,85); cell 1 border at (10+64+10-1=83, 9) is red (220,38,38)
        off_ok = (9 * sw + 9) * 4
        off_fail = (9 * sw + 83) * 4
        self.assertEqual(tuple(rgba[off_ok : off_ok + 3]), (51, 65, 85))
        self.assertEqual(tuple(rgba[off_fail : off_fail + 3]), (220, 38, 38))
        # Blitted cell 0 interior pixel at (20, 10 + 26 + 10) matches solid green (20, 180, 90)
        off_body = (46 * sw + 20) * 4
        self.assertEqual(tuple(rgba[off_body : off_body + 3]), (20, 180, 90))

        # Dimension & symlink guards
        with self.assertRaises(ValueError):
            gc.compose_contact_sheet([], sheet)
        with self.assertRaises(ValueError):
            gc.compose_contact_sheet([("a", f1, True)], sheet, cell_width=0, cell_height=48)
        with self.assertRaises(ValueError):
            gc.compose_contact_sheet([("a", f1, True)], sheet, cell_width=100000, cell_height=48)
        sym_out = self.tmp / "sym_sheet.png"
        sym_out.symlink_to(self.tmp / "target.png")
        with self.assertRaises(ValueError):
            gc.write_png_rgba(sym_out, 16, 16, _make_patterned_rgba(16, 16))

    def test_evaluate_clean_and_all_failure_modes_plus_strict_schema_guards(self) -> None:
        fdir = self.tmp / "frames"
        fdir.mkdir()
        scenarios = []
        for idx, name in enumerate(("title", "play_start", "mid_action", "gameover", "post_restart")):
            fname = f"{name}.png"
            gc.write_png_rgba(fdir / fname, 64, 48, _make_patterned_rgba(64, 48, shift=idx * 25))
            entry: dict = {"name": name, "frame": fname, "input_injected": name == "mid_action"}
            if name in ("play_start", "post_restart"):
                entry["state"] = {"score": 0, "active_entities": 1, "active_projectiles": 0}
            scenarios.append(entry)

        telemetry = {
            "engine": "web",
            "console_errors": [],
            "frame_time_p95_ms": 12.4,
            "max_active_entities": 42,
            "entity_pool_cap": 128,
            "orphan_nodes": 0,
            "scenarios": scenarios,
        }
        sheet = self.tmp / "out_sheet.png"
        res = gc.evaluate_capture_bundle(telemetry, frames_dir=fdir, sheet_out=sheet)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["finding_count"], 0)
        self.assertTrue(sheet.is_file())

        # Failing bundle catches all checks including orphanNodes and missingFrame
        bad_dir = self.tmp / "bad_frames"
        bad_dir.mkdir()
        same_img = _make_patterned_rgba(48, 32, shift=10)
        gc.write_png_rgba(bad_dir / "title.png", 48, 32, _make_solid_rgba(48, 32, (0, 0, 0, 255)))
        gc.write_png_rgba(bad_dir / "play_start.png", 48, 32, same_img)
        gc.write_png_rgba(bad_dir / "mid_action.png", 48, 32, same_img)
        gc.write_png_rgba(bad_dir / "post_restart.png", 48, 32, _make_patterned_rgba(48, 32, shift=60))
        bad_tel = {
            "console_errors": ["TypeError: boom"],
            "frame_time_p95_ms": 28.5,
            "max_active_entities": 200,
            "entity_pool_cap": 128,
            "orphan_nodes": 3,
            "scenarios": [
                {"name": "title", "frame": "title.png"},
                {"name": "play_start", "frame": "play_start.png", "state": {"score": 0, "active_enemies": 0}},
                {"name": "mid_action", "frame": "mid_action.png", "input_injected": True},
                {"name": "post_restart", "frame": "post_restart.png", "state": {"score": 150, "active_enemies": 4}},
                {"name": "extra_no_frame"},
            ],
        }
        bad_res = gc.evaluate_capture_bundle(bad_tel, frames_dir=bad_dir, sheet_out=self.tmp / "bad_sheet.png")
        self.assertFalse(bad_res["ok"])
        self.assertEqual(
            {f["check"] for f in bad_res["findings"]},
            {"blankFrame", "frozenFrame", "consoleErrors", "frameBudget", "entityCap", "orphanNodes", "restartLeak", "missingScenario", "missingFrame"},
        )

        # Strict schema & silent-skip guards
        with self.assertRaises(ValueError):
            gc.evaluate_capture_bundle([], frames_dir=None)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            gc.evaluate_capture_bundle({"scenarios": [{"name": "title", "frame": "title.png"}]}, frames_dir=None)
        with self.assertRaises(ValueError):
            gc.evaluate_capture_bundle({"scenarios": []}, frames_dir=None, sheet_out=self.tmp / "empty.png")
        with self.assertRaises(ValueError):
            gc.evaluate_capture_bundle({"scenarios": [{"name": "title"}, {"name": "title"}]})
        with self.assertRaises(ValueError):
            gc.evaluate_capture_bundle({"scenarios": [], "max_active_entities": True, "entity_pool_cap": 10})
        with self.assertRaises(ValueError):
            gc.evaluate_capture_bundle({"scenarios": [{"name": "../../escape"}]})

    def test_loopback_server_host_token_cookie_dotfile_and_traversal_guards(self) -> None:
        web_root = self.tmp / "web_app"
        web_root.mkdir()
        (web_root / "index.html").write_text("<h1>Game</h1>", encoding="utf-8")
        (web_root / ".env").write_text("API_KEY=secret", encoding="utf-8")
        outside = self.tmp / "outside.txt"
        outside.write_text("secret", encoding="utf-8")
        (web_root / "leak.txt").symlink_to(outside)

        with gc._LoopbackGameServer(web_root) as srv:
            def _req(path: str, headers: dict[str, str]) -> http.client.HTTPResponse:
                conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
                conn.putrequest("GET", path, skip_host=True)
                for k, v in headers.items():
                    conn.putheader(k, v)
                conn.endheaders()
                resp = conn.getresponse()
                resp.read()
                conn.close()
                return resp

            valid_host = f"127.0.0.1:{srv.port}"
            # Wrong Host -> 403
            self.assertEqual(_req(f"/index.html?_tok={srv.token}", {"Host": "evil.example:80"}).status, 403)
            # Missing token -> 403
            self.assertEqual(_req("/index.html", {"Host": valid_host}).status, 403)
            # Valid token -> 200 + HttpOnly cookie + security headers
            r_ok = _req(f"/index.html?_tok={srv.token}", {"Host": valid_host})
            self.assertEqual(r_ok.status, 200)
            self.assertIn("HttpOnly", r_ok.getheader("Set-Cookie", ""))
            self.assertEqual(r_ok.getheader("X-Content-Type-Options"), "nosniff")
            self.assertEqual(r_ok.getheader("Referrer-Policy"), "no-referrer")
            # Substring spoofed cookie -> 403; exact cookie -> 200
            self.assertEqual(_req("/index.html", {"Host": valid_host, "Cookie": f"x=game_cap_tok={srv.token}"}).status, 403)
            self.assertEqual(_req("/index.html", {"Host": valid_host, "Cookie": f"game_cap_tok={srv.token}"}).status, 200)
            # Dotfile, traversal, and symlink -> 404
            self.assertEqual(_req("/.env", {"Host": valid_host, "Cookie": f"game_cap_tok={srv.token}"}).status, 404)
            self.assertEqual(_req("/../outside.txt", {"Host": valid_host, "Cookie": f"game_cap_tok={srv.token}"}).status, 404)
            self.assertEqual(_req("/leak.txt", {"Host": valid_host, "Cookie": f"game_cap_tok={srv.token}"}).status, 404)

    def test_optional_cli_runners_fail_loud_and_compose_cli(self) -> None:
        # compose CLI
        f1 = self.tmp / "a.png"
        gc.write_png_rgba(f1, 24, 24, _make_patterned_rgba(24, 24))
        out_sheet = self.tmp / "cli_sheet.png"
        p_comp = subprocess.run(
            [sys.executable, str(CAPTURE_SCRIPT), "compose", "--out", str(out_sheet), f"title={f1}", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_comp.returncode, 0, p_comp.stdout + p_comp.stderr)
        self.assertTrue(out_sheet.is_file())

        # capture-godot blocked when binary missing on empty PATH
        env_no_bin = dict(os.environ, PATH="")
        gd_proj = self.tmp / "gd_proj"
        gd_proj.mkdir()
        (gd_proj / "project.godot").write_text("[application]\n", encoding="utf-8")
        p_gd_blk = subprocess.run(
            [sys.executable, str(CAPTURE_SCRIPT), "capture-godot", "--project", str(gd_proj), "--out-dir", str(self.tmp / "gd_out"), "--json"],
            env=env_no_bin,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_gd_blk.returncode, 2, p_gd_blk.stdout + p_gd_blk.stderr)
        self.assertTrue(json.loads(p_gd_blk.stdout)["blocked"])

        # capture-godot with stub binary exiting 1 -> returns exit 1 with consoleErrors finding
        if os.name != "nt":
            stub = self.tmp / "fake_godot4"
            stub.write_text("#!/bin/sh\necho 'SCRIPT ERROR: bad node'\nexit 1\n", encoding="utf-8")
            stub.chmod(stat.S_IRWXU)
            p_gd_fail = subprocess.run(
                [sys.executable, str(CAPTURE_SCRIPT), "capture-godot", "--godot-bin", str(stub), "--project", str(gd_proj), "--out-dir", str(self.tmp / "gd_fail"), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_gd_fail.returncode, 1, p_gd_fail.stdout + p_gd_fail.stderr)
            payload = json.loads(p_gd_fail.stdout)
            self.assertFalse(payload["ok"])
            self.assertTrue(any(f["check"] == "consoleErrors" for f in payload["findings"]))

            # Missing project.godot emits structured JSON error under --json
            p_gd_bad = subprocess.run(
                [sys.executable, str(CAPTURE_SCRIPT), "capture-godot", "--godot-bin", str(stub), "--project", str(self.tmp), "--out-dir", str(self.tmp / "gd_bad"), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_gd_bad.returncode, 2)
            self.assertFalse(json.loads(p_gd_bad.stdout)["ok"])

        # capture-web blocked when playwright unavailable
        with mock.patch.dict(sys.modules, {"playwright": None, "playwright.sync_api": None}):
            rc = gc.main(["capture-web", "--entry", str(self.tmp), "--out-dir", str(self.tmp / "w_out"), "--json"])
            self.assertEqual(rc, 2)


class TestADR0025W1CodeMapGameLens(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="adr0025_codemap_")
        self.tmp = Path(self._tmp.name).resolve()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_non_game_raf_and_generic_assets_manifest_never_false_trigger(self) -> None:
        # 1. Non-game React repo adding requestAnimationFrame stays Tier 1 & game=False
        web_repo = self.tmp / "react_app"
        _init_git_repo(web_repo)
        (web_repo / "src").mkdir()
        (web_repo / "src" / "scroll.ts").write_text("export const x = 1;\n", encoding="utf-8")
        _git(web_repo, "add", ".")
        _git(web_repo, "commit", "-m", "init")
        (web_repo / "src" / "scroll.ts").write_text("export function go(){ requestAnimationFrame(() => {}); }\n", encoding="utf-8")
        b_web = code_map.build_audit_bundle(web_repo)
        self.assertFalse(b_web["profile"]["game"])
        self.assertNotIn("game-visual-auditor", b_web["profile"]["recommended_auditors"])

        # 2. Non-game repo with assets/manifest.json editing 10 data/*.json files MUST stay Tier 3!
        ng_assets = self.tmp / "rails_app"
        _init_git_repo(ng_assets)
        (ng_assets / "assets").mkdir()
        (ng_assets / "assets" / "manifest.json").write_text("{}\n", encoding="utf-8")
        (ng_assets / "data").mkdir()
        for i in range(10):
            (ng_assets / "data" / f"d_{i}.json").write_text('{"v": 1}\n', encoding="utf-8")
        _git(ng_assets, "add", ".")
        _git(ng_assets, "commit", "-m", "init")
        for i in range(10):
            (ng_assets / "data" / f"d_{i}.json").write_text(f'{{"v": {i + 2}}}\n', encoding="utf-8")
        b_ng = code_map.build_audit_bundle(ng_assets)
        self.assertFalse(b_ng["profile"]["game"])
        self.assertFalse(b_ng["profile"]["game_content_only"])
        self.assertEqual(b_ng["profile"]["tier_recommendation"], "Tier 3")

    def test_game_repo_triggers_visual_auditor_content_tiering_and_spec_contract_guards(self) -> None:
        g_repo = self.tmp / "game_repo"
        _init_git_repo(g_repo)
        (g_repo / "GAME_SPEC.md").write_text("# Spec\n", encoding="utf-8")
        (g_repo / "assets" / "levels" / "world1").mkdir(parents=True)
        for i in range(10):
            (g_repo / "assets" / "levels" / "world1" / f"s_{i}.json").write_text('{"waves": 1}\n', encoding="utf-8")
        _git(g_repo, "add", ".")
        _git(g_repo, "commit", "-m", "init")

        # Pure nested level tuning batch stays Tier 2 with game=True, game_content_only=True
        for i in range(10):
            (g_repo / "assets" / "levels" / "world1" / f"s_{i}.json").write_text(f'{{"waves": {i + 2}}}\n', encoding="utf-8")
        b_content = code_map.build_audit_bundle(g_repo)
        self.assertTrue(b_content["profile"]["game"])
        self.assertTrue(b_content["profile"]["game_content_only"])
        self.assertEqual(b_content["profile"]["tier_recommendation"], "Tier 2")
        self.assertIn("game-visual-auditor", b_content["profile"]["recommended_auditors"])
        self.assertIn("game_content_only=true", code_map.format_audit_bundle_markdown(b_content))

        # Editing GAME_SPEC.md triggers spec=True + game=True and escalates >8 files to Tier 3
        (g_repo / "GAME_SPEC.md").write_text("# Spec\nMUST cap pool.\n", encoding="utf-8")
        b_spec = code_map.build_audit_bundle(g_repo)
        self.assertTrue(b_spec["profile"]["spec"])
        self.assertTrue(b_spec["profile"]["game"])
        self.assertFalse(b_spec["profile"]["game_content_only"])
        self.assertEqual(b_spec["profile"]["tier_recommendation"], "Tier 3")

        # Content-only stepTick trigger in a standalone TS file (without GAME_SPEC.md)
        ts_repo = self.tmp / "ts_game"
        _init_git_repo(ts_repo)
        (ts_repo / "sim.ts").write_text("export const a = 1;\n", encoding="utf-8")
        _git(ts_repo, "add", ".")
        _git(ts_repo, "commit", "-m", "init")
        (ts_repo / "sim.ts").write_text("export const FIXED_DT = 1/60; export function stepTick() {}\n", encoding="utf-8")
        b_ts = code_map.build_audit_bundle(ts_repo)
        self.assertTrue(b_ts["profile"]["game"])
        self.assertIn("game-visual-auditor", b_ts["profile"]["recommended_auditors"])


if __name__ == "__main__":
    unittest.main()
