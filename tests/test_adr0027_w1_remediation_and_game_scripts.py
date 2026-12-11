"""ADR-0027 Window 1 verification suite:
1. Workstream A Stratified Severity Remediation Matrix & Pre-Seal Operator Gate contracts.
2. `game_capture.py`: Web play-observe-act actions, Python-only `wait_until`/`assert_state`,
   `expect_terminal_mode`, multi-frame `burst_frames` + intra-burst MAD + auto-fit Contact Sheet,
   WebGL software-renderer detection, and Godot `--mode smoke|movie`.
3. `check_game_hygiene.py`: Godot `.tscn`/`.tres` structural integrity rule `GAME-8`.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))
import hermetic  # noqa: F401, E402

REPO_ROOT = Path(__file__).resolve().parent.parent
HYGIENE_SCRIPT = REPO_ROOT / "skills" / "game-engineering" / "scripts" / "check_game_hygiene.py"
CAPTURE_SCRIPT = REPO_ROOT / "skills" / "game-engineering" / "scripts" / "game_capture.py"


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


gh = _load_module("plumbwork_check_game_hygiene_adr0027", HYGIENE_SCRIPT)
gc = _load_module("plumbwork_game_capture_adr0027", CAPTURE_SCRIPT)


def _extract_markdown_body(raw: str) -> str:
    if raw.startswith("---\n"):
        end = raw.find("\n---\n", 4)
        if end != -1:
            return raw[end + 5 :]
    return raw


def _make_patterned_rgba(w: int, h: int, shift: int = 0) -> bytearray:
    buf = bytearray(w * h * 4)
    for y in range(h):
        for x in range(w):
            off = (y * w + x) * 4
            buf[off] = (x * 11 + shift * 29) % 256
            buf[off + 1] = (y * 13 + shift * 17) % 256
            buf[off + 2] = ((x + y) * 7 + shift * 41) % 256
            buf[off + 3] = 255
    return buf


class TestADR0027W1AuditRemediationContracts(unittest.TestCase):
    def test_adr0027_exists_and_indexed(self) -> None:
        adr = REPO_ROOT / "docs" / "adr" / "0027-stratified-audit-remediation-and-game-runtime-playability.md"
        self.assertTrue(adr.is_file())
        adr_text = adr.read_text(encoding="utf-8")
        for marker in (
            "ADR-0027",
            "Stratified 4-Tier Audit Severity Remediation Matrix",
            "GAME-8",
            "unmeasured_software_renderer",
            "--write-movie",
            "Sony ASWG-R001",
            "3.4.0",
        ):
            self.assertIn(marker, adr_text)
        index_text = (REPO_ROOT / "docs" / "adr" / "README.md").read_text(encoding="utf-8")
        self.assertIn("0027-stratified-audit-remediation-and-game-runtime-playability.md", index_text)

    def test_workstream_a_contracts_consistent_and_within_ceilings(self) -> None:
        mao = (REPO_ROOT / "skills" / "harness" / "references" / "multi-agent-orchestration.md").read_text(encoding="utf-8")
        for token in (
            "Stratified Severity Remediation Matrix",
            "Tier 1 (`CRITICAL` / `HIGH`",
            "Tier 2 (`MEDIUM [FACT]`",
            "Tier 3 (`MEDIUM [INFERENCE]` / `MEDIUM [OPEN QUESTION]`",
            "Deferred Findings & Open Questions",
            "Tier 4 (Pure Observational `INFO`)",
            "`--auto` mode pauses",
        ):
            self.assertIn(token, mao)

        harness_raw = (REPO_ROOT / "skills" / "harness" / "SKILL.md").read_text(encoding="utf-8")
        harness_body = _extract_markdown_body(harness_raw)
        self.assertLessEqual(len(harness_body.encode("utf-8")), 24000)
        for lineno, line in enumerate(harness_raw.splitlines(), start=1):
            self.assertLessEqual(len(line), 220, f"skills/harness/SKILL.md:{lineno} exceeds 220 chars")
        self.assertIn("Stratified Remediation Matrix", harness_raw)
        self.assertIn("Pre-Seal audit tables", harness_raw)

        marathon = (REPO_ROOT / "skills" / "harness" / "references" / "marathon.md").read_text(encoding="utf-8")
        for token in (
            "Pre-Seal Audit Triage Gate",
            "In-Band `MEDIUM [FACT]` Defects",
            "Terminal Pre-Seal Audit Triage Carve-Out",
            "Wn (Resumed)",
            "omitting a next-window `Ready-to-Use Prompt`",
        ):
            self.assertIn(token, marathon)

        audit_raw = (REPO_ROOT / "skills" / "audit" / "SKILL.md").read_text(encoding="utf-8")
        audit_body = _extract_markdown_body(audit_raw)
        self.assertLessEqual(len(audit_body.encode("utf-8")), 24000)
        self.assertIn("`/audit` stays strictly read-only", audit_raw)
        self.assertIn("`harness` §5.E", audit_raw)


class TestADR0027W1GameCapturePlayObserveActAndMotion(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="adr0027_cap_")
        self.tmp = Path(self._tmp.name).resolve()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_state_predicate_ops_type_safety_and_security(self) -> None:
        state = {"mode": "playing", "score": 15, "flag": True, "player": {"hp": 80, "x": 12.5}}
        self.assertTrue(gc.evaluate_state_predicate(state, {"field": "mode", "op": "eq", "value": "playing"}))
        self.assertTrue(gc.evaluate_state_predicate(state, {"field": "mode", "op": "ne", "value": "gameover"}))
        self.assertTrue(gc.evaluate_state_predicate(state, {"field": "score", "op": "gt", "value": 10}))
        self.assertTrue(gc.evaluate_state_predicate(state, {"field": "score", "op": "gte", "value": 15}))
        self.assertTrue(gc.evaluate_state_predicate(state, {"field": "player.hp", "op": "lt", "value": 100}))
        self.assertTrue(gc.evaluate_state_predicate(state, {"field": "player.x", "op": "lte", "value": 12.5}))
        self.assertTrue(gc.evaluate_state_predicate(state, {"field": "mode", "op": "in", "value": ["playing", "paused"]}))
        self.assertTrue(gc.evaluate_state_predicate(state, {"field": "player.hp", "op": "exists"}))
        self.assertTrue(gc.evaluate_state_predicate(state, {"field": "player.mana", "op": "exists", "value": False}))

        # Bool vs int safety and comparison type mismatch fail-closed to False
        self.assertFalse(gc.evaluate_state_predicate(state, {"field": "flag", "op": "eq", "value": 1}))
        self.assertFalse(gc.evaluate_state_predicate(state, {"field": "flag", "op": "gt", "value": 0}))
        self.assertFalse(gc.evaluate_state_predicate(state, {"field": "mode", "op": "gt", "value": 0}))
        self.assertFalse(gc.evaluate_state_predicate(None, {"field": "mode", "op": "eq", "value": "playing"}))

        # Invalid predicates raise ValueError
        with self.assertRaises(ValueError):
            gc.evaluate_state_predicate(state, {"field": "__proto__.pollute", "op": "exists"})
        with self.assertRaises(ValueError):
            gc.evaluate_state_predicate(state, {"field": "mode", "op": "in", "value": "playing"})
        with self.assertRaises(ValueError):
            gc.evaluate_state_predicate(state, {"field": "score", "op": "gt", "value": True})

    def test_validate_web_scenario_bounds_and_mutual_exclusion(self) -> None:
        sc_ok, uses_tap = gc._validate_web_scenario(
            {
                "name": "combat_tap",
                "actions": [
                    {"type": "click", "x": 0.5, "y": 0.5, "normalized": True, "button": "left"},
                    {"type": "move", "x": 100, "y": 120},
                    {"type": "drag", "from_x": 10, "from_y": 20, "to_x": 200, "to_y": 220, "steps": 4},
                    {"type": "wheel", "dx": 0, "dy": -120},
                    {"type": "tap", "x": 50, "y": 50},
                    {"type": "key_down", "key": "ArrowRight"},
                    {"type": "wait_ticks", "ticks": 30},
                    {"type": "key_up", "key": "ArrowRight"},
                ],
                "burst_frames": 3,
                "burst_step_ticks": 8,
                "wait_until": {"field": "score", "op": "gte", "value": 10, "max_ticks": 120, "step_chunk": 10},
                "assert_state": [{"field": "mode", "op": "eq", "value": "playing"}],
                "input_injected": True,
            },
            960,
            540,
        )
        self.assertTrue(uses_tap)
        self.assertEqual(sc_ok["actions"][0]["x"], 480.0)
        self.assertEqual(sc_ok["actions"][0]["y"], 270.0)

        # Mixing keys/ticks with actions rejected
        with self.assertRaises(ValueError):
            gc._validate_web_scenario(
                {"name": "mix", "keys": ["Space"], "actions": [{"type": "tap", "x": 10, "y": 10}]},
                960,
                540,
            )
        # Out-of-bounds coord, bool coord, and >3600 tick budget rejected
        with self.assertRaises(ValueError):
            gc._validate_web_scenario(
                {"name": "oob", "actions": [{"type": "click", "x": 9999, "y": 10}]},
                960,
                540,
            )
        with self.assertRaises(ValueError):
            gc._validate_web_scenario(
                {"name": "bool_coord", "actions": [{"type": "click", "x": True, "y": 10}]},
                960,
                540,
            )
        with self.assertRaises(ValueError):
            gc._validate_web_scenario(
                {"name": "tick_bomb", "actions": [{"type": "wait_ticks", "ticks": 1000}] * 4},
                960,
                540,
            )

    def test_evaluate_burst_dedup_frozen_burst_terminal_and_software_renderer(self) -> None:
        fdir = self.tmp / "frames"
        fdir.mkdir()
        gc.write_png_rgba(fdir / "title.png", 32, 32, _make_patterned_rgba(32, 32, 0))
        gc.write_png_rgba(fdir / "mid_f0.png", 32, 32, _make_patterned_rgba(32, 32, 1))
        gc.write_png_rgba(fdir / "mid_f1.png", 32, 32, _make_patterned_rgba(32, 32, 2))
        gc.write_png_rgba(fdir / "mid_f2.png", 32, 32, _make_patterned_rgba(32, 32, 3))
        gc.write_png_rgba(fdir / "over.png", 32, 32, _make_patterned_rgba(32, 32, 4))

        telemetry = {
            "engine": "web",
            "renderer": "Google SwiftShader",
            "software_renderer": True,
            "frame_time_p95_ms": 94.5,
            "console_errors": [],
            "scenarios": [
                {"name": "title", "frame": "title.png", "input_injected": False, "state": {"mode": "title"}},
                {
                    "name": "mid_action",
                    "frame": "mid_f2.png",
                    "frames": ["mid_f0.png", "mid_f1.png", "mid_f2.png"],
                    "input_injected": True,
                    "wait_until_met": True,
                    "wait_until_ticks": 20,
                    "state_assertions": [{"field": "score", "op": "gt", "expected": 0, "actual": 10, "passed": True}],
                    "state": {"mode": "playing", "score": 10},
                },
                {
                    "name": "gameover",
                    "frame": "over.png",
                    "input_injected": False,
                    "expect_terminal_mode": True,
                    "state": {"mode": "victory"},
                },
            ],
        }
        sheet = self.tmp / "sheet.png"
        res = gc.evaluate_capture_bundle(
            telemetry,
            frames_dir=fdir,
            required_scenarios=("title", "mid_action", "gameover"),
            sheet_out=sheet,
        )
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["frames_decoded"], 5)  # mid_f2 deduplicated!
        self.assertEqual(res["frame_budget_status"], "unmeasured_software_renderer")
        self.assertEqual(len(res["advisories"]), 1)
        self.assertGreater(res["frame_metrics"]["mid_action"]["intra_burst_max_mad"], 1.0)
        self.assertEqual(len(res["contact_sheet"]["cells"]), 5)
        self.assertEqual(res["contact_sheet"]["cells"][1]["label"], "mid_action:f0")

        # frames_dir=None with frames-only telemetry must still fail closed (no silent skip)
        with self.assertRaises(ValueError):
            gc.evaluate_capture_bundle(
                {"scenarios": [{"name": "s", "frames": ["mid_f0.png"]}]},
                frames_dir=None,
                required_scenarios=(),
            )

        # Frozen burst + timeout + failed assertion + unverified terminal mode + hardware frameBudget fail
        gc.write_png_rgba(fdir / "flat_a.png", 32, 32, _make_patterned_rgba(32, 32, 5))
        gc.write_png_rgba(fdir / "flat_b.png", 32, 32, _make_patterned_rgba(32, 32, 5))
        bad_tel = {
            "engine": "web",
            "renderer": "Intel HD 520",
            "software_renderer": False,
            "frame_time_p95_ms": 42.0,
            "console_errors": [],
            "scenarios": [
                {
                    "name": "mid_action",
                    "frame": "flat_b.png",
                    "frames": ["flat_a.png", "flat_b.png"],
                    "input_injected": True,
                    "wait_until_met": False,
                    "wait_until_ticks": 600,
                    "state_assertions": [{"field": "score", "op": "gt", "expected": 0, "actual": 0, "passed": False}],
                    "state": {"mode": "playing", "score": 0},
                },
                {
                    "name": "gameover",
                    "frame": "over.png",
                    "input_injected": False,
                    "expect_terminal_mode": True,
                    "state": None,
                },
            ],
        }
        bad_res = gc.evaluate_capture_bundle(bad_tel, frames_dir=fdir, required_scenarios=())
        self.assertFalse(bad_res["ok"])
        self.assertEqual(bad_res["frame_budget_status"], "fail")
        checks = {f["check"] for f in bad_res["findings"]}
        self.assertTrue(
            {"frozenBurst", "scenarioTimeout", "stateAssertion", "unverifiedTerminalState", "frameBudget"}.issubset(
                checks
            ),
            checks,
        )

    def test_auto_fit_contact_sheet_handles_dense_burst_and_enforces_64_cap(self) -> None:
        fdir = self.tmp / "dense"
        fdir.mkdir()
        scenarios = []
        for i in range(8):
            burst = []
            for j in range(3):
                fn = f"s{i}_f{j}.png"
                gc.write_png_rgba(fdir / fn, 24, 24, _make_patterned_rgba(24, 24, i * 3 + j))
                burst.append(fn)
            scenarios.append({"name": f"s{i}", "frame": burst[-1], "frames": burst, "input_injected": False})
        res = gc.evaluate_capture_bundle(
            {"scenarios": scenarios},
            frames_dir=fdir,
            required_scenarios=(),
            sheet_out=self.tmp / "dense_sheet.png",
        )
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["frames_decoded"], 24)
        self.assertLessEqual(res["contact_sheet"]["width"], gc.MAX_IMAGE_DIM)
        self.assertLessEqual(res["contact_sheet"]["height"], gc.MAX_IMAGE_DIM)

        # > 64 frames rejected cleanly at decode boundary (unified cap)
        too_many = []
        for i in range(9):
            burst = []
            for j in range(8):
                fn = f"s0_f0.png"
                burst.append(fn)
            too_many.append({"name": f"m{i}", "frames": burst})
        with self.assertRaises(ValueError):
            gc.evaluate_capture_bundle({"scenarios": too_many}, frames_dir=fdir, required_scenarios=())

    def test_capture_web_mocked_playwright_burst_ordering_touch_and_wait_until(self) -> None:
        web_dir = self.tmp / "web_game"
        web_dir.mkdir()
        (web_dir / "index.html").write_text("<html><body>game</body></html>", encoding="utf-8")
        sc_file = self.tmp / "scenarios.json"
        sc_file.write_text(
            json.dumps(
                [
                    {
                        "name": "play_tap",
                        "actions": [
                            {"type": "tap", "x": 100, "y": 100},
                            {"type": "key_down", "key": "ArrowRight"},
                            {"type": "wait_ticks", "ticks": 5},
                        ],
                        "wait_until": {"field": "score", "op": "gte", "value": 20, "max_ticks": 60, "step_chunk": 5},
                        "assert_state": [{"field": "mode", "op": "eq", "value": "playing"}],
                        "burst_frames": 3,
                        "burst_step_ticks": 5,
                        "input_injected": True,
                    }
                ]
            ),
            encoding="utf-8",
        )

        recorded_events: List[str] = []
        context_kwargs: List[Dict[str, Any]] = []
        sim = {"tick": 0, "score": 0, "mode": "playing", "held": set()}

        class _FakeKeyboard:
            def down(self, k: str) -> None:
                sim["held"].add(k)
                recorded_events.append(f"key_down:{k}")

            def up(self, k: str) -> None:
                sim["held"].discard(k)
                recorded_events.append(f"key_up:{k}")

            def press(self, k: str) -> None:
                recorded_events.append(f"key_press:{k}")

        class _FakeMouse:
            def click(self, x: float, y: float, button: str = "left") -> None:
                recorded_events.append(f"click:{x},{y},{button}")

            def move(self, x: float, y: float, steps: int = 1) -> None:
                recorded_events.append(f"move:{x},{y}")

            def down(self) -> None:
                recorded_events.append("mouse_down")

            def up(self) -> None:
                recorded_events.append("mouse_up")

            def wheel(self, dx: float, dy: float) -> None:
                recorded_events.append(f"wheel:{dx},{dy}")

        class _FakeTouch:
            def tap(self, x: float, y: float) -> None:
                recorded_events.append(f"tap:{x},{y}")

        class _FakePage:
            def __init__(self) -> None:
                self.keyboard = _FakeKeyboard()
                self.mouse = _FakeMouse()
                self.touchscreen = _FakeTouch()
                self.shot_idx = 0

            def on(self, _ev: str, _cb: Any) -> None:
                pass

            def goto(self, _url: str, **_kw: Any) -> None:
                pass

            def wait_for_timeout(self, _ms: int) -> None:
                pass

            def screenshot(self, path: str) -> None:
                # Verify ArrowRight is STILL held while burst screenshots are captured!
                recorded_events.append(f"shot:held={sorted(sim['held'])}")
                gc.write_png_rgba(Path(path), 32, 32, _make_patterned_rgba(32, 32, self.shot_idx + 1))
                self.shot_idx += 1

            def evaluate(self, script: str, arg: Any = None) -> Any:
                if "WEBGL_debug_renderer_info" in script:
                    return "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device))"
                if "__stepTick" in script:
                    n = int(arg or 0)
                    sim["tick"] += n
                    if "ArrowRight" in sim["held"]:
                        sim["score"] += n
                    return True
                if "__gameDebugState" in script:
                    return {"mode": sim["mode"], "score": sim["score"], "active_entities": 4}
                if "requestAnimationFrame" in script:
                    return [55.0] * 20
                return None

        class _FakeContext:
            def route(self, _pat: str, _cb: Any) -> None:
                pass

            def new_page(self) -> _FakePage:
                return _FakePage()

        class _FakeBrowser:
            def new_context(self, **kw: Any) -> _FakeContext:
                context_kwargs.append(kw)
                return _FakeContext()

            def close(self) -> None:
                pass

        class _FakeChromium:
            def launch(self, **_kw: Any) -> _FakeBrowser:
                return _FakeBrowser()

        class _FakeSyncPW:
            def __enter__(self) -> Any:
                return types.SimpleNamespace(chromium=_FakeChromium())

            def __exit__(self, *_a: Any) -> None:
                pass

        fake_pw_mod = types.ModuleType("playwright")
        fake_sync_mod = types.ModuleType("playwright.sync_api")
        fake_sync_mod.sync_playwright = lambda: _FakeSyncPW()  # type: ignore[attr-defined]

        out_dir = self.tmp / "pw_out"
        with mock.patch.dict(sys.modules, {"playwright": fake_pw_mod, "playwright.sync_api": fake_sync_mod}):
            rc = gc.main(
                [
                    "capture-web",
                    "--entry",
                    str(web_dir / "index.html"),
                    "--out-dir",
                    str(out_dir),
                    "--scenarios",
                    str(sc_file),
                    "--json",
                ]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(context_kwargs[0].get("has_touch"), True)
        # Verify all 3 burst shots occurred WHILE ArrowRight was held, and key_up ran AFTER the 3rd shot
        shot_indices = [i for i, e in enumerate(recorded_events) if e.startswith("shot:")]
        self.assertEqual(len(shot_indices), 3)
        for idx in shot_indices:
            self.assertEqual(recorded_events[idx], "shot:held=['ArrowRight']")
        self.assertGreater(recorded_events.index("key_up:ArrowRight"), shot_indices[-1])

        tel = json.loads((out_dir / "telemetry.json").read_text(encoding="utf-8"))
        self.assertTrue(tel["software_renderer"])
        self.assertTrue(tel["scenarios"][0]["wait_until_met"])
        self.assertEqual(tel["scenarios"][0]["wait_until_ticks"], 15)
        self.assertEqual(len(tel["scenarios"][0]["frames"]), 3)


class TestADR0027W1GodotMovieAndSceneLinter(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="adr0027_godot_")
        self.tmp = Path(self._tmp.name).resolve()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_godot_movie_mode_sampling_stale_cleanup_wav_empty_and_motion(self) -> None:
        # Cross-platform bounds validation on --fps / --max-movie-frames / --frames
        proj = self.tmp / "gd_proj"
        proj.mkdir()
        (proj / "project.godot").write_text("[application]\n", encoding="utf-8")
        p_bad_fps = subprocess.run(
            [
                sys.executable,
                str(CAPTURE_SCRIPT),
                "capture-godot",
                "--project",
                str(proj),
                "--out-dir",
                str(self.tmp / "bad_fps"),
                "--mode",
                "movie",
                "--fps",
                "0",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_bad_fps.returncode, 2)

        if os.name == "nt":
            return

        # Pre-generate 6 valid varying PNGs to copy inside stub
        seed_dir = self.tmp / "seed_pngs"
        seed_dir.mkdir()
        for i in range(6):
            gc.write_png_rgba(seed_dir / f"s{i}.png", 24, 24, _make_patterned_rgba(24, 24, i))

        args_log = self.tmp / "godot_args.txt"
        stub = self.tmp / "fake_godot4_movie"
        stub.write_text(
            "#!/bin/sh\n"
            f'printf "%s\\n" "$@" > "{args_log}"\n'
            'OUT_PNG=""\n'
            'while [ "$#" -gt 0 ]; do\n'
            '  if [ "$1" = "--write-movie" ]; then OUT_PNG="$2"; shift 2; continue; fi\n'
            '  shift\n'
            'done\n'
            'MDIR=$(dirname "$OUT_PNG")\n'
            f'cp "{seed_dir}/s0.png" "$MDIR/frame00000000.png"\n'
            f'cp "{seed_dir}/s1.png" "$MDIR/frame00000001.png"\n'
            f'cp "{seed_dir}/s2.png" "$MDIR/frame00000002.png"\n'
            f'cp "{seed_dir}/s3.png" "$MDIR/frame00000003.png"\n'
            f'cp "{seed_dir}/s4.png" "$MDIR/frame00000004.png"\n'
            f'cp "{seed_dir}/s5.png" "$MDIR/frame00000005.png"\n'
            'printf "RIFF" > "$MDIR/frame.wav"\n'
            "exit 0\n",
            encoding="utf-8",
        )
        stub.chmod(stat.S_IRWXU)

        out_dir = self.tmp / "movie_out"
        stale_movie = out_dir / "movie"
        stale_movie.mkdir(parents=True)
        (stale_movie / "frame99999999.png").write_bytes(b"corrupt_stale_png")

        env_display = dict(os.environ, DISPLAY=":0")
        p = subprocess.run(
            [
                sys.executable,
                str(CAPTURE_SCRIPT),
                "capture-godot",
                "--godot-bin",
                str(stub),
                "--project",
                str(proj),
                "--out-dir",
                str(out_dir),
                "--mode",
                "movie",
                "--fps",
                "30",
                "--frames",
                "60",
                "--max-movie-frames",
                "4",
                "--json",
            ],
            env=env_display,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        payload = json.loads(p.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["frames_decoded"], 4)
        self.assertFalse((stale_movie / "frame99999999.png").exists())
        self.assertTrue(payload.get("audio_capture_wav", "").endswith("frame.wav"))
        self.assertIn("motion_mad_vs_prev", payload["frame_metrics"]["movie_01"])
        logged = args_log.read_text(encoding="utf-8").splitlines()
        self.assertNotIn("--headless", logged)
        self.assertIn("--write-movie", logged)
        self.assertIn("--disable-vsync", logged)

        # Empty movie capture -> HIGH emptyMovieCapture (exit 1)
        stub_empty = self.tmp / "fake_godot4_empty"
        stub_empty.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        stub_empty.chmod(stat.S_IRWXU)
        p_empty = subprocess.run(
            [
                sys.executable,
                str(CAPTURE_SCRIPT),
                "capture-godot",
                "--godot-bin",
                str(stub_empty),
                "--project",
                str(proj),
                "--out-dir",
                str(self.tmp / "movie_empty"),
                "--mode",
                "movie",
                "--json",
            ],
            env=env_display,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_empty.returncode, 1, p_empty.stdout + p_empty.stderr)
        empty_payload = json.loads(p_empty.stdout)
        self.assertFalse(empty_payload["ok"])
        self.assertTrue(any(f["check"] == "emptyMovieCapture" for f in empty_payload["findings"]))

        # Static frames: pass without --expect-motion, fail frozenFrame WITH --expect-motion
        stub_static = self.tmp / "fake_godot4_static"
        stub_static.write_text(
            "#!/bin/sh\n"
            'while [ "$#" -gt 0 ]; do\n'
            '  if [ "$1" = "--write-movie" ]; then MDIR=$(dirname "$2"); shift 2; continue; fi\n'
            '  shift\n'
            'done\n'
            f'cp "{seed_dir}/s0.png" "$MDIR/frame00000000.png"\n'
            f'cp "{seed_dir}/s0.png" "$MDIR/frame00000001.png"\n'
            "exit 0\n",
            encoding="utf-8",
        )
        stub_static.chmod(stat.S_IRWXU)
        p_st_ok = subprocess.run(
            [
                sys.executable,
                str(CAPTURE_SCRIPT),
                "capture-godot",
                "--godot-bin",
                str(stub_static),
                "--project",
                str(proj),
                "--out-dir",
                str(self.tmp / "movie_st_ok"),
                "--mode",
                "movie",
                "--json",
            ],
            env=env_display,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_st_ok.returncode, 0, p_st_ok.stdout + p_st_ok.stderr)
        p_st_fail = subprocess.run(
            [
                sys.executable,
                str(CAPTURE_SCRIPT),
                "capture-godot",
                "--godot-bin",
                str(stub_static),
                "--project",
                str(proj),
                "--out-dir",
                str(self.tmp / "movie_st_fail"),
                "--mode",
                "movie",
                "--expect-motion",
                "--json",
            ],
            env=env_display,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_st_fail.returncode, 1, p_st_fail.stdout + p_st_fail.stderr)
        self.assertTrue(any(f["check"] == "frozenFrame" for f in json.loads(p_st_fail.stdout)["findings"]))

        # Displayless Linux without xvfb-run -> exit 2 blocked
        env_nodisp = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY")}
        env_nodisp["PATH"] = ""
        blk_argv = [
            "capture-godot",
            "--godot-bin",
            str(stub),
            "--project",
            str(proj),
            "--out-dir",
            str(self.tmp / "movie_blk"),
            "--mode",
            "movie",
            "--json",
        ]
        if sys.platform.startswith("linux"):
            p_blk = subprocess.run(
                [sys.executable, str(CAPTURE_SCRIPT), *blk_argv],
                env=env_nodisp,
                capture_output=True,
                text=True,
                check=False,
            )
        else:
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with (
                mock.patch.object(sys, "platform", "linux"),
                mock.patch.dict(os.environ, env_nodisp, clear=True),
                contextlib.redirect_stdout(out_buf),
                contextlib.redirect_stderr(err_buf),
            ):
                rc_blk = gc.main(blk_argv)
            p_blk = types.SimpleNamespace(returncode=rc_blk, stdout=out_buf.getvalue(), stderr=err_buf.getvalue())
        self.assertEqual(p_blk.returncode, 2, p_blk.stdout + p_blk.stderr)
        self.assertTrue(json.loads(p_blk.stdout)["blocked"])

    def test_check_game_hygiene_game8_godot_scenes_positive_negative_and_single_file(self) -> None:
        proj = self.tmp / "godot_game"
        (proj / "scripts").mkdir(parents=True)
        (proj / "sprites").mkdir(parents=True)
        (proj / "scenes" / "levels").mkdir(parents=True)
        (proj / "project.godot").write_text("[application]\n", encoding="utf-8")
        (proj / "scripts" / "player.gd").write_text("extends Node2D\n", encoding="utf-8")
        (proj / "sprites" / "hero.png").write_bytes(b"png")

        clean_tscn = proj / "scenes" / "levels" / "level1.tscn"
        clean_tscn.write_text(
            '[gd_scene load_steps=4 format=3 uid="uid://scene123"]\n\n'
            '[ext_resource type="Script" uid="uid://scr001" path="res://scripts/player.gd" id="1_abcde"]\n'
            '[ext_resource type="Texture2D" uid="uid://tex002" path="res://sprites/hero.png" id=2]\n'
            '[sub_resource type="RectangleShape2D" id="Rect_1"]\n'
            'size = Vector2(16, 16)\n'
            '; ExtResource("ghost_commented_out")\n'
            '[node name="Player" type="CharacterBody2D"]\n'
            'script = ExtResource("1_abcde")\n'
            'texture = ExtResource( 2 )\n'
            'shape = SubResource("Rect_1")\n',
            encoding="utf-8",
        )

        # Single-file CLI target inside nested subdir auto-discovers project.godot ancestor -> 0 findings!
        p_clean = subprocess.run(
            [sys.executable, str(HYGIENE_SCRIPT), str(clean_tscn), "--profile", "godot", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_clean.returncode, 0, p_clean.stdout + p_clean.stderr)
        self.assertEqual(json.loads(p_clean.stdout)["blocking_count"], 0)

        # Planted defects: duplicate ext/sub IDs, dangling ExtResource/SubResource, missing/escaping/non-res:// paths
        outside = self.tmp / "outside.png"
        outside.write_bytes(b"secret")
        if os.name != "nt":
            (proj / "sprites" / "escape.png").symlink_to(outside)

        bad_tscn = proj / "scenes" / "broken.tscn"
        bad_lines = [
            '[gd_scene format=3]',
            '[ext_resource type="Script" uid="uid://x" path="res://scripts/player.gd" id="1_dup"]',
            '[ext_resource type="Texture2D" path="res://sprites/hero.png" id="1_dup"]',
            '[ext_resource type="Texture2D" path="res://sprites/missing.png" id="2_miss"]',
            '[ext_resource type="Script" path="../outside.gd" id="3_nonres"]',
            '[ext_resource type="Texture2D" path="res://../outside.png" id="4_trav"]',
            '[sub_resource type="BoxMesh" id="Sub_1"]',
            '[sub_resource type="BoxMesh" id="Sub_1"]',
        ]
        if os.name != "nt":
            bad_lines.append('[ext_resource type="Texture2D" path="res://sprites/escape.png" id="5_sym"]')
        bad_lines.extend(
            [
                '[node name="Root" type="Node2D"]',
                'script = ExtResource("99_dangling")',
                'mesh = SubResource("Sub_missing")',
            ]
        )
        bad_tscn.write_text("\n".join(bad_lines) + "\n", encoding="utf-8")

        p_bad = subprocess.run(
            [sys.executable, str(HYGIENE_SCRIPT), str(proj), "--profile", "godot", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_bad.returncode, 1, p_bad.stdout + p_bad.stderr)
        data = json.loads(p_bad.stdout)
        msgs = [f["message"] for f in data["findings"] if f["rule_id"] == "GAME-8"]
        self.assertTrue(any("Duplicate `[ext_resource]` id `1_dup`" in m for m in msgs), msgs)
        self.assertTrue(any("Duplicate `[sub_resource]` id `Sub_1`" in m for m in msgs), msgs)
        self.assertTrue(any("Missing or unreadable" in m and "missing.png" in m for m in msgs), msgs)
        self.assertTrue(any("Non-`res://`" in m and "../outside.gd" in m for m in msgs), msgs)
        self.assertTrue(any("Path traversal" in m for m in msgs), msgs)
        self.assertTrue(any("Dangling `ExtResource('99_dangling')`" in m for m in msgs), msgs)
        self.assertTrue(any("Dangling `SubResource('Sub_missing')`" in m for m in msgs), msgs)
        if os.name != "nt":
            self.assertTrue(any("symlink" in m.lower() and "escape.png" in m for m in msgs), msgs)


class TestADR0027Tier3AuditRemediationRegressions(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="adr0027_remed_")
        self.tmp = Path(self._tmp.name).resolve()

    def tearDown(self) -> None:
        # Ensure any chmod 000 test directories are restored before cleanup
        for p in sorted(self.tmp.rglob("*"), reverse=True):
            try:
                if p.is_dir() and not p.is_symlink():
                    p.chmod(0o700)
            except OSError:
                pass
        self._tmp.cleanup()

    def test_predicate_negative_controls_nan_thresholds_and_64_cell_autofit(self) -> None:
        state = {"mode": "playing", "score": 15, "flag": True, "player": {"hp": 80}}
        # Negative outcomes & exact equality boundaries for every operator + missing fields
        self.assertFalse(gc.evaluate_state_predicate(state, {"field": "mode", "op": "ne", "value": "playing"}))
        self.assertFalse(gc.evaluate_state_predicate(state, {"field": "score", "op": "gt", "value": 15}))
        self.assertFalse(gc.evaluate_state_predicate(state, {"field": "score", "op": "lt", "value": 15}))
        self.assertFalse(gc.evaluate_state_predicate(state, {"field": "score", "op": "lte", "value": 14}))
        self.assertFalse(gc.evaluate_state_predicate(state, {"field": "mode", "op": "in", "value": ["title", "gameover"]}))
        self.assertFalse(gc.evaluate_state_predicate(state, {"field": "player.hp", "op": "exists", "value": False}))
        self.assertFalse(gc.evaluate_state_predicate(state, {"field": "player.mana", "op": "exists", "value": True}))
        self.assertFalse(gc.evaluate_state_predicate(state, {"field": "missing_key", "op": "ne", "value": "x"}))
        self.assertFalse(gc.evaluate_state_predicate(state, {"field": "missing_key", "op": "eq", "value": None}))
        self.assertFalse(gc.evaluate_state_predicate(state, {"field": "missing_key", "op": "in", "value": [None, "x"]}))
        # Recursive bool-safe equality rejects bool/int conflation inside nested lists/dicts
        self.assertFalse(gc.evaluate_state_predicate({"tags": [True]}, {"field": "tags", "op": "eq", "value": [1]}))
        self.assertFalse(gc.evaluate_state_predicate({"nested": {"a": True}}, {"field": "nested", "op": "eq", "value": {"a": 1}}))
        self.assertTrue(gc.evaluate_state_predicate({"tags": [True, 1]}, {"field": "tags", "op": "eq", "value": [True, 1]}))

        fdir = self.tmp / "frames"
        fdir.mkdir()
        gc.write_png_rgba(fdir / "ok.png", 24, 24, _make_patterned_rgba(24, 24, 1))
        # Terminal mode guard must reject non-terminal string modes ("playing", "title")
        for bad_mode in ("playing", "title"):
            res_tm = gc.evaluate_capture_bundle(
                {
                    "scenarios": [
                        {
                            "name": "gameover",
                            "frame": "ok.png",
                            "expect_terminal_mode": True,
                            "state": {"mode": bad_mode},
                        }
                    ]
                },
                frames_dir=fdir,
                required_scenarios=(),
            )
            self.assertFalse(res_tm["ok"], bad_mode)
            self.assertTrue(any(f["check"] == "unverifiedTerminalState" for f in res_tm["findings"]), bad_mode)

        # NaN CLI thresholds must fail closed (never silently bypass blocking gates)
        for kw in (
            {"max_frame_ms": float("nan")},
            {"min_luma_stddev": float("nan")},
            {"min_motion_mad": float("nan")},
        ):
            with self.assertRaises(ValueError):
                gc.evaluate_capture_bundle({"scenarios": []}, frames_dir=fdir, required_scenarios=(), **kw)

        # Non-last burst blankFrame + input_injected=False identical burst negative control
        gc.write_png_rgba(fdir / "black.png", 24, 24, bytearray([0, 0, 0, 255] * (24 * 24)))
        res_blank = gc.evaluate_capture_bundle(
            {
                "scenarios": [
                    {
                        "name": "burst_blank",
                        "frame": "ok.png",
                        "frames": ["black.png", "ok.png"],
                        "input_injected": False,
                    },
                    {
                        "name": "burst_static_no_input",
                        "frame": "ok.png",
                        "frames": ["ok.png", "ok.png"],
                        "input_injected": False,
                    },
                ]
            },
            frames_dir=fdir,
            required_scenarios=(),
        )
        blank_hits = [f for f in res_blank["findings"] if f["check"] == "blankFrame"]
        self.assertEqual(len(blank_hits), 1)
        self.assertEqual(blank_hits[0]["detail"]["frame_index"], 0)
        self.assertFalse(any(f["check"] == "frozenBurst" for f in res_blank["findings"]))

        # Frame dedup when `frame` matches `frames[0]` (not just `frames[-1]`) + >16 state_assertions rejected
        res_dedup = gc.evaluate_capture_bundle(
            {
                "scenarios": [
                    {
                        "name": "dedup_first",
                        "frame": "ok.png",
                        "frames": ["ok.png", "ok.png"],
                        "input_injected": False,
                    }
                ]
            },
            frames_dir=fdir,
            required_scenarios=(),
        )
        self.assertEqual(res_dedup["frames_decoded"], 2)
        with self.assertRaises(ValueError):
            gc.evaluate_capture_bundle(
                {"scenarios": [{"name": "sa_bomb", "state_assertions": [{"passed": True}] * 17}]},
                frames_dir=None,
                required_scenarios=(),
            )
        # Missing wait_until_met when wait_until declared & non-bool input_injected fail closed
        with self.assertRaises(ValueError):
            gc.evaluate_capture_bundle(
                {"scenarios": [{"name": "wu_missing", "wait_until": {"field": "score", "op": "gt", "value": 0}}]},
                frames_dir=None,
                required_scenarios=(),
            )
        with self.assertRaises(ValueError):
            gc.evaluate_capture_bundle(
                {"scenarios": [{"name": "bad_inj", "input_injected": "true"}]},
                frames_dir=None,
                required_scenarios=(),
            )

        # 64-cell dense Contact Sheet discriminates auto-fit tiers (19, 33, 64 cells; default 3x360x220 would overflow 4096)
        dense_dir = self.tmp / "dense64"
        dense_dir.mkdir()
        sc64 = []
        for i in range(8):
            burst = []
            for j in range(8):
                fn = f"s{i}_f{j}.png"
                gc.write_png_rgba(dense_dir / fn, 20, 20, _make_patterned_rgba(20, 20, i * 8 + j))
                burst.append(fn)
            sc64.append({"name": f"s{i}", "frame": burst[-1], "frames": burst, "input_injected": False})
        res64 = gc.evaluate_capture_bundle(
            {"scenarios": sc64},
            frames_dir=dense_dir,
            required_scenarios=(),
            sheet_out=self.tmp / "sheet64.png",
        )
        self.assertTrue(res64["ok"], res64)
        self.assertEqual(res64["frames_decoded"], 64)
        self.assertEqual(len(res64["contact_sheet"]["cells"]), 64)
        self.assertEqual(res64["contact_sheet"]["width"], 2010)
        self.assertEqual(res64["contact_sheet"]["height"], 1498)
        # 19-cell tier -> 4 cols x 320w (width = 10 + 4*330 = 1330); 33-cell tier -> 6 cols x 280w (width = 10 + 6*290 = 1750)
        res19 = gc.evaluate_capture_bundle(
            {"scenarios": [{"name": f"c{k}", "frame": "s0_f0.png"} for k in range(19)]},
            frames_dir=dense_dir,
            required_scenarios=(),
            sheet_out=self.tmp / "sheet19.png",
        )
        self.assertEqual(res19["contact_sheet"]["width"], 1330)
        res33 = gc.evaluate_capture_bundle(
            {"scenarios": [{"name": f"c{k}", "frame": "s0_f0.png"} for k in range(33)]},
            frames_dir=dense_dir,
            required_scenarios=(),
            sheet_out=self.tmp / "sheet33.png",
        )
        self.assertEqual(res33["contact_sheet"]["width"], 1750)

        # Text CLI mode prints [INFO] advisories (e.g. unmeasured_software_renderer)
        tel_sw = self.tmp / "tel_sw.json"
        tel_sw.write_text(
            json.dumps({"renderer": "SwiftShader", "software_renderer": True, "frame_time_p95_ms": 88.0, "scenarios": []}),
            encoding="utf-8",
        )
        p_txt = subprocess.run(
            [sys.executable, str(CAPTURE_SCRIPT), "evaluate", "--telemetry", str(tel_sw), "--require-scenarios", ""],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(p_txt.returncode, 0, p_txt.stdout + p_txt.stderr)
        self.assertIn("[INFO] frameBudget", p_txt.stdout)

        # Grandparent symlink rejected on standalone compose_contact_sheet
        if os.name != "nt":
            outside_sub = self.tmp / "ext_root" / "sub"
            outside_sub.mkdir(parents=True)
            gc.write_png_rgba(outside_sub / "secret.png", 16, 16, _make_patterned_rgba(16, 16, 2))
            sym_gp = self.tmp / "sym_gp"
            sym_gp.symlink_to(self.tmp / "ext_root")
            with self.assertRaises(ValueError):
                gc.compose_contact_sheet([("s", sym_gp / "sub" / "secret.png", True)], self.tmp / "bad_gp.png")

    def test_capture_web_all_actions_assertions_wait_until_exceptions_and_caps(self) -> None:
        # _probe_webgl_renderer: hardware GPU, None, and JS error dict
        class _ProbePage:
            def __init__(self, ret: Any) -> None:
                self._ret = ret

            def evaluate(self, _script: str) -> Any:
                return self._ret

        self.assertEqual(
            gc._probe_webgl_renderer(_ProbePage({"renderer": "ANGLE (NVIDIA, GeForce RTX 4080)", "error": None})),
            ("ANGLE (NVIDIA, GeForce RTX 4080)", False, None),
        )
        self.assertEqual(gc._probe_webgl_renderer(_ProbePage(None)), (None, False, None))
        self.assertEqual(
            gc._probe_webgl_renderer(_ProbePage({"renderer": None, "error": "ctx lost"})),
            (None, False, "ctx lost"),
        )

        # wait_until poll-iteration cap (>120 polls) and strict JSON NaN rejection
        with self.assertRaises(ValueError):
            gc._validate_web_scenario(
                {
                    "name": "poll_bomb",
                    "ticks": 0,
                    "wait_until": {"field": "score", "op": "eq", "value": 1, "max_ticks": 3600, "step_chunk": 1},
                },
                960,
                540,
            )
        with self.assertRaises(ValueError):
            gc._loads_strict_json('{"x": NaN}')

        web_dir = self.tmp / "web_game"
        web_dir.mkdir()
        (web_dir / "index.html").write_text("<html><body>game</body></html>", encoding="utf-8")

        class _FakePWError(Exception):
            pass

        def _make_fake_pw(
            *,
            launch_err: Optional[Exception] = None,
            fail_shot_exc: Optional[Exception] = None,
            fail_keyup_key: Optional[str] = None,
            state_fn: Any = None,
            renderer_ret: Any = None,
            events: Optional[List[str]] = None,
        ) -> Tuple[Any, Any]:
            ev = events if events is not None else []
            shot_counter = {"n": 0}
            held: List[str] = []

            class _KB:
                def down(self, k: str) -> None:
                    held.append(k)
                    ev.append(f"key_down:{k}")

                def up(self, k: str) -> None:
                    ev.append(f"key_up:{k}")
                    if fail_keyup_key == k:
                        raise _FakePWError(f"keyup failed on {k}")
                    if k in held:
                        held.remove(k)

                def press(self, k: str) -> None:
                    ev.append(f"key_press:{k}")

            class _Mouse:
                def click(self, x: float, y: float, button: str = "left") -> None:
                    ev.append(f"click:{x},{y},{button}")

                def move(self, x: float, y: float, steps: int = 1) -> None:
                    ev.append(f"move:{x},{y},{steps}")

                def down(self) -> None:
                    ev.append("mouse_down")

                def up(self) -> None:
                    ev.append("mouse_up")

                def wheel(self, dx: float, dy: float) -> None:
                    ev.append(f"wheel:{dx},{dy}")

            class _Touch:
                def tap(self, x: float, y: float) -> None:
                    ev.append(f"tap:{x},{y}")

            class _Page:
                def __init__(self) -> None:
                    self.keyboard = _KB()
                    self.mouse = _Mouse()
                    self.touchscreen = _Touch()
                    self.ticks = 0

                def on(self, _e: str, _cb: Any) -> None:
                    pass

                def goto(self, _u: str, **_kw: Any) -> None:
                    pass

                def wait_for_timeout(self, _ms: int) -> None:
                    pass

                def screenshot(self, path: str) -> None:
                    if fail_shot_exc is not None:
                        raise fail_shot_exc
                    shot_counter["n"] += 1
                    gc.write_png_rgba(Path(path), 24, 24, _make_patterned_rgba(24, 24, shot_counter["n"]))

                def evaluate(self, script: str, arg: Any = None) -> Any:
                    if "WEBGL_debug_renderer_info" in script:
                        return renderer_ret if renderer_ret is not None else {"renderer": "NVIDIA RTX 4080", "error": None}
                    if "__stepTick" in script:
                        self.ticks += int(arg or 0)
                        ev.append(f"step:{int(arg or 0)}")
                        return True
                    if "__gameDebugState" in script:
                        return state_fn(self.ticks) if state_fn else {"mode": "playing", "score": 5}
                    if "requestAnimationFrame" in script:
                        return [12.0] * 20
                    return None

            class _Ctx:
                def route(self, _p: str, _cb: Any) -> None:
                    pass

                def new_page(self) -> _Page:
                    return _Page()

            class _Browser:
                def new_context(self, **_kw: Any) -> _Ctx:
                    return _Ctx()

                def close(self) -> None:
                    ev.append("browser_close")

            class _Chrom:
                def launch(self, **_kw: Any) -> _Browser:
                    if launch_err is not None:
                        raise launch_err
                    return _Browser()

            class _SPW:
                def __enter__(self) -> Any:
                    return types.SimpleNamespace(chromium=_Chrom())

                def __exit__(self, *_a: Any) -> None:
                    pass

            pw_m = types.ModuleType("playwright")
            sync_m = types.ModuleType("playwright.sync_api")
            sync_m.sync_playwright = lambda: _SPW()  # type: ignore[attr-defined]
            sync_m.Error = _FakePWError  # type: ignore[attr-defined]
            return pw_m, sync_m

        # 1. All 9 actions + failing assert_state + expect_terminal_mode failing on "playing" + wait_until tick-0/timeout
        sc_all = self.tmp / "all_actions.json"
        sc_all.write_text(
            json.dumps(
                [
                    {
                        "name": "all_act",
                        "actions": [
                            {"type": "key_down", "key": "ArrowRight"},
                            {"type": "key_up", "key": "ArrowRight"},
                            {"type": "key_press", "key": "Space"},
                            {"type": "click", "x": 10, "y": 20, "button": "right"},
                            {"type": "move", "x": 30, "y": 40},
                            {"type": "drag", "from_x": 1, "from_y": 2, "to_x": 5, "to_y": 6, "steps": 3},
                            {"type": "wheel", "dx": 0, "dy": -60},
                            {"type": "tap", "x": 50, "y": 60},
                            {"type": "wait_ticks", "ticks": 2},
                        ],
                        "wait_until": {"field": "mode", "op": "eq", "value": "playing", "max_ticks": 20, "step_chunk": 5},
                        "assert_state": [{"field": "score", "op": "gte", "value": 999}],
                        "expect_terminal_mode": True,
                    },
                    {
                        "name": "legacy_timeout",
                        "keys": ["KeyA"],
                        "ticks": 2,
                        "wait_until": {"field": "score", "op": "gte", "value": 999, "max_ticks": 10, "step_chunk": 5},
                    },
                ]
            ),
            encoding="utf-8",
        )
        ev1: List[str] = []
        pw_m, sync_m = _make_fake_pw(events=ev1)
        out1 = self.tmp / "out_all"
        with mock.patch.dict(sys.modules, {"playwright": pw_m, "playwright.sync_api": sync_m}):
            rc1 = gc.main(["capture-web", "--entry", str(web_dir / "index.html"), "--out-dir", str(out1), "--scenarios", str(sc_all), "--json"])
        self.assertEqual(rc1, 1)
        for expected_ev in (
            "key_down:ArrowRight",
            "key_up:ArrowRight",
            "key_press:Space",
            "click:10.0,20.0,right",
            "move:30.0,40.0,1",
            "mouse_down",
            "move:5.0,6.0,3",
            "mouse_up",
            "wheel:0.0,-60.0",
            "tap:50.0,60.0",
            "key_down:KeyA",
            "key_up:KeyA",
        ):
            self.assertIn(expected_ev, ev1, ev1)
        tel1 = json.loads((out1 / "telemetry.json").read_text(encoding="utf-8"))
        self.assertFalse(tel1["software_renderer"])
        self.assertEqual(tel1["scenarios"][0]["wait_until_ticks"], 0)
        self.assertTrue(tel1["scenarios"][0]["wait_until_met"])
        self.assertEqual(tel1["scenarios"][0]["state_assertions"][0]["passed"], False)
        self.assertTrue(tel1["scenarios"][0]["expect_terminal_mode"])
        self.assertFalse(tel1["scenarios"][1]["wait_until_met"])
        self.assertEqual(tel1["scenarios"][1]["wait_until_ticks"], 10)

        # 2. Null __gameDebugState fast-fails wait_until at tick 0
        sc_null = self.tmp / "null_wu.json"
        sc_null.write_text(
            json.dumps([{"name": "null_s", "ticks": 0, "wait_until": {"field": "score", "op": "gt", "value": 0, "max_ticks": 30, "step_chunk": 5}}]),
            encoding="utf-8",
        )
        pw_m2, sync_m2 = _make_fake_pw(state_fn=lambda _t: None)
        out2 = self.tmp / "out_null"
        with mock.patch.dict(sys.modules, {"playwright": pw_m2, "playwright.sync_api": sync_m2}):
            rc2 = gc.main(["capture-web", "--entry", str(web_dir / "index.html"), "--out-dir", str(out2), "--scenarios", str(sc_null), "--json"])
        self.assertEqual(rc2, 1)
        tel2 = json.loads((out2 / "telemetry.json").read_text(encoding="utf-8"))
        self.assertEqual(tel2["scenarios"][0]["wait_until_ticks"], 0)
        self.assertFalse(tel2["scenarios"][0]["wait_until_met"])

        # 3. Screenshot PlaywrightError + failing keyboard.up on 1st key: still releases 2nd key, preserves primary error, exits 2 with JSON
        sc_err = self.tmp / "err_sc.json"
        sc_err.write_text(
            json.dumps([{"name": "held_err", "actions": [{"type": "key_down", "key": "ArrowRight"}, {"type": "key_down", "key": "Space"}]}]),
            encoding="utf-8",
        )
        ev3: List[str] = []
        pw_m3, sync_m3 = _make_fake_pw(
            fail_shot_exc=_FakePWError("primary_shot_crash"),
            fail_keyup_key="Space",
            events=ev3,
        )
        import io
        from contextlib import redirect_stdout

        buf3 = io.StringIO()
        with mock.patch.dict(sys.modules, {"playwright": pw_m3, "playwright.sync_api": sync_m3}), redirect_stdout(buf3):
            rc3 = gc.main(["capture-web", "--entry", str(web_dir / "index.html"), "--out-dir", str(self.tmp / "out_err"), "--scenarios", str(sc_err), "--json"])
        self.assertEqual(rc3, 2)
        self.assertIn("key_up:ArrowRight", ev3)
        payload3 = json.loads(buf3.getvalue())
        self.assertIn("primary_shot_crash", payload3["error"])

        # 4. Launch PlaywrightError -> BLOCKED exit 2 with valid JSON
        pw_m4, sync_m4 = _make_fake_pw(launch_err=_FakePWError("missing chromium"))
        buf4 = io.StringIO()
        with mock.patch.dict(sys.modules, {"playwright": pw_m4, "playwright.sync_api": sync_m4}), redirect_stdout(buf4):
            rc4 = gc.main(["capture-web", "--entry", str(web_dir / "index.html"), "--out-dir", str(self.tmp / "out_l"), "--scenarios", str(sc_err), "--json"])
        self.assertEqual(rc4, 2)
        self.assertTrue(json.loads(buf4.getvalue())["blocked"])

        # 5. Generated filename collision rejected (`run_f0` vs `run` burst_frames=2)
        sc_col = self.tmp / "col.json"
        sc_col.write_text(
            json.dumps([{"name": "run_f0", "ticks": 1}, {"name": "run", "ticks": 1, "burst_frames": 2}]),
            encoding="utf-8",
        )
        with mock.patch.dict(sys.modules, {"playwright": pw_m, "playwright.sync_api": sync_m}):
            rc_col = gc.main(["capture-web", "--entry", str(web_dir / "index.html"), "--out-dir", str(self.tmp / "out_c"), "--scenarios", str(sc_col), "--json"])
        self.assertEqual(rc_col, 2)

    def test_capture_godot_repeat_run_stale_cleanup_and_movie_edge_guards(self) -> None:
        if os.name == "nt":
            return
        proj = self.tmp / "gd_proj"
        proj.mkdir()
        (proj / "project.godot").write_text("[application]\n", encoding="utf-8")
        seed_dir = self.tmp / "seed"
        seed_dir.mkdir()
        for i in range(3):
            gc.write_png_rgba(seed_dir / f"s{i}.png", 20, 20, _make_patterned_rgba(20, 20, i + 1))

        def _mk_stub(name: str, body: str) -> Path:
            p = self.tmp / name
            p.write_text("#!/bin/sh\n" + body, encoding="utf-8")
            p.chmod(stat.S_IRWXU)
            return p

        stub_good = _mk_stub(
            "gd_good",
            'while [ "$#" -gt 0 ]; do if [ "$1" = "--write-movie" ]; then MDIR=$(dirname "$2"); shift 2; continue; fi; shift; done\n'
            f'cp "{seed_dir}/s0.png" "$MDIR/frame00000000.png"\n'
            f'cp "{seed_dir}/s1.png" "$MDIR/frame00000001.png"\n'
            'printf "RIFF" > "$MDIR/frame.wav"\nexit 0\n',
        )
        stub_empty = _mk_stub("gd_empty", "exit 0\n")
        stub_one = _mk_stub(
            "gd_one",
            'while [ "$#" -gt 0 ]; do if [ "$1" = "--write-movie" ]; then MDIR=$(dirname "$2"); shift 2; continue; fi; shift; done\n'
            f'cp "{seed_dir}/s0.png" "$MDIR/frame00000000.png"\nexit 0\n',
        )
        stub_badwav = _mk_stub(
            "gd_badwav",
            'while [ "$#" -gt 0 ]; do if [ "$1" = "--write-movie" ]; then MDIR=$(dirname "$2"); shift 2; continue; fi; shift; done\n'
            f'cp "{seed_dir}/s0.png" "$MDIR/frame00000000.png"\n'
            ': > "$MDIR/frame.wav"\nexit 0\n',
        )
        stub_lowerr = _mk_stub("gd_lowerr", 'echo "xvfb-run: error: display failed" >&2\nexit 1\n')
        stub_custom = _mk_stub(
            "gd_custom",
            'while [ "$#" -gt 0 ]; do if [ "$1" = "--capture-out" ]; then OUT="$2"; shift 2; continue; fi; shift; done\n'
            'mkdir -p "$OUT/frames"\n'
            f'cp "{seed_dir}/s0.png" "$OUT/frames/boot.png"\n'
            'printf \'{"engine":"godot4","scenarios":[{"name":"boot","frame":"boot.png"}]}\' > "$OUT/telemetry.json"\nexit 0\n',
        )

        env_disp = dict(os.environ, DISPLAY=":0")
        shared_out = self.tmp / "shared_out"

        # CRITICAL regression: Run 1 succeeds -> Run 2 empty in SAME --out-dir MUST fail emptyMovieCapture -> Run 3 smoke MUST NOT leak audio_capture_wav
        p1 = subprocess.run(
            [sys.executable, str(CAPTURE_SCRIPT), "capture-godot", "--godot-bin", str(stub_good), "--project", str(proj), "--out-dir", str(shared_out), "--mode", "movie", "--json"],
            env=env_disp, capture_output=True, text=True, check=False,
        )
        self.assertEqual(p1.returncode, 0, p1.stdout + p1.stderr)
        p2 = subprocess.run(
            [sys.executable, str(CAPTURE_SCRIPT), "capture-godot", "--godot-bin", str(stub_empty), "--project", str(proj), "--out-dir", str(shared_out), "--mode", "movie", "--json"],
            env=env_disp, capture_output=True, text=True, check=False,
        )
        self.assertEqual(p2.returncode, 1, p2.stdout + p2.stderr)
        self.assertTrue(any(f["check"] == "emptyMovieCapture" for f in json.loads(p2.stdout)["findings"]))
        p3 = subprocess.run(
            [sys.executable, str(CAPTURE_SCRIPT), "capture-godot", "--godot-bin", str(stub_empty), "--project", str(proj), "--out-dir", str(shared_out), "--mode", "smoke", "--allow-empty-smoke", "--json"],
            env=env_disp, capture_output=True, text=True, check=False,
        )
        self.assertEqual(p3.returncode, 0, p3.stdout + p3.stderr)
        self.assertNotIn("audio_capture_wav", json.loads(p3.stdout))
        self.assertEqual(json.loads((shared_out / "telemetry.json").read_text(encoding="utf-8"))["capture_mode"], "smoke")

        # 1-frame --expect-motion fails insufficientMotionFrames; --max-movie-frames 1 samples 1 frame cleanly
        p_one = subprocess.run(
            [sys.executable, str(CAPTURE_SCRIPT), "capture-godot", "--godot-bin", str(stub_one), "--project", str(proj), "--out-dir", str(self.tmp / "out_one"), "--mode", "movie", "--expect-motion", "--json"],
            env=env_disp, capture_output=True, text=True, check=False,
        )
        self.assertEqual(p_one.returncode, 1, p_one.stdout + p_one.stderr)
        self.assertTrue(any(f["check"] == "insufficientMotionFrames" for f in json.loads(p_one.stdout)["findings"]))
        p_max1 = subprocess.run(
            [sys.executable, str(CAPTURE_SCRIPT), "capture-godot", "--godot-bin", str(stub_good), "--project", str(proj), "--out-dir", str(self.tmp / "out_max1"), "--mode", "movie", "--max-movie-frames", "1", "--json"],
            env=env_disp, capture_output=True, text=True, check=False,
        )
        self.assertEqual(p_max1.returncode, 0, p_max1.stdout + p_max1.stderr)
        self.assertEqual(json.loads(p_max1.stdout)["frames_decoded"], 1)

        # 0-byte frame.wav fails corruptAudioCapture
        p_wav = subprocess.run(
            [sys.executable, str(CAPTURE_SCRIPT), "capture-godot", "--godot-bin", str(stub_badwav), "--project", str(proj), "--out-dir", str(self.tmp / "out_wav"), "--mode", "movie", "--json"],
            env=env_disp, capture_output=True, text=True, check=False,
        )
        self.assertEqual(p_wav.returncode, 1, p_wav.stdout + p_wav.stderr)
        self.assertTrue(any(f["check"] == "corruptAudioCapture" for f in json.loads(p_wav.stdout)["findings"]))

        # Custom telemetry preserved + --require-scenarios enforces missingScenario
        p_cust = subprocess.run(
            [sys.executable, str(CAPTURE_SCRIPT), "capture-godot", "--godot-bin", str(stub_custom), "--project", str(proj), "--out-dir", str(self.tmp / "out_cust"), "--mode", "movie", "--require-scenarios", "boot,gameover", "--json"],
            env=env_disp, capture_output=True, text=True, check=False,
        )
        self.assertEqual(p_cust.returncode, 1, p_cust.stdout + p_cust.stderr)
        cust_res = json.loads(p_cust.stdout)
        self.assertEqual(cust_res["scenarios_evaluated"], 1)
        self.assertTrue(any(f["check"] == "missingScenario" and f["scenario"] == "gameover" for f in cust_res["findings"]))

        # Lowercase stderr captured on non-zero exit
        p_err = subprocess.run(
            [sys.executable, str(CAPTURE_SCRIPT), "capture-godot", "--godot-bin", str(stub_lowerr), "--project", str(proj), "--out-dir", str(self.tmp / "out_lowerr"), "--mode", "smoke", "--allow-empty-smoke", "--json"],
            env=env_disp, capture_output=True, text=True, check=False,
        )
        self.assertEqual(p_err.returncode, 1)
        tel_err = json.loads((self.tmp / "out_lowerr" / "telemetry.json").read_text(encoding="utf-8"))
        self.assertTrue(any("display failed" in ln for ln in tel_err["console_errors"]), tel_err)

    def test_capture_godot_security_symlinks_trusted_path_xvfb_and_godot_bin(self) -> None:
        if os.name == "nt":
            return
        # 1. _find_trusted_binary rejects 0o1777 sticky world-writable PATH directory
        ww_dir = self.tmp / "ww_bin"
        ww_dir.mkdir()
        fake_bin = ww_dir / "xvfb-run"
        fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_bin.chmod(0o755)
        ww_dir.chmod(0o1777)
        with mock.patch.dict(os.environ, {"PATH": str(ww_dir)}):
            self.assertIsNone(gc._find_trusted_binary(("xvfb-run",)))

        proj = self.tmp / "gd_sec"
        proj.mkdir()
        (proj / "project.godot").write_text("[application]\n", encoding="utf-8")
        env_disp = dict(os.environ, DISPLAY=":0")

        # 2. Post-Godot symlinked movie/ dir -> outside_dir containing frame.wav MUST fail exit 2
        outside = self.tmp / "outside_dir"
        outside.mkdir()
        (outside / "frame.wav").write_bytes(b"RIFF1234")
        stub_swap = self.tmp / "gd_swap"
        stub_swap.write_text(
            "#!/bin/sh\n"
            'while [ "$#" -gt 0 ]; do if [ "$1" = "--capture-out" ]; then OUT="$2"; shift 2; continue; fi; shift; done\n'
            'rmdir "$OUT/movie"\n'
            f'ln -s "{outside}" "$OUT/movie"\nexit 0\n',
            encoding="utf-8",
        )
        stub_swap.chmod(0o700)
        p_swap = subprocess.run(
            [sys.executable, str(CAPTURE_SCRIPT), "capture-godot", "--godot-bin", str(stub_swap), "--project", str(proj), "--out-dir", str(self.tmp / "out_swap"), "--mode", "movie", "--json"],
            env=env_disp, capture_output=True, text=True, check=False,
        )
        self.assertEqual(p_swap.returncode, 2, p_swap.stdout + p_swap.stderr)

        # 3. Stale symlink in movie/ rejected pre-run
        out_stale_sym = self.tmp / "out_stale_sym"
        (out_stale_sym / "movie").mkdir(parents=True)
        (out_stale_sym / "movie" / "frame00000001.png").symlink_to(outside / "frame.wav")
        stub_noop = self.tmp / "gd_noop"
        stub_noop.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        stub_noop.chmod(0o700)
        p_ss = subprocess.run(
            [sys.executable, str(CAPTURE_SCRIPT), "capture-godot", "--godot-bin", str(stub_noop), "--project", str(proj), "--out-dir", str(out_stale_sym), "--mode", "movie", "--json"],
            env=env_disp, capture_output=True, text=True, check=False,
        )
        self.assertEqual(p_ss.returncode, 2, p_ss.stdout + p_ss.stderr)

        # 4. Positive xvfb-run -a -- wrapping on displayless Linux + --use-xvfb non-Linux guard
        safe_bin = self.tmp / "safe_bin"
        safe_bin.mkdir(mode=0o700)
        xvfb_log = self.tmp / "xvfb_args.txt"
        xvfb_stub = safe_bin / "xvfb-run"
        xvfb_stub.write_text(
            "#!/bin/sh\n"
            f'printf "%s\\n" "$@" > "{xvfb_log}"\n'
            "exit 0\n",
            encoding="utf-8",
        )
        xvfb_stub.chmod(0o700)
        env_nodisp = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY")}
        env_nodisp["PATH"] = str(safe_bin)
        xvfb_argv = [
            "capture-godot",
            "--godot-bin",
            str(stub_noop),
            "--project",
            str(proj),
            "--out-dir",
            str(self.tmp / "out_xvfb"),
            "--mode",
            "movie",
            "--json",
        ]
        if sys.platform.startswith("linux"):
            subprocess.run(
                [sys.executable, str(CAPTURE_SCRIPT), *xvfb_argv],
                env=env_nodisp,
                capture_output=True,
                text=True,
                check=False,
            )
        else:
            with (
                mock.patch.object(sys, "platform", "linux"),
                mock.patch.dict(os.environ, env_nodisp, clear=True),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                gc.main(xvfb_argv)
        xv_args = xvfb_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(xv_args[:3], ["-a", "--", str(stub_noop)])

        # --use-xvfb rejected on non-Linux
        with mock.patch.object(sys, "platform", "darwin"):
            rc_mac = gc.main(
                ["capture-godot", "--godot-bin", str(stub_noop), "--project", str(proj), "--out-dir", str(self.tmp / "out_mac"), "--mode", "movie", "--use-xvfb", "--json"]
            )
        self.assertEqual(rc_mac, 2)

        # --timeout -1 rejected
        rc_to = gc.main(
            ["capture-godot", "--godot-bin", str(stub_noop), "--project", str(proj), "--out-dir", str(self.tmp / "out_to"), "--mode", "smoke", "--timeout", "-1", "--json"]
        )
        self.assertEqual(rc_to, 2)

    def test_check_game_hygiene_game8_tres_root_brackets_empty_refs_and_eacces(self) -> None:
        proj = self.tmp / "gd_tres"
        (proj / "sprites" / "ui[1]").mkdir(parents=True)
        (proj / "locked_dir").mkdir(parents=True)
        (proj / "sprites" / "ok.png").write_bytes(b"png")
        (proj / "locked_dir" / "secret.png").write_bytes(b"png")

        # Clean .tres scanned via explicit --root (no project.godot present)
        clean_tres = proj / "hero.tres"
        clean_tres.write_text(
            '[gd_resource type="SpriteFrames" format=3]\n'
            '[ext_resource type="Texture2D" path="res://sprites/ok.png" id="1_ok"] ; trailing comment\n'
            'texture = ExtResource("1_ok")\n',
            encoding="utf-8",
        )
        p_ok = subprocess.run(
            [sys.executable, str(HYGIENE_SCRIPT), str(clean_tres), "--profile", "godot", "--root", str(proj), "--json"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)

        # Planted .tres defects: missing id/path, malformed res://, whitespace-padded path, `]` in path, empty ExtResource/SubResource, ignore attempt
        bad_tres = proj / "bad.tres"
        bad_tres.write_text(
            '[gd_resource type="SpriteFrames" format=3]\n'
            '[ext_resource type="Texture2D" path="res://sprites/ok.png"] ; game-hygiene-ignore: GAME-8 (try bypass)\n'
            '[ext_resource type="Texture2D" id="no_path"]\n'
            '[ext_resource type="Texture2D" path="res:///abs.png" id="2_abs"]\n'
            '[ext_resource type="Texture2D" path="res://sprites/ok.png " id="3_ws"]\n'
            '[ext_resource type="Texture2D" path="res://sprites/ui[1]/missing.png" id="4_brk"] ; comment\n'
            'a = ExtResource("")\n'
            'b = SubResource("")\n'
            'c = ExtResource()\n',
            encoding="utf-8",
        )
        p_bad = subprocess.run(
            [sys.executable, str(HYGIENE_SCRIPT), str(bad_tres), "--profile", "godot", "--root", str(proj), "--json"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(p_bad.returncode, 1, p_bad.stdout + p_bad.stderr)
        msgs = [f["message"] for f in json.loads(p_bad.stdout)["findings"] if f["rule_id"] == "GAME-8"]
        self.assertTrue(any("missing an `id`" in m for m in msgs), msgs)
        self.assertTrue(any("missing a `path`" in m for m in msgs), msgs)
        self.assertTrue(any("abs.png" in m for m in msgs), msgs)
        self.assertTrue(any("ok.png " in m for m in msgs), msgs)
        self.assertTrue(any("ui[1]/missing.png" in m for m in msgs), msgs)
        self.assertTrue(sum("Dangling `ExtResource" in m for m in msgs) >= 2, msgs)
        self.assertTrue(any("Dangling `SubResource" in m for m in msgs), msgs)

        # Unreadable asset directory (chmod 000 on POSIX, non-root) -> structured GAME-8 finding (no traceback crash)
        if os.name != "nt" and os.geteuid() != 0:
            locked = proj / "locked_dir"
            locked.chmod(0o000)
            try:
                eacces_tscn = proj / "eacces.tscn"
                eacces_tscn.write_text(
                    '[gd_scene format=3]\n'
                    '[ext_resource type="Texture2D" path="res://locked_dir/secret.png" id="1"]\n',
                    encoding="utf-8",
                )
                p_ea = subprocess.run(
                    [sys.executable, str(HYGIENE_SCRIPT), str(eacces_tscn), "--profile", "godot", "--root", str(proj), "--json"],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(p_ea.returncode, 1, p_ea.stdout + p_ea.stderr)
                ea_data = json.loads(p_ea.stdout)
                self.assertTrue(any(f["rule_id"] == "GAME-8" for f in ea_data["findings"]), ea_data)
            finally:
                locked.chmod(0o700)

        # Directory scan confines project.godot lookup to base_root (no parent-dir existence probe)
        outer = self.tmp / "outer_parent"
        sub_untrusted = outer / "untrusted_sub"
        sub_untrusted.mkdir(parents=True)
        (outer / "project.godot").write_text("[application]\n", encoding="utf-8")
        (outer / "secret.txt").write_text("top-secret", encoding="utf-8")
        evil_tscn = sub_untrusted / "evil.tscn"
        evil_tscn.write_text(
            '[gd_scene format=3]\n[ext_resource type="Resource" path="res://secret.txt" id="1"]\n',
            encoding="utf-8",
        )
        p_dir_scan = subprocess.run(
            [sys.executable, str(HYGIENE_SCRIPT), str(sub_untrusted), "--profile", "godot", "--json"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(p_dir_scan.returncode, 1, p_dir_scan.stdout + p_dir_scan.stderr)
        self.assertTrue(any("secret.txt" in f["message"] for f in json.loads(p_dir_scan.stdout)["findings"]))


if __name__ == "__main__":
    unittest.main()
