#!/usr/bin/env python3
"""
Hermetic tests for ADR-0024 Window 2/3:
  - AC-4: check_ui_matrix.py rendered pixel contrast + EXTENDED_CHECK_NAMES / ALL_CHECK_NAMES
  - AC-5: 5 Porter emitters DESIGN.md frontmatter strip via skill_body(), canonical DESIGN.md
          frontmatter + Browser Surfaces, and scripts/meta_audit.py Pass 6 validation
  - AC-6: ui-refinery playbooks (harden, document, critique-rubric, steering), SKILL.md semantic
          rules & Verdict Pass, .harness/token_budget.json sync, and guard/doctor.py non-global
          workspace DESIGN.md staleness diagnostics
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import re
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
for _p in (str(TESTS_DIR), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import hermetic  # noqa: E402, F401  # must precede repository imports per ADR-0010

MATRIX_SCRIPT = REPO_ROOT / "skills" / "ui-refinery" / "scripts" / "check_ui_matrix.py"
SLOP_SCRIPT = REPO_ROOT / "skills" / "ui-refinery" / "scripts" / "check_ui_slop.py"


def _load_script_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestAdr0024W2VisualMatrix(unittest.TestCase):
    """AC-4: check_ui_matrix.py extended checks and pure-Python pixel contrast evaluator."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_script_module("_test_adr0024_check_ui_matrix", MATRIX_SCRIPT)

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="plumbwork_adr0024_w2_matrix_")
        self.tmp = Path(self._td.name).resolve()

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_check_names_contract_and_matrix_finding_validation(self) -> None:
        self.assertEqual(len(self.mod.CHECK_NAMES), 11)
        self.assertEqual(
            self.mod.EXTENDED_CHECK_NAMES,
            (
                "pixelContrast",
                "contentHiddenAtRest",
                "textOcclusion",
                "grayOnColor",
                "headingRhythm",
                "lineLength",
            ),
        )
        self.assertEqual(self.mod.ALL_CHECK_NAMES, self.mod.CHECK_NAMES + self.mod.EXTENDED_CHECK_NAMES)
        for chk in self.mod.ALL_CHECK_NAMES:
            f = self.mod.MatrixFinding("desktop-1440x900", chk, "weak", "body", "ok")
            self.assertEqual(f.check, chk)
        with self.assertRaises(ValueError):
            self.mod.MatrixFinding("desktop-1440x900", "nonExistentCheck", "weak", "body", "bad")

    def test_wcag_contrast_and_pixel_diff_handles_aa_fringe_gradients_and_large_text(self) -> None:
        self.assertAlmostEqual(self.mod.compute_wcag_contrast_ratio((0, 0, 0), (255, 255, 255)), 21.0, places=2)
        self.assertAlmostEqual(self.mod.compute_wcag_contrast_ratio((255, 255, 255), (37, 99, 235)), 5.17, places=2)
        self.assertTrue(self.mod.is_wcag_large_text(24.0, 400))
        self.assertTrue(self.mod.is_wcag_large_text(18.67, 700))
        self.assertFalse(self.mod.is_wcag_large_text(18.67, 400))
        self.assertFalse(self.mod.is_wcag_large_text(16.0, 700))

        # 1. Black text on white WITH gray anti-aliased edge pixels must PASS (~21.0:1, zero AA false positive)
        vis_aa = [(0, 0, 0)] * 8 + [(128, 128, 128)] * 12 + [(255, 255, 255)] * 10
        hid_aa = [(255, 255, 255)] * 30
        res_aa = self.mod.evaluate_pixel_contrast_diff(vis_aa, hid_aa, font_size_px=16.0, font_weight=400)
        self.assertIsNotNone(res_aa)
        self.assertTrue(res_aa["passed"], res_aa)
        self.assertAlmostEqual(res_aa["ratio"], 21.0, places=1)

        # 2. White text over dark-to-light gradient must FAIL on the light tail despite dark side having delta 255
        vis_grad = [(255, 255, 255)] * 20
        hid_grad = [(0, 0, 0)] * 14 + [(238, 238, 238)] * 6
        res_grad = self.mod.evaluate_pixel_contrast_diff(vis_grad, hid_grad, font_size_px=16.0, font_weight=400)
        self.assertIsNotNone(res_grad)
        self.assertFalse(res_grad["passed"], res_grad)
        self.assertLess(res_grad["ratio"], 2.0)

        # 3. Large text (3.5:1) passes >= 3.0 while normal text (same pixels) fails < 4.5
        # #767676 on #FFFFFF is 4.54:1; #8A8A8A on #FFFFFF is 3.46:1
        vis_mid = [(138, 138, 138)] * 10
        hid_mid = [(255, 255, 255)] * 10
        res_large = self.mod.evaluate_pixel_contrast_diff(vis_mid, hid_mid, font_size_px=24.0, font_weight=400)
        res_norm = self.mod.evaluate_pixel_contrast_diff(vis_mid, hid_mid, font_size_px=16.0, font_weight=400)
        self.assertIsNotNone(res_large)
        self.assertIsNotNone(res_norm)
        self.assertTrue(res_large["passed"], res_large)
        self.assertFalse(res_norm["passed"], res_norm)

        # 4. Sub-threshold / near-invisible text (< channel_delta=10, e.g. #FFFFFF on #F8FAFC delta 7)
        # MUST fail closed (passed=False, changed_pixels=0) rather than silently passing
        vis_inv = [(255, 255, 255)] * 10
        hid_inv = [(248, 250, 252)] * 10
        res_inv = self.mod.evaluate_pixel_contrast_diff(vis_inv, hid_inv)
        self.assertIsNotNone(res_inv)
        self.assertFalse(res_inv["passed"], res_inv)
        self.assertEqual(res_inv["changed_pixels"], 0)
        self.assertLess(res_inv["ratio"], 1.2)
        self.assertIsNone(self.mod.evaluate_pixel_contrast_diff([], []))

        # 5. < 10 pixels uses worst_idx=0 (min), while 20 pixels with 1 stray outlier uses 10th percentile (idx=2)
        vis_small = [(255, 255, 255)] * 5
        hid_small = [(0, 0, 0)] * 4 + [(238, 238, 238)] * 1
        res_small = self.mod.evaluate_pixel_contrast_diff(vis_small, hid_small)
        self.assertIsNotNone(res_small)
        self.assertFalse(res_small["passed"], res_small)

        vis_out = [(255, 255, 255)] * 20
        hid_out = [(0, 0, 0)] * 19 + [(238, 238, 238)] * 1
        res_out = self.mod.evaluate_pixel_contrast_diff(vis_out, hid_out)
        self.assertIsNotNone(res_out)
        self.assertTrue(res_out["passed"], res_out)

    def test_gray_on_color_classifier_avoids_slate_neutral_false_positives(self) -> None:
        self.assertTrue(self.mod.is_gray_on_color((113, 113, 122), (37, 99, 235)))   # #71717A on #2563EB
        self.assertTrue(self.mod.is_gray_on_color((107, 114, 128), (191, 219, 254)))  # #6B7280 on #BFDBFE
        # Negative controls: white/black on color, chromatic mid-tone fg on chromatic bg, and neutral slate/zinc surfaces
        self.assertFalse(self.mod.is_gray_on_color((255, 255, 255), (37, 99, 235)))
        self.assertFalse(self.mod.is_gray_on_color((9, 9, 11), (59, 130, 246)))
        self.assertFalse(self.mod.is_gray_on_color((220, 38, 38), (37, 99, 235)))      # chromatic fg (chroma > 0.10)
        self.assertFalse(self.mod.is_gray_on_color((100, 116, 139), (226, 232, 240)))  # #64748B on #E2E8F0
        self.assertFalse(self.mod.is_gray_on_color((71, 85, 105), (248, 250, 252)))    # #475569 on #F8FAFC

    def test_all_6_extended_checks_in_snapshot_evaluator_and_cli(self) -> None:
        clean_snap = {
            "viewport": "desktop-1440x900",
            "touch": False,
            "viewportWidth": 1440,
            "viewportHeight": 900,
            "scrollWidth": 1440,
            "textLen": 400,
            "visibleMediaCount": 1,
            "pixelContrast": [
                {"sel": "h1.ok", "ratio": 17.85, "fontSize": 48, "fontWeight": 700},
                {
                    "sel": "p.ok",
                    "visiblePixels": [(15, 23, 42)] * 10,
                    "hiddenPixels": [(255, 255, 255)] * 10,
                    "fontSize": 16,
                    "fontWeight": 400,
                },
            ],
            "contentHiddenAtRest": [{"sel": "section.visible", "opacity": 1.0, "textLen": 50, "inViewport": True}],
            "textOcclusion": [{"sel": "p.clear", "occludedBy": ""}],
            "grayOnColor": [{"sel": "span.disabled", "fg": "#64748B", "bg": "#E2E8F0"}],
            "headingRhythm": [{"sel": "h2.good", "gapBefore": 32, "gapAfter": 12}],
            "lineLength": [{"sel": "p.prose", "charsPerLine": 72}],
        }
        clean_rep = self.mod.evaluate_matrix_report([clean_snap], fail_on="weak")
        self.assertTrue(clean_rep["ok"], clean_rep)
        self.assertEqual(clean_rep["counts"], {"broken": 0, "weak": 0})

        seeded_snap = {
            "viewport": "desktop-1440x900",
            "touch": False,
            "viewportWidth": 1440,
            "viewportHeight": 900,
            "scrollWidth": 1440,
            "textLen": 400,
            "visibleMediaCount": 1,
            "pixelContrast": [
                {
                    "sel": "h2.grad-fail",
                    "visiblePixels": [(153, 153, 153)] * 12,
                    "hiddenPixels": [(187, 187, 187)] * 12,
                    "fontSize": 16,
                    "fontWeight": 400,
                },
                {"sel": "p.ratio-fail", "ratio": 2.1, "fontSize": 16, "fontWeight": 400},
            ],
            "contentHiddenAtRest": [
                {"sel": "section.hero-stuck", "opacity": 0.0, "textLen": 95, "inViewport": True},
                {"sel": "section.below-fold", "opacity": 0.0, "textLen": 80, "inViewport": False},
            ],
            "textOcclusion": [{"sel": "a.nav-item", "occludedBy": "div.sticky-banner"}],
            "grayOnColor": [{"sel": "span.badge", "fg": "#71717A", "bg": "#2563EB"}],
            "headingRhythm": [{"sel": "h2.inverted", "gapBefore": 8, "gapAfter": 32}],
            "lineLength": [{"sel": "p.wide-copy", "width": 1100, "fontSize": 16, "textLen": 320}],
        }
        rep = self.mod.evaluate_matrix_report([seeded_snap], fail_on="broken")
        self.assertFalse(rep["ok"])
        found_checks = {item["check"] for item in rep["findings"]}
        self.assertEqual(found_checks, set(self.mod.EXTENDED_CHECK_NAMES))
        # broken: 2 pixelContrast + 1 inViewport contentHiddenAtRest + 1 textOcclusion = 4
        # weak: 1 below-fold contentHiddenAtRest + 1 grayOnColor + 1 headingRhythm + 1 lineLength = 4
        self.assertEqual(rep["counts"], {"broken": 4, "weak": 4})
        pinned_tuples = {(f["selector"], f["check"], f["severity"]) for f in rep["findings"]}
        self.assertEqual(
            pinned_tuples,
            {
                ("h2.grad-fail", "pixelContrast", "broken"),
                ("p.ratio-fail", "pixelContrast", "broken"),
                ("section.hero-stuck", "contentHiddenAtRest", "broken"),
                ("section.below-fold", "contentHiddenAtRest", "weak"),
                ("a.nav-item", "textOcclusion", "broken"),
                ("span.badge", "grayOnColor", "weak"),
                ("h2.inverted", "headingRhythm", "weak"),
                ("p.wide-copy", "lineLength", "weak"),
            },
        )

        # CLI --max-line-chars gates weak lineLength cleanly
        weak_line_snap = dict(clean_snap)
        weak_line_snap["lineLength"] = [{"sel": "p.medium", "charsPerLine": 80}]
        snap_path = self.tmp / "line_snap.json"
        snap_path.write_bytes((json.dumps([weak_line_snap]) + "\n").encode("utf-8"))
        buf_pass = io.StringIO()
        with contextlib.redirect_stdout(buf_pass):
            rc_pass = self.mod.main(["--from-json", str(snap_path), "--fail-on", "weak", "--max-line-chars", "85", "--json"])
        self.assertEqual(rc_pass, 0, buf_pass.getvalue())
        buf_fail = io.StringIO()
        with contextlib.redirect_stdout(buf_fail):
            rc_fail = self.mod.main(["--from-json", str(snap_path), "--fail-on", "weak", "--max-line-chars", "75", "--json"])
        self.assertEqual(rc_fail, 1, buf_fail.getvalue())
        self.assertEqual(json.loads(buf_fail.getvalue())["findings"][0]["check"], "lineLength")

    def test_stubbed_playwright_pixel_contrast_toggle_and_finally_restore(self) -> None:
        import base64

        html = self.tmp / "page.html"
        html.write_bytes(b"<!doctype html><html><body><p>Test</p></body></html>\n")
        events: list[str] = []
        captured_args: dict[str, object] = {}
        vis_bytes = b"\x89PNG\r\n\x1a\nVIS-DATA"
        hid_bytes = b"\x89PNG\r\n\x1a\nHID-DATA"
        fail_mode = {"second_timeout": False, "restore_boom": False}

        class _FakeTimeoutError(Exception):
            pass

        class _ShotPage:
            def __init__(self, is_scratch: bool = False) -> None:
                self._shot_n = 0
                self._is_scratch = is_scratch

            def on(self, _ev, _cb):
                pass

            def goto(self, _url, **_kw):
                pass

            def wait_for_timeout(self, _ms):
                pass

            def close(self):
                events.append("scratch:close" if self._is_scratch else "page:close")

            def screenshot(self, **kw):
                self._shot_n += 1
                events.append(f"screenshot:{self._shot_n}:timeout={kw.get('timeout')}")
                if fail_mode["second_timeout"] and self._shot_n == 2:
                    raise _FakeTimeoutError("screenshot timed out")
                return vis_bytes if self._shot_n == 1 else hid_bytes

            def evaluate(self, js, arg=None):
                if js is self.mod_ref.JS_COLLECT_SNAPSHOT:
                    captured_args["collect"] = dict(arg)
                    events.append("collect")
                    return {
                        "viewportWidth": 390,
                        "viewportHeight": 844,
                        "scrollWidth": 390,
                        "textLen": 20,
                        "visibleMediaCount": 0,
                        "viewportMeta": "width=device-width",
                        "pixelContrastCandidates": [
                            {"sel": "p", "x": 0, "y": 0, "width": 50, "height": 20, "fontSize": 16, "fontWeight": 400}
                        ],
                    }
                if js is self.mod_ref.JS_TOGGLE_PIXEL_CONTRAST_TEXT:
                    events.append(f"toggle:{arg}")
                    if arg is False and fail_mode["restore_boom"]:
                        raise RuntimeError("page closed during restore")
                    return None
                if js is self.mod_ref.JS_MEASURE_PIXEL_CONTRAST_FROM_PNGS:
                    captured_args["measure"] = dict(arg)
                    captured_args["measure_on_scratch"] = self._is_scratch
                    events.append(f"measure:delta={arg['channelDelta']}")
                    return [{"sel": "p", "ratio": 2.0, "fontSize": 16, "fontWeight": 400}]
                raise AssertionError(f"Unexpected evaluate call: {js[:40]}")

        _ShotPage.mod_ref = self.mod

        class _Ctx:
            def __init__(self) -> None:
                self._pages = 0

            def route(self, _p, _cb):
                pass

            def route_web_socket(self, _p, _cb):
                pass

            def new_page(self):
                self._pages += 1
                return _ShotPage(is_scratch=self._pages > 1)

            def close(self):
                pass

        class _Browser:
            def new_context(self, **_kw):
                return _Ctx()

            def close(self):
                pass

        class _PW:
            def __enter__(self):
                return type("P", (), {"chromium": type("C", (), {"launch": lambda *_a, **_k: _Browser()})()})()

            def __exit__(self, *_a):
                pass

        fake_pw = types.ModuleType("playwright")
        fake_sync = types.ModuleType("playwright.sync_api")
        fake_sync.sync_playwright = lambda: _PW()  # type: ignore[attr-defined]

        with mock.patch.dict(sys.modules, {"playwright": fake_pw, "playwright.sync_api": fake_sync}):
            snaps = self.mod.capture_playwright_matrix(
                str(html),
                viewports=[{"name": "mobile", "width": 390, "height": 844, "touch": True}],
                timeout_ms=4321,
                max_line_chars=70,
                pixel_contrast_delta=12,
            )
            self.assertEqual(
                events,
                [
                    "collect",
                    "screenshot:1:timeout=4321",
                    "toggle:True",
                    "screenshot:2:timeout=4321",
                    "toggle:False",
                    "measure:delta=12",
                    "scratch:close",
                ],
            )
            self.assertTrue(captured_args["measure_on_scratch"])
            self.assertEqual(captured_args["collect"]["maxLineChars"], 70)
            self.assertEqual(captured_args["measure"]["visB64"], base64.b64encode(vis_bytes).decode("ascii"))
            self.assertEqual(captured_args["measure"]["hidB64"], base64.b64encode(hid_bytes).decode("ascii"))
            self.assertEqual(captured_args["measure"]["viewportWidth"], 390)
            rep = self.mod.evaluate_matrix_report(snaps, fail_on="broken")
            self.assertFalse(rep["ok"])
            self.assertEqual(rep["findings"][0]["check"], "pixelContrast")

            # Primary TimeoutError on hid_png must NOT be masked when finally restore also throws
            events.clear()
            fail_mode["second_timeout"] = True
            fail_mode["restore_boom"] = True
            with self.assertRaises(self.mod.MatrixError) as exc_ctx:
                self.mod.capture_playwright_matrix(
                    str(html), viewports=[{"name": "mobile", "width": 390, "height": 844, "touch": True}], timeout_ms=4321
                )
            self.assertEqual(exc_ctx.exception.code, "NAVIGATION_TIMEOUT")
            self.assertEqual(
                events,
                ["collect", "screenshot:1:timeout=4321", "toggle:True", "screenshot:2:timeout=4321", "toggle:False"],
            )

    def test_w2_auditor_matrix_security_nan_inf_caps_and_mutation_boundaries(self) -> None:
        # 1. ratio=3.5 and pixel diff large-text & custom delta forwarding through evaluate_matrix_report
        base_ok = {"viewport": "vp", "viewportWidth": 1440, "viewportHeight": 900, "textLen": 100}
        # 3.5:1 fails at 16px/400, passes at 24px/400 and 18.67px/"bold"
        rep_norm = self.mod.evaluate_matrix_report(
            [{**base_ok, "pixelContrast": [{"sel": "p", "ratio": 3.5, "fontSize": 16, "fontWeight": 400}]}]
        )
        rep_large = self.mod.evaluate_matrix_report(
            [{**base_ok, "pixelContrast": [{"sel": "h1", "ratio": 3.5, "fontSize": 24, "fontWeight": "normal"}]}]
        )
        rep_bold = self.mod.evaluate_matrix_report(
            [{**base_ok, "pixelContrast": [{"sel": "h2", "ratio": 3.5, "fontSize": 18.67, "fontWeight": "bold"}]}]
        )
        self.assertFalse(rep_norm["ok"])
        self.assertTrue(rep_large["ok"], rep_large)
        self.assertTrue(rep_bold["ok"], rep_bold)

        # pixel_contrast_delta forwarded through evaluate_matrix_report: #8A8A8A (138) on #FFFFFF (255) = 3.46:1
        px_item = {
            "sel": "h2",
            "visiblePixels": [(138, 138, 138)] * 10,
            "hiddenPixels": [(255, 255, 255)] * 10,
            "fontSize": 18.67,
            "fontWeight": "700",
        }
        self.assertTrue(self.mod.evaluate_matrix_report([{**base_ok, "pixelContrast": [px_item]}])["ok"])
        px_norm = dict(px_item, fontSize=16, fontWeight=True)  # bool fontWeight -> 400 -> requires 4.5 -> FAIL
        self.assertFalse(self.mod.evaluate_matrix_report([{**base_ok, "pixelContrast": [px_norm]}])["ok"])

        # 2. _parse_rgb_color formats ([r,g,b], #RGB, rgba(), out-of-range, inf) and grayOnColor list input
        self.assertEqual(self.mod._parse_rgb_color("#abc"), (170, 187, 204))
        self.assertEqual(self.mod._parse_rgb_color("rgba(113, 113, 122, 1)"), (113, 113, 122))
        self.assertIsNone(self.mod._parse_rgb_color([300, 0, 0]))
        self.assertIsNone(self.mod._parse_rgb_color([float("inf"), 0, 0]))
        self.assertIsNone(self.mod._parse_rgb_color(f"rgb({'9' * 310}, 0, 0)"))
        rep_list_gray = self.mod.evaluate_matrix_report(
            [{**base_ok, "grayOnColor": [{"sel": "span", "fg": [113, 113, 122], "bg": [37, 99, 235]}]}],
            fail_on="weak",
        )
        self.assertFalse(rep_list_gray["ok"])
        self.assertEqual(rep_list_gray["findings"][0]["check"], "grayOnColor")

        # 3. Boundary controls: headingRhythm (+4, negative gapBefore), lineLength textLen cap, contentHiddenAtRest top/textLen=0
        rep_bounds = self.mod.evaluate_matrix_report(
            [
                {
                    **base_ok,
                    "headingRhythm": [
                        {"sel": "h2.eq4", "gapBefore": 12, "gapAfter": 16},
                        {"sel": "h2.neg", "gapBefore": -2, "gapAfter": 20},
                    ],
                    "lineLength": [{"sel": "p.short", "width": 1100, "fontSize": 16, "textLen": 40}],
                    "contentHiddenAtRest": [
                        {"sel": "div.empty", "opacity": 0.0, "textLen": 0, "top": 10},
                        {"sel": "section.below", "opacity": 0.0, "textLen": 30, "top": 1200},
                        {"sel": "section.above", "opacity": 0.0, "textLen": 30, "top": 100},
                    ],
                }
            ],
            fail_on="weak",
        )
        self.assertEqual(
            {(f["selector"], f["check"], f["severity"]) for f in rep_bounds["findings"]},
            {
                ("section.below", "contentHiddenAtRest", "weak"),
                ("section.above", "contentHiddenAtRest", "broken"),
            },
        )

        # 4. Fail-closed CLI --from-json negative cases: NaN/Inf, OverflowError, malformed containers, 20k controls DoS cap
        malformed_payloads = [
            ("bare_nan", '{"viewportWidth":390,"textLen":10,"pixelContrast":[{"sel":"h1","ratio":NaN,"fontSize":16}]}'),
            ("str_nan_ratio", json.dumps({"viewportWidth": 390, "textLen": 10, "pixelContrast": [{"sel": "h1", "ratio": "NaN", "fontSize": 16}]})),
            ("inf_fontsize", json.dumps({"viewportWidth": 390, "textLen": 10, "pixelContrast": [{"sel": "h1", "ratio": 3.1, "fontSize": "Infinity"}]})),
            ("inf_fontweight", json.dumps({"viewportWidth": 390, "textLen": 10, "pixelContrast": [{"sel": "h1", "ratio": 3.1, "fontSize": 16, "fontWeight": "inf"}]})),
            ("single_dict_check", json.dumps({"viewportWidth": 390, "textLen": 10, "pixelContrast": {"sel": "h1", "ratio": 1.0}})),
            ("incomplete_pc", json.dumps({"viewportWidth": 390, "textLen": 10, "pixelContrast": [{"sel": "h1"}]})),
            ("bad_gray_rgb", json.dumps({"viewportWidth": 390, "textLen": 10, "grayOnColor": [{"sel": "p", "fg": f"rgb({'9'*310},0,0)", "bg": "#2563EB"}]})),
            ("overflow_line", json.dumps({"viewportWidth": 390, "textLen": 10, "lineLength": [{"sel": "p", "width": 1e308, "fontSize": 1e-308}]})),
            ("incomplete_line", json.dumps({"viewportWidth": 390, "textLen": 10, "lineLength": [{"sel": "p"}]})),
            ("dos_20k_controls", json.dumps({"viewportWidth": 1440, "textLen": 10, "interactiveControls": [{"x": 0, "y": 0, "width": 10, "height": 10}] * 20000})),
        ]
        t0 = time.monotonic()
        for label, raw_json in malformed_payloads:
            with self.subTest(bad_json=label):
                p = self.tmp / f"{label}.json"
                p.write_bytes(raw_json.encode("utf-8"))
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = self.mod.main(["--from-json", str(p), "--json"])
                self.assertEqual(rc, 2, f"{label} expected exit 2, got {rc}: {buf.getvalue()}")
                self.assertEqual(json.loads(buf.getvalue())["error_code"], "TARGET_INVALID")
        self.assertLess(time.monotonic() - t0, 2.0, "Adversarial --from-json checks must finish bounded and fast")


class TestAdr0024W2DesignFrontmatterPorterAndPass6(unittest.TestCase):
    """AC-5: Porter frontmatter strip, global DESIGN.md schema + Browser Surfaces, and Pass 6."""

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="plumbwork_adr0024_w2_design_")
        self.tmp = Path(self._td.name).resolve()

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_global_design_md_frontmatter_browser_surfaces_and_parser_parity(self) -> None:
        from porter.frontmatter import parse_frontmatter

        slop_mod = _load_script_module("_test_adr0024_w2_slop", SLOP_SCRIPT)
        raw = (REPO_ROOT / "DESIGN.md").read_text(encoding="utf-8")

        meta, body = parse_frontmatter(raw)
        self.assertIsInstance(meta, dict)
        self.assertEqual(meta["name"], "Plumbwork Baseline Design Contract")
        self.assertIn("colors", meta)
        self.assertEqual(meta["colors"]["light-canvas"], "#FFFFFF")
        self.assertEqual(meta["colors"]["light-accent"], "#2563EB")
        self.assertEqual(meta["colors"]["dark-canvas"], "#09090B")
        self.assertIn("fonts", meta)
        self.assertIn("font-sizes", meta)
        self.assertIn("rounded", meta)
        self.assertIn("spacing", meta)

        # PyYAML full structural parity (when installed)
        try:
            import yaml  # type: ignore

            m_fm = re.match(r"^---\r?\n(.*?)\r?\n---", raw, re.DOTALL)
            self.assertIsNotNone(m_fm)
            y_data = yaml.safe_load(m_fm.group(1))
            self.assertEqual(y_data, meta)
        except ImportError:
            pass

        # check_ui_slop.py parser compatibility (including frontmatter-only display font-size 56px)
        tokens = slop_mod.parse_design_md_tokens(raw)
        self.assertIn((37, 99, 235), tokens.colors_rgb)
        self.assertIn(8.0, tokens.radii_px)
        self.assertIn(16.0, tokens.font_sizes_px)
        self.assertIn(56.0, tokens.font_sizes_px)

        # Browser Surfaces section present with all 4 required primitives
        self.assertIn("### 6.3 Browser Surfaces", body)
        for token in ("::selection", "caret-color", "scrollbar-color", "text-underline-offset"):
            self.assertIn(token, body)

    def test_all_5_porter_emitters_strip_design_frontmatter_and_preserve_raw_manifest(self) -> None:
        from porter.emitters import EMITTERS
        from porter.manifest import ManifestEngine

        manifest = ManifestEngine(harness_root=REPO_ROOT).build_manifest(deterministic=True)
        raw_design = manifest.design_contract.get("raw", "")
        self.assertTrue(raw_design.startswith("---\n"), "manifest.design_contract['raw'] must preserve frontmatter")

        embedded_targets = {
            "universal": "AGENTS.md",
            "claude": "CLAUDE.md",
            "generic": "RULES.md",
            "aider": "CONVENTIONS.md",
            "cursor": ".cursor/rules/10-design-ui-refinery.mdc",
        }
        self.assertEqual(set(EMITTERS.keys()), set(embedded_targets.keys()))

        for target, rel_out in embedded_targets.items():
            with self.subTest(target=target):
                out_dir = self.tmp / f"export_{target}"
                EMITTERS[target].emit(manifest, out_dir, force=True)
                content = (out_dir / rel_out).read_text(encoding="utf-8")
                self.assertIn("# Global Baseline Design Contract", content)
                self.assertIn("### 6.3 Browser Surfaces", content)
                # Raw DESIGN.md frontmatter fields must NEVER leak mid-document
                self.assertNotIn('name: "Plumbwork Baseline Design Contract"', content)
                self.assertNotIn('light-canvas: "#FFFFFF"', content)

        # Backward compatibility: frontmatter-less DESIGN.md still embeds cleanly across all 5 emitters
        manifest_plain = ManifestEngine(harness_root=REPO_ROOT).build_manifest(deterministic=True)
        manifest_plain.design_contract["raw"] = "# Plain Project Design\n\nUse `#2563EB` accent.\n"
        for target, rel_out in embedded_targets.items():
            with self.subTest(plain_target=target):
                out_dir = self.tmp / f"plain_{target}"
                EMITTERS[target].emit(manifest_plain, out_dir, force=True)
                content = (out_dir / rel_out).read_text(encoding="utf-8")
                self.assertIn("# Plain Project Design", content)
                self.assertIn("Use `#2563EB` accent.", content)

    def test_meta_audit_pass6_validates_optional_frontmatter_hex_and_contrast_parity(self) -> None:
        from scripts.meta_audit import MetaAuditEngine

        def _run_pass6(design_content: str):
            sub = self.tmp / f"p6_{abs(hash(design_content)) % 100000}"
            sub.mkdir(parents=True, exist_ok=True)
            (sub / "DESIGN.md").write_bytes(design_content.encode("utf-8"))
            eng = MetaAuditEngine(repo_root=sub)
            eng.pass6_design_contract()
            return eng.findings

        # 1. Clean with 1-level quoted-hex frontmatter + synced Measured Contrast Pairs
        clean_fm = (
            '---\nname: "Clean"\ndescription: "Test"\ncolors:\n  fg: "#0F172A"\n  bg: "#FFFFFF"\n'
            'fonts:\n  sans: "system-ui"\n---\n\n'
            "### Measured Contrast Pairs\n\n"
            "| Pair | Foreground | Background | Ratio | Minimum |\n"
            "|---|---|---|---|---|\n"
            "| Body | `#0F172A` | `#FFFFFF` | 17.85:1 | 4.5:1 |\n"
        )
        self.assertEqual(_run_pass6(clean_fm), [])

        # 2. Frontmatter-less DESIGN.md stays 100% backward compatible
        plain_doc = (
            "# Legacy Design\n\n### Measured Contrast Pairs\n\n"
            "| Pair | Foreground | Background | Ratio | Minimum |\n"
            "|---|---|---|---|---|\n"
            "| Body | `#0F172A` | `#FFFFFF` | 17.85:1 | 4.5:1 |\n"
        )
        self.assertEqual(_run_pass6(plain_doc), [])

        # 3. Unquoted hex color -> CRITICAL
        unquoted = '---\nname: "Bad"\ncolors:\n  bg: #FFFFFF\n---\n# Design\n'
        f_unq = _run_pass6(unquoted)
        self.assertTrue(any(f.severity == "CRITICAL" and "Unquoted" in f.message for f in f_unq), f_unq)

        # 4. Unclosed frontmatter -> CRITICAL
        unclosed = '---\nname: "Bad"\ncolors:\n  bg: "#FFFFFF"\n# Design\n'
        f_unc = _run_pass6(unclosed)
        self.assertTrue(any(f.severity == "CRITICAL" and "no closing" in f.message for f in f_unc), f_unc)

        # 5. Invalid hex token value -> CRITICAL
        bad_hex = '---\nname: "Bad"\ncolors:\n  bg: "not-a-color"\n---\n# Design\n'
        f_bh = _run_pass6(bad_hex)
        self.assertTrue(any(f.severity == "CRITICAL" and "invalid hex" in f.message for f in f_bh), f_bh)

        # 6. Non-mapping `fonts` section -> CRITICAL
        bad_fonts = '---\nname: "Bad"\nfonts: "Arial"\n---\n# Design\n'
        f_bf = _run_pass6(bad_fonts)
        self.assertTrue(any(f.severity == "CRITICAL" and "`fonts`" in f.message for f in f_bf), f_bf)

        # 7. Measured Contrast Pairs color absent from frontmatter colors -> WARNING
        drift_doc = (
            '---\nname: "Drift"\ncolors:\n  bg: "#FFFFFF"\n---\n\n'
            "### Measured Contrast Pairs\n\n"
            "| Pair | Foreground | Background | Ratio | Minimum |\n"
            "|---|---|---|---|---|\n"
            "| Body | `#0F172A` | `#FFFFFF` | 17.85:1 | 4.5:1 |\n"
        )
        f_dr = _run_pass6(drift_doc)
        self.assertTrue(any(f.severity == "WARNING" and "#0F172A" in f.message for f in f_dr), f_dr)

    def test_w2_auditor_pass6_frontmatter_and_porter_hardening(self) -> None:
        from porter.emitters import EMITTERS
        from porter.frontmatter import FrontmatterError, parse_frontmatter
        from porter.manifest import ManifestEngine
        from scripts.meta_audit import MetaAuditEngine

        # 1. porter.frontmatter: comments inside nested maps ok, duplicate nested keys & leading '#' caught
        meta_c, body_c = parse_frontmatter('---   \ncolors:\n  # comment\n  accent: "#2563EB"\n---   \n# Body\n')
        self.assertEqual(meta_c["colors"]["accent"], "#2563EB")
        self.assertEqual(body_c.strip(), "# Body")
        meta_null, _ = parse_frontmatter("---\nname: # comment\n---\n# Body\n")
        self.assertIsNone(meta_null["name"])
        with self.assertRaises(FrontmatterError):
            parse_frontmatter('---\ncolors:\n  accent: "#2563EB"\n  accent: "#1D4ED8"\n---\n# Body\n')

        # 2. All 5 Porter emitters fail loud (FrontmatterError) on broken DESIGN.md frontmatter instead of leaking mid-doc
        manifest_bad = ManifestEngine(harness_root=REPO_ROOT).build_manifest(deterministic=True)
        manifest_bad.design_contract["raw"] = '---\nname: "Broken\n# Unclosed frontmatter\n'
        for target, emitter in EMITTERS.items():
            with self.subTest(bad_fm_target=target):
                with self.assertRaises(FrontmatterError):
                    emitter.plan(manifest_bad, self.tmp / f"bad_{target}")

        # 3. Pass 6 full branch coverage + PyYAML divergence + malformed contrast rows + ReDoS + symlink/UTF-8
        def _run_p6_bytes(name_tag: str, raw_bytes: bytes):
            sub = self.tmp / f"p6h_{name_tag}"
            sub.mkdir(parents=True, exist_ok=True)
            (sub / "DESIGN.md").write_bytes(raw_bytes)
            eng = MetaAuditEngine(repo_root=sub)
            eng.pass6_design_contract()
            return eng.findings

        # #RGB expansion satisfies #FFFFFF/#000000; missing bg triggers WARNING; translucent #FFFFFF00 triggers WARNING
        rgb_ok = (
            '---\nname: "RGB"\ncolors:\n  fg: "#000"\n  bg: "#fff"\n---\n'
            "### Measured Contrast Pairs\n| Pair | Foreground | Background | Ratio | Minimum |\n|---|---|---|---|\n"
        )
        # Note 4-column separator row should still allow 5-col data row to pass cleanly
        rgb_valid = (
            '---\nname: "RGB"\ncolors:\n  fg: "#000"\n  bg: "#fff"\n---\n'
            "### Measured Contrast Pairs\n"
            "| Pair | Foreground | Background | Ratio | Minimum |\n"
            "|---|---|---|---|---|\n"
            "| Ink | `#000000` | `#FFFFFF` | 21.00:1 | 4.5:1 |\n"
        )
        self.assertEqual(_run_p6_bytes("rgb_valid", rgb_valid.encode("utf-8")), [])

        bg_missing = (
            '---\nname: "BgDrift"\ncolors:\n  fg: "#0F172A"\n  trans: "#FFFFFF00"\n---\n'
            "### Measured Contrast Pairs\n"
            "| Pair | Foreground | Background | Ratio | Minimum |\n"
            "|---|---|---|---|---|\n"
            "| Body | `#0F172A` | `#FFFFFF` | 17.85:1 | 4.5:1 |\n"
        )
        f_bgm = _run_p6_bytes("bg_missing", bg_missing.encode("utf-8"))
        self.assertTrue(any(f.severity == "WARNING" and "background" in f.message and "#FFFFFF" in f.message for f in f_bgm), f_bgm)

        critical_cases = {
            "empty_name": b'---\nname: ""\n---\n# Design\n',
            "non_dict_colors": b'---\nname: "X"\ncolors: "#FFFFFF"\n---\n# Design\n',
            "int_leaf": b'---\nname: "X"\nfont-sizes:\n  body: 16\n---\n# Design\n',
            "hash_comment_val": b'---\nname: #comment\n---\n# Design\n',
            "malformed_yaml": b'---\nname: "unterminated\n---\n# Design\n',
            "bad_fg_hex": b"### Measured Contrast Pairs\n| Pair | Foreground | Background | Ratio | Minimum |\n|---|---|---|---|---|\n| Bad | `#0F172` | `#FFFFFF` | 17.85:1 | 4.5:1 |\n",
            "bad_bg_hex": b"### Measured Contrast Pairs\n| Pair | Foreground | Background | Ratio | Minimum |\n|---|---|---|---|---|\n| Bad | `#0F172A` | `white` | 17.85:1 | 4.5:1 |\n",
            "tbd_ratio": b"### Measured Contrast Pairs\n| Pair | Foreground | Background | Ratio | Minimum |\n|---|---|---|---|---|\n| Bad | `#0F172A` | `#FFFFFF` | TBD | 4.5:1 |\n",
            "nan_ratio": b"### Measured Contrast Pairs\n| Pair | Foreground | Background | Ratio | Minimum |\n|---|---|---|---|---|\n| Bad | `#0F172A` | `#FFFFFF` | nan:1 | 4.5:1 |\n",
            "short_row": b"### Measured Contrast Pairs\n| Pair | Foreground | Background | Ratio | Minimum |\n|---|---|---|---|---|\n| Short | `#0F172A` | `#FFFFFF` |\n",
            "empty_table": b"### Measured Contrast Pairs\n| Pair | Foreground | Background | Ratio | Minimum |\n|---|---|---|---|\n",
            "bad_utf8": b"\xff\xfe# Broken UTF8\n",
        }
        for cname, payload in critical_cases.items():
            with self.subTest(p6_critical=cname):
                fs = _run_p6_bytes(cname, payload)
                self.assertTrue(any(f.severity == "CRITICAL" for f in fs), f"{cname}: expected CRITICAL, got {fs}")

        # PyYAML divergence check (when PyYAML installed)
        try:
            import yaml  # noqa: F401
        except ImportError:
            pass
        else:
            f_div = _run_p6_bytes("pyyaml_div", b'---\nname: "X"\ndescription: yes\n---\n# Design\n')
            self.assertTrue(any(f.severity == "CRITICAL" for f in f_div), f_div)

        # Symlink & broken symlink -> CRITICAL
        if hasattr(os, "symlink"):
            sub_sym = self.tmp / "p6_sym"
            sub_sym.mkdir()
            ext = self.tmp / "ext_design.md"
            ext.write_bytes(b"# Clean\n")
            try:
                os.symlink(ext, sub_sym / "DESIGN.md")
            except (OSError, NotImplementedError):
                pass
            else:
                eng_sym = MetaAuditEngine(repo_root=sub_sym)
                eng_sym.pass6_design_contract()
                self.assertTrue(any(f.severity == "CRITICAL" and "symlink" in f.message.lower() for f in eng_sym.findings))
                ext.unlink()
                eng_brk = MetaAuditEngine(repo_root=sub_sym)
                eng_brk.pass6_design_contract()
                self.assertTrue(any(f.severity == "CRITICAL" and "symlink" in f.message.lower() for f in eng_brk.findings))

        # ReDoS timing bound (< 1.0s on 200 KiB adversarial '#' / '0' input)
        t0 = time.monotonic()
        _run_p6_bytes("redos_hash", ("#" * 120000 + "\n" + "0" * 100000 + "\n").encode("utf-8"))
        self.assertLess(time.monotonic() - t0, 1.0)


class TestAdr0024W2PlaybooksAndDoctorStaleness(unittest.TestCase):
    """AC-6: ui-refinery playbooks, SKILL.md guardrails, and guard/doctor.py DESIGN.md staleness."""

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="plumbwork_adr0024_w2_doctor_")
        self.tmp = Path(self._td.name).resolve()

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_ui_refinery_playbooks_skill_md_verdict_pass_and_token_budget(self) -> None:
        skill_path = REPO_ROOT / "skills" / "ui-refinery" / "SKILL.md"
        raw_bytes = skill_path.read_bytes()
        self.assertLessEqual(len(raw_bytes), 40960)
        text = raw_bytes.decode("utf-8")

        for required_phrase in (
            "The brief wins",
            "Refinement preserves; redesign replaces",
            "Verdict Pass",
            "UI-1`–`UI-10",
            "pixelContrast",
            "contentHiddenAtRest",
        ):
            self.assertIn(required_phrase, text)

        budget = json.loads((REPO_ROOT / ".harness" / "token_budget.json").read_text(encoding="utf-8"))
        for fname in ("harden.md", "document.md", "critique-rubric.md", "steering.md"):
            rel = f"skills/ui-refinery/references/{fname}"
            fpath = REPO_ROOT / rel
            self.assertTrue(fpath.is_file(), f"Missing playbook {rel}")
            self.assertIn(f"references/{fname}", text)
            self.assertIn(rel, budget["files"])
            self.assertLessEqual(fpath.stat().st_size, budget["files"][rel])
            # Zero unregistered backticked /slash commands in playbooks
            content = fpath.read_text(encoding="utf-8")
            self.assertNotRegex(content, r"`/(?:harden|document|critique|steer|polish|audit-ui)\b")

    def test_doctor_project_design_staleness_positive_negative_security_and_non_global_scoping(self) -> None:
        from guard.doctor import check_project_design_staleness, diagnose
        from guard.environment import AgentEnvironment, EnvironmentRegistry
        from guard.paths import config_dir

        # 1. Clean workspace with matching DESIGN.md + tokens.css -> 0 warnings
        ws_clean = self.tmp / "ws_clean"
        (ws_clean / "src").mkdir(parents=True)
        (ws_clean / "DESIGN.md").write_bytes(
            b'---\nname: "App"\ncolors:\n  accent: "#2563EB"\n  ink: "#0F172A"\n---\n# App Design\n'
        )
        (ws_clean / "src" / "tokens.css").write_bytes(
            b":root { --accent: #2563EB; --ink: #0F172A; }\n"
        )
        warns: list[str] = []
        check_project_design_staleness(ws_clean, warns)
        self.assertEqual(warns, [])

        # 2. Workspace without DESIGN.md or without CSS files -> 0 warnings
        ws_no_design = self.tmp / "ws_no_design"
        ws_no_design.mkdir()
        warns = []
        check_project_design_staleness(ws_no_design, warns)
        self.assertEqual(warns, [])

        ws_no_css = self.tmp / "ws_no_css"
        ws_no_css.mkdir()
        (ws_no_css / "DESIGN.md").write_bytes(b"# Backend Design\nAccent: #2563EB and #0F172A\n")
        warns = []
        check_project_design_staleness(ws_no_css, warns)
        self.assertEqual(warns, [])

        # 3. Palette divergence (zero overlap between DESIGN.md and active CSS) -> staleness warning
        ws_drift = self.tmp / "ws_drift"
        (ws_drift / "src").mkdir(parents=True)
        (ws_drift / "DESIGN.md").write_bytes(
            b'---\nname: "Old"\ncolors:\n  accent: "#2563EB"\n  ink: "#0F172A"\n---\n# Old\n'
        )
        (ws_drift / "src" / "theme.css").write_bytes(
            b":root { --accent: #10B981; --ink: #1C1917; }\n"
        )
        warns = []
        check_project_design_staleness(ws_drift, warns)
        self.assertTrue(any("appears stale" in w and "diverges" in w for w in warns), warns)

        # 4. Relative age staleness (token file modified 20 days after DESIGN.md with unreflected hex) -> warning
        ws_age = self.tmp / "ws_age"
        (ws_age / "src").mkdir(parents=True)
        d_age = ws_age / "DESIGN.md"
        t_age = ws_age / "src" / "tokens.css"
        d_age.write_bytes(b'---\nname: "App"\ncolors:\n  accent: "#2563EB"\n  ink: "#0F172A"\n---\n# App\n')
        t_age.write_bytes(b":root { --accent: #2563EB; --ink: #0F172A; --new-highlight: #D97706; }\n")
        base_ts = 1_700_000_000.0
        os.utime(d_age, (base_ts, base_ts))
        os.utime(t_age, (base_ts + 20 * 86400, base_ts + 20 * 86400))
        warns = []
        check_project_design_staleness(ws_age, warns)
        self.assertTrue(any("stale by 20 day(s)" in w and "src/tokens.css" in w for w in warns), warns)

        # Same files within 5 days -> 0 warnings
        os.utime(t_age, (base_ts + 5 * 86400, base_ts + 5 * 86400))
        warns = []
        check_project_design_staleness(ws_age, warns)
        self.assertEqual(warns, [])

        # 5. Malformed frontmatter (unquoted hex & unclosed ---) and empty file -> warnings
        ws_unq = self.tmp / "ws_unq"
        ws_unq.mkdir()
        (ws_unq / "DESIGN.md").write_bytes(b"---\ncolors:\n  accent: #2563EB\n---\n# Bad\n")
        warns = []
        check_project_design_staleness(ws_unq, warns)
        self.assertTrue(any("unquoted hex" in w for w in warns), warns)

        ws_unc = self.tmp / "ws_unc"
        ws_unc.mkdir()
        (ws_unc / "DESIGN.md").write_bytes(b'---\nname: "Broken"\n# Missing fence\n')
        warns = []
        check_project_design_staleness(ws_unc, warns)
        self.assertTrue(any("malformed YAML frontmatter" in w for w in warns), warns)

        ws_empty = self.tmp / "ws_empty"
        ws_empty.mkdir()
        (ws_empty / "DESIGN.md").write_bytes(b"   \n\n")
        warns = []
        check_project_design_staleness(ws_empty, warns)
        self.assertTrue(any("is empty" in w for w in warns), warns)

        # 6. Security bounds: oversized (> 256 KiB) & symlinked DESIGN.md refused with warnings
        ws_big = self.tmp / "ws_big"
        ws_big.mkdir()
        (ws_big / "DESIGN.md").write_bytes(b"a" * (256 * 1024 + 64))
        warns = []
        check_project_design_staleness(ws_big, warns)
        self.assertTrue(any("exceeds 256 KiB" in w for w in warns), warns)

        if hasattr(os, "symlink"):
            ws_sym = self.tmp / "ws_sym"
            ws_sym.mkdir()
            outside = self.tmp / "outside_design.md"
            outside.write_bytes(b"# External\n")
            try:
                os.symlink(outside, ws_sym / "DESIGN.md")
            except (OSError, NotImplementedError):
                pass
            else:
                warns = []
                check_project_design_staleness(ws_sym, warns)
                self.assertTrue(any("is a symlink" in w for w in warns), warns)

        # 7. Strict non-global scoping: global config_dir() is NEVER checked, while non-global workspace IS checked
        cfg_root = config_dir()
        cfg_root.mkdir(parents=True, exist_ok=True)
        cfg_design = cfg_root / "DESIGN.md"
        had_cfg_design = cfg_design.exists()
        orig_cfg_bytes = cfg_design.read_bytes() if had_cfg_design else None
        try:
            cfg_design.write_bytes(b"---\ncolors:\n  accent: #2563EB\n---\n# Global\n")
            warns = []
            check_project_design_staleness(cfg_root, warns)
            self.assertEqual(warns, [], f"Global config_dir must be skipped: {warns}")

            reg_path = self.tmp / "envs.json"
            reg = EnvironmentRegistry(config_path=reg_path)
            ws_env = AgentEnvironment(
                id="proj-stale",
                name="Project Stale",
                platform_type="custom",
                root_path=str(ws_drift),
                governance_paths=["DESIGN.md"],
                is_global=False,
            )
            reg.register_environment(ws_env)
            ws_rep = diagnose(ws_env, reg, sentinel_active=True)
            self.assertTrue(
                any("Project DESIGN.md" in w and "appears stale" in w for w in ws_rep.warnings),
                ws_rep.warnings,
            )

            # Global diagnose checks registered non-global workspaces (ws_drift) but NOT global cfg_root/DESIGN.md
            glob_env = reg.get_environment("antigravity")
            self.assertIsNotNone(glob_env)
            glob_rep = diagnose(glob_env, reg, sentinel_active=True)
            self.assertTrue(
                any(str(ws_drift) in w and "appears stale" in w for w in glob_rep.warnings),
                glob_rep.warnings,
            )
            self.assertFalse(
                any(("Project DESIGN.md" in w and str(cfg_root) in w) or "unquoted hex" in w for w in glob_rep.warnings),
                glob_rep.warnings,
            )
        finally:
            if orig_cfg_bytes is not None:
                cfg_design.write_bytes(orig_cfg_bytes)
            else:
                cfg_design.unlink(missing_ok=True)

    def test_w2_auditor_doctor_staleness_redos_symlinks_scoping_and_branches(self) -> None:
        from guard.doctor import check_project_design_staleness, diagnose
        from guard.environment import AgentEnvironment, EnvironmentRegistry
        from guard.paths import config_dir

        # 1. ReDoS guard: 240 KiB adversarial "--a" * 80000 CSS finishes < 1.0s
        ws_redos = self.tmp / "ws_redos"
        (ws_redos / "src").mkdir(parents=True)
        (ws_redos / "DESIGN.md").write_bytes(b"# Design\nPrimary `#2563EB` and `#0F172A`.\n")
        (ws_redos / "src" / "a.css").write_bytes(("--a" * 80000 + "\n").encode("utf-8"))
        t0 = time.monotonic()
        warns_r: list[str] = []
        check_project_design_staleness(ws_redos, warns_r)
        self.assertLess(time.monotonic() - t0, 1.0, "ReDoS detected in _CSS_CUSTOM_PROP_RE")

        # 2. Frontmatter-less prose extraction, ## Don'ts, inline 'never', code fences, #RGB, and #000/#fff exclusion
        ws_prose = self.tmp / "ws_prose"
        (ws_prose / "src").mkdir(parents=True)
        (ws_prose / "DESIGN.md").write_bytes(
            b"# Brand\n"
            b"Use `#2563EB` and `#abc` (never use `#10B981`).\n"
            b"```css\n.ignored { color: #F43F5E; }\n```\n"
            b"## Don'ts\nDo not use `#D97706`.\n"
        )
        # CSS uses only the banned/fenced colors + black/white -> 0 overlap with affirmative prose -> stale!
        (ws_prose / "src" / "app.css").write_bytes(
            b":root { --a: #10B981; --b: #D97706; --w: #fff; --k: #000; }\n"
        )
        warns_p: list[str] = []
        check_project_design_staleness(ws_prose, warns_p)
        self.assertTrue(any("appears stale" in w and "(0/2 color(s))" in w for w in warns_p), warns_p)

        # Matching expanded #aabbcc and #2563eb -> clean
        (ws_prose / "src" / "app.css").write_bytes(b":root { --a: #2563eb; --b: #aabbcc; }\n")
        warns_p = []
        check_project_design_staleness(ws_prose, warns_p)
        self.assertEqual(warns_p, [])

        # 3. Skip dirs (node_modules, tests, .hidden), non-token plain CSS vs tokens.json/tailwind.config.ts,
        # 0-unmatched newer tokens.css, and 1/6 (<20%) vs 1/5 (20%) partial overlap
        ws_skip = self.tmp / "ws_skip"
        for sub in ("node_modules/pkg", "tests", ".hidden", "src"):
            (ws_skip / sub).mkdir(parents=True)
        d_skip = ws_skip / "DESIGN.md"
        d_skip.write_bytes(b'---\ncolors:\n  a: "#111111"\n  b: "#222222"\n---\n# Skip\n')
        (ws_skip / "node_modules" / "pkg" / "a.css").write_bytes(b":root { --x: #ABCDEF; --y: #123456; }\n")
        (ws_skip / "tests" / "fixture.css").write_bytes(b":root { --x: #ABCDEF; --y: #123456; }\n")
        (ws_skip / ".hidden" / "h.css").write_bytes(b":root { --x: #ABCDEF; --y: #123456; }\n")
        plain_css = ws_skip / "src" / "plain.css"
        plain_css.write_bytes(b".btn { color: #111111; background: #222222; border-color: #998877; }\n")
        base_ts = 1_700_000_000.0
        os.utime(d_skip, (base_ts, base_ts))
        os.utime(plain_css, (base_ts + 30 * 86400, base_ts + 30 * 86400))
        warns_s: list[str] = []
        check_project_design_staleness(ws_skip, warns_s)
        self.assertEqual(warns_s, [], f"Skipped dirs & non-token plain CSS must not trigger staleness: {warns_s}")

        # Newer tokens.json with 0 unmatched hexes -> clean; adding 1 unmatched hex -> stale warning
        tok_json = ws_skip / "tokens.json"
        tok_json.write_bytes(b'{"a": "#111111", "b": "#222222"}\n')
        os.utime(tok_json, (base_ts + 25 * 86400, base_ts + 25 * 86400))
        warns_s = []
        check_project_design_staleness(ws_skip, warns_s)
        self.assertEqual(warns_s, [])

        tok_json.write_bytes(b'{"a": "#111111", "b": "#222222", "c": "#336699"}\n')
        os.utime(tok_json, (base_ts + 25 * 86400, base_ts + 25 * 86400))
        warns_s = []
        check_project_design_staleness(ws_skip, warns_s)
        self.assertTrue(any("stale by 25 day(s)" in w and "tokens.json" in w for w in warns_s), warns_s)

        # Partial overlap boundary: 1/6 (16.7% < 20%) -> stale; 1/5 (20.0%) -> clean
        ws_part = self.tmp / "ws_part"
        ws_part.mkdir()
        (ws_part / "tokens.json").write_bytes(b'{"x": "#111111", "y": "#AAAAAA", "z": "#BBBBBB"}\n')
        (ws_part / "DESIGN.md").write_bytes(
            b"# Six\n#111111 #222222 #333333 #444444 #555555 #666666\n"
        )
        warns_p6: list[str] = []
        check_project_design_staleness(ws_part, warns_p6)
        self.assertTrue(any("(1/6 color(s))" in w for w in warns_p6), warns_p6)

        (ws_part / "DESIGN.md").write_bytes(
            b"# Five\n#111111 #222222 #333333 #444444 #555555\n"
        )
        warns_p5: list[str] = []
        check_project_design_staleness(ws_part, warns_p5)
        self.assertEqual(warns_p5, [])

        # 4. DESIGN.md directory (not_regular), invalid UTF-8, YAML syntax errors, oversized CSS warning
        ws_dir_d = self.tmp / "ws_dir_d"
        (ws_dir_d / "DESIGN.md").mkdir(parents=True)
        warns_d: list[str] = []
        check_project_design_staleness(ws_dir_d, warns_d)
        self.assertTrue(any("not a regular file" in w for w in warns_d), warns_d)

        ws_utf8 = self.tmp / "ws_utf8"
        ws_utf8.mkdir()
        (ws_utf8 / "DESIGN.md").write_bytes(b"\xff\xfe# Bad\n")
        warns_u: list[str] = []
        check_project_design_staleness(ws_utf8, warns_u)
        self.assertTrue(any("not valid UTF-8" in w for w in warns_u), warns_u)

        ws_yaml = self.tmp / "ws_yaml"
        ws_yaml.mkdir()
        (ws_yaml / "DESIGN.md").write_bytes(b'---\nname: "unterminated\nname: "dup"\n---\n# Bad\n')
        warns_y: list[str] = []
        check_project_design_staleness(ws_yaml, warns_y)
        self.assertTrue(any("malformed YAML frontmatter" in w for w in warns_y), warns_y)

        ws_over = self.tmp / "ws_over"
        ws_over.mkdir()
        (ws_over / "DESIGN.md").write_bytes(b"# Design\n#2563EB #0F172A\n")
        (ws_over / "huge.css").write_bytes(b"a" * (260 * 1024))
        warns_o: list[str] = []
        check_project_design_staleness(ws_over, warns_o)
        self.assertTrue(any("huge.css" in w and "exceeds 256 KiB" in w for w in warns_o), warns_o)

        # 5. Independent non-global scoping: custom ANTIGRAVITY_CONFIG_DIR, subdir, parent, and ~/.gemini/config
        custom_cfg = self.tmp / "custom_cfg"
        (custom_cfg / "sub").mkdir(parents=True)
        (custom_cfg / "DESIGN.md").write_bytes(b"---\ncolors:\n  a: #2563EB\n---\n# Global\n")
        (custom_cfg / "sub" / "DESIGN.md").write_bytes(b"---\ncolors:\n  a: #2563EB\n---\n# Sub\n")
        dot_gem_cfg = Path.home() / ".gemini" / "config"
        dot_gem_cfg.mkdir(parents=True, exist_ok=True)
        dot_gem_d = dot_gem_cfg / "DESIGN.md"
        orig_dg = dot_gem_d.read_bytes() if dot_gem_d.exists() else None
        try:
            dot_gem_d.write_bytes(b"---\ncolors:\n  a: #2563EB\n---\n# HomeCfg\n")
            with mock.patch.dict(os.environ, {"ANTIGRAVITY_CONFIG_DIR": str(custom_cfg)}):
                for target_p in (custom_cfg, custom_cfg / "sub", custom_cfg.parent, dot_gem_cfg):
                    w_glob: list[str] = []
                    check_project_design_staleness(target_p, w_glob)
                    self.assertEqual(w_glob, [], f"Global-overlapping path {target_p} must be skipped: {w_glob}")
        finally:
            if orig_dg is not None:
                dot_gem_d.write_bytes(orig_dg)
            else:
                dot_gem_d.unlink(missing_ok=True)

        # 6. Symlinked ws_root (direct & via diagnose()) and symlinked ancestor parent_link/proj refused with warning
        if hasattr(os, "symlink"):
            real_ws = self.tmp / "real_ws"
            real_ws.mkdir()
            (real_ws / "DESIGN.md").write_bytes(b"# Real\n")
            sym_ws = self.tmp / "sym_ws"
            parent_real = self.tmp / "parent_real"
            (parent_real / "proj").mkdir(parents=True)
            (parent_real / "proj" / "DESIGN.md").write_bytes(b"# Nested\n")
            parent_link = self.tmp / "parent_link"
            try:
                os.symlink(real_ws, sym_ws)
                os.symlink(parent_real, parent_link)
            except (OSError, NotImplementedError):
                pass
            else:
                w_sw: list[str] = []
                check_project_design_staleness(sym_ws, w_sw)
                self.assertTrue(any("symlinked workspace path" in w for w in w_sw), w_sw)

                w_anc: list[str] = []
                check_project_design_staleness(parent_link / "proj", w_anc)
                self.assertTrue(any("symlinked workspace path" in w for w in w_anc), w_anc)

                reg = EnvironmentRegistry(config_path=self.tmp / "envs_sym.json")
                sym_env = AgentEnvironment(
                    id="sym-proj",
                    name="Sym",
                    platform_type="custom",
                    root_path=str(sym_ws),
                    governance_paths=["DESIGN.md"],
                    is_global=False,
                )
                reg.register_environment(sym_env)
                rep_sym = diagnose(sym_env, reg, sentinel_active=True)
                self.assertTrue(any("symlinked workspace path" in w for w in rep_sym.warnings), rep_sym.warnings)


if __name__ == "__main__":
    unittest.main()
