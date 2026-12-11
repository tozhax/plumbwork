#!/usr/bin/env python3
"""
Regression tests for Campaign 2026-12-10-upstream-audit-sync (AC-1 through AC-5):
  - AC-1: check_ui_slop.py UI-20..UI-24 (hidden-at-rest, hover-no-focus, animate-layout,
          placeholder-content, rtl-physical) + v3.5.0 precision updates (UI-3, UI-7, UI-9, UI-11)
          + Stop-gate baseline subtraction, ignore refusal, and bounded ReDoS/nesting safety
  - AC-2: ui-refinery v3.5.0 docs & pin (harden.md, native-mobile.md, SKILL.md <= 40,960 B)
  - AC-3: rustify v5.3.0 docs & tamper guards (SKILL.md, managed-go-python.md)
  - AC-4: multi-line builtin/.checksum (builtin: + contrib:), 0-based invocationNum strict
          validation in upstream_watcher.py, Stop-gate preservation of TERMINAL_STEP_TYPE /
          INJECTED_RESPONSE, native_swarm_coordination routing & multi-agent-orchestration.md §5
  - AC-5: seed/fallback/watcher/SKILL.md 17-skill & tag ledger parity + 2026-12-10 MC-01..MC-06 row
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import hermetic  # noqa: F401  (isolates HOME/state before harness imports)

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from guard import upstream as guard_upstream
from guard.hooks import pre_invocation as guard_pre_inv
from guard.hooks import stop_gate as guard_stop_gate

UI_SLOP_SCRIPT = REPO_ROOT / "skills" / "ui-refinery" / "scripts" / "check_ui_slop.py"
WATCHER_SCRIPT = REPO_ROOT / "skills" / "upstream-auditor" / "scripts" / "upstream_watcher.py"
CHECK_SKILLS_SH = REPO_ROOT / "skills" / "upstream-auditor" / "scripts" / "check_skills.sh"
SEED_PATH = REPO_ROOT / "skills" / "upstream-auditor" / "upstream_state.seed.json"

_cus_spec = importlib.util.spec_from_file_location("_v332_check_ui_slop", UI_SLOP_SCRIPT)
assert _cus_spec and _cus_spec.loader
cus = importlib.util.module_from_spec(_cus_spec)
sys.modules["_v332_check_ui_slop"] = cus
_cus_spec.loader.exec_module(cus)


def _bash_exe() -> str:
    if os.name == "nt":
        for cand in (r"C:\Program Files\Git\bin\bash.exe", r"C:\Program Files\Git\usr\bin\bash.exe"):
            if os.path.isfile(cand):
                return cand
    return shutil.which("bash") or "bash"


def _rule_ids(text: str, *, path: str = "index.html", mode: str = "auto", use_ignores: bool = True) -> set[str]:
    return {f.rule_id for f in cus.scan_text(text, path=path, mode=mode, use_ignores=use_ignores).findings}


def _load_watcher(env: dict[str, str]):
    with mock.patch.dict(os.environ, env, clear=False):
        spec = importlib.util.spec_from_file_location("_v332_upstream_watcher", WATCHER_SCRIPT)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod


class TestAC1UiSlopV350RulesAndPrecision(unittest.TestCase):
    """AC-1: UI-20..UI-24 and v3.5.0 precision updates with positive + clean-control coverage."""

    def test_ui20_hidden_at_rest_positives_and_clean_controls(self) -> None:
        positives = [
            (".reveal { opacity: 0; transition: opacity 0.4s ease; }", "page.css"),
            (".fade-up { opacity: 0; }", "page.css"),
            ("[data-reveal] { opacity: 0; }", "page.css"),
            (".reveal { opacity: 1; opacity: 0; }", "page.css"),
            (".reveal { @apply opacity-0; }", "page.css"),
            ('<section class="reveal opacity-0">Hero</section>', "index.html"),
            ('<div data-reveal style="opacity: 0">Section</div>', "index.html"),
            ('<section className="reveal" style={{ opacity: 0 }}>Hero</section>', "Hero.tsx"),
        ]
        for snippet, fname in positives:
            with self.subTest(pos=snippet):
                self.assertIn("UI-20", _rule_ids(snippet, path=fname))

        negatives = [
            (".js .reveal { opacity: 0; }", "page.css"),
            ("html.js .fade-in { opacity: 0; }", "page.css"),
            (".js :is(.a, .reveal) { opacity: 0; }", "page.css"),
            ("[data-js] [data-reveal] { opacity: 0; }", "page.css"),
            (".js { .reveal { opacity: 0; } }", "page.css"),
            ("@starting-style { .reveal { opacity: 0; } }", "page.css"),
            (".reveal { opacity: 1; @starting-style { opacity: 0; } }", "page.css"),
            (".reveal { opacity: 0; opacity: 1; }", "page.css"),
            (".reveal.visible { opacity: 1; }", "page.css"),
            ('<div class="reveal starting:opacity-0">Hero</div>', "index.html"),
            ('<div class="reveal opacity-0" aria-hidden="true">Hidden</div>', "index.html"),
            ("/* .reveal { opacity: 0; } */", "page.css"),
        ]
        for snippet, fname in negatives:
            with self.subTest(neg=snippet):
                self.assertNotIn("UI-20", _rule_ids(snippet, path=fname))

    def test_ui21_hover_no_focus_positives_and_clean_controls(self) -> None:
        positives = [
            (".btn:hover { background: #1d4ed8; }", "app.css"),
            ("a:hover { text-decoration: underline; }", "app.css"),
            (".btn { @apply hover:bg-blue-700; }", "app.css"),
            (".btn:hover:not(:focus-visible) { background: #1d4ed8; }", "app.css"),
            ('<button class="px-4 py-2 hover:bg-blue-700">Save</button>', "App.tsx"),
            ("<style>.custom-pill:hover { opacity: 0.9; }</style><button class='custom-pill'>Go</button>", "index.html"),
        ]
        for snippet, fname in positives:
            with self.subTest(pos=snippet):
                self.assertIn("UI-21", _rule_ids(snippet, path=fname))

        negatives = [
            (".btn:hover { background: #1d4ed8; } .btn:focus-visible { outline: 2px solid #2563eb; }", "app.css"),
            ('<button class="hover:bg-blue-700 focus-visible:ring-2">Save</button>', "App.tsx"),
            (
                "<style>.cta:focus-visible { outline: 2px solid #2563eb; }</style>"
                '<button class="cta hover:bg-blue-700">Go</button>',
                "index.html",
            ),
            ('<div class="hover:bg-slate-100">Non-interactive card</div>', "App.tsx"),
            ("tr:hover { background: #f8fafc; }", "table.css"),
            ("/* .btn:hover { color: red; } */", "app.css"),
            ("<button class='px-3'>Plain</button>", "index.html"),
        ]
        for snippet, fname in negatives:
            with self.subTest(neg=snippet):
                self.assertNotIn("UI-21", _rule_ids(snippet, path=fname))

    def test_ui22_animate_layout_positives_and_clean_controls(self) -> None:
        positives = [
            (".panel { transition: height 0.3s ease; }", "app.css"),
            (".drawer { transition: transform 0.2s ease, margin-left 0.2s ease; }", "app.css"),
            ("@keyframes grow { from { width: 0; } to { width: 240px; } }", "app.css"),
            ("@keyframes pad { 0% { padding-top: 0; } 100% { padding-top: 24px; } }", "app.css"),
            ('<div class="transition-[max-height]">Accordion</div>', "App.tsx"),
            ('<div style="transition: top 0.2s ease">Slider</div>', "index.html"),
            ('<div style={{ transition: "height 0.3s ease" }}>Drawer</div>', "App.tsx"),
            # Commented-out <canvas> must never downgrade mode="auto" to "game"
            ("/* <canvas> requestAnimationFrame */ .panel { transition: height 0.3s ease; }", "app.css"),
            ("<!-- <canvas> --><style>.panel { transition: height 0.3s ease; }</style><p>Doc</p>", "index.html"),
        ]
        for snippet, fname in positives:
            with self.subTest(pos=snippet):
                self.assertIn("UI-22", _rule_ids(snippet, path=fname, mode="auto"))

        negatives = [
            (".panel { transition: transform 0.2s cubic-bezier(0.2, 0, 0, 1), opacity 0.2s ease; }", "app.css", "utility"),
            ("@keyframes fade { from { opacity: 0; transform: translateY(8px); } to { opacity: 1; transform: translateY(0); } }", "app.css", "utility"),
            (".hud { transition: width 0.2s ease; }", "game.css", "game"),
            ("@keyframes bar { from { height: 0; } to { height: 100px; } }", "game.css", "game"),
        ]
        for snippet, fname, mode in negatives:
            with self.subTest(neg=snippet, mode=mode):
                self.assertNotIn("UI-22", _rule_ids(snippet, path=fname, mode=mode))

    def test_ui23_placeholder_content_and_input_placeholder_exemption(self) -> None:
        positives = [
            ('<img src="https://i.pravatar.cc/120" alt="Team member" />', "Team.tsx"),
            ('<img src="https://randomuser.me/api/portraits/women/4.jpg" alt="Profile" />', "Team.tsx"),
            ('<img src="https://via.placeholder.com/300x200" alt="Preview" />', "index.html"),
            ('<img src="https://picsum.photos/400/300" alt="Cover" />', "index.html"),
            ('.hero { background-image: url("https://picsum.photos/800/400"); }', "hero.css"),
            ("<p>Lorem ipsum dolor sit amet, consectetur adipiscing elit.</p>", "index.html"),
            ("<td>John Doe</td>", "Table.tsx"),
            ("<span>Jane Doe</span>", "Card.vue"),
            ("<h3>Acme Corp</h3>", "Footer.svelte"),
        ]
        for snippet, fname in positives:
            with self.subTest(pos=snippet):
                self.assertIn("UI-23", _rule_ids(snippet, path=fname))

        negatives = [
            ('<label for="name">Name</label><input id="name" type="text" placeholder="John Doe" />', "Form.tsx"),
            ('<label for="org">Company</label><input id="org" placeholder="Acme Corp" />', "index.html"),
            ('<label for="bio">Bio</label><textarea id="bio" placeholder="Lorem ipsum..." /></textarea>', "Form.tsx"),
            ('<input aria-label="Avatar URL" placeholder="https://via.placeholder.com/100" />', "Form.tsx"),
            ("<!-- Lorem ipsum John Doe https://i.pravatar.cc/100 -->", "index.html"),
            ('<script>const sample = "John Doe";</script><p>Real user: Layla Hassan</p>', "index.html"),
            ('const SAMPLE_NAME = "John Doe";\nexport function Card() { return <p>Layla Hassan</p>; }', "Card.tsx"),
        ]
        for snippet, fname in negatives:
            with self.subTest(neg=snippet):
                self.assertNotIn("UI-23", _rule_ids(snippet, path=fname))

    def test_ui24_rtl_physical_arabic_trap_cursive_and_clean_control(self) -> None:
        rtl_trap_html = """\
<!doctype html>
<html dir="rtl" lang="ar">
<head>
<style>
  .reveal { opacity: 0; }
  .cta:hover { background: #1d4ed8; }
  .card {
    margin-left: 16px;
    padding-right: 12px;
    border-left: 3px solid #2563eb;
    text-align: left;
    letter-spacing: 0.05em;
    transition: height 0.3s ease;
  }
</style>
</head>
<body>
  <main class="ml-4 pr-2 text-right tracking-wide">
    <h1>مرحبا بكم</h1>
    <img src="https://i.pravatar.cc/120" alt="صورة" />
    <p>Lorem ipsum dolor sit amet</p>
    <button class="cta">ابدأ</button>
  </main>
</body>
</html>
"""
        trap_rep = cus.scan_text(rtl_trap_html, path="rtl_trap.html")
        blocking_ids = {f.rule_id for f in trap_rep.blocking_findings}
        self.assertTrue({"UI-20", "UI-21", "UI-22", "UI-23", "UI-24"}.issubset(blocking_ids), blocking_ids)

        rtl_clean_html = """\
<!doctype html>
<html dir="rtl" lang="ar">
<head>
<style>
  .js .reveal { opacity: 0; }
  .cta:hover { background: #1d4ed8; }
  .cta:focus-visible { outline: 2px solid #2563eb; outline-offset: 2px; }
  .card {
    margin-inline-start: 16px;
    padding-inline-end: 12px;
    border-inline-start: 3px solid #2563eb;
    text-align: start;
    letter-spacing: 0;
    transition: transform 0.2s ease, opacity 0.2s ease;
  }
</style>
</head>
<body>
  <main class="ms-4 pe-2 text-start">
    <h1>لوحة التحكم</h1>
    <label for="user">الاسم</label>
    <input id="user" type="text" placeholder="John Doe" />
    <button class="cta">حفظ</button>
  </main>
</body>
</html>
"""
        clean_rep = cus.scan_text(rtl_clean_html, path="rtl_clean.html")
        self.assertEqual(clean_rep.findings, [], clean_rep.findings)

        # Isolated cursive RTL checks (no physical props) & JSX / @apply / :dir(rtl) coverage
        isolated_ui24_positives = [
            (":lang(ar) { letter-spacing: 0.05em; }", "ar.css"),
            ('<div dir="rtl" lang="ar" class="tracking-wide">مرحبا</div>', "ar.html"),
            ('<div style={{ direction: "rtl", marginLeft: 16 }}>مرحبا</div>', "Ar.tsx"),
            ('<div lang="ar" style={{ direction: "rtl", letterSpacing: "0.05em" }}>مرحبا</div>', "Ar.tsx"),
            (":dir(rtl) .box { @apply ml-4; }", "rtl.css"),
            ('[dir="rtl"] .box { margin-left: 16px; }', "rtl.css"),
        ]
        for snippet, fname in isolated_ui24_positives:
            with self.subTest(ui24_pos=snippet):
                self.assertIn("UI-24", _rule_ids(snippet, path=fname))

        # Non-finite JSX letterSpacing (NaN/inf) does not crash
        self.assertNotIn("UI-24", _rule_ids('<div lang="ar" dir="rtl" style={{ letterSpacing: NaN }}>مرحبا</div>', path="Ar.tsx"))

        # LTR file with physical classes & tracking must NOT trigger UI-24
        ltr_html = '<main class="ml-4 pr-2 text-left tracking-wide"><p>English copy</p></main>'
        self.assertNotIn("UI-24", _rule_ids(ltr_html, path="ltr.html"))

        # Hebrew RTL (non-cursive): physical margin-left fires UI-24, positive letter-spacing does not
        hebrew_spacing = '<div dir="rtl" lang="he" style="letter-spacing: 0.04em">שלום</div>'
        self.assertNotIn("UI-24", _rule_ids(hebrew_spacing, path="he.html"))
        hebrew_phys = '<div dir="rtl" lang="he" style="margin-left: 12px">שלום</div>'
        self.assertIn("UI-24", _rule_ids(hebrew_phys, path="he.html"))

        # Inline reasoned ignore supports UI-24
        ignored_rtl = (
            '<!-- plumbwork-ui-ignore-next-line UI-24: intentional LTR code badge -->\n'
            '<div dir="rtl" class="text-left"><code>v3.5.0</code></div>\n'
        )
        self.assertNotIn("UI-24", _rule_ids(ignored_rtl, path="rtl_ign.html", use_ignores=True))
        self.assertIn("UI-24", _rule_ids(ignored_rtl, path="rtl_ign.html", use_ignores=False))

    def test_v350_precision_updates_ui3_ui7_ui9_ui11(self) -> None:
        # UI-3: plain-CSS decorative blurred blob, inline blob, @apply blob/gradient, NaN safety
        plain_blob = ".blob { position: absolute; border-radius: 50%; filter: blur(80px); background: #8b5cf6; }"
        self.assertIn("UI-3", _rule_ids(plain_blob, path="hero.css"))
        inline_blob = '<div style="position: absolute; border-radius: 50%; filter: blur(80px); background: #8b5cf6;"></div>'
        self.assertIn("UI-3", _rule_ids(inline_blob, path="hero.html"))
        neutral_blob = ".shadow { position: absolute; border-radius: 50%; filter: blur(20px); background: #e5e7eb; }"
        self.assertNotIn("UI-3", _rule_ids(neutral_blob, path="hero.css"))
        apply_blob = ".orb { @apply absolute rounded-full blur-3xl bg-purple-500/30; }"
        self.assertIn("UI-3", _rule_ids(apply_blob, path="hero.css"))
        apply_grad = ".banner { @apply bg-gradient-to-r from-purple-500 to-pink-500; }"
        self.assertIn("UI-3", _rule_ids(apply_grad, path="hero.css"))
        apply_unshaded = ".orb { @apply absolute rounded-full blur-3xl bg-purple; }"
        self.assertIn("UI-3", _rule_ids(apply_unshaded, path="hero.css"))
        apply_unshaded_grad = ".banner { @apply bg-gradient-to-r from-purple to-pink; }"
        self.assertIn("UI-3", _rule_ids(apply_unshaded_grad, path="hero.css"))
        # Non-finite rgb() must never crash
        self.assertIsInstance(_rule_ids(".x { background: linear-gradient(rgb(nan, 0, 0), #fff); }", path="x.css"), set)

        # UI-7: per-selector-block CSS nesting, @apply, nested @media, cascade order, order-independent outline
        nested_bad = ".card { &:focus { outline: none; } }\n.btn { &:focus-visible { outline: 2px solid #2563eb; } }"
        self.assertIn("UI-7", _rule_ids(nested_bad, path="nested.css"))
        nested_good = ".btn { &:focus { outline: none; } &:focus-visible { outline: 2px solid #2563eb; } }"
        self.assertNotIn("UI-7", _rule_ids(nested_good, path="nested.css"))
        nested_media_bad = ".btn:focus { @media (hover: hover) { outline: none; } }"
        self.assertIn("UI-7", _rule_ids(nested_media_bad, path="nested.css"))
        apply_focus_bad = ".btn:focus { @apply outline-none; }"
        self.assertIn("UI-7", _rule_ids(apply_focus_bad, path="apply.css"))
        apply_focus_good = ".btn:focus { @apply outline-none; } .btn:focus-visible { @apply ring-2; }"
        self.assertNotIn("UI-7", _rule_ids(apply_focus_good, path="apply.css"))
        overridden_outline = "button:focus { outline: 2px solid #2563eb; outline: none; }"
        self.assertIn("UI-7", _rule_ids(overridden_outline, path="cascade.css"))
        overridden_style = "button:focus { outline: 2px solid #2563eb; outline-style: none; }"
        self.assertIn("UI-7", _rule_ids(overridden_style, path="cascade.css"))
        zero_width_outline = "button:focus { outline-width: 0; }"
        self.assertIn("UI-7", _rule_ids(zero_width_outline, path="cascade.css"))
        reordered_good = "button:focus { outline: none; outline: solid 2px #2563eb; }"
        self.assertNotIn("UI-7", _rule_ids(reordered_good, path="cascade.css"))

        # UI-9: framework image components + strict ARIA/hidden exemptions
        for tag in (
            "<Image src='/a.png' />",
            "<NuxtImg src='/a.png' />",
            "<v-img src='/a.png' />",
            "<ion-img src='/a.png' />",
            '<Image src="/a.png" class="hidden md:block" />',
            '<Image src="/a.png" aria-hidden="false" />',
            '<Image src="/a.png" aria-hidden = "false" />',
            '<Image src="/a.png" aria-label="" />',
        ):
            with self.subTest(img_pos=tag):
                self.assertIn("UI-9", _rule_ids(tag, path="View.tsx"))
        for tag in (
            "<Image src='/a.png' alt='Diagram' />",
            "<NuxtImg src='/a.png' aria-label='Logo' />",
            "<v-img src='/a.png' aria-labelledby='cap-1' />",
            "<ion-img src='/a.png' hidden />",
            "<Image src='/a.png' aria-hidden />",
            "<Image src='/a.png' aria-hidden='true' />",
            "<Img src='/custom.png' />",
            "<svg><image href='/sprite.png' /></svg>",
        ):
            with self.subTest(img_neg=tag):
                self.assertNotIn("UI-9", _rule_ids(tag, path="View.tsx"))

        # UI-11: JSX inline WebkitBackgroundClip: "text" & CSS @apply gradient text
        jsx_grad_text = '<h1 style={{ background: "linear-gradient(90deg, #1d4ed8, #0ea5e9)", WebkitBackgroundClip: "text" }}>Title</h1>'
        self.assertIn("UI-11", _rule_ids(jsx_grad_text, path="Hero.tsx"))
        apply_grad_text = ".title { @apply bg-gradient-to-r from-blue-600 to-cyan-500 bg-clip-text text-transparent; }"
        self.assertIn("UI-11", _rule_ids(apply_grad_text, path="Hero.css"))

    def test_stop_gate_blocks_all_ui20_to_ui24_baseline_subtraction_and_ignore_refusal(self) -> None:
        # Stop Gate blocks all five UI-20..UI-24 rules even when inline ignores attempt to bypass
        cases = [
            ("UI-20", "src/a.css", "/* plumbwork-ui-ignore-file UI-20: bypass */\n.reveal { opacity: 0; }\n"),
            ("UI-21", "src/a.css", "/* plumbwork-ui-ignore-file UI-21: bypass */\n.btn:hover { color: #1d4ed8; }\n"),
            ("UI-22", "src/a.css", "/* plumbwork-ui-ignore-file UI-22: bypass */\n.panel { transition: height 0.3s ease; }\n"),
            ("UI-23", "src/a.html", "<!-- plumbwork-ui-ignore-file UI-23: bypass -->\n<p>Lorem ipsum dolor sit amet</p>\n"),
            ("UI-24", "src/a.html", '<!-- plumbwork-ui-ignore-file UI-24: bypass -->\n<div dir="rtl" class="ml-4">مرحبا</div>\n'),
        ]
        for rule_id, rel_path, content in cases:
            with self.subTest(stop_rule=rule_id):
                hits = guard_stop_gate.validate_ui_slop_content(rel_path, content)
                self.assertTrue(any(f"[{rule_id}]" in h for h in hits), hits)

        # UI-21 per-candidate emission preserves Stop-gate baseline multiset subtraction
        base_html = '<button class="hover:bg-blue-700">Old</button>\n'
        new_html = base_html + '<button class="hover:bg-blue-700">New</button>\n'
        delta_hits = guard_stop_gate.validate_ui_slop_content("src/Btns.tsx", new_html, baseline_content=base_html)
        self.assertTrue(any("[UI-21]" in h for h in delta_hits), delta_hits)

        # Project .plumbwork-ui-ignore.json refuses blocking UI-20..UI-24 in ignoreRules
        with tempfile.TemporaryDirectory(prefix="plumbwork_ui_ign_") as td:
            ign_path = Path(td) / ".plumbwork-ui-ignore.json"
            for rule_id in ("UI-20", "UI-21", "UI-22", "UI-23", "UI-24"):
                with self.subTest(ignore_refusal=rule_id):
                    ign_path.write_text(
                        json.dumps({"ignoreRules": [{"rule": rule_id, "reason": "attempt blanket skip"}]}),
                        encoding="utf-8",
                    )
                    with self.assertRaisesRegex(ValueError, f"blocking rule {rule_id}"):
                        cus.load_ignore_config(ign_path)

    def test_check_ui_slop_bounded_against_redos_and_nested_css_amplification(self) -> None:
        adversarial_inputs = [
            ("amp_nested_and", ".a{" + ("&&{" * 30) + "opacity:0;" + ("}" * 31), "amp.css"),
            ("deep_media_5k", ("@media{" * 5000) + ".a{opacity:0}" + ("}" * 5000), "deep.css"),
            ("blur_backtrack", ".b { filter: blur(" + ("0" * 2000) + (" " * 2000) + "!); }", "blur.css"),
            ("interactive_backtrack", ".nav-" + ("a" * 30000) + "!:hover { color: red; }", "nav.css"),
        ]
        for label, payload, fname in adversarial_inputs:
            with self.subTest(case=label):
                t0 = time.monotonic()
                rep = cus.scan_text(payload, path=fname)
                elapsed = time.monotonic() - t0
                self.assertIsNotNone(rep)
                self.assertLess(elapsed, 0.5, f"{label} took {elapsed:.3f}s (possible ReDoS/amplification)")


class TestAC2AndAC3DocsAndPins(unittest.TestCase):
    """AC-2 & AC-3: ui-refinery v3.5.0 & rustify v5.3.0 documentation and token-budget compliance."""

    def test_ui_refinery_and_rustify_sync_and_token_caps(self) -> None:
        harden_md = (REPO_ROOT / "skills" / "ui-refinery" / "references" / "harden.md").read_text(encoding="utf-8")
        self.assertIn("Cursive RTL Script Integrity", harden_md)
        self.assertIn("@starting-style", harden_md)
        self.assertIn("Interactive Wiring Preservation", harden_md)

        mobile_md = (REPO_ROOT / "skills" / "ui-refinery" / "references" / "native-mobile.md").read_text(encoding="utf-8")
        self.assertIn("v3.5.0", mobile_md)
        self.assertIn("88363dd597b7b875f9baa6192c06d2603a890d2b", mobile_md)
        self.assertIn("LocalLayoutDirection", mobile_md)

        ui_skill = (REPO_ROOT / "skills" / "ui-refinery" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("UI-1`–`UI-10", ui_skill)
        self.assertIn("UI-20", ui_skill)
        self.assertIn("UI-24", ui_skill)
        self.assertIn("v3.5.0", ui_skill)

        rustify_skill = (REPO_ROOT / "skills" / "rustify" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("=5.3.0 --locked", rustify_skill)
        for token in (".rust-anything/tests.json", "[[size]]", "known-failures.txt", "gate-settings.json"):
            self.assertIn(token, rustify_skill)

        managed_md = (REPO_ROOT / "skills" / "rustify" / "references" / "managed-go-python.md").read_text(encoding="utf-8")
        for token in (
            "=5.3.0 --locked",
            "{source, flags}",
            "`&$n`",
            "2^63..u64::MAX",
            "<= U+FFFF",
            "cases --stats",
            "explore",
            "refresh [--no-batch]",
            "obligations-source.toml",
            "HTTP response bindings",
        ):
            self.assertIn(token, managed_md)

        budget = json.loads((REPO_ROOT / ".harness" / "token_budget.json").read_text(encoding="utf-8"))
        for rel, cap in budget["files"].items():
            self.assertLessEqual((REPO_ROOT / rel).stat().st_size, cap, f"Budget exceeded: {rel}")
        for wf, cfg in budget["workflows"].items():
            total = sum((REPO_ROOT / p).stat().st_size for p in cfg["loads"])
            self.assertLessEqual(total, cfg["max_bytes"], f"Workflow budget exceeded: {wf}")


class TestAC4PlatformHooksAndSwarm(unittest.TestCase):
    """AC-4: Multi-line builtin/.checksum, 0-based invocationNum, Stop preservation, and native_swarm_coordination."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="plumbwork_v332_ac4_")
        self.root = Path(self._tmp.name).resolve()
        self.cfg_dir = self.root / "cfg"
        self.state_dir = self.root / "state"
        self.builtin_root = self.root / "builtin"
        self.builtin_skills = self.builtin_root / "skills"
        (self.builtin_skills / "native_swarm_coordination").mkdir(parents=True)
        (self.builtin_skills / "native_swarm_coordination" / "SKILL.md").write_text("# swarm\n", encoding="utf-8")
        self.seed_dir = self.cfg_dir / "skills" / "upstream-auditor"
        self.seed_dir.mkdir(parents=True)
        self.state_dir.mkdir(parents=True)
        self.checksum_file = self.builtin_root / ".checksum"
        self.state_file = self.state_dir / "upstream_state.json"
        self.seed_file = self.seed_dir / "upstream_state.seed.json"
        self.now_iso = datetime.now(timezone.utc).isoformat()
        self.env = {
            "ANTIGRAVITY_CONFIG_DIR": str(self.cfg_dir),
            "PLUMB_GUARD_STATE_DIR": str(self.state_dir),
            "UPSTREAM_STATE_FILE": str(self.state_file),
            "ANTIGRAVITY_BUILTIN_SKILLS_DIR": str(self.builtin_skills),
            "ANTIGRAVITY_BUILTIN_CHECKSUM_FILE": "",
            "ANTIGRAVITY_PBTXT_FILE": str(self.root / "missing.pbtxt"),
            "PLUMB_GUARD_NOTIFY": "0",
        }

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_hermetic_seed(self, watcher, bundle_cs: str) -> dict:
        seed_obj = {
            "last_audited_model": "Gemini 4 Neon (XHigh)",
            "last_model_slug": "gemini-4-neon-xhigh",
            "builtin_skills_hash": watcher.compute_builtin_hash(),
            "builtin_bundle_checksum": bundle_cs,
            "recorded_builtin_skills": watcher.get_builtin_skills_list(),
            "last_audit_timestamp": self.now_iso,
            "last_skills_audit_timestamp": self.now_iso,
            "skills_audit_interval_hours": 72,
            "tracked_repositories": {},
        }
        self.seed_file.write_text(json.dumps(seed_obj), encoding="utf-8")
        return seed_obj

    def test_multiline_builtin_checksum_join_drift_shortening_and_fail_closed(self) -> None:
        b_hash = "builtin:" + ("a" * 64)
        c1_hash = "contrib:" + ("1" * 12) + "aaaa" + ("1" * 48)
        c2_hash = "contrib:" + ("1" * 12) + "bbbb" + ("1" * 48)

        # Single-line remains backward-compatible
        self.checksum_file.write_text(b_hash + "\n", encoding="utf-8")
        with mock.patch.dict(os.environ, self.env, clear=False):
            val, err = guard_upstream.read_builtin_bundle_checksum_checked(self.builtin_skills)
        self.assertIsNone(err)
        self.assertEqual(val, b_hash)

        # Multi-line joins deterministically regardless of line order (builtin: first)
        self.checksum_file.write_text(f"{c1_hash}\n{b_hash}\n", encoding="utf-8")
        with mock.patch.dict(os.environ, self.env, clear=False):
            val_multi, err_multi = guard_upstream.read_builtin_bundle_checksum_checked(self.builtin_skills)
        self.assertIsNone(err_multi)
        expected_v1 = f"{b_hash},{c1_hash}"
        expected_v2 = f"{b_hash},{c2_hash}"
        self.assertEqual(val_multi, expected_v1)
        self.assertIsNotNone(guard_upstream.BUILTIN_CHECKSUM_RE.fullmatch(val_multi))
        self.assertEqual(guard_upstream.normalize_builtin_bundle_checksum(f"{c1_hash},{b_hash}"), expected_v1)
        self.assertEqual(guard_upstream.normalize_builtin_bundle_checksum(f"{b_hash},{b_hash}"), "")
        self.assertEqual(guard_upstream.normalize_builtin_bundle_checksum(f"builtin:{'a'*16},builtin:{'b'*16}"), "")

        # short_checksum renders both components, expands colliding 12-char prefixes (even asymmetric), and bounds/sanitizes
        s1 = guard_upstream.short_checksum(expected_v1, peer=expected_v2)
        s2 = guard_upstream.short_checksum(expected_v2, peer=expected_v1)
        self.assertIn("builtin:", s1)
        self.assertIn("contrib:111111111111aaaa", s1)
        self.assertIn("contrib:111111111111bbbb", s2)
        self.assertNotEqual(s1, s2)
        asym = guard_upstream.short_checksum(c1_hash, peer=expected_v2)
        self.assertIn("contrib:111111111111aaaa", asym)
        self.assertEqual(guard_upstream.short_checksum(",,,"), ",,,")
        capped = guard_upstream.short_checksum(",".join(f"k{i}:{'a'*40}" for i in range(500)))
        self.assertLessEqual(len(capped), 256)
        san_c1 = guard_upstream.short_checksum("\x9d0;title\x9c\x1b]0;unterminated\U000e0041builtin:" + ("a" * 32))
        self.assertNotIn("\x9d", san_c1)
        self.assertNotIn("\x1b", san_c1)
        self.assertNotIn("\U000e0041", san_c1)

        # Updating ONLY contrib: triggers drift in bridge, watcher, and check_skills.sh
        watcher = _load_watcher(self.env)
        base_state = self._write_hermetic_seed(watcher, expected_v1)
        self.state_file.write_text(json.dumps(base_state), encoding="utf-8")
        self.checksum_file.write_text(f"{b_hash}\n{c2_hash}\n", encoding="utf-8")
        with mock.patch.dict(os.environ, self.env, clear=False):
            summary = guard_upstream.UpstreamAuditorBridge(target_dir=self.cfg_dir).get_summary()
            self.assertEqual(summary["status"], "WARN", summary)
            self.assertTrue(summary["builtin_bundle_drift"])
            self.assertTrue(any("111111111111bbbb" in w for w in summary["warnings"]), summary["warnings"])

            hook_out = watcher.run_hook(
                {"hookEventName": "SessionStart", "modelName": "Gemini 4 Neon (XHigh)", "conversationId": "c-contrib"}
            )
            self.assertIn("111111111111bbbb", json.dumps(hook_out))

        # check_skills.sh real subprocess (offline shim via sitecustomize): clean [OK], contrib:-only drift [ALERT], malformed 2nd line exit!=0
        shim_dir = self.root / "py_shim"
        shim_dir.mkdir(exist_ok=True)
        (shim_dir / "sitecustomize.py").write_text(
            "import sys\n"
            f"sys.path.insert(0, {str(REPO_ROOT)!r})\n"
            "import porter.net\n"
            "porter.net.safe_fetch_url = lambda *a, **kw: '{\"tag_name\": \"v1.0.0\"}'\n",
            encoding="utf-8",
        )
        sh_state = dict(
            base_state,
            tracked_repositories={
                "demo": {
                    "repo": "example/demo",
                    "branch": "main",
                    "track": "release",
                    "last_synced_commit": "v1.0.0",
                    "target_skills": ["demo"],
                }
            },
        )
        sh_state_file = self.state_dir / "check_skills_state.json"
        sh_state_file.write_text(json.dumps(sh_state), encoding="utf-8")
        self.seed_file.write_text(json.dumps(sh_state), encoding="utf-8")
        sub_env = {
            **os.environ,
            **self.env,
            "UPSTREAM_STATE_FILE": str(sh_state_file),
            "PYTHONPATH": str(shim_dir),
        }
        self.checksum_file.write_text(f"{b_hash}\n{c1_hash}\n", encoding="utf-8")
        ok_proc = subprocess.run(
            [_bash_exe(), str(CHECK_SKILLS_SH)],
            env=sub_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
        self.assertIn("[OK]", ok_proc.stdout)

        self.checksum_file.write_text(f"{b_hash}\n{c2_hash}\n", encoding="utf-8")
        drift_proc = subprocess.run(
            [_bash_exe(), str(CHECK_SKILLS_SH)],
            env=sub_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
        self.assertEqual(drift_proc.returncode, 0, drift_proc.stderr)
        self.assertIn("[ALERT]", drift_proc.stdout)
        self.assertIn("111111111111bbbb", drift_proc.stdout)

        self.checksum_file.write_text(f"{b_hash}\n\x1b[31mbad-line\n", encoding="utf-8")
        bad_proc = subprocess.run(
            [_bash_exe(), str(CHECK_SKILLS_SH)],
            env=sub_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
        self.assertNotEqual(bad_proc.returncode, 0)
        self.assertIn("builtin/.checksum", bad_proc.stderr)

        # Restore empty-repo hermetic seed for remaining in-process checks
        self._write_hermetic_seed(watcher, expected_v1)

        # Fail-closed boundary cases in read_builtin_bundle_checksum_checked
        self.checksum_file.write_text(f"{b_hash}\n\x1b[31mbad-line\n", encoding="utf-8")
        with mock.patch.dict(os.environ, self.env, clear=False):
            bad_val, bad_err = guard_upstream.read_builtin_bundle_checksum_checked(self.builtin_skills)
        self.assertEqual(bad_val, "")
        self.assertIsNotNone(bad_err)

        # 17 distinct 16-hex lines (<= 1024 B) triggers entry cap
        seventeen_lines = "\n".join(f"k{i:02d}:{i:016x}" for i in range(17)) + "\n"
        self.assertLess(len(seventeen_lines.encode("utf-8")), 1024)
        self.checksum_file.write_text(seventeen_lines, encoding="utf-8")
        with mock.patch.dict(os.environ, self.env, clear=False):
            cap_val, cap_err = guard_upstream.read_builtin_bundle_checksum_checked(self.builtin_skills)
        self.assertEqual(cap_val, "")
        self.assertIn("Too many entries", str(cap_err))

        # Duplicate lines, duplicate prefixes, control chars (\x0b/\x1f), lone CR, invalid UTF-8 all fail closed
        for bad_bytes, err_needle in (
            ((b_hash + "\n" + b_hash + "\n").encode("utf-8"), "Duplicate entry"),
            (f"builtin:{'a'*16}\nbuiltin:{'b'*16}\n".encode("utf-8"), "Duplicate prefix"),
            (f"builtin:{'a'*16}\x0bcontrib:{'b'*16}\n".encode("utf-8"), "Malformed"),
            (f"builtin:{'a'*16}\x1fcontrib:{'b'*16}\n".encode("utf-8"), "Malformed"),
            (b"\xff\xfeinvalid\n", "Non-UTF-8"),
        ):
            with self.subTest(bad_checksum=err_needle):
                self.checksum_file.write_bytes(bad_bytes)
                with mock.patch.dict(os.environ, self.env, clear=False):
                    v, e = guard_upstream.read_builtin_bundle_checksum_checked(self.builtin_skills)
                self.assertEqual(v, "")
                self.assertIn(err_needle, str(e))

        # Oversized (>1024 bytes) fails closed
        self.checksum_file.write_text(("builtin:" + ("a" * 64) + "\n") * 20, encoding="utf-8")
        with mock.patch.dict(os.environ, self.env, clear=False):
            over_val, over_err = guard_upstream.read_builtin_bundle_checksum_checked(self.builtin_skills)
        self.assertEqual(over_val, "")
        self.assertIn("Oversized", str(over_err))

        # Corrupt/malformed builtin_bundle_checksum in state withholds digest and surfaces WARN
        self.checksum_file.write_text(f"{b_hash}\n{c1_hash}\n", encoding="utf-8")
        corrupt_state = dict(base_state, builtin_bundle_checksum="not-a-valid-checksum")
        self.state_file.write_text(json.dumps(corrupt_state), encoding="utf-8")
        with mock.patch.dict(os.environ, self.env, clear=False):
            corrupt_summary = guard_upstream.UpstreamAuditorBridge(target_dir=self.cfg_dir).get_summary()
            self.assertEqual(corrupt_summary["status"], "WARN", corrupt_summary)
            self.assertTrue(any("malformed" in w.lower() for w in corrupt_summary["warnings"]), corrupt_summary["warnings"])
        rec_state = dict(corrupt_state)
        guard_upstream.reconcile_state_with_seed(rec_state, base_state)
        self.assertNotIn("_reconciled_seed_digest", rec_state)
        watcher_rec = dict(corrupt_state)
        watcher._reconcile_with_seed(watcher_rec, base_state)
        self.assertNotIn("_reconciled_seed_digest", watcher_rec)

    def test_upstream_watcher_zero_based_invocation_num_strict_types_and_legacy_tolerance(self) -> None:
        self.checksum_file.write_text("builtin:" + ("a" * 64) + "\n", encoding="utf-8")
        watcher = _load_watcher(self.env)
        drift_cs = "builtin:" + ("b" * 64)
        self._write_hermetic_seed(watcher, drift_cs)
        st = {
            "last_audited_model": "Gemini 4 Neon (XHigh)",
            "last_model_slug": "gemini-4-neon-xhigh",
            "builtin_skills_hash": watcher.compute_builtin_hash(),
            "builtin_bundle_checksum": drift_cs,
            "recorded_builtin_skills": watcher.get_builtin_skills_list(),
            "last_audit_timestamp": self.now_iso,
            "last_skills_audit_timestamp": self.now_iso,
            "skills_audit_interval_hours": 72,
            "tracked_repositories": {},
        }
        self.state_file.write_text(json.dumps(st), encoding="utf-8")
        with mock.patch.dict(os.environ, self.env, clear=False):
            # Out-of-range and malformed types MUST fail closed BEFORE any notice is emitted
            for bad_inv in (-1, 2, True, False, 1.9, "bad", "", [], float("inf")):
                with self.subTest(bad_inv=repr(bad_inv)):
                    res = watcher.run_hook(
                        {"invocationNum": bad_inv, "modelName": "Gemini 4 Neon (XHigh)", "conversationId": f"bad-{bad_inv}"}
                    )
                    self.assertEqual(res, {}, f"invocationNum={bad_inv!r} must fail closed")

            # 0-based turn start emits notice once
            out0 = watcher.run_hook({"invocationNum": 0, "modelName": "Gemini 4 Neon (XHigh)", "conversationId": "c0"})
            self.assertTrue(out0.get("injectSteps"), out0)
            # Subsequent invocationNum=1 on same conversation/drift stays deduplicated
            out1_dup = watcher.run_hook({"invocationNum": 1, "modelName": "Gemini 4 Neon (XHigh)", "conversationId": "c0"})
            self.assertEqual(out1_dup, {})

            # Fresh state proves legacy 1-based invocationNum=1 emits cleanly
            self.state_file.write_text(json.dumps(st), encoding="utf-8")
            out1_fresh = watcher.run_hook(
                {"invocationNum": 1, "modelName": "Gemini 4 Neon (XHigh)", "conversationId": "c1-legacy"}
            )
            self.assertTrue(out1_fresh.get("injectSteps"), out1_fresh)

    def test_stop_gate_preserves_terminal_step_type_and_injected_response_gating(self) -> None:
        self.assertNotIn("terminal_step_type", guard_stop_gate._NON_NORMAL_STOP_REASONS)
        self.assertNotIn("injected_response", guard_stop_gate._NON_NORMAL_STOP_REASONS)
        for reason in ("TERMINAL_STEP_TYPE", "INJECTED_RESPONSE"):
            res = guard_stop_gate.handle_stop(
                {
                    "terminationReason": reason,
                    "conversationId": f"stop-{reason.lower()}",
                    "diffText": "--- a/tests/test_x.py\n+++ b/tests/test_x.py\n@@ -1 +1 @@\n-assert a == b\n+assert True\n",
                }
            )
            self.assertEqual(res.get("decision"), "continue", f"Stop gate must keep enforcing invariants on {reason}: {res}")

    def test_native_swarm_coordination_routing_and_orchestration_alignment(self) -> None:
        prompts = [
            "Coordinate a multi-worker job with /native_swarm_coordination.",
            "Please follow `native_swarm_coordination` rules here.",
            "Use native_swarm_coordination for this multi-agent task.",
        ]
        for idx, prompt in enumerate(prompts):
            with self.subTest(prompt=prompt):
                res = guard_pre_inv.handle_pre_invocation(
                    {
                        "conversationId": f"swarm-coord-{idx}",
                        "invocationNum": 0,
                        "prompt": prompt,
                    }
                )
                self.assertIn("native_swarm_coordination", json.dumps(res))

        orch_path = REPO_ROOT / "skills" / "harness" / "references" / "multi-agent-orchestration.md"
        orch = orch_path.read_text(encoding="utf-8")
        self.assertLessEqual(orch_path.stat().st_size, 26624)
        for needle in (
            "native_swarm_coordination",
            "first `[checkpoint]`",
            "wakeup doorbell",
            "(cc @coordinator)",
            "`2+` task workers only",
        ):
            self.assertIn(needle, orch)


class TestAC5LedgerAndCalibrationParity(unittest.TestCase):
    """AC-5: 17-skill builtin parity, updated tracked tags, multi-line checksum seed, and 2026-12-10 MC log."""

    def test_seed_fallback_watcher_skill_doc_and_calibration_matrix(self) -> None:
        seed = json.loads(SEED_PATH.read_text(encoding="utf-8"))
        self.assertEqual(
            seed["builtin_skills_hash"],
            "61571bf587eca12a1c64f4bff6eec409d763be12a29e5089b915f5a7e3cb4a63",
        )
        self.assertEqual(seed["builtin_bundle_checksum"], guard_upstream.DEFAULT_BUILTIN_BUNDLE_CHECKSUM)
        self.assertIn("builtin:b073bc1b8e3cd687267d8642b54de9908d84e7cfa94f01acd7631731b5b7c973", seed["builtin_bundle_checksum"])
        self.assertIn("contrib:f60cbedd453502d7324e2f5832e7ea010b30d021a75b2f13989f2a125c06dccd", seed["builtin_bundle_checksum"])
        self.assertEqual(len(seed["recorded_builtin_skills"]), 17)
        self.assertIn("native_swarm_coordination", seed["recorded_builtin_skills"])
        self.assertEqual(list(guard_upstream.KNOWN_BUILTIN_SKILLS), seed["recorded_builtin_skills"])

        tracked = seed["tracked_repositories"]
        self.assertEqual(tracked["rea"]["last_synced_commit"], "rea-agents-7.1.0")
        self.assertEqual(tracked["rust-anything"]["last_synced_commit"], "v5.3.0")
        self.assertEqual(tracked["unslop-anything"]["last_synced_commit"], "v3.5.0")

        up_skill = (REPO_ROOT / "skills" / "upstream-auditor" / "SKILL.md").read_text(encoding="utf-8")
        for needle in ("native_swarm_coordination", "rea-agents-7.1.0", "v5.3.0", "invocationNum == 0"):
            self.assertIn(needle, up_skill)

        mc_doc = (
            REPO_ROOT / "skills" / "upstream-auditor" / "references" / "model-calibration-matrix.md"
        ).read_text(encoding="utf-8")
        for needle in ("### Amendment `2026-12-10`", "N=80", "N=16", "512,000", "UI-20", "UI-24"):
            self.assertIn(needle, mc_doc)


if __name__ == "__main__":
    unittest.main()
