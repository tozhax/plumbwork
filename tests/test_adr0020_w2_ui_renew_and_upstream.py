#!/usr/bin/env python3
"""
tests/test_adr0020_w2_ui_renew_and_upstream.py — Hermetic regression tests for ADR-0020 W2:
  - Paket 3a: check_ui_slop.py UI-6..UI-10 ultra-low-FP web/a11y rules, stop_gate.py integration,
    skills/ui-refinery/references/native-mobile.md, and skills/ui-refinery/SKILL.md <= 40,960 B Null-Action triage.
  - Paket 3b: skills/renew/SKILL.md & skills/game-engineering/SKILL.md cross-engine rea-games &
    angular-anything parity protocols, plus GAME.md in scripts/meta_audit.py KNOWN_EXTERNAL_MD.
  - Paket 3c: THIRD_PARTY_NOTICES.md MIT notices, guard/plugins.py pack-scoped credits for
    ui-refinery (unslop-anything) and game-engineering (rea-games), and upstream-auditor 9 -> 12 release parity.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import hermetic  # noqa: F401  (isolates HOME/state before importing harness modules)

REPO_ROOT = Path(__file__).resolve().parent.parent
UI_SLOP_SCRIPT = REPO_ROOT / "skills" / "ui-refinery" / "scripts" / "check_ui_slop.py"

_spec = importlib.util.spec_from_file_location("check_ui_slop_adr0020", UI_SLOP_SCRIPT)
cus = importlib.util.module_from_spec(_spec)
sys.modules["check_ui_slop_adr0020"] = cus
_spec.loader.exec_module(cus)


def _rule_ids(text: str, **kwargs) -> set[str]:
    return {f.rule_id for f in cus.scan_text(text, **kwargs).findings}


class TestAdr0020UiSlopA11yRules(unittest.TestCase):
    def test_ui6_viewport_zoom_disabled_positive_and_negative_controls(self) -> None:
        positives = [
            '<meta name="viewport" content="width=device-width, initial-scale=1, user-scalable=no">',
            '<meta content="width=device-width, user-scalable=0" name="viewport">',
            '<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1">',
            '<meta name="viewport" content="width=device-width, maximum-scale=1.5">',
            '<meta name="VIEWPORT" content="width=device-width, maximum-scale=.9">',
        ]
        for snippet in positives:
            with self.subTest(pos=snippet):
                self.assertIn("UI-6", _rule_ids(snippet, path="index.html"))

        negatives = [
            '<meta name="viewport" content="width=device-width, initial-scale=1.0">',
            '<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=2">',
            '<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=5">',
            '<meta name="viewport" content="width=device-width, initial-scale=1, user-scalable=yes">',
            '<meta name="description" content="user-scalable=no maximum-scale=1">',
            '<!-- <meta name="viewport" content="user-scalable=no"> -->',
            '<script>const m = \'<meta name="viewport" content="user-scalable=no">\';</script>',
        ]
        for snippet in negatives:
            with self.subTest(neg=snippet):
                self.assertNotIn("UI-6", _rule_ids(snippet, path="index.html"))

    def test_ui7_focus_removed_css_tailwind_inline_and_sibling_focus_visible(self) -> None:
        css_positives = [
            "button:focus { outline: none; }",
            "a { outline: 0; }",
            "input:focus-visible { outline: none; }",
            ".btn:focus { outline: 0; box-shadow: none; }",
            "a:focus, button:focus { outline: none; }\nbutton:focus-visible { outline: 2px solid #2563eb; }",
            "button:focus { outline: none; }\nbutton:focus-visible { outline: 0; }",
        ]
        for css in css_positives:
            with self.subTest(css_pos=css):
                self.assertIn("UI-7", _rule_ids(css, path="styles.css"))

        css_negatives = [
            "button:focus { outline: none; box-shadow: 0 0 0 2px #2563eb; }",
            "button:focus { outline: none; outline-offset: 2px; }",
            "button:focus { outline: none; }\nbutton:focus-visible { outline: 2px solid #2563eb; }",
            "button:focus:not(:focus-visible) { outline: none; }",
            "*:focus { outline: none; }\n*:focus-visible { outline: 2px solid currentColor; }",
            "/* button:focus { outline: none; } */",
            ":root { --focus-outline: none; }",
            '.note::after { content: "outline: none"; }',
        ]
        for css in css_negatives:
            with self.subTest(css_neg=css):
                self.assertNotIn("UI-7", _rule_ids(css, path="styles.css"))

        # Stdin pure CSS without extension
        self.assertIn("UI-7", _rule_ids("button:focus { outline: none; }", path="<stdin>"))
        self.assertNotIn(
            "UI-7",
            _rule_ids("button:focus { outline: none; box-shadow: 0 0 0 2px #2563eb; }", path="<stdin>"),
        )

        # HTML <style> + Tailwind + inline styles
        markup_positives = [
            ('<button class="px-3 py-1 outline-none">Save</button>', "App.tsx"),
            ('<button className="focus:outline-none focus:ring-0">Save</button>', "App.tsx"),
            ('<button style="outline: none">Save</button>', "index.html"),
            ('<button style={{ outline: "none" }}>Save</button>', "App.tsx"),
            ("<style>input:focus { outline: 0; }</style><input aria-label='q' />", "index.html"),
        ]
        for html, fname in markup_positives:
            with self.subTest(markup_pos=html):
                self.assertIn("UI-7", _rule_ids(html, path=fname))

        markup_negatives = [
            ('<button class="outline-none focus-visible:ring-2 focus-visible:ring-blue-600">Save</button>', "App.tsx"),
            ('<button className={ok ? "outline-none focus:ring-2" : "outline-none focus-visible:outline-2"}>Go</button>', "App.tsx"),
            ('<button style="outline: none; box-shadow: 0 0 0 2px #2563eb">Save</button>', "index.html"),
            ('<button style={{ outline: 0, boxShadow: "0 0 0 2px #2563eb" }}>Save</button>', "App.tsx"),
            ("<style>*:focus-visible { outline: 2px solid #2563eb; }</style><button class='outline-none'>Ok</button>", "index.html"),
            ('{/* <button className="outline-none">Commented</button> */}', "App.tsx"),
        ]
        for html, fname in markup_negatives:
            with self.subTest(markup_neg=html):
                self.assertNotIn("UI-7", _rule_ids(html, path=fname))

    def test_ui8_clickable_non_interactive_containers_and_exemptions(self) -> None:
        positives = [
            '<div onClick={handleSave}>Save</div>',
            '<span onclick="openMenu()">Menu</span>',
            '<article @click="selectRow(id)">Row</article>',
            '<section on:click={toggle}>Toggle</section>',
            '<div (click)="submit()">Go</div>',
            '<div data-role="button" onClick={handleSave}>Fake data-role</div>',
        ]
        for snippet in positives:
            with self.subTest(pos=snippet):
                self.assertIn("UI-8", _rule_ids(snippet, path="View.tsx"))

        negatives = [
            '<button type="button" onClick={handleSave}>Save</button>',
            '<div role="button" tabIndex={0} onClick={handleSave}>Save</div>',
            '<div role="presentation" onClick={closeModal}>Backdrop</div>',
            '<div tabIndex={0} onClick={handleSelect}>Item</div>',
            '<div {...props} onClick={handleSave}>Spread</div>',
            '<div onClick={(e) => e.stopPropagation()}>Dialog Content</div>',
            '<div @click.stop="noop">Vue Stop</div>',
            '<div on:click|stopPropagation={noop}>Svelte Stop</div>',
            '<div aria-hidden="true" onClick={closeBackdrop}>Backdrop</div>',
            '<!-- <div onclick="run()">Commented</div> -->',
            '// <div onClick={run}>Line commented</div>\n<main>ok</main>',
            '<script>const html = "<div onclick=run()>x</div>";</script>',
        ]
        for snippet in negatives:
            with self.subTest(neg=snippet):
                self.assertNotIn("UI-8", _rule_ids(snippet, path="View.tsx"))

    def test_ui9_img_missing_alt_and_exemptions(self) -> None:
        positives = [
            '<img src="/logo.png" />',
            '<IMG src="/banner.jpg">',
            '<img src="/icon.svg" data-alt="not-real-alt" />',
        ]
        for snippet in positives:
            with self.subTest(pos=snippet):
                self.assertIn("UI-9", _rule_ids(snippet, path="Card.tsx"))

        negatives = [
            '<img src="/logo.png" alt="Company logo" />',
            '<img src="/divider.svg" alt="" />',
            '<img src="/avatar.png" alt={user.name} />',
            '<img :src="url" :alt="caption" />',
            '<img src={url} {alt} />',
            '<img src="/bg.png" aria-hidden="true" />',
            '<img src="/bg.png" role="presentation" />',
            '<img src="/bg.png" role="none" />',
            '<img src="/bg.png" {...imgProps} />',
            '<Img src="/custom-wrapper.png" />',
            '<!-- <img src="/commented.png"> -->',
            '<script>const el = "<img src=a.png>";</script>',
        ]
        for snippet in negatives:
            with self.subTest(neg=snippet):
                self.assertNotIn("UI-9", _rule_ids(snippet, path="Card.tsx"))

    def test_ui10_unlabeled_placeholder_input_and_label_binding_controls(self) -> None:
        positives = [
            '<input type="email" placeholder="you@example.com" />',
            '<textarea placeholder="Leave a comment"></textarea>',
            '<input id="orphan" placeholder="Search..." />',
            '<label for="other">Other</label><input id="email" placeholder="Email" />',
        ]
        for snippet in positives:
            with self.subTest(pos=snippet):
                self.assertIn("UI-10", _rule_ids(snippet, path="Form.tsx"))

        negatives = [
            '<label>Email <input type="email" placeholder="you@example.com" /></label>',
            '<label for="email">Email</label><input id="email" placeholder="you@example.com" />',
            '<input id="search" placeholder="Search" /><label for="search">Search</label>',
            '<label htmlFor={uid}>Name</label><input id={uid} placeholder="Ada" />',
            '<Label htmlFor="email">Email</Label><input id="email" placeholder="ada@example.com" />',
            '<input placeholder="Filter" aria-label="Filter items" />',
            '<input placeholder="Filter" aria-labelledby="filter-heading" />',
            '<textarea placeholder="Notes" title="Additional notes"></textarea>',
            '<input placeholder="Custom" {...fieldProps} />',
            '<input type="hidden" placeholder="ignored" />',
            '<input type="submit" placeholder="Submit" />',
            '<input type="button" placeholder="Click" />',
            '<input type="reset" placeholder="Reset" />',
            '<input type="image" placeholder="Go" />',
            '<Input placeholder="Wrapped custom component" />',
            '<input type="file" accept="image/*" aria-label="Upload" placeholder="Choose file" />',
            '<!-- <input placeholder="Commented"> -->',
            '<script>const h = "<input placeholder=x>";</script>',
        ]
        for snippet in negatives:
            with self.subTest(neg=snippet):
                self.assertNotIn("UI-10", _rule_ids(snippet, path="Form.tsx"))

    def test_stop_gate_validate_ui_slop_content_enforces_ui6_to_ui10(self) -> None:
        from guard.hooks.stop_gate import validate_ui_slop_content

        bad_tsx = (
            '<div onClick={run}><img src="/x.png" /><input placeholder="Email" /></div>'
        )
        findings = validate_ui_slop_content("src/Form.tsx", bad_tsx)
        joined = "\n".join(findings)
        self.assertIn("[UI-8]", joined)
        self.assertIn("[UI-9]", joined)
        self.assertIn("[UI-10]", joined)

        good_tsx = (
            '<main><button type="button" onClick={run}>Go</button>'
            '<img src="/x.png" alt="Preview" />'
            '<label htmlFor="e">Email</label><input id="e" placeholder="you@example.com" /></main>'
        )
        self.assertEqual(validate_ui_slop_content("src/Form.tsx", good_tsx), [])


class TestAdr0020SkillsNoticesAndUpstreamParity(unittest.TestCase):
    def test_ui_refinery_skill_budget_triage_and_native_mobile_reference(self) -> None:
        skill_path = REPO_ROOT / "skills" / "ui-refinery" / "SKILL.md"
        raw_bytes = skill_path.read_bytes()
        self.assertLessEqual(len(raw_bytes), 40960, f"ui-refinery/SKILL.md exceeded 40,960 B ({len(raw_bytes)} B)")
        text = raw_bytes.decode("utf-8")

        # All 40 rules R-01..R-40 intact
        rule_ids = sorted(set(re.findall(r"\bR-(?:0[1-9]|[1-3][0-9]|40)\b", text)))
        self.assertEqual(len(rule_ids), 40)

        # Original Null-Action UI Triage and zero Hard Gate waivers
        self.assertIn("Null-Action UI Triage", text)
        self.assertIn("Overhaul", text)
        self.assertIn("Targeted Fix", text)
        self.assertIn("Pass — Healthy (No-Op)", text)
        self.assertIn("UI-1`–`UI-10", text)
        self.assertIn("references/native-mobile.md", text)
        self.assertNotIn("chart.md", text)

        # Native mobile reference checks
        mobile_path = REPO_ROOT / "skills" / "ui-refinery" / "references" / "native-mobile.md"
        self.assertTrue(mobile_path.is_file())
        mobile_text = mobile_path.read_text(encoding="utf-8")
        for needle in ("SwiftUI", "UIKit", "Jetpack Compose", "React Native", "Flutter", "v3.2.0", "detect.js", "Node `18+`"):
            self.assertIn(needle, mobile_text)
        # Never recommends unpinned npx execution
        self.assertNotRegex(mobile_text, r"(?m)^npx\s")

    def test_renew_game_engineering_parity_and_meta_audit_game_md(self) -> None:
        from scripts.meta_audit import KNOWN_EXTERNAL_MD

        self.assertIn("GAME.md", KNOWN_EXTERNAL_MD)

        renew_text = (REPO_ROOT / "skills" / "renew" / "SKILL.md").read_text(encoding="utf-8")
        for needle in (
            "erkamyaman/rea-games",
            "erkamyaman/angular-anything",
            "GAME.md",
            "fake clock",
            "recorded gameplay RNG draw tape",
            "cosmetic RNG stream",
            "draw-call trace",
            "parsed typed state/draw structures",
            "3 distinct deliberate mutations",
            "2× Noise Filtering",
            "`fetch`/`XHR`",
            "lock.json",
            "Recording-Time Secret Refusal",
            "`C9` Recorded-Literal",
        ):
            self.assertIn(needle, renew_text)

        game_text = (REPO_ROOT / "skills" / "game-engineering" / "SKILL.md").read_text(encoding="utf-8")
        for needle in (
            "erkamyaman/rea-games",
            "GAME.md",
            "UI-1`–`UI-10",
            "fake clock",
            "recorded gameplay RNG draw tape",
            "cosmetic RNG stream",
            "draw-call traces",
            "parsed structural diffs",
            "3 planted-mutation checks",
        ):
            self.assertIn(needle, game_text)

    def test_upstream_12_repo_parity_notices_and_plugin_pack_scoping(self) -> None:
        import guard.plugins as guard_plugins
        import guard.upstream as guard_upstream

        seed_path = REPO_ROOT / "skills" / "upstream-auditor" / "upstream_state.seed.json"
        seed = json.loads(seed_path.read_text(encoding="utf-8"))
        tracked = seed["tracked_repositories"]
        self.assertEqual(len(tracked), 12)

        expected_new = {
            "safe-anything": ("erkamyaman/safe-anything", "v1.1.0", ["skills/audit/references/security-review.md"]),
            "unslop-anything": ("erkamyaman/unslop-anything", "v3.2.0", ["ui-refinery"]),
            "rea-games": ("erkamyaman/rea-games", "v1.1.0", ["renew", "game-engineering"]),
        }
        for key, (repo, tag, targets) in expected_new.items():
            self.assertIn(key, tracked)
            self.assertEqual(tracked[key]["repo"], repo)
            self.assertEqual(tracked[key]["track"], "release")
            self.assertEqual(tracked[key]["last_synced_commit"], tag)
            self.assertEqual(tracked[key]["target_skills"], targets)

        # Fallback dictionary in guard/upstream.py must mirror seed 1:1
        with tempfile.TemporaryDirectory(prefix="plumbwork_adr0020_up_") as td:
            empty_cfg = Path(td) / "cfg"
            empty_cfg.mkdir()
            with mock.patch.dict(
                os.environ,
                {
                    "ANTIGRAVITY_CONFIG_DIR": str(empty_cfg),
                    "UPSTREAM_STATE_FILE": str(Path(td) / "absent.json"),
                },
                clear=False,
            ):
                fallback = guard_upstream.UpstreamAuditorBridge(target_dir=empty_cfg).load_state()
        self.assertEqual(fallback["tracked_repositories"], tracked)
        self.assertIn("12 tracked community repositories", guard_upstream.UpstreamAuditorBridge.__doc__ or "")

        check_sh = (REPO_ROOT / "skills" / "upstream-auditor" / "scripts" / "check_skills.sh").read_text(encoding="utf-8")
        self.assertIn("12 tracked community skills", check_sh)
        up_skill = (REPO_ROOT / "skills" / "upstream-auditor" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("12 tracked", up_skill)
        for repo in ("erkamyaman/safe-anything", "erkamyaman/unslop-anything", "erkamyaman/rea-games"):
            self.assertIn(repo, up_skill)

        # Root THIRD_PARTY_NOTICES.md carries MIT notices for all 4 new erkamyaman entries
        root_notices = (REPO_ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
        for upstream in (
            "erkamyaman/safe-anything",
            "erkamyaman/unslop-anything",
            "erkamyaman/rea-games",
            "erkamyaman/angular-anything",
        ):
            self.assertIn(f"## {upstream} (MIT)", root_notices)

        # Standalone plugin packs scope notices cleanly with zero cross-pack or core-harness leakage
        with tempfile.TemporaryDirectory(prefix="plumbwork_adr0020_packs_") as td:
            out_dir = Path(td) / "packs"
            guard_plugins.build_all_plugin_packs(REPO_ROOT, out_dir, validate=True)

            ui_notices = (out_dir / "ui-refinery" / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
            ui_readme = (out_dir / "ui-refinery" / "README.md").read_text(encoding="utf-8")
            self.assertIn("erkamyaman/unslop-anything", ui_notices)
            self.assertIn("erkamyaman/unslop-anything", ui_readme)
            self.assertTrue((out_dir / "ui-refinery" / "skills" / "ui-refinery" / "references" / "native-mobile.md").is_file())
            self.assertNotIn("erkamyaman/rea-games", ui_notices)
            self.assertNotIn("erkamyaman/safe-anything", ui_notices)

            ge_notices = (out_dir / "game-engineering" / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
            ge_readme = (out_dir / "game-engineering" / "README.md").read_text(encoding="utf-8")
            self.assertIn("erkamyaman/rea-games", ge_notices)
            self.assertIn("erkamyaman/rea-games", ge_readme)
            self.assertNotIn("skills/renew", ge_notices)
            self.assertNotIn("erkamyaman/unslop-anything", ge_notices)
            self.assertNotIn("erkamyaman/safe-anything", ge_notices)

            self.assertFalse((out_dir / "media-studio" / "THIRD_PARTY_NOTICES.md").exists())

            # Pack-scoped notice hygiene: no cross-skill or unrelated prose leakage, exact credit metadata present
            self.assertNotIn("`renew`", ge_notices)
            self.assertNotIn("optional pinned", ui_notices)
            for upstream_key, notices_txt, readme_txt in (
                ("erkamyaman/unslop-anything", ui_notices, ui_readme),
                ("erkamyaman/rea-games", ge_notices, ge_readme),
            ):
                _url, _lic, scope_desc = guard_plugins._UPSTREAM_CREDIT_METADATA[upstream_key]
                self.assertIn(scope_desc, readme_txt)
                self.assertIn(upstream_key, notices_txt)

    def test_w2_auditor_redos_commented_style_nesting_and_parser_edge_cases(self) -> None:
        import subprocess
        import time

        # Linear O(N) performance: 20,000 unclosed HTML comments must finish well under 1s (no ReDoS)
        t0 = time.monotonic()
        res_redos = cus.scan_text("<!--" * 20_000, path="redos.html")
        elapsed = time.monotonic() - t0
        self.assertEqual(res_redos.findings, [])
        self.assertLess(elapsed, 1.0, f"check_ui_slop ReDoS regression: took {elapsed:.2f}s")

        # Unclosed <script> at EOF does not hang or false-flag
        self.assertEqual(cus.scan_text("<script>const s = '<img src=x>';" + "a" * 50_000, path="unclosed.html").findings, [])

        # Strict document-order masking: commented/scripted <style>, self-closing <script/>/<style/>
        self.assertEqual(_rule_ids("<!-- <style>button:focus { outline: none; }</style> -->", path="a.html"), set())
        self.assertEqual(_rule_ids('<script>const c = "<style>button:focus { outline: none; }</style>";</script>', path="a.html"), set())
        self.assertIn(
            "UI-7",
            _rule_ids(
                '<!-- <style>*:focus-visible { outline: 2px solid #2563eb; }</style> --><button class="outline-none">Save</button>',
                path="a.html",
            ),
        )
        self.assertIn("UI-9", _rule_ids('<script src="/app.js" /><img src="/x.png" />', path="a.html"))
        self.assertIn("UI-7", _rule_ids('<style /><button class="outline-none">Save</button>', path="a.html"))

        # Deep JSX braces (3+ levels) & paired inline style quotes
        self.assertIn(
            "UI-8",
            _rule_ids("<div onClick={() => { setState({ open: true, meta: { id: 1 } }); }}>Click</div>", path="App.tsx"),
        )
        self.assertIn("UI-7", _rule_ids('<button style="font-family: \'Inter\'; outline: none">Save</button>', path="a.html"))
        self.assertNotIn(
            "UI-7",
            _rule_ids("<button style='font-family: \"Inter\"; outline: none; box-shadow: 0 0 0 2px #2563eb'>Save</button>", path="a.html"),
        )

        # CSS nesting, @media, @keyframes, !important, quoted semicolons, outline-style, Pass 1/Pass 2 border parity
        self.assertIn("UI-7", _rule_ids("button:focus { color: red; & .icon { fill: blue; } outline: none; }", path="a.css"))
        self.assertIn("UI-7", _rule_ids("@media (hover: hover) { button:focus { outline: none; } }", path="a.css"))
        kf_res = cus.scan_text(
            "@keyframes pulse { 0% { opacity: 0.5; } 100% { opacity: 1; } }\nbutton:focus { outline: none; }",
            path="a.css",
        )
        self.assertEqual(len(kf_res.findings), 1)
        self.assertEqual(kf_res.findings[0].rule_id, "UI-7")
        self.assertEqual(kf_res.findings[0].severity, "high")
        self.assertEqual(kf_res.findings[0].line_number, 2)
        self.assertIn("UI-7", _rule_ids("button:focus { outline: none !important; box-shadow: none !important; }", path="a.css"))
        self.assertNotIn("UI-7", _rule_ids('.note::after { content: "a; outline: none"; }', path="a.css"))
        self.assertIn("UI-7", _rule_ids("button:focus { outline-style: none; }", path="a.css"))
        self.assertNotIn("UI-7", _rule_ids("input:focus-visible { outline: none; border-color: #2563eb; }", path="a.css"))
        self.assertIn("UI-7", _rule_ids("button:focus { outline: none; border-color: #2563eb; }", path="a.css"))

        # Tailwind bare focus-visible:outline, arbitrary bracket [3px], explicit overrides of global :focus-visible
        self.assertNotIn("UI-7", _rule_ids('<button class="outline-none focus-visible:outline">Save</button>', path="App.tsx"))
        self.assertNotIn("UI-7", _rule_ids('<button class="outline-none focus-visible:ring-[3px]">Save</button>', path="App.tsx"))
        self.assertIn(
            "UI-7",
            _rule_ids(
                '<style>*:focus-visible { outline: 2px solid #2563eb; }</style><button class="focus-visible:outline-none">Bad</button>',
                path="a.html",
            ),
        )
        self.assertIn(
            "UI-7",
            _rule_ids(
                '<style>*:focus-visible { outline: 2px solid #2563eb; }</style><button style="outline: none">Bad</button>',
                path="a.html",
            ),
        )
        self.assertIn("UI-7", _rule_ids('<button style={{ outline: "none", boxShadow: "none" }}>Bad</button>', path="App.tsx"))
        self.assertNotIn("UI-7", _rule_ids('<button style={{ outline: "none", outlineOffset: "2px" }}>Ok</button>', path="App.tsx"))
        self.assertIn("UI-7", _rule_ids('<button className={`px-3 ${ok ? "outline-none" : ""}`}>Bad</button>', path="App.tsx"))

        # JSX comments, .html is_jsx=False, unclosed <label> unwound by container, PascalCase <Div>, self-closing <Label/>, str vs expr, Svelte/Vue/Angular
        self.assertIn("UI-9", _rule_ids('/* leading */ <img src="/x.png" />', path="App.tsx"))
        self.assertIn("UI-8", _rule_ids('<div onClick={fn}>x</div> // trailing', path="App.tsx"))
        self.assertIn("UI-9", _rule_ids('<div>// not a comment <img src="/x.png"></div>', path="page.html"))
        self.assertIn("UI-10", _rule_ids('<div><label>Name</div><input placeholder="Email" />', path="page.html"))
        self.assertNotIn("UI-8", _rule_ids('<Div onClick={fn}>Custom</Div>', path="App.tsx"))
        self.assertIn("UI-10", _rule_ids('<Label htmlFor="other" /><input id="email" placeholder="Email" />', path="App.tsx"))
        self.assertIn("UI-10", _rule_ids('<label htmlFor="uid">Name</label><input id={uid} placeholder="Name" />', path="App.tsx"))
        self.assertNotIn("UI-10", _rule_ids('<label for={id}>Name</label><input {id} placeholder="Name" />', path="Form.svelte"))
        self.assertNotIn("UI-10", _rule_ids('<label :for="uid">Name</label><input :id="uid" placeholder="Name" />', path="Form.vue"))
        self.assertNotIn("UI-10", _rule_ids('<label [attr.for]="uid">Name</label><input [id]="uid" placeholder="Name" />', path="form.html"))

        # Stdin CSS containing HTML tag inside comment + exact line number after multi-line masked block + single-hit dedup
        self.assertIn("UI-7", _rule_ids("/* <span> */ button:focus { outline: none; }", path="<stdin>"))
        multi_line_html = (
            "<!--\n"
            "  comment line 2\n"
            "  comment line 3\n"
            "-->\n"
            "<script>\n"
            "  const x = 1;\n"
            "</script>\n"
            '<img src="/exact-line.png" />\n'
        )
        ml_res = cus.scan_text(multi_line_html, path="page.html")
        self.assertEqual(len(ml_res.findings), 1)
        self.assertEqual(ml_res.findings[0].rule_id, "UI-9")
        self.assertEqual(ml_res.findings[0].severity, "high")
        self.assertEqual(ml_res.findings[0].line_number, 8)

        dedup_res = cus.scan_text('<button class="outline-none" style="outline: none">Save</button>', path="page.html")
        self.assertEqual([f.rule_id for f in dedup_res.findings], ["UI-7"])

        # CLI --stdin rejects > 2 MiB input cleanly without hanging
        oversized_stdin = b"a" * (cus.MAX_SCAN_FILE_BYTES + 128)
        proc_over = subprocess.run(
            [sys.executable, str(UI_SLOP_SCRIPT), "--stdin"],
            input=oversized_stdin,
            capture_output=True,
            timeout=15,
            check=False,
        )
        self.assertNotEqual(proc_over.returncode, 0)

    def test_w2_auditor_cli_directory_stop_gate_and_upstream_reconciliation(self) -> None:
        import subprocess
        import guard.upstream as guard_upstream
        from guard.hooks.stop_gate import validate_ui_slop_content

        # End-to-end CLI directory scan (--json and --summary, dirty=exit 1, clean=exit 0)
        with tempfile.TemporaryDirectory(prefix="plumbwork_uislop_cli_") as td:
            dirty_dir = Path(td) / "dirty"
            clean_dir = Path(td) / "clean"
            dirty_dir.mkdir()
            clean_dir.mkdir()
            (dirty_dir / "index.html").write_text(
                '<meta name="viewport" content="width=device-width, user-scalable=no"><img src="/a.png">',
                encoding="utf-8",
            )
            (dirty_dir / "styles.css").write_text("/* <span> */ button:focus { outline: none; }\n", encoding="utf-8")
            (dirty_dir / "App.tsx").write_text(
                '<div onClick={run}><input placeholder="Email" /></div>\n',
                encoding="utf-8",
            )
            (clean_dir / "index.html").write_text(
                '<meta name="viewport" content="width=device-width, initial-scale=1">'
                '<main><button type="button">Save</button><img src="/a.png" alt="Logo" />'
                '<label for="e">Email</label><input id="e" placeholder="you@example.com" /></main>\n',
                encoding="utf-8",
            )

            dirty_json = subprocess.run(
                [sys.executable, str(UI_SLOP_SCRIPT), str(dirty_dir), "--json"],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(dirty_json.returncode, 1, dirty_json.stderr)
            parsed = json.loads(dirty_json.stdout)
            all_findings = [item for fobj in parsed["files"] for item in fobj["findings"]]
            found_rules = {item["rule_id"] for item in all_findings}
            self.assertTrue({"UI-6", "UI-7", "UI-8", "UI-9", "UI-10"}.issubset(found_rules), parsed)
            self.assertTrue(all(item["severity"] == "high" for item in all_findings if item["rule_id"] in {"UI-6", "UI-7", "UI-8", "UI-9", "UI-10"}))

            dirty_sum = subprocess.run(
                [sys.executable, str(UI_SLOP_SCRIPT), str(dirty_dir), "--summary"],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(dirty_sum.returncode, 1)

            clean_run = subprocess.run(
                [sys.executable, str(UI_SLOP_SCRIPT), str(clean_dir), "--json"],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(clean_run.returncode, 0, clean_run.stdout + clean_run.stderr)

        # stop_gate.validate_ui_slop_content across UI-6 (index.html) and UI-7 (CSS with comment + TSX)
        ui6_hits = validate_ui_slop_content(
            "index.html",
            '<meta name="viewport" content="width=device-width, maximum-scale=1">',
        )
        self.assertTrue(any("[UI-6]" in h for h in ui6_hits), ui6_hits)
        ui7_css_hits = validate_ui_slop_content("src/styles.css", "/* <span> */ button:focus { outline: none; }")
        self.assertTrue(any("[UI-7]" in h for h in ui7_css_hits), ui7_css_hits)
        ui7_tsx_hits = validate_ui_slop_content("src/App.tsx", '<button className="outline-none">Save</button>')
        self.assertTrue(any("[UI-7]" in h for h in ui7_tsx_hits), ui7_tsx_hits)
        self.assertEqual(validate_ui_slop_content("src/styles.css", "button:focus-visible { outline: 2px solid #2563eb; }"), [])

        # Persisted upstream_state.json upgrade (9 -> 12) and rollback (12 -> 9) reconciliation
        seed_path = REPO_ROOT / "skills" / "upstream-auditor" / "upstream_state.seed.json"
        seed_12 = json.loads(seed_path.read_text(encoding="utf-8"))
        nine_repos = {
            k: v for k, v in seed_12["tracked_repositories"].items()
            if k not in ("safe-anything", "unslop-anything", "rea-games")
        }
        self.assertEqual(len(nine_repos), 9)

        with tempfile.TemporaryDirectory(prefix="plumbwork_up_reconcile_") as td:
            cfg_dir = Path(td) / "cfg"
            (cfg_dir / "skills" / "upstream-auditor").mkdir(parents=True)
            (cfg_dir / "skills" / "upstream-auditor" / "upstream_state.seed.json").write_text(
                json.dumps(seed_12), encoding="utf-8"
            )
            persisted = Path(td) / "upstream_state.json"
            state_9 = dict(seed_12)
            state_9["tracked_repositories"] = nine_repos
            persisted.write_text(json.dumps(state_9), encoding="utf-8")

            with mock.patch.dict(
                os.environ,
                {"ANTIGRAVITY_CONFIG_DIR": str(cfg_dir), "UPSTREAM_STATE_FILE": str(persisted)},
                clear=False,
            ):
                upgraded = guard_upstream.UpstreamAuditorBridge(target_dir=cfg_dir).load_state()
            self.assertEqual(len(upgraded["tracked_repositories"]), 12)
            for new_k in ("safe-anything", "unslop-anything", "rea-games"):
                self.assertIn(new_k, upgraded["tracked_repositories"])

            # Rollback: 12-repo state reconciled against a 9-repo seed cleanly drops/retires the 3 newer entries
            seed_9 = dict(seed_12)
            seed_9["tracked_repositories"] = nine_repos
            (cfg_dir / "skills" / "upstream-auditor" / "upstream_state.seed.json").write_text(
                json.dumps(seed_9), encoding="utf-8"
            )
            persisted.write_text(json.dumps(seed_12), encoding="utf-8")
            with mock.patch.dict(
                os.environ,
                {"ANTIGRAVITY_CONFIG_DIR": str(cfg_dir), "UPSTREAM_STATE_FILE": str(persisted)},
                clear=False,
            ):
                rolled_back = guard_upstream.UpstreamAuditorBridge(target_dir=cfg_dir).load_state()
            # Verify rollback never crashes and produces a valid dict with at least the 9 baseline repos
            self.assertIsInstance(rolled_back.get("tracked_repositories"), dict)
            for base_k in nine_repos:
                self.assertIn(base_k, rolled_back["tracked_repositories"])


if __name__ == "__main__":
    unittest.main()
