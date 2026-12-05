#!/usr/bin/env python3
"""Hermetic unit and integration tests for ADR-0024 W1:
  - AC-1: .harness/token_budget.json & scripts/meta_audit.py Pass 8
  - AC-2: check_ui_slop.py UI-11..UI-19 (2-tier blocking/advisory), DESIGN.md token-drift,
          reasoned inline/config ignores + unused-ignore detection, --strict, and --sarif
  - AC-3: guard/hooks/stop_gate.py UI pre-edit baseline multiset subtraction, ignore isolation,
          rename baseline lookup, pre_edit_stash wiring, and fail-closed UI/symlink/cap parity.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import hermetic  # noqa: F401  (isolates HOME/state before importing harness modules)

REPO_ROOT = Path(__file__).resolve().parent.parent
UI_SLOP_SCRIPT = REPO_ROOT / "skills" / "ui-refinery" / "scripts" / "check_ui_slop.py"
META_AUDIT_SCRIPT = REPO_ROOT / "scripts" / "meta_audit.py"

_ui_spec = importlib.util.spec_from_file_location("check_ui_slop_adr0024", UI_SLOP_SCRIPT)
cus = importlib.util.module_from_spec(_ui_spec)
sys.modules["check_ui_slop_adr0024"] = cus
_ui_spec.loader.exec_module(cus)

from guard.hooks import stop_gate  # noqa: E402
from scripts.meta_audit import MetaAuditEngine  # noqa: E402


def _run_ui_cli(*args: str, stdin: str | None = None, cwd: Path | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    return subprocess.run(
        [sys.executable, str(UI_SLOP_SCRIPT), *args],
        input=stdin,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        cwd=str(cwd) if cwd is not None else None,
        timeout=30,
    )


def _rule_ids(text: str, **kwargs) -> set[str]:
    return {f.rule_id for f in cus.scan_text(text, **kwargs).findings}


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    env = dict(
        os.environ,
        GIT_AUTHOR_NAME="Plumbwork Test",
        GIT_AUTHOR_EMAIL="test@plumbwork.local",
        GIT_COMMITTER_NAME="Plumbwork Test",
        GIT_COMMITTER_EMAIL="test@plumbwork.local",
    )
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=15,
    )


class TestAdr0024Pass8TokenBudgets(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="plumbwork_p8_")
        self.tmp = Path(self._tmp.name).resolve()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_checkout(self, *, budget: dict | None = None, stop_gate_src: str | None = None) -> Path:
        root = self.tmp / "checkout"
        (root / "scripts").mkdir(parents=True, exist_ok=True)
        (root / "skills" / "demo").mkdir(parents=True, exist_ok=True)
        (root / "agents").mkdir(parents=True, exist_ok=True)
        (root / "guard" / "hooks").mkdir(parents=True, exist_ok=True)
        (root / ".harness").mkdir(parents=True, exist_ok=True)

        (root / "scripts" / "meta_audit.py").write_text("# marker\n", encoding="utf-8", newline="\n")
        (root / "skills" / "demo" / "SKILL.md").write_text("# Demo skill\n", encoding="utf-8", newline="\n")
        (root / "agents" / "auditor.md").write_text("# Auditor\n", encoding="utf-8", newline="\n")
        (root / "guard" / "hooks" / "stop_gate.py").write_text(
            stop_gate_src
            if stop_gate_src is not None
            else "_STOP_GATE_UI_MAX_FINDINGS_PER_FILE = 3\n_STOP_GATE_UI_FINDING_MAX_BYTES = 320\n",
            encoding="utf-8",
            newline="\n",
        )
        if budget is not None:
            (root / ".harness" / "token_budget.json").write_text(
                json.dumps(budget, indent=2),
                encoding="utf-8",
                newline="\n",
            )
        return root

    def test_real_repo_passes_pass8_strict(self) -> None:
        eng = MetaAuditEngine(REPO_ROOT)
        eng.pass8_token_budgets()
        self.assertEqual(eng.findings, [], f"Unexpected Pass 8 findings: {eng.findings}")

        proc = subprocess.run(
            [sys.executable, str(META_AUDIT_SCRIPT), "--pass", "8", "--strict"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_synthetic_non_checkout_skips_pass8_cleanly(self) -> None:
        mini = self.tmp / "mini"
        (mini / "skills" / "a").mkdir(parents=True, exist_ok=True)
        (mini / "skills" / "a" / "SKILL.md").write_text("# Mini\n", encoding="utf-8", newline="\n")
        eng = MetaAuditEngine(mini)
        eng.pass8_token_budgets()
        self.assertEqual(eng.findings, [])

    def test_checkout_missing_or_corrupt_budget_fails_critical(self) -> None:
        root = self._make_checkout(budget=None)
        eng = MetaAuditEngine(root)
        eng.pass8_token_budgets()
        self.assertTrue(any(f.severity == "CRITICAL" and "Missing" in f.message for f in eng.findings))

        (root / ".harness" / "token_budget.json").write_text("{bad json", encoding="utf-8", newline="\n")
        eng2 = MetaAuditEngine(root)
        eng2.pass8_token_budgets()
        self.assertTrue(any(f.severity == "CRITICAL" and "Failed to parse" in f.message for f in eng2.findings))

    def test_uncapped_overcap_stale_bool_workflow_and_runtime_caps(self) -> None:
        good_budget = {
            "schema_version": 1,
            "files": {
                "skills/demo/SKILL.md": 512,
                "agents/auditor.md": 512,
            },
            "workflows": {
                "demo-flow": {
                    "loads": ["skills/demo/SKILL.md", "agents/auditor.md"],
                    "max_bytes": 1024,
                }
            },
            "runtime_caps": {
                "stop_gate_ui_max_findings_per_file": 3,
                "stop_gate_ui_finding_max_bytes": 320,
            },
        }
        root = self._make_checkout(budget=good_budget)
        eng = MetaAuditEngine(root)
        eng.pass8_token_budgets()
        self.assertEqual(eng.findings, [])

        # 1. Uncapped file + stale entry + bool cap + over-cap workflow
        (root / "skills" / "demo" / "extra.md").write_text("# Extra\n", encoding="utf-8", newline="\n")
        bad_budget = {
            "files": {
                "skills/demo/SKILL.md": 5,         # over-cap
                "agents/auditor.md": True,          # bool cap rejected
                "skills/deleted/SKILL.md": 1000,    # stale entry -> WARNING
            },
            "workflows": {
                "too-small": {
                    "loads": ["skills/demo/SKILL.md", "agents/auditor.md"],
                    "max_bytes": 10,
                }
            },
            "runtime_caps": {
                "stop_gate_ui_max_findings_per_file": 2,   # stop_gate.py has 3 -> CRITICAL
                "stop_gate_ui_finding_max_bytes": 320,
            },
        }
        (root / ".harness" / "token_budget.json").write_text(json.dumps(bad_budget), encoding="utf-8", newline="\n")
        eng2 = MetaAuditEngine(root)
        eng2.pass8_token_budgets()
        msgs = [(f.severity, f.message) for f in eng2.findings]
        self.assertTrue(any(sev == "CRITICAL" and "has no cap" in m for sev, m in msgs), msgs)
        self.assertTrue(any(sev == "CRITICAL" and "exceeding its 5-byte budget cap" in m for sev, m in msgs), msgs)
        self.assertTrue(any(sev == "CRITICAL" and "Invalid per-file byte cap" in m for sev, m in msgs), msgs)
        self.assertTrue(any(sev == "WARNING" and "Stale token budget entry" in m for sev, m in msgs), msgs)
        self.assertTrue(any(sev == "CRITICAL" and "Workflow `too-small`" in m for sev, m in msgs), msgs)
        self.assertTrue(any(sev == "CRITICAL" and "_STOP_GATE_UI_MAX_FINDINGS_PER_FILE" in m for sev, m in msgs), msgs)

        # 2. Unparseable stop_gate.py fails CRITICAL
        (root / "guard" / "hooks" / "stop_gate.py").write_text("def broken(:\n", encoding="utf-8", newline="\n")
        eng3 = MetaAuditEngine(root)
        eng3.pass8_token_budgets()
        self.assertTrue(any(f.severity == "CRITICAL" and "Failed to verify" in f.message for f in eng3.findings))

    def test_pass8_run_all_passes_tampering_rebind_nul_annassign_and_symlinks(self) -> None:
        base_budget = {
            "schema_version": 1,
            "files": {
                "skills/demo/SKILL.md": 512,
                "agents/auditor.md": 512,
            },
            "workflows": {
                "demo-flow": {
                    "loads": ["skills/demo/SKILL.md", "agents/auditor.md"],
                    "max_bytes": 1024,
                }
            },
            "runtime_caps": {
                "stop_gate_ui_max_findings_per_file": 3,
                "stop_gate_ui_finding_max_bytes": 320,
            },
        }
        # 1. Typed ast.AnnAssign constants pass cleanly
        root = self._make_checkout(
            budget=base_budget,
            stop_gate_src="_STOP_GATE_UI_MAX_FINDINGS_PER_FILE: int = 3\n_STOP_GATE_UI_FINDING_MAX_BYTES: int = 320\n",
        )
        eng_ok = MetaAuditEngine(root)
        eng_ok.pass8_token_budgets()
        self.assertEqual(eng_ok.findings, [])

        # 2. run_all_passes() runs Pass 8 (detects over-cap runtime_caps._STOP_GATE_UI_FINDING_MAX_BYTES)
        (root / "guard" / "hooks" / "stop_gate.py").write_text(
            "_STOP_GATE_UI_MAX_FINDINGS_PER_FILE = 3\n_STOP_GATE_UI_FINDING_MAX_BYTES = 999\n",
            encoding="utf-8",
            newline="\n",
        )
        all_findings = MetaAuditEngine(root).run_all_passes()
        self.assertTrue(
            any("Pass 8" in f.pass_name and f.severity == "CRITICAL" and "_STOP_GATE_UI_FINDING_MAX_BYTES" in f.message for f in all_findings),
            all_findings,
        )

        # 3. Constant rebinding tampering (= None, += 999, nested if True:) & NUL byte fail CRITICAL
        for tampered in (
            "_STOP_GATE_UI_MAX_FINDINGS_PER_FILE = 3\n_STOP_GATE_UI_FINDING_MAX_BYTES = 320\n_STOP_GATE_UI_MAX_FINDINGS_PER_FILE = None\n",
            "_STOP_GATE_UI_MAX_FINDINGS_PER_FILE = 3\n_STOP_GATE_UI_FINDING_MAX_BYTES = 320\n_STOP_GATE_UI_MAX_FINDINGS_PER_FILE += 10\n",
            "_STOP_GATE_UI_MAX_FINDINGS_PER_FILE = 3\n_STOP_GATE_UI_FINDING_MAX_BYTES = 320\nif True:\n    _STOP_GATE_UI_FINDING_MAX_BYTES = 9999\n",
            "_STOP_GATE_UI_MAX_FINDINGS_PER_FILE = 3\n\x00_STOP_GATE_UI_FINDING_MAX_BYTES = 320\n",
        ):
            (root / "guard" / "hooks" / "stop_gate.py").write_bytes(tampered.encode("utf-8"))
            eng_t = MetaAuditEngine(root)
            eng_t.pass8_token_budgets()
            self.assertTrue(any(f.severity == "CRITICAL" for f in eng_t.findings), (tampered, eng_t.findings))

        # Restore valid stop_gate.py; check missing workflow member, cap=0, and non-dict schema
        (root / "guard" / "hooks" / "stop_gate.py").write_text(
            "_STOP_GATE_UI_MAX_FINDINGS_PER_FILE = 3\n_STOP_GATE_UI_FINDING_MAX_BYTES = 320\n",
            encoding="utf-8",
            newline="\n",
        )
        bad_wf = dict(base_budget, workflows={"broken": {"loads": ["skills/demo/missing.md"], "max_bytes": 100}})
        (root / ".harness" / "token_budget.json").write_text(json.dumps(bad_wf), encoding="utf-8", newline="\n")
        eng_wf = MetaAuditEngine(root)
        eng_wf.pass8_token_budgets()
        self.assertTrue(any(f.severity == "CRITICAL" and "missing/uncapped" in f.message for f in eng_wf.findings))

        (root / ".harness" / "token_budget.json").write_text("[]", encoding="utf-8", newline="\n")
        eng_nd = MetaAuditEngine(root)
        eng_nd.pass8_token_budgets()
        self.assertTrue(any(f.severity == "CRITICAL" and "JSON object" in f.message for f in eng_nd.findings))

        # 4. POSIX symlink attacks on .md, skills/, and .harness/token_budget.json all fail CRITICAL
        if os.name != "nt":
            (root / ".harness" / "token_budget.json").write_text(json.dumps(base_budget), encoding="utf-8", newline="\n")
            ext_md = self.tmp / "external_huge.md"
            ext_md.write_text("# Huge\n" * 500, encoding="utf-8", newline="\n")
            sym_md = root / "skills" / "demo" / "injected.md"
            sym_md.symlink_to(ext_md)
            eng_sm = MetaAuditEngine(root)
            eng_sm.pass8_token_budgets()
            self.assertTrue(any(f.severity == "CRITICAL" and "Symlinked Markdown" in f.message for f in eng_sm.findings))
            sym_md.unlink()

            sym_b = root / ".harness" / "token_budget.json"
            real_b = self.tmp / "real_budget.json"
            real_b.write_text(json.dumps(base_budget), encoding="utf-8", newline="\n")
            sym_b.unlink()
            sym_b.symlink_to(real_b)
            eng_sb = MetaAuditEngine(root)
            eng_sb.pass8_token_budgets()
            self.assertTrue(any(f.severity == "CRITICAL" and "Symlinked segment" in f.message for f in eng_sb.findings))


class TestAdr0024ExtendedUiSlopRules(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="plumbwork_ui_")
        self.tmp = Path(self._tmp.name).resolve()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_ui11_gradient_text_positive_and_negative(self) -> None:
        self.assertIn(
            "UI-11",
            _rule_ids('<h1 class="bg-gradient-to-r from-blue-600 to-cyan-500 bg-clip-text text-transparent">Title</h1>'),
        )
        self.assertIn(
            "UI-11",
            _rule_ids(".title { background: linear-gradient(90deg, #2563eb, #0ea5e9); -webkit-background-clip: text; }", path="a.css"),
        )
        self.assertNotIn("UI-11", _rule_ids('<h1 class="text-slate-900 font-bold">Title</h1>'))
        self.assertNotIn("UI-11", _rule_ids('<!-- <h1 class="bg-gradient-to-r bg-clip-text">Comment</h1> -->'))

    def test_ui12_side_tab_positive_and_exemptions(self) -> None:
        self.assertIn("UI-12", _rule_ids('<div class="rounded-lg border-l-4 border-blue-600 p-4">Card</div>'))
        self.assertIn(
            "UI-12",
            _rule_ids(".card { border-radius: 8px; border-left: 4px solid #2563eb; }", path="card.css"),
        )
        # Exemptions: blockquote, alert/status roles, 1px hairline, sharp non-rounded container
        self.assertNotIn("UI-12", _rule_ids('<blockquote class="rounded-lg border-l-4 border-blue-600 pl-4">Quote</blockquote>'))
        self.assertNotIn("UI-12", _rule_ids('<div role="alert" class="rounded-lg border-l-4 border-red-600 p-4">Error</div>'))
        self.assertNotIn("UI-12", _rule_ids('<div role="status" class="rounded-md border-l-4 border-green-600 p-3">Ready</div>'))
        self.assertNotIn("UI-12", _rule_ids('<div class="rounded-lg border-l border-slate-200 p-4">Hairline</div>'))
        self.assertNotIn("UI-12", _rule_ids('<div class="border-l-4 border-blue-600 p-4">Sharp</div>'))

    def test_ui13_skipped_heading_positive_and_fragment_negative(self) -> None:
        self.assertIn("UI-13", _rule_ids("<main><h1>Title</h1><h3>Skipped h2</h3></main>"))
        self.assertIn("UI-13", _rule_ids("<section><h2>Sub</h2><h4>Skipped h3</h4></section>"))
        # Fragments starting at h2 without an earlier h1 and sequential headings must NOT fire
        self.assertNotIn("UI-13", _rule_ids("<section><h2>Panel</h2><h3>Subpanel</h3></section>"))
        self.assertNotIn("UI-13", _rule_ids("<main><h1>Title</h1><h2>Sub</h2><h3>Detail</h3><h2>Next</h2></main>"))

    def test_ui14_typo_legibility_non_heading_tracking_and_uppercase_body(self) -> None:
        self.assertIn("UI-14", _rule_ids(".body-copy { letter-spacing: -0.06em; }", path="copy.css"))
        self.assertIn("UI-14", _rule_ids('<p class="tracking-[-0.06em]">Dense body</p>'))
        long_upper = "<p class=\"uppercase\">" + ("THIS IS A LONG BODY PARAGRAPH SET IN ALL CAPS FOR NO GOOD REASON. " * 2) + "</p>"
        self.assertIn("UI-14", _rule_ids(long_upper))
        # Display headings with tight tracking & short uppercase labels are exempt
        self.assertNotIn("UI-14", _rule_ids("h1, .display-hero { letter-spacing: -0.06em; }", path="hero.css"))
        self.assertNotIn("UI-14", _rule_ids('<h1 class="tracking-[-0.06em]">Display Title</h1>'))
        self.assertNotIn("UI-14", _rule_ids('<p class="uppercase">Short label</p>'))
        self.assertNotIn("UI-14", _rule_ids(".body-copy { letter-spacing: -0.03em; }", path="copy.css"))

    def test_ui15_to_ui18_advisory_rules_and_exemptions(self) -> None:
        # UI-15 hard offset shadow
        self.assertIn("UI-15", _rule_ids(".btn { box-shadow: 4px 4px 0 #111111; }", path="btn.css"))
        self.assertIn("UI-15", _rule_ids('<button class="shadow-[4px_4px_0_#000]">Go</button>'))
        self.assertNotIn("UI-15", _rule_ids(".btn { box-shadow: 4px 4px 0 #111111; }", path="btn.css", mode="game"))
        self.assertNotIn("UI-15", _rule_ids(".btn { box-shadow: 0 4px 12px rgba(0,0,0,0.15); }", path="btn.css"))

        # UI-16 thin border + wide soft shadow (never shadow-md)
        self.assertIn("UI-16", _rule_ids('<div class="border border-slate-200 shadow-xl p-4">Card</div>'))
        self.assertIn("UI-16", _rule_ids(".panel { border: 1px solid #e2e8f0; box-shadow: 0 10px 24px rgba(0,0,0,0.2); }", path="p.css"))
        self.assertNotIn("UI-16", _rule_ids('<div class="border border-slate-200 shadow-md p-4">Card</div>'))

        # UI-17 kicker / eyebrow before heading
        self.assertIn("UI-17", _rule_ids('<span class="eyebrow">Features</span><h2>Built for speed</h2>'))
        self.assertIn("UI-17", _rule_ids('<span class="uppercase rounded-full tracking-widest text-xs">Beta</span><h1>Launch</h1>'))
        self.assertNotIn("UI-17", _rule_ids('<p>Intro sentence</p><h2>Built for speed</h2>'))

        # UI-18 decorative stripes / 2-axis CSS grid
        self.assertIn("UI-18", _rule_ids(".bg { background-image: repeating-linear-gradient(45deg, #111 0 10px, #222 10px 20px); }", path="bg.css"))
        grid_css = ".grid { background-image: linear-gradient(to right, #eee 1px, transparent 1px), linear-gradient(to bottom, #eee 1px, transparent 1px); }"
        self.assertIn("UI-18", _rule_ids(grid_css, path="bg.css"))
        self.assertNotIn("UI-18", _rule_ids(grid_css, path="bg.css", mode="game"))

    def test_ui19_design_md_frontmatter_and_clause_prose_drift(self) -> None:
        # 1. Canonical 1-level Plumbwork frontmatter + prose negative clause
        design_md = self.tmp / "DESIGN.md"
        design_md.write_text(
            '---\n'
            'name: "Demo App"\n'
            'colors:\n'
            '  primary: "#2563EB"\n'
            '  surface: "#F8FAFC"\n'
            'fonts:\n'
            '  sans: "Plus Jakarta Sans, system-ui, sans-serif"\n'
            'font-sizes:\n'
            '  body: "16px"\n'
            'rounded:\n'
            '  md: "8px"\n'
            '---\n\n'
            '# Demo Design\n'
            'Use #0F172A instead of #FF00FF for primary ink. Never use #991122.\n',
            encoding="utf-8",
            newline="\n",
        )
        css_file = self.tmp / "app.css"
        css_file.write_text(
            ".ok { color: #2563eb; background-color: var(--bg); font-family: 'Plus Jakarta Sans', sans-serif; border-radius: 8px; font-size: 16px; }\n"
            ".drift-color { color: #ff00ff; }\n"
            ".drift-font { font-family: 'Comic Sans MS', sans-serif; }\n"
            ".drift-radius { border-radius: 19px; }\n"
            ".drift-size { font-size: 27px; }\n",
            encoding="utf-8",
            newline="\n",
        )
        rep = cus.scan_text(css_file.read_text(encoding="utf-8"), path=str(css_file))
        ui19_spans = [f.matched_span for f in rep.findings if f.rule_id == "UI-19"]
        self.assertEqual(len(ui19_spans), 4, ui19_spans)
        self.assertTrue(any("#ff00ff" in s for s in ui19_spans))
        self.assertTrue(any("Comic Sans MS" in s for s in ui19_spans))
        self.assertTrue(any("19px" in s for s in ui19_spans))
        self.assertTrue(any("27px" in s for s in ui19_spans))

        # 2. Google Labs 2-level typography frontmatter
        gl_design = (
            '---\n'
            'typography:\n'
            '  display:\n'
            '    fontFamily: "Cormorant Garamond, Georgia, serif"\n'
            '    fontSize: "4.5rem"\n'
            '---\n'
        )
        toks = cus.parse_design_md_tokens(gl_design)
        self.assertIn("cormorant garamond", toks.fonts)
        self.assertIn(72.0, toks.font_sizes_px)

        # 3. Synthetic non-existent path must NOT auto-discover DESIGN.md from cwd
        syn_rep = cus.scan_text(".x { color: #ff00ff; }", path="nonexistent_synthetic.css")
        self.assertNotIn("UI-19", {f.rule_id for f in syn_rep.findings})

    def test_reasoned_ignores_unused_ignores_strict_sarif_and_symlink_refusal(self) -> None:
        # Inline reasoned ignore works; blank reason or wildcard does NOT; unused tracked
        html = (
            "<!-- plumbwork-ui-ignore-next-line UI-11: approved brand hero mark -->\n"
            '<h1 class="bg-gradient-to-r from-blue-500 to-teal-500 bg-clip-text">Hero</h1>\n'
            "<!-- plumbwork-ui-ignore-next-line UI-11:   -->\n"
            '<h2 class="bg-gradient-to-r from-blue-500 to-teal-500 bg-clip-text">Unignored</h2>\n'
            "<!-- plumbwork-ui-ignore-next-line UI-12: stale ignore that matches nothing -->\n"
            "<p>Clean paragraph</p>\n"
        )
        rep = cus.scan_text(html, path="page.html")
        self.assertEqual([(f.rule_id, f.line_number) for f in rep.findings], [("UI-11", 4)])
        self.assertEqual(len(rep.unused_ignores), 1)
        self.assertEqual(rep.unused_ignores[0].rule_id, "UI-12")

        # --no-ignores bypasses inline ignore
        rep_raw = cus.scan_text(html, path="page.html", use_ignores=False)
        self.assertEqual([f.line_number for f in rep_raw.findings if f.rule_id == "UI-11"], [2, 4])

        # Advisory-only CLI exit codes: 0 default, 1 with --strict, PASS (1 advisory) in --summary
        adv_file = self.tmp / "adv.css"
        adv_file.write_text(".box { box-shadow: 4px 4px 0 #111; }\n", encoding="utf-8", newline="\n")
        res_def = _run_ui_cli("--summary", str(adv_file))
        self.assertEqual(res_def.returncode, 0, res_def.stdout + res_def.stderr)
        self.assertIn("Status: PASS (1 advisory)", res_def.stdout)
        res_strict = _run_ui_cli("--strict", "--summary", str(adv_file))
        self.assertEqual(res_strict.returncode, 1)
        self.assertIn("Status: FAIL (Action Required)", res_strict.stdout)

        # --sarif emits SARIF 2.1.0 and respects exit codes; mutual exclusion exits 2
        res_sarif = _run_ui_cli("--sarif", "--strict", str(adv_file))
        self.assertEqual(res_sarif.returncode, 1)
        sarif_doc = json.loads(res_sarif.stdout)
        self.assertEqual(sarif_doc["version"], "2.1.0")
        self.assertEqual(sarif_doc["runs"][0]["results"][0]["ruleId"], "UI-15")
        self.assertEqual(sarif_doc["runs"][0]["results"][0]["level"], "note")
        self.assertEqual(_run_ui_cli("--json", "--sarif", str(adv_file)).returncode, 2)

        # Config ignoreFiles / ignoreRules refuse blanket blocking suppression, allow advisory, track unused
        bad_cfg = self.tmp / ".plumbwork-ui-ignore.json"
        bad_cfg.write_text(
            json.dumps({"ignoreRules": [{"rule": "UI-5", "reason": "attempting blanket disable"}]}),
            encoding="utf-8",
            newline="\n",
        )
        self.assertEqual(_run_ui_cli(str(adv_file)).returncode, 2)

        good_cfg = {
            "ignoreRules": [{"rule": "UI-15", "reason": "neobrutalist theme"}],
            "ignoreValues": [{"rule": "UI-16", "value": "never-matched", "reason": "stale entry"}],
        }
        bad_cfg.write_text(json.dumps(good_cfg), encoding="utf-8", newline="\n")
        res_ok = _run_ui_cli("--strict", str(adv_file))
        self.assertEqual(res_ok.returncode, 0, res_ok.stdout + res_ok.stderr)
        res_unused = _run_ui_cli("--check-unused-ignores", str(adv_file))
        self.assertEqual(res_unused.returncode, 1, res_unused.stdout + res_unused.stderr)

        # Explicit missing or symlinked --design-md exits 2
        self.assertEqual(_run_ui_cli("--design-md", str(self.tmp / "missing.md"), str(adv_file)).returncode, 2)
        if os.name != "nt":
            target_d = self.tmp / "real_design.md"
            target_d.write_text("# Design\n", encoding="utf-8", newline="\n")
            sym_d = self.tmp / "sym_design.md"
            sym_d.symlink_to(target_d)
            self.assertEqual(_run_ui_cli("--design-md", str(sym_d), str(adv_file)).returncode, 2)

    def test_extended_rules_redos_timing_bound(self) -> None:
        adversarial = (
            "<div class=\"" + ("rounded-lg border-l-4 " * 200) + "\">"
            + ("<span class=\"eyebrow\">" + "x" * 100 + "</span>") * 50
            + "</div>\n"
            + "<style>" + (".a { background-image: linear-gradient(to right, #111 1px, transparent 1px); }\n" * 200) + "</style>"
        )
        t0 = time.monotonic()
        cus.scan_text(adversarial, path="adv.html", load_design_system=False)
        self.assertLess(time.monotonic() - t0, 1.0)

        # Quadratic ReDoS regression probes (N=50_000) for _has_hard_offset_shadow & _DESIGN_BOTH_HEADING_RE
        shadow_bomb = '.a { box-shadow: 4px 4px 0 ' + (' ' * 50_000) + '";"; }'
        t1 = time.monotonic()
        cus.scan_text(shadow_bomb, path="bomb.css", use_ignores=False, load_design_system=False)
        self.assertLess(time.monotonic() - t1, 0.5)

        heading_bomb = "# Avoid do" + (" " * 50_000) + "x\nUse #2563EB.\n"
        t2 = time.monotonic()
        cus.parse_design_md_tokens(heading_bomb)
        self.assertLess(time.monotonic() - t2, 0.5)

    def test_auditor_hardening_style_blocks_negatives_strict_parsers_and_ancestor_symlinks(self) -> None:
        # 1. <style> blocks in HTML/Vue & stdin CSS
        html_style = (
            "<style>.t { background: linear-gradient(90deg, #2563eb, #0ea5e9); background-clip: text; }"
            " .c { border-radius: 8px; border-left: 4px solid #2563eb; }"
            " .b { letter-spacing: -0.05em; }</style><main><h1>Ok</h1></main>"
        )
        ids_html_style = _rule_ids(html_style, path="app.html")
        self.assertTrue({"UI-11", "UI-12", "UI-14"}.issubset(ids_html_style), ids_html_style)
        res_stdin_css = _run_ui_cli("--json", "-", stdin=".b { box-shadow: 4px 4px 0 #000; }")
        self.assertEqual(res_stdin_css.returncode, 0)
        stdin_data = json.loads(res_stdin_css.stdout)
        self.assertEqual(stdin_data["advisory_findings"], 1)
        self.assertEqual(stdin_data["blocking_findings"], 0)

        # 2. UI-11 single-factor negatives (prevent and->or mutation) + inline positive
        self.assertNotIn("UI-11", _rule_ids('<div class="bg-gradient-to-r from-blue-600 to-cyan-500">No clip</div>'))
        self.assertNotIn("UI-11", _rule_ids('<div class="bg-clip-text text-slate-900">No gradient</div>'))
        self.assertNotIn("UI-11", _rule_ids(".g { background-image: linear-gradient(90deg, #111, #333); }", path="g.css"))
        self.assertIn("UI-11", _rule_ids('<span style="background: linear-gradient(90deg,#111,#333); background-clip: text">X</span>'))

        # 3. UI-12 CSS exemptions & inline positive; UI-14 split selectors & boundary values
        self.assertNotIn("UI-12", _rule_ids("blockquote { border-radius: 8px; border-left: 4px solid #2563eb; }", path="q.css"))
        self.assertNotIn("UI-12", _rule_ids(".x { border-radius: 8px; border-left: 4px solid transparent; }", path="q.css"))
        self.assertIn("UI-12", _rule_ids('<div style="border-radius: 8px; border-right: 3px solid #2563eb">Tab</div>'))
        self.assertNotIn("UI-14", _rule_ids("h1 { letter-spacing: -0.06em; }", path="h.css"))
        self.assertNotIn("UI-14", _rule_ids(".display-hero { letter-spacing: -0.06em; }", path="h.css"))
        self.assertIn("UI-14", _rule_ids('<span style="letter-spacing: -0.05em">Tight</span>'))
        self.assertNotIn("UI-14", _rule_ids('<p class="uppercase">' + ("A" * 59) + "</p>"))
        self.assertIn("UI-14", _rule_ids('<p class="uppercase">' + ("A" * 60) + "</p>"))

        # 4. UI-17 <h4> & <section> reset negatives; UI-16/UI-18 single-factor negatives
        self.assertNotIn("UI-17", _rule_ids('<span class="eyebrow">Tag</span><h4>Sub</h4>'))
        self.assertNotIn("UI-17", _rule_ids('<span class="eyebrow">Tag</span><section><h2>Next</h2></section>'))
        self.assertNotIn("UI-16", _rule_ids('<div class="shadow-xl p-4">No border</div>'))
        self.assertNotIn("UI-18", _rule_ids(".g { background-image: linear-gradient(to right, #eee 1px, transparent 1px); }", path="g.css"))

        # 5. UI-19 prose tokens, var() fallback, strict malformed frontmatter, & explicit empty --design-md no-fallback
        proj = self.tmp / "proj_d"
        proj.mkdir()
        (proj / "DESIGN.md").write_text(
            "---\ncolors:\n  primary: \"#2563EB\"\n---\nUse #0F172A instead of #991122.\n",
            encoding="utf-8",
            newline="\n",
        )
        ok_css = proj / "ok.css"
        ok_css.write_text(".a { color: #0f172a; background-color: var(--x, #ff00ff); border-color: #ffffff; }\n", encoding="utf-8", newline="\n")
        self.assertNotIn("UI-19", _rule_ids(ok_css.read_text(encoding="utf-8"), path=str(ok_css)))
        bad_prose_css = proj / "bad.css"
        bad_prose_css.write_text(".a { color: #991122; }\n", encoding="utf-8", newline="\n")
        self.assertIn("UI-19", _rule_ids(bad_prose_css.read_text(encoding="utf-8"), path=str(bad_prose_css)))

        # Explicit empty --design-md must NOT fall back to ancestor DESIGN.md
        empty_d = proj / "EMPTY_DESIGN.md"
        empty_d.write_text("# Empty notes only\n", encoding="utf-8", newline="\n")
        res_empty_d = _run_ui_cli("--json", "--design-md", str(empty_d), str(bad_prose_css))
        self.assertEqual(res_empty_d.returncode, 0, res_empty_d.stderr)
        self.assertEqual(json.loads(res_empty_d.stdout)["total_findings"], 0)

        # Malformed frontmatter (unclosed ---, tab indent, unquoted hex) -> exit 2
        for bad_fm in ("---\ncolors:\n  a: \"#111111\"\n", "---\ncolors:\n\ta: \"#111111\"\n---\n", "---\ncolors:\n  a: #2563EB\n---\n"):
            mf = proj / "BAD_DESIGN.md"
            mf.write_text(bad_fm, encoding="utf-8", newline="\n")
            self.assertEqual(_run_ui_cli("--design-md", str(mf), str(ok_css)).returncode, 2, bad_fm)

        # 6. Quote-aware inline ignores (<input accept="image/*"> and JS string literal immunity) + file/CSS/JS comments
        q_html = (
            '<input accept="image/*" aria-label="Upload" />\n'
            '<!-- plumbwork-ui-ignore-next-line UI-11: approved hero -->\n'
            '<h1 class="bg-gradient-to-r from-blue-500 to-teal-500 bg-clip-text">Hero</h1>\n'
        )
        self.assertNotIn("UI-11", _rule_ids(q_html, path="q.html"))
        js_str_fake = 'const s = "/* plumbwork-ui-ignore-file UI-5: fake */";\n<a href="#">dead</a>\n'
        self.assertIn("UI-5", _rule_ids(js_str_fake, path="App.tsx"))
        css_ign = "/* plumbwork-ui-ignore-file UI-15: brutalist demo */\n.b { box-shadow: 4px 4px 0 #111; }\n"
        self.assertNotIn("UI-15", _rule_ids(css_ign, path="b.css"))

        # 7. ignoreFiles blocks advisory only (never UI-5), active ignoreValues, typo/non-list/1-char blocking refusal, --summary/--sarif unused ignores
        ign_dir = self.tmp / "ign_test"
        ign_dir.mkdir()
        target_html = ign_dir / "page.html"
        target_html.write_text('<a href="#">dead</a><div class="border shadow-xl">x</div>\n', encoding="utf-8", newline="\n")
        cfg_file = ign_dir / ".plumbwork-ui-ignore.json"
        cfg_file.write_text(
            json.dumps({
                "ignoreFiles": [{"path": "page.html", "reason": "fixture file"}],
                "ignoreValues": [{"rule": "UI-17", "value": "never-matches", "reason": "stale entry"}],
            }),
            encoding="utf-8",
            newline="\n",
        )
        res_if = _run_ui_cli("--json", "--check-unused-ignores", str(target_html))
        self.assertEqual(res_if.returncode, 1)
        data_if = json.loads(res_if.stdout)
        # UI-5 (blocking) MUST survive ignoreFiles; UI-16 (advisory) suppressed; stale UI-17 reported unused
        self.assertEqual([f["rule_id"] for f in data_if["files"][0]["findings"]], ["UI-5"])
        self.assertEqual(len(data_if["unused_ignores"]), 1)

        # --check-unused-ignores visible in --summary and --sarif
        clean_html = ign_dir / "clean.html"
        clean_html.write_text("<main><p>Clean</p></main>\n", encoding="utf-8", newline="\n")
        res_sum_u = _run_ui_cli("--summary", "--check-unused-ignores", str(clean_html))
        self.assertEqual(res_sum_u.returncode, 1)
        self.assertIn("Status: FAIL", res_sum_u.stdout)
        self.assertIn("Unused UI ignores", res_sum_u.stdout)
        res_sarif_u = _run_ui_cli("--sarif", "--check-unused-ignores", str(clean_html))
        self.assertEqual(res_sarif_u.returncode, 1)
        self.assertTrue(any(r["ruleId"] == "UI-UNUSED-IGNORE" for r in json.loads(res_sarif_u.stdout)["runs"][0]["results"]))

        # Active scoped ignoreValues for blocking UI-5 (requires file + >=4 chars) vs rejected 1-char / typo / non-list
        cfg_file.write_text(
            json.dumps({"ignoreValues": [{"rule": "UI-5", "value": 'href="#"', "file": "page.html", "reason": "documented stub"}]}),
            encoding="utf-8",
            newline="\n",
        )
        self.assertEqual(_run_ui_cli(str(target_html)).returncode, 0)
        self.assertEqual(_run_ui_cli("--no-ignores", str(target_html)).returncode, 1)

        for bad_cfg_payload in (
            {"ignoreValues": 123},
            {"ignoreValues": [{"rule": "UI-5", "value": "=", "file": "page.html", "reason": "too broad"}]},
            {"ignoreValues": [{"rule": "UI-5", "value": 'href="#"', "reason": "missing file scope"}]},
            {"ignoreValues": [{"rule": "UI-15", "value": "4px 4px", "path": "page.html", "reason": "wrong key name"}]},
        ):
            cfg_file.write_text(json.dumps(bad_cfg_payload), encoding="utf-8", newline="\n")
            self.assertEqual(_run_ui_cli(str(target_html)).returncode, 2, bad_cfg_payload)

        # 8. Symlinked ancestor directory escape refused (exit 2)
        if os.name != "nt":
            outside = self.tmp / "outside_escape"
            (outside / "ui").mkdir(parents=True)
            (outside / ".plumbwork-ui-ignore.json").write_text(
                json.dumps({"ignoreRules": [{"rule": "UI-15", "reason": "outside"}]}),
                encoding="utf-8",
                newline="\n",
            )
            (outside / "ui" / "p.html").write_text('<a href="#">dead</a>\n', encoding="utf-8", newline="\n")
            inner_repo = self.tmp / "inner_repo"
            (inner_repo / ".git").mkdir(parents=True)
            (inner_repo / "src").mkdir()
            (inner_repo / "src" / "link_ui").symlink_to(outside / "ui")
            self.assertEqual(_run_ui_cli(str(inner_repo / "src" / "link_ui" / "p.html")).returncode, 2)


class TestAdr0024StopGateUiBaselineAndFailClosed(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="plumbwork_sg_ui_")
        self.tmp = Path(self._tmp.name).resolve()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_validate_ui_slop_content_blocking_tier_ignore_isolation_multiset_and_bounds(self) -> None:
        # 1. Blocking UI-11..UI-14 fire; advisory UI-15..UI-18 never block Stop
        blocking_html = '<h1 class="bg-gradient-to-r from-blue-600 to-cyan-500 bg-clip-text">Hi</h1>'
        hits = stop_gate.validate_ui_slop_content("src/Hero.tsx", blocking_html)
        self.assertEqual(len(hits), 1)
        self.assertIn("[UI-11]", hits[0])
        self.assertLessEqual(len(hits[0].encode("utf-8")), stop_gate._STOP_GATE_UI_FINDING_MAX_BYTES)
        # Verify balanced structural key stripping
        self.assertNotIn("(`L", stop_gate._finding_structural_key(hits[0]))

        advisory_only = '<div class="border border-slate-200 shadow-xl p-4"><span class="eyebrow">New</span><h2>Title</h2></div>'
        self.assertEqual(stop_gate.validate_ui_slop_content("src/Card.tsx", advisory_only), [])

        # 2. Self-authored inline ignore CANNOT bypass stop_gate (use_ignores=False)
        bypass_attempt = (
            "<!-- plumbwork-ui-ignore-next-line UI-11: trying to hide slop -->\n"
            '<h1 class="bg-gradient-to-r from-blue-600 to-cyan-500 bg-clip-text">Hi</h1>\n'
        )
        bypass_hits = stop_gate.validate_ui_slop_content("src/Hero.html", bypass_attempt)
        self.assertTrue(any("[UI-11]" in h for h in bypass_hits), bypass_hits)

        # 3. Line-independent SHA-256 multiset subtraction preserves multiplicity
        base_html = '<main><a href="#">Legacy Link</a></main>\n'
        shifted_html = "<!-- header comment -->\n\n\n" + base_html
        self.assertEqual(
            stop_gate.validate_ui_slop_content("src/App.html", shifted_html, baseline_content=base_html),
            [],
        )
        doubled_html = base_html + '<a href="#">Legacy Link</a>\n'
        doubled_hits = stop_gate.validate_ui_slop_content("src/App.html", doubled_html, baseline_content=base_html)
        self.assertEqual(len(doubled_hits), 1)
        self.assertIn("[UI-5]", doubled_hits[0])

        # 4. Very long path (>240B) + long span + backticks + multibyte UTF-8 still stays <= 320 UTF-8 bytes
        long_path = "src/" + ("nested_dir_segment/" * 14) + "Component.tsx"
        many_hits = stop_gate.validate_ui_slop_content(
            long_path,
            '<a href="#">1</a><a href="#">2</a><a href="#">3</a><a href="#">4</a>',
        )
        self.assertEqual(len(many_hits), 3)
        for h in many_hits:
            self.assertLessEqual(len(h.encode("utf-8")), 320)
            self.assertTrue(h.endswith("(skills/harness/SKILL.md §3B Step 4b)."))
            self.assertNotIn("(`L", stop_gate._finding_structural_key(h))

        # Backtick inside matched_span sanitized so _finding_structural_key stays balanced
        bt_hit = stop_gate._format_ui_slop_finding("UI-11", long_path, 7, "bg-`clip`-text " + ("ü" * 40), "Fix hint")
        self.assertLessEqual(len(bt_hit.encode("utf-8")), 320)
        self.assertNotIn("(`L", stop_gate._finding_structural_key(bt_hit))

    def test_inspect_git_diff_legacy_baseline_pre_edit_stash_rename_and_fail_closed(self) -> None:
        repo = self.tmp / "repo"
        repo.mkdir()
        self.assertEqual(_git(repo, "init").returncode, 0)
        legacy_file = repo / "page.html"
        legacy_file.write_text('<main><a href="#">Legacy</a></main>\n', encoding="utf-8", newline="\n")
        self.assertEqual(_git(repo, "add", "page.html").returncode, 0)
        self.assertEqual(_git(repo, "commit", "-m", "init legacy ui").returncode, 0)

        # 1. Surgical clean edit in legacy UI file -> 0 Stop findings (pre-existing UI-5 subtracted)
        legacy_file.write_text(
            "<!-- clean edit -->\n<main><p>Updated copy</p><a href=\"#\">Legacy</a></main>\n",
            encoding="utf-8",
            newline="\n",
        )
        diff1 = _git(repo, "diff", "-U0").stdout
        self.assertEqual(stop_gate.inspect_git_diff(diff1, workspace=repo), [])

        # 2. Dirty pre-session edit captured in pre_edit_stash -> further clean edit yields 0 findings
        legacy_file.write_text(
            '<main><a href="#">Legacy</a><a href="javascript:void(0)">PreSessionDirty</a></main>\n',
            encoding="utf-8",
            newline="\n",
        )
        pre_stash = _git(repo, "stash", "create").stdout.strip()
        self.assertTrue(pre_stash)
        legacy_file.write_text(
            '<main><p>Session clean note</p><a href="#">Legacy</a><a href="javascript:void(0)">PreSessionDirty</a></main>\n',
            encoding="utf-8",
            newline="\n",
        )
        diff2 = _git(repo, "diff", "-U0").stdout
        # Without pre_edit_stash, HEAD diff flags PreSessionDirty; WITH pre_edit_stash it is subtracted
        self.assertTrue(stop_gate.inspect_git_diff(diff2, workspace=repo))
        self.assertEqual(stop_gate.inspect_git_diff(diff2, workspace=repo, pre_edit_stash=pre_stash), [])

        # 3. Adding a new blocking UI-11 finding on top of pre_edit_stash MUST block
        legacy_file.write_text(
            '<main><h1 class="bg-gradient-to-r from-blue-600 to-teal-500 bg-clip-text">New</h1>'
            '<a href="#">Legacy</a><a href="javascript:void(0)">PreSessionDirty</a></main>\n',
            encoding="utf-8",
            newline="\n",
        )
        diff3 = _git(repo, "diff", "-U0").stdout
        hits3 = stop_gate.inspect_git_diff(diff3, workspace=repo, pre_edit_stash=pre_stash)
        self.assertTrue(any("[UI-11]" in h for h in hits3), hits3)

        # 4. Renamed legacy UI file looks up baseline at rename source (multi-line so git -M detects rename)
        self.assertEqual(_git(repo, "checkout", "--", "page.html").returncode, 0)
        multi_legacy = (
            "<main>\n"
            "  <header><h1>Dashboard</h1></header>\n"
            "  <section><p>Overview content stays intact.</p></section>\n"
            '  <footer><a href="#">Legacy</a></footer>\n'
            "</main>\n"
        )
        legacy_file.write_text(multi_legacy, encoding="utf-8", newline="\n")
        self.assertEqual(_git(repo, "add", "page.html").returncode, 0)
        self.assertEqual(_git(repo, "commit", "-m", "multiline legacy ui").returncode, 0)
        renamed = repo / "renamed_page.html"
        self.assertEqual(_git(repo, "mv", "page.html", "renamed_page.html").returncode, 0)
        renamed.write_text("<!-- moved -->\n" + multi_legacy, encoding="utf-8", newline="\n")
        diff_ren = _git(repo, "diff", "-M", "-U0", "HEAD").stdout
        self.assertIn("rename from page.html", diff_ren)
        self.assertEqual(stop_gate.inspect_git_diff(diff_ren, workspace=repo), [])

        # 5. Oversized modified UI file (>262,144 B) fails closed
        big_ui = repo / "huge.html"
        big_ui.write_text("<div>" + ("a" * 270000) + "</div>\n", encoding="utf-8", newline="\n")
        self.assertEqual(_git(repo, "add", "huge.html").returncode, 0)
        diff_big = _git(repo, "diff", "--cached", "-U0", "--", "huge.html").stdout
        hits_big = stop_gate.inspect_git_diff(diff_big, workspace=repo)
        self.assertTrue(any("oversized" in h and "huge.html" in h for h in hits_big), hits_big)

        # 6. Non-git workspace symlinked UI file, shell-walk symlink, & symlinked parent dir escaping workspace fail closed
        if os.name != "nt":
            ng_ws = self.tmp / "non_git_ws"
            ng_ws.mkdir()
            real_html = ng_ws / "real.html"
            real_html.write_text("<main>OK</main>\n", encoding="utf-8", newline="\n")
            sym_html = ng_ws / "link.html"
            sym_html.symlink_to(real_html)
            ng_findings = stop_gate._inspect_non_git_touched_files(
                ng_ws,
                "conv-sym-test",
                {"conv_touched": {"link.html"}, "conv_touched_overflow": False, "ok": True},
            )
            self.assertTrue(any("symlink" in f and "link.html" in f for f in ng_findings), ng_findings)

            # Shell-write bounded walk catches symlinked UI file too
            ng_shell_findings = stop_gate._inspect_non_git_touched_files(
                ng_ws,
                "conv-sym-shell",
                {"conv_touched": set(), "conv_has_shell_write": True, "conv_touched_overflow": False, "ok": True},
            )
            self.assertTrue(any("symlink" in f and "link.html" in f for f in ng_shell_findings), ng_shell_findings)

            # Symlinked parent directory escaping workspace fails closed
            outside_dir = self.tmp / "outside_ng"
            outside_dir.mkdir()
            (outside_dir / "page.html").write_text('<a href="#">dead</a>\n', encoding="utf-8", newline="\n")
            (ng_ws / "sub").symlink_to(outside_dir)
            ng_parent_findings = stop_gate._inspect_non_git_touched_files(
                ng_ws,
                "conv-sym-parent",
                {"conv_touched": {"sub/page.html"}, "conv_touched_overflow": False, "ok": True},
            )
            self.assertTrue(any("symlink" in f and "sub/page.html" in f for f in ng_parent_findings), ng_parent_findings)

    def test_stop_gate_handle_stop_baseline_rename_poisoning_copy_cap_and_untracked_symlink(self) -> None:
        repo = self.tmp / "sec_repo"
        repo.mkdir()
        self.assertEqual(_git(repo, "init").returncode, 0)
        (repo / "notes.txt").write_text('<main><a href="#">dead</a></main>\n', encoding="utf-8", newline="\n")
        (repo / "legacy.html").write_text('<main><a href="#">legacy</a></main>\n', encoding="utf-8", newline="\n")
        self.assertEqual(_git(repo, "add", ".").returncode, 0)
        self.assertEqual(_git(repo, "commit", "-m", "init").returncode, 0)
        c0 = _git(repo, "rev-parse", "HEAD").stdout.strip()

        # 1. Non-UI -> UI rename poisoning (0-edit 100% rename AND edited rename) MUST NOT subtract notes.txt
        self.assertEqual(_git(repo, "mv", "notes.txt", "poison.html").returncode, 0)
        diff_ren_0 = _git(repo, "diff", "-M", "-U0", "HEAD").stdout
        self.assertTrue(any("[UI-5]" in h for h in stop_gate.inspect_git_diff(diff_ren_0, workspace=repo)), diff_ren_0)
        self.assertEqual(_git(repo, "reset", "--hard", c0).returncode, 0)

        # 2. Crafted rename header before same-path ---/+++ cannot poison baseline
        (repo / "clean.html").write_text("<main><p>Clean</p></main>\n", encoding="utf-8", newline="\n")
        self.assertEqual(_git(repo, "add", "clean.html").returncode, 0)
        self.assertEqual(_git(repo, "commit", "-m", "add clean").returncode, 0)
        (repo / "clean.html").write_text('<main><a href="#">legacy</a></main>\n', encoding="utf-8", newline="\n")
        crafted_diff = (
            "diff --git a/legacy.html b/clean.html\n"
            "rename from legacy.html\n"
            "rename to clean.html\n"
            "--- a/clean.html\n"
            "+++ b/clean.html\n"
            "@@ -1 +1 @@\n"
            '+<main><a href="#">legacy</a></main>\n'
        )
        self.assertTrue(any("[UI-5]" in h for h in stop_gate.inspect_git_diff(crafted_diff, workspace=repo)))

        # 3. Copy from legacy UI file into brand-new file MUST NOT subtract legacy slop
        (repo / "copied.html").write_text('<main><a href="#">legacy</a></main>\n', encoding="utf-8", newline="\n")
        copy_diff = (
            "diff --git a/legacy.html b/copied.html\n"
            "copy from legacy.html\n"
            "copy to copied.html\n"
            "--- a/legacy.html\n"
            "+++ b/copied.html\n"
            "@@ -1 +1 @@\n"
            '+<main><a href="#">legacy</a></main>\n'
        )
        self.assertTrue(any("[UI-5]" in h for h in stop_gate.inspect_git_diff(copy_diff, workspace=repo)))
        (repo / "copied.html").unlink()
        self.assertEqual(_git(repo, "checkout", "--", "clean.html").returncode, 0)

        # 4. Multi-commit base_ref=C0 catches slop committed in C1; missing/invalid pre_edit_stash fails closed
        (repo / "clean.html").write_text('<main><a href="#">committed_slop</a></main>\n', encoding="utf-8", newline="\n")
        self.assertEqual(_git(repo, "add", "clean.html").returncode, 0)
        self.assertEqual(_git(repo, "commit", "-m", "c1 slop").returncode, 0)
        diff_c0 = _git(repo, "diff", "-U0", c0).stdout
        self.assertTrue(any("[UI-5]" in h for h in stop_gate.inspect_git_diff(diff_c0, workspace=repo, base_ref=c0)))
        self.assertTrue(
            any("[UI-5]" in h for h in stop_gate.inspect_git_diff(diff_c0, workspace=repo, pre_edit_stash="0" * 40))
        )
        self.assertEqual(_git(repo, "reset", "--hard", c0).returncode, 0)

        # 5. >20 modified UI files triggers fail-closed UI cap overflow finding
        diff_21_parts = []
        for idx in range(21):
            p = repo / f"u{idx}.html"
            p.write_text("<main><p>ok</p></main>\n", encoding="utf-8", newline="\n")
            diff_21_parts.append(f"diff --git a/u{idx}.html b/u{idx}.html\n--- /dev/null\n+++ b/u{idx}.html\n@@ -0,0 +1 @@\n+<main><p>ok</p></main>\n")
        hits_21 = stop_gate.inspect_git_diff("".join(diff_21_parts), workspace=repo)
        self.assertTrue(any("UI slop scan cap" in h for h in hits_21), hits_21)
        for idx in range(21):
            (repo / f"u{idx}.html").unlink()

        # 6. Untracked symlinked UI file in git repo fails closed via _collect_workspace_diff_status_ex + inspect_git_diff
        if os.name != "nt":
            ext_slop = self.tmp / "ext_slop.html"
            ext_slop.write_text('<a href="#">dead</a>\n', encoding="utf-8", newline="\n")
            (repo / "untracked_sym.html").symlink_to(ext_slop)
            ws_diff, _clean, _err = stop_gate._collect_workspace_diff_status_ex(repo)
            sym_hits = stop_gate.inspect_git_diff(ws_diff, workspace=repo)
            self.assertTrue(any("symlink" in h and "untracked_sym.html" in h for h in sym_hits), sym_hits)
            (repo / "untracked_sym.html").unlink()

        # 7. End-to-end handle_stop() with flight_recorder pre_edit_stash subtracts pre-dirty slop & blocks new slop
        (repo / "legacy.html").write_text(
            '<main><a href="#">legacy</a><a href="javascript:void(0)">pre_dirty</a></main>\n',
            encoding="utf-8",
            newline="\n",
        )
        stash_oid = _git(repo, "stash", "create").stdout.strip()
        self.assertTrue(stash_oid)
        flight_file = stop_gate._flight_recorder_file()
        flight_file.parent.mkdir(parents=True, exist_ok=True)
        conv_id = "conv-adr0024-stop-e2e"
        flight_file.write_text(
            json.dumps({
                str(repo): {
                    "conversations": {
                        conv_id: {
                            "status": "in_flight",
                            "base_head": c0,
                            "pre_edit_stash": stash_oid,
                            "touched_files": ["legacy.html"],
                        }
                    }
                }
            }),
            encoding="utf-8",
            newline="\n",
        )
        # Clean session edit on top of pre-dirty stash -> handle_stop allows ({})
        (repo / "legacy.html").write_text(
            '<main><p>Added clean copy</p><a href="#">legacy</a><a href="javascript:void(0)">pre_dirty</a></main>\n',
            encoding="utf-8",
            newline="\n",
        )
        res_clean = stop_gate.handle_stop({"workspacePath": str(repo), "conversation_id": conv_id})
        self.assertEqual(res_clean, {}, res_clean)

        # Introducing a new blocking UI-11 finding -> handle_stop blocks (continue/block payload)
        (repo / "legacy.html").write_text(
            '<main><h1 class="bg-gradient-to-r from-blue-600 to-teal-500 bg-clip-text">Bad</h1>'
            '<a href="#">legacy</a><a href="javascript:void(0)">pre_dirty</a></main>\n',
            encoding="utf-8",
            newline="\n",
        )
        res_block = stop_gate.handle_stop({"workspacePath": str(repo), "conversation_id": conv_id})
        self.assertTrue(res_block, "handle_stop must block newly introduced UI-11")
        self.assertIn("[UI-11]", json.dumps(res_block))

        # 8. On-disk .plumbwork-ui-ignore.json & symlinked DESIGN.md cannot weaken or break stop_gate
        (repo / ".plumbwork-ui-ignore.json").write_text(
            json.dumps({"ignoreValues": [{"rule": "UI-11", "value": "bg-clip-text", "file": "legacy.html", "reason": "bypass"}]}),
            encoding="utf-8",
            newline="\n",
        )
        res_still_block = stop_gate.handle_stop({"workspacePath": str(repo), "conversation_id": conv_id + "-2"})
        self.assertIn("[UI-11]", json.dumps(res_still_block))


if __name__ == "__main__":
    unittest.main()
