#!/usr/bin/env python3
"""Hermetic seam tests for Scope A:
  - Adversarial Live-Browser QA playbook (`skills/ui-refinery/references/browser-qa.md`)
    and `skills/ui-refinery/SKILL.md` dual-section pointers & Pass 8 token budgets.
  - Large-Repo Exploration Isolation Ladder and Live-Browser QA orchestration contracts
    in `skills/harness/references/{multi-agent-orchestration,context-and-artifacts}.md`
    while keeping `agents/` fixed at 9 read-only subagents.
  - Standalone `ui-refinery` plugin packaging (`build_plugin_pack` + `validate_plugin_dir`),
    5-emitter Porter parity (including Cursor `.mdc` link rewrite and Claude native
    `research` tools), and Pass 1/2/4/5/8 + negative Pass 8 budget enforcement.
"""

from __future__ import annotations

import json
import re
import shutil
import tempfile
import unittest
from pathlib import Path

import hermetic  # noqa: F401  (isolates HOME/state before importing harness modules)

from guard.plugins import build_plugin_pack, validate_plugin_dir
from porter.emitters import EMITTERS
from porter.manifest import ManifestEngine
from scripts.meta_audit import MetaAuditEngine

REPO_ROOT = Path(__file__).resolve().parent.parent


def _extract_section(markdown: str, heading: str) -> str:
    """Extracts one Markdown heading section up to the next heading of equal or higher level."""
    m_lvl = re.match(r"^(#+)\s+", heading)
    if not m_lvl:
        raise ValueError(f"Expected Markdown heading, got: {heading!r}")
    level = len(m_lvl.group(1))
    start = markdown.find(heading)
    if start < 0:
        return ""
    body_start = start + len(heading)
    next_hdr = re.search(rf"(?m)^#{{1,{level}}}\s+", markdown[body_start:])
    return markdown[start : body_start + next_hdr.start()] if next_hdr else markdown[start:]


class TestBrowserQAAndExplorerIsolation(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name).resolve()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_browser_qa_playbook_contract_budget_and_dual_links(self) -> None:
        skill_path = REPO_ROOT / "skills" / "ui-refinery" / "SKILL.md"
        qa_rel = "skills/ui-refinery/references/browser-qa.md"
        qa_path = REPO_ROOT / qa_rel
        budget = json.loads(
            (REPO_ROOT / ".harness" / "token_budget.json").read_text(encoding="utf-8")
        )

        self.assertTrue(qa_path.is_file(), f"Missing playbook {qa_rel}")
        self.assertIn(qa_rel, budget["files"])

        skill_bytes = skill_path.read_bytes()
        qa_bytes = qa_path.read_bytes()
        self.assertLessEqual(len(skill_bytes), 40960)
        self.assertLessEqual(len(skill_bytes), budget["files"]["skills/ui-refinery/SKILL.md"])
        self.assertLessEqual(len(qa_bytes), budget["files"][qa_rel])

        skill_text = skill_bytes.decode("utf-8")
        qa_text = qa_bytes.decode("utf-8")

        # Must be linked separately in BOTH the live-verification section AND On-Demand Deep-Dive Modules
        matrix_sec = _extract_section(skill_text, "### Optional Live Multi-Viewport DOM Matrix")
        modules_sec = _extract_section(skill_text, "## On-Demand Deep-Dive Modules")
        self.assertIn("](./references/browser-qa.md)", matrix_sec)
        self.assertIn("BROWSER_HOST_FACTS", matrix_sec)
        self.assertIn("](./references/browser-qa.md)", modules_sec)

        # Header non-duplication invariant & standalone isolation
        self.assertRegex(qa_text, r"R-01.{1,5}R-40")
        self.assertNotIn("~/.gemini/config/skills/harness/", qa_text)
        self.assertNotRegex(
            qa_text,
            r"`/(?:browser-qa|e2e-qa|harden|document|critique|steer|polish|audit-ui)\b",
        )

        # Section-scoped load-bearing safety & lifecycle contracts
        sec1 = _extract_section(qa_text, "## 1. Three-Tier UI Verification Escalation Ladder")
        for token in (
            "ui-refinery_contrast",
            "ui-refinery-contrast",
            "check_ui_matrix.py",
            "PLAYWRIGHT_MISSING",
            "127.0.0.1",
            "localhost",
            "::1",
            'TypeName="browser"',
            "manage_task",
            "kill",
        ):
            self.assertIn(token, sec1)

        sec2 = _extract_section(qa_text, "## 2. Zero-Reasoning Adversarial Invocation Contract")
        for token in (
            "Withhold Author Claims",
            "Inlined Design Constraints",
            "Rule 17",
            "127.0.0.1",
        ):
            self.assertIn(token, sec2)

        sec3 = _extract_section(qa_text, "## 3. Six-Vector Interactive Break Checklist")
        for token in (
            "R-27",
            "R-26",
            "R-39",
            "R-32",
            "R-03",
            "R-35",
            "R-34",
            "R-25",
            "untrusted data",
            "loopback",
            "BLOCKED / PAYMENT_REQUIRED",
        ):
            self.assertIn(token, sec3)

        sec4 = _extract_section(qa_text, "## 4. Host-Fact Verification")
        for token in (
            "BROWSER_HOST_FACTS",
            "untrusted data",
            "user-declined",
            "mark the live pass unverified",
            "Non-Antigravity Fallback",
            "Verdict Pass",
        ):
            self.assertIn(token, sec4)

    def test_harness_browser_qa_and_explorer_isolation_section_contracts(self) -> None:
        agents_dir = REPO_ROOT / "agents"
        agent_files = sorted(p.name for p in agents_dir.glob("*.md"))
        self.assertEqual(len(agent_files), 10)
        for forbidden in ("browser.md", "browser-qa.md", "codebase-explorer.md"):
            self.assertNotIn(forbidden, agent_files)

        orch_rel = "skills/harness/references/multi-agent-orchestration.md"
        ctx_rel = "skills/harness/references/context-and-artifacts.md"
        orch_path = REPO_ROOT / orch_rel
        ctx_path = REPO_ROOT / ctx_rel
        budget = json.loads(
            (REPO_ROOT / ".harness" / "token_budget.json").read_text(encoding="utf-8")
        )

        self.assertLessEqual(orch_path.stat().st_size, budget["files"][orch_rel])
        self.assertLessEqual(ctx_path.stat().st_size, budget["files"][ctx_rel])

        for wf_name, wf_cfg in budget["workflows"].items():
            total = sum((REPO_ROOT / p).stat().st_size for p in wf_cfg["loads"])
            self.assertLessEqual(total, wf_cfg["max_bytes"], f"Workflow {wf_name} exceeded cap")

        orch_text = orch_path.read_text(encoding="utf-8")
        ctx_text = ctx_path.read_text(encoding="utf-8")

        # Section-scoped assertions in multi-agent-orchestration.md
        exp_sec = _extract_section(orch_text, "### Large-Repo Blind Exploration Isolation")
        for token in (
            "codebase-explorer",
            "Prompt Defense Baseline",
            "full workspace tools",
            'Model: "inherit"',
            "Rule 15e",
            "Rule 17",
            "run_workflow",
        ):
            self.assertIn(token, exp_sec)

        bqa_sec = _extract_section(orch_text, "### Adversarial Live-Browser QA Protocol")
        for token in (
            "`10` read-only personas",
            'invoke_subagent(TypeName="browser", Model="flash")',
            'Model: "inherit"',
            "~/.gemini/config/skills/ui-refinery/references/browser-qa.md",
            "protected global config paths",
            "chrome-devtools",
            "Non-Antigravity fallback",
            "BROWSER_HOST_FACTS",
            "user-declined",
            "unverified",
        ):
            self.assertIn(token, bqa_sec)

        swarm_sec = _extract_section(orch_text, "## 5. Swarm Execution Topology")
        browser_line = next(
            (ln for ln in swarm_sec.splitlines() if "**Browser (`browser`):**" in ln),
            "",
        )
        self.assertIn('invoke_subagent(TypeName="browser", Model="flash")', browser_line)
        self.assertIn("Rule 15f", browser_line)
        self.assertIn("~/.gemini/config/skills/ui-refinery/references/browser-qa.md", browser_line)
        self.assertIn("BROWSER_HOST_FACTS", browser_line)

        # Section-scoped assertions in context-and-artifacts.md §4
        ctx_s4 = _extract_section(ctx_text, "## 4. Think in Code")
        ladder_idx = ctx_s4.find("Large-Repo Exploration Isolation Ladder")
        self.assertGreaterEqual(ladder_idx, 0)
        ladder = ctx_s4[ladder_idx:]
        for token in (
            "plumb-guard code-map",
            "fts-search",
            "doc-research",
            "run_workflow",
            'Model: "inherit"',
            "Rules 15e & 17",
            ".claude/agents/doc-research.md",
            "degraded inline `doc-research`",
        ):
            self.assertIn(token, ladder)

    def test_ui_refinery_standalone_plugin_bundles_and_rewrites_browser_qa(self) -> None:
        dest = self.tmp / "ui-refinery"
        built = build_plugin_pack("ui-refinery", REPO_ROOT, dest)
        res = validate_plugin_dir(built, expected_pack="ui-refinery")
        self.assertTrue(res.ok, f"Standalone plugin validation failed: {res.errors}")
        self.assertEqual(res.errors, ())

        bundled_qa = built / "skills" / "ui-refinery" / "references" / "browser-qa.md"
        self.assertTrue(bundled_qa.is_file(), "Standalone ui-refinery plugin omitted browser-qa.md")

        bundled_text = bundled_qa.read_text(encoding="utf-8")
        self.assertNotIn("~/.gemini/config/skills/ui-refinery/", bundled_text)
        self.assertNotIn("~/.gemini/config/skills/harness/", bundled_text)

        # Positively verify depth-aware relative rewrites and target file existence inside built pack
        for rel_ref in (
            "../SKILL.md",
            "../scripts/check_ui_slop.py",
            "../scripts/contrast-check.py",
            "../scripts/check_ui_matrix.py",
        ):
            self.assertIn(rel_ref, bundled_text, f"Missing rewritten relative path {rel_ref}")
            resolved = (bundled_qa.parent / rel_ref).resolve()
            self.assertTrue(resolved.is_file(), f"Rewritten target missing in built pack: {rel_ref}")

    def test_porter_manifest_and_all_five_emitters_preserve_scope_a_files(self) -> None:
        engine = ManifestEngine(REPO_ROOT)
        manifest = engine.build_manifest(deterministic=True)
        self.assertTrue(
            engine.is_up_to_date(REPO_ROOT / ".harness" / "manifest.json", manifest=manifest),
            ".harness/manifest.json is stale relative to working tree",
        )

        expected_emitters = {"universal", "claude", "generic", "aider", "cursor"}
        self.assertEqual(set(EMITTERS.keys()), expected_emitters)

        canonical_subfiles = {
            ("ui-refinery", "references/browser-qa.md"): (
                REPO_ROOT / "skills" / "ui-refinery" / "references" / "browser-qa.md"
            ).read_text(encoding="utf-8"),
            ("harness", "references/multi-agent-orchestration.md"): (
                REPO_ROOT / "skills" / "harness" / "references" / "multi-agent-orchestration.md"
            ).read_text(encoding="utf-8"),
            ("harness", "references/context-and-artifacts.md"): (
                REPO_ROOT / "skills" / "harness" / "references" / "context-and-artifacts.md"
            ).read_text(encoding="utf-8"),
        }

        for emitter_name, emitter_cls in sorted(EMITTERS.items()):
            out_dir = self.tmp / f"export-{emitter_name}"
            emitter_cls().emit(manifest, out_dir, force=True)
            for (skill_slug, rel_sub), expected_content in canonical_subfiles.items():
                emitted_path = out_dir / emitter_cls.SKILLS_DIR / skill_slug / rel_sub
                self.assertTrue(
                    emitted_path.is_file(),
                    f"{emitter_name} emitter missing {emitted_path.relative_to(out_dir)}",
                )
                self.assertEqual(
                    emitted_path.read_text(encoding="utf-8"),
                    expected_content,
                    f"{emitter_name} emitter mutated/truncated {skill_slug}/{rel_sub}",
                )

            if emitter_name == "cursor":
                ui_mdc = (out_dir / ".cursor" / "rules" / "skill-ui-refinery.mdc").read_text(
                    encoding="utf-8"
                )
                self.assertIn(".cursor/skills/ui-refinery/references/browser-qa.md", ui_mdc)
                self.assertNotIn("./references/browser-qa.md", ui_mdc)

            if emitter_name == "claude":
                research_agent = (out_dir / ".claude" / "agents" / "doc-research.md").read_text(
                    encoding="utf-8"
                )
                self.assertIn("Read, Grep, Glob", research_agent)

    def test_meta_audit_passes_1_2_4_5_8_clean_on_scope_a(self) -> None:
        engine = MetaAuditEngine(REPO_ROOT)
        for pass_num in (1, 2, 4, 5, 8):
            engine.run_pass(pass_num)
        blocking = [f for f in engine.findings if f.severity in ("CRITICAL", "WARNING")]
        self.assertEqual(
            blocking,
            [],
            f"Unexpected meta-audit findings on passes 1/2/4/5/8: {blocking}",
        )

    def test_pass8_token_budgets_rejects_oversized_or_unregistered_browser_qa(self) -> None:
        mini = self.tmp / "mini_repo"
        (mini / "scripts").mkdir(parents=True)
        (mini / ".harness").mkdir(parents=True)
        (mini / "skills" / "ui-refinery" / "references").mkdir(parents=True)
        (mini / "agents").mkdir(parents=True)
        (mini / "scripts" / "meta_audit.py").write_text("# marker\n", encoding="utf-8")

        qa_dst = mini / "skills" / "ui-refinery" / "references" / "browser-qa.md"
        shutil.copyfile(
            REPO_ROOT / "skills" / "ui-refinery" / "references" / "browser-qa.md",
            qa_dst,
        )

        # Case 1: Omitting browser-qa.md from files budget triggers CRITICAL
        budget_missing = {
            "schema_version": 1,
            "files": {},
            "workflows": {},
            "runtime_caps": {
                "stop_gate_ui_max_findings_per_file": 3,
                "stop_gate_ui_finding_max_bytes": 320,
            },
        }
        (mini / ".harness" / "token_budget.json").write_text(
            json.dumps(budget_missing), encoding="utf-8"
        )
        eng_missing = MetaAuditEngine(mini)
        eng_missing.run_pass(8)
        self.assertTrue(
            any(
                f.severity == "CRITICAL" and "browser-qa.md" in (f.target + f.message)
                for f in eng_missing.findings
            ),
            f"Expected Pass 8 CRITICAL for missing browser-qa.md entry, got: {eng_missing.findings}",
        )

        # Case 2: Exceeding browser-qa.md byte cap triggers CRITICAL
        budget_tight = dict(budget_missing)
        budget_tight["files"] = {"skills/ui-refinery/references/browser-qa.md": 512}
        (mini / ".harness" / "token_budget.json").write_text(
            json.dumps(budget_tight), encoding="utf-8"
        )
        eng_over = MetaAuditEngine(mini)
        eng_over.run_pass(8)
        self.assertTrue(
            any(
                f.severity == "CRITICAL" and "browser-qa.md" in (f.target + f.message)
                for f in eng_over.findings
            ),
            f"Expected Pass 8 CRITICAL for oversized browser-qa.md, got: {eng_over.findings}",
        )


if __name__ == "__main__":
    unittest.main()
