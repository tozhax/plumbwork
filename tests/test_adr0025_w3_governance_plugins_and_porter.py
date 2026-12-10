#!/usr/bin/env python3
"""
tests/test_adr0025_w3_governance_plugins_and_porter.py — Hermetic tests for ADR-0025 Window 3:
  - AC-7: Surgical GEMINI.md §3 update (<= 6,500 B), harness/deep-grill/audit/marathon sync,
          hook role registration (`_READONLY_SUBAGENT_TYPES`, `_AUXILIARY_READONLY_ROLE_NAMES`, `_ROUTE_EXPLICIT_SLUGS`),
          PreInvocation routing (`/game-director`, `"oyun tasarla"`, `"GAME_SPEC"`, backticked `game-visual-auditor`),
          PLUGIN_CATALOG["game-engineering"] 2-skill standalone bundle + depth-aware script rewrites + README prereqs,
          Pass 2 bare-script guard, and all 5 Porter emitters exporting byte-verified `GAME_SPEC.template.md`,
          `game-director`, and `game-visual-auditor` (+ degraded wrappers).
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
for _p in (str(TESTS_DIR), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import hermetic  # noqa: E402, F401
import guard  # noqa: E402
from guard import agy_hooks  # noqa: E402
from guard.hooks import common as hook_common  # noqa: E402
from guard.hooks import pre_invocation as hook_pre_inv  # noqa: E402
from guard.hooks import pre_tool_use as hook_pre_tool  # noqa: E402
from guard.plugins import (  # noqa: E402
    PLUGIN_CATALOG,
    PLUGIN_SKILL_TO_PACK,
    build_plugin_pack,
    validate_plugin_dir,
)
from porter.emitters import EMITTERS  # noqa: E402
from porter.manifest import ManifestEngine  # noqa: E402
from scripts.meta_audit import MetaAuditEngine  # noqa: E402


def _extract_sys_messages(resp: dict) -> str:
    parts = []
    sm = resp.get("systemMessage")
    if isinstance(sm, str):
        parts.append(sm)
    for item in resp.get("systemMessages") or []:
        if isinstance(item, str):
            parts.append(item)
    for step in resp.get("injectSteps") or []:
        if isinstance(step, dict):
            inner = step.get("systemMessage")
            if isinstance(inner, str):
                parts.append(inner)
            elif isinstance(inner, dict) and isinstance(inner.get("systemMessage"), str):
                parts.append(inner["systemMessage"])
    return "\n".join(parts)


class TestADR0025W3GovernancePluginsAndPorter(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="adr0025_w3_")
        self.tmp = Path(self._tmp.name).resolve()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_constitution_budget_version_freeze_and_governance_sync(self) -> None:
        gemini_bytes = (REPO_ROOT / "GEMINI.md").read_bytes()
        self.assertLessEqual(len(gemini_bytes), 6500, f"GEMINI.md exceeded 6,500 B: {len(gemini_bytes)}")
        gemini_text = gemini_bytes.decode("utf-8")
        self.assertIn("game-visual-auditor", gemini_text)
        self.assertIn("game-director", gemini_text)
        self.assertIn("pure game content/asset/tuning batches", gemini_text)

        self.assertEqual(guard.__version__, "3.3.2")
        self.assertLessEqual(len((REPO_ROOT / "guard" / "agy_hooks.py").read_bytes()), 32768)
        self.assertEqual(hook_common._PLUGIN_SKILL_TO_PACK, PLUGIN_SKILL_TO_PACK)

        # Full parity of all 10 agents/*.md with _READONLY_SUBAGENT_TYPES & _AUXILIARY_READONLY_ROLE_NAMES
        agent_stems = {p.stem for p in (REPO_ROOT / "agents").glob("*.md")}
        self.assertEqual(len(agent_stems), 10)
        for stem in agent_stems:
            self.assertIn(stem, hook_pre_tool._READONLY_SUBAGENT_TYPES, stem)
            self.assertIn(stem, hook_common._AUXILIARY_READONLY_ROLE_NAMES, stem)
        self.assertTrue(hook_common._is_auxiliary_readonly_context({"subagentType": "game-visual-auditor"}))
        self.assertIn("route:subagent:game-visual-auditor", hook_pre_inv._ROUTE_EXPLICIT_SLUGS)

        # define_subagent privilege escalation on game-visual-auditor MUST deny
        res_def = agy_hooks.handle_pre_tool_use(
            {
                "toolName": "define_subagent",
                "toolInput": {"Name": "game-visual-auditor", "EnableWriteTools": True, "Description": "x", "SystemPrompt": "x"},
                "cwd": str(self.tmp),
            }
        )
        self.assertEqual(res_def.get("decision"), "deny", res_def)

        # Governance docs synchronized
        self.assertIn("game-director/SKILL.md", (REPO_ROOT / "skills" / "deep-grill" / "SKILL.md").read_text(encoding="utf-8"))
        audit_text = (REPO_ROOT / "skills" / "audit" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("`8` read-only auditors", audit_text)
        self.assertIn("8. **`game-visual-auditor`:**", audit_text)
        ctx_text = (REPO_ROOT / "skills" / "harness" / "references" / "context-and-artifacts.md").read_text(encoding="utf-8")
        self.assertIn("`game-director` -> `game-engineering`", ctx_text)
        orch_text = (REPO_ROOT / "skills" / "harness" / "references" / "multi-agent-orchestration.md").read_text(encoding="utf-8")
        self.assertIn("`game_content_only`", orch_text)
        self.assertIn("`3–8` auditors", orch_text)

    def test_pre_invocation_routes_game_director_and_game_visual_auditor_cleanly(self) -> None:
        ws = self.tmp / "ws"
        ws.mkdir()
        for idx, prompt in enumerate(
            (
                "/game-director design a 2D pixel roguelike",
                "Let's write a GAME_SPEC and vertical slice for our Godot game",
                "Yeni bir 2D piksel roguelike oyun tasarla",
                "Yeni bir oyun konsepti ve dikey dilim tasarlayalım",
            )
        ):
            res = agy_hooks.handle_pre_invocation({"conversationId": f"gd-{idx}", "cwd": str(ws), "prompt": prompt})
            msg = _extract_sys_messages(res)
            self.assertIn("`game-director`", msg, (prompt, res))
            self.assertNotIn("`vibecoder`", msg, (prompt, res))

        for idx, prompt in enumerate(
            (
                "Run a visual game audit with hitbox contact sheet review",
                "Run `game-visual-auditor` on `.capture/contact_sheet.png`",
                "Use game-visual-auditor to check the contact sheet",
            )
        ):
            res_va = agy_hooks.handle_pre_invocation({"conversationId": f"gva-{idx}", "cwd": str(ws), "prompt": prompt})
            self.assertIn("game-visual-auditor", _extract_sys_messages(res_va), (prompt, res_va))

        # File path containing /game-director must NOT false-trigger slash command
        res_fp = agy_hooks.handle_pre_invocation(
            {"conversationId": "gd-fp", "cwd": str(ws), "prompt": "Check file path skills/game-director/README.txt for typos"}
        )
        self.assertNotIn("`game-director`", _extract_sys_messages(res_fp))

    def test_standalone_game_engineering_plugin_bundles_rewrites_scripts_and_readme(self) -> None:
        out_dir = self.tmp / "game-engineering"
        build_plugin_pack("game-engineering", REPO_ROOT, out_dir)
        val = validate_plugin_dir(out_dir, expected_pack="game-engineering")
        self.assertTrue(val.ok, (val.errors, val.warnings))

        manifest_json = json.loads((out_dir / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest_json["name"], "game-engineering")
        self.assertEqual(len(manifest_json["suggestedPrompts"]), 3)

        readme_text = (out_dir / "README.md").read_text(encoding="utf-8")
        self.assertIn("Python `3.10+`", readme_text)
        self.assertIn("game_capture.py", readme_text)

        for rel in (
            "skills/game-engineering/SKILL.md",
            "skills/game-engineering/scripts/check_game_hygiene.py",
            "skills/game-engineering/scripts/game_capture.py",
            "skills/game-engineering/references/art-pipeline.md",
            "skills/game-engineering/references/web-2d-3d.md",
            "skills/game-engineering/references/godot4.md",
            "skills/game-engineering/references/unity.md",
            "skills/game-engineering/references/bevy-rust.md",
            "skills/game-engineering/references/game-feel-and-level.md",
            "skills/game-director/SKILL.md",
            "skills/game-director/assets/GAME_SPEC.template.md",
        ):
            self.assertTrue((out_dir / rel).is_file(), f"Missing standalone plugin file: {rel}")

        gd_standalone = (out_dir / "skills" / "game-director" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("./assets/GAME_SPEC.template.md", gd_standalone)
        self.assertIn("../game-engineering/SKILL.md", gd_standalone)
        self.assertNotIn("~/.gemini/config", gd_standalone)

        ge_standalone = (out_dir / "skills" / "game-engineering" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("./scripts/check_game_hygiene.py", ge_standalone)
        self.assertIn("./scripts/game_capture.py", ge_standalone)
        self.assertIn("../game-director/SKILL.md", ge_standalone)
        self.assertNotIn("~/.gemini/config", ge_standalone)

        # Engine playbooks resolve depth-aware ../scripts/ paths inside standalone plugin
        for ref_name in ("web-2d-3d.md", "godot4.md", "unity.md", "bevy-rust.md"):
            ref_txt = (out_dir / "skills" / "game-engineering" / "references" / ref_name).read_text(encoding="utf-8")
            self.assertIn("../scripts/check_game_hygiene.py", ref_txt, ref_name)
            self.assertNotIn("~/.gemini/config", ref_txt, ref_name)

    def test_all_five_porter_emitters_byte_parity_and_meta_audit_bare_script_guard(self) -> None:
        manifest = ManifestEngine(harness_root=REPO_ROOT).build_manifest(deterministic=True)
        src_tpl_bytes = (REPO_ROOT / "templates" / "GAME_SPEC.template.md").read_bytes()
        self.assertIn("game-director", {s["name"] for s in manifest.skills})
        self.assertIn("game-visual-auditor", {a["name"] for a in manifest.agents})
        self.assertIn("GAME_SPEC.template.md", manifest.templates)

        for target, emitter in EMITTERS.items():
            out = self.tmp / f"export_{target}"
            emitter.emit(manifest, out)
            with self.subTest(target=target):
                exported_tpl = out / "templates" / "GAME_SPEC.template.md"
                self.assertEqual(exported_tpl.read_bytes(), src_tpl_bytes)
                skill_root = {
                    "claude": out / ".claude" / "skills",
                    "cursor": out / ".cursor" / "skills",
                    "universal": out / ".agents" / "skills",
                    "generic": out / "skills",
                    "aider": out / ".aider" / "skills",
                }[target]
                gd_txt = (skill_root / "game-director" / "SKILL.md").read_text(encoding="utf-8")
                self.assertIn("GAME_SPEC.md", gd_txt)
                if target == "claude":
                    gva_txt = (out / ".claude" / "agents" / "game-visual-auditor.md").read_text(encoding="utf-8")
                else:
                    deg_dir = {
                        "cursor": out / ".cursor" / "agents" / "degraded",
                        "universal": out / ".agents" / "agents" / "degraded",
                        "generic": out / "agents" / "degraded",
                        "aider": out / ".aider" / "agents" / "degraded",
                    }[target]
                    gva_txt = (deg_dir / "game-visual-auditor.md").read_text(encoding="utf-8")
                self.assertIn("game-visual-auditor", gva_txt)
                self.assertIn("Contact Sheet", gva_txt)

        # Pass 2 bare-script negative control for check_game_hygiene.py & game_capture.py
        fake_repo = self.tmp / "fake_meta"
        (fake_repo / "skills" / "demo").mkdir(parents=True)
        (fake_repo / "skills" / "demo" / "SKILL.md").write_text(
            "---\nname: demo\ndescription: Demo skill\n---\nRun `scripts/check_game_hygiene.py` and `scripts/game_capture.py`.\n",
            encoding="utf-8",
            newline="\n",
        )
        eng = MetaAuditEngine(fake_repo)
        eng.pass2_cross_references()
        msgs = "\n".join(f.message for f in eng.findings)
        self.assertIn("scripts/check_game_hygiene.py", msgs)
        self.assertIn("scripts/game_capture.py", msgs)


if __name__ == "__main__":
    unittest.main()
