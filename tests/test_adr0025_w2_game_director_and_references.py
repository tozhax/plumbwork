#!/usr/bin/env python3
"""
tests/test_adr0025_w2_game_director_and_references.py — Hermetic tests for ADR-0025 Window 2:
  - AC-4: `skills/game-director/SKILL.md` + `templates/GAME_SPEC.template.md` & frontmatter ceiling
  - AC-5: 6 modular `skills/game-engineering/references/*.md` playbooks & token budgets
  - AC-6: `skills/game-engineering/SKILL.md` progressive routing hub & delivery gates
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
for _p in (str(TESTS_DIR), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import hermetic  # noqa: E402, F401
from porter.frontmatter import parse_frontmatter, split_frontmatter  # noqa: E402


class TestADR0025W2GameDirectorAndReferences(unittest.TestCase):
    def test_game_director_skill_and_frontmatter_ceiling(self) -> None:
        gd_path = REPO_ROOT / "skills" / "game-director" / "SKILL.md"
        self.assertTrue(gd_path.is_file())
        raw = gd_path.read_text(encoding="utf-8")
        meta, body = parse_frontmatter(raw)
        self.assertEqual(meta.get("name"), "game-director")
        self.assertIn("/game-director", str(meta.get("description", "")))
        gd_fm, _ = split_frontmatter(raw)
        self.assertLessEqual(len((gd_fm or "").encode("utf-8")), 400, "game-director frontmatter must stay <= 400 B")
        for token in (
            "GAME_SPEC.md",
            "GAME_SPEC.template.md",
            "Vertical Slice (V1)",
            "Parked for V2",
            "game-visual-auditor",
            "game_capture.py",
        ):
            self.assertIn(token, body)

        # ADR-0009 aggregate skills/*/SKILL.md frontmatter <= 10,800 B
        total_fm = 0
        for sk in sorted((REPO_ROOT / "skills").glob("*/SKILL.md")):
            fm, _ = split_frontmatter(sk.read_text(encoding="utf-8"))
            total_fm += len((fm or "").encode("utf-8"))
        self.assertLessEqual(total_fm, 10800, f"Aggregate frontmatter {total_fm} B exceeds 10,800 B")

    def test_game_spec_template_sections(self) -> None:
        tpl = REPO_ROOT / "templates" / "GAME_SPEC.template.md"
        self.assertTrue(tpl.is_file())
        text = tpl.read_text(encoding="utf-8")
        for marker in (
            "FIXED_DT",
            "schemaVersion: 1",
            "V1 Vertical Slice",
            "Parked for V2",
            "ENTITY_POOL_CAP",
            "--surface-hud-scrim",
            "assets/manifest.json",
            "hitbox_overlay",
            "post_restart",
            "game-visual-auditor",
        ):
            self.assertIn(marker, text)

    def test_six_modular_references_exist_and_stay_within_token_budget(self) -> None:
        budget = json.loads((REPO_ROOT / ".harness" / "token_budget.json").read_text(encoding="utf-8"))
        expected_refs = {
            "art-pipeline.md": ("blender", "image-generator", "media_qc.py", "GAME-4", "look"),
            "web-2d-3d.md": ("__stepTick", "__gameDebugState", "__setDebugOverlay", "PixiJS", "Three.js"),
            "godot4.md": ("_physics_process", "RandomNumberGenerator", ".tscn", "godot4 --headless", "OBJECT_ORPHAN_NODE_COUNT"),
            "unity.md": ("FixedUpdate", "ObjectPool<T>", "ScriptableObject", "GAME-2", "game_capture.py"),
            "bevy-rust.md": ("FixedUpdate", "MinimalPlugins", "rust-harden", "vulkan.SKILL.template.md", "CosmeticRng"),
            "game-feel-and-level.md": ("Coyote Time", "Rule 9", "BFS/A*", "Monte Carlo", "prefers-reduced-motion"),
        }
        ref_dir = REPO_ROOT / "skills" / "game-engineering" / "references"
        for fname, tokens in expected_refs.items():
            fpath = ref_dir / fname
            self.assertTrue(fpath.is_file(), f"Missing reference {fname}")
            rel = f"skills/game-engineering/references/{fname}"
            self.assertIn(rel, budget["files"])
            self.assertLessEqual(fpath.stat().st_size, budget["files"][rel], rel)
            body = fpath.read_text(encoding="utf-8")
            for tok in tokens:
                self.assertIn(tok, body, (fname, tok))

        # Check workflow bundles
        for wf in ("game-preprod", "game-production"):
            self.assertIn(wf, budget["workflows"])
            wf_total = sum((REPO_ROOT / p).stat().st_size for p in budget["workflows"][wf]["loads"])
            self.assertLessEqual(wf_total, budget["workflows"][wf]["max_bytes"], wf)

    def test_game_engineering_hub_wires_director_references_scripts_and_auditor(self) -> None:
        ge_path = REPO_ROOT / "skills" / "game-engineering" / "SKILL.md"
        budget = json.loads((REPO_ROOT / ".harness" / "token_budget.json").read_text(encoding="utf-8"))
        self.assertLessEqual(ge_path.stat().st_size, budget["files"]["skills/game-engineering/SKILL.md"])
        text = ge_path.read_text(encoding="utf-8")
        for token in (
            "game-director/SKILL.md",
            "./references/web-2d-3d.md",
            "./references/godot4.md",
            "./references/unity.md",
            "./references/bevy-rust.md",
            "./references/art-pipeline.md",
            "./references/game-feel-and-level.md",
            "check_game_hygiene.py",
            "game_capture.py",
            "game-visual-auditor",
            "globalThis.__setDebugOverlay",
        ):
            self.assertIn(token, text)


if __name__ == "__main__":
    unittest.main()
