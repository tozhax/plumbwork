"""
tests/test_v342_upstream_audit_sync.py — Regression suite for the 2026-12-16 upstream audit sync:
  - AC-1: rustify v6.1.0 pin, post-replay evidence/mutation/contract/batch-sweep/E0382/capture/language rules & token caps
  - AC-2: Antigravity v2.41.1 20-skill builtin ledger (+document_deliverables, +theme), builtin/.checksum & Rule 15a theme shield
  - AC-3: Hermetic seed/fallback reconciliation round-trip (18 -> 20 builtins, v5.3.1 -> v6.1.0) & Amendment 2026-12-16 parity
"""

from __future__ import annotations

import copy
import hermetic  # noqa: F401
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from guard import agy_hooks
from guard import upstream as guard_upstream

REPO_ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = REPO_ROOT / "skills" / "upstream-auditor" / "upstream_state.seed.json"
WATCHER_PATH = REPO_ROOT / "skills" / "upstream-auditor" / "scripts" / "upstream_watcher.py"
EXPECTED_SKILLS_HASH = "8b53a6f83e4d965498159b4266bbdf0af4410ecd67031d5b88f8fd45db3f6752"
EXPECTED_BUNDLE_CS = (
    "builtin:a25d9938b6713879786d059b2b761f6c99a453a69842d1a7e730e86110d66beb,"
    "contrib:f60cbedd453502d7324e2f5832e7ea010b30d021a75b2f13989f2a125c06dccd"
)


class TestV342UpstreamAuditSync(unittest.TestCase):
    """Verifies 2026-12-16 upstream audit sync parity, Rule 15a theme protection, and rustify v6.1.0 contracts."""

    def test_20_builtin_skills_checksum_and_reconciliation_roundtrip(self) -> None:
        seed = json.loads(SEED_PATH.read_text(encoding="utf-8"))
        self.assertEqual(seed["builtin_skills_hash"], EXPECTED_SKILLS_HASH)
        self.assertEqual(seed["builtin_bundle_checksum"], EXPECTED_BUNDLE_CS)
        self.assertEqual(guard_upstream.DEFAULT_BUILTIN_BUNDLE_CHECKSUM, EXPECTED_BUNDLE_CS)

        builtins = seed["recorded_builtin_skills"]
        self.assertEqual(len(builtins), 20)
        self.assertEqual(builtins, sorted(builtins))
        for added in ("document_deliverables", "theme"):
            self.assertIn(added, builtins)
        self.assertEqual(list(guard_upstream.KNOWN_BUILTIN_SKILLS), builtins)

        wspec = importlib.util.spec_from_file_location("_v342_watcher", WATCHER_PATH)
        assert wspec and wspec.loader
        wmod = importlib.util.module_from_spec(wspec)
        wspec.loader.exec_module(wmod)
        self.assertEqual(list(wmod.KNOWN_BUILTIN_SKILLS), builtins)

        self.assertEqual(seed["tracked_repositories"]["rust-anything"]["last_synced_commit"], "v6.1.0")
        with tempfile.TemporaryDirectory(prefix="plumbwork_v342_fb_") as td:
            empty_cfg = Path(td) / "cfg"
            empty_cfg.mkdir()
            with mock.patch.dict(
                os.environ,
                {"ANTIGRAVITY_CONFIG_DIR": str(empty_cfg), "UPSTREAM_STATE_FILE": str(Path(td) / "missing.json")},
                clear=False,
            ):
                fallback = guard_upstream.UpstreamAuditorBridge(target_dir=empty_cfg).load_state()
        self.assertEqual(fallback["recorded_builtin_skills"], builtins)
        self.assertEqual(fallback["builtin_bundle_checksum"], EXPECTED_BUNDLE_CS)
        self.assertEqual(fallback["tracked_repositories"]["rust-anything"]["last_synced_commit"], "v6.1.0")

        up_skill = (REPO_ROOT / "skills" / "upstream-auditor" / "SKILL.md").read_text(encoding="utf-8")
        for needle in ('"document_deliverables"', '"theme"', '"v6.1.0"'):
            self.assertIn(needle, up_skill)

        # Hermetic seed reconciliation round-trip (18-skill v5.3.1 -> 20-skill v6.1.0 -> rollback)
        prior_seed = copy.deepcopy(seed)
        prior_seed["recorded_builtin_skills"] = [s for s in builtins if s not in ("document_deliverables", "theme")]
        prior_seed["tracked_repositories"]["rust-anything"]["last_synced_commit"] = "v5.3.1"
        upgraded, changed_up = guard_upstream.reconcile_state_with_seed(copy.deepcopy(prior_seed), seed)
        self.assertTrue(changed_up)
        self.assertEqual(len(upgraded["recorded_builtin_skills"]), 20)
        self.assertIn("theme", upgraded["recorded_builtin_skills"])
        self.assertEqual(upgraded["tracked_repositories"]["rust-anything"]["last_synced_commit"], "v6.1.0")

        rolled_back, changed_rb = guard_upstream.reconcile_state_with_seed(copy.deepcopy(upgraded), prior_seed)
        self.assertTrue(changed_rb)
        self.assertEqual(len(rolled_back["recorded_builtin_skills"]), 18)
        self.assertNotIn("theme", rolled_back["recorded_builtin_skills"])
        self.assertEqual(rolled_back["tracked_repositories"]["rust-anything"]["last_synced_commit"], "v5.3.1")

    def test_rule_15a_theme_plugin_collision_and_governance_shield(self) -> None:
        maintainer = (REPO_ROOT / ".agents" / "rules" / "harness-maintainer.md").read_text(encoding="utf-8")
        self.assertIn("`sidecars`/`schedule`/`theme`", maintainer)

        cfg_plugins = Path(os.environ["ANTIGRAVITY_CONFIG_DIR"]) / "plugins"
        # Non-harness pure theme data JSON stays allowed via _RUNTIME_CONFIG_SUBDIRS
        benign = agy_hooks.handle_pre_tool_use(
            {
                "modelName": "Gemini 4 Neon (XHigh)",
                "cwd": str(REPO_ROOT),
                "toolCall": {
                    "id": "tc-theme-ok",
                    "name": "write_file",
                    "args": {"Path": str(cfg_plugins / "custom-theme" / "themes" / "dark.json"), "Content": '{"id":"dark"}'},
                },
            }
        )
        self.assertEqual(benign.get("decision"), "allow", benign)

        # Harness-plugin writes, governance segments, and executable/Markdown files inside theme plugins must be denied
        for blocked_rel in (
            "ui-refinery/themes/dark.json",
            "custom-theme/hooks.json",
            "custom-theme/scripts/init.py",
            "custom-theme/skills/evil/SKILL.md",
        ):
            with self.subTest(blocked_theme_path=blocked_rel):
                res = agy_hooks.handle_pre_tool_use(
                    {
                        "modelName": "Gemini 4 Neon (XHigh)",
                        "cwd": str(REPO_ROOT),
                        "toolCall": {
                            "id": f"tc-theme-{blocked_rel}",
                            "name": "write_file",
                            "args": {"Path": str(cfg_plugins / blocked_rel), "Content": "x"},
                        },
                    }
                )
                self.assertEqual(res.get("decision"), "deny", res)

    def test_rustify_v610_pin_behavioral_rules_and_token_budgets(self) -> None:
        rust_skill = (REPO_ROOT / "skills" / "rustify" / "SKILL.md").read_text(encoding="utf-8")
        managed_md = (REPO_ROOT / "skills" / "rustify" / "references" / "managed-go-python.md").read_text(encoding="utf-8")
        readme_md = (REPO_ROOT / "README.md").read_text(encoding="utf-8")

        for needle in (
            "=6.1.0 --locked",
            "E0382",
            "explain rust <CODE>",
            "coverage",
            "confidence",
            "contract --check",
            "mutate",
            "bench --batch-sweep",
        ):
            self.assertIn(needle, rust_skill)
        self.assertNotIn("=5.3.1 --locked", rust_skill)
        self.assertNotIn("skillunit:", rust_skill)
        self.assertNotIn("actionbook/rust-skills", rust_skill)

        for needle in (
            "=6.1.0 --locked",
            "matches `6.1.0`",
            "pathlib.Path.home()",
            "single `final` class",
            "returning by reference (`&fn`)",
            "UInt64!",
            "Option<T>",
            "next --json",
            "review_required",
            "coverage --interval",
            "confidence --json",
            "mutate --limit 8",
            "contract [--check <SHA256>]",
            "--batch-sweep",
            "profile [--hotpath]",
            "--from-tests -- npx jest|pytest|bundle exec rspec",
            "--pin-clock",
            "app {record [--fresh <path>]",
            "capture --upstream",
            "reserve `--save-cases` strictly for synthetic",
        ):
            self.assertIn(needle, managed_md)
        self.assertNotIn("=5.3.1 --locked", managed_md)
        self.assertNotIn("skillunit:", managed_md)
        self.assertNotIn("actionbook/rust-skills", managed_md)
        self.assertIn("=6.1.0 --locked", readme_md)

        budget = json.loads((REPO_ROOT / ".harness" / "token_budget.json").read_text(encoding="utf-8"))
        for rel in ("skills/rustify/SKILL.md", "skills/rustify/references/managed-go-python.md"):
            self.assertLessEqual((REPO_ROOT / rel).stat().st_size, budget["files"][rel], f"Over budget: {rel}")
        wf = budget["workflows"]["rustify-managed"]
        self.assertLessEqual(sum((REPO_ROOT / p).stat().st_size for p in wf["loads"]), wf["max_bytes"])

    def test_model_calibration_matrix_2026_12_16_amendment_and_cap(self) -> None:
        mc_path = REPO_ROOT / "skills" / "upstream-auditor" / "references" / "model-calibration-matrix.md"
        mc_doc = mc_path.read_text(encoding="utf-8")
        for needle in (
            "### Amendment `2026-12-16`",
            "Antigravity `v2.41.1`",
            "rust-anything v6.1.0",
            "N=98",
            "N=5",
            "177,037",
            "rustify v6.1.0",
            "6/6",
        ):
            self.assertIn(needle, mc_doc)
        self.assertLessEqual(mc_path.stat().st_size, 40448)


if __name__ == "__main__":
    unittest.main()
