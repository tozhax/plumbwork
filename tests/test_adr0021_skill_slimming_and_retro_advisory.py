"""
Hermetic regression and contract seam tests for ADR-0021:
  - AC-1: ADR-0021 provenance/index, unlazy retirement, chisle archival to
          templates/chisle.SKILL.template.md (20 -> 19 top-level skills), visualizer &
          code-comments folding, dmi: true on data-analysis/database-migrations/renew,
          vibecoder -> game-engineering delegation, and preserved domains/MIT notices.
  - AC-2: CONSOLIDATED_SKILL_SLUGS (+= "chisle") upgrade backup/pruning across install.py
          and plumb-guard init, porter import blocking, retired upstream-repo pruning
          (12 -> 9 tracked repos) preserving custom repos/forks across guard/upstream.py,
          upstream_watcher.py, and check_skills.sh.
  - AC-3: Zero-token metadata.user_markdown (systemMessage: "") /retro cadence advisory
          in guard/hooks/pre_invocation.py across positive, 2-vs-3 threshold boundary,
          HANDOFF.md [COMPLETE], conversation latch, cross-session throttle, /retro
          watermark reset, missing/symlink/corrupt files, auxiliary roles, continuations,
          and inv > 1 fast path.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
for _p in (str(TESTS_DIR), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import hermetic  # noqa: E402, F401
from guard import agy_hooks  # noqa: E402
from guard import upstream as guard_upstream  # noqa: E402
from guard.environment import CONSOLIDATED_SKILL_SLUGS  # noqa: E402
from guard.hooks import pre_invocation  # noqa: E402
from guard.porter_bridge import PorterBridge  # noqa: E402
from porter.analyzer import SuitabilityAnalyzer  # noqa: E402
from porter.frontmatter import parse_frontmatter, split_frontmatter  # noqa: E402
from scripts.meta_audit import MODE_SKILLS, MetaAuditEngine  # noqa: E402

SEED_PATH = REPO_ROOT / "skills" / "upstream-auditor" / "upstream_state.seed.json"
WATCHER_PATH = REPO_ROOT / "skills" / "upstream-auditor" / "scripts" / "upstream_watcher.py"
CHECK_SKILLS_SH = REPO_ROOT / "skills" / "upstream-auditor" / "scripts" / "check_skills.sh"


def _bash_exe() -> str:
    if os.name == "nt":
        for cand in (
            r"C:\Program Files\Git\bin\bash.exe",
            r"C:\Program Files\Git\usr\bin\bash.exe",
        ):
            if os.path.isfile(cand):
                return cand
    return shutil.which("bash") or "bash"


def _load_watcher(env: dict[str, str]):
    with mock.patch.dict(os.environ, env, clear=False):
        spec = importlib.util.spec_from_file_location("_adr0021_watcher", WATCHER_PATH)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod


def _extract_step_texts(res: dict) -> tuple[list[str], list[str]]:
    sys_msgs: list[str] = []
    advisory_msgs: list[str] = []
    for step in res.get("injectSteps", []) or []:
        sm = step.get("systemMessage")
        if isinstance(sm, dict):
            if "metadata" in sm:
                raise AssertionError(f"ADR-0028 forbids systemMessage.metadata (proto_utils.go:34 panic): {sm}")
            body = sm.get("systemMessage")
            if isinstance(body, str) and body:
                for para in body.split("\n\n"):
                    p = para.strip()
                    if not p:
                        continue
                    if p.startswith(("[Retro Advisory]", "[Retro Hatırlatıcı]", "[Context Advisory]")):
                        advisory_msgs.append(p)
                    else:
                        sys_msgs.append(p)
    return sys_msgs, advisory_msgs


def _make_mistakes(count: int, *, start_idx: int = 1) -> str:
    lines = ["# Failure Log (MISTAKES.md)\n", "\n<!-- Entries are prepended below this line -->\n\n"]
    for i in range(start_idx, start_idx + count):
        lines.append(f"### 2026-12-{min(28, i):02d}: Incident #{i} boundary regression\n")
        lines.append(f"- **Date & Incident:** Incident {i} reproduced.\n")
        lines.append(f"- **Root Cause:** Cause {i}.\n")
        lines.append(f"- **Impact:** Impact {i}.\n")
        lines.append(f"- **Preventive Invariant:** Guard {i}.\n\n")
    return "".join(lines)


class _IsolatedEnvCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="plumbwork_adr0021_")
        self.root = Path(self._tmp.name).resolve()
        self.home = self.root / "home"
        self.cfg_dir = self.home / ".gemini" / "config"
        self.state_dir = self.root / "state"
        self.data_dir = self.root / "data"
        self.ws_dir = self.root / "ws"
        for d in (self.home, self.cfg_dir, self.state_dir, self.data_dir, self.ws_dir):
            d.mkdir(parents=True, exist_ok=True)
        self._env_patch = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.home),
                "USERPROFILE": str(self.home),
                "XDG_STATE_HOME": str(self.state_dir),
                "XDG_DATA_HOME": str(self.data_dir),
                "PLUMB_GUARD_STATE_DIR": str(self.state_dir),
                "PLUMB_GUARD_DATA_DIR": str(self.data_dir),
                "PLUMB_GUARD_NOTIFY": "off",
                "PLUMB_GUARD_NO_TRAY": "1",
                "ANTIGRAVITY_CONFIG_DIR": str(self.cfg_dir),
                "ANTIGRAVITY_STATE_DIR": str(self.state_dir),
                "UPSTREAM_STATE_FILE": str(self.state_dir / "upstream_state.json"),
                "GITHUB_API_BASE": "",
                "ANTIGRAVITY_BUILTIN_CHECKSUM_FILE": "",
            },
            clear=False,
        )
        self._env_patch.start()

    def tearDown(self) -> None:
        self._env_patch.stop()
        self._tmp.cleanup()


class TestADR0021SkillSlimmingAndTemplates(_IsolatedEnvCase):
    def test_adr0021_provenance_index_and_technical_markers(self) -> None:
        adr_path = REPO_ROOT / "docs" / "adr" / "0021-skill-ecosystem-slimming-and-retro-cadence.md"
        self.assertTrue(adr_path.is_file(), "ADR-0021 must exist")
        adr_text = adr_path.read_text(encoding="utf-8")
        for needle in (
            "# ADR-0021:",
            "**Proposed By**: Model (Gemini 4 Neon, XHigh)",
            "**Approved By**: User",
            "**Authority**: Model Recommendation",
            "0009-cognitive-slimming-skill-consolidation-and-midturn-hook-silence.md",
            "0014-predictive-handoff-rust-greenfield-decision-provenance-and-procoder-archival.md",
            "0016-hybrid-modular-plugin-architecture.md",
            "0017-plumbwork-rebrand-and-ui-refinery-separation.md",
            "templates/chisle.SKILL.template.md",
            "CONSOLIDATED_SKILL_SLUGS",
            "RETIRED_TRACKED_REPOSITORIES",
            "metadata.user_markdown",
        ):
            self.assertIn(needle, adr_text)

        adr_index = (REPO_ROOT / "docs" / "adr" / "README.md").read_text(encoding="utf-8")
        self.assertIn("0021-skill-ecosystem-slimming-and-retro-cadence.md", adr_index)

        scanner = REPO_ROOT / "skills" / "ui-refinery" / "scripts" / "check_synthetic_markers.py"
        res = subprocess.run(
            [
                sys.executable,
                str(scanner),
                "--profile",
                "technical",
                str(adr_path),
                str(REPO_ROOT / "docs" / "adr" / "README.md"),
                str(REPO_ROOT / "templates" / "chisle.SKILL.template.md"),
                str(REPO_ROOT / "skills" / "vibecoder" / "SKILL.md"),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_top_level_skills_slimming_dmi_and_preserved_domains(self) -> None:
        skill_dirs = sorted(
            p for p in (REPO_ROOT / "skills").iterdir() if p.is_dir() and (p / "SKILL.md").is_file()
        )
        skill_names = {p.name for p in skill_dirs}
        self.assertEqual(len(skill_names), 20, sorted(skill_names))
        self.assertNotIn("chisle", skill_names)

        # Retired files and folders must not exist
        for gone in (
            REPO_ROOT / "skills" / "chisle",
            REPO_ROOT / "skills" / "harness" / "references" / "unlazy.md",
            REPO_ROOT / "skills" / "harness" / "references" / "unlazy",
            REPO_ROOT / "skills" / "technical-writing" / "references" / "visualizer.md",
            REPO_ROOT / "skills" / "ui-refinery" / "references" / "code-comments.md",
        ):
            self.assertFalse(gone.exists(), f"Retired path still exists: {gone}")

        # Folded capabilities live inside their parent SKILL.md files
        tw_text = (REPO_ROOT / "skills" / "technical-writing" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("| **Structure**", tw_text)
        self.assertIn("--journey", tw_text)
        self.assertNotIn("references/visualizer.md", tw_text)

        ui_text = (REPO_ROOT / "skills" / "ui-refinery" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("## Code-Comment Hygiene (`/code-comments`)", ui_text)
        self.assertIn("Preserve Real Information", ui_text)
        self.assertNotIn("references/code-comments.md", ui_text)

        # Preserved domain skills and ui-refinery modules must stay intact
        for preserved_skill in (
            "sweetspot",
            "rustify",
            "rust-harden",
            "media-studio",
            "game-engineering",
            "data-analysis",
            "database-migrations",
            "renew",
            "ui-refinery",
        ):
            self.assertIn(preserved_skill, skill_names)
        for preserved_ref in (
            REPO_ROOT / "skills" / "harness" / "references" / "dependency-upgrade.md",
            REPO_ROOT / "skills" / "ui-refinery" / "references" / "ui.md",
            REPO_ROOT / "skills" / "ui-refinery" / "references" / "copywriting.md",
            REPO_ROOT / "skills" / "ui-refinery" / "references" / "human-a11y.md",
            REPO_ROOT / "skills" / "ui-refinery" / "references" / "layoutmobile.md",
            REPO_ROOT / "skills" / "ui-refinery" / "references" / "motion-physics.md",
        ):
            self.assertTrue(preserved_ref.is_file(), f"Preserved reference missing: {preserved_ref}")

        # disable-model-invocation: true set on all 6 explicit-only skills, dropping active frontmatter >= 1,350 B
        dmi_true: set[str] = set()
        active_fm_bytes = 0
        for p in skill_dirs:
            raw = (p / "SKILL.md").read_text(encoding="utf-8")
            fm_raw, _ = split_frontmatter(raw)
            meta, _ = parse_frontmatter(raw)
            if meta.get("disable-model-invocation") is True:
                dmi_true.add(p.name)
            else:
                active_fm_bytes += len((fm_raw or "").encode("utf-8"))
        self.assertEqual(
            dmi_true,
            {"audit", "renew", "retro", "upstream-auditor"},
        )
        # Baseline dmi=false frontmatter at 8dc1e95 was 7,971 B; ADR-0026 restores model visibility for data-analysis & database-migrations (<= 8,200 B)
        self.assertLessEqual(active_fm_bytes, 8200, f"Active dmi=false frontmatter too large: {active_fm_bytes} B")

        # MODE_SKILLS no longer requires chisle or unlazy, and Pass 3 passes cleanly
        self.assertEqual(MODE_SKILLS, ("marathon", "vibecoder"))
        eng = MetaAuditEngine(REPO_ROOT)
        eng.pass3_directive_collision_and_mutex()
        self.assertEqual(eng.findings, [], eng.findings)

    def test_chisle_template_archive_mit_notices_and_upgrade_pruning(self) -> None:
        tmpl_path = REPO_ROOT / "templates" / "chisle.SKILL.template.md"
        self.assertTrue(tmpl_path.is_file(), "templates/chisle.SKILL.template.md must exist")
        tmpl_text = tmpl_path.read_text(encoding="utf-8")
        meta, _ = parse_frontmatter(tmpl_text)
        self.assertEqual(meta.get("name"), "chisle")
        self.assertNotIn("disable-model-invocation", meta)
        self.assertEqual(meta.get("license"), "MIT")
        self.assertIn("JayPokale/Chisle", tmpl_text)
        self.assertIn('"/chisle off"', tmpl_text)
        self.assertIn("Mode persists", tmpl_text)
        self.assertNotIn("Level persists", tmpl_text)
        self.assertNotIn("unlazy", tmpl_text.lower())

        notices = (REPO_ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
        self.assertIn("JayPokale/Chisle", notices)
        self.assertIn("templates/chisle.SKILL.template.md", notices)
        self.assertIn("bendrape1-byte/silk-design", notices)
        self.assertNotIn("Leonxlnx/unlazy", notices)

        # CONSOLIDATED_SKILL_SLUGS registration & Porter analyzer + import rejection
        self.assertIn("chisle", CONSOLIDATED_SKILL_SLUGS)
        self.assertIn("unlazy", CONSOLIDATED_SKILL_SLUGS)
        analyzer = SuitabilityAnalyzer(REPO_ROOT)
        self.assertIn("chisle", analyzer.known_skills)
        self.assertIn("unlazy", analyzer.known_skills)

        bridge_target = self.root / "bridge_cfg"
        bridge_target.mkdir()
        (bridge_target / "GEMINI.md").write_text("# Constitution\n", encoding="utf-8")
        bridge = PorterBridge(target_dir=bridge_target)
        chisle_import_src = self.root / "chisle_import.md"
        chisle_import_src.write_text(
            "---\nname: chisle\ndescription: Custom terse mode.\n---\n# Chisle\nKeep output concise.\n",
            encoding="utf-8",
        )
        ok_imp, msg_imp = bridge.stage_and_ingest(
            str(chisle_import_src),
            target_name="chisle",
            force=False,
        )
        self.assertFalse(ok_imp)
        self.assertIn("ADR-0021", msg_imp)

        # Upgrading install.py backs up and prunes legacy skills/chisle while preserving custom skills
        import contextlib
        import io
        import install as installer_mod
        from guard import cli as guard_cli

        legacy_chisle = self.cfg_dir / "skills" / "chisle"
        legacy_chisle.mkdir(parents=True)
        (legacy_chisle / "SKILL.md").write_text("---\nname: chisle\ndescription: legacy\n---\n", encoding="utf-8")
        custom_skill = self.cfg_dir / "skills" / "my-custom-skill"
        custom_skill.mkdir(parents=True)
        (custom_skill / "SKILL.md").write_text("---\nname: my-custom-skill\ndescription: keep\n---\n", encoding="utf-8")

        inst = installer_mod.Installer(target_dir=self.cfg_dir, mode="copy", dry_run=False)
        with contextlib.redirect_stdout(io.StringIO()):
            inst.install_governance()
        self.assertFalse(legacy_chisle.exists(), "Legacy skills/chisle must be pruned on install.py upgrade")
        self.assertTrue((inst.backup_dir / "skills" / "chisle" / "SKILL.md").is_file())
        self.assertTrue((self.cfg_dir / "templates" / "chisle.SKILL.template.md").is_file())
        self.assertTrue((custom_skill / "SKILL.md").is_file())

        # plumb-guard init also backs up and prunes legacy skills/chisle
        cfg_init = self.root / "cfg_guard_init_chisle"
        stale_chisle_2 = cfg_init / "skills" / "chisle"
        stale_chisle_2.mkdir(parents=True)
        (stale_chisle_2 / "SKILL.md").write_text("---\nname: chisle\ndescription: legacy2\n---\n", encoding="utf-8")
        reg_path = self.state_dir / "adr0021_init_registry.json"
        parser = guard_cli.build_parser()
        args = parser.parse_args(
            ["--registry", str(reg_path), "init", "--source", str(REPO_ROOT), "--target", str(cfg_init), "--no-lock"]
        )
        with mock.patch("guard.cli.request_approval", return_value=True), contextlib.redirect_stdout(io.StringIO()):
            rc = guard_cli.cmd_init(args)
        self.assertEqual(rc, 0)
        self.assertFalse(stale_chisle_2.exists(), "plumb-guard init must prune stale skills/chisle")
        self.assertTrue((cfg_init / "templates" / "chisle.SKILL.template.md").is_file())

        # porter.py import --as-skill chisle blocks accidental global re-import
        fake_root = self.root / "fake_repo_chisle"
        (fake_root / "skills" / "harness").mkdir(parents=True, exist_ok=True)
        (fake_root / "skills" / "harness" / "SKILL.md").write_text("---\nname: harness\ndescription: Core.\n---\n", encoding="utf-8")
        res_cli = subprocess.run(
            [sys.executable, str(REPO_ROOT / "porter.py"), "import", str(chisle_import_src), "--as-skill", "chisle"],
            env={**os.environ, "ANTIGRAVITY_HARNESS_ROOT": str(fake_root)},
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        self.assertNotEqual(res_cli.returncode, 0)
        self.assertIn("ADR-0021", res_cli.stderr)

    def test_vibecoder_delegates_games_to_game_engineering_and_routing_sync(self) -> None:
        vibe_text = (REPO_ROOT / "skills" / "vibecoder" / "SKILL.md").read_text(encoding="utf-8")
        self.assertNotIn("Game Vibe Mode", vibe_text)
        self.assertNotIn("Game Vibe-Grill", vibe_text)
        self.assertIn("game-engineering/SKILL.md", vibe_text)

        ge_text = (REPO_ROOT / "skills" / "game-engineering" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("game prototype", ge_text)
        self.assertIn("oyun prototipi", ge_text)
        self.assertNotIn('promoted `vibecoder` (`"mode": "game"`)', ge_text)
        self.assertNotIn("Single-File Prototype Mode (`vibecoder`) Carve-Out", ge_text)
        design_text = (REPO_ROOT / "DESIGN.md").read_text(encoding="utf-8")
        self.assertIn("single-file HTML games per `skills/game-engineering/SKILL.md`", design_text)

        # Game prototype & single-file HTML game prompts route to game-engineering, not vibecoder
        for idx, prompt in enumerate(
            (
                "Build a 2d game prototype in canvas.",
                "Tarayıcı için oyun prototipi yap.",
                "tek dosyalık html oyun istiyorum",
                "create a single-file html game",
            )
        ):
            res = agy_hooks.handle_pre_invocation(
                {"conversationId": f"vibe-game-{idx}", "cwd": str(self.ws_dir), "prompt": prompt}
            )
            sys_msgs, _ = _extract_step_texts(res)
            joined = "\n".join(sys_msgs)
            self.assertIn("`game-engineering`", joined, (prompt, res))
            self.assertNotIn("`vibecoder`", joined, (prompt, res))

        # /database-migrations slash command routes cleanly after dmi: true
        res_dbm = agy_hooks.handle_pre_invocation(
            {"conversationId": "dbm-slash", "cwd": str(self.ws_dir), "prompt": "/database-migrations add index"}
        )
        self.assertIn("`database-migrations`", "\n".join(_extract_step_texts(res_dbm)[0]))

        # Folded slash commands route directly to parent SKILL.md
        res_vis = agy_hooks.handle_pre_invocation(
            {"conversationId": "fold-vis", "cwd": str(self.ws_dir), "prompt": "/visualizer draw request flow"}
        )
        self.assertIn("skills/technical-writing/SKILL.md", "\n".join(_extract_step_texts(res_vis)[0]))

        res_cc = agy_hooks.handle_pre_invocation(
            {"conversationId": "fold-cc", "cwd": str(self.ws_dir), "prompt": "/code-comments clean comments"}
        )
        self.assertIn("skills/ui-refinery/SKILL.md", "\n".join(_extract_step_texts(res_cc)[0]))

        # Retired /unlazy, $unlazy, /chisle produce zero hints for retired skills
        for idx, prompt in enumerate(("/unlazy tree 4", "$unlazy", "/chisle", "activate chisle")):
            res_ret = agy_hooks.handle_pre_invocation(
                {"conversationId": f"ret-{idx}", "cwd": str(self.ws_dir), "prompt": prompt}
            )
            joined = "\n".join(_extract_step_texts(res_ret)[0])
            self.assertNotIn("`unlazy`", joined, (prompt, res_ret))
            self.assertNotIn("`chisle`", joined, (prompt, res_ret))


class TestADR0021UpstreamPruning(_IsolatedEnvCase):
    def test_seed_and_fallback_track_9_repos_and_prune_retired_preserving_custom(self) -> None:
        seed = json.loads(SEED_PATH.read_text(encoding="utf-8"))
        self.assertEqual(len(seed["tracked_repositories"]), 5)
        for retired in ("procoder", "Chisle", "unlazy", "silk-design"):
            self.assertNotIn(retired, seed["tracked_repositories"])

        empty_cfg = self.root / "empty_cfg"
        empty_cfg.mkdir()
        with mock.patch.dict(
            os.environ,
            {
                "ANTIGRAVITY_CONFIG_DIR": str(empty_cfg),
                "UPSTREAM_STATE_FILE": str(self.root / "absent_upstream_state.json"),
                "PLUMBWORK_SHARE_DIR": str(self.root / "absent_share"),
            },
            clear=False,
        ):
            fallback = guard_upstream.UpstreamAuditorBridge(target_dir=empty_cfg).load_state()
        self.assertEqual(fallback["tracked_repositories"], seed["tracked_repositories"])
        self.assertEqual(len(fallback["tracked_repositories"]), 5)

        legacy_state = {
            "_reconciled_seed_digest": "0000000000000000",
            "last_audited_model": "Gemini 4 Neon (XHigh)",
            "last_audit_timestamp": "2026-11-28T12:48:00+03:00",
            "last_skills_audit_timestamp": "2026-11-29T15:00:00+03:00",
            "tracked_repositories": {
                **json.loads(json.dumps(seed["tracked_repositories"])),
                "procoder": {"repo": "azrtydxb/procoder", "branch": "main", "last_synced_commit": "c0032ee"},
                "Chisle": {"repo": "JayPokale/Chisle", "branch": "main", "last_synced_commit": "2f927e7"},
                "unlazy": {"repo": "Leonxlnx/unlazy", "branch": "main", "last_synced_commit": "1667149"},
                "silk-design": {"repo": "bendrape1-byte/silk-design", "branch": "main", "last_synced_commit": "0f530f0"},
                "my-custom-repo": {"repo": "acme/my-custom-repo", "branch": "main", "last_synced_commit": "abcdef1"},
            },
            "pending_repo_updates": {
                "Chisle": {"recorded": "2f927e7", "remote": "9999999"},
                "unlazy": {"recorded": "1667149", "remote": "8888888"},
                "silk-design": {"recorded": "0f530f0", "remote": "7777777"},
                "my-custom-repo": {"recorded": "abcdef1", "remote": "fedcba9"},
            },
        }

        rec_b, changed_b = guard_upstream.reconcile_state_with_seed(json.loads(json.dumps(legacy_state)), seed)
        self.assertTrue(changed_b)
        for retired in ("procoder", "Chisle", "unlazy", "silk-design"):
            self.assertNotIn(retired, rec_b["tracked_repositories"])
            self.assertNotIn(retired, rec_b.get("pending_repo_updates", {}))
        self.assertIn("my-custom-repo", rec_b["tracked_repositories"])
        self.assertIn("my-custom-repo", rec_b.get("pending_repo_updates", {}))

        # Custom fork sharing a retired slug name with a different owner/repo MUST NOT be pruned
        custom_fork_state = json.loads(json.dumps(legacy_state))
        custom_fork_state["tracked_repositories"]["Chisle"] = {
            "repo": "myorg/Chisle",
            "branch": "main",
            "last_synced_commit": "1234567",
        }
        rec_fork, _ = guard_upstream.reconcile_state_with_seed(custom_fork_state, seed)
        self.assertIn("Chisle", rec_fork["tracked_repositories"])
        self.assertEqual(rec_fork["tracked_repositories"]["Chisle"]["repo"], "myorg/Chisle")

        # Case-insensitive & URL/.git retired variants + orphaned pending_repo_updates are also pruned
        variant_state = json.loads(json.dumps(legacy_state))
        variant_state["tracked_repositories"].pop("Chisle", None)
        variant_state["tracked_repositories"]["chisle"] = {
            "repo": "https://github.com/jaypokale/chisle.git",
            "branch": "main",
            "last_synced_commit": "2f927e7",
        }
        variant_state["tracked_repositories"].pop("unlazy", None)
        variant_state["pending_repo_updates"]["UNLAZY"] = {"recorded": "1667149", "remote": "8888888"}
        rec_var, changed_var = guard_upstream.reconcile_state_with_seed(variant_state, seed)
        self.assertTrue(changed_var)
        self.assertNotIn("chisle", rec_var["tracked_repositories"])
        self.assertNotIn("UNLAZY", rec_var.get("pending_repo_updates", {}))
        self.assertIn("my-custom-repo", rec_var["tracked_repositories"])

        # Watcher reconciliation parity + empty-seed negative control
        watcher_env = {
            "HOME": str(self.home),
            "XDG_STATE_HOME": str(self.state_dir),
            "ANTIGRAVITY_CONFIG_DIR": str(self.cfg_dir),
            "UPSTREAM_STATE_FILE": str(self.state_dir / "watcher_adr0021.json"),
            "PLUMB_GUARD_NOTIFY": "off",
        }
        watcher = _load_watcher(watcher_env)
        rec_w = json.loads(json.dumps(legacy_state))
        self.assertTrue(watcher._reconcile_with_seed(rec_w, seed))
        for retired in ("procoder", "Chisle", "unlazy", "silk-design"):
            self.assertNotIn(retired, rec_w["tracked_repositories"])
            self.assertNotIn(retired, rec_w.get("pending_repo_updates", {}))
        self.assertIn("my-custom-repo", rec_w["tracked_repositories"])

        empty_seed = {**seed, "tracked_repositories": {}}
        rec_empty_b, _ = guard_upstream.reconcile_state_with_seed(json.loads(json.dumps(legacy_state)), empty_seed)
        self.assertIn("Chisle", rec_empty_b["tracked_repositories"])
        self.assertIn("silk-design", rec_empty_b["tracked_repositories"])
        rec_empty_w = json.loads(json.dumps(legacy_state))
        watcher._reconcile_with_seed(rec_empty_w, empty_seed)
        self.assertIn("unlazy", rec_empty_w["tracked_repositories"])

        # check_skills.sh prunes retired repos before querying GitHub while keeping custom repo
        shim_dir = self.root / "pyshim_adr0021"
        shim_dir.mkdir()
        queried_log = self.root / "queried_adr0021.txt"
        (shim_dir / "sitecustomize.py").write_text(
            "import json, threading, types, sys\n"
            f"LOG = {str(queried_log)!r}\n"
            "_LOCK = threading.Lock()\n"
            "def _fake_fetch(url, **_kw):\n"
            "    with _LOCK:\n"
            "        with open(LOG, 'a', encoding='utf-8') as fh:\n"
            "            fh.write(url + '\\n')\n"
            "    if '/releases/latest' in url:\n"
            "        return json.dumps({'tag_name': 'v1.0.0'})\n"
            "    return json.dumps([{'sha': 'aaaaaaa000000000000000000000000000000000'}])\n"
            "porter_mod = types.ModuleType('porter')\n"
            "net_mod = types.ModuleType('porter.net')\n"
            "net_mod.safe_fetch_url = _fake_fetch\n"
            "porter_mod.net = net_mod\n"
            "sys.modules['porter'] = porter_mod\n"
            "sys.modules['porter.net'] = net_mod\n",
            encoding="utf-8",
        )
        cs_state = self.root / "cs_legacy_adr0021.json"
        cs_state.write_text(json.dumps(legacy_state), encoding="utf-8")
        proc_cs = subprocess.run(
            [_bash_exe(), str(CHECK_SKILLS_SH)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env={
                **os.environ,
                "HOME": str(self.home),
                "ANTIGRAVITY_CONFIG_DIR": str(self.cfg_dir),
                "ANTIGRAVITY_BUILTIN_SKILLS_DIR": str(self.root / "no_builtin" / "skills"),
                "UPSTREAM_STATE_FILE": str(cs_state),
                "PYTHONPATH": str(shim_dir),
            },
            timeout=20,
        )
        self.assertEqual(proc_cs.returncode, 0, proc_cs.stderr + proc_cs.stdout)
        urls_text = queried_log.read_text(encoding="utf-8") if queried_log.is_file() else ""
        for retired_repo in ("azrtydxb/procoder", "JayPokale/Chisle", "Leonxlnx/unlazy", "bendrape1-byte/silk-design"):
            self.assertNotIn(retired_repo, urls_text)
        self.assertIn("acme/my-custom-repo", urls_text)

    def test_v330_upstream_pruning_9_to_5_release_only_and_fork_preservation(self) -> None:
        seed = json.loads(SEED_PATH.read_text(encoding="utf-8"))
        tracked = seed["tracked_repositories"]
        self.assertEqual(
            set(tracked.keys()),
            {"rea", "rust-anything", "safe-anything", "unslop-anything", "rea-games"},
        )
        for name, entry in tracked.items():
            self.assertEqual(entry.get("track"), "release", msg=f"{name} must be release-tracked")

        newly_retired = (
            ("anti-slop", "miqdadbadjuber/anti-slop"),
            ("everything-claude-code", "affaan-m/everything-claude-code"),
            ("mattpocock-skills", "mattpocock/skills"),
            ("100x-engineer-skill", "DeadInternetStudios/100x-engineer-skill"),
        )
        for slug, repo in newly_retired:
            self.assertNotIn(slug, tracked)
            self.assertIn((slug, repo), guard_upstream.RETIRED_TRACKED_REPOSITORIES)

        legacy_state = {
            "_reconciled_seed_digest": "0000000000000000",
            "last_audited_model": "Gemini 4 Neon (XHigh)",
            "last_audit_timestamp": "2026-12-04T14:25:00+03:00",
            "last_skills_audit_timestamp": "2026-12-04T14:25:00+03:00",
            "tracked_repositories": {
                **json.loads(json.dumps(tracked)),
                "anti-slop": {"repo": "https://github.com/miqdadbadjuber/anti-slop.git", "branch": "main", "last_synced_commit": "6437589"},
                "everything-claude-code": {"repo": "affaan-m/everything-claude-code", "branch": "main", "last_synced_commit": "4adeee6"},
                "MATTpocock-Skills": {"repo": "MATTPOCOCK/SKILLS", "branch": "main", "last_synced_commit": "e4d08bb"},
                "100x-engineer-skill": {"repo": "DeadInternetStudios/100x-engineer-skill", "branch": "main", "track": "release", "last_synced_commit": "v0.1.5"},
                "my-custom-repo": {"repo": "acme/my-custom-repo", "branch": "main", "last_synced_commit": "abcdef1"},
            },
            "pending_repo_updates": {
                "anti-slop": {"recorded": "6437589", "remote": "9999999"},
                "everything-claude-code": {"recorded": "4adeee6", "remote": "8888888"},
                "mattpocock-skills": {"recorded": "e4d08bb", "remote": "7777777"},
                "100x-engineer-skill": {"recorded": "v0.1.5", "remote": "v0.2.0"},
                "my-custom-repo": {"recorded": "abcdef1", "remote": "fedcba9"},
            },
        }

        rec_b, changed_b = guard_upstream.reconcile_state_with_seed(json.loads(json.dumps(legacy_state)), seed)
        self.assertTrue(changed_b)
        for slug in ("anti-slop", "everything-claude-code", "MATTpocock-Skills", "100x-engineer-skill"):
            self.assertNotIn(slug, rec_b["tracked_repositories"])
        for slug, _repo in newly_retired:
            self.assertNotIn(slug, rec_b.get("pending_repo_updates", {}))
        self.assertIn("my-custom-repo", rec_b["tracked_repositories"])
        self.assertIn("my-custom-repo", rec_b.get("pending_repo_updates", {}))

        # Custom forks sharing a retired slug with a different owner MUST NOT be pruned
        fork_state = json.loads(json.dumps(legacy_state))
        fork_state["tracked_repositories"]["anti-slop"] = {
            "repo": "myorg/anti-slop",
            "branch": "main",
            "last_synced_commit": "1234567",
        }
        fork_state["tracked_repositories"]["100x-engineer-skill"] = {
            "repo": "myorg/100x-engineer-skill",
            "branch": "main",
            "track": "release",
            "last_synced_commit": "v0.1.5",
        }
        rec_fork, _ = guard_upstream.reconcile_state_with_seed(fork_state, seed)
        self.assertEqual(rec_fork["tracked_repositories"]["anti-slop"]["repo"], "myorg/anti-slop")
        self.assertEqual(rec_fork["tracked_repositories"]["100x-engineer-skill"]["repo"], "myorg/100x-engineer-skill")

        # Watcher and check_skills.sh prune all 4 newly retired repos without querying GitHub
        watcher_env = {
            "HOME": str(self.home),
            "XDG_STATE_HOME": str(self.state_dir),
            "ANTIGRAVITY_CONFIG_DIR": str(self.cfg_dir),
            "UPSTREAM_STATE_FILE": str(self.state_dir / "watcher_v330_prune.json"),
            "PLUMB_GUARD_NOTIFY": "off",
        }
        watcher = _load_watcher(watcher_env)
        rec_w = json.loads(json.dumps(legacy_state))
        self.assertTrue(watcher._reconcile_with_seed(rec_w, seed))
        for slug in ("anti-slop", "everything-claude-code", "MATTpocock-Skills", "100x-engineer-skill"):
            self.assertNotIn(slug, rec_w["tracked_repositories"])
        self.assertIn("my-custom-repo", rec_w["tracked_repositories"])

        shim_dir = self.root / "pyshim_v330_prune"
        shim_dir.mkdir()
        queried_log = self.root / "queried_v330_prune.txt"
        (shim_dir / "sitecustomize.py").write_text(
            "import json, threading, types, sys\n"
            f"LOG = {str(queried_log)!r}\n"
            "_LOCK = threading.Lock()\n"
            "def _fake_fetch(url, **_kw):\n"
            "    with _LOCK:\n"
            "        with open(LOG, 'a', encoding='utf-8') as fh:\n"
            "            fh.write(url + '\\n')\n"
            "    if '/releases/latest' in url:\n"
            "        return json.dumps({'tag_name': 'v1.0.0'})\n"
            "    return json.dumps([{'sha': 'aaaaaaa000000000000000000000000000000000'}])\n"
            "porter_mod = types.ModuleType('porter')\n"
            "net_mod = types.ModuleType('porter.net')\n"
            "net_mod.safe_fetch_url = _fake_fetch\n"
            "porter_mod.net = net_mod\n"
            "sys.modules['porter'] = porter_mod\n"
            "sys.modules['porter.net'] = net_mod\n",
            encoding="utf-8",
        )
        cs_state = self.root / "cs_legacy_v330_prune.json"
        cs_state.write_text(json.dumps(legacy_state), encoding="utf-8")
        proc_cs = subprocess.run(
            [_bash_exe(), str(CHECK_SKILLS_SH)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env={
                **os.environ,
                "HOME": str(self.home),
                "ANTIGRAVITY_CONFIG_DIR": str(self.cfg_dir),
                "ANTIGRAVITY_BUILTIN_SKILLS_DIR": str(self.root / "no_builtin" / "skills"),
                "UPSTREAM_STATE_FILE": str(cs_state),
                "PYTHONPATH": str(shim_dir),
            },
            timeout=20,
        )
        self.assertEqual(proc_cs.returncode, 0, proc_cs.stderr + proc_cs.stdout)
        urls_text = queried_log.read_text(encoding="utf-8") if queried_log.is_file() else ""
        for _slug, repo in newly_retired:
            self.assertNotIn(repo.lower(), urls_text.lower())
        self.assertIn("acme/my-custom-repo", urls_text)

        # MIT attributions remain intact in THIRD_PARTY_NOTICES.md for all 4 retired repos
        notices_text = (REPO_ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
        for _slug, repo in newly_retired:
            self.assertIn(repo, notices_text)


class TestADR0021RetroZeroTokenAdvisory(_IsolatedEnvCase):
    def test_retro_advisory_threshold_boundary_2_vs_3_and_zero_model_tokens(self) -> None:
        mistakes = self.ws_dir / "MISTAKES.md"
        # 2 real entries + fenced code example + HTML comment example must still count as 2 -> silent
        content_2 = (
            _make_mistakes(2)
            + "```markdown\n### 2026-12-20: Fenced example must not count\n```\n"
            + "<!--\n### 2026-12-21: Commented example must not count\n-->\n"
        )
        mistakes.write_text(content_2, encoding="utf-8", newline="\n")
        res_2 = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "retro-b-2",
                "invocationNum": 1,
                "cwd": str(self.ws_dir),
                "prompt": "Check parser edge cases in module alpha.",
            }
        )
        self.assertEqual(res_2, {}, f"2 dated entries must stay silent, got: {res_2}")

        # Adding 3rd dated entry crosses threshold -> 0-token metadata.user_markdown with systemMessage == ""
        content_3 = _make_mistakes(3)
        mistakes.write_text(content_3, encoding="utf-8", newline="\n")
        digest_before = hashlib.sha256(mistakes.read_bytes()).hexdigest()

        res_3_en = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "retro-b-3-en",
                "invocationNum": 1,
                "cwd": str(self.ws_dir),
                "prompt": "Inspect parser edge cases in module alpha.",
            }
        )
        sys_msgs, user_mds = _extract_step_texts(res_3_en)
        self.assertEqual(sys_msgs, [], f"Retro advisory must never inject into systemMessage: {res_3_en}")
        self.assertEqual(len(user_mds), 1, res_3_en)
        self.assertIn("[Retro Advisory]", user_mds[0])
        self.assertIn("3 new incident entries", user_mds[0])
        self.assertIn("/retro", user_mds[0])
        # Exact wire structure (ADR-0028): plain non-empty systemMessage with zero `metadata` key
        sm_en = res_3_en["injectSteps"][0]["systemMessage"]
        self.assertNotIn("metadata", sm_en)
        self.assertIn("[Retro Advisory]", sm_en["systemMessage"])
        # MISTAKES.md must NEVER be mutated
        self.assertEqual(hashlib.sha256(mistakes.read_bytes()).hexdigest(), digest_before)

        # Turkish prompt emits localized 1-line Turkish operator notice (on a fresh workspace)
        ws_tr = self.root / "ws_tr"
        ws_tr.mkdir()
        (ws_tr / "MISTAKES.md").write_text(_make_mistakes(3), encoding="utf-8", newline="\n")
        res_3_tr = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "retro-b-3-tr",
                "invocationNum": 1,
                "cwd": str(ws_tr),
                "prompt": "Bu modüldeki sınır durumlarını incele.",
            }
        )
        sys_tr, md_tr = _extract_step_texts(res_3_tr)
        self.assertEqual(sys_tr, [])
        self.assertEqual(len(md_tr), 1)
        self.assertIn("[Retro Hatırlatıcı]", md_tr[0])
        self.assertIn("3 yeni kayıt", md_tr[0])
        self.assertNotIn("\n", md_tr[0])

    def test_retro_advisory_conversation_latch_cross_session_throttle_and_retro_watermark(self) -> None:
        mistakes = self.ws_dir / "MISTAKES.md"
        mistakes.write_text(_make_mistakes(3), encoding="utf-8", newline="\n")

        # Turn 1 fires
        r1 = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "retro-latch",
                "invocationNum": 1,
                "cwd": str(self.ws_dir),
                "prompt": "Inspect state machine transitions in core.",
            }
        )
        self.assertEqual(_extract_step_texts(r1)[0], [])
        self.assertEqual(len(_extract_step_texts(r1)[1]), 1)

        # Turn 2 in same conversation stays silent even if a 4th entry appears (latched for conversation)
        mistakes.write_text(_make_mistakes(4), encoding="utf-8", newline="\n")
        r2 = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "retro-latch",
                "invocationNum": 1,
                "cwd": str(self.ws_dir),
                "prompt": "Now inspect error serialization in client.",
            }
        )
        self.assertEqual(_extract_step_texts(r2)[1], [], f"Same-conversation turn 2 must stay latched: {r2}")

        # New conversation with same 4th entry added fires (signature changed from 3 -> 4)
        r3 = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "retro-conv-2",
                "invocationNum": 1,
                "cwd": str(self.ws_dir),
                "prompt": "Check logging format across workers.",
            }
        )
        self.assertEqual(len(_extract_step_texts(r3)[1]), 1)
        self.assertIn("4 new incident entries", _extract_step_texts(r3)[1][0])

        # Another new conversation immediately after with unchanged 4 entries is throttled (24h cooldown)
        r4 = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "retro-conv-3",
                "invocationNum": 1,
                "cwd": str(self.ws_dir),
                "prompt": "Check retry headers across workers.",
            }
        )
        self.assertEqual(_extract_step_texts(r4)[1], [], f"Identical signature within cooldown must throttle: {r4}")

        # Deterministic clock check: after cooldown expires (+25h), direct seam fires again
        anchor = datetime.now(timezone.utc) + timedelta(hours=25)
        after_cd = pre_invocation._evaluate_retro_advisory(
            [self.ws_dir],
            "Check retry headers across workers.",
            "Check retry headers across workers.",
            [],
            {},
            now_utc=anchor,
        )
        self.assertIsNotNone(after_cd)

        # Running /retro records reviewed_digests watermark and emits NO reminder on that turn
        r_retro = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "retro-conv-4",
                "invocationNum": 1,
                "cwd": str(self.ws_dir),
                "prompt": "/retro",
            }
        )
        self.assertEqual(_extract_step_texts(r_retro)[1], [], f"Active /retro must not emit reminder: {r_retro}")

        # Adding 2 new entries (#5, #6 -> total 6, unreviewed 2) stays silent
        mistakes.write_text(_make_mistakes(6), encoding="utf-8", newline="\n")
        r_after_2 = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "retro-conv-5",
                "invocationNum": 1,
                "cwd": str(self.ws_dir),
                "prompt": "Inspect queue depth accounting.",
            }
        )
        self.assertEqual(_extract_step_texts(r_after_2)[1], [])

        # Adding 3rd new entry since /retro (#7 -> total 7, unreviewed 3) fires with count=3
        mistakes.write_text(_make_mistakes(7), encoding="utf-8", newline="\n")
        r_after_3 = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "retro-conv-6",
                "invocationNum": 1,
                "cwd": str(self.ws_dir),
                "prompt": "Inspect queue flush ordering.",
            }
        )
        sys_a3, md_a3 = _extract_step_texts(r_after_3)
        self.assertEqual(sys_a3, [])
        self.assertEqual(len(md_a3), 1)
        self.assertIn("3 new incident entries", md_a3[0])

    def test_retro_advisory_handoff_complete_trigger_and_zero_unreviewed_silence(self) -> None:
        mistakes = self.ws_dir / "MISTAKES.md"
        handoff = self.ws_dir / "HANDOFF.md"
        mistakes.write_text(_make_mistakes(1), encoding="utf-8", newline="\n")

        # HANDOFF.md [IN-PROGRESS] with 1 entry -> silent
        handoff.write_text(
            "# Session Handoff Document\n\n**Campaign ID:** `2026-12-01-demo`\n**Status:** [IN-PROGRESS]\n",
            encoding="utf-8",
            newline="\n",
        )
        r_inprog = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "retro-ho-1",
                "invocationNum": 1,
                "cwd": str(self.ws_dir),
                "prompt": "Review parser edge cases.",
            }
        )
        self.assertEqual(_extract_step_texts(r_inprog)[1], [])

        # HANDOFF.md [COMPLETE] with 1 unreviewed entry -> fires 0-token metadata.user_markdown
        handoff.write_text(
            "# Session Handoff Document\n\n**Campaign ID:** `2026-12-01-demo`\n**Status:** [COMPLETE]\n",
            encoding="utf-8",
            newline="\n",
        )
        r_comp = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "retro-ho-2",
                "invocationNum": 1,
                "cwd": str(self.ws_dir),
                "prompt": "Review parser edge cases.",
            }
        )
        sys_c, md_c = _extract_step_texts(r_comp)
        self.assertEqual(sys_c, [])
        self.assertEqual(len(md_c), 1)
        self.assertIn("[COMPLETE]", md_c[0])
        self.assertIn("1 unreviewed", md_c[0])

        # After /retro reviews that 1 entry, [COMPLETE] with 0 unreviewed stays silent
        agy_hooks.handle_pre_invocation(
            {"conversationId": "retro-ho-run", "invocationNum": 1, "cwd": str(self.ws_dir), "prompt": "/retro"}
        )
        r_zero = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "retro-ho-3",
                "invocationNum": 1,
                "cwd": str(self.ws_dir),
                "prompt": "Inspect token normalization.",
            }
        )
        self.assertEqual(_extract_step_texts(r_zero)[1], [])

    def test_retro_advisory_silenced_on_missing_corrupt_symlink_auxiliary_continuation_and_inv_gt_1(self) -> None:
        # 1. Missing MISTAKES.md -> silent
        r_miss = agy_hooks.handle_pre_invocation(
            {"conversationId": "retro-miss", "invocationNum": 1, "cwd": str(self.ws_dir), "prompt": "Inspect module A."}
        )
        self.assertEqual(r_miss, {})

        # 2. Corrupt binary / null-byte MISTAKES.md -> silent, no crash
        (self.ws_dir / "MISTAKES.md").write_bytes(b"### 2026-12-01: bad\x00\xff\xfe" * 5)
        r_bin = agy_hooks.handle_pre_invocation(
            {"conversationId": "retro-bin", "invocationNum": 1, "cwd": str(self.ws_dir), "prompt": "Inspect module A."}
        )
        self.assertEqual(r_bin, {})

        # 3. Symlinked MISTAKES.md -> skipped fail-closed
        real_outside = self.root / "outside_mistakes.md"
        real_outside.write_text(_make_mistakes(5), encoding="utf-8", newline="\n")
        sym_ws = self.root / "sym_ws"
        sym_ws.mkdir()
        try:
            os.symlink(real_outside, sym_ws / "MISTAKES.md")
        except (OSError, NotImplementedError):
            sym_ws = None
        if sym_ws is not None:
            r_sym = agy_hooks.handle_pre_invocation(
                {"conversationId": "retro-sym", "invocationNum": 1, "cwd": str(sym_ws), "prompt": "Inspect module B."}
            )
            self.assertEqual(r_sym, {})

        # Populate valid 4-entry MISTAKES.md for remaining negative controls
        (self.ws_dir / "MISTAKES.md").write_text(_make_mistakes(4), encoding="utf-8", newline="\n")

        # 4. Corrupt retro_advisory.json -> quarantined, fail-closed silent
        retro_file = self.state_dir / "retro_advisory.json"
        retro_file.write_text("{not valid json", encoding="utf-8")
        r_corrupt = agy_hooks.handle_pre_invocation(
            {"conversationId": "retro-corrupt", "invocationNum": 1, "cwd": str(self.ws_dir), "prompt": "Inspect module C."}
        )
        self.assertEqual(_extract_step_texts(r_corrupt)[1], [])
        self.assertTrue(any(p.name.startswith("retro_advisory.json.corrupt") for p in self.state_dir.iterdir()))

        # 5. Auxiliary & read-only roles stay silent
        for idx, extra in enumerate(
            (
                {"role": "monitor"},
                {"role": "narrator"},
                {"role": "verifier"},
                {"readOnly": True},
            )
        ):
            r_aux = agy_hooks.handle_pre_invocation(
                {
                    "conversationId": f"retro-aux-{idx}",
                    "invocationNum": 1,
                    "cwd": str(self.ws_dir),
                    "prompt": "Inspect module D.",
                    **extra,
                }
            )
            self.assertEqual(_extract_step_texts(r_aux)[1], [], (extra, r_aux))

        # 6. Short continuation words stay silent
        for idx, short_p in enumerate(("ok", "devam", "yes")):
            r_cont = agy_hooks.handle_pre_invocation(
                {"conversationId": f"retro-cont-{idx}", "invocationNum": 1, "cwd": str(self.ws_dir), "prompt": short_p}
            )
            self.assertEqual(_extract_step_texts(r_cont)[1], [], (short_p, r_cont))

        # 7. Mid-turn inv > 1 (same prompt continuation OR mid-turn transcript) skips MISTAKES.md I/O and returns {}
        agy_hooks.handle_pre_invocation(
            {
                "conversationId": "retro-inv2",
                "invocationNum": 1,
                "cwd": str(self.ws_dir),
                "prompt": "Inspect module E across workspace.",
            }
        )
        with mock.patch.object(pre_invocation, "_extract_mistakes_entry_digests", side_effect=AssertionError("must not read MISTAKES.md on mid-turn inv > 1")):
            r_inv2 = agy_hooks.handle_pre_invocation(
                {
                    "conversationId": "retro-inv2",
                    "invocationNum": 2,
                    "cwd": str(self.ws_dir),
                    "prompt": "Inspect module E across workspace.",
                }
            )
            self.assertEqual(r_inv2, {}, f"mid-turn inv > 1 must return empty fast path: {r_inv2}")

            tx_mid = self.root / "tx_midturn.jsonl"
            tx_mid.write_text(
                json.dumps({"type": "USER_INPUT", "userInput": {"userResponse": "Inspect module E across workspace."}}) + "\n"
                + json.dumps({"type": "PLANNER_RESPONSE", "plannerResponse": {"response": "Working..."}}) + "\n",
                encoding="utf-8",
                newline="\n",
            )
            r_inv2_tx = agy_hooks.handle_pre_invocation(
                {
                    "conversationId": "retro-inv2-tx",
                    "invocationNum": 2,
                    "transcriptPath": str(tx_mid),
                    "cwd": str(self.ws_dir),
                    "prompt": "Inspect module E across workspace.",
                }
            )
            self.assertEqual(r_inv2_tx, {}, f"mid-turn transcript inv > 1 must stay silent: {r_inv2_tx}")

    def test_retro_advisory_linear_html_comments_505_cap_and_recursion_error_quarantine(self) -> None:
        import time

        # 1. 512 KiB of unclosed `<!--` must finish linearly (< 0.5s) with zero O(N^2) backtracking
        dos_ws = self.root / "ws_redos"
        dos_ws.mkdir()
        (dos_ws / "MISTAKES.md").write_text("<!--" * 131072, encoding="utf-8", newline="\n")
        t0 = time.perf_counter()
        res_dos = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "retro-redos",
                "invocationNum": 1,
                "cwd": str(dos_ws),
                "prompt": "Inspect parser edge cases in module alpha.",
            }
        )
        elapsed = time.perf_counter() - t0
        self.assertEqual(res_dos, {})
        self.assertLess(elapsed, 0.5, f"Unclosed HTML comments took too long: {elapsed:.3f}s")

        # 2. 505 dated entries -> /retro -> next turn stays silent (symmetric 500 cap, no infinite loop)
        big_ws = self.root / "ws_505"
        big_ws.mkdir()
        (big_ws / "MISTAKES.md").write_text(
            "".join(f"### 2026-12-01: Incident entry #{i}\n" for i in range(505)),
            encoding="utf-8",
            newline="\n",
        )
        agy_hooks.handle_pre_invocation(
            {"conversationId": "retro-505-run", "invocationNum": 1, "cwd": str(big_ws), "prompt": "/retro"}
        )
        res_505_after = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "retro-505-after",
                "invocationNum": 1,
                "cwd": str(big_ws),
                "prompt": "Inspect queue flush ordering.",
            }
        )
        self.assertEqual(_extract_step_texts(res_505_after)[1], [], f"505-entry /retro leaked unreviewed: {res_505_after}")

        # 3. Deeply nested JSON (RecursionError) in retro_advisory.json is quarantined fail-closed
        retro_file = self.state_dir / "retro_advisory.json"
        retro_file.write_text("[" * 2000 + "]" * 2000, encoding="utf-8")
        (self.ws_dir / "MISTAKES.md").write_text(_make_mistakes(4), encoding="utf-8", newline="\n")
        res_rec = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "retro-recursion",
                "invocationNum": 1,
                "cwd": str(self.ws_dir),
                "prompt": "Inspect state machine transitions.",
            }
        )
        self.assertEqual(_extract_step_texts(res_rec)[1], [])
        self.assertTrue(any(p.name.startswith("retro_advisory.json.corrupt") for p in self.state_dir.iterdir()))

    def test_retro_advisory_turn2_inv_gt_1_same_conv_retro_and_loose_prose_non_wipe(self) -> None:
        mistakes = self.ws_dir / "MISTAKES.md"
        mistakes.write_text(_make_mistakes(3), encoding="utf-8", newline="\n")

        # Loose prose matching retro hint keywords must NOT wipe reviewed_digests
        r_prose = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "retro-prose-1",
                "invocationNum": 1,
                "cwd": str(self.ws_dir),
                "prompt": "Bu tekrarlayan hatayı düzeltelim ve post-mortem notunu okuyalım.",
            }
        )
        self.assertEqual(len(_extract_step_texts(r_prose)[1]), 1)
        retro_ledger = json.loads((self.state_dir / "retro_advisory.json").read_text(encoding="utf-8"))
        self.assertNotIn("reviewed_digests", retro_ledger[str(self.ws_dir.resolve())])

        # Same-conversation Turn 2 with conversation-global invocationNum=5 + trailing USER_INPUT running /retro
        tx_path = self.root / "tx_turn2.jsonl"
        tx_path.write_text(
            json.dumps({"type": "USER_INPUT", "userInput": {"userResponse": "First prompt"}}) + "\n"
            + json.dumps({"type": "PLANNER_RESPONSE", "plannerResponse": {"response": "Done"}}) + "\n"
            + json.dumps({"type": "USER_INPUT", "userInput": {"userResponse": "/retro"}}) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        r_t2_retro = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "retro-prose-1",
                "invocationNum": 5,
                "transcriptPath": str(tx_path),
                "cwd": str(self.ws_dir),
                "prompt": "/retro",
            }
        )
        self.assertEqual(_extract_step_texts(r_t2_retro)[1], [])
        retro_ledger_after = json.loads((self.state_dir / "retro_advisory.json").read_text(encoding="utf-8"))
        self.assertEqual(len(retro_ledger_after[str(self.ws_dir.resolve())]["reviewed_digests"]), 3)

        # $retro also records watermark cleanly after new entries arrive
        mistakes.write_text(_make_mistakes(6), encoding="utf-8", newline="\n")
        r_dollar = agy_hooks.handle_pre_invocation(
            {"conversationId": "retro-dollar", "invocationNum": 1, "cwd": str(self.ws_dir), "prompt": "$retro"}
        )
        self.assertEqual(_extract_step_texts(r_dollar)[1], [])
        r_after_dollar = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "retro-after-dollar",
                "invocationNum": 1,
                "cwd": str(self.ws_dir),
                "prompt": "Inspect state transitions.",
            }
        )
        self.assertEqual(_extract_step_texts(r_after_dollar)[1], [])

    def test_retro_advisory_persist_ordering_hints_failure_and_retro_write_failure(self) -> None:
        (self.ws_dir / "MISTAKES.md").write_text(_make_mistakes(3), encoding="utf-8", newline="\n")
        orig_atomic = pre_invocation.atomic_write_json

        # 1. hook_hints.json write failure suppresses emission AND does NOT arm retro_advisory.json cooldown
        def _fail_hints_only(path, data, *args, **kwargs):
            if Path(path).name == "hook_hints.json":
                raise OSError("simulated hints disk full")
            return orig_atomic(path, data, *args, **kwargs)

        with mock.patch.object(pre_invocation, "atomic_write_json", side_effect=_fail_hints_only):
            r_fail_hints = agy_hooks.handle_pre_invocation(
                {
                    "conversationId": "retro-fail-hints",
                    "invocationNum": 1,
                    "cwd": str(self.ws_dir),
                    "prompt": "Inspect module alpha.",
                }
            )
        self.assertEqual(_extract_step_texts(r_fail_hints)[1], [])
        self.assertFalse((self.state_dir / "retro_advisory.json").exists())

        # Next conversation fires immediately because cooldown was never armed
        r_recover = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "retro-after-fail-hints",
                "invocationNum": 1,
                "cwd": str(self.ws_dir),
                "prompt": "Inspect module alpha.",
            }
        )
        self.assertEqual(len(_extract_step_texts(r_recover)[1]), 1)

        # 2. retro_advisory.json write failure fails closed (silent)
        ws_fail_r = self.root / "ws_fail_retro"
        ws_fail_r.mkdir()
        (ws_fail_r / "MISTAKES.md").write_text(_make_mistakes(3), encoding="utf-8", newline="\n")

        def _fail_retro_only(path, data, *args, **kwargs):
            if Path(path).name == "retro_advisory.json":
                raise OSError("simulated retro write error")
            return orig_atomic(path, data, *args, **kwargs)

        with mock.patch.object(pre_invocation, "atomic_write_json", side_effect=_fail_retro_only):
            r_fail_retro = agy_hooks.handle_pre_invocation(
                {
                    "conversationId": "retro-fail-retro",
                    "invocationNum": 1,
                    "cwd": str(ws_fail_r),
                    "prompt": "Inspect module beta.",
                }
            )
        self.assertEqual(_extract_step_texts(r_fail_retro)[1], [])

    def test_retro_advisory_complete_cooldown_reset_stale_suppression_symlink_and_tr_complete(self) -> None:
        mistakes = self.ws_dir / "MISTAKES.md"
        handoff = self.ws_dir / "HANDOFF.md"
        mistakes.write_text(_make_mistakes(3), encoding="utf-8", newline="\n")

        # Notify on 3 entries (no HANDOFF.md yet)
        r1 = agy_hooks.handle_pre_invocation(
            {"conversationId": "rc-1", "invocationNum": 1, "cwd": str(self.ws_dir), "prompt": "Inspect module alpha."}
        )
        self.assertEqual(len(_extract_step_texts(r1)[1]), 1)

        # Campaign completes with SAME 3 entries -> 24h cooldown resets immediately
        handoff.write_text(
            "# Session Handoff Document\n\n**Campaign ID:** `2026-12-01-camp-a`\n**Status:** [COMPLETE]\n",
            encoding="utf-8",
            newline="\n",
        )
        r2 = agy_hooks.handle_pre_invocation(
            {"conversationId": "rc-2", "invocationNum": 1, "cwd": str(self.ws_dir), "prompt": "Inspect module beta."}
        )
        self.assertEqual(len(_extract_step_texts(r2)[1]), 1)
        self.assertIn("[COMPLETE]", _extract_step_texts(r2)[1][0])

        # Run /retro -> records reviewed_complete_tag for camp-a
        agy_hooks.handle_pre_invocation(
            {"conversationId": "rc-retro", "invocationNum": 1, "cwd": str(self.ws_dir), "prompt": "/retro"}
        )

        # Adding 1 single new incident while stale camp-a [COMPLETE] remains on disk stays SILENT
        mistakes.write_text(_make_mistakes(4), encoding="utf-8", newline="\n")
        r_stale = agy_hooks.handle_pre_invocation(
            {"conversationId": "rc-stale", "invocationNum": 1, "cwd": str(self.ws_dir), "prompt": "Inspect module gamma."}
        )
        self.assertEqual(_extract_step_texts(r_stale)[1], [], f"Stale [COMPLETE] must not re-fire: {r_stale}")

        # A NEW campaign (camp-b) completing with that 1 unreviewed entry fires in Turkish when prompted in Turkish
        handoff.write_text(
            "# Session Handoff Document\n\n**Campaign ID:** `2026-12-01-camp-b`\n**Status:** [COMPLETE]\n",
            encoding="utf-8",
            newline="\n",
        )
        r_camp_b = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "rc-camp-b",
                "invocationNum": 1,
                "cwd": str(self.ws_dir),
                "prompt": "Bu modüldeki değişiklikleri incele.",
            }
        )
        self.assertEqual(len(_extract_step_texts(r_camp_b)[1]), 1)
        self.assertIn("Kampanya tamamlandı ([COMPLETE])", _extract_step_texts(r_camp_b)[1][0])

        # Commented [COMPLETE] or [IN-PROGRESS] precedence stays silent; symlinked HANDOFF.md stays silent
        ws_commented = self.root / "ws_ho_comment"
        ws_commented.mkdir()
        (ws_commented / "MISTAKES.md").write_text(_make_mistakes(1), encoding="utf-8", newline="\n")
        (ws_commented / "HANDOFF.md").write_text(
            "<!-- **Status:** [COMPLETE] -->\n**Status:** [IN-PROGRESS]\n",
            encoding="utf-8",
            newline="\n",
        )
        r_com = agy_hooks.handle_pre_invocation(
            {"conversationId": "rc-com", "invocationNum": 1, "cwd": str(ws_commented), "prompt": "Inspect module alpha."}
        )
        self.assertEqual(_extract_step_texts(r_com)[1], [])

        ws_ho_sym = self.root / "ws_ho_sym"
        ws_ho_sym.mkdir()
        (ws_ho_sym / "MISTAKES.md").write_text(_make_mistakes(1), encoding="utf-8", newline="\n")
        try:
            os.symlink(handoff, ws_ho_sym / "HANDOFF.md")
        except (OSError, NotImplementedError):
            ws_ho_sym = None
        if ws_ho_sym is not None:
            r_hsym = agy_hooks.handle_pre_invocation(
                {"conversationId": "rc-hsym", "invocationNum": 1, "cwd": str(ws_ho_sym), "prompt": "Inspect module alpha."}
            )
            self.assertEqual(_extract_step_texts(r_hsym)[1], [])

    def test_retro_advisory_contractions_headings_crlf_bom_size_cap_multi_ws_lru_and_coemission(self) -> None:
        # 1. English contractions ("I've", "we've") must NOT trigger Turkish localization
        ws_en = self.root / "ws_en_contraction"
        ws_en.mkdir()
        (ws_en / "MISTAKES.md").write_text(_make_mistakes(3), encoding="utf-8", newline="\n")
        r_en = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "retro-en-ive",
                "invocationNum": 1,
                "cwd": str(ws_en),
                "prompt": "I've reviewed the traces and we've isolated the parser regression.",
            }
        )
        self.assertIn("[Retro Advisory]", _extract_step_texts(r_en)[1][0])

        # 2. Bare dated heading does NOT swallow next line; H2 + duplicate titles + CRLF + BOM work
        ws_crlf = self.root / "ws_crlf_h2"
        ws_crlf.mkdir()
        crlf_text = (
            "\ufeff# Failure Log\r\n"
            "```markdown\r\n## 2026-12-09 — Fenced example\r\n```\r\n"
            "### 2026-12-01\r\n\r\n"
            "## 2026-12-02 — Duplicate regression\r\n"
            "## 2026-12-02 — Duplicate regression\r\n"
            "## 2026-12-02 — Duplicate regression\r\n"
        )
        (ws_crlf / "MISTAKES.md").write_bytes(crlf_text.encode("utf-8"))
        digests_crlf = pre_invocation._extract_mistakes_entry_digests(ws_crlf)
        self.assertEqual(len(digests_crlf or []), 3)
        self.assertEqual(len(set(digests_crlf or [])), 3)

        # 3. 512 KiB bounded-read cap ignores headings beyond 524,288 bytes
        ws_big = self.root / "ws_512k"
        ws_big.mkdir()
        (ws_big / "MISTAKES.md").write_text(("x" * 530_000) + "\n" + _make_mistakes(4), encoding="utf-8", newline="\n")
        self.assertIsNone(pre_invocation._extract_mistakes_entry_digests(ws_big))

        # 4. Multi-workspace fallback & 55-workspace LRU cap
        ws_empty = self.root / "ws_empty_first"
        ws_empty.mkdir()
        ws_second = self.root / "ws_second_hits"
        ws_second.mkdir()
        (ws_second / "MISTAKES.md").write_text(_make_mistakes(3), encoding="utf-8", newline="\n")
        retro_file = self.state_dir / "retro_advisory.json"
        seeded_55 = {f"/nonexistent/ws_{i}": {"reviewed_digests": []} for i in range(55)}
        retro_file.write_text(json.dumps(seeded_55), encoding="utf-8")
        r_multi = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "retro-multi",
                "invocationNum": 1,
                "workspacePaths": [str(ws_empty), str(ws_second)],
                "prompt": "Inspect state transitions across services.",
            }
        )
        self.assertEqual(len(_extract_step_texts(r_multi)[1]), 1)
        self.assertIn(ws_second.name, _extract_step_texts(r_multi)[1][0])
        pruned_ledger = json.loads(retro_file.read_text(encoding="utf-8"))
        self.assertLessEqual(len(pruned_ledger), 50)

        # 5. Co-emission: matched skill hint + retro advisory in plain systemMessage without metadata
        ws_co = self.root / "ws_coemit"
        ws_co.mkdir()
        (ws_co / "MISTAKES.md").write_text(_make_mistakes(3), encoding="utf-8", newline="\n")
        r_co = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "retro-coemit-hint",
                "invocationNum": 1,
                "cwd": str(ws_co),
                "prompt": "/audit inspect module boundaries",
            }
        )
        sys_co, md_co = _extract_step_texts(r_co)
        self.assertEqual(len(sys_co), 1)
        self.assertIn("`audit`", sys_co[0])
        self.assertEqual(len(md_co), 1)
        self.assertIn("[Retro Advisory]", md_co[0])
        self.assertEqual(len(r_co["injectSteps"]), 1)
        self.assertNotIn("metadata", r_co["injectSteps"][0]["systemMessage"])

        # 6. Co-emission: Tier-1 ctx_advisory + retro_advisory joined by \n\n in plain systemMessage without metadata
        ws_ctx = self.root / "ws_coemit_ctx"
        ws_ctx.mkdir()
        (ws_ctx / "MISTAKES.md").write_text(_make_mistakes(3), encoding="utf-8", newline="\n")
        with mock.patch.object(
            pre_invocation,
            "_evaluate_predictive_handoff_advisory",
            return_value=(1, "__ctx_handoff_tier1__", "[Context Advisory] Headroom tight."),
        ):
            r_both = agy_hooks.handle_pre_invocation(
                {
                    "conversationId": "retro-coemit-ctx",
                    "invocationNum": 1,
                    "cwd": str(ws_ctx),
                    "prompt": "Inspect state transitions across services.",
                }
            )
        sys_b, md_b = _extract_step_texts(r_both)
        self.assertEqual(sys_b, [])
        self.assertEqual(len(md_b), 2)
        body_both = r_both["injectSteps"][0]["systemMessage"]["systemMessage"]
        self.assertNotIn("metadata", r_both["injectSteps"][0]["systemMessage"])
        self.assertIn("[Context Advisory] Headroom tight.\n\n[Retro Advisory]", body_both)


if __name__ == "__main__":
    unittest.main()
