"""ADR-0027 Window 2 verification suite:
1. Game playbooks, Lightweight Fast-Path, game-visual-auditor, and GAME_SPEC.template.md (`AC-4`).
2. Game references (`web-2d-3d`, `godot4`, `art-pipeline`, `game-feel-and-level`) & `media-studio`
   Sony ASWG-R001 loudness alignment (`AC-4`).
3. Clean-room `THIRD_PARTY_NOTICES.md` attributions & MIT-clean standalone `game-engineering` plugin (`AC-5`).
4. Synchronized `v3.4.0` release bump, `.harness/token_budget.json`, and surface freezes (`AC-5`).
"""

from __future__ import annotations

import json
import re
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
import porter  # noqa: E402
from guard import cli as guard_cli  # noqa: E402
from guard.plugins import PLUGIN_CATALOG, build_plugin_pack, validate_plugin_dir  # noqa: E402
from porter.frontmatter import parse_frontmatter, split_frontmatter  # noqa: E402


def _body_bytes(path: Path) -> int:
    raw = path.read_text(encoding="utf-8")
    _, body = split_frontmatter(raw)
    return len(body.encode("utf-8"))


class TestADR0027W2GamePlaybooksAndRelease(unittest.TestCase):
    def test_game_playbooks_auditor_and_template_adr0027_contracts(self) -> None:
        ge_path = REPO_ROOT / "skills" / "game-engineering" / "SKILL.md"
        self.assertLessEqual(_body_bytes(ge_path), 24000)
        ge_text = ge_path.read_text(encoding="utf-8")
        for token in (
            "Lightweight Fast-Path",
            "5 Universal Playability Probes",
            "GAME-8",
            "Play-Observe-Act",
            "burst_frames",
            "unmeasured_software_renderer",
            "--mode movie",
            "[OBSERVED]",
            "[UNVERIFIED:",
            "Not yet playtested by a human",
            'AI numerical "fun scores"',
            "4-Bucket Human Feedback Triage",
            "**`Bug`**",
            "**`Tuning`**",
            "**`Design`**",
            "**`Unactionable`**",
        ):
            self.assertIn(token, ge_text, token)

        gd_path = REPO_ROOT / "skills" / "game-director" / "SKILL.md"
        gd_raw = gd_path.read_text(encoding="utf-8")
        gd_fm, gd_body = split_frontmatter(gd_raw)
        self.assertLessEqual(len((gd_fm or "").encode("utf-8")), 400)
        self.assertLessEqual(len(gd_body.encode("utf-8")), 24000)
        for token in (
            "Lightweight Fast-Path",
            "Sony ASWG-R001",
            "-24.0 LUFS",
            "-18.0 LUFS",
            "Phaser 4",
            "[AUTOMATED]",
            "[HUMAN-EYES]",
            "Not yet playtested by a human",
            "5 Playability Probes",
        ):
            self.assertIn(token, gd_body, token)

        gva_path = REPO_ROOT / "agents" / "game-visual-auditor.md"
        gva_meta, gva_body = parse_frontmatter(gva_path.read_text(encoding="utf-8"))
        self.assertEqual(gva_meta.get("access"), "read-only")
        self.assertEqual(gva_meta.get("tools"), ["read_file"])
        for token in (
            "frozenBurst",
            "unverifiedTerminalState",
            "scenarioTimeout",
            "stateAssertion",
            "unmeasured_software_renderer",
            "GAME-1`–`GAME-8",
            "emptyMovieCapture",
            "[OBSERVED]",
            "[UNVERIFIED:",
            "Not yet playtested by a human",
        ):
            self.assertIn(token, gva_body, token)

        tpl_text = (REPO_ROOT / "templates" / "GAME_SPEC.template.md").read_text(encoding="utf-8")
        for token in (
            "Phaser 4",
            "Sony ASWG-R001",
            "PROBE-1 (Score Reachability)",
            "PROBE-2 (Idle-Loss Threat)",
            "PROBE-3 (Zero-Input Win Impossibility)",
            "PROBE-4 (Fast-vs-Delayed Bot Separation)",
            "PROBE-5 (No Silent Deadlock)",
            "burst_frames: 3",
            "expect_terminal_mode: true",
            "[AUTOMATED]",
            "[HUMAN-EYES]",
            "## 9. Human Playtest & Feedback Triage",
            "Not yet playtested by a human",
        ):
            self.assertIn(token, tpl_text, token)

    def test_game_references_and_media_studio_sony_aswg_r001_alignment(self) -> None:
        refs = REPO_ROOT / "skills" / "game-engineering" / "references"

        web_txt = (refs / "web-2d-3d.md").read_text(encoding="utf-8")
        for token in (
            "Phaser 4",
            "Playable-Sufficient Snapshot Contract",
            "`blur`",
            "`visibilitychange`",
            "`pointercancel`",
            "`touch-action: none`",
            "production build (`dist/`)",
            "unmeasured_software_renderer",
            "burst_frames: 3",
        ):
            self.assertIn(token, web_txt, token)

        godot_txt = (refs / "godot4.md").read_text(encoding="utf-8")
        for token in (
            "GAME-8",
            "--mode smoke",
            "--allow-empty-smoke",
            "--mode movie",
            "--write-movie",
            "emptyMovieCapture",
            "movie/frame.wav",
            "Optional Live Runtime Bridge",
            "Sony ASWG-R001",
            "--target-lufs -26.0 --trim-loop",
        ):
            self.assertIn(token, godot_txt, token)

        art_txt = (refs / "art-pipeline.md").read_text(encoding="utf-8")
        for token in (
            "Anchor-First Single-Sheet Animation Workflow",
            "one anchor idle frame",
            "bottom-center",
            "Sony ASWG-R001",
            "-24.0 LUFS",
            "-18.0 LUFS",
            "-26.0",
            "movie/frame.wav",
        ):
            self.assertIn(token, art_txt, token)
        self.assertNotIn("targeting `-14.0 LUFS` to `-16.0 LUFS`", art_txt)

        feel_txt = (refs / "game-feel-and-level.md").read_text(encoding="utf-8")
        for token in (
            "Quantified Feel-Trace Measurement Checks",
            "jump_tiles",
            "time_to_apex_s",
            "5 Universal Playability Probes",
            "Score / Progression Reachability",
            "Idle-Loss Threat",
            "Zero-Input Win Impossibility",
            "Fast-vs-Delayed Bot Separation",
            "No Silent Deadlock",
        ):
            self.assertIn(token, feel_txt, token)

        ms_path = REPO_ROOT / "skills" / "media-studio" / "SKILL.md"
        self.assertLessEqual(_body_bytes(ms_path), 24000, "media-studio SKILL.md body exceeded 24,000 B")
        self.assertLessEqual(ms_path.stat().st_size, 24576)
        ms_txt = ms_path.read_text(encoding="utf-8")
        self.assertIn("Sony ASWG-R001", ms_txt)
        self.assertIn("`-24.0 LUFS` desktop/console, `-18.0 LUFS` mobile", ms_txt)
        self.assertIn("check <gameplay_mix.wav> --target-lufs -24.0 --lufs-tolerance 2.0", ms_txt)
        self.assertIn("check <music_loop.ogg> --target-lufs -26.0 --lufs-tolerance 2.0 --check-loop", ms_txt)
        self.assertIn("master-audio <raw_loop.wav> <loop.ogg> --ogg-codec vorbis --target-lufs -26.0 --trim-loop", ms_txt)
        self.assertNotIn("<music_loop.ogg> --target-lufs -14.0", ms_txt)
        self.assertNotIn("<raw_loop.wav> <loop.ogg> --ogg-codec vorbis --target-lufs -14.0", ms_txt)

    def test_clean_room_notices_and_mit_standalone_plugin_purity(self) -> None:
        notices = (REPO_ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
        for repo in (
            "openai/skills",
            "openai/plugins",
            "majidmanzarpour/threejs-game-skills",
            "Donchitos/Claude-Code-Game-Studios",
            "gamedev-skills/awesome-gamedev-agent-skills",
            "htdt/godogen",
            "cleak/tea-leaves",
            "Erodenn/godot-mcp-runtime",
        ):
            self.assertIn(repo, notices, repo)
        for excluded in (
            "OpusGameLabs/game-creator",
            "yakoub-ai/phaser4-gamedev",
            "thedivergentai/GD-Agentic-Skills",
        ):
            self.assertNotIn(excluded, notices, excluded)

        # Standalone MIT game-engineering pack MUST remain strictly MIT-clean (zero Apache-2.0 leakage)
        self.assertEqual(PLUGIN_CATALOG["game-engineering"].third_party_upstreams, ("erkamyaman/rea-games",))
        with tempfile.TemporaryDirectory(prefix="adr0027_w2_plug_") as td:
            tmp = Path(td)
            ge_dir = tmp / "game-engineering"
            build_plugin_pack("game-engineering", REPO_ROOT, ge_dir)
            val_ge = validate_plugin_dir(ge_dir, expected_pack="game-engineering")
            self.assertTrue(val_ge.ok, (val_ge.errors, val_ge.warnings))

            ge_notices = (ge_dir / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
            self.assertIn("erkamyaman/rea-games", ge_notices)
            for leak in ("Apache", "openai/skills", "awesome-gamedev-agent-skills"):
                self.assertNotIn(leak, ge_notices, leak)
            ge_readme = (ge_dir / "README.md").read_text(encoding="utf-8")
            self.assertIn("xvfb-run", ge_readme)

            for ref_name in ("web-2d-3d.md", "godot4.md"):
                ref_txt = (ge_dir / "skills" / "game-engineering" / "references" / ref_name).read_text(encoding="utf-8")
                self.assertIn("../scripts/game_capture.py", ref_txt, ref_name)
                self.assertNotIn("~/.gemini/config", ref_txt, ref_name)

            ms_dir = tmp / "media-studio"
            build_plugin_pack("media-studio", REPO_ROOT, ms_dir)
            val_ms = validate_plugin_dir(ms_dir, expected_pack="media-studio")
            self.assertTrue(val_ms.ok, (val_ms.errors, val_ms.warnings))

    def test_v340_synchronized_release_manifest_and_surface_freezes(self) -> None:
        self.assertEqual(guard.__version__, "3.4.0")
        self.assertEqual(porter.__version__, "3.4.0")

        pkgbuild = (REPO_ROOT / "installers" / "packaging" / "PKGBUILD").read_text(encoding="utf-8")
        self.assertIn("pkgver=3.4.0", pkgbuild)

        manifest = json.loads((REPO_ROOT / ".harness" / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest.get("version"), "3.4.0")

        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        for token in (
            "release-v3.4.0",
            "ui-refinery-v3.4.0.zip",
            "plumb-guard_3.4.0_amd64.deb",
            "ADR-0027",
        ):
            self.assertIn(token, readme, token)

        changelog = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("## [3.4.0]", changelog)
        self.assertIn("ADR-0027", changelog)

        # Token budgets & workflow ceilings hold
        budget = json.loads((REPO_ROOT / ".harness" / "token_budget.json").read_text(encoding="utf-8"))
        for rel, cap in budget["files"].items():
            p = REPO_ROOT / rel
            self.assertTrue(p.is_file(), rel)
            self.assertLessEqual(p.stat().st_size, cap, f"{rel} exceeded budget {cap}")
        for wf, spec in budget["workflows"].items():
            total = sum((REPO_ROOT / p).stat().st_size for p in spec["loads"])
            self.assertLessEqual(total, spec["max_bytes"], f"workflow {wf} exceeded {spec['max_bytes']}")

        # Surface freezes intact
        self.assertLessEqual((REPO_ROOT / "GEMINI.md").stat().st_size, 6500)
        self.assertLessEqual((REPO_ROOT / "guard" / "agy_hooks.py").stat().st_size, 32768)
        self.assertEqual(len(list((REPO_ROOT / "agents").glob("*.md"))), 10)
        total_fm = sum(
            len((split_frontmatter(p.read_text(encoding="utf-8"))[0] or "").encode("utf-8"))
            for p in sorted((REPO_ROOT / "skills").glob("*/SKILL.md"))
        )
        self.assertLessEqual(total_fm, 10800)

        # 25-subcommand guard/cli.py freeze
        parser = guard_cli.build_parser()
        sub_actions = [a for a in parser._actions if getattr(a, "choices", None) and isinstance(a.choices, dict)]
        self.assertTrue(sub_actions)
        public_cmds = {k for k in sub_actions[0].choices if k != "lease-tick"}
        self.assertEqual(len(public_cmds), 25, sorted(public_cmds))
        # No accidental version residue in PKGBUILD/guard/porter
        self.assertIsNone(re.search(r"pkgver=3\.3\.3\b", pkgbuild))


if __name__ == "__main__":
    unittest.main()
