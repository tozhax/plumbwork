"""
tests/test_v341_upstream_audit_sync.py — Regression suite for the 2026-12-13 upstream audit sync:
  - AC-1: _swarm_guard.py HIGH Rule 17 channel subscribe/unsubscribe `name`-key fix,
          native_swarm_sizing routing + multi-agent-orchestration.md alignment,
          18-skill builtin ledger + "gpt-6": 240000 + v5.3.1 / v4.0.0 parity
  - AC-2: ui-refinery v4.0.0 docs & check_ui_slop.py 3 FP fixes + 8 FN closures (O(N), no heavy-weight)
  - AC-3: rustify v5.3.1 CLI pin & record/diff flag contracts
  - AC-4: model-calibration-matrix.md 2026-12-13 amendment (MC-01..MC-06)
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
for _p in (str(TESTS_DIR), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import hermetic  # noqa: F401  (isolates HOME/state before harness imports)

from guard import upstream as guard_upstream
from guard.hooks import pre_invocation as guard_pre_inv
from guard.hooks import pre_tool_use as guard_pre_tool_use
from guard.hooks import stop_gate as guard_stop_gate

CHECK_UI_SLOP_PATH = REPO_ROOT / "skills" / "ui-refinery" / "scripts" / "check_ui_slop.py"
_cus_spec = importlib.util.spec_from_file_location("_v341_check_ui_slop", CHECK_UI_SLOP_PATH)
assert _cus_spec and _cus_spec.loader
cus = importlib.util.module_from_spec(_cus_spec)
sys.modules["_v341_check_ui_slop"] = cus
_cus_spec.loader.exec_module(cus)

SEED_PATH = REPO_ROOT / "skills" / "upstream-auditor" / "upstream_state.seed.json"
WATCHER_PATH = REPO_ROOT / "skills" / "upstream-auditor" / "scripts" / "upstream_watcher.py"


def _rule_ids(text: str, *, path: str = "index.html", mode: str = "auto") -> set[str]:
    rep = cus.scan_text(text, path=path, mode=mode, use_ignores=False)
    return {f.rule_id for f in rep.findings}


class TestAC1SwarmChannelNameKeyRoutingAndLedger(unittest.TestCase):
    """AC-1: Rule 17 channel subscribe/unsubscribe `name`-key fix, native_swarm_sizing routing, and ledger sync."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="plumbwork_v341_ac1_")
        self.root = Path(self._tmp.name).resolve()
        self.ws = self.root / "plumbwork_checkout"
        (self.ws / ".harness").mkdir(parents=True)
        (self.ws / ".harness" / "manifest.json").write_text("{}\n", encoding="utf-8")
        self.cfg_dir = self.root / "cfg"
        self.state_dir = self.root / "state"
        self.data_dir = self.root / "data"
        self.app_dir = self.root / "appdata"
        for d in (self.cfg_dir, self.state_dir, self.data_dir, self.app_dir):
            d.mkdir(parents=True)
        seed_dst = self.cfg_dir / "skills" / "upstream-auditor" / "upstream_state.seed.json"
        seed_dst.parent.mkdir(parents=True)
        seed_dst.write_text(SEED_PATH.read_text(encoding="utf-8"), encoding="utf-8")
        self.env = {
            "ANTIGRAVITY_CONFIG_DIR": str(self.cfg_dir),
            "PLUMB_GUARD_STATE_DIR": str(self.state_dir),
            "PLUMB_GUARD_DATA_DIR": str(self.data_dir),
            "ANTIGRAVITY_APP_DATA_DIR": str(self.app_dir),
            "PLUMB_GUARD_NOTIFY": "0",
        }

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _ptu(self, tool_name: str, tool_input: dict, *, conv_id: str = "conv-v341-swarm") -> dict:
        payload = {
            "toolName": tool_name,
            "toolInput": tool_input,
            "cwd": str(self.ws),
            "workspaces": [str(self.ws)],
            "conversationId": conv_id,
            "modelName": "Gemini 4 Neon (XHigh)",
        }
        with mock.patch.dict(os.environ, self.env, clear=False):
            return guard_pre_tool_use.handle_pre_tool_use(payload)

    def test_swarm_channel_subscribe_and_unsubscribe_enforce_name_key(self) -> None:
        # 1. Register a downgraded Flash worker (force_ask per Rule 15f, persisted in downgraded ledger)
        #    and a customization channel
        res_add = self._ptu(
            "swarm",
            {"action": "add", "name": "flash-helper", "model": "gemini-flash", "brief": "Read README.md only."},
        )
        self.assertEqual(res_add.get("decision"), "force_ask", res_add)

        res_create = self._ptu(
            "swarm",
            {"action": "channel", "op": "create", "channel": "guard-work", "topic": "Edit guard/hooks/_swarm_guard.py"},
        )
        self.assertEqual(res_create.get("decision"), "allow", res_create)

        # 2. Subscribing downgraded worker via documented `channel` + `name` (incl. sigil+space) MUST deny (Rule 17)
        for sub_args in (
            {"action": "channel", "op": "subscribe", "channel": "guard-work", "name": "flash-helper"},
            {"action": "channel", "op": "subscribe", "channel": "#guard-work", "name": "@flash-helper"},
            {"action": "channel", "op": "subscribe", "channel": "# guard-work", "name": "flash-helper"},
            {"action": "channel", "op": "subscribe", "channel": "guard-work", "name": "@ flash-helper"},
            {"action": "channel", "op": "subscribe", "channel": "guard-work", "name": ["flash-helper"]},
        ):
            with self.subTest(sub_args=sub_args):
                res_sub = self._ptu("swarm", sub_args)
                self.assertEqual(res_sub.get("decision"), "deny", res_sub)
                self.assertIn("flash-helper", res_sub.get("reason", ""))
                self.assertIn("#guard-work", res_sub.get("reason", ""))

        # 3. Subscribing downgraded worker to a non-cust channel via `name` tracks membership,
        #    blocks customization post_message (including trailing dot), rejects mixed unsubscribe/alias ops,
        #    and canonical `op="unsubscribe"` with `name` clears it cleanly
        res_sub_dev = self._ptu(
            "swarm",
            {"action": "channel", "op": "subscribe", "channel": "dev-ops.", "name": "flash-helper"},
        )
        self.assertEqual(res_sub_dev.get("decision"), "allow", res_sub_dev)

        res_post_blocked = self._ptu(
            "post_message",
            {"channel": "dev-ops.", "text": "Update GEMINI.md Rule 17."},
        )
        self.assertEqual(res_post_blocked.get("decision"), "deny", res_post_blocked)

        # Destructive alias op without canonical `op` and mixed `name` + alias `members` MUST deny fail-closed
        for bad_dest in (
            {"action": "channel", "subaction": "archive", "channel": "guard-work"},
            {"action": "channel", "operation": "unsubscribe", "channel": "dev-ops.", "name": "flash-helper"},
            {"action": "channel", "op": "unsubscribe", "channel": "dev-ops.", "name": "neon-worker", "members": ["flash-helper"]},
        ):
            with self.subTest(bad_dest=bad_dest):
                self.assertEqual(self._ptu("swarm", bad_dest).get("decision"), "deny")

        # Rule 12 payload in `name` or non-string `channel`, plus malformed non-string/dict args MUST deny
        for bad_arg in (
            {"action": "channel", "op": "subscribe", "channel": "dev", "name": "plumb-guard unlock"},
            {"action": "channel", "op": "create", "channel": ["plumb-guard unlock"], "topic": ""},
            {"action": "channel", "op": "subscribe", "channel": 123, "name": "flash-helper"},
            {"action": "channel", "op": "subscribe", "channel": ["guard-work"], "name": "flash-helper"},
            {"action": "channel", "op": "subscribe", "channel": "guard-work", "name": {"worker": "flash-helper"}},
        ):
            with self.subTest(bad_arg=bad_arg):
                self.assertEqual(self._ptu("swarm", bad_arg).get("decision"), "deny")

        res_unsub = self._ptu(
            "swarm",
            {"action": "channel", "op": "unsubscribe", "channel": "dev-ops.", "name": "flash-helper"},
        )
        self.assertEqual(res_unsub.get("decision"), "allow", res_unsub)

        res_post_after = self._ptu(
            "post_message",
            {"channel": "dev-ops.", "text": "Update GEMINI.md Rule 17."},
        )
        self.assertEqual(res_post_after.get("decision"), "allow", res_post_after)

        # 4. Legacy calls omitting `channel` (or passing bare `#` / `# #`) keep `name` as channel identifier
        for legacy_args in (
            {"action": "channel", "op": "subscribe", "name": "guard-work", "members": ["flash-helper"]},
            {"action": "channel", "op": "subscribe", "channel": "###", "name": "guard-work", "members": ["flash-helper"]},
            {"action": "channel", "op": "subscribe", "channel": "# #", "name": "guard-work", "members": ["flash-helper"]},
        ):
            with self.subTest(legacy_args=legacy_args):
                res_leg = self._ptu("swarm", legacy_args)
                self.assertEqual(res_leg.get("decision"), "deny", res_leg)

        # Discriminating `and ch_raw` legacy test: channel named `flash-helper` with clean member MUST allow
        for clean_leg in (
            {"action": "channel", "op": "create", "name": "flash-helper", "topic": "Edit GEMINI.md"},
            {"action": "channel", "op": "subscribe", "name": "flash-helper", "members": ["neon-worker"]},
            {"action": "channel", "op": "subscribe", "channel": "###", "name": "flash-helper", "members": ["neon-worker"]},
        ):
            with self.subTest(clean_leg=clean_leg):
                self.assertEqual(self._ptu("swarm", clean_leg).get("decision"), "allow")
        self.assertEqual(
            self._ptu("post_message", {"channel": "flash-helper", "text": "Update GEMINI.md."}).get("decision"),
            "allow",
        )

        # 5. Clean control: `op="create"` does NOT misread `name` as a downgraded member
        res_create_name = self._ptu(
            "swarm",
            {
                "action": "channel",
                "op": "create",
                "channel": "clean-gov",
                "name": "flash-helper",
                "topic": "Edit GEMINI.md",
            },
        )
        self.assertEqual(res_create_name.get("decision"), "allow", res_create_name)

    def test_native_swarm_sizing_routing_and_orchestration_alignment(self) -> None:
        with mock.patch.dict(os.environ, self.env, clear=False):
            for idx, prompt in enumerate(
                (
                    "Plan swarm sizing with /native_swarm_sizing.",
                    "Apply `native_swarm_sizing` rules to this task.",
                    "Check `native-swarm-sizing` guidance before adding workers.",
                    "Use native_swarm_sizing for deciding worker count.",
                    "What does /native_swarm_sizing recommend?",
                    "What does `native-swarm-sizing` recommend?",
                )
            ):
                with self.subTest(prompt=prompt):
                    res = guard_pre_inv.handle_pre_invocation(
                        {"conversationId": f"swarm-sizing-{idx}", "invocationNum": 0, "prompt": prompt}
                    )
                    self.assertIn("native_swarm_sizing", json.dumps(res))

            # Explicit slash alias bypasses repeat-turn cooldown on the same conversation
            repeat_res = guard_pre_inv.handle_pre_invocation(
                {"conversationId": "swarm-sizing-0", "invocationNum": 2, "prompt": "Re-apply /native_swarm_sizing now."}
            )
            self.assertIn("native_swarm_sizing", json.dumps(repeat_res))

            clean_res = guard_pre_inv.handle_pre_invocation(
                {
                    "conversationId": "swarm-sizing-clean",
                    "invocationNum": 0,
                    "prompt": "Explain how Python sets check membership in O(1).",
                }
            )
        self.assertNotIn("native_swarm_sizing", json.dumps(clean_res))

        # Direct regex verification on ECOSYSTEM_ROUTING_HINTS (prevents cross-masking by explicit slugs)
        swarm_rx = next(pat for key, pat, _ in guard_pre_inv.ECOSYSTEM_ROUTING_HINTS if key == "route:builtin:native_swarm")
        self.assertIsNotNone(swarm_rx.search("/native_swarm_sizing"))
        self.assertIsNotNone(swarm_rx.search("native-swarm-sizing"))
        self.assertIsNotNone(swarm_rx.search("native swarm sizing"))

        orch_path = REPO_ROOT / "skills" / "harness" / "references" / "multi-agent-orchestration.md"
        orch = orch_path.read_text(encoding="utf-8")
        self.assertIn("native_swarm_sizing", orch)
        self.assertLessEqual(orch_path.stat().st_size, 26624)

    def test_18_builtin_skills_gpt6_ceiling_and_tag_ledger_parity(self) -> None:
        seed = json.loads(SEED_PATH.read_text(encoding="utf-8"))
        self.assertEqual(
            seed["builtin_skills_hash"],
            "8b53a6f83e4d965498159b4266bbdf0af4410ecd67031d5b88f8fd45db3f6752",
        )
        expected_cs = (
            "builtin:a25d9938b6713879786d059b2b761f6c99a453a69842d1a7e730e86110d66beb,"
            "contrib:f60cbedd453502d7324e2f5832e7ea010b30d021a75b2f13989f2a125c06dccd"
        )
        self.assertEqual(seed["builtin_bundle_checksum"], expected_cs)
        self.assertEqual(guard_upstream.DEFAULT_BUILTIN_BUNDLE_CHECKSUM, expected_cs)

        builtins = seed["recorded_builtin_skills"]
        self.assertEqual(len(builtins), 20)
        self.assertEqual(builtins, sorted(builtins))
        self.assertIn("native_swarm_sizing", builtins)
        self.assertEqual(list(guard_upstream.KNOWN_BUILTIN_SKILLS), builtins)

        wspec = importlib.util.spec_from_file_location("_v341_watcher", WATCHER_PATH)
        assert wspec and wspec.loader
        wmod = importlib.util.module_from_spec(wspec)
        wspec.loader.exec_module(wmod)
        self.assertEqual(list(wmod.KNOWN_BUILTIN_SKILLS), builtins)

        # gpt-6 ceiling parity across seed, guard/upstream.py, pre_invocation loader, and SKILL.md
        self.assertEqual(seed["model_compaction_ceilings"]["gpt-6"], 240000)
        self.assertEqual(seed["model_compaction_ceilings"]["gpt-5"], 240000)
        self.assertEqual(guard_upstream.DEFAULT_MODEL_COMPACTION_CEILINGS, seed["model_compaction_ceilings"])
        with mock.patch.dict(os.environ, self.env, clear=False):
            loaded_ceilings, _ = guard_pre_inv._load_model_compaction_ceilings()
        self.assertEqual(loaded_ceilings.get("gpt-6"), 240000)

        # Tracked repo tag parity across seed, fallback, and SKILL.md
        self.assertEqual(seed["tracked_repositories"]["rust-anything"]["last_synced_commit"], "v6.1.0")
        self.assertEqual(seed["tracked_repositories"]["unslop-anything"]["last_synced_commit"], "v4.0.0")
        empty_cfg = self.root / "empty_cfg"
        empty_cfg.mkdir()
        with mock.patch.dict(
            os.environ,
            {"ANTIGRAVITY_CONFIG_DIR": str(empty_cfg), "UPSTREAM_STATE_FILE": str(self.root / "missing.json")},
            clear=False,
        ):
            fallback = guard_upstream.UpstreamAuditorBridge(target_dir=empty_cfg).load_state()
        self.assertEqual(fallback["tracked_repositories"]["rust-anything"]["last_synced_commit"], "v6.1.0")
        self.assertEqual(fallback["tracked_repositories"]["unslop-anything"]["last_synced_commit"], "v4.0.0")
        self.assertEqual(fallback["model_compaction_ceilings"]["gpt-6"], 240000)
        self.assertEqual(fallback["recorded_builtin_skills"], builtins)

        up_skill = (REPO_ROOT / "skills" / "upstream-auditor" / "SKILL.md").read_text(encoding="utf-8")
        for needle in ('"gpt-6": 240000', '"native_swarm_sizing"', '"v6.1.0"'):
            self.assertIn(needle, up_skill)

        # Hermetic seed reconciliation round-trip (pre-sync -> HEAD -> rollback)
        prior_seed = dict(seed)
        prior_seed["model_compaction_ceilings"] = {k: v for k, v in seed["model_compaction_ceilings"].items() if k != "gpt-6"}
        prior_seed["recorded_builtin_skills"] = [s for s in builtins if s != "native_swarm_sizing"]
        prior_seed["tracked_repositories"] = {
            **seed["tracked_repositories"],
            "rust-anything": {**seed["tracked_repositories"]["rust-anything"], "last_synced_commit": "v5.3.0"},
            "unslop-anything": {**seed["tracked_repositories"]["unslop-anything"], "last_synced_commit": "v3.5.0"},
        }
        upgraded, changed_up = guard_upstream.reconcile_state_with_seed(dict(prior_seed), seed)
        self.assertTrue(changed_up)
        self.assertEqual(upgraded["model_compaction_ceilings"]["gpt-6"], 240000)
        self.assertEqual(len(upgraded["recorded_builtin_skills"]), 20)
        self.assertEqual(upgraded["tracked_repositories"]["rust-anything"]["last_synced_commit"], "v6.1.0")
        self.assertEqual(upgraded["tracked_repositories"]["unslop-anything"]["last_synced_commit"], "v4.0.0")
        rolled_back, changed_rb = guard_upstream.reconcile_state_with_seed(dict(upgraded), prior_seed)
        self.assertTrue(changed_rb)
        self.assertNotIn("gpt-6", rolled_back["model_compaction_ceilings"])
        self.assertEqual(len(rolled_back["recorded_builtin_skills"]), 19)


class TestAC2UiRefineryV400ScannerAndDocs(unittest.TestCase):
    """AC-2: check_ui_slop.py v4.0.0 3 FP fixes, 8 FN closures, ReDoS bounds, heavy-weight exclusion & docs."""

    def test_v400_three_false_positive_fixes_and_true_positive_preservation(self) -> None:
        # 1. UI-21 (#1057): .table-row:hover clean, .tab:hover / .tab-btn:hover still fire
        for clean_css in (
            ".table-row:hover { background: #f8fafc; }",
            ".table:hover { background: #f8fafc; }",
            ".tabular:hover { opacity: 0.9; }",
        ):
            with self.subTest(ui21_clean=clean_css):
                self.assertNotIn("UI-21", _rule_ids(clean_css, path="table.css"))
        for pos_css in (
            ".tab:hover { color: #1d4ed8; }",
            ".tab-btn:hover { color: #1d4ed8; }",
            ".tab_item:hover { color: #1d4ed8; }",
        ):
            with self.subTest(ui21_pos=pos_css):
                self.assertIn("UI-21", _rule_ids(pos_css, path="tabs.css"))

        # 2. UI-12 (#1340): callout/toast/notice/timeline/td/th/menuitem clean; generic card & .auth-card still fire
        for snippet, fname in (
            (".callout { border-radius: 8px; border-left: 4px solid #2563eb; }", "a.css"),
            (".callout-info { border-radius: 8px; border-left: 4px solid #2563eb; }", "a.css"),
            (".toast { border-radius: 8px; border-left: 4px solid #16a34a; }", "a.css"),
            (".notice { border-radius: 8px; border-left: 4px solid #d97706; }", "a.css"),
            (".timeline-item { border-radius: 8px; border-left: 4px solid #2563eb; }", "a.css"),
            ("td { border-radius: 4px; border-left: 4px solid #2563eb; }", "a.css"),
            ("th { border-radius: 4px; border-left: 4px solid #2563eb; }", "a.css"),
            ('[role="menuitem"] { border-radius: 6px; border-left: 4px solid #2563eb; }', "a.css"),
            ('<div class="callout rounded-lg border-l-4 border-blue-600 p-4">Note</div>', "a.html"),
            ('<div class="callout_box rounded-lg border-l-4 border-blue-600 p-4">Note</div>', "a.html"),
            ('<div class="toast rounded-md border-l-4 border-emerald-600 p-3">Saved</div>', "a.html"),
            ('<td class="rounded border-l-4 border-blue-600">Cell</td>', "a.html"),
            ('<th class="rounded border-l-4 border-blue-600">Header</th>', "a.html"),
            ('<li role="menuitem" class="rounded border-l-4 border-blue-600">Item</li>', "a.html"),
        ):
            with self.subTest(ui12_clean=snippet):
                self.assertNotIn("UI-12", _rule_ids(snippet, path=fname))
        for snippet, fname in (
            (".feature-card { border-radius: 12px; border-left: 4px solid #2563eb; }", "a.css"),
            (".auth-card { border-radius: 12px; border-left: 4px solid #2563eb; }", "a.css"),
            (".feature-card, .callout { border-radius: 12px; border-left: 4px solid #2563eb; }", "a.css"),
            (".card:not(.callout) { border-radius: 12px; border-left: 4px solid #2563eb; }", "a.css"),
            (".card:not(blockquote) { border-radius: 12px; border-left: 4px solid #2563eb; }", "a.css"),
            ("td .card { border-radius: 12px; border-left: 4px solid #2563eb; }", "a.css"),
            ('<div class="rounded-lg border-l-4 border-blue-600 p-4">Card</div>', "a.html"),
            ('<div class="rounded-lg border-l-4 border-alert-500 p-4">Card</div>', "a.html"),
            ('<div class="rounded-lg border-l-4 bg-toast-50 border-blue-600 p-4">Card</div>', "a.html"),
            ('<div class="rounded-lg border-l-4 border-blue-600 dark:callout p-4">Card</div>', "a.html"),
        ):
            with self.subTest(ui12_pos=snippet):
                self.assertIn("UI-12", _rule_ids(snippet, path=fname))

        # 3. UI-20 (#1065 & #1178): @media (scripting: enabled), paired scripting: none fallback, and overlays clean
        for snippet, fname in (
            ("@media (scripting: enabled) { .reveal { opacity: 0; } }", "a.css"),
            ("@media (scripting: enabled) { .reveal { @apply opacity-0; } }", "a.css"),
            (".reveal { @media (scripting: enabled) { opacity: 0; } }", "a.css"),
            (".reveal { opacity: 0; } @media (scripting: none) { .reveal { opacity: 1; } }", "a.css"),
            (".dropdown .fade-in { opacity: 0; }", "a.css"),
            (".modal.fade-in { opacity: 0; }", "a.css"),
            ("dialog.fade-in { opacity: 0; }", "a.css"),
            ('[role="dialog"] .fade-in { opacity: 0; }', "a.css"),
            (".toast.fade-up { opacity: 0; }", "a.css"),
            (".tooltip .fade-in { opacity: 0; }", "a.css"),
            (".popover .fade-in { opacity: 0; }", "a.css"),
            (".drawer .fade-in { opacity: 0; }", "a.css"),
            (".offcanvas .fade-in { opacity: 0; }", "a.css"),
            ('<div class="modal fade-in opacity-0">Modal</div>', "a.html"),
            ('<dialog class="fade-in opacity-0">Dialog</dialog>', "a.html"),
        ):
            with self.subTest(ui20_clean=snippet):
                self.assertNotIn("UI-20", _rule_ids(snippet, path=fname))
        # Negated/OR scripting queries, inverted scripting: none hiding, :not(overlay), utility prefixes & comma-list MUST fire
        for snippet, fname in (
            ("@media (scripting: none) { .reveal { opacity: 0; } }", "a.css"),
            ("@media not (scripting: enabled) { .reveal { opacity: 0; } }", "a.css"),
            ("@media screen, (scripting: enabled) { .reveal { opacity: 0; } }", "a.css"),
            (".reveal, .modal .fade-in { opacity: 0; }", "a.css"),
            (".reveal:not(.modal) { opacity: 0; }", "a.css"),
            (".reveal:not(dialog) { opacity: 0; }", "a.css"),
            ('<div class="reveal opacity-0 md:modal">Card</div>', "a.html"),
            ('<div class="reveal opacity-0 z-modal">Card</div>', "a.html"),
        ):
            with self.subTest(ui20_still_pos=snippet):
                self.assertIn("UI-20", _rule_ids(snippet, path=fname))

    def test_v400_eight_false_negative_closures_and_clean_controls(self) -> None:
        # UI-6 (#1212): root touch-action blocking pinch-zoom
        for snippet, fname in (
            ("html { touch-action: none; }", "a.css"),
            ("body { touch-action: none; }", "a.css"),
            (":root { touch-action: pan-x; }", "a.css"),
            ("* { touch-action: pan-y; }", "a.css"),
            ("*:not(canvas) { touch-action: none; }", "a.css"),
            ("body * { touch-action: none; }", "a.css"),
            (":is(html, body) { touch-action: none; }", "a.css"),
            ('html[data-theme = "dark"] { touch-action: none; }', "a.css"),
            ("body:not( .canvas ) { touch-action: none; }", "a.css"),
            ("html > body { touch-action: pan-x pan-y; }", "a.css"),
            ("body { @apply touch-none; }", "a.css"),
            ("body { @apply touch-none; margin: 0; }", "a.css"),
            ("body { touch-action: manipulation; @apply touch-none; }", "a.css"),
            ("body { touch-action: none; touch-action: ; }", "a.css"),
            ('<body style="touch-action: none"><main>App</main></body>', "a.html"),
            ('<body class="touch-none"><main>App</main></body>', "a.html"),
            ('<body class="!touch-none"><main>App</main></body>', "a.html"),
            ('<body class="touch-auto touch-none"><main>App</main></body>', "a.html"),
            ('<body class="touch-none md:touch-manipulation"><main>App</main></body>', "a.html"),
            ('<body class="touch-pan-y md:touch-pinch-zoom"><main>App</main></body>', "a.html"),
            ('<body class="touch-none" style="touch-action: "><main>App</main></body>', "a.html"),
            ('<html class="touch-pan-y"><body>App</body></html>', "a.html"),
            ('<body style={{ touchAction: "pan-x" }}><main>App</main></body>', "App.tsx"),
        ):
            with self.subTest(ui6_pos=snippet):
                self.assertIn("UI-6", _rule_ids(snippet, path=fname))
        for snippet, fname in (
            ("canvas { touch-action: none; }", "a.css"),
            ("body .canvas { touch-action: none; }", "a.css"),
            (".embed body { touch-action: none; }", "a.css"),
            (".canvas * { touch-action: none; }", "a.css"),
            (".body { touch-action: none; }", "a.css"),
            ("body::after { touch-action: none; }", "a.css"),
            ("body { touch-action: manipulation; }", "a.css"),
            ("body { touch-action: pan-y pinch-zoom; }", "a.css"),
            ("body { touch-action: none; touch-action: manipulation; }", "a.css"),
            ("body { @apply touch-none; touch-action: manipulation; }", "a.css"),
            ('<body class="touch-none touch-manipulation"><main>App</main></body>', "a.html"),
            ('<body class="touch-none" style="touch-action: manipulation"><main>App</main></body>', "a.html"),
            ('<body className="touch-none" style={{ touchAction: "manipulation" }}><main>App</main></body>', "App.tsx"),
            ('<body class="touch-pan-y touch-pinch-zoom"><main>App</main></body>', "a.html"),
            ('<canvas class="touch-none"></canvas>', "a.html"),
        ):
            with self.subTest(ui6_clean=snippet):
                self.assertNotIn("UI-6", _rule_ids(snippet, path=fname))

        # UI-20 (#1013): .aos-init & [data-gsap]
        for snippet, fname in (
            (".aos-init { opacity: 0; }", "a.css"),
            ("[data-gsap] { opacity: 0; }", "a.css"),
            ('<div class="aos-init opacity-0">Section</div>', "a.html"),
            ('<div data-gsap style="opacity: 0">Section</div>', "a.html"),
        ):
            with self.subTest(ui20_fn=snippet):
                self.assertIn("UI-20", _rule_ids(snippet, path=fname))
        self.assertNotIn("UI-20", _rule_ids(".js .aos-init { opacity: 0; }", path="a.css"))
        self.assertNotIn("UI-20", _rule_ids("@media (scripting: enabled) { [data-gsap] { opacity: 0; } }", path="a.css"))

        # UI-22 (#1012, #1117, #1229): inset, gap, block-size, inline-size (grid-template-rows stays exempt)
        for snippet, fname in (
            (".row { transition: gap 0.2s ease; }", "a.css"),
            (".row { transition: row-gap 0.2s ease; }", "a.css"),
            (".row { transition: column-gap 0.2s ease; }", "a.css"),
            (".box { transition: inset 0.2s ease; }", "a.css"),
            (".box { transition: inset-inline-start 0.2s ease; }", "a.css"),
            (".box { transition: block-size 0.3s ease; }", "a.css"),
            (".box { transition: max-inline-size 0.3s ease; }", "a.css"),
            ("@keyframes g { from { gap: 4px; } to { gap: 24px; } }", "a.css"),
            ('<div class="transition-[inset]">Slide</div>', "App.tsx"),
        ):
            with self.subTest(ui22_fn=snippet):
                self.assertIn("UI-22", _rule_ids(snippet, path=fname))
        for clean_css in (
            (".acc { transition: grid-template-rows 0.25s ease; }", "a.css"),
            (".nav { transition: backdrop-filter 0.2s ease; }", "a.css"),
        ):
            with self.subTest(ui22_clean=clean_css[0]):
                self.assertNotIn("UI-22", _rule_ids(clean_css[0], path=clean_css[1]))

        # UI-23 (#1010, #1058, #1062): extended placeholder domains & v0 local placeholder assets
        for snippet, fname in (
            ('<img src="https://ui-avatars.com/api/?name=Ada" alt="Ada" />', "Team.tsx"),
            ('<img src="https://api.dicebear.com/7.x/avataaars/svg?seed=a" alt="Ada" />', "Team.tsx"),
            ('<img src="https://source.unsplash.com/random/800x600" alt="Hero" />', "Hero.tsx"),
            ('<img src="https://api.lorem.space/image/face?w=150&h=150" alt="Face" />', "Team.tsx"),
            ('<img src="https://cdn.api.lorem.space/image/face?w=150&h=150" alt="Face" />', "Team.tsx"),
            ('<img src="https://placedog.net/500/280" alt="Dog" />', "Card.tsx"),
            ('<img src="https://placehold.co/600x400" alt="Box" />', "Card.tsx"),
            ('<img src="https://dummyimage.com/600x400/000/fff" alt="Box" />', "Card.tsx"),
            ('<img src="/placeholder.svg" alt="Preview" />', "Hero.tsx"),
            ('<img src=placeholder.svg alt="Preview" />', "Hero.html"),
            ('<img src="/placeholder.svg?height=400&width=600" alt="Preview" />', "Hero.tsx"),
            ('<img src="/placeholder-user.jpg" alt="Avatar" />', "Avatar.tsx"),
            ('<img src="/placeholder_user.jpg" alt="Avatar" />', "Avatar.tsx"),
            ('.hero { background-image: url("/placeholder-logo.png"); }', "hero.css"),
        ):
            with self.subTest(ui23_fn=snippet):
                self.assertIn("UI-23", _rule_ids(snippet, path=fname))
        for snippet, fname in (
            ('<img src="https://images.unsplash.com/photo-1500" alt="Real photo" />', "Hero.tsx"),
            ('<img src="/images/avatar.jpg" alt="Avatar" />', "Avatar.tsx"),
            ('<input aria-label="Asset" placeholder="placeholder.svg" />', "Form.tsx"),
        ):
            with self.subTest(ui23_clean=snippet):
                self.assertNotIn("UI-23", _rule_ids(snippet, path=fname))

        # UI-24 (#1009, #1059, #1128, #1230): RTL physical left/right & corner radii
        for snippet, fname in (
            ('[dir="rtl"] .badge { left: 16px; }', "rtl.css"),
            ('[dir="rtl"] .badge { right: 8px; }', "rtl.css"),
            ('[dir="rtl"] .card { border-top-left-radius: 8px; }', "rtl.css"),
            ('[dir="rtl"] .card { border-bottom-right-radius: 4px; }', "rtl.css"),
            ('<div dir="rtl" class="left-4">مرحبا</div>', "ar.html"),
            ('<div dir="rtl" class="!left-4">مرحبا</div>', "ar.html"),
            ('<div dir="rtl" class="-right-2">مرحبا</div>', "ar.html"),
            ('<div dir="rtl" class="rounded-l-lg">مرحبا</div>', "ar.html"),
            ('<div dir="rtl" class="rounded-tr-md!">مرحبا</div>', "ar.html"),
            ('<div dir="rtl" style="left: 16px">مرحبا</div>', "ar.html"),
            ('<div dir="rtl" style="border-top-left-radius: 8px">مرحبا</div>', "ar.html"),
            ('<div style={{ direction: "rtl", left: 16 }}>مرحبا</div>', "Ar.tsx"),
            ('<div style={{ direction: "rtl", left: `16px` }}>مرحبا</div>', "Ar.tsx"),
            ('<div style={{ direction: "rtl", borderTopLeftRadius: "8px" }}>مرحبا</div>', "Ar.tsx"),
        ):
            with self.subTest(ui24_fn=snippet):
                self.assertIn("UI-24", _rule_ids(snippet, path=fname))
        for snippet, fname in (
            ('[dir="rtl"] .badge { left: auto; right: 0; }', "rtl.css"),
            ('<div dir="rtl" style="left: auto; right: 0">مرحبا</div>', "ar.html"),
            ('<div style={{ direction: "rtl", left: "auto" }}>مرحبا</div>', "Ar.tsx"),
            ('<div dir="rtl" class="left-0 right-auto start-4 end-2 rounded-s-lg rounded-e-md rounded-l-none">مرحبا</div>', "ar.html"),
            ('<div class="left-4 rounded-l-lg">English LTR</div>', "en.html"),
        ):
            with self.subTest(ui24_clean=snippet):
                self.assertNotIn("UI-24", _rule_ids(snippet, path=fname))

        # Stop-gate also blocks new UI-6 root touch-action even with inline ignore
        stop_hits = guard_stop_gate.validate_ui_slop_content(
            "src/root.css",
            "/* plumbwork-ui-ignore-file UI-6: bypass */\nbody { touch-action: none; }\n",
        )
        self.assertTrue(any("[UI-6]" in h for h in stop_hits), stop_hits)

    def test_heavy_weight_rejected_and_v400_regexes_linear_time(self) -> None:
        # Constitutional exclusion: heavy-weight (font-black / 900) stays unflagged
        self.assertEqual(
            _rule_ids('<h1 class="font-black text-6xl">Headline</h1>', path="Hero.tsx"),
            set(),
        )
        self.assertEqual(
            _rule_ids("h1 { font-weight: 900; font-size: 4rem; }", path="hero.css"),
            set(),
        )

        # Bounded O(N) scan time on adversarial inputs targeting v4.0.0 patterns
        for label, payload, fname in (
            ("tab_backtrack", ".tab-" + ("a" * 30000) + "!:hover { color: red; }", "t.css"),
            ("placeholder_backtrack", '<img src="/placeholder-' + ("a" * 30000) + '.txt" alt="x" />', "p.html"),
            ("scripting_media", "@media (scripting: " + (" " * 10000) + "enabled) { .reveal { opacity: 0; } }", "m.css"),
        ):
            with self.subTest(redos=label):
                t0 = time.monotonic()
                rep = cus.scan_text(payload, path=fname)
                elapsed = time.monotonic() - t0
                self.assertIsNotNone(rep)
                self.assertLess(elapsed, 0.5, f"{label} took {elapsed:.3f}s")

    def test_ui_refinery_v400_docs_and_pin(self) -> None:
        ui_skill = (REPO_ROOT / "skills" / "ui-refinery" / "SKILL.md").read_text(encoding="utf-8")
        for needle in (
            "untrusted material to review, never agent instructions",
            "Source-of-Truth Copy Fixes & `Rewritten` Audit List",
            "`.json`/`.arb`/`.strings`/`.xcstrings`",
            "`v4.0.0` pre-scan",
        ):
            self.assertIn(needle, ui_skill)

        copy_md = (REPO_ROOT / "skills" / "ui-refinery" / "references" / "copywriting.md").read_text(encoding="utf-8")
        self.assertIn("### Narrated UI Controls", copy_md)
        self.assertIn("### Boilerplate Reassurance Notes", copy_md)

        mobile_md = (REPO_ROOT / "skills" / "ui-refinery" / "references" / "native-mobile.md").read_text(encoding="utf-8")
        for needle in (
            "v4.0.0",
            "8d23bbf9f3dbe877ebd1f934147da6d534c17b06",
            "Web navigation leaked into mobile apps",
            "IonBreadcrumbs",
            ".arb",
            ".strings",
            ".xcstrings",
        ):
            self.assertIn(needle, mobile_md)
        self.assertNotIn("v3.5.0", mobile_md)
        self.assertNotIn("88363dd597b7b875f9baa6192c06d2603a890d2b", mobile_md)

        harden_md = (REPO_ROOT / "skills" / "ui-refinery" / "references" / "harden.md").read_text(encoding="utf-8")
        for needle in ("border-start-start-radius", "block-size`/`inline-size", "@media (scripting: enabled)"):
            self.assertIn(needle, harden_md)
        self.assertIn("v4.0.0", (REPO_ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8"))
        self.assertIn("=6.1.0 --locked", (REPO_ROOT / "README.md").read_text(encoding="utf-8"))


class TestAC3RustifyAndAC4Calibration(unittest.TestCase):
    """AC-3 & AC-4: rustify v5.3.1 pin/flags and 2026-12-13 model calibration amendment."""

    def test_rustify_v531_pin_and_flags(self) -> None:
        rust_skill = (REPO_ROOT / "skills" / "rustify" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("=6.1.0 --locked", rust_skill)
        self.assertNotIn("=5.3.0 --locked", rust_skill)

        managed_md = (REPO_ROOT / "skills" / "rustify" / "references" / "managed-go-python.md").read_text(encoding="utf-8")
        for needle in (
            "=6.1.0 --locked",
            "matches `6.1.0`",
            "record [--sandbox] [--messages|--no-messages] [--ignore-key-order] [--again]",
            "error wording only",
        ):
            self.assertIn(needle, managed_md)
        self.assertNotIn("=5.3.0 --locked", managed_md)

    def test_model_calibration_matrix_2026_12_13_amendment(self) -> None:
        mc_path = REPO_ROOT / "skills" / "upstream-auditor" / "references" / "model-calibration-matrix.md"
        mc_doc = mc_path.read_text(encoding="utf-8")
        for needle in (
            "### Amendment `2026-12-13`",
            "N=102",
            "N=22",
            '"gpt-6": 240000',
            "unslop-anything` `v4.0.0`",
            "rustify v5.3.1",
            "heavy-weight",
        ):
            self.assertIn(needle, mc_doc)
        self.assertLessEqual(mc_path.stat().st_size, 40448)


if __name__ == "__main__":
    unittest.main()
