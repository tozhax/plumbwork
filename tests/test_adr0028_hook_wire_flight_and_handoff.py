#!/usr/bin/env python3
"""
ADR-0028 regression suite:
  - AC-1: Zero-`metadata` plain `systemMessage` wire contract across PreInvocation & SessionStart
  - AC-2: Stop-gate `inspect_git_diff` path memoization & `_scan_stale_negative_assertions` prefilter
  - AC-3: Flight-recorder stale-`in_flight` expiry, clean-`Stop` sibling clearing, empty-`base_head`
          reconciliation on verified-clean git repos, superseded recovery suppression, and
          active-only `tasks.md` section filtering
  - AC-4: Mid-turn (`invocationNum >= 2`), short-continuation (`Fix All` / `hepsini düzelt`),
          pure-question Tier-2 suppression, `CHECKPOINT`-epoch latch reset, and `"CANCELED"` spelling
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
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
for _p in (str(TESTS_DIR), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import hermetic  # noqa: F401
import guard.agy_hooks as agy_hooks
from guard.hooks import pre_invocation as h_pi
from guard.hooks import pre_tool_use as h_ptu
from guard.hooks import stop_gate as h_stop
from guard.test_boundary import TestBoundaryGuard


def _git(ws: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(ws), *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )


def _init_git_repo(ws: Path) -> str:
    ws.mkdir(parents=True, exist_ok=True)
    _git(ws, "init", "-q")
    _git(ws, "config", "user.email", "tester@example.com")
    _git(ws, "config", "user.name", "Tester")
    (ws / "src").mkdir(exist_ok=True)
    (ws / "tests").mkdir(exist_ok=True)
    (ws / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8", newline="\n")
    (ws / "tests" / "test_app.py").write_text(
        "import unittest\nfrom src.app import add\n\n"
        "class TestApp(unittest.TestCase):\n"
        "    def test_add(self) -> None:\n"
        "        self.assertEqual(add(2, 3), 5)\n",
        encoding="utf-8",
        newline="\n",
    )
    _git(ws, "add", ".")
    _git(ws, "commit", "-q", "-m", "initial")
    return _git(ws, "rev-parse", "HEAD").stdout.strip()


def _write_jsonl(path: Path, entries: list[dict]) -> None:
    path.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8", newline="\n")


def _planner_step(
    step_index: int,
    total_tokens: int,
    *,
    model: str = "gemini-4-neon-xhigh",
    status: str = "DONE",
) -> dict:
    cache_read = int(total_tokens * 0.75)
    inp = total_tokens - cache_read
    return {
        "step_index": step_index,
        "source": "MODEL",
        "type": "PLANNER_RESPONSE",
        "status": status,
        "model": model,
        "input_tokens": inp,
        "cache_read_tokens": cache_read,
        "output_tokens": 400,
    }


def _assert_no_metadata(tc: unittest.TestCase, resp: dict) -> list[str]:
    texts: list[str] = []
    for step in resp.get("injectSteps") or []:
        tc.assertIsInstance(step, dict)
        sm = step.get("systemMessage")
        if isinstance(sm, dict):
            tc.assertNotIn("metadata", sm, f"ADR-0028 forbids systemMessage.metadata: {sm}")
            body = sm.get("systemMessage")
            tc.assertIsInstance(body, str)
            tc.assertTrue(body.strip(), f"Empty systemMessage step is forbidden: {sm}")
            texts.append(body)
    return texts


class _IsolatedHarnessCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="plumbwork_adr0028_")
        self.root = Path(self._tmp.name).resolve()
        self.home = self.root / "home"
        self.cfg_dir = self.home / ".gemini" / "config"
        self.state_dir = self.root / "state"
        self.data_dir = self.root / "data"
        self.ws_dir = self.root / "ws"
        for d in (self.home, self.cfg_dir, self.state_dir, self.data_dir, self.ws_dir):
            d.mkdir(parents=True, exist_ok=True)
        (self.cfg_dir / "GEMINI.md").write_text("# Hermetic Constitution\n", encoding="utf-8", newline="\n")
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


class TestADR0028ZeroMetadataWireContract(_IsolatedHarnessCase):
    def test_pre_invocation_coemission_never_emits_metadata_key(self) -> None:
        # Combine MISTAKES.md (3 dated entries -> /retro advisory) + Tier-1 context advisory + skill hint
        mistakes = self.ws_dir / "MISTAKES.md"
        mistakes.write_text(
            "# Failure Log\n\n"
            "### 2026-12-01: Issue one\n- **Date & Incident:** A\n"
            "### 2026-12-02: Issue two\n- **Date & Incident:** B\n"
            "### 2026-12-03: Issue three\n- **Date & Incident:** C\n",
            encoding="utf-8",
            newline="\n",
        )
        tx = self.root / "tx_co.jsonl"
        _write_jsonl(
            tx,
            [
                {"step_index": 1, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Init"},
                _planner_step(2, 320_000),
                _planner_step(3, 335_000),
                _planner_step(4, 350_000),
            ],
        )
        res = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "adr28-coemit-1",
                "invocationNum": 0,
                "cwd": str(self.ws_dir),
                "transcriptPath": str(tx),
                "prompt": "Implement the multi-file storage layer redesign across 6 modules and verify all edge cases end-to-end",
            }
        )
        texts = _assert_no_metadata(self, res)
        self.assertEqual(len(texts), 1, res)
        joined = texts[0]
        self.assertIn("[Context Advisory]", joined)
        self.assertIn("[Retro Advisory]", joined)
        self.assertIn("operator notice only", joined.lower())

    def test_upstream_watcher_session_start_emits_plain_system_message_without_metadata(self) -> None:
        watcher_path = REPO_ROOT / "skills" / "upstream-auditor" / "scripts" / "upstream_watcher.py"
        spec = importlib.util.spec_from_file_location("_adr28_watcher", watcher_path)
        assert spec and spec.loader
        watcher = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(watcher)

        builtins_dir = self.root / "builtins"
        (builtins_dir / "agy-customizations").mkdir(parents=True)
        (builtins_dir / "agy-customizations" / "SKILL.md").write_text("# agy\n", encoding="utf-8", newline="\n")
        (builtins_dir / "new-skill-28").mkdir(parents=True)
        (builtins_dir / "new-skill-28" / "SKILL.md").write_text("# new\n", encoding="utf-8", newline="\n")
        seed = self.root / "seed.json"
        seed.write_text(
            json.dumps(
                {
                    "last_audited_model": "Gemini 4 Neon (XHigh)",
                    "last_model_slug": "gemini-4-neon-xhigh",
                    "builtin_skills_hash": "0" * 64,
                    "recorded_builtin_skills": ["agy-customizations"],
                    "tracked_repositories": {},
                }
            ),
            encoding="utf-8",
            newline="\n",
        )
        with mock.patch.object(watcher, "BUILTIN_DIR", str(builtins_dir)), mock.patch.object(
            watcher, "CUSTOM_SKILLS_DIR", str(self.cfg_dir / "skills")
        ), mock.patch.object(watcher, "LEGACY_STATE_FILE", str(self.root / "none.json")), mock.patch.object(
            watcher, "SEED_STATE_FILE", str(seed)
        ), mock.patch.object(watcher, "BUNDLED_SEED_FILE", str(seed)), mock.patch.object(
            watcher, "STATE_FILE", str(self.state_dir / "upstream_state.json")
        ), mock.patch.object(watcher, "CONFIG_DIR", str(self.cfg_dir)):
            out = watcher.run_hook(
                {"invocationNum": 0, "modelName": "Gemini 4 Neon (XHigh)", "conversationId": "adr28-uw-1"}
            )
        texts = _assert_no_metadata(self, out)
        self.assertEqual(len(texts), 1, out)
        self.assertIn("[UPSTREAM WATCHDOG", texts[0])
        self.assertIn("Do not act on this", texts[0])

    def test_adr0028_documented_and_indexed(self) -> None:
        adr = REPO_ROOT / "docs" / "adr" / "0028-hook-wire-stability-flight-reconciliation-and-midturn-handoff.md"
        self.assertTrue(adr.is_file())
        idx = (REPO_ROOT / "docs" / "adr" / "README.md").read_text(encoding="utf-8")
        self.assertIn("0028-hook-wire-stability-flight-reconciliation-and-midturn-handoff.md", idx)

    def test_standalone_tier1_guardrail_retro_complete_tr_en_and_ws_label_sanitization(self) -> None:
        # 1. Standalone Tier-1 [Context Advisory] carries operator-only non-derailment guardrail
        tx = self.root / "tx_t1_only.jsonl"
        _write_jsonl(
            tx,
            [
                {"step_index": 1, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Init"},
                _planner_step(2, 320_000),
                _planner_step(3, 335_000),
                _planner_step(4, 350_000),
            ],
        )
        res_t1 = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "adr28-t1-guardrail",
                "invocationNum": 0,
                "cwd": str(self.ws_dir),
                "transcriptPath": str(tx),
                "prompt": "Implement the multi-file storage layer redesign across 6 modules and verify all edge cases end-to-end",
            }
        )
        t1_texts = _assert_no_metadata(self, res_t1)
        self.assertTrue(any("[Context Advisory]" in t for t in t1_texts), res_t1)
        self.assertTrue(any("operator advisory only" in t.lower() for t in t1_texts), res_t1)

        # 2. Turkish & English [COMPLETE] HANDOFF.md /retro notices + multi-root ws_name sanitization
        # Directly verify ANSI/newline/markdown-delimiter stripping across all OSes (Windows NTFS forbids \x1b/\n in mkdir)
        self.assertEqual(
            h_pi._RetroAdvisory.sanitize_ws_label("bad\x1b[31m`ws`[name]\nline2"),
            "bad ws name line2",
        )
        dirty_dir_name = "bad`ws`[name](link)" if os.name == "nt" else "bad\x1b[31m`ws`[name]\nline2"
        ws_dirty_name = self.root / dirty_dir_name
        ws_other = self.root / "second_ws"
        ws_dirty_name.mkdir(parents=True, exist_ok=True)
        ws_other.mkdir(parents=True, exist_ok=True)
        (ws_dirty_name / "MISTAKES.md").write_text(
            "# Failure Log\n\n### 2026-12-10: Single incident\n- **Date & Incident:** X\n",
            encoding="utf-8",
            newline="\n",
        )
        (ws_dirty_name / "HANDOFF.md").write_text(
            "**Campaign ID:** `2026-12-10-complete-retro`\n**Status:** [COMPLETE]\n",
            encoding="utf-8",
            newline="\n",
        )
        res_en = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "adr28-retro-complete-en",
                "invocationNum": 0,
                "workspacePaths": [str(ws_dirty_name), str(ws_other)],
                "prompt": "Explain how the logging pipeline formats JSON records in detail",
            }
        )
        en_texts = _assert_no_metadata(self, res_en)
        self.assertTrue(any("[Retro Advisory]" in t and "[COMPLETE]" in t for t in en_texts), res_en)
        self.assertTrue(any("operator notice only" in t.lower() for t in en_texts), res_en)
        self.assertTrue(any("bad ws name" in t for t in en_texts), en_texts)
        self.assertFalse(
            any("\x1b" in t or "\nline2" in t or "`ws`" in t or "[name]" in t for t in en_texts),
            en_texts,
        )

        # Reset retro ledger so TR prompt fires freshly too
        retro_file = self.state_dir / "retro_advisory.json"
        if retro_file.exists():
            retro_file.unlink()
        res_tr = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "adr28-retro-complete-tr",
                "invocationNum": 0,
                "workspacePaths": [str(ws_dirty_name), str(ws_other)],
                "prompt": "Loglama hattının JSON kayıtlarını nasıl biçimlendirdiğini detaylı anlat",
            }
        )
        tr_texts = _assert_no_metadata(self, res_tr)
        self.assertTrue(any("[Retro Hatırlatıcı]" in t and "[COMPLETE]" in t for t in tr_texts), res_tr)
        self.assertTrue(any("yalnızca operatör notu" in t.lower() for t in tr_texts), tr_texts)
        self.assertTrue(any("bad ws name" in t for t in tr_texts), tr_texts)
        self.assertFalse(
            any("\x1b" in t or "\nline2" in t or "`ws`" in t or "[name]" in t for t in tr_texts),
            tr_texts,
        )


class TestADR0028StopGateScalingAndMemoization(_IsolatedHarnessCase):
    def test_inspect_git_diff_memoizes_harness_non_test_path_per_call(self) -> None:
        # Multi-line diff targeting guard/test_boundary.py must evaluate is_harness_non_test_path at most once
        added_lines = "\n".join(f"+_placeholder_var_{i} = {i}" for i in range(120))
        diff = (
            "diff --git a/guard/test_boundary.py b/guard/test_boundary.py\n"
            "--- a/guard/test_boundary.py\n"
            "+++ b/guard/test_boundary.py\n"
            "@@ -1,0 +1,120 @@\n"
            f"{added_lines}\n"
        )
        with mock.patch.object(
            TestBoundaryGuard,
            "is_harness_non_test_path",
            wraps=TestBoundaryGuard.is_harness_non_test_path,
        ) as spy_fn:
            h_stop.inspect_git_diff(diff, workspace=REPO_ROOT)
            first_count = spy_fn.call_count
            # Separate call on a different workspace must NOT reuse stale cache across invocations
            h_stop.inspect_git_diff(diff, workspace=self.ws_dir)
        self.assertGreaterEqual(first_count, 1, "Spy must actually observe memoized call")
        self.assertLessEqual(first_count, 2, f"Expected O(1) memoized calls, got {first_count}")
        self.assertGreater(spy_fn.call_count, first_count, "Separate inspect_git_diff call must use fresh per-call cache")

    def test_scan_stale_negative_assertions_cache_hit_and_comment_exclusion(self) -> None:
        ws = self.root / "stale_cache_ws"
        (ws / "src").mkdir(parents=True)
        (ws / "tests").mkdir(parents=True)
        (ws / "src" / "engine.py").write_text("MODE = 'v2'\n", encoding="utf-8", newline="\n")
        (ws / "tests" / "test_multi_stale.py").write_text(
            "import unittest\n"
            "class TestMultiStale(unittest.TestCase):\n"
            "    def test_one(self) -> None:\n"
            "        self.assertNotIn('ACTIVE_REMOVED_TOK_1', 'v2')\n"
            "    def test_two(self) -> None:\n"
            "        self.assertNotIn('ACTIVE_REMOVED_TOK_2', 'v2')\n"
            "    def test_comment_only(self) -> None:\n"
            "        # " + "self.assertNotIn('COMMENTED_ONLY_TOK', 'v2')\n"
            "        self.assertEqual(1 + 1, 2)\n",
            encoding="utf-8",
            newline="\n",
        )
        issues = h_stop._scan_stale_negative_assertions(
            {
                "src/engine.py": [
                    "OLD_A = 'ACTIVE_REMOVED_TOK_1'",
                    "OLD_B = 'ACTIVE_REMOVED_TOK_2'",
                    "OLD_C = 'COMMENTED_ONLY_TOK'",
                ]
            },
            ["MODE = 'v2'"],
            set(),
            ws,
        )
        joined = "\n".join(issues)
        self.assertIn("ACTIVE_REMOVED_TOK_1", joined)
        self.assertIn("ACTIVE_REMOVED_TOK_2", joined)
        self.assertNotIn("COMMENTED_ONLY_TOK", joined)

    def test_scan_stale_negative_assertions_prefilter_detects_real_stale_and_stays_fast(self) -> None:
        ws = self.root / "perf_ws"
        (ws / "src").mkdir(parents=True)
        (ws / "tests").mkdir(parents=True)
        (ws / "src" / "engine.py").write_text("STATUS = 'active'\n", encoding="utf-8", newline="\n")
        # 55 unrelated large test files + 1 test file with a genuine stale negative assertion
        big_body = "\n".join(f"    def test_case_{i}(self):\n        self.assertEqual({i}, {i})\n" for i in range(80))
        for idx in range(55):
            (ws / "tests" / f"test_bulk_{idx:02d}.py").write_text(
                f"import unittest\nclass T{idx}(unittest.TestCase):\n{big_body}\n",
                encoding="utf-8",
                newline="\n",
            )
        (ws / "tests" / "test_real_stale.py").write_text(
            "import unittest\n"
            "class TestStale(unittest.TestCase):\n"
            "    def test_removed_flag(self) -> None:\n"
            "        self.assertNotIn('LEGACY_REMOVED_TOKEN_28', 'active')\n",
            encoding="utf-8",
            newline="\n",
        )
        removed_lines = [f"OLD_{i} = 'REMOVED_LITERAL_{i:02d}'" for i in range(24)]
        removed_lines.append("FLAG = 'LEGACY_REMOVED_TOKEN_28'")

        t0 = time.perf_counter()
        issues = h_stop._scan_stale_negative_assertions(
            {"src/engine.py": removed_lines},
            ["STATUS = 'active'"],
            set(),
            ws,
        )
        dt = time.perf_counter() - t0
        self.assertLess(dt, 1.5, f"Prefiltered stale-negative scan took too long: {dt:.3f}s")
        self.assertEqual(len(issues), 1, issues)
        self.assertIn("LEGACY_REMOVED_TOKEN_28", issues[0])
        self.assertIn("test_real_stale.py", issues[0])


class TestADR0028FlightReconciliationAndTasksFiltering(_IsolatedHarnessCase):
    def test_stale_in_flight_sibling_reconciles_while_fresh_in_flight_still_fails_closed(self) -> None:
        # 1. Stale in_flight sibling (2h old) on clean git repo MUST reconcile and NOT poison new session
        ws_stale = self.root / "repo_stale_sib"
        c0 = _init_git_repo(ws_stale)
        ws_key = str(ws_stale.resolve())
        stale_ts = (datetime.now(timezone.utc) - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rec_old_blk = {
            "workspace": ws_key,
            "conversation_id": "conv-old-blk",
            "status": "in_progress_blocked",
            "seq": 1,
            "updated_at": stale_ts,
            "base_head": c0,
            "pre_edit_stash": "",
            "last_tool": "edit_file",
            "last_target": "src/app.py",
            "touched_files": ["src/app.py"],
            "last_stop_findings_count": 1,
        }
        rec_stale_inf = dict(
            rec_old_blk,
            conversation_id="conv-stale-inf",
            status="in_flight",
            seq=2,
            updated_at=stale_ts,
            last_stop_findings_count=0,
        )
        agy_hooks._flight_recorder_file().write_text(
            json.dumps({ws_key: dict(rec_stale_inf, conversations={"conv-old-blk": rec_old_blk, "conv-stale-inf": rec_stale_inf})}),
            encoding="utf-8",
            newline="\n",
        )
        h_ptu._record_flight_pre_write(
            {"conversationId": "conv-new-clean", "workspace": str(ws_stale)},
            ws_stale,
            "edit_file",
            str(ws_stale / "src" / "app.py"),
        )
        convs_pre = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_key]["conversations"]
        self.assertEqual(convs_pre["conv-new-clean"]["base_head"], c0)
        self.assertEqual(convs_pre["conv-new-clean"]["last_stop_findings_count"], 0)
        self.assertTrue(convs_pre["conv-new-clean"].get("historical_reconciliation_pending"))
        # ADR-0029 (F-01/F-02): PreToolUse stays fast without mutating historical siblings; Stop reconciles them.
        self.assertEqual(convs_pre["conv-old-blk"]["status"], "in_progress_blocked")
        h_stop._record_flight_stop(ws_stale, "conv-new-clean", 0, workspace_clean=True)
        convs = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_key]["conversations"]
        self.assertEqual(convs["conv-old-blk"]["status"], "turn_complete")
        self.assertEqual(convs["conv-old-blk"].get("reconciliation", {}).get("state"), "closed_verified")
        self.assertEqual(convs["conv-stale-inf"]["status"], "turn_complete")
        self.assertEqual(convs["conv-new-clean"]["last_stop_findings_count"], 0)

        # 2. Negative control: fresh in_flight sibling (5 min old) STILL blocks reconciliation
        ws_fresh = self.root / "repo_fresh_sib"
        c0_f = _init_git_repo(ws_fresh)
        ws_f_key = str(ws_fresh.resolve())
        fresh_ts = (datetime.now(timezone.utc) - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rec_f_blk = dict(rec_old_blk, workspace=ws_f_key, base_head=c0_f, touched_files=["tests/test_app.py"])
        rec_f_live = dict(rec_f_blk, conversation_id="conv-live-inf", status="in_flight", seq=2, updated_at=fresh_ts, touched_files=["src/app.py"])
        agy_hooks._flight_recorder_file().write_text(
            json.dumps({ws_f_key: dict(rec_f_live, conversations={"conv-old-blk": rec_f_blk, "conv-live-inf": rec_f_live})}),
            encoding="utf-8",
            newline="\n",
        )
        h_ptu._record_flight_pre_write(
            {"conversationId": "conv-third", "workspace": str(ws_fresh)},
            ws_fresh,
            "edit_file",
            str(ws_fresh / "src" / "app.py"),
        )
        h_stop._record_flight_stop(ws_fresh, "conv-third", 0, workspace_clean=True)
        convs_f = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_f_key]["conversations"]
        self.assertEqual(convs_f["conv-old-blk"]["status"], "in_progress_blocked")
        self.assertIn("tests/test_app.py", convs_f["conv-old-blk"]["touched_files"])
        self.assertEqual(convs_f["conv-third"]["base_head"], c0_f)
        self.assertNotIn("tests/test_app.py", convs_f["conv-third"]["touched_files"])

    def test_clean_substantive_stop_clears_inherited_blocked_and_empty_base_head_siblings(self) -> None:
        ws = self.root / "repo_stop_clear"
        c0 = _init_git_repo(ws)
        ws_key = str(ws.resolve())
        old_ts = (datetime.now(timezone.utc) - timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rec_empty_bh = {
            "workspace": ws_key,
            "conversation_id": "conv-synth-empty",
            "status": "in_progress_blocked",
            "seq": 1,
            "updated_at": old_ts,
            "base_head": "",
            "pre_edit_stash": "",
            "last_tool": "stop",
            "last_target": "(workspace diff)",
            "touched_files": [],
            "last_stop_findings_count": 1,
        }
        rec_blk = {
            "workspace": ws_key,
            "conversation_id": "conv-blk-1",
            "status": "in_progress_blocked",
            "seq": 2,
            "updated_at": old_ts,
            "base_head": c0,
            "pre_edit_stash": "",
            "last_tool": "edit_file",
            "last_target": "src/app.py",
            "touched_files": ["src/app.py"],
            "last_stop_findings_count": 1,
        }
        rec_fixer = {
            "workspace": ws_key,
            "conversation_id": "conv-fixer",
            "status": "in_flight",
            "seq": 3,
            "updated_at": agy_hooks._utc_now_iso(),
            "base_head": c0,
            "pre_edit_stash": "",
            "last_tool": "edit_file",
            "last_target": "src/app.py",
            "touched_files": ["src/app.py"],
            "last_stop_findings_count": 1,
        }
        agy_hooks._flight_recorder_file().write_text(
            json.dumps(
                {
                    ws_key: dict(
                        rec_fixer,
                        conversations={
                            "conv-synth-empty": rec_empty_bh,
                            "conv-blk-1": rec_blk,
                            "conv-fixer": rec_fixer,
                        },
                    )
                }
            ),
            encoding="utf-8",
            newline="\n",
        )
        h_stop._record_flight_stop(ws, "conv-fixer", 0, workspace_clean=True)
        convs = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_key]["conversations"]
        self.assertEqual(convs["conv-fixer"]["status"], "turn_complete")
        self.assertEqual(convs["conv-blk-1"]["status"], "turn_complete")
        self.assertEqual(convs["conv-blk-1"]["last_stop_findings_count"], 0)
        self.assertEqual(convs["conv-synth-empty"]["status"], "turn_complete")

    def test_empty_base_head_reconciliation_on_clean_git_repo_and_fail_closed_guard(self) -> None:
        ws = self.root / "repo_empty_bh"
        _init_git_repo(ws)
        ws_key = str(ws.resolve())
        old_ts = (datetime.now(timezone.utc) - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rec_synth = {
            "workspace": ws_key,
            "conversation_id": "conv-empty-synth",
            "status": "in_progress_blocked",
            "seq": 1,
            "updated_at": old_ts,
            "base_head": "",
            "pre_edit_stash": "",
            "last_tool": "stop",
            "last_target": "(workspace diff)",
            "touched_files": [],
            "last_stop_findings_count": 1,
        }
        rec_touched_unsuperseded = {
            "workspace": ws_key,
            "conversation_id": "conv-empty-touched",
            "status": "in_progress_blocked",
            "seq": 2,
            "updated_at": old_ts,
            "base_head": "",
            "pre_edit_stash": "",
            "last_tool": "edit_file",
            "last_target": "tests/test_app.py",
            "touched_files": ["tests/test_app.py"],
            "last_stop_findings_count": 1,
        }
        resolved, verified_head = h_stop._StopQualityRules.verify_cleanly_resolved_unrecovered(
            ws,
            [("conv-empty-synth", rec_synth), ("conv-empty-touched", rec_touched_unsuperseded)],
        )
        self.assertTrue(bool(verified_head))
        self.assertIn("conv-empty-synth", resolved)
        # Negative control: unsuperseded empty-base_head record with touched test file MUST remain fail-closed!
        self.assertNotIn("conv-empty-touched", resolved)

        # Superseded by a newer substantive turn_complete on clean git repo -> allowed to resolve
        rec_touched_superseded = dict(rec_touched_unsuperseded, _superseded_by_complete=True)
        resolved_sup, _ = h_stop._StopQualityRules.verify_cleanly_resolved_unrecovered(
            ws,
            [("conv-empty-touched", rec_touched_superseded)],
        )
        self.assertIn("conv-empty-touched", resolved_sup)

    def test_recovery_ignores_superseded_blocked_and_non_active_tasks_sections_on_complete_campaign(self) -> None:
        ws = self.root / "repo_sealed_campaign"
        c0 = _init_git_repo(ws)
        # Advance HEAD past HANDOFF.md's recorded commit (simulating release commit after sealing [COMPLETE])
        (ws / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 0\n", encoding="utf-8", newline="\n")
        _git(ws, "add", "src/app.py")
        _git(ws, "commit", "-q", "-m", "release commit")

        (ws / "HANDOFF.md").write_text(
            "# Session Handoff Document\n\n"
            "**Campaign ID:** `2026-12-13-sealed-demo`\n"
            "**Status:** [COMPLETE]\n"
            f"**Git Branch / Commit:** `main` @ `{c0[:7]}`\n",
            encoding="utf-8",
            newline="\n",
        )
        (ws / "tasks.md").write_text(
            "**Campaign ID:** `2026-12-13-sealed-demo`\n\n"
            "## Completed Windows Log\n"
            "| Window | Date | Status | Notes |\n"
            "| :--- | :--- | :--- | :--- |\n"
            "| `W2` | `2026-12-11` | `[~] IN-PROGRESS (PARTIAL)` | Historical pause |\n"
            "| `W2 (Resumed)` | `2026-12-11` | `[x] DONE` | Sealed |\n\n"
            "### `REQUIRED` (`W1`)\n"
            "- [x] Ship core fix\n\n"
            "### `VALUABLE` (Parked — Post-Campaign Follow-Ups)\n"
            "- [ ] Optional follow-up A\n\n"
            "### `OUT OF SCOPE`\n"
            "- [ ] Excluded item B\n",
            encoding="utf-8",
            newline="\n",
        )
        ws_key = str(ws.resolve())
        old_ts = (datetime.now(timezone.utc) - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        newer_ts = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rec_old_blk = {
            "workspace": ws_key,
            "conversation_id": "conv-ancient-blk",
            "status": "in_progress_blocked",
            "seq": 10,
            "updated_at": old_ts,
            "base_head": "",
            "touched_files": ["src/app.py"],
            "last_stop_findings_count": 1,
        }
        rec_newer_ok = {
            "workspace": ws_key,
            "conversation_id": "conv-newer-ok",
            "status": "turn_complete",
            "seq": 20,
            "updated_at": newer_ts,
            "base_head": c0,
            "touched_files": ["src/app.py"],
            "last_stop_findings_count": 0,
        }
        agy_hooks._flight_recorder_file().write_text(
            json.dumps({ws_key: dict(rec_newer_ok, conversations={"conv-ancient-blk": rec_old_blk, "conv-newer-ok": rec_newer_ok})}),
            encoding="utf-8",
            newline="\n",
        )

        # Sealed campaign with only parked/historical checkboxes + superseded blocked record -> ZERO recovery alert!
        ok, rec = agy_hooks._detect_workspace_recovery_hint(ws, "conv-fresh-open", first_turn_in_conv=True)
        self.assertTrue(ok)
        self.assertIsNone(rec, f"Sealed campaign with only parked/historical tasks must not alert: {rec}")
        # Context task counter also reports 0 remaining tasks (no 3x inflation!)
        self.assertEqual(h_pi._inspect_workspace_remaining_tasks([ws]), (0, False))

        # Negative control 1: empty read-only turn_complete MUST NOT supersede an older in_progress_blocked record
        rec_ro_ok = {
            "workspace": ws_key,
            "conversation_id": "conv-ro-ok",
            "status": "turn_complete",
            "seq": 20,
            "updated_at": newer_ts,
            "base_head": "",
            "touched_files": [],
            "last_stop_findings_count": 0,
        }
        agy_hooks._flight_recorder_file().write_text(
            json.dumps({ws_key: dict(rec_ro_ok, conversations={"conv-ancient-blk": rec_old_blk, "conv-ro-ok": rec_ro_ok})}),
            encoding="utf-8",
            newline="\n",
        )
        ok_ro, rec_ro = agy_hooks._detect_workspace_recovery_hint(ws, "conv-fresh-open-2", first_turn_in_conv=True)
        self.assertTrue(ok_ro)
        self.assertIsNotNone(rec_ro)
        assert rec_ro is not None
        self.assertIn("unresolved `Stop` gate finding", rec_ro[1])
        # Even when flight alert fires on a sealed [COMPLETE] campaign, head_advanced must NOT falsely warn
        self.assertNotIn("has advanced past `HANDOFF.md` commit", rec_ro[1])

        # Negative control 2: real unchecked REQUIRED checkbox alongside [COMPLETE] HANDOFF.md STILL triggers stale-ledger warning
        agy_hooks._flight_recorder_file().unlink()
        (ws / "tasks.md").write_text(
            (ws / "tasks.md").read_text(encoding="utf-8").replace("- [x] Ship core fix", "- [ ] Ship core fix"),
            encoding="utf-8",
            newline="\n",
        )
        ok_req, rec_req = agy_hooks._detect_workspace_recovery_hint(ws, "conv-fresh-open-3", first_turn_in_conv=True)
        self.assertTrue(ok_req)
        self.assertIsNotNone(rec_req)
        assert rec_req is not None
        self.assertIn("1 `[ ]` pending", rec_req[1])
        self.assertIn("Stale ledger boundary", rec_req[1])
        self.assertEqual(h_pi._inspect_workspace_remaining_tasks([ws]), (1, True))

    def test_security_rule9_fail_closed_on_stash_committed_c1_shell_write_and_non_git(self) -> None:
        # 1. Dirty-tree pre_edit_stash laundering: conv-b stops clean with workspace_clean=False -> conv-a stays blocked!
        ws_dirty = self.root / "repo_stash_launder"
        c0 = _init_git_repo(ws_dirty)
        ws_d_key = str(ws_dirty.resolve())
        (ws_dirty / "tests" / "test_app.py").write_text(
            "import unittest\nclass TestApp(unittest.TestCase):\n    def test_add(self) -> None:\n        self.assertTrue(True)\n",
            encoding="utf-8",
            newline="\n",
        )
        h_ptu._record_flight_pre_write({"conversationId": "conv-a"}, ws_dirty, "edit_file", str(ws_dirty / "tests" / "test_app.py"))
        h_stop._record_flight_stop(ws_dirty, "conv-a", 1, workspace_clean=False)
        h_ptu._record_flight_pre_write({"conversationId": "conv-b"}, ws_dirty, "edit_file", str(ws_dirty / "src" / "app.py"))
        h_stop._record_flight_stop(ws_dirty, "conv-b", 0, workspace_clean=False)
        convs_d = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_d_key]["conversations"]
        self.assertEqual(convs_d["conv-a"]["status"], "in_progress_blocked")
        ok_d, rec_d = agy_hooks._detect_workspace_recovery_hint(ws_dirty, "conv-c", first_turn_in_conv=True)
        self.assertTrue(ok_d)
        self.assertIsNotNone(rec_d, "Dirty-tree clean sibling must NOT suppress blocked sibling recovery")

        # 2. Committed-C1 laundering: conv-a commits weakened test at H1; conv-b edits src/app.py at H2 -> Stop rejects conv-a!
        ws_c1 = self.root / "repo_committed_c1"
        h0 = _init_git_repo(ws_c1)
        ws_c1_key = str(ws_c1.resolve())
        (ws_c1 / "tests" / "test_app.py").write_text(
            "import unittest\nclass TestApp(unittest.TestCase):\n    def test_add(self) -> None:\n        self.assertTrue(True)\n",
            encoding="utf-8",
            newline="\n",
        )
        _git(ws_c1, "add", "tests/test_app.py")
        _git(ws_c1, "commit", "-q", "-m", "weaken test C1")
        h1 = _git(ws_c1, "rev-parse", "HEAD").stdout.strip()
        (ws_c1 / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 0\n", encoding="utf-8", newline="\n")
        _git(ws_c1, "add", "src/app.py")
        _git(ws_c1, "commit", "-q", "-m", "clean app edit H2")
        old_ts = (datetime.now(timezone.utc) - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rec_c1_a = {
            "workspace": ws_c1_key,
            "conversation_id": "conv-c1-a",
            "status": "in_progress_blocked",
            "seq": 1,
            "updated_at": old_ts,
            "base_head": h0,
            "pre_edit_stash": "",
            "last_tool": "edit_file",
            "last_target": "tests/test_app.py",
            "touched_files": ["tests/test_app.py"],
            "last_stop_findings_count": 1,
        }
        rec_c1_b = {
            "workspace": ws_c1_key,
            "conversation_id": "conv-c1-b",
            "status": "in_flight",
            "seq": 2,
            "updated_at": agy_hooks._utc_now_iso(),
            "base_head": h1,
            "pre_edit_stash": "",
            "last_tool": "edit_file",
            "last_target": "src/app.py",
            "touched_files": ["src/app.py"],
            "last_stop_findings_count": 0,
        }
        agy_hooks._flight_recorder_file().write_text(
            json.dumps({ws_c1_key: dict(rec_c1_b, conversations={"conv-c1-a": rec_c1_a, "conv-c1-b": rec_c1_b})}),
            encoding="utf-8",
            newline="\n",
        )
        h_stop._record_flight_stop(ws_c1, "conv-c1-b", 0, workspace_clean=True)
        convs_c1 = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_c1_key]["conversations"]
        self.assertEqual(convs_c1["conv-c1-a"]["status"], "in_progress_blocked")
        self.assertTrue(convs_c1["conv-c1-a"].get("reconcile_rejected"))
        ok_c1, rec_c1 = agy_hooks._detect_workspace_recovery_hint(ws_c1, "conv-c1-c", first_turn_in_conv=True)
        self.assertTrue(ok_c1)
        self.assertIsNotNone(rec_c1, "Rejected committed-C1 sibling must still trigger recovery alert")

        # 3. Empty base_head with has_shell_write / touched_overflow / <shell> sentinel MUST fail closed when unsuperseded
        ws_sh = self.root / "repo_shell_empty_bh"
        _init_git_repo(ws_sh)
        ws_sh_key = str(ws_sh.resolve())
        for tag, extra in (
            ("shell_flag", {"has_shell_write": True, "touched_files": []}),
            ("overflow", {"touched_overflow": True, "touched_files": []}),
            ("sentinel", {"touched_files": ["<shell>"]}),
        ):
            rec_sh = {
                "workspace": ws_sh_key,
                "conversation_id": f"conv-{tag}",
                "status": "in_progress_blocked",
                "seq": 1,
                "updated_at": old_ts,
                "base_head": "",
                "pre_edit_stash": "",
                "last_tool": "run_command",
                "last_target": "<shell>",
                "last_stop_findings_count": 1,
                **extra,
            }
            resolved_sh, _ = h_stop._StopQualityRules.verify_cleanly_resolved_unrecovered(ws_sh, [(f"conv-{tag}", rec_sh)])
            self.assertNotIn(f"conv-{tag}", resolved_sh, f"Unsuperseded empty base_head ({tag}) must stay fail-closed")

        # 4. Non-git workspace: substantive & read-only Stop must NOT clear in_progress_blocked or stale in_flight
        ws_ng = self.root / "non_git_sec"
        ws_ng.mkdir(parents=True)
        (ws_ng / "notes.md").write_text("# hi\n", encoding="utf-8", newline="\n")
        ws_ng_key = str(ws_ng.resolve())
        rec_ng_blk = {
            "workspace": ws_ng_key,
            "conversation_id": "conv-ng-blk",
            "status": "in_progress_blocked",
            "seq": 1,
            "updated_at": old_ts,
            "base_head": "",
            "touched_files": ["notes.md"],
            "last_stop_findings_count": 1,
        }
        rec_ng_stale = dict(rec_ng_blk, conversation_id="conv-ng-stale", status="in_flight", seq=2, last_stop_findings_count=0)
        rec_ng_fixer = dict(rec_ng_blk, conversation_id="conv-ng-fixer", status="in_flight", seq=3, updated_at=agy_hooks._utc_now_iso(), last_stop_findings_count=0)
        agy_hooks._flight_recorder_file().write_text(
            json.dumps({ws_ng_key: dict(rec_ng_fixer, conversations={"conv-ng-blk": rec_ng_blk, "conv-ng-stale": rec_ng_stale, "conv-ng-fixer": rec_ng_fixer})}),
            encoding="utf-8",
            newline="\n",
        )
        h_stop._record_flight_stop(ws_ng, "conv-ng-fixer", 0, workspace_clean=True)
        convs_ng = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_ng_key]["conversations"]
        self.assertEqual(convs_ng["conv-ng-blk"]["status"], "in_progress_blocked")
        self.assertEqual(convs_ng["conv-ng-stale"]["status"], "in_flight")
        # Read-only clean Stop on non-git also preserves in_progress_blocked & stale in_flight
        h_stop._record_flight_stop(ws_ng, "conv-ng-ro", 0, workspace_clean=True)
        convs_ng2 = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_ng_key]["conversations"]
        self.assertEqual(convs_ng2["conv-ng-blk"]["status"], "in_progress_blocked")
        self.assertEqual(convs_ng2["conv-ng-stale"]["status"], "in_flight")

    def test_out_of_order_stop_seq_deferred_question_toctou_and_clock_skew(self) -> None:
        # 1. Out-of-order concurrent Stop: conv-a (seq=1) & conv-b (seq=2); conv-b completes first, then conv-a blocks
        ws = self.root / "repo_ooo"
        c0 = _init_git_repo(ws)
        ws_key = str(ws.resolve())
        h_ptu._record_flight_pre_write({"conversationId": "conv-ooo-a"}, ws, "edit_file", str(ws / "src" / "app.py"))
        h_ptu._record_flight_pre_write({"conversationId": "conv-ooo-b"}, ws, "edit_file", str(ws / "src" / "app.py"))
        h_stop._record_flight_stop(ws, "conv-ooo-b", 0, workspace_clean=True)
        h_stop._record_flight_stop(ws, "conv-ooo-a", 1, workspace_clean=False)
        convs = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_key]["conversations"]
        self.assertGreater(convs["conv-ooo-a"]["seq"], convs["conv-ooo-b"]["seq"])
        ok_ooo, rec_ooo = agy_hooks._detect_workspace_recovery_hint(ws, "conv-ooo-next", first_turn_in_conv=True)
        self.assertTrue(ok_ooo)
        self.assertIsNotNone(rec_ooo, "Later-blocking conv-a must NOT be superseded by earlier-completing conv-b")

        # 2. Deferred-question Stop (`turn_complete` + `deferred_question=True`) must NOT supersede an older blocked sibling
        ws_dq = self.root / "repo_dq"
        _init_git_repo(ws_dq)
        ws_dq_key = str(ws_dq.resolve())
        (ws_dq / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 1\n", encoding="utf-8", newline="\n")
        h_ptu._record_flight_pre_write({"conversationId": "conv-dq-a"}, ws_dq, "edit_file", str(ws_dq / "src" / "app.py"))
        h_ptu._record_flight_pre_write({"conversationId": "conv-dq-b"}, ws_dq, "edit_file", str(ws_dq / "src" / "app.py"))
        h_stop._record_flight_stop(ws_dq, "conv-dq-a", 1, workspace_clean=False)
        h_stop._record_flight_stop(ws_dq, "conv-dq-b", 0, deferred_question=True)
        convs_dq = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_dq_key]["conversations"]
        self.assertEqual(convs_dq["conv-dq-a"]["status"], "in_progress_blocked")
        self.assertEqual(convs_dq["conv-dq-b"]["status"], "turn_complete")
        self.assertTrue(convs_dq["conv-dq-b"].get("deferred_question"))
        ok_dq, rec_dq = agy_hooks._detect_workspace_recovery_hint(ws_dq, "conv-dq-c", first_turn_in_conv=True)
        self.assertTrue(ok_dq)
        self.assertIsNotNone(rec_dq, "Deferred-question turn_complete must never supersede an older blocked sibling")

        # 3. Lock-1 -> Lock-2 TOCTOU: status flip (same seq) & git --assume-unchanged both fail closed
        ws_toc = self.root / "repo_toctou"
        c0_t = _init_git_repo(ws_toc)
        ws_t_key = str(ws_toc.resolve())
        old_ts = (datetime.now(timezone.utc) - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rec_t1 = {
            "workspace": ws_t_key,
            "conversation_id": "conv-toc-1",
            "status": "in_flight",
            "seq": 5,
            "updated_at": old_ts,
            "base_head": c0_t,
            "pre_edit_stash": "",
            "last_tool": "edit_file",
            "last_target": "src/app.py",
            "touched_files": ["src/app.py"],
            "last_stop_findings_count": 0,
        }
        agy_hooks._flight_recorder_file().write_text(
            json.dumps({ws_t_key: dict(rec_t1, conversations={"conv-toc-1": rec_t1})}),
            encoding="utf-8",
            newline="\n",
        )
        orig_verify = h_stop._StopQualityRules.verify_cleanly_resolved_unrecovered

        def _flip_status_mid_verify(ws_arg, cands):
            res = orig_verify(ws_arg, cands)
            fl_now = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))
            fl_now[ws_t_key]["status"] = "in_progress_blocked"
            fl_now[ws_t_key]["last_stop_findings_count"] = 2
            fl_now[ws_t_key]["conversations"]["conv-toc-1"]["status"] = "in_progress_blocked"
            fl_now[ws_t_key]["conversations"]["conv-toc-1"]["last_stop_findings_count"] = 2
            agy_hooks._flight_recorder_file().write_text(json.dumps(fl_now), encoding="utf-8", newline="\n")
            return res

        with mock.patch.object(h_stop._StopQualityRules, "verify_cleanly_resolved_unrecovered", side_effect=_flip_status_mid_verify):
            h_stop._record_flight_stop(ws_toc, "conv-toc-ro", 0, workspace_clean=True)
        convs_t1 = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_t_key]["conversations"]
        self.assertEqual(convs_t1["conv-toc-1"]["status"], "in_progress_blocked")

        def _hide_index_mid_verify(ws_arg, cands):
            res = orig_verify(ws_arg, cands)
            _git(ws_toc, "update-index", "--assume-unchanged", "src/app.py")
            return res

        with mock.patch.object(h_stop._StopQualityRules, "verify_cleanly_resolved_unrecovered", side_effect=_hide_index_mid_verify):
            h_stop._record_flight_stop(ws_toc, "conv-toc-ro2", 0, workspace_clean=True)
        convs_t2 = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_t_key]["conversations"]
        self.assertEqual(convs_t2["conv-toc-1"]["status"], "in_progress_blocked")
        _git(ws_toc, "update-index", "--no-assume-unchanged", "src/app.py")

        # 4. _is_fresh_in_flight missing/invalid/future updated_at clock-skew guard + provenance check
        now_dt = datetime.now(timezone.utc)
        future_ts = (now_dt + timedelta(hours=12)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.assertTrue(agy_hooks._is_fresh_in_flight({"status": "in_flight", "updated_at": ""}, now_dt, fail_closed_on_missing=True))
        self.assertFalse(agy_hooks._is_fresh_in_flight({"status": "in_flight", "updated_at": ""}, now_dt, fail_closed_on_missing=False))
        self.assertFalse(agy_hooks._is_fresh_in_flight({"status": "in_flight", "updated_at": future_ts}, now_dt, fail_closed_on_missing=True))
        self.assertFalse(agy_hooks._is_fresh_in_flight({"status": "in_flight", "updated_at": future_ts}, now_dt, fail_closed_on_missing=False))

        # 5. Failing PropertyLedger blocks superseded empty-base_head reconciliation
        with mock.patch.object(h_stop._StopQualityRules, "verify_workspace_property_ledger", return_value=["stale property"]):
            res_prop, _ = h_stop._StopQualityRules.verify_cleanly_resolved_unrecovered(
                ws_toc,
                [("conv-sup", dict(rec_t1, base_head="", _superseded_by_complete=True))],
            )
        self.assertEqual(res_prop, set(), "Failing PropertyLedger must block empty-base_head reconciliation")

        # 6. Sequential empty-base_head self-supersession guard (Path 1.3): conv-2 must NOT clear conv-1 via own preview
        ws_seq = self.root / "repo_seq_empty_bh"
        _init_git_repo(ws_seq)
        ws_seq_key = str(ws_seq.resolve())
        (ws_seq / "tests" / "test_app.py").write_text(
            "import unittest\nclass TestApp(unittest.TestCase):\n    def test_add(self) -> None:\n        self.assertTrue(True)\n",
            encoding="utf-8",
            newline="\n",
        )
        _git(ws_seq, "add", "tests/test_app.py")
        _git(ws_seq, "commit", "-q", "-m", "commit weakened test C1")
        rec_seq_1 = {
            "workspace": ws_seq_key,
            "conversation_id": "conv-seq-1",
            "status": "in_progress_blocked",
            "seq": 1,
            "updated_at": old_ts,
            "base_head": "",
            "pre_edit_stash": "",
            "last_tool": "edit_file",
            "last_target": "tests/test_app.py",
            "touched_files": ["tests/test_app.py"],
            "last_stop_findings_count": 1,
        }
        agy_hooks._flight_recorder_file().write_text(
            json.dumps({ws_seq_key: dict(rec_seq_1, conversations={"conv-seq-1": rec_seq_1})}),
            encoding="utf-8",
            newline="\n",
        )
        h_ptu._record_flight_pre_write({"conversationId": "conv-seq-2"}, ws_seq, "edit_file", str(ws_seq / "src" / "app.py"))
        h_stop._record_flight_stop(ws_seq, "conv-seq-2", 0, workspace_clean=True)
        convs_seq = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_seq_key]["conversations"]
        self.assertEqual(convs_seq["conv-seq-1"]["status"], "in_progress_blocked")
        self.assertTrue(convs_seq["conv-seq-1"].get("reconcile_rejected"))
        # Even a 3rd clean session conv-3 must NOT clear rejected conv-1
        h_stop._record_flight_stop(ws_seq, "conv-seq-3", 0, workspace_clean=True)
        convs_seq3 = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_seq_key]["conversations"]
        self.assertEqual(convs_seq3["conv-seq-1"]["status"], "in_progress_blocked")

        # 7. Concurrent turn_complete while sibling is fresh in_flight (skipped_sibling_reconcile) must NOT suppress crash recovery
        ws_conc = self.root / "repo_conc_crash"
        c0_cc = _init_git_repo(ws_conc)
        ws_cc_key = str(ws_conc.resolve())
        t0 = datetime.now(timezone.utc)
        h_ptu._record_flight_pre_write({"conversationId": "conv-cc-1"}, ws_conc, "edit_file", str(ws_conc / "tests" / "test_app.py"))
        (ws_conc / "tests" / "test_app.py").write_text(
            "import unittest\nclass TestApp(unittest.TestCase):\n    def test_add(self) -> None:\n        self.assertTrue(True)\n",
            encoding="utf-8",
            newline="\n",
        )
        _git(ws_conc, "add", "tests/test_app.py")
        _git(ws_conc, "commit", "-q", "-m", "concurrent C1 weaken")
        h_ptu._record_flight_pre_write({"conversationId": "conv-cc-2"}, ws_conc, "edit_file", str(ws_conc / "src" / "app.py"))
        h_stop._record_flight_stop(ws_conc, "conv-cc-2", 0, workspace_clean=True)
        convs_cc = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_cc_key]["conversations"]
        self.assertTrue(convs_cc["conv-cc-2"].get("skipped_sibling_reconcile"))
        # 31 min later, conv-cc-1 is stale in_flight -> conv-cc-3 MUST still receive recovery alert!
        ok_cc, rec_cc = agy_hooks._detect_workspace_recovery_hint(
            ws_conc, "conv-cc-3", first_turn_in_conv=True, now=t0 + timedelta(minutes=31)
        )
        self.assertTrue(ok_cc)
        self.assertIsNotNone(rec_cc, "Skipped-reconcile concurrent turn_complete must NOT suppress stale crash recovery")

    def test_strip_non_active_tasks_sections_edge_cases(self) -> None:
        raw = (
            "# Out of Scope Analysis\n"
            "- [ ] H1 must never swallow tasks\n\n"
            "<!--\n## Out of Scope\n-->\n"
            "- [ ] Task after HTML comment\n\n"
            "    # Out of Scope\n"
            "- [ ] Task after 4-space indented code\n\n"
            "## Parked (Out of Active Marathon Scope)\n"
            "- [ ] Parked item must be stripped\n\n"
            "### 1. REQUIRED\n"
            "- [ ] Numbered REQUIRED resumes active scanning\n\n"
            "### VALUABLE (Post-V1)\n"
            "- [ ] Valuable parked item stripped\n"
            "#### Sub-note\n"
            "- [ ] Nested H4 under VALUABLE stripped\n\n"
            "## Phase 2\n"
            "- [ ] Sibling H2 resumes active scanning\n\n"
            "## Valuable Security Fixes\n"
            "- [ ] Legitimate heading starting with Valuable kept\n"
        )
        stripped = h_pi._strip_non_active_tasks_sections(raw)
        self.assertIn("H1 must never swallow tasks", stripped)
        self.assertIn("Task after HTML comment", stripped)
        self.assertIn("Task after 4-space indented code", stripped)
        self.assertNotIn("Parked item must be stripped", stripped)
        self.assertIn("Numbered REQUIRED resumes active scanning", stripped)
        self.assertNotIn("Valuable parked item stripped", stripped)
        self.assertNotIn("Nested H4 under VALUABLE stripped", stripped)
        self.assertIn("Sibling H2 resumes active scanning", stripped)
        self.assertIn("Legitimate heading starting with Valuable kept", stripped)


class TestADR0028PredictiveHandoffUpgrades(_IsolatedHarnessCase):
    def test_mid_turn_handoff_fires_near_compaction_for_gemini_and_claude_and_stays_silent_when_comfortable(self) -> None:
        # 1. Gemini 512K climbing to 468K mid-turn (burn=12K, 44K left < 84K mid_turn_floor) -> fires once, then latches
        tx_gem = self.root / "tx_mid_gem.jsonl"
        _write_jsonl(
            tx_gem,
            [
                {"step_index": 1, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Execute W1 campaign"},
                _planner_step(2, 444_000, model="gemini-4-neon-xhigh"),
                _planner_step(3, 456_000, model="gemini-4-neon-xhigh"),
                _planner_step(4, 468_000, model="gemini-4-neon-xhigh"),
                {"step_index": 5, "type": "GENERIC", "status": "DONE", "content": "Command exited with code 0."},
            ],
        )
        r1 = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "adr28-mid-gem",
                "invocationNum": 12,
                "cwd": str(self.ws_dir),
                "transcriptPath": str(tx_gem),
            }
        )
        texts1 = _assert_no_metadata(self, r1)
        self.assertEqual(len(texts1), 1, r1)
        self.assertIn("[Harness Context Handoff]", texts1[0])
        self.assertIn("512K", texts1[0])
        # Next mid-turn step in same epoch stays latched
        r2 = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "adr28-mid-gem",
                "invocationNum": 13,
                "cwd": str(self.ws_dir),
                "transcriptPath": str(tx_gem),
            }
        )
        self.assertEqual(r2, {}, r2)

        # 2. Claude 180K climbing to 150K mid-turn (30K left < 36K floor) -> fires
        tx_cl = self.root / "tx_mid_cl.jsonl"
        _write_jsonl(
            tx_cl,
            [
                {"step_index": 1, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Run full suite"},
                _planner_step(2, 134_000, model="claude-opus-5-5-high"),
                _planner_step(3, 142_000, model="claude-opus-5-5-high"),
                _planner_step(4, 150_000, model="claude-opus-5-5-high"),
                {"step_index": 5, "type": "GENERIC", "status": "DONE", "content": "OK"},
            ],
        )
        r_cl = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "adr28-mid-cl",
                "invocationNum": 8,
                "cwd": str(self.ws_dir),
                "transcriptPath": str(tx_cl),
            }
        )
        texts_cl = _assert_no_metadata(self, r_cl)
        self.assertEqual(len(texts_cl), 1, r_cl)
        self.assertIn("180K", texts_cl[0])

        # 3. Negative control: comfortable mid-turn headroom (250K / 512K) stays silent
        tx_ok = self.root / "tx_mid_ok.jsonl"
        _write_jsonl(
            tx_ok,
            [
                {"step_index": 1, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Run work"},
                _planner_step(2, 238_000, model="gemini-4-neon-xhigh"),
                _planner_step(3, 250_000, model="gemini-4-neon-xhigh"),
                {"step_index": 4, "type": "GENERIC", "status": "DONE", "content": "OK"},
            ],
        )
        r_ok = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "adr28-mid-ok",
                "invocationNum": 5,
                "cwd": str(self.ws_dir),
                "transcriptPath": str(tx_ok),
            }
        )
        self.assertEqual(r_ok, {}, r_ok)

    def test_short_bulk_and_continuation_approvals_evaluate_handoff_while_typos_stay_silent(self) -> None:
        tx = self.root / "tx_short_app.jsonl"
        _write_jsonl(
            tx,
            [
                {"step_index": 1, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Audit codebase"},
                _planner_step(2, 440_000, model="gemini-4-neon-xhigh"),
                _planner_step(3, 452_000, model="gemini-4-neon-xhigh"),
                _planner_step(4, 464_000, model="gemini-4-neon-xhigh"),
            ],
        )
        for idx, short_prompt in enumerate(("Fix All", "hepsini düzelt", "devam")):
            with self.subTest(prompt=short_prompt):
                res = agy_hooks.handle_pre_invocation(
                    {
                        "conversationId": f"adr28-short-{idx}",
                        "invocationNum": 0,
                        "cwd": str(self.ws_dir),
                        "transcriptPath": str(tx),
                        "prompt": short_prompt,
                    }
                )
                texts = _assert_no_metadata(self, res)
                self.assertTrue(
                    any("[Harness Context Handoff]" in t or "[Context Advisory]" in t for t in texts),
                    (short_prompt, res),
                )

        # Negative control: trivial typo micro-edit still stays silent at 464K
        res_typo = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "adr28-short-typo",
                "invocationNum": 0,
                "cwd": str(self.ws_dir),
                "transcriptPath": str(tx),
                "prompt": "Fix the typo in README.md line 5",
            }
        )
        self.assertEqual(res_typo, {}, res_typo)

    def test_pure_question_does_not_burn_tier2_latch_and_checkpoint_resets_epoch_latch(self) -> None:
        # 1. Pure Turkish brainstorming question containing "sıfırdan" at 135K/180K -> Tier 1 only (NOT Tier 2)
        tx = self.root / "tx_q_and_ckpt.jsonl"
        _write_jsonl(
            tx,
            [
                {"step_index": 1, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Initial chat"},
                _planner_step(2, 123_000, model="claude-opus-5-5-high"),
                _planner_step(3, 129_000, model="claude-opus-5-5-high"),
                _planner_step(4, 135_000, model="claude-opus-5-5-high"),
            ],
        )
        res_q = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "adr28-q-latch",
                "invocationNum": 0,
                "cwd": str(self.ws_dir),
                "transcriptPath": str(tx),
                "prompt": "sıfırdan kod yazdırıyorum, sence oyunu mmorpg'den çıkartmak istesem neye çevirmemi önerirsin?",
            }
        )
        texts_q = _assert_no_metadata(self, res_q)
        self.assertTrue(any("[Context Advisory]" in t for t in texts_q), res_q)
        self.assertFalse(any("[Harness Context Handoff]" in t for t in texts_q), res_q)

        # 2. Subsequent real heavy edit request in the SAME conversation still gets Tier 2 (latch was not burned!)
        _write_jsonl(
            tx,
            [
                {"step_index": 1, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Initial chat"},
                _planner_step(5, 136_000, model="claude-opus-5-5-high"),
                _planner_step(6, 142_000, model="claude-opus-5-5-high"),
            ],
        )
        res_edit = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "adr28-q-latch",
                "invocationNum": 0,
                "cwd": str(self.ws_dir),
                "transcriptPath": str(tx),
                "prompt": "Refactor the entire combat module across 6 files and run all tests",
            }
        )
        texts_edit = _assert_no_metadata(self, res_edit)
        self.assertTrue(any("[Harness Context Handoff]" in t for t in texts_edit), res_edit)

        # 3. After CHECKPOINT compaction (step 200), window resets and Tier 2 can fire again when new epoch climbs high
        _write_jsonl(
            tx,
            [
                {"step_index": 1, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Earlier"},
                _planner_step(199, 178_000, model="claude-opus-5-5-high"),
                {"step_index": 200, "type": "CHECKPOINT", "source": "SYSTEM", "status": "DONE"},
                _planner_step(201, 130_000, model="claude-opus-5-5-high"),
                _planner_step(202, 138_000, model="claude-opus-5-5-high"),
                _planner_step(203, 146_000, model="claude-opus-5-5-high"),
            ],
        )
        res_post_ckpt = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "adr28-q-latch",
                "invocationNum": 0,
                "cwd": str(self.ws_dir),
                "transcriptPath": str(tx),
                "prompt": "Migrate the storage layer across 8 modules with end-to-end tests",
            }
        )
        texts_post = _assert_no_metadata(self, res_post_ckpt)
        self.assertTrue(any("[Harness Context Handoff]" in t for t in texts_post), res_post_ckpt)
        # And stays latched within Epoch 200
        res_post_latched = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "adr28-q-latch",
                "invocationNum": 0,
                "cwd": str(self.ws_dir),
                "transcriptPath": str(tx),
                "prompt": "Overhaul the renderer pipeline across 9 modules end-to-end",
            }
        )
        self.assertFalse(any("[Harness Context Handoff]" in t for t in _assert_no_metadata(self, res_post_latched)))

    def test_single_l_canceled_planner_response_is_excluded_from_context_metrics(self) -> None:
        tx = self.root / "tx_canceled.jsonl"
        _write_jsonl(
            tx,
            [
                {"step_index": 1, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Work"},
                _planner_step(2, 120_000, model="gemini-4-neon-xhigh", status="DONE"),
                _planner_step(3, 130_000, model="gemini-4-neon-xhigh", status="DONE"),
                _planner_step(4, 499_000, model="gemini-4-neon-xhigh", status="CANCELED"),
            ],
        )
        metrics = h_pi._inspect_transcript_context_metrics({"transcriptPath": str(tx)})
        self.assertIsNotNone(metrics)
        assert metrics is not None
        self.assertEqual(metrics[0], 130_000)

    def test_cli_subprocess_mid_turn_handoff_gemini_claude_and_comfortable_noop(self) -> None:
        env = dict(os.environ)

        def _run_cli(payload: dict) -> dict:
            proc = subprocess.run(
                [sys.executable, str(REPO_ROOT / "guard" / "agy_hooks.py"), "pre-invocation"],
                input=json.dumps(payload),
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env,
                timeout=10,
                check=True,
            )
            return json.loads(proc.stdout)

        # 1. Gemini 468K/512K clean transcript on inv=2 MUST bypass fast noop and emit [Harness Context Handoff]
        tx_gem = self.root / "cli_gem_high.jsonl"
        _write_jsonl(
            tx_gem,
            [
                {"step_index": 1, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Execute W1"},
                _planner_step(2, 444_000, model="gemini-4-neon-xhigh"),
                _planner_step(3, 456_000, model="gemini-4-neon-xhigh"),
                _planner_step(4, 468_000, model="gemini-4-neon-xhigh"),
                {"step_index": 5, "type": "GENERIC", "status": "DONE", "content": "ok"},
            ],
        )
        out_gem = _run_cli({"conversationId": "cli-mid-gem", "invocationNum": 2, "cwd": str(self.ws_dir), "transcriptPath": str(tx_gem)})
        texts_gem = _assert_no_metadata(self, out_gem)
        self.assertTrue(any("[Harness Context Handoff]" in t for t in texts_gem), out_gem)

        # 2. Claude 150K/180K clean transcript on inv=2 MUST emit [Harness Context Handoff]
        tx_cl = self.root / "cli_cl_high.jsonl"
        _write_jsonl(
            tx_cl,
            [
                {"step_index": 1, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Run full suite"},
                _planner_step(2, 134_000, model="claude-opus-5-5-high"),
                _planner_step(3, 142_000, model="claude-opus-5-5-high"),
                _planner_step(4, 150_000, model="claude-opus-5-5-high"),
                {"step_index": 5, "type": "GENERIC", "status": "DONE", "content": "ok"},
            ],
        )
        out_cl = _run_cli({"conversationId": "cli-mid-cl", "invocationNum": 2, "cwd": str(self.ws_dir), "transcriptPath": str(tx_cl)})
        texts_cl = _assert_no_metadata(self, out_cl)
        self.assertTrue(any("[Harness Context Handoff]" in t and "180K" in t for t in texts_cl), out_cl)

        # 3. Comfortable Gemini 220K/512K clean transcript on inv=2 stays {} via fast path
        tx_ok = self.root / "cli_gem_ok.jsonl"
        _write_jsonl(
            tx_ok,
            [
                {"step_index": 1, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Run work"},
                _planner_step(2, 208_000, model="gemini-4-neon-xhigh"),
                _planner_step(3, 220_000, model="gemini-4-neon-xhigh"),
                {"step_index": 4, "type": "GENERIC", "status": "DONE", "content": "ok"},
            ],
        )
        out_ok = _run_cli({"conversationId": "cli-mid-ok", "invocationNum": 2, "cwd": str(self.ws_dir), "transcriptPath": str(tx_ok)})
        self.assertEqual(out_ok, {}, out_ok)

        # 4. transcript_full.jsonl sibling newer/larger than transcript.jsonl is preferred on CLI inv=2
        sib_dir = self.root / "sib_logs"
        sib_dir.mkdir(parents=True)
        tx_compact = sib_dir / "transcript.jsonl"
        tx_full = sib_dir / "transcript_full.jsonl"
        _write_jsonl(
            tx_compact,
            [
                {"step_index": 1, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Work"},
                _planner_step(2, 100_000, model="gemini-4-neon-xhigh"),
                {"step_index": 3, "type": "GENERIC", "status": "DONE", "content": "ok"},
            ],
        )
        _write_jsonl(
            tx_full,
            [
                {"step_index": 1, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Work"},
                _planner_step(2, 444_000, model="gemini-4-neon-xhigh"),
                _planner_step(3, 456_000, model="gemini-4-neon-xhigh"),
                _planner_step(4, 468_000, model="gemini-4-neon-xhigh"),
                {"step_index": 5, "type": "GENERIC", "status": "DONE", "content": "ok"},
            ],
        )
        out_sib = _run_cli({"conversationId": "cli-mid-sib", "invocationNum": 2, "cwd": str(self.ws_dir), "transcriptPath": str(tx_compact)})
        self.assertTrue(any("[Harness Context Handoff]" in t for t in _assert_no_metadata(self, out_sib)), out_sib)

    def test_checkpoint_beyond_8_steps_missing_step_index_and_malformed_jsonl_resilience(self) -> None:
        # 1. Epoch 0 latches; then CHECKPOINT(step 200) followed by 12 PLANNER_RESPONSE steps (>8!) MUST still see Epoch 200
        tx = self.root / "tx_ckpt_12.jsonl"
        _write_jsonl(
            tx,
            [
                {"step_index": 1, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Start"},
                _planner_step(2, 138_000, model="claude-opus-5-5-high"),
                _planner_step(3, 148_000, model="claude-opus-5-5-high"),
            ],
        )
        r0 = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "adr28-ckpt12",
                "invocationNum": 0,
                "cwd": str(self.ws_dir),
                "transcriptPath": str(tx),
                "prompt": "Refactor the entire storage module across 6 files and run all tests",
            }
        )
        self.assertTrue(any("[Harness Context Handoff]" in t for t in _assert_no_metadata(self, r0)), r0)

        entries_post = [{"step_index": 200, "type": "CHECKPOINT", "source": "SYSTEM", "status": "DONE"}]
        for idx in range(12):
            entries_post.append(_planner_step(201 + idx, 100_000 + idx * 4_500, model="claude-opus-5-5-high"))
        # Append a corrupted JSONL line in the middle to verify resilience
        raw_lines = [json.dumps(e) for e in entries_post]
        raw_lines.insert(6, "{corrupted-truncated-json")
        tx.write_text("\n".join(raw_lines) + "\n", encoding="utf-8", newline="\n")

        r1 = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "adr28-ckpt12",
                "invocationNum": 0,
                "cwd": str(self.ws_dir),
                "transcriptPath": str(tx),
                "prompt": "Migrate the API router across 7 modules with end-to-end tests",
            }
        )
        self.assertTrue(any("[Harness Context Handoff]" in t for t in _assert_no_metadata(self, r1)), r1)

        # Even if CHECKPOINT scrolls out of window later, monotonic __ctx_ckpt_epoch__ stays at 200 (no double-fire!)
        _write_jsonl(tx, [_planner_step(300 + i, 145_000 + i * 2_000, model="claude-opus-5-5-high") for i in range(5)])
        r1_dup = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "adr28-ckpt12",
                "invocationNum": 0,
                "cwd": str(self.ws_dir),
                "transcriptPath": str(tx),
                "prompt": "Overhaul the billing service across 8 modules end-to-end",
            }
        )
        self.assertFalse(any("[Harness Context Handoff]" in t for t in _assert_no_metadata(self, r1_dup)), r1_dup)

        # 2. Two distinct CHECKPOINTs lacking step_index assign distinct monotonic epochs (no :1 collision)
        tx_noidx = self.root / "tx_ckpt_noidx.jsonl"
        _write_jsonl(
            tx_noidx,
            [
                {"type": "CHECKPOINT", "source": "SYSTEM", "summary": "first compaction"},
                _planner_step(10, 140_000, model="claude-opus-5-5-high"),
                _planner_step(11, 148_000, model="claude-opus-5-5-high"),
            ],
        )
        rn1 = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "adr28-noidx",
                "invocationNum": 0,
                "cwd": str(self.ws_dir),
                "transcriptPath": str(tx_noidx),
                "prompt": "Refactor authentication across 6 files end-to-end",
            }
        )
        self.assertTrue(any("[Harness Context Handoff]" in t for t in _assert_no_metadata(self, rn1)), rn1)

        _write_jsonl(
            tx_noidx,
            [
                {"type": "CHECKPOINT", "source": "SYSTEM", "summary": "second compaction"},
                _planner_step(20, 142_000, model="claude-opus-5-5-high"),
                _planner_step(21, 150_000, model="claude-opus-5-5-high"),
            ],
        )
        rn2 = agy_hooks.handle_pre_invocation(
            {
                "conversationId": "adr28-noidx",
                "invocationNum": 0,
                "cwd": str(self.ws_dir),
                "transcriptPath": str(tx_noidx),
                "prompt": "Migrate database queries across 7 modules end-to-end",
            }
        )
        self.assertTrue(any("[Harness Context Handoff]" in t for t in _assert_no_metadata(self, rn2)), rn2)

    def test_mid_turn_persistence_failure_lock_timeout_and_short_approval_tier_discrimination(self) -> None:
        tx = self.root / "tx_mid_err.jsonl"
        _write_jsonl(
            tx,
            [
                {"step_index": 1, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Run campaign"},
                _planner_step(2, 440_000, model="gemini-4-neon-xhigh"),
                _planner_step(3, 452_000, model="gemini-4-neon-xhigh"),
                _planner_step(4, 464_000, model="gemini-4-neon-xhigh"),
                {"step_index": 5, "type": "GENERIC", "status": "DONE", "content": "ok"},
            ],
        )
        # 1. atomic_write_json OSError suppresses mid-turn handoff so unlatched handoffs never spam
        with mock.patch.object(agy_hooks, "atomic_write_json", side_effect=OSError("disk full")):
            r_oserr = agy_hooks.handle_pre_invocation(
                {"conversationId": "adr28-mid-oserr", "invocationNum": 12, "cwd": str(self.ws_dir), "transcriptPath": str(tx)}
            )
        self.assertEqual(r_oserr, {}, r_oserr)

        # 2. file_lock TimeoutError suppresses mid-turn handoff cleanly
        with mock.patch.object(agy_hooks, "file_lock", side_effect=TimeoutError("lock timeout")):
            r_lock = agy_hooks.handle_pre_invocation(
                {"conversationId": "adr28-mid-lock", "invocationNum": 12, "cwd": str(self.ws_dir), "transcriptPath": str(tx)}
            )
        self.assertEqual(r_lock, {}, r_lock)

        # 3. Exact Tier-2 vs Tier-1 discrimination for short approvals + negative controls
        tx_fresh = self.root / "tx_short_exact.jsonl"
        _write_jsonl(
            tx_fresh,
            [
                {"step_index": 1, "type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Audit"},
                _planner_step(2, 440_000, model="gemini-4-neon-xhigh"),
                _planner_step(3, 452_000, model="gemini-4-neon-xhigh"),
                _planner_step(4, 464_000, model="gemini-4-neon-xhigh"),
            ],
        )
        r_fix = agy_hooks.handle_pre_invocation(
            {"conversationId": "adr28-tier-fix", "invocationNum": 0, "transcriptPath": str(tx_fresh), "prompt": "Fix All"}
        )
        fix_texts = _assert_no_metadata(self, r_fix)
        self.assertTrue(any("[Harness Context Handoff]" in t for t in fix_texts), r_fix)

        r_devam = agy_hooks.handle_pre_invocation(
            {"conversationId": "adr28-tier-devam", "invocationNum": 0, "cwd": str(self.ws_dir), "transcriptPath": str(tx_fresh), "prompt": "devam"}
        )
        devam_texts = _assert_no_metadata(self, r_devam)
        self.assertTrue(any("[Context Advisory]" in t and "operator advisory only" in t.lower() for t in devam_texts), r_devam)
        self.assertFalse(any("[Harness Context Handoff]" in t for t in devam_texts), r_devam)

        r_thanks = agy_hooks.handle_pre_invocation(
            {"conversationId": "adr28-tier-thanks", "invocationNum": 0, "cwd": str(self.ws_dir), "transcriptPath": str(tx_fresh), "prompt": "Thanks"}
        )
        self.assertEqual(r_thanks, {}, r_thanks)


if __name__ == "__main__":
    unittest.main()
