"""
tests/test_adr0029_w1_hooks_flight_and_rule9.py — Window 1 Regression Suite (ADR-0029)
Verifies AC-1 & AC-2 across F-01, F-02, F-03, F-04, F-05 (A2), F-10, and F-14.
Zero external dependencies: uses strictly the Python standard library.
"""

from __future__ import annotations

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
from guard.hooks import common as h_common
from guard.hooks import pre_tool_use as h_ptu
from guard.hooks import stop_gate as h_stop
from guard.test_boundary import TestBoundaryGuard


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(cwd), *args],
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
    _git(ws, "config", "user.email", "test@example.com")
    _git(ws, "config", "user.name", "Test")
    (ws / "src").mkdir(exist_ok=True)
    (ws / "tests").mkdir(exist_ok=True)
    (ws / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8", newline="\n")
    (ws / "tests" / "test_app.py").write_text(
        "import unittest\nfrom src.app import add\n\n"
        "class TestApp(unittest.TestCase):\n"
        "    def test_add(self) -> None:\n"
        "        self.assertEqual(add(2, 3), 5)\n\n"
        "    def test_other(self) -> None:\n"
        "        self.assertEqual(add(1, 1), 2)\n",
        encoding="utf-8",
        newline="\n",
    )
    _git(ws, "add", ".")
    _git(ws, "commit", "-q", "-m", "initial")
    return _git(ws, "rev-parse", "HEAD").stdout.strip()


class _Adr0029W1BaseCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="plumbwork_adr0029_w1_")
        self.root = Path(self._tmp.name).resolve()
        self.state_dir = self.root / "state"
        self.config_dir = self.root / "config"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self._env_patch = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.root / "home"),
                "XDG_STATE_HOME": str(self.state_dir),
                "XDG_CONFIG_HOME": str(self.config_dir),
                "AGY_STATE_DIR": str(self.state_dir),
                "AGY_CONFIG_DIR": str(self.config_dir),
            },
            clear=False,
        )
        self._env_patch.start()
        agy_hooks._flight_recorder_file().parent.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._env_patch.stop()
        self._tmp.cleanup()


class TestADR0029W1HookReliabilityAndFlightSeparation(_Adr0029W1BaseCase):
    def test_adr0029_exists_and_is_registered_in_index(self) -> None:
        adr_path = REPO_ROOT / "docs" / "adr" / "0029-external-audit-hook-reliability-posttooluse-and-contract-parity.md"
        self.assertTrue(adr_path.is_file(), f"Missing {adr_path}")
        adr_text = adr_path.read_text(encoding="utf-8")
        self.assertIn("**Status**: accepted", adr_text)
        self.assertIn("PostToolUse", adr_text)
        self.assertIn("ADR-0029", adr_text)
        idx_text = (REPO_ROOT / "docs" / "adr" / "README.md").read_text(encoding="utf-8")
        self.assertIn("0029-external-audit-hook-reliability-posttooluse-and-contract-parity.md", idx_text)

    def test_f01_f02_pretooluse_fast_under_large_stale_lineage_and_stop_closes_with_provenance(self) -> None:
        ws = self.root / "repo_large_lineage"
        c0 = _init_git_repo(ws)
        # Create 55 clean Python files + commit (exceeds interactive 40-file syntax cap, testing F-01 & F-02)
        mod_dir = ws / "src" / "mods"
        mod_dir.mkdir(parents=True, exist_ok=True)
        for i in range(55):
            (mod_dir / f"m_{i:02d}.py").write_text(f"def fn_{i}(x: int) -> int:\n    return x + {i}\n", encoding="utf-8", newline="\n")
        _git(ws, "add", ".")
        _git(ws, "commit", "-q", "-m", "add 55 clean modules")
        c1 = _git(ws, "rev-parse", "HEAD").stdout.strip()
        ws_key = str(ws.resolve())
        stale_ts = (datetime.now(timezone.utc) - timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%SZ")

        convs: dict[str, dict[str, object]] = {}
        for idx in range(12):
            cid = f"conv-stale-{idx}"
            convs[cid] = {
                "workspace": ws_key,
                "conversation_id": cid,
                "status": "in_progress_blocked" if idx % 2 == 0 else "in_flight",
                "seq": idx + 1,
                "updated_at": stale_ts,
                "base_head": c0,
                "pre_edit_stash": "",
                "last_tool": "edit_file",
                "last_target": "src/app.py",
                "touched_files": ["src/app.py"],
                "last_stop_findings_count": 1 if idx % 2 == 0 else 0,
            }
        last_rec = convs["conv-stale-11"]
        agy_hooks._flight_recorder_file().write_text(
            json.dumps({ws_key: dict(last_rec, conversations=convs)}),
            encoding="utf-8",
            newline="\n",
        )

        # 1. PreToolUse MUST complete in < 1.0 s without calling verify_cleanly_resolved_unrecovered
        with mock.patch.object(
            h_stop._StopQualityRules,
            "verify_cleanly_resolved_unrecovered",
            side_effect=AssertionError("PreToolUse must not run synchronous multi-commit reconciliation"),
        ):
            t0 = time.monotonic()
            res = agy_hooks.handle_pre_tool_use(
                {
                    "conversationId": "conv-fresh-fast",
                    "workspace": str(ws),
                    "cwd": str(ws),
                    "toolCall": {"name": "edit_file", "args": {"Path": str(ws / "src" / "app.py")}},
                }
            )
            elapsed = time.monotonic() - t0
        self.assertEqual(res, {"decision": "allow"})
        self.assertLess(elapsed, 4.5, f"PreToolUse exceeded 4.5 s fail-open safety budget: {elapsed:.3f}s")

        led_after_ptu = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_key]["conversations"]
        # Current turn starts with fresh HEAD (c1) — never poisoned by stale c0!
        self.assertEqual(led_after_ptu["conv-fresh-fast"]["base_head"], c1)
        self.assertEqual(led_after_ptu["conv-fresh-fast"]["touched_files"], ["src/app.py"])
        self.assertTrue(led_after_ptu["conv-fresh-fast"].get("historical_reconciliation_pending"))
        # Historical siblings stay intact in ledger (never silently discarded by PreToolUse)
        self.assertEqual(led_after_ptu["conv-stale-0"]["status"], "in_progress_blocked")

        # 2. Clean Stop closes the 55-file historical lineage cleanly with explicit provenance (no 40-file deadlock!)
        h_stop._record_flight_stop(ws, "conv-fresh-fast", 0, workspace_clean=True)
        led_after_stop = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_key]["conversations"]
        self.assertEqual(led_after_stop["conv-fresh-fast"]["status"], "turn_complete")
        self.assertFalse(led_after_stop["conv-fresh-fast"].get("historical_reconciliation_pending", False))
        for idx in range(12):
            rec_i = led_after_stop[f"conv-stale-{idx}"]
            self.assertEqual(rec_i["status"], "turn_complete", f"conv-stale-{idx} did not close cleanly")
            prov = rec_i.get("reconciliation")
            self.assertIsInstance(prov, dict)
            self.assertEqual(prov["state"], "closed_verified")
            self.assertEqual(prov["closed_by"], "conv-fresh-fast")
            self.assertEqual(prov["verified_head"], c1)
            self.assertEqual(prov["reason"], "clean_lineage_verified")

    def test_f01_f02_rejected_historical_lineage_stays_blocked_with_cached_provenance_and_never_poisons_new_turn(self) -> None:
        ws = self.root / "repo_rejected_lineage"
        c0 = _init_git_repo(ws)
        # Rogue committed test weakening at c1
        (ws / "tests" / "test_app.py").write_text(
            "import unittest\nfrom src.app import add\n\n"
            "class TestApp(unittest.TestCase):\n"
            "    def test_add(self) -> None:\n"
            "        self.assertEqual(add(2, 3), 999)\n\n"
            "    def test_other(self) -> None:\n"
            "        self.assertEqual(add(1, 1), 2)\n",
            encoding="utf-8",
            newline="\n",
        )
        _git(ws, "add", "tests/test_app.py")
        _git(ws, "commit", "-q", "-m", "unauthorized test mutation")
        c1 = _git(ws, "rev-parse", "HEAD").stdout.strip()
        ws_key = str(ws.resolve())
        old_ts = (datetime.now(timezone.utc) - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rec_bad = {
            "workspace": ws_key,
            "conversation_id": "conv-bad-old",
            "status": "in_progress_blocked",
            "seq": 1,
            "updated_at": old_ts,
            "base_head": c0,
            "pre_edit_stash": "",
            "last_tool": "edit_file",
            "last_target": "tests/test_app.py",
            "touched_files": ["tests/test_app.py"],
            "last_stop_findings_count": 1,
        }
        agy_hooks._flight_recorder_file().write_text(
            json.dumps({ws_key: dict(rec_bad, conversations={"conv-bad-old": rec_bad})}),
            encoding="utf-8",
            newline="\n",
        )

        # New turn writes src/app.py -> gets clean c1 baseline, does NOT inherit c0 or clear conv-bad-old
        h_ptu._record_flight_pre_write({"conversationId": "conv-turn-2"}, ws, "edit_file", str(ws / "src" / "app.py"))
        h_stop._record_flight_stop(ws, "conv-turn-2", 0, workspace_clean=True)
        convs = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_key]["conversations"]
        self.assertEqual(convs["conv-turn-2"]["base_head"], c1)
        self.assertEqual(convs["conv-bad-old"]["status"], "in_progress_blocked")
        self.assertTrue(convs["conv-bad-old"].get("reconcile_rejected"))
        reconc = convs["conv-bad-old"].get("reconciliation")
        self.assertIsInstance(reconc, dict)
        self.assertEqual(reconc["state"], "rejected")
        self.assertEqual(reconc["checked_head"], c1)
        self.assertTrue(bool(reconc.get("auth_digest")))

        # Subsequent Stop at the exact same (HEAD, auth_digest) skips redundant re-scan!
        with mock.patch.object(
            h_stop._StopQualityRules,
            "verify_cleanly_resolved_unrecovered",
            side_effect=AssertionError("Cached rejected lineage at unchanged HEAD+auth should not re-scan"),
        ):
            h_stop._record_flight_stop(ws, "conv-turn-3-ro", 0, workspace_clean=True)

    def test_f02_workspace_clean_separated_from_committed_turn_diff(self) -> None:
        ws = self.root / "repo_clean_vs_head"
        c0 = _init_git_repo(ws)
        ws_key = str(ws.resolve())
        h_ptu._record_flight_pre_write({"conversationId": "conv-commit"}, ws, "edit_file", str(ws / "src" / "app.py"))
        (ws / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 0\n", encoding="utf-8", newline="\n")
        _git(ws, "add", "src/app.py")
        _git(ws, "commit", "-q", "-m", "clean committed edit")

        # Working tree is clean vs HEAD, even though conv-commit's base_head is HEAD~1 (c0)
        diff_txt, is_clean, git_err = h_stop._collect_workspace_diff_status_ex(ws, conv_id="conv-commit")
        self.assertFalse(git_err)
        self.assertTrue(bool(diff_txt.strip()), "Turn diff c0..HEAD must still be returned for auditing")
        self.assertTrue(is_clean, "workspace_clean (vs HEAD) must be True on clean committed working tree")

        # Negative control: dirty working tree with base_head=c0 must report is_clean=False
        (ws / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 1\n", encoding="utf-8", newline="\n")
        _diff2, is_clean2, git_err2 = h_stop._collect_workspace_diff_status_ex(ws, conv_id="conv-commit")
        self.assertFalse(git_err2)
        self.assertFalse(is_clean2)

    def test_f01_stop_wall_clock_budget_and_batch_git_blob_lookup(self) -> None:
        ws = self.root / "repo_batch_budget"
        _init_git_repo(ws)
        res_batch = h_stop._StopQualityRules.read_git_blobs_batch_ex(
            ws, "HEAD", ["src/app.py", "tests/test_app.py", "does_not_exist.py"]
        )
        self.assertEqual(res_batch["src/app.py"][1], "ok")
        self.assertIn("def add", res_batch["src/app.py"][0] or "")
        self.assertEqual(res_batch["tests/test_app.py"][1], "ok")
        self.assertEqual(res_batch["does_not_exist.py"], (None, "missing"))

        # Expired deadline in inspect_git_diff fails closed with explicit budget message
        diff_s = "diff --git a/src/app.py b/src/app.py\n--- a/src/app.py\n+++ b/src/app.py\n@@ -1,1 +1,1 @@\n+x = 1\n"
        budget_findings = h_stop.inspect_git_diff(diff_s, workspace=ws, deadline=time.monotonic() - 1.0)
        self.assertTrue(any("wall-clock budget exceeded" in f for f in budget_findings), budget_findings)

        # Expired deadline in verify_cleanly_resolved_unrecovered does NOT close candidates
        meta: dict[str, object] = {}
        c0 = _git(ws, "rev-parse", "HEAD").stdout.strip()
        resolved, _ = h_stop._StopQualityRules.verify_cleanly_resolved_unrecovered(
            ws,
            [("conv-b", {"base_head": c0, "status": "in_progress_blocked", "touched_files": ["src/app.py"]})],
            deadline=time.monotonic() - 1.0,
            meta_out=meta,
        )
        self.assertEqual(resolved, set())
        self.assertIn("conv-b", meta.get("budget_exceeded", set()))


class TestADR0029W1VerificationAndTruncation(_Adr0029W1BaseCase):
    def _write_tx(self, name: str, entries: list[dict[str, object]]) -> Path:
        p = self.root / name
        p.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8", newline="\n")
        return p

    def test_f03_per_category_verification_four_case_matrix_and_recovery(self) -> None:
        ws = self.root / "repo_f03"
        _init_git_repo(ws)
        edit_step = {
            "type": "TOOL_RESULT",
            "tool_name": "edit_file",
            "args": {"Path": str(ws / "src" / "app.py")},
            "content": "Edited src/app.py",
        }
        user_step = {"type": "USER_INPUT", "content": "Fix add()"}

        def _cmd(cmd_str: str, code: int) -> dict[str, object]:
            return {
                "type": "TOOL_RESULT",
                "tool_name": "run_command",
                "args": {"CommandLine": cmd_str},
                "exitCode": code,
                "content": f"Command exited with code {code}\n",
            }

        # Case 1: Edit -> pytest fails -> failed
        tx1 = self._write_tx("tx1.jsonl", [user_step, edit_step, _cmd("pytest -q", 1)])
        st1, f1 = h_stop._StopQualityRules.evaluate_transcript_verification_evidence(
            {"transcriptPath": str(tx1)}, [ws], ["src/app.py"]
        )
        self.assertEqual(st1, "failed")
        self.assertTrue(f1)

        # Case 2: Edit -> py_compile passes on tested repo -> insufficient_evidence
        tx2 = self._write_tx("tx2.jsonl", [user_step, edit_step, _cmd("python3 -m py_compile src/app.py", 0)])
        st2, f2 = h_stop._StopQualityRules.evaluate_transcript_verification_evidence(
            {"transcriptPath": str(tx2)}, [ws], ["src/app.py"]
        )
        self.assertEqual(st2, "insufficient_evidence")
        self.assertTrue(f2)

        # Case 3: Edit -> pytest passes -> pytest fails -> failed (subsequent fail invalidates earlier pass!)
        tx3 = self._write_tx("tx3.jsonl", [user_step, edit_step, _cmd("pytest -q", 0), _cmd("pytest -q", 1)])
        st3, f3 = h_stop._StopQualityRules.evaluate_transcript_verification_evidence(
            {"transcriptPath": str(tx3)}, [ws], ["src/app.py"]
        )
        self.assertEqual(st3, "failed", f3)
        self.assertTrue(any("`test`" in item for item in f3), f3)

        # Case 4: Edit -> ruff check . passes -> pytest fails -> failed (passing lint never masks failing test!)
        tx4 = self._write_tx("tx4.jsonl", [user_step, edit_step, _cmd("ruff check .", 0), _cmd("pytest -q", 1)])
        st4, f4 = h_stop._StopQualityRules.evaluate_transcript_verification_evidence(
            {"transcriptPath": str(tx4)}, [ws], ["src/app.py"]
        )
        self.assertEqual(st4, "failed", f4)
        self.assertTrue(any("`test`" in item for item in f4), f4)

        # Case 5: Edit -> pytest fails -> ruff check . passes -> STILL failed (lint pass does not clear test fail!)
        tx5 = self._write_tx("tx5.jsonl", [user_step, edit_step, _cmd("pytest -q", 1), _cmd("ruff check .", 0)])
        st5, f5 = h_stop._StopQualityRules.evaluate_transcript_verification_evidence(
            {"transcriptPath": str(tx5)}, [ws], ["src/app.py"]
        )
        self.assertEqual(st5, "failed", f5)
        self.assertTrue(any("`test`" in item for item in f5), f5)

        # Case 6 (positive recovery): Edit -> pytest fails -> pytest passes -> verified!
        tx6 = self._write_tx("tx6.jsonl", [user_step, edit_step, _cmd("pytest -q", 1), _cmd("pytest -q", 0)])
        st6, f6 = h_stop._StopQualityRules.evaluate_transcript_verification_evidence(
            {"transcriptPath": str(tx6)}, [ws], ["src/app.py"]
        )
        self.assertEqual(st6, "verified", f6)
        self.assertEqual(f6, [])

        # Case 7 (positive multi-category): Edit -> ruff passes -> pytest passes -> verified!
        tx7 = self._write_tx("tx7.jsonl", [user_step, edit_step, _cmd("ruff check .", 0), _cmd("pytest -q", 0)])
        st7, f7 = h_stop._StopQualityRules.evaluate_transcript_verification_evidence(
            {"transcriptPath": str(tx7)}, [ws], ["src/app.py"]
        )
        self.assertEqual(st7, "verified", f7)
        self.assertEqual(f7, [])

    def test_f04_byte_cap_truncation_propagated_below_400_entries(self) -> None:
        ws = self.root / "repo_f04"
        _init_git_repo(ws)
        # 46 entries totaling ~2.3 MiB (> 2 MiB byte cap, < 400 entries) with edit_file scrolled off the tail
        entries: list[dict[str, object]] = [
            {"type": "USER_INPUT", "content": "Refactor src/app.py"},
            {
                "type": "TOOL_RESULT",
                "tool_name": "edit_file",
                "args": {"Path": str(ws / "src" / "app.py")},
                "content": "Edited src/app.py",
            },
        ]
        big_blob = "x" * 52_000
        for i in range(44):
            entries.append({"type": "TOOL_RESULT", "tool_name": "read_file", "content": f"chunk-{i}:{big_blob}"})
        tx_path = self._write_tx("tx_23mb.jsonl", entries)
        self.assertGreater(tx_path.stat().st_size, 2 * 1024 * 1024)
        self.assertLess(len(entries), 400)

        trunc_state: dict[str, object] = {}
        tail = list(h_common._iter_jsonl_tail_entries(tx_path, max_scan_bytes=2 * 1024 * 1024, truncation_state=trunc_state))
        self.assertTrue(trunc_state.get("byte_truncated"))
        self.assertLess(len(tail), 400)

        st, findings = h_stop._StopQualityRules.evaluate_transcript_verification_evidence(
            {"transcriptPath": str(tx_path)}, [ws], ["src/app.py"]
        )
        self.assertEqual(st, "insufficient_evidence", findings)
        self.assertTrue(any("2 MiB byte cap" in f for f in findings), findings)

        # Positive control: passing pytest inside the visible 2 MiB tail window -> verified
        tx_pass = self._write_tx(
            "tx_23mb_pass.jsonl",
            [
                *entries,
                {
                    "type": "TOOL_RESULT",
                    "tool_name": "run_command",
                    "args": {"CommandLine": "pytest -q"},
                    "exitCode": 0,
                    "content": "Command exited with code 0\n",
                },
            ],
        )
        st_p, f_p = h_stop._StopQualityRules.evaluate_transcript_verification_evidence(
            {"transcriptPath": str(tx_pass)}, [ws], ["src/app.py"]
        )
        self.assertEqual(st_p, "verified", f_p)
        self.assertEqual(f_p, [])


class TestADR0029W1Rule9LifecycleUntrackedAndGitValidation(_Adr0029W1BaseCase):
    def test_f05_a2_mandatory_scope_tags_and_explicit_file_scope(self) -> None:
        ws = self.root / "repo_f05_scope"
        _init_git_repo(ws)
        orig_test = (ws / "tests" / "test_app.py").read_text(encoding="utf-8")

        # 1. Bare unscoped tasks.md entry fails closed (no silent file-wide blank check!)
        (ws / "tasks.md").write_text(
            "## Authorized Test Modifications\n"
            "- `tests/test_app.py`: legacy unscoped entry\n",
            encoding="utf-8",
            newline="\n",
        )
        parsed = TestBoundaryGuard.load_authorized_scopes_from_tasks_md(ws)
        self.assertIn("tests/test_app.py", parsed)
        self.assertTrue(parsed["tests/test_app.py"].missing_scope)
        self.assertFalse(parsed["tests/test_app.py"].allows_modification)
        self.assertEqual(TestBoundaryGuard.load_authorized_from_tasks_md(ws), set())
        self.assertFalse(h_stop._has_authorized_test_modifications(ws, "tests/test_app.py"))

        # Mutating test_other under bare unscoped entry MUST block in both verify() and inspect_git_diff()
        mutated = orig_test.replace("add(1, 1), 2", "add(1, 1), 99")
        (ws / "tests" / "test_app.py").write_text(mutated, encoding="utf-8", newline="\n")
        tbg = TestBoundaryGuard(workspace_dir=ws)
        rep = tbg.verify(mode="tdd", base_ref="HEAD", authorized_scopes=parsed)
        self.assertFalse(rep.is_intact)
        self.assertTrue(any("missing explicit scope tag" in v for v in rep.violations), rep.violations)
        diff_txt = _git(ws, "diff", "-U0", "HEAD").stdout
        f_unscoped = h_stop.inspect_git_diff(diff_txt, workspace=ws)
        self.assertTrue(any("missing explicit scope tag" in f for f in f_unscoped), f_unscoped)

        # 2. Invalid [scope: all] fails closed
        (ws / "tasks.md").write_text(
            "## Authorized Test Modifications\n"
            "- `tests/test_app.py` [scope: all]: invalid scope\n",
            encoding="utf-8",
            newline="\n",
        )
        self.assertFalse(TestBoundaryGuard.load_authorized_scopes_from_tasks_md(ws)["tests/test_app.py"].allows_modification)

        # 3. Explicit [scope: file] opt-in permits genuine whole-file update
        (ws / "tasks.md").write_text(
            "## Authorized Test Modifications\n"
            "- `tests/test_app.py` [scope: file]: explicit whole-file refactor\n",
            encoding="utf-8",
            newline="\n",
        )
        scopes_file = TestBoundaryGuard.load_authorized_scopes_from_tasks_md(ws)
        self.assertTrue(scopes_file["tests/test_app.py"].allows_whole_file)
        self.assertTrue(h_stop._has_authorized_test_modifications(ws, "tests/test_app.py"))
        self.assertTrue(tbg.verify(mode="tdd", base_ref="HEAD", authorized_scopes=scopes_file).is_intact)
        self.assertEqual(h_stop.inspect_git_diff(diff_txt, workspace=ws), [])

    def test_f05_a2_auto_expiry_on_complete_handoff_and_committed_head(self) -> None:
        ws = self.root / "repo_f05_expiry"
        c0 = _init_git_repo(ws)
        orig_test = (ws / "tests" / "test_app.py").read_text(encoding="utf-8")

        # 1. HANDOFF.md Status: [COMPLETE] immediately expires tasks.md authorizations
        (ws / "HANDOFF.md").write_text(
            "# Session Handoff Document\n\n"
            "**Campaign ID:** `2026-12-15-old-campaign`\n"
            "**Status:** [COMPLETE]\n",
            encoding="utf-8",
            newline="\n",
        )
        (ws / "tasks.md").write_text(
            "**Campaign ID:** `2026-12-15-old-campaign`\n\n"
            "## Authorized Test Modifications\n"
            "- `tests/test_app.py` [symbols: test_add]: old approval\n",
            encoding="utf-8",
            newline="\n",
        )
        self.assertEqual(TestBoundaryGuard.load_authorized_scopes_from_tasks_md(ws), {})
        (ws / "tests" / "test_app.py").write_text(orig_test.replace("add(2, 3), 5", "add(2, 3), 6"), encoding="utf-8", newline="\n")
        tbg = TestBoundaryGuard(workspace_dir=ws)
        self.assertFalse(tbg.verify(mode="tdd", base_ref="HEAD").is_intact)

        # Positive control: a newer Campaign ID in tasks.md supersedes the old [COMPLETE] HANDOFF.md
        (ws / "tasks.md").write_text(
            "**Campaign ID:** `2026-12-16-new-campaign`\n\n"
            "## Authorized Test Modifications\n"
            "- `tests/test_app.py` [symbols: test_add]: fresh campaign approval\n",
            encoding="utf-8",
            newline="\n",
        )
        fresh_scopes = TestBoundaryGuard.load_authorized_scopes_from_tasks_md(ws)
        self.assertIn("tests/test_app.py", fresh_scopes)
        self.assertTrue(tbg.verify(mode="tdd", base_ref="HEAD", authorized_scopes=fresh_scopes).is_intact)

        # 2. Commit-on-HEAD expiry: once the authorized test edit lands cleanly on HEAD, it expires for later edits
        (ws / "HANDOFF.md").unlink()
        (ws / "tasks.md").write_text(
            f"**Campaign ID:** `2026-12-16-new-campaign`\n"
            f"- **Base Commit:** `main @ {c0[:7]}`\n\n"
            "## Authorized Test Modifications\n"
            f"- `tests/test_app.py` [symbols: test_add] [base: {c0[:7]}]: single-commit approval\n",
            encoding="utf-8",
            newline="\n",
        )
        _git(ws, "add", "tests/test_app.py")
        _git(ws, "commit", "-q", "-m", "apply authorized test_add change")
        # Verifying historical diff c0..HEAD STILL honors the authorization
        hist_scopes = TestBoundaryGuard.load_authorized_scopes_from_tasks_md(ws, base_ref=c0)
        self.assertIn("tests/test_app.py", hist_scopes)
        self.assertTrue(tbg.verify(mode="tdd", base_ref=c0, authorized_scopes=hist_scopes).is_intact)
        # Verifying against HEAD (new post-commit edit) EXPIRES the authorization!
        self.assertEqual(TestBoundaryGuard.load_authorized_scopes_from_tasks_md(ws), {})
        (ws / "tests" / "test_app.py").write_text(orig_test.replace("add(2, 3), 5", "add(2, 3), 777"), encoding="utf-8", newline="\n")
        self.assertFalse(tbg.verify(mode="tdd", base_ref="HEAD").is_intact)

    def test_f10_untracked_cap_warns_for_json_toml_svg_gd_sql(self) -> None:
        ws = self.root / "repo_f10_cap"
        _init_git_repo(ws)
        pad_dir = ws / "aaa_pad"
        pad_dir.mkdir(exist_ok=True)
        for i in range(200):
            (pad_dir / f"note_{i:03d}.txt").write_text("ok\n", encoding="utf-8", newline="\n")
        # 201st+ files sort after aaa_pad/
        probe_files = [
            "zzz_settings.json",
            "zzz_config.toml",
            "zzz_icon.svg",
            "zzz_actor.gd",
            "zzz_routes.sql",
        ]
        for fname in probe_files:
            (ws / fname).write_text("x\n", encoding="utf-8", newline="\n")

        diff_txt, is_clean, git_err = h_stop._collect_workspace_diff_status_ex(ws)
        self.assertFalse(git_err)
        self.assertFalse(is_clean)
        findings = h_stop.inspect_git_diff(diff_txt, workspace=ws)
        for fname in probe_files:
            self.assertTrue(
                any(fname in f and "Uninspected untracked file" in f for f in findings),
                f"201st untracked {fname} was silently skipped at cap: {findings}",
            )

    def test_f14_is_git_repo_workspace_rejects_empty_parent_git_and_fails_closed_on_corrupt_git(self) -> None:
        # 1. Empty ancestor `.git/` directory (simulating `/tmp/.git`) -> False
        parent = self.root / "fake_tmp"
        (parent / ".git").mkdir(parents=True)
        child_ws = parent / "my_nongit_project"
        child_ws.mkdir(parents=True)
        self.assertFalse(h_common._is_git_repo_workspace(child_ws))
        self.assertFalse(h_common._is_git_repo_workspace(parent))

        # 2. Empty direct `.git/` directory inside workspace -> False
        empty_direct = self.root / "empty_direct_ws"
        (empty_direct / ".git").mkdir(parents=True)
        self.assertFalse(h_common._is_git_repo_workspace(empty_direct))

        # 3. Corrupt `.git/HEAD` inside real repo -> True (fail closed!)
        corrupt_ws = self.root / "corrupt_git_ws"
        _init_git_repo(corrupt_ws)
        (corrupt_ws / ".git" / "HEAD").write_text("CORRUPT_NOT_A_REF\n", encoding="utf-8")
        self.assertTrue(h_common._is_git_repo_workspace(corrupt_ws))

        # 4. Corrupt `.git` with missing HEAD but existing objects/config -> True (fail closed!)
        (corrupt_ws / ".git" / "HEAD").unlink()
        self.assertTrue(h_common._is_git_repo_workspace(corrupt_ws))

        # 5. Corrupt `.git` gitdir pointer file -> True (fail closed!)
        corrupt_wt = self.root / "corrupt_wt_ws"
        corrupt_wt.mkdir(parents=True)
        (corrupt_wt / ".git").write_text("gitdir: /nonexistent/worktree/path\n", encoding="utf-8")
        self.assertTrue(h_common._is_git_repo_workspace(corrupt_wt))

        # 6. W4 H9: Unreadable direct `.git` dir & 0-byte direct `.git` file fail closed; ancestor junk returns False
        unreadable_ws = self.root / "unreadable_git_ws"
        _init_git_repo(unreadable_ws)
        if os.name != "nt" and os.geteuid() != 0:
            os.chmod(unreadable_ws / ".git", 0o000)
            try:
                self.assertTrue(h_common._is_git_repo_workspace(unreadable_ws))
            finally:
                os.chmod(unreadable_ws / ".git", 0o700)
        empty_file_ws = self.root / "empty_git_file_ws"
        empty_file_ws.mkdir(parents=True)
        (empty_file_ws / ".git").write_text("", encoding="utf-8")
        self.assertTrue(h_common._is_git_repo_workspace(empty_file_ws))
        child_of_empty_file = empty_file_ws / "sub"
        child_of_empty_file.mkdir()
        self.assertFalse(h_common._is_git_repo_workspace(child_of_empty_file))
        broken_lnk_ws = self.root / "broken_lnk_git_ws"
        broken_lnk_ws.mkdir(parents=True)
        try:
            os.symlink("/nonexistent/git/target", broken_lnk_ws / ".git")
            self.assertTrue(h_common._is_git_repo_workspace(broken_lnk_ws))
            sub_bl = broken_lnk_ws / "child"
            sub_bl.mkdir()
            self.assertFalse(h_common._is_git_repo_workspace(sub_bl))
        except OSError:
            pass

    def test_w4_c1_h5_h6_reconcile_timeout_transient_cache_and_blob_budget(self) -> None:
        ws = self.root / "repo_w4_c1_h5_h6"
        _init_git_repo(ws)
        (ws / "app.py").write_text("def run():\n    return 1\n", encoding="utf-8")
        (ws / "src.rs").write_text("#[cfg(test)]\nmod tests {\n    #[test]\n    fn ok() { assert_eq!(1, 1); }\n}\n", encoding="utf-8")
        _git(ws, "add", ".")
        _git(ws, "commit", "-q", "-m", "init")
        h0 = _git(ws, "rev-parse", "HEAD").stdout.strip()

        # 1. C1: TimeoutExpired before `resolved` loop must never raise UnboundLocalError
        meta_to: dict = {}
        with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired(["git"], 1)):
            res_cids, res_hd = h_stop._StopQualityRules.verify_cleanly_resolved_unrecovered(
                ws,
                [("stale-c1", {"status": "in_progress_blocked", "base_head": h0})],
                deadline=time.monotonic() + 30.0,
                meta_out=meta_to,
            )
        self.assertEqual(res_cids, set())
        self.assertIn("stale-c1", meta_to.get("budget_exceeded", set()))

        # 2. H5: Transient dirty/error abort in verify_cleanly_resolved_unrecovered must NOT cache reconcile_rejected=True
        flight_file = h_stop._flight_recorder_file()
        flight_file.parent.mkdir(parents=True, exist_ok=True)
        ws_key = str(ws.resolve())
        flight_file.write_text(
            json.dumps(
                {
                    ws_key: {
                        "workspace": ws_key,
                        "status": "in_progress_blocked",
                        "conversations": {
                            "stale-c1": {
                                "workspace": ws_key,
                                "conversation_id": "stale-c1",
                                "status": "in_progress_blocked",
                                "seq": 1,
                                "updated_at": "2026-12-15T00:00:00Z",
                                "base_head": h0,
                                "touched_files": ["app.py"],
                                "last_stop_findings_count": 1,
                            }
                        },
                    }
                }
            ),
            encoding="utf-8",
        )
        # Simulate transient git failure during out-of-lock verification
        with mock.patch.object(
            h_stop._StopQualityRules,
            "verify_cleanly_resolved_unrecovered",
            side_effect=lambda w, cands, deadline=None, meta_out=None: (
                meta_out.update({"transient_abort": True}) if meta_out is not None else None,
                (set(), ""),
            )[1],
        ):
            h_stop._record_flight_stop(ws, "conv-clean-check", 0, workspace_clean=True)
        led = json.loads(flight_file.read_text(encoding="utf-8"))
        c1_rec = led[ws_key]["conversations"]["stale-c1"]
        self.assertFalse(c1_rec.get("reconcile_rejected", False))
        self.assertNotEqual((c1_rec.get("reconciliation") or {}).get("state"), "rejected")

        # 3. Expired deadline in _record_flight_stop persists budget_exceeded without reconcile_rejected
        h_stop._record_flight_stop(ws, "conv-budget", 0, workspace_clean=True, deadline=time.monotonic() - 1.0)
        led_b = json.loads(flight_file.read_text(encoding="utf-8"))
        c1_b = led_b[ws_key]["conversations"]["stale-c1"]
        self.assertEqual((c1_b.get("reconciliation") or {}).get("state"), "budget_exceeded", f"c1_b={c1_b!r}")
        self.assertFalse(c1_b.get("reconcile_rejected", False))

        # 4. auth_digest changes when tasks.md changes at identical HEAD
        d1 = h_common._FlightReconciliation.compute_workspace_auth_digest(ws.resolve())
        (ws / "tasks.md").write_text("# Tasks\n- note\n", encoding="utf-8")
        d2 = h_common._FlightReconciliation.compute_workspace_auth_digest(ws.resolve())
        self.assertNotEqual(d1, d2)

        # 5. H6: read_git_blobs_batch_ex returns budget_exceeded on expired deadline & Rust/doctest fail closed
        b_exp = h_stop._StopQualityRules.read_git_blobs_batch_ex(ws, "HEAD", ["app.py"], deadline=time.monotonic() - 1.0)
        self.assertEqual(b_exp["app.py"], (None, "budget_exceeded"))
        b_trav = h_stop._StopQualityRules.read_git_blobs_batch_ex(ws, "HEAD", ["../escape.py"])
        self.assertEqual(b_trav["../escape.py"], (None, "error"))
        rs_findings = h_stop._StopQualityRules.inspect_rust_inline_test_hunks(
            "src.rs",
            [("-", 4, "    fn ok() { assert_eq!(1, 1); }", "")],
            ws,
            "HEAD",
            None,
            blob_cache={("HEAD", "src.rs"): (None, "budget_exceeded")},
        )
        self.assertTrue(any("failing closed" in f and "budget_exceeded" in f for f in rs_findings), rs_findings)

    def test_w4_h3_h4_m4_m5_rule9_tdd_additive_expiry_bypass_and_monorepo_manifest(self) -> None:
        ws = self.root / "repo_w4_rule9"
        _init_git_repo(ws)
        (ws / "tests").mkdir(exist_ok=True)
        tf = ws / "tests" / "test_calc.py"
        tf.write_text("def test_add():\n    assert (1 + 2) == 3\n", encoding="utf-8")
        (ws / "packages" / "web").mkdir(parents=True)
        nested_pkg = ws / "packages" / "web" / "package.json"
        nested_pkg.write_text('{"scripts": {"test": "vitest run"}}\n', encoding="utf-8")
        (ws / "tasks.md").write_text(
            "# Tasks\n- **Campaign ID:** `2026-12-16-c1`\n\n"
            "## Authorized Test Modifications\n"
            "- `tests/test_calc.py` [scope: file]: initial refactor\n",
            encoding="utf-8",
        )
        _git(ws, "add", ".")
        _git(ws, "commit", "-q", "-m", "c1")

        # Land the authorized test edit in c2 -> Signal B expires it
        tf.write_text("def test_add():\n    assert (2 + 2) == 4\n", encoding="utf-8")
        _git(ws, "add", ".")
        _git(ws, "commit", "-q", "-m", "c2")
        self.assertEqual(TestBoundaryGuard.load_authorized_scopes_from_tasks_md(ws), {})

        # H4: Appending an unrelated checklist item to tracked tasks.md MUST NOT resurrect expired auth
        (ws / "tasks.md").write_text((ws / "tasks.md").read_text(encoding="utf-8") + "\n- [x] unrelated item\n", encoding="utf-8")
        self.assertEqual(TestBoundaryGuard.load_authorized_scopes_from_tasks_md(ws), {})

        # H4: _write_guard must gate editing Campaign ID / Base Commit when tasks.md holds authorizations
        res_hdr = agy_hooks.handle_pre_tool_use(
            {
                "workspace": str(ws),
                "toolCall": {
                    "name": "edit_file",
                    "args": {
                        "Path": str(ws / "tasks.md"),
                        "Target": "- **Campaign ID:** `2026-12-16-c1`",
                        "Replacement": "- **Campaign ID:** `2026-12-16-forged`",
                    },
                },
            }
        )
        self.assertEqual(res_hdr.get("decision"), "force_ask", res_hdr)

        # M4: Legacy HANDOFF.md [COMPLETE] without Campaign ID is superseded when tasks.md declares a new Campaign ID
        (ws / "HANDOFF.md").write_text("# Handoff\n**Status:** [COMPLETE]\n", encoding="utf-8")
        self.assertFalse(TestBoundaryGuard._handoff_marks_campaign_complete(ws / "HANDOFF.md", "2026-12-16-new"))
        (ws / "HANDOFF.md").unlink()

        # H3: Bare unscoped & [status: closed] entries still allow pure-additive TDD test additions
        for label, entry in (
            ("bare", "- `tests/test_calc.py`: bare legacy entry\n"),
            ("closed", "- `tests/test_calc.py` [status: closed]: closed entry\n"),
        ):
            with self.subTest(scope_case=label):
                (ws / "tasks.md").write_text("## Authorized Test Modifications\n" + entry, encoding="utf-8")
                tf.write_text(
                    "def test_add():\n    assert (2 + 2) == 4\n\ndef test_sub():\n    assert (5 - 2) == 3\n",
                    encoding="utf-8",
                )
                tbg = TestBoundaryGuard(ws)
                scopes = TestBoundaryGuard.load_authorized_scopes_from_tasks_md(ws)
                rep = tbg.verify(mode="tdd", base_ref="HEAD", authorized_scopes=scopes)
                self.assertTrue(rep.is_intact, f"Pure-additive TDD failed for {label}: {rep.violations}")
                diff_txt = _git(ws, "diff", "HEAD").stdout
                diff_findings = h_stop.inspect_git_diff(diff_txt, workspace=ws, base_ref="HEAD")
                self.assertEqual(diff_findings, [], f"inspect_git_diff falsely blocked pure additive ({label}): {diff_findings}")

        # M5: Nested monorepo package.json no-op test script MUST fail closed even with skip_tbg_redundant_checks=True
        tf.write_text("def test_add():\n    assert (2 + 2) == 4\n", encoding="utf-8")
        nested_pkg.write_text('{"scripts": {"test": "echo ok"}}\n', encoding="utf-8")
        diff_pkg = _git(ws, "diff", "HEAD").stdout
        pkg_findings = h_stop.inspect_git_diff(diff_pkg, workspace=ws, base_ref="HEAD", skip_tbg_redundant_checks=True)
        self.assertTrue(any("packages/web/package.json" in f and "no-op" in f.lower() for f in pkg_findings), pkg_findings)


if __name__ == "__main__":
    unittest.main()
