"""
tests/test_adr0019_w1_scaling_and_stop_gates.py — Hermetic regression suite for ADR-0019 W1
(Paket 1: O(changed) TestBoundaryGuard git cat-file --batch scaling; Paket 2: Stop-gate
chronological verification evidence, Python AST syntax/stub checks, blanket suppressor
detection, and automatic PropertyLedger freshness enforcement).
"""

from __future__ import annotations

import json
import os
import subprocess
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

import hermetic  # noqa: E402, F401
import guard.agy_hooks as agy_hooks  # noqa: E402
from guard.hooks.common import _VerificationCmdSpecs, _classify_verification_command  # noqa: E402
from guard.hooks.stop_gate import _StopQualityRules  # noqa: E402
from guard.property_ledger import PropertyLedger  # noqa: E402
from guard.test_boundary import TestBoundaryGuard  # noqa: E402


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        check=True,
        stdin=subprocess.DEVNULL,
    )
    return proc.stdout


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "adr0019@example.com")
    _git(repo, "config", "user.name", "ADR0019 Tester")
    _git(repo, "config", "core.autocrlf", "false")


def _write_transcript(path: Path, entries: list[dict]) -> Path:
    path.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8")
    return path


class _Adr0019TempCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="adr0019-w1-")
        self.root = Path(self._tmp.name).resolve()
        self.cfg_dir = self.root / "config"
        self.state_dir = self.root / "state"
        self.data_dir = self.root / "data"
        for d in (self.cfg_dir, self.state_dir, self.data_dir):
            d.mkdir(parents=True, exist_ok=True)
        (self.cfg_dir / "GEMINI.md").write_text("# Hermetic Constitution\n", encoding="utf-8")
        self._env_patch = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.root),
                "ANTIGRAVITY_CONFIG_DIR": str(self.cfg_dir),
                "PLUMB_GUARD_STATE_DIR": str(self.state_dir),
                "ANTIGRAVITY_STATE_DIR": str(self.state_dir),
                "PLUMB_GUARD_DATA_DIR": str(self.data_dir),
                "PLUMB_GUARD_NOTIFY": "off",
            },
            clear=False,
        )
        self._env_patch.start()

    def tearDown(self) -> None:
        self._env_patch.stop()
        self._tmp.cleanup()


class TestPaket1TestBoundaryScaling(_Adr0019TempCase):
    def test_large_repo_verify_uses_zero_git_show_and_catches_single_mutation_fast(self) -> None:
        ws = self.root / "large_repo"
        _init_git_repo(ws)
        tests_dir = ws / "tests"
        tests_dir.mkdir()
        total = 2000
        for idx in range(total):
            (tests_dir / f"test_{idx:04d}.py").write_text(
                f"def test_case_{idx}():\n    assert {idx} + 1 == {idx + 1}\n",
                encoding="utf-8",
            )
        _git(ws, "add", ".")
        _git(ws, "commit", "-q", "-m", "initial 2000 tests")

        tbg = TestBoundaryGuard(workspace_dir=ws)
        real_run = subprocess.run
        git_subcmds: list[str] = []

        def spy_run(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd and cmd[0] == "git":
                for tok in cmd[1:]:
                    if tok in ("show", "cat-file", "ls-tree"):
                        git_subcmds.append(tok)
                        break
            return real_run(cmd, *args, **kwargs)

        with mock.patch("guard.test_boundary.subprocess.run", side_effect=spy_run):
            t0 = time.monotonic()
            clean_report = tbg.verify(mode="tdd", base_ref="HEAD")
            elapsed_clean = time.monotonic() - t0

        self.assertTrue(clean_report.is_intact, clean_report.violations)
        self.assertEqual(clean_report.total_files, total)
        self.assertEqual(clean_report.baseline_source, "git:HEAD")
        self.assertNotIn("cat-file", git_subcmds, f"Unchanged repo should fetch 0 blobs: {git_subcmds}")
        self.assertLessEqual(git_subcmds.count("show"), 1, f"Only optional tasks.md show allowed: {git_subcmds}")
        self.assertLess(elapsed_clean, 10.0, f"Expected fast verification, got {elapsed_clean:.2f}s")

        # Mutate 1 of 2000 test files (expected value flip) -> caught via ONE cat-file --batch call
        git_subcmds.clear()
        target = tests_dir / "test_0042.py"
        target.write_text("def test_case_42():\n    assert 42 + 1 == 999\n", encoding="utf-8")
        with mock.patch("guard.test_boundary.subprocess.run", side_effect=spy_run):
            t1 = time.monotonic()
            mut_report = tbg.verify(mode="tdd", base_ref="HEAD")
            elapsed_mut = time.monotonic() - t1

        self.assertFalse(mut_report.is_intact)
        self.assertEqual(mut_report.modified, ["tests/test_0042.py"])
        self.assertEqual(mut_report.total_files, total)
        self.assertEqual(git_subcmds.count("cat-file"), 1, git_subcmds)
        self.assertLess(elapsed_mut, 10.0, f"Expected fast mutation check, got {elapsed_mut:.2f}s")

    def test_assume_unchanged_crlf_unicode_symlinks_deletes_renames_and_fail_closed(self) -> None:
        ws = self.root / "edge_repo"
        _init_git_repo(ws)
        tests_dir = ws / "tests"
        tests_dir.mkdir()
        uni_name = "test_özel_çğş dosya.py"
        uni_src = "def test_u():\n    assert 1 == 1\n"
        t_uni = tests_dir / uni_name
        t_crlf = tests_dir / "test_crlf.py"
        t_assume = tests_dir / "test_assume.py"
        t_ren = tests_dir / "test_rename_me.py"
        t_uni.write_text(uni_src, encoding="utf-8")
        t_crlf.write_bytes(b"def test_c():\n    assert 2 == 2\n")
        t_assume.write_text("def test_a():\n    assert 10 == 10\n", encoding="utf-8")
        t_ren.write_text("def test_r():\n    assert 3 == 3\n", encoding="utf-8")
        if os.name != "nt":
            os.symlink("test_assume.py", tests_dir / "test_link.py")
        _git(ws, "add", ".")
        _git(ws, "commit", "-q", "-m", "base")

        tbg = TestBoundaryGuard(workspace_dir=ws)

        # Direct baseline_from_git_ref verifies exact content + digest on non-ASCII space path and skips symlink
        hashes, contents = tbg.baseline_from_git_ref("HEAD")
        expected_digest, _ = TestBoundaryGuard._normalize_text_and_hash(uni_src.encode("utf-8"))
        self.assertEqual(hashes.get(f"tests/{uni_name}"), expected_digest)
        self.assertEqual(contents.get(f"tests/{uni_name}"), uni_src)
        if os.name != "nt":
            self.assertNotIn("tests/test_link.py", hashes)

        # Pure TDD append-only extension -> intact & extended
        t_uni.write_text(uni_src + "\ndef test_u2():\n    assert 2 == 2\n", encoding="utf-8")
        rep_ext = tbg.verify(mode="tdd", base_ref="HEAD")
        self.assertTrue(rep_ext.is_intact, rep_ext.violations)
        self.assertIn(f"tests/{uni_name}", rep_ext.extended)
        t_uni.write_text(uni_src, encoding="utf-8")

        # CRLF-only change -> intact after normalization
        t_crlf.write_bytes(b"def test_c():\r\n    assert 2 == 2\r\n")
        rep_crlf = tbg.verify(mode="tdd", base_ref="HEAD")
        self.assertTrue(rep_crlf.is_intact, rep_crlf.violations)
        t_crlf.write_bytes(b"def test_c():\n    assert 2 == 2\n")

        # Deleted test file -> caught; authorized rename preserving body -> intact
        t_ren.unlink()
        rep_del = tbg.verify(mode="tdd", base_ref="HEAD")
        self.assertFalse(rep_del.is_intact)
        self.assertIn("tests/test_rename_me.py", rep_del.deleted)
        (tests_dir / "test_renamed_ok.py").write_text("def test_r():\n    assert 3 == 3\n", encoding="utf-8")
        rep_ren = tbg.verify(mode="tdd", base_ref="HEAD", authorized_modifications={"tests/test_rename_me.py"})
        self.assertTrue(rep_ren.is_intact, rep_ren.violations)
        (tests_dir / "test_renamed_ok.py").unlink()
        t_ren.write_text("def test_r():\n    assert 3 == 3\n", encoding="utf-8")

        # `git update-index --assume-unchanged` MUST NOT hide a real test mutation
        _git(ws, "update-index", "--assume-unchanged", "tests/test_assume.py")
        t_assume.write_text("def test_a():\n    assert 10 == 99\n", encoding="utf-8")
        rep_assume = tbg.verify(mode="tdd", base_ref="HEAD")
        self.assertFalse(rep_assume.is_intact)
        self.assertIn("tests/test_assume.py", rep_assume.modified)

        # Invalid refs (`--flag` injection & missing ref) and truncated cat-file stream -> fail closed
        for bad_ref in ("--all", "nonexistent-ref-xyz"):
            rep_bad = tbg.verify(mode="tdd", base_ref=bad_ref)
            self.assertFalse(rep_bad.is_intact)
            self.assertTrue(any("BASELINE UNAVAILABLE" in v for v in rep_bad.violations), rep_bad.violations)

        fake_proc = subprocess.CompletedProcess(
            args=["git", "cat-file", "--batch"], returncode=0, stdout=b"0" * 40 + b" blob 10\nabc", stderr=b""
        )
        with mock.patch("guard.test_boundary.subprocess.run", return_value=fake_proc):
            with self.assertRaises(subprocess.CalledProcessError):
                tbg._read_git_blobs_batch([("tests/test_a.py", "0" * 40)])


class TestPaket2StopVerificationAndCorrectnessGates(_Adr0019TempCase):
    def _make_py_repo(self, name: str, *, with_tests: bool = True) -> Path:
        ws = self.root / name
        _init_git_repo(ws)
        (ws / "src").mkdir()
        (ws / "src" / "calc.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
        if with_tests:
            (ws / "tests").mkdir()
            (ws / "tests" / "test_calc.py").write_text(
                "import unittest\nfrom src.calc import add\n\n"
                "class CalcTests(unittest.TestCase):\n"
                "    def test_add(self):\n"
                "        self.assertEqual(add(2, 3), 5)\n",
                encoding="utf-8",
            )
        _git(ws, "add", ".")
        _git(ws, "commit", "-q", "-m", "initial")
        return ws

    def test_command_classifier_windows_runners_and_bypass_rejection(self) -> None:
        # Positive controls
        for cmd, expected in (
            ("pytest -q", "full"),
            ("pytest.exe -q", "full"),
            ("python3 -m unittest discover -s tests", "full"),
            ("python3 -m py_compile src/calc.py", "syntax_only"),
            ("python3 -m compileall src/", "syntax_only"),
            ("python3 -m py_compile a.py && pytest", "full"),
            ("set -o pipefail && pytest | tail -n 20", "full"),
            ("just test", "full"),
            ("flutter test", "full"),
            ("dart analyze", "full"),
            ("bundle exec rspec", "full"),
            ("npm run test:unit", "full"),
            ("npm.cmd test", "full"),
            ("./scripts/test.sh", "full"),
            (r".\scripts\test.ps1", "full"),
            ("bash scripts/test.sh", "full"),
            ("node scripts/verify.mjs", "full"),
            ("python3 scripts/verify_invariants.py --all", "full"),
            ("plumb-guard verify-invariants --all", "full"),
            ("plumb-guard test-boundary verify --mode tdd", "full"),
        ):
            with self.subTest(pos=cmd):
                self.assertEqual(_classify_verification_command(cmd, strict_evidence=True), expected)

        # Negative / bypass controls (must all return "")
        for bad_cmd in (
            "git status",
            "npm ci",
            "plumb-guard status",
            "plumb-guard test-boundary ledger-status --allow-missing",
            "true # ; pytest",
            'echo "$(true); pytest"',
            "! pytest",
            "pytest | tail -n 20",
            "pytest; echo ok",
            "pytest\n:",
            "pytest &",
            "pytest || true",
            "pytest || /bin/true",
            "pytest || (exit 0)",
            "true || pytest",
            "if false; then\npytest\nfi",
            "pytest --version",
            "pytest --collect-only",
            "cargo test --no-run",
            "bash -n ./scripts/test.sh",
            "python3 -m py_compile",
        ):
            with self.subTest(neg=bad_cmd):
                self.assertEqual(_classify_verification_command(bad_cmd, strict_evidence=True), "")

        self.assertFalse(_VerificationCmdSpecs.has_failure_masking('pytest -k "a || true"'))
        self.assertTrue(_VerificationCmdSpecs.has_failure_masking("pytest || true"))

    def test_chronological_verification_evidence_blocks_and_allows_accurately(self) -> None:
        ws = self._make_py_repo("repo_ver", with_tests=True)
        src_file = ws / "src" / "calc.py"
        src_file.write_text("def add(a: int, b: int) -> int:\n    return a + b + 0\n", encoding="utf-8")

        # 1. Namespaced `default_api:edit_file` with NO verification -> BLOCKS & records in_progress_blocked
        agy_hooks._record_flight_pre_write({"conversationId": "conv-ver-none"}, ws, "edit_file", str(src_file))
        tx_none = _write_transcript(
            self.root / "tx_none.jsonl",
            [
                {"type": "USER_INPUT", "content": "Update add"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "default_api:edit_file", "args": json.dumps({"Path": str(src_file)})}]},
                {"type": "TOOL_RESULT", "tool_name": "default_api:edit_file", "status": "DONE", "content": "Made 1 replacement"},
            ],
        )
        res_none = agy_hooks.handle_stop(
            {"conversationId": "conv-ver-none", "workspacePaths": [str(ws)], "transcriptPath": str(tx_none)}
        )
        self.assertEqual(res_none.get("decision"), "continue", res_none)
        self.assertIn("Missing post-edit verification evidence", res_none.get("reason", ""))
        flight_data = json.loads((self.state_dir / "flight_recorder.json").read_text(encoding="utf-8"))
        ws_flight = flight_data[str(ws.resolve())]["conversations"]["conv-ver-none"]
        self.assertEqual(ws_flight["status"], "in_progress_blocked")

        # 2. Stale green (test ran BEFORE code edit) -> BLOCKS
        tx_stale = _write_transcript(
            self.root / "tx_stale.jsonl",
            [
                {"type": "USER_INPUT", "content": "Update add"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "default_api:run_command", "args": {"CommandLine": "pytest"}}]},
                {"type": "TOOL_RESULT", "tool_name": "default_api:run_command", "status": "DONE", "content": "Command exited with code 0.\n1 passed"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": str(src_file)}}]},
                {"type": "TOOL_RESULT", "tool_name": "edit_file", "status": "DONE", "content": "ok"},
            ],
        )
        res_stale = agy_hooks.handle_stop(
            {"conversationId": "conv-ver-stale", "workspacePaths": [str(ws)], "transcriptPath": str(tx_stale)}
        )
        self.assertEqual(res_stale.get("decision"), "continue", res_stale)
        self.assertIn("Missing post-edit verification evidence", res_stale.get("reason", ""))

        # 3. Failing test (`exit 1`), masked `pytest || true`, structured `exitCode: False`, and `exitCode: 1` with spoofed stdout -> ALL BLOCK
        for cid, cmd, res_entry in (
            ("conv-ver-fail", "pytest", {"status": "DONE", "content": "Command exited with code 1.\n1 failed"}),
            ("conv-ver-mask", "pytest || true", {"status": "DONE", "content": "Command exited with code 0."}),
            ("conv-ver-bool", "pytest", {"status": "DONE", "exitCode": False, "content": "ok"}),
            (
                "conv-ver-veto",
                "pytest",
                {"status": "DONE", "exitCode": 1, "content": "Command exited with code 0\nAssertionError"},
            ),
        ):
            with self.subTest(cid=cid):
                tx_p = _write_transcript(
                    self.root / f"{cid}.jsonl",
                    [
                        {"type": "USER_INPUT", "content": "Update add"},
                        {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": str(src_file)}}]},
                        {"type": "TOOL_RESULT", "tool_name": "edit_file", "status": "DONE", "content": "ok"},
                        {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": cmd}}]},
                        {"type": "TOOL_RESULT", "tool_name": "run_command", **res_entry},
                    ],
                )
                r = agy_hooks.handle_stop({"conversationId": cid, "workspacePaths": [str(ws)], "transcriptPath": str(tx_p)})
                self.assertEqual(r.get("decision"), "continue", r)
                self.assertIn("Missing post-edit verification evidence", r.get("reason", ""))

        # 4. Structured `exitCode: 0` without prose -> PASSES
        tx_s0 = _write_transcript(
            self.root / "tx_s0.jsonl",
            [
                {"type": "USER_INPUT", "content": "Update add"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": "src/calc.py"}}]},
                {"type": "TOOL_RESULT", "tool_name": "edit_file", "status": "DONE", "content": "ok"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest"}}]},
                {"type": "TOOL_RESULT", "tool_name": "run_command", "status": "DONE", "exitCode": 0, "content": "1 passed"},
            ],
        )
        self.assertEqual(
            agy_hooks.handle_stop({"conversationId": "conv-ver-s0", "workspacePaths": [str(ws)], "transcriptPath": str(tx_s0)}),
            {},
        )

        # 5. Parallel out-of-order tool_call_id correlation (c2 pytest fails, c1 echo passes -> BLOCKS)
        tx_ooo = _write_transcript(
            self.root / "tx_ooo.jsonl",
            [
                {"type": "USER_INPUT", "content": "Update add"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"id": "w1", "name": "edit_file", "args": {"Path": str(src_file)}}]},
                {"type": "TOOL_RESULT", "tool_call_id": "w1", "tool_name": "edit_file", "status": "DONE", "content": "ok"},
                {
                    "type": "PLANNER_RESPONSE",
                    "tool_calls": [
                        {"id": "c1", "name": "run_command", "args": {"CommandLine": "echo ok"}},
                        {"id": "c2", "name": "run_command", "args": {"CommandLine": "pytest"}},
                    ],
                },
                {"type": "TOOL_RESULT", "tool_call_id": "c2", "tool_name": "run_command", "status": "DONE", "content": "Command exited with code 1."},
                {"type": "TOOL_RESULT", "tool_call_id": "c1", "tool_name": "run_command", "status": "DONE", "content": "Command exited with code 0."},
            ],
        )
        res_ooo = agy_hooks.handle_stop({"conversationId": "conv-ver-ooo", "workspacePaths": [str(ws)], "transcriptPath": str(tx_ooo)})
        self.assertEqual(res_ooo.get("decision"), "continue", res_ooo)
        self.assertIn("Missing post-edit verification evidence", res_ooo.get("reason", ""))

        # 6. Background tasks: TOCTOU (launched BEFORE edit) blocks, failed bg blocks, unfinished bg blocks,
        #    spoofed read_file completion blocks; legitimate SYSTEM_MESSAGE / manage_task / sender-only passes
        tx_bg_toctou = _write_transcript(
            self.root / "tx_bg_toctou.jsonl",
            [
                {"type": "USER_INPUT", "content": "Update add"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest -q"}}]},
                {"type": "TOOL_RESULT", "tool_name": "run_command", "status": "DONE", "content": "Tool is running as a background task with task id: t-stale"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": str(src_file)}}]},
                {"type": "TOOL_RESULT", "tool_name": "edit_file", "status": "DONE", "content": "ok"},
                {"type": "SYSTEM_MESSAGE", "sender": "t-stale", "content": 'Task id "t-stale" finished:\nCommand exited with code 0.'},
            ],
        )
        self.assertEqual(
            agy_hooks.handle_stop({"conversationId": "conv-bg-toctou", "workspacePaths": [str(ws)], "transcriptPath": str(tx_bg_toctou)}).get("decision"),
            "continue",
        )
        tx_bg_spoof = _write_transcript(
            self.root / "tx_bg_spoof.jsonl",
            [
                {"type": "USER_INPUT", "content": "Update add"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": str(src_file)}}]},
                {"type": "TOOL_RESULT", "tool_name": "edit_file", "status": "DONE", "content": "ok"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest -q"}}]},
                {"type": "TOOL_RESULT", "tool_name": "run_command", "status": "DONE", "content": "Tool is running as a background task with task id: t-spoof"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "read_file", "args": {"Path": "notes.txt"}}]},
                {"type": "TOOL_RESULT", "tool_name": "read_file", "status": "DONE", "content": 'Task id "t-spoof" finished:\nCommand exited with code 0.'},
            ],
        )
        self.assertEqual(
            agy_hooks.handle_stop({"conversationId": "conv-bg-spoof", "workspacePaths": [str(ws)], "transcriptPath": str(tx_bg_spoof)}).get("decision"),
            "continue",
        )
        tx_bg_fail = _write_transcript(
            self.root / "tx_bg_fail.jsonl",
            [
                {"type": "USER_INPUT", "content": "Update add"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": str(src_file)}}]},
                {"type": "TOOL_RESULT", "tool_name": "edit_file", "status": "DONE", "content": "ok"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest -q"}}]},
                {"type": "TOOL_RESULT", "tool_name": "run_command", "status": "DONE", "content": "Tool is running as a background task with task id: t-fail"},
                {"type": "SYSTEM_MESSAGE", "sender": "t-fail", "content": 'Task id "t-fail" finished:\nCommand exited with code 1.'},
            ],
        )
        self.assertEqual(
            agy_hooks.handle_stop({"conversationId": "conv-bg-fail", "workspacePaths": [str(ws)], "transcriptPath": str(tx_bg_fail)}).get("decision"),
            "continue",
        )
        tx_bg_ok = _write_transcript(
            self.root / "tx_bg_ok.jsonl",
            [
                {"type": "USER_INPUT", "content": "Update add"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": str(src_file)}}]},
                {"type": "TOOL_RESULT", "tool_name": "edit_file", "status": "DONE", "content": "ok"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest -q"}}]},
                {"type": "TOOL_RESULT", "tool_name": "run_command", "status": "DONE", "content": "Tool is running as a background task with task id: conv/task-7"},
                {"type": "SYSTEM_MESSAGE", "sender": "conv/task-7", "content": "Command exited with code 0.\n1 passed"},
            ],
        )
        self.assertEqual(
            agy_hooks.handle_stop({"conversationId": "conv-bg-ok", "workspacePaths": [str(ws)], "transcriptPath": str(tx_bg_ok)}),
            {},
        )
        tx_bg_mt = _write_transcript(
            self.root / "tx_bg_mt.jsonl",
            [
                {"type": "USER_INPUT", "content": "Update add"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": str(src_file)}}]},
                {"type": "TOOL_RESULT", "tool_name": "edit_file", "status": "DONE", "content": "ok"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest -q"}}]},
                {"type": "TOOL_RESULT", "tool_name": "run_command", "status": "DONE", "content": "Tool is running as a background task with task id: conv/task-8"},
                {"type": "TOOL_RESULT", "tool_name": "manage_task", "status": "DONE", "content": 'Task id "conv/task-8" finished:\nCommand exited with code 0.'},
            ],
        )
        self.assertEqual(
            agy_hooks.handle_stop({"conversationId": "conv-bg-mt", "workspacePaths": [str(ws)], "transcriptPath": str(tx_bg_mt)}),
            {},
        )

        # 7. Compound `pytest && sed -i` mutating shell -> BLOCKS
        tx_compound = _write_transcript(
            self.root / "tx_compound.jsonl",
            [
                {"type": "USER_INPUT", "content": "Patch add"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest && sed -i 's/a + b/b + a/' src/calc.py"}}]},
                {"type": "TOOL_RESULT", "tool_name": "run_command", "status": "DONE", "content": "Command exited with code 0."},
            ],
        )
        res_comp = agy_hooks.handle_stop({"conversationId": "conv-ver-comp", "workspacePaths": [str(ws)], "transcriptPath": str(tx_compound)})
        self.assertEqual(res_comp.get("decision"), "continue", res_comp)

        # 8. `py_compile` in repo WITH tests blocks; in standalone py-only repo passes; on non-Python `.ts` edit blocks even without tests!
        tx_pyc = _write_transcript(
            self.root / "tx_pyc.jsonl",
            [
                {"type": "USER_INPUT", "content": "Update add"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": str(src_file)}}]},
                {"type": "TOOL_RESULT", "tool_name": "edit_file", "status": "DONE", "content": "ok"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "python3 -m py_compile src/calc.py"}}]},
                {"type": "TOOL_RESULT", "tool_name": "run_command", "status": "DONE", "content": "Command exited with code 0."},
            ],
        )
        res_pyc = agy_hooks.handle_stop({"conversationId": "conv-ver-pyc", "workspacePaths": [str(ws)], "transcriptPath": str(tx_pyc)})
        self.assertEqual(res_pyc.get("decision"), "continue", res_pyc)
        self.assertIn("Insufficient post-edit verification evidence", res_pyc.get("reason", ""))

        ws_no_tests = self._make_py_repo("repo_no_tests", with_tests=False)
        tx_pyc_ok = _write_transcript(
            self.root / "tx_pyc_ok.jsonl",
            [
                {"type": "USER_INPUT", "content": "Update add"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": str(ws_no_tests / "src" / "calc.py")}}]},
                {"type": "TOOL_RESULT", "tool_name": "edit_file", "status": "DONE", "content": "ok"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "python3 -m py_compile src/calc.py"}}]},
                {"type": "TOOL_RESULT", "tool_name": "run_command", "status": "DONE", "content": "Command exited with code 0."},
            ],
        )
        self.assertEqual(
            agy_hooks.handle_stop({"conversationId": "conv-ver-pyc-ok", "workspacePaths": [str(ws_no_tests)], "transcriptPath": str(tx_pyc_ok)}),
            {},
        )
        tx_ts_pyc = _write_transcript(
            self.root / "tx_ts_pyc.jsonl",
            [
                {"type": "USER_INPUT", "content": "Update ts"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "write_file", "args": {"Path": str(ws_no_tests / "src" / "app.ts")}}]},
                {"type": "TOOL_RESULT", "tool_name": "write_file", "status": "DONE", "content": "ok"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "python3 -m py_compile src/calc.py"}}]},
                {"type": "TOOL_RESULT", "tool_name": "run_command", "status": "DONE", "content": "Command exited with code 0."},
            ],
        )
        res_ts_pyc = agy_hooks.handle_stop({"conversationId": "conv-ver-ts-pyc", "workspacePaths": [str(ws_no_tests)], "transcriptPath": str(tx_ts_pyc)})
        self.assertEqual(res_ts_pyc.get("decision"), "continue", res_ts_pyc)
        self.assertIn("non-Python source files", res_ts_pyc.get("reason", ""))

        # 9. Multi-turn isolation, PLANNER_RESPONSE-only write flush, deferrable question, out-of-ws scratch,
        #    Windows file:// URI containment, explicit diffText & no-workspace branches
        tx_multi = _write_transcript(
            self.root / "tx_multi.jsonl",
            [
                {"type": "USER_INPUT", "content": "Turn 1 edit"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": str(src_file)}}]},
                {"type": "TOOL_RESULT", "tool_name": "edit_file", "status": "DONE", "content": "ok"},
                {"type": "USER_INPUT", "content": "Turn 2 docs only"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "write_file", "args": {"Path": str(ws / "README.md")}}]},
                {"type": "TOOL_RESULT", "tool_name": "write_file", "status": "DONE", "content": "ok"},
            ],
        )
        self.assertEqual(
            agy_hooks.handle_stop({"conversationId": "conv-ver-multi", "workspacePaths": [str(ws)], "transcriptPath": str(tx_multi)}),
            {},
        )
        tx_unpaired = _write_transcript(
            self.root / "tx_unpaired.jsonl",
            [
                {"type": "USER_INPUT", "content": "Edit without result row"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": str(src_file)}}]},
            ],
        )
        self.assertEqual(
            agy_hooks.handle_stop({"conversationId": "conv-ver-unpaired", "transcriptPath": str(tx_unpaired)}).get("decision"),
            "continue",
        )
        self.assertEqual(
            agy_hooks.handle_stop(
                {"conversationId": "conv-ver-difftext", "workspacePaths": [str(ws)], "diffText": "", "transcriptPath": str(tx_none)}
            ).get("decision"),
            "continue",
        )
        self.assertEqual(
            agy_hooks.handle_stop(
                {
                    "conversationId": "conv-ver-q",
                    "workspacePaths": [str(ws)],
                    "transcriptPath": str(tx_none),
                    "lastAssistantMessage": "Should `add` clamp overflows?",
                }
            ),
            {},
        )
        win_ws = [Path("C:/work/repo")]
        self.assertEqual(_StopQualityRules.is_workspace_source_code_target("file:///C:/work/repo/src/a.py", win_ws), (True, False))
        self.assertEqual(_StopQualityRules.is_workspace_source_code_target("file:///C:/outside/other.py", win_ws), (False, False))
        self.assertEqual(_StopQualityRules.is_workspace_source_code_target(r"C:\work\repo\src\a.ts", win_ws), (True, True))

    def test_python_ast_syntax_stubs_suppressors_and_non_git_workspace(self) -> None:
        ws = self._make_py_repo("repo_ast", with_tests=True)

        # 1. Malformed Python syntax in git workspace + invalid raw UTF-8 byte in comment -> BLOCKS
        (ws / "src" / "calc.py").write_text("def add(a, b:\n    return a + b\n", encoding="utf-8")
        res_syn = agy_hooks.handle_stop({"conversationId": "conv-py-syn", "workspacePaths": [str(ws)]})
        self.assertEqual(res_syn.get("decision"), "continue", res_syn)
        self.assertIn("Malformed Python syntax", res_syn.get("reason", ""))

        (ws / "src" / "calc.py").write_bytes(b"# bad utf8 \xff\ndef add(a, b):\n    return a + b\n")
        res_utf8 = agy_hooks.handle_stop({"conversationId": "conv-py-utf8", "workspacePaths": [str(ws)]})
        self.assertEqual(res_utf8.get("decision"), "continue", res_utf8)
        self.assertIn("Malformed Python syntax", res_utf8.get("reason", ""))

        # 2. Concrete sync + async + docstring NotImplementedError stubs -> BLOCKS
        (ws / "src" / "calc.py").write_text(
            "def add(a: int, b: int) -> int:\n    return a + b\n\n"
            "async def discount(total: int) -> int:\n    '''Pending.'''\n    raise NotImplementedError('later')\n",
            encoding="utf-8",
        )
        res_stub = agy_hooks.handle_stop({"conversationId": "conv-py-stub", "workspacePaths": [str(ws)]})
        self.assertEqual(res_stub.get("decision"), "continue", res_stub)
        self.assertIn("Unimplemented production stub", res_stub.get("reason", ""))

        # 3. Split negative controls: ABC alone, @abstractmethod alone, Protocol, @overload, conditional raise, .pyi, dunder -> PASS
        (ws / "src" / "calc.py").write_text(
            "from abc import ABC, abstractmethod\n"
            "from typing import Protocol, overload\n\n"
            "class BaseOnly(ABC):\n"
            "    def compute(self, x: int) -> int:\n"
            "        raise NotImplementedError\n\n"
            "class DecOnly:\n"
            "    @abstractmethod\n"
            "    def run(self) -> None:\n"
            "        raise NotImplementedError\n\n"
            "class Proto(Protocol):\n"
            "    def ping(self) -> None:\n"
            "        raise NotImplementedError\n\n"
            "@overload\n"
            "def fmt(x: int) -> str:\n"
            "    raise NotImplementedError\n\n"
            "def fmt(x: object) -> str:\n"
            "    if x is None:\n"
            "        raise NotImplementedError('null unsupported')\n"
            "    return str(x)\n\n"
            "class Money:\n"
            "    def __eq__(self, other: object) -> bool:\n"
            "        return NotImplemented\n",
            encoding="utf-8",
        )
        (ws / "src" / "stubs.pyi").write_text("def api(x: int) -> int:\n    raise NotImplementedError\n", encoding="utf-8")
        self.assertEqual(agy_hooks.handle_stop({"conversationId": "conv-py-neg-ok", "workspacePaths": [str(ws)]}), {})

        # 4. Diff-only new .py file (workspace=None) catches syntax + stub; partial hunk doesn't falsely fail
        new_bad_py = "diff --git a/src/new.py b/src/new.py\n--- /dev/null\n+++ b/src/new.py\n@@ -0,0 +1,2 @@\n+def f(:\n+    pass\n"
        self.assertTrue(any("Malformed Python syntax" in x for x in agy_hooks.inspect_git_diff(new_bad_py)))
        partial_py = "diff --git a/src/old.py b/src/old.py\n--- a/src/old.py\n+++ b/src/old.py\n@@ -10,1 +10,1 @@\n+    return 1\n"
        self.assertEqual(agy_hooks.inspect_git_diff(partial_py), [])

        # 5. Non-Python stubs, inline-comment bypass attempts, and blanket suppressors -> BLOCK
        for rel, body, expected in (
            ("src/lib.rs", 'pub fn calc() -> i32 {\n    todo!("finish")\n}\n', "Unimplemented production stub"),
            ("src/u.rs", "pub fn u() {\n    unimplemented!()\n}\n", "Unimplemented production stub"),
            ("src/p.rs", "pub fn p(slot: &mut i32) {\n    *slot = todo!();\n}\n", "Unimplemented production stub"),
            ("src/a.ts", "/* ok */ throw new NotImplementedError();\n", "Unimplemented production stub"),
            ("src/b.ts", 'throw new Error("TODO later");\n', "Unimplemented production stub"),
            ("src/k.kt", 'fun f() = TODO("later")\n', "Unimplemented production stub"),
            ("src/api.ts", "// @ts-nocheck\nexport const x = 1;\n", "Blanket compiler/linter suppressor"),
            ("src/ig.ts", "// @ts-ignore\nexport const x = 1;\n", "Blanket compiler/linter suppressor"),
            ("src/ui.ts", "/* eslint-disable */\nexport const y = 2;\n", "Blanket compiler/linter suppressor"),
            ("src/u2.ts", "// eslint-disable-next-line -- temp\nexport const y = 2;\n", "Blanket compiler/linter suppressor"),
            ("src/u3.ts", "export const y = 2; // eslint-disable-line\n", "Blanket compiler/linter suppressor"),
            ("src/mod.rs", "#![allow(warnings, dead_code)]\npub fn ok() -> i32 { 1 }\n", "Blanket compiler/linter suppressor"),
            ("src/typed.py", "# mypy: ignore-errors\ndef f(x):\n    return x\n", "Blanket compiler/linter suppressor"),
            ("src/clean.py", "x = 1  # noqa\n", "Blanket compiler/linter suppressor"),
            ("src/c9.ts", "/* ok */ if (process.env.VITEST) { return 0; }\n", "Test-runner detection"),
        ):
            with self.subTest(rel=rel):
                diff_text = f"diff --git a/{rel} b/{rel}\n--- /dev/null\n+++ b/{rel}\n@@ -0,0 +1,3 @@\n" + "".join(
                    f"+{ln}\n" for ln in body.splitlines()
                )
                findings = agy_hooks.inspect_git_diff(diff_text)
                self.assertTrue(any(expected in f for f in findings), f"{rel}: {findings}")

        # 6. Justified targeted suppressions and commented stubs -> PASS
        clean_diff = (
            "diff --git a/src/ok.py b/src/ok.py\n--- /dev/null\n+++ b/src/ok.py\n@@ -0,0 +1,5 @@\n"
            "+# TODO: ticket 42\n+import os  # noqa: E402\n+x = 1  # type: ignore[assignment]\n+def ok() -> int:\n+    return x\n"
            "diff --git a/src/ok.ts b/src/ok.ts\n--- /dev/null\n+++ b/src/ok.ts\n@@ -0,0 +1,3 @@\n"
            "+// eslint-disable-next-line no-console\n+// throw new NotImplementedError()\n+export const z = 1;\n"
            "diff --git a/src/ok.rs b/src/ok.rs\n--- /dev/null\n+++ b/src/ok.rs\n@@ -0,0 +1,2 @@\n"
            "+// todo!() in comment\n+pub fn ok() -> i32 { 1 }\n"
        )
        self.assertEqual(agy_hooks.inspect_git_diff(clean_diff), [])

        # 7. Non-git workspace covers Python stub, blanket suppressor, non-Py stub, and clean file
        ng_ws = self.root / "non_git_ws"
        (ng_ws / "src").mkdir(parents=True)
        (ng_ws / "src" / "stub.py").write_text("def wip():\n    raise NotImplementedError\n", encoding="utf-8")
        (ng_ws / "src" / "sup.ts").write_text("// @ts-nocheck\nexport const a = 1;\n", encoding="utf-8")
        (ng_ws / "src" / "rs_stub.rs").write_text("pub fn f() { unimplemented!() }\n", encoding="utf-8")
        for rel in ("src/stub.py", "src/sup.ts", "src/rs_stub.rs"):
            agy_hooks._record_flight_pre_write({"conversationId": "conv-ng-1"}, ng_ws, "write_file", str(ng_ws / rel))
        res_ng = agy_hooks.handle_stop({"conversationId": "conv-ng-1", "workspacePaths": [str(ng_ws)]})
        self.assertEqual(res_ng.get("decision"), "continue", res_ng)
        reason_ng = res_ng.get("reason", "")
        self.assertIn("Unimplemented production stub", reason_ng)
        self.assertIn("Blanket compiler/linter suppressor", reason_ng)

        # 8. Large (> 256 KiB) JSON files (e.g. manifest.json / package-lock.json) validate up to 16 MiB instead of false-blocking
        big_json = ws / "large-lock.json"
        big_json.write_text(json.dumps({"pad": "x" * 320_000}), encoding="utf-8")
        big_diff = "diff --git a/large-lock.json b/large-lock.json\n--- /dev/null\n+++ b/large-lock.json\n@@ -0,0 +1,1 @@\n+{}\n"
        self.assertEqual(agy_hooks.inspect_git_diff(big_diff, workspace=ws), [])
        big_json.write_text('{"pad": "' + ("x" * 320_000), encoding="utf-8")
        bad_big = agy_hooks.inspect_git_diff(big_diff, workspace=ws)
        self.assertTrue(any("Malformed JSON syntax" in f for f in bad_big), bad_big)
        big_json.unlink()

    def test_automatic_property_ledger_freshness_symlink_deletion_and_states(self) -> None:
        import shlex

        ws = self._make_py_repo("repo_ledger", with_tests=True)
        (ws / "verify" / "red").mkdir(parents=True)
        (ws / "verify" / "red" / "add-commutes.txt").write_text("FAIL add(2,3) != add(3,2)\n", encoding="utf-8")

        ledger = PropertyLedger(ws)
        ledger.add_row(
            row_id="add-commutes",
            kind="invariant",
            prop="Addition is commutative for integers",
            covers_raw="src/calc.py",
            command=f"{shlex.quote(sys.executable)} -m unittest discover -s tests -q",
            level="sampled",
        )
        outcomes = ledger.run_rows(row_id="add-commutes")
        self.assertTrue(outcomes[0].passed, outcomes[0])
        synced_ok, sync_msg, _ = ledger.sync_row(row_id="add-commutes", note="initial green")
        self.assertTrue(synced_ok, sync_msg)
        _git(ws, "add", ".")
        _git(ws, "commit", "-q", "-m", "add property ledger")

        # 1. Clean holds ledger -> PASSES
        self.assertEqual(agy_hooks.handle_stop({"conversationId": "conv-led-ok", "workspacePaths": [str(ws)]}), {})

        # 2. Edit covered source file -> stale -> BLOCKS (both normal & diffText paths)
        (ws / "src" / "calc.py").write_text("def add(a: int, b: int) -> int:\n    return b + a\n", encoding="utf-8")
        res_stale = agy_hooks.handle_stop({"conversationId": "conv-led-stale", "workspacePaths": [str(ws)]})
        self.assertEqual(res_stale.get("decision"), "continue", res_stale)
        self.assertIn("Property ledger violation", res_stale.get("reason", ""))
        self.assertIn("stale", res_stale.get("reason", ""))
        res_dt = agy_hooks.handle_stop(
            {"conversationId": "conv-led-dt", "workspacePaths": [str(ws)], "diffText": "diff --git a/README.md b/README.md\n+++ b/README.md\n+hi\n"}
        )
        self.assertEqual(res_dt.get("decision"), "continue", res_dt)
        self.assertIn("Property ledger violation", res_dt.get("reason", ""))

        # 3. Re-run & sync -> PASSES
        self.assertTrue(ledger.run_rows(row_id="add-commutes")[0].passed)
        self.assertTrue(ledger.sync_row(row_id="add-commutes", note="resynced")[0])
        self.assertEqual(agy_hooks.handle_stop({"conversationId": "conv-led-ok2", "workspacePaths": [str(ws)]}), {})

        # 4. Waived-only ledger -> PASSES; header-only empty ledger -> BLOCKS ("unverified rows")
        ledger_file = ws / "verify" / "ledger.tsv"
        saved_ledger = ledger_file.read_text(encoding="utf-8")
        ledger_file.write_text(saved_ledger.splitlines()[0] + "\n", encoding="utf-8")
        res_empty = agy_hooks.handle_stop({"conversationId": "conv-led-empty", "workspacePaths": [str(ws)]})
        self.assertEqual(res_empty.get("decision"), "continue", res_empty)
        self.assertIn("unverified rows", res_empty.get("reason", ""))

        # 5. Deleting git-tracked verify/ledger.tsv -> BLOCKS (fail closed)
        ledger_file.unlink()
        res_del = agy_hooks.handle_stop({"conversationId": "conv-led-del", "workspacePaths": [str(ws)]})
        self.assertEqual(res_del.get("decision"), "continue", res_del)
        self.assertIn("git-tracked `verify/ledger.tsv` was deleted", res_del.get("reason", ""))

        # 6. Dangling symlink at verify/ledger.tsv -> BLOCKS (fail closed)
        if os.name != "nt":
            os.symlink("/nonexistent/target.tsv", ledger_file)
            res_sym = agy_hooks.handle_stop({"conversationId": "conv-led-sym", "workspacePaths": [str(ws)]})
            self.assertEqual(res_sym.get("decision"), "continue", res_sym)
            self.assertIn("Property ledger error", res_sym.get("reason", ""))
            ledger_file.unlink()

        # 7. Corrupt ledger -> BLOCKS; mocked RuntimeError -> fails closed
        ledger_file.write_text("corrupt\tcolumns\n", encoding="utf-8")
        res_corrupt = agy_hooks.handle_stop({"conversationId": "conv-led-corrupt", "workspacePaths": [str(ws)]})
        self.assertEqual(res_corrupt.get("decision"), "continue", res_corrupt)
        self.assertIn("Property ledger error", res_corrupt.get("reason", ""))

        ledger_file.write_text(saved_ledger, encoding="utf-8")
        with mock.patch("guard.property_ledger.PropertyLedger.status_report", side_effect=RuntimeError("boom")):
            res_err = agy_hooks.handle_stop({"conversationId": "conv-led-err", "workspacePaths": [str(ws)]})
            self.assertEqual(res_err.get("decision"), "continue", res_err)
            self.assertIn("Property ledger verification failed", res_err.get("reason", ""))


if __name__ == "__main__":
    unittest.main()
