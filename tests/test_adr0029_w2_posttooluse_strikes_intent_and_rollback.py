#!/usr/bin/env python3
"""
ADR-0029 Window 2 regression tests covering:
- AC-3 / F-07 / A1: Narrow 5th PostToolUse hook (hooks.json, agy_hooks, install.py, meta_audit.py),
  toolCall.id lifecycle correlation, Stop consumption, and PreToolUse/Stop parity on the 5 Plumbwork
  read-only audit/guard CLIs.
- AC-3 / F-06: Turn-scoped Stop circuit-breaker strikes (Turn 1 trip never silences Turn 2
  independent defects) and visible diagnostic/operator reporting on unexpected Stop exceptions.
- AC-4 / F-08: Bilingual (TR/EN) negation-aware PreInvocation intent pre-classifier and short
  explicit `Audit this` / `Full audit` exemption from MIN_PROMPT_CHARS = 15.
- AC-4 / F-12: Exact pre-install partial OS lock capture and transactional try/finally restoration
  in install.py (including failures in release_runtime_state / capture_rollback_state / unlock).
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
for _p in (str(TESTS_DIR), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import hermetic  # noqa: F401
import guard.agy_hooks as agy_hooks
from guard.hooks import _shell_guard, post_tool_use, pre_invocation, stop_gate


def _force_rmtree(root: Path) -> None:
    if not root.exists():
        return
    for dirpath, dirnames, filenames in os.walk(root, topdown=True):
        try:
            os.chmod(dirpath, 0o700)
        except OSError:
            pass
        for name in filenames:
            try:
                os.chmod(os.path.join(dirpath, name), 0o600)
            except OSError:
                pass
    shutil.rmtree(root, ignore_errors=True)


def _git(ws: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(ws), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
        stdin=subprocess.DEVNULL,
    )


def _init_git_repo(ws: Path, files: dict[str, str]) -> Path:
    ws.mkdir(parents=True, exist_ok=True)
    _git(ws, "init", "-q")
    _git(ws, "config", "user.email", "test@example.com")
    _git(ws, "config", "user.name", "Test User")
    for rel, content in files.items():
        fp = ws / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(content, encoding="utf-8")
    _git(ws, "add", "-A")
    _git(ws, "commit", "-qm", "initial")
    return ws


def _injected_text(res: dict) -> str:
    steps = res.get("injectSteps") or []
    return "\n".join(
        str(st.get("systemMessage", {}).get("systemMessage", ""))
        for st in steps
        if isinstance(st, dict)
    )


class TestW2PostToolUseAndShellParity(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = Path(tempfile.mkdtemp(prefix="plumb_w2_ptu_"))
        self.addCleanup(_force_rmtree, self._tmp_dir)
        self.cfg_dir = self._tmp_dir / "cfg"
        self.state_dir = self._tmp_dir / "state"
        self.data_dir = self._tmp_dir / "data"
        for d in (self.cfg_dir, self.state_dir, self.data_dir):
            d.mkdir(parents=True, exist_ok=True)
        self._env = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self._tmp_dir),
                "ANTIGRAVITY_CONFIG_DIR": str(self.cfg_dir),
                "PLUMB_GUARD_STATE_DIR": str(self.state_dir),
                "ANTIGRAVITY_STATE_DIR": str(self.state_dir),
                "PLUMB_GUARD_DATA_DIR": str(self.data_dir),
            },
            clear=False,
        )
        self._env.start()
        self.addCleanup(self._env.stop)

    def test_hooks_json_installer_meta_audit_and_lazy_isolation_for_fifth_post_tool_use_hook(self) -> None:
        import install
        from scripts.meta_audit import MetaAuditEngine

        hooks_py = REPO_ROOT / "guard" / "agy_hooks.py"
        raw_bytes = hooks_py.read_bytes()
        self.assertLessEqual(len(raw_bytes), 32_768, f"agy_hooks.py exceeded 32 KiB: {len(raw_bytes)}")
        max_line = max((len(ln) for ln in raw_bytes.decode("utf-8").splitlines()), default=0)
        self.assertLessEqual(max_line, 160, f"agy_hooks.py exceeded 160 chars/line: {max_line}")

        repo_hooks = json.loads((REPO_ROOT / "hooks.json").read_text(encoding="utf-8"))
        gate = repo_hooks["harness-gate"]
        self.assertEqual(set(gate.keys()), {"PreInvocation", "PreToolUse", "PostToolUse", "Stop"})
        post_entry = gate["PostToolUse"][0]
        self.assertEqual(post_entry["matcher"], agy_hooks.POST_TOOL_USE_MATCHER)
        self.assertEqual(post_entry["hooks"][0]["timeout"], 5)
        self.assertIn("post-tool-use", post_entry["hooks"][0]["command"])

        post_tools = set(agy_hooks.POST_TOOL_USE_MATCHER_TOOLS)
        self.assertEqual(post_tools, set(agy_hooks.COMMAND_TOOL_NAMES | agy_hooks.WRITE_TOOL_NAMES))
        for forbidden in ("read_file", "view_file", "grep_search", "list_dir", "find_by_name", "search_web", "*", ".*"):
            self.assertNotIn(forbidden, post_tools)

        inst_cfg = self._tmp_dir / "inst_hooks_cfg"
        inst_cfg.mkdir()
        inst = install.Installer(inst_cfg, mode="copy")
        with mock.patch.object(inst, "log"):
            self.assertTrue(inst.install_hooks())
        inst_hooks = json.loads((inst_cfg / "hooks.json").read_text(encoding="utf-8"))
        self.assertIn("PostToolUse", inst_hooks["harness-gate"])
        self.assertEqual(inst_hooks["harness-gate"]["PostToolUse"][0]["matcher"], agy_hooks.POST_TOOL_USE_MATCHER)
        self.assertEqual(inst_hooks["harness-gate"]["PostToolUse"][0]["hooks"][0]["timeout"], 5)

        # Lazy import isolation: dispatching post-tool-use must not load pre_invocation or stop_gate
        cp = subprocess.run(
            [
                sys.executable,
                "-c",
                "import json, sys, guard.agy_hooks as h; "
                "res = h.dispatch_hook('post-tool-use', {'toolCall': {'id': 'ro1', 'name': 'read_file', 'args': {'Path': 'README.md'}}}); "
                "print(json.dumps({'res': res, 'mods': sorted(m for m in sys.modules if m.startswith('guard.hooks.'))}))",
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        parsed = json.loads(cp.stdout.strip().splitlines()[-1])
        self.assertEqual(parsed["res"], {})
        self.assertEqual(parsed["mods"], ["guard.hooks.common", "guard.hooks.post_tool_use"])

        # MetaAudit Pass 2 flags read-only tool in POST_TOOL_USE_MATCHER_TOOLS or matcher drift as CRITICAL
        bad_repo = self._tmp_dir / "bad_post_repo"
        (bad_repo / "guard").mkdir(parents=True)
        (bad_repo / "guard.py").write_text("# stub\n", encoding="utf-8")
        (bad_repo / "guard" / "agy_hooks.py").write_text(
            'PRE_TOOL_USE_MATCHER_TOOLS = ("run_command", "write_file")\n'
            'POST_TOOL_USE_MATCHER_TOOLS = ("run_command", "read_file")\n',
            encoding="utf-8",
        )
        (bad_repo / "hooks.json").write_text(
            json.dumps(
                {
                    "upstream-watchdog": {"SessionStart": [{"type": "command", "command": "python3 guard.py"}]},
                    "harness-gate": {
                        "PreInvocation": [{"type": "command", "command": "python3 guard.py"}],
                        "PreToolUse": [{"matcher": "run_command|write_file", "hooks": [{"type": "command", "command": "python3 guard.py"}]}],
                        "PostToolUse": [{"matcher": "run_command", "hooks": [{"type": "command", "command": "python3 guard.py"}]}],
                        "Stop": [{"type": "command", "command": "python3 guard.py"}],
                    },
                }
            ),
            encoding="utf-8",
        )
        eng = MetaAuditEngine(repo_root=bad_repo)
        eng.pass2_cross_references()
        crits = [f for f in eng.findings if f.severity == "CRITICAL"]
        self.assertTrue(any("exclude read-only/wildcard tools" in f.message for f in crits), crits)
        self.assertTrue(any("POST_TOOL_USE_MATCHER_TOOLS" in f.message for f in crits), crits)

    def test_post_tool_use_correlates_tool_call_id_and_feeds_stop_verification_gate(self) -> None:
        ws = _init_git_repo(
            self._tmp_dir / "ws_post_corr",
            {
                "src/app.py": "def add(a, b):\n    return a + b\n",
                "tests/test_app.py": "import unittest\nfrom src.app import add\n\nclass T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(1, 2), 3)\n",
            },
        )
        conv = "conv-post-corr"
        app_path = str(ws / "src" / "app.py")

        # 1. PreToolUse plans write with toolCall.id -> PostToolUse confirms execution -> Stop without transcript requires post-edit verify
        pre_res = agy_hooks.handle_pre_tool_use(
            {
                "conversationId": conv,
                "workspacePaths": [str(ws)],
                "toolCall": {"id": "call_w1", "name": "write_file", "args": {"Path": app_path, "Content": "def add(a, b):\n    return a + b\n"}},
            }
        )
        self.assertEqual(pre_res.get("decision"), "allow")
        (ws / "src" / "app.py").write_text("def add(a, b):\n    return int(a) + int(b)\n", encoding="utf-8")
        post_w = agy_hooks.handle_post_tool_use(
            {
                "conversationId": conv,
                "workspacePaths": [str(ws)],
                "stepIdx": 2,
                "toolCall": {"id": "call_w1", "name": "write_file", "args": {"Path": app_path}},
            }
        )
        self.assertEqual(post_w, {})

        status_missing, finds_missing = stop_gate._StopQualityRules.evaluate_transcript_verification_evidence(
            {"conversationId": conv, "workspacePaths": [str(ws)]},
            [ws],
            ["src/app.py"],
        )
        self.assertEqual(status_missing, "insufficient_evidence", finds_missing)

        # 2. Daemon verify command must NEVER count as passed
        agy_hooks.handle_post_tool_use(
            {
                "conversationId": conv,
                "workspacePaths": [str(ws)],
                "stepIdx": 3,
                "toolCall": {
                    "id": "call_bg1",
                    "name": "run_command",
                    "args": {"CommandLine": "python3 -m unittest discover -s tests", "IsDaemon": True},
                },
            }
        )
        status_bg, _ = stop_gate._StopQualityRules.evaluate_transcript_verification_evidence(
            {"conversationId": conv, "workspacePaths": [str(ws)]},
            [ws],
            ["src/app.py"],
        )
        self.assertEqual(status_bg, "insufficient_evidence")

        # 3. Clean verification pass recorded via PostToolUse verifies the edit even when transcript > 2 MiB truncated
        agy_hooks.handle_post_tool_use(
            {
                "conversationId": conv,
                "workspacePaths": [str(ws)],
                "stepIdx": 4,
                "exitCode": 0,
                "toolCall": {
                    "id": "call_v1",
                    "name": "run_command",
                    "args": {"CommandLine": "python3 -m unittest discover -s tests"},
                },
            }
        )
        big_tx = self._tmp_dir / "big_trunc.jsonl"
        filler = "x" * 60_000
        with big_tx.open("w", encoding="utf-8") as fh:
            fh.write(json.dumps({"type": "USER_INPUT", "content": "Update add"}) + "\n")
            for idx in range(42):
                fh.write(json.dumps({"type": "GENERIC", "content": f"chunk {idx} {filler}"}) + "\n")
        status_ok, finds_ok = stop_gate._StopQualityRules.evaluate_transcript_verification_evidence(
            {"conversationId": conv, "workspacePaths": [str(ws)], "transcriptPath": str(big_tx)},
            [ws],
            ["src/app.py"],
        )
        self.assertEqual(status_ok, "verified", finds_ok)
        self.assertEqual(finds_ok, [])

        # 4. Subsequent failing test recorded via PostToolUse invalidates earlier pass!
        agy_hooks.handle_post_tool_use(
            {
                "conversationId": conv,
                "workspacePaths": [str(ws)],
                "stepIdx": 5,
                "error": "exit status 1",
                "toolCall": {
                    "id": "call_v2",
                    "name": "run_command",
                    "args": {"CommandLine": "python3 -m unittest discover -s tests"},
                },
            }
        )
        status_fail, finds_fail = stop_gate._StopQualityRules.evaluate_transcript_verification_evidence(
            {"conversationId": conv, "workspacePaths": [str(ws)], "transcriptPath": str(big_tx)},
            [ws],
            ["src/app.py"],
        )
        self.assertEqual(status_fail, "failed", finds_fail)
        self.assertTrue(finds_fail)

        # Verify flight_recorder.json persisted exact toolCall.id correlation
        ledger = json.loads((self.state_dir / "flight_recorder.json").read_text(encoding="utf-8"))
        conv_rec = ledger[str(ws.resolve())]["conversations"][conv]
        self.assertTrue(conv_rec["tool_calls"]["call_w1"]["executed"])
        self.assertEqual(conv_rec["tool_calls"]["call_w1"]["outcome"], "ok")
        self.assertEqual(conv_rec["tool_calls"]["call_v1"]["outcome"], "passed")
        self.assertEqual(conv_rec["tool_calls"]["call_v2"]["outcome"], "failed")

    def test_pretooluse_and_stop_agree_on_five_plumbwork_readonly_audit_clis(self) -> None:
        ro_plumbwork_cmds = (
            "python3 scripts/meta_audit.py --all --strict",
            "python3 scripts/verify_invariants.py --all",
            "plumb-guard code-map audit-bundle",
            "plumb-guard self-audit --strict --json",
            "plumb-guard test-boundary verify --mode tdd",
        )
        for cmd in ro_plumbwork_cmds:
            with self.subTest(readonly_cmd=cmd):
                self.assertFalse(
                    _shell_guard._FlightShellClassifier.should_record_flight_write(cmd, workspace=REPO_ROOT),
                    f"PreToolUse should classify read-only Plumbwork CLI as non-write: {cmd}",
                )
                self.assertFalse(
                    stop_gate._StopQualityRules.is_mutating_shell_command(cmd),
                    f"Stop should classify read-only Plumbwork CLI as non-mutating: {cmd}",
                )
                self.assertTrue(
                    _shell_guard._FlightShellClassifier.is_strictly_readonly(
                        cmd, allow_python_exec=False, workspace=REPO_ROOT
                    ),
                    f"Stop read-only turn classifier should agree on Plumbwork CLI: {cmd}",
                )
                # Executing PreToolUse inside Plumbwork checkout must NOT create an in_flight write record
                res = agy_hooks.handle_pre_tool_use(
                    {
                        "conversationId": "conv-ro-parity",
                        "workspacePaths": [str(REPO_ROOT)],
                        "toolCall": {"id": f"ro_{abs(hash(cmd))}", "name": "run_command", "args": {"CommandLine": cmd}},
                    }
                )
                self.assertEqual(res.get("decision"), "allow", res)

        flight_file = self.state_dir / "flight_recorder.json"
        if flight_file.exists():
            data = json.loads(flight_file.read_text(encoding="utf-8"))
            self.assertNotIn(str(REPO_ROOT.resolve()), data)

        # Negative / fail-closed controls: mutating flags, trace, or non-harness checkout scripts MUST remain potential writes
        mutating_cmds = (
            "plumb-guard code-map audit-bundle --out /tmp/bundle.json",
            "plumb-guard code-map trace app.py",
            "plumb-guard test-boundary snapshot",
            "python3 scripts/verify_invariants.py --all --authorize tests/test_a.py",
            "plumb-guard self-audit --strict > report.txt",
            "python3 scripts/custom_untrusted.py --all",
        )
        for mcmd in mutating_cmds:
            with self.subTest(mutating_cmd=mcmd):
                self.assertTrue(
                    _shell_guard._FlightShellClassifier.should_record_flight_write(mcmd),
                    f"Expected fail-closed write classification for: {mcmd}",
                )
        self.assertTrue(
            stop_gate._StopQualityRules.is_mutating_shell_command(
                "plumb-guard code-map audit-bundle --out /tmp/bundle.json"
            )
        )
        non_harness_ws = self._tmp_dir / "untrusted_repo"
        non_harness_ws.mkdir()
        self.assertTrue(
            _shell_guard._FlightShellClassifier.should_record_flight_write(
                "python3 scripts/meta_audit.py --all --strict",
                workspace=non_harness_ws,
            ),
            "Non-harness repo must fail closed on scripts/meta_audit.py",
        )


class TestW2TurnScopedStopStrikesAndExceptionVisibility(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = Path(tempfile.mkdtemp(prefix="plumb_w2_stop_"))
        self.addCleanup(_force_rmtree, self._tmp_dir)
        self.state_dir = self._tmp_dir / "state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self._env = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self._tmp_dir),
                "PLUMB_GUARD_STATE_DIR": str(self.state_dir),
                "ANTIGRAVITY_STATE_DIR": str(self.state_dir),
            },
            clear=False,
        )
        self._env.start()
        self.addCleanup(self._env.stop)

    def test_turn1_tripped_breaker_does_not_silence_turn2_independent_error(self) -> None:
        ws = _init_git_repo(
            self._tmp_dir / "ws_turns",
            {"a.py": "x = 1\n", "b.py": "y = 2\n"},
        )
        conv = "conv-f06-turns"
        notifications: list[tuple] = []

        def _fake_notify(self_n, title, message, severity=None, key="", record_audit=True):
            notifications.append((title, message, key))
            return True

        with mock.patch("guard.notifier.GuardNotifier.notify", _fake_notify):
            # Turn 1: syntax error in a.py fails 3 times and trips Turn 1 circuit breaker
            (ws / "a.py").write_text("def broken(:\n", encoding="utf-8")
            agy_hooks._record_flight_pre_write({"conversationId": conv, "cwd": str(ws)}, ws, "edit_file", str(ws / "a.py"))
            for ex_num, cont in ((0, False), (1, True), (2, True)):
                with contextlib.redirect_stderr(io.StringIO()):
                    res = agy_hooks.handle_stop(
                        {
                            "conversationId": conv,
                            "workspacePaths": [str(ws)],
                            "executionNum": ex_num,
                            "continuationActive": cont,
                        }
                    )
                if ex_num < 2:
                    self.assertEqual(res.get("decision"), "continue", (ex_num, res))
                    self.assertIn("a.py", res.get("reason", ""))
                else:
                    self.assertEqual(res, {}, res)
            self.assertEqual(len(notifications), 1)

            # Repeating Turn 1's exact unfixed finding (even on executionNum=0) stays frozen (no infinite nag)
            with mock.patch.object(agy_hooks, "atomic_write_json", wraps=agy_hooks.atomic_write_json) as spy_w:
                res_same = agy_hooks.handle_stop(
                    {
                        "conversationId": conv,
                        "workspacePaths": [str(ws)],
                        "executionNum": 0,
                        "continuationActive": False,
                    }
                )
            self.assertEqual(res_same, {})
            strike_writes = [c for c in spy_w.call_args_list if "hook_strikes.json" in str(c.args[0])]
            self.assertEqual(strike_writes, [])

            # Turn 2 (executionNum=0): independent syntax error in b.py MUST NOT be silenced!
            (ws / "a.py").write_text("x = 1\n", encoding="utf-8")
            (ws / "b.py").write_text("def also_broken(:\n", encoding="utf-8")
            res_t2_1 = agy_hooks.handle_stop(
                {
                    "conversationId": conv,
                    "workspacePaths": [str(ws)],
                    "executionNum": 0,
                    "continuationActive": False,
                }
            )
            self.assertEqual(res_t2_1.get("decision"), "continue", res_t2_1)
            self.assertIn("b.py", res_t2_1.get("reason", ""))
            self.assertIn("Strike 1/2", res_t2_1.get("reason", ""))

            strikes_rec = json.loads((self.state_dir / "hook_strikes.json").read_text(encoding="utf-8"))[conv]
            self.assertEqual(strikes_rec.get("turn_epoch"), 1)
            self.assertFalse(strikes_rec.get("tripped", False))

            # Turn 2 still trips independently after 3 strikes on b.py and emits a new operator alert
            res_t2_2 = agy_hooks.handle_stop(
                {
                    "conversationId": conv,
                    "workspacePaths": [str(ws)],
                    "executionNum": 1,
                    "continuationActive": True,
                }
            )
            self.assertEqual(res_t2_2.get("decision"), "continue", res_t2_2)
            with contextlib.redirect_stderr(io.StringIO()):
                res_t2_3 = agy_hooks.handle_stop(
                    {
                        "conversationId": conv,
                        "workspacePaths": [str(ws)],
                        "executionNum": 2,
                        "continuationActive": True,
                    }
                )
            self.assertEqual(res_t2_3, {}, res_t2_3)
            self.assertEqual(len(notifications), 2, notifications)

    def test_unexpected_stop_exception_surfaces_visible_warning_then_yields_on_retry(self) -> None:
        notified: list[tuple] = []

        def _fake_notify(self_n, title, message, severity=None, key="", record_audit=True):
            notified.append((title, message, key))
            return True

        with (
            mock.patch.object(agy_hooks, "handle_stop", side_effect=RuntimeError("unexpected parser crash")),
            mock.patch("guard.notifier.GuardNotifier.notify", _fake_notify),
        ):
            # executionNum=0: surfaces visible diagnostic continue + stderr + operator notification
            out0, err0 = io.StringIO(), io.StringIO()
            with (
                mock.patch("sys.stdin", io.StringIO(json.dumps({"conversationId": "conv-stop-err", "executionNum": 0}))),
                mock.patch("sys.stdout", out0),
                mock.patch("sys.stderr", err0),
            ):
                rc0 = agy_hooks.main(["stop"])
            self.assertEqual(rc0, 0)
            resp0 = json.loads(out0.getvalue())
            self.assertEqual(resp0.get("decision"), "continue", resp0)
            self.assertIn("RuntimeError", resp0.get("reason", ""))
            self.assertIn("unexpected parser crash", resp0.get("reason", ""))
            self.assertIn("unexpected parser crash", err0.getvalue())
            self.assertEqual(len(notified), 1)

            # executionNum=1: yields {} so a deterministic runtime crash never loops infinitely
            out1, err1 = io.StringIO(), io.StringIO()
            with (
                mock.patch("sys.stdin", io.StringIO(json.dumps({"conversationId": "conv-stop-err", "executionNum": 1}))),
                mock.patch("sys.stdout", out1),
                mock.patch("sys.stderr", err1),
            ):
                rc1 = agy_hooks.main(["stop"])
            self.assertEqual(rc1, 0)
            self.assertEqual(json.loads(out1.getvalue()), {})
            self.assertIn("unexpected parser crash", err1.getvalue())


class TestW2NegationAwarePreInvocationAndShortAudit(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = Path(tempfile.mkdtemp(prefix="plumb_w2_pi_"))
        self.addCleanup(_force_rmtree, self._tmp_dir)
        self.cfg_dir = self._tmp_dir / "cfg"
        self.state_dir = self._tmp_dir / "state"
        for d in (self.cfg_dir, self.state_dir):
            d.mkdir(parents=True, exist_ok=True)
        self._env = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self._tmp_dir),
                "ANTIGRAVITY_CONFIG_DIR": str(self.cfg_dir),
                "PLUMB_GUARD_STATE_DIR": str(self.state_dir),
                "ANTIGRAVITY_STATE_DIR": str(self.state_dir),
            },
            clear=False,
        )
        self._env.start()
        self.addCleanup(self._env.stop)

    def test_bilingual_negation_and_readonly_constraints_suppress_contradictory_hints(self) -> None:
        # Mixed C + Rust workspace to also verify workspace-domain rustify hints are suppressed on no-edit/negation prompts
        mixed_ws = self._tmp_dir / "mixed_rust_c"
        (mixed_ws / "src").mkdir(parents=True)
        (mixed_ws / "Cargo.toml").write_text('[package]\nname = "demo"\n', encoding="utf-8")
        (mixed_ws / "src" / "legacy.c").write_text("int f(void) { return 1; }\n", encoding="utf-8")

        suppressed_cases = (
            ("tr_no_rustify", "Sadece analiz yap. Bu projeyi Rust'a taşıma, hiçbir dosyaya dokunma.", str(mixed_ws)),
            ("tr_no_create_app", "Yeni bir uygulama oluşturma.", None),
            ("tr_no_subagent_meta", "Hiçbir alt ajanı çağırma. Sadece bu metindeki meta-auditor rolünü açıkla.", None),
            ("tr_explain_meta_only", "Sadece bu metindeki meta-auditor rolünü açıkla.", None),
            ("en_no_rustify", "Do not port this project to Rust; only explain the architecture.", str(mixed_ws)),
            ("en_no_subagents", "Don't invoke any subagents. Just explain what spec-consistency-auditor checks.", None),
            ("en_no_touch_files", "Read-only analysis only. Never touch any files or refactor the service.", None),
        )
        for idx, (lbl, prompt, ws_path) in enumerate(suppressed_cases):
            with self.subTest(case=lbl, prompt=prompt):
                payload = {"conversationId": f"conv-neg-{idx}", "prompt": prompt}
                if ws_path:
                    payload["workspace"] = ws_path
                res = agy_hooks.handle_pre_invocation(payload)
                self.assertEqual(res, {}, f"Contradictory hint emitted for `{prompt}`: {res}")

        # Positive controls MUST continue routing accurately
        positive_cases = (
            ("tr_pos_rustify", "Bu projeyi Rust'a taşı.", "`rustify`"),
            ("tr_pos_harness", "Yeni bir uygulama oluştur.", "`harness`"),
            ("en_pos_contrast_refactor", "Don't rewrite the UI, refactor the backend service module.", "`refactoring`"),
            ("en_pos_without_clause", "Refactor the image-generator queue worker without changing public outputs.", "`refactoring`"),
            ("en_pos_meta_auditor", "Run meta-auditor on this harness checkout.", "meta-auditor"),
        )
        for idx, (lbl, prompt, expected_token) in enumerate(positive_cases):
            with self.subTest(case=lbl, prompt=prompt):
                res = agy_hooks.handle_pre_invocation({"conversationId": f"conv-pos-{idx}", "prompt": prompt})
                txt = _injected_text(res)
                self.assertIn(expected_token, txt, f"Missing `{expected_token}` for `{prompt}`: {res}")

    def test_short_explicit_audit_phrases_bypass_min_prompt_chars_without_loosening_noise(self) -> None:
        for idx, phrase in enumerate(("Audit this", "Full audit", "audit this.", "/audit")):
            with self.subTest(phrase=phrase):
                res = agy_hooks.handle_pre_invocation({"conversationId": f"conv-aud-{idx}", "prompt": phrase})
                txt = _injected_text(res)
                self.assertIn("`audit`", txt, f"Expected audit skill hint for `{phrase}`: {res}")

        for idx, neg_short in enumerate(("Don't audit this", "audit", "hi", "devam et")):
            with self.subTest(neg_short=neg_short):
                res = agy_hooks.handle_pre_invocation({"conversationId": f"conv-aud-neg-{idx}", "prompt": neg_short})
                self.assertEqual(res, {}, f"Unexpected hint for `{neg_short}`: {res}")


@unittest.skipIf(os.name == "nt", "POSIX chmod partial-lock verification")
class TestW2InstallerPartialLockRollback(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = Path(tempfile.mkdtemp(prefix="plumb_w2_inst_"))
        self.addCleanup(_force_rmtree, self._tmp_dir)
        self.target_dir = self._tmp_dir / "cfg"
        self.state_dir = self._tmp_dir / "state"
        self.data_dir = self._tmp_dir / "data"
        for d in (self.target_dir, self.state_dir, self.data_dir):
            d.mkdir(parents=True, exist_ok=True)
        self._env = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self._tmp_dir),
                "ANTIGRAVITY_CONFIG_DIR": str(self.target_dir),
                "PLUMB_GUARD_STATE_DIR": str(self.state_dir),
                "ANTIGRAVITY_STATE_DIR": str(self.state_dir),
                "PLUMB_GUARD_DATA_DIR": str(self.data_dir),
            },
            clear=False,
        )
        self._env.start()
        self.addCleanup(self._env.stop)

    def _seed_partially_locked_target(self) -> tuple[Path, Path, Path, Path]:
        rules_dir = self.target_dir / "rules"
        rules_dir.mkdir(parents=True, exist_ok=True)
        hooks_f = self.target_dir / "hooks.json"
        rule_f = rules_dir / "plumbwork-constitution.md"
        design_f = self.target_dir / "DESIGN.md"
        legacy_f = self.target_dir / "GEMINI.md"

        hooks_f.write_text("{broken-json", encoding="utf-8")
        rule_f.write_text("# Constitution\n", encoding="utf-8")
        design_f.write_text("# Design\n", encoding="utf-8")
        legacy_f.write_text("# Legacy\n", encoding="utf-8")

        # Partial lock: hooks.json, rules/plumbwork-constitution.md, and legacy GEMINI.md are locked; DESIGN.md is writable
        os.chmod(hooks_f, 0o444)
        os.chmod(rule_f, 0o444)
        os.chmod(legacy_f, 0o444)
        os.chmod(design_f, 0o644)
        return hooks_f, rule_f, design_f, legacy_f

    def test_failed_install_restores_exact_partial_lock_state(self) -> None:
        import install

        hooks_f, rule_f, design_f, legacy_f = self._seed_partially_locked_target()
        reg = install.EnvironmentRegistry()
        env = reg.get_environment("antigravity")
        self.assertFalse(reg.is_locked("antigravity").get("antigravity", False))

        lock_state = install.capture_pre_install_lock_state(reg, env, self.target_dir, [legacy_f])
        self.assertFalse(lock_state["was_locked"])
        self.assertTrue(lock_state["has_locked_parts"])

        # Corrupt hooks.json causes install.main() to abort & roll back mid-install
        with (
            mock.patch.object(install, "request_approval", return_value=True),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            rc = install.main(["--flat-skills"])
        self.assertEqual(rc, 1)

        # Exact initial partial lock state MUST be restored (protected files locked, writable file still writable)
        self.assertFalse(os.access(hooks_f, os.W_OK), "hooks.json must be re-locked after failed install rollback")
        self.assertFalse(os.access(rule_f, os.W_OK), "rules/plumbwork-constitution.md must be re-locked after rollback")
        self.assertFalse(os.access(legacy_f, os.W_OK), "legacy GEMINI.md must be re-locked after rollback")
        self.assertTrue(os.access(design_f, os.W_OK), "originally writable DESIGN.md must remain writable")
        self.assertEqual(hooks_f.read_text(encoding="utf-8"), "{broken-json")

    def test_exception_in_release_runtime_state_after_unlock_still_restores_partial_locks(self) -> None:
        import install

        hooks_f, rule_f, design_f, legacy_f = self._seed_partially_locked_target()
        with (
            mock.patch.object(install, "request_approval", return_value=True),
            mock.patch.object(install, "release_runtime_state", side_effect=RuntimeError("simulated runtime fault")),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            with self.assertRaisesRegex(RuntimeError, "simulated runtime fault"):
                install.main(["--flat-skills"])

        self.assertFalse(os.access(hooks_f, os.W_OK), "hooks.json must be restored even when release_runtime_state fails")
        self.assertFalse(os.access(rule_f, os.W_OK), "rule file must be restored even when release_runtime_state fails")
        self.assertFalse(os.access(legacy_f, os.W_OK), "legacy file must be restored even when release_runtime_state fails")
        self.assertTrue(os.access(design_f, os.W_OK), "originally writable DESIGN.md must remain writable")

    def test_w4_m2_monitored_policy_restore_and_legacy_unlock_failure(self) -> None:
        import install
        from guard import doctor

        hooks_f, rule_f, design_f, legacy_f = self._seed_partially_locked_target()
        reg = install.EnvironmentRegistry()
        env = reg.get_environment("antigravity")
        env.policy = "monitored"
        # Lock every existing governance path (including rules/ dir and DESIGN.md) so was_locked=True under monitored policy
        os.chmod(design_f, 0o444)
        os.chmod(self.target_dir / "rules", 0o555)
        try:
            lock_state = install.capture_pre_install_lock_state(reg, env, self.target_dir, [legacy_f])
            self.assertTrue(lock_state["was_locked"])
            os.chmod(self.target_dir / "rules", 0o755)
            os.chmod(hooks_f, 0o644)
            os.chmod(rule_f, 0o644)
            os.chmod(design_f, 0o644)
            os.chmod(legacy_f, 0o644)
            ok_r, _msg_r = install.restore_pre_install_lock_state(reg, lock_state, self.target_dir)
            self.assertTrue(ok_r)
            self.assertFalse(os.access(hooks_f, os.W_OK), "monitored fallback must restore hooks.json lock")
            self.assertFalse(os.access(legacy_f, os.W_OK), "monitored fallback must restore legacy lock")
        finally:
            if sys.platform == "darwin":  # restore applies `chflags uchg`, which makes the chmod cleanup below fail with EPERM
                subprocess.run(["chflags", "-R", "nouchg", str(self.target_dir)], check=False)
            os.chmod(self.target_dir / "rules", 0o755)
            os.chmod(design_f, 0o644)
            os.chmod(rule_f, 0o644)
            os.chmod(legacy_f, 0o444)

        # Legacy unlock failure must abort install with rc=1
        os.chmod(hooks_f, 0o444)
        adapter_cls = type(install.EnvironmentRegistry().os_adapter)
        orig_unlock = adapter_cls.unlock

        def _fail_legacy(self_adp, path_obj, recursive=False):
            if not isinstance(path_obj, (list, tuple)) and Path(path_obj).name == "GEMINI.md":
                return False, "denied legacy unlock"
            return orig_unlock(self_adp, path_obj, recursive=recursive)

        with (
            mock.patch.object(install, "request_approval", return_value=True),
            mock.patch.object(adapter_cls, "unlock", autospec=True, side_effect=_fail_legacy),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            rc_fail = install.main(["--flat-skills"])
        self.assertEqual(rc_fail, 1)

        # Doctor flags missing PostToolUse on legacy 4-hook hooks.json
        doc_cfg = self._tmp_dir / "doc_cfg"
        doc_cfg.mkdir(parents=True, exist_ok=True)
        (doc_cfg / "hooks.json").write_text(
            json.dumps(
                {
                    "harness-gate": {
                        "PreInvocation": [{"command": "python3 guard/agy_hooks.py pre-invocation"}],
                        "PreToolUse": [{"command": "python3 guard/agy_hooks.py pre-tool-use", "matcher": "write_file"}],
                        "Stop": [{"command": "python3 guard/agy_hooks.py stop"}],
                    }
                }
            ),
            encoding="utf-8",
        )
        warns: list[str] = []
        infos: list[str] = []
        doctor._check_hooks_and_runtime_state(doc_cfg, warns, infos)
        self.assertTrue(any("PostToolUse" in i for i in infos + warns), f"Expected PostToolUse notice: {warns} {infos}")


class TestW4AdversarialRemediationSeamChecks(unittest.TestCase):
    """W4 adversarial falsification regressions across PostToolUse, ShellGuard, PreInvocation, and Stop."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="agy-adr0029-w4-w2-")
        self.root = Path(self._tmp.name).resolve()
        self.state_dir = self.root / "state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self._env = mock.patch.dict(os.environ, {"PLUMB_GUARD_STATE_DIR": str(self.state_dir)}, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)
        self.addCleanup(self._tmp.cleanup)

    def test_w4_h1_h2_h11_posttooluse_wire_explicit_exit_scoping_and_sibling_preservation(self) -> None:
        ws_a = self.root / "ws_a"
        ws_b = self.root / "ws_b"
        ws_a.mkdir()
        ws_b.mkdir()
        (ws_a / "app.py").write_text("x = 1\n", encoding="utf-8")
        (ws_b / "app.py").write_text("x = 1\n", encoding="utf-8")

        # H11: SOURCE_CODE_EXTS parity between PostToolUse and Stop
        self.assertEqual(post_tool_use._PostToolTracker.SOURCE_CODE_EXTS, stop_gate._StopQualityRules.SOURCE_CODE_WRITE_EXTS)
        for ext in (".dart", ".vue", ".svelte", ".sol", ".mts", ".cts", ".qml"):
            self.assertIn(ext, post_tool_use._PostToolTracker.SOURCE_CODE_EXTS)

        # H1: Omitted exitCode -> unknown (never passed); string "1" -> failed
        o_miss = post_tool_use._PostToolTracker.extract_outcome({"toolCall": {"id": "v1", "name": "run_command"}})
        self.assertEqual(o_miss, (False, False, ""))
        o_str = post_tool_use._PostToolTracker.extract_outcome({"toolCall": {"id": "v2", "name": "run_command"}, "exitCode": "1"})
        self.assertTrue(o_str[0])

        post_tool_use.handle_post_tool_use(
            {
                "conversationId": "conv-h1",
                "workspacePaths": [str(ws_a)],
                "toolCall": {"id": "w1", "name": "write_file", "args": {"Path": str(ws_a / "app.py")}},
                "exitCode": 0,
            }
        )
        # Omitted exitCode verify must NOT credit as verified
        post_tool_use.handle_post_tool_use(
            {
                "conversationId": "conv-h1",
                "workspacePaths": [str(ws_a)],
                "toolCall": {"id": "v_no_exit", "name": "run_command", "args": {"CommandLine": "pytest -q"}},
            }
        )
        st_unverified, _ = stop_gate._StopQualityRules.evaluate_transcript_verification_evidence(
            {"conversationId": "conv-h1", "workspacePaths": [str(ws_a)]}, [ws_a], ["app.py"]
        )
        self.assertEqual(st_unverified, "insufficient_evidence")

        # Truncated transcript with fail -> explicit pass must recover to "verified"
        post_tool_use.handle_post_tool_use(
            {
                "conversationId": "conv-h1",
                "workspacePaths": [str(ws_a)],
                "toolCall": {"id": "v_fail", "name": "run_command", "args": {"CommandLine": "pytest -q"}},
                "exitCode": 1,
            }
        )
        post_tool_use.handle_post_tool_use(
            {
                "conversationId": "conv-h1",
                "workspacePaths": [str(ws_a)],
                "toolCall": {"id": "v_pass", "name": "run_command", "args": {"CommandLine": "pytest -q"}},
                "exitCode": 0,
            }
        )
        big_tx = self.root / "big_tx.jsonl"
        with big_tx.open("w", encoding="utf-8") as fh:
            for i in range(420):
                fh.write(json.dumps({"type": "GENERIC", "idx": i}) + "\n")
        st_rec, f_rec = stop_gate._StopQualityRules.evaluate_transcript_verification_evidence(
            {"conversationId": "conv-h1", "workspacePaths": [str(ws_a)], "transcriptPath": str(big_tx)},
            [ws_a],
            ["app.py"],
        )
        self.assertEqual(st_rec, "verified", f_rec)

        # Multi-workspace scoping: pytest with cwd=ws_b must NOT broadcast to ws_a
        post_tool_use.handle_post_tool_use(
            {
                "conversationId": "conv-multi",
                "workspacePaths": [str(ws_a), str(ws_b)],
                "cwd": str(ws_b),
                "toolCall": {"id": "v_b", "name": "run_command", "args": {"CommandLine": "pytest -q"}},
                "exitCode": 0,
            }
        )
        flight = json.loads((self.state_dir / "flight_recorder.json").read_text(encoding="utf-8"))
        self.assertNotIn("conv-multi", (flight.get(str(ws_a), {}).get("conversations") or {}))
        self.assertIn("conv-multi", (flight.get(str(ws_b), {}).get("conversations") or {}))

        # H2: Non-write PostToolUse verify must NOT clobber top-level status of an unresolved blocked sibling
        ws_sib = self.root / "ws_sib"
        ws_sib.mkdir()
        (self.state_dir / "flight_recorder.json").write_text(
            json.dumps(
                {
                    str(ws_sib): {
                        "workspace": str(ws_sib),
                        "status": "in_progress_blocked",
                        "conversations": {
                            "sib-blocked": {
                                "workspace": str(ws_sib),
                                "conversation_id": "sib-blocked",
                                "status": "in_progress_blocked",
                                "seq": 5,
                                "updated_at": "2026-12-16T00:00:00Z",
                                "base_head": "a" * 40,
                                "touched_files": ["x.py"],
                                "last_stop_findings_count": 1,
                            }
                        },
                    }
                }
            ),
            encoding="utf-8",
        )
        post_tool_use.handle_post_tool_use(
            {
                "conversationId": "conv-ro-ver",
                "workspacePaths": [str(ws_sib)],
                "toolCall": {"id": "v_sib", "name": "run_command", "args": {"CommandLine": "pytest -q"}},
                "exitCode": 0,
            }
        )
        fl2 = json.loads((self.state_dir / "flight_recorder.json").read_text(encoding="utf-8"))
        self.assertEqual(fl2[str(ws_sib)]["status"], "in_progress_blocked")

    def test_w4_h7_h8_m6_b2_m1_m7_shell_intent_and_strike_hardening(self) -> None:
        # H7: Arbitrary suffix matching ./.local/bin/plumb-guard is rejected
        self.assertFalse(
            _shell_guard._FlightShellClassifier.is_strictly_readonly(
                "./.local/bin/plumb-guard status", allow_python_exec=False
            )
        )
        self.assertFalse(
            _shell_guard._FlightShellClassifier.is_strictly_readonly(
                "/tmp/evil/.local/bin/plumb-guard status", allow_python_exec=False
            )
        )
        # H8: cd-chained scripts and workspace=None fail closed
        self.assertFalse(
            _shell_guard._FlightShellClassifier.is_strictly_readonly(
                "cd /tmp/attacker && python3 scripts/meta_audit.py", workspace=REPO_ROOT
            )
        )
        self.assertTrue(
            _shell_guard._FlightShellClassifier.should_record_flight_write(
                "python3 scripts/meta_audit.py --all --strict", workspace=None
            )
        )
        self.assertTrue(
            _shell_guard._FlightShellClassifier.is_strictly_readonly(
                "python3 -m scripts.meta_audit --all --strict", allow_python_exec=False, workspace=REPO_ROOT
            )
        )
        # M6: code-map trace is treated as opaque write for governance/tasks.md guards
        ws_trace = self.root / "ws_trace"
        ws_trace.mkdir()
        (ws_trace / "tasks.md").write_text("# Tasks\n- [ ] work\n", encoding="utf-8")
        res_tr_tasks = agy_hooks.handle_pre_tool_use(
            {
                "tool_name": "run_command",
                "tool_input": {"CommandLine": "plumb-guard code-map trace tasks.md"},
                "workspaces": [str(ws_trace)],
                "cwd": str(ws_trace),
                "model": "Gemini 4 Neon (XHigh)",
            }
        )
        self.assertEqual(res_tr_tasks.get("decision"), "force_ask", res_tr_tasks)

        # B2 & M1: Positive prompts must NOT be silenced by comma splitting or EN/TR over-matching
        for pos_p in (
            "Port this C++ packet parser into idiomatic, memory-safe Rust.",
            "Stop the memory leak in worker.py",
            "Avoid N+1 queries by refactoring repo.py",
            "Skip invalid rows in parser.py",
            "Fix login when users do not usually receive tokens",
            "Kullanıcıya dosya silme ve kod düzenleme özelliği ekle",
        ):
            with self.subTest(positive_prompt=pos_p):
                info = pre_invocation._PromptIntentFilter.analyze(pos_p, pos_p)
                self.assertFalse(info["suppress_mutating_hints"], f"Unexpectedly suppressed: {pos_p} -> {info}")
                self.assertFalse(info["no_edits"], f"False no_edits on: {pos_p} -> {info}")

        # M7: Single-file verification findings on a.py vs b.py produce distinct structural keys
        k_a = stop_gate._finding_structural_key(
            "Missing post-edit verification evidence: source code was modified (`a.py`) with no subsequent pass."
        )
        k_b = stop_gate._finding_structural_key(
            "Missing post-edit verification evidence: source code was modified (`b.py`) with no subsequent pass."
        )
        self.assertNotEqual(k_a, k_b)

        # Triage #2: malformed post-tool-use stdin returns {} with stderr warning; bool/0 executionNum stays 0
        out_p, err_p = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdin", io.StringIO("{not-json")), mock.patch("sys.stdout", out_p), mock.patch("sys.stderr", err_p):
            rc_p = agy_hooks.main(["post-tool-use"])
        self.assertEqual(rc_p, 0)
        self.assertEqual(json.loads(out_p.getvalue()), {})
        self.assertIn("Malformed JSON", err_p.getvalue())

        for bad_en_payload in ({"executionNum": 0, "execution_num": 1}, {"executionNum": True}):
            out_s, err_s = io.StringIO(), io.StringIO()
            with (
                mock.patch.object(agy_hooks, "handle_stop", side_effect=RuntimeError("boom-en")),
                mock.patch("guard.notifier.GuardNotifier.notify", return_value=True),
                mock.patch("sys.stdin", io.StringIO(json.dumps(bad_en_payload))),
                mock.patch("sys.stdout", out_s),
                mock.patch("sys.stderr", err_s),
            ):
                rc_s = agy_hooks.main(["stop"])
            self.assertEqual(rc_s, 0)
            self.assertEqual(json.loads(out_s.getvalue()).get("decision"), "continue", bad_en_payload)

        # Triage #1: meta_audit rejects regex wildcards, timeout > 5, and wrong CLI event on PostToolUse
        from scripts.meta_audit import MetaAuditEngine

        bad_repo = self.root / "bad_post_triage1"
        (bad_repo / "guard").mkdir(parents=True)
        (bad_repo / "skills" / "upstream-auditor" / "scripts").mkdir(parents=True)
        (bad_repo / "skills" / "upstream-auditor" / "scripts" / "upstream_watcher.py").write_text("#!/usr/bin/env python3\n", encoding="utf-8")
        (bad_repo / "guard" / "agy_hooks.py").write_text(
            'PRE_TOOL_USE_MATCHER_TOOLS = ("run_command",)\n'
            'POST_TOOL_USE_MATCHER_TOOLS = ("run_command", "mcp_.*", ".+")\n',
            encoding="utf-8",
        )
        (bad_repo / "hooks.json").write_text(
            json.dumps(
                {
                    "upstream-watchdog": {"SessionStart": [{"type": "command", "command": 'python3 "skills/upstream-auditor/scripts/upstream_watcher.py"', "timeout": 15}]},
                    "harness-gate": {
                        "PreInvocation": [{"type": "command", "command": 'python3 "guard/agy_hooks.py" pre-invocation', "timeout": 5}],
                        "PreToolUse": [{"matcher": "run_command", "hooks": [{"type": "command", "command": 'python3 "guard/agy_hooks.py" pre-tool-use', "timeout": 5}]}],
                        "PostToolUse": [{"matcher": "run_command|mcp_.*|.+", "hooks": [{"type": "command", "command": 'python3 "guard/agy_hooks.py" pre-tool-use', "timeout": 15}]}],
                        "Stop": [{"type": "command", "command": 'python3 "guard/agy_hooks.py" stop', "timeout": 15}],
                    },
                }
            ),
            encoding="utf-8",
        )
        eng_t1 = MetaAuditEngine(repo_root=bad_repo)
        eng_t1.pass2_cross_references()
        crit_msgs = [f.message for f in eng_t1.findings if f.severity == "CRITICAL"]
        self.assertTrue(any("exclude read-only/wildcard tools" in m for m in crit_msgs), crit_msgs)
        self.assertTrue(any("timeout must be an integer in 1..5" in m for m in crit_msgs), crit_msgs)
        self.assertTrue(any("must invoke `post-tool-use` event" in m for m in crit_msgs), crit_msgs)


if __name__ == "__main__":
    unittest.main()
