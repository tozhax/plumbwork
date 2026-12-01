"""
Hermetic regression tests for Stop Gate shell-write classification:
  - Benign stderr/null redirections (`2>/dev/null`, `2>&1`), quoted `>` tokens, and AST-verified
    pure read-only `python3 -c` diagnostics after a passing test run must NOT trigger false
    `(shell source edit)` / `Missing post-edit verification evidence` blocks.
  - Genuine shell mutations (mutating `python3 -c`, file redirection `>`, `sed -i`, `git merge`/
    `cherry-pick`/`revert`) MUST still fail closed and require post-edit verification.
"""

from __future__ import annotations

import json
import os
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

import hermetic  # noqa: E402, F401
from guard import agy_hooks  # noqa: E402
from guard.hooks import stop_gate  # noqa: E402


def _write_transcript(path: Path, entries: list[dict]) -> Path:
    path.write_text("".join(json.dumps(e) + "\n" for e in entries), encoding="utf-8", newline="\n")
    return path


def _init_git_repo(ws: Path) -> Path:
    ws.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q"], cwd=ws, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=ws, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=ws, check=True)
    (ws / "src").mkdir(exist_ok=True)
    (ws / "tests").mkdir(exist_ok=True)
    src_file = ws / "src" / "calc.py"
    src_file.write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8", newline="\n")
    (ws / "tests" / "test_calc.py").write_text(
        "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(2, 2)\n",
        encoding="utf-8",
        newline="\n",
    )
    subprocess.run(["git", "add", "."], cwd=ws, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=ws, check=True)
    src_file.write_text("def add(a: int, b: int) -> int:\n    return a + b + 0\n", encoding="utf-8", newline="\n")
    return src_file


class TestStopGateShellWriteFalsePositives(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="plumbwork_stop_shell_ro_")
        self.root = Path(self._tmp.name).resolve()
        self.home = self.root / "home"
        self.cfg_dir = self.home / ".gemini" / "config"
        self.state_dir = self.root / "state"
        self.data_dir = self.root / "data"
        self.ws_dir = self.root / "ws"
        for d in (self.home, self.cfg_dir, self.state_dir, self.data_dir):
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
            },
            clear=False,
        )
        self._env_patch.start()
        self.src_file = _init_git_repo(self.ws_dir)

    def tearDown(self) -> None:
        self._env_patch.stop()
        self._tmp.cleanup()

    def test_benign_redirs_quoted_gt_and_readonly_python_c_do_not_invalidate_passing_tests(self) -> None:
        for idx, ro_cmd in enumerate(
            (
                'git status -sb && ls -la REPOSTATE.md 2>/dev/null || echo "NO_REPOSTATE"',
                'echo "20 -> 19 skills" && git diff --stat 2>&1',
                "python3 -c 'import json, pathlib; print(len(pathlib.Path(\"src/calc.py\").read_text(encoding=\"utf-8\")))'",
                'echo "git merge main"',
            )
        ):
            with self.subTest(cmd=ro_cmd):
                self.assertFalse(stop_gate._StopQualityRules.is_mutating_shell_command(ro_cmd), ro_cmd)
                tx = _write_transcript(
                    self.root / f"tx_ro_{idx}.jsonl",
                    [
                        {"type": "USER_INPUT", "content": "Update calc"},
                        {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": str(self.src_file)}}]},
                        {"type": "TOOL_RESULT", "tool_name": "edit_file", "status": "DONE", "content": "ok"},
                        {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest 2>/dev/null"}}]},
                        {"type": "TOOL_RESULT", "tool_name": "run_command", "status": "DONE", "content": "Command exited with code 0.\n1 passed"},
                        {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": ro_cmd}}]},
                        {"type": "TOOL_RESULT", "tool_name": "run_command", "status": "DONE", "content": "Command exited with code 0."},
                    ],
                )
                res = agy_hooks.handle_stop(
                    {"conversationId": f"stop-ro-{idx}", "workspacePaths": [str(self.ws_dir)], "transcriptPath": str(tx)}
                )
                self.assertEqual(res, {}, (ro_cmd, res))

    def test_mutating_python_c_file_redirect_sed_i_and_git_mutators_still_block_without_post_test(self) -> None:
        for idx, mut_cmd in enumerate(
            (
                "python3 -c 'from pathlib import Path; Path(\"src/calc.py\").write_text(\"x=1\\n\")'",
                "python3 -c 'print(1)' > src/calc.py",
                "sed -i 's/0/1/' src/calc.py",
                "git -C . cherry-pick abc1234",
                "git merge feature-x",
                "git revert HEAD --no-edit",
            )
        ):
            with self.subTest(cmd=mut_cmd):
                self.assertTrue(stop_gate._StopQualityRules.is_mutating_shell_command(mut_cmd), mut_cmd)
                tx = _write_transcript(
                    self.root / f"tx_mut_{idx}.jsonl",
                    [
                        {"type": "USER_INPUT", "content": "Update calc"},
                        {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest"}}]},
                        {"type": "TOOL_RESULT", "tool_name": "run_command", "status": "DONE", "content": "Command exited with code 0.\n1 passed"},
                        {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": mut_cmd}}]},
                        {"type": "TOOL_RESULT", "tool_name": "run_command", "status": "DONE", "content": "Command exited with code 0."},
                    ],
                )
                res = agy_hooks.handle_stop(
                    {"conversationId": f"stop-mut-{idx}", "workspacePaths": [str(self.ws_dir)], "transcriptPath": str(tx)}
                )
                self.assertEqual(res.get("decision"), "continue", (mut_cmd, res))
                self.assertIn("Missing post-edit verification evidence", res.get("reason", ""))


if __name__ == "__main__":
    unittest.main()
