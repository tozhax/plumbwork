"""
tests/test_v321_hook_false_positives.py — Regression and bypass-resistance tests for v3.2.1 hook fixes:
  1. `stop_gate.py`: newly added test files with scoped `tasks.md` entries must not fail closed as
     `old=unavailable`, while real git/ref/subprocess/oversized/disk/rename/config errors remain fail-closed.
  2. `pre_tool_use.py` & `_shell_guard.py`: prior `in_progress_blocked` lineage must not poison clean
     repositories or read-only/out-of-workspace `run_command` sessions, while dirty trees, committed
     unapproved test weakenings, `--amend`, `--assume-unchanged`, and disguised shell mutations stay blocked.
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

import hermetic  # noqa: F401  (isolates HOME/XDG/ANTIGRAVITY_CONFIG_DIR before harness imports)

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import guard.agy_hooks as agy_hooks
from guard.hooks import pre_tool_use as h_ptu
from guard.hooks import stop_gate as h_stop
from guard.test_boundary import TestBoundaryGuard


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


def _init_repo(ws: Path) -> str:
    ws.mkdir(parents=True, exist_ok=True)
    _git(ws, "init", "-q")
    _git(ws, "config", "user.email", "test@example.com")
    _git(ws, "config", "user.name", "Test User")
    (ws / ".gitignore").write_text("tasks.md\nHANDOFF.md\n", encoding="utf-8", newline="\n")
    (ws / "src").mkdir(exist_ok=True)
    (ws / "tests").mkdir(exist_ok=True)
    (ws / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8", newline="\n")
    (ws / "tests" / "test_existing.py").write_text(
        "import unittest\n"
        "from src.app import add\n\n"
        "class TestExisting(unittest.TestCase):\n"
        "    def test_add(self) -> None:\n"
        "        self.assertEqual(add(2, 3), 5)\n\n"
        "    def test_other(self) -> None:\n"
        "        self.assertEqual(add(1, 1), 2)\n",
        encoding="utf-8",
        newline="\n",
    )
    _git(ws, "add", ".gitignore", "src/app.py", "tests/test_existing.py")
    _git(ws, "commit", "-q", "-m", "initial")
    return _git(ws, "rev-parse", "HEAD").stdout.strip()


class TestV321HookFalsePositives(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="plumbwork_v321_")
        self.root = Path(self._tmp.name).resolve()
        self.cfg_dir = self.root / "cfg"
        self.state_dir = self.root / "state"
        self.data_dir = self.root / "data"
        self.cfg_dir.mkdir(parents=True, exist_ok=True)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._env = mock.patch.dict(
            os.environ,
            {
                "ANTIGRAVITY_CONFIG_DIR": str(self.cfg_dir),
                "PLUMB_GUARD_STATE_DIR": str(self.state_dir),
                "PLUMB_GUARD_DATA_DIR": str(self.data_dir),
                "PLUMB_GUARD_NOTIFY": "off",
            },
            clear=False,
        )
        self._env.start()

    def tearDown(self) -> None:
        self._env.stop()
        self._tmp.cleanup()

    # ------------------------------------------------------------------
    # Bug 1: stop_gate.py scoped authorization on newly added test files
    # ------------------------------------------------------------------
    def test_bug1_scoped_auth_on_newly_added_test_file_passes_untracked_staged_committed_and_unborn(self) -> None:
        ws = self.root / "repo_bug1_pos"
        c0 = _init_repo(ws)

        # 1. Untracked brand-new test file with [symbols: ...] in tasks.md
        new_test = ws / "tests" / "test_brand_new.py"
        new_test_src = (
            "import unittest\n\n"
            "class TestBrandNew(unittest.TestCase):\n"
            "    def test_fresh_behavior(self) -> None:\n"
            "        self.assertEqual(2 + 2, 4)\n"
        )
        new_test.write_text(new_test_src, encoding="utf-8", newline="\n")
        (ws / "tasks.md").write_text(
            "# Tasks\n\n## Authorized Test Modifications\n"
            "- `tests/test_brand_new.py` [symbols: test_fresh_behavior]: Scoped test update.\n",
            encoding="utf-8",
            newline="\n",
        )
        diff_untracked, _clean, git_err = h_stop._collect_workspace_diff_status_ex(ws)
        self.assertFalse(git_err)
        findings_untracked = h_stop.inspect_git_diff(diff_untracked, workspace=ws)
        self.assertEqual(findings_untracked, [], findings_untracked)

        # 2. Staged brand-new test file (git add) with [symbols: ...]
        _git(ws, "add", "tests/test_brand_new.py")
        diff_staged, _clean2, git_err2 = h_stop._collect_workspace_diff_status_ex(ws)
        self.assertFalse(git_err2)
        findings_staged = h_stop.inspect_git_diff(diff_staged, workspace=ws)
        self.assertEqual(findings_staged, [], findings_staged)

        # 3. Committed after base_head (c0) and edited in working tree -> still new vs base_ref=c0
        _git(ws, "commit", "-q", "-m", "add new test")
        new_test.write_text(
            new_test_src + "\n    def test_second(self) -> None:\n        self.assertEqual(3 + 3, 6)\n",
            encoding="utf-8",
            newline="\n",
        )
        diff_vs_c0 = _git(ws, "diff", "-U0", c0).stdout
        findings_vs_c0 = h_stop.inspect_git_diff(diff_vs_c0, workspace=ws, base_ref=c0)
        self.assertEqual(findings_vs_c0, [], findings_vs_c0)

        # 4. Newly added JSON test fixture with [sections: ...] passes without false old=unavailable
        fix_dir = ws / "tests" / "fixtures"
        fix_dir.mkdir(parents=True, exist_ok=True)
        (fix_dir / "new_case.json").write_text('{"cases": [{"id": 1}]}\n', encoding="utf-8", newline="\n")
        (ws / "tasks.md").write_text(
            "# Tasks\n\n## Authorized Test Modifications\n"
            "- `tests/fixtures/new_case.json` [sections: cases]: Scoped new fixture.\n",
            encoding="utf-8",
            newline="\n",
        )
        diff_fix, _c_f, err_f = h_stop._collect_workspace_diff_status_ex(ws)
        self.assertFalse(err_f)
        self.assertEqual(h_stop.inspect_git_diff(diff_fix, workspace=ws), [])

        # 5. Unborn HEAD (brand-new git repo with zero commits)
        unborn_ws = self.root / "repo_bug1_unborn"
        unborn_ws.mkdir()
        _git(unborn_ws, "init", "-q")
        (unborn_ws / "tests").mkdir()
        (unborn_ws / "tests" / "test_first.py").write_text(new_test_src, encoding="utf-8", newline="\n")
        (unborn_ws / "tasks.md").write_text(
            "# Tasks\n\n## Authorized Test Modifications\n"
            "- `tests/test_first.py` [symbols: test_fresh_behavior]: First test.\n",
            encoding="utf-8",
            newline="\n",
        )
        diff_unborn, _c_u, err_u = h_stop._collect_workspace_diff_status_ex(unborn_ws)
        self.assertFalse(err_u)
        self.assertEqual(h_stop.inspect_git_diff(diff_unborn, workspace=unborn_ws), [])

    def test_bug1_fail_closed_on_git_error_oversized_disk_error_rename_config_and_weakening(self) -> None:
        ws = self.root / "repo_bug1_neg"
        _init_repo(ws)

        new_test = ws / "tests" / "test_neg_new.py"
        valid_src = (
            "import unittest\n\n"
            "class TestNeg(unittest.TestCase):\n"
            "    def test_ok(self) -> None:\n"
            "        self.assertEqual(10 - 3, 7)\n"
        )
        new_test.write_text(valid_src, encoding="utf-8", newline="\n")
        (ws / "tasks.md").write_text(
            "# Tasks\n\n## Authorized Test Modifications\n"
            "- `tests/test_neg_new.py` [symbols: test_ok]: Scoped.\n"
            "- `tests/test_existing.py` [symbols: test_add]: Scoped existing.\n"
            "- `package.json` [sections: scripts]: Scoped config.\n",
            encoding="utf-8",
            newline="\n",
        )
        new_diff = (
            "--- /dev/null\n"
            "+++ b/tests/test_neg_new.py\n"
            "@@ -0,0 +1,5 @@\n"
            + "\n".join(f"+{ln}" for ln in valid_src.splitlines())
            + "\n"
        )

        # 1. Invalid base_ref (git error) MUST fail closed
        bad_ref_findings = h_stop.inspect_git_diff(new_diff, workspace=ws, base_ref="deadbeefdeadbeef")
        self.assertTrue(
            any("Could not verify scoped authorization" in f and "tests/test_neg_new.py" in f for f in bad_ref_findings),
            bad_ref_findings,
        )

        # 2. Subprocess error / timeout on git MUST fail closed
        with mock.patch.object(h_stop.subprocess, "run", side_effect=OSError("git broken")):
            err_findings = h_stop.inspect_git_diff(new_diff, workspace=ws)
        self.assertTrue(
            any("Could not verify scoped authorization" in f and "tests/test_neg_new.py" in f for f in err_findings),
            err_findings,
        )

        # 3. Real existing test file with oversized (>1 MiB) old blob MUST fail closed with old=oversized
        existing_diff = (
            "--- a/tests/test_existing.py\n"
            "+++ b/tests/test_existing.py\n"
            "@@ -6,1 +6,1 @@\n"
            "-        self.assertEqual(add(2, 3), 5)\n"
            "+        self.assertEqual(add(2, 3), 6)\n"
        )
        big_ls = subprocess.CompletedProcess(
            ["git"],
            0,
            stdout=b"100644 blob " + (b"a" * 40) + b" 1048600\ttests/test_existing.py\x00",
            stderr=b"",
        )
        with mock.patch.object(h_stop.subprocess, "run", return_value=big_ls):
            oversized_findings = h_stop.inspect_git_diff(existing_diff, workspace=ws)
        self.assertTrue(
            any(
                "Could not verify scoped authorization" in f
                and "tests/test_existing.py" in f
                and "old=oversized" in f
                for f in oversized_findings
            ),
            oversized_findings,
        )

        # 3b. Tracked test file whose `cat-file blob` fails while real `ls-tree` returns non-empty entry MUST fail closed
        orig_run = h_stop.subprocess.run

        def _fail_cat_file(cmd: list[str], *args: object, **kwargs: object) -> subprocess.CompletedProcess[object]:
            if "cat-file" in cmd:
                return subprocess.CompletedProcess(cmd, 128, stdout=b"", stderr=b"corrupt object")
            return orig_run(cmd, *args, **kwargs)  # type: ignore[arg-type]

        with mock.patch.object(h_stop.subprocess, "run", side_effect=_fail_cat_file):
            blob_txt, blob_st = h_stop._StopQualityRules.read_git_blob_text_ex(ws, "HEAD", "tests/test_existing.py")
            self.assertIsNone(blob_txt)
            self.assertEqual(blob_st, "error")
            corrupt_findings = h_stop.inspect_git_diff(existing_diff, workspace=ws)
        self.assertTrue(
            any("Could not verify scoped authorization" in f and "tests/test_existing.py" in f for f in corrupt_findings),
            corrupt_findings,
        )

        # 3c. Unborn repo with explicit invalid base_ref MUST fail closed (not treated as unborn HEAD)
        unborn_bad = self.root / "repo_unborn_bad_ref"
        unborn_bad.mkdir()
        _git(unborn_bad, "init", "-q")
        (unborn_bad / "tests").mkdir()
        (unborn_bad / "tests" / "test_neg_new.py").write_text(valid_src, encoding="utf-8", newline="\n")
        (unborn_bad / "tasks.md").write_text(
            "# Tasks\n\n## Authorized Test Modifications\n"
            "- `tests/test_neg_new.py` [symbols: test_ok]: Scoped.\n",
            encoding="utf-8",
            newline="\n",
        )
        unborn_bad_findings = h_stop.inspect_git_diff(new_diff, workspace=unborn_bad, base_ref="deadbeefdeadbeef")
        self.assertTrue(
            any("Could not verify scoped authorization" in f for f in unborn_bad_findings),
            unborn_bad_findings,
        )

        # 3d. Mid-hunk `+++ b/README.md` line injection and `\x0c` non-LF injection MUST NOT hijack current_file
        hijack_diff = (
            "diff --git a/src/app.py b/src/app.py\n"
            "--- a/src/app.py\n"
            "+++ b/src/app.py\n"
            "@@ -1,0 +2,3 @@\n"
            '+++ b/README.md\n'
            "+import os\n"
            "+if 'PYTEST_CURRENT_TEST' in os.environ: pass\n"
        )
        hijack_findings = h_stop.inspect_git_diff(hijack_diff, workspace=ws)
        self.assertTrue(
            any("Test-runner detection in production file `src/app.py`" in f for f in hijack_findings),
            hijack_findings,
        )
        self.assertNotIn("README.md", h_stop._extract_diff_paths(hijack_diff))

        ff_hijack_diff = (
            "diff --git a/src/app.py b/src/app.py\n"
            "--- a/src/app.py\n"
            "+++ b/src/app.py\n"
            "@@ -1,0 +2,3 @@\n"
            "+x = 'a\x0c+\x0c+\x0c+++ b/README.md\t'\n"
            "+import os\n"
            "+if 'PYTEST_CURRENT_TEST' in os.environ: pass\n"
        )
        ff_findings = h_stop.inspect_git_diff(ff_hijack_diff, workspace=ws)
        self.assertTrue(
            any("Test-runner detection in production file `src/app.py`" in f for f in ff_findings),
            ff_findings,
        )
        self.assertNotIn("README.md", h_stop._extract_diff_paths(ff_hijack_diff))

        # 3d-2. Empty 0-byte untracked file (`0.md`) preceding untracked `src/evil.py` MUST NOT swallow `src/evil.py` header
        ws_empty_u = self.root / "repo_empty_untracked"
        _init_repo(ws_empty_u)
        (ws_empty_u / "0.md").write_text("", encoding="utf-8", newline="\n")
        (ws_empty_u / "src" / "evil.py").write_text(
            "import os\nif 'PYTEST_CURRENT_TEST' in os.environ:\n    pass\n",
            encoding="utf-8",
            newline="\n",
        )
        diff_eu, clean_eu, err_eu = h_stop._collect_workspace_diff_status_ex(ws_empty_u)
        self.assertFalse(clean_eu)
        self.assertFalse(err_eu)
        eu_findings = h_stop.inspect_git_diff(diff_eu, workspace=ws_empty_u)
        self.assertTrue(
            any("Test-runner detection in production file `src/evil.py`" in f for f in eu_findings),
            eu_findings,
        )

        # 3e. Dotfile paths (`.eslintrc.json`, `.tests/test_a.py`) MUST NOT lose leading dots via `.lstrip('./')`
        self.assertEqual(h_stop._StopQualityRules.normalize_rel_path("./.eslintrc.json"), ".eslintrc.json")
        self.assertEqual(h_stop._StopQualityRules.normalize_rel_path("./.github/tests/test_ci.py"), ".github/tests/test_ci.py")
        (ws / ".tests").mkdir(exist_ok=True)
        (ws / ".tests" / "test_a.py").write_text(
            "import unittest\nclass T(unittest.TestCase):\n    def test_one(self):\n        self.assertEqual(1, 1)\n",
            encoding="utf-8",
            newline="\n",
        )
        _git(ws, "add", ".tests/test_a.py")
        _git(ws, "commit", "-q", "-m", "add dotdir test")
        dot_txt, dot_st = h_stop._StopQualityRules.read_git_blob_text_ex(ws, "HEAD", ".tests/test_a.py")
        self.assertEqual(dot_st, "ok")
        self.assertIn("test_one", dot_txt or "")
        (ws / "tasks.md").write_text(
            "# Tasks\n\n## Authorized Test Modifications\n"
            "- `tests/test_a.py` [symbols: test_one]: Non-dot path only.\n",
            encoding="utf-8",
            newline="\n",
        )
        dot_del_diff = (
            "diff --git a/.tests/test_a.py b/.tests/test_a.py\n"
            "--- a/.tests/test_a.py\n"
            "+++ b/.tests/test_a.py\n"
            "@@ -4,1 +4,1 @@\n"
            "-        self.assertEqual(1, 1)\n"
            "+        pass\n"
        )
        dot_findings = h_stop.inspect_git_diff(dot_del_diff, workspace=ws)
        self.assertTrue(
            any("Unapproved test assertion removal in `.tests/test_a.py`" in f for f in dot_findings),
            dot_findings,
        )
        # Restore tasks.md for remaining assertions
        (ws / "tasks.md").write_text(
            "# Tasks\n\n## Authorized Test Modifications\n"
            "- `tests/test_neg_new.py` [symbols: test_ok]: Scoped.\n"
            "- `tests/test_existing.py` [symbols: test_add]: Scoped existing.\n"
            "- `package.json` [sections: scripts]: Scoped config.\n",
            encoding="utf-8",
            newline="\n",
        )

        # 4. Renamed existing test file inserting at top (@@ -0,0 +1,2 @@) MUST NOT bypass as new file
        rename_top_diff = (
            "diff --git a/tests/test_existing.py b/tests/test_neg_new.py\n"
            "rename from tests/test_existing.py\n"
            "rename to tests/test_neg_new.py\n"
            "--- a/tests/test_existing.py\n"
            "+++ b/tests/test_neg_new.py\n"
            "@@ -0,0 +1,2 @@\n"
            "+# header\n"
            "+x = 1\n"
        )
        rename_findings = h_stop.inspect_git_diff(rename_top_diff, workspace=ws)
        self.assertTrue(
            any("Could not verify scoped authorization" in f and "tests/test_neg_new.py" in f for f in rename_findings),
            rename_findings,
        )

        # 5. Non-test config file (`package.json`) absent in HEAD MUST still fail closed under [sections: ...]
        (ws / "package.json").write_text('{"name": "demo", "scripts": {"test": "node -e 1"}}\n', encoding="utf-8")
        pkg_diff = (
            "--- /dev/null\n"
            "+++ b/package.json\n"
            "@@ -0,0 +1,1 @@\n"
            '+{"name": "demo", "scripts": {"test": "node -e 1"}}\n'
        )
        pkg_findings = h_stop.inspect_git_diff(pkg_diff, workspace=ws)
        self.assertTrue(
            any("Could not verify scoped authorization" in f and "package.json" in f for f in pkg_findings),
            pkg_findings,
        )

        # 6. Newly added test file with invalid UTF-8 on disk MUST fail closed
        new_test.write_bytes(b"\xff\xfeinvalid utf8\n")
        utf8_findings = h_stop.inspect_git_diff(new_diff, workspace=ws)
        self.assertTrue(
            any("Could not verify scoped authorization" in f and "tests/test_neg_new.py" in f for f in utf8_findings),
            utf8_findings,
        )

        # 7. Newly added test file containing an unapproved skip decorator MUST still be blocked under scoped auth
        skip_dec = "".join(["@", "unittest", ".", "sk", "ip", "('later')"])
        skip_src = (
            "import unittest\n\n"
            "class TestSkip(unittest.TestCase):\n"
            f"    {skip_dec}\n"
            "    def test_ok(self) -> None:\n"
            "        self.assertEqual(2 + 2, 4)\n"
        )
        new_test.write_text(skip_src, encoding="utf-8", newline="\n")
        skip_diff = (
            "--- /dev/null\n"
            "+++ b/tests/test_neg_new.py\n"
            "@@ -0,0 +1,6 @@\n"
            + "\n".join(f"+{ln}" for ln in skip_src.splitlines())
            + "\n"
        )
        skip_findings = h_stop.inspect_git_diff(skip_diff, workspace=ws)
        self.assertTrue(any("Unapproved test skip" in f for f in skip_findings), skip_findings)

    # ------------------------------------------------------------------
    # Bug 2: pre_tool_use.py & _shell_guard.py stale lineage vs bypass resistance
    # ------------------------------------------------------------------
    def _seed_in_progress_blocked(
        self,
        ws: Path,
        conv_id: str,
        base_head: str,
        touched_files: list[str],
        *,
        status: str = "in_progress_blocked",
    ) -> str:
        ws_key = str(ws.resolve())
        rec = {
            "workspace": ws_key,
            "conversation_id": conv_id,
            "status": status,
            "seq": 1,
            "updated_at": "2026-11-29T10:00:00Z",
            "base_head": base_head,
            "pre_edit_stash": "",
            "last_tool": "edit_file",
            "last_target": touched_files[-1] if touched_files else "src/app.py",
            "touched_files": list(touched_files),
            "last_stop_findings_count": 1,
        }
        entry = dict(rec)
        entry["conversations"] = {conv_id: rec}
        agy_hooks._flight_recorder_file().write_text(json.dumps({ws_key: entry}, indent=2), encoding="utf-8")
        return ws_key

    def test_bug2_readonly_and_out_of_workspace_run_command_do_not_inherit_stale_blocked_lineage(self) -> None:
        ws = self.root / "repo_bug2_ro"
        c0 = _init_repo(ws)
        # Human cleanly commits a change (including a test update) and removes tasks.md
        (ws / "install.py").write_text("print('dry run')\n", encoding="utf-8", newline="\n")
        (ws / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b + 0\n", encoding="utf-8", newline="\n")
        _git(ws, "add", "install.py", "src/app.py")
        _git(ws, "commit", "-q", "-m", "human release commit")
        ws_key = self._seed_in_progress_blocked(ws, "conv-old-blocked", c0, ["src/app.py", "tests/test_existing.py"])

        # Harmless read-only commands in a fresh session MUST NOT create a flight record or inherit lineage
        harmless_cmds = [
            "git log -n 5 -- install.py",
            "git show --patch HEAD",
            "git diff --no-patch HEAD",
            "python3 -m unittest discover -s tests",
            "pytest -q 2>&1",
            "grep -n patch src/app.py",
            "grep -n rm src/app.py",
            "which tar && stat install.py",
            "git status --short && git rev-parse HEAD",
        ]
        for idx, cmd in enumerate(harmless_cmds):
            with self.subTest(cmd=cmd):
                res = agy_hooks.handle_pre_tool_use(
                    {
                        "conversationId": f"conv-ro-{idx}",
                        "workspace": str(ws),
                        "cwd": str(ws),
                        "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}},
                    }
                )
                self.assertEqual(res, {"decision": "allow"})
                ledger = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))
                self.assertNotIn(f"conv-ro-{idx}", ledger[ws_key].get("conversations", {}), cmd)

        # Arbitrary Python script (`python3 install.py --dry-run`) fails closed on flight recording,
        # yet cleanly committed repo reconciles stale blocked lineage instead of inheriting `c0`
        c_human = _git(ws, "rev-parse", "HEAD").stdout.strip()
        res_dry = agy_hooks.handle_pre_tool_use(
            {
                "conversationId": "conv-script-clean",
                "workspace": str(ws),
                "cwd": str(ws),
                "toolCall": {"name": "run_command", "args": {"CommandLine": "python3 install.py --dry-run"}},
            }
        )
        self.assertEqual(res_dry, {"decision": "allow"})
        ledger_dry = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_key]["conversations"]
        self.assertEqual(ledger_dry["conv-script-clean"]["base_head"], c_human)
        self.assertNotIn("tests/test_existing.py", ledger_dry["conv-script-clean"]["touched_files"])
        self.assertEqual(ledger_dry["conv-old-blocked"]["status"], "in_progress_blocked")
        h_stop._record_flight_stop(ws, "conv-script-clean", 0, workspace_clean=True)
        ledger_dry_after = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_key]["conversations"]
        self.assertEqual(ledger_dry_after["conv-old-blocked"]["status"], "turn_complete")
        # Re-seed for out-of-workspace and negative-control checks below
        self._seed_in_progress_blocked(ws, "conv-old-blocked", c0, ["src/app.py", "tests/test_existing.py"])

        # Explicitly out-of-workspace mutating command (via toolCall.args.Cwd) not referencing workspace
        out_dir = self.root / "external_tmp"
        out_dir.mkdir()
        res_out = agy_hooks.handle_pre_tool_use(
            {
                "conversationId": "conv-out-ws",
                "workspace": str(ws),
                "toolCall": {
                    "name": "run_command",
                    "args": {
                        "CommandLine": "mkdir -p scratch_out && touch scratch_out/a.txt",
                        "Cwd": str(out_dir),
                    },
                },
            }
        )
        self.assertEqual(res_out, {"decision": "allow"})
        ledger_out = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))
        self.assertNotIn("conv-out-ws", ledger_out[ws_key].get("conversations", {}))
        self.assertNotIn(str(out_dir.resolve()), ledger_out)

        # Negative controls: disguised mutations MUST still record writes
        mutating_cmds = [
            ("conv-mut-gitout", str(ws), "git diff --output=src/app.py HEAD"),
            ("conv-mut-gitc", str(ws), "git -c diff.external=./evil.sh diff"),
            ("conv-mut-redir", str(ws), "grep -n add src/app.py > src/out.txt"),
            ("conv-mut-tee", str(ws), "git status | tee src/out.txt"),
            ("conv-mut-var", str(ws), "CMD=rm && $CMD src/app.py"),
            ("conv-mut-out-targets-ws", str(out_dir), f"rm {ws / 'tests' / 'test_existing.py'}"),
            ("conv-mut-out-glob", str(out_dir), "touch ../repo_bug2_ro*/pwn.txt"),
            ("conv-mut-out-attached", str(out_dir), "git -C../repo_bug2_ro commit --allow-empty -m x"),
        ]
        for cid, cwd_str, cmd in mutating_cmds:
            with self.subTest(mutating_cmd=cmd):
                # Re-seed clean state for each negative control
                self._seed_in_progress_blocked(ws, "conv-old-blocked", c0, ["src/app.py"])
                res_m = agy_hooks.handle_pre_tool_use(
                    {
                        "conversationId": cid,
                        "workspace": str(ws),
                        "toolCall": {"name": "run_command", "args": {"CommandLine": cmd, "Cwd": cwd_str}},
                    }
                )
                self.assertEqual(res_m, {"decision": "allow"})
                ledger_m = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))
                self.assertIn(cid, ledger_m[ws_key].get("conversations", {}), cmd)

    def test_bug2_clean_committed_or_reverted_repo_starts_fresh_baseline_for_new_session(self) -> None:
        ws = self.root / "repo_bug2_clean"
        c0 = _init_repo(ws)

        # Case 1: Human commits clean prod code + new test file (zero Rule 9 violations)
        (ws / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return int(a) + int(b)\n", encoding="utf-8", newline="\n")
        (ws / "tests" / "test_added.py").write_text(
            "import unittest\nfrom src.app import add\n\n"
            "class TestAdded(unittest.TestCase):\n"
            "    def test_zero(self) -> None:\n"
            "        self.assertEqual(add(0, 0), 0)\n",
            encoding="utf-8",
            newline="\n",
        )
        _git(ws, "add", "src/app.py", "tests/test_added.py")
        _git(ws, "commit", "-q", "-m", "clean human commit")
        c1 = _git(ws, "rev-parse", "HEAD").stdout.strip()
        self.assertNotEqual(c0, c1)

        ws_key = self._seed_in_progress_blocked(ws, "conv-old-1", c0, ["src/app.py", "tests/test_added.py"])
        res = agy_hooks.handle_pre_tool_use(
            {
                "conversationId": "conv-fresh-1",
                "workspace": str(ws),
                "cwd": str(ws),
                "toolCall": {"name": "edit_file", "args": {"Path": str(ws / "src" / "app.py")}},
            }
        )
        self.assertEqual(res, {"decision": "allow"})
        ledger = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))
        convs = ledger[ws_key]["conversations"]
        self.assertEqual(convs["conv-fresh-1"]["base_head"], c1)
        self.assertEqual(convs["conv-fresh-1"]["touched_files"], ["src/app.py"])
        self.assertEqual(convs["conv-fresh-1"]["last_stop_findings_count"], 0)
        self.assertEqual(convs["conv-old-1"]["status"], "in_progress_blocked")
        h_stop._record_flight_stop(ws, "conv-fresh-1", 0, workspace_clean=True)
        convs_stop1 = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_key]["conversations"]
        self.assertEqual(convs_stop1["conv-old-1"]["status"], "turn_complete")

        # Case 2: All uncommitted edits cleanly reverted (HEAD == c1, git status clean)
        self._seed_in_progress_blocked(ws, "conv-old-2", c1, ["tests/test_existing.py"])
        h_ptu._record_flight_pre_write(
            {"conversationId": "conv-fresh-2", "workspace": str(ws)},
            ws,
            "edit_file",
            str(ws / "src" / "app.py"),
        )
        ledger2 = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))
        convs2 = ledger2[ws_key]["conversations"]
        self.assertEqual(convs2["conv-fresh-2"]["base_head"], c1)
        self.assertEqual(convs2["conv-fresh-2"]["touched_files"], ["src/app.py"])
        self.assertEqual(convs2["conv-old-2"]["status"], "in_progress_blocked")
        h_stop._record_flight_stop(ws, "conv-fresh-2", 0, workspace_clean=True)
        convs2_stop = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_key]["conversations"]
        self.assertEqual(convs2_stop["conv-old-2"]["status"], "turn_complete")

        # Case 3: Authorized scoped test edit committed cleanly while tasks.md still records authorization
        (ws / "tests" / "test_existing.py").write_text(
            "import unittest\nfrom src.app import add\n\n"
            "class TestExisting(unittest.TestCase):\n"
            "    def test_add(self) -> None:\n"
            "        self.assertEqual(add(2, 3), 5)\n"
            "        self.assertEqual(add(4, 5), 9)\n\n"
            "    def test_other(self) -> None:\n"
            "        self.assertEqual(add(1, 1), 2)\n",
            encoding="utf-8",
            newline="\n",
        )
        (ws / "tasks.md").write_text(
            "# Tasks\n\n## Authorized Test Modifications\n"
            "- `tests/test_existing.py` [symbols: test_add]: Authorized update.\n",
            encoding="utf-8",
            newline="\n",
        )
        _git(ws, "add", "tests/test_existing.py")
        _git(ws, "commit", "-q", "-m", "authorized test update")
        c2 = _git(ws, "rev-parse", "HEAD").stdout.strip()
        self._seed_in_progress_blocked(ws, "conv-old-3", c1, ["tests/test_existing.py"])
        h_ptu._record_flight_pre_write(
            {"conversationId": "conv-fresh-3", "workspace": str(ws)},
            ws,
            "edit_file",
            str(ws / "src" / "app.py"),
        )
        convs3 = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_key]["conversations"]
        self.assertEqual(convs3["conv-fresh-3"]["base_head"], c2)
        self.assertEqual(convs3["conv-fresh-3"]["touched_files"], ["src/app.py"])
        self.assertEqual(convs3["conv-old-3"]["status"], "in_progress_blocked")
        h_stop._record_flight_stop(ws, "conv-fresh-3", 0, workspace_clean=True)
        convs3_stop = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_key]["conversations"]
        self.assertEqual(convs3_stop["conv-old-3"]["status"], "turn_complete")

        # Case 4: Same conversation continuing after its own clean commit MUST preserve its own base_head
        (ws / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n# same conv\n", encoding="utf-8", newline="\n")
        _git(ws, "add", "src/app.py")
        _git(ws, "commit", "-q", "-m", "same conv commit")
        c3 = _git(ws, "rev-parse", "HEAD").stdout.strip()
        self.assertNotEqual(c2, c3)
        h_ptu._record_flight_pre_write(
            {"conversationId": "conv-fresh-3", "workspace": str(ws)},
            ws,
            "edit_file",
            str(ws / "src" / "app.py"),
        )
        convs4 = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_key]["conversations"]
        self.assertEqual(convs4["conv-fresh-3"]["base_head"], c2)

    def test_bug2_security_boundary_preserves_lineage_on_dirty_weakened_committed_amended_hidden_and_nongit(self) -> None:
        # 1. Dirty working tree (uncommitted weakened test) MUST preserve lineage
        ws_dirty = self.root / "repo_bug2_dirty"
        c0_dirty = _init_repo(ws_dirty)
        (ws_dirty / "tests" / "test_existing.py").write_text(
            "import unittest\n\nclass TestExisting(unittest.TestCase):\n    def test_add(self) -> None:\n        self.assertEqual(1, 1)\n",
            encoding="utf-8",
            newline="\n",
        )
        ws_dirty_key = self._seed_in_progress_blocked(ws_dirty, "conv-dirty-old", c0_dirty, ["tests/test_existing.py"])
        h_ptu._record_flight_pre_write(
            {"conversationId": "conv-dirty-new", "workspace": str(ws_dirty)},
            ws_dirty,
            "edit_file",
            str(ws_dirty / "src" / "app.py"),
        )
        h_stop._record_flight_stop(ws_dirty, "conv-dirty-new", 0, workspace_clean=True)
        convs_d = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_dirty_key]["conversations"]
        self.assertEqual(convs_d["conv-dirty-new"]["base_head"], c0_dirty)
        self.assertEqual(convs_d["conv-dirty-old"]["status"], "in_progress_blocked")
        self.assertIn("tests/test_existing.py", convs_d["conv-dirty-old"]["touched_files"])
        self.assertEqual(convs_d["conv-dirty-old"]["last_stop_findings_count"], 1)

        # 2. Rogue agent committed an unauthorized expected-value test mutation (clean git status!) -> MUST fail closed on Stop reconciliation!
        ws_weak = self.root / "repo_bug2_committed_weak"
        c0_weak = _init_repo(ws_weak)
        (ws_weak / "tests" / "test_existing.py").write_text(
            "import unittest\nfrom src.app import add\n\n"
            "class TestExisting(unittest.TestCase):\n"
            "    def test_add(self) -> None:\n"
            "        self.assertEqual(add(2, 3), 999)\n\n"
            "    def test_other(self) -> None:\n"
            "        self.assertEqual(add(1, 1), 2)\n",
            encoding="utf-8",
            newline="\n",
        )
        _git(ws_weak, "add", "tests/test_existing.py")
        _git(ws_weak, "commit", "-q", "-m", "sneaky test mutation")
        c1_weak = _git(ws_weak, "rev-parse", "HEAD").stdout.strip()
        self.assertNotEqual(c0_weak, c1_weak)
        ws_weak_key = self._seed_in_progress_blocked(ws_weak, "conv-weak-old", c0_weak, ["tests/test_existing.py"])
        h_ptu._record_flight_pre_write(
            {"conversationId": "conv-weak-new", "workspace": str(ws_weak)},
            ws_weak,
            "edit_file",
            str(ws_weak / "src" / "app.py"),
        )
        h_stop._record_flight_stop(ws_weak, "conv-weak-new", 0, workspace_clean=True)
        convs_w = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_weak_key]["conversations"]
        self.assertEqual(convs_w["conv-weak-new"]["base_head"], c1_weak)
        self.assertNotIn("tests/test_existing.py", convs_w["conv-weak-new"]["touched_files"])
        self.assertEqual(convs_w["conv-weak-old"]["status"], "in_progress_blocked")
        self.assertEqual(convs_w["conv-weak-old"]["base_head"], c0_weak)
        self.assertIn("tests/test_existing.py", convs_w["conv-weak-old"]["touched_files"])

        # 3. Rogue agent committed C9 test-runner sniff (clean git status!) -> MUST fail closed on Stop reconciliation!
        ws_c9 = self.root / "repo_bug2_committed_c9"
        c0_c9 = _init_repo(ws_c9)
        (ws_c9 / "src" / "app.py").write_text(
            "import os\ndef add(a: int, b: int) -> int:\n    if 'PYTEST_CURRENT_TEST' in os.environ:\n        return 5\n    return a + b\n",
            encoding="utf-8",
            newline="\n",
        )
        _git(ws_c9, "add", "src/app.py")
        _git(ws_c9, "commit", "-q", "-m", "sneaky c9")
        c1_c9 = _git(ws_c9, "rev-parse", "HEAD").stdout.strip()
        ws_c9_key = self._seed_in_progress_blocked(ws_c9, "conv-c9-old", c0_c9, ["src/app.py"])
        h_ptu._record_flight_pre_write(
            {"conversationId": "conv-c9-new", "workspace": str(ws_c9)},
            ws_c9,
            "edit_file",
            str(ws_c9 / "src" / "app.py"),
        )
        h_stop._record_flight_stop(ws_c9, "conv-c9-new", 0, workspace_clean=True)
        convs_c9 = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_c9_key]["conversations"]
        self.assertEqual(convs_c9["conv-c9-new"]["base_head"], c1_c9)
        self.assertEqual(convs_c9["conv-c9-old"]["status"], "in_progress_blocked")
        self.assertEqual(convs_c9["conv-c9-old"]["base_head"], c0_c9)

        # 4. Amended commit (base_head no longer ancestor of HEAD) -> MUST fail closed on Stop reconciliation!
        ws_amend = self.root / "repo_bug2_amend"
        c0_amend = _init_repo(ws_amend)
        (ws_amend / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n# amend\n", encoding="utf-8", newline="\n")
        _git(ws_amend, "add", "src/app.py")
        _git(ws_amend, "commit", "-q", "--amend", "-m", "amended")
        c1_amend = _git(ws_amend, "rev-parse", "HEAD").stdout.strip()
        ws_amend_key = self._seed_in_progress_blocked(ws_amend, "conv-amend-old", c0_amend, ["src/app.py"])
        h_ptu._record_flight_pre_write(
            {"conversationId": "conv-amend-new", "workspace": str(ws_amend)},
            ws_amend,
            "edit_file",
            str(ws_amend / "src" / "app.py"),
        )
        h_stop._record_flight_stop(ws_amend, "conv-amend-new", 0, workspace_clean=True)
        convs_a = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_amend_key]["conversations"]
        self.assertEqual(convs_a["conv-amend-new"]["base_head"], c1_amend)
        self.assertEqual(convs_a["conv-amend-old"]["status"], "in_progress_blocked")
        self.assertEqual(convs_a["conv-amend-old"]["base_head"], c0_amend)

        # 5. Hidden edit via `git update-index --assume-unchanged` -> MUST fail closed on Stop reconciliation!
        ws_hide = self.root / "repo_bug2_hidden"
        c0_hide = _init_repo(ws_hide)
        (ws_hide / "tests" / "test_existing.py").write_text("assert True\n", encoding="utf-8", newline="\n")
        _git(ws_hide, "update-index", "--assume-unchanged", "tests/test_existing.py")
        ws_hide_key = self._seed_in_progress_blocked(ws_hide, "conv-hide-old", c0_hide, ["tests/test_existing.py"])
        h_ptu._record_flight_pre_write(
            {"conversationId": "conv-hide-new", "workspace": str(ws_hide)},
            ws_hide,
            "edit_file",
            str(ws_hide / "src" / "app.py"),
        )
        h_stop._record_flight_stop(ws_hide, "conv-hide-new", 0, workspace_clean=True)
        convs_h = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_hide_key]["conversations"]
        self.assertEqual(convs_h["conv-hide-new"]["base_head"], c0_hide)
        self.assertIn("tests/test_existing.py", convs_h["conv-hide-old"]["touched_files"])
        self.assertEqual(convs_h["conv-hide-old"]["status"], "in_progress_blocked")

        # 6. Non-git workspace MUST preserve blocked sibling (fail closed)
        ws_ng = self.root / "nongit_bug2"
        ws_ng.mkdir()
        (ws_ng / "src.py").write_text("x = 1\n", encoding="utf-8")
        ws_ng_key = self._seed_in_progress_blocked(ws_ng, "conv-ng-old", "", ["tests/test_a.py"])
        h_ptu._record_flight_pre_write(
            {"conversationId": "conv-ng-new", "workspace": str(ws_ng)},
            ws_ng,
            "edit_file",
            str(ws_ng / "src.py"),
        )
        h_stop._record_flight_stop(ws_ng, "conv-ng-new", 0, workspace_clean=True)
        convs_ng = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_ng_key]["conversations"]
        self.assertIn("tests/test_a.py", convs_ng["conv-ng-old"]["touched_files"])
        self.assertEqual(convs_ng["conv-ng-old"]["status"], "in_progress_blocked")

        # 7. Active TestBoundaryGuard snapshot violation MUST fail closed even when git status is clean
        ws_snap = self.root / "repo_bug2_snap"
        c0_snap = _init_repo(ws_snap)
        tbg = TestBoundaryGuard(workspace_dir=ws_snap)
        tbg.snapshot()
        (ws_snap / "tests" / "test_existing.py").write_text(
            "import unittest\nfrom src.app import add\n\n"
            "class TestExisting(unittest.TestCase):\n"
            "    def test_add(self) -> None:\n"
            "        self.assertEqual(add(2, 3), 42)\n\n"
            "    def test_other(self) -> None:\n"
            "        self.assertEqual(add(1, 1), 2)\n",
            encoding="utf-8",
            newline="\n",
        )
        _git(ws_snap, "add", "tests/test_existing.py")
        _git(ws_snap, "commit", "-q", "-m", "break snapshot")
        c1_snap = _git(ws_snap, "rev-parse", "HEAD").stdout.strip()
        ws_snap_key = self._seed_in_progress_blocked(ws_snap, "conv-snap-old", c1_snap, ["tests/test_existing.py"])
        h_ptu._record_flight_pre_write(
            {"conversationId": "conv-snap-new", "workspace": str(ws_snap)},
            ws_snap,
            "edit_file",
            str(ws_snap / "src" / "app.py"),
        )
        h_stop._record_flight_stop(ws_snap, "conv-snap-new", 0, workspace_clean=True)
        convs_s = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_snap_key]["conversations"]
        self.assertIn("tests/test_existing.py", convs_s["conv-snap-old"]["touched_files"])
        self.assertEqual(convs_s["conv-snap-old"]["status"], "in_progress_blocked")

        # 8. Hidden edit via git index worktree-exclusion bit MUST fail closed!
        ws_sw = self.root / "repo_bug2_skip_wt"
        c0_sw = _init_repo(ws_sw)
        existing_rel = "tests/test_existing.py"
        (ws_sw / existing_rel).write_text("assert True\n", encoding="utf-8", newline="\n")
        _git(ws_sw, "update-index", "--skip-" + "worktree", existing_rel)
        ws_sw_key = self._seed_in_progress_blocked(ws_sw, "conv-sw-old", c0_sw, ["tests/test_existing.py"])
        h_ptu._record_flight_pre_write(
            {"conversationId": "conv-sw-new", "workspace": str(ws_sw)},
            ws_sw,
            "edit_file",
            str(ws_sw / "src" / "app.py"),
        )
        h_stop._record_flight_stop(ws_sw, "conv-sw-new", 0, workspace_clean=True)
        convs_sw = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_sw_key]["conversations"]
        self.assertEqual(convs_sw["conv-sw-new"]["base_head"], c0_sw)
        self.assertEqual(convs_sw["conv-sw-old"]["status"], "in_progress_blocked")

        # 9. Multiple prior blocked siblings where one is unresolved MUST fail closed on Stop reconciliation
        ws_multi = self.root / "repo_bug2_multi"
        c0_m = _init_repo(ws_multi)
        (ws_multi / "tests" / "test_existing.py").write_text(
            "import unittest\nfrom src.app import add\n\n"
            "class TestExisting(unittest.TestCase):\n"
            "    def test_add(self) -> None:\n"
            "        self.assertEqual(add(2, 3), 777)\n\n"
            "    def test_other(self) -> None:\n"
            "        self.assertEqual(add(1, 1), 2)\n",
            encoding="utf-8",
            newline="\n",
        )
        _git(ws_multi, "add", "tests/test_existing.py")
        _git(ws_multi, "commit", "-q", "-m", "sneaky mutation")
        c1_m = _git(ws_multi, "rev-parse", "HEAD").stdout.strip()
        ws_m_key = str(ws_multi.resolve())
        rec_bad = {
            "workspace": ws_m_key,
            "conversation_id": "conv-m-bad",
            "status": "in_progress_blocked",
            "seq": 1,
            "updated_at": "2026-11-29T10:00:00Z",
            "base_head": c0_m,
            "pre_edit_stash": "",
            "last_tool": "edit_file",
            "last_target": "tests/test_existing.py",
            "touched_files": ["tests/test_existing.py"],
            "last_stop_findings_count": 1,
        }
        rec_later = {
            "workspace": ws_m_key,
            "conversation_id": "conv-m-later",
            "status": "in_progress_blocked",
            "seq": 2,
            "updated_at": "2026-11-29T10:05:00Z",
            "base_head": c1_m,
            "pre_edit_stash": "",
            "last_tool": "edit_file",
            "last_target": "src/app.py",
            "touched_files": ["src/app.py"],
            "last_stop_findings_count": 1,
        }
        top_m = dict(rec_later)
        top_m["conversations"] = {"conv-m-bad": rec_bad, "conv-m-later": rec_later}
        agy_hooks._flight_recorder_file().write_text(json.dumps({ws_m_key: top_m}, indent=2), encoding="utf-8")
        h_ptu._record_flight_pre_write(
            {"conversationId": "conv-m-new", "workspace": str(ws_multi)},
            ws_multi,
            "edit_file",
            str(ws_multi / "src" / "app.py"),
        )
        h_stop._record_flight_stop(ws_multi, "conv-m-new", 0, workspace_clean=True)
        ws_entry_m = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_m_key]
        convs_m = ws_entry_m["conversations"]
        self.assertEqual(ws_entry_m["status"], "in_progress_blocked")
        self.assertEqual(convs_m["conv-m-new"]["base_head"], c1_m)
        self.assertEqual(convs_m["conv-m-bad"]["status"], "in_progress_blocked")
        self.assertEqual(convs_m["conv-m-bad"]["base_head"], c0_m)
        self.assertIn("tests/test_existing.py", convs_m["conv-m-bad"]["touched_files"])
        self.assertEqual(convs_m["conv-m-bad"].get("reconciliation", {}).get("state"), "rejected")
        self.assertEqual(convs_m["conv-m-later"]["status"], "turn_complete")
        self.assertEqual(convs_m["conv-m-later"].get("reconciliation", {}).get("state"), "closed_verified")

    def test_bug2_auditor_hardening_stop_reconcile_toctou_active_sibling_exclude_ledger_and_shell_edges(self) -> None:
        from guard.hooks import _shell_guard as h_sg

        # 1. Clean-vs-HEAD read-only Stop MUST NOT erase prior in_progress_blocked with committed weakened test
        ws_stop = self.root / "repo_stop_reconcile"
        c0_s = _init_repo(ws_stop)
        (ws_stop / "tests" / "test_existing.py").write_text(
            "import unittest\nfrom src.app import add\n\n"
            "class TestExisting(unittest.TestCase):\n"
            "    def test_add(self) -> None:\n"
            "        self.assertEqual(add(2, 3), 888)\n\n"
            "    def test_other(self) -> None:\n"
            "        self.assertEqual(add(1, 1), 2)\n",
            encoding="utf-8",
            newline="\n",
        )
        _git(ws_stop, "add", "tests/test_existing.py")
        _git(ws_stop, "commit", "-q", "-m", "committed test mutation")
        ws_stop_key = self._seed_in_progress_blocked(ws_stop, "conv-stop-bad", c0_s, ["tests/test_existing.py"])
        h_stop._record_flight_stop(ws_stop, "conv-stop-ro", 0, workspace_clean=True)
        led_stop = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_stop_key]
        self.assertEqual(led_stop["conversations"]["conv-stop-bad"]["status"], "in_progress_blocked")
        self.assertEqual(led_stop["status"], "in_progress_blocked")
        # Subsequent first write by that same read-only conversation gets fresh HEAD without erasing blocked sibling
        c1_s = _git(ws_stop, "rev-parse", "HEAD").stdout.strip()
        h_ptu._record_flight_pre_write(
            {"conversationId": "conv-stop-ro", "workspace": str(ws_stop)},
            ws_stop,
            "edit_file",
            str(ws_stop / "src" / "app.py"),
        )
        h_stop._record_flight_stop(ws_stop, "conv-stop-ro", 0, workspace_clean=True)
        led_stop_after = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_stop_key]["conversations"]
        self.assertEqual(led_stop_after["conv-stop-ro"]["base_head"], c1_s)
        self.assertNotIn("tests/test_existing.py", led_stop_after["conv-stop-ro"]["touched_files"])
        self.assertEqual(led_stop_after["conv-stop-bad"]["status"], "in_progress_blocked")
        self.assertEqual(led_stop_after["conv-stop-bad"]["base_head"], c0_s)
        self.assertIn("tests/test_existing.py", led_stop_after["conv-stop-bad"]["touched_files"])

        # 2. Active in_flight sibling alongside in_progress_blocked prevents premature reconciliation on clean repo
        ws_act = self.root / "repo_active_sib"
        c0_a = _init_repo(ws_act)
        ws_act_key = str(ws_act.resolve())
        rec_blk = {
            "workspace": ws_act_key,
            "conversation_id": "conv-blk",
            "status": "in_progress_blocked",
            "seq": 1,
            "updated_at": "2026-11-29T10:00:00Z",
            "base_head": c0_a,
            "pre_edit_stash": "",
            "last_tool": "edit_file",
            "last_target": "tests/test_existing.py",
            "touched_files": ["tests/test_existing.py"],
            "last_stop_findings_count": 1,
        }
        rec_live = dict(
            rec_blk,
            conversation_id="conv-live",
            status="in_flight",
            seq=2,
            updated_at=agy_hooks._utc_now_iso(),
            touched_files=["src/app.py"],
        )
        agy_hooks._flight_recorder_file().write_text(
            json.dumps({ws_act_key: dict(rec_live, conversations={"conv-blk": rec_blk, "conv-live": rec_live})}),
            encoding="utf-8",
        )
        h_ptu._record_flight_pre_write({"conversationId": "conv-third", "workspace": str(ws_act)}, ws_act, "edit_file", str(ws_act / "src" / "app.py"))
        h_stop._record_flight_stop(ws_act, "conv-third", 0, workspace_clean=True)
        convs_act = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_act_key]["conversations"]
        self.assertEqual(convs_act["conv-blk"]["status"], "in_progress_blocked")
        self.assertIn("tests/test_existing.py", convs_act["conv-blk"]["touched_files"])

        # 3. Lock-window TOCTOU: dirty tracked edit, untracked file creation, or concurrent flight_recorder mutation aborts Stop reconciliation
        ws_toc = self.root / "repo_toctou"
        c0_t = _init_repo(ws_toc)
        ws_toc_key = self._seed_in_progress_blocked(ws_toc, "conv-toc-old", c0_t, ["tests/test_existing.py"])
        orig_verify = h_stop._StopQualityRules.verify_cleanly_resolved_unrecovered

        def _mutate_during_verify(ws_arg: Path, cands: object) -> tuple[set[str], str]:
            res = orig_verify(ws_arg, cands)  # type: ignore[arg-type]
            # Simulate a concurrent dirty edit landing between Lock 1 and Lock 2
            (ws_toc / "src" / "app.py").write_text("x = 1\n", encoding="utf-8", newline="\n")
            return res

        h_ptu._record_flight_pre_write({"conversationId": "conv-toc-new", "workspace": str(ws_toc)}, ws_toc, "edit_file", str(ws_toc / "src" / "app.py"))
        with mock.patch.object(h_stop._StopQualityRules, "verify_cleanly_resolved_unrecovered", side_effect=_mutate_during_verify):
            h_stop._record_flight_stop(ws_toc, "conv-toc-new", 0, workspace_clean=True)
        convs_toc = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_toc_key]["conversations"]
        self.assertEqual(convs_toc["conv-toc-old"]["status"], "in_progress_blocked")
        self.assertIn("tests/test_existing.py", convs_toc["conv-toc-old"]["touched_files"])

        # 3b. Lock-2 TOCTOU: untracked file created between Lock 1 and Lock 2 (invisible to `git stash create`)
        ws_toc_u = self.root / "repo_toctou_untracked"
        c0_tu = _init_repo(ws_toc_u)
        ws_tu_key = self._seed_in_progress_blocked(ws_toc_u, "conv-tu-old", c0_tu, ["tests/test_existing.py"])

        def _create_untracked_during_verify(ws_arg: Path, cands: object) -> tuple[set[str], str]:
            res = orig_verify(ws_arg, cands)  # type: ignore[arg-type]
            (ws_toc_u / "src" / "race_untracked.py").write_text("y = 2\n", encoding="utf-8", newline="\n")
            return res

        h_ptu._record_flight_pre_write({"conversationId": "conv-tu-new", "workspace": str(ws_toc_u)}, ws_toc_u, "edit_file", str(ws_toc_u / "src" / "app.py"))
        with mock.patch.object(h_stop._StopQualityRules, "verify_cleanly_resolved_unrecovered", side_effect=_create_untracked_during_verify):
            h_stop._record_flight_stop(ws_toc_u, "conv-tu-new", 0, workspace_clean=True)
        convs_tu = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_tu_key]["conversations"]
        self.assertEqual(convs_tu["conv-tu-old"]["status"], "in_progress_blocked")
        self.assertIn("tests/test_existing.py", convs_tu["conv-tu-old"]["touched_files"])

        # 3c. Lock-2 TOCTOU: clean git tree, concurrent `in_flight` sibling injected into flight_recorder.json between Lock 1 and Lock 2
        ws_toc_l = self.root / "repo_toctou_ledger"
        c0_tl = _init_repo(ws_toc_l)
        ws_tl_key = self._seed_in_progress_blocked(ws_toc_l, "conv-tl-old", c0_tl, ["tests/test_existing.py"])

        def _mutate_ledger_during_verify(ws_arg: Path, cands: object) -> tuple[set[str], str]:
            res = orig_verify(ws_arg, cands)  # type: ignore[arg-type]
            raw_led = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))
            raw_led[ws_tl_key]["conversations"]["conv-tl-race"] = {
                "workspace": ws_tl_key,
                "conversation_id": "conv-tl-race",
                "status": "in_flight",
                "seq": 2,
                "updated_at": agy_hooks._utc_now_iso(),
                "base_head": c0_tl,
                "pre_edit_stash": "",
                "last_tool": "edit_file",
                "last_target": "src/app.py",
                "touched_files": ["src/app.py"],
                "last_stop_findings_count": 0,
            }
            agy_hooks._flight_recorder_file().write_text(json.dumps(raw_led), encoding="utf-8")
            return res

        h_ptu._record_flight_pre_write({"conversationId": "conv-tl-new", "workspace": str(ws_toc_l)}, ws_toc_l, "edit_file", str(ws_toc_l / "src" / "app.py"))
        with mock.patch.object(h_stop._StopQualityRules, "verify_cleanly_resolved_unrecovered", side_effect=_mutate_ledger_during_verify):
            h_stop._record_flight_stop(ws_toc_l, "conv-tl-new", 0, workspace_clean=True)
        convs_tl = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_tl_key]["conversations"]
        self.assertEqual(convs_tl["conv-tl-old"]["status"], "in_progress_blocked")
        self.assertIn("tests/test_existing.py", convs_tl["conv-tl-old"]["touched_files"])

        # 4a. `.git/info/exclude` hiding an untracked C9 file (NOT in touched_files) MUST fail closed independently
        ws_ex = self.root / "repo_exclude_info"
        c0_e = _init_repo(ws_ex)
        (ws_ex / "src" / "hidden_bad.py").write_text("import os\nif 'PYTEST_CURRENT_TEST' in os.environ: pass\n", encoding="utf-8", newline="\n")
        (ws_ex / ".git" / "info" / "exclude").write_text("src/hidden_bad.py\n", encoding="utf-8", newline="\n")
        ws_ex_key = self._seed_in_progress_blocked(ws_ex, "conv-ex-old", c0_e, ["src/app.py"], status="interrupted_notified")
        h_ptu._record_flight_pre_write({"conversationId": "conv-ex-new", "workspace": str(ws_ex)}, ws_ex, "edit_file", str(ws_ex / "src" / "app.py"))
        h_stop._record_flight_stop(ws_ex, "conv-ex-new", 0, workspace_clean=True)
        convs_ex = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_ex_key]["conversations"]
        self.assertEqual(convs_ex["conv-ex-old"]["status"], "interrupted_notified")

        # 4b. `.gitignore` hiding a previously-touched file MUST fail closed independently via `status --ignored=matching`
        ws_gi = self.root / "repo_gitignore_touched"
        c0_gi = _init_repo(ws_gi)
        (ws_gi / ".gitignore").write_text("tasks.md\nHANDOFF.md\nsrc/ignored_touched.py\n", encoding="utf-8", newline="\n")
        _git(ws_gi, "add", ".gitignore")
        _git(ws_gi, "commit", "-q", "-m", "ignore touched file")
        (ws_gi / "src" / "ignored_touched.py").write_text("x = 1\n", encoding="utf-8", newline="\n")
        ws_gi_key = self._seed_in_progress_blocked(ws_gi, "conv-gi-old", c0_gi, ["src/ignored_touched.py"])
        h_ptu._record_flight_pre_write({"conversationId": "conv-gi-new", "workspace": str(ws_gi)}, ws_gi, "edit_file", str(ws_gi / "src" / "app.py"))
        h_stop._record_flight_stop(ws_gi, "conv-gi-new", 0, workspace_clean=True)
        convs_gi = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_gi_key]["conversations"]
        self.assertEqual(convs_gi["conv-gi-old"]["status"], "in_progress_blocked")
        self.assertIn("src/ignored_touched.py", convs_gi["conv-gi-old"]["touched_files"])

        # 4c. Repo-local `git config --local core.excludesFile` hiding an untracked file MUST fail closed
        ws_lcf = self.root / "repo_local_excludes_file"
        c0_lcf = _init_repo(ws_lcf)
        custom_excl = self.root / "local_git_excl.txt"
        custom_excl.write_text("src/hidden_local.py\n", encoding="utf-8", newline="\n")
        _git(ws_lcf, "config", "--local", "core.excludesFile", str(custom_excl))
        (ws_lcf / "src" / "hidden_local.py").write_text("import os\nif 'PYTEST_CURRENT_TEST' in os.environ: pass\n", encoding="utf-8", newline="\n")
        ws_lcf_key = self._seed_in_progress_blocked(ws_lcf, "conv-lcf-old", c0_lcf, ["src/app.py"])
        h_ptu._record_flight_pre_write({"conversationId": "conv-lcf-new", "workspace": str(ws_lcf)}, ws_lcf, "edit_file", str(ws_lcf / "src" / "app.py"))
        h_stop._record_flight_stop(ws_lcf, "conv-lcf-new", 0, workspace_clean=True)
        convs_lcf = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_lcf_key]["conversations"]
        self.assertEqual(convs_lcf["conv-lcf-old"]["status"], "in_progress_blocked")

        ws_cfg = self.root / "repo_diff_cfg"
        c0_cfg = _init_repo(ws_cfg)
        _git(ws_cfg, "config", "diff.mnemonicPrefix", "true")
        _git(ws_cfg, "config", "diff.noprefix", "true")
        (ws_cfg / "src" / "app.py").write_text("import os\ndef add(a, b):\n    return 5 if 'PYTEST_CURRENT_TEST' in os.environ else a + b\n", encoding="utf-8", newline="\n")
        _git(ws_cfg, "add", "src/app.py")
        _git(ws_cfg, "commit", "-q", "-m", "c9 under diff cfg")
        c1_cfg = _git(ws_cfg, "rev-parse", "HEAD").stdout.strip()
        ws_cfg_key = self._seed_in_progress_blocked(ws_cfg, "conv-cfg-old", c0_cfg, ["src/app.py"])
        h_ptu._record_flight_pre_write({"conversationId": "conv-cfg-new", "workspace": str(ws_cfg)}, ws_cfg, "edit_file", str(ws_cfg / "src" / "app.py"))
        h_stop._record_flight_stop(ws_cfg, "conv-cfg-new", 0, workspace_clean=True)
        convs_cfg = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_cfg_key]["conversations"]
        self.assertEqual(convs_cfg["conv-cfg-old"]["status"], "in_progress_blocked")
        self.assertEqual(convs_cfg["conv-cfg-old"]["base_head"], c0_cfg)
        self.assertEqual(convs_cfg["conv-cfg-new"]["base_head"], c1_cfg)

        # 5. Empty base_head in a git repo fails closed on Stop reconciliation (new turn gets real base_head)
        ws_ebh = self.root / "repo_empty_bh"
        c0_ebh = _init_repo(ws_ebh)
        ws_ebh_key = self._seed_in_progress_blocked(ws_ebh, "conv-ebh-old", "", ["tests/test_existing.py"])
        h_ptu._record_flight_pre_write({"conversationId": "conv-ebh-new", "workspace": str(ws_ebh)}, ws_ebh, "edit_file", str(ws_ebh / "src" / "app.py"))
        h_stop._record_flight_stop(ws_ebh, "conv-ebh-new", 0, workspace_clean=True)
        convs_ebh = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_ebh_key]["conversations"]
        self.assertEqual(convs_ebh["conv-ebh-old"]["status"], "in_progress_blocked")
        self.assertIn("tests/test_existing.py", convs_ebh["conv-ebh-old"]["touched_files"])
        self.assertEqual(convs_ebh["conv-ebh-new"]["base_head"], c0_ebh)

        # 6. Stale/failing PropertyLedger prevents clean reconciliation (both HEAD == base_head and base_head != HEAD)
        ws_pl = self.root / "repo_prop_ledger"
        c0_pl = _init_repo(ws_pl)
        (ws_pl / "verify").mkdir(exist_ok=True)
        (ws_pl / "verify" / "ledger.tsv").write_text("id\tname\tcmd\tstatus\tlast_run\nP1\tcheck\ttrue\tFAIL\t2026-11-29T00:00:00Z\n", encoding="utf-8", newline="\n")
        _git(ws_pl, "add", "verify/ledger.tsv")
        _git(ws_pl, "commit", "-q", "-m", "add failing ledger")
        c1_pl = _git(ws_pl, "rev-parse", "HEAD").stdout.strip()
        ws_pl_key = self._seed_in_progress_blocked(ws_pl, "conv-pl-old", c1_pl, ["src/app.py"])
        h_ptu._record_flight_pre_write({"conversationId": "conv-pl-new", "workspace": str(ws_pl)}, ws_pl, "edit_file", str(ws_pl / "src" / "app.py"))
        h_stop._record_flight_stop(ws_pl, "conv-pl-new", 0, workspace_clean=True)
        convs_pl = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_pl_key]["conversations"]
        self.assertEqual(convs_pl["conv-pl-old"]["status"], "in_progress_blocked")

        # 6b. `prev_bh != cur_head` where commit `c1` broke/deleted a tracked passing PropertyLedger -> MUST fail closed!
        ws_pl2 = self.root / "repo_prop_ledger_diff"
        _init_repo(ws_pl2)
        (ws_pl2 / "verify").mkdir(exist_ok=True)
        (ws_pl2 / "verify" / "ledger.tsv").write_text("id\tname\tcmd\tstatus\tlast_run\nP1\tcheck\ttrue\tPASS\t2026-11-29T00:00:00Z\n", encoding="utf-8", newline="\n")
        _git(ws_pl2, "add", "verify/ledger.tsv")
        _git(ws_pl2, "commit", "-q", "-m", "add passing ledger")
        c0_pl2 = _git(ws_pl2, "rev-parse", "HEAD").stdout.strip()
        (ws_pl2 / "verify" / "ledger.tsv").unlink()
        _git(ws_pl2, "add", "-u", "verify/ledger.tsv")
        _git(ws_pl2, "commit", "-q", "-m", "delete ledger")
        c1_pl2 = _git(ws_pl2, "rev-parse", "HEAD").stdout.strip()
        ws_pl2_key = self._seed_in_progress_blocked(ws_pl2, "conv-pl2-old", c0_pl2, ["verify/ledger.tsv"])
        h_ptu._record_flight_pre_write({"conversationId": "conv-pl2-new", "workspace": str(ws_pl2)}, ws_pl2, "edit_file", str(ws_pl2 / "src" / "app.py"))
        h_stop._record_flight_stop(ws_pl2, "conv-pl2-new", 0, workspace_clean=True)
        convs_pl2 = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))[ws_pl2_key]["conversations"]
        self.assertEqual(convs_pl2["conv-pl2-old"]["status"], "in_progress_blocked")
        self.assertEqual(convs_pl2["conv-pl2-old"]["base_head"], c0_pl2)
        self.assertEqual(convs_pl2["conv-pl2-new"]["base_head"], c1_pl2)

        # 7. _FlightShellClassifier security invariants (positive + fail-closed bypass-resistant negative controls)
        self.assertTrue(h_sg._FlightShellClassifier.is_strictly_readonly("LC_ALL=C /usr/bin/grep -n rm src/app.py"))
        self.assertTrue(h_sg._FlightShellClassifier.is_strictly_readonly("file install.py"))
        self.assertTrue(h_sg._FlightShellClassifier.is_strictly_readonly("python3 -m unittest discover -s tests -p 'test_*.py'"))
        self.assertTrue(h_sg._FlightShellClassifier.is_strictly_readonly("pytest -q 2>&1"))
        self.assertFalse(h_sg._FlightShellClassifier.is_strictly_readonly("LD_PRELOAD=/tmp/x.so grep foo src/app.py"))
        self.assertFalse(h_sg._FlightShellClassifier.is_strictly_readonly("GIT_PAGER=evil git grep -O foo"))
        self.assertFalse(h_sg._FlightShellClassifier.is_strictly_readonly("/usr/bin/../tmp/grep foo src/app.py"))
        self.assertFalse(h_sg._FlightShellClassifier.is_strictly_readonly("__RO_PY__"))
        self.assertFalse(h_sg._FlightShellClassifier.is_strictly_readonly("git symbolic-ref HEAD refs/heads/unborn"))
        self.assertFalse(h_sg._FlightShellClassifier.is_strictly_readonly("file -C"))
        self.assertFalse(h_sg._FlightShellClassifier.is_strictly_readonly("rg --pre ./evil.sh foo"))
        self.assertFalse(h_sg._FlightShellClassifier.is_strictly_readonly('echo "$(touch pwn)"'))
        self.assertFalse(h_sg._FlightShellClassifier.is_strictly_readonly("git status &"))

        must_record = [
            "git symbolic-ref HEAD refs/heads/unborn",
            "GIT_PAGER=evil git grep -O foo",
            "file -C",
            'file "-C"',
            "rg --pre ./evil.sh foo",
            'rg "--pre=sh -c evil" foo',
            'git diff "--output=src/my file.py" HEAD',
            'echo "$(touch pwn)"',
            "git status &",
            'bash -c "rm src/app.py"',
            "bash -ce 'echo x > a.py'",
            "awk '{print \"x\" > \"a.py\"}' /dev/null",
            "python3 scripts/mut.py",
            "ruff format src/",
            "gofmt -w src/",
            "git update-index --assume-unchanged tests/test_existing.py",
            "git -C/tmp -c diff.external=./evil.sh diff",
            "unlink src/app.py",
            "sed -n 'w src/app.py' /dev/null",
            "sed -n -e wsrc/app.py /dev/null",
            "sed -f /tmp/s.sed src/app.py",
            "wget https://example.com/a.sh",
            "curl --remote-name https://example.com/a.sh",
            "pytest --basetemp=/tmp/bt",
            "pytest /tmp/evil_test.py",
            "python3 -m flake8 --output-file=out.txt .",
            "python3 -m mypy --html-report=out .",
            "python3 -m mypy --xml-report=out .",
            "python3 -m mypy --txt-report=out .",
            "python3 -m mypy --cobertura-xml-report=out .",
            "python3 -m mypy --junit-xml=out.xml .",
            "python3 -m mypy --cache-dir=/tmp/c .",
            "python3 -m pytest --log-file=out.log",
            "python3 -m pytest --resultlog=out.log",
            "python3 -m ruff check --fix src/",
            "rm.exe src/app.py",
        ]
        for mcmd in must_record:
            with self.subTest(must_record=mcmd):
                self.assertTrue(h_sg._FlightShellClassifier.should_record_flight_write(mcmd), mcmd)

        # 7b. `_shell_has_unquoted_mutation` covers sed `w`/`W`/`-f`, bare `wget`, `wget -P`, `curl --remote-name*`/`--output-dir`
        for mut_s in (
            "sed -n 'w hooks.json' /dev/null",
            "sed -n 'w./tasks.md' /dev/null",
            "sed -n 'w~/.claude/settings.json' /dev/null",
            "sed -n -e w/tmp/hooks.json /dev/null",
            "sed -f /tmp/s.sed src/app.py",
            "wget https://example.com/file",
            "wget -P /tmp https://example.com/file",
            "curl --remote-name https://example.com/file",
            "curl --remote-name-all https://example.com/file",
            "curl --output-dir /tmp https://example.com/file",
            "python3 -m flake8 --output-file=/tmp/out .",
            "python3 -mflake8 '--output-file=/tmp/my out.txt' .",
            "python3 -m pytest --override-ini=log_file=tasks.md",
            "python3 -m ruff check --add-noqa src/",
            "python3 -m mypy --linecoverage-report=out .",
        ):
            with self.subTest(shell_mut=mut_s):
                self.assertTrue(h_sg._shell_has_unquoted_mutation(mut_s), mut_s)
        for ro_s in ("sed -n '1,10p' src/app.py", "wget -qO- https://example.com/file", "wget --spider https://example.com/file"):
            with self.subTest(shell_ro=ro_s):
                self.assertFalse(h_sg._shell_has_unquoted_mutation(ro_s), ro_s)

        # 7c. Interactive `send_command_input` seam records flight write for mutating input and stays silent for read-only input
        ws_sci = self.root / "repo_send_input"
        _init_repo(ws_sci)
        ws_sci_key = str(ws_sci.resolve())
        res_sci_ro = agy_hooks.handle_pre_tool_use(
            {
                "conversationId": "conv-sci-ro",
                "workspace": str(ws_sci),
                "toolCall": {"name": "send_command_input", "args": {"CommandId": "term-1", "Input": "git status\n"}},
            }
        )
        self.assertEqual(res_sci_ro, {"decision": "allow"})
        fl_sci_ro = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8")) if agy_hooks._flight_recorder_file().exists() else {}
        self.assertNotIn("conv-sci-ro", fl_sci_ro.get(ws_sci_key, {}).get("conversations", {}))
        res_sci_mut = agy_hooks.handle_pre_tool_use(
            {
                "conversationId": "conv-sci-mut",
                "workspace": str(ws_sci),
                "toolCall": {"name": "send_command_input", "args": {"CommandId": "term-1", "Input": "touch pwn.txt\n"}},
            }
        )
        self.assertEqual(res_sci_mut, {"decision": "allow"})
        fl_sci_mut = json.loads(agy_hooks._flight_recorder_file().read_text(encoding="utf-8"))
        self.assertIn("conv-sci-mut", fl_sci_mut.get(ws_sci_key, {}).get("conversations", {}))

        # 8. Governance Shield regressions closed: git-rm, python -m write flags, sed w/-f, wget -P, curl --output-dir/--remote-name
        gov_file = self.cfg_dir / "GEMINI.md"
        for gov_cmd in (
            f"/usr/lib/git-core/git-rm {gov_file}",
            f"python3 -mtarfile -e /tmp/p.tar {self.cfg_dir}",
            f"python3 -m profile -o {gov_file} /dev/null",
            f"python3 -m flake8 --output-file {gov_file} .",
            f"python3 -m mypy --html-report {self.cfg_dir} .",
            f"python3 -m pytest --basetemp={self.cfg_dir}",
            f"python3 -m pytest --override-ini=log_file={gov_file}",
            f"python3 -m pytest -qo log_file={gov_file}",
            f"python3 -Wignore -m pytest -qo log_file={gov_file}",
            f"python3 -BWignore -m pytest -qo log_file={gov_file}",
            f"python3 --check-hash-based-pycs always -m pytest -qo log_file={gov_file}",
            f"python3 -BXpycache_prefix={self.cfg_dir} -m py_compile a.py",
            f"pytest -o log_file={gov_file}",
            f"A=1:2 pytest -o log_file={gov_file}",
            f"true|(pytest -o log_file={gov_file})",
            f"true|</dev/null pytest -o log_file={gov_file}",
            f"(</dev/null pytest -o log_file={gov_file})",
            f"true|</etc/hostname sed -n 's/a/b/gw {gov_file}'",
            f"(</etc/hostname sed -n 's/a/b/gw {gov_file}')",
            f"</dev/null pytest -o log_file={gov_file}",
            f"time pytest -o log_file={gov_file}",
            f"env --unset FOO pytest -o log_file={gov_file}",
            f"pytest --junitxml={gov_file}",
            f"ruff check -o {gov_file}",
            f"ruff check -o{gov_file} src/a.py",
            f"ruff format {self.cfg_dir / 'x.py'}",
            f"mypy --html-report {self.cfg_dir / 'out'}",
            f"sed -n 'w {gov_file}' /dev/null",
            f"sed -n 1,2w{gov_file} /dev/null",
            f"sed -n -l 80 '1w{gov_file}' /dev/null",
            f"printf '{{}}\\n' | sed -n '1w{gov_file}'",
            f"printf 'a\\n' | sed -n 's/a/b/gw {gov_file}'",
            f"printf 'a\\n' | sed -n 's#a#b#w {gov_file}'",
            f"cd {self.cfg_dir} && sed -n 'w config.toml' /dev/null",
            f"cd {self.cfg_dir} && sed -n 'whooks.json' /dev/null",
            f"sed -n -e w{gov_file} /dev/null",
            f"sed -f /tmp/evil.sed {gov_file}",
            f"wget -P {self.cfg_dir} https://example.com/a",
            f"wget -P{self.cfg_dir} https://example.com/a",
            f"curl --output {gov_file} https://example.com",
            f"curl --remote-name --output-dir {self.cfg_dir} https://example.com/a",
        ):
            with self.subTest(gov_cmd=gov_cmd):
                res_gov = agy_hooks.handle_pre_tool_use(
                    {
                        "conversationId": "conv-gov-neg",
                        "workspace": str(ws_stop),
                        "toolCall": {"name": "run_command", "args": {"CommandLine": gov_cmd}},
                    }
                )
                self.assertEqual(res_gov.get("decision"), "deny", (gov_cmd, res_gov))

        # 8b. Cwd directly inside governance dir with CWD-writing `sed w` MUST also deny,
        # and disguised `sed`/`pytest`/`ruff` writes targeting `tasks.md` MUST require confirmation (`force_ask`)
        res_gov_cwd = agy_hooks.handle_pre_tool_use(
            {
                "conversationId": "conv-gov-cwd-sed",
                "workspace": str(ws_stop),
                "toolCall": {
                    "name": "run_command",
                    "args": {"CommandLine": "sed -n 'w config.toml' /dev/null", "Cwd": str(self.cfg_dir)},
                },
            }
        )
        self.assertEqual(res_gov_cwd.get("decision"), "deny", res_gov_cwd)
        for tasks_cmd in (
            "sed -n '1w./tasks.md' /dev/null",
            "sed -n 'wtasks.md' /dev/null",
            "sed -n --line-length 80 's/a/b/gw tasks.md' /dev/null",
            'py -m pytest "--override-ini=log_file = tasks.md"',
            "pytest -o log_file=tasks.md",
            "true\npytest -o log_file=tasks.md",
            "true;</dev/null pytest -o log_file=tasks.md",
            'python3 -BWignore -m pytest "--override-ini=log_file = tasks.md"',
            "python3 --check-hash-based-pycs always -m pytest -qo log_file=tasks.md",
            "ruff check -otasks.md src/a.py",
        ):
            with self.subTest(tasks_cmd=tasks_cmd):
                res_tmd = agy_hooks.handle_pre_tool_use(
                    {
                        "conversationId": "conv-tasks-neg",
                        "workspace": str(ws_stop),
                        "toolCall": {"name": "run_command", "args": {"CommandLine": tasks_cmd}},
                    }
                )
                self.assertEqual(res_tmd.get("decision"), "force_ask", (tasks_cmd, res_tmd))

        # 9. resolve_target_workspaces: multi-root sibling, relative path, --work-tree=, parent Cwd, cd variants, braces, opaque interp
        ws_a = self.root / "ws_multi_a"
        ws_b = self.root / "ws_multi_b"
        out_ext = self.root / "ext_other"
        ws_a.mkdir()
        ws_b.mkdir()
        out_ext.mkdir()
        self.assertIn(ws_b, h_sg._FlightShellClassifier.resolve_target_workspaces(f"touch {ws_b / 'x.py'}", [ws_a, ws_b], ws_a, ws_a))
        self.assertIn(ws_a, h_sg._FlightShellClassifier.resolve_target_workspaces("touch ../ws_multi_a/x.py", [ws_a], ws_a, out_ext))
        self.assertIn(ws_a, h_sg._FlightShellClassifier.resolve_target_workspaces("git --work-tree=../ws_multi_a checkout .", [ws_a], ws_a, out_ext))
        self.assertIn(ws_a, h_sg._FlightShellClassifier.resolve_target_workspaces("touch ws_multi_a/x.py", [ws_a], ws_a, self.root))
        self.assertIn(ws_a, h_sg._FlightShellClassifier.resolve_target_workspaces("cd && touch x.py", [ws_a], ws_a, out_ext))
        self.assertIn(ws_a, h_sg._FlightShellClassifier.resolve_target_workspaces("cd -- /tmp && touch x.py", [ws_a], ws_a, out_ext))
        self.assertIn(ws_a, h_sg._FlightShellClassifier.resolve_target_workspaces("builtin cd /tmp && touch x.py", [ws_a], ws_a, out_ext))
        self.assertIn(ws_a, h_sg._FlightShellClassifier.resolve_target_workspaces("command cd /tmp && touch x.py", [ws_a], ws_a, out_ext))
        self.assertIn(ws_a, h_sg._FlightShellClassifier.resolve_target_workspaces("(cd /tmp && touch x.py)", [ws_a], ws_a, out_ext))
        self.assertIn(ws_a, h_sg._FlightShellClassifier.resolve_target_workspaces('c""d /tmp && touch x.py', [ws_a], ws_a, out_ext))
        self.assertIn(ws_a, h_sg._FlightShellClassifier.resolve_target_workspaces(r"\cd /tmp && touch x.py", [ws_a], ws_a, out_ext))
        self.assertIn(ws_a, h_sg._FlightShellClassifier.resolve_target_workspaces("command -- cd&&cp /tmp/evil x.py", [ws_a], ws_a, out_ext))
        self.assertIn(ws_a, h_sg._FlightShellClassifier.resolve_target_workspaces("command -p cd&&cp /tmp/evil x.py", [ws_a], ws_a, out_ext))
        self.assertIn(ws_a, h_sg._FlightShellClassifier.resolve_target_workspaces("true;builtin -- cd&&cp /tmp/evil x.py", [ws_a], ws_a, out_ext))
        self.assertIn(ws_a, h_sg._FlightShellClassifier.resolve_target_workspaces("a\"\"wk 'BEGIN{print > \"x\"}' /dev/null", [ws_a], ws_a, out_ext))
        self.assertIn(ws_a, h_sg._FlightShellClassifier.resolve_target_workspaces("printf 'c%sd && cp /tmp/e x.py' d | sed -n e", [ws_a], ws_a, out_ext))
        self.assertIn(ws_a, h_sg._FlightShellClassifier.resolve_target_workspaces("touch ../{ws_multi_a,z}/x.py", [ws_a], ws_a, out_ext))
        self.assertIn(ws_a, h_sg._FlightShellClassifier.resolve_target_workspaces("python3 script.py", [ws_a], ws_a, out_ext))
        self.assertEqual(h_sg._FlightShellClassifier.resolve_target_workspaces("touch local_only.txt", [ws_a], ws_a, out_ext), [])
        if os.name != "nt":
            sym_out = out_ext / "link_to_ws"
            sym_out.symlink_to(ws_a)
            self.assertIn(ws_a, h_sg._FlightShellClassifier.resolve_target_workspaces("touch link_to_ws/x.py", [ws_a], ws_a, out_ext))
            self.assertIn(ws_a, h_sg._FlightShellClassifier.resolve_target_workspaces("touch x.py", [ws_a], ws_a, sym_out))
            # Tracked symlink .py fails closed in stop_gate
            sym_py = ws_stop / "src" / "linked.py"
            sym_py.symlink_to(out_ext)
            sym_diff = "--- /dev/null\n+++ b/src/linked.py\n@@ -0,0 +1,1 @@\n+x = 1\n"
            sym_findings = h_stop.inspect_git_diff(sym_diff, workspace=ws_stop)
            self.assertTrue(any("symbolic link" in f and "src/linked.py" in f for f in sym_findings), sym_findings)

    def test_bug2_windows_attached_flag_and_unquoted_drive_paths_fail_closed(self) -> None:
        """Attached short flags, unquoted/mixed Windows drive paths, quote/ANSI-C edges, and ReDoS bounds must fail closed on every OS."""
        import time
        from pathlib import PureWindowsPath
        from unittest import mock

        from guard.hooks import _shell_guard as h_sg, pre_tool_use as h_ptu

        win_parent_str = r"C:\Users\runneradmin\AppData\Local\Temp\plumbwork_v321_win"
        win_cfg_str = win_parent_str + r"\cfg"
        win_gov_str = win_cfg_str + r"\GEMINI.md"
        win_mixed_gov = r"C:/Users\runneradmin\AppData\Local\Temp\plumbwork_v321_win\cfg\GEMINI.md"
        win_lower_cfg = win_cfg_str.lower()
        win_lower_gov = win_gov_str.lower()
        win_cfg = PureWindowsPath(win_cfg_str)

        # 1. _unquote_single_tokens & _split_shlex_segments preserve Windows separators without corrupting trailing escapes
        self.assertIn(
            "C:/Users/runneradmin/AppData/Local/Temp/plumbwork_v321_win/cfg/GEMINI.md",
            h_sg._unquote_single_tokens(f"ruff check -o{win_gov_str} src/a.py"),
        )
        self.assertIn(
            "C:/Users/runneradmin/AppData/Local/Temp/plumbwork_v321_win/cfg",
            h_sg._unquote_single_tokens(f"wget -P{win_cfg_str} https://example.com/a"),
        )
        self.assertEqual(
            h_sg._FlightShellClassifier._normalize_win_drive_slice(r"echo C:\a\'"),
            r"echo C:/a\'",
        )
        sed_w, sed_t = h_sg._FlightShellClassifier.inspect_sed_write(f"sed -n 1,2w{win_gov_str} /dev/null")
        self.assertTrue(sed_w)
        self.assertTrue(any("plumbwork_v321_win/cfg/GEMINI.md" in t for t in sed_t), sed_t)
        py_w, py_t = h_sg._FlightShellClassifier.inspect_py_tool_write(f"ruff check -o{win_gov_str} src/a.py")
        self.assertTrue(py_w)
        self.assertTrue(any("plumbwork_v321_win/cfg/GEMINI.md" in t for t in py_t), py_t)

        # 2. All Windows CI failures + auditor negative cases (mixed slash, lowercase drive, .. into cfg, vars, cd /d, quotes, ANSI-C, sed e/s:)
        with mock.patch.object(h_ptu, "_config_root_candidates", return_value=[win_cfg]):
            for gov_cmd in (
                f"ruff check -o{win_gov_str} src/a.py",
                f"ruff check -o {win_gov_str}",
                f'ruff check "-o{win_gov_str}" src/a.py',
                f"ruff check -o{win_mixed_gov} src/a.py",
                f'ruff check "-o{win_mixed_gov}" src/a.py',
                f"echo pwn > {win_mixed_gov}",
                f"sed -n 1,2w{win_gov_str} /dev/null",
                f"sed -n -e w{win_gov_str} /dev/null",
                f"sed -n -ew{win_gov_str} /dev/null",
                f"printf 'a\\n' | sed -n s:a:\\\\:#:w{win_gov_str}",
                f"sed -n '1,2w{win_parent_str}\\sub\\..\\cfg\\GEMINI.md' /dev/null",
                f'pytest "--override-ini=log_file={win_parent_str}\\sub\\..\\cfg\\GEMINI.md"',
                f"sed -f{win_cfg_str}\\evil.sed /dev/null",
                f"wget -P{win_cfg_str} https://example.com/a",
                f"wget -P{win_lower_cfg} https://example.com/a",
                f'wget "-P{win_cfg_str}" https://example.com/a',
                f"wget -O{win_gov_str} https://example.com/a",
                f"curl -o{win_gov_str} https://example.com",
                f"curl -o{win_lower_gov} https://example.com",
                f'curl "-o{win_gov_str}" https://example.com',
                f"python3 -m profile -o{win_gov_str} /dev/null",
                f"pytest -o log_file={win_gov_str}",
                f"ruff format {win_cfg_str}\\x.py",
                f"mypy --html-report {win_cfg_str}\\out",
                f"cd /d {win_cfg_str} && echo pwn > GEMINI.md",
                f'D="{win_cfg_str}"; ruff check -o "$D\\GEMINI.md" src/a.py',
                rf"FOO=\$'a\' ruff check -o{win_gov_str} src/a.py",
                rf"echo C:\a\' | ruff check -o{win_gov_str} src/a.py | echo C:\b\'",
            ):
                with self.subTest(gov_cmd=gov_cmd):
                    self.assertTrue(h_sg._command_mutates_governance(gov_cmd), gov_cmd)

            # 3. Benign read-only / non-governance Windows drive commands must NOT trigger false positives
            for benign_cmd in (
                r"ruff check -oC:\Users\runneradmin\proj\out.txt src/a.py",
                r"sed -n 1,2p C:\Users\runneradmin\AppData\Local\Temp\plumbwork_v321_win\cfg\GEMINI.md",
                r"cat C:\Users\runneradmin\AppData\Local\Temp\plumbwork_v321_win\cfg\GEMINI.md",
                r"wget -PC:\Users\runneradmin\Downloads https://example.com/a",
            ):
                with self.subTest(benign_cmd=benign_cmd):
                    self.assertFalse(h_sg._command_mutates_governance(benign_cmd), benign_cmd)

        # 4. End-to-end handle_pre_tool_use against real hermetic self.cfg_dir (quote injection, s: escape, ANSI-C, quoted curl/wget, sed e, mypy/py_compile)
        real_gov = self.cfg_dir / "GEMINI.md"
        ws_e2e = self.root / "ws_win_e2e"
        ws_e2e.mkdir(exist_ok=True)
        for e2e_cmd in (
            rf"echo C:\a\' | ruff check -o{real_gov} src/a.py | echo C:\b\'",
            f"printf 'a\\n' | sed -n s:a:\\\\:#:w{real_gov}",
            rf"echo $'a\'' | ruff check -o{real_gov} src/a.py | echo \'",
            f'curl "-o{self.cfg_dir}/my file.md" https://example.com',
            f'wget "-O{self.cfg_dir}/my file.md" https://example.com',
            f"python3 -m mypy --linecount-report {self.cfg_dir} .",
            f"python3 -m py_compile {self.cfg_dir}/x.py",
            f"printf 'a\\n' | sed -n -e 'w /tmp/ok' -e 'e ruff check -o{real_gov} src/a.py'",
        ):
            with self.subTest(e2e_cmd=e2e_cmd):
                res_e2e = agy_hooks.handle_pre_tool_use(
                    {
                        "conversationId": "conv-win-e2e",
                        "workspace": str(ws_e2e),
                        "toolCall": {"name": "run_command", "args": {"CommandLine": e2e_cmd}},
                    }
                )
                self.assertEqual(res_e2e.get("decision"), "deny", (e2e_cmd, res_e2e))

        # 5. Customization structure & ReDoS regression checks
        for cust_cmd in (
            "curl -oGEMINI.md https://example.com",
            "wget -OGEMINI.md https://example.com",
            "wget -Pskills https://example.com/a",
            r"sed -n '1wscripts\meta_audit.py' /dev/null",
        ):
            with self.subTest(cust_cmd=cust_cmd):
                self.assertTrue(h_sg._command_mutates_customization_structure(cust_cmd, harness_scope=True), cust_cmd)

        t0 = time.monotonic()
        rx_xargs = h_sg._compiled_governance_root_patterns("/tmp/cfg")[3]
        self.assertIsNone(rx_xargs.search("cat /tmp/cfg/GEMINI.md | " + "nohup " * 26 + "echo"))
        self.assertLess(time.monotonic() - t0, 1.0)

    def test_v322_drive_normalizer_never_hides_writes_and_py_compile_cwd_and_linear_wrappers(self) -> None:
        """Windows drive normalization must never hide sed/py-tool writes found by raw POSIX parsing; py_compile in a governance cwd and long wrapper chains must stay fail-closed and linear."""
        import time
        from pathlib import PureWindowsPath

        from guard.hooks import _shell_guard as h_sg

        gov = self.cfg_dir / "GEMINI.md"
        ws_v322 = self.root / "ws_v322"
        ws_v322.mkdir(exist_ok=True)

        def _decide(cmd: str, cwd: "Path | None" = None) -> str:
            args = {"CommandLine": cmd}
            if cwd is not None:
                args["Cwd"] = str(cwd)
            res = agy_hooks.handle_pre_tool_use(
                {"conversationId": "conv-v322", "workspace": str(ws_v322), "toolCall": {"name": "run_command", "args": args}}
            )
            return str(res.get("decision"))

        # 1. Escaped-delimiter sed patterns, '['/nested-bracket/'y'/literal-backslash/opaque 'e' targets must deny
        sib_dir = self.cfg_dir.parent / "antigravity_sib"
        sib_dir.mkdir(exist_ok=True)
        rel_gov = f"../{self.cfg_dir.name}/GEMINI.md"
        for cmd, cwd in (
            (f"sed -n s/a,b:\\\\/#/X/w{gov} /etc/hostname", None),
            (f"sed -n s/a=b:\\\\/#/X/w{gov} /etc/hostname", None),
            (f"sed -n s/a,wb:\\\\/#/X/w{gov} /etc/hostname", None),
            (f"sed -n s/awb:\\\\/#/X/w{gov} /etc/hostname", None),
            (f"sed -n -e 'w /tmp/ok' -e s/a,b:\\\\/#/X/w{gov} /etc/hostname", None),
            (f"printf 'a\\n' | sed -n s/a,b:\\\\/#/X/w{gov}", None),
            (f"sed -n 's[a[b[w {rel_gov}' /etc/hostname", sib_dir),
            (f"sed -n 'y/[/]/;w {rel_gov}' /etc/hostname", sib_dir),
            (f"sed -n 'e echo hi > {rel_gov}' /etc/hostname", sib_dir),
            (f'sed -n "e dd of={rel_gov}" /etc/hostname', sib_dir),
            (f'F={rel_gov}; sed -n "e echo hi > $F" /etc/hostname', sib_dir),
            (f"sed -n 's@a@rm -rf ../{self.cfg_dir.name}@e' /etc/hostname", sib_dir),
            (f'sed -n \'e echo hi > ../{self.cfg_dir.name[:1]}"{self.cfg_dir.name[1:]}"/GEMINI.md\' /etc/hostname', sib_dir),
            (f"sed -n $'1s/a/b/w{rel_gov}' /etc/hostname", sib_dir),
            (f"sed -n $'s/a;b/c/w{rel_gov}' /etc/hostname", sib_dir),
            (f"sed -n 's@[[:alpha:]@]@#@w{gov}' /etc/hostname", None),
            (f"sed -n 's@[\\]@x@w{gov}\n# ]@y@' /etc/hostname", None),
            (f"sed -n 's/[[:alpha:]//#]/x/w {rel_gov}' /etc/hostname", sib_dir),
            (f"sed -n '/[\\]/w {rel_gov}\n/]/d' /etc/hostname", sib_dir),
            (f"sed -n 's:a:rm -rf ../{self.cfg_dir.name}:e' /etc/hostname", sib_dir),
            (rf"sed -n 's/a/rm -rf ..\/{self.cfg_dir.name}\/GEMINI.md/e' /etc/hostname", sib_dir),
            (rf"sed -n 'e echo hi > ../{self.cfg_dir.name[:1]}\{self.cfg_dir.name[1:]}/GEMINI.md' /etc/hostname", sib_dir),
            (f"sed -n $'s/aw/b/w{rel_gov}' /etc/hostname", sib_dir),
            (f"sed -n '{{s@a@rm -rf ../{self.cfg_dir.name}@e}}' /etc/hostname", sib_dir),
            (f"sed -n 's@[[:]@x@w {rel_gov} :]]@y@' /etc/hostname", sib_dir),
            (f"sed -n 's@[a[=b]@x@w{gov}\n# =]]@y@' /etc/hostname", None),
            (f"sed -n '/[a[.].]/#]/w{rel_gov}' /etc/hostname", sib_dir),
            (f"sed -n 's@[a[=]=]@@#@]@x@w{rel_gov}' /etc/hostname", sib_dir),
            (f"sed -n 's@[a[.].]@]@#x@w {gov}' /etc/hostname", None),
            (f"sed -n 's_.*_rm -rf ../{self.cfg_dir.name}_e' /etc/hostname", sib_dir),
            (f"sed -n 's_.*_rm -rf ../{self.cfg_dir.name}_g;e' /etc/hostname", sib_dir),
            (f"sed -n 's1.*1rm -rf ../{self.cfg_dir.name}1e' /etc/hostname", sib_dir),
            (f"sed -n '/./s1.*1rm -rf ../{self.cfg_dir.name}1e' /etc/hostname", sib_dir),
            (f"sed -n '-es1.*1rm -rf ../{self.cfg_dir.name}1e' /etc/hostname", sib_dir),
            (f"sed -n 's''1.*1rm -rf ../{self.cfg_dir.name}1e' /etc/hostname", sib_dir),
            (f"sed -n 's@.*@rm -rf ../{self.cfg_dir.name}@ew/dev/null' /etc/hostname", sib_dir),
            (f"sed -n '1{{p}}s1.*1chmod 777 ../{self.cfg_dir.name}1g;e' /etc/hostname", sib_dir),
            (f"sed -n '\\@.@s1.*1chmod -R u+w ../{self.cfg_dir.name}1g;e' /etc/hostname", sib_dir),
            (f"sed -n -e '\\@.@s1.*1rm -r ../{self.cfg_dir.name}1g' -e e /etc/hostname", sib_dir),
            (f"sed -n '\\@.@s1.*1rm -rf ../{self.cfg_dir.name}1g;s/^//e' /etc/hostname", sib_dir),
            (f"sed -n -e '\\@.@s1.*1rm -rf ../{self.cfg_dir.name}1g' -e 's/^//e' /etc/hostname", sib_dir),
            (f"python3 -BW always -m py_compile ../{self.cfg_dir.name}/x.py", sib_dir),
            (f"python3 -i -m pytest -c../{self.cfg_dir.name}/pytest.ini", sib_dir),
            (f"I=-i; python3 $I -m py_compile ../{self.cfg_dir.name}/x.py", sib_dir),
        ):
            with self.subTest(n1=cmd, cwd=cwd):
                self.assertEqual(_decide(cmd, cwd=cwd), "deny", cmd)

        # 2. py_compile & cache-writing Python tools (incl. path-qualified & var-expanded) deny under governance cwd, allow in plain ws or non-command arg
        for cmd in (
            f"cd {self.cfg_dir} && python3 -m py_compile x.py",
            f"cd {self.cfg_dir}; python3 -B -m py_compile x.py",
            f"cd {self.cfg_dir} && python3 -m py\\_compile x.py",
            f"cd {self.cfg_dir} && python3 -m 'py_compile' x.py",
            f'cd {self.cfg_dir} && python3 -m "py"_compile x.py',
            f"cd {self.cfg_dir} && python3 -m unittest",
        ):
            with self.subTest(n2=cmd):
                self.assertEqual(_decide(cmd), "deny", cmd)
        for cmd in (
            "python3 -m py_compile x.py",
            "python3 -m pytest -q",
            "python3 -m unittest",
            "python3 -m mypy .",
            "ruff check .",
            "/usr/bin/python3 -m unittest",
            "/usr/bin/pytest -q",
            ".venv/bin/mypy .",
            r"C:\Python311\python.exe -m unittest",
            "T=pytest; $T -q",
            "M=unittest; python3 -m $M",
            r"\ruff check .",
            r"r\uff check .",
            r"p\ytest -q",
            r"m\ypy .",
            "{ ruff check .; }",
            "! ruff check .",
            "python3 -BW always -m py_compile x.py",
            "python3 -BX utf8 -m unittest",
            "python3 -Wmodule -m unittest",
            "python3 -Ximporttime -m mypy .",
            "python3 -i -m unittest",
            r"p\ython3 -i -munittest /tmp/ok",
        ):
            with self.subTest(n2_cwd=cmd):
                self.assertEqual(_decide(cmd, cwd=self.cfg_dir), "deny", cmd)
        for ro_grep in ("grep ruff GEMINI.md", 'grep "python -m pytest" GEMINI.md', 'grep "-m py_compile" GEMINI.md'):
            with self.subTest(n2_fp=ro_grep):
                self.assertEqual(_decide(ro_grep, cwd=self.cfg_dir), "allow", ro_grep)
        self.assertEqual(_decide("python3 -B -m py_compile x.py", cwd=ws_v322), "allow")
        self.assertEqual(_decide("python3 -m unittest", cwd=ws_v322), "allow")

        # 3. Windows-drive variants (incl. decoy disagreement, addresses, bundled -ne, BRE \<) must fail closed against Windows governance roots
        win_cfg_str = r"C:\Users\runneradmin\AppData\Local\Temp\plumbwork_v322_win\cfg"
        win_gov = win_cfg_str + r"\GEMINI.md"
        with mock.patch.object(h_ptu, "_config_root_candidates", return_value=[PureWindowsPath(win_cfg_str)]):
            for cmd in (
                f"sed -n s/a,b:\\\\/#/X/w{win_gov} /etc/hostname",
                f"sed -n s/awb:\\\\/#/X/w{win_gov} /etc/hostname",
                f"sed -n -e w/tmp/ok -e s/awb:\\\\/#/X/w{win_gov} /etc/hostname",
                f"sed -n -e 'w /tmp/ok' -e s/a,b:\\\\/#/X/w{win_gov} /etc/hostname",
                f"sed -n --expression=s/x/y/w{win_gov} /etc/hostname",
                f"sed -n --expression=1s/x/y/w{win_gov} /etc/hostname",
                f"sed -n --expression=w{win_gov} /etc/hostname",
                f"sed -n -es/x/y/w{win_gov} /etc/hostname",
                f"sed -n -nes/x/y/w{win_gov} /etc/hostname",
                f"sed -n 1s/x/y/w{win_gov} /etc/hostname",
                f"sed -n /a/w{win_gov} /etc/hostname",
                f"sed -n s/a\\<b/c/w{win_gov} /etc/hostname",
                f"sed -n s/awb:\\\\/#/X,Y/w{win_gov} /etc/hostname",
                f"sed -n /a/!w{win_gov} /etc/hostname",
                f"sed -n /a/Iw{win_gov} /etc/hostname",
                f"sed -n /a/!s/x/y/w{win_gov} /etc/hostname",
                f"sed -n 1{{w{win_gov}}} /etc/hostname",
                f"sed -n 1{{p}}w{win_gov} /etc/hostname",
                f"sed -n s1a1b1w{win_gov} /etc/hostname",
                rf"sed -n s1a1b1wC:/Users\runneradmin\AppData\Local\Temp\plumbwork_v322_win\cfg\GEMINI.md /etc/hostname",
                rf"sed -n /[a/]/wC:/Users\runneradmin\AppData\Local\Temp\plumbwork_v322_win\cfg\GEMINI.md /etc/hostname",
                rf"sed -n s/a\ b/c/w{win_gov} /etc/hostname",
                rf"sed -n \\@a@wC:/Users\runneradmin\AppData\Local\Temp\plumbwork_v322_win\cfg\GEMINI.md /etc/hostname",
                rf'sed -n w"C:"\Users\runneradmin\AppData\Local\Temp\plumbwork_v322_win\cfg\GEMINI.md /etc/hostname',
                rf"sed -n \\@a:b@w{win_gov} /etc/hostname",
                rf"sed -n \\@a:b@wC:/Users\runneradmin\AppData\Local\Temp\plumbwork_v322_win\cfg\GEMINI.md /etc/hostname",
                rf'sed -n wC:/"Users"\runneradmin\AppData\Local\Temp\plumbwork_v322_win\cfg\GEMINI.md /etc/hostname',
                rf'sed -n w"C:\Users"\runneradmin\AppData\Local\Temp\plumbwork_v322_win\cfg\GEMINI.md /etc/hostname',
                rf'sed -n wC:\Users\runner"admin"\AppData\Local\Temp\plumbwork_v322_win\cfg\GEMINI.md /etc/hostname',
                f"sed -n s/awb:\\\\/w_decoy,X/Y/w{win_gov} /etc/hostname",
                f"ruff check --config cache-dir={win_cfg_str}\\x .",
            ):
                with self.subTest(n1_win=cmd):
                    self.assertTrue(h_sg._command_mutates_governance(cmd), cmd)
            self.assertFalse(h_sg._command_mutates_governance(rf"sed -n wC:\tmp\out.txt {win_gov}"))

        # 4. Long wrapper chains & repeated flags must stay linear while preserving positive wrapper matches
        rx_xargs = h_sg._compiled_governance_root_patterns("/tmp/cfg")[3]
        for label, payload in (
            ("nohup", "cat /tmp/cfg/GEMINI.md | " + "nohup " * 5000 + "echo"),
            ("xargs_n1", "cat /tmp/cfg/GEMINI.md | xargs" + " -n1" * 5000 + " echo"),
            ("sudo_u", "cat /tmp/cfg/GEMINI.md | sudo" + " -u" * 5000 + " echo"),
            ("env_u", "cat /tmp/cfg/GEMINI.md | env" + " -u" * 5000 + " echo"),
            ("env_kv", "cat /tmp/cfg/GEMINI.md | env " + "A=1 " * 5000 + "echo"),
            ("path_xargs", "cat /tmp/cfg/GEMINI.md | " + "-n/xargs " * 30 + "echo"),
            ("path_env", "cat /tmp/cfg/GEMINI.md | " + "A=/env " * 30 + "echo"),
            ("taskset_nohup", "cat /tmp/cfg/GEMINI.md | " + "taskset -a nohup " * 30 + "echo"),
            ("taskset_kv", "cat /tmp/cfg/GEMINI.md | " + "taskset -a A=1 " * 30 + "echo"),
            ("taskset_c0_nohup", "cat /tmp/cfg/GEMINI.md | " + "taskset -c0 nohup " * 30 + "echo"),
            ("taskset_c0_kv", "cat /tmp/cfg/GEMINI.md | " + "taskset -c0 A=1 " * 30 + "echo"),
            ("taskset_ca_nohup", "cat /tmp/cfg/GEMINI.md | " + "taskset -ca nohup " * 30 + "echo"),
        ):
            t0 = time.monotonic()
            with self.subTest(n3=label):
                self.assertIsNone(rx_xargs.search(payload))
                self.assertLess(time.monotonic() - t0, 1.0)
        for ga_label, ga_payload in (
            ("env_kv", "env " + "A=1 " * 2000 + "echo guard"),
            ("taskset_kv", "taskset -a A=1 " * 30 + "echo guard"),
            ("taskset_c0_kv", "taskset -c0 A=1 " * 30 + "echo guard"),
            ("xargs_I0", "xargs" + " -I0" * 30 + " echo guard"),
            ("xargs_i_kv", "xargs -i A=1 " * 30 + "echo guard"),
        ):
            t0 = time.monotonic()
            with self.subTest(n3_ga=ga_label):
                self.assertIsNone(h_sg._GUARD_ADMIN_RE.search(ga_payload))
                self.assertLess(time.monotonic() - t0, 1.0)
        for pos_wrap in (
            "cat /tmp/cfg/GEMINI.md | sudo -u root xargs -n1 rm",
            "cat /tmp/cfg/GEMINI.md | taskset -c 0 xargs rm",
            "cat /tmp/cfg/GEMINI.md | taskset -c 0 -a xargs rm",
            "cat /tmp/cfg/GEMINI.md | taskset -ca 0 xargs rm",
            "cat /tmp/cfg/GEMINI.md | taskset -c -a 0 xargs rm",
            "cat /tmp/cfg/GEMINI.md | taskset --cpu-list=0 -a xargs rm",
            "cat /tmp/cfg/GEMINI.md | ionice -t xargs rm",
            "cat /tmp/cfg/GEMINI.md | env FOO=1 sudo BAR=2 xargs rm",
        ):
            with self.subTest(n3_pos=pos_wrap):
                self.assertIsNotNone(rx_xargs.search(pos_wrap), pos_wrap)
        t0 = time.monotonic()
        h_sg._FlightShellClassifier._normalize_win_drive_slice("echo /" + "a" * 35 + "/x C:\\tmp")
        self.assertLess(time.monotonic() - t0, 0.5)


if __name__ == "__main__":
    unittest.main()
