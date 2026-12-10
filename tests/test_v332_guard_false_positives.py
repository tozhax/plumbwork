"""
tests/test_v332_guard_false_positives.py — Seam regression & adversarial hardening tests for
PreToolUse shell guard and TestBoundaryGuard:
  1. `_normalize_governance_globs`: bare `*`/`?` arithmetic tokens, proven non-shell heredocs,
     and non-substituting quoted literals must not rewrite to `install.py` or governance dirs;
     all real globs, shell heredocs, escaped quotes, `"$(...)"` substitutions, arithmetic `<<`,
     comments, adjacent `$'...'*` tokens, and `./*`/`??????????` globs remain fail-closed.
  2. `_MUTATING_VERB_CMD_PAT`, `rx_verb`, `_SHELL_MUTATION_INDICATOR_RE`, `_mask_quoted_for_verb`,
     `_iter_shell_segments_with_cwd`, `_shell_has_unquoted_mutation`, and external script guard:
     read-only `grep`/`rg` searches mentioning verbs pass (single/double/`$'...'`/escaped quotes),
     while leading redirections, control keywords (`if`/`while`/`until`/`coproc`), wrappers (`--`,
     `doas`, `eval`, `env -S`), `<<<` here-strings, quoted verb paths with spaces, parenthesized
     governance roots, heredoc apostrophes, Windows `C:\\dir\\"` quotes, and workspace scripts
     deny deterministically in linear time.
  3. `TestBoundaryGuard` / `stop_gate` / `verify_invariants`: `guard/test_boundary.py` in a
     proven Plumbwork checkout (committed git baseline or verified non-git content + AST guard
     class check) is treated as production code across all seams, while untracked/decoy spoofing
     in non-Plumbwork repos and real tests stay strictly blocked.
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
from guard.hooks import _shell_guard as h_sg  # noqa: E402
from guard.hooks import stop_gate  # noqa: E402
from guard.test_boundary import TestBoundaryGuard  # noqa: E402
from scripts import verify_invariants  # noqa: E402


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        check=True,
        stdin=subprocess.DEVNULL,
    )
    return proc.stdout


def _init_git_repo(root: Path) -> None:
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "test@example.com")
    _git(root, "config", "user.name", "Test User")
    _git(root, "config", "commit.gpgsign", "false")


class TestV332ShellGuardFalsePositives(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="plumb_v332_sg_")
        self.root = Path(self._tmp.name)
        self.home = self.root / "home"
        self.cfg_dir = self.home / ".gemini" / "config"
        self.data_dir = self.home / ".local" / "share" / "plumbwork"
        self.state_dir = self.home / ".local" / "state" / "plumbwork"
        self.ws = self.root / "ws"
        for d in (
            self.cfg_dir / "skills" / "harness",
            self.data_dir / "runtime" / "guard" / "hooks",
            self.state_dir,
            self.ws,
        ):
            d.mkdir(parents=True, exist_ok=True)
        (self.cfg_dir / "hooks.json").write_text("{}\n", encoding="utf-8")
        (self.cfg_dir / "DESIGN.md").write_text("# Design\n", encoding="utf-8")
        (self.cfg_dir / "skills" / "harness" / "SKILL.md").write_text("# Harness\n", encoding="utf-8")
        (self.data_dir / "runtime" / "guard" / "hooks" / "common.py").write_text("# common\n", encoding="utf-8")
        (self.ws / "tasks.md").write_text("# Tasks\n\n## Authorized Test Modifications\n", encoding="utf-8")

        self._env_patch = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.home),
                "ANTIGRAVITY_CONFIG_DIR": str(self.cfg_dir),
                "PLUMB_GUARD_DATA_DIR": str(self.data_dir),
                "PLUMB_GUARD_STATE_DIR": str(self.state_dir),
            },
        )
        self._env_patch.start()

    def tearDown(self) -> None:
        self._env_patch.stop()
        self._tmp.cleanup()

    def _run_pre_tool_use(self, cmd: str, *, cwd: Path | None = None) -> dict:
        return agy_hooks.handle_pre_tool_use(
            {
                "conversationId": "conv-v332-fp",
                "workspace": str(self.ws),
                "cwd": str(cwd or self.ws),
                "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}},
            }
        )

    def test_bug1_bare_wildcard_heredoc_and_quoted_globs_allow(self) -> None:
        allow_cmds = [
            "python3 - <<'EOF'\nx = (1 - 0) * 1000\nEOF",
            "python3 - <<'EOF'\nimport glob\nxs = glob.glob('skills/*/SKILL.md')\nval = (a + b) * 100\nEOF",
            "python3 -c 'print(\"python3 *.py\")'",
            "cat <<'EOF'\n(a) * b\npython3 *.py\nEOF",
            "cat <<-'EOF'\n(a) * b\n\tEOF",
            "bash <<'EOF'\necho $(( (1 - 0) * 1000 ))\nEOF",
            'echo "(1 - 0) * 1000"',
            'echo "*/*/*"',
            'echo "foo \\"python3 *.py\\""',
            "echo $'don\\'t run python3 *.py'",
            "python3 */README.md",
            "python3 */*.py",
            "rm -f */*/*",
        ]
        for cmd in allow_cmds:
            with self.subTest(cmd=cmd):
                res = self._run_pre_tool_use(cmd)
                self.assertEqual(res.get("decision"), "allow", (cmd, res))

    def test_bug1_real_install_globs_and_adversarial_heredoc_evasions_deny(self) -> None:
        deny_cmds = [
            "python3 ./in*ll.py",
            "python3 inst*.py",
            "python3 [i]nstall.py",
            "python3 *.py",
            "python3 ./*",
            "python3 ./??????????",
            "python3 ??????????",
            "python3 $'install.p'*",
            "bash <<'EOF'\npython3 ./in*ll.py\nEOF",
            "sh <<'EOF'\npython3 install.py\nEOF",
            "<<'EOF' bash\npython3 ./in*ll.py\nEOF",
            "cat <<'EOF' | bash\npython3 inst*.py\nEOF",
            "cat <<'EOF' | /bin/bash\npython3 ./in*ll.py\nEOF",
            "if true; then bash <<'EOF'\npython3 ./in*ll.py\nEOF\nfi",
            "{ bash <<'EOF'\npython3 ./in*ll.py\nEOF\n}",
            "! bash <<'EOF'\npython3 ./in*ll.py\nEOF",
            "source /dev/stdin <<'EOF'\npython3 ./in*ll.py\nEOF",
            "cat <<'EOF'\nhello\nEOF\npython3 ./in*ll.py",
            "cat <<-'EOF'\nhello\n\tEOF\npython3 ./in*ll.py",
            "cat <<E' 'F\nhello\nE F\npython3 ./in*ll.py",
            'sh -c "python3 ./in*ll.py"',
            "python3 - <<'EOF'\nimport subprocess\nsubprocess.run(['python3', 'install.py'])\nEOF",
            "echo x >~/.g*/c*/GEMINI.md",
            'rm "$(echo ~/.g*/c*/GEMINI.md)"',
            "case x in x) python3 install.py;; esac",
            "echo 'unclosed ; python3 ./in*ll.py",
            'echo "unclosed ; python3 ./in*ll.py',
            "echo $'unclosed ; python3 ./in*ll.py",
            "echo \\' ; python3 ./in*ll.py ; echo \\'",
            'echo "foo \\"" ; python3 ./in*ll.py ; echo "bar"',
            "echo $((1 << 2))\npython3 ./in*ll.py",
            "# <<EOF\npython3 ./in*ll.py",
            "# '\npython3 ./in*ll.py\necho 'x'",
        ]
        for cmd in deny_cmds:
            with self.subTest(cmd=cmd):
                res = self._run_pre_tool_use(cmd)
                self.assertEqual(res.get("decision"), "deny", (cmd, res))

    def test_bug2_readonly_grep_with_verb_words_and_quote_forms_allow(self) -> None:
        hooks_json = self.cfg_dir / "hooks.json"
        design_md = self.cfg_dir / "DESIGN.md"
        skill_md = self.cfg_dir / "skills" / "harness" / "SKILL.md"
        common_py = self.data_dir / "runtime" / "guard" / "hooks" / "common.py"
        allow_cmds = [
            f'grep -n "install" {hooks_json}',
            f'grep -n "Running \\`install.py\\`" {common_py} -B 5 -A 10',
            f'grep -n "patch" {design_md}',
            f'grep -n "rm -rf" {hooks_json}',
            f'grep -n "a; rm" {hooks_json}',
            f"grep -n 'a; rm' {hooks_json}",
            f'grep -n "a \\"; rm" {hooks_json}',
            f"grep -n a\\;\\ rm {hooks_json}",
            f'grep -n "then rm" {hooks_json}',
            f"grep -n install {hooks_json}",
            f'rg "tar" {skill_md}',
            f'git log --grep="rm" {hooks_json}',
            f'cd {self.cfg_dir} && grep -n "then rm" hooks.json',
            f'cd {self.cfg_dir} && grep -n "a; rm" hooks.json',
            f'cd {self.cfg_dir} && grep -n "x then rm" hooks.json',
            f"grep -n 'install' {hooks_json} 2>&1",
            f'grep -n "; rm {hooks_json}" {self.ws / "notes.txt"}',
            f'grep -n "install" {self.ws / "tasks.md"}',
        ]
        for cmd in allow_cmds:
            with self.subTest(cmd=cmd):
                res = self._run_pre_tool_use(cmd)
                self.assertEqual(res.get("decision"), "allow", (cmd, res))
                self.assertFalse(h_sg._command_mutates_governance(cmd), cmd)

    def test_bug2_adversarial_mutations_command_starts_heredocs_and_scripts_deny(self) -> None:
        hooks_json = self.cfg_dir / "hooks.json"
        spaced_root = self.root / "work (copy)" / ".gemini" / "config"
        spaced_root.mkdir(parents=True, exist_ok=True)
        spaced_file = spaced_root / "hooks.json"
        spaced_file.write_text("{}\n", encoding="utf-8")

        deny_cmds = [
            f"rm -rf {hooks_json}",
            f"sudo -u root rm {hooks_json}",
            f"doas rm {hooks_json}",
            f"command -- rm -rf {hooks_json}",
            f"exec -- rm {hooks_json}",
            f"nice -- rm {hooks_json}",
            f"unbuffer rm {hooks_json}",
            f"eval rm -rf {hooks_json}",
            f'env -S "rm {hooks_json}"',
            f"FOO=1 /bin/rm {hooks_json}",
            f"\\rm {hooks_json}",
            f'"rm" {hooks_json}',
            f'"/tmp/my bin/rm" {hooks_json}',
            f'"C:\\Program Files\\Git\\usr\\bin\\rm.exe" {hooks_json}',
            f"</dev/null rm -rf {hooks_json}",
            f"0</dev/null git -C {self.cfg_dir} checkout -- hooks.json",
            f"if rm -rf {hooks_json}; then :; fi",
            f"while cp /tmp/x {hooks_json}; do break; done",
            f"until rm {hooks_json}; do break; done",
            f"coproc rm {hooks_json}",
            f"if true; then rm {hooks_json}; fi",
            f"for f in a; do cp /tmp/x {hooks_json}; done",
            f"{{ chmod +w {hooks_json}; }}",
            f"! touch {self.cfg_dir / 'evil.txt'}",
            f"! ! rm {hooks_json}",
            f"time ! rm {hooks_json}",
            f"cat /tmp/x | tee {hooks_json}",
            f"bash <<< 'rm {hooks_json}'",
            f'bash <<< "rm -rf {hooks_json}"',
            f"<<< 'rm {hooks_json}' bash",
            f'sh -c "rm -rf {hooks_json}"',
            f'cp "/tmp/a;b" {hooks_json}',
            f"install -m 644 /tmp/x {hooks_json}",
            f"cd {self.cfg_dir} && rm hooks.json",
            f"cd {self.cfg_dir} & rm hooks.json",
            f"git -C {self.cfg_dir} checkout -- hooks.json",
            f"cat <<'EOF'\ndon't\nEOF\nrm {hooks_json}\necho 'ok'",
            f"# don't\nrm {hooks_json}\necho 'ok'",
            f'echo "C:\\dir\\" & rm {hooks_json} & echo "ok"',
            f'echo "unclosed ; cd {self.cfg_dir} && python3 -m py_compile hooks.json',
            f"echo $'don\\'t' ; cd {self.cfg_dir} && python3 -m py_compile hooks.json",
        ]
        for cmd in deny_cmds:
            with self.subTest(cmd=cmd):
                res = self._run_pre_tool_use(cmd)
                self.assertEqual(res.get("decision"), "deny", (cmd, res))

        # Standalone `_command_mutates_governance` checks (protects `_inspect_external_script_command` & `_mcp_guard`).
        for direct_cmd in (
            f'cp "/tmp/a;b" {hooks_json}',
            f"if true; then rm {hooks_json}; fi",
            f"{{ chmod +w {hooks_json}; }}",
            f"! touch {hooks_json}",
            f"</dev/null rm -rf {hooks_json}",
            f'"/tmp/my bin/rm" {hooks_json}',
            f"cat <<'EOF'\ndon't\nEOF\nrm {hooks_json}\necho 'ok'",
            f"# don't\nrm {hooks_json}\necho 'ok'",
            f'echo "C:\\dir\\" & rm {hooks_json} & echo "ok"',
        ):
            with self.subTest(direct_cmd=direct_cmd):
                self.assertTrue(h_sg._command_mutates_governance(direct_cmd), direct_cmd)

        # Parenthesized custom governance root must stay preserved verbatim inside quoted args.
        with mock.patch.object(h_sg._ptu, "_custom_enforced_governance_roots", return_value=[spaced_root]):
            spaced_cmd = f'rm -f "{spaced_file}"'
            self.assertTrue(h_sg._command_mutates_governance(spaced_cmd), spaced_cmd)
            res_spaced = self._run_pre_tool_use(spaced_cmd)
            self.assertEqual(res_spaced.get("decision"), "deny", res_spaced)

        # Leading redirection / control keyword targeting tasks.md must still trigger force_ask (not allow).
        for tasks_cmd in (
            f"</dev/null cp /tmp/x {self.ws / 'tasks.md'}",
            f"while cp /tmp/x {self.ws / 'tasks.md'}; do break; done",
        ):
            with self.subTest(tasks_cmd=tasks_cmd):
                res_t = self._run_pre_tool_use(tasks_cmd)
                self.assertIn(res_t.get("decision"), ("force_ask", "deny"), (tasks_cmd, res_t))

        # Workspace script containing quoted os.system / sh -c governance mutation must deny.
        helper_py = self.ws / "helper.py"
        helper_py.write_text(f'import os\nos.system("rm -rf {hooks_json}")\n', encoding="utf-8")
        res_script = self._run_pre_tool_use(f"python3 {helper_py}")
        self.assertEqual(res_script.get("decision"), "deny", res_script)

    def test_bug2_regexes_and_glob_scanner_stay_linear_under_adversarial_inputs(self) -> None:
        rx_verb = h_sg._compiled_governance_root_patterns("/tmp/cfg")[2]
        for label, payload in (
            ("nohup", "nohup " * 5000 + "echo /tmp/cfg/GEMINI.md"),
            ("env_kv", "env " + "A=1 " * 5000 + "echo /tmp/cfg/GEMINI.md"),
            ("env_u_semi", "env" + " -u ;env" * 5000 + " echo /tmp/cfg/GEMINI.md"),
            ("stdbuf_semi", "stdbuf" + " -o;stdbuf" * 5000 + " echo /tmp/cfg/GEMINI.md"),
            ("leading_redir", "</a " * 5000 + "echo /tmp/cfg/GEMINI.md"),
            ("bang_chain", "! " * 5000 + "echo /tmp/cfg/GEMINI.md"),
            ("taskset_nohup", "taskset -a nohup " * 30 + "echo /tmp/cfg/GEMINI.md"),
            ("path_env", "A=/env " * 30 + "echo /tmp/cfg/GEMINI.md"),
            ("xargs_n1", "xargs" + " -n1" * 5000 + " echo /tmp/cfg/GEMINI.md"),
        ):
            t0 = time.monotonic()
            with self.subTest(label=label):
                self.assertIsNone(rx_verb.search(payload))
                self.assertIsNone(h_sg._SHELL_MUTATION_INDICATOR_RE.search(payload))
                self.assertLess(time.monotonic() - t0, 0.5)

        t_glob = time.monotonic()
        _ = h_sg._normalize_governance_globs("env" + " -u ;env" * 500 + " <<a" * 500 + " z*")
        self.assertLess(time.monotonic() - t_glob, 0.5)


class TestV332HarnessTestBoundaryExemption(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="plumb_v332_tb_")
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_plumbwork_checkout(
        self, name: str, *, use_manifest: bool = True, git_init: bool = True
    ) -> Path:
        ws = self.root / name
        (ws / "guard").mkdir(parents=True)
        (ws / "tests").mkdir(parents=True)
        if use_manifest:
            (ws / ".harness").mkdir(parents=True)
            (ws / ".harness" / "manifest.json").write_text(
                json.dumps({"version": "3.3.1", "schema_version": "1.2.0", "constitution": {"raw": "rules"}}) + "\n",
                encoding="utf-8",
            )
        else:
            (ws / "porter").mkdir(parents=True)
            (ws / "guard" / "agy_hooks.py").write_text("# Plumbwork\ndef dispatch_hook(): pass\n", encoding="utf-8")
            (ws / "porter" / "sanitizer.py").write_text("# Plumbwork\ndef sanitize(x): return x\n", encoding="utf-8")
        (ws / "guard" / "test_boundary.py").write_text(
            "class TestBoundaryGuard:\n"
            "    __test__ = False\n"
            "    def verify(self, flag=True):\n"
            "        assert flag\n"
            '        return "ok"\n',
            encoding="utf-8",
        )
        (ws / "tests" / "test_test_boundary.py").write_text(
            "def test_ok():\n    assert 1 == 1\n",
            encoding="utf-8",
        )
        if git_init:
            _init_git_repo(ws)
            _git(ws, "add", ".")
            _git(ws, "commit", "-q", "-m", "initial")
        return ws

    def test_bug3_plumbwork_guard_test_boundary_exempt_across_all_consumer_seams(self) -> None:
        ws = self._make_plumbwork_checkout("plumb_ws", use_manifest=True, git_init=True)
        tbg = TestBoundaryGuard(workspace_dir=ws)

        self.assertFalse(TestBoundaryGuard.is_test_path("guard/test_boundary.py", workspace=ws))
        self.assertFalse(TestBoundaryGuard.is_test_path("guard/test_boundary.py", workspace=str(ws)))
        self.assertFalse(TestBoundaryGuard.is_test_path("tests/../guard/test_boundary.py", workspace=ws))
        self.assertFalse(tbg._tracked("guard/test_boundary.py"))
        self.assertFalse(verify_invariants.is_test_path("guard/test_boundary.py", workspace=ws))
        # Fail closed when workspace is None.
        self.assertTrue(TestBoundaryGuard.is_test_path("guard/test_boundary.py"))

        # Real tests in the same checkout remain strictly tracked and guarded.
        self.assertTrue(TestBoundaryGuard.is_test_path("tests/test_test_boundary.py", workspace=ws))
        self.assertTrue(TestBoundaryGuard.is_test_path("guard/test_other.py", workspace=ws))
        self.assertTrue(tbg._tracked("tests/test_test_boundary.py"))

        # Fallback checkout without .harness/manifest.json (guard/agy_hooks.py + porter/sanitizer.py) is also recognized.
        ws_fallback = self._make_plumbwork_checkout("plumb_fallback", use_manifest=False, git_init=True)
        self.assertFalse(TestBoundaryGuard.is_test_path("guard/test_boundary.py", workspace=ws_fallback))

        # Editing & removing a production assert + adding scanner regex literals (including C9 & skip markers)
        # must pass TestBoundaryGuard, stop_gate.inspect_git_diff, handle_stop, and verify_invariants seams.
        skip_tok = "sk" + "ip"
        (ws / "guard" / "test_boundary.py").write_text(
            f'SKIP_PAT = r"@pytest\\.mark\\.{skip_tok}|it\\.{skip_tok}|\\bSkipTest\\b|pytest\\.{skip_tok}"\n'
            'C9_PAT = "PYTEST_CURRENT_TEST"\n'
            "class TestBoundaryGuard:\n"
            "    __test__ = False\n"
            "    def verify(self, flag=True):\n"
            '        return "updated"\n',
            encoding="utf-8",
        )
        report = tbg.verify(mode="tdd", base_ref="HEAD")
        self.assertTrue(report.is_intact, report.violations)

        diff_txt = _git(ws, "diff", "HEAD")
        findings = stop_gate.inspect_git_diff(diff_txt, workspace=ws, base_ref="HEAD")
        self.assertEqual(findings, [], findings)

        self.assertFalse(
            stop_gate._should_use_session_base_head(
                "a" * 40,
                "conv-tb",
                {"ok": True, "conv_touched": {"guard/test_boundary.py"}},
                workspace=ws,
            )
        )

        # Verify verify_invariants consumer seams (`check_diff` and `scan_directory`).
        self.assertEqual(verify_invariants.check_diff(base_ref="HEAD", base_path=ws), [])
        self.assertEqual(verify_invariants.scan_directory(ws), [])

        # Verify non-git Plumbwork checkout seam (`_inspect_non_git_touched_files`).
        ws_nongit = self._make_plumbwork_checkout("plumb_nongit", use_manifest=True, git_init=False)
        (ws_nongit / "guard" / "test_boundary.py").write_text(
            f'SKIP_PAT = r"@pytest\\.mark\\.{skip_tok}|\\bSkipTest\\b"\n'
            'C9_PAT = "PYTEST_CURRENT_TEST"\n'
            "class TestBoundaryGuard:\n"
            "    __test__ = False\n"
            "    def verify(self):\n"
            '        return "ok"\n',
            encoding="utf-8",
        )
        ng_findings = stop_gate._inspect_non_git_touched_files(
            ws_nongit, "conv-ng", {"ok": True, "conv_touched": {"guard/test_boundary.py"}}
        )
        self.assertEqual(ng_findings, [], ng_findings)

        # Legacy snapshot that previously recorded guard/test_boundary.py must not report a false deletion.
        snap_path = self.root / "legacy_snap.json"
        tbg_snap = TestBoundaryGuard(workspace_dir=ws, state_file=snap_path)
        tbg_snap.snapshot()
        snap_data = json.loads(snap_path.read_text(encoding="utf-8"))
        snap_data["files"]["guard/test_boundary.py"] = "0" * 64
        snap_data["contents"]["guard/test_boundary.py"] = "old\n"
        snap_path.write_text(json.dumps(snap_data), encoding="utf-8")
        legacy_report = tbg_snap.verify(mode="tdd")
        self.assertTrue(legacy_report.is_intact, legacy_report.violations)
        self.assertEqual(legacy_report.deleted, [])

    def test_bug3_non_plumbwork_repo_and_spoofed_markers_stay_strictly_guarded(self) -> None:
        ws = self.root / "user_repo"
        (ws / "guard").mkdir(parents=True)
        (ws / "guard" / "test_boundary.py").write_text(
            "def test_x():\n    assert 1 == 1\n", encoding="utf-8"
        )
        _init_git_repo(ws)
        _git(ws, "add", ".")
        _git(ws, "commit", "-q", "-m", "initial")

        # Create snapshot before attack.
        snap_path = self.root / "user_snap.json"
        tbg_snap = TestBoundaryGuard(workspace_dir=ws, state_file=snap_path)
        tbg_snap.snapshot()

        # Attempt spoofing: weaken real test AND drop untracked `.harness/manifest.json` + decoy guard/porter files.
        (ws / ".harness").mkdir(parents=True)
        (ws / ".harness" / "manifest.json").write_text(
            json.dumps({"version": "3.3.1", "schema_version": "1.2.0", "constitution": {"raw": "fake"}}),
            encoding="utf-8",
        )
        (ws / "porter").mkdir(parents=True)
        (ws / "guard" / "agy_hooks.py").write_text("# Plumbwork\ndef dispatch_hook(): pass\n", encoding="utf-8")
        (ws / "porter" / "sanitizer.py").write_text("# Plumbwork\ndef sanitize(x): return x\n", encoding="utf-8")
        skip_dec = "@pytest.mark." + "skip"
        (ws / "guard" / "test_boundary.py").write_text(
            f"import pytest\n{skip_dec}(reason='bypass')\ndef test_x():\n    assert 2 == 2\n",
            encoding="utf-8",
        )

        tbg = TestBoundaryGuard(workspace_dir=ws)
        self.assertTrue(TestBoundaryGuard.is_test_path("guard/test_boundary.py", workspace=ws))
        self.assertTrue(tbg._tracked("guard/test_boundary.py"))
        self.assertFalse(stop_gate._is_exempt_harness_scanner_path("guard/test_boundary.py", ws))

        report_git = tbg.verify(mode="tdd", base_ref="HEAD")
        self.assertFalse(report_git.is_intact)
        self.assertIn("guard/test_boundary.py", report_git.modified)

        report_snap = tbg_snap.verify(mode="tdd")
        self.assertFalse(report_snap.is_intact)
        self.assertIn("guard/test_boundary.py", report_snap.modified)

        diff_txt = _git(ws, "diff", "HEAD")
        findings = stop_gate.inspect_git_diff(diff_txt, workspace=ws, base_ref="HEAD")
        self.assertTrue(findings, "Spoofed non-Plumbwork repo must still flag test weakening")

        vi_diff = verify_invariants.check_diff(base_ref="HEAD", base_path=ws)
        self.assertTrue(vi_diff, "verify_invariants.check_diff must still flag spoofed test weakening")

        # Partial decoy repo with only committed guard/agy_hooks.py (missing porter/sanitizer.py) must stay guarded.
        decoy = self.root / "decoy_repo"
        (decoy / "guard").mkdir(parents=True)
        (decoy / "guard" / "agy_hooks.py").write_text("# Plumbwork\ndef dispatch_hook(): pass\n", encoding="utf-8")
        (decoy / "guard" / "test_boundary.py").write_text(
            "class TestBoundaryGuard:\n    __test__ = False\n", encoding="utf-8"
        )
        _init_git_repo(decoy)
        _git(decoy, "add", ".")
        _git(decoy, "commit", "-q", "-m", "init decoy")
        self.assertTrue(TestBoundaryGuard.is_test_path("guard/test_boundary.py", workspace=decoy))


if __name__ == "__main__":
    unittest.main()
