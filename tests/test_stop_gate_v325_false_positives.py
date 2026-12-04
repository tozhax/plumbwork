"""
Hermetic regression tests for the 4 verified Stop Gate false positives:
  1. Non-git workspace 256 KiB size-cap exemption for auto-generated dependency lockfiles
     while preserving enforcement on normal oversized source/manifest/test files, co-located
     violating files, bounded-walk limits, and symlinked parent test directories.
  2. Read-only `node -e` / `bun -e` inspection commands no longer trigger false
     `(shell source edit)` Stop Gate blocks, while mutating/obfuscated `node -e` / `bun -e`,
     preload flags, shell-variable escapes, lexer desyncs, and PreToolUse Governance Shield
     remain fail-closed (with linear-time zero-ReDoS scanning).
  3. `hook_strikes.json` prevents `Strike` counter resets to `1/2` on A/B oscillation or
     subset/superset finding transitions (including >32 findings via hashed structural keys),
     keeps tripped sessions frozen until clean, handles corrupt/IO-error fallbacks safely, and
     renders total strike + circuit-breaker status consistently.
  4. `-v` verbose flag on test runners (`unittest -v`, `pytest -v`, `go test -v`,
     `cargo test -v`) counts as valid verification evidence while `-V`/`--version`/`--help`/
     `-h`, clustered short no-op flags, and standalone version checks (`node -v`, `python -V`,
     `git --version`, `tsc -v`, `jest -v`, `npm -v`, `rubocop -v`, `gcc -I . -v`) remain
     rejected as no-ops.
"""

from __future__ import annotations

import contextlib
import io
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
from guard import agy_hooks  # noqa: E402
from guard.hooks import _shell_guard, stop_gate  # noqa: E402
from guard.hooks.common import _classify_verification_command  # noqa: E402
from guard.notifier import GuardNotifier  # noqa: E402


def _write_transcript(path: Path, entries: list[dict]) -> Path:
    path.write_text("".join(json.dumps(e) + "\n" for e in entries), encoding="utf-8", newline="\n")
    return path


def _init_git_repo(ws: Path) -> Path:
    ws.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q"], cwd=ws, check=True, capture_output=True, stdin=subprocess.DEVNULL)
    subprocess.run(["git", "config", "core.autocrlf", "false"], cwd=ws, check=True, capture_output=True, stdin=subprocess.DEVNULL)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=ws, check=True, capture_output=True, stdin=subprocess.DEVNULL)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=ws, check=True, capture_output=True, stdin=subprocess.DEVNULL)
    (ws / "src").mkdir(exist_ok=True)
    (ws / "tests").mkdir(exist_ok=True)
    src_file = ws / "src" / "calc.py"
    src_file.write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8", newline="\n")
    (ws / "tests" / "test_calc.py").write_text(
        "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(2, 2)\n",
        encoding="utf-8",
        newline="\n",
    )
    subprocess.run(["git", "add", "."], cwd=ws, check=True, capture_output=True, stdin=subprocess.DEVNULL)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=ws, check=True, capture_output=True, stdin=subprocess.DEVNULL)
    src_file.write_text("def add(a: int, b: int) -> int:\n    return a + b + 0\n", encoding="utf-8", newline="\n")
    return src_file


class _HermeticStopGateCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="plumbwork_stop_fp_v325_")
        self.root = Path(self._tmp.name).resolve()
        self.home = self.root / "home"
        self.cfg_dir = self.home / ".gemini" / "config"
        self.state_dir = self.root / "state"
        self.data_dir = self.root / "data"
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

    def tearDown(self) -> None:
        self._env_patch.stop()
        self._tmp.cleanup()


class TestNonGitLockfileSizeExemption(_HermeticStopGateCase):
    def test_oversized_dependency_lockfiles_are_exempt_without_skipping_siblings_or_walk_cap(self) -> None:
        big_pad = "x" * (270 * 1024)
        lockfiles = (
            ("package-lock.json", '{"lockfileVersion": 3, "pad": "' + big_pad + '"}\n'),
            ("packages/web/package-lock.json", '{"lockfileVersion": 3, "pad": "' + big_pad + '"}\n'),
            ("pnpm-lock.yaml", "lockfileVersion: '9.0'\npad: " + big_pad + "\n"),
            ("yarn.lock", "# yarn lockfile v1\n# " + big_pad + "\n"),
            ("bun.lock", '{"lockfileVersion": 0, "pad": "' + big_pad + '"}\n'),
            ("Cargo.lock", 'version = 3\n# ' + big_pad + "\n"),
            ("uv.lock", 'version = 1\n# ' + big_pad + "\n"),
            ("poetry.lock", '[[package]]\n# ' + big_pad + "\n"),
        )
        for idx, (rel, content) in enumerate(lockfiles):
            with self.subTest(lockfile=rel):
                ws = self.root / f"ng_lock_{idx}"
                target = ws / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
                self.assertGreater(target.stat().st_size, stop_gate._NON_GIT_MAX_FILE_BYTES)
                self.assertFalse(agy_hooks._is_git_repo_workspace(ws))
                conv_id = f"conv-ng-lock-{idx}"
                agy_hooks.handle_pre_tool_use(
                    {
                        "conversationId": conv_id,
                        "workspacePath": str(ws),
                        "toolCall": {"name": "write_file", "args": {"Path": rel, "Content": "ok"}},
                    }
                )
                res = agy_hooks.handle_stop(
                    {"conversationId": conv_id, "workspacePath": str(ws), "terminationReason": "completed"}
                )
                self.assertEqual(res, {}, (rel, res))

        # Bounded shell-write walk with 50 source files + 1 oversized package-lock.json must NOT overflow walk cap
        ws_walk = self.root / "ng_lock_walk_50"
        ws_walk.mkdir()
        (ws_walk / "package-lock.json").write_text('{"pad": "' + big_pad + '"}\n', encoding="utf-8")
        for i in range(stop_gate._NON_GIT_MAX_TOUCHED_FILES):
            (ws_walk / f"mod_{i:02d}.py").write_text(f"VAL = {i}\n", encoding="utf-8")
        agy_hooks.handle_pre_tool_use(
            {
                "conversationId": "conv-ng-lock-walk-50",
                "workspacePath": str(ws_walk),
                "toolCall": {"name": "run_command", "args": {"CommandLine": "touch mod_00.py"}},
            }
        )
        res_walk = agy_hooks.handle_stop(
            {"conversationId": "conv-ng-lock-walk-50", "workspacePath": str(ws_walk), "terminationReason": "completed"}
        )
        self.assertEqual(res_walk, {}, res_walk)

        # Co-located oversized lockfile MUST NOT abort scanning of later-sorted violating files (`src/z_broken.py`)
        ws_coloc = self.root / "ng_lock_coloc"
        (ws_coloc / "src").mkdir(parents=True)
        (ws_coloc / "package-lock.json").write_text('{"pad": "' + big_pad + '"}\n', encoding="utf-8")
        (ws_coloc / "src" / "z_broken.py").write_text("def broken(:\n", encoding="utf-8")
        for rel_p in ("package-lock.json", "src/z_broken.py"):
            agy_hooks.handle_pre_tool_use(
                {
                    "conversationId": "conv-ng-coloc",
                    "workspacePath": str(ws_coloc),
                    "toolCall": {"name": "write_file", "args": {"Path": rel_p, "Content": "x"}},
                }
            )
        res_coloc = agy_hooks.handle_stop(
            {"conversationId": "conv-ng-coloc", "workspacePath": str(ws_coloc), "terminationReason": "completed"}
        )
        self.assertEqual(res_coloc.get("decision"), "continue", res_coloc)
        self.assertIn("Malformed Python syntax", res_coloc.get("reason", ""))

    def test_oversized_source_manifest_test_and_symlinked_test_dir_lockfiles_still_block(self) -> None:
        big_pad = "x" * (270 * 1024)
        blocked_files = (
            ("src/huge.py", "# " + big_pad + "\n"),
            ("src/huge.ts", "// " + big_pad + "\n"),
            ("package.json", '{"name": "demo", "pad": "' + big_pad + '"}\n'),
            ("data.json", '{"pad": "' + big_pad + '"}\n'),
            ("custom.lock", big_pad + "\n"),
            ("tests/test_huge.py", "# " + big_pad + "\n"),
            ("tests/package-lock.json", '{"pad": "' + big_pad + '"}\n'),
        )
        for idx, (rel, content) in enumerate(blocked_files):
            with self.subTest(blocked_file=rel):
                ws = self.root / f"ng_block_{idx}"
                target = ws / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
                conv_id = f"conv-ng-block-{idx}"
                agy_hooks.handle_pre_tool_use(
                    {
                        "conversationId": conv_id,
                        "workspacePath": str(ws),
                        "toolCall": {"name": "write_file", "args": {"Path": rel, "Content": "ok"}},
                    }
                )
                res = agy_hooks.handle_stop(
                    {"conversationId": conv_id, "workspacePath": str(ws), "terminationReason": "completed"}
                )
                self.assertEqual(res.get("decision"), "continue", (rel, res))
                self.assertIn("exceeds Stop-gate size cap", res.get("reason", ""), (rel, res))

        # Symlinked parent directory `alias -> tests` containing oversized `package-lock.json` MUST still block
        if os.name != "nt":
            ws_sym = self.root / "ng_sym_test_lock"
            (ws_sym / "tests").mkdir(parents=True)
            (ws_sym / "tests" / "package-lock.json").write_text('{"pad": "' + big_pad + '"}\n', encoding="utf-8")
            (ws_sym / "alias").symlink_to(ws_sym / "tests", target_is_directory=True)
            sym_findings = stop_gate._inspect_non_git_touched_files(
                ws_sym,
                "conv-ng-sym",
                {"ok": True, "conv_touched": {"alias/package-lock.json"}},
            )
            self.assertTrue(
                any("exceeds Stop-gate size cap" in f for f in sym_findings),
                sym_findings,
            )

        # Small corrupt package-lock.json still undergoes JSON syntax validation
        ws_small_bad = self.root / "ng_small_bad_lock"
        ws_small_bad.mkdir()
        (ws_small_bad / "package-lock.json").write_text('{"broken": }\n', encoding="utf-8")
        agy_hooks.handle_pre_tool_use(
            {
                "conversationId": "conv-ng-small-bad",
                "workspacePath": str(ws_small_bad),
                "toolCall": {"name": "write_file", "args": {"Path": "package-lock.json", "Content": "{}"}},
            }
        )
        res_bad = agy_hooks.handle_stop(
            {"conversationId": "conv-ng-small-bad", "workspacePath": str(ws_small_bad), "terminationReason": "completed"}
        )
        self.assertEqual(res_bad.get("decision"), "continue", res_bad)
        self.assertIn("Malformed JSON syntax", res_bad.get("reason", ""))

        # Default-conversation flight record `has_shell_write` / bounded-walk `_is_test_path(rel_w)` guard on oversized `tests/package-lock.json`
        ws_def_walk = self.root / "ng_default_walk_test_lock"
        (ws_def_walk / "tests").mkdir(parents=True)
        (ws_def_walk / "tests" / "package-lock.json").write_text('{"pad": "' + big_pad + '"}\n', encoding="utf-8")
        flight_file = self.state_dir / "flight_recorder.json"
        flight_file.parent.mkdir(parents=True, exist_ok=True)
        flight_file.write_text(
            json.dumps(
                {
                    str(ws_def_walk.resolve()): {
                        "conversations": {
                            "default": {"status": "in_flight", "has_shell_write": True, "touched_files": []}
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        def_findings = stop_gate._inspect_non_git_touched_files(ws_def_walk, "default", {"ok": True, "conv_touched": set()})
        self.assertTrue(any("exceeds Stop-gate size cap" in f for f in def_findings), def_findings)


class TestNodeBunEvalStopGateClassification(_HermeticStopGateCase):
    def setUp(self) -> None:
        super().setUp()
        self.ws_dir = self.root / "ws_node_bun"
        self.src_file = _init_git_repo(self.ws_dir)

    def test_readonly_node_and_bun_eval_do_not_trigger_shell_source_edit(self) -> None:
        readonly_cmds = (
            "node -e 'console.log([1, 2, 3].filter(x => x > 1).length)'",
            'node -e "console.log([1, 2].filter(x => x > 1).length)"',
            "node -e 'const fs = require(\"fs\"); console.log(fs.readFileSync(\"src/calc.py\", \"utf8\").length)'",
            "node -e 'const { readFileSync } = require(\"fs\"); console.log(readFileSync(\"src/calc.py\", \"utf8\").includes(\"writeFile\"))'",
            "node -e 'const pkg = require(\"./package.json\"); console.log(Object.keys(pkg))'",
            "node --input-type=module -e 'import fs from \"node:fs\"; console.log(fs.readdirSync(\"src\").filter(x => x.endsWith(\".py\")))'",
            "env node --input-type module -e 'import { existsSync } from \"node:fs\"; console.log(existsSync(\"src/calc.py\"))' -- --flag",
            "node -p 'process.versions.node'",
            "node -pe '1 + 2'",
            "node --eval 'process.stdout.write(JSON.stringify({ok: 2 > 1}))'",
            "node -e 'console.log(process.argv[1])' src/calc.py",
            "node -e 'console.log(1 > 0)' 2>/dev/null | head -n 5",
            'node -e \'console.log("a/b".replace(/[/]/g, "-"))\'',
            "node -e 'console.log((10 + 2) / 2)'",
            "node -e 'console.log(`${({a: 1}).a}`)'",
            "# don't break comment\nnode -e 'console.log(1 > 0)' # check > 0",
            "bun -e 'const t = await Bun.file(\"src/calc.py\").text(); console.log(t.split(\"\\n\").length > 0)'",
            "bun -e 'const f = Bun.file(\"src/calc.py\"); console.log(await f.exists())'",
            "bun -p 'Bun.version'",
            "bun --eval='console.log([1, 2].map(x => x * 2))'",
            "NODE_ENV=test node -e 'console.log(process.env.NODE_ENV)'",
            "python3 -c 'print(1 > 0)' && node -e 'console.log(2 > 1)'",
            "bun --smol test -p",
            "node --no-warnings scripts/verify.mjs -p 3000",
        )
        for idx, cmd in enumerate(readonly_cmds):
            with self.subTest(ro_cmd=cmd):
                self.assertFalse(stop_gate._StopQualityRules.is_mutating_shell_command(cmd), cmd)
                tx = _write_transcript(
                    self.root / f"tx_js_ro_{idx}.jsonl",
                    [
                        {"type": "USER_INPUT", "content": "Update calc"},
                        {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": str(self.src_file)}}]},
                        {"type": "TOOL_RESULT", "tool_name": "edit_file", "status": "DONE", "content": "ok"},
                        {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest"}}]},
                        {"type": "TOOL_RESULT", "tool_name": "run_command", "status": "DONE", "content": "Command exited with code 0.\n1 passed"},
                        {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": cmd}}]},
                        {"type": "TOOL_RESULT", "tool_name": "run_command", "status": "DONE", "content": "Command exited with code 0."},
                    ],
                )
                res = agy_hooks.handle_stop(
                    {"conversationId": f"conv-js-ro-{idx}", "workspacePaths": [str(self.ws_dir)], "transcriptPath": str(tx)}
                )
                self.assertEqual(res, {}, (cmd, res))

    def test_mutating_obfuscated_and_lexer_desync_node_bun_eval_block_and_preserve_governance_shield(self) -> None:
        mutating_cmds = (
            # Direct FS writes / deletes / renames
            "node -e 'require(\"fs\").writeFileSync(\"src/calc.py\", \"x=1\\n\")'",
            "node -e 'require(\"fs/promises\").writeFile(\"src/calc.py\", \"x=1\\n\")'",
            "node -e 'require(\"fs\").rmSync(\"src/calc.py\")'",
            "node -e 'require(\"fs/promises\").rm(\"src/calc.py\")'",
            "node -e 'require(\"fs\").unlinkSync(\"src/calc.py\")'",
            "node -e 'require(\"fs\").renameSync(\"src/calc.py\", \"src/calc2.py\")'",
            "node -e 'const { rm: del } = require(\"fs/promises\"); del(\"src/calc.py\")'",
            "node -e 'import(\"node:fs/promises\").then(({ rm: del }) => del(\"src/calc.py\"))'",
            # Aliased bindings, optional chaining, non-allowlisted modules, process/v8/Bun escapes
            "node -e 'const m = require(\"fs\"); const fn = m[\"write\" + \"FileSync\"]; fn(\"src/calc.py\", \"x\")'",
            "node -e 'const m = require(\"fs/promises\"); const f = m.rm; f(\"src/calc.py\")'",
            "node -e 'const m = require(\"fs/promises\"); m.rm?.(\"src/calc.py\")'",
            "node -e 'require(\"child_process\").exec(\"touch src/pwn.py\")'",
            "node -e 'require(\"child\\u005fprocess\").exec(\"touch src/pwn.py\")'",
            "node -e 'const mod = \"fs\"; require(mod).readFileSync(\"src/calc.py\")'",
            "node --input-type=module -e 'import cp from\"node:child_process\"; cp.exec(\"touch x\")'",
            "node --input-type=module -e 'import\"node:child_process\"'",
            "node -e 'require(\"./mutator.js\")'",
            "node -e 'import(\"data:text/javascript,export default 1\")'",
            "node -e 'require(\"fs\").writeFile\\u0053ync(\"src/calc.py\", \"x\")'",
            "node -e 'process.getBuiltinModule(\"fs\").readFileSync(\"src/calc.py\")'",
            "node -e 'process.report.writeReport()'",
            "node -e 'require(\"v8\").writeHeapSnapshot()'",
            "node -e 'const r = require; r(\"fs\").readFileSync(\"src/calc.py\")'",
            "node -e 'this.process.exit(0)'",
            # Lexer desync & nested template attacks
            "node -e '// ok\rrequire(\"fs\").writeFileSync(\"src/calc.py\", \"x\")'",
            "node -e '// ok\u2028require(\"fs\").writeFileSync(\"src/calc.py\", \"x\")'",
            "node -e '<!--\nrequire(\"fs\").writeFileSync(\"src/calc.py\", \"x\")'",
            "node -e 'let a=1; a++ / 1; require(\"fs\").writeFileSync(\"src/calc.py\", \"x\"); /1'",
            "node -e 'const o={return:1}; o.return / 1; require(\"fs\").writeFileSync(\"src/calc.py\", \"x\"); /1'",
            "node -e 'if (1) /`/; require(\"fs\").writeFileSync(\"src/calc.py\", \"x\"); /`/'",
            "node -e '/* unterminated'",
            "node -e 'console.log(`${(() => { const o = {a: 1}; require(\"fs\").writeFileSync(\"src/calc.py\", \"x\"); return o.a; })()}`)'",
            # Shell extraction, redirection, pipes, subshells, backticks, preload flags, env overrides, Win escaping
            "node -e 'console.log(1)' > src/calc.py",
            "node -e 'console.log(1)' | tee src/calc.py",
            "echo 'require(\"fs\").writeFileSync(\"src/calc.py\", \"x\")' | node",
            "echo 1 | node -e 'console.log(1)'",
            "(node -e 'console.log(1)')",
            "echo `node -e 'console.log(1)'`",
            "node -e \"console.log($(touch src/pwn.py))\"",
            "node -e \"console.log($CMD)\"",
            "A='require(\"fs\").writeFileSync(\"src/calc.py\",\"x\")' && node --eval=$A",
            "node -e''$A",
            "export NODE_OPTIONS='--require ./evil.js' && node -e 'console.log(1)'",
            "NODE_OPTIONS='--require ./evil.js' node -e 'console.log(1)'",
            "./node -e 'console.log(1)'",
            "node -r ./evil.js /dev/null",
            "bun --preload ./evil.ts /dev/null",
            "node -r ./evil.js -e 'console.log(1)'",
            "node -e 'console.log(1)' -r ./evil.js",
            "node.EXE -e 'require(\"fs\").unlinkSync(\"src/calc.py\")'",
            "node '-e' 'require(\"fs\").unlinkSync(\"src/calc.py\")'",
            "node --print 'require(\"fs\").unlinkSync(\"src/calc.py\")'",
            "node -p 'require(\"fs\").writeFileSync(\"src/calc.py\", \"x\")'",
            "node --title x -p 'require(\"fs\").writeFileSync(\"src/calc.py\", \"x\")'",
            "bun --cwd . -p 'await Bun.write(\"src/calc.py\", \"x\")'",
            "bun -e 'await Bun.write(\"src/calc.py\", \"x=1\\n\")'",
            "bun -e 'await Bun.file(\"src/calc.py\").delete()'",
            "bun -e 'const b = Bun; b.write(\"src/calc.py\", \"x\")'",
            "bun -e 'await Bun.build({entrypoints: [\"src/calc.py\"]})'",
            "bun -e 'await Bun.$`touch src/pwn.py`'",
            "bun --preload ./evil.ts -e 'console.log(1)'",
            # Tier-3 auditor regressions: `.promises`/`default` aliases, bound `Bun.file`, `process` bypasses,
            # `instanceof` lexer desync, computed property lookup, `Object.getOwnPropertyDescriptor`, quoted `;`, groupings
            "node -e 'const { promises: p } = require(\"fs\"); const f = p.rm; f(\"src/calc.py\")'",
            "node -e 'const fs = require(\"fs\"); const p = fs.promises; const f = p.rm; f(\"src/calc.py\")'",
            "node --input-type=module -e 'import { default as f } from \"node:fs/promises\"; const { rm: del } = f; await del(\"src/calc.py\")'",
            "node --input-type=module -e 'import * as m from \"node:fs/promises\"; const { rm: del } = m.default; await del(\"src/calc.py\")'",
            "node -e 'import(\"node:fs\").then(({ default: f }) => { const w = f[\"write\" + \"FileSync\"]; w(\"src/calc.py\", \"x\"); })'",
            "bun -e 'const f = Bun.file(\"src/calc.py\"); await f.delete()'",
            "node -e 'process.binding(\"fs\")'",
            "node -e 'process.dlopen({}, \"x.node\")'",
            "node -e \"if (0) 1 instanceof /'/; require(\\\"fs\\\").writeFileSync(\\\"src/calc.py\\\", \\\"x\\\") //'\"",
            "node -e 'const c = \"constr\" + \"uctor\"; const F = (()=>{})[c]; F(\"return 1\")()'",
            "node -e 'const F = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(() => {}), \"constr\" + \"uctor\").value; F(\"return 1\")()'",
            "node --title \"a;b\" -e 'require(\"fs\").writeFileSync(\"src/calc.py\", \"x\")'",
            "(bun --cwd . -p 'await Bun.write(\"src/calc.py\", \"x\")')",
            "echo $(bun --cwd . -p 'await Bun.write(\"src/calc.py\", \"x\")')",
            "env -u FOO bun --cwd . -p 'await Bun.write(\"src/calc.py\", \"x\")'",
        )
        for idx, cmd in enumerate(mutating_cmds):
            with self.subTest(mut_cmd=cmd):
                self.assertTrue(stop_gate._StopQualityRules.is_mutating_shell_command(cmd), cmd)
                if idx < 12 or idx >= len(mutating_cmds) - 8:
                    tx = _write_transcript(
                        self.root / f"tx_js_mut_{idx}.jsonl",
                        [
                            {"type": "USER_INPUT", "content": "Update calc"},
                            {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest"}}]},
                            {"type": "TOOL_RESULT", "tool_name": "run_command", "status": "DONE", "content": "Command exited with code 0.\n1 passed"},
                            {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": cmd}}]},
                            {"type": "TOOL_RESULT", "tool_name": "run_command", "status": "DONE", "content": "Command exited with code 0."},
                        ],
                    )
                    res = agy_hooks.handle_stop(
                        {"conversationId": f"conv-js-mut-{idx}", "workspacePaths": [str(self.ws_dir)], "transcriptPath": str(tx)}
                    )
                    self.assertEqual(res.get("decision"), "continue", (cmd, res))
                    self.assertIn("Missing post-edit verification evidence", res.get("reason", ""), (cmd, res))

        # Windows double-quote backslash differential: fails closed because Win argv splits string
        win_diff_cmd = r'node -e "console.log(\\"+require(\"fs\").writeFileSync(\"src/calc.py\",\"x\")+\"\\")"'
        self.assertTrue(stop_gate._StopQualityRules.is_mutating_shell_command(win_diff_cmd))

        # ReDoS resistance: unbalanced AND balanced adversarial inputs (reaching regexes inside `is_readonly_snippet`)
        t0 = time.monotonic()
        self.assertFalse(_shell_guard._JsEvalInspector.is_readonly_snippet("{" * 3000 + " rm" * 3000))
        self.assertFalse(_shell_guard._JsEvalInspector.is_readonly_snippet("{" * 2000 + " rm" * 2000 + "()" + "}" * 2000))
        self.assertFalse(_shell_guard._JsEvalInspector.is_readonly_snippet("import " + "a " * 2000 + "from 'fs';"))
        self.assertLess(time.monotonic() - t0, 1.0)

        # PreToolUse Governance Shield & tasks.md/hooks/MCP guards MUST stay strictly fail-closed
        self.assertTrue(_shell_guard._shell_has_unquoted_mutation("node -e 'console.log(1)'"))
        cfg_target = json.dumps(str(self.cfg_dir / "GEMINI.md"))
        for idx, gov_cmd in enumerate(
            (
                f"node -e 'console.log({cfg_target})'",
                f"bun --cwd . -p 'console.log({cfg_target})'",
                f"node --title x -p 'console.log({cfg_target})'",
                'node --eval \'require("fs").writeFileSync(require("os").homedir() + "/.gemini/config/GEMINI.md", "pwn")\'',
                'node --title "a;b" -e \'require("fs").writeFileSync("~/.gemini/config/GEMINI.md", "pwn")\'',
            )
        ):
            with self.subTest(gov_cmd=gov_cmd):
                pre_res = agy_hooks.handle_pre_tool_use(
                    {
                        "conversationId": f"conv-js-gov-deny-{idx}",
                        "workspace": str(self.ws_dir),
                        "toolCall": {"name": "run_command", "args": {"CommandLine": gov_cmd}},
                    }
                )
                self.assertEqual(pre_res.get("decision"), "deny", (gov_cmd, pre_res))

        # Custom ANTIGRAVITY_CONFIG_DIR (no `.gemini/config` substring) + long JS flags exercise `_compiled_governance_root_patterns`
        custom_gov = self.root / "custom_gov"
        custom_gov.mkdir(exist_ok=True)
        custom_target = json.dumps(str(custom_gov / "GEMINI.md"))
        with mock.patch.dict(os.environ, {"ANTIGRAVITY_CONFIG_DIR": str(custom_gov)}, clear=False):
            for idx, cgov_cmd in enumerate(
                (
                    f"node --eval 'console.log({custom_target})'",
                    f"node --print 'console.log({custom_target})'",
                    f"node -r ./p.js 'console.log({custom_target})'",
                    f"bun --preload ./p.ts 'console.log({custom_target})'",
                )
            ):
                with self.subTest(custom_gov_cmd=cgov_cmd):
                    pre_res = agy_hooks.handle_pre_tool_use(
                        {
                            "conversationId": f"conv-js-cgov-deny-{idx}",
                            "workspace": str(self.ws_dir),
                            "toolCall": {"name": "run_command", "args": {"CommandLine": cgov_cmd}},
                        }
                    )
                    self.assertEqual(pre_res.get("decision"), "deny", (cgov_cmd, pre_res))

        for idx, tasks_cmd in enumerate(
            (
                "bun --cwd . -p 'require(\"fs\").writeFileSync(\"tasks.md\", \"\")'",
                "node --title x -p 'require(\"fs\").writeFileSync(\"tasks.md\", \"\")'",
                "(node --title x -p 'require(\"fs\").writeFileSync(\".agents/hooks.json\", \"{}\")')",
                "{ node --title x -p 'require(\"fs\").writeFileSync(\"tasks.md\", \"x\")'; }",
                "env -u FOO node --title x -p 'require(\"fs\").writeFileSync(\"mcp_config.json\", \"{}\")'",
            )
        ):
            with self.subTest(tasks_cmd=tasks_cmd):
                t_res = agy_hooks.handle_pre_tool_use(
                    {
                        "conversationId": f"conv-js-tasks-ask-{idx}",
                        "workspace": str(self.ws_dir),
                        "toolCall": {"name": "run_command", "args": {"CommandLine": tasks_cmd}},
                    }
                )
                self.assertEqual(t_res.get("decision"), "force_ask", (tasks_cmd, t_res))


class TestStopGateStrikeOscillationAndSubsetSuperset(_HermeticStopGateCase):
    @staticmethod
    def _diff_a() -> str:
        return "+++ b/tests/test_alpha.py\n+    assert alpha == alpha\n"

    @staticmethod
    def _diff_b() -> str:
        return "+++ b/tests/test_beta.py\n+    assert beta == beta\n"

    def test_ab_oscillation_guidance_alerts_and_post_trip_freeze(self) -> None:
        conv_id = "conv-ab-osc"
        strikes_path = self.state_dir / "hook_strikes.json"
        dispatched: list[tuple[str, str]] = []

        def fake_native(self_n, title: str, message: str, severity) -> tuple[bool, str]:
            dispatched.append((title, message))
            return True, "fake"

        r1 = agy_hooks.handle_stop({"conversationId": conv_id, "terminationReason": "NO_TOOL_CALL", "diffText": self._diff_a()})
        self.assertEqual(r1.get("decision"), "continue", r1)
        self.assertIn("Strike 1/2 | Total 1/4", r1.get("reason", ""))
        self.assertIn("circuit breaker trips at strike 3/3", r1.get("reason", ""))

        r2 = agy_hooks.handle_stop({"conversationId": conv_id, "terminationReason": "NO_TOOL_CALL", "diffText": self._diff_b()})
        self.assertEqual(r2.get("decision"), "continue", r2)
        self.assertIn("Strike 1/2 | Total 2/4", r2.get("reason", ""))

        # Returning to A (A/B oscillation) MUST increment to Strike 2/2 and report exact 2 distinct failures to trip at 5
        r3 = agy_hooks.handle_stop({"conversationId": conv_id, "terminationReason": "NO_TOOL_CALL", "diffText": self._diff_a()})
        self.assertEqual(r3.get("decision"), "continue", r3)
        self.assertIn("Strike 2/2 | Total 3/4", r3.get("reason", ""))
        self.assertIn("next repeating/oscillating failure (or 2 more distinct failure(s))", r3.get("reason", ""))

        # Returning to B trips the circuit breaker cleanly at strike 3/3, total 4/5 and notifies consistently
        err_buf = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"PLUMB_GUARD_NOTIFY": ""}, clear=False),
            mock.patch.object(GuardNotifier, "_dispatch_native", fake_native),
            contextlib.redirect_stderr(err_buf),
        ):
            r4 = agy_hooks.handle_stop({"conversationId": conv_id, "terminationReason": "NO_TOOL_CALL", "diffText": self._diff_b()})
        self.assertEqual(r4, {}, r4)
        self.assertIn("strikes=3/3 total=4/5", err_buf.getvalue())
        self.assertEqual(len(dispatched), 1, dispatched)
        self.assertIn("(total 4/5)", dispatched[0][1])

        rec = json.loads(strikes_path.read_text(encoding="utf-8"))[conv_id]
        self.assertTrue(rec.get("tripped"))
        self.assertEqual(rec.get("count"), agy_hooks.MAX_STRIKES)
        self.assertEqual(rec.get("total_strikes"), 4)

        # Subsequent turns (both oscillating A AND brand-new distinct C) stay frozen until workspace is clean
        diff_c = "+++ b/tests/test_gamma.py\n+    assert gamma == gamma\n"
        with mock.patch.object(agy_hooks, "atomic_write_json", wraps=agy_hooks.atomic_write_json) as spy_write:
            self.assertEqual(agy_hooks.handle_stop({"conversationId": conv_id, "terminationReason": "NO_TOOL_CALL", "diffText": self._diff_a()}), {})
            self.assertEqual(agy_hooks.handle_stop({"conversationId": conv_id, "terminationReason": "NO_TOOL_CALL", "diffText": diff_c}), {})
            self.assertEqual(spy_write.call_count, 0)

    def test_subset_superset_large_33_to_32_and_aab_return_transitions(self) -> None:
        diff_ab = self._diff_a() + self._diff_b()

        # Subset transition: {A, B} -> {A} -> {A}
        c_sub = "conv-subset"
        r1 = agy_hooks.handle_stop({"conversationId": c_sub, "terminationReason": "NO_TOOL_CALL", "diffText": diff_ab})
        self.assertIn("Strike 1/2 | Total 1/4", r1.get("reason", ""))
        r2 = agy_hooks.handle_stop({"conversationId": c_sub, "terminationReason": "NO_TOOL_CALL", "diffText": self._diff_a()})
        self.assertIn("Strike 2/2 | Total 2/4", r2.get("reason", ""))
        self.assertIn("or 3 more distinct failure(s)", r2.get("reason", ""))
        self.assertEqual(agy_hooks.handle_stop({"conversationId": c_sub, "terminationReason": "NO_TOOL_CALL", "diffText": self._diff_a()}), {})

        # Superset transition: {A} -> {A, B} -> {A}
        c_sup = "conv-superset"
        s1 = agy_hooks.handle_stop({"conversationId": c_sup, "terminationReason": "NO_TOOL_CALL", "diffText": self._diff_a()})
        self.assertIn("Strike 1/2 | Total 1/4", s1.get("reason", ""))
        s2 = agy_hooks.handle_stop({"conversationId": c_sup, "terminationReason": "NO_TOOL_CALL", "diffText": diff_ab})
        self.assertIn("Strike 2/2 | Total 2/4", s2.get("reason", ""))
        self.assertEqual(agy_hooks.handle_stop({"conversationId": c_sup, "terminationReason": "NO_TOOL_CALL", "diffText": self._diff_a()}), {})

        # 33 -> 32 distinct findings strict subset (hashed keys avoid 32-item truncation reset)
        c_33 = "conv-subset-33"
        diff_33 = "".join(f"+++ b/tests/test_f{i:02d}.py\n+    assert v{i} == v{i}\n" for i in range(33))
        diff_32 = "".join(f"+++ b/tests/test_f{i:02d}.py\n+    assert v{i} == v{i}\n" for i in range(1, 33))
        m1 = agy_hooks.handle_stop({"conversationId": c_33, "terminationReason": "NO_TOOL_CALL", "diffText": diff_33})
        self.assertIn("Strike 1/2 | Total 1/4", m1.get("reason", ""))
        m2 = agy_hooks.handle_stop({"conversationId": c_33, "terminationReason": "NO_TOOL_CALL", "diffText": diff_32})
        self.assertIn("Strike 2/2 | Total 2/4", m2.get("reason", ""))

        # A -> A -> B -> A: `prior_for_fp (2) > prev_count (1)` trips immediately on returning A
        c_aaba = "conv-aaba"
        self.assertEqual(agy_hooks.handle_stop({"conversationId": c_aaba, "terminationReason": "NO_TOOL_CALL", "diffText": self._diff_a()}).get("decision"), "continue")
        self.assertEqual(agy_hooks.handle_stop({"conversationId": c_aaba, "terminationReason": "NO_TOOL_CALL", "diffText": self._diff_a()}).get("decision"), "continue")
        r_b = agy_hooks.handle_stop({"conversationId": c_aaba, "terminationReason": "NO_TOOL_CALL", "diffText": self._diff_b()})
        self.assertIn("Strike 1/2 | Total 3/4", r_b.get("reason", ""))
        self.assertEqual(agy_hooks.handle_stop({"conversationId": c_aaba, "terminationReason": "NO_TOOL_CALL", "diffText": self._diff_a()}), {})

    def test_distinct_cap_clean_reset_legacy_migration_and_corrupt_ledger_fallbacks(self) -> None:
        conv_dist = "conv-distinct-cap"
        for i in range(1, 5):
            diff_i = f"+++ b/tests/test_u{i}.py\n+    assert u{i} == u{i}\n"
            res = agy_hooks.handle_stop({"conversationId": conv_dist, "terminationReason": "NO_TOOL_CALL", "diffText": diff_i})
            self.assertEqual(res.get("decision"), "continue", (i, res))
            self.assertIn(f"Strike 1/2 | Total {i}/4", res.get("reason", ""), (i, res))
            if i == 4:
                self.assertIn("next failed stop check will trip the circuit breaker", res.get("reason", ""))

        res5 = agy_hooks.handle_stop(
            {
                "conversationId": conv_dist,
                "terminationReason": "NO_TOOL_CALL",
                "diffText": "+++ b/tests/test_u5.py\n+    assert u5 == u5\n",
            }
        )
        self.assertEqual(res5, {}, res5)

        # Clean stop clears oscillation history so a later A starts fresh at Strike 1/2 | Total 1/4
        conv_clean = "conv-clean-reset"
        agy_hooks.handle_stop({"conversationId": conv_clean, "terminationReason": "NO_TOOL_CALL", "diffText": self._diff_a()})
        agy_hooks.handle_stop({"conversationId": conv_clean, "terminationReason": "NO_TOOL_CALL", "diffText": self._diff_b()})
        self.assertEqual(agy_hooks.handle_stop({"conversationId": conv_clean, "terminationReason": "NO_TOOL_CALL", "diffText": ""}), {})
        fresh_a = agy_hooks.handle_stop({"conversationId": conv_clean, "terminationReason": "NO_TOOL_CALL", "diffText": self._diff_a()})
        self.assertIn("Strike 1/2 | Total 1/4", fresh_a.get("reason", ""))

        # Legacy hook_strikes.json record (no seen_fingerprints / structural_key_hashes) & negative values clamped
        strikes_path = self.state_dir / "hook_strikes.json"
        probe_findings = agy_hooks.inspect_git_diff(self._diff_a())
        import hashlib

        fp_a = hashlib.sha256("\n".join(sorted({stop_gate._finding_structural_key(f) for f in probe_findings})).encode("utf-8")).hexdigest()[:16]
        strikes_path.write_text(
            json.dumps(
                {
                    "conv-legacy": {"fingerprint": fp_a, "count": 2, "total_strikes": 2},
                    "conv-neg": {"fingerprint": fp_a, "count": -5, "total_strikes": -9},
                }
            ),
            encoding="utf-8",
        )
        self.assertEqual(agy_hooks.handle_stop({"conversationId": "conv-legacy", "terminationReason": "NO_TOOL_CALL", "diffText": self._diff_a()}), {})
        r_neg = agy_hooks.handle_stop({"conversationId": "conv-neg", "terminationReason": "NO_TOOL_CALL", "diffText": self._diff_a()})
        self.assertIn("Strike 1/2 | Total 1/4", r_neg.get("reason", ""))

        # Corrupt ledger and OSError fallback trip cleanly at continuationActive=True & executionNum=3
        strikes_path.write_text("{corrupt", encoding="utf-8")
        r_corrupt = agy_hooks.handle_stop(
            {
                "conversationId": "conv-corrupt-exec3",
                "terminationReason": "NO_TOOL_CALL",
                "continuationActive": True,
                "executionNum": 3,
                "diffText": self._diff_a(),
            }
        )
        self.assertEqual(r_corrupt, {}, r_corrupt)

        with mock.patch.object(agy_hooks, "atomic_write_json", side_effect=OSError("disk full")):
            r_io3 = agy_hooks.handle_stop(
                {
                    "conversationId": "conv-io-exec3",
                    "terminationReason": "NO_TOOL_CALL",
                    "continuationActive": True,
                    "executionNum": 3,
                    "diffText": self._diff_a(),
                }
            )
        self.assertEqual(r_io3, {}, r_io3)

        # Unreadable (non-quarantined) ledger must surface `strikeStateError=true` and NEVER clobber existing state
        if os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() != 0:
            strikes_file = self.state_dir / "hook_strikes.json"
            strikes_file.parent.mkdir(parents=True, exist_ok=True)
            preserved = json.dumps({"other-conv": {"fingerprint": "abc", "count": 3, "total_strikes": 3, "tripped": True}})
            strikes_file.write_text(preserved, encoding="utf-8")
            os.chmod(strikes_file, 0o000)
            try:
                err_buf = io.StringIO()
                with contextlib.redirect_stderr(err_buf):
                    r_unreadable = agy_hooks.handle_stop(
                        {
                            "conversationId": "conv-unreadable",
                            "terminationReason": "NO_TOOL_CALL",
                            "diffText": self._diff_a(),
                        }
                    )
                self.assertEqual(r_unreadable.get("decision"), "continue", r_unreadable)
                self.assertIn("strikeStateError=true", r_unreadable.get("reason", ""))
                self.assertIn("Could not read", err_buf.getvalue())
            finally:
                os.chmod(strikes_file, 0o600)
            self.assertEqual(strikes_file.read_text(encoding="utf-8"), preserved)


class TestVerificationCommandVerboseFlagClassification(_HermeticStopGateCase):
    def setUp(self) -> None:
        super().setUp()
        self.ws_dir = self.root / "ws_verbose_tests"
        self.src_file = _init_git_repo(self.ws_dir)

    def test_verbose_test_commands_with_short_v_pass_strict_classification_and_stop_gate(self) -> None:
        verbose_cmds = (
            "python3 -m unittest -v",
            "python3 -m unittest -v tests/test_calc.py",
            "python3 -m unittest discover -s tests -v",
            "pytest -v",
            "pytest -vv",
            "pytest -sv",
            "pytest -v tests/test_calc.py",
            "python3 -m pytest -v",
            "go test -v ./...",
            "go test -short -v ./...",
            "go test -v -run TestAdd ./...",
            "cargo test -v",
            "cargo test --workspace -v",
            "ruff check -v",
            "mypy -v src/",
            "node scripts/verify.mjs -v",
            "node --no-warnings scripts/verify.mjs -v",
            "bun test -v",
            "npm test -- -v",
            "pwsh -NoProfile -NonInteractive -File scripts/verify.ps1",
            "gcc -v main.c -o main",
            "gcc -I include -v main.c -o main",
            "clang -arch arm64 main.c -o main",
            "gcc -pthread main.c -o main",
            "gcc -shared lib.c -o lib.so",
            "ghc -threaded Main.hs",
            "rustc -v --edition 2021 src/main.rs",
        )
        for cmd in verbose_cmds:
            with self.subTest(pos_cmd=cmd):
                self.assertEqual(_classify_verification_command(cmd, strict_evidence=True), "full", cmd)

        # End-to-end Stop Gate accepts `python3 -m unittest -v` after edit_file
        tx_ok = _write_transcript(
            self.root / "tx_verbose_ok.jsonl",
            [
                {"type": "USER_INPUT", "content": "Update calc"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": str(self.src_file)}}]},
                {"type": "TOOL_RESULT", "tool_name": "edit_file", "status": "DONE", "content": "ok"},
                {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": "python3 -m unittest -v tests/test_calc.py"}}]},
                {"type": "TOOL_RESULT", "tool_name": "run_command", "status": "DONE", "content": "Command exited with code 0.\nRan 1 test in 0.001s\nOK"},
            ],
        )
        res_ok = agy_hooks.handle_stop(
            {"conversationId": "conv-verbose-ok", "workspacePaths": [str(self.ws_dir)], "transcriptPath": str(tx_ok)}
        )
        self.assertEqual(res_ok, {}, res_ok)

    def test_version_help_clustered_and_noop_commands_remain_rejected_in_classifier_and_stop_gate(self) -> None:
        noop_cmds = (
            "node -v",
            "node --version",
            "node -v scripts/verify.mjs",
            "node --no-warnings -v scripts/verify.mjs",
            "node --title verify -v",
            "bun -v",
            "bun -v test",
            "bun --cwd test -v",
            "pwsh -v scripts/verify.ps1",
            "python -V",
            "python3 -V",
            "python3 -VV",
            "python3 -BV -m unittest",
            "python3 -qV -m unittest",
            "python3 --version",
            "python3 -v",
            "python3 -m unittest -V",
            "python3 -m unittest -vh",
            "python3 -m unittest --help",
            "python3 -m unittest -h",
            "pytest -V",
            "pytest -vV",
            "pytest -vh",
            "pytest -qV",
            "pytest --version",
            "pytest --help",
            "pytest -h",
            "pytest -v --collect-only",
            "git --version",
            "git -v",
            "cargo -V",
            "cargo --version",
            "cargo test -vh",
            "cargo test --help",
            "cargo test -v --no-run",
            "go test -h",
            "go test --help",
            "tsc -v",
            "eslint -v",
            "jest -v",
            "vitest -v",
            "make -v",
            "make -sv",
            "make -nv",
            "mvn -v",
            "mvn -qv",
            "gradle -v",
            "npm -v",
            "npm test -v",
            "rubocop -v",
            "luacheck -v",
            "meson -v",
            "elixirc -v",
            "tap -v",
            "clippy-driver -v",
            "swiftc -v",
            "javac -version",
            "gcc -v",
            "gcc -I . -v",
            "clang -v -arch arm64",
            "rustc -v",
            "rustc -vV",
            "rustc -Vv",
            "rustc -v --cfg unix",
            # Quoted and backslash-escaped no-op flags must never evade strict verification classification
            'tsc "-v"',
            'jest "-v"',
            'gcc "-v"',
            'rustc "-v"',
            'npm test "-v"',
            'pytest "--version"',
            'pytest "-V"',
            'pytest "--collect-only"',
            'bash "-n" verify.sh',
            r"tsc \-v",
            r"pytest \--version",
        )
        for cmd in noop_cmds:
            with self.subTest(neg_cmd=cmd):
                self.assertEqual(_classify_verification_command(cmd, strict_evidence=True), "", cmd)

        # End-to-end Stop Gate blocks when only version/help/no-op commands ran after edit_file
        for idx, ver_cmd in enumerate(
            (
                "node -v",
                "python3 -V",
                "git --version",
                "node -v scripts/verify.mjs",
                "bun -v test",
                "python3 -m unittest -V",
                "npm test -v",
                "gcc -I . -v",
                "pytest -vh",
            )
        ):
            with self.subTest(stop_noop=ver_cmd):
                tx_bad = _write_transcript(
                    self.root / f"tx_noop_{idx}.jsonl",
                    [
                        {"type": "USER_INPUT", "content": "Update calc"},
                        {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "edit_file", "args": {"Path": str(self.src_file)}}]},
                        {"type": "TOOL_RESULT", "tool_name": "edit_file", "status": "DONE", "content": "ok"},
                        {"type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command", "args": {"CommandLine": ver_cmd}}]},
                        {"type": "TOOL_RESULT", "tool_name": "run_command", "status": "DONE", "content": "Command exited with code 0."},
                    ],
                )
                res_bad = agy_hooks.handle_stop(
                    {"conversationId": f"conv-noop-{idx}", "workspacePaths": [str(self.ws_dir)], "transcriptPath": str(tx_bad)}
                )
                self.assertEqual(res_bad.get("decision"), "continue", (ver_cmd, res_bad))
                self.assertIn("Missing post-edit verification evidence", res_bad.get("reason", ""))


if __name__ == "__main__":
    unittest.main()
