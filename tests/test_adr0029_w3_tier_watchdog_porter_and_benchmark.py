"""
tests/test_adr0029_w3_tier_watchdog_porter_and_benchmark.py — Regression tests for ADR-0029 Window 3 (AC-5).

Covers:
  - F-09 / A3: Single-source Tier 1/2/3 policy across GEMINI.md, skills/harness/SKILL.md, and scripts/code_map.py
    (localized <=8-file SQL/proto/auth Tier 2 + mandatory auditors; >8-file plain greenfield boilerplate Tier-2
    exemption with fail-closed boundary & uninspected-file guards).
  - F-11 / A4: upstream_watcher.py lock-free network I/O, bounded state-file lock timeout, and strict
    once-per-change notice cadence matching README.md.
  - F-13: porter/sanitizer.py target-specific skill/agent path rewriting across all 5 Porter emitters.
  - F-15: docs/benchmark-protocol.md hybrid plugin isolation & scripts/benchmark_eval.py quality-gated `ok`,
    `quality_ok`/`budget_ok`, `median_paired_token_delta_pct`, and `reasoning_effort` pairing integrity.
"""

import contextlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
for _p in (str(TESTS_DIR), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import hermetic  # noqa: E402, F401
from porter.emitters import EMITTERS  # noqa: E402
from porter.manifest import ManifestEngine  # noqa: E402
from porter.sanitizer import ConstitutionalSanitizer  # noqa: E402
from scripts import benchmark_eval as bench  # noqa: E402
from scripts import code_map  # noqa: E402

WATCHER_PATH = REPO_ROOT / "skills" / "upstream-auditor" / "scripts" / "upstream_watcher.py"


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=True,
    )


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")


class TestADR0029W3SingleSourceTierPolicy(unittest.TestCase):
    """F-09 / A3: Single-source Tier 1/2/3 classification across docs and code_map.py."""

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="adr0029_w3_tier_")
        self.tmp = Path(self._td.name).resolve()

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_f09_a3_localized_sql_proto_auth_stay_tier2_with_mandatory_auditors(self) -> None:
        # 1. Single-file SQL column addition -> Tier 2 + contract + security auditors
        sql_repo = self.tmp / "sql_repo"
        _init_git_repo(sql_repo)
        (sql_repo / "app.py").write_text("print('ok')\n", encoding="utf-8")
        _git(sql_repo, "add", ".")
        _git(sql_repo, "commit", "-q", "-m", "base")
        (sql_repo / "migrations").mkdir()
        (sql_repo / "migrations" / "001_add_col.sql").write_text(
            "ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'member';\n",
            encoding="utf-8",
        )
        b_sql = code_map.build_audit_bundle(sql_repo)
        p_sql = b_sql["profile"]
        self.assertEqual(p_sql["tier_recommendation"], "Tier 2")
        self.assertTrue(p_sql["contract"])
        self.assertTrue(p_sql["security"])
        self.assertIn("contract-change-auditor", p_sql["recommended_auditors"])
        self.assertIn("test-adequacy-auditor", p_sql["recommended_auditors"])
        self.assertIn("security-boundary-verifier", p_sql["recommended_auditors"])
        self.assertIn("silent-failure-hunter", p_sql["recommended_auditors"])

        # 2. Single-file .proto edit -> Tier 2 + contract-change-auditor & test-adequacy-auditor
        proto_repo = self.tmp / "proto_repo"
        _init_git_repo(proto_repo)
        (proto_repo / "api").mkdir()
        (proto_repo / "api" / "user.proto").write_text(
            'syntax = "proto3";\nmessage User { string id = 1; }\n',
            encoding="utf-8",
        )
        _git(proto_repo, "add", ".")
        _git(proto_repo, "commit", "-q", "-m", "base")
        (proto_repo / "api" / "user.proto").write_text(
            'syntax = "proto3";\nmessage User { string id = 1; string email = 2; }\n',
            encoding="utf-8",
        )
        b_proto = code_map.build_audit_bundle(proto_repo)
        p_proto = b_proto["profile"]
        self.assertEqual(p_proto["tier_recommendation"], "Tier 2")
        self.assertTrue(p_proto["contract"])
        self.assertIn("contract-change-auditor", p_proto["recommended_auditors"])
        self.assertIn("test-adequacy-auditor", p_proto["recommended_auditors"])

        # 3. Single-file auth module edit -> Tier 2 + security-boundary-verifier & silent-failure-hunter
        auth_repo = self.tmp / "auth_repo"
        _init_git_repo(auth_repo)
        (auth_repo / "src" / "auth").mkdir(parents=True)
        (auth_repo / "src" / "auth" / "session.py").write_text(
            "def verify(a: str, b: str) -> bool:\n    return a == b\n",
            encoding="utf-8",
        )
        _git(auth_repo, "add", ".")
        _git(auth_repo, "commit", "-q", "-m", "base")
        (auth_repo / "src" / "auth" / "session.py").write_text(
            "import hmac\ndef verify(a: str, b: str) -> bool:\n    return hmac.compare_digest(a, b)\n",
            encoding="utf-8",
        )
        b_auth = code_map.build_audit_bundle(auth_repo)
        p_auth = b_auth["profile"]
        self.assertEqual(p_auth["tier_recommendation"], "Tier 2")
        self.assertTrue(p_auth["security"])
        self.assertIn("security-boundary-verifier", p_auth["recommended_auditors"])
        self.assertIn("silent-failure-hunter", p_auth["recommended_auditors"])

        # 4. Single-file docs/adr/ edit -> Tier 3
        adr_repo = self.tmp / "adr_repo"
        _init_git_repo(adr_repo)
        (adr_repo / "app.py").write_text("x = 1\n", encoding="utf-8")
        _git(adr_repo, "add", ".")
        _git(adr_repo, "commit", "-q", "-m", "base")
        (adr_repo / "docs" / "adr").mkdir(parents=True)
        (adr_repo / "docs" / "adr" / "0001-arch.md").write_text("# ADR-0001\n", encoding="utf-8")
        b_adr = code_map.build_audit_bundle(adr_repo)
        self.assertEqual(b_adr["profile"]["tier_recommendation"], "Tier 3")

    def test_f09_a3_greenfield_boilerplate_exemption_and_fail_closed_boundaries(self) -> None:
        starter_files = {
            "package.json": '{"name": "demo", "version": "0.1.0"}\n',
            "tsconfig.json": '{"compilerOptions": {"strict": true}}\n',
            "vite.config.ts": "export default {};\n",
            "index.html": "<!doctype html><html><body><div id='app'></div></body></html>\n",
            "src/main.ts": "import { render } from './app';\nrender();\n",
            "src/app.ts": "export function render() { return 'hello'; }\n",
            "src/styles.css": "body { margin: 0; }\n",
            "src/utils.ts": "export const VERSION = '0.1.0';\n",
            "README.md": "# Demo App\n",
        }

        # 1. Unborn-HEAD 9-file plain greenfield scaffold -> Tier 2 with greenfield_boilerplate=True
        gf_unborn = self.tmp / "gf_unborn"
        _init_git_repo(gf_unborn)
        for rel, content in starter_files.items():
            fp = gf_unborn / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(content, encoding="utf-8")
        b_unborn = code_map.build_audit_bundle(gf_unborn)
        self.assertEqual(b_unborn["profile"]["touched_files"], 9)
        self.assertTrue(b_unborn["profile"]["greenfield_boilerplate"])
        self.assertEqual(b_unborn["profile"]["tier_recommendation"], "Tier 2")
        self.assertIn("greenfield_boilerplate=true", code_map.format_audit_bundle_markdown(b_unborn))

        # 2. Repo initialized with root README.md + .gitignore only, then 9 new starter files (incl. empty staged __init__.py)
        gf_init = self.tmp / "gf_init"
        _init_git_repo(gf_init)
        (gf_init / "README.md").write_text("# Init\n", encoding="utf-8")
        (gf_init / ".gitignore").write_text("__pycache__/\n", encoding="utf-8")
        _git(gf_init, "add", ".")
        _git(gf_init, "commit", "-q", "-m", "initial readme")
        for idx in range(1, 9):
            fp = gf_init / "src" / f"mod_{idx}.py"
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(f"VALUE_{idx} = {idx}\n", encoding="utf-8")
        (gf_init / "src" / "__init__.py").write_text("", encoding="utf-8")
        _git(gf_init, "add", "src/__init__.py")
        b_init = code_map.build_audit_bundle(gf_init)
        self.assertEqual(b_init["profile"]["touched_files"], 9)
        self.assertTrue(b_init["profile"]["greenfield_boilerplate"])
        self.assertEqual(b_init["profile"]["tier_recommendation"], "Tier 2")

        # 3. Negative controls: greenfield scaffold with auth, SQL schema, .proto, or ADR MUST escalate to Tier 3
        for label, extra_rel, extra_body in (
            ("auth", "src/auth.py", "def login(user):\n    return bool(user)\n"),
            ("sql", "migrations/001_init.sql", "CREATE TABLE items (id INT);\n"),
            ("proto", "api/service.proto", 'syntax = "proto3";\nmessage Ping {}\n'),
            ("adr", "docs/adr/0001-init.md", "# ADR-0001\n"),
            ("secret_uninspected", ".env", "API_KEY=secret\n"),
        ):
            with self.subTest(boundary=label):
                gf_bad = self.tmp / f"gf_bad_{label}"
                _init_git_repo(gf_bad)
                for rel, content in starter_files.items():
                    fp = gf_bad / rel
                    fp.parent.mkdir(parents=True, exist_ok=True)
                    fp.write_text(content, encoding="utf-8")
                ep = gf_bad / extra_rel
                ep.parent.mkdir(parents=True, exist_ok=True)
                ep.write_text(extra_body, encoding="utf-8")
                b_bad = code_map.build_audit_bundle(gf_bad)
                self.assertFalse(b_bad["profile"]["greenfield_boilerplate"], b_bad["profile"])
                self.assertEqual(b_bad["profile"]["tier_recommendation"], "Tier 3", b_bad["profile"])

        # 4. Negative control: established repo with 1 existing code file adding 9 new files MUST be Tier 3
        est_repo = self.tmp / "established_repo"
        _init_git_repo(est_repo)
        (est_repo / "src").mkdir()
        (est_repo / "src" / "existing.py").write_text("EXISTING = True\n", encoding="utf-8")
        _git(est_repo, "add", ".")
        _git(est_repo, "commit", "-q", "-m", "base code")
        for idx in range(1, 10):
            (est_repo / "src" / f"new_{idx}.py").write_text(f"X = {idx}\n", encoding="utf-8")
        b_est = code_map.build_audit_bundle(est_repo)
        self.assertFalse(b_est["profile"]["greenfield_boilerplate"])
        self.assertEqual(b_est["profile"]["tier_recommendation"], "Tier 3")

    def test_f09_a3_gemini_and_harness_docs_align_within_caps(self) -> None:
        gemini_text = (REPO_ROOT / "GEMINI.md").read_text(encoding="utf-8")
        harness_text = (REPO_ROOT / "skills" / "harness" / "SKILL.md").read_text(encoding="utf-8")
        self.assertLessEqual(len(gemini_text.encode("utf-8")), 6500)
        self.assertLessEqual(len(harness_text.encode("utf-8")), 24576)
        self.assertLessEqual(max(len(ln) for ln in harness_text.splitlines()), 220)
        for doc_name, txt in (("GEMINI.md", gemini_text), ("skills/harness/SKILL.md", harness_text)):
            self.assertIn("<=8 files", txt, doc_name)
            self.assertIn("docs/adr/", txt, doc_name)
            self.assertIn("structural schema redesigns", txt, doc_name)
            self.assertIn("auth-protocol overhauls", txt, doc_name)
        self.assertIn("greenfield_boilerplate=true", harness_text)


class TestADR0029W3WatchdogConcurrencyAndCadence(unittest.TestCase):
    """F-11 / A4: Lock-free network fetch, bounded lock timeout, and once-per-change notice cadence."""

    MODEL = "Gemini 4 Neon (XHigh)"

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="adr0029_w3_watch_")
        self.root = Path(self._td.name).resolve()
        self.config = self.root / "config"
        self.seed_file = self.config / "skills" / "upstream-auditor" / "upstream_state.seed.json"
        self.seed_file.parent.mkdir(parents=True)
        self.builtin = self.root / "builtin"
        self._add_builtin("alpha")
        self.state_file = self.root / "state" / "upstream_state.json"
        self.env = {
            "HOME": str(self.root / "home"),
            "USERPROFILE": str(self.root / "home"),
            "XDG_STATE_HOME": str(self.root / "xdg-state"),
            "ANTIGRAVITY_CONFIG_DIR": str(self.config),
            "ANTIGRAVITY_BUILTIN_SKILLS_DIR": str(self.builtin),
            "UPSTREAM_STATE_FILE": str(self.state_file),
            "PLUMB_GUARD_NOTIFY": "off",
        }
        self.watcher = self._load_watcher()
        self._write_seed()

    def tearDown(self) -> None:
        self._td.cleanup()

    def _load_watcher(self):
        with mock.patch.dict(os.environ, self.env):
            spec = importlib.util.spec_from_file_location(f"upstream_watcher_w3_{uuid.uuid4().hex}", WATCHER_PATH)
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
        return mod

    def _add_builtin(self, name: str) -> None:
        d = self.builtin / name
        d.mkdir(parents=True, exist_ok=True)
        (d / "SKILL.md").write_text(f"---\nname: {name}\n---\n", encoding="utf-8")

    def _write_seed(self, tracked=None, last_check=None) -> None:
        seed = {
            "last_audited_model": self.MODEL,
            "builtin_skills_hash": self.watcher.compute_builtin_hash(),
            "recorded_builtin_skills": self.watcher.get_builtin_skills_list(),
            "last_skills_audit_timestamp": last_check or datetime.now(timezone.utc).isoformat(),
            "skills_audit_interval_hours": 72,
            "tracked_repositories": tracked or {},
        }
        self.seed_file.write_text(json.dumps(seed, indent=2), encoding="utf-8")

    def test_f11_network_fetch_executes_outside_state_file_lock_without_blocking_peers(self) -> None:
        self._write_seed(
            tracked={"repo-a": {"repo": "owner/repo-a", "branch": "main", "last_synced_commit": "aaaaaaa"}},
            last_check="2020-01-01T00:00:00+00:00",
        )
        fetch_started = threading.Event()
        allow_finish = threading.Event()
        self.addCleanup(allow_finish.set)
        fetch_calls = []

        def slow_fetch(tracked, deadline_seconds):
            fetch_calls.append(dict(tracked))
            fetch_started.set()
            allow_finish.wait(5.0)
            return {"repo-a": "bbbbbbb9999"}

        holder_result = {}

        def run_primary():
            with mock.patch.dict(os.environ, self.env), \
                    mock.patch.object(self.watcher, "_fetch_all", side_effect=slow_fetch), \
                    mock.patch.object(self.watcher, "spawn_desktop_notification"):
                holder_result["out"] = self.watcher.run_hook(
                    {"hookEventName": "SessionStart", "modelName": self.MODEL, "conversationId": "conv-primary"}
                )

        t = threading.Thread(target=run_primary)
        t.start()
        self.assertTrue(fetch_started.wait(3.0), "primary thread never reached _fetch_all")

        # While Thread 1 is inside _fetch_all (blocked on allow_finish), state lock MUST be free and a peer SessionStart must not block or re-fetch.
        t0 = time.monotonic()
        with self.watcher._state_file_lock(timeout_seconds=0.2) as peer_acquired:
            self.assertTrue(peer_acquired, "flock was held across network I/O!")
        self.assertLess(time.monotonic() - t0, 3.0)

        t1 = time.monotonic()
        with mock.patch.dict(os.environ, self.env), \
                mock.patch.object(self.watcher, "_fetch_all", side_effect=AssertionError("peer must not re-fetch")), \
                mock.patch.object(self.watcher, "spawn_desktop_notification"):
            peer_out = self.watcher.run_hook(
                {"hookEventName": "SessionStart", "modelName": self.MODEL, "conversationId": "conv-peer"}
            )
        self.assertLess(time.monotonic() - t1, 3.0)
        self.assertEqual(peer_out, {})

        allow_finish.set()
        t.join(timeout=5.0)
        self.assertFalse(t.is_alive())
        self.assertEqual(len(fetch_calls), 1)
        self.assertIn("injectSteps", holder_result["out"])
        msg = holder_result["out"]["injectSteps"][0]["systemMessage"]["systemMessage"]
        self.assertIn("repo-a (aaaaaaa->bbbbbbb)", msg)

    def test_f11_state_file_lock_times_out_boundedly_when_held_externally(self) -> None:
        lock_path = Path(self.watcher.STATE_FILE + ".lock")
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            if os.name == "nt":
                import msvcrt  # type: ignore[import-not-found]
                if os.fstat(fd).st_size == 0:
                    os.write(fd, b"0")
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

            stderr_buf = io.StringIO()
            t0 = time.monotonic()
            with contextlib.redirect_stderr(stderr_buf):
                with self.watcher._state_file_lock(timeout_seconds=0.12) as acquired:
                    self.assertFalse(acquired)
            elapsed = time.monotonic() - t0
            self.assertGreaterEqual(elapsed, 0.05)
            self.assertLess(elapsed, 5.0)
            self.assertIn("timed out", stderr_buf.getvalue().lower())

            # run_hook degrades gracefully to {} within bounded timeout rather than hanging
            self.watcher.STATE_LOCK_TIMEOUT_SECONDS = 0.12
            t1 = time.monotonic()
            with contextlib.redirect_stderr(io.StringIO()):
                res = self.watcher.run_hook({"hookEventName": "SessionStart", "modelName": self.MODEL})
            self.assertEqual(res, {})
            self.assertLess(time.monotonic() - t1, 5.0)
        finally:
            try:
                if os.name == "nt":
                    import msvcrt  # type: ignore[import-not-found]
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def test_f11_a4_once_per_change_notice_cadence_suppresses_repeat_sessions_and_cooldown(self) -> None:
        self._add_builtin("gamma")
        with mock.patch.dict(os.environ, self.env), \
                mock.patch.object(self.watcher, "spawn_desktop_notification") as mock_notify:
            first = self.watcher.run_hook(
                {"hookEventName": "SessionStart", "modelName": self.MODEL, "conversationId": "conv-1"}
            )
            self.assertIn("injectSteps", first)
            sm = first["injectSteps"][0]["systemMessage"]
            self.assertNotIn("metadata", sm)
            self.assertIn("added: gamma", sm["systemMessage"])
            mock_notify.assert_called_once()

            # Rewind recorded notice timestamps by 7 days — repeat sessions and sessionless calls MUST stay silent (A4).
            state = json.loads(self.state_file.read_text(encoding="utf-8"))
            old_ts = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat()
            for entry in state["notice_log"].values():
                entry["last_injected"] = old_ts
            self.state_file.write_text(json.dumps(state), encoding="utf-8")

            mock_notify.reset_mock()
            self.assertEqual(
                self.watcher.run_hook(
                    {"hookEventName": "SessionStart", "modelName": self.MODEL, "conversationId": "conv-2"}
                ),
                {},
            )
            self.assertEqual(
                self.watcher.run_hook({"hookEventName": "SessionStart", "modelName": self.MODEL}),
                {},
            )
            mock_notify.assert_not_called()

            # A genuinely new change signature triggers once again.
            self._add_builtin("delta")
            second = self.watcher.run_hook(
                {"hookEventName": "SessionStart", "modelName": self.MODEL, "conversationId": "conv-3"}
            )
            self.assertIn("injectSteps", second)
            self.assertIn("delta", second["injectSteps"][0]["systemMessage"]["systemMessage"])
            mock_notify.assert_called_once()


class TestADR0029W3PorterTargetSpecificPaths(unittest.TestCase):
    """F-13: Target-specific skill/agent paths in porter/sanitizer.py and all 5 Porter emitters."""

    def test_f13_sanitizer_emits_target_specific_paths_without_double_prefix_or_fence_mutation(self) -> None:
        sample = (
            "Load `~/.gemini/config/skills/harness/SKILL.md`, `skills/ui-refinery/scripts/contrast-check.py`, "
            "`~/.gemini/config/agents/meta-auditor.md`, and `agents/contract-change-auditor.md`.\n"
            "Already prefixed: `.agents/skills/harness/SKILL.md`.\n"
            "```bash\n"
            "echo skills/ui-refinery/SKILL.md\n"
            "```\n"
        )
        expected = {
            "universal": (".agents/skills", ".agents/agents"),
            "claude": (".claude/skills", ".claude/agents"),
            "cursor": (".cursor/skills", ".cursor/agents"),
            "aider": (".aider/skills", ".aider/agents"),
            "generic": ("skills", "agents"),
        }
        for target, (sdir, adir) in expected.items():
            with self.subTest(target=target):
                out = ConstitutionalSanitizer.sanitize_for_export(sample, target=target)
                self.assertNotIn("~/.gemini/config", out)
                self.assertIn(f"`{sdir}/harness/SKILL.md`", out)
                self.assertIn(f"`{sdir}/ui-refinery/scripts/contrast-check.py`", out)
                self.assertIn(f"`{adir}/meta-auditor.md`", out)
                self.assertIn(f"`{adir}/contract-change-auditor.md`", out)
                # No double-prefixing on already-prefixed paths
                self.assertIn("Already prefixed: `.agents/skills/harness/SKILL.md`.", out)
                if sdir != "skills":
                    self.assertNotIn(f".agents/{sdir}/", out)
                # Fenced code blocks remain untouched
                self.assertIn("echo skills/ui-refinery/SKILL.md", out)

    def test_f13_emitted_main_instruction_files_have_zero_bare_skill_path_mismatches(self) -> None:
        manifest = ManifestEngine(harness_root=REPO_ROOT).build_manifest(deterministic=True)
        out = Path("/tmp/adr0029_w3_porter_plan")
        bare_skill_re = re.compile(
            r"(?<![.\w/-])skills/([a-z0-9][a-z0-9_-]*)/((?:SKILL\.md|(?:references|scripts|assets|examples)/[^\s`'\")\]<>]+))"
        )
        main_files = {
            "universal": ("AGENTS.md", ".agents/skills"),
            "claude": ("CLAUDE.md", ".claude/skills"),
            "aider": ("CONVENTIONS.md", ".aider/skills"),
            "cursor": (".cursor/rules/00-constitution.mdc", ".cursor/skills"),
        }
        for target, (rel_doc, expected_prefix) in main_files.items():
            with self.subTest(target=target):
                plan, _ = EMITTERS[target].plan(manifest, out)
                text = str(plan[out / rel_doc])
                self.assertEqual(bare_skill_re.findall(text), [], f"{target}:{rel_doc} leaked bare skills/ path")
                self.assertIn(f"{expected_prefix}/harness/SKILL.md", text)
                if target == "cursor":
                    design_mdc = str(plan[out / ".cursor/rules/10-design-ui-refinery.mdc"])
                    self.assertEqual(bare_skill_re.findall(design_mdc), [])
                    self.assertIn(".cursor/skills/ui-refinery/scripts/contrast-check.py", design_mdc)
                else:
                    self.assertIn(f"{expected_prefix}/ui-refinery/scripts/contrast-check.py", text)


class TestADR0029W3BenchmarkIsolationAndRigor(unittest.TestCase):
    """F-15: Hybrid plugin isolation, quality-gated `ok`, paired median token ratio, and `reasoning_effort` pairing."""

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="adr0029_w3_bench_")
        self.root = Path(self._td.name).resolve()

    def tearDown(self) -> None:
        self._td.cleanup()

    def _row(self, **overrides):
        base = {
            "task_id": "BM-01",
            "tier": 2,
            "condition": "OFF",
            "repo": "demo-repo",
            "base_sha": "abc1234",
            "model": "Gemini 4 Neon",
            "reasoning_effort": "xhigh",
            "acceptance_pass": 1,
            "rule9_intact": 1,
            "stop_gate_strikes": 0,
            "auditor_confirmed_defects": 0,
            "user_corrections": 0,
            "wall_clock_sec": 60,
            "total_tokens": 1000,
        }
        base.update(overrides)
        return base

    def _write_jsonl(self, name: str, rows) -> Path:
        p = self.root / name
        p.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
        return p

    def test_f15_protocol_documents_hybrid_plugin_isolation_and_scoring_fields(self) -> None:
        proto = (REPO_ROOT / "docs" / "benchmark-protocol.md").read_text(encoding="utf-8")
        self.assertIn("~/.gemini/config/plugins/", proto)
        for pack in ("ui-refinery", "rust-suite", "media-studio", "game-engineering"):
            self.assertIn(pack, proto)
        self.assertIn("reasoning_effort", proto)
        self.assertIn("median_paired_token_delta_pct", proto)
        self.assertIn("quality_ok", proto)

    def test_f15_quality_regression_fails_ok_even_when_token_budget_passes(self) -> None:
        # Exact F-15.B regression: acceptance_pass & rule9_intact drop 3/3 -> 0/3 while tokens stay +10% (in budget)
        rows = []
        for idx in range(1, 4):
            rows.append(self._row(task_id=f"BM-0{idx}", condition="OFF", acceptance_pass=1, rule9_intact=1, total_tokens=1000))
            rows.append(self._row(task_id=f"BM-0{idx}", condition="ON", acceptance_pass=0, rule9_intact=0, total_tokens=1100))
        p = self._write_jsonl("regressed.jsonl", rows)
        res = bench.score_ledger(p)
        self.assertTrue(res["budget_ok"])
        self.assertTrue(res["tier12_within_budget"])
        self.assertFalse(res["quality_ok"])
        self.assertFalse(res["ok"])
        joined = " ".join(res["quality_regressions"])
        self.assertIn("acceptance_pass", joined)
        self.assertIn("rule9_intact", joined)

        # CLI must also exit 1 on quality regression
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = bench.main(["score", "--ledger", str(p)])
        self.assertEqual(rc, 1)
        self.assertIn("quality_ok=False", buf.getvalue())

        # Defect increase, user correction increase, and rubric drop each fail quality_ok independently
        for label, on_patch in (
            ("defects", {"auditor_confirmed_defects": 1}),
            ("corrections", {"user_corrections": 2}),
            ("rubric", {"rubric_score": 60.0}),
        ):
            with self.subTest(regression=label):
                off_extra = {"rubric_score": 80.0} if label == "rubric" else {}
                rp = self._write_jsonl(
                    f"reg_{label}.jsonl",
                    [self._row(condition="OFF", **off_extra), self._row(condition="ON", **on_patch)],
                )
                r_out = bench.score_ledger(rp)
                self.assertTrue(r_out["budget_ok"])
                self.assertFalse(r_out["quality_ok"])
                self.assertFalse(r_out["ok"])

    def test_f15_paired_median_token_ratio_catches_hidden_per_task_inflation(self) -> None:
        # Exact F-15.C counterexample: OFF=[100, 200, 500] (med=200), ON=[200, 200, 1000] (med=200)
        # median-of-medians = 0.0%, but paired per-task ratios = [+100%, 0%, +100%] -> median = +100.0%!
        rows = [
            self._row(task_id="BM-01", condition="OFF", total_tokens=100),
            self._row(task_id="BM-01", condition="ON", total_tokens=200),
            self._row(task_id="BM-02", condition="OFF", total_tokens=200),
            self._row(task_id="BM-02", condition="ON", total_tokens=200),
            self._row(task_id="BM-03", condition="OFF", total_tokens=500),
            self._row(task_id="BM-03", condition="ON", total_tokens=1000),
        ]
        p = self._write_jsonl("paired_inflation.jsonl", rows)
        res = bench.score_ledger(p)
        self.assertAlmostEqual(res["tier12_token_delta_pct"], 0.0, places=2)
        self.assertAlmostEqual(res["median_paired_token_delta_pct"], 100.0, places=2)
        self.assertTrue(res["quality_ok"])
        self.assertFalse(res["budget_ok"])
        self.assertFalse(res["tier12_within_budget"])
        self.assertFalse(res["ok"])

    def test_f15_reasoning_effort_pairing_integrity(self) -> None:
        # 1. Case-normalized matching effort & multi-effort replication on same task both pair cleanly
        p_ok = self._write_jsonl(
            "effort_ok.jsonl",
            [
                self._row(condition="OFF", reasoning_effort="High", total_tokens=1000),
                self._row(condition="ON", reasoning_effort="high", total_tokens=1100),
                self._row(condition="OFF", reasoning_effort="low", total_tokens=500),
                self._row(condition="ON", reasoning_effort="low", total_tokens=550),
            ],
        )
        r_ok = bench.score_ledger(p_ok)
        self.assertTrue(r_ok["ok"])
        self.assertEqual(r_ok["pairs"], 2)

        # 2. Mismatched effort between OFF and ON raises IntegrityError naming reasoning_effort
        p_mismatch = self._write_jsonl(
            "effort_mismatch.jsonl",
            [
                self._row(condition="OFF", reasoning_effort="high"),
                self._row(condition="ON", reasoning_effort="low"),
            ],
        )
        with self.assertRaises(bench.IntegrityError) as ctx:
            bench.score_ledger(p_mismatch)
        self.assertIn("reasoning_effort", str(ctx.exception))

        # 3. One-sided effort (present on OFF, omitted on ON) raises IntegrityError
        on_no_effort = self._row(condition="ON")
        on_no_effort.pop("reasoning_effort")
        p_one_sided = self._write_jsonl("effort_one_sided.jsonl", [self._row(condition="OFF"), on_no_effort])
        with self.assertRaises(bench.IntegrityError):
            bench.score_ledger(p_one_sided)

        # 4. Invalid reasoning_effort values (empty string, int, bool) raise IntegrityError
        for bad_eff in ("", "   ", 123, True):
            with self.subTest(bad_effort=bad_eff):
                p_bad = self._write_jsonl(
                    f"effort_bad_{type(bad_eff).__name__}_{str(bad_eff).strip()}.jsonl",
                    [self._row(condition="OFF", reasoning_effort=bad_eff), self._row(condition="ON")],
                )
                with self.assertRaises(bench.IntegrityError):
                    bench.score_ledger(p_bad)

        # 5. W4 boundary coverage: (off=0, on=0), (off=0, on>0) fail-closed, Tier-3-only, and omitted reasoning_effort
        p_zero_ok = self._write_jsonl(
            "zero_ok.jsonl",
            [
                self._row(condition="OFF", total_tokens=0),
                self._row(condition="ON", total_tokens=0),
            ],
        )
        r_z0 = bench.score_ledger(p_zero_ok)
        self.assertTrue(r_z0["budget_ok"])
        self.assertEqual(r_z0["median_paired_token_delta_pct"], 0.0)

        p_zero_bad = self._write_jsonl(
            "zero_bad.jsonl",
            [
                self._row(condition="OFF", total_tokens=0),
                self._row(condition="ON", total_tokens=100),
            ],
        )
        r_zb = bench.score_ledger(p_zero_bad)
        self.assertFalse(r_zb["budget_ok"])
        self.assertFalse(r_zb["ok"])

        r_off_omitted = self._row(condition="OFF", tier=3)
        r_on_omitted = self._row(condition="ON", tier=3)
        r_off_omitted.pop("reasoning_effort")
        r_on_omitted.pop("reasoning_effort")
        p_t3 = self._write_jsonl("tier3_omitted.jsonl", [r_off_omitted, r_on_omitted])
        r_t3 = bench.score_ledger(p_t3)
        self.assertTrue(r_t3["ok"])
        self.assertIsNone(r_t3["median_paired_token_delta_pct"])

    def test_w4_h10_m3_greenfield_truncated_ddl_schema_watchdog_corrupt_and_porter_runtime(self) -> None:
        # H10: Truncated >250-line untracked file hiding DDL must NOT downgrade Tier 3 -> Tier 2
        gf_ws = self.root / "gf_trunc_repo"
        _init_git_repo(gf_ws)
        for i in range(9):
            (gf_ws / f"mod_{i}.py").write_text(f"val = {i}\n", encoding="utf-8")
        (gf_ws / "mod_0.py").write_text(
            "val = 0\n" * 260 + "CREATE TABLE secret_accounts (id INT);\n",
            encoding="utf-8",
        )
        b_trunc = code_map.build_audit_bundle(gf_ws, base_ref="HEAD")
        prof = b_trunc["profile"]
        self.assertFalse(prof["greenfield_boilerplate"])
        self.assertEqual(prof["tier_recommendation"], "Tier 3")

        # 1-file CREATE SCHEMA DDL triggers contract=True -> Tier 2
        ddl_ws = self.root / "ddl_schema_repo"
        _init_git_repo(ddl_ws)
        (ddl_ws / "init.py").write_text("SQL = 'SELECT 1'\n", encoding="utf-8")
        _git(ddl_ws, "add", ".")
        _git(ddl_ws, "commit", "-q", "-m", "init")
        (ddl_ws / "init.py").write_text('SQL = """\nCREATE SCHEMA billing;\n"""\n', encoding="utf-8")
        b_ddl = code_map.build_audit_bundle(ddl_ws, base_ref="HEAD")
        self.assertTrue(b_ddl["profile"]["contract"])
        self.assertEqual(b_ddl["profile"]["tier_recommendation"], "Tier 2")

        # Porter runtime skills/ rewrite on windsurf and generic targets
        from porter.sanitizer import ConstitutionalSanitizer

        sample = "Run `~/.local/share/plumbwork/runtime/skills/upstream-auditor/scripts/upstream_watcher.py`."
        self.assertIn(".cursor/skills/upstream-auditor/", ConstitutionalSanitizer.sanitize_for_export(sample, target="windsurf"))
        self.assertIn("skills/upstream-auditor/", ConstitutionalSanitizer.sanitize_for_export(sample, target="generic"))

        # M3: upstream_watcher Lock-2 refuses symlink STATE_FILE, lock timeouts fail safely, & session_key probes aliases
        mod_name = f"uw_w4_{uuid.uuid4().hex[:8]}"
        spec = importlib.util.spec_from_file_location(mod_name, str(WATCHER_PATH))
        self.assertIsNotNone(spec)
        uw = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(uw)
        self.assertEqual(uw.session_key({"cascade_id": "abc"}), uw.session_key({"metadata": {"trajectoryId": "abc"}}))
        self.assertTrue(uw.session_key({"cascade_id": "abc"}))
        self.assertEqual(uw.session_key({}), "")

        uw_dir = self.root / "uw_m3"
        uw_dir.mkdir(parents=True, exist_ok=True)
        real_target = uw_dir / "real_target.json"
        real_target.write_text('{"sentinel": true}\n', encoding="utf-8")
        sym_state = uw_dir / "state_link.json"
        try:
            os.symlink(real_target, sym_state)
            uw.STATE_FILE = str(sym_state)
            st_obj = {"tracked_repositories": {"demo": {"url": "https://example.invalid", "last_synced_commit": "abc"}}}
            with (
                mock.patch.object(uw, "save_state", return_value=True),
                mock.patch.object(uw, "_fetch_all", return_value={}),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                ok_sym = uw.check_tracked_skills(st_obj, now=datetime.now(timezone.utc))
            self.assertFalse(ok_sym, "Lock-2 must refuse symlink STATE_FILE")
            self.assertEqual(json.loads(real_target.read_text(encoding="utf-8")), {"sentinel": True})
        except OSError:
            pass

        @contextlib.contextmanager
        def _locked_out(_timeout=None):
            yield False

        with mock.patch.object(uw, "_state_file_lock", _locked_out), contextlib.redirect_stderr(io.StringIO()):
            self.assertFalse(uw.save_state({}))
            self.assertEqual(uw.cmd_ack(), 1)


if __name__ == "__main__":
    unittest.main()
