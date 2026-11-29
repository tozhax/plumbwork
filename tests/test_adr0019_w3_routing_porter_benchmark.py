"""
Hermetic regression tests for ADR-0019 Window 3 (`AC-5` & `AC-6`):
  - Paket 4 (`AC-5`):
    1. Calibrated everyday EN/TR feature/endpoint/service implementation routing for `harness`
       in `guard/hooks/pre_invocation.py` (Option 3A: concise Tier-1 skip / Tier-2+ §3.B directive)
       with zero false positives on read-only/modal meta-questions, pasted reviews/diffs (`BM-09`
       including single-space empty context lines & hunk-count termination), trivial Tier-1 edits,
       config keys, file paths (`meta_audit.py` Pass 7), and `vibecoder` prototypes, plus compound
       EN/TR SOV rescues and `common.py` two-token Python flags / custom script suffixes.
    2. Simple-command boundary anchoring, LL(1) ReDoS-free `_SUBPARSER_OPTS`/`_GUARD_ADMIN_BODY`,
       quoted-whitespace env/option values, POSIX nested backtick extraction, and escape/heredoc-aware
       `_mask_quoted_operators` in `guard/hooks/_shell_guard.py`.
    3. Opt-in portable Git `pre-push` / CI verification gate snippet in `porter/emitters/common.py`
       emitted across all non-Antigravity targets, passing `--mode tdd` + `set -eu` + fail-closed
       `PLUMBWORK_BASE_REF` checks, verified via `sh -n` and live temp git repo execution.
  - Paket 5 (`AC-6`):
    4. Overflow-safe `exact_two_sided_sign_test`, `wilson_95_interval`, `exact_sign_test_power`,
       floating-point-stable `paired_effect_size_stats` (mean/median/Hodges-Lehmann/Cohen's d_z/
       Wilcoxon rank-biserial r), multi-repo `by_repo` stratification, `[0, 10]` optional ordinal
       rubric scores, tamper-abort schema parity, and CLI `main()` output in `scripts/benchmark_eval.py`.
    5. Independent non-circular `BM-02` acceptance oracle (`check_ui_matrix.py --fail-on weak` +
       functional DOM assertions + blinded `0..10` rubric, demoting `ui-slop` to secondary telemetry)
       and multi-repo power documentation in `docs/benchmark-protocol.md`.
    6. Preservation of `guard/agy_hooks.py` facade byte/line budget (`<= 32,768` B, `<= 160` chars/line)
       and the `25`-subcommand `plumb-guard` CLI freeze.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
for _p in (str(TESTS_DIR), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import hermetic  # noqa: E402, F401 — isolates HOME / XDG_* / ANTIGRAVITY_CONFIG_DIR before repo imports

from guard import agy_hooks, cli as guard_cli  # noqa: E402
from guard.hooks import common as hook_common, pre_invocation  # noqa: E402
from porter.emitters import EMITTERS  # noqa: E402
from porter.emitters.common import PORTABLE_VERIFICATION_GATE_SNIPPET  # noqa: E402
from porter.manifest import ManifestEngine  # noqa: E402
import scripts.benchmark_eval as bench  # noqa: E402


def _hint_text(out: dict) -> str:
    steps = out.get("injectSteps") or []
    return " ".join(
        str((step.get("systemMessage") or {}).get("systemMessage") or "")
        for step in steps
        if isinstance(step, dict)
    ).strip()


def _write_verdict(
    pair_dir: Path,
    *,
    winner: str,
    sealed: str,
    judge_model: str,
    why: str = "Clean diff",
    score_a: object = None,
    score_b: object = None,
) -> None:
    payload: dict = {"winner": winner, "why": why, "sealed": sealed, "judge_model": judge_model}
    if score_a is not None:
        payload["score_A"] = score_a
    if score_b is not None:
        payload["score_B"] = score_b
    (pair_dir / "verdict.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


class TestAdr0019W3EverydayHarnessRouting(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="adr0019_w3_route_")
        self.ws = Path(self._td.name).resolve()

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_ac5_everyday_en_tr_feature_endpoint_service_prompts_route_to_harness_option_3a(self) -> None:
        positives = [
            "Implement a new REST API endpoint for user invoices.",
            "Build a background notification service with retry queues.",
            "Add a webhook handler for Stripe payment events.",
            "Create an API route for order cancellations.",
            "Implement a multi-module feature with schema, service, CLI/UI, and tests.",
            "Develop a rate-limiting middleware for auth endpoints.",
            "Wire up the checkout controller for subscriptions.",
            "Add a new /orders endpoint with pagination and cursor filtering.",
            "Add a background queue worker for emails.",
            "Build a GraphQL API for billing.",
            "Can you develop a new billing service?",
            "Implement an end-to-end billing endpoint and fix the typo in docs.",
            "Check git status and implement a new webhook endpoint.",
            "Add a middleware to strip trailing whitespace.",
            "Explain the billing flow and implement a new REST API endpoint.",
            "Review the spec. Implement a new billing service.",
            "Yeni bir fatura REST endpointi ekle.",
            "Ödeme bildirim servisi geliştir ve doğrulama ekle.",
            "Kullanıcılar için dışa aktarma özelliğini uygula.",
            "Yeni bir API ucu oluştur.",
            "Stripe webhook handler'ı yaz.",
            "Yeni bir fatura endpointi ekler misin?",
            "Ödeme servisini geliştirir misin?",
            "Yeni bir bildirim servisi geliştirebilir misin?",
            "Dışa aktarma özelliğini uygular mısın?",
            "Mevcut akışı özetle ve yeni bir fatura endpointi ekle.",
            "endpoint yaz",
            "servis ekle",
            "add endpoint",
            "middleware yaz",
        ]
        for idx, prompt in enumerate(positives):
            with self.subTest(idx=idx, prompt=prompt):
                out = pre_invocation.handle_pre_invocation(
                    {
                        "conversationId": f"w3-pos-{idx}",
                        "workspaces": [str(self.ws)],
                        "prompt": prompt,
                    }
                )
                msg = _hint_text(out)
                self.assertIn("`harness`", msg, f"Expected harness hint for {prompt!r}, got: {msg!r}")
                self.assertIn("skills/harness/SKILL.md", msg)
                self.assertIn("Tier 1", msg)
                self.assertIn("§3.B", msg)

    def test_ac5_zero_false_positives_on_readonly_pasted_reviews_trivial_config_paths_and_vibecoder(self) -> None:
        silent_negatives = [
            # Read-only & modal meta-questions
            "How do I implement a REST API endpoint in FastAPI?",
            "How can I build a REST endpoint in FastAPI?",
            "Where should I add a new API route?",
            "Explain how to build a notification service.",
            "Explain how to build a service and compare it with a worker.",
            "Why did we add this billing feature?",
            "What is a webhook handler?",
            "REST endpoint nasıl yazılır?",
            "Mikroservis mimarisi nedir, düz anlat.",
            "Review this PR that adds an invoice endpoint and summarize the risks.",
            # Trivial Tier-1 micro-edits (including one that matches harness regex before Tier-1 suppression)
            "Add a one-line endpoint for healthz.",
            "Fix the typo in the billing service comment.",
            "Rename the user endpoint variable label in settings.",
            "Küçük yazım hatasını düzelt: servis yorumu.",
            # Single-line config values, not endpoint/service/feature implementations
            "Add a feature flag to settings.py",
            "Add an endpoint URL to .env",
            "Add a service account to IAM",
            "Add a public API key to config.yaml",
            # File-path non-collision controls
            "Inspect src/endpoint/worker.py and check the return value.",
            "Open app/service/runner.py and summarize its exports.",
            "Inspect src/feature/handler.py around line 12.",
            # Pasted audit report (BM-09)
            (
                "Bu bulguları özetle:\n"
                "---\n"
                "### Findings\n"
                "| ID | Severity | Recommendation |\n"
                "| F-01 | HIGH | Implement a new billing endpoint and webhook service |\n"
                "> [MEDIUM] Add rate-limiting middleware and refactor auth.\n"
            ),
            # Pasted raw unified diff with single-space empty context line, '-' line, and '\ No newline'
            (
                "Bu diffi özetle ve riskleri belirt:\n"
                "diff --git a/api.py b/api.py\n"
                "--- a/api.py\n"
                "+++ b/api.py\n"
                "@@ -10,4 +10,4 @@\n"
                " # context line\n"
                " \n"
                "-# Add a legacy webhook service\n"
                "+# Implement a new billing endpoint and webhook service\n"
                "\\ No newline at end of file\n"
            ),
        ]
        for idx, prompt in enumerate(silent_negatives):
            with self.subTest(neg_idx=idx, prompt=prompt[:60]):
                out = pre_invocation.handle_pre_invocation(
                    {
                        "conversationId": f"w3-neg-{idx}",
                        "workspaces": [str(self.ws)],
                        "prompt": prompt,
                    }
                )
                self.assertEqual(_hint_text(out), "", f"Unexpected hint on {prompt!r}: {out}")

        # Pasted diff followed directly (hunk ended) or after blank line by a real user request STILL routes to harness
        diff_then_bullet = (
            "diff --git a/a.py b/a.py\n"
            "@@ -1,1 +1,1 @@\n"
            "-old\n"
            "+new\n"
            "- Implement a new REST API endpoint for invoices.\n"
        )
        out_dt_bullet = pre_invocation.handle_pre_invocation(
            {"conversationId": "w3-diff-then-bullet", "workspaces": [str(self.ws)], "prompt": diff_then_bullet}
        )
        self.assertIn("`harness`", _hint_text(out_dt_bullet))

        diff_then_blank = (
            "diff --git a/a.py b/a.py\n"
            "@@ -1,1 +1,1 @@\n"
            "+# noise\n"
            "\n"
            "Now build a background notification service.\n"
        )
        out_dt_blank = pre_invocation.handle_pre_invocation(
            {"conversationId": "w3-diff-then-blank", "workspaces": [str(self.ws)], "prompt": diff_then_blank}
        )
        self.assertIn("`harness`", _hint_text(out_dt_blank))

        # Negative boundary with vibecoder: both match -> implicit harness suppressed, explicit/heavy preserved
        out_vibe = pre_invocation.handle_pre_invocation(
            {
                "conversationId": "w3-vibe-boundary",
                "workspaces": [str(self.ws)],
                "prompt": "Build a new feature for my rapid prototype game.",
            }
        )
        vibe_msg = _hint_text(out_vibe)
        self.assertIn("`vibecoder`", vibe_msg)
        self.assertNotIn("`harness`", vibe_msg)

        out_vibe_explicit = pre_invocation.handle_pre_invocation(
            {
                "conversationId": "w3-vibe-explicit",
                "workspaces": [str(self.ws)],
                "prompt": "/harness build a rapid prototype",
            }
        )
        self.assertIn("`harness`", _hint_text(out_vibe_explicit))

        out_vibe_heavy = pre_invocation.handle_pre_invocation(
            {
                "conversationId": "w3-vibe-heavy",
                "workspaces": [str(self.ws)],
                "prompt": "Turn this interactive prototype into a multi-file backend API service and run verification gate.",
            }
        )
        self.assertIn("`harness`", _hint_text(out_vibe_heavy))

        # Explicit /harness slash command still fires even with read-only or trivial wording
        out_explicit = pre_invocation.handle_pre_invocation(
            {
                "conversationId": "w3-explicit-slash",
                "workspaces": [str(self.ws)],
                "prompt": "/harness fix the typo and verify everything",
            }
        )
        self.assertIn("`harness`", _hint_text(out_explicit))

    def test_ac5_common_two_arg_python_flags_and_custom_verify_script_suffixes(self) -> None:
        for cmd in (
            "python3 -W ig" + "nore -m pytest tests/",
            "python3 -X dev -m unittest discover -s tests",
            "python3 --check-hash-based-pycs always -m mypy src/",
            "./scripts/test_api.sh",
            "bash scripts/test-unit.py",
        ):
            with self.subTest(cmd=cmd):
                self.assertTrue(hook_common._invokes_compiler_or_test_runner(cmd), cmd)


class TestAdr0019W3ShellGuardBoundaries(unittest.TestCase):
    def _eval(self, cmd: str) -> dict:
        return agy_hooks.handle_pre_tool_use(
            {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}}
        )

    def test_ac5_readonly_quoted_strings_and_env_prefixed_non_guard_commands_allow(self) -> None:
        pg = "plumb-" + "guard"
        sn = "snap" + "shot"
        ul = "un" + "lock"
        ini = "in" + "it"
        bt = chr(96)
        allowed_cmds = [
            f'grep -n "{pg} test-boundary {sn}" docs/adr/0019*.md',
            f"grep -rn '{pg} {ul}' README.md",
            f'rg -n "{pg} {ini}" guard/',
            f'echo "Run \\{bt}{pg} test-boundary {sn}\\{bt}"',
            f'echo "Run \\\\\\{bt}{pg} test-boundary {sn}\\\\\\{bt}"',
            f"echo '{bt}{pg} {ul}{bt}'",
            f'git commit -m "docs: explain\nguard.py {ul}\npython3 guard.py {ini}"',
            f'git commit -m "docs: cr\rguard.py {ul}"',
            'git commit -m "docs: mention\npython3 install.py"',
            f'python3 -c \'msg = "line1\\nguard.py {ul}"\nprint(msg)\'',
            f'PLUMB_GUARD_STATE_DIR=/tmp/x grep -n "{pg}" README.md',
            "XDG_STATE_HOME=/tmp/x git diff -- guard.py",
            f"export XDG_STATE_HOME=/tmp/x; grep -n '{pg}' README.md",
            # Direct && / () boundary immediately before subcommand word (no intervening echo)
            f"{pg} test-boundary --help && {sn}",
            f"{pg} test-boundary --dir=x&& {sn}",
            f"({pg} --help) && {ul}",
            f"{pg} porter --help && stage",
            f"{pg} test-boundary verify --mode tdd --base-ref HEAD",
            f'{pg} request-{ul} --reason "need {sn} and {ini}"',
        ]
        for cmd in allowed_cmds:
            with self.subTest(allowed=cmd):
                res = self._eval(cmd)
                self.assertEqual(res.get("decision"), "allow", (cmd, res))

    def test_ac5_real_guard_admin_evasions_and_linear_redos_immunity(self) -> None:
        pg = "plumb-" + "guard"
        sn = "snap" + "shot"
        ul = "un" + "lock"
        ini = "in" + "it"
        bt = chr(96)
        denied_cmds = [
            f"{pg} {ul}",
            f"{pg} test-boundary {sn}",
            f"{pg} test-boundary --output /tmp/forged.json {sn}",
            f"{pg} {ini}",
            "python3 guard.py rebaseline",
            f"echo hi && {pg} {ul}",
            f'"{pg}" "{ul}"',
            f"echo hi\n{pg} {ini}",
            f"sh -c 'echo hi\n{pg} {ul}'",
            f'echo "Run {bt}{pg} {ul}{bt}"',
            f'echo "Run \\\\{bt}{pg} {ul}{bt}"',
            # Security-boundary-verifier CRITICAL/HIGH regression pins:
            f'echo {bt}echo "\\{bt}{pg} {ul}\\{bt}"{bt}',
            f'echo "a\' {bt}{pg} {ul}{bt} \'b"',
            f"echo \\'\npython3 guard.py {ul}\necho \\'",
            f': <<EOF\n"\nEOF\npython3 guard.py {ul}\n: <<EOF\n"\nEOF',
            f'PLUMB_GUARD_STATE_DIR="/tmp/my state" {pg} status',
            f'PLUMB_GUARD_STATE_DIR="" {pg} status',
            f'PLUMB_GUARD_STATE_DIR=/tmp/x FOO="a b" {pg} status',
            f"export -- PLUMB_GUARD_STATE_DIR=/tmp/x; {pg} status",
            f"export PLUMB_GUARD_STATE_DIR=/tmp/x\ntrue\n{pg} status",
            f"export PLUMB_GUARD_STATE_DIR=/tmp/x && python3 guard.py verify",
            f"env PLUMB_GUARD_STATE_DIR=/tmp/x timeout 5 {pg} status",
            f'{pg} --registry "/tmp/my reg.json" {ul}',
            f'{pg} test-boundary --dir "/tmp/my repo" {sn}',
            f'{pg} test-boundary --dir="/tmp/my repo" {sn}',
            f'{pg} test-boundary verify "--authorize=tests/my test.py"',
        ]
        for cmd in denied_cmds:
            with self.subTest(denied=cmd):
                res = self._eval(cmd)
                self.assertEqual(res.get("decision"), "deny", (cmd, res))

        # ReDoS immunity: repeated short flags must evaluate in linear time (<< 200ms)
        for stress in (
            pg + " " + sn + " -a" * 45 + " list",
            pg + " -a" * 45 + " status",
            pg + " -a" * 25 + " " + sn + " -a" * 25 + " list",
        ):
            t0 = time.perf_counter()
            res_stress = self._eval(stress)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            self.assertEqual(res_stress.get("decision"), "allow")
            self.assertLess(dt_ms, 200.0, f"Possible ReDoS ({dt_ms:.1f}ms) on {stress!r}")


class TestAdr0019W3PorterPortableGate(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="adr0019_w3_porter_")
        self.tmp = Path(self._td.name).resolve()

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_ac5_porter_emits_opt_in_pre_push_and_ci_verification_snippets_and_executes_cleanly(self) -> None:
        manifest = ManifestEngine(REPO_ROOT).build_manifest(deterministic=True)
        index_files = {
            "claude": "CLAUDE.md",
            "cursor": ".cursor/rules/99-harness-index.mdc",
            "universal": "AGENTS.md",
            "aider": "CONVENTIONS.md",
            "generic": "RULES.md",
        }
        for target, emitter in EMITTERS.items():
            with self.subTest(target=target):
                out = self.tmp / f"export_{target}"
                emitter.emit(manifest, out)
                self.assertEqual(list(out.rglob("hooks.json")), [])
                self.assertFalse((out / ".git").exists())
                raw_bytes = (out / index_files[target]).read_bytes()
                self.assertNotIn(b"\r\n", raw_bytes)
                text = raw_bytes.decode("utf-8")
                self.assertIn("Optional Portable Verification Gate (Git `pre-push` / CI)", text)
                self.assertIn("plumb-guard test-boundary verify --mode tdd --base-ref", text)
                self.assertIn("plumb-guard verify-invariants --diff --mode tdd --base-ref", text)
                self.assertIn("plumb-guard test-boundary ledger-status --dir .", text)

        m_hook = re.search(r"### Git `pre-push` hook[^\n]*\n\n```sh\n(.*?)\n```", PORTABLE_VERIFICATION_GATE_SNIPPET, re.DOTALL)
        m_ci = re.search(r"### CI step[^\n]*\n\n```sh\n(.*?)\n```", PORTABLE_VERIFICATION_GATE_SNIPPET, re.DOTALL)
        self.assertIsNotNone(m_hook)
        self.assertIsNotNone(m_ci)
        assert m_hook is not None and m_ci is not None
        hook_script = m_hook.group(1) + "\n"
        ci_script = m_ci.group(1) + "\n"

        if os.name != "nt" and shutil.which("sh"):
            hook_path = self.tmp / "pre-push.sh"
            ci_path = self.tmp / "ci-step.sh"
            hook_path.write_text(hook_script, encoding="utf-8")
            ci_path.write_text(ci_script, encoding="utf-8")
            hook_path.chmod(0o755)
            ci_path.chmod(0o755)
            for script_p in (hook_path, ci_path):
                chk = subprocess.run(["sh", "-n", str(script_p)], capture_output=True, text=True, check=False)
                self.assertEqual(chk.returncode, 0, (script_p, chk.stderr))

            repo = self.tmp / "demo_repo"
            repo.mkdir()
            for git_args in (
                ["init"],
                ["config", "user.email", "t@example.com"],
                ["config", "user.name", "Tester"],
            ):
                subprocess.run(["git", "-C", str(repo), *git_args], check=True, capture_output=True)
            (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "app.py"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "c1"], check=True, capture_output=True)

            stub_bin = self.tmp / "bin"
            stub_bin.mkdir()
            log_file = self.tmp / "calls.log"
            stub = stub_bin / "plumb-guard"
            stub.write_text(
                f"#!/usr/bin/env sh\n"
                f"echo \"$*\" >> {json.dumps(str(log_file))}\n"
                f"if [ \"${{STUB_FAIL_ON:-}}\" = \"$1\" ]; then exit 1; fi\n"
                f"exit 0\n",
                encoding="utf-8",
            )
            stub.chmod(stat.S_IRWXU)
            base_env = {k: v for k, v in os.environ.items() if k not in ("PLUMBWORK_BASE_REF", "GITHUB_BASE_REF", "STUB_FAIL_ON")}
            env_stub = {**base_env, "PATH": f"{stub_bin}:{base_env.get('PATH', '')}"}

            # 1. Single-commit repo runs full invariant scan (never skips silently!)
            r_single = subprocess.run(["sh", str(hook_path)], cwd=str(repo), env=env_stub, capture_output=True, text=True, check=False)
            self.assertEqual(r_single.returncode, 0, r_single.stderr)
            self.assertEqual(log_file.read_text(encoding="utf-8").splitlines(), ["verify-invariants --all"])

            # 2. Second commit + verify/ledger.tsv without origin/main falls back to HEAD~1 with stderr warning & --mode tdd
            log_file.write_text("", encoding="utf-8")
            (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
            (repo / "verify").mkdir()
            (repo / "verify" / "ledger.tsv").write_text("id\tkind\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "c2"], check=True, capture_output=True)
            r_two = subprocess.run(["sh", str(hook_path)], cwd=str(repo), env=env_stub, capture_output=True, text=True, check=False)
            self.assertEqual(r_two.returncode, 0, r_two.stderr)
            self.assertIn("falling back to HEAD~1", r_two.stderr)
            self.assertEqual(
                log_file.read_text(encoding="utf-8").splitlines(),
                [
                    "test-boundary verify --mode tdd --base-ref HEAD~1",
                    "verify-invariants --diff --mode tdd --base-ref HEAD~1",
                    "test-boundary ledger-status --dir .",
                ],
            )

            # 3. With origin/main ref present, uses origin/main; explicit PLUMBWORK_BASE_REF overrides cleanly
            c1_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD~1"], text=True).strip()
            subprocess.run(["git", "-C", str(repo), "update-ref", "refs/remotes/origin/main", c1_sha], check=True)
            log_file.write_text("", encoding="utf-8")
            r_orig = subprocess.run(["sh", str(hook_path)], cwd=str(repo), env=env_stub, capture_output=True, text=True, check=False)
            self.assertEqual(r_orig.returncode, 0, r_orig.stderr)
            self.assertEqual(
                log_file.read_text(encoding="utf-8").splitlines()[0],
                "test-boundary verify --mode tdd --base-ref origin/main",
            )

            # 4. Fail-closed PLUMBWORK_BASE_REF controls: HEAD, leading hyphen, missing ref, and set -eu abort
            for bad_ref in ("HEAD", "@", "--show-toplevel", "refs/heads/does-not-exist"):
                with self.subTest(bad_ref=bad_ref):
                    r_bad = subprocess.run(
                        ["sh", str(hook_path)],
                        cwd=str(repo),
                        env={**env_stub, "PLUMBWORK_BASE_REF": bad_ref},
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(r_bad.returncode, 0, (bad_ref, r_bad.stdout, r_bad.stderr))

            log_file.write_text("", encoding="utf-8")
            r_abort = subprocess.run(
                ["sh", str(hook_path)],
                cwd=str(repo),
                env={**env_stub, "STUB_FAIL_ON": "test-boundary"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_abort.returncode, 1)
            self.assertEqual(len(log_file.read_text(encoding="utf-8").splitlines()), 1)

            # 5. CI snippet execution: default origin/main, GITHUB_BASE_REF override, and set -eu fail-closed abort
            log_file.write_text("", encoding="utf-8")
            r_ci_def = subprocess.run(["sh", str(ci_path)], cwd=str(repo), env=env_stub, capture_output=True, text=True, check=False)
            self.assertEqual(r_ci_def.returncode, 0, r_ci_def.stderr)
            self.assertEqual(
                log_file.read_text(encoding="utf-8").splitlines(),
                [
                    "test-boundary verify --mode tdd --base-ref origin/main",
                    "verify-invariants --diff --mode tdd --base-ref origin/main",
                    "test-boundary ledger-status --dir . --allow-missing",
                ],
            )

            log_file.write_text("", encoding="utf-8")
            r_ci_gh = subprocess.run(
                ["sh", str(ci_path)],
                cwd=str(repo),
                env={**env_stub, "GITHUB_BASE_REF": "release"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_ci_gh.returncode, 0, r_ci_gh.stderr)
            self.assertEqual(
                log_file.read_text(encoding="utf-8").splitlines()[0],
                "test-boundary verify --mode tdd --base-ref origin/release",
            )

            log_file.write_text("", encoding="utf-8")
            r_ci_fail = subprocess.run(
                ["sh", str(ci_path)],
                cwd=str(repo),
                env={**env_stub, "STUB_FAIL_ON": "test-boundary"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_ci_fail.returncode, 1)
            self.assertEqual(len(log_file.read_text(encoding="utf-8").splitlines()), 1)

            # 6. Missing plumb-guard fails closed with exit 1
            empty_bin = self.tmp / "empty_bin"
            empty_bin.mkdir()
            r_missing = subprocess.run(["/bin/sh", str(hook_path)], cwd=str(repo), env={"PATH": str(empty_bin)}, capture_output=True, text=True, check=False)
            self.assertEqual(r_missing.returncode, 1)
            self.assertIn("missing from PATH", r_missing.stderr)


class TestAdr0019W3BenchmarkRigorAndBm02Oracle(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="adr0019_w3_bench_")
        self.root = Path(self._td.name).resolve()

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_ac6_exact_binomial_power_and_overflow_safe_sign_test_math(self) -> None:
        # Hand-verified exact binomial power values at alpha = 0.05 (two-sided, ON > OFF)
        self.assertEqual(bench.exact_sign_test_power(0, true_p=0.80), {"n": 0, "true_p": 0.8, "alpha": 0.05, "min_wins": None, "power": 0.0})
        self.assertEqual(bench.exact_sign_test_power(5, true_p=0.80), {"n": 5, "true_p": 0.8, "alpha": 0.05, "min_wins": None, "power": 0.0})
        self.assertEqual(bench.exact_sign_test_power(6, true_p=0.70)["min_wins"], 6)
        self.assertAlmostEqual(bench.exact_sign_test_power(6, true_p=0.70)["power"], 0.1176, places=4)
        self.assertEqual(bench.exact_sign_test_power(10, true_p=0.70)["min_wins"], 9)
        self.assertAlmostEqual(bench.exact_sign_test_power(10, true_p=0.70)["power"], 0.1493, places=4)
        self.assertAlmostEqual(bench.exact_sign_test_power(10, true_p=0.80)["power"], 0.3758, places=4)
        self.assertEqual(bench.exact_sign_test_power(20, true_p=0.80)["min_wins"], 15)
        self.assertAlmostEqual(bench.exact_sign_test_power(20, true_p=0.80)["power"], 0.8042, places=4)
        self.assertEqual(bench.exact_sign_test_power(30, true_p=0.75)["min_wins"], 21)
        self.assertAlmostEqual(bench.exact_sign_test_power(30, true_p=0.75)["power"], 0.8034, places=4)
        self.assertAlmostEqual(bench.exact_sign_test_power(30, true_p=0.80)["power"], 0.9389, places=4)
        self.assertEqual(bench.exact_sign_test_power(20, true_p=0.0)["power"], 0.0)
        self.assertEqual(bench.exact_sign_test_power(20, true_p=1.0)["power"], 1.0)

        # Overflow-safe for n >= 1024 (no OverflowError!)
        self.assertAlmostEqual(bench.exact_two_sided_sign_test(512, 1024), 1.0, places=4)
        self.assertLess(bench.exact_two_sided_sign_test(600, 1024), 1e-6)
        pw_big = bench.exact_sign_test_power(1024, true_p=0.75)
        self.assertEqual(pw_big["power"], 1.0)
        self.assertIsNotNone(pw_big["min_wins"])

        for bad_kwargs in (
            {"n": -1},
            {"n": True},
            {"n": 10, "true_p": 1.2},
            {"n": 10, "true_p": 10**400},
            {"n": 10, "true_p": float("nan")},
            {"n": 10, "true_p": True},
            {"n": 10, "alpha": 0.0},
            {"n": 10, "alpha": False},
        ):
            with self.assertRaises(ValueError):
                bench.exact_sign_test_power(**bad_kwargs)  # type: ignore[arg-type]

        for bad_pair in ((-1, 10), (11, 10), (True, 10), (1, -1)):
            with self.assertRaises(ValueError):
                bench.exact_two_sided_sign_test(*bad_pair)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                bench.wilson_95_interval(*bad_pair)  # type: ignore[arg-type]

    def test_ac6_paired_effect_size_skewed_hl_float_stability_overflow_and_large_n(self) -> None:
        # Skewed [1, 2, 10]: Walsh averages = [1, 1.5, 2, 5.5, 6, 10] -> median = 3.75 (distinct from mean=4.3333 & median=2.0)
        s_skew = bench.paired_effect_size_stats([1.0, 2.0, 10.0])
        self.assertAlmostEqual(s_skew["mean_delta"], 4.3333, places=4)
        self.assertEqual(s_skew["median_delta"], 2.0)
        self.assertEqual(s_skew["hodges_lehmann"], 3.75)
        self.assertEqual(s_skew["rank_biserial_r"], 1.0)

        # Midrank tie test: [-3, -1, +1] -> (1.5 - 4.5) / 6.0 = -0.5
        s_tie = bench.paired_effect_size_stats([-3.0, -1.0, 1.0])
        self.assertEqual(s_tie["rank_biserial_r"], -0.5)

        # Floating-point precision stability: 8.3 - 8.1 vs 8.4 - 8.2 must NOT explode cohens_dz or break ties
        s_fp_const = bench.paired_effect_size_stats([8.3 - 8.1, 8.4 - 8.2])
        self.assertIsNone(s_fp_const["cohens_dz"])
        s_fp_tie = bench.paired_effect_size_stats([8.3 - 8.1, 8.2 - 8.4])
        self.assertEqual(s_fp_tie["rank_biserial_r"], 0.0)

        # Extreme finite floats do not overflow mean or Walsh averages to inf
        s_ext_zero = bench.paired_effect_size_stats([1e308, 1e308, -1e308, -1e308])
        self.assertEqual(s_ext_zero["mean_delta"], 0.0)
        s_ext_hi = bench.paired_effect_size_stats([1e308, 9.99999999999999e307])
        self.assertIsNotNone(s_ext_hi["mean_delta"])
        self.assertIsNotNone(s_ext_hi["hodges_lehmann"])

        # n == 1, n == 251 (honest None for hodges_lehmann), all-zero, empty
        s_one = bench.paired_effect_size_stats([3.0])
        self.assertIsNone(s_one["cohens_dz"])
        self.assertEqual(s_one["hodges_lehmann"], 3.0)
        s_big = bench.paired_effect_size_stats([0.0] * 130 + [10.0] * 121)
        self.assertIsNone(s_big["hodges_lehmann"])
        self.assertEqual(s_big["median_delta"], 0.0)
        self.assertIsNone(bench.paired_effect_size_stats([0.0, 0.0])["rank_biserial_r"])
        self.assertIsNone(bench.paired_effect_size_stats([])["mean_delta"])

        for bad_seq in ([True], [float("nan")], [float("inf")], [10**400]):
            with self.assertRaises(ValueError):
                bench.paired_effect_size_stats(bad_seq)  # type: ignore[arg-type]

    def test_ac6_ledger_multi_repo_stratification_effect_sizes_and_validation(self) -> None:
        # 20-pair multi-repo ledger across 2 distinct repos + 1 zero-token repo
        rows = []
        for t in range(1, 11):
            base_a = {
                "task_id": f"BM-{t:02d}", "tier": 3 if t == 10 else 2, "repo": "repo-alpha",
                "base_sha": f"aaa{t:02d}", "model": "Gemini 4 Neon (XHigh)", "rule9_intact": 1,
                "stop_gate_strikes": 0, "wall_clock_sec": 80 + t,
            }
            rows.append({**base_a, "condition": "OFF", "acceptance_pass": 0 if t <= 8 else 1, "auditor_confirmed_defects": 2, "user_corrections": 1, "total_tokens": 20000, "rubric_score": 6.0})
            rows.append({**base_a, "condition": "ON", "acceptance_pass": 1, "auditor_confirmed_defects": 0, "user_corrections": 0, "total_tokens": 22000, "rubric_score": 8.5})
            base_b = {
                "task_id": f"BM-{t:02d}", "tier": 3 if t == 10 else 2, "repo": "repo-beta",
                "base_sha": f"bbb{t:02d}", "model": "Gemini 4 Neon (XHigh)", "rule9_intact": 1,
                "stop_gate_strikes": 0, "wall_clock_sec": 90 + t,
            }
            rows.append({**base_b, "condition": "OFF", "acceptance_pass": 0 if t <= 4 else 1, "auditor_confirmed_defects": 1 if t <= 6 else 0, "user_corrections": 0, "total_tokens": 10000, "rubric_score": 7.0})
            rows.append({**base_b, "condition": "ON", "acceptance_pass": 1, "auditor_confirmed_defects": 0, "user_corrections": 0, "total_tokens": 12000, "rubric_score": 9.0})
        jsonl = self.root / "multi_repo.jsonl"
        jsonl.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

        lr = bench.score_ledger(jsonl)
        self.assertTrue(lr["ok"], lr)
        self.assertEqual(lr["pairs"], 20)
        self.assertEqual(lr["distinct_repos"], 2)
        self.assertEqual(lr["by_repo"]["repo-alpha"], {
            "pairs": 10, "off_acceptance_pass": 2, "on_acceptance_pass": 10,
            "off_defects": 20, "on_defects": 0, "median_token_delta_pct": 10.0,
        })
        self.assertEqual(lr["by_repo"]["repo-beta"], {
            "pairs": 10, "off_acceptance_pass": 6, "on_acceptance_pass": 10,
            "off_defects": 6, "on_defects": 0, "median_token_delta_pct": 20.0,
        })
        self.assertFalse(lr["power_guidance"]["underpowered"])
        self.assertAlmostEqual(lr["power_guidance"]["power_at_80pct"], 0.8042, places=4)
        for key in ("acceptance_pass", "rule9_intact", "auditor_confirmed_defects", "user_corrections", "wall_clock_sec", "total_tokens", "rubric_score"):
            self.assertIn(key, lr["effect_sizes"])
        self.assertAlmostEqual(lr["effect_sizes"]["auditor_confirmed_defects"]["mean_delta"], -1.3, places=4)
        self.assertEqual(lr["effect_sizes"]["rubric_score"]["rank_biserial_r"], 1.0)

        # CLI main() text output on multi-repo ledger
        buf_led = io.StringIO()
        with contextlib.redirect_stdout(buf_led):
            rc_led = bench.main(["score", "--ledger", str(jsonl)])
        self.assertEqual(rc_led, 0)
        led_txt = buf_led.getvalue()
        self.assertIn("repos=2", led_txt)
        self.assertIn("power@75%=", led_txt)
        self.assertIn("Paired defect delta", led_txt)

        # Omitted rubric_score omits key cleanly; one-sided rubric_score & huge 10**309 ints raise IntegrityError
        no_rubric_rows = [{k: v for k, v in r.items() if k != "rubric_score"} for r in rows[:2]]
        p_no_rub = self.root / "no_rubric.jsonl"
        p_no_rub.write_text("\n".join(json.dumps(r) for r in no_rubric_rows) + "\n", encoding="utf-8")
        self.assertNotIn("rubric_score", bench.score_ledger(p_no_rub)["effect_sizes"])

        for label, bad_pair in (
            ("one_sided_rubric", [rows[0], no_rubric_rows[1]]),
            ("rubric_over_100", [{**rows[0], "rubric_score": 105.0}, rows[1]]),
            ("huge_tokens", [{**rows[0], "total_tokens": 10**309}, rows[1]]),
            ("huge_defects", [{**rows[0], "auditor_confirmed_defects": 10**309}, rows[1]]),
        ):
            with self.subTest(bad_ledger=label):
                bp = self.root / f"{label}.jsonl"
                bp.write_text("\n".join(json.dumps(r) for r in bad_pair) + "\n", encoding="utf-8")
                with self.assertRaises(bench.IntegrityError):
                    bench.score_ledger(bp)

        # Extreme token ratio (1e-308 -> 1e308) stays RFC-8259 JSON safe (delta_pct=None, no Infinity)
        ext_p = self.root / "ext_tok.jsonl"
        ext_p.write_text(
            json.dumps({**no_rubric_rows[0], "total_tokens": 1e-308}) + "\n"
            + json.dumps({**no_rubric_rows[1], "total_tokens": 1e308}) + "\n",
            encoding="utf-8",
        )
        lr_ext = bench.score_ledger(ext_p)
        self.assertIsNone(lr_ext["tier12_token_delta_pct"])
        self.assertIsNone(lr_ext["by_repo"]["repo-alpha"]["median_token_delta_pct"])
        self.assertFalse(lr_ext["ok"])
        json.dumps(lr_ext, allow_nan=False)

    def test_ac6_campaign_mixed_outcomes_ordinal_scales_tamper_schema_and_cli_main(self) -> None:
        # 1. Mixed campaign: 3 ON, 1 OFF, 2 ties, 1 order_flip -> win_rate=0.75, net_adv=0.5, cliffs_delta=0.3333
        camp = self.root / "camp_mix"
        bench.init_campaign(camp, seed=19, protocol_path=REPO_ROOT / "docs" / "benchmark-protocol.md", builder_model="Gemini 4 Neon (XHigh)")
        for idx in range(1, 8):
            off_f = self.root / f"off_{idx}.diff"
            on_f = self.root / f"on_{idx}.diff"
            off_f.write_text(f"-a\n+b{idx}\n", encoding="utf-8")
            on_f.write_text(f"-a\n+c{idx}\n", encoding="utf-8")
            res = bench.pair_task(camp, task_id=f"BM-0{idx}", off_src=off_f, on_src=on_f)
            if idx == 1:
                ask_text = (Path(res["o1_dir"]) / "ask.md").read_text(encoding="utf-8")
                self.assertIn("score_A", ask_text)
                self.assertIn("score_B", ask_text)

        key_obj = json.loads((camp / ".private" / "key.json").read_text(encoding="utf-8"))
        # BM-01..03: ON wins (BM-01 asymmetric o1=+4.0, o2=+2.0 -> avg +3.0; BM-02 invalid >10; BM-03 one-sided o1 only)
        # BM-04: OFF win; BM-05..06: ties; BM-07: order flip
        for idx in range(1, 8):
            tid = f"BM-0{idx}"
            entry = key_obj["pairs"][tid]
            for order in ("o1", "o2"):
                on_slot = "A" if entry[order]["A"] == "ON" else "B"
                off_slot = "B" if on_slot == "A" else "A"
                sa = sb = None
                if idx == 1:
                    delta = 4.0 if order == "o1" else 2.0
                    sa, sb = (5.0 + delta, 5.0) if on_slot == "A" else (5.0, 5.0 + delta)
                    winner = on_slot
                elif idx == 2:
                    winner = on_slot
                    sa, sb = (11.0, 5.0) if order == "o1" else (10**309, None)  # >10 on o1; huge int & missing score_B on o2
                elif idx == 3:
                    winner = on_slot
                    if order == "o1":
                        sa, sb = (8.0, 6.0)  # o2 omits scores -> one-sided caution!
                elif idx == 4:
                    winner = off_slot
                    sa, sb = (4.0, 7.0) if on_slot == "A" else (7.0, 4.0)
                elif idx in (5, 6):
                    winner = "tie"
                else:
                    winner = on_slot if order == "o1" else off_slot
                _write_verdict(
                    camp / "judge" / f"pair-{tid}-{order}",
                    winner=winner,
                    sealed=entry[f"sealed_{order}"],
                    judge_model="Claude Opus 5.5 (High)",
                    score_a=sa,
                    score_b=sb,
                )

        cr = bench.score_campaign(camp, require_cross_model=True)
        self.assertTrue(cr["ok"], cr)
        self.assertEqual(cr["on_wins"], 3)
        self.assertEqual(cr["off_wins"], 1)
        self.assertEqual(cr["ties"], 2)
        self.assertEqual(cr["order_flips"], 1)
        self.assertEqual(cr["effect_sizes"]["win_rate"], 0.75)
        self.assertEqual(cr["effect_sizes"]["net_win_advantage"], 0.5)
        self.assertAlmostEqual(cr["effect_sizes"]["cliffs_delta_incl_ties"], 0.3333, places=4)
        bm1_task = next(t for t in cr["tasks"] if t["task_id"] == "BM-01")
        bm2_task = next(t for t in cr["tasks"] if t["task_id"] == "BM-02")
        bm3_task = next(t for t in cr["tasks"] if t["task_id"] == "BM-03")
        self.assertEqual(bm1_task["ordinal_delta"], 3.0)
        self.assertIsNone(bm2_task["ordinal_delta"])
        self.assertIsNone(bm3_task["ordinal_delta"])
        self.assertEqual(cr["effect_sizes"]["ordinal_score_delta"]["n"], 2)  # BM-01 (+3.0) and BM-04 (-3.0)
        self.assertTrue(any("low statistical power" in c for c in cr["cautions"]), cr["cautions"])
        self.assertTrue(any("invalid or one-sided optional score_A/score_B" in c for c in cr["cautions"]), cr["cautions"])

        # CLI main() text output on both ledger & campaign (valid + tampered-seal schema parity!)
        buf_cli = io.StringIO()
        with contextlib.redirect_stdout(buf_cli):
            rc_camp = bench.main(["score", "--campaign", str(camp)])
        self.assertEqual(rc_camp, 0)
        out_txt = buf_cli.getvalue()
        self.assertIn("net_adv=0.5", out_txt)
        self.assertIn("power@75%=", out_txt)
        self.assertIn("[CAUTION]", out_txt)

        # Tampered seal returns 4-key effect_sizes dict (never None) and CLI main() does not crash
        (camp / ".private" / "key.seal").write_text("0" * 64 + "\n", encoding="utf-8")
        cr_tamper = bench.score_campaign(camp)
        self.assertFalse(cr_tamper["ok"])
        self.assertEqual(
            cr_tamper["effect_sizes"],
            {"win_rate": None, "net_win_advantage": None, "cliffs_delta_incl_ties": None, "ordinal_score_delta": None},
        )
        self.assertEqual(cr_tamper["statistical_power"]["n"], 0)
        buf_tamp = io.StringIO()
        with contextlib.redirect_stdout(buf_tamp):
            rc_tamp = bench.main(["score", "--campaign", str(camp)])
        self.assertEqual(rc_tamp, 1)
        self.assertIn("verdict=not shown", buf_tamp.getvalue())

        # 2. All-tie (decisive=0) scoreless campaign + 20-pair well-powered campaign
        camp_tie = self.root / "camp_tie"
        bench.init_campaign(camp_tie, seed=3, builder_model="Gemini 4 Neon")
        off_t = self.root / "t_off.diff"
        on_t = self.root / "t_on.diff"
        off_t.write_text("a\n", encoding="utf-8")
        on_t.write_text("b\n", encoding="utf-8")
        p_t = bench.pair_task(camp_tie, task_id="BM-01", off_src=off_t, on_src=on_t)
        _write_verdict(Path(p_t["o1_dir"]), winner="tie", sealed=p_t["sealed_o1"], judge_model="Claude Opus 5.5")
        _write_verdict(Path(p_t["o2_dir"]), winner="tie", sealed=p_t["sealed_o2"], judge_model="Claude Opus 5.5")
        cr_tie = bench.score_campaign(camp_tie)
        self.assertIsNone(cr_tie["effect_sizes"]["win_rate"])
        self.assertIsNone(cr_tie["effect_sizes"]["net_win_advantage"])
        self.assertEqual(cr_tie["effect_sizes"]["cliffs_delta_incl_ties"], 0.0)
        self.assertIsNone(cr_tie["effect_sizes"]["ordinal_score_delta"])
        self.assertFalse(any("low statistical power" in c for c in cr_tie["cautions"]))

        # Corrupt order_map {"A": "ON", "B": "ON"} fails closed even on winner == "tie"
        tie_key_p = camp_tie / ".private" / "key.json"
        tie_audit_key = (camp_tie / ".private" / "audit.key").read_text(encoding="utf-8").strip()
        tie_key = json.loads(tie_key_p.read_text(encoding="utf-8"))
        tie_key["pairs"]["BM-01"]["o1"] = {"A": "ON", "B": "ON"}
        bad_canon = bench._canonical_json(tie_key) + "\n"
        tie_key_p.write_text(bad_canon, encoding="utf-8")
        (camp_tie / ".private" / "key.seal").write_text(
            bench._hmac_hex(tie_audit_key, bad_canon.encode("utf-8")) + "\n", encoding="utf-8"
        )
        with self.assertRaises(bench.IntegrityError):
            bench.score_campaign(camp_tie)

        # Well-powered 20-pair campaign has underpowered=False and zero low-power caution
        camp_20 = self.root / "camp_20"
        bench.init_campaign(camp_20, seed=5, builder_model="Gemini 4 Neon")
        for idx in range(1, 21):
            res20 = bench.pair_task(camp_20, task_id=f"BM-{idx:02d}", off_src=off_t, on_src=on_t)
            k20 = json.loads((camp_20 / ".private" / "key.json").read_text(encoding="utf-8"))["pairs"][f"BM-{idx:02d}"]
            for order in ("o1", "o2"):
                on_slot = "A" if k20[order]["A"] == "ON" else "B"
                _write_verdict(Path(res20[f"{order}_dir"]), winner=on_slot, sealed=res20[f"sealed_{order}"], judge_model="Claude Opus 5.5")
        cr_20 = bench.score_campaign(camp_20, require_cross_model=True)
        self.assertEqual(cr_20["verdict"], "ahead")
        self.assertFalse(cr_20["statistical_power"]["underpowered"])
        self.assertEqual(cr_20["cautions"], [])

    def test_ac6_benchmark_protocol_bm02_independent_oracle_and_power_guidance(self) -> None:
        text = (REPO_ROOT / "docs" / "benchmark-protocol.md").read_text(encoding="utf-8")
        bm02_line = next((ln for ln in text.splitlines() if ln.startswith("| `BM-02`")), "")
        self.assertTrue(bm02_line, "Missing BM-02 row in docs/benchmark-protocol.md")
        self.assertIn("check_ui_matrix.py", bm02_line)
        self.assertIn("--fail-on weak", bm02_line)
        self.assertIn("functional DOM", bm02_line)
        self.assertIn("blinded", bm02_line.lower())
        self.assertIn("Secondary telemetry only", bm02_line)
        self.assertIn("ui-slop", bm02_line)

        for marker in (
            "NOT YET EXECUTED",
            "`3` to `5` independent external repositories",
            "14.9%",
            "37.6%",
            "80.4%",
            "80.3%",
            "Hodges-Lehmann",
            "Cohen's `d_z`",
            "rank-biserial",
            "by_repo",
        ):
            self.assertIn(marker, text, f"Missing expected marker {marker!r} in docs/benchmark-protocol.md")

    def test_ac5_ac6_facade_budget_and_25_subcommand_cli_freeze_preserved(self) -> None:
        facade_bytes = (REPO_ROOT / "guard" / "agy_hooks.py").read_bytes()
        facade_lines = facade_bytes.decode("utf-8").splitlines()
        self.assertLessEqual(len(facade_bytes), 32_768)
        self.assertLessEqual(max(len(ln) for ln in facade_lines), 160)

        parser = guard_cli.build_parser()
        subparsers_action = next(a for a in parser._actions if hasattr(a, "choices") and isinstance(a.choices, dict))
        public_cmds = set(subparsers_action.choices) - {"lease-tick"}
        self.assertEqual(len(public_cmds), 25, sorted(public_cmds))


if __name__ == "__main__":
    unittest.main()
