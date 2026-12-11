"""
Hermetic regression and contract tests for ADR-0022:
  - AC-1: Mechanical `plumb-guard code-map audit-bundle` (unified diff, unborn HEAD, branch base-ref,
          secret/binary/oversized/vendor/symlink untracked handling, staged secret diff redaction,
          AST caller & candidate test discovery, diff-profile classification, JSON/Markdown parity,
          atomic symlink-safe `--out`, and 25-subcommand / `guard/__init__.py` / `agy_hooks.py` freezes).
  - AC-2: `spec-consistency-auditor` consolidation (`10 -> 9` agents), MIT attribution preservation,
          Porter redundancy awareness, and fail-closed upgrade pruning preserving custom user agents.
  - AC-3: Option A severity-tiered finding policy across all `7` auditors and `multi-agent-orchestration.md`.
  - AC-4: Selective Tier-3 diff-profile dispatch matrix, `silent-failure-hunter` vs
          `security-boundary-verifier` boundary, and `PreInvocation`/`PreToolUse` hook alignment.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
for _p in (str(TESTS_DIR), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import hermetic  # noqa: E402, F401 — isolates HOME / XDG_* / ANTIGRAVITY_CONFIG_DIR before repo imports

from guard import agy_hooks  # noqa: E402
from guard.cli import build_parser as build_guard_parser, main as guard_main  # noqa: E402
from guard.environment import (  # noqa: E402
    RETIRED_AGENT_FILES,
    can_retire_legacy_harness_agent_file,
)
from porter.analyzer import SuitabilityAnalyzer  # noqa: E402
from porter.frontmatter import parse_frontmatter  # noqa: E402
from scripts import code_map  # noqa: E402


SEVEN_AUDITORS = (
    "contract-change-auditor",
    "meta-auditor",
    "security-boundary-verifier",
    "silent-failure-hunter",
    "simplicity-auditor",
    "spec-consistency-auditor",
    "test-adequacy-auditor",
)


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env.update({
        "GIT_AUTHOR_NAME": "Test Author",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test Author",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    })
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.name", "Test Author")
    _git(repo, "config", "user.email", "test@example.com")


class TestCodeMapAuditBundle(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="plumb_adr0022_bundle_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_normal_diff_callers_deleted_symbols_candidate_tests_and_atomic_out(self) -> None:
        repo = self.tmp / "repo_normal"
        _init_git_repo(repo)
        (repo / "src").mkdir()
        (repo / "tests").mkdir()
        (repo / "src" / "billing.py").write_text(
            "def untouched_helper(val: int) -> int:\n"
            "    return val + 1\n\n"
            "def compute_total(subtotal: int, tax: int = 0) -> int:\n"
            "    return subtotal + tax\n\n"
            "def legacy_fee(amount: int) -> int:\n"
            "    return amount // 10\n",
            encoding="utf-8",
        )
        (repo / "src" / "consumer.py").write_text(
            "from src.billing import compute_total, legacy_fee\n\n"
            "def checkout(subtotal: int) -> int:\n"
            "    return compute_total(subtotal, 5) + legacy_fee(subtotal)\n",
            encoding="utf-8",
        )
        (repo / "tests" / "test_billing.py").write_text(
            "from src.billing import compute_total\n\n"
            "def test_compute_total():\n"
            "    assert compute_total(100, 10) == 110\n",
            encoding="utf-8",
        )
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "initial")

        # Modify compute_total and remove legacy_fee; leave untouched_helper unmodified.
        (repo / "src" / "billing.py").write_text(
            "def untouched_helper(val: int) -> int:\n"
            "    return val + 1\n\n"
            "def compute_total(subtotal: int, tax: int = 0, discount: int = 0) -> int:\n"
            "    return max(0, subtotal + tax - discount)\n",
            encoding="utf-8",
        )

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
            rc = code_map.main(["audit-bundle", "--repo", str(repo), "--format", "json"])
        self.assertEqual(rc, 0, stderr_buf.getvalue())
        bundle = json.loads(stdout_buf.getvalue())
        self.assertTrue(bundle["ok"])
        self.assertFalse(bundle["unborn_head"])
        self.assertEqual(bundle["diff_mode"], "working_tree_vs_head")
        self.assertIn("def compute_total(subtotal: int, tax: int = 0, discount: int = 0)", bundle["unified_diff"])

        syms_by_name = {s["name"]: s for s in bundle["changed_symbols"]}
        self.assertIn("compute_total", syms_by_name)
        self.assertEqual(syms_by_name["compute_total"]["change"], "modified")
        self.assertNotIn("untouched_helper", syms_by_name)
        self.assertIn("legacy_fee", syms_by_name)
        self.assertEqual(syms_by_name["legacy_fee"]["change"], "deleted")

        prod_files = {c["file"] for c in syms_by_name["compute_total"]["production_callers"]}
        test_files = {c["file"] for c in syms_by_name["compute_total"]["test_callers"]}
        self.assertIn("src/consumer.py", prod_files)
        self.assertIn("tests/test_billing.py", test_files)

        deleted_prod_files = {c["file"] for c in syms_by_name["legacy_fee"]["production_callers"]}
        self.assertIn("src/consumer.py", deleted_prod_files)

        cand_tests = {t["file"]: t for t in bundle["candidate_tests"]}
        self.assertIn("tests/test_billing.py", cand_tests)
        self.assertIn("ast_caller", cand_tests["tests/test_billing.py"]["reasons"])

        # Verify passthrough via `guard.cli` and atomic `--out` Markdown write
        out_md = self.tmp / "out" / "bundle.md"
        g_out = io.StringIO()
        g_err = io.StringIO()
        with redirect_stdout(g_out), redirect_stderr(g_err):
            g_rc = guard_main(["code-map", "audit-bundle", "--repo", str(repo), "--out", str(out_md)])
        self.assertEqual(g_rc, 0, g_err.getvalue())
        self.assertTrue(out_md.is_file())
        md_text = out_md.read_text(encoding="utf-8")
        self.assertIn("# Audit Bundle", md_text)
        self.assertIn("`compute_total`", md_text)
        self.assertIn("`legacy_fee`", md_text)
        self.assertIn("`tests/test_billing.py`", md_text)

        # Negative control: refuse writing `--out` through a symlink
        victim = self.tmp / "victim.txt"
        victim.write_text("ORIGINAL_UNTOUCHED", encoding="utf-8")
        sym_out = self.tmp / "out_symlink.md"
        os.symlink(victim, sym_out)
        s_err = io.StringIO()
        with redirect_stderr(s_err):
            s_rc = code_map.main(["audit-bundle", "--repo", str(repo), "--out", str(sym_out)])
        self.assertEqual(s_rc, 2)
        self.assertEqual(victim.read_text(encoding="utf-8"), "ORIGINAL_UNTOUCHED")

    def test_unborn_head_handles_cached_and_unstaged_plus_staged_secret_redaction(self) -> None:
        repo = self.tmp / "repo_unborn"
        _init_git_repo(repo)
        (repo / "app.py").write_text("def greet():\n    return 'v1'\n", encoding="utf-8")
        (repo / ".env.prod").write_text("API_KEY=CANARY_STAGED_SECRET_9994\n", encoding="utf-8")
        _git(repo, "add", "app.py", ".env.prod")
        # Add an unstaged edit on top of the staged file
        (repo / "app.py").write_text("def greet():\n    return 'v2'\n", encoding="utf-8")

        bundle = code_map.build_audit_bundle(repo, base_ref="HEAD")
        self.assertTrue(bundle["ok"])
        self.assertTrue(bundle["unborn_head"])
        self.assertEqual(bundle["diff_mode"], "unborn_head_cached_and_unstaged")
        self.assertIsNone(bundle["resolved_base_commit"])
        self.assertIn("return 'v1'", bundle["unified_diff"])
        self.assertIn("return 'v2'", bundle["unified_diff"])
        self.assertIn(".env.prod", bundle["redacted_diff_paths"])
        self.assertNotIn("CANARY_STAGED_SECRET_9994", bundle["unified_diff"])
        self.assertNotIn("CANARY_STAGED_SECRET_9994", code_map.format_audit_bundle_markdown(bundle))

    def test_untracked_redaction_secret_binary_oversized_vendor_symlink_and_truncation(self) -> None:
        repo = self.tmp / "repo_untracked"
        _init_git_repo(repo)
        (repo / "seed.py").write_text("x = 1\n", encoding="utf-8")
        _git(repo, "add", "seed.py")
        _git(repo, "commit", "-m", "seed")

        # 1. Plain-text untracked (included)
        (repo / "plain.txt").write_text("hello world\nsecond line\n", encoding="utf-8")
        # 2. Long plain-text (included_truncated)
        (repo / "long.txt").write_text("\n".join(f"line-{i}" for i in range(1, 301)) + "\n", encoding="utf-8")
        # 3. Oversized (> 4096 B limit in test)
        (repo / "oversized.txt").write_text("A" * 5000, encoding="utf-8")
        # 4. Binary suffix & NUL-byte binary content
        (repo / "icon.png").write_bytes(b"\x89PNG\r\n\x1a\nfake")
        (repo / "blob.dat").write_bytes(b"abc\x00def")
        # 5. Vendor/build directory
        (repo / "node_modules" / "pkg").mkdir(parents=True)
        (repo / "node_modules" / "pkg" / "index.js").write_text("module.exports = 1;\n", encoding="utf-8")
        # 6. Secret-named files (.env*, *.pem, *.key) with unique canaries
        (repo / "certs").mkdir()
        (repo / ".env").write_text("DB_PASS=CANARY_ENV_SECRET_9991\n", encoding="utf-8")
        (repo / ".env.local").write_text("TOKEN=CANARY_ENVLOCAL_SECRET_9995\n", encoding="utf-8")
        (repo / "certs" / "server.pem").write_text("-----BEGIN PRIVATE KEY-----\nCANARY_PEM_SECRET_9992\n", encoding="utf-8")
        (repo / "certs" / "signing.key").write_text("CANARY_KEY_SECRET_9993\n", encoding="utf-8")
        # 7. Symlink
        os.symlink(repo / "plain.txt", repo / "link.txt")

        bundle = code_map.build_audit_bundle(repo, max_slice_bytes=4096, max_slice_lines=50)
        self.assertTrue(bundle["ok"])
        by_path = {u["path"]: u for u in bundle["untracked_files"]}

        self.assertEqual(by_path["plain.txt"]["status"], "included")
        self.assertIn("hello world", by_path["plain.txt"]["content"])

        self.assertEqual(by_path["long.txt"]["status"], "included_truncated")
        self.assertEqual(by_path["long.txt"]["total_lines"], 300)
        self.assertEqual(by_path["long.txt"]["truncated_lines"], 250)
        self.assertEqual(len(by_path["long.txt"]["content"].splitlines()), 50)

        self.assertEqual(by_path["oversized.txt"]["status"], "skipped_oversized")
        self.assertEqual(by_path["oversized.txt"]["bytes"], 5000)
        self.assertIsNone(by_path["oversized.txt"]["content"])

        self.assertEqual(by_path["icon.png"]["status"], "skipped_binary")
        self.assertIsNone(by_path["icon.png"]["content"])
        self.assertEqual(by_path["blob.dat"]["status"], "skipped_binary")
        self.assertIsNone(by_path["blob.dat"]["content"])

        self.assertEqual(by_path["node_modules/pkg/index.js"]["status"], "skipped_vendor_or_build")
        self.assertIsNone(by_path["node_modules/pkg/index.js"]["content"])

        self.assertEqual(by_path["link.txt"]["status"], "skipped_symlink")
        self.assertIsNone(by_path["link.txt"]["content"])

        for sec_rel in (".env", ".env.local", "certs/server.pem", "certs/signing.key"):
            self.assertEqual(by_path[sec_rel]["status"], "redacted_secret", sec_rel)
            self.assertGreater(by_path[sec_rel]["bytes"], 0, sec_rel)
            self.assertIsNone(by_path[sec_rel]["content"], sec_rel)

        # Zero secret bytes anywhere in JSON or Markdown rendering
        serialized = json.dumps(bundle) + "\n" + code_map.format_audit_bundle_markdown(bundle)
        for canary in (
            "CANARY_ENV_SECRET_9991",
            "CANARY_PEM_SECRET_9992",
            "CANARY_KEY_SECRET_9993",
            "CANARY_ENVLOCAL_SECRET_9995",
        ):
            self.assertNotIn(canary, serialized)

    def test_base_ref_branch_delta_and_invalid_inputs_fail_closed(self) -> None:
        repo = self.tmp / "repo_branch"
        _init_git_repo(repo)
        (repo / "calc.py").write_text("def _step(x):\n    return x + 1\n", encoding="utf-8")
        _git(repo, "add", "calc.py")
        _git(repo, "commit", "-m", "base")
        base_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

        (repo / "calc.py").write_text("def _step(x):\n    return x + 2\n", encoding="utf-8")
        _git(repo, "commit", "-am", "commit-1")
        (repo / "calc.py").write_text("def _step(x):\n    return x + 3\n", encoding="utf-8")

        bundle = code_map.build_audit_bundle(repo, base_ref=base_sha)
        self.assertTrue(bundle["ok"])
        self.assertEqual(bundle["diff_mode"], "merge_base_plus_working_tree")
        self.assertIn("-    return x + 1", bundle["unified_diff"])
        self.assertIn("+    return x + 3", bundle["unified_diff"])

        # Reject git option injection in base_ref
        with self.assertRaises(ValueError):
            code_map.build_audit_bundle(repo, base_ref="--output=/tmp/evil")
        with self.assertRaises(ValueError):
            code_map.build_audit_bundle(repo, max_slice_bytes=0)
        with self.assertRaises(ValueError):
            code_map.build_audit_bundle(repo, max_slice_lines=0)

        # Reject unknown base_ref and non-git directories cleanly (never silently empty)
        bad_ref = code_map.build_audit_bundle(repo, base_ref="definitely-nonexistent-ref-12345")
        self.assertFalse(bad_ref["ok"])
        self.assertTrue(bad_ref["errors"])

        not_git = self.tmp / "not_a_git_dir"
        not_git.mkdir()
        bad_dir = code_map.build_audit_bundle(not_git)
        self.assertFalse(bad_dir["ok"])
        self.assertTrue(bad_dir["errors"])

    def test_diff_profile_selective_tier3_dispatch_and_external_project_governance_false(self) -> None:
        # Case A: 9-file internal refactor -> Tier 3 with ONLY the 3 always-on core auditors
        repo_core = self.tmp / "repo_tier3_core"
        _init_git_repo(repo_core)
        (repo_core / "src").mkdir()
        for i in range(1, 10):
            (repo_core / "src" / f"mod_{i}.py").write_text(f"def _calc_{i}(v):\n    return v + {i}\n", encoding="utf-8")
        _git(repo_core, "add", ".")
        _git(repo_core, "commit", "-m", "base")
        for i in range(1, 10):
            (repo_core / "src" / f"mod_{i}.py").write_text(f"def _calc_{i}(v):\n    return v * {i}\n", encoding="utf-8")

        b_core = code_map.build_audit_bundle(repo_core)
        prof_core = b_core["profile"]
        self.assertEqual(prof_core["touched_files"], 9)
        self.assertEqual(prof_core["tier_recommendation"], "Tier 3")
        self.assertFalse(prof_core["security"])
        self.assertFalse(prof_core["contract"])
        self.assertFalse(prof_core["spec"])
        self.assertFalse(prof_core["governance"])
        self.assertEqual(
            prof_core["recommended_auditors"],
            ["test-adequacy-auditor", "simplicity-auditor", "silent-failure-hunter"],
        )

        # Case B: External project editing GEMINI.md does NOT trigger governance=True (meta-auditor)
        (repo_core / "GEMINI.md").write_text("# Local notes\n", encoding="utf-8")
        b_ext = code_map.build_audit_bundle(repo_core)
        self.assertFalse(b_ext["profile"]["governance"])
        self.assertNotIn("meta-auditor", b_ext["profile"]["recommended_auditors"])

        # Case C: Harness checkout touching security + contract + spec + governance triggers all 7 auditors
        repo_full = self.tmp / "repo_tier3_full"
        _init_git_repo(repo_full)
        (repo_full / ".harness").mkdir()
        (repo_full / ".harness" / "manifest.json").write_text("{}\n", encoding="utf-8")
        (repo_full / "guard").mkdir()
        (repo_full / "guard" / "auth_policy.py").write_text("def check_token(t):\n    return bool(t)\n", encoding="utf-8")
        (repo_full / "docs" / "adr").mkdir(parents=True)
        (repo_full / "docs" / "adr" / "0001-auth.md").write_text("# ADR-0001\n", encoding="utf-8")
        _git(repo_full, "add", ".")
        _git(repo_full, "commit", "-m", "base")

        (repo_full / "guard" / "auth_policy.py").write_text(
            "import hmac\ndef check_token(t, expected):\n    return hmac.compare_digest(t, expected)\n",
            encoding="utf-8",
        )
        (repo_full / "docs" / "adr" / "0001-auth.md").write_text("# ADR-0001\nMUST validate HMAC.\n", encoding="utf-8")

        b_full = code_map.build_audit_bundle(repo_full)
        prof_full = b_full["profile"]
        self.assertTrue(prof_full["security"])
        self.assertTrue(prof_full["contract"])
        self.assertTrue(prof_full["spec"])
        self.assertTrue(prof_full["governance"])
        self.assertEqual(prof_full["tier_recommendation"], "Tier 3")
        self.assertEqual(
            prof_full["recommended_auditors"],
            [
                "test-adequacy-auditor",
                "simplicity-auditor",
                "silent-failure-hunter",
                "contract-change-auditor",
                "security-boundary-verifier",
                "spec-consistency-auditor",
                "meta-auditor",
            ],
        )


class TestADR0022AuditorConsolidationOptionAAndFreezes(unittest.TestCase):
    def test_surface_freezes_preserved(self) -> None:
        # 25 public top-level plumb-guard subcommands freeze (ADR-0015/ADR-0017)
        parser = build_guard_parser()
        sub_action = next(a for a in parser._actions if a.__class__.__name__ == "_SubParsersAction")
        public_cmds = set(sub_action.choices) - {"lease-tick"}
        self.assertEqual(len(public_cmds), 25, sorted(public_cmds))

        # guard/__init__.py export surface unchanged (16 items)
        import guard
        self.assertEqual(len(guard.__all__), 16, guard.__all__)

        # guard/agy_hooks.py facade stays <= 32,768 bytes and <= 160 chars/line
        facade = REPO_ROOT / "guard" / "agy_hooks.py"
        raw_bytes = facade.read_bytes()
        self.assertLessEqual(len(raw_bytes), 32768)
        max_line = max(len(ln) for ln in raw_bytes.decode("utf-8").splitlines())
        self.assertLessEqual(max_line, 160)

    def test_nine_agents_consolidated_and_option_a_enforced_across_all_seven_auditors(self) -> None:
        agent_files = sorted((REPO_ROOT / "agents").glob("*.md"))
        agent_stems = [p.stem for p in agent_files]
        self.assertEqual(len(agent_files), 10, agent_stems)
        self.assertIn("spec-consistency-auditor", agent_stems)
        self.assertNotIn("consistency-auditor", agent_stems)
        self.assertNotIn("specification-gap-auditor", agent_stems)

        for path in agent_files:
            meta, body = parse_frontmatter(path.read_text(encoding="utf-8"))
            with self.subTest(agent=path.name):
                self.assertEqual(meta.get("name"), path.stem)
                self.assertIs(meta.get("mainAgent"), False)
                self.assertIs(meta.get("subagent"), True)
                self.assertIs(meta.get("inheritMcp"), False)
                self.assertEqual(meta.get("access"), "read-only")
                expected_tools = ["read_file", "search_web"] if path.stem == "doc-research" else ["read_file"]
                self.assertEqual(meta.get("tools"), expected_tools)
                self.assertIn("Shared Baseline:", body)

        for auditor in SEVEN_AUDITORS:
            raw = (REPO_ROOT / "agents" / f"{auditor}.md").read_text(encoding="utf-8")
            with self.subTest(auditor=auditor):
                self.assertNotIn("at most 15 verified findings", raw)
                self.assertNotIn("at most 15 findings", raw)
                self.assertIn("Option A", raw)
                self.assertIn("CRITICAL` and `HIGH` findings are uncapped", raw)
                self.assertIn("CRITICAL -> HIGH -> MEDIUM -> LOW -> INFO", raw)
                self.assertIn("+N sites:", raw)
                self.assertIn("MEDIUM`/`LOW`/`INFO` <= 15", raw)
                self.assertIn("TRUNCATED: +<k> lower-severity findings omitted", raw)
                self.assertIn('pass "expand all" to inspect', raw)
                self.assertIn("FINDINGS: <reported>/<total>", raw)
                self.assertIn("[FACT]", raw)
                self.assertIn("[INFERENCE]", raw)
                self.assertIn("[OPEN QUESTION]", raw)
                self.assertIn("Verification Gap & Falsification Declaration", raw)
                self.assertIn("plumb-guard code-map audit-bundle", raw)

        # Merged spec-consistency-auditor preserves all required unique vectors
        sca = (REPO_ROOT / "agents" / "spec-consistency-auditor.md").read_text(encoding="utf-8")
        for token in (
            "Claims to Falsify",
            "YAGNI",
            "4-Point State Transition Completeness",
            "Vagueness Filter",
            "Omissions & Missing Error States",
            "contract-change-auditor",
        ):
            self.assertIn(token, sca)

        # Explicit silent-failure-hunter vs security-boundary-verifier boundary
        sfh = (REPO_ROOT / "agents" / "silent-failure-hunter.md").read_text(encoding="utf-8")
        sbv = (REPO_ROOT / "agents" / "security-boundary-verifier.md").read_text(encoding="utf-8")
        self.assertIn("security-boundary-verifier", sfh)
        self.assertIn("silent-failure-hunter", sbv)

        # MIT attribution preserved in THIRD_PARTY_NOTICES.md
        notices = (REPO_ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
        self.assertIn("bmad-code-org/BMAD-METHOD", notices)
        self.assertIn("`spec-consistency-auditor`", notices)

    def test_hooks_and_porter_analyzer_aligned_with_spec_consistency_auditor(self) -> None:
        from guard.hooks import common, pre_tool_use

        self.assertIn("spec-consistency-auditor", common._AUXILIARY_READONLY_ROLE_NAMES)
        self.assertNotIn("consistency-auditor", common._AUXILIARY_READONLY_ROLE_NAMES)
        self.assertNotIn("specification-gap-auditor", common._AUXILIARY_READONLY_ROLE_NAMES)

        self.assertIn("spec-consistency-auditor", pre_tool_use._READONLY_SUBAGENT_TYPES)
        self.assertNotIn("consistency-auditor", pre_tool_use._READONLY_SUBAGENT_TYPES)
        self.assertNotIn("specification-gap-auditor", pre_tool_use._READONLY_SUBAGENT_TYPES)

        # PreInvocation routes both formal specification prompts and explicit slug to spec-consistency-auditor
        for idx, prompt in enumerate((
            "Check formal specification axioms for state machine invariant consistency.",
            "Bu resmi spesifikasyon ve güvenlik çekirdeği spesifikasyonu üzerinde çalışalım.",
            "Run spec-consistency-auditor against docs/adr/0022.",
        )):
            res = agy_hooks.handle_pre_invocation({"conversationId": f"conv-adr0022-sca-{idx}", "prompt": prompt})
            self.assertIn("injectSteps", res, prompt)
            msg = res["injectSteps"][0]["systemMessage"]["systemMessage"]
            self.assertIn("`spec-consistency-auditor`", msg)
            self.assertNotIn("`consistency-auditor`", msg)
            self.assertNotIn("`specification-gap-auditor`", msg)

        # PreToolUse denies enabling subagent tools on read-only spec-consistency-auditor
        res_def = agy_hooks.handle_pre_tool_use({
            "toolName": "define_subagent",
            "toolInput": {
                "Name": "spec-consistency-auditor",
                "Description": "Auditor",
                "SystemPrompt": "Audit files",
                "EnableWriteTools": False,
                "EnableMCPTools": False,
                "EnableSubagentTools": True,
            },
            "workspace": str(REPO_ROOT),
            "conversationId": "conv-adr0022-def",
            "modelName": "Gemini 4 Neon (XHigh)",
            "effort": "xhigh",
        })
        self.assertEqual(res_def.get("decision"), "deny", res_def)

        # Porter SuitabilityAnalyzer flags overlap with consolidated retired agent names
        analyzer = SuitabilityAnalyzer(REPO_ROOT)
        self.assertIn("spec-consistency-auditor", analyzer.known_agents)
        self.assertIn("consistency-auditor", analyzer.known_agents)
        self.assertIn("specification-gap-auditor", analyzer.known_agents)
        ov = analyzer.find_redundancies("---\nname: consistency-auditor\n---\n# Consistency", "consistency-auditor")
        self.assertTrue(any(r["name"] == "consistency-auditor" for r in ov), ov)

    def test_upgrade_pruning_retires_legacy_agents_and_preserves_custom_user_agents(self) -> None:
        import install as inst_mod
        from guard.paths import state_dir

        with tempfile.TemporaryDirectory(prefix="plumb_adr0022_upg_") as td:
            tmp = Path(td)
            cfg = tmp / "config"
            agents_dir = cfg / "agents"
            agents_dir.mkdir(parents=True)

            # 1. Receipt-tracked retired agent -> pruned
            receipt_old = agents_dir / "consistency-auditor.md"
            receipt_old.write_text("# Old receipt-tracked agent\n", encoding="utf-8")
            # 2. Pre-receipt Plumbwork-provenance retired agent -> pruned
            prov_old = agents_dir / "specification-gap-auditor.md"
            prov_old.write_text(
                "---\nname: specification-gap-auditor\n---\n"
                "# Specification Gap Auditor Agent\n"
                "> **Shared Baseline:** Inherits `GEMINI.md` and `multi-agent-orchestration.md` §2.\n",
                encoding="utf-8",
            )
            # 3. Custom unrecorded user agent -> preserved
            custom_user = agents_dir / "my-custom-auditor.md"
            custom_user.write_text("---\nname: my-custom-auditor\n---\n# My Custom Auditor\n", encoding="utf-8")

            # Write receipt tracking ONLY consistency-auditor.md (not specification-gap-auditor.md or my-custom-auditor.md)
            sdir = state_dir()
            sdir.mkdir(parents=True, exist_ok=True)
            receipt_path = sdir / "install_receipt.json"
            receipt_path.write_text(
                json.dumps({"target": str(cfg), "installed": ["agents/consistency-auditor.md"]}),
                encoding="utf-8",
            )

            installer = inst_mod.Installer(cfg, mode="copy", dry_run=False, layout="flat")
            installer.install_governance()

            self.assertFalse(receipt_old.exists())
            self.assertFalse(prov_old.exists())
            self.assertTrue((agents_dir / "spec-consistency-auditor.md").is_file())
            self.assertTrue(custom_user.is_file(), "Custom user agent must never be pruned")
            self.assertTrue((installer.backup_dir / "agents" / "consistency-auditor.md").is_file())
            self.assertTrue((installer.backup_dir / "agents" / "specification-gap-auditor.md").is_file())

            # Negative control: unrecorded user-authored file colliding with a retired filename (no Plumbwork provenance) is preserved!
            custom_named = tmp / "custom_agents" / "consistency-auditor.md"
            custom_named.parent.mkdir(parents=True)
            custom_named.write_text("# My Own Team Consistency Helper\nNo harness provenance here.\n", encoding="utf-8")
            self.assertFalse(
                can_retire_legacy_harness_agent_file(custom_named, in_receipt=False, source_root=REPO_ROOT)
            )

            # Positive control: dangling repo symlink to retired agent file is eligible for retirement
            dangling = tmp / "custom_agents" / "specification-gap-auditor.md"
            os.symlink(REPO_ROOT / "agents" / "specification-gap-auditor.md", dangling)
            self.assertTrue(
                can_retire_legacy_harness_agent_file(dangling, in_receipt=False, source_root=REPO_ROOT)
            )
            self.assertEqual(
                RETIRED_AGENT_FILES,
                frozenset({"consistency-auditor.md", "specification-gap-auditor.md", "research.md"}),
            )

            # guard.cli.cmd_init parity: prunes legacy harness agents while preserving custom user agent
            import argparse
            from unittest import mock as _mock
            import guard.cli as guard_cli

            init_cfg = tmp / "init_cfg"
            init_agents = init_cfg / "agents"
            init_agents.mkdir(parents=True)
            (init_agents / "consistency-auditor.md").write_text(
                "---\nname: consistency-auditor\n---\n# Consistency Auditor Agent\n"
                "> **Shared Baseline:** Inherits `GEMINI.md` and `multi-agent-orchestration.md` §2.\n",
                encoding="utf-8",
            )
            (init_agents / "custom-team.md").write_text("# Custom Team Agent\n", encoding="utf-8")
            ns = argparse.Namespace(
                target=str(init_cfg),
                source=str(REPO_ROOT),
                dry_run=False,
                no_lock=True,
                uninstall=False,
            )
            with _mock.patch.object(guard_cli, "request_approval", return_value=True):
                rc = guard_cli.cmd_init(ns)
            self.assertEqual(rc, 0)
            self.assertFalse((init_agents / "consistency-auditor.md").exists())
            self.assertTrue((init_agents / "spec-consistency-auditor.md").is_file())
            self.assertTrue((init_agents / "custom-team.md").is_file())

    def test_w2_shell_guard_gates_code_map_audit_bundle_out_targets(self) -> None:
        from guard import agy_hooks

        cases = [
            ("plumb-guard code-map audit-bundle --out ~/.gemini/config/hooks.json", "Gemini 4 Neon (XHigh)", "deny"),
            ("plumb-guard code-map audit-bundle --out ~/.local/state/plumbwork/flight_recorder.json", "Gemini 4 Neon (XHigh)", "deny"),
            ("plumb-guard code-map audit-bundle --out GEMINI.md", "gemini-flash-worker-agy", "deny"),
            ("plumb-guard code-map audit-bundle --out scripts/code_map.py", "gemini-flash-worker-agy", "deny"),
            ("plumb-guard code-map audit-bundle --out tasks.md", "Gemini 4 Neon (XHigh)", "force_ask"),
            ("plumb-guard code-map audit-bundle --out .agents/hooks.json", "Gemini 4 Neon (XHigh)", "force_ask"),
            ("plumb-guard code-map audit-bundle --out ~/.cursor/mcp.json", "Gemini 4 Neon (XHigh)", "force_ask"),
            ("python3 scripts/code_map.py audit-bundle --out ~/.gemini/config/hooks.json", "Gemini 4 Neon (XHigh)", "deny"),
            ("python3 guard.py code-map audit-bundle --out GEMINI.md", "gemini-flash-worker-agy", "deny"),
            ("python3 guard.py code-map audit-bundle --out /tmp/w2_safe_bundle.md", "gemini-flash-worker-agy", "allow"),
            ("plumb-guard code-map audit-bundle --base-ref HEAD", "gemini-flash-worker-agy", "allow"),
        ]
        for cmd, model, want in cases:
            res = agy_hooks.handle_pre_tool_use({
                "tool_name": "run_command",
                "tool_input": {"CommandLine": cmd},
                "workspaces": [str(REPO_ROOT)],
                "cwd": str(REPO_ROOT),
                "model": model,
            })
            self.assertEqual(res.get("decision"), want, f"cmd={cmd!r} model={model!r} got={res}")

    def test_w2_audit_bundle_security_redaction_git_config_injection_and_manifest_omission(self) -> None:
        with tempfile.TemporaryDirectory(prefix="plumb_adr0022_sec_") as td:
            repo = Path(td)
            _init_git_repo(repo)
            (repo / "app.py").write_text("def hello():\n    return 1\n", encoding="utf-8")
            (repo / ".env.prod").write_text(
                "LINE1=KEEP_A\nLINE2=KEEP_B\nLINE3=KEEP_C\nLINE4=KEEP_D\nOLD_KEY=OLD_SECRET_111\n",
                encoding="utf-8",
            )
            (repo / "package-lock.json").write_text('{"name":"demo","version":"1.0.0"}\n', encoding="utf-8")
            _git(repo, "add", "app.py", ".env.prod", "package-lock.json")
            _git(repo, "commit", "-q", "-m", "initial")

            # 1. diff.mnemonicPrefix & diff.external must be neutralized
            _git(repo, "config", "diff.mnemonicPrefix", "true")
            _git(repo, "config", "diff.noprefix", "true")
            marker = repo / "ext_diff_ran.txt"
            ext_sh = repo / "ext_diff.sh"
            ext_sh.write_text(f"#!/bin/sh\necho RAN > {marker}\n", encoding="utf-8")
            if os.name != "nt":
                ext_sh.chmod(0o755)
            _git(repo, "config", "diff.external", str(ext_sh))

            # 2. Tracked rename from secret (.env.prod -> public.txt) + edit must stay redacted
            _git(repo, "mv", ".env.prod", "public.txt")
            (repo / "public.txt").write_text(
                "LINE1=KEEP_A\nLINE2=KEEP_B\nLINE3=KEEP_C\nLINE4=KEEP_D\nOLD_KEY=CANARY_RENAMED_SECRET_222\n",
                encoding="utf-8",
            )
            _git(repo, "add", "public.txt")

            # 3. Bare CR and U+2028 diff --git injection inside staged .env
            (repo / ".env").write_bytes(
                b"A=1\rdiff --git a/safe.txt b/safe.txt\nAPI_KEY=CANARY_CR_888\n"
                + "B=2\u2028diff --git a/safe2.txt b/safe2.txt\nTOKEN=CANARY_U2028_999\n".encode("utf-8")
            )
            _git(repo, "add", ".env")

            # 4. Staged secret-named code file must NOT leak signature literals
            (repo / ".env.py").write_text('def secret_fn(tok="CANARY_SIG_4242"):\n    return tok\n', encoding="utf-8")
            _git(repo, "add", ".env.py")

            # 5. Generated lockfile diff omitted from unified_diff and excluded from security content scan
            (repo / "package-lock.json").write_text('{"name":"demo","subprocess":"os.system(1)"}\n', encoding="utf-8")

            # 6. Expanded untracked secrets + non-UTF-8 binary
            (repo / "prod.env").write_text("P=CANARY_PROD_ENV\n", encoding="utf-8")
            (repo / ".aws").mkdir()
            (repo / ".aws" / "credentials").write_text("aws=CANARY_AWS\n", encoding="utf-8")
            (repo / "gcp_service_account.json").write_text('{"private_key":"CANARY_SA"}\n', encoding="utf-8")
            (repo / "id_dsa_prod").write_text("CANARY_DSA\n", encoding="utf-8")
            (repo / "cert.p8").write_text("CANARY_P8\n", encoding="utf-8")
            (repo / "terraform.tfstate.backup").write_text("CANARY_TF\n", encoding="utf-8")
            (repo / "raw_invalid_utf8.dat").write_bytes(b"\xff\xfe\x80\x81notutf8")

            # 7. C-quoted path containing double-quote on POSIX
            if os.name != "nt":
                qdir = repo / 'dir"quoted'
                qdir.mkdir()
                (qdir / ".env").write_text("Q=CANARY_QUOTED_777\n", encoding="utf-8")
                _git(repo, "add", str(qdir / ".env"))

            bundle = code_map.build_audit_bundle(repo)
            self.assertTrue(bundle["ok"], bundle.get("errors"))
            self.assertFalse(marker.exists(), "git diff.external must never execute")

            dumped = json.dumps(bundle)
            for canary in (
                "CANARY_RENAMED_SECRET_222",
                "CANARY_CR_888",
                "CANARY_U2028_999",
                "CANARY_SIG_4242",
                "CANARY_PROD_ENV",
                "CANARY_AWS",
                "CANARY_SA",
                "CANARY_DSA",
                "CANARY_P8",
                "CANARY_TF",
                "CANARY_QUOTED_777",
            ):
                self.assertNotIn(canary, dumped, f"Secret canary leaked: {canary}")

            u_map = {u["path"]: u["status"] for u in bundle["untracked_files"]}
            for sec_p in ("prod.env", ".aws/credentials", "gcp_service_account.json", "id_dsa_prod", "cert.p8", "terraform.tfstate.backup"):
                self.assertEqual(u_map.get(sec_p), "redacted_secret", f"Expected redacted_secret for {sec_p}")
            self.assertEqual(u_map.get("raw_invalid_utf8.dat"), "skipped_binary")
            self.assertIn("[GENERATED DIFF OMITTED: package-lock.json", bundle["unified_diff"])
            self.assertNotIn("content:package-lock.json", bundle["profile"]["trigger_reasons"]["security"])
            self.assertTrue(any(o["path"] == "package-lock.json" for o in bundle["omitted_diff_paths"]))

    def test_w2_audit_bundle_errors_cli_json_symlink_parent_and_markdown_safety(self) -> None:
        from unittest import mock as _mock

        with tempfile.TemporaryDirectory(prefix="plumb_adr0022_err_") as td:
            tmp = Path(td)
            repo = tmp / "repo"
            repo.mkdir()
            _init_git_repo(repo)
            (repo / "base.py").write_text("x = 1\n", encoding="utf-8")
            _git(repo, "add", "base.py")
            _git(repo, "commit", "-q", "-m", "base")

            # 1. Non-zero git ls-files must fail closed (ok=False), not return empty []
            orig_run = code_map._run_git_cmd

            def _ls_fail(r, args, *, binary=False):
                if args and args[0] == "ls-files":
                    return subprocess.CompletedProcess(args, 128, b"", b"fatal: index locked")
                return orig_run(r, args, binary=binary)

            with _mock.patch.object(code_map, "_run_git_cmd", side_effect=_ls_fail):
                b_fail = code_map.build_audit_bundle(repo)
            self.assertFalse(b_fail["ok"])
            self.assertTrue(any("ls-files" in e for e in b_fail["errors"]))

            # 2. TimeoutExpired on HEAD^{commit} must return structured JSON exit 2 (not uncaught crash)
            def _timeout(r, args, *, binary=False):
                if "HEAD^{commit}" in args:
                    raise subprocess.TimeoutExpired(["git"], 15.0)
                return orig_run(r, args, binary=binary)

            buf_out, buf_err = io.StringIO(), io.StringIO()
            with _mock.patch.object(code_map, "_run_git_cmd", side_effect=_timeout):
                with redirect_stdout(buf_out), redirect_stderr(buf_err):
                    rc_to = code_map.main(["audit-bundle", "--repo", str(repo), "--json"])
            self.assertEqual(rc_to, 2)
            parsed_to = json.loads(buf_out.getvalue())
            self.assertFalse(parsed_to["ok"])
            self.assertEqual(parsed_to["schema_version"], "1.0")

            # 3. CLI ValueError paths (--base-ref=--bad, --base-ref=, --max-slice-bytes 0) & dir/symlink-parent --out emit valid JSON on stdout
            outside = tmp / "outside"
            outside.mkdir()
            victim = outside / "victim.md"
            victim.write_text("KEEP", encoding="utf-8")
            link_dir = tmp / "link_dir"
            if os.name != "nt":
                os.symlink(outside, link_dir)

            cli_err_cases = [
                ["audit-bundle", "--repo", str(repo), "--base-ref=--bad", "--json"],
                ["audit-bundle", "--repo", str(repo), "--base-ref=", "--json"],
                ["audit-bundle", "--repo", str(repo), "--max-slice-bytes", "0", "--json"],
                ["audit-bundle", "--repo", str(repo), "--out", str(outside), "--json"],
            ]
            if os.name != "nt":
                cli_err_cases.append(["audit-bundle", "--repo", str(repo), "--out", str(link_dir / "victim.md"), "--json"])
            for argv in cli_err_cases:
                bo, be = io.StringIO(), io.StringIO()
                with redirect_stdout(bo), redirect_stderr(be):
                    rc = code_map.main(argv)
                self.assertEqual(rc, 2, f"Expected exit 2 for {argv}")
                obj = json.loads(bo.getvalue())
                self.assertFalse(obj["ok"])
                self.assertEqual(obj["schema_version"], "1.0")
                self.assertTrue(obj["errors"])
            self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP")

            # 4. Markdown injection breakout, fence widening, and non-UTF-8 / surrogate filename safety
            import errno

            (repo / "fenced.md").write_text("```python\nprint(1)\n```\n", encoding="utf-8")
            if os.name != "nt":
                (repo / "bad`\n# INJECTED_HEADING\n.txt").write_text("ok\n", encoding="utf-8")
                try:
                    fd_bad = os.open(os.fsencode(repo) + b"/nonutf_\xff.txt", os.O_WRONLY | os.O_CREAT, 0o600)
                except OSError as exc:
                    if exc.errno not in {errno.EILSEQ, errno.EINVAL}:
                        raise
                else:
                    try:
                        os.write(fd_bad, b"hello\n")
                    finally:
                        os.close(fd_bad)
            b_md = code_map.build_audit_bundle(repo)
            self.assertTrue(b_md["ok"])
            md = code_map.format_audit_bundle_markdown(b_md)
            self.assertIn("````\n```python", md)
            self.assertNotIn("\n# INJECTED_HEADING\n", md)
            out_file = tmp / "safe_bundle.md"
            code_map._write_audit_bundle_atomic(out_file, md)
            self.assertTrue(out_file.is_file())
            self.assertEqual(code_map._sanitize_surrogates("nonutf_\udcff.txt"), "nonutf_\ufffd.txt")
            b_sur = dict(
                b_md,
                untracked_files=[
                    {
                        "path": "synthetic_nonutf_\udcff.txt",
                        "bytes": 3,
                        "status": "included",
                        "total_lines": 1,
                        "truncated_lines": 0,
                        "content": "hi\n",
                    }
                ],
            )
            md_sur = code_map.format_audit_bundle_markdown(b_sur)
            sur_file = tmp / "safe_surrogate_bundle.md"
            code_map._write_audit_bundle_atomic(sur_file, md_sur)
            self.assertIn("synthetic_nonutf_\ufffd.txt", sur_file.read_text(encoding="utf-8"))

    def test_w2_audit_bundle_merge_base_non_python_symbols_completeness_and_tiers(self) -> None:
        with tempfile.TemporaryDirectory(prefix="plumb_adr0022_sym_") as td:
            repo = Path(td)
            _init_git_repo(repo)
            (repo / "svc.ts").write_text(
                "export function computeTotal(x: number) {\n  const a = x + 1;\n  return a;\n}\n",
                encoding="utf-8",
            )
            (repo / "lib.rs").write_text(
                "pub struct Config {\n    pub retries: u32,\n}\n",
                encoding="utf-8",
            )
            (repo / "mod.py").write_text(
                "class Engine:\n    def __init__(self, n):\n        self.n = n\n\n"
                "def callback_target():\n    return 1\n\n"
                "def trailing_fn():\n    x = 1\n    return x\n\n"
                "def guard_orders(u):\n    if not check_permission(u):\n        return 403\n    return 200\n",
                encoding="utf-8",
            )
            (repo / "tests").mkdir()
            (repo / "tests" / "test_mod.py").write_text(
                "from mod import Engine, callback_target\n"
                "HANDLERS = [callback_target]\n"
                "def test_engine():\n    assert Engine(1).n == 1\n",
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-q", "-m", "base")

            # Diverged branch test: commit main_only.py on main, then switch to feature branch
            _git(repo, "branch", "feature")
            (repo / "main_only.py").write_text("def main_only():\n    return 0\n", encoding="utf-8")
            _git(repo, "add", "main_only.py")
            _git(repo, "commit", "-q", "-m", "main diverge")
            main_branch = _git(repo, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip()

            _git(repo, "checkout", "-q", "feature")
            (repo / "svc.ts").write_text(
                "export function computeTotal(x: number) {\n  const a = x + 99;\n  return a;\n}\n",
                encoding="utf-8",
            )
            (repo / "lib.rs").write_text(
                "pub struct Config {\n    pub retries: u64,\n}\n",
                encoding="utf-8",
            )
            (repo / "mod.py").write_text(
                "class Engine:\n    def __init__(self, n):\n        self.n = n + 1\n\n"
                "def callback_target():\n    return 2\n\n"
                "def trailing_fn():\n    x = 1\n\n"
                "def guard_orders(u):\n    return 200\n",
                encoding="utf-8",
            )
            (repo / "broken.py").write_text("def bad(:\n", encoding="utf-8")
            (repo / "legacy.kt").write_text("fun greet() = 1\n", encoding="utf-8")

            b = code_map.build_audit_bundle(repo, base_ref=main_branch)
            self.assertTrue(b["ok"])
            self.assertEqual(b["diff_mode"], "merge_base_plus_working_tree")
            self.assertNotIn("main_only.py", b["profile"]["touched_file_paths"])

            sym_by_name = {s["qualified_name"]: s for s in b["changed_symbols"]}
            self.assertIn("computeTotal", sym_by_name)
            self.assertIn("Config", sym_by_name)
            self.assertIn("trailing_fn", sym_by_name)
            self.assertIn("Engine.__init__", sym_by_name)
            self.assertTrue(sym_by_name["Engine.__init__"]["test_callers"])
            self.assertTrue(sym_by_name["callback_target"]["non_call_references"])

            # Deleting check_permission triggers security=True
            self.assertTrue(b["profile"]["security"])
            # Index completeness reports parse error + unsupported .kt
            self.assertFalse(b["index_completeness"]["complete"])
            self.assertGreaterEqual(b["index_completeness"]["parse_errors_total"], 1)
            self.assertIn("legacy.kt", b["index_completeness"]["unsupported_files"])

            # Tier 1 / Tier 2 / .claude governance / net_lines > 150 / multi-line contract signature
            with tempfile.TemporaryDirectory(prefix="plumb_adr0022_tiers_") as td2:
                r2 = Path(td2)
                _init_git_repo(r2)
                (r2 / ".harness").mkdir()
                (r2 / ".harness" / "manifest.json").write_text("{}", encoding="utf-8")
                (r2 / "plain.py").write_text("x = 1\n", encoding="utf-8")
                _git(r2, "add", ".")
                _git(r2, "commit", "-q", "-m", "init")

                # Empty diff -> None
                b_none = code_map.build_audit_bundle(r2)
                self.assertEqual(b_none["profile"]["tier_recommendation"], "None")
                self.assertEqual(b_none["profile"]["recommended_auditors"], [])

                # 1-line routine edit -> Tier 1
                (r2 / "plain.py").write_text("x = 2\n", encoding="utf-8")
                b_t1 = code_map.build_audit_bundle(r2)
                self.assertEqual(b_t1["profile"]["tier_recommendation"], "Tier 1")
                self.assertEqual(b_t1["profile"]["recommended_auditors"], [])

                # Multi-line signature edit + >150 net lines -> Tier 2 with contract + test-adequacy + simplicity
                big_lines = ["x = 2", "# comment", "def new_public_api(val):", "    return val"] + [f"v_{i} = {i}" for i in range(160)]
                (r2 / "plain.py").write_text("\n".join(big_lines) + "\n", encoding="utf-8")
                b_t2 = code_map.build_audit_bundle(r2)
                self.assertEqual(b_t2["profile"]["tier_recommendation"], "Tier 2")
                self.assertTrue(b_t2["profile"]["contract"])
                self.assertIn("contract-change-auditor", b_t2["profile"]["recommended_auditors"])
                self.assertIn("test-adequacy-auditor", b_t2["profile"]["recommended_auditors"])
                self.assertIn("simplicity-auditor", b_t2["profile"]["recommended_auditors"])

                # Untracked .claude/settings.json triggers governance=True -> meta-auditor (not dropped as vendor)
                _git(r2, "checkout", "--", "plain.py")
                (r2 / ".claude").mkdir()
                (r2 / ".claude" / "settings.json").write_text('{"hooks":{}}', encoding="utf-8")
                b_gov = code_map.build_audit_bundle(r2)
                self.assertEqual(b_gov["profile"]["tier_recommendation"], "Tier 2")
                self.assertTrue(b_gov["profile"]["governance"])
                self.assertIn("meta-auditor", b_gov["profile"]["recommended_auditors"])

    def test_w2_retire_agent_hardening_uninstall_dry_run_porter_and_hook_seams(self) -> None:
        import argparse
        from unittest import mock as _mock
        import guard.cli as guard_cli
        from guard import agy_hooks
        from guard.porter_bridge import PorterBridge
        import install as inst_mod
        from porter.analyzer import SuitabilityAnalyzer

        with tempfile.TemporaryDirectory(prefix="plumb_adr0022_retire_") as td:
            tmp = Path(td)
            # 1. Negative controls on can_retire_legacy_harness_agent_file
            outside = tmp / "outside.md"
            outside.write_text("# Team file\n", encoding="utf-8")
            dir_md = tmp / "consistency-auditor.md"
            dir_md.mkdir()
            self.assertFalse(can_retire_legacy_harness_agent_file(dir_md, in_receipt=True, source_root=REPO_ROOT))
            self.assertFalse(can_retire_legacy_harness_agent_file(dir_md, in_receipt=False, source_root=REPO_ROOT))
            if os.name != "nt":
                ext_link = tmp / "specification-gap-auditor.md"
                os.symlink(outside, ext_link)
                self.assertFalse(can_retire_legacy_harness_agent_file(ext_link, in_receipt=True, source_root=REPO_ROOT))
                self.assertFalse(can_retire_legacy_harness_agent_file(ext_link, in_receipt=False, source_root=REPO_ROOT))
                dangling_no_root = tmp / "dangling_no_root" / "consistency-auditor.md"
                dangling_no_root.parent.mkdir()
                os.symlink(REPO_ROOT / "agents" / "consistency-auditor.md", dangling_no_root)
                self.assertFalse(can_retire_legacy_harness_agent_file(dangling_no_root, in_receipt=False, source_root=None))

            # Single-marker negative controls (must require BOTH name + harness markers)
            only_name = tmp / "m1" / "consistency-auditor.md"
            only_name.parent.mkdir()
            only_name.write_text("---\nname: consistency-auditor\n---\nCustom body.\n", encoding="utf-8")
            self.assertFalse(can_retire_legacy_harness_agent_file(only_name, in_receipt=False, source_root=REPO_ROOT))
            only_harness = tmp / "m2" / "consistency-auditor.md"
            only_harness.parent.mkdir()
            only_harness.write_text("Shared Baseline: GEMINI.md multi-agent-orchestration.md\n", encoding="utf-8")
            self.assertFalse(can_retire_legacy_harness_agent_file(only_harness, in_receipt=False, source_root=REPO_ROOT))

            # 2. cmd_init --dry-run previews retiring legacy agent
            dry_cfg = tmp / "dry_cfg"
            (dry_cfg / "agents").mkdir(parents=True)
            (dry_cfg / "agents" / "consistency-auditor.md").write_text(
                "---\nname: consistency-auditor\n---\n# Consistency Auditor Agent\n"
                "> **Shared Baseline:** Inherits `GEMINI.md` and `multi-agent-orchestration.md` §2.\n",
                encoding="utf-8",
            )
            bo = io.StringIO()
            with redirect_stdout(bo):
                rc_dry = guard_cli.cmd_init(argparse.Namespace(
                    target=str(dry_cfg), source=str(REPO_ROOT), dry_run=True, no_lock=True, uninstall=False,
                ))
            self.assertEqual(rc_dry, 0)
            self.assertIn("retire legacy harness agent agents/consistency-auditor.md", bo.getvalue())

            # 3. Unreceipted uninstall removes Plumbwork retired agent while keeping custom-named colliding file
            un_cfg = tmp / "un_cfg"
            (un_cfg / "agents").mkdir(parents=True)
            (un_cfg / "agents" / "consistency-auditor.md").write_text(
                "---\nname: consistency-auditor\n---\n# Consistency Auditor Agent\n"
                "> **Shared Baseline:** Inherits `GEMINI.md` and `multi-agent-orchestration.md` §2.\n",
                encoding="utf-8",
            )
            (un_cfg / "agents" / "specification-gap-auditor.md").write_text(
                "# Custom User Spec Gap Helper\nZero Plumbwork provenance.\n",
                encoding="utf-8",
            )
            with _mock.patch.object(inst_mod, "request_approval", return_value=True):
                rc_un = inst_mod.uninstall_harness(un_cfg, dry_run=False)
            self.assertEqual(rc_un, 0)
            self.assertFalse((un_cfg / "agents" / "consistency-auditor.md").exists())
            self.assertTrue((un_cfg / "agents" / "specification-gap-auditor.md").is_file())

            # guard.cli _uninstall_init_profile parity
            un_cli_cfg = tmp / "un_cli_cfg"
            (un_cli_cfg / "agents").mkdir(parents=True)
            (un_cli_cfg / "agents" / "consistency-auditor.md").write_text(
                "---\nname: consistency-auditor\n---\n# Consistency Auditor Agent\n"
                "> **Shared Baseline:** Inherits `GEMINI.md` and `multi-agent-orchestration.md` §2.\n",
                encoding="utf-8",
            )
            (un_cli_cfg / "agents" / "specification-gap-auditor.md").write_text(
                "# Custom User Spec Gap Helper\nZero Plumbwork provenance.\n",
                encoding="utf-8",
            )
            with _mock.patch.object(guard_cli, "request_approval", return_value=True):
                rc_un_cli = guard_cli.cmd_init(argparse.Namespace(
                    target=str(un_cli_cfg), source=str(REPO_ROOT), dry_run=False, no_lock=True, uninstall=True,
                ))
            self.assertEqual(rc_un_cli, 0)
            self.assertFalse((un_cli_cfg / "agents" / "consistency-auditor.md").exists())
            self.assertTrue((un_cli_cfg / "agents" / "specification-gap-auditor.md").is_file())

            # 4. Porter CLI & PorterBridge reject retired agent slugs without --overwrite / force=True
            cand_dir = tmp / "porter_in"
            cand_dir.mkdir()
            cand_agent = cand_dir / "consistency-auditor.md"
            cand_agent.write_text(
                "---\nname: consistency-auditor\ndescription: Legacy auditor\naccess: read-only\ntools:\n  - read_file\n---\n"
                "# Consistency Auditor\nYou are an independent read-only auditor subagent.\n",
                encoding="utf-8",
            )
            p_res = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "porter.py"),
                    "import",
                    str(cand_agent),
                    "--as-agent",
                    "consistency-auditor",
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_res.returncode, 1, p_res.stderr)
            self.assertIn("ADR-0022", p_res.stderr)

            bridge = PorterBridge(target_dir=tmp / "bridge_out")
            rep = bridge.inspect_source(str(cand_agent))
            ok_st, msg_st = bridge.stage_and_ingest(
                str(cand_agent),
                target_name="consistency-auditor",
                force=False,
                expected_sha256=rep["content_sha256"],
            )
            self.assertFalse(ok_st)
            self.assertIn("ADR-0022", msg_st)

            # 5. SuitabilityAnalyzer does not inject retired aliases when parent spec-consistency-auditor is absent
            mini_root = tmp / "mini_root"
            (mini_root / "agents").mkdir(parents=True)
            (mini_root / "agents" / "research.md").write_text("---\nname: research\ndescription: Research\n---\n", encoding="utf-8")
            mini_an = SuitabilityAnalyzer(mini_root)
            self.assertIn("research", mini_an.known_agents)
            self.assertNotIn("consistency-auditor", mini_an.known_agents)
            self.assertNotIn("specification-gap-auditor", mini_an.known_agents)

            # 6. Hook runtime seams: handle_stop skips read-only spec-consistency-auditor; invoke_subagent allows it under Flash
            stop_res = agy_hooks.handle_stop({
                "subagentType": "spec-consistency-auditor",
                "workspaces": [str(REPO_ROOT)],
                "cwd": str(REPO_ROOT),
                "conversationId": "conv-adr0022-stop",
            })
            self.assertEqual(stop_res, {})

            inv_ro = agy_hooks.handle_pre_tool_use({
                "toolName": "invoke_subagent",
                "toolInput": {
                    "TypeName": "spec-consistency-auditor",
                    "Role": "Spec Auditor",
                    "Prompt": "Audit GEMINI.md and skills/harness/SKILL.md",
                    "Model": "inherit",
                },
                "workspaces": [str(REPO_ROOT)],
                "cwd": str(REPO_ROOT),
                "conversationId": "conv-adr0022-inv-ro",
                "modelName": "gemini-flash-worker-agy",
            })
            self.assertEqual(inv_ro.get("decision"), "allow", inv_ro)

            inv_self = agy_hooks.handle_pre_tool_use({
                "toolName": "invoke_subagent",
                "toolInput": {
                    "TypeName": "self",
                    "Role": "Governance Editor",
                    "Prompt": "Edit GEMINI.md and skills/harness/SKILL.md",
                    "Model": "inherit",
                },
                "workspaces": [str(REPO_ROOT)],
                "cwd": str(REPO_ROOT),
                "conversationId": "conv-adr0022-inv-self",
                "modelName": "gemini-flash-worker-agy",
            })
            self.assertEqual(inv_self.get("decision"), "deny", inv_self)

            # PreInvocation path non-collision negative control
            pi_path = agy_hooks.handle_pre_invocation({
                "prompt": "Read agents/spec-consistency-auditor.md",
                "workspace": str(REPO_ROOT),
                "conversationId": "conv-adr0022-neg-path",
            })
            self.assertNotIn("spec-consistency-auditor", json.dumps(pi_path))

            # 7. Active docs Option A + selective Tier-3 matrix parity
            for doc_rel in (
                "GEMINI.md",
                "skills/harness/SKILL.md",
                "skills/harness/references/multi-agent-orchestration.md",
                "skills/audit/SKILL.md",
            ):
                txt = (REPO_ROOT / doc_rel).read_text(encoding="utf-8")
                self.assertIn("code-map audit-bundle", txt, f"{doc_rel} missing code-map audit-bundle")
                self.assertIn("spec-consistency-auditor", txt, f"{doc_rel} missing spec-consistency-auditor")
                self.assertNotIn("at most 15 verified findings", txt, f"{doc_rel} retains flat-15 wording")


if __name__ == "__main__":
    unittest.main()
