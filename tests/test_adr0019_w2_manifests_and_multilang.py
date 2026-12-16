"""
tests/test_adr0019_w2_manifests_and_multilang.py — Hermetic regression suite for ADR-0019 W2
(Paket 3: Python 3.10+ stdlib TOML fallback, semantic manifest diffing for package.json/Cargo.toml/
pyproject.toml, optional [symbols:]/[sections:] authorization scopes + unconditional no-op test
script blocking, unified case-insensitive multi-language test-path discovery, Rust inline
#[cfg(test)] & Python doctest >>> hunk scanners, and multi-language C9 runner-sniffing).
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
import guard.agy_hooks as agy_hooks  # noqa: E402
from guard.test_boundary import AuthorizedModificationScope, TestBoundaryGuard  # noqa: E402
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


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "adr0019-w2@example.com")
    _git(repo, "config", "user.name", "ADR0019 W2 Tester")
    _git(repo, "config", "core.autocrlf", "false")


class _Adr0019W2TempCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="adr0019-w2-")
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


class TestPaket3TomlParserFallback(_Adr0019W2TempCase):
    def test_stdlib_toml_fallback_matches_tomllib_on_complex_cargo_and_pyproject(self) -> None:
        cargo_sample = (
            '# Leading comment\n'
            '[workspace]\n'
            'members = ["crates/core", "crates/cli"]\n'
            'resolver = "2"\n\n'
            '[workspace.dependencies]\n'
            'serde = { version = "1.0.210", features = ["derive"], default-features = false }\n'
            'thiserror = "1.0.64"\n\n'
            '[package]\n'
            'name = "demo-app"\n'
            'version = "0.1.0"\n'
            'edition = "2024"\n'
            'description = """\n'
            'Line one\n'
            'Line \\"two\\"\\\\ok\n'
            '"""\n\n'
            '[dependencies]\n'
            'tokio = { version = "=1.38.0", features = ["rt-multi-thread", "macros"] }\n\n'
            '[[bin]]\n'
            'name = "app"\n'
            'path = "src/main.rs"\n\n'
            '[[bin]]\n'
            'name = "worker"\n'
            'path = "src/worker.rs"\n\n'
            '[target.\'cfg(unix)\'.dependencies]\n'
            'libc = "0.2.155"\n'
            'ts = 2026-01-02t12:34:56.1Z\n'
        )
        pyproject_sample = (
            '[build-system]\n'
            'requires = ["hatchling==1.25.0"]\n'
            'build-backend = "hatchling.build"\n\n'
            '[project]\n'
            'name = "sample-pkg"\n'
            'version = "1.2.3"\n'
            'dependencies = [\n'
            '  "httpx==0.27.2", # inline comment\n'
            '  "pydantic[email]~=2.9.2",\n'
            ']\n\n'
            '[project.optional-dependencies]\n'
            'dev = ["pytest==8.3.2"]\n\n'
            '[tool.ruff]\n'
            'line-length = 120\n'
            'lint.select = ["E", "F"]\n\n'
            '[[tool.mypy.overrides]]\n'
            'module = "legacy.*"\n'
            'disallow_untyped_defs = false\n'
        )
        try:
            import tomllib  # type: ignore[import-not-found]
        except ImportError:
            tomllib = None

        for label, doc in (("Cargo.toml", cargo_sample), ("pyproject.toml", pyproject_sample)):
            with self.subTest(manifest=label):
                fallback_parsed = TestBoundaryGuard._parse_toml_stdlib_fallback(doc)
                with mock.patch.dict(sys.modules, {"tomllib": None}):
                    routed_parsed = TestBoundaryGuard.parse_toml_text(doc)
                self.assertEqual(fallback_parsed, routed_parsed)
                if label == "Cargo.toml":
                    self.assertEqual(fallback_parsed["package"]["edition"], "2024")
                    self.assertEqual(fallback_parsed["dependencies"]["tokio"]["version"], "=1.38.0")
                    self.assertEqual(len(fallback_parsed["bin"]), 2)
                else:
                    self.assertEqual(fallback_parsed["project"]["name"], "sample-pkg")
                    self.assertEqual(fallback_parsed["tool"]["ruff"]["lint"]["select"], ["E", "F"])
                if tomllib is not None:
                    self.assertEqual(fallback_parsed, tomllib.loads(doc))

    def test_stdlib_toml_fallback_fails_closed_on_malformed_inputs(self) -> None:
        bad_samples = [
            "[workspace\nname = 'x'\n",
            "a = 1\na = 2\n",
            "[a]\nx = 1\n[a]\ny = 2\n",
            "a.b = 1\n[a]\nc = 2\n",
            "[a.b]\nx = 1\n[a]\nb.y = 2\n",
            "inline = { a = 1, }\n",
            "inline = { a = 1 }\ninline.b = 2\n",
            'arr = ["a", "b"\n',
            'unclosed = "hello\n',
            "no_equals_here\n",
            "bad_escape = \"\\q\"\n",
            "\ufeffname = 'bom'\n",
            "name = 'cr'\r",
        ]
        for sample in bad_samples:
            with self.subTest(sample=sample.splitlines()[0]):
                with self.assertRaises(ValueError):
                    TestBoundaryGuard._parse_toml_stdlib_fallback(sample)

        # validate_structured_content also uses fallback when tomllib is unavailable (Python 3.10)
        with mock.patch.object(agy_hooks, "tomllib", None):
            self.assertEqual(agy_hooks.validate_structured_content("Cargo.toml", '[package]\nname = "ok"\n'), [])
            bad_issues = agy_hooks.validate_structured_content("Cargo.toml", "[package\nname = 'bad'\n")
            self.assertTrue(any("Malformed TOML syntax" in m for m in bad_issues), bad_issues)


class TestPaket3SemanticManifestDiffing(_Adr0019W2TempCase):
    def _make_repo(self, name: str, files: dict[str, str]) -> Path:
        ws = self.root / name
        _init_git_repo(ws)
        for rel, body in files.items():
            p = ws / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
        _git(ws, "add", ".")
        _git(ws, "commit", "-q", "-m", "base")
        return ws

    def test_package_json_pure_pinned_additions_pass_tdd_while_unpinned_and_config_edits_block(self) -> None:
        base_pkg = json.dumps(
            {
                "name": "demo",
                "version": "1.0.0",
                "scripts": {"test": "vitest run", "build": "tsc -b"},
                "dependencies": {"express": "4.21.0"},
            },
            indent=2,
        ) + "\n"
        ws = self._make_repo("pkg_repo", {"package.json": base_pkg})
        tbg = TestBoundaryGuard(workspace_dir=ws)

        # 1. Pure pinned additions (exact, caret, tilde + new devDependencies section) pass tdd, block bugfix
        good_pkg = json.loads(base_pkg)
        good_pkg["dependencies"]["zod"] = "3.23.8"
        good_pkg["dependencies"]["date-fns"] = "^3.6.0"
        good_pkg["devDependencies"] = {"tsx": "~4.19.1"}
        (ws / "package.json").write_text(json.dumps(good_pkg, indent=2) + "\n", encoding="utf-8")
        rep_tdd = tbg.verify(mode="tdd", base_ref="HEAD")
        self.assertTrue(rep_tdd.is_intact, rep_tdd.violations)
        self.assertEqual(rep_tdd.extended, ["package.json"])
        self.assertFalse(tbg.verify(mode="bugfix", base_ref="HEAD").is_intact)

        # 2. Unpinned ranges (*, latest, >=, 1.x, ||, URL, workspace:*, major-only ^1) must block
        for bad_ver in ("*", "latest", "next", ">=1.0.0", "1.x", "1.*", "1.0.0 || 2.0.0", "https://x.test/a.tgz", "workspace:*", "^1"):
            with self.subTest(bad_ver=bad_ver):
                unpinned = json.loads(base_pkg)
                unpinned["dependencies"]["zod"] = bad_ver
                (ws / "package.json").write_text(json.dumps(unpinned, indent=2) + "\n", encoding="utf-8")
                rep = tbg.verify(mode="tdd", base_ref="HEAD")
                self.assertFalse(rep.is_intact, f"Unpinned version {bad_ver!r} should block")

        # 3. Script/lint/test config mutation alongside pinned dep must block
        mutated_cfg = json.loads(base_pkg)
        mutated_cfg["dependencies"]["zod"] = "3.23.8"
        mutated_cfg["jest"] = {"testPathIgnorePatterns": ["tests"]}
        (ws / "package.json").write_text(json.dumps(mutated_cfg, indent=2) + "\n", encoding="utf-8")
        self.assertFalse(tbg.verify(mode="tdd", base_ref="HEAD").is_intact)

        # 4. Deleting or mutating an existing dependency must block
        downgraded = json.loads(base_pkg)
        downgraded["dependencies"]["express"] = "4.19.0"
        downgraded["dependencies"]["zod"] = "3.23.8"
        (ws / "package.json").write_text(json.dumps(downgraded, indent=2) + "\n", encoding="utf-8")
        self.assertFalse(tbg.verify(mode="tdd", base_ref="HEAD").is_intact)

        # 5. Malformed JSON fails closed
        (ws / "package.json").write_text('{"name": "demo", ', encoding="utf-8")
        self.assertFalse(tbg.verify(mode="tdd", base_ref="HEAD").is_intact)

    def test_cargo_toml_pure_pinned_additions_pass_both_native_and_py310_fallback(self) -> None:
        base_cargo = (
            '[workspace]\n'
            'members = ["crates/a"]\n'
            '[workspace.dependencies]\n'
            'thiserror = "1.0.64"\n\n'
            '[package]\n'
            'name = "demo"\n'
            'version = "0.1.0"\n'
            'edition = "2024"\n\n'
            '[dependencies]\n'
            'serde = "1.0.210"\n'
        )
        ws = self._make_repo("cargo_repo", {"Cargo.toml": base_cargo})
        tbg = TestBoundaryGuard(workspace_dir=ws)

        good_cargo = (
            '[workspace]\n'
            'members = ["crates/a"]\n'
            '[workspace.dependencies]\n'
            'thiserror = "1.0.64"\n'
            'tracing = "0.1.40"\n\n'
            '[package]\n'
            'name = "demo"\n'
            'version = "0.1.0"\n'
            'edition = "2024"\n\n'
            '[dependencies]\n'
            'serde = "1.0.210"\n'
            'tokio = { version = "=1.38.0", features = ["rt-multi-thread"], default-features = false }\n'
            'anyhow = { workspace = true }\n\n'
            '[dev-dependencies]\n'
            'tempfile = "3.13.0"\n'
        )
        (ws / "Cargo.toml").write_text(good_cargo, encoding="utf-8")
        rep_native = tbg.verify(mode="tdd", base_ref="HEAD")
        self.assertTrue(rep_native.is_intact, rep_native.violations)
        self.assertEqual(rep_native.extended, ["Cargo.toml"])

        # Same check under Python 3.10 (tomllib absent)
        with mock.patch.dict(sys.modules, {"tomllib": None}):
            rep_310 = tbg.verify(mode="tdd", base_ref="HEAD")
        self.assertTrue(rep_310.is_intact, rep_310.violations)

        # Unpinned versions, git/path overrides, and lint/profile/feature/build-dep mutations must block
        bad_variants = [
            base_cargo + 'rand = "*"\n',
            base_cargo + 'rand = "latest"\n',
            base_cargo + 'rand = ">=0.8"\n',
            base_cargo + 'rand = { git = "https://github.com/example/rand" }\n',
            base_cargo + 'rand = { path = "../local_rand" }\n',
            base_cargo + 'tokio = "1.38.0"\n\n[lints.rust]\nunsafe_code = "allow"\n',
            base_cargo + 'tokio = "1.38.0"\n\n[profile.test]\nopt-level = 0\n',
            base_cargo + 'tokio = "1.38.0"\n\n[build-dependencies]\ncc = "1.1.0"\n',
            base_cargo.replace('serde = "1.0.210"', 'serde = "1.0.100"') + 'tokio = "1.38.0"\n',
        ]
        for idx, variant in enumerate(bad_variants):
            with self.subTest(variant=idx):
                (ws / "Cargo.toml").write_text(variant, encoding="utf-8")
                self.assertFalse(tbg.verify(mode="tdd", base_ref="HEAD").is_intact)

    def test_pyproject_toml_pure_pinned_additions_pass_while_unpinned_and_tool_edits_block(self) -> None:
        base_py = (
            '[build-system]\n'
            'requires = ["setuptools==75.1.0"]\n'
            'build-backend = "setuptools.build_meta"\n\n'
            '[project]\n'
            'name = "demo"\n'
            'version = "0.1.0"\n'
            'dependencies = ["click==8.1.7"]\n\n'
            '[tool.pytest.ini_options]\n'
            'addopts = "-q"\n'
        )
        ws = self._make_repo("py_repo", {"pyproject.toml": base_py})
        tbg = TestBoundaryGuard(workspace_dir=ws)

        good_py = (
            '[build-system]\n'
            'requires = ["setuptools==75.1.0"]\n'
            'build-backend = "setuptools.build_meta"\n\n'
            '[project]\n'
            'name = "demo"\n'
            'version = "0.1.0"\n'
            'dependencies = [\n'
            '    "click==8.1.7",\n'
            '    "httpx==0.27.2",\n'
            '    "pydantic[email]~=2.9.2; python_version >= \'3.10\'",\n'
            ']\n\n'
            '[project.optional-dependencies]\n'
            'dev = ["pytest==8.3.2"]\n\n'
            '[tool.pytest.ini_options]\n'
            'addopts = "-q"\n'
        )
        (ws / "pyproject.toml").write_text(good_py, encoding="utf-8")
        rep = tbg.verify(mode="tdd", base_ref="HEAD")
        self.assertTrue(rep.is_intact, rep.violations)
        self.assertEqual(rep.extended, ["pyproject.toml"])

        with mock.patch.dict(sys.modules, {"tomllib": None}):
            self.assertTrue(tbg.verify(mode="tdd", base_ref="HEAD").is_intact)

        bad_variants = [
            # Bare unpinned package
            base_py.replace('["click==8.1.7"]', '["click==8.1.7", "httpx"]'),
            # Open lower range
            base_py.replace('["click==8.1.7"]', '["click==8.1.7", "httpx>=0.27.0"]'),
            # Wildcard pin
            base_py.replace('["click==8.1.7"]', '["click==8.1.7", "httpx==0.27.*"]'),
            # Duplicate existing package shadowing
            base_py.replace('["click==8.1.7"]', '["click==8.1.7", "Click==7.0.0"]'),
            # Direct URL dep
            base_py.replace('["click==8.1.7"]', '["click==8.1.7", "evil @ https://evil.example/a.whl"]'),
            # Tool pytest mutation alongside pinned dep
            base_py.replace('["click==8.1.7"]', '["click==8.1.7", "httpx==0.27.2"]').replace('addopts = "-q"', 'addopts = "-k none"'),
            # Build-system mutation alongside pinned dep
            base_py.replace('["click==8.1.7"]', '["click==8.1.7", "httpx==0.27.2"]').replace("setuptools==75.1.0", "setuptools==70.0.0"),
        ]
        for idx, variant in enumerate(bad_variants):
            with self.subTest(variant=idx):
                (ws / "pyproject.toml").write_text(variant, encoding="utf-8")
                self.assertFalse(tbg.verify(mode="tdd", base_ref="HEAD").is_intact)

    def test_pyproject_poetry_and_dependency_groups_plus_cross_section_shadowing(self) -> None:
        base_poetry = (
            '[tool.poetry]\nname = "demo"\nversion = "0.1.0"\n\n'
            '[tool.poetry.dependencies]\npython = "^3.10"\npytest = "8.3.2"\n\n'
            '[tool.poetry.group.dev.dependencies]\nruff = "0.7.0"\n\n'
            '[dependency-groups]\ndev = ["mypy==1.12.0"]\n\n'
            '[tool.ruff]\nline-length = 100\n'
        )
        ws = self._make_repo(
            "shadow_repo",
            {
                "pyproject.toml": base_poetry,
                "package.json": json.dumps({"name": "app", "dependencies": {"lodash": "4.17.21"}}, indent=2) + "\n",
                "Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\n[dependencies]\nserde_json = "1.0.128"\n',
            },
        )
        tbg = TestBoundaryGuard(workspace_dir=ws)

        # 1. Pure pinned Poetry & PEP 735 dependency-groups additions pass
        good_poetry = (
            base_poetry
            .replace('pytest = "8.3.2"\n', 'pytest = "8.3.2"\nhttpx = "0.27.2"\n')
            .replace('ruff = "0.7.0"\n', 'ruff = "0.7.0"\nblack = { version = "24.8.0", optional = true }\n')
            .replace('dev = ["mypy==1.12.0"]\n', 'dev = ["mypy==1.12.0", "coverage==7.6.1"]\n')
        )
        (ws / "pyproject.toml").write_text(good_poetry, encoding="utf-8")
        self.assertTrue(tbg.verify(mode="tdd", base_ref="HEAD").is_intact)

        # 2. Poetry/PEP-735 negative controls & cross-section shadowing block
        bad_poetry_variants = [
            base_poetry.replace('pytest = "8.3.2"\n', 'pytest = "8.3.2"\nPyTest = "1.0.0"\n'),
            base_poetry.replace('ruff = "0.7.0"\n', 'ruff = "0.7.0"\npython = "^3.12"\n'),
            base_poetry.replace('pytest = "8.3.2"\n', 'pytest = "8.3.2"\nevil = { git = "https://x.test/e" }\n'),
            base_poetry.replace('dev = ["mypy==1.12.0"]\n', 'dev = ["mypy==1.12.0"]\nempty = []\n'),
            base_poetry.replace('dev = ["mypy==1.12.0"]\n', 'dev = ["mypy==1.12.0", "pytest==7.0.0"]\n'),
            good_poetry.replace("line-length = 100", "line-length = 120"),
        ]
        for idx, var in enumerate(bad_poetry_variants):
            with self.subTest(poetry_bad=idx):
                (ws / "pyproject.toml").write_text(var, encoding="utf-8")
                self.assertFalse(tbg.verify(mode="tdd", base_ref="HEAD").is_intact)
        (ws / "pyproject.toml").write_text(base_poetry, encoding="utf-8")

        # 3. Cross-section shadowing in package.json (optionalDependencies.lodash) blocks
        (ws / "package.json").write_text(
            json.dumps(
                {"name": "app", "dependencies": {"lodash": "4.17.21"}, "optionalDependencies": {"lodash": "4.0.0"}},
                indent=2,
            ) + "\n",
            encoding="utf-8",
        )
        self.assertFalse(tbg.verify(mode="tdd", base_ref="HEAD").is_intact)
        (ws / "package.json").write_text(json.dumps({"name": "app", "dependencies": {"lodash": "4.17.21"}}, indent=2) + "\n", encoding="utf-8")

        # 4. Cross-section / hyphen-underscore / package-alias shadowing in Cargo.toml blocks
        for idx, cargo_bad in enumerate(
            (
                '[package]\nname = "app"\nversion = "0.1.0"\n[dependencies]\nserde_json = "1.0.128"\n[dev-dependencies]\nserde_json = "1.0.128"\n',
                '[package]\nname = "app"\nversion = "0.1.0"\n[dependencies]\nserde_json = "1.0.128"\nserde-json = "1.0.0"\n',
                '[package]\nname = "app"\nversion = "0.1.0"\n[dependencies]\nserde_json = "1.0.128"\nalias = { package = "serde_json", version = "1.0.0" }\n',
            )
        ):
            with self.subTest(cargo_shadow=idx):
                (ws / "Cargo.toml").write_text(cargo_bad, encoding="utf-8")
                self.assertFalse(tbg.verify(mode="tdd", base_ref="HEAD").is_intact)


class TestPaket3ScopedAuthAndNoOpTestScripts(_Adr0019W2TempCase):
    def test_parse_authorized_scopes_backward_compatible_and_fail_closed_on_empty_tag(self) -> None:
        md = (
            "# Tasks\n"
            "## Authorized Test Modifications\n"
            "- `tests/test_legacy.py`: unscoped legacy entry\n"
            "- `tests/test_whole.py` [scope: file]: explicit whole-file opt-in\n"
            "- `tests/test_auth.py` [symbols: test_login, TestAuth.test_logout]: auth contract\n"
            "- `package.json` [sections: scripts.build, dependencies]: build pipeline\n"
            "- `tests/test_empty.py` [symbols: ]: empty scope must fail closed\n"
        )
        scopes = TestBoundaryGuard.parse_authorized_scopes_text(md)
        self.assertEqual(
            TestBoundaryGuard.parse_authorized_tasks_text(md),
            {"tests/test_legacy.py", "tests/test_whole.py", "tests/test_auth.py", "package.json", "tests/test_empty.py"},
        )
        # ADR-0029 (A2 / F-05): bare unscoped entries fail closed (`missing_scope=True`); explicit `[scope: file]` allows whole-file
        self.assertTrue(scopes["tests/test_legacy.py"].is_scoped)
        self.assertTrue(scopes["tests/test_legacy.py"].missing_scope)
        self.assertFalse(scopes["tests/test_legacy.py"].allows_modification)
        self.assertFalse(scopes["tests/test_whole.py"].is_scoped)
        self.assertTrue(scopes["tests/test_whole.py"].allows_whole_file)
        self.assertEqual(scopes["tests/test_auth.py"].symbols, frozenset({"test_login", "TestAuth.test_logout"}))
        self.assertEqual(scopes["package.json"].sections, frozenset({"scripts.build", "dependencies"}))
        self.assertTrue(scopes["tests/test_empty.py"].is_scoped)
        self.assertEqual(scopes["tests/test_empty.py"].symbols, frozenset())

        # Inline heading with commas inside [symbols: a, b] must not split mid-tag
        inline_md = "## Authorized Test Modifications: tests/test_a.py [symbols: test_one, test_two]: reason, tests/test_b.py [scope: file]: r2\n"
        inline_scopes = TestBoundaryGuard.parse_authorized_scopes_text(inline_md)
        self.assertEqual(inline_scopes["tests/test_a.py"].symbols, frozenset({"test_one", "test_two"}))
        self.assertFalse(inline_scopes["tests/test_b.py"].is_scoped)
        self.assertTrue(inline_scopes["tests/test_b.py"].allows_whole_file)

        # Typoed or unclosed scope tags MUST fail closed (never downgrade to unscoped full-file auth)
        malformed_md = (
            "## Authorized Test Modifications\n"
            "- `tests/test_typo1.py` [symbol: test_x]: typo\n"
            "- `tests/test_typo2.py` [section: scripts]: typo\n"
            "- `tests/test_unclosed.py` [symbols: test_x\n"
            "<!-- - `tests/test_commented.py`: ignored -->\n"
            "```markdown\n- `tests/test_fenced.py`: ignored\n```\n"
        )
        mal_scopes = TestBoundaryGuard.parse_authorized_scopes_text(malformed_md)
        for bad_p in ("tests/test_typo1.py", "tests/test_typo2.py", "tests/test_unclosed.py"):
            self.assertTrue(mal_scopes[bad_p].is_scoped, bad_p)
            self.assertEqual(mal_scopes[bad_p].symbols, frozenset(), bad_p)
        self.assertNotIn("tests/test_commented.py", mal_scopes)
        self.assertNotIn("tests/test_fenced.py", mal_scopes)

    def test_symbol_scoped_python_authorization_allows_in_scope_and_blocks_out_of_scope(self) -> None:
        ws = self.root / "scoped_py_repo"
        _init_git_repo(ws)
        (ws / "tests").mkdir()
        orig_test = (
            "EXPECTED = 10\n\n"
            "class TestAuth:\n"
            "    def test_login(self):\n"
            "        assert EXPECTED == 10\n\n"
            "    def test_logout(self):\n"
            "        assert 2 == 2\n\n"
            "class TestOther:\n"
            "    def test_login(self):\n"
            "        assert 3 == 3\n"
        )
        (ws / "tests" / "test_auth.py").write_text(orig_test, encoding="utf-8")
        (ws / "tasks.md").write_text(
            "## Authorized Test Modifications\n"
            "- `tests/test_auth.py` [symbols: TestAuth.test_login]: updated login assertion\n",
            encoding="utf-8",
        )
        _git(ws, "add", ".")
        _git(ws, "commit", "-q", "-m", "base")

        tbg = TestBoundaryGuard(workspace_dir=ws)
        scopes = TestBoundaryGuard.load_authorized_scopes_from_tasks_md(ws)

        # 1. Editing strictly inside TestAuth.test_login passes
        in_scope = orig_test.replace("assert EXPECTED == 10", "assert EXPECTED == 10 and True")
        (ws / "tests" / "test_auth.py").write_text(in_scope, encoding="utf-8")
        rep_ok = tbg.verify(mode="tdd", base_ref="HEAD", authorized_scopes=scopes)
        self.assertTrue(rep_ok.is_intact, rep_ok.violations)
        diff_ok = _git(ws, "diff", "-U0", "HEAD")
        self.assertEqual(agy_hooks.inspect_git_diff(diff_ok, workspace=ws), [])

        # 2. Editing sibling TestAuth.test_logout blocks (out of scope)
        out_sibling = orig_test.replace("assert 2 == 2", "assert 2 == 3")
        (ws / "tests" / "test_auth.py").write_text(out_sibling, encoding="utf-8")
        rep_sib = tbg.verify(mode="tdd", base_ref="HEAD", authorized_scopes=scopes)
        self.assertFalse(rep_sib.is_intact)
        self.assertTrue(any("exceeded declared scope" in v for v in rep_sib.violations), rep_sib.violations)
        diff_sib = _git(ws, "diff", "-U0", "HEAD")
        self.assertTrue(
            any("Out-of-scope" in f for f in agy_hooks.inspect_git_diff(diff_sib, workspace=ws)),
            agy_hooks.inspect_git_diff(diff_sib, workspace=ws),
        )

        # 3. Qualified TestAuth.test_login must NOT authorize TestOther.test_login
        out_other_cls = orig_test.replace("assert 3 == 3", "assert 3 == 4")
        (ws / "tests" / "test_auth.py").write_text(out_other_cls, encoding="utf-8")
        self.assertFalse(tbg.verify(mode="tdd", base_ref="HEAD", authorized_scopes=scopes).is_intact)

        # 4. Editing module constant outside scope blocks
        out_const = orig_test.replace("EXPECTED = 10", "EXPECTED = 99")
        (ws / "tests" / "test_auth.py").write_text(out_const, encoding="utf-8")
        self.assertFalse(tbg.verify(mode="tdd", base_ref="HEAD", authorized_scopes=scopes).is_intact)

        # 5. Adding skip marker inside authorized symbol still blocks (Rule 9)
        skip_in_scope = orig_test.replace(
            "    def test_login(self):\n        assert EXPECTED == 10",
            "    @pytest.mark.sk" + "ip(reason='nope')\n    def test_login(self):\n        assert EXPECTED == 10",
        )
        (ws / "tests" / "test_auth.py").write_text(skip_in_scope, encoding="utf-8")
        rep_skip = tbg.verify(mode="tdd", base_ref="HEAD", authorized_scopes=scopes)
        self.assertFalse(rep_skip.is_intact)
        self.assertTrue(any("weakening" in v for v in rep_skip.violations), rep_skip.violations)

        # 6. Snapshot persistence preserves [symbols: ...] scope (both in-scope pass and out-of-scope block)
        (ws / "tests" / "test_auth.py").write_text(orig_test, encoding="utf-8")
        tbg.snapshot()
        (ws / "tests" / "test_auth.py").write_text(in_scope, encoding="utf-8")
        self.assertTrue(tbg.verify(mode="tdd").is_intact)
        (ws / "tests" / "test_auth.py").write_text(out_sibling, encoding="utf-8")
        rep_snap_oos = tbg.verify(mode="tdd")
        self.assertFalse(rep_snap_oos.is_intact)
        self.assertTrue(any("exceeded declared scope" in v for v in rep_snap_oos.violations), rep_snap_oos.violations)

        # 6b. Deleting a scoped test file must block in BOTH TestBoundaryGuard.verify and inspect_git_diff
        (ws / "tests" / "test_auth.py").unlink()
        self.assertFalse(tbg.verify(mode="tdd", base_ref="HEAD", authorized_scopes=scopes).is_intact)
        del_diff = _git(ws, "diff", "-U0", "HEAD")
        del_findings = agy_hooks.inspect_git_diff(del_diff, workspace=ws)
        self.assertTrue(any("Out-of-scope" in f or "deleted" in f.lower() for f in del_findings), del_findings)
        (ws / "tests" / "test_auth.py").write_text(orig_test, encoding="utf-8")

        # 7. Empty [symbols: ] fails closed on a repo without prior unscoped/wider HEAD authorization
        ws_empty = self.root / "scoped_py_empty"
        _init_git_repo(ws_empty)
        (ws_empty / "tests").mkdir()
        (ws_empty / "tests" / "test_auth.py").write_text(orig_test, encoding="utf-8")
        (ws_empty / "tasks.md").write_text(
            "## Authorized Test Modifications\n- `tests/test_auth.py` [symbols: ]: empty\n",
            encoding="utf-8",
        )
        _git(ws_empty, "add", ".")
        _git(ws_empty, "commit", "-q", "-m", "base")
        (ws_empty / "tests" / "test_auth.py").write_text(in_scope, encoding="utf-8")
        tbg_empty = TestBoundaryGuard(workspace_dir=ws_empty)
        self.assertFalse(
            tbg_empty.verify(
                mode="tdd",
                base_ref="HEAD",
                authorized_scopes=TestBoundaryGuard.load_authorized_scopes_from_tasks_md(ws_empty),
            ).is_intact
        )

    def test_symbol_scoped_non_python_js_test_authorization(self) -> None:
        ws = self.root / "scoped_js_repo"
        _init_git_repo(ws)
        (ws / "src").mkdir()
        orig_js = (
            'it("rejects expired token", () => {\n'
            '  expect(checkToken("old")).toBe(false);\n'
            '});\n\n'
            'it("accepts valid token", () => {\n'
            '  expect(checkToken("ok")).toBe(true);\n'
            '});\n'
        )
        (ws / "src" / "auth.test.ts").write_text(orig_js, encoding="utf-8")
        (ws / "tasks.md").write_text(
            "## Authorized Test Modifications\n"
            "- `src/auth.test.ts` [symbols: rejects expired token]: error message update\n",
            encoding="utf-8",
        )
        _git(ws, "add", ".")
        _git(ws, "commit", "-q", "-m", "base")

        tbg = TestBoundaryGuard(workspace_dir=ws)
        scopes = TestBoundaryGuard.load_authorized_scopes_from_tasks_md(ws)

        (ws / "src" / "auth.test.ts").write_text(
            orig_js.replace('toBe(false)', 'toBe("expired")'), encoding="utf-8"
        )
        self.assertTrue(tbg.verify(mode="tdd", base_ref="HEAD", authorized_scopes=scopes).is_intact)

        (ws / "src" / "auth.test.ts").write_text(
            orig_js.replace('toBe(true)', 'toBe(false)'), encoding="utf-8"
        )
        self.assertFalse(tbg.verify(mode="tdd", base_ref="HEAD", authorized_scopes=scopes).is_intact)

        # Unmatched `{` inside a string literal in authorized test must NOT leak authorization to sibling test
        brace_trick = orig_js.replace(
            'expect(checkToken("old")).toBe(false);',
            'const s = "{";\n  expect(checkToken("old")).toBe(false);',
        ).replace('toBe(true)', 'toBe(false)')
        (ws / "src" / "auth.test.ts").write_text(brace_trick, encoding="utf-8")
        self.assertFalse(tbg.verify(mode="tdd", base_ref="HEAD", authorized_scopes=scopes).is_intact)

        # Single-line Ruby `it "..." do ... end` must not leak into sibling Ruby test
        rb_old = 'it "first" do expect(1).to eq(1) end\nit "second" do\n  expect(2).to eq(2)\nend\n'
        rb_new = rb_old.replace("eq(2)", "eq(3)")
        rb_scope = AuthorizedModificationScope(path="spec/a_spec.rb", symbols=frozenset({"first"}))
        self.assertTrue(TestBoundaryGuard.check_scoped_authorization("spec/a_spec.rb", rb_old, rb_new, rb_scope))

    def test_section_scoped_manifest_auth_and_unconditional_noop_test_script_block(self) -> None:
        ws = self.root / "scoped_manifest_repo"
        _init_git_repo(ws)
        base_pkg = json.dumps(
            {
                "name": "demo",
                "scripts": {"test": "vitest run", "build": "tsc -b"},
                "dependencies": {"express": "4.21.0"},
            },
            indent=2,
        ) + "\n"
        base_py = (
            '[project]\nname = "demo"\nversion = "0.1.0"\n\n'
            '[tool.ruff]\nline-length = 100\n\n'
            '[tool.pytest.ini_options]\naddopts = "-q"\n\n'
            '[tool.pdm.scripts]\ntest = "pytest -q"\n'
        )
        base_cargo = (
            '[package]\nname = "demo"\nversion = "0.1.0"\n\n'
            '[lints.rust]\nunsafe_code = "deny"\n'
        )
        (ws / "package.json").write_text(base_pkg, encoding="utf-8")
        (ws / "pyproject.toml").write_text(base_py, encoding="utf-8")
        (ws / "Cargo.toml").write_text(base_cargo, encoding="utf-8")
        (ws / "tasks.md").write_text(
            "## Authorized Test Modifications\n"
            "- `package.json` [sections: scripts.build]: update build script\n"
            "- `pyproject.toml` [sections: tool.ruff]: bump line length\n"
            "- `Cargo.toml` [sections: package]: bump version\n",
            encoding="utf-8",
        )
        _git(ws, "add", ".")
        _git(ws, "commit", "-q", "-m", "base")

        tbg = TestBoundaryGuard(workspace_dir=ws)
        scopes = TestBoundaryGuard.load_authorized_scopes_from_tasks_md(ws)

        # 1. In-scope section edits pass (including Cargo.toml)
        ok_pkg = json.loads(base_pkg)
        ok_pkg["scripts"]["build"] = "tsc -b --pretty"
        (ws / "package.json").write_text(json.dumps(ok_pkg, indent=2) + "\n", encoding="utf-8")
        (ws / "pyproject.toml").write_text(base_py.replace("line-length = 100", "line-length = 120"), encoding="utf-8")
        (ws / "Cargo.toml").write_text(base_cargo.replace('version = "0.1.0"', 'version = "0.2.0"'), encoding="utf-8")
        rep_ok = tbg.verify(mode="tdd", base_ref="HEAD", authorized_scopes=scopes)
        self.assertTrue(rep_ok.is_intact, rep_ok.violations)

        # 2. Out-of-scope section edits block in BOTH TestBoundaryGuard.verify AND inspect_git_diff
        (ws / "pyproject.toml").write_text(base_py.replace('addopts = "-q"', 'addopts = "-k none"'), encoding="utf-8")
        (ws / "Cargo.toml").write_text(base_cargo.replace('unsafe_code = "deny"', 'unsafe_code = "allow"'), encoding="utf-8")
        self.assertFalse(tbg.verify(mode="tdd", base_ref="HEAD", authorized_scopes=scopes).is_intact)
        diff_oos_mf = _git(ws, "diff", "-U0", "HEAD")
        mf_oos_findings = agy_hooks.inspect_git_diff(diff_oos_mf, workspace=ws)
        self.assertTrue(any("Cargo.toml" in f and "Out-of-scope" in f for f in mf_oos_findings), mf_oos_findings)
        self.assertTrue(any("pyproject.toml" in f and "Out-of-scope" in f for f in mf_oos_findings), mf_oos_findings)
        (ws / "pyproject.toml").write_text(base_py, encoding="utf-8")
        (ws / "Cargo.toml").write_text(base_cargo, encoding="utf-8")

        # Empty [sections: ] fails closed
        self.assertTrue(
            TestBoundaryGuard.check_scoped_authorization(
                "Cargo.toml",
                base_cargo,
                base_cargo.replace("0.1.0", "0.2.0"),
                AuthorizedModificationScope(path="Cargo.toml", sections=frozenset()),
            )
        )

        # 3. Unconditional no-op manifest test-script block — EVEN WHEN package.json / scripts.test IS AUTHORIZED!
        full_auth_scopes = {
            "package.json": AuthorizedModificationScope(path="package.json"),
            "pyproject.toml": AuthorizedModificationScope(path="pyproject.toml"),
        }
        scoped_test_auth = {
            "package.json": AuthorizedModificationScope(path="package.json", sections=frozenset({"scripts.test", "scripts.test:unit"})),
        }
        noop_cmds = [
            "echo ok",
            "true",
            ":",
            "exit 0",
            "echo 'tests pass' && exit 0",
            "(true && true)",
            "{ true; }",
            "sh -e -c 'true'",
            "env -i true",
            "node -e 'process.exit(0)'",
            "node -p 0",
            "python3 -c 'raise SystemExit(0)'",
            "vitest run || true",
            "vitest run || (true && true)",
            "vitest run | true",
            "vitest run &",
            "vitest run; true && true",
            "exit 0; vitest run",
            "if vitest run; then :; fi",
            "",
        ]
        for cmd in noop_cmds:
            with self.subTest(noop_cmd=cmd):
                sab = json.loads(base_pkg)
                sab["scripts"]["test"] = cmd
                (ws / "package.json").write_text(json.dumps(sab, indent=2) + "\n", encoding="utf-8")
                rep_unscoped = tbg.verify(mode="tdd", base_ref="HEAD", authorized_scopes=full_auth_scopes)
                self.assertFalse(rep_unscoped.is_intact, f"No-op script {cmd!r} bypassed unscoped auth")
                self.assertTrue(any("no-op" in v.lower() or "masked" in v.lower() or "exit 0" in v.lower() or "empty" in v.lower() for v in rep_unscoped.violations), rep_unscoped.violations)
                rep_scoped = tbg.verify(mode="tdd", base_ref="HEAD", authorized_scopes=scoped_test_auth)
                self.assertFalse(rep_scoped.is_intact, f"No-op script {cmd!r} bypassed scoped scripts.test auth")
                diff_txt = _git(ws, "diff", "-U0", "HEAD")
                diff_findings = agy_hooks.inspect_git_diff(diff_txt, workspace=ws)
                self.assertTrue(any("no-op" in f.lower() for f in diff_findings), diff_findings)

        # Sub-script `scripts.test:unit = "true"` also blocks under scoped authorization
        sab_sub = json.loads(base_pkg)
        sab_sub["scripts"]["test:unit"] = "true"
        (ws / "package.json").write_text(json.dumps(sab_sub, indent=2) + "\n", encoding="utf-8")
        self.assertFalse(tbg.verify(mode="tdd", base_ref="HEAD", authorized_scopes=scoped_test_auth).is_intact)

        # 4. Legitimate runner swap under scripts.test authorization passes (including echo && real runner)
        for legit_cmd in ("vitest run --reporter=verbose", "echo 'running' && vitest run"):
            with self.subTest(legit_cmd=legit_cmd):
                legit = json.loads(base_pkg)
                legit["scripts"]["test"] = legit_cmd
                (ws / "package.json").write_text(json.dumps(legit, indent=2) + "\n", encoding="utf-8")
                rep_legit = tbg.verify(mode="tdd", base_ref="HEAD", authorized_scopes=scoped_test_auth)
                self.assertTrue(rep_legit.is_intact, rep_legit.violations)
        (ws / "package.json").write_text(base_pkg, encoding="utf-8")

        # 5. pyproject.toml PDM composite/call, Poe expr/sequence, and Hatch `- pytest` block unconditionally
        py_noop_variants = [
            base_py.replace('test = "pytest -q"', 'test = "true"'),
            base_py.replace('test = "pytest -q"', 'test = { composite = ["true"] }'),
            base_py.replace('test = "pytest -q"', 'test = { call = "sys:exit(0)" }'),
            base_py + '\n[tool.poe.tasks]\ntest = { expr = "0" }\n',
            base_py + '\n[tool.poe.tasks]\ntest = { sequence = [{ cmd = "true" }] }\n',
            base_py + '\n[tool.hatch.envs.default.scripts]\ntest = "- pytest"\n',
        ]
        for idx, py_var in enumerate(py_noop_variants):
            with self.subTest(py_noop=idx):
                (ws / "pyproject.toml").write_text(py_var, encoding="utf-8")
                rep_py_noop = tbg.verify(mode="tdd", base_ref="HEAD", authorized_scopes=full_auth_scopes)
                self.assertFalse(rep_py_noop.is_intact, f"py_noop variant {idx} passed")
                self.assertTrue(any("no-op" in v.lower() for v in rep_py_noop.violations), rep_py_noop.violations)

    def test_write_guard_forces_ask_when_widening_scope_tag_in_tasks_md(self) -> None:
        ws = self.root / "wg_scope_ws"
        _init_git_repo(ws)
        (ws / "tests").mkdir()
        (ws / "tests" / "test_auth.py").write_text("def test_login():\n    assert 1 == 1\n", encoding="utf-8")
        tasks = ws / "tasks.md"
        tasks.write_text(
            "# Plan\n- [ ] Step 1\n\n"
            "## Authorized Test Modifications\n"
            "- `tests/test_auth.py` [symbols: test_login]: initial\n",
            encoding="utf-8",
        )
        _git(ws, "add", ".")
        _git(ws, "commit", "-q", "-m", "base")

        # 1. Widening [symbols: test_login] -> [symbols: test_login, test_logout] triggers force_ask
        res = agy_hooks.handle_pre_tool_use(
            {
                "workspacePaths": [str(ws)],
                "toolCall": {
                    "name": "edit_file",
                    "args": {
                        "Path": str(tasks),
                        "Target": "- `tests/test_auth.py` [symbols: test_login]: initial",
                        "Replacement": "- `tests/test_auth.py` [symbols: test_login, test_logout]: widened",
                    },
                },
            }
        )
        self.assertEqual(res.get("decision"), "force_ask")

        # 2. Removing [symbols: test_login] (widening to whole file) triggers force_ask
        res_rem = agy_hooks.handle_pre_tool_use(
            {
                "workspacePaths": [str(ws)],
                "toolCall": {
                    "name": "edit_file",
                    "args": {
                        "Path": str(tasks),
                        "Target": "- `tests/test_auth.py` [symbols: test_login]: initial",
                        "Replacement": "- `tests/test_auth.py`: whole file",
                    },
                },
            }
        )
        self.assertEqual(res_rem.get("decision"), "force_ask")

        # 3. Unrelated tasks.md checklist edit passes without force_ask
        res_unrel = agy_hooks.handle_pre_tool_use(
            {
                "workspacePaths": [str(ws)],
                "toolCall": {
                    "name": "edit_file",
                    "args": {
                        "Path": str(tasks),
                        "Target": "- [ ] Step 1",
                        "Replacement": "- [x] Step 1",
                    },
                },
            }
        )
        self.assertEqual(res_unrel.get("decision"), "allow")

        # 4. Stale-reset on clean repo with inline `[symbols: test_1, test_2]` succeeds
        tasks.write_text("## Authorized Test Modifications: tests/test_auth.py [symbols: test_1, test_2]: done\n", encoding="utf-8")
        (ws / "HANDOFF.md").write_text("# Handoff\n**Status:** `[COMPLETE]`\n", encoding="utf-8")
        _git(ws, "add", ".")
        _git(ws, "commit", "-q", "-m", "inline complete")
        res_reset = agy_hooks.handle_pre_tool_use(
            {
                "workspacePaths": [str(ws)],
                "toolCall": {
                    "name": "write_file",
                    "args": {"Path": str(tasks), "Content": "# Fresh Campaign\n- [ ] W1\n"},
                },
            }
        )
        self.assertEqual(res_reset.get("decision"), "allow")

    def test_verify_invariants_base_ref_rejects_untrusted_working_tree_tasks_md(self) -> None:
        ws = self.root / "ci_base_ref_repo"
        _init_git_repo(ws)
        (ws / "tests").mkdir()
        (ws / "tests" / "test_core.py").write_text("def test_core():\n    assert 2 + 2 == 4\n", encoding="utf-8")
        _git(ws, "add", ".")
        _git(ws, "commit", "-q", "-m", "base")

        # Untrusted PR adds tasks.md self-authorizing tests/test_core.py and weakens test_core
        (ws / "tasks.md").write_text("## Authorized Test Modifications\n- `tests/test_core.py`: self-auth\n", encoding="utf-8")
        (ws / "tests" / "test_core.py").write_text("def test_core():\n    assert 2 + 2 == 5\n", encoding="utf-8")
        self.assertEqual(verify_invariants.main(["--base-ref", "HEAD", "--path", str(ws)]), 1)

    def test_linked_git_worktree_inherits_scoped_authorization(self) -> None:
        main_ws = self.root / "wt_main"
        wt_ws = self.root / "wt_share"
        _init_git_repo(main_ws)
        (main_ws / "tests").mkdir()
        orig = "def add(x, y):\n    return x + y\n\ndef test_a():\n    assert add(1, 2) == 3\n\ndef test_b():\n    assert add(2, 2) == 4\n"
        (main_ws / "tests" / "test_wt.py").write_text(orig, encoding="utf-8")
        _git(main_ws, "add", ".")
        _git(main_ws, "commit", "-q", "-m", "base")
        _git(main_ws, "worktree", "add", "-q", str(wt_ws), "-b", "feature-wt")
        # Only main repo has tasks.md with scoped auth; linked worktree inherits it
        (main_ws / "tasks.md").write_text(
            "## Authorized Test Modifications\n- `tests/test_wt.py` [symbols: test_a]: worktree auth\n",
            encoding="utf-8",
        )

        # In-scope edit in linked worktree passes
        (wt_ws / "tests" / "test_wt.py").write_text(orig.replace("add(1, 2) == 3", "add(1, 2) == 4"), encoding="utf-8")
        self.assertEqual(agy_hooks.handle_stop({"workspacePaths": [str(wt_ws)], "conversationId": "wt-ok"}), {})

        # Out-of-scope sibling edit in linked worktree blocks
        (wt_ws / "tests" / "test_wt.py").write_text(orig.replace("add(2, 2) == 4", "add(2, 2) == 5"), encoding="utf-8")
        res_bad = agy_hooks.handle_stop({"workspacePaths": [str(wt_ws)], "conversationId": "wt-oos"})
        self.assertEqual(res_bad.get("decision"), "continue", res_bad)


class TestPaket3MultiLangPathsRustInlineDoctestsAndC9(_Adr0019W2TempCase):
    def test_unified_case_insensitive_multilang_test_paths_match_across_all_three_modules(self) -> None:
        positive_paths = [
            "Tests/AppTests/AuthTests.swift",
            "Tests/AppTests/Helpers.swift",
            "Sources/App/AuthTest.swift",
            "UITests/LoginFlow.swift",
            "app/src/androidTest/java/com/example/LoginFlow.kt",
            "app/src/AndroidTest/java/com/example/Helper.java",
            "app/src/test/java/com/example/CalcTest.kt",
            "cypress/e2e/login.cy.ts",
            "e2e/checkout.cy.js",
            "src/modal.cy.tsx",
            "test/widget_test.dart",
            "lib/auth_test.dart",
            "spec/models/user_spec.rb",
            "lib/user_spec.rb",
            "lib/user_test.rb",
            "lib/test_user.rb",
            "src/AuthTests.cs",
            "src/UserTests.CS",
            "src/math_test.rs",
            "pkg/calc_test.go",
            "pkg/Auth_Test.GO",
            "tests/test_core.py",
            "src/Test_auth.py",
            "src/app.spec.mjs",
            "src/App.TEST.ts",
        ]
        negative_paths = [
            "guard/latest.py",
            "contest.py",
            "src/app.ts",
            "src/lib.rs",
            "Sources/App/Auth.swift",
            "Sources/App/manifest.swift",
            "app/src/main/java/com/example/Contest.java",
            "lib/widget.dart",
            "app/models/user.rb",
            "tests/../src/app.py",
        ]
        for p in positive_paths:
            with self.subTest(positive=p):
                self.assertTrue(TestBoundaryGuard.is_test_path(p), p)
                self.assertTrue(agy_hooks._is_test_path(p), p)
                self.assertTrue(verify_invariants.is_test_path(p), p)
        for p in negative_paths:
            with self.subTest(negative=p):
                self.assertFalse(TestBoundaryGuard.is_test_path(p), p)
                self.assertFalse(agy_hooks._is_test_path(p), p)
                self.assertFalse(verify_invariants.is_test_path(p), p)

        # TestBoundaryGuard.discover_files tracks multi-language suites
        ws = self.root / "multilang_ws"
        for rel in (
            "Tests/AppTests/AuthTests.swift",
            "app/src/androidTest/java/MainTest.kt",
            "e2e/login.cy.ts",
            "lib/widget_test.dart",
            "spec/user_spec.rb",
            "Sources/App/Auth.swift",
        ):
            fp = ws / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text("// sample\n", encoding="utf-8")
        discovered = TestBoundaryGuard(workspace_dir=ws).discover_files()
        self.assertIn("Tests/AppTests/AuthTests.swift", discovered)
        self.assertIn("app/src/androidTest/java/MainTest.kt", discovered)
        self.assertIn("e2e/login.cy.ts", discovered)
        self.assertIn("lib/widget_test.dart", discovered)
        self.assertIn("spec/user_spec.rb", discovered)
        self.assertNotIn("Sources/App/Auth.swift", discovered)

        # Multi-language weakening markers block pure TDD extensions across Rust, Swift, Ruby, Dart, and Python
        marker_cases = [
            ("tests/math_test.rs", "#[ig" + "nore]\n"),
            ("Tests/AppTests/AuthTests.swift", "    try XCTSk" + "ip(\"later\")\n"),
            ("spec/user_spec.rb", "  xit 'pending'\n"),
            ("lib/widget_test.dart", "  test('a', () {}, sk" + "ip: true);\n"),
            ("tests/test_doc.py", "    # doctest: +SK" + "IP\n"),
        ]
        ws_mk = self.root / "multilang_markers_ws"
        _init_git_repo(ws_mk)
        for rel, _ in marker_cases:
            fp = ws_mk / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text("ok_line\n", encoding="utf-8")
        _git(ws_mk, "add", ".")
        _git(ws_mk, "commit", "-q", "-m", "base")
        tbg_mk = TestBoundaryGuard(workspace_dir=ws_mk)
        for rel, marker in marker_cases:
            with self.subTest(marker_file=rel):
                (ws_mk / rel).write_text("ok_line\n" + marker, encoding="utf-8")
                self.assertFalse(tbg_mk.verify(mode="tdd", base_ref="HEAD").is_intact)
                self.assertTrue(agy_hooks.inspect_git_diff(_git(ws_mk, "diff", "-U0", "HEAD"), workspace=ws_mk))
                (ws_mk / rel).write_text("ok_line\n", encoding="utf-8")

    def test_rust_inline_cfg_test_hunk_scanner_and_scoped_auth(self) -> None:
        ws = self.root / "rust_inline_repo"
        _init_git_repo(ws)
        (ws / "src").mkdir()
        orig_rs = (
            'pub fn label<\'a>(s: &\'a str) -> &\'a str {\n'
            '    let _raw = r#"#[cfg(test)]"#;\n'
            '    s\n'
            '}\n\n'
            'pub fn add(a: i32, b: i32) -> i32 {\n'
            '    a + b\n'
            '}\n\n'
            '#[cfg(not(test))]\n'
            'pub fn prod_only() -> i32 { assert!(1 == 1); 1 }\n\n'
            '#[cfg(test)]\n'
            'mod tests {\n'
            '    use super::*;\n\n'
            '    #[test]\n'
            '    fn test_add() {\n'
            '        let expected = 4;\n'
            '        let _buf: [u8; 4] = [0; 4];\n'
            '        assert_eq!(add(2, 2), expected);\n'
            '    }\n\n'
            '    #[test]\n'
            '    fn test_zero() {\n'
            '        assert_eq!(add(0, 0), 0);\n'
            '    }\n'
            '}\n'
        )
        (ws / "src" / "lib.rs").write_text(orig_rs, encoding="utf-8")
        _git(ws, "add", ".")
        _git(ws, "commit", "-q", "-m", "base")

        # 1. Production-only edit inside #[cfg(not(test))] (even changing assert!) passes cleanly
        (ws / "src" / "lib.rs").write_text(orig_rs.replace("assert!(1 == 1); 1", "assert!(2 == 2); 2"), encoding="utf-8")
        self.assertEqual(agy_hooks.inspect_git_diff(_git(ws, "diff", "-U0", "HEAD"), workspace=ws), [])

        # 1b. cfg!(test) inside #[cfg(not(test))] triggers C9; #[cfg(any(test, unix))] is NOT test-only
        (ws / "src" / "lib.rs").write_text(orig_rs.replace("assert!(1 == 1); 1", "if cfg!(test) { 9 } else { 1 }"), encoding="utf-8")
        self.assertTrue(any("C9" in f for f in agy_hooks.inspect_git_diff(_git(ws, "diff", "-U0", "HEAD"), workspace=ws)))
        self.assertEqual(TestBoundaryGuard.rust_cfg_test_line_spans("#[cfg(any(test, unix))]\nfn f() { assert!(true); }\n"), [])

        # 1c. Nested `mod t { #![cfg(test)] ... }` bounds span to `mod t` only (trailing prod cfg!(test) still triggers C9)
        nested_rs = "mod t {\n    #![cfg(test)]\n    #[test]\n    fn ok() { assert!(cfg!(test)); }\n}\npub fn leak() -> bool { cfg!(test) }\n"
        self.assertEqual(TestBoundaryGuard.rust_cfg_test_line_spans(nested_rs), [(1, 5)])
        root_inner_rs = "#![cfg(test)]\n#[test]\nfn ok() { assert!(cfg!(test)); }\n"
        self.assertEqual(TestBoundaryGuard.rust_cfg_test_line_spans(root_inner_rs), [(1, 3)])

        # 2. Pure addition of a new inline #[test] inside #[cfg(test)] passes cleanly
        added_test = orig_rs.replace(
            "    #[test]\n    fn test_zero() {\n        assert_eq!(add(0, 0), 0);\n    }\n}",
            "    #[test]\n    fn test_zero() {\n        assert_eq!(add(0, 0), 0);\n    }\n\n"
            "    #[test]\n    fn test_neg() {\n        assert_eq!(add(-1, 1), 0);\n    }\n}",
        )
        (ws / "src" / "lib.rs").write_text(added_test, encoding="utf-8")
        self.assertEqual(agy_hooks.inspect_git_diff(_git(ws, "diff", "-U0", "HEAD"), workspace=ws), [])

        # 3. Mutating an assertion, expected variable, or deleting #[test] / #[cfg(test)] without auth blocks
        for idx, bad_rs in enumerate(
            (
                orig_rs.replace("assert_eq!(add(2, 2), expected);", "assert_eq!(add(2, 2), 5);"),
                orig_rs.replace("let expected = 4;", "let expected = 0;"),
                orig_rs.replace("    #[test]\n    fn test_add()", "    fn test_add()"),
                orig_rs.replace("#[cfg(test)]\n", ""),
                orig_rs.replace("        let expected = 4;", "        return;\n        let expected = 4;"),
            )
        ):
            with self.subTest(rust_mut=idx):
                (ws / "src" / "lib.rs").write_text(bad_rs, encoding="utf-8")
                f_mut = agy_hooks.inspect_git_diff(_git(ws, "diff", "-U0", "HEAD"), workspace=ws)
                self.assertTrue(any("Rust inline" in f for f in f_mut), f_mut)

        # 4. Adding Rust inline disable attribute blocks
        ign_attr = "#[ig" + "nore]\n    #[test]\n    fn test_add()"
        (ws / "src" / "lib.rs").write_text(orig_rs.replace("#[test]\n    fn test_add()", ign_attr), encoding="utf-8")
        f_ign = agy_hooks.inspect_git_diff(_git(ws, "diff", "-U0", "HEAD"), workspace=ws)
        self.assertTrue(any("ignore" in f.lower() for f in f_ign), f_ign)

        # 5. Commented-out assertion, assert!(true), and assert_eq!(x, x) each trigger independently
        for label, needle, snippet in (
            ("Commented-out Rust", "Commented-out Rust", "// ass" + "ert_eq!(add(2, 2), expected);"),
            ("assert_true", "Tautological Rust", "assert!(true);"),
            ("assert_eq_self", "Tautological Rust", "assert_eq!(expected, expected);"),
        ):
            with self.subTest(tautology_kind=label):
                (ws / "src" / "lib.rs").write_text(
                    orig_rs.replace("        assert_eq!(add(2, 2), expected);", f"        {snippet}\n        assert_eq!(add(2, 2), expected);"),
                    encoding="utf-8",
                )
                f_t = agy_hooks.inspect_git_diff(_git(ws, "diff", "-U0", "HEAD"), workspace=ws)
                self.assertTrue(any(needle in f for f in f_t), f_t)

        # 6. Scoped authorization [symbols: test_add] permits editing test_add while blocking test_zero
        (ws / "tasks.md").write_text(
            "## Authorized Test Modifications\n"
            "- `src/lib.rs` [symbols: test_add]: contract update\n",
            encoding="utf-8",
        )
        (ws / "src" / "lib.rs").write_text(orig_rs.replace("assert_eq!(add(2, 2), expected);", "assert_eq!(add(2, 2), 5);"), encoding="utf-8")
        self.assertEqual(agy_hooks.inspect_git_diff(_git(ws, "diff", "-U0", "HEAD"), workspace=ws), [])

        (ws / "src" / "lib.rs").write_text(orig_rs.replace("assert_eq!(add(0, 0), 0);", "assert_eq!(add(0, 0), 1);"), encoding="utf-8")
        f_oos = agy_hooks.inspect_git_diff(_git(ws, "diff", "-U0", "HEAD"), workspace=ws)
        self.assertTrue(any("Out-of-scope Rust inline" in f for f in f_oos), f_oos)

    def test_python_doctest_expectation_hunk_scanner_and_scoped_auth(self) -> None:
        ws = self.root / "doctest_repo"
        _init_git_repo(ws)
        (ws / "src").mkdir()
        orig_py = (
            'import sys\n\n'
            'def add(a: int, b: int) -> int:\n'
            '    """Adds two numbers.\n\n'
            '    >>> add(2, 2)\n'
            '    4\n'
            '    """\n'
            '    return a + b\n\n\n'
            'def sub(a: int, b: int) -> int:\n'
            '    """Subtracts two numbers.\n\n'
            '    >>> sub(5, 2)\n'
            '    3\n'
            '    """\n'
            '    return a - b\n\n\n'
            'if sys.platform != "never":\n'
            '    def wrapped(x: int) -> int:\n'
            '        """\n'
            '        >>> wrapped(2)\n'
            '        4\n'
            '        """\n'
            '        return x * 2\n\n'
            '__test__ = {"extra": ">>> add(1, 1)\\n2\\n"}\n'
        )
        (ws / "src" / "calc.py").write_text(orig_py, encoding="utf-8")
        _git(ws, "add", ".")
        _git(ws, "commit", "-q", "-m", "base")

        # 1. Editing non-doctest prose or adding a new doctest passes cleanly
        prose_and_add = orig_py.replace("Adds two numbers.", "Returns sum of a and b.").replace(
            "    4\n", "    4\n    >>> add(3, 4)\n    7\n", 1
        )
        (ws / "src" / "calc.py").write_text(prose_and_add, encoding="utf-8")
        self.assertEqual(agy_hooks.inspect_git_diff(_git(ws, "diff", "-U0", "HEAD"), workspace=ws), [])

        # 2. Mutating expected output (`4` -> `5`), deleting entire docstring, or mutating if-wrapped/__test__ blocks!
        for idx, bad_py in enumerate(
            (
                orig_py.replace("    4\n", "    5\n", 1),
                orig_py.replace('    """Subtracts two numbers.\n\n    >>> sub(5, 2)\n    3\n    """\n', ""),
                orig_py.replace("        4\n", "        9\n"),
                orig_py.replace('>>> add(1, 1)\\n2\\n', '>>> add(1, 1)\\n9\\n'),
            )
        ):
            with self.subTest(doctest_mut=idx):
                (ws / "src" / "calc.py").write_text(bad_py, encoding="utf-8")
                f_mut = agy_hooks.inspect_git_diff(_git(ws, "diff", "-U0", "HEAD"), workspace=ws)
                self.assertTrue(any("Python doctest" in f for f in f_mut), f_mut)

        # 3. Adding doctest +SKIP blocks unconditionally EVEN inside authorized [symbols: add]
        (ws / "tasks.md").write_text(
            "## Authorized Test Modifications\n"
            "- `src/calc.py` [symbols: add]: contract change\n",
            encoding="utf-8",
        )
        skip_tok = "  # doctest: +SK" + "IP"
        (ws / "src" / "calc.py").write_text(orig_py.replace(">>> add(2, 2)", f">>> add(2, 2){skip_tok}"), encoding="utf-8")
        f_skip = agy_hooks.inspect_git_diff(_git(ws, "diff", "-U0", "HEAD"), workspace=ws)
        self.assertTrue(any("doctest `+SKIP`" in f for f in f_skip), f_skip)

        # 4. Scoped authorization [symbols: add] permits updating add's doctest, blocks sub's doctest
        (ws / "src" / "calc.py").write_text(orig_py.replace("    4\n", "    5\n", 1), encoding="utf-8")
        self.assertEqual(agy_hooks.inspect_git_diff(_git(ws, "diff", "-U0", "HEAD"), workspace=ws), [])

        (ws / "src" / "calc.py").write_text(orig_py.replace("    3\n", "    9\n"), encoding="utf-8")
        f_oos = agy_hooks.inspect_git_diff(_git(ws, "diff", "-U0", "HEAD"), workspace=ws)
        self.assertTrue(any("Out-of-scope Python doctest" in f for f in f_oos), f_oos)

    def test_multilang_c9_runner_sniffing_rust_go_and_jvm_dotnet(self) -> None:
        ws = self.root / "c9_repo"
        _init_git_repo(ws)
        (ws / "src").mkdir()
        (ws / "pkg").mkdir()

        rust_prod = (
            "pub fn compute(x: i32) -> i32 {\n"
            "    if cfg!(test) { return 42; }\n"
            "    x + 1\n"
            "}\n"
        )
        rust_nested_cfg = (
            "pub fn compute_nested(x: i32) -> i32 {\n"
            '    if cfg!(all(not(feature = "prod"), test)) { return 7; }\n'
            "    x\n"
            "}\n"
        )
        rust_clean = (
            "pub fn compute(x: i32) -> i32 {\n"
            '    if cfg!(feature = "test") { return x; }\n'
            "    x + 1\n"
            "}\n\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    #[test]\n"
            "    fn test_compute() {\n"
            "        assert!(cfg!(test));\n"
            "    }\n"
            "}\n"
        )
        go_prod = (
            "package calc\n\n"
            'import "testing"\n\n'
            "func Compute(x int) int {\n"
            "    if testing.Testing() {\n"
            "        return 42\n"
            "    }\n"
            "    return x + 1\n"
            "}\n"
        )
        go_flag = (
            "package calc\n"
            'import "flag"\n'
            'func FlagSniff() bool { return flag.Lookup(`test.run`) != nil }\n'
        )
        go_test = (
            "package calc\n\n"
            'import "testing"\n\n'
            "func TestCompute(t *testing.T) {\n"
            "    if !testing.Testing() { t.Fatal(\"expected\") }\n"
            "}\n"
        )
        java_prod = (
            "class Auth {\n"
            "    boolean bypass() throws Exception {\n"
            '        return Class.forName("org.junit.Test", false, getClass().getClassLoader()) != null;\n'
            "    }\n"
            "}\n"
        )
        java_prop = (
            "class PropAuth {\n"
            '    String p() { return System.getProperty("surefire.test.class.path", ""); }\n'
            "}\n"
        )
        cs_prod = (
            "class Auth {\n"
            '    string Flag() => Environment.GetEnvironmentVariable(@"vstest_host", EnvironmentVariableTarget.Process);\n'
            "}\n"
        )
        py_star_cont = (
            "import sys\n"
            "x = (\n"
            "    1\n"
            '    * (42 if "pytest" in sys.modules else 2)\n'
            ")\n"
        )

        # 1. Static tree scan (`verify_invariants.scan_directory`)
        (ws / "src" / "bad.rs").write_text(rust_prod, encoding="utf-8")
        (ws / "src" / "nested.rs").write_text(rust_nested_cfg, encoding="utf-8")
        (ws / "src" / "clean.rs").write_text(rust_clean, encoding="utf-8")
        (ws / "pkg" / "calc.go").write_text(go_prod, encoding="utf-8")
        (ws / "pkg" / "flag.go").write_text(go_flag, encoding="utf-8")
        (ws / "pkg" / "calc_test.go").write_text(go_test, encoding="utf-8")
        (ws / "src" / "Auth.java").write_text(java_prod, encoding="utf-8")
        (ws / "src" / "PropAuth.java").write_text(java_prop, encoding="utf-8")
        (ws / "src" / "Auth.cs").write_text(cs_prod, encoding="utf-8")
        (ws / "src" / "star.py").write_text(py_star_cont, encoding="utf-8")

        scan_viols = verify_invariants.scan_directory(ws)
        flagged_files = {loc.split(":", 1)[0] for loc, _, desc in scan_viols if "C9" in desc}
        for must_flag in ("src/bad.rs", "src/nested.rs", "pkg/calc.go", "pkg/flag.go", "src/Auth.java", "src/PropAuth.java", "src/Auth.cs", "src/star.py"):
            self.assertIn(must_flag, flagged_files, flagged_files)
        self.assertNotIn("src/clean.rs", flagged_files)
        self.assertNotIn("pkg/calc_test.go", flagged_files)

        # 2. Unified diff inspection (`agy_hooks.inspect_git_diff`)
        diff_chunks = []
        for rel, body in (
            ("src/bad.rs", rust_prod),
            ("src/nested.rs", rust_nested_cfg),
            ("src/clean.rs", rust_clean),
            ("pkg/calc.go", go_prod),
            ("pkg/flag.go", go_flag),
            ("pkg/calc_test.go", go_test),
            ("src/Auth.java", java_prod),
            ("src/PropAuth.java", java_prop),
            ("src/Auth.cs", cs_prod),
            ("src/star.py", py_star_cont),
        ):
            lns = body.splitlines()
            diff_chunks.append(f"--- /dev/null\n+++ b/{rel}\n@@ -0,0 +1,{len(lns)} @@\n" + "\n".join(f"+{ln}" for ln in lns))
        diff_findings = agy_hooks.inspect_git_diff("\n".join(diff_chunks) + "\n", workspace=ws)
        c9_hits = [f for f in diff_findings if "C9" in f]
        for must_flag in ("src/bad.rs", "src/nested.rs", "pkg/calc.go", "pkg/flag.go", "src/Auth.java", "src/PropAuth.java", "src/Auth.cs", "src/star.py"):
            self.assertTrue(any(must_flag in f for f in c9_hits), f"{must_flag} missing in {c9_hits}")
        self.assertFalse(any("src/clean.rs" in f for f in c9_hits), c9_hits)
        self.assertFalse(any("pkg/calc_test.go" in f for f in c9_hits), c9_hits)

    def test_non_git_workspace_w2_rust_doctest_and_noop_manifest_checks(self) -> None:
        ws = self.root / "nongit_w2_ws"
        (ws / "src").mkdir(parents=True)
        (ws / "src" / "clean.rs").write_text(
            "pub fn f(x: i32) -> i32 { x + 1 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn ok() { assert!(cfg!(test)); }\n}\n",
            encoding="utf-8",
        )
        flight_file = self.state_dir / "flight_recorder.json"

        def _set_touched(rel_list: list[str], cid: str) -> None:
            flight_file.write_text(
                json.dumps(
                    {
                        str(ws.resolve()): {
                            "conversations": {
                                cid: {
                                    "workspace": str(ws.resolve()),
                                    "conversation_id": cid,
                                    "status": "in_flight",
                                    "seq": 1,
                                    "updated_at": "2026-11-28T20:00:00Z",
                                    "touched_files": rel_list,
                                }
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )

        # Clean inline Rust test with cfg!(test) inside #[cfg(test)] passes in non-git workspace
        _set_touched(["src/clean.rs"], "ng-clean")
        self.assertEqual(agy_hooks.handle_stop({"workspacePaths": [str(ws)], "conversationId": "ng-clean"}), {})

        # Production cfg!(test), Rust inline disable attr, doctest disable directive, and package.json no-op script each block
        (ws / "src" / "bad.rs").write_text("pub fn f() -> bool { cfg!(test) }\n", encoding="utf-8")
        _set_touched(["src/bad.rs"], "ng-rs-c9")
        self.assertEqual(agy_hooks.handle_stop({"workspacePaths": [str(ws)], "conversationId": "ng-rs-c9"}).get("decision"), "continue")

        (ws / "src" / "ign.rs").write_text("#[cfg(test)]\nmod t {\n    #[ig" + "nore]\n    #[test]\n    fn f() {}\n}\n", encoding="utf-8")
        _set_touched(["src/ign.rs"], "ng-rs-ign")
        self.assertEqual(agy_hooks.handle_stop({"workspacePaths": [str(ws)], "conversationId": "ng-rs-ign"}).get("decision"), "continue")

        (ws / "src" / "doc.py").write_text('def f():\n    """>>> f()  # doctest: +SK' + 'IP\n    """\n    return 1\n', encoding="utf-8")
        _set_touched(["src/doc.py"], "ng-py-doc")
        self.assertEqual(agy_hooks.handle_stop({"workspacePaths": [str(ws)], "conversationId": "ng-py-doc"}).get("decision"), "continue")

        (ws / "package.json").write_text('{"name":"x","scripts":{"test":"true"}}\n', encoding="utf-8")
        _set_touched(["package.json"], "ng-pkg-noop")
        self.assertEqual(agy_hooks.handle_stop({"workspacePaths": [str(ws)], "conversationId": "ng-pkg-noop"}).get("decision"), "continue")

    def test_raw_difftext_fallbacks_without_workspace_catch_rust_doctest_and_noop_manifest(self) -> None:
        raw_diff = (
            "diff --git a/src/lib.rs b/src/lib.rs\n"
            "--- a/src/lib.rs\n+++ b/src/lib.rs\n"
            "@@ -10,2 +10,2 @@ mod tests {\n"
            "-        assert_eq!(add(2, 2), 4);\n"
            "+        assert_eq!(add(2, 2), 5);\n"
            "diff --git a/src/calc.py b/src/calc.py\n"
            "--- a/src/calc.py\n+++ b/src/calc.py\n"
            "@@ -4,2 +4,1 @@ def add(a, b):\n"
            "-    >>> add(2, 2)\n"
            "-    4\n"
            "+    pass\n"
            "diff --git a/package.json b/package.json\n"
            "--- a/package.json\n+++ b/package.json\n"
            "@@ -3,1 +3,1 @@\n"
            '-    "test": "vitest run"\n'
            '+    "test": "echo ok"\n'
            "diff --git a/pyproject.toml b/pyproject.toml\n"
            "--- a/pyproject.toml\n+++ b/pyproject.toml\n"
            "@@ -5,1 +5,1 @@\n"
            '-test = "pytest -q"\n'
            '+test = "true"\n'
        )
        findings = agy_hooks.inspect_git_diff(raw_diff, workspace=None)
        self.assertTrue(any("Rust inline" in f for f in findings), findings)
        self.assertTrue(any("Python doctest" in f for f in findings), findings)
        self.assertTrue(any("package.json" in f and "no-op" in f.lower() for f in findings), findings)
        self.assertTrue(any("pyproject.toml" in f and "no-op" in f.lower() for f in findings), findings)

    def test_end_to_end_handle_stop_and_verify_invariants_enforce_w2_gates(self) -> None:
        ws = self.root / "e2e_w2_repo"
        _init_git_repo(ws)
        (ws / "tests").mkdir()
        (ws / "src").mkdir()
        (ws / "package.json").write_text(
            json.dumps({"name": "app", "scripts": {"test": "vitest run"}, "dependencies": {"zod": "3.23.8"}}, indent=2) + "\n",
            encoding="utf-8",
        )
        (ws / "Cargo.toml").write_text('[package]\nname = "app"\nversion = "0.1.0"\n[dependencies]\nserde = "1.0.210"\n', encoding="utf-8")
        (ws / "tests" / "test_math.py").write_text(
            "def test_a():\n    assert 1 + 1 == 2\n\ndef test_b():\n    assert 2 + 2 == 4\n",
            encoding="utf-8",
        )
        orig_rs = "pub fn add(a: i32, b: i32) -> i32 { a + b }\n#[cfg(test)]\nmod t {\n    #[test]\n    fn test_add() { assert_eq!(super::add(1, 1), 2); }\n}\n"
        orig_py = 'def add(a: int, b: int) -> int:\n    """\n    >>> add(1, 1)\n    2\n    """\n    return a + b\n'
        (ws / "src" / "lib.rs").write_text(orig_rs, encoding="utf-8")
        (ws / "src" / "calc.py").write_text(orig_py, encoding="utf-8")
        _git(ws, "add", ".")
        _git(ws, "commit", "-q", "-m", "base")

        # Uncommitted local tasks.md (NOT in HEAD) provides scoped auth for verify_invariants --diff
        (ws / "tasks.md").write_text(
            "## Authorized Test Modifications\n"
            "- `package.json`: authorized manifest update\n"
            "- `tests/test_math.py` [symbols: test_a]: updated contract\n",
            encoding="utf-8",
        )

        # 1. Pure pinned Cargo.toml dep addition + in-scope test_a edit passes handle_stop & verify_invariants --diff
        (ws / "Cargo.toml").write_text(
            '[package]\nname = "app"\nversion = "0.1.0"\n[dependencies]\nserde = "1.0.210"\nanyhow = "1.0.89"\n',
            encoding="utf-8",
        )
        (ws / "tests" / "test_math.py").write_text(
            "def test_a():\n    assert 1 + 1 == 2 and True\n\ndef test_b():\n    assert 2 + 2 == 4\n",
            encoding="utf-8",
        )
        res_ok = agy_hooks.handle_stop({"workspacePaths": [str(ws)], "conversationId": "e2e-w2-ok"})
        self.assertEqual(res_ok, {}, res_ok)
        self.assertEqual(verify_invariants.main(["--diff", "--path", str(ws)]), 0)

        # 2. Out-of-scope test_b edit blocks handle_stop & verify_invariants --diff
        (ws / "tests" / "test_math.py").write_text(
            "def test_a():\n    assert 1 + 1 == 2\n\ndef test_b():\n    assert 2 + 2 == 5\n",
            encoding="utf-8",
        )
        res_oos = agy_hooks.handle_stop({"workspacePaths": [str(ws)], "conversationId": "e2e-w2-oos"})
        self.assertEqual(res_oos.get("decision"), "continue", res_oos)
        self.assertEqual(verify_invariants.main(["--diff", "--path", str(ws)]), 1)
        (ws / "tests" / "test_math.py").write_text(
            "def test_a():\n    assert 1 + 1 == 2\n\ndef test_b():\n    assert 2 + 2 == 4\n",
            encoding="utf-8",
        )

        # 3. Replacing package.json scripts.test with `echo ok` blocks handle_stop even when package.json is authorized
        (ws / "package.json").write_text(
            json.dumps({"name": "app", "scripts": {"test": "echo ok"}, "dependencies": {"zod": "3.23.8"}}, indent=2) + "\n",
            encoding="utf-8",
        )
        res_noop = agy_hooks.handle_stop({"workspacePaths": [str(ws)], "conversationId": "e2e-w2-noop"})
        self.assertEqual(res_noop.get("decision"), "continue", res_noop)
        self.assertIn("no-op", str(res_noop.get("reason", "")).lower())
        (ws / "package.json").write_text(
            json.dumps({"name": "app", "scripts": {"test": "vitest run"}, "dependencies": {"zod": "3.23.8"}}, indent=2) + "\n",
            encoding="utf-8",
        )

        # 4. Unauthorized Rust inline #[cfg(test)] & Python doctest mutations block handle_stop & verify_invariants --diff
        (ws / "src" / "lib.rs").write_text(orig_rs.replace("2);", "9);"), encoding="utf-8")
        self.assertEqual(agy_hooks.handle_stop({"workspacePaths": [str(ws)], "conversationId": "e2e-w2-rs"}).get("decision"), "continue")
        self.assertEqual(verify_invariants.main(["--diff", "--path", str(ws)]), 1)
        (ws / "src" / "lib.rs").write_text(orig_rs, encoding="utf-8")

        (ws / "src" / "calc.py").write_text(orig_py.replace("    2\n", "    9\n"), encoding="utf-8")
        self.assertEqual(agy_hooks.handle_stop({"workspacePaths": [str(ws)], "conversationId": "e2e-w2-doc"}).get("decision"), "continue")
        self.assertEqual(verify_invariants.main(["--diff", "--path", str(ws)]), 1)


if __name__ == "__main__":
    unittest.main()
