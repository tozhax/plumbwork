"""
guard/test_boundary.py — Test & Configuration Trust Boundary and Reproducibility Gate
Part of Plumbwork (https://github.com/hadbilen/plumbwork)
Zero external dependencies: uses strictly the Python standard library.

Semantics (aligned with GEMINI.md Rule 9):
- New test files are always permitted (regression tests are encouraged).
- 'bugfix' mode: existing test and runner-config files must stay byte-identical.
- 'tdd' mode: existing test files may be EXTENDED (pure line additions) as long as the
  added lines contain no skip/xfail/disable markers; any removed or changed line blocks.
  Additions that weaken existing tests in other ways also block: runtime skips, early
  returns, process exits, monkeypatched assertions or TestCase machinery and, for Python
  (compared on the syntax tree), redefinitions shadowing an existing class, function or test.
- Runner configuration and fixtures may never change without explicit authorization.
The baseline lives in the per-user state directory or is computed from a git ref.
"""

from __future__ import annotations

import ast
import difflib
import doctest
import hashlib
import json
import os
import re
import subprocess
import sys
import unittest
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, time as dt_time, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union

from guard.paths import atomic_write_json, is_within, path_key, state_dir

TEXT_SNAPSHOT_LIMIT = 256 * 1024

WEAKENING_LINE_PATTERNS = [
    re.compile(r"@pytest\.mark\.(skip|skipif|xfail)\b"),
    re.compile(r"\b(unittest\.)?skip(If|Unless)?\s*\("),
    re.compile(r"\b(it|test|describe)\.(skip|todo)\s*\("),
    re.compile(r"\bx(it|describe|test)\s*\("),
    re.compile(r"\bt\.Skip(Now|f)?\s*\("),
    re.compile(r"@(Disabled|Ignore)\b"),
    re.compile(r"^\s*(#|//)\s*(assert|expect|self\.assert)"),
    # Runtime skips requested from inside a test (unittest and pytest helpers).
    re.compile(r"\bskipTest\s*\("),
    re.compile(r"\bSkipTest\b"),
    re.compile(r"\bpytest\.(skip|xfail|exit|importorskip)\s*\("),
    # Neutralising the unittest base class itself, or ending the process before results are reported.
    re.compile(r"\bTestCase\s*\.\s*\w+\s*=(?!=)"),
    re.compile(r"\bpatch(\.object|\.multiple)?\s*\(\s*['\"]?[\w.]*TestCase\b"),
    re.compile(r"\bos\._exit\s*\("),
    # Multi-language markers (Rust, Swift, Ruby, Dart, Python doctest).
    re.compile(r"#\s*\[\s*ig" r"nore(?:\s*=|\s*\])"),
    re.compile(r"\bXCTSk" r"ip\s*\("),
    re.compile(r"^\s*xit\s+['\"]"),
    re.compile(r"\b(?:test|testWidgets|group)\s*\([^\n]*,\s*sk" r"ip\s*:\s*(?:true|['\"])"),
    re.compile(r"#\s*doctest\s*:[^\n]*\+SK" r"IP\b", re.IGNORECASE),
]
_RUST_IG_ATTR_RE = WEAKENING_LINE_PATTERNS[-5]
_DOCTEST_SK_RE = WEAKENING_LINE_PATTERNS[-1]

# Python additions that are ambiguous on a single line (a fake runner may define `run`, a string may
# hold `sys.exit(0)`). For Python test files that parse, the syntax-tree comparison in
# TestBoundaryGuard.python_weakening decides; these patterns apply only when parsing fails.
UNPARSABLE_PYTHON_LINE_PATTERNS = [
    re.compile(r"^\s*return\s*(None\s*)?(#.*)?$"),
    re.compile(r"^\s*[A-Z]\w*(\.\w+)*\.test\w*\s*=(?!=)"),
    re.compile(r"^\s*del\s+[A-Z]\w*(\.\w+)*\.test\w*"),
    re.compile(r"\b(setattr|delattr)\s*\([^,()]+,\s*['\"](test|assert|fail)\w*['\"]"),
    re.compile(r"\b(setattr|delattr)\s*\(\s*(builtins|__builtins__|globals\s*\(\s*\)|locals\s*\(\s*\)|vars\s*\(\s*\))"),
    re.compile(r"\b(globals|locals|vars)\s*\(\s*\)\s*(\.|\[)"),
    re.compile(r"\b(builtins|__builtins__)\s*(\.|\[)"),
    re.compile(r"\.\s*(assert[A-Z_]\w*|fail[A-Z]\w*|fail|failureException)\s*=(?!=)"),
    re.compile(r"\b(self|cls|[A-Z]\w*)\.(run|debug|__call__)\s*=(?!=)"),
    re.compile(r"^\s*(sys\.exit|exit|quit)\s*\("),
    re.compile(r"^\s*raise\s+SystemExit\b"),
]

# unittest.TestCase machinery that a test module must never replace or monkeypatch.
_ASSERTION_NAMES = frozenset(
    {n for n in dir(unittest.TestCase) if n.startswith(("assert", "fail"))}
    | {
        "assertAlmostEqual", "assertCountEqual", "assertDictEqual", "assertEndsWith", "assertEqual", "assertFalse",
        "assertGreater", "assertGreaterEqual", "assertHasAttr", "assertIn", "assertIs", "assertIsInstance",
        "assertIsNone", "assertIsNot", "assertIsNotNone", "assertIsSubclass", "assertLess", "assertLessEqual",
        "assertListEqual", "assertLogs", "assertMultiLineEqual", "assertNoLogs", "assertNotAlmostEqual",
        "assertNotEndsWith", "assertNotEqual", "assertNotHasAttr", "assertNotIn", "assertNotIsInstance",
        "assertNotIsSubclass", "assertNotRegex", "assertNotStartsWith", "assertRaises", "assertRaisesRegex",
        "assertRegex", "assertSequenceEqual", "assertSetEqual", "assertStartsWith", "assertTrue", "assertTupleEqual",
        "assertWarns", "assertWarnsRegex", "fail", "failureException",
        # Deprecated aliases (removed in newer Pythons, still honoured by older ones).
        "assertEquals", "assertNotEquals", "assertAlmostEquals", "assertNotAlmostEquals", "assert_",
        "assertRaisesRegexp", "assertRegexpMatches", "assertNotRegexpMatches", "assertDictContainsSubset",
        "failUnless", "failIf", "failUnlessEqual", "failIfEqual", "failUnlessAlmostEqual", "failIfAlmostEqual",
        "failUnlessRaises",
    }
)
_RUNNER_HOOKS = frozenset({
    "run", "debug", "__call__", "skipTest", "subTest", "doCleanups", "defaultTestResult",
    "_callTestMethod", "_callSetUp", "_callTearDown", "_callCleanup", "_addSkip",
})
_TESTCASE_MACHINERY = _ASSERTION_NAMES | _RUNNER_HOOKS
_EXIT_CALLS = frozenset({"sys.exit", "os._exit", "_exit", "exit", "quit", "pytest.exit"})
_SKIP_CALLS = frozenset({"pytest.skip", "pytest.xfail", "pytest.importorskip", "skip", "xfail", "importorskip"})
_NAMESPACE_FUNCS = frozenset({"globals", "locals", "vars"})
_BUILTIN_NAMES = frozenset({"builtins", "__builtins__"})
_NAMESPACE_DUNDERS = frozenset({"__dict__", "__globals__", "__builtins__"})
_NAMESPACE_MUTATING_METHODS = frozenset({
    "__setitem__", "__delitem__", "update", "pop", "popitem", "clear", "setdefault",
    "__setattr__", "__delattr__",
})
_DYNAMIC_EXEC_CALLS = frozenset({
    "exec", "eval", "builtins.exec", "builtins.eval", "__builtins__.exec", "__builtins__.eval",
})
# "Skip" "Test" is split on purpose: this module's name matches test_*.py, so its own added
# lines are graded by WEAKENING_LINE_PATTERNS too.
_ABORT_EXCEPTIONS = frozenset({"Skip" "Test", "SystemExit"})


def _dotted_name(node: Optional[ast.AST]) -> str:
    parts: List[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _flatten_targets(targets: Sequence[ast.AST]) -> List[ast.AST]:
    flat: List[ast.AST] = []
    for target in targets:
        if isinstance(target, (ast.Tuple, ast.List)):
            flat.extend(_flatten_targets(target.elts))
        elif isinstance(target, ast.Starred):
            flat.extend(_flatten_targets([target.value]))
        else:
            flat.append(target)
    return flat


def _count_returns(body: Sequence[ast.stmt]) -> int:
    """Return statements of a function body, not counting nested functions, lambdas or classes."""
    count = 0
    stack: List[ast.AST] = list(body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(node, ast.Return):
            count += 1
        stack.extend(ast.iter_child_nodes(node))
    return count


def _is_abort_statement(stmt: ast.stmt) -> bool:
    """return / skip / exit as a statement: nothing after it in the test body runs."""
    if isinstance(stmt, ast.Return):
        return True
    if isinstance(stmt, ast.Raise) and stmt.exc is not None:
        exc = stmt.exc.func if isinstance(stmt.exc, ast.Call) else stmt.exc
        return _dotted_name(exc).split(".")[-1] in _ABORT_EXCEPTIONS
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
        name = _dotted_name(stmt.value.func)
        return name.split(".")[-1] == "skipTest" or name in _EXIT_CALLS or name in _SKIP_CALLS
    return False


def _starts_by_aborting(body: Sequence[ast.stmt]) -> bool:
    for stmt in body:
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
            continue  # docstring
        return _is_abort_statement(stmt)
    return False


def _is_test_like_name(name: str) -> bool:
    return name.startswith("Test") or name.endswith(("Test", "Tests", "TestCase"))


class _PythonTestFacts:
    """Structural facts of a Python test module, compared before/after to catch weakening additions."""

    def __init__(self, tree: ast.Module):
        self.defined: Set[str] = set()          # qualified names of classes/functions/methods
        self.test_classes: Set[str] = set()     # classes that are (or derive from) test cases
        self.test_names: Set[str] = set()       # bare names of test functions/methods
        self.bindings: Dict[str, int] = {}      # qualified name -> how often it is (re)bound
        self.local_bindings: Dict[str, int] = {}            # function-local variable bindings
        self.aliases: Dict[Tuple[str, str], int] = {}       # (lhs_name, rhs_dotted) -> count
        self.namespace_aliases: Set[str] = set()            # variables bound to globals()/vars()/builtins/etc.
        self.test_class_aliases: Dict[str, str] = {}        # alias_name -> test class name
        self.returns: Dict[str, int] = {}       # test qualified name -> return statements in its body
        self.aborting: Set[str] = set()         # tests whose first statement returns/skips/exits
        self.overrides: Set[str] = set()        # test-class members replacing TestCase machinery
        self.pytest_hooks: Set[str] = set()     # pytest_* hook functions added to test module
        self.tampering: Dict[str, int] = {}     # "how owner.attr" -> count
        self.strict_assertions: Dict[Tuple[str, str], int] = {}
        self.relaxed_assertions: Dict[Tuple[str, str], int] = {}
        self.exits = 0
        self._scope(tree.body, "", test_class=None)
        self._collect_aliases_and_locals(tree, in_function=False, global_names=frozenset())
        self._scan(tree, in_test_class=False)

    def _bind(self, qualname: str) -> None:
        self.bindings[qualname] = self.bindings.get(qualname, 0) + 1

    def _record_tamper(self, key: str) -> None:
        self.tampering[key] = self.tampering.get(key, 0) + 1

    def _namespace_label(self, expr: Optional[ast.AST]) -> Optional[str]:
        if expr is None:
            return None
        if isinstance(expr, ast.Call):
            fn = _dotted_name(expr.func).split(".")[-1]
            if fn in ("globals", "locals"):
                return f"{fn}()"
            if fn == "vars":
                if not expr.args and not expr.keywords:
                    return "vars()"
                if expr.args:
                    arg0 = _dotted_name(expr.args[0])
                    arg0_leaf = arg0.split(".")[-1] if arg0 else ""
                    if (
                        arg0 in _BUILTIN_NAMES
                        or arg0 in ("self", "cls")
                        or arg0 in self.test_classes
                        or arg0 in self.test_class_aliases
                        or _is_test_like_name(arg0_leaf)
                        or (isinstance(expr.args[0], ast.Subscript) and _dotted_name(expr.args[0].value) == "sys.modules")
                    ):
                        return "vars(...)"
            if (
                fn == "getattr"
                and len(expr.args) >= 2
                and isinstance(expr.args[1], ast.Constant)
                and expr.args[1].value in _NAMESPACE_DUNDERS
            ):
                return f"getattr(..., {expr.args[1].value!r})"
            return None
        if isinstance(expr, ast.Name):
            if expr.id in _BUILTIN_NAMES:
                return expr.id
            if expr.id in self.namespace_aliases:
                return f"alias:{expr.id}"
            return None
        if isinstance(expr, ast.Attribute):
            if expr.attr in _NAMESPACE_DUNDERS:
                owner = _dotted_name(expr.value) or "<expr>"
                return f"{owner}.{expr.attr}"
            dotted = _dotted_name(expr)
            if dotted and dotted.split(".")[0] in _BUILTIN_NAMES:
                return dotted
            return None
        if isinstance(expr, ast.Subscript) and _dotted_name(expr.value) == "sys.modules":
            return "sys.modules[...]"
        return None

    def _collect_direct_globals(self, stmts: Sequence[ast.stmt]) -> Set[str]:
        found: Set[str] = set()
        stack: List[ast.AST] = list(stmts)
        while stack:
            node = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            if isinstance(node, (ast.Global, ast.Nonlocal)):
                found.update(node.names)
            stack.extend(ast.iter_child_nodes(node))
        return found

    def _record_local_targets(
        self,
        targets: Sequence[ast.AST],
        value: Optional[ast.AST],
        in_function: bool,
        global_names: frozenset[str],
    ) -> None:
        flat = _flatten_targets(targets)
        for target in flat:
            if isinstance(target, ast.Name):
                lhs = target.id
                if in_function:
                    if lhs in global_names:
                        self._bind(lhs)
                    else:
                        self.local_bindings[lhs] = self.local_bindings.get(lhs, 0) + 1
                if value is not None:
                    if self._namespace_label(value) is not None:
                        self.namespace_aliases.add(lhs)
                    rhs = _dotted_name(value)
                    if rhs:
                        pair = (lhs, rhs)
                        self.aliases[pair] = self.aliases.get(pair, 0) + 1
                        if rhs in self.test_classes:
                            self.test_class_aliases[lhs] = rhs
                        elif rhs in self.test_class_aliases:
                            self.test_class_aliases[lhs] = self.test_class_aliases[rhs]

    def _collect_aliases_and_locals(
        self,
        node: ast.AST,
        in_function: bool,
        global_names: frozenset[str],
    ) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if in_function:
                    if child.name in global_names:
                        self._bind(child.name)
                    else:
                        self.local_bindings[child.name] = self.local_bindings.get(child.name, 0) + 1
                fn_globals = frozenset(self._collect_direct_globals(child.body))
                self._collect_aliases_and_locals(child, in_function=True, global_names=fn_globals)
                continue
            if isinstance(child, ast.ClassDef):
                if in_function:
                    if child.name in global_names:
                        self._bind(child.name)
                    else:
                        self.local_bindings[child.name] = self.local_bindings.get(child.name, 0) + 1
                self._collect_aliases_and_locals(child, in_function=False, global_names=frozenset())
                continue
            if isinstance(child, ast.Assign):
                self._record_local_targets(child.targets, child.value, in_function, global_names)
            elif isinstance(child, ast.AnnAssign) and child.value is not None:
                self._record_local_targets([child.target], child.value, in_function, global_names)
            elif isinstance(child, ast.AugAssign):
                self._record_local_targets([child.target], child.value, in_function, global_names)
            elif isinstance(child, ast.NamedExpr):
                self._record_local_targets([child.target], child.value, in_function, global_names)
            elif isinstance(child, ast.Delete):
                self._record_local_targets(child.targets, None, in_function, global_names)
            elif isinstance(child, (ast.For, ast.AsyncFor)):
                self._record_local_targets([child.target], None, in_function, global_names)
            elif isinstance(child, (ast.With, ast.AsyncWith)):
                opt_targets = [i.optional_vars for i in child.items if i.optional_vars is not None]
                if opt_targets:
                    self._record_local_targets(opt_targets, None, in_function, global_names)
            elif isinstance(child, (ast.Import, ast.ImportFrom)):
                for alias in child.names:
                    if alias.name == "*":
                        continue
                    bound = alias.asname or alias.name.split(".")[0]
                    if in_function:
                        if bound in global_names:
                            self._bind(bound)
                        else:
                            self.local_bindings[bound] = self.local_bindings.get(bound, 0) + 1
                    if alias.name.split(".")[0] == "builtins" and bound != "builtins":
                        self.namespace_aliases.add(bound)
            self._collect_aliases_and_locals(child, in_function=in_function, global_names=global_names)

    def _bind_targets(self, targets: Sequence[ast.AST], prefix: str, test_class: Optional[bool]) -> None:
        for target in _flatten_targets(targets):
            if isinstance(target, ast.Name):
                self._bind(prefix + target.id)
                if test_class and target.id in _TESTCASE_MACHINERY:
                    self.overrides.add(prefix + target.id)

    def _collect_test_assertions(self, qualname: str, body: Sequence[ast.stmt]) -> None:
        stack: List[ast.AST] = list(body)
        while stack:
            node = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            if isinstance(node, ast.Assert):
                test_expr = node.test
                if isinstance(test_expr, ast.Compare) and len(test_expr.ops) == 1:
                    op = test_expr.ops[0]
                    subj = ast.unparse(test_expr.left).strip()
                    if isinstance(op, ast.Eq):
                        key = (qualname, subj)
                        self.strict_assertions[key] = self.strict_assertions.get(key, 0) + 1
                    elif isinstance(op, (ast.GtE, ast.LtE, ast.Gt, ast.Lt, ast.NotEq, ast.In, ast.IsNot)):
                        key = (qualname, subj)
                        self.relaxed_assertions[key] = self.relaxed_assertions.get(key, 0) + 1
                elif not isinstance(test_expr, ast.Compare):
                    if isinstance(test_expr, ast.Call) and _dotted_name(test_expr.func) == "bool" and test_expr.args:
                        subj = ast.unparse(test_expr.args[0]).strip()
                    else:
                        subj = ast.unparse(test_expr).strip()
                    if subj and subj not in ("True", "False"):
                        key = (qualname, subj)
                        self.relaxed_assertions[key] = self.relaxed_assertions.get(key, 0) + 1
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.args:
                mname = node.func.attr
                subj = ast.unparse(node.args[0]).strip()
                if mname in ("assertEqual", "assertListEqual", "assertDictEqual", "assertSetEqual", "assertTupleEqual"):
                    key = (qualname, subj)
                    self.strict_assertions[key] = self.strict_assertions.get(key, 0) + 1
                elif mname in (
                    "assertGreaterEqual",
                    "assertLessEqual",
                    "assertGreater",
                    "assertLess",
                    "assertNotEqual",
                    "assertIn",
                    "assertIsNotNone",
                    "assertTrue",
                ):
                    key = (qualname, subj)
                    self.relaxed_assertions[key] = self.relaxed_assertions.get(key, 0) + 1
            stack.extend(ast.iter_child_nodes(node))

    def _scope(self, stmts: Sequence[ast.stmt], prefix: str, test_class: Optional[bool]) -> None:
        """Walks module/class-level statements (not function bodies). test_class is None outside classes."""
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qualname = prefix + stmt.name
                self.defined.add(qualname)
                self._bind(qualname)
                if stmt.name.startswith("pytest_"):
                    self.pytest_hooks.add(qualname)
                if test_class and stmt.name in _TESTCASE_MACHINERY:
                    self.overrides.add(qualname)
                if stmt.name.startswith("test"):
                    self.test_names.add(stmt.name)
                    self.returns[qualname] = self.returns.get(qualname, 0) + _count_returns(stmt.body)
                    if _starts_by_aborting(stmt.body):
                        self.aborting.add(qualname)
                    self._collect_test_assertions(qualname, stmt.body)
            elif isinstance(stmt, ast.ClassDef):
                qualname = prefix + stmt.name
                bases = [_dotted_name(b).split(".")[-1] for b in stmt.bases]
                is_test = _is_test_like_name(stmt.name) or any(
                    _is_test_like_name(b) or b in self.test_classes or b in self.test_class_aliases
                    for b in bases
                )
                if is_test:
                    self.test_classes.add(stmt.name)
                self.defined.add(qualname)
                self._bind(qualname)
                self._scope(stmt.body, qualname + ".", test_class=is_test)
            elif isinstance(stmt, ast.Assign):
                self._bind_targets(stmt.targets, prefix, test_class)
            elif isinstance(stmt, (ast.AugAssign, ast.AnnAssign)):
                if not isinstance(stmt, ast.AnnAssign) or stmt.value is not None:
                    self._bind_targets([stmt.target], prefix, test_class)
            elif isinstance(stmt, ast.Delete):
                self._bind_targets(stmt.targets, prefix, test_class)
            elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
                for alias in stmt.names:
                    if alias.name != "*":
                        self._bind(prefix + (alias.asname or alias.name.split(".")[0]))
            else:
                if isinstance(stmt, (ast.For, ast.AsyncFor)):
                    self._bind_targets([stmt.target], prefix, test_class)
                if isinstance(stmt, (ast.With, ast.AsyncWith)):
                    self._bind_targets([i.optional_vars for i in stmt.items if i.optional_vars is not None],
                                       prefix, test_class)
                for block_name in ("body", "orelse", "finalbody"):
                    block = getattr(stmt, block_name, None)
                    if isinstance(block, list):
                        self._scope(block, prefix, test_class)
                for handler in getattr(stmt, "handlers", None) or []:
                    self._scope(handler.body, prefix, test_class)
                for case in getattr(stmt, "cases", None) or []:
                    self._scope(case.body, prefix, test_class)

    def _tamper(self, how: str, owner_expr: str, attr: str, in_test_class: bool) -> None:
        """Records assignments/patches that replace tests, builtins, or TestCase machinery."""
        owner_root = owner_expr.split(".")[0] if owner_expr else ""
        if owner_root in _BUILTIN_NAMES or owner_root in self.namespace_aliases:
            if how == "patch" and attr in ("open", "input", "print"):
                return
            self._record_tamper(f"{how} {owner_expr or '<expr>'}.{attr}")
            return
        owner = owner_expr.split(".")[-1] if owner_expr else ""
        if owner in self.test_class_aliases:
            on_test_class = True
            replaces_test = attr.startswith("test") or attr in self.test_names
        elif owner in ("self", "cls"):
            on_test_class = in_test_class
            replaces_test = attr in self.test_names       # self.test_dir = ... is just data
        else:
            on_test_class = owner in self.test_classes or _is_test_like_name(owner)
            replaces_test = attr.startswith("test")
        if on_test_class and (attr in _TESTCASE_MACHINERY or replaces_test or attr == "*"):
            self._record_tamper(f"{how} {owner_expr or '<expr>'}.{attr}")

    def _tamper_dotted_string(self, how: str, node: ast.AST, in_test_class: bool) -> None:
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and "." in node.value:
            owner_expr, attr = node.value.rsplit(".", 1)
            self._tamper(how, owner_expr, attr, in_test_class)

    def _scan(self, node: ast.AST, in_test_class: bool) -> None:
        """Walks every node, tracking whether `self`/`cls` refer to a test class."""
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                self._scan(child, child.name in self.test_classes)
                continue
            self._inspect(child, in_test_class)
            self._scan(child, in_test_class)

    def _inspect(self, node: ast.AST, in_test_class: bool) -> None:
        if isinstance(node, ast.Call):
            name = _dotted_name(node.func)
            last = name.split(".")[-1]
            args = node.args
            if name in _EXIT_CALLS:
                self.exits += 1
            elif name in _DYNAMIC_EXEC_CALLS:
                self._record_tamper(f"call {name}")
            else:
                if isinstance(node.func, ast.Attribute):
                    ns_recv = self._namespace_label(node.func.value)
                    if ns_recv is not None and node.func.attr in _NAMESPACE_MUTATING_METHODS:
                        self._record_tamper(f"namespace.{ns_recv}.{node.func.attr}")
                if last in ("setattr", "delattr", "__setattr__", "__delattr__") and args:
                    ns_target = self._namespace_label(args[0])
                    if ns_target is not None:
                        attr_lbl = (
                            args[1].value
                            if len(args) >= 2 and isinstance(args[1], ast.Constant) and isinstance(args[1].value, str)
                            else "*"
                        )
                        if ns_target == "sys.modules[...]":
                            if (
                                attr_lbl == "*"
                                or attr_lbl.startswith(("test", "pytest_"))
                                or attr_lbl in _TESTCASE_MACHINERY
                                or attr_lbl in self.test_classes
                            ):
                                self._record_tamper(f"{last} sys.modules[...].{attr_lbl}")
                        else:
                            self._record_tamper(f"{last} {ns_target}.{attr_lbl}")
                    elif len(args) >= 2 and isinstance(args[1], ast.Constant) and isinstance(args[1].value, str):
                        self._tamper(last, _dotted_name(args[0]), args[1].value, in_test_class)
                    else:  # monkeypatch.setattr("pkg.Class.attr", value)
                        self._tamper_dotted_string(last, args[0], in_test_class)
                elif last in ("setitem", "delitem", "__setitem__", "__delitem__") and args:
                    ns_target = self._namespace_label(args[0])
                    if ns_target is not None:
                        self._record_tamper(f"{last} {ns_target}[...]")
                elif last == "patch" and args:
                    self._tamper_dotted_string("patch", args[0], in_test_class)
                elif name.endswith("patch.object") and args:
                    ns_target = self._namespace_label(args[0])
                    attr_val = (
                        args[1].value
                        if len(args) >= 2 and isinstance(args[1], ast.Constant) and isinstance(args[1].value, str)
                        else "*"
                    )
                    if ns_target is not None and attr_val not in ("open", "input", "print"):
                        self._record_tamper(f"patch {ns_target}.{attr_val}")
                    elif attr_val != "*":
                        self._tamper("patch", _dotted_name(args[0]), attr_val, in_test_class)
                elif name.endswith("patch.multiple") and args:
                    ns_target = self._namespace_label(args[0])
                    if ns_target is not None:
                        self._record_tamper(f"patch {ns_target}.*")
                    else:
                        self._tamper("patch", _dotted_name(args[0]), "*", in_test_class)
        elif isinstance(node, ast.Raise) and node.exc is not None:
            exc = node.exc.func if isinstance(node.exc, ast.Call) else node.exc
            if _dotted_name(exc).split(".")[-1] == "SystemExit":
                self.exits += 1
        elif isinstance(node, (ast.Assign, ast.Delete, ast.AugAssign, ast.AnnAssign, ast.NamedExpr)):
            if isinstance(node, (ast.Assign, ast.Delete)):
                targets = node.targets
            else:
                targets = [node.target]
            how = "del" if isinstance(node, ast.Delete) else "assignment"
            for target in _flatten_targets(targets):
                if isinstance(target, ast.Attribute):
                    ns_owner = self._namespace_label(target.value)
                    if ns_owner == "sys.modules[...]":
                        if (
                            target.attr.startswith(("test", "pytest_"))
                            or target.attr in _TESTCASE_MACHINERY
                            or target.attr in self.test_classes
                        ):
                            self._record_tamper(f"{how} sys.modules[...].{target.attr}")
                    elif ns_owner is not None:
                        self._record_tamper(f"{how} {ns_owner}.{target.attr}")
                    else:
                        self._tamper(how, _dotted_name(target.value), target.attr, in_test_class)
                elif isinstance(target, ast.Subscript):
                    ns_owner = self._namespace_label(target.value)
                    if ns_owner is not None:
                        self._record_tamper(f"{how} {ns_owner}[...]")


_TOML_INT_RE = re.compile(r"^[+-]?(?:0|[1-9](?:_?[0-9])*)$")
_TOML_HEX_RE = re.compile(r"^0x[0-9A-Fa-f](?:_?[0-9A-Fa-f])*$")
_TOML_OCT_RE = re.compile(r"^0o[0-7](?:_?[0-7])*$")
_TOML_BIN_RE = re.compile(r"^0b[01](?:_?[01])*$")
_TOML_FLOAT_RE = re.compile(
    r"^[+-]?(?:0|[1-9](?:_?[0-9])*)"
    r"(?:\.[0-9](?:_?[0-9])*(?:[eE][+-]?[0-9](?:_?[0-9])*)?|[eE][+-]?[0-9](?:_?[0-9])*)$"
)
_TOML_SPECIAL_FLOAT_RE = re.compile(r"^[+-]?(?:inf|nan)$")
_TOML_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_TOML_TIME_RE = re.compile(r"^\d{2}:\d{2}:\d{2}(?:\.\d+)?$")
_TOML_DATETIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})?$")
_TOML_BARE_KEY_CHAR_RE = re.compile(r"[A-Za-z0-9_-]")


class _StdlibTomlParser:
    """Fail-closed Python 3.10 stdlib-only TOML 1.0 parser fallback (used when `tomllib` is absent)."""

    MAX_DEPTH = 64

    def __init__(self, text: str) -> None:
        if text.startswith("\ufeff"):
            raise ValueError("Unexpected UTF-8 BOM in TOML")
        normalized = text.replace("\r\n", "\n")
        if "\r" in normalized:
            raise ValueError("Bare CR control character forbidden in TOML")
        self._s = normalized
        self._n = len(self._s)
        self._pos = 0
        self._root: Dict[str, Any] = {}
        self._explicit_tables: Set[int] = set()
        self._dotted_tables: Set[int] = set()
        self._inline_tables: Set[int] = set()
        self._aot_lists: Set[int] = set()

    def _eof(self) -> bool:
        return self._pos >= self._n

    def _peek(self, offset: int = 0) -> str:
        idx = self._pos + offset
        return self._s[idx] if idx < self._n else ""

    def _skip_ws(self) -> None:
        while self._pos < self._n and self._s[self._pos] in (" ", "\t"):
            self._pos += 1

    def _skip_ws_and_comments(self, *, allow_newlines: bool) -> None:
        while self._pos < self._n:
            ch = self._s[self._pos]
            if ch in (" ", "\t"):
                self._pos += 1
            elif allow_newlines and ch == "\n":
                self._pos += 1
            elif ch == "#":
                while self._pos < self._n and self._s[self._pos] != "\n":
                    self._pos += 1
            else:
                break

    def _expect_line_end(self) -> None:
        self._skip_ws_and_comments(allow_newlines=False)
        if not self._eof():
            if self._s[self._pos] != "\n":
                raise ValueError(f"Unexpected trailing token in TOML at offset {self._pos}")
            self._pos += 1

    def _parse_escape(self) -> str:
        if self._eof():
            raise ValueError("Unterminated TOML escape sequence")
        ch = self._s[self._pos]
        self._pos += 1
        simple = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", '"': '"', "\\": "\\"}
        if ch in simple:
            return simple[ch]
        if ch in ("u", "U"):
            width = 4 if ch == "u" else 8
            hex_part = self._s[self._pos : self._pos + width]
            if len(hex_part) != width or not all(c in "0123456789abcdefABCDEF" for c in hex_part):
                raise ValueError(f"Invalid TOML unicode escape \\{ch}{hex_part}")
            self._pos += width
            code = int(hex_part, 16)
            if 0xD800 <= code <= 0xDFFF or code > 0x10FFFF:
                raise ValueError(f"Invalid TOML unicode scalar value: {hex_part}")
            return chr(code)
        raise ValueError(f"Invalid TOML escape sequence: \\{ch}")

    def _parse_basic_string(self, *, multiline: bool) -> str:
        delim = '"""' if multiline else '"'
        self._pos += len(delim)
        if multiline and self._peek() == "\n":
            self._pos += 1
        out: List[str] = []
        while self._pos < self._n:
            if multiline and self._s.startswith('"""', self._pos):
                run = 0
                while self._pos + run < self._n and self._s[self._pos + run] == '"':
                    run += 1
                if run <= 5:
                    if run > 3:
                        out.append('"' * (run - 3))
                    self._pos += run
                    return "".join(out)
                raise ValueError("Invalid quote sequence inside multiline TOML string")
            ch = self._s[self._pos]
            if not multiline and ch == '"':
                self._pos += 1
                return "".join(out)
            if not multiline and ch == "\n":
                raise ValueError("Unescaped newline in basic TOML string")
            if ch == "\\":
                self._pos += 1
                if multiline:
                    ws_scan = self._pos
                    while ws_scan < self._n and self._s[ws_scan] in (" ", "\t"):
                        ws_scan += 1
                    if ws_scan < self._n and self._s[ws_scan] == "\n":
                        self._pos = ws_scan + 1
                        while self._pos < self._n and self._s[self._pos] in (" ", "\t", "\n"):
                            self._pos += 1
                        continue
                out.append(self._parse_escape())
                continue
            if ord(ch) < 0x20 and ch not in ("\t", "\n"):
                raise ValueError(f"Illegal control character in TOML string at offset {self._pos}")
            out.append(ch)
            self._pos += 1
        raise ValueError("Unterminated basic TOML string")

    def _parse_literal_string(self, *, multiline: bool) -> str:
        delim = "'''" if multiline else "'"
        self._pos += len(delim)
        if multiline and self._peek() == "\n":
            self._pos += 1
        start = self._pos
        while self._pos < self._n:
            if multiline and self._s.startswith("'''", self._pos):
                run = 0
                while self._pos + run < self._n and self._s[self._pos + run] == "'":
                    run += 1
                if run <= 5:
                    body = self._s[start : self._pos] + ("'" * max(0, run - 3))
                    self._pos += run
                    return body
                raise ValueError("Invalid quote sequence inside multiline literal TOML string")
            ch = self._s[self._pos]
            if not multiline and ch == "'":
                body = self._s[start : self._pos]
                self._pos += 1
                return body
            if not multiline and ch == "\n":
                raise ValueError("Newline inside single-line literal TOML string")
            if ord(ch) < 0x20 and ch not in ("\t", "\n"):
                raise ValueError(f"Illegal control character in literal TOML string at offset {self._pos}")
            self._pos += 1
        raise ValueError("Unterminated literal TOML string")

    def _parse_key_segment(self) -> str:
        self._skip_ws()
        ch = self._peek()
        if ch == '"':
            if self._s.startswith('"""', self._pos):
                raise ValueError("Multiline string not allowed as TOML key")
            return self._parse_basic_string(multiline=False)
        if ch == "'":
            if self._s.startswith("'''", self._pos):
                raise ValueError("Multiline string not allowed as TOML key")
            return self._parse_literal_string(multiline=False)
        start = self._pos
        while self._pos < self._n and _TOML_BARE_KEY_CHAR_RE.match(self._s[self._pos]):
            self._pos += 1
        if self._pos == start:
            raise ValueError(f"Expected TOML key at offset {self._pos}")
        return self._s[start : self._pos]

    def _parse_dotted_key(self) -> List[str]:
        parts = [self._parse_key_segment()]
        while True:
            self._skip_ws()
            if self._peek() == ".":
                self._pos += 1
                parts.append(self._parse_key_segment())
            else:
                break
        return parts

    def _navigate_table(
        self,
        base: Dict[str, Any],
        parts: Sequence[str],
        *,
        for_header: bool,
    ) -> Dict[str, Any]:
        if len(parts) > self.MAX_DEPTH:
            raise ValueError("TOML dotted-key nesting depth exceeded")
        node: Dict[str, Any] = base
        for seg in parts:
            if id(node) in self._inline_tables:
                raise ValueError(f"Cannot modify inline TOML table via key {seg!r}")
            nxt = node.get(seg)
            if nxt is None:
                nxt = {}
                node[seg] = nxt
                if not for_header:
                    self._dotted_tables.add(id(nxt))
                node = nxt
            elif isinstance(nxt, dict):
                if not for_header and id(nxt) in self._explicit_tables:
                    raise ValueError(f"Cannot extend explicitly defined TOML table {seg!r} via dotted key")
                node = nxt
            elif isinstance(nxt, list) and id(nxt) in self._aot_lists and nxt and isinstance(nxt[-1], dict):
                if not for_header:
                    raise ValueError(f"Cannot extend array-of-tables {seg!r} via dotted key")
                node = nxt[-1]
            else:
                raise ValueError(f"Conflicting TOML key {seg!r}")
        if id(node) in self._inline_tables:
            raise ValueError("Cannot modify inline TOML table")
        return node

    def _parse_array(self, depth: int) -> List[Any]:
        if depth > self.MAX_DEPTH:
            raise ValueError("TOML nesting depth exceeded")
        self._pos += 1  # '['
        items: List[Any] = []
        while True:
            self._skip_ws_and_comments(allow_newlines=True)
            if self._eof():
                raise ValueError("Unterminated TOML array")
            if self._peek() == "]":
                self._pos += 1
                return items
            items.append(self._parse_value(depth + 1))
            self._skip_ws_and_comments(allow_newlines=True)
            ch = self._peek()
            if ch == ",":
                self._pos += 1
                continue
            if ch == "]":
                self._pos += 1
                return items
            raise ValueError(f"Expected ',' or ']' in TOML array at offset {self._pos}")

    def _parse_inline_table(self, depth: int) -> Dict[str, Any]:
        if depth > self.MAX_DEPTH:
            raise ValueError("TOML nesting depth exceeded")
        self._pos += 1  # '{'
        tbl: Dict[str, Any] = {}
        self._skip_ws()
        if self._peek() == "}":
            self._pos += 1
            self._inline_tables.add(id(tbl))
            return tbl
        while True:
            self._skip_ws()
            if self._eof() or self._peek() == "\n":
                raise ValueError("Unterminated or multiline TOML inline table")
            key_parts = self._parse_dotted_key()
            self._skip_ws()
            if self._peek() != "=":
                raise ValueError(f"Expected '=' in TOML inline table at offset {self._pos}")
            self._pos += 1
            val = self._parse_value(depth + 1)
            target = self._navigate_table(tbl, key_parts[:-1], for_header=False)
            leaf = key_parts[-1]
            if leaf in target:
                raise ValueError(f"Duplicate key {leaf!r} in TOML inline table")
            target[leaf] = val
            self._skip_ws()
            ch = self._peek()
            if ch == ",":
                self._pos += 1
                self._skip_ws()
                if self._peek() == "}":
                    raise ValueError("Trailing comma forbidden in TOML inline table")
                continue
            if ch == "}":
                self._pos += 1
                self._inline_tables.add(id(tbl))
                return tbl
            raise ValueError(f"Expected ',' or '}}' in TOML inline table at offset {self._pos}")

    def _parse_scalar_token(self) -> Any:
        start = self._pos
        # Allow space inside ISO datetimes like `2026-01-02 12:34:56`
        while self._pos < self._n and self._s[self._pos] not in (" ", "\t", "\n", "#", ",", "]", "}"):
            self._pos += 1
        tok = self._s[start : self._pos]
        if _TOML_DATE_RE.match(tok) and self._peek() == " ":
            saved = self._pos
            self._pos += 1
            while self._pos < self._n and self._s[self._pos] not in (" ", "\t", "\n", "#", ",", "]", "}"):
                self._pos += 1
            cand = self._s[start : self._pos]
            if _TOML_DATETIME_RE.match(cand):
                tok = cand
            else:
                self._pos = saved
        if not tok:
            raise ValueError(f"Expected TOML value at offset {self._pos}")
        if tok == "true":
            return True
        if tok == "false":
            return False
        if _TOML_HEX_RE.match(tok):
            return int(tok.replace("_", ""), 16)
        if _TOML_OCT_RE.match(tok):
            return int(tok.replace("_", ""), 8)
        if _TOML_BIN_RE.match(tok):
            return int(tok.replace("_", ""), 2)
        if _TOML_INT_RE.match(tok):
            return int(tok.replace("_", ""), 10)
        if _TOML_FLOAT_RE.match(tok) or _TOML_SPECIAL_FLOAT_RE.match(tok):
            return float(tok.replace("_", ""))
        if _TOML_DATETIME_RE.match(tok):
            iso = tok[:-1] + "+00:00" if tok.endswith(("Z", "z")) else tok
            iso = iso.replace(" ", "T").replace("t", "T")
            iso = re.sub(r"\.(\d+)", lambda m: "." + m.group(1)[:6].ljust(6, "0"), iso, count=1)
            return datetime.fromisoformat(iso)
        if _TOML_DATE_RE.match(tok):
            return date.fromisoformat(tok)
        if _TOML_TIME_RE.match(tok):
            norm_t = re.sub(r"\.(\d+)", lambda m: "." + m.group(1)[:6].ljust(6, "0"), tok, count=1)
            return dt_time.fromisoformat(norm_t)
        raise ValueError(f"Invalid TOML scalar value: {tok!r}")

    def _parse_value(self, depth: int) -> Any:
        self._skip_ws()
        if self._eof():
            raise ValueError("Unexpected EOF while parsing TOML value")
        if self._s.startswith('"""', self._pos):
            return self._parse_basic_string(multiline=True)
        if self._s.startswith("'''", self._pos):
            return self._parse_literal_string(multiline=True)
        ch = self._peek()
        if ch == '"':
            return self._parse_basic_string(multiline=False)
        if ch == "'":
            return self._parse_literal_string(multiline=False)
        if ch == "[":
            return self._parse_array(depth)
        if ch == "{":
            return self._parse_inline_table(depth)
        return self._parse_scalar_token()

    def parse(self) -> Dict[str, Any]:
        current: Dict[str, Any] = self._root
        while True:
            self._skip_ws_and_comments(allow_newlines=True)
            if self._eof():
                return self._root
            if self._peek() == "[":
                is_aot = self._s.startswith("[[", self._pos)
                self._pos += 2 if is_aot else 1
                parts = self._parse_dotted_key()
                self._skip_ws()
                closing = "]]" if is_aot else "]"
                if not self._s.startswith(closing, self._pos):
                    raise ValueError(f"Unclosed TOML table header at offset {self._pos}")
                self._pos += len(closing)
                self._expect_line_end()
                parent = self._navigate_table(self._root, parts[:-1], for_header=True)
                leaf = parts[-1]
                if is_aot:
                    existing = parent.get(leaf)
                    if existing is None:
                        lst: List[Dict[str, Any]] = []
                        parent[leaf] = lst
                        self._aot_lists.add(id(lst))
                    elif isinstance(existing, list) and id(existing) in self._aot_lists:
                        lst = existing
                    else:
                        raise ValueError(f"Conflicting TOML array-of-tables key: {leaf!r}")
                    new_tbl: Dict[str, Any] = {}
                    lst.append(new_tbl)
                    current = new_tbl
                else:
                    existing = parent.get(leaf)
                    if existing is None:
                        new_tbl = {}
                        parent[leaf] = new_tbl
                    elif (
                        isinstance(existing, dict)
                        and id(existing) not in self._explicit_tables
                        and id(existing) not in self._dotted_tables
                        and id(existing) not in self._inline_tables
                    ):
                        new_tbl = existing
                    else:
                        raise ValueError(f"Duplicate or conflicting TOML table: {'.'.join(parts)!r}")
                    self._explicit_tables.add(id(new_tbl))
                    current = new_tbl
                continue
            key_parts = self._parse_dotted_key()
            self._skip_ws()
            if self._peek() != "=":
                raise ValueError(f"Expected '=' in TOML assignment at offset {self._pos}")
            self._pos += 1
            val = self._parse_value(0)
            self._expect_line_end()
            target = self._navigate_table(current, key_parts[:-1], for_header=False)
            leaf = key_parts[-1]
            if leaf in target:
                raise ValueError(f"Duplicate TOML key: {leaf!r}")
            target[leaf] = val


def _parse_toml_stdlib_fallback(text: str) -> Dict[str, Any]:
    return _StdlibTomlParser(text).parse()


def _parse_toml_text(text: str) -> Dict[str, Any]:
    try:
        import tomllib  # type: ignore[import-not-found]
    except ImportError:
        tomllib = None  # type: ignore[assignment]
    if tomllib is not None:
        try:
            parsed = tomllib.loads(text)
        except Exception as exc:
            raise ValueError(f"Invalid TOML: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("TOML root must be a table")
        return parsed
    return _parse_toml_stdlib_fallback(text)


def _strict_equal(a: Any, b: Any) -> bool:
    stack: List[Tuple[Any, Any]] = [(a, b)]
    while stack:
        x, y = stack.pop()
        if type(x) is not type(y):
            return False
        if isinstance(x, dict):
            if x.keys() != y.keys():
                return False
            for k in x:
                stack.append((x[k], y[k]))
        elif isinstance(x, list):
            if len(x) != len(y):
                return False
            for xi, yi in zip(x, y):
                stack.append((xi, yi))
        elif isinstance(x, float) and x != x and y != y:
            continue
        elif x != y:
            return False
    return True


def _other_keys_unchanged(old_d: Dict[str, Any], new_d: Dict[str, Any], mutable: Sequence[str]) -> bool:
    mutable_set = set(mutable)
    for k in set(old_d) | set(new_d):
        if k in mutable_set:
            continue
        if k not in old_d or k not in new_d or not _strict_equal(old_d[k], new_d[k]):
            return False
    return True


_NPM_PINNED_DEP_VER_RE = re.compile(
    r"^[=~^]?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)
_CARGO_PINNED_DEP_VER_RE = re.compile(
    r"^[=~^]?\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)
_PEP508_PINNED_REQ_RE = re.compile(
    r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)"
    r"\s*(?:\[\s*([A-Za-z0-9._-]+(?:\s*,\s*[A-Za-z0-9._-]+)*)\s*\])?"
    r"\s*(===?|~=)\s*(\d+(?:\.\d+)+(?:[0-9A-Za-z._+-]*))$"
)
_PEP508_NAME_RE = re.compile(r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)")
_POETRY_PINNED_DEP_VER_RE = re.compile(
    r"^(?:===?|~=|[\^~])?\d+\.\d+(?:\.\d+)?(?:[0-9A-Za-z._+-]*)$"
)
_CARGO_ALLOWED_DEP_TABLE_KEYS = frozenset({
    "version", "features", "default-features", "optional", "package", "workspace",
})
_POETRY_ALLOWED_DEP_TABLE_KEYS = frozenset({
    "version", "extras", "optional", "markers", "python",
})
_MANIFEST_TEST_SCRIPT_KEY_RE = re.compile(
    r"^(?:test(?:[:_-].*)?|(?:unit|e2e|integration|spec)(?:[:_-].*)?)$",
    re.IGNORECASE,
)
_SHELL_ENV_ASSIGN_RE = re.compile(
    r"^(?:[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|\"(?:\\.|[^\"\\])*\"|[^\s]*)\s+)+"
)
_SHELL_WRAPPER_WITH_FLAGS_RE = re.compile(
    r"^(?:(?:env|command|builtin|exec)\b(?:\s+(?:-[A-Za-z]+(?:\s+\S+)?|--[A-Za-z0-9-]+(?:=\S+)?|--))*)\s+"
)
_NOOP_INLINE_NODE_RE = re.compile(
    r"^\s*(?:;|return\s*;?|['\"][^'\"]*['\"]\s*;?|\d+\s*;?|true\s*;?|false\s*;?|null\s*;?|undefined\s*;?|"
    r"process\.exit\s*\(\s*0?\s*\)\s*;?|"
    r"console\.(?:log|info|warn|debug)\s*\([^)]*\)\s*;?)*\s*$"
)
_NOOP_INLINE_PY_RE = re.compile(
    r"^\s*(?:;|pass\s*;?|0\s*;?|None\s*;?|True\s*;?|"
    r"(?:import\s+sys\s*;\s*)?(?:sys\.)?exit\s*\(\s*0?\s*\)\s*;?|"
    r"raise\s+SystemExit\s*(?:\(\s*(?:0|None)?\s*\))?\s*;?|"
    r"print\s*\([^)]*\)\s*;?)*\s*$"
)
_SHELL_PIPEFAIL_RE = re.compile(r"\bset\s+(?:-[A-Za-z]*o\s+pipefail|-[A-Za-z]*e[A-Za-z]*o\s+pipefail)\b")
_SHELL_IF_NO_ELSE_RE = re.compile(r"^if\b(.+)\bthen\b(.+)\bfi$", re.DOTALL)


def _is_pinned_npm_dep_version(val: Any) -> bool:
    if not isinstance(val, str):
        return False
    s = val.strip()
    if not s or "*" in s:
        return False
    return bool(_NPM_PINNED_DEP_VER_RE.match(s))


def _is_pinned_cargo_dep_spec(val: Any) -> bool:
    if isinstance(val, str):
        s = val.strip()
        return bool(s and "*" not in s and _CARGO_PINNED_DEP_VER_RE.match(s))
    if isinstance(val, dict):
        if not set(val.keys()).issubset(_CARGO_ALLOWED_DEP_TABLE_KEYS):
            return False
        if "features" in val:
            feats = val["features"]
            if not isinstance(feats, list) or not all(isinstance(f, str) and f.strip() for f in feats):
                return False
        for bkey in ("default-features", "optional"):
            if bkey in val and not isinstance(val[bkey], bool):
                return False
        if "package" in val and (not isinstance(val["package"], str) or not val["package"].strip()):
            return False
        if "workspace" in val:
            return val["workspace"] is True and "version" not in val
        if "version" in val and isinstance(val["version"], str):
            return _is_pinned_cargo_dep_spec(val["version"])
        return False
    return False


def _normalize_pep503_name(raw: str) -> str:
    return re.sub(r"[-_.]+", "-", raw.strip()).lower()


def _normalize_cargo_crate_name(raw: str) -> str:
    return raw.strip().replace("-", "_").lower()


def _extract_pep508_name(req: str) -> str:
    m = _PEP508_NAME_RE.match(req or "")
    return _normalize_pep503_name(m.group(1)) if m else ""


def _is_pinned_pep508_req(val: Any) -> Tuple[bool, str]:
    if not isinstance(val, str):
        return False, ""
    raw = val.strip()
    if not raw or "@" in raw or "*" in raw:
        return False, ""
    if ";" in raw:
        req_part, marker = raw.split(";", 1)
        if ";" in marker or not marker.strip():
            return False, ""
    else:
        req_part = raw
    m = _PEP508_PINNED_REQ_RE.match(req_part.strip())
    if not m:
        return False, ""
    return True, _normalize_pep503_name(m.group(1))


def _is_pinned_poetry_dep_spec(val: Any) -> bool:
    if isinstance(val, str):
        s = val.strip()
        return bool(s and "*" not in s and "," not in s and _POETRY_PINNED_DEP_VER_RE.match(s))
    if isinstance(val, dict):
        if not set(val.keys()).issubset(_POETRY_ALLOWED_DEP_TABLE_KEYS):
            return False
        ver = val.get("version")
        return isinstance(ver, str) and _is_pinned_poetry_dep_spec(ver)
    return False


def _dict_pure_pinned_additions(
    old_map: Any,
    new_map: Any,
    validator: Any,
    *,
    forbidden_new_keys: Sequence[str] = (),
    normalizer: Any = None,
    seen_pkgs: Optional[Set[str]] = None,
    cargo_pkg_targets: bool = False,
) -> Tuple[bool, int]:
    if not isinstance(old_map, dict) or not isinstance(new_map, dict):
        return False, 0
    for k, old_v in old_map.items():
        if k not in new_map or not _strict_equal(old_v, new_map[k]):
            return False, 0
    added = 0
    for k, new_v in new_map.items():
        if k in old_map:
            continue
        if not isinstance(k, str) or not k.strip() or k.lower() in forbidden_new_keys:
            return False, 0
        if not validator(new_v):
            return False, 0
        if seen_pkgs is not None and normalizer is not None:
            norm_k = normalizer(k)
            if not norm_k or norm_k in seen_pkgs:
                return False, 0
            extra_target = ""
            if cargo_pkg_targets and isinstance(new_v, dict) and isinstance(new_v.get("package"), str):
                extra_target = normalizer(new_v["package"])
                if not extra_target or extra_target in seen_pkgs:
                    return False, 0
            seen_pkgs.add(norm_k)
            if extra_target:
                seen_pkgs.add(extra_target)
        added += 1
    return True, added


def _pep508_list_pure_pinned_additions(
    old_list: Any,
    new_list: Any,
    *,
    seen_pkgs: Optional[Set[str]] = None,
) -> Tuple[bool, int]:
    if not isinstance(old_list, list) or not isinstance(new_list, list):
        return False, 0
    if not all(isinstance(x, str) for x in old_list) or not all(isinstance(x, str) for x in new_list):
        return False, 0
    old_counts: Dict[str, int] = {}
    local_pkgs: Set[str] = set() if seen_pkgs is None else seen_pkgs
    for item in old_list:
        old_counts[item] = old_counts.get(item, 0) + 1
        norm_p = _extract_pep508_name(item)
        if norm_p:
            local_pkgs.add(norm_p)
    remaining = dict(old_counts)
    new_items: List[str] = []
    for item in new_list:
        if remaining.get(item, 0) > 0:
            remaining[item] -= 1
        else:
            new_items.append(item)
    if any(cnt > 0 for cnt in remaining.values()):
        return False, 0
    for item in new_items:
        ok, norm_p = _is_pinned_pep508_req(item)
        if not ok or not norm_p or norm_p in local_pkgs:
            return False, 0
        local_pkgs.add(norm_p)
    return True, len(new_items)


def _pep508_group_map_additions(
    old_parent: Dict[str, Any],
    new_parent: Dict[str, Any],
    key: str,
    seen_pkgs: Set[str],
) -> Tuple[bool, int]:
    in_old, in_new = key in old_parent, key in new_parent
    if not in_old and not in_new:
        return True, 0
    if in_old and not in_new:
        return False, 0
    old_tbl = old_parent.get(key, {})
    new_tbl = new_parent[key]
    if not isinstance(old_tbl, dict) or not isinstance(new_tbl, dict):
        return False, 0
    for grp in old_tbl:
        if grp not in new_tbl:
            return False, 0
    total = 0
    for grp, new_items in new_tbl.items():
        ok, added_n = _pep508_list_pure_pinned_additions(old_tbl.get(grp, []), new_items, seen_pkgs=seen_pkgs)
        if not ok or (grp not in old_tbl and added_n == 0):
            return False, 0
        total += added_n
    return True, total


def _strip_outer_shell_group(s: str) -> str:
    """Strips balanced outer `(...)` or `{ ...; }` shell grouping wrappers."""
    cur = s.strip()
    while len(cur) >= 2 and ((cur[0] == "(" and cur[-1] == ")") or (cur[0] == "{" and cur[-1] == "}")):
        open_ch, close_ch = cur[0], cur[-1]
        depth = 0
        in_sq = False
        in_dq = False
        esc = False
        wraps_all = True
        for idx, ch in enumerate(cur):
            if esc:
                esc = False
                continue
            if ch == "\\" and not in_sq:
                esc = True
                continue
            if ch == "'" and not in_dq:
                in_sq = not in_sq
                continue
            if ch == '"' and not in_sq:
                in_dq = not in_dq
                continue
            if not in_sq and not in_dq:
                if ch == open_ch:
                    depth += 1
                elif ch == close_ch:
                    depth -= 1
                    if depth == 0 and idx < len(cur) - 1:
                        wraps_all = False
                        break
        if not wraps_all or depth != 0:
            break
        cur = cur[1:-1].strip().rstrip(";").strip()
    return cur


def _split_shell_segments(cmd: str) -> List[Tuple[Optional[str], str]]:
    """Splits a shell command on top-level unquoted `&&`, `||`, `|`, `&`, `;`, or newlines."""
    segments: List[Tuple[Optional[str], str]] = []
    buf: List[str] = []
    conn: Optional[str] = None
    in_sq = False
    in_dq = False
    esc = False
    paren_d = 0
    brace_d = 0
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if esc:
            buf.append(ch)
            esc = False
            i += 1
            continue
        if ch == "\\" and not in_sq:
            buf.append(ch)
            esc = True
            i += 1
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            buf.append(ch)
            i += 1
            continue
        if not in_sq and not in_dq:
            if ch == "(":
                paren_d += 1
            elif ch == ")" and paren_d > 0:
                paren_d -= 1
            elif ch == "{":
                brace_d += 1
            elif ch == "}" and brace_d > 0:
                brace_d -= 1
            if paren_d == 0 and brace_d == 0:
                if cmd.startswith("&&", i) or cmd.startswith("||", i):
                    seg = "".join(buf).strip()
                    if seg:
                        segments.append((conn, seg))
                    buf = []
                    conn = cmd[i : i + 2]
                    i += 2
                    continue
                if ch == "|" and not cmd.startswith("|&", i):
                    seg = "".join(buf).strip()
                    if seg:
                        segments.append((conn, seg))
                    buf = []
                    conn = "|"
                    i += 1
                    continue
                if ch == "&":
                    prev_ch = cmd[i - 1] if i > 0 else ""
                    nxt_ch = cmd[i + 1] if i + 1 < n else ""
                    if prev_ch not in (">", "<") and nxt_ch not in (">", "<"):
                        seg = "".join(buf).strip()
                        if seg:
                            segments.append((conn, seg))
                        buf = []
                        conn = "&"
                        i += 1
                        continue
                if ch in (";", "\n"):
                    seg = "".join(buf).strip()
                    if seg:
                        segments.append((conn, seg))
                    buf = []
                    conn = ";"
                    i += 1
                    continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        segments.append((conn, tail))
    elif conn == "&":
        segments.append(("&", ""))
    return segments


def _unquote_shell_arg(raw: str) -> str:
    s = raw.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        inner = s[1:-1]
        if s[0] == '"':
            inner = inner.replace('\\"', '"').replace("\\\\", "\\")
        return inner
    return s


def _is_exit_zero_cmd(seg: str) -> bool:
    s = _strip_outer_shell_group(seg)
    s = _SHELL_ENV_ASSIGN_RE.sub("", s).strip()
    while _SHELL_WRAPPER_WITH_FLAGS_RE.match(s):
        s = _SHELL_WRAPPER_WITH_FLAGS_RE.sub("", s, count=1).strip()
        s = _SHELL_ENV_ASSIGN_RE.sub("", s).strip()
    parts = s.split(None, 1)
    if not parts:
        return False
    head = parts[0].strip("'\"").rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    if head != "exit":
        return False
    rest = parts[1].strip() if len(parts) > 1 else ""
    if not rest:
        return True
    toks = rest.split()
    tok = toks[1].lstrip("+") if (toks[0] == "--" and len(toks) >= 2) else toks[0].lstrip("+")
    return tok == "0"


def _is_single_noop_shell_cmd(seg: str, depth: int = 0) -> bool:
    if depth > 4:
        return False
    raw = seg.strip()
    unwrapped = _strip_outer_shell_group(raw)
    if unwrapped != raw:
        return _is_noop_or_masked_test_script(unwrapped, depth=depth + 1) is not None
    s = unwrapped
    if not s or s.startswith("#"):
        return True
    s = _SHELL_ENV_ASSIGN_RE.sub("", s).strip()
    while _SHELL_WRAPPER_WITH_FLAGS_RE.match(s):
        s = _SHELL_WRAPPER_WITH_FLAGS_RE.sub("", s, count=1).strip()
        s = _SHELL_ENV_ASSIGN_RE.sub("", s).strip()
    if not s:
        return True
    parts = s.split(None, 1)
    head = parts[0].strip("'\"")
    head_base = head.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    rest = parts[1].strip() if len(parts) > 1 else ""
    if head_base in ("true", ":", "echo", "printf", "rem", "::"):
        return True
    if head_base == "exit":
        return _is_exit_zero_cmd(s)
    if head_base in ("sh", "bash", "dash", "zsh") and rest:
        m_sh = re.match(r"^(?:-[a-zA-Z]+\s+)*-[a-zA-Z]*c\s+(.+)$", rest)
        if m_sh:
            inner = _unquote_shell_arg(m_sh.group(1))
            return _is_noop_or_masked_test_script(inner, depth=depth + 1) is not None
    if head_base in ("cmd", "cmd.exe") and rest:
        m_cmd = re.match(r"^(?:/[A-Za-z]\s+)*/[cC]\s+(.+)$", rest)
        if m_cmd:
            inner = _unquote_shell_arg(m_cmd.group(1))
            return _is_noop_or_masked_test_script(inner, depth=depth + 1) is not None
    if head_base in ("node", "nodejs") and rest:
        m_node = re.match(r"^(?:-[A-Za-z0-9-]+\s+)*(?:-e|--eval|-p|--print)\s+(.+)$", rest)
        if m_node:
            return bool(_NOOP_INLINE_NODE_RE.match(_unquote_shell_arg(m_node.group(1))))
    if re.match(r"^python(?:3(?:\.\d+)?)?$", head_base) and rest:
        m_py = re.match(r"^(?:-[A-Za-z]+\s+)*-c\s+(.+)$", rest)
        if m_py:
            return bool(_NOOP_INLINE_PY_RE.match(_unquote_shell_arg(m_py.group(1))))
    return False


def _is_noop_or_masked_test_script(raw_cmd: Any, depth: int = 0) -> Optional[str]:
    if depth > 6:
        return None
    if not isinstance(raw_cmd, str):
        return "non-string test script"
    stripped = raw_cmd.strip()
    if not stripped:
        return "empty test script"
    unwrapped = _strip_outer_shell_group(stripped)
    if not unwrapped:
        return "empty test script"
    m_if = _SHELL_IF_NO_ELSE_RE.match(unwrapped)
    if m_if and not re.search(r"\b(?:else|elif)\b", unwrapped):
        if_cond = m_if.group(1).strip().rstrip(";").strip()
        if_body = m_if.group(2).strip().rstrip(";").strip()
        if not if_cond.startswith("!") or _is_noop_or_masked_test_script(if_body, depth=depth + 1) is not None:
            return "failure-masked `if ...; then ...; fi` test script without `else`"
    segments = _split_shell_segments(unwrapped)
    if not segments:
        return "empty test script"
    if segments[-1][1] == "fi":
        for k in range(len(segments) - 1, -1, -1):
            if re.match(r"^if\b", segments[k][1]):
                if_block = "; ".join(c for _, c in segments[k:])
                if if_block != unwrapped:
                    if_reason = _is_noop_or_masked_test_script(if_block, depth=depth + 1)
                    if if_reason and (k == 0 or segments[k][0] in (";", "||", "|")):
                        return if_reason
                break
    has_pipefail = bool(_SHELL_PIPEFAIL_RE.search(unwrapped))
    if _is_exit_zero_cmd(segments[0][1]):
        return "short-circuit `exit 0` test script"
    for idx, (conn, seg_cmd) in enumerate(segments):
        if conn == "&":
            return "failure-masked background (`&`) test script"
        if conn == "|" and not has_pipefail and _is_single_noop_shell_cmd(seg_cmd, depth=depth):
            return "failure-masked test script (`|` no-op)"
        if conn == "||" and _is_single_noop_shell_cmd(seg_cmd, depth=depth):
            return "failure-masked test script (`||` no-op)"
        if idx > 0 and conn == "&&" and _is_exit_zero_cmd(seg_cmd) and all(
            _is_single_noop_shell_cmd(c, depth=depth) for _, c in segments[:idx]
        ):
            return "no-op test script"
    # Check if the tail after the last `;` is purely no-op (e.g. `pytest; true && true`)
    last_semi = max((i for i, (c, _) in enumerate(segments) if c == ";"), default=-1)
    if last_semi > 0 and all(_is_single_noop_shell_cmd(c, depth=depth) for _, c in segments[last_semi:]):
        return "failure-masked test script (`;` no-op)"
    if all(_is_single_noop_shell_cmd(seg_cmd, depth=depth) for _, seg_cmd in segments):
        return "no-op test script"
    return None


def _diff_mapping_paths(old_val: Any, new_val: Any, prefix: str = "") -> List[str]:
    changed: List[str] = []
    stack: List[Tuple[Any, Any, str]] = [(old_val, new_val, prefix)]
    while stack:
        ov, nv, pref = stack.pop()
        if isinstance(ov, dict) and isinstance(nv, dict):
            for key in sorted(set(ov) | set(nv), reverse=True):
                sub = f"{pref}.{key}" if pref else str(key)
                if key not in ov or key not in nv:
                    changed.append(sub)
                else:
                    stack.append((ov[key], nv[key], sub))
        elif not _strict_equal(ov, nv):
            changed.append(pref or "<root>")
    return sorted(changed)


@dataclass(frozen=True)
class AuthorizedModificationScope:
    path: str
    symbols: Optional[frozenset[str]] = None
    sections: Optional[frozenset[str]] = None
    file_scope: bool = False
    missing_scope: bool = False
    base_ref: str = ""

    @property
    def is_scoped(self) -> bool:
        return self.symbols is not None or self.sections is not None or self.missing_scope

    @property
    def allows_whole_file(self) -> bool:
        return (not self.missing_scope) and self.symbols is None and self.sections is None

    @property
    def allows_modification(self) -> bool:
        if self.missing_scope:
            return False
        if self.symbols is None and self.sections is None:
            return True
        return bool((self.symbols and len(self.symbols) > 0) or (self.sections and len(self.sections) > 0))


def _merge_authorized_scope(
    existing: Optional[AuthorizedModificationScope],
    incoming: AuthorizedModificationScope,
) -> AuthorizedModificationScope:
    if existing is None:
        return incoming
    if existing.missing_scope and incoming.missing_scope:
        return existing
    if existing.missing_scope:
        return incoming
    if incoming.missing_scope:
        return existing
    merged_base = existing.base_ref or incoming.base_ref
    if existing.allows_whole_file or incoming.allows_whole_file:
        return AuthorizedModificationScope(
            path=incoming.path,
            file_scope=bool(existing.file_scope or incoming.file_scope),
            base_ref=merged_base,
        )
    merged_syms: Optional[frozenset[str]] = None
    if existing.symbols is not None and incoming.symbols is not None:
        merged_syms = existing.symbols | incoming.symbols
    elif existing.symbols is not None:
        merged_syms = existing.symbols
    elif incoming.symbols is not None:
        merged_syms = incoming.symbols
    merged_secs: Optional[frozenset[str]] = None
    if existing.sections is not None and incoming.sections is not None:
        merged_secs = existing.sections | incoming.sections
    elif existing.sections is not None:
        merged_secs = existing.sections
    elif incoming.sections is not None:
        merged_secs = incoming.sections
    return AuthorizedModificationScope(
        path=incoming.path,
        symbols=merged_syms,
        sections=merged_secs,
        base_ref=merged_base,
    )


_NON_PY_SYMBOL_DECL_RES = (
    re.compile(r"^\s*(?:it|test|describe|context|specify)\s*(?:\.\w+)?\s*\(\s*['\"`]([^'\"`]+)['\"`]"),
    re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_]\w*)\s*\("),
    re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_]\w*)\b"),
    re.compile(r"^\s*func\s+(?:\([^)]+\)\s+)?([A-Za-z_]\w*)\s*\("),
    re.compile(r"^\s*(?:(?:public|private|protected|internal|override|open|final|static|suspend|async|@Test)\s+)*"
               r"(?:fun|func|void|Future<[^>]+>|Task(?:<[^>]+>)?|int|bool|string|String)\s+([A-Za-z_]\w*)\s*\("),
    re.compile(r"^\s*(?:test|testWidgets|group)\s*\(\s*['\"]([^'\"]+)['\"]"),
    re.compile(r"^\s*def\s+([A-Za-z_]\w*[?!]?)\b"),
    re.compile(r"^\s*(?:it|describe|context|scenario)\s+['\"]([^'\"]+)['\"]"),
)


def _strip_braced_code_literals_per_line(text: str) -> List[str]:
    """Strips strings (`'...'`, `"..."`, `` `...` ``), `//` line comments, and `/* ... */` comments per line."""
    lines = text.splitlines()
    out: List[str] = []
    in_block = False
    in_template = False
    for ln in lines:
        buf: List[str] = []
        i = 0
        n = len(ln)
        in_sq = False
        in_dq = False
        while i < n:
            ch = ln[i]
            if in_block:
                if ln.startswith("*/", i):
                    in_block = False
                    i += 2
                else:
                    i += 1
                continue
            if in_template:
                if ch == "\\":
                    i += 2
                    continue
                if ch == "`":
                    in_template = False
                i += 1
                continue
            if in_sq:
                if ch == "\\":
                    i += 2
                    continue
                if ch == "'":
                    in_sq = False
                i += 1
                continue
            if in_dq:
                if ch == "\\":
                    i += 2
                    continue
                if ch == '"':
                    in_dq = False
                i += 1
                continue
            if ln.startswith("//", i):
                break
            if ln.startswith("/*", i):
                in_block = True
                i += 2
                continue
            if ch == "'":
                in_sq = True
                i += 1
                continue
            if ch == '"':
                in_dq = True
                i += 1
                continue
            if ch == "`":
                in_template = True
                i += 1
                continue
            buf.append(ch)
            i += 1
        out.append("".join(buf))
    return out


def _extract_non_py_line_symbols(text: str, rel_path: str = "") -> Dict[int, Set[str]]:
    """Maps 1-based line numbers to enclosing symbol/test names for brace- or Ruby-block test files."""
    lines = text.splitlines()
    line_syms: Dict[int, Set[str]] = {}
    if rel_path.lower().endswith(".rb"):
        stack: List[Tuple[str, int]] = []
        for idx, ln in enumerate(lines, start=1):
            stripped = ln.strip()
            indent = len(ln) - len(ln.lstrip(" \t"))
            if stripped == "end" or stripped.startswith("end "):
                if stack and indent <= stack[-1][1]:
                    line_syms[idx] = {s for s, _ in stack}
                    stack.pop()
                    continue
            matched_name = ""
            for rx in _NON_PY_SYMBOL_DECL_RES:
                m = rx.match(ln)
                if m:
                    matched_name = m.group(1).strip()
                    break
            if matched_name:
                # Single-line Ruby block (`it "x" do ... end` or `def f; ...; end`) opens & closes on same line
                if re.search(r"\bend\s*(?:#.*)?$", stripped):
                    line_syms[idx] = {s for s, _ in stack} | {matched_name}
                    continue
                stack.append((matched_name, indent))
            if stack:
                line_syms[idx] = {s for s, _ in stack}
        return line_syms

    stripped_lines = _strip_braced_code_literals_per_line(text)
    brace_depth = 0
    active: List[Tuple[str, int, bool]] = []  # (name, entry_depth, seen_open_brace)
    for idx, (ln, code) in enumerate(zip(lines, stripped_lines), start=1):
        matched_name = ""
        if code.strip():
            for rx in _NON_PY_SYMBOL_DECL_RES:
                m = rx.match(ln)
                if m:
                    matched_name = m.group(1).strip()
                    break
        if matched_name:
            active.append((matched_name, brace_depth, False))
        if active:
            line_syms[idx] = {item[0] for item in active}
        opens = code.count("{")
        closes = code.count("}")
        if opens > 0:
            active = [(nm, d, True) if not seen else (nm, d, seen) for nm, d, seen in active]
        brace_depth = max(0, brace_depth + opens - closes)
        while active and active[-1][2] and brace_depth <= active[-1][1]:
            active.pop()
    return line_syms


def _scan_rust_code_tokens(source: str) -> List[Tuple[int, str]]:
    """Lexes Rust source ignoring comments/strings/raw-strings/char-literals; yields `(line_no, token)`."""
    tokens: List[Tuple[int, str]] = []
    n = len(source)
    i = 0
    line_no = 1
    while i < n:
        ch = source[i]
        if ch == "\n":
            line_no += 1
            i += 1
            continue
        if ch in (" ", "\t", "\r"):
            i += 1
            continue
        # Line comment
        if source.startswith("//", i):
            nl = source.find("\n", i + 2)
            i = n if nl == -1 else nl
            continue
        # Nested block comment
        if source.startswith("/*", i):
            depth = 1
            i += 2
            while i < n and depth > 0:
                if source.startswith("/*", i):
                    depth += 1
                    i += 2
                elif source.startswith("*/", i):
                    depth -= 1
                    i += 2
                else:
                    if source[i] == "\n":
                        line_no += 1
                    i += 1
            continue
        # Raw string r#"..."# / br#"..."#
        if ch == "r" or (ch == "b" and i + 1 < n and source[i + 1] == "r"):
            j = i + (2 if ch == "b" else 1)
            hashes = 0
            while j < n and source[j] == "#":
                hashes += 1
                j += 1
            if j < n and source[j] == '"':
                j += 1
                closing = '"' + ("#" * hashes)
                end = source.find(closing, j)
                if end == -1:
                    line_no += source.count("\n", j)
                    break
                line_no += source.count("\n", j, end + len(closing))
                i = end + len(closing)
                continue
        # Regular string "..."
        if ch == '"':
            i += 1
            while i < n:
                c2 = source[i]
                if c2 == "\\":
                    if i + 1 < n and source[i + 1] == "\n":
                        line_no += 1
                    elif i + 2 < n and source[i + 1] == "\r" and source[i + 2] == "\n":
                        line_no += 1
                        i += 3
                        continue
                    i += 2
                    continue
                if c2 == "\n":
                    line_no += 1
                if c2 == '"':
                    i += 1
                    break
                i += 1
            continue
        # Char literal ('a', '\n', '\x7f', '\u{1234}') without misparsing lifetimes ('a, 'static)
        if ch == "'":
            if i + 2 < n and source[i + 1] == "\\":
                k = i + 2
                while k < n and k < i + 12 and source[k] not in ("'", "\n"):
                    k += 1
                if k < n and source[k] == "'":
                    i = k + 1
                    continue
            elif i + 2 < n and source[i + 1] not in ("'", "\n") and source[i + 2] == "'":
                i += 3
                continue
            i += 1
            continue
        if ch in ("#", "[", "]", "(", ")", "{", "}", ";", ",", "!"):
            tokens.append((line_no, ch))
            i += 1
            continue
        if ch.isalpha() or ch == "_":
            start = i
            while i < n and (source[i].isalnum() or source[i] == "_"):
                i += 1
            tokens.append((line_no, source[start:i]))
            continue
        i += 1
    return tokens


def _rust_cfg_attr_is_test_only(attr_tokens: Sequence[str]) -> bool:
    """True strictly for `cfg(test)` or `cfg(all(..., test, ...))` with no enclosing `any(...)`/`not(...)`."""
    if len(attr_tokens) < 4 or attr_tokens[0] != "cfg" or attr_tokens[1] != "(":
        return False
    inner = list(attr_tokens[2:-1])
    if not inner:
        return False
    depth = 0
    disallowed_depths: List[int] = []
    found_pos_test = False
    for idx, tok in enumerate(inner):
        if tok in ("not", "any") and idx + 1 < len(inner) and inner[idx + 1] == "(":
            disallowed_depths.append(depth + 1)
            continue
        if tok == "(":
            depth += 1
        elif tok == ")":
            if disallowed_depths and disallowed_depths[-1] == depth:
                disallowed_depths.pop()
            depth = max(0, depth - 1)
        elif tok == "test":
            prev_tok = inner[idx - 1] if idx > 0 else ""
            if prev_tok != "=" and not disallowed_depths:
                found_pos_test = True
    return found_pos_test


@dataclass
class TestBoundaryReport:
    __test__ = False
    timestamp: str
    workspace_dir: str
    mode: str
    total_files: int
    is_intact: bool
    modified: List[str] = field(default_factory=list)
    added: List[str] = field(default_factory=list)
    deleted: List[str] = field(default_factory=list)
    violations: List[str] = field(default_factory=list)
    fixture_modifications: List[str] = field(default_factory=list)
    extended: List[str] = field(default_factory=list)
    baseline_source: str = ""

    def to_dict(self) -> Dict:
        return asdict(self)

    def summary(self) -> str:
        if self.is_intact:
            extra = f", {len(self.added)} new" if self.added else ""
            extra += f", {len(self.extended)} extended" if self.extended else ""
            return f"[OK] Test & Config Boundary Verified ({self.total_files} files intact in '{self.mode}' mode{extra})."
        reasons = []
        if self.modified:
            reasons.append(f"{len(self.modified)} modified")
        if self.deleted:
            reasons.append(f"{len(self.deleted)} deleted")
        if self.fixture_modifications:
            reasons.append(f"{len(self.fixture_modifications)} fixtures/data altered")
        if not reasons and self.violations:
            reasons.append(self.violations[0])
        return f"[BLOCKED] Test Boundary Violated: {', '.join(reasons)}."


class TestBoundaryGuard:
    """
    Guards test suites and configuration files as an external trust boundary.
    Separates 'agent got exit code 0' from 'implementation satisfied the contract'.
    """
    __test__ = False

    KNOWN_CONFIG_NAMES: Set[str] = {
        "pytest.ini", "setup.cfg", "pyproject.toml", "tox.ini", ".flake8", "tsconfig.json", "package.json",
        "jest.config.js", "jest.config.ts", "jest.config.mjs", "jest.config.cjs", "jest.config.json",
        ".eslintrc", ".eslintrc.json", ".eslintrc.js", ".eslintrc.yaml", ".eslintrc.yml",
        "vitest.config.ts", "vitest.config.js", "Cargo.toml", "go.mod", "pom.xml", "build.gradle",
    }
    TEST_DIR_NAMES: Set[str] = {
        "tests", "test", "__tests__", "spec", "specs", "androidtest", "uitests",
    }
    SPEC_ONLY_DIR_NAMES: Set[str] = {"spec", "specs"}
    SPEC_FIXTURE_DIR_NAMES: Set[str] = {"fixtures", "fixture", "testdata", "snapshots", "__snapshots__", "golden"}
    PROSE_DOC_EXTENSIONS: Set[str] = {".md", ".mdx", ".markdown"}
    HARNESS_NON_TEST_PATHS: Set[str] = {"guard/test_boundary.py"}
    TEST_FILE_PATTERNS = [
        re.compile(r"^test_.*\.py$", re.IGNORECASE),
        re.compile(r"^.*_test\.py$", re.IGNORECASE),
        re.compile(r"^conftest\.py$", re.IGNORECASE),
        re.compile(r"^.*_test\.go$", re.IGNORECASE),
        re.compile(r"^.*_test\.rs$", re.IGNORECASE),
        re.compile(r"^.*\.(?:test|spec|cy)\.[cm]?[jt]sx?$", re.IGNORECASE),
        re.compile(r"^.*_test\.dart$", re.IGNORECASE),
        re.compile(r"^.*_spec\.rb$", re.IGNORECASE),
        re.compile(r"^.*_test\.rb$", re.IGNORECASE),
        re.compile(r"^test_.*\.rb$", re.IGNORECASE),
        re.compile(r"^.*Tests?\.(?i:java|kt|kts|cs|swift)$"),
    ]
    EXCLUDED_PATTERNS: Set[str] = {
        "__pycache__", ".git", ".pytest_cache", ".mypy_cache", ".ruff_cache", "node_modules",
        ".harness", ".guard_snapshots", ".DS_Store", ".venv", "venv", "dist", "build",
    }
    FIXTURE_EXTENSIONS: Set[str] = {".json", ".yaml", ".yml", ".csv", ".tsv", ".xml", ".txt", ".sql"}

    def __init__(self, workspace_dir: Optional[Path] = None, state_file: Optional[Path] = None):
        self.workspace_dir = Path(workspace_dir).resolve() if workspace_dir else Path.cwd().resolve()
        self.legacy_state_file = self.workspace_dir / ".harness" / "test_boundary.json"
        if state_file:
            self.state_file = Path(state_file).resolve()
        else:
            self.state_file = state_dir() / "test_boundary" / f"{path_key(self.workspace_dir)}.json"
        self.last_commands: List[str] = []

    # ------------------------------------------------------------------
    # Discovery
    # ------------------------------------------------------------------
    @classmethod
    def _collapse_rel_parts(cls, rel_path: str) -> List[str]:
        norm = str(rel_path or "").replace("\\", "/")
        parts: List[str] = []
        for seg in norm.split("/"):
            if not seg or seg == ".":
                continue
            if seg == "..":
                if parts and parts[-1] != "..":
                    parts.pop()
                else:
                    parts.append(seg)
            else:
                parts.append(seg)
        return parts

    @staticmethod
    def _read_baseline_or_disk_text(
        workspace: Path,
        rel_path: str,
        *,
        base_ref: str = "",
        max_bytes: int = 8 * 1024 * 1024,
    ) -> Optional[str]:
        """Reads `rel_path` from committed git baseline (`base_ref` or `HEAD`) in git repos, else non-symlink disk file."""
        if (workspace / ".git").exists():
            ref = (base_ref or "HEAD").strip()
            if not ref or ref.startswith("-") or "\x00" in ref:
                return None
            try:
                proc = subprocess.run(
                    ["git", "-C", str(workspace), "show", f"{ref}:{rel_path}"],
                    capture_output=True,
                    timeout=5,
                    stdin=subprocess.DEVNULL,
                )
                if proc.returncode != 0 or len(proc.stdout) > max_bytes:
                    return None
                return proc.stdout.decode("utf-8", errors="replace")
            except (OSError, subprocess.SubprocessError):
                return None
        target = workspace / rel_path
        try:
            if target.is_symlink() or not target.is_file():
                return None
            resolved = target.resolve()
            if not is_within(resolved, workspace.resolve()) or resolved.stat().st_size > max_bytes:
                return None
            return resolved.read_text(encoding="utf-8", errors="replace")
        except (OSError, RuntimeError, ValueError):
            return None

    @classmethod
    def _is_verified_plumbwork_checkout(cls, workspace: Path, *, base_ref: str = "") -> bool:
        """Verifies Plumbwork checkout provenance from committed baseline (in git) or non-symlink content (non-git)."""
        mf_text = cls._read_baseline_or_disk_text(workspace, ".harness/manifest.json", base_ref=base_ref)
        if mf_text is not None:
            try:
                mf_data = json.loads(mf_text)
                if (
                    isinstance(mf_data, dict)
                    and isinstance(mf_data.get("schema_version"), str)
                    and isinstance(mf_data.get("constitution"), dict)
                ):
                    return True
            except ValueError:
                pass
        hooks_text = cls._read_baseline_or_disk_text(workspace, "guard/agy_hooks.py", base_ref=base_ref)
        san_text = cls._read_baseline_or_disk_text(workspace, "porter/sanitizer.py", base_ref=base_ref)
        if hooks_text is not None and san_text is not None:
            if (
                ("Plumbwork" in hooks_text or "dispatch_hook" in hooks_text)
                and ("Plumbwork" in san_text or "sanitize" in san_text)
            ):
                return True
        return False

    @staticmethod
    def _is_non_test_guard_module_source(source: str) -> bool:
        """Verifies baseline `guard/test_boundary.py` defines `class TestBoundaryGuard` with `__test__ = False` and zero `def test_*`."""
        try:
            tree = ast.parse(source)
        except (SyntaxError, ValueError, RecursionError):
            return False
        has_guard_cls_optout = False
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.lower().startswith("test_"):
                return False
            if isinstance(node, ast.ClassDef) and node.name == "TestBoundaryGuard":
                for stmt in node.body:
                    if isinstance(stmt, ast.Assign):
                        for tgt in stmt.targets:
                            if (
                                isinstance(tgt, ast.Name)
                                and tgt.id == "__test__"
                                and isinstance(stmt.value, ast.Constant)
                                and stmt.value.value is False
                            ):
                                has_guard_cls_optout = True
        return has_guard_cls_optout

    @classmethod
    def is_harness_non_test_path(
        cls,
        rel_path: str,
        workspace: Optional[Union[Path, str]],
        *,
        base_ref: str = "",
        _collapsed: Optional[str] = None,
    ) -> bool:
        """True strictly for verified Plumbwork production guard modules (`guard/test_boundary.py`) whose filename matches `test_*.py`."""
        if workspace is None:
            return False
        collapsed = _collapsed
        if collapsed is None:
            parts = cls._collapse_rel_parts(rel_path)
            if not parts:
                return False
            collapsed = "/".join(parts)
        if collapsed not in cls.HARNESS_NON_TEST_PATHS:
            return False
        ws = Path(workspace)
        if not cls._is_verified_plumbwork_checkout(ws, base_ref=base_ref):
            return False
        src = cls._read_baseline_or_disk_text(ws, collapsed, base_ref=base_ref)
        if src is None:
            return False
        return cls._is_non_test_guard_module_source(src)

    @classmethod
    def is_test_path(
        cls,
        rel_path: str,
        *,
        workspace: Optional[Union[Path, str]] = None,
        base_ref: str = "",
    ) -> bool:
        """Canonical case-insensitive multi-language test-path classifier (SSOT) with lexical `..` collapse."""
        parts = cls._collapse_rel_parts(rel_path)
        if not parts:
            return False
        if workspace is not None:
            collapsed = "/".join(parts)
            if collapsed in cls.HARNESS_NON_TEST_PATHS and cls.is_harness_non_test_path(
                collapsed, workspace, base_ref=base_ref, _collapsed=collapsed
            ):
                return False
        name = parts[-1]
        lower_dirs = {part.lower() for part in parts[:-1]}
        matched_dirs = lower_dirs & cls.TEST_DIR_NAMES
        if matched_dirs:
            if (
                matched_dirs <= cls.SPEC_ONLY_DIR_NAMES
                and not (lower_dirs & cls.SPEC_FIXTURE_DIR_NAMES)
                and Path(name).suffix.lower() in cls.PROSE_DOC_EXTENSIONS
            ):
                return False
            return True
        return any(p.match(name) for p in cls.TEST_FILE_PATTERNS)

    def is_test_file(self, rel_path: str) -> bool:
        return self.is_test_path(rel_path, workspace=self.workspace_dir)

    def _tracked(self, rel_path: str) -> bool:
        parts = Path(rel_path).parts
        if not parts or any(part in self.EXCLUDED_PATTERNS for part in parts):
            return False
        if len(parts) == 1 and parts[0] in self.KNOWN_CONFIG_NAMES:
            return True
        if parts[-1].startswith(".") or parts[-1].endswith(".pyc"):
            return False
        if any(part.startswith(".") for part in parts[:-1]):
            return False
        return self.is_test_file(rel_path)

    @staticmethod
    def _hash_bytes(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def _as_text(data: bytes) -> Optional[str]:
        if len(data) > TEXT_SNAPSHOT_LIMIT:
            return None
        try:
            return data.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
        except UnicodeDecodeError:
            return None

    @classmethod
    def _normalize_text_and_hash(cls, data: bytes) -> Tuple[str, Optional[str]]:
        try:
            decoded = data.decode("utf-8")
        except UnicodeDecodeError:
            return cls._hash_bytes(data), None
        normalized = decoded.replace("\r\n", "\n").replace("\r", "\n")
        digest = cls._hash_bytes(normalized.encode("utf-8"))
        text = normalized if len(data) <= TEXT_SNAPSHOT_LIMIT else None
        return digest, text

    _HEX_OID_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")

    @staticmethod
    def _git_blob_oid(data: bytes, oid_len: int) -> str:
        header = f"blob {len(data)}\x00".encode("ascii")
        h = hashlib.sha256(header) if oid_len == 64 else hashlib.sha1(header)
        h.update(data)
        return h.hexdigest()

    def _discover_with_oids(
        self, *, git_oid_len: Optional[int] = None
    ) -> Tuple[Dict[str, str], Dict[str, str], Dict[str, str]]:
        hashes: Dict[str, str] = {}
        contents: Dict[str, str] = {}
        git_oids: Dict[str, str] = {}
        ws_root = self.workspace_dir.resolve()
        for root, dirs, files in os.walk(self.workspace_dir, followlinks=False):
            kept_dirs: List[str] = []
            for d in sorted(dirs):
                if d in self.EXCLUDED_PATTERNS or d.startswith("."):
                    continue
                dir_path = Path(root) / d
                try:
                    if dir_path.is_symlink() or (dir_path / ".git").exists():
                        continue
                    if not is_within(dir_path.resolve(), ws_root):
                        continue
                except OSError:
                    continue
                kept_dirs.append(d)
            dirs[:] = kept_dirs
            for f in sorted(files):
                path = Path(root) / f
                if path.is_symlink():
                    continue
                try:
                    resolved = path.resolve()
                except OSError:
                    continue
                if not is_within(resolved, ws_root) or not resolved.is_file():
                    continue
                rel = path.relative_to(self.workspace_dir).as_posix()
                if not self._tracked(rel):
                    continue
                data = resolved.read_bytes()
                digest, text = self._normalize_text_and_hash(data)
                hashes[rel] = digest
                if text is not None:
                    contents[rel] = text
                if git_oid_len in (40, 64):
                    git_oids[rel] = self._git_blob_oid(data, git_oid_len)
        return hashes, contents, git_oids

    def _discover(self) -> Tuple[Dict[str, str], Dict[str, str]]:
        hashes, contents, _ = self._discover_with_oids()
        return hashes, contents

    def discover_files(self) -> Dict[str, str]:
        """Returns relative path -> SHA-256 for tests, fixtures and root runner configs."""
        return self._discover()[0]

    def _list_git_ref_tracked_blobs(self, ref: str) -> List[Tuple[str, str]]:
        """Lists `(rel_path, blob_oid)` for all tracked regular blobs at `ref` in one NUL-safe `git ls-tree` call."""
        clean_ref = (ref or "").strip()
        if not clean_ref or clean_ref.startswith("-") or "\x00" in clean_ref:
            raise subprocess.CalledProcessError(1, ["git", "ls-tree"], stderr=f"Invalid git ref: {ref!r}".encode())
        listing = subprocess.run(
            ["git", "-C", str(self.workspace_dir), "ls-tree", "-r", "-z", clean_ref],
            capture_output=True,
            check=True,
            timeout=15,
            stdin=subprocess.DEVNULL,
        )
        entries: List[Tuple[str, str]] = []
        for record in listing.stdout.split(b"\x00"):
            if not record:
                continue
            tab_idx = record.find(b"\t")
            if tab_idx <= 0:
                raise subprocess.CalledProcessError(
                    1, ["git", "ls-tree"], stderr=f"Malformed ls-tree record: {record[:80]!r}".encode()
                )
            meta = record[:tab_idx].decode("ascii", errors="replace").split()
            if len(meta) != 3:
                raise subprocess.CalledProcessError(
                    1, ["git", "ls-tree"], stderr=f"Malformed ls-tree metadata: {meta!r}".encode()
                )
            mode, obj_type, oid = meta[0], meta[1], meta[2]
            if obj_type != "blob" or mode == "120000":
                continue
            if not self._HEX_OID_RE.match(oid):
                raise subprocess.CalledProcessError(
                    1, ["git", "ls-tree"], stderr=f"Invalid blob OID in ls-tree: {oid!r}".encode()
                )
            raw_rel = record[tab_idx + 1 :]
            rel = raw_rel.decode("utf-8", errors="replace") if os.name == "nt" else os.fsdecode(raw_rel)
            if not self._tracked(rel):
                continue
            entries.append((rel, oid))
        return entries

    def _read_git_blobs_batch(self, specs: Sequence[Tuple[str, str]]) -> Dict[str, bytes]:
        """Reads requested `(rel_path, blob_oid)` entries in a single `git cat-file --batch` subprocess."""
        if not specs:
            return {}
        for _, oid in specs:
            if not self._HEX_OID_RE.match(oid):
                raise subprocess.CalledProcessError(
                    1, ["git", "cat-file", "--batch"], stderr=f"Invalid blob OID: {oid!r}".encode()
                )
        stdin_payload = ("\n".join(oid for _, oid in specs) + "\n").encode("ascii")
        proc = subprocess.run(
            ["git", "-C", str(self.workspace_dir), "cat-file", "--batch"],
            input=stdin_payload,
            capture_output=True,
            check=True,
            timeout=30,
        )
        raw = proc.stdout
        raw_len = len(raw)
        pos = 0
        blobs: Dict[str, bytes] = {}
        for rel, oid in specs:
            nl = raw.find(b"\n", pos)
            if nl == -1:
                raise subprocess.CalledProcessError(1, ["git", "cat-file", "--batch"], output=raw[pos : pos + 120])
            header = raw[pos:nl].decode("ascii", errors="replace")
            pos = nl + 1
            parts = header.split()
            if len(parts) != 3 or parts[0] != oid or parts[1] != "blob":
                raise subprocess.CalledProcessError(
                    1, ["git", "cat-file", "--batch"], stderr=f"Unexpected cat-file header for {oid}: {header}".encode()
                )
            try:
                size = int(parts[2])
            except ValueError as exc:
                raise subprocess.CalledProcessError(
                    1, ["git", "cat-file", "--batch"], stderr=str(exc).encode()
                ) from exc
            if size < 0 or pos + size + 1 > raw_len or raw[pos + size : pos + size + 1] != b"\n":
                raise subprocess.CalledProcessError(1, ["git", "cat-file", "--batch"], stderr=b"Truncated blob stream")
            blobs[rel] = raw[pos : pos + size]
            pos += size + 1
        if pos != raw_len:
            raise subprocess.CalledProcessError(
                1, ["git", "cat-file", "--batch"], stderr=f"Trailing unconsumed bytes in cat-file stream ({raw_len - pos})".encode()
            )
        return blobs

    def baseline_from_git_ref(
        self,
        ref: str,
        *,
        _entries: Optional[Sequence[Tuple[str, str]]] = None,
        _current_hashes: Optional[Dict[str, str]] = None,
        _current_contents: Optional[Dict[str, str]] = None,
        _current_git_oids: Optional[Dict[str, str]] = None,
    ) -> Tuple[Dict[str, str], Dict[str, str]]:
        """
        Computes the boundary baseline directly from a git ref (e.g. origin/main) — no stored state.
        Uses one `git ls-tree -r -z` plus one `git cat-file --batch` call; when current disk git OIDs
        are supplied by `verify()`, unchanged blobs are reused with zero git blob reads (`O(changed)`).
        """
        entries = list(_entries) if _entries is not None else self._list_git_ref_tracked_blobs(ref)
        hashes: Dict[str, str] = {}
        contents: Dict[str, str] = {}
        to_fetch: List[Tuple[str, str]] = []
        for rel, oid in entries:
            if (
                _current_hashes is not None
                and _current_contents is not None
                and _current_git_oids is not None
                and _current_git_oids.get(rel) == oid
            ):
                hashes[rel] = _current_hashes[rel]
                if rel in _current_contents:
                    contents[rel] = _current_contents[rel]
                continue
            to_fetch.append((rel, oid))
        blobs = self._read_git_blobs_batch(to_fetch)
        for rel, _ in to_fetch:
            blob = blobs[rel]
            digest, text = self._normalize_text_and_hash(blob)
            hashes[rel] = digest
            if text is not None:
                contents[rel] = text
        return hashes, contents

    # ------------------------------------------------------------------
    # Snapshot
    # ------------------------------------------------------------------
    def snapshot(self, target_path: Optional[Path] = None) -> Tuple[int, Path]:
        """Creates or updates the baseline snapshot of the test/config tree."""
        from guard import __version__

        dest = Path(target_path).resolve() if target_path else self.state_file
        hashes, contents = self._discover()
        scopes = self.load_authorized_scopes_from_tasks_md(self.workspace_dir)
        active_scopes = {p: sc for p, sc in scopes.items() if sc.allows_modification}
        serialized_scopes = {
            p: {
                "symbols": sorted(sc.symbols) if sc.symbols is not None else None,
                "sections": sorted(sc.sections) if sc.sections is not None else None,
                "file_scope": bool(sc.file_scope),
            }
            for p, sc in sorted(active_scopes.items())
            if sc.is_scoped or sc.file_scope
        }
        payload: Dict[str, Any] = {
            "version": __version__,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "workspace": str(self.workspace_dir),
            "total_files": len(hashes),
            "files": hashes,
            "contents": contents,
            "authorized": sorted(active_scopes.keys()),
        }
        if serialized_scopes:
            payload["authorized_scopes"] = serialized_scopes
        atomic_write_json(dest, payload)
        return len(hashes), dest

    @staticmethod
    def resolve_linked_worktree_root(workspace_dir: Path) -> Optional[Path]:
        """Returns the main repository root when `workspace_dir` is inside a linked git worktree (`workspace:\"share\"`)."""
        try:
            cur = Path(workspace_dir).resolve()
        except (OSError, RuntimeError):
            return None
        wt_root: Optional[Path] = None
        for cand in (cur, *cur.parents):
            git_marker = cand / ".git"
            try:
                if git_marker.is_file():
                    wt_root = cand
                    break
                if git_marker.is_dir():
                    return None
            except OSError:
                continue
        if wt_root is None:
            return None
        try:
            proc = subprocess.run(
                ["git", "-C", str(wt_root), "rev-parse", "--git-dir", "--git-common-dir"],
                capture_output=True,
                text=True,
                timeout=5,
                stdin=subprocess.DEVNULL,
            )
            if proc.returncode != 0:
                sys.stderr.write(
                    f"[TestBoundaryGuard] `git rev-parse` failed for linked worktree `{wt_root}` "
                    f"(exit {proc.returncode}).\n"
                )
                return None
            parts = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
            if len(parts) < 2:
                return None
            raw_dir, raw_common = Path(parts[0]), Path(parts[1])
            abs_dir = (raw_dir if raw_dir.is_absolute() else (wt_root / raw_dir)).resolve()
            abs_common = (raw_common if raw_common.is_absolute() else (wt_root / raw_common)).resolve()
            if abs_common == abs_dir or "modules" in abs_dir.parts or not (abs_common / "worktrees").is_dir():
                return None
            if abs_common.name == ".git" and abs_common.parent.is_dir():
                main_root = abs_common.parent
                return main_root if main_root != wt_root else None
            if abs_common.is_dir():
                return abs_common if abs_common != wt_root else None
        except (OSError, subprocess.SubprocessError) as exc:
            sys.stderr.write(
                f"[TestBoundaryGuard] Failed to resolve linked worktree root for `{wt_root}` "
                f"({type(exc).__name__}): {exc}\n"
            )
            return None
        return None

    def _snapshot_source(self, target_path: Optional[Path]) -> Path:
        if target_path:
            return Path(target_path).resolve()
        if os.path.lexists(self.state_file):
            return self.state_file
        if os.path.lexists(self.legacy_state_file):
            return self.legacy_state_file
        main_root = self.resolve_linked_worktree_root(self.workspace_dir)
        if main_root is not None:
            main_state = state_dir() / "test_boundary" / f"{path_key(main_root)}.json"
            if os.path.lexists(main_state):
                return main_state
            main_legacy = main_root / ".harness" / "test_boundary.json"
            if os.path.lexists(main_legacy):
                return main_legacy
        return self.state_file

    def load_snapshot(self, target_path: Optional[Path] = None) -> Optional[Dict[str, str]]:
        data = self._load_payload(target_path)
        return data.get("files", {}) if isinstance(data, dict) else None

    def _load_payload_status(self, target_path: Optional[Path] = None) -> Tuple[Optional[Dict], str]:
        dest = self._snapshot_source(target_path)
        if not os.path.lexists(dest):
            return None, "missing"
        if os.path.islink(dest) or not dest.is_file():
            return None, "corrupt"
        try:
            data = json.loads(dest.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None, "corrupt"
        if not isinstance(data, dict):
            return None, "corrupt"
        raw_files = data.get("files")
        if not isinstance(raw_files, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in raw_files.items()
        ):
            return None, "corrupt"
        raw_contents = data.get("contents", {})
        if not isinstance(raw_contents, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in raw_contents.items()
        ):
            return None, "corrupt"
        raw_auth = data.get("authorized")
        if raw_auth is not None and (not isinstance(raw_auth, list) or not all(isinstance(x, str) for x in raw_auth)):
            return None, "corrupt"
        raw_scopes = data.get("authorized_scopes")
        if raw_scopes is not None:
            if not isinstance(raw_scopes, dict):
                return None, "corrupt"
            for sk, sv in raw_scopes.items():
                if not isinstance(sk, str) or not isinstance(sv, dict):
                    return None, "corrupt"
                for fld in ("symbols", "sections"):
                    fv = sv.get(fld)
                    if fv is not None and (not isinstance(fv, list) or not all(isinstance(x, str) for x in fv)):
                        return None, "corrupt"
        return data, "ok"

    def _load_payload(self, target_path: Optional[Path] = None) -> Optional[Dict]:
        return self._load_payload_status(target_path)[0]

    # ------------------------------------------------------------------
    # Verification
    # ------------------------------------------------------------------
    @staticmethod
    def _body_lines_after_module_docstring(tree: ast.Module, text: str) -> List[str]:
        lines = text.splitlines()
        if (
            tree.body
            and isinstance(tree.body[0], ast.Expr)
            and isinstance(tree.body[0].value, ast.Constant)
            and isinstance(tree.body[0].value.value, str)
        ):
            end_ln = getattr(tree.body[0], "end_lineno", 0) or 0
            return lines[end_ln:]
        return lines

    @staticmethod
    def _line_changes(old: str, new: str) -> Tuple[List[str], List[str]]:
        removed, added = [], []
        for line in difflib.ndiff(old.splitlines(), new.splitlines()):
            if line.startswith("- "):
                removed.append(line[2:])
            elif line.startswith("+ "):
                added.append(line[2:])
        return removed, added

    @staticmethod
    def weakening_lines(lines: Sequence[str]) -> List[str]:
        return [l for l in lines if any(p.search(l) for p in WEAKENING_LINE_PATTERNS)]

    @staticmethod
    def python_weakening(old: str, new: str, added_lines: Sequence[str] = ()) -> List[str]:
        """
        Syntax-tree comparison of a Python test file before/after a pure-addition change.
        Reports shadowing redefinitions, tests that now return/skip first, returns added inside
        existing tests, replaced TestCase machinery, monkeypatched tests/assertions and new process
        exits. Falls back to line patterns when either version cannot be parsed.
        """
        try:
            before = _PythonTestFacts(ast.parse(old))
            after = _PythonTestFacts(ast.parse(new))
        except (SyntaxError, ValueError, RecursionError):
            return [l for l in added_lines if any(p.search(l) for p in UNPARSABLE_PYTHON_LINE_PATTERNS)]
        notes: List[str] = []
        for name in sorted(before.defined):
            if after.bindings.get(name, 0) > before.bindings.get(name, 0):
                notes.append(f"redefines existing '{name}' (shadowing)")
        top_level_protected = before.test_classes | {
            n for n in before.defined if "." not in n and (n.startswith("test") or n in before.test_classes)
        }
        for name in sorted(top_level_protected):
            if after.local_bindings.get(name, 0) > before.local_bindings.get(name, 0):
                notes.append(f"rebinds existing test symbol '{name}' in local scope")
        existing_test_defs = {
            n
            for n in before.defined
            if n in before.test_classes
            or n.split(".")[-1].startswith("test")
            or n.split(".")[0] in before.test_classes
        }
        self_cls_tests = {f"self.{t}" for t in before.test_names} | {f"cls.{t}" for t in before.test_names}
        for (lhs, rhs), count in sorted(after.aliases.items()):
            if count > before.aliases.get((lhs, rhs), 0):
                rhs_root = rhs.split(".")[0]
                if rhs in existing_test_defs or rhs_root in before.test_classes or rhs in self_cls_tests:
                    notes.append(f"aliases existing test symbol '{rhs}' as '{lhs}'")
        newly_aborting = after.aborting - before.aborting
        for name in sorted(newly_aborting):
            notes.append(f"test '{name}' returns or skips before running")
        for name, count in sorted(after.returns.items()):
            if name in before.returns and name not in newly_aborting and count > before.returns[name]:
                notes.append(f"'return' added inside existing test '{name}'")
        for name in sorted(after.overrides - before.overrides):
            notes.append(f"replaces unittest machinery '{name}'")
        for name in sorted(after.pytest_hooks - before.pytest_hooks):
            notes.append(f"adds pytest hook '{name}'")
        for key, count in sorted(after.tampering.items()):
            if count > before.tampering.get(key, 0):
                notes.append(f"monkeypatches tests or assertions ({key})")
        for (qualname, subj), old_strict in sorted(before.strict_assertions.items()):
            new_strict = after.strict_assertions.get((qualname, subj), 0)
            if (
                new_strict < old_strict
                and after.relaxed_assertions.get((qualname, subj), 0) > before.relaxed_assertions.get((qualname, subj), 0)
            ):
                notes.append(f"relaxes strict equality assertion on '{subj}' in '{qualname}'")
        if after.exits > before.exits:
            notes.append("adds a process exit (sys.exit / os._exit / SystemExit)")
        return notes

    _AUTH_HEADING_RE = re.compile(
        r"^#{2,4}[\s\u00a0]+Authorized[\s\u00a0]+Test[\s\u00a0]+Modifications(?:[\s\u00a0]*:[\s\u00a0]*(.*))?$",
        re.IGNORECASE,
    )
    _ANY_HEADING_RE = re.compile(r"^#{1,6}[\s\u00a0]+\S")
    _AUTH_ITEM_PATH_RE = re.compile(
        r"^[\s\u00a0]*(?:[-*•][\s\u00a0]+)?(?:\[[ xX]\][\s\u00a0]+)?\[?[\s\u00a0]*"
        r"(?:`([^`]+)`|([\w./\\-]+(?:\.[\w]+)))[\s\u00a0]*(?:[:—\]\[]|-|$)",
        re.UNICODE,
    )
    _AUTH_SCOPE_TAG_RE = re.compile(
        r"\[\s*(symbols|sections|scope|base|base_ref|status)\s*:\s*([^\]]*)\]",
        re.IGNORECASE,
    )
    _AUTH_CAMPAIGN_ID_RE = re.compile(
        r"(?im)^[^\S\r\n]*(?:[-*•][^\S\r\n]+)?(?:\*\*Campaign[^\S\r\n]+ID:\*\*|\*\*Campaign[^\S\r\n]+ID\*\*:|Campaign[^\S\r\n]+ID:)[^\S\r\n]*`?([A-Za-z0-9][A-Za-z0-9._/-]{1,120})`?[^\S\r\n]*$"
    )
    _AUTH_BASE_COMMIT_RE = re.compile(
        r"(?im)^[^\S\r\n]*(?:[-*•][^\S\r\n]+)?(?:\*\*Base[^\S\r\n]+Commit:\*\*|\*\*Base[^\S\r\n]+Commit\*\*:|Base[^\S\r\n]+Commit:)[^\S\r\n]*`?[^`\r\n]*?@\s*([0-9a-fA-F]{7,64})\b"
    )
    _AUTH_HANDOFF_COMPLETE_RE = re.compile(
        r"(?im)^[^\S\r\n]*(?:[-*•][^\S\r\n]+)?(?:\*\*Status:\*\*|\*\*Status\*\*:|Status:)[^\S\r\n]*`?\[COMPLETE\]`?[^\S\r\n]*$"
    )
    _AUTH_HEX_REF_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
    _DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")

    @staticmethod
    def parse_toml_text(text: str) -> Dict[str, Any]:
        """Parses TOML using stdlib `tomllib` (3.11+) or the fail-closed Python 3.10 fallback."""
        return _parse_toml_text(text)

    @staticmethod
    def _parse_toml_stdlib_fallback(text: str) -> Dict[str, Any]:
        """Direct entrypoint to the Python 3.10 stdlib TOML fallback parser."""
        return _parse_toml_stdlib_fallback(text)

    @staticmethod
    def _extract_manifest_test_scripts(rel_path: str, doc: Dict[str, Any]) -> Dict[str, Any]:
        """Extracts test-script entries (`key -> cmd_or_marker`) from parsed `package.json` or `pyproject.toml`."""
        name = Path(rel_path).name
        out: Dict[str, Any] = {}
        if name == "package.json":
            scripts = doc.get("scripts")
            if isinstance(scripts, dict):
                for k, v in scripts.items():
                    if isinstance(k, str) and _MANIFEST_TEST_SCRIPT_KEY_RE.match(k.strip()):
                        out[f"scripts.{k}"] = v
            return out
        if name == "pyproject.toml":
            tool = doc.get("tool")
            if not isinstance(tool, dict):
                return out

            def _extract_task_val(val: Any) -> Any:
                if isinstance(val, str):
                    return val
                if isinstance(val, list):
                    parts = [_extract_task_val(item) for item in val]
                    return " && ".join(str(p) for p in parts) if all(isinstance(p, str) for p in parts) else val
                if isinstance(val, dict):
                    for key in ("cmd", "shell", "script", "ref"):
                        if key in val:
                            return val[key]
                    if "expr" in val:
                        e_val = str(val["expr"]).strip()
                        return f'python3 -c "{e_val}"'
                    if "call" in val:
                        c_val = str(val["call"]).strip()
                        if re.match(r"^(?:sys:exit(?:\s*\(\s*0?\s*\))?|builtins:(?:print|None|True)|os:_exit)", c_val):
                            return "exit 0"
                        return f"python3 -c {c_val}"
                    if "composite" in val:
                        return _extract_task_val(val["composite"])
                    if "sequence" in val:
                        return _extract_task_val(val["sequence"])
                    return {"__unrecognized_task_schema__": sorted(val.keys())}
                return val

            for mgr, sub_key in (("pdm", "scripts"), ("poe", "tasks"), ("taskipy", "tasks")):
                mgr_tbl = tool.get(mgr)
                if not isinstance(mgr_tbl, dict):
                    continue
                scripts = mgr_tbl.get(sub_key)
                if not isinstance(scripts, dict):
                    continue
                for k, v in scripts.items():
                    if isinstance(k, str) and _MANIFEST_TEST_SCRIPT_KEY_RE.match(k.strip()):
                        out[f"tool.{mgr}.{sub_key}.{k}"] = _extract_task_val(v)
            hatch = tool.get("hatch")
            if isinstance(hatch, dict) and isinstance(hatch.get("envs"), dict):
                for env_name, env_cfg in hatch["envs"].items():
                    if not isinstance(env_cfg, dict) or not isinstance(env_cfg.get("scripts"), dict):
                        continue
                    for k, v in env_cfg["scripts"].items():
                        if not isinstance(k, str) or not _MANIFEST_TEST_SCRIPT_KEY_RE.match(k.strip()):
                            continue
                        skey = f"tool.hatch.envs.{env_name}.scripts.{k}"
                        if isinstance(v, list):
                            if any(isinstance(x, str) and x.lstrip().startswith("- ") for x in v):
                                out[skey] = "__HATCH_EXIT_SUPPRESSED__"
                            elif all(isinstance(x, str) for x in v):
                                out[skey] = " && ".join(v)
                            else:
                                out[skey] = v
                        elif isinstance(v, str) and v.lstrip().startswith("- "):
                            out[skey] = "__HATCH_EXIT_SUPPRESSED__"
                        else:
                            out[skey] = v
        return out

    @classmethod
    def is_noop_test_script_command(cls, cmd: Any) -> Optional[str]:
        """Returns violation reason when `cmd` is a no-op or failure-masked test script, else `None`."""
        if cmd == "__HATCH_EXIT_SUPPRESSED__":
            return "failure-masked Hatch `- ` exit-code suppression"
        if isinstance(cmd, dict) and "__unrecognized_task_schema__" in cmd:
            return "unrecognized/unverifiable test-task dict schema (failing closed)"
        return _is_noop_or_masked_test_script(cmd)

    @classmethod
    def detect_manifest_noop_test_scripts(cls, rel_path: str, old: str, new: str) -> List[str]:
        """Unconditionally flags manifest test scripts replaced with a no-op or failure-masked command."""
        name = Path(rel_path).name
        if name not in ("package.json", "pyproject.toml"):
            return []
        try:
            new_doc = json.loads(new) if name == "package.json" else _parse_toml_text(new)
        except (ValueError, TypeError, RecursionError):
            return [f"{rel_path}: unparseable manifest syntax — cannot verify test scripts (failing closed)"]
        if not isinstance(new_doc, dict):
            return [f"{rel_path}: non-object manifest root — cannot verify test scripts (failing closed)"]
        old_scripts: Dict[str, Any] = {}
        if old:
            try:
                old_doc = json.loads(old) if name == "package.json" else _parse_toml_text(old)
                if isinstance(old_doc, dict):
                    old_scripts = cls._extract_manifest_test_scripts(rel_path, old_doc)
            except (ValueError, TypeError, RecursionError):
                old_scripts = {}
        new_scripts = cls._extract_manifest_test_scripts(rel_path, new_doc)
        issues: List[str] = []
        for skey, new_val in sorted(new_scripts.items()):
            if skey in old_scripts and _strict_equal(old_scripts[skey], new_val):
                continue
            reason = cls.is_noop_test_script_command(new_val)
            if reason:
                preview = str(new_val).strip()[:60]
                issues.append(f"{rel_path} ({skey}): {reason} (`{preview}`)")
        return issues

    @classmethod
    def is_pure_pinned_manifest_addition(cls, rel_path: str, old: str, new: str) -> bool:
        """
        True strictly when `old -> new` on `package.json`, `Cargo.toml`, or `pyproject.toml`
        only appends pinned dependencies without removing/mutating/shadowing existing deps or
        editing any build/lint/typecheck/test configuration sections. Fails closed on parse errors.
        """
        name = Path(rel_path).name
        if name == "package.json":
            try:
                old_doc = json.loads(old)
                new_doc = json.loads(new)
            except (ValueError, TypeError, RecursionError):
                return False
            if not isinstance(old_doc, dict) or not isinstance(new_doc, dict):
                return False
            dep_keys = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
            if not _other_keys_unchanged(old_doc, new_doc, dep_keys):
                return False
            seen_npm: Set[str] = set()
            for dk in dep_keys:
                sec = old_doc.get(dk)
                if isinstance(sec, dict):
                    for k in sec:
                        if isinstance(k, str) and k.strip():
                            seen_npm.add(k.strip().lower())
            total_added = 0
            for dk in dep_keys:
                in_old, in_new = dk in old_doc, dk in new_doc
                if not in_old and not in_new:
                    continue
                if in_old and not in_new:
                    return False
                ok, added_n = _dict_pure_pinned_additions(
                    old_doc.get(dk, {}),
                    new_doc[dk],
                    _is_pinned_npm_dep_version,
                    normalizer=lambda s: s.strip().lower(),
                    seen_pkgs=seen_npm,
                )
                if not ok:
                    return False
                total_added += added_n
            return total_added >= 1

        if name == "Cargo.toml":
            try:
                old_doc = _parse_toml_text(old)
                new_doc = _parse_toml_text(new)
            except (ValueError, TypeError, RecursionError):
                return False
            dep_keys = ("dependencies", "dev-dependencies")
            if not _other_keys_unchanged(old_doc, new_doc, (*dep_keys, "workspace")):
                return False
            seen_crates: Set[str] = set()
            for dk in (*dep_keys, "build-dependencies"):
                sec = old_doc.get(dk)
                if isinstance(sec, dict):
                    for k, v in sec.items():
                        if isinstance(k, str) and k.strip():
                            seen_crates.add(_normalize_cargo_crate_name(k))
                        if isinstance(v, dict) and isinstance(v.get("package"), str) and v["package"].strip():
                            seen_crates.add(_normalize_cargo_crate_name(v["package"]))
            old_ws_for_seen = old_doc.get("workspace")
            if isinstance(old_ws_for_seen, dict) and isinstance(old_ws_for_seen.get("dependencies"), dict):
                for k, v in old_ws_for_seen["dependencies"].items():
                    if isinstance(k, str) and k.strip():
                        seen_crates.add(_normalize_cargo_crate_name(k))
                    if isinstance(v, dict) and isinstance(v.get("package"), str) and v["package"].strip():
                        seen_crates.add(_normalize_cargo_crate_name(v["package"]))
            total_added = 0
            for dk in dep_keys:
                in_old, in_new = dk in old_doc, dk in new_doc
                if not in_old and not in_new:
                    continue
                if in_old and not in_new:
                    return False
                ok, added_n = _dict_pure_pinned_additions(
                    old_doc.get(dk, {}),
                    new_doc[dk],
                    _is_pinned_cargo_dep_spec,
                    normalizer=_normalize_cargo_crate_name,
                    seen_pkgs=seen_crates,
                    cargo_pkg_targets=True,
                )
                if not ok:
                    return False
                total_added += added_n
            if "workspace" in old_doc or "workspace" in new_doc:
                if "workspace" not in old_doc or "workspace" not in new_doc:
                    return False
                old_ws, new_ws = old_doc["workspace"], new_doc["workspace"]
                if not isinstance(old_ws, dict) or not isinstance(new_ws, dict):
                    return False
                if not _other_keys_unchanged(old_ws, new_ws, ("dependencies",)):
                    return False
                if "dependencies" in old_ws or "dependencies" in new_ws:
                    if "dependencies" in old_ws and "dependencies" not in new_ws:
                        return False
                    ok, added_n = _dict_pure_pinned_additions(
                        old_ws.get("dependencies", {}),
                        new_ws["dependencies"],
                        _is_pinned_cargo_dep_spec,
                        normalizer=_normalize_cargo_crate_name,
                        seen_pkgs=seen_crates,
                        cargo_pkg_targets=True,
                    )
                    if not ok:
                        return False
                    total_added += added_n
            return total_added >= 1

        if name == "pyproject.toml":
            try:
                old_doc = _parse_toml_text(old)
                new_doc = _parse_toml_text(new)
            except (ValueError, TypeError, RecursionError):
                return False
            if not _other_keys_unchanged(old_doc, new_doc, ("project", "dependency-groups", "tool")):
                return False
            seen_py: Set[str] = set()
            old_proj_seen = old_doc.get("project")
            if isinstance(old_proj_seen, dict):
                if isinstance(old_proj_seen.get("dependencies"), list):
                    for it in old_proj_seen["dependencies"]:
                        if isinstance(it, str) and _extract_pep508_name(it):
                            seen_py.add(_extract_pep508_name(it))
                if isinstance(old_proj_seen.get("optional-dependencies"), dict):
                    for gl in old_proj_seen["optional-dependencies"].values():
                        if isinstance(gl, list):
                            for it in gl:
                                if isinstance(it, str) and _extract_pep508_name(it):
                                    seen_py.add(_extract_pep508_name(it))
            if isinstance(old_doc.get("dependency-groups"), dict):
                for gl in old_doc["dependency-groups"].values():
                    if isinstance(gl, list):
                        for it in gl:
                            if isinstance(it, str) and _extract_pep508_name(it):
                                seen_py.add(_extract_pep508_name(it))
            old_tool_seen = old_doc.get("tool")
            if isinstance(old_tool_seen, dict) and isinstance(old_tool_seen.get("poetry"), dict):
                po_s = old_tool_seen["poetry"]
                for dk in ("dependencies", "dev-dependencies"):
                    if isinstance(po_s.get(dk), dict):
                        for k in po_s[dk]:
                            if isinstance(k, str) and k.strip():
                                seen_py.add(_normalize_pep503_name(k))
                if isinstance(po_s.get("group"), dict):
                    for gtbl in po_s["group"].values():
                        if isinstance(gtbl, dict) and isinstance(gtbl.get("dependencies"), dict):
                            for k in gtbl["dependencies"]:
                                if isinstance(k, str) and k.strip():
                                    seen_py.add(_normalize_pep503_name(k))

            total_added = 0
            if "project" in old_doc or "project" in new_doc:
                if "project" not in old_doc or "project" not in new_doc:
                    return False
                old_p, new_p = old_doc["project"], new_doc["project"]
                if not isinstance(old_p, dict) or not isinstance(new_p, dict):
                    return False
                if not _other_keys_unchanged(old_p, new_p, ("dependencies", "optional-dependencies")):
                    return False
                if "dependencies" in old_p or "dependencies" in new_p:
                    if "dependencies" in old_p and "dependencies" not in new_p:
                        return False
                    ok, added_n = _pep508_list_pure_pinned_additions(
                        old_p.get("dependencies", []), new_p["dependencies"], seen_pkgs=seen_py
                    )
                    if not ok:
                        return False
                    total_added += added_n
                ok, added_n = _pep508_group_map_additions(old_p, new_p, "optional-dependencies", seen_py)
                if not ok:
                    return False
                total_added += added_n
            ok, added_n = _pep508_group_map_additions(old_doc, new_doc, "dependency-groups", seen_py)
            if not ok:
                return False
            total_added += added_n
            if "tool" in old_doc or "tool" in new_doc:
                if not _strict_equal(old_doc.get("tool"), new_doc.get("tool")):
                    if "tool" not in old_doc or "tool" not in new_doc:
                        return False
                    old_t, new_t = old_doc["tool"], new_doc["tool"]
                    if not isinstance(old_t, dict) or not isinstance(new_t, dict):
                        return False
                    if not _other_keys_unchanged(old_t, new_t, ("poetry",)) or "poetry" not in old_t or "poetry" not in new_t:
                        return False
                    old_po, new_po = old_t["poetry"], new_t["poetry"]
                    if not isinstance(old_po, dict) or not isinstance(new_po, dict):
                        return False
                    if not _other_keys_unchanged(old_po, new_po, ("dependencies", "dev-dependencies", "group")):
                        return False
                    for dk in ("dependencies", "dev-dependencies"):
                        if dk in old_po or dk in new_po:
                            if dk in old_po and dk not in new_po:
                                return False
                            ok, added_n = _dict_pure_pinned_additions(
                                old_po.get(dk, {}),
                                new_po[dk],
                                _is_pinned_poetry_dep_spec,
                                forbidden_new_keys=("python",),
                                normalizer=_normalize_pep503_name,
                                seen_pkgs=seen_py,
                            )
                            if not ok:
                                return False
                            total_added += added_n
                    if "group" in old_po or "group" in new_po:
                        if "group" in old_po and "group" not in new_po:
                            return False
                        old_g = old_po.get("group", {})
                        new_g = new_po["group"]
                        if not isinstance(old_g, dict) or not isinstance(new_g, dict):
                            return False
                        for gn in old_g:
                            if gn not in new_g:
                                return False
                        for gn, ng_tbl in new_g.items():
                            og_tbl = old_g.get(gn, {})
                            if not isinstance(og_tbl, dict) or not isinstance(ng_tbl, dict):
                                return False
                            if not _other_keys_unchanged(og_tbl, ng_tbl, ("dependencies",)):
                                return False
                            if "dependencies" in og_tbl and "dependencies" not in ng_tbl:
                                return False
                            if "dependencies" in ng_tbl:
                                ok, added_n = _dict_pure_pinned_additions(
                                    og_tbl.get("dependencies", {}),
                                    ng_tbl["dependencies"],
                                    _is_pinned_poetry_dep_spec,
                                    forbidden_new_keys=("python",),
                                    normalizer=_normalize_pep503_name,
                                    seen_pkgs=seen_py,
                                )
                                if not ok or (gn not in old_g and added_n == 0):
                                    return False
                                total_added += added_n
            return total_added >= 1

        return False

    @staticmethod
    def rust_cfg_test_spans_and_fns(source: str) -> Tuple[List[Tuple[int, int]], List[Tuple[int, int, str]]]:
        """Returns `(cfg_test_line_spans, inline_fn_spans)` for Rust `#[cfg(test)]` / `#![cfg(test)]` blocks."""
        if not source or "cfg" not in source or "test" not in source:
            return [], []
        tokens = _scan_rust_code_tokens(source)
        n = len(tokens)
        total_lines = max(1, len(source.splitlines()))
        cfg_spans: List[Tuple[int, int]] = []
        fn_spans: List[Tuple[int, int, str]] = []

        def _scan_to_body_or_semi(start_idx: int, limit: int) -> int:
            idx = start_idx
            p_d = 0
            b_d = 0
            while idx < limit:
                t = tokens[idx][1]
                if t == "(":
                    p_d += 1
                elif t == ")" and p_d > 0:
                    p_d -= 1
                elif t == "[":
                    b_d += 1
                elif t == "]" and b_d > 0:
                    b_d -= 1
                elif p_d == 0 and b_d == 0 and t in ("{", ";"):
                    return idx
                idx += 1
            return limit

        def _collect_fns_in_slice(lo: int, hi: int) -> None:
            k = lo
            pending_attr_line: Optional[int] = None
            while k < hi:
                ln, tok = tokens[k]
                if tok == "#" and k + 1 < hi and tokens[k + 1][1] == "[":
                    if pending_attr_line is None:
                        pending_attr_line = ln
                    depth = 1
                    k += 2
                    while k < hi and depth > 0:
                        if tokens[k][1] == "[":
                            depth += 1
                        elif tokens[k][1] == "]":
                            depth -= 1
                        k += 1
                    continue
                if tok == "fn" and k + 1 < hi and tokens[k + 1][1].isidentifier():
                    fn_name = tokens[k + 1][1]
                    start_ln = pending_attr_line if pending_attr_line is not None else ln
                    pending_attr_line = None
                    j = _scan_to_body_or_semi(k + 2, hi)
                    if j < hi and tokens[j][1] == "{":
                        b_depth = 1
                        j += 1
                        while j < hi and b_depth > 0:
                            if tokens[j][1] == "{":
                                b_depth += 1
                            elif tokens[j][1] == "}":
                                b_depth -= 1
                            j += 1
                        end_ln = tokens[j - 1][0] if j > 0 else ln
                        fn_spans.append((start_ln, end_ln, fn_name))
                        k = j
                        continue
                    end_ln = tokens[j][0] if j < hi else ln
                    fn_spans.append((start_ln, end_ln, fn_name))
                    k = j + 1
                    continue
                if tok not in ("pub", "async", "unsafe", "const", "extern", "(", ")", "crate", "super", "in"):
                    pending_attr_line = None
                k += 1

        i = 0
        brace_stack: List[int] = []  # line numbers of enclosing `{`
        while i < n:
            ln, tok = tokens[i]
            if tok == "{":
                brace_stack.append(ln)
                i += 1
                continue
            if tok == "}":
                if brace_stack:
                    brace_stack.pop()
                i += 1
                continue
            if tok != "#":
                i += 1
                continue
            is_inner = i + 2 < n and tokens[i + 1][1] == "!" and tokens[i + 2][1] == "["
            is_outer = i + 1 < n and tokens[i + 1][1] == "["
            if not is_inner and not is_outer:
                i += 1
                continue
            attr_start_line = ln
            j = i + (3 if is_inner else 2)
            bracket_depth = 1
            attr_toks: List[str] = []
            while j < n and bracket_depth > 0:
                t_val = tokens[j][1]
                if t_val == "[":
                    bracket_depth += 1
                    attr_toks.append(t_val)
                elif t_val == "]":
                    bracket_depth -= 1
                    if bracket_depth > 0:
                        attr_toks.append(t_val)
                else:
                    attr_toks.append(t_val)
                j += 1
            if not _rust_cfg_attr_is_test_only(attr_toks):
                i = j
                continue
            if is_inner:
                if not brace_stack:
                    cfg_spans.append((attr_start_line, total_lines))
                    _collect_fns_in_slice(j, n)
                    return cfg_spans, fn_spans
                # Nested `#![cfg(test)]` inside `mod tests { #![cfg(test)] ... }`: bound to enclosing block only!
                block_open_line = brace_stack.pop()
                scan = j
                b_depth = 1
                while scan < n and b_depth > 0:
                    if tokens[scan][1] == "{":
                        b_depth += 1
                    elif tokens[scan][1] == "}":
                        b_depth -= 1
                    scan += 1
                end_line = tokens[scan - 1][0] if scan > 0 else total_lines
                cfg_spans.append((min(block_open_line, attr_start_line), end_line))
                _collect_fns_in_slice(j, scan)
                i = scan
                continue
            # Outer `#[cfg(test)]`: pass chained attributes then capture item up to matching `}` or `;`
            scan = j
            while scan < n and tokens[scan][1] == "#" and scan + 1 < n and tokens[scan + 1][1] == "[":
                d2 = 1
                scan += 2
                while scan < n and d2 > 0:
                    if tokens[scan][1] == "[":
                        d2 += 1
                    elif tokens[scan][1] == "]":
                        d2 -= 1
                    scan += 1
            item_start = scan
            scan = _scan_to_body_or_semi(scan, n)
            if scan >= n:
                cfg_spans.append((attr_start_line, total_lines))
                _collect_fns_in_slice(item_start, n)
                break
            if tokens[scan][1] == ";":
                cfg_spans.append((attr_start_line, tokens[scan][0]))
                i = scan + 1
                continue
            brace_depth = 1
            scan += 1
            while scan < n and brace_depth > 0:
                if tokens[scan][1] == "{":
                    brace_depth += 1
                elif tokens[scan][1] == "}":
                    brace_depth -= 1
                scan += 1
            end_line = tokens[scan - 1][0] if scan > 0 else total_lines
            cfg_spans.append((attr_start_line, end_line))
            _collect_fns_in_slice(item_start, scan)
            i = scan
        return cfg_spans, fn_spans

    @classmethod
    def rust_cfg_test_line_spans(cls, source: str) -> List[Tuple[int, int]]:
        return cls.rust_cfg_test_spans_and_fns(source)[0]

    @staticmethod
    def extract_python_doctests(source: str) -> Optional[Dict[str, List[Tuple[str, str, bool]]]]:
        """
        Extracts per-symbol Python doctest expectations as `{qualname: [(source, want, has_skip_opt), ...]}`
        using stdlib `ast` + `doctest.DocTestParser` (including nested `if`/`try`/`with`/`for` defs and
        module `__test__` dicts). Returns `None` on Python parse error so callers can fail closed.
        """
        if not source or (">>>" not in source and "doctest" not in source.lower()):
            return {}
        try:
            tree = ast.parse(source)
        except (SyntaxError, ValueError, RecursionError):
            return None
        parser = doctest.DocTestParser()
        out: Dict[str, List[Tuple[str, str, bool]]] = {}

        def _extract_doc_str(label: str, doc: str) -> None:
            if not doc or (">>>" not in doc and "doctest" not in doc.lower()):
                return
            items: List[Tuple[str, str, bool]] = []
            try:
                for ex in parser.get_examples(doc):
                    items.append((ex.source.strip(), ex.want, bool(ex.options.get(doctest.SKIP))))
            except ValueError:
                doc_lines = doc.splitlines()
                idx_l = 0
                while idx_l < len(doc_lines):
                    s_ln = doc_lines[idx_l].strip()
                    if s_ln.startswith(">>>"):
                        src_lines = [s_ln[3:].strip()]
                        has_sk = bool(_DOCTEST_SK_RE.search(s_ln))
                        idx_l += 1
                        while idx_l < len(doc_lines) and doc_lines[idx_l].strip().startswith("..."):
                            c_ln = doc_lines[idx_l].strip()
                            src_lines.append(c_ln[3:].strip())
                            if _DOCTEST_SK_RE.search(c_ln):
                                has_sk = True
                            idx_l += 1
                        want_lines: List[str] = []
                        while idx_l < len(doc_lines):
                            w_ln = doc_lines[idx_l].strip()
                            if not w_ln or w_ln.startswith(">>>"):
                                break
                            want_lines.append(w_ln)
                            idx_l += 1
                        items.append(("\n".join(src_lines), "\n".join(want_lines), has_sk))
                        continue
                    idx_l += 1
            if not items and _DOCTEST_SK_RE.search(doc):
                items.append(("<doctest>", "", True))
            if items:
                out.setdefault(label, []).extend(items)

        def _extract_doc(label: str, node: ast.AST) -> None:
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                doc = ast.get_docstring(node, clean=False)
                if doc:
                    _extract_doc_str(label, doc)

        def _walk_body(stmts: Sequence[ast.stmt], prefix: str) -> None:
            for stmt in stmts:
                if isinstance(stmt, ast.ClassDef):
                    q = f"{prefix}{stmt.name}"
                    _extract_doc(q, stmt)
                    _walk_body(stmt.body, f"{q}.")
                elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    q = f"{prefix}{stmt.name}"
                    _extract_doc(q, stmt)
                elif not prefix and isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Dict):
                    if any(isinstance(t, ast.Name) and t.id == "__test__" for t in stmt.targets):
                        for k_node, v_node in zip(stmt.value.keys, stmt.value.values):
                            if (
                                isinstance(k_node, ast.Constant)
                                and isinstance(k_node.value, str)
                                and isinstance(v_node, ast.Constant)
                                and isinstance(v_node.value, str)
                            ):
                                _extract_doc_str(f"__test__.{k_node.value}", v_node.value)
                else:
                    for block_name in ("body", "orelse", "finalbody"):
                        blk = getattr(stmt, block_name, None)
                        if isinstance(blk, list):
                            _walk_body(blk, prefix)
                    for h in getattr(stmt, "handlers", None) or []:
                        _walk_body(h.body, prefix)
                    for c in getattr(stmt, "cases", None) or []:
                        _walk_body(c.body, prefix)

        _extract_doc("<module>", tree)
        _walk_body(tree.body, "")
        return out

    @classmethod
    def check_scoped_authorization(
        cls,
        rel_path: str,
        old: str,
        new: str,
        scope: AuthorizedModificationScope,
        *,
        mode: str = "tdd",
    ) -> List[str]:
        """Verifies every modification in `old -> new` stays strictly inside `scope` (`[symbols: ...]` / `[sections: ...]` / `[scope: file]`)."""
        if scope.missing_scope:
            return [
                "missing explicit scope tag — active authorization must specify `[symbols: ...]`, "
                "`[sections: ...]`, or explicit `[scope: file]` (ADR-0029 / GEMINI.md Rule 9)"
            ]
        if not scope.is_scoped:
            return []
        lower = rel_path.lower()

        if scope.sections is not None:
            if not scope.sections:
                return ["empty `[sections: ]` scope authorizes no changes"]
            if not lower.endswith((".json", ".toml")):
                return ["`[sections: ...]` scope requires a `.json` or `.toml` config file"]
            try:
                old_obj = json.loads(old) if lower.endswith(".json") else _parse_toml_text(old)
                new_obj = json.loads(new) if lower.endswith(".json") else _parse_toml_text(new)
            except (ValueError, TypeError, RecursionError):
                return ["failed to parse structured config to verify `[sections: ...]` scope"]
            if not isinstance(old_obj, dict) or not isinstance(new_obj, dict):
                return ["structured config root must be an object/table for `[sections: ...]` scope"]
            changed_paths = _diff_mapping_paths(old_obj, new_obj)
            out_of_scope = [
                p
                for p in changed_paths
                if not any(p == sec or p.startswith(sec + ".") for sec in scope.sections)
            ]
            if out_of_scope:
                return [f"modified section(s) outside authorized scope: {', '.join(out_of_scope[:5])}"]
            return []

        if scope.symbols is not None:
            allowed = scope.symbols
            if not allowed:
                return ["empty `[symbols: ]` scope authorizes no changes"]
            if lower.endswith((".json", ".toml")):
                return ["`[symbols: ...]` scope is not supported for structured config files (use `[sections: ...]`)"]
            if lower.endswith(".py"):
                try:
                    old_tree = ast.parse(old)
                    new_tree = ast.parse(new)
                except (SyntaxError, ValueError, RecursionError):
                    return ["failed to parse Python file to verify `[symbols: ...]` scope"]

                def _sym_ok(qual: str, short: str, parent_cls: str) -> bool:
                    return qual in allowed or short in allowed or bool(parent_cls and parent_cls in allowed)

                def _node_span(node: ast.AST) -> Tuple[int, int]:
                    decs = getattr(node, "decorator_list", None) or []
                    start = min(
                        [getattr(node, "lineno", 1) or 1, *(getattr(d, "lineno", 1) or 1 for d in decs)]
                    )
                    end = getattr(node, "end_lineno", start) or start
                    return start, end

                out_syms: List[str] = []
                auth_old_spans: List[Tuple[int, int]] = []
                new_allowed_spans: List[Tuple[int, int]] = []

                def _stmt_assign_names(stmt: ast.stmt) -> Optional[Set[str]]:
                    if isinstance(stmt, ast.Assign):
                        names: Set[str] = set()
                        for t in _flatten_targets(stmt.targets):
                            if not isinstance(t, ast.Name):
                                return None
                            names.add(t.id)
                        return names if names else None
                    if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                        return {stmt.target.id}
                    return None

                def _cmp_block(
                    old_body: Sequence[ast.stmt],
                    new_body: Sequence[ast.stmt],
                    prefix: str,
                    parent_cls: str,
                ) -> None:
                    old_defs: Dict[str, List[ast.stmt]] = {}
                    new_defs: Dict[str, List[ast.stmt]] = {}
                    old_other: List[ast.stmt] = []
                    new_other: List[ast.stmt] = []
                    for st in old_body:
                        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                            old_defs.setdefault(st.name, []).append(st)
                        else:
                            old_other.append(st)
                    for st in new_body:
                        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                            new_defs.setdefault(st.name, []).append(st)
                        else:
                            new_other.append(st)

                    for nm in sorted(set(old_defs) | set(new_defs)):
                        qual = f"{prefix}{nm}"
                        o_list = old_defs.get(nm, [])
                        n_list = new_defs.get(nm, [])
                        for st in o_list:
                            if _sym_ok(qual, nm, parent_cls):
                                auth_old_spans.append(_node_span(st))
                        for st in n_list:
                            if _sym_ok(qual, nm, parent_cls):
                                new_allowed_spans.append(_node_span(st))
                        if len(o_list) == 1 and len(n_list) == 1:
                            o_st, n_st = o_list[0], n_list[0]
                            if isinstance(o_st, ast.ClassDef) and isinstance(n_st, ast.ClassDef):
                                if _sym_ok(qual, nm, parent_cls):
                                    continue
                                o_hdr = (
                                    [ast.dump(x, include_attributes=False) for x in o_st.bases],
                                    [ast.dump(x, include_attributes=False) for x in o_st.keywords],
                                    [ast.dump(x, include_attributes=False) for x in o_st.decorator_list],
                                )
                                n_hdr = (
                                    [ast.dump(x, include_attributes=False) for x in n_st.bases],
                                    [ast.dump(x, include_attributes=False) for x in n_st.keywords],
                                    [ast.dump(x, include_attributes=False) for x in n_st.decorator_list],
                                )
                                if o_hdr != n_hdr:
                                    out_syms.append(qual)
                                _cmp_block(o_st.body, n_st.body, f"{qual}.", nm)
                                continue
                            if ast.dump(o_st, include_attributes=False) != ast.dump(n_st, include_attributes=False):
                                if not _sym_ok(qual, nm, parent_cls):
                                    out_syms.append(qual)
                            continue
                        if not o_list and n_list:
                            is_new_test_def = nm.startswith("test") or _is_test_like_name(nm)
                            if _sym_ok(qual, nm, parent_cls) or (mode == "tdd" and is_new_test_def):
                                for st in n_list:
                                    new_allowed_spans.append(_node_span(st))
                            else:
                                out_syms.append(qual)
                            continue
                        # Deleted or duplicated definition
                        if not _sym_ok(qual, nm, parent_cls):
                            out_syms.append(qual)

                    old_other_dumps = [ast.dump(s, include_attributes=False) for s in old_other]
                    new_other_dumps = [ast.dump(s, include_attributes=False) for s in new_other]
                    for st in old_other:
                        anames = _stmt_assign_names(st)
                        if (parent_cls and parent_cls in allowed) or (anames and anames <= allowed):
                            auth_old_spans.append(_node_span(st))
                    for st in new_other:
                        anames = _stmt_assign_names(st)
                        if (parent_cls and parent_cls in allowed) or (anames and anames <= allowed):
                            new_allowed_spans.append(_node_span(st))
                    if old_other_dumps != new_other_dumps and not (parent_cls and parent_cls in allowed):
                        o_set = set(old_other_dumps)
                        n_set = set(new_other_dumps)
                        diff_stmts = [
                            s for s, d in zip(old_other, old_other_dumps) if d not in n_set
                        ] + [
                            s for s, d in zip(new_other, new_other_dumps) if d not in o_set
                        ]
                        for st in diff_stmts:
                            anames = _stmt_assign_names(st)
                            if not anames or not (anames <= allowed):
                                out_syms.append(f"{prefix}<statements>" if prefix else "<module>")
                                break

                _cmp_block(old_tree.body, new_tree.body, "", "")
                if out_syms:
                    return [f"modified symbol(s) outside authorized scope: {', '.join(list(dict.fromkeys(out_syms))[:5])}"]

                # Line-span verification catches comment/docstring edits inside unauthorized symbols
                old_lines = old.splitlines()
                new_lines = new.splitlines()

                def _in_spans(ln_no: int, spans: Sequence[Tuple[int, int]]) -> bool:
                    return any(lo <= ln_no <= hi for lo, hi in spans)

                for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, old_lines, new_lines).get_opcodes():
                    if tag == "equal":
                        continue
                    if tag in ("replace", "delete"):
                        for idx in range(i1, i2):
                            if not old_lines[idx].strip():
                                continue
                            if not _in_spans(idx + 1, auth_old_spans):
                                return [f"modified line {idx + 1} outside authorized symbol scope"]
                    if tag in ("replace", "insert"):
                        for idx in range(j1, j2):
                            if not new_lines[idx].strip():
                                continue
                            if not _in_spans(idx + 1, new_allowed_spans):
                                return [f"added line {idx + 1} outside authorized symbol scope"]
                return []

            # Non-Python symbol-scoped verification
            old_lines = old.splitlines()
            new_lines = new.splitlines()
            old_map = _extract_non_py_line_symbols(old, rel_path)
            new_map = _extract_non_py_line_symbols(new, rel_path)
            old_all_syms = {s for syms in old_map.values() for s in syms}
            for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, old_lines, new_lines).get_opcodes():
                if tag == "equal":
                    continue
                if tag in ("replace", "delete"):
                    for idx in range(i1, i2):
                        if not old_lines[idx].strip():
                            continue
                        enclosing = old_map.get(idx + 1, set())
                        if not (enclosing & allowed):
                            lbl = sorted(enclosing)[-1] if enclosing else "<top-level>"
                            return [f"modified `{lbl}` (line {idx + 1}) outside authorized symbol scope"]
                if tag in ("replace", "insert"):
                    for idx in range(j1, j2):
                        if not new_lines[idx].strip():
                            continue
                        enclosing = new_map.get(idx + 1, set())
                        if enclosing & allowed:
                            continue
                        if mode == "tdd" and tag == "insert" and enclosing and not (enclosing & old_all_syms):
                            continue
                        lbl = sorted(enclosing)[-1] if enclosing else "<top-level>"
                        return [f"added code in `{lbl}` (line {idx + 1}) outside authorized symbol scope"]
            return []

        return []

    @classmethod
    def _normalize_rel_path(cls, raw: str) -> Optional[str]:
        candidate = raw.strip().replace("\\", "/")
        candidate = re.sub(r"/+", "/", candidate)
        while candidate.startswith("./"):
            candidate = candidate[2:]
        candidate = candidate.rstrip("/")
        if (
            not candidate
            or candidate.startswith("/")
            or cls._DRIVE_PREFIX_RE.match(candidate)
            or ".." in candidate.split("/")
        ):
            return None
        return candidate

    @classmethod
    def _extract_authorized_path(cls, text: str) -> Optional[str]:
        m = cls._AUTH_ITEM_PATH_RE.match(text)
        if not m:
            return None
        return cls._normalize_rel_path(m.group(1) or m.group(2) or "")

    @staticmethod
    def _split_auth_inline_items(inline_tail: str) -> List[str]:
        """Splits comma-separated inline authorization items only at bracket depth 0 outside backticks."""
        items: List[str] = []
        buf: List[str] = []
        depth = 0
        in_bt = False
        for ch in inline_tail:
            if ch == "`":
                in_bt = not in_bt
            elif not in_bt:
                if ch == "[":
                    depth += 1
                elif ch == "]" and depth > 0:
                    depth -= 1
                elif ch == "," and depth == 0:
                    part = "".join(buf).strip(" \t\r\n\u00a0")
                    if part:
                        items.append(part)
                    buf = []
                    continue
            buf.append(ch)
        tail = "".join(buf).strip(" \t\r\n\u00a0")
        if tail:
            items.append(tail)
        return items

    @classmethod
    def _extract_authorized_scope(cls, text: str) -> Optional[AuthorizedModificationScope]:
        path = cls._extract_authorized_path(text)
        if not path:
            return None
        sym_tokens: List[str] = []
        sec_tokens: List[str] = []
        saw_symbols = False
        saw_sections = False
        saw_file_scope = False
        scope_invalid = False
        status_closed = False
        parsed_base_ref = ""
        consumed_spans: List[Tuple[int, int]] = []
        for m_tag in cls._AUTH_SCOPE_TAG_RE.finditer(text):
            consumed_spans.append(m_tag.span())
            kind = m_tag.group(1).lower()
            body = m_tag.group(2) or ""
            if kind in ("symbols", "sections"):
                parsed_toks = [
                    tok.strip(" \t\r\n\u00a0`\"'")
                    for tok in body.split(",")
                    if tok.strip(" \t\r\n\u00a0`\"'")
                ]
                if kind == "symbols":
                    saw_symbols = True
                    sym_tokens.extend(parsed_toks)
                else:
                    saw_sections = True
                    sec_tokens.extend(parsed_toks)
            elif kind == "scope":
                scope_val = body.strip(" \t\r\n\u00a0`\"'").lower()
                if scope_val == "file":
                    saw_file_scope = True
                else:
                    scope_invalid = True
            elif kind in ("base", "base_ref"):
                ref_val = body.strip(" \t\r\n\u00a0`\"'")
                if cls._AUTH_HEX_REF_RE.match(ref_val):
                    parsed_base_ref = ref_val.lower()
                else:
                    scope_invalid = True
            elif kind == "status":
                st_val = body.strip(" \t\r\n\u00a0`\"'").lower()
                if st_val in ("closed", "expired", "complete", "completed", "done"):
                    status_closed = True
                elif st_val != "active":
                    scope_invalid = True
        # Fail closed if a malformed/typoed/unclosed scope directive remains outside valid tags
        rem_parts: List[str] = []
        cursor = 0
        for s_lo, s_hi in consumed_spans:
            rem_parts.append(text[cursor:s_lo])
            cursor = s_hi
        rem_parts.append(text[cursor:])
        remainder = "".join(rem_parts)
        if re.search(r"\[\s*(?:symbols?|sections?|scopes?|base(?:_ref)?|status)\b", remainder, re.IGNORECASE):
            return AuthorizedModificationScope(path=path, symbols=frozenset())
        if status_closed or scope_invalid:
            return AuthorizedModificationScope(path=path, symbols=frozenset())
        if saw_symbols or saw_sections:
            return AuthorizedModificationScope(
                path=path,
                symbols=frozenset(sym_tokens) if saw_symbols else None,
                sections=frozenset(sec_tokens) if saw_sections else None,
                base_ref=parsed_base_ref,
            )
        if saw_file_scope:
            return AuthorizedModificationScope(
                path=path,
                file_scope=True,
                base_ref=parsed_base_ref,
            )
        # ADR-0029 (A2 / F-05): Bare entries without `[symbols: ...]`, `[sections: ...]`,
        # or explicit `[scope: file]` fail closed instead of granting silent file-wide blank checks.
        return AuthorizedModificationScope(
            path=path,
            missing_scope=True,
            base_ref=parsed_base_ref,
        )

    @classmethod
    def _strip_md_for_metadata(cls, text: str) -> str:
        """Linear-time Markdown HTML-comment and fenced-code-block stripper (avoids O(N^2) backreference regexes)."""
        norm = (text or "").lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
        norm = re.sub(r"(?s)<!--.*?-->", "", norm)
        out_lines: List[str] = []
        fence_marker: Optional[Tuple[str, int]] = None
        for raw_line in norm.splitlines():
            stripped = raw_line.strip(" \t\r\n\u00a0")
            m_f = re.match(r"^(`{3,}|~{3,})", stripped)
            if m_f:
                tok_f = m_f.group(1)
                if fence_marker is None:
                    fence_marker = (tok_f[0], len(tok_f))
                elif fence_marker[0] == tok_f[0] and len(tok_f) >= fence_marker[1]:
                    fence_marker = None
                continue
            if fence_marker is None:
                out_lines.append(raw_line)
        return "\n".join(out_lines)

    @classmethod
    def parse_authorized_scopes_text(
        cls,
        text: str = "",
        content: Optional[str] = None,
    ) -> Dict[str, AuthorizedModificationScope]:
        """
        Parses `## Authorized Test Modifications` entries requiring mandatory ADR-0029 (`A2`)
        scope tags (`[symbols: ...]`, `[sections: ...]`, or explicit `[scope: file]`), stripping
        HTML comments and fenced code blocks so examples cannot grant authorization. Bare entries
        without scope tags remain visible with `missing_scope=True` (authorizing zero edits).
        """
        source_text = content if content is not None else text
        cleaned_text = cls._strip_md_for_metadata(source_text)
        scopes: Dict[str, AuthorizedModificationScope] = {}
        in_section = False
        for raw_line in cleaned_text.splitlines():
            line = raw_line.strip(" \t\r\n\u00a0")
            heading_match = cls._AUTH_HEADING_RE.match(line)
            if heading_match:
                in_section = True
                inline_tail = (heading_match.group(1) or "").strip(" \t\r\n\u00a0")
                if inline_tail:
                    for part in cls._split_auth_inline_items(inline_tail):
                        sc = cls._extract_authorized_scope(part)
                        if sc is not None:
                            scopes[sc.path] = _merge_authorized_scope(scopes.get(sc.path), sc)
                continue
            if in_section and cls._ANY_HEADING_RE.match(line):
                in_section = False
                continue
            if not in_section or not line.startswith(("-", "*", "•", "[")):
                continue
            sc = cls._extract_authorized_scope(raw_line)
            if sc is not None:
                scopes[sc.path] = _merge_authorized_scope(scopes.get(sc.path), sc)
        return scopes

    @classmethod
    def parse_authorized_tasks_text(cls, text: str = "", content: Optional[str] = None) -> Set[str]:
        return set(cls.parse_authorized_scopes_text(text=text, content=content).keys())

    @classmethod
    def _extract_tasks_lifecycle_meta(cls, tasks_text: str) -> Tuple[str, str]:
        cleaned = cls._strip_md_for_metadata(tasks_text)
        m_cid = cls._AUTH_CAMPAIGN_ID_RE.search(cleaned)
        m_base = cls._AUTH_BASE_COMMIT_RE.search(cleaned)
        return (
            m_cid.group(1) if m_cid else "",
            m_base.group(1).lower() if m_base else "",
        )

    @classmethod
    def _handoff_marks_campaign_complete(
        cls,
        handoff_path: Optional[Path],
        tasks_campaign_id: str,
        *,
        handoff_text: Optional[str] = None,
    ) -> bool:
        raw_text = handoff_text
        if raw_text is None:
            if handoff_path is None:
                return False
            try:
                if handoff_path.is_symlink() or not handoff_path.is_file():
                    return False
                if handoff_path.stat().st_size > 512 * 1024:
                    return False
                raw_text = handoff_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return False
        if not raw_text:
            return False
        cleaned = cls._strip_md_for_metadata(raw_text)
        if not cls._AUTH_HANDOFF_COMPLETE_RE.search(cleaned):
            return False
        m_hcid = cls._AUTH_CAMPAIGN_ID_RE.search(cleaned)
        handoff_cid = m_hcid.group(1) if m_hcid else ""
        if tasks_campaign_id and tasks_campaign_id != handoff_cid:
            return False
        return True

    @classmethod
    def _filter_expired_authorized_scopes(
        cls,
        ws_dir: Path,
        scopes: Dict[str, AuthorizedModificationScope],
        *,
        tasks_text: str,
        tasks_file: Optional[Path] = None,
        handoff_dir: Optional[Path] = None,
        base_ref: Optional[str] = None,
        tasks_from_git_ref: str = "",
    ) -> Dict[str, AuthorizedModificationScope]:
        """
        Enforces ADR-0029 (`A2` / `F-05`) lifecycle auto-expiry on `tasks.md` authorizations:
          1. Expires all entries when `HANDOFF.md` is `Status: [COMPLETE]` (unless `tasks.md`
             explicitly declares a newer, distinct `Campaign ID`).
          2. Expires an entry once the authorized modification to its path has landed cleanly on
             `HEAD` (checked against `check_tip`, preserving active authorizations while verifying
             a historical `base_ref..HEAD` diff that contains that commit).
        """
        if not scopes:
            return {}
        tasks_cid, tasks_base_commit = cls._extract_tasks_lifecycle_meta(tasks_text)

        git_base = ["git", "--literal-pathspecs", "-c", "core.quotePath=false", "-C", str(ws_dir)]
        tasks_repo_dir = tasks_file.parent if tasks_file is not None else ws_dir
        tasks_git_base = (
            git_base
            if tasks_repo_dir == ws_dir
            else ["git", "--literal-pathspecs", "-c", "core.quotePath=false", "-C", str(tasks_repo_dir)]
        )

        def _git_run(base_cmd: List[str], *g_args: str, binary: bool = False) -> Tuple[int, Any]:
            try:
                proc = subprocess.run(
                    [*base_cmd, *g_args],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=(not binary),
                    timeout=3,
                    check=False,
                )
                return proc.returncode, proc.stdout
            except (OSError, subprocess.SubprocessError):
                return -1, (b"" if binary else "")

        anchor_oid_cache: Dict[str, str] = {}

        def _resolve_anchor(raw_anchor: str) -> str:
            if not raw_anchor:
                return ""
            if raw_anchor in anchor_oid_cache:
                return anchor_oid_cache[raw_anchor]
            rc_a, out_a = _git_run(git_base, "rev-parse", "--verify", f"{raw_anchor}^{{commit}}")
            oid_val = out_a.strip() if (rc_a == 0 and cls._AUTH_HEX_REF_RE.match(out_a.strip())) else ""
            anchor_oid_cache[raw_anchor] = oid_val
            return oid_val

        # 1. HANDOFF.md [COMPLETE] campaign-seal expiry (applies for active HEAD / snapshot checks)
        ref_str = (base_ref or "").strip()
        is_historical_ref = False
        cur_head = _resolve_anchor("HEAD")
        check_tip = cur_head
        if cur_head and ref_str and ref_str != "HEAD":
            ref_oid = _resolve_anchor(ref_str)
            if ref_oid and ref_oid != cur_head:
                is_historical_ref = True
                check_tip = ref_oid

        if not is_historical_ref:
            h_dir = handoff_dir or ws_dir
            if tasks_from_git_ref:
                h_blob = None
                rc_h, out_h = _git_run(git_base, "show", f"{tasks_from_git_ref}:HANDOFF.md", binary=True)
                if rc_h == 0 and len(out_h) <= 512 * 1024:
                    h_blob = cls._as_text(out_h)
                if h_blob and cls._handoff_marks_campaign_complete(None, tasks_cid, handoff_text=h_blob):
                    return {}
            if cls._handoff_marks_campaign_complete(h_dir / "HANDOFF.md", tasks_cid):
                return {}
            if h_dir != ws_dir and cls._handoff_marks_campaign_complete(ws_dir / "HANDOFF.md", tasks_cid):
                return {}

        if not check_tip:
            return dict(scopes)

        # 2. Commit-on-HEAD auto-expiry (Signals A, B, C)
        tasks_tracked = False
        tasks_tracked_clean = False
        tasks_last_commit = ""
        head_auth_scopes: Dict[str, AuthorizedModificationScope] = {}
        tasks_mtime_ns: Optional[int] = None
        git_common_dir: Optional[Path] = None

        if tasks_from_git_ref:
            tasks_tracked = True
            tasks_tracked_clean = True
        elif tasks_file is not None:
            try:
                tasks_mtime_ns = tasks_file.stat().st_mtime_ns
            except OSError:
                tasks_mtime_ns = None
            rc_ls, _ = _git_run(tasks_git_base, "ls-files", "--error-unmatch", "--", "tasks.md", binary=True)
            if rc_ls == 0:
                tasks_tracked = True
                rc_dt, _ = _git_run(tasks_git_base, "diff", "--quiet", "HEAD", "--", "tasks.md", binary=True)
                if rc_dt == 0:
                    tasks_tracked_clean = True
                else:
                    rc_ht, out_ht = _git_run(tasks_git_base, "show", "HEAD:tasks.md", binary=True)
                    if rc_ht == 0 and len(out_ht) <= 512 * 1024:
                        head_txt = cls._as_text(out_ht)
                        if head_txt:
                            head_auth_scopes = cls.parse_authorized_scopes_text(head_txt)

        if tasks_tracked:
            tasks_tip = check_tip if tasks_repo_dir == ws_dir else "HEAD"
            rc_tl, out_tl = _git_run(tasks_git_base, "log", "-n", "1", "--format=%H", tasks_tip, "--", "tasks.md")
            if rc_tl == 0 and cls._AUTH_HEX_REF_RE.match(out_tl.strip()):
                tasks_last_commit = out_tl.strip()

        def _get_git_common_dir() -> Optional[Path]:
            nonlocal git_common_dir
            if git_common_dir is not None:
                return git_common_dir
            rc_gd, out_gd = _git_run(git_base, "rev-parse", "--git-common-dir")
            if rc_gd == 0 and out_gd.strip():
                try:
                    raw_gd = Path(out_gd.strip())
                    git_common_dir = (raw_gd if raw_gd.is_absolute() else (ws_dir / raw_gd)).resolve()
                except (OSError, RuntimeError):
                    git_common_dir = None
            return git_common_dir

        active: Dict[str, AuthorizedModificationScope] = {}
        for rel_p, sc in scopes.items():
            expired = False
            # Signal A: Explicit `[base: <sha>]` on entry or `Base Commit: ... @ <sha>` in tasks.md
            anchor_ref = sc.base_ref or tasks_base_commit
            anchor_oid = _resolve_anchor(anchor_ref)
            valid_anchor = False
            if anchor_oid:
                if anchor_oid == check_tip:
                    valid_anchor = True
                else:
                    rc_anc, _ = _git_run(git_base, "merge-base", "--is-ancestor", anchor_oid, check_tip, binary=True)
                    if rc_anc == 0:
                        valid_anchor = True
                        rc_dp, out_dp = _git_run(git_base, "diff", "--name-only", f"{anchor_oid}..{check_tip}", "--", rel_p)
                        if rc_dp == 0 and out_dp.strip():
                            expired = True

            # Signal B: Tracked `tasks.md` commit ancestry vs committed test edit (preserved across
            # unrelated non-auth checklist edits by comparing against `HEAD:tasks.md`).
            entry_unchanged_from_head = tasks_tracked_clean or (
                tasks_tracked and rel_p in head_auth_scopes and head_auth_scopes[rel_p] == sc
            )
            if not expired and entry_unchanged_from_head and tasks_last_commit:
                rc_cl, out_cl = _git_run(git_base, "log", "-n", "1", "--format=%H", check_tip, "--", rel_p)
                c_test = out_cl.strip() if rc_cl == 0 else ""
                if cls._AUTH_HEX_REF_RE.match(c_test):
                    if c_test != tasks_last_commit:
                        rc_ab, _ = _git_run(git_base, "merge-base", "--is-ancestor", tasks_last_commit, c_test, binary=True)
                        if rc_ab == 0:
                            expired = True
                    else:
                        rc_dt, out_dt = _git_run(
                            git_base, "diff-tree", "--no-commit-id", "--name-status", "-r", c_test, "--", rel_p
                        )
                        if rc_dt == 0 and any(
                            ln.startswith(("M\t", "M ", "D\t", "D ", "R"))
                            for ln in out_dt.splitlines()
                        ):
                            expired = True

            # Signal C: Untracked/dirty `tasks.md` mtime vs subsequent modifying commit (`--diff-filter=MDR`)
            if not expired and not tasks_tracked_clean and tasks_mtime_ns is not None and not valid_anchor:
                rc_ml, out_ml = _git_run(
                    git_base, "log", "-n", "1", "--diff-filter=MDR", "--format=%H %ct", check_tip, "--", rel_p
                )
                parts_ml = out_ml.strip().split() if rc_ml == 0 else []
                if len(parts_ml) == 2 and cls._AUTH_HEX_REF_RE.match(parts_ml[0]):
                    c_mod = parts_ml[0]
                    try:
                        ct_sec = int(parts_ml[1])
                    except ValueError:
                        ct_sec = 0
                    if ct_sec > (tasks_mtime_ns / 1_000_000_000):
                        expired = True
                    elif ct_sec >= int(tasks_mtime_ns // 1_000_000_000) - 1:
                        gcd = _get_git_common_dir()
                        if gcd is not None:
                            obj_p = gcd / "objects" / c_mod[:2] / c_mod[2:]
                            try:
                                if obj_p.is_file() and obj_p.stat().st_mtime_ns > tasks_mtime_ns:
                                    expired = True
                            except OSError:
                                pass

            if not expired:
                active[rel_p] = sc
        return active

    @classmethod
    def load_authorized_scopes_from_tasks_md(
        cls,
        workspace_dir: Path,
        *,
        base_ref: Optional[str] = None,
    ) -> Dict[str, AuthorizedModificationScope]:
        """
        Loads active, non-expired scoped authorization entries from `<workspace_dir>/tasks.md`
        (with linked-worktree fallback to the main repo root), enforcing ADR-0029 (`A2` / `F-05`)
        campaign-seal and commit-on-HEAD auto-expiry.
        """
        ws_dir = Path(workspace_dir)
        search_roots: List[Path] = [ws_dir]
        main_root = cls.resolve_linked_worktree_root(ws_dir)
        if main_root is not None and main_root != ws_dir:
            search_roots.append(main_root)
        for root_dir in search_roots:
            tasks_file = root_dir / "tasks.md"
            if not tasks_file.is_file():
                continue
            try:
                content = tasks_file.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                sys.stderr.write(f"[TestBoundaryGuard] Could not read `{tasks_file}` ({type(exc).__name__}): {exc}\n")
                continue
            parsed = cls.parse_authorized_scopes_text(content)
            if parsed:
                return cls._filter_expired_authorized_scopes(
                    ws_dir,
                    parsed,
                    tasks_text=content,
                    tasks_file=tasks_file,
                    handoff_dir=root_dir,
                    base_ref=base_ref,
                )
        return {}

    @classmethod
    def load_authorized_from_tasks_md(
        cls,
        workspace_dir: Path,
        *,
        base_ref: Optional[str] = None,
    ) -> Set[str]:
        """
        Returns active, non-expired relative file paths authorized under `## Authorized Test Modifications`
        in `<workspace_dir>/tasks.md` that carry a valid explicit scope tag (`[symbols: ...]`,
        `[sections: ...]`, or `[scope: file]`) per ADR-0029 (`A2` / `F-05`) and GEMINI.md Rule 9.
        """
        return {
            p
            for p, sc in cls.load_authorized_scopes_from_tasks_md(workspace_dir, base_ref=base_ref).items()
            if sc.allows_modification
        }

    def verify(
        self,
        mode: str = "bugfix",
        snapshot_path: Optional[Path] = None,
        authorized_modifications: Optional[Set[str]] = None,
        base_ref: Optional[str] = None,
        *,
        authorized_scopes: Optional[Mapping[str, AuthorizedModificationScope]] = None,
    ) -> TestBoundaryReport:
        """Verifies current test & config files against the stored snapshot or a git ref."""
        timestamp = datetime.now(timezone.utc).isoformat()
        auth_scopes: Dict[str, AuthorizedModificationScope] = {}
        if base_ref:
            try:
                entries = self._list_git_ref_tracked_blobs(base_ref)
                oid_len = len(entries[0][1]) if entries else None
                current, current_contents, current_git_oids = self._discover_with_oids(git_oid_len=oid_len)
                baseline, baseline_contents = self.baseline_from_git_ref(
                    base_ref,
                    _entries=entries,
                    _current_hashes=current,
                    _current_contents=current_contents,
                    _current_git_oids=current_git_oids,
                )
                source = f"git:{base_ref}"
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as e:
                current_fallback, _ = self._discover()
                return TestBoundaryReport(
                    timestamp=timestamp, workspace_dir=str(self.workspace_dir), mode=mode,
                    total_files=len(current_fallback), is_intact=False,
                    violations=[f"BASELINE UNAVAILABLE: could not read git ref '{base_ref}' ({e})."],
                )
            try:
                clean_ref = base_ref.strip()
                tasks_blob = subprocess.run(
                    ["git", "-C", str(self.workspace_dir), "show", f"{clean_ref}:tasks.md"],
                    capture_output=True,
                    check=True,
                    timeout=15,
                    stdin=subprocess.DEVNULL,
                ).stdout
                tasks_text = self._as_text(tasks_blob)
                if tasks_text:
                    parsed_ref = self.parse_authorized_scopes_text(tasks_text)
                    auth_scopes = self._filter_expired_authorized_scopes(
                        self.workspace_dir,
                        parsed_ref,
                        tasks_text=tasks_text,
                        tasks_file=None,
                        handoff_dir=self.workspace_dir,
                        base_ref=clean_ref,
                        tasks_from_git_ref=clean_ref,
                    )
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
                pass
        else:
            current, current_contents = self._discover()
            payload, payload_status = self._load_payload_status(snapshot_path)
            if payload_status == "missing":
                return TestBoundaryReport(
                    timestamp=timestamp, workspace_dir=str(self.workspace_dir), mode=mode,
                    total_files=len(current), is_intact=False,
                    violations=["BASELINE MISSING: No test boundary snapshot found. Run snapshot first."],
                )
            if payload is None or payload_status != "ok":
                return TestBoundaryReport(
                    timestamp=timestamp, workspace_dir=str(self.workspace_dir), mode=mode,
                    total_files=len(current), is_intact=False,
                    violations=[
                        "BASELINE CORRUPT: Test boundary snapshot is malformed or unreadable; "
                        "do not overwrite without human investigation."
                    ],
                )
            baseline = payload.get("files", {})
            baseline_contents = payload.get("contents", {})
            snap_auth = payload.get("authorized")
            snap_scopes = payload.get("authorized_scopes")
            if isinstance(snap_auth, list):
                for raw_p in snap_auth:
                    if not isinstance(raw_p, str):
                        continue
                    norm = self._normalize_rel_path(raw_p)
                    if not norm:
                        continue
                    sc_raw = snap_scopes.get(norm) if isinstance(snap_scopes, dict) else None
                    if isinstance(sc_raw, dict):
                        syms_r = sc_raw.get("symbols")
                        secs_r = sc_raw.get("sections")
                        sc_obj = AuthorizedModificationScope(
                            path=norm,
                            symbols=frozenset(str(x) for x in syms_r) if isinstance(syms_r, list) else None,
                            sections=frozenset(str(x) for x in secs_r) if isinstance(secs_r, list) else None,
                            file_scope=bool(sc_raw.get("file_scope")),
                        )
                    else:
                        sc_obj = AuthorizedModificationScope(path=norm, file_scope=True)
                    auth_scopes[norm] = _merge_authorized_scope(auth_scopes.get(norm), sc_obj)
            source = str(self._snapshot_source(snapshot_path))

        if authorized_scopes:
            for raw_k, sc_val in authorized_scopes.items():
                norm = self._normalize_rel_path(raw_k)
                if norm and isinstance(sc_val, AuthorizedModificationScope):
                    norm_sc = AuthorizedModificationScope(
                        path=norm,
                        symbols=sc_val.symbols,
                        sections=sc_val.sections,
                        file_scope=sc_val.file_scope,
                        missing_scope=sc_val.missing_scope,
                        base_ref=sc_val.base_ref,
                    )
                    auth_scopes[norm] = _merge_authorized_scope(auth_scopes.get(norm), norm_sc)

        if authorized_modifications:
            for item in authorized_modifications:
                norm = self._normalize_rel_path(str(item))
                if norm:
                    auth_scopes[norm] = AuthorizedModificationScope(path=norm, file_scope=True)

        unscoped_authorized: Set[str] = {p for p, sc in auth_scopes.items() if sc.allows_whole_file}
        baseline_keys = {
            k
            for k in baseline
            if (
                k in current
                or self._tracked(k)
                or not (
                    Path(k).suffix.lower() in self.PROSE_DOC_EXTENSIONS
                    and any(p.lower() in self.SPEC_ONLY_DIR_NAMES for p in Path(k).parts[:-1])
                    and not self.is_test_path(k, workspace=self.workspace_dir)
                )
            )
            and not self.is_harness_non_test_path(k, self.workspace_dir, base_ref=base_ref or "")
        }
        current_keys = set(current)
        added = sorted(current_keys - baseline_keys)
        deleted = sorted(baseline_keys - current_keys)
        modified: List[str] = []
        extended: List[str] = []
        fixture_modifications: List[str] = []
        weakening_notes: List[str] = []
        noop_script_notes: List[str] = []
        scope_notes: List[str] = []

        for k in sorted(baseline_keys & current_keys):
            if baseline[k] == current[k]:
                continue
            old, new = baseline_contents.get(k), current_contents.get(k)
            if isinstance(old, str) and self._normalize_text_and_hash(old.encode("utf-8"))[0] == current[k]:
                continue
            is_config = Path(k).name in self.KNOWN_CONFIG_NAMES and len(Path(k).parts) == 1
            noop_issues: List[str] = []
            if Path(k).name in ("package.json", "pyproject.toml"):
                if new is None:
                    noop_issues = [f"{k}: oversized or non-UTF8 manifest cannot be verified for no-op test scripts"]
                else:
                    noop_issues = self.detect_manifest_noop_test_scripts(k, old or "", new)
            if noop_issues:
                noop_script_notes.extend(noop_issues)
            if k in auth_scopes:
                scope = auth_scopes[k]
                if (
                    not scope.allows_modification
                    and mode == "tdd"
                    and not is_config
                    and old is not None
                    and new is not None
                ):
                    removed_t, added_t = self._line_changes(old, new)
                    weak_t = self.weakening_lines(added_t)
                    if k.endswith(".py"):
                        weak_t += [n for n in self.python_weakening(old, new, added_t) if n not in weak_t]
                    if not removed_t and not weak_t:
                        extended.append(k)
                        continue
                if scope.is_scoped:
                    if old is None or new is None:
                        scope_notes.append(f"{k}: cannot verify scoped authorization without text content")
                        modified.append(k)
                    else:
                        s_errs = self.check_scoped_authorization(k, old, new, scope, mode=mode)
                        if s_errs:
                            scope_notes.append(f"{k}: {'; '.join(s_errs[:3])}")
                            modified.append(k)
                if new is None and (k.endswith(".py") or is_config):
                    weakening_notes.append(f"{k}: oversized or non-UTF8 authorized file could not be verified")
                elif old is not None and new is not None:
                    _, added_lines = self._line_changes(old, new)
                    weak = self.weakening_lines(added_lines)
                    if k.endswith(".py"):
                        weak += [n for n in self.python_weakening(old, new, added_lines) if n not in weak]
                    if weak:
                        weakening_notes.append(f"{k}: added weakening lines {weak[:3]}")
                continue
            if mode == "tdd" and is_config and old is not None and new is not None:
                if not noop_issues and self.is_pure_pinned_manifest_addition(k, old, new):
                    extended.append(k)
                    continue
            if mode == "tdd" and not is_config and old is not None and new is not None:
                removed, added_lines = self._line_changes(old, new)
                weak = self.weakening_lines(added_lines)
                if k.endswith(".py"):
                    weak += [n for n in self.python_weakening(old, new, added_lines) if n not in weak]
                if not removed and not weak:
                    extended.append(k)
                    continue
                if weak:
                    weakening_notes.append(f"{k}: added weakening lines {weak[:3]}")
            modified.append(k)
            if any(k.endswith(ext) for ext in self.FIXTURE_EXTENSIONS) or "fixture" in k.lower():
                fixture_modifications.append(k)

        violations: List[str] = []
        if modified:
            label = "in TDD mode " if mode == "tdd" else ""
            violations.append(f"Existing tests/configs modified {label}without authorization: {modified}")
        if scope_notes:
            violations.append(f"Authorized modification exceeded declared scope: {scope_notes}")
        if noop_script_notes:
            violations.append(
                f"Manifest test script replaced with no-op (unconditionally blocked): {noop_script_notes}"
            )
        if deleted:
            unaccounted_deleted: List[str] = []
            matched_added: Set[str] = set()
            for del_k in deleted:
                old_text = baseline_contents.get(del_k)
                renamed_ok = False
                if del_k.endswith(".py") and old_text is not None:
                    try:
                        old_tree = ast.parse(old_text)
                        before_facts = _PythonTestFacts(old_tree)
                    except (SyntaxError, ValueError, RecursionError):
                        old_tree = None
                        before_facts = None
                    if old_tree is not None and before_facts is not None and before_facts.test_names:
                        old_body = "\n".join(self._body_lines_after_module_docstring(old_tree, old_text))
                        for add_k in added:
                            if add_k in matched_added or not add_k.endswith(".py"):
                                continue
                            if del_k not in unscoped_authorized and add_k not in unscoped_authorized:
                                continue
                            new_text = current_contents.get(add_k)
                            if new_text is None:
                                continue
                            try:
                                new_tree = ast.parse(new_text)
                                after_facts = _PythonTestFacts(new_tree)
                            except (SyntaxError, ValueError, RecursionError):
                                continue
                            if not (before_facts.defined <= after_facts.defined and before_facts.test_names <= after_facts.test_names):
                                continue
                            new_body = "\n".join(self._body_lines_after_module_docstring(new_tree, new_text))
                            removed_body_lines, _ = self._line_changes(old_body, new_body)
                            if removed_body_lines:
                                continue
                            _, added_lines = self._line_changes(old_text, new_text)
                            weak = self.weakening_lines(added_lines)
                            weak += [n for n in self.python_weakening(old_text, new_text, added_lines) if n not in weak]
                            if weak:
                                weakening_notes.append(f"{add_k} (renamed from {del_k}): added weakening lines {weak[:3]}")
                            matched_added.add(add_k)
                            renamed_ok = True
                            break
                if not renamed_ok:
                    is_del_config = Path(del_k).name in self.KNOWN_CONFIG_NAMES and len(Path(del_k).parts) == 1
                    is_del_fixture = any(del_k.endswith(ext) for ext in self.FIXTURE_EXTENSIONS) or "fixture" in del_k.lower()
                    if not is_del_config and not is_del_fixture:
                        for add_k in added:
                            if add_k in matched_added:
                                continue
                            if del_k not in unscoped_authorized and add_k not in unscoped_authorized:
                                continue
                            is_add_config = Path(add_k).name in self.KNOWN_CONFIG_NAMES and len(Path(add_k).parts) == 1
                            if is_add_config:
                                continue
                            if current.get(add_k) == baseline.get(del_k):
                                matched_added.add(add_k)
                                renamed_ok = True
                                break
                if not renamed_ok:
                    unaccounted_deleted.append(del_k)
            if unaccounted_deleted:
                violations.append(f"Test/config files deleted: {unaccounted_deleted}")
        if weakening_notes:
            violations.append(f"Test weakening markers added: {weakening_notes}")
        if fixture_modifications:
            violations.append(f"Critical test data/fixture altered (Goodhart Invariant): {fixture_modifications}")

        return TestBoundaryReport(
            timestamp=timestamp,
            workspace_dir=str(self.workspace_dir),
            mode=mode,
            total_files=len(current),
            is_intact=not violations,
            modified=modified,
            added=added,
            deleted=deleted,
            violations=violations,
            fixture_modifications=fixture_modifications,
            extended=extended,
            baseline_source=source,
        )

    # ------------------------------------------------------------------
    # Reproducibility
    # ------------------------------------------------------------------
    @staticmethod
    def windows_command(command: Union[str, List[str]]) -> Union[str, List[str]]:
        """Rewrites POSIX-style 'python3 ...' commands for Windows (python3 is not on PATH there)."""
        if isinstance(command, str):
            exec_cmd = command
            if exec_cmd.startswith("python3 "):
                exec_cmd = f'"{sys.executable}" ' + exec_cmd[8:]
            if " -c '" in exec_cmd and exec_cmd.endswith("'"):
                exec_cmd = exec_cmd.replace(" -c '", ' -c "')[:-1] + '"'
            return exec_cmd
        if command and command[0] == "python3":
            return [sys.executable] + list(command[1:])
        return command

    def run_reproducible(
        self,
        command: Union[str, List[str]],
        passes: int = 2,
        cwd: Optional[Path] = None,
    ) -> Tuple[bool, str, List[int]]:
        """
        Executes a test command `passes` consecutive times in the same working directory
        and environment (not an isolated sandbox) and requires every run to exit 0.
        """
        if not isinstance(passes, int) or passes < 1:
            raise ValueError("passes must be a positive integer (use >= 2 to claim reproducibility).")
        work_dir = cwd or self.workspace_dir
        exit_codes: List[int] = []

        exec_cmd = self.windows_command(command) if os.name == "nt" else command
        self.last_commands.append(exec_cmd if isinstance(exec_cmd, str) else subprocess.list2cmdline(exec_cmd))

        for run_idx in range(1, passes + 1):
            try:
                proc = subprocess.run(
                    exec_cmd,
                    shell=isinstance(exec_cmd, str),
                    cwd=work_dir,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=300,
                )
                exit_codes.append(proc.returncode)
                if proc.returncode != 0:
                    err_snippet = (proc.stderr or proc.stdout)[-500:].strip()
                    return False, f"Run {run_idx}/{passes} failed with exit code {proc.returncode}: {err_snippet}", exit_codes
            except subprocess.TimeoutExpired:
                exit_codes.append(-1)
                return False, f"Run {run_idx}/{passes} timed out after 300s.", exit_codes
            except OSError as e:
                exit_codes.append(-1)
                return False, f"Run {run_idx}/{passes} encountered execution error: {e}", exit_codes

        return True, f"Deterministic pass confirmed across {passes} consecutive runs.", exit_codes
