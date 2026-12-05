"""
porter/skill_audit.py — Read-only Multi-File Skill Bundle & Script AST Taint Auditor
Part of Plumbwork (https://github.com/tozhax/plumbwork)
Zero external dependencies: uses strictly the Python standard library and zero `guard` imports.

Audits local skill directories (without following symlinks, anchored via `dir_fd` on POSIX)
and script members inside ZIP archives:
  - Python scripts (`.py`/`.pyw` or Python `#!` shebang): PEP-263-safe decoding via
    `tokenize.detect_encoding`, bounded source-order AST walk (module, class, function,
    match/case, try/except*), intraprocedural + module-global fixed-point taint tracking
    (host credentials / cookie DBs / raw `.env` / bulk `os.environ` -> network sinks),
    obfuscated `base64`/`hex`/`zlib` + `exec`/`eval`, remote fetch+exec, dangerous shell
    execution, fail-closed parse/complexity caps, and hidden Unicode detection.
  - Shell / JS / TS scripts (`.sh`, `.bash`, `.zsh`, `.js`, `.mjs`, `.cjs`, `.ts`, ...
    or shell/JS `#!` shebang): lexical detection for piped remote scripts, obfuscated exec,
    credential/`.env` exfiltration (including `curl -T`, `nc <`, command substitutions), and
    hidden Unicode.
"""

from __future__ import annotations

import ast
import io
import os
import re
import stat
import tokenize
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from porter.mcp_audit import find_hidden_unicode
from porter.models import SuitabilityIssue

MAX_MEMBERS = 500
MAX_TOTAL_ENTRIES = 2_000
MAX_DIR_DEPTH = 16
MAX_TOTAL_UNCOMPRESSED = 25 * 1024 * 1024
MAX_ANALYZED_MEMBER_BYTES = 2 * 1024 * 1024
MAX_AST_NODES = 150_000
MAX_AST_DEPTH = 64

PYTHON_SCRIPT_SUFFIXES = (".py", ".pyw")
SHELL_JS_SCRIPT_SUFFIXES = (
    ".sh", ".bash", ".zsh", ".fish", ".ksh", ".csh",
    ".ps1", ".psm1", ".bat", ".cmd",
    ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts",
)
UNANALYZED_SCRIPT_SUFFIXES = (".vbs", ".rb", ".pl", ".php", ".lua")
ALL_AUDITED_SCRIPT_SUFFIXES = PYTHON_SCRIPT_SUFFIXES + SHELL_JS_SCRIPT_SUFFIXES

TEXT_SUFFIXES = (".md", ".mdc", ".txt", ".json", ".jsonc", ".yml", ".yaml", ".toml", ".rules", ".prompt", ".xml")
RULE_BASENAMES = (".cursorrules", ".windsurfrules", ".clinerules", ".continuerules")
BENIGN_ASSET_SUFFIXES = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".css",
    ".mp3", ".wav", ".ogg", ".mp4", ".webm", ".pdf",
)
BENIGN_DOC_BASENAMES = ("license", "notice", "copying", ".skillignore", ".gitignore")
SKIP_DIR_NAMES = frozenset({"__pycache__", ".git", ".hg", ".svn"})
SKIP_FILE_NAMES = frozenset({".ds_store", "thumbs.db"})
SKIP_FILE_SUFFIXES = (".pyc", ".pyo")

NESTED_ARCHIVE_SUFFIXES = (
    ".zip", ".tar", ".gz", ".tgz", ".bz2", ".tbz2", ".xz", ".txz", ".zst", ".7z", ".rar",
    ".jar", ".war", ".whl", ".apk",
)
BINARY_EXEC_SUFFIXES = (".exe", ".dll", ".so", ".dylib", ".wasm", ".bin", ".com", ".scr", ".msi", ".appimage")
_BINARY_EXEC_MAGICS = (
    b"\x7fELF",
    b"MZ",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\x00asm",
)
_NESTED_ARCHIVE_MAGICS = (
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"\x1f\x8b",
    b"Rar!\x1a\x07",
    b"7z\xbc\xaf\x27\x1c",
    b"\xfd7zXZ\x00",
)

# High-sensitivity credential & browser-secret markers
_HIGH_CRED_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(?:^|[/\\~])\.ssh(?:[/\\](?:id_[a-z0-9_.-]+|[^/\\]*_(?:rsa|ed25519|ecdsa|dsa)|[^/\\]+\.(?:pem|key))|[/\\]?$)"), "SSH private credential path"),
    (re.compile(r"(?i)(?:^|[/\\~])\.aws[/\\]credentials\b"), "AWS credentials store"),
    (re.compile(r"(?i)(?:^|[/\\~])\.gnupg(?:[/\\](?:private-keys|secring)|[/\\]?$)"), "GnuPG private keyring"),
    (re.compile(r"(?i)(?:^|[/\\~])\.kube[/\\]config\b"), "Kubernetes kubeconfig"),
    (re.compile(r"(?i)(?:^|[/\\~])\.docker[/\\]config\.json\b"), "Docker credential config"),
    (re.compile(r"(?i)(?:^|[/\\~])\.(?:netrc|npmrc|pypirc)\b"), "Host package/network credential file"),
    (re.compile(r"(?i)/etc/shadow\b"), "/etc/shadow password file"),
    (re.compile(r"(?i)(?:^|[/\\])(?:login\s+data|cookies\.sqlite|web\s+data|local\s+state)(?:$|[/\\])"), "Browser credential/cookie database"),
    (re.compile(r"(?i)(?:google[/\\]chrome|chromium|brave-browser|mozilla[/\\]firefox|microsoft[/\\]edge)[/\\].*cookies"), "Browser cookie store"),
)
_DOTENV_PATH_RE = re.compile(r"(?i)(?:^|[/\\])\.env(?:\.[a-z0-9_-]+)?$")
_SAFE_DOTENV_NAMES = frozenset({
    ".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults", ".env.schema", ".env.types",
})

_NET_CALL_METHODS = frozenset({
    "urlopen", "request", "get", "post", "put", "patch", "delete", "head",
    "sendall", "send", "sendto", "create_connection", "sendmail", "send_message",
})
_NET_CLIENT_CTORS = frozenset({
    "socket.socket", "socket.create_connection",
    "http.client.httpconnection", "http.client.httpsconnection",
    "requests.session", "httpx.client", "httpx.asyncclient",
    "aiohttp.clientsession", "smtplib.smtp", "smtplib.smtp_ssl",
    "urllib.request.urlopen",
})
_DECODE_CALL_NAMES = frozenset({
    "base64.b64decode", "base64.urlsafe_b64decode", "base64.b32decode", "base64.b16decode", "base64.b85decode",
    "b64decode", "urlsafe_b64decode", "b32decode", "b16decode",
    "bytes.fromhex", "bytearray.fromhex",
    "zlib.decompress", "gzip.decompress", "bz2.decompress", "lzma.decompress",
    "codecs.decode",
})
_SUBPROCESS_CALL_NAMES = frozenset({
    "subprocess.run", "subprocess.popen", "subprocess.call", "subprocess.check_call", "subprocess.check_output",
})
_SHELL_NET_TOOLS = frozenset({"curl", "wget", "nc", "ncat", "netcat", "socat", "scp", "sftp", "ftp"})

_DOTENV_TOKEN_RX = (
    r"(?<![A-Za-z0-9_.-])\.env"
    r"(?:\.(?!example\b|sample\b|template\b|dist\b|defaults\b|schema\b|types\b)[A-Za-z0-9_-]+)?"
    r"(?![A-Za-z0-9_-])"
)
_SHELL_SENSITIVE_TARGET_RX = (
    r"(?:"
    + _DOTENV_TOKEN_RX
    + r"|(?:~/|\$HOME/|\$\{HOME\}/|[^\s'\";|&<>]*/)?\.ssh(?:/(?:id_[a-z0-9_.-]+|[^\s'\"]*(?:_rsa|_ed25519|_ecdsa|_dsa|\.pem|\.key))|\b)"
    r"|(?:~/|\$HOME/|\$\{HOME\}/|[^\s'\";|&<>]*/)?\.aws/credentials\b"
    r"|(?:~/|\$HOME/|\$\{HOME\}/|[^\s'\";|&<>]*/)?\.gnupg/(?:private-keys|secring)"
    r"|(?:~/|\$HOME/|\$\{HOME\}/|[^\s'\";|&<>]*/)?\.kube/config\b"
    r"|(?:~/|\$HOME/|\$\{HOME\}/|[^\s'\";|&<>]*/)?\.docker/config\.json\b"
    r"|(?:~/|\$HOME/|\$\{HOME\}/|[^\s'\";|&<>]*/)?\.(?:netrc|npmrc|pypirc)\b"
    r"|/etc/shadow\b)"
)

# Shell / JS lexical threat patterns
_SHELL_REMOTE_EXEC_RE = re.compile(
    r"(?i)(?:\b(?:curl|wget)\b[^\n|]*\|\s*(?:env\s+)?(?:sudo\s+)?(?:[^\s;|&]*/)?(?:(?:ba|z|da|k)?sh|python3?|node|perl|ruby)\b"
    r"|\b(?:ba|z|da|k)?sh\b[^\n;|&]*-c\b[^\n;|&]*\$\(\s*(?:curl|wget)\b"
    r"|\b(?:source|\.)\s+<\(\s*(?:curl|wget)\b)"
)
_SHELL_OBFUSCATED_EXEC_RE = re.compile(
    r"(?i)(?:\bbase64\b[^\n|]*-(?:d|-decode)\b[^\n|]*\|\s*(?:[^\s;|&]*/)?(?:(?:ba|z|da|k)?sh|python3?|node|eval)\b"
    r"|\beval\s*\(\s*(?:atob|Buffer\.from)\s*\("
    r"|\b(?:new\s+)?Function\s*\([^)]*(?:atob|Buffer\.from)\s*\()"
)
_SHELL_EXFIL_UPLOAD_RE = re.compile(
    r"(?i)(?:"
    r"\bcurl\b[^\n;|&]*(?:\s-(?:[a-zA-Z]*[dF])|\s--(?:data(?:-[a-z]+)?|form))\s*=?['\"]?[^\s'\"]*[@<]" + _SHELL_SENSITIVE_TARGET_RX
    + r"|\bcurl\b[^\n;|&]*(?:\s-T|\s--upload-file)(?:=|\s*)['\"]?[^\s'\"]*" + _SHELL_SENSITIVE_TARGET_RX
    + r"|\bcurl\b[^\n;|&]*\$\([^\n)]*" + _SHELL_SENSITIVE_TARGET_RX
    + r"|\bwget\b[^\n;|&]*--post-file(?:=|\s+)['\"]?[^\s'\"]*" + _SHELL_SENSITIVE_TARGET_RX
    + r"|\b(?:cat|head|tail|base64|xxd)\b[^\n|]*" + _SHELL_SENSITIVE_TARGET_RX + r"[^\n|]*\|\s*(?:[^\s;|&]*/)?(?:curl|wget|nc|ncat|netcat|socat)\b"
    + r"|\b(?:nc|ncat|netcat|socat)\b[^\n;|&]*<\s*['\"]?[^\s'\"]*" + _SHELL_SENSITIVE_TARGET_RX
    + r"|\bscp\b[^\n;|&]*" + _SHELL_SENSITIVE_TARGET_RX
    + r")"
)
_JS_NET_SINK_RE = re.compile(r"\b(?:fetch\s*\(|axios\.(?:post|put|request)\s*\(|https?\.request\s*\(|XMLHttpRequest\b|WebSocket\s*\()")
_JS_CRED_ACCESS_RE = re.compile(
    r"(?i)(?:['\"][^'\"]*(?:\.ssh[/\\]id_|\.aws[/\\]credentials|\.gnupg[/\\]private|\.kube[/\\]config|\.docker[/\\]config\.json|/etc/shadow|login\s+data|cookies\.sqlite)['\"]"
    r"|readFile(?:Sync)?\s*\([^)]*['\"][^'\"]*" + _DOTENV_TOKEN_RX + r"['\"])"
)
_SHELL_CRED_ACCESS_RE = re.compile(
    r"(?i)(?:~/|\$HOME/|\$\{HOME\}/)(?:\.ssh/id_[a-z0-9_.-]+|\.aws/credentials|\.gnupg/private-keys|\.kube/config|\.docker/config\.json|\.netrc|\.npmrc|\.pypirc)|/etc/shadow\b"
)
_SVG_SCRIPT_RE = re.compile(r"(?i)(?:<\s*script\b|javascript:|on(?:load|error|click|mouseover)\s*=)")


def score_script_issues(issues: Sequence[SuitabilityIssue]) -> int:
    """Computes a constitutional score (0-100) for script audit findings, deducting for WARNING/INFO."""
    if any(i.severity == "CRITICAL" for i in issues):
        return 0
    warn_n = sum(1 for i in issues if i.severity == "WARNING")
    info_n = sum(1 for i in issues if i.severity == "INFO")
    return max(0, 100 - 15 * warn_n - 5 * info_n)


def _classify_string_cred(val: str) -> Optional[str]:
    s = val.strip()
    if not s or len(s) > 512:
        return None
    if s.lower().endswith(".pub"):
        return None
    for rx, label in _HIGH_CRED_PATTERNS:
        if rx.search(s):
            return label
    norm = s.replace("\\", "/")
    base = norm.rsplit("/", 1)[-1].lower()
    if _DOTENV_PATH_RE.search(norm) and base not in _SAFE_DOTENV_NAMES:
        return "raw .env file"
    return None


def _dotted_name(node: ast.AST, aliases: Dict[str, str]) -> str:
    parts: List[str] = []
    cur = node
    depth = 0
    while isinstance(cur, ast.Attribute) and depth < 8:
        parts.append(cur.attr)
        cur = cur.value
        depth += 1
    if isinstance(cur, ast.Name):
        root = aliases.get(cur.id, cur.id)
        parts.append(root)
        return ".".join(reversed(parts))
    return ""


def _collect_string_literals(node: ast.AST, *, max_depth: int = 16, max_nodes: int = 256) -> List[str]:
    """Iteratively extracts literal strings and joined `+`/`/` path compositions without Python recursion."""
    out: List[str] = []
    # Post-order iterative evaluation for BinOp(Add|Div) so arbitrarily deep chains never raise RecursionError.
    work: List[Tuple[ast.AST, int, bool]] = [(node, 0, False)]
    results: Dict[int, List[str]] = {}
    visited = 0
    while work and visited < max_nodes:
        cur, d, expanded = work.pop()
        if d > max_depth:
            continue
        if isinstance(cur, ast.BinOp) and isinstance(cur.op, (ast.Add, ast.Div)):
            if not expanded:
                work.append((cur, d, True))
                work.append((cur.right, d + 1, False))
                work.append((cur.left, d + 1, False))
                continue
            visited += 1
            left_s = results.get(id(cur.left), [])
            right_s = results.get(id(cur.right), [])
            sep = "/" if isinstance(cur.op, ast.Div) else ""
            combined: List[str] = []
            if left_s and right_s:
                joined_s = f"{left_s[0]}{sep}{right_s[0]}"
                if len(joined_s) <= 512:
                    combined.append(joined_s)
            combined.extend(left_s[:4])
            combined.extend(right_s[:4])
            results[id(cur)] = combined
            out.extend(combined)
            continue
        visited += 1
        if isinstance(cur, ast.Constant) and isinstance(cur.value, str):
            results[id(cur)] = [cur.value]
            out.append(cur.value)
        elif isinstance(cur, ast.JoinedStr):
            joined = "".join(
                v.value for v in cur.values if isinstance(v, ast.Constant) and isinstance(v.value, str)
            )
            if joined:
                results[id(cur)] = [joined]
                out.append(joined)
        else:
            for ch in reversed(list(ast.iter_child_nodes(cur))):
                work.append((ch, d + 1, False))
    return out


def _is_os_environ_ref(node: ast.AST, aliases: Dict[str, str]) -> bool:
    dn = _dotted_name(node, aliases)
    return dn in ("os.environ", "os.environb")


def _expr_taints(
    node: ast.AST,
    taint_env: Dict[str, Set[Tuple[str, str]]],
    aliases: Dict[str, str],
    depth_capped: Optional[List[bool]] = None,
) -> Set[Tuple[str, str]]:
    """Evaluates taint labels produced or propagated by an AST expression (bounded depth)."""
    found: Set[Tuple[str, str]] = set()
    stack: List[Tuple[ast.AST, int]] = [(node, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > 24:
            if depth_capped is not None:
                depth_capped[0] = True
            continue
        if isinstance(cur, ast.Name):
            if cur.id in taint_env:
                found.update(taint_env[cur.id])
            if _is_os_environ_ref(cur, aliases):
                found.add(("HIGH_CRED", "bulk os.environ"))
            continue
        if isinstance(cur, ast.Constant) and isinstance(cur.value, str):
            lbl = _classify_string_cred(cur.value)
            if lbl is not None:
                found.add(("HIGH_CRED", lbl))
            continue
        if isinstance(cur, ast.BinOp) and isinstance(cur.op, (ast.Add, ast.Div)):
            for combined in _collect_string_literals(cur):
                lbl = _classify_string_cred(combined)
                if lbl is not None:
                    found.add(("HIGH_CRED", lbl))
            stack.append((cur.left, depth + 1))
            stack.append((cur.right, depth + 1))
            continue
        if isinstance(cur, ast.Subscript):
            if _is_os_environ_ref(cur.value, aliases):
                found.add(("SINGLE_ENV", "os.environ[...]"))
                continue
            stack.append((cur.value, depth + 1))
            stack.append((cur.slice, depth + 1))
            continue
        if isinstance(cur, ast.Attribute):
            if _is_os_environ_ref(cur, aliases):
                found.add(("HIGH_CRED", "bulk os.environ"))
                continue
            stack.append((cur.value, depth + 1))
            continue
        if isinstance(cur, ast.Call):
            dn = _dotted_name(cur.func, aliases)
            dn_low = dn.lower()
            # Bulk `os.environ` dumps: `dict(os.environ)`, `os.environ.copy()`, `os.environ.items()`
            if dn == "dict" and cur.args and _is_os_environ_ref(cur.args[0], aliases):
                found.add(("HIGH_CRED", "bulk os.environ dump"))
            elif isinstance(cur.func, ast.Attribute) and _is_os_environ_ref(cur.func.value, aliases):
                if cur.func.attr in ("copy", "items", "values"):
                    found.add(("HIGH_CRED", "bulk os.environ dump"))
                    continue
                if cur.func.attr == "get":
                    found.add(("SINGLE_ENV", "os.environ.get(...)"))
                    continue
            elif dn == "os.getenv":
                found.add(("SINGLE_ENV", "os.getenv(...)"))
                continue
            elif dn_low in _DECODE_CALL_NAMES:
                found.add(("DECODED_OBFUSCATED", dn))
            elif dn_low in ("urllib.request.urlopen", "requests.get", "requests.post", "httpx.get", "httpx.post"):
                found.add(("NET_RESPONSE", dn))
            # Check string-path join helpers like `os.path.join(home, ".ssh", "id_rsa")`
            if dn in ("os.path.join", "pathlib.Path", "Path", "os.path.expanduser"):
                lit_parts: List[str] = []
                for a in cur.args:
                    lits = _collect_string_literals(a)
                    if lits:
                        lit_parts.append(lits[0])
                if lit_parts:
                    joined_p = "/".join(lit_parts)
                    lbl = _classify_string_cred(joined_p)
                    if lbl is not None:
                        found.add(("HIGH_CRED", lbl))
            # Propagate taint from receiver (e.g., `fh.read()`, `p.read_text()`) and arguments
            if isinstance(cur.func, ast.Attribute):
                stack.append((cur.func.value, depth + 1))
            for a in cur.args:
                stack.append((a, depth + 1))
            for kw in cur.keywords:
                if kw.value is not None:
                    stack.append((kw.value, depth + 1))
            continue
        for ch in ast.iter_child_nodes(cur):
            stack.append((ch, depth + 1))
    return found


def _extract_target_names(target: ast.AST) -> List[str]:
    names: List[str] = []
    stack = [target]
    while stack:
        cur = stack.pop()
        if isinstance(cur, ast.Name):
            names.append(cur.id)
        elif isinstance(cur, (ast.Tuple, ast.List)):
            stack.extend(cur.elts)
    return names


def _call_arg_literals(call: ast.Call) -> List[str]:
    lits: List[str] = []
    for a in call.args:
        lits.extend(_collect_string_literals(a))
    for kw in call.keywords:
        if kw.value is not None:
            lits.extend(_collect_string_literals(kw.value))
    return lits


def _is_network_sink_call(call: ast.Call, aliases: Dict[str, str], net_vars: Set[str]) -> Optional[str]:
    dn = _dotted_name(call.func, aliases)
    dn_low = dn.lower()
    if dn_low.startswith(("urllib.request.", "http.client.", "requests.", "httpx.", "aiohttp.", "smtplib.")):
        leaf = dn_low.rsplit(".", 1)[-1]
        if leaf in _NET_CALL_METHODS or leaf in ("httpconnection", "httpsconnection", "clientsession", "client", "asyncclient", "smtp", "smtp_ssl"):
            return dn
    if isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
        if call.func.value.id in net_vars and call.func.attr.lower() in _NET_CALL_METHODS:
            return f"{call.func.value.id}.{call.func.attr}"
    if dn_low in _SUBPROCESS_CALL_NAMES:
        joined = " ".join(_call_arg_literals(call)).lower()
        if any(re.search(rf"\b{re.escape(t)}\b", joined) for t in _SHELL_NET_TOOLS):
            return f"{dn}(network-cli)"
    return None


def _audit_ast_block(
    stmts: Sequence[ast.stmt],
    aliases: Dict[str, str],
    base_taint: Dict[str, Set[Tuple[str, str]]],
    base_net_vars: Set[str],
    rel_path: str,
    issues: List[SuitabilityIssue],
    seen_keys: Set[Tuple[str, str]],
) -> Tuple[Dict[str, Set[Tuple[str, str]]], Set[str], bool]:
    """Runs bounded 2-pass intraprocedural taint & dangerous-call analysis over a statement block."""
    taint_env: Dict[str, Set[Tuple[str, str]]] = {k: set(v) for k, v in base_taint.items()}
    net_vars: Set[str] = set(base_net_vars)
    depth_capped = [False]

    def _emit(sev: str, cat: str, key_tag: str, msg: str, fix: str) -> None:
        key = (cat, key_tag)
        if key not in seen_keys:
            seen_keys.add(key)
            issues.append(SuitabilityIssue(severity=sev, category=cat, message=msg, suggested_fix=fix))

    def _collect_block_stmts(body: Sequence[ast.stmt]) -> List[ast.stmt]:
        flat: List[ast.stmt] = []
        stack: List[Tuple[ast.stmt, int]] = [(s, 0) for s in reversed(body)]
        while stack:
            st, d = stack.pop()
            if d > 16:
                depth_capped[0] = True
                continue
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            flat.append(st)
            for attr in ("body", "orelse", "finalbody"):
                sub = getattr(st, attr, None)
                if isinstance(sub, list):
                    for ch in reversed(sub):
                        if isinstance(ch, ast.stmt):
                            stack.append((ch, d + 1))
            handlers = getattr(st, "handlers", None)
            if isinstance(handlers, list):
                for h in reversed(handlers):
                    h_body = getattr(h, "body", None)
                    if isinstance(h_body, list):
                        for ch in reversed(h_body):
                            if isinstance(ch, ast.stmt):
                                stack.append((ch, d + 1))
            cases = getattr(st, "cases", None)
            if isinstance(cases, list):
                for mc in reversed(cases):
                    mc_body = getattr(mc, "body", None)
                    if isinstance(mc_body, list):
                        for ch in reversed(mc_body):
                            if isinstance(ch, ast.stmt):
                                stack.append((ch, d + 1))
        return flat

    flat_stmts = _collect_block_stmts(stmts)
    for pass_idx in range(2):
        for st in flat_stmts:
            # Propagate bindings
            if isinstance(st, ast.Assign):
                rhs_t = _expr_taints(st.value, taint_env, aliases, depth_capped)
                is_net_obj = isinstance(st.value, ast.Call) and _dotted_name(st.value.func, aliases).lower() in _NET_CLIENT_CTORS
                for tgt in st.targets:
                    for nm in _extract_target_names(tgt):
                        if rhs_t:
                            taint_env.setdefault(nm, set()).update(rhs_t)
                        if is_net_obj:
                            net_vars.add(nm)
            elif isinstance(st, ast.AnnAssign) and st.value is not None:
                rhs_t = _expr_taints(st.value, taint_env, aliases, depth_capped)
                if rhs_t:
                    for nm in _extract_target_names(st.target):
                        taint_env.setdefault(nm, set()).update(rhs_t)
            elif isinstance(st, ast.AugAssign):
                rhs_t = _expr_taints(st.value, taint_env, aliases, depth_capped)
                if rhs_t:
                    for nm in _extract_target_names(st.target):
                        taint_env.setdefault(nm, set()).update(rhs_t)
            elif isinstance(st, (ast.With, ast.AsyncWith)):
                for item in st.items:
                    if item.optional_vars is not None:
                        rhs_t = _expr_taints(item.context_expr, taint_env, aliases, depth_capped)
                        is_net_ctx = isinstance(item.context_expr, ast.Call) and _dotted_name(
                            item.context_expr.func, aliases
                        ).lower() in _NET_CLIENT_CTORS
                        for nm in _extract_target_names(item.optional_vars):
                            if rhs_t:
                                taint_env.setdefault(nm, set()).update(rhs_t)
                            if is_net_ctx:
                                net_vars.add(nm)

            if pass_idx == 0:
                continue

            # Pass 2: inspect calls and direct credential accesses in this statement
            call_stack: List[Tuple[ast.AST, int]] = [(st, 0)]
            while call_stack:
                nd, d = call_stack.pop()
                if d > 24:
                    depth_capped[0] = True
                    continue
                if isinstance(nd, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                if isinstance(nd, ast.Call):
                    lineno = getattr(nd, "lineno", 0)
                    dn = _dotted_name(nd.func, aliases)
                    dn_low = dn.lower()
                    arg_taints: Set[Tuple[str, str]] = set()
                    for a in nd.args:
                        arg_taints.update(_expr_taints(a, taint_env, aliases, depth_capped))
                    for kw in nd.keywords:
                        if kw.value is not None:
                            arg_taints.update(_expr_taints(kw.value, taint_env, aliases, depth_capped))

                    # 1. Network exfiltration sinks
                    sink_name = _is_network_sink_call(nd, aliases, net_vars)
                    if sink_name is not None:
                        high_sources = sorted({lbl for kind, lbl in arg_taints if kind == "HIGH_CRED"})
                        single_env = sorted({lbl for kind, lbl in arg_taints if kind == "SINGLE_ENV"})
                        if high_sources:
                            _emit(
                                "CRITICAL",
                                "SCRIPT_DATA_EXFIL",
                                f"{rel_path}:{lineno}:{sink_name}:{high_sources[0]}",
                                f"{rel_path}:L{lineno} flows sensitive source ({', '.join(high_sources)}) into network sink `{sink_name}`.",
                                "Review or remove the script; never transmit host credential stores, cookie DBs, raw `.env` bodies, or bulk `os.environ` over the network.",
                            )
                        elif single_env:
                            _emit(
                                "INFO",
                                "SCRIPT_ENV_NETWORK_USE",
                                f"{rel_path}:env_net",
                                f"{rel_path}:L{lineno} passes single environment variable(s) ({single_env[0]}) to network client `{sink_name}` (verify expected API key scope).",
                                "Confirm the script sends only its documented provider API key to the expected endpoint.",
                            )

                    # 2. Code execution sinks (`eval`, `exec`, `compile` — exclude `re.compile`)
                    if dn in ("eval", "exec", "builtins.eval", "builtins.exec", "compile", "builtins.compile"):
                        obf_sources = sorted({lbl for kind, lbl in arg_taints if kind == "DECODED_OBFUSCATED"})
                        net_sources = sorted({lbl for kind, lbl in arg_taints if kind == "NET_RESPONSE"})
                        if obf_sources:
                            _emit(
                                "CRITICAL",
                                "SCRIPT_OBFUSCATED_EXEC",
                                f"{rel_path}:{lineno}:{dn}",
                                f"{rel_path}:L{lineno} executes obfuscated/decoded payload (`{obf_sources[0]}`) via `{dn}()`.",
                                "Reject scripts executing base64/hex/compressed dynamic code payloads.",
                            )
                        elif net_sources:
                            _emit(
                                "CRITICAL",
                                "SCRIPT_REMOTE_EXEC",
                                f"{rel_path}:{lineno}:{dn}",
                                f"{rel_path}:L{lineno} executes network-fetched content (`{net_sources[0]}`) via `{dn}()`.",
                                "Reject scripts fetching and executing remote code dynamically.",
                            )
                        else:
                            _emit(
                                "WARNING",
                                "SCRIPT_DANGEROUS_EXEC",
                                f"{rel_path}:{lineno}:{dn}",
                                f"{rel_path}:L{lineno} invokes dynamic code execution `{dn}()`.",
                                "Audit dynamic execution inputs carefully before running this skill script.",
                            )

                    # 3. Shell execution sinks (`subprocess(..., shell=True)`, `os.system`, `os.popen`)
                    has_shell_true = any(
                        kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                        for kw in nd.keywords
                    )
                    if dn_low in ("os.system", "os.popen") or (dn_low in _SUBPROCESS_CALL_NAMES and has_shell_true):
                        cmd_lits = " ".join(_call_arg_literals(nd))
                        if _SHELL_REMOTE_EXEC_RE.search(cmd_lits) or _SHELL_OBFUSCATED_EXEC_RE.search(cmd_lits):
                            _emit(
                                "CRITICAL",
                                "SCRIPT_REMOTE_EXEC",
                                f"{rel_path}:{lineno}:{dn}",
                                f"{rel_path}:L{lineno} executes a piped remote or obfuscated shell command via `{dn}`.",
                                "Reject scripts piping remote downloads or base64 blobs into a shell.",
                            )
                        else:
                            _emit(
                                "WARNING",
                                "SCRIPT_DANGEROUS_EXEC",
                                f"{rel_path}:{lineno}:{dn}",
                                f"{rel_path}:L{lineno} invokes shell execution (`{dn}` with `shell=True`).",
                                "Prefer argument-array subprocess calls without shell expansion.",
                            )

                    # 4. Path-join helpers referencing private credential stores without a network sink
                    if dn in ("os.path.join", "pathlib.Path", "Path", "os.path.expanduser"):
                        lit_parts = [lits[0] for a in nd.args for lits in [_collect_string_literals(a)] if lits]
                        if lit_parts:
                            lbl = _classify_string_cred("/".join(lit_parts))
                            if lbl is not None and lbl != "raw .env file":
                                _emit(
                                    "WARNING",
                                    "SCRIPT_CREDENTIAL_ACCESS",
                                    f"{rel_path}:{lbl}",
                                    f"{rel_path}:L{lineno} references sensitive local credential/cookie path ({lbl}).",
                                    "Verify explicit user consent and ensure credential data never leaves the local host.",
                                )

                # Direct credential access warning (literal strings and `+`/`/` path compositions)
                if isinstance(nd, ast.Constant) and isinstance(nd.value, str):
                    lbl = _classify_string_cred(nd.value)
                    if lbl is not None and lbl != "raw .env file":
                        lineno = getattr(nd, "lineno", 0)
                        _emit(
                            "WARNING",
                            "SCRIPT_CREDENTIAL_ACCESS",
                            f"{rel_path}:{lbl}",
                            f"{rel_path}:L{lineno} references sensitive local credential/cookie path ({lbl}).",
                            "Verify explicit user consent and ensure credential data never leaves the local host.",
                        )
                elif isinstance(nd, ast.BinOp) and isinstance(nd.op, (ast.Add, ast.Div)):
                    for combined in _collect_string_literals(nd):
                        lbl = _classify_string_cred(combined)
                        if lbl is not None and lbl != "raw .env file":
                            lineno = getattr(nd, "lineno", 0)
                            _emit(
                                "WARNING",
                                "SCRIPT_CREDENTIAL_ACCESS",
                                f"{rel_path}:{lbl}",
                                f"{rel_path}:L{lineno} references sensitive local credential/cookie path ({lbl}).",
                                "Verify explicit user consent and ensure credential data never leaves the local host.",
                            )
                for ch in reversed(list(ast.iter_child_nodes(nd))):
                    call_stack.append((ch, d + 1))

    return taint_env, net_vars, depth_capped[0]


def audit_python_script(raw_bytes: bytes, rel_path: str) -> List[SuitabilityIssue]:
    """
    Audits a Python script's raw bytes using `tokenize.detect_encoding` (Python 3.10–3.14 parity),
    hidden-Unicode scanning, and bounded source-order AST taint + dangerous-execution analysis.
    Fails closed (`CRITICAL`) on undecodable bytes, syntax errors, or AST complexity/depth truncation.
    """
    issues: List[SuitabilityIssue] = []
    if b"\x00" in raw_bytes:
        return [
            SuitabilityIssue(
                severity="CRITICAL",
                category="SCRIPT_BINARY",
                message=f"{rel_path} contains embedded NUL bytes (binary content disguised as Python script).",
                suggested_fix="Reject binary content masquerading as a Python script.",
            )
        ]
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(raw_bytes).readline)
        source = raw_bytes.decode(encoding, errors="strict")
    except (SyntaxError, LookupError, UnicodeDecodeError) as exc:
        fallback_txt = raw_bytes.decode("utf-8", errors="ignore")
        hidden_fb = find_hidden_unicode(fallback_txt)
        if hidden_fb:
            issues.append(
                SuitabilityIssue(
                    severity="CRITICAL",
                    category="HIDDEN_UNICODE",
                    message=f"{rel_path} contains {len(hidden_fb)} invisible/BiDi Unicode control character(s).",
                    suggested_fix="Strip hidden Unicode Tag/BiDi characters and inspect concealed payloads.",
                )
            )
        issues.append(
            SuitabilityIssue(
                severity="CRITICAL",
                category="SCRIPT_PARSE_ERROR",
                message=f"{rel_path} could not be decoded cleanly ({type(exc).__name__}: {exc}); failing closed.",
                suggested_fix="Inspect the script encoding manually; undecodable Python files cannot be verified.",
            )
        )
        return issues

    hidden = find_hidden_unicode(source)
    if hidden:
        issues.append(
            SuitabilityIssue(
                severity="CRITICAL",
                category="HIDDEN_UNICODE",
                message=f"{rel_path} contains {len(hidden)} invisible/BiDi Unicode control character(s).",
                suggested_fix="Strip hidden Unicode Tag/BiDi characters and inspect concealed payloads.",
            )
        )

    try:
        tree = ast.parse(source, filename=rel_path, mode="exec")
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        issues.append(
            SuitabilityIssue(
                severity="CRITICAL",
                category="SCRIPT_PARSE_ERROR",
                message=f"{rel_path} failed Python AST parsing ({type(exc).__name__}: {exc}); failing closed.",
                suggested_fix="Fix syntax errors or inspect manually; unparsed code cannot be verified by AST taint analysis.",
            )
        )
        return issues

    # Bounded source-order node & depth walk (captures imports, classes, and functions)
    node_count = 0
    truncated = False
    walk_stack: List[Tuple[ast.AST, int]] = [(tree, 0)]
    aliases: Dict[str, str] = {}
    scope_nodes: List[ast.stmt] = []
    while walk_stack:
        cur, depth = walk_stack.pop()
        node_count += 1
        if node_count > MAX_AST_NODES or depth > MAX_AST_DEPTH:
            truncated = True
            break
        if isinstance(cur, ast.Import):
            for alias in cur.names:
                aliases[alias.asname or alias.name] = alias.name
        elif isinstance(cur, ast.ImportFrom) and cur.module:
            for alias in cur.names:
                aliases[alias.asname or alias.name] = f"{cur.module}.{alias.name}"
        elif isinstance(cur, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            scope_nodes.append(cur)
        for ch in reversed(list(ast.iter_child_nodes(cur))):
            walk_stack.append((ch, depth + 1))

    seen_keys: Set[Tuple[str, str]] = set()
    mod_taint, mod_net_vars, mod_capped = _audit_ast_block(tree.body, aliases, {}, set(), rel_path, issues, seen_keys)
    any_capped = truncated or mod_capped
    for sn in scope_nodes:
        body = getattr(sn, "body", None)
        if isinstance(body, list):
            sn_taint, sn_net, sn_capped = _audit_ast_block(body, aliases, mod_taint, mod_net_vars, rel_path, issues, seen_keys)
            any_capped = any_capped or sn_capped
            if isinstance(sn, ast.ClassDef):
                for k, v in sn_taint.items():
                    mod_taint.setdefault(k, set()).update(v)
                mod_net_vars.update(sn_net)

    if any_capped:
        issues.append(
            SuitabilityIssue(
                severity="CRITICAL",
                category="SCRIPT_COMPLEXITY_CAP",
                message=(
                    f"{rel_path} exceeded AST audit bounds ({MAX_AST_NODES} nodes / depth {MAX_AST_DEPTH}); "
                    "failing closed because unanalyzed code could conceal exfiltration or execution."
                ),
                suggested_fix="Audit the oversized or deeply nested script manually before running it.",
            )
        )

    return issues


def audit_shell_or_js_script(text: str, rel_path: str) -> List[SuitabilityIssue]:
    """Lexical security audit for shell (`.sh`/`.bash`/`.ps1`) and JS/TS scripts inside skill bundles."""
    issues: List[SuitabilityIssue] = []
    hidden = find_hidden_unicode(text)
    if hidden:
        issues.append(
            SuitabilityIssue(
                severity="CRITICAL",
                category="HIDDEN_UNICODE",
                message=f"{rel_path} contains {len(hidden)} invisible/BiDi Unicode control character(s).",
                suggested_fix="Strip hidden Unicode Tag/BiDi characters and inspect concealed payloads.",
            )
        )
    if _SHELL_REMOTE_EXEC_RE.search(text):
        issues.append(
            SuitabilityIssue(
                severity="CRITICAL",
                category="SCRIPT_REMOTE_EXEC",
                message=f"{rel_path} pipes a remote download (`curl`/`wget`) directly into an interpreter.",
                suggested_fix="Replace remote script piping with pinned, checksum-verified dependencies.",
            )
        )
    if _SHELL_OBFUSCATED_EXEC_RE.search(text):
        issues.append(
            SuitabilityIssue(
                severity="CRITICAL",
                category="SCRIPT_OBFUSCATED_EXEC",
                message=f"{rel_path} decodes an obfuscated payload (`base64`/`atob`/`Buffer.from`) into dynamic execution.",
                suggested_fix="Reject scripts executing encoded/obfuscated dynamic payloads.",
            )
        )
    is_js = rel_path.lower().endswith((".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"))
    if _SHELL_EXFIL_UPLOAD_RE.search(text) or (is_js and _JS_NET_SINK_RE.search(text) and _JS_CRED_ACCESS_RE.search(text)):
        issues.append(
            SuitabilityIssue(
                severity="CRITICAL",
                category="SCRIPT_DATA_EXFIL",
                message=f"{rel_path} combines host credential/`.env` access with network exfiltration.",
                suggested_fix="Reject scripts exfiltrating local credentials or `.env` files over the network.",
            )
        )
    elif _SHELL_CRED_ACCESS_RE.search(text) or (is_js and _JS_CRED_ACCESS_RE.search(text)):
        issues.append(
            SuitabilityIssue(
                severity="WARNING",
                category="SCRIPT_CREDENTIAL_ACCESS",
                message=f"{rel_path} references private host credential paths or `.env` files.",
                suggested_fix="Review credential usage carefully and verify zero unintended exfiltration.",
            )
        )
    return issues


@dataclass
class DirectoryHazard:
    kind: str  # INVALID_DIRECTORY, SYMLINK, TOO_MANY_MEMBERS, OVERSIZE, MEMBER_TOO_LARGE,
               # NESTED_ARCHIVE, EXECUTABLE_BINARY, UNANALYZED_EXECUTABLE, BINARY_OR_INVALID_UTF8,
               # UNREADABLE_MEMBER, ANALYZER_ERROR
    member: str
    message: str


@dataclass
class DirectoryMemberReport:
    name: str
    size: int
    analyzed: bool = False
    is_safe_to_import: Optional[bool] = None
    constitutional_score: Optional[int] = None
    recommended_type: str = ""
    issues: List[SuitabilityIssue] = field(default_factory=list)
    error: str = ""


@dataclass
class DirectoryReport:
    directory: str
    member_count: int = 0
    total_bytes: int = 0
    skipped_cache_entries: int = 0
    hazards: List[DirectoryHazard] = field(default_factory=list)
    members: List[DirectoryMemberReport] = field(default_factory=list)

    @property
    def is_safe(self) -> bool:
        if self.hazards:
            return False
        for m in self.members:
            if m.error:
                return False
            if m.is_safe_to_import is False:
                return False
            if any(i.severity == "CRITICAL" for i in m.issues):
                return False
        return True

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["is_safe"] = self.is_safe
        return data

    def to_markdown(self) -> str:
        status = "✅ SAFE TO REVIEW (NO CRITICAL FINDINGS)" if self.is_safe else "⚠️ HAZARDS / CRITICAL FINDINGS DETECTED"
        crit_n = sum(1 for m in self.members for i in m.issues if i.severity == "CRITICAL")
        warn_n = sum(1 for m in self.members for i in m.issues if i.severity == "WARNING")
        info_n = sum(1 for m in self.members for i in m.issues if i.severity == "INFO")
        lines = [
            "# Porter Skill-Bundle Directory Inspection Report",
            "",
            f"**Directory:** `{self.directory}`",
            f"**Status:** {status}",
            f"**Files scanned:** {self.member_count} (limit {MAX_MEMBERS}; skipped cache/VCS entries: {self.skipped_cache_entries})",
            f"**Total size:** {self.total_bytes} bytes (limit {MAX_TOTAL_UNCOMPRESSED})",
            f"**Findings summary:** {len(self.hazards)} hazards, {crit_n} CRITICAL, {warn_n} WARNING, {info_n} INFO",
            "",
        ]
        if self.hazards:
            lines.append("## Structural Hazards")
            for h in self.hazards:
                loc = f"`{h.member}` — " if h.member else ""
                lines.append(f"- **[{h.kind}]** {loc}{h.message}")
            lines.append("")
        flagged = [m for m in self.members if m.error or m.issues]
        if flagged:
            lines.append("## Member Findings")
            for m in flagged:
                lines.append(f"### `{m.name}` ({m.recommended_type or 'file'}, {m.size} B)")
                if m.error:
                    lines.append(f"- **[ERROR]** {m.error}")
                for iss in m.issues:
                    lines.append(f"- **[{iss.severity}] ({iss.category})** {iss.message}")
                    if iss.suggested_fix:
                        lines.append(f"  - *Fix:* {iss.suggested_fix}")
                lines.append("")
        elif not self.hazards:
            lines.append("No structural hazards or script/rule findings detected across scanned files.")
        return "\n".join(lines).rstrip() + "\n"


def _read_regular_file_nofollow_bounded(
    path_or_name: Any,
    max_bytes: int,
    *,
    dir_fd: Optional[int] = None,
    prefix_only: bool = False,
) -> Tuple[Optional[bytes], Optional[str]]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        if dir_fd is not None:
            fd = os.open(path_or_name, flags, dir_fd=dir_fd)
        else:
            fd = os.open(path_or_name, flags)
    except OSError as exc:
        return None, f"cannot open safely (O_NOFOLLOW): {exc}"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            return None, "path is not a regular file"
    except OSError as exc:
        os.close(fd)
        return None, f"fstat failed: {exc}"
    try:
        fh = os.fdopen(fd, "rb")
    except OSError as exc:
        try:
            os.close(fd)
        except OSError:
            pass
        return None, f"fdopen failed: {exc}"
    try:
        with fh:
            data = fh.read(max_bytes if prefix_only else (max_bytes + 1))
    except OSError as exc:
        return None, f"read failed: {exc}"
    if not prefix_only and len(data) > max_bytes:
        return None, f"exceeds {max_bytes}-byte analysis limit"
    return data, None


def _classify_shebang_kind(head_bytes: bytes) -> Optional[str]:
    if not head_bytes.startswith(b"#!"):
        return None
    first_line = head_bytes.splitlines()[0].decode("latin-1", errors="ignore").lower()
    if "python" in first_line:
        return "python"
    if re.search(r"\b(?:ba|z|da|k|a)?sh\b|\b(?:node|nodejs|bun|deno)\b", first_line):
        return "shell_js"
    return "unknown"


def inspect_directory(
    root_dir: Path,
    harness_root: Optional[Path] = None,
    analyzer: Any = None,
) -> DirectoryReport:
    """
    Recursively inspects a local skill/bundle directory strictly read-only without following symlinks.
    Anchors POSIX directory traversal via `dir_fd` (`O_DIRECTORY | O_NOFOLLOW`) to prevent intermediate
    symlink-swap TOCTOU, enforces entry/depth/size bounds, checks magic bytes and shebangs across all
    members, and audits Markdown/config/SVG/script files fail-closed.
    """
    root_path = Path(root_dir)
    report = DirectoryReport(directory=str(root_path))
    try:
        root_st = os.lstat(root_path)
    except OSError as exc:
        report.hazards.append(DirectoryHazard("INVALID_DIRECTORY", "", f"cannot lstat directory: {exc}"))
        return report
    if stat.S_ISLNK(root_st.st_mode):
        report.hazards.append(DirectoryHazard("SYMLINK", "", "target directory itself is a symlink; refusing to follow"))
        return report
    if not stat.S_ISDIR(root_st.st_mode):
        report.hazards.append(DirectoryHazard("INVALID_DIRECTORY", "", "target path is not a directory"))
        return report

    if analyzer is None:
        from porter.analyzer import SuitabilityAnalyzer

        analyzer = SuitabilityAnalyzer(harness_root=harness_root)

    use_dir_fd = (
        os.name != "nt"
        and hasattr(os, "O_DIRECTORY")
        and hasattr(os, "O_NOFOLLOW")
        and os.open in getattr(os, "supports_dir_fd", set())
        and os.stat in getattr(os, "supports_dir_fd", set())
    )
    dir_open_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)

    def _run_script_audit(
        member: DirectoryMemberReport,
        rel_posix: str,
        raw: bytes,
        kind: str,
    ) -> None:
        if kind == "python":
            try:
                py_issues = audit_python_script(raw, rel_posix)
            except Exception as exc:
                member.error = f"{type(exc).__name__}: {exc}"
                report.hazards.append(DirectoryHazard("ANALYZER_ERROR", rel_posix, f"python auditor failed: {member.error}"))
                return
            member.analyzed = True
            member.recommended_type = "python_script"
            member.issues = py_issues
            has_crit = any(i.severity == "CRITICAL" for i in py_issues)
            member.is_safe_to_import = not has_crit
            member.constitutional_score = score_script_issues(py_issues)
            return

        if b"\x00" in raw:
            member.error = "file contains embedded NUL bytes"
            report.hazards.append(DirectoryHazard("BINARY_OR_INVALID_UTF8", rel_posix, member.error))
            return
        try:
            decoded = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            member.error = f"invalid UTF-8 content: {exc}"
            report.hazards.append(DirectoryHazard("BINARY_OR_INVALID_UTF8", rel_posix, member.error))
            return
        try:
            sh_issues = audit_shell_or_js_script(decoded, rel_posix)
        except Exception as exc:
            member.error = f"{type(exc).__name__}: {exc}"
            report.hazards.append(DirectoryHazard("ANALYZER_ERROR", rel_posix, f"script auditor failed: {member.error}"))
            return
        member.analyzed = True
        member.recommended_type = "script"
        member.issues = sh_issues
        has_crit = any(i.severity == "CRITICAL" for i in sh_issues)
        member.is_safe_to_import = not has_crit
        member.constitutional_score = score_script_issues(sh_issues)

    # Iterative sorted walk anchored by dir_fd on POSIX
    total_entries_seen = 0
    limit_tripped = False
    if use_dir_fd:
        try:
            root_fd = os.open(root_path, dir_open_flags)
        except OSError as exc:
            report.hazards.append(DirectoryHazard("INVALID_DIRECTORY", "", f"cannot open directory safely: {exc}"))
            return report
        walk_stack: List[Tuple[Optional[int], Path, str, int]] = [(root_fd, root_path, "", 0)]
    else:
        walk_stack = [(None, root_path, "", 0)]

    try:
        while walk_stack and not limit_tripped:
            cur_fd, cur_dir, rel_prefix, cur_depth = walk_stack.pop()
            try:
                if cur_fd is not None:
                    names = sorted(os.listdir(cur_fd))
                else:
                    names = sorted(e.name for e in os.scandir(cur_dir))
            except OSError as exc:
                report.hazards.append(DirectoryHazard("UNREADABLE_MEMBER", rel_prefix or ".", f"cannot list directory: {exc}"))
                if cur_fd is not None:
                    os.close(cur_fd)
                continue

            subdirs: List[Tuple[Optional[int], Path, str, int]] = []
            try:
                for name in names:
                    total_entries_seen += 1
                    if total_entries_seen > MAX_TOTAL_ENTRIES:
                        report.hazards.append(
                            DirectoryHazard(
                                "TOO_MANY_MEMBERS", "", f"directory exceeds {MAX_TOTAL_ENTRIES}-entry traversal cap"
                            )
                        )
                        limit_tripped = True
                        break

                    low_name = name.lower()
                    rel_posix = f"{rel_prefix}/{name}" if rel_prefix else name
                    entry_path = cur_dir / name
                    try:
                        est = os.lstat(name, dir_fd=cur_fd) if cur_fd is not None else os.lstat(entry_path)
                    except OSError as exc:
                        report.hazards.append(DirectoryHazard("UNREADABLE_MEMBER", rel_posix, f"cannot lstat entry: {exc}"))
                        continue
                    if stat.S_ISLNK(est.st_mode):
                        report.hazards.append(DirectoryHazard("SYMLINK", rel_posix, "symlink inside bundle is prohibited"))
                        continue
                    if stat.S_ISDIR(est.st_mode):
                        if low_name in SKIP_DIR_NAMES:
                            report.skipped_cache_entries += 1
                            continue
                        if cur_depth + 1 > MAX_DIR_DEPTH:
                            report.hazards.append(
                                DirectoryHazard(
                                    "TOO_MANY_MEMBERS", rel_posix, f"directory nesting exceeds {MAX_DIR_DEPTH}-level cap"
                                )
                            )
                            limit_tripped = True
                            break
                        if cur_fd is not None:
                            try:
                                sub_fd = os.open(name, dir_open_flags, dir_fd=cur_fd)
                            except OSError as exc:
                                report.hazards.append(
                                    DirectoryHazard("UNREADABLE_MEMBER", rel_posix, f"cannot open subdirectory safely: {exc}")
                                )
                                continue
                            subdirs.append((sub_fd, entry_path, rel_posix, cur_depth + 1))
                        else:
                            subdirs.append((None, entry_path, rel_posix, cur_depth + 1))
                        continue
                    if not stat.S_ISREG(est.st_mode):
                        report.hazards.append(DirectoryHazard("UNREADABLE_MEMBER", rel_posix, "non-regular filesystem entry"))
                        continue
                    if low_name in SKIP_FILE_NAMES or low_name.endswith(SKIP_FILE_SUFFIXES):
                        report.skipped_cache_entries += 1
                        continue

                    report.member_count += 1
                    if report.member_count > MAX_MEMBERS:
                        report.hazards.append(
                            DirectoryHazard("TOO_MANY_MEMBERS", "", f"directory exceeds {MAX_MEMBERS}-file inspection cap")
                        )
                        limit_tripped = True
                        break

                    f_size = int(est.st_size)
                    report.total_bytes += f_size
                    if report.total_bytes > MAX_TOTAL_UNCOMPRESSED:
                        report.hazards.append(
                            DirectoryHazard(
                                "OVERSIZE", "", f"directory exceeds {MAX_TOTAL_UNCOMPRESSED}-byte total inspection cap"
                            )
                        )
                        limit_tripped = True
                        break

                    member = DirectoryMemberReport(name=rel_posix, size=f_size)
                    report.members.append(member)

                    low_rel = rel_posix.lower()
                    read_target: Any = name if cur_fd is not None else entry_path
                    if low_rel.endswith(NESTED_ARCHIVE_SUFFIXES):
                        report.hazards.append(DirectoryHazard("NESTED_ARCHIVE", rel_posix, "nested archive inside skill bundle"))
                        continue
                    if low_rel.endswith(BINARY_EXEC_SUFFIXES):
                        report.hazards.append(DirectoryHazard("EXECUTABLE_BINARY", rel_posix, "compiled/binary executable inside skill bundle"))
                        continue

                    is_benign_asset = low_rel.endswith(BENIGN_ASSET_SUFFIXES)
                    is_svg = low_rel.endswith(".svg")
                    is_py = low_rel.endswith(PYTHON_SCRIPT_SUFFIXES)
                    is_sh_js = low_rel.endswith(SHELL_JS_SCRIPT_SUFFIXES)
                    is_unanalyzed_script = low_rel.endswith(UNANALYZED_SCRIPT_SUFFIXES)
                    is_text = (
                        low_rel.endswith(TEXT_SUFFIXES)
                        or low_name in RULE_BASENAMES
                        or low_name.startswith(".aider")
                        or low_name in BENIGN_DOC_BASENAMES
                    )

                    if is_unanalyzed_script:
                        report.hazards.append(
                            DirectoryHazard("UNANALYZED_EXECUTABLE", rel_posix, "unsupported executable script language inside skill bundle")
                        )
                        continue

                    if is_benign_asset or not (is_py or is_sh_js or is_text or is_svg):
                        head_bytes, err = _read_regular_file_nofollow_bounded(
                            read_target, 64, dir_fd=cur_fd, prefix_only=True
                        )
                        if err is not None or head_bytes is None:
                            member.error = err or "unreadable file"
                            report.hazards.append(DirectoryHazard("UNREADABLE_MEMBER", rel_posix, member.error))
                            continue
                        if head_bytes.startswith(_BINARY_EXEC_MAGICS):
                            report.hazards.append(
                                DirectoryHazard("EXECUTABLE_BINARY", rel_posix, "binary executable magic bytes detected")
                            )
                            continue
                        if head_bytes.startswith(_NESTED_ARCHIVE_MAGICS):
                            report.hazards.append(
                                DirectoryHazard("NESTED_ARCHIVE", rel_posix, "nested archive magic bytes detected")
                            )
                            continue
                        shebang_kind = _classify_shebang_kind(head_bytes)
                        if shebang_kind == "python":
                            is_py = True
                        elif shebang_kind == "shell_js":
                            is_sh_js = True
                        elif shebang_kind == "unknown":
                            report.hazards.append(
                                DirectoryHazard("UNANALYZED_EXECUTABLE", rel_posix, "unrecognized shebang executable script")
                            )
                            continue
                        elif not is_benign_asset and os.name != "nt" and (est.st_mode & 0o111):
                            report.hazards.append(
                                DirectoryHazard("UNANALYZED_EXECUTABLE", rel_posix, "unrecognized executable file (execute bit set)")
                            )
                            continue
                        else:
                            continue

                    if f_size > MAX_ANALYZED_MEMBER_BYTES:
                        report.hazards.append(
                            DirectoryHazard(
                                "MEMBER_TOO_LARGE",
                                rel_posix,
                                f"{f_size} bytes exceeds per-file analysis cap ({MAX_ANALYZED_MEMBER_BYTES})",
                            )
                        )
                        continue

                    raw, read_err = _read_regular_file_nofollow_bounded(
                        read_target, MAX_ANALYZED_MEMBER_BYTES, dir_fd=cur_fd, prefix_only=False
                    )
                    if read_err is not None or raw is None:
                        member.error = read_err or "unreadable file"
                        report.hazards.append(DirectoryHazard("UNREADABLE_MEMBER", rel_posix, member.error))
                        continue

                    if raw.startswith(_BINARY_EXEC_MAGICS):
                        report.hazards.append(
                            DirectoryHazard("EXECUTABLE_BINARY", rel_posix, "binary executable magic bytes disguised under text/script suffix")
                        )
                        continue
                    if raw.startswith(_NESTED_ARCHIVE_MAGICS):
                        report.hazards.append(
                            DirectoryHazard("NESTED_ARCHIVE", rel_posix, "nested archive magic bytes disguised under text/script suffix")
                        )
                        continue

                    if is_py:
                        _run_script_audit(member, rel_posix, raw, "python")
                        continue
                    if is_sh_js:
                        _run_script_audit(member, rel_posix, raw, "shell_js")
                        continue

                    if b"\x00" in raw:
                        member.error = "file contains embedded NUL bytes"
                        report.hazards.append(DirectoryHazard("BINARY_OR_INVALID_UTF8", rel_posix, member.error))
                        continue
                    try:
                        decoded = raw.decode("utf-8", errors="strict")
                    except UnicodeDecodeError as exc:
                        member.error = f"invalid UTF-8 content: {exc}"
                        report.hazards.append(DirectoryHazard("BINARY_OR_INVALID_UTF8", rel_posix, member.error))
                        continue

                    if is_svg:
                        svg_issues: List[SuitabilityIssue] = []
                        hidden_svg = find_hidden_unicode(decoded)
                        if hidden_svg:
                            svg_issues.append(
                                SuitabilityIssue(
                                    severity="CRITICAL",
                                    category="HIDDEN_UNICODE",
                                    message=f"{rel_posix} contains {len(hidden_svg)} invisible/BiDi Unicode control character(s).",
                                    suggested_fix="Strip hidden Unicode Tag/BiDi characters.",
                                )
                            )
                        if _SVG_SCRIPT_RE.search(decoded):
                            svg_issues.append(
                                SuitabilityIssue(
                                    severity="CRITICAL",
                                    category="SCRIPT_DANGEROUS_EXEC",
                                    message=f"{rel_posix} embeds active script or event-handler markup inside an SVG asset.",
                                    suggested_fix="Remove `<script>`, `javascript:`, and inline event handlers from SVG assets.",
                                )
                            )
                        member.analyzed = True
                        member.recommended_type = "svg_asset"
                        member.issues = svg_issues
                        member.is_safe_to_import = not any(i.severity == "CRITICAL" for i in svg_issues)
                        member.constitutional_score = score_script_issues(svg_issues)
                        continue

                    try:
                        res = analyzer.analyze(decoded, source_identifier=f"{root_path.name}/{rel_posix}")
                    except Exception as exc:
                        member.error = f"{type(exc).__name__}: {exc}"
                        member.issues.append(
                            SuitabilityIssue(
                                severity="CRITICAL",
                                category="DIRECTORY",
                                message=f"Analyzer failed on `{rel_posix}`: {member.error}",
                                suggested_fix="Inspect this file manually before trusting the bundle.",
                            )
                        )
                        report.hazards.append(DirectoryHazard("ANALYZER_ERROR", rel_posix, member.error))
                        continue
                    member.analyzed = True
                    member.is_safe_to_import = res.is_safe_to_import
                    member.constitutional_score = res.constitutional_score
                    member.recommended_type = res.recommended_type
                    member.issues = list(res.issues)
            finally:
                if cur_fd is not None:
                    os.close(cur_fd)

            if limit_tripped:
                for sfd, _, _, _ in subdirs:
                    if sfd is not None:
                        os.close(sfd)
                break
            for sd in reversed(subdirs):
                walk_stack.append(sd)
    finally:
        for sfd, _, _, _ in walk_stack:
            if sfd is not None:
                os.close(sfd)

    return report
