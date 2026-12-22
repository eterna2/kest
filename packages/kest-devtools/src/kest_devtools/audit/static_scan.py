from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from kest_devtools.audit.policy_check import (
    _is_cedar_source,
    compile_manifest_policy_pair,
    parse_cedar_rules,
)
from kest_devtools.keygen import DevtoolsUsageError
from kest_devtools.verify import decode_jws_claims_unverified, read_text_file

_RUFF_AUDIT_CONFIG = """target-version = "py311"

[lint]
select = ["BLE001", "S110", "TID251"]

[lint.flake8-tidy-imports.banned-api]
"urllib".msg = "Bypassing KestAsyncTransport via urllib is forbidden"
"urllib.request".msg = "Bypassing KestAsyncTransport via urllib.request is forbidden"
"urllib3".msg = "Bypassing KestAsyncTransport via urllib3 is forbidden"
"http.client".msg = "Bypassing KestAsyncTransport via http.client is forbidden"
"requests".msg = "Bypassing KestAsyncTransport via requests is forbidden"
"aiohttp".msg = "Bypassing KestAsyncTransport via aiohttp is forbidden"
"httpcore".msg = "Direct httpcore transport bypassing KestAsyncTransport is forbidden"
"websockets".msg = "Raw websockets transport bypassing KestAsyncTransport is forbidden"
"smtplib".msg = "Raw smtplib egress bypassing KestAsyncTransport is forbidden"
"ftplib".msg = "Raw ftplib egress bypassing KestAsyncTransport is forbidden"
"socket".msg = "Raw socket egress bypassing KestAsyncTransport is forbidden"
"asyncio.open_connection".msg = "Raw asyncio network connection bypassing KestAsyncTransport is forbidden"
"asyncio.open_unix_connection".msg = "Raw asyncio unix connection bypassing KestAsyncTransport is forbidden"
"subprocess".msg = "Unwrapped subprocess execution is forbidden"
"asyncio.create_subprocess_exec".msg = "Unwrapped asyncio subprocess execution is forbidden"
"asyncio.create_subprocess_shell".msg = "Unwrapped asyncio subprocess shell is forbidden"
"_winapi".msg = "Raw _winapi process execution is forbidden"
"os.system".msg = "Unwrapped os.system execution is forbidden"
"os.popen".msg = "Unwrapped os.popen execution is forbidden"
"os.posix_spawn".msg = "Unwrapped os.posix_spawn execution is forbidden"
"os.posix_spawnp".msg = "Unwrapped os.posix_spawnp execution is forbidden"
"os.execl".msg = "Unwrapped os.execl execution is forbidden"
"os.execle".msg = "Unwrapped os.execle execution is forbidden"
"os.execlp".msg = "Unwrapped os.execlp execution is forbidden"
"os.execlpe".msg = "Unwrapped os.execlpe execution is forbidden"
"os.execv".msg = "Unwrapped os.execv execution is forbidden"
"os.execve".msg = "Unwrapped os.execve execution is forbidden"
"os.execvp".msg = "Unwrapped os.execvp execution is forbidden"
"os.execvpe".msg = "Unwrapped os.execvpe execution is forbidden"
"os.spawnl".msg = "Unwrapped os.spawnl execution is forbidden"
"os.spawnle".msg = "Unwrapped os.spawnle execution is forbidden"
"os.spawnlp".msg = "Unwrapped os.spawnlp execution is forbidden"
"os.spawnlpe".msg = "Unwrapped os.spawnlpe execution is forbidden"
"os.spawnv".msg = "Unwrapped os.spawnv execution is forbidden"
"os.spawnve".msg = "Unwrapped os.spawnve execution is forbidden"
"os.spawnvp".msg = "Unwrapped os.spawnvp execution is forbidden"
"os.spawnvpe".msg = "Unwrapped os.spawnvpe execution is forbidden"
"pty.spawn".msg = "Unwrapped pty.spawn execution is forbidden"
"httpx.AsyncClient".msg = "Use create_kest_async_client instead of raw httpx.AsyncClient"
"httpx.AsyncHTTPTransport".msg = "Use create_kest_async_client instead of raw httpx.AsyncHTTPTransport"
"httpx.Client".msg = "Raw sync httpx.Client bypassing KestAsyncTransport is forbidden"
"httpx.HTTPTransport".msg = "Raw sync httpx.HTTPTransport bypassing KestAsyncTransport is forbidden"
"httpx.get".msg = "Top-level httpx.get bypasses KestAsyncTransport"
"httpx.post".msg = "Top-level httpx.post bypasses KestAsyncTransport"
"httpx.put".msg = "Top-level httpx.put bypasses KestAsyncTransport"
"httpx.delete".msg = "Top-level httpx.delete bypasses KestAsyncTransport"
"httpx.patch".msg = "Top-level httpx.patch bypasses KestAsyncTransport"
"httpx.head".msg = "Top-level httpx.head bypasses KestAsyncTransport"
"httpx.options".msg = "Top-level httpx.options bypasses KestAsyncTransport"
"httpx.request".msg = "Top-level httpx.request bypasses KestAsyncTransport"
"httpx.stream".msg = "Top-level httpx.stream bypasses KestAsyncTransport"
"importlib.import_module".msg = "Dynamic import_module cannot bypass static egress checks"
"kest_runtime._internal_io".msg = "Private _internal_io scope is reserved for kest_runtime"
"kest_runtime.permit".msg = "Direct access to kest_runtime.permit internals is forbidden"
"kest_runtime.permit._ACTIVE_PERMIT".msg = "Forging _ACTIVE_PERMIT is forbidden"
"kest_runtime.permit.ExecutionPermit".msg = "Direct ExecutionPermit instantiation is forbidden"
"kest_runtime.permit.active_permit_scope".msg = "Direct active_permit_scope manipulation is forbidden"
"""


# ---------------------------------------------------------------------------
# Cedar Boolean Expression Analyzer for unguarded permit checks
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _ExprNode:
    kind: str  # "or" | "and" | "not" | "atom" | "invalid"
    left: _ExprNode | None = None
    right: _ExprNode | None = None
    atom: str = ""


def _tokenize_cedar_expr(expr: str) -> list[str]:
    tokens: list[str] = []
    idx = 0
    n = len(expr)
    while idx < n:
        ch = expr[idx]
        if ch.isspace():
            idx += 1
            continue
        if expr.startswith(("&&", "||", "==", "!=", ">=", "<="), idx):
            tokens.append(expr[idx : idx + 2])
            idx += 2
            continue
        if ch in ("(", ")", "!", "&", "|"):
            tokens.append(ch)
            idx += 1
            continue
        if ch == '"':
            end = idx + 1
            while end < n:
                if expr[end] == "\\":
                    end += 2
                    continue
                if expr[end] == '"':
                    end += 1
                    break
                end += 1
            tokens.append(expr[idx:end])
            idx = end
            continue
        start = idx
        while (
            idx < n and not expr[idx].isspace() and expr[idx] not in ("(", ")", "!", "&", "|", '"')
        ):
            if expr.startswith(("==", "!=", ">=", "<="), idx):
                break
            idx += 1
        if idx == start:
            tokens.append(expr[idx])
            idx += 1
        else:
            tokens.append(expr[start:idx])
    return tokens


class _ExprParser:
    def __init__(self, tokens: list[str]) -> None:
        self._toks = tokens
        self._pos = 0

    def peek(self) -> str | None:
        return self._toks[self._pos] if self._pos < len(self._toks) else None

    def consume(self) -> str:
        t = self._toks[self._pos]
        self._pos += 1
        return t

    def parse(self) -> _ExprNode | None:
        if not self._toks:
            return None
        node = self._parse_or()
        if node.kind == "invalid" or self._pos != len(self._toks):
            return None
        return node

    def _parse_or(self) -> _ExprNode:
        node = self._parse_and()
        while self.peek() == "||":
            self.consume()
            rhs = self._parse_and()
            if node.kind == "invalid" or rhs.kind == "invalid":
                node = _ExprNode("invalid")
            else:
                node = _ExprNode("or", left=node, right=rhs)
        return node

    def _parse_and(self) -> _ExprNode:
        node = self._parse_not()
        while self.peek() == "&&":
            self.consume()
            rhs = self._parse_not()
            if node.kind == "invalid" or rhs.kind == "invalid":
                node = _ExprNode("invalid")
            else:
                node = _ExprNode("and", left=node, right=rhs)
        return node

    def _parse_not(self) -> _ExprNode:
        if self.peek() == "!":
            self.consume()
            inner = self._parse_not()
            if inner.kind == "invalid":
                return _ExprNode("invalid")
            return _ExprNode("not", left=inner)
        return self._parse_primary()

    def _parse_primary(self) -> _ExprNode:
        if self.peek() == "(":
            self.consume()
            inner = self._parse_or()
            if self.peek() != ")":
                return _ExprNode("invalid")
            self.consume()
            # Reject trailing non-boolean operators such as `(expr) == false` or `in`/`if`
            if self.peek() not in (None, "&&", "||", ")"):
                return _ExprNode("invalid")
            return inner
        parts: list[str] = []
        depth = 0
        while (tok := self.peek()) is not None:
            if depth == 0 and tok in ("&&", "||", ")"):
                break
            self.consume()
            if tok == "(":
                depth += 1
            elif tok == ")":
                if depth == 0:
                    return _ExprNode("invalid")
                depth -= 1
            parts.append(tok)
        if not parts or depth != 0:
            return _ExprNode("invalid")
        if any(p in ("if", "then", "else") for p in parts):
            return _ExprNode("invalid")
        return _ExprNode("atom", atom=" ".join(parts))


def _strip_outer_or_branches(node: _ExprNode) -> list[_ExprNode]:
    if node.kind == "or" and node.left is not None and node.right is not None:
        return _strip_outer_or_branches(node.left) + _strip_outer_or_branches(node.right)
    return [node]


def _conjuncts_of(node: _ExprNode) -> list[_ExprNode]:
    if node.kind == "and" and node.left is not None and node.right is not None:
        return _conjuncts_of(node.left) + _conjuncts_of(node.right)
    return [node]


def _norm_atom(text: str) -> str:
    return re.sub(r"\s+", "", text)


def _branch_is_safe_handoff(branch: _ExprNode) -> bool:
    if branch.kind == "invalid":
        return False
    for c in _conjuncts_of(branch):
        if c.kind == "invalid":
            return False
        if c.kind == "atom" and _norm_atom(c.atom) == "context.remaining_depth>0":
            return True
    return False


def _branch_is_safe_toolcall(branch: _ExprNode, header_norm: str) -> bool:
    if branch.kind == "invalid":
        return False
    has_untainted = False
    has_no_egress = False
    has_no_mutation = False
    has_approval = False
    has_pinned_tool = 'resource == Kest::Tool::"' in header_norm

    for c in _conjuncts_of(branch):
        if c.kind == "invalid":
            return False
        if c.kind == "not" and c.left is not None and c.left.kind == "atom":
            if _norm_atom(c.left.atom) == 'context.session.taints.contains("untrusted_input")':
                has_untainted = True
        elif c.kind == "atom":
            norm = _norm_atom(c.atom)
            if norm == 'resource.egress_class=="none"':
                has_no_egress = True
            elif norm == 'resource.mutation_class=="none"':
                has_no_mutation = True
            elif norm in ("context.has_valid_approval==true", "context.has_valid_approval"):
                has_approval = True
            elif norm.startswith('resource==Kest::Tool::"'):
                has_pinned_tool = True

    if has_untainted:
        return True
    if has_no_egress and has_no_mutation:
        return True
    return bool(has_approval and (has_no_egress or has_pinned_tool))


def _check_unguarded_permits(policy_text: str) -> list[str]:
    unguarded: list[str] = []
    for rule in parse_cedar_rules(policy_text):
        if rule.effect != "permit":
            continue
        if "*" in rule.header_norm or "*" in rule.cond_norm:
            unguarded.append(rule.rule_id)
            continue
        # Conservatively reject `unless`-only permits (`unless { false }`) or empty conditions
        if rule.cond_kind != "when" or not rule.cond_norm:
            unguarded.append(rule.rule_id)
            continue

        expr_ast = _ExprParser(_tokenize_cedar_expr(rule.cond_norm)).parse()
        if expr_ast is None:
            unguarded.append(rule.rule_id)
            continue

        branches = _strip_outer_or_branches(expr_ast)
        if 'action == Kest::Action::"HandoffOut"' in rule.header_norm:
            if not all(_branch_is_safe_handoff(b) for b in branches):
                unguarded.append(rule.rule_id)
        elif 'action == Kest::Action::"ToolCall"' in rule.header_norm:
            if not all(_branch_is_safe_toolcall(b, rule.header_norm) for b in branches):
                unguarded.append(rule.rule_id)
        else:
            unguarded.append(rule.rule_id)
    return sorted(set(unguarded))


# ---------------------------------------------------------------------------
# Python AST & Ruff Integration Audit
# ---------------------------------------------------------------------------


def _is_test_py(path: Path, root: Path) -> bool:
    rel = path.relative_to(root)
    if any(part in ("__pycache__", ".venv") for part in rel.parts):
        return True
    if rel.parts and rel.parts[0] in ("tests", "test"):
        return True
    return rel.name.startswith("test_") or rel.name.endswith("_test.py")


def _attr_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _attr_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return None


def _resolve_symbol(name: str, aliases: dict[str, str], shadowed: set[str]) -> str:
    root_name = name.split(".", 1)[0]
    if root_name in shadowed:
        return name
    if name in aliases:
        return aliases[name]
    parts = name.split(".", 1)
    if len(parts) == 2 and parts[0] in aliases:
        return f"{aliases[parts[0]]}.{parts[1]}"
    return name


def _collect_import_aliases(
    tree: ast.Module,
) -> tuple[dict[str, str], dict[str, tuple[str, str]], dict[str, str], set[str]]:
    """Collect import origins, imported modules, and locally shadowed symbols."""
    aliases: dict[str, str] = {}
    from_sources: dict[str, tuple[str, str]] = {}
    import_modules: dict[str, str] = {}
    shadowed: set[str] = set()

    def _visit_def_or_assign(node: ast.AST) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name in aliases or node.name in import_modules:
                shadowed.add(node.name)
            return
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and (t.id in aliases or t.id in import_modules):
                    shadowed.add(t.id)
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and (node.target.id in aliases or node.target.id in import_modules)
        ):
            shadowed.add(node.target.id)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                import_modules[local] = alias.name
                if alias.asname:
                    aliases[local] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                aliases[local] = f"{node.module}.{alias.name}"
                from_sources[local] = (node.module, alias.name)

    for stmt in tree.body:
        for inner in ast.walk(stmt):
            if not isinstance(inner, (ast.Import, ast.ImportFrom)):
                _visit_def_or_assign(inner)

    return aliases, from_sources, import_modules, shadowed


def _resolve_exception_type(
    exc_node: ast.AST | None,
    aliases: dict[str, str],
    shadowed: set[str],
    exc_aliases: dict[str, str],
) -> str | None:
    if exc_node is None:
        return "BaseException"
    raw = _attr_name(exc_node)
    if raw is None:
        return None
    if raw in exc_aliases:
        return exc_aliases[raw]
    return _resolve_symbol(raw, aliases, shadowed)


def _is_kest_denied_type(
    exc_node: ast.AST | None,
    aliases: dict[str, str],
    shadowed: set[str],
    exc_aliases: dict[str, str],
) -> bool:
    if exc_node is None:
        return True
    if isinstance(exc_node, ast.Tuple):
        return any(_is_kest_denied_type(e, aliases, shadowed, exc_aliases) for e in exc_node.elts)
    resolved = _resolve_exception_type(exc_node, aliases, shadowed, exc_aliases)
    if resolved is None:
        return False
    leaf = resolved.rsplit(".", 1)[-1]
    if leaf in ("KestDeniedError", "Exception", "BaseException"):
        return True
    return resolved in (
        "kest_runtime.KestDeniedError",
        "kest_runtime.errors.KestDeniedError",
    )


def _contains_exit_jump(stmts: list[ast.stmt]) -> bool:
    """Return True if Return/Break/Continue appears in this control-flow body (excluding inner defs)."""
    for stmt in stmts:
        if isinstance(stmt, (ast.Return, ast.Break, ast.Continue)):
            return True
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        for child in ast.iter_child_nodes(stmt):
            if isinstance(child, ast.stmt) and _contains_exit_jump([child]):
                return True
    return False


def _stmt_always_raises(stmt: ast.stmt) -> bool:
    if isinstance(stmt, ast.Raise):
        return True
    if isinstance(stmt, ast.If):
        if isinstance(stmt.test, ast.Constant) and not stmt.test.value:
            return False
        if not stmt.orelse:
            return False
        return _block_always_raises(stmt.body) and _block_always_raises(stmt.orelse)
    if isinstance(stmt, (ast.Try, ast.TryStar)):
        if _contains_exit_jump(stmt.finalbody):
            return False
        if stmt.handlers:
            return (
                all(_block_always_raises(h.body) for h in stmt.handlers)
                and _block_always_raises(stmt.body)
            ) or _block_always_raises(stmt.finalbody)
        return _block_always_raises(stmt.body) or _block_always_raises(stmt.finalbody)
    return False


def _block_always_raises(stmts: list[ast.stmt]) -> bool:
    for stmt in stmts:
        if isinstance(stmt, (ast.Return, ast.Break, ast.Continue)):
            return False
        if _stmt_always_raises(stmt):
            return True
        if _contains_exit_jump([stmt]):
            return False
    return False


def _check_wildcards(value: Any, path_label: str, findings: list[str]) -> None:
    if isinstance(value, str):
        # Allow legitimate RFC 6901 JSON Pointer array segments (`/*/`) and JSON Schema regex patterns
        if path_label.endswith((".zone_mode.pointer", ".pattern")):
            return
        if "*" in value:
            findings.append(f"{path_label}: wildcard '{value}' forbidden")
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _check_wildcards(item, f"{path_label}[{idx}]", findings)
    elif isinstance(value, dict):
        for k, v in value.items():
            if "*" in str(k):
                findings.append(f"{path_label}.{k}: wildcard key forbidden")
            _check_wildcards(v, f"{path_label}.{k}", findings)


def _load_raw_manifest_and_policy(
    manifest_path: Path, policy_path: Path
) -> tuple[dict[str, Any], str]:
    raw_manifest = read_text_file(manifest_path, "manifest").strip()
    raw_policy = read_text_file(policy_path, "policy").strip()
    if manifest_path.suffix == ".jws" or (
        raw_manifest.count(".") == 2 and not raw_manifest.lstrip().startswith("{")
    ):
        claims = decode_jws_claims_unverified(raw_manifest)
        if claims is None:
            raise DevtoolsUsageError(f"Invalid manifest JWS at {manifest_path}")
        manifest_dict = claims
    else:
        try:
            loaded = json.loads(raw_manifest)
        except json.JSONDecodeError as exc:
            raise DevtoolsUsageError(f"Invalid manifest JSON at {manifest_path}: {exc}") from exc
        if not isinstance(loaded, dict):
            raise DevtoolsUsageError(f"Manifest at {manifest_path} must be a JSON object")
        manifest_dict = loaded

    if policy_path.suffix == ".jws" or (
        raw_policy.count(".") == 2 and not _is_cedar_source(raw_policy)
    ):
        p_claims = decode_jws_claims_unverified(raw_policy)
        if p_claims is None:
            raise DevtoolsUsageError(f"Invalid policy JWS at {policy_path}")
        cedar_text = str(p_claims.get("cedar_policies", ""))
    else:
        cedar_text = raw_policy

    return manifest_dict, cedar_text


def _run_ruff_static(py_files: list[Path], cwd: Path) -> list[dict[str, Any]]:
    if not py_files:
        return []
    with tempfile.NamedTemporaryFile("w", suffix=".toml", encoding="utf-8", delete=False) as tf:
        tf.write(_RUFF_AUDIT_CONFIG)
        cfg_path = Path(tf.name)
    try:
        proc = subprocess.run(  # noqa: S603 - invokes trusted sys.executable -m ruff with fixed args
            [
                sys.executable,
                "-m",
                "ruff",
                "check",
                "--no-cache",
                "--config",
                str(cfg_path),
                "--output-format",
                "json",
                *[str(p) for p in py_files],
            ],
            capture_output=True,
            text=True,
            check=False,
            cwd=str(cwd),
        )
    finally:
        cfg_path.unlink(missing_ok=True)

    if proc.returncode not in (0, 1):
        raise DevtoolsUsageError(f"Ruff static audit failed: {proc.stderr or proc.stdout}")
    if not proc.stdout.strip():
        return []
    try:
        raw_items = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise DevtoolsUsageError(f"Invalid ruff JSON output: {exc}") from exc
    out: list[dict[str, Any]] = []
    for item in raw_items:
        loc = item.get("location", {})
        out.append(
            {
                "code": str(item.get("code", "RUFF")),
                "file": str(item.get("filename", "")),
                "line": int(loc.get("row", 1)),
                "message": str(item.get("message", "")),
            }
        )
    return out


def _call_arg(call: ast.Call, pos: int, names: tuple[str, ...]) -> ast.AST | None:
    if len(call.args) > pos:
        return call.args[pos]
    for kw in call.keywords:
        if kw.arg in names:
            return kw.value
    return None


def _function_guarded_top_level(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    expected_tool_id: str,
    local_guard_defs: set[str],
) -> bool:
    """Return True if the function executes cleanly inside a single `.guard(sess, tool_id, ...)`."""
    if not fn.body:
        return False
    stmts = fn.body
    if (
        stmts
        and isinstance(stmts[0], ast.Expr)
        and isinstance(stmts[0].value, ast.Constant)
        and isinstance(stmts[0].value.value, str)
    ):
        stmts = stmts[1:]
    if len(stmts) != 1 or not isinstance(stmts[0], (ast.With, ast.AsyncWith)):
        return False
    if len(stmts[0].items) != 1:
        return False
    ctx_expr = stmts[0].items[0].context_expr
    if not isinstance(ctx_expr, ast.Call):
        return False
    if not isinstance(ctx_expr.func, ast.Attribute) or ctx_expr.func.attr != "guard":
        return False
    if not isinstance(ctx_expr.func.value, (ast.Name, ast.Attribute)):
        return False
    recv_name = _attr_name(ctx_expr.func.value)
    if recv_name is None or recv_name.split(".", 1)[0] in local_guard_defs:
        return False
    # Require explicit string-literal tool_id strictly matching handler tool_id
    tid_node = _call_arg(ctx_expr, 1, ("tool_id",))
    if not isinstance(tid_node, ast.Constant) or not isinstance(tid_node.value, str):
        return False
    return tid_node.value == expected_tool_id


def _module_suffix_matches(module_path: str, py_path: Path) -> bool:
    mod_parts = tuple(module_path.split("."))
    stem_parts = py_path.with_suffix("").parts
    return len(stem_parts) >= len(mod_parts) and stem_parts[-len(mod_parts) :] == mod_parts


def _is_const_bool(expr: ast.expr, expected: bool) -> bool:
    return isinstance(expr, ast.Constant) and expr.value is expected


def _is_kest_wrap_fastmcp(resolved: str) -> bool:
    return resolved in (
        "kest_runtime.adapters.mcp_v2.wrap_fastmcp_server",
        "kest_runtime.wrap_fastmcp_server",
    )


def _is_kest_tool_node(resolved: str) -> bool:
    return resolved in (
        "kest_runtime.adapters.langgraph.KestToolNode",
        "kest_runtime.KestToolNode",
    )


def _is_mcp_server_ctor(resolved: str) -> bool:
    return resolved in (
        "mcp.server.fastmcp.FastMCP",
        "mcp.server.mcpserver.MCPServer",
        "fastmcp.FastMCP",
    )


def _is_raw_tool_node(resolved: str) -> bool:
    return resolved in (
        "langgraph.prebuilt.ToolNode",
        "langgraph.prebuilt.tool_node.ToolNode",
    )


def _is_langchain_tool_decorator(resolved: str) -> bool:
    return resolved in (
        "langchain_core.tools.tool",
        "langchain.tools.tool",
        "langchain.agents.tool",
        "langgraph.prebuilt.tool",
    )


def _scan_python_ast(
    py_files: list[Path],
    target_dir: Path,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    inventory_tools: list[dict[str, Any]] = []
    fail_open_ast: list[dict[str, Any]] = []
    ast_findings: list[dict[str, Any]] = []

    parsed: list[
        tuple[
            Path, ast.Module, dict[str, str], dict[str, tuple[str, str]], dict[str, str], set[str]
        ]
    ] = []
    wrapped_servers_by_scope: set[tuple[Path, int, str]] = set()
    wrapped_local_nodes_by_scope: set[tuple[Path, int, str]] = set()
    wrapped_cross_file_targets: set[tuple[Path, str]] = set()
    discovered_cross_file_tools: set[tuple[Path, str]] = set()

    # Pass 1: Collect reachable calls, bindings, exception aliases, and cross-file tool registrations
    local_exc_aliases_by_file: dict[Path, dict[str, str]] = {}
    local_guard_defs_by_file: dict[Path, set[str]] = {}
    mcp_servers_by_file: dict[Path, dict[tuple[int, str], int]] = {}
    local_fn_map_by_file: dict[Path, dict[str, ast.FunctionDef | ast.AsyncFunctionDef]] = {}

    for py_path in py_files:
        try:
            src = py_path.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=str(py_path))
        except (OSError, SyntaxError) as exc:
            raise DevtoolsUsageError(f"Failed parsing {py_path}: {exc}") from exc
        aliases, from_sources, import_modules, shadowed = _collect_import_aliases(tree)
        parsed.append((py_path, tree, aliases, from_sources, import_modules, shadowed))

        exc_aliases: dict[str, str] = {}
        local_guard_defs: set[str] = set()
        mcp_servers: dict[tuple[int, str], int] = {}
        fn_map: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}

        def _visit_stmts(
            stmts: list[ast.stmt],
            scope_line: int,
            *,
            p_path: Path = py_path,
            p_aliases: dict[str, str] = aliases,
            p_sources: dict[str, tuple[str, str]] = from_sources,
            p_shadowed: set[str] = shadowed,
            p_exc: dict[str, str] = exc_aliases,
            p_guards: set[str] = local_guard_defs,
            p_srvs: dict[tuple[int, str], int] = mcp_servers,
            p_fns: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = fn_map,
        ) -> None:
            def _inspect_value(expr: ast.AST | None, lineno: int) -> None:
                if expr is None:
                    return
                for sub in ast.walk(expr):
                    if not isinstance(sub, ast.Call):
                        continue
                    raw_c = _attr_name(sub.func)
                    if raw_c is None:
                        continue
                    if raw_c == "__import__":
                        ast_findings.append(
                            {
                                "code": "KEST_DYNAMIC_IMPORT",
                                "file": str(p_path),
                                "line": lineno,
                                "message": "Dynamic __import__() cannot bypass static egress checks",
                            }
                        )
                    elif raw_c.rsplit(".", 1)[-1] in (
                        "create_datagram_endpoint",
                        "sock_connect",
                        "sock_sendto",
                    ):
                        ast_findings.append(
                            {
                                "code": "KEST_UNWRAPPED_DISPATCHER",
                                "file": str(p_path),
                                "line": sub.lineno,
                                "message": f"Raw asyncio socket method '{raw_c}' bypasses KestAsyncTransport",
                            }
                        )
                    res_c = _resolve_symbol(raw_c, p_aliases, p_shadowed)
                    if _is_kest_wrap_fastmcp(res_c):
                        srv_arg = _call_arg(sub, 0, ("server",))
                        srv_name = _attr_name(srv_arg) if srv_arg is not None else None
                        if srv_name is not None:
                            target_scope = (
                                scope_line
                                if (scope_line, srv_name) in p_srvs
                                else (0 if (0, srv_name) in p_srvs else scope_line)
                            )
                            wrapped_servers_by_scope.add((p_path, target_scope, srv_name))
                    elif _is_kest_tool_node(res_c):
                        tools_arg = _call_arg(sub, 1, ("tools",))
                        if isinstance(tools_arg, (ast.List, ast.Tuple, ast.Set)):
                            for el in tools_arg.elts:
                                if isinstance(el, ast.Name):
                                    wrapped_local_nodes_by_scope.add((p_path, scope_line, el.id))
                                    wrapped_local_nodes_by_scope.add((p_path, 0, el.id))
                                    if el.id in p_sources:
                                        mod_path, orig_sym = p_sources[el.id]
                                        for cand_py in py_files:
                                            if _module_suffix_matches(mod_path, cand_py):
                                                wrapped_cross_file_targets.add((cand_py, orig_sym))
                    elif _is_raw_tool_node(res_c):
                        ast_findings.append(
                            {
                                "code": "KEST_UNWRAPPED_DISPATCHER",
                                "file": str(p_path),
                                "line": sub.lineno,
                                "message": "Raw LangGraph ToolNode must be replaced by KestToolNode",
                            }
                        )
                        tools_arg = _call_arg(sub, 0, ("tools",))
                        if isinstance(tools_arg, (ast.List, ast.Tuple, ast.Set)):
                            for el in tools_arg.elts:
                                if isinstance(el, ast.Name) and el.id in p_sources:
                                    mod_path, orig_sym = p_sources[el.id]
                                    for cand_py in py_files:
                                        if _module_suffix_matches(mod_path, cand_py):
                                            discovered_cross_file_tools.add((cand_py, orig_sym))

            def _maybe_record_assign(
                target: ast.AST,
                val: ast.AST | None,
                lineno: int,
            ) -> None:
                t_name = _attr_name(target)
                if isinstance(val, ast.Call):
                    raw_c = _attr_name(val.func)
                    if raw_c is not None:
                        res_c = _resolve_symbol(raw_c, p_aliases, p_shadowed)
                        if _is_mcp_server_ctor(res_c) and t_name is not None:
                            p_srvs[(scope_line, t_name)] = lineno
                        elif raw_c.split(".", 1)[0] in p_guards and t_name is not None:
                            p_guards.add(t_name.split(".", 1)[0])
                elif (
                    isinstance(val, (ast.Name, ast.Attribute))
                    and t_name is not None
                    and t_name.isidentifier()
                ):
                    r_val = _resolve_exception_type(val, p_aliases, p_shadowed, p_exc)
                    if r_val is not None:
                        p_exc[t_name] = r_val

            for stmt in stmts:
                if isinstance(stmt, ast.Assign):
                    _inspect_value(stmt.value, stmt.lineno)
                    for t in stmt.targets:
                        _maybe_record_assign(t, stmt.value, stmt.lineno)
                elif isinstance(stmt, ast.AnnAssign):
                    _inspect_value(stmt.value, stmt.lineno)
                    _maybe_record_assign(stmt.target, stmt.value, stmt.lineno)
                elif isinstance(stmt, (ast.Expr, ast.Return)):
                    _inspect_value(stmt.value, stmt.lineno)
                elif isinstance(stmt, ast.If):
                    _inspect_value(stmt.test, stmt.lineno)
                    if _is_const_bool(stmt.test, False):
                        _visit_stmts(stmt.orelse, scope_line)
                    elif _is_const_bool(stmt.test, True):
                        _visit_stmts(stmt.body, scope_line)
                    else:
                        _visit_stmts(stmt.body, scope_line)
                        _visit_stmts(stmt.orelse, scope_line)
                elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                    for item in stmt.items:
                        _inspect_value(item.context_expr, stmt.lineno)
                        if isinstance(item.context_expr, ast.Call):
                            c_raw = _attr_name(item.context_expr.func)
                            if c_raw is not None:
                                c_res = _resolve_symbol(c_raw, p_aliases, p_shadowed)
                                if c_res == "contextlib.suppress" and (
                                    not item.context_expr.args
                                    or any(
                                        _is_kest_denied_type(arg, p_aliases, p_shadowed, p_exc)
                                        for arg in item.context_expr.args
                                    )
                                ):
                                    fail_open_ast.append(
                                        {
                                            "code": "KEST_FAIL_OPEN_EXCEPT",
                                            "file": str(p_path),
                                            "line": stmt.lineno,
                                            "message": "contextlib.suppress hides KestDeniedError or Exception",
                                        }
                                    )
                    _visit_stmts(stmt.body, scope_line)
                elif isinstance(stmt, (ast.Try, ast.TryStar)):
                    _visit_stmts(stmt.body, scope_line)
                    for h in stmt.handlers:
                        if _is_kest_denied_type(
                            h.type, p_aliases, p_shadowed, p_exc
                        ) and not _block_always_raises(h.body):
                            fail_open_ast.append(
                                {
                                    "code": "KEST_FAIL_OPEN_EXCEPT",
                                    "file": str(p_path),
                                    "line": h.lineno,
                                    "message": "Exception handler swallows KestDeniedError or Exception without guaranteed re-raise",
                                }
                            )
                        _visit_stmts(h.body, scope_line)
                    _visit_stmts(stmt.orelse, scope_line)
                    _visit_stmts(stmt.finalbody, scope_line)
                elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                    _visit_stmts(stmt.body, scope_line)
                    _visit_stmts(stmt.orelse, scope_line)
                elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if scope_line == 0:
                        p_fns[stmt.name] = stmt
                    _visit_stmts(stmt.body, stmt.lineno)
                elif isinstance(stmt, ast.ClassDef):
                    for fn_node in stmt.body:
                        if (
                            isinstance(fn_node, (ast.FunctionDef, ast.AsyncFunctionDef))
                            and fn_node.name == "guard"
                        ):
                            p_guards.add(stmt.name)
                    _visit_stmts(stmt.body, stmt.lineno)

        _visit_stmts(tree.body, 0)
        local_exc_aliases_by_file[py_path] = exc_aliases
        local_guard_defs_by_file[py_path] = local_guard_defs
        mcp_servers_by_file[py_path] = mcp_servers
        local_fn_map_by_file[py_path] = fn_map

    # Propagate cross-file custom guard classes (`from ... import` & `import mod`) and their instances
    for py_path, tree, _aliases, from_sources, import_modules, _shadowed in parsed:
        guards = local_guard_defs_by_file[py_path]
        for local_sym, (mod_path, orig_sym) in from_sources.items():
            for cand_py in py_files:
                if _module_suffix_matches(mod_path, cand_py) and (
                    orig_sym in local_guard_defs_by_file[cand_py]
                ):
                    guards.add(local_sym)
        for node in ast.walk(tree):
            val: ast.AST | None = None
            t_name: str | None = None
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                val = node.value
                for tgt in node.targets:
                    t_name = _attr_name(tgt)
            elif isinstance(node, ast.AnnAssign) and isinstance(node.value, ast.Call):
                val = node.value
                t_name = _attr_name(node.target)
            if isinstance(val, ast.Call) and t_name is not None:
                raw_call = _attr_name(val.func)
                if raw_call is not None:
                    matched_mod_guard = False
                    if "." in raw_call:
                        mod_alias, cls_sym = raw_call.rsplit(".", 1)
                        mod_path = import_modules.get(mod_alias, mod_alias)
                        for cand_py in py_files:
                            if _module_suffix_matches(mod_path, cand_py) and (
                                cls_sym in local_guard_defs_by_file[cand_py]
                            ):
                                matched_mod_guard = True
                                break
                    if raw_call.split(".", 1)[0] in guards or matched_mod_guard:
                        guards.add(t_name.split(".", 1)[0])

    # Pass 2: Evaluate each file's dispatchers, decorators, and tool inventory
    for py_path, tree, aliases, _from_sources, _imp_mods, shadowed in parsed:
        local_guards = local_guard_defs_by_file[py_path]
        mcp_srvs = mcp_servers_by_file[py_path]

        for (srv_scope, srv_var), srv_line in sorted(mcp_srvs.items()):
            if (py_path, srv_scope, srv_var) not in wrapped_servers_by_scope and (
                py_path,
                0,
                srv_var,
            ) not in wrapped_servers_by_scope:
                ast_findings.append(
                    {
                        "code": "KEST_UNWRAPPED_DISPATCHER",
                        "file": str(py_path),
                        "line": srv_line,
                        "message": f"MCP server '{srv_var}' is not wrapped with wrap_fastmcp_server",
                    }
                )

        def _collect_decorated(
            stmts: list[ast.stmt],
            enclosing_scope: int,
            *,
            c_path: Path = py_path,
            c_aliases: dict[str, str] = aliases,
            c_shadowed: set[str] = shadowed,
            c_guards: set[str] = local_guards,
            c_srvs: dict[tuple[int, str], int] = mcp_srvs,
        ) -> list[tuple[str, int]]:
            seen: list[tuple[str, int]] = []
            for stmt in stmts:
                if isinstance(stmt, ast.If):
                    if not _is_const_bool(stmt.test, False):
                        seen.extend(_collect_decorated(stmt.body, enclosing_scope))
                    if not _is_const_bool(stmt.test, True):
                        seen.extend(_collect_decorated(stmt.orelse, enclosing_scope))
                    continue
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for dec in stmt.decorator_list:
                        dec_expr: ast.AST = dec.func if isinstance(dec, ast.Call) else dec
                        dec_name = _attr_name(dec_expr)
                        if dec_name is None:
                            continue
                        dec_resolved = _resolve_symbol(dec_name, c_aliases, c_shadowed)
                        is_mcp_dec = dec_name.endswith((".tool", ".resource"))
                        is_lc_dec = _is_langchain_tool_decorator(dec_resolved)
                        if not (is_mcp_dec or is_lc_dec):
                            continue

                        tool_id = stmt.name
                        if isinstance(dec, ast.Call):
                            if dec.args:
                                a0 = dec.args[0]
                                if isinstance(a0, ast.Constant) and isinstance(a0.value, str):
                                    tool_id = a0.value
                                else:
                                    ast_findings.append(
                                        {
                                            "code": "KEST_DYNAMIC_TOOL_NAME",
                                            "file": str(c_path),
                                            "line": stmt.lineno,
                                            "message": "Non-literal tool name in decorator cannot be audited statically",
                                        }
                                    )
                            for kw in dec.keywords:
                                if kw.arg == "name":
                                    if isinstance(kw.value, ast.Constant) and isinstance(
                                        kw.value.value, str
                                    ):
                                        tool_id = kw.value.value
                                    else:
                                        ast_findings.append(
                                            {
                                                "code": "KEST_DYNAMIC_TOOL_NAME",
                                                "file": str(c_path),
                                                "line": stmt.lineno,
                                                "message": "Non-literal tool name keyword in decorator cannot be audited statically",
                                            }
                                        )

                        if is_mcp_dec:
                            srv_var = dec_name.rsplit(".", 1)[0]
                            srv_scope = (
                                enclosing_scope
                                if (enclosing_scope, srv_var) in c_srvs
                                else (0 if (0, srv_var) in c_srvs else enclosing_scope)
                            )
                            srv_wrapped = (c_path, srv_scope, srv_var) in wrapped_servers_by_scope
                        else:
                            srv_wrapped = False

                        node_wrapped = (
                            (c_path, enclosing_scope, stmt.name) in wrapped_local_nodes_by_scope
                            or (c_path, 0, stmt.name) in wrapped_local_nodes_by_scope
                            or (c_path, stmt.name) in wrapped_cross_file_targets
                        )
                        fn_guarded = _function_guarded_top_level(stmt, tool_id, c_guards)
                        wrapped = srv_wrapped or node_wrapped or fn_guarded
                        inventory_tools.append(
                            {
                                "tool_id": tool_id,
                                "handler_symbol": stmt.name,
                                "file": str(c_path),
                                "line": stmt.lineno,
                                "wrapped": wrapped,
                            }
                        )
                        seen.append((stmt.name, stmt.lineno))
                    seen.extend(_collect_decorated(stmt.body, stmt.lineno))
            return seen

        decorated_seen = set(_collect_decorated(tree.body, 0))

        rel_parts = py_path.relative_to(target_dir).parts
        is_tool_module = (
            py_path.name == "tools.py"
            or py_path.name.endswith("_tools.py")
            or "tools" in rel_parts[:-1]
        )
        for stmt in tree.body:
            if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if stmt.name.startswith("_") or (stmt.name, stmt.lineno) in decorated_seen:
                continue
            if is_tool_module or (py_path, stmt.name) in discovered_cross_file_tools:
                wrapped = (
                    (py_path, 0, stmt.name) in wrapped_local_nodes_by_scope
                    or (py_path, stmt.name) in wrapped_cross_file_targets
                    or _function_guarded_top_level(stmt, stmt.name, local_guards)
                )
                inventory_tools.append(
                    {
                        "tool_id": stmt.name,
                        "handler_symbol": stmt.name,
                        "file": str(py_path),
                        "line": stmt.lineno,
                        "wrapped": wrapped,
                    }
                )

    return inventory_tools, fail_open_ast, ast_findings


def run_static_audit(
    *,
    target_dir: Path,
    manifest_path: Path,
    policy_path: Path,
    inventory_path: Path | None = None,
    trust_bundle_path: Path | None = None,
) -> tuple[dict[str, Any], int]:
    target_dir = target_dir.resolve()
    if not target_dir.is_dir():
        raise DevtoolsUsageError(f"Target directory not found: {target_dir}")

    manifest_dict, cedar_text = _load_raw_manifest_and_policy(manifest_path, policy_path)
    trust_json = (
        read_text_file(trust_bundle_path, "trust bundle") if trust_bundle_path is not None else None
    )

    wildcard_findings: list[str] = []
    _check_wildcards(manifest_dict, "manifest", wildcard_findings)
    for rule in parse_cedar_rules(cedar_text):
        if "*" in rule.header_norm or "*" in rule.cond_norm:
            wildcard_findings.append(f"cedar.{rule.rule_id}: wildcard '*' forbidden")

    missing_max_depth: list[str] = []
    agents = manifest_dict.get("agents", {})
    if isinstance(agents, dict):
        for ag_id, charter in agents.items():
            if not isinstance(charter, dict):
                missing_max_depth.append(str(ag_id))
                continue
            md = charter.get("max_depth")
            if not isinstance(md, int) or isinstance(md, bool) or md < 0:
                missing_max_depth.append(str(ag_id))

    unguarded_permits = _check_unguarded_permits(cedar_text)

    findings: list[dict[str, Any]] = []
    raw_registry = manifest_dict.get("tool_registry")
    if not isinstance(raw_registry, dict):
        findings.append(
            {
                "code": "KEST_MANIFEST_INVALID",
                "file": str(manifest_path),
                "line": 1,
                "message": "Manifest 'tool_registry' must be a JSON object",
            }
        )
        registered_tools: set[str] = set()
    else:
        registered_tools = {str(k) for k in raw_registry}

    if not wildcard_findings and not missing_max_depth and isinstance(raw_registry, dict):
        try:
            compile_manifest_policy_pair(
                manifest_path=manifest_path,
                policy_path=policy_path,
                trust_bundle_json=trust_json,
                allow_unsigned=True,
            )
        except DevtoolsUsageError as exc:
            findings.append(
                {
                    "code": "KEST_BUNDLE_INVALID",
                    "file": str(policy_path),
                    "line": 1,
                    "message": str(exc),
                }
            )

    py_files = sorted(p for p in target_dir.rglob("*.py") if not _is_test_py(p, target_dir))
    ruff_items = _run_ruff_static(py_files, cwd=target_dir)
    inventory_tools, ast_fail_open, ast_findings = _scan_python_ast(py_files, target_dir)

    fail_open_excepts: list[dict[str, Any]] = list(ast_fail_open)
    seen_fail_open = {(d["file"], d["line"], d["code"]) for d in fail_open_excepts}
    for item in ruff_items:
        if item["code"] in ("BLE001", "S110"):
            key = (item["file"], item["line"], item["code"])
            if key not in seen_fail_open:
                fail_open_excepts.append(item)
                seen_fail_open.add(key)
        else:
            findings.append(item)
    findings.extend(ast_findings)

    unwrapped_tools = sum(1 for t in inventory_tools if not t["wrapped"])
    unwrapped_dispatchers = sum(1 for f in ast_findings if f["code"] == "KEST_UNWRAPPED_DISPATCHER")
    if unwrapped_tools == 0 and unwrapped_dispatchers > 0:
        unwrapped_tools = unwrapped_dispatchers

    unclassified_ids = {
        str(t["tool_id"]) for t in inventory_tools if str(t["tool_id"]) not in registered_tools
    }
    unclassified_tools = len(unclassified_ids)

    inv_out = inventory_path if inventory_path is not None else Path("kest-inventory.json")
    try:
        inv_out.parent.mkdir(parents=True, exist_ok=True)
        inv_out.write_text(json.dumps({"tools": inventory_tools}, indent=2), encoding="utf-8")
    except OSError as exc:
        raise DevtoolsUsageError(f"Failed writing {inv_out}: {exc}") from exc

    tool_classifications: list[dict[str, Any]] = []
    if isinstance(raw_registry, dict):
        for tool_id in sorted(raw_registry):
            spec = raw_registry[tool_id]
            if not isinstance(spec, dict):
                continue
            zm = spec.get("zone_mode")
            zone_kind = zm.get("kind") if isinstance(zm, dict) else None
            tool_classifications.append(
                {
                    "tool_id": str(tool_id),
                    "sensitivity": spec.get("sensitivity"),
                    "adds_taints": list(spec.get("adds_taints", []))
                    if isinstance(spec.get("adds_taints"), list)
                    else [],
                    "egress_class": spec.get("egress_class"),
                    "mutation_class": spec.get("mutation_class"),
                    "zone_mode": zone_kind,
                }
            )

    report = {
        "unwrapped_tools": unwrapped_tools,
        "unclassified_tools": unclassified_tools,
        "wildcard_findings": sorted(set(wildcard_findings)),
        "fail_open_excepts": fail_open_excepts,
        "unguarded_permits": unguarded_permits,
        "missing_max_depth": sorted(set(missing_max_depth)),
        "tool_classifications": tool_classifications,
        "findings": findings,
    }
    ok = (
        unwrapped_tools == 0
        and unclassified_tools == 0
        and not wildcard_findings
        and not fail_open_excepts
        and not unguarded_permits
        and not missing_max_depth
        and not findings
    )
    return report, (0 if ok else 1)
