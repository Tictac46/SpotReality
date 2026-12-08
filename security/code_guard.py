"""Static check on run_diagnostic code before it is forwarded to the Docker sandbox.

The sandbox (no network, read-only, nobody, resource limits) is the real boundary; this check
only stops obviously hostile code early, so it is an allowlist over the parsed code rather
than a list of bad substrings (which `__import__("o"+"s")` walks straight past).

The gateway checks and the agent runs the same field, `code_snippet` (CODE_KEY), so the two
can never disagree about which code is "the" code.
"""
from __future__ import annotations

import ast
import importlib
import inspect
from typing import Any

CODE_KEY = "code_snippet"
MAX_CODE_CHARS = 4000

ALLOWED_MODULES = {"json", "math", "re", "statistics", "datetime", "decimal", "string"}
BANNED_NAMES = {
    "__import__", "eval", "exec", "compile", "open", "input", "breakpoint",
    "getattr", "setattr", "delattr", "globals", "locals", "vars", "dir", "memoryview",
}
# Public attributes that lead from an ordinary object to frames, code or global namespaces.
BANNED_ATTRS = {
    "gi_frame", "gi_code", "cr_frame", "cr_code", "ag_frame", "ag_code", "f_globals", "f_locals",
    "f_builtins", "f_back", "f_code", "tb_frame", "tb_next", "func_globals",
}


def _module_chain_problem(node: ast.Attribute, modules: dict[str, Any]) -> str | None:
    """For `alias.a.b` rooted at an imported module, follow the chain on the real module and
    refuse it if any step is itself a module: allowed modules hold references to others
    (re -> enum -> sys -> os), so an allowlist of imports alone does not hold."""
    names: list[str] = []
    cur: ast.AST = node
    while isinstance(cur, ast.Attribute):
        names.append(cur.attr)
        cur = cur.value
    if not isinstance(cur, ast.Name) or cur.id not in modules:
        return None
    obj = modules[cur.id]
    path = cur.id
    for name in reversed(names):
        path += f".{name}"
        try:
            obj = getattr(obj, name)
        except AttributeError:
            # Unknown here doesn't mean absent in the sandbox: it runs a different Python
            # (python:3.12-slim), whose module internals can differ. Refuse what can't be checked.
            return f"'{path}' is not a known attribute"
        if inspect.ismodule(obj):
            return f"'{path}' reaches another module"
    return None


def diagnostic_code(payload: dict[str, Any]) -> str | None:
    """The code a run_diagnostic payload asks to run, or None when it carries none."""
    code = payload.get(CODE_KEY)
    return code if isinstance(code, str) else None


def check_code(code: str) -> str | None:
    """None when the code may go to the sandbox, else the reason it may not."""
    if len(code) > MAX_CODE_CHARS:
        return f"code longer than {MAX_CODE_CHARS} characters"
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError) as exc:
        return f"code does not parse ({type(exc).__name__})"

    modules: dict[str, Any] = {}             # local name -> the allowed module it refers to
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name not in ALLOWED_MODULES:   # no submodules: json.decoder exposes re
                    return f"import of '{alias.name}' not allowed"
                modules[alias.asname or alias.name] = importlib.import_module(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level or node.module not in ALLOWED_MODULES:
                return f"import from '{node.module}' not allowed"
            source = importlib.import_module(node.module)
            for alias in node.names:
                if alias.name == "*" or inspect.ismodule(getattr(source, alias.name, None)):
                    return f"'from {node.module} import {alias.name}' not allowed"

    # Module names may only be used as `module.attribute`, never handed around as values
    # (m = re; m.enum...), which would hide the chain from the check below.
    attribute_roots = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in modules and id(node) not in attribute_roots \
                and isinstance(node.ctx, ast.Load):
            return f"module '{node.id}' used as a value"
        if isinstance(node, ast.Attribute):
            if node.attr in BANNED_ATTRS:
                return f"access to '{node.attr}' not allowed"
            problem = _module_chain_problem(node, modules)
            if problem:
                return problem

    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in BANNED_NAMES:
            return f"use of '{node.id}' not allowed"
        elif isinstance(node, ast.Attribute) and node.attr.startswith("_"):
            return f"access to private attribute '{node.attr}' not allowed"
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and "__" in node.value:
            return "dunder name in a string literal not allowed"
    return None
