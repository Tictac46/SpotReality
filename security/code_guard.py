"""Static check on run_diagnostic code before it is forwarded to the Docker sandbox.

The sandbox (no network, read-only, nobody, resource limits) is the real boundary; this check
only stops obviously hostile code early, so it is an allowlist over the parsed code rather
than a list of bad substrings (which `__import__("o"+"s")` walks straight past).

The gateway checks and the agent runs the same field, `code_snippet` (CODE_KEY), so the two
can never disagree about which code is "the" code.
"""
from __future__ import annotations

import ast
from typing import Any

CODE_KEY = "code_snippet"
MAX_CODE_CHARS = 4000

ALLOWED_MODULES = {"json", "math", "re", "statistics", "datetime", "decimal", "string"}
BANNED_NAMES = {
    "__import__", "eval", "exec", "compile", "open", "input", "breakpoint",
    "getattr", "setattr", "delattr", "globals", "locals", "vars", "dir", "memoryview",
}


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

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] not in ALLOWED_MODULES:
                    return f"import of '{alias.name}' not allowed"
        elif isinstance(node, ast.ImportFrom):
            if node.level or (node.module or "").split(".")[0] not in ALLOWED_MODULES:
                return f"import from '{node.module}' not allowed"
        elif isinstance(node, ast.Name) and node.id in BANNED_NAMES:
            return f"use of '{node.id}' not allowed"
        elif isinstance(node, ast.Attribute) and node.attr.startswith("_"):
            return f"access to private attribute '{node.attr}' not allowed"
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and "__" in node.value:
            return "dunder name in a string literal not allowed"
    return None
