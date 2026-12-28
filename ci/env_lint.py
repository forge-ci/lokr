#!/usr/bin/env python3
"""Typed-env enforcement gate (ENV-001 Rust, ENV-002 Python) for forge-ci/lokr (#14).

Rejects direct raw environment reads, process-wide mutations, and untyped child
environment dicts outside the designated typed-env boundary modules:
  - Rust: `src/env.rs`
  - Python: `ci/typed_env.py`
"""

from __future__ import annotations

import ast
import re
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

RUST_ALLOW_PATHS = frozenset({"src/env.rs"})
PY_ALLOW_PATHS = frozenset({"ci/typed_env.py"})


@dataclass(frozen=True)
class RustEnvRule:
    """Regex rule guarding against raw Rust environment access."""

    message: str
    pattern: re.Pattern[str]


@dataclass(frozen=True)
class Violation:
    """Single source-line typed-env violation."""

    line: int
    message: str


_RUST_PATTERNS: tuple[RustEnvRule, ...] = (
    RustEnvRule(
        message="ENV-001 direct std::env access (use crate::env::Snapshot)",
        pattern=re.compile(r"\b(?:std::)?env::(?:var|var_os|vars|vars_os|set_var|remove_var)\s*\("),
    ),
    RustEnvRule(
        message="ENV-001 raw string Command::env/env_remove (use crate::env::ChildEnv)",
        pattern=re.compile(r"\.(?:env|env_remove)\s*\(\s*\""),
    ),
)

_PY_RAW = frozenset(
    {
        "os.environ",
        "os.environb",
        "os.getenv",
        "os.getenvb",
        "os.putenv",
        "os.unsetenv",
        "os.reload_environ",
    }
)
_PY_SPAWN = frozenset(
    {
        "subprocess.Popen",
        "subprocess.run",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "asyncio.create_subprocess_exec",
        "asyncio.create_subprocess_shell",
    }
)


def rust_violations(source: str) -> list[Violation]:
    """Return violations for raw env accesses in Rust source."""
    findings: list[Violation] = []
    for lineno, line in enumerate(source.splitlines(), start=1):
        stripped = line.lstrip()
        if stripped.startswith("//"):
            continue
        code = line.split("//", 1)[0]
        for rule in _RUST_PATTERNS:
            if rule.pattern.search(code):
                findings.append(Violation(line=lineno, message=rule.message))
    return findings


def python_violations(source: str) -> list[Violation]:
    """Return violations for raw env accesses in Python source (ENV-002)."""
    tree = ast.parse(source)
    aliases: dict[str, str] = {}
    lines: dict[int, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.asname:
                    aliases[item.asname] = item.name
        if isinstance(node, ast.ImportFrom) and node.module:
            for item in node.names:
                name = f"{node.module}.{item.name}"
                aliases[item.asname or item.name] = name
                if name in _PY_RAW:
                    lines[node.lineno] = "ENV-002 raw env import (use ci.typed_env)"

    def resolve(expr: ast.expr) -> str:
        if isinstance(expr, ast.Name):
            return aliases.get(expr.id, expr.id)
        if isinstance(expr, ast.Attribute):
            return f"{resolve(expr.value)}.{expr.attr}"
        return ""

    for node in ast.walk(tree):
        if isinstance(node, (ast.Name, ast.Attribute)) and resolve(node) in _PY_RAW:
            lines[node.lineno] = "ENV-002 raw os.environ/os.getenv access (use ci.typed_env)"
        if isinstance(node, ast.Call) and resolve(node.func) in _PY_SPAWN:
            for kw in node.keywords:
                if kw.arg == "env" and not (
                    isinstance(kw.value, ast.Call)
                    and isinstance(kw.value.func, ast.Attribute)
                    and kw.value.func.attr == "export"
                ):
                    lines[kw.lineno] = (
                        "ENV-002 subprocess env= must pass ChildEnv.export() (use ci.typed_env)"
                    )
    return [Violation(line=lineno, message=msg) for lineno, msg in sorted(lines.items())]


def audit_repo(root: Path = ROOT) -> list[str]:
    """Audit all Rust and Python sources under `root` against ENV-001/ENV-002."""
    messages: list[str] = []
    for folder in ("src", "tests"):
        base = root / folder
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.rs")):
            rel = path.relative_to(root).as_posix()
            if rel in RUST_ALLOW_PATHS:
                continue
            for violation in rust_violations(path.read_text(encoding="utf-8")):
                messages.append(f"{rel}:{violation.line}: {violation.message}")
    for folder in ("ci", "tools"):
        base = root / folder
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.py")):
            rel = path.relative_to(root).as_posix()
            if rel in PY_ALLOW_PATHS or rel.startswith("ci/tests/"):
                continue
            for violation in python_violations(path.read_text(encoding="utf-8")):
                messages.append(f"{rel}:{violation.line}: {violation.message}")
    return messages


def main() -> int:
    findings = audit_repo(ROOT)
    for item in findings:
        print(item, file=sys.stderr)
    if findings:
        print(f"env_lint: {len(findings)} typed-env violation(s) found", file=sys.stderr)
        return 1
    print("env_lint: 0 typed-env violations")
    return 0


if __name__ == "__main__":
    sys.exit(main())
