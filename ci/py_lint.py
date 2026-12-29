#!/usr/bin/env python3
"""Python static lint lane for ci-attestations.yml (GATE-020, forge-ci/ci.yml#775).

Delegates exclusively to `soldr lint` (built-in Python step + declared env-lint check).
"""

from __future__ import annotations

import shlex
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PYRIGHTER_WHEEL = (
    "https://github.com/forge-ci/pyrighter/releases/download/v0.4.0/"
    "pyrighter-0.4.0-py3-none-any.whl"
)
COMMANDS: tuple[tuple[str, ...], ...] = (
    ("soldr", "lint", "python", "--check"),
    (
        "uv",
        "run",
        "--no-project",
        "--with",
        PYRIGHTER_WHEEL,
        "pyrighter",
        "--threads",
        "4",
    ),
    ("soldr", "lint", "--check", "--only", "env-lint"),
)


def main() -> int:
    if shutil.which("soldr") is None:
        print("soldr not on PATH; cannot run py-static lint", file=sys.stderr)
        return 1
    for command in COMMANDS:
        print(f"py-static: {shlex.join(command)}", flush=True)
        rc = subprocess.run(command, cwd=ROOT, check=False).returncode
        if rc != 0:
            return rc
    return 0


if __name__ == "__main__":
    sys.exit(main())
