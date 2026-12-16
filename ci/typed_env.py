"""Typed environment snapshot and child-process builder for Python scripts (#14).

This module is the single Python boundary allowed to read `os.environ`.
All scripts in `tools/` and `ci/` build child environments through `ChildEnv`
using `ReleaseEnvKey` enum members and pass `child_env.export()` to subprocess.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from enum import StrEnum


class ReleaseEnvKey(StrEnum):
    """Closed enum of environment keys managed by lokr Python tooling."""

    DISPLAY = "DISPLAY"
    WAYLAND_DISPLAY = "WAYLAND_DISPLAY"
    LOKR_TEST_MODE = "LOKR_TEST_MODE"
    LOKR_HOME = "LOKR_HOME"
    CARGO_TARGET_DIR = "CARGO_TARGET_DIR"
    CARGO_PROFILE_RELEASE_SPLIT_DEBUGINFO = "CARGO_PROFILE_RELEASE_SPLIT_DEBUGINFO"
    RUSTFLAGS = "RUSTFLAGS"


class EnvSnapshot:
    """Immutable snapshot of process environment variables."""

    def __init__(self, mapping: Mapping[str, str]) -> None:
        self._values = dict(mapping)

    @classmethod
    def capture(cls) -> EnvSnapshot:
        """Capture the current process environment once."""
        return cls(os.environ)

    def get(self, key: ReleaseEnvKey, default: str = "") -> str:
        """Return a typed key's value or `default` when unset."""
        return self._values.get(str(key), default)

    def child(self) -> ChildEnv:
        """Start an allowlisted child environment inheriting this snapshot."""
        return ChildEnv(self._values)


class ChildEnv:
    """Typed child-process environment builder."""

    def __init__(self, base: Mapping[str, str]) -> None:
        self._values = dict(base)

    def set(self, key: ReleaseEnvKey, value: str) -> ChildEnv:
        self._values[str(key)] = value
        return self

    def remove(self, key: ReleaseEnvKey) -> ChildEnv:
        self._values.pop(str(key), None)
        return self

    def append_flag(self, key: ReleaseEnvKey, flag: str) -> ChildEnv:
        current = self._values.get(str(key), "")
        self._values[str(key)] = f"{current} {flag}".strip()
        return self

    def export(self) -> dict[str, str]:
        """Return an isolated mapping suitable for `subprocess.run(..., env=...)`."""
        return dict(self._values)
