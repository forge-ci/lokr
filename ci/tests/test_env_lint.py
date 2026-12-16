"""RED -> GREEN typed-env gate tests for forge-ci/lokr (#14)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import env_lint  # noqa: E402
from typed_env import EnvSnapshot, ReleaseEnvKey  # noqa: E402


class TypedEnvGateTest(unittest.TestCase):
    def test_red_rust_typo_and_raw_env_rejected_green_typed_passes(self) -> None:
        legacy_bad = (
            'let test = std::env::var_os("LOKR_TEST_MOD").is_some();\n'
            'std::env::set_var("HOME", "/tmp");\n'
            'cmd.env("LOKR_HOME", "/tmp");\n'
        )
        violations = env_lint.rust_violations(legacy_bad)
        self.assertEqual(len(violations), 3)

        typed_good = (
            "let test = crate::env::Snapshot::capture().test_mode();\n"
            "crate::env::ChildEnv::new()\n"
            '    .set(crate::env::ChildKey::LokrHome, "/tmp")\n'
            "    .apply(&mut cmd);\n"
        )
        self.assertEqual(env_lint.rust_violations(typed_good), [])

    def test_red_python_raw_env_rejected_green_typed_passes(self) -> None:
        legacy_bad = (
            "import os, subprocess\n"
            "env = os.environ.copy()\n"
            'env["LOKR_HOM"] = "/tmp"\n'
            'subprocess.run(["lokr"], env=env)\n'
        )
        violations = env_lint.python_violations(legacy_bad)
        self.assertGreaterEqual(len(violations), 2)

        typed_good = (
            "import subprocess\n"
            "from typed_env import EnvSnapshot, ReleaseEnvKey\n"
            'child = EnvSnapshot.capture().child().set(ReleaseEnvKey.LOKR_HOME, "/tmp")\n'
            'subprocess.run(["lokr"], env=child.export())\n'
        )
        self.assertEqual(env_lint.python_violations(typed_good), [])

    def test_python_snapshot_unset_empty_and_child_isolation(self) -> None:
        snap = EnvSnapshot({"DISPLAY": ":0", "RUSTFLAGS": ""})
        self.assertEqual(snap.get(ReleaseEnvKey.DISPLAY), ":0")
        self.assertEqual(snap.get(ReleaseEnvKey.LOKR_HOME), "")
        self.assertEqual(snap.get(ReleaseEnvKey.RUSTFLAGS), "")

        child = (
            snap.child()
            .remove(ReleaseEnvKey.DISPLAY)
            .set(ReleaseEnvKey.LOKR_TEST_MODE, "1")
            .append_flag(ReleaseEnvKey.RUSTFLAGS, "-C target-feature=+crt-static")
        )
        exported = child.export()
        self.assertNotIn("DISPLAY", exported)
        self.assertEqual(exported["LOKR_TEST_MODE"], "1")
        self.assertEqual(exported["RUSTFLAGS"], "-C target-feature=+crt-static")
        # Original snapshot is untouched.
        self.assertEqual(snap.get(ReleaseEnvKey.DISPLAY), ":0")

    def test_repository_has_zero_typed_env_violations(self) -> None:
        self.assertEqual(env_lint.audit_repo(), [])


if __name__ == "__main__":
    unittest.main()
