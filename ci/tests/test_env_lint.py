"""RED -> GREEN typed-env gate tests for forge-ci/lokr (#14)."""

from __future__ import annotations

import json
import re
import sys
import unittest
from enum import Enum
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ci"))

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

    def test_release_env_key_is_plain_enum_not_str_enum(self) -> None:
        self.assertTrue(issubclass(ReleaseEnvKey, Enum))
        self.assertFalse(issubclass(ReleaseEnvKey, str))

    def test_docs_env_json_is_100_percent_synced_with_rust_and_python_enums(self) -> None:
        env_doc_path = ROOT / "docs" / "env.json"
        self.assertTrue(env_doc_path.is_file(), "docs/env.json must exist")
        doc = json.loads(env_doc_path.read_text(encoding="utf-8"))
        self.assertEqual(doc["schema_version"], 1)
        keys = doc["keys"]
        self.assertIsInstance(keys, list)

        required_fields = {"name", "symbol", "type", "owner", "visibility", "default", "help"}
        doc_names: list[str] = []
        for entry in keys:
            self.assertTrue(required_fields.issubset(entry.keys()), entry)
            self.assertIn(entry["owner"], {"owned", "foreign"})
            self.assertIn(entry["visibility"], {"public", "internal"})
            self.assertIsInstance(entry["help"], str)
            self.assertTrue(entry["help"].strip())
            doc_names.append(entry["name"])

        self.assertEqual(doc_names, sorted(doc_names), "docs/env.json keys must be sorted by name")
        self.assertEqual(len(doc_names), len(set(doc_names)), "docs/env.json keys must be unique")

        # Extract every string mapped by EnvKey::name and ChildKey::name in src/env.rs.
        env_rs = (ROOT / "src" / "env.rs").read_text(encoding="utf-8")
        rust_names = set(re.findall(r'Self::[A-Za-z0-9_]+\s*=>\s*"([A-Z0-9_]+)"', env_rs))
        self.assertGreaterEqual(len(rust_names), 12)

        python_names = {member.value for member in ReleaseEnvKey}
        expected_names = rust_names | python_names
        self.assertEqual(set(doc_names), expected_names)


if __name__ == "__main__":
    unittest.main()
