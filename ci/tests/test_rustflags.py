"""RED -> GREEN fleet rustflags tests for forge-ci/lokr (#24, RUST-042)."""

from __future__ import annotations

import sys
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ci"))

from typed_env import FLEET_RUSTFLAGS, EnvSnapshot, ReleaseEnvKey  # noqa: E402

CRT_STATIC = "-C target-feature=+crt-static"


class FleetRustflagsTest(unittest.TestCase):
    def test_cargo_config_build_rustflags_lead_with_tokio_unstable(self) -> None:
        with (ROOT / ".cargo" / "config.toml").open("rb") as stream:
            config = tomllib.load(stream)
        self.assertEqual(config["build"]["rustflags"][:2], ["--cfg", "tokio_unstable"])
        for name, table in config.get("target", {}).items():
            if "rustflags" in table:
                self.assertEqual(table["rustflags"][:2], ["--cfg", "tokio_unstable"], name)

    def test_fleet_flags_lead_an_unset_rustflags(self) -> None:
        child = (
            EnvSnapshot({})
            .child()
            .lead_with_fleet_rustflags()
            .append_flag(ReleaseEnvKey.RUSTFLAGS, CRT_STATIC)
        )
        self.assertEqual(child.export()["RUSTFLAGS"], f"--cfg tokio_unstable {CRT_STATIC}")

    def test_fleet_flags_lead_an_inherited_rustflags_once(self) -> None:
        child = EnvSnapshot({"RUSTFLAGS": "-C debuginfo=1"}).child().lead_with_fleet_rustflags()
        self.assertEqual(child.export()["RUSTFLAGS"], "--cfg tokio_unstable -C debuginfo=1")
        child.lead_with_fleet_rustflags()
        self.assertEqual(child.export()["RUSTFLAGS"], "--cfg tokio_unstable -C debuginfo=1")

    def test_fleet_flags_are_the_cargo_config_pair(self) -> None:
        self.assertEqual(FLEET_RUSTFLAGS, "--cfg tokio_unstable")


if __name__ == "__main__":
    unittest.main()
