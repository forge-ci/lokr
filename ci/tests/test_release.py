"""Unit tests for typed release manifest parsing and serialization in tools/release.py."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "ci"))

import release  # noqa: E402


class ReleaseTypingTest(unittest.TestCase):
    def test_load_cargo_manifest_parses_repo_manifest(self) -> None:
        manifest = release.load_cargo_manifest(ROOT / "Cargo.toml")
        self.assertTrue(manifest.version)
        self.assertIn("x86_64-unknown-linux-musl", manifest.targets)
        self.assertFalse(manifest.has_patch)

    def test_load_cargo_manifest_detects_patch_section(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            cargo_toml = Path(directory) / "Cargo.toml"
            cargo_toml.write_text(
                '[package]\nversion = "0.1.0"\n'
                '[workspace.metadata.soldr]\ntargets = ["x86_64-unknown-linux-musl"]\n'
                '[patch.crates-io]\nkernal-api = { path = "../kernal-api" }\n',
                encoding="utf-8",
            )
            manifest = release.load_cargo_manifest(cargo_toml)
            self.assertEqual(manifest.version, "0.1.0")
            self.assertEqual(manifest.targets, ("x86_64-unknown-linux-musl",))
            self.assertTrue(manifest.has_patch)

    def test_release_manifest_wire_and_sha256sums_contract(self) -> None:
        artifact = release.ReleaseArtifact(
            target="x86_64-unknown-linux-musl",
            asset="lokr-x86_64-unknown-linux-musl",
            sha256="aaa",
            size_bytes=100,
            artifact_format=release.ArtifactFormat.RAW,
            member=None,
            unstripped_size_bytes=200,
            symbols=release.SymbolArtifact(
                asset="lokr-v0.1.6-x86_64-unknown-linux-musl-symbols.tar.zst",
                sha256="bbb",
                size_bytes=50,
            ),
        )
        manifest = release.ReleaseManifest(
            schema_version=1,
            version="0.1.6",
            source_commit="deadbeef",
            artifacts=(artifact,),
        )
        self.assertEqual(
            manifest.to_wire(),
            {
                "schema_version": 1,
                "version": "0.1.6",
                "source_commit": "deadbeef",
                "artifacts": [
                    {
                        "target": "x86_64-unknown-linux-musl",
                        "asset": "lokr-x86_64-unknown-linux-musl",
                        "sha256": "aaa",
                        "size_bytes": 100,
                        "format": "raw",
                        "member": None,
                        "unstripped_size_bytes": 200,
                        "symbols": {
                            "asset": "lokr-v0.1.6-x86_64-unknown-linux-musl-symbols.tar.zst",
                            "sha256": "bbb",
                            "size_bytes": 50,
                        },
                    }
                ],
            },
        )
        self.assertEqual(
            release.format_sha256sums((artifact,)),
            "aaa  lokr-x86_64-unknown-linux-musl\n"
            "bbb  lokr-v0.1.6-x86_64-unknown-linux-musl-symbols.tar.zst\n",
        )


if __name__ == "__main__":
    unittest.main()
