"""REL-009 debug-symbol sidecar tests: python -m unittest discover -s ci/tests"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import release_symbols as rs  # noqa: E402


class Recorder:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def __call__(self, command: list[str]) -> None:
        self.calls.append(command)


class NamingTest(unittest.TestCase):
    def test_sidecar_name(self) -> None:
        self.assertEqual(
            rs.sidecar_name("lokr", "0.1.0", "x86_64-unknown-linux-musl"),
            "lokr-v0.1.0-x86_64-unknown-linux-musl-symbols.tar.zst",
        )

    def test_split_debuginfo_per_target(self) -> None:
        self.assertEqual(rs.split_debuginfo("x86_64-unknown-linux-gnu"), "off")
        self.assertEqual(rs.split_debuginfo("aarch64-apple-darwin"), "packed")
        self.assertEqual(rs.split_debuginfo("x86_64-pc-windows-msvc"), "packed")


class LinuxSplitTest(unittest.TestCase):
    def test_post_link_split_order(self) -> None:
        recorder = Recorder()
        binary = Path("/w/lokr")
        debug = rs.split_linux(binary, run=recorder, objcopy="objcopy", strip="strip")
        self.assertEqual(debug, Path("/w/lokr.debug"))
        self.assertEqual(
            recorder.calls,
            [
                ["objcopy", "--only-keep-debug", "/w/lokr", "/w/lokr.debug"],
                ["strip", "--strip-debug", "/w/lokr"],
                ["objcopy", "--add-gnu-debuglink=/w/lokr.debug", "/w/lokr"],
            ],
        )


class SymbolFilesTest(unittest.TestCase):
    def test_darwin_and_windows_sources(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            release = Path(directory)
            (release / "lokr.dSYM" / "Contents").mkdir(parents=True)
            (release / "lokr.pdb").write_bytes(b"pdb")
            self.assertEqual(
                rs.platform_symbols(release, "lokr", "aarch64-apple-darwin"),
                release / "lokr.dSYM",
            )
            self.assertEqual(
                rs.platform_symbols(release, "lokr", "x86_64-pc-windows-msvc"),
                release / "lokr.pdb",
            )

    def test_missing_symbols_fail(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(rs.MissingSidecar):
                rs.platform_symbols(Path(directory), "lokr", "x86_64-apple-darwin")

    def test_require_sidecars(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            (output / "lokr-x86_64-unknown-linux-musl").write_bytes(b"x")
            with self.assertRaises(rs.MissingSidecar):
                rs.require_sidecars(output, "lokr", "0.1.0", ["x86_64-unknown-linux-musl"])
            (output / rs.sidecar_name("lokr", "0.1.0", "x86_64-unknown-linux-musl")).write_bytes(b"s")
            rs.require_sidecars(output, "lokr", "0.1.0", ["x86_64-unknown-linux-musl"])


@unittest.skipUnless(shutil.which("zstd") and shutil.which("tar"), "needs zstd and tar")
class PackTest(unittest.TestCase):
    def test_pack_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dsym = root / "lokr.dSYM" / "Contents"
            dsym.mkdir(parents=True)
            (dsym / "Info.plist").write_text("plist")
            archive = root / "out.tar.zst"
            rs.pack(root / "lokr.dSYM", archive)
            listing = subprocess.run(
                ["tar", "--zstd", "-tf", str(archive)], check=True, stdout=subprocess.PIPE, text=True
            ).stdout.split()
            self.assertIn("lokr.dSYM/Contents/Info.plist", listing)


@unittest.skipUnless(
    sys.platform.startswith("linux") and shutil.which("objcopy") and shutil.which("strip") and shutil.which("cc"),
    "needs a Linux toolchain",
)
class RealLinuxSplitTest(unittest.TestCase):
    def test_debuglink_and_stripped(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "m.c"
            source.write_text("int main(void){return 0;}\n")
            binary = root / "m"
            subprocess.run(["cc", "-g", "-o", str(binary), str(source)], check=True)
            debug = rs.split_linux(binary)
            sections = subprocess.run(
                ["objdump", "-h", str(binary)], check=True, stdout=subprocess.PIPE, text=True
            ).stdout
            self.assertIn(".gnu_debuglink", sections)
            self.assertNotIn(".debug_info", sections)
            self.assertIn(
                ".debug_info",
                subprocess.run(["objdump", "-h", str(debug)], check=True, stdout=subprocess.PIPE, text=True).stdout,
            )


if __name__ == "__main__":
    unittest.main()
