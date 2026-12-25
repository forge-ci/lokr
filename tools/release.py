"""Build checksum-pinned raw lokr release assets; never start interactive modes.

Run with: uv run --no-project --python 3.12 python tools/release.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ci"))

import release_symbols  # noqa: E402
from typed_env import EnvSnapshot, ReleaseEnvKey  # noqa: E402


def run(command: list[str], **kwargs) -> subprocess.CompletedProcess:
    """Run a checked command from the repository, suppressing Windows consoles."""
    return subprocess.run(
        command,
        cwd=ROOT,
        check=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        **kwargs,
    )


def verify_native(binary: Path, version: str) -> None:
    """Prove startup and the noninteractive wire contract without reading secrets."""
    snapshot = EnvSnapshot.capture()
    with tempfile.TemporaryDirectory() as directory:
        child_env = (
            snapshot.child()
            .remove(ReleaseEnvKey.DISPLAY)
            .remove(ReleaseEnvKey.WAYLAND_DISPLAY)
            .set(ReleaseEnvKey.LOKR_TEST_MODE, "1")
            .set(ReleaseEnvKey.LOKR_HOME, directory)
        )
        for argument, expected in [
            ("--version", f"lokr {version}\n"),
            (
                "--dry-run",
                f'{{"status":"ok","version":"{version}","interactive":false}}\n',
            ),
        ]:
            result = run(
                [str(binary), argument],
                env=child_env.export(),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
            )
            if result.stdout != expected or result.stderr or any(Path(directory).iterdir()):
                raise RuntimeError(f"noninteractive verification failed for {binary.name}")


def native_verifiable(target: str) -> bool:
    """Select host-native smoke tests that need no foreign runtime loader."""
    architecture = platform.machine().lower()
    machine = {"amd64": "x86_64", "arm64": "aarch64"}.get(architecture, architecture)
    suffix = {
        "Linux": "unknown-linux-musl",
        "Darwin": "apple-darwin",
        "Windows": "pc-windows-msvc",
    }
    return target == f"{machine}-{suffix.get(platform.system(), 'unsupported')}"


def verify_linux_linkage(binary: Path, target: str) -> None:
    """Keep host-specific Nix loaders out of GNU assets and musl assets static."""
    if "-linux-" not in target:
        return
    reader = shutil.which("llvm-readelf") or shutil.which("readelf")
    if not reader:
        raise RuntimeError("Linux artifact verification requires llvm-readelf or readelf")
    report = run([reader, "-l", "-d", str(binary)], capture_output=True, text=True).stdout
    if target.endswith("musl"):
        if "Requesting program interpreter" in report or "(NEEDED)" in report:
            raise RuntimeError(f"musl artifact is not static: {binary.name}")
    elif "/nix/store/" in report or "Requesting program interpreter: /lib" not in report:
        raise RuntimeError(f"GNU artifact has a nonportable loader or library path: {binary.name}")


def build(target: str, output: Path, version: str) -> dict:
    """Build and inspect a raw executable and return its checksum record."""
    child_env = (
        EnvSnapshot.capture()
        .child()
        .remove(ReleaseEnvKey.DISPLAY)
        .remove(ReleaseEnvKey.WAYLAND_DISPLAY)
        .set(ReleaseEnvKey.CARGO_TARGET_DIR, str(ROOT / "target"))
        .set(
            ReleaseEnvKey.CARGO_PROFILE_RELEASE_SPLIT_DEBUGINFO,
            release_symbols.split_debuginfo(target),
        )
    )
    if target.endswith("windows-msvc"):
        # RUSTFLAGS replaces the [build] rustflags of .cargo/config.toml, so it
        # repeats their leading `--cfg tokio_unstable` (RUST-042).
        child_env.lead_with_fleet_rustflags()
        child_env.append_flag(ReleaseEnvKey.RUSTFLAGS, "-C target-feature=+crt-static")
    run(["soldr", "prepare", "--target", target], env=child_env.export())
    run(
        ["soldr", "cargo", "build", "--release", "--locked", "--target", target],
        env=child_env.export(),
    )
    extension = ".exe" if target.endswith("windows-msvc") else ""
    asset = output / f"lokr-{target}{extension}"
    release_dir = ROOT / "target" / target / "release"
    shutil.copy2(release_dir / f"lokr{extension}", asset)
    asset.chmod(0o755)
    unstripped_size = asset.stat().st_size
    sidecar = release_symbols.stage(asset, release_dir, "lokr", version, target, output)
    verify_linux_linkage(asset, target)
    if native_verifiable(target):
        verify_native(asset, version)
    with asset.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    with sidecar.open("rb") as stream:
        sidecar_digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {
        "target": target,
        "asset": asset.name,
        "sha256": digest,
        "size_bytes": asset.stat().st_size,
        "format": "raw",
        "member": None,
        "unstripped_size_bytes": unstripped_size,
        "symbols": {
            "asset": sidecar.name,
            "sha256": sidecar_digest,
            "size_bytes": sidecar.stat().st_size,
        },
    }


def main() -> None:
    """Build a clean registry-based checkout into the selected release matrix."""
    manifest = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    version = manifest["package"]["version"]
    targets = manifest["workspace"]["metadata"]["soldr"]["targets"]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", action="append", choices=targets)
    arguments = parser.parse_args()
    if manifest.get("patch"):
        raise RuntimeError(
            "release builds require registry dependencies, without migration path patches"
        )
    if run(["git", "status", "--porcelain"], capture_output=True, text=True).stdout:
        raise RuntimeError("release builds require a clean committed checkout")
    commit = run(["git", "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    output = ROOT / "dist" / f"v{version}"
    output.mkdir(parents=True, exist_ok=True)
    artifacts = [build(target, output, version) for target in arguments.target or targets]
    release_symbols.require_sidecars(
        output, "lokr", version, [entry["target"] for entry in artifacts]
    )
    release_symbols.check_packages_have_no_symbols(output)
    release = {
        "schema_version": 1,
        "version": version,
        "source_commit": commit,
        "artifacts": artifacts,
    }
    (output / "lokr-artifacts.json").write_text(
        json.dumps(release, indent=2) + "\n", encoding="utf-8"
    )
    (output / "SHA256SUMS").write_text(
        "".join(
            f"{entry['sha256']}  {entry['asset']}\n"
            f"{entry['symbols']['sha256']}  {entry['symbols']['asset']}\n"
            for entry in artifacts
        ),
        encoding="utf-8",
    )
    print(output)


if __name__ == "__main__":
    main()
