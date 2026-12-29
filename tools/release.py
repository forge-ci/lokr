"""Build checksum-pinned raw lokr release assets; never start interactive modes.

Run with: uv run --no-project --python 3.12 python -m tools.release
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shutil
import subprocess
import tempfile
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import TypedDict

from ci import release_symbols
from ci.typed_env import ChildEnv, EnvSnapshot, ReleaseEnvKey

ROOT = Path(__file__).resolve().parents[1]

_MACHINE_ALIASES: Mapping[str, str] = {"amd64": "x86_64", "arm64": "aarch64"}
_SYSTEM_SUFFIXES: Mapping[str, str] = {
    "Linux": "unknown-linux-musl",
    "Darwin": "apple-darwin",
    "Windows": "pc-windows-msvc",
}


class ArtifactFormat(Enum):
    """Archive/packaging format for shipped release assets."""

    RAW = "raw"


class SymbolArtifactWire(TypedDict):
    asset: str
    sha256: str
    size_bytes: int


class ReleaseArtifactWire(TypedDict):
    target: str
    asset: str
    sha256: str
    size_bytes: int
    format: str
    member: str | None
    unstripped_size_bytes: int
    symbols: SymbolArtifactWire


class ReleaseManifestWire(TypedDict):
    schema_version: int
    version: str
    source_commit: str
    artifacts: list[ReleaseArtifactWire]


@dataclass(frozen=True)
class CargoManifest:
    """Typed release metadata parsed from Cargo.toml at the process edge."""

    version: str
    targets: tuple[str, ...]
    has_patch: bool


@dataclass(frozen=True)
class SymbolArtifact:
    """Checksummed debug-symbol sidecar archive metadata."""

    asset: str
    sha256: str
    size_bytes: int

    def to_wire(self) -> SymbolArtifactWire:
        return {
            "asset": self.asset,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True)
class ReleaseArtifact:
    """Checksummed release executable metadata plus its debug-symbol sidecar."""

    target: str
    asset: str
    sha256: str
    size_bytes: int
    artifact_format: ArtifactFormat
    member: str | None
    unstripped_size_bytes: int
    symbols: SymbolArtifact

    def to_wire(self) -> ReleaseArtifactWire:
        return {
            "target": self.target,
            "asset": self.asset,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "format": self.artifact_format.value,
            "member": self.member,
            "unstripped_size_bytes": self.unstripped_size_bytes,
            "symbols": self.symbols.to_wire(),
        }


@dataclass(frozen=True)
class ReleaseManifest:
    """Top-level `lokr-artifacts.json` manifest record."""

    schema_version: int
    version: str
    source_commit: str
    artifacts: tuple[ReleaseArtifact, ...]

    def to_wire(self) -> ReleaseManifestWire:
        return {
            "schema_version": self.schema_version,
            "version": self.version,
            "source_commit": self.source_commit,
            "artifacts": [entry.to_wire() for entry in self.artifacts],
        }


def _field[T](mapping: Mapping[str, T], key: str) -> T | None:
    return mapping[key] if key in mapping else None


def parse_cargo_manifest(text: str, *, path: Path) -> CargoManifest:
    """Parse release version, target matrix, and patch guard from `Cargo.toml` text."""
    raw = tomllib.loads(text)
    package_table = _field(raw, "package")
    raw_version = _field(package_table, "version") if isinstance(package_table, Mapping) else None
    if not isinstance(raw_version, str):
        raise RuntimeError(f"{path}: missing [package].version")

    workspace_table = _field(raw, "workspace")
    metadata_table = (
        _field(workspace_table, "metadata") if isinstance(workspace_table, Mapping) else None
    )
    soldr_table = _field(metadata_table, "soldr") if isinstance(metadata_table, Mapping) else None
    raw_targets = _field(soldr_table, "targets") if isinstance(soldr_table, Mapping) else None
    if not isinstance(raw_targets, list) or not all(isinstance(item, str) for item in raw_targets):
        raise RuntimeError(f"{path}: missing [workspace.metadata.soldr].targets")

    return CargoManifest(
        version=raw_version,
        targets=tuple(raw_targets),
        has_patch=bool(_field(raw, "patch")),
    )


def load_cargo_manifest(path: Path) -> CargoManifest:
    """Load and parse release metadata from `Cargo.toml`."""
    return parse_cargo_manifest(path.read_text(encoding="utf-8"), path=path)


def format_sha256sums(artifacts: Sequence[ReleaseArtifact]) -> str:
    """Render deterministic `SHA256SUMS` lines for binaries and symbol sidecars."""
    return "".join(
        f"{entry.sha256}  {entry.asset}\n{entry.symbols.sha256}  {entry.symbols.asset}\n"
        for entry in artifacts
    )


def run(
    command: list[str],
    *,
    child_env: ChildEnv | None = None,
    stdin: int | None = None,
    capture_output: bool = False,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a checked command from the repository, suppressing Windows consoles."""
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    if child_env is not None:
        return subprocess.run(
            command,
            cwd=ROOT,
            check=True,
            creationflags=creationflags,
            env=child_env.export(),
            stdin=stdin,
            capture_output=capture_output,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    return subprocess.run(
        command,
        cwd=ROOT,
        check=True,
        creationflags=creationflags,
        stdin=stdin,
        capture_output=capture_output,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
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
                child_env=child_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=15,
            )
            if result.stdout != expected or result.stderr or any(Path(directory).iterdir()):
                raise RuntimeError(f"noninteractive verification failed for {binary.name}")


def native_verifiable(target: str) -> bool:
    """Select host-native smoke tests that need no foreign runtime loader."""
    architecture = platform.machine().lower()
    machine = _MACHINE_ALIASES.get(architecture, architecture)
    suffix = _SYSTEM_SUFFIXES.get(platform.system(), "unsupported")
    return target == f"{machine}-{suffix}"


def verify_linux_linkage(binary: Path, target: str) -> None:
    """Keep host-specific Nix loaders out of GNU assets and musl assets static."""
    if "-linux-" not in target:
        return
    reader = shutil.which("llvm-readelf") or shutil.which("readelf")
    if not reader:
        raise RuntimeError("Linux artifact verification requires llvm-readelf or readelf")
    report = run([reader, "-l", "-d", str(binary)], capture_output=True).stdout
    if target.endswith("musl"):
        if "Requesting program interpreter" in report or "(NEEDED)" in report:
            raise RuntimeError(f"musl artifact is not static: {binary.name}")
    elif "/nix/store/" in report or "Requesting program interpreter: /lib" not in report:
        raise RuntimeError(f"GNU artifact has a nonportable loader or library path: {binary.name}")


def build(target: str, output: Path, version: str) -> ReleaseArtifact:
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
    run(["soldr", "prepare", "--target", target], child_env=child_env)
    run(
        ["soldr", "cargo", "build", "--release", "--locked", "--target", target],
        child_env=child_env,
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
    return ReleaseArtifact(
        target=target,
        asset=asset.name,
        sha256=digest,
        size_bytes=asset.stat().st_size,
        artifact_format=ArtifactFormat.RAW,
        member=None,
        unstripped_size_bytes=unstripped_size,
        symbols=SymbolArtifact(
            asset=sidecar.name,
            sha256=sidecar_digest,
            size_bytes=sidecar.stat().st_size,
        ),
    )


def main() -> None:
    """Build a clean registry-based checkout into the selected release matrix."""
    manifest = load_cargo_manifest(ROOT / "Cargo.toml")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", action="append", choices=manifest.targets)
    arguments = parser.parse_args()
    if manifest.has_patch:
        raise RuntimeError(
            "release builds require registry dependencies, without migration path patches"
        )
    if run(["git", "status", "--porcelain"], capture_output=True).stdout:
        raise RuntimeError("release builds require a clean committed checkout")
    commit = run(["git", "rev-parse", "HEAD"], capture_output=True).stdout.strip()
    output = ROOT / "dist" / f"v{manifest.version}"
    output.mkdir(parents=True, exist_ok=True)
    selected_targets = tuple(arguments.target) if arguments.target else manifest.targets
    artifacts = tuple(build(target, output, manifest.version) for target in selected_targets)
    release_symbols.require_sidecars(
        output, "lokr", manifest.version, [entry.target for entry in artifacts]
    )
    release_symbols.check_packages_have_no_symbols(output)
    release = ReleaseManifest(
        schema_version=1,
        version=manifest.version,
        source_commit=commit,
        artifacts=artifacts,
    )
    (output / "lokr-artifacts.json").write_text(
        json.dumps(release.to_wire(), indent=2) + "\n", encoding="utf-8"
    )
    (output / "SHA256SUMS").write_text(format_sha256sums(artifacts), encoding="utf-8")
    print(output)


if __name__ == "__main__":
    main()
