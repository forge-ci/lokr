"""REL-009 debug-symbol sidecars for lokr release binaries.

Release builds keep `debug = "line-tables-only"` and never strip at build time.
After linking, the symbols leave the shipped binary and go into one
`<name>-v<version>-<triple>-symbols.tar.zst` sidecar per binary and target:

* Linux: `split-debuginfo = "off"`, then `objcopy --only-keep-debug`,
  `strip --strip-debug`, `objcopy --add-gnu-debuglink` (the debuglink ties the
  stripped binary to its `.debug` file by name and CRC).
* macOS: `split-debuginfo = "packed"` makes cargo emit `<name>.dSYM`, matched by
  Mach-O UUID; the binary is then stripped of its debug symbols.
* Windows MSVC: `split-debuginfo = "packed"` keeps debug info in `<name>.pdb`.

A target without its sidecar raises `MissingSidecar`, which fails the release.
"""

from __future__ import annotations

import shutil
import subprocess
import tarfile
import tempfile
from collections.abc import Callable, Iterable
from pathlib import Path

Runner = Callable[[list[str]], None]


class MissingSidecar(RuntimeError):
    """A release target has no debug-symbol sidecar."""


def _run(command: list[str]) -> None:
    subprocess.run(command, check=True)


def sidecar_name(name: str, version: str, triple: str) -> str:
    return f"{name}-v{version}-{triple}-symbols.tar.zst"


def split_debuginfo(triple: str) -> str:
    """Cargo `split-debuginfo` for a target: off on Linux, packed elsewhere."""
    return "off" if "-linux-" in triple else "packed"


def split_linux(
    binary: Path,
    run: Runner = _run,
    objcopy: str = "objcopy",
    strip: str = "strip",
) -> Path:
    """Move a Linux binary's debug info into `<binary>.debug` and link to it."""
    debug = binary.with_name(binary.name + ".debug")
    run([objcopy, "--only-keep-debug", str(binary), str(debug)])
    run([strip, "--strip-debug", str(binary)])
    run([objcopy, f"--add-gnu-debuglink={debug}", str(binary)])
    return debug


def platform_symbols(release_dir: Path, name: str, triple: str) -> Path:
    """The cargo-emitted macOS `.dSYM` or Windows `.pdb` for a binary."""
    if "apple-darwin" in triple:
        candidate = release_dir / f"{name}.dSYM"
    elif "windows-msvc" in triple:
        candidate = release_dir / f"{name}.pdb"
    else:
        raise ValueError(f"no cargo-emitted symbols for {triple}")
    if not candidate.exists() and "apple-darwin" in triple:
        # rustc runs dsymutil only on a macOS host; a cross build from Linux
        # leaves the DWARF in the binary. LLVM's dsymutil reads any Mach-O.
        tool = shutil.which("dsymutil") or shutil.which("llvm-dsymutil")
        binary = release_dir / name
        if tool and binary.is_file():
            _run([tool, str(binary), "-o", str(candidate)])
    if not candidate.exists():
        raise MissingSidecar(f"{triple}: cargo did not emit {candidate.name}")
    return candidate


def pack(symbols: Path, archive: Path) -> None:
    """Write `symbols` (a file or `.dSYM` tree) to a `.tar.zst` archive."""
    with tempfile.TemporaryDirectory() as directory:
        plain = Path(directory) / "symbols.tar"
        with tarfile.open(plain, "w") as tar:
            tar.add(symbols, arcname=symbols.name)
        _run(["zstd", "-q", "-19", "-f", "-o", str(archive), str(plain)])


def stage(
    asset: Path,
    release_dir: Path,
    name: str,
    version: str,
    triple: str,
    output: Path,
) -> Path:
    """Strip the staged `asset` and write its sidecar archive into `output`."""
    if "-linux-" in triple:
        # LLVM tools handle every target architecture; host binutils may not.
        symbols = split_linux(
            asset,
            objcopy=shutil.which("llvm-objcopy") or "objcopy",
            strip=shutil.which("llvm-strip") or "strip",
        )
    else:
        symbols = platform_symbols(release_dir, name, triple)
        if "apple-darwin" in triple:
            tool = shutil.which("llvm-strip") or shutil.which("strip")
            if not tool:
                raise RuntimeError("macOS symbol staging requires llvm-strip or strip")
            _run([tool, "-S", str(asset)])
    archive = output / sidecar_name(name, version, triple)
    pack(symbols, archive)
    if symbols.parent == asset.parent and symbols.is_file():
        symbols.unlink()
    return archive


def require_sidecars(output: Path, name: str, version: str, triples: Iterable[str]) -> None:
    """Fail the release when any target lacks its sidecar archive."""
    missing = [t for t in triples if not (output / sidecar_name(name, version, t)).is_file()]
    if missing:
        raise MissingSidecar("missing debug-symbol sidecar for: " + ", ".join(missing))


class SymbolsInPackage(RuntimeError):
    """A PyPI wheel or sdist carries debug symbols; they ship on the release only."""


_SYMBOL_SUFFIXES = (".debug", ".pdb", "-symbols.tar.zst")


def _is_symbol_member(member: str) -> bool:
    return member.endswith(_SYMBOL_SUFFIXES) or any(
        part.endswith(".dSYM") for part in member.split("/")
    )


def check_packages_have_no_symbols(output: Path) -> None:
    """Fail when any wheel or sdist in `output` contains symbols or a sidecar."""
    import zipfile

    offenders: list[str] = []
    for package in sorted(output.glob("*.whl")):
        with zipfile.ZipFile(package) as archive:
            names = archive.namelist()
        offenders += [f"{package.name}:{n}" for n in names if _is_symbol_member(n)]
    for package in sorted(output.glob("*.tar.gz")):
        with tarfile.open(package) as archive:
            names = archive.getnames()
        offenders += [f"{package.name}:{n}" for n in names if _is_symbol_member(n)]
    if offenders:
        raise SymbolsInPackage("debug symbols in a Python package: " + ", ".join(offenders))
