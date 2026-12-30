#!/usr/bin/env python3
"""Stage @trysniff/sniff and its 6 platform binary npm packages from built binaries."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
from pathlib import Path

REPOSITORY = {
    "type": "git",
    "url": "git+https://github.com/trysniff/sniff.git",
}

HOMEPAGE = "https://github.com/trysniff/sniff#readme"
BUGS = {"url": "https://github.com/trysniff/sniff/issues"}
LICENSE = "Apache-2.0"

PLATFORMS = [
    {
        "target": "x86_64-unknown-linux-gnu",
        "pkg": "@trysniff/sniff-linux-x64-gnu",
        "dir": "sniff-linux-x64-gnu",
        "os": ["linux"],
        "cpu": ["x64"],
        "libc": ["glibc"],
        "exe": "sniff",
    },
    {
        "target": "aarch64-unknown-linux-gnu",
        "pkg": "@trysniff/sniff-linux-arm64-gnu",
        "dir": "sniff-linux-arm64-gnu",
        "os": ["linux"],
        "cpu": ["arm64"],
        "libc": ["glibc"],
        "exe": "sniff",
    },
    {
        "target": "x86_64-apple-darwin",
        "pkg": "@trysniff/sniff-darwin-x64",
        "dir": "sniff-darwin-x64",
        "os": ["darwin"],
        "cpu": ["x64"],
        "exe": "sniff",
    },
    {
        "target": "aarch64-apple-darwin",
        "pkg": "@trysniff/sniff-darwin-arm64",
        "dir": "sniff-darwin-arm64",
        "os": ["darwin"],
        "cpu": ["arm64"],
        "exe": "sniff",
    },
    {
        "target": "x86_64-pc-windows-msvc",
        "pkg": "@trysniff/sniff-win32-x64-msvc",
        "dir": "sniff-win32-x64-msvc",
        "os": ["win32"],
        "cpu": ["x64"],
        "exe": "sniff.exe",
    },
    {
        "target": "aarch64-pc-windows-msvc",
        "pkg": "@trysniff/sniff-win32-arm64-msvc",
        "dir": "sniff-win32-arm64-msvc",
        "os": ["win32"],
        "cpu": ["arm64"],
        "exe": "sniff.exe",
    },
]


def read_cargo_version(repo_root: Path) -> str:
    cargo_toml = (repo_root / "Cargo.toml").read_text(encoding="utf-8")
    in_package = False
    for line in cargo_toml.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_package = stripped == "[package]"
            continue
        if in_package:
            match = re.match(r'^version\s*=\s*"([^"]+)"', stripped)
            if match:
                return match.group(1)
    raise ValueError("Could not find [package].version in Cargo.toml")


def _write_json(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _ensure_executable(path: Path) -> None:
    if os.name != "nt":
        mode = path.stat().st_mode
        path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def stage_packages(
    repo_root: Path,
    binaries_dir: Path,
    output_dir: Path,
    version: str | None = None,
) -> list[Path]:
    """Stage all 6 platform packages followed by the main @trysniff/sniff package.

    Expects built binaries under `<binaries_dir>/<target>/<exe>`.
    Returns ordered package directories ready to `npm publish` (platform packages first,
    wrapper package last).
    """
    cargo_version = read_cargo_version(repo_root)
    resolved_version = version.removeprefix("v") if version else cargo_version
    if resolved_version != cargo_version:
        raise ValueError(
            f"Requested npm version {resolved_version!r} does not match Cargo.toml version {cargo_version!r}"
        )

    license_src = repo_root / "LICENSE"
    readme_src = repo_root / "README.md"
    launcher_src = repo_root / "npm" / "sniff" / "bin" / "sniff.js"
    for req in (license_src, readme_src, launcher_src):
        if not req.is_file():
            raise FileNotFoundError(f"Missing required source file: {req}")

    if output_dir.exists():
        shutil.rmtree(output_dir)
    output_dir.mkdir(parents=True)

    staged_dirs: list[Path] = []
    optional_deps: dict[str, str] = {}

    for plat in PLATFORMS:
        src_bin = binaries_dir / plat["target"] / plat["exe"]
        if not src_bin.is_file():
            raise FileNotFoundError(
                f"Missing built binary for {plat['target']}: {src_bin}"
            )

        pkg_dir = output_dir / plat["dir"]
        bin_dir = pkg_dir / "bin"
        bin_dir.mkdir(parents=True)

        dst_bin = bin_dir / plat["exe"]
        shutil.copy2(src_bin, dst_bin)
        _ensure_executable(dst_bin)
        shutil.copy2(license_src, pkg_dir / "LICENSE")

        manifest = {
            "name": plat["pkg"],
            "version": resolved_version,
            "description": f"Prebuilt Sniff binary for {plat['target']}",
            "license": LICENSE,
            "repository": REPOSITORY,
            "homepage": HOMEPAGE,
            "bugs": BUGS,
            "os": plat["os"],
            "cpu": plat["cpu"],
            "files": [f"bin/{plat['exe']}", "LICENSE"],
            "publishConfig": {"access": "public"},
        }
        if "libc" in plat:
            manifest["libc"] = plat["libc"]

        _write_json(pkg_dir / "package.json", manifest)
        optional_deps[plat["pkg"]] = resolved_version
        staged_dirs.append(pkg_dir)

    main_dir = output_dir / "sniff"
    main_bin_dir = main_dir / "bin"
    main_bin_dir.mkdir(parents=True)
    dst_launcher = main_bin_dir / "sniff.js"
    shutil.copy2(launcher_src, dst_launcher)
    _ensure_executable(dst_launcher)
    shutil.copy2(license_src, main_dir / "LICENSE")
    shutil.copy2(readme_src, main_dir / "README.md")

    main_manifest = {
        "name": "@trysniff/sniff",
        "version": resolved_version,
        "description": "Whole-repo structural slop and drift analyzer for TypeScript/JavaScript, Python, and Rust.",
        "license": LICENSE,
        "repository": REPOSITORY,
        "homepage": HOMEPAGE,
        "bugs": BUGS,
        "keywords": [
            "sniff",
            "slop",
            "static-analysis",
            "code-quality",
            "duplication",
            "drift",
            "cli",
        ],
        "bin": {"sniff": "bin/sniff.js"},
        "files": ["bin/sniff.js", "LICENSE", "README.md"],
        "engines": {"node": ">=18"},
        "optionalDependencies": optional_deps,
        "publishConfig": {"access": "public"},
    }
    _write_json(main_dir / "package.json", main_manifest)
    staged_dirs.append(main_dir)
    return staged_dirs


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    parser.add_argument("--binaries-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--version", type=str, default=None)
    args = parser.parse_args()

    staged = stage_packages(
        repo_root=args.repo_root.resolve(),
        binaries_dir=args.binaries_dir.resolve(),
        output_dir=args.output_dir.resolve(),
        version=args.version,
    )
    for d in staged:
        print(d)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
