#!/usr/bin/env python3
"""Download and SHA-256-verify a prebuilt Sniff release binary for GitHub Actions."""

from __future__ import annotations

import argparse
import hashlib
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

TARGET_MAP: dict[tuple[str, str], tuple[str, str, str]] = {
    ("Linux", "X64"): ("x86_64-unknown-linux-gnu", "tar.gz", "sniff"),
    ("Linux", "ARM64"): ("aarch64-unknown-linux-gnu", "tar.gz", "sniff"),
    ("macOS", "X64"): ("x86_64-apple-darwin", "tar.gz", "sniff"),
    ("macOS", "ARM64"): ("aarch64-apple-darwin", "tar.gz", "sniff"),
    ("Windows", "X64"): ("x86_64-pc-windows-msvc", "zip", "sniff.exe"),
    ("Windows", "ARM64"): ("aarch64-pc-windows-msvc", "zip", "sniff.exe"),
}

MAX_DOWNLOAD_BYTES = 128 * 1024 * 1024
MAX_EXTRACTED_BYTES = 128 * 1024 * 1024
_VALID_TAG_RE = re.compile(r"^v[0-9A-Za-z._+-]+$")
_VALID_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")


def _is_musl_linux() -> bool:
    """Detect Alpine/musl Linux containers where prebuilt glibc binaries cannot execute."""
    if sys.platform != "linux":
        return False
    lib, _ = platform.libc_ver()
    if lib.lower() == "glibc":
        return False
    if Path("/etc/alpine-release").is_file():
        return True
    try:
        return any(Path("/lib").glob("ld-musl-*.so.*"))
    except OSError:
        return False


def _read_bounded(stream, max_bytes: int, label: str) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = stream.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"{label} exceeds maximum size limit ({max_bytes} bytes)")
        chunks.append(chunk)
    return b"".join(chunks)


def resolve_target(runner_os: str, runner_arch: str) -> tuple[str, str, str] | None:
    return TARGET_MAP.get((runner_os, runner_arch))


def parse_sha256sums(text: str) -> dict[str, str]:
    sums: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        digest, name = parts[0].lower(), parts[1].strip().lstrip("*")
        if len(digest) == 64:
            sums[Path(name).name] = digest
    return sums


def verify_and_extract(
    archive_path: Path,
    archive_name: str,
    sha256sums_text: str,
    exe_name: str,
    dest_path: Path,
) -> Path:
    sums = parse_sha256sums(sha256sums_text)
    expected = sums.get(archive_name)
    if not expected:
        raise ValueError(f"Checksum entry missing for {archive_name} in SHA256SUMS")

    actual = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    if actual != expected:
        raise ValueError(
            f"SHA-256 mismatch for {archive_name}: expected {expected}, got {actual}"
        )

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    extracted = False
    if archive_name.endswith(".tar.gz"):
        with tarfile.open(archive_path, "r:gz") as tf:
            for member in tf.getmembers():
                if member.isfile() and Path(member.name).name == exe_name:
                    src = tf.extractfile(member)
                    if src is None:
                        continue
                    dest_path.write_bytes(
                        _read_bounded(src, MAX_EXTRACTED_BYTES, f"Extracted {exe_name}")
                    )
                    extracted = True
                    break
    elif archive_name.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                if stat.S_ISLNK(info.external_attr >> 16):
                    continue
                if Path(info.filename).name == exe_name:
                    with zf.open(info, "r") as src:
                        dest_path.write_bytes(
                            _read_bounded(src, MAX_EXTRACTED_BYTES, f"Extracted {exe_name}")
                        )
                    extracted = True
                    break
    else:
        raise ValueError(f"Unsupported archive format: {archive_name}")

    if not extracted:
        raise ValueError(f"Executable {exe_name} not found inside {archive_name}")

    if os.name != "nt":
        mode = dest_path.stat().st_mode
        dest_path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return dest_path


def _validate_https_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError(f"Refusing non-HTTPS download URL: {url}")
    return url


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        _validate_https_url(resolved)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _fetch_bytes(url: str, max_bytes: int = MAX_DOWNLOAD_BYTES) -> bytes:
    _validate_https_url(url)
    opener = urllib.request.build_opener(_HttpsOnlyRedirectHandler())
    req = urllib.request.Request(url, headers={"User-Agent": "trysniff-action"})
    with opener.open(req, timeout=60) as resp:
        final_url = resp.geturl()
        if final_url:
            _validate_https_url(final_url)
        return _read_bounded(resp, max_bytes, f"Download {url}")


def build_candidate_base_urls(server_url: str, repo: str, tag: str) -> list[str]:
    """Return ordered HTTPS release download base URLs, adding github.com fallback for GHES Connect."""
    clean_server = _validate_https_url(server_url.rstrip("/"))
    urls = [f"{clean_server}/{repo}/releases/download/{tag}"]
    if repo == "trysniff/sniff" and clean_server.lower() != "https://github.com":
        urls.append(f"https://github.com/{repo}/releases/download/{tag}")
    return urls


def verify_build_attestation(
    archive_path: Path,
    repo: str,
    *,
    tag: str | None = None,
    require: bool = False,
) -> None:
    """Optionally verify GitHub SLSA build provenance attestation via `gh attestation verify`."""
    gh = shutil.which("gh")
    if not gh:
        if require:
            raise ValueError("gh CLI is required for build attestation verification but was not found")
        return
    cmd = [
        gh,
        "attestation",
        "verify",
        str(archive_path),
        "--repo",
        repo,
        "--signer-workflow",
        f"{repo}/.github/workflows/release.yml",
        "--deny-self-hosted-runners",
    ]
    if tag:
        cmd.extend(["--source-ref", f"refs/tags/{tag}"])
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=60,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        if require:
            raise ValueError(f"SLSA attestation verification failed for {archive_path.name}: {exc}") from exc
        print(
            f"Sniff notice: skipping optional SLSA attestation check ({exc}).",
            file=sys.stderr,
        )
        return
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        if require:
            raise ValueError(f"SLSA attestation verification failed for {archive_path.name}: {detail}")
        print(
            f"Sniff notice: skipping optional SLSA attestation check ({detail or 'gh unavailable'}).",
            file=sys.stderr,
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--runner-os", required=True)
    parser.add_argument("--runner-arch", required=True)
    parser.add_argument("--dest-dir", type=Path, required=True)
    parser.add_argument("--repo", default="trysniff/sniff")
    args = parser.parse_args()

    tag = args.tag.strip()
    if not tag.startswith("v"):
        print(f"Action ref '{tag}' is not a release tag; falling back to source build.", file=sys.stderr)
        return 10
    if not _VALID_TAG_RE.fullmatch(tag) or ".." in tag:
        print(f"Invalid release tag '{tag}'; falling back to source build.", file=sys.stderr)
        return 10

    repo = args.repo.strip()
    if not _VALID_REPO_RE.fullmatch(repo) or ".." in repo:
        print(f"Invalid repository slug '{repo}'.", file=sys.stderr)
        return 1

    runner_os = args.runner_os.strip()
    runner_arch = args.runner_arch.strip()
    if runner_os == "Linux" and _is_musl_linux():
        print(
            "Detected musl Linux environment; prebuilt glibc binary is incompatible — falling back to source build.",
            file=sys.stderr,
        )
        return 10

    resolved = resolve_target(runner_os, runner_arch)
    if resolved is None:
        print(
            f"No prebuilt target mapping for {runner_os}/{runner_arch}; falling back to source build.",
            file=sys.stderr,
        )
        return 10

    target, ext, exe_name = resolved
    archive_name = f"sniff-{tag}-{target}.{ext}"
    server_url = (os.environ.get("GITHUB_SERVER_URL") or "https://github.com").strip()
    try:
        candidate_bases = build_candidate_base_urls(server_url, repo, tag)
    except ValueError as exc:
        print(f"Failed downloading prebuilt binary: {exc}", file=sys.stderr)
        return 1

    sums_text: str | None = None
    archive_bytes: bytes | None = None
    last_err: Exception | None = None
    for idx, base_url in enumerate(candidate_bases):
        sums_text = None
        archive_bytes = None
        has_fallback = idx + 1 < len(candidate_bases)
        try:
            sums_text = _fetch_bytes(f"{base_url}/SHA256SUMS", max_bytes=1024 * 1024).decode("utf-8")
            archive_bytes = _fetch_bytes(f"{base_url}/{archive_name}")
            break
        except ValueError as exc:
            print(f"Failed downloading prebuilt binary: {exc}", file=sys.stderr)
            return 1
        except urllib.error.HTTPError as exc:
            last_err = exc
            if exc.code == 404 or (has_fallback and exc.code in (401, 403)):
                continue
            print(f"Failed downloading prebuilt binary ({exc.code}): {exc}", file=sys.stderr)
            return 1
        except Exception as exc:
            last_err = exc
            continue

    if sums_text is None or archive_bytes is None:
        if isinstance(last_err, urllib.error.HTTPError) and last_err.code == 404:
            print(
                f"Prebuilt asset {archive_name} not found on release {tag} (HTTP 404); falling back to source build.",
                file=sys.stderr,
            )
            return 10
        print(f"Failed downloading prebuilt binary: {last_err}", file=sys.stderr)
        return 1

    require_att = os.environ.get("SNIFF_REQUIRE_ATTESTATION", "").strip().lower() in ("1", "true", "yes")
    verify_att = require_att or os.environ.get("SNIFF_VERIFY_ATTESTATION", "").strip().lower() in ("1", "true", "yes")

    with tempfile.TemporaryDirectory(prefix="sniff-dl-") as td:
        archive_path = Path(td) / archive_name
        archive_path.write_bytes(archive_bytes)
        try:
            if verify_att:
                verify_build_attestation(archive_path, repo, tag=tag, require=require_att)
            dest_bin = args.dest_dir / exe_name
            verify_and_extract(archive_path, archive_name, sums_text, exe_name, dest_bin)
        except ValueError as exc:
            print(f"Failed verifying prebuilt binary: {exc}", file=sys.stderr)
            return 1

    print(str(dest_bin))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
