import hashlib
import io
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import download_binary  # noqa: E402


class TestDownloadBinary(unittest.TestCase):
    def test_verify_and_extract_tar_gz_and_rejects_bad_checksum(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            archive = root / "sniff-v0.5.1-x86_64-unknown-linux-gnu.tar.gz"
            payload = b"#!/bin/sh\necho sniff-ok\n"
            with tarfile.open(archive, "w:gz") as tf:
                info = tarfile.TarInfo("bin/sniff")
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))

            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            sums = f"{digest}  {archive.name}\n"

            dest = root / "out" / "sniff"
            extracted = download_binary.verify_and_extract(
                archive, archive.name, sums, "sniff", dest
            )
            self.assertEqual(extracted.read_bytes(), payload)

            bad_sums = f"{'0' * 64}  {archive.name}\n"
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                download_binary.verify_and_extract(
                    archive, archive.name, bad_sums, "sniff", root / "out2" / "sniff"
                )

    def test_verify_and_extract_zip_windows(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            archive = root / "sniff-v0.5.1-x86_64-pc-windows-msvc.zip"
            payload = b"MZ-fake-pe"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("sniff.exe", payload)

            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            sums = f"{digest}  {archive.name}\n"

            dest = root / "out" / "sniff.exe"
            extracted = download_binary.verify_and_extract(
                archive, archive.name, sums, "sniff.exe", dest
            )
            self.assertEqual(extracted.read_bytes(), payload)

    def test_target_map_covers_all_six_runner_platforms(self):
        for pair in [
            ("Linux", "X64"),
            ("Linux", "ARM64"),
            ("macOS", "X64"),
            ("macOS", "ARM64"),
            ("Windows", "X64"),
            ("Windows", "ARM64"),
        ]:
            self.assertIsNotNone(download_binary.resolve_target(*pair))
        self.assertIsNone(download_binary.resolve_target("FreeBSD", "X64"))

    def test_rejects_zip_symlinks_oversized_entries_and_invalid_tag_or_repo(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            archive = root / "sniff-v0.5.3-x86_64-pc-windows-msvc.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                info = zipfile.ZipInfo("sniff.exe")
                info.external_attr = (0o120777) << 16  # symlink
                zf.writestr(info, b"/etc/passwd")
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            sums = f"{digest}  {archive.name}\n"
            with self.assertRaisesRegex(ValueError, "not found"):
                download_binary.verify_and_extract(
                    archive, archive.name, sums, "sniff.exe", root / "out" / "sniff.exe"
                )

            with self.assertRaisesRegex(ValueError, "exceeds maximum size limit"):
                download_binary._read_bounded(io.BytesIO(b"A" * 20), 10, "test")

            # Invalid tag (path traversal) falls back with exit 10; invalid repo exits 1.
            old_argv = sys.argv[:]
            try:
                sys.argv = [
                    "download_binary.py",
                    "--tag",
                    "v1/../../evil",
                    "--runner-os",
                    "Linux",
                    "--runner-arch",
                    "X64",
                    "--dest-dir",
                    str(root / "bin"),
                ]
                self.assertEqual(download_binary.main(), 10)

                sys.argv = [
                    "download_binary.py",
                    "--tag",
                    "v0.5.3",
                    "--runner-os",
                    "Linux",
                    "--runner-arch",
                    "X64",
                    "--dest-dir",
                    str(root / "bin"),
                    "--repo",
                    "bad/repo/extra",
                ]
                self.assertEqual(download_binary.main(), 1)
            finally:
                sys.argv = old_argv

    def test_enforces_https_only_urls_redirects_and_ghes_fallback(self):
        import os
        import subprocess
        import urllib.error
        import urllib.request
        from unittest import mock

        for bad_url in (
            "http://github.com/trysniff/sniff/releases/download/v0.5.3/SHA256SUMS",
            "file:///etc/passwd",
            "ftp://example.com/a.tar.gz",
            "https://",
            "https://:443/foo",
        ):
            with self.assertRaisesRegex(ValueError, "non-HTTPS"):
                download_binary._validate_https_url(bad_url)

        handler = download_binary._HttpsOnlyRedirectHandler()
        req = urllib.request.Request("https://github.com/trysniff/sniff/releases/download/v0.5.3/a.tar.gz")
        with self.assertRaisesRegex(ValueError, "non-HTTPS"):
            handler.redirect_request(req, None, 302, "Found", {}, "http://evil.example/a.tar.gz")
        with self.assertRaisesRegex(ValueError, "non-HTTPS"):
            handler.redirect_request(req, None, 302, "Found", {}, "file:///etc/passwd")

        # GHES server URL falls back to https://github.com when repo is trysniff/sniff,
        # but NOT for private/custom repos.
        self.assertEqual(
            download_binary.build_candidate_base_urls("https://ghes.corp.example", "trysniff/sniff", "v0.5.3"),
            [
                "https://ghes.corp.example/trysniff/sniff/releases/download/v0.5.3",
                "https://github.com/trysniff/sniff/releases/download/v0.5.3",
            ],
        )
        self.assertEqual(
            download_binary.build_candidate_base_urls("https://ghes.corp.example", "corp/fork", "v0.5.3"),
            ["https://ghes.corp.example/corp/fork/releases/download/v0.5.3"],
        )

        # verify_build_attestation: optional mode handles missing gh, non-zero exit, and timeout gracefully;
        # required mode fails closed with ValueError.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_archive = root / "sniff-v0.5.3-x86_64-unknown-linux-gnu.tar.gz"
            fake_archive.write_bytes(b"fake")

            with mock.patch("shutil.which", return_value=None):
                download_binary.verify_build_attestation(fake_archive, "trysniff/sniff", require=False)
                with self.assertRaisesRegex(ValueError, "gh CLI is required"):
                    download_binary.verify_build_attestation(fake_archive, "trysniff/sniff", require=True)

            with mock.patch("shutil.which", return_value="/usr/bin/gh"):
                fail_proc = subprocess.CompletedProcess(["gh"], 1, "", "no attestation")
                with mock.patch("subprocess.run", return_value=fail_proc) as run_mock:
                    download_binary.verify_build_attestation(
                        fake_archive, "trysniff/sniff", tag="v0.5.3", require=False
                    )
                    cmd = run_mock.call_args[0][0]
                    self.assertIn("--signer-workflow", cmd)
                    self.assertIn("trysniff/sniff/.github/workflows/release.yml", cmd)
                    self.assertIn("--deny-self-hosted-runners", cmd)
                    self.assertIn("--source-ref", cmd)
                    self.assertIn("refs/tags/v0.5.3", cmd)
                    with self.assertRaisesRegex(ValueError, "SLSA attestation verification failed"):
                        download_binary.verify_build_attestation(
                            fake_archive, "trysniff/sniff", tag="v0.5.3", require=True
                        )

                with mock.patch(
                    "subprocess.run",
                    side_effect=subprocess.TimeoutExpired(["gh"], 60),
                ):
                    download_binary.verify_build_attestation(fake_archive, "trysniff/sniff", require=False)
                    with self.assertRaisesRegex(ValueError, "SLSA attestation verification failed"):
                        download_binary.verify_build_attestation(fake_archive, "trysniff/sniff", require=True)

            # main() fails closed with exit 1 on non-HTTPS GITHUB_SERVER_URL, and falls back from
            # GHES HTTP 403 to https://github.com for trysniff/sniff.
            payload = b"#!/bin/sh\necho ok\n"
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                info = tarfile.TarInfo("sniff")
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            tar_bytes = buf.getvalue()
            tar_sha = hashlib.sha256(tar_bytes).hexdigest()
            sums_bytes = f"{tar_sha}  sniff-v0.5.3-x86_64-unknown-linux-gnu.tar.gz\n".encode("utf-8")

            old_argv = sys.argv[:]
            try:
                sys.argv = [
                    "download_binary.py",
                    "--tag",
                    "v0.5.3",
                    "--runner-os",
                    "Linux",
                    "--runner-arch",
                    "X64",
                    "--dest-dir",
                    str(root / "out-http"),
                ]
                with (
                    mock.patch.dict(os.environ, {"GITHUB_SERVER_URL": "http://insecure.example"}, clear=False),
                    mock.patch.object(download_binary, "_is_musl_linux", return_value=False),
                ):
                    self.assertEqual(download_binary.main(), 1)

                fetched_urls: list[str] = []

                def fake_fetch(url: str, max_bytes: int = download_binary.MAX_DOWNLOAD_BYTES) -> bytes:
                    fetched_urls.append(url)
                    if url.startswith("https://ghes.corp.example/"):
                        raise urllib.error.HTTPError(url, 403, "Forbidden", hdrs=None, fp=None)
                    if url.endswith("/SHA256SUMS"):
                        return sums_bytes
                    return tar_bytes

                sys.argv = [
                    "download_binary.py",
                    "--tag",
                    "v0.5.3",
                    "--runner-os",
                    "Linux",
                    "--runner-arch",
                    "X64",
                    "--dest-dir",
                    str(root / "out-ghes"),
                ]
                with (
                    mock.patch.dict(os.environ, {"GITHUB_SERVER_URL": "https://ghes.corp.example"}, clear=False),
                    mock.patch.object(download_binary, "_is_musl_linux", return_value=False),
                    mock.patch.object(download_binary, "_fetch_bytes", side_effect=fake_fetch),
                ):
                    self.assertEqual(download_binary.main(), 0)
                self.assertEqual(
                    fetched_urls,
                    [
                        "https://ghes.corp.example/trysniff/sniff/releases/download/v0.5.3/SHA256SUMS",
                        "https://github.com/trysniff/sniff/releases/download/v0.5.3/SHA256SUMS",
                        "https://github.com/trysniff/sniff/releases/download/v0.5.3/sniff-v0.5.3-x86_64-unknown-linux-gnu.tar.gz",
                    ],
                )
                self.assertEqual((root / "out-ghes" / "sniff").read_bytes(), payload)
            finally:
                sys.argv = old_argv


if __name__ == "__main__":
    unittest.main()
