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


if __name__ == "__main__":
    unittest.main()
