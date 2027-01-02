import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import stage_packages  # noqa: E402


REPO_ROOT = Path(__file__).resolve().parents[2]


class TestStageNpmPackages(unittest.TestCase):
    def _make_fake_binaries(self, root: Path) -> Path:
        bins = root / "bins"
        for plat in stage_packages.PLATFORMS:
            target_dir = bins / plat["target"]
            target_dir.mkdir(parents=True, exist_ok=True)
            (target_dir / plat["exe"]).write_bytes(b"fake-sniff-binary")
        return bins

    def test_stages_all_six_platform_packages_and_wrapper(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            bins = self._make_fake_binaries(tmp)
            out = tmp / "staged"
            version = stage_packages.read_cargo_version(REPO_ROOT)

            dirs = stage_packages.stage_packages(REPO_ROOT, bins, out, f"v{version}")
            self.assertEqual(len(dirs), 7)
            self.assertEqual(dirs[-1].name, "sniff")

            wrapper = json.loads((out / "sniff" / "package.json").read_text(encoding="utf-8"))
            self.assertEqual(wrapper["name"], "@trysniff/sniff")
            self.assertEqual(wrapper["version"], version)
            self.assertEqual(wrapper["license"], "Apache-2.0")
            self.assertEqual(wrapper["bin"], {"sniff": "bin/sniff.js"})
            self.assertEqual(len(wrapper["optionalDependencies"]), 6)
            staged_launcher = (out / "sniff" / "bin" / "sniff.js").read_bytes()
            self.assertNotIn(b"\r\n", staged_launcher, "staged sniff.js must use LF line endings")
            self.assertTrue(staged_launcher.startswith(b"#!/usr/bin/env node\n"))

            for plat in stage_packages.PLATFORMS:
                self.assertEqual(wrapper["optionalDependencies"][plat["pkg"]], version)
                pkg_dir = out / plat["dir"]
                pkg = json.loads((pkg_dir / "package.json").read_text(encoding="utf-8"))
                self.assertEqual(pkg["name"], plat["pkg"])
                self.assertEqual(pkg["version"], version)
                self.assertEqual(pkg["os"], plat["os"])
                self.assertEqual(pkg["cpu"], plat["cpu"])
                self.assertTrue((pkg_dir / "bin" / plat["exe"]).is_file())
                self.assertTrue((pkg_dir / "LICENSE").is_file())

    def test_rejects_version_mismatch_against_cargo_toml(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            bins = self._make_fake_binaries(tmp)
            with self.assertRaisesRegex(ValueError, "does not match Cargo.toml"):
                stage_packages.stage_packages(REPO_ROOT, bins, tmp / "staged", "99.99.99")

    def test_normalizes_crlf_launcher_to_lf_when_staging(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            fake_repo = tmp / "repo"
            (fake_repo / "npm" / "sniff" / "bin").mkdir(parents=True)
            (fake_repo / "Cargo.toml").write_text('[package]\nname = "sniff-cli"\nversion = "0.5.3"\n', encoding="utf-8")
            (fake_repo / "LICENSE").write_text("Apache-2.0\n", encoding="utf-8")
            (fake_repo / "README.md").write_text("# Sniff\n", encoding="utf-8")
            (fake_repo / "npm" / "sniff" / "bin" / "sniff.js").write_bytes(
                b"#!/usr/bin/env node\r\nconsole.log('hi');\r\n"
            )
            bins = self._make_fake_binaries(tmp)
            out = tmp / "staged"
            stage_packages.stage_packages(fake_repo, bins, out, "v0.5.3")
            staged_bytes = (out / "sniff" / "bin" / "sniff.js").read_bytes()
            self.assertEqual(staged_bytes, b"#!/usr/bin/env node\nconsole.log('hi');\n")

    def test_launcher_invokes_override_binary_when_node_is_available(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        launcher = REPO_ROOT / "npm" / "sniff" / "bin" / "sniff.js"
        env = dict(os.environ)
        env["SNIFF_BINARY_PATH"] = node
        res = subprocess.run(
            [node, str(launcher), "-e", "console.log('sniff-launcher-ok')"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("sniff-launcher-ok", res.stdout)

        # Propagates non-zero child exit codes cleanly.
        res_nz = subprocess.run(
            [node, str(launcher), "-e", "process.exit(7)"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(res_nz.returncode, 7)

        # Missing binary exits with code 2 and a clear error message.
        bad_env = dict(os.environ)
        bad_env["SNIFF_BINARY_PATH"] = str(Path(tempfile.gettempdir()) / "nonexistent-sniff-bin-xyz")
        res_missing = subprocess.run(
            [node, str(launcher), "--version"],
            env=bad_env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(res_missing.returncode, 2)
        self.assertIn("Failed to launch Sniff binary", res_missing.stderr)


if __name__ == "__main__":
    unittest.main()
