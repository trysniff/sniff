#!/usr/bin/env node
"use strict";

const { spawnSync } = require("node:child_process");
const path = require("node:path");

const PLATFORM_PACKAGES = {
  "linux-x64": { pkg: "@trysniff/sniff-linux-x64-gnu", bin: "bin/sniff" },
  "linux-arm64": { pkg: "@trysniff/sniff-linux-arm64-gnu", bin: "bin/sniff" },
  "darwin-x64": { pkg: "@trysniff/sniff-darwin-x64", bin: "bin/sniff" },
  "darwin-arm64": { pkg: "@trysniff/sniff-darwin-arm64", bin: "bin/sniff" },
  "win32-x64": { pkg: "@trysniff/sniff-win32-x64-msvc", bin: "bin/sniff.exe" },
  "win32-arm64": { pkg: "@trysniff/sniff-win32-arm64-msvc", bin: "bin/sniff.exe" },
};

function resolveBinary() {
  const override = process.env.SNIFF_BINARY_PATH;
  if (override && override.trim()) {
    return override.trim();
  }

  const key = `${process.platform}-${process.arch}`;
  const entry = PLATFORM_PACKAGES[key];
  if (!entry) {
    console.error(
      `Unsupported platform for @trysniff/sniff: ${key} (note: musl/Alpine Linux is not prebuilt).\n` +
        `Install from source instead: cargo install sniff-cli --locked`
    );
    process.exit(2);
  }

  try {
    const pkgJsonPath = require.resolve(`${entry.pkg}/package.json`);
    return path.join(path.dirname(pkgJsonPath), entry.bin);
  } catch (err) {
    console.error(
      `Could not find native Sniff binary package "${entry.pkg}" for ${key}.\n` +
        `Make sure optional dependencies are enabled (do not pass --no-optional; note: musl/Alpine Linux is not prebuilt), ` +
        `or install via Cargo: cargo install sniff-cli --locked\n` +
        `Details: ${err && err.message ? err.message : err}`
    );
    process.exit(2);
  }
}

const binPath = resolveBinary();
const result = spawnSync(binPath, process.argv.slice(2), {
  stdio: "inherit",
  windowsHide: false,
});

if (result.error) {
  console.error(`Failed to launch Sniff binary (${binPath}): ${result.error.message}`);
  process.exit(2);
}

if (result.signal) {
  process.kill(process.pid, result.signal);
}

process.exit(result.status === null ? 2 : result.status);
