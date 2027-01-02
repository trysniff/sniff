#!/usr/bin/env node
"use strict";

const { spawn } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const PLATFORM_PACKAGES = {
  "linux-x64": { pkg: "@trysniff/sniff-linux-x64-gnu", bin: "bin/sniff" },
  "linux-arm64": { pkg: "@trysniff/sniff-linux-arm64-gnu", bin: "bin/sniff" },
  "darwin-x64": { pkg: "@trysniff/sniff-darwin-x64", bin: "bin/sniff" },
  "darwin-arm64": { pkg: "@trysniff/sniff-darwin-arm64", bin: "bin/sniff" },
  "win32-x64": { pkg: "@trysniff/sniff-win32-x64-msvc", bin: "bin/sniff.exe" },
  "win32-arm64": { pkg: "@trysniff/sniff-win32-arm64-msvc", bin: "bin/sniff.exe" },
};

function isMuslLinux() {
  if (process.platform !== "linux") {
    return false;
  }
  try {
    if (process.report && typeof process.report.getReport === "function") {
      const report = process.report.getReport();
      if (report && report.header && report.header.glibcVersionRuntime) {
        return false;
      }
    }
  } catch {
    // Fall through to filesystem detection.
  }
  if (fs.existsSync("/etc/alpine-release")) {
    return true;
  }
  try {
    return fs.readdirSync("/lib").some((name) => name.startsWith("ld-musl-"));
  } catch {
    return false;
  }
}

function resolveBinary() {
  const override = process.env.SNIFF_BINARY_PATH;
  if (override && override.trim()) {
    return override.trim();
  }

  if (isMuslLinux()) {
    console.error(
      "Detected musl/Alpine Linux, which is not supported by prebuilt glibc @trysniff/sniff binaries.\n" +
        "Install from source instead: cargo install sniff-cli --locked"
    );
    process.exit(2);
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
const child = spawn(binPath, process.argv.slice(2), {
  stdio: "inherit",
  windowsHide: false,
});

const FORWARDED_SIGNALS =
  process.platform === "win32" ? ["SIGINT", "SIGTERM"] : ["SIGINT", "SIGTERM", "SIGHUP"];
const signalHandlers = new Map();

function cleanupSignals() {
  for (const [sig, handler] of signalHandlers.entries()) {
    process.removeListener(sig, handler);
  }
  signalHandlers.clear();
}

for (const sig of FORWARDED_SIGNALS) {
  const handler = () => {
    try {
      child.kill(sig);
    } catch {
      // Child already exited.
    }
  };
  signalHandlers.set(sig, handler);
  process.on(sig, handler);
}

child.on("error", (err) => {
  cleanupSignals();
  console.error(`Failed to launch Sniff binary (${binPath}): ${err.message}`);
  process.exit(2);
});

child.on("exit", (code, signal) => {
  cleanupSignals();
  if (signal) {
    const sigNum = os.constants && os.constants.signals && os.constants.signals[signal];
    if (process.platform !== "win32" && typeof sigNum === "number") {
      process.exit(128 + sigNum);
    }
    process.exit(1);
  }
  process.exit(code === null ? 2 : code);
});
