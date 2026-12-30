<div align="center">
  <img src="https://raw.githubusercontent.com/trysniff/sniff/main/assets/sniff-logo.svg" alt="Sniff logo" width="96" />
  <h1>Sniff</h1>
  <p><strong>Whole-repo structural slop and drift analyzer for TypeScript/JavaScript, Python, and Rust.</strong></p>
  <p>
    <a href="https://www.npmjs.com/package/@trysniff/sniff"><img src="https://img.shields.io/npm/v/%40trysniff%2Fsniff.svg" alt="npm version"></a>
    <a href="https://crates.io/crates/sniff-cli"><img src="https://img.shields.io/crates/v/sniff-cli.svg" alt="crates.io version"></a>
    <a href="https://github.com/trysniff/sniff/actions/workflows/ci.yml"><img src="https://github.com/trysniff/sniff/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"></a>
    <a href="https://github.com/trysniff/sniff/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="Apache-2.0 license"></a>
  </p>
</div>

Sniff indexes your whole repository with zero language-server setup to catch cross-file duplication, behavioral drift, and dead plumbing.

### Example finding

From running `sniff --since 03862c4 --check slop` on `google-gemini/gemini-cli`:

> **`[MEDIUM]` `s9-scattered-helper`** — `packages/cli/src/config/extensions/extensionContentSummary.ts:208` (`isRecord`)
>
> - **Related location:** `packages/cli/src/utils/settingsUtils.ts:126` (`isRecord`)
> - **Proof fact:** `[Grew 8 -> 9 files since 03862c4]` Scattered helper `isRecord` duplicated across 9 files. Canonical candidate: `packages/cli/src/utils/settingsUtils.ts:126`.
> - **Analysis:** `isRecord` is re-implemented in 9 files with near-identical 3-line bodies. The canonical copy at `settingsUtils.ts:126` lacks the `!Array.isArray` check present in `extensionContentSummary.ts:208`, so the two already disagree on semantics.
> - **Actionable Fix:** Export a single `isRecord` and replace the 9 local copies with imports; standardize on the stricter `!Array.isArray(value)` implementation and audit call sites that relied on arrays passing.

---

## Quickstart

Run with `npx`:

```console
npx @trysniff/sniff --offline --check slop
```

Or install the native binary with [Cargo](https://rustup.rs) (or grab a prebuilt binary from [GitHub Releases](https://github.com/trysniff/sniff/releases)):

```console
cargo install sniff-cli --locked
```

```console
# Offline scan ($0, no API key, no network calls)
sniff --offline --check slop

# Delta sweep: report only new or grown slop since a commit or tag
sniff --since HEAD~15 --check slop --budget-usd 0.05

# Online scan with verification (default: DeepSeek deepseek-flash)
SNIFF_API_KEY=your-api-key sniff --check slop --budget-usd 0.10
```

See [USAGE.md](https://github.com/trysniff/sniff/blob/main/USAGE.md) for baselines, JSON output, `--diff` / `--only` scoping, `sniff doctor`, other OpenAI-compatible providers (OpenAI, OpenRouter, local Ollama), `sniff.config.toml`, and inline `sniff-ignore` suppressions.

---

## What Sniff Finds

- **Duplicated domain knowledge:** Allowed-value lists, validation regexes, or structural schemas re-declared in multiple files instead of sharing one source of truth.
- **Scattered helpers & drift:** The same utility re-implemented across 3+ files, highlighting where copies have started to diverge and pointing to a canonical copy.
- **Copy-pasted routines:** Near-identical functions across files matched on control-flow and dataflow structure rather than formatting.
- **Dead plumbing:** Unreferenced internal helpers, parameters that receive the same constant from every caller, and single-caller pass-through wrappers.
- **Delta sweeps (`--since <rev>`):** Compares against any baseline commit or tag in memory and reports only newly introduced findings and grown duplications, staying silent when nothing drifted.
- **Cross-caller contract checks (`--check contracts`):** Optional extra pass for missing guards present in a twin routine, unawaited async calls, and swallowed errors around mutations.

---

## Privacy

- **Offline (`--offline`):** Runs completely locally at `$0` — no API key required and no source code leaves your machine.
- **Online:** Filters candidates statically first, then sends code slices to your configured OpenAI-compatible provider (default: DeepSeek `deepseek-flash`).
- **Configuration:** Set `SNIFF_API_KEY`, `SNIFF_ENDPOINT`, and `SNIFF_MODEL` (via env vars or `.env`) to point at DeepSeek, OpenAI, OpenRouter, or a local Ollama/vLLM server — see [USAGE.md](https://github.com/trysniff/sniff/blob/main/USAGE.md).

---

## GitHub Action

Sniff ships a GitHub Action (`action.yml`) for running `--since` checks on pull requests and release tags. See [tools/action/README.md](https://github.com/trysniff/sniff/blob/main/tools/action/README.md) for workflow examples and inputs.

---

## Benchmark

Across **50 unseen open-source repos** (20 TypeScript/JS, 20 Python, 10 Rust) and **199 sequential 15-commit `--since` sweeps** in **online mode** (`deepseek-flash`), Sniff spent **`$0.09` total** (`218` queries) and surfaced **142 findings**. LLM review scored them as **100 worth fixing (70.4%)**, **34 true / leave as-is (23.9%)**, and **8 false positives (5.6%)** — offline mode skips verification and does not achieve the same precision.

---

## License

Licensed under the [Apache License, Version 2.0](https://github.com/trysniff/sniff/blob/main/LICENSE). See [TRADEMARKS.md](https://github.com/trysniff/sniff/blob/main/TRADEMARKS.md) for name and logo guidelines.
