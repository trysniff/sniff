<div align="center">
  <img src="assets/sniff-logo.svg" alt="Sniff logo" width="96" />
  <h1>Sniff</h1>
  <p><strong>Whole-repo structural slop and drift analyzer for TypeScript/JavaScript, Python, and Rust.</strong></p>
  <p>
    <a href="https://crates.io/crates/sniff-cli"><img src="https://img.shields.io/crates/v/sniff-cli.svg" alt="crates.io version"></a>
    <a href="https://docs.rs/sniff-cli"><img src="https://img.shields.io/docsrs/sniff-cli.svg" alt="docs.rs"></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="Apache-2.0 license"></a>
  </p>
</div>

Sniff parses your entire repository in pure Rust (`oxc_parser`, `rustpython-parser`, `syn`) — with zero language-server or runtime setup — to catch cross-file **slop and drift** that single-file linters and diff-only reviewers miss:

- **Duplicated domain knowledge (`S8`):** The same allowed-value lists, validation regexes, or structural schemas re-declared in multiple files instead of sharing a single source of truth.
- **Scattered helpers & behavioral drift (`S9`):** The same small utility re-implemented across 3+ files, highlighting where copies have started to diverge (throw vs. return empty/null, async vs. sync, arity) and pointing to a canonical copy.
- **Semantic clones (`S3`):** Copy-pasted or half-migrated routines across files matched on normalized RVSDG dataflow/control-flow structure rather than raw formatting.
- **Dead plumbing (`S1`, `S2`, `S4`):** Unreferenced internal helpers, parameters that receive the exact same constant across every caller in the repo, and pointless single-caller pass-through wrappers.
- **Broken cross-caller contracts (`--check contracts`):** Deterministic contract violations, missing guards present in a twin routine (`D1`), unawaited async calls (`D2`), and swallowed errors around mutations (`D3`).

With **`--since <rev>`**, Sniff compares your repository against any baseline commit or tag in memory and reports **only newly introduced findings and grown duplications** (`[New since <rev>]` / `[Grew M -> N files]`), staying silent when nothing drifted.

---

## Privacy & Execution Modes

Sniff runs in two modes:

1. **Offline mode (`--offline`, `$0`, zero network calls):** Runs deterministic static analysis completely locally — no API key required and no source code leaves your machine.
2. **Online mode (default when an API key is configured):** The engine filters out the noise statically first, then sends **only minimal code slices** (one focused yes/no verification question per candidate) to an OpenAI-compatible chat-completions endpoint to reject intentional boundaries and coincidental matches.
   - **Default provider:** DeepSeek (`https://api.deepseek.com/v1/chat/completions`, model `deepseek-chat`).
   - **Any OpenAI-compatible model works:** Point `SNIFF_ENDPOINT`, `SNIFF_MODEL`, and `SNIFF_API_KEY` at OpenAI, OpenRouter, Gemini (OpenAI-compatible endpoint), Groq, Together, or a local Ollama / vLLM server.
   - Check your provider's data-retention policy before running online mode on private repositories. `sniff doctor` and `sniff --offline` never contact the network.

---

## Quickstart

Install [Rust](https://rustup.rs), then install Sniff:

```console
cargo install sniff-cli --locked
```

### Run offline (`$0`, no API key)

```console
# Check discovered files and local configuration (offline).
sniff doctor

# Scan a repository for structural slop offline.
sniff --offline --check slop

# Report only new or grown slop introduced since a tag or commit.
sniff --offline --since v0.4.0 --check slop
```

### Run with binary-oracle verification (online)

Configure any OpenAI-compatible provider via environment variables or `.env`:

```dotenv
# DeepSeek (default endpoint & model)
SNIFF_API_KEY=your-api-key
SNIFF_ENDPOINT=https://api.deepseek.com/v1/chat/completions
SNIFF_MODEL=deepseek-chat
```

<details>
<summary>Other OpenAI-compatible provider examples (OpenAI, OpenRouter, local Ollama)</summary>

**OpenAI**
```dotenv
SNIFF_API_KEY=your-openai-key
SNIFF_ENDPOINT=https://api.openai.com/v1/chat/completions
SNIFF_MODEL=gpt-4o-mini
```

**OpenRouter**
```dotenv
SNIFF_API_KEY=your-openrouter-key
SNIFF_ENDPOINT=https://openrouter.ai/api/v1/chat/completions
SNIFF_MODEL=deepseek/deepseek-chat
```

**Local Ollama (stays 100% on your machine)**
```dotenv
SNIFF_API_KEY=ollama
SNIFF_ENDPOINT=http://localhost:11434/v1/chat/completions
SNIFF_MODEL=qwen2.5-coder:14b
```

</details>

Then run a delta sweep or full scan:

```console
# Delta sweep: only new or grown slop since a baseline commit or tag.
sniff --since HEAD~15 --check slop --budget-usd 0.05

# Scope findings to files changed vs. main (while indexing the full repo).
sniff --diff main

# Scope to specific paths and emit JSON.
sniff --only src/api --format json --output sniff-report.json

# Full scan (broken contracts + structural slop, writes sniff-report.md).
sniff --budget-usd 0.25

# Snapshot existing findings and suppress them on future runs.
sniff --write-baseline .sniff-baseline.json
sniff --baseline .sniff-baseline.json
```

---

## GitHub Action (`sniff --since`)

Sniff includes a stateless composite GitHub Action (`action.yml`) for **release PRs**, **release tags**, and **manual sweeps** — no tracking issues or hidden repository state. See [tools/action/README.md](tools/action/README.md) for all inputs and trigger examples.

```yaml
name: Release Slop Check

on:
  pull_request:
    branches: [release, main]

permissions:
  contents: read
  pull-requests: write

jobs:
  sniff:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          fetch-depth: 0

      - uses: dtolnay/rust-toolchain@stable

      - uses: trysniff/sniff@main
        with:
          check: slop
          api_key: ${{ secrets.SNIFF_API_KEY }}
          budget_usd: "0.10"
          report_mode: pr-comment
```

---

## Benchmark Summary

Evaluated on **50 strictly unseen open-source repositories** (20 TypeScript/JS, 20 Python, 10 Rust — including 13 clean libraries as negative controls) across **199 sequential 15-commit `--since` sweeps** (2,985 commits) using `deepseek-chat`:

- **Total oracle spend:** `$0.09` across all 199 sweeps (`218` queries)
- **Independent agent audit of all 142 surfaced findings:** `100` `FIX` (`70.4%`), `34` factually true / leave (`23.9%`), `8` false positives (`5.6%` on the frozen pre-fix binary)
- **Clean-library controls:** `0` `FIX` findings across the clean library controls that completed on the frozen baseline (`4` TS, `5` Python, `3` Rust)

---

## Configuration & Inline Suppressions

Optional repo-level settings live in `sniff.config.toml` (for ignore globs, default model, and endpoint). Individual findings can be suppressed inline with `// sniff-ignore` or `# sniff-ignore` (optionally scoped by kind, e.g. `// sniff-ignore s8-duplicated-knowledge`).

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [TRADEMARKS.md](TRADEMARKS.md) for trademark guidelines regarding the Sniff name and logo.
