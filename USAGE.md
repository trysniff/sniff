# Sniff CLI Usage & Configuration

This reference covers full CLI flags, OpenAI-compatible provider setup, baselines, `sniff.config.toml`, and inline suppressions. For installation and basic usage, see [README.md](README.md).

## Commands & Flags

### Environment check

```console
# Validate config, file discovery, and API setup without contacting the network (defaults to `.`)
sniff doctor [PATH]

# Machine-readable JSON diagnostics (suppresses ASCII banner)
sniff --format json doctor [PATH]
```

### Scoping & output formats

Every scan accepts an optional positional `[PATH]` argument (default: `.`) and always indexes the full repository so cross-file references stay accurate, even when output is scoped to a subset of files (`--diff` and `--since` are mutually exclusive). By default, scans write `sniff-report.md` (or `sniff-report.json` with `--format json`) to the current working directory when `[PATH]` is inside it, or to `<repo_root>/sniff-report.{md,json}` when scanning an external path, unless `--output <FILE>` is provided:

```console
# Scan a specific directory or repository path
sniff path/to/repo --offline --check slop

# Report only findings in files changed vs. main
sniff --diff main --check slop

# Report only newly introduced or grown findings since a git commit or tag
sniff --since HEAD~15 --check slop

# Report only findings matching specific paths (repeatable)
sniff --only src/api --only src/core --check slop

# Emit JSON to stdout and write reports/sniff-report.json (missing parent directories are created automatically)
sniff --format json --output reports/sniff-report.json
```

### Check modes, exploratory probes & budgets

```console
# Structural slop only (includes S9-Drift diverged 2-copy helpers and S11 repeated inline blocks)
sniff --check slop

# Cross-caller contract checks only
sniff --check contracts

# Both contracts and slop (default when --check is omitted)
sniff --check all --budget-usd 0.25

# Include exploratory slop heuristics (S5, S7, B1-B3), online open-boundary contract probes (OPEN),
# and in --offline mode unverified contract probes (A3, D1, D3, ResourceLeak)
sniff --include-open

# Cap oracle calls or spend per run (--max-queries defaults to 60 in CLI, 24 in GitHub Action)
sniff --max-queries 24 --budget-usd 0.10

# Opt-in online Type-4 semantic reinvention check (S10: same job written differently across files)
# On repos with <= 300 semantic-eligible functions (10-85 executable lines), distills up to 240
# functions into cached Job Cards under .git/sniff-cache/ (or OS user cache dir outside git repos);
# larger repos (> 300 eligible functions) use $0 local rare-callee IDF retrieval first. Skipped with --offline.
sniff --semantic --check slop --budget-usd 0.15

# $0 local deterministic analysis (no API key, no network; findings marked [UNVERIFIED])
sniff --offline --check slop
```

> **Note on `--budget-usd`:** Cost estimates use built-in model rates (DeepSeek, OpenAI, Claude, Gemini) and treat localhost/loopback endpoints (such as local Ollama) as `$0.00`. Unrecognized cloud models fall back to conservative commercial rates (`$2.00` input / `$8.00` output per 1M tokens) so `--budget-usd` does not underestimate spend.

### Exit codes

- `0`: Clean scan (0 findings with complete verification), `sniff doctor` succeeded, or `--write-baseline` completed.
- `1`: One or more findings (or offline candidates) were reported.
- `2`: Fatal CLI/config/git error, incomplete online verification (`oracle_errors > 0` or `--budget-usd` paused) with 0 findings (refusing to report Clean), or `--write-baseline` attempted during an incomplete online run.

### Baselines

Snapshot existing findings so future runs report only new issues:

```console
# Record current findings
sniff --write-baseline .sniff-baseline.json

# Suppress findings already present in the baseline
sniff --baseline .sniff-baseline.json
```

---

## Provider Configuration

Online mode works with any OpenAI-compatible chat completions endpoint via environment variables or a `.env` file. Precedence is: explicit process environment variables, then the current working directory `.env`, then `<repo_root>/.env` (pass `--skip-dotenv` to disable `.env` loading). API keys are resolved in order: `SNIFF_API_KEY`, then `DEEPSEEK_API_KEY`, then `OPENAI_API_KEY`. When `OPENAI_API_KEY` is used without an explicit `SNIFF_ENDPOINT`, Sniff defaults to `https://api.openai.com/v1/chat/completions` (`gpt-4o-mini`) instead of DeepSeek.

### Environment variables

| Variable | Scope | Purpose |
| :--- | :--- | :--- |
| `SNIFF_API_KEY` | CLI / Action | Primary API key for online LLM verification (takes precedence over `DEEPSEEK_API_KEY` and `OPENAI_API_KEY`). |
| `DEEPSEEK_API_KEY` / `OPENAI_API_KEY` | CLI | Fallback API keys; `OPENAI_API_KEY` defaults to OpenAI's endpoint (`gpt-4o-mini`). |
| `SNIFF_ENDPOINT` | CLI / Action | OpenAI-compatible chat completions base URL override. |
| `SNIFF_MODEL` | CLI / Action | Model name override (required in the GitHub Action whenever a custom `endpoint` is set). |
| `SNIFF_ALLOW_CONFIG_ENDPOINT` | CLI | Set to `1`/`true`/`yes` to allow non-default or non-HTTPS endpoints/models from a scanned repository's `sniff.config.toml` or `.env`. |
| `SNIFF_BINARY_PATH` | npm (`npx`) | Override the native `sniff` executable path launched by `@trysniff/sniff`. |
| `SNIFF_ACTION_BOT_LOGIN` | GitHub Action | Expected bot login used to match existing PR digest comments when `GET /user` is unavailable (defaults to `github-actions[bot]`). |
| `SNIFF_VERIFY_ATTESTATION` / `SNIFF_REQUIRE_ATTESTATION` | GitHub Action | Enable optional (`VERIFY`) or fail-closed (`REQUIRE`) SLSA build provenance verification via `gh attestation verify` on downloaded release binaries. |

### DeepSeek (default)

```dotenv
SNIFF_API_KEY=your-api-key
SNIFF_ENDPOINT=https://api.deepseek.com/v1/chat/completions
SNIFF_MODEL=deepseek-flash
```

### OpenAI

```dotenv
SNIFF_API_KEY=your-openai-key
SNIFF_ENDPOINT=https://api.openai.com/v1/chat/completions
SNIFF_MODEL=gpt-4o-mini
```

### OpenRouter

```dotenv
SNIFF_API_KEY=your-openrouter-key
SNIFF_ENDPOINT=https://openrouter.ai/api/v1/chat/completions
SNIFF_MODEL=deepseek/deepseek-chat
```

### Local Ollama (stays on your machine)

```dotenv
SNIFF_API_KEY=ollama
SNIFF_ENDPOINT=http://localhost:11434/v1/chat/completions
SNIFF_MODEL=qwen2.5-coder:14b
```

---

## Repository Config (`sniff.config.toml`)

Place an optional `sniff.config.toml` at your repository root (when `[PATH]` is inside a git repository, Sniff resolves the enclosing `.git` root and loads `<repo_root>/sniff.config.toml`; outside git repositories, directory targets load `<PATH>/sniff.config.toml`, while single-file targets walk upward for `Cargo.toml`, `pyproject.toml`, or `package.json` and fall back to the file's parent directory). Unknown fields are rejected (`deny_unknown_fields`).

Setting `ignore = [...]` **replaces** (rather than appends to) the built-in 15-entry default ignore list (`node_modules`, `.next`, `.turbo`, `.cache`, `dist`, `build`, `out`, `output`, `screenshots`, `.git`, `coverage`, `__pycache__`, `.venv`, `vendor`, `target`). `ignore` entries support single directory segments (`"dist"`), multi-segment paths (`"packages/legacy"`), and extension suffix globs (`"*.gen.ts"`). Separately from `ignore`, source discovery skips non-production trees (`tests/`, `test/`, `testing/`, `__tests__/`, `__testfixtures__/`, `e2e/`, `fixtures/`, `__fixtures__/`, `mocks/`, `__mocks__/`, `bench/`, `benches/`, `benchmarks/`, `examples/`, `sample/`, `samples/`, `demo/`, `demos/`, `cookbook/`, `cookbooks/`, `docs/`, `docs_src/`, `docs_site/`, `tutorials/`, `guides/`, `storybook/`, `stories/`, `scripts/`, `website/`, `types/`, `assets/`, `static/`, `_vendor/`, `venv/`, plus directories ending in `-bench`/`_bench`, `-benchmark`/`_benchmark`, `-benchmarks`/`_benchmarks`, `-testkit`/`_testkit`, `-e2e`/`_e2e`) and test/declaration/fixture filenames (`*.test.*`, `*.spec.*`, `*.stories.*`, `*.example.*`, `*.examples.*`, `*.min.*`, `*.d.ts`, `generated.rs`, `*_test.rs`, `*_tests.rs`, `tests.rs`, `*_test.py`, `test_*`, `test-*`, `conftest.py`, `fixtures.{rs,ts,py}`) — only a single-file `[PATH]` or explicit `--only` prefix un-skips matching path prefixes (nested test filenames remain skipped unless targeted as an exact file) — and unconditionally skips generated files, non-UTF-8 files, minified files containing lines longer than 2,000 bytes, and source files larger than 512 KB:

```toml
ignore = [
  "node_modules", ".next", ".turbo", ".cache", "dist", "build", "out",
  "output", "screenshots", ".git", "coverage", "__pycache__", ".venv",
  "vendor", "target", "packages/legacy", "*.gen.ts",
]

# Optional overrides (env vars SNIFF_MODEL / SNIFF_ENDPOINT take precedence)
# model = "deepseek-flash"

[llm]
# Custom repo-configured endpoints are blocked when using an environment API key
# unless SNIFF_ENDPOINT is set explicitly or SNIFF_ALLOW_CONFIG_ENDPOINT=1.
# endpoint = "https://api.deepseek.com/v1/chat/completions"
```

---

## Inline Suppressions

Suppress individual findings on the same line or the line immediately above using either space/colon-separated or bracketed rule IDs — full slugs or short rule prefixes (`s8`, `s9`, `d1`, `a3`). Use bare `sniff-ignore` (or `sniff-ignore *`, `sniff-ignore -- reason`, `sniff-ignore (reason)`) to suppress all rules on that line/function; unknown or malformed tokens in rule lists fail closed so typos like `// sniff-ignore sat` or `// sniff-ignore s8!` never act as wildcards:

```ts
// sniff-ignore
// sniff-ignore s8-duplicated-knowledge
// sniff-ignore s9
// sniff-ignore[s8-duplicated-knowledge, s9-scattered-helper]
```

```python
# sniff-ignore
# sniff-ignore s9-scattered-helper
# sniff-ignore[s9-scattered-helper]
```

Common rule IDs:
- **Slop:** `s1-passthrough-wrapper`, `s2-constant-plumbed-param`, `s3-semantic-clone`, `s4-dead-internal-helper`, `s5-ceremony-compression`, `s6-dead-defensive-branch`, `s7-single-impl-abstraction`, `s8-duplicated-knowledge`, `s9-scattered-helper`, `s10-semantic-reinvention`, `s11-repeated-inline-block`, `b1-control-flag-spaghetti`, `b2-mixed-concerns`, `b3-wheel-reinvention`
- **Contracts:** `sat-sentinel-violation`, `sat-contract-violation`, `a2-must-belief-contradiction`, `a3-missing-error-handling`, `a3-null-contract-outlier`, `d1-drifted-clone-missing-guard`, `d2-unawaited-async`, `d3-mutation-silent-swallow`, `resource-leak`, `open-contract-boundary`
