# Sniff CLI Usage & Configuration

This reference covers full CLI flags, OpenAI-compatible provider setup, baselines, `sniff.config.toml`, and inline suppressions. For installation and basic usage, see [README.md](README.md).

## Commands & Flags

### Environment check

```console
# Validate config, file discovery, and API setup without contacting the network
sniff doctor

# Machine-readable JSON diagnostics (suppresses ASCII banner)
sniff --format json doctor
```

### Scoping & output formats

Sniff always indexes the full repository so cross-file references stay accurate, even when output is scoped to a subset of files (`--diff` and `--since` are mutually exclusive):

```console
# Report only findings in files changed vs. main
sniff --diff main --check slop

# Report only newly introduced or grown findings since a git commit or tag
sniff --since HEAD~15 --check slop

# Report only findings matching specific paths (repeatable)
sniff --only src/api --only src/core --check slop

# Emit JSON to stdout and write sniff-report.json (missing parent directories are created automatically)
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

# Cap oracle calls or spend per run
sniff --max-queries 24 --budget-usd 0.10

# Opt-in online Type-4 semantic reinvention check (S10: same job written differently across files)
# Distills cached Job Cards under .git/sniff-cache/ (~2-3 cents/repo on DeepSeek Flash; skipped with --offline)
sniff --semantic --check slop --budget-usd 0.15

# $0 local deterministic analysis (no API key, no network; findings marked [UNVERIFIED])
sniff --offline --check slop
```

> **Note on `--budget-usd`:** Cost estimates use built-in model rates (DeepSeek, OpenAI, Claude, Gemini) and treat localhost/loopback endpoints (such as local Ollama) as `$0.00`. Unknown cloud models fall back to DeepSeek reference rates.

### Exit codes

- `0`: Clean scan (0 findings), `sniff doctor` succeeded, or `--write-baseline` completed.
- `1`: One or more findings (or offline candidates) were reported.
- `2`: Fatal CLI/config/git error, or every online oracle request failed so candidates could not be verified.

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

Online mode works with any OpenAI-compatible chat completions endpoint via environment variables or a `.env` file (`<repo_root>/.env` is loaded first, falling back to the current working directory `.env`; pass `--skip-dotenv` to disable `.env` loading). API keys are resolved in order: `SNIFF_API_KEY`, then `DEEPSEEK_API_KEY`, then `OPENAI_API_KEY`. When `OPENAI_API_KEY` is used without an explicit `SNIFF_ENDPOINT`, Sniff defaults to `https://api.openai.com/v1/chat/completions` (`gpt-4o-mini`) instead of DeepSeek.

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

Place an optional `sniff.config.toml` at your repository root to customize ignored paths or set a default model/endpoint. `ignore` entries support single directory segments (`"dist"`), multi-segment paths (`"packages/legacy"`), and extension suffix globs (`"*.gen.ts"`):

```toml
ignore = [
  "node_modules", "dist", "build", ".git", "coverage",
  "__pycache__", ".venv", "vendor", "target",
  "packages/legacy", "*.gen.ts",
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

Suppress individual findings on the same line or the line immediately above using either space/colon-separated or bracketed rule IDs — full slugs or short rule prefixes (`s8`, `s9`, `d1`, `a3`) — or use bare `sniff-ignore` to suppress all rules on that line/function:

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
