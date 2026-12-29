# Sniff CLI Usage & Configuration

This reference covers full CLI flags, OpenAI-compatible provider setup, baselines, `sniff.config.toml`, and inline suppressions. For installation and basic usage, see [README.md](README.md).

## Commands & Flags

### Environment check

```console
# Validate config, file discovery, and API setup without contacting the network
sniff doctor
```

### Scoping & output formats

Sniff always indexes the full repository so cross-file references stay accurate, even when output is scoped to a subset of files:

```console
# Report only findings in files changed vs. main
sniff --diff main --check slop

# Report only findings matching specific paths (repeatable)
sniff --only src/api --only src/core --check slop

# Emit JSON to stdout and write sniff-report.json (or a custom path)
sniff --format json --output sniff-report.json
```

### Check modes & budgets

```console
# Structural slop only (default recommendation for --since sweeps)
sniff --check slop

# Cross-caller contract checks only
sniff --check contracts

# Both contracts and slop (default when --check is omitted)
sniff --check all --budget-usd 0.25

# Cap oracle calls or spend per run
sniff --max-queries 24 --budget-usd 0.10

# Opt-in online Type-4 semantic reinvention check (same job written differently across files)
# Distills cached Job Cards under .git/sniff-cache/ (~2-3 cents/repo on DeepSeek Flash; skipped with --offline)
sniff --semantic --check slop --budget-usd 0.15

# $0 local deterministic analysis (no API key, no network; findings marked [UNVERIFIED])
sniff --offline --check slop
```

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

Online mode works with any OpenAI-compatible chat completions endpoint via environment variables or a `.env` file (pass `--skip-dotenv` to ignore `.env`):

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

Place an optional `sniff.config.toml` at your repository root to customize ignored paths or set a default model/endpoint:

```toml
ignore = [
  "node_modules", "dist", "build", ".git", "coverage",
  "__pycache__", ".venv", "vendor", "target",
]

# Optional overrides (env vars SNIFF_MODEL / SNIFF_ENDPOINT take precedence)
# model = "deepseek-flash"

[llm]
# endpoint = "https://api.deepseek.com/v1/chat/completions"
```

---

## Inline Suppressions

Suppress individual findings on the same line or the line immediately above:

```ts
// sniff-ignore
// sniff-ignore s8-duplicated-knowledge
```

```python
# sniff-ignore
# sniff-ignore s9-scattered-helper
```
