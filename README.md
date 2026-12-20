<div align="center">
  <h1>Sniff</h1>
  <p><strong>Compiler-backed slop finder for fast-moving codebases.</strong></p>
  <p>
    <a href="https://crates.io/crates/sniff-cli"><img src="https://img.shields.io/crates/v/sniff-cli.svg" alt="crates.io version"></a>
    <a href="https://docs.rs/sniff-cli"><img src="https://img.shields.io/docsrs/sniff-cli.svg" alt="docs.rs"></a>
    <img src="https://img.shields.io/badge/license-AGPL--3.0-blue.svg" alt="AGPL-3.0 license">
  </p>
</div>

Sniff is a daily repo driver for codebases moving at AI speed — combining pinned compiler semantic indexes, whole-repository structural graphs, and exhaustive LLM method reviews to find **slop** that works locally and passes tests, yet quietly bloats or drifts the repository:

> Unnecessary or misleading implementation machinery that superficially
> satisfies a task while transferring disproportionate comprehension,
> verification, or change burden to future developers.

It does not matter whether AI or a human wrote the code. Sniff is not an
AI-authorship detector, security scanner, bug finder, linter, generic
maintainability score, architecture-opinion engine, IDE, automatic refactoring
tool, or PR reviewer.

Active development and validation focus on **Python** and **TypeScript/JavaScript**.
Existing Rust, Go, and Kotlin support is retained, though those analyzer paths are
not part of the active validation scope.

> **Privacy notice:** A normal Sniff scan sends source code to the LLM endpoint
> you configure. Check your provider's retention and training policy before
> scanning private code. `sniff --estimate`, `sniff doctor`, and `sniff status`
> run completely offline; only `sniff doctor --probe` and scans contact your
> configured endpoint.

## What Sniff Catches

Rather than flagging style nits or raw function lengths, Sniff indexes the full repository first so every review sees real callers, callees, exports, and whole-repo boundaries across three provable buckets:

- **Leftover & dead local machinery:** dead internal subgraphs, test-only production subgraphs, unused parameters, abandoned compatibility wrappers, multi-hop pass-through chains, single-implementation abstractions with no test seam, DTO echo chambers, and compiler-proven redundant null/type checks.
- **Repo-blind bypasses, drift & dead-plumbed state:** bypassed central HTTP/subprocess wrappers (citing exact omitted policies like size caps or truncation guards), drifted parallel security/validation boundaries (such as parallel SSRF or path checks missing canonical guards), sibling handler missing-guard outliers, write-only private state, scattered workflow state machines, and empirical `git` co-change shotgun-surgery coupling.
- **Provably tangled / mixed-concern code:** constant-switched boolean mode flags (where 100% of callers pass constant literals across divergent branches), hidden persistent side-effect or process-exit leaks inside pure/read functions, and broad silent error swallows over mutations or multi-hop fallback cascades.

Every report opens with **Subsystem Rollups** (explaining what each cluster does today and the simplification tradeoff), followed by findings ranked **Verified edit** first, **Advisory — manual verification needed** second, and **Rejected by Checks** separately so unverified or failing patches are never silently hidden or recommended.

## Quickstart

Install [Rust](https://rustup.rs), then install Sniff from crates.io:

```console
cargo install sniff-cli --locked
```

Configure your LLM provider in a `.env` file (in your workspace or current directory):

```dotenv
SNIFF_API_KEY=your-deepseek-key
SNIFF_ENDPOINT=https://api.deepseek.com
SNIFF_MODEL=deepseek-flash
```

Then inspect and scan any repository:

```console
# Check configuration and discovered files offline.
sniff doctor

# Preview method count, runtime range, and estimated cost offline.
sniff --estimate

# Run a full-repository review (writes sniff-report.md).
sniff

# Scope the review to a git diff or specific files while still indexing the full repo.
sniff --diff main
sniff --only src/api.ts --only src/core

# Pause at an estimated spend limit and resume later without repeating work.
sniff --budget-usd 0.50
sniff status
sniff resume --budget-usd 1.00
```

Compiler semantic indexes are cached locally (override location with `SNIFF_CACHE_DIR`) so repeat and scoped runs skip re-indexing when files are unchanged.

## What A Finding Looks Like

A real finding from scanning [`unjs/ofetch`](https://github.com/unjs/ofetch) (`1dbc37f`) — missed by both `tsc --strict` and ESLint because `if (abortTimeout)` counts as a read:

```markdown
### `src/fetch.ts` :: `$fetchRaw`

- **Verdict:** `Kinda Slop`
- **Pattern:** `residual_machinery`
- **Verification:** Advisory — manual verification needed (`P0 source reasoning`)
- **Lines:** `169-198`
- **Mechanism:** Declares `let abortTimeout: NodeJS.Timeout | undefined;` and clears it in `finally`, but `abortTimeout` is never assigned anywhere in the function (leftover timer cleanup after migrating to `AbortSignal.timeout`).
- **Contract boundary:** Removing the dead variable and `finally` branch preserves runtime behavior and the public `$fetchRaw` contract.
- **Counterfactual:** Remove `abortTimeout` and the unreachable `clearTimeout(abortTimeout)` cleanup.
```

## Public OSS Benchmarks

Recent full-repository runs on public open-source repositories using `deepseek-flash`:

| Repository | Language | Commit | Methods Reviewed | Runtime (cached index) | Estimated Cost | Findings |
| --- | --- | --- | ---: | ---: | ---: | --- |
| [`unjs/ofetch`](https://github.com/unjs/ofetch) | TypeScript | `1dbc37f` | 28 / 28 | 15.7s | $0.02 | 1 real (`$fetchRaw` dead `abortTimeout`), 0 FP |
| [`psf/requests`](https://github.com/psf/requests) | Python | `76dfda3` | 268 / 268 | 59.4s | $0.17 | 2 real (`_urllib3_request_context` dead param, `MockResponse.getheaders` missing `return`), 0 FP |
| [`Panniantong/Agent-Reach`](https://github.com/Panniantong/Agent-Reach) | Python | `3bf3f00` | 499 / 499 | 1m28s | $0.40 | 3 real + drifted parallel SSRF boundary rollup (`normalize_public_http_url` vs `_assert_safe_public_url`), 0 FP |

Run `sniff --estimate` on your own repo before committing to a scan; scans estimated above `$1`, two hours, or 2,000 methods ask for confirmation unless `--yes` is passed.

## Provider Configuration

Sniff reads `SNIFF_API_KEY`, `SNIFF_ENDPOINT`, and `SNIFF_MODEL` (plus optional per-million token rate vars for cost estimates). Verify current model slugs and pricing on your provider's documentation page before large runs.

**DeepSeek** ([pricing](https://api-docs.deepseek.com/quick_start/pricing/))
```dotenv
SNIFF_API_KEY=your-deepseek-key
SNIFF_ENDPOINT=https://api.deepseek.com
SNIFF_MODEL=deepseek-flash
SNIFF_INPUT_COST_PER_MILLION=0.30
SNIFF_CACHED_INPUT_COST_PER_MILLION=0.006
SNIFF_OUTPUT_COST_PER_MILLION=1.20
```

**OpenAI** ([pricing](https://developers.openai.com/api/docs/models/gpt-4.1-mini))
```dotenv
SNIFF_API_KEY=your-openai-key
SNIFF_ENDPOINT=https://api.openai.com/v1
SNIFF_MODEL=gpt-4.1-mini
SNIFF_INPUT_COST_PER_MILLION=0.40
SNIFF_CACHED_INPUT_COST_PER_MILLION=0.10
SNIFF_OUTPUT_COST_PER_MILLION=1.60
```

**Anthropic** ([pricing](https://platform.claude.com/docs/en/about-claude/pricing))
```dotenv
SNIFF_API_KEY=your-anthropic-key
SNIFF_ENDPOINT=https://api.anthropic.com
SNIFF_MODEL=claude-haiku-4-5-20251001
SNIFF_INPUT_COST_PER_MILLION=1.00
SNIFF_CACHED_INPUT_COST_PER_MILLION=0.10
SNIFF_OUTPUT_COST_PER_MILLION=5.00
```

**OpenRouter** ([models](https://openrouter.ai/models))
```dotenv
SNIFF_API_KEY=your-openrouter-key
SNIFF_ENDPOINT=https://openrouter.ai/api/v1
SNIFF_MODEL=anthropic/claude-haiku-4.5
```

## Optional Behavioral Proof

Sniff never guesses or runs repository commands automatically. To let proposed edits earn test or differential verification inside an isolated sandbox, add a `[proof]` block in `sniff.config.toml`:

```toml
[proof]
test_command = ["python", "-m", "pytest", "tests"]
# Optional deterministic check whose bounded output must match before/after:
differential_command = ["python", "scripts/behavior_probe.py"]
```

## Exit Codes

- `0` — Complete report with no findings
- `1` — Complete report containing `Slop` or `Kinda Slop` findings
- `2` — Failed scan (no incomplete report is emitted as success)
- `3` — Paused at `--budget-usd` limit (continue with `sniff resume --budget-usd <higher-limit>`)

## License

Sniff is licensed under the GNU Affero General Public License, version 3 (`AGPL-3.0-only`).
