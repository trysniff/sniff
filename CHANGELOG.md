# Changelog

All notable changes to Sniff will be documented here.

## [Unreleased]

- Add opt-in `--semantic` Type-4 semantic reinvention detection (`S10`) with cached job-card distillation, strict `--max-queries` budget enforcement, word-boundary call filtering, atomic cache writes, and Gate 1–3 error propagation.
- Add `S9-Drift` (diverged 2-copy helpers), `S11` (repeated inline blocks), and IDF-weighted clone bucketing for `S3`.
- Route deterministic `SAT` contract findings through the binary oracle in online mode, gate speculative `OPEN` boundary probes behind `--include-open`, and harden `A3`, `try..finally`, string-literal narrowing, and resource-leak checks.
- Support space/colon-separated (`sniff-ignore <rule>`) and bracketed (`sniff-ignore[<rule>]`) inline suppressions: bare `sniff-ignore` (or `*` / `-- reason` / `(reason)`) remains a wildcard, while unknown or malformed rule tokens fail closed.
- Harden untrusted-repository boundaries (refuse symlinked report outputs and dangling/escaping config or `.env` symlinks, block repo-configured custom endpoints/models when using environment API keys, disable oracle HTTP redirects, and exit with code `2` instead of reporting Clean or overwriting baselines whenever online verification is incomplete).
- Fix `sniff.config.toml` root table layout, reject unknown config fields, and propagate config parse errors during scans and oracle resolution.
- Harden git revision handling (`--diff`, `--since`, Action `since`) with `--end-of-options` and validated commit SHAs, fix UTF-8 byte-slicing in oracle HTTP error truncation, and HTML-escape GitHub Action PR comment `<summary>` fields.
- Index `.cts` files across repo discovery, `--since` baselines, cross-file scanning, and TS/JS module resolution; prefix new `--since` contract findings with `[New since <rev>] `.
- Add provider-aware cost estimation (`$0` for localhost/loopback endpoints and model-specific cloud rates).
- Improve CLI ergonomics: `--format json` support in `sniff doctor`, scan-only flag guards on `doctor`, `--diff`/`--since` conflict enforcement, automatic parent directory creation for `--output`, and `<repo_root>/.env` loading.
- Deduplicate chat-completion request/response plumbing across `oracle.rs` and `semantic.rs`, fix absolute links in `README.md` for npm/crates.io, add Windows Python fallback in `action.yml`, and align CI workflows and documentation.

## 0.5.3 - 2026-12-28

- Rank high-signal duplication and drift (`s9` scattered helpers, `s3` clones, 3+ file `s8` spreads, and 5+ field duplicated schemas) ahead of smaller 2-file patterns and single-caller wrappers in terminal and Markdown output.
- Tuck minor `--offline` candidates into a concise `+ N minor candidate(s) in the report file.` footer in terminal output when primary findings exist, while keeping every finding in `sniff-report.md` and `--format json`.
- Shorten `action.yml` description to meet GitHub Marketplace's 125-character limit.

## 0.5.2 - 2026-12-28

- Print a concise, scannable list of findings directly to stdout in default Markdown mode while keeping `--format json` strictly JSON (and suppressing the ASCII banner in JSON mode).
- Label unverified `--offline` candidates as `[UNVERIFIED]` in terminal output (retaining `[CRITICAL]` for deterministic proofs and tier badges for LLM-verified findings) with an offline summary footer.
- Gate exploratory low-yield slop heuristics (`S5`, `S7`, `B1`–`B3`) behind `--include-open`, sort findings by detector signal rather than alphabetical path, and remove raw internal YES/NO prompt text from offline reports.
- Refresh `README.md`, `Cargo.toml` description, and rustdoc crate metadata for npm, crates.io, and docs.rs.

## 0.5.1 - 2026-12-27

- Add prebuilt 6-platform release binaries (Linux x64/arm64, macOS x64/arm64, Windows x64/arm64) with `SHA256SUMS` and build provenance attestation on tagged releases.
- Add `@trysniff/sniff` npm package (`npx @trysniff/sniff`) wrapping the prebuilt native binaries with zero Rust toolchain setup.
- Upgrade `action.yml` to download and SHA-256-verify prebuilt release binaries automatically (falling back to source builds on non-release refs) and add GitHub Marketplace `branding`.

## 0.5.0 - 2026-12-27

- Replace the legacy external-indexer stack with a standalone whole-repo Rust static analysis engine (`oxc_parser`, `rustpython-parser`, `syn`) supporting TypeScript/JavaScript, Python, and Rust with zero language-server setup.
- Add structural slop and drift detection for duplicated domain knowledge (`s8-duplicated-knowledge`), scattered helpers with behavioral drift (`s9-scattered-helper`), semantic clones (`s3`), dead helpers (`s4`), constant-plumbed parameters (`s2`), pass-through wrappers (`s1`), and cross-caller contract checks (`--check contracts`; CLI defaults to `--check all`).
- Add `--since <rev>` delta mode to compare against any baseline commit or tag in memory and report only newly introduced findings and grown duplications (`[New]` / `[Grew M -> N files]`), staying silent when nothing drifted.
- Add `$0` local `--offline` mode, `--format json`, `--baseline` / `--write-baseline`, inline `sniff-ignore` suppressions, and OpenAI-compatible online verification defaulting to DeepSeek `deepseek-flash`.
- Add a composite GitHub Action (`action.yml`) for PR comments, release tag checks, and on-demand `--since` runs.
- Relicense from `AGPL-3.0-only` to `Apache-2.0` and refresh project branding and documentation (`README.md`, `USAGE.md`).

## 0.4.0 - 2026-12-19

- Upgrade scattered state-machine analysis to partition workflow fields by owning type and value domain, extract guarded state transitions, and flag unguarded bypass writes without conflating unrelated fields that share generic names like `status`.
- Add type-proven redundancy detection to flag non-nullable null/None checks, redundant `typeof`/`Array.isArray`/`isinstance` guards, definitely-initialized local checks, and duplicate dominating guards while respecting runtime boundaries.
- Add DTO and translation echo-chamber detection to surface parallel internal record schemas and 1:1 mechanical field-copying mappers in method dossiers and `## Subsystem Rollups`, excluding external wire/ORM boundaries and security projections.
- Add empirical `git` co-change shotgun-surgery coupling combining commit history with structural twins, guard drift, and scattered workflow state machines.
- Collapse reciprocal two-file exact-twin advisory findings into a single linked card showing both locations together.
- Respect Python unused-argument linter rules (Ruff `ARG` / Pyright `reportUnusedParameter`) and protocol/callback contracts when evaluating `_ = (...)` parameter-discard blocks.
- Update `pin-project-lite` (`0.2.19`) to replace a yanked lockfile version.
- Simplify `README.md` for crates.io readability, replace private repository references with public open-source benchmarks, and add crate-level CLI documentation for docs.rs.

## 0.3.0 - 2026-12-19

- Add compiler-backed semantic indexing (`sniff indexers`) in isolated sandboxes with a persistent cache so repeat and scoped runs skip re-indexing.
- Add whole-repository structural analysis covering cross-file contract drift, dead internal and test-only call subgraphs, multi-hop forwarding chains, scattered workflow state, and callee side-effect summaries.
- Add `## Subsystem Rollups` and `## Cross-File Contract Drift (Advisory)` sections to `sniff-report.md` to group related findings and explain simplification tradeoffs.
- Redesign `sniff-report.md` into a ranked, verified-first report separating verified edits, advisory findings, edits rejected by checks, and unresolved reviews.
- Keep evidence-backed findings as advisory (dropping unverified patches) instead of hiding them when a generated edit cannot be validated.
- Add `--only <PATH>` and `--diff <REV>` to review selected files or git diffs while still indexing the full repository.
- Add durable scan journals with `sniff status`, `sniff resume`, and `--budget-usd` pause-and-resume controls.
- Remove the legacy optional file-level review mode in favor of exhaustive method reviews.
- Support root `tsconfig.json` `"include"` globs on Windows and Python `@overload`-backed implementations during compiler indexing.
- Update `zip` (`9.7.3`) and `rustls` (`0.23.49`) dependencies to resolve security advisories.

## 0.2.2 - 2026-08-06

- Preserve function-valued object properties when their owning object has repository consumers.
- Split malformed method batches and retry at smaller granularity before emitting `Unresolved`.
- Distinguish emitted response records from trusted resolved method verdicts in reports.
- Include exhausted validation attempts in token and cost totals.
- Recalibrate conservative runtime estimates from the measured Ky validation run.
- Resolve Kotlin private-constructor companion invocations and fluent calls split by comments.
- Reject AI dead-code claims unless the closed-world private-unused proof is established.
- Recognize Python data-model methods as implicit protocol boundaries.
- Resolve Go receiver calls, function callbacks, grouped module imports, interface boundaries, and build-tag alternatives.
- Publish adjudicated TypeScript, Kotlin, Rust, Python, and Go validation studies covering 1,209 methods.

## 0.2.1 - 2026-08-05

- Add offline `sniff doctor` checks and an explicit `doctor --probe` provider request.
- Add no-LLM `sniff --estimate` cost and runtime ranges with pre-scan confirmation.
- Support provider-specific payloads for DeepSeek, OpenAI, Anthropic, and OpenRouter-compatible endpoints.
- Share configured pricing between pre-scan estimates and final reports.
- Expand the public quickstart, provider examples, privacy warning, and measured dogfood proof.

## 0.2.0 - 2026-08-04

- Review every discovered method with separate intent and adversarial semantic passes.
- Require exact evidence, contract impact, dependency proof, and a behavior-preserving simplification for findings.
- Preserve unresolved contract questions as explicit non-successful analysis results.
- Add typed symbol and call resolution across Python, JavaScript, TypeScript, Rust, Go, and Kotlin.
- Add same-file method batching, bounded concurrency, prompt caching metrics, durable checkpoints, and targeted response repair.
- Add intent-based semantic gold cases and verified multi-repo dogfood coverage.
- Split analyzer dossiers, structural proofs, language contracts, method refinement, symbol resolution, and their tests into focused modules.
