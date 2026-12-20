# Changelog

All notable changes to Sniff will be documented here.

## 0.5.0 - 2026-12-20

- Add **Bypassed Central Wrapper** and **Drifted Parallel Boundary** detection to surface sibling call sites bypassing canonical HTTP/subprocess policy wrappers (such as omitting size-cap, truncation, timeout, or error-classification guards) and cross-file re-implementations of security/validation boundaries (URL/SSRF, path containment, auth headers) with exact omitted guard diffs.
- Add **Sibling Missing-Guard Outlier** and **Write-Only Private State** detection to surface handler groups where a strong majority enforces a guard that 1–2 siblings skip, and private instance fields or module state written in production with zero production reads.
- Add provable **Complexity & Mixed-Concern** detection (without raw LOC or cyclomatic-complexity thresholds): constant-switched boolean mode flags (100% constant callers passing both values across divergent branches), hidden persistent side-effect/exit leaks in pure/read functions, and broad silent error swallows over mutations or multi-hop fallback cascades.
- Isolate counterfactual proofs to one finding per prompt (`split_proof_cases`) so verification notes and edits never cross-wire between cases.
- Bump the review contract version (`semantic-method-v34`) so existing `.sniff-journal.jsonl` files from `0.4.0` upgrade cleanly without reusing stale verdicts or mixing proof chunk counts.
- Support root-relative TypeScript `tsconfig.json` `"baseUrl": "./"` and `"rootDir": "."` options as `<repo>`, and mark nested Python `def`s after early-exit `sys.platform` / `sys.version_info` guards as compiler-excluded during SCIP join.
- Tighten wrapper and `GuardDrift` precision by protecting type-narrowing cast-boundary wrappers and restricting guard-drift conditional counting to statement-level `if`/`elif` guards.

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
- Add intent-based semantic gold cases and verified dogfood coverage for Bumpkin, Brandset, Pillit, and Sniff.
- Split analyzer dossiers, structural proofs, language contracts, method refinement, symbol resolution, and their tests into focused modules.
