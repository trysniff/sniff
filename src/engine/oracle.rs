//! Phase 4: Inverted Cheap-LLM Binary Oracle for `OPEN(ψ)` and Engler A3 `MayBeliefOutlier`.
//!
//! Instead of asking a cheap LLM (e.g. DeepSeek) to read 500 lines and "find bugs", the formal
//! engine proves 99%+ of sites UNSAT deterministically and sends ONLY a single minimal binary
//! premise `ψ` plus its thin slice (Sridharan et al., PLDI 2007) for strict YES/NO adjudication.

use super::aar::{AssumptionSource, ResolutionVerdict, ResolvedAssumption};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone)]
pub(crate) struct OracleConfig {
    pub(crate) endpoint: String,
    pub(crate) api_key: String,
    pub(crate) model: String,
}

impl OracleConfig {
    /// Resolve from `.env` + environment variables (`SNIFF_API_KEY`, `SNIFF_ENDPOINT`, `SNIFF_MODEL`),
    /// falling back to `DEEPSEEK_API_KEY` / `OPENAI_API_KEY`. Never logs or prints secrets.
    pub(crate) fn from_env() -> Result<Self, String> {
        Self::resolve(Path::new("."), false)
    }

    pub(crate) fn resolve(repo_root: &Path, skip_dotenv: bool) -> Result<Self, String> {
        if !skip_dotenv {
            let _ = dotenvy::dotenv();
        }
        let resolved = crate::config_loader::resolve_config(repo_root)?;
        let api_key = crate::env_value::read("SNIFF_API_KEY")
            .or_else(|| crate::env_value::read("DEEPSEEK_API_KEY"))
            .or_else(|| crate::env_value::read("OPENAI_API_KEY"))
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                "missing API key: set SNIFF_API_KEY (or DEEPSEEK_API_KEY), or re-run with `--offline` for $0 deterministic analysis".to_string()
            })?;
        let raw_endpoint = crate::env_value::read("SNIFF_ENDPOINT")
            .filter(|v| !v.trim().is_empty())
            .or_else(|| {
                let s = resolved.llm.endpoint.trim();
                (!s.is_empty()).then(|| s.to_string())
            })
            .unwrap_or_else(|| "https://api.deepseek.com/v1/chat/completions".to_string());
        let mut endpoint = raw_endpoint.trim().to_string();
        if !endpoint.ends_with("/chat/completions") {
            endpoint = format!("{}/chat/completions", endpoint.trim_end_matches('/'));
        }
        let model = crate::env_value::read("SNIFF_MODEL")
            .filter(|v| !v.trim().is_empty())
            .or_else(|| {
                let s = resolved.model.trim();
                (!s.is_empty()).then(|| s.to_string())
            })
            .unwrap_or_else(|| "deepseek-flash".to_string());
        Ok(Self {
            endpoint,
            api_key,
            model,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct OracleVerdict {
    #[serde(default = "default_true")]
    pub(crate) fact_verified: bool,
    pub(crate) can_violate: bool,
    pub(crate) confidence: String,
    #[serde(default)]
    pub(crate) concrete_trigger: String,
    #[serde(default)]
    pub(crate) reason: String,
}

#[derive(Debug, Clone)]
pub(crate) struct OracleQuery {
    pub(crate) repo: String,
    pub(crate) assumption: ResolvedAssumption,
    pub(crate) minimal_premise: String,
    pub(crate) boundary_symbol: String,
    pub(crate) thin_slice_code: String,
    pub(crate) extra_context: String,
}

#[derive(Debug, Clone)]
pub(crate) struct OracleOutcome {
    pub(crate) query: OracleQuery,
    pub(crate) verdict: Result<OracleVerdict, String>,
    pub(crate) prompt_tokens: usize,
    pub(crate) completion_tokens: usize,
}

/// Walk upward from `func_start_line` (1-based) over any immediately contiguous leading
/// doc-comment or decorator/attribute block (`/** ... */`, `///`, `//`, `#`, `@`, `#[...]` )
/// so TS/JS/Rust docstrings above a function signature are visible to the oracle.
fn leading_doc_comment_start(lines: &[&str], func_start_line: usize) -> usize {
    const MAX_DOC_LINES: usize = 15;
    let mut start = func_start_line.max(1).min(lines.len());
    let floor = start.saturating_sub(MAX_DOC_LINES).max(1);
    let mut cur = start;
    while cur > floor {
        let prev = lines[cur - 2].trim();
        if prev.is_empty() {
            break;
        }
        let is_doc_or_attr = prev.starts_with("//")
            || prev.starts_with("/*")
            || prev.starts_with('*')
            || prev.starts_with("*/")
            || prev.starts_with('#')
            || prev.starts_with('@');
        if !is_doc_or_attr {
            break;
        }
        cur -= 1;
        start = cur;
    }
    start
}

/// Build a full-function source excerpt (with `>>>` marking `sink_line`) whenever the enclosing
/// function fits within a 16,000-char safety budget (~4,000 tokens), eliminating multi-line call
/// clipping (e.g. multi-line `next(..., None)`). Falls back to thin-slice excerpting only for
/// giant monolith functions exceeding 16,000 chars.
pub(crate) fn extract_bug_excerpt(
    source: &str,
    func_start_line: usize,
    func_end_line: usize,
    sink_line: usize,
    thin_slice_lines: &[usize],
) -> String {
    const MAX_CHARS: usize = 16_000;
    let lines: Vec<&str> = source.lines().collect();
    if lines.is_empty() {
        return String::new();
    }
    let lo = leading_doc_comment_start(&lines, func_start_line);
    let hi = func_end_line.max(lo).max(sink_line).min(lines.len());

    let mut full = String::new();
    for l in lo..=hi {
        let marker = if l == sink_line { ">>>" } else { "   " };
        full.push_str(&format!("{marker} {l:>4} | {}\n", lines[l - 1]));
        if full.len() > MAX_CHARS {
            break;
        }
    }
    if full.len() <= MAX_CHARS {
        return full;
    }

    extract_thin_slice_excerpt(source, func_start_line, sink_line, thin_slice_lines)
}

/// Build a compact thin-slice source excerpt for giant monoliths (>16k chars): leading doc-comment
/// + function signature + thin-slice lines (±2 lines) + sink line (±8 lines).
pub(crate) fn extract_thin_slice_excerpt(
    source: &str,
    func_start_line: usize,
    sink_line: usize,
    thin_slice_lines: &[usize],
) -> String {
    let lines: Vec<&str> = source.lines().collect();
    if lines.is_empty() {
        return String::new();
    }
    let mut keep = BTreeSet::<usize>::new();
    let doc_lo = leading_doc_comment_start(&lines, func_start_line);
    for l in doc_lo..=(func_start_line + 5).min(lines.len()) {
        if l >= 1 {
            keep.insert(l);
        }
    }
    for &sl in thin_slice_lines {
        let lo = sl.saturating_sub(2).max(1);
        let hi = (sl + 2).min(lines.len());
        for l in lo..=hi {
            keep.insert(l);
        }
    }
    let lo = sink_line.saturating_sub(6).max(1);
    let hi = (sink_line + 8).min(lines.len());
    for l in lo..=hi {
        keep.insert(l);
    }

    let mut out = String::new();
    let mut prev = 0usize;
    for l in keep.into_iter().take(80) {
        if prev != 0 && l > prev + 1 {
            out.push_str("    ...\n");
        }
        let marker = if l == sink_line { ">>>" } else { "   " };
        let line_txt = lines[l - 1];
        let clipped = if line_txt.len() > 240 {
            let mut end = 240;
            while !line_txt.is_char_boundary(end) {
                end -= 1;
            }
            format!("{}...", &line_txt[..end])
        } else {
            line_txt.to_string()
        };
        out.push_str(&format!("{marker} {l:>4} | {clipped}\n"));
        prev = l;
    }
    out
}

fn run_batch<Q, O, F>(
    cfg: &OracleConfig,
    queries: Vec<Q>,
    max_workers: usize,
    adjudicate: F,
) -> Vec<O>
where
    Q: Send,
    O: Send,
    F: Fn(&reqwest::blocking::Client, &OracleConfig, Q) -> O + Sync,
{
    let workers = max_workers.clamp(1, 6);
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(45))
        .build()
        .expect("reqwest blocking client");

    let mut indexed: Vec<(usize, Q)> = queries.into_iter().enumerate().collect();
    let mut results: Vec<Option<O>> = (0..indexed.len()).map(|_| None).collect();

    let chunk_size = indexed.len().div_ceil(workers).max(1);
    let mut chunks: Vec<Vec<(usize, Q)>> = Vec::new();
    while !indexed.is_empty() {
        let take = chunk_size.min(indexed.len());
        chunks.push(indexed.drain(..take).collect());
    }

    let mut collected: Vec<(usize, O)> = Vec::new();
    std::thread::scope(|s| {
        let mut handles = Vec::new();
        for chunk in chunks {
            let client_ref = &client;
            let adjudicate_ref = &adjudicate;
            handles.push(s.spawn(move || {
                let mut local = Vec::with_capacity(chunk.len());
                for (idx, q) in chunk {
                    local.push((idx, adjudicate_ref(client_ref, cfg, q)));
                }
                local
            }));
        }
        for h in handles {
            if let Ok(part) = h.join() {
                collected.extend(part);
            }
        }
    });

    for (idx, outcome) in collected {
        results[idx] = Some(outcome);
    }
    results.into_iter().flatten().collect()
}

/// Adjudicate a batch of `OPEN(ψ)` / `A3` queries using bounded thread concurrency.
pub(crate) fn adjudicate_batch(
    cfg: &OracleConfig,
    queries: Vec<OracleQuery>,
    max_workers: usize,
) -> Vec<OracleOutcome> {
    run_batch(cfg, queries, max_workers, adjudicate_one)
}

fn adjudicate_one(
    client: &reqwest::blocking::Client,
    cfg: &OracleConfig,
    query: OracleQuery,
) -> OracleOutcome {
    let source_kind = match query.assumption.source {
        AssumptionSource::MayBeliefOutlier => "CROSS-CALLER CONTRACT OUTLIER (A3)",
        AssumptionSource::NecessaryPrecondition => "ABDUCTIVELY OPEN BOUNDARY PREMISE (OPEN)",
        AssumptionSource::MustBeliefContradiction => "MUST-BELIEF CONTRADICTION (A2)",
        AssumptionSource::AdversarialOutcomeProbe => "ADVERSARIAL OUTCOME PROBE (A4)",
    };

    let system_prompt = "\
You are a pragmatic formal verification oracle evaluating ONE narrow reachability question at the sink line (`>>>`).
Evaluate in two strict, neutral steps:

Step 1 (`fact_verified`): Inspect the provided code directly. Is the static premise factually accurate (e.g., is the call actually unguarded, does `next()` really lack a default, is the variable actually dereferenced without optional chaining)?
- If the code contradicts the premise (e.g. a guard, default argument, optional chain, `try/except`, or `contextlib.suppress` is visible), set `fact_verified: false` and `can_violate: false`.

Step 2 (`can_violate`): If `fact_verified` is true, judge neutrally whether a concrete, realistic runtime call or external input can reach `>>>` and cause an unhandled crash, resource leak, or silent wrong behavior.
- Set `can_violate: false` if `>>>` itself handles null/undefined safely (via optional chaining `?.`, `typeof` check, short-circuit `&&`, `||`/`??` fallback, or `try/catch`) OR if an earlier guard, assertion, constructor/framework invariant, or intentional contract prevents a real bug — including when the function's own docstring or adjacent comment explicitly documents the panic/precondition contract (e.g. 'will panic if None; must be paired with is_empty') and no violating caller is shown.
- Set `can_violate: true` ONLY when you can name a concrete reachable trigger that actually crashes, leaks, or produces wrong behavior at `>>>`.

Respond ONLY with valid JSON:
{\"fact_verified\": true|false, \"can_violate\": true|false, \"confidence\": \"high\"|\"medium\"|\"low\", \"concrete_trigger\": \"...\", \"reason\": \"...\"}";

    let mut user_prompt = format!(
        "Kind: {source_kind}\n\
         Repo: {}\n\
         File: {}:{} (function `{}`)\n\
         Binary Question: {}\n\
         Boundary Symbol: `{}`\n\n\
         Thin Slice (sink marked with `>>>`):\n```\n{}\n```",
        query.repo,
        query.assumption.file_path,
        query.assumption.line,
        query.assumption.function,
        query.minimal_premise,
        query.boundary_symbol,
        query.thin_slice_code,
    );
    if !query.extra_context.trim().is_empty() {
        user_prompt.push_str(&format!(
            "\nAdditional Boundary/Caller Context:\n```\n{}\n```",
            query.extra_context
        ));
    }

    let mut body = serde_json::json!({
        "model": cfg.model,
        "temperature": 0.0,
        "max_tokens": 512,
        "response_format": { "type": "json_object" },
        "messages": [
            { "role": "system", "content": system_prompt },
            { "role": "user", "content": user_prompt }
        ]
    });
    if cfg.endpoint.contains("deepseek") {
        body["thinking"] = serde_json::json!({ "type": "disabled" });
    }

    let text = match post_oracle_json_with_retry(client, cfg, &body) {
        Ok(t) => t,
        Err(e) => {
            return OracleOutcome {
                query,
                verdict: Err(e),
                prompt_tokens: 0,
                completion_tokens: 0,
            };
        }
    };

    let parsed: serde_json::Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            return OracleOutcome {
                query,
                verdict: Err(format!("invalid API JSON: {e}")),
                prompt_tokens: 0,
                completion_tokens: 0,
            };
        }
    };
    let prompt_tokens = parsed["usage"]["prompt_tokens"].as_u64().unwrap_or(0) as usize;
    let completion_tokens = parsed["usage"]["completion_tokens"].as_u64().unwrap_or(0) as usize;
    let content = parsed["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or("");
    let cleaned = content
        .trim()
        .trim_start_matches("```json")
        .trim_start_matches("```")
        .trim_end_matches("```")
        .trim();
    let verdict = serde_json::from_str::<OracleVerdict>(cleaned)
        .map_err(|e| format!("parse verdict JSON failed: {e} | raw={cleaned}"));

    OracleOutcome {
        query,
        verdict,
        prompt_tokens,
        completion_tokens,
    }
}

/// Helper to build an `OracleQuery` from an `AbductivelyOpen` assumption.
pub(crate) fn make_query(
    repo: &str,
    assumption: ResolvedAssumption,
    source: &str,
    func_start_line: usize,
    func_end_line: usize,
    extra_context: String,
) -> Option<OracleQuery> {
    let ResolutionVerdict::AbductivelyOpen {
        minimal_premise,
        boundary_symbol,
    } = &assumption.verdict
    else {
        return None;
    };
    let thin_slice_code = extract_bug_excerpt(
        source,
        func_start_line,
        func_end_line,
        assumption.line,
        &assumption.thin_slice_lines,
    );
    Some(OracleQuery {
        repo: repo.to_string(),
        minimal_premise: minimal_premise.clone(),
        boundary_symbol: boundary_symbol.clone(),
        assumption,
        thin_slice_code,
        extra_context,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SlopOracleVerdict {
    #[serde(default = "default_true")]
    pub(crate) fact_verified: bool,
    pub(crate) is_slop: bool,
    pub(crate) confidence: String,
    #[serde(default, alias = "action")]
    pub(crate) actionable_fix: String,
    #[serde(default)]
    pub(crate) reason: String,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone)]
pub(crate) struct SlopOracleQuery {
    pub(crate) repo: String,
    pub(crate) candidate: super::slop::StructuralSlopCandidate,
    pub(crate) primary_code: String,
    pub(crate) secondary_code: String,
}

#[derive(Debug, Clone)]
pub(crate) struct SlopOracleOutcome {
    pub(crate) query: SlopOracleQuery,
    pub(crate) verdict: Result<SlopOracleVerdict, String>,
    pub(crate) prompt_tokens: usize,
    pub(crate) completion_tokens: usize,
}

/// Extract the FULL function body verbatim up to a generous safety budget (~16,000 chars /
/// ~4,000 tokens, zero arbitrary LOC truncation). Only if a monster monolith exceeds that safety
/// budget does it fall back to symbol-anchored slicing (signature + every line mentioning
/// `anchor_symbol` with ±2 context + tail lines).
pub(crate) fn extract_function_excerpt(
    source: &str,
    start_line: usize,
    end_line: usize,
    anchor_symbol: Option<&str>,
) -> String {
    const MAX_CHARS: usize = 16_000;
    let lines: Vec<&str> = source.lines().collect();
    if lines.is_empty() {
        return String::new();
    }
    let mut lo = start_line.max(1).min(lines.len());
    let mut hi = end_line.max(lo).min(lines.len());
    // Expand tight 1-3 line declarations (e.g. regex literals or inline value sets) so the oracle
    // sees surrounding variable/function context.
    if hi.saturating_sub(lo) < 3 {
        lo = lo.saturating_sub(3).max(1);
        hi = (hi + 3).min(lines.len());
    }

    // Fast path: full function verbatim when under MAX_CHARS (99.5%+ of real functions).
    let mut full = String::new();
    for l in lo..=hi {
        full.push_str(&format!("    {l:>4} | {}\n", lines[l - 1]));
        if full.len() > MAX_CHARS {
            break;
        }
    }
    if full.len() <= MAX_CHARS {
        return full;
    }

    // Fallback for giant monoliths (>16k chars): signature + every line mentioning anchor_symbol.
    let mut keep = BTreeSet::<usize>::new();
    for l in lo..=(lo + 11).min(hi) {
        keep.insert(l);
    }
    if let Some(sym) = anchor_symbol
        && !sym.is_empty()
    {
        for l in lo..=hi {
            if lines[l - 1].contains(sym) {
                for ctx in l.saturating_sub(2).max(lo)..=(l + 2).min(hi) {
                    keep.insert(ctx);
                }
            }
        }
    }
    for l in hi.saturating_sub(8).max(lo)..=hi {
        keep.insert(l);
    }

    let mut out = String::new();
    let mut prev = 0usize;
    for l in keep {
        if prev != 0 && l > prev + 1 {
            out.push_str("    ...\n");
        }
        let chunk = format!("    {l:>4} | {}\n", lines[l - 1]);
        if out.len() + chunk.len() > MAX_CHARS {
            break;
        }
        out.push_str(&chunk);
        prev = l;
    }
    out
}

/// Adjudicate structural slop candidates (`S1`, `S2`, `S3`) via the inverted binary oracle:
/// formal RVSDG proved the structural redundancy; DeepSeek ONLY decides intentional seam vs. real slop.
pub(crate) fn adjudicate_slop_batch(
    cfg: &OracleConfig,
    queries: Vec<SlopOracleQuery>,
    max_workers: usize,
) -> Vec<SlopOracleOutcome> {
    run_batch(cfg, queries, max_workers, adjudicate_slop_one)
}

fn adjudicate_slop_one(
    client: &reqwest::blocking::Client,
    cfg: &OracleConfig,
    query: SlopOracleQuery,
) -> SlopOracleOutcome {
    let system_prompt = "\
You are a pragmatic senior staff engineer reviewing ONE structural redundancy candidate flagged by static RVSDG analysis.
Evaluate it in two strict, neutral steps:

Step 1 (`fact_verified`): Check the provided code directly. Is the static observation factually accurate?
- Set `fact_verified: false` (and `is_slop: false`) if the code contradicts the static claim (e.g., a parameter claimed to be unused is actually read, mutated, or indexed into an object).

Step 2 (`is_slop`): If `fact_verified` is true, judge neutrally whether refactoring/simplifying/unifying this would be a genuine maintenance win a senior engineer would approve in PR review.
- Set `is_slop: true` when it removes genuinely dead flag/branch plumbing, copy-pasted business/persistence/config logic in the same package that risks silent drift, duplicated domain value-sets/regexes/schemas where changing one copy forces changing the others, scattered re-implementations of the same utility helper across 3+ files, a diverged 2-copy helper where one copy omits a concrete guard/try-finally/error-check/filter/security-flag present in the other (EVEN across separate workspace packages — cross-package bug drift is high-value!), a repeated multi-line inline code block across 3+ files in the same package that cleanly extracts to a shared helper/hook, or pointless multi-hop wrapper ceremony with no domain value.
- Set `is_slop: false` when there is a concrete engineering reason to keep it as-is:
  * public API / backwards-compatibility alias or framework/callback protocol signature;
  * auto-generated SDK/schema code or intentionally versioned API snapshots;
  * intentionally decoupled separately-published monorepo packages where unifying would force unwanted cross-package coupling (ONLY when there is NO concrete bug/guard/security drift between copies);
  * unavoidable language/framework boilerplate for `RepeatedInlineBlock` (standard constructor wiring, CLI option declarations, trivial re-exports);
  * two value lists, regexes, or types that only happen to share literals/fields coincidentally and represent independent concepts;
  * deliberate hot-path performance micro-optimization (e.g. specialized inlined ASCII char-code loops in a parser/renderer);
  * a readability helper that genuinely clarifies complex logic rather than echoing a callee.

Respond ONLY with valid JSON:
{\"fact_verified\": true|false, \"is_slop\": true|false, \"confidence\": \"high\"|\"medium\"|\"low\", \"actionable_fix\": \"...\", \"reason\": \"...\"}";

    let c = &query.candidate;
    let mut user_prompt = format!(
        "Slop Class: {:?}\n\
         Repo: {}\n\
         Primary: {}:{} (`{}`)\n\
         Static Observation (verify against code): {}\n\
         Question: {}\n\n\
         Primary Code:\n```\n{}\n```",
        c.kind,
        query.repo,
        c.primary_file,
        c.primary_line,
        c.primary_function,
        c.proof_fact,
        c.binary_question,
        query.primary_code,
    );
    if !query.secondary_code.trim().is_empty() {
        let sec_label = format!(
            "{}:{} (`{}`)",
            c.secondary_file.as_deref().unwrap_or(""),
            c.secondary_line.unwrap_or(0),
            c.secondary_function.as_deref().unwrap_or("")
        );
        user_prompt.push_str(&format!(
            "\nSecondary / Related Site ({sec_label}):\n```\n{}\n```",
            query.secondary_code
        ));
    }

    let mut body = serde_json::json!({
        "model": cfg.model,
        "temperature": 0.0,
        "max_tokens": 512,
        "response_format": { "type": "json_object" },
        "messages": [
            { "role": "system", "content": system_prompt },
            { "role": "user", "content": user_prompt }
        ]
    });
    if cfg.endpoint.contains("deepseek") {
        body["thinking"] = serde_json::json!({ "type": "disabled" });
    }

    let text = match post_oracle_json_with_retry(client, cfg, &body) {
        Ok(t) => t,
        Err(e) => {
            return SlopOracleOutcome {
                query,
                verdict: Err(e),
                prompt_tokens: 0,
                completion_tokens: 0,
            };
        }
    };

    let parsed: serde_json::Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            return SlopOracleOutcome {
                query,
                verdict: Err(format!("invalid API JSON: {e}")),
                prompt_tokens: 0,
                completion_tokens: 0,
            };
        }
    };
    let prompt_tokens = parsed["usage"]["prompt_tokens"].as_u64().unwrap_or(0) as usize;
    let completion_tokens = parsed["usage"]["completion_tokens"].as_u64().unwrap_or(0) as usize;
    let content = parsed["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or("");
    let cleaned = content
        .trim()
        .trim_start_matches("```json")
        .trim_start_matches("```")
        .trim_end_matches("```")
        .trim();
    let verdict = serde_json::from_str::<SlopOracleVerdict>(cleaned)
        .map_err(|e| format!("parse slop verdict JSON failed: {e} | raw={cleaned}"));

    SlopOracleOutcome {
        query,
        verdict,
        prompt_tokens,
        completion_tokens,
    }
}

pub(crate) fn clip_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    let mut end = s.len().min(max_bytes);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Post a JSON payload to the oracle endpoint with one automatic retry on transient transport
/// errors or 429/5xx HTTP statuses so isolated network blips do not silently drop findings.
pub(crate) fn post_oracle_json_with_retry(
    client: &reqwest::blocking::Client,
    cfg: &OracleConfig,
    body: &serde_json::Value,
) -> Result<String, String> {
    let mut last_err = String::new();
    for attempt in 0..2 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(750));
        }
        let resp = match client
            .post(&cfg.endpoint)
            .bearer_auth(&cfg.api_key)
            .json(body)
            .send()
        {
            Ok(r) => r,
            Err(e) => {
                last_err = format!("HTTP error: {e}");
                continue;
            }
        };
        let status = resp.status();
        let text = match resp.text() {
            Ok(t) => t,
            Err(e) => {
                last_err = format!("body read error: {e}");
                continue;
            }
        };
        if status.is_success() {
            return Ok(text);
        }
        last_err = format!("HTTP {status}: {}", clip_utf8_prefix(&text, 200));
        if status.as_u16() == 429 || status.is_server_error() {
            continue;
        }
        return Err(last_err);
    }
    Err(last_err)
}
