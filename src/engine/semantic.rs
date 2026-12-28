//! S10: Type-4 Semantic Redundancy ("Same Job Done Different Ways").
//!
//! Catches cross-file parallel reinventions that syntactic/AST clone detectors (`S3`, `S9`,
//! `jscpd`, `knip`) cannot see because the functions have different names, different control flow,
//! and low token overlap (typically 20–50%).
//!
//! Four-stage architecture (online-only, bounded by `--budget-usd` and `--max-queries`):
//! 1. **AST Function Extraction ($0):** Reuses the engine's already-parsed `RvsdgFunction` spans
//!    and source texts across TypeScript/JavaScript, Python, and Rust.
//! 2. **Cached Batched Job-Card Distillation:** Distills functions in batches of 25 into compact
//!    syntax-stripped Canonical Job Cards (`job`, `category`, `reusable_job`), persisted under
//!    `.git/sniff-cache/job-cards-v1.json` (or temp dir fallback) keyed by `(model, body_hash)`
//!    so incremental and `--since` scans only distill newly added/edited functions.
//! 3. **Hybrid Semantic Retrieval + Cluster Collapse:** Runs a single whole-repo LLM Job-Card
//!    matching pass (catching true synonyms like `getBodyJson` <-> `readJsonBody`) plus weighted
//!    TF-IDF cosine over Job Cards, collapses 3+ file cliques into connected components, and skips
//!    pairs already reported by `S3`/`S9` or calling each other directly.
//! 4. **Hallucination-Hardened Source Verification:** Feeds full source code of candidate clusters
//!    to the configured oracle with strict code-grounded drift rules.

use super::oracle::{OracleConfig, post_oracle_json_with_retry};
use super::report::{Finding, FindingCategory, FindingTier, VerificationMode};
use super::summaries::LocalConeIndex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

const CACHE_SCHEMA_VERSION: u32 = 1;
const MAX_FUNCS_PER_REPO: usize = 240;
const DISTILL_BATCH_SIZE: usize = 25;
const MAX_CARDS_FOR_LLM_MATCH: usize = 200;
const MAX_CLUSTERS_TO_VERIFY: usize = 12;

const SKIP_FUNC_NAMES: &[&str] = &[
    "main",
    "render",
    "constructor",
    "setup",
    "init",
    "dispose",
    "cleanup",
    "default",
    "fmt",
    "from",
    "into",
    "clone",
    "eq",
    "hash",
    "new",
    "__init__",
    "__str__",
    "__repr__",
];

const STOPWORDS: &[&str] = &[
    "a", "an", "the", "to", "of", "in", "for", "on", "with", "by", "from", "and", "or", "if", "is",
    "be", "as", "at", "into", "that", "this", "it", "its", "not", "no", "given", "return",
    "returns", "function", "helper", "value", "values", "data", "object", "string", "list",
    "array", "using", "based", "when", "whether", "check", "checks", "get", "set",
];

const NON_REUSABLE_CATEGORIES: &[&str] = &["domain_logic", "ui_layout", "other"];

const DISTILL_SYSTEM: &str = "\
You distill source-code functions into syntax-stripped Canonical Job Cards to find Type-4 semantic duplicates \
(two functions written differently with different names that perform the exact same underlying job).

For each function in the batch, output a JSON object inside {\"cards\": [...]} with:
- \"id\": integer matching the input id
- \"job\": concise 6-14 word canonical verb-object description of WHAT the function does, stripped of variable names, \
local domain nouns, and syntax details (e.g. \"retry an async operation with exponential backoff\", \
\"read HTTP request body stream and parse JSON\", \"recursively redact secret values from nested structures\")
- \"category\": one snake_case bucket from:
  [path_fs, url_http, string_format, parse_extract, validation_guard, security_sanitize, retry_resilience, \
time_date, json_serialize, diff_patch, shell_process, git_vcs, collections_data, error_handling, config_env, \
ui_layout, domain_logic, other]
- \"reusable_job\": boolean (true if this implements a concrete, self-contained algorithmic/parsing/validation/\
formatting/resilience/protocol job that could plausibly be reinvented elsewhere; false if it is purely app-specific \
glue, wiring, CRUD, or UI rendering)

Return ONLY valid JSON: {\"cards\": [{\"id\": 0, \"job\": \"...\", \"category\": \"...\", \"reusable_job\": true}]}";

const MATCH_SYSTEM: &str = "\
You are scanning a repository's distilled Canonical Job Cards to find Type-4 semantic duplicates: two or more \
functions in DIFFERENT files that implement the EXACT SAME functional job (especially when written with different \
names or different algorithms).

Rules:
- Only pair functions in DIFFERENT files.
- Ignore generic overlap (e.g. two functions that both 'format a string' or 'parse config' for totally unrelated things).
- Focus on concrete, parallel reinventions of the same utility, parser, sanitizer, validator, retry/backoff, path/URL \
matcher, diff/patch generator, HTTP body reader, OAuth/auth flow, secret scrubber, shell runner, or data helper.
- Return at most 14 highest-confidence pairs, ordered strongest first.

Return ONLY valid JSON:
{\"pairs\": [{\"id_a\": 12, \"id_b\": 47, \"shared_job\": \"short description of the exact duplicated job\"}]}";

const VERIFY_SYSTEM: &str = "\
You are a skeptical senior staff engineer reviewing a candidate Type-4 semantic duplication pair (two functions in \
different files that may be parallel reinventions of the same job).

Read BOTH complete functions carefully and decide:
1. Do they genuinely implement the SAME functional job (not merely sharing domain vocabulary)?
2. Does neither simply call or wrap the other?
3. Would consolidating them into a shared helper genuinely reduce duplication or reconcile real behavioral drift?
4. Check for CONCRETE, VISIBLE drift: ONLY report `edge_case_drift` when you can point to a specific code construct \
present in one function and absent or different in the other (e.g. a size limit `MAX_BODY_BYTES`, missing `tuple` \
recursion, missing empty-string guard, different timeout/header/Content-Type, or throw vs. return).
NEVER invent a simulated execution trace bug if both functions are equivalent control-flow rewrites — if they behave \
equivalently, leave `edge_case_drift` as an empty string and set `severity` to \"useful_consolidation\".

Be STRICT. Set `same_job: false` and `severity: \"reject\"` if:
- They perform different jobs that only sound similar in an abstract summary.
- They are distinct provider/protocol adapters (e.g. OpenAI vs Gemini, Azure vs xAI) whose differences are intentional provider semantics.
- Their docstrings or code show intentionally different contracts (e.g. subpath-preserving URL append vs RFC urljoin, or browser vs Node config merging with different array rules).
- They serve distinct domain contracts where merging would create awkward coupling.
- One calls or thinly wraps the other.

Return ONLY valid JSON:
{
  \"same_job\": true|false,
  \"confidence\": \"high\"|\"medium\"|\"low\",
  \"severity\": \"critical_drift\"|\"useful_consolidation\"|\"minor\"|\"reject\",
  \"edge_case_drift\": \"specific visible code difference on guards/limits/errors, or empty string if none\",
  \"actionable_fix\": \"concrete 1-sentence consolidation or drift fix\",
  \"reason\": \"1-2 crisp sentences grounded directly in the code\"
}";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JobCard {
    job: String,
    category: String,
    reusable_job: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JobCardCacheFile {
    schema_version: u32,
    model: String,
    entries: BTreeMap<String, JobCard>,
}

#[derive(Debug, Clone)]
struct SemanticFunc {
    idx: usize,
    file: String,
    line: usize,
    end_line: usize,
    name: String,
    qual_name: String,
    loc: usize,
    code: String,
    body_hash: String,
    tokens: HashSet<String>,
    in_scope: bool,
}

#[derive(Debug, Clone)]
struct CandidateCluster {
    /// Representative pair `(primary_idx, secondary_idx)` (best-scoring edge in component).
    primary_idx: usize,
    secondary_idx: usize,
    /// Additional files/functions in the same connected component (for 3+ copy clusters).
    extra_members: Vec<usize>,
    token_overlap: f64,
    score: f64,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct SemanticRunResult {
    pub(crate) findings: Vec<Finding>,
    pub(crate) queries_sent: usize,
    pub(crate) rejected: usize,
    pub(crate) errors: usize,
    pub(crate) prompt_tokens: usize,
    pub(crate) completion_tokens: usize,
    pub(crate) budget_paused: bool,
}

#[derive(Debug, Deserialize)]
struct DistillResponse {
    #[serde(default)]
    cards: Vec<DistillItem>,
}

#[derive(Debug, Deserialize)]
struct DistillItem {
    id: usize,
    #[serde(default)]
    job: String,
    #[serde(default)]
    category: String,
    #[serde(default)]
    reusable_job: bool,
}

#[derive(Debug, Deserialize)]
struct MatchResponse {
    #[serde(default)]
    pairs: Vec<MatchPair>,
}

#[derive(Debug, Deserialize)]
struct MatchPair {
    id_a: usize,
    id_b: usize,
    #[serde(default)]
    shared_job: String,
}

#[derive(Debug, Deserialize)]
struct VerifyVerdict {
    #[serde(default)]
    same_job: bool,
    #[serde(default)]
    confidence: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    edge_case_drift: String,
    #[serde(default)]
    actionable_fix: String,
    #[serde(default)]
    reason: String,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_semantic_reinvention_pass(
    repo_root: &Path,
    cone: &LocalConeIndex,
    sources: &HashMap<String, String>,
    cfg: &OracleConfig,
    is_in_scope: &dyn Fn(&str) -> bool,
    since_rev: Option<&str>,
    since_changed_files: Option<&HashSet<String>>,
    already_emitted_pairs: &HashSet<(String, String, String, String)>,
    max_verify_queries: usize,
    prior_cost_usd: f64,
    budget_usd: Option<f64>,
    estimate_usd: &dyn Fn(usize, usize) -> f64,
) -> SemanticRunResult {
    let mut res = SemanticRunResult::default();
    if max_verify_queries == 0 {
        return res;
    }
    if let Some(limit) = budget_usd
        && prior_cost_usd >= limit
    {
        res.budget_paused = true;
        return res;
    }

    let funcs = extract_semantic_functions(cone, sources, is_in_scope);
    let distinct_files: HashSet<&str> = funcs.iter().map(|f| f.file.as_str()).collect();
    if funcs.len() < 2 || distinct_files.len() < 2 {
        return res;
    }

    let cache_path = resolve_cache_path(repo_root);
    let mut cache = load_cache(&cache_path, &cfg.model);

    let mut cards: HashMap<usize, JobCard> = HashMap::new();
    let mut uncached_indices: Vec<usize> = Vec::new();
    for f in &funcs {
        if let Some(card) = cache.get(&f.body_hash) {
            cards.insert(f.idx, card.clone());
        } else {
            uncached_indices.push(f.idx);
        }
    }

    let client = match reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(75))
        .build()
    {
        Ok(c) => c,
        Err(_) => {
            res.errors += 1;
            return res;
        }
    };

    let current_cost = |r: &SemanticRunResult| -> f64 {
        prior_cost_usd + estimate_usd(r.prompt_tokens, r.completion_tokens)
    };
    let budget_hit = |r: &SemanticRunResult| -> bool {
        budget_usd.is_some_and(|limit| current_cost(r) >= limit)
    };

    // Stage 2: Concurrent batched Job-Card distillation for cache misses
    if !uncached_indices.is_empty() {
        let batches: Vec<Vec<usize>> = uncached_indices
            .chunks(DISTILL_BATCH_SIZE)
            .map(|c| c.to_vec())
            .collect();

        // Process in waves of 4 concurrent batches so `--budget-usd` can pause cleanly between waves.
        for wave in batches.chunks(4) {
            if budget_hit(&res) {
                res.budget_paused = true;
                break;
            }
            let wave_outcomes = std::thread::scope(|s| {
                let mut handles = Vec::with_capacity(wave.len());
                for batch in wave {
                    let client_ref = &client;
                    let funcs_ref = &funcs;
                    handles.push(
                        s.spawn(move || distill_one_batch(client_ref, cfg, funcs_ref, batch)),
                    );
                }
                let mut out = Vec::with_capacity(handles.len());
                for h in handles {
                    if let Ok(item) = h.join() {
                        out.push(item);
                    }
                }
                out
            });

            for (parsed, pt, ct) in wave_outcomes {
                res.queries_sent += 1;
                res.prompt_tokens += pt;
                res.completion_tokens += ct;
                match parsed {
                    Ok(items) => {
                        for item in items {
                            if let Some(f) = funcs.get(item.id)
                                && !item.job.trim().is_empty()
                            {
                                let card = JobCard {
                                    job: item.job.trim().to_string(),
                                    category: item.category.trim().to_ascii_lowercase(),
                                    reusable_job: item.reusable_job,
                                };
                                cache.insert(f.body_hash.clone(), card.clone());
                                cards.insert(item.id, card);
                            }
                        }
                    }
                    Err(_) => res.errors += 1,
                }
            }
        }
        save_cache(&cache_path, &cfg.model, &cache);
    }

    if res.budget_paused || budget_hit(&res) {
        res.budget_paused = true;
        return res;
    }

    // Filter to reusable Job Cards
    let reusable_ids: Vec<usize> = funcs
        .iter()
        .filter_map(|f| {
            let card = cards.get(&f.idx)?;
            if card.reusable_job && !NON_REUSABLE_CATEGORIES.contains(&card.category.as_str()) {
                Some(f.idx)
            } else {
                None
            }
        })
        .collect();

    if reusable_ids.len() < 2 {
        return res;
    }

    // Stage 3A: Single whole-repo LLM semantic matching call (~$0.001)
    let mut llm_pairs: Vec<(usize, usize)> = Vec::new();
    if !budget_hit(&res) {
        let (matched, pt, ct) = match_cards_via_llm(&client, cfg, &funcs, &cards, &reusable_ids);
        res.queries_sent += 1;
        res.prompt_tokens += pt;
        res.completion_tokens += ct;
        match matched {
            Ok(pairs) => llm_pairs = pairs,
            Err(_) => res.errors += 1,
        }
    }

    // Stage 3B: Hybrid TF-IDF cosine + connected-component cluster collapse
    let verify_cap = max_verify_queries.min(MAX_CLUSTERS_TO_VERIFY);
    let clusters = build_candidate_clusters(
        &funcs,
        &cards,
        &reusable_ids,
        &llm_pairs,
        since_changed_files,
        already_emitted_pairs,
        verify_cap,
    );

    if clusters.is_empty() || budget_hit(&res) {
        if budget_hit(&res) {
            res.budget_paused = true;
        }
        return res;
    }

    // Stage 4: Concurrent source-grounded verification in waves of 4
    let mut next_idx = 0usize;
    for wave in clusters.chunks(4) {
        if budget_hit(&res) {
            res.budget_paused = true;
            break;
        }
        let outcomes = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(wave.len());
            for cluster in wave {
                let client_ref = &client;
                let funcs_ref = &funcs;
                let cards_ref = &cards;
                handles.push(s.spawn(move || {
                    verify_one_cluster(client_ref, cfg, funcs_ref, cards_ref, cluster)
                }));
            }
            let mut out = Vec::with_capacity(handles.len());
            for h in handles {
                if let Ok(item) = h.join() {
                    out.push(item);
                }
            }
            out
        });

        for (cluster, verdict_res, pt, ct) in outcomes {
            res.queries_sent += 1;
            res.prompt_tokens += pt;
            res.completion_tokens += ct;
            match verdict_res {
                Ok(v)
                    if v.same_job
                        && v.confidence.eq_ignore_ascii_case("high")
                        && !v.severity.eq_ignore_ascii_case("reject")
                        && !v.severity.eq_ignore_ascii_case("minor") =>
                {
                    next_idx += 1;
                    let f_a = &funcs[cluster.primary_idx];
                    let f_b = &funcs[cluster.secondary_idx];
                    let job_label = cards
                        .get(&f_a.idx)
                        .map(|c| c.job.as_str())
                        .unwrap_or("duplicated job");
                    let total_files = 2 + cluster.extra_members.len();
                    let cross_pkg = package_bucket(&f_a.file) != package_bucket(&f_b.file);
                    let diff_names = !f_a.name.eq_ignore_ascii_case(&f_b.name);
                    let drift = v.edge_case_drift.trim();

                    let mut prefix = String::new();
                    if let Some(rev) = since_rev {
                        prefix = format!("[New since {rev}] ");
                    }
                    let name_note = if diff_names {
                        format!(
                            ", {:.0}% token overlap, different names",
                            cluster.token_overlap * 100.0
                        )
                    } else {
                        format!(", {:.0}% token overlap", cluster.token_overlap * 100.0)
                    };
                    let pkg_note = if cross_pkg { " (cross-package)" } else { "" };
                    let extra_note = if !cluster.extra_members.is_empty() {
                        let others: Vec<String> = cluster
                            .extra_members
                            .iter()
                            .take(3)
                            .map(|&i| format!("{}:{}", funcs[i].file, funcs[i].line))
                            .collect();
                        format!(" Also in: {}.", others.join(", "))
                    } else {
                        String::new()
                    };
                    let drift_note = if !drift.is_empty() {
                        format!(" Drift: {drift}")
                    } else {
                        String::new()
                    };

                    let proof_fact = format!(
                        "{prefix}Parallel implementation of \"{job_label}\" across {total_files} files{pkg_note} ({}L vs {}L{name_note}).{extra_note}{drift_note}",
                        f_a.loc, f_b.loc
                    );

                    let tier = if v.severity.eq_ignore_ascii_case("critical_drift")
                        && v.confidence.eq_ignore_ascii_case("high")
                    {
                        FindingTier::High
                    } else if v.severity.eq_ignore_ascii_case("minor")
                        || v.confidence.eq_ignore_ascii_case("low")
                    {
                        FindingTier::Low
                    } else {
                        FindingTier::Medium
                    };

                    res.findings.push(Finding {
                        id: format!("SNF-S10-{next_idx:03}"),
                        tier,
                        category: FindingCategory::Slop,
                        kind: "s10-semantic-reinvention".to_string(),
                        verification: VerificationMode::OracleVerified,
                        confidence: normalize_confidence(&v.confidence),
                        file: f_a.file.clone(),
                        line: f_a.line,
                        end_line: f_a.end_line,
                        function: f_a.qual_name.clone(),
                        secondary_file: Some(f_b.file.clone()),
                        secondary_line: Some(f_b.line),
                        secondary_function: Some(f_b.qual_name.clone()),
                        proof_fact,
                        detail: v.reason.trim().to_string(),
                        actionable_fix: v.actionable_fix.trim().to_string(),
                    });
                }
                Ok(_) => res.rejected += 1,
                Err(_) => res.errors += 1,
            }
        }
    }

    res
}

fn normalize_confidence(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "high" => "high".to_string(),
        "low" => "low".to_string(),
        _ => "medium".to_string(),
    }
}

fn extract_semantic_functions(
    cone: &LocalConeIndex,
    sources: &HashMap<String, String>,
    is_in_scope: &dyn Fn(&str) -> bool,
) -> Vec<SemanticFunc> {
    let mut out = Vec::new();
    for ir in cone.files.values() {
        // Skip polyglot SDK mirrors inside monorepos (e.g. apps/python-sdk vs apps/js-sdk)
        if ir
            .file_path
            .split('/')
            .any(|seg| seg.to_ascii_lowercase().ends_with("-sdk"))
        {
            continue;
        }
        let Some(src) = sources.get(&ir.file_path) else {
            continue;
        };
        let lines: Vec<&str> = src.lines().collect();
        if lines.is_empty() {
            continue;
        }
        let is_jsx_file = ir.file_path.ends_with(".tsx") || ir.file_path.ends_with(".jsx");
        let file_in_scope = is_in_scope(&ir.file_path);

        for func in &ir.functions {
            let short_name = func.name.as_str();
            if short_name.is_empty()
                || short_name.starts_with('<')
                || SKIP_FUNC_NAMES
                    .iter()
                    .any(|&skip| short_name.eq_ignore_ascii_case(skip))
            {
                continue;
            }
            if is_jsx_file && short_name.chars().next().is_some_and(char::is_uppercase) {
                continue;
            }
            let lo = func.start_line.max(1).min(lines.len());
            let hi = func.end_line.max(lo).min(lines.len());
            let slice = &lines[lo - 1..hi];
            let non_empty_loc = slice.iter().filter(|l| !l.trim().is_empty()).count();
            if !(8..=85).contains(&non_empty_loc) {
                continue;
            }
            let raw_code = slice.join("\n");
            // Skip JSX-heavy UI renderers
            if raw_code.matches("</").count() >= 4 {
                continue;
            }
            let tokens = tokenize_code(&raw_code);
            if tokens.len() < 8 {
                continue;
            }
            let code = clip_utf8(&raw_code, 2600).to_string();
            let body_hash = hash_normalized_body(&ir.language, &raw_code);
            out.push(SemanticFunc {
                idx: 0,
                file: ir.file_path.clone(),
                line: func.start_line,
                end_line: func.end_line,
                name: func.name.clone(),
                qual_name: func.qual_name.clone(),
                loc: non_empty_loc,
                code,
                body_hash,
                tokens,
                in_scope: file_in_scope,
            });
        }
    }

    // Prioritize in-scope functions and utility/core/parser/auth/security modules when capping large repos.
    if out.len() > MAX_FUNCS_PER_REPO {
        out.sort_by(|a, b| {
            (!a.in_scope)
                .cmp(&(!b.in_scope))
                .then_with(|| (!is_priority_module(&a.file)).cmp(&(!is_priority_module(&b.file))))
                .then_with(|| b.loc.cmp(&a.loc))
                .then_with(|| a.file.cmp(&b.file))
                .then_with(|| a.line.cmp(&b.line))
        });
        out.truncate(MAX_FUNCS_PER_REPO);
    } else {
        out.sort_by(|a, b| a.file.cmp(&b.file).then_with(|| a.line.cmp(&b.line)));
    }
    for (idx, f) in out.iter_mut().enumerate() {
        f.idx = idx;
    }
    out
}

fn is_priority_module(file: &str) -> bool {
    let lower = file.to_ascii_lowercase();
    const KEYWORDS: &[&str] = &[
        "util", "helper", "common", "shared", "core", "parse", "format", "valid", "sanitiz",
        "path", "url", "auth", "retry", "cookie", "json", "diff", "patch", "shell", "file",
        "string", "time", "error", "domain", "secret", "redact", "crypto", "token",
    ];
    KEYWORDS.iter().any(|kw| lower.contains(kw))
}

fn tokenize_code(code: &str) -> HashSet<String> {
    let mut set = HashSet::new();
    let mut cur = String::new();
    for ch in code.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            cur.push(ch.to_ascii_lowercase());
        } else {
            if cur.len() >= 2 && cur.chars().next().is_some_and(|c| !c.is_ascii_digit()) {
                set.insert(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        }
    }
    if cur.len() >= 2 && cur.chars().next().is_some_and(|c| !c.is_ascii_digit()) {
        set.insert(cur);
    }
    set
}

fn hash_normalized_body(language: &str, code: &str) -> String {
    // 64-bit FNV-1a over language + whitespace-collapsed body (stable across Rust versions).
    let mut h: u64 = 0xcbf29ce484222325;
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
    };
    feed(language.as_bytes());
    feed(b":");
    for word in code.split_whitespace() {
        feed(word.as_bytes());
        feed(b" ");
    }
    format!("{h:016x}")
}

fn resolve_cache_path(repo_root: &Path) -> PathBuf {
    let git_dir = repo_root.join(".git");
    if git_dir.is_dir() {
        return git_dir.join("sniff-cache").join("job-cards-v1.json");
    }
    let repo_hash = hash_normalized_body("repo", &repo_root.to_string_lossy());
    std::env::temp_dir()
        .join("sniff-cache")
        .join(format!("job-cards-{repo_hash}.json"))
}

fn load_cache(path: &Path, model: &str) -> BTreeMap<String, JobCard> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return BTreeMap::new();
    };
    let Ok(parsed) = serde_json::from_str::<JobCardCacheFile>(&raw) else {
        return BTreeMap::new();
    };
    if parsed.schema_version != CACHE_SCHEMA_VERSION || parsed.model != model {
        return BTreeMap::new();
    }
    parsed.entries
}

fn save_cache(path: &Path, model: &str, entries: &BTreeMap<String, JobCard>) {
    if let Some(parent) = path.parent()
        && std::fs::create_dir_all(parent).is_err()
    {
        return;
    }
    let payload = JobCardCacheFile {
        schema_version: CACHE_SCHEMA_VERSION,
        model: model.to_string(),
        entries: entries.clone(),
    };
    if let Ok(json) = serde_json::to_string(&payload) {
        let _ = std::fs::write(path, json);
    }
}

fn build_chat_body(
    cfg: &OracleConfig,
    system_prompt: &str,
    user_prompt: &str,
    max_tokens: usize,
) -> serde_json::Value {
    let mut body = serde_json::json!({
        "model": cfg.model,
        "temperature": 0.0,
        "max_tokens": max_tokens,
        "response_format": { "type": "json_object" },
        "messages": [
            { "role": "system", "content": system_prompt },
            { "role": "user", "content": user_prompt }
        ]
    });
    if cfg.endpoint.contains("deepseek") {
        body["thinking"] = serde_json::json!({ "type": "disabled" });
    }
    body
}

fn extract_content_and_usage(raw_response: &str) -> Result<(String, usize, usize), String> {
    let parsed: serde_json::Value =
        serde_json::from_str(raw_response).map_err(|e| format!("invalid API JSON: {e}"))?;
    let pt = parsed["usage"]["prompt_tokens"].as_u64().unwrap_or(0) as usize;
    let ct = parsed["usage"]["completion_tokens"].as_u64().unwrap_or(0) as usize;
    let content = parsed["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or("");
    let cleaned = content
        .trim()
        .trim_start_matches("```json")
        .trim_start_matches("```")
        .trim_end_matches("```")
        .trim()
        .to_string();
    Ok((cleaned, pt, ct))
}

fn distill_one_batch(
    client: &reqwest::blocking::Client,
    cfg: &OracleConfig,
    funcs: &[SemanticFunc],
    batch_indices: &[usize],
) -> (Result<Vec<DistillItem>, String>, usize, usize) {
    let mut user_prompt =
        String::from("Distill each function below into a Canonical Job Card:\n\n");
    for &idx in batch_indices {
        let f = &funcs[idx];
        let snippet = clip_utf8(&f.code, 1000);
        user_prompt.push_str(&format!(
            "### ID={} ({}:{} `{}`, {} LOC)\n```\n{}\n```\n\n",
            f.idx, f.file, f.line, f.name, f.loc, snippet
        ));
    }
    let body = build_chat_body(cfg, DISTILL_SYSTEM, &user_prompt, 2400);
    let raw = match post_oracle_json_with_retry(client, cfg, &body) {
        Ok(t) => t,
        Err(e) => return (Err(e), 0, 0),
    };
    let (cleaned, pt, ct) = match extract_content_and_usage(&raw) {
        Ok(v) => v,
        Err(e) => return (Err(e), 0, 0),
    };
    let parsed = serde_json::from_str::<DistillResponse>(&cleaned)
        .map(|r| r.cards)
        .map_err(|e| format!("parse distill JSON failed: {e}"));
    (parsed, pt, ct)
}

type MatchBatchResult = (Result<Vec<(usize, usize)>, String>, usize, usize);

fn match_cards_via_llm(
    client: &reqwest::blocking::Client,
    cfg: &OracleConfig,
    funcs: &[SemanticFunc],
    cards: &HashMap<usize, JobCard>,
    reusable_ids: &[usize],
) -> MatchBatchResult {
    let mut sorted_ids = reusable_ids.to_vec();
    sorted_ids.sort_by(|&a, &b| {
        let ca = cards.get(&a).map(|c| c.category.as_str()).unwrap_or("");
        let cb = cards.get(&b).map(|c| c.category.as_str()).unwrap_or("");
        ca.cmp(cb)
            .then_with(|| funcs[a].file.cmp(&funcs[b].file))
            .then_with(|| funcs[a].line.cmp(&funcs[b].line))
    });
    sorted_ids.truncate(MAX_CARDS_FOR_LLM_MATCH);

    let mut prompt = format!(
        "Repository — {} reusable function Job Cards:\n\n",
        sorted_ids.len()
    );
    for &fid in &sorted_ids {
        let f = &funcs[fid];
        if let Some(c) = cards.get(&fid) {
            prompt.push_str(&format!(
                "- ID={} [{}] `{}` (`{}`, {}L): {}\n",
                fid, c.category, f.file, f.name, f.loc, c.job
            ));
        }
    }

    let body = build_chat_body(cfg, MATCH_SYSTEM, &prompt, 1200);
    let raw = match post_oracle_json_with_retry(client, cfg, &body) {
        Ok(t) => t,
        Err(e) => return (Err(e), 0, 0),
    };
    let (cleaned, pt, ct) = match extract_content_and_usage(&raw) {
        Ok(v) => v,
        Err(e) => return (Err(e), 0, 0),
    };
    let parsed = serde_json::from_str::<MatchResponse>(&cleaned)
        .map(|r| {
            let _ = &r.pairs.first().map(|p| &p.shared_job);
            r.pairs
                .into_iter()
                .filter_map(|p| {
                    if p.id_a != p.id_b
                        && cards.contains_key(&p.id_a)
                        && cards.contains_key(&p.id_b)
                        && funcs[p.id_a].file != funcs[p.id_b].file
                    {
                        Some((p.id_a.min(p.id_b), p.id_a.max(p.id_b)))
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>()
        })
        .map_err(|e| format!("parse match JSON failed: {e}"));
    (parsed, pt, ct)
}

fn job_words(text: &str) -> HashSet<String> {
    let mut words = HashSet::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() {
            cur.push(ch.to_ascii_lowercase());
        } else {
            if cur.len() >= 2 && !STOPWORDS.contains(&cur.as_str()) {
                words.insert(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        }
    }
    if cur.len() >= 2 && !STOPWORDS.contains(&cur.as_str()) {
        words.insert(cur);
    }
    words
}

fn token_jaccard(a: &HashSet<String>, b: &HashSet<String>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count();
    let union = a.len() + b.len() - inter;
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

fn calls_func(caller: &SemanticFunc, callee: &SemanticFunc) -> bool {
    callee.name.len() >= 3 && caller.code.contains(&format!("{}(", callee.name))
}

fn direct_call_between(a: &SemanticFunc, b: &SemanticFunc) -> bool {
    calls_func(a, b) || calls_func(b, a)
}

fn pair_already_emitted(
    a: &SemanticFunc,
    b: &SemanticFunc,
    already_emitted: &HashSet<(String, String, String, String)>,
) -> bool {
    already_emitted.contains(&(
        a.file.clone(),
        a.qual_name.clone(),
        b.file.clone(),
        b.qual_name.clone(),
    )) || already_emitted.contains(&(
        b.file.clone(),
        b.qual_name.clone(),
        a.file.clone(),
        a.qual_name.clone(),
    ))
}

fn build_candidate_clusters(
    funcs: &[SemanticFunc],
    cards: &HashMap<usize, JobCard>,
    reusable_ids: &[usize],
    llm_pairs: &[(usize, usize)],
    since_changed_files: Option<&HashSet<String>>,
    already_emitted_pairs: &HashSet<(String, String, String, String)>,
    limit: usize,
) -> Vec<CandidateCluster> {
    // Compute IDF over reusable Job Cards
    let mut df: HashMap<String, usize> = HashMap::new();
    let mut word_sets: HashMap<usize, HashSet<String>> = HashMap::new();
    for &fid in reusable_ids {
        let ws = cards
            .get(&fid)
            .map(|c| job_words(&c.job))
            .unwrap_or_default();
        for w in &ws {
            *df.entry(w.clone()).or_insert(0) += 1;
        }
        word_sets.insert(fid, ws);
    }
    let n_docs = reusable_ids.len().max(1) as f64;
    let idf: HashMap<&str, f64> = df
        .iter()
        .map(|(w, &cnt)| (w.as_str(), ((n_docs + 1.0) / (cnt as f64 + 1.0)).ln() + 1.0))
        .collect();

    let weighted_sim = |id1: usize, id2: usize| -> f64 {
        let (Some(w1), Some(w2)) = (word_sets.get(&id1), word_sets.get(&id2)) else {
            return 0.0;
        };
        if w1.is_empty() || w2.is_empty() {
            return 0.0;
        }
        let inter: f64 = w1
            .intersection(w2)
            .map(|w| {
                let v = idf.get(w.as_str()).copied().unwrap_or(1.0);
                v * v
            })
            .sum();
        let norm1: f64 = w1
            .iter()
            .map(|w| {
                let v = idf.get(w.as_str()).copied().unwrap_or(1.0);
                v * v
            })
            .sum::<f64>()
            .sqrt();
        let norm2: f64 = w2
            .iter()
            .map(|w| {
                let v = idf.get(w.as_str()).copied().unwrap_or(1.0);
                v * v
            })
            .sum::<f64>()
            .sqrt();
        if norm1 > 0.0 && norm2 > 0.0 {
            inter / (norm1 * norm2)
        } else {
            0.0
        }
    };

    let mut edges: HashMap<(usize, usize), (f64, f64)> = HashMap::new();

    let mut consider_pair = |ia: usize, ib: usize, base_score: f64| {
        let (lo, hi) = (ia.min(ib), ia.max(ib));
        let f1 = &funcs[lo];
        let f2 = &funcs[hi];
        if f1.file == f2.file || (!f1.in_scope && !f2.in_scope) {
            return;
        }
        if let Some(changed) = since_changed_files
            && !changed.contains(&f1.file)
            && !changed.contains(&f2.file)
        {
            return;
        }
        if direct_call_between(f1, f2) || pair_already_emitted(f1, f2, already_emitted_pairs) {
            return;
        }
        let syn_ov = token_jaccard(&f1.tokens, &f2.tokens);
        let type4_boost = if !f1.name.eq_ignore_ascii_case(&f2.name) && syn_ov < 0.55 {
            0.08
        } else {
            0.0
        };
        let score = base_score + type4_boost;
        edges
            .entry((lo, hi))
            .and_modify(|e| {
                if score > e.0 {
                    *e = (score, syn_ov);
                }
            })
            .or_insert((score, syn_ov));
    };

    for &(ia, ib) in llm_pairs {
        let sim = weighted_sim(ia, ib);
        consider_pair(ia, ib, 1.0 + sim);
    }

    for i in 0..reusable_ids.len() {
        let id1 = reusable_ids[i];
        let c1 = &cards[&id1];
        for &id2 in &reusable_ids[i + 1..] {
            let c2 = &cards[&id2];
            let same_cat = c1.category == c2.category;
            let sim = weighted_sim(id1, id2);
            if (same_cat && sim >= 0.45) || sim >= 0.60 {
                consider_pair(id1, id2, sim);
            }
        }
    }

    if edges.is_empty() {
        return Vec::new();
    }

    // Connected-component clustering so 3-way copies emit ONE cluster instead of 3 redundant pairs!
    let mut adj: HashMap<usize, Vec<usize>> = HashMap::new();
    for &(u, v) in edges.keys() {
        adj.entry(u).or_default().push(v);
        adj.entry(v).or_default().push(u);
    }

    let mut visited: HashSet<usize> = HashSet::new();
    let mut clusters: Vec<CandidateCluster> = Vec::new();

    let mut nodes: Vec<usize> = adj.keys().copied().collect();
    nodes.sort_unstable();

    for start in nodes {
        if !visited.insert(start) {
            continue;
        }
        let mut comp: Vec<usize> = vec![start];
        let mut stack = vec![start];
        while let Some(u) = stack.pop() {
            if let Some(nbrs) = adj.get(&u) {
                for &v in nbrs {
                    if visited.insert(v) {
                        comp.push(v);
                        stack.push(v);
                    }
                }
            }
        }
        // Drop any node in this component that already directly calls another member of the
        // component (e.g. a delegating wrapper around one of the copies).
        let comp_snapshot = comp.clone();
        comp.retain(|&x| {
            !comp_snapshot
                .iter()
                .any(|&y| y != x && calls_func(&funcs[x], &funcs[y]))
        });
        if comp.len() < 2 {
            continue;
        }
        // Pick the highest-scoring edge in this component as the representative pair.
        let mut best: Option<(usize, usize, f64, f64)> = None;
        for i in 0..comp.len() {
            for j in (i + 1)..comp.len() {
                let (lo, hi) = (comp[i].min(comp[j]), comp[i].max(comp[j]));
                if let Some(&(score, syn_ov)) = edges.get(&(lo, hi)) {
                    let better = match best {
                        None => true,
                        Some((_, _, bscore, _)) => score > bscore,
                    };
                    if better {
                        best = Some((lo, hi, score, syn_ov));
                    }
                }
            }
        }
        let Some((p, s, score, syn_ov)) = best else {
            continue;
        };
        let mut extra_members: Vec<usize> =
            comp.into_iter().filter(|&x| x != p && x != s).collect();
        // Keep one representative per distinct file
        let mut seen_files: BTreeSet<&str> = BTreeSet::new();
        seen_files.insert(&funcs[p].file);
        seen_files.insert(&funcs[s].file);
        extra_members.retain(|&x| seen_files.insert(&funcs[x].file));

        clusters.push(CandidateCluster {
            primary_idx: p,
            secondary_idx: s,
            extra_members,
            token_overlap: syn_ov,
            score,
        });
    }

    clusters.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| funcs[a.primary_idx].file.cmp(&funcs[b.primary_idx].file))
            .then_with(|| funcs[a.primary_idx].line.cmp(&funcs[b.primary_idx].line))
    });
    clusters.truncate(limit);
    clusters
}

fn verify_one_cluster(
    client: &reqwest::blocking::Client,
    cfg: &OracleConfig,
    funcs: &[SemanticFunc],
    cards: &HashMap<usize, JobCard>,
    cluster: &CandidateCluster,
) -> (
    CandidateCluster,
    Result<VerifyVerdict, String>,
    usize,
    usize,
) {
    let f_a = &funcs[cluster.primary_idx];
    let f_b = &funcs[cluster.secondary_idx];
    let c_a = cards.get(&f_a.idx);
    let c_b = cards.get(&f_b.idx);

    let prompt = format!(
        "Candidate Type-4 pair (category: `{}` vs `{}`, token overlap: {:.0}%):\n\n\
         ### Function A: `{}:{}` (`{}`, {} LOC)\n\
         Job card: {}\n```\n{}\n```\n\n\
         ### Function B: `{}:{}` (`{}`, {} LOC)\n\
         Job card: {}\n```\n{}\n```",
        c_a.map(|c| c.category.as_str()).unwrap_or("unknown"),
        c_b.map(|c| c.category.as_str()).unwrap_or("unknown"),
        cluster.token_overlap * 100.0,
        f_a.file,
        f_a.line,
        f_a.name,
        f_a.loc,
        c_a.map(|c| c.job.as_str()).unwrap_or(""),
        f_a.code,
        f_b.file,
        f_b.line,
        f_b.name,
        f_b.loc,
        c_b.map(|c| c.job.as_str()).unwrap_or(""),
        f_b.code,
    );

    let body = build_chat_body(cfg, VERIFY_SYSTEM, &prompt, 550);
    let raw = match post_oracle_json_with_retry(client, cfg, &body) {
        Ok(t) => t,
        Err(e) => return (cluster.clone(), Err(e), 0, 0),
    };
    let (cleaned, pt, ct) = match extract_content_and_usage(&raw) {
        Ok(v) => v,
        Err(e) => return (cluster.clone(), Err(e), 0, 0),
    };
    let parsed = serde_json::from_str::<VerifyVerdict>(&cleaned)
        .map_err(|e| format!("parse verify JSON failed: {e}"));
    (cluster.clone(), parsed, pt, ct)
}

fn package_bucket(rel: &str) -> String {
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.len() >= 2
        && matches!(
            parts[0],
            "packages" | "apps" | "crates" | "libs" | "services"
        )
    {
        format!("{}/{}", parts[0], parts[1])
    } else if parts.len() > 1 {
        parts[0].to_string()
    } else {
        ".".to_string()
    }
}

fn clip_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_func(idx: usize, file: &str, name: &str, code: &str) -> SemanticFunc {
        SemanticFunc {
            idx,
            file: file.to_string(),
            line: 10,
            end_line: 30,
            name: name.to_string(),
            qual_name: name.to_string(),
            loc: 20,
            code: code.to_string(),
            body_hash: hash_normalized_body("ts", code),
            tokens: tokenize_code(code),
            in_scope: true,
        }
    }

    #[test]
    fn body_hash_is_whitespace_invariant_and_distinguishes_edits() {
        let a = hash_normalized_body("ts", "function f(x) {\n  return x + 1;\n}");
        let b = hash_normalized_body("ts", "function f(x) { return x + 1; }");
        let c = hash_normalized_body("ts", "function f(x) { return x + 2; }");
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn clusters_collapse_three_way_copies_and_exclude_direct_calls() {
        let f0 = mk_func(
            0,
            "src/a.ts",
            "getBodyJson",
            "req.setEncoding('utf8'); JSON.parse(body);",
        );
        let f1 = mk_func(
            1,
            "src/b.ts",
            "readJsonBody",
            "Buffer.concat(chunks); JSON.parse(raw);",
        );
        let f2 = mk_func(
            2,
            "src/c.ts",
            "parseReqJson",
            "const txt = await text(req); JSON.parse(txt);",
        );
        let f3 = mk_func(3, "src/d.ts", "wrapBody", "return getBodyJson(req);");
        let funcs = vec![f0, f1, f2, f3];

        let mut cards = HashMap::new();
        for i in 0..4 {
            cards.insert(
                i,
                JobCard {
                    job: "read HTTP request body stream and parse JSON".to_string(),
                    category: "url_http".to_string(),
                    reusable_job: true,
                },
            );
        }

        let clusters = build_candidate_clusters(
            &funcs,
            &cards,
            &[0, 1, 2, 3],
            &[(0, 1), (1, 2), (0, 2), (0, 3)],
            None,
            &HashSet::new(),
            10,
        );
        // f3 directly calls getBodyJson(), so it must be excluded; f0, f1, f2 collapse into ONE cluster!
        assert_eq!(clusters.len(), 1);
        assert_eq!(clusters[0].extra_members.len(), 1);
    }

    #[test]
    fn cache_round_trip_validates_model_and_schema() {
        let tmp = tempfile::TempDir::with_prefix("sniff-s10-cache-").unwrap();
        let path = tmp.path().join("job-cards.json");
        let mut entries = BTreeMap::new();
        entries.insert(
            "abc123".to_string(),
            JobCard {
                job: "redact secrets from nested dicts".to_string(),
                category: "security_sanitize".to_string(),
                reusable_job: true,
            },
        );
        save_cache(&path, "deepseek-flash", &entries);
        assert_eq!(load_cache(&path, "deepseek-flash").len(), 1);
        assert!(load_cache(&path, "other-model").is_empty());
    }
}
