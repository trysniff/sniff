//! Production scan pipeline for the Mini-RVSDG contract & structural slop engine.

use super::aar::{
    AssumptionSource, RepoAarCache, ResolutionVerdict, ResolvedAssumption,
    detect_s6_dead_defensive_branches_cached, mine_may_belief_outliers, mine_unawaited_async_calls,
    resolve_function_assumptions_cached,
};
use super::lower_source_file;
use super::oracle::{
    OracleConfig, OracleQuery, SlopOracleQuery, adjudicate_batch, adjudicate_slop_batch,
    extract_function_excerpt, make_query,
};
use super::report::{
    Finding, FindingCategory, FindingTier, ReportFormat, ScanReport, ScanStats, VerificationMode,
    is_minor_s8_proof, render_json, render_markdown, render_terminal,
};
use super::semantic::{collect_base_semantic_hashes, run_semantic_reinvention_pass};
use super::slop::{
    DriftedCloneCandidate, SlopKind, StructuralSlopCandidate, analyze_cross_file_slop_with_sources,
    detect_drifted_clone_guards, detect_s4_dead_internal_helpers, detect_s5_ceremony_compression,
    detect_s7_single_impl_abstractions, detect_s8_duplicated_knowledge,
    detect_s9_scattered_helpers_with_sources, detect_s11_repeated_inline_blocks_capped,
    find_cluster_site_in_cone, is_generated_source, same_monorepo_package,
};
use super::summaries::{FunctionSummary, LocalConeIndex};
use clap::ValueEnum;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum CheckMode {
    #[default]
    All,
    Contracts,
    Slop,
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub target_path: PathBuf,
    pub diff: Option<String>,
    pub since: Option<String>,
    pub only: Vec<String>,
    pub check: CheckMode,
    pub offline: bool,
    pub include_open: bool,
    pub semantic: bool,
    pub format: ReportFormat,
    pub output: Option<PathBuf>,
    pub baseline: Option<PathBuf>,
    pub write_baseline: Option<PathBuf>,
    pub max_queries: usize,
    pub budget_usd: Option<f64>,
    pub skip_dotenv: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            target_path: PathBuf::from("."),
            diff: None,
            since: None,
            only: Vec::new(),
            check: CheckMode::All,
            offline: false,
            include_open: false,
            semantic: false,
            format: ReportFormat::Md,
            output: None,
            baseline: None,
            write_baseline: None,
            max_queries: 60,
            budget_usd: None,
            skip_dotenv: false,
        }
    }
}

const MAX_SOURCE_FILE_BYTES: usize = 512_000;

type FuncSpanMap = HashMap<(String, String), Vec<(usize, usize)>>;

fn lookup_func_span(
    spans: &FuncSpanMap,
    file: &str,
    qual_name: &str,
    near_line: usize,
) -> Option<(usize, usize)> {
    let list = spans.get(&(file.to_string(), qual_name.to_string()))?;
    if list.len() == 1 {
        return list.first().copied();
    }
    list.iter()
        .copied()
        .find(|&(s, e)| near_line >= s && near_line <= e)
        .or_else(|| {
            list.iter()
                .copied()
                .min_by_key(|&(s, _)| s.abs_diff(near_line))
        })
}

struct RepoContext {
    cone: LocalConeIndex,
    sources: HashMap<String, String>,
    func_spans: FuncSpanMap,
    class_ctors: HashMap<(String, String), (usize, usize)>,
    callee_defs: HashMap<String, Vec<(String, usize, usize)>>,
    method_defs: HashMap<String, Vec<(String, usize, usize)>>,
    functions_indexed: usize,
    files_skipped_unreadable_or_large: usize,
    files_failed_parse: usize,
}

/// Execute a full or scoped scan and return the structured `ScanReport`.
pub fn run_scan(opts: &ScanOptions) -> Result<ScanReport, String> {
    let started = std::time::Instant::now();
    if opts.budget_usd.is_some_and(|b| !b.is_finite() || b < 0.0) {
        return Err("invalid --budget-usd: must be a finite non-negative number".to_string());
    }
    if !opts.offline && opts.max_queries == 0 {
        return Err("invalid --max-queries: must be at least 1 in online mode".to_string());
    }
    if !opts.target_path.exists() {
        return Err(format!(
            "target path does not exist: {}",
            opts.target_path.display()
        ));
    }

    let (repo_root, target_scope) = resolve_repo_root(&opts.target_path);
    let canonical_target = strip_windows_verbatim(
        std::fs::canonicalize(&opts.target_path).unwrap_or_else(|_| opts.target_path.clone()),
    );
    let resolved_only: Vec<String> = opts
        .only
        .iter()
        .map(|raw| {
            let p = Path::new(raw);
            if !p.is_absolute() && canonical_target.is_dir() && canonical_target.join(p).exists() {
                normalize_rel(&repo_root, &canonical_target.join(p))
            } else {
                normalize_rel(&repo_root, p)
            }
        })
        .filter(|s| !s.is_empty())
        .collect();
    let only_list: Vec<String> = if !resolved_only.is_empty() {
        resolved_only.clone()
    } else if let Some(ref scope_rel) = target_scope {
        vec![scope_rel.clone()]
    } else {
        Vec::new()
    };

    let config = crate::config_loader::resolve_config(&repo_root)?;

    // Validate provider credentials upfront when running online so misconfigured runs fail fast.
    let oracle_cfg = if opts.offline {
        None
    } else {
        Some(OracleConfig::resolve(&repo_root, opts.skip_dotenv)?)
    };

    // Only explicit `--only` flags or a single-file target un-skip default ignored directories
    // (like `types/` or `tests/`); scanning a directory keeps standard directory skips intact.
    let mut explicit_targets = collect_explicit_targets(&repo_root, &resolved_only);
    if opts.target_path.is_file()
        && let Some(ref single_file) = target_scope
    {
        explicit_targets.insert(single_file.clone());
    }
    let ctx = index_repository(&repo_root, &config.ignore, &explicit_targets)?;

    let effective_diff = opts.diff.as_deref().or(opts.since.as_deref());
    let scoped_files = resolve_scope(
        &repo_root,
        &ctx.cone,
        effective_diff,
        target_scope.as_deref(),
        &resolved_only,
    )?;
    let files_in_scope = match &scoped_files {
        Some(set) => set.len(),
        None => ctx.cone.files_indexed,
    };

    // Fast path for `--since <rev>`: if zero files changed (and no untracked files exist),
    // stay completely silent without running any base diff or oracle calls.
    if let Some(since_rev) = opts.since.as_deref()
        && let Some(ref set) = scoped_files
        && set.is_empty()
        && git_diff_name_status(&repo_root, since_rev)?.is_empty()
    {
        return Ok(ScanReport {
            schema_version: 1,
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            target: opts.target_path.to_string_lossy().replace('\\', "/"),
            scope: build_scope_description(opts.diff.as_deref(), opts.since.as_deref(), &only_list),
            stats: ScanStats {
                files_indexed: ctx.cone.files_indexed,
                files_in_scope: 0,
                functions_indexed: ctx.functions_indexed,
                offline: opts.offline,
                elapsed_ms: started.elapsed().as_millis(),
                files_skipped_unreadable_or_large: ctx.files_skipped_unreadable_or_large,
                files_failed_parse: ctx.files_failed_parse,
                ..ScanStats::default()
            },
            findings: Vec::new(),
        });
    }

    let is_in_scope = |rel: &str| -> bool {
        match &scoped_files {
            Some(set) => set.contains(rel),
            None => true,
        }
    };

    let mut unsat_killed = 0usize;
    let mut sat_findings: Vec<ResolvedAssumption> = Vec::new();
    let mut sentinel_queries: Vec<OracleQuery> = Vec::new();
    let mut drifted_queries: Vec<(OracleQuery, DriftedCloneCandidate)> = Vec::new();
    let mut async_queries: Vec<OracleQuery> = Vec::new();
    let mut a3_queries: Vec<OracleQuery> = Vec::new();
    let mut swallow_queries: Vec<OracleQuery> = Vec::new();
    let mut leak_queries: Vec<OracleQuery> = Vec::new();
    let mut open_queries: Vec<OracleQuery> = Vec::new();

    let aar_cache = RepoAarCache::build(&ctx.cone);
    let caller_index = if !opts.offline {
        Some(build_caller_snippet_index(&ctx.cone))
    } else {
        None
    };

    // --- Half 1: Broken Contracts ---
    if matches!(opts.check, CheckMode::All | CheckMode::Contracts) {
        let mut seen_bug = HashSet::<(String, String, String)>::new();
        let repo_label = repo_root
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("repo")
            .to_string();

        // D1: Drifted-clone missing guards (include if either twin is in scope)
        for dc in detect_drifted_clone_guards(&ctx.cone) {
            if !is_in_scope(&dc.unguarded_file) && !is_in_scope(&dc.guarded_file) {
                continue;
            }
            if !seen_bug.insert((
                dc.unguarded_file.clone(),
                dc.unguarded_function.clone(),
                dc.boundary_symbol.clone(),
            )) {
                continue;
            }
            let src = ctx
                .sources
                .get(&dc.unguarded_file)
                .map(String::as_str)
                .unwrap_or("");
            let mut twin_code = ctx
                .sources
                .get(&dc.guarded_file)
                .map(|s| {
                    format!(
                        "Guarded twin `{}` in {}:{}-{}:\n{}",
                        dc.guarded_function,
                        dc.guarded_file,
                        dc.guarded_start_line,
                        dc.guarded_end_line,
                        extract_function_excerpt(
                            s,
                            dc.guarded_start_line,
                            dc.guarded_end_line,
                            None
                        )
                    )
                })
                .unwrap_or_default();
            if let Some(callee) = dc
                .boundary_symbol
                .strip_prefix("drifted_null:")
                .or_else(|| dc.boundary_symbol.strip_prefix("drifted_try:"))
            {
                let u_def = lookup_d1_callee_snippet(
                    &ctx,
                    &dc.unguarded_file,
                    &dc.unguarded_function,
                    callee,
                );
                if !u_def.is_empty() {
                    twin_code.push('\n');
                    twin_code.push_str(&u_def);
                }
                if dc.guarded_file != dc.unguarded_file {
                    let g_def = lookup_d1_callee_snippet(
                        &ctx,
                        &dc.guarded_file,
                        &dc.guarded_function,
                        callee,
                    );
                    if !g_def.is_empty() && g_def != u_def {
                        twin_code.push('\n');
                        twin_code.push_str(&g_def);
                    }
                }
            }
            if let Some(cidx) = &caller_index
                && let Some(u_ir) = ctx.cone.files.get(&dc.unguarded_file)
                && let Some(u_func) = u_ir.functions.iter().find(|f| {
                    f.qual_name == dc.unguarded_function && f.start_line == dc.unguarded_start_line
                })
            {
                let caller_ctx = format_caller_context(cidx, &ctx.sources, u_func, None);
                if !caller_ctx.is_empty() {
                    twin_code.push('\n');
                    twin_code.push_str(&caller_ctx);
                }
            }
            let ra = ResolvedAssumption {
                file_path: dc.unguarded_file.clone(),
                function: dc.unguarded_function.clone(),
                line: dc.sink_line,
                source: AssumptionSource::MayBeliefOutlier,
                predicate: dc.minimal_premise.clone(),
                verdict: ResolutionVerdict::AbductivelyOpen {
                    minimal_premise: dc.minimal_premise.clone(),
                    boundary_symbol: dc.boundary_symbol.clone(),
                },
                thin_slice_lines: vec![dc.sink_line],
            };
            if let Some(q) = make_query(
                &repo_label,
                ra,
                src,
                dc.unguarded_start_line,
                dc.unguarded_end_line,
                twin_code,
            ) {
                drifted_queries.push((q, dc));
            }
        }

        // D2: Unawaited async calls to unambiguously async repo-defined functions
        for ua in mine_unawaited_async_calls(&ctx.cone) {
            if !is_in_scope(&ua.file_path) {
                continue;
            }
            if let ResolutionVerdict::AbductivelyOpen {
                ref boundary_symbol,
                ..
            } = ua.verdict
                && seen_bug.insert((
                    ua.file_path.clone(),
                    ua.function.clone(),
                    boundary_symbol.clone(),
                ))
            {
                let src = ctx
                    .sources
                    .get(&ua.file_path)
                    .map(String::as_str)
                    .unwrap_or("");
                let (fs, fe) =
                    lookup_func_span(&ctx.func_spans, &ua.file_path, &ua.function, ua.line)
                        .unwrap_or((ua.line, ua.line + 10));
                let extra =
                    lookup_extra_context(&ctx, &ua.file_path, &ua.function, boundary_symbol);
                if let Some(q) = make_query(&repo_label, ua, src, fs, fe, extra) {
                    async_queries.push(q);
                }
            }
        }

        // Cross-caller A3 belief outliers (computed across whole repo, filtered to scope)
        for a in mine_may_belief_outliers(&ctx.cone) {
            if !is_in_scope(&a.file_path) {
                continue;
            }
            if let ResolutionVerdict::AbductivelyOpen {
                ref boundary_symbol,
                ..
            } = a.verdict
                && seen_bug.insert((
                    a.file_path.clone(),
                    a.function.clone(),
                    boundary_symbol.clone(),
                ))
            {
                let src = ctx
                    .sources
                    .get(&a.file_path)
                    .map(String::as_str)
                    .unwrap_or("");
                let (fs, fe) = lookup_func_span(&ctx.func_spans, &a.file_path, &a.function, a.line)
                    .unwrap_or((a.line, a.line + 10));
                let extra = lookup_extra_context(&ctx, &a.file_path, &a.function, boundary_symbol);
                if let Some(q) = make_query(&repo_label, a, src, fs, fe, extra) {
                    a3_queries.push(q);
                }
            }
        }

        // Per-function AAR resolution (uses repo-wide precomputed cache for O(N) scaling)
        for ir in ctx.cone.files.values() {
            if !is_in_scope(&ir.file_path) {
                continue;
            }
            let file_outcomes = aar_cache.file_callee_outcomes(ir, &ctx.cone);
            for func in &ir.functions {
                for r in resolve_function_assumptions_cached(func, ir, &file_outcomes, &aar_cache) {
                    match &r.verdict {
                        ResolutionVerdict::ProvenImpossible => unsat_killed += 1,
                        ResolutionVerdict::ProvenViolated { witness } => {
                            // Two-tier SAT resolution:
                            // - `--offline`: emit deterministically as Critical SAT (full $0 recall).
                            // - Online mode: route ALL SAT witnesses through the binary oracle at
                            //   top priority so coupled loop invariants, mutated module dicts, and
                            //   format/type invariants never emit unverified `CRITICAL` FPs when an
                            //   API key is active.
                            if !opts.offline {
                                let is_neg1_slice = r.predicate.contains("not -1 sentinel");
                                let dedup_tag = if is_neg1_slice {
                                    format!("sentinel_slice:{}", r.line)
                                } else {
                                    format!("sat_check:{}:{}", r.line, r.predicate)
                                };
                                if seen_bug.insert((
                                    r.file_path.clone(),
                                    r.function.clone(),
                                    dedup_tag,
                                )) {
                                    let src = ctx
                                        .sources
                                        .get(&r.file_path)
                                        .map(String::as_str)
                                        .unwrap_or("");
                                    let mut extra = if func.is_exported {
                                        "Visibility: exported / public\n".to_string()
                                    } else {
                                        "Visibility: private (non-exported) helper\n".to_string()
                                    };
                                    if let Some(cidx) = &caller_index {
                                        extra.push_str(&format_caller_context(
                                            cidx,
                                            &ctx.sources,
                                            func,
                                            None,
                                        ));
                                    }
                                    if let Some((_, map_name)) = r.predicate.rsplit_once(" in ") {
                                        extra.push_str(&format_map_context(
                                            src,
                                            map_name.trim(),
                                            func.start_line,
                                            func.end_line,
                                        ));
                                    }
                                    let (premise, bsym) = if is_neg1_slice {
                                        let p = if func.is_exported {
                                            format!(
                                                "{witness}. In JS/Python, slicing with `-1` as the end index silently drops the last element/character rather than raising an error. Can a realistic runtime input reach line {} without the searched delimiter/item (vs. being guaranteed present by an upstream check, regex, or type invariant)?",
                                                r.line
                                            )
                                        } else {
                                            format!(
                                                "{witness}. In JS/Python, slicing with `-1` as the end index silently drops the last element/character rather than raising an error. This function is a private (non-exported) helper: set `can_violate: false` if its callers only pass internally constructed formatted identifiers (e.g. `<app>/<id>`, `<owner>/<repo>`, structured keys) expected to contain the delimiter by internal convention, and set `can_violate: true` ONLY if a caller can realistically pass user input, config strings, external API data, or an unvalidated string lacking the delimiter to line {}.",
                                                r.line
                                            )
                                        };
                                        (p, format!("sentinel_slice:{}", r.line))
                                    } else {
                                        let p = format!(
                                            "{witness}. Inspect the full function (including loop invariants, earlier `if`/`elif` branches, and state transitions): can this violation actually occur at line {} on a realistic execution path?",
                                            r.line
                                        );
                                        (p, format!("sat_contract:{}", r.line))
                                    };
                                    let routed = ResolvedAssumption {
                                        verdict: ResolutionVerdict::AbductivelyOpen {
                                            minimal_premise: premise,
                                            boundary_symbol: bsym,
                                        },
                                        ..r
                                    };
                                    if let Some(q) = make_query(
                                        &repo_label,
                                        routed,
                                        src,
                                        func.start_line,
                                        func.end_line,
                                        extra,
                                    ) {
                                        sentinel_queries.push(q);
                                    }
                                }
                            } else {
                                sat_findings.push(r);
                            }
                        }
                        ResolutionVerdict::AbductivelyOpen {
                            boundary_symbol, ..
                        } => {
                            if boundary_symbol.starts_with("silent_catch:") {
                                continue;
                            }
                            let dedup_key = if r.predicate.contains(" in ") {
                                (
                                    r.file_path.clone(),
                                    String::new(),
                                    format!("dict_key:{}", r.predicate),
                                )
                            } else {
                                (
                                    r.file_path.clone(),
                                    r.function.clone(),
                                    boundary_symbol.clone(),
                                )
                            };
                            if seen_bug.insert(dedup_key) {
                                let src = ctx
                                    .sources
                                    .get(&r.file_path)
                                    .map(String::as_str)
                                    .unwrap_or("");
                                let mut extra = lookup_extra_context(
                                    &ctx,
                                    &r.file_path,
                                    &r.function,
                                    boundary_symbol,
                                );
                                let is_leak = boundary_symbol.starts_with("resource:");
                                if is_leak && is_packaging_or_build_script(&r.file_path) {
                                    continue;
                                }
                                if is_leak {
                                    extra.push_str(&format_class_cleanup_context(ir, src, func));
                                }
                                if let Some((_, map_name)) = r.predicate.rsplit_once(" in ") {
                                    extra.push_str(&format_map_context(
                                        src,
                                        map_name.trim(),
                                        func.start_line,
                                        func.end_line,
                                    ));
                                }
                                let is_mut_swallow =
                                    boundary_symbol.starts_with("mutation_swallow:");
                                if !is_leak
                                    && !is_mut_swallow
                                    && let Some(cidx) = &caller_index
                                {
                                    let caller_ctx = format_caller_context(
                                        cidx,
                                        &ctx.sources,
                                        func,
                                        Some(boundary_symbol.as_str()),
                                    );
                                    if !caller_ctx.is_empty() {
                                        extra.push_str(&caller_ctx);
                                    }
                                }
                                if let Some(q) = make_query(
                                    &repo_label,
                                    r,
                                    src,
                                    func.start_line,
                                    func.end_line,
                                    extra,
                                ) {
                                    if is_leak {
                                        leak_queries.push(q);
                                    } else if is_mut_swallow {
                                        swallow_queries.push(q);
                                    } else {
                                        open_queries.push(q);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // --- Half 2: Cross-File & Repo-Wide Structural Slop ---
    let mut slop_candidates: Vec<StructuralSlopCandidate> = Vec::new();
    let s11_limit = if opts.since.is_some() { None } else { Some(6) };
    if matches!(opts.check, CheckMode::All | CheckMode::Slop) {
        slop_candidates = collect_slop_candidates_scoped(
            &ctx,
            &aar_cache,
            &is_in_scope,
            opts.include_open,
            s11_limit,
        );
    }

    let mut base_semantic_hashes: Option<HashSet<(String, String, String)>> = None;

    // --- True delta filtering for `--since <rev>` (NEW findings + GREW multi-file clusters) ---
    if let Some(since_rev) = opts.since.as_deref() {
        let (base_ctx, rename_map) = build_base_repo_context(
            &repo_root,
            since_rev,
            &ctx,
            &config.ignore,
            &explicit_targets,
        )?;
        if opts.semantic && !opts.offline && opts.check != CheckMode::Contracts {
            base_semantic_hashes = Some(collect_base_semantic_hashes(
                &base_ctx.cone,
                &base_ctx.sources,
                &rename_map,
            ));
        }
        let base_aar_cache = RepoAarCache::build(&base_ctx.cone);

        if matches!(opts.check, CheckMode::All | CheckMode::Slop) && !slop_candidates.is_empty() {
            let base_all_slop = collect_slop_candidates_scoped(
                &base_ctx,
                &base_aar_cache,
                &|_| true,
                opts.include_open,
                None,
            );
            let mut base_slop_files: HashMap<String, HashSet<String>> = HashMap::new();
            // Track pre-existing `S3` pairs whose `(file, qual_name)` disappeared at HEAD (moved/renamed
            // or split across files, e.g. `lib3/foo.py` replacing `lib/foo.py` without `git diff` `R`).
            let mut base_moved_s3_pairs: HashSet<(String, String)> = HashSet::new();
            for mut bc in base_all_slop {
                if bc.kind == SlopKind::SemanticClonePair
                    && let Some(ref sf) = bc.secondary_file
                    && let Some(ref sfn) = bc.secondary_function
                {
                    let orig_a_gone = !ctx
                        .func_spans
                        .contains_key(&(bc.primary_file.clone(), bc.primary_function.clone()));
                    let orig_b_gone = !ctx.func_spans.contains_key(&(sf.clone(), sfn.clone()));
                    if orig_a_gone || orig_b_gone {
                        let pair = if bc.primary_function <= *sfn {
                            (bc.primary_function.clone(), sfn.clone())
                        } else {
                            (sfn.clone(), bc.primary_function.clone())
                        };
                        base_moved_s3_pairs.insert(pair);
                    }
                }
                // Remap renamed paths (`old -> new`) so moving an unchanged file does not falsely
                // re-emit pre-existing findings as `[New since <rev>]`.
                if let Some(mapped) = rename_map.get(&bc.primary_file) {
                    bc.primary_file = mapped.clone();
                }
                if let Some(ref sf) = bc.secondary_file
                    && let Some(mapped) = rename_map.get(sf)
                {
                    bc.secondary_file = Some(mapped.clone());
                }
                for rf in &mut bc.related_files {
                    if let Some(mapped) = rename_map.get(rf.as_str()) {
                        *rf = mapped.clone();
                    }
                }
                let key = bc.canonical_delta_key();
                let entry = base_slop_files.entry(key).or_default();
                if bc.related_files.is_empty() {
                    entry.insert(bc.primary_file);
                    if let Some(sf) = bc.secondary_file {
                        entry.insert(sf);
                    }
                } else {
                    for rf in bc.related_files {
                        entry.insert(rf);
                    }
                }
            }

            let mut delta_slop = Vec::new();
            for mut cand in slop_candidates {
                let key = cand.canonical_delta_key();
                match base_slop_files.get(&key) {
                    None => {
                        if cand.kind == SlopKind::SemanticClonePair
                            && let Some(ref sfn) = cand.secondary_function
                        {
                            let pair = if cand.primary_function <= *sfn {
                                (cand.primary_function.clone(), sfn.clone())
                            } else {
                                (sfn.clone(), cand.primary_function.clone())
                            };
                            if base_moved_s3_pairs.contains(&pair) {
                                continue;
                            }
                        }
                        cand.proof_fact = format!("[New since {since_rev}] {}", cand.proof_fact);
                        delta_slop.push(cand);
                    }
                    Some(base_files)
                        if matches!(
                            cand.kind,
                            SlopKind::DuplicatedKnowledge
                                | SlopKind::ScatteredHelper
                                | SlopKind::RepeatedInlineBlock
                        ) && cand.related_files.len() > base_files.len() =>
                    {
                        let mut added: Vec<String> = cand
                            .related_files
                            .iter()
                            .filter(|f| !base_files.contains(*f))
                            .cloned()
                            .collect();
                        added.sort();
                        if !added.is_empty() {
                            // Point `primary_*` directly at the newly added file copy when possible,
                            // and prefer a `secondary_*` copy in the SAME monorepo package so the
                            // oracle never rejects an intra-package duplicate as cross-package.
                            let sec_file = cand.secondary_file.clone().unwrap_or_default();
                            if let Some(new_prim) = added
                                .iter()
                                .find(|f| f.as_str() != sec_file.as_str())
                                .or_else(|| added.first())
                                && let Some((sym, lno, end_lno)) = find_cluster_site_in_cone(
                                    &ctx.cone,
                                    &ctx.sources,
                                    &cand,
                                    new_prim,
                                )
                            {
                                cand.primary_file = new_prim.clone();
                                cand.primary_function = sym;
                                cand.primary_line = lno;
                                cand.primary_end_line = end_lno;
                            }
                            let is_self_paired =
                                cand.secondary_file.as_deref() == Some(cand.primary_file.as_str());
                            if is_self_paired
                                || !same_monorepo_package(
                                    &cand.primary_file,
                                    cand.secondary_file.as_deref().unwrap_or(""),
                                )
                            {
                                // Prefer another copy in the same monorepo package as `primary_file`;
                                // if self-paired (added file happened to be the initial canonical peer),
                                // fall back to any other distinct file in `related_files`.
                                let pick_peer = |require_same_pkg: bool| {
                                    cand.related_files
                                        .iter()
                                        .filter(|f| {
                                            f.as_str() != cand.primary_file.as_str()
                                                && (!require_same_pkg
                                                    || same_monorepo_package(f, &cand.primary_file))
                                        })
                                        .min_by_key(|f| {
                                            let lower = f.to_ascii_lowercase();
                                            let shared = lower.contains("/util")
                                                || lower.contains("/shared")
                                                || lower.contains("/common")
                                                || lower.contains("/core")
                                                || lower.contains("/lib/");
                                            (
                                                if shared { 0usize } else { 1usize },
                                                f.len(),
                                                f.as_str(),
                                            )
                                        })
                                };
                                if let Some(peer) = pick_peer(true).or_else(|| {
                                    if is_self_paired {
                                        pick_peer(false)
                                    } else {
                                        None
                                    }
                                }) && let Some((ssym, slno, send_lno)) =
                                    find_cluster_site_in_cone(&ctx.cone, &ctx.sources, &cand, peer)
                                {
                                    cand.secondary_file = Some(peer.clone());
                                    cand.secondary_function = Some(ssym);
                                    cand.secondary_line = Some(slno);
                                    cand.secondary_end_line = Some(send_lno);
                                }
                            }
                            if same_monorepo_package(
                                &cand.primary_file,
                                cand.secondary_file.as_deref().unwrap_or(""),
                            ) {
                                cand.proof_fact = cand.proof_fact.replace(" (cross-package)", "");
                            }
                            let added_preview = if added.len() > 3 {
                                format!("+{}, +{} more", added[..3].join(", +"), added.len() - 3)
                            } else {
                                format!("+{}", added.join(", +"))
                            };
                            cand.proof_fact = format!(
                                "[Grew {} -> {} files since {since_rev}: {added_preview}] {}",
                                base_files.len(),
                                cand.related_files.len(),
                                cand.proof_fact
                            );
                            delta_slop.push(cand);
                        }
                    }
                    Some(_) => {
                        // Pre-existing unchanged finding -> stay silent.
                    }
                }
            }
            // Apply S11 result cap AFTER `--since` delta filtering so pre-existing top-6 clusters
            // neither hide newly added clusters nor promote #7 into a false `[New since]` hit.
            let mut s11_delta: Vec<StructuralSlopCandidate> = Vec::new();
            let mut other_delta: Vec<StructuralSlopCandidate> = Vec::new();
            for c in delta_slop {
                if c.kind == SlopKind::RepeatedInlineBlock {
                    s11_delta.push(c);
                } else {
                    other_delta.push(c);
                }
            }
            s11_delta.sort_by(|a, b| {
                b.score
                    .partial_cmp(&a.score)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.primary_file.cmp(&b.primary_file))
                    .then_with(|| a.primary_line.cmp(&b.primary_line))
            });
            s11_delta.truncate(6);
            other_delta.extend(s11_delta);
            slop_candidates = other_delta;
        }

        if matches!(opts.check, CheckMode::All | CheckMode::Contracts)
            && (!sat_findings.is_empty()
                || !sentinel_queries.is_empty()
                || !drifted_queries.is_empty()
                || !async_queries.is_empty()
                || !a3_queries.is_empty()
                || !swallow_queries.is_empty()
                || !leak_queries.is_empty()
                || !open_queries.is_empty())
        {
            let base_contract_keys =
                collect_base_contract_keys(&base_ctx, &base_aar_cache, &rename_map, &is_in_scope);
            sat_findings.retain(|a| {
                !base_contract_keys.contains(&(
                    a.file_path.clone(),
                    a.function.clone(),
                    a.predicate.clone(),
                ))
            });
            let retain_new_bug = |q: &OracleQuery| -> bool {
                !base_contract_keys.contains(&(
                    q.assumption.file_path.clone(),
                    q.assumption.function.clone(),
                    q.boundary_symbol.clone(),
                )) && !base_contract_keys.contains(&(
                    q.assumption.file_path.clone(),
                    q.assumption.function.clone(),
                    q.assumption.predicate.clone(),
                ))
            };
            sentinel_queries.retain(retain_new_bug);
            drifted_queries.retain(|(q, _)| retain_new_bug(q));
            async_queries.retain(retain_new_bug);
            a3_queries.retain(retain_new_bug);
            swallow_queries.retain(retain_new_bug);
            leak_queries.retain(retain_new_bug);
            open_queries.retain(retain_new_bug);
        }
    }

    // Load optional baseline snapshot before filtering/oracle adjudication.
    let baseline_set: HashSet<(String, String, String)> = match opts.baseline.as_deref() {
        Some(path) => load_baseline_entries(path)?,
        None => HashSet::new(),
    };
    let mut suppressed_count = 0usize;
    let is_suppressed = |file: &str, line: usize, kind: &str, function: &str| -> bool {
        if baseline_set.contains(&(file.to_string(), kind.to_string(), function.to_string())) {
            return true;
        }
        let Some(src) = ctx.sources.get(file) else {
            return false;
        };
        let fn_start = lookup_func_span(&ctx.func_spans, file, function, line).map(|(s, _)| s);
        is_suppressed_inline(src, line, fn_start, kind, CommentSyntax::from_file(file))
    };
    let is_suppressed_pair = |file: &str,
                              line: usize,
                              kind: &str,
                              function: &str,
                              sec_file: Option<&str>,
                              sec_line: Option<usize>,
                              sec_fn: Option<&str>|
     -> bool {
        if is_suppressed(file, line, kind, function) {
            return true;
        }
        if let (Some(sf), Some(sl)) = (sec_file, sec_line) {
            let sfn = sec_fn.unwrap_or("");
            if is_suppressed(sf, sl, kind, sfn) {
                return true;
            }
        }
        false
    };

    // Filter inline-suppressed & baselined candidates before oracle adjudication to avoid wasting queries.
    let filter_bug_vec = |qs: Vec<OracleQuery>, sup: &mut usize| -> Vec<OracleQuery> {
        qs.into_iter()
            .filter(|q| {
                let kind = contract_kind(q);
                if is_suppressed(
                    &q.assumption.file_path,
                    q.assumption.line,
                    &kind,
                    &q.assumption.function,
                ) {
                    *sup += 1;
                    false
                } else {
                    true
                }
            })
            .collect()
    };
    sentinel_queries = filter_bug_vec(sentinel_queries, &mut suppressed_count);
    async_queries = filter_bug_vec(async_queries, &mut suppressed_count);
    drifted_queries.retain(|(q, dc)| {
        if is_suppressed_pair(
            &q.assumption.file_path,
            q.assumption.line,
            "d1-drifted-clone-missing-guard",
            &q.assumption.function,
            Some(&dc.guarded_file),
            Some(dc.guarded_start_line),
            Some(&dc.guarded_function),
        ) {
            suppressed_count += 1;
            false
        } else {
            true
        }
    });
    a3_queries = filter_bug_vec(a3_queries, &mut suppressed_count);
    swallow_queries = filter_bug_vec(swallow_queries, &mut suppressed_count);
    leak_queries = filter_bug_vec(leak_queries, &mut suppressed_count);
    open_queries = filter_bug_vec(open_queries, &mut suppressed_count);
    slop_candidates.retain(|c| {
        let kind = slop_kind_label(c.kind.clone());
        if is_suppressed_pair(
            &c.primary_file,
            c.primary_line,
            kind,
            &c.primary_function,
            c.secondary_file.as_deref(),
            c.secondary_line,
            c.secondary_function.as_deref(),
        ) {
            suppressed_count += 1;
            false
        } else {
            true
        }
    });

    // Roll up multiple S8 duplicated-knowledge hits on the exact same participating file-set
    // into a single finding (avoiding per-regex spam on cloned file pairs and saving oracle queries),
    // while recording the 2-file sites so S8 hits strictly inside an emitted S3 clone pair can be
    // suppressed cleanly after verification.
    let (mut slop_candidates, s8_two_file_sites) = rollup_s8_by_file_set(slop_candidates);

    // --- Build findings (Deterministic SAT + Online Oracle or Offline Candidates) ---
    let mut findings: Vec<Finding> = Vec::new();
    let mut next_id = 1usize;

    // Deterministic SAT witnesses are always included directly at Critical tier
    // (deduplicated per file + function + predicate so repeated derefs on one variable emit once).
    let mut seen_sat = HashSet::<(String, String, String)>::new();
    let mut sat_proven = 0usize;
    for sat in sat_findings {
        let witness = match &sat.verdict {
            ResolutionVerdict::ProvenViolated { witness } => witness.clone(),
            _ => continue,
        };
        if !seen_sat.insert((
            sat.file_path.clone(),
            sat.function.clone(),
            sat.predicate.clone(),
        )) {
            continue;
        }
        let kind = match sat.source {
            AssumptionSource::MustBeliefContradiction => "a2-must-belief-contradiction",
            AssumptionSource::AdversarialOutcomeProbe => "sat-sentinel-violation",
            _ => "sat-contract-violation",
        };
        if is_suppressed(&sat.file_path, sat.line, kind, &sat.function) {
            suppressed_count += 1;
            continue;
        }
        sat_proven += 1;
        findings.push(Finding {
            id: format!("SNF-{next_id:03}"),
            tier: FindingTier::Critical,
            category: FindingCategory::Contract,
            kind: kind.to_string(),
            verification: VerificationMode::Deterministic,
            confidence: "high".to_string(),
            file: sat.file_path,
            line: sat.line,
            end_line: sat.line,
            function: sat.function,
            secondary_file: None,
            secondary_line: None,
            secondary_function: None,
            proof_fact: witness,
            detail: sat.predicate,
            actionable_fix: "Guard or validate the boundary condition before reaching this sink."
                .to_string(),
        });
        next_id += 1;
    }

    let mut stats = ScanStats {
        files_indexed: ctx.cone.files_indexed,
        files_in_scope,
        functions_indexed: ctx.functions_indexed,
        unsat_killed,
        sat_proven,
        offline: opts.offline,
        suppressed: suppressed_count,
        files_skipped_unreadable_or_large: ctx.files_skipped_unreadable_or_large,
        files_failed_parse: ctx.files_failed_parse,
        ..ScanStats::default()
    };

    let drifted_meta: HashMap<(String, String, String), (String, usize, String)> = drifted_queries
        .iter()
        .map(|(_, dc)| {
            (
                (
                    dc.unguarded_file.clone(),
                    dc.unguarded_function.clone(),
                    dc.boundary_symbol.clone(),
                ),
                (
                    dc.guarded_file.clone(),
                    dc.guarded_start_line,
                    dc.guarded_function.clone(),
                ),
            )
        })
        .collect();

    if opts.offline {
        if opts.semantic && opts.format != ReportFormat::Json {
            eprintln!("Note: --semantic requires online mode (skipped with --offline).");
        }
        // Offline $0 mode: by default emit deterministic / high-precision findings (`SAT`, `A2`,
        // scoped `D2`, and balanced structural slop). Unverified abductive `OPEN` probes (`D1`,
        // `A3`, `D3`, `ResourceLeak`) are opt-in via `--include-open`.
        for q in async_queries.into_iter().take(15) {
            findings.push(Finding {
                id: format!("SNF-{next_id:03}"),
                tier: FindingTier::Medium,
                category: FindingCategory::Contract,
                kind: contract_kind(&q),
                verification: VerificationMode::OfflineCandidate,
                confidence: "unverified".to_string(),
                file: q.assumption.file_path,
                line: q.assumption.line,
                end_line: q.assumption.line,
                function: q.assumption.function,
                secondary_file: None,
                secondary_line: None,
                secondary_function: None,
                proof_fact: q.minimal_premise,
                detail: format!("Boundary symbol: `{}`", q.boundary_symbol),
                actionable_fix:
                    "Verify manually or re-run without `--offline` for oracle confirmation."
                        .to_string(),
            });
            next_id += 1;
        }
        if opts.include_open {
            for (q, dc) in drifted_queries.into_iter().take(15) {
                findings.push(Finding {
                    id: format!("SNF-{next_id:03}"),
                    tier: FindingTier::Medium,
                    category: FindingCategory::Contract,
                    kind: "d1-drifted-clone-missing-guard".to_string(),
                    verification: VerificationMode::OfflineCandidate,
                    confidence: "unverified".to_string(),
                    file: q.assumption.file_path,
                    line: q.assumption.line,
                    end_line: q.assumption.line,
                    function: q.assumption.function,
                    secondary_file: Some(dc.guarded_file),
                    secondary_line: Some(dc.guarded_start_line),
                    secondary_function: Some(dc.guarded_function),
                    proof_fact: q.minimal_premise,
                    detail: format!("Boundary symbol: `{}`", q.boundary_symbol),
                    actionable_fix:
                        "Verify manually or re-run without `--offline` for oracle confirmation."
                            .to_string(),
                });
                next_id += 1;
            }
            for q in a3_queries
                .into_iter()
                .take(20)
                .chain(swallow_queries.into_iter().take(15))
            {
                findings.push(Finding {
                    id: format!("SNF-{next_id:03}"),
                    tier: FindingTier::Medium,
                    category: FindingCategory::Contract,
                    kind: contract_kind(&q),
                    verification: VerificationMode::OfflineCandidate,
                    confidence: "unverified".to_string(),
                    file: q.assumption.file_path,
                    line: q.assumption.line,
                    end_line: q.assumption.line,
                    function: q.assumption.function,
                    secondary_file: None,
                    secondary_line: None,
                    secondary_function: None,
                    proof_fact: q.minimal_premise,
                    detail: format!("Boundary symbol: `{}`", q.boundary_symbol),
                    actionable_fix:
                        "Verify manually or re-run without `--offline` for oracle confirmation."
                            .to_string(),
                });
                next_id += 1;
            }
            for q in leak_queries.into_iter().take(15) {
                findings.push(Finding {
                    id: format!("SNF-{next_id:03}"),
                    tier: FindingTier::Medium,
                    category: FindingCategory::Contract,
                    kind: "resource-leak".to_string(),
                    verification: VerificationMode::OfflineCandidate,
                    confidence: "unverified".to_string(),
                    file: q.assumption.file_path,
                    line: q.assumption.line,
                    end_line: q.assumption.line,
                    function: q.assumption.function,
                    secondary_file: None,
                    secondary_line: None,
                    secondary_function: None,
                    proof_fact: q.minimal_premise,
                    detail: format!("Boundary symbol: `{}`", q.boundary_symbol),
                    actionable_fix: "Ensure resource cleanup in a `with`/`try..finally` block."
                        .to_string(),
                });
                next_id += 1;
            }
        }
        // In `--offline` mode without an LLM oracle, hold back broad Tier-2 B3 pure-compute
        // heuristics unless `--include-open` is explicitly requested (Tier-1 stdlib-utility
        // B3 candidates still surface offline, and BOTH tiers go to the LLM in online mode).
        if !opts.include_open {
            slop_candidates.retain(|c| {
                !(c.kind == SlopKind::WheelReinvention
                    && c.proof_fact.contains("broad pure-compute heuristic"))
            });
        }
        for cand in select_balanced_slop(slop_candidates, 30) {
            findings.push(Finding {
                id: format!("SNF-{next_id:03}"),
                tier: FindingTier::Low,
                category: FindingCategory::Slop,
                kind: slop_kind_label(cand.kind).to_string(),
                verification: VerificationMode::OfflineCandidate,
                confidence: "unverified".to_string(),
                file: cand.primary_file,
                line: cand.primary_line,
                end_line: cand.primary_end_line,
                function: cand.primary_function,
                secondary_file: cand.secondary_file,
                secondary_line: cand.secondary_line,
                secondary_function: cand.secondary_function,
                proof_fact: cand.proof_fact,
                detail: String::new(),
                actionable_fix:
                    "Review locally or re-run with an API key (without `--offline`) for LLM verification."
                        .to_string(),
            });
            next_id += 1;
        }
    } else if let Some(cfg) = oracle_cfg {
        // Online mode: allocate max_queries across Half 1 (bugs) and Half 2 (slop).
        // Round-robin across self-contained contract buckets (`SAT-sentinel`, `D2`, `D1`, `D3`,
        // `A3`, `ResourceLeak`). Speculative single-function `OPEN` boundary probes (whose safety
        // depends on unseen callers or unwritten API contracts) are opt-in via `--include-open`,
        // matching `--offline` mode.
        let active_open_queries = if opts.include_open {
            open_queries
        } else {
            stats.open_boundaries_skipped = open_queries.len();
            Vec::new()
        };
        let drifted_only: Vec<OracleQuery> = drifted_queries.into_iter().map(|(q, _)| q).collect();
        let (all_bug_q, unscheduled_sat_bugs) = select_balanced_bugs(
            [
                sentinel_queries,
                async_queries,
                drifted_only,
                swallow_queries,
                a3_queries,
                leak_queries,
                active_open_queries,
            ],
            opts.max_queries,
        );

        let repo_label = repo_root
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("repo")
            .to_string();
        let all_slop_q: Vec<SlopOracleQuery> =
            select_balanced_slop(slop_candidates, opts.max_queries)
                .into_iter()
                .map(|c| {
                    let primary_code = ctx
                        .sources
                        .get(&c.primary_file)
                        .map(|s| {
                            extract_function_excerpt(s, c.primary_line, c.primary_end_line, None)
                        })
                        .unwrap_or_default();
                    let secondary_code =
                        match (&c.secondary_file, c.secondary_line, c.secondary_end_line) {
                            (Some(sf), Some(sl), Some(se)) => ctx
                                .sources
                                .get(sf)
                                .map(|s| extract_function_excerpt(s, sl, se, None))
                                .unwrap_or_default(),
                            _ => String::new(),
                        };
                    SlopOracleQuery {
                        repo: repo_label.clone(),
                        candidate: c,
                        primary_code,
                        secondary_code,
                    }
                })
                .collect();

        let (bug_limit, slop_limit) = allocate_query_budgets(
            opts.check,
            opts.max_queries,
            all_bug_q.len(),
            all_slop_q.len(),
        );
        let mut bug_q_iter = all_bug_q.into_iter();
        let selected_bugs: Vec<OracleQuery> = bug_q_iter.by_ref().take(bug_limit).collect();
        let overflow_bugs: Vec<OracleQuery> = bug_q_iter.collect();
        let selected_slop: Vec<SlopOracleQuery> = all_slop_q.into_iter().take(slop_limit).collect();

        // Check zero/tiny budget upfront before hitting network.
        let budget_exhausted = |cost: f64| opts.budget_usd.is_some_and(|b| cost >= b);
        let emit_sat_fallback = |q: OracleQuery,
                                 reason: &str,
                                 findings: &mut Vec<Finding>,
                                 next_id: &mut usize,
                                 sat_proven: &mut usize| {
            if !q.boundary_symbol.starts_with("sat_contract:")
                && !q.boundary_symbol.starts_with("sentinel_slice:")
            {
                return;
            }
            *sat_proven += 1;
            findings.push(Finding {
                id: format!("SNF-{:03}", *next_id),
                tier: FindingTier::High,
                category: FindingCategory::Contract,
                kind: contract_kind(&q),
                verification: VerificationMode::OfflineCandidate,
                confidence: "unverified".to_string(),
                file: q.assumption.file_path,
                line: q.assumption.line,
                end_line: q.assumption.line,
                function: q.assumption.function,
                secondary_file: None,
                secondary_line: None,
                secondary_function: None,
                proof_fact: q.minimal_premise,
                detail: format!(
                    "Deterministic SAT witness preserved without online adjudication ({reason})."
                ),
                actionable_fix: "Verify manually or re-run when oracle verification completes."
                    .to_string(),
            });
            *next_id += 1;
        };

        // Preserve any deterministic SAT witnesses that exceeded `--max-queries` rather than
        // silently dropping them.
        for overflow_q in overflow_bugs.into_iter().chain(unscheduled_sat_bugs) {
            emit_sat_fallback(
                overflow_q,
                "max-queries limit reached",
                &mut findings,
                &mut next_id,
                &mut stats.sat_proven,
            );
        }

        let semantic_requested = opts.semantic
            && matches!(opts.check, CheckMode::All | CheckMode::Slop)
            && opts.max_queries > 0;
        if budget_exhausted(0.0)
            && (!selected_bugs.is_empty() || !selected_slop.is_empty() || semantic_requested)
        {
            stats.budget_paused = true;
            for q in selected_bugs {
                emit_sat_fallback(
                    q,
                    "budget limit reached",
                    &mut findings,
                    &mut next_id,
                    &mut stats.sat_proven,
                );
            }
        } else {
            // Process in small batches of 4 (matching max_workers) so --budget-usd pauses promptly.
            let mut bug_iter = selected_bugs.into_iter().peekable();
            while bug_iter.peek().is_some() {
                if budget_exhausted(stats.estimated_cost_usd) {
                    stats.budget_paused = true;
                    for rem in bug_iter {
                        emit_sat_fallback(
                            rem,
                            "budget limit reached",
                            &mut findings,
                            &mut next_id,
                            &mut stats.sat_proven,
                        );
                    }
                    break;
                }
                let chunk: Vec<OracleQuery> = bug_iter.by_ref().take(4).collect();
                let outcomes = adjudicate_batch(&cfg, chunk, 4);
                for o in outcomes {
                    stats.oracle_queries_sent += 1;
                    stats.prompt_tokens += o.prompt_tokens;
                    stats.completion_tokens += o.completion_tokens;
                    stats.estimated_cost_usd = estimate_usd_for_provider(
                        &cfg.endpoint,
                        &cfg.model,
                        stats.prompt_tokens,
                        stats.completion_tokens,
                    );
                    match o.verdict {
                        Ok(v) if v.fact_verified && v.can_violate => {
                            let tier = if v.confidence.eq_ignore_ascii_case("high") {
                                FindingTier::Critical
                            } else if v.confidence.eq_ignore_ascii_case("medium") {
                                FindingTier::High
                            } else {
                                FindingTier::Medium
                            };
                            let (secondary_file, secondary_line, secondary_function) = drifted_meta
                                .get(&(
                                    o.query.assumption.file_path.clone(),
                                    o.query.assumption.function.clone(),
                                    o.query.boundary_symbol.clone(),
                                ))
                                .map(|(sf, sl, sfn)| {
                                    (Some(sf.clone()), Some(*sl), Some(sfn.clone()))
                                })
                                .unwrap_or((None, None, None));
                            findings.push(Finding {
                                id: format!("SNF-{next_id:03}"),
                                tier,
                                category: FindingCategory::Contract,
                                kind: contract_kind(&o.query),
                                verification: VerificationMode::OracleVerified,
                                confidence: v.confidence.to_ascii_lowercase(),
                                file: o.query.assumption.file_path,
                                line: o.query.assumption.line,
                                end_line: o.query.assumption.line,
                                function: o.query.assumption.function,
                                secondary_file,
                                secondary_line,
                                secondary_function,
                                proof_fact: o.query.minimal_premise,
                                detail: v.reason,
                                actionable_fix: v.concrete_trigger,
                            });
                            next_id += 1;
                        }
                        Ok(_) => stats.oracle_rejected += 1,
                        Err(e) => {
                            stats.oracle_errors += 1;
                            if stats.first_oracle_error.is_none() {
                                stats.first_oracle_error = Some(e.clone());
                            }
                            emit_sat_fallback(
                                o.query,
                                "oracle error",
                                &mut findings,
                                &mut next_id,
                                &mut stats.sat_proven,
                            );
                        }
                    }
                }
            }

            for chunk in selected_slop.chunks(4) {
                if budget_exhausted(stats.estimated_cost_usd) {
                    stats.budget_paused = true;
                    break;
                }
                let outcomes = adjudicate_slop_batch(&cfg, chunk.to_vec(), 4);
                for o in outcomes {
                    stats.oracle_queries_sent += 1;
                    stats.prompt_tokens += o.prompt_tokens;
                    stats.completion_tokens += o.completion_tokens;
                    stats.estimated_cost_usd = estimate_usd_for_provider(
                        &cfg.endpoint,
                        &cfg.model,
                        stats.prompt_tokens,
                        stats.completion_tokens,
                    );
                    match o.verdict {
                        Ok(v) if v.fact_verified && v.is_slop => {
                            let is_cross_pkg =
                                o.query.candidate.proof_fact.contains("cross-package");
                            let has_drift = o.query.candidate.proof_fact.contains("drift")
                                || o.query.candidate.proof_fact.contains("Diverged");
                            let tier = if v.confidence.eq_ignore_ascii_case("high")
                                && (!is_cross_pkg || has_drift)
                            {
                                FindingTier::High
                            } else if v.confidence.eq_ignore_ascii_case("low") {
                                FindingTier::Low
                            } else {
                                FindingTier::Medium
                            };
                            let c = o.query.candidate;
                            findings.push(Finding {
                                id: format!("SNF-{next_id:03}"),
                                tier,
                                category: FindingCategory::Slop,
                                kind: slop_kind_label(c.kind).to_string(),
                                verification: VerificationMode::OracleVerified,
                                confidence: v.confidence.to_ascii_lowercase(),
                                file: c.primary_file,
                                line: c.primary_line,
                                end_line: c.primary_end_line,
                                function: c.primary_function,
                                secondary_file: c.secondary_file,
                                secondary_line: c.secondary_line,
                                secondary_function: c.secondary_function,
                                proof_fact: c.proof_fact,
                                detail: v.reason,
                                actionable_fix: v.actionable_fix,
                            });
                            next_id += 1;
                        }
                        Ok(_) => stats.oracle_rejected += 1,
                        Err(e) => {
                            stats.oracle_errors += 1;
                            if stats.first_oracle_error.is_none() {
                                stats.first_oracle_error = Some(e);
                            }
                        }
                    }
                }
            }

            // S10: Type-4 Semantic Redundancy ("Same Job Done Different Ways") — opt-in online only.
            // Runs after static S1–S9 verification when `--semantic` is set, skipping pairs already
            // emitted by S3/S9, caching distilled Job Cards by body hash, and strictly honoring
            // `--budget-usd`.
            if semantic_requested {
                if stats.budget_paused || budget_exhausted(stats.estimated_cost_usd) {
                    stats.budget_paused = true;
                } else {
                    let mut already_emitted_pairs: HashSet<(String, String, String, String)> =
                        HashSet::new();
                    for q in &selected_slop {
                        if let (Some(sf), Some(sfn)) =
                            (&q.candidate.secondary_file, &q.candidate.secondary_function)
                        {
                            already_emitted_pairs.insert((
                                q.candidate.primary_file.clone(),
                                q.candidate.primary_function.clone(),
                                sf.clone(),
                                sfn.clone(),
                            ));
                        }
                    }
                    for f in &findings {
                        if let (Some(sf), Some(sfn)) = (&f.secondary_file, &f.secondary_function) {
                            already_emitted_pairs.insert((
                                f.file.clone(),
                                f.function.clone(),
                                sf.clone(),
                                sfn.clone(),
                            ));
                        }
                    }
                    let semantic_query_budget =
                        opts.max_queries.saturating_sub(stats.oracle_queries_sent);
                    if semantic_query_budget > 0 {
                        let since_changed = if opts.since.is_some() {
                            scoped_files.as_ref()
                        } else {
                            None
                        };
                        let cost_estimator = |pt: usize, ct: usize| {
                            estimate_usd_for_provider(&cfg.endpoint, &cfg.model, pt, ct)
                        };
                        let sem = run_semantic_reinvention_pass(
                            &repo_root,
                            &ctx.cone,
                            &ctx.sources,
                            &cfg,
                            &is_in_scope,
                            opts.since.as_deref(),
                            since_changed,
                            base_semantic_hashes.as_ref(),
                            &already_emitted_pairs,
                            semantic_query_budget,
                            stats.estimated_cost_usd,
                            opts.budget_usd,
                            &cost_estimator,
                        );
                        stats.oracle_queries_sent += sem.queries_sent;
                        stats.oracle_rejected += sem.rejected;
                        stats.oracle_errors += sem.errors;
                        if stats.first_oracle_error.is_none() {
                            stats.first_oracle_error = sem.first_error;
                        }
                        stats.prompt_tokens += sem.prompt_tokens;
                        stats.completion_tokens += sem.completion_tokens;
                        stats.estimated_cost_usd = estimate_usd_for_provider(
                            &cfg.endpoint,
                            &cfg.model,
                            stats.prompt_tokens,
                            stats.completion_tokens,
                        );
                        if sem.budget_paused {
                            stats.budget_paused = true;
                        }
                        for mut f in sem.findings {
                            if is_suppressed_pair(
                                &f.file,
                                f.line,
                                &f.kind,
                                &f.function,
                                f.secondary_file.as_deref(),
                                f.secondary_line,
                                f.secondary_function.as_deref(),
                            ) {
                                stats.suppressed += 1;
                                continue;
                            }
                            f.id = format!("SNF-{next_id:03}");
                            next_id += 1;
                            findings.push(f);
                        }
                    }
                }
            }
        }
    }

    // In `--since <rev>` mode, ensure newly introduced contract findings also carry the
    // `[New since <rev>] ` prefix (matching slop findings and GitHub Action digest counts).
    if let Some(since_rev) = opts.since.as_deref() {
        for f in &mut findings {
            if f.category == FindingCategory::Contract
                && !f.proof_fact.starts_with("[New since ")
                && !f.proof_fact.starts_with("[Grew ")
            {
                f.proof_fact = format!("[New since {since_rev}] {}", f.proof_fact);
            }
        }
    }

    // Drop 2-file S8 findings whose sites are strictly subsumed inside an emitted S3 clone pair,
    // drop S3 pairs already emitted by S9-Drift for the exact same function pair, and drop S11
    // inline-block findings whose primary+secondary sites already fall inside an emitted S9/S3
    // function-level finding.
    suppress_s8_subsumed_by_s3(&mut findings, &s8_two_file_sites, &ctx.func_spans);
    suppress_s3_duplicate_of_s9(&mut findings);
    suppress_s11_subsumed_by_func_slop(&mut findings, &ctx.func_spans);

    // Deterministic sort: Critical -> High -> Medium -> Low, Contracts before Slop,
    // high-signal duplication/drift kinds first, then file:line, function, kind, secondary site.
    findings.sort_by(|a, b| {
        a.tier
            .cmp(&b.tier)
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| {
                finding_kind_priority(&a.kind, &a.proof_fact)
                    .cmp(&finding_kind_priority(&b.kind, &b.proof_fact))
            })
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.function.cmp(&b.function))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.secondary_file.cmp(&b.secondary_file))
            .then_with(|| a.secondary_line.cmp(&b.secondary_line))
    });
    for (idx, f) in findings.iter_mut().enumerate() {
        f.id = format!("SNF-{:03}", idx + 1);
    }

    stats.elapsed_ms = started.elapsed().as_millis();
    let scope_desc =
        build_scope_description(opts.diff.as_deref(), opts.since.as_deref(), &only_list);

    Ok(ScanReport {
        schema_version: 1,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        target: opts.target_path.to_string_lossy().replace('\\', "/"),
        scope: scope_desc,
        stats,
        findings,
    })
}

/// Validate target path, configuration, supported source discovery, and provider credentials
/// without sending any LLM requests.
pub fn run_doctor(
    target_path: &Path,
    skip_dotenv: bool,
    format: ReportFormat,
) -> Result<i32, Box<dyn std::error::Error>> {
    if !target_path.exists() {
        return Err(format!("target path does not exist: {}", target_path.display()).into());
    }
    let (repo_root, _) = resolve_repo_root(target_path);
    let config = crate::config_loader::resolve_config(&repo_root).map_err(std::io::Error::other)?;
    let ctx = index_repository(&repo_root, &config.ignore, &HashSet::new())
        .map_err(std::io::Error::other)?;
    let oracle_res = OracleConfig::resolve(&repo_root, skip_dotenv);
    if let Err(ref err) = oracle_res
        && !err.starts_with("missing API key:")
    {
        return Err(err.clone().into());
    }

    if format == ReportFormat::Json {
        let oracle_json = match oracle_res {
            Ok(cfg) => {
                let safe_ep = super::oracle::redact_url_for_display(&cfg.endpoint);
                serde_json::json!({
                    "status": "ok",
                    "configured": true,
                    "model": cfg.model,
                    "endpoint": safe_ep,
                    "message": format!("configured (model=`{}`, endpoint=`{}`)", cfg.model, safe_ep),
                })
            }
            Err(_) => serde_json::json!({
                "status": "warn",
                "configured": false,
                "model": serde_json::Value::Null,
                "endpoint": serde_json::Value::Null,
                "message": "no API key configured (set SNIFF_API_KEY, or run with `--offline` for $0 deterministic scans)",
            }),
        };
        let payload = serde_json::json!({
            "schema_version": 1,
            "tool_version": env!("CARGO_PKG_VERSION"),
            "target": target_path.to_string_lossy().replace('\\', "/"),
            "config": {
                "status": "ok",
                "ignore_entries": config.ignore.len(),
            },
            "discovery": {
                "status": "ok",
                "files_indexed": ctx.cone.files_indexed,
                "functions_indexed": ctx.functions_indexed,
                "files_failed_parse": ctx.files_failed_parse,
                "files_skipped_unreadable_or_large": ctx.files_skipped_unreadable_or_large,
                "elapsed_ms": ctx.cone.elapsed_ms,
            },
            "oracle": oracle_json,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(0);
    }

    println!(
        "[ok] config: resolved ({} ignore entries)",
        config.ignore.len()
    );
    println!(
        "[ok] discovery: {} supported files, {} functions indexed in {}ms",
        ctx.cone.files_indexed, ctx.functions_indexed, ctx.cone.elapsed_ms
    );
    if ctx.files_failed_parse > 0 || ctx.files_skipped_unreadable_or_large > 0 {
        println!(
            "[info] skipped: {} parse error(s), {} unreadable/generated/oversized",
            ctx.files_failed_parse, ctx.files_skipped_unreadable_or_large
        );
    }

    match oracle_res {
        Ok(cfg) => {
            let safe_ep = super::oracle::redact_url_for_display(&cfg.endpoint);
            let safe_model = super::report::strip_terminal_controls(&cfg.model);
            println!("[ok] oracle: configured (model=`{safe_model}`, endpoint=`{safe_ep}`)");
            Ok(0)
        }
        Err(_) => {
            println!(
                "[warn] oracle: no API key configured (set SNIFF_API_KEY, or run with `--offline` for $0 deterministic scans)"
            );
            Ok(0)
        }
    }
}

/// Write a file atomically via a unique sibling temp file + rename, refusing to follow or
/// overwrite an existing symlink at `path` or traverse a symlinked ancestor directory.
pub(crate) fn write_file_safely(
    path: &Path,
    boundary_root: Option<&Path>,
    content: &[u8],
) -> Result<(), String> {
    write_file_safely_with_mode(path, boundary_root, content, false)
}

pub(crate) fn write_file_safely_with_mode(
    path: &Path,
    boundary_root: Option<&Path>,
    content: &[u8],
    private: bool,
) -> Result<(), String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing to write through symlink `{}`",
            path.display()
        ));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    // Walk every component of `parent` BEFORE `create_dir_all` so we never follow a symlinked
    // ancestor (including non-deepest ancestors like `symlink_dir/existing_sub/report.md`) or
    // create directories outside `boundary_root` via `..` traversal.
    // When `boundary_root` is provided, compare canonicalized existing prefixes against
    // `canon_root` so OS-level aliases above the repo (e.g. macOS `/var -> /private/var`) or
    // differing relative/verbatim spellings never cause false rejections, while rejecting any
    // symlink or escape strictly below `boundary_root`. When `boundary_root` is `None`, check
    // every relative component and every absolute component below Unix depth-1 OS aliases
    // (`/tmp`, `/var`, `/etc`).
    let check_parent_ancestors = |target_parent: &Path| -> Result<(), String> {
        let canon_root = match boundary_root {
            Some(root) => Some(std::fs::canonicalize(root).map_err(|e| {
                format!("failed to resolve boundary root `{}`: {e}", root.display())
            })?),
            None => None,
        };
        let mut prefix = PathBuf::new();
        let mut normal_depth = 0usize;
        let is_abs = target_parent.is_absolute();
        let has_prefix_or_root = target_parent.has_root()
            || matches!(
                target_parent.components().next(),
                Some(std::path::Component::Prefix(_))
            );
        let mut reached_root = if let Some(c_root) = canon_root.as_ref() {
            !has_prefix_or_root
                && std::env::current_dir()
                    .ok()
                    .and_then(|d| std::fs::canonicalize(d).ok())
                    .is_some_and(|c| c.starts_with(c_root))
        } else {
            false
        };
        for comp in target_parent.components() {
            if boundary_root.is_some() && matches!(comp, std::path::Component::ParentDir) {
                return Err(format!(
                    "refusing to write output `{}`: parent traversal `..` is not allowed under confined root",
                    path.display()
                ));
            }
            prefix.push(comp.as_os_str());
            let is_normal = matches!(comp, std::path::Component::Normal(_));
            if is_normal {
                normal_depth += 1;
            }
            if !is_normal {
                if let Some(c_root) = canon_root.as_ref() {
                    match comp {
                        std::path::Component::Prefix(_) | std::path::Component::RootDir => {
                            reached_root = std::fs::canonicalize(&prefix)
                                .is_ok_and(|canon_prefix| canon_prefix.starts_with(c_root));
                        }
                        std::path::Component::CurDir
                            if !reached_root
                                && std::fs::canonicalize(&prefix)
                                    .is_ok_and(|canon_prefix| canon_prefix.starts_with(c_root)) =>
                        {
                            reached_root = true;
                        }
                        _ => {}
                    }
                }
                continue;
            }
            if let (Some(root), Some(c_root)) = (boundary_root, canon_root.as_ref()) {
                match std::fs::symlink_metadata(&prefix) {
                    Ok(meta) => {
                        let canon_anc = std::fs::canonicalize(&prefix).map_err(|e| {
                            format!(
                                "failed to resolve output directory `{}`: {e}",
                                prefix.display()
                            )
                        })?;
                        if !reached_root && canon_anc == *c_root {
                            reached_root = true;
                            continue;
                        }
                        if !reached_root && c_root.starts_with(&canon_anc) {
                            // Ancestor strictly above `boundary_root` (may include OS aliases).
                            continue;
                        }
                        if meta.file_type().is_symlink() {
                            return Err(format!(
                                "refusing to write inside symlinked directory `{}`",
                                prefix.display()
                            ));
                        }
                        if !canon_anc.starts_with(c_root) {
                            return Err(format!(
                                "refusing to write output `{}`: ancestor `{}` escapes root `{}`",
                                path.display(),
                                prefix.display(),
                                root.display()
                            ));
                        }
                        reached_root = true;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if !reached_root {
                            return Err(format!(
                                "refusing to write output `{}`: directory escapes root `{}`",
                                path.display(),
                                root.display()
                            ));
                        }
                        break;
                    }
                    Err(e) => {
                        return Err(format!(
                            "failed to inspect output directory `{}`: {e}",
                            prefix.display()
                        ));
                    }
                }
            } else {
                // For absolute paths without a boundary_root on Unix, skip depth-1 OS aliases
                // (`/tmp`, `/var`, `/etc` on macOS) while checking every deeper component.
                if cfg!(unix) && is_abs && normal_depth == 1 {
                    continue;
                }
                match std::fs::symlink_metadata(&prefix) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(format!(
                                "refusing to write inside symlinked directory `{}`",
                                prefix.display()
                            ));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                    Err(e) => {
                        return Err(format!(
                            "failed to inspect output directory `{}`: {e}",
                            prefix.display()
                        ));
                    }
                }
            }
        }
        if let (Some(root), Some(c_root)) = (boundary_root, canon_root.as_ref())
            && !reached_root
        {
            let canon_parent = std::fs::canonicalize(target_parent).ok();
            if canon_parent.as_deref() != Some(c_root.as_path()) {
                return Err(format!(
                    "refusing to write output `{}`: directory escapes root `{}`",
                    path.display(),
                    root.display()
                ));
            }
        }
        Ok(())
    };

    check_parent_ancestors(parent)?;

    std::fs::create_dir_all(parent).map_err(|e| {
        format!(
            "failed to create output directory `{}`: {e}",
            parent.display()
        )
    })?;
    check_parent_ancestors(parent)?;
    if let Some(root) = boundary_root {
        let canon_root = std::fs::canonicalize(root)
            .map_err(|e| format!("failed to resolve boundary root `{}`: {e}", root.display()))?;
        let canon_parent = std::fs::canonicalize(parent).map_err(|e| {
            format!(
                "failed to resolve output directory `{}`: {e}",
                parent.display()
            )
        })?;
        if !canon_parent.starts_with(&canon_root) {
            return Err(format!(
                "refusing to write output `{}`: directory escapes root `{}`",
                path.display(),
                root.display()
            ));
        }
    }

    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("sniff-output");
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut created: Option<(PathBuf, std::fs::File)> = None;
    for _ in 0..16 {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{file_name}.tmp.{pid}.{nanos}.{seq}"));
        let mut open_opts = std::fs::OpenOptions::new();
        open_opts.write(true).create_new(true);
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::OpenOptionsExt;
            open_opts.mode(0o600);
        }
        #[cfg(not(unix))]
        let _ = private;
        match open_opts.open(&candidate) {
            Ok(file) => {
                created = Some((candidate, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "failed to create temp file `{}`: {e}",
                    candidate.display()
                ));
            }
        }
    }
    let Some((tmp_path, mut f)) = created else {
        return Err(format!(
            "failed to create unique temp file for `{}`",
            path.display()
        ));
    };
    {
        use std::io::Write as _;
        if let Err(e) = f.write_all(content).and_then(|_| f.flush()) {
            drop(f);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("failed to write `{}`: {e}", path.display()));
        }
    }
    // Release the file handle before renaming/deleting so Windows never hits sharing violations.
    drop(f);
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!(
            "refusing to overwrite symlink `{}`",
            path.display()
        ));
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("failed to write `{}`: {e}", path.display()));
    }
    Ok(())
}

/// CLI entrypoint: runs the scan, writes the report file, prints summary (and JSON if requested),
/// and returns exit code `0` (clean), `1` (findings detected), or `2` (incomplete/fatal error).
pub fn run_cli_scan(opts: &ScanOptions) -> Result<i32, Box<dyn std::error::Error>> {
    let report = run_scan(opts).map_err(std::io::Error::other)?;
    let report_path = resolve_report_path(&opts.target_path, opts.output.as_deref(), opts.format);
    let default_boundary = if opts.output.is_none() {
        report_path.parent().map(Path::to_path_buf)
    } else {
        None
    };

    let mut report_written = true;
    match opts.format {
        ReportFormat::Md => {
            let md = render_markdown(&report);
            write_file_safely(&report_path, default_boundary.as_deref(), md.as_bytes())
                .map_err(std::io::Error::other)?;
        }
        ReportFormat::Json => {
            let json = render_json(&report).map_err(std::io::Error::other)?;
            if let Err(e) =
                write_file_safely(&report_path, default_boundary.as_deref(), json.as_bytes())
            {
                if opts.output.is_some() || e.contains("symlink") || e.contains("escapes") {
                    return Err(std::io::Error::other(e).into());
                }
                // When streaming JSON to stdout without explicit `--output`, do not abort on
                // read-only filesystems; still emit JSON to stdout and warn on stderr.
                report_written = false;
                eprintln!(
                    "Warning: could not write default report `{}` ({e}); continuing with JSON stdout.",
                    report_path.display()
                );
            }
            println!("{json}");
        }
    }

    let contracts = report.count_by_category(FindingCategory::Contract);
    let slop = report.count_by_category(FindingCategory::Slop);
    if opts.check == CheckMode::Slop && report.stats.unsat_killed == 0 {
        eprintln!(
            "Indexed {} files ({} in scope), {} functions in {:.2}s",
            report.stats.files_indexed,
            report.stats.files_in_scope,
            report.stats.functions_indexed,
            report.stats.elapsed_ms as f64 / 1000.0
        );
    } else {
        eprintln!(
            "Indexed {} files ({} in scope), {} functions in {:.2}s | {} sites proved safe (UNSAT)",
            report.stats.files_indexed,
            report.stats.files_in_scope,
            report.stats.functions_indexed,
            report.stats.elapsed_ms as f64 / 1000.0,
            report.stats.unsat_killed
        );
    }
    if report.stats.files_failed_parse > 0 || report.stats.files_skipped_unreadable_or_large > 0 {
        eprintln!(
            "Skipped {} file(s) ({} parse error(s), {} unreadable/generated/oversized)",
            report.stats.files_failed_parse + report.stats.files_skipped_unreadable_or_large,
            report.stats.files_failed_parse,
            report.stats.files_skipped_unreadable_or_large
        );
    }
    if !report.stats.offline {
        eprintln!(
            "Oracle: {} queries ({} rejected, {} errors) | ~${:.4}",
            report.stats.oracle_queries_sent,
            report.stats.oracle_rejected,
            report.stats.oracle_errors,
            report.stats.estimated_cost_usd
        );
        if report.stats.oracle_errors > 0
            && let Some(err) = report.stats.first_oracle_error.as_deref()
        {
            let safe_err = super::report::strip_terminal_controls(err);
            eprintln!(
                "Warning: {} oracle request(s) failed (first error: {safe_err})",
                report.stats.oracle_errors
            );
        }
        if report.stats.budget_paused {
            eprintln!("Notice: oracle verification paused because --budget-usd limit was reached.");
        }
    }
    let verification_incomplete =
        !report.stats.offline && (report.stats.oracle_errors > 0 || report.stats.budget_paused);
    if verification_incomplete && opts.write_baseline.is_some() {
        eprintln!(
            "Error: refusing to overwrite baseline because online verification was incomplete (errors={}, budget_paused={}).",
            report.stats.oracle_errors, report.stats.budget_paused
        );
        return Ok(2);
    }
    if verification_incomplete && report.findings.is_empty() {
        let reason = if report.stats.oracle_errors > 0 {
            report
                .stats
                .first_oracle_error
                .as_deref()
                .map(super::report::strip_terminal_controls)
                .unwrap_or_else(|| "oracle request(s) failed".to_string())
        } else {
            "oracle verification paused at --budget-usd limit".to_string()
        };
        let suffix = if report_written {
            format!(" Report written to {}", report_path.display())
        } else {
            String::new()
        };
        eprintln!(
            "Error: incomplete online verification ({reason}); refusing to report Clean (exit 2).{suffix}"
        );
        return Ok(2);
    }

    if let Some(baseline_out) = opts.write_baseline.as_deref() {
        let count = write_baseline_entries(baseline_out, &report.findings)
            .map_err(std::io::Error::other)?;
        eprintln!(
            "Wrote {count} baseline entry(ies) to {}",
            baseline_out.display()
        );
        return Ok(0);
    }

    if report.stats.suppressed > 0 {
        eprintln!(
            "Suppressed {} finding(s) via inline `sniff-ignore` or baseline",
            report.stats.suppressed
        );
    }
    if report.stats.open_boundaries_skipped > 0 {
        eprintln!(
            "Skipped {} open-boundary check(s) (require caller/API context; re-run with --include-open to inspect)",
            report.stats.open_boundaries_skipped
        );
    }

    if report.findings.is_empty() {
        eprintln!(
            "Clean: 0 findings. Report written to {}",
            report_path.display()
        );
        Ok(0)
    } else {
        if opts.format == ReportFormat::Md {
            use std::io::Write as _;
            let terminal = render_terminal(&report, 20);
            let mut stdout = std::io::stdout().lock();
            let _ = writeln!(stdout);
            let _ = write!(stdout, "{terminal}");
            let _ = stdout.flush();
        }
        let unverified = report
            .findings
            .iter()
            .filter(|f| f.verification == VerificationMode::OfflineCandidate)
            .count();
        let verified = report.findings.len().saturating_sub(unverified);
        if unverified == 0 {
            eprintln!(
                "Found {} issue(s) ({contracts} broken contracts, {slop} structural slop) — {} critical, {} high, {} medium, {} low. Full report written to {}",
                report.findings.len(),
                report.count_by_tier(FindingTier::Critical),
                report.count_by_tier(FindingTier::High),
                report.count_by_tier(FindingTier::Medium),
                report.count_by_tier(FindingTier::Low),
                report_path.display()
            );
        } else if verified == 0 {
            eprintln!(
                "Found {unverified} offline candidate(s) ({contracts} broken contracts, {slop} structural slop). Re-run without `--offline` (with `SNIFF_API_KEY`) for LLM verification. Full report written to {}",
                report_path.display()
            );
        } else {
            eprintln!(
                "Found {} item(s) ({verified} verified, {unverified} unverified offline candidates; {contracts} broken contracts, {slop} structural slop). Re-run without `--offline` (with `SNIFF_API_KEY`) to verify candidates. Full report written to {}",
                report.findings.len(),
                report_path.display()
            );
        }
        Ok(1)
    }
}

fn is_local_endpoint(endpoint: &str) -> bool {
    super::oracle::is_local_endpoint(endpoint)
}

pub(crate) fn estimate_usd_for_provider(
    endpoint: &str,
    model: &str,
    prompt_tokens: usize,
    completion_tokens: usize,
) -> f64 {
    if is_local_endpoint(endpoint) {
        return 0.0;
    }
    let m = model.trim().to_ascii_lowercase();
    let base = m.rsplit('/').next().unwrap_or(&m);
    let (in_per_m, out_per_m) = if base.contains("gpt-4o-mini") {
        (0.15, 0.60)
    } else if base.contains("gpt-4o") {
        (2.50, 10.00)
    } else if base.contains("gpt-4.1-nano") {
        (0.10, 0.40)
    } else if base.contains("gpt-4.1-mini") {
        (0.40, 1.60)
    } else if base.contains("gpt-4.1") {
        (2.00, 8.00)
    } else if base.starts_with("gpt-5") {
        (1.25, 10.00)
    } else if base.starts_with("o1-pro") {
        (150.00, 600.00)
    } else if base.starts_with("o1") || base.starts_with("o3") {
        (15.00, 60.00)
    } else if base.starts_with("o4-mini") {
        (1.10, 4.40)
    } else if base.contains("claude") && base.contains("opus") {
        (15.00, 75.00)
    } else if base.contains("claude") && base.contains("haiku") {
        (0.80, 4.00)
    } else if base.contains("claude") && base.contains("sonnet") {
        (3.00, 15.00)
    } else if base.contains("gemini") && base.contains("flash") {
        (0.15, 0.60)
    } else if base.contains("deepseek-reasoner") || base.contains("deepseek-r1") {
        (0.55, 2.19)
    } else if base.contains("deepseek") {
        (0.28, 0.42)
    } else {
        // Conservative fallback for unrecognized commercial models so --budget-usd does not
        // dramatically underestimate spend.
        (2.00, 8.00)
    };
    (prompt_tokens as f64 * in_per_m + completion_tokens as f64 * out_per_m) / 1_000_000.0
}

fn contract_kind(q: &OracleQuery) -> String {
    if q.boundary_symbol.starts_with("sentinel_slice:") {
        "sat-sentinel-violation".to_string()
    } else if q.boundary_symbol.starts_with("sat_contract:") {
        match q.assumption.source {
            AssumptionSource::MustBeliefContradiction => "a2-must-belief-contradiction".to_string(),
            AssumptionSource::AdversarialOutcomeProbe => "sat-sentinel-violation".to_string(),
            _ => "sat-contract-violation".to_string(),
        }
    } else if q.boundary_symbol.starts_with("drifted_") {
        "d1-drifted-clone-missing-guard".to_string()
    } else if q.boundary_symbol.starts_with("unawaited_async:") {
        "d2-unawaited-async".to_string()
    } else if q.boundary_symbol.starts_with("mutation_swallow:") {
        "d3-mutation-silent-swallow".to_string()
    } else if q.boundary_symbol.starts_with("resource:") {
        "resource-leak".to_string()
    } else if q.boundary_symbol.starts_with("try:") {
        "a3-missing-error-handling".to_string()
    } else {
        match q.assumption.source {
            AssumptionSource::MayBeliefOutlier => "a3-null-contract-outlier".to_string(),
            AssumptionSource::MustBeliefContradiction => "a2-must-belief-contradiction".to_string(),
            _ => "open-contract-boundary".to_string(),
        }
    }
}

fn slop_kind_label(kind: SlopKind) -> &'static str {
    match kind {
        SlopKind::PassThroughWrapper => "s1-passthrough-wrapper",
        SlopKind::ConstantPlumbedParam => "s2-constant-plumbed-param",
        SlopKind::SemanticClonePair => "s3-semantic-clone",
        SlopKind::DeadInternalHelper => "s4-dead-internal-helper",
        SlopKind::CeremonyCompression => "s5-ceremony-compression",
        SlopKind::DeadDefensiveBranch => "s6-dead-defensive-branch",
        SlopKind::SingleImplAbstraction => "s7-single-impl-abstraction",
        SlopKind::ControlFlagSpaghetti => "b1-control-flag-spaghetti",
        SlopKind::MixedConcerns => "b2-mixed-concerns",
        SlopKind::WheelReinvention => "b3-wheel-reinvention",
        SlopKind::DuplicatedKnowledge => "s8-duplicated-knowledge",
        SlopKind::ScatteredHelper => "s9-scattered-helper",
        SlopKind::RepeatedInlineBlock => "s11-repeated-inline-block",
    }
}

fn allocate_query_budgets(
    mode: CheckMode,
    max_queries: usize,
    bug_avail: usize,
    slop_avail: usize,
) -> (usize, usize) {
    match mode {
        CheckMode::Contracts => (max_queries.min(bug_avail), 0),
        CheckMode::Slop => (0, max_queries.min(slop_avail)),
        CheckMode::All => {
            // Prioritize high-value broken contracts (up to 2/3 of query budget) while reserving
            // at least 1/3 for structural slop, spilling unused slots to the other half.
            // Uses `n - n / 3` (identical to `ceil(2n / 3)`) to avoid `usize` multiplication overflow.
            let bug_share = max_queries - (max_queries / 3);
            let slop_share = max_queries.saturating_sub(bug_share);
            let b = bug_avail.min(bug_share);
            let s = slop_avail.min(slop_share);
            let rem = max_queries.saturating_sub(b + s);
            let b_extra = (bug_avail - b).min(rem);
            let s_extra = (slop_avail - s).min(rem - b_extra);
            (b + b_extra, s + s_extra)
        }
    }
}

fn select_balanced_bugs(
    buckets: [Vec<OracleQuery>; 7],
    limit: usize,
) -> (Vec<OracleQuery>, Vec<OracleQuery>) {
    // Buckets:
    //   0: SentinelSlice (-1 -> slice, online two-tier)
    //   1: D2 async
    //   2: D1 drifted
    //   3: D3 swallow
    //   4: A3 outlier
    //   5: ResourceLeak
    //   6: OPEN
    // Prioritize `-1` sentinel slices and high-signal bug classes (`D2`, `D1`, `A3`, `ResourceLeak`)
    // ahead of noisier `D3`/`OPEN` probes so real bugs are never starved.
    const SCHEDULE: [usize; 9] = [0, 1, 2, 4, 5, 2, 4, 3, 6];
    let mut out = Vec::new();
    let mut iters: [std::vec::IntoIter<OracleQuery>; 7] = buckets.map(IntoIterator::into_iter);
    while out.len() < limit {
        let mut added = false;
        for &idx in &SCHEDULE {
            if out.len() >= limit {
                break;
            }
            if let Some(q) = iters[idx].next() {
                out.push(q);
                added = true;
            }
        }
        if !added {
            break;
        }
    }
    let [rem_sat, ..] = iters;
    (out, rem_sat.collect())
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct BaselineFile {
    schema_version: u32,
    entries: Vec<BaselineEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
struct BaselineEntry {
    file: String,
    kind: String,
    function: String,
}

fn load_baseline_entries(path: &Path) -> Result<HashSet<(String, String, String)>, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read baseline `{}`: {e}", path.display()))?;
    let parsed: BaselineFile = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse baseline `{}`: {e}", path.display()))?;
    Ok(parsed
        .entries
        .into_iter()
        .map(|e| (e.file.replace('\\', "/"), e.kind, e.function))
        .collect())
}

fn write_baseline_entries(path: &Path, findings: &[Finding]) -> Result<usize, String> {
    let mut entries: Vec<BaselineEntry> = findings
        .iter()
        .map(|f| BaselineEntry {
            file: f.file.replace('\\', "/"),
            kind: f.kind.clone(),
            function: f.function.clone(),
        })
        .collect();
    entries.sort();
    entries.dedup();
    let count = entries.len();
    let payload = BaselineFile {
        schema_version: 1,
        entries,
    };
    let json = serde_json::to_string_pretty(&payload)
        .map_err(|e| format!("failed to serialize baseline: {e}"))?;
    write_file_safely(path, None, json.as_bytes())?;
    Ok(count)
}

fn is_short_sniff_rule_id(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    bytes.len() >= 2
        && matches!(bytes[0], b's' | b'b' | b'd' | b'a')
        && bytes[1..].iter().all(u8::is_ascii_digit)
}

fn sniff_rule_matches(tok: &str, target_kind: &str) -> bool {
    if tok == "*" || tok == target_kind {
        return true;
    }
    is_short_sniff_rule_id(tok)
        && target_kind.starts_with(tok)
        && target_kind.as_bytes().get(tok.len()) == Some(&b'-')
}

fn is_sniff_rule_id_token(tok: &str) -> bool {
    if tok.is_empty()
        || !tok
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        || !tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return false;
    }
    if tok.contains('-') || tok.contains('_') {
        return true;
    }
    is_short_sniff_rule_id(tok)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommentSyntax {
    Rust,
    Python,
    JsTs,
    Generic,
}

impl CommentSyntax {
    fn from_file(file: &str) -> Self {
        let lower = file.to_ascii_lowercase();
        if lower.ends_with(".rs") {
            Self::Rust
        } else if lower.ends_with(".py") || lower.ends_with(".pyi") {
            Self::Python
        } else if lower.ends_with(".js")
            || lower.ends_with(".jsx")
            || lower.ends_with(".ts")
            || lower.ends_with(".tsx")
            || lower.ends_with(".mjs")
            || lower.ends_with(".cjs")
            || lower.ends_with(".mts")
            || lower.ends_with(".cts")
        {
            Self::JsTs
        } else {
            Self::Generic
        }
    }
}

/// Return the byte offsets of comment segments (`// ...`, `# ...`, `/* ... */`) on a single line,
/// ignoring comment tokens inside string literals (`"..."`, `'...'`, `` `...` ``) so URLs like
/// `"https://example.com sniff-ignore"` never trigger inline suppression.
fn comment_segments_on_line(line: &str, syntax: CommentSyntax) -> Vec<(usize, usize)> {
    let b = line.as_bytes();
    let mut segs = Vec::new();
    let mut i = 0usize;
    let mut in_quote: Option<u8> = None;
    while i < b.len() {
        if let Some(q) = in_quote {
            if b[i] == b'\\' {
                i += 1;
                if i < b.len()
                    && let Some(ch) = line[i..].chars().next()
                {
                    i += ch.len_utf8();
                }
            } else if b[i] == q {
                in_quote = None;
                i += 1;
            } else if let Some(ch) = line[i..].chars().next() {
                i += ch.len_utf8();
            } else {
                break;
            }
            continue;
        }
        // Rust raw string literal: `r"..."`, `r#"..."#`, `br"..."`, `br#"..."#`, `cr"..."`, `cr#"..."#`.
        if matches!(syntax, CommentSyntax::Rust | CommentSyntax::Generic)
            && b[i] == b'r'
            && (i == 0
                || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_')
                || (matches!(b[i - 1], b'b' | b'c')
                    && (i == 1 || !(b[i - 2].is_ascii_alphanumeric() || b[i - 2] == b'_'))))
        {
            let mut j = i + 1;
            let mut hashes = 0usize;
            while j < b.len() && b[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < b.len() && b[j] == b'"' {
                j += 1;
                let mut closed = false;
                while j < b.len() {
                    if b[j] == b'"' {
                        let mut k = j + 1;
                        let mut matched = 0usize;
                        while matched < hashes && k < b.len() && b[k] == b'#' {
                            matched += 1;
                            k += 1;
                        }
                        if matched == hashes {
                            i = k;
                            closed = true;
                            break;
                        }
                    }
                    if let Some(ch) = line[j..].chars().next() {
                        j += ch.len_utf8();
                    } else {
                        break;
                    }
                }
                if closed {
                    continue;
                }
                // Unclosed multi-line raw string consumes the rest of this line.
                break;
            }
        }
        // Python triple-quoted string literals (`"""..."""` or `'''...'''`).
        if matches!(syntax, CommentSyntax::Python | CommentSyntax::Generic)
            && i + 2 < b.len()
            && ((b[i] == b'"' && b[i + 1] == b'"' && b[i + 2] == b'"')
                || (b[i] == b'\'' && b[i + 1] == b'\'' && b[i + 2] == b'\''))
        {
            let q = b[i];
            let mut j = i + 3;
            let mut closed = false;
            while j < b.len() {
                if b[j] == b'\\' {
                    j += 1;
                    if j < b.len()
                        && let Some(ch) = line[j..].chars().next()
                    {
                        j += ch.len_utf8();
                    }
                    continue;
                }
                if j + 2 < b.len() && b[j] == q && b[j + 1] == q && b[j + 2] == q {
                    i = j + 3;
                    closed = true;
                    break;
                }
                if let Some(ch) = line[j..].chars().next() {
                    j += ch.len_utf8();
                } else {
                    break;
                }
            }
            if closed {
                continue;
            }
            // Unclosed multi-line triple-quoted string consumes the rest of this line.
            break;
        }
        if b[i] == b'\'' {
            if syntax == CommentSyntax::Rust {
                // Rust has only char literals (`'a'`, `'\n'`, `'\x7f'`, `'\u{...}'`) and
                // lifetimes/labels (`'a`, `'static`, `'_`), never multi-char single-quoted strings.
                if b.get(i + 1) == Some(&b'\\') {
                    let mut j = i + 2;
                    if j < b.len() {
                        j += 1;
                    }
                    let limit = (i + 16).min(b.len());
                    while j < limit && b[j] != b'\'' {
                        j += 1;
                    }
                    if j < limit && b[j] == b'\'' {
                        i = j + 1;
                        continue;
                    }
                } else if let Some(ch) = line[i + 1..].chars().next()
                    && b.get(i + 1 + ch.len_utf8()) == Some(&b'\'')
                {
                    i = i + 1 + ch.len_utf8() + 1;
                    continue;
                }
                i += 1;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                continue;
            }
            if syntax == CommentSyntax::Generic {
                // Without a filename, treat `'ident` as a Rust lifetime ONLY when preceded by
                // `&` or `<` or `+` and not closed by a matching `'` later on the line.
                let next_ident = b
                    .get(i + 1)
                    .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_');
                let prev_lifetime_sigil = i > 0 && matches!(b[i - 1], b'&' | b'<' | b'+');
                let has_closing_quote = line[i + 1..].contains('\'');
                if next_ident && prev_lifetime_sigil && !has_closing_quote {
                    i += 1;
                    while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                        i += 1;
                    }
                    continue;
                }
            }
            in_quote = Some(b'\'');
            i += 1;
            continue;
        }
        if b[i] == b'"' || (b[i] == b'`' && syntax != CommentSyntax::Rust) {
            in_quote = Some(b[i]);
            i += 1;
            continue;
        }
        if matches!(
            syntax,
            CommentSyntax::Rust | CommentSyntax::JsTs | CommentSyntax::Generic
        ) && i + 1 < b.len()
            && b[i] == b'/'
            && b[i + 1] == b'/'
        {
            segs.push((i + 2, b.len()));
            break;
        }
        if matches!(syntax, CommentSyntax::Python | CommentSyntax::Generic) && b[i] == b'#' {
            segs.push((i + 1, b.len()));
            break;
        }
        if matches!(
            syntax,
            CommentSyntax::Rust | CommentSyntax::JsTs | CommentSyntax::Generic
        ) && i + 1 < b.len()
            && b[i] == b'/'
            && b[i + 1] == b'*'
        {
            let start = i + 2;
            if let Some(rel_end) = line[start..].find("*/") {
                segs.push((start, start + rel_end));
                i = start + rel_end + 2;
            } else {
                segs.push((start, b.len()));
                break;
            }
            continue;
        }
        if let Some(ch) = line[i..].chars().next() {
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    segs
}

fn comment_has_sniff_ignore(comment_lower: &str, target_kind: &str) -> bool {
    let mut search_from = 0usize;
    while let Some(rel_idx) = comment_lower[search_from..].find("sniff-ignore") {
        let idx = search_from + rel_idx;
        search_from = idx + "sniff-ignore".len();
        // Reject identifier continuations before or after `sniff-ignore` (e.g. `no-sniff-ignore`,
        // `my_sniff-ignore`, `sniff-ignored`).
        if idx > 0 {
            let prev = comment_lower.as_bytes()[idx - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'-' {
                continue;
            }
        }
        let raw_after = &comment_lower[search_from..];
        if raw_after
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            continue;
        }
        // Strip optional leading `:` BEFORE checking `[...]` so `sniff-ignore: [rule]` works too.
        let after = raw_after.trim();
        let after = after.strip_prefix(':').unwrap_or(after).trim_start();

        // 1. Bracketed list: `sniff-ignore[rule1, rule2]`, `sniff-ignore [rule1, rule2]`, or `sniff-ignore: [rule1]`
        if let Some(bracketed) = after.strip_prefix('[') {
            let Some(end) = bracketed.find(']') else {
                continue;
            };
            if bracketed[..end]
                .split(',')
                .map(|t| t.trim().trim_end_matches(['.', ';', ':']))
                .any(|tok| !tok.is_empty() && sniff_rule_matches(tok, target_kind))
            {
                return true;
            }
            continue;
        }

        // 2. Empty after directive (`sniff-ignore` / `sniff-ignore:`) -> wildcard.
        if after.is_empty() {
            return true;
        }

        // 3. Explicit wildcard (`*`) or explicit prose separator (`--`, `—`, `(`).
        if after == "*"
            || after.starts_with("* ")
            || after.starts_with("*\t")
            || after.starts_with("--")
            || after.starts_with('—')
            || after.starts_with('(')
        {
            return true;
        }

        // 4. Space/comma-separated rule list (fail CLOSED on unknown/malformed rule tokens so
        //    typos like `// sniff-ignore sat` or `// sniff-ignore s8!` never become wildcards).
        let mut tokens = after
            .split(|c: char| c.is_ascii_whitespace() || c == ',')
            .map(|t| t.trim_end_matches(['.', ';', ':']))
            .filter(|t| !t.is_empty());
        if let Some(first) = tokens.next() {
            if first == "*" {
                return true;
            }
            if is_sniff_rule_id_token(first) {
                if sniff_rule_matches(first, target_kind) {
                    return true;
                }
                for tok in tokens {
                    if sniff_rule_matches(tok, target_kind) {
                        return true;
                    }
                    if !is_sniff_rule_id_token(tok) {
                        break;
                    }
                }
            }
        }
    }
    false
}

fn line_has_sniff_ignore_with_syntax(line_text: &str, kind: &str, syntax: CommentSyntax) -> bool {
    let target_kind = kind.to_ascii_lowercase();
    for (start, end) in comment_segments_on_line(line_text, syntax) {
        let seg_lower = line_text[start..end].to_ascii_lowercase();
        if comment_has_sniff_ignore(&seg_lower, &target_kind) {
            return true;
        }
    }
    false
}

pub(crate) fn line_has_sniff_ignore_for_file(line_text: &str, kind: &str, file: &str) -> bool {
    line_has_sniff_ignore_with_syntax(line_text, kind, CommentSyntax::from_file(file))
}

pub(crate) fn line_has_sniff_ignore(line_text: &str, kind: &str) -> bool {
    line_has_sniff_ignore_with_syntax(line_text, kind, CommentSyntax::Generic)
}

pub(crate) fn is_file_line_suppressed(
    source: &str,
    line: usize,
    func_start_line: Option<usize>,
    kind: &str,
    file: &str,
) -> bool {
    is_suppressed_inline(
        source,
        line,
        func_start_line,
        kind,
        CommentSyntax::from_file(file),
    )
}

fn is_suppressed_inline(
    source: &str,
    line: usize,
    func_start_line: Option<usize>,
    kind: &str,
    syntax: CommentSyntax,
) -> bool {
    let lines: Vec<&str> = source.lines().collect();
    let mut check_lines = Vec::with_capacity(4);
    if line >= 1 {
        check_lines.push(line);
        if line >= 2 {
            check_lines.push(line - 1);
        }
    }
    if let Some(fs) = func_start_line
        && fs >= 1
    {
        check_lines.push(fs);
        if fs >= 2 {
            check_lines.push(fs - 1);
        }
    }
    check_lines.into_iter().any(|lno| {
        lines
            .get(lno.saturating_sub(1))
            .is_some_and(|txt| line_has_sniff_ignore_with_syntax(txt, kind, syntax))
    })
}

fn select_balanced_slop(
    candidates: Vec<StructuralSlopCandidate>,
    limit: usize,
) -> Vec<StructuralSlopCandidate> {
    let mut by_kind: [Vec<StructuralSlopCandidate>; 13] = std::array::from_fn(|_| Vec::new());
    for c in candidates {
        let idx = match c.kind {
            SlopKind::ScatteredHelper => 0,
            SlopKind::SemanticClonePair => 1,
            SlopKind::RepeatedInlineBlock => 2,
            SlopKind::DuplicatedKnowledge => 3,
            SlopKind::PassThroughWrapper => 4,
            SlopKind::ConstantPlumbedParam => 5,
            SlopKind::DeadInternalHelper => 6,
            SlopKind::CeremonyCompression => 7,
            SlopKind::DeadDefensiveBranch => 8,
            SlopKind::SingleImplAbstraction => 9,
            SlopKind::ControlFlagSpaghetti => 10,
            SlopKind::MixedConcerns => 11,
            SlopKind::WheelReinvention => 12,
        };
        by_kind[idx].push(c);
    }
    // Drift-first, same-package, higher-score candidates first within each bucket.
    for bucket in &mut by_kind {
        bucket.sort_by(|a, b| {
            let a_drift = a.proof_fact.contains("drift") || a.proof_fact.contains("Diverged");
            let b_drift = b.proof_fact.contains("drift") || b.proof_fact.contains("Diverged");
            let a_cross = a.proof_fact.contains("cross-package");
            let b_cross = b.proof_fact.contains("cross-package");
            b_drift
                .cmp(&a_drift)
                .then_with(|| a_cross.cmp(&b_cross))
                .then_with(|| {
                    b.score
                        .partial_cmp(&a.score)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| a.primary_file.cmp(&b.primary_file))
                .then_with(|| a.primary_line.cmp(&b.primary_line))
        });
    }
    let mut out = Vec::new();
    let mut round = 0usize;
    while out.len() < limit {
        let mut added = false;
        for bucket in &by_kind {
            if out.len() >= limit {
                break;
            }
            if let Some(c) = bucket.get(round) {
                out.push(c.clone());
                added = true;
            }
        }
        if !added {
            break;
        }
        round += 1;
    }
    out
}

fn resolve_repo_root(target: &Path) -> (PathBuf, Option<String>) {
    let canonical = strip_windows_verbatim(
        std::fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf()),
    );
    let start_dir = if canonical.is_dir() {
        canonical.clone()
    } else {
        canonical
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    };

    // Always prefer the enclosing git repository root so `cone.files` keys stay git-root-relative
    // and match `git diff` / `git cat-file` paths even when scanning a subdirectory or file.
    let mut cursor = start_dir.clone();
    loop {
        if cursor.join(".git").exists() {
            let rel = canonical
                .strip_prefix(&cursor)
                .ok()
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .filter(|s| !s.is_empty());
            return (cursor, rel);
        }
        let Some(next) = cursor.parent() else {
            break;
        };
        if next == cursor {
            break;
        }
        cursor = next.to_path_buf();
    }

    if canonical.is_dir() {
        return (canonical, None);
    }

    let mut root = start_dir.clone();
    let mut cursor = start_dir;
    loop {
        if ["Cargo.toml", "pyproject.toml", "package.json"]
            .iter()
            .any(|m| cursor.join(m).exists())
        {
            root = cursor;
            break;
        }
        let Some(next) = cursor.parent() else {
            break;
        };
        if next == cursor {
            break;
        }
        cursor = next.to_path_buf();
    }
    let rel = canonical
        .strip_prefix(&root)
        .unwrap_or(&canonical)
        .to_string_lossy()
        .replace('\\', "/");
    (root, Some(rel))
}

fn path_matches_prefix(rel: &str, prefix: &str) -> bool {
    if prefix.is_empty() || rel == prefix || rel.starts_with(&format!("{prefix}/")) {
        return true;
    }
    cfg!(windows)
        && (rel.eq_ignore_ascii_case(prefix)
            || rel
                .to_ascii_lowercase()
                .starts_with(&format!("{}/", prefix.to_ascii_lowercase())))
}

fn should_skip_for_targets(
    rel: &str,
    extra_ignores: &HashSet<String>,
    explicit_targets: &HashSet<String>,
) -> bool {
    if !should_skip_path(rel, extra_ignores) {
        return false;
    }
    let lower_rel = rel.to_ascii_lowercase();
    for prefix in explicit_targets {
        if prefix.is_empty() {
            continue;
        }
        // Exact file target explicitly requested by the user always overrides skip rules.
        if rel == prefix || (cfg!(windows) && rel.eq_ignore_ascii_case(prefix)) {
            return false;
        }
        // Directory prefix target (e.g. `--only src/types`) exempts ONLY the prefix segments
        // themselves; descendants still obey built-in skips (`tests/`, `*.test.ts`, etc.) and
        // `sniff.config.toml` ignores that didn't already match the prefix itself.
        let rest_opt = rel
            .strip_prefix(prefix.as_str())
            .and_then(|r| r.strip_prefix('/'))
            .or_else(|| {
                if cfg!(windows) {
                    let lp = prefix.to_ascii_lowercase();
                    let prefix_slash = format!("{lp}/");
                    lower_rel
                        .starts_with(&prefix_slash)
                        .then(|| &rel[prefix.len() + 1..])
                } else {
                    None
                }
            });
        if let Some(rest) = rest_opt {
            let lower_prefix = prefix.to_ascii_lowercase();
            let extra_blocked_below_prefix = matches_extra_ignore(&lower_rel, extra_ignores)
                && !matches_extra_ignore(&lower_prefix, extra_ignores);
            if !extra_blocked_below_prefix && !should_skip_path(rest, extra_ignores) {
                return false;
            }
        }
    }
    true
}

fn collect_explicit_targets(repo_root: &Path, only: &[String]) -> HashSet<String> {
    only.iter()
        .map(|raw| normalize_rel(repo_root, Path::new(raw)))
        .filter(|s| !s.is_empty())
        .collect()
}

fn index_repository(
    repo_root: &Path,
    extra_ignores: &[String],
    explicit_targets: &HashSet<String>,
) -> Result<RepoContext, String> {
    let t0 = std::time::Instant::now();
    let mut files_map = BTreeMap::new();
    let mut summaries = HashMap::new();
    let mut sources = HashMap::new();
    let mut func_spans: FuncSpanMap = HashMap::new();
    let mut class_ctors = HashMap::new();
    let mut callee_defs: HashMap<String, Vec<(String, usize, usize)>> = HashMap::new();
    let mut method_defs: HashMap<String, Vec<(String, usize, usize)>> = HashMap::new();
    let mut functions_indexed = 0usize;
    let mut files_skipped_unreadable_or_large = 0usize;
    let mut files_failed_parse = 0usize;

    let extra_ignore_set: HashSet<String> = extra_ignores
        .iter()
        .map(|s| {
            let norm = s.replace('\\', "/");
            norm.trim_start_matches("./")
                .trim_matches('/')
                .to_ascii_lowercase()
        })
        .collect();

    let walker = ignore::WalkBuilder::new(repo_root)
        .hidden(true)
        .git_ignore(true)
        .build();

    for entry in walker.flatten() {
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let p = entry.path();
        let Some(ext) = p.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        if !matches!(
            ext.to_ascii_lowercase().as_str(),
            "py" | "pyi" | "ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs" | "rs"
        ) {
            continue;
        }
        let Ok(rel_os) = p.strip_prefix(repo_root) else {
            continue;
        };
        let rel = if cfg!(windows) {
            rel_os.to_string_lossy().replace('\\', "/")
        } else {
            rel_os.to_string_lossy().into_owned()
        };
        if should_skip_for_targets(&rel, &extra_ignore_set, explicit_targets) {
            continue;
        }
        if entry
            .metadata()
            .is_ok_and(|m| m.len() > MAX_SOURCE_FILE_BYTES as u64)
        {
            files_skipped_unreadable_or_large += 1;
            continue;
        }
        let Ok(src) = std::fs::read_to_string(p) else {
            files_skipped_unreadable_or_large += 1;
            continue;
        };
        if src.len() > MAX_SOURCE_FILE_BYTES
            || src.lines().any(|l| l.len() > 2000)
            || is_generated_source(&src)
        {
            files_skipped_unreadable_or_large += 1;
            continue;
        }
        let Some(ir) = lower_source_file(&rel, &src) else {
            files_failed_parse += 1;
            continue;
        };
        for f in &ir.functions {
            functions_indexed += 1;
            func_spans
                .entry((rel.clone(), f.qual_name.clone()))
                .or_default()
                .push((f.start_line, f.end_line));
            if (f.name == "constructor" || f.name == "__init__")
                && let Some((cls, _)) = f.qual_name.split_once('.')
            {
                class_ctors.insert((rel.clone(), cls.to_string()), (f.start_line, f.end_line));
            }
            if f.qual_name == f.name {
                callee_defs.entry(f.name.clone()).or_default().push((
                    rel.clone(),
                    f.start_line,
                    f.end_line,
                ));
            } else if f.name.len() >= 5
                && !matches!(
                    f.name.as_str(),
                    "constructor"
                        | "__init__"
                        | "toString"
                        | "valueOf"
                        | "close"
                        | "reset"
                        | "clear"
                        | "start"
                        | "create"
                        | "build"
                        | "parse"
                        | "write"
                        | "fetch"
                        | "render"
                        | "update"
                        | "delete"
                        | "remove"
                        | "insert"
                        | "append"
                        | "format"
                        | "clone"
                )
            {
                method_defs.entry(f.name.clone()).or_default().push((
                    rel.clone(),
                    f.start_line,
                    f.end_line,
                ));
            }
            summaries.insert(
                (ir.file_path.clone(), f.qual_name.clone(), f.start_line),
                FunctionSummary::from_rvsdg(f),
            );
        }
        sources.insert(rel.clone(), src);
        files_map.insert(rel, ir);
    }

    for defs in callee_defs.values_mut() {
        defs.sort();
    }
    for defs in method_defs.values_mut() {
        defs.sort();
    }

    let cone = LocalConeIndex {
        repo_root: repo_root.to_path_buf(),
        files_indexed: files_map.len(),
        files: files_map,
        summaries,
        call_edges: Vec::new(),
        elapsed_ms: t0.elapsed().as_millis(),
    };

    Ok(RepoContext {
        cone,
        sources,
        func_spans,
        class_ctors,
        callee_defs,
        method_defs,
        functions_indexed,
        files_skipped_unreadable_or_large,
        files_failed_parse,
    })
}

fn matches_extra_ignore(lower_rel: &str, extra_ignores: &HashSet<String>) -> bool {
    for pat in extra_ignores {
        if pat.is_empty() {
            continue;
        }
        if let Some(suffix) = pat.strip_prefix("*.") {
            if lower_rel.ends_with(&format!(".{suffix}")) {
                return true;
            }
        } else if pat.contains('/') {
            if lower_rel == pat
                || lower_rel.starts_with(&format!("{pat}/"))
                || lower_rel.contains(&format!("/{pat}/"))
                || lower_rel.ends_with(&format!("/{pat}"))
            {
                return true;
            }
        } else if lower_rel.split('/').any(|s| s == pat) {
            return true;
        }
    }
    false
}

fn should_skip_path(rel: &str, extra_ignores: &HashSet<String>) -> bool {
    let lower = rel.to_ascii_lowercase();
    let dir_skip = matches_extra_ignore(&lower, extra_ignores)
        || lower.split('/').any(|s| {
            matches!(
                s,
                "node_modules"
                    | "dist"
                    | "build"
                    | "target"
                    | "vendor"
                    | "_vendor"
                    | "cookbook"
                    | "cookbooks"
                    | "demo"
                    | "demos"
                    | ".venv"
                    | "venv"
                    | "__pycache__"
                    | "docs"
                    | "docs_src"
                    | "docs_site"
                    | "tutorials"
                    | "guides"
                    | "storybook"
                    | "stories"
                    | "fixtures"
                    | "__fixtures__"
                    | "mocks"
                    | "__mocks__"
                    | "tests"
                    | "test"
                    | "testing"
                    | "__tests__"
                    | "__testfixtures__"
                    | "bench"
                    | "benches"
                    | "benchmarks"
                    | "examples"
                    | "sample"
                    | "samples"
                    | "scripts"
                    | "website"
                    | "types"
                    | "assets"
                    | "static"
                    | "coverage"
                    | "e2e"
            ) || s.ends_with("_benchmark")
                || s.ends_with("_benchmarks")
                || s.ends_with("-benchmark")
                || s.ends_with("-benchmarks")
                || s.ends_with("-bench")
                || s.ends_with("_bench")
                || s.ends_with("-testkit")
                || s.ends_with("_testkit")
                || s.ends_with("-e2e")
                || s.ends_with("_e2e")
        });
    dir_skip
        || lower.contains(".test.")
        || lower.contains(".spec.")
        || lower.contains(".stories.")
        || lower.contains(".examples.")
        || lower.contains(".example.")
        || lower.contains(".min.")
        || lower.ends_with(".d.ts")
        || lower.ends_with("/generated.rs")
        || lower == "generated.rs"
        || lower.ends_with("_tests.rs")
        || lower.ends_with("_test.rs")
        || lower.ends_with("/tests.rs")
        || lower == "tests.rs"
        || lower.ends_with("_test.py")
        || lower.ends_with("/conftest.py")
        || lower == "conftest.py"
        || lower.ends_with("/fixtures.rs")
        || lower == "fixtures.rs"
        || lower.ends_with("/fixtures.ts")
        || lower == "fixtures.ts"
        || lower.ends_with("/fixtures.py")
        || lower == "fixtures.py"
        || lower.starts_with("test_")
        || lower.contains("/test_")
        || lower.starts_with("test-")
        || lower.contains("/test-")
}

fn resolve_scope(
    repo_root: &Path,
    cone: &LocalConeIndex,
    diff_rev: Option<&str>,
    target_scope: Option<&str>,
    only: &[String],
) -> Result<Option<HashSet<String>>, String> {
    if diff_rev.is_none() && target_scope.is_none() && only.is_empty() {
        return Ok(None);
    }
    let diff_set = diff_rev
        .map(|rev| git_changed_files(repo_root, rev))
        .transpose()?;
    let only_prefixes: Vec<String> = only
        .iter()
        .map(|raw| normalize_rel(repo_root, Path::new(raw)))
        .collect();

    let mut selected = HashSet::new();
    for rel in cone.files.keys() {
        if let Some(changed) = diff_set.as_ref()
            && !changed.contains(rel)
            && !(cfg!(windows) && changed.iter().any(|c| c.eq_ignore_ascii_case(rel)))
        {
            continue;
        }
        if let Some(scope_prefix) = target_scope
            && !path_matches_prefix(rel, scope_prefix)
        {
            continue;
        }
        if !only_prefixes.is_empty()
            && !only_prefixes
                .iter()
                .any(|prefix| path_matches_prefix(rel, prefix))
        {
            continue;
        }
        selected.insert(rel.clone());
    }
    Ok(Some(selected))
}

/// Build a hardened `git` command targeting `repo_root` that disables repo-local command
/// execution hooks (`core.fsmonitor`, `diff.external`, `protocol.ext.allow`, pager).
fn git_command(repo_root: &Path) -> std::process::Command {
    let mut cmd = std::process::Command::new("git");
    cmd.args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.pager=cat",
        "-c",
        "diff.external=",
        "-c",
        "protocol.ext.allow=never",
    ])
    .arg("-C")
    .arg(repo_root);
    cmd
}

/// Validate a user-supplied git revision string and resolve it to its canonical commit SHA.
/// Rejects leading `-` and control characters (preventing git option injection and `cat-file`
/// stdin injection), and passes `--end-of-options` to `git rev-parse`.
fn resolve_git_commit_sha(repo_root: &Path, raw_rev: &str) -> Result<String, String> {
    let trimmed = raw_rev.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.bytes().any(|b| b.is_ascii_control())
    {
        return Err(format!(
            "invalid git revision `{raw_rev}`: revisions must be non-empty and must not start with `-`"
        ));
    }
    let spec = format!("{trimmed}^{{commit}}");
    let verify = git_command(repo_root)
        .args([
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            &spec,
        ])
        .output()
        .map_err(|err| format!("failed to run git for revision `{raw_rev}`: {err}"))?;
    if !verify.status.success() {
        return Err(format!(
            "invalid git revision `{raw_rev}` in {}",
            repo_root.display()
        ));
    }
    let sha = String::from_utf8_lossy(&verify.stdout).trim().to_string();
    if sha.len() < 40 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "unexpected git revision output for `{raw_rev}` in {}",
            repo_root.display()
        ));
    }
    Ok(sha)
}

fn parse_nul_delimited_paths(stdout: &[u8]) -> impl Iterator<Item = String> + '_ {
    stdout
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| {
            let raw = String::from_utf8_lossy(s);
            let norm = if cfg!(windows) {
                raw.replace('\\', "/")
            } else {
                raw.into_owned()
            };
            norm.trim_start_matches("./").to_string()
        })
}

fn git_changed_files(repo_root: &Path, base_rev: &str) -> Result<HashSet<String>, String> {
    let resolved_sha = resolve_git_commit_sha(repo_root, base_rev)?;

    let diff = git_command(repo_root)
        .args([
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--name-only",
            "-z",
            "--diff-filter=ACMRT",
            &resolved_sha,
            "--",
        ])
        .output()
        .map_err(|err| format!("failed to run git diff against `{base_rev}`: {err}"))?;
    if !diff.status.success() {
        return Err(format!(
            "git diff against `{base_rev}` failed: {}",
            String::from_utf8_lossy(&diff.stderr).trim()
        ));
    }
    let mut changed: HashSet<String> = parse_nul_delimited_paths(&diff.stdout).collect();

    if let Ok(untracked) = git_command(repo_root)
        .args(["ls-files", "-z", "--others", "--exclude-standard"])
        .output()
        && untracked.status.success()
    {
        for p in parse_nul_delimited_paths(&untracked.stdout) {
            changed.insert(p);
        }
    }
    Ok(changed)
}

#[derive(Debug, Clone)]
pub(crate) struct CallerSnippetEntry {
    file: String,
    caller_qual: String,
    caller_start_line: usize,
    caller_end_line: usize,
    line: usize,
    has_receiver: bool,
    receiver_is_self: bool,
    arg_count: usize,
    null_arg_positions: Vec<usize>,
    kwarg_nulls: Vec<(String, bool)>,
}

pub(crate) fn build_caller_snippet_index(
    cone: &LocalConeIndex,
) -> HashMap<String, Vec<CallerSnippetEntry>> {
    let mut map: HashMap<String, Vec<CallerSnippetEntry>> = HashMap::new();
    for (rel, ir) in &cone.files {
        for func in &ir.functions {
            for node in &func.nodes {
                let super::RvsdgOp::Call {
                    callee,
                    receiver,
                    args,
                    kwargs,
                    ..
                } = &node.op
                else {
                    continue;
                };
                if callee.len() < 3 || callee.starts_with('<') {
                    continue;
                }
                let null_arg_positions: Vec<usize> = args
                    .iter()
                    .enumerate()
                    .filter_map(|(i, &aid)| {
                        matches!(
                            func.node(aid).op,
                            super::RvsdgOp::Const(
                                super::ConstVal::Null | super::ConstVal::Undefined
                            )
                        )
                        .then_some(i)
                    })
                    .collect();
                let kwarg_nulls: Vec<(String, bool)> = kwargs
                    .iter()
                    .map(|(k, vid)| {
                        (
                            k.clone(),
                            matches!(
                                func.node(*vid).op,
                                super::RvsdgOp::Const(
                                    super::ConstVal::Null | super::ConstVal::Undefined
                                )
                            ),
                        )
                    })
                    .collect();
                let receiver_is_self =
                    receiver.is_some_and(|r| super::aar::is_self_or_this_op(&func.node(r).op));
                map.entry(callee.clone())
                    .or_default()
                    .push(CallerSnippetEntry {
                        file: rel.clone(),
                        caller_qual: func.qual_name.clone(),
                        caller_start_line: func.start_line,
                        caller_end_line: func.end_line,
                        line: node.line,
                        has_receiver: receiver.is_some(),
                        receiver_is_self,
                        arg_count: args.len(),
                        null_arg_positions,
                        kwarg_nulls,
                    });
            }
        }
    }
    map
}

fn clip_line_utf8(line: &str, max_bytes: usize) -> String {
    if line.len() <= max_bytes {
        return line.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !line.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &line[..end])
}

pub(crate) fn format_caller_context(
    caller_index: &HashMap<String, Vec<CallerSnippetEntry>>,
    sources: &HashMap<String, String>,
    func: &super::RvsdgFunction,
    boundary_param: Option<&str>,
) -> String {
    // Distinguish whether `self`/`cls` sits in `func.params` (Rust `&self`) vs being lowered as a
    // leading `Unknown("self"|"cls")` node (Python methods) so positional argument indices stay
    // aligned while method receiver filtering works across all languages.
    let raw_has_self_param = func.params.first().is_some_and(|&pid| {
        matches!(
            &func.node(pid).op,
            super::RvsdgOp::Param { name, .. } if name == "self" || name == "cls"
        )
    });
    let target_cls: Option<&str> = func.qual_name.split_once('.').and_then(|(cls, rest)| {
        // Nested functions (`Worker.run.inner`, `outer.inner`) are never direct class methods.
        if rest.contains('.') {
            return None;
        }
        let has_self_node = func
            .nodes
            .iter()
            .take(4)
            .any(|n| super::aar::is_self_or_this_op(&n.op));
        if raw_has_self_param
            || has_self_node
            || cls.chars().next().is_some_and(|c| c.is_ascii_uppercase())
        {
            Some(cls)
        } else {
            None
        }
    });
    // Standalone functions taking a regular `cls`/`self` parameter (`def build_handler(cls, cfg)`)
    // receive `cls` at positional arg 0, so only offset `pos_idx` for actual class/impl methods.
    let has_self_in_params = raw_has_self_param && target_cls.is_some();

    // Resolve the call target name: constructors (`__init__` / `constructor`) are called by class name.
    // For Rust associated functions (`MyStruct::new`), `lower_rust` emits `receiver: None`, so only
    // require a receiver in Rust when the method actually takes `self`.
    let (lookup_name, expect_receiver) = if matches!(func.name.as_str(), "__init__" | "constructor")
    {
        let Some((cls, _)) = func.qual_name.rsplit_once('.') else {
            return String::new();
        };
        (cls, false)
    } else if func.language == "rust" {
        (func.name.as_str(), has_self_in_params)
    } else {
        (func.name.as_str(), target_cls.is_some())
    };
    let Some(all_callers) = caller_index.get(lookup_name) else {
        return String::new();
    };
    let is_file_private_fn =
        !func.is_exported && (func.qual_name == func.name || target_cls.is_none());
    let matching: Vec<&CallerSnippetEntry> = all_callers
        .iter()
        .filter(|c| !expect_receiver || c.has_receiver)
        .filter(|c| {
            // Never attribute `self.foo()` / `this.foo()` inside a different class or file to `func`.
            if c.receiver_is_self {
                let caller_cls = c.caller_qual.split_once('.').map(|(cls, _)| cls);
                c.file == func.file_path && target_cls.is_some() && caller_cls == target_cls
            } else {
                true
            }
        })
        .filter(|c| !is_file_private_fn || c.file == func.file_path)
        .filter(|c| {
            !(c.file == func.file_path && c.line >= func.start_line && c.line <= func.end_line)
        })
        .collect();
    if matching.is_empty() {
        return String::new();
    }

    // If `boundary_param` matches one of `func`'s formal parameters, identify callers that
    // explicitly pass `None`/`null` or omit a defaulted parameter so they surface first!
    let param_info: Option<(usize, &str, bool)> = boundary_param.and_then(|bp| {
        func.params.iter().enumerate().find_map(|(idx, &pid)| {
            if let super::RvsdgOp::Param {
                name, has_default, ..
            } = &func.node(pid).op
                && name == bp
            {
                let pos_idx = if has_self_in_params {
                    idx.saturating_sub(1)
                } else {
                    idx
                };
                Some((pos_idx, name.as_str(), *has_default))
            } else {
                None
            }
        })
    });

    let mut ranked: Vec<(bool, bool, bool, &CallerSnippetEntry)> = matching
        .iter()
        .map(|&c| {
            let passes_null_or_omits = match param_info {
                Some((pos_idx, pname, has_default)) => {
                    if let Some((_, is_null)) = c.kwarg_nulls.iter().find(|(k, _)| k == pname) {
                        *is_null
                    } else if pos_idx < c.arg_count {
                        c.null_arg_positions.contains(&pos_idx)
                    } else {
                        has_default
                    }
                }
                None => false,
            };
            let same_file = c.file == func.file_path;
            let same_class = same_file
                && target_cls.is_some()
                && c.caller_qual.split_once('.').map(|(cls, _)| cls) == target_cls;
            (passes_null_or_omits, same_class, same_file, c)
        })
        .collect();

    let null_or_omitted_count = ranked.iter().filter(|(flag, _, _, _)| *flag).count();
    ranked.sort_by(|(a_null, a_cls, a_file, a), (b_null, b_cls, b_file, b)| {
        b_null
            .cmp(a_null)
            .then_with(|| b_cls.cmp(a_cls))
            .then_with(|| b_file.cmp(a_file))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });

    let mut out = match param_info {
        Some((_, pname, _)) => format!(
            "In-repo callers of `{}` ({} found; {} pass None/null or omit `{pname}`):\n",
            func.qual_name,
            matching.len(),
            null_or_omitted_count
        ),
        None => format!(
            "In-repo callers of `{}` ({} found):\n",
            func.qual_name,
            matching.len()
        ),
    };
    let mut emitted = 0usize;
    let mut seen_loc = HashSet::new();
    for (_, _, _, c) in ranked {
        if emitted >= 3 {
            break;
        }
        if !seen_loc.insert((c.file.as_str(), c.line)) {
            continue;
        }
        if let Some(src) = sources.get(&c.file) {
            let lines: Vec<&str> = src.lines().collect();
            if c.line == 0 || c.line > lines.len() {
                continue;
            }
            let fn_start = c.caller_start_line.min(c.line).max(1);
            let fn_end = c.caller_end_line.max(c.line).min(lines.len());
            let win_start = c.line.saturating_sub(10).max(fn_start);
            let win_end = (c.line + 4).min(fn_end);
            out.push_str(&format!(
                "  Caller `{}` at {}:{}:\n",
                c.caller_qual, c.file, c.line
            ));
            for ln in win_start..=win_end {
                let marker = if ln == c.line { ">" } else { " " };
                let clipped = clip_line_utf8(lines[ln - 1], 140);
                out.push_str(&format!("  {marker} {ln:>4} | {clipped}\n"));
            }
            emitted += 1;
        }
    }
    if emitted == 0 {
        return String::new();
    }
    out
}

pub(crate) fn format_map_context(
    src: &str,
    map_name: &str,
    exclude_start: usize,
    exclude_end: usize,
) -> String {
    if map_name.is_empty()
        || !map_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return String::new();
    }
    let lines: Vec<&str> = src.lines().collect();
    let mut included = std::collections::BTreeSet::new();
    for (idx, line) in lines.iter().enumerate() {
        let ln = idx + 1;
        if ln >= exclude_start && ln <= exclude_end {
            continue;
        }
        if !super::slop::contains_exact_ident_token(line, map_name) {
            continue;
        }
        included.insert(ln);
        let trimmed = line.trim_end();
        if trimmed.ends_with('{') || trimmed.ends_with('(') || trimmed.ends_with('[') {
            for extra_ln in (ln + 1)..=(ln + 4).min(lines.len()) {
                if extra_ln < exclude_start || extra_ln > exclude_end {
                    included.insert(extra_ln);
                }
            }
        }
        if included.len() >= 20 {
            break;
        }
    }
    if included.is_empty() {
        return String::new();
    }
    let mut out = format!("Same-file references to map `{map_name}`:\n");
    for ln in included.into_iter().take(20) {
        let clipped = clip_line_utf8(lines[ln - 1], 140);
        out.push_str(&format!("  {ln:>4} | {clipped}\n"));
    }
    out
}

pub(crate) fn format_class_cleanup_context(
    ir: &super::FileIr,
    src: &str,
    func: &super::RvsdgFunction,
) -> String {
    let Some((cls, rest)) = func.qual_name.split_once('.') else {
        return String::new();
    };
    if rest.contains('.') {
        return String::new();
    }
    let is_class_method = cls.chars().next().is_some_and(|c| c.is_ascii_uppercase())
        || func
            .nodes
            .iter()
            .take(4)
            .any(|n| super::aar::is_self_or_this_op(&n.op))
        || func
            .params
            .first()
            .is_some_and(|&pid| super::aar::is_self_or_this_op(&func.node(pid).op));
    if !is_class_method {
        return String::new();
    }
    let prefix = format!("{cls}.");
    let mut out = String::new();
    let mut emitted = 0usize;
    for m in &ir.functions {
        if emitted >= 2 {
            break;
        }
        if m.qual_name == func.qual_name {
            continue;
        }
        let Some(m_rest) = m.qual_name.strip_prefix(&prefix) else {
            continue;
        };
        if m_rest.contains('.') {
            continue;
        }
        if matches!(
            m.name.as_str(),
            "close"
                | "aclose"
                | "__exit__"
                | "__aexit__"
                | "dispose"
                | "shutdown"
                | "cleanup"
                | "release"
                | "destroy"
                | "end"
                | "stop"
        ) {
            out.push_str(&format!(
                "Enclosing class `{cls}` cleanup method `{}` ({}-{}):\n",
                m.qual_name, m.start_line, m.end_line
            ));
            out.push_str(&extract_function_excerpt(
                src,
                m.start_line,
                m.end_line,
                None,
            ));
            emitted += 1;
        }
    }
    out
}

fn resolve_best_callee_def<'a>(
    ctx: &RepoContext,
    rel_file: &str,
    callee: &str,
    defs: &'a [(String, usize, usize)],
) -> Option<&'a (String, usize, usize)> {
    if defs.is_empty() {
        return None;
    }
    // 1. Same-file definition always wins.
    if let Some(same) = defs.iter().find(|(f, _, _)| f == rel_file) {
        return Some(same);
    }
    // 2. Match explicit import module specifier from `rel_file` (e.g. `import { openFile } from "@integrations/misc/open-file"` or `use crate::engine::oracle::foo`).
    if let Some(ir) = ctx.cone.files.get(rel_file) {
        for imp in &ir.imports {
            if imp.local_name == callee || imp.imported_name == callee {
                let mut raw_spec = imp.module_spec.as_str();
                while let Some(rest) = raw_spec
                    .strip_prefix("./")
                    .or_else(|| raw_spec.strip_prefix("../"))
                    .or_else(|| raw_spec.strip_prefix("crate::"))
                    .or_else(|| raw_spec.strip_prefix("self::"))
                    .or_else(|| raw_spec.strip_prefix("super::"))
                {
                    raw_spec = rest;
                }
                let norm_spec = raw_spec
                    .trim_start_matches('@')
                    .replace("::", "/")
                    .replace('.', "/");
                if !norm_spec.is_empty()
                    && let Some(matched) = defs.iter().find(|(f, _, _)| {
                        let no_ext = f
                            .rsplit_once('.')
                            .map(|(stem, _)| stem)
                            .unwrap_or(f.as_str());
                        no_ext.ends_with(&norm_spec)
                            || no_ext.ends_with(&format!("{norm_spec}/index"))
                            || no_ext.ends_with(&format!("{norm_spec}/__init__"))
                            || no_ext.ends_with(&format!("{norm_spec}/mod"))
                    })
                {
                    return Some(matched);
                }
            }
        }
    }
    // 3. Unique repo-wide definition.
    if defs.len() == 1 {
        return defs.first();
    }
    // 4. Nearest definition sharing the longest directory prefix with `rel_file`
    //    (deterministic tie-break on file path + start line).
    let rel_parts: Vec<&str> = rel_file.split('/').collect();
    defs.iter().max_by(|(fa, sa, _), (fb, sb, _)| {
        let pa = fa
            .split('/')
            .zip(rel_parts.iter())
            .take_while(|(a, b)| a == *b)
            .count();
        let pb = fb
            .split('/')
            .zip(rel_parts.iter())
            .take_while(|(a, b)| a == *b)
            .count();
        pa.cmp(&pb)
            .then_with(|| fb.cmp(fa))
            .then_with(|| sb.cmp(sa))
    })
}

fn is_packaging_or_build_script(rel: &str) -> bool {
    let base = rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase();
    if matches!(
        base.as_str(),
        "setup.py"
            | "noxfile.py"
            | "fabfile.py"
            | "conftest.py"
            | "build.rs"
            | "gulpfile.js"
            | "gruntfile.js"
            | "gruntfile.ts"
    ) {
        return true;
    }
    matches!(
        base.rsplit_once(".config."),
        Some((_, "js" | "ts" | "mjs" | "cjs" | "mts" | "cts"))
    )
}

fn lookup_d1_callee_snippet(
    ctx: &RepoContext,
    rel_file: &str,
    func_qual: &str,
    callee: &str,
) -> String {
    if let Some(ir) = ctx.cone.files.get(rel_file)
        && let Some(src) = ctx.sources.get(rel_file)
    {
        let same_class = func_qual
            .split_once('.')
            .map(|(cls, _)| format!("{cls}.{callee}"));
        let found = same_class
            .as_deref()
            .and_then(|q| ir.functions.iter().find(|f| f.qual_name == q))
            .or_else(|| ir.functions.iter().find(|f| f.qual_name == callee));
        if let Some(f) = found {
            return format!(
                "Callee `{}` in {}:{}-{}:\n{}",
                f.qual_name,
                rel_file,
                f.start_line,
                f.end_line,
                extract_function_excerpt(src, f.start_line, f.end_line, None)
            );
        }
    }
    lookup_extra_context(ctx, rel_file, func_qual, callee)
}

fn lookup_extra_context(ctx: &RepoContext, rel_file: &str, func_qual: &str, sym: &str) -> String {
    let mut out = String::new();
    let clean = sym
        .trim_start_matches("try:")
        .trim_start_matches("resource:")
        .trim_start_matches("unawaited_async:")
        .trim_end_matches("()");
    let resolved_def = ctx
        .callee_defs
        .get(clean)
        .and_then(|defs| resolve_best_callee_def(ctx, rel_file, clean, defs))
        .or_else(|| {
            ctx.method_defs
                .get(clean)
                .filter(|defs| defs.len() <= 4)
                .and_then(|defs| resolve_best_callee_def(ctx, rel_file, clean, defs))
        });
    if let Some((cfile, cstart, cend)) = resolved_def
        && let Some(csrc) = ctx.sources.get(cfile.as_str())
    {
        out.push_str(&format!("Callee `{clean}` in {cfile}:{cstart}-{cend}:\n"));
        out.push_str(&extract_function_excerpt(csrc, *cstart, *cend, None));
    }
    if let Some((cls, _)) = func_qual.split_once('.')
        && let Some(&(cs, ce)) = ctx
            .class_ctors
            .get(&(rel_file.to_string(), cls.to_string()))
        && let Some(csrc) = ctx.sources.get(rel_file)
    {
        out.push_str(&format!(
            "Enclosing class `{cls}` constructor ({cs}-{ce}):\n"
        ));
        out.push_str(&extract_function_excerpt(csrc, cs, ce, None));
    }
    out
}

fn build_scope_description(
    diff: Option<&str>,
    since: Option<&str>,
    only: &[String],
) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(rev) = since {
        parts.push(format!("`--since {rev}` (new & grown only)"));
    }
    if let Some(rev) = diff {
        parts.push(format!("`--diff {rev}`"));
    }
    if !only.is_empty() {
        parts.push(format!("`--only {}`", only.join(", ")));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" + "))
    }
}

fn finding_kind_priority(kind: &str, proof_fact: &str) -> u8 {
    match kind {
        "s10-semantic-reinvention" => {
            if proof_fact.contains("Drift:") {
                0
            } else {
                1
            }
        }
        "s9-scattered-helper" => {
            if proof_fact.contains("drift") || proof_fact.starts_with("[Grew ") {
                0
            } else {
                1
            }
        }
        "s3-semantic-clone" => {
            if proof_fact.contains("[drift:") {
                1
            } else {
                2
            }
        }
        "s11-repeated-inline-block" => 3,
        "s8-duplicated-knowledge" => {
            if proof_fact.starts_with("[Grew ") {
                2
            } else if is_minor_s8_proof(proof_fact) {
                7
            } else {
                3
            }
        }
        "s4-dead-internal-helper" => 4,
        "s6-dead-defensive-branch" => 5,
        "s2-constant-plumbed-param" => 6,
        "s1-passthrough-wrapper" => 7,
        "s5-ceremony-compression" => 8,
        "s7-single-impl-abstraction" => 9,
        "b1-control-flag-spaghetti" | "b2-mixed-concerns" | "b3-wheel-reinvention" => 10,
        _ => 5,
    }
}

fn collect_slop_candidates_scoped(
    ctx: &RepoContext,
    aar_cache: &RepoAarCache,
    is_in_scope: &dyn Fn(&str) -> bool,
    include_extended_slop: bool,
    s11_max_results: Option<usize>,
) -> Vec<StructuralSlopCandidate> {
    let mut slop_candidates = Vec::new();
    let mut already_flagged = HashSet::<(String, String)>::new();
    for cand in analyze_cross_file_slop_with_sources(&ctx.cone, Some(&ctx.sources)) {
        let primary_match = is_in_scope(&cand.primary_file);
        let secondary_match = cand.secondary_file.as_deref().is_some_and(is_in_scope);
        if primary_match || secondary_match {
            already_flagged.insert((cand.primary_file.clone(), cand.primary_function.clone()));
            slop_candidates.push(cand);
        }
    }
    for cand in detect_s4_dead_internal_helpers(&ctx.cone, &ctx.sources) {
        if is_in_scope(&cand.primary_file) {
            already_flagged.insert((cand.primary_file.clone(), cand.primary_function.clone()));
            slop_candidates.push(cand);
        }
    }
    if include_extended_slop {
        for cand in detect_s5_ceremony_compression(&ctx.cone, &already_flagged) {
            if is_in_scope(&cand.primary_file) {
                already_flagged.insert((cand.primary_file.clone(), cand.primary_function.clone()));
                slop_candidates.push(cand);
            }
        }
        for cand in detect_s7_single_impl_abstractions(&ctx.cone, &ctx.sources) {
            let primary_match = is_in_scope(&cand.primary_file);
            let secondary_match = cand.secondary_file.as_deref().is_some_and(is_in_scope);
            if primary_match || secondary_match {
                slop_candidates.push(cand);
            }
        }
    }
    for ir in ctx.cone.files.values() {
        if !is_in_scope(&ir.file_path) {
            continue;
        }
        let file_outcomes = aar_cache.file_callee_outcomes(ir, &ctx.cone);
        for func in &ir.functions {
            for cand in detect_s6_dead_defensive_branches_cached(func, &file_outcomes) {
                already_flagged.insert((cand.primary_file.clone(), cand.primary_function.clone()));
                slop_candidates.push(cand);
            }
        }
    }
    for cand in detect_s8_duplicated_knowledge(&ctx.cone) {
        let primary_match = is_in_scope(&cand.primary_file);
        let secondary_match = cand.secondary_file.as_deref().is_some_and(is_in_scope);
        let related_match = cand.related_files.iter().any(|f| is_in_scope(f));
        if primary_match || secondary_match || related_match {
            slop_candidates.push(cand);
        }
    }
    for cand in detect_s9_scattered_helpers_with_sources(&ctx.cone, Some(&ctx.sources)) {
        let primary_match = is_in_scope(&cand.primary_file);
        let secondary_match = cand.secondary_file.as_deref().is_some_and(is_in_scope);
        let related_match = cand.related_files.iter().any(|f| is_in_scope(f));
        if primary_match || secondary_match || related_match {
            slop_candidates.push(cand);
        }
    }
    for cand in detect_s11_repeated_inline_blocks_capped(&ctx.cone, &ctx.sources, s11_max_results) {
        let primary_match = is_in_scope(&cand.primary_file);
        let secondary_match = cand.secondary_file.as_deref().is_some_and(is_in_scope);
        let related_match = cand.related_files.iter().any(|f| is_in_scope(f));
        if primary_match || secondary_match || related_match {
            slop_candidates.push(cand);
        }
    }
    if include_extended_slop {
        for cand in super::bloat::detect_procedural_bloat(&ctx.cone, &already_flagged) {
            if is_in_scope(&cand.primary_file) {
                slop_candidates.push(cand);
            }
        }
    }
    slop_candidates
}

fn collect_base_contract_keys(
    base_ctx: &RepoContext,
    base_aar_cache: &RepoAarCache,
    rename_map: &HashMap<String, String>,
    is_in_scope: &dyn Fn(&str) -> bool,
) -> HashSet<(String, String, String)> {
    let map_path =
        |p: &str| -> String { rename_map.get(p).cloned().unwrap_or_else(|| p.to_string()) };
    let mut keys = HashSet::new();
    for dc in detect_drifted_clone_guards(&base_ctx.cone) {
        let u_mapped = map_path(&dc.unguarded_file);
        let g_mapped = map_path(&dc.guarded_file);
        if is_in_scope(&u_mapped)
            || is_in_scope(&g_mapped)
            || is_in_scope(&dc.unguarded_file)
            || is_in_scope(&dc.guarded_file)
        {
            keys.insert((u_mapped, dc.unguarded_function, dc.boundary_symbol));
        }
    }
    for a in mine_unawaited_async_calls(&base_ctx.cone) {
        let mapped = map_path(&a.file_path);
        if is_in_scope(&mapped) || is_in_scope(&a.file_path) {
            keys.insert((mapped.clone(), a.function.clone(), a.predicate.clone()));
            if let ResolutionVerdict::AbductivelyOpen {
                boundary_symbol, ..
            } = a.verdict
            {
                keys.insert((mapped, a.function, boundary_symbol));
            }
        }
    }
    for a in mine_may_belief_outliers(&base_ctx.cone) {
        let mapped = map_path(&a.file_path);
        if is_in_scope(&mapped) || is_in_scope(&a.file_path) {
            keys.insert((mapped.clone(), a.function.clone(), a.predicate.clone()));
            if let ResolutionVerdict::AbductivelyOpen {
                boundary_symbol, ..
            } = a.verdict
            {
                keys.insert((mapped, a.function, boundary_symbol));
            }
        }
    }
    for ir in base_ctx.cone.files.values() {
        let mapped = map_path(&ir.file_path);
        if !is_in_scope(&mapped) && !is_in_scope(&ir.file_path) {
            continue;
        }
        let file_outcomes = base_aar_cache.file_callee_outcomes(ir, &base_ctx.cone);
        for func in &ir.functions {
            for a in resolve_function_assumptions_cached(func, ir, &file_outcomes, base_aar_cache) {
                let a_mapped = map_path(&a.file_path);
                match a.verdict {
                    ResolutionVerdict::ProvenViolated { .. } => {
                        keys.insert((a_mapped, a.function, a.predicate));
                    }
                    ResolutionVerdict::AbductivelyOpen {
                        boundary_symbol, ..
                    } => {
                        keys.insert((a_mapped.clone(), a.function.clone(), a.predicate));
                        keys.insert((a_mapped, a.function, boundary_symbol));
                    }
                    _ => {}
                }
            }
        }
    }
    keys
}

enum GitStatusEntry {
    Added(String),
    Deleted(String),
    Modified(String),
    Renamed { old: String, new: String },
}

fn git_diff_name_status(repo_root: &Path, base_rev: &str) -> Result<Vec<GitStatusEntry>, String> {
    let resolved_sha = resolve_git_commit_sha(repo_root, base_rev)?;
    let diff = git_command(repo_root)
        .args([
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--name-status",
            "-z",
            &resolved_sha,
            "--",
        ])
        .output()
        .map_err(|err| format!("failed to run git diff --name-status `{base_rev}`: {err}"))?;
    if !diff.status.success() {
        return Err(format!(
            "git diff --name-status `{base_rev}` failed: {}",
            String::from_utf8_lossy(&diff.stderr).trim()
        ));
    }
    let parts: Vec<String> = diff
        .stdout
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| {
            let raw = String::from_utf8_lossy(s);
            let norm = if cfg!(windows) {
                raw.replace('\\', "/")
            } else {
                raw.into_owned()
            };
            norm.trim_start_matches("./").to_string()
        })
        .collect();

    let mut out = Vec::new();
    let mut i = 0usize;
    while i < parts.len() {
        let code = parts[i].as_str();
        if (code.starts_with('R') || code.starts_with('C')) && i + 2 < parts.len() {
            let old = parts[i + 1].clone();
            let new = parts[i + 2].clone();
            if code.starts_with('R') {
                out.push(GitStatusEntry::Renamed { old, new });
            } else {
                out.push(GitStatusEntry::Added(new));
            }
            i += 3;
        } else if i + 1 < parts.len() {
            let path = parts[i + 1].clone();
            match code.as_bytes().first().copied() {
                Some(b'A') => out.push(GitStatusEntry::Added(path)),
                Some(b'D') => out.push(GitStatusEntry::Deleted(path)),
                _ => out.push(GitStatusEntry::Modified(path)),
            }
            i += 2;
        } else {
            break;
        }
    }
    Ok(out)
}

fn git_batch_read_at_rev(
    repo_root: &Path,
    base_rev: &str,
    paths: &[String],
) -> HashMap<String, String> {
    use std::io::{BufRead as _, Read as _, Write as _};
    let mut out = HashMap::new();
    // Filter out paths containing newlines/NUL so newline-delimited `cat-file --batch`
    // requests can never desynchronize the response stream.
    let safe_paths: Vec<&String> = paths
        .iter()
        .filter(|p| !p.contains(['\n', '\r', '\0']))
        .collect();
    if safe_paths.is_empty() {
        return out;
    }
    let Ok(mut child) = git_command(repo_root)
        .args(["cat-file", "--batch"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return out;
    };
    // Feed stdin on a scoped background thread while streaming stdout concurrently with bounded
    // memory (skipping oversized blobs without buffering them into RAM).
    let stdin_pipe = child.stdin.take();
    let stdout_pipe = child.stdout.take();
    std::thread::scope(|s| {
        if let Some(mut stdin) = stdin_pipe {
            let req_paths = &safe_paths;
            s.spawn(move || {
                for p in req_paths {
                    if writeln!(stdin, "{base_rev}:{p}").is_err() {
                        break;
                    }
                }
            });
        }
        if let Some(stdout) = stdout_pipe {
            let mut reader = std::io::BufReader::new(stdout);
            let mut header_buf = Vec::new();
            for path in &safe_paths {
                header_buf.clear();
                let Ok(n) = reader.read_until(b'\n', &mut header_buf) else {
                    break;
                };
                if n == 0 {
                    break;
                }
                let header = String::from_utf8_lossy(&header_buf);
                let hparts: Vec<&str> = header.split_whitespace().collect();
                if let [sha, kind, size_str] = hparts.as_slice()
                    && sha.len() >= 40
                    && sha.bytes().all(|b| b.is_ascii_hexdigit())
                    && matches!(*kind, "blob" | "tree" | "commit" | "tag")
                    && let Ok(size) = size_str.parse::<u64>()
                {
                    if *kind == "blob" && size <= MAX_SOURCE_FILE_BYTES as u64 {
                        let mut body = vec![0u8; size as usize];
                        if reader.read_exact(&mut body).is_err() {
                            break;
                        }
                        if !body[..body.len().min(2048)].contains(&0) {
                            out.insert(
                                (*path).clone(),
                                String::from_utf8_lossy(&body).into_owned(),
                            );
                        }
                    } else if std::io::copy(&mut reader.by_ref().take(size), &mut std::io::sink())
                        .is_err()
                    {
                        break;
                    }
                    // Consume the trailing LF separating batch entries.
                    let mut lf = [0u8; 1];
                    if reader.read_exact(&mut lf).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let _ = child.wait();
    out
}

/// Build an exact full-repository `RepoContext` at `base_rev` purely in memory by reusing
/// `head_ctx`'s lowered `FileIr` for all unchanged files and reading only modified/deleted
/// files from `git cat-file --batch` (zero worktree checkout).
fn build_base_repo_context(
    repo_root: &Path,
    base_rev: &str,
    head_ctx: &RepoContext,
    extra_ignores: &[String],
    explicit_targets: &HashSet<String>,
) -> Result<(RepoContext, HashMap<String, String>), String> {
    let t0 = std::time::Instant::now();
    let extra_ignore_set: HashSet<String> = extra_ignores
        .iter()
        .map(|s| {
            let norm = s.replace('\\', "/");
            norm.trim_start_matches("./")
                .trim_matches('/')
                .to_ascii_lowercase()
        })
        .collect();

    let resolved_sha = resolve_git_commit_sha(repo_root, base_rev)?;
    let entries = git_diff_name_status(repo_root, &resolved_sha)?;
    let mut remove_from_base: HashSet<String> = HashSet::new();
    let mut fetch_at_base: Vec<String> = Vec::new();
    let mut rename_map: HashMap<String, String> = HashMap::new();

    for e in entries {
        match e {
            GitStatusEntry::Added(p) => {
                remove_from_base.insert(p);
            }
            GitStatusEntry::Deleted(p) => {
                fetch_at_base.push(p);
            }
            GitStatusEntry::Modified(p) => {
                remove_from_base.insert(p.clone());
                fetch_at_base.push(p);
            }
            GitStatusEntry::Renamed { old, new } => {
                rename_map.insert(old.clone(), new.clone());
                remove_from_base.insert(new);
                fetch_at_base.push(old);
            }
        }
    }

    // Also remove untracked working-tree files that did not exist at `base_rev`.
    if let Ok(untracked) = git_command(repo_root)
        .args(["ls-files", "-z", "--others", "--exclude-standard"])
        .output()
        && untracked.status.success()
    {
        for p in parse_nul_delimited_paths(&untracked.stdout) {
            remove_from_base.insert(p);
        }
    }

    // Filter base-fetch paths to supported, non-skipped source files.
    fetch_at_base.sort();
    fetch_at_base.dedup();
    let eligible_fetch: Vec<String> = fetch_at_base
        .into_iter()
        .filter(|rel| {
            let ext = Path::new(rel)
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase());
            let supported = matches!(
                ext.as_deref(),
                Some(
                    "py" | "pyi"
                        | "ts"
                        | "tsx"
                        | "mts"
                        | "cts"
                        | "js"
                        | "jsx"
                        | "mjs"
                        | "cjs"
                        | "rs"
                )
            );
            supported && !should_skip_for_targets(rel, &extra_ignore_set, explicit_targets)
        })
        .collect();

    let fetched_blobs = git_batch_read_at_rev(repo_root, &resolved_sha, &eligible_fetch);

    // Clone unchanged files/sources/summaries from `head_ctx`, excluding removed/modified paths.
    let mut files_map = BTreeMap::new();
    let mut sources = HashMap::new();
    let mut summaries = HashMap::new();
    let mut functions_indexed = 0usize;

    for (rel, ir) in &head_ctx.cone.files {
        if remove_from_base.contains(rel) {
            continue;
        }
        functions_indexed += ir.functions.len();
        files_map.insert(rel.clone(), ir.clone());
        if let Some(src) = head_ctx.sources.get(rel) {
            sources.insert(rel.clone(), src.clone());
        }
    }
    for (k, v) in &head_ctx.cone.summaries {
        if !remove_from_base.contains(&k.0) {
            summaries.insert(k.clone(), v.clone());
        }
    }

    // Lower only the modified/deleted files from `base_rev`.
    for (rel, src) in fetched_blobs {
        if src.lines().any(|l| l.len() > 2000) || is_generated_source(&src) {
            continue;
        }
        if let Some(ir) = lower_source_file(&rel, &src) {
            for f in &ir.functions {
                functions_indexed += 1;
                summaries.insert(
                    (ir.file_path.clone(), f.qual_name.clone(), f.start_line),
                    FunctionSummary::from_rvsdg(f),
                );
            }
            sources.insert(rel.clone(), src);
            files_map.insert(rel, ir);
        }
    }

    let cone = LocalConeIndex {
        repo_root: repo_root.to_path_buf(),
        files_indexed: files_map.len(),
        files: files_map,
        summaries,
        call_edges: Vec::new(),
        elapsed_ms: t0.elapsed().as_millis(),
    };

    Ok((
        RepoContext {
            cone,
            sources,
            func_spans: HashMap::new(),
            class_ctors: HashMap::new(),
            callee_defs: HashMap::new(),
            method_defs: HashMap::new(),
            functions_indexed,
            files_skipped_unreadable_or_large: 0,
            files_failed_parse: 0,
        },
        rename_map,
    ))
}

fn resolve_report_path(
    target_path: &Path,
    explicit_output: Option<&Path>,
    format: ReportFormat,
) -> PathBuf {
    if let Some(out) = explicit_output {
        return out.to_path_buf();
    }
    let filename = match format {
        ReportFormat::Md => "sniff-report.md",
        ReportFormat::Json => "sniff-report.json",
    };
    let current_dir = std::env::current_dir()
        .ok()
        .map(|p| strip_windows_verbatim(std::fs::canonicalize(&p).unwrap_or(p)));
    let resolved = strip_windows_verbatim(
        std::fs::canonicalize(target_path).unwrap_or_else(|_| target_path.to_path_buf()),
    );
    if let Some(cwd) = current_dir
        && resolved.starts_with(&cwd)
    {
        return cwd.join(filename);
    }
    let (repo_root, _) = resolve_repo_root(target_path);
    repo_root.join(filename)
}

fn normalize_rel(repo_root: &Path, path: &Path) -> String {
    let canonical_root = strip_windows_verbatim(
        std::fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf()),
    );
    let resolved = if path.is_absolute() {
        strip_windows_verbatim(std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()))
    } else {
        let joined = canonical_root.join(path);
        strip_windows_verbatim(std::fs::canonicalize(&joined).unwrap_or(joined))
    };
    resolved
        .strip_prefix(&canonical_root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_end_matches('/')
        .to_string()
}

fn strip_windows_verbatim(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let raw = path.to_string_lossy();
        if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = raw.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    path
}

type S8SitePair = (String, usize, String, usize);
type S8TwoFileSiteMap = HashMap<(String, usize, String), Vec<S8SitePair>>;

/// Collapse multiple `S8` (`DuplicatedKnowledge`) candidates that share the exact same
/// participating file-set into one rolled-up candidate so cloned file pairs do not emit one
/// separate alert per duplicated regex/value-set/schema. Also returns a map of all site pairs
/// for 2-file `S8` findings (keyed by `(primary_file, primary_line, primary_function)`) so
/// `suppress_s8_subsumed_by_s3` can drop `S8` hits strictly inside an emitted `S3` clone pair.
pub(crate) fn rollup_s8_by_file_set(
    candidates: Vec<StructuralSlopCandidate>,
) -> (Vec<StructuralSlopCandidate>, S8TwoFileSiteMap) {
    let mut non_s8 = Vec::new();
    let mut s8_groups: BTreeMap<Vec<String>, Vec<StructuralSlopCandidate>> = BTreeMap::new();

    for c in candidates {
        if c.kind != SlopKind::DuplicatedKnowledge {
            non_s8.push(c);
            continue;
        }
        let mut files: Vec<String> = if !c.related_files.is_empty() {
            c.related_files.clone()
        } else {
            let mut v = vec![c.primary_file.clone()];
            if let Some(sf) = &c.secondary_file {
                v.push(sf.clone());
            }
            v
        };
        files.sort();
        files.dedup();
        if files.len() < 2 {
            non_s8.push(c);
            continue;
        }
        s8_groups.entry(files).or_default().push(c);
    }

    let mut s8_two_file_sites: S8TwoFileSiteMap = HashMap::new();
    for (file_set, mut group) in s8_groups {
        group.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.primary_file.cmp(&b.primary_file))
                .then_with(|| a.primary_line.cmp(&b.primary_line))
                .then_with(|| a.primary_function.cmp(&b.primary_function))
        });

        let mut sites: Vec<S8SitePair> = Vec::new();
        if file_set.len() == 2 {
            for item in &group {
                if let (Some(sf), Some(sl)) = (&item.secondary_file, item.secondary_line) {
                    sites.push((item.primary_file.clone(), item.primary_line, sf.clone(), sl));
                }
            }
        }

        let mut lead = group.remove(0);
        if !group.is_empty() {
            let mut extra_labels: Vec<String> = Vec::new();
            for ex in &group {
                let lbl = format!(
                    "`{}` ({}:{})",
                    ex.primary_function, ex.primary_file, ex.primary_line
                );
                if !extra_labels.contains(&lbl) {
                    extra_labels.push(lbl);
                }
            }
            let preview = if extra_labels.len() > 4 {
                format!(
                    "{}, +{} more",
                    extra_labels[..4].join(", "),
                    extra_labels.len() - 4
                )
            } else {
                extra_labels.join(", ")
            };
            lead.proof_fact = format!(
                "{} (+{} more duplicated knowledge item(s) across the same {} files: {})",
                lead.proof_fact,
                group.len(),
                file_set.len(),
                preview
            );
            lead.binary_question = format!(
                "{} Note: {} additional duplicated pattern(s)/literal(s)/schema(s) also occur across these exact same {} files ({}).",
                lead.binary_question,
                group.len(),
                file_set.len(),
                preview
            );
            lead.score = (lead.score + 0.02 * (group.len().min(5) as f64)).min(0.99);
        }

        if file_set.len() == 2 && !sites.is_empty() {
            s8_two_file_sites.insert(
                (
                    lead.primary_file.clone(),
                    lead.primary_line,
                    lead.primary_function.clone(),
                ),
                sites,
            );
        }
        non_s8.push(lead);
    }

    (non_s8, s8_two_file_sites)
}

/// Remove emitted 2-file `s8-duplicated-knowledge` findings whose every recorded site pair
/// lies strictly inside the primary/secondary function spans of an emitted `s3-semantic-clone`
/// finding (in either file order). Multi-file `S8` findings (`>= 3` files) or `S8` findings with
/// any site outside an `S3` clone are never suppressed.
pub(crate) fn suppress_s8_subsumed_by_s3(
    findings: &mut Vec<Finding>,
    s8_two_file_sites: &S8TwoFileSiteMap,
    func_spans: &FuncSpanMap,
) {
    let s3_pairs: Vec<(String, usize, usize, String, usize, usize)> = findings
        .iter()
        .filter(|f| f.kind == "s3-semantic-clone")
        .filter_map(|f| {
            let sf = f.secondary_file.as_ref()?;
            let sfn = f.secondary_function.as_ref()?;
            let near = f.secondary_line.unwrap_or(1);
            let (s_start, s_end) = lookup_func_span(func_spans, sf, sfn, near)
                .or_else(|| f.secondary_line.map(|l| (l, l.saturating_add(120))))?;
            Some((
                f.file.clone(),
                f.line,
                f.end_line.max(f.line),
                sf.clone(),
                s_start,
                s_end.max(s_start),
            ))
        })
        .collect();

    if s3_pairs.is_empty() {
        return;
    }

    let in_span = |file: &str, line: usize, span_file: &str, start: usize, end: usize| -> bool {
        file == span_file && line >= start && line <= end
    };

    findings.retain(|f| {
        if f.kind != "s8-duplicated-knowledge" {
            return true;
        }
        let Some(sites) = s8_two_file_sites.get(&(f.file.clone(), f.line, f.function.clone()))
        else {
            return true;
        };
        if sites.is_empty() {
            return true;
        }
        let all_subsumed = sites.iter().all(|(pf, pl, sf, sl)| {
            s3_pairs.iter().any(|(a_f, a_s, a_e, b_f, b_s, b_e)| {
                (in_span(pf, *pl, a_f, *a_s, *a_e) && in_span(sf, *sl, b_f, *b_s, *b_e))
                    || (in_span(pf, *pl, b_f, *b_s, *b_e) && in_span(sf, *sl, a_f, *a_s, *a_e))
            })
        });
        !all_subsumed
    });
}

/// Remove emitted `s3-semantic-clone` findings when an emitted `s9-scattered-helper` already
/// reports the exact same unordered `(file, function)` pair so drifted same-name twins are not
/// surfaced twice under two rule IDs.
pub(crate) fn suppress_s3_duplicate_of_s9(findings: &mut Vec<Finding>) {
    let mut s9_pairs: HashSet<((String, String), (String, String))> = HashSet::new();
    for f in findings.iter() {
        if f.kind != "s9-scattered-helper" {
            continue;
        }
        if let (Some(sf), Some(sfn)) = (&f.secondary_file, &f.secondary_function) {
            let a = (f.file.clone(), f.function.clone());
            let b = (sf.clone(), sfn.clone());
            let key = if a <= b { (a, b) } else { (b, a) };
            s9_pairs.insert(key);
        }
    }
    if s9_pairs.is_empty() {
        return;
    }
    findings.retain(|f| {
        if f.kind != "s3-semantic-clone" {
            return true;
        }
        if let (Some(sf), Some(sfn)) = (&f.secondary_file, &f.secondary_function) {
            let a = (f.file.clone(), f.function.clone());
            let b = (sf.clone(), sfn.clone());
            let key = if a <= b { (a, b) } else { (b, a) };
            if s9_pairs.contains(&key) {
                return false;
            }
        }
        true
    });
}

/// Remove emitted `s11-repeated-inline-block` findings when BOTH their primary and secondary
/// lines already fall inside an emitted `s9-scattered-helper` or `s3-semantic-clone` function
/// span so the same duplicated block is not reported twice under two rule IDs.
fn suppress_s11_subsumed_by_func_slop(findings: &mut Vec<Finding>, func_spans: &FuncSpanMap) {
    let mut covered_spans: Vec<(String, usize, usize)> = Vec::new();
    for f in findings.iter() {
        if f.kind != "s9-scattered-helper" && f.kind != "s3-semantic-clone" {
            continue;
        }
        covered_spans.push((f.file.clone(), f.line, f.end_line.max(f.line)));
        if let (Some(sf), Some(sfn)) = (&f.secondary_file, &f.secondary_function)
            && let Some((s_start, s_end)) =
                lookup_func_span(func_spans, sf, sfn, f.secondary_line.unwrap_or(1))
        {
            covered_spans.push((sf.clone(), s_start, s_end.max(s_start)));
        }
    }
    if covered_spans.is_empty() {
        return;
    }
    let is_covered = |file: &str, line: usize| -> bool {
        covered_spans
            .iter()
            .any(|(f, s, e)| f == file && line >= *s && line <= *e)
    };
    findings.retain(|f| {
        if f.kind != "s11-repeated-inline-block" {
            return true;
        }
        let prim_cov = is_covered(&f.file, f.line);
        let sec_cov = f
            .secondary_file
            .as_deref()
            .zip(f.secondary_line)
            .is_some_and(|(sf, sl)| is_covered(sf, sl));
        if prim_cov && sec_cov {
            return false;
        }
        // Also drop S11 windows that start on a function definition already covered by S9/S3
        // at either site (multi-file S9 clusters only record 2 representative files in Finding).
        let starts_fn_decl = f.proof_fact.contains("(`export function ")
            || f.proof_fact.contains("(`function ")
            || f.proof_fact.contains("(`async function ")
            || f.proof_fact.contains("(`def ")
            || f.proof_fact.contains("(`async def ")
            || f.proof_fact.contains("(`fn ")
            || f.proof_fact.contains("(`pub fn ");
        !(starts_fn_decl && (prim_cov || sec_cov))
    });
}
