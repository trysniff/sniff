use crate::analyzer::{ReviewProgress, ReviewProgressCallback};
use crate::config::ResolvedConfig;
use crate::llm::LLMClient;
use crate::report_types::{
    ConnectedFlowFinding, LLMVerdict, MethodReviewRecord, StaticFlag, SubsystemRollup,
};
use crate::slop_cases::SlopCase;
use crate::types::FileRecord;
use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use std::collections::{BTreeSet, HashSet};
use std::io::{Error as IoError, ErrorKind};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use super::pipeline_roles::{build_llm_client, resolve_roles};

pub(super) struct LlmCheckInput<'a> {
    pub(super) file_records: &'a [FileRecord],
    pub(super) context_file_records: &'a [FileRecord],
    pub(super) static_flags: &'a [StaticFlag],
    pub(super) graph: &'a crate::symbol_graph::SymbolGraph,
    pub(super) bar_style: ProgressStyle,
    pub(super) llm_client: Option<Arc<LLMClient>>,
    pub(super) role_input_tokens: usize,
    pub(super) role_output_tokens: usize,
    pub(super) journal_path: Option<&'a Path>,
    pub(super) scan_id: Option<&'a str>,
    pub(super) budget_usd: Option<f64>,
    pub(super) compiler_method_contexts: &'a crate::semantic_method_join::CompilerMethodContexts,
    pub(super) compiler_returned_callables: &'a BTreeSet<String>,
    pub(super) compiler_method_references:
        &'a [crate::semantic_method_join::CompilerMethodReference],
    pub(super) repository_root: &'a Path,
    pub(super) proof_test_command: Option<&'a [String]>,
    pub(super) proof_differential_command: Option<&'a [String]>,
}

pub(super) struct ReviewExecutionContext<'a> {
    pub(super) bar_style: &'a ProgressStyle,
    pub(super) journal_path: Option<&'a Path>,
    pub(super) semantic_cache: &'a crate::semantic_cache::SemanticIndexCache,
    pub(super) budget_usd: Option<f64>,
    pub(super) compiler_method_contexts: &'a crate::semantic_method_join::CompilerMethodContexts,
    pub(super) compiler_returned_callables: &'a BTreeSet<String>,
    pub(super) compiler_method_references:
        &'a [crate::semantic_method_join::CompilerMethodReference],
    pub(super) repository_root: &'a Path,
    pub(super) extra_context_files: &'a [FileRecord],
    pub(super) proof_test_command: Option<&'a [String]>,
    pub(super) proof_differential_command: Option<&'a [String]>,
}

const MAX_PROGRESS_LABEL_CHARS: usize = 76;

fn compact_progress_label(label: &str) -> String {
    let label = label.trim();
    if label.chars().count() <= MAX_PROGRESS_LABEL_CHARS {
        return label.to_string();
    }

    let suffix: String = label
        .chars()
        .skip(label.chars().count() - (MAX_PROGRESS_LABEL_CHARS - 3))
        .collect();
    format!("...{suffix}")
}

pub(super) async fn run_llm_checks(
    input: LlmCheckInput<'_>,
) -> Result<
    (
        Vec<LLMVerdict>,
        Vec<MethodReviewRecord>,
        Vec<SlopCase>,
        Vec<SlopCase>,
        Vec<SubsystemRollup>,
        Vec<ConnectedFlowFinding>,
        usize,
        usize,
        usize,
        usize,
        usize,
    ),
    String,
> {
    let method_total = super::stats::expected_method_reviews(input.file_records);
    let llm_total = method_total;
    if llm_total == 0 {
        return Ok((
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            input.role_input_tokens,
            input.role_output_tokens,
            0,
            0,
            0,
        ));
    }

    let Some(client) = input.llm_client else {
        return Err("LLM client unavailable for required reviews".to_string());
    };

    let progress = MultiProgress::new();
    let status_line = progress.add(ProgressBar::new_spinner());
    let status_style = ProgressStyle::default_spinner()
        .template("{msg:.cyan.bold}")
        .map_err(|err| format!("failed to build progress status style: {err}"))?;
    let retry_style = ProgressStyle::default_spinner()
        .template("{msg:.yellow.bold}")
        .map_err(|err| format!("failed to build retry status style: {err}"))?;
    status_line.set_style(status_style.clone());
    status_line.set_message("Preparing reviews");

    let pb_llm = progress.add(ProgressBar::new(llm_total as u64));
    pb_llm.set_style(input.bar_style);

    let status_line_clone = status_line.clone();
    let status_style_clone = status_style.clone();
    let retry_style_clone = retry_style.clone();
    let pb_llm_clone = pb_llm.clone();
    let on_progress: ReviewProgressCallback = Arc::new(move |event| match event {
        ReviewProgress::Started { label } => {
            status_line_clone.set_style(status_style_clone.clone());
            status_line_clone.set_message(compact_progress_label(&label));
        }
        ReviewProgress::RetryingEvidence { label } => {
            status_line_clone.set_style(retry_style_clone.clone());
            let retry_label = compact_progress_label(&format!("retrying evidence: {label}"));
            status_line_clone.set_message(retry_label);
        }
        ReviewProgress::Completed => pb_llm_clone.inc(1),
    });

    let usage_client = Arc::clone(&client);
    let result =
        crate::analyzer::analyze_with_client_and_graph_and_journal_with_context_and_records(
            crate::analyzer::AnalysisRun {
                file_records: input.file_records,
                context_file_records: input.context_file_records,
                static_flags: input.static_flags,
                with_file_reviews: false,
                graph: Some(input.graph),
                journal_path: input.journal_path,
                scan_id: input.scan_id,
                budget_usd: input.budget_usd,
                compiler_method_contexts: Some(input.compiler_method_contexts),
                compiler_returned_callables: Some(input.compiler_returned_callables),
            },
            Arc::clone(&client),
            Some(on_progress),
        )
        .await;
    status_line.finish_and_clear();
    pb_llm.finish_and_clear();
    let (analysis, in_tok, out_tok) = result?;
    let graph_facts = crate::synthesis::build_graph_facts_with_compiler(
        &analysis.method_records,
        input.graph,
        input.compiler_method_contexts,
        input.compiler_method_references,
    );
    let synthesis_enabled = std::env::var("SNIFF_ENABLE_SYNTHESIS").as_deref() == Ok("1");
    let (synthesis, adjudication) = if synthesis_enabled {
        let synthesis = crate::synthesis::run_synthesis_with_files(
            &analysis.method_records,
            &graph_facts,
            Some(input.context_file_records),
            Arc::clone(&client),
            input.journal_path,
            input.scan_id,
            input.budget_usd,
        )
        .await?;
        let adjudication = crate::synthesis::run_case_adjudication(
            &synthesis.cases,
            &analysis.method_records,
            &graph_facts,
            Arc::clone(&client),
            input.journal_path,
            input.scan_id,
            input.budget_usd,
        )
        .await?;
        (synthesis, adjudication)
    } else {
        (
            crate::synthesis::SynthesisRunResult {
                cases: Vec::new(),
                input_tokens: 0,
                output_tokens: 0,
            },
            crate::synthesis::AdjudicationRunResult {
                cases: Vec::new(),
                input_tokens: 0,
                output_tokens: 0,
            },
        )
    };
    let method_cases = crate::slop_cases::seed_method_cases(&analysis.method_records);
    let method_case_ids = method_cases
        .iter()
        .map(|case| case.case_id.clone())
        .collect::<HashSet<_>>();
    let mut proof_input = method_cases.clone();
    proof_input.extend(adjudication.cases);
    proof_input = crate::slop_cases::deduplicate_cases(proof_input)?;
    let proof_files = merge_proof_files(input.file_records, input.context_file_records);
    let dossier_facts_by_unit = crate::semantic_method_join::compiler_contexts_by_unit_id(
        &analysis.method_records,
        &analysis.dossier_proof_facts,
    );
    let proof = crate::counterfactual::run_counterfactual_proof_with_context(
        &proof_input,
        &proof_files,
        Arc::clone(&client),
        crate::counterfactual::CounterfactualRunContext {
            journal_path: input.journal_path,
            scan_id: input.scan_id,
            budget_usd: input.budget_usd,
            compiler_contexts: Some(&graph_facts.compiler_methods),
            dossier_facts: Some(&dossier_facts_by_unit),
            repository_context: Some(crate::repository_proof::RepositoryProofContext {
                repository_root: input.repository_root,
                test_command: input.proof_test_command,
                differential_command: input.proof_differential_command,
            }),
        },
    )
    .await?;
    let mut verdicts = analysis.verdicts;
    let mut method_records = analysis.method_records;
    let proofed_method_cases = crate::slop_cases::collapse_reciprocal_twin_cases(
        proof
            .cases
            .iter()
            .filter(|case| method_case_ids.contains(&case.case_id))
            .cloned()
            .collect::<Vec<_>>(),
    );
    // Unverified edits remain Advisory (Slop/KindaSlop at P0); only cases
    // actively disproved by verification checks (tier == Unresolved) are
    // demoted out of the recommended findings.
    for case in &proofed_method_cases {
        if case.tier != crate::types::FindingTier::Unresolved {
            continue;
        }
        if let Some(record) = method_records
            .iter_mut()
            .find(|record| record.unit_id == case.case_id)
        {
            record.verdict.tier = crate::types::FindingTier::Unresolved;
            record.verdict.smelly = false;
            record.verdict.reason = format!(
                "Missing evidence: counterfactual edit was disproved by checks: {}",
                case.unresolved_assumptions.join("; ")
            );
            if let Some(verdict) = verdicts.iter_mut().find(|verdict| {
                verdict.file_path == record.file_path
                    && verdict.method_name.as_deref() == Some(record.method_name.as_str())
                    && verdict.start_line == record.start_line
                    && verdict.end_line == record.end_line
            }) {
                verdict.tier = crate::types::FindingTier::Unresolved;
                verdict.smelly = false;
                verdict.reason = record.verdict.reason.clone();
            }
        }
    }
    let subsystem_rollups =
        crate::analyzer::finalize_subsystem_rollups(analysis.subsystem_rollups, &proof.cases);
    let connected_flows_enabled = std::env::var("SNIFF_CONNECTED_FLOWS").as_deref() != Ok("0");
    let current_spent_usd = {
        let rates = crate::pricing::PricingRates::from_env();
        let total_in_so_far = in_tok
            + input.role_input_tokens
            + synthesis.input_tokens
            + adjudication.input_tokens
            + proof.input_tokens;
        let total_out_so_far = out_tok
            + input.role_output_tokens
            + synthesis.output_tokens
            + adjudication.output_tokens
            + proof.output_tokens;
        rates.cost(
            total_in_so_far,
            usage_client.cached_input_tokens(),
            total_out_so_far,
        )
    };
    let budget_allows_flows = input
        .budget_usd
        .is_none_or(|limit| current_spent_usd < limit);
    let (connected_flow_findings, flow_in_tok, flow_out_tok) =
        if connected_flows_enabled && budget_allows_flows {
            let mut signal_methods = HashSet::<(String, usize)>::new();
            for rollup in &subsystem_rollups {
                for m in &rollup.members {
                    signal_methods.insert((m.file_path.to_lowercase(), m.start_line));
                }
            }
            for flag in input.static_flags {
                if flag.start_line > 0 {
                    signal_methods.insert((flag.file_path.to_lowercase(), flag.start_line));
                }
            }
            let flow_context = merge_proof_files(input.file_records, input.context_file_records);
            crate::analyzer::run_connected_flow_audit(
                input.file_records,
                &flow_context,
                input.compiler_method_references,
                &signal_methods,
                Arc::clone(&client),
                crate::analyzer::DEFAULT_MAX_CONNECTED_FLOWS,
            )
            .await?
        } else {
            (Vec::new(), 0, 0)
        };
    let synthesis_cases = proof
        .cases
        .into_iter()
        .filter(|case| !method_case_ids.contains(&case.case_id))
        .collect();
    Ok((
        verdicts,
        method_records,
        proofed_method_cases,
        synthesis_cases,
        subsystem_rollups,
        connected_flow_findings,
        in_tok
            + input.role_input_tokens
            + synthesis.input_tokens
            + adjudication.input_tokens
            + proof.input_tokens
            + flow_in_tok,
        out_tok
            + input.role_output_tokens
            + synthesis.output_tokens
            + adjudication.output_tokens
            + proof.output_tokens
            + flow_out_tok,
        usage_client.cached_input_tokens(),
        flow_in_tok,
        flow_out_tok,
    ))
}

pub(super) struct ReviewArtifacts {
    pub(super) static_flags: Vec<StaticFlag>,
    pub(super) verdicts: Vec<LLMVerdict>,
    pub(super) method_records: Vec<MethodReviewRecord>,
    pub(super) method_cases: Vec<SlopCase>,
    pub(super) synthesis_cases: Vec<SlopCase>,
    pub(super) subsystem_rollups: Vec<SubsystemRollup>,
    pub(super) connected_flow_findings: Vec<ConnectedFlowFinding>,
    pub(super) in_tok: usize,
    pub(super) out_tok: usize,
    pub(super) cached_in_tok: usize,
    pub(super) ai_expected_reviews: usize,
    pub(super) method_reviews_expected: usize,
    pub(super) estimated_cost_usd: f64,
    pub(super) pricing_snapshots: Vec<crate::pricing::PricingRates>,
    pub(super) pricing_provenance_complete: bool,
    pub(super) context_file_records: Vec<FileRecord>,
}

fn ensure_ai_path(
    ai_expected_reviews: usize,
    llm_client_present: bool,
    path: &str,
    config: &ResolvedConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    if ai_expected_reviews > 0 && config.model.trim().is_empty() {
        return Err(IoError::new(
            ErrorKind::InvalidInput,
            "AI model is missing; set SNIFF_MODEL or model in sniff.config.toml before running Sniff.",
        )
        .into());
    }

    if ai_expected_reviews > 0 && !llm_client_present {
        return Err(IoError::new(
            ErrorKind::InvalidInput,
            format!(
                "AI config is missing for {path}; set SNIFF_API_KEY and SNIFF_ENDPOINT before running Sniff."
            ),
        )
        .into());
    }

    Ok(())
}

fn annotate_llm_preflight_error(path: &str, err: &str) -> String {
    let detail = err.strip_prefix("LLM preflight failed: ").unwrap_or(err);
    let message = format!("{path}: LLM preflight failed: {detail}");
    if err.contains("HTTP 402") || err.to_lowercase().contains("insufficient balance") {
        format!(
            "{message} (check the SNIFF_API_KEY balance or point SNIFF_ENDPOINT at a funded provider)"
        )
    } else {
        message
    }
}

pub(super) async fn preflight_llm_endpoint(
    path: &str,
    ai_expected_reviews: usize,
    llm_client: Option<&Arc<LLMClient>>,
) -> Result<(), Box<dyn std::error::Error>> {
    if ai_expected_reviews == 0 {
        return Ok(());
    }

    let Some(client) = llm_client else {
        return Err(IoError::other(format!(
            "{path}: LLM client unavailable for required reviews"
        ))
        .into());
    };

    eprintln!("Preflighting LLM endpoint...");
    let timeout = preflight_timeout();
    match tokio::time::timeout(timeout, client.probe()).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            return Err(IoError::other(annotate_llm_preflight_error(path, &err)).into());
        }
        Err(_) => {
            return Err(IoError::other(format!(
                "{path}: LLM preflight timed out after {}s",
                timeout.as_secs()
            ))
            .into());
        }
    }

    Ok(())
}

fn preflight_timeout() -> Duration {
    std::env::var("SNIFF_LLM_PREFLIGHT_TIMEOUT_SECS")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
        .map(Duration::from_secs)
        .unwrap_or_else(|| Duration::from_secs(120))
}

pub(super) async fn prepare_review_artifacts(
    path: &str,
    config: &ResolvedConfig,
    file_records: &mut [FileRecord],
    execution: ReviewExecutionContext<'_>,
) -> Result<ReviewArtifacts, Box<dyn std::error::Error>> {
    let ai_expected_reviews_before_roles =
        super::stats::expected_ai_reviews_after_role_resolution(file_records);
    let llm_client = if ai_expected_reviews_before_roles > 0 {
        build_llm_client(config).map_err(IoError::other)?
    } else {
        None
    };
    ensure_ai_path(
        ai_expected_reviews_before_roles,
        llm_client.is_some(),
        path,
        config,
    )?;
    let production_paths = file_records
        .iter()
        .map(|file| file.file_path.clone())
        .collect::<HashSet<_>>();
    let (context_root, mut evidence_records) =
        super::io::scan_context_files_with_cache(path, config, Some(execution.semantic_cache))
            .await
            .map_err(IoError::other)?;
    let mut seen_evidence_paths = evidence_records
        .iter()
        .map(|file| file.file_path.clone())
        .collect::<HashSet<_>>();
    for file in execution.extra_context_files {
        if !production_paths.contains(&file.file_path)
            && seen_evidence_paths.insert(file.file_path.clone())
        {
            evidence_records.push(file.clone());
        }
    }
    evidence_records.retain(|file| !production_paths.contains(&file.file_path));
    // Reviewed target files fail closed if likely credentials are present.
    crate::source_privacy::reject_likely_secrets(file_records).map_err(IoError::other)?;
    // Unreviewed background context/test/example files that contain likely
    // credentials are withheld from LLM context rather than aborting a scoped scan.
    let before_evidence = evidence_records.len();
    evidence_records
        .retain(|file| crate::source_privacy::first_likely_secret(&file.source).is_none());
    let withheld_evidence = before_evidence.saturating_sub(evidence_records.len());
    if withheld_evidence > 0 {
        eprintln!(
            "Withheld {withheld_evidence} unreviewed context/test file(s) with credential-like literals from LLM context."
        );
    }
    let mut context_file_records = file_records.to_vec();
    context_file_records.extend(evidence_records.iter().cloned());
    let scan_id = llm_client.as_ref().map(|client| {
        crate::review_journal::scan_id(&context_file_records, &client.review_context_key())
    });
    if let (Some(journal_path), Some(scan_id), Some(client)) = (
        execution.journal_path,
        scan_id.as_deref(),
        llm_client.as_ref(),
    ) {
        crate::review_journal::initialize_method_stage(
            journal_path,
            scan_id,
            &client.review_context_key(),
            super::stats::expected_method_reviews(file_records),
        )
        .map_err(IoError::other)?;
    }

    let llm_client_for_roles = llm_client.as_ref().map(Arc::clone);
    let (role_in_tok, role_out_tok, llm_client) = resolve_roles(
        file_records,
        llm_client_for_roles,
        execution.journal_path,
        scan_id.as_deref(),
        execution.budget_usd,
    )
    .await
    .map_err(IoError::other)?;

    let ai_expected_reviews = super::stats::expected_ai_reviews_after_role_resolution(file_records);

    let (static_flags, graph) = super::graph::build_static_flags(
        file_records,
        &evidence_records,
        &context_root.to_string_lossy(),
        config,
        Some(execution.semantic_cache),
    )
    .map_err(IoError::other)?;
    let review_result = run_llm_checks(LlmCheckInput {
        file_records,
        context_file_records: &context_file_records,
        static_flags: &static_flags,
        graph: &graph,
        bar_style: execution.bar_style.clone(),
        llm_client,
        role_input_tokens: role_in_tok,
        role_output_tokens: role_out_tok,
        journal_path: execution.journal_path,
        scan_id: scan_id.as_deref(),
        budget_usd: execution.budget_usd,
        compiler_method_contexts: execution.compiler_method_contexts,
        compiler_returned_callables: execution.compiler_returned_callables,
        compiler_method_references: execution.compiler_method_references,
        repository_root: execution.repository_root,
        proof_test_command: execution.proof_test_command,
        proof_differential_command: execution.proof_differential_command,
    })
    .await
    .map_err(IoError::other);

    let (
        verdicts,
        method_records,
        method_cases,
        synthesis_cases,
        subsystem_rollups,
        connected_flow_findings,
        fallback_in_tok,
        fallback_out_tok,
        fallback_cached_in_tok,
        flow_in_tok,
        flow_out_tok,
    ) = review_result?;
    let journal_usage = execution
        .journal_path
        .map(crate::review_journal::summarize)
        .transpose()
        .map_err(IoError::other)?
        .filter(|summary| summary.scan_id.as_deref() == scan_id.as_deref());
    let fallback_rates = crate::pricing::PricingRates::from_env();
    let fallback_cost =
        fallback_rates.cost(fallback_in_tok, fallback_cached_in_tok, fallback_out_tok);
    let flow_cost = fallback_rates.cost(flow_in_tok, 0, flow_out_tok);
    let (
        in_tok,
        out_tok,
        cached_in_tok,
        estimated_cost_usd,
        pricing_snapshots,
        pricing_provenance_complete,
    ) = journal_usage.map_or(
        (
            fallback_in_tok,
            fallback_out_tok,
            fallback_cached_in_tok,
            fallback_cost,
            vec![fallback_rates],
            true,
        ),
        |summary| {
            (
                summary.input_tokens + flow_in_tok,
                summary.output_tokens + flow_out_tok,
                summary.cached_input_tokens,
                summary.estimated_cost_usd + flow_cost,
                summary.pricing_snapshots,
                summary.pricing_provenance_complete,
            )
        },
    );

    Ok(ReviewArtifacts {
        static_flags,
        verdicts,
        method_records,
        method_cases,
        synthesis_cases,
        subsystem_rollups,
        connected_flow_findings,
        in_tok,
        out_tok,
        cached_in_tok,
        ai_expected_reviews,
        method_reviews_expected: super::stats::expected_method_reviews(file_records),
        estimated_cost_usd,
        pricing_snapshots,
        pricing_provenance_complete,
        context_file_records,
    })
}

fn merge_proof_files(target_files: &[FileRecord], context_files: &[FileRecord]) -> Vec<FileRecord> {
    let target_by_lower_path = target_files
        .iter()
        .map(|file| (file.file_path.to_lowercase(), file))
        .collect::<std::collections::HashMap<_, _>>();
    let mut seen = HashSet::with_capacity(context_files.len() + target_files.len());
    let mut merged = Vec::with_capacity(context_files.len() + target_files.len());
    for file in context_files {
        let key = file.file_path.to_lowercase();
        seen.insert(key.clone());
        merged.push(
            target_by_lower_path
                .get(&key)
                .copied()
                .unwrap_or(file)
                .clone(),
        );
    }
    for file in target_files {
        if seen.insert(file.file_path.to_lowercase()) {
            merged.push(file.clone());
        }
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::{annotate_llm_preflight_error, compact_progress_label, merge_proof_files};
    use crate::types::{FileRecord, MethodRecord, Reference};

    #[test]
    fn merge_proof_files_preserves_target_references_and_retains_caller_context_files() {
        let target_with_refs = FileRecord {
            file_path: "src/commands.py".to_string(),
            source: "def helper():\n    return 1\n".to_string(),
            language: "python".to_string(),
            methods: vec![MethodRecord {
                name: "helper".to_string(),
                file_path: "src/commands.py".to_string(),
                source: "def helper():\n    return 1".to_string(),
                loc: 2,
                param_count: 0,
                start_line: 1,
                end_line: 2,
                is_exported: false,
                language: "python".to_string(),
                nesting_depth: 0,
                references: vec![Reference {
                    file_path: "src/runtime.py".to_string(),
                    line: 2,
                    snippet: "return helper()".to_string(),
                }],
                real_ref_count: 1,
            }],
        };
        let mut stale_context_copy = target_with_refs.clone();
        stale_context_copy.methods[0].references.clear();
        stale_context_copy.methods[0].real_ref_count = 0;
        let caller_file = FileRecord {
            file_path: "src/runtime.py".to_string(),
            source: "def dispatch():\n    return helper()\n".to_string(),
            language: "python".to_string(),
            methods: vec![],
        };

        let merged = merge_proof_files(&[target_with_refs], &[stale_context_copy, caller_file]);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].methods[0].references.len(), 1);
        assert_eq!(
            merged[0].methods[0].references[0].file_path,
            "src/runtime.py"
        );
        assert_eq!(merged[1].file_path, "src/runtime.py");
    }

    #[test]
    fn preflight_error_has_one_context_prefix() {
        let message = annotate_llm_preflight_error(
            "repo",
            "LLM preflight failed: LLM provider balance is insufficient: HTTP 402",
        );

        assert_eq!(message.matches("LLM preflight failed").count(), 1);
        assert!(message.contains("repo: LLM preflight failed:"));
        assert!(message.contains("HTTP 402"));
    }

    #[test]
    fn progress_labels_are_bounded_to_one_terminal_line() {
        let label = compact_progress_label(
            "method C:\\Users\\User\\Bumpkin\\src\\bumpkin\\analysis\\very_long_module.py::review_release_analysis",
        );

        assert_eq!(label.chars().count(), 76);
        assert!(label.starts_with("..."));
        assert!(label.ends_with("review_release_analysis"));
    }
}
