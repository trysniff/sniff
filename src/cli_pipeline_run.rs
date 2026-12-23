use super::{env, io, llm, stats};
use crate::report_types::RunReport;
use indicatif::ProgressStyle;
use std::collections::HashSet;
use std::hash::{Hash, Hasher};
use std::io::{Error as IoError, ErrorKind};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReviewScope {
    pub diff: Option<String>,
    pub only: Vec<String>,
}

impl ReviewScope {
    pub fn is_scoped(&self) -> bool {
        self.diff.is_some() || !self.only.is_empty()
    }
}

fn build_progress_style() -> Result<ProgressStyle, String> {
    ProgressStyle::default_bar()
        .template("[{bar:18.cyan/dim}] {pos}/{len} {percent}%")
        .map_err(|err| err.to_string())
        .map(|style| style.progress_chars("=>-"))
}

fn exit_code_for_run(has_issues: bool, ai_failed_reviews: usize) -> i32 {
    if has_issues || ai_failed_reviews > 0 {
        1
    } else {
        0
    }
}

pub(super) fn source_inventory_summary(file_records: &[crate::types::FileRecord]) -> String {
    let methods = file_records
        .iter()
        .map(|file| file.methods.len())
        .sum::<usize>();
    format!(
        "Found {} supported files, {} methods.",
        file_records.len(),
        methods
    )
}

pub(super) fn report_path_for_target(target_path: &std::path::Path) -> std::path::PathBuf {
    let current_dir = std::env::current_dir()
        .ok()
        .map(|path| strip_windows_verbatim_prefix(std::fs::canonicalize(&path).unwrap_or(path)));
    let resolved_target = strip_windows_verbatim_prefix(
        std::fs::canonicalize(target_path).unwrap_or_else(|_| target_path.to_path_buf()),
    );

    if let Some(current_dir) = current_dir
        && resolved_target.starts_with(&current_dir)
    {
        return current_dir.join("sniff-report.md");
    }

    let target_root = if resolved_target.is_dir() {
        resolved_target
    } else {
        resolved_target
            .parent()
            .map(std::path::Path::to_path_buf)
            .unwrap_or_else(|| std::path::PathBuf::from("."))
    };

    if [".git", "Cargo.toml", "pyproject.toml", "package.json"]
        .iter()
        .any(|marker| target_root.join(marker).exists())
    {
        return target_root.join("sniff-report.md");
    }

    let mut candidate = target_root.clone();

    loop {
        if candidate.join(".git").exists() {
            return candidate.join("sniff-report.md");
        }

        let Some(parent) = candidate.parent() else {
            return target_root.join("sniff-report.md");
        };
        if parent == candidate {
            return target_root.join("sniff-report.md");
        }
        candidate = parent.to_path_buf();
    }
}

pub(super) fn journal_path_for_target(
    target_path: &std::path::Path,
    report_path: &std::path::Path,
) -> std::path::PathBuf {
    if target_path.is_dir() {
        return report_path.with_file_name(".sniff-journal.jsonl");
    }

    let resolved_target = std::fs::canonicalize(target_path)
        .unwrap_or_else(|_| target_path.to_path_buf())
        .to_string_lossy()
        .to_string();
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    resolved_target.hash(&mut hasher);
    report_path.with_file_name(format!(".sniff-journal-{:016x}.jsonl", hasher.finish()))
}

pub(super) fn journal_path_for_scope(
    target_path: &Path,
    report_path: &Path,
    scope: &ReviewScope,
    review_files: &[crate::types::FileRecord],
) -> PathBuf {
    if !scope.is_scoped() {
        return journal_path_for_target(target_path, report_path);
    }
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    scope.diff.hash(&mut hasher);
    let mut sorted_only = scope.only.clone();
    sorted_only.sort();
    sorted_only.hash(&mut hasher);
    let mut sorted_files = review_files
        .iter()
        .map(|file| file.file_path.as_str())
        .collect::<Vec<_>>();
    sorted_files.sort_unstable();
    sorted_files.hash(&mut hasher);
    report_path.with_file_name(format!(
        ".sniff-journal-scope-{:016x}.jsonl",
        hasher.finish()
    ))
}

fn normalized_repo_relative_path(repository_root: &Path, path: &Path) -> String {
    let canonical_root = strip_windows_verbatim_prefix(
        std::fs::canonicalize(repository_root).unwrap_or_else(|_| repository_root.to_path_buf()),
    );
    let resolved = if path.is_absolute() {
        strip_windows_verbatim_prefix(
            std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()),
        )
    } else {
        let joined = canonical_root.join(path);
        strip_windows_verbatim_prefix(std::fs::canonicalize(&joined).unwrap_or(joined))
    };
    let relative = resolved
        .strip_prefix(&canonical_root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
    relative
        .trim_start_matches("./")
        .trim_end_matches('/')
        .to_string()
}

fn git_changed_files(repository_root: &Path, base_rev: &str) -> Result<HashSet<String>, String> {
    let verify = std::process::Command::new("git")
        .arg("-C")
        .arg(repository_root)
        .args(["rev-parse", "--verify", "--quiet", base_rev])
        .output()
        .map_err(|err| format!("failed to run git for --diff {base_rev}: {err}"))?;
    if !verify.status.success() {
        return Err(format!(
            "invalid git revision `{base_rev}` for --diff in {}",
            repository_root.display()
        ));
    }

    let diff = std::process::Command::new("git")
        .arg("-C")
        .arg(repository_root)
        .args(["diff", "--name-only", "--diff-filter=ACMRT", base_rev])
        .output()
        .map_err(|err| format!("failed to run git diff against `{base_rev}`: {err}"))?;
    if !diff.status.success() {
        return Err(format!(
            "git diff against `{base_rev}` failed: {}",
            String::from_utf8_lossy(&diff.stderr).trim()
        ));
    }
    let mut changed = String::from_utf8_lossy(&diff.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| line.replace('\\', "/").trim_start_matches("./").to_string())
        .collect::<HashSet<_>>();

    if let Ok(untracked) = std::process::Command::new("git")
        .arg("-C")
        .arg(repository_root)
        .args(["ls-files", "--others", "--exclude-standard"])
        .output()
        && untracked.status.success()
    {
        for line in String::from_utf8_lossy(&untracked.stdout)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
        {
            changed.insert(line.replace('\\', "/").trim_start_matches("./").to_string());
        }
    }
    Ok(changed)
}

pub(super) fn filter_files_for_scope(
    repository_root: &Path,
    all_files: &[crate::types::FileRecord],
    scope: &ReviewScope,
) -> Result<Vec<crate::types::FileRecord>, String> {
    if !scope.is_scoped() {
        return Ok(all_files.to_vec());
    }

    let diff_paths = scope
        .diff
        .as_deref()
        .map(|rev| git_changed_files(repository_root, rev))
        .transpose()?;
    let only_prefixes = scope
        .only
        .iter()
        .map(|raw| normalized_repo_relative_path(repository_root, Path::new(raw)))
        .collect::<Vec<_>>();

    let mut selected = Vec::new();
    for file in all_files {
        let rel = normalized_repo_relative_path(repository_root, Path::new(&file.file_path));
        if let Some(changed) = diff_paths.as_ref()
            && !changed.contains(&rel)
            && !changed.iter().any(|item| item.eq_ignore_ascii_case(&rel))
        {
            continue;
        }
        if !only_prefixes.is_empty()
            && !only_prefixes.iter().any(|prefix| {
                prefix.is_empty()
                    || rel == *prefix
                    || rel.starts_with(&format!("{prefix}/"))
                    || (cfg!(windows)
                        && (rel.eq_ignore_ascii_case(prefix)
                            || rel
                                .to_ascii_lowercase()
                                .starts_with(&format!("{}/", prefix.to_ascii_lowercase()))))
            })
        {
            continue;
        }
        selected.push(file.clone());
    }
    Ok(selected)
}

fn format_journal_status(
    journal_path: &std::path::Path,
    summary: &crate::analyzer::JournalSummary,
) -> String {
    let remaining = summary
        .expected_units
        .saturating_sub(summary.completed_units);
    let progress = if summary.expected_units == 0 {
        "unknown".to_string()
    } else {
        format!(
            "{:.1}%",
            summary.completed_units as f64 * 100.0 / summary.expected_units as f64
        )
    };
    let adjudication = if summary.expected_adjudication_units == 0 {
        String::new()
    } else {
        format!(
            "\nAdjudication: {}/{} completed ({} retryable)",
            summary.completed_adjudication_units,
            summary.expected_adjudication_units,
            summary.retryable_adjudication_units
        )
    };
    let proof = if summary.expected_proof_units == 0 {
        String::new()
    } else {
        format!(
            "\nProof: {}/{} completed ({} retryable)",
            summary.completed_proof_units,
            summary.expected_proof_units,
            summary.retryable_proof_units
        )
    };
    format!(
        "Journal: {}\nProgress: {}/{} completed ({progress})\nRemaining: {remaining} ({} retryable)\nRole metadata: {}/{} completed ({} retryable){adjudication}{proof}\nFindings so far: {} slop, {} kinda slop, {} unresolved\nUsage so far: {} input, {} cached input, {} output tokens; ${:.4} estimated\nProvider: {} / {}",
        journal_path.display(),
        summary.completed_units,
        summary.expected_units,
        summary.retryable_units,
        summary.completed_role_units,
        summary.expected_role_units,
        summary.retryable_role_units,
        summary.slop,
        summary.kinda_slop,
        summary.unresolved,
        summary.input_tokens,
        summary.cached_input_tokens,
        summary.output_tokens,
        summary.estimated_cost_usd,
        summary.provider.as_deref().unwrap_or("unknown"),
        summary.model.as_deref().unwrap_or("unknown"),
    )
}

pub async fn status(path: &str) -> Result<i32, Box<dyn std::error::Error>> {
    let target_path = std::path::Path::new(path);
    let report_path = report_path_for_target(target_path);
    let journal_path = journal_path_for_target(target_path, &report_path);
    let summary = crate::analyzer::summarize_journal(&journal_path).map_err(IoError::other)?;
    if summary.scan_id.is_none() {
        eprintln!("No Sniff journal found for {}.", target_path.display());
        return Ok(0);
    }

    eprintln!("{}", format_journal_status(&journal_path, &summary));
    Ok(0)
}

pub(super) fn report_path_for_format(
    target_path: &std::path::Path,
    format: crate::reporter::ReportFormat,
) -> std::path::PathBuf {
    let md_path = report_path_for_target(target_path);
    match format {
        crate::reporter::ReportFormat::Md => md_path,
        crate::reporter::ReportFormat::Json => md_path.with_extension("json"),
    }
}

pub async fn resume(
    path: &str,
    skip_dotenv: bool,
    assume_yes: bool,
    budget_usd: Option<f64>,
    format: crate::reporter::ReportFormat,
) -> Result<i32, Box<dyn std::error::Error>> {
    let target_path = std::path::Path::new(path);
    let report_path = report_path_for_target(target_path);
    let journal_path = journal_path_for_target(target_path, &report_path);
    if !journal_path.exists() {
        return Err(IoError::new(
            ErrorKind::NotFound,
            format!(
                "No Sniff journal exists for {}. Start a scan with `sniff {}` first.",
                target_path.display(),
                path
            ),
        )
        .into());
    }

    run(
        path,
        skip_dotenv,
        assume_yes,
        budget_usd,
        &ReviewScope::default(),
        format,
    )
    .await
}

fn strip_windows_verbatim_prefix(path: std::path::PathBuf) -> std::path::PathBuf {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return std::path::PathBuf::from(format!(r"\\{}", rest));
    }
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        return std::path::PathBuf::from(rest);
    }
    path
}

async fn scan_target(
    path: &str,
    config: &crate::config::ResolvedConfig,
    semantic_cache: &crate::semantic_cache::SemanticIndexCache,
) -> Result<Vec<crate::types::FileRecord>, String> {
    io::scan_files_with_cache(path, config, Some(semantic_cache)).await
}

async fn build_run_report(
    path: &str,
    config: &crate::config::ResolvedConfig,
    file_records: &mut [crate::types::FileRecord],
    execution: llm::ReviewExecutionContext<'_>,
) -> Result<(RunReport, bool, Vec<crate::types::FileRecord>), Box<dyn std::error::Error>> {
    let compiler_methods_expected = file_records.iter().map(|file| file.methods.len()).sum();
    let compiler_methods_covered = file_records
        .iter()
        .flat_map(|file| &file.methods)
        .filter(|method| {
            let key = crate::semantic_method_join::method_context_key(
                &method.file_path,
                &method.name,
                method.start_line,
            );
            execution.compiler_method_contexts.contains_key(&key)
        })
        .count();
    let review = llm::prepare_review_artifacts(path, config, file_records, execution).await?;

    let mut stats = stats::generate_stats(stats::StatsInput {
        file_records,
        static_flags: &review.static_flags,
        verdicts: &review.verdicts,
        in_tok: review.in_tok,
        out_tok: review.out_tok,
        cached_in_tok: review.cached_in_tok,
        ai_expected_reviews: review.ai_expected_reviews,
        method_reviews_expected: review.method_reviews_expected,
        estimated_cost_usd: review.estimated_cost_usd,
        pricing_snapshots: review.pricing_snapshots,
        pricing_provenance_complete: review.pricing_provenance_complete,
    });
    stats.compiler_methods_expected = compiler_methods_expected;
    stats.compiler_methods_covered = compiler_methods_covered;

    if stats.ai_failed_reviews > 0 {
        return Err(IoError::other(format!(
            "AI review incomplete: {} of {} expected reviews did not complete for {path}. Sniff will not write the report.",
            stats.ai_failed_reviews, stats.ai_expected_reviews
        ))
        .into());
    }

    let context_file_records = review.context_file_records;
    let (report, has_issues) = stats::build_run_report_from_parts(
        file_records,
        review.static_flags,
        review.verdicts,
        review.method_records,
        review.method_cases,
        review.synthesis_cases,
        review.subsystem_rollups,
        review.connected_flow_findings,
        stats,
    );
    Ok((report, has_issues, context_file_records))
}

pub async fn run(
    path: &str,
    skip_dotenv: bool,
    assume_yes: bool,
    budget_usd: Option<f64>,
    scope: &ReviewScope,
    format: crate::reporter::ReportFormat,
) -> Result<i32, Box<dyn std::error::Error>> {
    let target_path = std::path::Path::new(path);
    let report_path = report_path_for_target(target_path);
    let output_report_path = report_path_for_format(target_path, format);
    env::load_working_dir_env(skip_dotenv).map_err(IoError::other)?;
    env::load_target_env(target_path, skip_dotenv).map_err(IoError::other)?;
    let config = crate::config_loader::resolve_config(target_path)
        .map_err(|err| IoError::new(ErrorKind::InvalidInput, err))?;
    let repository_root = io::repository_root_for_target(target_path);
    let _scan_lock = crate::scan_lock::RepositoryScanLock::acquire(&repository_root, &report_path)
        .map_err(IoError::other)?;
    let semantic_cache =
        crate::semantic_cache::SemanticIndexCache::for_repository(&repository_root)
            .map_err(IoError::other)?;
    crate::roles::clear_file_role_cache();

    eprintln!("Scanning source files...");
    let all_file_records = scan_target(path, &config, &semantic_cache)
        .await
        .map_err(|err| IoError::other(format!("file scan failed: {err}")))?;

    if all_file_records.is_empty() {
        return Err(IoError::new(
            ErrorKind::InvalidInput,
            "No supported source files found. Sniff currently handles Rust, Python, JavaScript/TypeScript, Go, and Kotlin.",
        )
        .into());
    }
    let mut file_records = filter_files_for_scope(&repository_root, &all_file_records, scope)
        .map_err(|err| IoError::new(ErrorKind::InvalidInput, err))?;
    if scope.is_scoped() {
        let total_methods: usize = all_file_records.iter().map(|f| f.methods.len()).sum();
        let scoped_methods: usize = file_records.iter().map(|f| f.methods.len()).sum();
        eprintln!(
            "Scoped review: reviewing {} of {} files ({} of {} methods) with full-repository indexing.",
            file_records.len(),
            all_file_records.len(),
            scoped_methods,
            total_methods
        );
        if file_records.is_empty() {
            eprintln!(
                "No supported files matched the requested --diff / --only scope. Skipping LLM review."
            );
            if format == crate::reporter::ReportFormat::Json {
                let empty_report = RunReport {
                    static_flags: Vec::new(),
                    file_verdicts: Vec::new(),
                    llm_verdicts: Vec::new(),
                    method_review_records: Vec::new(),
                    slop_cases: Vec::new(),
                    subsystem_rollups: Vec::new(),
                    connected_flow_findings: Vec::new(),
                    stats: crate::report_types::RunStats::default(),
                };
                let out_text = output_report_path.to_string_lossy().to_string();
                crate::reporter::render_report_with_format(
                    &empty_report,
                    &config,
                    false,
                    Some(&out_text),
                    format,
                )
                .map_err(IoError::other)?;
            }
            return Ok(0);
        }
    } else {
        eprintln!("{}", source_inventory_summary(&file_records));
    }
    let journal_path = journal_path_for_scope(target_path, &report_path, scope, &file_records);
    let estimate = super::preflight::ScanEstimate::from_files(&file_records);
    super::preflight::print_scan_cost_summary(&estimate);
    super::preflight::confirm_expensive_scan(&estimate, assume_yes)?;
    if budget_usd == Some(0.0) {
        let context_client =
            crate::llm::LLMClient::try_new(config.clone(), None).map_err(IoError::other)?;
        let review_context = context_client.review_context_key();
        let scan_id = crate::review_journal::scan_id(&file_records, &review_context);
        crate::review_journal::initialize_method_stage(
            &journal_path,
            &scan_id,
            &review_context,
            estimate.methods,
        )
        .map_err(IoError::other)?;
        let message = crate::review_journal::budget_pause(0.0, 0.0);
        eprintln!("{message}");
        return Ok(3);
    }
    eprintln!("Building compiler semantic index...");
    let context_files_for_scope: Vec<crate::types::FileRecord> = if scope.is_scoped() {
        filter_context_files_to_scoped_language_families(&all_file_records, &file_records)
    } else {
        all_file_records.clone()
    };
    let (compiler_method_evidence, compiler_cache_disposition) =
        super::preflight::build_compiler_method_contexts(
            &repository_root,
            &context_files_for_scope,
            &semantic_cache,
        )
        .await
        .map_err(|err| IoError::other(format!("compiler semantic indexing failed: {err}")))?;
    let proof_commands =
        crate::config_loader::resolve_proof_commands(target_path).map_err(IoError::other)?;
    if compiler_cache_disposition == crate::semantic_cache::CacheDisposition::Hit {
        eprintln!(
            "Reused cached compiler semantic index for {} methods.",
            compiler_method_evidence.contexts.len()
        );
    } else {
        eprintln!(
            "Compiler semantic context ready for {} methods.",
            compiler_method_evidence.contexts.len()
        );
    }
    if journal_path.exists() {
        eprintln!("Resuming completed reviews from {}", journal_path.display());
    }
    if !config.llm.endpoint.trim().is_empty() {
        eprintln!("Using LLM endpoint: {}", config.llm.endpoint.trim());
    }
    eprintln!("Preparing report...");
    let bar_style = build_progress_style()
        .map_err(|err| IoError::other(format!("failed to build progress style: {}", err)))?;
    let report_result = build_run_report(
        path,
        &config,
        &mut file_records,
        llm::ReviewExecutionContext {
            bar_style: &bar_style,
            journal_path: Some(&journal_path),
            semantic_cache: &semantic_cache,
            budget_usd,
            compiler_method_contexts: &compiler_method_evidence.contexts,
            compiler_returned_callables: &compiler_method_evidence.returned_callables,
            compiler_method_references: &compiler_method_evidence.references,
            repository_root: &repository_root,
            extra_context_files: &context_files_for_scope,
            proof_test_command: proof_commands.test_command.as_deref(),
            proof_differential_command: proof_commands.differential_command.as_deref(),
        },
    )
    .await;
    let (run_report, has_issues, context_file_records) = match report_result {
        Ok(report) => report,
        Err(error) if crate::review_journal::is_budget_pause(&error.to_string()) => {
            eprintln!("{error}");
            return Ok(3);
        }
        Err(error) => return Err(error),
    };

    let completed_run = if run_report.stats.method_reviews_expected > 0 {
        let journal_summary =
            crate::analyzer::summarize_journal(&journal_path).map_err(IoError::other)?;
        crate::completed_run::build_final_completed_run(
            &run_report,
            &journal_summary,
            &context_file_records,
            &repository_root,
        )
        .map_err(IoError::other)?
    } else {
        None
    };
    let completed_write = completed_run
        .as_ref()
        .map(|artifact| crate::completed_run::write_completed_run(artifact, &report_path))
        .transpose()
        .map_err(IoError::other)?;
    let report_path_text = output_report_path.to_string_lossy().to_string();
    if let Err(error) = crate::reporter::render_report_with_format(
        &run_report,
        &config,
        has_issues,
        Some(&report_path_text),
        format,
    ) {
        if let Some((artifact_path, true)) = completed_write.as_ref() {
            let _ = std::fs::remove_file(artifact_path);
        }
        return Err(IoError::other(error).into());
    }

    Ok(exit_code_for_run(
        has_issues,
        run_report.stats.ai_failed_reviews,
    ))
}

fn indexer_language_family(language: &str) -> &'static str {
    match language.to_ascii_lowercase().as_str() {
        "javascript" | "typescript" => "js_ts",
        "python" => "python",
        "rust" => "rust",
        "go" => "go",
        "kotlin" => "kotlin",
        _ => "other",
    }
}

fn filter_context_files_to_scoped_language_families(
    all_files: &[crate::types::FileRecord],
    scoped_files: &[crate::types::FileRecord],
) -> Vec<crate::types::FileRecord> {
    let families: std::collections::HashSet<&'static str> = scoped_files
        .iter()
        .map(|file| indexer_language_family(&file.language))
        .collect();
    all_files
        .iter()
        .filter(|file| families.contains(indexer_language_family(&file.language)))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{
        format_journal_status, journal_path_for_target, report_path_for_target,
        source_inventory_summary, strip_windows_verbatim_prefix,
    };
    use crate::types::{FileRecord, MethodRecord};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn external_nested_target_writes_report_at_repository_root() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("sniff-report-root-{nonce}"));
        let nested = root.join("src");
        fs::create_dir_all(&nested).unwrap();
        fs::create_dir_all(root.join(".git")).unwrap();

        let report_path = report_path_for_target(&nested);
        let expected_root = strip_windows_verbatim_prefix(fs::canonicalize(&root).unwrap());

        assert_eq!(report_path, expected_root.join("sniff-report.md"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn file_checkpoint_is_isolated_from_directory_checkpoint() {
        let root = std::env::temp_dir().join("sniff-checkpoint-scope-test");
        fs::create_dir_all(&root).unwrap();
        let target = root.join("module.py");
        fs::write(&target, "def run():\n    return 1\n").unwrap();
        let report = root.join("sniff-report.md");

        let path = journal_path_for_target(&target, &report);
        assert_ne!(path, root.join(".sniff-journal.jsonl"));
        assert!(
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(
                    |name| name.starts_with(".sniff-journal-") && name.ends_with(".jsonl")
                )
        );

        fs::remove_dir_all(root).ok();
    }

    #[test]
    fn source_inventory_reports_files_and_methods_before_review() {
        let method = |name: &str| MethodRecord {
            name: name.to_string(),
            file_path: "sample.ts".to_string(),
            source: format!("function {name}() {{}}"),
            loc: 1,
            param_count: 0,
            start_line: 1,
            end_line: 1,
            is_exported: false,
            language: "typescript".to_string(),
            nesting_depth: 0,
            references: vec![],
            real_ref_count: 0,
        };
        let files = vec![
            FileRecord {
                file_path: "one.ts".to_string(),
                source: String::new(),
                language: "typescript".to_string(),
                methods: vec![method("one"), method("two")],
            },
            FileRecord {
                file_path: "two.ts".to_string(),
                source: String::new(),
                language: "typescript".to_string(),
                methods: vec![method("three")],
            },
        ];

        assert_eq!(
            source_inventory_summary(&files),
            "Found 2 supported files, 3 methods."
        );
    }

    #[test]
    fn journal_status_is_compact_and_reports_remaining_work() {
        let summary = crate::analyzer::JournalSummary {
            scan_id: Some("scan".to_string()),
            execution_commitment_sha256: Some("a".repeat(64)),
            expected_units: 10,
            completed_units: 4,
            retryable_units: 1,
            expected_role_units: 0,
            completed_role_units: 0,
            retryable_role_units: 0,
            expected_synthesis_units: 0,
            completed_synthesis_units: 0,
            retryable_synthesis_units: 0,
            expected_adjudication_units: 0,
            completed_adjudication_units: 0,
            retryable_adjudication_units: 0,
            expected_proof_units: 0,
            completed_proof_units: 0,
            retryable_proof_units: 0,
            slop: 1,
            kinda_slop: 2,
            unresolved: 0,
            input_tokens: 100,
            cached_input_tokens: 60,
            output_tokens: 20,
            estimated_cost_usd: 0.0123,
            pricing_snapshots: Vec::new(),
            pricing_provenance_complete: false,
            reused_units: 0,
            prompt_contract_version: Some("test-contract".to_string()),
            endpoint: Some("https://example.invalid/v1".to_string()),
            semantic_index_hashes: Vec::new(),
            provider: Some("openai-compatible".to_string()),
            model: Some("test-model".to_string()),
        };

        let rendered = format_journal_status(std::path::Path::new("journal.jsonl"), &summary);

        assert!(rendered.contains("Progress: 4/10 completed (40.0%)"));
        assert!(rendered.contains("Remaining: 6 (1 retryable)"));
        assert!(rendered.contains("Usage so far: 100 input, 60 cached input, 20 output tokens"));
        assert_eq!(rendered.lines().count(), 7);
    }

    #[test]
    fn scope_filter_selects_only_matching_files_and_directories() {
        let root = std::env::temp_dir().join(format!(
            "sniff-scope-only-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src/core")).unwrap();
        fs::create_dir_all(root.join("src/ui")).unwrap();
        let a = root.join("src/core/a.ts");
        let b = root.join("src/ui/b.ts");
        fs::write(&a, "export function a() { return 1; }\n").unwrap();
        fs::write(&b, "export function b() { return 2; }\n").unwrap();
        let files = vec![
            FileRecord {
                file_path: a.to_string_lossy().to_string(),
                source: String::new(),
                language: "typescript".to_string(),
                methods: Vec::new(),
            },
            FileRecord {
                file_path: b.to_string_lossy().to_string(),
                source: String::new(),
                language: "typescript".to_string(),
                methods: Vec::new(),
            },
        ];

        let scope = super::ReviewScope {
            diff: None,
            only: vec!["src/core".to_string()],
        };
        let selected = super::filter_files_for_scope(&root, &files, &scope).unwrap();
        assert_eq!(selected.len(), 1);
        assert!(selected[0].file_path.ends_with("a.ts"));

        let report = root.join("sniff-report.md");
        let scoped_journal = super::journal_path_for_scope(&root, &report, &scope, &selected);
        assert_ne!(scoped_journal, root.join(".sniff-journal.jsonl"));
        assert!(
            scoped_journal
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(".sniff-journal-scope-"))
        );

        fs::remove_dir_all(root).ok();
    }

    #[test]
    fn scope_filter_uses_git_diff_against_base_revision() {
        let root = std::env::temp_dir().join(format!(
            "sniff-scope-diff-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("src")).unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(&root)
                .args(args)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git(&["init"]);
        git(&["config", "user.email", "sniff@example.com"]);
        git(&["config", "user.name", "Sniff Test"]);
        let unchanged = root.join("src/unchanged.ts");
        let modified = root.join("src/modified.ts");
        fs::write(&unchanged, "export function keep() { return 1; }\n").unwrap();
        fs::write(&modified, "export function orig() { return 2; }\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "initial"]);

        fs::write(&modified, "export function orig() { return 3; }\n").unwrap();
        let files = vec![
            FileRecord {
                file_path: unchanged.to_string_lossy().to_string(),
                source: String::new(),
                language: "typescript".to_string(),
                methods: Vec::new(),
            },
            FileRecord {
                file_path: modified.to_string_lossy().to_string(),
                source: String::new(),
                language: "typescript".to_string(),
                methods: Vec::new(),
            },
        ];

        let scope = super::ReviewScope {
            diff: Some("HEAD".to_string()),
            only: Vec::new(),
        };
        let selected = super::filter_files_for_scope(&root, &files, &scope).unwrap();
        assert_eq!(selected.len(), 1);
        assert!(selected[0].file_path.ends_with("modified.ts"));

        let bad_scope = super::ReviewScope {
            diff: Some("nonexistent-rev-xyz".to_string()),
            only: Vec::new(),
        };
        let err = super::filter_files_for_scope(&root, &files, &bad_scope).unwrap_err();
        assert!(err.contains("invalid git revision"));

        fs::remove_dir_all(root).ok();
    }

    #[test]
    fn scoped_context_filter_isolates_unrelated_language_families() {
        let mk = |path: &str, language: &str| FileRecord {
            file_path: path.to_string(),
            source: String::new(),
            language: language.to_string(),
            methods: Vec::new(),
        };
        let all = vec![
            mk("libs/core/retry.py", "python"),
            mk("libs/core/graph.py", "python"),
            mk("libs/studio/app.ts", "typescript"),
            mk("libs/studio/config.js", "javascript"),
        ];

        let py_only = super::filter_context_files_to_scoped_language_families(&all, &all[0..1]);
        assert_eq!(py_only.len(), 2);
        assert!(py_only.iter().all(|f| f.language == "python"));

        let ts_only = super::filter_context_files_to_scoped_language_families(&all, &all[2..3]);
        assert_eq!(ts_only.len(), 2);
        assert!(
            ts_only
                .iter()
                .all(|f| f.language == "typescript" || f.language == "javascript")
        );
    }
}
