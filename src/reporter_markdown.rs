use crate::report_types::{LLMVerdict, RunReport};
use crate::types::FindingTier;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};

use super::summary::append_footer;

pub(super) fn write_markdown_report(
    run_report: &RunReport,
    out_path: &str,
    cost_str: &str,
) -> Result<(), String> {
    validate_method_report_contract(run_report)?;
    validate_case_report_contract(run_report)?;
    let mut md_lines = vec!["# Sniff Report".to_string(), "".to_string()];
    let method_verdicts = run_report
        .llm_verdicts
        .iter()
        .filter(|verdict| verdict.check_type == "method")
        .collect::<Vec<_>>();
    if method_verdicts.is_empty() && run_report.stats.method_reviews_expected == 0 {
        render_file_only_findings(run_report, &mut md_lines);
    } else {
        render_subsystem_rollups(&run_report.subsystem_rollups, &mut md_lines);
        render_connected_flow_findings(&run_report.connected_flow_findings, &mut md_lines);
        render_contract_drift_cases(&run_report.slop_cases, &mut md_lines);
        render_case_tier(
            &run_report.slop_cases,
            FindingTier::Slop,
            "Slop Findings",
            None,
            &mut md_lines,
        );
        render_case_tier(
            &run_report.slop_cases,
            FindingTier::KindaSlop,
            "Kinda Slop Findings",
            Some("_These are proven unnecessary, local or minor sources of friction._"),
            &mut md_lines,
        );
        render_method_tier(
            &method_verdicts,
            FindingTier::Unresolved,
            "Unresolved Reviews",
            Some(
                "_The evidence ladder could not establish a trustworthy verdict. Do not edit from these entries._",
            ),
            &run_report.slop_cases,
            &mut md_lines,
        );
        render_unresolved_synthesis_cases(run_report, &mut md_lines);
        render_rejected_by_checks_cases(run_report, &mut md_lines);
    }
    append_footer(
        &mut md_lines,
        &run_report.stats,
        &run_report.llm_verdicts,
        &run_report.slop_cases,
        run_report.connected_flow_findings.len(),
        cost_str,
    );
    write_report_atomically(
        std::path::Path::new(out_path),
        md_lines.join("\n").as_bytes(),
    )
}

fn write_report_atomically(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);
    let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("sniff-report.md");
    let temp = parent.join(format!(
        ".{name}.{}.{}.tmp",
        std::process::id(),
        NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(|error| {
                format!(
                    "failed to create report temporary file {}: {error}",
                    temp.display()
                )
            })?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|error| {
                format!(
                    "failed to persist report temporary file {}: {error}",
                    temp.display()
                )
            })?;
        drop(file);
        commit_report(&temp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

#[cfg(windows)]
fn commit_report(temp: &std::path::Path, path: &std::path::Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };

    let source = temp
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let destination = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let result = unsafe {
        MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if result == 0 {
        return Err(format!(
            "failed to commit report file {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
fn commit_report(temp: &std::path::Path, path: &std::path::Path) -> Result<(), String> {
    std::fs::rename(temp, path)
        .map_err(|error| format!("failed to commit report file {}: {error}", path.display()))
}

fn validate_case_report_contract(run_report: &RunReport) -> Result<(), String> {
    for record in run_report.method_review_records.iter().filter(|record| {
        matches!(
            record.verdict.tier,
            FindingTier::Slop | FindingTier::KindaSlop
        )
    }) {
        let Some(case) = run_report.slop_cases.iter().find(|case| {
            case.case_id == record.unit_id
                || case
                    .affected_units
                    .iter()
                    .any(|unit| unit == &record.unit_id)
        }) else {
            return Err(format!(
                "case report gate rejected {}::{}: missing typed case {}",
                record.file_path, record.method_name, record.unit_id
            ));
        };
        if case.evidence.is_empty()
            || !crate::slop_cases::case_evidence_matches_record(case, record)
        {
            return Err(format!(
                "case report gate rejected {}::{}: typed case has no exact method evidence",
                record.file_path, record.method_name
            ));
        }
    }
    Ok(())
}

fn case_rank_key(
    case: &crate::slop_cases::SlopCase,
) -> (
    bool,
    std::cmp::Reverse<crate::slop_cases::ProofLevel>,
    u8,
    std::cmp::Reverse<usize>,
    &str,
    usize,
    &str,
    &str,
) {
    let is_verified = case.proof_level > crate::slop_cases::ProofLevel::P0SourceReasoning
        && !case.counterfactual_edits.is_empty();
    let tier_rank = match case.tier {
        FindingTier::Slop => 0,
        FindingTier::KindaSlop => 1,
        FindingTier::Unresolved => 2,
        FindingTier::Clean => 3,
    };
    let (file_path, start_line, method_name) = case
        .evidence
        .first()
        .map(|ev| {
            (
                ev.file_path.as_str(),
                ev.start_line,
                ev.method_name.as_str(),
            )
        })
        .unwrap_or(("", usize::MAX, ""));
    (
        !is_verified,
        std::cmp::Reverse(case.proof_level),
        tier_rank,
        std::cmp::Reverse(case.affected_units.len()),
        file_path,
        start_line,
        method_name,
        case.case_id.as_str(),
    )
}

fn render_subsystem_rollups(
    rollups: &[crate::report_types::SubsystemRollup],
    md_lines: &mut Vec<String>,
) {
    if rollups.is_empty() {
        return;
    }
    md_lines.push("## Subsystem Rollups".to_string());
    md_lines.push(String::new());
    md_lines.push(
        "_Related methods grouped from repository-wide reachability, structural-twin, call-chain, and workflow-state graphs. Each rollup states what the cluster does today and the simplification tradeoff rather than issuing a blanket edit order._".to_string(),
    );
    md_lines.push(String::new());
    for rollup in rollups {
        md_lines.push(format!("### {}", rollup.title));
        md_lines.push(String::new());
        md_lines.push(format!("- **Cluster kind:** `{}`", rollup.kind.label()));
        if !rollup.linked_findings.is_empty() {
            md_lines.push(format!(
                "- **Linked findings:** {}",
                rollup.linked_findings.join(", ")
            ));
        }
        if !rollup.members.is_empty() {
            let mut rendered_members = rollup
                .members
                .iter()
                .take(8)
                .map(|member| {
                    format!(
                        "`{}:{}` :: `{}`",
                        short_display_path(&member.file_path),
                        member.start_line,
                        member.method_name
                    )
                })
                .collect::<Vec<_>>();
            if rollup.members.len() > 8 {
                rendered_members.push(format!("+{} more", rollup.members.len() - 8));
            }
            md_lines.push(format!("- **Members:** {}", rendered_members.join(", ")));
        }
        md_lines.push(format!(
            "- **What it does today:** {}",
            rollup.what_it_does_today
        ));
        md_lines.push(format!(
            "- **Simplification tradeoff:** {}",
            rollup.simplification_tradeoff
        ));
        md_lines.push(String::new());
    }
}

fn render_connected_flow_findings(
    findings: &[crate::report_types::ConnectedFlowFinding],
    md_lines: &mut Vec<String>,
) {
    if findings.is_empty() {
        return;
    }
    md_lines.push("## Connected Flow Findings".to_string());
    md_lines.push(String::new());
    md_lines.push(
        "_Whole-flow findings grounded against SCIP-carved connected call subgraphs and confirmed by an adversarial skeptic verifier pass._".to_string(),
    );
    md_lines.push(String::new());
    for finding in findings {
        md_lines.push(format!("### {}", finding.title));
        md_lines.push(String::new());
        md_lines.push(format!(
            "- **Track:** `{}` (`{}`)",
            finding.track.label(),
            finding.severity
        ));
        md_lines.push(format!("- **Flow root:** `{}`", finding.flow_root));
        if !finding.involved_methods.is_empty() {
            md_lines.push(format!(
                "- **Involved methods:** {}",
                finding
                    .involved_methods
                    .iter()
                    .map(|m| format!("`{m}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        md_lines.push(format!("- **Mechanism:** {}", finding.mechanism));
        if !finding.contract_boundary.is_empty() {
            md_lines.push(format!(
                "- **Contract boundary:** {}",
                finding.contract_boundary
            ));
        }
        md_lines.push(format!("- **Proposed fix:** {}", finding.proposed_fix));
        if !finding.verifier_note.is_empty() {
            md_lines.push(format!(
                "- **Skeptic verification:** Confirmed — {}",
                finding.verifier_note
            ));
        }
        if !finding.evidence.is_empty() {
            md_lines.push("- **Exact evidence:**".to_string());
            for ev in &finding.evidence {
                md_lines.push(format!(
                    "  - `{}` lines `{}-{}`:",
                    short_display_path(&ev.file_path),
                    ev.start_line,
                    ev.end_line
                ));
                md_lines.push("    ```text".to_string());
                for line in ev.quote.lines() {
                    md_lines.push(format!("    {line}"));
                }
                md_lines.push("    ```".to_string());
            }
        }
        md_lines.push(String::new());
    }
}

fn short_display_path(path: &str) -> String {
    let normalized = path.replace('\\', "/");
    let parts = normalized.split('/').collect::<Vec<_>>();
    if parts.len() <= 3 {
        normalized
    } else {
        parts[parts.len() - 3..].join("/")
    }
}

fn render_contract_drift_cases(cases: &[crate::slop_cases::SlopCase], md_lines: &mut Vec<String>) {
    let mut matching = cases
        .iter()
        .filter(|case| {
            matches!(case.tier, FindingTier::Slop | FindingTier::KindaSlop)
                && case.pattern.is_contract_drift()
        })
        .collect::<Vec<_>>();
    if matching.is_empty() {
        return;
    }
    matching.sort_by_key(|case| case_rank_key(case));

    md_lines.push("## Cross-File Contract Drift (Advisory)".to_string());
    md_lines.push(String::new());
    md_lines.push(
        "_Compiler/AST structural-twin analysis detected cross-file guard or behavioral divergence across sibling implementations. Confirm which sibling is canonical before reconciling._".to_string(),
    );
    md_lines.push(String::new());
    for case in matching {
        render_case(case, md_lines);
    }
}

fn render_case_tier(
    cases: &[crate::slop_cases::SlopCase],
    tier: FindingTier,
    heading: &str,
    note: Option<&str>,
    md_lines: &mut Vec<String>,
) {
    let mut matching = cases
        .iter()
        .filter(|case| case.tier == tier && !case.pattern.is_contract_drift())
        .collect::<Vec<_>>();
    if matching.is_empty() {
        return;
    }
    matching.sort_by_key(|case| case_rank_key(case));

    md_lines.push(format!("## {heading}"));
    md_lines.push(String::new());
    if let Some(note) = note {
        md_lines.push(note.to_string());
        md_lines.push(String::new());
    }
    for case in matching {
        render_case(case, md_lines);
    }
}

fn clean_case_mechanism(mechanism: &str) -> String {
    let mut cleaned = mechanism.trim();
    for marker in [
        " Simplification:",
        " Contract impact:",
        " Dependency proof:",
        " Necessity proof:",
    ] {
        if let Some((head, _)) = cleaned.split_once(marker) {
            cleaned = head.trim();
        }
    }
    cleaned.to_string()
}

fn human_unit_label(unit_id: &str, evidence: &[crate::slop_cases::CaseEvidence]) -> String {
    evidence
        .iter()
        .find(|ev| ev.unit_id == unit_id)
        .map(|ev| format!("`{}` :: `{}`", ev.file_path, ev.method_name))
        .unwrap_or_else(|| format!("`{unit_id}`"))
}

fn render_case(case: &crate::slop_cases::SlopCase, md_lines: &mut Vec<String>) {
    let title = if case.affected_units.len() == 1 {
        case.evidence
            .first()
            .map(|evidence| format!("`{}` :: `{}`", evidence.file_path, evidence.method_name))
            .unwrap_or_else(|| format!("`{}`", case.case_id))
    } else {
        let labels = case
            .affected_units
            .iter()
            .map(|unit| human_unit_label(unit, &case.evidence))
            .collect::<Vec<_>>();
        if labels.is_empty() {
            format!("`{}`", case.case_id)
        } else {
            labels.join(" + ")
        }
    };
    md_lines.push(format!("### {title}"));
    md_lines.push(String::new());
    md_lines.push(format!("- **Verdict:** `{}`", case.tier.label()));
    md_lines.push(format!("- **Pattern:** `{}`", case.pattern.as_str()));
    let verification_status = if case.proof_level > crate::slop_cases::ProofLevel::P0SourceReasoning
        && !case.counterfactual_edits.is_empty()
    {
        format!("Verified edit (`{}`)", case.proof_level.label())
    } else {
        "Advisory — manual verification needed (`P0 source reasoning`)".to_string()
    };
    md_lines.push(format!("- **Verification:** {verification_status}"));
    if let Some(evidence) = case.evidence.first() {
        md_lines.push(format!(
            "- **Lines:** `{}-{}`",
            evidence.start_line, evidence.end_line
        ));
    }
    let mechanism = clean_case_mechanism(&case.mechanism);
    md_lines.push(format!("- **Mechanism:** {mechanism}"));
    let intent = case.intent.trim();
    if !intent.is_empty() && intent != mechanism && !mechanism.contains(intent) {
        md_lines.push(format!("- **Intent:** {intent}"));
    }
    if case.affected_units.len() > 1 {
        md_lines.push(format!(
            "- **Affected methods:** {}",
            case.affected_units
                .iter()
                .map(|unit| human_unit_label(unit, &case.evidence))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    md_lines.push(format!(
        "- **Contract boundary:** {}",
        case.contract_boundary
    ));
    md_lines.push(format!("- **Counterfactual:** {}", case.counterfactual));
    if !case.unresolved_assumptions.is_empty() {
        md_lines.push(format!(
            "- **Verification note:** {}",
            case.unresolved_assumptions.join("; ")
        ));
    }
    if !case.counterfactual_edits.is_empty() {
        md_lines.push("- **Verified counterfactual edits:**".to_string());
        for edit in &case.counterfactual_edits {
            md_lines.push(format!(
                "  - `{}` lines `{}-{}`:",
                edit.file_path, edit.start_line, edit.end_line
            ));
            md_lines.push("    ```text".to_string());
            md_lines.push(format!("    {}", edit.replacement));
            md_lines.push("    ```".to_string());
        }
    }
    md_lines.push("- **Exact evidence:**".to_string());
    for evidence in &case.evidence {
        md_lines.push(format!(
            "  - `{}` :: `{}` lines `{}-{}`:",
            evidence.file_path, evidence.method_name, evidence.start_line, evidence.end_line
        ));
        md_lines.push("    ```text".to_string());
        md_lines.push(format!("    {}", evidence.quote));
        md_lines.push("    ```".to_string());
    }
    md_lines.push(String::new());
}

pub(super) fn is_rejected_by_checks(case: &crate::slop_cases::SlopCase) -> bool {
    case.tier == FindingTier::Unresolved
        && case
            .provenance
            .iter()
            .any(|source| source == "counterfactual:disproved")
}

fn verdict_is_rejected_by_checks(
    verdict: &LLMVerdict,
    cases: &[crate::slop_cases::SlopCase],
) -> bool {
    let Some(method_name) = verdict.method_name.as_deref() else {
        return false;
    };
    cases.iter().any(|case| {
        is_rejected_by_checks(case)
            && case.evidence.iter().any(|evidence| {
                evidence.file_path == verdict.file_path
                    && evidence.method_name == method_name
                    && evidence.start_line == verdict.start_line
                    && evidence.end_line == verdict.end_line
            })
    })
}

fn render_unresolved_synthesis_cases(run_report: &RunReport, md_lines: &mut Vec<String>) {
    let cases = run_report
        .slop_cases
        .iter()
        .filter(|case| {
            case.tier == FindingTier::Unresolved
                && !is_rejected_by_checks(case)
                && case.provenance.iter().any(|source| {
                    source.starts_with("adversarial_verifier:")
                        || source.starts_with("counterfactual:")
                })
        })
        .collect::<Vec<_>>();
    if cases.is_empty() {
        return;
    }
    md_lines.push("## Unresolved Case Reviews".to_string());
    md_lines.push(String::new());
    md_lines.push(
        "_The verifier could not establish that the proposed simplification preserves behavior. These are not findings._".to_string(),
    );
    md_lines.push(String::new());
    for case in cases {
        let label = case
            .evidence
            .first()
            .map(|evidence| {
                format!(
                    "`{}` :: `{}` (lines `{}-{}`)",
                    evidence.file_path,
                    evidence.method_name,
                    evidence.start_line,
                    evidence.end_line
                )
            })
            .unwrap_or_else(|| format!("`{}`", case.case_id));
        md_lines.push(format!(
            "- {label}: {}",
            case.unresolved_assumptions.join("; ")
        ));
    }
    md_lines.push(String::new());
}

fn render_rejected_by_checks_cases(run_report: &RunReport, md_lines: &mut Vec<String>) {
    let cases = run_report
        .slop_cases
        .iter()
        .filter(|case| is_rejected_by_checks(case))
        .collect::<Vec<_>>();
    if cases.is_empty() {
        return;
    }
    md_lines.push("## Rejected by Checks".to_string());
    md_lines.push(String::new());
    md_lines.push(
        "_These proposed edits were disproved by verification checks (failing tests on a passing baseline, changed differential output, or public contract breakage) and are not recommended._".to_string(),
    );
    md_lines.push(String::new());
    for case in cases {
        let label = case
            .evidence
            .first()
            .map(|evidence| {
                format!(
                    "`{}` :: `{}` (lines `{}-{}`)",
                    evidence.file_path,
                    evidence.method_name,
                    evidence.start_line,
                    evidence.end_line
                )
            })
            .unwrap_or_else(|| format!("`{}`", case.case_id));
        md_lines.push(format!(
            "- {label}: {}",
            case.unresolved_assumptions.join("; ")
        ));
    }
    md_lines.push(String::new());
}

fn validate_method_report_contract(run_report: &RunReport) -> Result<(), String> {
    for verdict in run_report
        .llm_verdicts
        .iter()
        .filter(|verdict| verdict.check_type == "method")
    {
        let method_name = verdict
            .method_name
            .as_deref()
            .filter(|name| !name.trim().is_empty())
            .ok_or_else(|| {
                format!(
                    "method report gate rejected {}:{}: missing method name",
                    verdict.file_path, verdict.start_line
                )
            })?;
        match verdict.tier {
            FindingTier::Slop | FindingTier::KindaSlop => {
                if verdict.evidence.trim().is_empty() {
                    return Err(format!(
                        "method report gate rejected {}::{method_name}: non-clean verdict has no exact source evidence",
                        verdict.file_path
                    ));
                }
                for marker in [
                    "Simplification:",
                    "Contract impact:",
                    "Dependency proof:",
                    "Necessity proof:",
                ] {
                    if !verdict.reason.contains(marker) {
                        return Err(format!(
                            "method report gate rejected {}::{method_name}: missing {marker}",
                            verdict.file_path
                        ));
                    }
                }
            }
            FindingTier::Unresolved => {
                if !verdict.reason.contains("Missing evidence:")
                    || verdict
                        .reason
                        .split_once("Missing evidence:")
                        .is_none_or(|(_, missing)| missing.trim().is_empty())
                {
                    return Err(format!(
                        "method report gate rejected {}::{method_name}: unresolved verdict has no explicit missing evidence",
                        verdict.file_path
                    ));
                }
            }
            FindingTier::Clean => {}
        }
    }
    Ok(())
}

fn render_method_tier(
    verdicts: &[&LLMVerdict],
    tier: FindingTier,
    heading: &str,
    note: Option<&str>,
    cases: &[crate::slop_cases::SlopCase],
    md_lines: &mut Vec<String>,
) {
    let matching = verdicts
        .iter()
        .copied()
        .filter(|verdict| {
            verdict.tier == tier
                && (tier != FindingTier::Unresolved
                    || !verdict_is_rejected_by_checks(verdict, cases))
        })
        .collect::<Vec<_>>();
    if matching.is_empty() {
        return;
    }

    md_lines.push(format!("## {heading}"));
    md_lines.push(String::new());
    if let Some(note) = note {
        md_lines.push(note.to_string());
        md_lines.push(String::new());
    }
    for verdict in matching {
        render_method_verdict_markdown(verdict, cases, md_lines);
    }
}

fn render_method_verdict_markdown(
    verdict: &LLMVerdict,
    cases: &[crate::slop_cases::SlopCase],
    md_lines: &mut Vec<String>,
) {
    let method_name = verdict.method_name.as_deref().unwrap_or("<unknown>");
    md_lines.push(format!("### `{}` :: `{method_name}`", verdict.file_path));
    md_lines.push(String::new());
    md_lines.push(format!("- **Verdict:** `{}`", verdict.tier.label()));
    md_lines.push(format!(
        "- **Lines:** `{}-{}`",
        verdict.start_line, verdict.end_line
    ));
    md_lines.push(format!("- **Why:** {}", verdict.reason));
    if verdict.tier != FindingTier::Unresolved {
        md_lines.push("- **Exact evidence:**".to_string());
        md_lines.push("```text".to_string());
        md_lines.push(verdict.evidence.clone());
        md_lines.push("```".to_string());
    }
    if let Some(case) = cases.iter().find(|case| {
        case.affected_units.len() == 1
            && case.evidence.iter().any(|evidence| {
                evidence.file_path == verdict.file_path
                    && evidence.method_name == method_name
                    && evidence.start_line == verdict.start_line
                    && evidence.end_line == verdict.end_line
            })
    }) && !case.counterfactual_edits.is_empty()
    {
        md_lines.push("- **Syntax-validated counterfactual edits:**".to_string());
        for edit in &case.counterfactual_edits {
            md_lines.push(format!(
                "  - `{}` lines `{}-{}`:",
                edit.file_path, edit.start_line, edit.end_line
            ));
            md_lines.push("    ```text".to_string());
            md_lines.push(format!("    {}", edit.replacement));
            md_lines.push("    ```".to_string());
        }
    }
    md_lines.push(String::new());
}

fn render_file_only_findings(run_report: &RunReport, md_lines: &mut Vec<String>) {
    for (tier, heading, note) in [
        (FindingTier::Slop, "Slop Findings", None),
        (
            FindingTier::KindaSlop,
            "Kinda Slop Findings",
            Some("_These are proven unnecessary, local or minor sources of friction._"),
        ),
        (
            FindingTier::Unresolved,
            "Unresolved Reviews",
            Some(
                "_The evidence ladder could not establish a trustworthy verdict. Do not edit from these entries._",
            ),
        ),
    ] {
        let matching = run_report
            .file_verdicts
            .iter()
            .filter(|verdict| verdict.verdict == tier)
            .collect::<Vec<_>>();
        if matching.is_empty() {
            continue;
        }
        md_lines.push(format!("## {heading}"));
        md_lines.push(String::new());
        if let Some(note) = note {
            md_lines.push(note.to_string());
            md_lines.push(String::new());
        }
        for verdict in matching {
            render_file_verdict_markdown(verdict, md_lines);
        }
    }
}

pub(super) fn render_file_verdict_markdown(
    verdict: &crate::report_types::FileVerdict,
    md_lines: &mut Vec<String>,
) {
    if verdict.verdict == crate::types::FindingTier::Clean {
        return;
    }

    md_lines.push(format!("## `{}`", verdict.file_path));
    md_lines.push(String::new());
    md_lines.push(format!("- **Role:** `{}`", verdict.role));
    md_lines.push(format!("- **Verdict:** `{}`", verdict.verdict.label()));

    if !verdict.top_reasons.is_empty() {
        md_lines.push("- **Top reasons:**".to_string());
        for reason in &verdict.top_reasons {
            md_lines.push(format!("  - {}", reason));
        }
    }

    if verdict.verdict == crate::types::FindingTier::Unresolved {
        md_lines.push(String::new());
        return;
    }

    if !verdict.flagged_methods.is_empty() {
        md_lines.push(format!(
            "- **Flagged methods:** {}",
            verdict
                .flagged_methods
                .iter()
                .map(|method| format!("`{}`", method))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    md_lines.push(format!(
        "- **Recommended action:** {}",
        verdict.recommended_action
    ));
    md_lines.push(String::new());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::product_contract::SlopPattern;
    use crate::report_types::{FileVerdict, LLMVerdict, RunReport, RunStats};
    use crate::slop_cases::{ProofLevel, SlopCase};
    use crate::types::FindingTier;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_report_path() -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir()
            .join(format!("sniff-markdown-report-{nanos}.md"))
            .to_string_lossy()
            .to_string()
    }

    fn verdict(file_path: &str, tier: FindingTier) -> FileVerdict {
        FileVerdict {
            file_path: file_path.to_string(),
            role: "core_library".to_string(),
            verdict: tier,
            top_reasons: vec!["reason".to_string()],
            flagged_methods: vec!["sample".to_string()],
            recommended_action: "trim the largest offender and keep the file focused".to_string(),
        }
    }

    fn method_verdict(tier: FindingTier) -> LLMVerdict {
        LLMVerdict {
            verdict_type: "method".to_string(),
            file_path: "src/demo.py".to_string(),
            method_name: Some("demo".to_string()),
            check_type: "method".to_string(),
            smelly: matches!(tier, FindingTier::Slop | FindingTier::KindaSlop),
            tier,
            cohesive: None,
            name_accurate: None,
            evidence: "if enabled:\n    return value".to_string(),
            reason: if tier == FindingTier::Unresolved {
                "The contract is unknown. Missing evidence: external consumers".to_string()
            } else {
                "ceremonial logic: both paths agree. Simplification: return value directly. Contract impact: signature and behavior stay unchanged. Dependency proof: no caller or seam depends on the branch. Necessity proof: the branch has no distinct purpose.".to_string()
            },
            loc: 3,
            start_line: 10,
            end_line: 12,
        }
    }

    #[test]
    fn markdown_report_shows_kinda_slop_appendix() {
        let report = RunReport {
            file_verdicts: vec![
                verdict("slop.rs", FindingTier::Slop),
                verdict("borderline.rs", FindingTier::KindaSlop),
            ],
            static_flags: vec![],
            llm_verdicts: vec![],
            method_review_records: vec![],
            slop_cases: vec![],
            subsystem_rollups: vec![],
            connected_flow_findings: vec![],
            stats: RunStats {
                files_scanned: 2,
                methods_analyzed: 2,
                ..RunStats::default()
            },
        };
        let out_path = temp_report_path();

        write_markdown_report(&report, &out_path, "$0.00").unwrap();
        let md = fs::read_to_string(&out_path).unwrap();
        let _ = fs::remove_file(&out_path);

        assert!(md.contains("slop.rs"));
        assert!(md.contains("borderline.rs"));
        assert!(md.contains("Kinda Slop Findings"));
        assert!(md.contains("proven unnecessary"));
    }

    #[test]
    fn markdown_report_atomically_replaces_an_existing_report() {
        let report = RunReport {
            file_verdicts: vec![verdict("fresh.rs", FindingTier::Slop)],
            static_flags: vec![],
            llm_verdicts: vec![],
            method_review_records: vec![],
            slop_cases: vec![],
            subsystem_rollups: vec![],
            connected_flow_findings: vec![],
            stats: RunStats::default(),
        };
        let out_path = temp_report_path();
        fs::write(&out_path, "stale report").unwrap();

        write_markdown_report(&report, &out_path, "$0.00").unwrap();

        let path = std::path::Path::new(&out_path);
        let md = fs::read_to_string(path).unwrap();
        let parent = path.parent().unwrap();
        let name = path.file_name().unwrap().to_string_lossy();
        assert!(md.contains("fresh.rs"));
        assert!(!md.contains("stale report"));
        assert!(!fs::read_dir(parent).unwrap().any(|entry| {
            entry.ok().is_some_and(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(&format!(".{name}."))
            })
        }));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn markdown_report_does_not_turn_unresolved_into_edit_advice() {
        let report = RunReport {
            file_verdicts: vec![verdict("unknown.rs", FindingTier::Unresolved)],
            static_flags: vec![],
            llm_verdicts: vec![],
            method_review_records: vec![],
            slop_cases: vec![],
            subsystem_rollups: vec![],
            connected_flow_findings: vec![],
            stats: RunStats {
                files_scanned: 1,
                methods_analyzed: 1,
                ..RunStats::default()
            },
        };
        let out_path = temp_report_path();

        write_markdown_report(&report, &out_path, "$0.00").unwrap();
        let md = fs::read_to_string(&out_path).unwrap();
        let _ = fs::remove_file(&out_path);

        assert!(md.contains("evidence ladder could not establish a trustworthy verdict"));
        assert!(!md.contains("**Action:**"));
        assert!(!md.contains("**Flagged methods:**"));
        assert!(!md.contains("**Recommended action:**"));
    }

    #[test]
    fn markdown_report_separates_unresolved_adjudicated_cases() {
        let report = RunReport {
            file_verdicts: vec![],
            static_flags: vec![],
            llm_verdicts: vec![method_verdict(FindingTier::Clean)],
            method_review_records: vec![],
            slop_cases: vec![SlopCase {
                case_id: "case-maybe".to_string(),
                tier: FindingTier::Unresolved,
                pattern: SlopPattern::None,
                mechanism: "Possible ceremony".to_string(),
                intent: "Unknown".to_string(),
                evidence: vec![],
                affected_units: vec!["unit-maybe".to_string()],
                contract_boundary: "Unknown".to_string(),
                counterfactual: "Unknown".to_string(),
                counterfactual_edits: Vec::new(),
                proof_level: ProofLevel::P0SourceReasoning,
                unresolved_assumptions: vec!["External contract is unknown".to_string()],
                provenance: vec!["adversarial_verifier:unresolved".to_string()],
            }],
            subsystem_rollups: vec![],
            connected_flow_findings: vec![],
            stats: RunStats {
                method_reviews_expected: 1,
                method_reviews_completed: 1,
                ..RunStats::default()
            },
        };
        let out_path = temp_report_path();

        write_markdown_report(&report, &out_path, "$0.00").unwrap();
        let md = fs::read_to_string(&out_path).unwrap();
        let _ = fs::remove_file(&out_path);

        assert!(md.contains("## Unresolved Case Reviews"));
        assert!(md.contains("case-maybe"));
        assert!(md.contains("These are not findings"));
        assert!(!md.contains("## Cross-Method Slop Cases"));
    }

    #[test]
    fn markdown_report_renders_each_method_with_its_proof() {
        let report = RunReport {
            file_verdicts: vec![verdict("src/demo.py", FindingTier::Slop)],
            static_flags: vec![],
            llm_verdicts: vec![method_verdict(FindingTier::Slop)],
            method_review_records: vec![],
            slop_cases: vec![SlopCase {
                case_id: "unit-demo".to_string(),
                tier: FindingTier::Slop,
                pattern: SlopPattern::CeremonialLogic,
                mechanism: "The branch adds no distinct behavior.".to_string(),
                intent: "Return the value.".to_string(),
                evidence: vec![crate::slop_cases::CaseEvidence {
                    unit_id: "unit-demo".to_string(),
                    file_path: "src/demo.py".to_string(),
                    method_name: "demo".to_string(),
                    start_line: 10,
                    end_line: 12,
                    quote: "if enabled:\n    return value".to_string(),
                }],
                affected_units: vec!["unit-demo".to_string()],
                contract_boundary: "The signature and behavior stay unchanged.".to_string(),
                counterfactual: "Return value directly.".to_string(),
                counterfactual_edits: Vec::new(),
                proof_level: ProofLevel::P0SourceReasoning,
                unresolved_assumptions: Vec::new(),
                provenance: vec!["method:src/demo.py:demo:10-12".to_string()],
            }],
            subsystem_rollups: vec![],
            connected_flow_findings: vec![],
            stats: RunStats {
                files_scanned: 1,
                methods_analyzed: 1,
                method_reviews_expected: 1,
                method_reviews_completed: 1,
                ..RunStats::default()
            },
        };
        let out_path = temp_report_path();

        write_markdown_report(&report, &out_path, "$0.00").unwrap();
        let md = fs::read_to_string(&out_path).unwrap();
        let _ = fs::remove_file(&out_path);

        assert!(md.contains("## Slop Findings"));
        assert!(md.contains("`src/demo.py` :: `demo`"));
        assert!(md.contains("**Verification:** Advisory — manual verification needed"));
        assert!(md.contains("**Lines:** `10-12`"));
        assert!(md.contains("**Counterfactual:** Return value directly."));
        assert!(md.contains("if enabled:"));
    }

    #[test]
    fn markdown_report_distinguishes_verified_edits_from_advisory_findings() {
        let mut verified_case = SlopCase {
            case_id: "unit-verified".to_string(),
            tier: FindingTier::Slop,
            pattern: SlopPattern::CeremonialLogic,
            mechanism: "Redundant branch.".to_string(),
            intent: "Return the value.".to_string(),
            evidence: vec![crate::slop_cases::CaseEvidence {
                unit_id: "unit-verified".to_string(),
                file_path: "src/demo.py".to_string(),
                method_name: "demo".to_string(),
                start_line: 10,
                end_line: 12,
                quote: "if enabled:\n    return value".to_string(),
            }],
            affected_units: vec!["unit-verified".to_string()],
            contract_boundary: "Signature stays unchanged.".to_string(),
            counterfactual: "Return value directly.".to_string(),
            counterfactual_edits: vec![crate::slop_cases::CounterfactualEdit {
                file_path: "src/demo.py".to_string(),
                start_line: 10,
                end_line: 12,
                replacement: "    return value\n".to_string(),
            }],
            proof_level: ProofLevel::P3SurfaceValidated,
            unresolved_assumptions: Vec::new(),
            provenance: vec!["counterfactual:surface_validated".to_string()],
        };
        let mut md_lines = Vec::new();
        render_case(&verified_case, &mut md_lines);
        let verified_md = md_lines.join("\n");
        assert!(verified_md.contains("**Verification:** Verified edit (`P3 surface validated`)"));
        assert!(verified_md.contains("**Verified counterfactual edits:**"));

        verified_case.proof_level = ProofLevel::P0SourceReasoning;
        verified_case.counterfactual_edits.clear();
        verified_case
            .unresolved_assumptions
            .push("Multi-file caller update needs manual verification.".to_string());
        let mut advisory_lines = Vec::new();
        render_case(&verified_case, &mut advisory_lines);
        let advisory_md = advisory_lines.join("\n");
        assert!(advisory_md.contains("**Verification:** Advisory — manual verification needed"));
        assert!(advisory_md.contains(
            "**Verification note:** Multi-file caller update needs manual verification."
        ));
    }

    #[test]
    fn report_gate_rejects_unproven_non_clean_methods() {
        let mut unproven = method_verdict(FindingTier::KindaSlop);
        unproven.reason = "This feels mildly indirect.".to_string();
        let report = RunReport {
            file_verdicts: vec![],
            static_flags: vec![],
            llm_verdicts: vec![unproven],
            method_review_records: vec![],
            slop_cases: vec![],
            subsystem_rollups: vec![],
            connected_flow_findings: vec![],
            stats: RunStats {
                method_reviews_expected: 1,
                ..RunStats::default()
            },
        };
        let out_path = temp_report_path();

        let error = write_markdown_report(&report, &out_path, "$0.00").unwrap_err();

        assert!(error.contains("missing Simplification:"));
        assert!(!std::path::Path::new(&out_path).exists());
    }

    #[test]
    fn rejected_by_checks_renders_once_and_not_under_unresolved_sections() {
        let mut rejected_verdict = method_verdict(FindingTier::Unresolved);
        rejected_verdict.reason =
            "Missing evidence: counterfactual edit was disproved by checks: public surface changed"
                .to_string();
        let report = RunReport {
            file_verdicts: vec![],
            static_flags: vec![],
            llm_verdicts: vec![rejected_verdict],
            method_review_records: vec![],
            slop_cases: vec![SlopCase {
                case_id: "unit-rejected".to_string(),
                tier: FindingTier::Unresolved,
                pattern: SlopPattern::None,
                mechanism: "Redundant branch.".to_string(),
                intent: "Return the value.".to_string(),
                evidence: vec![crate::slop_cases::CaseEvidence {
                    unit_id: "unit-rejected".to_string(),
                    file_path: "src/demo.py".to_string(),
                    method_name: "demo".to_string(),
                    start_line: 10,
                    end_line: 12,
                    quote: "if enabled:\n    return value".to_string(),
                }],
                affected_units: vec!["unit-rejected".to_string()],
                contract_boundary: "Signature stays unchanged.".to_string(),
                counterfactual: "Return value directly.".to_string(),
                counterfactual_edits: vec![],
                proof_level: ProofLevel::P0SourceReasoning,
                unresolved_assumptions: vec![
                    "counterfactual edit was rejected by verification checks: counterfactual public surface changed for src/demo.py".to_string(),
                ],
                provenance: vec!["counterfactual:disproved".to_string()],
            }],
            subsystem_rollups: vec![],
            connected_flow_findings: vec![],
            stats: RunStats {
                files_scanned: 1,
                methods_analyzed: 1,
                method_reviews_expected: 1,
                method_reviews_completed: 1,
                ..RunStats::default()
            },
        };
        let out_path = temp_report_path();
        write_markdown_report(&report, &out_path, "$0.00").unwrap();
        let md = fs::read_to_string(&out_path).unwrap();
        let _ = fs::remove_file(&out_path);

        assert!(md.contains("## Rejected by Checks"));
        assert!(md.contains("`src/demo.py` :: `demo` (lines `10-12`)"));
        assert!(md.contains("**Rejected by checks:** 1"));
        assert!(md.contains("**Unresolved reviews:** 0"));
        assert!(md.contains("**Slop findings:** 0 slop | 0 kinda slop"));
        assert!(!md.contains("## Slop Findings"));
        assert!(!md.contains("## Unresolved Reviews"));
        assert!(!md.contains("## Unresolved Case Reviews"));
    }

    #[test]
    fn contract_drift_renders_in_dedicated_top_section_without_duplicating_in_slop() {
        let report = RunReport {
            file_verdicts: vec![],
            static_flags: vec![],
            llm_verdicts: vec![method_verdict(FindingTier::Slop)],
            method_review_records: vec![],
            slop_cases: vec![SlopCase {
                case_id: "unit-drift".to_string(),
                tier: FindingTier::Slop,
                pattern: SlopPattern::ContractDrift,
                mechanism: "Missing `if not name:` guard compared with ingress._normalize_headers."
                    .to_string(),
                intent: "Normalize HTTP header names.".to_string(),
                evidence: vec![crate::slop_cases::CaseEvidence {
                    unit_id: "unit-drift".to_string(),
                    file_path: "src/webhook_parsing.py".to_string(),
                    method_name: "_normalize_headers".to_string(),
                    start_line: 22,
                    end_line: 25,
                    quote: "return {k.strip().lower(): v for k, v in headers.items()}".to_string(),
                }],
                affected_units: vec!["unit-drift".to_string()],
                contract_boundary: "Reconciling sibling implementations requires confirming canonical behavior.".to_string(),
                counterfactual: "Share canonical header normalizer with ingress._normalize_headers.".to_string(),
                counterfactual_edits: vec![],
                proof_level: ProofLevel::P0SourceReasoning,
                unresolved_assumptions: vec![
                    "Cross-file contract drift requires human confirmation of the canonical behavior across sibling implementations; no automated patch was applied.".to_string(),
                ],
                provenance: vec!["counterfactual:advisory_contract_drift".to_string()],
            }],
            subsystem_rollups: vec![],
            connected_flow_findings: vec![],
            stats: RunStats {
                files_scanned: 1,
                methods_analyzed: 1,
                method_reviews_expected: 1,
                method_reviews_completed: 1,
                ..RunStats::default()
            },
        };
        let out_path = temp_report_path();
        write_markdown_report(&report, &out_path, "$0.00").unwrap();
        let md = fs::read_to_string(&out_path).unwrap();
        let _ = fs::remove_file(&out_path);

        assert!(md.contains("## Cross-File Contract Drift (Advisory)"));
        assert!(md.contains("`src/webhook_parsing.py` :: `_normalize_headers`"));
        assert!(md.contains("- **Pattern:** `contract_drift`"));
        assert!(md.contains("**Cross-file contract drift:** 1 (advisory)"));
        assert!(md.contains("**Slop findings:** 0 slop | 0 kinda slop"));
        assert!(!md.contains("## Slop Findings"));
        assert!(!md.contains("## Kinda Slop Findings"));
    }

    #[test]
    fn teardown_report_deduplicates_prose_hides_raw_unit_hashes_and_ranks_verified_first() {
        let sha_a = "a0773b7ac453150a365f3e8fbb699166848474cc2ea720b9717649ceb13144db";
        let sha_b = "b1884c8bd564261b47604f9acc700277959585dd3fb831ca828750dfc24255ec";
        let advisory = SlopCase {
            case_id: sha_a.to_string(),
            tier: FindingTier::Slop,
            pattern: SlopPattern::ResidualMachinery,
            mechanism: "residual machinery: dead helper with zero callers. Simplification: Delete dead_helper. Contract impact: Preserves callers. Dependency proof: None. Necessity proof: dead helper with zero callers.".to_string(),
            intent: "residual machinery: dead helper with zero callers.".to_string(),
            evidence: vec![crate::slop_cases::CaseEvidence {
                unit_id: sha_a.to_string(),
                file_path: "src/a.py".to_string(),
                method_name: "dead_helper".to_string(),
                start_line: 10,
                end_line: 12,
                quote: "def dead_helper(): pass".to_string(),
            }],
            affected_units: vec![sha_a.to_string()],
            contract_boundary: "Preserves callers.".to_string(),
            counterfactual: "Delete dead_helper.".to_string(),
            counterfactual_edits: vec![],
            proof_level: ProofLevel::P0SourceReasoning,
            unresolved_assumptions: vec![],
            provenance: vec!["method:src/a.py:dead_helper:10-12".to_string()],
        };
        let verified = SlopCase {
            case_id: sha_b.to_string(),
            tier: FindingTier::Slop,
            pattern: SlopPattern::CeremonialLogic,
            mechanism: "ceremonial logic: redundant wrapper.".to_string(),
            intent: "Return value directly.".to_string(),
            evidence: vec![crate::slop_cases::CaseEvidence {
                unit_id: sha_b.to_string(),
                file_path: "src/z.py".to_string(),
                method_name: "wrap".to_string(),
                start_line: 1,
                end_line: 2,
                quote: "return value".to_string(),
            }],
            affected_units: vec![sha_b.to_string()],
            contract_boundary: "Signature unchanged.".to_string(),
            counterfactual: "Inline wrapper.".to_string(),
            counterfactual_edits: vec![crate::slop_cases::CounterfactualEdit {
                file_path: "src/z.py".to_string(),
                start_line: 1,
                end_line: 2,
                replacement: "return value".to_string(),
            }],
            proof_level: ProofLevel::P3SurfaceValidated,
            unresolved_assumptions: vec![],
            provenance: vec!["counterfactual:surface_validated".to_string()],
        };
        let mut md_lines = Vec::new();
        render_case_tier(
            &[advisory, verified],
            FindingTier::Slop,
            "Slop Findings",
            None,
            &mut md_lines,
        );
        let md = md_lines.join("\n");

        // Verified edit must be ranked ahead of Advisory even though `src/z.py` sorts after `src/a.py`.
        let verified_pos = md.find("`src/z.py` :: `wrap`").expect("verified heading");
        let advisory_pos = md
            .find("`src/a.py` :: `dead_helper`")
            .expect("advisory heading");
        assert!(
            verified_pos < advisory_pos,
            "verified findings must rank ahead of advisory findings:\n{md}"
        );
        // No raw SHA-256 unit hashes in output.
        assert!(
            !md.contains(sha_a),
            "raw SHA hash leaked into report:\n{md}"
        );
        assert!(
            !md.contains(sha_b),
            "raw SHA hash leaked into report:\n{md}"
        );
        // Redundant embedded proof suffixes stripped from Mechanism, duplicate Intent omitted,
        // and distinct Intent preserved on the second case.
        assert!(
            !md.contains("Necessity proof:"),
            "embedded Necessity proof should not repeat in Mechanism:\n{md}"
        );
        assert!(
            !md.contains("**Intent:** residual machinery:"),
            "duplicate Intent matching Mechanism should be omitted:\n{md}"
        );
        assert!(
            md.contains("**Intent:** Return value directly."),
            "distinct Intent should be preserved:\n{md}"
        );
        assert!(
            !md.contains("**Proof level:**"),
            "Proof level is already shown inside Verification:\n{md}"
        );
    }

    #[test]
    fn subsystem_rollups_render_before_individual_findings_with_tradeoff() {
        let report = RunReport {
            file_verdicts: vec![],
            static_flags: vec![],
            llm_verdicts: vec![method_verdict(FindingTier::Slop)],
            method_review_records: vec![],
            slop_cases: vec![SlopCase {
                case_id: "unit-dead".to_string(),
                tier: FindingTier::Slop,
                pattern: SlopPattern::ResidualMachinery,
                mechanism: "Unreachable helper.".to_string(),
                intent: "Publish release.".to_string(),
                evidence: vec![crate::slop_cases::CaseEvidence {
                    unit_id: "unit-dead".to_string(),
                    file_path: "src/release_job.py".to_string(),
                    method_name: "_publish_and_report".to_string(),
                    start_line: 393,
                    end_line: 401,
                    quote: "def _publish_and_report():".to_string(),
                }],
                affected_units: vec!["unit-dead".to_string()],
                contract_boundary: "Private helper.".to_string(),
                counterfactual: "Delete dead helper.".to_string(),
                counterfactual_edits: vec![],
                proof_level: ProofLevel::P0SourceReasoning,
                unresolved_assumptions: vec![],
                provenance: vec![],
            }],
            subsystem_rollups: vec![crate::report_types::SubsystemRollup {
                kind: crate::report_types::SubsystemRollupKind::DeadInternalSubgraph,
                title: "Dead internal subgraph (2 methods) rooted at `src/release_job.py:393` :: `_publish_and_report`".to_string(),
                members: vec![
                    crate::report_types::SubsystemRollupMember {
                        file_path: "src/release_job.py".to_string(),
                        method_name: "_publish_and_report".to_string(),
                        start_line: 393,
                    },
                    crate::report_types::SubsystemRollupMember {
                        file_path: "src/release_job.py".to_string(),
                        method_name: "_build_publishers".to_string(),
                        start_line: 256,
                    },
                ],
                linked_findings: vec!["`src/release_job.py` :: `_publish_and_report` (`Slop` / `residual_machinery`)".to_string()],
                what_it_does_today: "An unreachable 2-method publishing island.".to_string(),
                simplification_tradeoff: "Retiring the island together avoids leaving orphaned helpers behind.".to_string(),
            }],
            connected_flow_findings: vec![],
            stats: RunStats {
                files_scanned: 1,
                methods_analyzed: 1,
                method_reviews_expected: 1,
                method_reviews_completed: 1,
                ..RunStats::default()
            },
        };
        let out_path = temp_report_path();
        write_markdown_report(&report, &out_path, "$0.00").unwrap();
        let md = fs::read_to_string(&out_path).unwrap();
        let _ = fs::remove_file(&out_path);

        let rollup_pos = md
            .find("## Subsystem Rollups")
            .expect("subsystem rollups heading");
        let slop_pos = md.find("## Slop Findings").expect("slop findings heading");
        assert!(
            rollup_pos < slop_pos,
            "rollups must appear above method cards:\n{md}"
        );
        assert!(md.contains("**Cluster kind:** `Dead internal subgraph`"));
        assert!(md.contains("**What it does today:** An unreachable 2-method publishing island."));
        assert!(md.contains("**Simplification tradeoff:** Retiring the island together"));
        assert!(md.contains("_build_publishers"));
    }

    #[test]
    fn report_gate_accepts_collapsed_reciprocal_twin_case_covering_both_method_records() {
        let mk_rec = |unit_id: &str, file_path: &str, reason: &str| {
            let mut verdict = method_verdict(FindingTier::KindaSlop);
            verdict.file_path = file_path.to_string();
            verdict.method_name = Some("parseExpectedRevision".to_string());
            verdict.reason = reason.to_string();
            crate::report_types::MethodReviewRecord {
                unit_id: unit_id.to_string(),
                source_hash: "0".repeat(64),
                file_path: file_path.to_string(),
                method_name: "parseExpectedRevision".to_string(),
                start_line: 27,
                end_line: 33,
                loc: 7,
                verdict,
                pattern: "duplicated_semantics".to_string(),
                intent: "Parse expected revision.".to_string(),
                contract_status: "unnecessary".to_string(),
                contract_impact: "Internal helper.".to_string(),
                simplification: "Extract shared helper.".to_string(),
                dependency_impact: "Internal callers only.".to_string(),
                necessity_check: "Exact duplicate.".to_string(),
                change_scope: "local".to_string(),
                behavior_status: "identical".to_string(),
                missing_evidence: vec![],
                evidence: vec![crate::report_types::MethodEvidenceRecord {
                    start_line: 27,
                    end_line: 33,
                    quote: "function parseExpectedRevision(raw: unknown) {}".to_string(),
                }],
            }
        };

        let rec_a = mk_rec(
            "unit-a",
            "worker/src/core/registry-mutations.ts",
            "Exact duplicate of parseExpectedRevision in platform-overrides-mutations.ts. Simplification: extract shared helper. Contract impact: signature unchanged. Dependency proof: internal callers only. Necessity proof: verbatim duplicate.",
        );
        let rec_b = mk_rec(
            "unit-b",
            "worker/src/core/platform-overrides-mutations.ts",
            "Exact duplicate of parseExpectedRevision in registry-mutations.ts. Simplification: extract shared helper. Contract impact: signature unchanged. Dependency proof: internal callers only. Necessity proof: verbatim duplicate.",
        );

        let seeded = crate::slop_cases::seed_method_cases(&[rec_a.clone(), rec_b.clone()]);
        let collapsed = crate::slop_cases::collapse_reciprocal_twin_cases(seeded);
        assert_eq!(collapsed.len(), 1);

        let report = RunReport {
            file_verdicts: vec![],
            static_flags: vec![],
            llm_verdicts: vec![rec_a.verdict.clone(), rec_b.verdict.clone()],
            method_review_records: vec![rec_a, rec_b],
            slop_cases: collapsed,
            subsystem_rollups: vec![],
            connected_flow_findings: vec![],
            stats: RunStats {
                files_scanned: 2,
                methods_analyzed: 2,
                method_reviews_expected: 2,
                method_reviews_completed: 2,
                ..RunStats::default()
            },
        };

        let out_path = temp_report_path();
        write_markdown_report(&report, &out_path, "$0.00").unwrap();
        let md = fs::read_to_string(&out_path).unwrap();
        let _ = fs::remove_file(&out_path);
        assert!(md.contains("registry-mutations.ts"));
        assert!(md.contains("platform-overrides-mutations.ts"));
    }
}
