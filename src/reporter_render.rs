use crate::config::ResolvedConfig;
use crate::report_types::{ConnectedFlowFinding, RunReport, RunStats, SubsystemRollup};
use crate::slop_cases::SlopCase;
use clap::ValueEnum;
use serde::Serialize;

use super::cost::calculate_cost;
use super::markdown::write_markdown_report;
use super::summary::{print_summary, verdict_counts};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum ReportFormat {
    #[default]
    Md,
    Json,
}

#[derive(Debug, Serialize)]
struct JsonReportSummary {
    slop: usize,
    kinda_slop: usize,
    unresolved: usize,
    rejected_by_checks: usize,
    contract_drift: usize,
    connected_flow_findings: usize,
    subsystem_rollups: usize,
    files_scanned: usize,
    methods_analyzed: usize,
    methods_resolved: usize,
    estimated_cost: String,
}

#[derive(Debug, Serialize)]
struct JsonReportPayload<'a> {
    schema_version: &'static str,
    has_issues: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    report_path: Option<&'a str>,
    summary: JsonReportSummary,
    connected_flow_findings: &'a [ConnectedFlowFinding],
    subsystem_rollups: &'a [SubsystemRollup],
    slop_cases: &'a [SlopCase],
    stats: &'a RunStats,
}

pub fn build_json_report_string(
    run_report: &RunReport,
    config: &ResolvedConfig,
    has_issues: bool,
    out: Option<&str>,
) -> Result<String, String> {
    let cost_str = calculate_cost(&run_report.stats, config);
    let (kinda, slop, unresolved, rejected, contract_drift) =
        verdict_counts(&run_report.llm_verdicts, &run_report.slop_cases);
    let resolved_methods = run_report
        .stats
        .method_reviews_completed
        .saturating_sub(unresolved);
    let payload = JsonReportPayload {
        schema_version: "sniff-report-v1",
        has_issues,
        report_path: out,
        summary: JsonReportSummary {
            slop,
            kinda_slop: kinda,
            unresolved,
            rejected_by_checks: rejected,
            contract_drift,
            connected_flow_findings: run_report.connected_flow_findings.len(),
            subsystem_rollups: run_report.subsystem_rollups.len(),
            files_scanned: run_report.stats.files_scanned,
            methods_analyzed: run_report.stats.methods_analyzed,
            methods_resolved: resolved_methods,
            estimated_cost: cost_str,
        },
        connected_flow_findings: &run_report.connected_flow_findings,
        subsystem_rollups: &run_report.subsystem_rollups,
        slop_cases: &run_report.slop_cases,
        stats: &run_report.stats,
    };
    serde_json::to_string_pretty(&payload)
        .map_err(|err| format!("failed to serialize JSON report: {err}"))
}

pub fn render_report(
    run_report: &RunReport,
    config: &ResolvedConfig,
    out: Option<&str>,
) -> Result<(), String> {
    render_report_with_format(run_report, config, false, out, ReportFormat::Md)
}

pub fn render_report_with_format(
    run_report: &RunReport,
    config: &ResolvedConfig,
    has_issues: bool,
    out: Option<&str>,
    format: ReportFormat,
) -> Result<(), String> {
    match format {
        ReportFormat::Md => {
            let cost_str = calculate_cost(&run_report.stats, config);

            if let Some(out_path) = out {
                write_markdown_report(run_report, out_path, &cost_str)?;
            }

            print_summary(
                &run_report.stats,
                &run_report.llm_verdicts,
                &run_report.slop_cases,
                run_report.connected_flow_findings.len(),
                &cost_str,
                out,
            );
            Ok(())
        }
        ReportFormat::Json => {
            let json = build_json_report_string(run_report, config, has_issues, out)?;
            if let Some(out_path) = out {
                std::fs::write(out_path, format!("{json}\n"))
                    .map_err(|err| format!("failed to write JSON report {out_path}: {err}"))?;
                eprintln!("Report written to {out_path}");
            }
            println!("{json}");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report_types::{ConnectedFlowEvidence, ConnectedFlowTrack};

    #[test]
    fn json_report_includes_schema_summary_and_connected_flow_findings() {
        let report = RunReport {
            static_flags: Vec::new(),
            file_verdicts: Vec::new(),
            llm_verdicts: Vec::new(),
            method_review_records: Vec::new(),
            slop_cases: Vec::new(),
            subsystem_rollups: Vec::new(),
            connected_flow_findings: vec![ConnectedFlowFinding {
                track: ConnectedFlowTrack::BrokenAssumptionOrSilentFailure,
                severity: "high".to_string(),
                flow_root: "src/fetch.ts:36::createFetch".to_string(),
                title: "Dead abortTimeout cleanup".to_string(),
                mechanism: "abortTimeout is never assigned".to_string(),
                involved_methods: vec!["src/fetch.ts:89::$fetchRaw".to_string()],
                evidence: vec![ConnectedFlowEvidence {
                    file_path: "src/fetch.ts".to_string(),
                    start_line: 169,
                    end_line: 198,
                    quote: "let abortTimeout".to_string(),
                }],
                contract_boundary: "createFetch".to_string(),
                proposed_fix: "remove dead cleanup".to_string(),
                verifier_note: "confirmed".to_string(),
            }],
            stats: RunStats {
                files_scanned: 9,
                methods_analyzed: 28,
                method_reviews_completed: 28,
                ..RunStats::default()
            },
        };
        let json_str = build_json_report_string(
            &report,
            &ResolvedConfig::default(),
            true,
            Some("sniff-report.json"),
        )
        .expect("serialize json report");
        let parsed: serde_json::Value = serde_json::from_str(&json_str).expect("valid json");
        assert_eq!(parsed["schema_version"], "sniff-report-v1");
        assert_eq!(parsed["has_issues"], true);
        assert_eq!(parsed["summary"]["connected_flow_findings"], 1);
        assert_eq!(parsed["summary"]["files_scanned"], 9);
        assert_eq!(
            parsed["connected_flow_findings"][0]["title"],
            "Dead abortTimeout cleanup"
        );
    }
}
