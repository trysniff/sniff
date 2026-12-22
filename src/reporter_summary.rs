use crate::report_types::{LLMVerdict, RunStats};
use crate::slop_cases::SlopCase;
use crate::types::FindingTier;

use super::markdown::is_rejected_by_checks;

pub(super) fn verdict_counts(
    verdicts: &[LLMVerdict],
    cases: &[SlopCase],
) -> (usize, usize, usize, usize, usize) {
    let method_verdicts = verdicts
        .iter()
        .filter(|verdict| verdict.check_type == "method")
        .collect::<Vec<_>>();
    let contract_drift_cases = cases
        .iter()
        .filter(|case| {
            matches!(case.tier, FindingTier::Slop | FindingTier::KindaSlop)
                && case.pattern.is_contract_drift()
        })
        .collect::<Vec<_>>();
    let drift_slop = contract_drift_cases
        .iter()
        .filter(|case| case.tier == FindingTier::Slop)
        .count();
    let drift_kinda = contract_drift_cases
        .iter()
        .filter(|case| case.tier == FindingTier::KindaSlop)
        .count();
    let kinda = method_verdicts
        .iter()
        .filter(|verdict| verdict.tier == FindingTier::KindaSlop)
        .count()
        .saturating_sub(drift_kinda);
    let slop = method_verdicts
        .iter()
        .filter(|verdict| verdict.tier == FindingTier::Slop)
        .count()
        .saturating_sub(drift_slop);
    let rejected_cases = cases
        .iter()
        .filter(|case| is_rejected_by_checks(case))
        .collect::<Vec<_>>();
    let rejected_method_verdicts = method_verdicts
        .iter()
        .filter(|verdict| {
            verdict.tier == FindingTier::Unresolved
                && verdict.method_name.as_deref().is_some_and(|method_name| {
                    rejected_cases.iter().any(|case| {
                        case.evidence.iter().any(|evidence| {
                            evidence.file_path == verdict.file_path
                                && evidence.method_name == method_name
                                && evidence.start_line == verdict.start_line
                                && evidence.end_line == verdict.end_line
                        })
                    })
                })
        })
        .count();
    let total_unresolved = method_verdicts
        .iter()
        .filter(|verdict| verdict.tier == FindingTier::Unresolved)
        .count();
    let unresolved = total_unresolved.saturating_sub(rejected_method_verdicts);
    let rejected = rejected_cases.len().max(rejected_method_verdicts);
    (
        kinda,
        slop,
        unresolved,
        rejected,
        contract_drift_cases.len(),
    )
}

pub(super) fn append_footer(
    md_lines: &mut Vec<String>,
    s: &RunStats,
    verdicts: &[LLMVerdict],
    cases: &[SlopCase],
    connected_flow_count: usize,
    cost_str: &str,
) {
    let (kinda, slop, unresolved, rejected, contract_drift) = verdict_counts(verdicts, cases);
    let resolved_methods = s.method_reviews_completed.saturating_sub(unresolved);
    let unresolved_summary = if unresolved == 0 {
        "**Unresolved reviews:** 0".to_string()
    } else {
        format!(
            "**Unresolved reviews:** {} (evidence was insufficient; this is not a clean result)",
            unresolved
        )
    };
    md_lines.extend(vec![
        "---".to_string(),
        format!(
            "**Scanned:** {} files, {} methods",
            s.files_scanned, s.methods_analyzed
        ),
        format!(
            "**AI response coverage:** {} of {} review records emitted, {} missing",
            s.ai_reviews, s.ai_expected_reviews, s.ai_failed_reviews
        ),
        format!(
            "**Trusted method verdicts:** {} of {} resolved, {} unresolved, {} missing",
            resolved_methods, s.method_reviews_expected, unresolved, s.method_review_failures
        ),
        format!(
            "**Compiler semantic coverage:** {} of {} methods",
            s.compiler_methods_covered, s.compiler_methods_expected
        ),
        format!("**Slop findings:** {} slop | {} kinda slop", slop, kinda),
        unresolved_summary,
    ]);
    if contract_drift > 0 {
        md_lines.push(format!(
            "**Cross-file contract drift:** {} (advisory)",
            contract_drift
        ));
    }
    if connected_flow_count > 0 {
        md_lines.push(format!(
            "**Connected flow findings:** {} (skeptic-verified)",
            connected_flow_count
        ));
    }
    if rejected > 0 {
        md_lines.push(format!("**Rejected by checks:** {}", rejected));
    }
    md_lines.extend(vec![
        "**Note:** verdict counts come from exhaustive AI method reviews, not static signals or file-level summaries.".to_string(),
        format!("**Est. Cost:** {}", cost_str),
    ]);
}

pub(super) fn print_summary(
    s: &RunStats,
    verdicts: &[LLMVerdict],
    cases: &[SlopCase],
    connected_flow_count: usize,
    cost_str: &str,
    out: Option<&str>,
) {
    let (kinda, slop, unresolved, rejected, contract_drift) = verdict_counts(verdicts, cases);
    let resolved_methods = s.method_reviews_completed.saturating_sub(unresolved);
    println!("Report written to {}", out.unwrap_or("sniff-report.md"));
    let mut extras = Vec::new();
    if connected_flow_count > 0 {
        extras.push(format!("{connected_flow_count} Connected Flow"));
    }
    if contract_drift > 0 {
        extras.push(format!("{contract_drift} Contract Drift (advisory)"));
    }
    if rejected > 0 {
        extras.push(format!("{rejected} Rejected by checks"));
    }
    if extras.is_empty() {
        println!(
            "Findings: {} Slop, {} Kinda Slop, {} Unresolved",
            slop, kinda, unresolved
        );
    } else {
        println!(
            "Findings: {} Slop, {} Kinda Slop, {} Unresolved, {}",
            slop,
            kinda,
            unresolved,
            extras.join(", ")
        );
    }

    println!(
        "Scanned: {} files, {} methods | AI verdicts: {}/{} resolved, {} unresolved, {} missing | Est. cost: {}",
        s.files_scanned,
        s.methods_analyzed,
        resolved_methods,
        s.method_reviews_expected,
        unresolved,
        s.method_review_failures,
        cost_str
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report_types::LLMVerdict;
    use crate::types::FindingTier;

    fn verdict(file_path: &str, tier: FindingTier) -> LLMVerdict {
        LLMVerdict {
            verdict_type: "method".to_string(),
            file_path: file_path.to_string(),
            method_name: Some("sample".to_string()),
            check_type: "method".to_string(),
            smelly: matches!(tier, FindingTier::Slop | FindingTier::KindaSlop),
            tier,
            cohesive: None,
            name_accurate: None,
            evidence: String::new(),
            reason: String::new(),
            loc: 1,
            start_line: 1,
            end_line: 1,
        }
    }

    #[test]
    fn footer_counts_final_verdicts() {
        let mut lines = Vec::new();
        let stats = RunStats {
            files_scanned: 3,
            methods_analyzed: 7,
            ai_reviews: 3,
            ai_expected_reviews: 3,
            ai_failed_reviews: 0,
            ..RunStats::default()
        };
        let verdicts = vec![
            verdict("a.rs", FindingTier::Clean),
            verdict("b.rs", FindingTier::KindaSlop),
            verdict("c.rs", FindingTier::Slop),
        ];

        append_footer(&mut lines, &stats, &verdicts, &[], 0, "$0.00");

        assert!(
            lines
                .iter()
                .any(|line| line.contains("**Slop findings:** 1 slop | 1 kinda slop")),
            "unexpected footer lines: {lines:?}"
        );
        assert!(
            lines.iter().any(|line| line == "**Unresolved reviews:** 0"),
            "unexpected unresolved summary: {lines:?}"
        );
        assert!(
            lines.iter().any(|line| {
                line.contains("**AI response coverage:** 3 of 3 review records emitted, 0 missing")
            }),
            "unexpected footer lines: {lines:?}"
        );
        assert!(
            lines
                .iter()
                .all(|line| !line.contains("AI Reviews") && !line.contains("AI Failures")),
            "unexpected AI bookkeeping in footer lines: {lines:?}"
        );
    }

    #[test]
    fn footer_warns_only_when_reviews_are_unresolved() {
        let mut lines = Vec::new();
        let stats = RunStats {
            ai_reviews: 1,
            ai_expected_reviews: 1,
            method_reviews_completed: 1,
            method_reviews_expected: 1,
            ..RunStats::default()
        };
        append_footer(
            &mut lines,
            &stats,
            &[verdict("a.rs", FindingTier::Unresolved)],
            &[],
            0,
            "$0.00",
        );

        assert!(lines.iter().any(|line| {
            line == "**Unresolved reviews:** 1 (evidence was insufficient; this is not a clean result)"
        }));
        assert!(lines.iter().any(|line| {
            line == "**Trusted method verdicts:** 0 of 1 resolved, 1 unresolved, 0 missing"
        }));
    }
}
