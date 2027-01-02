//! Structured Markdown and JSON reporting for the Mini-RVSDG contract & structural slop engine.

use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum ReportFormat {
    #[default]
    Md,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingTier {
    Critical,
    High,
    Medium,
    Low,
}

impl FindingTier {
    pub fn label(self) -> &'static str {
        match self {
            FindingTier::Critical => "CRITICAL",
            FindingTier::High => "HIGH",
            FindingTier::Medium => "MEDIUM",
            FindingTier::Low => "LOW",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingCategory {
    Contract,
    Slop,
}

impl FindingCategory {
    pub fn label(self) -> &'static str {
        match self {
            FindingCategory::Contract => "Broken Contract",
            FindingCategory::Slop => "Structural Slop",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VerificationMode {
    Deterministic,
    OracleVerified,
    OfflineCandidate,
}

impl VerificationMode {
    pub fn label(self) -> &'static str {
        match self {
            VerificationMode::Deterministic => "Deterministic Proof",
            VerificationMode::OracleVerified => "Verified",
            VerificationMode::OfflineCandidate => "Offline Candidate",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub tier: FindingTier,
    pub category: FindingCategory,
    pub kind: String,
    pub verification: VerificationMode,
    pub confidence: String,
    pub file: String,
    pub line: usize,
    pub end_line: usize,
    pub function: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secondary_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secondary_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secondary_function: Option<String>,
    pub proof_fact: String,
    pub detail: String,
    pub actionable_fix: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanStats {
    pub files_indexed: usize,
    pub files_in_scope: usize,
    pub functions_indexed: usize,
    pub unsat_killed: usize,
    pub sat_proven: usize,
    pub oracle_queries_sent: usize,
    pub oracle_rejected: usize,
    pub oracle_errors: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_oracle_error: Option<String>,
    pub prompt_tokens: usize,
    pub completion_tokens: usize,
    pub estimated_cost_usd: f64,
    pub elapsed_ms: u128,
    pub offline: bool,
    pub budget_paused: bool,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub suppressed: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub open_boundaries_skipped: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub files_skipped_unreadable_or_large: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub files_failed_parse: usize,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub schema_version: u32,
    pub tool_version: String,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    pub stats: ScanStats,
    pub findings: Vec<Finding>,
}

impl ScanReport {
    pub fn count_by_tier(&self, tier: FindingTier) -> usize {
        self.findings.iter().filter(|f| f.tier == tier).count()
    }

    pub fn count_by_category(&self, cat: FindingCategory) -> usize {
        self.findings.iter().filter(|f| f.category == cat).count()
    }
}

pub fn render_json(report: &ScanReport) -> Result<String, String> {
    serde_json::to_string_pretty(report).map_err(|err| format!("failed to serialize JSON: {err}"))
}

/// Return `true` when an `s8-duplicated-knowledge` proof fact describes a small 2-file pattern
/// (2-file regex/value set or 2-file 4-field schema) rather than a 3+ file spread or 5+ field schema.
pub(crate) fn is_minor_s8_proof(proof_fact: &str) -> bool {
    if proof_fact.starts_with("[Grew ") {
        return false;
    }
    let files = extract_leading_count_before(proof_fact, " files");
    if files.is_some_and(|n| n >= 3) {
        return false;
    }
    let fields = extract_leading_count_before(proof_fact, " identical fields");
    fields.is_none_or(|n| n < 5)
}

fn extract_leading_count_before(text: &str, marker: &str) -> Option<usize> {
    let idx = text.find(marker)?;
    let prefix = text[..idx].trim_end();
    let digits: String = prefix
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<usize>().ok()
    }
}

fn is_minor_offline_candidate(f: &Finding) -> bool {
    if f.verification != VerificationMode::OfflineCandidate || f.category != FindingCategory::Slop {
        return false;
    }
    if f.proof_fact.starts_with("[Grew ") {
        return false;
    }
    match f.kind.as_str() {
        "s8-duplicated-knowledge" => is_minor_s8_proof(&f.proof_fact),
        "s1-passthrough-wrapper"
        | "s5-ceremony-compression"
        | "s7-single-impl-abstraction"
        | "b1-control-flag-spaghetti"
        | "b2-mixed-concerns"
        | "b3-wheel-reinvention" => true,
        _ => false,
    }
}

/// Render a concise, scannable plain-text view of findings for interactive terminal output.
pub fn render_terminal(report: &ScanReport, max_items: usize) -> String {
    let (primary, minor): (Vec<&Finding>, Vec<&Finding>) = report
        .findings
        .iter()
        .partition(|f| !is_minor_offline_candidate(f));

    let (display_list, tucked_minor) = if primary.is_empty() {
        (minor, 0usize)
    } else {
        (primary, minor.len())
    };

    let mut out = String::new();
    let shown = display_list.len().min(max_items);
    for f in display_list.iter().take(shown) {
        let safe_kind = strip_terminal_controls(&f.kind);
        let safe_file = strip_terminal_controls(&f.file);
        let safe_fn = strip_terminal_controls(&f.function);
        let loc = match (&f.secondary_file, f.secondary_line) {
            (Some(sf), Some(sl)) => {
                let safe_sf = strip_terminal_controls(sf);
                format!("{safe_file}:{} ({safe_fn}) <-> {safe_sf}:{sl}", f.line)
            }
            _ => format!("{safe_file}:{} ({safe_fn})", f.line),
        };
        let badge = if f.verification == VerificationMode::OfflineCandidate {
            "UNVERIFIED"
        } else {
            f.tier.label()
        };
        let _ = writeln!(out, "[{badge}] {safe_kind}  {loc}");
        let fact = sanitize_single_line(&f.proof_fact);
        if !fact.is_empty() {
            let _ = writeln!(out, "  {fact}");
        }
        if f.verification == VerificationMode::OracleVerified {
            let detail = sanitize_single_line(&f.detail);
            if !detail.is_empty() {
                let _ = writeln!(out, "  Why: {detail}");
            }
            let fix = sanitize_single_line(&f.actionable_fix);
            if !fix.is_empty() {
                let _ = writeln!(out, "  Fix: {fix}");
            }
        }
        let _ = writeln!(out);
    }
    let extra_primary = display_list.len().saturating_sub(shown);
    match (extra_primary, tucked_minor) {
        (0, 0) => {}
        (p, 0) => {
            let _ = writeln!(out, "... and {p} more finding(s) in the report file.");
        }
        (0, m) => {
            let _ = writeln!(out, "+ {m} minor candidate(s) in the report file.");
        }
        (p, m) => {
            let _ = writeln!(
                out,
                "... and {p} more finding(s) + {m} minor candidate(s) in the report file."
            );
        }
    }
    out
}

pub fn render_markdown(report: &ScanReport) -> String {
    let mut out = String::new();
    let contracts = report.count_by_category(FindingCategory::Contract);
    let slop = report.count_by_category(FindingCategory::Slop);
    let crit = report.count_by_tier(FindingTier::Critical);
    let high = report.count_by_tier(FindingTier::High);
    let med = report.count_by_tier(FindingTier::Medium);
    let low = report.count_by_tier(FindingTier::Low);

    let _ = writeln!(out, "# Sniff Report");
    let _ = writeln!(out);
    let _ = writeln!(out, "- **Target:** {}", md_inline_code(&report.target));
    if let Some(scope) = &report.scope {
        let _ = writeln!(out, "- **Scope:** {}", sanitize_md_prose(scope));
    }
    let _ = writeln!(
        out,
        "- **Mode:** {}",
        if report.stats.offline {
            "Offline ($0 deterministic)"
        } else {
            "Verified (RVSDG static proofs + binary oracle)"
        }
    );
    let _ = writeln!(
        out,
        "- **Indexed:** {} files ({} in scope), {} functions in {:.2}s",
        report.stats.files_indexed,
        report.stats.files_in_scope,
        report.stats.functions_indexed,
        report.stats.elapsed_ms as f64 / 1000.0
    );
    if report.stats.files_failed_parse > 0 || report.stats.files_skipped_unreadable_or_large > 0 {
        let _ = writeln!(
            out,
            "- **Skipped files:** {} parse error(s), {} unreadable/generated/oversized",
            report.stats.files_failed_parse, report.stats.files_skipped_unreadable_or_large
        );
    }
    let _ = writeln!(
        out,
        "- **Static Pruning:** {} sites proved safe (`UNSAT`) at $0 | {} deterministic `SAT` witnesses",
        report.stats.unsat_killed, report.stats.sat_proven
    );
    if !report.stats.offline {
        let _ = writeln!(
            out,
            "- **Oracle:** {} queries ({} rejected, {} errors) | {} in / {} out tokens (~${:.4})",
            report.stats.oracle_queries_sent,
            report.stats.oracle_rejected,
            report.stats.oracle_errors,
            report.stats.prompt_tokens,
            report.stats.completion_tokens,
            report.stats.estimated_cost_usd
        );
    }
    if report.stats.budget_paused {
        let _ = writeln!(
            out,
            "- **Budget:** Stopped admitting additional oracle queries after reaching `--budget-usd`."
        );
    }
    let _ = writeln!(
        out,
        "- **Findings:** {} total ({contracts} broken contracts, {slop} structural slop) — {} critical, {} high, {} medium, {} low",
        report.findings.len(),
        crit,
        high,
        med,
        low
    );
    let _ = writeln!(out);

    if report.findings.is_empty() {
        let incomplete =
            !report.stats.offline && (report.stats.oracle_errors > 0 || report.stats.budget_paused);
        if incomplete {
            let mut reasons = Vec::new();
            if report.stats.budget_paused {
                reasons.push("oracle verification paused at the `--budget-usd` limit".to_string());
            }
            if report.stats.oracle_errors > 0 {
                reasons.push(format!(
                    "{} oracle request(s) failed",
                    report.stats.oracle_errors
                ));
            }
            let _ = writeln!(
                out,
                "**Incomplete verification:** No verified findings were reported, but verification did not complete ({}).",
                reasons.join("; ")
            );
        } else {
            let _ = writeln!(
                out,
                "No verified contract violations or structural slop findings detected."
            );
        }
        return out;
    }

    // Tiered summary table
    let _ = writeln!(out, "## Summary Table");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Tier | Category | Kind | Location | Verification | Summary |"
    );
    let _ = writeln!(out, "|---|---|---|---|---|---|");
    for f in &report.findings {
        let loc = match (&f.secondary_file, f.secondary_line) {
            (Some(sf), Some(sl)) => format!(
                "{} <-> {}",
                md_table_code(&format!("{}:{}", f.file, f.line)),
                md_table_code(&format!("{sf}:{sl}"))
            ),
            _ => md_table_code(&format!("{}:{}", f.file, f.line)),
        };
        let summary = sanitize_table_cell(&f.proof_fact, 140);
        let _ = writeln!(
            out,
            "| **{}** | {} | {} | {} | {} | {} |",
            f.tier.label(),
            f.category.label(),
            md_table_code(&f.kind),
            loc,
            f.verification.label(),
            summary
        );
    }
    let _ = writeln!(out);

    // Section 1: Broken Contracts
    let contract_items: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.category == FindingCategory::Contract)
        .collect();
    if !contract_items.is_empty() {
        let _ = writeln!(out, "## Broken Contracts ({})", contract_items.len());
        let _ = writeln!(out);
        for f in contract_items {
            write_finding_detail(&mut out, f);
        }
    }

    // Section 2: Structural Slop
    let slop_items: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.category == FindingCategory::Slop)
        .collect();
    if !slop_items.is_empty() {
        let _ = writeln!(out, "## Structural Slop ({})", slop_items.len());
        let _ = writeln!(out);
        for f in slop_items {
            write_finding_detail(&mut out, f);
        }
    }

    out
}

fn write_finding_detail(out: &mut String, f: &Finding) {
    let _ = writeln!(
        out,
        "### [{}] {} — {} ({})",
        f.tier.label(),
        md_inline_code(&f.kind),
        md_inline_code(&format!("{}:{}", f.file, f.line)),
        md_inline_code(&f.function)
    );
    let _ = writeln!(out);
    if let (Some(sf), Some(sl)) = (&f.secondary_file, f.secondary_line) {
        let sfn = f.secondary_function.as_deref().unwrap_or("");
        if sfn.is_empty() {
            let _ = writeln!(
                out,
                "- **Related location:** {}",
                md_inline_code(&format!("{sf}:{sl}"))
            );
        } else {
            let _ = writeln!(
                out,
                "- **Related location:** {} ({})",
                md_inline_code(&format!("{sf}:{sl}")),
                md_inline_code(sfn)
            );
        }
    }
    let _ = writeln!(
        out,
        "- **Verification:** {} (confidence: {})",
        f.verification.label(),
        md_inline_code(&f.confidence)
    );
    let _ = writeln!(
        out,
        "- **Proof fact:** {}",
        sanitize_md_prose(&f.proof_fact)
    );
    if !f.detail.trim().is_empty() {
        let _ = writeln!(
            out,
            "- **Analysis:** {}",
            sanitize_md_prose(f.detail.trim())
        );
    }
    if !f.actionable_fix.trim().is_empty() {
        let label = if f.category == FindingCategory::Contract {
            "Trigger / Fix"
        } else {
            "Actionable Fix"
        };
        let _ = writeln!(
            out,
            "- **{label}:** {}",
            sanitize_md_prose(f.actionable_fix.trim())
        );
    }
    let _ = writeln!(out);
}

/// Strip ANSI CSI/OSC escape sequences, C0/C1 control characters, and Unicode bidi overrides
/// so untrusted code or LLM text cannot spoof terminal output.
pub(crate) fn strip_terminal_controls(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\x1b' {
            i += 1;
            if i < chars.len() && chars[i] == '[' {
                // CSI sequence: ESC [ ... final byte 0x40..=0x7E
                i += 1;
                while i < chars.len() && !('\x40'..='\x7e').contains(&chars[i]) {
                    i += 1;
                }
                if i < chars.len() {
                    i += 1;
                }
            } else if i < chars.len() && chars[i] == ']' {
                // OSC sequence: ESC ] ... BEL or ST (ESC \)
                i += 1;
                while i < chars.len() {
                    if chars[i] == '\x07' {
                        i += 1;
                        break;
                    }
                    if chars[i] == '\x1b' && i + 1 < chars.len() && chars[i + 1] == '\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
            } else if i < chars.len() {
                i += 1;
            }
            continue;
        }
        let is_bidi = matches!(
            ch,
            '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        );
        if is_bidi {
            i += 1;
            continue;
        }
        if ch == '\n' || ch == '\r' || ch == '\t' {
            out.push(' ');
            i += 1;
            continue;
        }
        if ch.is_control() {
            i += 1;
            continue;
        }
        out.push(ch);
        i += 1;
    }
    out
}

fn md_inline_code(text: &str) -> String {
    md_inline_code_inner(text, false)
}

fn md_table_code(text: &str) -> String {
    md_inline_code_inner(text, true)
}

fn push_html_code_content(out: &mut String, inner: &str) {
    out.push_str("<code>");
    for ch in inner.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\\' => out.push_str("&#92;"),
            '|' => out.push_str("&#124;"),
            '`' => out.push_str("&#96;"),
            '[' => out.push_str("&#91;"),
            ']' => out.push_str("&#93;"),
            '*' => out.push_str("&#42;"),
            '_' => out.push_str("&#95;"),
            '~' => out.push_str("&#126;"),
            _ => out.push(ch),
        }
    }
    out.push_str("</code>");
}

fn md_inline_code_inner(text: &str, escape_pipe: bool) -> String {
    let clean = strip_terminal_controls(text);
    if clean.is_empty() {
        return "<code></code>".to_string();
    }
    if clean.contains('<') || clean.contains('>') || (escape_pipe && clean.contains('|')) {
        let mut out = String::with_capacity(clean.len() + 16);
        push_html_code_content(&mut out, &clean);
        return out;
    }
    let mut max_run = 0usize;
    let mut cur = 0usize;
    for ch in clean.chars() {
        if ch == '`' {
            cur += 1;
            max_run = max_run.max(cur);
        } else {
            cur = 0;
        }
    }
    let fence = "`".repeat(max_run + 1);
    if clean.starts_with('`')
        || clean.ends_with('`')
        || clean.starts_with(' ')
        || clean.ends_with(' ')
    {
        format!("{fence} {clean} {fence}")
    } else {
        format!("{fence}{clean}{fence}")
    }
}

fn sanitize_md_prose(text: &str) -> String {
    sanitize_md_prose_inner(text, false)
}

/// Escape `<` and `>` in plain Markdown prose. Inline backtick code spans containing `<` or `>`
/// (or `|` in table cells) are rendered as HTML `<code>...</code>` with HTML + Markdown inline
/// syntax entity-escaped so generics like `` `Result<Vec<_>, Option<_>>` `` render cleanly without
/// literal `&lt;`, stray `<em>` emphasis, or raw HTML breakout tags like `</details>` / `<script>`.
fn sanitize_md_prose_inner(text: &str, in_table_cell: bool) -> String {
    let clean = strip_terminal_controls(text);
    let bytes = clean.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n + 16);
    let mut prose_start = 0usize;
    let mut i = 0usize;

    let push_escaped_prose = |out: &mut String, seg: &str| {
        for ch in seg.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '`' => out.push_str("\\`"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '[' => out.push_str("\\["),
                ']' => out.push_str("\\]"),
                '!' => out.push_str("\\!"),
                '|' if in_table_cell => out.push_str("\\|"),
                _ => out.push(ch),
            }
        }
    };

    let push_html_code = |out: &mut String, raw_span: &str, tick_len: usize| {
        let mut inner = &raw_span[tick_len..raw_span.len() - tick_len];
        if inner.len() >= 2
            && inner.starts_with(' ')
            && inner.ends_with(' ')
            && !inner.trim().is_empty()
        {
            inner = &inner[1..inner.len() - 1];
        }
        push_html_code_content(out, inner);
    };

    while i < n {
        if bytes[i] != b'`' {
            i += 1;
            continue;
        }
        let mut bs = 0usize;
        let mut j = i;
        while j > 0 && bytes[j - 1] == b'\\' {
            bs += 1;
            j -= 1;
        }
        if bs % 2 == 1 {
            i += 1;
            continue;
        }
        let mut run_end = i;
        while run_end < n && bytes[run_end] == b'`' {
            run_end += 1;
        }
        let tick_len = run_end - i;
        let mut search = run_end;
        let mut close_end = None;
        while search < n {
            if bytes[search] != b'`' {
                search += 1;
                continue;
            }
            let mut c_end = search;
            while c_end < n && bytes[c_end] == b'`' {
                c_end += 1;
            }
            if c_end - search == tick_len {
                close_end = Some(c_end);
                break;
            }
            search = c_end;
        }
        if let Some(ce) = close_end {
            if i > prose_start {
                push_escaped_prose(&mut out, &clean[prose_start..i]);
            }
            let span = &clean[i..ce];
            if span.contains('<') || span.contains('>') || (in_table_cell && span.contains('|')) {
                push_html_code(&mut out, span, tick_len);
            } else {
                out.push_str(span);
            }
            i = ce;
            prose_start = ce;
        } else {
            i = run_end;
        }
    }
    if prose_start < n {
        push_escaped_prose(&mut out, &clean[prose_start..]);
    }
    out
}

fn sanitize_table_cell(text: &str, max_chars: usize) -> String {
    // Normalize whitespace and truncate BEFORE Markdown/HTML conversion so we never slice
    // mid-`<code>` tag or mid-HTML entity.
    let collapsed = strip_terminal_controls(text)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let clipped = if collapsed.chars().count() <= max_chars {
        collapsed
    } else {
        let prefix: String = collapsed
            .chars()
            .take(max_chars.saturating_sub(1))
            .collect();
        format!("{prefix}…")
    };
    sanitize_md_prose_inner(&clipped, true)
}

fn sanitize_single_line(text: &str) -> String {
    const MAX_CHARS: usize = 220;
    let stripped = strip_terminal_controls(text);
    let collapsed: String = stripped.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= MAX_CHARS {
        collapsed
    } else {
        let prefix: String = collapsed
            .chars()
            .take(MAX_CHARS.saturating_sub(1))
            .collect();
        format!("{prefix}…")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_finding(id: &str, verification: VerificationMode) -> Finding {
        Finding {
            id: id.to_string(),
            tier: FindingTier::Low,
            category: FindingCategory::Slop,
            kind: "s9-scattered-helper".to_string(),
            verification,
            confidence: "unverified".to_string(),
            file: "src/a.ts".to_string(),
            line: 12,
            end_line: 18,
            function: "isRecord".to_string(),
            secondary_file: Some("src/b.ts".to_string()),
            secondary_line: Some(4),
            secondary_function: Some("isRecord".to_string()),
            proof_fact: "Scattered helper `isRecord` duplicated across 3 files.".to_string(),
            detail: "Verified detail".to_string(),
            actionable_fix: "Extract into shared helper.".to_string(),
        }
    }

    #[test]
    fn render_terminal_shows_findings_and_overflow_count() {
        let report = ScanReport {
            schema_version: 1,
            tool_version: "0.5.1".to_string(),
            target: ".".to_string(),
            scope: None,
            stats: ScanStats::default(),
            findings: vec![
                sample_finding("SNF-001", VerificationMode::OfflineCandidate),
                sample_finding("SNF-002", VerificationMode::OracleVerified),
            ],
        };
        let limited = render_terminal(&report, 1);
        assert!(
            limited.contains(
                "[UNVERIFIED] s9-scattered-helper  src/a.ts:12 (isRecord) <-> src/b.ts:4"
            )
        );
        assert!(limited.contains("Scattered helper `isRecord` duplicated across 3 files."));
        assert!(!limited.contains("Why: Verified detail"));
        assert!(limited.contains("... and 1 more finding(s) in the report file."));

        let full = render_terminal(&report, 10);
        assert!(full.contains("[LOW] s9-scattered-helper  src/a.ts:12 (isRecord) <-> src/b.ts:4"));
        assert!(full.contains("Why: Verified detail"));
        assert!(full.contains("Fix: Extract into shared helper."));
        assert!(!full.contains("more finding(s)"));
    }

    #[test]
    fn render_terminal_tucks_minor_offline_candidates_when_primary_findings_exist() {
        let primary = sample_finding("SNF-001", VerificationMode::OfflineCandidate);
        let mut minor_s8 = sample_finding("SNF-002", VerificationMode::OfflineCandidate);
        minor_s8.kind = "s8-duplicated-knowledge".to_string();
        minor_s8.proof_fact =
            "Duplicated value set (2 files): ['down', 'enter', 'up'] declared across a.ts, b.ts"
                .to_string();
        let mut major_s8 = sample_finding("SNF-003", VerificationMode::OfflineCandidate);
        major_s8.kind = "s8-duplicated-knowledge".to_string();
        major_s8.proof_fact =
            "Duplicated schema (2 files, 9 identical fields): `DiagA / DiagB` across a.ts, b.ts"
                .to_string();
        let mut minor_s1 = sample_finding("SNF-004", VerificationMode::OfflineCandidate);
        minor_s1.kind = "s1-passthrough-wrapper".to_string();

        let report = ScanReport {
            schema_version: 1,
            tool_version: "0.5.3".to_string(),
            target: ".".to_string(),
            scope: None,
            stats: ScanStats::default(),
            findings: vec![primary, major_s8, minor_s8.clone(), minor_s1],
        };
        let out = render_terminal(&report, 20);
        assert!(out.contains("s9-scattered-helper"));
        assert!(out.contains("DiagA / DiagB"));
        assert!(!out.contains("'down', 'enter', 'up'"));
        assert!(!out.contains("s1-passthrough-wrapper"));
        assert!(out.contains("+ 2 minor candidate(s) in the report file."));

        // If a repo only has minor candidates, still show them instead of printing nothing.
        let minor_only = ScanReport {
            findings: vec![minor_s8],
            ..report
        };
        let fallback = render_terminal(&minor_only, 20);
        assert!(fallback.contains("'down', 'enter', 'up'"));
        assert!(!fallback.contains("minor candidate(s)"));
    }

    #[test]
    fn render_markdown_preserves_code_span_generics_and_reports_incomplete_and_skipped_files() {
        let escaped = sanitize_md_prose(
            "Repeated block (`Result<Vec<_>, Option<_>>`), `</details>`, <script>x</script>, `unclosed <tag>",
        );
        assert!(
            escaped.contains("<code>Result&lt;Vec&lt;&#95;&gt;, Option&lt;&#95;&gt;&gt;</code>"),
            "generics inside inline backticks must render via HTML <code> with inline Markdown syntax escaped: {escaped}"
        );
        assert!(!escaped.contains("`Result&lt;"));
        assert!(!escaped.contains("</details>"));
        assert!(escaped.contains("<code>&lt;/details&gt;</code>"));
        assert!(escaped.contains("&lt;script&gt;x&lt;/script&gt;"));
        assert!(escaped.contains("&lt;tag&gt;"));

        // Truncating a table cell across a generic code span must never leave unclosed `<code>` tags
        // or split HTML entities.
        let cell_long = sanitize_table_cell(
            "Prefix text `.collect::<std::collections::BTreeSet<_>>()` and `a | b` suffix",
            36,
        );
        assert_eq!(
            cell_long.matches("<code>").count(),
            cell_long.matches("</code>").count(),
            "truncated table cell must never leave unclosed <code> tags: {cell_long}"
        );
        assert!(
            !cell_long.ends_with("&l…") && !cell_long.ends_with("&lt…"),
            "truncated table cell must not split HTML entities: {cell_long}"
        );
        let cell_full = sanitize_table_cell("Call `a | b` and `Vec<T>`", 120);
        assert!(cell_full.contains("<code>a &#124; b</code>"));
        assert!(cell_full.contains("<code>Vec&lt;T&gt;</code>"));

        let incomplete_report = ScanReport {
            schema_version: 1,
            tool_version: "0.5.3".to_string(),
            target: ".".to_string(),
            scope: None,
            stats: ScanStats {
                files_indexed: 4,
                files_in_scope: 4,
                functions_indexed: 12,
                offline: false,
                oracle_errors: 1,
                budget_paused: true,
                files_failed_parse: 2,
                files_skipped_unreadable_or_large: 3,
                ..ScanStats::default()
            },
            findings: Vec::new(),
        };
        let md = render_markdown(&incomplete_report);
        assert!(
            md.contains("**Incomplete verification:**"),
            "incomplete online report must not claim clean: {md}"
        );
        assert!(
            !md.contains("No verified contract violations or structural slop findings detected.")
        );
        assert!(
            md.contains("Skipped files:** 2 parse error(s), 3 unreadable/generated/oversized"),
            "skipped file telemetry must be rendered in Markdown: {md}"
        );

        // `md_inline_code` handles empty input and HTML tags without raw breakout.
        assert_eq!(md_inline_code(""), "<code></code>");
        let code_breakout = md_inline_code("a</details><script>x</script>");
        assert!(!code_breakout.contains("</details>"));
        assert!(!code_breakout.contains("<script>"));
        assert!(code_breakout.starts_with("<code>") && code_breakout.ends_with("</code>"));

        // `sanitize_md_prose` escapes Markdown links, image beacons, and backslash-escape bypasses.
        let link_escaped =
            sanitize_md_prose("See [click](https://evil.example) and ![x](https://evil/p.png)");
        assert!(link_escaped.contains("\\[click\\](https://evil.example)"));
        assert!(link_escaped.contains("\\!\\[x\\](https://evil/p.png)"));
        let bs_bypass = sanitize_md_prose(r"See \[click\](https://evil.example)");
        assert!(
            bs_bypass.contains(r"\\\[click\\\](https://evil.example)"),
            "preceding backslash must not unescape brackets: {bs_bypass}"
        );
        let cell_pipe_bypass = sanitize_table_cell(r"foo\|bar", 64);
        assert_eq!(
            cell_pipe_bypass, r"foo\\\|bar",
            "preceding backslash must not unescape table pipe: {cell_pipe_bypass}"
        );
        let backtick_parity = sanitize_md_prose(r"\`a` ![x](https://evil.example/p.png) `");
        assert!(
            backtick_parity.starts_with(r"\\\`a"),
            "escaped backtick in prose must stay escaped after backslash escaping: {backtick_parity}"
        );
        let backtick_link = sanitize_md_prose(r"\`a` [click](https://evil.example) `");
        assert!(
            backtick_link.starts_with(r"\\\`a"),
            "escaped backtick must not flip link code-span parity: {backtick_link}"
        );
    }
}
