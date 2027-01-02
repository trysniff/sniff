use crate::engine::pipeline::{CheckMode, ScanOptions, run_cli_scan, run_doctor};
use crate::engine::report::ReportFormat;
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};

fn parse_budget_usd(value: &str) -> Result<f64, String> {
    let budget = value
        .trim()
        .parse::<f64>()
        .map_err(|_| "budget must be a number in USD".to_string())?;
    if !budget.is_finite() || budget < 0.0 {
        return Err("budget must be a finite, non-negative number in USD".to_string());
    }
    Ok(budget)
}

fn parse_max_queries(value: &str) -> Result<usize, String> {
    let parsed = value
        .trim()
        .parse::<usize>()
        .map_err(|_| "max queries must be a positive integer".to_string())?;
    if parsed == 0 {
        return Err("max queries must be at least 1".to_string());
    }
    Ok(parsed)
}

pub fn sanitize_terminal_error(text: &str) -> String {
    crate::engine::report::strip_terminal_controls(text)
}

#[derive(Parser, Debug)]
#[command(name = "sniff")]
#[command(version)]
#[command(
    about = "Find broken contracts and structural slop in Python, TypeScript/JavaScript, and Rust codebases.",
    long_about = None
)]
pub struct CliArgs {
    #[command(subcommand)]
    pub command: Option<CliCommand>,

    #[arg(help = "target directory or file to scan [default: .]")]
    pub path: Option<String>,

    #[arg(long, global = true, help = "do not load .env files")]
    pub skip_dotenv: bool,

    #[arg(
        long,
        value_name = "REV",
        conflicts_with = "since",
        help = "scope reported findings to files changed relative to this git revision (still indexes the full repository)"
    )]
    pub diff: Option<String>,

    #[arg(
        long,
        value_name = "REV",
        help = "report only findings newly introduced or grown (new duplicated copies) since this git revision; stays silent otherwise"
    )]
    pub since: Option<String>,

    #[arg(
        long,
        value_name = "PATH",
        help = "scope reported findings to files matching this path (repeatable; still indexes the full repository)"
    )]
    pub only: Vec<String>,

    #[arg(
        long,
        value_enum,
        help = "which checks to run: all (broken contracts + structural slop), contracts, or slop [default: all]"
    )]
    pub check: Option<CheckMode>,

    #[arg(
        long,
        help = "run deterministic static analysis only at $0 LLM cost (no API key required)"
    )]
    pub offline: bool,

    #[arg(
        long,
        help = "also include exploratory heuristics (S5, S7, B1-B3), online open-boundary contract probes (OPEN), and in --offline mode unverified contract probes (A3, D1, D3, ResourceLeak)"
    )]
    pub include_open: bool,

    #[arg(
        long,
        help = "enable online Type-4 semantic reinvention checks (S10: same job written differently across files; requires an API key)"
    )]
    pub semantic: bool,

    #[arg(
        long,
        value_name = "N",
        value_parser = parse_max_queries,
        help = "maximum number of binary oracle queries per scan [default: 60]"
    )]
    pub max_queries: Option<usize>,

    #[arg(
        long,
        allow_hyphen_values = true,
        value_parser = parse_budget_usd,
        help = "stop admitting additional oracle queries once cumulative estimated cost reaches this USD limit"
    )]
    pub budget_usd: Option<f64>,

    #[arg(
        long,
        global = true,
        value_enum,
        default_value_t = ReportFormat::Md,
        help = "output format: md (default; scans write sniff-report.md) or json (scans write sniff-report.json and print JSON; doctor prints JSON)"
    )]
    pub format: ReportFormat,

    #[arg(
        long,
        value_name = "FILE",
        help = "write the report to this file path instead of sniff-report.md / sniff-report.json"
    )]
    pub output: Option<PathBuf>,

    #[arg(
        long,
        value_name = "FILE",
        help = "suppress findings already recorded in this JSON baseline snapshot"
    )]
    pub baseline: Option<PathBuf>,

    #[arg(
        long,
        value_name = "FILE",
        help = "write surfaced findings as a JSON baseline snapshot to this file path"
    )]
    pub write_baseline: Option<PathBuf>,
}

impl CliArgs {
    pub fn is_json_output(&self) -> bool {
        self.format == ReportFormat::Json
    }
}

#[derive(Subcommand, Debug)]
pub enum CliCommand {
    /// Validate configuration, source discovery, and oracle readiness without sending requests.
    Doctor {
        #[arg(default_value = ".")]
        path: String,
    },
}

pub fn run(args: CliArgs) -> Result<i32, Box<dyn std::error::Error>> {
    if args.command.is_some() {
        if args.path.is_some() {
            return Err(
                "positional path must be passed after `doctor` (e.g. `sniff doctor <path>`)".into(),
            );
        }
        if args.diff.is_some() || !args.only.is_empty() {
            return Err("--diff and --only are only valid for a scan".into());
        }
        if args.since.is_some() {
            return Err("--since is only valid for a scan".into());
        }
        if args.budget_usd.is_some() {
            return Err("--budget-usd is only valid for a scan".into());
        }
        if args.baseline.is_some() || args.write_baseline.is_some() {
            return Err("--baseline and --write-baseline are only valid for a scan".into());
        }
        if args.semantic {
            return Err("--semantic is only valid for a scan".into());
        }
        if args.offline {
            return Err("--offline is only valid for a scan".into());
        }
        if args.include_open {
            return Err("--include-open is only valid for a scan".into());
        }
        if args.check.is_some() {
            return Err("--check is only valid for a scan".into());
        }
        if args.max_queries.is_some() {
            return Err("--max-queries is only valid for a scan".into());
        }
        if args.output.is_some() {
            return Err("--output is only valid for a scan".into());
        }
    }

    match args.command {
        Some(CliCommand::Doctor { path }) => {
            run_doctor(Path::new(&path), args.skip_dotenv, args.format)
        }
        None => {
            let target = args.path.as_deref().unwrap_or(".");
            let opts = ScanOptions {
                target_path: PathBuf::from(target),
                diff: args.diff,
                since: args.since,
                only: args.only,
                check: args.check.unwrap_or(CheckMode::All),
                offline: args.offline,
                include_open: args.include_open,
                semantic: args.semantic,
                format: args.format,
                output: args.output,
                baseline: args.baseline,
                write_baseline: args.write_baseline,
                max_queries: args.max_queries.unwrap_or(60),
                budget_usd: args.budget_usd,
                skip_dotenv: args.skip_dotenv,
            };
            run_cli_scan(&opts)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CheckMode, CliArgs, CliCommand, ReportFormat};
    use clap::Parser;
    use std::path::Path;

    #[test]
    fn parses_doctor_subcommand() {
        let args = CliArgs::try_parse_from(["sniff", "doctor", "repo"]).expect("doctor args");
        assert!(matches!(args.command, Some(CliCommand::Doctor { path }) if path == "repo"));
    }

    #[test]
    fn parses_non_negative_scan_budget() {
        let args = CliArgs::try_parse_from(["sniff", "repo", "--budget-usd", "0.75"])
            .expect("budget args");
        assert_eq!(args.budget_usd, Some(0.75));
    }

    #[test]
    fn rejects_negative_and_non_finite_scan_budgets() {
        for value in ["-0.01", "NaN", "inf", "-inf"] {
            let error = CliArgs::try_parse_from(["sniff", "--budget-usd", value])
                .expect_err("invalid budget must not parse");
            assert_eq!(error.kind(), clap::error::ErrorKind::ValueValidation);
        }
    }

    #[test]
    fn rejects_zero_max_queries() {
        let error = CliArgs::try_parse_from(["sniff", "--max-queries", "0"])
            .expect_err("zero max_queries must not parse");
        assert_eq!(error.kind(), clap::error::ErrorKind::ValueValidation);
    }

    #[test]
    fn parses_diff_and_repeatable_only_scope_flags() {
        let args = CliArgs::try_parse_from([
            "sniff",
            "--diff",
            "main",
            "--only",
            "src/api.ts",
            "--only",
            "src/core",
            "repo",
        ])
        .expect("scoped scan args");

        assert_eq!(args.diff.as_deref(), Some("main"));
        assert_eq!(args.only, vec!["src/api.ts", "src/core"]);
        assert_eq!(args.path.as_deref(), Some("repo"));
        assert_eq!(args.format, ReportFormat::Md);
    }

    #[test]
    fn parses_offline_check_mode_max_queries_and_format() {
        let args = CliArgs::try_parse_from([
            "sniff",
            "--offline",
            "--check",
            "contracts",
            "--max-queries",
            "25",
            "--output",
            "out.json",
            "--format",
            "json",
            "repo",
        ])
        .expect("scan flags");

        assert!(args.offline);
        assert_eq!(args.check, Some(CheckMode::Contracts));
        assert_eq!(args.max_queries, Some(25));
        assert_eq!(args.output.as_deref(), Some(Path::new("out.json")));
        assert_eq!(args.format, ReportFormat::Json);
    }

    #[test]
    fn parses_baseline_and_include_open_flags() {
        let args = CliArgs::try_parse_from([
            "sniff",
            "--offline",
            "--include-open",
            "--baseline",
            "base.json",
            "--write-baseline",
            "next.json",
            "repo",
        ])
        .expect("baseline flags");

        assert!(args.offline);
        assert!(args.include_open);
        assert_eq!(args.baseline.as_deref(), Some(Path::new("base.json")));
        assert_eq!(args.write_baseline.as_deref(), Some(Path::new("next.json")));
    }

    #[test]
    fn parses_since_delta_flag() {
        let args =
            CliArgs::try_parse_from(["sniff", "--since", "HEAD~15", "--check", "slop", "repo"])
                .expect("since args");
        assert_eq!(args.since.as_deref(), Some("HEAD~15"));
        assert_eq!(args.check, Some(CheckMode::Slop));
        assert_eq!(args.path.as_deref(), Some("repo"));
        assert!(!args.semantic);
    }

    #[test]
    fn parses_semantic_opt_in_flag() {
        let args = CliArgs::try_parse_from(["sniff", "--semantic", "--check", "slop", "repo"])
            .expect("semantic args");
        assert!(args.semantic);
        assert_eq!(args.check, Some(CheckMode::Slop));
    }

    #[test]
    fn rejects_combining_diff_and_since() {
        let err = CliArgs::try_parse_from(["sniff", "--diff", "main", "--since", "HEAD~5", "repo"])
            .expect_err("--diff and --since must conflict");
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn doctor_rejects_scan_only_flags() {
        let cases: &[(&[&str], &str)] = &[
            (&["sniff", "repo", "doctor"], "after `doctor`"),
            (&["sniff", "--offline", "doctor"], "--offline"),
            (&["sniff", "--include-open", "doctor"], "--include-open"),
            (&["sniff", "--check", "all", "doctor"], "--check"),
            (&["sniff", "--max-queries", "60", "doctor"], "--max-queries"),
            (&["sniff", "--output", "out.md", "doctor"], "--output"),
        ];
        for (argv, expected) in cases {
            let args = CliArgs::try_parse_from(*argv).expect("clap parse");
            let err = super::run(args).expect_err("doctor must reject scan-only flag");
            assert!(
                err.to_string().contains(expected),
                "expected `{expected}` in error `{err}`"
            );
        }
    }
}
