use crate::formal::pipeline::{CheckMode, ScanOptions, run_cli_scan};
use crate::reporter::ReportFormat;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[path = "cli_pipeline.rs"]
mod pipeline;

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

#[derive(Parser, Debug)]
#[command(name = "sniff")]
#[command(version)]
#[command(
    about = "Find unnecessary or misleading implementation machinery in codebases.",
    long_about = None
)]
pub struct CliArgs {
    #[command(subcommand)]
    pub command: Option<CliCommand>,

    #[arg(default_value = ".")]
    pub path: String,

    #[arg(long, global = true)]
    pub skip_dotenv: bool,

    #[arg(long)]
    pub estimate: bool,

    #[arg(
        long,
        value_name = "REV",
        help = "review only supported files changed relative to this git revision (still indexes the full repository)"
    )]
    pub diff: Option<String>,

    #[arg(
        long,
        value_name = "PATH",
        help = "review only supported files matching this file or directory path (repeatable; still indexes the full repository)"
    )]
    pub only: Vec<String>,

    #[arg(
        long,
        global = true,
        help = "approve an unusually expensive scan without prompting"
    )]
    pub yes: bool,

    #[arg(
        long,
        global = true,
        allow_hyphen_values = true,
        value_parser = parse_budget_usd,
        help = "pause before admitting more paid reviews at this cumulative estimated scan cost"
    )]
    pub budget_usd: Option<f64>,

    #[arg(
        long,
        global = true,
        value_enum,
        default_value_t = ReportFormat::Md,
        help = "report output format (md writes sniff-report.md; json writes sniff-report.json and prints JSON to stdout)"
    )]
    pub format: ReportFormat,

    #[arg(
        long,
        value_enum,
        default_value_t = CheckMode::All,
        help = "which checks to run: all (broken contracts + structural slop), contracts, or slop"
    )]
    pub check: CheckMode,

    #[arg(
        long,
        help = "run deterministic static analysis only at $0 LLM cost (no API key required)"
    )]
    pub offline: bool,

    #[arg(
        long,
        default_value_t = 60,
        value_name = "N",
        help = "maximum number of binary oracle queries per scan"
    )]
    pub max_queries: usize,

    #[arg(
        long,
        value_name = "FILE",
        help = "write the report to this file path instead of sniff-report.md / sniff-report.json"
    )]
    pub output: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
pub enum CliCommand {
    /// Validate configuration, source discovery, and report access without reviewing code.
    Doctor {
        #[arg(default_value = ".")]
        path: String,

        /// Send one small paid request through the configured provider.
        #[arg(long)]
        probe: bool,
    },
    /// Install and verify the pinned compiler semantic indexers required by a repository.
    Indexers {
        #[command(subcommand)]
        command: IndexerCommand,
    },
    /// Show persisted scan progress without loading configuration or contacting a provider.
    Status {
        #[arg(default_value = ".")]
        path: String,
    },
    /// Continue an interrupted scan from its durable journal.
    Resume {
        #[arg(default_value = ".")]
        path: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum IndexerCommand {
    /// Download, verify, and atomically install required indexers.
    Install {
        #[arg(default_value = ".")]
        path: String,

        /// Replace an existing invalid installation after verifying its exact cache path.
        #[arg(long)]
        force: bool,
    },
    /// Execute required pinned indexers and strictly ingest their SCIP output.
    Index {
        #[arg(default_value = ".")]
        path: String,
    },
}

pub async fn run(args: CliArgs) -> Result<i32, Box<dyn std::error::Error>> {
    if args.command.is_some() && args.estimate {
        return Err("--estimate cannot be combined with a subcommand".into());
    }
    let scope = pipeline::ReviewScope {
        diff: args.diff,
        only: args.only,
    };
    if args.command.is_some() && scope.is_scoped() {
        return Err(
            "--diff and --only are only valid for a normal scan or `sniff --estimate`".into(),
        );
    }
    if args.budget_usd.is_some()
        && (args.estimate
            || matches!(
                &args.command,
                Some(CliCommand::Doctor { .. } | CliCommand::Status { .. })
            ))
    {
        return Err("--budget-usd is only valid for a normal scan or `sniff resume`".into());
    }

    match args.command {
        Some(CliCommand::Doctor { path, probe }) => {
            pipeline::doctor(&path, args.skip_dotenv, probe).await
        }
        Some(CliCommand::Indexers { command }) => match command {
            IndexerCommand::Install { path, force } => {
                pipeline::install_indexers(&path, force).await
            }
            IndexerCommand::Index { path } => pipeline::index_semantic_sources(&path).await,
        },
        Some(CliCommand::Status { path }) => pipeline::status(&path).await,
        Some(CliCommand::Resume { path }) => {
            pipeline::resume(
                &path,
                args.skip_dotenv,
                args.yes,
                args.budget_usd,
                args.format,
            )
            .await
        }
        None if args.estimate => pipeline::estimate(&args.path, args.skip_dotenv, &scope).await,
        None => {
            let opts = ScanOptions {
                target_path: PathBuf::from(&args.path),
                diff: scope.diff,
                only: scope.only,
                check: args.check,
                offline: args.offline,
                format: args.format,
                output: args.output,
                max_queries: args.max_queries,
                budget_usd: args.budget_usd,
                skip_dotenv: args.skip_dotenv,
            };
            tokio::task::spawn_blocking(move || run_cli_scan(&opts).map_err(|err| err.to_string()))
                .await
                .map_err(|err| format!("scan worker panicked: {err}"))?
                .map_err(|err| -> Box<dyn std::error::Error> { err.into() })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CliArgs, CliCommand, IndexerCommand};
    use clap::Parser;

    #[test]
    fn parses_doctor_with_an_explicit_paid_probe() {
        let args = CliArgs::try_parse_from(["sniff", "doctor", "repo", "--probe"])
            .expect("doctor arguments");

        assert!(matches!(
            args.command,
            Some(CliCommand::Doctor { path, probe }) if path == "repo" && probe
        ));
    }

    #[test]
    fn parses_explicit_indexer_installation() {
        let args = CliArgs::try_parse_from(["sniff", "indexers", "install", "repo", "--force"])
            .expect("indexer installation arguments");
        assert!(matches!(
            args.command,
            Some(CliCommand::Indexers {
                command: IndexerCommand::Install { path, force }
            }) if path == "repo" && force
        ));
    }

    #[test]
    fn parses_explicit_indexer_execution() {
        let args = CliArgs::try_parse_from(["sniff", "indexers", "index", "repo"])
            .expect("indexer execution arguments");
        assert!(matches!(
            args.command,
            Some(CliCommand::Indexers {
                command: IndexerCommand::Index { path }
            }) if path == "repo"
        ));
    }

    #[test]
    fn parses_non_llm_estimate_mode() {
        let args =
            CliArgs::try_parse_from(["sniff", "--estimate", "repo"]).expect("estimate arguments");

        assert!(args.estimate);
        assert_eq!(args.path, "repo");
    }

    #[test]
    fn parses_offline_status() {
        let args = CliArgs::try_parse_from(["sniff", "status", "repo"]).expect("status arguments");

        assert!(matches!(
            args.command,
            Some(CliCommand::Status { path }) if path == "repo"
        ));
    }

    #[test]
    fn parses_explicit_resume_approval() {
        let args = CliArgs::try_parse_from(["sniff", "resume", "repo", "--yes"])
            .expect("resume arguments");

        assert!(matches!(
            args.command,
            Some(CliCommand::Resume { path }) if path == "repo"
        ));
        assert!(args.yes);
    }

    #[test]
    fn parses_expensive_scan_approval() {
        let args = CliArgs::try_parse_from(["sniff", "repo", "--yes"]).expect("scan arguments");

        assert!(args.yes);
    }

    #[test]
    fn parses_a_non_negative_scan_budget() {
        let args = CliArgs::try_parse_from(["sniff", "repo", "--budget-usd", "0.75"])
            .expect("budget arguments");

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
    fn rejects_removed_optional_file_review_modes() {
        for flag in ["--with-file-reviews", "--only-files"] {
            let error = CliArgs::try_parse_from(["sniff", flag])
                .expect_err("legacy optional review mode must not parse");
            assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
        }
    }

    #[test]
    fn rejects_the_retired_subcommand() {
        let error = CliArgs::try_parse_from(["sniff", "benchmark", "evaluate"])
            .expect_err("the retired tooling must not parse as a command");
        assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
    }

    #[test]
    fn parses_diff_and_repeatable_only_scope_flags() {
        let args = CliArgs::try_parse_from([
            "sniff",
            "--estimate",
            "--diff",
            "main",
            "--only",
            "src/api.ts",
            "--only",
            "src/core",
            "repo",
        ])
        .expect("scoped scan arguments");

        assert!(args.estimate);
        assert_eq!(args.diff.as_deref(), Some("main"));
        assert_eq!(args.only, vec!["src/api.ts", "src/core"]);
        assert_eq!(args.path, "repo");
        assert_eq!(args.format, crate::reporter::ReportFormat::Md);
    }

    #[test]
    fn parses_json_and_md_report_formats() {
        let json_args =
            CliArgs::try_parse_from(["sniff", "--format", "json", "repo"]).expect("json format");
        assert_eq!(json_args.format, crate::reporter::ReportFormat::Json);
        assert_eq!(json_args.path, "repo");

        let resume_json = CliArgs::try_parse_from(["sniff", "resume", "repo", "--format", "json"])
            .expect("resume json format");
        assert_eq!(resume_json.format, crate::reporter::ReportFormat::Json);
    }

    #[test]
    fn parses_offline_check_mode_and_max_queries_flags() {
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
        .expect("new engine flags");

        assert!(args.offline);
        assert_eq!(args.check, super::CheckMode::Contracts);
        assert_eq!(args.max_queries, 25);
        assert_eq!(
            args.output.as_deref(),
            Some(std::path::Path::new("out.json"))
        );
        assert_eq!(args.format, crate::reporter::ReportFormat::Json);
    }
}
