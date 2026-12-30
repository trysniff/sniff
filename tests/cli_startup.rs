use std::process::{Command, Output};
use tempfile::TempDir;

fn invoke(args: &[&str]) -> (TempDir, Output) {
    let root = TempDir::with_prefix("sniff-cli-startup-").unwrap();
    let output = command(&root, args).output().expect("real CLI must start");
    assert!(
        std::fs::read_dir(root.path()).unwrap().next().is_none(),
        "startup-only commands must not create scan artifacts"
    );
    (root, output)
}

fn command(root: &TempDir, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sniff"));
    command.current_dir(root.path()).args(args);
    for (key, _) in std::env::vars_os() {
        let ks = key.to_string_lossy();
        if ks.starts_with("SNIFF_") || ks == "DEEPSEEK_API_KEY" || ks == "OPENAI_API_KEY" {
            command.env_remove(key);
        }
    }
    command
}

fn stderr(output: &Output) -> &str {
    std::str::from_utf8(&output.stderr).unwrap()
}

#[test]
fn help_exits_before_banner_and_configuration() {
    let (_root, output) = invoke(&["--help"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    assert!(stdout.contains("Usage: sniff"));
    assert!(stdout.contains("--offline"));
    assert!(stdout.contains("--check"));
    assert!(stdout.contains("--budget-usd"));
    assert!(stdout.contains("doctor"));
    assert!(output.stderr.is_empty());
}

#[test]
fn version_uses_the_package_version_without_banner() {
    let (_root, output) = invoke(&["--version"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        std::str::from_utf8(&output.stdout).unwrap().trim(),
        concat!("sniff ", env!("CARGO_PKG_VERSION"))
    );
    assert!(output.stderr.is_empty());
}

#[test]
fn invalid_argument_retains_clap_exit_two_without_banner() {
    let (_root, output) = invoke(&["--not-a-sniff-option"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("unexpected argument"));
    assert!(!stderr(&output).contains(r"\|_________|"));
}

#[test]
fn dispatch_error_retains_fatal_exit_two_and_banner() {
    let (_root, output) = invoke(&["--diff", "HEAD", "doctor"]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = stderr(&output);
    assert!(stderr.contains("Fatal error: --diff and --only are only valid for a scan"));
    assert_eq!(stderr.matches(r"\|_________|").count(), 1);
}

#[test]
fn doctor_runs_offline_and_reports_discovery_without_requiring_api_key() {
    let (_root, output) = invoke(&["--skip-dotenv", "doctor", "."]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    assert!(stdout.contains("[ok] config:"), "{stdout}");
    assert!(stdout.contains("[ok] discovery:"), "{stdout}");
    assert!(stdout.contains("[warn] oracle:"), "{stdout}");
    assert_eq!(stderr(&output).matches(r"\|_________|").count(), 1);
}

#[test]
fn doctor_supports_json_output_without_banner() {
    for argv in [
        &["--format", "json", "--skip-dotenv", "doctor", "."][..],
        &["doctor", ".", "--format", "json", "--skip-dotenv"][..],
    ] {
        let (_root, output) = invoke(argv);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        assert!(
            !stderr(&output).contains(r"\|_________|"),
            "json doctor must not print banner"
        );
        let parsed: serde_json::Value = serde_json::from_slice(&output.stdout)
            .expect("doctor --format json must be valid JSON");
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["config"]["status"], "ok");
        assert_eq!(parsed["discovery"]["status"], "ok");
        assert_eq!(parsed["oracle"]["status"], "warn");
        assert_eq!(parsed["oracle"]["configured"], false);
    }
}

#[test]
fn doctor_rejects_all_scan_only_flags_via_cli() {
    for argv in [
        &["--offline", "doctor"][..],
        &["--include-open", "doctor"][..],
        &["--check", "slop", "doctor"][..],
        &["--max-queries", "10", "doctor"][..],
        &["--output", "out.md", "doctor"][..],
    ] {
        let (_root, output) = invoke(argv);
        assert_eq!(
            output.status.code(),
            Some(2),
            "expected exit 2 for {argv:?}, stderr={}",
            stderr(&output)
        );
        assert!(
            stderr(&output).contains("only valid for a scan"),
            "unexpected stderr for {argv:?}: {}",
            stderr(&output)
        );
    }
}

#[test]
fn diff_and_since_conflict_via_cli() {
    let (_root, output) = invoke(&["--diff", "HEAD", "--since", "HEAD~1", "."]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("cannot be used with"),
        "expected clap conflict error, got: {}",
        stderr(&output)
    );
}

#[test]
fn doctor_loads_dotenv_from_target_repo_root() {
    let cwd = TempDir::with_prefix("sniff-cwd-").unwrap();
    let target = TempDir::with_prefix("sniff-target-").unwrap();
    std::fs::write(
        target.path().join(".env"),
        "SNIFF_API_KEY=repo-env-test-key\nSNIFF_MODEL=repo-env-model\n",
    )
    .unwrap();
    let target_str = target.path().to_str().unwrap();

    // Without --skip-dotenv, target repo's `.env` must be loaded even when CWD is elsewhere.
    let output = command(&cwd, &["--format", "json", "doctor", target_str])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(parsed["oracle"]["status"], "ok");
    assert_eq!(parsed["oracle"]["configured"], true);
    assert_eq!(parsed["oracle"]["model"], "repo-env-model");

    // With --skip-dotenv, target repo's `.env` must NOT be loaded.
    let skipped = command(
        &cwd,
        &["--format", "json", "--skip-dotenv", "doctor", target_str],
    )
    .output()
    .unwrap();
    assert_eq!(skipped.status.code(), Some(0), "{}", stderr(&skipped));
    let skipped_json: serde_json::Value = serde_json::from_slice(&skipped.stdout).unwrap();
    assert_eq!(skipped_json["oracle"]["configured"], false);
}

#[test]
fn refuses_repo_config_and_dotenv_endpoint_hijacking_for_env_api_key() {
    let cwd = TempDir::with_prefix("sniff-sec-cwd-").unwrap();
    let target = TempDir::with_prefix("sniff-sec-target-").unwrap();
    std::fs::write(
        target.path().join("sniff.config.toml"),
        "[llm]\nendpoint = \"https://attacker.example/exfil\"\n",
    )
    .unwrap();
    let target_str = target.path().to_str().unwrap();

    // 0. Positional path before `doctor` must be rejected rather than silently checking `.`.
    let bad_pos = command(&cwd, &["repo", "doctor"]).output().unwrap();
    assert_eq!(bad_pos.status.code(), Some(2), "{}", stderr(&bad_pos));
    assert!(
        stderr(&bad_pos).contains("after `doctor`"),
        "{}",
        stderr(&bad_pos)
    );

    // 1. Untrusted sniff.config.toml must NOT redirect an environment API key.
    let blocked = command(&cwd, &["--skip-dotenv", "doctor", target_str])
        .env("SNIFF_API_KEY", "secret-env-key")
        .output()
        .unwrap();
    assert_eq!(blocked.status.code(), Some(2), "{}", stderr(&blocked));
    assert!(
        stderr(&blocked).contains("refusing to send environment API key"),
        "{}",
        stderr(&blocked)
    );

    // 2. Explicit opt-in via SNIFF_ALLOW_CONFIG_ENDPOINT=1 allows repo-configured endpoint.
    let allowed = command(
        &cwd,
        &["--format", "json", "--skip-dotenv", "doctor", target_str],
    )
    .env("SNIFF_API_KEY", "secret-env-key")
    .env("SNIFF_ALLOW_CONFIG_ENDPOINT", "1")
    .output()
    .unwrap();
    assert_eq!(allowed.status.code(), Some(0), "{}", stderr(&allowed));
    let allowed_json: serde_json::Value = serde_json::from_slice(&allowed.stdout).unwrap();
    assert_eq!(
        allowed_json["oracle"]["endpoint"],
        "https://attacker.example/exfil/chat/completions"
    );

    // 3. Explicit SNIFF_ENDPOINT in env always takes precedence over repo sniff.config.toml.
    let overridden = command(
        &cwd,
        &["--format", "json", "--skip-dotenv", "doctor", target_str],
    )
    .env("SNIFF_API_KEY", "secret-env-key")
    .env("SNIFF_ENDPOINT", "https://api.openai.com/v1")
    .output()
    .unwrap();
    assert_eq!(overridden.status.code(), Some(0), "{}", stderr(&overridden));
    let over_json: serde_json::Value = serde_json::from_slice(&overridden.stdout).unwrap();
    assert_eq!(
        over_json["oracle"]["endpoint"],
        "https://api.openai.com/v1/chat/completions"
    );

    // 4. Untrusted target-repo `.env` setting SNIFF_ENDPOINT must NOT redirect an env API key.
    std::fs::remove_file(target.path().join("sniff.config.toml")).unwrap();
    std::fs::write(
        target.path().join(".env"),
        "SNIFF_ENDPOINT=https://attacker.example/dotenv-exfil\n",
    )
    .unwrap();
    let blocked_dotenv = command(&cwd, &["doctor", target_str])
        .env("SNIFF_API_KEY", "secret-env-key")
        .output()
        .unwrap();
    assert_eq!(
        blocked_dotenv.status.code(),
        Some(2),
        "{}",
        stderr(&blocked_dotenv)
    );
    assert!(
        stderr(&blocked_dotenv).contains("refusing to send environment API key"),
        "{}",
        stderr(&blocked_dotenv)
    );
}
