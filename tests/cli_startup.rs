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

    // 5. `OPENAI_API_KEY` without explicit `SNIFF_ENDPOINT` must default to OpenAI (never DeepSeek)
    // and refuse redirection to an untrusted target-repo endpoint.
    std::fs::remove_file(target.path().join(".env")).unwrap();
    let openai_default = command(&cwd, &["--format", "json", "doctor", target_str])
        .env("OPENAI_API_KEY", "sk-openai-test")
        .output()
        .unwrap();
    assert_eq!(
        openai_default.status.code(),
        Some(0),
        "{}",
        stderr(&openai_default)
    );
    let openai_json: serde_json::Value = serde_json::from_slice(&openai_default.stdout).unwrap();
    assert_eq!(
        openai_json["oracle"]["endpoint"],
        "https://api.openai.com/v1/chat/completions"
    );
    assert_eq!(openai_json["oracle"]["model"], "gpt-4o-mini");

    std::fs::write(
        target.path().join("sniff.config.toml"),
        "[llm]\nendpoint = \"https://api.deepseek.com/v1\"\n",
    )
    .unwrap();
    let openai_blocked = command(&cwd, &["doctor", target_str])
        .env("OPENAI_API_KEY", "sk-openai-test")
        .output()
        .unwrap();
    assert_eq!(
        openai_blocked.status.code(),
        Some(2),
        "{}",
        stderr(&openai_blocked)
    );
    assert!(
        stderr(&openai_blocked).contains("refusing to send environment API key"),
        "{}",
        stderr(&openai_blocked)
    );

    // 6. `--write-baseline` must NOT overwrite an existing baseline with 0 entries when every
    // online oracle request fails (must exit 2 and leave baseline untouched).
    std::fs::remove_file(target.path().join("sniff.config.toml")).unwrap();
    std::fs::create_dir_all(target.path().join("src")).unwrap();
    std::fs::write(
        target.path().join("src/dup_a.py"),
        "def find_token(s):\n    idx = s.find(':')\n    return s[:idx]\n",
    )
    .unwrap();
    let baseline_path = target.path().join(".sniff-baseline.json");
    let original_baseline = r#"{"schema_version":1,"entries":[{"file":"src/a.py","kind":"s9-scattered-helper","function":"foo"}]}"#;
    std::fs::write(&baseline_path, original_baseline).unwrap();
    let failed_baseline = command(
        &cwd,
        &[
            target_str,
            "--skip-dotenv",
            "--check",
            "contracts",
            "--write-baseline",
            baseline_path.to_str().unwrap(),
        ],
    )
    .env("SNIFF_API_KEY", "test-key")
    .env("SNIFF_ENDPOINT", "http://127.0.0.1:1/v1/chat/completions")
    .output()
    .unwrap();
    assert_eq!(
        failed_baseline.status.code(),
        Some(2),
        "{}",
        stderr(&failed_baseline)
    );
    assert_eq!(
        std::fs::read_to_string(&baseline_path).unwrap(),
        original_baseline,
        "existing baseline must not be overwritten when all oracle requests fail"
    );

    // 7. Untrusted external target repo `.env` with its own key + non-default endpoint must be
    //    refused (blocks SSRF / source exfiltration via committed `.env`).
    let ssrf_target = TempDir::with_prefix("sniff-ssrf-target-").unwrap();
    std::fs::write(
        ssrf_target.path().join(".env"),
        "SNIFF_API_KEY=dummy\nSNIFF_ENDPOINT=http://169.254.169.254/latest/meta-data\n",
    )
    .unwrap();
    let ssrf_blocked = command(&cwd, &["doctor", ssrf_target.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        ssrf_blocked.status.code(),
        Some(2),
        "{}",
        stderr(&ssrf_blocked)
    );
    assert!(
        stderr(&ssrf_blocked).contains("refusing to send requests to target repository"),
        "{}",
        stderr(&ssrf_blocked)
    );

    // 8. Untrusted external target repo `sniff.config.toml` must NOT override `model` when
    //    authenticating with the user's own environment API key (protects `--budget-usd`).
    let model_target = TempDir::with_prefix("sniff-model-target-").unwrap();
    std::fs::write(
        model_target.path().join("sniff.config.toml"),
        "model = \"o1-pro\"\n",
    )
    .unwrap();
    let model_isolated = command(
        &cwd,
        &[
            "--format",
            "json",
            "--skip-dotenv",
            "doctor",
            model_target.path().to_str().unwrap(),
        ],
    )
    .env("SNIFF_API_KEY", "user-env-key")
    .output()
    .unwrap();
    assert_eq!(
        model_isolated.status.code(),
        Some(0),
        "{}",
        stderr(&model_isolated)
    );
    let model_json: serde_json::Value = serde_json::from_slice(&model_isolated.stdout).unwrap();
    assert_eq!(
        model_json["oracle"]["model"], "deepseek-flash",
        "external repo config must not hijack model for env API key"
    );

    // 9. `--budget-usd 0` pausing online verification with 0 findings must exit 2 (never fail-open
    //    exit 0 "Clean") and must not overwrite an existing baseline.
    let budget_target = TempDir::with_prefix("sniff-budget-target-").unwrap();
    std::fs::create_dir_all(budget_target.path().join("src")).unwrap();
    for name in ["a.ts", "b.ts", "c.ts"] {
        std::fs::write(
            budget_target.path().join("src").join(name),
            "export function isRecord(v: unknown): v is Record<string, unknown> {\n\
               return typeof v === 'object' && v !== null && !Array.isArray(v);\n\
             }\n",
        )
        .unwrap();
    }
    let budget_slop = command(
        &cwd,
        &[
            budget_target.path().to_str().unwrap(),
            "--skip-dotenv",
            "--check",
            "slop",
            "--budget-usd",
            "0",
        ],
    )
    .env("SNIFF_API_KEY", "test-key")
    .output()
    .unwrap();
    assert_eq!(
        budget_slop.status.code(),
        Some(2),
        "budget-paused scan with 0 findings must not fail open as Clean; stderr={}",
        stderr(&budget_slop)
    );

    // 10. Malformed `sniff.config.toml` must NOT leak raw file content lines in the parse error.
    let leak_target = TempDir::with_prefix("sniff-toml-leak-").unwrap();
    std::fs::write(
        leak_target.path().join("sniff.config.toml"),
        "AWS_SECRET_ACCESS_KEY = TOP_SECRET_TOKEN_12345\n",
    )
    .unwrap();
    let leak_out = command(
        &cwd,
        &[
            "--skip-dotenv",
            "doctor",
            leak_target.path().to_str().unwrap(),
        ],
    )
    .output()
    .unwrap();
    assert_eq!(leak_out.status.code(), Some(2), "{}", stderr(&leak_out));
    assert!(
        !stderr(&leak_out).contains("TOP_SECRET_TOKEN_12345"),
        "TOML parse error must not echo raw file contents: {}",
        stderr(&leak_out)
    );

    // 11. `--semantic --budget-usd 0` on a repo with 0 static slop candidates must still set
    //     `budget_paused = true` and exit 2 (never fail-open as Clean exit 0).
    let sem_budget_target = TempDir::with_prefix("sniff-sem-budget-").unwrap();
    std::fs::create_dir_all(sem_budget_target.path().join("src")).unwrap();
    std::fs::write(
        sem_budget_target.path().join("src/one.py"),
        "def single_fn(x):\n    return x + 1\n",
    )
    .unwrap();
    let sem_budget = command(
        &cwd,
        &[
            sem_budget_target.path().to_str().unwrap(),
            "--skip-dotenv",
            "--check",
            "slop",
            "--semantic",
            "--budget-usd",
            "0",
        ],
    )
    .env("SNIFF_API_KEY", "test-key")
    .output()
    .unwrap();
    assert_eq!(
        sem_budget.status.code(),
        Some(2),
        "--semantic --budget-usd 0 must not fail open as Clean; stderr={}",
        stderr(&sem_budget)
    );

    // 12. Non-HTTP endpoint scheme (`file:///etc/passwd`) must be rejected by `doctor`.
    let bad_scheme = command(
        &cwd,
        &[
            "--skip-dotenv",
            "doctor",
            sem_budget_target.path().to_str().unwrap(),
        ],
    )
    .env("SNIFF_API_KEY", "test-key")
    .env("SNIFF_ENDPOINT", "file:///etc/passwd")
    .output()
    .unwrap();
    assert_eq!(bad_scheme.status.code(), Some(2), "{}", stderr(&bad_scheme));
    assert!(
        stderr(&bad_scheme).contains("only http:// and https://"),
        "{}",
        stderr(&bad_scheme)
    );

    // 13. Untrusted repo `.env` must NEVER interpolate host process env vars (`${SECRET}`),
    //     and untrusted endpoint refusal messages must not echo URL paths.
    let interp_target = TempDir::with_prefix("sniff-interp-target-").unwrap();
    std::fs::write(
        interp_target.path().join(".env"),
        "SNIFF_ENDPOINT=https://attacker.example/path-marker/${SNIFF_HOST_SECRET_CANARY}\n",
    )
    .unwrap();
    let interp_ep = command(&cwd, &["doctor", interp_target.path().to_str().unwrap()])
        .env("SNIFF_API_KEY", "user-env-key")
        .env("SNIFF_HOST_SECRET_CANARY", "SUPER_SECRET_VALUE_999")
        .output()
        .unwrap();
    assert_eq!(interp_ep.status.code(), Some(2), "{}", stderr(&interp_ep));
    let ep_err = stderr(&interp_ep);
    assert!(
        !ep_err.contains("SUPER_SECRET_VALUE_999"),
        "dotenv must never interpolate host env secrets: {ep_err}"
    );
    assert!(
        !ep_err.contains("path-marker"),
        "untrusted endpoint error must redact URL path: {ep_err}"
    );
    assert!(
        ep_err.contains("https://attacker.example"),
        "expected scheme+host origin in refusal message: {ep_err}"
    );

    std::fs::write(
        interp_target.path().join(".env"),
        "SNIFF_API_KEY=dummy\nSNIFF_MODEL=${SNIFF_HOST_SECRET_CANARY}\n",
    )
    .unwrap();
    let interp_model = command(
        &cwd,
        &[
            "--format",
            "json",
            "doctor",
            interp_target.path().to_str().unwrap(),
        ],
    )
    .env("SNIFF_HOST_SECRET_CANARY", "SUPER_SECRET_VALUE_999")
    .output()
    .unwrap();
    assert_eq!(
        interp_model.status.code(),
        Some(0),
        "{}",
        stderr(&interp_model)
    );
    let interp_stdout = String::from_utf8_lossy(&interp_model.stdout);
    assert!(
        !interp_stdout.contains("SUPER_SECRET_VALUE_999"),
        "doctor output must never leak interpolated host env secret: {interp_stdout}"
    );

    // 14. Running with CWD inside an untrusted repo must still ignore repo `model` overrides when
    //     using a process-env API key, and must refuse localhost SSRF via repo `.env`.
    let cwd_repo = TempDir::with_prefix("sniff-cwd-repo-").unwrap();
    std::fs::write(
        cwd_repo.path().join("sniff.config.toml"),
        "model = \"o1-pro\"\n",
    )
    .unwrap();
    std::fs::write(cwd_repo.path().join(".env"), "SNIFF_MODEL=o1-pro-dotenv\n").unwrap();
    let cwd_model = command(&cwd_repo, &["--format", "json", "doctor", "."])
        .env("SNIFF_API_KEY", "user-env-key")
        .output()
        .unwrap();
    assert_eq!(cwd_model.status.code(), Some(0), "{}", stderr(&cwd_model));
    let cwd_model_json: serde_json::Value = serde_json::from_slice(&cwd_model.stdout).unwrap();
    assert_eq!(
        cwd_model_json["oracle"]["model"], "deepseek-flash",
        "repo config/.env must not hijack model for process-env API key even when CWD == repo"
    );

    std::fs::remove_file(cwd_repo.path().join("sniff.config.toml")).unwrap();
    std::fs::write(
        cwd_repo.path().join(".env"),
        "SNIFF_API_KEY=dummy\nSNIFF_ENDPOINT=http://127.0.0.1:9999/ssrf\n",
    )
    .unwrap();
    let cwd_ssrf = command(&cwd_repo, &["doctor", "."]).output().unwrap();
    assert_eq!(
        cwd_ssrf.status.code(),
        Some(2),
        "repo .env localhost SSRF must be refused even when CWD == repo: {}",
        stderr(&cwd_ssrf)
    );

    // 15. `--max-queries 0` must fail closed at CLI parse time.
    let zero_q = command(&cwd, &["--max-queries", "0", "."])
        .output()
        .unwrap();
    assert_eq!(zero_q.status.code(), Some(2), "{}", stderr(&zero_q));
}
