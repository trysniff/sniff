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
