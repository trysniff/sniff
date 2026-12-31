use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener};
use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

fn run_sniff(cwd: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sniff"));
    cmd.current_dir(cwd).args(args);
    for (k, _) in std::env::vars_os() {
        let ks = k.to_string_lossy();
        if ks.starts_with("SNIFF_") || ks == "DEEPSEEK_API_KEY" || ks == "OPENAI_API_KEY" {
            cmd.env_remove(k);
        }
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("sniff CLI must run")
}

fn init_git(root: &Path) {
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(root)
            .output()
            .expect("git must run");
        assert!(out.status.success(), "git {args:?} failed: {out:?}");
    };
    run(&["init", "--quiet"]);
    run(&[
        "-c",
        "user.name=Sniff Tests",
        "-c",
        "user.email=sniff-tests@example.invalid",
        "add",
        ".",
    ]);
    run(&[
        "-c",
        "user.name=Sniff Tests",
        "-c",
        "user.email=sniff-tests@example.invalid",
        "commit",
        "--quiet",
        "-m",
        "initial",
    ]);
}

fn drain_http_request(stream: &mut std::net::TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut data = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut expected_total: Option<usize> = None;
    while let Ok(n) = stream.read(&mut chunk) {
        if n == 0 {
            break;
        }
        data.extend_from_slice(&chunk[..n]);
        if expected_total.is_none()
            && let Some(hdr_end) = data.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let hdr_str = String::from_utf8_lossy(&data[..hdr_end]);
            let content_len = hdr_str
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            expected_total = Some(hdr_end + 4 + content_len);
        }
        if let Some(total) = expected_total
            && data.len() >= total
        {
            break;
        }
    }
}

fn spawn_mock_oracle(responses: Vec<String>) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock oracle");
    let addr = listener.local_addr().expect("mock addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_ref = Arc::clone(&hits);

    thread::spawn(move || {
        for content_json in responses {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            hits_ref.fetch_add(1, Ordering::SeqCst);
            drain_http_request(&mut stream);

            let body = serde_json::json!({
                "choices": [{
                    "message": { "content": content_json }
                }],
                "usage": {
                    "prompt_tokens": 120,
                    "completion_tokens": 35
                }
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Both);
        }
    });

    (format!("http://{addr}/v1/chat/completions"), hits)
}

#[test]
fn offline_scan_finds_sat_contract_and_rust_clone_and_outputs_valid_json() {
    let tmp = TempDir::with_prefix("sniff-engine-offline-").unwrap();
    std::fs::write(
        tmp.path().join("parse.py"),
        r#"
def split_prefix(text: str) -> str:
    idx = text.find(":")
    return text[:idx]
"#,
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("a.rs"),
        r#"
pub fn find_matching_paren(source: &str, open_idx: usize) -> Option<usize> {
    let trimmed = source.trim_end();
    if trimmed.is_empty() || open_idx >= trimmed.len() {
        return None;
    }
    let mut depth = 0usize;
    let bytes = trimmed.as_bytes();
    for idx in open_idx..bytes.len() {
        let ch = bytes[idx];
        if ch == b'(' {
            depth += 1;
        } else if ch == b')' {
            depth -= 1;
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}
"#,
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("b.rs"),
        r#"
pub fn matching_parenthesis(text: &str, start_pos: usize) -> Option<usize> {
    let cleaned = text.trim_end();
    if cleaned.is_empty() || start_pos >= cleaned.len() {
        return None;
    }
    let mut level = 0usize;
    let raw = cleaned.as_bytes();
    for pos in start_pos..raw.len() {
        let b = raw[pos];
        if b == b'(' {
            level += 1;
        } else if b == b')' {
            level -= 1;
            if level == 0 {
                return Some(pos);
            }
        }
    }
    None
}
"#,
    )
    .unwrap();

    let out = run_sniff(
        tmp.path(),
        &["--skip-dotenv", "--offline", "--format", "json", "."],
        &[],
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).expect("stdout must be valid JSON");
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(parsed["stats"]["offline"], true);
    let findings = parsed["findings"].as_array().expect("findings array");
    assert!(
        findings.iter().any(|f| f["category"] == "contract"
            && f["tier"] == "critical"
            && f["file"] == "parse.py"),
        "expected critical SAT finding in parse.py: {findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f["category"] == "slop" && f["kind"] == "s3-semantic-clone"),
        "expected S3 clone finding across a.rs/b.rs: {findings:?}"
    );
    assert!(tmp.path().join("sniff-report.json").exists());

    // Verify --check contracts isolates contracts only
    let contracts_only = run_sniff(
        tmp.path(),
        &[
            "--skip-dotenv",
            "--offline",
            "--check",
            "contracts",
            "--format",
            "json",
            ".",
        ],
        &[],
    );
    let cjson: serde_json::Value =
        serde_json::from_slice(&contracts_only.stdout).expect("valid json");
    assert!(
        cjson["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["category"] == "contract")
    );
}

#[test]
fn clean_repo_exits_zero_and_writes_markdown_report() {
    let tmp = TempDir::with_prefix("sniff-engine-clean-").unwrap();
    std::fs::write(
        tmp.path().join("clean.py"),
        r#"
def safe_split(text: str) -> str:
    idx = text.find(":")
    if idx >= 0:
        return text[:idx]
    return text
"#,
    )
    .unwrap();

    let out = run_sniff(tmp.path(), &["--skip-dotenv", "--offline", "."], &[]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let md = std::fs::read_to_string(tmp.path().join("sniff-report.md")).expect("report written");
    assert!(md.contains("No verified contract violations or structural slop findings detected."));

    // A broken or mis-nested sniff.config.toml MUST fail scans with exit 2 instead of silently
    // falling back to defaults (both --offline and online).
    std::fs::write(
        tmp.path().join("sniff.config.toml"),
        "[thresholds]\nignore = [\"dist\"]\n",
    )
    .unwrap();
    let bad_off = run_sniff(tmp.path(), &["--skip-dotenv", "--offline", "."], &[]);
    assert_eq!(bad_off.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bad_off.stderr).contains("failed to parse config"),
        "stderr: {}",
        String::from_utf8_lossy(&bad_off.stderr)
    );
    let bad_on = run_sniff(
        tmp.path(),
        &["--skip-dotenv", "."],
        &[("SNIFF_API_KEY", "test-key")],
    );
    assert_eq!(bad_on.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bad_on.stderr).contains("failed to parse config"),
        "stderr: {}",
        String::from_utf8_lossy(&bad_on.stderr)
    );
}

#[test]
fn diff_and_only_scoping_keeps_full_repo_context_while_filtering_findings() {
    let tmp = TempDir::with_prefix("sniff-engine-scope-").unwrap();
    std::fs::write(
        tmp.path().join("clean.py"),
        "def ok(x: int) -> int:\n    return x + 1\n",
    )
    .unwrap();
    init_git(tmp.path());

    // Add an untracked buggy file after initial commit
    std::fs::write(
        tmp.path().join("changed.py"),
        "def bad(s: str) -> str:\n    i = s.find(':')\n    return s[:i]\n",
    )
    .unwrap();

    let only_clean = run_sniff(
        tmp.path(),
        &["--skip-dotenv", "--offline", "--only", "clean.py", "."],
        &[],
    );
    assert_eq!(only_clean.status.code(), Some(0));

    let diff_out = run_sniff(
        tmp.path(),
        &[
            "--skip-dotenv",
            "--offline",
            "--diff",
            "HEAD",
            "--format",
            "json",
            ".",
        ],
        &[],
    );
    assert_eq!(diff_out.status.code(), Some(1));
    let parsed: serde_json::Value = serde_json::from_slice(&diff_out.stdout).unwrap();
    assert_eq!(parsed["stats"]["files_indexed"], 2);
    assert_eq!(parsed["stats"]["files_in_scope"], 1);
    assert!(
        parsed["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["file"] == "changed.py")
    );

    // Leading `-` git revisions must be rejected cleanly (preventing git option injection).
    let inj_diff = run_sniff(
        tmp.path(),
        &["--skip-dotenv", "--offline", "--diff=--output=pwn", "."],
        &[],
    );
    assert_eq!(inj_diff.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&inj_diff.stderr).contains("invalid git revision"),
        "stderr: {}",
        String::from_utf8_lossy(&inj_diff.stderr)
    );
    let inj_since = run_sniff(
        tmp.path(),
        &["--skip-dotenv", "--offline", "--since=--output=pwn", "."],
        &[],
    );
    assert_eq!(inj_since.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&inj_since.stderr).contains("invalid git revision"),
        "stderr: {}",
        String::from_utf8_lossy(&inj_since.stderr)
    );
}

#[test]
fn online_binary_oracle_verifies_and_rejects_candidates_and_respects_zero_budget() {
    let tmp = TempDir::with_prefix("sniff-engine-online-").unwrap();
    std::fs::write(
        tmp.path().join("a3.ts"),
        r#"
export function c1(s: string) { try { return JSON.parse(s); } catch { return null; } }
export function c2(s: string) { try { return JSON.parse(s); } catch { return null; } }
export function c3(s: string) { try { return JSON.parse(s); } catch { return null; } }
export function c4(s: string) { try { return JSON.parse(s); } catch { return null; } }
export function c5(s: string) { try { return JSON.parse(s); } catch { return null; } }

export function unguardedParser(raw: string, fallback: string) {
    const trimmed = raw.trim();
    const prefix = trimmed.slice(0, 8);
    if (!prefix) {
        return fallback;
    }
    const parsed = JSON.parse(trimmed);
    const key = parsed.id;
    return key || fallback;
}
"#,
    )
    .unwrap();

    // 1. Missing API key without --offline fails cleanly with exit 2 and mentions --offline
    let missing_key = run_sniff(tmp.path(), &["--skip-dotenv", "."], &[]);
    assert_eq!(missing_key.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing_key.stderr).contains("--offline"));

    // 2. --budget-usd 0 pauses before sending any oracle HTTP request and exits 2 (incomplete,
    //    never failing open as exit 0 "Clean").
    let (unused_url, unused_hits) = spawn_mock_oracle(vec![]);
    let zero_budget = run_sniff(
        tmp.path(),
        &[
            "--skip-dotenv",
            "--budget-usd",
            "0",
            "--format",
            "json",
            ".",
        ],
        &[
            ("SNIFF_API_KEY", "test-key"),
            ("SNIFF_ENDPOINT", &unused_url),
            ("SNIFF_MODEL", "mock-model"),
        ],
    );
    assert_eq!(zero_budget.status.code(), Some(2));
    assert_eq!(unused_hits.load(Ordering::SeqCst), 0);
    let zb_json: serde_json::Value = serde_json::from_slice(&zero_budget.stdout).unwrap();
    assert_eq!(zb_json["stats"]["budget_paused"], true);

    // 3. Verified oracle YES -> Critical finding in Markdown + JSON
    let (yes_url, yes_hits) = spawn_mock_oracle(vec![
        r#"{"fact_verified": true, "can_violate": true, "confidence": "high", "concrete_trigger": "unguardedParser('{bad', 'fb')", "reason": "JSON.parse throws SyntaxError on malformed input."}"#.to_string(),
    ]);
    let verified = run_sniff(
        tmp.path(),
        &[
            "--skip-dotenv",
            "--check",
            "contracts",
            "--max-queries",
            "1",
            "--format",
            "json",
            ".",
        ],
        &[
            ("SNIFF_API_KEY", "test-key"),
            ("SNIFF_ENDPOINT", &yes_url),
            ("SNIFF_MODEL", "mock-model"),
        ],
    );
    assert_eq!(
        verified.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&verified.stderr)
    );
    assert_eq!(yes_hits.load(Ordering::SeqCst), 1);
    let vjson: serde_json::Value = serde_json::from_slice(&verified.stdout).unwrap();
    let findings = vjson["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["tier"], "critical");
    assert_eq!(findings[0]["verification"], "oracle-verified");

    // 4. Oracle fact_verified: false -> cleanly rejected (0 findings, exit 0)
    let (rej_url, rej_hits) = spawn_mock_oracle(vec![
        r#"{"fact_verified": false, "can_violate": true, "confidence": "high", "concrete_trigger": "", "reason": "Static premise not present."}"#.to_string(),
    ]);
    let rejected = run_sniff(
        tmp.path(),
        &[
            "--skip-dotenv",
            "--check",
            "contracts",
            "--max-queries",
            "1",
            "--format",
            "json",
            ".",
        ],
        &[
            ("SNIFF_API_KEY", "test-key"),
            ("SNIFF_ENDPOINT", &rej_url),
            ("SNIFF_MODEL", "mock-model"),
        ],
    );
    assert_eq!(rejected.status.code(), Some(0));
    assert_eq!(rej_hits.load(Ordering::SeqCst), 1);
    let rjson: serde_json::Value = serde_json::from_slice(&rejected.stdout).unwrap();
    assert_eq!(rjson["stats"]["oracle_rejected"], 1);
    assert!(rjson["findings"].as_array().unwrap().is_empty());

    // 5. Two-tier `-1` sentinel-to-slice: deterministic in `--offline`, oracle-routed online!
    let stmp = TempDir::with_prefix("sniff-sentinel-tier-").unwrap();
    std::fs::write(
        stmp.path().join("slice.ts"),
        r#"
export function parseDataUrl(dataUrl: string): string {
    const idx = dataUrl.indexOf(",");
    return dataUrl.slice(0, idx);
}
export function caller() {
    return parseDataUrl("data:text/plain,hello");
}
"#,
    )
    .unwrap();
    let off_out = run_sniff(
        stmp.path(),
        &["--skip-dotenv", "--offline", "--format", "json", "."],
        &[],
    );
    assert_eq!(off_out.status.code(), Some(1));
    let off_json: serde_json::Value = serde_json::from_slice(&off_out.stdout).unwrap();
    assert_eq!(off_json["stats"]["sat_proven"], 1);
    assert_eq!(off_json["findings"][0]["verification"], "deterministic");
    assert_eq!(off_json["findings"][0]["kind"], "sat-sentinel-violation");

    // Online: routed to oracle; if oracle rejects (format-guaranteed), exits 0 cleanly!
    let (srej_url, srej_hits) = spawn_mock_oracle(vec![
        r#"{"fact_verified": true, "can_violate": false, "confidence": "high", "concrete_trigger": "", "reason": "Caller always passes comma-delimited DataURL."}"#.to_string(),
    ]);
    let on_rej = run_sniff(
        stmp.path(),
        &[
            "--skip-dotenv",
            "--check",
            "contracts",
            "--max-queries",
            "1",
            "--format",
            "json",
            ".",
        ],
        &[
            ("SNIFF_API_KEY", "test-key"),
            ("SNIFF_ENDPOINT", &srej_url),
            ("SNIFF_MODEL", "mock-model"),
        ],
    );
    assert_eq!(on_rej.status.code(), Some(0));
    assert_eq!(srej_hits.load(Ordering::SeqCst), 1);
    let on_rej_json: serde_json::Value = serde_json::from_slice(&on_rej.stdout).unwrap();
    assert_eq!(on_rej_json["stats"]["sat_proven"], 0);
    assert_eq!(on_rej_json["stats"]["oracle_rejected"], 1);

    // Non-sentinel SAT (`DerefNonNull` null-in-loop) MUST ALSO route through the online oracle
    // instead of bypassing it as unverified CRITICAL, AND `open-contract-boundary` must be
    // skipped by default online (`open_boundaries_skipped > 0`) unless `--include-open` is passed.
    let sat_and_open = TempDir::with_prefix("sniff-sat-open-").unwrap();
    std::fs::write(
        sat_and_open.path().join("loop_and_open.js"),
        r#"
export function getStrongest(items) {
    const out = [];
    let strongest = null;
    for (const item of items) {
        if (out.length === 0) {
            out.push(item);
            strongest = item;
            continue;
        }
        out.push(strongest.alg);
    }
    return out;
}

export function openBoundary(app = null) {
    return app.name;
}
"#,
    )
    .unwrap();
    let (mock_url, mock_hits) = spawn_mock_oracle(vec![
        r#"{"fact_verified": false, "can_violate": false, "confidence": "high", "concrete_trigger": "", "reason": "Loop invariant guarantees strongest is non-null when out.length > 0."}"#.to_string(),
        r#"{"fact_verified": true, "can_violate": true, "confidence": "high", "concrete_trigger": "openBoundary()", "reason": "Default app=null dereferenced."}"#.to_string(),
    ]);
    // Default online (without --include-open): only the SAT loop candidate hits the oracle,
    // gets rejected cleanly (exit 0), and openBoundary is counted in open_boundaries_skipped.
    let def_out = run_sniff(
        sat_and_open.path(),
        &[
            "--skip-dotenv",
            "--check",
            "contracts",
            "--format",
            "json",
            ".",
        ],
        &[
            ("SNIFF_API_KEY", "test-key"),
            ("SNIFF_ENDPOINT", &mock_url),
            ("SNIFF_MODEL", "mock-model"),
        ],
    );
    assert_eq!(
        def_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&def_out.stderr)
    );
    assert_eq!(mock_hits.load(Ordering::SeqCst), 1);
    let def_json: serde_json::Value = serde_json::from_slice(&def_out.stdout).unwrap();
    assert_eq!(def_json["stats"]["sat_proven"], 0);
    assert_eq!(def_json["stats"]["oracle_rejected"], 1);
    assert!(
        def_json["stats"]["open_boundaries_skipped"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "expected open_boundaries_skipped >= 1 without --include-open: {def_json}"
    );

    // With --include-open: BOTH candidates are queried (including openBoundary),
    // and open-contract-boundary surfaces cleanly regardless of concurrent worker order!
    let (inc_url, inc_hits) = spawn_mock_oracle(vec![
        r#"{"fact_verified": true, "can_violate": true, "confidence": "high", "concrete_trigger": "openBoundary()", "reason": "Confirmed by mock oracle."}"#.to_string(),
        r#"{"fact_verified": true, "can_violate": true, "confidence": "high", "concrete_trigger": "openBoundary()", "reason": "Confirmed by mock oracle."}"#.to_string(),
    ]);
    let inc_out = run_sniff(
        sat_and_open.path(),
        &[
            "--skip-dotenv",
            "--check",
            "contracts",
            "--include-open",
            "--format",
            "json",
            ".",
        ],
        &[
            ("SNIFF_API_KEY", "test-key"),
            ("SNIFF_ENDPOINT", &inc_url),
            ("SNIFF_MODEL", "mock-model"),
        ],
    );
    assert_eq!(inc_out.status.code(), Some(1));
    assert_eq!(inc_hits.load(Ordering::SeqCst), 2);
    let inc_json: serde_json::Value = serde_json::from_slice(&inc_out.stdout).unwrap();
    assert!(
        inc_json["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["kind"] == "open-contract-boundary" && f["function"] == "openBoundary")
    );
}

#[test]
fn baseline_write_and_filter_survives_line_shifts_and_flags_new_regressions() {
    let tmp = TempDir::with_prefix("sniff-baseline-").unwrap();
    let py_file = tmp.path().join("parse.py");
    std::fs::write(
        &py_file,
        r#"
def legacy_slice(text: str) -> str:
    idx = text.find(":")
    return text[:idx]
"#,
    )
    .unwrap();
    let baseline_path = tmp.path().join(".sniff-baseline.json");

    // 1. --write-baseline snapshots existing finding and exits 0.
    let write_out = run_sniff(
        tmp.path(),
        &[
            "--skip-dotenv",
            "--offline",
            "--write-baseline",
            baseline_path.to_str().unwrap(),
            "--format",
            "json",
            ".",
        ],
        &[],
    );
    assert_eq!(
        write_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&write_out.stderr)
    );
    assert!(baseline_path.exists());

    // 2. Shift line numbers in parse.py and re-run with --baseline -> 0 findings, exit 0!
    std::fs::write(
        &py_file,
        r#"
# Added header comments to shift line numbers down.
# Still the exact same legacy function.


def legacy_slice(text: str) -> str:
    idx = text.find(":")
    return text[:idx]
"#,
    )
    .unwrap();
    let clean_out = run_sniff(
        tmp.path(),
        &[
            "--skip-dotenv",
            "--offline",
            "--baseline",
            baseline_path.to_str().unwrap(),
            "--format",
            "json",
            ".",
        ],
        &[],
    );
    assert_eq!(
        clean_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&clean_out.stderr)
    );
    let cjson: serde_json::Value = serde_json::from_slice(&clean_out.stdout).unwrap();
    assert!(cjson["findings"].as_array().unwrap().is_empty());
    assert_eq!(cjson["stats"]["suppressed"], 1);

    // 3. Introduce a NEW bug -> --baseline surfaces ONLY the new finding (exit 1).
    std::fs::write(
        &py_file,
        r#"
def legacy_slice(text: str) -> str:
    idx = text.find(":")
    return text[:idx]

def new_regression(text: str) -> str:
    pos = text.rfind("/")
    return text[:pos]
"#,
    )
    .unwrap();
    let reg_out = run_sniff(
        tmp.path(),
        &[
            "--skip-dotenv",
            "--offline",
            "--baseline",
            baseline_path.to_str().unwrap(),
            "--format",
            "json",
            ".",
        ],
        &[],
    );
    assert_eq!(reg_out.status.code(), Some(1));
    let rjson: serde_json::Value = serde_json::from_slice(&reg_out.stdout).unwrap();
    let findings = rjson["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["function"], "new_regression");
}

#[test]
fn since_mode_reports_only_new_and_grown_findings_and_stays_silent_otherwise() {
    let tmp = TempDir::with_prefix("sniff-engine-since-").unwrap();
    let write = |rel: &str, content: &str| {
        let full = tmp.path().join(rel);
        if let Some(p) = full.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(full, content).unwrap();
    };

    // Base commit: pre-existing S8 value-set (2 files) + pre-existing S9 `isRecord` (3 files)
    write(
        "src/lib/guards.ts",
        r#"
export const PLAN_TIERS = ["enterprise", "founder", "hobby", "team"];
export const INVOICE_RE = /^[A-Z]{2}-\d{6}$/;
export function isRecord(v: unknown): boolean {
    return typeof v === "object" && v !== null && !Array.isArray(v);
}
"#,
    );
    write(
        "src/a.ts",
        r#"
const TIERS = ["enterprise", "founder", "hobby", "team"];
function isRecord(v: unknown): boolean {
    return typeof v === "object" && v !== null && !Array.isArray(v);
}
export function useA(x: unknown) {
    return TIERS.length + (isRecord(x) ? 1 : 0);
}
"#,
    );
    write(
        "src/b.ts",
        r#"
function isRecord(v: unknown): boolean {
    return typeof v === "object" && v !== null && !Array.isArray(v);
}
export function useB(x: unknown) {
    return isRecord(x);
}
"#,
    );
    init_git(tmp.path());

    // 1. Touch an unrelated line in a pre-existing file -> `--since HEAD` must stay SILENT (exit 0).
    write(
        "src/a.ts",
        r#"
// harmless comment edit
const TIERS = ["enterprise", "founder", "hobby", "team"];
function isRecord(v: unknown): boolean {
    return typeof v === "object" && v !== null && !Array.isArray(v);
}
export function useA(x: unknown) {
    return TIERS.length + (isRecord(x) ? 1 : 0);
}
"#,
    );
    let silent = run_sniff(
        tmp.path(),
        &[
            "--skip-dotenv",
            "--offline",
            "--check",
            "slop",
            "--since",
            "HEAD",
            "--format",
            "json",
            ".",
        ],
        &[],
    );
    assert_eq!(
        silent.status.code(),
        Some(0),
        "expected silent exit 0 on unchanged pre-existing slop, stderr: {}",
        String::from_utf8_lossy(&silent.stderr)
    );
    let sjson: serde_json::Value = serde_json::from_slice(&silent.stdout).unwrap();
    assert!(
        sjson["findings"].as_array().unwrap().is_empty(),
        "pre-existing findings must be silent under --since: {sjson}"
    );

    // 2. Grow `isRecord` from 3 -> 4 files AND introduce a brand-new duplicated regex in `src/c.ts`.
    write(
        "src/c.ts",
        r#"
const LOCAL_INV = /^[A-Z]{2}-\d{6}$/;
function isRecord(v: unknown): boolean {
    return typeof v === "object" && v !== null && !Array.isArray(v);
}
export function useC(s: string, x: unknown) {
    return LOCAL_INV.test(s) && isRecord(x);
}
"#,
    );
    let delta = run_sniff(
        tmp.path(),
        &[
            "--skip-dotenv",
            "--offline",
            "--check",
            "slop",
            "--since",
            "HEAD",
            "--format",
            "json",
            ".",
        ],
        &[],
    );
    assert_eq!(
        delta.status.code(),
        Some(1),
        "expected exit 1 on new + grown findings, stderr: {}",
        String::from_utf8_lossy(&delta.stderr)
    );
    let djson: serde_json::Value = serde_json::from_slice(&delta.stdout).unwrap();
    let findings = djson["findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|f| {
            f["kind"] == "s9-scattered-helper"
                && f["file"] == "src/c.ts"
                && f["proof_fact"]
                    .as_str()
                    .unwrap_or("")
                    .contains("[Grew 3 -> 4 files since HEAD: +src/c.ts]")
        }),
        "expected grown S9 finding pointing to newly added src/c.ts: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| {
            f["kind"] == "s8-duplicated-knowledge"
                && f["proof_fact"]
                    .as_str()
                    .unwrap_or("")
                    .contains("[New since HEAD]")
                && f["proof_fact"]
                    .as_str()
                    .unwrap_or("")
                    .contains("[A-Z]{2}-\\d{6}")
        }),
        "expected brand-new S8 regex finding: {findings:?}"
    );
    assert!(
        !findings.iter().any(|f| {
            f["proof_fact"]
                .as_str()
                .unwrap_or("")
                .contains("enterprise")
        }),
        "pre-existing unchanged PLAN_TIERS value set must NOT be re-reported: {findings:?}"
    );
}

#[test]
fn markdown_mode_prints_findings_to_stdout_and_gates_exploratory_detectors() {
    let tmp = TempDir::with_prefix("sniff-terminal-ux-").unwrap();
    std::fs::write(
        tmp.path().join("a.ts"),
        r#"
export interface SingleImplPort {
    open(id: string): void;
    close(id: string): void;
}
export class ConcretePort implements SingleImplPort {
    open(id: string): void { console.log(id); }
    close(id: string): void { console.log(id); }
}
export function isRecord(v: unknown): boolean {
    return typeof v === "object" && v !== null && !Array.isArray(v);
}
"#,
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("b.ts"),
        r#"
function isRecord(v: unknown): boolean {
    return typeof v === "object" && v !== null && !Array.isArray(v);
}
export const useB = (x: unknown) => isRecord(x);
"#,
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("c.ts"),
        r#"
function isRecord(v: unknown): boolean {
    return typeof v === "object" && v !== null && !Array.isArray(v);
}
export const useC = (x: unknown) => isRecord(x);
"#,
    )
    .unwrap();

    // Default --offline --check slop prints S9 directly to stdout and excludes S7 by default.
    let md_out = run_sniff(
        tmp.path(),
        &["--skip-dotenv", "--offline", "--check", "slop", "."],
        &[],
    );
    assert_eq!(
        md_out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&md_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&md_out.stdout);
    let stderr = String::from_utf8_lossy(&md_out.stderr);
    assert!(
        stdout.contains("[UNVERIFIED] s9-scattered-helper"),
        "expected unverified offline findings printed to stdout in md mode: {stdout}"
    );
    assert!(
        stderr.contains("offline candidate(s)"),
        "expected offline candidate footer on stderr: {stderr}"
    );
    assert!(
        !stdout.contains("s7-single-impl-abstraction"),
        "S7 should be gated behind --include-open by default: {stdout}"
    );
    let md_report =
        std::fs::read_to_string(tmp.path().join("sniff-report.md")).expect("report written");
    assert!(
        !md_report.contains("(YES)"),
        "offline report must not leak raw LLM YES/NO prompts: {md_report}"
    );

    // Opting in with --include-open re-enables S7 exploratory findings.
    let open_out = run_sniff(
        tmp.path(),
        &[
            "--skip-dotenv",
            "--offline",
            "--include-open",
            "--check",
            "slop",
            "--format",
            "json",
            ".",
        ],
        &[],
    );
    assert_eq!(open_out.status.code(), Some(1));
    let ojson: serde_json::Value = serde_json::from_slice(&open_out.stdout).unwrap();
    assert!(
        ojson["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["kind"] == "s7-single-impl-abstraction"),
        "expected S7 finding when --include-open is set: {ojson}"
    );
}

#[test]
fn online_s10_semantic_reinvention_distills_caches_and_verifies_type4_drift() {
    let tmp = TempDir::with_prefix("sniff-s10-type4-").unwrap();
    std::fs::write(
        tmp.path().join("body_a.ts"),
        r#"
export function getBodyJson(req: any) {
    return new Promise((resolve, reject) => {
        let body = "";
        req.setEncoding("utf8");
        req.on("data", (chunk: string) => {
            body += chunk;
        });
        req.on("error", reject);
        req.on("end", () => {
            try {
                resolve(JSON.parse(body) || {});
            } catch (err) {
                reject(err);
            }
        });
    });
}
"#,
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("body_b.ts"),
        r#"
export function readJsonBody(req: any, maxBytes: number) {
    return new Promise((resolve, reject) => {
        const chunks: Buffer[] = [];
        let size = 0;
        req.on("data", (chunk: Buffer) => {
            size += chunk.length;
            if (size > maxBytes) {
                reject(new Error("Request body too large"));
                req.destroy();
                return;
            }
            chunks.push(chunk);
        });
        req.on("end", () => {
            try {
                const raw = Buffer.concat(chunks).toString("utf-8");
                resolve(raw ? JSON.parse(raw) : {});
            } catch {
                reject(new Error("Invalid JSON body"));
            }
        });
        req.on("error", reject);
    });
}
"#,
    )
    .unwrap();
    init_git(tmp.path());

    // Cold run with `--semantic` expects 5 oracle calls:
    // (1) distill batch, (2) card match, (3) Gate 1 verify, (4) Gate 2 veto (allow), (5) Gate 3 drift audit.
    let distill_resp = r#"{"cards":[{"id":0,"job":"read HTTP request body stream and parse JSON","category":"url_http","reusable_job":true},{"id":1,"job":"read HTTP request body stream and parse JSON with size limit","category":"url_http","reusable_job":true}]}"#.to_string();
    let match_resp =
        r#"{"pairs":[{"id_a":0,"id_b":1,"shared_job":"read and parse JSON HTTP request body"}]}"#
            .to_string();
    let verify_resp = r#"{"same_job":true,"confidence":"high","severity":"critical_drift","edge_case_drift":"readJsonBody enforces maxBytes and checks empty raw string, whereas getBodyJson has no size cap and coerces falsy JSON via || {}","actionable_fix":"Consolidate on readJsonBody with a configurable size limit.","reason":"Both read an IncomingMessage stream and parse JSON, with concrete size-limit and empty-body drift."}"#.to_string();
    let veto_allow_resp =
        r#"{"keep_separate":false,"veto_reason":"No distinct protocol or contract reason to maintain two stream JSON readers."}"#
            .to_string();
    let drift_ok_resp = r#"{"drift_verified":true,"grounded_drift":"readJsonBody enforces maxBytes and checks empty raw string, whereas getBodyJson omits both."}"#.to_string();

    // Without `--semantic`, S10 must stay completely off (0 oracle calls for this fixture).
    let (default_url, default_hits) = spawn_mock_oracle(vec![]);
    let default_run = run_sniff(
        tmp.path(),
        &["--skip-dotenv", "--check", "slop", "--format", "json", "."],
        &[
            ("SNIFF_API_KEY", "test-key"),
            ("SNIFF_ENDPOINT", &default_url),
            ("SNIFF_MODEL", "mock-model"),
        ],
    );
    assert_eq!(default_run.status.code(), Some(0));
    assert_eq!(
        default_hits.load(Ordering::SeqCst),
        0,
        "default scan without --semantic must not invoke S10"
    );

    let (cold_url, cold_hits) = spawn_mock_oracle(vec![
        distill_resp,
        match_resp.clone(),
        verify_resp.clone(),
        veto_allow_resp.clone(),
        drift_ok_resp.clone(),
    ]);
    let cold = run_sniff(
        tmp.path(),
        &[
            "--skip-dotenv",
            "--semantic",
            "--check",
            "slop",
            "--format",
            "json",
            ".",
        ],
        &[
            ("SNIFF_API_KEY", "test-key"),
            ("SNIFF_ENDPOINT", &cold_url),
            ("SNIFF_MODEL", "mock-model"),
        ],
    );
    assert_eq!(
        cold.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&cold.stderr)
    );
    assert_eq!(cold_hits.load(Ordering::SeqCst), 5);
    let cjson: serde_json::Value = serde_json::from_slice(&cold.stdout).unwrap();
    let findings = cjson["findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|f| {
            f["kind"] == "s10-semantic-reinvention"
                && f["tier"] == "high"
                && f["proof_fact"].as_str().unwrap_or("").contains("maxBytes")
        }),
        "expected verified high-tier S10 finding: {findings:?}"
    );
    // Cache must live inside .git/sniff-cache with a model-scoped filename (zero untracked working-tree files!)
    let cache_dir = tmp.path().join(".git").join("sniff-cache");
    let has_model_cache = std::fs::read_dir(&cache_dir)
        .unwrap()
        .filter_map(Result::ok)
        .any(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            name.starts_with("job-cards-v1-") && name.ends_with(".json")
        });
    assert!(
        has_model_cache,
        "expected model-scoped job-cards-v1-*.json in {}",
        cache_dir.display()
    );

    // Warm run skips distillation (only 4 calls: card match + Gate 1 + Gate 2 + Gate 3)!
    let (warm_url, warm_hits) = spawn_mock_oracle(vec![
        match_resp.clone(),
        verify_resp.clone(),
        veto_allow_resp.clone(),
        drift_ok_resp,
    ]);
    let warm = run_sniff(
        tmp.path(),
        &[
            "--skip-dotenv",
            "--semantic",
            "--check",
            "slop",
            "--format",
            "json",
            ".",
        ],
        &[
            ("SNIFF_API_KEY", "test-key"),
            ("SNIFF_ENDPOINT", &warm_url),
            ("SNIFF_MODEL", "mock-model"),
        ],
    );
    assert_eq!(warm.status.code(), Some(1));
    assert_eq!(
        warm_hits.load(Ordering::SeqCst),
        4,
        "warm run must reuse cached Job Cards and skip distillation"
    );

    // Gate 2 veto (`keep_separate: true`) must drop the candidate immediately without calling Gate 3 (3 warm calls).
    let veto_block_resp =
        r#"{"keep_separate":true,"veto_reason":"Distinct protocol adapters with separate wire contracts."}"#
            .to_string();
    let (veto_url, veto_hits) = spawn_mock_oracle(vec![
        match_resp.clone(),
        verify_resp.clone(),
        veto_block_resp,
    ]);
    let veto_run = run_sniff(
        tmp.path(),
        &[
            "--skip-dotenv",
            "--semantic",
            "--check",
            "slop",
            "--format",
            "json",
            ".",
        ],
        &[
            ("SNIFF_API_KEY", "test-key"),
            ("SNIFF_ENDPOINT", &veto_url),
            ("SNIFF_MODEL", "mock-model"),
        ],
    );
    assert_eq!(veto_run.status.code(), Some(0));
    assert_eq!(
        veto_hits.load(Ordering::SeqCst),
        3,
        "Gate 2 veto must short-circuit before Gate 3"
    );

    // Gate 3 drift rejection (`drift_verified: false`) must clear hallucinated drift and downgrade tier to medium.
    let drift_false_resp = r#"{"drift_verified":false,"grounded_drift":""}"#.to_string();
    let (drift_url, drift_hits) = spawn_mock_oracle(vec![
        match_resp,
        verify_resp,
        veto_allow_resp,
        drift_false_resp,
    ]);
    let drift_run = run_sniff(
        tmp.path(),
        &[
            "--skip-dotenv",
            "--semantic",
            "--check",
            "slop",
            "--format",
            "json",
            ".",
        ],
        &[
            ("SNIFF_API_KEY", "test-key"),
            ("SNIFF_ENDPOINT", &drift_url),
            ("SNIFF_MODEL", "mock-model"),
        ],
    );
    assert_eq!(drift_run.status.code(), Some(1));
    assert_eq!(drift_hits.load(Ordering::SeqCst), 4);
    let djson: serde_json::Value = serde_json::from_slice(&drift_run.stdout).unwrap();
    let df = &djson["findings"].as_array().unwrap()[0];
    assert_eq!(df["tier"], "medium");
    assert!(
        !df["proof_fact"].as_str().unwrap_or("").contains("Drift:"),
        "ungrounded drift must be stripped from proof_fact: {df:?}"
    );

    // Gate 3 invalid JSON error must record error + clear unverified drift (never keep unverified drift!).
    let (g3_err_url, g3_err_hits) = spawn_mock_oracle(vec![
        r#"{"pairs":[{"id_a":0,"id_b":1,"shared_job":"read and parse JSON HTTP request body"}]}"#.to_string(),
        r#"{"same_job":true,"confidence":"high","severity":"critical_drift","edge_case_drift":"unverified drift","actionable_fix":"merge","reason":"same job"}"#.to_string(),
        r#"{"keep_separate":false,"veto_reason":"ok"}"#.to_string(),
        "not valid json".to_string(),
    ]);
    let g3_err = run_sniff(
        tmp.path(),
        &[
            "--skip-dotenv",
            "--semantic",
            "--check",
            "slop",
            "--format",
            "json",
            ".",
        ],
        &[
            ("SNIFF_API_KEY", "test-key"),
            ("SNIFF_ENDPOINT", &g3_err_url),
            ("SNIFF_MODEL", "mock-model"),
        ],
    );
    assert_eq!(g3_err.status.code(), Some(1));
    assert_eq!(g3_err_hits.load(Ordering::SeqCst), 4);
    let g3_json: serde_json::Value = serde_json::from_slice(&g3_err.stdout).unwrap();
    assert_eq!(g3_json["stats"]["oracle_errors"], 1);
    assert_eq!(g3_json["findings"][0]["tier"], "medium");
    assert!(
        !g3_json["findings"][0]["proof_fact"]
            .as_str()
            .unwrap_or("")
            .contains("Drift:"),
        "Gate 3 error must clear unverified Gate 1 drift: {g3_json}"
    );

    // Strict `--max-queries` cap with `--semantic`: `--max-queries 2` must NEVER send > 2 HTTP requests!
    let (cap_url, cap_hits) = spawn_mock_oracle(vec![
        r#"{"pairs":[{"id_a":0,"id_b":1,"shared_job":"read and parse JSON HTTP request body"}]}"#.to_string(),
        r#"{"same_job":true,"confidence":"high","severity":"critical_drift","edge_case_drift":"drift","actionable_fix":"merge","reason":"same job"}"#.to_string(),
        r#"{"keep_separate":false,"veto_reason":"ok"}"#.to_string(),
        r#"{"drift_verified":true,"grounded_drift":"drift"}"#.to_string(),
    ]);
    let cap_run = run_sniff(
        tmp.path(),
        &[
            "--skip-dotenv",
            "--semantic",
            "--check",
            "slop",
            "--max-queries",
            "2",
            "--format",
            "json",
            ".",
        ],
        &[
            ("SNIFF_API_KEY", "test-key"),
            ("SNIFF_ENDPOINT", &cap_url),
            ("SNIFF_MODEL", "mock-model"),
        ],
    );
    assert!(
        cap_hits.load(Ordering::SeqCst) <= 2,
        "expected <= 2 HTTP queries with --max-queries 2, got {} (stderr={})",
        cap_hits.load(Ordering::SeqCst),
        String::from_utf8_lossy(&cap_run.stderr)
    );
}

#[test]
fn cts_files_are_indexed_and_since_tags_new_contract_findings() {
    let tmp = TempDir::with_prefix("sniff-cts-since-").unwrap();
    std::fs::write(
        tmp.path().join("base.cts"),
        "export function existingBad(s: string): string {\n  const i = s.indexOf(':');\n  return s.slice(0, i);\n}\n",
    )
    .unwrap();
    init_git(tmp.path());

    // Modify existing `.cts` file (exercises `build_base_repo_context` `eligible_fetch` for `.cts`
    // so the pre-existing finding is suppressed while a newly added one in the same `.cts` file surfaces!)
    std::fs::write(
        tmp.path().join("base.cts"),
        "export function existingBad(s: string): string {\n  const i = s.indexOf(':');\n  return s.slice(0, i);\n}\nexport function newBad(s: string): string {\n  const j = s.indexOf('/');\n  return s.slice(0, j);\n}\n",
    )
    .unwrap();
    // Also introduce a brand-new `.cts` file after HEAD.
    std::fs::write(
        tmp.path().join("added.cts"),
        "export function badSlice(s: string): string {\n  const i = s.indexOf(':');\n  return s.slice(0, i);\n}\n",
    )
    .unwrap();

    let out = run_sniff(
        tmp.path(),
        &[
            "--skip-dotenv",
            "--offline",
            "--check",
            "contracts",
            "--since",
            "HEAD",
            "--format",
            "json",
            ".",
        ],
        &[],
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["stats"]["files_indexed"], 2);
    let findings = parsed["findings"].as_array().unwrap();
    let fns: Vec<&str> = findings
        .iter()
        .map(|f| f["function"].as_str().unwrap_or(""))
        .collect();
    assert!(
        !fns.contains(&"existingBad") && fns.contains(&"newBad") && fns.contains(&"badSlice"),
        "pre-existing .cts bug must be filtered by base context while new .cts bugs surface: {findings:?}"
    );
    assert!(
        findings.iter().all(|f| {
            f["proof_fact"]
                .as_str()
                .unwrap_or("")
                .starts_with("[New since HEAD] ")
        }),
        "all new contract findings in --since mode must start with `[New since HEAD] `: {findings:?}"
    );
}

#[test]
fn output_flag_creates_missing_parent_directories() {
    let tmp = TempDir::with_prefix("sniff-nested-out-").unwrap();
    std::fs::write(
        tmp.path().join("clean.ts"),
        "export function ok(x: number) { return x + 1; }\n",
    )
    .unwrap();
    let nested = tmp
        .path()
        .join("reports")
        .join("nested")
        .join("sniff-out.md");

    let out = run_sniff(
        tmp.path(),
        &[
            "--skip-dotenv",
            "--offline",
            "--output",
            nested.to_str().unwrap(),
            ".",
        ],
        &[],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(nested.is_file(), "expected report at {}", nested.display());
    let body = std::fs::read_to_string(&nested).unwrap();
    assert!(body.contains("Sniff"), "unexpected report body: {body}");
}

#[test]
fn subdir_diff_since_non_ascii_paths_multi_segment_ignores_and_large_batch() {
    let tmp = TempDir::with_prefix("sniff-subdir-git-").unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("packages/web/src")).unwrap();
    std::fs::create_dir_all(root.join("packages/web/tests")).unwrap();
    std::fs::create_dir_all(root.join("packages/other/src")).unwrap();
    std::fs::create_dir_all(root.join("packages/legacy")).unwrap();
    std::fs::create_dir_all(root.join("packages/legacy2")).unwrap();
    std::fs::create_dir_all(root.join("src/types")).unwrap();

    // Multi-segment (including backslash normalization) and suffix-glob ignores in sniff.config.toml.
    std::fs::write(
        root.join("sniff.config.toml"),
        "ignore = [\"packages\\\\legacy\", \"*.gen.ts\"]\n",
    )
    .unwrap();
    std::fs::write(
        root.join("packages/web/src/clean.py"),
        "def ok(x: int) -> int:\n    return x + 1\n",
    )
    .unwrap();
    // Create 180 small files in base commit and modify them all in commit 2 to exercise
    // concurrent stdin/stdout handling in `git_batch_read_at_rev` without pipe deadlock.
    std::fs::create_dir_all(root.join("packages/bulk")).unwrap();
    for i in 0..180 {
        let padding = "# ".to_string() + &"a".repeat(80) + "\n";
        std::fs::write(
            root.join(format!("packages/bulk/m_{i:03}.py")),
            format!("{padding}def f_{i}(x: int) -> int:\n    return x + {i}\n"),
        )
        .unwrap();
    }
    init_git(root);

    // Commit 2: add committed bugs in packages/web (including space+non-ASCII filename),
    // packages/web/tests (must stay skipped!), packages/other (out of subdir scope),
    // packages/legacy & *.gen.ts (must be ignored by sniff.config.toml), and src/types
    // (must be un-skipped only when explicitly targeted with `--only src/types`).
    let bad_py = "def bad_slice(s: str) -> str:\n    i = s.find(':')\n    return s[:i]\n";
    let bad_ts = "export function badTs(s: string): string {\n  const i = s.indexOf(':');\n  return s.slice(0, i);\n}\n";
    std::fs::write(root.join("packages/web/src/café bug.py"), bad_py).unwrap();
    std::fs::write(root.join("packages/web/tests/test_ignored.py"), bad_py).unwrap();
    std::fs::write(root.join("packages/other/src/out_of_scope.py"), bad_py).unwrap();
    std::fs::write(root.join("packages/legacy/ignored.ts"), bad_ts).unwrap();
    std::fs::write(root.join("packages/legacy2/kept.ts"), bad_ts).unwrap();
    std::fs::write(root.join("packages/web/src/auto.gen.ts"), bad_ts).unwrap();
    std::fs::write(root.join("src/types/explicit.ts"), bad_ts).unwrap();
    for i in 0..180 {
        std::fs::write(
            root.join(format!("packages/bulk/m_{i:03}.py")),
            format!("def f_{i}(x: int) -> int:\n    return x + {}\n", i + 1),
        )
        .unwrap();
    }
    for args in [
        &["add", "."][..],
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-m",
            "commit2",
        ][..],
    ] {
        let st = Command::new("git")
            .current_dir(root)
            .args(args)
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} failed");
    }

    // 1. Subdirectory `--diff HEAD~1 packages/web` must find committed non-ASCII/space bug
    //    with git-root-relative path, exclude packages/other, skip tests/ & *.gen.ts.
    let diff_out = run_sniff(
        root,
        &[
            "--skip-dotenv",
            "--offline",
            "--check",
            "contracts",
            "--diff",
            "HEAD~1",
            "--format",
            "json",
            "packages/web",
        ],
        &[],
    );
    assert_eq!(
        diff_out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&diff_out.stderr)
    );
    let diff_json: serde_json::Value = serde_json::from_slice(&diff_out.stdout).unwrap();
    let diff_files: Vec<&str> = diff_json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["file"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(
        diff_files,
        vec!["packages/web/src/café bug.py"],
        "subdir --diff must report exact git-root-relative path and respect skips: {diff_json}"
    );

    // 2. Subdirectory `--since HEAD~1 packages/web` must also find the committed bug and
    //    complete cleanly across 180 modified bulk files (no cat-file pipe deadlock).
    let since_out = run_sniff(
        root,
        &[
            "--skip-dotenv",
            "--offline",
            "--check",
            "contracts",
            "--since",
            "HEAD~1",
            "--format",
            "json",
            "packages/web",
        ],
        &[],
    );
    assert_eq!(
        since_out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&since_out.stderr)
    );
    let since_json: serde_json::Value = serde_json::from_slice(&since_out.stdout).unwrap();
    let since_files: Vec<&str> = since_json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["file"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(
        since_files,
        vec!["packages/web/src/café bug.py"],
        "subdir --since must report exact git-root-relative path: {since_json}"
    );

    // 3. Full-repo scan respects multi-segment `packages/legacy` and `*.gen.ts` ignores,
    //    while `--only src/types` explicitly un-skips `src/types/explicit.ts`.
    let only_out = run_sniff(
        root,
        &[
            "--skip-dotenv",
            "--offline",
            "--check",
            "contracts",
            "--only",
            "src/types",
            "--format",
            "json",
            ".",
        ],
        &[],
    );
    assert_eq!(
        only_out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&only_out.stderr)
    );
    let only_json: serde_json::Value = serde_json::from_slice(&only_out.stdout).unwrap();
    let only_files: Vec<&str> = only_json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["file"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(
        only_files,
        vec!["src/types/explicit.ts"],
        "--only src/types must un-skip directory prefix: {only_json}"
    );

    // 4. `--only packages/web` must STILL skip `packages/web/tests/` and `*.gen.ts` while
    //    finding `packages/web/src/café bug.py`, and `--only packages/legacy2` must not be
    //    falsely matched by `packages\legacy`.
    let only_web = run_sniff(
        root,
        &[
            "--skip-dotenv",
            "--offline",
            "--check",
            "contracts",
            "--only",
            "packages/web",
            "--format",
            "json",
            ".",
        ],
        &[],
    );
    assert_eq!(only_web.status.code(), Some(1));
    let web_json: serde_json::Value = serde_json::from_slice(&only_web.stdout).unwrap();
    let web_files: Vec<&str> = web_json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["file"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(
        web_files,
        vec!["packages/web/src/café bug.py"],
        "--only packages/web must keep tests/ and *.gen.ts skipped: {web_json}"
    );

    let only_legacy2 = run_sniff(
        root,
        &[
            "--skip-dotenv",
            "--offline",
            "--check",
            "contracts",
            "--only",
            "packages/legacy2",
            "--format",
            "json",
            ".",
        ],
        &[],
    );
    assert_eq!(only_legacy2.status.code(), Some(1));
    let leg2_json: serde_json::Value = serde_json::from_slice(&only_legacy2.stdout).unwrap();
    assert_eq!(
        leg2_json["findings"][0]["file"], "packages/legacy2/kept.ts",
        "packages/legacy must not skip packages/legacy2: {leg2_json}"
    );

    // 5. Running from inside a subdirectory CWD (`cd packages/web && sniff --only src .`)
    //    AND from a parent CWD (`cd parent && sniff --only src/types <repo_name>`) must resolve
    //    `--only` against the canonical target path, not broken CWD-relative paths.
    let sub_cwd_out = run_sniff(
        &root.join("packages/web"),
        &[
            "--skip-dotenv",
            "--offline",
            "--check",
            "contracts",
            "--only",
            "src",
            "--format",
            "json",
            ".",
        ],
        &[],
    );
    assert_eq!(
        sub_cwd_out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&sub_cwd_out.stderr)
    );
    let sub_cwd_json: serde_json::Value = serde_json::from_slice(&sub_cwd_out.stdout).unwrap();
    assert_eq!(
        sub_cwd_json["findings"][0]["file"],
        "packages/web/src/café bug.py"
    );

    let parent_dir = root.parent().unwrap();
    let repo_name = root.file_name().unwrap().to_str().unwrap();
    let parent_cwd_out = run_sniff(
        parent_dir,
        &[
            "--skip-dotenv",
            "--offline",
            "--check",
            "contracts",
            "--only",
            "src/types",
            "--format",
            "json",
            repo_name,
        ],
        &[],
    );
    assert_eq!(
        parent_cwd_out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&parent_cwd_out.stderr)
    );
    let parent_cwd_json: serde_json::Value =
        serde_json::from_slice(&parent_cwd_out.stdout).unwrap();
    assert_eq!(
        parent_cwd_json["findings"][0]["file"],
        "src/types/explicit.ts"
    );

    // 6. `sniff --skip-dotenv --format json doctor packages/web` succeeds cleanly.
    let doc_out = run_sniff(
        root,
        &[
            "--skip-dotenv",
            "--format",
            "json",
            "doctor",
            "packages/web",
        ],
        &[],
    );
    assert_eq!(
        doc_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&doc_out.stderr)
    );
    let doc_json: serde_json::Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert_eq!(doc_json["config"]["ignore_entries"], 2);
}

#[test]
fn all_oracle_errors_exit_two_instead_of_reporting_clean() {
    let tmp = TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    let helper = "export function parseThing(raw: string) {\n  const x = raw.trim();\n  return x.length > 0 ? x : '';\n}\n";
    std::fs::write(tmp.path().join("src/a.ts"), helper).unwrap();
    std::fs::write(tmp.path().join("src/b.ts"), helper).unwrap();
    std::fs::write(tmp.path().join("src/c.ts"), helper).unwrap();

    // Spawn a local HTTP server returning 402 Insufficient Balance on every request.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let err_body =
            r#"{"error":{"message":"Insufficient Balance","code":"insufficient_balance_error"}}"#;
        let resp = format!(
            "HTTP/1.1 402 Payment Required\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            err_body.len(),
            err_body
        );
        if let Ok((mut stream, _)) = listener.accept() {
            drain_http_request(&mut stream);
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Both);
        }
    });

    let url = format!("http://{addr}/v1/chat/completions");
    let run = run_sniff(
        tmp.path(),
        &["--skip-dotenv", "--check", "slop", "--format", "json", "."],
        &[
            ("SNIFF_API_KEY", "test-key"),
            ("SNIFF_ENDPOINT", &url),
            ("SNIFF_MODEL", "mock-model"),
        ],
    );
    let _ = handle.join();

    let stderr = String::from_utf8_lossy(&run.stderr);
    assert_eq!(
        run.status.code(),
        Some(2),
        "all-error oracle run must exit 2 instead of Clean (0): stderr={stderr}"
    );
    assert!(
        stderr.contains("HTTP 402") && stderr.contains("Insufficient Balance"),
        "stderr must surface the actual oracle error: {stderr}"
    );
    assert!(
        !stderr.contains("Clean: 0 findings"),
        "all-error oracle run must never report Clean: {stderr}"
    );
}

#[test]
fn since_suppresses_preexisting_contracts_across_git_renames() {
    let tmp = TempDir::with_prefix("sniff-since-rename-contract-").unwrap();
    let root = tmp.path();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["config", "user.name", "Test"]);

    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("src/old_parser.py"),
        "def split_pair(text: str) -> str:\n    idx = text.find(':')\n    return text[:idx]\n",
    )
    .unwrap();
    git(&["add", "."]);
    git(&["commit", "-m", "initial"]);

    // Rename the file without changing the pre-existing contract bug.
    git(&["mv", "src/old_parser.py", "src/new_parser.py"]);
    git(&["commit", "-m", "rename parser"]);

    let out = run_sniff(
        root,
        &[
            "--skip-dotenv",
            "--offline",
            "--check",
            "contracts",
            "--since",
            "HEAD~1",
            "--format",
            "json",
            ".",
        ],
        &[],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "renaming an unchanged file must not re-emit pre-existing contracts under --since: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["findings"].as_array().unwrap().len(), 0);
}

#[test]
fn s2_checks_non_indexed_test_callers_for_keyword_spread_and_callback_overrides() {
    let tmp = TempDir::with_prefix("sniff-s2-test-callers-").unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("tests")).unwrap();

    // Python:
    // 1. `_render_type_w_subtype(..., prefix=None)` -> overridden in `tests/` via kwarg -> SUPPRESS.
    // 2. `_render_server_default(..., repr_=True)` -> called in `tests/` omitting `repr_` -> KEEP.
    // 3. `_spread_helper(..., flag=False)` -> called in `tests/` via `*args` -> SUPPRESS.
    // 4. `_py_opts_helper(..., opts={})` -> mutated dict `opts["k"] = 1` in test -> SUPPRESS.
    // 5. `_py_walrus_helper(..., flag=False)` -> comprehension walrus `[flag := True ...]` -> SUPPRESS.
    // 6. `_py_class_shadow(..., flag=False)` -> shadowed in class body `FLAG = True` -> SUPPRESS.
    std::fs::write(
        root.join("src/render.py"),
        r#"
def _render_type_w_subtype(type_, ctx, prefix=None):
    if prefix:
        return f"{prefix}{type_}:{ctx}"
    return f"{type_}:{ctx}"

def _render_server_default(default, ctx, repr_=True):
    if isinstance(default, str) and repr_:
        return f"{ctx}:{repr(default)}"
    return f"{ctx}:{default}"

def _spread_helper(a, b, flag=False):
    if flag:
        return a + b + 1
    return a + b

def _py_opts_helper(a, opts={}):
    if opts:
        return a + 10
    return a

def _py_walrus_helper(a, flag=False):
    if flag:
        return a + 20
    return a

def _py_class_shadow(a, flag=False):
    if flag:
        return a + 30
    return a

def _py_lambda_walrus(a, flag=False):
    if flag:
        return a + 40
    return a

def prod_callers(t, c):
    x1 = _render_type_w_subtype(t, c)
    x2 = _render_type_w_subtype(t, c)
    x3 = _render_type_w_subtype(t, c)
    y1 = _render_server_default("a", c)
    y2 = _render_server_default("b", c)
    y3 = _render_server_default("c", c)
    z1 = _spread_helper(1, 2)
    z2 = _spread_helper(3, 4)
    z3 = _spread_helper(5, 6)
    o1 = _py_opts_helper(1, {})
    o2 = _py_opts_helper(2, {})
    o3 = _py_opts_helper(3, {})
    w1 = _py_walrus_helper(1, False)
    w2 = _py_walrus_helper(2, False)
    w3 = _py_walrus_helper(3, False)
    c1 = _py_class_shadow(1, False)
    c2 = _py_class_shadow(2, False)
    c3 = _py_class_shadow(3, False)
    l1 = _py_lambda_walrus(1, False)
    l2 = _py_lambda_walrus(2, False)
    l3 = _py_lambda_walrus(3, False)
    return (x1, x2, x3, y1, y2, y3, z1, z2, z3, o1, o2, o3, w1, w2, w3, c1, c2, c3, l1, l2, l3)
"#,
    )
    .unwrap();
    std::fs::write(
        root.join("tests/test_render.py"),
        r#"
from src import render

FLAG = False

def test_external_dialect():
    # UTF-8 string escape inside test must not trip parser
    label = "\é"
    assert render._render_type_w_subtype("T", label, prefix="custom_dialect.")

def test_default_omitted():
    assert render._render_server_default("x", None)

def test_spread():
    args = (1, 2, True)
    assert render._spread_helper(*args)

def test_mutated_container_and_walrus():
    opts = {}
    opts["strict"] = True
    render._py_opts_helper(1, opts)
    flag = False
    _ = [flag := True for _ in [1]]
    render._py_walrus_helper(1, flag)

class TestClassShadow:
    FLAG = True
    res = render._py_class_shadow(1, FLAG)

def test_lambda_walrus():
    fn = lambda: ((FLAG := True) and render._py_lambda_walrus(1, FLAG))
    return fn()
"#,
    )
    .unwrap();

    // TypeScript / TSX / JS-with-JSX:
    // 1. `parseFlag(x, strict = false)` -> overridden in `tests/` inside JS `it(() => { ... })` -> SUPPRESS.
    // 2. `parseTemplateFlag(x, strict = false)` -> overridden inside nested JS template `${...}` -> SUPPRESS.
    // 3. `parseIntMode(x, mode = 1)` -> called in `it()` with variable `_1` -> SUPPRESS.
    // 4. `parseSameLineFp` -> unlowered callback + lowered call on same line -> SUPPRESS.
    // 5. `parseSameLineVar` -> unlowered callback passes runtime var `g` + lowered call passes `false` on same line -> SUPPRESS.
    // 6. `parseTernaryFlag` -> ternary `cond ? parseTernaryFlag(1, true) : { a: 1 }` -> SUPPRESS.
    // 7. `parseGenericFlag` -> TS generic call `parseGenericFlag<(x: number) => void>(1, true)` -> SUPPRESS.
    // 8. `parseJsxFlag` & `parseJsxSelfClose` -> TSX `<Card>{a} / {parseJsxFlag(1, true)}</Card>` & `<Comp x={1} />` -> SUPPRESS.
    // 9. `parseCrlfFlag` -> call after CRLF line-continued string `"foo \\\r\nbar"` -> SUPPRESS.
    // 10. `parseUnaryPlus` -> `+false` coerces to `0`, NOT `false` -> SUPPRESS.
    // 11. `parseMutatedOpts` -> `const opts = {}; opts.strict = true; parseMutatedOpts(1, opts)` -> SUPPRESS.
    // 12. `parseClosureShadow` -> nested `helper()` before inner `const FLAG = true` -> SUPPRESS.
    // 13. `parseJsxInPlainJs` -> plain `.js` test file containing JSX -> SUPPRESS.
    // 14. `parseDeadFlag` -> lowered local const `f = false` + unlowered `false` + multi-line chain + interface decl -> KEEP.
    // 15. `parseSameLineKeep` -> `const f = false; run(() => { parseSameLineKeep(1, false); }, parseSameLineKeep(1, f));` -> KEEP.
    // 16. `Service.deadMethod` -> unrelated free call `deadMethod(1, true)` in tests must NOT refute class method -> KEEP.
    std::fs::write(
        root.join("src/helper.ts"),
        r#"
function parseFlag(x: number, strict = false): number {
    return strict ? x * 2 : x + 1;
}
function parseTemplateFlag(x: number, strict = false): number {
    return strict ? x * 5 : x + 3;
}
function parseIntMode(x: number, mode = 1): number {
    return mode === 1 ? x + 1 : x * mode;
}
function parseSameLineFp(x: number, strict = false): number {
    return strict ? x * 7 : x + 4;
}
function parseSameLineVar(x: number, strict = false): number {
    return strict ? x * 11 : x + 6;
}
function parseTernaryFlag(x: number, strict = false): number {
    return strict ? x * 13 : x + 8;
}
function parseGenericFlag<T>(x: number, strict = false): number {
    return strict ? x * 17 : x + 9;
}
function parseJsxFlag(x: number, strict = false): number {
    return strict ? x * 19 : x + 10;
}
function parseJsxSelfClose(x: number, strict = false): number {
    return strict ? x * 23 : x + 11;
}
function parseCrlfFlag(x: number, strict = false): number {
    return strict ? x * 29 : x + 12;
}
function parseUnaryPlus(x: number, flag: unknown = false): number {
    return flag ? x * 41 : x + 15;
}
function parseMutatedOpts(x: number, opts: Record<string, boolean> = {}): number {
    return opts.strict ? x * 43 : x + 16;
}
function parseClosureShadow(x: number, flag = false): number {
    return flag ? x * 47 : x + 17;
}
function parseJsxInPlainJs(x: number, flag = false): number {
    return flag ? x * 53 : x + 18;
}
function parseForShadow(x: number, flag = false): number {
    return flag ? x * 59 : x + 19;
}
function parseOptCallMethod(x: number, flag = false): number {
    return flag ? x * 61 : x + 20;
}
function parseDeadFlag(x: number, dead = false): number {
    return dead ? x * 3 : x + 2;
}
function parseSameLineKeep(x: number, dead = false): number {
    return dead ? x * 31 : x + 13;
}
class Service {
    deadMethod(x: number, dead = false): number {
        return dead ? x * 37 : x + 14;
    }
}
export function runAll(s: Service): number {
    const a = parseFlag(1, false) + parseFlag(2, false) + parseFlag(3, false);
    const t = parseTemplateFlag(1, false) + parseTemplateFlag(2, false) + parseTemplateFlag(3, false);
    const m = parseIntMode(1, 1) + parseIntMode(2, 1) + parseIntMode(3, 1);
    const sl1 = parseSameLineFp(1, false) + parseSameLineFp(2, false) + parseSameLineFp(3, false);
    const sl2 = parseSameLineVar(1, false) + parseSameLineVar(2, false) + parseSameLineVar(3, false);
    const ter = parseTernaryFlag(1, false) + parseTernaryFlag(2, false) + parseTernaryFlag(3, false);
    const gen = parseGenericFlag<number>(1, false) + parseGenericFlag<number>(2, false) + parseGenericFlag<number>(3, false);
    const j1 = parseJsxFlag(1, false) + parseJsxFlag(2, false) + parseJsxFlag(3, false);
    const j2 = parseJsxSelfClose(1, false) + parseJsxSelfClose(2, false) + parseJsxSelfClose(3, false);
    const cr = parseCrlfFlag(1, false) + parseCrlfFlag(2, false) + parseCrlfFlag(3, false);
    const up = parseUnaryPlus(1, false) + parseUnaryPlus(2, false) + parseUnaryPlus(3, false);
    const mo = parseMutatedOpts(1, {}) + parseMutatedOpts(2, {}) + parseMutatedOpts(3, {});
    const cs = parseClosureShadow(1, false) + parseClosureShadow(2, false) + parseClosureShadow(3, false);
    const pj = parseJsxInPlainJs(1, false) + parseJsxInPlainJs(2, false) + parseJsxInPlainJs(3, false);
    const fs = parseForShadow(1, false) + parseForShadow(2, false) + parseForShadow(3, false);
    const oc = parseOptCallMethod(1, false) + parseOptCallMethod(2, false) + parseOptCallMethod(3, false);
    const b = parseDeadFlag(1, false) + parseDeadFlag(2, false) + parseDeadFlag(3, false);
    const sk = parseSameLineKeep(1, false) + parseSameLineKeep(2, false) + parseSameLineKeep(3, false);
    const dm = s.deadMethod(1, false) + s.deadMethod(2, false) + s.deadMethod(3, false);
    return a + t + m + sl1 + sl2 + ter + gen + j1 + j2 + cr + up + mo + cs + pj + fs + oc + b + sk + dm;
}
"#,
    )
    .unwrap();
    std::fs::write(
        root.join("tests/helper.test.tsx"),
        "declare function it(name: string, fn: () => void): void;\r\n\
declare function run(cb: () => void, v: number): number;\r\n\
declare function expect(x: unknown): { toEqual(v: unknown): void };\r\n\
const SHADOW_FLAG = false;\r\n\
interface FakeService { parseDeadFlag(x: number, dead?: boolean): number; }\r\n\
function loweredCaller(service: FakeService, g: boolean): number {\r\n\
    const f = false;\r\n\
    const a = service\r\n\
        .parseDeadFlag(1, f);\r\n\
    run(() => { parseSameLineFp(1, true); }, parseSameLineFp(1, false));\r\n\
    run(() => { parseSameLineVar(1, g); }, parseSameLineVar(1, false));\r\n\
    run(() => { parseSameLineKeep(1, false); }, parseSameLineKeep(1, f));\r\n\
    function innerShadow() { parseClosureShadow(1, SHADOW_FLAG); }\r\n\
    const SHADOW_FLAG = true;\r\n\
    innerShadow();\r\n\
    for (let cb = () => parseForShadow(1, SHADOW_FLAG), SHADOW_FLAG = true; false; ) { cb(); }\r\n\
    parseOptCallMethod?.call(null, 1, true);\r\n\
    return a;\r\n\
}\r\n\
it(\"overrides strict\", () => {\r\n\
    const nested = `a ${String(`b`)} c`;\r\n\
    parseFlag(1, true);\r\n\
    const interpolated = `${parseTemplateFlag(1, true)} ${nested}`;\r\n\
    const _1 = 99;\r\n\
    parseIntMode(1, _1);\r\n\
    const cond = true;\r\n\
    const ter = cond ? parseTernaryFlag(1, true) : { a: 1 };\r\n\
    parseGenericFlag<(x: number) => void>(1, true);\r\n\
    const el = <Card>{nested} / {parseJsxFlag(1, true)}</Card>;\r\n\
    expect(<Comp x={1} />).toEqual(parseJsxSelfClose(1, true));\r\n\
    const crlf = \"foo \\\r\nbar\";\r\n\
    parseCrlfFlag(1, true);\r\n\
    parseUnaryPlus(1, +false);\r\n\
    const opts: Record<string, boolean> = {};\r\n\
    opts.strict = true;\r\n\
    parseMutatedOpts(1, opts);\r\n\
    // Free call `deadMethod` must NOT refute class method `Service.deadMethod`.\r\n\
    deadMethod(1, true);\r\n\
    void [interpolated, ter, el, crlf];\r\n\
});\r\n\
it(\"keeps dead false\", () => {\r\n\
    parseDeadFlag(1, false);\r\n\
});\r\n",
    )
    .unwrap();
    std::fs::write(
        root.join("tests/jsx_in_js.test.js"),
        "export function renderPlainJs() { return <Wrap>{parseJsxInPlainJs(1, true)}</Wrap>; }\n",
    )
    .unwrap();

    // Rust:
    // 1. `rust_dead_flag(x, flag)` -> `*r` deref + `br#"..."#` raw byte string -> KEEP.
    // 2. `rust_macro_override(x, flag)` -> overridden inside `assert_eq!(...)` macro -> SUPPRESS.
    // 3. `rust_turbofish_override::<T>(x, flag)` -> overridden with `fn() -> i32` turbofish -> SUPPRESS.
    // 4. `RustSvc.assoc_override(x, flag)` -> associated fn called via `RustSvc::assoc_override(1, true)` -> SUPPRESS.
    // 5. `rust_mod_isolated(x, flag)` -> `mod inner` does NOT inherit outer `const FLAG = false` -> SUPPRESS.
    // 6. `rust_iflet_chain(x, flag)` -> `if let Some(f) = opt && rust_iflet_chain(1, f) > 0` shadows outer `let f = false` -> SUPPRESS.
    // 7. `rust_macro_generic_comma(a, b, flag)` -> custom macro with generic comma `HashMap::<i32, i32>::new()` -> SUPPRESS.
    std::fs::write(
        root.join("src/lib.rs"),
        r#"
struct RustSvc;
impl RustSvc {
    fn assoc_override(x: i32, flag: bool) -> i32 {
        if flag { x * 7 } else { x + 4 }
    }
    fn qself_override(x: i32, flag: bool) -> i32 {
        if flag { x * 19 } else { x + 8 }
    }
}
fn rust_dead_flag(x: i32, flag: bool) -> i32 {
    if flag { x * 2 } else { x + 1 }
}
fn rust_macro_override(x: i32, flag: bool) -> i32 {
    if flag { x * 3 } else { x + 2 }
}
fn rust_turbofish_override<T>(x: i32, flag: bool) -> i32 {
    let _ = std::marker::PhantomData::<T>;
    if flag { x * 5 } else { x + 3 }
}
fn rust_mod_isolated(x: i32, flag: bool) -> i32 {
    if flag { x * 11 } else { x + 5 }
}
fn rust_iflet_chain(x: i32, flag: bool) -> i32 {
    if flag { x * 13 } else { x + 6 }
}
fn rust_macro_generic_comma(_m: i32, _b: bool, flag: bool) -> i32 {
    if flag { 17 } else { 7 }
}
fn rust_macro_cmp_override(_cmp: bool, flag: bool, _c2: bool, _last: bool) -> i32 {
    if flag { 23 } else { 9 }
}
fn rust_const_generic_override(x: i32, flag: bool) -> i32 {
    if flag { x * 29 } else { x + 10 }
}
fn rust_inner_const_override(x: i32, flag: bool) -> i32 {
    if flag { x * 31 } else { x + 11 }
}
pub fn call_rust() -> i32 {
    rust_dead_flag(1, false)
        + rust_dead_flag(2, false)
        + rust_dead_flag(3, false)
        + rust_macro_override(1, false)
        + rust_macro_override(2, false)
        + rust_macro_override(3, false)
        + rust_turbofish_override::<i32>(1, false)
        + rust_turbofish_override::<i32>(2, false)
        + rust_turbofish_override::<i32>(3, false)
        + RustSvc::assoc_override(1, false)
        + RustSvc::assoc_override(2, false)
        + RustSvc::assoc_override(3, false)
        + RustSvc::qself_override(1, false)
        + RustSvc::qself_override(2, false)
        + RustSvc::qself_override(3, false)
        + rust_mod_isolated(1, false)
        + rust_mod_isolated(2, false)
        + rust_mod_isolated(3, false)
        + rust_iflet_chain(1, false)
        + rust_iflet_chain(2, false)
        + rust_iflet_chain(3, false)
        + rust_macro_generic_comma(1, false, false)
        + rust_macro_generic_comma(2, false, false)
        + rust_macro_generic_comma(3, false, false)
        + rust_macro_cmp_override(true, false, true, false)
        + rust_macro_cmp_override(true, false, true, false)
        + rust_macro_cmp_override(true, false, true, false)
        + rust_const_generic_override(1, false)
        + rust_const_generic_override(2, false)
        + rust_const_generic_override(3, false)
        + rust_inner_const_override(1, false)
        + rust_inner_const_override(2, false)
        + rust_inner_const_override(3, false)
}
"#,
    )
    .unwrap();
    std::fs::write(
        root.join("tests/rust_test.rs"),
        r##"
const MOD_FLAG: bool = false;
const OUTER_TRUE: bool = true;

mod inner_tests {
    use super::other_flag as MOD_FLAG;
    fn test_mod_isolation() {
        let _ = super::rust_mod_isolated(1, MOD_FLAG);
    }
}

fn run_const_generic<const MOD_FLAG: bool>() {
    let _ = rust_const_generic_override(1, MOD_FLAG);
}

fn test_rust_deref(r: &i32, opt: Option<bool>, a: i32, b: i32) -> i32 {
    let _raw = br#"not a call "rust_dead_flag(1, true)""#;
    assert_eq!(rust_macro_override(1, true), 3);
    let _ = rust_turbofish_override::<fn() -> i32>(1, true);
    let _ = RustSvc::assoc_override(1, true);
    let _ = <RustSvc>::qself_override(1, true);
    {
        let OUTER_TRUE = false;
        let _ = OUTER_TRUE;
        const LOCAL: bool = OUTER_TRUE;
        let _ = rust_inner_const_override(1, LOCAL);
    }
    let f = false;
    if let Some(f) = opt && rust_iflet_chain(1, f) > 0 {
        custom_dsl!(foo => rust_macro_generic_comma(HashMap::<i32, i32>::new(), false, true));
        custom_dsl!(bar => rust_macro_cmp_override(a < b, true, a > b, false));
    }
    custom_dsl!(keep => rust_dead_flag(a < b, false));
    rust_dead_flag(*r, f)
}
"##,
    )
    .unwrap();

    let out = run_sniff(
        root,
        &[
            "--skip-dotenv",
            "--offline",
            "--check",
            "slop",
            "--format",
            "json",
            ".",
        ],
        &[],
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let s2_funcs: Vec<&str> = json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["kind"] == "s2-constant-plumbed-param")
        .filter_map(|f| f["function"].as_str())
        .collect();
    for suppressed in [
        "_render_type_w_subtype",
        "_spread_helper",
        "_py_opts_helper",
        "_py_walrus_helper",
        "_py_class_shadow",
        "_py_lambda_walrus",
        "parseFlag",
        "parseTemplateFlag",
        "parseIntMode",
        "parseSameLineFp",
        "parseSameLineVar",
        "parseTernaryFlag",
        "parseGenericFlag",
        "parseJsxFlag",
        "parseJsxSelfClose",
        "parseCrlfFlag",
        "parseUnaryPlus",
        "parseMutatedOpts",
        "parseClosureShadow",
        "parseJsxInPlainJs",
        "parseForShadow",
        "parseOptCallMethod",
        "rust_macro_override",
        "rust_turbofish_override",
        "RustSvc.assoc_override",
        "RustSvc.qself_override",
        "rust_mod_isolated",
        "rust_iflet_chain",
        "rust_macro_generic_comma",
        "rust_macro_cmp_override",
        "rust_const_generic_override",
        "rust_inner_const_override",
    ] {
        assert!(
            !s2_funcs.contains(&suppressed),
            "test caller override for `{suppressed}` must suppress S2: {s2_funcs:?}"
        );
    }
    for kept in [
        "_render_server_default",
        "parseDeadFlag",
        "parseSameLineKeep",
        "Service.deadMethod",
        "rust_dead_flag",
    ] {
        assert!(
            s2_funcs.contains(&kept),
            "genuine S2 finding `{kept}` must be preserved: {s2_funcs:?}"
        );
    }
}
