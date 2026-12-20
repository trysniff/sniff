use super::{DossierRepositoryIndex, contains_identifier, is_test_path};
use crate::roles::{FileRole, classify_file_role};
use crate::types::{FileRecord, MethodRecord};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const MAX_SIBLING_OUTLIER_GROUPS: usize = 6;
const MAX_WRITE_ONLY_FIELDS: usize = 8;
const MAX_DRIFTED_ENUM_PAIRS: usize = 6;
const MAX_ENV_VAR_DRIFT_PAIRS: usize = 6;
const MAX_DEAD_CONFIG_KEYS: usize = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct InvariantMethodRef {
    pub(super) file_path: String,
    pub(super) method_name: String,
    pub(super) start_line: usize,
    pub(super) end_line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SiblingGuardOutlier {
    pub(super) group_label: String,
    pub(super) guard_name: String,
    pub(super) guard_definition: Option<String>,
    pub(super) total_siblings: usize,
    pub(super) guarded_siblings: Vec<InvariantMethodRef>,
    pub(super) outliers: Vec<InvariantMethodRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum WriteOnlyKind {
    PrivateInstanceField,
    PrivateModuleState,
}

impl WriteOnlyKind {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::PrivateInstanceField => "private instance field",
            Self::PrivateModuleState => "module-private state variable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WriteOnlyStateFinding {
    pub(super) kind: WriteOnlyKind,
    pub(super) file_path: String,
    pub(super) field_name: String,
    pub(super) write_lines: Vec<usize>,
    pub(super) writer_methods: Vec<InvariantMethodRef>,
    pub(super) test_read_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DriftedEnumUnionPair {
    pub(super) file_a: String,
    pub(super) name_a: String,
    pub(super) line_a: usize,
    pub(super) file_b: String,
    pub(super) name_b: String,
    pub(super) line_b: usize,
    pub(super) shared_variants: Vec<String>,
    pub(super) only_in_a: Vec<String>,
    pub(super) only_in_b: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct EnvVarDriftPair {
    pub(super) var_a: String,
    pub(super) file_a: String,
    pub(super) line_a: usize,
    pub(super) var_b: String,
    pub(super) file_b: String,
    pub(super) line_b: usize,
    pub(super) reason: &'static str,
    pub(super) methods: Vec<InvariantMethodRef>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DeadConfigKeyFinding {
    pub(super) file_path: String,
    pub(super) container_name: String,
    pub(super) key_name: String,
    pub(super) line: usize,
    pub(super) test_read_count: usize,
}

#[derive(Debug, Default)]
pub(super) struct InvariantIndex {
    pub(super) sibling_outliers: Vec<SiblingGuardOutlier>,
    pub(super) write_only_states: Vec<WriteOnlyStateFinding>,
    pub(super) drifted_enums: Vec<DriftedEnumUnionPair>,
    pub(super) env_var_drifts: Vec<EnvVarDriftPair>,
    pub(super) dead_config_keys: Vec<DeadConfigKeyFinding>,
    pub(super) by_method: HashMap<(String, String, usize), Vec<String>>,
}

struct ProdMethod<'a> {
    file: &'a FileRecord,
    method: &'a MethodRecord,
    lower_path: String,
    code_only: String,
    method_ref: InvariantMethodRef,
}

pub(super) fn build_invariant_index(
    file_records: &[FileRecord],
    files_by_lower_path: &HashMap<String, usize>,
    test_runner_methods: &HashSet<(String, usize)>,
) -> InvariantIndex {
    let mut prod_methods = Vec::<ProdMethod<'_>>::new();
    let mut methods_by_file = vec![Vec::<usize>::new(); file_records.len()];

    for (file_idx, file) in file_records.iter().enumerate() {
        if is_non_production_file(file) {
            continue;
        }
        let lower_path = file.file_path.to_lowercase();
        for method in &file.methods {
            if test_runner_methods.contains(&(lower_path.clone(), method.start_line)) {
                continue;
            }
            let idx = prod_methods.len();
            let code_only = strip_comments_and_strings(&method.language, &method.source);
            let method_ref = InvariantMethodRef {
                file_path: file.file_path.clone(),
                method_name: method.name.clone(),
                start_line: method.start_line,
                end_line: method.end_line,
            };
            methods_by_file[file_idx].push(idx);
            prod_methods.push(ProdMethod {
                file,
                method,
                lower_path: lower_path.clone(),
                code_only,
                method_ref,
            });
        }
    }

    let sibling_outliers = detect_sibling_guard_outliers(
        file_records,
        &prod_methods,
        &methods_by_file,
        files_by_lower_path,
    );
    let write_only_states = detect_write_only_state(file_records, &prod_methods, &methods_by_file);
    let drifted_enums = detect_drifted_enum_unions(file_records);
    let env_var_drifts = detect_env_var_drift(file_records, &prod_methods, &methods_by_file);
    let dead_config_keys = detect_dead_config_keys(file_records);

    let mut by_method = HashMap::<(String, String, usize), Vec<String>>::new();
    for group in &sibling_outliers {
        let guard_def_clause = group
            .guard_definition
            .as_ref()
            .map(|d| format!(" (`{d}`)"))
            .unwrap_or_default();
        let peer_examples: Vec<String> = group
            .guarded_siblings
            .iter()
            .take(3)
            .map(|m| {
                format!(
                    "{}:{}::{}",
                    short_path_tail(&m.file_path),
                    m.start_line,
                    m.method_name
                )
            })
            .collect();
        for outlier in &group.outliers {
            let note = format!(
                "sibling missing-guard outlier observation: {} of {} sibling handlers in `{}` call guard `{}`{guard_def_clause} (e.g. {}), while this sibling does not — verify whether omitting `{}` is intentional or a missed guard",
                group.guarded_siblings.len(),
                group.total_siblings,
                group.group_label,
                group.guard_name,
                peer_examples.join(", "),
                group.guard_name,
            );
            let key = (
                outlier.file_path.to_lowercase(),
                outlier.method_name.clone(),
                outlier.start_line,
            );
            let list = by_method.entry(key).or_default();
            if !list.contains(&note) {
                list.push(note);
            }
        }
    }

    for finding in &write_only_states {
        let test_note = if finding.test_read_count > 0 {
            format!(
                " (read only in {} test reference(s))",
                finding.test_read_count
            )
        } else {
            String::new()
        };
        let write_lines = finding
            .write_lines
            .iter()
            .take(4)
            .map(|l| format!("L{l}"))
            .collect::<Vec<_>>()
            .join(", ");
        let note = format!(
            "write-only state observation: {} `{}` in `{}` is written at [{}] but has 0 production reads across the scanned repository{test_note}; verify whether this field is dead-plumbed state",
            finding.kind.label(),
            finding.field_name,
            short_path_tail(&finding.file_path),
            write_lines,
        );
        for writer in &finding.writer_methods {
            let key = (
                writer.file_path.to_lowercase(),
                writer.method_name.clone(),
                writer.start_line,
            );
            let list = by_method.entry(key).or_default();
            if !list.contains(&note) {
                list.push(note.clone());
            }
        }
    }

    for pair in &env_var_drifts {
        let note = format!(
            "drifted env-var observation ({}): `{}` ({}:{}) vs `{}` ({}:{}) — verify whether one is a typo or unit-suffix mismatch",
            pair.reason,
            pair.var_a,
            short_path_tail(&pair.file_a),
            pair.line_a,
            pair.var_b,
            short_path_tail(&pair.file_b),
            pair.line_b,
        );
        for method in &pair.methods {
            let key = (
                method.file_path.to_lowercase(),
                method.method_name.clone(),
                method.start_line,
            );
            let list = by_method.entry(key).or_default();
            if !list.contains(&note) {
                list.push(note.clone());
            }
        }
    }

    InvariantIndex {
        sibling_outliers,
        write_only_states,
        drifted_enums,
        env_var_drifts,
        dead_config_keys,
        by_method,
    }
}

fn detect_env_var_drift(
    file_records: &[FileRecord],
    prod_methods: &[ProdMethod<'_>],
    methods_by_file: &[Vec<usize>],
) -> Vec<EnvVarDriftPair> {
    struct EnvUse {
        file_idx: usize,
        file_path: String,
        lower_path: String,
        line: usize,
    }

    let mut uses_by_var = BTreeMap::<String, Vec<EnvUse>>::new();
    for (file_idx, file) in file_records.iter().enumerate() {
        if is_non_production_file(file) {
            continue;
        }
        let lower_path = file.file_path.to_lowercase();
        let source = if file.language == "rust" {
            strip_rust_cfg_test_tail(&file.source)
        } else {
            file.source.as_str()
        };
        for (var_name, line) in extract_env_var_reads(&file.language, source) {
            if is_ignored_env_var(&var_name) {
                continue;
            }
            uses_by_var.entry(var_name).or_default().push(EnvUse {
                file_idx,
                file_path: file.file_path.clone(),
                lower_path: lower_path.clone(),
                line,
            });
        }
    }

    let vars: Vec<(String, Vec<EnvUse>, HashSet<String>)> = uses_by_var
        .into_iter()
        .map(|(name, uses)| {
            let files: HashSet<String> = uses.iter().map(|u| u.lower_path.clone()).collect();
            (name, uses, files)
        })
        .collect();

    if vars.len() < 2 {
        return Vec::new();
    }

    let mut pairs = Vec::<EnvVarDriftPair>::new();
    for i in 0..vars.len() {
        for j in (i + 1)..vars.len() {
            let (name_a, uses_a, files_a) = &vars[i];
            let (name_b, uses_b, files_b) = &vars[j];
            // If both env vars appear in any shared file, treat them as an intentional pair/alias.
            if files_a.iter().any(|f| files_b.contains(f)) {
                continue;
            }
            let Some(reason) = classify_env_var_drift(name_a, name_b, files_a.len(), files_b.len())
            else {
                continue;
            };
            let first_a = &uses_a[0];
            let first_b = &uses_b[0];
            let mut methods = Vec::new();
            for m in enclosing_methods_for_lines(
                &[first_a.line],
                prod_methods,
                &methods_by_file[first_a.file_idx],
            ) {
                methods.push(m);
            }
            for m in enclosing_methods_for_lines(
                &[first_b.line],
                prod_methods,
                &methods_by_file[first_b.file_idx],
            ) {
                if !methods.contains(&m) {
                    methods.push(m);
                }
            }
            pairs.push(EnvVarDriftPair {
                var_a: name_a.clone(),
                file_a: first_a.file_path.clone(),
                line_a: first_a.line,
                var_b: name_b.clone(),
                file_b: first_b.file_path.clone(),
                line_b: first_b.line,
                reason,
                methods,
            });
        }
    }

    pairs.sort_by(|a, b| {
        a.reason
            .cmp(b.reason)
            .then_with(|| a.var_a.cmp(&b.var_a))
            .then_with(|| a.var_b.cmp(&b.var_b))
    });
    pairs.truncate(MAX_ENV_VAR_DRIFT_PAIRS);
    pairs
}

fn extract_env_var_reads(language: &str, source: &str) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = idx + 1;
        let line = match language {
            "python" => strip_inline_py_comment(raw_line),
            _ => strip_inline_js_comment(raw_line),
        };
        match language {
            "python" => {
                for pat in ["os.getenv(", "os.environ.get(", "os.environ["] {
                    collect_quoted_arg_after(line, pat, line_no, &mut out);
                }
            }
            "typescript" | "javascript" => {
                for pat in ["process.env.", "import.meta.env."] {
                    collect_ident_after(line, pat, line_no, &mut out);
                }
                for pat in ["process.env[", "Deno.env.get("] {
                    collect_quoted_arg_after(line, pat, line_no, &mut out);
                }
            }
            "rust" => {
                for pat in ["env::var(", "env::var_os(", "option_env!("] {
                    collect_quoted_arg_after(line, pat, line_no, &mut out);
                }
            }
            _ => {}
        }
    }
    out
}

fn collect_quoted_arg_after(line: &str, pat: &str, line_no: usize, out: &mut Vec<(String, usize)>) {
    let mut pos = 0;
    while let Some(found) = line[pos..].find(pat) {
        let start = pos + found + pat.len();
        let rest = line[start..].trim_start();
        if let Some(quote) = rest.bytes().next().filter(|&b| b == b'"' || b == b'\'')
            && let Some(end_q) = rest[1..].find(quote as char)
        {
            let candidate = &rest[1..1 + end_q];
            if is_upper_snake_env_var(candidate) {
                out.push((candidate.to_string(), line_no));
            }
        }
        pos = start;
    }
}

fn collect_ident_after(line: &str, pat: &str, line_no: usize, out: &mut Vec<(String, usize)>) {
    let mut pos = 0;
    while let Some(found) = line[pos..].find(pat) {
        let start = pos + found + pat.len();
        let ident: String = line[start..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let ident_len = ident.len();
        if is_upper_snake_env_var(&ident) {
            out.push((ident, line_no));
        }
        pos = start + ident_len;
    }
}

fn is_upper_snake_env_var(name: &str) -> bool {
    name.len() >= 6
        && name.contains('_')
        && !name.starts_with('_')
        && !name.ends_with('_')
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && name.bytes().any(|b| b.is_ascii_uppercase())
}

fn is_ignored_env_var(name: &str) -> bool {
    matches!(
        name,
        "NODE_ENV"
            | "PYTHON_ENV"
            | "RUST_LOG"
            | "RUST_BACKTRACE"
            | "HTTP_PROXY"
            | "HTTPS_PROXY"
            | "ALL_PROXY"
            | "NO_PROXY"
            | "GITHUB_TOKEN"
            | "GITHUB_ACTIONS"
            | "GITHUB_SHA"
            | "GITHUB_REF"
            | "GITHUB_WORKSPACE"
            | "GITHUB_REPOSITORY"
            | "XDG_CONFIG_HOME"
            | "XDG_CACHE_HOME"
            | "XDG_DATA_HOME"
            | "LOCAL_APPDATA"
            | "USER_PROFILE"
            | "PROGRAM_FILES"
    )
}

fn strip_env_unit_suffix(s: &str) -> (&str, Option<&'static str>) {
    const UNIT_SUFFIXES: &[&str] = &[
        "_MS",
        "_MILLIS",
        "_MILLISECONDS",
        "_S",
        "_SEC",
        "_SECS",
        "_SECONDS",
        "_MIN",
        "_MINS",
        "_MINUTES",
        "_HR",
        "_HOURS",
        "_BYTES",
        "_KB",
        "_MB",
        "_GB",
        "_CENTS",
        "_USD",
        "_DOLLARS",
    ];
    for &suf in UNIT_SUFFIXES {
        if let Some(base) = s.strip_suffix(suf) {
            return (base, Some(suf));
        }
    }
    (s, None)
}

fn classify_env_var_drift(
    a: &str,
    b: &str,
    files_a: usize,
    files_b: usize,
) -> Option<&'static str> {
    let (base_a, unit_a) = strip_env_unit_suffix(a);
    let (base_b, unit_b) = strip_env_unit_suffix(b);
    if base_a == base_b
        && base_a.contains('_')
        && unit_a != unit_b
        && (unit_a.is_some() || unit_b.is_some())
    {
        return Some("unit-suffix mismatch");
    }

    // Near-miss typo check: require same leading namespace token, at least one isolated file,
    // and disallow intentional sibling/variant pairs (digits, trailing S, HTTP/HTTPS, etc.).
    if files_a.min(files_b) > 1 {
        return None;
    }
    let first_a = a.split('_').next().unwrap_or("");
    let first_b = b.split('_').next().unwrap_or("");
    if first_a != first_b || first_a.len() < 3 {
        return None;
    }
    // Reject simple pluralization (`_HOST` vs `_HOSTS`) or digit variants (`_V1` vs `_V2`).
    if a.strip_suffix('S') == Some(b) || b.strip_suffix('S') == Some(a) {
        return None;
    }
    let non_digit_a: String = a.chars().filter(|c| !c.is_ascii_digit()).collect();
    let non_digit_b: String = b.chars().filter(|c| !c.is_ascii_digit()).collect();
    if non_digit_a == non_digit_b {
        return None;
    }
    // Reject known intentional sibling token substitutions.
    let toks_a: Vec<&str> = a.split('_').collect();
    let toks_b: Vec<&str> = b.split('_').collect();
    if toks_a.len() == toks_b.len() {
        let diff_pairs: Vec<(&str, &str)> = toks_a
            .iter()
            .zip(toks_b.iter())
            .filter(|(x, y)| x != y)
            .map(|(x, y)| (*x, *y))
            .collect();
        if diff_pairs.len() == 1 {
            let (da, db) = diff_pairs[0];
            let pair = if da < db { (da, db) } else { (db, da) };
            if matches!(
                pair,
                ("HTTP", "HTTPS")
                    | ("IN", "OUT")
                    | ("MIN", "MAX")
                    | ("DEV", "PROD")
                    | ("GET", "SET")
                    | ("ID", "IP")
                    | ("KEY", "KEYS")
                    | ("HOST", "PORT")
                    | ("HOST", "POST")
                    | ("API", "APP")
                    | ("URL", "URI")
                    | ("DIR", "FILE")
                    | ("END", "ENV")
                    | ("SRC", "DST")
                    | ("OLD", "NEW")
                    | ("READ", "WRITE")
                    | ("PUBLIC", "PRIVATE")
                    | ("TEST", "TEXT")
                    | ("LOG", "LOGS")
                    | ("PAT", "PATH")
                    | ("BIN", "DIR")
                    | ("RAW", "ROW")
                    | ("RUN", "RUNS")
            ) {
                return None;
            }
        }
    }

    let min_len = a.len().min(b.len());
    let dist = levenshtein_bounded(a, b, 2)?;
    if (dist == 1 && min_len >= 9) || (dist == 2 && min_len >= 15) {
        Some("near-miss env-var name")
    } else {
        None
    }
}

fn levenshtein_bounded(a: &str, b: &str, max_dist: usize) -> Option<usize> {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len().abs_diff(bb.len()) > max_dist {
        return None;
    }
    let mut prev: Vec<usize> = (0..=bb.len()).collect();
    let mut curr = vec![0usize; bb.len() + 1];
    for (i, &ca) in ab.iter().enumerate() {
        curr[0] = i + 1;
        let mut row_min = curr[0];
        for (j, &cb) in bb.iter().enumerate() {
            let cost = usize::from(ca != cb);
            let v = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
            curr[j + 1] = v;
            row_min = row_min.min(v);
        }
        if row_min > max_dist {
            return None;
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    let d = prev[bb.len()];
    (d <= max_dist).then_some(d)
}

fn detect_dead_config_keys(file_records: &[FileRecord]) -> Vec<DeadConfigKeyFinding> {
    let mut findings = Vec::<DeadConfigKeyFinding>::new();

    for (file_idx, file) in file_records.iter().enumerate() {
        if is_non_production_file(file) {
            continue;
        }
        let containers = match file.language.as_str() {
            "python" => extract_python_config_containers(&file.source),
            "typescript" | "javascript" => extract_ts_default_config_containers(&file.source),
            _ => Vec::new(),
        };
        for (container_name, keys) in containers {
            if file_uses_dynamic_config_reflection(&file.source, &container_name) {
                continue;
            }
            for (key_name, decl_line) in keys {
                if key_name.len() < 4
                    || key_name.starts_with('_')
                    || matches!(
                        key_name.as_str(),
                        "model_config" | "Config" | "schema" | "version" | "enabled" | "debug"
                    )
                {
                    continue;
                }
                let mut prod_read = false;
                let mut test_reads = 0usize;
                let quoted_a = format!("\"{key_name}\"");
                let quoted_b = format!("'{key_name}'");

                for (other_idx, other) in file_records.iter().enumerate() {
                    let is_prod = !is_non_production_file(other);
                    for (line_idx, line) in other.source.lines().enumerate() {
                        if other_idx == file_idx && line_idx + 1 == decl_line {
                            continue;
                        }
                        let matched = contains_attr_access(line, &key_name)
                            || line.contains(&quoted_a)
                            || line.contains(&quoted_b)
                            || (other_idx != file_idx && contains_identifier(line, &key_name));
                        if matched {
                            if is_prod {
                                prod_read = true;
                                break;
                            } else {
                                test_reads += 1;
                            }
                        }
                    }
                    if prod_read {
                        break;
                    }
                }

                if !prod_read {
                    findings.push(DeadConfigKeyFinding {
                        file_path: file.file_path.clone(),
                        container_name: container_name.clone(),
                        key_name,
                        line: decl_line,
                        test_read_count: test_reads,
                    });
                }
            }
        }
    }

    findings.sort_by(|a, b| {
        a.file_path
            .cmp(&b.file_path)
            .then_with(|| a.container_name.cmp(&b.container_name))
            .then_with(|| a.line.cmp(&b.line))
    });
    findings.truncate(MAX_DEAD_CONFIG_KEYS);
    findings
}

fn extract_python_config_containers(source: &str) -> Vec<(String, Vec<(String, usize)>)> {
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;

    while i < lines.len() {
        let raw = lines[i];
        let trimmed = raw.trim();

        // 1. `class *Settings(BaseSettings):`
        if let Some(rest) = trimmed.strip_prefix("class ")
            && let Some(open) = rest.find('(')
            && let Some(close) = rest[open + 1..].find(')')
        {
            let name = rest[..open].trim();
            let bases = &rest[open + 1..open + 1 + close];
            if is_valid_ident(name) && bases.contains("BaseSettings") {
                let class_indent = raw.len() - raw.trim_start().len();
                let mut keys = Vec::new();
                let mut end = i;
                while end + 1 < lines.len() && end - i < 120 {
                    let next_raw = lines[end + 1];
                    let next_trim = next_raw.trim();
                    if next_trim.is_empty() || next_trim.starts_with('#') {
                        end += 1;
                        continue;
                    }
                    let indent = next_raw.len() - next_raw.trim_start().len();
                    if indent <= class_indent {
                        break;
                    }
                    end += 1;
                    if next_trim.starts_with("def ")
                        || next_trim.starts_with("class ")
                        || next_trim.starts_with('@')
                    {
                        break;
                    }
                    if let Some(field) = leading_ident(next_trim) {
                        let after = next_trim[field.len()..].trim_start();
                        if after.starts_with(':') {
                            keys.push((field, end + 1));
                        }
                    }
                }
                if keys.len() >= 2 {
                    out.push((name.to_string(), keys));
                }
                i = end + 1;
                continue;
            }
        }

        // 2. Top-level `DEFAULT_*CONFIG = { "key": ... }` / `DEFAULT_SETTINGS = { ... }`
        if !raw.starts_with(' ')
            && !raw.starts_with('\t')
            && let Some((name, after_eq)) = parse_ident_then_eq(trimmed)
        {
            let upper = name.to_uppercase();
            if (upper.starts_with("DEFAULT_")
                && (upper.contains("CONFIG") || upper.contains("SETTINGS")))
                && after_eq.trim_start().starts_with('{')
            {
                let mut keys = Vec::new();
                let mut depth = 0i32;
                let mut end = i;
                for (offset, &line) in lines[i..].iter().take(120).enumerate() {
                    end = i + offset;
                    let clean = strip_inline_py_comment(line);
                    if depth == 1 {
                        let t = clean.trim();
                        if let Some((k, _)) = t.split_once(':')
                            && let Some(slug) = parse_exact_string_slug(k.trim())
                            && is_valid_ident(&slug)
                        {
                            keys.push((slug, end + 1));
                        }
                    }
                    for ch in clean.chars() {
                        if ch == '{' {
                            depth += 1;
                        } else if ch == '}' {
                            depth -= 1;
                        }
                    }
                    if offset > 0 && depth <= 0 {
                        break;
                    }
                }
                if keys.len() >= 2 {
                    out.push((name, keys));
                }
                i = end + 1;
                continue;
            }
        }

        i += 1;
    }
    out
}

fn extract_ts_default_config_containers(source: &str) -> Vec<(String, Vec<(String, usize)>)> {
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;

    while i < lines.len() {
        let raw = lines[i];
        if raw.starts_with(' ') || raw.starts_with('\t') {
            i += 1;
            continue;
        }
        let trimmed = raw.trim();
        let rest = trimmed
            .strip_prefix("const ")
            .or_else(|| trimmed.strip_prefix("export const "));
        if let Some(rest) = rest
            && let Some((name, after_eq)) = parse_ident_then_eq(rest)
        {
            let upper = name.to_uppercase();
            if upper.starts_with("DEFAULT_")
                && (upper.contains("CONFIG") || upper.contains("SETTINGS"))
                && after_eq.trim_start().starts_with('{')
            {
                let mut keys = Vec::new();
                let mut depth = 0i32;
                let mut end = i;
                for (offset, &line) in lines[i..].iter().take(120).enumerate() {
                    end = i + offset;
                    let clean = strip_inline_js_comment(line);
                    if depth == 1 {
                        let t = clean.trim();
                        if let Some((k, _)) = t.split_once(':')
                            && let Some(ident) = leading_ident(k.trim())
                        {
                            keys.push((ident, end + 1));
                        }
                    }
                    for ch in clean.chars() {
                        if ch == '{' {
                            depth += 1;
                        } else if ch == '}' {
                            depth -= 1;
                        }
                    }
                    if offset > 0 && depth <= 0 {
                        break;
                    }
                }
                if keys.len() >= 2 {
                    out.push((name, keys));
                }
                i = end + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn file_uses_dynamic_config_reflection(source: &str, container_name: &str) -> bool {
    source.contains("model_dump(")
        || source.contains("asdict(")
        || source.contains("vars(")
        || source.contains("Object.keys(")
        || source.contains("Object.entries(")
        || source.contains("Object.values(")
        || source.contains("JSON.stringify(")
        || source.contains(&format!("...{container_name}"))
        || source.contains(&format!("**{container_name}"))
        || source.contains(&format!("{container_name}.items()"))
        || source.contains(&format!("{container_name}.keys()"))
        || source.contains(&format!("{container_name}.copy()"))
        || source.contains(&format!("dict({container_name})"))
}

struct NamedStringSet {
    file_path: String,
    lower_path: String,
    name: String,
    line: usize,
    variants: BTreeSet<String>,
    name_tokens: BTreeSet<String>,
}

fn detect_drifted_enum_unions(file_records: &[FileRecord]) -> Vec<DriftedEnumUnionPair> {
    let mut sets = Vec::<NamedStringSet>::new();

    for file in file_records {
        if is_non_production_file(file) {
            continue;
        }
        let lower_path = file.file_path.to_lowercase();
        let source = if file.language == "rust" {
            strip_rust_cfg_test_tail(&file.source)
        } else {
            file.source.as_str()
        };
        let extracted = match file.language.as_str() {
            "typescript" | "javascript" => extract_ts_named_string_sets(source),
            "python" => extract_python_named_string_sets(source),
            "rust" => extract_rust_named_string_sets(source),
            _ => Vec::new(),
        };
        for (name, line, variants) in extracted {
            if variants.len() < 4 || variants.len() > 40 {
                continue;
            }
            if is_generic_standard_string_set(&variants) {
                continue;
            }
            let name_tokens = extract_domain_name_tokens(&name);
            sets.push(NamedStringSet {
                file_path: file.file_path.clone(),
                lower_path: lower_path.clone(),
                name,
                line,
                variants,
                name_tokens,
            });
        }
    }

    if sets.len() < 2 {
        return Vec::new();
    }

    let mut pairs = Vec::<DriftedEnumUnionPair>::new();
    let mut seen = HashSet::<(String, String)>::new();

    for i in 0..sets.len() {
        for j in (i + 1)..sets.len() {
            let a = &sets[i];
            let b = &sets[j];
            if a.lower_path == b.lower_path {
                continue;
            }
            let shared: Vec<String> = a.variants.intersection(&b.variants).cloned().collect();
            if shared.len() < 3 {
                continue;
            }
            let only_a: Vec<String> = a.variants.difference(&b.variants).cloned().collect();
            let only_b: Vec<String> = b.variants.difference(&a.variants).cloned().collect();
            let sym_diff = only_a.len() + only_b.len();
            if sym_diff == 0 || sym_diff > 3 {
                continue;
            }
            let max_len = a.variants.len().max(b.variants.len());
            // Require >= 75% overlap against the larger set so small subsets never match large registries.
            if shared.len() * 4 < max_len * 3 {
                continue;
            }
            let is_strict_subset = only_a.is_empty() || only_b.is_empty();
            if is_strict_subset && (has_subset_qualifier(&a.name) || has_subset_qualifier(&b.name))
            {
                continue;
            }
            let shares_domain_token = a.name_tokens.iter().any(|tok| b.name_tokens.contains(tok));
            // For one-sided missing variants, require either a shared domain name token or >= 5 shared variants.
            // For two-sided mutual drift (e.g. typo/rename), require a shared domain token or >= 4 shared variants.
            let strong_match = if is_strict_subset {
                shares_domain_token || shared.len() >= 5
            } else {
                shares_domain_token || shared.len() >= 4
            };
            if !strong_match {
                continue;
            }

            let key_a = format!("{}:{}:{}", a.lower_path, a.line, a.name);
            let key_b = format!("{}:{}:{}", b.lower_path, b.line, b.name);
            let dedup = if key_a <= key_b {
                (key_a, key_b)
            } else {
                (key_b, key_a)
            };
            if !seen.insert(dedup) {
                continue;
            }
            pairs.push(DriftedEnumUnionPair {
                file_a: a.file_path.clone(),
                name_a: a.name.clone(),
                line_a: a.line,
                file_b: b.file_path.clone(),
                name_b: b.name.clone(),
                line_b: b.line,
                shared_variants: shared,
                only_in_a: only_a,
                only_in_b: only_b,
            });
        }
    }

    pairs.sort_by(|a, b| {
        let a_mutual = !a.only_in_a.is_empty() && !a.only_in_b.is_empty();
        let b_mutual = !b.only_in_a.is_empty() && !b.only_in_b.is_empty();
        b_mutual
            .cmp(&a_mutual)
            .then_with(|| b.shared_variants.len().cmp(&a.shared_variants.len()))
            .then_with(|| {
                (a.only_in_a.len() + a.only_in_b.len())
                    .cmp(&(b.only_in_a.len() + b.only_in_b.len()))
            })
            .then_with(|| a.file_a.cmp(&b.file_a))
            .then_with(|| a.name_a.cmp(&b.name_a))
    });
    pairs.truncate(MAX_DRIFTED_ENUM_PAIRS);
    pairs
}

fn strip_rust_cfg_test_tail(source: &str) -> &str {
    if let Some(pos) = source.find("#[cfg(test)]") {
        &source[..pos]
    } else {
        source
    }
}

fn extract_ts_named_string_sets(source: &str) -> Vec<(String, usize, BTreeSet<String>)> {
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;

    while i < lines.len() {
        let trimmed = lines[i].trim();
        let line_no = i + 1;

        // 1. `export type Foo = "a" | "b" | ...;` (single-line or multi-line union)
        let type_rest = trimmed
            .strip_prefix("export type ")
            .or_else(|| trimmed.strip_prefix("type "));
        if let Some(rest) = type_rest
            && let Some((name, after_eq)) = parse_ident_then_eq(rest)
        {
            let mut block = String::from(after_eq);
            let mut end = i;
            while end + 1 < lines.len()
                && !block.contains(';')
                && end - i < 45
                && !lines[end + 1].trim().starts_with("export ")
                && !lines[end + 1].trim().starts_with("function ")
                && !lines[end + 1].trim().starts_with("interface ")
                && !lines[end + 1].trim().starts_with("class ")
                && !lines[end + 1].trim().starts_with("type ")
                && !lines[end + 1].trim().starts_with("const ")
            {
                let next_trim = lines[end + 1].trim();
                if next_trim.is_empty() {
                    break;
                }
                end += 1;
                block.push('\n');
                block.push_str(next_trim);
            }
            if let Some(variants) = parse_pipe_union_literals(&block) {
                out.push((name, line_no, variants));
            }
            i = end + 1;
            continue;
        }

        // 2. `export enum Foo { A = "a", B = "b" }`
        let enum_rest = trimmed
            .strip_prefix("export const enum ")
            .or_else(|| trimmed.strip_prefix("export enum "))
            .or_else(|| trimmed.strip_prefix("const enum "))
            .or_else(|| trimmed.strip_prefix("enum "));
        if let Some(rest) = enum_rest
            && let Some(name) = leading_ident(rest)
            && rest.contains('{')
        {
            let (block, end) = collect_brace_block(&lines, i, 60);
            if let Some(variants) = parse_ts_enum_string_values(&block) {
                out.push((name, line_no, variants));
            }
            i = end + 1;
            continue;
        }

        // 3. `export const FOO = ["a", "b", ...] as const` / `new Set([...])` / `z.enum([...])`
        let const_rest = trimmed
            .strip_prefix("export const ")
            .or_else(|| trimmed.strip_prefix("const "));
        if let Some(rest) = const_rest
            && !lines[i].starts_with(' ')
            && !lines[i].starts_with('\t')
            && let Some((name, after_eq)) = parse_ident_then_eq(rest)
        {
            let after_trim = after_eq.trim_start();
            if after_trim.starts_with('[')
                || after_trim.starts_with("new Set([")
                || after_trim.starts_with("Object.freeze([")
                || after_trim.starts_with("z.enum([")
            {
                let (block, end) = collect_bracket_block(&lines, i, 60);
                if let Some(variants) = parse_pure_string_list_inside_brackets(&block) {
                    out.push((name, line_no, variants));
                }
                i = end + 1;
                continue;
            }
        }

        i += 1;
    }

    out
}

fn extract_python_named_string_sets(source: &str) -> Vec<(String, usize, BTreeSet<String>)> {
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;

    while i < lines.len() {
        let raw = lines[i];
        let trimmed = raw.trim();
        let line_no = i + 1;

        // 1. `class Foo(Enum):` / `class Foo(str, Enum):` / `class Foo(StrEnum):`
        if let Some(rest) = trimmed.strip_prefix("class ")
            && let Some(open_paren) = rest.find('(')
            && let Some(close_paren) = rest[open_paren + 1..].find(')')
        {
            let name = rest[..open_paren].trim();
            let bases = &rest[open_paren + 1..open_paren + 1 + close_paren];
            if is_valid_ident(name) && (bases.contains("Enum") || bases.contains("StrEnum")) {
                let class_indent = raw.len() - raw.trim_start().len();
                let mut variants = BTreeSet::new();
                let mut valid_enum = true;
                let mut end = i;
                while end + 1 < lines.len() && end - i < 80 {
                    let next_raw = lines[end + 1];
                    let next_trim = next_raw.trim();
                    if next_trim.is_empty() || next_trim.starts_with('#') {
                        end += 1;
                        continue;
                    }
                    let indent = next_raw.len() - next_raw.trim_start().len();
                    if indent <= class_indent {
                        break;
                    }
                    end += 1;
                    if next_trim.starts_with("def ")
                        || next_trim.starts_with('@')
                        || next_trim.starts_with("\"\"\"")
                        || next_trim.starts_with("'''")
                    {
                        break;
                    }
                    let no_comment = strip_inline_py_comment(next_trim);
                    if let Some((member, rhs)) = parse_ident_then_eq(no_comment) {
                        if member.starts_with('_') {
                            continue;
                        }
                        if let Some(slug) = parse_exact_string_slug(rhs.trim()) {
                            variants.insert(slug);
                        } else {
                            valid_enum = false;
                        }
                    }
                }
                if valid_enum && !variants.is_empty() {
                    out.push((name.to_string(), line_no, variants));
                }
                i = end + 1;
                continue;
            }
        }

        // Only top-level assignments for Literal / set / tuple / list constants.
        if !raw.starts_with(' ')
            && !raw.starts_with('\t')
            && let Some((name, after_eq)) = parse_ident_then_eq(trimmed)
        {
            // Skip Python module metadata dunders (`__all__`, `__slots__`, `__match_args__`).
            if name.starts_with("__") && name.ends_with("__") {
                i += 1;
                continue;
            }
            let after_trim = after_eq.trim_start();
            if after_trim.starts_with("Literal[")
                || after_trim.starts_with("typing.Literal[")
                || after_trim.starts_with("frozenset(")
                || after_trim.starts_with("set(")
                || after_trim.starts_with('{')
                || after_trim.starts_with('[')
                || after_trim.starts_with('(')
            {
                let (open_ch, close_ch) = if after_trim.starts_with('{') {
                    ('{', '}')
                } else if after_trim.starts_with("Literal[")
                    || after_trim.starts_with("typing.Literal[")
                    || after_trim.starts_with('[')
                {
                    ('[', ']')
                } else {
                    ('(', ')')
                };
                let (block, end) = collect_delimited_block(&lines, i, open_ch, close_ch, 60);
                // Reject Python dicts (`{ "a": "b" }`) — only pure string sets/lists/tuples/Literals.
                if let Some(variants) = parse_pure_py_string_collection(&block, open_ch, close_ch) {
                    out.push((name, line_no, variants));
                }
                i = end + 1;
                continue;
            }
        }

        i += 1;
    }

    out
}

fn extract_rust_named_string_sets(source: &str) -> Vec<(String, usize, BTreeSet<String>)> {
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;

    while i < lines.len() {
        let raw = lines[i];
        let trimmed = raw.trim();
        let line_no = i + 1;

        let const_rest = trimmed
            .strip_prefix("pub(crate) const ")
            .or_else(|| trimmed.strip_prefix("pub(super) const "))
            .or_else(|| trimmed.strip_prefix("pub const "))
            .or_else(|| trimmed.strip_prefix("const "));
        if let Some(rest) = const_rest
            && let Some(colon_pos) = rest.find(':')
            && let Some(eq_pos) = rest.find('=')
            && colon_pos < eq_pos
        {
            let name = rest[..colon_pos].trim();
            let ty = rest[colon_pos + 1..eq_pos].trim();
            if is_valid_ident(name) && ty.contains("&str") && ty.contains('[') {
                let (block, end) = collect_bracket_block(&lines, i, 60);
                if let Some(variants) = parse_pure_string_list_inside_brackets(&block) {
                    out.push((name.to_string(), line_no, variants));
                }
                i = end + 1;
                continue;
            }
        }

        i += 1;
    }

    out
}

fn parse_ident_then_eq(input: &str) -> Option<(String, &str)> {
    let ident = leading_ident(input)?;
    let rest = input[ident.len()..].trim_start();
    // Allow optional type annotation `: ... =`
    let after_colon = if let Some(col_rest) = rest.strip_prefix(':') {
        let eq_pos = col_rest.find('=')?;
        &col_rest[eq_pos..]
    } else {
        rest
    };
    if after_colon.starts_with('=')
        && !after_colon.starts_with("==")
        && !after_colon.starts_with("=>")
    {
        Some((ident, &after_colon[1..]))
    } else {
        None
    }
}

fn leading_ident(input: &str) -> Option<String> {
    let ident: String = input
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if is_valid_ident(&ident) {
        Some(ident)
    } else {
        None
    }
}

fn is_valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && s.len() >= 2
}

fn strip_inline_js_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            in_quote = Some(b);
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn strip_inline_py_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            in_quote = Some(b);
        } else if b == b'#' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn parse_pipe_union_literals(block: &str) -> Option<BTreeSet<String>> {
    let cleaned: String = block
        .lines()
        .map(strip_inline_js_comment)
        .collect::<Vec<_>>()
        .join(" ");
    let before_semi = cleaned.split(';').next().unwrap_or(&cleaned).trim();
    if !before_semi.contains('|') {
        return None;
    }
    let mut variants = BTreeSet::new();
    for part in before_semi.split('|') {
        let item = part.trim();
        if item.is_empty() {
            continue;
        }
        let slug = parse_exact_string_slug(item)?;
        variants.insert(slug);
    }
    if variants.len() >= 4 {
        Some(variants)
    } else {
        None
    }
}

fn parse_ts_enum_string_values(block: &str) -> Option<BTreeSet<String>> {
    let open = block.find('{')?;
    let close = block.rfind('}')?;
    if close <= open {
        return None;
    }
    let inner = &block[open + 1..close];
    let mut variants = BTreeSet::new();
    for raw_line in inner.lines() {
        let line = strip_inline_js_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        for entry in line.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            let (_, rhs) = entry.split_once('=')?;
            let slug = parse_exact_string_slug(rhs.trim())?;
            variants.insert(slug);
        }
    }
    if variants.len() >= 4 {
        Some(variants)
    } else {
        None
    }
}

fn collect_brace_block(lines: &[&str], start: usize, max_lines: usize) -> (String, usize) {
    collect_delimited_block(lines, start, '{', '}', max_lines)
}

fn collect_bracket_block(lines: &[&str], start: usize, max_lines: usize) -> (String, usize) {
    collect_delimited_block(lines, start, '[', ']', max_lines)
}

fn collect_delimited_block(
    lines: &[&str],
    start: usize,
    open_ch: char,
    close_ch: char,
    max_lines: usize,
) -> (String, usize) {
    let mut block = String::new();
    let mut depth = 0i32;
    let mut saw_open = false;
    let mut end = start;

    for (offset, &line) in lines[start..].iter().take(max_lines).enumerate() {
        end = start + offset;
        if offset > 0 {
            block.push('\n');
        }
        block.push_str(line);
        let mut in_quote: Option<char> = None;
        let mut prev_escape = false;
        for ch in line.chars() {
            if let Some(q) = in_quote {
                if prev_escape {
                    prev_escape = false;
                    continue;
                }
                if ch == '\\' {
                    prev_escape = true;
                    continue;
                }
                if ch == q {
                    in_quote = None;
                }
                continue;
            }
            if ch == '"' || ch == '\'' {
                in_quote = Some(ch);
            } else if ch == open_ch {
                depth += 1;
                saw_open = true;
            } else if ch == close_ch && saw_open {
                depth -= 1;
            }
        }
        if saw_open && depth <= 0 {
            break;
        }
    }

    (block, end)
}

fn parse_pure_string_list_inside_brackets(block: &str) -> Option<BTreeSet<String>> {
    let open = block.find('[')?;
    let close = block.rfind(']')?;
    if close <= open {
        return None;
    }
    let inner = &block[open + 1..close];
    let cleaned: String = inner
        .lines()
        .map(strip_inline_js_comment)
        .collect::<Vec<_>>()
        .join(" ");
    parse_comma_separated_slugs(&cleaned)
}

fn parse_pure_py_string_collection(
    block: &str,
    open_ch: char,
    close_ch: char,
) -> Option<BTreeSet<String>> {
    let open = block.find(open_ch)?;
    let close = block.rfind(close_ch)?;
    if close <= open {
        return None;
    }
    let mut inner = block[open + 1..close].trim();
    // Unwrap `frozenset(["a", "b"])` or `frozenset({"a", "b"})`.
    if open_ch == '('
        && ((inner.starts_with('[') && inner.ends_with(']'))
            || (inner.starts_with('{') && inner.ends_with('}')))
    {
        inner = &inner[1..inner.len() - 1];
    }
    let cleaned: String = inner
        .lines()
        .map(strip_inline_py_comment)
        .collect::<Vec<_>>()
        .join(" ");
    parse_comma_separated_slugs(&cleaned)
}

fn parse_comma_separated_slugs(inner: &str) -> Option<BTreeSet<String>> {
    let mut variants = BTreeSet::new();
    let mut item_count = 0usize;
    for raw_item in inner.split(',') {
        let item = raw_item.trim();
        if item.is_empty() {
            continue;
        }
        item_count += 1;
        let slug = parse_exact_string_slug(item)?;
        variants.insert(slug);
    }
    if item_count >= 4 && variants.len() >= 4 {
        Some(variants)
    } else {
        None
    }
}

fn parse_exact_string_slug(token: &str) -> Option<String> {
    let bytes = token.as_bytes();
    if bytes.len() < 4 {
        return None;
    }
    let quote = bytes[0];
    if (quote != b'"' && quote != b'\'') || bytes[bytes.len() - 1] != quote {
        return None;
    }
    let inner = &token[1..token.len() - 1];
    if inner.len() < 2 || inner.len() > 40 {
        return None;
    }
    // Reject escaped strings, URLs, whitespace, or pure numbers.
    if inner.contains('\\') || inner.contains("://") || inner.contains(quote as char) {
        return None;
    }
    if !inner
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'/'))
    {
        return None;
    }
    if !inner.bytes().any(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    Some(inner.to_string())
}

fn is_generic_standard_string_set(variants: &BTreeSet<String>) -> bool {
    const HTTP_METHODS: &[&str] = &[
        "get", "post", "put", "patch", "delete", "head", "options", "trace", "connect",
    ];
    const LOG_LEVELS: &[&str] = &[
        "trace", "debug", "info", "notice", "warn", "warning", "error", "err", "critical", "fatal",
        "off", "silent",
    ];
    const JS_TYPES: &[&str] = &[
        "string",
        "number",
        "boolean",
        "object",
        "function",
        "undefined",
        "symbol",
        "bigint",
        "null",
        "array",
    ];
    const GENERIC_FLAGS: &[&str] = &[
        "none", "default", "auto", "custom", "other", "unknown", "all", "any", "true", "false",
        "yes", "no", "on", "off", "enabled", "disabled", "left", "right", "top", "bottom",
        "center", "start", "end", "asc", "desc",
    ];

    let lower: Vec<String> = variants.iter().map(|v| v.to_lowercase()).collect();
    let total = lower.len();
    // Skip file extension lists (`.ts`, `.py`, ... or `ts`, `tsx`, `js`, `jsx`, `py`, `rs`)
    if lower.iter().filter(|v| v.starts_with('.')).count() * 2 >= total {
        return true;
    }
    for standard in [HTTP_METHODS, LOG_LEVELS, JS_TYPES, GENERIC_FLAGS] {
        let hits = lower
            .iter()
            .filter(|v| standard.contains(&v.as_str()))
            .count();
        if hits * 4 >= total * 3 {
            return true;
        }
    }
    false
}

fn has_subset_qualifier(name: &str) -> bool {
    let tokens = split_identifier_tokens(name);
    tokens.iter().any(|t| {
        matches!(
            t.as_str(),
            "terminal"
                | "final"
                | "active"
                | "inactive"
                | "open"
                | "closed"
                | "retryable"
                | "mutable"
                | "readonly"
                | "writable"
                | "allowed"
                | "blocked"
                | "denied"
                | "ignored"
                | "skip"
                | "skipped"
                | "excluded"
                | "included"
                | "filter"
                | "subset"
                | "safe"
                | "unsafe"
                | "public"
                | "private"
                | "default"
                | "required"
                | "optional"
                | "valid"
                | "invalid"
                | "supported"
                | "unsupported"
                | "deprecated"
                | "legacy"
        )
    })
}

fn extract_domain_name_tokens(name: &str) -> BTreeSet<String> {
    split_identifier_tokens(name)
        .into_iter()
        .filter(|t| {
            t.len() >= 3
                && !matches!(
                    t.as_str(),
                    "enum"
                        | "type"
                        | "types"
                        | "kind"
                        | "kinds"
                        | "mode"
                        | "modes"
                        | "status"
                        | "statuses"
                        | "state"
                        | "states"
                        | "value"
                        | "values"
                        | "name"
                        | "names"
                        | "list"
                        | "set"
                        | "all"
                        | "schema"
                        | "const"
                        | "literal"
                        | "union"
                        | "option"
                        | "options"
                        | "key"
                        | "keys"
                        | "field"
                        | "fields"
                        | "valid"
                        | "allowed"
                )
        })
        .collect()
}

fn split_identifier_tokens(name: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = name.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if ch == '_' || ch == '-' {
            if !current.is_empty() {
                tokens.push(current.to_lowercase());
                current.clear();
            }
            continue;
        }
        if ch.is_ascii_uppercase()
            && !current.is_empty()
            && (chars[idx - 1].is_ascii_lowercase()
                || (idx + 1 < chars.len() && chars[idx + 1].is_ascii_lowercase()))
        {
            tokens.push(current.to_lowercase());
            current.clear();
        }
        current.push(ch);
    }
    if !current.is_empty() {
        tokens.push(current.to_lowercase());
    }
    // Simple singularization for plural suffixes (`statuses` -> `status`, `channels` -> `channel`).
    tokens
        .into_iter()
        .map(|t| {
            if t.len() > 4 && t.ends_with('s') && !t.ends_with("ss") {
                t[..t.len() - 1].to_string()
            } else {
                t
            }
        })
        .collect()
}

pub(super) fn lookup_invariant_notes<'a>(
    index: &'a DossierRepositoryIndex<'_>,
    file: &FileRecord,
    method: &MethodRecord,
) -> Option<&'a [String]> {
    index
        .invariants
        .by_method
        .get(&(
            file.file_path.to_lowercase(),
            method.name.clone(),
            method.start_line,
        ))
        .map(Vec::as_slice)
}

fn detect_sibling_guard_outliers(
    file_records: &[FileRecord],
    prod_methods: &[ProdMethod<'_>],
    methods_by_file: &[Vec<usize>],
    files_by_lower_path: &HashMap<String, usize>,
) -> Vec<SiblingGuardOutlier> {
    if prod_methods.len() < 4 {
        return Vec::new();
    }

    // Build production callee adjacency for 1-hop same-file guard propagation
    // (e.g., `handle_request` -> `_public_url` -> `normalize_public_http_url`).
    let mut callees_of = vec![Vec::<usize>::new(); prod_methods.len()];
    let mut guard_defs_by_name = HashMap::<String, (String, bool)>::new();

    for (callee_idx, callee) in prod_methods.iter().enumerate() {
        if is_guard_callee_name(&callee.method.name) {
            let behaves_like_guard = method_behaves_like_guard(callee);
            let label = format!(
                "{}:{}",
                short_path_tail(&callee.file.file_path),
                callee.method.start_line
            );
            guard_defs_by_name
                .entry(callee.method.name.clone())
                .and_modify(|existing| {
                    if behaves_like_guard && !existing.1 {
                        *existing = (label.clone(), true);
                    }
                })
                .or_insert((label, behaves_like_guard));
        }

        for reference in &callee.method.references {
            let ref_lower = reference.file_path.to_lowercase();
            let Some(&file_idx) = files_by_lower_path.get(&ref_lower) else {
                continue;
            };
            if is_non_production_file(&file_records[file_idx]) {
                continue;
            }
            let enclosing = methods_by_file[file_idx]
                .iter()
                .copied()
                .filter(|&idx| {
                    let m = prod_methods[idx].method;
                    reference.line >= m.start_line && reference.line <= m.end_line
                })
                .min_by_key(|&idx| {
                    let m = prod_methods[idx].method;
                    m.end_line.saturating_sub(m.start_line)
                });
            if let Some(caller_idx) = enclosing
                && caller_idx != callee_idx
                && !callees_of[caller_idx].contains(&callee_idx)
            {
                callees_of[caller_idx].push(callee_idx);
            }
        }
    }

    // Extract direct guard calls per production method, then propagate up to 2 hops from same-file helpers
    // (e.g. `begin` -> `_require_writer` -> `_check` -> `require_current`).
    let mut direct_guards = Vec::<BTreeSet<String>>::with_capacity(prod_methods.len());
    for pm in prod_methods {
        direct_guards.push(extract_called_guard_names(&pm.code_only));
    }
    let mut effective_guards = direct_guards;
    for _ in 0..2 {
        let snapshot = effective_guards.clone();
        for (idx, pm) in prod_methods.iter().enumerate() {
            for &callee_idx in &callees_of[idx] {
                if prod_methods[callee_idx].lower_path == pm.lower_path {
                    effective_guards[idx].extend(snapshot[callee_idx].iter().cloned());
                }
                let callee_name = &prod_methods[callee_idx].method.name;
                if is_guard_callee_name(callee_name) {
                    effective_guards[idx].insert(callee_name.clone());
                }
            }
        }
    }

    // Build sibling handler groups:
    // 1. Same directory + same method name across distinct sibling files (e.g. `channels/*.py::can_handle` or `routes/*.ts::POST`).
    // 2. Same handler directory (`routes`, `handlers`, `endpoints`, `api`, `tools`, `controllers`) for exported/handler functions across sibling files.
    let mut groups = BTreeMap::<String, Vec<usize>>::new();
    for (idx, pm) in prod_methods.iter().enumerate() {
        if matches!(classify_file_role(&pm.file.file_path), FileRole::Script) {
            continue;
        }
        let dir = parent_dir_key(&pm.file.file_path);
        if dir.is_empty() {
            continue;
        }
        if !is_private_name(&pm.method.name) && !is_lifecycle_or_dunder(&pm.method.name) {
            let key = format!("{dir}::{}", pm.method.name);
            groups.entry(key).or_default().push(idx);
        }
        if is_handler_directory(&dir) && is_exported_handler_candidate(pm) {
            let key = format!("{dir}/* (handlers)");
            groups.entry(key).or_default().push(idx);
        }
    }

    let mut outliers_out = Vec::<SiblingGuardOutlier>::new();
    let mut seen_keys = HashSet::<(String, String)>::new();

    for (group_label, member_idxs) in groups {
        // Require distinct files for directory-level sibling groups so we don't group
        // unrelated helper overloads in a single file.
        let mut distinct_files = HashSet::new();
        for &idx in &member_idxs {
            distinct_files.insert(prod_methods[idx].lower_path.as_str());
        }
        if member_idxs.len() < 4 || distinct_files.len() < 4 {
            continue;
        }

        // Count how many siblings call each guard.
        let mut guard_callers = BTreeMap::<String, Vec<usize>>::new();
        for &idx in &member_idxs {
            for guard in &effective_guards[idx] {
                guard_callers.entry(guard.clone()).or_default().push(idx);
            }
        }

        let total = member_idxs.len();
        for (guard_name, callers) in guard_callers {
            let calling_count = callers.len();
            let missing_count = total.saturating_sub(calling_count);
            if calling_count < 3 || missing_count == 0 || missing_count > 2 {
                continue;
            }
            // Require >= 75% majority.
            if calling_count * 4 < total * 3 {
                continue;
            }
            // If defined in the repo, verify the callee actually behaves like a guard (throws/raises/returns bool/Err).
            let guard_def = if let Some((loc, behaves)) = guard_defs_by_name.get(&guard_name) {
                if !*behaves {
                    continue;
                }
                Some(loc.clone())
            } else {
                None
            };

            let caller_set: HashSet<usize> = callers.iter().copied().collect();
            let is_auth_guard = is_auth_guard_name(&guard_name);
            let guard_category = guard_category(&guard_name);
            let majority_takes_params = callers
                .iter()
                .filter(|&&i| has_non_self_params(prod_methods[i].method))
                .count()
                * 2
                >= callers.len();

            let mut filtered_outliers = Vec::<InvariantMethodRef>::new();
            for &idx in &member_idxs {
                if caller_set.contains(&idx) {
                    continue;
                }
                let pm = &prod_methods[idx];
                if is_trivial_stub_or_fallback(pm) {
                    continue;
                }
                if majority_takes_params && !has_non_self_params(pm.method) {
                    continue;
                }
                if is_auth_guard && is_intentionally_public_handler(pm) {
                    continue;
                }
                // If the sibling already invokes another guard of the same category
                // (e.g., `_require_writer` / `self.require` instead of `require_current`),
                // it is guarded by a sibling-specific invariant rather than unguarded.
                if effective_guards[idx]
                    .iter()
                    .any(|other| super_guard_category(other) == guard_category)
                    || has_inline_same_category_guard(&pm.code_only, guard_category)
                {
                    continue;
                }
                filtered_outliers.push(pm.method_ref.clone());
            }

            if filtered_outliers.is_empty() || filtered_outliers.len() > 2 {
                continue;
            }

            let dedup_key = (
                guard_name.clone(),
                filtered_outliers
                    .iter()
                    .map(|m| format!("{}:{}", m.file_path.to_lowercase(), m.start_line))
                    .collect::<Vec<_>>()
                    .join(","),
            );
            if !seen_keys.insert(dedup_key) {
                continue;
            }

            let guarded_siblings = callers
                .iter()
                .map(|&i| prod_methods[i].method_ref.clone())
                .collect::<Vec<_>>();
            outliers_out.push(SiblingGuardOutlier {
                group_label: group_label.clone(),
                guard_name,
                guard_definition: guard_def,
                total_siblings: total,
                guarded_siblings,
                outliers: filtered_outliers,
            });
        }
    }

    outliers_out.sort_by(|a, b| {
        b.guarded_siblings
            .len()
            .cmp(&a.guarded_siblings.len())
            .then_with(|| a.outliers.len().cmp(&b.outliers.len()))
            .then_with(|| a.group_label.cmp(&b.group_label))
    });
    outliers_out.truncate(MAX_SIBLING_OUTLIER_GROUPS);
    outliers_out
}

fn detect_write_only_state(
    file_records: &[FileRecord],
    prod_methods: &[ProdMethod<'_>],
    methods_by_file: &[Vec<usize>],
) -> Vec<WriteOnlyStateFinding> {
    let mut findings = Vec::<WriteOnlyStateFinding>::new();

    // Precompute stripped code for every file (both prod and test) to verify repo-wide reads.
    let mut stripped_files = Vec::<(bool, String)>::with_capacity(file_records.len());
    for file in file_records {
        let is_prod = !is_non_production_file(file);
        let code = strip_comments_and_strings(&file.language, &file.source);
        stripped_files.push((is_prod, code));
    }

    for (file_idx, file) in file_records.iter().enumerate() {
        if is_non_production_file(file) {
            continue;
        }
        match file.language.as_str() {
            "python" => {
                collect_python_write_only_fields(
                    file_idx,
                    file,
                    file_records,
                    &stripped_files,
                    prod_methods,
                    &methods_by_file[file_idx],
                    &mut findings,
                );
            }
            "typescript" | "javascript" => {
                collect_ts_write_only_fields(
                    file_idx,
                    file,
                    &stripped_files[file_idx].1,
                    prod_methods,
                    &methods_by_file[file_idx],
                    &mut findings,
                );
            }
            _ => {}
        }
    }

    findings.sort_by(|a, b| {
        b.write_lines
            .len()
            .cmp(&a.write_lines.len())
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.field_name.cmp(&b.field_name))
    });
    findings.truncate(MAX_WRITE_ONLY_FIELDS);
    findings
}

fn collect_python_write_only_fields(
    file_idx: usize,
    file: &FileRecord,
    file_records: &[FileRecord],
    stripped_files: &[(bool, String)],
    prod_methods: &[ProdMethod<'_>],
    file_method_idxs: &[usize],
    findings: &mut Vec<WriteOnlyStateFinding>,
) {
    let file_code = &stripped_files[file_idx].1;
    // Skip files using dynamic attribute reflection on `self` (e.g. `vars(self)`, `self.__dict__`, `getattr(self,`).
    if file_code.contains("vars(self)")
        || file_code.contains("self.__dict__")
        || file_code.contains("getattr(self,")
        || file_code.contains("asdict(self)")
    {
        return;
    }

    // 1. Collect candidate private instance fields `self._foo = ...` written in this file.
    let mut candidate_writes = BTreeMap::<String, Vec<usize>>::new();
    for (line_idx, line) in file_code.lines().enumerate() {
        let trimmed = line.trim();
        if let Some(field) = parse_python_self_private_write(trimmed) {
            if is_ignored_python_private_field(&field) {
                continue;
            }
            candidate_writes
                .entry(field)
                .or_default()
                .push(line_idx + 1);
        }
    }

    for (field, write_lines) in candidate_writes {
        // Check EVERY file in the repository for any read of `._field` (or `getattr(..., "_field")`).
        let attr_needle = format!(".{field}");
        let quoted_a = format!("\"{field}\"");
        let quoted_b = format!("'{field}'");
        let mut prod_read_found = false;
        let mut test_reads = 0usize;

        for (other_idx, (is_prod, other_code)) in stripped_files.iter().enumerate() {
            let raw_other = &file_records[other_idx].source;
            if raw_other.contains(&quoted_a) || raw_other.contains(&quoted_b) {
                if *is_prod {
                    prod_read_found = true;
                    break;
                } else {
                    test_reads += 1;
                }
            }
            if !other_code.contains(&attr_needle) {
                continue;
            }
            for other_line in other_code.lines() {
                if !contains_attr_access(other_line, &field) {
                    continue;
                }
                if is_pure_attr_write_line(other_line, &field) {
                    continue;
                }
                if *is_prod {
                    prod_read_found = true;
                    break;
                } else {
                    test_reads += 1;
                }
            }
            if prod_read_found {
                break;
            }
        }

        if prod_read_found {
            continue;
        }

        let writer_methods =
            enclosing_methods_for_lines(&write_lines, prod_methods, file_method_idxs);
        if writer_methods.is_empty() {
            continue;
        }
        findings.push(WriteOnlyStateFinding {
            kind: WriteOnlyKind::PrivateInstanceField,
            file_path: file.file_path.clone(),
            field_name: format!("self.{field}"),
            write_lines,
            writer_methods,
            test_read_count: test_reads,
        });
    }
}

fn collect_ts_write_only_fields(
    _file_idx: usize,
    file: &FileRecord,
    file_code: &str,
    prod_methods: &[ProdMethod<'_>],
    file_method_idxs: &[usize],
    findings: &mut Vec<WriteOnlyStateFinding>,
) {
    // Skip files doing dynamic reflection/serialization on `this`.
    if file_code.contains("Object.keys(this)")
        || file_code.contains("Object.entries(this)")
        || file_code.contains("JSON.stringify(this)")
        || file_code.contains("...this")
    {
        return;
    }

    // 1. Explicitly declared `private [readonly] foo` class fields in TypeScript.
    let mut declared_private_fields = BTreeSet::<String>::new();
    for line in file_code.lines() {
        let trimmed = line.trim();
        if let Some(field) = parse_ts_private_field_decl(trimmed) {
            declared_private_fields.insert(field);
        }
    }

    for field in declared_private_fields {
        let mut write_lines = Vec::new();
        let mut read_found = false;
        for (line_idx, line) in file_code.lines().enumerate() {
            if !contains_this_field_access(line, &field) {
                continue;
            }
            if is_pure_ts_this_write_line(line, &field) {
                write_lines.push(line_idx + 1);
            } else {
                read_found = true;
                break;
            }
        }
        if read_found || write_lines.is_empty() {
            continue;
        }
        let writer_methods =
            enclosing_methods_for_lines(&write_lines, prod_methods, file_method_idxs);
        if writer_methods.is_empty() {
            continue;
        }
        findings.push(WriteOnlyStateFinding {
            kind: WriteOnlyKind::PrivateInstanceField,
            file_path: file.file_path.clone(),
            field_name: format!("this.{field}"),
            write_lines,
            writer_methods,
            test_read_count: 0,
        });
    }

    // 2. Module-private `let foo = ...` state variables written inside a function but never read anywhere.
    let mut module_lets = Vec::<(String, usize)>::new();
    for (line_idx, line) in file_code.lines().enumerate() {
        // Only top-level unindented `let name` declarations (never `export let`).
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        if let Some(name) = parse_ts_module_let_decl(line) {
            module_lets.push((name, line_idx + 1));
        }
    }

    for (var_name, decl_line) in module_lets {
        let mut write_lines = Vec::new();
        let mut read_found = false;
        for (line_idx, line) in file_code.lines().enumerate() {
            let line_no = line_idx + 1;
            if line_no == decl_line {
                continue;
            }
            if !contains_identifier(line, &var_name) {
                continue;
            }
            if is_pure_var_write_line(line, &var_name) {
                write_lines.push(line_no);
            } else {
                read_found = true;
                break;
            }
        }
        if read_found || write_lines.is_empty() {
            continue;
        }
        let writer_methods =
            enclosing_methods_for_lines(&write_lines, prod_methods, file_method_idxs);
        if writer_methods.is_empty() {
            continue;
        }
        findings.push(WriteOnlyStateFinding {
            kind: WriteOnlyKind::PrivateModuleState,
            file_path: file.file_path.clone(),
            field_name: var_name,
            write_lines,
            writer_methods,
            test_read_count: 0,
        });
    }
}

fn enclosing_methods_for_lines(
    lines: &[usize],
    prod_methods: &[ProdMethod<'_>],
    file_method_idxs: &[usize],
) -> Vec<InvariantMethodRef> {
    let mut result = Vec::new();
    let mut seen = HashSet::new();
    for &line in lines {
        let enclosing = file_method_idxs
            .iter()
            .copied()
            .filter(|&idx| {
                let m = prod_methods[idx].method;
                line >= m.start_line && line <= m.end_line
            })
            .min_by_key(|&idx| {
                let m = prod_methods[idx].method;
                m.end_line.saturating_sub(m.start_line)
            });
        if let Some(idx) = enclosing
            && seen.insert(idx)
        {
            result.push(prod_methods[idx].method_ref.clone());
        }
    }
    result
}

fn parse_python_self_private_write(trimmed: &str) -> Option<String> {
    let rest = trimmed.strip_prefix("self.")?;
    let ident: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if !ident.starts_with('_') || ident.starts_with("__") || ident.len() < 3 {
        return None;
    }
    let after = rest[ident.len()..].trim_start();
    // Accept `self._foo = ...` or `self._foo: T = ...` (but NOT `==`, `!=`, `+=`, etc.).
    let after_type = if let Some(colon_rest) = after.strip_prefix(':') {
        let eq_pos = colon_rest.find('=')?;
        &colon_rest[eq_pos..]
    } else {
        after
    };
    if after_type.starts_with('=') && !after_type.starts_with("==") {
        Some(ident)
    } else {
        None
    }
}

fn is_ignored_python_private_field(field: &str) -> bool {
    matches!(
        field,
        "_meta"
            | "_fields"
            | "_abc_impl"
            | "_sa_instance_state"
            | "_state"
            | "_lock"
            | "_closed"
            | "_initialized"
    )
}

fn contains_attr_access(line: &str, field: &str) -> bool {
    let needle = format!(".{field}");
    let bytes = line.as_bytes();
    let mut pos = 0;
    while let Some(found) = line[pos..].find(&needle) {
        let abs = pos + found;
        let end = abs + needle.len();
        let next_ok = end == bytes.len() || !is_ident_byte(bytes[end]);
        if next_ok {
            return true;
        }
        pos = end;
    }
    false
}

fn is_pure_attr_write_line(line: &str, field: &str) -> bool {
    let trimmed = line.trim();
    let needle = format!(".{field}");
    let Some(pos) = trimmed.find(&needle) else {
        return false;
    };
    // Ensure the left side is a simple receiver (`self` or identifier) and nothing else references `.field`.
    let prefix = trimmed[..pos].trim();
    if prefix.is_empty() || !prefix.bytes().all(is_ident_byte) {
        return false;
    }
    let after = trimmed[pos + needle.len()..].trim_start();
    let rhs = if let Some(colon_rest) = after.strip_prefix(':') {
        let Some(eq_pos) = colon_rest.find('=') else {
            return false;
        };
        &colon_rest[eq_pos..]
    } else {
        after
    };
    if !rhs.starts_with('=') || rhs.starts_with("==") {
        return false;
    }
    // Reject `self._x = self._x + 1` (RHS also reads the field!).
    !contains_attr_access(&rhs[1..], field)
}

fn parse_ts_private_field_decl(trimmed: &str) -> Option<String> {
    let rest = trimmed.strip_prefix("private ")?;
    let rest = rest.strip_prefix("readonly ").unwrap_or(rest).trim_start();
    // Skip private methods (`private foo(` or `private async foo(`).
    if rest.starts_with("async ")
        || rest.starts_with("static ")
        || rest.starts_with("get ")
        || rest.starts_with("set ")
    {
        return None;
    }
    let ident: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
        .collect();
    if ident.len() < 2 {
        return None;
    }
    let after = rest[ident.len()..].trim_start();
    // Field declaration has `:`, `?:`, `!:`, `=`, or `;` — NOT `(`.
    if after.starts_with('(') || after.starts_with('<') {
        return None;
    }
    if after.starts_with(':')
        || after.starts_with("?:")
        || after.starts_with("!:")
        || after.starts_with('=')
        || after.starts_with(';')
    {
        Some(ident)
    } else {
        None
    }
}

fn contains_this_field_access(line: &str, field: &str) -> bool {
    let needle = format!("this.{field}");
    let bytes = line.as_bytes();
    let mut pos = 0;
    while let Some(found) = line[pos..].find(&needle) {
        let abs = pos + found;
        let prev_ok = abs == 0 || !is_ident_byte(bytes[abs - 1]);
        let end = abs + needle.len();
        let next_ok = end == bytes.len() || !is_ident_byte(bytes[end]);
        if prev_ok && next_ok {
            return true;
        }
        pos = end;
    }
    false
}

fn is_pure_ts_this_write_line(line: &str, field: &str) -> bool {
    let trimmed = line.trim();
    let prefix = format!("this.{field}");
    let Some(after) = trimmed.strip_prefix(&prefix) else {
        return false;
    };
    let after = after.trim_start();
    if !after.starts_with('=') || after.starts_with("==") {
        return false;
    }
    !contains_this_field_access(&after[1..], field)
}

fn parse_ts_module_let_decl(line: &str) -> Option<String> {
    let rest = line.strip_prefix("let ")?;
    let ident: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
        .collect();
    if ident.len() < 2 {
        return None;
    }
    let after = rest[ident.len()..].trim_start();
    if after.starts_with(':') || after.starts_with('=') || after.starts_with(';') {
        Some(ident)
    } else {
        None
    }
}

fn is_pure_var_write_line(line: &str, var_name: &str) -> bool {
    let trimmed = line.trim();
    let Some(after) = trimmed.strip_prefix(var_name) else {
        return false;
    };
    if after.as_bytes().first().is_some_and(|&b| is_ident_byte(b)) {
        return false;
    }
    let after = after.trim_start();
    if !after.starts_with('=') || after.starts_with("==") {
        return false;
    }
    !contains_identifier(&after[1..], var_name)
}

fn extract_called_guard_names(code_only: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let bytes = code_only.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if is_ident_start(bytes[i]) {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            let ident = &code_only[start..i];
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'(' && is_guard_callee_name(ident) {
                out.insert(ident.to_string());
            }
        } else {
            i += 1;
        }
    }
    out
}

fn is_guard_callee_name(name: &str) -> bool {
    let trimmed = name.trim_start_matches('_');
    if trimmed.len() < 5 {
        return false;
    }
    let lower = trimmed.to_lowercase();
    const PREFIXES: &[&str] = &[
        "require_",
        "require",
        "assert_",
        "assert",
        "ensure_",
        "ensure",
        "verify_",
        "verify",
        "validate_",
        "validate",
        "authorize",
        "is_authorized",
        "isauthorized",
        "check_auth",
        "checkauth",
        "check_permission",
        "checkpermission",
        "check_rate",
        "checkrate",
        "guard_",
        "sanitize_",
        "normalize_public_",
        "host_matches",
        "is_within",
        "iswithin",
        "enforce_",
        "rate_limit",
        "ratelimit",
        "check_csrf",
        "verify_csrf",
    ];
    if !PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return false;
    }
    // Avoid generic assertion/test-like names (`assert`, `assert_eq`, `require` NodeJS module loader).
    !matches!(
        lower.as_str(),
        "require" | "assert" | "assert_eq" | "assert_ne" | "ensure" | "verify" | "validate"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuardCategory {
    Auth,
    UrlOrPath,
    RateLimit,
    Invariant,
}

fn guard_category(name: &str) -> GuardCategory {
    if is_auth_guard_name(name) {
        GuardCategory::Auth
    } else {
        let lower = name.to_lowercase();
        if lower.contains("url")
            || lower.contains("host_matches")
            || lower.contains("path")
            || lower.contains("within")
        {
            GuardCategory::UrlOrPath
        } else if lower.contains("rate") {
            GuardCategory::RateLimit
        } else {
            GuardCategory::Invariant
        }
    }
}

fn super_guard_category(name: &str) -> GuardCategory {
    guard_category(name)
}

fn has_inline_same_category_guard(code_only: &str, category: GuardCategory) -> bool {
    match category {
        GuardCategory::Invariant => {
            code_only.contains("self.require(")
                || code_only.contains("_require(")
                || code_only.contains("._validate(")
                || code_only.contains("._verify")
                || code_only.contains("require(")
        }
        GuardCategory::Auth | GuardCategory::UrlOrPath | GuardCategory::RateLimit => false,
    }
}

fn is_auth_guard_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower.contains("auth")
        || lower.contains("token")
        || lower.contains("session")
        || lower.contains("permission")
        || lower.contains("operator")
        || lower.contains("admin")
        || lower.contains("csrf")
        || lower.contains("login")
}

fn method_behaves_like_guard(pm: &ProdMethod<'_>) -> bool {
    let code = &pm.code_only;
    let raw = &pm.method.source;
    contains_identifier(code, "raise")
        || contains_identifier(code, "throw")
        || code.contains("Err(")
        || code.contains("return False")
        || code.contains("return false")
        || code.contains("return true")
        || code.contains("return True")
        || raw.contains("401")
        || raw.contains("403")
        || raw.contains("400")
}

fn is_intentionally_public_handler(pm: &ProdMethod<'_>) -> bool {
    let combined = format!(
        "{}/{}",
        pm.file.file_path.to_lowercase(),
        pm.method.name.to_lowercase()
    );
    [
        "health",
        "ping",
        "ready",
        "live",
        "login",
        "logout",
        "signin",
        "signup",
        "register",
        "webhook",
        "callback",
        "oauth",
        "public",
        "version",
        "metrics",
        "openapi",
        "swagger",
        "favicon",
        "robots",
        "bootstrap",
    ]
    .iter()
    .any(|kw| combined.contains(kw))
}

fn is_trivial_stub_or_fallback(pm: &ProdMethod<'_>) -> bool {
    // Check decorator line right above the method for `@abstractmethod` / `@abc.abstractmethod`.
    if pm.method.start_line >= 2 {
        let prev_line = pm
            .file
            .source
            .lines()
            .nth(pm.method.start_line - 2)
            .unwrap_or("")
            .trim();
        if prev_line.contains("abstractmethod") {
            return true;
        }
    }
    if pm.method.source.contains("@abstractmethod")
        || pm.method.source.contains("@abc.abstractmethod")
    {
        return true;
    }
    let body_lines: Vec<&str> = pm
        .code_only
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if body_lines.len() <= 2 {
        let joined = body_lines.join(" ");
        if joined.contains("return True")
            || joined.contains("return False")
            || joined.contains("return true")
            || joined.contains("return false")
            || joined.contains("return None")
            || joined.contains("return null")
            || joined.contains("pass")
            || joined.contains("...")
            || joined.contains("NotImplementedError")
        {
            return true;
        }
    }
    false
}

fn has_non_self_params(method: &MethodRecord) -> bool {
    let sig = method.source.lines().next().unwrap_or("");
    let Some(open) = sig.find('(') else {
        return method.param_count > 0;
    };
    let rest = &sig[open + 1..];
    let inner = rest.split(')').next().unwrap_or(rest).trim();
    if inner.is_empty() {
        return false;
    }
    let params: Vec<&str> = inner
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty() && *p != "*" && *p != "/")
        .collect();
    let non_self = params
        .iter()
        .filter(|p| {
            let name = p
                .split(':')
                .next()
                .unwrap_or(p)
                .split('=')
                .next()
                .unwrap_or(p)
                .trim();
            !matches!(name, "self" | "cls" | "&self" | "&mut self" | "mut self")
        })
        .count();
    non_self > 0
}

fn parent_dir_key(path: &str) -> String {
    let norm = path.replace('\\', "/");
    let norm_lower = norm.to_lowercase();
    match norm_lower.rfind('/') {
        Some(pos) => {
            let dir = &norm_lower[..pos];
            let parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
            if parts.len() <= 2 {
                parts.join("/")
            } else {
                parts[parts.len() - 2..].join("/")
            }
        }
        None => String::new(),
    }
}

fn is_handler_directory(dir: &str) -> bool {
    let last = dir.rsplit('/').next().unwrap_or(dir);
    matches!(
        last,
        "routes" | "handlers" | "endpoints" | "api" | "tools" | "controllers"
    )
}

fn is_exported_handler_candidate(pm: &ProdMethod<'_>) -> bool {
    if is_private_name(&pm.method.name) || is_lifecycle_or_dunder(&pm.method.name) {
        return false;
    }
    let start_line_text = pm
        .file
        .source
        .lines()
        .nth(pm.method.start_line.saturating_sub(1))
        .unwrap_or("")
        .trim_start();
    match pm.method.language.as_str() {
        "typescript" | "javascript" => {
            super::has_external_visibility(pm.method)
                || start_line_text.starts_with("export ")
                || pm.method.source.trim_start().starts_with("export ")
        }
        "python" => {
            !pm.method.name.starts_with('_')
                && !pm
                    .method
                    .source
                    .lines()
                    .next()
                    .is_some_and(|s| s.contains("(self") || s.contains("(cls"))
        }
        "rust" => {
            super::has_external_visibility(pm.method)
                || start_line_text.starts_with("pub")
                || pm.method.source.trim_start().starts_with("pub")
        }
        _ => false,
    }
}

fn is_private_name(name: &str) -> bool {
    name.starts_with('_')
}

fn is_lifecycle_or_dunder(name: &str) -> bool {
    (name.starts_with("__") && name.ends_with("__"))
        || matches!(name, "constructor" | "new" | "default" | "drop" | "fmt")
}

fn is_non_production_file(file: &FileRecord) -> bool {
    let lower = file.file_path.to_lowercase();
    is_test_path(&lower)
        || matches!(
            classify_file_role(&file.file_path),
            FileRole::Test
                | FileRole::Fixture
                | FileRole::Example
                | FileRole::Docs
                | FileRole::Generated
        )
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn strip_comments_and_strings(language: &str, source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    let is_python = language.eq_ignore_ascii_case("python");

    while i < bytes.len() {
        let b = bytes[i];
        if is_python && b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if !is_python && b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if !is_python && b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(' ');
            continue;
        }
        if b == b'"' || b == b'\'' || (!is_python && b == b'`') {
            if is_python && i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b {
                let quote = b;
                i += 3;
                while i + 2 < bytes.len()
                    && !(bytes[i] == quote && bytes[i + 1] == quote && bytes[i + 2] == quote)
                {
                    if bytes[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
                i = (i + 3).min(bytes.len());
                out.push(' ');
                continue;
            }
            let quote = b;
            i += 1;
            while i < bytes.len() && bytes[i] != quote {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                // JS/TS single- and double-quoted strings cannot span unescaped newlines
                // (prevents regex literals like `/[&<>"'/]/g` from swallowing subsequent lines).
                if !is_python && quote != b'`' && bytes[i] == b'\n' {
                    out.push('\n');
                    i += 1;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            if i < bytes.len() && bytes[i] == quote {
                i += 1;
            }
            out.push(' ');
            continue;
        }
        out.push(b as char);
        i += 1;
    }
    out
}

fn short_path_tail(path: &str) -> String {
    let norm = path.replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() <= 3 {
        norm
    } else {
        parts[parts.len() - 3..].join("/")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_source_checked;

    #[test]
    fn detects_sibling_handler_missing_auth_guard_while_skipping_health_route() {
        let auth_src = r#"
export function requireOperatorAuth(req: Request): void {
  if (!req.headers.get("authorization")) {
    throw new Error("401 unauthorized");
  }
}
"#;
        let r1 = "export async function handleBilling(req: Request) { requireOperatorAuth(req); return 1; }\n";
        let r2 = "export async function handleUsers(req: Request) { requireOperatorAuth(req); return 2; }\n";
        let r3 = "export async function handleKeys(req: Request) { requireOperatorAuth(req); return 3; }\n";
        let r4 = "export async function handleExports(req: Request) { return 4; }\n";
        let r_health = "export async function handleHealth(req: Request) { return 'ok'; }\n";

        let files = vec![
            parse_source_checked("src/auth.ts", auth_src.as_bytes()).unwrap(),
            parse_source_checked("src/routes/billing.ts", r1.as_bytes()).unwrap(),
            parse_source_checked("src/routes/users.ts", r2.as_bytes()).unwrap(),
            parse_source_checked("src/routes/keys.ts", r3.as_bytes()).unwrap(),
            parse_source_checked("src/routes/exports.ts", r4.as_bytes()).unwrap(),
            parse_source_checked("src/routes/health.ts", r_health.as_bytes()).unwrap(),
        ];
        let by_lower: HashMap<String, usize> = files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let idx = build_invariant_index(&files, &by_lower, &HashSet::new());
        // With 5 routes (3 guarded, 1 unguarded real route + 1 health = 3/5 = 60%), test 4 guarded + 1 missing + 1 health:
        assert!(idx.sibling_outliers.is_empty());

        // Now add a 4th guarded route so majority >= 75% (4 of 5 non-health / 4 of 6 -> let's use 4 guarded + 1 missing).
        let r5 = "export async function handleAudit(req: Request) { requireOperatorAuth(req); return 5; }\n";
        let files2 = vec![
            parse_source_checked("src/auth.ts", auth_src.as_bytes()).unwrap(),
            parse_source_checked("src/routes/billing.ts", r1.as_bytes()).unwrap(),
            parse_source_checked("src/routes/users.ts", r2.as_bytes()).unwrap(),
            parse_source_checked("src/routes/keys.ts", r3.as_bytes()).unwrap(),
            parse_source_checked("src/routes/audit.ts", r5.as_bytes()).unwrap(),
            parse_source_checked("src/routes/exports.ts", r4.as_bytes()).unwrap(),
        ];
        let by_lower2: HashMap<String, usize> = files2
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let idx2 = build_invariant_index(&files2, &by_lower2, &HashSet::new());
        assert_eq!(idx2.sibling_outliers.len(), 1);
        assert_eq!(idx2.sibling_outliers[0].guard_name, "requireOperatorAuth");
        assert_eq!(idx2.sibling_outliers[0].outliers.len(), 1);
        assert_eq!(
            idx2.sibling_outliers[0].outliers[0].method_name,
            "handleExports"
        );

        // Verify `handleHealth` alone does NOT trigger an auth outlier even at 4/5 = 80%.
        let files_health = vec![
            parse_source_checked("src/auth.ts", auth_src.as_bytes()).unwrap(),
            parse_source_checked("src/routes/billing.ts", r1.as_bytes()).unwrap(),
            parse_source_checked("src/routes/users.ts", r2.as_bytes()).unwrap(),
            parse_source_checked("src/routes/keys.ts", r3.as_bytes()).unwrap(),
            parse_source_checked("src/routes/audit.ts", r5.as_bytes()).unwrap(),
            parse_source_checked("src/routes/health.ts", r_health.as_bytes()).unwrap(),
        ];
        let by_lower_h: HashMap<String, usize> = files_health
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let idx_h = build_invariant_index(&files_health, &by_lower_h, &HashSet::new());
        assert!(
            idx_h.sibling_outliers.is_empty(),
            "public health route must not be flagged as missing auth guard"
        );
    }

    #[test]
    fn detects_python_and_ts_write_only_private_state_and_skips_read_fields() {
        let py_src = r#"
class Runner:
    def __init__(self, timeout: float):
        self._timeout = timeout
        self._last_trace_id = None

    def run(self, trace_id: str) -> float:
        self._last_trace_id = trace_id
        return self._timeout
"#;
        let ts_src = r#"
let staleFlag = false;
let activeCount = 0;

export class Worker {
  private unusedToken: string = "";
  private activeKey: string = "";

  init(token: string, key: string): void {
    this.unusedToken = token;
    this.activeKey = key;
    staleFlag = true;
    activeCount = 1;
  }

  readKey(): string {
    return this.activeKey + String(activeCount);
  }
}
"#;
        let files = vec![
            parse_source_checked("pkg/runner.py", py_src.as_bytes()).unwrap(),
            parse_source_checked("src/worker.ts", ts_src.as_bytes()).unwrap(),
        ];
        let by_lower: HashMap<String, usize> = files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let idx = build_invariant_index(&files, &by_lower, &HashSet::new());
        let names: BTreeSet<String> = idx
            .write_only_states
            .iter()
            .map(|f| f.field_name.clone())
            .collect();
        assert!(names.contains("self._last_trace_id"), "got {names:?}");
        assert!(names.contains("this.unusedToken"), "got {names:?}");
        assert!(names.contains("staleFlag"), "got {names:?}");
        assert!(!names.contains("self._timeout"));
        assert!(!names.contains("this.activeKey"));
        assert!(!names.contains("activeCount"));
    }

    #[test]
    fn js_regex_with_quotes_does_not_hide_subsequent_ts_field_reads() {
        let ts_src = r#"
export class ConsentManager {
  private signingKey: string;

  constructor(signingKey: string) {
    this.signingKey = signingKey;
  }

  private escapeHtml(text: string): string {
    return text.replace(/[&<>"'/]/g, (c) => c);
  }

  private sign(payload: string): string {
    return payload + this.signingKey;
  }
}
"#;
        let files = vec![parse_source_checked("src/auth/consent.ts", ts_src.as_bytes()).unwrap()];
        let by_lower: HashMap<String, usize> = files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let idx = build_invariant_index(&files, &by_lower, &HashSet::new());
        assert!(
            idx.write_only_states.is_empty(),
            "regex containing quotes must not hide `this.signingKey` read: {:?}",
            idx.write_only_states
        );
    }

    #[test]
    #[ignore = "set SNIFF_INVARIANT_AUDIT_REPO to audit real repositories at $0 LLM cost"]
    fn live_repository_audits_sibling_outliers_and_write_only_state() {
        let repo = std::env::var("SNIFF_INVARIANT_AUDIT_REPO")
            .expect("set SNIFF_INVARIANT_AUDIT_REPO to a local repository path");
        let config = crate::config::ResolvedConfig::default();
        let paths = crate::walker::walk(&repo, &config).unwrap();
        let mut parsed = Vec::new();
        for path in &paths {
            if let Ok(rec) = crate::parser::parse_file_checked(path) {
                parsed.push(rec);
            }
        }
        let mut graph = crate::symbol_graph::SymbolGraph::new(&repo);
        for path in &paths {
            if let Ok(syms) = crate::parser::parse_file_symbols_checked(path) {
                graph.add_file(syms);
            }
        }
        graph.resolve_all();
        let context_files = parsed.clone();
        crate::callgraph::build_references_with_context(&mut parsed, &context_files, &graph);
        let by_lower: HashMap<String, usize> = parsed
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let idx = build_invariant_index(&parsed, &by_lower, &HashSet::new());
        println!("=== INVARIANT AUDIT: {repo} ({} files) ===", parsed.len());
        println!("Sibling guard outliers ({}):", idx.sibling_outliers.len());
        for g in &idx.sibling_outliers {
            println!(
                "  [{}] guard={} ({}/{}) outliers={:?}",
                g.group_label,
                g.guard_name,
                g.guarded_siblings.len(),
                g.total_siblings,
                g.outliers
                    .iter()
                    .map(|m| format!(
                        "{}:{}::{}",
                        short_path_tail(&m.file_path),
                        m.start_line,
                        m.method_name
                    ))
                    .collect::<Vec<_>>()
            );
        }
        println!("Write-only state ({}):", idx.write_only_states.len());
        for w in &idx.write_only_states {
            println!(
                "  [{}] {}:{} writes={:?} test_reads={}",
                w.kind.label(),
                short_path_tail(&w.file_path),
                w.field_name,
                w.write_lines,
                w.test_read_count
            );
        }
        println!("Drifted enum/union sets ({}):", idx.drifted_enums.len());
        for pair in &idx.drifted_enums {
            println!(
                "  {}:{}::{} <-> {}:{}::{} (shared={}, only_a={:?}, only_b={:?})",
                pair.file_a,
                pair.line_a,
                pair.name_a,
                pair.file_b,
                pair.line_b,
                pair.name_b,
                pair.shared_variants.len(),
                pair.only_in_a,
                pair.only_in_b
            );
        }
        println!("Drifted env vars ({}):", idx.env_var_drifts.len());
        for pair in &idx.env_var_drifts {
            println!(
                "  [{}] {} ({}:{}) <-> {} ({}:{})",
                pair.reason,
                pair.var_a,
                short_path_tail(&pair.file_a),
                pair.line_a,
                pair.var_b,
                short_path_tail(&pair.file_b),
                pair.line_b,
            );
        }
        println!("Dead config keys ({}):", idx.dead_config_keys.len());
        for k in &idx.dead_config_keys {
            println!(
                "  {}:{} :: {}.{} (test_reads={})",
                short_path_tail(&k.file_path),
                k.line,
                k.container_name,
                k.key_name,
                k.test_read_count
            );
        }
    }

    #[test]
    fn detects_env_var_drift_and_dead_config_key_without_flagging_same_file_aliases() {
        let a_py = r#"
import os

DEFAULT_APP_CONFIG = {
    "max_retries": 3,
    "legacy_batch_mode": True,
}

def load_timeout() -> int:
    retries = DEFAULT_APP_CONFIG["max_retries"]
    return int(os.getenv("BILLING_API_TIMEOUT", str(retries)))
"#;
        let b_py = r#"
import os

def worker_timeout() -> int:
    # Unit-suffix mismatch against BILLING_API_TIMEOUT in a.py
    return int(os.getenv("BILLING_API_TIMEOUT_MS", "5000"))

def same_file_fallback() -> str:
    return os.getenv("CUSTOM_PROXY_URL") or os.getenv("CUSTOM_PROXY_URLS") or ""
"#;
        let files = vec![
            parse_source_checked("pkg/client.py", a_py.as_bytes()).unwrap(),
            parse_source_checked("pkg/worker.py", b_py.as_bytes()).unwrap(),
        ];
        let by_lower: HashMap<String, usize> = files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let idx = build_invariant_index(&files, &by_lower, &HashSet::new());
        assert_eq!(idx.env_var_drifts.len(), 1, "got {:?}", idx.env_var_drifts);
        assert_eq!(idx.env_var_drifts[0].var_a, "BILLING_API_TIMEOUT");
        assert_eq!(idx.env_var_drifts[0].var_b, "BILLING_API_TIMEOUT_MS");
        assert_eq!(
            idx.dead_config_keys.len(),
            1,
            "got {:?}",
            idx.dead_config_keys
        );
        assert_eq!(idx.dead_config_keys[0].key_name, "legacy_batch_mode");
    }

    #[test]
    fn detects_drifted_cross_language_enum_union_and_skips_identical_mirrors() {
        let ts_src = r#"
export type JobStatus =
  | "pending"
  | "running"
  | "succeeded"
  | "failed";

export type ExactMirror = "alpha" | "beta" | "gamma" | "delta";
"#;
        let py_src = r#"
from enum import StrEnum

class JobStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    PAUSED = "paused"

EXACT_MIRROR = ("alpha", "beta", "gamma", "delta")
"#;
        let files = vec![
            parse_source_checked("web/types.ts", ts_src.as_bytes()).unwrap(),
            parse_source_checked("api/models.py", py_src.as_bytes()).unwrap(),
        ];
        let by_lower: HashMap<String, usize> = files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let idx = build_invariant_index(&files, &by_lower, &HashSet::new());
        assert_eq!(idx.drifted_enums.len(), 1, "got {:?}", idx.drifted_enums);
        let pair = &idx.drifted_enums[0];
        assert_eq!(pair.shared_variants.len(), 4);
        assert!(pair.only_in_a.is_empty());
        assert_eq!(pair.only_in_b, vec!["paused"]);
    }
}
