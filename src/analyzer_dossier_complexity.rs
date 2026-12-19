use super::{DossierRepositoryIndex, contains_identifier, is_test_path};
use crate::roles::{FileRole, classify_file_role};
use crate::types::{FileRecord, MethodRecord};
use std::collections::{BTreeMap, HashMap, HashSet};

const MAX_COMPLEXITY_FINDINGS: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ComplexityMethodRef {
    pub(super) file_path: String,
    pub(super) method_name: String,
    pub(super) start_line: usize,
    pub(super) end_line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ConstantModeFlagFinding {
    pub(super) method: ComplexityMethodRef,
    pub(super) param_name: String,
    pub(super) true_callers: usize,
    pub(super) false_callers: usize,
    pub(super) branch_summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HiddenSideEffectFinding {
    pub(super) method: ComplexityMethodRef,
    pub(super) contract_role: &'static str,
    pub(super) leaked_effects: Vec<String>,
    pub(super) effect_origin: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SwallowedErrorSoupFinding {
    pub(super) method: ComplexityMethodRef,
    pub(super) kind: &'static str,
    pub(super) detail: String,
    pub(super) related_caller: Option<ComplexityMethodRef>,
}

#[derive(Debug, Default)]
pub(super) struct ComplexityIndex {
    pub(super) mode_flags: Vec<ConstantModeFlagFinding>,
    pub(super) hidden_effects: Vec<HiddenSideEffectFinding>,
    pub(super) swallowed_soup: Vec<SwallowedErrorSoupFinding>,
    pub(super) by_method: HashMap<(String, String, usize), Vec<String>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct DirectEffects {
    fs_write: bool,
    db_write: bool,
    network_io: bool,
    subprocess: bool,
    exits_process: bool,
}

impl DirectEffects {
    fn is_empty(&self) -> bool {
        !self.fs_write
            && !self.db_write
            && !self.network_io
            && !self.subprocess
            && !self.exits_process
    }
}

struct ProdMethod<'a> {
    file: &'a FileRecord,
    method: &'a MethodRecord,
    code_only: String,
    method_ref: ComplexityMethodRef,
    direct_effects: DirectEffects,
}

pub(super) fn build_complexity_index(
    file_records: &[FileRecord],
    files_by_lower_path: &HashMap<String, usize>,
    test_runner_methods: &HashSet<(String, usize)>,
) -> ComplexityIndex {
    let mut prod_methods = Vec::<ProdMethod<'_>>::new();
    let mut methods_by_file = vec![Vec::<usize>::new(); file_records.len()];

    for (file_idx, file) in file_records.iter().enumerate() {
        if is_non_production_file(file) {
            continue;
        }
        let lower_path = file.file_path.to_lowercase();
        for method in &file.methods {
            if test_runner_methods.contains(&(lower_path.clone(), method.start_line))
                || is_inline_rust_test_method(file, method)
            {
                continue;
            }
            let idx = prod_methods.len();
            let code_only = strip_comments_and_strings(&method.language, &method.source);
            let direct_effects =
                extract_direct_effects(&method.language, &method.source, &code_only);
            let method_ref = ComplexityMethodRef {
                file_path: file.file_path.clone(),
                method_name: method.name.clone(),
                start_line: method.start_line,
                end_line: method.end_line,
            };
            methods_by_file[file_idx].push(idx);
            prod_methods.push(ProdMethod {
                file,
                method,
                code_only,
                method_ref,
                direct_effects,
            });
        }
    }

    if prod_methods.is_empty() {
        return ComplexityIndex::default();
    }

    // Build production call adjacency (`callers_of` and `callees_of`) + resolved call lines.
    let mut callers_of = vec![Vec::<(usize, usize)>::new(); prod_methods.len()];
    let mut callees_of = vec![Vec::<usize>::new(); prod_methods.len()];

    for (callee_idx, callee) in prod_methods.iter().enumerate() {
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
            if let Some(caller_idx) = enclosing {
                if caller_idx == callee_idx {
                    continue;
                }
                callers_of[callee_idx].push((caller_idx, reference.line));
                if !callees_of[caller_idx].contains(&callee_idx) {
                    callees_of[caller_idx].push(callee_idx);
                }
            }
        }
    }

    let mode_flags = detect_constant_mode_flags(&prod_methods, &callers_of);
    let hidden_effects = detect_hidden_side_effects(&prod_methods, &callees_of);
    let swallowed_soup = detect_swallowed_error_soup(&prod_methods, &callers_of);

    let mut by_method = HashMap::<(String, String, usize), Vec<String>>::new();

    for finding in &mode_flags {
        let note = format!(
            "control-coupled mode-flag observation: parameter `{}` switches divergent behavior ({}), yet 100% of resolved production callers pass constant literals ({} true, {} false) — weigh whether two distinct responsibilities were combined behind a flag",
            finding.param_name, finding.branch_summary, finding.true_callers, finding.false_callers,
        );
        let key = (
            finding.method.file_path.to_lowercase(),
            finding.method.method_name.clone(),
            finding.method.start_line,
        );
        by_method.entry(key).or_default().push(note);
    }

    for finding in &hidden_effects {
        let note = format!(
            "hidden side-effect leak observation: `{}` presents a {} contract yet performs [{}] ({}); verify whether this hidden mutation/exit belongs at an explicit imperative boundary",
            finding.method.method_name,
            finding.contract_role,
            finding.leaked_effects.join(", "),
            finding.effect_origin,
        );
        let key = (
            finding.method.file_path.to_lowercase(),
            finding.method.method_name.clone(),
            finding.method.start_line,
        );
        by_method.entry(key).or_default().push(note);
    }

    for finding in &swallowed_soup {
        let caller_clause = finding
            .related_caller
            .as_ref()
            .map(|c| {
                format!(
                    " (caller `{}:{}::{}` stacks another broad catch/fallback)",
                    short_path_tail(&c.file_path),
                    c.start_line,
                    c.method_name
                )
            })
            .unwrap_or_default();
        let note = format!(
            "swallowed-error soup observation ({}): {}{caller_clause}",
            finding.kind, finding.detail,
        );
        let key = (
            finding.method.file_path.to_lowercase(),
            finding.method.method_name.clone(),
            finding.method.start_line,
        );
        by_method.entry(key).or_default().push(note);
    }

    ComplexityIndex {
        mode_flags,
        hidden_effects,
        swallowed_soup,
        by_method,
    }
}

pub(super) fn lookup_complexity_notes<'a>(
    index: &'a DossierRepositoryIndex<'_>,
    file: &FileRecord,
    method: &MethodRecord,
) -> Option<&'a [String]> {
    index
        .complexity
        .by_method
        .get(&(
            file.file_path.to_lowercase(),
            method.name.clone(),
            method.start_line,
        ))
        .map(Vec::as_slice)
}

#[derive(Debug, Clone)]
struct BoolParamSpec {
    name: String,
    positional_index: usize,
    keyword_only: bool,
    default_value: Option<bool>,
}

fn detect_constant_mode_flags(
    prod_methods: &[ProdMethod<'_>],
    callers_of: &[Vec<(usize, usize)>],
) -> Vec<ConstantModeFlagFinding> {
    let mut findings = Vec::<ConstantModeFlagFinding>::new();

    for (idx, pm) in prod_methods.iter().enumerate() {
        if !matches!(
            pm.method.language.as_str(),
            "python" | "typescript" | "javascript"
        ) {
            continue;
        }
        // Only check repository-internal or reasonably scoped functions with >= 2 resolved callers.
        let sites = &callers_of[idx];
        if sites.len() < 2 {
            continue;
        }
        let bool_params = extract_boolean_params(pm.method);
        if bool_params.is_empty() {
            continue;
        }

        for param in bool_params {
            if is_ignored_mode_flag_name(&param.name) {
                continue;
            }
            let Some(branch_summary) = param_branches_with_divergent_behavior(
                &pm.method.language,
                &pm.code_only,
                &param.name,
            ) else {
                continue;
            };

            let mut true_count = 0usize;
            let mut false_count = 0usize;
            let mut all_constant = true;

            for &(caller_idx, call_line) in sites {
                let caller = &prod_methods[caller_idx];
                match evaluate_constant_bool_at_callsite(
                    caller.file,
                    call_line,
                    &pm.method.name,
                    &param,
                ) {
                    Some(true) => true_count += 1,
                    Some(false) => false_count += 1,
                    None => {
                        all_constant = false;
                        break;
                    }
                }
            }

            if all_constant && true_count >= 1 && false_count >= 1 {
                findings.push(ConstantModeFlagFinding {
                    method: pm.method_ref.clone(),
                    param_name: param.name,
                    true_callers: true_count,
                    false_callers: false_count,
                    branch_summary,
                });
                break;
            }
        }
    }

    findings.sort_by(|a, b| {
        (b.true_callers + b.false_callers)
            .cmp(&(a.true_callers + a.false_callers))
            .then_with(|| a.method.file_path.cmp(&b.method.file_path))
            .then_with(|| a.method.start_line.cmp(&b.method.start_line))
    });
    findings.truncate(MAX_COMPLEXITY_FINDINGS);
    findings
}

fn detect_hidden_side_effects(
    prod_methods: &[ProdMethod<'_>],
    callees_of: &[Vec<usize>],
) -> Vec<HiddenSideEffectFinding> {
    // Propagate direct effects up to 2 hops across production callees, recording origin.
    // origin map: effect_name -> "direct" or "via <file>:<line>::<name>"
    let mut origins = vec![BTreeMap::<&'static str, String>::new(); prod_methods.len()];
    for (idx, pm) in prod_methods.iter().enumerate() {
        let e = &pm.direct_effects;
        if e.fs_write {
            origins[idx].insert("fs_write", "direct".to_string());
        }
        if e.db_write {
            origins[idx].insert("db_write", "direct".to_string());
        }
        if e.network_io {
            origins[idx].insert("network_io", "direct".to_string());
        }
        if e.subprocess {
            origins[idx].insert("subprocess", "direct".to_string());
        }
        if e.exits_process {
            origins[idx].insert("exits_process", "direct".to_string());
        }
    }

    for _ in 0..2 {
        let snapshot = origins.clone();
        for (idx, _pm) in prod_methods.iter().enumerate() {
            for &callee_idx in &callees_of[idx] {
                let callee = &prod_methods[callee_idx];
                // Skip generic instance-method name collisions in AST graph.
                if is_generic_method_name(&callee.method.name) {
                    continue;
                }
                let hop_label = format!(
                    "via {}:{}::{}",
                    short_path_tail(&callee.file.file_path),
                    callee.method.start_line,
                    callee.method.name
                );
                for &effect in snapshot[callee_idx].keys() {
                    origins[idx]
                        .entry(effect)
                        .or_insert_with(|| hop_label.clone());
                }
            }
        }
    }

    let mut findings = Vec::<HiddenSideEffectFinding>::new();
    for (idx, pm) in prod_methods.iter().enumerate() {
        let lower_path = pm.file.file_path.replace('\\', "/").to_lowercase();
        if matches!(
            classify_file_role(&pm.file.file_path),
            FileRole::Entrypoint | FileRole::Script
        ) || lower_path.contains("/assets/")
            || lower_path.starts_with("assets/")
        {
            continue;
        }
        let Some((role_label, forbidden_effects)) = classify_pure_or_read_role(pm) else {
            continue;
        };
        let mut leaked = Vec::new();
        let mut trace_parts = Vec::new();
        for &effect in forbidden_effects {
            if let Some(origin) = origins[idx].get(effect) {
                // Only flag `exits_process` when called directly in the pure/read function
                // (avoids flagging CLI helpers that share a module-level `fail()` exit helper).
                if effect == "exits_process" && origin != "direct" {
                    continue;
                }
                // Ignore temp/sandbox cleanup or manifest initializers (`ensure_*`, `*temp*`, `run_case_tests`).
                if effect == "fs_write"
                    && (origin.contains("ensure_")
                        || origin.to_lowercase().contains("temp")
                        || origin.contains("run_case_tests"))
                {
                    continue;
                }
                leaked.push(effect.to_string());
                let entry = format!("{effect} ({origin})");
                if !trace_parts.contains(&entry) {
                    trace_parts.push(entry);
                }
            }
        }
        if !leaked.is_empty() {
            findings.push(HiddenSideEffectFinding {
                method: pm.method_ref.clone(),
                contract_role: role_label,
                leaked_effects: leaked,
                effect_origin: trace_parts.join("; "),
            });
        }
    }

    findings.sort_by(|a, b| {
        b.leaked_effects
            .len()
            .cmp(&a.leaked_effects.len())
            .then_with(|| a.method.file_path.cmp(&b.method.file_path))
            .then_with(|| a.method.start_line.cmp(&b.method.start_line))
    });
    findings.truncate(MAX_COMPLEXITY_FINDINGS);
    findings
}

fn detect_swallowed_error_soup(
    prod_methods: &[ProdMethod<'_>],
    callers_of: &[Vec<(usize, usize)>],
) -> Vec<SwallowedErrorSoupFinding> {
    let mut findings = Vec::<SwallowedErrorSoupFinding>::new();
    let mut silent_sentinel_methods = HashSet::<usize>::new();

    for (idx, pm) in prod_methods.iter().enumerate() {
        if !matches!(
            pm.method.language.as_str(),
            "python" | "typescript" | "javascript"
        ) {
            continue;
        }
        if is_best_effort_cleanup_or_probe_name(&pm.method.name) {
            continue;
        }
        if let Some(swallow) = inspect_broad_error_swallow(pm) {
            if swallow.wraps_state_mutation && !swallow.looks_like_cleanup_try {
                findings.push(SwallowedErrorSoupFinding {
                    method: pm.method_ref.clone(),
                    kind: "silent mutation swallow",
                    detail: format!(
                        "broad catch silently swallows failure ({}) around state-changing work [{}] without rethrowing or returning an error",
                        swallow.handler_summary,
                        swallow.mutated_effects.join(", "),
                    ),
                    related_caller: None,
                });
            } else if swallow.returns_empty_sentinel && swallow.wraps_io_or_async {
                silent_sentinel_methods.insert(idx);
            }
        }
    }

    // 3b: Multi-hop silent sentinel cascade — helper silently returns empty sentinel on broad catch
    // around I/O/network/async work, AND a production caller wraps calling it in another broad catch.
    for &callee_idx in &silent_sentinel_methods {
        let callee = &prod_methods[callee_idx];
        if is_generic_method_name(&callee.method.name) {
            continue;
        }
        for &(caller_idx, _line) in &callers_of[callee_idx] {
            let caller = &prod_methods[caller_idx];
            if is_best_effort_cleanup_or_probe_name(&caller.method.name)
                || caller.method.name.starts_with("<anonymous")
            {
                continue;
            }
            if inspect_broad_error_swallow(caller)
                .is_some_and(|s| s.try_body_calls_identifier(&callee.method.name))
            {
                findings.push(SwallowedErrorSoupFinding {
                    method: callee.method_ref.clone(),
                    kind: "multi-hop fallback soup",
                    detail: format!(
                        "`{}` broadly catches errors and silently returns an empty sentinel without logging or rethrowing",
                        callee.method.name
                    ),
                    related_caller: Some(caller.method_ref.clone()),
                });
                break;
            }
        }
    }

    findings.sort_by(|a, b| {
        a.method
            .file_path
            .cmp(&b.method.file_path)
            .then_with(|| a.method.start_line.cmp(&b.method.start_line))
    });
    findings.truncate(MAX_COMPLEXITY_FINDINGS);
    findings
}

struct SwallowInspection {
    wraps_state_mutation: bool,
    wraps_io_or_async: bool,
    looks_like_cleanup_try: bool,
    mutated_effects: Vec<&'static str>,
    returns_empty_sentinel: bool,
    handler_summary: &'static str,
    try_body: String,
}

impl SwallowInspection {
    fn try_body_calls_identifier(&self, name: &str) -> bool {
        contains_identifier(&self.try_body, name)
    }
}

fn inspect_broad_error_swallow(pm: &ProdMethod<'_>) -> Option<SwallowInspection> {
    let lines: Vec<&str> = pm.code_only.lines().collect();
    if pm.method.language == "python" {
        for (i, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            let is_broad = trimmed == "except:"
                || trimmed.starts_with("except Exception")
                || trimmed.starts_with("except BaseException");
            if !is_broad {
                continue;
            }
            let catch_indent = leading_indent(line);
            let handler_lines = collect_indented_block(&lines, i + 1, catch_indent);
            if handler_lines.is_empty() {
                continue;
            }
            let handler_joined = handler_lines.join("\n");
            // Exclude handlers that re-raise, log, warn, record failure, or call a failure handler.
            if contains_identifier(&handler_joined, "raise")
                || looks_like_error_recording(&handler_joined)
            {
                continue;
            }
            let returns_empty = handler_lines.iter().any(|l| is_empty_sentinel_return(l));
            let is_pass_only = handler_lines
                .iter()
                .all(|l| matches!(l.trim(), "pass" | "..." | "continue"));
            if !returns_empty && !is_pass_only {
                continue;
            }

            // Collect corresponding `try:` body above this `except`.
            let try_body = collect_preceding_python_try_body(&lines, i, catch_indent);
            let try_effects = extract_direct_effects("python", &try_body, &try_body);
            let mut mutated = Vec::new();
            if try_effects.fs_write {
                mutated.push("fs_write");
            }
            if try_effects.db_write {
                mutated.push("db_write");
            }
            if try_effects.subprocess {
                mutated.push("subprocess");
            }
            let looks_like_cleanup_try = looks_like_cleanup_body(&try_body);
            let wraps_io_or_async = !try_effects.is_empty()
                || contains_identifier(&try_body, "await")
                || try_body.contains("urlopen")
                || try_body.contains("open(");
            return Some(SwallowInspection {
                wraps_state_mutation: !mutated.is_empty(),
                wraps_io_or_async,
                looks_like_cleanup_try,
                mutated_effects: mutated,
                returns_empty_sentinel: returns_empty,
                handler_summary: if is_pass_only {
                    "except: pass"
                } else {
                    "except: empty sentinel"
                },
                try_body,
            });
        }
    } else if matches!(pm.method.language.as_str(), "typescript" | "javascript") {
        for (i, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if !trimmed.contains("catch")
                || (!trimmed.contains("catch (")
                    && !trimmed.contains("catch(")
                    && !trimmed.contains("catch {"))
            {
                continue;
            }
            let handler_body = collect_brace_block(&lines, i);
            if contains_identifier(&handler_body, "throw")
                || contains_identifier(&handler_body, "instanceof")
                || looks_like_error_recording(&handler_body)
            {
                continue;
            }
            let trimmed_inner = handler_body.trim();
            let is_empty_block = trimmed_inner.is_empty();
            let returns_empty = handler_body.lines().any(is_empty_sentinel_return);
            if !is_empty_block && !returns_empty {
                continue;
            }
            let try_body = collect_preceding_brace_try_body(&lines, i);
            let try_effects = extract_direct_effects(&pm.method.language, &try_body, &try_body);
            let mut mutated = Vec::new();
            if try_effects.fs_write {
                mutated.push("fs_write");
            }
            if try_effects.db_write {
                mutated.push("db_write");
            }
            if try_effects.subprocess {
                mutated.push("subprocess");
            }
            let looks_like_cleanup_try = looks_like_cleanup_body(&try_body);
            let wraps_io_or_async = !try_effects.is_empty()
                || contains_identifier(&try_body, "await")
                || try_body.contains("fetch(");
            return Some(SwallowInspection {
                wraps_state_mutation: !mutated.is_empty(),
                wraps_io_or_async,
                looks_like_cleanup_try,
                mutated_effects: mutated,
                returns_empty_sentinel: returns_empty,
                handler_summary: if is_empty_block {
                    "empty catch {}"
                } else {
                    "catch: empty sentinel"
                },
                try_body,
            });
        }
    }
    None
}

fn classify_pure_or_read_role(
    pm: &ProdMethod<'_>,
) -> Option<(&'static str, &'static [&'static str])> {
    let raw_name = pm.method.name.as_str();
    let name = raw_name.trim_start_matches('_').to_lowercase();
    if name.len() < 4 {
        return None;
    }

    // Skip functions whose own signature explicitly accepts an output destination (`output_path`, `out_dir`, `dest`).
    let sig_lower = extract_signature_line(&pm.method.source).to_lowercase();
    if sig_lower.contains("output_path")
        || sig_lower.contains("out_path")
        || sig_lower.contains("out_dir")
        || sig_lower.contains("output_file")
    {
        return None;
    }

    // Explicitly exclude common stateful/imperative names that happen to start with pure/read prefixes.
    const EXCLUDED_NAMES: &[&str] = &[
        "parse_args",
        "parse_cli",
        "parse_command",
        "is_running",
        "is_installed",
        "is_available",
        "is_reachable",
        "is_connected",
        "is_alive",
        "is_ready",
        "has_command",
        "has_tool",
        "has_binary",
        "get_or_create",
        "load_or_create",
        "load_or_init",
        "find_or_create",
        "read_or_create",
    ];
    if EXCLUDED_NAMES
        .iter()
        .any(|ex| name == *ex || name.starts_with(&format!("{ex}_")))
    {
        return None;
    }

    // Pure transformation / formatting / computation role: no writes, no exits, no network/subprocess.
    const PURE_TRANSFORM_PREFIXES: &[&str] = &[
        "format_",
        "format",
        "render_",
        "render",
        "serialize_",
        "serialize",
        "compute_",
        "compute",
        "normalize_",
        "normalize",
        "classify_",
        "classify",
    ];
    if matches_prefix_with_boundary(&name, PURE_TRANSFORM_PREFIXES) {
        return Some((
            "pure transform/formatter",
            &[
                "fs_write",
                "db_write",
                "network_io",
                "subprocess",
                "exits_process",
            ],
        ));
    }

    // Parse / validate / predicate role: must not write persistent state or exit the process.
    const PARSE_VALIDATE_PREFIXES: &[&str] = &[
        "parse_",
        "parse",
        "validate_",
        "validate",
        "is_",
        "has_",
        "to_",
    ];
    if matches_prefix_with_boundary(&name, PARSE_VALIDATE_PREFIXES) {
        return Some((
            "parser/validator/predicate",
            &["fs_write", "db_write", "exits_process"],
        ));
    }

    // Read / query role: network GET or subprocess query may be expected, but persistent writes or exit() are leaks.
    const READ_QUERY_PREFIXES: &[&str] = &[
        "get_", "get", "find_", "find", "load_", "load", "list_", "list", "read_", "read",
        "inspect_", "inspect",
    ];
    if matches_prefix_with_boundary(&name, READ_QUERY_PREFIXES)
        && !name.contains("create")
        && !name.contains("init")
        && !name.contains("build")
        && !name.contains("save")
        && !name.contains("write")
        && !name.contains("update")
        && !name.contains("ensure")
    {
        return Some(("read/query", &["fs_write", "db_write", "exits_process"]));
    }

    None
}

fn matches_prefix_with_boundary(lower_name: &str, prefixes: &[&str]) -> bool {
    for prefix in prefixes {
        if prefix.ends_with('_') {
            if lower_name.starts_with(prefix) {
                return true;
            }
        } else if lower_name.starts_with(prefix) && lower_name.len() > prefix.len() {
            // Check camelCase boundary on original would be ideal; since we lowered, require
            // a clean prefix match for non-underscore prefixes only when length >= 4.
            if prefix.len() >= 4 {
                return true;
            }
        }
    }
    false
}

fn extract_direct_effects(language: &str, raw_source: &str, code_only: &str) -> DirectEffects {
    let mut e = DirectEffects::default();
    let lower_code = code_only.to_lowercase();
    let lower_raw = raw_source.to_lowercase();

    match language {
        "python" => {
            if code_only.contains(".write_text(")
                || code_only.contains(".write_bytes(")
                || code_only.contains("shutil.rmtree(")
                || code_only.contains("os.makedirs(")
                || code_only.contains(".mkdir(")
                || (code_only.contains("open(")
                    && (raw_source.contains("\"w\"")
                        || raw_source.contains("'w'")
                        || raw_source.contains("\"wb\"")
                        || raw_source.contains("'wb'")
                        || raw_source.contains("\"a\"")
                        || raw_source.contains("'a'")))
            {
                e.fs_write = true;
            }
            if code_only.contains(".execute(")
                && (lower_raw.contains("insert into")
                    || lower_raw.contains("update ")
                    || lower_raw.contains("delete from"))
            {
                e.db_write = true;
            }
            if code_only.contains("urllib.request.urlopen(")
                || code_only.contains("requests.get(")
                || code_only.contains("requests.post(")
                || code_only.contains("httpx.get(")
                || code_only.contains("httpx.post(")
            {
                e.network_io = true;
            }
            if code_only.contains("subprocess.run(")
                || code_only.contains("subprocess.Popen(")
                || code_only.contains("subprocess.check_output(")
                || code_only.contains("subprocess.check_call(")
            {
                e.subprocess = true;
            }
            if code_only.contains("sys.exit(") || code_only.contains("os._exit(") {
                e.exits_process = true;
            }
        }
        "typescript" | "javascript" => {
            if code_only.contains("writeFileSync(")
                || code_only.contains("writeFile(")
                || code_only.contains("appendFileSync(")
                || code_only.contains("appendFile(")
                || code_only.contains("createWriteStream(")
                || code_only.contains("rmSync(")
                || code_only.contains("mkdirSync(")
            {
                e.fs_write = true;
            }
            if lower_code.contains(".put(")
                && (lower_code.contains("kv")
                    || lower_code.contains("store")
                    || lower_code.contains("db"))
            {
                e.db_write = true;
            }
            if contains_standalone_call(code_only, "fetch") {
                e.network_io = true;
            }
            if code_only.contains("execFile(")
                || code_only.contains("execFileSync(")
                || code_only.contains("spawnSync(")
                || code_only.contains("execSync(")
            {
                e.subprocess = true;
            }
            if code_only.contains("process.exit(") {
                e.exits_process = true;
            }
        }
        "rust" => {
            if code_only.contains("fs::write(")
                || code_only.contains("fs::remove_file(")
                || code_only.contains("fs::remove_dir_all(")
                || code_only.contains("fs::create_dir_all(")
            {
                e.fs_write = true;
            }
            if code_only.contains("Command::new(") && !raw_source.contains("Command::new(\"git\")")
            {
                e.subprocess = true;
            }
            if code_only.contains("process::exit(") {
                e.exits_process = true;
            }
        }
        _ => {}
    }

    e
}

fn extract_boolean_params(method: &MethodRecord) -> Vec<BoolParamSpec> {
    let sig = extract_signature_line(&method.source);
    let Some(open) = sig.find('(') else {
        return Vec::new();
    };
    let Some(close) = sig.rfind(')') else {
        return Vec::new();
    };
    if close <= open {
        return Vec::new();
    }
    let inner = &sig[open + 1..close];
    let mut specs = Vec::new();
    let mut pos_idx = 0usize;
    let mut keyword_only = false;

    for raw_part in split_top_level_commas(inner) {
        let part = raw_part.trim();
        if part.is_empty() || part == "/" {
            continue;
        }
        if part == "*" {
            keyword_only = true;
            continue;
        }
        if part.starts_with('*') || part.starts_with("...") {
            continue;
        }
        // Skip `self` / `cls`.
        let name_only = part
            .split([':', '='])
            .next()
            .unwrap_or("")
            .trim()
            .trim_end_matches('?');
        if matches!(name_only, "self" | "cls" | "this") {
            continue;
        }
        let is_bool_type = part.contains(": bool") || part.contains(": boolean");
        let default_value = if let Some(eq_idx) = part.find('=') {
            let rhs = part[eq_idx + 1..].trim();
            match rhs {
                "True" | "true" => Some(true),
                "False" | "false" => Some(false),
                _ => None,
            }
        } else {
            None
        };
        if (is_bool_type || default_value.is_some())
            && !name_only.is_empty()
            && name_only.bytes().all(is_ident_byte)
        {
            specs.push(BoolParamSpec {
                name: name_only.to_string(),
                positional_index: pos_idx,
                keyword_only,
                default_value,
            });
        }
        if !keyword_only {
            pos_idx += 1;
        }
    }
    specs
}

fn is_ignored_mode_flag_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    matches!(
        lower.as_str(),
        "verbose"
            | "quiet"
            | "debug"
            | "pretty"
            | "color"
            | "indent"
            | "strict"
            | "recursive"
            | "force"
            | "check"
            | "overwrite"
            | "exist_ok"
            | "headless"
            | "reverse"
            | "ascending"
            | "ignore_case"
            | "case_sensitive"
            | "allow_empty"
            | "required"
            | "optional"
            | "enabled"
            | "disabled"
            | "ok"
            | "silent"
            | "exact"
            | "cached"
    ) || lower.starts_with("include_")
        || lower.starts_with("exclude_")
        || lower.starts_with("skip_")
        || lower.starts_with("allow_")
}

fn param_branches_with_divergent_behavior(
    language: &str,
    code_only: &str,
    param_name: &str,
) -> Option<String> {
    let lines: Vec<&str> = code_only.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let is_branch_on_param = if language == "python" {
            trimmed == format!("if {param_name}:") || trimmed == format!("if not {param_name}:")
        } else {
            trimmed.starts_with(&format!("if ({param_name})"))
                || trimmed.starts_with(&format!("if (!{param_name})"))
        };
        if !is_branch_on_param {
            continue;
        }
        let branch_body = if language == "python" {
            collect_indented_block(&lines, i + 1, leading_indent(line)).join("\n")
        } else {
            collect_brace_block(&lines, i)
        };
        let eff = extract_direct_effects(language, &branch_body, &branch_body);
        if !eff.is_empty() {
            return Some("branch performs distinct I/O or process side effects".to_string());
        }
        if contains_identifier(&branch_body, "return")
            && (contains_identifier(&branch_body, "raise")
                || contains_identifier(&branch_body, "throw")
                || branch_body.lines().count() >= 3)
        {
            return Some("branch diverges into a distinct early-return or error path".to_string());
        }
    }
    None
}

fn evaluate_constant_bool_at_callsite(
    file: &FileRecord,
    call_line: usize,
    callee_name: &str,
    param: &BoolParamSpec,
) -> Option<bool> {
    let lines: Vec<&str> = file.source.lines().collect();
    if call_line == 0 || call_line > lines.len() {
        return None;
    }
    // Grab up to 5 lines starting at call_line to cover multi-line calls.
    let end = (call_line + 4).min(lines.len());
    let snippet = lines[call_line - 1..end].join(" ");
    let needle = format!("{callee_name}(");
    let start = snippet.find(&needle)? + needle.len();
    let rest = &snippet[start..];
    let args_text = extract_balanced_args(rest)?;
    let args = split_top_level_commas(args_text);

    // Reject dynamic splat arguments (`*args`, `**kwargs`, `...args`).
    if args.iter().any(|a| {
        let t = a.trim();
        t.starts_with('*') || t.starts_with("...")
    }) {
        return None;
    }

    // Check explicit keyword argument first (Python `param=True/False`).
    for arg in &args {
        let trimmed = arg.trim();
        if let Some(after) = trimmed.strip_prefix(&param.name) {
            let after = after.trim_start();
            if let Some(rhs) = after.strip_prefix('=')
                && !rhs.starts_with('=')
            {
                return parse_bool_literal(rhs.trim());
            }
        }
    }

    // Check positional argument when not keyword-only.
    if !param.keyword_only {
        let positional: Vec<&str> = args
            .iter()
            .copied()
            .filter(|a| !is_keyword_arg(a.trim()))
            .collect();
        if let Some(arg) = positional.get(param.positional_index) {
            return parse_bool_literal(arg.trim());
        }
    }

    // Omitted argument falls back to parameter's constant default.
    param.default_value
}

fn parse_bool_literal(s: &str) -> Option<bool> {
    match s {
        "True" | "true" => Some(true),
        "False" | "false" => Some(false),
        _ => None,
    }
}

fn is_keyword_arg(arg: &str) -> bool {
    let Some(eq) = arg.find('=') else {
        return false;
    };
    if arg[eq..].starts_with("==") {
        return false;
    }
    let lhs = arg[..eq].trim();
    !lhs.is_empty() && lhs.bytes().all(is_ident_byte)
}

fn extract_balanced_args(s: &str) -> Option<&str> {
    let mut depth = 1usize;
    let mut quote: Option<u8> = None;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' | b'`' => quote = Some(b),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&s[..i]);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut start = 0usize;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' | b'`' => quote = Some(b),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                parts.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(&s[start..]);
    parts
}

fn extract_signature_line(source: &str) -> String {
    let mut combined = String::new();
    for line in source.lines().take(8) {
        let trimmed = line.trim();
        if trimmed.starts_with('@') || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        if !combined.is_empty() {
            combined.push(' ');
        }
        combined.push_str(trimmed);
        if trimmed.contains("):")
            || trimmed.contains(") ->")
            || trimmed.contains(") {")
            || trimmed.ends_with('{')
        {
            break;
        }
    }
    combined
}

fn leading_indent(line: &str) -> usize {
    line.chars().take_while(|c| *c == ' ' || *c == '\t').count()
}

fn collect_indented_block<'a>(
    lines: &[&'a str],
    start: usize,
    parent_indent: usize,
) -> Vec<&'a str> {
    let mut out = Vec::new();
    for &line in lines.iter().skip(start) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if leading_indent(line) <= parent_indent {
            break;
        }
        out.push(line);
    }
    out
}

fn collect_preceding_python_try_body(lines: &[&str], except_line: usize, indent: usize) -> String {
    for i in (0..except_line).rev() {
        let trimmed = lines[i].trim();
        if trimmed == "try:" && leading_indent(lines[i]) == indent {
            return lines[i + 1..except_line].join("\n");
        }
    }
    String::new()
}

fn collect_brace_block(lines: &[&str], start: usize) -> String {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut started = false;
    for &line in lines.iter().skip(start) {
        for ch in line.chars() {
            if ch == '{' {
                depth += 1;
                started = true;
            } else if ch == '}' {
                depth -= 1;
            }
        }
        out.push(line);
        if started && depth <= 0 {
            break;
        }
    }
    // Strip outer `{` and `}` from first/last lines.
    if let Some(first) = out.first_mut()
        && let Some(pos) = first.find('{')
    {
        *first = &first[pos + 1..];
    }
    if let Some(last) = out.last_mut()
        && let Some(pos) = last.rfind('}')
    {
        *last = &last[..pos];
    }
    out.join("\n")
}

fn collect_preceding_brace_try_body(lines: &[&str], catch_line: usize) -> String {
    for i in (0..catch_line).rev() {
        let trimmed = lines[i].trim();
        if trimmed == "try {" || trimmed.starts_with("try {") {
            return lines[i + 1..catch_line].join("\n");
        }
    }
    String::new()
}

fn is_empty_sentinel_return(line: &str) -> bool {
    matches!(
        line.trim().trim_end_matches(';'),
        "return None"
            | "return null"
            | "return undefined"
            | "return \"\""
            | "return ''"
            | "return []"
            | "return {}"
            | "return False"
            | "return false"
            | "return"
    )
}

fn looks_like_error_recording(body: &str) -> bool {
    let lower = body.to_lowercase();
    lower.contains("log")
        || lower.contains("warn")
        || lower.contains("stderr")
        || lower.contains("console.error")
        || lower.contains("print(")
        || lower.contains("failed.append")
        || lower.contains("errors.push")
        || lower.contains("capture")
        || lower.contains("record_")
        || lower.contains("on_error")
        || lower.contains("reject(")
}

fn looks_like_cleanup_body(body: &str) -> bool {
    let lower = body.to_lowercase();
    lower.contains("unlink")
        || lower.contains("remove")
        || lower.contains("rmtree")
        || lower.contains("close")
        || lower.contains("cleanup")
        || lower.contains("shutdown")
        || lower.contains("taskkill")
        || lower.contains("kill(")
        || lower.contains("terminate(")
        || lower.contains("dispose")
        || lower.contains("telemetry")
}

fn is_best_effort_cleanup_or_probe_name(name: &str) -> bool {
    let trimmed = name.trim_start_matches('_');
    let lower = trimmed.to_lowercase();
    let is_camel_predicate = (trimmed.starts_with("is")
        && trimmed
            .as_bytes()
            .get(2)
            .is_some_and(u8::is_ascii_uppercase))
        || (trimmed.starts_with("has")
            && trimmed
                .as_bytes()
                .get(3)
                .is_some_and(u8::is_ascii_uppercase))
        || (trimmed.starts_with("can")
            && trimmed
                .as_bytes()
                .get(3)
                .is_some_and(u8::is_ascii_uppercase))
        || (trimmed.starts_with("try")
            && trimmed
                .as_bytes()
                .get(3)
                .is_some_and(u8::is_ascii_uppercase));
    if is_camel_predicate {
        return true;
    }
    [
        "try_",
        "maybe_",
        "optional_",
        "safe_",
        "is_",
        "has_",
        "can_",
        "exists",
        "cleanup",
        "clean_",
        "close",
        "dispose",
        "shutdown",
        "stop",
        "drop_",
        "unlink",
        "remove_",
        "telemetry",
        "flush",
        "probe",
        "check_",
        "matches_",
        "match_",
    ]
    .iter()
    .any(|kw| {
        lower.starts_with(kw)
            || lower.contains("cleanup")
            || lower.contains("shutdown")
            || lower.contains("rollback")
            || lower.contains("writelog")
            || lower.contains("logger")
    })
}

fn is_inline_rust_test_method(file: &FileRecord, method: &MethodRecord) -> bool {
    if method.language != "rust" {
        return false;
    }
    let lines: Vec<&str> = file.source.lines().collect();
    let start_idx = method.start_line.saturating_sub(1);
    for line in &lines[start_idx.saturating_sub(4)..start_idx] {
        let t = line.trim();
        if t.contains("#[test]") || t.contains("::test]") {
            return true;
        }
    }
    for line in &lines[..start_idx] {
        if line.trim().starts_with("#[cfg(test)]") {
            return true;
        }
    }
    false
}

fn is_generic_method_name(name: &str) -> bool {
    matches!(
        name,
        "read"
            | "write"
            | "get"
            | "set"
            | "run"
            | "open"
            | "close"
            | "send"
            | "load"
            | "save"
            | "call"
            | "handle"
            | "clear"
            | "push"
            | "pop"
            | "insert"
            | "remove"
            | "delete"
            | "update"
            | "reset"
            | "init"
            | "flush"
            | "sync"
            | "apply"
            | "check"
            | "start"
            | "stop"
            | "finish"
            | "build"
            | "create"
    )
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

fn contains_standalone_call(code_only: &str, fn_name: &str) -> bool {
    let needle = format!("{fn_name}(");
    let bytes = code_only.as_bytes();
    let mut pos = 0;
    while let Some(found) = code_only[pos..].find(&needle) {
        let abs = pos + found;
        let prev_ok = abs == 0 || (!is_ident_byte(bytes[abs - 1]) && bytes[abs - 1] != b'.');
        if prev_ok {
            return true;
        }
        pos = abs + needle.len();
    }
    false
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
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 1).min(bytes.len());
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
    use crate::types::Reference;

    fn add_ref(file: &mut FileRecord, method_name: &str, ref_file: &str, line: usize) {
        let m = file
            .methods
            .iter_mut()
            .find(|m| m.name == method_name)
            .expect("method exists");
        m.references.push(Reference {
            file_path: ref_file.to_string(),
            line,
            snippet: String::new(),
        });
        m.real_ref_count = m.references.len();
    }

    #[test]
    fn detects_constant_switched_mode_flag_and_skips_runtime_toggle() {
        let worker_src = r#"
from pathlib import Path

def export_report(data: str, *, persist_to_disk: bool = False) -> str:
    if persist_to_disk:
        Path("out.txt").write_text(data)
    return data.strip()
"#;
        let caller_a = "def job_a(d):\n    return export_report(d, persist_to_disk=True)\n";
        let caller_b = "def job_b(d):\n    return export_report(d)\n";
        let mut f_w = parse_source_checked("pkg/report.py", worker_src.as_bytes()).unwrap();
        let f_a = parse_source_checked("pkg/a.py", caller_a.as_bytes()).unwrap();
        let f_b = parse_source_checked("pkg/b.py", caller_b.as_bytes()).unwrap();
        add_ref(&mut f_w, "export_report", "pkg/a.py", 2);
        add_ref(&mut f_w, "export_report", "pkg/b.py", 2);

        let files = vec![f_w.clone(), f_a.clone(), f_b];
        let by_lower: HashMap<String, usize> = files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let idx = build_complexity_index(&files, &by_lower, &HashSet::new());
        assert_eq!(idx.mode_flags.len(), 1);
        assert_eq!(idx.mode_flags[0].param_name, "persist_to_disk");
        assert_eq!(idx.mode_flags[0].true_callers, 1);
        assert_eq!(idx.mode_flags[0].false_callers, 1);

        // If any caller passes a runtime variable, it must NOT fire.
        let caller_dyn =
            "def job_c(d, cfg):\n    return export_report(d, persist_to_disk=cfg.save)\n";
        let f_c = parse_source_checked("pkg/c.py", caller_dyn.as_bytes()).unwrap();
        let mut f_w2 = f_w;
        add_ref(&mut f_w2, "export_report", "pkg/c.py", 2);
        let files2 = vec![f_w2, f_a, f_c];
        let by_lower2: HashMap<String, usize> = files2
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let idx2 = build_complexity_index(&files2, &by_lower2, &HashSet::new());
        assert!(idx2.mode_flags.is_empty());
    }

    #[test]
    fn detects_hidden_fs_write_leak_in_parser_and_skips_http_getter() {
        let src = r#"
import urllib.request
from pathlib import Path

def parse_settings(raw: str) -> dict:
    Path("cache.json").write_text(raw)
    return {"raw": raw}

def get_remote_status(url: str) -> bytes:
    with urllib.request.urlopen(url) as resp:
        return resp.read()
"#;
        let files = vec![parse_source_checked("pkg/settings.py", src.as_bytes()).unwrap()];
        let by_lower: HashMap<String, usize> = files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let idx = build_complexity_index(&files, &by_lower, &HashSet::new());
        assert_eq!(idx.hidden_effects.len(), 1);
        assert_eq!(idx.hidden_effects[0].method.method_name, "parse_settings");
        assert_eq!(idx.hidden_effects[0].leaked_effects, vec!["fs_write"]);
    }

    #[test]
    fn detects_silent_mutation_swallow_and_skips_best_effort_cleanup() {
        let src = r#"
from pathlib import Path

def save_checkpoint(path: Path, payload: str) -> None:
    try:
        path.write_text(payload)
    except Exception:
        pass

def cleanup_temp(path: Path) -> None:
    try:
        path.unlink()
    except Exception:
        pass
"#;
        let files = vec![parse_source_checked("pkg/store.py", src.as_bytes()).unwrap()];
        let by_lower: HashMap<String, usize> = files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let idx = build_complexity_index(&files, &by_lower, &HashSet::new());
        assert_eq!(idx.swallowed_soup.len(), 1);
        assert_eq!(idx.swallowed_soup[0].method.method_name, "save_checkpoint");
    }

    #[test]
    #[ignore = "set SNIFF_COMPLEXITY_AUDIT_REPO to audit real repositories at $0 LLM cost"]
    fn live_repository_audits_complexity_and_mixed_concerns() {
        let repo = std::env::var("SNIFF_COMPLEXITY_AUDIT_REPO")
            .expect("set SNIFF_COMPLEXITY_AUDIT_REPO to a local repository path");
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
        let idx = build_complexity_index(&parsed, &by_lower, &HashSet::new());
        println!("=== COMPLEXITY AUDIT: {repo} ({} files) ===", parsed.len());
        println!("Constant mode flags ({}):", idx.mode_flags.len());
        for f in &idx.mode_flags {
            println!(
                "  {}:{}::{} param={} (T={}, F={}) {}",
                short_path_tail(&f.method.file_path),
                f.method.start_line,
                f.method.method_name,
                f.param_name,
                f.true_callers,
                f.false_callers,
                f.branch_summary
            );
        }
        println!("Hidden side-effect leaks ({}):", idx.hidden_effects.len());
        for f in &idx.hidden_effects {
            println!(
                "  {}:{}::{} role={} effects={:?} origin={}",
                short_path_tail(&f.method.file_path),
                f.method.start_line,
                f.method.method_name,
                f.contract_role,
                f.leaked_effects,
                f.effect_origin
            );
        }
        println!("Swallowed-error soup ({}):", idx.swallowed_soup.len());
        for f in &idx.swallowed_soup {
            println!(
                "  {}:{}::{} [{}] {} caller={:?}",
                short_path_tail(&f.method.file_path),
                f.method.start_line,
                f.method.method_name,
                f.kind,
                f.detail,
                f.related_caller.as_ref().map(|c| format!(
                    "{}:{}::{}",
                    short_path_tail(&c.file_path),
                    c.start_line,
                    c.method_name
                ))
            );
        }
    }
}
