use super::{
    DossierRepositoryIndex, contains_identifier, has_external_visibility,
    is_inline_anonymous_callback, is_language_protocol_method, is_protocol_stub_method,
    is_test_path,
};
use crate::roles::{
    FileRole, classify_file_role, is_compatibility_shim_record, is_protocol_surface_module,
};
use crate::symbol_graph::SymbolGraph;
use crate::types::{FileRecord, MethodRecord, SymbolKind};
use std::collections::{HashMap, HashSet};

pub(super) type ChainMethodKey = (String, String, usize);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ChainFinding {
    MultiHopForwardingChain {
        hop_count: usize,
        chain_labels: Vec<String>,
        has_exported_hop: bool,
    },
    InternalPassThroughWrapper {
        target_label: String,
        caller_count: usize,
    },
    SingleImplAbstraction {
        abstraction_kind: &'static str,
        abstraction_name: String,
        abstraction_location: String,
        owner_name: String,
        abstraction_is_exported: bool,
    },
}

impl ChainFinding {
    pub(super) fn render(&self) -> String {
        match self {
            Self::MultiHopForwardingChain {
                hop_count,
                chain_labels,
                has_exported_hop,
            } => {
                let boundary_note = if *has_exported_hop {
                    " (at least one hop is module-exported; verify whether it is a public/DI boundary)"
                } else {
                    ""
                };
                format!(
                    "call-chain collapse observation: multi-hop thin forwarding chain ({hop_count} hops): {}; intermediate hop(s) add no branching, error handling, or literal preset arguments{boundary_note}",
                    chain_labels.join(" -> ")
                )
            }
            Self::InternalPassThroughWrapper {
                target_label,
                caller_count,
            } => format!(
                "call-chain collapse observation: internal 1-hop pass-through wrapper forwarding directly to `{target_label}` with no branching, error handling, or preset arguments (called {caller_count} time(s); weigh whether it serves a real contract or needless indirection)"
            ),
            Self::SingleImplAbstraction {
                abstraction_kind,
                abstraction_name,
                abstraction_location,
                owner_name,
                abstraction_is_exported,
            } => {
                let export_note = if *abstraction_is_exported {
                    " (note: the abstraction is exported; verify whether external/plugin implementations exist)"
                } else {
                    ""
                };
                format!(
                    "abstraction payoff observation: owner `{owner_name}` implements repository {abstraction_kind} `{abstraction_name}` (`{abstraction_location}`), which has only 1 production implementation and 0 test mock/fake implementations in the scanned repository{export_note}"
                )
            }
        }
    }
}

struct ChainNode<'a> {
    file: &'a FileRecord,
    method: &'a MethodRecord,
    lower_path: String,
    is_test: bool,
    label: String,
    is_exported: bool,
    in_private_js_ts: bool,
}

#[derive(Debug, Clone)]
struct AbstractionDecl {
    kind: &'static str,
    name: String,
    location: String,
    is_exported: bool,
    method_names: HashSet<String>,
}

pub(super) fn build_chain_and_abstraction_index(
    graph: &SymbolGraph,
    file_records: &[FileRecord],
    files_by_lower_path: &HashMap<String, usize>,
    test_runner_methods: &HashSet<(String, usize)>,
    private_js_ts_package_files: &HashSet<String>,
) -> HashMap<ChainMethodKey, Vec<ChainFinding>> {
    let mut findings = HashMap::<ChainMethodKey, Vec<ChainFinding>>::new();
    build_forwarding_chain_findings(
        file_records,
        files_by_lower_path,
        test_runner_methods,
        private_js_ts_package_files,
        &mut findings,
    );
    build_single_impl_abstraction_findings(graph, file_records, test_runner_methods, &mut findings);
    findings
}

fn build_forwarding_chain_findings(
    file_records: &[FileRecord],
    files_by_lower_path: &HashMap<String, usize>,
    test_runner_methods: &HashSet<(String, usize)>,
    private_js_ts_package_files: &HashSet<String>,
    findings: &mut HashMap<ChainMethodKey, Vec<ChainFinding>>,
) {
    let mut nodes = Vec::<ChainNode<'_>>::new();
    let mut methods_in_file = vec![Vec::<(usize, usize, usize)>::new(); file_records.len()];

    for (file_index, file) in file_records.iter().enumerate() {
        let lower_path = file.file_path.to_lowercase();
        let file_is_test = is_test_path(&lower_path);
        let in_private_js_ts = matches!(file.language.as_str(), "javascript" | "typescript")
            && private_js_ts_package_files.contains(&lower_path);
        for method in &file.methods {
            let node_id = nodes.len();
            let is_test = file_is_test
                || test_runner_methods.contains(&(lower_path.clone(), method.start_line));
            let label = format!("{}:{}::{}", file.file_path, method.start_line, method.name);
            nodes.push(ChainNode {
                file,
                method,
                lower_path: lower_path.clone(),
                is_test,
                label,
                is_exported: has_external_visibility(method),
                in_private_js_ts,
            });
            methods_in_file[file_index].push((node_id, method.start_line, method.end_line));
        }
    }

    let node_count = nodes.len();
    if node_count == 0 {
        return;
    }

    // Build forward (caller -> callees) and reverse (callee -> callers) call graph.
    let mut forward = vec![Vec::<usize>::new(); node_count];
    let mut reverse = vec![Vec::<usize>::new(); node_count];
    for callee_id in 0..node_count {
        let mut seen = HashSet::new();
        for reference in &nodes[callee_id].method.references {
            let ref_lower = reference.file_path.to_lowercase();
            let Some(&caller_file_idx) = files_by_lower_path.get(&ref_lower) else {
                continue;
            };
            let enclosing = methods_in_file[caller_file_idx]
                .iter()
                .filter(|&&(cand_id, start, end)| {
                    cand_id != callee_id && start <= reference.line && reference.line <= end
                })
                .min_by_key(|&&(_, start, end)| end.saturating_sub(start))
                .map(|&(cand_id, _, _)| cand_id);
            if let Some(caller_id) = enclosing
                && seen.insert(caller_id)
            {
                forward[caller_id].push(callee_id);
                reverse[callee_id].push(caller_id);
            }
        }
    }

    // Identify pure thin forwarding nodes (u -> single resolved target v).
    let mut forward_target: Vec<Option<usize>> = vec![None; node_count];
    for (node_id, node) in nodes.iter().enumerate() {
        if node.is_test || forward[node_id].len() != 1 {
            continue;
        }
        let target_id = forward[node_id][0];
        if target_id == node_id || nodes[target_id].is_test {
            continue;
        }
        if is_thin_pure_forwarder(node.file, node.method, &nodes[target_id].method.name) {
            forward_target[node_id] = Some(target_id);
        }
    }

    // Emit multi-hop forwarding chains (depth >= 2) and low-fan-in internal pass-through wrappers.
    for (node_id, node) in nodes.iter().enumerate() {
        if node.is_test {
            continue;
        }
        let Some(next_id) = forward_target[node_id] else {
            continue;
        };

        // Walk downstream as far as pure forwarding continues.
        let mut chain = vec![node_id, next_id];
        let mut visited = HashSet::from([node_id, next_id]);
        let mut cursor = next_id;
        while chain.len() < 8 {
            if let Some(further) = forward_target[cursor] {
                if !visited.insert(further) {
                    break;
                }
                chain.push(further);
                cursor = further;
            } else {
                break;
            }
        }

        // Also check whether an upstream pure forwarder feeds into `node_id` (making `node_id` a middle hop).
        let upstream_forwarder = reverse[node_id]
            .iter()
            .copied()
            .find(|&caller| forward_target[caller] == Some(node_id) && !visited.contains(&caller));

        let full_chain = if let Some(up) = upstream_forwarder {
            let mut full = vec![up];
            full.extend(chain.iter().copied());
            full
        } else {
            chain
        };

        let hop_count = full_chain.len().saturating_sub(1);
        let key = (
            node.lower_path.clone(),
            node.method.name.clone(),
            node.method.start_line,
        );

        if hop_count >= 2 {
            let has_exported_hop = full_chain
                .iter()
                .take(hop_count)
                .any(|&id| nodes[id].is_exported && !nodes[id].in_private_js_ts);
            let chain_labels = full_chain
                .iter()
                .map(|&id| nodes[id].label.clone())
                .collect::<Vec<_>>();
            findings
                .entry(key)
                .or_default()
                .push(ChainFinding::MultiHopForwardingChain {
                    hop_count,
                    chain_labels,
                    has_exported_hop,
                });
        } else if is_internal_pass_through_candidate(node) {
            findings
                .entry(key)
                .or_default()
                .push(ChainFinding::InternalPassThroughWrapper {
                    target_label: nodes[next_id].label.clone(),
                    caller_count: node.method.real_ref_count,
                });
        }
    }
}

fn is_internal_pass_through_candidate(node: &ChainNode<'_>) -> bool {
    let role = classify_file_role(&node.file.file_path);
    if matches!(
        role,
        FileRole::Entrypoint
            | FileRole::Script
            | FileRole::Example
            | FileRole::Fixture
            | FileRole::Test
    ) || is_compatibility_shim_record(node.file)
        || is_protocol_surface_module(node.file)
    {
        return false;
    }
    let externally_exported = node.is_exported && !node.in_private_js_ts;
    !externally_exported && node.method.real_ref_count <= 2
}

/// Conservatively checks whether a method is a pure thin forwarding wrapper
/// (1-3 executable lines, zero branching/loops/error-handling/mutation,
/// zero hardcoded literal presets, calling a single resolved target).
fn is_thin_pure_forwarder(file: &FileRecord, method: &MethodRecord, target_name: &str) -> bool {
    if is_protocol_stub_method(method)
        || is_language_protocol_method(method)
        || is_inline_anonymous_callback(method)
    {
        return false;
    }
    if is_compatibility_shim_record(file) || is_protocol_surface_module(file) {
        return false;
    }
    let body_lines = extract_executable_body_lines(method);
    if body_lines.is_empty() || body_lines.len() > 3 {
        return false;
    }
    let joined = body_lines.join(" ");
    if !contains_identifier(&joined, target_name) {
        return false;
    }
    // Reject any branching, loops, try/catch, error raising, or boolean/ternary composition.
    const DISALLOWED_KEYWORDS: &[&str] = &[
        "if", "else", "elif", "for", "while", "loop", "match", "switch", "case", "try", "catch",
        "except", "finally", "throw", "raise", "assert", "defer", "select", "with", "and", "or",
        "not",
    ];
    for keyword in DISALLOWED_KEYWORDS {
        if contains_identifier(&joined, keyword) {
            return false;
        }
    }
    if joined.contains("&&")
        || joined.contains("||")
        || joined.contains("??")
        || joined.contains('|')
        || joined.contains("=>")
        || contains_identifier(&joined, "lambda")
    {
        return false;
    }
    // Reject boolean negation / inversion wrappers (e.g. `!should_retry(x)`).
    if has_unary_negation(&joined) {
        return false;
    }
    // Reject type-narrowing cast boundary wrappers (e.g. `sink(props as unknown as Record<string, unknown>)`).
    if joined.contains(" as unknown")
        || joined.contains(" as any")
        || joined.contains(" as Record<")
    {
        return false;
    }
    // Reject hardcoded string literals or collection literals (preset/partial-application helpers).
    if joined.contains('"')
        || joined.contains('\'')
        || joined.contains('`')
        || joined.contains('{')
        || joined.contains('[')
    {
        return false;
    }
    // Reject hardcoded numeric, boolean, null/None, ALL_CAPS constant, or enum-variant presets
    // (partial application / preset configuration helpers, not pure pass-throughs).
    if contains_standalone_number(&joined) || has_preset_argument(&joined) {
        return false;
    }
    // Reject local variable mutations/assignments outside keyword arguments (`foo(bar=baz)`).
    if has_top_level_assignment(&joined) {
        return false;
    }
    // Require a direct call to `target_name` with at most one outer wrapper call (e.g. `Ok(target(...))`).
    let open_parens = joined.bytes().filter(|&b| b == b'(').count();
    if open_parens == 0 || open_parens > 2 {
        return false;
    }
    // Reject method-chaining transforms after the call (e.g. `target(x).trim()` or `target(x).map(...)`).
    if let Some(close_idx) = joined.rfind(')') {
        let after = joined[close_idx + 1..].trim();
        let after = after.trim_end_matches(';').trim_end_matches('?').trim();
        if !after.is_empty() {
            return false;
        }
    }
    true
}

fn extract_executable_body_lines(method: &MethodRecord) -> Vec<&str> {
    let lines = method.source.lines().collect::<Vec<_>>();
    if lines.is_empty() {
        return Vec::new();
    }
    let mut start = 0usize;
    if method.language == "python" {
        // Skip decorators and multi-line `def ...:` header.
        let mut saw_def = false;
        let mut paren_depth = 0i32;
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if !saw_def {
                if trimmed.starts_with("def ") || trimmed.starts_with("async def ") {
                    saw_def = true;
                } else {
                    continue;
                }
            }
            for ch in trimmed.chars() {
                match ch {
                    '(' | '[' => paren_depth += 1,
                    ')' | ']' => paren_depth -= 1,
                    _ => {}
                }
            }
            if paren_depth <= 0 && trimmed.ends_with(':') {
                start = idx + 1;
                break;
            }
        }
    } else {
        // Brace languages (TS/JS, Rust, Go, Kotlin): skip up to opening `{` or expression `=>` / `=`.
        let mut found = false;
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if let Some(brace_pos) = trimmed.find('{') {
                let tail = trimmed[brace_pos + 1..].trim();
                let tail = tail.trim_end_matches('}').trim();
                if !tail.is_empty() {
                    return vec![tail];
                }
                start = idx + 1;
                found = true;
                break;
            }
            if matches!(method.language.as_str(), "typescript" | "javascript")
                && let Some((_, rhs)) = trimmed.split_once("=>")
            {
                let rhs = rhs.trim().trim_end_matches(';').trim();
                if !rhs.is_empty() && !rhs.starts_with('{') {
                    return vec![rhs];
                }
            }
        }
        if !found {
            return Vec::new();
        }
    }

    let mut body = Vec::new();
    let mut in_python_docstring = false;
    for line in lines.iter().skip(start) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed == "{" || trimmed == "}" || trimmed == "};" {
            continue;
        }
        if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with("/*") {
            continue;
        }
        if method.language == "python" {
            if in_python_docstring {
                if trimmed.contains("\"\"\"") || trimmed.contains("'''") {
                    in_python_docstring = false;
                }
                continue;
            }
            if (trimmed.starts_with("\"\"\"") || trimmed.starts_with("'''")) && body.is_empty() {
                let delim = if trimmed.starts_with("\"\"\"") {
                    "\"\"\""
                } else {
                    "'''"
                };
                if trimmed.len() == 3 || !trimmed[3..].contains(delim) {
                    in_python_docstring = true;
                }
                continue;
            }
        }
        body.push(trimmed);
    }
    body
}

fn has_unary_negation(text: &str) -> bool {
    let bytes = text.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'!' && bytes.get(i + 1) != Some(&b'=') {
            return true;
        }
    }
    false
}

fn has_preset_argument(text: &str) -> bool {
    let Some(open_idx) = text.find('(') else {
        return false;
    };
    let Some(close_idx) = text.rfind(')') else {
        return false;
    };
    if close_idx <= open_idx + 1 {
        return false;
    }
    let args = &text[open_idx + 1..close_idx];
    const PRESET_LITERALS: &[&str] = &[
        "true",
        "false",
        "True",
        "False",
        "None",
        "null",
        "undefined",
        "Some",
        "Err",
        "Ok",
    ];
    for literal in PRESET_LITERALS {
        if contains_identifier(args, literal) {
            return true;
        }
    }
    // Reject Rust enum-variant or scoped constant presets (e.g. `RuntimeTool::Rustc`, `libc::RLIMIT_AS`).
    if args.contains("::") {
        return true;
    }
    // Reject ALL_CAPS constant presets (e.g. `RLIMIT_AS`, `DEFAULT_TIMEOUT`) of length >= 3.
    let mut start = None;
    for (idx, ch) in args
        .char_indices()
        .chain(std::iter::once((args.len(), ' ')))
    {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            start.get_or_insert(idx);
        } else if let Some(s) = start.take() {
            let tok = &args[s..idx];
            if tok.len() >= 3
                && tok.chars().any(|c| c.is_ascii_uppercase())
                && tok
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
            {
                return true;
            }
        }
    }
    false
}

fn contains_standalone_number(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let prev_ident =
                i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if !prev_ident {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn has_top_level_assignment(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut paren_depth = 0i32;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => paren_depth += 1,
            b')' => paren_depth -= 1,
            b'=' if paren_depth == 0 => {
                let prev = i.checked_sub(1).map(|idx| bytes[idx]);
                let next = bytes.get(i + 1).copied();
                let is_eq_or_arrow = matches!(prev, Some(b'=' | b'!' | b'<' | b'>'))
                    || matches!(next, Some(b'=' | b'>'));
                if !is_eq_or_arrow {
                    return true;
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn build_single_impl_abstraction_findings(
    graph: &SymbolGraph,
    file_records: &[FileRecord],
    test_runner_methods: &HashSet<(String, usize)>,
    findings: &mut HashMap<ChainMethodKey, Vec<ChainFinding>>,
) {
    // 1. Collect nominal repository-defined abstractions (TS interface/abstract class with methods,
    //    Python Protocol/ABC, Rust trait, Kotlin interface/abstract class).
    let mut abstractions = HashMap::<String, AbstractionDecl>::new();
    for file in file_records {
        let lower_path = file.file_path.to_lowercase();
        if is_test_path(&lower_path) {
            continue;
        }
        let role = classify_file_role(&file.file_path);
        if matches!(
            role,
            FileRole::Example | FileRole::Fixture | FileRole::Generated | FileRole::Docs
        ) {
            continue;
        }
        for decl in extract_nominal_abstractions(file) {
            if !decl.method_names.is_empty() {
                abstractions.entry(decl.name.clone()).or_insert(decl);
            }
        }
    }
    if abstractions.is_empty() {
        return;
    }

    // 2. Count concrete production vs test implementors for each abstraction.
    let mut prod_impls = HashMap::<String, HashSet<String>>::new();
    let mut test_impls = HashMap::<String, HashSet<String>>::new();
    // Map (lower_path, owner_type) -> implemented abstraction names for fast lookup.
    let mut owner_abstractions = HashMap::<(String, String), Vec<String>>::new();

    for file in file_records {
        let lower_path = file.file_path.to_lowercase();
        let file_is_test = is_test_path(&lower_path);
        let impl_pairs = collect_concrete_implementors(file, graph, &abstractions);
        for (owner, abst_name, decl_line) in impl_pairs {
            if owner == abst_name {
                continue;
            }
            let owner_is_test = file_is_test
                || test_runner_methods.contains(&(lower_path.clone(), decl_line))
                || is_mock_or_fake_type_name(&owner)
                || is_inside_rust_cfg_test(&file.source, decl_line);
            if owner_is_test {
                test_impls
                    .entry(abst_name.clone())
                    .or_default()
                    .insert(format!("{lower_path}::{owner}"));
            } else {
                prod_impls
                    .entry(abst_name.clone())
                    .or_default()
                    .insert(format!("{lower_path}::{owner}"));
                let list = owner_abstractions
                    .entry((lower_path.clone(), owner))
                    .or_default();
                if !list.contains(&abst_name) {
                    list.push(abst_name);
                }
            }
        }
    }

    // 3. Emit finding on methods belonging to a sole production implementor when 0 test fakes exist.
    for file in file_records {
        let lower_path = file.file_path.to_lowercase();
        if is_test_path(&lower_path) {
            continue;
        }
        let Some(symbols) = graph.files.get(&file.file_path) else {
            continue;
        };
        for method in &file.methods {
            if test_runner_methods.contains(&(lower_path.clone(), method.start_line)) {
                continue;
            }
            let owner = symbols
                .definitions
                .iter()
                .find(|def| {
                    matches!(def.kind, SymbolKind::Method)
                        && def.name == method.name
                        && def.start_line <= method.start_line
                        && method.end_line <= def.end_line
                })
                .and_then(|def| def.owner_type.as_deref());
            let Some(owner) = owner else {
                continue;
            };
            let Some(absts) = owner_abstractions.get(&(lower_path.clone(), owner.to_string()))
            else {
                continue;
            };
            for abst_name in absts {
                let Some(abst) = abstractions.get(abst_name) else {
                    continue;
                };
                if !abst.method_names.contains(&method.name) {
                    continue;
                }
                let prod_count = prod_impls.get(abst_name).map_or(0, HashSet::len);
                let test_count = test_impls.get(abst_name).map_or(0, HashSet::len);
                if prod_count == 1 && test_count == 0 {
                    let key = (lower_path.clone(), method.name.clone(), method.start_line);
                    findings
                        .entry(key)
                        .or_default()
                        .push(ChainFinding::SingleImplAbstraction {
                            abstraction_kind: abst.kind,
                            abstraction_name: abst.name.clone(),
                            abstraction_location: abst.location.clone(),
                            owner_name: owner.to_string(),
                            abstraction_is_exported: abst.is_exported,
                        });
                }
            }
        }
    }
}

fn is_mock_or_fake_type_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower.contains("mock")
        || lower.contains("fake")
        || lower.contains("stub")
        || lower.contains("dummy")
        || lower.contains("inmemory")
        || lower.contains("noop")
}

fn is_inside_rust_cfg_test(source: &str, target_line: usize) -> bool {
    let lines = source.lines().collect::<Vec<_>>();
    let limit = target_line.min(lines.len());
    let mut cfg_test_line = None;
    for (idx, line) in lines[..limit].iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("#[cfg(test)]") {
            cfg_test_line = Some(idx);
        }
    }
    let Some(start) = cfg_test_line else {
        return false;
    };
    let mut depth = 0i32;
    let mut opened = false;
    for line in &lines[start..limit] {
        for ch in line.chars() {
            if ch == '{' {
                depth += 1;
                opened = true;
            } else if ch == '}' {
                depth -= 1;
            }
        }
        if opened && depth <= 0 {
            return false;
        }
    }
    opened && depth > 0
}

fn extract_nominal_abstractions(file: &FileRecord) -> Vec<AbstractionDecl> {
    let lines = file.source.lines().collect::<Vec<_>>();
    let mut results = Vec::new();
    match file.language.as_str() {
        "rust" => {
            for (idx, line) in lines.iter().enumerate() {
                let trimmed = line.trim();
                let (is_exported, rest) = if let Some(r) = trimmed.strip_prefix("pub trait ") {
                    (true, r)
                } else if let Some(r) = trimmed.strip_prefix("pub(crate) trait ") {
                    (false, r)
                } else if let Some(r) = trimmed.strip_prefix("pub(super) trait ") {
                    (false, r)
                } else if let Some(r) = trimmed.strip_prefix("trait ") {
                    (false, r)
                } else {
                    continue;
                };
                if is_inside_rust_cfg_test(&file.source, idx + 1) {
                    continue;
                }
                let Some(name) = leading_ident(rest) else {
                    continue;
                };
                let body_methods = collect_brace_block_methods(&lines, idx, "rust");
                results.push(AbstractionDecl {
                    kind: "trait",
                    name: name.to_string(),
                    location: format!("{}:{}", file.file_path, idx + 1),
                    is_exported,
                    method_names: body_methods,
                });
            }
        }
        "typescript" => {
            for (idx, line) in lines.iter().enumerate() {
                let trimmed = line.trim();
                let (is_exported, kind, rest) =
                    if let Some(r) = trimmed.strip_prefix("export interface ") {
                        (true, "interface", r)
                    } else if let Some(r) = trimmed.strip_prefix("interface ") {
                        (false, "interface", r)
                    } else if let Some(r) = trimmed.strip_prefix("export abstract class ") {
                        (true, "abstract class", r)
                    } else if let Some(r) = trimmed.strip_prefix("abstract class ") {
                        (false, "abstract class", r)
                    } else {
                        continue;
                    };
                let Some(name) = leading_ident(rest) else {
                    continue;
                };
                let body_methods = collect_brace_block_methods(&lines, idx, "typescript");
                results.push(AbstractionDecl {
                    kind,
                    name: name.to_string(),
                    location: format!("{}:{}", file.file_path, idx + 1),
                    is_exported,
                    method_names: body_methods,
                });
            }
        }
        "kotlin" => {
            for (idx, line) in lines.iter().enumerate() {
                let trimmed = line.trim();
                let (is_exported, kind, rest) = if let Some(r) = trimmed.strip_prefix("interface ")
                {
                    (true, "interface", r)
                } else if let Some(r) = trimmed.strip_prefix("internal interface ") {
                    (false, "interface", r)
                } else if let Some(r) = trimmed.strip_prefix("private interface ") {
                    (false, "interface", r)
                } else if let Some(r) = trimmed.strip_prefix("abstract class ") {
                    (true, "abstract class", r)
                } else if let Some(r) = trimmed.strip_prefix("internal abstract class ") {
                    (false, "abstract class", r)
                } else {
                    continue;
                };
                let Some(name) = leading_ident(rest) else {
                    continue;
                };
                let body_methods = collect_brace_block_methods(&lines, idx, "kotlin");
                results.push(AbstractionDecl {
                    kind,
                    name: name.to_string(),
                    location: format!("{}:{}", file.file_path, idx + 1),
                    is_exported,
                    method_names: body_methods,
                });
            }
        }
        "python" => {
            for (idx, line) in lines.iter().enumerate() {
                let trimmed = line.trim();
                let Some(rest) = trimmed.strip_prefix("class ") else {
                    continue;
                };
                let Some(name) = leading_ident(rest) else {
                    continue;
                };
                let Some(open) = rest.find('(') else {
                    continue;
                };
                let Some(close) = rest[open + 1..].find(')') else {
                    continue;
                };
                let bases = &rest[open + 1..open + 1 + close];
                let kind = if contains_identifier(bases, "Protocol") {
                    "Protocol"
                } else if contains_identifier(bases, "ABC") {
                    "ABC"
                } else {
                    continue;
                };
                let class_indent = line.len() - line.trim_start_matches([' ', '\t']).len();
                let mut method_names = HashSet::new();
                for body_line in lines.iter().skip(idx + 1) {
                    let btrim = body_line.trim();
                    if btrim.is_empty() || btrim.starts_with('#') {
                        continue;
                    }
                    let indent = body_line.len() - body_line.trim_start_matches([' ', '\t']).len();
                    if indent <= class_indent {
                        break;
                    }
                    let def_rest = btrim
                        .strip_prefix("async def ")
                        .or_else(|| btrim.strip_prefix("def "));
                    if let Some(def_rest) = def_rest
                        && let Some(mname) = leading_ident(def_rest)
                        && !mname.starts_with("__")
                    {
                        method_names.insert(mname.to_string());
                    }
                }
                results.push(AbstractionDecl {
                    kind,
                    name: name.to_string(),
                    location: format!("{}:{}", file.file_path, idx + 1),
                    is_exported: !name.starts_with('_'),
                    method_names,
                });
            }
        }
        _ => {}
    }
    results
}

fn collect_brace_block_methods(
    lines: &[&str],
    start_idx: usize,
    language: &str,
) -> HashSet<String> {
    let mut method_names = HashSet::new();
    let mut depth = 0i32;
    let mut opened = false;
    for line in lines.iter().skip(start_idx) {
        let trimmed = line.trim();
        let depth_before = depth;
        for ch in line.chars() {
            if ch == '{' {
                depth += 1;
                opened = true;
            } else if ch == '}' {
                depth -= 1;
            }
        }
        if opened && depth_before == 1 {
            match language {
                "rust" => {
                    if let Some(pos) = trimmed.find("fn ")
                        && let Some(name) = leading_ident(&trimmed[pos + 3..])
                    {
                        method_names.insert(name.to_string());
                    }
                }
                "kotlin" => {
                    if let Some(pos) = trimmed.find("fun ")
                        && let Some(name) = leading_ident(&trimmed[pos + 4..])
                    {
                        method_names.insert(name.to_string());
                    }
                }
                "typescript" => {
                    // Match `foo(x: T): R;` or `abstract foo(x: T): R;` or `foo: (x: T) => R;`
                    let candidate = trimmed
                        .strip_prefix("abstract ")
                        .or_else(|| trimmed.strip_prefix("readonly "))
                        .unwrap_or(trimmed);
                    if let Some(name) = leading_ident(candidate)
                        && !matches!(name, "constructor" | "readonly" | "get" | "set")
                    {
                        let after = candidate[name.len()..].trim_start();
                        let is_method_sig = after.starts_with('(')
                            || after.starts_with("?:")
                            || after.starts_with('<')
                            || (after.starts_with(':') && after.contains("=>"));
                        if is_method_sig && after.contains('(') {
                            method_names.insert(name.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
        if opened && depth <= 0 {
            break;
        }
    }
    method_names
}

fn collect_concrete_implementors(
    file: &FileRecord,
    graph: &SymbolGraph,
    abstractions: &HashMap<String, AbstractionDecl>,
) -> Vec<(String, String, usize)> {
    let mut pairs = Vec::new();
    // 1. From SymbolGraph TypeRecord.bases (TS, Python, Kotlin).
    if let Some(symbols) = graph.files.get(&file.file_path) {
        for ty in &symbols.types {
            let decl_line = symbols
                .definitions
                .iter()
                .find(|d| d.name == ty.name)
                .map_or(1, |d| d.start_line);
            for base in &ty.bases {
                let leaf = base
                    .split('<')
                    .next()
                    .unwrap_or(base)
                    .rsplit(['.', ':'])
                    .next()
                    .unwrap_or(base)
                    .trim();
                if abstractions.contains_key(leaf) {
                    pairs.push((ty.name.clone(), leaf.to_string(), decl_line));
                }
            }
        }
    }
    // 2. Rust `impl Trait for Type` blocks.
    if file.language == "rust" {
        for (idx, line) in file.source.lines().enumerate() {
            let trimmed = line.trim();
            if !(trimmed.starts_with("impl ") || trimmed.starts_with("impl<")) {
                continue;
            }
            let Some((lhs, rhs)) = trimmed.split_once(" for ") else {
                continue;
            };
            let trait_part = strip_rust_impl_prefix(lhs);
            let trait_leaf = trait_part
                .split('<')
                .next()
                .unwrap_or(trait_part)
                .rsplit("::")
                .next()
                .unwrap_or(trait_part)
                .trim();
            let owner_part = rhs.trim();
            let owner_leaf = owner_part
                .split(['<', '{', ' ', '\t'])
                .next()
                .unwrap_or(owner_part)
                .rsplit("::")
                .next()
                .unwrap_or(owner_part)
                .trim();
            if !trait_leaf.is_empty()
                && !owner_leaf.is_empty()
                && abstractions.contains_key(trait_leaf)
            {
                pairs.push((owner_leaf.to_string(), trait_leaf.to_string(), idx + 1));
            }
        }
    }
    pairs
}

fn strip_rust_impl_prefix(lhs: &str) -> &str {
    let rest = lhs.trim().strip_prefix("impl").unwrap_or(lhs).trim_start();
    if let Some(after_lt) = rest.strip_prefix('<') {
        let mut depth = 1i32;
        for (idx, ch) in after_lt.char_indices() {
            match ch {
                '<' => depth += 1,
                '>' => {
                    depth -= 1;
                    if depth == 0 {
                        return after_lt[idx + 1..].trim();
                    }
                }
                _ => {}
            }
        }
    }
    rest.trim()
}

fn leading_ident(text: &str) -> Option<&str> {
    let text = text.trim_start();
    let end = text
        .char_indices()
        .find(|&(idx, ch)| {
            if idx == 0 {
                !(ch.is_ascii_alphabetic() || ch == '_')
            } else {
                !(ch.is_ascii_alphanumeric() || ch == '_')
            }
        })
        .map(|(idx, _)| idx)
        .unwrap_or(text.len());
    (end > 0).then(|| &text[..end])
}

pub(super) fn lookup_chain_findings<'a>(
    index: &'a DossierRepositoryIndex<'_>,
    file: &FileRecord,
    method: &MethodRecord,
) -> Option<&'a [ChainFinding]> {
    index
        .chains_by_method
        .get(&(
            file.file_path.to_lowercase(),
            method.name.clone(),
            method.start_line,
        ))
        .map(Vec::as_slice)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{LocalFileSymbols, Reference, SymbolDefinition, TypeRecord};

    fn py_method(
        file_path: &str,
        name: &str,
        start_line: usize,
        end_line: usize,
        source: &str,
        is_exported: bool,
        references: Vec<Reference>,
    ) -> MethodRecord {
        MethodRecord {
            name: name.to_string(),
            file_path: file_path.to_string(),
            source: source.to_string(),
            loc: end_line - start_line + 1,
            param_count: 1,
            start_line,
            end_line,
            is_exported,
            language: "python".to_string(),
            nesting_depth: 0,
            real_ref_count: references.len(),
            references,
        }
    }

    #[test]
    fn detects_multi_hop_forwarding_chain_and_ignores_literal_preset_wrapper() {
        let src = "def _hop_a(x):\n    return _hop_b(x)\n\ndef _hop_b(x):\n    return _leaf(x)\n\ndef _leaf(x):\n    return x + 1\n\ndef _preset(x):\n    return _leaf(42)\n";
        let files = vec![FileRecord {
            file_path: "src/app/service.py".to_string(),
            source: src.to_string(),
            language: "python".to_string(),
            methods: vec![
                py_method(
                    "src/app/service.py",
                    "_hop_a",
                    1,
                    2,
                    "def _hop_a(x):\n    return _hop_b(x)",
                    false,
                    vec![],
                ),
                py_method(
                    "src/app/service.py",
                    "_hop_b",
                    4,
                    5,
                    "def _hop_b(x):\n    return _leaf(x)",
                    false,
                    vec![Reference {
                        file_path: "src/app/service.py".to_string(),
                        line: 2,
                        snippet: "return _hop_b(x)".to_string(),
                    }],
                ),
                py_method(
                    "src/app/service.py",
                    "_leaf",
                    7,
                    8,
                    "def _leaf(x):\n    return x + 1",
                    false,
                    vec![
                        Reference {
                            file_path: "src/app/service.py".to_string(),
                            line: 5,
                            snippet: "return _leaf(x)".to_string(),
                        },
                        Reference {
                            file_path: "src/app/service.py".to_string(),
                            line: 11,
                            snippet: "return _leaf(42)".to_string(),
                        },
                    ],
                ),
                py_method(
                    "src/app/service.py",
                    "_preset",
                    10,
                    11,
                    "def _preset(x):\n    return _leaf(42)",
                    false,
                    vec![],
                ),
            ],
        }];
        let mut by_path = HashMap::new();
        by_path.insert("src/app/service.py".to_string(), 0);
        let graph = SymbolGraph::new(".");

        let findings = build_chain_and_abstraction_index(
            &graph,
            &files,
            &by_path,
            &HashSet::new(),
            &HashSet::new(),
        );

        let hop_a = findings.get(&("src/app/service.py".to_string(), "_hop_a".to_string(), 1));
        assert!(
            hop_a.is_some_and(|list| list.iter().any(|item| matches!(
                item,
                ChainFinding::MultiHopForwardingChain { hop_count: 2, .. }
            ))),
            "expected 2-hop forwarding chain on _hop_a, got {hop_a:?}"
        );
        assert!(
            !findings.contains_key(&("src/app/service.py".to_string(), "_preset".to_string(), 10)),
            "preset helper supplying literal 42 must not be flagged as pure pass-through"
        );
    }

    #[test]
    fn ignores_negated_predicates_boolean_presets_and_closures() {
        let rust_src = "fn is_fatal(code: u16) -> bool {\n    !should_retry(code)\n}\n\nfn push_ref(name: &str) {\n    push_ref_with_kind(name, false);\n}\n\nfn has_any(items: &[u8]) -> bool {\n    items.iter().any(|x| *x > 0)\n}\n";
        let file = FileRecord {
            file_path: "src/lib.rs".to_string(),
            source: rust_src.to_string(),
            language: "rust".to_string(),
            methods: vec![],
        };
        let fatal = MethodRecord {
            name: "is_fatal".to_string(),
            file_path: "src/lib.rs".to_string(),
            source: "fn is_fatal(code: u16) -> bool {\n    !should_retry(code)\n}".to_string(),
            loc: 3,
            param_count: 1,
            start_line: 1,
            end_line: 3,
            is_exported: false,
            language: "rust".to_string(),
            nesting_depth: 0,
            references: vec![],
            real_ref_count: 1,
        };
        let preset_bool = MethodRecord {
            name: "push_ref".to_string(),
            file_path: "src/lib.rs".to_string(),
            source: "fn push_ref(name: &str) {\n    push_ref_with_kind(name, false);\n}"
                .to_string(),
            loc: 3,
            param_count: 1,
            start_line: 5,
            end_line: 7,
            is_exported: false,
            language: "rust".to_string(),
            nesting_depth: 0,
            references: vec![],
            real_ref_count: 1,
        };
        let closure = MethodRecord {
            name: "has_any".to_string(),
            file_path: "src/lib.rs".to_string(),
            source: "fn has_any(items: &[u8]) -> bool {\n    items.iter().any(|x| *x > 0)\n}"
                .to_string(),
            loc: 3,
            param_count: 1,
            start_line: 9,
            end_line: 11,
            is_exported: false,
            language: "rust".to_string(),
            nesting_depth: 0,
            references: vec![],
            real_ref_count: 1,
        };

        assert!(!is_thin_pure_forwarder(&file, &fatal, "should_retry"));
        assert!(!is_thin_pure_forwarder(
            &file,
            &preset_bool,
            "push_ref_with_kind"
        ));
        assert!(!is_thin_pure_forwarder(&file, &closure, "any"));
    }

    #[test]
    fn flags_single_impl_abstraction_only_when_no_test_fake_exists() {
        let proto_src = "from typing import Protocol\nclass Store(Protocol):\n    def save(self, x):\n        ...\n\nclass RealStore(Store):\n    def save(self, x):\n        return x\n";
        let mut graph = SymbolGraph::new(".");
        graph.files.insert(
            "src/app/store.py".to_string(),
            LocalFileSymbols {
                file_path: "src/app/store.py".to_string(),
                definitions: vec![SymbolDefinition {
                    id: 1,
                    name: "save".to_string(),
                    kind: SymbolKind::Method,
                    start_line: 7,
                    end_line: 8,
                    is_exported: true,
                    owner_type: Some("RealStore".to_string()),
                    receiver_type: None,
                    value_type: None,
                }],
                imports: vec![],
                exports: vec![],
                modules: vec![],
                types: vec![TypeRecord {
                    name: "RealStore".to_string(),
                    bases: vec!["Store".to_string()],
                    constructor_is_private: false,
                }],
                references: vec![],
            },
        );
        let prod_file = FileRecord {
            file_path: "src/app/store.py".to_string(),
            source: proto_src.to_string(),
            language: "python".to_string(),
            methods: vec![py_method(
                "src/app/store.py",
                "save",
                7,
                8,
                "    def save(self, x):\n        return x",
                true,
                vec![],
            )],
        };
        let mut by_path = HashMap::new();
        by_path.insert("src/app/store.py".to_string(), 0);

        let no_fake = build_chain_and_abstraction_index(
            &graph,
            std::slice::from_ref(&prod_file),
            &by_path,
            &HashSet::new(),
            &HashSet::new(),
        );
        assert!(
            no_fake
                .get(&("src/app/store.py".to_string(), "save".to_string(), 7))
                .is_some_and(|list| list.iter().any(|f| matches!(
                    f,
                    ChainFinding::SingleImplAbstraction {
                        abstraction_kind: "Protocol",
                        abstraction_name,
                        ..
                    } if abstraction_name == "Store"
                ))),
            "expected single-impl Protocol observation when 0 test fakes exist, got {no_fake:?}"
        );

        // Now add a test fake implementing Store: DI seam must be protected (0 findings).
        let test_file = FileRecord {
            file_path: "tests/test_store.py".to_string(),
            source: "class FakeStore(Store):\n    def save(self, x):\n        return x\n"
                .to_string(),
            language: "python".to_string(),
            methods: vec![],
        };
        graph.files.insert(
            "tests/test_store.py".to_string(),
            LocalFileSymbols {
                file_path: "tests/test_store.py".to_string(),
                definitions: vec![],
                imports: vec![],
                exports: vec![],
                modules: vec![],
                types: vec![TypeRecord {
                    name: "FakeStore".to_string(),
                    bases: vec!["Store".to_string()],
                    constructor_is_private: false,
                }],
                references: vec![],
            },
        );
        by_path.insert("tests/test_store.py".to_string(), 1);
        let with_fake = build_chain_and_abstraction_index(
            &graph,
            &[prod_file, test_file],
            &by_path,
            &HashSet::new(),
            &HashSet::new(),
        );
        assert!(
            !with_fake.contains_key(&("src/app/store.py".to_string(), "save".to_string(), 7)),
            "DI seam with a test fake must NOT be flagged as single-impl ceremony"
        );
    }
}
