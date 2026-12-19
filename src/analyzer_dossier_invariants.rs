use super::{DossierRepositoryIndex, contains_identifier, is_test_path};
use crate::roles::{FileRole, classify_file_role};
use crate::types::{FileRecord, MethodRecord};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const MAX_SIBLING_OUTLIER_GROUPS: usize = 6;
const MAX_WRITE_ONLY_FIELDS: usize = 8;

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

#[derive(Debug, Default)]
pub(super) struct InvariantIndex {
    pub(super) sibling_outliers: Vec<SiblingGuardOutlier>,
    pub(super) write_only_states: Vec<WriteOnlyStateFinding>,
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

    InvariantIndex {
        sibling_outliers,
        write_only_states,
        by_method,
    }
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
    }
}
