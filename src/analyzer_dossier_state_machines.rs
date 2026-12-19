use super::{DossierRepositoryIndex, is_test_path};
use crate::roles::{FileRole, classify_file_role};
use crate::symbol_graph::SymbolGraph;
use crate::types::{FileRecord, MethodRecord};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub(super) type StateMachineMethodKey = (String, String, usize);

const MIN_SCATTERED_STATE_VALUES: usize = 3;
const MIN_SCATTERED_WRITE_FILES: usize = 2;
const MIN_SCATTERED_TOUCHING_FILES: usize = 3;
const MIN_FLAG_SOUP_FLAGS: usize = 5;
const MIN_FLAG_SOUP_BRANCHES: usize = 4;
const MIN_FLAG_SOUP_LOC: usize = 15;
const MAX_RENDERED_TRANSITIONS: usize = 6;
const MAX_RENDERED_BYPASSES: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ScatteredStateFieldFinding {
    pub(super) field_name: String,
    pub(super) owner_type: Option<String>,
    pub(super) local_writes: Vec<String>,
    pub(super) local_checks: Vec<String>,
    pub(super) total_files: usize,
    pub(super) writer_count: usize,
    pub(super) reader_count: usize,
    pub(super) all_written_values: Vec<String>,
    pub(super) all_checked_values: Vec<String>,
    pub(super) checked_not_written: Vec<String>,
    pub(super) written_not_checked: Vec<String>,
    pub(super) transitions: Vec<String>,
    pub(super) unguarded_bypass_writes: Vec<String>,
    pub(super) peer_writers: Vec<String>,
    pub(super) peer_readers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum StateMachineFinding {
    ScatteredStateField(Box<ScatteredStateFieldFinding>),
    BooleanFlagSoup {
        flags: Vec<String>,
        branch_count: usize,
    },
}

impl StateMachineFinding {
    pub(super) fn render(&self) -> String {
        match self {
            Self::ScatteredStateField(finding) => {
                let ScatteredStateFieldFinding {
                    field_name,
                    owner_type,
                    local_writes,
                    local_checks,
                    total_files,
                    writer_count,
                    reader_count,
                    all_written_values,
                    all_checked_values,
                    checked_not_written,
                    written_not_checked,
                    transitions,
                    unguarded_bypass_writes,
                    peer_writers,
                    peer_readers,
                } = finding.as_ref();
                let qualified_name = match owner_type {
                    Some(owner) => format!("{owner}.{field_name}"),
                    None => field_name.clone(),
                };
                let mut parts = Vec::new();
                if !local_writes.is_empty() {
                    parts.push(format!("this method writes [{}]", local_writes.join(", ")));
                }
                if !local_checks.is_empty() {
                    parts.push(format!("this method checks [{}]", local_checks.join(", ")));
                }
                let mut detail = format!(
                    "implicit state machine observation: workflow field `{qualified_name}` is scattered across {total_files} production files ({writer_count} writer method(s), {reader_count} branching reader method(s)); {}",
                    parts.join(" and ")
                );
                if !all_written_values.is_empty() {
                    detail.push_str(&format!(
                        "; repo-written values: [{}]",
                        all_written_values.join(", ")
                    ));
                }
                if !all_checked_values.is_empty() {
                    detail.push_str(&format!(
                        "; repo-checked values: [{}]",
                        all_checked_values.join(", ")
                    ));
                }
                if !transitions.is_empty() {
                    detail.push_str(&format!("; transitions: {}", transitions.join("; ")));
                }
                if !unguarded_bypass_writes.is_empty() {
                    detail.push_str(&format!(
                        "; unguarded bypass writes: {}",
                        unguarded_bypass_writes.join("; ")
                    ));
                }
                if !checked_not_written.is_empty() {
                    detail.push_str(&format!(
                        "; checked-only values (not literally assigned in scanned production files — verify external input vs stale state): [{}]",
                        checked_not_written.join(", ")
                    ));
                }
                if !written_not_checked.is_empty() {
                    detail.push_str(&format!(
                        "; written-only values (never branched on in scanned production files): [{}]",
                        written_not_checked.join(", ")
                    ));
                }
                if !peer_writers.is_empty() {
                    detail.push_str(&format!("; peer writers: {}", peer_writers.join(", ")));
                }
                if !peer_readers.is_empty() {
                    detail.push_str(&format!("; peer readers: {}", peer_readers.join(", ")));
                }
                detail
            }
            Self::BooleanFlagSoup {
                flags,
                branch_count,
            } => format!(
                "implicit state machine observation (boolean flag soup): {} distinct boolean state flags ({}) participate across {branch_count} conditional branches in this method (weigh whether an explicit state enum/transition model would eliminate implicit state combinations)",
                flags.len(),
                flags.join(", ")
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum TransitionGuard {
    Unguarded,
    In(BTreeSet<String>),
    NotIn(BTreeSet<String>),
}

impl TransitionGuard {
    fn is_guarded(&self) -> bool {
        !matches!(self, Self::Unguarded)
    }

    fn render(&self, is_init: bool) -> String {
        match self {
            Self::Unguarded if is_init => "[init]".to_string(),
            Self::Unguarded => "[unguarded]".to_string(),
            Self::In(values) => values.iter().cloned().collect::<Vec<_>>().join("|"),
            Self::NotIn(values) => format!(
                "not({})",
                values.iter().cloned().collect::<Vec<_>>().join("|")
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StateTransition {
    from_guard: TransitionGuard,
    to_value: String,
    method_key: StateMachineMethodKey,
    method_label: String,
    is_init: bool,
}

#[derive(Default)]
struct MethodFieldUsage {
    display_name: String,
    receiver_owners: BTreeSet<String>,
    value_types: BTreeSet<String>,
    writes: BTreeSet<String>,
    checks: BTreeSet<String>,
    transitions: Vec<StateTransition>,
}

struct MethodFieldOccurrence {
    lower_path: String,
    method_key: StateMachineMethodKey,
    method_label: String,
    usage: MethodFieldUsage,
}

#[derive(Default)]
struct ClusterStats {
    display_name: String,
    receiver_owners: BTreeSet<String>,
    value_types: BTreeSet<String>,
    write_files: BTreeSet<String>,
    all_files: BTreeSet<String>,
    writer_methods: BTreeMap<StateMachineMethodKey, String>,
    reader_methods: BTreeMap<StateMachineMethodKey, String>,
    written_values: BTreeSet<String>,
    checked_values: BTreeSet<String>,
    transitions: Vec<StateTransition>,
    per_method: HashMap<StateMachineMethodKey, (BTreeSet<String>, BTreeSet<String>)>,
}

pub(super) fn build_state_machine_index(
    graph: Option<&SymbolGraph>,
    file_records: &[FileRecord],
    test_runner_methods: &HashSet<(String, usize)>,
) -> HashMap<StateMachineMethodKey, Vec<StateMachineFinding>> {
    let owner_by_method = build_method_owner_map(graph);
    let mut occurrences_by_field = BTreeMap::<String, Vec<MethodFieldOccurrence>>::new();
    let mut findings = HashMap::<StateMachineMethodKey, Vec<StateMachineFinding>>::new();

    for file in file_records {
        let lower_path = file.file_path.to_lowercase();
        if is_test_path(&lower_path) {
            continue;
        }
        let role = classify_file_role(&file.file_path);
        if matches!(
            role,
            FileRole::Test
                | FileRole::Example
                | FileRole::Fixture
                | FileRole::Docs
                | FileRole::Generated
        ) {
            continue;
        }

        for method in &file.methods {
            if test_runner_methods.contains(&(lower_path.clone(), method.start_line)) {
                continue;
            }
            let key: StateMachineMethodKey =
                (lower_path.clone(), method.name.clone(), method.start_line);
            let label = format!(
                "{}:{}::{}",
                short_path(&file.file_path),
                method.start_line,
                method.name
            );
            let enclosing_owner = owner_by_method
                .get(&(lower_path.clone(), method.start_line))
                .cloned()
                .or_else(|| infer_enclosing_owner_from_file(file, method));

            // 1. Collect workflow state field writes, checks, owner types, and guarded transitions.
            let local_fields =
                extract_method_state_field_usage(method, &key, &label, enclosing_owner.as_deref());
            for (canonical, usage) in local_fields {
                if usage.writes.is_empty() && usage.checks.is_empty() {
                    continue;
                }
                if is_promise_settled_status_only(&canonical, &usage) {
                    continue;
                }
                occurrences_by_field
                    .entry(canonical)
                    .or_default()
                    .push(MethodFieldOccurrence {
                        lower_path: lower_path.clone(),
                        method_key: key.clone(),
                        method_label: label.clone(),
                        usage,
                    });
            }

            // 2. Detect local boolean flag-soup clusters.
            if method.loc >= MIN_FLAG_SOUP_LOC
                && let Some((flags, branch_count)) = detect_boolean_flag_soup(method)
            {
                findings
                    .entry(key)
                    .or_default()
                    .push(StateMachineFinding::BooleanFlagSoup {
                        flags,
                        branch_count,
                    });
            }
        }
    }

    // 3. Partition each field into type- and domain-coherent workflow clusters so unrelated
    //    `status`/`state` fields (e.g. HealthResponse.status vs TriageWorkItem.status) never merge.
    for (canonical_field, occurrences) in occurrences_by_field {
        let clusters = partition_field_clusters(&canonical_field, occurrences);
        for stats in clusters {
            emit_cluster_findings(&stats, &mut findings);
        }
    }

    findings
}

fn build_method_owner_map(graph: Option<&SymbolGraph>) -> HashMap<(String, usize), String> {
    let mut owners = HashMap::new();
    let Some(graph) = graph else {
        return owners;
    };
    for (path, symbols) in &graph.files {
        let lower_path = path.to_lowercase();
        for def in &symbols.definitions {
            if let Some(owner) = def.owner_type.as_deref()
                && let Some(clean_owner) = normalize_domain_type_name(owner)
            {
                owners.insert((lower_path.clone(), def.start_line), clean_owner);
            }
        }
    }
    owners
}

fn infer_enclosing_owner_from_file(file: &FileRecord, method: &MethodRecord) -> Option<String> {
    let lines: Vec<&str> = file.source.lines().collect();
    if method.start_line <= 1 || method.start_line > lines.len() {
        return None;
    }
    let method_indent = leading_indent(lines[method.start_line - 1]);
    if method_indent == 0 && !matches!(file.language.as_str(), "rust" | "go") {
        return None;
    }
    for idx in (0..method.start_line - 1).rev() {
        let raw = lines[idx];
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = leading_indent(raw);
        if indent >= method_indent && method_indent > 0 {
            continue;
        }
        if let Some(owner) = extract_enclosing_type_declaration(trimmed) {
            return Some(owner);
        }
        if indent == 0 && !trimmed.starts_with('@') && !trimmed.starts_with('#') {
            break;
        }
    }
    None
}

fn extract_enclosing_type_declaration(trimmed: &str) -> Option<String> {
    for prefix in [
        "class ",
        "export class ",
        "abstract class ",
        "data class ",
        "sealed class ",
        "struct ",
        "pub struct ",
        "interface ",
        "export interface ",
        "impl ",
    ] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            let candidate = if prefix == "impl " {
                // Handle `impl Trait for Type` vs `impl<T> Type<T>`
                let after_for = rest
                    .split_once(" for ")
                    .map(|(_, right)| right)
                    .unwrap_or(rest);
                if after_for.starts_with('<') {
                    after_for
                        .split_once('>')
                        .map(|(_, right)| right.trim_start())
                        .unwrap_or(after_for)
                } else {
                    after_for
                }
            } else {
                rest
            };
            let ident = leading_ident(candidate);
            if let Some(clean) = normalize_domain_type_name(ident) {
                return Some(clean);
            }
        }
    }
    None
}

fn is_promise_settled_status_only(canonical_field: &str, usage: &MethodFieldUsage) -> bool {
    if canonical_field != "status" || !usage.writes.is_empty() || usage.checks.is_empty() {
        return false;
    }
    let only_settled_tokens = usage
        .checks
        .iter()
        .all(|val| matches!(val.as_str(), "\"fulfilled\"" | "\"rejected\""));
    let non_promise_owner = usage.receiver_owners.iter().any(|owner| {
        !owner.to_lowercase().contains("promise") && !owner.to_lowercase().contains("settled")
    });
    only_settled_tokens && !non_promise_owner
}

fn is_generic_single_word_field(canonical_field: &str) -> bool {
    matches!(
        canonical_field,
        "status"
            | "state"
            | "phase"
            | "stage"
            | "lifecycle"
            | "outcome"
            | "disposition"
            | "verdict"
    )
}

fn partition_field_clusters(
    canonical_field: &str,
    occurrences: Vec<MethodFieldOccurrence>,
) -> Vec<ClusterStats> {
    if occurrences.is_empty() {
        return Vec::new();
    }
    let generic = is_generic_single_word_field(canonical_field);
    let n = occurrences.len();

    // Maintain disjoint-set clusters while tracking each cluster's explicit owners, value types,
    // and union of observed state values.
    let mut parent: Vec<usize> = (0..n).collect();
    let mut cluster_owners: Vec<BTreeSet<String>> = occurrences
        .iter()
        .map(|o| o.usage.receiver_owners.clone())
        .collect();
    let mut cluster_value_types: Vec<BTreeSet<String>> = occurrences
        .iter()
        .map(|o| o.usage.value_types.clone())
        .collect();
    let mut cluster_values: Vec<BTreeSet<String>> = occurrences
        .iter()
        .map(|o| {
            let mut vals = o.usage.writes.clone();
            vals.extend(o.usage.checks.iter().cloned());
            vals
        })
        .collect();

    fn find(parent: &mut [usize], mut x: usize) -> usize {
        while parent[x] != x {
            parent[x] = parent[parent[x]];
            x = parent[x];
        }
        x
    }

    let owners_conflict = |a: &BTreeSet<String>, b: &BTreeSet<String>| -> bool {
        !a.is_empty() && !b.is_empty() && a.is_disjoint(b)
    };

    // Pass 1: Merge occurrences that share an explicit receiver owner or explicit value type.
    for i in 0..n {
        for j in (i + 1)..n {
            let ri = find(&mut parent, i);
            let rj = find(&mut parent, j);
            if ri == rj {
                continue;
            }
            if owners_conflict(&cluster_owners[ri], &cluster_owners[rj])
                || owners_conflict(&cluster_value_types[ri], &cluster_value_types[rj])
            {
                continue;
            }
            let same_owner = !cluster_owners[ri].is_empty()
                && !cluster_owners[ri].is_disjoint(&cluster_owners[rj]);
            let same_val_type = !cluster_value_types[ri].is_empty()
                && !cluster_value_types[ri].is_disjoint(&cluster_value_types[rj]);
            if same_owner || same_val_type {
                parent[rj] = ri;
                let moved_owners = std::mem::take(&mut cluster_owners[rj]);
                let moved_vtypes = std::mem::take(&mut cluster_value_types[rj]);
                let moved_vals = std::mem::take(&mut cluster_values[rj]);
                cluster_owners[ri].extend(moved_owners);
                cluster_value_types[ri].extend(moved_vtypes);
                cluster_values[ri].extend(moved_vals);
            }
        }
    }

    // Pass 2: Merge non-conflicting clusters that share at least one concrete state value
    // (or for compound domain-specific names like `contract_status`, merge any non-conflicting clusters).
    for i in 0..n {
        for j in (i + 1)..n {
            let ri = find(&mut parent, i);
            let rj = find(&mut parent, j);
            if ri == rj {
                continue;
            }
            if owners_conflict(&cluster_owners[ri], &cluster_owners[rj])
                || owners_conflict(&cluster_value_types[ri], &cluster_value_types[rj])
            {
                continue;
            }
            let shares_state_value = !cluster_values[ri].is_disjoint(&cluster_values[rj]);
            if shares_state_value || !generic {
                parent[rj] = ri;
                let moved_owners = std::mem::take(&mut cluster_owners[rj]);
                let moved_vtypes = std::mem::take(&mut cluster_value_types[rj]);
                let moved_vals = std::mem::take(&mut cluster_values[rj]);
                cluster_owners[ri].extend(moved_owners);
                cluster_value_types[ri].extend(moved_vtypes);
                cluster_values[ri].extend(moved_vals);
            }
        }
    }

    let mut grouped = BTreeMap::<usize, ClusterStats>::new();
    for (idx, occ) in occurrences.into_iter().enumerate() {
        let root = find(&mut parent, idx);
        let stats = grouped.entry(root).or_insert_with(|| ClusterStats {
            display_name: occ.usage.display_name.clone(),
            ..ClusterStats::default()
        });
        stats.receiver_owners.extend(occ.usage.receiver_owners);
        stats.value_types.extend(occ.usage.value_types);
        stats.all_files.insert(occ.lower_path.clone());
        if !occ.usage.writes.is_empty() {
            stats.write_files.insert(occ.lower_path.clone());
            stats
                .writer_methods
                .insert(occ.method_key.clone(), occ.method_label.clone());
            stats
                .written_values
                .extend(occ.usage.writes.iter().cloned());
        }
        if !occ.usage.checks.is_empty() {
            stats
                .reader_methods
                .insert(occ.method_key.clone(), occ.method_label.clone());
            stats
                .checked_values
                .extend(occ.usage.checks.iter().cloned());
        }
        stats.transitions.extend(occ.usage.transitions);
        let entry = stats.per_method.entry(occ.method_key).or_default();
        entry.0.extend(occ.usage.writes);
        entry.1.extend(occ.usage.checks);
    }

    grouped.into_values().collect()
}

fn emit_cluster_findings(
    stats: &ClusterStats,
    findings: &mut HashMap<StateMachineMethodKey, Vec<StateMachineFinding>>,
) {
    let mut union_values = stats.written_values.clone();
    union_values.extend(stats.checked_values.iter().cloned());
    if union_values.len() < MIN_SCATTERED_STATE_VALUES
        || stats.write_files.len() < MIN_SCATTERED_WRITE_FILES
        || stats.all_files.len() < MIN_SCATTERED_TOUCHING_FILES
        || stats.reader_methods.is_empty()
    {
        return;
    }
    // Skip overly generic heterogeneous fields (> 18 values usually means unrelated statuses).
    if union_values.len() > 18 {
        return;
    }

    let owner_type = if stats.receiver_owners.len() == 1 {
        stats.receiver_owners.iter().next().cloned()
    } else if stats.value_types.len() == 1 {
        stats.value_types.iter().next().cloned()
    } else {
        None
    };

    let all_written: Vec<String> = stats.written_values.iter().take(10).cloned().collect();
    let all_checked: Vec<String> = stats.checked_values.iter().take(10).cloned().collect();
    let checked_not_written: Vec<String> = if stats.written_values.len() >= 2 {
        stats
            .checked_values
            .difference(&stats.written_values)
            .take(4)
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let written_not_checked: Vec<String> =
        if stats.checked_values.len() >= 2 && stats.written_values.len() >= 3 {
            stats
                .written_values
                .difference(&stats.checked_values)
                .take(4)
                .cloned()
                .collect()
        } else {
            Vec::new()
        };

    let rendered_transitions = render_cluster_transitions(&stats.transitions);
    let unguarded_bypass_writes = detect_unguarded_bypass_writes(&stats.transitions);

    for (method_key, (local_writes, local_checks)) in &stats.per_method {
        let existing_scattered = findings.get(method_key).map_or(0, |list| {
            list.iter()
                .filter(|f| matches!(f, StateMachineFinding::ScatteredStateField(_)))
                .count()
        });
        if existing_scattered >= 2 {
            continue;
        }
        let peer_writers = stats
            .writer_methods
            .iter()
            .filter(|(k, _)| *k != method_key)
            .map(|(_, label)| label.clone())
            .take(4)
            .collect::<Vec<_>>();
        let peer_readers = stats
            .reader_methods
            .iter()
            .filter(|(k, _)| *k != method_key)
            .map(|(_, label)| label.clone())
            .take(4)
            .collect::<Vec<_>>();

        findings.entry(method_key.clone()).or_default().push(
            StateMachineFinding::ScatteredStateField(Box::new(ScatteredStateFieldFinding {
                field_name: stats.display_name.clone(),
                owner_type: owner_type.clone(),
                local_writes: local_writes.iter().take(6).cloned().collect(),
                local_checks: local_checks.iter().take(6).cloned().collect(),
                total_files: stats.all_files.len(),
                writer_count: stats.writer_methods.len(),
                reader_count: stats.reader_methods.len(),
                all_written_values: all_written.clone(),
                all_checked_values: all_checked.clone(),
                checked_not_written: checked_not_written.clone(),
                written_not_checked: written_not_checked.clone(),
                transitions: rendered_transitions.clone(),
                unguarded_bypass_writes: unguarded_bypass_writes.clone(),
                peer_writers,
                peer_readers,
            })),
        );
    }
}

fn render_cluster_transitions(transitions: &[StateTransition]) -> Vec<String> {
    let mut entries = BTreeSet::<(u8, String)>::new();
    for tr in transitions {
        // Prioritize guarded transitions (0), then unguarded non-init mutations (1), then inits (2).
        let rank = if tr.from_guard.is_guarded() {
            0
        } else if !tr.is_init {
            1
        } else {
            2
        };
        let label = format!(
            "{} -> {} ({})",
            tr.from_guard.render(tr.is_init),
            tr.to_value,
            tr.method_label
        );
        entries.insert((rank, label));
    }
    entries
        .into_iter()
        .take(MAX_RENDERED_TRANSITIONS)
        .map(|(_, text)| text)
        .collect()
}

fn detect_unguarded_bypass_writes(transitions: &[StateTransition]) -> Vec<String> {
    let mut by_target = BTreeMap::<String, (BTreeMap<String, String>, BTreeSet<String>)>::new();
    for tr in transitions {
        if tr.is_init {
            continue;
        }
        let entry = by_target.entry(tr.to_value.clone()).or_default();
        if tr.from_guard.is_guarded() {
            entry.0.insert(
                tr.method_label.clone(),
                format!("{} [from {}]", tr.method_label, tr.from_guard.render(false)),
            );
        } else {
            entry.1.insert(tr.method_label.clone());
        }
    }

    let mut bypasses = Vec::new();
    for (target, (guarded_by_method, unguarded_methods)) in by_target {
        if guarded_by_method.is_empty() || unguarded_methods.is_empty() {
            continue;
        }
        // Only flag unguarded writers that aren't themselves guarded for the same target state.
        let pure_unguarded: Vec<String> = unguarded_methods
            .into_iter()
            .filter(|method| !guarded_by_method.contains_key(method))
            .take(3)
            .collect();
        if pure_unguarded.is_empty() {
            continue;
        }
        let guarded_preview: Vec<String> = guarded_by_method.into_values().take(2).collect();
        bypasses.push(format!(
            "{target} is guarded in [{}] but written unguarded in [{}]",
            guarded_preview.join(", "),
            pure_unguarded.join(", ")
        ));
        if bypasses.len() >= MAX_RENDERED_BYPASSES {
            break;
        }
    }
    bypasses
}

#[derive(Default)]
struct ScopeFrame {
    depth: usize,
    branch_guards: BTreeMap<String, Vec<TransitionGuard>>,
    sibling_guards: BTreeMap<String, Vec<TransitionGuard>>,
    active_match_field: Option<String>,
    active_case_guard: Option<TransitionGuard>,
}

fn extract_method_state_field_usage(
    method: &MethodRecord,
    method_key: &StateMachineMethodKey,
    method_label: &str,
    enclosing_owner: Option<&str>,
) -> BTreeMap<String, MethodFieldUsage> {
    let mut usage = BTreeMap::<String, MethodFieldUsage>::new();
    let var_types = extract_method_variable_types(method, enclosing_owner);
    let is_python = method.language == "python";
    let is_init_method = is_initializer_method(method);

    let raw_lines: Vec<&str> = method.source.lines().collect();
    let mut frames: Vec<ScopeFrame> = vec![ScopeFrame {
        depth: 0,
        ..ScopeFrame::default()
    }];
    let mut brace_depth = 0usize;
    let mut pending_branch_guards: Option<BTreeMap<String, Vec<TransitionGuard>>> = None;

    for (line_idx, raw_line) in raw_lines.iter().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with("//")
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
        {
            continue;
        }
        let line = strip_inline_comment(trimmed, &method.language);
        if line.is_empty() {
            continue;
        }

        // Maintain lexical scope stack (indentation for Python, braces for brace languages).
        if is_python {
            let indent = leading_indent(raw_line);
            if let Some(guards) = pending_branch_guards.take()
                && indent > frames.last().map_or(0, |f| f.depth)
            {
                frames.push(ScopeFrame {
                    depth: indent,
                    branch_guards: guards,
                    ..ScopeFrame::default()
                });
            }
            while frames.len() > 1 && indent < frames.last().map_or(0, |f| f.depth) {
                frames.pop();
            }
            if frames.len() > 1
                && indent == frames.last().map_or(0, |f| f.depth)
                && (line.starts_with("elif ") || line.starts_with("else:"))
            {
                frames.pop();
            }
        } else {
            let leading_closes = line.chars().take_while(|&c| c == '}').count();
            if leading_closes > 0 {
                brace_depth = brace_depth.saturating_sub(leading_closes);
                while frames.len() > 1 && frames.last().map_or(0, |f| f.depth) > brace_depth {
                    frames.pop();
                }
            }
            if let Some(guards) = pending_branch_guards.take()
                && brace_depth > frames.last().map_or(0, |f| f.depth)
            {
                frames.push(ScopeFrame {
                    depth: brace_depth,
                    branch_guards: guards,
                    ..ScopeFrame::default()
                });
            }
        }

        // Track `switch (x.status)` / `match x.status` / `when (x.status)` headers.
        if let Some((matched_field, owner_hint)) =
            extract_switch_or_match_field(line, &var_types, enclosing_owner)
        {
            let canonical = canonical_field_key(&matched_field);
            let entry = usage.entry(canonical.clone()).or_default();
            if entry.display_name.is_empty() {
                entry.display_name = matched_field;
            }
            record_owner_hint(entry, owner_hint);
            if let Some(frame) = frames.last_mut() {
                frame.active_match_field = Some(canonical);
                frame.active_case_guard = None;
            }
        } else if let Some(match_field) = frames
            .iter()
            .rev()
            .find_map(|f| f.active_match_field.clone())
        {
            if line == "}" {
                if let Some(frame) = frames.last_mut() {
                    frame.active_match_field = None;
                    frame.active_case_guard = None;
                }
            } else if let Some(vals) = extract_case_or_arm_values(line) {
                let entry = usage.entry(match_field.clone()).or_default();
                let mut guard_set = BTreeSet::new();
                for v in vals {
                    entry.checks.insert(v.clone());
                    guard_set.insert(v);
                }
                if let Some(frame) = frames.last_mut() {
                    frame.active_case_guard = Some(TransitionGuard::In(guard_set));
                }
            }
        }

        // Scan comparisons on this line & extract branch/early-exit guards.
        let line_guards = scan_line_checks_typed(line, &var_types, enclosing_owner, &mut usage);
        if is_conditional_header(line) && !line_guards.is_empty() {
            if is_early_exit_guard_clause(line, &raw_lines, line_idx, is_python) {
                if let Some(frame) = frames.last_mut() {
                    for (field, guard) in line_guards {
                        if let Some(inverted) = invert_guard(&guard) {
                            frame
                                .sibling_guards
                                .entry(field)
                                .or_default()
                                .push(inverted);
                        }
                    }
                }
            } else if (!is_python && line.contains('{')) || (is_python && line.ends_with(':')) {
                let mut map = BTreeMap::<String, Vec<TransitionGuard>>::new();
                for (field, guard) in line_guards {
                    map.entry(field).or_default().push(guard);
                }
                pending_branch_guards = Some(map);
            }
        }

        // Scan writes and associate each write with its effective dominating guard.
        let writes = scan_line_writes_typed(line, &var_types, enclosing_owner);
        for (raw_field, val, owner_hint) in writes {
            let canonical = canonical_field_key(&raw_field);
            let entry = usage.entry(canonical.clone()).or_default();
            if entry.display_name.is_empty() {
                entry.display_name = raw_field;
            }
            record_owner_hint(entry, owner_hint);
            entry.writes.insert(val.clone());

            let from_guard = effective_guard_for_field(&frames, &canonical);
            entry.transitions.push(StateTransition {
                from_guard,
                to_value: val,
                method_key: method_key.clone(),
                method_label: method_label.to_string(),
                is_init: is_init_method,
            });
        }

        // Update brace depth for non-Python languages at end of line.
        if !is_python {
            let (opens, closes) = count_line_braces(line);
            let leading_closes = line.chars().take_while(|&c| c == '}').count();
            let trailing_closes = closes.saturating_sub(leading_closes);
            brace_depth = brace_depth.saturating_add(opens);
            if let Some(guards) = pending_branch_guards.take()
                && brace_depth > frames.last().map_or(0, |f| f.depth)
            {
                frames.push(ScopeFrame {
                    depth: brace_depth,
                    branch_guards: guards,
                    ..ScopeFrame::default()
                });
            }
            if trailing_closes > 0 {
                brace_depth = brace_depth.saturating_sub(trailing_closes);
                while frames.len() > 1 && frames.last().map_or(0, |f| f.depth) > brace_depth {
                    frames.pop();
                }
            }
        }
    }

    usage
}

#[derive(Debug, Clone)]
enum OwnerHint {
    Receiver(String),
    ValueType(String),
}

fn record_owner_hint(entry: &mut MethodFieldUsage, hint: Option<OwnerHint>) {
    match hint {
        Some(OwnerHint::Receiver(owner)) => {
            entry.receiver_owners.insert(owner);
        }
        Some(OwnerHint::ValueType(vtype)) => {
            entry.value_types.insert(vtype);
        }
        None => {}
    }
}

fn effective_guard_for_field(frames: &[ScopeFrame], canonical_field: &str) -> TransitionGuard {
    let mut required_in: Option<BTreeSet<String>> = None;
    let mut excluded_in = BTreeSet::<String>::new();

    for frame in frames {
        if frame.active_match_field.as_deref() == Some(canonical_field)
            && let Some(TransitionGuard::In(vals)) = &frame.active_case_guard
        {
            required_in = Some(match required_in {
                Some(existing) => existing.intersection(vals).cloned().collect(),
                None => vals.clone(),
            });
        }
        for guards in [
            frame.branch_guards.get(canonical_field),
            frame.sibling_guards.get(canonical_field),
        ]
        .into_iter()
        .flatten()
        {
            for guard in guards {
                match guard {
                    TransitionGuard::In(vals) => {
                        required_in = Some(match required_in {
                            Some(existing) => {
                                let inter: BTreeSet<String> =
                                    existing.intersection(vals).cloned().collect();
                                if inter.is_empty() {
                                    vals.clone()
                                } else {
                                    inter
                                }
                            }
                            None => vals.clone(),
                        });
                    }
                    TransitionGuard::NotIn(vals) => {
                        excluded_in.extend(vals.iter().cloned());
                    }
                    TransitionGuard::Unguarded => {}
                }
            }
        }
    }

    if let Some(in_set) = required_in
        && !in_set.is_empty()
    {
        return TransitionGuard::In(in_set);
    }
    if !excluded_in.is_empty() {
        return TransitionGuard::NotIn(excluded_in);
    }
    TransitionGuard::Unguarded
}

fn invert_guard(guard: &TransitionGuard) -> Option<TransitionGuard> {
    match guard {
        TransitionGuard::In(vals) if !vals.is_empty() => Some(TransitionGuard::NotIn(vals.clone())),
        TransitionGuard::NotIn(vals) if !vals.is_empty() => Some(TransitionGuard::In(vals.clone())),
        _ => None,
    }
}

fn is_conditional_header(line: &str) -> bool {
    line.starts_with("if ")
        || line.starts_with("if(")
        || line.starts_with("elif ")
        || line.starts_with("else if ")
        || line.starts_with("else if(")
        || line.starts_with("} else if ")
        || line.starts_with("} else if(")
}

fn is_early_exit_guard_clause(
    line: &str,
    raw_lines: &[&str],
    line_idx: usize,
    is_python: bool,
) -> bool {
    let contains_exit = |text: &str| {
        text.contains("return ")
            || text.ends_with("return")
            || text.ends_with("return;")
            || text.contains("throw ")
            || text.contains("raise ")
            || text.contains("continue;")
            || text.ends_with("continue")
            || text.contains("break;")
            || text.ends_with("break")
            || text.contains("return Err(")
            || text.contains("return None")
            || text.contains("return false")
            || text.contains("return null")
    };

    // Single-line guard clause: `if (x.status !== "pending") return;` or `if x.status != "pending": return`
    if let Some(after_cond) = line.split_once(") ").map(|(_, rest)| rest)
        && !after_cond.trim_start().starts_with('{')
        && contains_exit(after_cond)
    {
        return true;
    }
    if is_python
        && let Some((_, tail)) = line.split_once(':')
        && !tail.trim().is_empty()
        && contains_exit(tail.trim())
    {
        return true;
    }
    if !is_python
        && let Some((_, inside)) = line.split_once('{')
        && inside.contains('}')
        && contains_exit(inside)
    {
        return true;
    }

    // Multi-line early-exit block: look ahead up to 5 non-empty lines inside the block.
    let header_indent = leading_indent(raw_lines[line_idx]);
    let mut saw_exit = false;
    for next_raw in raw_lines.iter().skip(line_idx + 1).take(6) {
        let next_trim = next_raw.trim();
        if next_trim.is_empty() || next_trim.starts_with('#') || next_trim.starts_with("//") {
            continue;
        }
        if is_python {
            let next_indent = leading_indent(next_raw);
            if next_indent <= header_indent {
                if next_trim.starts_with("else") || next_trim.starts_with("elif") {
                    return false;
                }
                break;
            }
            if contains_exit(next_trim) {
                saw_exit = true;
            }
        } else {
            if next_trim.starts_with('}') {
                if next_trim.contains("else") {
                    return false;
                }
                break;
            }
            if contains_exit(next_trim) {
                saw_exit = true;
            }
        }
    }
    saw_exit
}

fn is_initializer_method(method: &MethodRecord) -> bool {
    let lower = method.name.to_lowercase();
    matches!(
        lower.as_str(),
        "__init__" | "constructor" | "new" | "default"
    ) || lower.starts_with("make_initial")
        || lower.starts_with("makeinitial")
        || lower.starts_with("create_initial")
        || lower.starts_with("createinitial")
        || lower.starts_with("build_initial")
        || lower.starts_with("buildinitial")
        || lower.starts_with("init_")
        || lower.starts_with("new_")
}

fn extract_method_variable_types(
    method: &MethodRecord,
    enclosing_owner: Option<&str>,
) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Some(owner) = enclosing_owner {
        map.insert("self".to_string(), owner.to_string());
        map.insert("this".to_string(), owner.to_string());
    }
    // Scan first 15 lines (signature + early local declarations) for `ident: TypeName` and Go `ident *TypeName`.
    for raw_line in method.source.lines().take(20) {
        let line = strip_inline_comment(raw_line.trim(), &method.language);
        if line.is_empty() {
            continue;
        }
        // Pattern A: `ident: TypeName` (TS, Python, Rust, Kotlin)
        let bytes = line.as_bytes();
        let mut offset = 0;
        while let Some(rel) = line[offset..].find(':') {
            let pos = offset + rel;
            let prev = pos.checked_sub(1).map(|i| bytes[i]);
            let next = bytes.get(pos + 1).copied();
            if prev != Some(b':') && next != Some(b':') && next != Some(b'=') {
                let lhs = line[..pos].trim_end();
                let rhs = line[pos + 1..].trim_start();
                let var = trailing_ident(lhs);
                if !var.is_empty()
                    && !matches!(var, "return" | "case" | "default" | "else")
                    && let Some(clean_type) = extract_leading_type_name(rhs)
                {
                    map.entry(var.to_string()).or_insert(clean_type);
                }
            }
            offset = pos + 1;
        }
        // Pattern B: Go receiver/parameter `func (o *Order) Approve(item TriageItem)`
        if method.language == "go" && line.starts_with("func ") {
            for segment in line.split(['(', ')', ',']) {
                let tokens: Vec<&str> = segment.split_whitespace().collect();
                if tokens.len() == 2
                    && is_plain_ident(tokens[0])
                    && let Some(clean_type) = normalize_domain_type_name(tokens[1])
                {
                    map.entry(tokens[0].to_string()).or_insert(clean_type);
                }
            }
        }
    }
    map
}

fn extract_leading_type_name(rhs: &str) -> Option<String> {
    let trimmed = rhs
        .trim_start()
        .trim_start_matches('&')
        .trim_start()
        .trim_start_matches("mut ")
        .trim_start_matches('*')
        .trim_start();
    let end = trimmed
        .char_indices()
        .find(|&(_, ch)| {
            !(ch.is_ascii_alphanumeric() || matches!(ch, '_' | '<' | '>' | '[' | ']' | '.' | ':'))
        })
        .map(|(i, _)| i)
        .unwrap_or(trimmed.len());
    let raw_type = &trimmed[..end];
    normalize_domain_type_name(raw_type)
}

fn normalize_domain_type_name(raw: &str) -> Option<String> {
    let mut s = raw
        .trim()
        .trim_start_matches('&')
        .trim()
        .trim_start_matches("mut ")
        .trim_start_matches('*')
        .trim_end_matches('?')
        .trim();
    // Unwrap wrapper generics like Option<Order>, Optional[Order], Box<Order>, Arc<Order>, Rc<Order>
    for (open, close) in [
        ("Option<", '>'),
        ("Optional[", ']'),
        ("Box<", '>'),
        ("Arc<", '>'),
        ("Rc<", '>'),
        ("Readonly<", '>'),
        ("Partial<", '>'),
    ] {
        if let Some(rest) = s.strip_prefix(open)
            && let Some(inner) = rest.strip_suffix(close)
        {
            s = inner.trim();
        }
    }
    // Strip generic arguments `Order<T>` -> `Order` and module prefixes `pkg.Order` / `crate::Order` -> `Order`
    if let Some((base, _)) = s.split_once(['<', '[']) {
        s = base;
    }
    let leaf = s
        .rsplit([':', '.'])
        .find(|part| !part.is_empty())
        .unwrap_or(s);
    if leaf.len() < 2
        || !leaf.chars().next().is_some_and(|c| c.is_ascii_uppercase())
        || !leaf.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return None;
    }
    const IGNORED_TYPES: &[&str] = &[
        "Any",
        "Unknown",
        "String",
        "Str",
        "Number",
        "Int",
        "Float",
        "Boolean",
        "Bool",
        "Object",
        "Record",
        "Map",
        "Mapping",
        "MutableMapping",
        "Dict",
        "List",
        "Sequence",
        "Set",
        "Vec",
        "Array",
        "Tuple",
        "Promise",
        "Response",
        "Request",
        "Error",
        "Exception",
        "Result",
        "Option",
        "Optional",
        "None",
        "True",
        "False",
        "Self",
        "Callable",
        "Iterator",
        "Iterable",
        "Path",
        "PathBuf",
        "DateTime",
        "Date",
        "Duration",
        "UUID",
        "Json",
        "Value",
        "Headers",
        "URL",
    ];
    if IGNORED_TYPES.contains(&leaf) {
        return None;
    }
    Some(leaf.to_string())
}

fn scan_line_checks_typed(
    line: &str,
    var_types: &HashMap<String, String>,
    enclosing_owner: Option<&str>,
    usage: &mut BTreeMap<String, MethodFieldUsage>,
) -> Vec<(String, TransitionGuard)> {
    let mut eq_values = BTreeMap::<String, BTreeSet<String>>::new();
    let mut neq_values = BTreeMap::<String, BTreeSet<String>>::new();

    // Pattern 1: `<ident> (==|!=|===|!==) <literal/enum>`
    for (op, is_eq) in [("===", true), ("!==", false), ("==", true), ("!=", false)] {
        let mut offset = 0;
        while let Some(rel) = line[offset..].find(op) {
            let pos = offset + rel;
            let lhs = line[..pos].trim_end();
            let rhs = line[pos + op.len()..].trim_start();
            let local_lhs = lhs
                .rsplit(['&', '|', '(', ',', ';', '?'])
                .next()
                .unwrap_or(lhs)
                .trim();
            let is_typeof_check = local_lhs.starts_with("typeof ")
                || local_lhs.starts_with("typeof(")
                || local_lhs.contains(" typeof ")
                || local_lhs.contains(" typeof(")
                || local_lhs.contains("!typeof ")
                || local_lhs.contains("!typeof(");
            if !is_typeof_check
                && let Some((field, owner_hint)) =
                    trailing_workflow_field_with_owner(lhs, var_types, enclosing_owner)
                && let Some(val) = leading_state_value(rhs)
            {
                let canonical = canonical_field_key(&field);
                let entry = usage.entry(canonical.clone()).or_default();
                if entry.display_name.is_empty() {
                    entry.display_name = field;
                }
                record_owner_hint(entry, owner_hint);
                entry.checks.insert(val.clone());
                if is_eq {
                    eq_values.entry(canonical).or_default().insert(val);
                } else {
                    neq_values.entry(canonical).or_default().insert(val);
                }
            }
            offset = pos + op.len();
        }
    }

    // Pattern 2: `<ident> in { "a", "b" }` / `<ident> not in ("a", "b")` (Python / Kotlin / JS)
    for (kw, is_in) in [(" not in ", false), (" in ", true)] {
        let mut offset = 0;
        while let Some(rel) = line[offset..].find(kw) {
            let pos = offset + rel;
            let lhs = line[..pos].trim_end();
            let rhs = line[pos + kw.len()..].trim_start();
            if let Some((field, owner_hint)) =
                trailing_workflow_field_with_owner(lhs, var_types, enclosing_owner)
                && matches!(rhs.as_bytes().first(), Some(b'{' | b'[' | b'('))
            {
                let vals = extract_collection_state_values(rhs);
                if !vals.is_empty() {
                    let canonical = canonical_field_key(&field);
                    let entry = usage.entry(canonical.clone()).or_default();
                    if entry.display_name.is_empty() {
                        entry.display_name = field;
                    }
                    record_owner_hint(entry, owner_hint);
                    for val in vals {
                        entry.checks.insert(val.clone());
                        if is_in {
                            eq_values.entry(canonical.clone()).or_default().insert(val);
                        } else {
                            neq_values.entry(canonical.clone()).or_default().insert(val);
                        }
                    }
                }
            }
            offset = pos + kw.len();
        }
    }

    let mut guards = Vec::new();
    for (field, vals) in eq_values {
        guards.push((field, TransitionGuard::In(vals)));
    }
    for (field, vals) in neq_values {
        guards.push((field, TransitionGuard::NotIn(vals)));
    }
    guards
}

fn scan_line_writes_typed(
    line: &str,
    var_types: &HashMap<String, String>,
    enclosing_owner: Option<&str>,
) -> Vec<(String, String, Option<OwnerHint>)> {
    let mut out = Vec::new();
    // Skip function signature lines (`def foo(status: str = "pending")`).
    if line.starts_with("def ")
        || line.starts_with("async def ")
        || line.starts_with("fn ")
        || line.starts_with("pub fn ")
        || line.starts_with("function ")
        || line.starts_with("export function ")
    {
        return out;
    }

    // Pattern 1: `obj.status = "published"` or `status="published"` (single `=`).
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            let prev = i.checked_sub(1).map(|idx| bytes[idx]);
            let next = bytes.get(i + 1).copied();
            let is_single_eq = !matches!(prev, Some(b'=' | b'!' | b'<' | b'>' | b':'))
                && !matches!(next, Some(b'=' | b'>'));
            if is_single_eq {
                let lhs = line[..i].trim_end();
                let rhs = line[i + 1..].trim_start();
                if let Some((field, mut owner_hint)) =
                    trailing_workflow_field_with_owner(lhs, var_types, enclosing_owner)
                    && let Some(val) = leading_state_value(rhs)
                {
                    if owner_hint.is_none()
                        && let Some(ctor) = enclosing_constructor_owner(lhs)
                    {
                        owner_hint = Some(OwnerHint::Receiver(ctor));
                    }
                    out.push((field, val, owner_hint));
                }
            }
        }
        i += 1;
    }

    // Pattern 2: dict/struct/JSON field literal `"status": "published"` or `status: "published"`.
    let mut offset = 0;
    while let Some(rel) = line[offset..].find(':') {
        let pos = offset + rel;
        let prev = pos.checked_sub(1).map(|idx| bytes[idx]);
        let next = bytes.get(pos + 1).copied();
        if prev != Some(b':') && next != Some(b':') && next != Some(b'=') {
            let lhs = line[..pos].trim_end();
            let rhs = line[pos + 1..].trim_start();
            let field_and_owner = lhs
                .strip_suffix('"')
                .and_then(|s| s.rsplit_once('"').map(|(_, name)| name))
                .or_else(|| {
                    lhs.strip_suffix('\'')
                        .and_then(|s| s.rsplit_once('\'').map(|(_, name)| name))
                })
                .filter(|name| is_workflow_state_field(name))
                .map(|name| (name.to_string(), None))
                .or_else(|| trailing_workflow_field_with_owner(lhs, var_types, enclosing_owner));
            if let Some((field, mut owner_hint)) = field_and_owner
                && let Some(val) = leading_state_value(rhs)
            {
                if owner_hint.is_none()
                    && let Some(ctor) = enclosing_struct_literal_owner(lhs)
                {
                    owner_hint = Some(OwnerHint::Receiver(ctor));
                }
                out.push((field, val, owner_hint));
            }
        }
        offset = pos + 1;
    }
    out
}

fn enclosing_constructor_owner(lhs: &str) -> Option<String> {
    // Handles `Order(status="pending")` or `Review(contract_status="required")`
    let before_paren = lhs.rsplit_once('(')?.0.trim_end();
    normalize_domain_type_name(trailing_ident(before_paren))
}

fn enclosing_struct_literal_owner(lhs: &str) -> Option<String> {
    // Handles `Review { contract_status: "required" }`
    let before_brace = lhs.rsplit_once('{')?.0.trim_end();
    normalize_domain_type_name(trailing_ident(before_brace))
}

fn extract_switch_or_match_field(
    line: &str,
    var_types: &HashMap<String, String>,
    enclosing_owner: Option<&str>,
) -> Option<(String, Option<OwnerHint>)> {
    let rest = line
        .strip_prefix("match ")
        .or_else(|| line.strip_prefix("switch "))
        .or_else(|| line.strip_prefix("switch("))
        .or_else(|| line.strip_prefix("when "))
        .or_else(|| line.strip_prefix("when("))?;
    let expr = rest
        .trim_start_matches('(')
        .split(['{', ')', ':'])
        .next()?
        .trim();
    trailing_workflow_field_with_owner(expr, var_types, enclosing_owner)
}

fn extract_case_or_arm_values(line: &str) -> Option<Vec<String>> {
    let candidate = if let Some(rest) = line.strip_prefix("case ") {
        rest.split(':').next()?
    } else if let Some((lhs, _)) = line.split_once("=>") {
        lhs
    } else if let Some((lhs, _)) = line.split_once("->") {
        lhs
    } else {
        return None;
    };
    let mut vals = Vec::new();
    for piece in candidate.split(['|', ',']) {
        let piece = piece.trim();
        if let Some(val) = leading_state_value(piece) {
            vals.push(val);
        }
    }
    (!vals.is_empty()).then_some(vals)
}

fn trailing_workflow_field_with_owner(
    lhs: &str,
    var_types: &HashMap<String, String>,
    enclosing_owner: Option<&str>,
) -> Option<(String, Option<OwnerHint>)> {
    let trimmed = lhs.trim_end().trim_end_matches(')');
    // Support dict indexing `payload["status"]` / `row['state']`
    if let Some(inner) = trimmed.strip_suffix(']')
        && let Some((before_bracket, bracket_expr)) = inner.rsplit_once('[')
    {
        let key = bracket_expr.trim().trim_matches(|c| c == '"' || c == '\'');
        if is_workflow_state_field(key) {
            let receiver = trailing_ident(before_bracket.trim_end());
            let owner = var_types.get(receiver).cloned().map(OwnerHint::Receiver);
            return Some((key.to_string(), owner));
        }
    }
    let bytes = trimmed.as_bytes();
    let mut start = bytes.len();
    while start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
        start -= 1;
    }
    let ident = &trimmed[start..];
    if !is_workflow_state_field(ident) {
        return None;
    }
    // Check if there is a `.` / `?.` receiver before `ident` (e.g. `order.status`, `self.status`).
    let prefix = trimmed[..start].trim_end();
    if let Some(before_dot) = prefix.strip_suffix('.').map(|p| p.trim_end_matches('?')) {
        let receiver = trailing_ident(before_dot.trim_end());
        let owner = if matches!(receiver, "self" | "this") {
            enclosing_owner.map(|o| OwnerHint::Receiver(o.to_string()))
        } else {
            var_types
                .get(receiver)
                .cloned()
                .or_else(|| normalize_domain_type_name(receiver))
                .map(OwnerHint::Receiver)
        };
        return Some((ident.to_string(), owner));
    }
    // Bare identifier `status` -> check if the parameter/local itself has a domain enum type.
    let value_type = var_types.get(ident).cloned().map(OwnerHint::ValueType);
    Some((ident.to_string(), value_type))
}

fn trailing_ident(text: &str) -> &str {
    let bytes = text.as_bytes();
    let mut start = bytes.len();
    while start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
        start -= 1;
    }
    &text[start..]
}

fn leading_ident(text: &str) -> &str {
    let trimmed = text.trim_start();
    let end = trimmed
        .char_indices()
        .find(|&(_, c)| !(c.is_ascii_alphanumeric() || c == '_'))
        .map(|(i, _)| i)
        .unwrap_or(trimmed.len());
    &trimmed[..end]
}

fn is_plain_ident(text: &str) -> bool {
    !text.is_empty() && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn leading_indent(raw: &str) -> usize {
    raw.chars()
        .take_while(|c| *c == ' ' || *c == '\t')
        .map(|c| if c == '\t' { 4 } else { 1 })
        .sum()
}

fn count_line_braces(line: &str) -> (usize, usize) {
    let mut opens = 0usize;
    let mut closes = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_single || in_double => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '{' if !in_single && !in_double => opens += 1,
            '}' if !in_single && !in_double => closes += 1,
            _ => {}
        }
    }
    (opens, closes)
}

fn is_workflow_state_field(name: &str) -> bool {
    if name.len() < 4 || name.len() > 40 {
        return false;
    }
    let lower = name.to_lowercase();
    const EXCLUDED: &[&str] = &[
        "http_status",
        "httpstatus",
        "status_code",
        "statuscode",
        "exit_status",
        "exitstatus",
        "status_text",
        "statustext",
        "status_message",
        "statusmessage",
        "status_line",
        "statusline",
        "use_state",
        "usestate",
        "set_state",
        "setstate",
        "initial_state",
        "initialstate",
        "loading_state",
        "loadingstate",
        "empty_state",
        "emptystate",
        "prev_state",
        "prevstate",
        "next_state",
        "nextstate",
    ];
    if EXCLUDED.contains(&lower.as_str()) {
        return false;
    }
    if matches!(
        lower.as_str(),
        "status"
            | "state"
            | "phase"
            | "stage"
            | "lifecycle"
            | "outcome"
            | "disposition"
            | "verdict"
    ) {
        return true;
    }
    const SUFFIXES: &[&str] = &[
        "_status",
        "_state",
        "_phase",
        "_stage",
        "_lifecycle",
        "_outcome",
        "_verdict",
        "_disposition",
    ];
    if SUFFIXES.iter().any(|suffix| lower.ends_with(suffix)) {
        return true;
    }
    const CAMEL_SUFFIXES: &[&str] = &[
        "Status",
        "State",
        "Phase",
        "Stage",
        "Lifecycle",
        "Outcome",
        "Verdict",
        "Disposition",
    ];
    CAMEL_SUFFIXES
        .iter()
        .any(|suffix| name.len() > suffix.len() && name.ends_with(suffix))
}

fn canonical_field_key(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    for (idx, ch) in name.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch.to_ascii_lowercase());
        }
    }
    out
}

fn leading_state_value(rhs: &str) -> Option<String> {
    let trimmed = rhs.trim_start();
    if let Some(&quote) = trimmed.as_bytes().first()
        && (quote == b'"' || quote == b'\'')
    {
        let rest = &trimmed[1..];
        let end = rest.find(quote as char)?;
        let val = &rest[..end];
        if is_valid_state_token(val) {
            return Some(format!("\"{val}\""));
        }
        return None;
    }
    let end = trimmed
        .char_indices()
        .find(|&(_, ch)| !(ch.is_ascii_alphanumeric() || ch == '_' || ch == ':' || ch == '.'))
        .map(|(idx, _)| idx)
        .unwrap_or(trimmed.len());
    let token = &trimmed[..end];
    if (token.contains("::") || token.contains('.'))
        && !token.ends_with('.')
        && !token.ends_with(':')
    {
        let (prefix, variant) = token.rsplit_once("::").or_else(|| token.rsplit_once('.'))?;
        let prefix_starts_upper = prefix
            .rsplit([':', '.'])
            .next()
            .and_then(|seg| seg.chars().next())
            .is_some_and(|c| c.is_ascii_uppercase());
        let variant_is_enum = !variant.is_empty()
            && variant
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_uppercase())
            && variant.len() <= 32
            && variant
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_');
        if prefix_starts_upper && variant_is_enum {
            return Some(token.to_string());
        }
    }
    None
}

fn is_valid_state_token(val: &str) -> bool {
    if val.len() < 2 || val.len() > 36 {
        return false;
    }
    val.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':'))
        && val.chars().any(|c| c.is_ascii_alphabetic())
}

fn extract_collection_state_values(rhs: &str) -> Vec<String> {
    let close = match rhs.as_bytes().first() {
        Some(b'{') => '}',
        Some(b'[') => ']',
        Some(b'(') => ')',
        _ => return Vec::new(),
    };
    let Some(end) = rhs.find(close) else {
        return Vec::new();
    };
    rhs[1..end]
        .split(',')
        .filter_map(leading_state_value)
        .collect()
}

fn strip_inline_comment<'a>(line: &'a str, language: &str) -> &'a str {
    let marker = if language == "python" { "#" } else { "//" };
    let mut in_single = false;
    let mut in_double = false;
    let bytes = line.as_bytes();
    let mbytes = marker.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_single || in_double => {
                i += 2;
                continue;
            }
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            _ if !in_single
                && !in_double
                && i + mbytes.len() <= bytes.len()
                && &bytes[i..i + mbytes.len()] == mbytes =>
            {
                return line[..i].trim_end();
            }
            _ => {}
        }
        i += 1;
    }
    line
}

fn detect_boolean_flag_soup(method: &MethodRecord) -> Option<(Vec<String>, usize)> {
    let mut flags = BTreeSet::new();
    let mut branch_count = 0usize;

    for raw_line in method.source.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with("//")
            || trimmed.starts_with("def ")
            || trimmed.starts_with("async def ")
            || trimmed.starts_with("fn ")
            || trimmed.starts_with("function ")
        {
            continue;
        }
        let line = strip_inline_comment(trimmed, &method.language);
        let is_conditional = line.starts_with("if ")
            || line.starts_with("if(")
            || line.starts_with("elif ")
            || line.starts_with("else if ")
            || line.starts_with("else if(")
            || line.starts_with("while ")
            || line.starts_with("while(")
            || line.contains(" && ")
            || line.contains(" || ")
            || line.contains(" and ")
            || line.contains(" or ");
        if !is_conditional {
            continue;
        }
        let mut line_has_flag = false;
        let mut start = None;
        for (idx, ch) in line
            .char_indices()
            .chain(std::iter::once((line.len(), ' ')))
        {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                start.get_or_insert(idx);
            } else if let Some(s) = start.take() {
                let ident = &line[s..idx];
                let next_non_ws = line[idx..].trim_start().as_bytes().first().copied();
                if next_non_ws != Some(b'(') && is_boolean_state_flag_ident(ident) {
                    flags.insert(ident.to_string());
                    line_has_flag = true;
                }
            }
        }
        if line_has_flag {
            branch_count += 1;
        }
    }

    if flags.len() >= MIN_FLAG_SOUP_FLAGS && branch_count >= MIN_FLAG_SOUP_BRANCHES {
        Some((flags.into_iter().take(8).collect(), branch_count))
    } else {
        None
    }
}

fn is_boolean_state_flag_ident(ident: &str) -> bool {
    if ident.len() < 4 || ident.len() > 36 {
        return false;
    }
    let lower = ident.to_lowercase();
    const SNAKE_PREFIXES: &[&str] = &[
        "is_", "has_", "can_", "should_", "was_", "did_", "allow_", "force_", "skip_",
    ];
    if SNAKE_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    const SNAKE_SUFFIXES: &[&str] = &[
        "_enabled",
        "_disabled",
        "_active",
        "_ready",
        "_done",
        "_failed",
        "_pending",
        "_applied",
        "_blocked",
        "_forced",
        "_skipped",
        "_complete",
        "_completed",
        "_verified",
        "_resolved",
    ];
    if SNAKE_SUFFIXES.iter().any(|s| lower.ends_with(s)) {
        return true;
    }
    const CAMEL_PREFIXES: &[&str] = &["is", "has", "can", "should", "was", "did"];
    for prefix in CAMEL_PREFIXES {
        if let Some(rest) = ident.strip_prefix(prefix)
            && rest.chars().next().is_some_and(|c| c.is_ascii_uppercase())
        {
            return true;
        }
    }
    false
}

fn short_path(path: &str) -> String {
    let normalized = path.replace('\\', "/");
    let parts = normalized.split('/').collect::<Vec<_>>();
    if parts.len() <= 3 {
        normalized
    } else {
        parts[parts.len() - 3..].join("/")
    }
}

pub(super) fn lookup_state_machine_findings<'a>(
    index: &'a DossierRepositoryIndex<'_>,
    file: &FileRecord,
    method: &MethodRecord,
) -> Option<&'a [StateMachineFinding]> {
    index
        .state_machines_by_method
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

    fn py_file(path: &str, name: &str, source: &str) -> FileRecord {
        let loc = source.lines().count();
        FileRecord {
            file_path: path.to_string(),
            language: "python".to_string(),
            source: source.to_string(),
            methods: vec![MethodRecord {
                file_path: path.to_string(),
                name: name.to_string(),
                source: source.to_string(),
                loc,
                start_line: 1,
                end_line: loc,
                is_exported: true,
                language: "python".to_string(),
                nesting_depth: 1,
                param_count: 0,
                references: vec![],
                real_ref_count: 0,
            }],
        }
    }

    fn ts_file(path: &str, name: &str, source: &str) -> FileRecord {
        let loc = source.lines().count();
        FileRecord {
            file_path: path.to_string(),
            language: "typescript".to_string(),
            source: source.to_string(),
            methods: vec![MethodRecord {
                file_path: path.to_string(),
                name: name.to_string(),
                source: source.to_string(),
                loc,
                start_line: 1,
                end_line: loc,
                is_exported: true,
                language: "typescript".to_string(),
                nesting_depth: 1,
                param_count: 0,
                references: vec![],
                real_ref_count: 0,
            }],
        }
    }

    fn rs_file(path: &str, name: &str, source: &str) -> FileRecord {
        let loc = source.lines().count();
        FileRecord {
            file_path: path.to_string(),
            language: "rust".to_string(),
            source: source.to_string(),
            methods: vec![MethodRecord {
                file_path: path.to_string(),
                name: name.to_string(),
                source: source.to_string(),
                loc,
                start_line: 1,
                end_line: loc,
                is_exported: true,
                language: "rust".to_string(),
                nesting_depth: 1,
                param_count: 0,
                references: vec![],
                real_ref_count: 0,
            }],
        }
    }

    #[test]
    fn detects_scattered_workflow_state_field_and_checked_only_state_value() {
        let files = vec![
            py_file(
                "src/ingress.py",
                "record_event",
                "def record_event(event):\n    event.status = \"pending\"\n",
            ),
            py_file(
                "src/worker.py",
                "complete_event",
                "def complete_event(event):\n    if event.status == \"pending\":\n        event.status = \"completed\"\n",
            ),
            py_file(
                "src/replay.py",
                "should_replay",
                "def should_replay(event):\n    if event.status == \"deferred\" or event.status == \"pending\":\n        return True\n    return False\n",
            ),
        ];

        let index = build_state_machine_index(None, &files, &HashSet::new());
        let replay_hits = index.get(&("src/replay.py".to_string(), "should_replay".to_string(), 1));
        assert!(
            replay_hits.is_some_and(|items| items.iter().any(|item| matches!(
                item,
                StateMachineFinding::ScatteredStateField(finding)
                    if finding.field_name == "status"
                        && finding.total_files == 3
                        && finding.writer_count == 2
                        && finding.reader_count == 2
                        && finding.checked_not_written == vec!["\"deferred\"".to_string()]
            ))),
            "expected scattered status with checked-only \"deferred\", got {replay_hits:?}"
        );
    }

    #[test]
    fn separates_unrelated_status_fields_by_owner_type_and_disjoint_value_domains() {
        // Mirrors Brandset: HealthResponse.status ("ok"/"degraded"), PromiseSettledResult.status ("rejected"),
        // and TriageWorkItem.status ("new"/"reviewed"/"promoted"/"resolved") must NEVER merge.
        let files = vec![
            ts_file(
                "worker/src/routes/health.ts",
                "handleHealth",
                "function handleHealth(resp: HealthResponse) {\n  resp.status = \"ok\";\n  if (bad) { resp.status = \"degraded\"; }\n}\n",
            ),
            ts_file(
                "worker/src/index.ts",
                "scheduled",
                "function scheduled(result: PromiseSettledResult<void>) {\n  if (result.status !== \"rejected\") return;\n}\n",
            ),
            ts_file(
                "worker/src/core/triage-init.ts",
                "makeInitialTriageItem",
                "function makeInitialTriageItem(item: TriageWorkItem) {\n  item.status = \"new\";\n}\n",
            ),
            ts_file(
                "worker/src/core/triage-review.ts",
                "promoteItem",
                "function promoteItem(item: TriageWorkItem) {\n  if (item.status !== \"new\" && item.status !== \"reviewed\") return;\n  item.status = \"promoted\";\n}\n",
            ),
            ts_file(
                "worker/src/routes/ops.ts",
                "resolveItem",
                "function resolveItem(item: TriageWorkItem) {\n  if (item.status === \"promoted\") {\n    item.status = \"resolved\";\n  }\n}\n",
            ),
        ];

        let index = build_state_machine_index(None, &files, &HashSet::new());
        // Health and PromiseSettledResult must stay completely clean (not merged into TriageWorkItem).
        assert!(
            !index.contains_key(&(
                "worker/src/routes/health.ts".to_string(),
                "handleHealth".to_string(),
                1
            )),
            "HealthResponse.status should not merge with TriageWorkItem.status: {index:?}"
        );
        assert!(
            !index.contains_key(&(
                "worker/src/index.ts".to_string(),
                "scheduled".to_string(),
                1
            )),
            "PromiseSettledResult.status should be ignored: {index:?}"
        );
        let ops_hits = index.get(&(
            "worker/src/routes/ops.ts".to_string(),
            "resolveItem".to_string(),
            1,
        ));
        assert!(
            ops_hits.is_some_and(|items| items.iter().any(|item| matches!(
                item,
                StateMachineFinding::ScatteredStateField(finding)
                    if finding.field_name == "status"
                        && finding.owner_type.as_deref() == Some("TriageWorkItem")
                        && finding.total_files == 3
                        && !finding.all_written_values.contains(&"\"ok\"".to_string())
                        && !finding.all_written_values.contains(&"\"degraded\"".to_string())
            ))),
            "expected clean TriageWorkItem.status cluster without health values, got {ops_hits:?}"
        );
    }

    #[test]
    fn extracts_guarded_transitions_and_flags_unguarded_bypass_write_but_not_initializers() {
        let files = vec![
            py_file(
                "src/orders/create.py",
                "create_initial_order",
                "def create_initial_order(order: Order):\n    order.status = \"pending\"\n",
            ),
            py_file(
                "src/orders/approve.py",
                "approve_order",
                "def approve_order(order: Order):\n    if order.status != \"pending\":\n        raise ValueError(\"bad state\")\n    order.status = \"approved\"\n",
            ),
            py_file(
                "src/orders/admin.py",
                "force_approve",
                "def force_approve(order: Order):\n    order.status = \"approved\"\n",
            ),
            py_file(
                "src/orders/view.py",
                "is_done",
                "def is_done(order: Order):\n    return order.status == \"approved\" or order.status == \"cancelled\"\n",
            ),
        ];

        let index = build_state_machine_index(None, &files, &HashSet::new());
        let admin_hits = index.get(&(
            "src/orders/admin.py".to_string(),
            "force_approve".to_string(),
            1,
        ));
        assert!(
            admin_hits.is_some_and(|items| items.iter().any(|item| matches!(
                item,
                StateMachineFinding::ScatteredStateField(finding)
                    if finding.owner_type.as_deref() == Some("Order")
                        && finding.transitions.iter().any(|t| t.contains("\"pending\" -> \"approved\"") && t.contains("approve_order"))
                        && finding.transitions.iter().any(|t| t.contains("[init] -> \"pending\""))
                        && finding.unguarded_bypass_writes.iter().any(|b| b.contains("\"approved\"") && b.contains("approve_order") && b.contains("force_approve"))
                        && !finding.unguarded_bypass_writes.iter().any(|b| b.contains("create_initial_order"))
            ))),
            "expected guarded transition + unguarded bypass on force_approve (and not create_initial_order), got {admin_hits:?}"
        );
    }

    #[test]
    fn ignores_http_status_code_and_detects_boolean_flag_soup() {
        let mut big_body = String::from("def reconcile(ctx):\n");
        big_body.push_str("    if ctx.is_dry_run and not ctx.has_token:\n        return 1\n");
        big_body.push_str("    if ctx.is_shell_mode or ctx.should_defer:\n        return 2\n");
        big_body.push_str("    if ctx.can_publish and ctx.was_approved:\n        return 3\n");
        big_body.push_str("    if ctx.skip_checks:\n        return 4\n");
        for _ in 0..8 {
            big_body.push_str("    work()\n");
        }
        let files = vec![
            py_file("src/orchestrator.py", "reconcile", &big_body),
            py_file(
                "src/http.py",
                "handle",
                "def handle(resp):\n    if resp.status_code == \"200\":\n        resp.status_code = \"201\"\n",
            ),
        ];

        let index = build_state_machine_index(None, &files, &HashSet::new());
        let soup = index.get(&(
            "src/orchestrator.py".to_string(),
            "reconcile".to_string(),
            1,
        ));
        assert!(
            soup.is_some_and(|items| items.iter().any(|item| matches!(
                item,
                StateMachineFinding::BooleanFlagSoup { flags, branch_count }
                    if flags.len() >= 5 && *branch_count >= 4
            ))),
            "expected boolean flag soup finding, got {soup:?}"
        );
        assert!(
            !index.contains_key(&("src/http.py".to_string(), "handle".to_string(), 1)),
            "status_code must not be treated as a workflow state machine"
        );
    }

    #[test]
    fn ignores_js_typeof_status_checks() {
        let mut usage = BTreeMap::new();
        scan_line_checks_typed(
            "if (typeof record.status === \"string\" && typeof obj.state !== \"undefined\") {",
            &HashMap::new(),
            None,
            &mut usage,
        );
        assert!(
            usage.is_empty(),
            "typeof checks must not record JS type names as workflow state values"
        );
    }

    #[test]
    fn surfaces_scattered_rust_contract_status_with_checked_only_variant() {
        let files = vec![
            rs_file(
                "src/analyzer_method.rs",
                "enforce_dead_code_proof",
                "fn enforce_dead_code_proof() -> Review {\n    Review { contract_status: \"required\".to_string() }\n}\n",
            ),
            rs_file(
                "src/analyzer_method_batch.rs",
                "invalid_semantic_review",
                "fn invalid_semantic_review() -> Review {\n    Review { contract_status: \"unknown\".to_string() }\n}\n",
            ),
            rs_file(
                "src/analyzer_method_refinement.rs",
                "refine_finding",
                "fn refine_finding() -> Review {\n    Review { contract_status: \"unnecessary\".to_string() }\n}\n",
            ),
            rs_file(
                "src/analyzer_result.rs",
                "parse_semantic_method_review",
                "fn parse_semantic_method_review(contract_status: &str) -> bool {\n    contract_status == \"required\" || contract_status == \"unknown\" || contract_status == \"unnecessary\" || contract_status == \"divergent\"\n}\n",
            ),
        ];

        let index = build_state_machine_index(None, &files, &HashSet::new());
        let parser_hits = index.get(&(
            "src/analyzer_result.rs".to_string(),
            "parse_semantic_method_review".to_string(),
            1,
        ));
        assert!(
            parser_hits.is_some_and(|items| items.iter().any(|item| matches!(
                item,
                StateMachineFinding::ScatteredStateField(finding)
                    if finding.field_name == "contract_status"
                        && finding.owner_type.as_deref() == Some("Review")
                        && finding.total_files == 4
                        && finding.writer_count == 3
                        && finding.reader_count == 1
                        && finding.all_written_values
                            == vec![
                                "\"required\"".to_string(),
                                "\"unknown\"".to_string(),
                                "\"unnecessary\"".to_string(),
                            ]
                        && finding.checked_not_written == vec!["\"divergent\"".to_string()]
            ))),
            "expected scattered Review.contract_status with checked-only \"divergent\", got {parser_hits:?}"
        );
    }

    #[test]
    fn typeof_checks_after_return_or_assignment_do_not_leak_js_type_names_as_state_values() {
        let mut usage = BTreeMap::new();
        scan_line_checks_typed(
            "return typeof record.status === \"number\" || typeof record.status === \"string\";",
            &HashMap::new(),
            None,
            &mut usage,
        );
        scan_line_checks_typed(
            "const ok = typeof item.status === \"string\";",
            &HashMap::new(),
            None,
            &mut usage,
        );
        assert!(
            usage.is_empty(),
            "expected typeof checks to be ignored, got {} field(s)",
            usage.len()
        );
    }
}
