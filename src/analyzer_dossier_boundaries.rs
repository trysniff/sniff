use super::twins::{StructuralTwin, TwinMethodKey};
use super::{DossierRepositoryIndex, contains_identifier, is_test_path};
use crate::roles::{FileRole, classify_file_role};
use crate::types::{FileRecord, MethodRecord};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const MAX_BYPASS_CLUSTERS: usize = 6;
const MAX_DRIFTED_BOUNDARY_PAIRS: usize = 6;
const MAX_POLICY_OUTLIER_GROUPS: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum SinkFamily {
    PythonUrllibHttp,
    PythonRequestsHttp,
    PythonHttpxHttp,
    PythonSubprocessRun,
    JsTsFetchHttp,
    JsTsChildProcess,
    RustProcessCommand,
}

impl SinkFamily {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::PythonUrllibHttp => "urllib.request.urlopen",
            Self::PythonRequestsHttp => "requests HTTP call",
            Self::PythonHttpxHttp => "httpx HTTP call",
            Self::PythonSubprocessRun => "subprocess.run",
            Self::JsTsFetchHttp => "fetch()",
            Self::JsTsChildProcess => "child_process exec/spawn",
            Self::RustProcessCommand => "std::process::Command::new",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum BoundaryArchetype {
    UrlSsrf,
    PathContainment,
    AuthHeaderParsing,
}

impl BoundaryArchetype {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::UrlSsrf => "URL / SSRF validation",
            Self::PathContainment => "path-containment validation",
            Self::AuthHeaderParsing => "auth-header parsing",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BoundaryMethodRef {
    pub(super) file_path: String,
    pub(super) method_name: String,
    pub(super) start_line: usize,
    pub(super) end_line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BypassedCallSite {
    pub(super) method: BoundaryMethodRef,
    pub(super) missing_policies: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BypassedWrapperCluster {
    pub(super) sink: SinkFamily,
    pub(super) canonical: BoundaryMethodRef,
    pub(super) canonical_caller_files: usize,
    pub(super) canonical_policies: Vec<String>,
    pub(super) bypasses: Vec<BypassedCallSite>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DriftedBoundaryPair {
    pub(super) archetype: BoundaryArchetype,
    pub(super) canonical: BoundaryMethodRef,
    pub(super) drifted: BoundaryMethodRef,
    pub(super) canonical_only_guards: Vec<String>,
    pub(super) drifted_only_guards: Vec<String>,
    pub(super) shared_twin_leaf: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ExternalCallPolicyOutlierGroup {
    pub(super) sink: SinkFamily,
    pub(super) policy: &'static str,
    pub(super) total_sites: usize,
    pub(super) enforcing_sites: Vec<BoundaryMethodRef>,
    pub(super) outliers: Vec<BoundaryMethodRef>,
}

#[derive(Debug, Default)]
pub(super) struct BoundaryIndex {
    pub(super) bypassed_wrappers: Vec<BypassedWrapperCluster>,
    pub(super) drifted_boundaries: Vec<DriftedBoundaryPair>,
    pub(super) policy_outliers: Vec<ExternalCallPolicyOutlierGroup>,
    pub(super) by_method: HashMap<(String, String, usize), Vec<String>>,
}

struct ProdMethod<'a> {
    file: &'a FileRecord,
    method: &'a MethodRecord,
    lower_path: String,
    code_only: String,
    method_ref: BoundaryMethodRef,
}

pub(super) fn build_boundary_index(
    file_records: &[FileRecord],
    files_by_lower_path: &HashMap<String, usize>,
    test_runner_methods: &HashSet<(String, usize)>,
    twins_by_method: &HashMap<TwinMethodKey, Vec<StructuralTwin>>,
) -> BoundaryIndex {
    let mut prod_methods = Vec::<ProdMethod<'_>>::new();
    let mut methods_by_file = vec![Vec::<usize>::new(); file_records.len()];
    let mut key_to_idx = HashMap::<(String, String, usize), usize>::new();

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
            let method_ref = BoundaryMethodRef {
                file_path: file.file_path.clone(),
                method_name: method.name.clone(),
                start_line: method.start_line,
                end_line: method.end_line,
            };
            key_to_idx.insert(
                (lower_path.clone(), method.name.clone(), method.start_line),
                idx,
            );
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

    if prod_methods.len() < 2 {
        return BoundaryIndex::default();
    }

    // Build production-only resolved call adjacency (caller_idx -> callee_idx, and reverse).
    let mut callers_of = vec![Vec::<usize>::new(); prod_methods.len()];
    let mut callees_of = vec![Vec::<usize>::new(); prod_methods.len()];
    let mut prod_caller_files = vec![HashSet::<String>::new(); prod_methods.len()];

    for (callee_idx, callee) in prod_methods.iter().enumerate() {
        for reference in &callee.method.references {
            let ref_lower = reference.file_path.to_lowercase();
            let Some(&file_idx) = files_by_lower_path.get(&ref_lower) else {
                continue;
            };
            if is_non_production_file(&file_records[file_idx]) {
                continue;
            }
            // Find narrowest enclosing production method in `ref_lower`.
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
                if !callers_of[callee_idx].contains(&caller_idx) {
                    callers_of[callee_idx].push(caller_idx);
                }
                if !callees_of[caller_idx].contains(&callee_idx) {
                    callees_of[caller_idx].push(callee_idx);
                }
                if prod_methods[caller_idx].lower_path != callee.lower_path {
                    prod_caller_files[callee_idx]
                        .insert(prod_methods[caller_idx].lower_path.clone());
                }
            } else if ref_lower != callee.lower_path {
                // Top-level module reference from another production file.
                prod_caller_files[callee_idx].insert(ref_lower);
            }
        }
    }

    let bypassed_wrappers =
        detect_bypassed_wrappers(&prod_methods, &callers_of, &callees_of, &prod_caller_files);
    let policy_outliers =
        detect_external_call_policy_outliers(&prod_methods, &callers_of, &bypassed_wrappers);
    let drifted_boundaries = detect_drifted_boundaries(
        &prod_methods,
        &callers_of,
        &callees_of,
        &key_to_idx,
        twins_by_method,
    );

    let mut by_method = HashMap::<(String, String, usize), Vec<String>>::new();
    for cluster in &bypassed_wrappers {
        let canonical_label = format!(
            "{}:{}::{}",
            short_path_tail(&cluster.canonical.file_path),
            cluster.canonical.start_line,
            cluster.canonical.method_name
        );
        for bypass in &cluster.bypasses {
            let note = format!(
                "bypassed central wrapper observation: calls raw `{}` directly instead of repository helper `{}` (used across {} production file(s) with policies [{}]); this site omits [{}] — verify whether this bypass is intentional (e.g. distinct protocol/bootstrap) or drifted duplication",
                cluster.sink.label(),
                canonical_label,
                cluster.canonical_caller_files,
                cluster.canonical_policies.join(", "),
                bypass.missing_policies.join(", "),
            );
            let key = (
                bypass.method.file_path.to_lowercase(),
                bypass.method.method_name.clone(),
                bypass.method.start_line,
            );
            let list = by_method.entry(key).or_default();
            if !list.contains(&note) {
                list.push(note);
            }
        }
    }

    for pair in &drifted_boundaries {
        let canonical_label = format!(
            "{}:{}::{}",
            short_path_tail(&pair.canonical.file_path),
            pair.canonical.start_line,
            pair.canonical.method_name
        );
        let drifted_label = format!(
            "{}:{}::{}",
            short_path_tail(&pair.drifted.file_path),
            pair.drifted.start_line,
            pair.drifted.method_name
        );
        let leaf_clause = pair
            .shared_twin_leaf
            .as_ref()
            .map(|leaf| format!(" (sharing identical helper twin {leaf})"))
            .unwrap_or_default();
        let extra_clause = if pair.drifted_only_guards.is_empty() {
            String::new()
        } else {
            format!(
                "; meanwhile this method has [{}] not in the canonical peer",
                pair.drifted_only_guards.join(", ")
            )
        };
        let note_for_drifted = format!(
            "drifted parallel boundary observation ({}): re-implements the same boundary as `{}`{} without reusing it; omits guard(s) [{}]{}",
            pair.archetype.label(),
            canonical_label,
            leaf_clause,
            pair.canonical_only_guards.join(", "),
            extra_clause,
        );
        let drifted_key = (
            pair.drifted.file_path.to_lowercase(),
            pair.drifted.method_name.clone(),
            pair.drifted.start_line,
        );
        let list = by_method.entry(drifted_key).or_default();
        if !list.contains(&note_for_drifted) {
            list.push(note_for_drifted);
        }

        let note_for_canonical = format!(
            "drifted parallel boundary observation ({}): `{}` re-implements this boundary{} while omitting guard(s) [{}]",
            pair.archetype.label(),
            drifted_label,
            leaf_clause,
            pair.canonical_only_guards.join(", "),
        );
        let canonical_key = (
            pair.canonical.file_path.to_lowercase(),
            pair.canonical.method_name.clone(),
            pair.canonical.start_line,
        );
        let list = by_method.entry(canonical_key).or_default();
        if !list.contains(&note_for_canonical) {
            list.push(note_for_canonical);
        }
    }

    for group in &policy_outliers {
        let peer_examples: Vec<String> = group
            .enforcing_sites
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
                "external-call policy outlier observation: {} of {} sibling `{}` call sites enforce `{}` (e.g. {}), while this call site omits `{}` — verify whether omitting `{}` is intentional or a missed reliability guard",
                group.enforcing_sites.len(),
                group.total_sites,
                group.sink.label(),
                group.policy,
                peer_examples.join(", "),
                group.policy,
                group.policy,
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

    BoundaryIndex {
        bypassed_wrappers,
        drifted_boundaries,
        policy_outliers,
        by_method,
    }
}

pub(super) fn lookup_boundary_notes<'a>(
    index: &'a DossierRepositoryIndex<'_>,
    file: &FileRecord,
    method: &MethodRecord,
) -> Option<&'a [String]> {
    index
        .boundaries
        .by_method
        .get(&(
            file.file_path.to_lowercase(),
            method.name.clone(),
            method.start_line,
        ))
        .map(Vec::as_slice)
}

fn detect_bypassed_wrappers(
    prod_methods: &[ProdMethod<'_>],
    callers_of: &[Vec<usize>],
    callees_of: &[Vec<usize>],
    prod_caller_files: &[HashSet<String>],
) -> Vec<BypassedWrapperCluster> {
    let mut methods_by_sink = BTreeMap::<SinkFamily, Vec<(usize, BTreeSet<&'static str>)>>::new();
    for (idx, pm) in prod_methods.iter().enumerate() {
        let sinks = detect_sink_families(pm.file, pm.method, &pm.code_only);
        if sinks.is_empty() {
            continue;
        }
        let policies =
            extract_wrapper_policies(&pm.method.language, &pm.method.source, &pm.code_only);
        for sink in sinks {
            methods_by_sink
                .entry(sink)
                .or_default()
                .push((idx, policies.clone()));
        }
    }

    let mut clusters = Vec::<BypassedWrapperCluster>::new();
    for (sink, entries) in methods_by_sink {
        if entries.len() < 2 {
            continue;
        }

        // Find the dominant central wrapper for this sink family.
        let mut canonical_candidates = entries
            .iter()
            .filter_map(|(idx, policies)| {
                let pm = &prod_methods[*idx];
                if policies.len() < 2 {
                    return None;
                }
                if is_private_single_file_helper(pm) || is_generic_instance_method(pm) {
                    return None;
                }
                let caller_files = prod_caller_files[*idx].len();
                let caller_count = callers_of[*idx].len().max(pm.method.real_ref_count);
                if caller_files < 2 && !(caller_files >= 1 && caller_count >= 3) {
                    return None;
                }
                // For Rust `Command::new`, require actual sandboxing/policy framing so ordinary
                // git/tool helpers don't treat unrelated CLI helpers as bypasses.
                if sink == SinkFamily::RustProcessCommand
                    && !policies.contains("sandbox_or_process_isolation")
                {
                    return None;
                }
                Some((*idx, caller_files, caller_count, policies))
            })
            .collect::<Vec<_>>();

        if canonical_candidates.is_empty() {
            continue;
        }

        canonical_candidates.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| b.3.len().cmp(&a.3.len()))
                .then_with(|| {
                    prod_methods[a.0]
                        .lower_path
                        .cmp(&prod_methods[b.0].lower_path)
                })
                .then_with(|| {
                    prod_methods[a.0]
                        .method
                        .start_line
                        .cmp(&prod_methods[b.0].method.start_line)
                })
        });

        let (canonical_idx, caller_files, _, canonical_policies) = canonical_candidates[0];
        let canonical_pm = &prod_methods[canonical_idx];
        let canonical_parses_json =
            looks_like_json_only_wrapper(&canonical_pm.method.source, &canonical_pm.code_only);

        let mut bypasses = Vec::<BypassedCallSite>::new();
        for (idx, policies) in &entries {
            if *idx == canonical_idx {
                continue;
            }
            let pm = &prod_methods[*idx];
            if matches!(classify_file_role(&pm.file.file_path), FileRole::Script) {
                continue;
            }
            // Same file as the canonical wrapper is part of the boundary module itself.
            if pm.lower_path == canonical_pm.lower_path {
                continue;
            }
            // Skip if canonical delegates to this helper or this helper already calls canonical.
            // Ignore generic instance-method name collisions (e.g. `resp.read()` vs `Channel.read`).
            if (!is_generic_instance_method(pm) && callees_of[canonical_idx].contains(idx))
                || callees_of[*idx].contains(&canonical_idx)
            {
                continue;
            }
            // Skip binary/file-stream downloaders when canonical wrapper is JSON-only.
            if canonical_parses_json
                && looks_like_binary_stream_download(&pm.method.source, &pm.code_only)
            {
                continue;
            }
            // Skip HEAD-only probes when canonical differences are body-only size/truncation guards.
            let is_head_probe = looks_like_head_probe(&pm.method.source);

            let missing: Vec<String> = canonical_policies
                .iter()
                .filter(|policy| {
                    if policies.contains(*policy) {
                        return false;
                    }
                    if is_head_probe && matches!(**policy, "size_cap" | "truncation_guard") {
                        return false;
                    }
                    true
                })
                .map(|p| (*p).to_string())
                .collect();

            if missing.is_empty() {
                continue;
            }
            bypasses.push(BypassedCallSite {
                method: pm.method_ref.clone(),
                missing_policies: missing,
            });
        }

        if !bypasses.is_empty() {
            bypasses.sort_by(|a, b| {
                a.method
                    .file_path
                    .cmp(&b.method.file_path)
                    .then_with(|| a.method.start_line.cmp(&b.method.start_line))
            });
            clusters.push(BypassedWrapperCluster {
                sink,
                canonical: canonical_pm.method_ref.clone(),
                canonical_caller_files: caller_files,
                canonical_policies: canonical_policies
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
                bypasses,
            });
        }
    }

    clusters.sort_by(|a, b| {
        b.bypasses
            .len()
            .cmp(&a.bypasses.len())
            .then_with(|| b.canonical_caller_files.cmp(&a.canonical_caller_files))
            .then_with(|| a.canonical.file_path.cmp(&b.canonical.file_path))
    });
    clusters.truncate(MAX_BYPASS_CLUSTERS);
    clusters
}

fn detect_external_call_policy_outliers(
    prod_methods: &[ProdMethod<'_>],
    callers_of: &[Vec<usize>],
    bypassed_wrappers: &[BypassedWrapperCluster],
) -> Vec<ExternalCallPolicyOutlierGroup> {
    let bypassed_sinks: HashSet<SinkFamily> = bypassed_wrappers.iter().map(|c| c.sink).collect();
    let mut sites_by_sink = BTreeMap::<SinkFamily, Vec<(usize, BTreeSet<&'static str>)>>::new();

    for (idx, pm) in prod_methods.iter().enumerate() {
        if matches!(classify_file_role(&pm.file.file_path), FileRole::Script) {
            continue;
        }
        let sinks = detect_sink_families(pm.file, pm.method, &pm.code_only);
        if sinks.is_empty() {
            continue;
        }
        let policies = extract_call_reliability_policies(pm);
        for sink in sinks {
            if sink == SinkFamily::RustProcessCommand || bypassed_sinks.contains(&sink) {
                continue;
            }
            sites_by_sink
                .entry(sink)
                .or_default()
                .push((idx, policies.clone()));
        }
    }

    let mut groups = Vec::<ExternalCallPolicyOutlierGroup>::new();
    for (sink, sites) in sites_by_sink {
        if sites.len() < 4 {
            continue;
        }
        let distinct_files: HashSet<&str> = sites
            .iter()
            .map(|(idx, _)| prod_methods[*idx].lower_path.as_str())
            .collect();
        if distinct_files.len() < 2 {
            continue;
        }

        let policies_to_check: &[&'static str] = match sink {
            SinkFamily::PythonUrllibHttp
            | SinkFamily::PythonRequestsHttp
            | SinkFamily::PythonHttpxHttp
            | SinkFamily::JsTsFetchHttp => &["timeout", "status_check"],
            SinkFamily::PythonSubprocessRun | SinkFamily::JsTsChildProcess => {
                &["timeout", "status_check"]
            }
            SinkFamily::RustProcessCommand => &[],
        };

        let total = sites.len();
        for &policy in policies_to_check {
            let mut enforcing = Vec::<usize>::new();
            let mut missing = Vec::<usize>::new();
            for (idx, pols) in &sites {
                if pols.contains(policy) {
                    enforcing.push(*idx);
                } else {
                    missing.push(*idx);
                }
            }
            if enforcing.len() < 3 || missing.is_empty() || missing.len() > 2 {
                continue;
            }
            if enforcing.len() * 4 < total * 3 {
                continue;
            }

            let mut filtered_outliers = Vec::<BoundaryMethodRef>::new();
            for idx in missing {
                let pm = &prod_methods[idx];
                if policy == "status_check"
                    && is_raw_response_passthrough_or_caller_checked(
                        idx,
                        pm,
                        prod_methods,
                        callers_of,
                    )
                {
                    continue;
                }
                if policy == "timeout" && passes_caller_options_or_signal(pm) {
                    continue;
                }
                if is_best_effort_probe_or_telemetry(pm) {
                    continue;
                }
                filtered_outliers.push(pm.method_ref.clone());
            }

            if filtered_outliers.is_empty() || filtered_outliers.len() > 2 {
                continue;
            }
            groups.push(ExternalCallPolicyOutlierGroup {
                sink,
                policy,
                total_sites: total,
                enforcing_sites: enforcing
                    .iter()
                    .map(|&i| prod_methods[i].method_ref.clone())
                    .collect(),
                outliers: filtered_outliers,
            });
        }
    }

    groups.sort_by(|a, b| {
        b.enforcing_sites
            .len()
            .cmp(&a.enforcing_sites.len())
            .then_with(|| a.outliers.len().cmp(&b.outliers.len()))
            .then_with(|| a.sink.cmp(&b.sink))
            .then_with(|| a.policy.cmp(b.policy))
    });
    groups.truncate(MAX_POLICY_OUTLIER_GROUPS);
    groups
}

fn extract_call_reliability_policies(pm: &ProdMethod<'_>) -> BTreeSet<&'static str> {
    let mut policies = BTreeSet::new();
    let lower_code = pm.code_only.to_lowercase();
    let raw = &pm.method.source;

    if lower_code.contains("timeout")
        || raw.contains("AbortSignal")
        || raw.contains("AbortController")
        || lower_code.contains("signal:")
        || lower_code.contains("signal,")
    {
        policies.insert("timeout");
    }

    let has_status_check = match pm.method.language.as_str() {
        "python" => {
            lower_code.contains("raise_for_status")
                || lower_code.contains(".status_code")
                || lower_code.contains(".status")
                || lower_code.contains("check=true")
                || lower_code.contains("check = true")
                || lower_code.contains(".returncode")
                || lower_code.contains("check_output(")
                || lower_code.contains("check_call(")
                || raw.contains("CalledProcessError")
                || raw.contains("HTTPError")
        }
        "typescript" | "javascript" => {
            lower_code.contains(".ok")
                || lower_code.contains(".status")
                || lower_code.contains("statuscode")
                || lower_code.contains("exitcode")
                || lower_code.contains("execfilesync")
                || lower_code.contains("execsync")
                || (lower_code.contains("spawnsync") && lower_code.contains(".error"))
        }
        _ => false,
    };
    if has_status_check {
        policies.insert("status_check");
    }
    policies
}

fn is_raw_response_passthrough_or_caller_checked(
    idx: usize,
    pm: &ProdMethod<'_>,
    prod_methods: &[ProdMethod<'_>],
    callers_of: &[Vec<usize>],
) -> bool {
    let code = &pm.code_only;
    // Direct `return fetch(...)` / `return await fetch(...)` / `return requests.get(...)` / `return subprocess.run(...)`.
    if code.contains("return fetch(")
        || code.contains("return await fetch(")
        || code.contains("return requests.")
        || code.contains("return httpx.")
        || code.contains("return subprocess.run(")
        || code.contains("return urllib.request.urlopen(")
    {
        return true;
    }
    // Check if any direct caller inspects status/ok/returncode on the returned value.
    callers_of[idx].iter().any(|&caller_idx| {
        let caller_pols = extract_call_reliability_policies(&prod_methods[caller_idx]);
        caller_pols.contains("status_check")
    })
}

fn passes_caller_options_or_signal(pm: &ProdMethod<'_>) -> bool {
    let header = pm
        .method
        .source
        .split('{')
        .next()
        .unwrap_or("")
        .to_lowercase();
    let code = pm.code_only.to_lowercase();
    (header.contains("options") || header.contains("init") || header.contains("kwargs"))
        && (code.contains("...options")
            || code.contains("...init")
            || code.contains("**kwargs")
            || code.contains(", options)")
            || code.contains(", init)"))
}

fn is_best_effort_probe_or_telemetry(pm: &ProdMethod<'_>) -> bool {
    let combined = format!(
        "{}/{}",
        pm.file.file_path.to_lowercase(),
        pm.method.name.to_lowercase()
    );
    [
        "telemetry",
        "analytics",
        "beacon",
        "metrics",
        "ping",
        "health",
        "heartbeat",
        "version_check",
    ]
    .iter()
    .any(|kw| combined.contains(kw))
}

fn detect_drifted_boundaries(
    prod_methods: &[ProdMethod<'_>],
    callers_of: &[Vec<usize>],
    callees_of: &[Vec<usize>],
    key_to_idx: &HashMap<(String, String, usize), usize>,
    twins_by_method: &HashMap<TwinMethodKey, Vec<StructuralTwin>>,
) -> Vec<DriftedBoundaryPair> {
    // Compute direct + 1-hop same-file transitive boundary guards per production method.
    let mut own_archetypes =
        Vec::<Vec<(BoundaryArchetype, BTreeSet<&'static str>)>>::with_capacity(prod_methods.len());
    for pm in prod_methods {
        own_archetypes.push(extract_boundary_archetypes(
            &pm.method.language,
            &pm.method.source,
            &pm.code_only,
        ));
    }

    // Aggregate same-file helper guards into enclosing boundary functions (up to 2 hops).
    let mut aggregated = Vec::<BTreeMap<BoundaryArchetype, BTreeSet<&'static str>>>::with_capacity(
        prod_methods.len(),
    );
    for idx in 0..prod_methods.len() {
        let mut map = BTreeMap::<BoundaryArchetype, BTreeSet<&'static str>>::new();
        for (arch, guards) in &own_archetypes[idx] {
            map.entry(*arch).or_default().extend(guards.iter().copied());
        }
        // Pull guards from same-file callees (up to 2 hops) ONLY into archetypes the caller
        // already participates in, so a helper like `_literal_ip` enriches `_assert_safe_public_url`.
        let same_file = &prod_methods[idx].lower_path;
        let mut frontier = Vec::new();
        let mut visited = HashSet::from([idx]);
        for &c in &callees_of[idx] {
            if &prod_methods[c].lower_path == same_file && visited.insert(c) {
                frontier.push(c);
            }
        }
        for _ in 0..2 {
            let mut next = Vec::new();
            for &callee_idx in &frontier {
                let extra = extract_helper_guard_contributions(
                    &prod_methods[callee_idx].method.source,
                    &prod_methods[callee_idx].code_only,
                );
                for (arch, guards) in &mut map {
                    if let Some(add) = extra.get(arch) {
                        guards.extend(add.iter().copied());
                    }
                }
                for &c in &callees_of[callee_idx] {
                    if &prod_methods[c].lower_path == same_file && visited.insert(c) {
                        next.push(c);
                    }
                }
            }
            frontier = next;
        }
        aggregated.push(map);
    }

    let mut pairs = Vec::<DriftedBoundaryPair>::new();
    let mut seen_pair_keys = HashSet::<(BoundaryArchetype, usize, usize)>::new();

    // Seed A: Cross-file structural twin leaf helpers -> walk 1-2 hops up same-file callers.
    let mut twin_edges = Vec::<(usize, usize, String)>::new();
    for ((lower_path, name, start_line), twins) in twins_by_method {
        let Some(&a_idx) = key_to_idx.get(&(lower_path.clone(), name.clone(), *start_line)) else {
            continue;
        };
        for twin in twins {
            if twin.same_file || twin.similarity_pct < 85 {
                continue;
            }
            let Some(&b_idx) = key_to_idx.get(&(
                twin.sibling_file.to_lowercase(),
                twin.sibling_name.clone(),
                twin.sibling_start_line,
            )) else {
                continue;
            };
            if a_idx >= b_idx {
                continue;
            }
            let label = format!(
                "`{}` <-> `{}`",
                prod_methods[a_idx].method.name, prod_methods[b_idx].method.name
            );
            twin_edges.push((a_idx, b_idx, label));
        }
    }

    for (leaf_a, leaf_b, leaf_label) in twin_edges {
        let enc_a = same_file_ancestors(leaf_a, prod_methods, callers_of, 2);
        let enc_b = same_file_ancestors(leaf_b, prod_methods, callers_of, 2);
        for &a in &enc_a {
            for &b in &enc_b {
                if a == b || prod_methods[a].lower_path == prod_methods[b].lower_path {
                    continue;
                }
                if callees_of[a].contains(&b) || callees_of[b].contains(&a) {
                    continue;
                }
                for (arch, guards_a) in &aggregated[a] {
                    let Some(guards_b) = aggregated[b].get(arch) else {
                        continue;
                    };
                    if let Some(pair) = build_drifted_pair(
                        *arch,
                        a,
                        b,
                        guards_a,
                        guards_b,
                        1,
                        Some(leaf_label.clone()),
                        prod_methods,
                        callers_of,
                    ) {
                        let key = (*arch, a.min(b), a.max(b));
                        if seen_pair_keys.insert(key) {
                            pairs.push(pair);
                        }
                    }
                }
            }
        }
    }

    // Seed B: Cross-file methods matching the same security/validation archetype directly
    // (require >= 2 concrete missing guards when there is no shared twin leaf).
    let mut by_archetype = BTreeMap::<BoundaryArchetype, Vec<usize>>::new();
    for (idx, map) in aggregated.iter().enumerate() {
        for &arch in map.keys() {
            by_archetype.entry(arch).or_default().push(idx);
        }
    }

    for (arch, idxs) in by_archetype {
        if idxs.len() < 2 {
            continue;
        }
        for i in 0..idxs.len() {
            for j in (i + 1)..idxs.len() {
                let a = idxs[i];
                let b = idxs[j];
                if prod_methods[a].lower_path == prod_methods[b].lower_path {
                    continue;
                }
                if callees_of[a].contains(&b) || callees_of[b].contains(&a) {
                    continue;
                }
                // Skip if either delegates to another boundary of the same archetype (it's a caller,
                // not a parallel re-implementation).
                if calls_other_archetype_member(a, arch, &aggregated, callees_of, prod_methods)
                    || calls_other_archetype_member(b, arch, &aggregated, callees_of, prod_methods)
                {
                    continue;
                }
                let key = (arch, a.min(b), a.max(b));
                if seen_pair_keys.contains(&key) {
                    continue;
                }
                let guards_a = &aggregated[a][&arch];
                let guards_b = &aggregated[b][&arch];
                if let Some(pair) = build_drifted_pair(
                    arch,
                    a,
                    b,
                    guards_a,
                    guards_b,
                    2,
                    None,
                    prod_methods,
                    callers_of,
                ) && seen_pair_keys.insert(key)
                {
                    pairs.push(pair);
                }
            }
        }
    }

    pairs.sort_by(|a, b| {
        b.shared_twin_leaf
            .is_some()
            .cmp(&a.shared_twin_leaf.is_some())
            .then_with(|| {
                b.canonical_only_guards
                    .len()
                    .cmp(&a.canonical_only_guards.len())
            })
            .then_with(|| a.archetype.cmp(&b.archetype))
            .then_with(|| a.drifted.file_path.cmp(&b.drifted.file_path))
    });
    pairs.truncate(MAX_DRIFTED_BOUNDARY_PAIRS);
    pairs
}

#[allow(clippy::too_many_arguments)]
fn build_drifted_pair(
    archetype: BoundaryArchetype,
    a: usize,
    b: usize,
    guards_a: &BTreeSet<&'static str>,
    guards_b: &BTreeSet<&'static str>,
    min_missing_guards: usize,
    shared_twin_leaf: Option<String>,
    prod_methods: &[ProdMethod<'_>],
    callers_of: &[Vec<usize>],
) -> Option<DriftedBoundaryPair> {
    let a_only: Vec<String> = guards_a
        .difference(guards_b)
        .map(|s| (*s).to_string())
        .collect();
    let b_only: Vec<String> = guards_b
        .difference(guards_a)
        .map(|s| (*s).to_string())
        .collect();

    if a_only.len().max(b_only.len()) < min_missing_guards {
        return None;
    }

    // Choose canonical = stronger guard set (breaking ties by higher adoption / non-private name).
    let a_score = (
        guards_a.len(),
        !prod_methods[a].method.name.starts_with('_'),
        callers_of[a]
            .len()
            .max(prod_methods[a].method.real_ref_count),
    );
    let b_score = (
        guards_b.len(),
        !prod_methods[b].method.name.starts_with('_'),
        callers_of[b]
            .len()
            .max(prod_methods[b].method.real_ref_count),
    );

    let (canonical_idx, drifted_idx, canonical_only, drifted_only) = if a_score >= b_score {
        (a, b, a_only, b_only)
    } else {
        (b, a, b_only, a_only)
    };

    if canonical_only.len() < min_missing_guards {
        return None;
    }

    Some(DriftedBoundaryPair {
        archetype,
        canonical: prod_methods[canonical_idx].method_ref.clone(),
        drifted: prod_methods[drifted_idx].method_ref.clone(),
        canonical_only_guards: canonical_only,
        drifted_only_guards: drifted_only,
        shared_twin_leaf,
    })
}

fn same_file_ancestors(
    start: usize,
    prod_methods: &[ProdMethod<'_>],
    callers_of: &[Vec<usize>],
    max_hops: usize,
) -> Vec<usize> {
    let file = &prod_methods[start].lower_path;
    let mut result = vec![start];
    let mut frontier = vec![start];
    let mut visited = HashSet::from([start]);
    for _ in 0..max_hops {
        let mut next = Vec::new();
        for &node in &frontier {
            for &caller in &callers_of[node] {
                if &prod_methods[caller].lower_path == file && visited.insert(caller) {
                    result.push(caller);
                    next.push(caller);
                }
            }
        }
        frontier = next;
    }
    result
}

fn calls_other_archetype_member(
    idx: usize,
    arch: BoundaryArchetype,
    aggregated: &[BTreeMap<BoundaryArchetype, BTreeSet<&'static str>>],
    callees_of: &[Vec<usize>],
    prod_methods: &[ProdMethod<'_>],
) -> bool {
    callees_of[idx].iter().any(|&callee| {
        prod_methods[callee].lower_path != prod_methods[idx].lower_path
            && aggregated[callee].contains_key(&arch)
    })
}

fn detect_sink_families(
    file: &FileRecord,
    method: &MethodRecord,
    code_only: &str,
) -> Vec<SinkFamily> {
    let mut sinks = Vec::new();
    match method.language.as_str() {
        "python" => {
            if code_only.contains("urllib.request.urlopen(")
                || (file.source.contains("urllib") && contains_call(code_only, "urlopen"))
            {
                sinks.push(SinkFamily::PythonUrllibHttp);
            }
            if [
                "requests.get(",
                "requests.post(",
                "requests.put(",
                "requests.delete(",
                "requests.request(",
            ]
            .iter()
            .any(|pat| code_only.contains(pat))
            {
                sinks.push(SinkFamily::PythonRequestsHttp);
            }
            if ["httpx.get(", "httpx.post(", "httpx.request("]
                .iter()
                .any(|pat| code_only.contains(pat))
            {
                sinks.push(SinkFamily::PythonHttpxHttp);
            }
            if [
                "subprocess.run(",
                "subprocess.check_output(",
                "subprocess.check_call(",
            ]
            .iter()
            .any(|pat| code_only.contains(pat))
                || (code_only.contains("subprocess.Popen(") && code_only.contains(".communicate("))
            {
                sinks.push(SinkFamily::PythonSubprocessRun);
            }
        }
        "typescript" | "javascript" => {
            // Check only the method body (after the first `{` or `=>`) so a method literally
            // named `async fetch(request: Request)` is not mistaken for a global `fetch()` call.
            let body_only = code_only
                .find('{')
                .map(|pos| &code_only[pos + 1..])
                .or_else(|| code_only.find("=>").map(|pos| &code_only[pos + 2..]))
                .unwrap_or(code_only);
            if contains_standalone_call(body_only, "fetch") {
                sinks.push(SinkFamily::JsTsFetchHttp);
            }
            if [
                "execFile(",
                "execFileSync(",
                "spawnSync(",
                "execSync(",
                "child_process.exec(",
            ]
            .iter()
            .any(|pat| code_only.contains(pat))
            {
                sinks.push(SinkFamily::JsTsChildProcess);
            }
        }
        "rust" if code_only.contains("Command::new(") => {
            sinks.push(SinkFamily::RustProcessCommand);
        }
        _ => {}
    }
    sinks
}

fn extract_wrapper_policies(
    language: &str,
    raw_source: &str,
    code_only: &str,
) -> BTreeSet<&'static str> {
    let mut policies = BTreeSet::new();
    let lower_raw = raw_source.to_lowercase();
    let lower_code = code_only.to_lowercase();

    if lower_code.contains("max_bytes")
        || lower_code.contains("max_response_bytes")
        || lower_code.contains("maxbytes")
        || (lower_code.contains(".read(") && lower_code.contains("+ 1"))
    {
        policies.insert("size_cap");
    }
    if raw_source.contains("IncompleteRead")
        || (lower_raw.contains("content-length")
            && (lower_code.contains("< expected") || lower_code.contains("incompleteread")))
    {
        policies.insert("truncation_guard");
    }
    if lower_code.contains("timeout")
        || raw_source.contains("AbortSignal")
        || raw_source.contains("AbortController")
    {
        policies.insert("timeout");
    }
    if lower_code.contains("redact") || lower_code.contains("sanitize") {
        policies.insert("credential_redaction");
    }
    if raw_source.contains("ReachError")
        || raw_source.contains("CommandFailed")
        || raw_source.contains("tagError")
        || raw_source.contains("UPSTREAM_BROKEN")
        || raw_source.contains("RATE_LIMITED")
        || (language == "typescript"
            && raw_source.contains("response.ok")
            && raw_source.contains("throw"))
        || (language == "rust" && code_only.contains("Err(") && code_only.contains(".status()"))
    {
        policies.insert("error_classification");
    }
    if raw_source.contains("windows_hidden_kwargs")
        || raw_source.contains("CREATE_NO_WINDOW")
        || raw_source.contains("session_env")
        || raw_source.contains("install_env")
        || lower_code.contains("sandbox")
        || raw_source.contains("AppContainer")
        || raw_source.contains("bwrap")
    {
        policies.insert("sandbox_or_process_isolation");
    }
    if raw_source.contains("normalize_public_http_url")
        || raw_source.contains("host_matches")
        || raw_source.contains("_validate_api_url")
        || raw_source.contains("_assert_safe_public_url")
        || raw_source.contains("isWithin")
    {
        policies.insert("url_or_path_validation");
    }

    policies
}

fn extract_boundary_archetypes(
    language: &str,
    raw_source: &str,
    code_only: &str,
) -> Vec<(BoundaryArchetype, BTreeSet<&'static str>)> {
    let mut out = Vec::new();
    let lower_raw = raw_source.to_lowercase();
    let lower_code = code_only.to_lowercase();
    let rejects = has_rejection_statement(language, code_only);

    // 1. URL / SSRF validation boundary
    let parses_url = code_only.contains("urlparse(")
        || code_only.contains("urlsplit(")
        || code_only.contains("new URL(")
        || code_only.contains("Url::parse(");
    if parses_url && rejects {
        let mut guards = BTreeSet::new();
        if lower_raw.contains("\"http\"") && lower_raw.contains("\"https\"")
            || lower_raw.contains("'http'") && lower_raw.contains("'https'")
            || lower_raw.contains("http:") && lower_raw.contains("https:")
        {
            guards.insert("scheme_allowlist");
        }
        if lower_code.contains("ipaddress")
            || lower_code.contains("inet_aton")
            || lower_code.contains("_literal_ip")
            || lower_code.contains("_is_private_ip")
        {
            guards.insert("ip_literal_parsing");
        }
        if lower_code.contains("is_global") {
            guards.insert("non_global_ip_check");
            guards.insert("private_ip_check");
        } else if lower_code.contains("is_private")
            || lower_code.contains("is_loopback")
            || lower_code.contains("_is_private_ip")
        {
            guards.insert("private_ip_check");
        }
        if lower_raw.contains("localhost")
            || lower_code.contains("blocked_hosts")
            || lower_code.contains("blocked_public_fetch_hosts")
        {
            guards.insert("blocked_internal_hosts");
        }
        if lower_raw.contains(".internal")
            || lower_raw.contains(".local\"")
            || lower_raw.contains(".local'")
            || lower_raw.contains(".localdomain")
            || lower_raw.contains(".home.arpa")
            || lower_raw.contains(".lan\"")
            || lower_raw.contains(".lan'")
            || lower_code.contains("blocked_public_fetch_suffixes")
        {
            guards.insert("blocked_internal_suffixes");
        }
        if lower_code.contains(".username") || lower_code.contains(".password") {
            guards.insert("userinfo_rejection");
        }
        if lower_code.contains("isspace")
            || lower_raw.contains("0x20")
            || lower_raw.contains("0x7f")
        {
            guards.insert("control_char_rejection");
        }
        if raw_source.contains("\"\\\\\"")
            || raw_source.contains("'\\\\'")
            || raw_source.contains("\"%\"")
            || raw_source.contains("'%'")
        {
            guards.insert("backslash_or_percent_rejection");
        }
        if lower_raw.contains("idna") {
            guards.insert("idna_normalization");
        }
        let has_ssrf_denylist_anchor = guards.contains("ip_literal_parsing")
            || guards.contains("private_ip_check")
            || guards.contains("non_global_ip_check")
            || guards.contains("blocked_internal_suffixes")
            || (guards.contains("scheme_allowlist") && guards.contains("blocked_internal_hosts"));
        let is_loopback_allowlist = lower_raw.contains("127.0.0.1")
            && lower_raw.contains("localhost")
            && !lower_code.contains("blocked")
            && !guards.contains("ip_literal_parsing")
            && !guards.contains("private_ip_check");
        if guards.len() >= 2 && has_ssrf_denylist_anchor && !is_loopback_allowlist {
            out.push((BoundaryArchetype::UrlSsrf, guards));
        }
    }

    // 2. Path-containment validation boundary
    let resolves_path = code_only.contains("path.resolve(")
        || code_only.contains("realpath(")
        || code_only.contains("canonicalize(")
        || code_only.contains(".resolve(");
    let checks_containment = code_only.contains("startsWith(")
        || code_only.contains("starts_with(")
        || code_only.contains("is_relative_to(")
        || code_only.contains("path.relative(");
    if resolves_path && checks_containment && rejects {
        let mut guards = BTreeSet::new();
        guards.insert("canonical_containment_check");
        if lower_code.contains("symlink")
            || lower_code.contains("is_symlink")
            || lower_code.contains("lstat")
        {
            guards.insert("symlink_rejection");
        }
        if raw_source.contains("\\0") || raw_source.contains("\\x00") {
            guards.insert("null_byte_rejection");
        }
        if raw_source.contains("\"..\"") || raw_source.contains("'..'") {
            guards.insert("dotdot_rejection");
        }
        if code_only.contains("path.sep") || raw_source.contains("os.sep") {
            guards.insert("separator_boundary_check");
        }
        if guards.len() >= 2 {
            out.push((BoundaryArchetype::PathContainment, guards));
        }
    }

    // 3. Auth-header parsing boundary
    let reads_auth_header = (lower_raw.contains("authorization") && lower_raw.contains("bearer"))
        || lower_raw.contains("x-api-key")
        || lower_raw.contains("x-figma-token");
    if reads_auth_header && (code_only.contains("headers") || lower_code.contains("header")) {
        let mut guards = BTreeSet::new();
        if lower_raw.contains("bearer") {
            guards.insert("bearer_prefix_parse");
        }
        if code_only.contains("Array.isArray") || code_only.contains("isinstance(") {
            guards.insert("multi_value_header_handling");
        }
        if lower_code.contains("timing_safe")
            || lower_code.contains("timingsafeequal")
            || lower_code.contains("compare_digest")
        {
            guards.insert("timing_safe_compare");
        }
        if lower_code.contains(".trim()") || lower_code.contains(".strip()") {
            guards.insert("whitespace_normalization");
        }
        if guards.len() >= 2 {
            out.push((BoundaryArchetype::AuthHeaderParsing, guards));
        }
    }

    out
}

fn extract_helper_guard_contributions(
    raw_source: &str,
    code_only: &str,
) -> BTreeMap<BoundaryArchetype, BTreeSet<&'static str>> {
    let mut map = BTreeMap::<BoundaryArchetype, BTreeSet<&'static str>>::new();
    let lower_code = code_only.to_lowercase();
    let mut url_guards = BTreeSet::new();
    if lower_code.contains("ipaddress") || lower_code.contains("inet_aton") {
        url_guards.insert("ip_literal_parsing");
    }
    if lower_code.contains("is_global") {
        url_guards.insert("non_global_ip_check");
        url_guards.insert("private_ip_check");
    } else if lower_code.contains("is_private") || lower_code.contains("is_loopback") {
        url_guards.insert("private_ip_check");
    }
    if raw_source.contains(".internal") || raw_source.contains(".local") {
        url_guards.insert("blocked_internal_suffixes");
    }
    if !url_guards.is_empty() {
        map.insert(BoundaryArchetype::UrlSsrf, url_guards);
    }
    map
}

fn has_rejection_statement(language: &str, code_only: &str) -> bool {
    match language {
        "python" => contains_identifier(code_only, "raise"),
        "typescript" | "javascript" | "kotlin" => contains_identifier(code_only, "throw"),
        "rust" => code_only.contains("Err(") || contains_identifier(code_only, "bail"),
        "go" => code_only.contains("errors.New(") || code_only.contains("fmt.Errorf("),
        _ => false,
    }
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

fn is_generic_instance_method(pm: &ProdMethod<'_>) -> bool {
    let first_line = pm.method.source.lines().next().unwrap_or("");
    let is_instance = match pm.method.language.as_str() {
        "python" => first_line.contains("(self") || first_line.contains("(cls"),
        "rust" => first_line.contains("&self") || first_line.contains("&mut self"),
        "typescript" | "javascript" => {
            !first_line.trim_start().starts_with("function ")
                && !first_line.trim_start().starts_with("export function ")
                && !first_line.trim_start().starts_with("async function ")
                && !first_line
                    .trim_start()
                    .starts_with("export async function ")
                && !first_line.trim_start().starts_with("const ")
                && !first_line.trim_start().starts_with("export const ")
        }
        _ => false,
    };
    if !is_instance {
        return false;
    }
    matches!(
        pm.method.name.as_str(),
        "read"
            | "write"
            | "get"
            | "post"
            | "put"
            | "delete"
            | "run"
            | "open"
            | "close"
            | "send"
            | "load"
            | "save"
            | "exec"
            | "call"
            | "handle"
            | "fetch"
    )
}

fn is_private_single_file_helper(pm: &ProdMethod<'_>) -> bool {
    match pm.method.language.as_str() {
        "python" => pm.method.name.starts_with('_'),
        "typescript" | "javascript" => {
            let trimmed = pm.method.source.trim_start();
            !trimmed.starts_with("export ")
        }
        "rust" => {
            let trimmed = pm.method.source.trim_start();
            !trimmed.starts_with("pub ") && !trimmed.starts_with("pub(")
        }
        _ => false,
    }
}

fn looks_like_json_only_wrapper(raw_source: &str, code_only: &str) -> bool {
    let lower_name_or_code = code_only.to_lowercase();
    (lower_name_or_code.contains("fetchjson")
        || lower_name_or_code.contains(".json()")
        || lower_name_or_code.contains("json.loads("))
        && !raw_source.contains("createWriteStream")
        && !raw_source.contains("arrayBuffer")
}

fn looks_like_binary_stream_download(raw_source: &str, code_only: &str) -> bool {
    code_only.contains("createWriteStream")
        || code_only.contains("getReader(")
        || code_only.contains("arrayBuffer(")
        || raw_source.contains("\"wb\"")
        || raw_source.contains("'wb'")
}

fn looks_like_head_probe(raw_source: &str) -> bool {
    raw_source.contains("method=\"HEAD\"")
        || raw_source.contains("method='HEAD'")
        || raw_source.contains("method: \"HEAD\"")
        || raw_source.contains("method: 'HEAD'")
}

fn contains_call(code_only: &str, fn_name: &str) -> bool {
    let needle = format!("{fn_name}(");
    let bytes = code_only.as_bytes();
    let mut pos = 0;
    while let Some(found) = code_only[pos..].find(&needle) {
        let abs = pos + found;
        let prev_ok = abs == 0 || !is_ident_byte(bytes[abs - 1]);
        if prev_ok {
            return true;
        }
        pos = abs + needle.len();
    }
    false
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
    use crate::analyzer::core::dossier::twins::build_structural_twin_index;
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
    fn detects_bypassed_central_http_wrapper_with_missing_policies() {
        let run_src = r#"
import http.client
import urllib.request

def http_request(url: str, *, timeout: float, max_bytes: int = 1024) -> bytes:
    req = urllib.request.Request(url)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read(max_bytes + 1)
        declared = resp.headers.get("Content-Length", "")
        if declared.isdigit() and len(body) < int(declared):
            raise http.client.IncompleteRead(body)
    if len(body) > max_bytes:
        raise ReachError("UPSTREAM_BROKEN", "too large")
    return body
"#;
        let caller_a = "def fetch_a():\n    return http_request('https://a.example', timeout=5)\n";
        let caller_b = "def fetch_b():\n    return http_request('https://b.example', timeout=5)\n";
        let bypass_src = r#"
import urllib.request

def read_raw(url: str, timeout: float = 30) -> str:
    req = urllib.request.Request(url)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read(1024 + 1)
    if len(body) > 1024:
        raise ValueError("too large")
    return body.decode("utf-8")
"#;
        let mut f_run = parse_source_checked("pkg/runtime/run.py", run_src.as_bytes()).unwrap();
        let f_a = parse_source_checked("pkg/channels/a.py", caller_a.as_bytes()).unwrap();
        let f_b = parse_source_checked("pkg/channels/b.py", caller_b.as_bytes()).unwrap();
        let f_bypass = parse_source_checked("pkg/channels/web.py", bypass_src.as_bytes()).unwrap();
        add_ref(&mut f_run, "http_request", "pkg/channels/a.py", 2);
        add_ref(&mut f_run, "http_request", "pkg/channels/b.py", 2);

        let files = vec![f_run, f_a, f_b, f_bypass];
        let by_lower: HashMap<String, usize> = files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let idx = build_boundary_index(&files, &by_lower, &HashSet::new(), &HashMap::new());
        assert_eq!(idx.bypassed_wrappers.len(), 1);
        let cluster = &idx.bypassed_wrappers[0];
        assert_eq!(cluster.canonical.method_name, "http_request");
        assert_eq!(cluster.bypasses.len(), 1);
        assert_eq!(cluster.bypasses[0].method.method_name, "read_raw");
        assert!(
            cluster.bypasses[0]
                .missing_policies
                .iter()
                .any(|p| p == "truncation_guard")
        );
    }

    #[test]
    fn skips_binary_stream_download_when_canonical_wrapper_is_json_only() {
        let fetch_json_src = r#"
export async function fetchJSON(url: string, opts: { redactFromResponseBody?: string[] }) {
  const response = await fetch(url);
  if (!response.ok) {
    throw new Error("bad status");
  }
  return response.json();
}
"#;
        let caller_a = "export async function a() { return fetchJSON('https://a.example', {}); }\n";
        let caller_b = "export async function b() { return fetchJSON('https://b.example', {}); }\n";
        let download_src = r#"
export async function downloadImage(url: string, dest: string) {
  const response = await fetch(url);
  const writer = fs.createWriteStream(dest);
  const reader = response.body?.getReader();
  return { writer, reader };
}
"#;
        let mut f_json =
            parse_source_checked("src/utils/fetch-json.ts", fetch_json_src.as_bytes()).unwrap();
        let f_a = parse_source_checked("src/services/a.ts", caller_a.as_bytes()).unwrap();
        let f_b = parse_source_checked("src/services/b.ts", caller_b.as_bytes()).unwrap();
        let f_dl = parse_source_checked("src/utils/common.ts", download_src.as_bytes()).unwrap();
        add_ref(&mut f_json, "fetchJSON", "src/services/a.ts", 1);
        add_ref(&mut f_json, "fetchJSON", "src/services/b.ts", 1);

        let files = vec![f_json, f_a, f_b, f_dl];
        let by_lower: HashMap<String, usize> = files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let idx = build_boundary_index(&files, &by_lower, &HashSet::new(), &HashMap::new());
        assert!(
            idx.bypassed_wrappers.is_empty(),
            "binary stream downloader must not be flagged as bypassing fetchJSON: {:?}",
            idx.bypassed_wrappers
        );
    }

    #[test]
    fn detects_drifted_parallel_ssrf_boundary_seeded_by_twin_leaf() {
        let url_src = r#"
import ipaddress
import socket
from urllib.parse import urlsplit

_BLOCKED_PUBLIC_FETCH_HOSTS = {"localhost", "metadata.google.internal"}
_BLOCKED_PUBLIC_FETCH_SUFFIXES = (".internal", ".local", ".lan")

def _literal_ip_address(host: str):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    try:
        packed = socket.inet_aton(host)
    except OSError:
        return None
    return ipaddress.IPv4Address(packed)

def normalize_public_http_url(url: str) -> str:
    candidate = str(url or "").strip()
    if not candidate or "\\" in candidate or any(c.isspace() or ord(c) < 0x20 for c in candidate):
        raise ValueError("bad url")
    parsed = urlsplit(candidate)
    host = (parsed.hostname or "").lower().rstrip(".")
    literal = _literal_ip_address(host)
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or parsed.username is not None
        or parsed.password is not None
        or "%" in host
        or host in _BLOCKED_PUBLIC_FETCH_HOSTS
        or host.endswith(_BLOCKED_PUBLIC_FETCH_SUFFIXES)
        or (literal is not None and not literal.is_global)
    ):
        raise ValueError("blocked")
    return parsed.geturl()
"#;
        let transcribe_src = r#"
import ipaddress
import socket
from urllib.parse import urlparse

_BLOCKED_HOSTS = {"localhost"}

def _literal_ip(host: str):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    try:
        packed = socket.inet_aton(host)
    except OSError:
        return None
    return ipaddress.IPv4Address(packed)

def _is_private_ip(value: str) -> bool:
    ip = _literal_ip(value)
    if ip is None:
        return False
    return ip.is_private or ip.is_loopback

def _assert_safe_public_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise RuntimeError("blocked")
    if "\\" in url or "%" in url:
        raise RuntimeError("blocked")
    host = (parsed.hostname or "").encode("idna").decode("ascii").lower()
    if host in _BLOCKED_HOSTS or host.endswith(".localhost"):
        raise RuntimeError("blocked")
    if _is_private_ip(host):
        raise RuntimeError("blocked")
"#;
        let mut f_url =
            parse_source_checked("agent_reach/utils/url.py", url_src.as_bytes()).unwrap();
        let mut f_tr =
            parse_source_checked("agent_reach/transcribe.py", transcribe_src.as_bytes()).unwrap();
        add_ref(
            &mut f_url,
            "_literal_ip_address",
            "agent_reach/utils/url.py",
            27,
        );
        add_ref(&mut f_tr, "_literal_ip", "agent_reach/transcribe.py", 21);
        add_ref(&mut f_tr, "_is_private_ip", "agent_reach/transcribe.py", 35);

        let files = vec![f_url, f_tr];
        let by_lower: HashMap<String, usize> = files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let twins = build_structural_twin_index(&files, &HashSet::new());
        let idx = build_boundary_index(&files, &by_lower, &HashSet::new(), &twins);
        assert_eq!(idx.drifted_boundaries.len(), 1);
        let pair = &idx.drifted_boundaries[0];
        assert_eq!(pair.archetype, BoundaryArchetype::UrlSsrf);
        assert_eq!(pair.canonical.method_name, "normalize_public_http_url");
        assert_eq!(pair.drifted.method_name, "_assert_safe_public_url");
        assert!(pair.shared_twin_leaf.is_some());
        assert!(
            pair.canonical_only_guards
                .iter()
                .any(|g| g == "userinfo_rejection")
        );
        assert!(
            pair.canonical_only_guards
                .iter()
                .any(|g| g == "blocked_internal_suffixes")
        );
    }

    #[test]
    fn skips_loopback_allowlist_validator_from_ssrf_boundary_drift() {
        let url_src = r#"
import ipaddress
from urllib.parse import urlsplit

def normalize_public_http_url(url: str) -> str:
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    ip = ipaddress.ip_address(host)
    if parsed.scheme not in {"http", "https"} or parsed.username is not None or not ip.is_global:
        raise ValueError("blocked")
    return parsed.geturl()
"#;
        let cdp_src = r#"
from urllib.parse import urlsplit

def validate_cdp(value: str) -> str:
    u = urlsplit(value)
    valid = u.scheme == "http" and u.hostname in {"localhost", "127.0.0.1", "::1"} and not u.username and not u.password
    if not valid:
        raise ValueError("CDP must be a loopback HTTP address")
    return value.rstrip("/")
"#;
        let files = vec![
            parse_source_checked("pkg/utils/url.py", url_src.as_bytes()).unwrap(),
            parse_source_checked("pkg/runtime/onboarding.py", cdp_src.as_bytes()).unwrap(),
        ];
        let by_lower: HashMap<String, usize> = files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let idx = build_boundary_index(&files, &by_lower, &HashSet::new(), &HashMap::new());
        assert!(
            idx.drifted_boundaries.is_empty(),
            "loopback allowlist must not be paired against public SSRF denylist: {:?}",
            idx.drifted_boundaries
        );
    }

    #[test]
    #[ignore = "set SNIFF_BOUNDARY_AUDIT_REPO to audit real repositories at $0 LLM cost"]
    fn live_repository_audits_bypassed_wrappers_and_drifted_boundaries() {
        let repo = std::env::var("SNIFF_BOUNDARY_AUDIT_REPO")
            .expect("set SNIFF_BOUNDARY_AUDIT_REPO to a local repository path");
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
        let twins = build_structural_twin_index(&parsed, &HashSet::new());
        let idx = build_boundary_index(&parsed, &by_lower, &HashSet::new(), &twins);
        println!("=== BOUNDARY AUDIT: {repo} ({} files) ===", parsed.len());
        println!("Bypassed wrappers ({}):", idx.bypassed_wrappers.len());
        for c in &idx.bypassed_wrappers {
            println!(
                "  [{}] canonical {}:{}::{} (files={}, policies={:?})",
                c.sink.label(),
                short_path_tail(&c.canonical.file_path),
                c.canonical.start_line,
                c.canonical.method_name,
                c.canonical_caller_files,
                c.canonical_policies
            );
            for b in &c.bypasses {
                println!(
                    "    -> bypass {}:{}::{} missing={:?}",
                    short_path_tail(&b.method.file_path),
                    b.method.start_line,
                    b.method.method_name,
                    b.missing_policies
                );
            }
        }
        println!(
            "Drifted parallel boundaries ({}):",
            idx.drifted_boundaries.len()
        );
        for p in &idx.drifted_boundaries {
            println!(
                "  [{}] canonical {}:{}::{} vs drifted {}:{}::{} leaf={:?}",
                p.archetype.label(),
                short_path_tail(&p.canonical.file_path),
                p.canonical.start_line,
                p.canonical.method_name,
                short_path_tail(&p.drifted.file_path),
                p.drifted.start_line,
                p.drifted.method_name,
                p.shared_twin_leaf
            );
            println!(
                "    canonical_only={:?} | drifted_only={:?}",
                p.canonical_only_guards, p.drifted_only_guards
            );
        }
        println!(
            "External-call policy outliers ({}):",
            idx.policy_outliers.len()
        );
        for g in &idx.policy_outliers {
            println!(
                "  [{}] policy={} ({}/{}) outliers={:?}",
                g.sink.label(),
                g.policy,
                g.enforcing_sites.len(),
                g.total_sites,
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
    }

    #[test]
    fn detects_sibling_external_call_missing_timeout_and_status_check() {
        let f1 = "export async function fetchUsers(url: string) { const res = await fetch(url, { signal: AbortSignal.timeout(5000) }); if (!res.ok) throw new Error('bad'); return res.json(); }\n";
        let f2 = "export async function fetchOrders(url: string) { const res = await fetch(url, { signal: AbortSignal.timeout(5000) }); if (!res.ok) throw new Error('bad'); return res.json(); }\n";
        let f3 = "export async function fetchBilling(url: string) { const res = await fetch(url, { signal: AbortSignal.timeout(5000) }); if (!res.ok) throw new Error('bad'); return res.json(); }\n";
        let f4 = "export async function fetchAudit(url: string) { const res = await fetch(url); return res.json(); }\n";
        let files = vec![
            parse_source_checked("src/api/users.ts", f1.as_bytes()).unwrap(),
            parse_source_checked("src/api/orders.ts", f2.as_bytes()).unwrap(),
            parse_source_checked("src/api/billing.ts", f3.as_bytes()).unwrap(),
            parse_source_checked("src/api/audit.ts", f4.as_bytes()).unwrap(),
        ];
        let by_lower: HashMap<String, usize> = files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let idx = build_boundary_index(&files, &by_lower, &HashSet::new(), &HashMap::new());
        let policies: BTreeSet<&str> = idx.policy_outliers.iter().map(|g| g.policy).collect();
        assert!(
            policies.contains("timeout"),
            "got {:?}",
            idx.policy_outliers
        );
        assert!(
            policies.contains("status_check"),
            "got {:?}",
            idx.policy_outliers
        );
        assert!(
            idx.policy_outliers
                .iter()
                .all(|g| g.outliers.len() == 1 && g.outliers[0].method_name == "fetchAudit")
        );
    }

    #[test]
    fn edge_handler_method_named_fetch_is_not_mistaken_for_global_fetch_call() {
        let f1 = "export async function fetchUsers(url: string) { const res = await fetch(url, { signal: AbortSignal.timeout(5000) }); if (!res.ok) throw new Error('bad'); return res.json(); }\n";
        let f2 = "export async function fetchOrders(url: string) { const res = await fetch(url, { signal: AbortSignal.timeout(5000) }); if (!res.ok) throw new Error('bad'); return res.json(); }\n";
        let f3 = "export async function fetchBilling(url: string) { const res = await fetch(url, { signal: AbortSignal.timeout(5000) }); if (!res.ok) throw new Error('bad'); return res.json(); }\n";
        let edge = "export class EdgeServer { async fetch(request: Request): Promise<Response> { return this.app.fetch(request); } }\n";
        let files = vec![
            parse_source_checked("src/api/users.ts", f1.as_bytes()).unwrap(),
            parse_source_checked("src/api/orders.ts", f2.as_bytes()).unwrap(),
            parse_source_checked("src/api/billing.ts", f3.as_bytes()).unwrap(),
            parse_source_checked("src/edge/index.ts", edge.as_bytes()).unwrap(),
        ];
        let by_lower: HashMap<String, usize> = files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let idx = build_boundary_index(&files, &by_lower, &HashSet::new(), &HashMap::new());
        assert!(
            idx.policy_outliers.is_empty(),
            "method named `fetch` delegating to `this.app.fetch` must not be treated as global fetch(): {:?}",
            idx.policy_outliers
        );
    }
}
