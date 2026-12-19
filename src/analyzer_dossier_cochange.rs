use super::state_machines::StateMachineFinding;
use super::twins::{StructuralTwin, TwinKind, TwinMethodKey};
use super::{DossierRepositoryIndex, is_test_path};
use crate::roles::{FileRole, classify_file_role};
use crate::symbol_graph::SymbolGraph;
use crate::types::{FileRecord, MethodRecord};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::process::Command;

const MAX_GIT_COMMITS: usize = 250;
const MAX_FILES_PER_COMMIT: usize = 20;
const MIN_STRUCTURAL_COCHANGE_COMMITS: usize = 3;
const MIN_STRUCTURAL_CONFIDENCE_PCT: usize = 40;
const MIN_PURE_COCHANGE_COMMITS: usize = 6;
const MIN_PURE_JACCARD_PCT: usize = 70;
const MAX_COCHANGE_COUPLINGS: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum CoChangeReason {
    StructuralTwin {
        method_pairs: Vec<String>,
        has_guard_drift: bool,
    },
    ScatteredStateMachine {
        fields: Vec<String>,
    },
    HiddenMirrorCoupling,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CoChangeCoupling {
    pub(super) file_a: String,
    pub(super) file_b: String,
    pub(super) cochange_commits: usize,
    pub(super) commits_a: usize,
    pub(super) commits_b: usize,
    pub(super) confidence_pct: usize,
    pub(super) jaccard_pct: usize,
    pub(super) reason: CoChangeReason,
    pub(super) focus_methods: Vec<(String, String, usize)>, // (file_path, method_name, start_line)
}

impl CoChangeCoupling {
    pub(super) fn render_dossier_note(&self, current_lower_path: &str) -> String {
        let peer = if self.file_a.to_lowercase() == current_lower_path {
            &self.file_b
        } else {
            &self.file_a
        };
        let reason_text = match &self.reason {
            CoChangeReason::StructuralTwin {
                method_pairs,
                has_guard_drift,
            } => {
                let kind = if *has_guard_drift {
                    "diverging guard-drift twin(s)"
                } else {
                    "cross-file structural twin(s)"
                };
                format!("shares {kind} [{}]", method_pairs.join(", "))
            }
            CoChangeReason::ScatteredStateMachine { fields } => {
                format!(
                    "shares scattered workflow state field(s) [{}]",
                    fields.join(", ")
                )
            }
            CoChangeReason::HiddenMirrorCoupling => {
                "has no direct import edge yet moves in lockstep across git history".to_string()
            }
        };
        format!(
            "empirical shotgun-surgery signal (git co-change): this file changed together with `{}` in {} of the last {} commits ({}% co-change confidence, {}% symmetric Jaccard) and {}",
            short_path_tail(peer),
            self.cochange_commits,
            MAX_GIT_COMMITS,
            self.confidence_pct,
            self.jaccard_pct,
            reason_text
        )
    }
}

#[derive(Debug, Default)]
pub(super) struct CoChangeIndex {
    pub(super) couplings: Vec<CoChangeCoupling>,
    pub(super) by_method: HashMap<(String, String, usize), Vec<String>>,
}

pub(super) fn build_cochange_index(
    graph: &SymbolGraph,
    file_records: &[FileRecord],
    twins_by_method: &HashMap<TwinMethodKey, Vec<StructuralTwin>>,
    state_machines_by_method: &HashMap<(String, String, usize), Vec<StateMachineFinding>>,
) -> CoChangeIndex {
    if graph.project_root.trim().is_empty() || file_records.len() < 2 {
        return CoChangeIndex::default();
    }
    let Some(commits) = load_recent_git_commits(Path::new(&graph.project_root), file_records)
    else {
        return CoChangeIndex::default();
    };
    build_cochange_index_from_commits(
        graph,
        file_records,
        &commits,
        twins_by_method,
        state_machines_by_method,
    )
}

pub(super) fn build_cochange_index_from_commits(
    graph: &SymbolGraph,
    file_records: &[FileRecord],
    commits: &[BTreeSet<String>],
    twins_by_method: &HashMap<TwinMethodKey, Vec<StructuralTwin>>,
    state_machines_by_method: &HashMap<(String, String, usize), Vec<StateMachineFinding>>,
) -> CoChangeIndex {
    if commits.is_empty() {
        return CoChangeIndex::default();
    }

    let mut path_display = HashMap::<String, String>::new();
    let mut prod_files = HashSet::<String>::new();
    for file in file_records {
        let lower = normalize_key(&file.file_path);
        path_display.insert(lower.clone(), file.file_path.clone());
        if !is_test_path(&lower)
            && !is_test_companion_path(&lower)
            && !matches!(
                classify_file_role(&file.file_path),
                FileRole::Test
                    | FileRole::Fixture
                    | FileRole::Example
                    | FileRole::Docs
                    | FileRole::Generated
            )
        {
            prod_files.insert(lower);
        }
    }

    let mut file_commits = HashMap::<String, usize>::new();
    let mut pair_cochanges = BTreeMap::<(String, String), usize>::new();

    for commit_files in commits {
        let prod_in_commit: Vec<&String> = commit_files
            .iter()
            .filter(|f| prod_files.contains(*f))
            .collect();
        if prod_in_commit.len() < 2 || prod_in_commit.len() > MAX_FILES_PER_COMMIT {
            continue;
        }
        for f in &prod_in_commit {
            *file_commits.entry((*f).clone()).or_default() += 1;
        }
        for i in 0..prod_in_commit.len() {
            for j in (i + 1)..prod_in_commit.len() {
                let a = prod_in_commit[i];
                let b = prod_in_commit[j];
                let key = ordered_pair(a, b);
                *pair_cochanges.entry(key).or_default() += 1;
            }
        }
    }

    if pair_cochanges.is_empty() {
        return CoChangeIndex::default();
    }

    // Index cross-file structural twin links by ordered file pair.
    let mut twin_links =
        BTreeMap::<(String, String), (BTreeSet<String>, bool, Vec<(String, String, usize)>)>::new();
    for ((lower_path, name, start_line), twins) in twins_by_method {
        let src_key = normalize_key(lower_path);
        let src_display = path_display
            .get(&src_key)
            .cloned()
            .unwrap_or_else(|| lower_path.clone());
        for twin in twins {
            if twin.same_file {
                continue;
            }
            let sib_key = normalize_key(&twin.sibling_file);
            if src_key == sib_key {
                continue;
            }
            let edge = ordered_pair(&src_key, &sib_key);
            let entry = twin_links.entry(edge).or_default();
            let pair_label = if name == &twin.sibling_name {
                format!("`{name}`")
            } else if name.as_str() <= twin.sibling_name.as_str() {
                format!("`{name}` <-> `{}`", twin.sibling_name)
            } else {
                format!("`{}` <-> `{name}`", twin.sibling_name)
            };
            entry.0.insert(pair_label);
            if matches!(twin.kind, TwinKind::GuardDrift) {
                entry.1 = true;
            }
            let m_a = (src_display.clone(), name.clone(), *start_line);
            if !entry.2.contains(&m_a) {
                entry.2.push(m_a);
            }
            let m_b = (
                twin.sibling_file.clone(),
                twin.sibling_name.clone(),
                twin.sibling_start_line,
            );
            if !entry.2.contains(&m_b) {
                entry.2.push(m_b);
            }
        }
    }

    // Index scattered state-machine file pairs.
    let mut state_files_by_field = BTreeMap::<String, BTreeSet<String>>::new();
    let mut state_methods_by_field_and_file =
        BTreeMap::<(String, String), Vec<(String, String, usize)>>::new();
    for ((lower_path, name, start_line), findings) in state_machines_by_method {
        let fkey = normalize_key(lower_path);
        let display = path_display
            .get(&fkey)
            .cloned()
            .unwrap_or_else(|| lower_path.clone());
        for finding in findings {
            if let StateMachineFinding::ScatteredStateField(scattered) = finding {
                let qualified_name = match &scattered.owner_type {
                    Some(owner) => format!("{owner}.{}", scattered.field_name),
                    None => scattered.field_name.clone(),
                };
                state_files_by_field
                    .entry(qualified_name.clone())
                    .or_default()
                    .insert(fkey.clone());
                let list = state_methods_by_field_and_file
                    .entry((qualified_name, fkey.clone()))
                    .or_default();
                let item = (display.clone(), name.clone(), *start_line);
                if !list.contains(&item) {
                    list.push(item);
                }
            }
        }
    }
    let mut state_links =
        BTreeMap::<(String, String), (BTreeSet<String>, Vec<(String, String, usize)>)>::new();
    for (field, files) in state_files_by_field {
        let list: Vec<String> = files.into_iter().collect();
        for i in 0..list.len() {
            for j in (i + 1)..list.len() {
                let edge = ordered_pair(&list[i], &list[j]);
                let entry = state_links.entry(edge).or_default();
                entry.0.insert(field.clone());
                if let Some(ms) =
                    state_methods_by_field_and_file.get(&(field.clone(), list[i].clone()))
                {
                    for m in ms {
                        if !entry.1.contains(m) {
                            entry.1.push(m.clone());
                        }
                    }
                }
                if let Some(ms) =
                    state_methods_by_field_and_file.get(&(field.clone(), list[j].clone()))
                {
                    for m in ms {
                        if !entry.1.contains(m) {
                            entry.1.push(m.clone());
                        }
                    }
                }
            }
        }
    }

    let mut couplings = Vec::<CoChangeCoupling>::new();
    for ((fa, fb), cochanges) in pair_cochanges {
        let commits_a = file_commits.get(&fa).copied().unwrap_or(0);
        let commits_b = file_commits.get(&fb).copied().unwrap_or(0);
        let min_commits = commits_a.min(commits_b);
        let union_commits = commits_a
            .saturating_add(commits_b)
            .saturating_sub(cochanges);
        let confidence_pct = (cochanges * 100).checked_div(min_commits).unwrap_or(0);
        let jaccard_pct = (cochanges * 100).checked_div(union_commits).unwrap_or(0);

        let display_a = path_display.get(&fa).cloned().unwrap_or_else(|| fa.clone());
        let display_b = path_display.get(&fb).cloned().unwrap_or_else(|| fb.clone());

        if let Some((pairs, has_drift, methods)) = twin_links.get(&(fa.clone(), fb.clone()))
            && cochanges >= MIN_STRUCTURAL_COCHANGE_COMMITS
            && confidence_pct >= MIN_STRUCTURAL_CONFIDENCE_PCT
        {
            couplings.push(CoChangeCoupling {
                file_a: display_a,
                file_b: display_b,
                cochange_commits: cochanges,
                commits_a,
                commits_b,
                confidence_pct,
                jaccard_pct,
                reason: CoChangeReason::StructuralTwin {
                    method_pairs: pairs.iter().take(4).cloned().collect(),
                    has_guard_drift: *has_drift,
                },
                focus_methods: methods.iter().take(6).cloned().collect(),
            });
            continue;
        }

        if let Some((fields, methods)) = state_links.get(&(fa.clone(), fb.clone()))
            && cochanges >= MIN_STRUCTURAL_COCHANGE_COMMITS
            && confidence_pct >= MIN_STRUCTURAL_CONFIDENCE_PCT
        {
            couplings.push(CoChangeCoupling {
                file_a: display_a,
                file_b: display_b,
                cochange_commits: cochanges,
                commits_a,
                commits_b,
                confidence_pct,
                jaccard_pct,
                reason: CoChangeReason::ScatteredStateMachine {
                    fields: fields.iter().take(3).cloned().collect(),
                },
                focus_methods: methods.iter().take(6).cloned().collect(),
            });
            continue;
        }

        // Pure empirical shotgun-surgery pair: only for non-hub, non-directly-importing
        // production files that move in tight lockstep (>= 6 co-changes AND >= 70% symmetric Jaccard).
        if cochanges >= MIN_PURE_COCHANGE_COMMITS
            && jaccard_pct >= MIN_PURE_JACCARD_PCT
            && !is_hub_or_barrel_path(&display_a)
            && !is_hub_or_barrel_path(&display_b)
            && !files_directly_linked(graph, file_records, &display_a, &display_b)
        {
            couplings.push(CoChangeCoupling {
                file_a: display_a,
                file_b: display_b,
                cochange_commits: cochanges,
                commits_a,
                commits_b,
                confidence_pct,
                jaccard_pct,
                reason: CoChangeReason::HiddenMirrorCoupling,
                focus_methods: Vec::new(),
            });
        }
    }

    couplings.sort_by(|a, b| {
        reason_priority(&a.reason)
            .cmp(&reason_priority(&b.reason))
            .then_with(|| b.cochange_commits.cmp(&a.cochange_commits))
            .then_with(|| b.jaccard_pct.cmp(&a.jaccard_pct))
            .then_with(|| a.file_a.cmp(&b.file_a))
    });
    couplings.truncate(MAX_COCHANGE_COUPLINGS);

    let mut by_method = HashMap::<(String, String, usize), Vec<String>>::new();
    for coupling in &couplings {
        for (mpath, mname, mline) in &coupling.focus_methods {
            let lower = mpath.to_lowercase();
            let note = coupling.render_dossier_note(&lower);
            let list = by_method.entry((lower, mname.clone(), *mline)).or_default();
            if !list.contains(&note) {
                list.push(note);
            }
        }
    }

    CoChangeIndex {
        couplings,
        by_method,
    }
}

pub(super) fn lookup_cochange_notes<'a>(
    index: &'a DossierRepositoryIndex<'_>,
    file: &FileRecord,
    method: &MethodRecord,
) -> Option<&'a [String]> {
    index
        .cochange
        .by_method
        .get(&(
            file.file_path.to_lowercase(),
            method.name.clone(),
            method.start_line,
        ))
        .map(Vec::as_slice)
}

fn load_recent_git_commits(
    project_root: &Path,
    file_records: &[FileRecord],
) -> Option<Vec<BTreeSet<String>>> {
    let output = Command::new("git")
        .args([
            "log",
            "--no-merges",
            "--name-only",
            "--pretty=format:__SNIFF_COMMIT__",
            "-n",
            &MAX_GIT_COMMITS.to_string(),
        ])
        .current_dir(project_root)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }

    // Build lookup from normalized relative path -> normalized FileRecord key.
    let root_norm = normalize_key(&project_root.to_string_lossy());
    let root_prefix = if root_norm.ends_with('/') {
        root_norm
    } else {
        format!("{root_norm}/")
    };
    let mut rel_to_record_key = HashMap::<String, String>::new();
    for file in file_records {
        let full_norm = normalize_key(&file.file_path);
        rel_to_record_key.insert(full_norm.clone(), full_norm.clone());
        if let Some(rel) = full_norm.strip_prefix(&root_prefix) {
            rel_to_record_key.insert(rel.to_string(), full_norm);
        }
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut commits = Vec::new();
    let mut current = BTreeSet::new();
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line == "__SNIFF_COMMIT__" {
            if !current.is_empty() {
                commits.push(std::mem::take(&mut current));
            }
            continue;
        }
        if line.is_empty() {
            continue;
        }
        let rel = normalize_key(line);
        if let Some(record_key) = rel_to_record_key.get(&rel) {
            current.insert(record_key.clone());
        }
    }
    if !current.is_empty() {
        commits.push(current);
    }
    Some(commits)
}

fn reason_priority(reason: &CoChangeReason) -> u8 {
    match reason {
        CoChangeReason::StructuralTwin {
            has_guard_drift: true,
            ..
        } => 0,
        CoChangeReason::StructuralTwin {
            has_guard_drift: false,
            ..
        } => 1,
        CoChangeReason::ScatteredStateMachine { .. } => 2,
        CoChangeReason::HiddenMirrorCoupling => 3,
    }
}

fn is_hub_or_barrel_path(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_lowercase();
    let basename = lower.rsplit('/').next().unwrap_or(&lower);
    let stem = basename.split('.').next().unwrap_or(basename);
    matches!(
        stem,
        "index"
            | "mod"
            | "lib"
            | "main"
            | "__init__"
            | "types"
            | "models"
            | "schema"
            | "constants"
            | "config"
            | "cli"
            | "app"
            | "server"
            | "router"
            | "routes"
    )
}

fn is_test_companion_path(lower_path: &str) -> bool {
    let base = lower_path.rsplit('/').next().unwrap_or(lower_path);
    base.contains("_tests.")
        || base.contains("_test.")
        || base.contains(".test.")
        || base.contains(".spec.")
        || base.contains("_specs.")
}

fn files_directly_linked(
    graph: &SymbolGraph,
    file_records: &[FileRecord],
    path_a: &str,
    path_b: &str,
) -> bool {
    let stem_a = file_stem_lower(path_a);
    let stem_b = file_stem_lower(path_b);
    let base_a = file_basename_lower(path_a);
    let base_b = file_basename_lower(path_b);
    let imports_target = |src_path: &str, target_stem: &str| {
        if target_stem.len() < 3 {
            return false;
        }
        graph.files.get(src_path).is_some_and(|symbols| {
            symbols.imports.iter().any(|imp| {
                let src_lower = imp.source_module.to_lowercase();
                src_lower.contains(target_stem) || imp.local_name.to_lowercase() == target_stem
            })
        })
    };
    if imports_target(path_a, &stem_b) || imports_target(path_b, &stem_a) {
        return true;
    }
    let source_mentions_peer = |src_path: &str, peer_base: &str, peer_stem: &str| {
        file_records
            .iter()
            .find(|f| f.file_path == src_path)
            .is_some_and(|f| {
                let lower_src = f.source.to_lowercase();
                lower_src.contains(&format!("\"{peer_base}\""))
                    || lower_src.contains(&format!("'{peer_base}'"))
                    || lower_src.contains(&format!("/{peer_stem}\""))
                    || lower_src.contains(&format!("/{peer_stem}'"))
                    || lower_src.contains(&format!("mod {peer_stem};"))
            })
    };
    source_mentions_peer(path_a, &base_b, &stem_b) || source_mentions_peer(path_b, &base_a, &stem_a)
}

fn file_basename_lower(path: &str) -> String {
    let norm = path.replace('\\', "/").to_lowercase();
    norm.rsplit('/').next().unwrap_or(&norm).to_string()
}

fn file_stem_lower(path: &str) -> String {
    let norm = path.replace('\\', "/").to_lowercase();
    let base = norm.rsplit('/').next().unwrap_or(&norm);
    base.split('.').next().unwrap_or(base).to_string()
}

fn normalize_key(path: &str) -> String {
    path.replace('\\', "/").to_lowercase()
}

fn ordered_pair(a: &str, b: &str) -> (String, String) {
    if a <= b {
        (a.to_string(), b.to_string())
    } else {
        (b.to_string(), a.to_string())
    }
}

fn short_path_tail(path: &str) -> String {
    let normalized = path.replace('\\', "/");
    let parts: Vec<&str> = normalized.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() <= 3 {
        parts.join("/")
    } else {
        parts[parts.len() - 3..].join("/")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_file(path: &str) -> FileRecord {
        FileRecord {
            file_path: path.to_string(),
            language: "typescript".to_string(),
            source: String::new(),
            methods: vec![],
        }
    }

    #[test]
    fn flags_structural_twin_files_that_cochange_repeatedly() {
        let files = vec![
            mk_file("worker/src/core/registry-mutations.ts"),
            mk_file("worker/src/core/platform-overrides-mutations.ts"),
        ];
        let mut twins = HashMap::new();
        twins.insert(
            (
                "worker/src/core/registry-mutations.ts".to_string(),
                "parseExpectedRevision".to_string(),
                27,
            ),
            vec![StructuralTwin {
                kind: TwinKind::Boilerplate,
                sibling_file: "worker/src/core/platform-overrides-mutations.ts".to_string(),
                sibling_name: "parseExpectedRevision".to_string(),
                sibling_start_line: 27,
                sibling_end_line: 33,
                similarity_pct: 100,
                same_file: false,
                diff_summary: "verbatim copy".to_string(),
                guard_drift_details: None,
                cross_file_snippet: None,
            }],
        );
        let commits: Vec<BTreeSet<String>> = (0..4)
            .map(|_| {
                BTreeSet::from([
                    "worker/src/core/registry-mutations.ts".to_string(),
                    "worker/src/core/platform-overrides-mutations.ts".to_string(),
                ])
            })
            .collect();

        let idx = build_cochange_index_from_commits(
            &SymbolGraph::new("."),
            &files,
            &commits,
            &twins,
            &HashMap::new(),
        );
        assert_eq!(idx.couplings.len(), 1);
        assert_eq!(idx.couplings[0].cochange_commits, 4);
        assert_eq!(idx.couplings[0].confidence_pct, 100);
        assert!(matches!(
            idx.couplings[0].reason,
            CoChangeReason::StructuralTwin {
                has_guard_drift: false,
                ..
            }
        ));
        assert!(idx.by_method.contains_key(&(
            "worker/src/core/registry-mutations.ts".to_string(),
            "parseExpectedRevision".to_string(),
            27
        )));
    }

    #[test]
    fn ignores_sweeping_refactor_commits_and_barrel_hub_files() {
        let files: Vec<FileRecord> = (0..25)
            .map(|i| mk_file(&format!("src/mod_{i}.ts")))
            .chain(std::iter::once(mk_file("src/index.ts")))
            .chain(std::iter::once(mk_file("src/types.ts")))
            .collect();
        // Huge 25-file formatting commit must be ignored.
        let sweeping: BTreeSet<String> = (0..25).map(|i| format!("src/mod_{i}.ts")).collect();
        // Barrel + types co-changing 8 times must be ignored.
        let hub_pair = BTreeSet::from(["src/index.ts".to_string(), "src/types.ts".to_string()]);
        let mut commits = vec![sweeping; 10];
        commits.extend(vec![hub_pair; 8]);

        let idx = build_cochange_index_from_commits(
            &SymbolGraph::new("."),
            &files,
            &commits,
            &HashMap::new(),
            &HashMap::new(),
        );
        assert!(
            idx.couplings.is_empty(),
            "sweeping commits and hub files must not trigger shotgun surgery: {idx:?}"
        );
    }
}
