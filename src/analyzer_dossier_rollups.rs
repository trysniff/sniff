use super::DossierRepositoryIndex;
use super::chains::ChainFinding;
use super::cochange::CoChangeReason;
use super::reachability::ReachabilityFinding;
use super::state_machines::StateMachineFinding;
use super::twins::TwinKind;
use crate::report_types::{SubsystemRollup, SubsystemRollupKind, SubsystemRollupMember};
use crate::slop_cases::SlopCase;
use crate::types::{FileRecord, FindingTier};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const MAX_SUBSYSTEM_ROLLUPS: usize = 10;

pub(crate) fn extract_candidate_subsystem_rollups(
    index: &DossierRepositoryIndex<'_>,
    reviewed_files: &[FileRecord],
) -> Vec<SubsystemRollup> {
    let reviewed_paths: HashSet<String> = reviewed_files
        .iter()
        .map(|file| file.file_path.to_lowercase())
        .collect();
    if reviewed_paths.is_empty() {
        return Vec::new();
    }

    let mut rollups = Vec::new();
    collect_reachability_rollups(index, &reviewed_paths, &mut rollups);
    collect_twin_rollups(index, &reviewed_paths, &mut rollups);
    collect_forwarding_chain_rollups(index, &reviewed_paths, &mut rollups);
    collect_state_machine_rollups(index, &reviewed_paths, &mut rollups);
    collect_echo_chamber_rollups(index, &reviewed_paths, &mut rollups);
    collect_cochange_rollups(index, &reviewed_paths, &mut rollups);
    collect_invariant_rollups(index, &reviewed_paths, &mut rollups);
    collect_boundary_rollups(index, &reviewed_paths, &mut rollups);
    collect_complexity_rollups(index, &reviewed_paths, &mut rollups);
    collect_assumption_rollups(index, &reviewed_paths, &mut rollups);
    rollups
}

pub(crate) fn finalize_subsystem_rollups(
    candidates: Vec<SubsystemRollup>,
    cases: &[SlopCase],
) -> Vec<SubsystemRollup> {
    let active_cases: Vec<&SlopCase> = cases
        .iter()
        .filter(|case| matches!(case.tier, FindingTier::Slop | FindingTier::KindaSlop))
        .collect();

    let mut finalized = Vec::new();
    for mut rollup in candidates {
        let mut linked = BTreeSet::new();
        for case in &active_cases {
            let matches_member = case.evidence.iter().any(|ev| {
                let ev_path = normalize_path_key(&ev.file_path);
                rollup.members.iter().any(|member| {
                    normalize_path_key(&member.file_path) == ev_path
                        && member.method_name == ev.method_name
                })
            });
            if matches_member && let Some(ev) = case.evidence.first() {
                linked.insert(format!(
                    "`{}` :: `{}` (`{}` / `{}`)",
                    short_path(&ev.file_path),
                    ev.method_name,
                    case.tier.label(),
                    case.pattern.as_str()
                ));
            }
        }
        rollup.linked_findings = linked.into_iter().collect();

        let keep = !rollup.linked_findings.is_empty()
            || match rollup.kind {
                SubsystemRollupKind::DeadInternalSubgraph => rollup.members.len() >= 2,
                SubsystemRollupKind::TransitiveTestOnlySubgraph => rollup.members.len() >= 4,
                SubsystemRollupKind::StructuralTwinFamily => rollup.members.len() >= 3,
                SubsystemRollupKind::ScatteredStateMachine
                | SubsystemRollupKind::SiblingGuardOutlier
                | SubsystemRollupKind::WriteOnlyConfigOrState
                | SubsystemRollupKind::DriftedEnumUnion
                | SubsystemRollupKind::ConfigEnvDrift
                | SubsystemRollupKind::DriftedParallelBoundary
                | SubsystemRollupKind::BypassedCentralWrapper
                | SubsystemRollupKind::ExternalCallPolicyOutlier
                | SubsystemRollupKind::AssumptionMismatch
                | SubsystemRollupKind::MixedConcernEntanglement
                | SubsystemRollupKind::DtoEchoChamber
                | SubsystemRollupKind::ShotgunSurgeryCoupling => true,
                // Keep drift pairs and forwarding chains only when backed by an actual finding,
                // so intentional distinct domain twins or public facades judged Clean never spam.
                SubsystemRollupKind::CrossFileDriftPair | SubsystemRollupKind::ForwardingChain => {
                    false
                }
            };
        if keep {
            finalized.push(rollup);
        }
    }

    finalized.sort_by(|a, b| {
        b.linked_findings
            .is_empty()
            .cmp(&a.linked_findings.is_empty())
            .reverse()
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| b.members.len().cmp(&a.members.len()))
            .then_with(|| a.title.cmp(&b.title))
    });
    finalized.truncate(MAX_SUBSYSTEM_ROLLUPS);
    finalized
}

fn collect_reachability_rollups(
    index: &DossierRepositoryIndex<'_>,
    reviewed_paths: &HashSet<String>,
    rollups: &mut Vec<SubsystemRollup>,
) {
    // Group DeadInternalSubgraph by sorted dead_roots, and TransitiveTestOnlySubgraph by (file_dir/file, nearest_test_root).
    let mut dead_groups = BTreeMap::<Vec<String>, (usize, bool, Vec<SubsystemRollupMember>)>::new();
    let mut test_only_groups =
        BTreeMap::<(String, String), (usize, bool, Vec<SubsystemRollupMember>)>::new();

    for ((lower_path, name, start_line), finding) in &index.reachability_by_method {
        if !reviewed_paths.contains(lower_path) {
            continue;
        }
        let actual_path = index
            .file_records
            .iter()
            .find(|f| f.file_path.to_lowercase() == *lower_path)
            .map(|f| f.file_path.clone())
            .unwrap_or_else(|| lower_path.clone());
        let member = SubsystemRollupMember {
            file_path: actual_path.clone(),
            method_name: name.clone(),
            start_line: *start_line,
        };
        match finding {
            ReachabilityFinding::DeadInternalSubgraph {
                subgraph_size,
                dead_roots,
                has_exported_root,
                ..
            } => {
                let entry = dead_groups
                    .entry(dead_roots.clone())
                    .or_insert_with(|| (*subgraph_size, *has_exported_root, Vec::new()));
                entry.0 = entry.0.max(*subgraph_size);
                entry.1 |= *has_exported_root;
                for root_label in dead_roots {
                    if let Some(root_member) = parse_method_label(root_label)
                        && !entry.2.contains(&root_member)
                    {
                        entry.2.push(root_member);
                    }
                }
                if !entry.2.contains(&member) {
                    entry.2.push(member);
                }
            }
            ReachabilityFinding::TransitiveTestOnlySubgraph {
                subgraph_size,
                nearest_test_root,
                has_exported_root,
                ..
            } => {
                let group_key = (
                    short_path(&actual_path),
                    short_method_label(nearest_test_root),
                );
                let entry = test_only_groups
                    .entry(group_key)
                    .or_insert_with(|| (*subgraph_size, *has_exported_root, Vec::new()));
                entry.0 = entry.0.max(*subgraph_size);
                entry.1 |= *has_exported_root;
                if !entry.2.contains(&member) {
                    entry.2.push(member);
                }
            }
        }
    }

    for (dead_roots, (subgraph_size, has_exported_root, mut members)) in dead_groups {
        members.sort_by(|a, b| {
            a.file_path
                .cmp(&b.file_path)
                .then_with(|| a.start_line.cmp(&b.start_line))
        });
        let root_names = dead_roots
            .iter()
            .map(|label| short_method_label(label))
            .collect::<Vec<_>>()
            .join(", ");
        let display_size = subgraph_size.max(members.len());
        let caveat = if has_exported_root {
            " At least one subgraph root is module-exported; confirm no external package consumer invokes it before removing."
        } else {
            " All roots are repository-private with 0 resolved callers, 0 test references, and 0 exports."
        };
        rollups.push(SubsystemRollup {
            kind: SubsystemRollupKind::DeadInternalSubgraph,
            title: format!("Dead internal subgraph ({display_size} methods) rooted at {root_names}"),
            members,
            linked_findings: Vec::new(),
            what_it_does_today: format!(
                "An unreachable call subgraph of {display_size} production method(s) rooted at {root_names}; downstream helper(s) appear used only because they are called by dead ancestor(s) inside the same island."
            ),
            simplification_tradeoff: format!(
                "Retiring the entire dead island together avoids leaving orphaned helper functions behind.{caveat}"
            ),
        });
    }

    for ((file_label, test_root), (subgraph_size, has_exported_root, mut members)) in
        test_only_groups
    {
        members.sort_by(|a, b| {
            a.file_path
                .cmp(&b.file_path)
                .then_with(|| a.start_line.cmp(&b.start_line))
        });
        let in_file_count = members.len();
        let display_size = subgraph_size.max(in_file_count);
        let scope_phrase = if in_file_count == display_size {
            format!("{display_size} production method(s) in `{file_label}`")
        } else {
            format!(
                "{display_size} production method(s) (including {in_file_count} in `{file_label}`)"
            )
        };
        let caveat = if has_exported_root {
            " Because at least one entry function is module-exported, check whether external consumers rely on this surface before treating it as obsolete."
        } else {
            " Confirm whether this internal helper cluster is kept as a deliberate test seam or is leftover code whose production callers were removed."
        };
        rollups.push(SubsystemRollup {
            kind: SubsystemRollupKind::TransitiveTestOnlySubgraph,
            title: format!(
                "Test-only production subgraph in `{file_label}` ({display_size} methods)"
            ),
            members,
            linked_findings: Vec::new(),
            what_it_does_today: format!(
                "{scope_phrase} have no resolved production entrypoint callers; the entire subgraph is currently exercised only via `{test_root}`."
            ),
            simplification_tradeoff: format!(
                "Test-only reachability is a structural signal, not an automatic deletion command.{caveat}"
            ),
        });
    }
}

fn collect_twin_rollups(
    index: &DossierRepositoryIndex<'_>,
    reviewed_paths: &HashSet<String>,
    rollups: &mut Vec<SubsystemRollup>,
) {
    // 1. Cross-file guard-drift pairs (deduplicated undirected edges).
    let mut seen_drift_pairs = HashSet::<(String, String)>::new();
    // 2. Boilerplate connected components (union-find over >= 85% boilerplate twins).
    let mut boilerplate_adj =
        BTreeMap::<(String, String, usize), Vec<((String, String, usize), u8)>>::new();
    let mut path_display = HashMap::<String, String>::new();
    for file in index.file_records {
        path_display.insert(file.file_path.to_lowercase(), file.file_path.clone());
    }

    for ((lower_path, name, start_line), twins) in &index.twins_by_method {
        let actual_path = path_display
            .get(lower_path)
            .cloned()
            .unwrap_or_else(|| lower_path.clone());
        let src_in_scope = reviewed_paths.contains(lower_path);
        for twin in twins {
            let sib_lower = twin.sibling_file.to_lowercase();
            let sib_in_scope = reviewed_paths.contains(&sib_lower);
            if !src_in_scope && !sib_in_scope {
                continue;
            }
            match twin.kind {
                TwinKind::GuardDrift if !twin.same_file => {
                    let a_id = format!("{lower_path}:{start_line}:{name}");
                    let b_id = format!(
                        "{sib_lower}:{}:{}",
                        twin.sibling_start_line, twin.sibling_name
                    );
                    let edge = if a_id <= b_id {
                        (a_id, b_id)
                    } else {
                        (b_id, a_id)
                    };
                    if !seen_drift_pairs.insert(edge) {
                        continue;
                    }
                    let members = vec![
                        SubsystemRollupMember {
                            file_path: actual_path.clone(),
                            method_name: name.clone(),
                            start_line: *start_line,
                        },
                        SubsystemRollupMember {
                            file_path: twin.sibling_file.clone(),
                            method_name: twin.sibling_name.clone(),
                            start_line: twin.sibling_start_line,
                        },
                    ];
                    let drift_detail = twin
                        .guard_drift_details
                        .as_deref()
                        .unwrap_or("control-flow/guard skeletons diverge");
                    rollups.push(SubsystemRollup {
                        kind: SubsystemRollupKind::CrossFileDriftPair,
                        title: format!(
                            "Cross-file drift pair: `{}` ({}) <-> `{}` ({}, {}% match)",
                            name,
                            short_path(&actual_path),
                            twin.sibling_name,
                            short_path(&twin.sibling_file),
                            twin.similarity_pct
                        ),
                        members,
                        linked_findings: Vec::new(),
                        what_it_does_today: format!(
                            "Two sibling implementations share {}% normalized structure but diverge ({drift_detail}; {}).",
                            twin.similarity_pct, twin.diff_summary
                        ),
                        simplification_tradeoff: "Confirm which sibling defines the canonical contract before reconciling: merging eliminates a split source of truth, whereas keeping them separate only pays off if each path owns an intentionally distinct domain rule.".to_string(),
                    });
                }
                TwinKind::Boilerplate => {
                    let u = (lower_path.clone(), name.clone(), *start_line);
                    let v = (
                        sib_lower,
                        twin.sibling_name.clone(),
                        twin.sibling_start_line,
                    );
                    boilerplate_adj
                        .entry(u.clone())
                        .or_default()
                        .push((v.clone(), twin.similarity_pct));
                    boilerplate_adj
                        .entry(v)
                        .or_default()
                        .push((u, twin.similarity_pct));
                }
                _ => {}
            }
        }
    }

    // Connected components over boilerplate_adj.
    let mut visited = HashSet::new();
    let keys: Vec<_> = boilerplate_adj.keys().cloned().collect();
    for start in keys {
        if !visited.insert(start.clone()) {
            continue;
        }
        let mut stack = vec![start];
        let mut component = Vec::new();
        let mut min_sim = 100u8;
        while let Some(curr) = stack.pop() {
            component.push(curr.clone());
            if let Some(neighbors) = boilerplate_adj.get(&curr) {
                for (next, sim) in neighbors {
                    min_sim = min_sim.min(*sim);
                    if visited.insert(next.clone()) {
                        stack.push(next.clone());
                    }
                }
            }
        }
        if component.len() < 3 {
            continue;
        }
        let touches_scope = component
            .iter()
            .any(|(path, _, _)| reviewed_paths.contains(path));
        if !touches_scope {
            continue;
        }
        component.sort();
        let distinct_files: BTreeSet<String> = component
            .iter()
            .map(|(path, _, _)| short_path(path_display.get(path).unwrap_or(path)))
            .collect();
        let members: Vec<SubsystemRollupMember> = component
            .iter()
            .map(|(path, name, line)| SubsystemRollupMember {
                file_path: path_display
                    .get(path)
                    .cloned()
                    .unwrap_or_else(|| path.clone()),
                method_name: name.clone(),
                start_line: *line,
            })
            .collect();
        let sample_names = members
            .iter()
            .take(4)
            .map(|m| format!("`{}`", m.method_name))
            .collect::<Vec<_>>()
            .join(", ");
        rollups.push(SubsystemRollup {
            kind: SubsystemRollupKind::StructuralTwinFamily,
            title: format!(
                "Structural twin family ({} methods across {} file(s), >={min_sim}% match)",
                members.len(),
                distinct_files.len()
            ),
            members,
            linked_findings: Vec::new(),
            what_it_does_today: format!(
                "Repeated implementation machinery shared by {sample_names} (and peers) with identical control-flow skeletons and >={min_sim}% normalized AST similarity."
            ),
            simplification_tradeoff: "High similarity alone does not mandate a shared abstraction: extracting a parameterized helper reduces duplicated maintenance only when these siblings evolve under one shared contract rather than intentionally independent paths.".to_string(),
        });
    }
}

fn collect_forwarding_chain_rollups(
    index: &DossierRepositoryIndex<'_>,
    reviewed_paths: &HashSet<String>,
    rollups: &mut Vec<SubsystemRollup>,
) {
    let mut seen_chains = HashSet::<Vec<String>>::new();
    for ((lower_path, _, _), findings) in &index.chains_by_method {
        if !reviewed_paths.contains(lower_path) {
            continue;
        }
        for finding in findings {
            if let ChainFinding::MultiHopForwardingChain {
                hop_count,
                chain_labels,
                has_exported_hop,
            } = finding
                && *hop_count >= 2
                && seen_chains.insert(chain_labels.clone())
            {
                let members: Vec<SubsystemRollupMember> = chain_labels
                    .iter()
                    .filter_map(|label| parse_method_label(label))
                    .collect();
                let short_chain = chain_labels
                    .iter()
                    .map(|label| short_method_label(label))
                    .collect::<Vec<_>>()
                    .join(" -> ");
                let boundary_note = if *has_exported_hop {
                    "At least one hop is module-exported: keep any stable public or test-injection boundary intact while collapsing purely internal middle hops."
                } else {
                    "All intermediate hops are internal pass-throughs with no branching, error handling, or preset arguments; collapsing them removes redundant call indirection."
                };
                rollups.push(SubsystemRollup {
                    kind: SubsystemRollupKind::ForwardingChain,
                    title: format!("Multi-hop forwarding chain ({hop_count} hops): {short_chain}"),
                    members,
                    linked_findings: Vec::new(),
                    what_it_does_today: format!(
                        "Calls traverse {hop_count} consecutive thin pass-through hops ({short_chain}) without adding validation, error translation, or preset arguments."
                    ),
                    simplification_tradeoff: boundary_note.to_string(),
                });
            }
        }
    }
}

struct StateMachineRollupAcc {
    total_files: usize,
    writer_count: usize,
    reader_count: usize,
    written: Vec<String>,
    checked: Vec<String>,
    checked_only: Vec<String>,
    written_only: Vec<String>,
    transitions: Vec<String>,
    unguarded_bypasses: Vec<String>,
    members: Vec<SubsystemRollupMember>,
}

fn collect_state_machine_rollups(
    index: &DossierRepositoryIndex<'_>,
    reviewed_paths: &HashSet<String>,
    rollups: &mut Vec<SubsystemRollup>,
) {
    let mut by_field = BTreeMap::<String, StateMachineRollupAcc>::new();
    let mut path_display = HashMap::<String, String>::new();
    for file in index.file_records {
        path_display.insert(file.file_path.to_lowercase(), file.file_path.clone());
    }

    for ((lower_path, name, start_line), findings) in &index.state_machines_by_method {
        if !reviewed_paths.contains(lower_path) {
            continue;
        }
        let actual_path = path_display
            .get(lower_path)
            .cloned()
            .unwrap_or_else(|| lower_path.clone());
        let member = SubsystemRollupMember {
            file_path: actual_path,
            method_name: name.clone(),
            start_line: *start_line,
        };
        for finding in findings {
            if let StateMachineFinding::ScatteredStateField(scattered) = finding {
                let qualified_name = match &scattered.owner_type {
                    Some(owner) => format!("{owner}.{}", scattered.field_name),
                    None => scattered.field_name.clone(),
                };
                let entry =
                    by_field
                        .entry(qualified_name)
                        .or_insert_with(|| StateMachineRollupAcc {
                            total_files: scattered.total_files,
                            writer_count: scattered.writer_count,
                            reader_count: scattered.reader_count,
                            written: scattered.all_written_values.clone(),
                            checked: scattered.all_checked_values.clone(),
                            checked_only: scattered.checked_not_written.clone(),
                            written_only: scattered.written_not_checked.clone(),
                            transitions: scattered.transitions.clone(),
                            unguarded_bypasses: scattered.unguarded_bypass_writes.clone(),
                            members: Vec::new(),
                        });
                if !entry.members.contains(&member) {
                    entry.members.push(member.clone());
                }
            }
        }
    }

    for (qualified_name, mut acc) in by_field {
        acc.members.sort_by(|a, b| {
            a.file_path
                .cmp(&b.file_path)
                .then_with(|| a.start_line.cmp(&b.start_line))
        });
        let transitions_note = if acc.transitions.is_empty() {
            String::new()
        } else {
            format!(" Transitions: {}.", acc.transitions.join("; "))
        };
        let bypass_note = if acc.unguarded_bypasses.is_empty() {
            String::new()
        } else {
            format!(
                " Unguarded bypass writes: {}.",
                acc.unguarded_bypasses.join("; ")
            )
        };
        let checked_only_note = if acc.checked_only.is_empty() {
            String::new()
        } else {
            format!(
                " Checked-only values not literally assigned in scanned production files: [{}].",
                acc.checked_only.join(", ")
            )
        };
        let written_only_note = if acc.written_only.is_empty() {
            String::new()
        } else {
            format!(
                " Written-only values never branched on in scanned production files: [{}].",
                acc.written_only.join(", ")
            )
        };
        let tradeoff = if !acc.unguarded_bypasses.is_empty() {
            "Funneling mutations through one transition helper ensures every write enforces the same precondition guard (confirm whether unguarded writers rely on a database/lock guard or are genuine bypasses before changing them)."
        } else {
            "Centralizing state transitions or typing the enum makes valid lifecycle states explicit; verify whether any checked-only values arrive from external APIs/storage before pruning branches."
        };
        rollups.push(SubsystemRollup {
            kind: SubsystemRollupKind::ScatteredStateMachine,
            title: format!(
                "Scattered workflow state `{qualified_name}` across {} production files",
                acc.total_files
            ),
            members: acc.members,
            linked_findings: Vec::new(),
            what_it_does_today: format!(
                "`{qualified_name}` is written by {} method(s) (values: [{}]) and branched on by {} method(s) (values: [{}]) across {} files.{transitions_note}{bypass_note}{checked_only_note}{written_only_note}",
                acc.writer_count,
                acc.written.join(", "),
                acc.reader_count,
                acc.checked.join(", "),
                acc.total_files
            ),
            simplification_tradeoff: tradeoff.to_string(),
        });
    }
}

fn collect_echo_chamber_rollups(
    index: &DossierRepositoryIndex<'_>,
    reviewed_paths: &HashSet<String>,
    rollups: &mut Vec<SubsystemRollup>,
) {
    for cluster in &index.echo_chambers.clusters {
        let in_scope = cluster
            .type_members
            .iter()
            .any(|t| reviewed_paths.contains(&t.file_path.to_lowercase()))
            || cluster
                .mappers
                .iter()
                .any(|m| reviewed_paths.contains(&m.file_path.to_lowercase()));
        if !in_scope {
            continue;
        }
        let type_labels: Vec<String> = cluster
            .type_members
            .iter()
            .map(|t| {
                format!(
                    "`{}` ({}:{})",
                    t.name,
                    short_path(&t.file_path),
                    t.start_line
                )
            })
            .collect();
        let type_names: Vec<String> = cluster
            .type_members
            .iter()
            .map(|t| t.name.clone())
            .collect();
        let mut members: Vec<SubsystemRollupMember> = cluster
            .mappers
            .iter()
            .map(|m| SubsystemRollupMember {
                file_path: m.file_path.clone(),
                method_name: m.method_name.clone(),
                start_line: m.start_line,
            })
            .collect();
        if members.is_empty() {
            for t in &cluster.type_members {
                members.push(SubsystemRollupMember {
                    file_path: t.file_path.clone(),
                    method_name: t.name.clone(),
                    start_line: t.start_line,
                });
            }
        }
        let mapper_note = if cluster.mappers.is_empty() {
            "No mechanical mapper was matched directly, but three or more internal record definitions repeat the same schema across separate files.".to_string()
        } else {
            let preview: Vec<String> = cluster
                .mappers
                .iter()
                .take(4)
                .map(|m| {
                    format!(
                        "`{}:{}` :: `{}` ({}/{} fields copied 1:1)",
                        short_path(&m.file_path),
                        m.start_line,
                        m.method_name,
                        m.passthrough_fields,
                        m.total_fields
                    )
                })
                .collect();
            format!("Mechanical 1:1 mappers: {}.", preview.join(", "))
        };
        let title = if cluster.mappers.is_empty() {
            format!(
                "Repeated parallel record schemas: {} ({}% field overlap)",
                type_names.join(" <-> "),
                cluster.overlap_pct
            )
        } else {
            format!(
                "DTO echo chamber: {} ({}% schema overlap)",
                type_names.join(" <-> "),
                cluster.overlap_pct
            )
        };
        rollups.push(SubsystemRollup {
            kind: SubsystemRollupKind::DtoEchoChamber,
            title,
            members,
            linked_findings: Vec::new(),
            what_it_does_today: format!(
                "Parallel internal types {} share {}% of their fields ([{}]). {mapper_note}",
                type_labels.join(", "),
                cluster.overlap_pct,
                cluster.shared_fields.join(", ")
            ),
            simplification_tradeoff: "Collapsing redundant internal layers removes mechanical 1:1 mapping boilerplate and keeps schema changes single-point; keep separate types only where an external wire contract, storage schema, or security projection truly diverges.".to_string(),
        });
    }
}

fn collect_cochange_rollups(
    index: &DossierRepositoryIndex<'_>,
    reviewed_paths: &HashSet<String>,
    rollups: &mut Vec<SubsystemRollup>,
) {
    for coupling in &index.cochange.couplings {
        let a_in = reviewed_paths.contains(&coupling.file_a.to_lowercase());
        let b_in = reviewed_paths.contains(&coupling.file_b.to_lowercase());
        if !a_in && !b_in {
            continue;
        }
        let members: Vec<SubsystemRollupMember> = coupling
            .focus_methods
            .iter()
            .map(
                |(file_path, method_name, start_line)| SubsystemRollupMember {
                    file_path: file_path.clone(),
                    method_name: method_name.clone(),
                    start_line: *start_line,
                },
            )
            .collect();
        let structural_detail = match &coupling.reason {
            CoChangeReason::StructuralTwin {
                method_pairs,
                has_guard_drift: true,
            } => format!(
                "They share diverging guard-drift twin(s) [{}] and were edited together in {} commits ({}% co-change confidence, {}% symmetric Jaccard).",
                method_pairs.join(", "),
                coupling.cochange_commits,
                coupling.confidence_pct,
                coupling.jaccard_pct
            ),
            CoChangeReason::StructuralTwin {
                method_pairs,
                has_guard_drift: false,
            } => format!(
                "They share cross-file structural twin(s) [{}] and were edited together in {} commits ({}% co-change confidence, {}% symmetric Jaccard).",
                method_pairs.join(", "),
                coupling.cochange_commits,
                coupling.confidence_pct,
                coupling.jaccard_pct
            ),
            CoChangeReason::ScatteredStateMachine { fields } => format!(
                "Both files mutate/branch on scattered workflow state field(s) [{}] and changed together in {} commits ({}% co-change confidence, {}% symmetric Jaccard).",
                fields.join(", "),
                coupling.cochange_commits,
                coupling.confidence_pct,
                coupling.jaccard_pct
            ),
            CoChangeReason::HiddenMirrorCoupling => format!(
                "Neither file directly imports the other, yet they changed together in {} commits ({}% of `{}`, {}% of `{}`; {}% symmetric Jaccard).",
                coupling.cochange_commits,
                (coupling.cochange_commits * 100)
                    .checked_div(coupling.commits_a)
                    .unwrap_or(0),
                short_path(&coupling.file_a),
                (coupling.cochange_commits * 100)
                    .checked_div(coupling.commits_b)
                    .unwrap_or(0),
                short_path(&coupling.file_b),
                coupling.jaccard_pct
            ),
        };
        rollups.push(SubsystemRollup {
            kind: SubsystemRollupKind::ShotgunSurgeryCoupling,
            title: format!(
                "Shotgun-surgery coupling: `{}` <-> `{}` ({} co-changes, {}% confidence)",
                short_path(&coupling.file_a),
                short_path(&coupling.file_b),
                coupling.cochange_commits,
                coupling.confidence_pct
            ),
            members,
            linked_findings: Vec::new(),
            what_it_does_today: structural_detail,
            simplification_tradeoff: "Empirical co-change paired with structural duplication or scattered state indicates changes must be kept in lockstep across both files; extracting the shared rule into one source of truth removes shotgun-surgery maintenance tax unless each file owns an intentionally independent contract.".to_string(),
        });
    }
}

fn collect_invariant_rollups(
    index: &DossierRepositoryIndex<'_>,
    reviewed_paths: &HashSet<String>,
    rollups: &mut Vec<SubsystemRollup>,
) {
    for group in &index.invariants.sibling_outliers {
        let in_scope = group
            .outliers
            .iter()
            .any(|m| reviewed_paths.contains(&m.file_path.to_lowercase()))
            || group
                .guarded_siblings
                .iter()
                .any(|m| reviewed_paths.contains(&m.file_path.to_lowercase()));
        if !in_scope {
            continue;
        }
        let members: Vec<SubsystemRollupMember> = group
            .outliers
            .iter()
            .chain(group.guarded_siblings.iter().take(4))
            .map(|m| SubsystemRollupMember {
                file_path: m.file_path.clone(),
                method_name: m.method_name.clone(),
                start_line: m.start_line,
            })
            .collect();
        let outlier_labels: Vec<String> = group
            .outliers
            .iter()
            .map(|m| {
                format!(
                    "`{}:{}` :: `{}`",
                    short_path(&m.file_path),
                    m.start_line,
                    m.method_name
                )
            })
            .collect();
        let guard_def_clause = group
            .guard_definition
            .as_ref()
            .map(|d| format!(" (`{d}`)"))
            .unwrap_or_default();
        rollups.push(SubsystemRollup {
            kind: SubsystemRollupKind::SiblingGuardOutlier,
            title: format!(
                "Sibling missing-guard outlier: `{}` omitted in `{}` ({}/{} siblings guard)",
                group.guard_name,
                group.group_label,
                group.guarded_siblings.len(),
                group.total_siblings
            ),
            members,
            linked_findings: Vec::new(),
            what_it_does_today: format!(
                "{} of {} sibling handlers in `{}` call `{}`{guard_def_clause}, while {} omit(s) it.",
                group.guarded_siblings.len(),
                group.total_siblings,
                group.group_label,
                group.guard_name,
                outlier_labels.join(", "),
            ),
            simplification_tradeoff: format!(
                "Verify whether {} intentionally bypasses `{}` (for example, an unauthenticated/public route or upstream-guaranteed input); otherwise enforcing `{}` consistently closes the drift across sibling handlers.",
                outlier_labels.join(", "),
                group.guard_name,
                group.guard_name,
            ),
        });
    }

    for finding in &index.invariants.write_only_states {
        if !reviewed_paths.contains(&finding.file_path.to_lowercase()) {
            continue;
        }
        let members: Vec<SubsystemRollupMember> = finding
            .writer_methods
            .iter()
            .map(|m| SubsystemRollupMember {
                file_path: m.file_path.clone(),
                method_name: m.method_name.clone(),
                start_line: m.start_line,
            })
            .collect();
        let lines = finding
            .write_lines
            .iter()
            .take(5)
            .map(|l| format!("L{l}"))
            .collect::<Vec<_>>()
            .join(", ");
        let test_clause = if finding.test_read_count > 0 {
            format!(
                " (read only in {} test reference(s))",
                finding.test_read_count
            )
        } else {
            String::new()
        };
        rollups.push(SubsystemRollup {
            kind: SubsystemRollupKind::WriteOnlyConfigOrState,
            title: format!(
                "Write-only {}: `{}` in `{}`",
                finding.kind.label(),
                finding.field_name,
                short_path(&finding.file_path)
            ),
            members,
            linked_findings: Vec::new(),
            what_it_does_today: format!(
                "`{}` in `{}` is written at [{}] across {} method(s), with 0 production reads in the scanned repository{test_clause}.",
                finding.field_name,
                short_path(&finding.file_path),
                lines,
                finding.writer_methods.len(),
            ),
            simplification_tradeoff: format!(
                "Removing dead-plumbed writes to `{}` eliminates unused state maintenance unless it is consumed dynamically (reflection/serialization/debugger inspection) or reserved for an active external contract.",
                finding.field_name,
            ),
        });
    }

    for pair in &index.invariants.drifted_enums {
        let a_in = reviewed_paths.contains(&pair.file_a.to_lowercase());
        let b_in = reviewed_paths.contains(&pair.file_b.to_lowercase());
        if !a_in && !b_in {
            continue;
        }
        let mut diff_parts = Vec::new();
        if !pair.only_in_a.is_empty() {
            diff_parts.push(format!(
                "only in `{}`: [{}]",
                pair.name_a,
                pair.only_in_a.join(", ")
            ));
        }
        if !pair.only_in_b.is_empty() {
            diff_parts.push(format!(
                "only in `{}`: [{}]",
                pair.name_b,
                pair.only_in_b.join(", ")
            ));
        }
        rollups.push(SubsystemRollup {
            kind: SubsystemRollupKind::DriftedEnumUnion,
            title: format!(
                "Drifted enum / string-union set: `{}` ({}) <-> `{}` ({})",
                pair.name_a,
                short_path(&pair.file_a),
                pair.name_b,
                short_path(&pair.file_b)
            ),
            members: vec![
                SubsystemRollupMember {
                    file_path: pair.file_a.clone(),
                    method_name: pair.name_a.clone(),
                    start_line: pair.line_a,
                },
                SubsystemRollupMember {
                    file_path: pair.file_b.clone(),
                    method_name: pair.name_b.clone(),
                    start_line: pair.line_b,
                },
            ],
            linked_findings: Vec::new(),
            what_it_does_today: format!(
                "`{}:{}` :: `{}` and `{}:{}` :: `{}` share {} string variant(s) ([{}]) but have drifted ({}).",
                short_path(&pair.file_a),
                pair.line_a,
                pair.name_a,
                short_path(&pair.file_b),
                pair.line_b,
                pair.name_b,
                pair.shared_variants.len(),
                pair.shared_variants.iter().take(6).cloned().collect::<Vec<_>>().join(", "),
                diff_parts.join("; "),
            ),
            simplification_tradeoff: "Reconciling or deriving both definitions from a single canonical enum/schema prevents silent contract mismatches when new variants are added or renamed; keep separate lists only if one layer intentionally restricts the allowed variant subset.".to_string(),
        });
    }

    for pair in &index.invariants.env_var_drifts {
        let a_in = reviewed_paths.contains(&pair.file_a.to_lowercase());
        let b_in = reviewed_paths.contains(&pair.file_b.to_lowercase());
        if !a_in && !b_in {
            continue;
        }
        let members = if pair.methods.is_empty() {
            vec![
                SubsystemRollupMember {
                    file_path: pair.file_a.clone(),
                    method_name: pair.var_a.clone(),
                    start_line: pair.line_a,
                },
                SubsystemRollupMember {
                    file_path: pair.file_b.clone(),
                    method_name: pair.var_b.clone(),
                    start_line: pair.line_b,
                },
            ]
        } else {
            pair.methods
                .iter()
                .map(|m| SubsystemRollupMember {
                    file_path: m.file_path.clone(),
                    method_name: m.method_name.clone(),
                    start_line: m.start_line,
                })
                .collect()
        };
        rollups.push(SubsystemRollup {
            kind: SubsystemRollupKind::ConfigEnvDrift,
            title: format!(
                "Drifted env var ({}): `{}` <-> `{}`",
                pair.reason, pair.var_a, pair.var_b
            ),
            members,
            linked_findings: Vec::new(),
            what_it_does_today: format!(
                "`{}` ({}:{}) and `{}` ({}:{}) are read in separate production files without sharing a module ({}).",
                pair.var_a,
                short_path(&pair.file_a),
                pair.line_a,
                pair.var_b,
                short_path(&pair.file_b),
                pair.line_b,
                pair.reason,
            ),
            simplification_tradeoff: "Standardizing on one canonical env-var name and unit eliminates silent misconfiguration where deployments set one name while a subsystem reads another; keep both only if they are intentionally distinct external contracts.".to_string(),
        });
    }

    for dead_key in &index.invariants.dead_config_keys {
        if !reviewed_paths.contains(&dead_key.file_path.to_lowercase()) {
            continue;
        }
        let test_clause = if dead_key.test_read_count > 0 {
            format!(
                " (referenced only in {} test line(s))",
                dead_key.test_read_count
            )
        } else {
            String::new()
        };
        rollups.push(SubsystemRollup {
            kind: SubsystemRollupKind::ConfigEnvDrift,
            title: format!(
                "Unread config key `{}` in `{}` ({})",
                dead_key.key_name,
                dead_key.container_name,
                short_path(&dead_key.file_path)
            ),
            members: vec![SubsystemRollupMember {
                file_path: dead_key.file_path.clone(),
                method_name: format!("{}.{}", dead_key.container_name, dead_key.key_name),
                start_line: dead_key.line,
            }],
            linked_findings: Vec::new(),
            what_it_does_today: format!(
                "`{}.{}` in `{}:{}` is declared in default config/settings with 0 production reads across the scanned repository{test_clause}.",
                dead_key.container_name,
                dead_key.key_name,
                short_path(&dead_key.file_path),
                dead_key.line,
            ),
            simplification_tradeoff: "Removing dead config knobs prevents operators from tuning settings that have no runtime effect; keep the key only if an external plugin or dynamic reflection layer consumes it.".to_string(),
        });
    }
}

fn collect_boundary_rollups(
    index: &DossierRepositoryIndex<'_>,
    reviewed_paths: &HashSet<String>,
    rollups: &mut Vec<SubsystemRollup>,
) {
    for pair in &index.boundaries.drifted_boundaries {
        let canonical_in = reviewed_paths.contains(&pair.canonical.file_path.to_lowercase());
        let drifted_in = reviewed_paths.contains(&pair.drifted.file_path.to_lowercase());
        if !canonical_in && !drifted_in {
            continue;
        }
        let leaf_clause = pair
            .shared_twin_leaf
            .as_ref()
            .map(|leaf| format!(" (sharing identical helper twin {leaf})"))
            .unwrap_or_default();
        let extra_clause = if pair.drifted_only_guards.is_empty() {
            String::new()
        } else {
            format!(
                " Conversely, `{}` enforces [{}] absent from `{}`.",
                pair.drifted.method_name,
                pair.drifted_only_guards.join(", "),
                pair.canonical.method_name
            )
        };
        rollups.push(SubsystemRollup {
            kind: SubsystemRollupKind::DriftedParallelBoundary,
            title: format!(
                "Drifted parallel {} boundary: `{}` vs `{}`",
                pair.archetype.label(),
                short_path(&pair.drifted.file_path),
                short_path(&pair.canonical.file_path)
            ),
            members: vec![
                SubsystemRollupMember {
                    file_path: pair.canonical.file_path.clone(),
                    method_name: pair.canonical.method_name.clone(),
                    start_line: pair.canonical.start_line,
                },
                SubsystemRollupMember {
                    file_path: pair.drifted.file_path.clone(),
                    method_name: pair.drifted.method_name.clone(),
                    start_line: pair.drifted.start_line,
                },
            ],
            linked_findings: Vec::new(),
            what_it_does_today: format!(
                "`{}:{}` :: `{}` and `{}:{}` :: `{}` both implement {}{leaf_clause} without reusing one canonical helper. `{}` enforces [{}] that `{}` omits.{extra_clause}",
                short_path(&pair.canonical.file_path),
                pair.canonical.start_line,
                pair.canonical.method_name,
                short_path(&pair.drifted.file_path),
                pair.drifted.start_line,
                pair.drifted.method_name,
                pair.archetype.label(),
                pair.canonical.method_name,
                pair.canonical_only_guards.join(", "),
                pair.drifted.method_name,
            ),
            simplification_tradeoff: format!(
                "Routing `{}` through `{}` (or unifying the shared {} rules in one module) eliminates parallel boundary drift and ensures every call site enforces the same guards; confirm any intentionally distinct error type or normalization requirement first.",
                pair.drifted.method_name,
                pair.canonical.method_name,
                pair.archetype.label(),
            ),
        });
    }

    for cluster in &index.boundaries.bypassed_wrappers {
        let in_scope = reviewed_paths.contains(&cluster.canonical.file_path.to_lowercase())
            || cluster
                .bypasses
                .iter()
                .any(|b| reviewed_paths.contains(&b.method.file_path.to_lowercase()));
        if !in_scope {
            continue;
        }
        let mut members = vec![SubsystemRollupMember {
            file_path: cluster.canonical.file_path.clone(),
            method_name: cluster.canonical.method_name.clone(),
            start_line: cluster.canonical.start_line,
        }];
        let mut bypass_summaries = Vec::new();
        for bypass in cluster.bypasses.iter().take(6) {
            bypass_summaries.push(format!(
                "`{}:{}` :: `{}` (omits [{}])",
                short_path(&bypass.method.file_path),
                bypass.method.start_line,
                bypass.method.method_name,
                bypass.missing_policies.join(", ")
            ));
        }
        if cluster.bypasses.len() > 6 {
            bypass_summaries.push(format!("+{} more site(s)", cluster.bypasses.len() - 6));
        }
        for bypass in &cluster.bypasses {
            members.push(SubsystemRollupMember {
                file_path: bypass.method.file_path.clone(),
                method_name: bypass.method.method_name.clone(),
                start_line: bypass.method.start_line,
            });
        }
        rollups.push(SubsystemRollup {
            kind: SubsystemRollupKind::BypassedCentralWrapper,
            title: format!(
                "Bypassed central `{}` wrapper `{}` ({} bypass site{})",
                cluster.sink.label(),
                cluster.canonical.method_name,
                cluster.bypasses.len(),
                if cluster.bypasses.len() == 1 { "" } else { "s" }
            ),
            members,
            linked_findings: Vec::new(),
            what_it_does_today: format!(
                "`{}:{}` :: `{}` wraps `{}` across {} production file(s) with policies [{}], while {} sibling site(s) call raw `{}` directly: {}.",
                short_path(&cluster.canonical.file_path),
                cluster.canonical.start_line,
                cluster.canonical.method_name,
                cluster.sink.label(),
                cluster.canonical_caller_files,
                cluster.canonical_policies.join(", "),
                cluster.bypasses.len(),
                cluster.sink.label(),
                bypass_summaries.join("; "),
            ),
            simplification_tradeoff: format!(
                "Routing direct `{}` call sites through `{}` keeps timeout, size-cap, truncation, and error-handling policies uniform; keep a raw call only where the site genuinely needs a different transport contract (e.g. streaming download, bootstrap, or custom protocol).",
                cluster.sink.label(),
                cluster.canonical.method_name,
            ),
        });
    }

    for group in &index.boundaries.policy_outliers {
        let in_scope = group
            .outliers
            .iter()
            .any(|m| reviewed_paths.contains(&m.file_path.to_lowercase()))
            || group
                .enforcing_sites
                .iter()
                .any(|m| reviewed_paths.contains(&m.file_path.to_lowercase()));
        if !in_scope {
            continue;
        }
        let members: Vec<SubsystemRollupMember> = group
            .outliers
            .iter()
            .chain(group.enforcing_sites.iter().take(4))
            .map(|m| SubsystemRollupMember {
                file_path: m.file_path.clone(),
                method_name: m.method_name.clone(),
                start_line: m.start_line,
            })
            .collect();
        let outlier_labels: Vec<String> = group
            .outliers
            .iter()
            .map(|m| {
                format!(
                    "`{}:{}` :: `{}`",
                    short_path(&m.file_path),
                    m.start_line,
                    m.method_name
                )
            })
            .collect();
        rollups.push(SubsystemRollup {
            kind: SubsystemRollupKind::ExternalCallPolicyOutlier,
            title: format!(
                "External-call policy outlier: `{}` omits `{}` on `{}` ({}/{} sites enforce)",
                outlier_labels.join(", "),
                group.policy,
                group.sink.label(),
                group.enforcing_sites.len(),
                group.total_sites,
            ),
            members,
            linked_findings: Vec::new(),
            what_it_does_today: format!(
                "{} of {} production `{}` call sites enforce `{}`, while {} omit(s) it.",
                group.enforcing_sites.len(),
                group.total_sites,
                group.sink.label(),
                group.policy,
                outlier_labels.join(", "),
            ),
            simplification_tradeoff: format!(
                "Adding `{}` consistently (or routing these calls through one shared helper) prevents silent hangs or unchecked failures on `{}`; keep the omission only if the call intentionally relies on caller-side or streaming handling.",
                group.policy,
                group.sink.label(),
            ),
        });
    }
}

fn collect_complexity_rollups(
    index: &DossierRepositoryIndex<'_>,
    reviewed_paths: &HashSet<String>,
    rollups: &mut Vec<SubsystemRollup>,
) {
    for finding in &index.complexity.mode_flags {
        if !reviewed_paths.contains(&finding.method.file_path.to_lowercase()) {
            continue;
        }
        rollups.push(SubsystemRollup {
            kind: SubsystemRollupKind::MixedConcernEntanglement,
            title: format!(
                "Constant-switched mode flag `{}` in `{}` :: `{}`",
                finding.param_name,
                short_path(&finding.method.file_path),
                finding.method.method_name
            ),
            members: vec![SubsystemRollupMember {
                file_path: finding.method.file_path.clone(),
                method_name: finding.method.method_name.clone(),
                start_line: finding.method.start_line,
            }],
            linked_findings: Vec::new(),
            what_it_does_today: format!(
                "`{}:{}` :: `{}` branches on boolean flag `{}` ({}), and 100% of resolved callers pass constant literals ({} true, {} false).",
                short_path(&finding.method.file_path),
                finding.method.start_line,
                finding.method.method_name,
                finding.param_name,
                finding.branch_summary,
                finding.true_callers,
                finding.false_callers,
            ),
            simplification_tradeoff: format!(
                "Splitting the two modes into explicit functions removes control coupling and makes side effects obvious at call sites unless `{}` is part of a stable external API.",
                finding.param_name,
            ),
        });
    }

    for finding in &index.complexity.hidden_effects {
        if !reviewed_paths.contains(&finding.method.file_path.to_lowercase()) {
            continue;
        }
        rollups.push(SubsystemRollup {
            kind: SubsystemRollupKind::MixedConcernEntanglement,
            title: format!(
                "Hidden side-effect leak in {} `{}` :: `{}`",
                finding.contract_role,
                short_path(&finding.method.file_path),
                finding.method.method_name
            ),
            members: vec![SubsystemRollupMember {
                file_path: finding.method.file_path.clone(),
                method_name: finding.method.method_name.clone(),
                start_line: finding.method.start_line,
            }],
            linked_findings: Vec::new(),
            what_it_does_today: format!(
                "`{}:{}` :: `{}` presents a {} contract yet performs [{}] ({}).",
                short_path(&finding.method.file_path),
                finding.method.start_line,
                finding.method.method_name,
                finding.contract_role,
                finding.leaked_effects.join(", "),
                finding.effect_origin,
            ),
            simplification_tradeoff: "Moving persistent writes or process exits out of pure/query functions (or renaming to reflect the mutation) prevents surprising side effects during read/validation paths.".to_string(),
        });
    }

    for finding in &index.complexity.swallowed_soup {
        let in_scope = reviewed_paths.contains(&finding.method.file_path.to_lowercase())
            || finding
                .related_caller
                .as_ref()
                .is_some_and(|c| reviewed_paths.contains(&c.file_path.to_lowercase()));
        if !in_scope {
            continue;
        }
        let mut members = vec![SubsystemRollupMember {
            file_path: finding.method.file_path.clone(),
            method_name: finding.method.method_name.clone(),
            start_line: finding.method.start_line,
        }];
        let caller_clause = if let Some(caller) = &finding.related_caller {
            members.push(SubsystemRollupMember {
                file_path: caller.file_path.clone(),
                method_name: caller.method_name.clone(),
                start_line: caller.start_line,
            });
            format!(
                " Its caller `{}:{}` :: `{}` then stacks another broad catch/fallback around it.",
                short_path(&caller.file_path),
                caller.start_line,
                caller.method_name
            )
        } else {
            String::new()
        };
        rollups.push(SubsystemRollup {
            kind: SubsystemRollupKind::MixedConcernEntanglement,
            title: format!(
                "Swallowed-error soup ({}) in `{}` :: `{}`",
                finding.kind,
                short_path(&finding.method.file_path),
                finding.method.method_name
            ),
            members,
            linked_findings: Vec::new(),
            what_it_does_today: format!(
                "`{}:{}` :: `{}`: {}.{caller_clause}",
                short_path(&finding.method.file_path),
                finding.method.start_line,
                finding.method.method_name,
                finding.detail,
            ),
            simplification_tradeoff: "Letting failures propagate (or catching only narrow expected exception types with explicit handling) removes silent failure masking and redundant defensive fallbacks.".to_string(),
        });
    }
}

fn collect_assumption_rollups(
    index: &DossierRepositoryIndex<'_>,
    reviewed_paths: &HashSet<String>,
    rollups: &mut Vec<SubsystemRollup>,
) {
    for group in &index.assumptions.ignored_returns {
        let in_scope = reviewed_paths.contains(&group.callee.file_path.to_lowercase())
            || group
                .discarding_callers
                .iter()
                .any(|(m, _)| reviewed_paths.contains(&m.file_path.to_lowercase()));
        if !in_scope {
            continue;
        }
        let mut members = vec![SubsystemRollupMember {
            file_path: group.callee.file_path.clone(),
            method_name: group.callee.method_name.clone(),
            start_line: group.callee.start_line,
        }];
        let mut discarding_labels = Vec::new();
        for (caller, line) in &group.discarding_callers {
            members.push(SubsystemRollupMember {
                file_path: caller.file_path.clone(),
                method_name: caller.method_name.clone(),
                start_line: caller.start_line,
            });
            discarding_labels.push(format!(
                "`{}:{}` :: `{}` (L{line})",
                short_path(&caller.file_path),
                caller.start_line,
                caller.method_name
            ));
        }
        rollups.push(SubsystemRollup {
            kind: SubsystemRollupKind::AssumptionMismatch,
            title: format!(
                "Ignored return value from `{}` ({}/{} callers use it)",
                group.callee.method_name,
                group.using_callers.len(),
                group.total_callers
            ),
            members,
            linked_findings: Vec::new(),
            what_it_does_today: format!(
                "{} of {} callers of pure/value-returning `{}:{}` :: `{}` use its return value, while {} discard(s) it as a bare statement.",
                group.using_callers.len(),
                group.total_callers,
                short_path(&group.callee.file_path),
                group.callee.start_line,
                group.callee.method_name,
                discarding_labels.join(", "),
            ),
            simplification_tradeoff: format!(
                "Verify whether {} mistakenly assumes `{}` throws or mutates in place; check or assign the return value if it carries validation or computed state.",
                discarding_labels.join(", "),
                group.callee.method_name,
            ),
        });
    }

    for leak in &index.assumptions.sentinel_leaks {
        if !reviewed_paths.contains(&leak.method.file_path.to_lowercase()) {
            continue;
        }
        rollups.push(SubsystemRollup {
            kind: SubsystemRollupKind::AssumptionMismatch,
            title: format!(
                "Unchecked `-1` sentinel `{}` in `{}` :: `{}`",
                leak.var_name,
                short_path(&leak.method.file_path),
                leak.method.method_name
            ),
            members: vec![SubsystemRollupMember {
                file_path: leak.method.file_path.clone(),
                method_name: leak.method.method_name.clone(),
                start_line: leak.method.start_line,
            }],
            linked_findings: Vec::new(),
            what_it_does_today: format!(
                "`{}:{}` :: `{}` assigns `{}` from `{}` at L{} (which returns `-1` when not found) and indexes/slices with `{}` at L{} without a `-1` / `>= 0` guard.",
                short_path(&leak.method.file_path),
                leak.method.start_line,
                leak.method.method_name,
                leak.var_name,
                leak.call_kind,
                leak.assign_line,
                leak.var_name,
                leak.use_line,
            ),
            simplification_tradeoff: format!(
                "Checking `{0} >= 0` (or `{0} != -1`) before indexing/slicing prevents silent wrap-around or off-by-one slicing when the delimiter is absent.",
                leak.var_name,
            ),
        });
    }

    for mismatch in &index.assumptions.unit_mismatches {
        let in_scope = reviewed_paths.contains(&mismatch.caller.file_path.to_lowercase())
            || reviewed_paths.contains(&mismatch.callee.file_path.to_lowercase());
        if !in_scope {
            continue;
        }
        rollups.push(SubsystemRollup {
            kind: SubsystemRollupKind::AssumptionMismatch,
            title: format!(
                "Unit/scale mismatch: `{}` ({}) -> `{}` ({})",
                mismatch.arg_expr, mismatch.arg_unit, mismatch.param_name, mismatch.param_unit
            ),
            members: vec![
                SubsystemRollupMember {
                    file_path: mismatch.caller.file_path.clone(),
                    method_name: mismatch.caller.method_name.clone(),
                    start_line: mismatch.caller.start_line,
                },
                SubsystemRollupMember {
                    file_path: mismatch.callee.file_path.clone(),
                    method_name: mismatch.callee.method_name.clone(),
                    start_line: mismatch.callee.start_line,
                },
            ],
            linked_findings: Vec::new(),
            what_it_does_today: format!(
                "`{}:L{}` :: `{}` passes `{}` ({}) directly to `{}:{}` :: `{}` parameter `{}` ({}) with no unit conversion.",
                short_path(&mismatch.caller.file_path),
                mismatch.call_line,
                mismatch.caller.method_name,
                mismatch.arg_expr,
                mismatch.arg_unit,
                short_path(&mismatch.callee.file_path),
                mismatch.callee.start_line,
                mismatch.callee.method_name,
                mismatch.param_name,
                mismatch.param_unit,
            ),
            simplification_tradeoff: format!(
                "Converting `{}` from {} to {} (or renaming the variable/parameter if misnamed) eliminates silent magnitude bugs.",
                mismatch.arg_expr, mismatch.arg_unit, mismatch.param_unit,
            ),
        });
    }

    for group in &index.assumptions.caller_preconditions {
        let in_scope = reviewed_paths.contains(&group.callee.file_path.to_lowercase())
            || group
                .unguarded_callers
                .iter()
                .any(|m| reviewed_paths.contains(&m.file_path.to_lowercase()));
        if !in_scope {
            continue;
        }
        let mut members = vec![SubsystemRollupMember {
            file_path: group.callee.file_path.clone(),
            method_name: group.callee.method_name.clone(),
            start_line: group.callee.start_line,
        }];
        let mut outlier_labels = Vec::new();
        for caller in &group.unguarded_callers {
            members.push(SubsystemRollupMember {
                file_path: caller.file_path.clone(),
                method_name: caller.method_name.clone(),
                start_line: caller.start_line,
            });
            outlier_labels.push(format!(
                "`{}:{}` :: `{}`",
                short_path(&caller.file_path),
                caller.start_line,
                caller.method_name
            ));
        }
        rollups.push(SubsystemRollup {
            kind: SubsystemRollupKind::AssumptionMismatch,
            title: format!(
                "Caller precondition outlier: `{}` omitted before `{}` ({}/{} callers guard)",
                group.guard_label,
                group.callee.method_name,
                group.guarded_callers.len(),
                group.total_callers
            ),
            members,
            linked_findings: Vec::new(),
            what_it_does_today: format!(
                "{} of {} callers of `{}:{}` :: `{}` run `{}` before calling it, while {} call(s) it without `{}`.",
                group.guarded_callers.len(),
                group.total_callers,
                short_path(&group.callee.file_path),
                group.callee.start_line,
                group.callee.method_name,
                group.guard_label,
                outlier_labels.join(", "),
                group.guard_label,
            ),
            simplification_tradeoff: format!(
                "Verify whether {} relies on an upstream guarantee; otherwise enforcing `{}` (or moving the guard inside `{}`) closes the caller-side precondition gap.",
                outlier_labels.join(", "),
                group.guard_label,
                group.callee.method_name,
            ),
        });
    }
}

fn parse_method_label(label: &str) -> Option<SubsystemRollupMember> {
    let (file_and_line, method_name) = label.rsplit_once("::")?;
    let (file_path, line_text) = file_and_line.rsplit_once(':')?;
    let start_line = line_text.parse::<usize>().ok()?;
    Some(SubsystemRollupMember {
        file_path: file_path.to_string(),
        method_name: method_name.to_string(),
        start_line,
    })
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

fn short_method_label(label: &str) -> String {
    if let Some(member) = parse_method_label(label) {
        format!(
            "`{}:{}` :: `{}`",
            short_path(&member.file_path),
            member.start_line,
            member.method_name
        )
    } else {
        format!("`{label}`")
    }
}

fn normalize_path_key(path: &str) -> String {
    path.replace('\\', "/").to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::product_contract::SlopPattern;
    use crate::slop_cases::{CaseEvidence, ProofLevel};

    fn sample_case(file: &str, method: &str, tier: FindingTier, pattern: SlopPattern) -> SlopCase {
        SlopCase {
            case_id: format!("unit-{method}"),
            tier,
            pattern,
            mechanism: "sample".to_string(),
            intent: "sample".to_string(),
            evidence: vec![CaseEvidence {
                unit_id: format!("unit-{method}"),
                file_path: file.to_string(),
                method_name: method.to_string(),
                start_line: 10,
                end_line: 12,
                quote: "pass".to_string(),
            }],
            affected_units: vec![format!("unit-{method}")],
            contract_boundary: "sample".to_string(),
            counterfactual: "sample".to_string(),
            counterfactual_edits: vec![],
            proof_level: ProofLevel::P0SourceReasoning,
            unresolved_assumptions: vec![],
            provenance: vec![],
        }
    }

    #[test]
    fn finalize_keeps_finding_backed_drift_and_drops_clean_unlinked_drift() {
        let candidates = vec![
            SubsystemRollup {
                kind: SubsystemRollupKind::CrossFileDriftPair,
                title: "Cross-file drift pair: `_bump_semver`".to_string(),
                members: vec![
                    SubsystemRollupMember {
                        file_path: "src/webhook_commands.py".to_string(),
                        method_name: "_bump_semver".to_string(),
                        start_line: 18,
                    },
                    SubsystemRollupMember {
                        file_path: "src/tags.py".to_string(),
                        method_name: "bump_semver".to_string(),
                        start_line: 27,
                    },
                ],
                linked_findings: vec![],
                what_it_does_today: "divergent".to_string(),
                simplification_tradeoff: "confirm canonical".to_string(),
            },
            SubsystemRollup {
                kind: SubsystemRollupKind::CrossFileDriftPair,
                title: "Cross-file drift pair: `intentional_clean`".to_string(),
                members: vec![SubsystemRollupMember {
                    file_path: "src/clean.py".to_string(),
                    method_name: "intentional_clean".to_string(),
                    start_line: 1,
                }],
                linked_findings: vec![],
                what_it_does_today: "distinct".to_string(),
                simplification_tradeoff: "distinct".to_string(),
            },
        ];

        let cases = vec![sample_case(
            "src/webhook_commands.py",
            "_bump_semver",
            FindingTier::KindaSlop,
            SlopPattern::ContractDrift,
        )];

        let finalized = finalize_subsystem_rollups(candidates, &cases);
        assert_eq!(finalized.len(), 1);
        assert!(finalized[0].title.contains("_bump_semver"));
        assert_eq!(finalized[0].linked_findings.len(), 1);
        assert!(finalized[0].linked_findings[0].contains("contract_drift"));
    }
}
