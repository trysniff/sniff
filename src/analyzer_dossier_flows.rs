use super::flow_facts::{FlowFactSheet, compute_flow_fact_sheet};
use super::twins::build_structural_twin_index;
use super::{has_external_visibility, is_test_path};
use crate::llm::{LLMClient, ResponseSchema};
use crate::report_types::{ConnectedFlowEvidence, ConnectedFlowFinding, ConnectedFlowTrack};
use crate::roles::{FileRole, classify_file_role};
use crate::semantic_method_join::{CompilerMethodReference, method_context_key};
use crate::types::{FileRecord, MethodRecord};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;

pub(crate) const DEFAULT_MAX_CONNECTED_FLOWS: usize = 15;
const SCOPED_MAX_CONNECTED_FLOWS: usize = 30;
const MAX_CLEAN_FALLBACK_FLOWS: usize = 3;
const MAX_FLOW_DEPTH: usize = 4;
const MAX_FLOW_METHODS: usize = 12;
const MAX_FLOW_LOC: usize = 650;
const MIN_FLOW_METHODS: usize = 3;
const MIN_FLOW_LOC: usize = 55;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FlowMemberRole {
    ExternalBoundary,
    InternalOnly,
}

impl FlowMemberRole {
    pub(crate) fn tag(self) -> &'static str {
        match self {
            Self::ExternalBoundary => "EXTERNAL CONTRACT BOUNDARY",
            Self::InternalOnly => "SCIP-PROVEN INTERNAL ONLY",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FlowMember {
    pub(crate) file_path: String,
    pub(crate) method_name: String,
    pub(crate) start_line: usize,
    pub(crate) end_line: usize,
    pub(crate) loc: usize,
    pub(crate) depth: usize,
    pub(crate) role: FlowMemberRole,
    pub(crate) external_caller_count: usize,
    pub(crate) external_caller_examples: Vec<String>,
    pub(crate) source: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FlowEdge {
    pub(crate) caller: String,
    pub(crate) callee: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OmittedCalleeSummary {
    pub(crate) label: String,
    pub(crate) signature: String,
    pub(crate) always_throws: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConnectedFlow {
    pub(crate) flow_id: String,
    pub(crate) root_label: String,
    pub(crate) members: Vec<FlowMember>,
    pub(crate) edges: Vec<FlowEdge>,
    pub(crate) omitted_callees: Vec<OmittedCalleeSummary>,
    pub(crate) fact_sheet: FlowFactSheet,
    pub(crate) total_loc: usize,
    pub(crate) internal_loc: usize,
    pub(crate) internal_count: usize,
    pub(crate) thin_internal_count: usize,
    pub(crate) distinct_files: usize,
    pub(crate) max_depth: usize,
    pub(crate) branch_count: usize,
    pub(crate) signal_hits: usize,
    pub(crate) score: usize,
}

struct ProdMethod<'a> {
    file: &'a FileRecord,
    method: &'a MethodRecord,
    lower_path: String,
    context_key: String,
    short_label: String,
    branch_count: usize,
}

pub(crate) fn carve_connected_flows(
    file_records: &[FileRecord],
    files_by_lower_path: &HashMap<String, usize>,
    test_runner_methods: &HashSet<(String, usize)>,
    compiler_method_references: &[CompilerMethodReference],
    reviewed_paths: Option<&HashSet<String>>,
    signal_methods: &HashSet<(String, usize)>,
    max_flows: usize,
) -> Vec<ConnectedFlow> {
    if max_flows == 0 {
        return Vec::new();
    }

    let mut prod_methods = Vec::<ProdMethod<'_>>::new();
    let mut methods_by_file = vec![Vec::<usize>::new(); file_records.len()];
    let mut key_to_idx = HashMap::<String, usize>::new();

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
            let context_key = method_context_key(&file.file_path, &method.name, method.start_line);
            let short_label = format!(
                "{}:{}::{}",
                short_path_tail(&file.file_path),
                method.start_line,
                method.name
            );
            let branch_count = count_branches(&method.source);
            key_to_idx.insert(context_key.to_lowercase(), idx);
            methods_by_file[file_idx].push(idx);
            prod_methods.push(ProdMethod {
                file,
                method,
                lower_path: lower_path.clone(),
                context_key,
                short_label,
                branch_count,
            });
        }
    }

    if prod_methods.len() < MIN_FLOW_METHODS {
        return Vec::new();
    }

    let mut callers_of = vec![BTreeSet::<usize>::new(); prod_methods.len()];
    let mut callees_of = vec![BTreeSet::<usize>::new(); prod_methods.len()];
    let mut non_method_external_refs = vec![0usize; prod_methods.len()];

    for edge in compiler_method_references {
        let Some(&src_idx) = key_to_idx.get(&edge.source_method.to_lowercase()) else {
            if let Some(&dst_idx) = key_to_idx.get(&edge.target_method.to_lowercase()) {
                non_method_external_refs[dst_idx] += 1;
            }
            continue;
        };
        let Some(&dst_idx) = key_to_idx.get(&edge.target_method.to_lowercase()) else {
            continue;
        };
        if src_idx != dst_idx {
            callees_of[src_idx].insert(dst_idx);
            callers_of[dst_idx].insert(src_idx);
        }
    }

    for (callee_idx, callee) in prod_methods.iter().enumerate() {
        for reference in &callee.method.references {
            let ref_lower = reference.file_path.to_lowercase();
            let Some(&file_idx) = files_by_lower_path.get(&ref_lower) else {
                non_method_external_refs[callee_idx] += 1;
                continue;
            };
            if is_non_production_file(&file_records[file_idx]) {
                non_method_external_refs[callee_idx] += 1;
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
                if caller_idx != callee_idx {
                    callees_of[caller_idx].insert(callee_idx);
                    callers_of[callee_idx].insert(caller_idx);
                }
            } else {
                non_method_external_refs[callee_idx] += 1;
            }
        }
    }

    let twin_index = build_structural_twin_index(file_records, test_runner_methods);
    let mut candidates = Vec::<(Vec<usize>, ConnectedFlow)>::new();

    for (root_idx, root) in prod_methods.iter().enumerate() {
        if matches!(classify_file_role(&root.file.file_path), FileRole::Script) {
            continue;
        }
        if callees_of[root_idx].len() < 2 {
            continue;
        }
        let is_root_candidate = callers_of[root_idx].is_empty()
            || has_external_visibility(root.method)
            || root.method.is_exported
            || non_method_external_refs[root_idx] > 0
            || !root.method.name.starts_with('_');
        if !is_root_candidate {
            continue;
        }

        let mut depths = BTreeMap::<usize, usize>::new();
        let mut order = Vec::<usize>::new();
        let mut queue = VecDeque::<(usize, usize)>::new();
        let mut acc_loc = 0usize;

        depths.insert(root_idx, 0);
        order.push(root_idx);
        acc_loc += root.method.loc;
        queue.push_back((root_idx, 0));

        while let Some((curr, depth)) = queue.pop_front() {
            if depth >= MAX_FLOW_DEPTH || order.len() >= MAX_FLOW_METHODS {
                break;
            }
            let mut next_callees: Vec<usize> = callees_of[curr]
                .iter()
                .copied()
                .filter(|idx| !depths.contains_key(idx))
                .collect();
            next_callees.sort_by_key(|&idx| {
                let pm = &prod_methods[idx];
                let fan_in = callers_of[idx].len() + non_method_external_refs[idx];
                let is_ubiquitous = usize::from(fan_in >= 8);
                let is_tiny_util = usize::from(pm.method.loc <= 4 && fan_in >= 4);
                (
                    is_ubiquitous,
                    is_tiny_util,
                    usize::from(has_external_visibility(pm.method) || pm.method.is_exported),
                    fan_in,
                    pm.lower_path != root.lower_path,
                    pm.method.start_line,
                )
            });

            for callee_idx in next_callees {
                if order.len() >= MAX_FLOW_METHODS {
                    break;
                }
                let callee = &prod_methods[callee_idx];
                let fan_in = callers_of[callee_idx].len() + non_method_external_refs[callee_idx];
                if fan_in >= 12 && callee.lower_path != root.lower_path {
                    continue;
                }
                if acc_loc + callee.method.loc > MAX_FLOW_LOC && order.len() >= MIN_FLOW_METHODS {
                    continue;
                }
                depths.insert(callee_idx, depth + 1);
                order.push(callee_idx);
                acc_loc += callee.method.loc;
                queue.push_back((callee_idx, depth + 1));
            }
        }

        if order.len() < MIN_FLOW_METHODS || acc_loc < MIN_FLOW_LOC {
            continue;
        }

        if let Some(scope_paths) = reviewed_paths {
            let touches_scope = order
                .iter()
                .any(|&idx| scope_paths.contains(&prod_methods[idx].lower_path));
            if !touches_scope {
                continue;
            }
        }

        let member_set: HashSet<usize> = order.iter().copied().collect();
        let mut members = Vec::<FlowMember>::with_capacity(order.len());
        let mut internal_count = 0usize;
        let mut internal_loc = 0usize;
        let mut thin_internal_count = 0usize;
        let mut distinct_files_set = HashSet::<&str>::new();
        let mut max_depth = 0usize;
        let mut branch_count = 0usize;
        let mut signal_hits = 0usize;

        for &idx in &order {
            let pm = &prod_methods[idx];
            let depth = depths[&idx];
            max_depth = max_depth.max(depth);
            distinct_files_set.insert(pm.lower_path.as_str());
            branch_count += pm.branch_count;
            if signal_methods.contains(&(pm.lower_path.clone(), pm.method.start_line)) {
                signal_hits += 1;
            }

            let ext_callers: Vec<String> = callers_of[idx]
                .iter()
                .filter(|c| !member_set.contains(c))
                .take(4)
                .map(|&c| prod_methods[c].short_label.clone())
                .collect();
            let ext_count = callers_of[idx]
                .iter()
                .filter(|c| !member_set.contains(c))
                .count()
                + non_method_external_refs[idx];
            let externally_visible = idx == root_idx
                || ext_count > 0
                || has_external_visibility(pm.method)
                || pm.method.is_exported;
            let role = if externally_visible {
                FlowMemberRole::ExternalBoundary
            } else {
                internal_count += 1;
                internal_loc += pm.method.loc;
                let delegates_inside = callees_of[idx].iter().any(|c| member_set.contains(c));
                if pm.method.loc <= 14 && delegates_inside {
                    thin_internal_count += 1;
                }
                FlowMemberRole::InternalOnly
            };
            members.push(FlowMember {
                file_path: pm.file.file_path.clone(),
                method_name: pm.method.name.clone(),
                start_line: pm.method.start_line,
                end_line: pm.method.end_line,
                loc: pm.method.loc,
                depth,
                role,
                external_caller_count: ext_count,
                external_caller_examples: ext_callers,
                source: pm.method.source.clone(),
            });
        }

        let distinct_files = distinct_files_set.len();
        if internal_count == 0 && distinct_files < 2 {
            continue;
        }

        let mut edges = Vec::<FlowEdge>::new();
        let mut omitted_indices = BTreeSet::<usize>::new();
        for &src_idx in &order {
            for &dst_idx in &callees_of[src_idx] {
                if member_set.contains(&dst_idx) {
                    edges.push(FlowEdge {
                        caller: prod_methods[src_idx].short_label.clone(),
                        callee: prod_methods[dst_idx].short_label.clone(),
                    });
                } else {
                    omitted_indices.insert(dst_idx);
                }
            }
        }
        let mut omitted_callees: Vec<OmittedCalleeSummary> = omitted_indices
            .into_iter()
            .map(|dst_idx| {
                let pm = &prod_methods[dst_idx];
                let signature = extract_method_signature(&pm.method.source);
                let always_throws = always_terminates_via_throw(&pm.method.source, &signature);
                OmittedCalleeSummary {
                    label: pm.short_label.clone(),
                    signature,
                    always_throws,
                }
            })
            .collect();
        omitted_callees.sort_by(|a, b| {
            b.always_throws
                .cmp(&a.always_throws)
                .then_with(|| a.label.cmp(&b.label))
        });
        omitted_callees.truncate(24);

        // Sprawl-aware ranking:
        // Reward multi-hop call depth, cross-file hops, thin internal wrapper layers, and
        // repo-graph signal hits (twins/chains/boundaries/state), while penalizing flat
        // 1-hop command/router dispatchers (e.g. `cli.py::main` -> 11 unrelated `_cmd_*` handlers).
        let is_flat_fanout_router =
            max_depth <= 1 && distinct_files == 1 && order.len() >= 6 && signal_hits == 0;
        let base_score = internal_loc * 2
            + acc_loc
            + internal_count * 30
            + thin_internal_count * 80
            + distinct_files * 75
            + max_depth * 110
            + branch_count * 6
            + signal_hits * 180;
        let score = if is_flat_fanout_router {
            base_score / 3
        } else {
            base_score
        };

        let mut flow = ConnectedFlow {
            flow_id: format!("flow-{}", root.context_key),
            root_label: root.short_label.clone(),
            members,
            edges,
            omitted_callees,
            fact_sheet: FlowFactSheet::default(),
            total_loc: acc_loc,
            internal_loc,
            internal_count,
            thin_internal_count,
            distinct_files,
            max_depth,
            branch_count,
            signal_hits,
            score,
        };
        let member_records: Vec<&MethodRecord> =
            order.iter().map(|&idx| prod_methods[idx].method).collect();
        let fact_sheet = compute_flow_fact_sheet(&flow, &member_records, &twin_index);
        flow.score = flow.score.saturating_add(fact_sheet.fact_score());
        flow.fact_sheet = fact_sheet;
        candidates.push((order, flow));
    }

    candidates.sort_by(|a, b| {
        b.1.fact_sheet
            .facts
            .is_empty()
            .cmp(&a.1.fact_sheet.facts.is_empty())
            .then_with(|| b.1.score.cmp(&a.1.score))
            .then_with(|| b.1.signal_hits.cmp(&a.1.signal_hits))
            .then_with(|| b.1.max_depth.cmp(&a.1.max_depth))
            .then_with(|| a.1.root_label.cmp(&b.1.root_label))
    });

    let effective_max = if reviewed_paths.is_some() {
        max_flows.max(SCOPED_MAX_CONNECTED_FLOWS)
    } else {
        max_flows
    };
    let has_fact_bearing_candidate = candidates
        .iter()
        .any(|(_, f)| !f.fact_sheet.facts.is_empty());

    let mut selected_sets = Vec::<HashSet<usize>>::new();
    let mut selected = Vec::<ConnectedFlow>::new();
    let mut clean_selected = 0usize;
    for (order, flow) in candidates {
        let is_clean_flow = flow.fact_sheet.facts.is_empty();
        // Protect clean high-LOC domain logic from unnecessary LLM auditing on full scans:
        // once fact-bearing flows exist, cap clean fallback flows to top high-sprawl/signal ones.
        if reviewed_paths.is_none()
            && has_fact_bearing_candidate
            && is_clean_flow
            && clean_selected >= MAX_CLEAN_FALLBACK_FLOWS
        {
            continue;
        }
        let cur_set: HashSet<usize> = order.into_iter().collect();
        let overlaps = selected_sets.iter().any(|existing| {
            let shared = cur_set.intersection(existing).count();
            let smaller = cur_set.len().min(existing.len()).max(1);
            shared * 100 >= smaller * 55
        });
        if overlaps {
            continue;
        }
        if is_clean_flow {
            clean_selected += 1;
        }
        selected_sets.push(cur_set);
        selected.push(flow);
        if selected.len() >= effective_max {
            break;
        }
    }

    selected
}

pub(crate) fn render_flow_packet(flow: &ConnectedFlow) -> String {
    let mut out = String::new();
    out.push_str(&format!("=== CONNECTED FLOW: {} ===\n", flow.root_label));
    out.push_str(&format!(
        "Summary: {} methods ({} external boundary, {} SCIP-proven internal-only), {} total LOC ({} internal LOC), {} file(s), max call depth {}, {} control branches.\n",
        flow.members.len(),
        flow.members.len().saturating_sub(flow.internal_count),
        flow.internal_count,
        flow.total_loc,
        flow.internal_loc,
        flow.distinct_files,
        flow.max_depth,
        flow.branch_count,
    ));
    out.push_str(
        &flow
            .fact_sheet
            .render(flow.internal_loc, flow.internal_count),
    );
    out.push_str("Call graph edges inside this flow:\n");
    for edge in &flow.edges {
        out.push_str(&format!("  - {} -> {}\n", edge.caller, edge.callee));
    }
    if !flow.omitted_callees.is_empty() {
        out.push_str(
            "Omitted repository callees called by this flow (bodies not shown; do NOT speculate beyond these signatures):\n",
        );
        for callee in &flow.omitted_callees {
            let throw_note = if callee.always_throws {
                " [ALWAYS THROWS / NEVER RETURNS]"
            } else {
                ""
            };
            out.push_str(&format!(
                "  - {} => `{}`{throw_note}\n",
                callee.label, callee.signature
            ));
        }
    }
    out.push('\n');

    for (idx, m) in flow.members.iter().enumerate() {
        let ext_info = if m.role == FlowMemberRole::ExternalBoundary {
            if m.external_caller_examples.is_empty() {
                format!(
                    " | external/exported surface (external_refs={})",
                    m.external_caller_count
                )
            } else {
                format!(
                    " | external callers ({}): {}",
                    m.external_caller_count,
                    m.external_caller_examples.join(", ")
                )
            }
        } else {
            " | 0 callers outside this flow (safe to collapse/inline/merge)".to_string()
        };
        out.push_str(&format!(
            "--- [{idx}] [{}] {}:{}..{} :: {} (depth={}, {} LOC{ext_info}) ---\n",
            m.role.tag(),
            short_path_tail(&m.file_path),
            m.start_line,
            m.end_line,
            m.method_name,
            m.depth,
            m.loc,
        ));
        for (offset, line) in m.source.lines().enumerate() {
            out.push_str(&format!("{:>5}: {}\n", m.start_line + offset, line));
        }
        out.push('\n');
    }
    out
}

pub(crate) fn build_connected_flow_audit_prompt(flow: &ConnectedFlow) -> String {
    let packet = render_flow_packet(flow);
    format!(
        r#"You are auditing ONE compiler-carved connected code flow (entrypoint + downstream helpers) as a whole subsystem.

Every method below is tagged by SCIP compiler analysis as either:
- [EXTERNAL CONTRACT BOUNDARY]: Called from outside this flow or exported. Its external signature and observable contract MUST remain intact.
- [SCIP-PROVEN INTERNAL ONLY]: Zero callers outside this flow. Safe to collapse, inline, merge, or delete if it adds unnecessary machinery.

Look at the ENTIRE flow together. Rust AST/SCIP analysis has ALREADY computed `Deterministic Flow Metrics` and `Deterministic Compiler/AST Facts` at the top of the packet.

STEP 1 — ADJUDICATE EVERY `[FACT N | ...]` FIRST:
- Each listed fact is compiler/AST-proven against the source below. For EVERY fact, decide whether it is:
  (a) A real issue to emit in `findings` (with exact evidence quotes, mechanism, contract boundary, and concrete collapse/fix), OR
  (b) An intentional domain/protocol contract (e.g., required callback signature, intentional distinct error precedence, or irreducible domain logic) — if so, explicitly explain why in `internal_layers_assessment` / `cross_boundary_checks` and do NOT emit it.
- If `Deterministic Compiler/AST Facts` is empty, treat this flow as likely clean domain complexity unless you prove a concrete cross-boundary contradiction verbatim from the lines below.

Report concrete, non-trivial findings across TWO tracks:

1. track = "sprawl_or_overengineering"
   - Look for genuine accidental complexity or bloat (e.g. 300 LOC doing a 50-LOC job):
     * Heavy parameter-threading / single-caller internal shuttling layers or pack->immediately-unpack dict/DTO boilerplate (`PLUMBING_AND_PARAM_THREADING_BLOAT`).
     * Pure pass-through internal wrappers, duplicated in-flow helpers (`IN_FLOW_STRUCTURAL_TWIN`), unused optional internal params (`NEVER_PASSED_INTERNAL_PARAM`), or redundant guards repeated across caller and callee (`REDUNDANT_CALLER_CALLEE_GUARD`).
     * Half-migrated or duplicated parallel internal paths where you can state BOTH the current internal footprint (methods + LOC) AND the concrete collapsed shape preserving every `[EXTERNAL CONTRACT BOUNDARY]` signature.
   - Do NOT flag necessary domain complexity (parsers, algorithms, distinct business rules with low plumbing), well-factored cohesion, naming, comments, or style preferences.

2. track = "broken_assumption_or_silent_failure"
   - Look ONLY for concrete contradictions visible BETWEEN TWO FUNCTIONS (or two code paths) IN THIS PACKET:
     * Forwarded parameters accepted and unread by an internal callee (`UNREAD_FORWARDED_PARAM`), or hardcoded `None`/`null` dropping caller inputs.
     * Dead half-migrated error/timeout/cleanup locals that are never assigned (`NEVER_ASSIGNED_LOCAL`).
     * Filtered-return collections indexed positionally by the caller (`FILTERED_RETURN_INDEX_MISMATCH`), swallowed/dropped error envelopes, or opt-out flags (`*_is_error=False`) that still unconditionally raise.
   - STRICTLY FORBIDDEN: Do NOT invent hypothetical external-input "what if?" scenarios on entrypoint arguments (e.g., "what if an external caller passes null/negative/malformed input?"). Do NOT assume an omitted/unshown callee (whether listed under "Omitted repository callees" or an external library call) swallows errors, fails to throw, or fails to validate unless its full body is shown in this packet or its signature proves it. Only report issues proven verbatim by the lines below.

If your analysis confirms the flow is clean and well-structured, return `"findings": []`. Never nitpick naming, formatting, comments, or standard readability splits.

Return ONLY valid JSON matching this exact schema (complete the analysis fields FIRST before deciding `findings`):
{{
  "flow_purpose": "1 sentence: what the external entrypoint actually needs to accomplish",
  "internal_layers_assessment": "concise audit of the SCIP-PROVEN INTERNAL ONLY methods and internal branches: which genuinely carry distinct domain logic vs which are redundant/dead/collapsible",
  "cross_boundary_checks": "concise check of the actual caller -> callee return values, error paths, and shared state transitions visible in this packet",
  "findings": [
    {{
      "track": "sprawl_or_overengineering" | "broken_assumption_or_silent_failure",
      "severity": "high" | "medium",
      "title": "short concrete title",
      "mechanism": "exact explanation grounded in the methods below",
      "involved_methods": ["file:line::method_name"],
      "evidence": [
        {{"file_path": "path shown in header", "start_line": 10, "end_line": 15, "quote": "exact copied line(s)"}}
      ],
      "contract_boundary": "which EXTERNAL CONTRACT BOUNDARY method(s) stay intact",
      "proposed_fix": "concrete collapsed shape or exact caller/callee fix"
    }}
  ]
}}

{packet}"#
    )
}

pub(crate) fn build_skeptic_verification_prompt(
    flow: &ConnectedFlow,
    candidates: &[ConnectedFlowFinding],
) -> String {
    let packet = render_flow_packet(flow);
    let mut candidate_block = String::new();
    for (idx, c) in candidates.iter().enumerate() {
        candidate_block.push_str(&format!(
            "CANDIDATE {idx}:\n  track: {}\n  severity: {}\n  title: {}\n  involved_methods: {}\n  mechanism: {}\n  contract_boundary: {}\n  proposed_fix: {}\n",
            c.track.label(),
            c.severity,
            c.title,
            c.involved_methods.join(", "),
            c.mechanism,
            c.contract_boundary,
            c.proposed_fix,
        ));
        for ev in &c.evidence {
            candidate_block.push_str(&format!(
                "  evidence ({}:{}-{}): {}\n",
                ev.file_path, ev.start_line, ev.end_line, ev.quote
            ));
        }
        candidate_block.push('\n');
    }

    format!(
        r#"You are an adversarial SKEPTIC VERIFIER for Sniff. Your ONLY job is to try to DISPROVE each candidate finding below by checking the exact source lines, indentation, control flow, and SCIP boundary tags in the flow packet.

For EACH candidate, check all 5 falsification tests:
1. Factual / control-flow accuracy: Re-read the EXACT lines and indentation cited. Did the candidate misread indentation, execution order, early returns, loop/branch scope, or variable assignment? If ANY factual claim in `mechanism` is false -> REJECT.
2. Reachability / necessity: Is the alleged dead code, unused variable, or duplicate check actually assigned/used/reachable on another path in the packet, or required for a distinct behavior? If yes -> REJECT.
3. SCIP boundary safety: Does `proposed_fix` delete, rename, or break the observable contract of any method tagged `[EXTERNAL CONTRACT BOUNDARY]`? If yes -> REJECT.
4. Non-speculation & non-nit: Is the candidate merely inventing a hypothetical external caller input ("what if a caller passes null?"), attacking necessary domain complexity without identifying concrete removable plumbing/duplication/dead machinery, or nitpicking clean cohesive decomposition/naming? If yes -> REJECT.
5. Omitted / external callee blind spot: Does the candidate depend on claiming what an omitted or unshown callee does (for example, claiming a helper "does not rethrow", "swallows errors", or "fails to validate" when that helper's full body is NOT shown in this packet, or contradicting an omitted-callee signature marked `: never` / `NoReturn` / `[ALWAYS THROWS / NEVER RETURNS]`)? If yes -> REJECT.

Respond with `confirmed` ONLY if every factual claim holds verbatim against the exact lines below and the issue is concrete and real. Otherwise respond with `rejected` and cite the exact line that disproves it.

Return ONLY valid JSON:
{{
  "verdicts": [
    {{
      "candidate_index": 0,
      "decision": "confirmed" | "rejected",
      "reason": "1-2 sentences citing the exact lines that confirm or disprove the candidate"
    }}
  ]
}}

=== CANDIDATES TO VERIFY ===
{candidate_block}
{packet}"#
    )
}

/// Stage 2A deterministic grounding gate (`$0`): parses raw Stage 1 JSON findings and drops
/// any finding with invalid schema, ungrounded quotes/lines, speculative external-input phrasing,
/// or proposed deletion of an `[EXTERNAL CONTRACT BOUNDARY]` method.
pub(crate) fn parse_and_ground_candidates(
    flow: &ConnectedFlow,
    raw_value: &serde_json::Value,
    context_files: &[FileRecord],
) -> Vec<ConnectedFlowFinding> {
    let Some(items) = raw_value.get("findings").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut grounded = Vec::new();

    for item in items {
        let Some(track_str) = item.get("track").and_then(|v| v.as_str()) else {
            continue;
        };
        let track = match track_str {
            "sprawl_or_overengineering" => ConnectedFlowTrack::SprawlOrOverengineering,
            "broken_assumption_or_silent_failure" => {
                ConnectedFlowTrack::BrokenAssumptionOrSilentFailure
            }
            _ => continue,
        };
        let severity = match item
            .get("severity")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_lowercase()
            .as_str()
        {
            "high" => "high".to_string(),
            "medium" => "medium".to_string(),
            _ => continue,
        };
        let title = item
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let mechanism = item
            .get("mechanism")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let contract_boundary = item
            .get("contract_boundary")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let proposed_fix = item
            .get("proposed_fix")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if title.is_empty() || mechanism.is_empty() || proposed_fix.is_empty() {
            continue;
        }

        let involved_methods: Vec<String> = item
            .get("involved_methods")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        if involved_methods.is_empty() {
            continue;
        }

        // 1. At least one involved method must match a real member in this flow.
        let matches_member = involved_methods.iter().any(|label| {
            flow.members.iter().any(|m| {
                label.contains(&m.method_name)
                    && (label.contains(&short_path_tail(&m.file_path)) || !label.contains(':'))
            })
        });
        if !matches_member {
            continue;
        }

        // 2. Every evidence item must ground verbatim against a real flow member's lines.
        let Some(raw_ev) = item.get("evidence").and_then(|v| v.as_array()) else {
            continue;
        };
        if raw_ev.is_empty() {
            continue;
        }
        let mut evidence = Vec::new();
        let mut all_grounded = true;
        for ev in raw_ev {
            let fp = ev
                .get("file_path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let sl = ev.get("start_line").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let el = ev.get("end_line").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let quote = ev
                .get("quote")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if fp.is_empty() || sl == 0 || el < sl || quote.is_empty() {
                all_grounded = false;
                break;
            }
            if let Some(canonical_path) =
                ground_evidence_against_flow(flow, context_files, fp, sl, el, quote)
            {
                evidence.push(ConnectedFlowEvidence {
                    file_path: canonical_path,
                    start_line: sl,
                    end_line: el,
                    quote: quote.to_string(),
                });
            } else {
                all_grounded = false;
                break;
            }
        }
        if !all_grounded || evidence.is_empty() {
            continue;
        }

        // 3. Anti-speculation guard on Track B (block hypothetical external-caller "what if"s).
        if track == ConnectedFlowTrack::BrokenAssumptionOrSilentFailure
            && looks_like_external_speculation(&mechanism)
        {
            continue;
        }

        // 4. SCIP boundary guard: reject proposals to delete/remove/inline an ExternalBoundary method.
        if proposes_deleting_external_boundary(flow, &proposed_fix) {
            continue;
        }

        grounded.push(ConnectedFlowFinding {
            track,
            severity,
            flow_root: flow.root_label.clone(),
            title,
            mechanism,
            involved_methods,
            evidence,
            contract_boundary,
            proposed_fix,
            verifier_note: String::new(),
        });
    }

    grounded
}

fn ground_evidence_against_flow(
    flow: &ConnectedFlow,
    context_files: &[FileRecord],
    reported_path: &str,
    start_line: usize,
    end_line: usize,
    quote: &str,
) -> Option<String> {
    let norm_reported = reported_path.replace('\\', "/").to_lowercase();
    let matching_members: Vec<&FlowMember> = flow
        .members
        .iter()
        .filter(|m| {
            let m_norm = m.file_path.replace('\\', "/").to_lowercase();
            let m_tail = short_path_tail(&m.file_path).to_lowercase();
            (m_norm == norm_reported
                || m_norm.ends_with(&norm_reported)
                || m_tail == norm_reported
                || norm_reported.ends_with(&m_tail))
                && end_line >= m.start_line.saturating_sub(2)
                && start_line <= m.end_line + 2
        })
        .collect();
    let member = matching_members.first()?;

    let file = context_files
        .iter()
        .find(|f| f.file_path.eq_ignore_ascii_case(&member.file_path))?;
    let lines: Vec<&str> = file.source.lines().collect();
    if start_line == 0 || start_line > lines.len() {
        return None;
    }
    // Allow ±2 line window around reported range for minor line-number drift.
    let lo = start_line.saturating_sub(3);
    let hi = (end_line + 2).min(lines.len());
    let window_norm = normalize_ws(&lines[lo..hi].join("\n"));
    let quote_norm = normalize_ws(quote);
    if quote_norm.len() < 6 {
        return None;
    }
    if window_norm.contains(&quote_norm) {
        Some(member.file_path.clone())
    } else {
        // Also check line-by-line match in case quote omitted blank/comment lines inside the slice.
        let non_empty_quote_lines: Vec<String> = quote
            .lines()
            .map(normalize_ws)
            .filter(|l| l.len() >= 4)
            .collect();
        if !non_empty_quote_lines.is_empty()
            && non_empty_quote_lines
                .iter()
                .all(|ql| window_norm.contains(ql.as_str()))
        {
            Some(member.file_path.clone())
        } else {
            None
        }
    }
}

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn looks_like_external_speculation(mechanism: &str) -> bool {
    let lower = mechanism.to_lowercase();
    [
        "if an external caller passes",
        "what if a caller passes",
        "if a caller passes null",
        "if a caller passes undefined",
        "if a caller passes none",
        "if untrusted external input",
        "could fail if an external caller",
    ]
    .iter()
    .any(|phrase| lower.contains(phrase))
}

fn proposes_deleting_external_boundary(flow: &ConnectedFlow, proposed_fix: &str) -> bool {
    let lower_fix = proposed_fix.to_lowercase();
    for m in &flow.members {
        if m.role != FlowMemberRole::ExternalBoundary {
            continue;
        }
        let name_lower = m.method_name.to_lowercase();
        if name_lower.len() < 4 {
            continue;
        }
        for verb in [
            "delete ",
            "remove ",
            "inline and delete ",
            "inline and remove ",
            "drop ",
        ] {
            let needle_plain = format!("{verb}{name_lower}");
            let needle_tick = format!("{verb}`{name_lower}`");
            if lower_fix.contains(&needle_plain) || lower_fix.contains(&needle_tick) {
                return true;
            }
        }
    }
    false
}

pub(crate) fn apply_skeptic_verdicts(
    candidates: Vec<ConnectedFlowFinding>,
    raw_verdicts: &serde_json::Value,
) -> Vec<ConnectedFlowFinding> {
    let Some(verdicts) = raw_verdicts.get("verdicts").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut verdict_by_index = HashMap::<usize, (&str, String)>::new();
    for v in verdicts {
        let Some(idx) = v.get("candidate_index").and_then(|x| x.as_u64()) else {
            continue;
        };
        let Some(decision) = v.get("decision").and_then(|x| x.as_str()) else {
            continue;
        };
        let reason = v
            .get("reason")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        verdict_by_index.insert(idx as usize, (decision, reason));
    }

    let mut confirmed = Vec::new();
    for (idx, mut cand) in candidates.into_iter().enumerate() {
        if let Some((decision, reason)) = verdict_by_index.get(&idx)
            && decision.eq_ignore_ascii_case("confirmed")
        {
            cand.verifier_note = reason.clone();
            confirmed.push(cand);
        }
    }
    confirmed
}

pub(crate) async fn run_connected_flow_audit(
    reviewed_files: &[FileRecord],
    context_files: &[FileRecord],
    compiler_method_references: &[CompilerMethodReference],
    signal_methods: &HashSet<(String, usize)>,
    client: Arc<LLMClient>,
    max_flows: usize,
) -> Result<(Vec<ConnectedFlowFinding>, usize, usize), String> {
    if reviewed_files.is_empty() || max_flows == 0 {
        return Ok((Vec::new(), 0, 0));
    }

    let mut files_by_lower_path = HashMap::with_capacity(context_files.len());
    let mut test_runner_methods = HashSet::new();
    for (idx, file) in context_files.iter().enumerate() {
        let lower = file.file_path.to_lowercase();
        files_by_lower_path.insert(lower.clone(), idx);
        test_runner_methods.extend(
            crate::scorer::method::cfg_test_method_lines(file)
                .into_iter()
                .map(|line| (lower.clone(), line)),
        );
    }

    let reviewed_paths: HashSet<String> = reviewed_files
        .iter()
        .map(|f| f.file_path.to_lowercase())
        .collect();
    let scope_filter = if reviewed_paths.len() < context_files.len() {
        Some(&reviewed_paths)
    } else {
        None
    };

    let flows = carve_connected_flows(
        context_files,
        &files_by_lower_path,
        &test_runner_methods,
        compiler_method_references,
        scope_filter,
        signal_methods,
        max_flows,
    );
    if flows.is_empty() {
        return Ok((Vec::new(), 0, 0));
    }

    let mut verified_findings = Vec::new();
    let mut total_in = 0usize;
    let mut total_out = 0usize;

    for flow in &flows {
        let prompt = build_connected_flow_audit_prompt(flow);
        let (raw_opt, in_tok, out_tok) = client
            .call_single(&prompt, ResponseSchema::ConnectedFlowAudit)
            .await?;
        total_in += in_tok;
        total_out += out_tok;
        let Some(raw) = raw_opt else {
            continue;
        };
        let grounded = parse_and_ground_candidates(flow, &raw, context_files);
        if grounded.is_empty() {
            continue;
        }
        let skeptic_prompt = build_skeptic_verification_prompt(flow, &grounded);
        let (verdict_opt, v_in, v_out) = client
            .call_single(&skeptic_prompt, ResponseSchema::ConnectedFlowVerification)
            .await?;
        total_in += v_in;
        total_out += v_out;
        if let Some(verdict_val) = verdict_opt {
            verified_findings.extend(apply_skeptic_verdicts(grounded, &verdict_val));
        }
    }

    let deduped = dedupe_connected_flow_findings(verified_findings);
    Ok((deduped, total_in, total_out))
}

pub(crate) fn dedupe_connected_flow_findings(
    findings: Vec<ConnectedFlowFinding>,
) -> Vec<ConnectedFlowFinding> {
    let mut kept = Vec::<ConnectedFlowFinding>::new();
    for cand in findings {
        let cand_methods = normalized_method_set(&cand.involved_methods);
        let dup_idx = kept.iter().position(|existing| {
            if existing.track != cand.track {
                return false;
            }
            let existing_methods = normalized_method_set(&existing.involved_methods);
            if !cand_methods.is_empty() && cand_methods == existing_methods {
                return true;
            }
            let shared_methods = cand_methods.intersection(&existing_methods).count();
            shared_methods >= 2 && evidence_overlaps(&existing.evidence, &cand.evidence)
        });
        if let Some(idx) = dup_idx {
            if cand.severity == "high" && kept[idx].severity != "high" {
                kept[idx] = cand;
            }
        } else {
            kept.push(cand);
        }
    }
    kept
}

fn normalized_method_set(methods: &[String]) -> BTreeSet<String> {
    methods
        .iter()
        .map(|m| m.replace('\\', "/").trim().to_lowercase())
        .filter(|m| !m.is_empty())
        .collect()
}

fn evidence_overlaps(a: &[ConnectedFlowEvidence], b: &[ConnectedFlowEvidence]) -> bool {
    a.iter().any(|ea| {
        let pa = ea.file_path.replace('\\', "/").to_lowercase();
        b.iter().any(|eb| {
            let pb = eb.file_path.replace('\\', "/").to_lowercase();
            (pa == pb || pa.ends_with(&pb) || pb.ends_with(&pa))
                && ea.start_line <= eb.end_line + 2
                && eb.start_line <= ea.end_line + 2
        })
    })
}

fn count_branches(source: &str) -> usize {
    let mut count = 0usize;
    for line in source.lines() {
        let t = line.trim();
        if t.starts_with("if ")
            || t.starts_with("if(")
            || t.starts_with("elif ")
            || t.starts_with("else if")
            || t.starts_with("} else if")
            || t.starts_with("except")
            || t.starts_with("catch")
            || t.starts_with("} catch")
            || t.starts_with("switch ")
            || t.starts_with("switch(")
            || t.starts_with("match ")
            || t.starts_with("case ")
        {
            count += 1;
        }
    }
    count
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

fn short_path_tail(path: &str) -> String {
    let norm = path.replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() <= 3 {
        norm
    } else {
        parts[parts.len() - 3..].join("/")
    }
}

fn extract_method_signature(source: &str) -> String {
    let mut parts = Vec::<&str>::new();
    let mut paren_depth: i32 = 0;
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if parts.is_empty()
            && (trimmed.starts_with('@')
                || trimmed.starts_with("//")
                || trimmed.starts_with("/*")
                || trimmed.starts_with('*')
                || trimmed.starts_with('#'))
        {
            continue;
        }
        parts.push(trimmed);
        let mut saw_body_open = false;
        let bytes = trimmed.as_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            match b {
                b'(' => paren_depth += 1,
                b')' => paren_depth = (paren_depth - 1).max(0),
                b'{' if paren_depth == 0 => {
                    saw_body_open = true;
                    break;
                }
                b'=' if paren_depth == 0 && bytes.get(i + 1) == Some(&b'>') => {
                    saw_body_open = true;
                    break;
                }
                _ => {}
            }
        }
        if saw_body_open || (paren_depth == 0 && trimmed.ends_with(':')) || parts.len() >= 6 {
            break;
        }
    }
    let joined = parts.join(" ");
    // Cut at the first body-opening `{` or `=>` outside parentheses so inline TS object types
    // like `meta: { phase: string }` remain intact in the signature.
    let mut depth: i32 = 0;
    let mut cut_at = joined.len();
    let bytes = joined.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => depth = (depth - 1).max(0),
            b'{' if depth == 0 => {
                cut_at = i;
                break;
            }
            b'=' if depth == 0 && bytes.get(i + 1) == Some(&b'>') => {
                cut_at = i;
                break;
            }
            _ => {}
        }
    }
    let sig = joined[..cut_at].trim().trim_end_matches(':').trim();
    let normalized = normalize_ws(sig);
    if normalized.chars().count() > 140 {
        let clipped: String = normalized.chars().take(137).collect();
        format!("{clipped}...")
    } else {
        normalized
    }
}

fn always_terminates_via_throw(source: &str, signature: &str) -> bool {
    let sig_compact = signature.replace(' ', "");
    if sig_compact.ends_with(":never")
        || sig_compact.contains("):never")
        || sig_compact.contains("->NoReturn")
        || sig_compact.contains("->Never")
        || sig_compact.contains("->!")
    {
        return true;
    }

    let mut has_return = false;
    let mut last_stmt = "";
    for line in source.lines().skip(1) {
        let t = line.trim();
        if t.is_empty()
            || t == "}"
            || t == "{"
            || t.starts_with("//")
            || t.starts_with('#')
            || t.starts_with("/*")
            || t.starts_with('*')
        {
            continue;
        }
        if t == "return"
            || t.starts_with("return ")
            || t.starts_with("return;")
            || t.starts_with("return(")
        {
            has_return = true;
        }
        last_stmt = t;
    }
    if has_return {
        return false;
    }
    // Only treat the final statement as unconditional if it sits at the function's top body indent.
    let top_indent = source
        .lines()
        .skip(1)
        .filter_map(|line| {
            let t = line.trim();
            if t.is_empty()
                || t == "}"
                || t.starts_with("//")
                || t.starts_with('#')
                || t.starts_with("/*")
                || t.starts_with('*')
                || t.starts_with("\"\"\"")
            {
                None
            } else {
                Some(line.len() - line.trim_start().len())
            }
        })
        .min();
    let last_indent = source
        .lines()
        .rev()
        .find(|line| line.trim() == last_stmt)
        .map(|line| line.len() - line.trim_start().len());
    let is_top_level = top_indent.is_some() && last_indent == top_indent;
    is_top_level && (last_stmt.starts_with("throw ") || last_stmt.starts_with("raise "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::{parse_source_checked, parse_source_for_review_checked};
    use crate::types::Reference;
    use std::path::Path;

    fn add_ref(file: &mut FileRecord, method_name: &str, ref_file: &str, line: usize) {
        let method = file
            .methods
            .iter_mut()
            .find(|m| m.name == method_name)
            .expect("callee method");
        method.references.push(Reference {
            file_path: ref_file.to_string(),
            line,
            snippet: String::new(),
        });
        method.real_ref_count = method.references.len();
    }

    #[test]
    fn carves_connected_flow_and_tags_internal_only_vs_external_boundary() {
        let long_src = r#"
export function runPipeline(input: string): string {
  const cleaned = _normalizeInput(input);
  const adapted = _adaptPayload(cleaned);
  const checked = _validateAdapted(adapted);
  return _formatOutput(checked);
}

function _normalizeInput(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    return "empty";
  }
  const lowered = trimmed.toLowerCase();
  if (lowered.startsWith("http://")) {
    return lowered;
  }
  if (lowered.startsWith("https://")) {
    return lowered;
  }
  return `https://${lowered}`;
}

function _adaptPayload(url: string): { value: string; kind: string } {
  if (url.includes("localhost")) {
    return { value: url, kind: "local" };
  }
  if (url.includes("internal")) {
    return { value: url, kind: "internal" };
  }
  if (url.includes("staging")) {
    return { value: url, kind: "staging" };
  }
  return { value: url, kind: "public" };
}

function _validateAdapted(dto: { value: string; kind: string }): { value: string; kind: string } {
  if (!dto.value) {
    return { value: "empty", kind: "invalid" };
  }
  if (dto.kind === "local") {
    return dto;
  }
  if (dto.kind === "internal") {
    return dto;
  }
  return dto;
}

function _formatOutput(dto: { value: string; kind: string }): string {
  if (dto.kind === "local") {
    return `local:${dto.value}`;
  }
  if (dto.kind === "internal") {
    return `internal:${dto.value}`;
  }
  if (dto.kind === "staging") {
    return `staging:${dto.value}`;
  }
  return `public:${dto.value}`;
}

export function otherExternalCaller(): string {
  return _formatOutput({ value: "x", kind: "public" });
}
"#;
        let mut f2 = parse_source_checked("src/pipeline.ts", long_src.as_bytes()).unwrap();
        add_ref(&mut f2, "_normalizeInput", "src/pipeline.ts", 3);
        add_ref(&mut f2, "_adaptPayload", "src/pipeline.ts", 4);
        add_ref(&mut f2, "_validateAdapted", "src/pipeline.ts", 5);
        add_ref(&mut f2, "_formatOutput", "src/pipeline.ts", 6);
        add_ref(&mut f2, "_formatOutput", "src/pipeline.ts", 64);

        let files2 = vec![f2];
        let by_lower2: HashMap<String, usize> = files2
            .iter()
            .enumerate()
            .map(|(i, file)| (file.file_path.to_lowercase(), i))
            .collect();
        let flows = carve_connected_flows(
            &files2,
            &by_lower2,
            &HashSet::new(),
            &[],
            None,
            &HashSet::new(),
            5,
        );
        assert_eq!(flows.len(), 1, "expected 1 carved flow, got {:?}", flows);
        let flow = &flows[0];
        let role_of = |name: &str| {
            flow.members
                .iter()
                .find(|m| m.method_name == name)
                .map(|m| m.role)
        };
        assert_eq!(
            role_of("runPipeline"),
            Some(FlowMemberRole::ExternalBoundary)
        );
        assert_eq!(
            role_of("_normalizeInput"),
            Some(FlowMemberRole::InternalOnly)
        );
        assert_eq!(role_of("_adaptPayload"), Some(FlowMemberRole::InternalOnly));
        assert_eq!(
            role_of("_validateAdapted"),
            Some(FlowMemberRole::InternalOnly)
        );
        assert_eq!(
            role_of("_formatOutput"),
            Some(FlowMemberRole::ExternalBoundary)
        );
    }

    #[test]
    fn sprawl_ranking_penalizes_flat_cli_router_below_deep_multi_hop_flow() {
        let router_src = r#"
export function main(cmd: string): number {
  if (cmd === "a") return _cmdA();
  if (cmd === "b") return _cmdB();
  if (cmd === "c") return _cmdC();
  if (cmd === "d") return _cmdD();
  if (cmd === "e") return _cmdE();
  return _cmdF();
}
function _cmdA(): number {
  const a = 1;
  const b = 2;
  const c = 3;
  const d = 4;
  const e = 5;
  const f = 6;
  return a + b + c + d + e + f;
}
function _cmdB(): number {
  const a = 1;
  const b = 2;
  const c = 3;
  const d = 4;
  const e = 5;
  const f = 6;
  return a + b + c + d + e + f;
}
function _cmdC(): number {
  const a = 1;
  const b = 2;
  const c = 3;
  const d = 4;
  const e = 5;
  const f = 6;
  return a + b + c + d + e + f;
}
function _cmdD(): number {
  const a = 1;
  const b = 2;
  const c = 3;
  const d = 4;
  const e = 5;
  const f = 6;
  return a + b + c + d + e + f;
}
function _cmdE(): number {
  const a = 1;
  const b = 2;
  const c = 3;
  const d = 4;
  const e = 5;
  const f = 6;
  return a + b + c + d + e + f;
}
function _cmdF(): number {
  const a = 1;
  const b = 2;
  const c = 3;
  const d = 4;
  const e = 5;
  const f = 6;
  return a + b + c + d + e + f;
}
"#;
        let deep_a = r#"
export function handleOrder(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    return "";
  }
  const step1 = _wrapStep1(trimmed);
  if (!step1) {
    return "fallback";
  }
  return _wrapStep2(step1);
}
function _wrapStep1(raw: string): string {
  if (!raw) {
    return "";
  }
  const lowered = raw.toLowerCase();
  if (lowered.startsWith("skip")) {
    return "";
  }
  if (lowered.startsWith("noop")) {
    return "";
  }
  return _wrapStep2(lowered);
}
function _wrapStep2(raw: string): string {
  if (raw.length > 10) {
    return normalizeLeaf(raw);
  }
  if (raw.length > 5) {
    return normalizeLeaf(raw.trim());
  }
  if (raw.length > 2) {
    return normalizeLeaf(raw.toUpperCase());
  }
  return normalizeLeaf(raw.toLowerCase());
}
"#;
        let deep_b = r#"
export function normalizeLeaf(v: string): string {
  if (v.startsWith("x")) {
    return v.slice(1);
  }
  if (v.endsWith("y")) {
    return v.slice(0, -1);
  }
  if (v.includes("z")) {
    return v.replace("z", "");
  }
  if (v.includes("w")) {
    return v.replace("w", "");
  }
  if (v.includes("q")) {
    return v.replace("q", "");
  }
  if (v.includes("k")) {
    return v.replace("k", "");
  }
  if (v.includes("m")) {
    return v.replace("m", "");
  }
  return v;
}
"#;
        let mut f_router = parse_source_checked("src/cli.ts", router_src.as_bytes()).unwrap();
        add_ref(&mut f_router, "_cmdA", "src/cli.ts", 3);
        add_ref(&mut f_router, "_cmdB", "src/cli.ts", 4);
        add_ref(&mut f_router, "_cmdC", "src/cli.ts", 5);
        add_ref(&mut f_router, "_cmdD", "src/cli.ts", 6);
        add_ref(&mut f_router, "_cmdE", "src/cli.ts", 7);
        add_ref(&mut f_router, "_cmdF", "src/cli.ts", 8);

        let mut f_a = parse_source_checked("src/orders.ts", deep_a.as_bytes()).unwrap();
        let mut f_b = parse_source_checked("src/leaf.ts", deep_b.as_bytes()).unwrap();
        add_ref(&mut f_a, "_wrapStep1", "src/orders.ts", 7);
        add_ref(&mut f_a, "_wrapStep2", "src/orders.ts", 11);
        add_ref(&mut f_a, "_wrapStep2", "src/orders.ts", 24);
        add_ref(&mut f_b, "normalizeLeaf", "src/orders.ts", 28);
        add_ref(&mut f_b, "normalizeLeaf", "src/orders.ts", 31);
        add_ref(&mut f_b, "normalizeLeaf", "src/orders.ts", 34);
        add_ref(&mut f_b, "normalizeLeaf", "src/orders.ts", 36);

        let files = vec![f_router, f_a, f_b];
        let by_lower: HashMap<String, usize> = files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let mut signals = HashSet::new();
        signals.insert(("src/orders.ts".to_string(), 2));
        let flows =
            carve_connected_flows(&files, &by_lower, &HashSet::new(), &[], None, &signals, 5);
        assert_eq!(
            flows.len(),
            2,
            "expected both router and deep flows to carve: {flows:?}"
        );
        assert!(
            flows[0].root_label.contains("handleOrder"),
            "deep multi-hop cross-file flow should outrank flat single-file CLI router, got {:?}",
            flows
                .iter()
                .map(|f| (&f.root_label, f.score, f.max_depth))
                .collect::<Vec<_>>()
        );
        assert!(
            flows[0].score > flows[1].score,
            "expected deep flow score ({}) > flat router score ({})",
            flows[0].score,
            flows[1].score
        );

        let scope = HashSet::from(["src/orders.ts".to_string()]);
        let scoped = carve_connected_flows(
            &files,
            &by_lower,
            &HashSet::new(),
            &[],
            Some(&scope),
            &signals,
            5,
        );
        assert_eq!(scoped.len(), 1);
        assert!(scoped[0].root_label.contains("handleOrder"));
    }

    #[test]
    fn grounding_gate_rejects_fabricated_quotes_external_speculation_and_boundary_deletion() {
        let src = r#"
export function fetchData(url: string): string {
  let abortTimeout: number | undefined;
  const result = _doFetch(url);
  if (abortTimeout) {
    clearTimeout(abortTimeout);
  }
  return result;
}

function _doFetch(url: string): string {
  if (!url) return "";
  return url.trim();
}
"#;
        let file = parse_source_checked("src/fetch.ts", src.as_bytes()).unwrap();
        let flow = ConnectedFlow {
            flow_id: "flow-test".to_string(),
            root_label: "src/fetch.ts:2::fetchData".to_string(),
            members: vec![
                FlowMember {
                    file_path: "src/fetch.ts".to_string(),
                    method_name: "fetchData".to_string(),
                    start_line: 2,
                    end_line: 9,
                    loc: 8,
                    depth: 0,
                    role: FlowMemberRole::ExternalBoundary,
                    external_caller_count: 2,
                    external_caller_examples: vec![],
                    source: file.methods[0].source.clone(),
                },
                FlowMember {
                    file_path: "src/fetch.ts".to_string(),
                    method_name: "_doFetch".to_string(),
                    start_line: 11,
                    end_line: 14,
                    loc: 4,
                    depth: 1,
                    role: FlowMemberRole::InternalOnly,
                    external_caller_count: 0,
                    external_caller_examples: vec![],
                    source: file.methods[1].source.clone(),
                },
            ],
            edges: vec![],
            omitted_callees: vec![],
            fact_sheet: FlowFactSheet::default(),
            total_loc: 12,
            internal_loc: 4,
            internal_count: 1,
            thin_internal_count: 0,
            distinct_files: 1,
            max_depth: 1,
            branch_count: 2,
            signal_hits: 0,
            score: 100,
        };

        let raw = serde_json::json!({
            "findings": [
                {
                    "track": "broken_assumption_or_silent_failure",
                    "severity": "medium",
                    "title": "Dead abortTimeout cleanup",
                    "mechanism": "abortTimeout is declared at L3 and checked at L5 but never assigned.",
                    "involved_methods": ["src/fetch.ts:2::fetchData"],
                    "evidence": [{
                        "file_path": "src/fetch.ts",
                        "start_line": 3,
                        "end_line": 7,
                        "quote": "let abortTimeout: number | undefined;\n  if (abortTimeout) {"
                    }],
                    "contract_boundary": "fetchData keeps its signature",
                    "proposed_fix": "Remove dead abortTimeout variable and if-block."
                },
                {
                    "track": "broken_assumption_or_silent_failure",
                    "severity": "medium",
                    "title": "Fabricated quote",
                    "mechanism": "Claims non-existent code.",
                    "involved_methods": ["src/fetch.ts:2::fetchData"],
                    "evidence": [{
                        "file_path": "src/fetch.ts",
                        "start_line": 2,
                        "end_line": 5,
                        "quote": "thisLineDoesNotExistInSource();"
                    }],
                    "contract_boundary": "fetchData",
                    "proposed_fix": "Fix it."
                },
                {
                    "track": "broken_assumption_or_silent_failure",
                    "severity": "medium",
                    "title": "Hypothetical external null",
                    "mechanism": "If an external caller passes null to fetchData, url.trim throws.",
                    "involved_methods": ["src/fetch.ts:2::fetchData"],
                    "evidence": [{
                        "file_path": "src/fetch.ts",
                        "start_line": 11,
                        "end_line": 14,
                        "quote": "return url.trim();"
                    }],
                    "contract_boundary": "fetchData",
                    "proposed_fix": "Guard url."
                },
                {
                    "track": "sprawl_or_overengineering",
                    "severity": "medium",
                    "title": "Delete external boundary",
                    "mechanism": "fetchData is thin.",
                    "involved_methods": ["src/fetch.ts:2::fetchData"],
                    "evidence": [{
                        "file_path": "src/fetch.ts",
                        "start_line": 2,
                        "end_line": 4,
                        "quote": "const result = _doFetch(url);"
                    }],
                    "contract_boundary": "none",
                    "proposed_fix": "Delete fetchData and call _doFetch directly."
                }
            ]
        });

        let grounded = parse_and_ground_candidates(&flow, &raw, &[file]);
        assert_eq!(
            grounded.len(),
            1,
            "only valid grounded finding should survive: {grounded:?}"
        );
        assert_eq!(grounded[0].title, "Dead abortTimeout cleanup");

        // Verify skeptic verdicts keep only confirmed findings.
        let verdicts = serde_json::json!({
            "verdicts": [
                {
                    "candidate_index": 0,
                    "decision": "confirmed",
                    "reason": "Verified: L3 declares abortTimeout and L5 checks it with zero assignments."
                }
            ]
        });
        let verified = apply_skeptic_verdicts(grounded, &verdicts);
        assert_eq!(verified.len(), 1);
        assert!(verified[0].verifier_note.contains("Verified:"));
    }

    #[test]
    fn carves_omitted_callee_signatures_and_flags_never_throwing_helpers() {
        let svc_src = r#"
export async function downloadFigmaImages(fileKey: string): Promise<number> {
  const items = _collectItems(fileKey);
  const resolved = _resolveItems(items);
  let results: string[];
  try {
    results = _fetchAll(resolved);
  } catch (error) {
    tagError(error, { phase: "download" });
  }
  return results.filter(Boolean).length;
}

function _collectItems(fileKey: string): string[] {
  if (!fileKey) {
    return [];
  }
  const trimmed = fileKey.trim();
  if (!trimmed) {
    return [];
  }
  const normalized = trimmed.replace(/-/g, ":");
  if (normalized.startsWith("tmp:")) {
    return [normalized];
  }
  return [normalized, `${normalized}:a`, `${normalized}:b`];
}

function _resolveItems(items: string[]): string[] {
  const out: string[] = [];
  for (const item of items) {
    if (item.length === 0) {
      continue;
    }
    const lower = item.toLowerCase();
    if (lower.endsWith(".svg")) {
      out.push(`svg:${lower}`);
    } else {
      out.push(`png:${lower}`);
    }
  }
  return out;
}

function _fetchAll(items: string[]): string[] {
  const out: string[] = [];
  for (const item of items) {
    if (item.startsWith("svg:")) {
      out.push(item);
    } else if (item.startsWith("png:")) {
      out.push(`img:${item}`);
    } else if (item.startsWith("gif:")) {
      out.push(`anim:${item}`);
    } else if (item.startsWith("webp:")) {
      out.push(`web:${item}`);
    } else if (item.length > 0) {
      out.push(`ok:${item}`);
    }
  }
  return out;
}
"#;
        let err_src = r#"
export function tagError(error: unknown, meta: { phase: string }): never {
  if (error && typeof error === "object") {
    (error as Record<string, unknown>).phase = meta.phase;
  }
  throw error;
}
"#;
        let mut f_svc =
            parse_source_checked("src/services/download.ts", svc_src.as_bytes()).unwrap();
        let mut f_err =
            parse_source_checked("src/utils/error-meta.ts", err_src.as_bytes()).unwrap();
        add_ref(&mut f_svc, "_collectItems", "src/services/download.ts", 3);
        add_ref(&mut f_svc, "_resolveItems", "src/services/download.ts", 4);
        add_ref(&mut f_svc, "_fetchAll", "src/services/download.ts", 7);
        // Simulate high fan-in (>= 12) so `tagError` is omitted from the flow members,
        // just like a shared cross-file error utility in a real repo.
        add_ref(&mut f_err, "tagError", "src/services/download.ts", 9);
        for i in 0..12 {
            add_ref(&mut f_err, "tagError", &format!("src/other/file_{i}.ts"), 5);
        }

        let files = vec![f_svc, f_err];
        let by_lower: HashMap<String, usize> = files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let flows = carve_connected_flows(
            &files,
            &by_lower,
            &HashSet::new(),
            &[],
            None,
            &HashSet::new(),
            5,
        );
        assert_eq!(flows.len(), 1, "expected 1 flow: {flows:?}");
        let flow = &flows[0];
        assert!(
            !flow.members.iter().any(|m| m.method_name == "tagError"),
            "high-fan-in cross-file utility should be omitted from flow members"
        );
        let tag_summary = flow
            .omitted_callees
            .iter()
            .find(|c| c.label.contains("tagError"))
            .expect("omitted_callees should include tagError");
        assert!(
            tag_summary.signature.contains(": never"),
            "expected `: never` in signature, got {:?}",
            tag_summary.signature
        );
        assert!(
            tag_summary.always_throws,
            "expected always_throws=true for tagError"
        );

        let packet = render_flow_packet(flow);
        assert!(
            packet.contains("Omitted repository callees called by this flow")
                && packet.contains("[ALWAYS THROWS / NEVER RETURNS]"),
            "rendered packet should surface omitted-callee signature and never-return tag:\n{packet}"
        );
    }

    #[test]
    fn deterministic_flow_facts_detect_dropped_params_dead_locals_and_plumbing_bloat() {
        use super::super::flow_facts::FlowFactKind;

        // 1. Python flow modeled on heavy parameter threading + unread forwarded params + hardcoded None.
        let py_src = r#"
def format_comment(
    result,
    notes,
    mode,
    current_tag=None,
    next_tag=None,
    override_summary=None,
    advisory_status=None,
    advisory_label=None,
    advisory_summary=None,
    disagreement_reason=None,
):
    meta = _build_meta(
        result=result,
        notes=notes,
        mode=mode,
        current_tag=current_tag,
        next_tag=next_tag,
        override_summary=override_summary,
        advisory_status=advisory_status,
        advisory_label=advisory_label,
        advisory_summary=advisory_summary,
        disagreement_reason=disagreement_reason,
    )
    blocks = _build_blocks(
        result=result,
        notes=notes,
        advisory_status=advisory_status,
        advisory_label=advisory_label,
    )
    return _render_final(meta, blocks)


def _build_meta(
    *,
    result,
    notes,
    mode,
    current_tag,
    next_tag,
    override_summary,
    advisory_status,
    advisory_label,
    advisory_summary,
    disagreement_reason,
):
    title = f"{mode}:{result}"
    version = f"{current_tag}->{next_tag}"
    header = f"title={title}"
    footer = f"version={version}"
    summary_line = override_summary or "none"
    status_line = advisory_status or "none"
    label_line = advisory_label or "none"
    return {
        "title": title,
        "header": header,
        "footer": footer,
        "version": version,
        "override_summary": summary_line,
        "advisory_status": status_line,
        "advisory_label": label_line,
        "notes": notes,
    }


def _build_blocks(
    *,
    result,
    notes,
    advisory_status,
    advisory_label,
    max_items=None,
):
    if max_items is not None:
        notes = notes[:max_items]
    advisory = _format_advisory(
        status=advisory_status,
        label=advisory_label,
        summary=None,
        disagreement_reason=None,
    )
    return {"result": result, "notes": notes, "advisory": advisory}


def _format_advisory(status, label, summary, disagreement_reason):
    if not status:
        return ""
    return f"{status}:{label}:{summary}:{disagreement_reason}"


def _render_final(meta, blocks):
    return f"{meta['title']}\n{blocks['advisory']}"
"#;
        let mut f_py =
            parse_source_for_review_checked("pkg/comments.py", py_src.as_bytes()).unwrap();
        add_ref(&mut f_py, "_build_meta", "pkg/comments.py", 14);
        add_ref(&mut f_py, "_build_blocks", "pkg/comments.py", 26);
        add_ref(&mut f_py, "_render_final", "pkg/comments.py", 32);
        add_ref(&mut f_py, "_format_advisory", "pkg/comments.py", 77);
        let files_py = vec![f_py];
        let by_lower_py = HashMap::from([("pkg/comments.py".to_string(), 0usize)]);
        let flows_py = carve_connected_flows(
            &files_py,
            &by_lower_py,
            &HashSet::new(),
            &[],
            None,
            &HashSet::new(),
            10,
        );
        assert_eq!(flows_py.len(), 1, "expected 1 python flow: {flows_py:?}");
        let py_facts = &flows_py[0].fact_sheet.facts;
        assert!(
            py_facts.iter().any(|f| {
                f.kind == FlowFactKind::UnreadForwardedParam
                    && f.summary.contains("advisory_summary")
                    && f.summary.contains("disagreement_reason")
                    && f.summary.contains("summary=None")
            }),
            "expected UnreadForwardedParam with hardcoded None note, got {py_facts:?}"
        );
        assert!(
            py_facts.iter().any(|f| {
                f.kind == FlowFactKind::NeverPassedInternalParam && f.summary.contains("max_items")
            }),
            "expected NeverPassedInternalParam for max_items, got {py_facts:?}"
        );
        assert!(
            py_facts
                .iter()
                .any(|f| f.kind == FlowFactKind::PlumbingAndParamThreadingBloat),
            "expected PlumbingAndParamThreadingBloat for 10-param threading, got {py_facts:?}"
        );

        // 2. TypeScript flow: never-assigned `abortTimeout` flagged, while closure-assigned `assignedInClosure` is NOT flagged.
        let ts_src = r#"
export async function runFetch(url: string, timeoutMs: number): Promise<string> {
  let abortTimeout: number | undefined;
  let assignedInClosure: number | undefined;
  const setLater = () => {
    assignedInClosure = 42;
  };
  setLater();
  const normalized = _prepareUrl(url);
  const body = _executeRequest(normalized, timeoutMs);
  if (abortTimeout) {
    clearTimeout(abortTimeout);
  }
  if (assignedInClosure) {
    return `${body}:${assignedInClosure}`;
  }
  return body;
}

function _prepareUrl(url: string): string {
  const trimmed = url.trim();
  if (!trimmed) {
    return "https://example.com";
  }
  if (trimmed.startsWith("http://")) {
    return trimmed;
  }
  if (trimmed.startsWith("https://")) {
    return trimmed;
  }
  return `https://${trimmed}`;
}

function _executeRequest(url: string, timeoutMs: number): string {
  if (timeoutMs <= 0) {
    return _formatResult(url, "default");
  }
  if (timeoutMs > 60000) {
    return _formatResult(url, "capped");
  }
  return _formatResult(url, "ok");
}

function _formatResult(url: string, status: string): string {
  if (status === "capped") {
    return `capped:${url}`;
  }
  if (status === "default") {
    return `default:${url}`;
  }
  if (status === "retry") {
    return `retry:${url}`;
  }
  if (status === "timeout") {
    return `timeout:${url}`;
  }
  if (status === "cached") {
    return `cached:${url}`;
  }
  return `ok:${url}`;
}
"#;
        let mut f_ts = parse_source_checked("src/fetch.ts", ts_src.as_bytes()).unwrap();
        add_ref(&mut f_ts, "_prepareUrl", "src/fetch.ts", 9);
        add_ref(&mut f_ts, "_executeRequest", "src/fetch.ts", 10);
        add_ref(&mut f_ts, "_formatResult", "src/fetch.ts", 36);
        add_ref(&mut f_ts, "_formatResult", "src/fetch.ts", 39);
        add_ref(&mut f_ts, "_formatResult", "src/fetch.ts", 41);
        let files_ts = vec![f_ts];
        let by_lower_ts = HashMap::from([("src/fetch.ts".to_string(), 0usize)]);
        let flows_ts = carve_connected_flows(
            &files_ts,
            &by_lower_ts,
            &HashSet::new(),
            &[],
            None,
            &HashSet::new(),
            10,
        );
        assert_eq!(flows_ts.len(), 1, "expected 1 ts flow: {flows_ts:?}");
        let ts_facts = &flows_ts[0].fact_sheet.facts;
        assert!(
            ts_facts.iter().any(|f| {
                f.kind == FlowFactKind::NeverAssignedLocal && f.summary.contains("abortTimeout")
            }),
            "expected NeverAssignedLocal for abortTimeout, got {ts_facts:?}"
        );
        assert!(
            !ts_facts.iter().any(|f| {
                f.kind == FlowFactKind::NeverAssignedLocal
                    && f.summary.contains("assignedInClosure")
            }),
            "closure-assigned variable must NOT be flagged as NeverAssignedLocal: {ts_facts:?}"
        );
    }

    #[test]
    fn calibrated_flow_facts_ignore_for_of_loops_numeric_defaults_and_dotted_stdlib_checks() {
        use super::super::flow_facts::FlowFactKind;

        let ts_src = r#"
export function sendStackList(sockets: string[], stacks: Record<string, string>): number {
  let sent = 0;
  for (let socket of sockets) {
    if (socket) {
      sent += _dispatchToSocket(socket, stacks);
    }
  }
  for (let key in stacks) {
    if (key) {
      sent += _formatStackKey(key);
    }
  }
  return sent;
}

function _dispatchToSocket(socket: string, stacks: Record<string, string>): number {
  const payload = _formatStackKey(socket);
  if (payload > 0 && stacks[socket]) {
    return payload + 1;
  }
  if (socket.startsWith("ws://")) {
    return 2;
  }
  if (socket.startsWith("wss://")) {
    return 3;
  }
  if (socket.startsWith("unix://")) {
    return 4;
  }
  if (socket.startsWith("tcp://")) {
    return 5;
  }
  return 0;
}

function _formatStackKey(key: string, maxLen = 64): number {
  const trimmed = key.trim();
  if (trimmed.length > maxLen) {
    return maxLen;
  }
  if (trimmed.length === 0) {
    return 0;
  }
  if (trimmed.startsWith("prod:")) {
    return trimmed.length + 10;
  }
  if (trimmed.startsWith("staging:")) {
    return trimmed.length + 5;
  }
  if (trimmed.startsWith("dev:")) {
    return trimmed.length + 1;
  }
  if (trimmed.startsWith("test:")) {
    return trimmed.length + 2;
  }
  if (trimmed.startsWith("local:")) {
    return trimmed.length + 3;
  }
  return trimmed.length;
}
"#;
        let mut f_ts = parse_source_checked("src/server.ts", ts_src.as_bytes()).unwrap();
        add_ref(&mut f_ts, "_dispatchToSocket", "src/server.ts", 6);
        add_ref(&mut f_ts, "_formatStackKey", "src/server.ts", 11);
        add_ref(&mut f_ts, "_formatStackKey", "src/server.ts", 18);
        let files_ts = vec![f_ts];
        let by_lower_ts = HashMap::from([("src/server.ts".to_string(), 0usize)]);
        let flows = carve_connected_flows(
            &files_ts,
            &by_lower_ts,
            &HashSet::new(),
            &[],
            None,
            &HashSet::new(),
            10,
        );
        assert_eq!(flows.len(), 1, "expected 1 ts flow: {flows:?}");
        let facts = &flows[0].fact_sheet.facts;
        assert!(
            !facts
                .iter()
                .any(|f| f.kind == FlowFactKind::NeverAssignedLocal),
            "for..of / for..in loop vars must NOT trigger NeverAssignedLocal: {facts:?}"
        );
        assert!(
            !facts
                .iter()
                .any(|f| f.kind == FlowFactKind::NeverPassedInternalParam),
            "numeric tuning default `maxLen = 64` must NOT trigger NeverPassedInternalParam: {facts:?}"
        );

        // Recursive self-call passing accumulator `seen=seen` must NOT trigger NeverPassedInternalParam.
        let py_rec_src = r#"def include_router(router, target, prefix=""):
    if not prefix and getattr(target, "prefix", ""):
        prefix = target.prefix
    if _contains_router(router, target):
        raise ValueError("Cannot include a router within itself")
    if not hasattr(router, "routes"):
        router.routes = []
    seen_paths = set(router.routes)
    for route in getattr(target, "routes", []):
        if route is None:
            continue
        normalized = _normalize_route(route, prefix)
        if normalized in seen_paths:
            continue
        seen_paths.add(normalized)
        router.routes.append(normalized)
    return True

def _contains_router(router, target, seen=None):
    if seen is None:
        seen = set()
    if id(router) in seen:
        return False
    seen.add(id(router))
    if router is target:
        return True
    for child in getattr(router, "children", []):
        if child is None:
            continue
        _normalize_route(getattr(child, "prefix", ""), "")
        if _contains_router(child, target, seen=seen):
            return True
    return False

def _normalize_route(route, prefix):
    cleaned = prefix.strip("/")
    path = f"/{cleaned}/{route}" if cleaned else f"/{route}"
    if path.startswith("//"):
        path = path[1:]
    if path.endswith("/") and len(path) > 1:
        path = path[:-1]
    if "/./" in path:
        path = path.replace("/./", "/")
    if "/../" in path:
        path = path.replace("/../", "/")
    if not path.startswith("/"):
        path = f"/{path}"
    if len(path) > 200:
        path = path[:200]
    if " " in path:
        path = path.replace(" ", "%20")
    if "\t" in path:
        path = path.replace("\t", "")
    if "\n" in path:
        path = path.replace("\n", "")
    if "\r" in path:
        path = path.replace("\r", "")
    if path == "":
        return "/"
    return path
"#;
        let mut f_py =
            parse_source_for_review_checked("fastapi/routing.py", py_rec_src.as_bytes()).unwrap();
        add_ref(&mut f_py, "_contains_router", "fastapi/routing.py", 4);
        add_ref(&mut f_py, "_normalize_route", "fastapi/routing.py", 12);
        add_ref(&mut f_py, "_normalize_route", "fastapi/routing.py", 30);
        let files_py = vec![f_py];
        let by_lower_py = HashMap::from([("fastapi/routing.py".to_string(), 0usize)]);
        let py_flows = carve_connected_flows(
            &files_py,
            &by_lower_py,
            &HashSet::new(),
            &[],
            None,
            &HashSet::new(),
            10,
        );
        assert_eq!(py_flows.len(), 1);
        assert!(
            !py_flows[0]
                .fact_sheet
                .facts
                .iter()
                .any(|f| f.kind == FlowFactKind::NeverPassedInternalParam),
            "recursive self-call passing `seen=seen` must NOT trigger NeverPassedInternalParam: {:?}",
            py_flows[0].fact_sheet.facts
        );
    }

    #[test]
    fn dedupes_identical_findings_reported_across_overlapping_flows() {
        let f1 = ConnectedFlowFinding {
            track: ConnectedFlowTrack::BrokenAssumptionOrSilentFailure,
            severity: "medium".to_string(),
            flow_root: "auth.py:274::browser_login".to_string(),
            title: "Ignored timeout".to_string(),
            mechanism: "timeout ignored".to_string(),
            involved_methods: vec![
                "auth.py:274::browser_login".to_string(),
                "auth.py:210::start_browser_auth".to_string(),
                "auth.py:450::_post_json".to_string(),
            ],
            evidence: vec![ConnectedFlowEvidence {
                file_path: "src/auth.py".to_string(),
                start_line: 210,
                end_line: 227,
                quote: "def start_browser_auth".to_string(),
            }],
            contract_boundary: "browser_login".to_string(),
            proposed_fix: "wire timeout".to_string(),
            verifier_note: "confirmed".to_string(),
        };
        let mut f2 = f1.clone();
        f2.severity = "high".to_string();
        f2.flow_root = "auth.py:534::run_auth_cli".to_string();
        f2.involved_methods = vec![
            "auth.py:274::browser_login".to_string(),
            "auth.py:210::start_browser_auth".to_string(),
        ];
        let deduped = dedupe_connected_flow_findings(vec![f1, f2]);
        assert_eq!(deduped.len(), 1);
        assert_eq!(deduped[0].severity, "high");
    }

    #[test]
    #[ignore = "set SNIFF_OFFLINE_CENSUS_REPO (and optional SNIFF_OFFLINE_CENSUS_OUT, SNIFF_OFFLINE_CENSUS_SKIP_SCIP=1) to run $0 offline flow-fact census"]
    fn offline_flow_fact_census() {
        use super::super::flow_facts::OfflineFlowCensusRepo;

        let repo = std::env::var("SNIFF_OFFLINE_CENSUS_REPO")
            .expect("set SNIFF_OFFLINE_CENSUS_REPO to a local repository path");
        let out_path = std::env::var("SNIFF_OFFLINE_CENSUS_OUT").ok();
        let skip_scip = std::env::var("SNIFF_OFFLINE_CENSUS_SKIP_SCIP").as_deref() == Ok("1");

        let repo_path = Path::new(&repo);
        let config = crate::config_loader::resolve_config(repo_path)
            .unwrap_or_else(|_| crate::config::ResolvedConfig::default());
        let paths = crate::walker::walk(&repo, &config).unwrap_or_default();
        let mut parsed = Vec::new();
        for path in &paths {
            if let Ok(rec) = crate::parser::parse_file_for_review_checked(path) {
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

        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        let (scip_refs, scip_ok, scip_error) = if skip_scip {
            (Vec::new(), false, Some("skipped".to_string()))
        } else {
            rt.block_on(async {
                match crate::semantic_indexer_runner::run_required_indexers(repo_path, &parsed)
                    .await
                {
                    Ok(indexes) => {
                        let mut refs_all = Vec::<CompilerMethodReference>::new();
                        for (kind, index) in indexes {
                            let index_files =
                                crate::semantic_indexer_runner::files_for_indexer(&parsed, kind);
                            if let Ok(joined) = crate::semantic_method_join::join_methods(
                                repo_path,
                                &index_files,
                                &index,
                            ) && let Ok(refs) =
                                crate::semantic_method_join::compiler_method_references(
                                    repo_path,
                                    &index_files,
                                    &index,
                                    &joined,
                                )
                            {
                                refs_all.extend(refs);
                            }
                        }
                        (refs_all, true, None)
                    }
                    Err(err) => (Vec::new(), false, Some(err)),
                }
            })
        };

        let mut files_by_lower_path = HashMap::with_capacity(parsed.len());
        let mut test_runner_methods = HashSet::new();
        for (idx, file) in parsed.iter().enumerate() {
            let lower = file.file_path.to_lowercase();
            files_by_lower_path.insert(lower.clone(), idx);
            test_runner_methods.extend(
                crate::scorer::method::cfg_test_method_lines(file)
                    .into_iter()
                    .map(|line| (lower.clone(), line)),
            );
        }
        let flows = carve_connected_flows(
            &parsed,
            &files_by_lower_path,
            &test_runner_methods,
            &scip_refs,
            None,
            &HashSet::new(),
            50,
        );
        let mut fact_counts = BTreeMap::<String, usize>::new();
        let mut sample_facts = Vec::<String>::new();
        let mut flows_with_facts = 0usize;
        let mut max_plumbing_ratio_pct = 0usize;
        for f in &flows {
            max_plumbing_ratio_pct =
                max_plumbing_ratio_pct.max(f.fact_sheet.metrics.plumbing_ratio_pct);
            if !f.fact_sheet.facts.is_empty() {
                flows_with_facts += 1;
            }
            for fact in &f.fact_sheet.facts {
                *fact_counts
                    .entry(fact.kind.label().to_string())
                    .or_insert(0) += 1;
                if sample_facts.len() < 12 {
                    sample_facts.push(format!(
                        "[{}] ({}) {}",
                        fact.kind.label(),
                        f.root_label,
                        fact.summary
                    ));
                }
            }
        }
        let method_count: usize = parsed.iter().map(|f| f.methods.len()).sum();
        let record = OfflineFlowCensusRepo {
            repo: repo.clone(),
            files: parsed.len(),
            methods: method_count,
            scip_ok,
            scip_error,
            carved_flows: flows.len(),
            flows_with_facts,
            max_plumbing_ratio_pct,
            fact_counts_by_kind: fact_counts,
            sample_facts,
        };
        let json = serde_json::to_string_pretty(&record).expect("serialize census");
        println!("OFFLINE_FLOW_CENSUS_JSON_START\n{json}\nOFFLINE_FLOW_CENSUS_JSON_END");
        if let Some(path) = out_path {
            std::fs::write(&path, &json).expect("write census json");
        }
    }

    #[test]
    #[ignore = "set SNIFF_FLOW_EXPERIMENT_REPO (and optionally SNIFF_FLOW_EXPERIMENT_OUT) to run live DeepSeek connected-flow experiment with skeptic verification"]
    fn live_connected_flow_deepseek_experiment() {
        let repo = std::env::var("SNIFF_FLOW_EXPERIMENT_REPO")
            .expect("set SNIFF_FLOW_EXPERIMENT_REPO to a local repository path");
        let max_flows: usize = std::env::var("SNIFF_FLOW_EXPERIMENT_MAX")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(5);
        let out_path = std::env::var("SNIFF_FLOW_EXPERIMENT_OUT").ok();

        let _ = dotenvy::dotenv();
        let repo_path = Path::new(&repo);
        let config = crate::config_loader::resolve_config(repo_path).expect("resolve config");
        let api_key = std::env::var("SNIFF_API_KEY")
            .or_else(|_| std::env::var("DEEPSEEK_API_KEY"))
            .or_else(|_| std::env::var("OPENAI_API_KEY"))
            .ok();

        let paths = crate::walker::walk(&repo, &config).expect("walk repo");
        let mut parsed = Vec::new();
        for path in &paths {
            if let Ok(rec) = crate::parser::parse_file_for_review_checked(path) {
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

        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        rt.block_on(async {
            let mut scip_refs = Vec::<CompilerMethodReference>::new();
            if let Ok(indexes) =
                crate::semantic_indexer_runner::run_required_indexers(repo_path, &parsed).await
            {
                for (kind, index) in indexes {
                    let index_files =
                        crate::semantic_indexer_runner::files_for_indexer(&parsed, kind);
                    if let Ok(joined) =
                        crate::semantic_method_join::join_methods(repo_path, &index_files, &index)
                        && let Ok(refs) = crate::semantic_method_join::compiler_method_references(
                            repo_path,
                            &index_files,
                            &index,
                            &joined,
                        )
                    {
                        scip_refs.extend(refs);
                    }
                }
            }

            let client = Arc::new(LLMClient::try_new(config.clone(), api_key).expect("LLMClient"));
            let (findings, total_in, total_out) = run_connected_flow_audit(
                &parsed,
                &parsed,
                &scip_refs,
                &HashSet::new(),
                Arc::clone(&client),
                max_flows,
            )
            .await
            .expect("run connected flow audit");

            let cached = client.cached_input_tokens();
            let miss = total_in.saturating_sub(cached);
            let est_usd = (miss as f64) * 0.30 / 1_000_000.0
                + (cached as f64) * 0.006 / 1_000_000.0
                + (total_out as f64) * 1.20 / 1_000_000.0;

            let mut report = String::new();
            report.push_str(&format!("# Connected Flow Verified Audit: `{repo}`\n\n"));
            for (i, f) in findings.iter().enumerate() {
                report.push_str(&format!(
                    "## {}. [{} | {}] {}\n- **Flow:** `{}`\n- **Involved:** {}\n- **Mechanism:** {}\n- **Contract boundary:** {}\n- **Proposed fix:** {}\n- **Skeptic verifier:** {}\n\n",
                    i + 1,
                    f.track.label(),
                    f.severity,
                    f.title,
                    f.flow_root,
                    f.involved_methods.join(", "),
                    f.mechanism,
                    f.contract_boundary,
                    f.proposed_fix,
                    f.verifier_note
                ));
            }
            report.push_str(&format!(
                "---\n**Verified findings:** {} | Tokens: {} in ({} cached) / {} out | Est. cost: ${:.4}\n",
                findings.len(),
                total_in,
                cached,
                total_out,
                est_usd
            ));
            println!(
                "VERIFIED CONNECTED FLOW AUDIT ({repo}): {} finding(s) | {} in ({} cached) / {} out | est ${:.4}",
                findings.len(),
                total_in,
                cached,
                total_out,
                est_usd
            );
            if let Some(path) = out_path {
                std::fs::write(&path, &report).expect("write experiment report");
            }
        });
    }
}
