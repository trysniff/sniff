//! Single-Function Procedural Bloat Suite (B1, B2, B3) over Mini-RVSDG.
//!
//! Decomposes single-function accidental complexity into three decidable graph properties
//! where essential domain complexity (parsers, compilers, protocol state machines) stays quiet:
//! - **B1 (`ControlFlagSpaghetti`)**: Functions carrying >= 3 non-escaping local boolean control
//!   flags that only feed `Gamma` branch conditions across non-adjacent blocks.
//! - **B2 (`MixedConcerns`)**: Large functions (>= 70 LOC) whose backward dataflow slices from
//!   distinct observable effects partition into >= 3 substantial disjoint components.
//! - **B3 (`WheelReinvention`)**: Rare self-contained pure-compute helpers (35–160 LOC, >= 1 loop,
//!   zero repo/IO/domain calls) routed to the binary oracle to check for exact stdlib replacements.

use super::slop::{SlopKind, StructuralSlopCandidate};
use super::summaries::LocalConeIndex;
use super::{BinOp, ConstVal, EffectKind, NodeId, RvsdgFunction, RvsdgOp, UnOp};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

/// Run B1, B2, and B3 across all indexed functions in `cone`.
pub(crate) fn detect_procedural_bloat(
    cone: &LocalConeIndex,
    already_flagged: &HashSet<(String, String)>,
) -> Vec<StructuralSlopCandidate> {
    let mut repo_defined: HashSet<String> = HashSet::new();
    for ir in cone.files.values() {
        for f in &ir.functions {
            // Only free/top-level functions populate `repo_defined` so method names like
            // `Class.split`, `Router.get`, or `Vec2.push` never mask stdlib calls in B3.
            if !f.qual_name.contains('.') {
                repo_defined.insert(f.name.clone());
            }
        }
    }

    let mut out = Vec::new();
    for (file, ir) in &cone.files {
        let lower_file = file.to_ascii_lowercase();
        let is_jsx = lower_file.ends_with(".tsx") || lower_file.ends_with(".jsx");
        for func in &ir.functions {
            if already_flagged.contains(&(file.clone(), func.qual_name.clone())) {
                continue;
            }
            if let Some(c) = detect_b1_control_flag_spaghetti(file, func) {
                out.push(c);
                continue;
            }
            if !is_jsx && let Some(c) = detect_b2_mixed_concerns(file, func) {
                out.push(c);
                continue;
            }
            if !is_jsx && let Some(c) = detect_b3_wheel_reinvention(file, func, &repo_defined) {
                out.push(c);
            }
        }
    }
    out
}

/// B1: Detect >= 3 non-escaping local boolean control-flag `Gamma` nodes in a function (>= 25 LOC)
/// whose values never escape to any return/call/effect/object and only control distant branches.
pub(crate) fn detect_b1_control_flag_spaghetti(
    file: &str,
    func: &RvsdgFunction,
) -> Option<StructuralSlopCandidate> {
    let loc = func.end_line.saturating_sub(func.start_line) + 1;
    if loc < 25 {
        return None;
    }

    // Build reverse-use table: node_id -> branch header lines where it acts as a control condition.
    // Separate explicit `Gamma`/`Theta` headers from `path_conds` body statements so a tall
    // `if found: ... else: ...` immediately after a loop measures distance to the `if` header
    // rather than distance to the bottom of the `else` body.
    let mut non_control_escape = HashSet::<NodeId>::new();
    let mut control_use_lines: HashMap<NodeId, Vec<usize>> = HashMap::new();
    let mut path_cond_lines: HashMap<NodeId, BTreeSet<usize>> = HashMap::new();

    for &(id, _, _) in &func.return_nodes {
        non_control_escape.insert(id);
    }
    for &(id, _, _) in &func.throw_nodes {
        non_control_escape.insert(id);
    }
    for n in &func.nodes {
        let in_cleanup_handler = n.path_conds.iter().any(|pc| {
            matches!(
                &func.node(pc.cond).op,
                RvsdgOp::Unknown(s) if s == "catch_body" || s == "finally_body"
            )
        });
        for pc in &n.path_conds {
            if !in_cleanup_handler {
                path_cond_lines.entry(pc.cond).or_default().insert(n.line);
            }
        }
        match &n.op {
            RvsdgOp::Gamma {
                cond,
                then_val,
                else_val,
                ..
            } => {
                if !in_cleanup_handler {
                    control_use_lines.entry(*cond).or_default().push(n.line);
                }
                // If this Gamma itself is NOT a bool-const merge, its branch values escape as data.
                if !is_bool_const_or_gamma(func, *then_val)
                    || !is_bool_const_or_gamma(func, *else_val)
                {
                    non_control_escape.insert(*then_val);
                    non_control_escape.insert(*else_val);
                }
            }
            RvsdgOp::Unary {
                op: UnOp::Not | UnOp::Truthy,
                ..
            }
            | RvsdgOp::Binary {
                op: BinOp::And | BinOp::Or,
                ..
            } => {
                // Boolean combinators do NOT themselves prove a control-only use; their own
                // consumers determine whether they escape as data (`return a || b`) or feed a
                // real `Gamma`/`Theta`/`path_conds` branch.
            }
            RvsdgOp::Binary {
                op: BinOp::Eq | BinOp::Ne,
                lhs,
                rhs,
            } if is_bool_literal_cmp(func, *lhs, *rhs) => {
                // Comparing a flag against `true`/`false` (`flag === true`, `flag == False`) is
                // a boolean combinator, not a non-control data escape.
            }
            RvsdgOp::Unary { arg, .. } => {
                non_control_escape.insert(*arg);
            }
            RvsdgOp::Binary { lhs, rhs, .. } => {
                non_control_escape.insert(*lhs);
                non_control_escape.insert(*rhs);
            }
            RvsdgOp::ObjPack { fields } => {
                for (_, v) in fields {
                    non_control_escape.insert(*v);
                }
            }
            RvsdgOp::ObjGet { base, .. } => {
                non_control_escape.insert(*base);
            }
            RvsdgOp::IndexGet { base, index } => {
                non_control_escape.insert(*base);
                non_control_escape.insert(*index);
            }
            RvsdgOp::Slice { base, start, end } => {
                non_control_escape.insert(*base);
                if let Some(s) = start {
                    non_control_escape.insert(*s);
                }
                if let Some(e) = end {
                    non_control_escape.insert(*e);
                }
            }
            RvsdgOp::Call {
                receiver,
                args,
                kwargs,
                ..
            } => {
                if let Some(r) = receiver {
                    non_control_escape.insert(*r);
                }
                for &a in args {
                    non_control_escape.insert(a);
                }
                for (_, a) in kwargs {
                    non_control_escape.insert(*a);
                }
            }
            RvsdgOp::Effect { args, .. } => {
                for &a in args {
                    non_control_escape.insert(a);
                }
            }
            RvsdgOp::Theta {
                cond,
                init_val,
                body_val,
                ..
            } => {
                control_use_lines.entry(*cond).or_default().push(n.line);
                if *init_val != *cond {
                    non_control_escape.insert(*init_val);
                }
                if *body_val != *cond {
                    non_control_escape.insert(*body_val);
                }
            }
            RvsdgOp::EffectToken
            | RvsdgOp::Param { .. }
            | RvsdgOp::Const(_)
            | RvsdgOp::Unknown(_) => {}
        }
    }

    // Fold `path_conds` lines into contiguous block start lines (preserving effect-only `if flag:`
    // branches that emit no `Gamma` while avoiding measuring the bottom of an `if`/`else` body).
    for (cid, pc_lines) in path_cond_lines {
        let existing = control_use_lines.entry(cid).or_default();
        let mut prev_line: Option<usize> = None;
        for line in pc_lines {
            let starts_new_block = prev_line.is_none_or(|p| line > p.saturating_add(3));
            prev_line = Some(line);
            if starts_new_block {
                let covered_by_header = existing
                    .iter()
                    .any(|&h| line >= h && line <= h.saturating_add(3));
                if !covered_by_header {
                    existing.push(line);
                }
            }
        }
    }

    // Propagate `non_control_escape` backward through boolean combinators (`!`, `&&`, `||`,
    // `Truthy`) and pure-bool `Gamma` nodes so `return flag_a || flag_b` marks both flags as
    // escaping data instead of control-only spaghetti.
    let mut escape_queue: VecDeque<NodeId> = non_control_escape.iter().copied().collect();
    while let Some(eid) = escape_queue.pop_front() {
        match &func.node(eid).op {
            RvsdgOp::Unary {
                op: UnOp::Not | UnOp::Truthy,
                arg,
            } => {
                if non_control_escape.insert(*arg) {
                    escape_queue.push_back(*arg);
                }
            }
            RvsdgOp::Binary {
                op: BinOp::And | BinOp::Or,
                lhs,
                rhs,
            } => {
                if non_control_escape.insert(*lhs) {
                    escape_queue.push_back(*lhs);
                }
                if non_control_escape.insert(*rhs) {
                    escape_queue.push_back(*rhs);
                }
            }
            RvsdgOp::Binary {
                op: BinOp::Eq | BinOp::Ne,
                lhs,
                rhs,
            } if is_bool_literal_cmp(func, *lhs, *rhs) => {
                if non_control_escape.insert(*lhs) {
                    escape_queue.push_back(*lhs);
                }
                if non_control_escape.insert(*rhs) {
                    escape_queue.push_back(*rhs);
                }
            }
            RvsdgOp::Gamma {
                then_val, else_val, ..
            } => {
                if non_control_escape.insert(*then_val) {
                    escape_queue.push_back(*then_val);
                }
                if non_control_escape.insert(*else_val) {
                    escape_queue.push_back(*else_val);
                }
            }
            _ => {}
        }
    }

    // Precompute 1-hop boolean wrapper map (`arg -> wrapping Not/Truthy/And/Or nodes`) in O(V)
    // excluding wrappers that escape as non-control data.
    let mut bool_wrappers: HashMap<NodeId, Vec<NodeId>> = HashMap::new();
    for other in &func.nodes {
        if non_control_escape.contains(&other.id) {
            continue;
        }
        match &other.op {
            RvsdgOp::Unary {
                op: UnOp::Not | UnOp::Truthy,
                arg,
            } => {
                bool_wrappers.entry(*arg).or_default().push(other.id);
            }
            RvsdgOp::Binary {
                op: BinOp::And | BinOp::Or,
                lhs,
                rhs,
            } => {
                bool_wrappers.entry(*lhs).or_default().push(other.id);
                bool_wrappers.entry(*rhs).or_default().push(other.id);
            }
            RvsdgOp::Binary {
                op: BinOp::Eq | BinOp::Ne,
                lhs,
                rhs,
            } if is_bool_literal_cmp(func, *lhs, *rhs) => {
                bool_wrappers.entry(*lhs).or_default().push(other.id);
                bool_wrappers.entry(*rhs).or_default().push(other.id);
            }
            _ => {}
        }
    }

    // Collect distinct boolean-flag `Gamma` chains so ONE boolean variable mutated across
    // multiple `if` statements (`Gamma2(c2, true, Gamma1(c1, true, false))`) is counted as 1 flag,
    // never 2!
    let mut bool_gamma_ids: Vec<NodeId> = Vec::new();
    let mut bool_gamma_set: HashSet<NodeId> = HashSet::new();
    for n in &func.nodes {
        if let RvsdgOp::Gamma {
            then_val, else_val, ..
        } = &n.op
            && is_pure_bool_expr(func, *then_val, 16)
            && is_pure_bool_expr(func, *else_val, 16)
        {
            bool_gamma_ids.push(n.id);
            bool_gamma_set.insert(n.id);
        }
    }
    // Union-Find (with path compression) over pure-bool Gammas connected via `then_val` / `else_val`.
    let mut uf: HashMap<NodeId, NodeId> = bool_gamma_ids.iter().map(|&id| (id, id)).collect();
    fn uf_find(uf: &mut HashMap<NodeId, NodeId>, x: NodeId) -> NodeId {
        let mut root = x;
        while let Some(&p) = uf.get(&root) {
            if p == root {
                break;
            }
            root = p;
        }
        let mut cur = x;
        while let Some(&p) = uf.get(&cur) {
            if p == root {
                break;
            }
            uf.insert(cur, root);
            cur = p;
        }
        root
    }
    for &gid in &bool_gamma_ids {
        if let RvsdgOp::Gamma {
            then_val, else_val, ..
        } = &func.node(gid).op
        {
            for &child in &[*then_val, *else_val] {
                if bool_gamma_set.contains(&child) {
                    let ra = uf_find(&mut uf, gid);
                    let rb = uf_find(&mut uf, child);
                    if ra != rb {
                        uf.insert(ra, rb);
                    }
                }
            }
        }
    }
    // If ANY node in a variable's Gamma chain escapes to non-control output, the variable escapes.
    let mut escaping_roots: HashSet<NodeId> = HashSet::new();
    for &gid in &bool_gamma_ids {
        if non_control_escape.contains(&gid) {
            escaping_roots.insert(uf_find(&mut uf, gid));
        }
    }

    // Recursively find the deepest assignment line across a boolean Gamma chain so loop-exit /
    // nested `if` Gammas stamped at block headers reflect the actual flag mutation line inside
    // sequential search loops (`for x in items: if check(x): ...; found = True; break; if found:`).
    fn effective_gamma_def_line(
        func: &RvsdgFunction,
        nid: NodeId,
        visited: &mut HashSet<NodeId>,
        depth: usize,
    ) -> usize {
        let n = func.node(nid);
        let mut best = n.line;
        if depth >= 16 || !visited.insert(nid) {
            return best;
        }
        if let RvsdgOp::Gamma {
            cond,
            then_val,
            else_val,
            ..
        } = &n.op
        {
            best = best.max(func.node(*cond).line);
            best = best.max(effective_gamma_def_line(
                func,
                *then_val,
                visited,
                depth + 1,
            ));
            best = best.max(effective_gamma_def_line(
                func,
                *else_val,
                visited,
                depth + 1,
            ));
        }
        best
    }

    // Group qualifying flag chains by distinct root variable.
    let mut root_earliest_line: HashMap<NodeId, usize> = HashMap::new();
    let mut max_span = 0usize;
    for &gid in &bool_gamma_ids {
        let root = uf_find(&mut uf, gid);
        if escaping_roots.contains(&root) {
            continue;
        }
        let n = func.node(gid);
        let def_line = effective_gamma_def_line(func, gid, &mut HashSet::new(), 0);
        // Check that this flag controls a real branch at least 3 lines after its definition
        // (either directly or transitively through non-escaping `Not`/`Truthy`/`And`/`Or`/`== bool` wrappers).
        let mut distant_use = 0usize;
        let mut visited_use = HashSet::<NodeId>::new();
        let mut use_queue: VecDeque<(NodeId, usize)> = VecDeque::new();
        visited_use.insert(n.id);
        use_queue.push_back((n.id, 0));
        while let Some((uid, depth)) = use_queue.pop_front() {
            if let Some(lines) = control_use_lines.get(&uid) {
                for &ul in lines {
                    if ul >= def_line + 3 {
                        distant_use = distant_use.max(ul - def_line);
                    }
                }
            }
            if depth < 4
                && let Some(wrappers) = bool_wrappers.get(&uid)
            {
                for &wid in wrappers {
                    if visited_use.insert(wid) {
                        use_queue.push_back((wid, depth + 1));
                    }
                }
            }
        }
        if distant_use >= 3 {
            root_earliest_line
                .entry(root)
                .and_modify(|l| *l = (*l).min(n.line))
                .or_insert(n.line);
            max_span = max_span.max(distant_use);
        }
    }
    let flag_lines: BTreeSet<usize> = root_earliest_line.values().copied().collect();
    let distinct_flag_count = root_earliest_line.len();

    if distinct_flag_count >= 3 || (distinct_flag_count >= 2 && loc >= 45 && max_span >= 12) {
        let line_list: Vec<String> = flag_lines.iter().take(6).map(|l| l.to_string()).collect();
        let first_flag_line = flag_lines.iter().next().copied();
        let last_flag_line = flag_lines.iter().next_back().copied();
        return Some(StructuralSlopCandidate {
            kind: SlopKind::ControlFlagSpaghetti,
            primary_file: file.to_string(),
            primary_function: func.qual_name.clone(),
            primary_line: func.start_line,
            primary_end_line: func.end_line,
            secondary_file: None,
            secondary_function: None,
            secondary_line: first_flag_line,
            secondary_end_line: last_flag_line,
            related_files: Vec::new(),
            cluster_key: None,
            proof_fact: format!(
                "`{}` ({loc} LOC) maintains {} non-escaping boolean control-flow flags (merged at lines {}, max live span {} lines) that never reach outputs and only steer later branches",
                func.qual_name,
                distinct_flag_count,
                line_list.join(", "),
                max_span
            ),
            binary_question: format!(
                "`{}` ({file}:{}, {loc} LOC) uses {} local non-escaping boolean control flags (lines {}) to steer later branches instead of direct early returns or structured control flow. Is this tangled flag-spaghetti bloat worth simplifying, or is the state machine genuinely necessary (e.g. a parser/lexer)?",
                func.qual_name,
                func.start_line,
                distinct_flag_count,
                line_list.join(", ")
            ),
            score: 0.82 + (distinct_flag_count.min(6) as f64 * 0.02),
        });
    }
    None
}

fn is_bool_literal_cmp(func: &RvsdgFunction, lhs: NodeId, rhs: NodeId) -> bool {
    matches!(func.node(lhs).op, RvsdgOp::Const(ConstVal::Bool(_)))
        || matches!(func.node(rhs).op, RvsdgOp::Const(ConstVal::Bool(_)))
}

fn is_pure_bool_expr(func: &RvsdgFunction, id: NodeId, depth: usize) -> bool {
    if depth == 0 {
        return false;
    }
    match &func.node(id).op {
        RvsdgOp::Const(ConstVal::Bool(_)) => true,
        RvsdgOp::Gamma {
            then_val, else_val, ..
        } => {
            is_pure_bool_expr(func, *then_val, depth - 1)
                && is_pure_bool_expr(func, *else_val, depth - 1)
        }
        _ => false,
    }
}

fn is_bool_const_or_gamma(func: &RvsdgFunction, id: NodeId) -> bool {
    matches!(
        func.node(id).op,
        RvsdgOp::Const(ConstVal::Bool(_)) | RvsdgOp::Gamma { .. }
    )
}

/// B2: Detect large functions (>= 70 LOC) whose backward dataflow slices from distinct
/// observable effect calls partition into >= 3 substantial disjoint concerns.
pub(crate) fn detect_b2_mixed_concerns(
    file: &str,
    func: &RvsdgFunction,
) -> Option<StructuralSlopCandidate> {
    let lower_file = file.to_ascii_lowercase();
    if lower_file.contains("/migrations/")
        || lower_file.contains("\\migrations\\")
        || matches!(func.name.as_str(), "upgrade" | "downgrade")
    {
        return None;
    }
    let loc = func.end_line.saturating_sub(func.start_line) + 1;
    if loc < 70 || is_exempt_orchestrator_name(&func.name) {
        return None;
    }

    // Collect distinct non-trivial sequential effect roots (exclude mutually-exclusive `match`/`if`
    // branch arms so AST visitors, compilers, and event-type switchers never false-positive!).
    let mut roots: Vec<(NodeId, String, usize)> = Vec::new();
    for n in &func.nodes {
        let is_unconditional_or_try = n.path_conds.iter().all(|pc| {
            matches!(
                &func.node(pc.cond).op,
                RvsdgOp::Unknown(s) if s == "try_body" || s == "try_finally_body"
            )
        });
        if is_unconditional_or_try
            && let RvsdgOp::Call { callee, .. } = &n.op
            && callee.len() >= 5
            && !is_primitive_or_logging_callee(callee)
        {
            roots.push((n.id, callee.clone(), n.line));
        }
    }
    if roots.len() < 3 || roots.len() > 160 {
        return None;
    }

    struct EffectSlice {
        callee: String,
        data_nodes: HashSet<NodeId>,
        lines: BTreeSet<usize>,
        self_fields: HashSet<String>,
        mutates_self: bool,
    }

    // Compute backward pure-data slice for each root (excluding `EffectToken`, `Param`, and `Const`
    // so shared inputs/constants do not artificially fuse unrelated concerns!).
    let mut slices: Vec<EffectSlice> = Vec::new();
    for (root_id, callee, _line) in &roots {
        let mut visited = HashSet::<NodeId>::new();
        let mut queue = VecDeque::new();
        queue.push_back(*root_id);
        let mut data_nodes = HashSet::<NodeId>::new();
        let mut lines = BTreeSet::<usize>::new();
        let mut self_fields = HashSet::<String>::new();

        while let Some(cur) = queue.pop_front() {
            if !visited.insert(cur) {
                continue;
            }
            let node = func.node(cur);
            match &node.op {
                RvsdgOp::EffectToken | RvsdgOp::Param { .. } | RvsdgOp::Const(_) => continue,
                RvsdgOp::ObjGet { base, field, .. } if is_self_or_this(func, *base) => {
                    self_fields.insert(field.clone());
                    data_nodes.insert(cur);
                    lines.insert(node.line);
                }
                _ => {
                    data_nodes.insert(cur);
                    lines.insert(node.line);
                }
            }
            for dep in data_operands(&node.op) {
                queue.push_back(dep);
            }
        }
        if data_nodes.len() >= 6 && lines.len() >= 5 {
            slices.push(EffectSlice {
                callee: callee.clone(),
                data_nodes,
                lines,
                self_fields,
                mutates_self: false,
            });
        }
    }
    if slices.len() < 3 {
        return None;
    }

    // Collect actual `self`/`this` mutations (`EffectKind::MutateObj`) across TS, Python, and Rust
    // (including `ObjGet` targets like Rust `self.state += x` or Python `del self.field`), plus
    // their backward data slices, and attach each mutation to any effect slice that overlaps it
    // in source span or shares data nodes with it.
    let mut self_mutations: Vec<(usize, Option<String>, HashSet<NodeId>)> = Vec::new();
    for n in &func.nodes {
        if let RvsdgOp::Effect {
            kind: EffectKind::MutateObj,
            args,
            ..
        } = &n.op
            && let Some(&target_id) = args.first()
            && let Some(opt_field) = self_or_this_root_field(func, target_id)
        {
            let mut mut_nodes = HashSet::<NodeId>::new();
            let mut mqueue = VecDeque::new();
            for &aid in args.iter().skip(1) {
                mqueue.push_back(aid);
            }
            while let Some(cur) = mqueue.pop_front() {
                if !mut_nodes.insert(cur) {
                    continue;
                }
                let mn = func.node(cur);
                if matches!(
                    mn.op,
                    RvsdgOp::EffectToken | RvsdgOp::Param { .. } | RvsdgOp::Const(_)
                ) {
                    continue;
                }
                for dep in data_operands(&mn.op) {
                    mqueue.push_back(dep);
                }
            }
            self_mutations.push((n.line, opt_field, mut_nodes));
        }
    }
    for slice in &mut slices {
        let lo = *slice.lines.iter().next().unwrap_or(&0);
        let hi = *slice.lines.iter().next_back().unwrap_or(&0);
        for (mline, opt_field, mut_nodes) in &self_mutations {
            let in_span = lo <= *mline && *mline <= hi;
            let shares_mut_data = mut_nodes.iter().any(|nid| slice.data_nodes.contains(nid));
            if in_span || shares_mut_data {
                slice.mutates_self = true;
                if let Some(f) = opt_field {
                    slice.self_fields.insert(f.clone());
                }
            }
        }
    }

    // Collect all nodes that feed into the function's return value(s) so cohesive builders that
    // assemble multiple local pieces into a single returned list/object (e.g. `[header, meta, footer]`)
    // are recognized as ONE concern instead of 3 disjoint clusters.
    let mut return_slice = HashSet::<NodeId>::new();
    let mut rqueue = VecDeque::new();
    for &(ret_id, _, _) in &func.return_nodes {
        rqueue.push_back(ret_id);
    }
    while let Some(cur) = rqueue.pop_front() {
        if !return_slice.insert(cur) {
            continue;
        }
        let node = func.node(cur);
        if matches!(
            node.op,
            RvsdgOp::EffectToken | RvsdgOp::Param { .. } | RvsdgOp::Const(_)
        ) {
            continue;
        }
        for dep in data_operands(&node.op) {
            rqueue.push_back(dep);
        }
    }

    // Union-Find over slices: merge two slices if they share ANY non-param data node, overlap in
    // source lines, call the exact same sink callee (e.g. `add_symbol`, `any_rule_enabled`), or
    // both feed into the function's final returned object/collection.
    let m = slices.len();
    let mut parent: Vec<usize> = (0..m).collect();
    fn find(p: &mut [usize], mut x: usize) -> usize {
        while p[x] != x {
            p[x] = p[p[x]];
            x = p[x];
        }
        x
    }
    let slice_feeds_return: Vec<bool> = slices
        .iter()
        .map(|s| s.data_nodes.iter().any(|nid| return_slice.contains(nid)))
        .collect();
    for i in 0..m {
        for j in (i + 1)..m {
            let shares_data = slices[i]
                .data_nodes
                .iter()
                .any(|nid| slices[j].data_nodes.contains(nid));
            let same_sink_callee = slices[i].callee == slices[j].callee;
            let both_feed_return = slice_feeds_return[i] && slice_feeds_return[j];
            let shares_self_field = slices[i]
                .self_fields
                .iter()
                .any(|f| slices[j].self_fields.contains(f));
            let both_mutate_self = slices[i].mutates_self && slices[j].mutates_self;
            let lo_i = *slices[i].lines.iter().next().unwrap_or(&0);
            let hi_i = *slices[i].lines.iter().next_back().unwrap_or(&0);
            let lo_j = *slices[j].lines.iter().next().unwrap_or(&0);
            let hi_j = *slices[j].lines.iter().next_back().unwrap_or(&0);
            let spans_overlap = lo_i <= hi_j && lo_j <= hi_i;
            if shares_data
                || spans_overlap
                || same_sink_callee
                || both_feed_return
                || shares_self_field
                || both_mutate_self
            {
                let ri = find(&mut parent, i);
                let rj = find(&mut parent, j);
                if ri != rj {
                    parent[rj] = ri;
                }
            }
        }
    }

    // Group into connected components and keep substantial ones (>= 7 nodes AND >= 7 distinct lines).
    let mut comp_nodes: HashMap<usize, HashSet<NodeId>> = HashMap::new();
    let mut comp_lines: HashMap<usize, BTreeSet<usize>> = HashMap::new();
    let mut comp_callees: HashMap<usize, BTreeSet<String>> = HashMap::new();
    for (i, slice) in slices.iter().enumerate() {
        let r = find(&mut parent, i);
        comp_nodes
            .entry(r)
            .or_default()
            .extend(slice.data_nodes.iter());
        comp_lines.entry(r).or_default().extend(slice.lines.iter());
        comp_callees
            .entry(r)
            .or_default()
            .insert(slice.callee.clone());
    }

    let mut substantial: Vec<(usize, usize, usize, String)> = Vec::new();
    let mut covered_lines = 0usize;
    for (r, nodes) in comp_nodes {
        let Some(lines) = comp_lines.get(&r) else {
            continue;
        };
        if nodes.len() >= 7 && lines.len() >= 7 {
            let lo = *lines.iter().next().unwrap_or(&0);
            let hi = *lines.iter().next_back().unwrap_or(&0);
            let sample = comp_callees
                .get(&r)
                .map(|c| c.iter().take(2).cloned().collect::<Vec<_>>().join(", "))
                .unwrap_or_default();
            covered_lines += lines.len();
            substantial.push((lo, hi, lines.len(), sample));
        }
    }

    if substantial.len() >= 3 && covered_lines >= 27 {
        substantial.sort_by_key(|x| x.0);
        let desc: Vec<String> = substantial
            .iter()
            .take(4)
            .map(|(lo, hi, cnt, cal)| format!("L{lo}-{hi} ({cnt}L: {cal})"))
            .collect();
        return Some(StructuralSlopCandidate {
            kind: SlopKind::MixedConcerns,
            primary_file: file.to_string(),
            primary_function: func.qual_name.clone(),
            primary_line: func.start_line,
            primary_end_line: func.end_line,
            secondary_file: None,
            secondary_function: None,
            secondary_line: None,
            secondary_end_line: None,
            related_files: Vec::new(),
            cluster_key: None,
            proof_fact: format!(
                "`{}` ({loc} LOC) partitions into {} disjoint dataflow concern clusters with zero shared internal state: {}",
                func.qual_name,
                substantial.len(),
                desc.join(" | ")
            ),
            binary_question: format!(
                "`{}` ({file}:{}, {loc} LOC) splits into {} non-overlapping dataflow clusters ({}). Is this a mixed-concerns god function that should be split into focused helpers, or is it cohesive sequential orchestration best kept in one place?",
                func.qual_name,
                func.start_line,
                substantial.len(),
                desc.join("; ")
            ),
            score: 0.78 + (substantial.len().min(5) as f64 * 0.03),
        });
    }
    None
}

/// B3: Filter rare self-contained pure-compute helpers (35–160 LOC, >= 1 loop, zero repo/IO/domain
/// calls) so the binary oracle can check whether they reinvent a stdlib / installed utility.
pub(crate) fn detect_b3_wheel_reinvention(
    file: &str,
    func: &RvsdgFunction,
    repo_defined: &HashSet<String>,
) -> Option<StructuralSlopCandidate> {
    let loc = func.end_line.saturating_sub(func.start_line) + 1;
    if !(35..=160).contains(&loc) || func.qual_name.contains('.') {
        return None;
    }

    let mut has_loop = false;
    let mut op_count = 0usize;
    let mut primitive_calls = 0usize;
    for n in &func.nodes {
        match &n.op {
            RvsdgOp::Theta { .. } => {
                has_loop = true;
                op_count += 1;
            }
            RvsdgOp::Effect {
                kind: EffectKind::IoOrGlobal | EffectKind::ExternalCall(_),
                ..
            } => return None,
            RvsdgOp::Call {
                callee, receiver, ..
            } => {
                op_count += 1;
                if (receiver.is_none() && repo_defined.contains(callee))
                    || !is_pure_stdlib_primitive(callee)
                {
                    return None;
                }
                primitive_calls += 1;
            }
            RvsdgOp::Binary { .. }
            | RvsdgOp::Unary { .. }
            | RvsdgOp::Gamma { .. }
            | RvsdgOp::IndexGet { .. }
            | RvsdgOp::Slice { .. }
            | RvsdgOp::ObjGet { .. } => {
                op_count += 1;
            }
            _ => {}
        }
    }

    if !has_loop || op_count < 25 || primitive_calls < 3 {
        return None;
    }

    // Two-tier prioritization for the binary oracle:
    // - Tier 1 (score 0.84): pure loop helper matching a known stdlib/utility pattern (e.g. `parseCsv`, `deepClone`).
    // - Tier 2 (score 0.62): broader pure-compute helper kept for online LLM judgement (never steals
    //   an oracle slot from Tier 1, and held back in `--offline` unless `--include-open` is passed).
    let is_tier1_stdlib_signal = is_stdlib_utility_candidate_name(&func.name);
    let (score, tier_note) = if is_tier1_stdlib_signal {
        (0.84, "stdlib-utility candidate")
    } else {
        (0.62, "broad pure-compute heuristic")
    };

    Some(StructuralSlopCandidate {
        kind: SlopKind::WheelReinvention,
        primary_file: file.to_string(),
        primary_function: func.qual_name.clone(),
        primary_line: func.start_line,
        primary_end_line: func.end_line,
        secondary_file: None,
        secondary_function: None,
        secondary_line: None,
        secondary_end_line: None,
        related_files: Vec::new(),
        cluster_key: None,
        proof_fact: format!(
            "Self-contained pure-compute helper `{}` ({loc} LOC, {op_count} RVSDG ops, loop-based, 0 repo/IO calls, {tier_note}) uses only primitive language operations",
            func.qual_name
        ),
        binary_question: format!(
            "`{}` ({file}:{}, {loc} LOC) is a self-contained pure helper using only language primitives. Does it reinvent a standard library function (name the exact drop-in stdlib/built-in replacement in `actionable_fix`), or is it custom domain/format/protocol logic that genuinely needs custom code?",
            func.qual_name, func.start_line
        ),
        score,
    })
}

fn is_stdlib_utility_candidate_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let keywords = [
        "csv",
        "tsv",
        "jwt",
        "uuid",
        "base64",
        "hex",
        "url",
        "query",
        "cookie",
        "semver",
        "slug",
        "camel",
        "snake",
        "kebab",
        "debounce",
        "throttle",
        "deepclone",
        "deep_clone",
        "deepmerge",
        "deep_merge",
        "flatten",
        "escape",
        "unescape",
        "encode",
        "decode",
        "parse_",
        "parse",
        "formatdate",
        "format_date",
        "formatduration",
        "format_duration",
        "spliteditor",
        "split_args",
        "splitargs",
        "shlex",
        "glob",
        "levenshtein",
        "crc",
        "checksum",
        "lru",
        "binary_search",
        "binarysearch",
        "cidr",
        "ipv4",
        "ipv6",
    ];
    keywords.iter().any(|k| lower.contains(k))
}

fn data_operands(op: &RvsdgOp) -> Vec<NodeId> {
    match op {
        RvsdgOp::Unary { arg, .. } => vec![*arg],
        RvsdgOp::Binary { lhs, rhs, .. } => vec![*lhs, *rhs],
        RvsdgOp::ObjPack { fields } => fields.iter().map(|(_, v)| *v).collect(),
        RvsdgOp::ObjGet { base, .. } => vec![*base],
        RvsdgOp::IndexGet { base, index } => vec![*base, *index],
        RvsdgOp::Slice { base, start, end } => {
            let mut v = vec![*base];
            if let Some(s) = start {
                v.push(*s);
            }
            if let Some(e) = end {
                v.push(*e);
            }
            v
        }
        RvsdgOp::Call {
            receiver,
            args,
            kwargs,
            ..
        } => {
            let mut v = Vec::new();
            if let Some(r) = receiver {
                v.push(*r);
            }
            v.extend(args.iter().copied());
            v.extend(kwargs.iter().map(|(_, a)| *a));
            v
        }
        RvsdgOp::Effect { args, .. } => args.clone(),
        RvsdgOp::Gamma {
            cond,
            then_val,
            else_val,
            ..
        } => vec![*cond, *then_val, *else_val],
        RvsdgOp::Theta {
            cond,
            init_val,
            body_val,
            ..
        } => vec![*cond, *init_val, *body_val],
        RvsdgOp::EffectToken | RvsdgOp::Param { .. } | RvsdgOp::Const(_) | RvsdgOp::Unknown(_) => {
            Vec::new()
        }
    }
}

fn is_self_or_this(func: &RvsdgFunction, id: NodeId) -> bool {
    matches!(
        &func.node(id).op,
        RvsdgOp::Param { name, .. } | RvsdgOp::Unknown(name)
            if matches!(name.as_str(), "self" | "this" | "cls")
    )
}

/// Returns `Some(None)` if `id` is `self`/`this`/`cls` directly, or `Some(Some(field))` if `id`
/// is a field projection rooted at `self`/`this`/`cls` (e.g., Rust `self.state += x`, Python
/// `del self.field`, or nested `self.inner.buf`).
fn self_or_this_root_field(func: &RvsdgFunction, mut id: NodeId) -> Option<Option<String>> {
    let mut root_field: Option<String> = None;
    for _ in 0..4 {
        if is_self_or_this(func, id) {
            return Some(root_field);
        }
        if let RvsdgOp::ObjGet { base, field, .. } = &func.node(id).op {
            root_field = Some(field.clone());
            id = *base;
        } else {
            return None;
        }
    }
    None
}

fn is_exempt_orchestrator_name(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    if matches!(
        l.as_str(),
        "main" | "constructor" | "__init__" | "setup" | "configure" | "register" | "cli"
    ) || l.starts_with("register_")
        || l.starts_with("setup_")
        || l.starts_with("configure_")
        || l.starts_with("build_")
        || l.starts_with("create_")
        || l.starts_with("init_")
    {
        return true;
    }
    // Also exempt camelCase JS/TS orchestrators (`setupMiddleware`, `createServer`, `registerRoutes`).
    for prefix in ["register", "setup", "configure", "build", "create", "init"] {
        if let Some(rest) = name.strip_prefix(prefix)
            && rest.chars().next().is_some_and(|c| c.is_ascii_uppercase())
        {
            return true;
        }
    }
    false
}

fn is_primitive_or_logging_callee(name: &str) -> bool {
    is_pure_stdlib_primitive(name)
        || matches!(
            name,
            "log"
                | "debug"
                | "info"
                | "warn"
                | "error"
                | "trace"
                | "print"
                | "println"
                | "eprintln"
        )
}

fn is_pure_stdlib_primitive(name: &str) -> bool {
    matches!(
        name,
        "len"
            | "str"
            | "int"
            | "float"
            | "bool"
            | "ord"
            | "chr"
            | "min"
            | "max"
            | "abs"
            | "round"
            | "sum"
            | "any"
            | "all"
            | "range"
            | "enumerate"
            | "zip"
            | "sorted"
            | "reversed"
            | "list"
            | "dict"
            | "set"
            | "tuple"
            | "isinstance"
            | "type"
            | "append"
            | "extend"
            | "insert"
            | "pop"
            | "get"
            | "items"
            | "keys"
            | "values"
            | "split"
            | "rsplit"
            | "splitlines"
            | "join"
            | "strip"
            | "lstrip"
            | "rstrip"
            | "trim"
            | "trimStart"
            | "trimEnd"
            | "trim_start"
            | "trim_end"
            | "replace"
            | "slice"
            | "substring"
            | "startswith"
            | "endswith"
            | "startsWith"
            | "endsWith"
            | "starts_with"
            | "ends_with"
            | "lower"
            | "upper"
            | "toLowerCase"
            | "toUpperCase"
            | "to_ascii_lowercase"
            | "to_ascii_uppercase"
            | "indexOf"
            | "lastIndexOf"
            | "includes"
            | "contains"
            | "find"
            | "rfind"
            | "count"
            | "match"
            | "test"
            | "charAt"
            | "charCodeAt"
            | "fromCharCode"
            | "push"
            | "push_str"
            | "shift"
            | "unshift"
            | "concat"
            | "map"
            | "filter"
            | "reduce"
            | "forEach"
            | "entries"
            | "isArray"
            | "floor"
            | "ceil"
            | "pow"
            | "sqrt"
            | "as_bytes"
            | "chars"
            | "bytes"
            | "iter"
            | "into_iter"
            | "collect"
            | "is_empty"
            | "is_ascii_alphanumeric"
            | "is_ascii_digit"
            | "is_ascii_alphabetic"
            | "to_string"
            | "clone"
            | "unwrap"
            | "unwrap_or"
            | "unwrap_or_default"
            | "unwrap_or_else"
            | "map_or"
            | "ok"
            | "ok_or"
            | "is_some"
            | "is_none"
            | "is_ok"
            | "is_err"
            | "format"
            | "format!"
            | "vec!"
            | "matches!"
            | "new"
            | "with_capacity"
            | "default"
            | "Some"
            | "Ok"
            | "Err"
            | "as_str"
            | "as_slice"
            | "as_ref"
            | "next"
            | "peek"
            | "peekable"
            | "from"
            | "into"
            | "try_from"
            | "try_into"
            | "from_str"
            | "from_utf8"
            | "from_utf8_lossy"
            | "parse"
            | "to_owned"
            | "to_vec"
            | "into_bytes"
            | "into_string"
            | "char_indices"
            | "rev"
            | "skip"
            | "take"
            | "chain"
            | "flat_map"
            | "filter_map"
            | "fold"
            | "try_fold"
            | "position"
            | "rposition"
            | "split_once"
            | "rsplit_once"
            | "split_whitespace"
            | "lines"
            | "strip_prefix"
            | "strip_suffix"
            | "trim_start_matches"
            | "trim_end_matches"
            | "trim_matches"
            | "is_ascii"
            | "is_ascii_whitespace"
            | "is_ascii_hexdigit"
            | "is_ascii_punctuation"
            | "is_ascii_uppercase"
            | "is_ascii_lowercase"
            | "to_lowercase"
            | "to_uppercase"
            | "saturating_add"
            | "saturating_sub"
            | "checked_add"
            | "checked_sub"
            | "checked_mul"
            | "wrapping_add"
            | "clamp"
            | "remove"
            | "entry"
            | "or_insert"
            | "or_default"
            | "contains_key"
            | "copied"
            | "cloned"
            | "reserve"
            | "retain"
            | "sort"
            | "sort_unstable"
            | "dedup"
            | "reverse"
            | "swap"
            | "drain"
            | "truncate"
            | "clear"
    )
}
