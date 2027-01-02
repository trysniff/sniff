//! Phase 1: Compositional per-function summaries & demand-driven local-cone resolver.
//!
//! Inspired by Calcagno et al. (POPL 2009) compositional summaries and Späth et al. (POPL 2019)
//! demand-driven SPDS resolution: analyzes ONLY the files in the call cone of target file(s)
//! using pure-Rust parsing + import resolution — avoiding 6-minute whole-repo SCIP indexing.

use super::{
    BinOp, ConstVal, FileIr, NodeId, RvsdgFunction, RvsdgOp, SafetyCheck, lower_source_file,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) enum OutcomeFact {
    CanReturnNull,
    CanReturnNegOne,
    CanReturnEmpty,
    AlwaysThrows,
    ReturnsParam(usize),
    ReturnsConst(ConstVal),
    /// Returning truthy implies parameter `i` is non-null (e.g. `isinstance(x, dict)` / `is_dict(x)`).
    GuardsParamNonNull(usize),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FunctionSummary {
    pub(crate) file_path: String,
    pub(crate) language: String,
    pub(crate) name: String,
    pub(crate) qual_name: String,
    pub(crate) start_line: usize,
    pub(crate) end_line: usize,
    pub(crate) is_exported: bool,
    pub(crate) param_names: Vec<String>,
    /// True at index `i` iff parameter `i` has a path in the RVSDG to any `BoundaryOut` or `Effect`.
    pub(crate) param_interferes: Vec<bool>,
    pub(crate) outcomes: Vec<OutcomeFact>,
    pub(crate) safety_checks: Vec<SafetyCheck>,
    pub(crate) callees: Vec<String>,
    pub(crate) is_pure: bool,
}

fn is_known_pure_callee(callee: &str) -> bool {
    matches!(
        callee,
        "len"
            | "str"
            | "int"
            | "float"
            | "bool"
            | "isinstance"
            | "hasattr"
            | "getattr"
            | "isArray"
            | "min"
            | "max"
            | "abs"
            | "trim"
            | "trimStart"
            | "trimEnd"
            | "toLowerCase"
            | "toUpperCase"
            | "split"
            | "join"
            | "slice"
            | "substring"
            | "includes"
            | "indexOf"
            | "lastIndexOf"
            | "startsWith"
            | "endsWith"
            | "startswith"
            | "endswith"
            | "find"
            | "rfind"
    )
}

impl FunctionSummary {
    pub(crate) fn from_rvsdg(func: &RvsdgFunction) -> Self {
        let param_interferes = compute_param_interference(func);
        let outcomes = compute_outcome_facts(func);
        let mut callees = BTreeSet::new();
        let mut is_pure = func.throw_nodes.is_empty();
        for node in &func.nodes {
            match &node.op {
                RvsdgOp::Call { callee, .. } => {
                    callees.insert(callee.clone());
                    if !is_known_pure_callee(callee.as_str()) {
                        is_pure = false;
                    }
                }
                RvsdgOp::Effect { .. } => {
                    is_pure = false;
                }
                _ => {}
            }
        }
        let param_names = func
            .params
            .iter()
            .map(|&pid| match &func.node(pid).op {
                RvsdgOp::Param { name, .. } => name.clone(),
                _ => String::new(),
            })
            .collect();

        Self {
            file_path: func.file_path.clone(),
            language: func.language.clone(),
            name: func.name.clone(),
            qual_name: func.qual_name.clone(),
            start_line: func.start_line,
            end_line: func.end_line,
            is_exported: func.is_exported,
            param_names,
            param_interferes,
            outcomes,
            safety_checks: func.safety_checks.clone(),
            callees: callees.into_iter().collect(),
            is_pure,
        }
    }
}

/// Exact backward reachability from all observable boundary sinks (`return_nodes`, `throw_nodes`,
/// `Effect` nodes, and non-pure `Call` nodes) — Abstract Non-Interference on parameters!
pub(crate) fn compute_live_nodes(func: &RvsdgFunction) -> Vec<bool> {
    let mut live = vec![false; func.nodes.len()];
    let mut worklist = VecDeque::new();
    let mark = |id: NodeId, live: &mut [bool], wl: &mut VecDeque<NodeId>| {
        if id.0 < live.len() && !live[id.0] {
            live[id.0] = true;
            wl.push_back(id);
        }
    };

    for &(ret, ref pcs, _) in &func.return_nodes {
        mark(ret, &mut live, &mut worklist);
        for pc in pcs {
            mark(pc.cond, &mut live, &mut worklist);
        }
    }
    for &(thr, ref pcs, _) in &func.throw_nodes {
        mark(thr, &mut live, &mut worklist);
        for pc in pcs {
            mark(pc.cond, &mut live, &mut worklist);
        }
    }
    for &aw in &func.awaited_nodes {
        mark(aw, &mut live, &mut worklist);
    }
    mark(func.final_effect, &mut live, &mut worklist);
    for node in &func.nodes {
        match &node.op {
            RvsdgOp::Effect { .. } | RvsdgOp::Theta { .. } => {
                mark(node.id, &mut live, &mut worklist);
            }
            RvsdgOp::Call { callee, .. }
                if !matches!(
                    callee.as_str(),
                    "len"
                        | "str"
                        | "int"
                        | "float"
                        | "bool"
                        | "isinstance"
                        | "hasattr"
                        | "getattr"
                        | "isArray"
                ) =>
            {
                mark(node.id, &mut live, &mut worklist);
            }
            _ => {}
        }
    }

    while let Some(id) = worklist.pop_front() {
        let node = func.node(id);
        for pc in &node.path_conds {
            mark(pc.cond, &mut live, &mut worklist);
        }
        match &node.op {
            RvsdgOp::Unary { arg, .. } => mark(*arg, &mut live, &mut worklist),
            RvsdgOp::Binary { lhs, rhs, .. } => {
                mark(*lhs, &mut live, &mut worklist);
                mark(*rhs, &mut live, &mut worklist);
            }
            RvsdgOp::ObjPack { fields } => {
                for (_, v) in fields {
                    mark(*v, &mut live, &mut worklist);
                }
            }
            RvsdgOp::ObjGet { base, .. } => mark(*base, &mut live, &mut worklist),
            RvsdgOp::IndexGet { base, index } => {
                mark(*base, &mut live, &mut worklist);
                mark(*index, &mut live, &mut worklist);
            }
            RvsdgOp::Slice { base, start, end } => {
                mark(*base, &mut live, &mut worklist);
                if let Some(s) = start {
                    mark(*s, &mut live, &mut worklist);
                }
                if let Some(e) = end {
                    mark(*e, &mut live, &mut worklist);
                }
            }
            RvsdgOp::Call {
                receiver,
                args,
                kwargs,
                effect_in,
                ..
            } => {
                if let Some(r) = receiver {
                    mark(*r, &mut live, &mut worklist);
                }
                for a in args {
                    mark(*a, &mut live, &mut worklist);
                }
                for (_, v) in kwargs {
                    mark(*v, &mut live, &mut worklist);
                }
                mark(*effect_in, &mut live, &mut worklist);
            }
            RvsdgOp::Effect {
                args, effect_in, ..
            } => {
                for a in args {
                    mark(*a, &mut live, &mut worklist);
                }
                mark(*effect_in, &mut live, &mut worklist);
            }
            RvsdgOp::Gamma {
                cond,
                then_val,
                else_val,
                then_effect,
                else_effect,
            } => {
                mark(*cond, &mut live, &mut worklist);
                mark(*then_val, &mut live, &mut worklist);
                mark(*else_val, &mut live, &mut worklist);
                mark(*then_effect, &mut live, &mut worklist);
                mark(*else_effect, &mut live, &mut worklist);
            }
            RvsdgOp::Theta {
                cond,
                init_val,
                body_val,
                effect_in,
                effect_out,
            } => {
                mark(*cond, &mut live, &mut worklist);
                mark(*init_val, &mut live, &mut worklist);
                mark(*body_val, &mut live, &mut worklist);
                mark(*effect_in, &mut live, &mut worklist);
                mark(*effect_out, &mut live, &mut worklist);
            }
            RvsdgOp::EffectToken
            | RvsdgOp::Param { .. }
            | RvsdgOp::Const(_)
            | RvsdgOp::Unknown(_) => {}
        }
    }
    live
}

fn compute_param_interference(func: &RvsdgFunction) -> Vec<bool> {
    let live = compute_live_nodes(func);
    func.params.iter().map(|pid| live[pid.0]).collect()
}

pub(crate) fn py_find_looks_like_dom_or_xml(
    func: &RvsdgFunction,
    receiver: Option<NodeId>,
    kwargs: &[(String, NodeId)],
) -> bool {
    func.language == "python"
        && (!kwargs.is_empty()
            || receiver.is_some_and(|r| match &func.node(r).op {
                RvsdgOp::Param { name, .. }
                | RvsdgOp::Unknown(name)
                | RvsdgOp::ObjGet { field: name, .. } => {
                    let l = name.to_ascii_lowercase();
                    matches!(
                        l.as_str(),
                        "soup"
                            | "tree"
                            | "root"
                            | "elem"
                            | "element"
                            | "node"
                            | "xml"
                            | "html"
                            | "dom"
                            | "doc"
                            | "document"
                            | "parent"
                            | "child"
                            | "tag"
                            | "body"
                            | "head"
                            | "et"
                    ) || l.ends_with("_elem")
                        || l.ends_with("_element")
                        || l.ends_with("_node")
                        || l.ends_with("_soup")
                        || l.ends_with("_tree")
                        || l.ends_with("_xml")
                }
                _ => false,
            }))
}

fn compute_outcome_facts(func: &RvsdgFunction) -> Vec<OutcomeFact> {
    let mut facts = Vec::new();
    let has_unconditional_throw = func.throw_nodes.iter().any(|(_, pcs, _)| pcs.is_empty());
    if func.return_nodes.is_empty() && has_unconditional_throw {
        facts.push(OutcomeFact::AlwaysThrows);
    }
    let mut can_null = false;
    let mut can_neg1 = false;
    let mut can_empty = false;
    for &(ret_id, ref pcs, _) in &func.return_nodes {
        match &func.node(ret_id).op {
            RvsdgOp::Const(ConstVal::Null | ConstVal::Undefined) => can_null = true,
            RvsdgOp::Const(ConstVal::Int(-1)) => can_neg1 = true,
            RvsdgOp::Const(ConstVal::EmptyList | ConstVal::EmptyObj) => can_empty = true,
            RvsdgOp::Const(ConstVal::Str(s)) if s.is_empty() => can_empty = true,
            RvsdgOp::Param { index, .. } => {
                let f = OutcomeFact::ReturnsParam(*index);
                if !facts.contains(&f) {
                    facts.push(f);
                }
            }
            RvsdgOp::Call {
                callee,
                receiver,
                kwargs,
                ..
            } if (func.language == "python"
                && matches!(callee.as_str(), "find" | "rfind")
                && !py_find_looks_like_dom_or_xml(func, *receiver, kwargs))
                || (matches!(func.language.as_str(), "typescript" | "javascript")
                    && matches!(
                        callee.as_str(),
                        "indexOf" | "lastIndexOf" | "findIndex" | "findLastIndex"
                    )) =>
            {
                // Only report `CanReturnNegOne` if the return path does NOT already guard
                // `ret_id != -1` / `ret_id >= 0` / `ret_id > -1` (including compound guards like
                // `if (lines[0] !== FENCE || closeIndex === -1) throw ...`)!
                let guarded_non_neg = pcs
                    .iter()
                    .any(|pc| cond_guards_non_neg(func, pc.cond, pc.negated, ret_id, 0));
                if !guarded_non_neg {
                    can_neg1 = true;
                }
            }
            RvsdgOp::Binary {
                op: BinOp::Or | BinOp::NullCoalesce,
                rhs,
                ..
            } => {
                if matches!(
                    func.node(*rhs).op,
                    RvsdgOp::Const(ConstVal::Null | ConstVal::Undefined)
                ) {
                    can_null = true;
                }
            }
            _ => {}
        }
    }
    if can_null {
        facts.push(OutcomeFact::CanReturnNull);
    }
    if can_neg1 {
        facts.push(OutcomeFact::CanReturnNegOne);
    }
    if can_empty {
        facts.push(OutcomeFact::CanReturnEmpty);
    }
    if func.return_nodes.len() == 1
        && func.return_nodes[0].1.is_empty()
        && let RvsdgOp::Const(c) = &func.node(func.return_nodes[0].0).op
        && !matches!(c, ConstVal::Unknown)
    {
        facts.push(OutcomeFact::ReturnsConst(c.clone()));
    }
    // Type-guard / predicate summary: if every non-false return directly asserts param `i` is
    // non-null (`isinstance(p, T)`, `isArray(p)`, `p is not None`, etc.) or is guarded by such a check.
    if !func.return_nodes.is_empty() {
        for (p_idx, &p_node) in func.params.iter().enumerate() {
            let mut saw_truthy_return = false;
            let mut all_guard_param = true;
            for &(ret_id, ref pcs, _) in &func.return_nodes {
                if matches!(
                    func.node(ret_id).op,
                    RvsdgOp::Const(ConstVal::Bool(false) | ConstVal::Null | ConstVal::Undefined)
                ) {
                    continue;
                }
                saw_truthy_return = true;
                let expr_mask = expr_null_guard_mask(func, ret_id, false, p_node, 0);
                let mut combined = expr_mask;
                for pc in pcs {
                    let m = expr_null_guard_mask(func, pc.cond, pc.negated, p_node, 0);
                    combined = (combined.0 || m.0, combined.1 || m.1);
                }
                if !(combined.0 && combined.1) {
                    all_guard_param = false;
                    break;
                }
            }
            if saw_truthy_return && all_guard_param {
                facts.push(OutcomeFact::GuardsParamNonNull(p_idx));
            }
        }
    }
    facts
}

fn cond_guards_non_neg(
    func: &RvsdgFunction,
    cond: NodeId,
    negated: bool,
    target: NodeId,
    depth: u8,
) -> bool {
    if depth > 4 || cond.0 >= func.nodes.len() {
        return false;
    }
    match &func.node(cond).op {
        super::RvsdgOp::Unary {
            op: super::UnOp::Not,
            arg,
        } => cond_guards_non_neg(func, *arg, !negated, target, depth + 1),
        RvsdgOp::Binary {
            op: BinOp::And,
            lhs,
            rhs,
        } if !negated => {
            cond_guards_non_neg(func, *lhs, false, target, depth + 1)
                || cond_guards_non_neg(func, *rhs, false, target, depth + 1)
        }
        RvsdgOp::Binary {
            op: BinOp::Or,
            lhs,
            rhs,
        } if negated => {
            cond_guards_non_neg(func, *lhs, true, target, depth + 1)
                || cond_guards_non_neg(func, *rhs, true, target, depth + 1)
        }
        RvsdgOp::Binary { op, lhs, rhs } if *lhs == target || *rhs == target => {
            let (const_side, flip) = if *lhs == target {
                (*rhs, false)
            } else {
                (*lhs, true)
            };
            if let RvsdgOp::Const(ConstVal::Int(k)) = &func.node(const_side).op {
                let mut eff_op = if negated {
                    match op {
                        BinOp::Eq => BinOp::Ne,
                        BinOp::Ne => BinOp::Eq,
                        BinOp::Lt => BinOp::Ge,
                        BinOp::Le => BinOp::Gt,
                        BinOp::Gt => BinOp::Le,
                        BinOp::Ge => BinOp::Lt,
                        other => *other,
                    }
                } else {
                    *op
                };
                if flip {
                    eff_op = match eff_op {
                        BinOp::Lt => BinOp::Gt,
                        BinOp::Le => BinOp::Ge,
                        BinOp::Gt => BinOp::Lt,
                        BinOp::Ge => BinOp::Le,
                        other => other,
                    };
                }
                (eff_op == BinOp::Ne && *k == -1)
                    || (eff_op == BinOp::Ge && *k >= 0)
                    || (eff_op == BinOp::Gt && *k >= -1)
            } else {
                false
            }
        }
        _ => false,
    }
}

/// Return `(proves_not_null, proves_not_undefined)` when `expr` evaluates to `!negated`.
/// Only predicates proving BOTH (`(true, true)`) qualify for `OutcomeFact::GuardsParamNonNull`
/// so a lone `x !== undefined` (`isDefined`) or `typeof x !== "undefined"` never silences `null`.
fn expr_null_guard_mask(
    func: &RvsdgFunction,
    expr: NodeId,
    negated: bool,
    target: NodeId,
    depth: u8,
) -> (bool, bool) {
    if depth > 4 || expr.0 >= func.nodes.len() {
        return (false, false);
    }
    if !negated && expr == target {
        return (true, true);
    }
    match &func.node(expr).op {
        super::RvsdgOp::Unary {
            op: super::UnOp::Not,
            arg,
        } => expr_null_guard_mask(func, *arg, !negated, target, depth + 1),
        super::RvsdgOp::Unary {
            op: super::UnOp::IsNull,
            arg,
        } if negated && *arg == target => (true, true),
        super::RvsdgOp::Unary {
            op: super::UnOp::IsNotNull,
            arg,
        } if !negated && *arg == target => (true, true),
        super::RvsdgOp::Unary {
            op: super::UnOp::IsStrictNull,
            arg,
        } if negated && *arg == target => (true, false),
        super::RvsdgOp::Unary {
            op: super::UnOp::IsNotStrictNull,
            arg,
        } if !negated && *arg == target => (true, false),
        super::RvsdgOp::Unary {
            op: super::UnOp::IsUndefined,
            arg,
        } if negated && *arg == target => (false, true),
        super::RvsdgOp::Unary {
            op: super::UnOp::IsNotUndefined,
            arg,
        } if !negated && *arg == target => (false, true),
        super::RvsdgOp::Call { callee, args, .. } => {
            if !negated {
                if matches!(
                    callee.as_str(),
                    "isinstance"
                        | "instanceof"
                        | "isArray"
                        | "isPlainObject"
                        | "isObject"
                        | "isString"
                        | "hasattr"
                        | "callable"
                ) && args.first() == Some(&target)
                {
                    (true, true)
                } else {
                    (false, false)
                }
            } else if args.first() == Some(&target) {
                match callee.as_str() {
                    "isNil" | "isNullOrUndefined" => (true, true),
                    "isNull" => (true, false),
                    "isUndefined" => (false, true),
                    _ => (false, false),
                }
            } else {
                (false, false)
            }
        }
        super::RvsdgOp::Binary {
            op: BinOp::And,
            lhs,
            rhs,
        } if !negated => {
            let a = expr_null_guard_mask(func, *lhs, false, target, depth + 1);
            let b = expr_null_guard_mask(func, *rhs, false, target, depth + 1);
            (a.0 || b.0, a.1 || b.1)
        }
        super::RvsdgOp::Binary {
            op: BinOp::Or,
            lhs,
            rhs,
        } if negated => {
            let a = expr_null_guard_mask(func, *lhs, true, target, depth + 1);
            let b = expr_null_guard_mask(func, *rhs, true, target, depth + 1);
            (a.0 || b.0, a.1 || b.1)
        }
        super::RvsdgOp::Binary {
            op: BinOp::Eq | BinOp::Ne,
            lhs,
            rhs,
        } => {
            let eff_eq = (matches!(
                &func.node(expr).op,
                super::RvsdgOp::Binary { op: BinOp::Eq, .. }
            )) ^ negated;
            let typeof_mask = |side: NodeId, other: NodeId| -> (bool, bool) {
                if !matches!(
                    &func.node(side).op,
                    super::RvsdgOp::Unary {
                        op: super::UnOp::TypeOf,
                        arg,
                    } if *arg == target
                ) {
                    return (false, false);
                }
                match &func.node(other).op {
                    super::RvsdgOp::Const(ConstVal::Str(tag)) => {
                        if eff_eq
                            && matches!(
                                tag.as_str(),
                                "string" | "number" | "boolean" | "function" | "symbol" | "bigint"
                            )
                        {
                            (true, true)
                        } else if (eff_eq && tag.as_str() == "object")
                            || (!eff_eq && tag.as_str() == "undefined")
                        {
                            (false, true)
                        } else {
                            (false, false)
                        }
                    }
                    _ => (false, false),
                }
            };
            let a = typeof_mask(*lhs, *rhs);
            let b = typeof_mask(*rhs, *lhs);
            (a.0 || b.0, a.1 || b.1)
        }
        _ => (false, false),
    }
}

/// Demand-driven local-cone repository index built purely in Rust.
#[derive(Debug, Clone)]
pub(crate) struct LocalConeIndex {
    pub(crate) repo_root: PathBuf,
    pub(crate) files: BTreeMap<String, FileIr>,
    pub(crate) summaries: HashMap<(String, String, usize), FunctionSummary>,
    pub(crate) call_edges: Vec<(String, String)>,
    pub(crate) files_indexed: usize,
    pub(crate) elapsed_ms: u128,
}

impl LocalConeIndex {
    /// Build a demand-driven Mini-RVSDG cone starting from `target_rel_paths` (depth-bounded
    /// forward imports + fast text-filtered reverse caller discovery) without whole-repo SCIP.
    pub(crate) fn build_for_targets(
        repo_root: &Path,
        target_rel_paths: &[String],
        max_depth: usize,
        max_files: usize,
    ) -> Self {
        let started = std::time::Instant::now();
        let mut files = BTreeMap::<String, FileIr>::new();
        let mut visited = HashSet::<String>::new();
        let mut queue = VecDeque::<(String, usize)>::new();

        for rel in target_rel_paths {
            let norm = rel.replace('\\', "/");
            if visited.insert(norm.clone()) {
                queue.push_back((norm, 0));
            }
        }

        // 1. Forward cone: follow local imports from targets up to `max_depth`.
        const MAX_CONE_FILE_BYTES: u64 = 512 * 1024;
        while let Some((rel, depth)) = queue.pop_front() {
            if files.len() >= max_files {
                break;
            }
            let full = repo_root.join(&rel);
            let Ok(meta) = fs::metadata(&full) else {
                continue;
            };
            if meta.len() > MAX_CONE_FILE_BYTES {
                continue;
            }
            let Ok(src) = fs::read_to_string(&full) else {
                continue;
            };
            let Some(ir) = lower_source_file(&rel, &src) else {
                continue;
            };
            if depth < max_depth {
                for imp in &ir.imports {
                    if let Some(resolved) =
                        resolve_import_to_repo_file(repo_root, &rel, &ir.language, &imp.module_spec)
                        && visited.insert(resolved.clone())
                    {
                        queue.push_back((resolved, depth + 1));
                    }
                }
            }
            files.insert(rel, ir);
        }

        // 2. Reverse cone: collect exported/public function names from target files and
        //    do a fast ripgrep-like byte scan over same-language repo files to pull in direct callers.
        let mut target_symbols = BTreeSet::<String>::new();
        let mut target_langs = HashSet::<String>::new();
        for rel in target_rel_paths {
            let norm = rel.replace('\\', "/");
            if let Some(ir) = files.get(&norm) {
                target_langs.insert(ir.language.clone());
                for f in &ir.functions {
                    if f.name.len() >= 4
                        && f.name != "default"
                        && f.name != "constructor"
                        && f.name != "__init__"
                    {
                        target_symbols.insert(f.name.clone());
                    }
                }
            }
        }
        if !target_symbols.is_empty() && files.len() < max_files {
            let needles: Vec<String> = target_symbols.iter().take(24).cloned().collect();
            let walker = ignore::WalkBuilder::new(repo_root)
                .hidden(true)
                .git_ignore(true)
                .build();
            for entry in walker.flatten() {
                if files.len() >= max_files {
                    break;
                }
                if !entry.file_type().is_some_and(|ft| ft.is_file()) {
                    continue;
                }
                let path = entry.path();
                if !matches_lang_family(path, &target_langs) {
                    continue;
                }
                let Ok(rel_os) = path.strip_prefix(repo_root) else {
                    continue;
                };
                let rel = rel_os.to_string_lossy().replace('\\', "/");
                if is_ignored_cone_path(&rel) || files.contains_key(&rel) {
                    continue;
                }
                let Ok(meta) = fs::metadata(path) else {
                    continue;
                };
                if meta.len() > MAX_CONE_FILE_BYTES {
                    continue;
                }
                let Ok(src) = fs::read_to_string(path) else {
                    continue;
                };
                if needles.iter().any(|sym| src.contains(sym.as_str()))
                    && let Some(ir) = lower_source_file(&rel, &src)
                {
                    files.insert(rel, ir);
                }
            }
        }

        // 3. Compute compositional summaries & resolved call edges across the cone.
        let mut summaries = HashMap::new();
        let mut name_index = HashMap::<String, Vec<String>>::new();
        for (rel, ir) in &files {
            for f in &ir.functions {
                let sum = FunctionSummary::from_rvsdg(f);
                let label = format!("{rel}:{}::{}", f.start_line, f.qual_name);
                name_index.entry(f.name.clone()).or_default().push(label);
                summaries.insert((rel.clone(), f.qual_name.clone(), f.start_line), sum);
            }
        }
        let mut call_edges = Vec::new();
        for (rel, ir) in &files {
            for f in &ir.functions {
                let src_label = format!("{rel}:{}::{}", f.start_line, f.qual_name);
                if let Some(sum) = summaries.get(&(rel.clone(), f.qual_name.clone(), f.start_line))
                {
                    for callee in &sum.callees {
                        if let Some(targets) = name_index.get(callee) {
                            for t in targets.iter().take(3) {
                                if t != &src_label {
                                    call_edges.push((src_label.clone(), t.clone()));
                                }
                            }
                        }
                    }
                }
            }
        }

        let files_indexed = files.len();
        Self {
            repo_root: repo_root.to_path_buf(),
            files,
            summaries,
            call_edges,
            files_indexed,
            elapsed_ms: started.elapsed().as_millis(),
        }
    }
}

fn matches_lang_family(path: &Path, target_langs: &HashSet<String>) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let ext = ext.to_ascii_lowercase();
    let want_py = target_langs.contains("python");
    let want_ts = target_langs.contains("typescript") || target_langs.contains("javascript");
    let want_rs = target_langs.contains("rust");
    (want_py && matches!(ext.as_str(), "py" | "pyi"))
        || (want_ts
            && matches!(
                ext.as_str(),
                "ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs"
            ))
        || (want_rs && ext == "rs")
}

fn is_ignored_cone_path(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    lower.split('/').any(|seg| {
        matches!(
            seg,
            "node_modules"
                | "dist"
                | "build"
                | "docs"
                | "docs_src"
                | "fixtures"
                | "__fixtures__"
                | "tests"
                | "test"
                | "__tests__"
                | "bench"
                | "benchmarks"
                | "examples"
        )
    })
}

pub(crate) fn resolve_import_to_repo_file(
    repo_root: &Path,
    from_rel: &str,
    language: &str,
    module_spec: &str,
) -> Option<String> {
    let from_dir = Path::new(from_rel)
        .parent()
        .unwrap_or_else(|| Path::new(""));
    if language == "rust" {
        let segs: Vec<&str> = module_spec.split("::").collect();
        let (mut base, idx) = match segs.first().copied() {
            Some("crate") => (PathBuf::from("src"), 1usize),
            Some("self") => (from_dir.to_path_buf(), 1usize),
            Some("super") => {
                // For a regular Rust file module like `src/engine/aar.rs`, its parent module is
                // `src/engine` (`from_dir`), so the FIRST `super` resolves siblings inside `from_dir`.
                // Only `mod.rs`/`lib.rs`/`main.rs` already sit at their own module directory and pop
                // `from_dir` on the first `super`.
                let file_name = Path::new(from_rel)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("");
                let is_dir_module = matches!(file_name, "mod.rs" | "lib.rs" | "main.rs");
                let mut cur = from_dir.to_path_buf();
                let mut i = 0usize;
                while i < segs.len() && segs[i] == "super" {
                    if i > 0 || is_dir_module {
                        cur = cur.parent()?.to_path_buf();
                    }
                    i += 1;
                }
                (cur, i)
            }
            _ => return None,
        };
        let has_tail_segs = segs[idx..].iter().any(|s| !s.is_empty());
        for seg in &segs[idx..] {
            if !seg.is_empty() {
                base.push(seg);
            }
        }
        // Strip trailing symbol segment if `crate::foo::bar::sym` or `super::super::sym` imports
        // an item rather than a submodule file.
        let trim_steps: &[bool] = if has_tail_segs {
            &[false, true]
        } else {
            &[false]
        };
        for &trim_last in trim_steps {
            if trim_last && !base.pop() {
                break;
            }
            for suffix in [".rs", "/mod.rs", "/lib.rs", "/main.rs"] {
                let rel = format!("{}{suffix}", base.to_string_lossy().replace('\\', "/"));
                if repo_root.join(&rel).is_file() {
                    return Some(rel);
                }
            }
        }
        None
    } else if language == "python" {
        let mut base = if module_spec.starts_with('.') {
            let dots = module_spec.bytes().take_while(|&b| b == b'.').count();
            let mut cur = from_dir.to_path_buf();
            for _ in 1..dots {
                cur = cur.parent()?.to_path_buf();
            }
            let rest = &module_spec[dots..];
            if rest.is_empty() {
                cur
            } else {
                cur.join(rest.replace('.', "/"))
            }
        } else {
            PathBuf::from(module_spec.replace('.', "/"))
        };
        for prefix in [PathBuf::new(), PathBuf::from("src")] {
            let candidate_base = if prefix.as_os_str().is_empty() {
                base.clone()
            } else {
                prefix.join(&base)
            };
            for ext in [".py", "/__init__.py"] {
                let rel = format!(
                    "{}{}",
                    candidate_base.to_string_lossy().replace('\\', "/"),
                    ext
                );
                if repo_root.join(&rel).is_file() {
                    return Some(rel);
                }
            }
        }
        // Try walking up `from_dir` for monorepo packages like `libs/langgraph/langgraph/...`.
        let mut ancestor = from_dir.to_path_buf();
        while let Some(parent) = ancestor.parent() {
            let candidate = parent.join(&base);
            for ext in [".py", "/__init__.py"] {
                let rel = format!("{}{}", candidate.to_string_lossy().replace('\\', "/"), ext);
                if repo_root.join(&rel).is_file() {
                    return Some(rel);
                }
            }
            if parent.as_os_str().is_empty() {
                break;
            }
            ancestor = parent.to_path_buf();
        }
        base.clear();
        None
    } else {
        if !module_spec.starts_with('.') {
            return None;
        }
        let cleaned = module_spec
            .strip_suffix(".js")
            .or_else(|| module_spec.strip_suffix(".mjs"))
            .or_else(|| module_spec.strip_suffix(".cjs"))
            .unwrap_or(module_spec);
        let joined = normalize_rel_path(&from_dir.join(cleaned))?;
        for suffix in [
            "",
            ".ts",
            ".tsx",
            ".mts",
            ".cts",
            ".js",
            ".jsx",
            ".mjs",
            ".cjs",
            "/index.ts",
            "/index.tsx",
            "/index.mts",
            "/index.cts",
            "/index.js",
        ] {
            let rel = format!("{joined}{suffix}");
            if repo_root.join(&rel).is_file() {
                return Some(rel);
            }
        }
        None
    }
}

fn normalize_rel_path(path: &Path) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for c in path.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                parts.pop()?;
            }
            std::path::Component::Normal(s) => parts.push(s.to_string_lossy().to_string()),
            _ => return None,
        }
    }
    Some(parts.join("/"))
}
