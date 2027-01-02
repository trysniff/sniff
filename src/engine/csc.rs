//! Phase 2: Constructive Semantic Compression (CSC) via pure-Rust Effectful E-Graph Equality Saturation.
//!
//! Unifies Reissmann RVSDG (TECS 2020), Zhang et al. `egglog` (PLDI 2023), Flatt et al. effectful
//! extraction (OOPSLA 2026), Turchin Supercompilation (TOPLAS 1986), and Giacobazzi & Mastroeni
//! Abstract Non-Interference (POPL 2004) to mathematically measure and prove accidental complexity ("slop"):
//!
//!   `rho(S) = 1 - Cost(G*(S)) / Cost(G(S))`

use super::{BinOp, ConstVal, EffectKind, NodeId, PathCond, RvsdgFunction, RvsdgOp, UnOp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct EClassId(pub(crate) usize);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ENode {
    EffectToken,
    Param(usize),
    Const(ConstVal),
    Unknown(String),
    Unary(UnOp, EClassId),
    Binary(BinOp, EClassId, EClassId),
    ObjPack(Vec<(String, EClassId)>),
    ObjGet(EClassId, String, bool),
    IndexGet(EClassId, EClassId),
    Slice(EClassId, Option<EClassId>, Option<EClassId>),
    Call {
        callee: String,
        receiver: Option<EClassId>,
        args: Vec<EClassId>,
        kwargs: Vec<(String, EClassId)>,
        effect_in: EClassId,
    },
    Effect {
        kind: EffectKind,
        args: Vec<EClassId>,
        effect_in: EClassId,
    },
    Gamma {
        cond: EClassId,
        then_val: EClassId,
        else_val: EClassId,
        then_effect: EClassId,
        else_effect: EClassId,
    },
    Theta {
        cond: EClassId,
        init_val: EClassId,
        body_val: EClassId,
        effect_in: EClassId,
        effect_out: EClassId,
    },
}

impl ENode {
    fn canonicalize(&self, eg: &mut EGraph) -> Self {
        match self {
            Self::EffectToken | Self::Param(_) | Self::Const(_) | Self::Unknown(_) => self.clone(),
            Self::Unary(op, a) => Self::Unary(*op, eg.find(*a)),
            Self::Binary(op, l, r) => Self::Binary(*op, eg.find(*l), eg.find(*r)),
            Self::ObjPack(fields) => Self::ObjPack(
                fields
                    .iter()
                    .map(|(k, v)| (k.clone(), eg.find(*v)))
                    .collect(),
            ),
            Self::ObjGet(b, f, s) => Self::ObjGet(eg.find(*b), f.clone(), *s),
            Self::IndexGet(b, i) => Self::IndexGet(eg.find(*b), eg.find(*i)),
            Self::Slice(b, s, e) => {
                Self::Slice(eg.find(*b), s.map(|x| eg.find(x)), e.map(|x| eg.find(x)))
            }
            Self::Call {
                callee,
                receiver,
                args,
                kwargs,
                effect_in,
            } => Self::Call {
                callee: callee.clone(),
                receiver: receiver.map(|x| eg.find(x)),
                args: args.iter().map(|&x| eg.find(x)).collect(),
                kwargs: kwargs
                    .iter()
                    .map(|(k, v)| (k.clone(), eg.find(*v)))
                    .collect(),
                effect_in: eg.find(*effect_in),
            },
            Self::Effect {
                kind,
                args,
                effect_in,
            } => Self::Effect {
                kind: kind.clone(),
                args: args.iter().map(|&x| eg.find(x)).collect(),
                effect_in: eg.find(*effect_in),
            },
            Self::Gamma {
                cond,
                then_val,
                else_val,
                then_effect,
                else_effect,
            } => Self::Gamma {
                cond: eg.find(*cond),
                then_val: eg.find(*then_val),
                else_val: eg.find(*else_val),
                then_effect: eg.find(*then_effect),
                else_effect: eg.find(*else_effect),
            },
            Self::Theta {
                cond,
                init_val,
                body_val,
                effect_in,
                effect_out,
            } => Self::Theta {
                cond: eg.find(*cond),
                init_val: eg.find(*init_val),
                body_val: eg.find(*body_val),
                effect_in: eg.find(*effect_in),
                effect_out: eg.find(*effect_out),
            },
        }
    }

    fn children(&self) -> Vec<EClassId> {
        match self {
            Self::EffectToken | Self::Param(_) | Self::Const(_) | Self::Unknown(_) => Vec::new(),
            Self::Unary(_, a) => vec![*a],
            Self::Binary(_, l, r) => vec![*l, *r],
            Self::ObjPack(fields) => fields.iter().map(|(_, v)| *v).collect(),
            Self::ObjGet(b, _, _) => vec![*b],
            Self::IndexGet(b, i) => vec![*b, *i],
            Self::Slice(b, s, e) => {
                let mut v = vec![*b];
                if let Some(x) = s {
                    v.push(*x);
                }
                if let Some(x) = e {
                    v.push(*x);
                }
                v
            }
            Self::Call {
                receiver,
                args,
                kwargs,
                effect_in,
                ..
            } => {
                let mut v = Vec::new();
                if let Some(r) = receiver {
                    v.push(*r);
                }
                v.extend(args.iter().copied());
                v.extend(kwargs.iter().map(|(_, id)| *id));
                v.push(*effect_in);
                v
            }
            Self::Effect {
                args, effect_in, ..
            } => {
                let mut v = args.clone();
                v.push(*effect_in);
                v
            }
            Self::Gamma {
                cond,
                then_val,
                else_val,
                then_effect,
                else_effect,
            } => vec![*cond, *then_val, *else_val, *then_effect, *else_effect],
            Self::Theta {
                cond,
                init_val,
                body_val,
                effect_in,
                effect_out,
            } => vec![*cond, *init_val, *body_val, *effect_in, *effect_out],
        }
    }

    /// Structural complexity weight of one IR operation (reflects real maintenance/comprehension cost).
    /// Trivial leaf atoms (`EffectToken`, `Param`, `Const`, `Unknown`) carry weight `0` so repeated
    /// literals/identifiers never inflate compression via trivial CSE.
    fn weight(&self) -> usize {
        match self {
            Self::EffectToken | Self::Param(_) | Self::Const(_) | Self::Unknown(_) => 0,
            Self::Unary(_, _) | Self::ObjGet(_, _, _) | Self::IndexGet(_, _) => 2,
            Self::Binary(_, _, _) | Self::Slice(_, _, _) => 2,
            Self::ObjPack(fields) => 2 + fields.len() * 2,
            Self::Call { args, kwargs, .. } => 4 + args.len() + kwargs.len(),
            Self::Effect { .. } => 3,
            Self::Gamma { .. } => 4,
            Self::Theta { .. } => 6,
        }
    }
}

struct EClass {
    nodes: Vec<ENode>,
}

struct EGraph {
    parent: Vec<usize>,
    classes: HashMap<usize, EClass>,
    hashcons: HashMap<ENode, EClassId>,
    pending: Vec<EClassId>,
}

impl EGraph {
    fn new() -> Self {
        Self {
            parent: Vec::new(),
            classes: HashMap::new(),
            hashcons: HashMap::new(),
            pending: Vec::new(),
        }
    }

    fn find(&mut self, id: EClassId) -> EClassId {
        let mut cur = id.0;
        while self.parent[cur] != cur {
            self.parent[cur] = self.parent[self.parent[cur]];
            cur = self.parent[cur];
        }
        EClassId(cur)
    }

    fn find_ro(&self, id: EClassId) -> EClassId {
        let mut cur = id.0;
        while self.parent[cur] != cur {
            cur = self.parent[cur];
        }
        EClassId(cur)
    }

    fn add(&mut self, node: ENode) -> (EClassId, bool) {
        let canon = node.canonicalize(self);
        if let Some(&existing) = self.hashcons.get(&canon) {
            return (self.find(existing), true);
        }
        let id = self.parent.len();
        self.parent.push(id);
        self.classes.insert(
            id,
            EClass {
                nodes: vec![canon.clone()],
            },
        );
        self.hashcons.insert(canon, EClassId(id));
        (EClassId(id), false)
    }

    fn union(&mut self, a: EClassId, b: EClassId) -> bool {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return false;
        }
        self.parent[rb.0] = ra.0;
        if let Some(cb) = self.classes.remove(&rb.0)
            && let Some(ca) = self.classes.get_mut(&ra.0)
        {
            let mut seen: HashSet<ENode> = ca.nodes.iter().cloned().collect();
            for n in cb.nodes {
                if seen.insert(n.clone()) {
                    ca.nodes.push(n);
                }
            }
        }
        self.pending.push(ra);
        true
    }

    fn rebuild(&mut self) {
        // Bounded congruence closure repair.
        for _ in 0..8 {
            if self.pending.is_empty() {
                break;
            }
            self.pending.clear();
            let old_map = std::mem::take(&mut self.hashcons);
            let mut merges = Vec::new();
            for (node, id) in old_map {
                let canon_id = self.find(id);
                let canon_node = node.canonicalize(self);
                if let Some(&prev) = self.hashcons.get(&canon_node) {
                    let prev_root = self.find(prev);
                    if prev_root != canon_id {
                        merges.push((prev_root, canon_id));
                    }
                } else {
                    self.hashcons.insert(canon_node, canon_id);
                }
            }
            for (a, b) in merges {
                self.union(a, b);
            }
            let keys: Vec<usize> = self.classes.keys().copied().collect();
            for k in keys {
                let nodes = self
                    .classes
                    .get(&k)
                    .map(|c| c.nodes.clone())
                    .unwrap_or_default();
                let mut seen = HashSet::with_capacity(nodes.len());
                let mut deduped = Vec::with_capacity(nodes.len());
                for n in nodes {
                    let cn = n.canonicalize(self);
                    if seen.insert(cn.clone()) {
                        deduped.push(cn);
                    }
                }
                if let Some(c) = self.classes.get_mut(&k) {
                    c.nodes = deduped;
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CompressionProofStep {
    pub(crate) rule: String,
    pub(crate) detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct CompressionCertificate {
    pub(crate) root_function: String,
    pub(crate) member_count: usize,
    pub(crate) original_cost: usize,
    pub(crate) minimal_cost: usize,
    /// `1.0 - minimal_cost / original_cost` in `[0.0, 1.0]`.
    pub(crate) slop_quotient: f64,
    pub(crate) dead_params: Vec<String>,
    pub(crate) inlined_wrappers: Vec<String>,
    pub(crate) deforested_fields: usize,
    pub(crate) collapsed_branches: usize,
    pub(crate) merged_clones: usize,
    pub(crate) dead_computation_cost: usize,
    pub(crate) proof_steps: Vec<CompressionProofStep>,
}

/// Run Constructive Semantic Compression over a root function + its internal-only helpers.
pub(crate) fn compress_subsystem(
    root: &RvsdgFunction,
    internal_helpers: &[&RvsdgFunction],
) -> CompressionCertificate {
    let mut eg = EGraph::new();
    let mut proof_steps = Vec::new();
    let mut inlined_wrappers = Vec::new();
    let mut deforested_fields = 0usize;
    let mut collapsed_branches = 0usize;
    let mut merged_clones = 0usize;

    let helper_map: HashMap<String, &RvsdgFunction> = internal_helpers
        .iter()
        .map(|h| (h.qual_name.clone(), *h))
        .collect();

    // Lower root into e-graph, performing R1 (Turchin driving / beta-reduction) on internal helpers
    // and R3 (dominating path-condition simplification) during insertion.
    // Collect ALL observable side-effect roots across root AND every inlined helper for 100% soundness!
    let mut root_map = Vec::<EClassId>::with_capacity(root.nodes.len());
    let mut root_effect_map = Vec::<EClassId>::with_capacity(root.nodes.len());
    let mut observable_roots = BTreeSet::<EClassId>::new();
    let mut inlined_helper_costs = BTreeMap::<String, usize>::new();
    let mut inline_budget = 6usize;
    lower_fn_into_egraph(
        root,
        None,
        None,
        &helper_map,
        &mut eg,
        &mut root_map,
        &mut root_effect_map,
        &mut observable_roots,
        &mut inlined_helper_costs,
        &mut inline_budget,
        &mut inlined_wrappers,
        &mut collapsed_branches,
        &mut merged_clones,
        &mut proof_steps,
    );

    // Original cost = raw cost of root + ONLY the internal helpers actually inlined into the e-graph!
    let original_cost = function_raw_cost(root) + inlined_helper_costs.values().sum::<usize>();

    // Collect ALL observable boundary root e-classes: returns, throws, final effect,
    // plus every imperative Effect node, Theta loop, and non-inlined non-pure Call
    // across BOTH `root` and every inlined helper!
    let mut boundary_roots = BTreeSet::<EClassId>::new();
    for ec in observable_roots {
        boundary_roots.insert(eg.find(ec));
    }
    for &(ret, ref pcs, _) in &root.return_nodes {
        if let Some(&ec) = root_map.get(ret.0) {
            boundary_roots.insert(eg.find(ec));
        }
        for pc in pcs {
            if let Some(&ec) = root_map.get(pc.cond.0) {
                boundary_roots.insert(eg.find(ec));
            }
        }
    }
    for &(thr, ref pcs, _) in &root.throw_nodes {
        if let Some(&ec) = root_map.get(thr.0) {
            boundary_roots.insert(eg.find(ec));
        }
        for pc in pcs {
            if let Some(&ec) = root_map.get(pc.cond.0) {
                boundary_roots.insert(eg.find(ec));
            }
        }
    }
    if let Some(&eff) = root_effect_map.get(root.final_effect.0) {
        boundary_roots.insert(eg.find(eff));
    }

    // Bounded Equality Saturation (R2 deforestation, R3 dead branches & guards, R6 algebraic identities).
    for _iter in 0..8 {
        let mut changed = false;
        let class_ids: Vec<usize> = eg.classes.keys().copied().collect();
        let mut unions = Vec::<(EClassId, EClassId, Option<(&'static str, String)>)>::new();
        let mut new_nodes = Vec::<(EClassId, ENode, &'static str, String)>::new();

        for cid in class_ids {
            let Some(cls) = eg.classes.get(&cid) else {
                continue;
            };
            let nodes_snap = cls.nodes.clone();
            for node in &nodes_snap {
                match node {
                    // R2: Deforestation — `ObjGet(ObjPack(..., k -> v, ...), k) == v`
                    // Stop scanning if a trailing spread (`_spread` / `..`) appears after `field`,
                    // since `{ a: 1, ...overrides }.a` can be overridden by the spread.
                    ENode::ObjGet(base, field, _) => {
                        let base_root = eg.find_ro(*base);
                        if let Some(base_cls) = eg.classes.get(&base_root.0) {
                            for bnode in &base_cls.nodes {
                                if let ENode::ObjPack(fields) = bnode {
                                    for (k, val_ec) in fields.iter().rev() {
                                        if matches!(
                                            k.as_str(),
                                            "_spread" | ".." | "_dyn" | "_dyn_key"
                                        ) {
                                            break;
                                        }
                                        if k == field {
                                            unions.push((
                                                EClassId(cid),
                                                *val_ec,
                                                Some((
                                                    "R2_DEFOREST",
                                                    format!("eliminated intermediate pack/unpack of field `{field}`"),
                                                )),
                                            ));
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    // R3 & R6: Gamma simplifications
                    ENode::Gamma {
                        cond,
                        then_val,
                        else_val,
                        then_effect,
                        else_effect,
                    } => {
                        let c_root = eg.find_ro(*cond);
                        let t_root = eg.find_ro(*then_val);
                        let e_root = eg.find_ro(*else_val);
                        let te_root = eg.find_ro(*then_effect);
                        let ee_root = eg.find_ro(*else_effect);
                        // R6: Identical observable branches `Gamma(c, X, X) => X`
                        if t_root == e_root && te_root == ee_root {
                            unions.push((
                                EClassId(cid),
                                t_root,
                                Some((
                                    "R6_IDENTICAL_BRANCHES",
                                    "collapsed conditional whose then/else branches compute identical observable outcome".to_string(),
                                )),
                            ));
                        }
                        // R3: Constant branch condition — only fold pure value Gammas
                        // (`te_root == ee_root`) so distinct branch effect chains are never dropped
                        // and value Gammas are never unioned with an effect token.
                        if te_root == ee_root
                            && let Some(c_cls) = eg.classes.get(&c_root.0)
                        {
                            for cn in &c_cls.nodes {
                                if let ENode::Const(ConstVal::Bool(b)) = cn {
                                    let chosen = if *b { t_root } else { e_root };
                                    unions.push((
                                        EClassId(cid),
                                        chosen,
                                        Some((
                                            "R3_CONST_BRANCH",
                                            format!("folded constant-condition branch ({b})"),
                                        )),
                                    ));
                                }
                            }
                        }
                        // R3: Dominating inner guard `Gamma(c, Gamma(c, A, B), D) => Gamma(c, A, D)`
                        if let Some(t_cls) = eg.classes.get(&t_root.0) {
                            for tn in &t_cls.nodes {
                                if let ENode::Gamma {
                                    cond: ic,
                                    then_val: inner_t,
                                    then_effect: inner_te,
                                    ..
                                } = tn
                                    && eg.find_ro(*ic) == c_root
                                {
                                    new_nodes.push((
                                        EClassId(cid),
                                        ENode::Gamma {
                                            cond: c_root,
                                            then_val: *inner_t,
                                            else_val: e_root,
                                            then_effect: *inner_te,
                                            else_effect: ee_root,
                                        },
                                        "R3_DOMINATING_GUARD",
                                        "eliminated redundant inner branch implied by outer guard"
                                            .to_string(),
                                    ));
                                }
                            }
                        }
                        // R8: Dominating negated guard `Gamma(c, A, Gamma(c, B, D)) => Gamma(c, A, D)`
                        if let Some(e_cls) = eg.classes.get(&e_root.0) {
                            for en in &e_cls.nodes {
                                if let ENode::Gamma {
                                    cond: ic,
                                    else_val: inner_e,
                                    else_effect: inner_ee,
                                    ..
                                } = en
                                    && eg.find_ro(*ic) == c_root
                                {
                                    new_nodes.push((
                                        EClassId(cid),
                                        ENode::Gamma {
                                            cond: c_root,
                                            then_val: t_root,
                                            else_val: *inner_e,
                                            then_effect: te_root,
                                            else_effect: *inner_ee,
                                        },
                                        "R8_DOMINATING_ELSE_GUARD",
                                        "eliminated redundant inner else-branch implied by outer guard"
                                            .to_string(),
                                    ));
                                }
                            }
                        }
                    }
                    // R7: Redundant copy/clone deforestation on freshly constructed ObjPack
                    ENode::Call {
                        callee,
                        receiver: Some(recv),
                        args,
                        ..
                    } if matches!(callee.as_str(), "copy" | "clone" | "slice" | "to_vec")
                        && args.is_empty() =>
                    {
                        let r_root = eg.find_ro(*recv);
                        if let Some(r_cls) = eg.classes.get(&r_root.0)
                            && r_cls.nodes.iter().any(|n| matches!(n, ENode::ObjPack(_)))
                        {
                            unions.push((
                                EClassId(cid),
                                r_root,
                                Some((
                                    "R7_REDUNDANT_COPY",
                                    format!("eliminated redundant `.{callee}()` on fresh object/collection"),
                                )),
                            ));
                        }
                    }
                    // R3/R6/R9: Unary simplifications
                    ENode::Unary(
                        UnOp::IsNull
                        | UnOp::IsNotNull
                        | UnOp::IsStrictNull
                        | UnOp::IsNotStrictNull
                        | UnOp::IsUndefined
                        | UnOp::IsNotUndefined,
                        arg,
                    ) => {
                        let is_null_op = matches!(
                            node,
                            ENode::Unary(UnOp::IsNull | UnOp::IsStrictNull | UnOp::IsUndefined, _)
                        );
                        let a_root = eg.find_ro(*arg);
                        if let Some(a_cls) = eg.classes.get(&a_root.0) {
                            let definitely_nonnull = a_cls.nodes.iter().any(|an| {
                                matches!(an, ENode::ObjPack(_))
                                    || matches!(
                                        an,
                                        ENode::Const(c)
                                            if !c.is_nullish() && *c != ConstVal::Unknown
                                    )
                            });
                            if definitely_nonnull {
                                new_nodes.push((
                                    EClassId(cid),
                                    ENode::Const(ConstVal::Bool(!is_null_op)),
                                    "R9_NONNULL_FOLD",
                                    "folded redundant nullability check on fresh non-null value"
                                        .to_string(),
                                ));
                            }
                        }
                    }
                    ENode::Unary(UnOp::Not, arg) => {
                        let a_root = eg.find_ro(*arg);
                        if let Some(a_cls) = eg.classes.get(&a_root.0) {
                            for an in &a_cls.nodes {
                                match an {
                                    ENode::Const(ConstVal::Bool(b)) => {
                                        new_nodes.push((
                                            EClassId(cid),
                                            ENode::Const(ConstVal::Bool(!b)),
                                            "R3_CONST_FOLD",
                                            format!("folded `!{b}`"),
                                        ));
                                    }
                                    ENode::Unary(UnOp::Not, inner) => {
                                        unions.push((EClassId(cid), *inner, None));
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    // R6: Algebraic identities & constant folding
                    ENode::Binary(op, lhs, rhs) => {
                        let l_root = eg.find_ro(*lhs);
                        let r_root = eg.find_ro(*rhs);
                        if l_root == r_root
                            && matches!(op, BinOp::And | BinOp::Or | BinOp::NullCoalesce)
                        {
                            unions.push((EClassId(cid), l_root, None));
                        }
                        // Note: Do NOT fold `x == x => true` or `x != x => false` (breaks `NaN`
                        // checks like `x !== x` in JS/Python/Rust), and do NOT fold `x + 0 => x`
                        // in JS/TS (where `"5" + 0 === "50"` performs string concatenation).
                        if matches!(op, BinOp::NullCoalesce)
                            && let Some(l_cls) = eg.classes.get(&l_root.0)
                        {
                            if l_cls.nodes.iter().any(|n| {
                                matches!(n, ENode::Const(ConstVal::Null | ConstVal::Undefined))
                            }) {
                                unions.push((EClassId(cid), r_root, None));
                            } else if l_cls.nodes.iter().any(|n| {
                                matches!(n, ENode::ObjPack(_))
                                    || matches!(
                                        n,
                                        ENode::Const(c)
                                            if !c.is_nullish() && *c != ConstVal::Unknown
                                    )
                            }) {
                                unions.push((
                                    EClassId(cid),
                                    l_root,
                                    Some((
                                        "R9_DEAD_COALESCE",
                                        "eliminated dead null-coalesce on non-null value"
                                            .to_string(),
                                    )),
                                ));
                            }
                        }
                        if matches!(op, BinOp::Add | BinOp::Sub)
                            && !matches!(root.language.as_str(), "javascript" | "typescript")
                            && let Some(r_cls) = eg.classes.get(&r_root.0)
                            && r_cls
                                .nodes
                                .iter()
                                .any(|n| matches!(n, ENode::Const(ConstVal::Int(0))))
                        {
                            unions.push((EClassId(cid), l_root, None));
                        }
                        if let (Some(l_cls), Some(r_cls)) =
                            (eg.classes.get(&l_root.0), eg.classes.get(&r_root.0))
                        {
                            for ln in &l_cls.nodes {
                                for rn in &r_cls.nodes {
                                    if let (ENode::Const(lc), ENode::Const(rc)) = (ln, rn)
                                        && let Some(folded) =
                                            fold_const_binop(&root.language, *op, lc, rc)
                                    {
                                        new_nodes.push((
                                            EClassId(cid),
                                            ENode::Const(folded),
                                            "R3_CONST_FOLD",
                                            "folded constant expression".to_string(),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        for (target, enode, rule, detail) in new_nodes {
            let (added, _) = eg.add(enode);
            if eg.union(target, added) {
                changed = true;
                if rule.starts_with("R3_") {
                    collapsed_branches += 1;
                }
                if proof_steps.len() < 24 {
                    proof_steps.push(CompressionProofStep {
                        rule: rule.to_string(),
                        detail,
                    });
                }
            }
        }
        for (a, b, meta) in unions {
            if eg.union(a, b) {
                changed = true;
                if let Some((rule, detail)) = meta {
                    if rule == "R2_DEFOREST" {
                        deforested_fields += 1;
                    } else if rule.starts_with("R3_") || rule.starts_with("R6_") {
                        collapsed_branches += 1;
                    }
                    if proof_steps.len() < 24 {
                        proof_steps.push(CompressionProofStep {
                            rule: rule.to_string(),
                            detail,
                        });
                    }
                }
            }
        }
        if !changed {
            break;
        }
        eg.rebuild();
    }

    // Extract minimal cost of every e-class via bottom-up fixed-point DP, then sum DAG cost
    // reachable ONLY from observable `boundary_roots` (R4 Abstract Non-Interference!).
    let canonical_roots: Vec<EClassId> = boundary_roots
        .into_iter()
        .map(|r| eg.find(r))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let (minimal_cost, live_eclasses) = extract_minimal_dag_cost(&eg, &canonical_roots);

    // R4: Check which root parameters have zero interference with any observable boundary output.
    let mut dead_params = Vec::new();
    for &pid in &root.params {
        if let RvsdgOp::Param { name, .. } = &root.node(pid).op
            && !name.starts_with('_')
            && let Some(&ec) = root_map.get(pid.0)
            && !live_eclasses.contains(&eg.find(ec))
        {
            dead_params.push(name.clone());
            if proof_steps.len() < 24 {
                proof_steps.push(CompressionProofStep {
                    rule: "R4_NON_INTERFERENCE".to_string(),
                    detail: format!(
                        "parameter `{name}` has zero semantic interference with any boundary return or side effect"
                    ),
                });
            }
        }
    }

    let capped_minimal = minimal_cost.min(original_cost);
    let dead_computation_cost = original_cost.saturating_sub(capped_minimal);
    let slop_quotient = if original_cost == 0 {
        0.0
    } else {
        (dead_computation_cost as f64 / original_cost as f64).clamp(0.0, 1.0)
    };

    CompressionCertificate {
        root_function: format!("{}:{}::{}", root.file_path, root.start_line, root.qual_name),
        member_count: 1 + inlined_helper_costs.len(),
        original_cost,
        minimal_cost: capped_minimal,
        slop_quotient,
        dead_params,
        inlined_wrappers,
        deforested_fields,
        collapsed_branches,
        merged_clones,
        dead_computation_cost,
        proof_steps,
    }
}

fn function_raw_cost(func: &RvsdgFunction) -> usize {
    func.nodes
        .iter()
        .map(|n| match &n.op {
            RvsdgOp::EffectToken
            | RvsdgOp::Param { .. }
            | RvsdgOp::Const(_)
            | RvsdgOp::Unknown(_) => 0,
            RvsdgOp::Unary { .. }
            | RvsdgOp::Binary { .. }
            | RvsdgOp::ObjGet { .. }
            | RvsdgOp::IndexGet { .. }
            | RvsdgOp::Slice { .. } => 2,
            RvsdgOp::ObjPack { fields } => 2 + fields.len() * 2,
            RvsdgOp::Call { args, kwargs, .. } => 4 + args.len() + kwargs.len(),
            RvsdgOp::Effect { .. } => 3,
            RvsdgOp::Gamma { .. } => 4,
            RvsdgOp::Theta { .. } => 6,
        })
        .sum()
}

#[allow(clippy::too_many_arguments)]
fn lower_fn_into_egraph(
    func: &RvsdgFunction,
    param_subst: Option<&[EClassId]>,
    effect_subst: Option<EClassId>,
    helper_map: &HashMap<String, &RvsdgFunction>,
    eg: &mut EGraph,
    node_map: &mut Vec<EClassId>,
    effect_map: &mut Vec<EClassId>,
    observable_roots: &mut BTreeSet<EClassId>,
    inlined_helper_costs: &mut BTreeMap<String, usize>,
    inline_budget: &mut usize,
    inlined_wrappers: &mut Vec<String>,
    collapsed_branches: &mut usize,
    merged_clones: &mut usize,
    proof_steps: &mut Vec<CompressionProofStep>,
) {
    node_map.clear();
    node_map.resize(func.nodes.len(), EClassId(0));
    effect_map.clear();
    effect_map.resize(func.nodes.len(), EClassId(0));

    for node in &func.nodes {
        let mut eff_out: Option<EClassId> = None;
        let mut was_inlined_call = false;
        let ec = match &node.op {
            RvsdgOp::EffectToken => {
                if let Some(es) = effect_subst {
                    es
                } else {
                    eg.add(ENode::EffectToken).0
                }
            }
            RvsdgOp::Param {
                index, default_val, ..
            } => {
                if let Some(subst) = param_subst {
                    if let Some(&arg_ec) = subst.get(*index) {
                        arg_ec
                    } else if let Some(dv) = default_val {
                        eg.add(ENode::Const(dv.clone())).0
                    } else {
                        eg.add(ENode::Const(ConstVal::Null)).0
                    }
                } else {
                    eg.add(ENode::Param(*index)).0
                }
            }
            RvsdgOp::Const(c) => eg.add(ENode::Const(c.clone())).0,
            RvsdgOp::Unknown(s) => eg.add(ENode::Unknown(s.clone())).0,
            RvsdgOp::Unary { op, arg } => {
                let (id, existed) = eg.add(ENode::Unary(*op, node_map[arg.0]));
                if existed {
                    *merged_clones += 1;
                }
                id
            }
            RvsdgOp::Binary { op, lhs, rhs } => {
                let (id, existed) = eg.add(ENode::Binary(*op, node_map[lhs.0], node_map[rhs.0]));
                if existed {
                    *merged_clones += 1;
                }
                id
            }
            RvsdgOp::ObjPack { fields } => {
                let mapped = fields
                    .iter()
                    .map(|(k, v)| (k.clone(), node_map[v.0]))
                    .collect();
                let (id, existed) = eg.add(ENode::ObjPack(mapped));
                if existed {
                    *merged_clones += 1;
                }
                id
            }
            RvsdgOp::ObjGet {
                base,
                field,
                safe_default,
            } => {
                eg.add(ENode::ObjGet(
                    node_map[base.0],
                    field.clone(),
                    *safe_default,
                ))
                .0
            }
            RvsdgOp::IndexGet { base, index } => {
                eg.add(ENode::IndexGet(node_map[base.0], node_map[index.0]))
                    .0
            }
            RvsdgOp::Slice { base, start, end } => {
                eg.add(ENode::Slice(
                    node_map[base.0],
                    start.map(|x| node_map[x.0]),
                    end.map(|x| node_map[x.0]),
                ))
                .0
            }
            RvsdgOp::Call {
                callee,
                receiver,
                args,
                kwargs,
                effect_in,
            } => {
                // R1: Beta-reduce (inline) internal helper calls into the e-graph!
                // Require receiver/class qualification alignment so `foo()` never inlines an
                // unrelated `OtherClass.foo`, and `obj.m()` only inlines `SameClass.m` when `obj`
                // is `self`/`this`.
                let resolved_helper = if let Some(recv_id) = receiver {
                    let is_self_recv = super::aar::is_self_or_this_op(&func.node(*recv_id).op);
                    let caller_cls = func.qual_name.rsplit_once('.').map(|(cls, _)| cls);
                    if is_self_recv && let Some(cls) = caller_cls {
                        helper_map.get(&format!("{cls}.{callee}")).copied()
                    } else {
                        None
                    }
                } else {
                    helper_map
                        .get(callee.as_str())
                        .copied()
                        .filter(|h| !h.qual_name.contains('.'))
                };
                if *inline_budget > 0
                    && let Some(helper) = resolved_helper
                    && helper.qual_name != func.qual_name
                    && !helper.return_nodes.is_empty()
                    && helper.nodes.len() <= 200
                {
                    let has_self_param = helper.params.first().is_some_and(|&pid| {
                        matches!(
                            &helper.node(pid).op,
                            RvsdgOp::Param { name, .. }
                                if matches!(name.as_str(), "self" | "cls" | "&self" | "&mut self")
                        )
                    });
                    // Never inline a `self`-taking method without a receiver, variadic/rest helpers
                    // (`*args`, `**kwargs`, `...rest`), calls with extra positional or unknown
                    // keyword args, or omitted params with unmodeled default expressions.
                    let has_variadic_param = helper.has_variadic_params
                        || helper.params.iter().any(|&pid| {
                            matches!(
                                &helper.node(pid).op,
                                RvsdgOp::Param { name, .. }
                                    if name.starts_with('*') || name.starts_with("...")
                            )
                        });
                    let non_self_param_count = if has_self_param {
                        helper.params.len().saturating_sub(1)
                    } else {
                        helper.params.len()
                    };
                    let has_unknown_kwarg = kwargs.iter().any(|(k, _)| {
                        !helper.params.iter().any(|&pid| {
                            matches!(&helper.node(pid).op, RvsdgOp::Param { name, .. } if name == k)
                        })
                    });
                    let has_unmodeled_omitted_default =
                        helper.params.iter().enumerate().any(|(i, &hpid)| {
                            if i == 0 && has_self_param {
                                return false;
                            }
                            let pos_idx = if has_self_param { i - 1 } else { i };
                            if let RvsdgOp::Param {
                                name,
                                has_default,
                                default_val,
                                ..
                            } = &helper.node(hpid).op
                            {
                                let provided = kwargs.iter().any(|(k, _)| k == name)
                                    || args.get(pos_idx).is_some();
                                !provided
                                    && *has_default
                                    && matches!(default_val, None | Some(ConstVal::Unknown))
                            } else {
                                false
                            }
                        });
                    if (has_self_param && receiver.is_none())
                        || has_variadic_param
                        || args.len() > non_self_param_count
                        || has_unknown_kwarg
                        || has_unmodeled_omitted_default
                    {
                        eg.add(ENode::Call {
                            callee: callee.clone(),
                            receiver: receiver.map(|r| node_map[r.0]),
                            args: args.iter().map(|a| node_map[a.0]).collect(),
                            kwargs: kwargs
                                .iter()
                                .map(|(k, v)| (k.clone(), node_map[v.0]))
                                .collect(),
                            effect_in: effect_map[effect_in.0],
                        })
                        .0
                    } else {
                        *inline_budget -= 1;
                        let bind_receiver_as_self = receiver.is_some() && has_self_param;
                        let mut subst_args = Vec::with_capacity(helper.params.len());
                        for (i, &hpid) in helper.params.iter().enumerate() {
                            if i == 0 && bind_receiver_as_self {
                                subst_args.push(node_map[receiver.unwrap().0]);
                                continue;
                            }
                            let pos_idx = if bind_receiver_as_self { i - 1 } else { i };
                            let RvsdgOp::Param {
                                name, default_val, ..
                            } = &helper.node(hpid).op
                            else {
                                subst_args.push(eg.add(ENode::Const(ConstVal::Null)).0);
                                continue;
                            };
                            if let Some((_, kv)) = kwargs.iter().find(|(k, _)| k == name) {
                                subst_args.push(node_map[kv.0]);
                            } else if let Some(&a) = args.get(pos_idx) {
                                subst_args.push(node_map[a.0]);
                            } else if let Some(dv) = default_val {
                                subst_args.push(eg.add(ENode::Const(dv.clone())).0);
                            } else {
                                subst_args.push(eg.add(ENode::Const(ConstVal::Null)).0);
                            }
                        }
                        was_inlined_call = true;
                        inlined_helper_costs
                            .entry(format!("{}::{}", helper.file_path, helper.qual_name))
                            .or_insert_with(|| function_raw_cost(helper));
                        let mut helper_map_ids = Vec::new();
                        let mut helper_eff_ids = Vec::new();
                        lower_fn_into_egraph(
                            helper,
                            Some(&subst_args),
                            Some(effect_map[effect_in.0]),
                            helper_map,
                            eg,
                            &mut helper_map_ids,
                            &mut helper_eff_ids,
                            observable_roots,
                            inlined_helper_costs,
                            inline_budget,
                            inlined_wrappers,
                            collapsed_branches,
                            merged_clones,
                            proof_steps,
                        );
                        for &(thr, ref tpcs, _) in &helper.throw_nodes {
                            if let Some(&tec) = helper_map_ids.get(thr.0) {
                                observable_roots.insert(eg.find(tec));
                            }
                            for pc in tpcs {
                                if let Some(&pec) = helper_map_ids.get(pc.cond.0) {
                                    observable_roots.insert(eg.find(pec));
                                }
                            }
                        }
                        eff_out = Some(helper_eff_ids[helper.final_effect.0]);
                        if !inlined_wrappers.contains(callee) {
                            inlined_wrappers.push(callee.clone());
                            if proof_steps.len() < 24 {
                                proof_steps.push(CompressionProofStep {
                                    rule: "R1_INLINE_INTERNAL".to_string(),
                                    detail: format!(
                                        "beta-reduced internal helper `{}` ({} nodes) into caller",
                                        helper.qual_name,
                                        helper.nodes.len()
                                    ),
                                });
                            }
                        }
                        // Combine helper returns right-to-left so earlier guarded returns
                        // (`if cond: return A; return B`) wrap the later fallthrough instead of
                        // being overwritten when the fallthrough has empty `path_conds`.
                        let h_eff = helper_eff_ids[helper.final_effect.0];
                        let last = &helper.return_nodes[helper.return_nodes.len() - 1];
                        let mut ret_ec = helper_map_ids[last.0.0];
                        for &(rnode, ref rpcs, _) in helper.return_nodes.iter().rev().skip(1) {
                            let r_ec = helper_map_ids[rnode.0];
                            if rpcs.is_empty() {
                                // Two unguarded returns: preserve both as observable roots and
                                // merge behind an opaque branch so neither is silently dropped.
                                observable_roots.insert(eg.find(r_ec));
                                let opaque =
                                    eg.add(ENode::Unknown(format!("ret_merge_{}", rnode.0))).0;
                                ret_ec = eg
                                    .add(ENode::Gamma {
                                        cond: opaque,
                                        then_val: r_ec,
                                        else_val: ret_ec,
                                        then_effect: h_eff,
                                        else_effect: h_eff,
                                    })
                                    .0;
                            } else {
                                // Fold all guards in `rpcs`: early return fires iff EVERY pc holds.
                                let mut guarded = r_ec;
                                for pc in rpcs.iter().rev() {
                                    let cond_ec = helper_map_ids[pc.cond.0];
                                    let (t_ec, e_ec) = if pc.negated {
                                        (ret_ec, guarded)
                                    } else {
                                        (guarded, ret_ec)
                                    };
                                    guarded = eg
                                        .add(ENode::Gamma {
                                            cond: cond_ec,
                                            then_val: t_ec,
                                            else_val: e_ec,
                                            then_effect: h_eff,
                                            else_effect: h_eff,
                                        })
                                        .0;
                                }
                                ret_ec = guarded;
                            }
                        }
                        ret_ec
                    }
                } else {
                    eg.add(ENode::Call {
                        callee: callee.clone(),
                        receiver: receiver.map(|r| node_map[r.0]),
                        args: args.iter().map(|a| node_map[a.0]).collect(),
                        kwargs: kwargs
                            .iter()
                            .map(|(k, v)| (k.clone(), node_map[v.0]))
                            .collect(),
                        effect_in: effect_map[effect_in.0],
                    })
                    .0
                }
            }
            RvsdgOp::Effect {
                kind,
                args,
                effect_in,
            } => {
                eg.add(ENode::Effect {
                    kind: kind.clone(),
                    args: args.iter().map(|a| node_map[a.0]).collect(),
                    effect_in: effect_map[effect_in.0],
                })
                .0
            }
            RvsdgOp::Gamma {
                cond,
                then_val,
                else_val,
                then_effect,
                else_effect,
            } => {
                // R3: Path-sensitive check against dominating `node.path_conds`!
                if let Some(pc) = find_dominating_cond(&node.path_conds, *cond, eg, node_map) {
                    *collapsed_branches += 1;
                    if proof_steps.len() < 24 {
                        proof_steps.push(CompressionProofStep {
                            rule: "R3_DOMINATING_PATH_COND".to_string(),
                            detail: format!(
                                "eliminated dead branch at line {} implied by dominating guard",
                                node.line
                            ),
                        });
                    }
                    if pc.negated {
                        eff_out = Some(effect_map[else_effect.0]);
                        node_map[else_val.0]
                    } else {
                        eff_out = Some(effect_map[then_effect.0]);
                        node_map[then_val.0]
                    }
                } else {
                    let (id, existed) = eg.add(ENode::Gamma {
                        cond: node_map[cond.0],
                        then_val: node_map[then_val.0],
                        else_val: node_map[else_val.0],
                        then_effect: effect_map[then_effect.0],
                        else_effect: effect_map[else_effect.0],
                    });
                    if existed {
                        *merged_clones += 1;
                    }
                    id
                }
            }
            RvsdgOp::Theta {
                cond,
                init_val,
                body_val,
                effect_in,
                effect_out,
            } => {
                eg.add(ENode::Theta {
                    cond: node_map[cond.0],
                    init_val: node_map[init_val.0],
                    body_val: node_map[body_val.0],
                    effect_in: effect_map[effect_in.0],
                    effect_out: effect_map[effect_out.0],
                })
                .0
            }
        };
        node_map[node.id.0] = ec;
        effect_map[node.id.0] = eff_out.unwrap_or(ec);
        let is_observable_side_effect = match &node.op {
            RvsdgOp::Effect { .. } | RvsdgOp::Theta { .. } => true,
            RvsdgOp::Call { callee, .. } => !was_inlined_call && !is_known_pure_call(callee),
            _ => false,
        };
        if is_observable_side_effect {
            observable_roots.insert(eg.find(ec));
            for pc in &node.path_conds {
                if let Some(&pec) = node_map.get(pc.cond.0) {
                    observable_roots.insert(eg.find(pec));
                }
            }
        }
    }
}

fn is_known_pure_call(name: &str) -> bool {
    matches!(
        name,
        "len"
            | "str"
            | "int"
            | "float"
            | "bool"
            | "list"
            | "tuple"
            | "dict"
            | "set"
            | "frozenset"
            | "min"
            | "max"
            | "abs"
            | "sorted"
            | "enumerate"
            | "zip"
            | "range"
            | "isinstance"
            | "issubclass"
            | "hasattr"
            | "getattr"
            | "strip"
            | "lstrip"
            | "rstrip"
            | "lower"
            | "upper"
            | "split"
            | "join"
            | "replace"
            | "startswith"
            | "endswith"
            | "find"
            | "rfind"
            | "encode"
            | "decode"
            | "copy"
            | "keys"
            | "values"
            | "items"
            | "trim"
            | "toLowerCase"
            | "toUpperCase"
            | "includes"
            | "indexOf"
            | "lastIndexOf"
            | "slice"
            | "substring"
            | "concat"
            | "map"
            | "filter"
            | "reduce"
            | "some"
            | "every"
            | "isArray"
            | "stringify"
            | "parse"
    )
}

fn find_dominating_cond(
    pcs: &[PathCond],
    cond: NodeId,
    eg: &EGraph,
    node_map: &[EClassId],
) -> Option<PathCond> {
    let target = eg.find_ro(node_map[cond.0]);
    pcs.iter()
        .copied()
        .find(|pc| eg.find_ro(node_map[pc.cond.0]) == target)
}

fn fold_const_binop(language: &str, op: BinOp, l: &ConstVal, r: &ConstVal) -> Option<ConstVal> {
    let is_js = matches!(language, "javascript" | "typescript");
    match (op, l, r) {
        (BinOp::Add, ConstVal::Int(a), ConstVal::Int(b)) => a.checked_add(*b).map(ConstVal::Int),
        (BinOp::Sub, ConstVal::Int(a), ConstVal::Int(b)) => a.checked_sub(*b).map(ConstVal::Int),
        (BinOp::Mul, ConstVal::Int(a), ConstVal::Int(b)) => a.checked_mul(*b).map(ConstVal::Int),
        (BinOp::BitAnd, ConstVal::Int(a), ConstVal::Int(b)) => Some(ConstVal::Int(if is_js {
            ((*a as i32) & (*b as i32)) as i64
        } else {
            a & b
        })),
        (BinOp::BitOr, ConstVal::Int(a), ConstVal::Int(b)) => Some(ConstVal::Int(if is_js {
            ((*a as i32) | (*b as i32)) as i64
        } else {
            a | b
        })),
        (BinOp::BitXor, ConstVal::Int(a), ConstVal::Int(b)) => Some(ConstVal::Int(if is_js {
            ((*a as i32) ^ (*b as i32)) as i64
        } else {
            a ^ b
        })),
        (BinOp::Shl, ConstVal::Int(a), ConstVal::Int(b)) => {
            if is_js {
                Some(ConstVal::Int(
                    ((*a as i32).wrapping_shl((*b as u32) & 31)) as i64,
                ))
            } else if *a == 0 && *b >= 0 {
                Some(ConstVal::Int(0))
            } else if (0..63).contains(b) {
                let wide = (*a as i128) << (*b as u32);
                i64::try_from(wide).ok().map(ConstVal::Int)
            } else {
                None
            }
        }
        (BinOp::Shr, ConstVal::Int(a), ConstVal::Int(b)) => {
            if is_js {
                Some(ConstVal::Int(
                    ((*a as i32).wrapping_shr((*b as u32) & 31)) as i64,
                ))
            } else if (0..64).contains(b) {
                a.checked_shr(*b as u32).map(ConstVal::Int)
            } else {
                None
            }
        }
        (BinOp::UShr, ConstVal::Int(a), ConstVal::Int(b)) if is_js => Some(ConstVal::Int(
            ((*a as u32).wrapping_shr((*b as u32) & 31)) as i64,
        )),
        (BinOp::Pow, ConstVal::Int(a), ConstVal::Int(b)) if (0..=62).contains(b) => {
            a.checked_pow(*b as u32).map(ConstVal::Int)
        }
        (BinOp::Eq, ConstVal::Int(a), ConstVal::Int(b)) => Some(ConstVal::Bool(a == b)),
        (BinOp::Ne, ConstVal::Int(a), ConstVal::Int(b)) => Some(ConstVal::Bool(a != b)),
        (BinOp::Lt, ConstVal::Int(a), ConstVal::Int(b)) => Some(ConstVal::Bool(a < b)),
        (BinOp::Le, ConstVal::Int(a), ConstVal::Int(b)) => Some(ConstVal::Bool(a <= b)),
        (BinOp::Gt, ConstVal::Int(a), ConstVal::Int(b)) => Some(ConstVal::Bool(a > b)),
        (BinOp::Ge, ConstVal::Int(a), ConstVal::Int(b)) => Some(ConstVal::Bool(a >= b)),
        (BinOp::Eq, ConstVal::Str(a), ConstVal::Str(b)) => Some(ConstVal::Bool(a == b)),
        (BinOp::Ne, ConstVal::Str(a), ConstVal::Str(b)) => Some(ConstVal::Bool(a != b)),
        (BinOp::Eq, ConstVal::Bool(a), ConstVal::Bool(b)) => Some(ConstVal::Bool(a == b)),
        (BinOp::And, ConstVal::Bool(a), ConstVal::Bool(b)) => Some(ConstVal::Bool(*a && *b)),
        (BinOp::Or, ConstVal::Bool(a), ConstVal::Bool(b)) => Some(ConstVal::Bool(*a || *b)),
        _ => None,
    }
}

/// Bottom-up minimal-cost DP extraction over the effectful e-graph (counts each shared e-class
/// once as a DAG so merged semantic clones strictly reduce cost!).
///
/// Sorting class IDs ascending ensures arbitrarily deep imperative effect chains (depth 5,000+)
/// converge in 1-2 passes instead of truncating past a small fixed depth cap!
fn extract_minimal_dag_cost(eg: &EGraph, roots: &[EClassId]) -> (usize, HashSet<EClassId>) {
    let mut best_cost: BTreeMap<EClassId, usize> = BTreeMap::new();
    let mut best_node: BTreeMap<EClassId, ENode> = BTreeMap::new();
    let mut sorted_cids: Vec<usize> = eg.classes.keys().copied().collect();
    sorted_cids.sort_unstable();

    for _ in 0..64 {
        let mut changed = false;
        for &cid in &sorted_cids {
            let Some(cls) = eg.classes.get(&cid) else {
                continue;
            };
            let root_id = eg.find_ro(EClassId(cid));
            for node in &cls.nodes {
                let children = node.children();
                if children
                    .iter()
                    .all(|ch| best_cost.contains_key(&eg.find_ro(*ch)))
                {
                    let total = children.iter().fold(node.weight(), |acc, ch| {
                        acc.saturating_add(best_cost[&eg.find_ro(*ch)])
                    });
                    if best_cost.get(&root_id).is_none_or(|&prev| total < prev) {
                        best_cost.insert(root_id, total);
                        best_node.insert(root_id, node.clone());
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    // Fallback for any rare cyclic e-class so we never silently drop its weight to 0.
    for &cid in &sorted_cids {
        let root_id = eg.find_ro(EClassId(cid));
        if !best_node.contains_key(&root_id)
            && let Some(cls) = eg.classes.get(&cid)
            && let Some(min_node) = cls.nodes.iter().min_by_key(|n| n.weight())
        {
            best_node.insert(root_id, min_node.clone());
        }
    }

    // Walk reachable DAG from observable boundary roots so every shared e-class is counted once.
    let mut visited = HashSet::<EClassId>::new();
    let mut stack: Vec<EClassId> = roots.iter().map(|&r| eg.find_ro(r)).collect();
    let mut dag_cost = 0usize;
    while let Some(cid) = stack.pop() {
        let root_id = eg.find_ro(cid);
        if !visited.insert(root_id) {
            continue;
        }
        if let Some(node) = best_node.get(&root_id) {
            dag_cost = dag_cost.saturating_add(node.weight());
            for ch in node.children() {
                stack.push(eg.find_ro(ch));
            }
        }
    }
    (dag_cost, visited)
}
