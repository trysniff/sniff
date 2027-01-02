//! Pure-Rust formal program resolution engine over Mini-RVSDG.
//!
//! Unifies three formal foundations with zero external compiler/runtime overhead:
//! 1. **Mini-RVSDG + Demand-Driven Compositional Summaries** (`lower_python`, `lower_ts`, `summaries`)
//! 2. **Constructive Semantic Compression (CSC)** via effectful e-graph equality saturation (`csc`)
//! 3. **Abductive Assumption Resolution (AAR)** via thin slicing, relational/nullability/interval
//!    constraint solving, and Dillig minimal abduction (`aar`)

#![allow(dead_code)]

pub(crate) mod aar;
pub(crate) mod bloat;
pub(crate) mod csc;
pub(crate) mod lower_python;
pub(crate) mod lower_rust;
pub(crate) mod lower_ts;
pub(crate) mod oracle;
pub(crate) mod pipeline;
pub(crate) mod report;
pub(crate) mod semantic;
pub(crate) mod slop;
pub(crate) mod summaries;

#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub(crate) struct NodeId(pub(crate) usize);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) enum ConstVal {
    Null,
    Undefined,
    Bool(bool),
    Int(i64),
    Str(String),
    EmptyList,
    EmptyObj,
    Unknown,
}

impl ConstVal {
    pub(crate) fn is_nullish(&self) -> bool {
        matches!(self, Self::Null | Self::Undefined)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) enum UnOp {
    Not,
    Neg,
    Len,
    IsNull,
    IsNotNull,
    IsStrictNull,
    IsNotStrictNull,
    IsUndefined,
    IsNotUndefined,
    Truthy,
    TypeOf,
    UnaryPlus,
    BitNot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
    UShr,
    Pow,
    Other,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    NullCoalesce,
    In,
    NotIn,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) enum EffectKind {
    ExternalCall(String),
    MutateObj,
    Throw,
    IoOrGlobal,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) enum SinkKind {
    /// Dereference or attribute/method access requiring a non-null receiver (`x.foo`).
    DerefNonNull,
    /// Slice/index endpoint requiring a non-negative index (catches `-1` from `find`/`indexOf`).
    IndexNonNeg,
    /// Division or modulo requiring a non-zero divisor (`a / b`).
    DivNonZero,
    /// Dictionary/map indexing without a default (`d[k]`).
    DictKeyPresent { map_name: String },
    /// Indexing into a sequence requiring non-empty length (`xs[0]`).
    SeqNonEmpty,
    /// Broad `except Exception` / `catch` that silently swallows failures from an effectful `try` body.
    SilentExceptionSwallow { try_line: usize, catch_kind: String },
    /// Unmanaged lock/connection/file acquisition with an early-exit or exception path lacking `finally` cleanup.
    ResourceLeak {
        acquire_callee: String,
        acquire_line: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) struct PathCond {
    pub(crate) cond: NodeId,
    pub(crate) negated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) enum RvsdgOp {
    EffectToken,
    Param {
        index: usize,
        name: String,
        has_default: bool,
        default_val: Option<ConstVal>,
        type_nullable: bool,
        #[serde(default)]
        type_can_be_null: bool,
        #[serde(default)]
        type_can_be_undefined: bool,
        #[serde(default)]
        is_kwonly: bool,
    },
    Const(ConstVal),
    Unknown(String),
    Unary {
        op: UnOp,
        arg: NodeId,
    },
    Binary {
        op: BinOp,
        lhs: NodeId,
        rhs: NodeId,
    },
    ObjPack {
        fields: Vec<(String, NodeId)>,
    },
    ObjGet {
        base: NodeId,
        field: String,
        safe_default: bool,
    },
    IndexGet {
        base: NodeId,
        index: NodeId,
    },
    Slice {
        base: NodeId,
        start: Option<NodeId>,
        end: Option<NodeId>,
    },
    Call {
        callee: String,
        receiver: Option<NodeId>,
        args: Vec<NodeId>,
        kwargs: Vec<(String, NodeId)>,
        effect_in: NodeId,
    },
    Effect {
        kind: EffectKind,
        args: Vec<NodeId>,
        effect_in: NodeId,
    },
    Gamma {
        cond: NodeId,
        then_val: NodeId,
        else_val: NodeId,
        then_effect: NodeId,
        else_effect: NodeId,
    },
    Theta {
        cond: NodeId,
        init_val: NodeId,
        body_val: NodeId,
        effect_in: NodeId,
        effect_out: NodeId,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SafetyCheck {
    pub(crate) sink: SinkKind,
    pub(crate) target: NodeId,
    pub(crate) target_name: Option<String>,
    pub(crate) line: usize,
    pub(crate) path_conds: Vec<PathCond>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RvsdgNode {
    pub(crate) id: NodeId,
    pub(crate) op: RvsdgOp,
    pub(crate) line: usize,
    pub(crate) path_conds: Vec<PathCond>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RvsdgFunction {
    pub(crate) file_path: String,
    pub(crate) language: String,
    pub(crate) name: String,
    pub(crate) qual_name: String,
    pub(crate) start_line: usize,
    pub(crate) end_line: usize,
    pub(crate) is_exported: bool,
    pub(crate) is_async: bool,
    #[serde(default)]
    pub(crate) has_variadic_params: bool,
    pub(crate) params: Vec<NodeId>,
    pub(crate) entry_effect: NodeId,
    pub(crate) nodes: Vec<RvsdgNode>,
    pub(crate) awaited_nodes: Vec<NodeId>,
    pub(crate) return_nodes: Vec<(NodeId, Vec<PathCond>, usize)>,
    pub(crate) throw_nodes: Vec<(NodeId, Vec<PathCond>, usize)>,
    pub(crate) safety_checks: Vec<SafetyCheck>,
    pub(crate) final_effect: NodeId,
    /// For class constructors (`__init__` / `constructor`), maps `self.field` -> guaranteed non-null.
    pub(crate) guaranteed_nonnull_fields: Vec<String>,
    /// Fields assigned a nullable value on `self`/`this` in this method (used to subtract fields
    /// invalidated after construction, e.g. `close(self): self.conn = None`).
    pub(crate) nulled_self_fields: Vec<String>,
    /// Extra branch-local exit guards active at the end of a `Gamma`'s `(then, else)` branches
    /// (e.g. `if (x) { const f = find(); if (f === null) throw; y = f; }`).
    pub(crate) gamma_branch_pcs: HashMap<NodeId, (Vec<PathCond>, Vec<PathCond>)>,
    /// `Gamma` nodes produced at loop exits by `merge_loop_exit_env` (joining a pre-loop value
    /// with a loop-body assignment).
    pub(crate) loop_exit_gammas: HashSet<NodeId>,
}

impl RvsdgFunction {
    pub(crate) fn new_empty(
        file_path: String,
        language: String,
        name: String,
        qual_name: String,
        start_line: usize,
        end_line: usize,
        is_exported: bool,
    ) -> Self {
        let entry_effect = NodeId(0);
        let entry_node = RvsdgNode {
            id: entry_effect,
            op: RvsdgOp::EffectToken,
            line: start_line,
            path_conds: Vec::new(),
        };
        Self {
            file_path,
            language,
            name,
            qual_name,
            start_line,
            end_line,
            is_exported,
            is_async: false,
            has_variadic_params: false,
            params: Vec::new(),
            entry_effect,
            nodes: vec![entry_node],
            awaited_nodes: Vec::new(),
            return_nodes: Vec::new(),
            throw_nodes: Vec::new(),
            safety_checks: Vec::new(),
            final_effect: entry_effect,
            guaranteed_nonnull_fields: Vec::new(),
            nulled_self_fields: Vec::new(),
            gamma_branch_pcs: HashMap::new(),
            loop_exit_gammas: HashSet::new(),
        }
    }

    pub(crate) fn push_node(
        &mut self,
        op: RvsdgOp,
        line: usize,
        path_conds: &[PathCond],
    ) -> NodeId {
        let id = NodeId(self.nodes.len());
        self.nodes.push(RvsdgNode {
            id,
            op,
            line,
            path_conds: path_conds.to_vec(),
        });
        id
    }

    pub(crate) fn node(&self, id: NodeId) -> &RvsdgNode {
        &self.nodes[id.0]
    }

    /// Positive allowlist check: returns true ONLY when `nid` is syntactically guaranteed to
    /// evaluate to a non-null value (non-null constant, freshly allocated `ObjPack`, unary op,
    /// arithmetic/comparison binary op, or `Or`/`NullCoalesce`/`And` whose controlling operand(s)
    /// are themselves provably non-null). Rejects unannotated `Param`, `Call`, `Gamma`, `ObjGet`,
    /// `IndexGet`, `Unknown`, and `Const(Null | Unknown)`.
    pub(crate) fn is_provably_nonnull_node(&self, nid: NodeId, depth: usize) -> bool {
        if depth >= 6 || nid.0 >= self.nodes.len() {
            return false;
        }
        match &self.nodes[nid.0].op {
            RvsdgOp::Const(c) => {
                !matches!(c, ConstVal::Null | ConstVal::Undefined | ConstVal::Unknown)
            }
            RvsdgOp::ObjPack { .. } | RvsdgOp::Unary { .. } => true,
            RvsdgOp::Binary {
                op: BinOp::Or | BinOp::NullCoalesce,
                rhs,
                ..
            } => self.is_provably_nonnull_node(*rhs, depth + 1),
            RvsdgOp::Binary {
                op: BinOp::And,
                lhs,
                rhs,
            } => {
                self.is_provably_nonnull_node(*lhs, depth + 1)
                    && self.is_provably_nonnull_node(*rhs, depth + 1)
            }
            RvsdgOp::Binary { .. } => true,
            _ => false,
        }
    }

    pub(crate) fn loc(&self) -> usize {
        self.end_line.saturating_sub(self.start_line) + 1
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ImportBinding {
    pub(crate) local_name: String,
    pub(crate) module_spec: String,
    pub(crate) imported_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ValueSetFact {
    /// Sorted unique string literals (3..=25 entries).
    pub(crate) values: Vec<String>,
    pub(crate) owner: String,
    pub(crate) line: usize,
    pub(crate) end_line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RegexLiteralFact {
    pub(crate) pattern: String,
    pub(crate) owner: String,
    pub(crate) line: usize,
    pub(crate) end_line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TypeSchemaFact {
    pub(crate) name: String,
    pub(crate) exported: bool,
    /// Sorted unique field names (4+ fields).
    pub(crate) fields: Vec<String>,
    pub(crate) line: usize,
    pub(crate) end_line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FileIr {
    pub(crate) file_path: String,
    pub(crate) language: String,
    pub(crate) imports: Vec<ImportBinding>,
    pub(crate) exports: Vec<String>,
    pub(crate) functions: Vec<RvsdgFunction>,
    pub(crate) const_map_keys: HashMap<String, Vec<String>>,
    /// Class name -> field names guaranteed non-null by its constructor (`__init__`/`constructor`).
    pub(crate) class_nonnull_fields: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub(crate) value_sets: Vec<ValueSetFact>,
    #[serde(default)]
    pub(crate) regex_literals: Vec<RegexLiteralFact>,
    #[serde(default)]
    pub(crate) type_schemas: Vec<TypeSchemaFact>,
}

/// Lower a single Python or JS/TS source file into Mini-RVSDG purely in Rust.
pub(crate) fn lower_source_file(file_path: &str, source: &str) -> Option<FileIr> {
    let ext = Path::new(file_path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())?;
    match ext.as_str() {
        "py" | "pyi" => lower_python::lower_python_file(file_path, source),
        "rs" => lower_rust::lower_rust_file(file_path, source),
        "ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs" => {
            lower_ts::lower_ts_file(file_path, source)
        }
        _ => None,
    }
}

pub(crate) fn line_starts(source: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, b) in source.bytes().enumerate() {
        if b == b'\n' {
            starts.push(idx + 1);
        }
    }
    starts
}

pub(crate) fn offset_to_line(starts: &[usize], offset: usize) -> usize {
    starts.partition_point(|&s| s <= offset).max(1)
}

/// Merge variable bindings modified across a loop body with pre-loop bindings using `Gamma` nodes.
#[allow(clippy::too_many_arguments)]
pub(crate) fn merge_loop_exit_env(
    func: &mut RvsdgFunction,
    path_conds: &[PathCond],
    before: &HashMap<String, NodeId>,
    after: &mut HashMap<String, NodeId>,
    cond: NodeId,
    eff_in: NodeId,
    eff_out: NodeId,
    line: usize,
) {
    let keys: Vec<String> = before
        .keys()
        .chain(after.keys())
        .cloned()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    for k in keys {
        if let (Some(&b), Some(&a)) = (before.get(&k), after.get(&k))
            && b != a
        {
            let g = func.push_node(
                RvsdgOp::Gamma {
                    cond,
                    then_val: a,
                    else_val: b,
                    then_effect: eff_out,
                    else_effect: eff_in,
                },
                line,
                path_conds,
            );
            func.loop_exit_gammas.insert(g);
            after.insert(k, g);
        }
    }
}
