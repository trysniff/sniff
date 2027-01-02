//! Phase 3: Abductive Assumption Resolution (AAR).
//!
//! Combines:
//! - Cousot et al. (VMCAI 2013) Necessary Preconditions (A1)
//! - Engler et al. (SOSP 2001) Must-Belief Contradictions (A2) & May-Belief Outliers (A3)
//! - Under-approximate Adversarial "What-If" Outcome Propagation (A4)
//! - Zilberstein et al. (OOPSLA 2023) Outcome Logic Trichotomy (`ProvenImpossible` / `ProvenViolated` / `AbductivelyOpen`)
//! - Dillig et al. (PLDI 2012) Minimal Abductive Premises (`OPEN(psi)`) for inverted cheap-LLM adjudication

use super::summaries::{LocalConeIndex, OutcomeFact};
use super::{BinOp, ConstVal, FileIr, NodeId, PathCond, RvsdgFunction, RvsdgOp, SinkKind, UnOp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::enum_variant_names)]
pub(crate) enum NullState {
    MustBeNull,
    /// Positively proven non-null (non-null constant, freshly allocated `ObjPack`, arithmetic/bool
    /// result, or explicitly narrowed by a dominating non-null guard). Only `MustBeNonNull` may
    /// refute `if x is None:` as `UNSAT`.
    MustBeNonNull,
    /// Optimistically assumed non-null (unannotated parameters, unknown vars, unmodeled calls,
    /// non-safe field reads). Suppresses speculative null-deref findings on unannotated code,
    /// but NEVER marks `if x is None:` branches `UNSAT`.
    UnprovenNonNull,
    MayBeNull,
}

impl NullState {
    fn is_nonnull_optimistic(self) -> bool {
        matches!(self, Self::MustBeNonNull | Self::UnprovenNonNull)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct IntInterval {
    pub(crate) lo: Option<i64>,
    pub(crate) hi: Option<i64>,
}

impl IntInterval {
    fn top() -> Self {
        Self { lo: None, hi: None }
    }

    fn exact(v: i64) -> Self {
        Self {
            lo: Some(v),
            hi: Some(v),
        }
    }

    fn contains(&self, v: i64) -> bool {
        self.lo.is_none_or(|l| v >= l) && self.hi.is_none_or(|h| v <= h)
    }

    fn is_non_negative(&self) -> bool {
        self.lo.is_some_and(|l| l >= 0)
    }

    fn is_empty(&self) -> bool {
        matches!((self.lo, self.hi), (Some(l), Some(h)) if l > h)
    }

    fn join(self, other: Self) -> Self {
        let lo = match (self.lo, other.lo) {
            (Some(a), Some(b)) => Some(a.min(b)),
            _ => None,
        };
        let hi = match (self.hi, other.hi) {
            (Some(a), Some(b)) => Some(a.max(b)),
            _ => None,
        };
        Self { lo, hi }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ValueFact {
    nullability: NullState,
    /// True iff `!== null` (or `!= null` / `MustBeNonNull`) is established.
    not_null: bool,
    /// True iff `!== undefined` (or `!= null` / `MustBeNonNull`) is established.
    not_undefined: bool,
    /// Optimistically excludes `null` (true for `MustBeNonNull`, `UnprovenNonNull`, `ConstVal::Undefined`,
    /// `T | undefined`, or after `x !== null`). Used ONLY to recover `UnprovenNonNull` after a single
    /// strict guard — never used to refute `x === null` as `UNSAT`.
    opt_not_null: bool,
    /// Optimistically excludes `undefined` (true for `MustBeNonNull`, `UnprovenNonNull`, `ConstVal::Null`,
    /// `T | null`, or after `x !== undefined`). Used ONLY to recover `UnprovenNonNull` after a single
    /// strict guard — never used to refute `x === undefined` as `UNSAT`.
    opt_not_undefined: bool,
    /// True iff this value is provably an integer (enables strict `> k => >= k+1` narrowing).
    is_int: bool,
    interval: IntInterval,
    nonzero: bool,
    non_empty: bool,
    /// True iff this value is concretely known to be an empty collection literal (`[]`, `{}`).
    /// Kept separate from `interval` so empty dicts/lists are never conflated with integer `0`.
    is_empty_collection: bool,
    str_tags: Option<BTreeSet<String>>,
    /// Maps dict/map name -> proven present via `k in map`.
    proven_in_maps: BTreeSet<String>,
    /// True iff this value's uncertainty originates from an unmodeled external boundary
    /// (exported parameter or external library call), vs. a concrete internal path!
    from_unmodeled_boundary: bool,
    boundary_origin: Option<String>,
    /// Concrete internal witness source (e.g. `.find()` returning `-1` or callee returning `None`).
    concrete_witness_origin: Option<String>,
}

impl ValueFact {
    fn unknown(origin: Option<String>, unmodeled: bool) -> Self {
        Self {
            nullability: NullState::MayBeNull,
            not_null: false,
            not_undefined: false,
            opt_not_null: false,
            opt_not_undefined: false,
            is_int: false,
            interval: IntInterval::top(),
            nonzero: false,
            non_empty: false,
            is_empty_collection: false,
            str_tags: None,
            proven_in_maps: BTreeSet::new(),
            from_unmodeled_boundary: unmodeled,
            boundary_origin: origin,
            concrete_witness_origin: None,
        }
    }

    fn unproven_nonnull(origin: Option<String>, unmodeled: bool) -> Self {
        let mut f = Self::unknown(origin, unmodeled);
        f.nullability = NullState::UnprovenNonNull;
        f.opt_not_null = true;
        f.opt_not_undefined = true;
        f
    }

    fn mark_nonnull(&mut self) {
        self.nullability = NullState::MustBeNonNull;
        self.not_null = true;
        self.not_undefined = true;
        self.opt_not_null = true;
        self.opt_not_undefined = true;
    }

    fn from_const(c: &ConstVal) -> Self {
        match c {
            ConstVal::Null => Self {
                nullability: NullState::MustBeNull,
                not_null: false,
                not_undefined: true,
                opt_not_null: false,
                opt_not_undefined: true,
                is_int: false,
                interval: IntInterval::top(),
                nonzero: false,
                non_empty: false,
                is_empty_collection: false,
                str_tags: None,
                proven_in_maps: BTreeSet::new(),
                from_unmodeled_boundary: false,
                boundary_origin: None,
                concrete_witness_origin: Some("literal None/null".to_string()),
            },
            ConstVal::Undefined => Self {
                nullability: NullState::MustBeNull,
                not_null: true,
                not_undefined: false,
                opt_not_null: true,
                opt_not_undefined: false,
                is_int: false,
                interval: IntInterval::top(),
                nonzero: false,
                non_empty: false,
                is_empty_collection: false,
                str_tags: None,
                proven_in_maps: BTreeSet::new(),
                from_unmodeled_boundary: false,
                boundary_origin: None,
                concrete_witness_origin: Some("literal undefined".to_string()),
            },
            ConstVal::Bool(b) => Self {
                nullability: NullState::MustBeNonNull,
                not_null: true,
                not_undefined: true,
                opt_not_null: true,
                opt_not_undefined: true,
                is_int: true,
                interval: IntInterval::exact(i64::from(*b)),
                nonzero: *b,
                non_empty: true,
                is_empty_collection: false,
                str_tags: None,
                proven_in_maps: BTreeSet::new(),
                from_unmodeled_boundary: false,
                boundary_origin: None,
                concrete_witness_origin: None,
            },
            ConstVal::Int(n) => Self {
                nullability: NullState::MustBeNonNull,
                not_null: true,
                not_undefined: true,
                opt_not_null: true,
                opt_not_undefined: true,
                is_int: true,
                interval: IntInterval::exact(*n),
                nonzero: *n != 0,
                non_empty: true,
                is_empty_collection: false,
                str_tags: None,
                proven_in_maps: BTreeSet::new(),
                from_unmodeled_boundary: false,
                boundary_origin: None,
                // Literal `-1` in `s[:-1]` / `s.slice(0, -1)` is intentional negative slicing,
                // never a `-1` search-sentinel witness; keep literal `0` only for division checks.
                concrete_witness_origin: (*n == 0).then(|| "literal 0".to_string()),
            },
            ConstVal::Str(s) => {
                let mut tags = BTreeSet::new();
                tags.insert(s.clone());
                Self {
                    nullability: NullState::MustBeNonNull,
                    not_null: true,
                    not_undefined: true,
                    opt_not_null: true,
                    opt_not_undefined: true,
                    is_int: false,
                    interval: IntInterval::top(),
                    nonzero: !s.is_empty(),
                    non_empty: !s.is_empty(),
                    is_empty_collection: false,
                    str_tags: Some(tags),
                    proven_in_maps: BTreeSet::new(),
                    from_unmodeled_boundary: false,
                    boundary_origin: None,
                    concrete_witness_origin: s.is_empty().then(|| "literal \"\"".to_string()),
                }
            }
            ConstVal::EmptyList | ConstVal::EmptyObj => Self {
                nullability: NullState::MustBeNonNull,
                not_null: true,
                not_undefined: true,
                opt_not_null: true,
                opt_not_undefined: true,
                is_int: false,
                interval: IntInterval::top(),
                nonzero: false,
                non_empty: false,
                is_empty_collection: true,
                str_tags: None,
                proven_in_maps: BTreeSet::new(),
                from_unmodeled_boundary: false,
                boundary_origin: None,
                concrete_witness_origin: None,
            },
            ConstVal::Unknown => Self::unknown(None, true),
        }
    }

    fn join(&self, other: &Self) -> Self {
        let nullability = match (self.nullability, other.nullability) {
            (NullState::MustBeNull, NullState::MustBeNull) => NullState::MustBeNull,
            (NullState::MustBeNonNull, NullState::MustBeNonNull) => NullState::MustBeNonNull,
            (
                NullState::MustBeNonNull | NullState::UnprovenNonNull,
                NullState::MustBeNonNull | NullState::UnprovenNonNull,
            ) => NullState::UnprovenNonNull,
            _ => NullState::MayBeNull,
        };
        let str_tags = match (&self.str_tags, &other.str_tags) {
            (Some(a), Some(b)) => Some(a.union(b).cloned().collect()),
            _ => None,
        };
        let proven_in_maps = self
            .proven_in_maps
            .intersection(&other.proven_in_maps)
            .cloned()
            .collect();
        let interval = self.interval.join(other.interval);
        let raw_witness = self
            .concrete_witness_origin
            .clone()
            .or_else(|| other.concrete_witness_origin.clone());
        let concrete_witness_origin =
            raw_witness.filter(|w| !(w.contains("-1") && interval.is_non_negative()));
        // Never pollute an independent concrete null witness (e.g. `x = None; if flag: x = fetch()`)
        // with `from_unmodeled_boundary` from the non-null branch.
        let self_concrete_null = self.nullability == NullState::MustBeNull
            || (self.nullability == NullState::MayBeNull
                && self.concrete_witness_origin.is_some()
                && !self.from_unmodeled_boundary);
        let other_concrete_null = other.nullability == NullState::MustBeNull
            || (other.nullability == NullState::MayBeNull
                && other.concrete_witness_origin.is_some()
                && !other.from_unmodeled_boundary);
        let from_unmodeled_boundary = if self_concrete_null || other_concrete_null {
            false
        } else {
            self.from_unmodeled_boundary || other.from_unmodeled_boundary
        };
        Self {
            nullability,
            not_null: self.not_null && other.not_null,
            not_undefined: self.not_undefined && other.not_undefined,
            opt_not_null: self.opt_not_null && other.opt_not_null,
            opt_not_undefined: self.opt_not_undefined && other.opt_not_undefined,
            is_int: self.is_int && other.is_int,
            interval,
            nonzero: self.nonzero && other.nonzero,
            non_empty: self.non_empty && other.non_empty,
            is_empty_collection: self.is_empty_collection && other.is_empty_collection,
            str_tags,
            proven_in_maps,
            from_unmodeled_boundary,
            boundary_origin: self
                .boundary_origin
                .clone()
                .or_else(|| other.boundary_origin.clone()),
            concrete_witness_origin,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AssumptionSource {
    /// A1: Cousot Necessary Precondition hoisted from a sink operation.
    NecessaryPrecondition,
    /// A2: Engler Must-Belief contradiction (deref then null-check, or contradictory path guard).
    MustBeliefContradiction,
    /// A3: Engler May-Belief statistical outlier across sibling callers of the same callee.
    MayBeliefOutlier,
    /// A4: Adversarial "What-If" propagation of a proven reachable callee outcome (`None`/`-1`).
    AdversarialOutcomeProbe,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ResolutionVerdict {
    /// UNSAT: Dominating guard, constructor invariant, or literal caller proves violation impossible.
    ProvenImpossible,
    /// SAT (Manifest Bug): Concrete witness exists with zero unmodeled boundary assumptions.
    ProvenViolated { witness: String },
    /// OPEN(psi) (Latent Bug): Violation is SAT iff minimal binary premise `psi` holds on an
    /// unmodeled external boundary — ready for constrained DeepSeek Yes/No adjudication!
    AbductivelyOpen {
        minimal_premise: String,
        boundary_symbol: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ResolvedAssumption {
    pub(crate) file_path: String,
    pub(crate) function: String,
    pub(crate) line: usize,
    pub(crate) source: AssumptionSource,
    pub(crate) predicate: String,
    pub(crate) verdict: ResolutionVerdict,
    pub(crate) thin_slice_lines: Vec<usize>,
}

fn path_matches_module_spec(
    from_file: &str,
    candidate_file: &str,
    language: &str,
    module_spec: &str,
) -> bool {
    let strip_stem = |p: &str| -> String {
        let mut s = p.replace('\\', "/");
        for ext in [
            ".pyi", ".py", ".tsx", ".ts", ".mts", ".cts", ".jsx", ".js", ".mjs", ".cjs", ".rs",
        ] {
            if let Some(st) = s.strip_suffix(ext) {
                s = st.to_string();
                break;
            }
        }
        for idx in ["/__init__", "/index", "/mod"] {
            if let Some(st) = s.strip_suffix(idx) {
                s = st.to_string();
                break;
            }
        }
        s
    };
    let cand_norm = strip_stem(candidate_file);
    let spec = module_spec.trim();
    if spec.is_empty() {
        return false;
    }
    if language == "rust" {
        let mut cleaned = spec
            .strip_prefix("crate::")
            .or_else(|| spec.strip_prefix("self::"))
            .unwrap_or(spec)
            .to_string();
        while let Some(rest) = cleaned.strip_prefix("super::") {
            cleaned = rest.to_string();
        }
        let path_spec = cleaned.replace("::", "/");
        let parent_spec = path_spec
            .rsplit_once('/')
            .map(|(p, _)| p)
            .unwrap_or(&path_spec);
        return cand_norm == path_spec
            || cand_norm.ends_with(&format!("/{path_spec}"))
            || cand_norm == parent_spec
            || cand_norm.ends_with(&format!("/{parent_spec}"));
    }
    if spec.starts_with('.') {
        // Relative import (`./utils`, `../helpers`, `.`, `.utils`): resolve against `from_file`'s dir.
        let from_dir = std::path::Path::new(from_file)
            .parent()
            .unwrap_or_else(|| std::path::Path::new(""));
        if language == "python" {
            let dots = spec.bytes().take_while(|&b| b == b'.').count();
            let mut cur = from_dir.to_path_buf();
            for _ in 1..dots {
                if !cur.pop() {
                    break;
                }
            }
            let rest = &spec[dots..];
            let target = if rest.is_empty() {
                cur.to_string_lossy().replace('\\', "/")
            } else {
                cur.join(rest.replace('.', "/"))
                    .to_string_lossy()
                    .replace('\\', "/")
            };
            if rest.is_empty() {
                let cand_dir = std::path::Path::new(candidate_file)
                    .parent()
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_default();
                return cand_dir == target || cand_norm == target;
            }
            return cand_norm == target || cand_norm.ends_with(&format!("/{target}"));
        } else {
            let cleaned = strip_stem(spec);
            let mut parts: Vec<String> = from_dir
                .to_string_lossy()
                .replace('\\', "/")
                .split('/')
                .filter(|s| !s.is_empty() && *s != ".")
                .map(ToString::to_string)
                .collect();
            for seg in cleaned.split('/') {
                match seg {
                    "" | "." => {}
                    ".." => {
                        parts.pop();
                    }
                    other => parts.push(other.to_string()),
                }
            }
            let joined = parts.join("/");
            return cand_norm == joined || cand_norm.ends_with(&format!("/{joined}"));
        }
    }
    // Non-relative module spec (e.g. Python `pkg.utils` or TS package path): require a suffix
    // match on the normalized path so third-party imports (`lodash`, `requests`) never collide
    // with unrelated local files.
    let spec_path = if language == "python" {
        spec.replace('.', "/")
    } else {
        strip_stem(spec)
    };
    cand_norm == spec_path || cand_norm.ends_with(&format!("/{spec_path}"))
}

/// Precomputed same-file `AlwaysThrows` (`NoReturn` / `: never`) free functions and methods,
/// computed ONCE per `FileIr` instead of per function (`O(N)` instead of `O(F * N)`).
struct FileAlwaysThrows {
    free: HashSet<String>,
    methods_by_class: HashMap<String, HashSet<String>>,
}

impl FileAlwaysThrows {
    fn build(file_ir: &FileIr, callee_outcomes: &HashMap<String, Vec<OutcomeFact>>) -> Self {
        let mut free: HashSet<String> = HashSet::new();
        for (name, outs) in callee_outcomes {
            if outs.iter().any(|o| matches!(o, OutcomeFact::AlwaysThrows)) {
                free.insert(name.clone());
            }
        }
        let mut methods_by_class: HashMap<String, HashSet<String>> = HashMap::new();
        for f in &file_ir.functions {
            let has_unconditional_throw = f.throw_nodes.iter().any(|(_, pcs, _)| pcs.is_empty());
            if f.return_nodes.is_empty() && has_unconditional_throw {
                if f.qual_name == f.name {
                    free.insert(f.name.clone());
                } else if let Some((cls, _)) = f.qual_name.rsplit_once('.') {
                    methods_by_class
                        .entry(cls.to_string())
                        .or_default()
                        .insert(f.name.clone());
                }
            }
        }
        for _ in 0..3 {
            let mut added = false;
            for f in &file_ir.functions {
                if !f.return_nodes.is_empty() {
                    continue;
                }
                let is_free = f.qual_name == f.name;
                let cls = if is_free {
                    None
                } else {
                    f.qual_name.rsplit_once('.').map(|(c, _)| c)
                };
                if is_free && free.contains(&f.name) {
                    continue;
                }
                if let Some(c) = cls
                    && methods_by_class.get(c).is_some_and(|m| m.contains(&f.name))
                {
                    continue;
                }
                let cls_methods = cls.and_then(|c| methods_by_class.get(c));
                let calls_noreturn = f.nodes.iter().any(|n| {
                    n.path_conds.is_empty()
                        && matches!(
                            &n.op,
                            RvsdgOp::Call { callee, receiver, .. }
                                if (receiver.is_none() && free.contains(callee.as_str()))
                                    || (receiver.is_some_and(|r| is_self_or_this_op(&f.node(r).op))
                                        && cls_methods.is_some_and(|m| m.contains(callee.as_str())))
                        )
                });
                if calls_noreturn {
                    if is_free {
                        free.insert(f.name.clone());
                    } else if let Some(c) = cls {
                        methods_by_class
                            .entry(c.to_string())
                            .or_default()
                            .insert(f.name.clone());
                    }
                    added = true;
                }
            }
            if !added {
                break;
            }
        }
        Self {
            free,
            methods_by_class,
        }
    }
}

/// Repo-wide precomputed AAR lookup tables built ONCE per scan (`O(N)` instead of `O(N^2)`).
pub(crate) struct RepoAarCache {
    unique_free_outcomes: HashMap<(String, String), (String, Vec<OutcomeFact>)>,
    by_file_free_outcomes: HashMap<(String, String), Vec<OutcomeFact>>,
    file_always_throws: HashMap<String, FileAlwaysThrows>,
}

impl RepoAarCache {
    pub(crate) fn build(cone: &LocalConeIndex) -> Self {
        let mut counts: HashMap<(&str, &str), usize> = HashMap::new();
        let mut first: HashMap<(&str, &str), (&str, &Vec<OutcomeFact>)> = HashMap::new();
        let mut by_file_free_outcomes = HashMap::new();
        for sum in cone.summaries.values() {
            if sum.qual_name == sum.name {
                let key = (sum.language.as_str(), sum.name.as_str());
                *counts.entry(key).or_insert(0) += 1;
                first
                    .entry(key)
                    .or_insert((sum.file_path.as_str(), &sum.outcomes));
                if !sum.outcomes.is_empty() {
                    by_file_free_outcomes
                        .entry((sum.file_path.clone(), sum.name.clone()))
                        .or_insert_with(Vec::new)
                        .extend(sum.outcomes.iter().cloned());
                }
            }
        }
        let mut unique_free_outcomes = HashMap::new();
        for ((lang, name), cnt) in counts {
            if cnt == 1
                && let Some((file_path, outcomes)) = first.get(&(lang, name))
                && !outcomes.is_empty()
            {
                unique_free_outcomes.insert(
                    (lang.to_string(), name.to_string()),
                    ((*file_path).to_string(), (*outcomes).clone()),
                );
            }
        }
        let mut cache = Self {
            unique_free_outcomes,
            by_file_free_outcomes,
            file_always_throws: HashMap::with_capacity(cone.files.len()),
        };
        let file_always_throws: HashMap<String, FileAlwaysThrows> = cone
            .files
            .iter()
            .map(|(path, ir)| {
                let outcomes = cache.file_callee_outcomes(ir, cone);
                (path.clone(), FileAlwaysThrows::build(ir, &outcomes))
            })
            .collect();
        cache.file_always_throws = file_always_throws;
        cache
    }

    pub(crate) fn file_callee_outcomes(
        &self,
        file_ir: &FileIr,
        cone: &LocalConeIndex,
    ) -> HashMap<String, Vec<OutcomeFact>> {
        let mut callee_outcomes: HashMap<String, Vec<OutcomeFact>> = HashMap::new();
        for f in &file_ir.functions {
            if f.qual_name == f.name
                && let Some(sum) = cone.summaries.get(&(
                    file_ir.file_path.clone(),
                    f.qual_name.clone(),
                    f.start_line,
                ))
                && !sum.outcomes.is_empty()
            {
                callee_outcomes
                    .entry(f.name.clone())
                    .or_default()
                    .extend(sum.outcomes.iter().cloned());
            }
        }
        for imp in &file_ir.imports {
            if callee_outcomes.contains_key(&imp.local_name) {
                continue;
            }
            if let Some(resolved_file) = super::summaries::resolve_import_to_repo_file(
                &cone.repo_root,
                &file_ir.file_path,
                &file_ir.language,
                &imp.module_spec,
            ) && let Some(outcomes) = self
                .by_file_free_outcomes
                .get(&(resolved_file.clone(), imp.imported_name.clone()))
                .or_else(|| {
                    self.by_file_free_outcomes
                        .get(&(resolved_file, imp.local_name.clone()))
                })
            {
                callee_outcomes.insert(imp.local_name.clone(), outcomes.clone());
                continue;
            }
            if let Some((cand_file, outcomes)) = self
                .unique_free_outcomes
                .get(&(file_ir.language.clone(), imp.imported_name.clone()))
                .or_else(|| {
                    self.unique_free_outcomes
                        .get(&(file_ir.language.clone(), imp.local_name.clone()))
                })
                && path_matches_module_spec(
                    &file_ir.file_path,
                    cand_file,
                    &file_ir.language,
                    &imp.module_spec,
                )
            {
                callee_outcomes.insert(imp.local_name.clone(), outcomes.clone());
            }
        }
        callee_outcomes
    }
}

/// Resolve all mechanical assumptions (A1–A4) across a function using its enclosing `FileIr`
/// and optional interprocedural `LocalConeIndex` summaries.
pub(crate) fn resolve_function_assumptions(
    func: &RvsdgFunction,
    file_ir: &FileIr,
    cone: Option<&LocalConeIndex>,
) -> Vec<ResolvedAssumption> {
    let callee_outcomes = build_scoped_callee_outcomes(file_ir, cone);
    let precomputed = FileAlwaysThrows::build(file_ir, &callee_outcomes);
    resolve_function_assumptions_with_context(func, file_ir, &callee_outcomes, &precomputed)
}

pub(crate) fn resolve_function_assumptions_cached(
    func: &RvsdgFunction,
    file_ir: &FileIr,
    callee_outcomes: &HashMap<String, Vec<OutcomeFact>>,
    cache: &RepoAarCache,
) -> Vec<ResolvedAssumption> {
    if let Some(precomputed) = cache.file_always_throws.get(&file_ir.file_path) {
        resolve_function_assumptions_with_context(func, file_ir, callee_outcomes, precomputed)
    } else {
        let precomputed = FileAlwaysThrows::build(file_ir, callee_outcomes);
        resolve_function_assumptions_with_context(func, file_ir, callee_outcomes, &precomputed)
    }
}

fn resolve_function_assumptions_with_context(
    func: &RvsdgFunction,
    file_ir: &FileIr,
    callee_outcomes: &HashMap<String, Vec<OutcomeFact>>,
    file_always_throws: &FileAlwaysThrows,
) -> Vec<ResolvedAssumption> {
    let mut results = Vec::new();
    let search_by_recv = build_search_calls_by_recv(func);

    // Collect `AlwaysThrows` (`NoReturn`) helper call sites in this function from the
    // per-file precomputed table + imported/interprocedural callee outcomes.
    let owner_class = func.qual_name.rsplit_once('.').map(|(cls, _)| cls);
    let mut always_throws_free: HashSet<&str> =
        file_always_throws.free.iter().map(String::as_str).collect();
    for (name, outs) in callee_outcomes {
        if outs.iter().any(|o| matches!(o, OutcomeFact::AlwaysThrows)) {
            always_throws_free.insert(name.as_str());
        }
    }
    let always_throws_methods: HashSet<&str> = owner_class
        .and_then(|cls| file_always_throws.methods_by_class.get(cls))
        .map(|m| m.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let base_facts = compute_base_facts(
        func,
        callee_outcomes,
        &search_by_recv,
        &always_throws_free,
        &always_throws_methods,
    );
    let noreturn_guards: Vec<(usize, &[PathCond])> =
        if always_throws_free.is_empty() && always_throws_methods.is_empty() {
            Vec::new()
        } else {
            func.nodes
                .iter()
                .filter_map(|n| {
                    if let RvsdgOp::Call {
                        callee, receiver, ..
                    } = &n.op
                        && !n.path_conds.is_empty()
                        && ((receiver.is_none() && always_throws_free.contains(callee.as_str()))
                            || (receiver.is_some_and(|r| is_self_or_this_op(&func.node(r).op))
                                && always_throws_methods.contains(callee.as_str())))
                    {
                        Some((n.line, n.path_conds.as_slice()))
                    } else {
                        None
                    }
                })
                .collect()
        };

    // Memoize `refine_env_for_path` across `safety_checks` and `MustBeliefContradiction`
    // sharing identical path conditions within this function.
    let mut path_refine_cache: HashMap<Vec<PathCond>, (HashMap<usize, ValueFact>, bool)> =
        HashMap::new();

    // A1 & A4: Evaluate every SafetyCheck sink against refined path conditions!
    for check in &func.safety_checks {
        let mut effective_pcs = check.path_conds.clone();
        for &(nr_line, nr_pcs) in &noreturn_guards {
            if nr_line < check.line
                && let Some((last_pc, prefix)) = nr_pcs.split_last()
                && check.path_conds.starts_with(prefix)
            {
                effective_pcs.push(PathCond {
                    cond: last_pc.cond,
                    negated: !last_pc.negated,
                });
            }
        }
        let (refined, path_unsat) =
            if let Some((overrides, unsat)) = path_refine_cache.get(&effective_pcs) {
                (
                    RefinedFacts {
                        base: &base_facts,
                        overrides: overrides.clone(),
                    },
                    *unsat,
                )
            } else {
                let (env, unsat) = refine_env_for_path(
                    func,
                    &base_facts,
                    &effective_pcs,
                    callee_outcomes,
                    &search_by_recv,
                );
                path_refine_cache.insert(effective_pcs.clone(), (env.overrides.clone(), unsat));
                (env, unsat)
            };
        if path_unsat {
            // Dead/contradictory path — cannot reach sink!
            continue;
        }
        let fact = resolve_fact_under_path(func, check.target, &effective_pcs, &refined, 0);
        let thin_slice = extract_thin_slice_lines(func, check.target, &check.path_conds);
        let label = check
            .target_name
            .clone()
            .unwrap_or_else(|| format!("v{}", check.target.0));

        match &check.sink {
            SinkKind::IndexNonNeg => {
                // Classic `-1` sentinel bug (`s.find(...)` / `s.indexOf(...)` flowing into `s[:idx]` / `s.slice(0, idx)`).
                if fact.interval.is_non_negative() {
                    results.push(ResolvedAssumption {
                        file_path: func.file_path.clone(),
                        function: func.qual_name.clone(),
                        line: check.line,
                        source: AssumptionSource::NecessaryPrecondition,
                        predicate: format!("{label} >= 0 before slice"),
                        verdict: ResolutionVerdict::ProvenImpossible,
                        thin_slice_lines: thin_slice,
                    });
                } else if fact.interval.contains(-1)
                    && let Some(origin) = &fact.concrete_witness_origin
                    && origin.contains("-1")
                {
                    results.push(ResolvedAssumption {
                        file_path: func.file_path.clone(),
                        function: func.qual_name.clone(),
                        line: check.line,
                        source: AssumptionSource::AdversarialOutcomeProbe,
                        predicate: format!("{label} >= 0 before slice (not -1 sentinel)"),
                        verdict: ResolutionVerdict::ProvenViolated {
                            witness: format!(
                                "{label} = -1 (from {origin}) reaches slice at line {} without `>= 0` guard",
                                check.line
                            ),
                        },
                        thin_slice_lines: thin_slice,
                    });
                }
            }
            SinkKind::DerefNonNull => {
                // Only apply constructor non-null guarantees to direct `self.field` / `this.field`
                // reads (never `safe_default: true` like `dict.get` / `?.`, and strictly scoped
                // to the enclosing class's own constructor invariants).
                let owner_nonnull_fields =
                    owner_class.and_then(|cls| file_ir.class_nonnull_fields.get(cls));
                let ctor_guaranteed = match &func.node(check.target).op {
                    RvsdgOp::ObjGet {
                        base,
                        field,
                        safe_default: false,
                    } if is_self_or_this_op(&func.node(*base).op) => {
                        owner_nonnull_fields.is_some_and(|fs| fs.iter().any(|f| f == field))
                    }
                    _ => false,
                };
                if fact.nullability.is_nonnull_optimistic()
                    || (ctor_guaranteed && fact.nullability != NullState::MustBeNull)
                {
                    results.push(ResolvedAssumption {
                        file_path: func.file_path.clone(),
                        function: func.qual_name.clone(),
                        line: check.line,
                        source: AssumptionSource::NecessaryPrecondition,
                        predicate: format!("{label} is not None/null"),
                        verdict: ResolutionVerdict::ProvenImpossible,
                        thin_slice_lines: thin_slice,
                    });
                } else if fact.nullability == NullState::MustBeNull
                    || (fact.nullability == NullState::MayBeNull
                        && fact.concrete_witness_origin.is_some()
                        && !fact.from_unmodeled_boundary)
                {
                    let origin = fact
                        .concrete_witness_origin
                        .clone()
                        .unwrap_or_else(|| "nullable path".to_string());
                    results.push(ResolvedAssumption {
                        file_path: func.file_path.clone(),
                        function: func.qual_name.clone(),
                        line: check.line,
                        source: AssumptionSource::AdversarialOutcomeProbe,
                        predicate: format!("{label} is not None/null before dereference"),
                        verdict: ResolutionVerdict::ProvenViolated {
                            witness: format!(
                                "{label} = None/null (from {origin}) reaches dereference at line {} without null guard",
                                check.line
                            ),
                        },
                        thin_slice_lines: thin_slice,
                    });
                } else if fact.nullability == NullState::MayBeNull
                    && fact.from_unmodeled_boundary
                    && let Some(origin) = &fact.boundary_origin
                    && (fact.concrete_witness_origin.is_some()
                        || is_explicitly_nullable_node(func, check.target))
                {
                    results.push(ResolvedAssumption {
                        file_path: func.file_path.clone(),
                        function: func.qual_name.clone(),
                        line: check.line,
                        source: AssumptionSource::NecessaryPrecondition,
                        predicate: format!("{label} is not None/null before dereference"),
                        verdict: ResolutionVerdict::AbductivelyOpen {
                            minimal_premise: format!(
                                "Can `{origin}` be None/null/undefined AND cause an unhandled crash or wrong behavior at line {} in `{}` (not safely guarded by `?.`, `typeof`, `&&`, or fallback)?",
                                check.line, func.qual_name
                            ),
                            boundary_symbol: origin.clone(),
                        },
                        thin_slice_lines: thin_slice,
                    });
                }
            }
            SinkKind::DivNonZero => {
                if fact.nonzero || !fact.interval.contains(0) {
                    results.push(ResolvedAssumption {
                        file_path: func.file_path.clone(),
                        function: func.qual_name.clone(),
                        line: check.line,
                        source: AssumptionSource::NecessaryPrecondition,
                        predicate: format!("{label} != 0"),
                        verdict: ResolutionVerdict::ProvenImpossible,
                        thin_slice_lines: thin_slice,
                    });
                } else if fact.interval == IntInterval::exact(0) {
                    results.push(ResolvedAssumption {
                        file_path: func.file_path.clone(),
                        function: func.qual_name.clone(),
                        line: check.line,
                        source: AssumptionSource::NecessaryPrecondition,
                        predicate: format!("{label} != 0"),
                        verdict: ResolutionVerdict::ProvenViolated {
                            witness: format!(
                                "divisor `{label}` is proven 0 at line {}",
                                check.line
                            ),
                        },
                        thin_slice_lines: thin_slice,
                    });
                }
            }
            SinkKind::DictKeyPresent { map_name } => {
                if let Some(allowed_keys) = file_ir.const_map_keys.get(map_name) {
                    let allowed_set: BTreeSet<String> = allowed_keys.iter().cloned().collect();
                    if fact.proven_in_maps.contains(map_name)
                        || fact
                            .str_tags
                            .as_ref()
                            .is_some_and(|tags| tags.is_subset(&allowed_set))
                    {
                        results.push(ResolvedAssumption {
                            file_path: func.file_path.clone(),
                            function: func.qual_name.clone(),
                            line: check.line,
                            source: AssumptionSource::NecessaryPrecondition,
                            predicate: format!("{label} in {map_name}"),
                            verdict: ResolutionVerdict::ProvenImpossible,
                            thin_slice_lines: thin_slice,
                        });
                    } else if let Some(tags) = &fact.str_tags
                        && let Some(bad_key) = tags.difference(&allowed_set).next()
                    {
                        results.push(ResolvedAssumption {
                            file_path: func.file_path.clone(),
                            function: func.qual_name.clone(),
                            line: check.line,
                            source: AssumptionSource::NecessaryPrecondition,
                            predicate: format!("{label} in {map_name}"),
                            verdict: ResolutionVerdict::ProvenViolated {
                                witness: format!(
                                    "key `{bad_key}` is not in constant map `{map_name}` at line {}",
                                    check.line
                                ),
                            },
                            thin_slice_lines: thin_slice,
                        });
                    } else if fact.from_unmodeled_boundary
                        && let Some(origin) = &fact.boundary_origin
                    {
                        let key_list = if allowed_keys.len() <= 24 {
                            allowed_keys.join(", ")
                        } else {
                            let head: Vec<&str> =
                                allowed_keys.iter().take(24).map(|s| s.as_str()).collect();
                            format!(
                                "{}, ... (+{} more)",
                                head.join(", "),
                                allowed_keys.len() - 24
                            )
                        };
                        results.push(ResolvedAssumption {
                            file_path: func.file_path.clone(),
                            function: func.qual_name.clone(),
                            line: check.line,
                            source: AssumptionSource::NecessaryPrecondition,
                            predicate: format!("{label} in {map_name}"),
                            verdict: ResolutionVerdict::AbductivelyOpen {
                                minimal_premise: format!(
                                    "Can `{origin}` take a value outside `{map_name}` keys {{{key_list}}} before line {}?",
                                    check.line
                                ),
                                boundary_symbol: origin.clone(),
                            },
                            thin_slice_lines: thin_slice,
                        });
                    }
                }
            }
            SinkKind::SeqNonEmpty => {
                if fact.non_empty {
                    results.push(ResolvedAssumption {
                        file_path: func.file_path.clone(),
                        function: func.qual_name.clone(),
                        line: check.line,
                        source: AssumptionSource::NecessaryPrecondition,
                        predicate: format!("len({label}) > 0"),
                        verdict: ResolutionVerdict::ProvenImpossible,
                        thin_slice_lines: thin_slice,
                    });
                } else if fact.is_empty_collection {
                    results.push(ResolvedAssumption {
                        file_path: func.file_path.clone(),
                        function: func.qual_name.clone(),
                        line: check.line,
                        source: AssumptionSource::AdversarialOutcomeProbe,
                        predicate: format!("len({label}) > 0"),
                        verdict: ResolutionVerdict::ProvenViolated {
                            witness: format!(
                                "empty sequence `{label}` indexed at [0] on line {}",
                                check.line
                            ),
                        },
                        thin_slice_lines: thin_slice,
                    });
                }
            }
            SinkKind::SilentExceptionSwallow {
                try_line,
                catch_kind,
            } => {
                // D3: Only flag silent swallows when the enclosing function isn't a cleanup/teardown
                // helper AND the `try` block contains an explicit write/persistence/state-mutating call!
                if let Some(mut_callee) = find_mutating_callee_in_try(func, check.target) {
                    let mut slice_lines: Vec<usize> = (*try_line..=check.line).collect();
                    slice_lines.push(check.line + 1);
                    slice_lines.push(check.line + 2);
                    results.push(ResolvedAssumption {
                        file_path: func.file_path.clone(),
                        function: func.qual_name.clone(),
                        line: check.line,
                        source: AssumptionSource::NecessaryPrecondition,
                        predicate: format!(
                            "{catch_kind} at line {} does not silently mask mutation `{mut_callee}()` from try block at line {try_line}",
                            check.line
                        ),
                        verdict: ResolutionVerdict::AbductivelyOpen {
                            minimal_premise: format!(
                                "Does `{catch_kind}` at line {} silently swallow a write/mutation failure from `{mut_callee}()` in the `try` block at line {try_line} without re-raising, logging, or returning an error (vs. deliberate best-effort cleanup)?",
                                check.line
                            ),
                            boundary_symbol: format!("mutation_swallow:{try_line}:{mut_callee}"),
                        },
                        thin_slice_lines: slice_lines,
                    });
                } else {
                    results.push(ResolvedAssumption {
                        file_path: func.file_path.clone(),
                        function: func.qual_name.clone(),
                        line: check.line,
                        source: AssumptionSource::NecessaryPrecondition,
                        predicate: format!(
                            "{catch_kind} at line {} wraps non-mutating/cleanup try block at line {try_line}",
                            check.line
                        ),
                        verdict: ResolutionVerdict::ProvenImpossible,
                        thin_slice_lines: thin_slice,
                    });
                }
            }
            SinkKind::ResourceLeak {
                acquire_callee,
                acquire_line,
            } => {
                if resource_is_safely_managed(func, check.target, *acquire_line, &label) {
                    results.push(ResolvedAssumption {
                        file_path: func.file_path.clone(),
                        function: func.qual_name.clone(),
                        line: check.line,
                        source: AssumptionSource::NecessaryPrecondition,
                        predicate: format!("resource `{label}` from `{acquire_callee}()` is closed/released on all exit paths"),
                        verdict: ResolutionVerdict::ProvenImpossible,
                        thin_slice_lines: thin_slice,
                    });
                } else {
                    let mut slice_lines = thin_slice;
                    slice_lines.push(*acquire_line);
                    for &(_, _, rl) in &func.return_nodes {
                        if rl > *acquire_line {
                            slice_lines.push(rl);
                        }
                    }
                    results.push(ResolvedAssumption {
                        file_path: func.file_path.clone(),
                        function: func.qual_name.clone(),
                        line: check.line,
                        source: AssumptionSource::NecessaryPrecondition,
                        predicate: format!("resource `{label}` from `{acquire_callee}()` is closed/released on all exit paths"),
                        verdict: ResolutionVerdict::AbductivelyOpen {
                            minimal_premise: format!(
                                "Can `{acquire_callee}()` acquired at line {acquire_line} leak (never closed/released or bypassed by an early return/exception without `with`/`try..finally`) in `{}`?",
                                func.qual_name
                            ),
                            boundary_symbol: format!("resource:{acquire_callee}"),
                        },
                        thin_slice_lines: slice_lines,
                    });
                }
            }
        }
    }

    // A2: Engler Must-Belief Contradiction — UNGUARDED deref of `x` dominates a later `if x is None` / `if x is not None`!
    // Exclude null-checks that are part of a `while` loop (`Theta.cond`) or synthetic
    // optional-chaining calls (`Gamma(IsNotNull(recv), call, null)`), since neither represents
    // an explicit contradictory `if (x == null)` branch after an unconditional deref.
    let mut excluded_a2_conds: HashSet<NodeId> = HashSet::new();
    for n in &func.nodes {
        match &n.op {
            RvsdgOp::Theta { cond, .. } => {
                collect_cond_subnodes(func, *cond, &mut excluded_a2_conds, 0);
            }
            RvsdgOp::Gamma { cond, else_val, .. }
                if matches!(
                    func.node(*else_val).op,
                    RvsdgOp::Const(ConstVal::Null | ConstVal::Undefined)
                ) && matches!(
                    func.node(*cond).op,
                    RvsdgOp::Unary {
                        op: UnOp::IsNotNull,
                        ..
                    }
                ) =>
            {
                excluded_a2_conds.insert(*cond);
            }
            _ => {}
        }
    }
    for node in &func.nodes {
        if excluded_a2_conds.contains(&node.id) {
            continue;
        }
        let checked_target = match &node.op {
            RvsdgOp::Unary {
                op:
                    UnOp::IsNull
                    | UnOp::IsNotNull
                    | UnOp::IsStrictNull
                    | UnOp::IsNotStrictNull
                    | UnOp::IsUndefined
                    | UnOp::IsNotUndefined,
                arg,
            } => Some(*arg),
            _ => None,
        };
        if let Some(target) = checked_target
            && let Some(earlier_deref) = func.safety_checks.iter().find(|sc| {
                if sc.sink != SinkKind::DerefNonNull
                    || sc.target != target
                    || sc.line >= node.line
                    || sc.path_conds.len() > node.path_conds.len()
                    || !node.path_conds.starts_with(&sc.path_conds)
                    || path_conds_guard_nonnull(func, &sc.path_conds, target, callee_outcomes)
                {
                    return false;
                }
                // Never emit a critical must-belief crash contradiction if the target value itself
                // was ALREADY constructed or defaulted to a guaranteed non-null value before the
                // dereference (e.g. `if x is None: x = {}` or `meta = message.meta or {}`).
                let concretely_nonnull = matches!(
                    func.node(target).op,
                    RvsdgOp::Gamma { .. }
                        | RvsdgOp::ObjPack { .. }
                        | RvsdgOp::Const(_)
                        | RvsdgOp::Binary {
                            op: BinOp::Or | BinOp::NullCoalesce,
                            ..
                        }
                ) && {
                    let (sc_env, sc_unsat) =
                        if let Some((overrides, unsat)) = path_refine_cache.get(&sc.path_conds) {
                            (
                                RefinedFacts {
                                    base: &base_facts,
                                    overrides: overrides.clone(),
                                },
                                *unsat,
                            )
                        } else {
                            let (env, unsat) = refine_env_for_path(
                                func,
                                &base_facts,
                                &sc.path_conds,
                                callee_outcomes,
                                &search_by_recv,
                            );
                            path_refine_cache
                                .insert(sc.path_conds.clone(), (env.overrides.clone(), unsat));
                            (env, unsat)
                        };
                    sc_unsat
                        || resolve_fact_under_path(func, target, &sc.path_conds, &sc_env, 0)
                            .nullability
                            == NullState::MustBeNonNull
                };
                !concretely_nonnull
            })
        {
            let name = earlier_deref
                .target_name
                .clone()
                .unwrap_or_else(|| format!("v{}", target.0));
            results.push(ResolvedAssumption {
                file_path: func.file_path.clone(),
                function: func.qual_name.clone(),
                line: node.line,
                source: AssumptionSource::MustBeliefContradiction,
                predicate: format!(
                    "dereference of `{name}` at line {} contradicts null-check at line {}",
                    earlier_deref.line, node.line
                ),
                verdict: ResolutionVerdict::ProvenViolated {
                    witness: format!(
                        "`{name}` is dereferenced unconditionally at line {} (must-belief: non-null) before being null-checked at line {}",
                        earlier_deref.line, node.line
                    ),
                },
                thin_slice_lines: vec![earlier_deref.line, node.line],
            });
        }
    }

    results
}

/// A3: Engler May-Belief Outlier Mining across all callers in a `LocalConeIndex`.
/// Mines TWO cross-caller beliefs that type-checkers (`tsc`/`mypy`) cannot express:
/// 1. **Nullable-return guard outliers:** >= 75% (min 2) of callers guard `callee()` against `None/null`,
///    while an outlier caller dereferences it directly.
/// 2. **Unhandled-exception (`try/catch`) outliers:** >= 80% (min 3) of callers wrap `callee()` inside a
///    `try` block, while an outlier caller invokes it outside any `try`.
pub(crate) fn mine_may_belief_outliers(cone: &LocalConeIndex) -> Vec<ResolvedAssumption> {
    // Count definitions per `(language, name, is_method)` and distinct defining classes for methods
    // so free functions (`django.urls.converters.get_converters`) never collide with class methods
    // (`SQLCompiler.get_converters`) and ambiguous methods across unrelated classes never mix.
    let mut def_counts: HashMap<(&str, &str, bool), usize> = HashMap::new();
    let mut method_classes: HashMap<(&str, &str), HashSet<&str>> = HashMap::new();
    let mut guaranteed_nonnull_defs: HashSet<(&str, &str, bool)> = HashSet::new();
    let mut pure_no_throw_preds: HashSet<(&str, &str, bool)> = HashSet::new();
    for ir in cone.files.values() {
        for f in &ir.functions {
            let is_method = f.qual_name.contains('.');
            let dkey = (f.language.as_str(), f.name.as_str(), is_method);
            *def_counts.entry(dkey).or_insert(0) += 1;
            if let Some((cls, _)) = f.qual_name.rsplit_once('.') {
                method_classes
                    .entry((f.language.as_str(), f.name.as_str()))
                    .or_default()
                    .insert(cls);
            }
            let is_pred_name = {
                let b = f.name.as_bytes();
                (f.name.starts_with("is_") || f.name.starts_with("has_"))
                    || (f.name.starts_with("is") && b.get(2).is_some_and(u8::is_ascii_uppercase))
                    || (f.name.starts_with("has") && b.get(3).is_some_and(u8::is_ascii_uppercase))
            };
            if f.loc() <= 3
                && is_pred_name
                && f.throw_nodes.is_empty()
                && f.safety_checks.is_empty()
                && !f
                    .nodes
                    .iter()
                    .any(|n| matches!(n.op, RvsdgOp::Call { .. } | RvsdgOp::Effect { .. }))
            {
                pure_no_throw_preds.insert(dkey);
            }
            if !f.return_nodes.is_empty()
                && f.return_nodes
                    .iter()
                    .all(|&(rid, _, _)| match &f.node(rid).op {
                        RvsdgOp::Const(c) => !c.is_nullish() && *c != ConstVal::Unknown,
                        RvsdgOp::ObjPack { .. } => true,
                        RvsdgOp::Binary {
                            op: BinOp::NullCoalesce | BinOp::Or,
                            rhs,
                            ..
                        } => matches!(
                            &f.node(*rhs).op,
                            RvsdgOp::Const(c) if !c.is_nullish() && *c != ConstVal::Unknown
                        ),
                        _ => false,
                    })
            {
                guaranteed_nonnull_defs.insert(dkey);
            }
        }
    }

    let is_generic_stdlib_or_orm = |name: &str| -> bool {
        matches!(
            name,
            "insert"
                | "as_ref"
                | "as_mut"
                | "as_str"
                | "as_bytes"
                | "strip_prefix"
                | "strip_suffix"
                | "first"
                | "last"
                | "next"
                | "save"
                | "load"
                | "receive"
                | "send"
                | "close"
                | "open"
                | "read"
                | "write"
                | "delete"
                | "remove"
                | "clear"
                | "reset"
                | "check"
                | "parse"
                | "build"
                | "create"
                | "update"
                | "get"
                | "set"
                | "put"
                | "post"
                | "fetch"
                | "find"
                | "match"
                | "search"
                | "select"
                | "execute"
                | "commit"
                | "connect"
                | "acquire"
                | "release"
                | "pop"
                | "push"
                | "peek"
                | "take"
                | "unwrap"
                | "expect"
                | "and_then"
                | "clone"
                | "default"
                | "from"
                | "into"
                | "try_into"
                | "try_from"
                | "iter"
                | "len"
                | "is_empty"
                | "contains"
        )
    };

    type CallerSiteMap = HashMap<(String, String, bool), Vec<(String, String, usize)>>;
    let mut guarded_callers: CallerSiteMap = HashMap::new();
    let mut unguarded_callers: CallerSiteMap = HashMap::new();
    let mut try_wrapped_callers: CallerSiteMap = HashMap::new();
    let mut untried_callers: CallerSiteMap = HashMap::new();

    for (rel, ir) in &cone.files {
        let lower_rel = rel.to_ascii_lowercase();
        if lower_rel.contains("/migrations/") || lower_rel.contains("\\migrations\\") {
            continue;
        }
        for func in &ir.functions {
            // Precompute checked & unguarded-deref node sets once per function in O(V) instead of O(V^2)!
            let mut checked_ids: HashSet<NodeId> = HashSet::new();
            let mut call_count = 0usize;
            for n in &func.nodes {
                match &n.op {
                    RvsdgOp::Unary {
                        op:
                            UnOp::IsNull
                            | UnOp::IsNotNull
                            | UnOp::IsStrictNull
                            | UnOp::IsNotStrictNull
                            | UnOp::IsUndefined
                            | UnOp::IsNotUndefined
                            | UnOp::Not
                            | UnOp::Truthy
                            | UnOp::TypeOf
                            | UnOp::Len,
                        arg,
                    } => {
                        checked_ids.insert(*arg);
                    }
                    RvsdgOp::Gamma { cond, .. } => {
                        checked_ids.insert(*cond);
                    }
                    RvsdgOp::ObjGet {
                        base,
                        safe_default: true,
                        ..
                    } => {
                        checked_ids.insert(*base);
                    }
                    RvsdgOp::Binary {
                        op: BinOp::And | BinOp::Or | BinOp::NullCoalesce,
                        lhs,
                        rhs,
                    } => {
                        checked_ids.insert(*lhs);
                        checked_ids.insert(*rhs);
                    }
                    RvsdgOp::Call {
                        callee,
                        receiver,
                        args,
                        ..
                    } => {
                        call_count += 1;
                        if matches!(callee.as_str(), "is_some" | "is_ok" | "is_none" | "is_err")
                            && let Some(r) = receiver
                        {
                            checked_ids.insert(*r);
                        }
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
                                | "isUndefined"
                                | "isNil"
                                | "isNull"
                                | "isNullOrUndefined"
                        ) && let Some(&a0) = args.first()
                        {
                            checked_ids.insert(a0);
                        }
                    }
                    _ => {}
                }
            }
            let empty_outcomes: HashMap<String, Vec<OutcomeFact>> = HashMap::new();
            let mut unguarded_deref_ids: HashSet<NodeId> = HashSet::new();
            for sc in &func.safety_checks {
                if sc.sink == SinkKind::DerefNonNull
                    && !path_conds_guard_nonnull(func, &sc.path_conds, sc.target, &empty_outcomes)
                {
                    unguarded_deref_ids.insert(sc.target);
                }
            }
            let is_thin_delegator = func.loc() <= 6 && call_count == 1;

            for node in &func.nodes {
                let RvsdgOp::Call {
                    callee,
                    receiver,
                    args,
                    ..
                } = &node.op
                else {
                    continue;
                };
                if callee.len() < 4 || is_infallible_builtin_callee(callee) {
                    continue;
                }
                let has_receiver = receiver.is_some();
                let def_cnt = def_counts
                    .get(&(func.language.as_str(), callee.as_str(), has_receiver))
                    .copied()
                    .unwrap_or(0);
                let distinct_cls = if has_receiver {
                    method_classes
                        .get(&(func.language.as_str(), callee.as_str()))
                        .map(HashSet::len)
                        .unwrap_or(0)
                } else {
                    0
                };
                let is_repo_specific = (1..=3).contains(&def_cnt)
                    && (!has_receiver || distinct_cls <= 1)
                    && !is_generic_stdlib_or_orm(callee);
                let is_fallible_nullable_api =
                    matches!(callee.as_str(), "fullmatch" | "fetchone" | "fetch_one");
                let call_id = node.id;
                let key = (func.language.clone(), callee.clone(), has_receiver);

                let is_guaranteed_nonnull_unique = def_cnt == 1
                    && guaranteed_nonnull_defs.contains(&(
                        func.language.as_str(),
                        callee.as_str(),
                        has_receiver,
                    ));
                // 1. Nullable-return belief mining (strictly repo-specific callees or unambiguous fallible APIs).
                if (is_repo_specific || is_fallible_nullable_api) && !is_guaranteed_nonnull_unique {
                    if checked_ids.contains(&call_id) {
                        guarded_callers.entry(key.clone()).or_default().push((
                            rel.clone(),
                            func.qual_name.clone(),
                            node.line,
                        ));
                    } else if unguarded_deref_ids.contains(&call_id) {
                        unguarded_callers.entry(key.clone()).or_default().push((
                            rel.clone(),
                            func.qual_name.clone(),
                            node.line,
                        ));
                    }
                }

                // 2. Unhandled-throw (`try/catch`) belief mining for repo-specific callees or throwing I/O/parse APIs.
                let is_throwing_io_api = matches!(
                    callee.as_str(),
                    "loads"
                        | "safe_load"
                        | "read_text"
                        | "readFileSync"
                        | "unlink"
                        | "stat"
                        | "statSync"
                        | "parse"
                );
                let is_json_roundtrip = callee == "loads"
                    && args.first().is_some_and(|&a0| {
                        matches!(
                            &func.node(a0).op,
                            RvsdgOp::Call { callee: inner, .. } if inner == "dumps"
                        )
                    });
                let is_pure_no_throw_pred = def_cnt == 1
                    && pure_no_throw_preds.contains(&(
                        func.language.as_str(),
                        callee.as_str(),
                        has_receiver,
                    ));
                if ((is_repo_specific && callee.len() >= 6 && !is_pure_no_throw_pred)
                    || is_throwing_io_api)
                    && !is_json_roundtrip
                {
                    let in_try = node.path_conds.iter().any(|pc| {
                        matches!(&func.node(pc.cond).op, RvsdgOp::Unknown(s) if s == "try_body")
                    });
                    if in_try {
                        try_wrapped_callers.entry(key).or_default().push((
                            rel.clone(),
                            func.qual_name.clone(),
                            node.line,
                        ));
                    } else if !is_thin_delegator {
                        untried_callers.entry(key).or_default().push((
                            rel.clone(),
                            func.qual_name.clone(),
                            node.line,
                        ));
                    }
                }
            }
        }
    }

    let mut outliers = Vec::new();
    for (key, bad_sites) in unguarded_callers {
        let good_sites = guarded_callers.get(&key).map(Vec::len).unwrap_or(0);
        let callee = &key.1;
        let total = good_sites + bad_sites.len();
        if good_sites >= 2 && total >= 3 && good_sites * 4 >= total * 3 {
            for (file_path, function, line) in bad_sites {
                outliers.push(ResolvedAssumption {
                    file_path,
                    function,
                    line,
                    source: AssumptionSource::MayBeliefOutlier,
                    predicate: format!(
                        "return value of `{callee}()` checked for None/null ({good_sites}/{total} callers check)"
                    ),
                    verdict: ResolutionVerdict::AbductivelyOpen {
                        minimal_premise: format!(
                            "{good_sites} of {total} callers guard `{callee}()` against None/null, but line {line} dereferences it directly; can `{callee}()` return None/null here?"
                        ),
                        boundary_symbol: callee.clone(),
                    },
                    thin_slice_lines: vec![line],
                });
            }
        }
    }

    for (key, bad_sites) in untried_callers {
        let good_sites = try_wrapped_callers.get(&key).map(Vec::len).unwrap_or(0);
        let callee = &key.1;
        let total = good_sites + bad_sites.len();
        if good_sites >= 3 && total >= 4 && good_sites * 5 >= total * 4 && bad_sites.len() <= 3 {
            for (file_path, function, line) in bad_sites {
                outliers.push(ResolvedAssumption {
                    file_path,
                    function,
                    line,
                    source: AssumptionSource::MayBeliefOutlier,
                    predicate: format!(
                        "`{callee}()` wrapped in try/catch ({good_sites}/{total} callers wrap it)"
                    ),
                    verdict: ResolutionVerdict::AbductivelyOpen {
                        minimal_premise: format!(
                            "{good_sites} of {total} callers wrap `{callee}()` in a try/catch block, but line {line} calls it unguarded; can `{callee}()` throw an unhandled exception here?"
                        ),
                        boundary_symbol: format!("try:{callee}"),
                    },
                    thin_slice_lines: vec![line],
                });
            }
        }
    }
    outliers
}

/// D2: Detect unawaited calls to unambiguously `async` repo-defined functions whose returned
/// coroutine/Promise is completely discarded (not `await`ed, returned, stored, chained, or passed).
pub(crate) fn mine_unawaited_async_calls(cone: &LocalConeIndex) -> Vec<ResolvedAssumption> {
    // Track async/sync definition counts plus defining file/class for unique async methods
    // so bare method names (`initialize`, `delete_by_id`, `onFinish`, `destroy_binding`) never
    // collide with unrelated classes, third-party libraries, callbacks, or context-manager locals.
    // For JS/TS, an `async` function with 0 `await`s and no non-const returned expression executes
    // completely synchronously (e.g. `export const handleError = async (e) => { toast.info(e); }`),
    // whereas Python `async def` coroutines NEVER execute at all unless awaited.
    let is_genuinely_async = |f: &RvsdgFunction| -> bool {
        if !f.is_async {
            return false;
        }
        if f.language == "python" {
            return true;
        }
        !f.awaited_nodes.is_empty()
            || f.return_nodes
                .iter()
                .any(|&(rid, _, _)| !matches!(f.node(rid).op, RvsdgOp::Const(_)))
    };

    let mut def_counts: HashMap<(&str, &str), (usize, usize, usize)> = HashMap::new();
    let mut unique_async_method_origin: HashMap<(&str, &str), (&str, &str)> = HashMap::new();
    for (file, ir) in &cone.files {
        for f in &ir.functions {
            let entry = def_counts
                .entry((f.language.as_str(), f.name.as_str()))
                .or_insert((0, 0, 0));
            if is_genuinely_async(f) {
                if let Some((cls, _)) = f.qual_name.rsplit_once('.') {
                    entry.1 += 1;
                    unique_async_method_origin
                        .entry((f.language.as_str(), f.name.as_str()))
                        .or_insert((file.as_str(), cls));
                } else {
                    entry.0 += 1;
                }
            } else {
                entry.2 += 1;
            }
        }
    }

    let is_shadowed_stdlib_name = |name: &str| -> bool {
        name.len() < 4
            || name.starts_with("__")
            || matches!(
                name,
                "init"
                    | "main"
                    | "close"
                    | "stop"
                    | "start"
                    | "handle"
                    | "render"
                    | "mount"
                    | "setup"
                    | "dispose"
                    | "cleanup"
                    | "reset"
                    | "refresh"
                    | "reload"
                    | "mkdir"
                    | "cancel"
                    | "read"
                    | "write"
                    | "send"
                    | "recv"
                    | "open"
                    | "flush"
                    | "wait"
                    | "poll"
                    | "emit"
                    | "push"
                    | "pop"
                    | "delete"
                    | "remove"
                    | "update"
                    | "clear"
                    | "copy"
                    | "get"
                    | "set"
                    | "put"
                    | "post"
                    | "patch"
                    | "fetch"
                    | "load"
                    | "dump"
                    | "parse"
                    | "run"
                    | "exec"
                    | "execute"
                    | "apply"
                    | "call"
                    | "check"
                    | "verify"
                    | "validate"
                    | "connect"
                    | "disconnect"
                    | "subscribe"
                    | "unsubscribe"
                    | "publish"
                    | "register"
                    | "unregister"
                    | "create"
                    | "build"
                    | "encode"
                    | "decode"
                    | "format"
                    | "search"
                    | "match"
                    | "find"
                    | "count"
                    | "index"
                    | "items"
                    | "keys"
                    | "values"
            )
    };

    let mut findings = Vec::new();
    for (rel, ir) in &cone.files {
        let mut same_file_async_free: HashSet<&str> = HashSet::new();
        let mut same_class_async_methods: HashMap<&str, HashSet<&str>> = HashMap::new();
        for f in &ir.functions {
            if is_genuinely_async(f) {
                if let Some((cls, _)) = f.qual_name.rsplit_once('.') {
                    same_class_async_methods
                        .entry(cls)
                        .or_default()
                        .insert(f.name.as_str());
                } else {
                    same_file_async_free.insert(f.name.as_str());
                }
            }
        }
        let imported_locals: HashSet<&str> = ir
            .imports
            .iter()
            .map(|imp| imp.local_name.as_str())
            .collect();

        for func in &ir.functions {
            let is_py = func.language == "python";
            let is_ts = matches!(func.language.as_str(), "typescript" | "javascript");
            if !is_py && !is_ts {
                continue;
            }
            if is_ts && !func.is_async {
                continue;
            }

            let owner_class = func.qual_name.rsplit_once('.').map(|(c, _)| c);
            let used = collect_value_consumers(func);
            for node in &func.nodes {
                let RvsdgOp::Call {
                    callee, receiver, ..
                } = &node.op
                else {
                    continue;
                };
                if is_shadowed_stdlib_name(callee) || used.contains(&node.id) {
                    continue;
                }
                let Some(&(async_free, async_method, sync_any)) =
                    def_counts.get(&(func.language.as_str(), callee.as_str()))
                else {
                    continue;
                };
                if sync_any > 0 {
                    continue;
                }

                let resolved_async = match receiver {
                    None => {
                        // Free call `foo()`: must be defined async in this file OR explicitly
                        // imported here (never a bare-name collision with an unimported module).
                        same_file_async_free.contains(callee.as_str())
                            || (async_free >= 1 && imported_locals.contains(callee.as_str()))
                    }
                    Some(rid) => match &func.node(*rid).op {
                        // `self.foo()` / `this.foo()`: require `foo` to actually be an `async`
                        // method on the same class (avoids instance callable fields like `self._cb()`).
                        op if is_self_or_this_op(op) => owner_class.is_some_and(|cls| {
                            same_class_async_methods
                                .get(cls)
                                .is_some_and(|ms| ms.contains(callee.as_str()))
                        }),
                        // Calling a callback parameter (`onFinish()`) or context-manager binding
                        // (`with ... as destroy_binding: destroy_binding()`) is not a repo def.
                        RvsdgOp::Param { .. } => false,
                        RvsdgOp::Unknown(s) if s.starts_with("ctx_entered_") => false,
                        // External receiver `obj.foo()`: require a unique repo-wide async method
                        // whose defining class or module is actually in this file or imported here.
                        _ => {
                            async_method == 1
                                && callee.len() >= 10
                                && unique_async_method_origin
                                    .get(&(func.language.as_str(), callee.as_str()))
                                    .is_some_and(|&(def_file, def_cls)| {
                                        if def_file == rel.as_str() {
                                            return true;
                                        }
                                        let def_stem = std::path::Path::new(def_file)
                                            .file_stem()
                                            .and_then(|s| s.to_str())
                                            .unwrap_or("");
                                        ir.imports.iter().any(|imp| {
                                            imp.local_name == def_cls
                                                || imp.imported_name == def_cls
                                                || (!def_stem.is_empty()
                                                    && def_stem.len() >= 4
                                                    && imp.module_spec.contains(def_stem))
                                        })
                                    })
                        }
                    },
                };
                if !resolved_async {
                    continue;
                }
                findings.push(ResolvedAssumption {
                    file_path: rel.clone(),
                    function: func.qual_name.clone(),
                    line: node.line,
                    source: AssumptionSource::NecessaryPrecondition,
                    predicate: format!(
                        "async call `{callee}()` at line {} is awaited, returned, or scheduled",
                        node.line
                    ),
                    verdict: ResolutionVerdict::AbductivelyOpen {
                        minimal_premise: format!(
                            "`{callee}()` is an `async` function, but line {} in `{}` discards its returned Promise/coroutine without `await`, `return`, `.catch()`, or scheduling (e.g. `create_task`/`Promise.all`). Is this a missing `await` bug?",
                            node.line, func.qual_name
                        ),
                        boundary_symbol: format!("unawaited_async:{callee}"),
                    },
                    thin_slice_lines: vec![node.line],
                });
            }
        }
    }
    findings
}

/// S6: Detect dead defensive fallback branches (`>= 3` lines) whose condition checks nullability
/// of an SSA value already positively proven non-null (fresh literal/object or dominating guard)
/// or positively proven null (`Const(Null)`).
pub(crate) fn detect_s6_dead_defensive_branches(
    func: &RvsdgFunction,
    file_ir: &FileIr,
    cone: Option<&LocalConeIndex>,
) -> Vec<super::slop::StructuralSlopCandidate> {
    let callee_outcomes = build_scoped_callee_outcomes(file_ir, cone);
    detect_s6_dead_defensive_branches_cached(func, &callee_outcomes)
}

pub(crate) fn detect_s6_dead_defensive_branches_cached(
    func: &RvsdgFunction,
    callee_outcomes: &HashMap<String, Vec<OutcomeFact>>,
) -> Vec<super::slop::StructuralSlopCandidate> {
    let mut results = Vec::new();
    let mut seen_lines = HashSet::<usize>::new();

    // Map `(cond_node_id, negated) -> set of distinct lines strictly inside that branch`.
    let mut branch_lines: HashMap<(NodeId, bool), BTreeSet<usize>> = HashMap::new();
    for n in &func.nodes {
        for pc in &n.path_conds {
            if n.line != func.node(pc.cond).line {
                branch_lines
                    .entry((pc.cond, pc.negated))
                    .or_default()
                    .insert(n.line);
            }
        }
    }
    for &(_, ref pcs, rline) in &func.return_nodes {
        for pc in pcs {
            if rline != func.node(pc.cond).line {
                branch_lines
                    .entry((pc.cond, pc.negated))
                    .or_default()
                    .insert(rline);
            }
        }
    }
    for &(_, ref pcs, tline) in &func.throw_nodes {
        for pc in pcs {
            if tline != func.node(pc.cond).line {
                branch_lines
                    .entry((pc.cond, pc.negated))
                    .or_default()
                    .insert(tline);
            }
        }
    }

    for cond_node in &func.nodes {
        let (is_null_op, target) = match &cond_node.op {
            RvsdgOp::Unary {
                op: UnOp::IsNull | UnOp::IsStrictNull | UnOp::IsUndefined,
                arg,
            } => (true, *arg),
            RvsdgOp::Unary {
                op: UnOp::IsNotNull | UnOp::IsNotStrictNull | UnOp::IsNotUndefined,
                arg,
            } => (false, *arg),
            _ => continue,
        };

        let target_node = func.node(target);
        // In JS/TS, `=== undefined` and `=== null` both lower to `UnOp::IsNull`, so a dominating
        // `IsNull` check (e.g. `if (arg === undefined) return;`) does NOT prove a subsequent
        // `if (arg === null)` branch dead. Only flag fresh non-null literals/objects in JS/TS.
        let dominated_same_check = if matches!(func.language.as_str(), "typescript" | "javascript")
        {
            false
        } else {
            path_conds_guard_nonnull(func, &cond_node.path_conds, target, callee_outcomes)
        };
        let proven_nonnull_reason = match &target_node.op {
            RvsdgOp::ObjPack { .. } => Some(format!(
                "freshly constructed object/collection at line {}",
                target_node.line
            )),
            RvsdgOp::Const(c) if !c.is_nullish() && *c != ConstVal::Unknown => Some(format!(
                "non-null constant literal at line {}",
                target_node.line
            )),
            _ if dominated_same_check => {
                Some("already guarded non-null by an earlier dominating condition".to_string())
            }
            _ => None,
        };

        let Some(reason) = proven_nonnull_reason else {
            continue;
        };

        // For `IsNull`, the dead branch is `(cond, negated=false)`; for `IsNotNull`, `(cond, negated=true)`.
        let dead_negated = !is_null_op;
        let Some(lines_set) = branch_lines.get(&(cond_node.id, dead_negated)) else {
            continue;
        };
        if lines_set.len() < 3 || !seen_lines.insert(cond_node.line) {
            continue;
        }
        let first_dead = *lines_set.iter().next().unwrap_or(&cond_node.line);
        let last_dead = *lines_set.iter().next_back().unwrap_or(&cond_node.line);
        let dead_span = last_dead.saturating_sub(first_dead) + 1;
        if dead_span < 3 {
            continue;
        }
        let check_desc = if is_null_op {
            "null/None check"
        } else {
            "non-null check's else branch"
        };
        let target_key = s6_target_identity(func, target);
        results.push(super::slop::StructuralSlopCandidate {
            kind: super::slop::SlopKind::DeadDefensiveBranch,
            primary_file: func.file_path.clone(),
            primary_function: func.qual_name.clone(),
            primary_line: func.start_line,
            primary_end_line: func.end_line,
            secondary_file: None,
            secondary_function: None,
            secondary_line: Some(cond_node.line),
            secondary_end_line: Some(last_dead),
            related_files: Vec::new(),
            cluster_key: Some(format!(
                "s6:branch:{}::{}",
                if is_null_op { "null" } else { "nonnull" },
                target_key
            )),
            proof_fact: format!(
                "Redundant {check_desc} at line {} guards a dead fallback ({} lines, lines {first_dead}-{last_dead}): checked value is already {reason}",
                cond_node.line,
                lines_set.len()
            ),
            binary_question: format!(
                "At line {} in `{}` ({}:{}), a {check_desc} guards a {}-line branch (lines {first_dead}-{last_dead}), but static SSA analysis indicates the checked value is already {reason}. Is this a dead defensive fallback branch worth removing, or can the value actually be null/undefined here?",
                cond_node.line,
                func.qual_name,
                func.file_path,
                func.start_line,
                lines_set.len()
            ),
            score: 0.85,
        });
    }
    results
}

fn s6_target_identity(func: &RvsdgFunction, target: NodeId) -> String {
    s6_target_identity_depth(func, target, 0)
}

fn s6_target_identity_depth(func: &RvsdgFunction, target: NodeId, depth: usize) -> String {
    if depth >= 4 {
        return "expr".to_string();
    }
    match &func.node(target).op {
        RvsdgOp::Param { name, .. } => format!("param:{name}"),
        RvsdgOp::Unknown(name) => format!("var:{name}"),
        RvsdgOp::ObjGet { base, field, .. } => {
            format!(
                "field:{}.{field}",
                s6_target_identity_depth(func, *base, depth + 1)
            )
        }
        RvsdgOp::Call { callee, .. } => format!("call:{callee}"),
        RvsdgOp::ObjPack { fields } => {
            let mut keys: Vec<&str> = fields.iter().map(|(k, _)| k.as_str()).collect();
            keys.sort_unstable();
            format!("pack:{}", keys.join(","))
        }
        RvsdgOp::Const(c) => format!("const:{c:?}"),
        RvsdgOp::Unary { op, arg } => format!(
            "un:{op:?}({})",
            s6_target_identity_depth(func, *arg, depth + 1)
        ),
        RvsdgOp::Binary { op, lhs, rhs } => format!(
            "bin:{op:?}({},{})",
            s6_target_identity_depth(func, *lhs, depth + 1),
            s6_target_identity_depth(func, *rhs, depth + 1)
        ),
        RvsdgOp::IndexGet { base, index } => format!(
            "idx:{}[{}]",
            s6_target_identity_depth(func, *base, depth + 1),
            s6_target_identity_depth(func, *index, depth + 1)
        ),
        RvsdgOp::Slice { base, .. } => {
            format!("slice:{}", s6_target_identity_depth(func, *base, depth + 1))
        }
        RvsdgOp::Gamma {
            then_val, else_val, ..
        } => format!(
            "gamma({}|{})",
            s6_target_identity_depth(func, *then_val, depth + 1),
            s6_target_identity_depth(func, *else_val, depth + 1)
        ),
        RvsdgOp::Theta { init_val, .. } => format!(
            "theta({})",
            s6_target_identity_depth(func, *init_val, depth + 1)
        ),
        RvsdgOp::Effect { kind, .. } => format!("eff:{kind:?}"),
        RvsdgOp::EffectToken => "effect_token".to_string(),
    }
}

fn collect_value_consumers(func: &RvsdgFunction) -> HashSet<NodeId> {
    let mut used = HashSet::new();
    for &id in &func.awaited_nodes {
        used.insert(id);
    }
    for &(id, _, _) in &func.return_nodes {
        used.insert(id);
    }
    for &(id, _, _) in &func.throw_nodes {
        used.insert(id);
    }
    for sc in &func.safety_checks {
        used.insert(sc.target);
    }
    for n in &func.nodes {
        for pc in &n.path_conds {
            used.insert(pc.cond);
        }
        match &n.op {
            RvsdgOp::Unary { arg, .. } => {
                used.insert(*arg);
            }
            RvsdgOp::Binary { lhs, rhs, .. } => {
                used.insert(*lhs);
                used.insert(*rhs);
            }
            RvsdgOp::ObjPack { fields } => {
                for (_, v) in fields {
                    used.insert(*v);
                }
            }
            RvsdgOp::ObjGet { base, .. } => {
                used.insert(*base);
            }
            RvsdgOp::IndexGet { base, index } => {
                used.insert(*base);
                used.insert(*index);
            }
            RvsdgOp::Slice { base, start, end } => {
                used.insert(*base);
                if let Some(s) = start {
                    used.insert(*s);
                }
                if let Some(e) = end {
                    used.insert(*e);
                }
            }
            RvsdgOp::Call {
                receiver,
                args,
                kwargs,
                ..
            } => {
                if let Some(r) = receiver {
                    used.insert(*r);
                }
                for &a in args {
                    used.insert(a);
                }
                for (_, a) in kwargs {
                    used.insert(*a);
                }
            }
            RvsdgOp::Effect { args, .. } => {
                for &a in args {
                    used.insert(a);
                }
            }
            RvsdgOp::Gamma {
                cond,
                then_val,
                else_val,
                ..
            } => {
                used.insert(*cond);
                used.insert(*then_val);
                used.insert(*else_val);
            }
            RvsdgOp::Theta {
                cond,
                init_val,
                body_val,
                ..
            } => {
                used.insert(*cond);
                used.insert(*init_val);
                used.insert(*body_val);
            }
            RvsdgOp::EffectToken
            | RvsdgOp::Param { .. }
            | RvsdgOp::Const(_)
            | RvsdgOp::Unknown(_) => {}
        }
    }
    used
}

fn find_mutating_callee_in_try(func: &RvsdgFunction, try_guard: NodeId) -> Option<String> {
    let fpath_l = func.file_path.to_ascii_lowercase();
    if fpath_l.contains("/migrations/") || fpath_l.contains("\\migrations\\") {
        return None;
    }
    let fname_l = func.name.to_ascii_lowercase();
    if matches!(
        fname_l.as_str(),
        "close"
            | "aclose"
            | "cleanup"
            | "teardown"
            | "dispose"
            | "destroy"
            | "shutdown"
            | "finalize"
            | "stop"
            | "disconnect"
            | "upgrade"
            | "downgrade"
            | "__del__"
            | "__exit__"
            | "__aexit__"
    ) || fname_l.starts_with("cleanup_")
        || fname_l.starts_with("close_")
        || fname_l.starts_with("try_")
        || fname_l.starts_with("safe_")
        || fname_l.starts_with("best_effort")
    {
        return None;
    }

    for n in &func.nodes {
        let in_this_try = n
            .path_conds
            .iter()
            .any(|pc| pc.cond == try_guard && !pc.negated);
        if !in_this_try {
            continue;
        }
        let RvsdgOp::Call { callee, .. } = &n.op else {
            continue;
        };
        let cl = callee.to_ascii_lowercase();
        let is_cleanup_or_telemetry = cl.contains("close")
            || cl.contains("unlink")
            || cl.contains("cleanup")
            || cl.contains("telemetry")
            || cl.contains("track")
            || cl.contains("metric")
            || cl.contains("log")
            || cl.contains("debug")
            || cl.contains("warn")
            || cl.contains("trace")
            || cl.contains("analytics")
            || cl.contains("capture")
            || cl.contains("focus")
            || cl.contains("blur")
            || cl.contains("scroll")
            || cl.contains("cache");
        if is_cleanup_or_telemetry {
            continue;
        }
        let is_mutation_verb = matches!(
            cl.as_str(),
            "write_text"
                | "write_bytes"
                | "writefile"
                | "writefilesync"
                | "save"
                | "insert"
                | "upsert"
                | "delete"
                | "commit"
                | "execute"
                | "put"
                | "post"
                | "patch"
                | "publish"
                | "persist"
                | "upload"
                | "checkpoint"
                | "rename"
                | "chmod"
                | "chown"
                | "charge"
                | "transfer"
                | "submit"
                | "enqueue"
        ) || cl.starts_with("save_")
            || cl.starts_with("write_")
            || cl.starts_with("update_")
            || cl.starts_with("upsert_")
            || cl.starts_with("insert_")
            || cl.starts_with("delete_")
            || cl.starts_with("persist_")
            || cl.starts_with("commit_")
            || cl.starts_with("publish_")
            || cl.starts_with("send_")
            || cl.starts_with("upsert")
            || cl.starts_with("persist");
        if is_mutation_verb {
            return Some(callee.clone());
        }
    }
    None
}

fn is_infallible_builtin_callee(name: &str) -> bool {
    matches!(
        name,
        "getattr"
            | "hasattr"
            | "setattr"
            | "find"
            | "querySelector"
            | "strip"
            | "lstrip"
            | "rstrip"
            | "trim"
            | "trimStart"
            | "trimEnd"
            | "split"
            | "join"
            | "replace"
            | "replaceAll"
            | "slice"
            | "substring"
            | "keys"
            | "values"
            | "entries"
            | "items"
            | "toString"
            | "filter"
            | "map"
            | "reduce"
            | "stringify"
            | "readdirSync"
            | "resolve"
            | "format"
            | "encode"
            | "decode"
            | "lower"
            | "upper"
            | "toLowerCase"
            | "toUpperCase"
            | "append"
            | "push"
            | "extend"
            | "update"
            | "copy"
            | "startswith"
            | "endswith"
            | "startsWith"
            | "endsWith"
            | "includes"
            | "indexOf"
            | "lastIndexOf"
            | "isArray"
            | "isinstance"
            | "dict"
            | "list"
            | "tuple"
            | "set"
            | "Date"
            | "object"
            | "string"
            | "number"
            | "boolean"
            | "array"
            | "literal"
            | "optional"
            | "nullable"
            | "record"
            | "union"
            | "enum"
    )
}

fn node_has_value_use(func: &RvsdgFunction, target: NodeId) -> bool {
    if func.awaited_nodes.contains(&target)
        || func.return_nodes.iter().any(|&(id, _, _)| id == target)
        || func.throw_nodes.iter().any(|&(id, _, _)| id == target)
    {
        return true;
    }
    func.nodes.iter().any(|n| {
        n.path_conds.iter().any(|pc| pc.cond == target)
            || match &n.op {
                RvsdgOp::Unary { arg, .. } => *arg == target,
                RvsdgOp::Binary { lhs, rhs, .. } => *lhs == target || *rhs == target,
                RvsdgOp::ObjPack { fields } => fields.iter().any(|(_, v)| *v == target),
                RvsdgOp::ObjGet { base, .. } => *base == target,
                RvsdgOp::IndexGet { base, index } => *base == target || *index == target,
                RvsdgOp::Slice { base, start, end } => {
                    *base == target || *start == Some(target) || *end == Some(target)
                }
                RvsdgOp::Call {
                    receiver,
                    args,
                    kwargs,
                    ..
                } => {
                    *receiver == Some(target)
                        || args.contains(&target)
                        || kwargs.iter().any(|(_, v)| *v == target)
                }
                RvsdgOp::Effect { args, .. } => args.contains(&target),
                RvsdgOp::Gamma {
                    cond,
                    then_val,
                    else_val,
                    ..
                } => *cond == target || *then_val == target || *else_val == target,
                RvsdgOp::Theta {
                    cond,
                    init_val,
                    body_val,
                    ..
                } => *cond == target || *init_val == target || *body_val == target,
                _ => false,
            }
    })
}

fn resource_is_safely_managed(
    func: &RvsdgFunction,
    res_node: NodeId,
    acquire_line: usize,
    label: &str,
) -> bool {
    // Collect both `res_node` AND the actual acquisition `Call` node at `acquire_line`
    // (for `conn = pool.acquire()`, `res_node` may be `pool` while `conn` is the Call node).
    let mut tracked_ids: HashSet<NodeId> = HashSet::new();
    tracked_ids.insert(res_node);
    let mut is_void_signal_connect = false;
    let mut is_persistent_attr_open = false;
    for n in &func.nodes {
        if n.line == acquire_line
            && let RvsdgOp::Call {
                callee, receiver, ..
            } = &n.op
            && matches!(
                callee.as_str(),
                "acquire"
                    | "open"
                    | "connect"
                    | "create_connection"
                    | "createConnection"
                    | "openSync"
            )
        {
            tracked_ids.insert(n.id);
            // Event/signal subscriptions (`post_migrate.connect(handler, sender=self)`) have a
            // receiver and discard the return value completely — not a leaked connection handle!
            if callee == "connect" && receiver.is_some() && !node_has_value_use(func, n.id) {
                is_void_signal_connect = true;
            }
            // Opening a long-lived pool/client attribute on `self`/`this` (`self.pool.open()`)
            // with no return value used transfers lifecycle to the owning object, not this method.
            if callee == "open"
                && !node_has_value_use(func, n.id)
                && let Some(recv) = receiver
                && let RvsdgOp::ObjGet { base, .. } = &func.node(*recv).op
                && is_self_or_this_op(&func.node(*base).op)
            {
                is_persistent_attr_open = true;
            }
        }
    }
    if is_void_signal_connect || is_persistent_attr_open {
        return true;
    }
    // Propagate through up to 4 hops of Gamma merges (`if opened: try: content = self.open(...)`),
    // method-chaining transforms (`conn = conn.execution_options(...)`), and at most one wrapper
    // constructor hop (`file_obj = open(...)` -> Gamma -> `FileStorage(file_obj)` -> Gamma ->
    // `self.add(name, value)` or `return File(open(...))`) without transitively tainting multi-hop
    // arbitrary function calls.
    let mut raw_ids: HashSet<NodeId> = tracked_ids;
    let mut wrapped_ids: HashSet<NodeId> = HashSet::new();
    let is_non_owning_receiver_method = |callee: &str| {
        matches!(
            callee,
            "read"
                | "write"
                | "readline"
                | "readlines"
                | "writelines"
                | "flush"
                | "seek"
                | "tell"
                | "json"
                | "text"
                | "fetchall"
                | "fetchone"
                | "fetchmany"
                | "execute"
                | "executemany"
                | "send"
                | "recv"
                | "load"
                | "loads"
                | "dump"
                | "dumps"
                | "decode"
                | "encode"
        )
    };
    let is_resource_wrapper_callee = |callee: &str| {
        let is_pascal_ctor = callee
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_uppercase())
            && !matches!(
                callee,
                "DictReader"
                    | "DictWriter"
                    | "Reader"
                    | "Writer"
                    | "Scanner"
                    | "Parser"
                    | "Loader"
                    | "SafeLoader"
                    | "FullLoader"
                    | "Dumper"
                    | "SafeDumper"
                    | "Path"
                    | "PurePath"
            );
        is_pascal_ctor
            || matches!(
                callee,
                "new"
                    | "from"
                    | "from_file"
                    | "from_raw_fd"
                    | "fdopen"
                    | "wrap_file"
                    | "wrap_socket"
                    | "make_response"
                    | "open"
            )
    };
    for _ in 0..4 {
        let mut next_raw = Vec::new();
        let mut next_wrapped = Vec::new();
        for n in &func.nodes {
            match &n.op {
                RvsdgOp::Gamma {
                    then_val, else_val, ..
                } => {
                    if raw_ids.contains(then_val) || raw_ids.contains(else_val) {
                        next_raw.push(n.id);
                    } else if wrapped_ids.contains(then_val) || wrapped_ids.contains(else_val) {
                        next_wrapped.push(n.id);
                    }
                }
                RvsdgOp::Call {
                    callee,
                    receiver,
                    args,
                    kwargs,
                    ..
                } => {
                    if receiver.is_some_and(|r| raw_ids.contains(&r))
                        && !is_non_owning_receiver_method(callee.as_str())
                    {
                        next_raw.push(n.id);
                    } else if (receiver.is_some_and(|r| wrapped_ids.contains(&r))
                        && !is_non_owning_receiver_method(callee.as_str()))
                        || (is_resource_wrapper_callee(callee.as_str())
                            && (args.iter().any(|a| raw_ids.contains(a))
                                || kwargs.iter().any(|(_, v)| raw_ids.contains(v))))
                    {
                        next_wrapped.push(n.id);
                    }
                }
                _ => {}
            }
        }
        let before = (raw_ids.len(), wrapped_ids.len());
        raw_ids.extend(next_raw);
        wrapped_ids.extend(next_wrapped);
        if (raw_ids.len(), wrapped_ids.len()) == before {
            break;
        }
    }
    let mut tracked_ids = raw_ids;
    tracked_ids.extend(wrapped_ids);

    // 0. Consumed by a `with`/`async with` context manager (`func.awaited_nodes`)!
    if func.awaited_nodes.iter().any(|id| tracked_ids.contains(id)) {
        return true;
    }

    // 0b. Function unconditionally terminates the process after acquiring the resource
    //     (`raise SystemExit(...)`, `sys.exit(...)`, `os._exit(...)`, `process.exit(...)`)
    //     with empty path_conds and no normal return paths — OS immediately reclaims fds.
    let throws_unconditional_system_exit = func.throw_nodes.iter().any(|(tid, pcs, tline)| {
        pcs.is_empty()
            && *tline >= acquire_line
            && matches!(
                &func.node(*tid).op,
                RvsdgOp::Call { callee, .. } if callee == "SystemExit"
            )
    });
    let calls_unconditional_process_exit = func.nodes.iter().any(|n| {
        n.path_conds.is_empty()
            && n.line >= acquire_line
            && matches!(
                &n.op,
                RvsdgOp::Call {
                    callee, receiver, ..
                } if matches!(callee.as_str(), "exit" | "_exit")
                    && receiver.is_none_or(|r| matches!(
                        &func.node(r).op,
                        RvsdgOp::Unknown(name) if matches!(name.as_str(), "sys" | "os" | "process")
                    ))
            )
    });
    if func.return_nodes.is_empty()
        && (throws_unconditional_system_exit || calls_unconditional_process_exit)
    {
        return true;
    }

    // 1. Factory function returning the resource (directly or packed in a returned tuple/dict/object)
    //    or storing it onto `self`/`this` (`EffectKind::MutateObj`) transfers ownership to caller.
    for &(ret_id, _, _) in &func.return_nodes {
        if tracked_ids.contains(&ret_id) {
            return true;
        }
        if let RvsdgOp::ObjPack { fields } = &func.node(ret_id).op
            && fields.iter().any(|(_, v)| tracked_ids.contains(v))
        {
            return true;
        }
    }
    let fname_l = func.name.to_ascii_lowercase();
    if matches!(
        fname_l.as_str(),
        "acquire" | "_acquire" | "try_acquire" | "open" | "_open" | "connect" | "_connect"
    ) || ((fname_l.starts_with("get_connection")
        || fname_l.starts_with("create_connection")
        || fname_l.starts_with("acquire_")
        || fname_l.starts_with("open_")
        || fname_l.ends_with("_acquire")
        || fname_l.ends_with("_connection")
        || fname_l.ends_with("_open"))
        && !func.return_nodes.is_empty())
    {
        return true;
    }
    for node in &func.nodes {
        // Only check stored value positions (`args[1..]`), NOT the mutated receiver `args[0]`:
        // mutating an attribute on the resource itself (`conn.row_factory = sqlite3.Row`) does
        // NOT transfer ownership of `conn`!
        if let RvsdgOp::Effect {
            kind: super::EffectKind::MutateObj,
            args,
            ..
        } = &node.op
            && args.iter().skip(1).any(|a| tracked_ids.contains(a))
        {
            return true;
        }
        // Passed as an argument to an ownership-transfer / context-manager helper (`os.fdopen`,
        // `enter_context`, `wrap_file`, etc.) or stored onto `self`/`this` via a mutator method
        // (`self.add(name, FileStorage(file_obj))`, `self._files.append(f)`).
        if let RvsdgOp::Call {
            callee,
            receiver,
            args,
            kwargs,
            ..
        } = &node.op
            && (args.iter().any(|a| tracked_ids.contains(a))
                || kwargs.iter().any(|(_, v)| tracked_ids.contains(v)))
        {
            let is_ownership_helper = callee == "fdopen"
                || callee == "wrap_file"
                || callee.contains("enter_context")
                || callee.contains("callback")
                || callee.contains("close")
                || callee.contains("release")
                || callee.contains("register");
            let stored_on_self = matches!(
                callee.as_str(),
                "add"
                    | "append"
                    | "extend"
                    | "insert"
                    | "set"
                    | "push"
                    | "put"
                    | "store"
                    | "attach"
            ) && receiver.is_some_and(|r| {
                is_self_or_this_op(&func.node(r).op)
                    || matches!(
                        &func.node(r).op,
                        RvsdgOp::ObjGet { base, .. } if is_self_or_this_op(&func.node(*base).op)
                    )
            });
            if is_ownership_helper || stored_on_self {
                return true;
            }
        }
    }

    // 2. Check if `.close()` / `.release()` / `.disconnect()` / `.end()` / `.destroy()` is called
    //    inside a `finally_body` block!
    let tracked_keys: HashSet<ValueStructKey> = tracked_ids
        .iter()
        .map(|&id| value_struct_key(func, id))
        .collect();
    let is_cleanup_call = |n: &super::RvsdgNode| -> bool {
        if let RvsdgOp::Call {
            callee,
            receiver,
            args,
            ..
        } = &n.op
        {
            let cleanup_name = matches!(
                callee.as_str(),
                "close" | "aclose" | "release" | "disconnect" | "end" | "destroy" | "closeSync"
            );
            if !cleanup_name {
                return false;
            }
            if receiver.is_some_and(|r| {
                tracked_ids.contains(&r) || tracked_keys.contains(&value_struct_key(func, r))
            }) || args.iter().any(|a| {
                tracked_ids.contains(a) || tracked_keys.contains(&value_struct_key(func, *a))
            }) {
                return true;
            }
            // Also match receiver by variable name if lock/resource was re-looked up (`lock.release()`).
            if let Some(r) = receiver
                && let RvsdgOp::Unknown(rname) = &func.node(*r).op
                && rname == label
            {
                return true;
            }
        }
        false
    };

    let has_finally_cleanup = func.nodes.iter().any(|n| {
        n.line >= acquire_line
            && is_cleanup_call(n)
            && n.path_conds.iter().any(
                |pc| matches!(&func.node(pc.cond).op, RvsdgOp::Unknown(s) if s == "finally_body"),
            )
    });
    if has_finally_cleanup {
        return true;
    }

    // 3. Also treat `open()` / `connect()` as safe if it's inside a generator (`Yield`) where the
    //    contextmanager decorator owns the `finally` cleanup, or inside an `__enter__` method.
    if matches!(func.name.as_str(), "__enter__" | "__aenter__" | "__init__") {
        return true;
    }
    let cleanup_lines: Vec<usize> = func
        .nodes
        .iter()
        .filter(|n| n.line >= acquire_line && is_cleanup_call(n))
        .map(|n| n.line)
        .collect();
    if let Some(&first_cleanup) = cleanup_lines.first() {
        // Safe if there is NO early return/throw between acquisition and cleanup AND no non-pure calls
        // between them (tiny straight-line acquire -> cleanup).
        let has_early_exit = func
            .return_nodes
            .iter()
            .chain(func.throw_nodes.iter())
            .any(|&(_, _, l)| l > acquire_line && l < first_cleanup);
        if !has_early_exit && first_cleanup.saturating_sub(acquire_line) <= 3 {
            return true;
        }
    }
    false
}

pub(crate) fn is_self_or_this_op(op: &RvsdgOp) -> bool {
    matches!(
        op,
        RvsdgOp::Param { name, .. } if name == "self" || name == "this" || name == "cls"
    ) || matches!(op, RvsdgOp::Unknown(s) if s == "self" || s == "this" || s == "cls")
}

fn build_scoped_callee_outcomes(
    file_ir: &FileIr,
    cone: Option<&LocalConeIndex>,
) -> HashMap<String, Vec<OutcomeFact>> {
    // Scoped callee outcome resolution: prefer same-file functions and explicitly imported symbols
    // (deterministically preferring `imported_name` before `local_name` so aliased imports resolve cleanly).
    let mut callee_outcomes: HashMap<String, Vec<OutcomeFact>> = HashMap::new();
    for f in &file_ir.functions {
        if f.qual_name == f.name {
            let sum = super::summaries::FunctionSummary::from_rvsdg(f);
            callee_outcomes
                .entry(sum.name)
                .or_default()
                .extend(sum.outcomes);
        }
    }
    if let Some(c) = cone {
        let mut wanted: BTreeSet<&str> = BTreeSet::new();
        for imp in &file_ir.imports {
            wanted.insert(imp.imported_name.as_str());
            wanted.insert(imp.local_name.as_str());
        }
        let mut by_name: HashMap<&str, Vec<&super::summaries::FunctionSummary>> = HashMap::new();
        for sum in c.summaries.values() {
            if sum.language == file_ir.language
                && sum.qual_name == sum.name
                && wanted.contains(sum.name.as_str())
            {
                by_name.entry(sum.name.as_str()).or_default().push(sum);
            }
        }
        for imp in &file_ir.imports {
            if callee_outcomes.contains_key(&imp.local_name) {
                continue;
            }
            if let Some(resolved_file) = super::summaries::resolve_import_to_repo_file(
                &c.repo_root,
                &file_ir.file_path,
                &file_ir.language,
                &imp.module_spec,
            ) && let Some(sum) = c.summaries.values().find(|s| {
                s.file_path == resolved_file
                    && s.language == file_ir.language
                    && s.qual_name == s.name
                    && (s.name == imp.imported_name || s.name == imp.local_name)
                    && !s.outcomes.is_empty()
            }) {
                callee_outcomes.insert(imp.local_name.clone(), sum.outcomes.clone());
                continue;
            }
            let resolved = by_name
                .get(imp.imported_name.as_str())
                .filter(|sums| sums.len() == 1)
                .or_else(|| {
                    by_name
                        .get(imp.local_name.as_str())
                        .filter(|sums| sums.len() == 1)
                });
            if let Some(sums) = resolved
                && path_matches_module_spec(
                    &file_ir.file_path,
                    &sums[0].file_path,
                    &file_ir.language,
                    &imp.module_spec,
                )
            {
                callee_outcomes.insert(imp.local_name.clone(), sums[0].outcomes.clone());
            }
        }
    }
    callee_outcomes
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ValueStructKey {
    Node(NodeId),
    Field(Box<ValueStructKey>, String),
    Const(ConstVal),
}

fn value_struct_key(func: &RvsdgFunction, id: NodeId) -> ValueStructKey {
    fn build(func: &RvsdgFunction, id: NodeId, depth: u8) -> ValueStructKey {
        if depth >= 4 || id.0 >= func.nodes.len() {
            return ValueStructKey::Node(id);
        }
        match &func.node(id).op {
            RvsdgOp::ObjGet { base, field, .. } => {
                ValueStructKey::Field(Box::new(build(func, *base, depth + 1)), field.clone())
            }
            RvsdgOp::Const(c) => ValueStructKey::Const(c.clone()),
            _ => ValueStructKey::Node(id),
        }
    }
    build(func, id, 0)
}

fn build_search_calls_by_recv(func: &RvsdgFunction) -> HashMap<ValueStructKey, Vec<NodeId>> {
    let mut map: HashMap<ValueStructKey, Vec<NodeId>> = HashMap::new();
    for n in &func.nodes {
        if let RvsdgOp::Call {
            callee,
            receiver: Some(sr),
            ..
        } = &n.op
            && matches!(
                callee.as_str(),
                "indexOf" | "lastIndexOf" | "find" | "rfind"
            )
        {
            map.entry(value_struct_key(func, *sr))
                .or_default()
                .push(n.id);
        }
    }
    map
}

fn compute_base_facts(
    func: &RvsdgFunction,
    callee_outcomes: &HashMap<String, Vec<OutcomeFact>>,
    search_by_recv: &HashMap<ValueStructKey, Vec<NodeId>>,
    always_throws_free: &HashSet<&str>,
    always_throws_methods: &HashSet<&str>,
) -> Vec<ValueFact> {
    let mut facts: Vec<ValueFact> = Vec::with_capacity(func.nodes.len());
    let mut last_non_gamma_len: usize = 0;
    let mut gamma_refine_cache: HashMap<Vec<PathCond>, (HashMap<usize, ValueFact>, bool)> =
        HashMap::new();

    for node in &func.nodes {
        if !matches!(node.op, RvsdgOp::Gamma { .. }) {
            gamma_refine_cache.clear();
        }
        let fact = match &node.op {
            RvsdgOp::EffectToken => ValueFact::from_const(&ConstVal::Bool(true)),
            RvsdgOp::Param {
                name,
                default_val,
                type_nullable,
                type_can_be_null,
                type_can_be_undefined,
                ..
            } => {
                let def_null = matches!(default_val, Some(ConstVal::Null));
                let def_undef = matches!(default_val, Some(ConstVal::Undefined));
                let f = if *type_nullable || def_null || def_undef {
                    let mut f = ValueFact::unknown(Some(name.clone()), true);
                    f.nullability = NullState::MayBeNull;
                    let can_null = *type_can_be_null || def_null;
                    let can_undef = *type_can_be_undefined || def_undef;
                    // Only set optimistic flags on parameter annotations/defaults (never hard
                    // `not_null`/`not_undefined`), because JS callers can pass `null` to
                    // `f(x = undefined)` and TS `x?: unknown` includes `null`.
                    if can_null || can_undef {
                        f.opt_not_null = !can_null;
                        f.opt_not_undefined = !can_undef;
                    }
                    f
                } else {
                    // Non-nullable unannotated params default to `UnprovenNonNull` (suppresses
                    // speculative null-deref FPs, while NEVER refuting `if param is None:` as UNSAT).
                    ValueFact::unproven_nonnull(Some(name.clone()), true)
                };
                // Do NOT pin `f.str_tags` from a string default value (`mode: str = "fast"`):
                // callers can pass any string argument, not only the default literal.
                f
            }
            RvsdgOp::Const(c) => ValueFact::from_const(c),
            RvsdgOp::Unknown(name) => {
                let mut f = ValueFact::unproven_nonnull(Some(name.clone()), true);
                if name.starts_with("nonneg_") {
                    f.is_int = true;
                    f.interval = IntInterval {
                        lo: Some(0),
                        hi: None,
                    };
                }
                f
            }
            RvsdgOp::Unary { op, arg } => match op {
                UnOp::Len => ValueFact {
                    nullability: NullState::MustBeNonNull,
                    not_null: true,
                    not_undefined: true,
                    opt_not_null: true,
                    opt_not_undefined: true,
                    is_int: true,
                    interval: IntInterval {
                        lo: Some(0),
                        hi: None,
                    },
                    nonzero: false,
                    non_empty: true,
                    is_empty_collection: false,
                    str_tags: None,
                    proven_in_maps: BTreeSet::new(),
                    from_unmodeled_boundary: false,
                    boundary_origin: None,
                    concrete_witness_origin: None,
                },
                UnOp::Neg => {
                    let a = &facts[arg.0];
                    let interval = IntInterval {
                        lo: a.interval.hi.and_then(i64::checked_neg),
                        hi: a.interval.lo.and_then(i64::checked_neg),
                    };
                    ValueFact {
                        nullability: NullState::MustBeNonNull,
                        not_null: true,
                        not_undefined: true,
                        opt_not_null: true,
                        opt_not_undefined: true,
                        is_int: a.is_int,
                        interval,
                        nonzero: a.nonzero,
                        non_empty: true,
                        is_empty_collection: false,
                        str_tags: None,
                        proven_in_maps: BTreeSet::new(),
                        from_unmodeled_boundary: a.from_unmodeled_boundary,
                        boundary_origin: a.boundary_origin.clone(),
                        concrete_witness_origin: None,
                    }
                }
                UnOp::BitNot => {
                    let a = &facts[arg.0];
                    let interval = match (a.interval.lo, a.interval.hi) {
                        (Some(lo), Some(hi)) if lo == hi => IntInterval::exact(!lo),
                        _ => IntInterval::top(),
                    };
                    ValueFact {
                        nullability: NullState::MustBeNonNull,
                        not_null: true,
                        not_undefined: true,
                        opt_not_null: true,
                        opt_not_undefined: true,
                        is_int: true,
                        interval,
                        nonzero: !interval.contains(0),
                        non_empty: true,
                        is_empty_collection: false,
                        str_tags: None,
                        proven_in_maps: BTreeSet::new(),
                        from_unmodeled_boundary: a.from_unmodeled_boundary,
                        boundary_origin: a.boundary_origin.clone(),
                        concrete_witness_origin: None,
                    }
                }
                UnOp::UnaryPlus => {
                    let a = &facts[arg.0];
                    ValueFact {
                        nullability: NullState::MustBeNonNull,
                        not_null: true,
                        not_undefined: true,
                        opt_not_null: true,
                        opt_not_undefined: true,
                        is_int: a.is_int,
                        interval: a.interval,
                        nonzero: a.is_int && a.nonzero,
                        non_empty: true,
                        is_empty_collection: false,
                        str_tags: None,
                        proven_in_maps: BTreeSet::new(),
                        from_unmodeled_boundary: a.from_unmodeled_boundary,
                        boundary_origin: a.boundary_origin.clone(),
                        concrete_witness_origin: None,
                    }
                }
                UnOp::TypeOf => ValueFact {
                    nullability: NullState::MustBeNonNull,
                    not_null: true,
                    not_undefined: true,
                    opt_not_null: true,
                    opt_not_undefined: true,
                    is_int: false,
                    interval: IntInterval::top(),
                    nonzero: false,
                    non_empty: true,
                    is_empty_collection: false,
                    str_tags: None,
                    proven_in_maps: BTreeSet::new(),
                    from_unmodeled_boundary: false,
                    boundary_origin: None,
                    concrete_witness_origin: None,
                },
                UnOp::Not
                | UnOp::IsNull
                | UnOp::IsNotNull
                | UnOp::IsStrictNull
                | UnOp::IsNotStrictNull
                | UnOp::IsUndefined
                | UnOp::IsNotUndefined
                | UnOp::Truthy => ValueFact {
                    nullability: NullState::MustBeNonNull,
                    not_null: true,
                    not_undefined: true,
                    opt_not_null: true,
                    opt_not_undefined: true,
                    is_int: true,
                    interval: IntInterval {
                        lo: Some(0),
                        hi: Some(1),
                    },
                    nonzero: false,
                    non_empty: true,
                    is_empty_collection: false,
                    str_tags: None,
                    proven_in_maps: BTreeSet::new(),
                    from_unmodeled_boundary: false,
                    boundary_origin: None,
                    concrete_witness_origin: None,
                },
            },
            RvsdgOp::Binary { op, lhs, rhs } => {
                let l = &facts[lhs.0];
                let r = &facts[rhs.0];
                match op {
                    BinOp::Or | BinOp::NullCoalesce => {
                        let mut joined = l.join(r);
                        if r.nullability == NullState::MustBeNonNull {
                            joined.mark_nonnull();
                        } else if r.nullability == NullState::UnprovenNonNull
                            && joined.nullability == NullState::MayBeNull
                        {
                            joined.nullability = NullState::UnprovenNonNull;
                            joined.opt_not_null = true;
                            joined.opt_not_undefined = true;
                        }
                        joined
                    }
                    BinOp::And => {
                        let mut joined = l.join(r);
                        if l.nullability == NullState::MustBeNull {
                            joined.nullability = NullState::MustBeNull;
                        }
                        joined
                    }
                    BinOp::Add => {
                        let interval = IntInterval {
                            lo: l
                                .interval
                                .lo
                                .zip(r.interval.lo)
                                .and_then(|(a, b)| a.checked_add(b)),
                            hi: l
                                .interval
                                .hi
                                .zip(r.interval.hi)
                                .and_then(|(a, b)| a.checked_add(b)),
                        };
                        ValueFact {
                            nullability: NullState::MustBeNonNull,
                            not_null: true,
                            not_undefined: true,
                            opt_not_null: true,
                            opt_not_undefined: true,
                            is_int: l.is_int && r.is_int,
                            interval,
                            nonzero: !interval.contains(0),
                            non_empty: l.non_empty || r.non_empty,
                            is_empty_collection: false,
                            str_tags: None,
                            proven_in_maps: BTreeSet::new(),
                            from_unmodeled_boundary: l.from_unmodeled_boundary
                                || r.from_unmodeled_boundary,
                            boundary_origin: l
                                .boundary_origin
                                .clone()
                                .or_else(|| r.boundary_origin.clone()),
                            concrete_witness_origin: None,
                        }
                    }
                    BinOp::Sub => {
                        let interval = IntInterval {
                            lo: l
                                .interval
                                .lo
                                .zip(r.interval.hi)
                                .and_then(|(a, b)| a.checked_sub(b)),
                            hi: l
                                .interval
                                .hi
                                .zip(r.interval.lo)
                                .and_then(|(a, b)| a.checked_sub(b)),
                        };
                        ValueFact {
                            nullability: NullState::MustBeNonNull,
                            not_null: true,
                            not_undefined: true,
                            opt_not_null: true,
                            opt_not_undefined: true,
                            is_int: l.is_int && r.is_int,
                            interval,
                            nonzero: !interval.contains(0),
                            non_empty: true,
                            is_empty_collection: false,
                            str_tags: None,
                            proven_in_maps: BTreeSet::new(),
                            from_unmodeled_boundary: l.from_unmodeled_boundary
                                || r.from_unmodeled_boundary,
                            boundary_origin: l
                                .boundary_origin
                                .clone()
                                .or_else(|| r.boundary_origin.clone()),
                            concrete_witness_origin: None,
                        }
                    }
                    BinOp::Mul => {
                        let interval =
                            match (l.interval.lo, l.interval.hi, r.interval.lo, r.interval.hi) {
                                (Some(ll), Some(lh), Some(rl), Some(rh)) => {
                                    match (
                                        ll.checked_mul(rl),
                                        ll.checked_mul(rh),
                                        lh.checked_mul(rl),
                                        lh.checked_mul(rh),
                                    ) {
                                        (Some(p1), Some(p2), Some(p3), Some(p4)) => IntInterval {
                                            lo: Some(p1.min(p2).min(p3).min(p4)),
                                            hi: Some(p1.max(p2).max(p3).max(p4)),
                                        },
                                        _ => IntInterval::top(),
                                    }
                                }
                                _ => IntInterval::top(),
                            };
                        ValueFact {
                            nullability: NullState::MustBeNonNull,
                            not_null: true,
                            not_undefined: true,
                            opt_not_null: true,
                            opt_not_undefined: true,
                            is_int: l.is_int && r.is_int,
                            interval,
                            nonzero: !interval.contains(0),
                            non_empty: false,
                            is_empty_collection: false,
                            str_tags: None,
                            proven_in_maps: BTreeSet::new(),
                            from_unmodeled_boundary: l.from_unmodeled_boundary
                                || r.from_unmodeled_boundary,
                            boundary_origin: l
                                .boundary_origin
                                .clone()
                                .or_else(|| r.boundary_origin.clone()),
                            concrete_witness_origin: None,
                        }
                    }
                    BinOp::BitAnd
                    | BinOp::BitOr
                    | BinOp::BitXor
                    | BinOp::Shl
                    | BinOp::Shr
                    | BinOp::UShr
                    | BinOp::Pow => {
                        let is_js = matches!(func.language.as_str(), "javascript" | "typescript");
                        let exact_val =
                            match (l.interval.lo, l.interval.hi, r.interval.lo, r.interval.hi) {
                                (Some(a), Some(a2), Some(b), Some(b2)) if a == a2 && b == b2 => {
                                    match op {
                                        BinOp::BitAnd => Some(if is_js {
                                            ((a as i32) & (b as i32)) as i64
                                        } else {
                                            a & b
                                        }),
                                        BinOp::BitOr => Some(if is_js {
                                            ((a as i32) | (b as i32)) as i64
                                        } else {
                                            a | b
                                        }),
                                        BinOp::BitXor => Some(if is_js {
                                            ((a as i32) ^ (b as i32)) as i64
                                        } else {
                                            a ^ b
                                        }),
                                        BinOp::Shl => {
                                            if is_js {
                                                Some(
                                                    ((a as i32).wrapping_shl((b as u32) & 31))
                                                        as i64,
                                                )
                                            } else if a == 0 && b >= 0 {
                                                Some(0)
                                            } else if (0..63).contains(&b) {
                                                let wide = (a as i128) << (b as u32);
                                                i64::try_from(wide).ok()
                                            } else {
                                                None
                                            }
                                        }
                                        BinOp::Shr => {
                                            if is_js {
                                                Some(
                                                    ((a as i32).wrapping_shr((b as u32) & 31))
                                                        as i64,
                                                )
                                            } else if (0..64).contains(&b) {
                                                a.checked_shr(b as u32)
                                            } else {
                                                None
                                            }
                                        }
                                        BinOp::UShr if is_js => {
                                            Some(((a as u32).wrapping_shr((b as u32) & 31)) as i64)
                                        }
                                        BinOp::Pow if (0..=62).contains(&b) => {
                                            a.checked_pow(b as u32)
                                        }
                                        _ => None,
                                    }
                                }
                                _ => None,
                            };
                        let interval = exact_val
                            .map(IntInterval::exact)
                            .unwrap_or_else(IntInterval::top);
                        ValueFact {
                            nullability: NullState::MustBeNonNull,
                            not_null: true,
                            not_undefined: true,
                            opt_not_null: true,
                            opt_not_undefined: true,
                            is_int: !matches!(op, BinOp::Pow)
                                || (l.is_int && r.is_int && r.interval.is_non_negative()),
                            interval,
                            nonzero: !interval.contains(0),
                            non_empty: true,
                            is_empty_collection: false,
                            str_tags: None,
                            proven_in_maps: BTreeSet::new(),
                            from_unmodeled_boundary: l.from_unmodeled_boundary
                                || r.from_unmodeled_boundary,
                            boundary_origin: l
                                .boundary_origin
                                .clone()
                                .or_else(|| r.boundary_origin.clone()),
                            concrete_witness_origin: None,
                        }
                    }
                    BinOp::Div | BinOp::Mod | BinOp::Other => ValueFact {
                        nullability: NullState::MustBeNonNull,
                        not_null: true,
                        not_undefined: true,
                        opt_not_null: true,
                        opt_not_undefined: true,
                        is_int: false,
                        interval: IntInterval::top(),
                        nonzero: false,
                        non_empty: true,
                        is_empty_collection: false,
                        str_tags: None,
                        proven_in_maps: BTreeSet::new(),
                        from_unmodeled_boundary: l.from_unmodeled_boundary
                            || r.from_unmodeled_boundary,
                        boundary_origin: l
                            .boundary_origin
                            .clone()
                            .or_else(|| r.boundary_origin.clone()),
                        concrete_witness_origin: None,
                    },
                    BinOp::Eq
                    | BinOp::Ne
                    | BinOp::Lt
                    | BinOp::Le
                    | BinOp::Gt
                    | BinOp::Ge
                    | BinOp::In
                    | BinOp::NotIn => ValueFact {
                        nullability: NullState::MustBeNonNull,
                        not_null: true,
                        not_undefined: true,
                        opt_not_null: true,
                        opt_not_undefined: true,
                        is_int: true,
                        interval: IntInterval {
                            lo: Some(0),
                            hi: Some(1),
                        },
                        nonzero: false,
                        non_empty: true,
                        is_empty_collection: false,
                        str_tags: None,
                        proven_in_maps: BTreeSet::new(),
                        from_unmodeled_boundary: false,
                        boundary_origin: None,
                        concrete_witness_origin: None,
                    },
                }
            }
            RvsdgOp::ObjPack { fields } => ValueFact {
                nullability: NullState::MustBeNonNull,
                not_null: true,
                not_undefined: true,
                opt_not_null: true,
                opt_not_undefined: true,
                is_int: false,
                interval: IntInterval::top(),
                nonzero: !fields.is_empty(),
                non_empty: !fields.is_empty(),
                is_empty_collection: fields.is_empty(),
                str_tags: None,
                proven_in_maps: BTreeSet::new(),
                from_unmodeled_boundary: false,
                boundary_origin: None,
                concrete_witness_origin: None,
            },
            RvsdgOp::ObjGet {
                field,
                safe_default,
                ..
            } => {
                if *safe_default {
                    ValueFact::unknown(Some(field.clone()), true)
                } else {
                    ValueFact::unproven_nonnull(Some(field.clone()), true)
                }
            }
            RvsdgOp::IndexGet { .. } | RvsdgOp::Slice { .. } => {
                ValueFact::unproven_nonnull(None, true)
            }
            RvsdgOp::Call {
                callee,
                receiver,
                args,
                kwargs,
                ..
            } => {
                let py_looks_like_dom_or_xml =
                    super::summaries::py_find_looks_like_dom_or_xml(func, *receiver, kwargs);
                let is_neg1_search = if func.language == "python" {
                    matches!(callee.as_str(), "find" | "rfind") && !py_looks_like_dom_or_xml
                } else if matches!(func.language.as_str(), "typescript" | "javascript") {
                    matches!(
                        callee.as_str(),
                        "indexOf" | "lastIndexOf" | "findIndex" | "findLastIndex"
                    )
                } else {
                    false
                };
                if is_neg1_search {
                    // Check if the searched literal is guaranteed present in the receiver:
                    // (a) template literal receiver (`${resolved}/${component}`) containing the needle,
                    // (b) `Date.prototype.toISOString()` guaranteed to contain `'T'` and `'-'`.
                    let needle_str = args.first().and_then(|&a| match &func.node(a).op {
                        RvsdgOp::Const(ConstVal::Str(s)) if !s.is_empty() => Some(s.as_str()),
                        _ => None,
                    });
                    let guaranteed_present =
                        needle_str.is_some_and(|needle| match receiver.map(|r| &func.node(r).op) {
                            Some(RvsdgOp::ObjPack { fields }) => fields.iter().any(|(k, v)| {
                                k.starts_with("quasi_")
                                    && matches!(
                                        &func.node(*v).op,
                                        RvsdgOp::Const(ConstVal::Str(q)) if q.contains(needle)
                                    )
                            }),
                            Some(RvsdgOp::Call {
                                callee: rcallee, ..
                            }) if rcallee == "toISOString" => {
                                matches!(needle, "T" | "-")
                            }
                            _ => false,
                        });
                    ValueFact {
                        nullability: NullState::MustBeNonNull,
                        not_null: true,
                        not_undefined: true,
                        opt_not_null: true,
                        opt_not_undefined: true,
                        is_int: true,
                        interval: IntInterval {
                            lo: Some(if guaranteed_present { 0 } else { -1 }),
                            hi: None,
                        },
                        nonzero: false,
                        non_empty: true,
                        is_empty_collection: false,
                        str_tags: None,
                        proven_in_maps: BTreeSet::new(),
                        from_unmodeled_boundary: false,
                        boundary_origin: None,
                        concrete_witness_origin: (!guaranteed_present)
                            .then(|| format!("`{callee}()` returns -1 when not found")),
                    }
                } else if receiver.is_none()
                    && let Some(outcomes) = callee_outcomes.get(callee.as_str())
                {
                    let can_null = outcomes
                        .iter()
                        .any(|o| matches!(o, OutcomeFact::CanReturnNull));
                    let can_neg1 = outcomes
                        .iter()
                        .any(|o| matches!(o, OutcomeFact::CanReturnNegOne));
                    // Context-insensitive callee summaries (`CanReturnNull`) prove that *some*
                    // argument yields null, not necessarily the concrete arguments at this call
                    // site (e.g. a recursive sanitizer passed a non-null object literal). Route
                    // callee nullability through `OPEN(ψ)` rather than unconditional `SAT`.
                    let mut f = if can_null {
                        let mut f = ValueFact::unknown(Some(format!("{callee}()")), true);
                        f.nullability = NullState::MayBeNull;
                        f.concrete_witness_origin = Some(format!(
                            "callee `{callee}()` has a reachable `return None/null` path"
                        ));
                        f
                    } else {
                        ValueFact::unproven_nonnull(Some(format!("{callee}()")), false)
                    };
                    if can_neg1 {
                        // Do not clear `from_unmodeled_boundary` when `can_null` is also true —
                        // otherwise a `return -1` branch would falsely promote `DerefNonNull` to SAT!
                        if !can_null {
                            f.from_unmodeled_boundary = false;
                        }
                        f.is_int = true;
                        f.interval = IntInterval {
                            lo: Some(-1),
                            hi: None,
                        };
                        f.concrete_witness_origin = Some(format!(
                            "callee `{callee}()` has a reachable `return -1` path"
                        ));
                    }
                    f
                } else {
                    ValueFact::unproven_nonnull(Some(format!("{callee}()")), true)
                }
            }
            RvsdgOp::Effect { .. } => ValueFact::unproven_nonnull(None, true),
            RvsdgOp::Theta {
                init_val, body_val, ..
            } => {
                // Join loop init and body facts so e.g. `end_index = -1; for ...: end_index = s.rfind(...)`
                // retains `lo = Some(-1)` and can subsequently be refined by `if end_index != -1:`!
                if init_val.0 < facts.len() && body_val.0 < facts.len() {
                    let mut joined = facts[init_val.0].join(&facts[body_val.0]);
                    // Loop body may execute 0..N times with arbitrary mutations, so clear exact
                    // upper-bound / empty-collection / constant-tag precision.
                    joined.interval.hi = None;
                    joined.is_empty_collection = false;
                    joined.str_tags = None;
                    joined
                } else {
                    ValueFact::unproven_nonnull(None, true)
                }
            }
            RvsdgOp::Gamma {
                cond,
                then_val,
                else_val,
                then_effect,
                else_effect,
            } => {
                // Path-sensitive abstract join across `Gamma(cond, then_val, else_val)`:
                // refine `then_val` under `node.path_conds + then_branch_pcs` and `else_val`
                // under `node.path_conds + else_branch_pcs` before joining!
                let mut then_pcs = node.path_conds.clone();
                let mut else_pcs = node.path_conds.clone();
                if let Some((tp, ep)) = func.gamma_branch_pcs.get(&node.id) {
                    then_pcs.extend(tp.iter().copied());
                    else_pcs.extend(ep.iter().copied());
                } else {
                    then_pcs.push(PathCond {
                        cond: *cond,
                        negated: false,
                    });
                    else_pcs.push(PathCond {
                        cond: *cond,
                        negated: true,
                    });
                }
                let lookup_or_refine =
                    |pcs: &[PathCond],
                     cache: &mut HashMap<Vec<PathCond>, (HashMap<usize, ValueFact>, bool)>|
                     -> (RefinedFacts<'_>, bool) {
                        let cacheable = pcs.iter().all(|p| p.cond.0 < last_non_gamma_len);
                        if cacheable && let Some((overrides, unsat)) = cache.get(pcs) {
                            return (
                                RefinedFacts {
                                    base: &facts,
                                    overrides: overrides.clone(),
                                },
                                *unsat,
                            );
                        }
                        let (env, unsat) =
                            refine_env_for_path(func, &facts, pcs, callee_outcomes, search_by_recv);
                        if cacheable {
                            cache.insert(pcs.to_vec(), (env.overrides.clone(), unsat));
                        }
                        (env, unsat)
                    };
                let (then_env, mut then_unsat) =
                    lookup_or_refine(&then_pcs, &mut gamma_refine_cache);
                let (else_env, mut else_unsat) =
                    lookup_or_refine(&else_pcs, &mut gamma_refine_cache);
                // A branch whose final effect calls an `AlwaysThrows` (`: never` / `NoReturn`)
                // helper never reaches the post-branch merge (e.g. `catch { redirectOnError(); }`).
                if then_effect != else_effect {
                    let eff_throws = |eid: NodeId| {
                        matches!(
                            &func.node(eid).op,
                            RvsdgOp::Call { callee, receiver, .. }
                                if (receiver.is_none() && always_throws_free.contains(callee.as_str()))
                                    || (receiver.is_some_and(|r| is_self_or_this_op(&func.node(r).op))
                                        && always_throws_methods.contains(callee.as_str()))
                        )
                    };
                    if eff_throws(*else_effect) && !eff_throws(*then_effect) {
                        else_unsat = true;
                    } else if eff_throws(*then_effect) && !eff_throws(*else_effect) {
                        then_unsat = true;
                    }
                }

                if then_unsat && !else_unsat {
                    resolve_fact_under_path(func, *else_val, &else_pcs, &else_env, 0).into_owned()
                } else if else_unsat && !then_unsat {
                    resolve_fact_under_path(func, *then_val, &then_pcs, &then_env, 0).into_owned()
                } else {
                    let tf = resolve_fact_under_path(func, *then_val, &then_pcs, &then_env, 0);
                    let ef = resolve_fact_under_path(func, *else_val, &else_pcs, &else_env, 0);
                    let mut joined = tf.join(&ef);
                    // A loop-populated nullable/Option (`let mut x = None; for ... { x = Some(...) }`)
                    // depends on unmodeled collection/iteration invariants; never promote its
                    // 0-iteration exit branch into an unconditional formal `SAT` crash proof!
                    if func.loop_exit_gammas.contains(&node.id)
                        && joined.nullability == NullState::MayBeNull
                        && (tf.nullability != NullState::MustBeNull
                            || ef.nullability != NullState::MustBeNull)
                    {
                        joined.from_unmodeled_boundary = true;
                        joined.boundary_origin = None;
                    }
                    joined
                }
            }
        };
        let is_gamma = matches!(node.op, RvsdgOp::Gamma { .. });
        facts.push(fact);
        if !is_gamma {
            last_non_gamma_len = facts.len();
        }
    }
    facts
}

/// Sparse copy-on-write overlay over `base: &[ValueFact]` so path-condition refinement is
/// O(|path_conds|) instead of cloning the entire `Vec<ValueFact>` (O(V)) per Gamma/SafetyCheck!
struct RefinedFacts<'a> {
    base: &'a [ValueFact],
    overrides: HashMap<usize, ValueFact>,
}

impl<'a> RefinedFacts<'a> {
    fn new(base: &'a [ValueFact]) -> Self {
        Self {
            base,
            overrides: HashMap::new(),
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.base.len()
    }

    #[inline]
    fn get(&self, idx: usize) -> &ValueFact {
        self.overrides.get(&idx).unwrap_or(&self.base[idx])
    }

    #[inline]
    fn get_mut(&mut self, idx: usize) -> &mut ValueFact {
        let base = self.base;
        self.overrides
            .entry(idx)
            .or_insert_with(|| base[idx].clone())
    }
}

fn refine_env_for_path<'a>(
    func: &RvsdgFunction,
    base: &'a [ValueFact],
    path_conds: &[PathCond],
    callee_outcomes: &HashMap<String, Vec<OutcomeFact>>,
    search_by_recv: &HashMap<ValueStructKey, Vec<NodeId>>,
) -> (RefinedFacts<'a>, bool) {
    let mut env = RefinedFacts::new(base);
    let mut unsat = false;
    for pc in path_conds {
        apply_cond(
            func,
            pc.cond,
            pc.negated,
            &mut env,
            &mut unsat,
            callee_outcomes,
            search_by_recv,
        );
    }
    // Disjunctive syllogism: `(A || B) && !A |- B` (e.g. `while (p === root || p.startsWith(`${root}/`)) { if (p === root) break; ... }`).
    let negated_ops: Vec<&RvsdgOp> = path_conds
        .iter()
        .filter(|pc| pc.negated && pc.cond.0 < func.nodes.len())
        .map(|pc| &func.node(pc.cond).op)
        .collect();
    if !negated_ops.is_empty() {
        for pc in path_conds {
            if !pc.negated
                && pc.cond.0 < func.nodes.len()
                && let RvsdgOp::Binary {
                    op: BinOp::Or,
                    lhs,
                    rhs,
                } = &func.node(pc.cond).op
            {
                if lhs.0 < func.nodes.len()
                    && negated_ops.iter().any(|op| *op == &func.node(*lhs).op)
                {
                    apply_cond(
                        func,
                        *rhs,
                        false,
                        &mut env,
                        &mut unsat,
                        callee_outcomes,
                        search_by_recv,
                    );
                } else if rhs.0 < func.nodes.len()
                    && negated_ops.iter().any(|op| *op == &func.node(*rhs).op)
                {
                    apply_cond(
                        func,
                        *lhs,
                        false,
                        &mut env,
                        &mut unsat,
                        callee_outcomes,
                        search_by_recv,
                    );
                }
            }
        }
    }
    (env, unsat)
}

const MAX_COND_DEPTH: usize = 32;

fn apply_cond(
    func: &RvsdgFunction,
    cond: NodeId,
    negated: bool,
    env: &mut RefinedFacts<'_>,
    unsat: &mut bool,
    callee_outcomes: &HashMap<String, Vec<OutcomeFact>>,
    search_by_recv: &HashMap<ValueStructKey, Vec<NodeId>>,
) {
    let mut visited = HashSet::new();
    apply_cond_rec(
        func,
        cond,
        negated,
        env,
        unsat,
        callee_outcomes,
        search_by_recv,
        0,
        &mut visited,
    );
}

#[allow(clippy::too_many_arguments)]
fn apply_cond_rec(
    func: &RvsdgFunction,
    cond: NodeId,
    negated: bool,
    env: &mut RefinedFacts<'_>,
    unsat: &mut bool,
    callee_outcomes: &HashMap<String, Vec<OutcomeFact>>,
    search_by_recv: &HashMap<ValueStructKey, Vec<NodeId>>,
    depth: usize,
    visited: &mut HashSet<(NodeId, bool)>,
) {
    if depth >= MAX_COND_DEPTH || cond.0 >= env.len() || !visited.insert((cond, negated)) {
        return;
    }
    match &func.node(cond).op {
        RvsdgOp::Unary { op: UnOp::Not, arg } => {
            apply_cond_rec(
                func,
                *arg,
                !negated,
                env,
                unsat,
                callee_outcomes,
                search_by_recv,
                depth + 1,
                visited,
            );
        }
        RvsdgOp::Unary {
            op: UnOp::BitNot,
            arg,
        } => {
            // In JS/TS, `~x` is truthy iff `x != -1` (`~(-1) === 0`), so `!!~idx` / `if (~idx)` guards `idx != -1`.
            if arg.0 < env.len() {
                let eff_op = if negated { BinOp::Eq } else { BinOp::Ne };
                refine_int_cmp(env.get_mut(arg.0), eff_op, -1, unsat);
            }
        }
        RvsdgOp::Unary {
            op: UnOp::IsNull,
            arg,
        } => {
            if arg.0 >= env.len() {
                return;
            }
            if negated {
                if env.get(arg.0).nullability == NullState::MustBeNull {
                    *unsat = true;
                }
                narrow_optional_chain_nonnull(func, *arg, env);
                let f = env.get_mut(arg.0);
                f.nullability = NullState::MustBeNonNull;
                f.not_null = true;
                f.not_undefined = true;
                f.opt_not_null = true;
                f.opt_not_undefined = true;
            } else {
                if env.get(arg.0).nullability == NullState::MustBeNonNull {
                    *unsat = true;
                }
                let f = env.get_mut(arg.0);
                f.nullability = NullState::MustBeNull;
                f.opt_not_null = false;
                f.opt_not_undefined = false;
            }
        }
        RvsdgOp::Unary {
            op: UnOp::IsNotNull,
            arg,
        } => {
            if arg.0 >= env.len() {
                return;
            }
            if !negated {
                if env.get(arg.0).nullability == NullState::MustBeNull {
                    *unsat = true;
                }
                narrow_optional_chain_nonnull(func, *arg, env);
                let f = env.get_mut(arg.0);
                f.nullability = NullState::MustBeNonNull;
                f.not_null = true;
                f.not_undefined = true;
                f.opt_not_null = true;
                f.opt_not_undefined = true;
            } else {
                if env.get(arg.0).nullability == NullState::MustBeNonNull {
                    *unsat = true;
                }
                let f = env.get_mut(arg.0);
                f.nullability = NullState::MustBeNull;
                f.opt_not_null = false;
                f.opt_not_undefined = false;
            }
        }
        RvsdgOp::Unary {
            op: UnOp::IsStrictNull | UnOp::IsNotStrictNull,
            arg,
        } => {
            if arg.0 >= env.len() {
                return;
            }
            let is_eq_null = matches!(
                &func.node(cond).op,
                RvsdgOp::Unary {
                    op: UnOp::IsStrictNull,
                    ..
                }
            ) ^ negated;
            if is_eq_null {
                // `x === null`: unsatisfiable only if `x` is already non-null or known `!== null`.
                if env.get(arg.0).nullability == NullState::MustBeNonNull || env.get(arg.0).not_null
                {
                    *unsat = true;
                }
                let f = env.get_mut(arg.0);
                f.nullability = NullState::MustBeNull;
                f.not_undefined = true;
                f.opt_not_undefined = true;
                f.opt_not_null = false;
            } else {
                // `x !== null`: proves `not_null`, NOT `not_undefined`. Upgrades to `MustBeNonNull`
                // iff `not_undefined` is proven, or recovers `UnprovenNonNull` iff `opt_not_undefined`
                // (e.g. `let x = null; if (flag) x = obj; if (x !== null) x.a;`), while still keeping
                // a subsequent `if (x === undefined)` reachable!
                if env.get(arg.0).nullability == NullState::MustBeNull
                    && env.get(arg.0).not_undefined
                {
                    *unsat = true;
                }
                let f = env.get_mut(arg.0);
                f.not_null = true;
                f.opt_not_null = true;
                if f.not_undefined {
                    f.nullability = NullState::MustBeNonNull;
                    narrow_optional_chain_nonnull(func, *arg, env);
                } else if f.opt_not_undefined && f.nullability != NullState::MustBeNull {
                    f.nullability = NullState::UnprovenNonNull;
                }
            }
        }
        RvsdgOp::Unary {
            op: UnOp::IsUndefined | UnOp::IsNotUndefined,
            arg,
        } => {
            if arg.0 >= env.len() {
                return;
            }
            let is_eq_undef = matches!(
                &func.node(cond).op,
                RvsdgOp::Unary {
                    op: UnOp::IsUndefined,
                    ..
                }
            ) ^ negated;
            if is_eq_undef {
                if env.get(arg.0).nullability == NullState::MustBeNonNull
                    || env.get(arg.0).not_undefined
                {
                    *unsat = true;
                }
                let f = env.get_mut(arg.0);
                f.nullability = NullState::MustBeNull;
                f.not_null = true;
                f.opt_not_null = true;
                f.opt_not_undefined = false;
            } else {
                // `x !== undefined`: proves `not_undefined`, and for an optional chain `a?.b !== undefined`
                // proves the chain base `a` is non-null (since `null?.b` and `undefined?.b` both yield `undefined`).
                if env.get(arg.0).nullability == NullState::MustBeNull && env.get(arg.0).not_null {
                    *unsat = true;
                }
                narrow_optional_chain_bases_nonnull(func, *arg, env);
                let f = env.get_mut(arg.0);
                f.not_undefined = true;
                f.opt_not_undefined = true;
                if f.not_null {
                    f.nullability = NullState::MustBeNonNull;
                    narrow_optional_chain_nonnull(func, *arg, env);
                } else if f.opt_not_null && f.nullability != NullState::MustBeNull {
                    f.nullability = NullState::UnprovenNonNull;
                }
            }
        }
        RvsdgOp::Binary { op, lhs, rhs } => {
            match op {
                BinOp::And if !negated => {
                    if env.get(cond.0).nullability == NullState::MustBeNull {
                        *unsat = true;
                    }
                    let fc = env.get_mut(cond.0);
                    fc.mark_nonnull();
                    fc.non_empty = true;
                    fc.nonzero = true;
                    apply_cond_rec(
                        func,
                        *lhs,
                        false,
                        env,
                        unsat,
                        callee_outcomes,
                        search_by_recv,
                        depth + 1,
                        visited,
                    );
                    apply_cond_rec(
                        func,
                        *rhs,
                        false,
                        env,
                        unsat,
                        callee_outcomes,
                        search_by_recv,
                        depth + 1,
                        visited,
                    );
                }
                BinOp::Or if negated => {
                    apply_cond_rec(
                        func,
                        *lhs,
                        true,
                        env,
                        unsat,
                        callee_outcomes,
                        search_by_recv,
                        depth + 1,
                        visited,
                    );
                    apply_cond_rec(
                        func,
                        *rhs,
                        true,
                        env,
                        unsat,
                        callee_outcomes,
                        search_by_recv,
                        depth + 1,
                        visited,
                    );
                }
                BinOp::Or | BinOp::NullCoalesce if !negated => {
                    // Truthiness guard on `const x = a ?? null; if (x) x.prop` or `const x = a || null; x ? x.prop : ...`.
                    if env.get(cond.0).nullability == NullState::MustBeNull {
                        *unsat = true;
                    }
                    let fc = env.get_mut(cond.0);
                    fc.mark_nonnull();
                    fc.non_empty = true;
                    fc.nonzero = true;
                }
                BinOp::Ge | BinOp::Gt | BinOp::Lt | BinOp::Le | BinOp::Eq | BinOp::Ne => {
                    let eff_op = if negated { negate_cmp(*op) } else { *op };
                    // Optional-chaining equality narrowing: `x?.field === non_null_val` (or negated
                    // `x?.field !== non_null_val || x.other`) proves `x` (and any chained optional bases) non-null!
                    if eff_op == BinOp::Eq {
                        let rhs_non_null = rhs.0 < env.len()
                            && env.get(rhs.0).nullability == NullState::MustBeNonNull;
                        let lhs_non_null = lhs.0 < env.len()
                            && env.get(lhs.0).nullability == NullState::MustBeNonNull;
                        if rhs_non_null {
                            narrow_optional_chain_nonnull(func, *lhs, env);
                        }
                        if lhs_non_null {
                            narrow_optional_chain_nonnull(func, *rhs, env);
                        }
                    }
                    // `typeof x?.prop === "string"` (or any non-"undefined" JS typeof tag) and
                    // `typeof x?.prop !== "undefined"` narrow both `x` and (when tag != "object") `x.prop`!
                    if matches!(eff_op, BinOp::Eq | BinOp::Ne) {
                        narrow_typeof_cmp(func, *lhs, *rhs, eff_op, env);
                        narrow_typeof_cmp(func, *rhs, *lhs, eff_op, env);
                        // String literal equality/inequality narrowing (`elif color_system == "auto": ... else:`):
                        // on `x == "lit"` narrow `str_tags` to `{"lit"}`; on `x != "lit"` remove `"lit"`!
                        for (var_id, lit_id) in [(*lhs, *rhs), (*rhs, *lhs)] {
                            if var_id.0 < env.len()
                                && let RvsdgOp::Const(ConstVal::Str(lit)) = &func.node(lit_id).op
                            {
                                let vf = env.get_mut(var_id.0);
                                if eff_op == BinOp::Eq {
                                    if vf.nullability == NullState::MustBeNull {
                                        *unsat = true;
                                    } else {
                                        let mut tags = BTreeSet::new();
                                        tags.insert(lit.clone());
                                        vf.str_tags = Some(tags);
                                        vf.mark_nonnull();
                                        vf.non_empty = !lit.is_empty();
                                    }
                                } else if let Some(tags) = vf.str_tags.as_mut() {
                                    tags.remove(lit);
                                    if tags.is_empty() {
                                        vf.str_tags = None;
                                    }
                                }
                            }
                        }
                    }
                    if lhs.0 < env.len()
                        && let RvsdgOp::Const(ConstVal::Int(k)) = &func.node(*rhs).op
                    {
                        refine_int_cmp(env.get_mut(lhs.0), eff_op, *k, unsat);
                        // Handle `len(xs) > 0`, `arr?.length > 0`, `len(xs) >= 1`, `len(xs) == 1`, `len(xs) != 0`!
                        if let Some((seq, is_optional_len)) = extract_len_target(func, *lhs)
                            && seq.0 < env.len()
                            && ((eff_op == BinOp::Gt && *k >= 0)
                                || (eff_op == BinOp::Ge && *k >= 1)
                                || (eff_op == BinOp::Eq && *k >= 1)
                                || (!is_optional_len && eff_op == BinOp::Ne && *k == 0))
                        {
                            let sf = env.get_mut(seq.0);
                            sf.non_empty = true;
                            if is_optional_len {
                                sf.mark_nonnull();
                                narrow_optional_chain_nonnull(func, seq, env);
                            }
                        }
                    } else if rhs.0 < env.len()
                        && let RvsdgOp::Const(ConstVal::Int(k)) = &func.node(*lhs).op
                    {
                        // Yoda comparisons: `-1 != idx`, `0 != divisor`, `0 < len(xs)`, `0 < arr?.length`.
                        let flipped = match eff_op {
                            BinOp::Lt => BinOp::Gt,
                            BinOp::Le => BinOp::Ge,
                            BinOp::Gt => BinOp::Lt,
                            BinOp::Ge => BinOp::Le,
                            other => other,
                        };
                        refine_int_cmp(env.get_mut(rhs.0), flipped, *k, unsat);
                        if let Some((seq, is_optional_len)) = extract_len_target(func, *rhs)
                            && seq.0 < env.len()
                            && ((flipped == BinOp::Gt && *k >= 0)
                                || (flipped == BinOp::Ge && *k >= 1)
                                || (flipped == BinOp::Eq && *k >= 1)
                                || (!is_optional_len && flipped == BinOp::Ne && *k == 0))
                        {
                            let sf = env.get_mut(seq.0);
                            sf.non_empty = true;
                            if is_optional_len {
                                sf.mark_nonnull();
                                narrow_optional_chain_nonnull(func, seq, env);
                            }
                        }
                    } else if lhs.0 < env.len() && rhs.0 < env.len() {
                        // Relational interval transfer: e.g. `start > prefix.rfind("}")` where
                        // `rhs.lo == Some(-1)` proves `start >= 0`!
                        let r_iv = env.get(rhs.0).interval;
                        let l_iv = env.get(lhs.0).interval;
                        match eff_op {
                            BinOp::Gt => {
                                if let Some(r_lo) = r_iv.lo {
                                    refine_int_cmp(env.get_mut(lhs.0), BinOp::Gt, r_lo, unsat);
                                }
                                if let Some(l_hi) = l_iv.hi {
                                    refine_int_cmp(env.get_mut(rhs.0), BinOp::Lt, l_hi, unsat);
                                }
                            }
                            BinOp::Ge => {
                                if let Some(r_lo) = r_iv.lo {
                                    refine_int_cmp(env.get_mut(lhs.0), BinOp::Ge, r_lo, unsat);
                                }
                                if let Some(l_hi) = l_iv.hi {
                                    refine_int_cmp(env.get_mut(rhs.0), BinOp::Le, l_hi, unsat);
                                }
                            }
                            BinOp::Lt => {
                                if let Some(r_hi) = r_iv.hi {
                                    refine_int_cmp(env.get_mut(lhs.0), BinOp::Lt, r_hi, unsat);
                                }
                                if let Some(l_lo) = l_iv.lo {
                                    refine_int_cmp(env.get_mut(rhs.0), BinOp::Gt, l_lo, unsat);
                                }
                            }
                            BinOp::Le => {
                                if let Some(r_hi) = r_iv.hi {
                                    refine_int_cmp(env.get_mut(lhs.0), BinOp::Le, r_hi, unsat);
                                }
                                if let Some(l_lo) = l_iv.lo {
                                    refine_int_cmp(env.get_mut(rhs.0), BinOp::Ge, l_lo, unsat);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                BinOp::In if !negated => {
                    if lhs.0 < env.len()
                        && let RvsdgOp::Unknown(map_name) = &func.node(*rhs).op
                    {
                        env.get_mut(lhs.0).proven_in_maps.insert(map_name.clone());
                    }
                }
                BinOp::NotIn if negated => {
                    if lhs.0 < env.len()
                        && let RvsdgOp::Unknown(map_name) = &func.node(*rhs).op
                    {
                        env.get_mut(lhs.0).proven_in_maps.insert(map_name.clone());
                    }
                }
                _ => {}
            }
        }
        RvsdgOp::Call {
            callee,
            receiver,
            args,
            ..
        } if !negated => {
            // Substring containment guards (`s.includes("?") ? s.indexOf("?") : ...`,
            // `s.startsWith(root + "/")` guarding `s.lastIndexOf("/")`) prove `>= 0` in O(1)
            // using precomputed `search_by_recv`!
            if matches!(
                callee.as_str(),
                "includes" | "contains" | "startsWith" | "startswith" | "endsWith" | "endswith"
            ) && let Some(guard_recv) = receiver
                && let Some(search_ids) = search_by_recv.get(&value_struct_key(func, *guard_recv))
            {
                let guard_arg0 = args.first().copied();
                let guard_arg0_key = guard_arg0.map(|a| value_struct_key(func, a));
                let mut guard_lits: Vec<&str> = Vec::new();
                if let Some(a0) = guard_arg0 {
                    match &func.node(a0).op {
                        RvsdgOp::Const(ConstVal::Str(s)) => guard_lits.push(s.as_str()),
                        RvsdgOp::ObjPack { fields } => {
                            for (k, v) in fields {
                                if k.starts_with("quasi_")
                                    && let RvsdgOp::Const(ConstVal::Str(s)) = &func.node(*v).op
                                {
                                    guard_lits.push(s.as_str());
                                }
                            }
                        }
                        _ => {}
                    }
                }
                for &sid in search_ids {
                    if sid.0 < env.len()
                        && let RvsdgOp::Call { args: sargs, .. } = &func.node(sid).op
                    {
                        let search_str = sargs.first().and_then(|&a| match &func.node(a).op {
                            RvsdgOp::Const(ConstVal::Str(s)) => Some(s.as_str()),
                            _ => None,
                        });
                        let literal_contains_needle = search_str.is_some_and(|needle| {
                            !needle.is_empty() && guard_lits.iter().any(|g| g.contains(needle))
                        });
                        let same_needle = sargs.first().copied() == guard_arg0
                            || (guard_arg0_key.is_some()
                                && sargs.first().map(|&a| value_struct_key(func, a))
                                    == guard_arg0_key)
                            || literal_contains_needle;
                        if same_needle && env.get(sid.0).interval.lo == Some(-1) {
                            let sf = env.get_mut(sid.0);
                            sf.interval.lo = Some(0);
                            if sf
                                .concrete_witness_origin
                                .as_deref()
                                .is_some_and(|s| s.contains("-1"))
                            {
                                sf.concrete_witness_origin = None;
                            }
                        }
                    }
                }
            }
            // Rust `opt.is_some()` / `res.is_ok()` narrows `receiver` to `MustBeNonNull`!
            if matches!(callee.as_str(), "is_some" | "is_ok")
                && let Some(recv) = receiver
                && recv.0 < env.len()
            {
                let f = env.get_mut(recv.0);
                f.mark_nonnull();
                f.non_empty = true;
            }
            // Built-in or summary-proven type-guard call (`isinstance(x, T)`, `is_dict(x)`,
            // `_is_frontmatter_mapping(x)`, `Array.isArray(x)`) narrows guarded arg to non-null!
            if matches!(
                callee.as_str(),
                "isinstance"
                    | "instanceof"
                    | "isPlainObject"
                    | "isArray"
                    | "isObject"
                    | "isString"
                    | "hasattr"
                    | "callable"
                    | "is_dict"
                    | "is_mapping"
                    | "is_list"
                    | "is_sequence"
            ) && let Some(&arg0) = args.first()
                && arg0.0 < env.len()
            {
                let f = env.get_mut(arg0.0);
                f.mark_nonnull();
                f.non_empty = true;
            }
            if receiver.is_none()
                && let Some(outcomes) = callee_outcomes.get(callee.as_str())
            {
                for o in outcomes {
                    if let OutcomeFact::GuardsParamNonNull(idx) = o
                        && let Some(&guarded) = args.get(*idx)
                        && guarded.0 < env.len()
                    {
                        let f = env.get_mut(guarded.0);
                        f.mark_nonnull();
                        f.non_empty = true;
                    }
                }
            }
            let fc = env.get_mut(cond.0);
            fc.mark_nonnull();
            fc.non_empty = true;
            fc.nonzero = true;
        }
        RvsdgOp::Call {
            callee,
            receiver: Some(recv),
            ..
        } if negated && matches!(callee.as_str(), "is_none" | "is_err") => {
            // Rust `!opt.is_none()` / `!res.is_err()` narrows `receiver` to `MustBeNonNull`!
            if recv.0 < env.len() {
                let f = env.get_mut(recv.0);
                f.nullability = NullState::MustBeNonNull;
                f.not_null = true;
                f.not_undefined = true;
                f.opt_not_null = true;
                f.opt_not_undefined = true;
                f.non_empty = true;
            }
        }
        RvsdgOp::Call { callee, args, .. }
            if negated
                && matches!(
                    callee.as_str(),
                    "isUndefined" | "isNil" | "isNull" | "isNullOrUndefined"
                ) =>
        {
            if let Some(&arg0) = args.first()
                && arg0.0 < env.len()
            {
                let f = env.get_mut(arg0.0);
                match callee.as_str() {
                    "isNil" | "isNullOrUndefined" => {
                        f.nullability = NullState::MustBeNonNull;
                        f.not_null = true;
                        f.not_undefined = true;
                        f.opt_not_null = true;
                        f.opt_not_undefined = true;
                        f.non_empty = true;
                    }
                    "isNull" => {
                        f.not_null = true;
                        f.opt_not_null = true;
                        if f.not_undefined {
                            f.nullability = NullState::MustBeNonNull;
                            f.non_empty = true;
                        } else if f.opt_not_undefined && f.nullability != NullState::MustBeNull {
                            f.nullability = NullState::UnprovenNonNull;
                        }
                    }
                    "isUndefined" => {
                        f.not_undefined = true;
                        f.opt_not_undefined = true;
                        if f.not_null {
                            f.nullability = NullState::MustBeNonNull;
                            f.non_empty = true;
                        } else if f.opt_not_null && f.nullability != NullState::MustBeNull {
                            f.nullability = NullState::UnprovenNonNull;
                        }
                    }
                    _ => {}
                }
            }
        }
        RvsdgOp::Gamma {
            cond: gcond,
            then_val,
            else_val,
            ..
        } if !negated => {
            if env.get(cond.0).nullability == NullState::MustBeNull {
                *unsat = true;
            }
            let fc = env.get_mut(cond.0);
            fc.mark_nonnull();
            fc.non_empty = true;
            fc.nonzero = true;
            // Correlated boolean/nullable flag implication:
            // - `Gamma(c, t, false|null|undefined)` is truthy => `c` MUST be true AND `t` is truthy!
            // - `Gamma(c, false|null|undefined, e)` is truthy => `c` MUST be false AND `e` is truthy!
            let else_falsy = matches!(
                func.node(*else_val).op,
                RvsdgOp::Const(ConstVal::Bool(false) | ConstVal::Null | ConstVal::Undefined)
            );
            let then_falsy = matches!(
                func.node(*then_val).op,
                RvsdgOp::Const(ConstVal::Bool(false) | ConstVal::Null | ConstVal::Undefined)
            );
            if else_falsy && !then_falsy && *gcond != cond {
                apply_cond_rec(
                    func,
                    *gcond,
                    false,
                    env,
                    unsat,
                    callee_outcomes,
                    search_by_recv,
                    depth + 1,
                    visited,
                );
                if matches!(
                    func.node(*then_val).op,
                    RvsdgOp::Unary { op: UnOp::Len, .. }
                ) {
                    apply_cond_rec(
                        func,
                        *then_val,
                        false,
                        env,
                        unsat,
                        callee_outcomes,
                        search_by_recv,
                        depth + 1,
                        visited,
                    );
                }
            } else if then_falsy && !else_falsy && *gcond != cond {
                apply_cond_rec(
                    func,
                    *gcond,
                    true,
                    env,
                    unsat,
                    callee_outcomes,
                    search_by_recv,
                    depth + 1,
                    visited,
                );
                if matches!(
                    func.node(*else_val).op,
                    RvsdgOp::Unary { op: UnOp::Len, .. }
                ) {
                    apply_cond_rec(
                        func,
                        *else_val,
                        false,
                        env,
                        unsat,
                        callee_outcomes,
                        search_by_recv,
                        depth + 1,
                        visited,
                    );
                }
            }
        }
        RvsdgOp::Unary { op: UnOp::Len, arg } if !negated => {
            // Truthy length (`if (audienceClaim?.length)` / `if len(xs):`) proves the container
            // (and any optional-chaining bases) is non-null and non-empty!
            if arg.0 < env.len() {
                if env.get(arg.0).nullability == NullState::MustBeNull {
                    *unsat = true;
                }
                narrow_optional_chain_nonnull(func, *arg, env);
                let f = env.get_mut(arg.0);
                f.mark_nonnull();
                f.non_empty = true;
            }
            let fc = env.get_mut(cond.0);
            fc.mark_nonnull();
            fc.nonzero = true;
        }
        RvsdgOp::Param { .. }
        | RvsdgOp::ObjGet { .. }
        | RvsdgOp::Const(_)
        | RvsdgOp::Unknown(_)
        | RvsdgOp::ObjPack { .. }
        | RvsdgOp::IndexGet { .. }
        | RvsdgOp::Slice { .. }
            if !negated =>
        {
            // Truthiness guard: `if x:` (or `!x || x.foo` or `x?.prop && x.prop`) guarantees `x`
            // (and any optional-chaining bases of `x`) is non-null, non-empty, and non-zero!
            if env.get(cond.0).nullability == NullState::MustBeNull {
                *unsat = true;
            }
            narrow_optional_chain_nonnull(func, cond, env);
            let fc = env.get_mut(cond.0);
            fc.mark_nonnull();
            fc.non_empty = true;
            fc.nonzero = true;
        }
        _ => {}
    }
}

fn path_conds_guard_nonnull(
    func: &RvsdgFunction,
    pcs: &[PathCond],
    target: NodeId,
    callee_outcomes: &HashMap<String, Vec<OutcomeFact>>,
) -> bool {
    pcs.iter()
        .any(|pc| cond_guards_target_nonnull(func, pc.cond, pc.negated, target, callee_outcomes))
}

fn cond_guards_target_nonnull(
    func: &RvsdgFunction,
    cond: NodeId,
    negated: bool,
    target: NodeId,
    callee_outcomes: &HashMap<String, Vec<OutcomeFact>>,
) -> bool {
    let mut visited = HashSet::new();
    cond_guards_target_nonnull_rec(
        func,
        cond,
        negated,
        target,
        callee_outcomes,
        0,
        &mut visited,
    )
}

fn cond_guards_target_nonnull_rec(
    func: &RvsdgFunction,
    cond: NodeId,
    negated: bool,
    target: NodeId,
    callee_outcomes: &HashMap<String, Vec<OutcomeFact>>,
    depth: usize,
    visited: &mut HashSet<(NodeId, bool)>,
) -> bool {
    if depth >= MAX_COND_DEPTH || cond.0 >= func.nodes.len() || !visited.insert((cond, negated)) {
        return false;
    }
    match &func.node(cond).op {
        RvsdgOp::Unary { op: UnOp::Not, arg } => cond_guards_target_nonnull_rec(
            func,
            *arg,
            !negated,
            target,
            callee_outcomes,
            depth + 1,
            visited,
        ),
        RvsdgOp::Unary {
            op: UnOp::IsNull,
            arg,
        } => negated && *arg == target,
        RvsdgOp::Unary {
            op: UnOp::IsNotNull,
            arg,
        } => !negated && *arg == target,
        RvsdgOp::Unary {
            op: UnOp::IsStrictNull,
            arg,
        } => {
            // Note: `a?.b !== null` does NOT guard `a` (since `null?.b === undefined !== null`),
            // so strict null checks only match `*arg == target`, never optional-chain bases.
            negated && *arg == target
        }
        RvsdgOp::Unary {
            op: UnOp::IsNotStrictNull,
            arg,
        } => !negated && *arg == target,
        RvsdgOp::Unary {
            op: UnOp::IsUndefined,
            arg,
        } => negated && (*arg == target || optional_chain_has_base(func, *arg, target)),
        RvsdgOp::Unary {
            op: UnOp::IsNotUndefined,
            arg,
        } => !negated && (*arg == target || optional_chain_has_base(func, *arg, target)),
        RvsdgOp::Gamma {
            cond: gcond,
            then_val,
            else_val,
            ..
        } if !negated => {
            let else_falsy = matches!(
                func.node(*else_val).op,
                RvsdgOp::Const(ConstVal::Bool(false) | ConstVal::Null | ConstVal::Undefined)
            );
            let then_falsy = matches!(
                func.node(*then_val).op,
                RvsdgOp::Const(ConstVal::Bool(false) | ConstVal::Null | ConstVal::Undefined)
            );
            if else_falsy && !then_falsy {
                cond_guards_target_nonnull_rec(
                    func,
                    *gcond,
                    false,
                    target,
                    callee_outcomes,
                    depth + 1,
                    visited,
                )
            } else if then_falsy && !else_falsy {
                cond_guards_target_nonnull_rec(
                    func,
                    *gcond,
                    true,
                    target,
                    callee_outcomes,
                    depth + 1,
                    visited,
                )
            } else {
                cond == target
            }
        }
        RvsdgOp::Unary { op: UnOp::Len, arg } if !negated => {
            *arg == target || optional_chain_has_base(func, *arg, target)
        }
        RvsdgOp::Binary {
            op: BinOp::Eq | BinOp::Ne,
            lhs,
            rhs,
        } => {
            let eff_eq =
                matches!(&func.node(cond).op, RvsdgOp::Binary { op: BinOp::Eq, .. }) ^ negated;
            let typeof_guards = |side: NodeId, other: NodeId| -> bool {
                matches!(
                    &func.node(side).op,
                    RvsdgOp::Unary {
                        op: UnOp::TypeOf,
                        arg,
                    } if *arg == target || optional_chain_has_base(func, *arg, target)
                ) && matches!(
                    &func.node(other).op,
                    RvsdgOp::Const(ConstVal::Str(tag))
                        if (eff_eq
                            && matches!(
                                tag.as_str(),
                                "string"
                                    | "number"
                                    | "boolean"
                                    | "function"
                                    | "symbol"
                                    | "bigint"
                            ))
                            || (!eff_eq && tag.as_str() == "undefined")
                )
            };
            typeof_guards(*lhs, *rhs) || typeof_guards(*rhs, *lhs)
        }
        RvsdgOp::Binary {
            op: BinOp::And,
            lhs,
            rhs,
        } if !negated => {
            cond_guards_target_nonnull_rec(
                func,
                *lhs,
                false,
                target,
                callee_outcomes,
                depth + 1,
                visited,
            ) || cond_guards_target_nonnull_rec(
                func,
                *rhs,
                false,
                target,
                callee_outcomes,
                depth + 1,
                visited,
            )
        }
        RvsdgOp::Binary {
            op: BinOp::Or,
            lhs,
            rhs,
        } if negated => {
            cond_guards_target_nonnull_rec(
                func,
                *lhs,
                true,
                target,
                callee_outcomes,
                depth + 1,
                visited,
            ) || cond_guards_target_nonnull_rec(
                func,
                *rhs,
                true,
                target,
                callee_outcomes,
                depth + 1,
                visited,
            )
        }
        RvsdgOp::Call {
            callee,
            receiver,
            args,
            ..
        } if !negated => {
            let recv_guard =
                matches!(callee.as_str(), "is_some" | "is_ok") && receiver == &Some(target);
            let builtin_guard = matches!(
                callee.as_str(),
                "isinstance"
                    | "instanceof"
                    | "isPlainObject"
                    | "isArray"
                    | "isObject"
                    | "isString"
                    | "hasattr"
                    | "callable"
                    | "is_dict"
                    | "is_mapping"
                    | "is_list"
                    | "is_sequence"
            ) && args.first() == Some(&target);
            let summary_guard = receiver.is_none()
                && callee_outcomes.get(callee.as_str()).is_some_and(|outs| {
                    outs.iter().any(|o| {
                        matches!(o, OutcomeFact::GuardsParamNonNull(idx) if args.get(*idx) == Some(&target))
                    })
                });
            recv_guard || builtin_guard || summary_guard || cond == target
        }
        RvsdgOp::Call {
            callee,
            receiver,
            args,
            ..
        } if negated => {
            (matches!(callee.as_str(), "is_none" | "is_err") && receiver == &Some(target))
                || (matches!(
                    callee.as_str(),
                    "isUndefined" | "isNil" | "isNull" | "isNullOrUndefined"
                ) && args.first() == Some(&target))
        }
        _ => !negated && cond == target,
    }
}

fn collect_cond_subnodes(func: &RvsdgFunction, id: NodeId, out: &mut HashSet<NodeId>, depth: u8) {
    if depth > 6 || id.0 >= func.nodes.len() || !out.insert(id) {
        return;
    }
    match &func.node(id).op {
        RvsdgOp::Unary { arg, .. } => collect_cond_subnodes(func, *arg, out, depth + 1),
        RvsdgOp::Binary { lhs, rhs, .. } => {
            collect_cond_subnodes(func, *lhs, out, depth + 1);
            collect_cond_subnodes(func, *rhs, out, depth + 1);
        }
        _ => {}
    }
}

fn negate_cmp(op: BinOp) -> BinOp {
    match op {
        BinOp::Eq => BinOp::Ne,
        BinOp::Ne => BinOp::Eq,
        BinOp::Lt => BinOp::Ge,
        BinOp::Le => BinOp::Gt,
        BinOp::Gt => BinOp::Le,
        BinOp::Ge => BinOp::Lt,
        other => other,
    }
}

fn extract_len_target(func: &RvsdgFunction, node: NodeId) -> Option<(NodeId, bool)> {
    if node.0 >= func.nodes.len() {
        return None;
    }
    match &func.node(node).op {
        RvsdgOp::Unary { op: UnOp::Len, arg } => Some((*arg, false)),
        RvsdgOp::Gamma {
            cond,
            then_val,
            else_val,
            ..
        } if matches!(
            func.node(*else_val).op,
            RvsdgOp::Const(ConstVal::Null | ConstVal::Undefined)
        ) && matches!(
            func.node(*cond).op,
            RvsdgOp::Unary {
                op: UnOp::IsNotNull,
                ..
            }
        ) =>
        {
            if let RvsdgOp::Unary { op: UnOp::Len, arg } = &func.node(*then_val).op {
                Some((*arg, true))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn optional_chain_has_base(func: &RvsdgFunction, start: NodeId, target: NodeId) -> bool {
    let mut cur = start;
    for _ in 0..6 {
        if cur.0 >= func.nodes.len() {
            break;
        }
        match &func.node(cur).op {
            RvsdgOp::Unary { op: UnOp::Len, arg } => {
                if *arg == target {
                    return true;
                }
                cur = *arg;
            }
            RvsdgOp::ObjGet {
                base,
                safe_default: true,
                ..
            } => {
                if *base == target {
                    return true;
                }
                cur = *base;
            }
            RvsdgOp::Gamma { cond, else_val, .. }
                if matches!(
                    func.node(*else_val).op,
                    RvsdgOp::Const(ConstVal::Null | ConstVal::Undefined)
                ) =>
            {
                if let RvsdgOp::Unary {
                    op: UnOp::IsNotNull,
                    arg,
                } = &func.node(*cond).op
                {
                    if *arg == target {
                        return true;
                    }
                    cur = *arg;
                } else {
                    break;
                }
            }
            _ => break,
        }
    }
    false
}

/// Walk ONLY the intermediate bases of an optional chain (`a?.b?.c !== undefined` proves `a` and
/// `a.b` are non-null, without claiming the leaf `a.b.c` is `!== null`).
fn narrow_optional_chain_bases_nonnull(
    func: &RvsdgFunction,
    start: NodeId,
    env: &mut RefinedFacts<'_>,
) {
    let mut cur = start;
    for _ in 0..6 {
        if cur.0 >= env.len() {
            break;
        }
        match &func.node(cur).op {
            RvsdgOp::ObjGet {
                base,
                safe_default: true,
                ..
            } => {
                if base.0 < env.len() {
                    env.get_mut(base.0).mark_nonnull();
                }
                cur = *base;
            }
            RvsdgOp::Gamma { cond, else_val, .. }
                if matches!(
                    func.node(*else_val).op,
                    RvsdgOp::Const(ConstVal::Null | ConstVal::Undefined)
                ) =>
            {
                if let RvsdgOp::Unary {
                    op: UnOp::IsNotNull,
                    arg,
                } = &func.node(*cond).op
                {
                    if arg.0 < env.len() {
                        env.get_mut(arg.0).mark_nonnull();
                    }
                    cur = *arg;
                } else {
                    break;
                }
            }
            _ => break,
        }
    }
}

/// Walk an optional-chaining expression (`a?.b?.c` or `a?.trim()`) and mark all intermediate
/// bases (and the leaf) as `MustBeNonNull`.
fn narrow_optional_chain_nonnull(func: &RvsdgFunction, start: NodeId, env: &mut RefinedFacts<'_>) {
    let mut cur = start;
    for _ in 0..6 {
        if cur.0 >= env.len() {
            break;
        }
        match &func.node(cur).op {
            RvsdgOp::Unary { op: UnOp::Len, arg } => {
                if arg.0 < env.len() {
                    env.get_mut(arg.0).mark_nonnull();
                }
                cur = *arg;
            }
            RvsdgOp::ObjGet {
                base,
                safe_default: true,
                ..
            } => {
                env.get_mut(cur.0).mark_nonnull();
                if base.0 < env.len() {
                    env.get_mut(base.0).mark_nonnull();
                }
                cur = *base;
            }
            RvsdgOp::Gamma { cond, else_val, .. }
                if matches!(
                    func.node(*else_val).op,
                    RvsdgOp::Const(ConstVal::Null | ConstVal::Undefined)
                ) =>
            {
                if let RvsdgOp::Unary {
                    op: UnOp::IsNotNull,
                    arg,
                } = &func.node(*cond).op
                {
                    env.get_mut(cur.0).mark_nonnull();
                    if arg.0 < env.len() {
                        env.get_mut(arg.0).mark_nonnull();
                    }
                    cur = *arg;
                } else {
                    break;
                }
            }
            _ => break,
        }
    }
}

/// Handle `typeof expr === "string"|"number"|...` and `typeof x?.prop !== "undefined"`.
fn narrow_typeof_cmp(
    func: &RvsdgFunction,
    expr_side: NodeId,
    const_side: NodeId,
    eff_op: BinOp,
    env: &mut RefinedFacts<'_>,
) {
    if expr_side.0 >= env.len() || const_side.0 >= env.len() {
        return;
    }
    let RvsdgOp::Unary {
        op: UnOp::TypeOf,
        arg,
    } = &func.node(expr_side).op
    else {
        return;
    };
    let RvsdgOp::Const(ConstVal::Str(tag)) = &func.node(const_side).op else {
        return;
    };
    if arg.0 >= env.len() {
        return;
    }
    match eff_op {
        BinOp::Eq => {
            let definitely_non_null_tag = matches!(
                tag.as_str(),
                "string" | "number" | "boolean" | "function" | "symbol" | "bigint"
            );
            let non_undefined_tag = definitely_non_null_tag || tag.as_str() == "object";
            if non_undefined_tag {
                narrow_optional_chain_bases_nonnull(func, *arg, env);
                let f = env.get_mut(arg.0);
                f.not_undefined = true;
                f.opt_not_undefined = true;
                if f.not_null {
                    f.nullability = NullState::MustBeNonNull;
                    narrow_optional_chain_nonnull(func, *arg, env);
                } else if f.opt_not_null && f.nullability != NullState::MustBeNull {
                    f.nullability = NullState::UnprovenNonNull;
                }
            }
            if definitely_non_null_tag {
                narrow_optional_chain_nonnull(func, *arg, env);
                let f = env.get_mut(arg.0);
                f.nullability = NullState::MustBeNonNull;
                f.not_null = true;
                f.not_undefined = true;
                f.opt_not_null = true;
                f.opt_not_undefined = true;
            }
        }
        BinOp::Ne if tag.as_str() == "undefined" => {
            // `typeof x !== "undefined"` proves `not_undefined` (and for `x?.prop`, proves `x`
            // is non-null since `null?.prop` and `undefined?.prop` both evaluate to `undefined`).
            narrow_optional_chain_bases_nonnull(func, *arg, env);
            let f = env.get_mut(arg.0);
            f.not_undefined = true;
            f.opt_not_undefined = true;
            if f.not_null {
                f.nullability = NullState::MustBeNonNull;
                narrow_optional_chain_nonnull(func, *arg, env);
            } else if f.opt_not_null && f.nullability != NullState::MustBeNull {
                f.nullability = NullState::UnprovenNonNull;
            }
        }
        _ => {}
    }
}

/// Correlated-condition Gamma resolution: when checking `target` under `path_conds`, if `target`
/// is a `Gamma(cond, then_val, else_val)` and `path_conds` already determines `cond` (e.g.
/// `if arm: xs = [] ... if arm: xs.append(v)`), select the corresponding branch value directly!
fn resolve_fact_under_path<'a>(
    func: &RvsdgFunction,
    target: NodeId,
    path_conds: &[PathCond],
    refined: &'a RefinedFacts<'a>,
    depth: u8,
) -> std::borrow::Cow<'a, ValueFact> {
    if target.0 >= refined.len() || target.0 >= func.nodes.len() {
        return std::borrow::Cow::Owned(ValueFact::unknown(None, true));
    }
    if depth >= 4 {
        return std::borrow::Cow::Borrowed(refined.get(target.0));
    }
    if refined.overrides.contains_key(&target.0) {
        return std::borrow::Cow::Borrowed(refined.get(target.0));
    }
    if let RvsdgOp::Gamma {
        cond,
        then_val,
        else_val,
        ..
    } = &func.node(target).op
        && let Some(truth) = cond_truth_in_path(func, *cond, path_conds)
    {
        let chosen = if truth { *then_val } else { *else_val };
        if chosen.0 < refined.len() {
            return resolve_fact_under_path(func, chosen, path_conds, refined, depth + 1);
        }
    }
    std::borrow::Cow::Borrowed(refined.get(target.0))
}

fn cond_truth_in_path(
    func: &RvsdgFunction,
    target_cond: NodeId,
    path_conds: &[PathCond],
) -> Option<bool> {
    for pc in path_conds {
        if let Some(v) = pc_implies_cond(func, pc.cond, pc.negated, target_cond, 0) {
            return Some(v);
        }
    }
    None
}

fn pc_implies_cond(
    func: &RvsdgFunction,
    pc_cond: NodeId,
    pc_negated: bool,
    target_cond: NodeId,
    depth: u8,
) -> Option<bool> {
    if depth > 4 || pc_cond.0 >= func.nodes.len() || target_cond.0 >= func.nodes.len() {
        return None;
    }
    if same_pure_cond(func, pc_cond, target_cond, 0) {
        return Some(!pc_negated);
    }
    match &func.node(pc_cond).op {
        RvsdgOp::Unary { op: UnOp::Not, arg } => {
            return pc_implies_cond(func, *arg, !pc_negated, target_cond, depth + 1);
        }
        RvsdgOp::Binary {
            op: BinOp::And,
            lhs,
            rhs,
        } if !pc_negated => {
            if let Some(v) = pc_implies_cond(func, *lhs, false, target_cond, depth + 1) {
                return Some(v);
            }
            return pc_implies_cond(func, *rhs, false, target_cond, depth + 1);
        }
        RvsdgOp::Binary {
            op: BinOp::Or,
            lhs,
            rhs,
        } if pc_negated => {
            if let Some(v) = pc_implies_cond(func, *lhs, true, target_cond, depth + 1) {
                return Some(v);
            }
            return pc_implies_cond(func, *rhs, true, target_cond, depth + 1);
        }
        RvsdgOp::Unary {
            op:
                pc_op @ (UnOp::IsNull
                | UnOp::IsNotNull
                | UnOp::IsStrictNull
                | UnOp::IsNotStrictNull
                | UnOp::IsUndefined
                | UnOp::IsNotUndefined),
            arg,
        } => {
            if let RvsdgOp::Unary {
                op: t_op,
                arg: targ,
            } = &func.node(target_cond).op
                && same_pure_cond(func, *arg, *targ, 0)
            {
                let is_exact_neg = matches!(
                    (pc_op, t_op),
                    (UnOp::IsNull, UnOp::IsNotNull)
                        | (UnOp::IsNotNull, UnOp::IsNull)
                        | (UnOp::IsStrictNull, UnOp::IsNotStrictNull)
                        | (UnOp::IsNotStrictNull, UnOp::IsStrictNull)
                        | (UnOp::IsUndefined, UnOp::IsNotUndefined)
                        | (UnOp::IsNotUndefined, UnOp::IsUndefined)
                );
                if is_exact_neg {
                    return Some(pc_negated);
                }
                let pc_is_nonnull = (*pc_op == UnOp::IsNull && pc_negated)
                    || (*pc_op == UnOp::IsNotNull && !pc_negated);
                if pc_is_nonnull {
                    return match t_op {
                        UnOp::IsStrictNull | UnOp::IsUndefined => Some(false),
                        UnOp::IsNotStrictNull | UnOp::IsNotUndefined => Some(true),
                        _ => None,
                    };
                }
                let pc_is_strict_null = (*pc_op == UnOp::IsStrictNull && !pc_negated)
                    || (*pc_op == UnOp::IsNotStrictNull && pc_negated);
                if pc_is_strict_null {
                    return match t_op {
                        UnOp::IsNull | UnOp::IsNotUndefined => Some(true),
                        UnOp::IsNotNull | UnOp::IsUndefined => Some(false),
                        _ => None,
                    };
                }
                let pc_is_undef = (*pc_op == UnOp::IsUndefined && !pc_negated)
                    || (*pc_op == UnOp::IsNotUndefined && pc_negated);
                if pc_is_undef {
                    return match t_op {
                        UnOp::IsNull | UnOp::IsNotStrictNull => Some(true),
                        UnOp::IsNotNull | UnOp::IsStrictNull => Some(false),
                        _ => None,
                    };
                }
            }
        }
        _ => {}
    }
    if let RvsdgOp::Unary { op: UnOp::Not, arg } = &func.node(target_cond).op {
        return pc_implies_cond(func, pc_cond, pc_negated, *arg, depth + 1).map(|v| !v);
    }
    None
}

fn same_pure_cond(func: &RvsdgFunction, a: NodeId, b: NodeId, depth: u8) -> bool {
    if a == b {
        return true;
    }
    if depth > 3 || a.0 >= func.nodes.len() || b.0 >= func.nodes.len() {
        return false;
    }
    match (&func.node(a).op, &func.node(b).op) {
        (RvsdgOp::Const(ca), RvsdgOp::Const(cb)) => ca == cb,
        (RvsdgOp::Unknown(na), RvsdgOp::Unknown(nb)) => na == nb,
        (
            RvsdgOp::Param {
                index: ia,
                name: na,
                ..
            },
            RvsdgOp::Param {
                index: ib,
                name: nb,
                ..
            },
        ) => ia == ib && na == nb,
        (RvsdgOp::Unary { op: oa, arg: aa }, RvsdgOp::Unary { op: ob, arg: ab }) => {
            oa == ob && same_pure_cond(func, *aa, *ab, depth + 1)
        }
        (
            RvsdgOp::Binary {
                op: oa,
                lhs: la,
                rhs: ra,
            },
            RvsdgOp::Binary {
                op: ob,
                lhs: lb,
                rhs: rb,
            },
        ) => {
            oa == ob
                && same_pure_cond(func, *la, *lb, depth + 1)
                && same_pure_cond(func, *ra, *rb, depth + 1)
        }
        (
            RvsdgOp::ObjGet {
                base: ba,
                field: fa,
                ..
            },
            RvsdgOp::ObjGet {
                base: bb,
                field: fb,
                ..
            },
        ) => fa == fb && same_pure_cond(func, *ba, *bb, depth + 1),
        _ => false,
    }
}

fn refine_int_cmp(fact: &mut ValueFact, op: BinOp, k: i64, unsat: &mut bool) {
    match op {
        BinOp::Ge => {
            fact.interval.lo = Some(fact.interval.lo.map_or(k, |l| l.max(k)));
            if k > 0 {
                fact.nonzero = true;
            }
        }
        BinOp::Gt => {
            if fact.is_int {
                match k.checked_add(1) {
                    Some(bound) => {
                        fact.interval.lo = Some(fact.interval.lo.map_or(bound, |l| l.max(bound)));
                    }
                    None => {
                        *unsat = true;
                    }
                }
            } else {
                // Float-safe bound: `p > 0` does NOT imply `p >= 1` (e.g. `0 < p < 1`).
                fact.interval.lo = Some(fact.interval.lo.map_or(k, |l| l.max(k)));
            }
            if k >= 0 {
                fact.nonzero = true;
            }
        }
        BinOp::Le => {
            fact.interval.hi = Some(fact.interval.hi.map_or(k, |h| h.min(k)));
            if k < 0 {
                fact.nonzero = true;
            }
        }
        BinOp::Lt => {
            if fact.is_int {
                match k.checked_sub(1) {
                    Some(bound) => {
                        fact.interval.hi = Some(fact.interval.hi.map_or(bound, |h| h.min(bound)));
                    }
                    None => {
                        *unsat = true;
                    }
                }
            } else {
                // Float-safe bound: `p < 1` does NOT imply `p <= 0`.
                fact.interval.hi = Some(fact.interval.hi.map_or(k, |h| h.min(k)));
            }
            if k <= 0 {
                fact.nonzero = true;
            }
        }
        BinOp::Eq => {
            fact.interval.lo = Some(fact.interval.lo.map_or(k, |l| l.max(k)));
            fact.interval.hi = Some(fact.interval.hi.map_or(k, |h| h.min(k)));
            if k != 0 {
                fact.nonzero = true;
            }
        }
        BinOp::Ne => {
            if k == 0 {
                fact.nonzero = true;
            }
            if k == -1
                && fact.is_int
                && (fact.interval.lo == Some(-1)
                    || fact
                        .concrete_witness_origin
                        .as_deref()
                        .is_some_and(|s| s.contains("-1")))
            {
                fact.interval.lo = Some(0);
            }
        }
        _ => {}
    }
    if fact.interval.is_non_negative()
        && fact
            .concrete_witness_origin
            .as_deref()
            .is_some_and(|s| s.contains("-1"))
    {
        fact.concrete_witness_origin = None;
    }
    if fact.interval.is_empty() {
        *unsat = true;
    }
}

fn is_explicitly_nullable_node(func: &RvsdgFunction, id: NodeId) -> bool {
    matches!(
        func.node(id).op,
        RvsdgOp::Param {
            type_nullable: true,
            ..
        } | RvsdgOp::ObjGet {
            safe_default: true,
            ..
        }
    )
}

/// Thin Slicing (Sridharan, Fink, Bodík, PLDI 2007): collect ONLY direct value-producer lines
/// feeding `target`, active guard lines in `path_conds`, PLUS any earlier early-return/throw
/// guard lines in the function that test `target` (prevents slice-truncation FPs like Vue's
/// `if (!scriptSetup) return ...`!).
fn extract_thin_slice_lines(
    func: &RvsdgFunction,
    target: NodeId,
    path_conds: &[PathCond],
) -> Vec<usize> {
    let mut lines = BTreeSet::new();
    let mut stack = vec![target];
    for pc in path_conds {
        stack.push(pc.cond);
    }
    // Include earlier early-exit (`return`/`throw`) guards that reference `target`!
    for &(_, ref exit_pcs, exit_line) in func.return_nodes.iter().chain(func.throw_nodes.iter()) {
        for pc in exit_pcs {
            let mentions_target = pc.cond == target
                || match &func.node(pc.cond).op {
                    RvsdgOp::Unary { arg, .. } => *arg == target,
                    RvsdgOp::Binary { lhs, rhs, .. } => *lhs == target || *rhs == target,
                    _ => false,
                };
            if mentions_target {
                lines.insert(func.node(pc.cond).line);
                lines.insert(exit_line);
            }
        }
    }
    let mut visited = BTreeSet::new();
    while let Some(id) = stack.pop() {
        if !visited.insert(id) || visited.len() > 32 {
            continue;
        }
        let n = func.node(id);
        lines.insert(n.line);
        match &n.op {
            RvsdgOp::Unary { arg, .. } => stack.push(*arg),
            RvsdgOp::Binary { lhs, rhs, .. } => {
                stack.push(*lhs);
                stack.push(*rhs);
            }
            RvsdgOp::ObjGet { base, .. } => stack.push(*base),
            RvsdgOp::IndexGet { base, index } => {
                stack.push(*base);
                stack.push(*index);
            }
            RvsdgOp::Gamma {
                cond,
                then_val,
                else_val,
                ..
            } => {
                stack.push(*cond);
                stack.push(*then_val);
                stack.push(*else_val);
            }
            _ => {}
        }
    }
    lines.into_iter().collect()
}
