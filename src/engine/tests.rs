//! Unit tests & 10-flagship real-world empirical benchmark for Phases 1–3 (`src/formal/`).

use super::aar::{
    AssumptionSource, ResolutionVerdict, mine_may_belief_outliers, resolve_function_assumptions,
};
use super::csc::compress_subsystem;
use super::lower_source_file;
use super::summaries::{FunctionSummary, LocalConeIndex};
use std::path::Path;

#[test]
fn phase1_mini_rvsdg_lowers_python_and_ts_and_proves_param_non_interference() {
    let py = r#"
def get_source(self, template):
    return _iter_loaders(self, template)

def _iter_loaders(self, template: str):
    loader = self.jinja_loader
    if loader is not None:
        return loader
    return None
"#;
    let ir = lower_source_file("flask/templating.py", py).unwrap();
    let iter = ir
        .functions
        .iter()
        .find(|f| f.name == "_iter_loaders")
        .unwrap();
    let sum = FunctionSummary::from_rvsdg(iter);
    assert_eq!(sum.param_names, vec!["self", "template"]);
    assert_eq!(
        sum.param_interferes,
        vec![true, false],
        "RVSDG backward non-interference must prove `template` never reaches BoundaryOut"
    );

    let ts = r#"
export function extractRuntimeProps(node: any, props: any, isProd: boolean) {
    if (!node) return props;
    return props.items;
}
"#;
    let ts_ir = lower_source_file("vue/compileScript.ts", ts).unwrap();
    let f = &ts_ir.functions[0];
    let ts_sum = FunctionSummary::from_rvsdg(f);
    assert_eq!(ts_sum.param_names, vec!["node", "props", "isProd"]);
    assert_eq!(
        ts_sum.param_interferes,
        vec![true, true, false],
        "RVSDG backward non-interference must prove `isProd` has zero interference"
    );
}

#[test]
fn phase2_csc_separates_accidental_slop_from_essential_domain_complexity() {
    // 1. Slop cluster: 2 internal pass-through / dict-echo wrappers + dead param + redundant guard + identical branches
    let slop_py = r#"
def process_order(order_id: str, amount: int, unused_flag: bool):
    bag = _pack_request(order_id, amount, unused_flag)
    return _dispatch_packed(bag)

def _pack_request(order_id, amount, unused_flag):
    return {"order_id": order_id, "amount": amount, "mode": "v2", "unused": unused_flag}

def _dispatch_packed(bag):
    oid = bag.get("order_id")
    amt = bag.get("amount")
    mode = bag.get("mode")
    if mode == "v2":
        res = amt + 0
    else:
        res = amt + 0
    return send_payment(oid, res)
"#;
    let slop_ir = lower_source_file("slop_order.py", slop_py).unwrap();
    let root = slop_ir
        .functions
        .iter()
        .find(|f| f.name == "process_order")
        .unwrap();
    let helpers: Vec<_> = slop_ir
        .functions
        .iter()
        .filter(|f| f.name != "process_order")
        .collect();
    let slop_cert = compress_subsystem(root, &helpers);
    assert!(
        slop_cert.slop_quotient >= 0.45,
        "expected >= 45% constructive compression on echo-chamber slop, got {:.1}%: {slop_cert:?}",
        slop_cert.slop_quotient * 100.0
    );
    assert!(slop_cert.deforested_fields >= 2, "{slop_cert:?}");
    assert!(
        slop_cert.dead_params.contains(&"unused_flag".to_string()),
        "{slop_cert:?}"
    );
    assert_eq!(slop_cert.inlined_wrappers.len(), 2, "{slop_cert:?}");

    // 2. Essential domain complexity (adapted from strix build_raw_request): every transform feeds observable output
    let essential_py = r#"
def build_raw_request(method: str, host: str, port: int, path: str, body: str):
    if not host:
        raise ValueError("invalid host")
    req_line = method.upper()
    cl = len(body)
    return emit_wire(req_line, host, port, path, cl, body)
"#;
    let ess_ir = lower_source_file("essential_http.py", essential_py).unwrap();
    let ess_cert = compress_subsystem(&ess_ir.functions[0], &[]);
    assert!(
        ess_cert.slop_quotient <= 0.10,
        "essential domain logic must have near-zero slop quotient, got {:.1}%: {ess_cert:?}",
        ess_cert.slop_quotient * 100.0
    );
    assert!(ess_cert.dead_params.is_empty());
}

#[test]
fn phase3_aar_resolves_sat_witness_unsat_guard_and_minimal_abduction() {
    let py = r#"
_FIELD_MAP = {"timestamp": "ts", "host": "h"}

class ModelField:
    def __init__(self, name: str):
        self.alias = name

def buggy_slice(text: str):
    idx = text.find(":")
    return text[:idx]

def safe_slice(text: str):
    idx = text.find(":")
    if idx >= 0:
        return text[:idx]
    return text

def safe_field_alias(field: ModelField):
    return field.alias.title()

def must_belief_contradiction(user):
    name = user.name
    if user is None:
        return ""
    return name

def open_dict_lookup(sort_by: str):
    return _FIELD_MAP[sort_by]

def safe_dict_lookup():
    key = "timestamp"
    return _FIELD_MAP[key]
"#;
    let ir = lower_source_file("aar_cases.py", py).unwrap();
    let get_fn = |name: &str| ir.functions.iter().find(|f| f.name == name).unwrap();

    // 1. SAT (ProvenViolated): unguarded `.find()` -> `-1` reaches `text[:idx]`
    let buggy = resolve_function_assumptions(get_fn("buggy_slice"), &ir, None);
    assert!(
        buggy
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "expected SAT ProvenViolated for unguarded find()->slice: {buggy:?}"
    );

    // 2. UNSAT (ProvenImpossible): guarded `if idx >= 0:` proves `-1` unreachable!
    let safe = resolve_function_assumptions(get_fn("safe_slice"), &ir, None);
    assert!(
        safe.iter()
            .all(|r| !matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "guarded `if idx >= 0` must kill -1 violation as UNSAT: {safe:?}"
    );

    // 3. UNSAT via constructor invariant (`ModelField.__init__` guarantees `self.alias` non-null!)
    let alias_res = resolve_function_assumptions(get_fn("safe_field_alias"), &ir, None);
    assert!(
        alias_res
            .iter()
            .all(|r| matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
        "constructor-guaranteed `field.alias` must be proven UNSAT: {alias_res:?}"
    );

    // 4. Engler A2 Must-Belief contradiction (`user.name` before `if user is None`)
    let contra = resolve_function_assumptions(get_fn("must_belief_contradiction"), &ir, None);
    assert!(
        contra.iter().any(|r| {
            r.source == AssumptionSource::MustBeliefContradiction
                && matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })
        }),
        "expected A2 MustBeliefContradiction for deref-before-null-check: {contra:?}"
    );

    // 5. Dillig Minimal Abduction (`OPEN(psi)`): unvalidated parameter `sort_by` indexing `_FIELD_MAP`
    let open = resolve_function_assumptions(get_fn("open_dict_lookup"), &ir, None);
    assert!(
        open.iter().any(|r| matches!(
            &r.verdict,
            ResolutionVerdict::AbductivelyOpen { minimal_premise, .. }
                if minimal_premise.contains("_FIELD_MAP") && minimal_premise.contains("sort_by")
        )),
        "expected Dillig minimal abductive premise on _FIELD_MAP[sort_by]: {open:?}"
    );

    // 6. UNSAT literal key: `_FIELD_MAP["timestamp"]` is mathematically safe!
    let safe_key = resolve_function_assumptions(get_fn("safe_dict_lookup"), &ir, None);
    assert!(
        safe_key
            .iter()
            .all(|r| matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
        "literal key in _FIELD_MAP must be UNSAT: {safe_key:?}"
    );
}

#[test]
fn phase3_real_world_pl_semantics_regressions() {
    // Python regressions: continue narrowing, try/finally non-dominance, guarded deref not contradicting
    // later null check, type-guard predicate summary, and `not xs or xs[0]` short-circuiting.
    let py_src = r#"
def _maybe_item(x):
    if x:
        return x
    return None

def _is_mapping(obj):
    return isinstance(obj, dict)

def loop_continue_narrowing(items):
    out = []
    for it in items:
        v = _maybe_item(it)
        if v is None:
            continue
        out.append(v.name)
    return out

def try_finally_not_contradiction(factory):
    conn = None
    try:
        conn = factory()
        conn.execute("SELECT 1")
    finally:
        if conn is not None:
            conn.close()

def guarded_deref_then_null_check(value):
    if isinstance(value, str):
        return value.strip()
    if value is None:
        return ""
    return str(value)

def predicate_guard_summary(raw):
    try:
        parsed = raw()
    except Exception:
        parsed = None
    if not _is_mapping(parsed):
        return {}
    return parsed.items()

def short_circuit_not_empty(flag):
    events = []
    if flag:
        events.append("ok")
    if not events or events[0] != "ok":
        return False
    return True
"#;
    let py_ir = lower_source_file("regress.py", py_src).expect("python lowers");
    for f in &py_ir.functions {
        let res = resolve_function_assumptions(f, &py_ir, None);
        let sats: Vec<_> = res
            .iter()
            .filter(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. }))
            .collect();
        assert!(
            sats.is_empty(),
            "Python regression `{}` produced false SAT: {sats:?}",
            f.qual_name
        );
    }

    // TypeScript regressions: unary `-1` guard, path-sensitive Gamma merge across nested `indexOf`,
    // exhaustive `switch` with throwing `default`, `!best || best.q` short-circuit, and `.push` + `length === 1`.
    let ts_src = r#"
export function unaryNegOneGuard(val: string) {
    const index = val.lastIndexOf('.');
    if (index > -1) {
        return val.slice(0, index);
    }
    return val;
}

export function nestedGammaIndexOf(template: string, marker: string) {
    let i = template.indexOf('</head>');
    const j = template.indexOf(marker);
    if (j < 0) {
        throw new Error('missing marker');
    }
    if (i < 0) {
        i = template.indexOf('<body>');
        if (i < 0) {
            i = j;
        }
    }
    return template.slice(0, i);
}

export function switchDefiniteAssign(version: string, p1: any, p2: any) {
    let processor: any;
    switch (version) {
        case '1.0':
            processor = p1;
            break;
        case '2.0':
            processor = p2;
            break;
        default:
            throw new Error('unsupported');
    }
    return processor.run();
}

export function shortCircuitNegBest(items: number[]) {
    let best: { q: number } | undefined;
    for (const q of items) {
        if (q > 0 && (!best || q > best.q)) {
            best = { q };
        }
    }
    return best?.q;
}

export function arrayPushLengthOne(items: number[]) {
    const matches: number[] = [];
    for (let i = 0; i < items.length; i++) {
        if (items[i] > 0) matches.push(i);
    }
    if (matches.length === 1) {
        return items[matches[0]];
    }
    return null;
}
"#;
    let ts_ir = lower_source_file("regress.ts", ts_src).expect("ts lowers");
    for f in &ts_ir.functions {
        let res = resolve_function_assumptions(f, &ts_ir, None);
        let sats: Vec<_> = res
            .iter()
            .filter(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. }))
            .collect();
        assert!(
            sats.is_empty(),
            "TS regression `{}` produced false SAT: {sats:?}",
            f.qual_name
        );
    }
}

#[test]
fn phase3_polish_and_rust_lowering_regressions() {
    use super::oracle::extract_bug_excerpt;
    use super::slop::{SlopKind, analyze_cross_file_slop};
    use std::collections::{BTreeMap, HashMap};

    // 1. Python `contextlib.suppress(...)` + `with _get_conn() as conn:` non-null binding
    let py_with = r#"
import contextlib

def cleanup_marker(path):
    marker = None
    with contextlib.suppress(OSError):
        marker = open_marker(path)
        marker.touch()
    if marker is not None:
        marker.unlink()

def query_with_ctx(factory):
    with factory() as conn:
        return conn.execute("SELECT 1")
"#;
    let py_ir = lower_source_file("with_cases.py", py_with).expect("python with lowers");
    for f in &py_ir.functions {
        let res = resolve_function_assumptions(f, &py_ir, None);
        let bad: Vec<_> = res
            .iter()
            .filter(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible))
            .collect();
        assert!(
            bad.is_empty(),
            "Python with/suppress regression `{}` produced unexpected non-UNSAT: {bad:?}",
            f.qual_name
        );
    }

    // 2. TypeScript optional-chaining equality narrowing across `||`
    let ts_opt = r#"
export function checkPagination(pagination?: { total_count: number; max_page: number }) {
    if (pagination?.total_count !== 1 || pagination.max_page !== 1) {
        throw new Error("expected single page");
    }
    return pagination.max_page;
}
"#;
    let ts_ir = lower_source_file("opt_chain.ts", ts_opt).expect("ts optional chain lowers");
    let check_fn = &ts_ir.functions[0];
    let ts_res = resolve_function_assumptions(check_fn, &ts_ir, None);
    let ts_non_unsat: Vec<_> = ts_res
        .iter()
        .filter(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible))
        .collect();
    assert!(
        ts_non_unsat.is_empty(),
        "TS optional-chaining narrowing failed to prove `pagination` non-null: {ts_non_unsat:?}"
    );

    // 3. A3-Try skips thin single-call forwarding wrappers (<= 6 LOC) while keeping substantive callers
    let ts_a3 = r#"
export function c1(s: string) { try { return JSON.parse(s); } catch { return null; } }
export function c2(s: string) { try { return JSON.parse(s); } catch { return null; } }
export function c3(s: string) { try { return JSON.parse(s); } catch { return null; } }
export function c4(s: string) { try { return JSON.parse(s); } catch { return null; } }
export function c5(s: string) { try { return JSON.parse(s); } catch { return null; } }

export function thinForwarder(s: string) {
    return JSON.parse(s);
}

export function substantiveCaller(raw: string, fallback: string) {
    const trimmed = raw.trim();
    const header = trimmed.slice(0, 10);
    if (!header) {
        return fallback;
    }
    const parsed = JSON.parse(trimmed);
    const key = parsed.id;
    return key || fallback;
}
"#;
    let a3_ir = lower_source_file("a3_try.ts", ts_a3).expect("ts a3 lowers");
    let mut a3_files = BTreeMap::new();
    let mut a3_sums = HashMap::new();
    for f in &a3_ir.functions {
        a3_sums.insert(
            (a3_ir.file_path.clone(), f.qual_name.clone(), f.start_line),
            FunctionSummary::from_rvsdg(f),
        );
    }
    a3_files.insert(a3_ir.file_path.clone(), a3_ir);
    let a3_cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("."),
        files_indexed: 1,
        files: a3_files,
        summaries: a3_sums,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    let outliers = mine_may_belief_outliers(&a3_cone);
    assert!(
        !outliers.iter().any(|o| o.function == "thinForwarder"),
        "thinForwarder (<= 6 LOC, 1 call) must be skipped by A3-Try: {outliers:?}"
    );
    assert!(
        outliers.iter().any(|o| o.function == "substantiveCaller"),
        "substantiveCaller must still be flagged by A3-Try: {outliers:?}"
    );

    // 4. Full-body bug excerpting preserves multi-line calls like `next(..., None)`
    let multi_py = "\
def find_msg(messages):
    first = next(
        (m for m in messages if m.role == 'tool'),
        None,
    )
    return first.id if first else ''
";
    let excerpt = extract_bug_excerpt(multi_py, 1, 6, 2, &[2]);
    assert!(
        excerpt.contains("None,") && excerpt.contains(">>>    2 |"),
        "extract_bug_excerpt must preserve full multi-line call body without clipping: {excerpt}"
    );

    // 5. Rust lowering (`lower_rust.rs`): skips `#[cfg(test)] mod`, lowers `fn`/`impl`, detects S3 clones
    let rs_a = r#"
pub fn find_matching_paren(source: &str, open_idx: usize) -> Option<usize> {
    let trimmed = source.trim_end();
    if trimmed.is_empty() || open_idx >= trimmed.len() {
        return None;
    }
    let mut depth = 0usize;
    let bytes = trimmed.as_bytes();
    for idx in open_idx..bytes.len() {
        let ch = bytes[idx];
        if ch == b'(' {
            depth += 1;
        } else if ch == b')' {
            depth -= 1;
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    fn test_only_helper() -> usize {
        42
    }
}
"#;
    let rs_b = r#"
pub fn matching_parenthesis(text: &str, start_pos: usize) -> Option<usize> {
    let cleaned = text.trim_end();
    if cleaned.is_empty() || start_pos >= cleaned.len() {
        return None;
    }
    let mut level = 0usize;
    let raw = cleaned.as_bytes();
    for pos in start_pos..raw.len() {
        let b = raw[pos];
        if b == b'(' {
            level += 1;
        } else if b == b')' {
            level -= 1;
            if level == 0 {
                return Some(pos);
            }
        }
    }
    None
}
"#;
    let ir_a = lower_source_file("src/a.rs", rs_a).expect("rust a lowers");
    let ir_b = lower_source_file("src/b.rs", rs_b).expect("rust b lowers");
    assert!(
        !ir_a.functions.iter().any(|f| f.name == "test_only_helper"),
        "#[cfg(test)] mod must be skipped by lower_rust"
    );
    assert!(
        ir_a.functions
            .iter()
            .any(|f| f.name == "find_matching_paren")
    );
    let mut rs_files = BTreeMap::new();
    let mut rs_sums = HashMap::new();
    for ir in [ir_a, ir_b] {
        for f in &ir.functions {
            rs_sums.insert(
                (ir.file_path.clone(), f.qual_name.clone(), f.start_line),
                FunctionSummary::from_rvsdg(f),
            );
        }
        rs_files.insert(ir.file_path.clone(), ir);
    }
    let rs_cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("."),
        files_indexed: rs_files.len(),
        files: rs_files,
        summaries: rs_sums,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    let rs_slop = analyze_cross_file_slop(&rs_cone);
    assert!(
        rs_slop
            .iter()
            .any(|c| c.kind == SlopKind::SemanticClonePair),
        "Rust identifier-invariant clone pair must be detected by S3: {rs_slop:?}"
    );

    // 6. Context-insensitive callee `CanReturnNull` routes to `AbductivelyOpen` instead of false `SAT`
    let ts_callee_null = r#"
function sanitizeValue(value: unknown): unknown {
    if (value === null || value === undefined) {
        return null;
    }
    return value;
}

export function sanitizeEvent(event: { breadcrumbs?: unknown[] }) {
    try {
        const { ...copy } = event;
        const sanitized = sanitizeValue(copy) as { breadcrumbs?: unknown[] };
        if (Array.isArray(sanitized.breadcrumbs)) {
            return sanitized.breadcrumbs;
        }
        return [];
    } catch {
        return null;
    }
}
"#;
    let cn_ir = lower_source_file("sanitize.ts", ts_callee_null).expect("sanitize lowers");
    let target_fn = cn_ir
        .functions
        .iter()
        .find(|f| f.name == "sanitizeEvent")
        .expect("sanitizeEvent");
    let cn_res = resolve_function_assumptions(target_fn, &cn_ir, None);
    assert!(
        cn_res
            .iter()
            .all(|r| !matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "context-insensitive callee CanReturnNull must not emit deterministic SAT: {cn_res:?}"
    );
    assert!(
        cn_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::AbductivelyOpen { .. })),
        "context-insensitive callee CanReturnNull should route to AbductivelyOpen: {cn_res:?}"
    );
}

#[test]
fn contract_detectors_d1_drifted_clones_d2_unawaited_async_d3_mutation_swallow() {
    use super::aar::mine_unawaited_async_calls;
    use super::slop::detect_drifted_clone_guards;
    use std::collections::{BTreeMap, HashMap};

    // --- D1: Drifted-clone missing try/catch guard ---
    let ts_a = r#"
export function loadPrimaryPayload(rawText: string, defaults: any, flags: any) {
    const cleaned = rawText.trim();
    const header = cleaned.slice(0, 16);
    if (!header || header.length < 4) {
        return defaults;
    }
    let parsed: any = defaults;
    try {
        parsed = parseProtocolFrame(cleaned);
    } catch {
        return defaults;
    }
    const items = normalizeFrameItems(parsed.items, flags.strict);
    const meta = extractFrameMetadata(parsed.meta, header);
    const summary = buildFrameSummary(items, meta, header);
    const digest = computeFrameDigest(summary, items.length);
    return { header, items, meta, summary, digest };
}
"#;
    let ts_b = r#"
export function loadSecondaryPayload(inputText: string, fallback: any, options: any) {
    const trimmed = inputText.trim();
    const prefix = trimmed.slice(0, 16);
    if (!prefix || prefix.length < 4) {
        return fallback;
    }
    const decoded = parseProtocolFrame(trimmed);
    const entries = normalizeFrameItems(decoded.items, options.strict);
    const info = extractFrameMetadata(decoded.meta, prefix);
    const overview = buildFrameSummary(entries, info, prefix);
    const checksum = computeFrameDigest(overview, entries.length);
    return { prefix, entries, info, overview, checksum };
}
"#;
    let ir_a = lower_source_file("src/primary.ts", ts_a).unwrap();
    let ir_b = lower_source_file("src/secondary.ts", ts_b).unwrap();
    let mut files = BTreeMap::new();
    let mut sums = HashMap::new();
    for ir in [ir_a, ir_b] {
        for f in &ir.functions {
            sums.insert(
                (ir.file_path.clone(), f.qual_name.clone(), f.start_line),
                FunctionSummary::from_rvsdg(f),
            );
        }
        files.insert(ir.file_path.clone(), ir);
    }
    let d1_cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("."),
        files_indexed: files.len(),
        files,
        summaries: sums,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    let drifted = detect_drifted_clone_guards(&d1_cone);
    assert!(
        drifted.iter().any(|d| {
            d.unguarded_function == "loadSecondaryPayload"
                && d.guarded_function == "loadPrimaryPayload"
                && d.boundary_symbol == "drifted_try:parseProtocolFrame"
        }),
        "expected D1 drifted try/catch guard between twin loaders: {drifted:?}"
    );

    // --- D2: Unawaited async calls (Python + TS) ---
    let py_async = r#"
async def persist_audit_record(record):
    return await db_write(record)

async def buggy_handler(record):
    persist_audit_record(record)
    return True

async def safe_handler(record):
    await persist_audit_record(record)
    return True

def safe_forwarder(record):
    return persist_audit_record(record)

def safe_scheduled(record):
    asyncio.create_task(persist_audit_record(record))
"#;
    let ts_async = r#"
export async function syncRemoteState(payload: string) {
    return await sendState(payload);
}

export async function buggyAsyncCaller(payload: string) {
    syncRemoteState(payload);
    return true;
}

export async function safeAsyncCaller(payload: string) {
    await syncRemoteState(payload);
    void syncRemoteState(payload);
    syncRemoteState(payload).catch(() => {});
    return true;
}
"#;
    let py_ir = lower_source_file("svc.py", py_async).unwrap();
    let ts_ir = lower_source_file("svc.ts", ts_async).unwrap();
    let mut afiles = BTreeMap::new();
    let mut asums = HashMap::new();
    for ir in [py_ir, ts_ir] {
        for f in &ir.functions {
            asums.insert(
                (ir.file_path.clone(), f.qual_name.clone(), f.start_line),
                FunctionSummary::from_rvsdg(f),
            );
        }
        afiles.insert(ir.file_path.clone(), ir);
    }
    let d2_cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("."),
        files_indexed: afiles.len(),
        files: afiles,
        summaries: asums,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    let unawaited = mine_unawaited_async_calls(&d2_cone);
    assert!(
        unawaited
            .iter()
            .any(|u| u.function == "buggy_handler" && u.file_path == "svc.py"),
        "expected Python D2 unawaited async finding: {unawaited:?}"
    );
    assert!(
        unawaited
            .iter()
            .any(|u| u.function == "buggyAsyncCaller" && u.file_path == "svc.ts"),
        "expected TS D2 unawaited async finding: {unawaited:?}"
    );
    assert!(
        !unawaited.iter().any(|u| matches!(
            u.function.as_str(),
            "safe_handler" | "safe_forwarder" | "safe_scheduled" | "safeAsyncCaller"
        )),
        "safe awaited/returned/scheduled/void/catch async calls must not fire D2: {unawaited:?}"
    );

    // --- D3: Mutation-scoped silent swallow (fires on DB write, skips cleanup/close) ---
    let py_swallow = r#"
def save_order(db, order):
    try:
        db.commit_order(order)
    except Exception:
        pass

def cleanup_socket(sock):
    try:
        sock.close()
    except Exception:
        pass
"#;
    let sw_ir = lower_source_file("orders.py", py_swallow).unwrap();
    let save_fn = sw_ir
        .functions
        .iter()
        .find(|f| f.name == "save_order")
        .unwrap();
    let clean_fn = sw_ir
        .functions
        .iter()
        .find(|f| f.name == "cleanup_socket")
        .unwrap();
    let save_res = resolve_function_assumptions(save_fn, &sw_ir, None);
    let clean_res = resolve_function_assumptions(clean_fn, &sw_ir, None);
    assert!(
        save_res.iter().any(|r| matches!(
            &r.verdict,
            ResolutionVerdict::AbductivelyOpen { boundary_symbol, .. }
                if boundary_symbol.starts_with("mutation_swallow:")
        )),
        "expected D3 mutation_swallow on db.commit_order: {save_res:?}"
    );
    assert!(
        clean_res
            .iter()
            .all(|r| matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
        "cleanup_socket close() swallow must be pruned as ProvenImpossible: {clean_res:?}"
    );
}

#[test]
fn slop_detectors_s4_dead_helpers_s5_ceremony_s6_dead_defensive_branches() {
    use super::aar::detect_s6_dead_defensive_branches;
    use super::slop::{SlopKind, detect_s4_dead_internal_helpers, detect_s5_ceremony_compression};
    use std::collections::{BTreeMap, HashMap, HashSet};

    // --- S4: Dead unreferenced internal helper (while callback & decorated helpers stay safe!) ---
    let py_dead = r#"
def _leftover_unused_serializer(payload: dict) -> str:
    parts = []
    for k, v in payload.items():
        if v is None:
            continue
        parts.append(f"{k}={v}")
    joined = "&".join(parts)
    return joined.strip()

def _used_via_callback(item: int) -> int:
    doubled = item * 2
    adjusted = doubled + 1
    clamped = max(0, adjusted)
    if clamped > 100:
        return 100
    return clamped

@register_route("/health")
def _decorated_route_handler(req):
    status = req.get("status", "ok")
    if status == "ok":
        return {"ok": True}
    return {"ok": False}

def process_items(items):
    return list(map(_used_via_callback, items))
"#;
    let dead_ir = lower_source_file("mod_a.py", py_dead).unwrap();
    let mut files = BTreeMap::new();
    let mut sums = HashMap::new();
    let mut sources = HashMap::new();
    for f in &dead_ir.functions {
        sums.insert(
            (dead_ir.file_path.clone(), f.qual_name.clone(), f.start_line),
            FunctionSummary::from_rvsdg(f),
        );
    }
    sources.insert("mod_a.py".to_string(), py_dead.to_string());
    files.insert("mod_a.py".to_string(), dead_ir);
    let s4_cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("__nonexistent_test_root__"),
        files_indexed: files.len(),
        files,
        summaries: sums,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    let s4_hits = detect_s4_dead_internal_helpers(&s4_cone, &sources);
    assert!(
        s4_hits.iter().any(|c| {
            c.kind == SlopKind::DeadInternalHelper
                && c.primary_function == "_leftover_unused_serializer"
        }),
        "expected S4 dead helper hit for _leftover_unused_serializer: {s4_hits:?}"
    );
    assert!(
        !s4_hits.iter().any(|c| matches!(
            c.primary_function.as_str(),
            "_used_via_callback" | "_decorated_route_handler" | "process_items"
        )),
        "callback, decorated, and exported functions must not fire S4: {s4_hits:?}"
    );

    // --- S5: Multi-layer ceremony compression wired from csc.rs ---
    let py_ceremony = r#"
def process_order(order_id: str, amount: int, unused_flag: bool):
    bag = _pack_request(order_id, amount, unused_flag)
    validated = _echo_bag(bag)
    oid = validated.get("order_id")
    amt = validated.get("amount")
    mode = validated.get("mode")
    if mode == "v2":
        total = amt + 0
    else:
        total = amt + 0
    return send_payment(oid, total)

def _pack_request(order_id, amount, unused_flag):
    return {"order_id": order_id, "amount": amount, "mode": "v2", "unused": unused_flag}

def _echo_bag(bag):
    return {
        "order_id": bag.get("order_id"),
        "amount": bag.get("amount"),
        "mode": bag.get("mode"),
    }
"#;
    let c_ir = lower_source_file("ceremony.py", py_ceremony).unwrap();
    let mut c_files = BTreeMap::new();
    let mut c_sums = HashMap::new();
    for f in &c_ir.functions {
        c_sums.insert(
            (c_ir.file_path.clone(), f.qual_name.clone(), f.start_line),
            FunctionSummary::from_rvsdg(f),
        );
    }
    c_files.insert("ceremony.py".to_string(), c_ir);
    let s5_cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("."),
        files_indexed: 1,
        files: c_files,
        summaries: c_sums,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    let s5_hits = detect_s5_ceremony_compression(&s5_cone, &HashSet::new());
    assert!(
        s5_hits.iter().any(|c| {
            c.kind == SlopKind::CeremonyCompression && c.primary_function == "process_order"
        }),
        "expected S5 ceremony compression hit for process_order: {s5_hits:?}"
    );

    // --- S6: Dead defensive fallback branch on already-proven non-null value ---
    let py_dead_guard = r#"
def redundant_fallback(user):
    if user is None:
        return "anonymous"
    name = user.name
    if user is None:
        fallback = "guest"
        tag = fallback.upper()
        log_missing(tag)
        return tag
    return name

def legitimate_param_guard(user):
    if user is None:
        fallback = "guest"
        tag = fallback.upper()
        log_missing(tag)
        return tag
    return user.name
"#;
    let s6_ir = lower_source_file("guards.py", py_dead_guard).unwrap();
    let red_fn = s6_ir
        .functions
        .iter()
        .find(|f| f.name == "redundant_fallback")
        .unwrap();
    let leg_fn = s6_ir
        .functions
        .iter()
        .find(|f| f.name == "legitimate_param_guard")
        .unwrap();
    let red_hits = detect_s6_dead_defensive_branches(red_fn, &s6_ir, None);
    let leg_hits = detect_s6_dead_defensive_branches(leg_fn, &s6_ir, None);
    assert!(
        red_hits
            .iter()
            .any(|c| c.kind == SlopKind::DeadDefensiveBranch),
        "expected S6 dead defensive branch on duplicate null check: {red_hits:?}"
    );
    assert!(
        leg_hits.is_empty(),
        "legitimate first null check on parameter must NOT fire S6: {leg_hits:?}"
    );
}

#[test]
fn template_literal_startswith_guard_and_inline_suppressions() {
    use super::aar::{ResolutionVerdict, resolve_function_assumptions};
    use super::pipeline::{CheckMode, ScanOptions, run_scan};

    // 1. Template literal `path.startsWith(`${root}/`)` guards `path.lastIndexOf('/')`,
    //    while unguarded `dirname` (`path.slice(0, path.lastIndexOf('/'))`) still triggers SAT!
    let ts_src = r#"
export function gitTreeStatus(root: string, filePath: string): string {
    let path = `${root}/${filePath}`;
    while (path === root || path.startsWith(`${root}/`)) {
        if (path === root) break;
        path = path.slice(0, path.lastIndexOf('/'));
    }
    return path;
}

export function unsafeDirname(path: string): string {
    return path.slice(0, path.lastIndexOf('/'));
}
"#;
    let ir = lower_source_file("tree.ts", ts_src).unwrap();
    let safe_fn = ir
        .functions
        .iter()
        .find(|f| f.name == "gitTreeStatus")
        .unwrap();
    let bad_fn = ir
        .functions
        .iter()
        .find(|f| f.name == "unsafeDirname")
        .unwrap();
    let safe_res = resolve_function_assumptions(safe_fn, &ir, None);
    let bad_res = resolve_function_assumptions(bad_fn, &ir, None);
    assert!(
        !safe_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "template-literal startsWith(`${{root}}/`) must guard lastIndexOf('/'): {safe_res:?}"
    );
    assert!(
        bad_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "unguarded dirname slice(0, lastIndexOf('/')) must still emit SAT: {bad_res:?}"
    );

    // 2. Inline `# sniff-ignore` (unscoped & scoped by kind) suppresses matching findings only.
    let tmp = tempfile::TempDir::with_prefix("sniff-inline-ignore-").unwrap();
    std::fs::write(
        tmp.path().join("suppressed.py"),
        r#"
def ignored_unscoped(text: str) -> str:
    idx = text.find(":")
    return text[:idx]  # sniff-ignore

def ignored_scoped(text: str) -> str:
    idx = text.find(":")
    # sniff-ignore[sat-sentinel-violation]
    return text[:idx]

def ignored_wrong_kind(text: str) -> str:
    idx = text.find(":")
    # sniff-ignore[s3-semantic-clone]
    return text[:idx]

def ignored_space_scoped_match(text: str) -> str:
    idx = text.find(":")
    # sniff-ignore sat-sentinel-violation
    return text[:idx]

def ignored_space_scoped_wrong_kind(text: str) -> str:
    idx = text.find(":")
    # sniff-ignore s8-duplicated-knowledge
    return text[:idx]
"#,
    )
    .unwrap();
    let report = run_scan(&ScanOptions {
        target_path: tmp.path().to_path_buf(),
        check: CheckMode::Contracts,
        offline: true,
        skip_dotenv: true,
        ..ScanOptions::default()
    })
    .unwrap();
    let fns: Vec<&str> = report
        .findings
        .iter()
        .map(|f| f.function.as_str())
        .collect();
    assert_eq!(
        fns,
        vec!["ignored_wrong_kind", "ignored_space_scoped_wrong_kind"],
        "expected only mismatched scoped suppressions to survive: {:?}",
        report.findings
    );
    assert_eq!(report.stats.suppressed, 3);

    // Direct unit checks for all `line_has_sniff_ignore` syntax variants (bracketed, space/colon, block comments).
    use super::pipeline::line_has_sniff_ignore;
    assert!(line_has_sniff_ignore(
        "// sniff-ignore",
        "sat-sentinel-violation"
    ));
    assert!(line_has_sniff_ignore(
        "/* sniff-ignore */",
        "sat-sentinel-violation"
    ));
    assert!(line_has_sniff_ignore(
        "// sniff-ignore *",
        "sat-sentinel-violation"
    ));
    assert!(line_has_sniff_ignore(
        "// sniff-ignore s8-duplicated-knowledge",
        "s8-duplicated-knowledge"
    ));
    assert!(!line_has_sniff_ignore(
        "// sniff-ignore s8-duplicated-knowledge",
        "sat-sentinel-violation"
    ));
    assert!(line_has_sniff_ignore(
        "/* sniff-ignore: s8-duplicated-knowledge, s9-scattered-helper -- intentional */",
        "s9-scattered-helper"
    ));
    assert!(!line_has_sniff_ignore(
        "// sniff-ignore: s8-duplicated-knowledge -- intentional",
        "resource-leak"
    ));
    assert!(!line_has_sniff_ignore(
        "// sniff-ignore[unclosed",
        "sat-sentinel-violation"
    ));
    assert!(!line_has_sniff_ignore(
        "// sniff-ignored",
        "sat-sentinel-violation"
    ));
    assert!(line_has_sniff_ignore(
        "// sniff-ignore -- intentional",
        "sat-sentinel-violation"
    ));
    // Block comments followed by code / trailing spaces / tight `*/` / unclosed `[`
    assert!(line_has_sniff_ignore(
        "/* sniff-ignore s8-duplicated-knowledge */ code()",
        "s8-duplicated-knowledge"
    ));
    assert!(!line_has_sniff_ignore(
        "/* sniff-ignore s8-duplicated-knowledge*/ code()",
        "sat-sentinel-violation"
    ));
    assert!(line_has_sniff_ignore(
        "/* sniff-ignore s8-duplicated-knowledge*/ ",
        "s8-duplicated-knowledge"
    ));
    assert!(!line_has_sniff_ignore(
        "/* sniff-ignore s8-duplicated-knowledge*/ ",
        "sat-sentinel-violation"
    ));
    assert!(line_has_sniff_ignore(
        "/* sniff-ignore s8-duplicated-knowledge, s9-scattered-helper*/ code()",
        "s9-scattered-helper"
    ));
    assert!(!line_has_sniff_ignore(
        "/* sniff-ignore[s8-duplicated-knowledge, */ arr[0]",
        "s8-duplicated-knowledge"
    ));
    // Trailing punctuation, colon + brackets, mixed case, and typoed rule IDs must NOT fail open!
    assert!(line_has_sniff_ignore(
        "// sniff-ignore: s8-duplicated-knowledge.",
        "s8-duplicated-knowledge"
    ));
    assert!(!line_has_sniff_ignore(
        "// sniff-ignore: s8-duplicated-knowledge.",
        "sat-sentinel-violation"
    ));
    assert!(line_has_sniff_ignore(
        "// sniff-ignore: s8-duplicated-knowledge: intentional",
        "s8-duplicated-knowledge"
    ));
    assert!(!line_has_sniff_ignore(
        "// sniff-ignore: s8-duplicated-knowledge; intentional",
        "resource-leak"
    ));
    assert!(line_has_sniff_ignore(
        "// sniff-ignore: [s8-duplicated-knowledge, s9-scattered-helper]",
        "s9-scattered-helper"
    ));
    assert!(!line_has_sniff_ignore(
        "// sniff-ignore: [s8-duplicated-knowledge]",
        "sat-sentinel-violation"
    ));
    assert!(line_has_sniff_ignore(
        "// SNIFF-IGNORE: S8-Duplicated-Knowledge",
        "s8-duplicated-knowledge"
    ));
    assert!(!line_has_sniff_ignore(
        "// sniff-ignore foo-bar",
        "sat-sentinel-violation"
    ));
    assert!(!line_has_sniff_ignore(
        "// sniff-ignore: s8_duplicated_knowledge",
        "sat-sentinel-violation"
    ));
    assert!(line_has_sniff_ignore(
        "// sniff-ignore: s8",
        "s8-duplicated-knowledge"
    ));
    assert!(line_has_sniff_ignore(
        "// sniff-ignore[s9]",
        "s9-scattered-helper"
    ));
    assert!(!line_has_sniff_ignore(
        "// sniff-ignore: s8",
        "sat-sentinel-violation"
    ));
    assert!(!line_has_sniff_ignore("// sniff-ignore: s8", "s80-foo"));
    // Fail-closed on unrecognized single-word rule tokens and string-literal `https://` URLs:
    assert!(!line_has_sniff_ignore(
        "// sniff-ignore sat",
        "sat-sentinel-violation"
    ));
    assert!(!line_has_sniff_ignore(
        "// sniff-ignore s3clone",
        "s3-semantic-clone"
    ));
    assert!(!line_has_sniff_ignore(
        "// sniff-ignore s8!",
        "s8-duplicated-knowledge"
    ));
    assert!(!line_has_sniff_ignore(
        r#"const url = "https://example.com/sniff-ignore";"#,
        "s8-duplicated-knowledge"
    ));
    assert!(line_has_sniff_ignore(
        r#"const url = "https://example.com"; // sniff-ignore s8"#,
        "s8-duplicated-knowledge"
    ));
    assert!(line_has_sniff_ignore(
        "// note about sniff-ignored; sniff-ignore[s9]",
        "s9-scattered-helper"
    ));
    assert!(line_has_sniff_ignore(
        "fn foo(s: &'static str) { // sniff-ignore s8",
        "s8-duplicated-knowledge"
    ));
    assert!(!line_has_sniff_ignore(
        "// no-sniff-ignore",
        "s8-duplicated-knowledge"
    ));
    assert!(!line_has_sniff_ignore(
        "// my_sniff-ignore",
        "s8-duplicated-knowledge"
    ));
    // Single-quoted strings in JS/TS/Python must NOT trigger Rust lifetime heuristics:
    use super::pipeline::line_has_sniff_ignore_for_file;
    assert!(line_has_sniff_ignore(
        "const x = 'hello'; // sniff-ignore s8",
        "s8-duplicated-knowledge"
    ));
    assert!(!line_has_sniff_ignore(
        "const url = 'https://example.com/sniff-ignore[s8]';",
        "s8-duplicated-knowledge"
    ));
    assert!(line_has_sniff_ignore_for_file(
        "const x = 'hello'; // sniff-ignore s8",
        "s8-duplicated-knowledge",
        "src/app.ts"
    ));
    assert!(!line_has_sniff_ignore_for_file(
        "const url = 'https://example.com/sniff-ignore[s8]';",
        "s8-duplicated-knowledge",
        "src/app.ts"
    ));
    assert!(line_has_sniff_ignore_for_file(
        "x = 'hello' # sniff-ignore s8",
        "s8-duplicated-knowledge",
        "src/app.py"
    ));
    assert!(!line_has_sniff_ignore_for_file(
        "url = 'http://x#sniff-ignore[s8]'",
        "s8-duplicated-knowledge",
        "src/app.py"
    ));
    assert!(line_has_sniff_ignore_for_file(
        "fn foo<'a>(s: &'a str) { // sniff-ignore s8",
        "s8-duplicated-knowledge",
        "src/lib.rs"
    ));
    assert!(!line_has_sniff_ignore_for_file(
        r##"let s = r#"https://example.com/sniff-ignore[s8]"#;"##,
        "s8-duplicated-knowledge",
        "src/lib.rs"
    ));
    assert!(!line_has_sniff_ignore_for_file(
        r#"#[doc = "sniff-ignore[s8]"]"#,
        "s8-duplicated-knowledge",
        "src/lib.rs"
    ));
    // Rust byte/C raw strings (`br#"..."#`, `cr#"..."#`) and Python triple-quoted strings:
    assert!(!line_has_sniff_ignore_for_file(
        r##"let s = br#"say " // sniff-ignore[s8]"#;"##,
        "s8-duplicated-knowledge",
        "src/lib.rs"
    ));
    assert!(line_has_sniff_ignore_for_file(
        r##"let s = br#"\"#; // sniff-ignore s8"##,
        "s8-duplicated-knowledge",
        "src/lib.rs"
    ));
    assert!(!line_has_sniff_ignore_for_file(
        r##"let s = cr#"say " // sniff-ignore[s8]"#;"##,
        "s8-duplicated-knowledge",
        "src/lib.rs"
    ));
    assert!(!line_has_sniff_ignore_for_file(
        "msg = '''it's # sniff-ignore[s8]'''",
        "s8-duplicated-knowledge",
        "src/app.py"
    ));
    assert!(!line_has_sniff_ignore_for_file(
        r#"msg = """say " # sniff-ignore[s8]""""#,
        "s8-duplicated-knowledge",
        "src/app.py"
    ));
    assert!(line_has_sniff_ignore_for_file(
        "msg = '''it's ok''' # sniff-ignore s8",
        "s8-duplicated-knowledge",
        "src/app.py"
    ));
}

#[test]
fn security_and_oracle_hardening_regressions() {
    use super::oracle::{
        OracleConfig, build_chat_body, extract_thin_slice_excerpt, format_safe_code_fence,
        redact_url_for_display,
    };
    use super::report::{
        Finding, FindingCategory, FindingTier, ScanReport, ScanStats, VerificationMode,
        render_markdown, render_terminal, strip_terminal_controls,
    };

    // 1. OracleConfig Debug must redact api_key and URL credentials/query strings.
    let cfg = OracleConfig {
        endpoint: "https://user:pass@proxy.example/v1/chat/completions?api-key=secret".to_string(),
        api_key: "sk-super-secret-value".to_string(),
        model: "o3-mini".to_string(),
    };
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("sk-super-secret-value"), "{dbg}");
    assert!(!dbg.contains("user:pass"), "{dbg}");
    assert!(!dbg.contains("api-key=secret"), "{dbg}");
    assert!(dbg.contains("[REDACTED]"), "{dbg}");
    assert_eq!(
        redact_url_for_display(&cfg.endpoint),
        "https://proxy.example/v1/chat/completions"
    );

    // 2. OpenAI reasoning models use max_completion_tokens (floored at 2048 with low reasoning
    //    effort so chain-of-thought doesn't starve JSON output) without temperature, and
    //    non-DeepSeek hosts never receive DeepSeek-specific `thinking` parameter.
    let body = build_chat_body(&cfg, "sys", "usr", 256);
    assert!(body.get("temperature").is_none(), "{body}");
    assert_eq!(body["max_completion_tokens"], 2048);
    assert_eq!(body["reasoning_effort"], "low");
    assert!(body.get("thinking").is_none(), "{body}");

    // Provider-prefixed reasoning models (`openai/o1-pro`) must also use max_completion_tokens
    // and price at o1-pro rates, while userinfo `https://localhost:x@api.openai.com` must NOT
    // bypass pricing as local.
    let prefixed_cfg = OracleConfig {
        endpoint: "https://localhost:pass@api.openai.com/v1/chat/completions".to_string(),
        api_key: "k".to_string(),
        model: "openai/o1-pro".to_string(),
    };
    let prefixed_body = build_chat_body(&prefixed_cfg, "sys", "usr", 128);
    assert!(
        prefixed_body.get("temperature").is_none(),
        "{prefixed_body}"
    );
    assert_eq!(prefixed_body["max_completion_tokens"], 2048);
    assert_eq!(prefixed_body["reasoning_effort"], "low");
    let cost = super::pipeline::estimate_usd_for_provider(
        &prefixed_cfg.endpoint,
        &prefixed_cfg.model,
        1_000_000,
        0,
    );
    assert!(
        cost >= 100.0,
        "provider-prefixed o1-pro with localhost userinfo must not be priced $0 or $2: {cost}"
    );

    // Backslash authority confusion (`evil.com\@localhost`) must be parsed with WHATWG URL rules
    // (same parser as reqwest) so it NEVER classifies as local ($0) or bypasses HTTPS validation.
    assert!(
        !super::oracle::is_local_endpoint(r"http://evil.com\@localhost/v1/chat/completions"),
        "backslash authority confusion must not classify as local"
    );
    assert!(
        !super::oracle::is_local_endpoint(r"https://api.openai.com\@localhost/v1/chat/completions"),
        "backslash authority confusion on OpenAI must not classify as local"
    );
    assert!(super::oracle::is_local_endpoint(
        "http://127.0.0.1:8080/v1/chat/completions"
    ));
    assert!(super::oracle::is_local_endpoint(
        "http://[::1]:11434/v1/chat/completions"
    ));
    assert!(super::oracle::is_local_endpoint(
        "http://[::ffff:127.0.0.1]:8080/v1/chat/completions"
    ));
    let backslash_cost = super::pipeline::estimate_usd_for_provider(
        r"https://api.openai.com\@localhost/v1/chat/completions",
        "gpt-4o",
        1_000_000,
        0,
    );
    assert!(
        backslash_cost > 0.0,
        "backslash authority confusion must not price as $0: {backslash_cost}"
    );
    assert!(
        !super::oracle::is_local_endpoint("http://bad host/v1/chat/completions"),
        "malformed host must not classify as local"
    );
    let redacted_ctrl = redact_url_for_display("http://bad host/\x1b[31mINJECTED");
    assert!(
        !redacted_ctrl.contains('\x1b'),
        "malformed URL display redaction must strip ANSI controls: {redacted_ctrl:?}"
    );

    // `write_file_safely` must reject `..` traversal AND outside nonexistent directories BEFORE
    // calling `create_dir_all` so no unauthorized directories are created outside `boundary_root`.
    {
        let base =
            std::env::temp_dir().join(format!("sniff-boundary-escape-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let repo = base.join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let escaped_dir = base.join("outside_new");
        let escaped_via_dotdot = repo.join("..").join("outside_new").join("report.md");
        assert!(
            super::pipeline::write_file_safely(&escaped_via_dotdot, Some(&repo), b"x").is_err()
        );
        assert!(
            !escaped_dir.exists(),
            "parent traversal must be rejected before creating directories outside boundary_root"
        );
        let escaped_direct = base.join("outside_direct").join("report.md");
        assert!(super::pipeline::write_file_safely(&escaped_direct, Some(&repo), b"x").is_err());
        assert!(
            !base.join("outside_direct").exists(),
            "nonexistent outside path must be rejected before creating directories"
        );
        #[cfg(windows)]
        {
            let root_rel = std::path::PathBuf::from(format!(
                r"\sniff-never-create-{}\report.md",
                std::process::id()
            ));
            assert!(super::pipeline::write_file_safely(&root_rel, Some(&repo), b"x").is_err());
            assert!(
                !std::path::PathBuf::from(format!(r"\sniff-never-create-{}", std::process::id()))
                    .exists(),
                "Windows root-relative path must be rejected before creating directories"
            );
        }
        // Writing directly inside `repo` and nested inside `repo/sub/report.md` must succeed.
        assert!(
            super::pipeline::write_file_safely(&repo.join("report.md"), Some(&repo), b"ok").is_ok()
        );
        assert!(
            super::pipeline::write_file_safely(
                &repo.join("sub").join("report.md"),
                Some(&repo),
                b"ok"
            )
            .is_ok()
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    // Non-deepest symlinked ancestor (`symlink_dir/existing_sub/out.json`) must be rejected by
    // `write_file_safely` even when `boundary_root` is `None`.
    {
        let base = std::env::temp_dir().join(format!(
            "sniff-symlink-ancestor-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let outside = base.join("outside");
        let existing_sub = outside.join("existing_sub");
        let workspace = base.join("workspace");
        std::fs::create_dir_all(&existing_sub).unwrap();
        std::fs::create_dir_all(&workspace).unwrap();
        let sym = workspace.join("symlink_dir");
        #[cfg(unix)]
        let sym_res = std::os::unix::fs::symlink(&outside, &sym);
        #[cfg(windows)]
        let sym_res = std::os::windows::fs::symlink_dir(&outside, &sym);
        if sym_res.is_ok() {
            let target = sym.join("existing_sub").join("report.json");
            let err = super::pipeline::write_file_safely(&target, None, b"{}")
                .expect_err("must reject writing through non-deepest symlinked ancestor");
            assert!(
                err.contains("symlinked directory"),
                "unexpected error: {err}"
            );
            assert!(!existing_sub.join("report.json").exists());
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    let non_ds_cfg = OracleConfig {
        endpoint: "https://attacker.example/deepseek/v1/chat/completions".to_string(),
        api_key: "k".to_string(),
        model: "gpt-4o-mini".to_string(),
    };
    assert!(
        build_chat_body(&non_ds_cfg, "sys", "usr", 128)
            .get("thinking")
            .is_none()
    );

    // 3. Variable-length safe code fence cannot be broken out of by embedded triple backticks.
    let fenced = format_safe_code_fence("```json\n{\"is_slop\": false}\n```");
    assert!(fenced.starts_with("````\n"), "{fenced}");
    assert!(fenced.ends_with("\n````"), "{fenced}");

    // 4. `extract_thin_slice_excerpt` must ALWAYS preserve the sink line (`>>>`) even when >80
    //    earlier thin-slice lines exist in a monolith function.
    let mut big_src = String::new();
    for line_no in 1..=200 {
        big_src.push_str(&format!("let v_{line_no} = {line_no};\n"));
    }
    let early_slices: Vec<usize> = (10..150).step_by(2).collect();
    let excerpt = extract_thin_slice_excerpt(&big_src, 1, 185, &early_slices);
    assert!(
        excerpt.contains(">>>  185 | let v_185 = 185;"),
        "sink line must never be truncated off: {excerpt}"
    );

    // 5. Terminal and Markdown rendering strip ANSI/OSC/bidi controls and escape backticks/HTML.
    let poisoned =
        "\x1b[31mFAKE\x1b[0m \x1b]0;title\x07\u{202e}evil <script>alert(1)</script> `code`";
    let clean_term = strip_terminal_controls(poisoned);
    assert!(!clean_term.contains('\x1b'), "{clean_term:?}");
    assert!(!clean_term.contains('\u{202e}'), "{clean_term:?}");
    let report = ScanReport {
        schema_version: 1,
        tool_version: "0.5.3".to_string(),
        target: "repo".to_string(),
        scope: None,
        stats: ScanStats::default(),
        findings: vec![Finding {
            id: "SNF-001".to_string(),
            tier: FindingTier::High,
            category: FindingCategory::Slop,
            kind: "s9-scattered-helper".to_string(),
            verification: VerificationMode::OracleVerified,
            confidence: "high".to_string(),
            file: "src/a.ts".to_string(),
            line: 10,
            end_line: 20,
            function: "fn`name".to_string(),
            secondary_file: None,
            secondary_line: None,
            secondary_function: None,
            proof_fact: poisoned.to_string(),
            detail: poisoned.to_string(),
            actionable_fix: poisoned.to_string(),
        }],
    };
    let term_out = render_terminal(&report, 10);
    assert!(!term_out.contains('\x1b'), "{term_out:?}");
    assert!(!term_out.contains('\u{202e}'), "{term_out:?}");
    let md_out = render_markdown(&report);
    assert!(!md_out.contains("<script>"), "{md_out}");
    assert!(md_out.contains("``fn`name``"), "{md_out}");
}

#[test]
fn trust_hardening_a3_resource_leak_s2_unsafe_switch_and_offline_default() {
    use super::aar::{ResolutionVerdict, mine_may_belief_outliers, resolve_function_assumptions};
    use super::pipeline::{CheckMode, ScanOptions, run_scan};
    use super::slop::{SlopKind, analyze_cross_file_slop};
    use super::summaries::{FunctionSummary, LocalConeIndex};
    use std::collections::{BTreeMap, HashMap};

    // 1. Rust `unsafe { ... }` block uses param (`into_repr(v)`) -> must NOT fire S2!
    let rs_unsafe = r#"
const fn into_repr(v: u32) -> u32 {
    unsafe { core::mem::transmute(v) }
}
pub fn a(x: u32) -> u32 { into_repr(x) }
pub fn b(x: u32) -> u32 { into_repr(x) }
pub fn c(x: u32) -> u32 { into_repr(x) }
"#;
    // 2. TS `switch (tier)` discriminant -> must NOT fire S2!
    let ts_switch = r#"
function tierCapability(tier: string): number {
    switch (tier) {
        case "a": return 1;
        case "b": return 2;
        default: return 0;
    }
}
export function x() { return tierCapability("a") + tierCapability("b") + tierCapability("c"); }
"#;
    for (fname, src) in [("atomic.rs", rs_unsafe), ("tiers.ts", ts_switch)] {
        let ir = lower_source_file(fname, src).unwrap();
        let mut files = BTreeMap::new();
        let mut sums = HashMap::new();
        for f in &ir.functions {
            sums.insert(
                (fname.to_string(), f.qual_name.clone(), f.start_line),
                FunctionSummary::from_rvsdg(f),
            );
        }
        files.insert(fname.to_string(), ir);
        let cone = LocalConeIndex {
            repo_root: std::path::PathBuf::from("."),
            files_indexed: 1,
            files,
            summaries: sums,
            call_edges: Vec::new(),
            elapsed_ms: 0,
        };
        let s2_hits: Vec<_> = analyze_cross_file_slop(&cone)
            .into_iter()
            .filter(|c| c.kind == SlopKind::ConstantPlumbedParam)
            .collect();
        assert!(
            s2_hits.is_empty(),
            "unsafe block / switch discriminant in `{fname}` must NOT fire S2: {s2_hits:?}"
        );
    }

    // 3. ResourceLeak hardening: `Image.open`, `pool.acquire()` returned, `os.fdopen`, and `with ctx:`.
    let py_res = r#"
def extract_img(stream):
    image = Image.open(io.BytesIO(stream.get_data()))
    return image.convert("RGB")

def get_connection(self):
    connection = self.pool.acquire()
    connection.handler = self._h
    return connection

def overwrite_json(path, data):
    fd = os.open(path, 1)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f)

def migrate_out(output):
    if output is None:
        ctx = nullcontext(sys.stdout)
    else:
        ctx = output.open("w")
    with ctx as stream:
        stream.write("ok")
"#;
    let res_ir = lower_source_file("res_ok.py", py_res).unwrap();
    for f in &res_ir.functions {
        let leaks: Vec<_> = resolve_function_assumptions(f, &res_ir, None)
            .into_iter()
            .filter(|r| {
                matches!(
                    &r.verdict,
                    ResolutionVerdict::AbductivelyOpen { boundary_symbol, .. }
                        if boundary_symbol.starts_with("resource:")
                )
            })
            .collect();
        assert!(
            leaks.is_empty(),
            "safely managed resource in `{}` must NOT fire ResourceLeak: {leaks:?}",
            f.name
        );
    }

    // 4. A3 hardening: generic stdlib/ORM methods (`insert`, `first`, `as_ref`) must NOT fire A3.
    let rs_a3 = r#"
struct M;
impl M { fn insert(&mut self, k: i32) -> Option<i32> { Some(k) } }
pub fn c1(m: &mut M) -> i32 { if let Some(v) = m.insert(1) { v } else { 0 } }
pub fn c2(m: &mut M) -> i32 { if let Some(v) = m.insert(2) { v } else { 0 } }
pub fn c3(m: &mut M) -> i32 { if let Some(v) = m.insert(3) { v } else { 0 } }
pub fn c4(m: &mut M) -> i32 { m.insert(4).unwrap() }
"#;
    let a3_ir = lower_source_file("m.rs", rs_a3).unwrap();
    let mut a3_files = BTreeMap::new();
    let mut a3_sums = HashMap::new();
    for f in &a3_ir.functions {
        a3_sums.insert(
            ("m.rs".to_string(), f.qual_name.clone(), f.start_line),
            FunctionSummary::from_rvsdg(f),
        );
    }
    a3_files.insert("m.rs".to_string(), a3_ir);
    let a3_cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("."),
        files_indexed: 1,
        files: a3_files,
        summaries: a3_sums,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    let a3_hits = mine_may_belief_outliers(&a3_cone);
    assert!(
        a3_hits.is_empty(),
        "generic stdlib method `insert` must NOT fire A3: {a3_hits:?}"
    );

    // 5. Offline default excludes unverified OPEN probes (`d3-mutation-silent-swallow`) unless `--include-open` is set.
    let tmp = tempfile::TempDir::with_prefix("sniff-offline-open-").unwrap();
    std::fs::write(
        tmp.path().join("swallow.py"),
        r#"
def save_item(db, item):
    try:
        db.commit(item)
    except Exception:
        pass
"#,
    )
    .unwrap();
    let base_report = run_scan(&ScanOptions {
        target_path: tmp.path().to_path_buf(),
        check: CheckMode::Contracts,
        offline: true,
        include_open: false,
        skip_dotenv: true,
        ..ScanOptions::default()
    })
    .unwrap();
    let open_report = run_scan(&ScanOptions {
        target_path: tmp.path().to_path_buf(),
        check: CheckMode::Contracts,
        offline: true,
        include_open: true,
        skip_dotenv: true,
        ..ScanOptions::default()
    })
    .unwrap();
    assert!(
        !base_report
            .findings
            .iter()
            .any(|f| f.kind == "d3-mutation-silent-swallow"),
        "default --offline must not emit unverified OPEN D3 probes: {:?}",
        base_report.findings
    );
    assert!(
        open_report
            .findings
            .iter()
            .any(|f| f.kind == "d3-mutation-silent-swallow"),
        "--offline --include-open must include unverified OPEN D3 probes: {:?}",
        open_report.findings
    );
}

#[test]
fn cross_file_architectural_slop_s5_s1_repack_and_s7_single_impl() {
    use super::slop::{
        SlopKind, analyze_cross_file_slop, detect_s5_ceremony_compression,
        detect_s7_single_impl_abstractions,
    };
    use super::summaries::{FunctionSummary, LocalConeIndex};
    use std::collections::{BTreeMap, HashMap, HashSet};

    // --- 1. Cross-file S5 + S1 repacking across 4 files (controller -> service -> adapter -> repo) ---
    let controller_ts = r#"
export function handleCreateOrder(userId: string, orgId: string, mode: string) {
    const reqDto = { userId, orgId, mode };
    const svcResult = executeOrderService(reqDto);
    const outId = svcResult.orderId;
    const outStatus = svcResult.status;
    return sendHttpJson(outId, outStatus);
}
"#;
    let service_ts = r#"
export function executeOrderService(dto: any) {
    const adapterPayload = {
        uid: dto.userId,
        oid: dto.orgId,
        kind: dto.mode,
    };
    return runOrderAdapter(adapterPayload);
}
"#;
    let adapter_ts = r#"
export function runOrderAdapter(payload: any) {
    const record = {
        u: payload.uid,
        o: payload.oid,
        k: payload.kind,
    };
    return persistOrderRecord(record);
}
"#;
    let repo_ts = r#"
export function persistOrderRecord(rec: any) {
    const row = dbInsert(rec.u, rec.o, rec.k);
    return { orderId: row, status: "ok" };
}
"#;

    let mut files = BTreeMap::new();
    let mut sums = HashMap::new();
    let mut srcs = HashMap::new();
    for (p, s) in [
        ("src/controller.ts", controller_ts),
        ("src/service.ts", service_ts),
        ("src/adapter.ts", adapter_ts),
        ("src/repo.ts", repo_ts),
    ] {
        let ir = lower_source_file(p, s).unwrap();
        for f in &ir.functions {
            sums.insert(
                (p.to_string(), f.qual_name.clone(), f.start_line),
                FunctionSummary::from_rvsdg(f),
            );
        }
        files.insert(p.to_string(), ir);
        srcs.insert(p.to_string(), s.to_string());
    }
    let cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("__nonexistent_test_root__"),
        files_indexed: files.len(),
        files,
        summaries: sums,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };

    let s5_hits = detect_s5_ceremony_compression(&cone, &HashSet::new());
    assert!(
        s5_hits.iter().any(|c| {
            c.kind == SlopKind::CeremonyCompression
                && c.primary_function == "handleCreateOrder"
                && c.proof_fact.contains("Cross-file e-graph compression")
        }),
        "expected cross-file S5 ceremony collapse for 4-layer DTO repacking chain: {s5_hits:?}"
    );

    let s1_hits: Vec<_> = analyze_cross_file_slop(&cone)
        .into_iter()
        .filter(|c| c.kind == SlopKind::PassThroughWrapper)
        .collect();
    assert!(
        s1_hits
            .iter()
            .any(|c| c.primary_function == "executeOrderService"),
        "expected S1 multi-hop repacking chain hit for executeOrderService -> runOrderAdapter: {s1_hits:?}"
    );

    // --- 2. S7 Single-Impl Behavioral Abstractions (TS, Python, Rust) ---
    let ts_ifaces = r#"
export interface OrderStorePort {
    saveOrder(id: string): Promise<void>;
    loadOrder(id: string): Promise<string>;
}

export interface UserProps {
    id: string;
    name: string;
}

export interface CacheBackend {
    get(key: string): string;
    set(key: string, val: string): void;
}
"#;
    let ts_impls = r#"
export class SqlOrderStore implements OrderStorePort {
    async saveOrder(id: string) {}
    async loadOrder(id: string) { return id; }
}
export class RedisCache implements CacheBackend {
    get(k: string) { return k; }
    set(k: string, v: string) {}
}
export class MemoryCache implements CacheBackend {
    get(k: string) { return k; }
    set(k: string, v: string) {}
}
"#;
    let py_abc = r#"
from abc import ABC, abstractmethod

class BasePaymentGateway(ABC):
    @abstractmethod
    def charge(self, amount: int) -> bool: ...
    @abstractmethod
    def refund(self, tx_id: str) -> bool: ...

class StripePaymentGateway(BasePaymentGateway):
    def charge(self, amount: int) -> bool:
        return True
    def refund(self, tx_id: str) -> bool:
        return True
"#;
    let rs_traits = r#"
pub(crate) trait InternalStorageAdapter {
    fn read_blob(&self, id: &str) -> Vec<u8>;
    fn write_blob(&self, id: &str, data: &[u8]);
}
pub trait PublicExtensionTrait {
    fn hook_a(&self);
    fn hook_b(&self);
}
struct LocalDiskAdapter;
impl InternalStorageAdapter for LocalDiskAdapter {
    fn read_blob(&self, _id: &str) -> Vec<u8> { Vec::new() }
    fn write_blob(&self, _id: &str, _data: &[u8]) {}
}
impl PublicExtensionTrait for LocalDiskAdapter {
    fn hook_a(&self) {}
    fn hook_b(&self) {}
}
"#;
    let mut s7_srcs = HashMap::new();
    s7_srcs.insert("src/ports.ts".to_string(), ts_ifaces.to_string());
    s7_srcs.insert("src/impls.ts".to_string(), ts_impls.to_string());
    s7_srcs.insert("py/gateway.py".to_string(), py_abc.to_string());
    s7_srcs.insert("rs/storage.rs".to_string(), rs_traits.to_string());
    let s7_hits = detect_s7_single_impl_abstractions(&cone, &s7_srcs);
    let hit_names: HashSet<&str> = s7_hits
        .iter()
        .map(|c| c.primary_function.as_str())
        .collect();
    assert!(
        hit_names.contains("OrderStorePort")
            && hit_names.contains("BasePaymentGateway")
            && hit_names.contains("InternalStorageAdapter"),
        "expected S7 hits for single-impl TS interface, Python ABC, and internal Rust trait: {s7_hits:?}"
    );
    assert!(
        !hit_names.contains("UserProps")
            && !hit_names.contains("CacheBackend")
            && !hit_names.contains("PublicExtensionTrait"),
        "data interface, multi-impl interface, and public Rust trait must NOT fire S7: {s7_hits:?}"
    );
}

#[test]
fn stress_test_precision_regressions_all_eight_classes() {
    use super::aar::{
        AssumptionSource, ResolutionVerdict, mine_unawaited_async_calls,
        resolve_function_assumptions,
    };
    use super::bloat::detect_b2_mixed_concerns;
    use super::slop::{
        SlopKind, analyze_cross_file_slop, detect_drifted_clone_guards,
        detect_s4_dead_internal_helpers, detect_s5_ceremony_compression,
    };
    use super::summaries::{FunctionSummary, LocalConeIndex};
    use std::collections::{BTreeMap, HashMap, HashSet};

    // 1. A2 must-belief: Python comprehension filter & already-proven-nonnull default must NOT fire A2.
    let py_a2 = r#"
def comp_filter(items):
    return {
        parsed.id: parsed.value
        for parsed in items
        if parsed is not None
    }

def defaulted_param(hidden_params=None):
    if hidden_params is None:
        hidden_params = {}
    val = hidden_params.get("k", 1)
    if hidden_params is not None:
        return val + 1
    return 0
"#;
    let a2_ir = lower_source_file("a2_ok.py", py_a2).unwrap();
    for f in &a2_ir.functions {
        let res = resolve_function_assumptions(f, &a2_ir, None);
        assert!(
            !res.iter()
                .any(|r| r.source == AssumptionSource::MustBeliefContradiction),
            "unexpected A2 false positive in `{}`: {res:?}",
            f.name
        );
    }

    // 2. SAT Rust loop-populated Option (`let mut x = None; for ... { match ... { x = Some(...) } } x.unwrap()`).
    let rs_loop_opt = r#"
pub fn parse_bounds(bounds: &[u32]) -> u32 {
    let mut last_span = None;
    let mut found = false;
    for b in bounds {
        match b {
            0 => { found = true; break; }
            v => { last_span = Some(*v); }
        }
    }
    if !found {
        return last_span.unwrap();
    }
    0
}
"#;
    let rs_ir = lower_source_file("ty.rs", rs_loop_opt).unwrap();
    let rs_res = resolve_function_assumptions(&rs_ir.functions[0], &rs_ir, None);
    assert!(
        !rs_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "loop-populated Option in Rust must not emit false SAT critical: {rs_res:?}"
    );

    // 3. SAT guards: `while boundary > 0`, TS `includes ? indexOf`, Python `match/case _`, and `AlwaysThrows`.
    let py_guards = r#"
def scan_prefix(tool_name: str, sep: str):
    boundary = tool_name.rfind(sep)
    while boundary > 0:
        part = tool_name[:boundary]
        if part:
            return part
        boundary = tool_name.rfind(sep, 0, boundary - 1)
    return None

def match_exhaustive(mode: str):
    source = None
    match mode:
        case "a":
            source = make_a()
        case "b":
            source = make_b()
        case _:
            return {}
    return source.load()

class AuthSvc:
    def _fail(self):
        raise ValueError("invalid")

    def login(self, items):
        account = None
        for it in items:
            account = it
        if account is None:
            self._fail()
        return account.id
"#;
    let py_g_ir = lower_source_file("guards_ok.py", py_guards).unwrap();
    for f in &py_g_ir.functions {
        let res = resolve_function_assumptions(f, &py_g_ir, None);
        assert!(
            !res.iter()
                .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
            "guarded `{}` must not emit SAT violation: {res:?}",
            f.name
        );
    }

    let ts_inc = r#"
export function splitQuery(text: string): string {
    const queryStart = text.includes("?") ? text.indexOf("?") : text.length;
    return text.slice(0, queryStart);
}
"#;
    let ts_inc_ir = lower_source_file("mapper.ts", ts_inc).unwrap();
    let ts_inc_res = resolve_function_assumptions(&ts_inc_ir.functions[0], &ts_inc_ir, None);
    assert!(
        !ts_inc_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "includes('?') ? indexOf('?') guard must not emit SAT: {ts_inc_res:?}"
    );

    // 4. D2 unawaited async: must NOT collide on unrelated external receivers, callback params, or context locals.
    let py_d2_other = r#"
class OtherService:
    async def destroy_binding(self):
        return 1

    async def delete_by_id(self, x):
        return x

    async def _release_slot(self):
        return 1
"#;
    let py_d2_caller = r#"
class Consumer:
    def run_sync(self, backend, collection, item_id):
        with backend.binding_destroyer() as destroy_binding:
            destroy_binding(item_id)
        collection.data.delete_by_id(item_id)

    async def release(self):
        if self._release_slot is not None:
            self._release_slot()
        await self.real_async_cleanup()

    async def real_async_cleanup(self):
        return 1

    async def buggy_missing_await(self):
        self.real_async_cleanup()
"#;
    let mut d2_files = BTreeMap::new();
    let mut d2_sums = HashMap::new();
    for (p, s) in [("other.py", py_d2_other), ("consumer.py", py_d2_caller)] {
        let ir = lower_source_file(p, s).unwrap();
        for f in &ir.functions {
            d2_sums.insert(
                (p.to_string(), f.qual_name.clone(), f.start_line),
                FunctionSummary::from_rvsdg(f),
            );
        }
        d2_files.insert(p.to_string(), ir);
    }
    let d2_cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("."),
        files_indexed: 2,
        files: d2_files,
        summaries: d2_sums,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    let d2_hits = mine_unawaited_async_calls(&d2_cone);
    assert!(
        d2_hits
            .iter()
            .any(|h| h.function == "Consumer.buggy_missing_await"),
        "expected genuine same-class unawaited async call to fire D2: {d2_hits:?}"
    );
    assert!(
        !d2_hits.iter().any(|h| matches!(
            h.function.as_str(),
            "Consumer.run_sync" | "Consumer.release"
        )),
        "external receiver / ctx local / callable field must NOT fire D2: {d2_hits:?}"
    );

    // 5. D1 drifted clone: symmetric twins that BOTH have guarded + unguarded `find()` must NOT fire.
    let rs_twins = r#"
pub fn twin_a(xs: &[i32], ys: &[i32], k: i32) -> i32 {
    let a = xs.iter().find(|v| **v == k);
    if a.is_some() {
        return 1;
    }
    let b = ys.iter().find(|v| **v == k).unwrap();
    let c = b + 1;
    let d = c + 2;
    let e = d + 3;
    e + 4
}

pub fn twin_b(xs: &[i32], ys: &[i32], k: i32) -> i32 {
    let a = xs.iter().find(|v| **v == k);
    if a.is_some() {
        return 2;
    }
    let b = ys.iter().find(|v| **v == k).unwrap();
    let c = b + 1;
    let d = c + 2;
    let e = d + 3;
    e + 5
}
"#;
    let d1_ir = lower_source_file("twins.rs", rs_twins).unwrap();
    let mut d1_files = BTreeMap::new();
    let mut d1_sums = HashMap::new();
    for f in &d1_ir.functions {
        d1_sums.insert(
            ("twins.rs".to_string(), f.qual_name.clone(), f.start_line),
            FunctionSummary::from_rvsdg(f),
        );
    }
    d1_files.insert("twins.rs".to_string(), d1_ir);
    let d1_cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("."),
        files_indexed: 1,
        files: d1_files,
        summaries: d1_sums,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    let d1_hits = detect_drifted_clone_guards(&d1_cone);
    assert!(
        d1_hits.is_empty(),
        "symmetric twins that both guard and unwrap `find` must not fire D1: {d1_hits:?}"
    );

    // 6. S2 dead params: Rust closure param `f` & TS `throw new Err({ modelType })` must NOT fire S2.
    let rs_closure_param = r#"
struct Q;
impl Q {
    fn with_locked<R>(&self, f: impl FnOnce(u32) -> R) -> R {
        self.with_inner(|inner| f(inner))
    }
    pub fn a(&self) -> u32 { self.with_locked(|x| x + 1) }
    pub fn b(&self) -> u32 { self.with_locked(|x| x + 2) }
    pub fn c(&self) -> u32 { self.with_locked(|x| x + 3) }
}
"#;
    let ts_new_throw = r#"
export class Reg {
    private splitId(id: string, modelType: string): string {
        const idx = id.indexOf(":");
        if (idx === -1) {
            throw new NoSuchModelError({ id, modelType, message: `bad ${modelType}` });
        }
        return id.slice(0, idx);
    }
    a(id: string) { return this.splitId(id, "lm"); }
    b(id: string) { return this.splitId(id, "emb"); }
    c(id: string) { return this.splitId(id, "img"); }
}
"#;
    for (fname, src) in [("q.rs", rs_closure_param), ("reg.ts", ts_new_throw)] {
        let ir = lower_source_file(fname, src).unwrap();
        let mut files = BTreeMap::new();
        let mut sums = HashMap::new();
        for f in &ir.functions {
            sums.insert(
                (fname.to_string(), f.qual_name.clone(), f.start_line),
                FunctionSummary::from_rvsdg(f),
            );
        }
        files.insert(fname.to_string(), ir);
        let cone = LocalConeIndex {
            repo_root: std::path::PathBuf::from("."),
            files_indexed: 1,
            files,
            summaries: sums,
            call_edges: Vec::new(),
            elapsed_ms: 0,
        };
        let s2_hits: Vec<_> = analyze_cross_file_slop(&cone)
            .into_iter()
            .filter(|c| c.kind == SlopKind::ConstantPlumbedParam)
            .collect();
        assert!(
            s2_hits.is_empty(),
            "closure param / new-throw arg in `{fname}` must not fire S2: {s2_hits:?}"
        );
    }

    // 7. S4 dead helpers: JS/TS `$` in identifier (`get$ref`) must be recognized as referenced.
    let ts_dollar = r#"
const get$ref = (x: string) => {
    const a = x.trim();
    const b = a.toLowerCase();
    const c = b.replace(" ", "_");
    const d = c + "_ref";
    const e = d.slice(0, 32);
    const f = e + "_ok";
    return f;
};
export function parseDef(x: string) {
    return get$ref(x);
}
"#;
    let d_ir = lower_source_file("parse.ts", ts_dollar).unwrap();
    let mut s4_files = BTreeMap::new();
    let mut s4_sums = HashMap::new();
    let mut s4_srcs = HashMap::new();
    for f in &d_ir.functions {
        s4_sums.insert(
            ("parse.ts".to_string(), f.qual_name.clone(), f.start_line),
            FunctionSummary::from_rvsdg(f),
        );
    }
    s4_files.insert("parse.ts".to_string(), d_ir);
    s4_srcs.insert("parse.ts".to_string(), ts_dollar.to_string());
    let s4_cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("__nonexistent_test_root__"),
        files_indexed: 1,
        files: s4_files,
        summaries: s4_sums,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    let s4_hits = detect_s4_dead_internal_helpers(&s4_cone, &s4_srcs);
    assert!(
        s4_hits.is_empty(),
        "referenced JS identifier with `$` (`get$ref`) must not fire S4: {s4_hits:?}"
    );

    // 8. S5 must not fire purely for calling two clean helper methods with 0 deforestation/branch collapse,
    // and B2 must skip Alembic migration `upgrade()`.
    let rs_clean = r#"
struct Cur { ptr: usize }
impl Cur {
    fn ignore_none(&mut self) { self.ptr += 1; }
    fn entry(&self) -> usize { self.ptr * 2 }
    pub(crate) fn skip(&mut self) -> usize {
        self.ignore_none();
        let e = self.entry();
        if e == 0 { return 0; }
        if e == 1 { return 2; }
        e + 1
    }
}
"#;
    let s5_ir = lower_source_file("cur.rs", rs_clean).unwrap();
    let mut s5_files = BTreeMap::new();
    let mut s5_sums = HashMap::new();
    for f in &s5_ir.functions {
        s5_sums.insert(
            ("cur.rs".to_string(), f.qual_name.clone(), f.start_line),
            FunctionSummary::from_rvsdg(f),
        );
    }
    s5_files.insert("cur.rs".to_string(), s5_ir);
    let s5_cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("."),
        files_indexed: 1,
        files: s5_files,
        summaries: s5_sums,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    assert!(
        detect_s5_ceremony_compression(&s5_cone, &HashSet::new()).is_empty(),
        "clean helper calls with 0 deforestation/branch collapse must not fire S5"
    );

    let mig_py = "def upgrade():\n".to_string() + &"    op.create_table('t')\n".repeat(75);
    let mig_ir = lower_source_file("api/migrations/versions/001.py", &mig_py).unwrap();
    assert!(
        detect_b2_mixed_concerns("api/migrations/versions/001.py", &mig_ir.functions[0]).is_none(),
        "migration upgrade() must not fire B2"
    );
}

#[test]
fn wide_sweep_precision_regressions_all_ten_classes() {
    use super::slop::detect_s7_single_impl_abstractions;
    use std::collections::{BTreeMap, HashMap};

    // 1. Python `%` string formatting with `{}` must NOT fire DivNonZero, while real `1 / 0`
    //    and real unguarded `xs = []; xs[0]` still fire SAT.
    let py_cases = r#"
def py_str_format_mod(candidate_pat):
    text_candidate_subs = {}
    return candidate_pat % text_candidate_subs

def py_bare_yield_recv():
    res = yield
    return res.get_result()

def py_correlated_gamma(arm, item):
    if arm:
        arm_collection = []
    if arm:
        arm_collection.append(item)
    return 1

def py_for_else_rebind(klass_info, items):
    for part in items:
        klass_info.get("related", [])
        for it in items:
            if it.is_match():
                klass_info = it
                break
        else:
            klass_info = None
            break
    if klass_info is not None:
        return klass_info.name
    return ""

def py_mutated_empty_list_arg():
    items = []
    populate_items(items)
    return items[0]

def py_real_empty_index():
    xs = []
    return xs[0]

def py_real_div_zero():
    d = 0
    return 10 / d
"#;
    let py_ir = lower_source_file("regressions.py", py_cases).unwrap();
    for f in &py_ir.functions {
        let sats: Vec<_> = resolve_function_assumptions(f, &py_ir, None)
            .into_iter()
            .filter(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. }))
            .collect();
        if matches!(f.name.as_str(), "py_real_empty_index" | "py_real_div_zero") {
            assert!(
                !sats.is_empty(),
                "expected real SAT bug in `{}`",
                f.qual_name
            );
        } else {
            assert!(
                sats.is_empty(),
                "Python regression `{}` produced false SAT: {sats:?}",
                f.qual_name
            );
        }
    }

    // 6-10. TypeScript/JS regressions:
    //   - `arr[0]?.offset ?? 0` (out-of-bounds indexing returns undefined, never throws)
    //   - empty array passed to mutating helper (`getPointSnaps(..., nearestSnapsX)`)
    //   - truthiness guard on `organizations.find(...) ?? null` (and `Array.find` is NOT `-1`)
    //   - `typeof block?.text === "string"` and `typeof block?.meta !== "undefined"` narrowing
    //   - module-level lazy singleton init (`if (!telemetrySingleton) telemetrySingleton = ...`)
    let ts_cases = r#"
let telemetrySingleton: { loggerAttached: boolean } | null = null;

export function tsSafeEmptyIndex(getPointSnaps: (xs: any[]) => void) {
    const nearestSnapsX: any[] = [];
    getPointSnaps(nearestSnapsX);
    return nearestSnapsX[0]?.offset ?? 0;
}

export function tsNullCoalesceTruthiness(organizations: Array<{ id: string; active: boolean }>) {
    const activeOrg = organizations.find((o) => o.active) ?? null;
    return activeOrg ? activeOrg.id : null;
}

export function tsTypeofOptionalChain(block?: { text?: string; meta?: { kind: string } }) {
    if (typeof block?.text === "string") {
        return block.text.trim();
    }
    if (typeof block?.meta !== "undefined") {
        return block.meta;
    }
    return "";
}

export function tsLazyModuleSingleton() {
    if (!telemetrySingleton) {
        telemetrySingleton = { loggerAttached: false };
    }
    telemetrySingleton.loggerAttached = true;
    return telemetrySingleton.loggerAttached;
}

export function tsOptionalChainTruthyAnd(raw?: { data?: { ok: boolean } }) {
    const env = raw && typeof raw === "object" ? raw : undefined;
    return env?.data && typeof env.data === "object" ? env.data : env;
}

export function tsDeferredCallbackInit(init: () => { cfg: string }) {
    let bootstrap: { cfg: string } | undefined;
    const getCfg = () => bootstrap.cfg;
    bootstrap = init();
    return getCfg();
}
"#;
    let ts_ir = lower_source_file("regressions.ts", ts_cases).unwrap();
    for f in &ts_ir.functions {
        let sats: Vec<_> = resolve_function_assumptions(f, &ts_ir, None)
            .into_iter()
            .filter(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. }))
            .collect();
        assert!(
            sats.is_empty(),
            "TS regression `{}` produced false SAT: {sats:?}",
            f.qual_name
        );
    }

    // 5. S7 must skip test files (`tests.rs`) and ignore Rust raw strings / Python docstrings /
    //    TS template literals containing embedded `trait` / `interface` / `class` fixtures.
    let rs_raw_fixture = r####"
pub fn helper() -> &'static str {
    let embedded = r#"
trait FakeEmbeddedTrait {
    fn a(&self) -> usize;
    fn b(&self) -> usize;
}
struct FakeImpl;
impl FakeEmbeddedTrait for FakeImpl {
    fn a(&self) -> usize { 1 }
    fn b(&self) -> usize { 2 }
}
"#;
    embedded
}

#[cfg(test)]
mod unit_tests {
    trait TestOnlyTrait {
        fn one(&self) -> usize;
        fn two(&self) -> usize;
    }
    struct TestOnlyImpl;
    impl TestOnlyTrait for TestOnlyImpl {
        fn one(&self) -> usize { 1 }
        fn two(&self) -> usize { 2 }
    }
}
"####;
    let mut srcs = HashMap::new();
    srcs.insert(
        "src/prod_with_fixture.rs".to_string(),
        rs_raw_fixture.to_string(),
    );
    srcs.insert(
        "src/engine/tests.rs".to_string(),
        rs_raw_fixture.to_string(),
    );
    let cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("__nonexistent_test_root__"),
        files_indexed: 0,
        files: BTreeMap::new(),
        summaries: HashMap::new(),
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    let s7_hits = detect_s7_single_impl_abstractions(&cone, &srcs);
    assert!(
        s7_hits.is_empty(),
        "S7 must ignore test files, #[cfg(test)] blocks, and multiline raw strings: {s7_hits:?}"
    );
}

#[test]
fn lowering_summaries_a2_d2_s2_precision_regressions() {
    use super::aar::mine_unawaited_async_calls;
    use super::summaries::OutcomeFact;
    use std::collections::{BTreeMap, HashMap};

    // 1. TS `ctx.varCounter++` (UpdateExpression) must mark `ctx` as live (no false S2).
    let ts_update = r#"
function newVar(ctx: { varCounter: number }): string {
    return `v${ctx.varCounter++}`;
}
"#;
    let upd_ir = lower_source_file("compile.ts", ts_update).unwrap();
    let upd_sum = FunctionSummary::from_rvsdg(&upd_ir.functions[0]);
    assert_eq!(
        upd_sum.param_interferes,
        vec![true],
        "ctx.varCounter++ must make `ctx` interfere with effects/outputs"
    );

    // 2. TS destructuring assignment `[nodeToReplace, currentNode] = ...` + compound `||` guard on `indexOf`.
    let ts_destr = r#"
function frontmatterCloseIndex(lines: string[]): number {
    const closeIndex = lines.indexOf("---", 1);
    if (lines[0] !== "---" || closeIndex === -1) throw new Error("no frontmatter");
    return closeIndex;
}

export function insertFrontmatter(skillMd: string) {
    const lines = skillMd.split("\n");
    const closeIndex = frontmatterCloseIndex(lines);
    return lines.slice(1, closeIndex);
}

export function replaceEntity(node: any, match: any, createNode: any) {
    if (!node.isSimpleText()) return;
    let currentNode = node;
    let nodeToReplace;
    if (match.start === 0) {
        [nodeToReplace, currentNode] = currentNode.splitText(match.end);
    } else {
        [, nodeToReplace, currentNode] = currentNode.splitText(match.start, match.end);
    }
    nodeToReplace.replace(createNode(nodeToReplace));
    if (currentNode == null) return;
}
"#;
    let destr_ir = lower_source_file("editor.ts", ts_destr).unwrap();
    let fm_sum = FunctionSummary::from_rvsdg(
        destr_ir
            .functions
            .iter()
            .find(|f| f.name == "frontmatterCloseIndex")
            .unwrap(),
    );
    assert!(
        !fm_sum.outcomes.contains(&OutcomeFact::CanReturnNegOne),
        "compound `if (a || closeIndex === -1) throw` must prevent CanReturnNegOne: {:?}",
        fm_sum.outcomes
    );
    for f in &destr_ir.functions {
        let sats: Vec<_> = resolve_function_assumptions(f, &destr_ir, None)
            .into_iter()
            .filter(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. }))
            .collect();
        assert!(
            sats.is_empty(),
            "TS destructuring / compound-guarded summary in `{}` produced false SAT: {sats:?}",
            f.qual_name
        );
    }

    // 3. Rust `let Some(x) = x else { return ... }; async { serialize(&x) }.await` keeps `x` live.
    let rs_async = r#"
async fn run_response_callback(cache_policy: Option<String>, data: String) -> String {
    let Some(cache_policy) = cache_policy else {
        return data;
    };
    async {
        write_atomic(&cache_policy, &data);
        data
    }
    .await
}
"#;
    let rs_ir = lower_source_file("cached_client.rs", rs_async).unwrap();
    let rs_sum = FunctionSummary::from_rvsdg(&rs_ir.functions[0]);
    assert_eq!(
        rs_sum.param_interferes,
        vec![true, true],
        "Rust `async {{ ... }}` block must keep `cache_policy` live"
    );

    // 4. Python `global` assignment emits side effect; `meta = x or {}` + `while cur is not None`
    //    do not trigger A2; transitive `self._invalid_credentials()` -> `self._fail()` narrows SAT.
    let py_cases = r#"
def _set_task_join_will_block(blocks):
    global _task_join_will_block
    _task_join_will_block = blocks

def transform_meta(message):
    meta = message.meta or {}
    filename = meta.get("file_name", None)
    return meta.copy() if meta is not None else {}

def detect_cycle(nodes, nodes_by_id):
    for n in nodes:
        cur_id = n.get("id", "")
        cur = n
        depth = 0
        while cur is not None and depth < 64:
            parent = cur.get("parentId")
            cur = nodes_by_id.get(parent)
            depth += 1
    return True

class LoginService:
    def _fail(self, err):
        raise err

    def _invalid_credentials(self, email):
        self._fail(ValueError(email))

    def login(self, candidates, email):
        account = None
        for c in candidates:
            if c.matches(email):
                account = c
                break
        if account is None:
            self._invalid_credentials(email)
        return account.id
"#;
    let py_ir = lower_source_file("py_reg.py", py_cases).unwrap();
    let glob_sum = FunctionSummary::from_rvsdg(
        py_ir
            .functions
            .iter()
            .find(|f| f.name == "_set_task_join_will_block")
            .unwrap(),
    );
    assert_eq!(
        glob_sum.param_interferes,
        vec![true],
        "Python `global` write must mark `blocks` live"
    );
    for f in &py_ir.functions {
        let sats: Vec<_> = resolve_function_assumptions(f, &py_ir, None)
            .into_iter()
            .filter(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. }))
            .collect();
        assert!(
            sats.is_empty(),
            "Python PR1 regression `{}` produced false SAT: {sats:?}",
            f.qual_name
        );
    }

    // 5. D2: TS `async` function with 0 `await`s and no return (`handleError`) must NOT fire D2,
    //    while a real `async` function containing `await` (`persistAudit`) MUST still fire D2.
    let ts_d2 = r#"
export const handleError = async (msg: string) => {
    logToast(msg);
};
export const persistAudit = async (id: string) => {
    await sendAuditRequest(id);
};
export async function submitOrder(id: string) {
    handleError("warn");
    persistAudit(id);
    return id;
}
"#;
    let d2_ir = lower_source_file("orders.ts", ts_d2).unwrap();
    let mut files = BTreeMap::new();
    let mut sums = HashMap::new();
    for f in &d2_ir.functions {
        sums.insert(
            ("orders.ts".to_string(), f.qual_name.clone(), f.start_line),
            FunctionSummary::from_rvsdg(f),
        );
    }
    files.insert("orders.ts".to_string(), d2_ir);
    let d2_cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("."),
        files_indexed: 1,
        files,
        summaries: sums,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    let d2_hits = mine_unawaited_async_calls(&d2_cone);
    assert!(
        !d2_hits.iter().any(|h| h.predicate.contains("handleError")),
        "sync-body async `handleError` (0 awaits) must not fire D2: {d2_hits:?}"
    );
    assert!(
        d2_hits.iter().any(|h| h.predicate.contains("persistAudit")),
        "genuinely async `persistAudit` (contains await) must still fire D2: {d2_hits:?}"
    );
}

#[test]
fn structural_slop_and_bloat_precision_regressions() {
    use super::bloat::{
        detect_b1_control_flag_spaghetti, detect_b2_mixed_concerns, detect_b3_wheel_reinvention,
    };
    use super::slop::{
        SlopKind, analyze_cross_file_slop, detect_s4_dead_internal_helpers,
        detect_s5_ceremony_compression, detect_s7_single_impl_abstractions,
    };
    use std::collections::{BTreeMap, HashMap, HashSet};

    // 1. S1 must NOT flag struct constructors (`Self { ..., description: format!(...) }`)
    //    or list spread combiners (`[*_get_builtin_permissions(opts), *opts.permissions]`).
    let rs_ctor = r#"
struct Deprecation {
    id: &'static str,
    version: &'static str,
    description: String,
}
impl Deprecation {
    fn attribute(version: &'static str, old: &str, new: &str) -> Self {
        Self {
            id: "old_attribute",
            version,
            description: format!("{} -> {}", old, new),
        }
    }
    fn build(v: &'static str, a: &str, b: &str) -> Self {
        Self::attribute(v, a, b)
    }
}
"#;
    let py_spread = r#"
def _get_builtin_permissions(opts):
    return [opts.default_a, opts.default_b]

def _get_all_permissions(opts):
    return [*_get_builtin_permissions(opts), *opts.permissions]

def create_permissions(opts):
    return _get_all_permissions(opts)
"#;
    for (fname, src) in [("item.rs", rs_ctor), ("perms.py", py_spread)] {
        let ir = lower_source_file(fname, src).unwrap();
        let mut files = BTreeMap::new();
        let mut sums = HashMap::new();
        for f in &ir.functions {
            sums.insert(
                (fname.to_string(), f.qual_name.clone(), f.start_line),
                FunctionSummary::from_rvsdg(f),
            );
        }
        files.insert(fname.to_string(), ir);
        let cone = LocalConeIndex {
            repo_root: std::path::PathBuf::from("."),
            files_indexed: 1,
            files,
            summaries: sums,
            call_edges: Vec::new(),
            elapsed_ms: 0,
        };
        let s1_hits: Vec<_> = analyze_cross_file_slop(&cone)
            .into_iter()
            .filter(|c| c.kind == SlopKind::PassThroughWrapper)
            .collect();
        assert!(
            s1_hits.is_empty(),
            "constructor / list combiner in `{fname}` must not fire S1: {s1_hits:?}"
        );
    }

    // 2. S4 must skip Rust `*_tests.rs` files, and S7 must skip `*Extension` Rust traits.
    let rs_test_and_ext = r#"
fn helper_in_test_file(x: usize) -> usize {
    let a = x + 1;
    let b = a * 2;
    let c = b + 3;
    let d = c * 4;
    let e = d + 5;
    let f = e * 6;
    f + 7
}
trait DeclarationsIteratorExtension {
    fn first_decl(&self) -> usize;
    fn second_decl(&self) -> usize;
}
struct DeclarationsIterator;
impl DeclarationsIteratorExtension for DeclarationsIterator {
    fn first_decl(&self) -> usize { 1 }
    fn second_decl(&self) -> usize { 2 }
}
"#;
    let t_ir = lower_source_file("crates/foo/windows_emulation_tests.rs", rs_test_and_ext).unwrap();
    let mut t_files = BTreeMap::new();
    let mut t_sums = HashMap::new();
    let mut t_srcs = HashMap::new();
    for f in &t_ir.functions {
        t_sums.insert(
            (
                "crates/foo/windows_emulation_tests.rs".to_string(),
                f.qual_name.clone(),
                f.start_line,
            ),
            FunctionSummary::from_rvsdg(f),
        );
    }
    t_files.insert("crates/foo/windows_emulation_tests.rs".to_string(), t_ir);
    t_srcs.insert(
        "crates/foo/windows_emulation_tests.rs".to_string(),
        rs_test_and_ext.to_string(),
    );
    t_srcs.insert(
        "crates/foo/reachability.rs".to_string(),
        rs_test_and_ext.to_string(),
    );
    let t_cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("__nonexistent_test_root__"),
        files_indexed: 1,
        files: t_files,
        summaries: t_sums,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    assert!(
        detect_s4_dead_internal_helpers(&t_cone, &t_srcs).is_empty(),
        "S4 must skip `*_tests.rs` files"
    );
    assert!(
        detect_s7_single_impl_abstractions(&t_cone, &t_srcs).is_empty(),
        "S7 must skip Rust `*Extension` traits"
    );

    // 3. S5 must NOT inline a 2-caller shared helper (`basename_tokens`) whose match arms return None.
    let rs_glob = r#"
struct Glob { ci: bool, tokens: Vec<u8> }
impl Glob {
    fn basename_tokens(&self) -> Option<&[u8]> {
        if self.tokens.is_empty() { return None; }
        for t in &self.tokens {
            match *t {
                1 => return None,
                2 => return None,
                3 => return None,
                4 => return None,
                5 => return None,
                _ => {}
            }
        }
        Some(&self.tokens)
    }
    fn basename_literal(&self) -> Option<String> {
        if self.ci { return None; }
        let toks = self.basename_tokens()?;
        let mut s = String::new();
        for t in toks { s.push(*t as char); }
        Some(s)
    }
    fn basename_regex(&self) -> Option<String> {
        let toks = self.basename_tokens()?;
        Some(format!("{:?}", toks))
    }
}
"#;
    let g_ir = lower_source_file("glob.rs", rs_glob).unwrap();
    let mut g_files = BTreeMap::new();
    let mut g_sums = HashMap::new();
    for f in &g_ir.functions {
        g_sums.insert(
            ("glob.rs".to_string(), f.qual_name.clone(), f.start_line),
            FunctionSummary::from_rvsdg(f),
        );
    }
    g_files.insert("glob.rs".to_string(), g_ir);
    let g_cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("."),
        files_indexed: 1,
        files: g_files,
        summaries: g_sums,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    assert!(
        detect_s5_ceremony_compression(&g_cone, &HashSet::new()).is_empty(),
        "shared 2-caller helper with return-None match arms must not fire S5"
    );

    // 4. B1 must count ONE boolean variable mutated across 2 `if`s as 1 flag (not 2!).
    let rs_single_flag = r#"
fn format_error(has_sub: bool, has_arg: bool, has_val: bool, out: &mut String) {
    let mut suggested = false;
    let p1 = 1;
    let p2 = p1 + 2;
    let p3 = p2 + 3;
    let p4 = p3 + 4;
    let p5 = p4 + 5;
    if has_sub {
        out.push_str("\n");
        if !suggested {
            out.push_str("\n");
            suggested = true;
        }
        emit_a(out, p5);
    }
    let q1 = p5 + 1;
    let q2 = q1 + 2;
    let q3 = q2 + 3;
    let q4 = q3 + 4;
    let q5 = q4 + 5;
    if has_arg {
        out.push_str("\n");
        if !suggested {
            out.push_str("\n");
            suggested = true;
        }
        emit_b(out, q5);
    }
    let r1 = q5 + 1;
    let r2 = r1 + 2;
    let r3 = r2 + 3;
    let r4 = r3 + 4;
    let r5 = r4 + 5;
    if has_val {
        out.push_str("\n");
        if !suggested {
            out.push_str("\n");
            suggested = true;
        }
        emit_c(out, r5);
    }
    let s1 = r5 + 1;
    let s2 = s1 + 2;
    let s3 = s2 + 3;
    let s4 = s3 + 4;
    if suggested {
        emit_done(out, s4);
    }
}
"#;
    let sf_ir = lower_source_file("format.rs", rs_single_flag).unwrap();
    assert!(
        detect_b1_control_flag_spaghetti("format.rs", &sf_ir.functions[0]).is_none(),
        "a single boolean flag (`suggested`) updated in multiple `if`s must NOT fire B1"
    );

    // 5. B2 must NOT split a cohesive builder whose components all flow into the same `return [...]`.
    let mut py_cover = String::from("def _cover(styles, record, run_name):\n");
    for (var, tag) in [("header", "a"), ("meta_table", "b"), ("confidential", "c")] {
        py_cover.push_str(&format!(
            "    {var}_p1 = make_cell(record, '{tag}1')\n    {var}_p2 = make_cell(record, '{tag}2')\n    {var}_p3 = make_cell(record, '{tag}3')\n    {var}_p4 = make_cell(record, '{tag}4')\n    {var}_p5 = make_cell(record, '{tag}5')\n    {var} = build_table({var}_p1, {var}_p2, {var}_p3, {var}_p4, {var}_p5)\n    {var}.apply_style(styles, '{tag}', run_name)\n    {var}_pad1 = 1\n    {var}_pad2 = 2\n    {var}_pad3 = 3\n    {var}_pad4 = 4\n    {var}_pad5 = 5\n    {var}_pad6 = 6\n    {var}_pad7 = 7\n    {var}_pad8 = 8\n    {var}_pad9 = 9\n    {var}_pad10 = 10\n    {var}_pad11 = 11\n    {var}_pad12 = 12\n    {var}_pad13 = 13\n    {var}_pad14 = 14\n    {var}_pad15 = 15\n"
        ));
    }
    py_cover.push_str("    return [header, meta_table, confidential]\n");
    let cov_ir = lower_source_file("report_pdf.py", &py_cover).unwrap();
    assert!(
        detect_b2_mixed_concerns("report_pdf.py", &cov_ir.functions[0]).is_none(),
        "cohesive builder whose clusters all feed the same `return [...]` must NOT fire B2"
    );

    // 6. B3 keeps BOTH tiers for the LLM oracle, ranking Tier 1 (`parseCsv`) above Tier 2 (`solveBezier`).
    let make_pure_loop = |name: &str| {
        let mut s = format!(
            "function {name}(input: string): string[] {{\n  const out: string[] = [];\n  let acc = '';\n  for (let i = 0; i < input.length; i++) {{\n    const ch = input.slice(i, i + 1);\n    if (ch === ',') {{\n      out.push(acc.trim());\n      acc = '';\n    }} else {{\n      acc = acc + ch;\n    }}\n  }}\n"
        );
        for k in 0..25 {
            s.push_str(&format!("  const p{k} = acc.length + {k};\n"));
        }
        s.push_str("  if (acc.length > 0) { out.push(acc.trim()); }\n  return out;\n}\n");
        s
    };
    let b3_t1_src = make_pure_loop("parseCsv");
    let b3_t2_src = make_pure_loop("solveAnalyticalJacobian");
    let b3_t1_ir = lower_source_file("csv.ts", &b3_t1_src).unwrap();
    let b3_t2_ir = lower_source_file("math.ts", &b3_t2_src).unwrap();
    let c1 = detect_b3_wheel_reinvention("csv.ts", &b3_t1_ir.functions[0], &HashSet::new())
        .expect("Tier 1 B3 candidate `parseCsv` must fire");
    let c2 = detect_b3_wheel_reinvention("math.ts", &b3_t2_ir.functions[0], &HashSet::new())
        .expect("Tier 2 B3 candidate must remain available for online LLM judgement");
    assert!(
        c1.score > c2.score
            && c1.proof_fact.contains("stdlib-utility candidate")
            && c2.proof_fact.contains("broad pure-compute heuristic"),
        "Tier 1 B3 must outrank Tier 2 B3: c1={c1:?}, c2={c2:?}"
    );
}

#[test]
fn pass2_precision_regressions_all_seven_classes() {
    use super::slop::{SlopKind, analyze_cross_file_slop, detect_s5_ceremony_compression};
    use std::collections::{BTreeMap, HashMap, HashSet};

    // 1. Rust `match` arm guards (`if conflicts.contains(package, extra)`) & `Pat::Or` keep guard params live.
    let rs_guard = r#"
fn selected_conflict(node: Kind, package: &str, conflicts: &Conflicts) -> Option<String> {
    match node {
        Kind::Extra(extra) | Kind::Group(extra) if conflicts.contains(package, extra) => {
            Some(package.to_string())
        }
        _ => None,
    }
}
"#;
    let rs_ir = lower_source_file("lock.rs", rs_guard).unwrap();
    let rs_sum = FunctionSummary::from_rvsdg(&rs_ir.functions[0]);
    assert_eq!(
        rs_sum.param_interferes,
        vec![true, true, true],
        "Rust match arm guard must keep `conflicts` live"
    );

    // 2. JS hoisted `function initSuite() { suite = ... }` called before declaration line.
    let ts_hoisted = r#"
export function createSuiteCollector(name: string) {
    let suite: any;
    initSuite();
    const collector = { name, file: suite.file };
    function initSuite() {
        suite = { file: name };
    }
    return collector;
}
"#;
    let ts_ir = lower_source_file("suite.ts", ts_hoisted).unwrap();
    let ts_sats: Vec<_> = resolve_function_assumptions(&ts_ir.functions[0], &ts_ir, None)
        .into_iter()
        .filter(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. }))
        .collect();
    assert!(
        ts_sats.is_empty(),
        "JS hoisted function mutating outer `let suite` must not fire false SAT: {ts_sats:?}"
    );

    // 3-5. Python correlated boolean flag (`is_multiserver`), loop-mutated empty list (`heapq.heappush`),
    //      and closure-mutated empty list (`def lookup(): outcome.append(...)`).
    let py_cases = r#"
def sanitize_url(authority, flag):
    server_sep = None
    if flag:
        server_sep = ","
    is_multiserver = False
    if server_sep is not None:
        if len(authority) > 1:
            is_multiserver = True
    if not is_multiserver:
        return authority
    return server_sep.join(["a", "b"])

def query_heap(items, count):
    top_results_heap = []
    for dist, kbid in items:
        if len(top_results_heap) < count:
            heapq.heappush(top_results_heap, (dist, kbid))
        elif dist > top_results_heap[0][0]:
            heapq.heapreplace(top_results_heap, (dist, kbid))
    return top_results_heap

def resolve_address(host):
    outcome = []
    def lookup():
        outcome.append(host)
    run_thread(lookup)
    return outcome[0]
"#;
    let py_ir = lower_source_file("py_pass2.py", py_cases).unwrap();
    for f in &py_ir.functions {
        let sats: Vec<_> = resolve_function_assumptions(f, &py_ir, None)
            .into_iter()
            .filter(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. }))
            .collect();
        assert!(
            sats.is_empty(),
            "Python pass-2 regression `{}` produced false SAT: {sats:?}",
            f.qual_name
        );
    }

    // 6. S5 must NOT inline a 3-caller same-file helper via `unique_cross_file_helpers` fallback.
    let ts_s5 = r#"
function createEntry(cfg: any) {
    return { a: cfg.a, b: cfg.b, c: cfg.c, d: cfg.d, e: cfg.e, f: cfg.f };
}
export function prefetchEntry(cfg: any) {
    const x = createEntry(cfg);
    return x.a + x.b + x.c + x.d + x.e + x.f;
}
export function fetchEntry(cfg: any) {
    const x = createEntry(cfg);
    return x.a + x.b + x.c + x.d + x.e + x.f;
}
export function ensureEntry(cfg: any) {
    const x = createEntry(cfg);
    return x.a + x.b + x.c + x.d + x.e + x.f;
}
"#;
    let s5_ir = lower_source_file("entry.ts", ts_s5).unwrap();
    let mut s5_files = BTreeMap::new();
    let mut s5_sums = HashMap::new();
    for f in &s5_ir.functions {
        s5_sums.insert(
            ("entry.ts".to_string(), f.qual_name.clone(), f.start_line),
            FunctionSummary::from_rvsdg(f),
        );
    }
    s5_files.insert("entry.ts".to_string(), s5_ir);
    let s5_cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("."),
        files_indexed: 1,
        files: s5_files,
        summaries: s5_sums,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    assert!(
        detect_s5_ceremony_compression(&s5_cone, &HashSet::new()).is_empty(),
        "3-caller same-file helper must not sneak through unique_cross_file_helpers in S5"
    );

    // 7. S2 must skip Python `LOAD_FAST` global-binding defaults (`isinstance=isinstance`) and
    //    must not match a nested helper (`workers.maybe_list`) against free calls in another file.
    let py_a = r#"
def _prepared(x, isinstance=isinstance, mktime=time.mktime):
    if isinstance(x, int):
        return mktime(x)
    return 0

def caller_a(v):
    return _prepared(v) + _prepared(v) + _prepared(v)

def workers():
    def maybe_list(val, sep=","):
        if sep:
            return val.split(sep)
        return [val]
    return maybe_list("a,b")
"#;
    let py_b = r#"
def other_file_caller(v):
    a = maybe_list(v)
    b = maybe_list(v)
    c = maybe_list(v)
    d = maybe_list(v)
    return (a, b, c, d)
"#;
    let ir_a = lower_source_file("canvas.py", py_a).unwrap();
    let ir_b = lower_source_file("other.py", py_b).unwrap();
    let mut s2_files = BTreeMap::new();
    let mut s2_sums = HashMap::new();
    for (fname, ir) in [("canvas.py", ir_a), ("other.py", ir_b)] {
        for f in &ir.functions {
            s2_sums.insert(
                (fname.to_string(), f.qual_name.clone(), f.start_line),
                FunctionSummary::from_rvsdg(f),
            );
        }
        s2_files.insert(fname.to_string(), ir);
    }
    let s2_cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("."),
        files_indexed: 2,
        files: s2_files,
        summaries: s2_sums,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    let s2_hits: Vec<_> = analyze_cross_file_slop(&s2_cone)
        .into_iter()
        .filter(|c| c.kind == SlopKind::ConstantPlumbedParam)
        .collect();
    assert!(
        s2_hits.is_empty(),
        "LOAD_FAST global defaults and cross-file nested helper collisions must not fire S2: {s2_hits:?}"
    );
}

#[test]
fn pass3_precision_regressions_all_six_classes() {
    // 1. Module scalar const + clearing stale `-1` witness on guarded branch (`wrapDetailLine`),
    //    `for (let i = 0; ...; i++)` non-negative loop index (`decodePowerShell`),
    //    JS bitwise-NOT sentinel guard (`!!~idx`), and `while` accumulation under `if (textEnd >= 0)`.
    let ts_cases = r#"
const MAX_COLS = 78;

export function wrapDetailLine(line: string): string[] {
    let remaining = line;
    const wrapped: string[] = [];
    while (remaining.length > MAX_COLS) {
        let splitAt = remaining.lastIndexOf(" ", MAX_COLS);
        if (splitAt <= 0) {
            splitAt = MAX_COLS;
        }
        wrapped.push(remaining.slice(0, splitAt));
        remaining = remaining.slice(splitAt).trimStart();
    }
    return wrapped;
}

export function decodePowerShell(body: string): string {
    let out = "";
    for (let i = 0; i < body.length; i++) {
        const closing = body.indexOf("}", i + 3);
        const hex = closing > i + 3 ? body.slice(i + 3, closing) : "";
        out += hex;
    }
    return out;
}

export function sirvFallback(single: string): string {
    const idx = single.lastIndexOf(".");
    return !!~idx ? single.substring(0, idx) : single;
}

export function parseHtml(html: string): string {
    let textEnd = html.indexOf("<");
    if (textEnd >= 0) {
        let rest = html.slice(textEnd);
        while (rest.length > 0) {
            const next = rest.indexOf("<", 1);
            if (next < 0) break;
            textEnd += next;
            rest = html.slice(textEnd);
        }
        return html.substring(0, textEnd);
    }
    return html;
}

export function realTruncateBug(text: string): string {
    return text.slice(0, text.lastIndexOf(" "));
}
"#;
    let ts_ir = lower_source_file("pass3.ts", ts_cases).unwrap();
    for f in &ts_ir.functions {
        let sats: Vec<_> = resolve_function_assumptions(f, &ts_ir, None)
            .into_iter()
            .filter(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. }))
            .collect();
        if f.name == "realTruncateBug" {
            assert!(
                !sats.is_empty(),
                "real unguarded `lastIndexOf` slice bug must still fire SAT"
            );
        } else {
            assert!(
                sats.is_empty(),
                "TS pass-3 regression `{}` produced false SAT: {sats:?}",
                f.qual_name
            );
        }
    }

    // 2 & 5. Python `while True: ... if header_end != -1: break`, void signal `post_migrate.connect(...)`,
    //        and factory `return File(open(...))` transferring ownership.
    let py_cases = r#"
def parse_boundary_stream(stream, chunk_size):
    while True:
        chunk = stream.read(chunk_size)
        header_end = chunk.find(b"\r\n\r\n")
        if header_end != -1:
            break
        if len(chunk) < chunk_size:
            return None
        chunk_size *= 2
    return chunk[:header_end]

class AuthConfig:
    def ready(self):
        post_migrate.connect(create_permissions, sender=self)

class FileSystemStorage:
    def _open(self, path, mode="rb"):
        return File(open(path, mode))

def real_leaked_file(path):
    f = open(path, "r")
    data = f.read()
    return data
"#;
    let py_ir = lower_source_file("pass3.py", py_cases).unwrap();
    for f in &py_ir.functions {
        let resolved = resolve_function_assumptions(f, &py_ir, None);
        if f.name == "real_leaked_file" {
            assert!(
                resolved
                    .iter()
                    .any(|r| matches!(r.verdict, ResolutionVerdict::AbductivelyOpen { .. })),
                "real unclosed `open()` must still emit ResourceLeak OPEN"
            );
        } else {
            let bad: Vec<_> = resolved
                .into_iter()
                .filter(|r| {
                    matches!(
                        r.verdict,
                        ResolutionVerdict::ProvenViolated { .. }
                            | ResolutionVerdict::AbductivelyOpen { .. }
                    )
                })
                .collect();
            assert!(
                bad.is_empty(),
                "Python pass-3 regression `{}` produced unexpected non-UNSAT: {bad:?}",
                f.qual_name
            );
        }
    }

    // Rust `if x.is_some()` and `if !x.is_none()` narrow `x.unwrap()` to UNSAT.
    let rs_opt = r#"
fn lex_escape(chars: &[u8]) -> usize {
    let mut decimal_escape_start: Option<usize> = None;
    let mut out = 0usize;
    for (i, &ch) in chars.iter().enumerate() {
        match ch {
            b'\\' => decimal_escape_start = Some(i),
            b'8' | b'9' if decimal_escape_start.is_some() => {
                out += decimal_escape_start.unwrap();
                decimal_escape_start = None;
            }
            _ => {}
        }
    }
    if !decimal_escape_start.is_none() {
        out += decimal_escape_start.unwrap();
    }
    out
}
"#;
    let rs_opt_ir = lower_source_file("escape.rs", rs_opt).unwrap();
    let rs_sats: Vec<_> = resolve_function_assumptions(&rs_opt_ir.functions[0], &rs_opt_ir, None)
        .into_iter()
        .filter(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. }))
        .collect();
    assert!(
        rs_sats.is_empty(),
        "Rust `is_some()` / `!is_none()` guards must prove `.unwrap()` UNSAT: {rs_sats:?}"
    );
}

#[test]
fn audit_up_rejection_precision_regressions_all_seven_classes() {
    use super::aar::{mine_may_belief_outliers, resolve_function_assumptions};
    use super::slop::{SlopKind, analyze_cross_file_slop};
    use std::collections::{BTreeMap, HashMap};

    // 1. ResourceLeak: JS/TS `let handle; try { handle = openSync(...); return ... } finally { closeSync(handle); }`
    //    and Python `if opened: try: content = self.open(...) ... try: ... finally: if opened: content.close()`.
    let ts_fin = r#"
function readLogTail(logPath: string): string {
    let handle: number | undefined;
    try {
        handle = openSync(logPath, "r");
        return readTail(handle);
    } catch {
        return "";
    } finally {
        if (handle !== undefined) {
            closeSync(handle);
        }
    }
}
"#;
    let ts_fin_ir = lower_source_file("log_tail.ts", ts_fin).unwrap();
    let ts_leaks: Vec<_> = resolve_function_assumptions(&ts_fin_ir.functions[0], &ts_fin_ir, None)
        .into_iter()
        .filter(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible))
        .collect();
    assert!(
        ts_leaks.is_empty(),
        "TS try-return + finally closeSync(handle) must be UNSAT: {ts_leaks:?}"
    );

    let py_fin = r#"
class Storage:
    def hashed_name(self, name, content=None):
        opened = content is None
        if opened:
            try:
                content = self.open(name)
            except OSError:
                return name
        try:
            digest = self.file_hash(content)
        finally:
            if opened:
                content.close()
        return digest
"#;
    let py_fin_ir = lower_source_file("storage.py", py_fin).unwrap();
    let py_leaks: Vec<_> = resolve_function_assumptions(&py_fin_ir.functions[0], &py_fin_ir, None)
        .into_iter()
        .filter(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible))
        .collect();
    assert!(
        py_leaks.is_empty(),
        "Python nested if/try open + finally content.close() must be UNSAT: {py_leaks:?}"
    );

    // 2. JS/TS optional chaining `?.` narrowing: `!teamId?.trim()`, `options?.flag === undefined ? ... : options.flag`,
    //    and `snapshot?.interactive === true && snapshot.status` (both OPEN and A3).
    let ts_opt = r#"
function resolveSlack(user?: string, teamId?: string): string | undefined {
    if (!user || !teamId?.trim()) {
        return undefined;
    }
    return teamId.trim();
}

function formatMention(options?: { isDirectMention?: boolean }): boolean {
    return options?.isDirectMention === undefined ? false : options.isDirectMention;
}

function optionalMethodCallAfterDeref(input: { commands: string; getSessionId?: () => string; logger?: { log: () => void } }) {
    const c = input.commands;
    const s = input.getSessionId?.();
    input?.logger?.log();
    return c + (s ?? "");
}
"#;
    let ts_opt_ir = lower_source_file("opt_chain.ts", ts_opt).unwrap();
    for f in &ts_opt_ir.functions {
        let non_unsat: Vec<_> = resolve_function_assumptions(f, &ts_opt_ir, None)
            .into_iter()
            .filter(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible))
            .collect();
        assert!(
            non_unsat.is_empty(),
            "TS optional chaining guard in `{}` must prove deref UNSAT: {non_unsat:?}",
            f.qual_name
        );
    }

    // 3. JS/TS computed property key `{ [apiKeyField]: apiKey }` + nested closure reading outer param `names`
    //    must NOT fire S2 dead-param.
    let ts_s2 = r#"
function setProviderApiKey(apiKeyField: string, apiKey: string) {
    saveConfig({ [apiKeyField]: apiKey });
}
function parseCronField(raw: string, names?: string[]) {
    function resolveValue(tok: string): number {
        if (names) {
            return names.indexOf(tok);
        }
        return Number(tok);
    }
    return resolveValue(raw);
}
export function caller() {
    setProviderApiKey("a", "1");
    setProviderApiKey("b", "2");
    setProviderApiKey("c", "3");
    parseCronField("1", ["a"]);
    parseCronField("2", ["b"]);
    parseCronField("3", ["c"]);
}
"#;
    let ts_s2_ir = lower_source_file("s2_cases.ts", ts_s2).unwrap();
    let mut ts_s2_files = BTreeMap::new();
    let mut ts_s2_sums = HashMap::new();
    for f in &ts_s2_ir.functions {
        ts_s2_sums.insert(
            ("s2_cases.ts".to_string(), f.qual_name.clone(), f.start_line),
            FunctionSummary::from_rvsdg(f),
        );
    }
    ts_s2_files.insert("s2_cases.ts".to_string(), ts_s2_ir);
    let ts_s2_cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("."),
        files_indexed: 1,
        files: ts_s2_files,
        summaries: ts_s2_sums,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    let ts_s2_hits: Vec<_> = analyze_cross_file_slop(&ts_s2_cone)
        .into_iter()
        .filter(|c| c.kind == SlopKind::ConstantPlumbedParam)
        .collect();
    assert!(
        ts_s2_hits.is_empty(),
        "computed key `[apiKeyField]` and closure-captured `names` must NOT fire S2: {ts_s2_hits:?}"
    );

    // 4. Python loop-mutated boolean (`trimmed = False; for ...: join_tokens(s, trimmed); trimmed = True`)
    //    must NOT fire S2 "always constant Bool(false)".
    let py_loop_s2 = r#"
def templatize(tokens_list):
    trimmed = False
    def join_tokens(tokens, trim=False):
        msg = "".join(tokens)
        if trim:
            return msg.strip()
        return msg
    out = []
    for tok in tokens_list:
        if tok == "end":
            out.append(join_tokens(["a"], trimmed))
            out.append(join_tokens(["b"], trimmed))
            out.append(join_tokens(["c"], trimmed))
        elif tok == "trimmed":
            trimmed = True
    return out
"#;
    let py_loop_ir = lower_source_file("tmpl.py", py_loop_s2).unwrap();
    let mut py_loop_files = BTreeMap::new();
    let mut py_loop_sums = HashMap::new();
    for f in &py_loop_ir.functions {
        py_loop_sums.insert(
            ("tmpl.py".to_string(), f.qual_name.clone(), f.start_line),
            FunctionSummary::from_rvsdg(f),
        );
    }
    py_loop_files.insert("tmpl.py".to_string(), py_loop_ir);
    let py_loop_cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("."),
        files_indexed: 1,
        files: py_loop_files,
        summaries: py_loop_sums,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    let py_loop_hits: Vec<_> = analyze_cross_file_slop(&py_loop_cone)
        .into_iter()
        .filter(|c| c.kind == SlopKind::ConstantPlumbedParam)
        .collect();
    assert!(
        py_loop_hits.is_empty(),
        "loop-mutated `trimmed` passed to `join_tokens` must NOT fire S2: {py_loop_hits:?}"
    );

    // 5. Python `dict.get("next", {})` with non-None default must prove `.get("url")` UNSAT.
    let py_dict_get = r#"
def fetch_next(resp):
    next_link = resp.links.get("next", {})
    return next_link.get("url")
"#;
    let py_dict_ir = lower_source_file("fetch.py", py_dict_get).unwrap();
    let py_dict_open: Vec<_> =
        resolve_function_assumptions(&py_dict_ir.functions[0], &py_dict_ir, None)
            .into_iter()
            .filter(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible))
            .collect();
    assert!(
        py_dict_open.is_empty(),
        "dict.get('next', {{}}) with non-None default must be UNSAT: {py_dict_open:?}"
    );

    // 6. A3 bare-name collision: free function `get_converters()` guarded by callers must NOT
    //    cross-contaminate unrelated class method `self.get_converters()`.
    let py_urls = r#"
def get_converters():
    return None

def u1():
    c = get_converters()
    if c is not None:
        return c.keys()
def u2():
    c = get_converters()
    if c is not None:
        return c.values()
def u3():
    c = get_converters()
    if c is not None:
        return c.items()
"#;
    let py_compiler = r#"
class SQLCompiler:
    def get_converters(self, exprs):
        converters = {}
        if exprs:
            sub = self.get_converters([])
            for k, v in sub.items():
                converters[k] = v
        return converters
"#;
    let mut a3_files = BTreeMap::new();
    let mut a3_sums = HashMap::new();
    for (p, s) in [("urls.py", py_urls), ("compiler.py", py_compiler)] {
        let ir = lower_source_file(p, s).unwrap();
        for f in &ir.functions {
            a3_sums.insert(
                (p.to_string(), f.qual_name.clone(), f.start_line),
                FunctionSummary::from_rvsdg(f),
            );
        }
        a3_files.insert(p.to_string(), ir);
    }
    let a3_cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("."),
        files_indexed: 2,
        files: a3_files,
        summaries: a3_sums,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    let a3_hits = mine_may_belief_outliers(&a3_cone);
    assert!(
        a3_hits.is_empty(),
        "free function `get_converters()` must NOT collide with `SQLCompiler.get_converters()`: {a3_hits:?}"
    );
}

#[test]
fn audit_down_51repo_precision_regressions() {
    use super::aar::{detect_s6_dead_defensive_branches, resolve_function_assumptions};
    use super::slop::{SlopKind, analyze_cross_file_slop};
    use std::collections::{BTreeMap, HashMap};

    // 1. JS/TS: `substring(0, -1)` clamps to 0; `includes(obj.field)` guards `indexOf(obj.field)`;
    //    `node.name.includes('.')` guards `node.name.indexOf('.')`; template literal with `'/'`;
    //    `Date.toISOString().indexOf('T')`; `for (let open = ...; open !== -1; ...)`; `instanceof` guard.
    let ts_safe = r#"
function getPkgMgr(specifier: string): string {
    return specifier.substring(0, specifier.lastIndexOf("/"));
}
function cyclic(path: string[], curr: { table: string }) {
    if (path.includes(curr.table)) {
        const idx = path.indexOf(curr.table);
        return path.slice(0, idx);
    }
    return path;
}
function comp(node: { name: string }): string {
    return node.name.includes(".") ? node.name.slice(0, node.name.indexOf(".")) : node.name;
}
function realpathParent(resolved: string, component: string): string {
    const candidate = `${resolved}/${component}`;
    return candidate.slice(0, candidate.lastIndexOf("/"));
}
function dateText(date: Date): string {
    const iso = date.toISOString();
    return iso.slice(0, iso.indexOf("T"));
}
function scanBrackets(key: string): string[] {
    const out: string[] = [];
    for (let open = key.indexOf("["); open !== -1; open = key.indexOf("[", open + 1)) {
        out.push(key.slice(0, open));
    }
    return out;
}
function checkProvider(parameter?: { value: () => unknown }): unknown {
    const expression = parameter?.value();
    return expression instanceof String ? expression.valueOf() : undefined;
}
"#;
    let ts_ir = lower_source_file("ts_safe.ts", ts_safe).unwrap();
    for f in &ts_ir.functions {
        let sats: Vec<_> = resolve_function_assumptions(f, &ts_ir, None)
            .into_iter()
            .filter(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. }))
            .collect();
        assert!(
            sats.is_empty(),
            "TS `{}` must have 0 SAT violations: {sats:?}",
            f.qual_name
        );
    }

    // 2. JS/TS S6: `if (arg === undefined) return; if (arg === null) throw;` must NOT fire S6.
    let ts_s6 = r#"
function normalizeArg(arg: string | null | undefined): string | undefined {
    if (arg === undefined) {
        return undefined;
    }
    if (arg === null) {
        const msg = "cannot be null";
        const code = "ERR_NULL";
        throw new Error(`${code}: ${msg}`);
    }
    return arg;
}
"#;
    let ts_s6_ir = lower_source_file("norm.ts", ts_s6).unwrap();
    let s6_hits = detect_s6_dead_defensive_branches(&ts_s6_ir.functions[0], &ts_s6_ir, None);
    assert!(
        s6_hits.is_empty(),
        "JS/TS `arg === undefined` must NOT mark `arg === null` dead in S6: {s6_hits:?}"
    );

    // 3. Python: `end_index = -1; for ...: end_index = s.rfind(...); if end_index != -1: s[:end_index]`,
    //    `None.__class__`, `webbrowser.open(url)`, `self.pool.open()`, and `self._mutex.acquire()` + `finally: self._mutex.release()`.
    let py_safe = r#"
import webbrowser

def parse_fenced(text, start_index, ends):
    end_index = -1
    if start_index != -1:
        for e in ends:
            end_index = text.rfind(e, start_index)
            if end_index != -1:
                break
    if start_index != -1 and end_index != -1 and start_index < end_index:
        return text[start_index:end_index]
    return ""

def logout_class(request):
    user = getattr(request, "user", None)
    if not getattr(user, "is_authenticated", True):
        user = None
    return user.__class__

def open_browser(url):
    webbrowser.open(url)

class PoolHolder:
    def get_conn(self):
        self.pool.open()
        return self.pool.getconn()

    def manage(self):
        if not self._mutex.acquire(False):
            return
        try:
            self.work()
        finally:
            self._mutex.release()
"#;
    let py_ir = lower_source_file("py_safe.py", py_safe).unwrap();
    for f in &py_ir.functions {
        let non_unsat: Vec<_> = resolve_function_assumptions(f, &py_ir, None)
            .into_iter()
            .filter(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible))
            .collect();
        assert!(
            non_unsat.is_empty(),
            "Python `{}` must be UNSAT: {non_unsat:?}",
            f.qual_name
        );
    }

    // 4. Python `async def _silent(coro): await coro` + Rust `&mut last_method` must NOT fire S2.
    let py_await = r#"
async def _silent(coro):
    try:
        await coro
    except Exception:
        pass

async def caller():
    await _silent(a())
    await _silent(b())
    await _silent(c())
"#;
    let rs_mut = r#"
fn check_method(val: i32, last_method: &mut Option<i32>) {
    if let Some(prev) = last_method {
        if *prev == val { return; }
    }
    *last_method = Some(val);
}
pub fn run() {
    let mut last_method = None;
    check_method(1, &mut last_method);
    check_method(2, &mut last_method);
    check_method(3, &mut last_method);
}
"#;
    for (fname, src) in [("silent.py", py_await), ("mut_ref.rs", rs_mut)] {
        let ir = lower_source_file(fname, src).unwrap();
        let mut files = BTreeMap::new();
        let mut sums = HashMap::new();
        for f in &ir.functions {
            sums.insert(
                (fname.to_string(), f.qual_name.clone(), f.start_line),
                FunctionSummary::from_rvsdg(f),
            );
        }
        files.insert(fname.to_string(), ir);
        let cone = LocalConeIndex {
            repo_root: std::path::PathBuf::from("."),
            files_indexed: 1,
            files,
            summaries: sums,
            call_edges: Vec::new(),
            elapsed_ms: 0,
        };
        let s2_hits: Vec<_> = analyze_cross_file_slop(&cone)
            .into_iter()
            .filter(|c| c.kind == SlopKind::ConstantPlumbedParam)
            .collect();
        assert!(
            s2_hits.is_empty(),
            "`{fname}` must NOT fire S2 on awaited param / &mut borrow: {s2_hits:?}"
        );
    }
}

#[test]
fn audit_up_6repo_precision_regressions() {
    use super::aar::{mine_may_belief_outliers, resolve_function_assumptions};
    use super::slop::{SlopKind, analyze_cross_file_slop};
    use std::collections::{BTreeMap, HashMap};

    // 1. JS/TS `new ErrorClass(...)` + tagged template literal `fns.raw\`...${value}...\``
    //    must mark `ErrorClass` and `value` live in S2.
    let ts_s2 = r#"
function createHttpError(ErrorClass: new (msg: string) => Error, msg: string) {
    return new ErrorClass(msg);
}
function insensitivePattern(fns: any, value: string) {
    return fns.raw`LOWER(${value})`;
}
export function useBoth(fns: any) {
    createHttpError(Error, "a");
    createHttpError(TypeError, "b");
    createHttpError(RangeError, "c");
    insensitivePattern(fns, "x");
    insensitivePattern(fns, "y");
    insensitivePattern(fns, "z");
}
"#;
    let ts_s2_ir = lower_source_file("ts_up_s2.ts", ts_s2).unwrap();
    let mut ts_files = BTreeMap::new();
    let mut ts_sums = HashMap::new();
    for f in &ts_s2_ir.functions {
        ts_sums.insert(
            ("ts_up_s2.ts".to_string(), f.qual_name.clone(), f.start_line),
            FunctionSummary::from_rvsdg(f),
        );
    }
    ts_files.insert("ts_up_s2.ts".to_string(), ts_s2_ir);
    let ts_cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("."),
        files_indexed: 1,
        files: ts_files,
        summaries: ts_sums,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    let ts_s2_hits: Vec<_> = analyze_cross_file_slop(&ts_cone)
        .into_iter()
        .filter(|c| c.kind == SlopKind::ConstantPlumbedParam)
        .collect();
    assert!(
        ts_s2_hits.is_empty(),
        "`new ErrorClass()` and tagged template `fns.raw` must NOT fire S2: {ts_s2_hits:?}"
    );

    // 2. Python `r = None; try: r = fetch(); r.raise_for_status() except Exception as e: _raise_err(e, r)`
    //    must NOT claim `r` is always constant `Null` in S2.
    let py_try_s2 = r#"
def _raise_err(exc, r=None):
    if r is not None:
        return r.status
    raise exc

def c1():
    r = None
    try:
        r = fetch()
        r.raise_for_status()
    except Exception as exc:
        _raise_err(exc, r)

def c2():
    _raise_err(ValueError("a"), None)
def c3():
    _raise_err(ValueError("b"), None)
"#;
    let py_try_ir = lower_source_file("try_s2.py", py_try_s2).unwrap();
    let mut py_files = BTreeMap::new();
    let mut py_sums = HashMap::new();
    for f in &py_try_ir.functions {
        py_sums.insert(
            ("try_s2.py".to_string(), f.qual_name.clone(), f.start_line),
            FunctionSummary::from_rvsdg(f),
        );
    }
    py_files.insert("try_s2.py".to_string(), py_try_ir);
    let py_cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("."),
        files_indexed: 1,
        files: py_files,
        summaries: py_sums,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    let py_s2_hits: Vec<_> = analyze_cross_file_slop(&py_cone)
        .into_iter()
        .filter(|c| c.kind == SlopKind::ConstantPlumbedParam)
        .collect();
    assert!(
        py_s2_hits.is_empty(),
        "Python `except` receiving try-assigned `r` must NOT fire S2 constant Null: {py_s2_hits:?}"
    );

    // 3. JS/TS user type-guard predicates (`isParameterDecoratorOptions(x)`, `!isUndefined(x)`)
    //    must prove deref UNSAT.
    let ts_guard = r#"
function isParameterDecoratorOptions(value?: { pipes?: string[] }): boolean {
    return value !== null && value !== undefined && typeof value === "object";
}
function useDecorators(prefixOrOptions?: { path: string }, property?: { pipes: string[] }) {
    if (isUndefined(prefixOrOptions)) {
        return "";
    }
    const a = prefixOrOptions.path;
    const isOptions = isParameterDecoratorOptions(property);
    if (isOptions) {
        return a + property.pipes.join(",");
    }
    return a;
}
"#;
    let ts_g_ir = lower_source_file("guards.ts", ts_guard).unwrap();
    let use_dec = ts_g_ir
        .functions
        .iter()
        .find(|f| f.name == "useDecorators")
        .unwrap();
    let g_open: Vec<_> = resolve_function_assumptions(use_dec, &ts_g_ir, None)
        .into_iter()
        .filter(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible))
        .collect();
    assert!(
        g_open.is_empty(),
        "`!isUndefined(x)` and user type-guard `isParameterDecoratorOptions(x)` must be UNSAT: {g_open:?}"
    );

    // 4. Python `annotations.get("proxy_owner", _entity)` with non-null local fallback must be UNSAT,
    //    AND `return open(path).read()` must STILL fire ResourceLeak (no regression!).
    let py_get_and_leak = r#"
def init_entity(annotations, _entity):
    proxy_owner = annotations.get("proxy_owner", _entity)
    return proxy_owner.name

def leaky_read(path):
    return open(path).read()
"#;
    let py_gl_ir = lower_source_file("gl.py", py_get_and_leak).unwrap();
    let init_fn = py_gl_ir
        .functions
        .iter()
        .find(|f| f.name == "init_entity")
        .unwrap();
    let init_non_unsat: Vec<_> = resolve_function_assumptions(init_fn, &py_gl_ir, None)
        .into_iter()
        .filter(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible))
        .collect();
    assert!(
        init_non_unsat.is_empty(),
        "dict.get('k', non_null_param) must be UNSAT: {init_non_unsat:?}"
    );
    let leak_fn = py_gl_ir
        .functions
        .iter()
        .find(|f| f.name == "leaky_read")
        .unwrap();
    let leak_open: Vec<_> = resolve_function_assumptions(leak_fn, &py_gl_ir, None)
        .into_iter()
        .filter(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible))
        .collect();
    assert!(
        !leak_open.is_empty(),
        "`return open(path).read()` must STILL surface ResourceLeak: {leak_open:?}"
    );

    // 5. A3: `if user and not user.archived_at:` counts as guarding `user`, and non-null `attr()`
    //    returning `x ?? ''` must NOT fire A3 nullable outlier.
    let py_and_a3 = r#"
def get_user_by_email(email):
    return lookup(email)
def g1(e):
    u = get_user_by_email(e)
    if u is not None: return u.id
def g2(e):
    u = get_user_by_email(e)
    if u is not None: return u.name
def g3(e):
    u = get_user_by_email(e)
    if u and not u.archived_at:
        return u.email
"#;
    let ts_nonnull_a3 = r#"
function attr(el: any, name: string): string {
    return el?.getAttribute(name) ?? "";
}
export function c1(el: any) { const a = attr(el, "x"); if (a) return a.trim(); }
export function c2(el: any) { const a = attr(el, "y"); if (a) return a.trim(); }
export function c3(el: any) { return attr(el, "z").replace("a", "b"); }
"#;
    for (fname, src) in [("and_a3.py", py_and_a3), ("nonnull_a3.ts", ts_nonnull_a3)] {
        let ir = lower_source_file(fname, src).unwrap();
        let mut files = BTreeMap::new();
        let mut sums = HashMap::new();
        for f in &ir.functions {
            sums.insert(
                (fname.to_string(), f.qual_name.clone(), f.start_line),
                FunctionSummary::from_rvsdg(f),
            );
        }
        files.insert(fname.to_string(), ir);
        let cone = LocalConeIndex {
            repo_root: std::path::PathBuf::from("."),
            files_indexed: 1,
            files,
            summaries: sums,
            call_edges: Vec::new(),
            elapsed_ms: 0,
        };
        let hits = mine_may_belief_outliers(&cone);
        assert!(
            hits.is_empty(),
            "`{fname}` must NOT fire A3 outlier: {hits:?}"
        );
    }
}

#[test]
fn procedural_bloat_suite_b1_b2_b3_and_r7_r9_separates_bloat_from_cohesive_code() {
    use super::bloat::{
        detect_b1_control_flag_spaghetti, detect_b2_mixed_concerns, detect_b3_wheel_reinvention,
    };
    use std::collections::HashSet;

    // --- B1: Tangled 3-flag spaghetti fires; cohesive clean function stays silent ---
    let py_flags = r#"
def tangled_workflow(items, mode, limit):
    found_valid = False
    needs_retry = False
    should_notify = False
    result = []
    if mode == "fast":
        found_valid = True
    else:
        found_valid = False
    for it in items:
        if it > limit:
            needs_retry = True
        else:
            needs_retry = False
        result.append(it)
    if len(result) > 0:
        should_notify = True
    else:
        should_notify = False
    pad1 = len(result) + 1
    pad2 = pad1 + 2
    pad3 = pad2 + 3
    if found_valid:
        emit_a(result, pad3)
    if needs_retry:
        emit_b(result, pad3)
    if should_notify:
        emit_c(result, pad3)
    return result

def cohesive_pipeline(items, limit):
    out = []
    for it in items:
        if it <= 0:
            continue
        scaled = it * 2
        if scaled > limit:
            scaled = limit
        out.append(scaled)
    if not out:
        return []
    total = sum(out)
    avg = total / len(out)
    return [x - avg for x in out]
"#;
    let b1_ir = lower_source_file("flags.py", py_flags).unwrap();
    let tangled = b1_ir
        .functions
        .iter()
        .find(|f| f.name == "tangled_workflow")
        .unwrap();
    let cohesive = b1_ir
        .functions
        .iter()
        .find(|f| f.name == "cohesive_pipeline")
        .unwrap();
    assert!(
        detect_b1_control_flag_spaghetti("flags.py", tangled).is_some(),
        "expected B1 ControlFlagSpaghetti on 3 non-escaping boolean flags"
    );
    assert!(
        detect_b1_control_flag_spaghetti("flags.py", cohesive).is_none(),
        "cohesive pipeline must NOT fire B1"
    );

    // --- B2: Mixed-concerns god function fires; cohesive sequential pipeline stays silent ---
    let py_mixed = r#"
def handle_everything(cfg_raw, invoice_raw, metric_raw):
    # Concern 1: config normalization & persistence (lines 3-25)
    c1 = normalize_cfg_header(cfg_raw)
    c2 = validate_cfg_schema(c1)
    c3 = resolve_cfg_defaults(c2)
    c4 = merge_cfg_overrides(c3)
    c5 = serialize_cfg_blob(c4)
    c6 = compute_cfg_checksum(c5)
    c7 = wrap_cfg_envelope(c5, c6)
    c8 = tag_cfg_version(c7)
    c9 = prepare_cfg_write(c8)
    persist_cfg_snapshot(c9)

    # Concern 2: completely unrelated billing/invoice sync (lines 16-38)
    b1 = parse_invoice_payload(invoice_raw)
    b2 = verify_invoice_totals(b1)
    b3 = apply_invoice_taxes(b2)
    b4 = compute_invoice_ledger(b3)
    b5 = format_invoice_wire(b4)
    b6 = sign_invoice_batch(b5)
    b7 = compress_invoice_wire(b6)
    b8 = attach_invoice_meta(b7)
    b9 = stage_invoice_packet(b8)
    dispatch_invoice_gateway(b9)

    # Concern 3: completely unrelated telemetry export (lines 29-51)
    m1 = decode_metric_batch(metric_raw)
    m2 = filter_metric_outliers(m1)
    m3 = bucket_metric_series(m2)
    m4 = aggregate_metric_quantiles(m3)
    m5 = render_metric_frame(m4)
    m6 = encode_metric_frame(m5)
    m7 = stamp_metric_clock(m6)
    m8 = sign_metric_frame(m7)
    m9 = buffer_metric_frame(m8)
    publish_metric_sink(m9)

    # Padding lines so function exceeds 70 LOC threshold
    # line 1
    # line 2
    # line 3
    # line 4
    # line 5
    # line 6
    # line 7
    # line 8
    # line 9
    # line 10
    # line 11
    # line 12
    # line 13
    # line 14
    # line 15
    # line 16
    # line 17
    # line 18
    # line 19
    # line 20
    # line 21
    # line 22
    # line 23
    # line 24
    # line 25
    # line 26
    # line 27
    # line 28
    # line 29
    # line 30
    # line 31
    # line 32
    # line 33
    # line 34
    # line 35
    return True
"#;
    let b2_ir = lower_source_file("mixed.py", py_mixed).unwrap();
    let mixed_fn = b2_ir
        .functions
        .iter()
        .find(|f| f.name == "handle_everything")
        .unwrap();
    assert!(
        detect_b2_mixed_concerns("mixed.py", mixed_fn).is_some(),
        "expected B2 MixedConcerns on 3 completely disjoint dataflow clusters"
    );

    // --- B3: Pure-compute loop-based wheel-reinvention helper fires; domain function stays silent ---
    let py_wheel = r#"
def custom_parse_query(raw_query: str) -> dict:
    result = {}
    cleaned = raw_query.strip()
    if cleaned.startswith("?"):
        cleaned = cleaned[1:]
    if not cleaned:
        return result
    segments = cleaned.split("&")
    for seg in segments:
        if not seg:
            continue
        eq_idx = seg.find("=")
        if eq_idx == -1:
            key = seg.strip()
            val = ""
        else:
            key = seg[:eq_idx].strip()
            val = seg[eq_idx + 1:].strip()
        key = key.replace("+", " ")
        val = val.replace("+", " ")
        if not key:
            continue
        if key in result:
            prev = result.get(key)
            if isinstance(prev, list):
                prev.append(val)
            else:
                result[key] = [prev, val]
        else:
            result[key] = val
    keys_sorted = sorted(result.keys())
    ordered = {}
    for k in keys_sorted:
        ordered[k] = result.get(k)
    return ordered
"#;
    let b3_ir = lower_source_file("query_util.py", py_wheel).unwrap();
    let wheel_fn = b3_ir
        .functions
        .iter()
        .find(|f| f.name == "custom_parse_query")
        .unwrap();
    assert!(
        detect_b3_wheel_reinvention("query_util.py", wheel_fn, &HashSet::new()).is_some(),
        "expected B3 WheelReinvention candidate on pure primitive-only query parser"
    );

    // --- R7-R9: Redundant `.copy()` & null-check on fresh object collapses in csc.rs ---
    let py_r7 = r#"
def redundant_copy_and_check(x: int):
    bag = {"a": x, "b": 1}
    cloned = bag.copy()
    if cloned is None:
        return 0
    return cloned.get("a")
"#;
    let r7_ir = lower_source_file("r7.py", py_r7).unwrap();
    let cert = compress_subsystem(&r7_ir.functions[0], &[]);
    assert!(
        cert.proof_steps
            .iter()
            .any(|s| s.rule == "R7_REDUNDANT_COPY" || s.rule == "R9_NONNULL_FOLD"),
        "expected R7/R9 e-graph rules to fire on redundant copy/null-check: {cert:?}"
    );

    // --- Negative regression: transactional rollback flags inside try/catch must NOT fire B1 ---
    let ts_rollback = r#"
export function atomicInstall(a: string, b: string, hasA: boolean, hasB: boolean) {
    let backedUpA = false;
    let backedUpB = false;
    let installedA = false;
    try {
        if (hasA) {
            renameFile(a, a + ".bak");
            backedUpA = true;
        }
        if (hasB) {
            renameFile(b, b + ".bak");
            backedUpB = true;
        }
        installStep(a);
        installedA = true;
        installStep(b);
    } catch (err) {
        const msg = String(err);
        logError(msg);
        if (installedA) {
            removeFile(a);
        }
        if (backedUpB) {
            renameFile(b + ".bak", b);
        }
        if (backedUpA) {
            renameFile(a + ".bak", a);
        }
        throw err;
    }
    return true;
}
"#;
    let rb_ir = lower_source_file("rollback.ts", ts_rollback).unwrap();
    assert!(
        detect_b1_control_flag_spaghetti("rollback.ts", &rb_ir.functions[0]).is_none(),
        "transactional rollback flags read in catch/finally must NOT fire B1"
    );
}

#[test]
#[ignore = "Benchmarks Phases 1-3 at $0 LLM cost across cloned flagship repos in SNIFF_BENCHMARK_DIR"]
fn formal_flagship_benchmark() {
    let base_buf = std::path::PathBuf::from(
        std::env::var("SNIFF_BENCHMARK_DIR")
            .expect("set SNIFF_BENCHMARK_DIR to local flagship benchmark clone directory"),
    );
    let base = base_buf.as_path();
    let targets = [
        ("pallets_flask", "src/flask/templating.py"),
        ("fastapi_fastapi", "fastapi/_compat/v2.py"),
        (
            "langchain-ai_langgraph",
            "libs/langgraph/langgraph/pregel/_retry.py",
        ),
        ("openai_openai-python", "src/openai/lib/_client_auth.py"),
        ("usestrix_strix", "strix/tools/proxy/caido_api.py"),
        ("vuejs_vue", "packages/compiler-sfc/src/compileScript.ts"),
        ("honojs_hono", "src/helper/handler/define-handler.ts"),
        ("colinhacks_zod", "packages/zod/src/v4/core/memoizer.ts"),
        (
            "trpc_trpc",
            "packages/client/src/links/httpBatchStreamLink.ts",
        ),
        ("Fission-AI_OpenSpec", "src/commands/workflow/shared.ts"),
    ];

    println!("\n=== FORMAL ENGINE BENCHMARK (PHASES 1-3) ACROSS 10 FLAGSHIP REPOS ===");
    for (dir_name, rel_file) in targets {
        let repo = base.join(dir_name);
        if !repo.is_dir() {
            println!("SKIP {dir_name} (not cloned)");
            continue;
        }
        let cone = LocalConeIndex::build_for_targets(&repo, &[rel_file.to_string()], 2, 40);
        let mut proven_sat = Vec::new();
        let mut open_abduct = Vec::new();
        let mut killed_unsat = 0usize;
        let mut high_csc = Vec::new();
        let mut max_rho = 0.0f64;

        if let Some(target_ir) = cone.files.get(rel_file) {
            let mut name_counts = std::collections::HashMap::<&str, usize>::new();
            for f in &target_ir.functions {
                *name_counts.entry(f.name.as_str()).or_insert(0) += 1;
            }
            let internal_helpers: Vec<_> = target_ir
                .functions
                .iter()
                .filter(|f| !f.is_exported && name_counts.get(f.name.as_str()) == Some(&1))
                .collect();
            for func in &target_ir.functions {
                // Phase 2 CSC
                let callees: Vec<_> = internal_helpers
                    .iter()
                    .copied()
                    .filter(|h| h.name != func.name && func.nodes.iter().any(|n| matches!(&n.op, super::RvsdgOp::Call { callee, .. } if callee == &h.name)))
                    .collect();
                let cert = compress_subsystem(func, &callees);
                if cert.slop_quotient > max_rho {
                    max_rho = cert.slop_quotient;
                }
                if (cert.slop_quotient >= 0.35 && cert.original_cost >= 25)
                    || !cert.dead_params.is_empty()
                {
                    high_csc.push((func.qual_name.clone(), cert));
                }

                // Phase 3 AAR
                for r in resolve_function_assumptions(func, target_ir, Some(&cone)) {
                    match &r.verdict {
                        ResolutionVerdict::ProvenImpossible => killed_unsat += 1,
                        ResolutionVerdict::ProvenViolated { .. } => proven_sat.push(r),
                        ResolutionVerdict::AbductivelyOpen { .. } => open_abduct.push(r),
                    }
                }
            }
        }
        let may_outliers = mine_may_belief_outliers(&cone);
        println!(
            "[{dir_name}] cone={} files ({} funcs, {} edges) in {}ms | CSC max_rho={:.1}% ({} hits) | AAR: SAT={} UNSAT_killed={} OPEN={} MayOutliers={}",
            cone.files_indexed,
            cone.summaries.len(),
            cone.call_edges.len(),
            cone.elapsed_ms,
            max_rho * 100.0,
            high_csc.len(),
            proven_sat.len(),
            killed_unsat,
            open_abduct.len(),
            may_outliers.len(),
        );
        for (name, cert) in high_csc.iter().take(3) {
            println!(
                "   CSC {name}: rho={:.1}% (cost {}->{}) dead_params={:?} inlined={:?} deforest={} dead_br={}",
                cert.slop_quotient * 100.0,
                cert.original_cost,
                cert.minimal_cost,
                cert.dead_params,
                cert.inlined_wrappers,
                cert.deforested_fields,
                cert.collapsed_branches
            );
        }
        for sat in proven_sat.iter().take(4) {
            if let ResolutionVerdict::ProvenViolated { witness } = &sat.verdict {
                println!(
                    "   AAR-SAT {}:{} [{}]: {witness}",
                    sat.function, sat.line, sat.predicate
                );
            }
        }
        for op in open_abduct.iter().take(3) {
            if let ResolutionVerdict::AbductivelyOpen {
                minimal_premise, ..
            } = &op.verdict
            {
                println!(
                    "   AAR-OPEN {}:{} -> {minimal_premise}",
                    op.function, op.line
                );
            }
        }
        for mo in may_outliers.iter().take(2) {
            if let ResolutionVerdict::AbductivelyOpen {
                minimal_premise, ..
            } = &mo.verdict
            {
                println!(
                    "   AAR-MAY {}:{} -> {minimal_premise}",
                    mo.function, mo.line
                );
            }
        }
    }
}

#[test]
#[ignore = "Full-repo $0 AAR + CSC bug & slop hunt across ALL production files in all 10 flagship repos"]
fn formal_full_repo_flagship_hunt() {
    let base_buf = std::path::PathBuf::from(
        std::env::var("SNIFF_BENCHMARK_DIR")
            .expect("set SNIFF_BENCHMARK_DIR to local flagship benchmark clone directory"),
    );
    let base = base_buf.as_path();
    let repos = [
        ("pallets_flask", "py"),
        ("fastapi_fastapi", "py"),
        ("langchain-ai_langgraph", "py"),
        ("openai_openai-python", "py"),
        ("usestrix_strix", "py"),
        ("vuejs_vue", "ts"),
        ("honojs_hono", "ts"),
        ("colinhacks_zod", "ts"),
        ("trpc_trpc", "ts"),
        ("Fission-AI_OpenSpec", "ts"),
    ];

    let mut total_files = 0usize;
    let mut total_funcs = 0usize;
    let mut total_unsat = 0usize;
    let mut total_sat = 0usize;
    let mut total_open = 0usize;
    let grand_start = std::time::Instant::now();

    println!("\n=== FULL-REPO $0 FORMAL HUNT (ALL PRODUCTION FILES ACROSS 10 FLAGSHIPS) ===");
    for (dir_name, lang) in repos {
        let repo = base.join(dir_name);
        if !repo.is_dir() {
            continue;
        }
        let t0 = std::time::Instant::now();
        let mut repo_files = Vec::new();
        let walker = ignore::WalkBuilder::new(&repo)
            .hidden(true)
            .git_ignore(true)
            .build();
        for entry in walker.flatten() {
            if !entry.file_type().is_some_and(|ft| ft.is_file()) {
                continue;
            }
            let p = entry.path();
            let Some(ext) = p.extension().and_then(|e| e.to_str()) else {
                continue;
            };
            let ext_l = ext.to_ascii_lowercase();
            let keep_ext = if lang == "py" {
                ext_l == "py"
            } else {
                matches!(ext_l.as_str(), "ts" | "tsx" | "mts" | "js" | "jsx" | "mjs")
            };
            if !keep_ext {
                continue;
            }
            let Ok(rel_os) = p.strip_prefix(&repo) else {
                continue;
            };
            let rel = rel_os.to_string_lossy().replace('\\', "/");
            let lower = rel.to_ascii_lowercase();
            let skip = lower.split('/').any(|s| {
                matches!(
                    s,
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
                        | "scripts"
                        | "website"
                        | "types"
                        | "assets"
                        | "static"
                )
            }) || lower.contains(".test.")
                || lower.contains(".spec.")
                || lower.contains(".min.")
                || lower.ends_with(".d.ts")
                || lower.starts_with("test_")
                || lower.contains("/test_");
            if skip {
                continue;
            }
            let Ok(src) = std::fs::read_to_string(p) else {
                continue;
            };
            if src.lines().any(|l| l.len() > 2000) || super::slop::is_generated_source(&src) {
                continue;
            }
            if let Some(ir) = lower_source_file(&rel, &src) {
                repo_files.push(ir);
            }
        }

        let mut files_map = std::collections::BTreeMap::new();
        let mut summaries = std::collections::HashMap::new();
        for ir in repo_files {
            for f in &ir.functions {
                summaries.insert(
                    (ir.file_path.clone(), f.qual_name.clone(), f.start_line),
                    FunctionSummary::from_rvsdg(f),
                );
            }
            files_map.insert(ir.file_path.clone(), ir);
        }
        let cone = LocalConeIndex {
            repo_root: repo.clone(),
            files_indexed: files_map.len(),
            files: files_map,
            summaries,
            call_edges: Vec::new(),
            elapsed_ms: t0.elapsed().as_millis(),
        };

        let mut repo_funcs = 0usize;
        let mut repo_unsat = 0usize;
        let mut repo_sat = Vec::new();
        let mut repo_open = 0usize;
        let mut top_csc = Vec::new();

        for ir in cone.files.values() {
            let mut name_counts = std::collections::HashMap::<&str, usize>::new();
            for f in &ir.functions {
                *name_counts.entry(f.name.as_str()).or_insert(0) += 1;
            }
            let internal_helpers: Vec<_> = ir
                .functions
                .iter()
                .filter(|f| !f.is_exported && name_counts.get(f.name.as_str()) == Some(&1))
                .collect();
            for func in &ir.functions {
                repo_funcs += 1;
                let callees: Vec<_> = internal_helpers
                    .iter()
                    .copied()
                    .filter(|h| {
                        h.name != func.name
                            && func.nodes.iter().any(|n| {
                                matches!(&n.op, super::RvsdgOp::Call { callee, .. } if callee == &h.name)
                            })
                    })
                    .collect();
                let cert = compress_subsystem(func, &callees);
                if cert.original_cost >= 40
                    && cert.slop_quotient >= 0.45
                    && (!cert.inlined_wrappers.is_empty()
                        || cert.deforested_fields > 0
                        || cert.collapsed_branches > 0)
                {
                    top_csc.push(cert);
                }
                for r in resolve_function_assumptions(func, ir, Some(&cone)) {
                    match &r.verdict {
                        ResolutionVerdict::ProvenImpossible => repo_unsat += 1,
                        ResolutionVerdict::ProvenViolated { .. } => repo_sat.push(r),
                        ResolutionVerdict::AbductivelyOpen { .. } => repo_open += 1,
                    }
                }
            }
        }
        top_csc.sort_by(|a, b| {
            b.dead_computation_cost
                .cmp(&a.dead_computation_cost)
                .then_with(|| a.root_function.cmp(&b.root_function))
        });

        total_files += cone.files_indexed;
        total_funcs += repo_funcs;
        total_unsat += repo_unsat;
        total_sat += repo_sat.len();
        total_open += repo_open;

        println!(
            "\n[{dir_name}] {} files, {} funcs in {}ms | UNSAT_killed={} SAT={} OPEN={} | CSC_strong={}",
            cone.files_indexed,
            repo_funcs,
            t0.elapsed().as_millis(),
            repo_unsat,
            repo_sat.len(),
            repo_open,
            top_csc.len(),
        );
        for sat in repo_sat.iter().take(6) {
            if let ResolutionVerdict::ProvenViolated { witness } = &sat.verdict {
                println!(
                    "   [SAT {:?}] {}:{} ({}) -> {witness}",
                    sat.source, sat.file_path, sat.line, sat.function
                );
            }
        }
        for c in top_csc.iter().take(3) {
            println!(
                "   [CSC] {} rho={:.1}% ({}->{}) inlined={:?} deforest={} dead_br={} dead_params={:?}",
                c.root_function,
                c.slop_quotient * 100.0,
                c.original_cost,
                c.minimal_cost,
                c.inlined_wrappers,
                c.deforested_fields,
                c.collapsed_branches,
                c.dead_params
            );
        }
    }
    println!(
        "\n=== GRAND TOTAL: {} files, {} functions across 10 full flagship repos in {:.2}s | UNSAT_killed={} SAT={} OPEN={} ===",
        total_files,
        total_funcs,
        grand_start.elapsed().as_secs_f64(),
        total_unsat,
        total_sat,
        total_open,
    );
}

#[test]
#[ignore = "Live ~$0.02 truth test: runs Engler A3 + inverted DeepSeek binary oracle on 50 deduplicated OPEN(psi) / A3 questions across all 10 flagship repos"]
fn formal_live_oracle_truth_test() {
    use super::oracle;
    use std::collections::{BTreeMap, HashMap, HashSet};

    let cfg = oracle::OracleConfig::from_env()
        .expect("OracleConfig requires SNIFF_API_KEY / DEEPSEEK_API_KEY");
    println!(
        "\n=== LIVE INVERTED BINARY ORACLE TRUTH TEST (model={}, endpoint={}) ===",
        cfg.model, cfg.endpoint
    );

    let base_buf = std::path::PathBuf::from(
        std::env::var("SNIFF_BENCHMARK_DIR")
            .expect("set SNIFF_BENCHMARK_DIR to local flagship benchmark clone directory"),
    );
    let base = base_buf.as_path();
    let repos = [
        "pallets_flask",
        "fastapi_fastapi",
        "langchain-ai_langgraph",
        "openai_openai-python",
        "usestrix_strix",
        "vuejs_vue",
        "honojs_hono",
        "colinhacks_zod",
        "trpc_trpc",
        "Fission-AI_OpenSpec",
    ];

    let mut all_a3_queries = Vec::new();
    let mut leak_by_repo: Vec<(String, Vec<oracle::OracleQuery>)> = Vec::new();
    let mut swallow_by_repo: Vec<(String, Vec<oracle::OracleQuery>)> = Vec::new();
    let mut open_by_repo: Vec<(String, Vec<oracle::OracleQuery>)> = Vec::new();
    let mut total_a3_raw = 0usize;
    let mut total_leak = 0usize;
    let mut total_swallow = 0usize;
    let mut total_open_dedup = 0usize;

    let t_scan = std::time::Instant::now();
    for dir_name in repos {
        let repo = base.join(dir_name);
        if !repo.is_dir() {
            continue;
        }
        let mut files_map = BTreeMap::new();
        let mut summaries = HashMap::new();
        let mut sources: HashMap<String, String> = HashMap::new();
        let mut func_spans: HashMap<(String, String), (usize, usize)> = HashMap::new();
        let mut class_ctors: HashMap<(String, String), (usize, usize)> = HashMap::new();
        let mut callee_defs: HashMap<String, (String, usize, usize)> = HashMap::new();

        for entry in ignore::WalkBuilder::new(&repo).build().flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
            if !matches!(ext, "py" | "ts" | "tsx" | "js" | "jsx") {
                continue;
            }
            let Ok(rel_p) = p.strip_prefix(&repo) else {
                continue;
            };
            let rel = rel_p.to_string_lossy().replace('\\', "/");
            let lower = rel.to_ascii_lowercase();
            let skip = lower.split('/').any(|s| {
                matches!(
                    s,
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
                        | "scripts"
                        | "website"
                        | "types"
                        | "assets"
                        | "static"
                )
            }) || lower.contains(".test.")
                || lower.contains(".spec.")
                || lower.contains(".min.")
                || lower.ends_with(".d.ts")
                || lower.starts_with("test_")
                || lower.contains("/test_");
            if skip {
                continue;
            }
            let Ok(src) = std::fs::read_to_string(p) else {
                continue;
            };
            if src.lines().any(|l| l.len() > 2000) || super::slop::is_generated_source(&src) {
                continue;
            }
            if let Some(ir) = lower_source_file(&rel, &src) {
                for f in &ir.functions {
                    func_spans.insert(
                        (rel.clone(), f.qual_name.clone()),
                        (f.start_line, f.end_line),
                    );
                    if (f.name == "constructor" || f.name == "__init__")
                        && let Some((cls, _)) = f.qual_name.split_once('.')
                    {
                        class_ctors
                            .insert((rel.clone(), cls.to_string()), (f.start_line, f.end_line));
                    }
                    if f.qual_name == f.name {
                        callee_defs
                            .entry(f.name.clone())
                            .or_insert_with(|| (rel.clone(), f.start_line, f.end_line));
                    }
                    summaries.insert(
                        (ir.file_path.clone(), f.qual_name.clone(), f.start_line),
                        FunctionSummary::from_rvsdg(f),
                    );
                }
                sources.insert(rel.clone(), src);
                files_map.insert(rel, ir);
            }
        }

        let cone = LocalConeIndex {
            repo_root: repo.clone(),
            files_indexed: files_map.len(),
            files: files_map,
            summaries,
            call_edges: Vec::new(),
            elapsed_ms: 0,
        };

        // Helper to grab callee body snippet AND enclosing class constructor snippet when available!
        let lookup_extra_context = |rel_file: &str, func_qual: &str, sym: &str| -> String {
            let mut out = String::new();
            let clean = sym
                .trim_start_matches("try:")
                .trim_start_matches("resource:")
                .trim_end_matches("()");
            if let Some((cfile, cstart, cend)) = callee_defs.get(clean)
                && let Some(csrc) = sources.get(cfile)
            {
                let lines: Vec<&str> = csrc.lines().collect();
                let lo = (*cstart).max(1);
                let hi = (*cend).min(lo + 20).min(lines.len());
                out.push_str(&format!("Callee `{clean}` in {cfile}:{lo}-{hi}:\n"));
                for l in lo..=hi {
                    out.push_str(&format!("    {l:>4} | {}\n", lines[l - 1]));
                }
            }
            if let Some((cls, _)) = func_qual.split_once('.')
                && let Some(&(cs, ce)) = class_ctors.get(&(rel_file.to_string(), cls.to_string()))
                && let Some(csrc) = sources.get(rel_file)
            {
                let lines: Vec<&str> = csrc.lines().collect();
                let lo = cs.max(1);
                let hi = ce.min(lo + 16).min(lines.len());
                out.push_str(&format!(
                    "Enclosing class `{cls}` constructor ({lo}-{hi}):\n"
                ));
                for l in lo..=hi {
                    out.push_str(&format!("    {l:>4} | {}\n", lines[l - 1]));
                }
            }
            out
        };

        // 1. Engler A3 May-Belief Outliers (Null + Try) across the entire repo!
        let a3_list = mine_may_belief_outliers(&cone);
        let mut seen_a3 = HashSet::<(String, String, String)>::new();
        let mut repo_a3_count = 0usize;
        for a in a3_list {
            let bsym = match &a.verdict {
                ResolutionVerdict::AbductivelyOpen {
                    boundary_symbol, ..
                } => boundary_symbol.clone(),
                _ => continue,
            };
            if !seen_a3.insert((a.file_path.clone(), a.function.clone(), bsym.clone())) {
                continue;
            }
            repo_a3_count += 1;
            total_a3_raw += 1;
            let src = sources.get(&a.file_path).map(String::as_str).unwrap_or("");
            let (fstart, fend) = func_spans
                .get(&(a.file_path.clone(), a.function.clone()))
                .copied()
                .unwrap_or((a.line, a.line + 10));
            let extra = lookup_extra_context(&a.file_path, &a.function, &bsym);
            if let Some(q) = oracle::make_query(dir_name, a, src, fstart, fend, extra) {
                all_a3_queries.push(q);
            }
        }

        // 2. Deduplicated ResourceLeak, SilentExceptionSwallow, and OPEN(psi) NecessaryPrecondition
        let mut seen_open = HashSet::<(String, String, String)>::new();
        let mut repo_leak_queries = Vec::new();
        let mut repo_swallow_queries = Vec::new();
        let mut repo_open_queries = Vec::new();
        for ir in cone.files.values() {
            for func in &ir.functions {
                for r in resolve_function_assumptions(func, ir, Some(&cone)) {
                    let bsym = match &r.verdict {
                        ResolutionVerdict::AbductivelyOpen {
                            boundary_symbol, ..
                        } => boundary_symbol.clone(),
                        _ => continue,
                    };
                    if !seen_open.insert((r.file_path.clone(), r.function.clone(), bsym.clone())) {
                        continue;
                    }
                    let src = sources.get(&r.file_path).map(String::as_str).unwrap_or("");
                    let extra = lookup_extra_context(&r.file_path, &r.function, &bsym);
                    let Some(q) =
                        oracle::make_query(dir_name, r, src, func.start_line, func.end_line, extra)
                    else {
                        continue;
                    };
                    if bsym.starts_with("resource:") {
                        total_leak += 1;
                        repo_leak_queries.push(q);
                    } else if bsym.starts_with("silent_catch:") {
                        total_swallow += 1;
                        repo_swallow_queries.push(q);
                    } else {
                        total_open_dedup += 1;
                        repo_open_queries.push(q);
                    }
                }
            }
        }
        println!(
            "  [{dir_name}] A3={repo_a3_count} | ResourceLeak={} | SilentSwallow={} | OPEN_null={}",
            repo_leak_queries.len(),
            repo_swallow_queries.len(),
            repo_open_queries.len()
        );
        leak_by_repo.push((dir_name.to_string(), repo_leak_queries));
        swallow_by_repo.push((dir_name.to_string(), repo_swallow_queries));
        open_by_repo.push((dir_name.to_string(), repo_open_queries));
    }
    println!(
        "Formal scan done in {:.2}s | Total A3={total_a3_raw}, ResourceLeak={total_leak}, SilentSwallow={total_swallow}, OPEN_null={total_open_dedup}",
        t_scan.elapsed().as_secs_f64()
    );

    // Build stratified 60-query batch covering all 4 classes!
    let mut batch: Vec<oracle::OracleQuery> = Vec::new();
    let a3_take = all_a3_queries.len().min(20);
    batch.extend(all_a3_queries.into_iter().take(a3_take));

    let take_stratified = |buckets: &[(String, Vec<oracle::OracleQuery>)],
                           limit: usize,
                           out: &mut Vec<oracle::OracleQuery>| {
        let start = out.len();
        let mut round = 0usize;
        while out.len() - start < limit {
            let mut added = false;
            for (_, list) in buckets {
                if out.len() - start >= limit {
                    break;
                }
                if let Some(q) = list.get(round) {
                    out.push(q.clone());
                    added = true;
                }
            }
            if !added {
                break;
            }
            round += 1;
        }
        out.len() - start
    };
    let leak_take = take_stratified(&leak_by_repo, 15, &mut batch);
    let swallow_take = take_stratified(&swallow_by_repo, 15, &mut batch);
    let open_take = take_stratified(
        &open_by_repo,
        60usize.saturating_sub(batch.len()),
        &mut batch,
    );

    println!(
        "\nSending {} queries to DeepSeek ({} A3 + {} ResourceLeak + {} SilentSwallow + {} OPEN_null)...",
        batch.len(),
        a3_take,
        leak_take,
        swallow_take,
        open_take
    );
    let t_llm = std::time::Instant::now();
    let outcomes = oracle::adjudicate_batch(&cfg, batch, 4);
    let elapsed_llm = t_llm.elapsed().as_secs_f64();

    let mut total_in = 0usize;
    let mut total_out = 0usize;
    let mut errors = 0usize;
    let mut yes_high = Vec::new();
    let mut yes_med_low = Vec::new();
    let mut no_count = 0usize;

    for o in outcomes {
        total_in += o.prompt_tokens;
        total_out += o.completion_tokens;
        match &o.verdict {
            Ok(v) if v.fact_verified && v.can_violate => {
                if v.confidence.eq_ignore_ascii_case("high") {
                    yes_high.push(o);
                } else {
                    yes_med_low.push(o);
                }
            }
            Ok(_) => no_count += 1,
            Err(e) => {
                errors += 1;
                println!(
                    "  [ERR] {} {}:{} -> {e}",
                    o.query.repo, o.query.assumption.file_path, o.query.assumption.line
                );
            }
        }
    }

    // DeepSeek-V3.2 uncached pricing estimate: $0.28/1M input, $0.42/1M output
    let est_usd = (total_in as f64 * 0.28 + total_out as f64 * 0.42) / 1_000_000.0;
    println!(
        "\n=== ORACLE RESULTS in {:.2}s | tokens: in={} out={} | est_cost=${:.4} ===",
        elapsed_llm, total_in, total_out, est_usd
    );
    println!(
        "Summary: YES(high)={}, YES(med/low)={}, NO(killed)={}, ERR={}",
        yes_high.len(),
        yes_med_low.len(),
        no_count,
        errors
    );

    println!("\n--- YES (HIGH CONFIDENCE) ---");
    for o in &yes_high {
        let v = o.verdict.as_ref().unwrap();
        println!(
            "[HIGH {:?}] {} | {}:{} ({}) | boundary=`{}`\n  Q: {}\n  Trigger: {}\n  Reason: {}",
            o.query.assumption.source,
            o.query.repo,
            o.query.assumption.file_path,
            o.query.assumption.line,
            o.query.assumption.function,
            o.query.boundary_symbol,
            o.query.minimal_premise,
            v.concrete_trigger,
            v.reason
        );
    }

    println!("\n--- YES (MEDIUM/LOW CONFIDENCE) ---");
    for o in &yes_med_low {
        let v = o.verdict.as_ref().unwrap();
        println!(
            "[{} {:?}] {} | {}:{} ({}) | boundary=`{}`\n  Q: {}\n  Trigger: {}\n  Reason: {}",
            v.confidence.to_uppercase(),
            o.query.assumption.source,
            o.query.repo,
            o.query.assumption.file_path,
            o.query.assumption.line,
            o.query.assumption.function,
            o.query.boundary_symbol,
            o.query.minimal_premise,
            v.concrete_trigger,
            v.reason
        );
    }
}

#[test]
#[ignore = "Real-repo CSC slop truth test across all 10 full flagship repos after fixing DP depth truncation & leaf CSE inflation"]
fn formal_csc_real_repo_truth_test() {
    let base_buf = std::path::PathBuf::from(
        std::env::var("SNIFF_BENCHMARK_DIR")
            .expect("set SNIFF_BENCHMARK_DIR to local flagship benchmark clone directory"),
    );
    let base = base_buf.as_path();
    let repos = [
        "pallets_flask",
        "fastapi_fastapi",
        "langchain-ai_langgraph",
        "openai_openai-python",
        "usestrix_strix",
        "vuejs_vue",
        "honojs_hono",
        "colinhacks_zod",
        "trpc_trpc",
        "Fission-AI_OpenSpec",
    ];

    println!("\n=== REAL-REPO CSC SLOP TRUTH TEST (10 FULL FLAGSHIPS, $0) ===");
    let mut total_funcs = 0usize;
    let mut total_strong = 0usize;
    let mut total_deforest = 0usize;
    let mut total_dead_param_funcs = 0usize;
    let mut all_hits = Vec::new();

    for dir_name in repos {
        let repo = base.join(dir_name);
        if !repo.is_dir() {
            continue;
        }
        let t0 = std::time::Instant::now();
        let mut repo_funcs = 0usize;
        let mut repo_hits = Vec::new();
        let mut repo_deforest = 0usize;
        let mut repo_dead_p = 0usize;

        for entry in ignore::WalkBuilder::new(&repo).build().flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
            if !matches!(ext, "py" | "ts" | "tsx" | "js" | "jsx") {
                continue;
            }
            let Ok(rel_p) = p.strip_prefix(&repo) else {
                continue;
            };
            let rel = rel_p.to_string_lossy().replace('\\', "/");
            let lower = rel.to_ascii_lowercase();
            let skip = lower.split('/').any(|s| {
                matches!(
                    s,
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
                        | "scripts"
                        | "website"
                        | "types"
                        | "assets"
                        | "static"
                )
            }) || lower.contains(".test.")
                || lower.contains(".spec.")
                || lower.contains(".min.")
                || lower.ends_with(".d.ts")
                || lower.starts_with("test_")
                || lower.contains("/test_");
            if skip {
                continue;
            }
            let Ok(src) = std::fs::read_to_string(p) else {
                continue;
            };
            if src.lines().any(|l| l.len() > 2000) || super::slop::is_generated_source(&src) {
                continue;
            }
            let Some(ir) = lower_source_file(&rel, &src) else {
                continue;
            };
            let mut name_counts = std::collections::HashMap::<&str, usize>::new();
            for f in &ir.functions {
                *name_counts.entry(f.name.as_str()).or_insert(0) += 1;
            }
            let internal_helpers: Vec<_> = ir
                .functions
                .iter()
                .filter(|f| !f.is_exported && name_counts.get(f.name.as_str()) == Some(&1))
                .collect();

            for func in &ir.functions {
                repo_funcs += 1;
                let callees: Vec<_> = internal_helpers
                    .iter()
                    .copied()
                    .filter(|h| {
                        h.name != func.name
                            && func.nodes.iter().any(|n| {
                                matches!(&n.op, super::RvsdgOp::Call { callee, .. } if callee == &h.name)
                            })
                    })
                    .collect();
                let cert = compress_subsystem(func, &callees);

                // Explicitly report our two prior false-over-compression regressions!
                if (dir_name == "fastapi_fastapi" && func.name == "get_openapi_path")
                    || (dir_name == "usestrix_strix" && func.name == "run_strix_scan")
                {
                    println!(
                        "  [REGRESSION CHECK] {} | rho={:.1}% ({}->{}) dead_params={:?} deforest={} dead_br={} inlined={:?}",
                        cert.root_function,
                        cert.slop_quotient * 100.0,
                        cert.original_cost,
                        cert.minimal_cost,
                        cert.dead_params,
                        cert.deforested_fields,
                        cert.collapsed_branches,
                        cert.inlined_wrappers
                    );
                }

                if cert.deforested_fields > 0 {
                    repo_deforest += 1;
                }
                if !cert.dead_params.is_empty() && func.is_exported {
                    repo_dead_p += 1;
                }
                if cert.original_cost >= 24
                    && cert.slop_quotient >= 0.35
                    && (cert.deforested_fields > 0
                        || cert.collapsed_branches >= 2
                        || !cert.dead_params.is_empty())
                {
                    repo_hits.push((dir_name.to_string(), cert));
                }
            }
        }
        repo_hits.sort_by(|a, b| {
            b.1.dead_computation_cost
                .cmp(&a.1.dead_computation_cost)
                .then_with(|| a.1.root_function.cmp(&b.1.root_function))
        });
        total_funcs += repo_funcs;
        total_strong += repo_hits.len();
        total_deforest += repo_deforest;
        total_dead_param_funcs += repo_dead_p;
        println!(
            "[{dir_name}] {repo_funcs} funcs in {}ms | strong_slop={} | deforest_hits={repo_deforest} | exported_dead_param_funcs={repo_dead_p}",
            t0.elapsed().as_millis(),
            repo_hits.len()
        );
        for (_, c) in repo_hits.iter().take(2) {
            println!(
                "   [CSC] {} rho={:.1}% ({}->{}) deforest={} dead_br={} clones={} dead_params={:?} inlined={:?}",
                c.root_function,
                c.slop_quotient * 100.0,
                c.original_cost,
                c.minimal_cost,
                c.deforested_fields,
                c.collapsed_branches,
                c.merged_clones,
                c.dead_params,
                c.inlined_wrappers
            );
        }
        all_hits.extend(repo_hits);
    }
    all_hits.sort_by_key(|b| std::cmp::Reverse(b.1.dead_computation_cost));
    println!(
        "\n=== CSC TOTAL: {total_funcs} funcs | strong_slop={total_strong} | deforest_hits={total_deforest} | exported_dead_param_funcs={total_dead_param_funcs} ==="
    );
    println!("\n--- TOP 10 CONSTRUCTIVE SLOP CERTIFICATES ACROSS ALL 10 REPOS ---");
    for (repo, c) in all_hits.iter().take(10) {
        println!(
            "[{repo}] {} | rho={:.1}% ({}->{}) deforest={} dead_br={} clones={} dead_params={:?} inlined={:?}",
            c.root_function,
            c.slop_quotient * 100.0,
            c.original_cost,
            c.minimal_cost,
            c.deforested_fields,
            c.collapsed_branches,
            c.merged_clones,
            c.dead_params,
            c.inlined_wrappers
        );
        for step in c.proof_steps.iter().take(4) {
            println!("    - [{}] {}", step.rule, step.detail);
        }
    }
}

#[test]
fn phase4_cross_file_slop_proves_passthrough_constant_plumbing_and_clones() {
    use super::slop::{SlopKind, analyze_cross_file_slop};
    use std::collections::{BTreeMap, HashMap};

    let f1 = r#"
def entry_point(user_id, payload, region):
    a = _relay_order(user_id, payload, region)
    b = _execute_billing(user_id, payload, legacy_mode=False)
    c = _execute_billing(user_id, payload, legacy_mode=False)
    d = _execute_billing(user_id, payload, legacy_mode=False)
    return (a, b, c, d)

def _relay_order(user_id, payload, region):
    return _dispatch_order(user_id, payload, region)

def _dispatch_order(user_id, payload, region):
    return send_wire(user_id, payload, region)

def _execute_billing(user_id, payload, legacy_mode=False):
    if legacy_mode:
        return run_old_v1(user_id, payload)
    return run_new_v2(user_id, payload)

def process_invoice_v1(items, client, tax_rate):
    total = 0
    out = []
    for item in items:
        if item.active:
            price = compute_price(item.sku, item.qty)
            tax = compute_tax(price, tax_rate)
            line_sum = price + tax
            total = total + line_sum
            record = make_line(item.sku, line_sum)
            out.append(record)
    if total == 0:
        raise ValueError("empty invoice")
    receipt = client.submit(out, total)
    log_audit(receipt.id, total)
    return receipt
"#;
    let f2 = r#"
def process_invoice_v2(entries, gateway, rate):
    grand = 0
    rows = []
    for entry in entries:
        if entry.active:
            base = compute_price(entry.sku, entry.qty)
            duty = compute_tax(base, rate)
            subtotal = base + duty
            grand = grand + subtotal
            rec = make_line(entry.sku, subtotal)
            rows.append(rec)
    if grand == 0:
        raise ValueError("empty invoice")
    res = gateway.submit(rows, grand)
    log_audit(res.id, grand)
    return res
"#;

    let ir1 = lower_source_file("billing_v1.py", f1).unwrap();
    let ir2 = lower_source_file("billing_v2.py", f2).unwrap();
    let mut files = BTreeMap::new();
    let mut summaries = HashMap::new();
    for ir in [ir1, ir2] {
        for f in &ir.functions {
            summaries.insert(
                (ir.file_path.clone(), f.qual_name.clone(), f.start_line),
                FunctionSummary::from_rvsdg(f),
            );
        }
        files.insert(ir.file_path.clone(), ir);
    }
    let cone = LocalConeIndex {
        repo_root: Path::new(".").to_path_buf(),
        files_indexed: files.len(),
        files,
        summaries,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };

    let candidates = analyze_cross_file_slop(&cone);
    assert!(
        candidates.iter().any(|c| c.kind == SlopKind::PassThroughWrapper && c.primary_function == "_relay_order"),
        "expected S1 pass-through chain on _relay_order: {candidates:?}"
    );
    assert!(
        candidates
            .iter()
            .any(|c| c.kind == SlopKind::ConstantPlumbedParam
                && c.primary_function == "_execute_billing"
                && c.proof_fact.contains("legacy_mode")),
        "expected S2 constant-plumbed legacy_mode on _execute_billing: {candidates:?}"
    );
    assert!(
        candidates
            .iter()
            .any(|c| c.kind == SlopKind::SemanticClonePair
                && c.primary_function.starts_with("process_invoice")),
        "expected S3 cross-file semantic clone between process_invoice_v1 and process_invoice_v2: {candidates:?}"
    );
}

#[test]
#[ignore = "Live ~$0.015 truth test: runs cross-file RVSDG slop proofs (S1/S2/S3) + inverted DeepSeek intent oracle across all 10 full flagship repos"]
fn formal_cross_file_slop_truth_test() {
    use super::oracle;
    use super::slop::{SlopKind, analyze_cross_file_slop};
    use std::collections::{BTreeMap, HashMap};

    let cfg = oracle::OracleConfig::from_env()
        .expect("OracleConfig requires SNIFF_API_KEY / DEEPSEEK_API_KEY");
    println!(
        "\n=== LIVE CROSS-FILE STRUCTURAL SLOP TRUTH TEST (S1/S2/S3 + {}, 10 FULL FLAGSHIPS) ===",
        cfg.model
    );

    let base_buf = std::path::PathBuf::from(
        std::env::var("SNIFF_BENCHMARK_DIR")
            .expect("set SNIFF_BENCHMARK_DIR to local flagship benchmark clone directory"),
    );
    let base = base_buf.as_path();
    let repos = [
        "pallets_flask",
        "fastapi_fastapi",
        "langchain-ai_langgraph",
        "openai_openai-python",
        "usestrix_strix",
        "vuejs_vue",
        "honojs_hono",
        "colinhacks_zod",
        "trpc_trpc",
        "Fission-AI_OpenSpec",
    ];

    let mut s1_by_repo: Vec<(String, Vec<oracle::SlopOracleQuery>)> = Vec::new();
    let mut s2_by_repo: Vec<(String, Vec<oracle::SlopOracleQuery>)> = Vec::new();
    let mut s3_by_repo: Vec<(String, Vec<oracle::SlopOracleQuery>)> = Vec::new();
    let mut total_s1 = 0usize;
    let mut total_s2 = 0usize;
    let mut total_s3 = 0usize;

    let t_scan = std::time::Instant::now();
    for dir_name in repos {
        let repo = base.join(dir_name);
        if !repo.is_dir() {
            continue;
        }
        let mut files_map = BTreeMap::new();
        let mut summaries = HashMap::new();
        let mut sources: HashMap<String, String> = HashMap::new();

        for entry in ignore::WalkBuilder::new(&repo).build().flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
            if !matches!(ext, "py" | "ts" | "tsx" | "js" | "jsx") {
                continue;
            }
            let Ok(rel_p) = p.strip_prefix(&repo) else {
                continue;
            };
            let rel = rel_p.to_string_lossy().replace('\\', "/");
            let lower = rel.to_ascii_lowercase();
            let skip = lower.split('/').any(|s| {
                matches!(
                    s,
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
                        | "scripts"
                        | "website"
                        | "types"
                        | "assets"
                        | "static"
                )
            }) || lower.contains(".test.")
                || lower.contains(".spec.")
                || lower.contains(".min.")
                || lower.ends_with(".d.ts")
                || lower.starts_with("test_")
                || lower.contains("/test_");
            if skip {
                continue;
            }
            let Ok(src) = std::fs::read_to_string(p) else {
                continue;
            };
            if src.lines().any(|l| l.len() > 2000) || super::slop::is_generated_source(&src) {
                continue;
            }
            if let Some(ir) = lower_source_file(&rel, &src) {
                for f in &ir.functions {
                    summaries.insert(
                        (ir.file_path.clone(), f.qual_name.clone(), f.start_line),
                        FunctionSummary::from_rvsdg(f),
                    );
                }
                sources.insert(rel.clone(), src);
                files_map.insert(rel, ir);
            }
        }

        let cone = LocalConeIndex {
            repo_root: repo.clone(),
            files_indexed: files_map.len(),
            files: files_map,
            summaries,
            call_edges: Vec::new(),
            elapsed_ms: 0,
        };

        let candidates = analyze_cross_file_slop(&cone);
        let mut r_s1 = Vec::new();
        let mut r_s2 = Vec::new();
        let mut r_s3 = Vec::new();

        for c in candidates {
            let primary_code = sources
                .get(&c.primary_file)
                .map(|s| {
                    oracle::extract_function_excerpt(s, c.primary_line, c.primary_end_line, None)
                })
                .unwrap_or_default();
            let secondary_code = match (&c.secondary_file, c.secondary_line, c.secondary_end_line) {
                (Some(sf), Some(sl), Some(se)) => sources
                    .get(sf)
                    .map(|s| oracle::extract_function_excerpt(s, sl, se, None))
                    .unwrap_or_default(),
                _ => String::new(),
            };
            let q = oracle::SlopOracleQuery {
                repo: dir_name.to_string(),
                candidate: c,
                primary_code,
                secondary_code,
            };
            match q.candidate.kind {
                SlopKind::PassThroughWrapper => r_s1.push(q),
                SlopKind::ConstantPlumbedParam => r_s2.push(q),
                SlopKind::SemanticClonePair => r_s3.push(q),
                _ => {}
            }
        }
        total_s1 += r_s1.len();
        total_s2 += r_s2.len();
        total_s3 += r_s3.len();
        println!(
            "  [{dir_name}] S1_passthrough={} | S2_const_plumbing={} | S3_semantic_clones={}",
            r_s1.len(),
            r_s2.len(),
            r_s3.len()
        );
        s1_by_repo.push((dir_name.to_string(), r_s1));
        s2_by_repo.push((dir_name.to_string(), r_s2));
        s3_by_repo.push((dir_name.to_string(), r_s3));
    }
    println!(
        "Cross-file slop scan done in {:.2}s | Total S1={total_s1}, S2={total_s2}, S3={total_s3}",
        t_scan.elapsed().as_secs_f64()
    );

    let mut batch: Vec<oracle::SlopOracleQuery> = Vec::new();
    let take_stratified = |buckets: &[(String, Vec<oracle::SlopOracleQuery>)],
                           limit: usize,
                           out: &mut Vec<oracle::SlopOracleQuery>| {
        let start = out.len();
        let mut round = 0usize;
        while out.len() - start < limit {
            let mut added = false;
            for (_, list) in buckets {
                if out.len() - start >= limit {
                    break;
                }
                if let Some(q) = list.get(round) {
                    out.push(q.clone());
                    added = true;
                }
            }
            if !added {
                break;
            }
            round += 1;
        }
        out.len() - start
    };
    let n1 = take_stratified(&s1_by_repo, 15, &mut batch);
    let n2 = take_stratified(&s2_by_repo, 15, &mut batch);
    let n3 = take_stratified(&s3_by_repo, 15, &mut batch);

    println!(
        "\nSending {} slop candidates to DeepSeek ({n1} S1 + {n2} S2 + {n3} S3)...",
        batch.len()
    );
    let t_llm = std::time::Instant::now();
    let outcomes = oracle::adjudicate_slop_batch(&cfg, batch, 4);
    let elapsed_llm = t_llm.elapsed().as_secs_f64();

    let mut total_in = 0usize;
    let mut total_out = 0usize;
    let mut yes_high = Vec::new();
    let mut yes_med = Vec::new();
    let mut fact_rejected = 0usize;
    let mut no_count = 0usize;
    let mut err_count = 0usize;

    for o in outcomes {
        total_in += o.prompt_tokens;
        total_out += o.completion_tokens;
        match &o.verdict {
            Ok(v) if !v.fact_verified => fact_rejected += 1,
            Ok(v) if v.is_slop => {
                if v.confidence.eq_ignore_ascii_case("high") {
                    yes_high.push(o);
                } else {
                    yes_med.push(o);
                }
            }
            Ok(_) => no_count += 1,
            Err(e) => {
                err_count += 1;
                println!("  [ERR] {} -> {e}", o.query.candidate.primary_file);
            }
        }
    }

    let est_usd = (total_in as f64 * 0.28 + total_out as f64 * 0.42) / 1_000_000.0;
    println!(
        "\n=== SLOP ORACLE RESULTS in {:.2}s | tokens: in={} out={} | est_cost=${:.4} ===",
        elapsed_llm, total_in, total_out, est_usd
    );
    println!(
        "Summary: SLOP(high)={}, SLOP(med/low)={}, INTENTIONAL(killed)={}, FACT_REJECTED={}, ERR={}",
        yes_high.len(),
        yes_med.len(),
        no_count,
        fact_rejected,
        err_count
    );

    println!("\n--- CONFIRMED SLOP (HIGH CONFIDENCE) ---");
    for o in &yes_high {
        let v = o.verdict.as_ref().unwrap();
        let c = &o.query.candidate;
        println!(
            "[HIGH {:?}] {} | {}:{} ({}) | {}\n  Fix: {}\n  Reason: {}",
            c.kind,
            o.query.repo,
            c.primary_file,
            c.primary_line,
            c.primary_function,
            c.proof_fact,
            v.actionable_fix,
            v.reason
        );
    }

    println!("\n--- CONFIRMED SLOP (MEDIUM/LOW CONFIDENCE) ---");
    for o in &yes_med {
        let v = o.verdict.as_ref().unwrap();
        let c = &o.query.candidate;
        println!(
            "[{} {:?}] {} | {}:{} ({}) | {}\n  Fix: {}\n  Reason: {}",
            v.confidence.to_uppercase(),
            c.kind,
            o.query.repo,
            c.primary_file,
            c.primary_line,
            c.primary_function,
            c.proof_fact,
            v.actionable_fix,
            v.reason
        );
    }
}

#[test]
#[ignore = "Generic live dual-engine audit (Half 1 Broken Contracts + Half 2 Structural Slop) over comma-separated label=path pairs in SNIFF_FORMAL_AUDIT_REPOS"]
fn formal_multi_repo_live_audit() {
    use super::oracle;
    use super::slop::{SlopKind, analyze_cross_file_slop};
    use std::collections::{BTreeMap, HashMap, HashSet};

    let spec = std::env::var("SNIFF_FORMAL_AUDIT_REPOS")
        .expect("set SNIFF_FORMAL_AUDIT_REPOS=label1=path1;label2=path2");
    let cfg = oracle::OracleConfig::from_env()
        .expect("OracleConfig requires SNIFF_API_KEY / DEEPSEEK_API_KEY");
    let max_per_repo_bugs: usize = std::env::var("SNIFF_AUDIT_BUG_CAP")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(6);
    let max_per_repo_slop: usize = std::env::var("SNIFF_AUDIT_SLOP_CAP")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8);

    let pairs: Vec<(String, std::path::PathBuf)> = spec
        .split(';')
        .filter_map(|part| {
            let (label, path) = part.split_once('=')?;
            let p = std::path::PathBuf::from(path.trim());
            p.is_dir().then(|| (label.trim().to_string(), p))
        })
        .collect();

    println!(
        "\n=== DUAL FORMAL ENGINE LIVE AUDIT ({} repos, model={}) ===",
        pairs.len(),
        cfg.model
    );

    let mut bug_queries: Vec<oracle::OracleQuery> = Vec::new();
    let mut slop_queries: Vec<oracle::SlopOracleQuery> = Vec::new();
    let mut sat_findings: Vec<(String, super::aar::ResolvedAssumption)> = Vec::new();

    for (label, repo) in &pairs {
        let t0 = std::time::Instant::now();
        let mut files_map = BTreeMap::new();
        let mut summaries = HashMap::new();
        let mut sources: HashMap<String, String> = HashMap::new();
        let mut func_spans: HashMap<(String, String), (usize, usize)> = HashMap::new();
        let mut class_ctors: HashMap<(String, String), (usize, usize)> = HashMap::new();
        let mut callee_defs: HashMap<String, (String, usize, usize)> = HashMap::new();
        let mut func_count = 0usize;

        for entry in ignore::WalkBuilder::new(repo).build().flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
            if !matches!(ext, "py" | "ts" | "tsx" | "js" | "jsx" | "rs") {
                continue;
            }
            let Ok(rel_p) = p.strip_prefix(repo) else {
                continue;
            };
            let rel = rel_p.to_string_lossy().replace('\\', "/");
            let lower = rel.to_ascii_lowercase();
            let skip = lower.split('/').any(|s| {
                matches!(
                    s,
                    "node_modules"
                        | "target"
                        | "dist"
                        | "build"
                        | ".next"
                        | ".venv"
                        | "venv"
                        | "__pycache__"
                        | "docs"
                        | "docs_src"
                        | "fixtures"
                        | "gold_fixtures"
                        | "__fixtures__"
                        | "tests"
                        | "test"
                        | "__tests__"
                        | "bench"
                        | "benchmarks"
                        | "examples"
                        | "scripts"
                        | "website"
                        | "types"
                        | "assets"
                        | "static"
                        | "vendor"
                        | "migrations"
                )
            }) || lower.contains(".test.")
                || lower.contains(".spec.")
                || lower.contains(".min.")
                || lower.ends_with(".d.ts")
                || lower.starts_with("test_")
                || lower.contains("/test_");
            if skip {
                continue;
            }
            let Ok(src) = std::fs::read_to_string(p) else {
                continue;
            };
            if src.lines().any(|l| l.len() > 2000) || super::slop::is_generated_source(&src) {
                continue;
            }
            if let Some(ir) = lower_source_file(&rel, &src) {
                for f in &ir.functions {
                    func_count += 1;
                    func_spans.insert(
                        (rel.clone(), f.qual_name.clone()),
                        (f.start_line, f.end_line),
                    );
                    if (f.name == "constructor" || f.name == "__init__")
                        && let Some((cls, _)) = f.qual_name.split_once('.')
                    {
                        class_ctors
                            .insert((rel.clone(), cls.to_string()), (f.start_line, f.end_line));
                    }
                    if f.qual_name == f.name {
                        callee_defs
                            .entry(f.name.clone())
                            .or_insert_with(|| (rel.clone(), f.start_line, f.end_line));
                    }
                    summaries.insert(
                        (ir.file_path.clone(), f.qual_name.clone(), f.start_line),
                        FunctionSummary::from_rvsdg(f),
                    );
                }
                sources.insert(rel.clone(), src);
                files_map.insert(rel, ir);
            }
        }

        let cone = LocalConeIndex {
            repo_root: repo.clone(),
            files_indexed: files_map.len(),
            files: files_map,
            summaries,
            call_edges: Vec::new(),
            elapsed_ms: t0.elapsed().as_millis(),
        };

        let lookup_extra = |rel_file: &str, func_qual: &str, sym: &str| -> String {
            let mut out = String::new();
            let clean = sym
                .trim_start_matches("try:")
                .trim_start_matches("resource:")
                .trim_end_matches("()");
            if let Some((cfile, cstart, cend)) = callee_defs.get(clean)
                && let Some(csrc) = sources.get(cfile)
            {
                out.push_str(&format!("Callee `{clean}` in {cfile}:{cstart}-{cend}:\n"));
                out.push_str(&oracle::extract_function_excerpt(
                    csrc, *cstart, *cend, None,
                ));
            }
            if let Some((cls, _)) = func_qual.split_once('.')
                && let Some(&(cs, ce)) = class_ctors.get(&(rel_file.to_string(), cls.to_string()))
                && let Some(csrc) = sources.get(rel_file)
            {
                out.push_str(&format!(
                    "Enclosing class `{cls}` constructor ({cs}-{ce}):\n"
                ));
                out.push_str(&oracle::extract_function_excerpt(csrc, cs, ce, None));
            }
            out
        };

        // Half 1: SAT + A3 + OPEN(psi)
        let mut unsat = 0usize;
        let mut repo_sat = 0usize;
        let mut repo_a3 = Vec::new();
        let mut repo_open = Vec::new();
        let mut seen_bug = HashSet::<(String, String, String)>::new();

        for a in mine_may_belief_outliers(&cone) {
            if let ResolutionVerdict::AbductivelyOpen {
                ref boundary_symbol,
                ..
            } = a.verdict
                && seen_bug.insert((
                    a.file_path.clone(),
                    a.function.clone(),
                    boundary_symbol.clone(),
                ))
            {
                let src = sources.get(&a.file_path).map(String::as_str).unwrap_or("");
                let (fs, fe) = func_spans
                    .get(&(a.file_path.clone(), a.function.clone()))
                    .copied()
                    .unwrap_or((a.line, a.line + 10));
                let extra = lookup_extra(&a.file_path, &a.function, boundary_symbol);
                if let Some(q) = oracle::make_query(label, a, src, fs, fe, extra) {
                    repo_a3.push(q);
                }
            }
        }
        for ir in cone.files.values() {
            for func in &ir.functions {
                for r in resolve_function_assumptions(func, ir, Some(&cone)) {
                    match &r.verdict {
                        ResolutionVerdict::ProvenImpossible => unsat += 1,
                        ResolutionVerdict::ProvenViolated { .. } => {
                            repo_sat += 1;
                            sat_findings.push((label.clone(), r));
                        }
                        ResolutionVerdict::AbductivelyOpen {
                            boundary_symbol, ..
                        } => {
                            if boundary_symbol.starts_with("silent_catch:") {
                                continue;
                            }
                            if seen_bug.insert((
                                r.file_path.clone(),
                                r.function.clone(),
                                boundary_symbol.clone(),
                            )) {
                                let src =
                                    sources.get(&r.file_path).map(String::as_str).unwrap_or("");
                                let extra =
                                    lookup_extra(&r.file_path, &r.function, boundary_symbol);
                                if let Some(q) = oracle::make_query(
                                    label,
                                    r,
                                    src,
                                    func.start_line,
                                    func.end_line,
                                    extra,
                                ) {
                                    repo_open.push(q);
                                }
                            }
                        }
                    }
                }
            }
        }

        // Half 2: Cross-file S1/S2/S3
        let slop_cands = analyze_cross_file_slop(&cone);
        let s1_n = slop_cands
            .iter()
            .filter(|c| c.kind == SlopKind::PassThroughWrapper)
            .count();
        let s2_n = slop_cands
            .iter()
            .filter(|c| c.kind == SlopKind::ConstantPlumbedParam)
            .count();
        let s3_n = slop_cands
            .iter()
            .filter(|c| c.kind == SlopKind::SemanticClonePair)
            .count();

        println!(
            "  [{label}] {} files, {func_count} funcs in {}ms | UNSAT={unsat} SAT={repo_sat} A3={} OPEN={} | S1={s1_n} S2={s2_n} S3={s3_n}",
            cone.files_indexed,
            t0.elapsed().as_millis(),
            repo_a3.len(),
            repo_open.len()
        );

        // Select capped bug queries per repo (prefer A3 first, then OPEN)
        let mut taken_bugs = 0usize;
        for q in repo_a3 {
            if taken_bugs >= max_per_repo_bugs {
                break;
            }
            bug_queries.push(q);
            taken_bugs += 1;
        }
        for q in repo_open {
            if taken_bugs >= max_per_repo_bugs {
                break;
            }
            bug_queries.push(q);
            taken_bugs += 1;
        }

        // Select capped slop queries per repo (balanced across S1, S2, S3)
        let mut by_kind: [Vec<_>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        for c in slop_cands {
            let primary_code = sources
                .get(&c.primary_file)
                .map(|s| {
                    oracle::extract_function_excerpt(s, c.primary_line, c.primary_end_line, None)
                })
                .unwrap_or_default();
            let secondary_code = match (&c.secondary_file, c.secondary_line, c.secondary_end_line) {
                (Some(sf), Some(sl), Some(se)) => sources
                    .get(sf)
                    .map(|s| oracle::extract_function_excerpt(s, sl, se, None))
                    .unwrap_or_default(),
                _ => String::new(),
            };
            let idx = match c.kind {
                SlopKind::PassThroughWrapper => 0,
                SlopKind::ConstantPlumbedParam => 1,
                SlopKind::SemanticClonePair => 2,
                _ => 2,
            };
            by_kind[idx].push(oracle::SlopOracleQuery {
                repo: label.clone(),
                candidate: c,
                primary_code,
                secondary_code,
            });
        }
        let mut taken_slop = 0usize;
        let mut r = 0usize;
        while taken_slop < max_per_repo_slop {
            let mut added = false;
            for bucket in &by_kind {
                if taken_slop >= max_per_repo_slop {
                    break;
                }
                if let Some(q) = bucket.get(r) {
                    slop_queries.push(q.clone());
                    taken_slop += 1;
                    added = true;
                }
            }
            if !added {
                break;
            }
            r += 1;
        }
    }

    println!(
        "\n--- DETERMINISTIC SAT WITNESSES ({}) ---",
        sat_findings.len()
    );
    for (repo, sat) in &sat_findings {
        if let ResolutionVerdict::ProvenViolated { witness } = &sat.verdict {
            println!(
                "  [SAT {:?}] {repo} | {}:{} ({}) -> {witness}",
                sat.source, sat.file_path, sat.line, sat.function
            );
        }
    }

    println!(
        "\nRunning DeepSeek oracle: {} bug queries + {} slop queries...",
        bug_queries.len(),
        slop_queries.len()
    );
    let t_llm = std::time::Instant::now();
    let bug_outcomes = oracle::adjudicate_batch(&cfg, bug_queries, 4);
    let slop_outcomes = oracle::adjudicate_slop_batch(&cfg, slop_queries, 4);

    let mut total_in = 0usize;
    let mut total_out = 0usize;
    let mut bug_yes = Vec::new();
    let mut bug_no = 0usize;
    for o in bug_outcomes {
        total_in += o.prompt_tokens;
        total_out += o.completion_tokens;
        match &o.verdict {
            Ok(v) if v.fact_verified && v.can_violate => bug_yes.push(o),
            Ok(_) => bug_no += 1,
            Err(e) => println!("  [BUG-ERR] {} -> {e}", o.query.assumption.file_path),
        }
    }
    let mut slop_yes = Vec::new();
    let mut slop_no = 0usize;
    let mut slop_fact_rej = 0usize;
    for o in slop_outcomes {
        total_in += o.prompt_tokens;
        total_out += o.completion_tokens;
        match &o.verdict {
            Ok(v) if !v.fact_verified => slop_fact_rej += 1,
            Ok(v) if v.is_slop => slop_yes.push(o),
            Ok(_) => slop_no += 1,
            Err(e) => println!("  [SLOP-ERR] {} -> {e}", o.query.candidate.primary_file),
        }
    }

    let est_usd = (total_in as f64 * 0.28 + total_out as f64 * 0.42) / 1_000_000.0;
    println!(
        "\n=== AUDIT COMPLETE in {:.2}s | tokens: in={total_in} out={total_out} | est_cost=${est_usd:.4} ===",
        t_llm.elapsed().as_secs_f64()
    );
    println!(
        "Bugs: YES={}, NO={bug_no} | Slop: YES={}, INTENTIONAL={slop_no}, FACT_REJECTED={slop_fact_rej}",
        bug_yes.len(),
        slop_yes.len()
    );

    println!("\n--- CONFIRMED BUGS (ORACLE YES) ---");
    for o in &bug_yes {
        let v = o.verdict.as_ref().unwrap();
        println!(
            "[{} {:?}] {} | {}:{} ({}) | boundary=`{}`\n  Q: {}\n  Trigger: {}\n  Reason: {}",
            v.confidence.to_uppercase(),
            o.query.assumption.source,
            o.query.repo,
            o.query.assumption.file_path,
            o.query.assumption.line,
            o.query.assumption.function,
            o.query.boundary_symbol,
            o.query.minimal_premise,
            v.concrete_trigger,
            v.reason
        );
    }

    println!("\n--- CONFIRMED SLOP (ORACLE YES) ---");
    for o in &slop_yes {
        let v = o.verdict.as_ref().unwrap();
        let c = &o.query.candidate;
        println!(
            "[{} {:?}] {} | {}:{} ({}) | {}\n  Fix: {}\n  Reason: {}",
            v.confidence.to_uppercase(),
            c.kind,
            o.query.repo,
            c.primary_file,
            c.primary_line,
            c.primary_function,
            c.proof_fact,
            v.actionable_fix,
            v.reason
        );
    }
}

#[test]
fn blind_eval_contract_precision_regressions() {
    // 1. TS: `if (audienceClaim?.length && ...)` narrows `audienceClaim` non-null;
    //    `connection?.directory.fixtures` short-circuits within ChainExpression, while `(a?.b).c`
    //    and `obj?.fn(x.y)` still check `a?.b` and `x`; `process.exit(1)` and `: never` callees
    //    terminate `catch` so `try`-assigned vars are not uninitialized after `try/catch`.
    let ts_errors = r#"
export function redirectOnError(url: string): never {
    throw new Error(url);
}
"#;
    let ts_main = r#"
import { redirectOnError } from "./errors";

export function validateToken(resources?: string[], scopes?: string[]) {
    const audienceClaim = resources ? [...resources] : undefined;
    if (audienceClaim?.length && scopes?.includes("openid")) {
        if (!audienceClaim.includes("userinfo")) {
            audienceClaim.push("userinfo");
        }
    }
}

export function parseState(raw: string) {
    let parsed: { errorURL?: string };
    try {
        parsed = JSON.parse(raw);
    } catch {
        redirectOnError("/error");
    }
    return parsed.errorURL;
}

export function batchMain(raw: string) {
    let resolved: { source: string };
    try {
        resolved = JSON.parse(raw);
    } catch {
        process.exit(1);
    }
    return resolved.source;
}

export function chainShortCircuit(connection?: { directory: { fixtures: string[] } }) {
    return connection?.directory.fixtures.find((x) => x === "a");
}

export function brokenParenChain(connection?: { directory: { fixtures: string[] } }) {
    return (connection?.directory).fixtures;
}
"#;
    let ir_err = lower_source_file("errors.ts", ts_errors).unwrap();
    let ir_main = lower_source_file("main.ts", ts_main).unwrap();
    let mut files = std::collections::BTreeMap::new();
    let mut summaries = std::collections::HashMap::new();
    for ir in [&ir_err, &ir_main] {
        for f in &ir.functions {
            summaries.insert(
                (ir.file_path.clone(), f.qual_name.clone(), f.start_line),
                FunctionSummary::from_rvsdg(f),
            );
        }
        files.insert(ir.file_path.clone(), ir.clone());
    }
    let cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("."),
        files_indexed: files.len(),
        files,
        summaries,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    let resolved: Vec<super::aar::ResolvedAssumption> = cone
        .files
        .values()
        .flat_map(|ir| {
            ir.functions
                .iter()
                .flat_map(|f| resolve_function_assumptions(f, ir, Some(&cone)))
        })
        .collect();
    let sat_in = |fn_name: &str| {
        resolved.iter().any(|r| {
            r.function == fn_name && matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })
        })
    };
    let open_in = |fn_name: &str| {
        resolved.iter().any(|r| {
            r.function == fn_name && matches!(r.verdict, ResolutionVerdict::AbductivelyOpen { .. })
        })
    };
    assert!(
        !sat_in("validateToken"),
        "if (audienceClaim?.length) must narrow audienceClaim non-null: {resolved:?}"
    );
    assert!(
        !sat_in("parseState"),
        "catch ending in AlwaysThrows redirectOnError() must not leave parsed null: {resolved:?}"
    );
    assert!(
        !sat_in("batchMain"),
        "catch ending in process.exit(1) must not leave resolved null: {resolved:?}"
    );
    assert!(
        !sat_in("chainShortCircuit") && !open_in("chainShortCircuit"),
        "connection?.directory.fixtures short-circuits inside ChainExpression: {resolved:?}"
    );
    assert!(
        open_in("brokenParenChain") || sat_in("brokenParenChain"),
        "negative regression: (connection?.directory).fixtures breaks optional chain and must still flag"
    );

    // 2. Python: `@work async def` is NOT a raw coroutine for D2, while plain `async def` STILL is;
    //    `KeyInMap` lists >5 keys (no 5-key truncation dropping `"solid"`);
    //    `json.loads(json.dumps(x))` is excluded from A3-Try while `json.loads(raw)` STILL flags.
    let py_src = r#"
import json

_VERTICAL_LINE_CHARS = {
    "ascii": "|",
    "blank": " ",
    "dashed": "d",
    "double": "=",
    "heavy": "h",
    "hidden": " ",
    "none": " ",
    "solid": "|",
    "thick": "t",
}

def render_rule(line_style: str) -> str:
    return _VERTICAL_LINE_CHARS[line_style]

class Palette:
    @work(exclusive=True)
    async def gather_commands(self, q: str) -> None:
        return None

    async def raw_coro(self) -> None:
        return None

    def on_input(self, q: str) -> None:
        self.gather_commands(q)
        self.raw_coro()

def c1(s: str):
    try:
        return json.loads(s)
    except Exception:
        return {}

def c2(s: str):
    try:
        return json.loads(s)
    except Exception:
        return {}

def c3(s: str):
    try:
        return json.loads(s)
    except Exception:
        return {}

def c4(s: str):
    try:
        return json.loads(s)
    except Exception:
        return {}

def render_frontmatter(fields: dict):
    normalized = {str(k): v for k, v in fields.items()}
    copied = json.loads(json.dumps(normalized))
    if not copied:
        return ""
    return str(copied)

def unguarded_parse(raw: str):
    cleaned = raw.strip()
    if not cleaned:
        return {}
    parsed = json.loads(cleaned)
    if not isinstance(parsed, dict):
        return {}
    return parsed
"#;
    let py_ir = lower_source_file("app.py", py_src).unwrap();
    let mut py_files = std::collections::BTreeMap::new();
    let mut py_summaries = std::collections::HashMap::new();
    for f in &py_ir.functions {
        py_summaries.insert(
            (py_ir.file_path.clone(), f.qual_name.clone(), f.start_line),
            FunctionSummary::from_rvsdg(f),
        );
    }
    py_files.insert(py_ir.file_path.clone(), py_ir);
    let py_cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("."),
        files_indexed: 1,
        files: py_files,
        summaries: py_summaries,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    let py_resolved: Vec<super::aar::ResolvedAssumption> = py_cone
        .files
        .values()
        .flat_map(|ir| {
            ir.functions
                .iter()
                .flat_map(|f| resolve_function_assumptions(f, ir, Some(&py_cone)))
        })
        .collect();
    let d2 = super::aar::mine_unawaited_async_calls(&py_cone);
    let a3 = mine_may_belief_outliers(&py_cone);

    let rule_premise = py_resolved
        .iter()
        .find(|r| r.function == "render_rule")
        .and_then(|r| match &r.verdict {
            ResolutionVerdict::AbductivelyOpen {
                minimal_premise, ..
            } => Some(minimal_premise.as_str()),
            _ => None,
        })
        .expect("render_rule should emit KeyInMap OPEN premise");
    assert!(
        rule_premise.contains("solid") && rule_premise.contains("thick"),
        "KeyInMap premise must not truncate 9-key dict at 5 keys: {rule_premise}"
    );
    assert!(
        !d2.iter().any(|r| r.predicate.contains("gather_commands")),
        "@work decorated async def must not trigger D2: {d2:?}"
    );
    assert!(
        d2.iter().any(|r| r.predicate.contains("raw_coro")),
        "negative regression: plain undecorated async def must still trigger D2: {d2:?}"
    );
    assert!(
        !a3.iter().any(|r| r.function == "render_frontmatter"),
        "json.loads(json.dumps(fields)) round-trip must not trigger A3-Try: {a3:?}"
    );
    assert!(
        a3.iter().any(|r| r.function == "unguarded_parse"),
        "negative regression: unguarded json.loads(raw) must still trigger A3-Try: {a3:?}"
    );
}

#[test]
fn s8_and_s9_duplicated_knowledge_and_scattered_helpers() {
    use super::slop::{SlopKind, detect_s8_duplicated_knowledge, detect_s9_scattered_helpers};

    let build_cone = |files: &[(&str, &str)]| -> LocalConeIndex {
        let mut files_map = std::collections::BTreeMap::new();
        let mut summaries = std::collections::HashMap::new();
        for &(path, src) in files {
            let ir =
                lower_source_file(path, src).unwrap_or_else(|| panic!("failed to lower {path}"));
            for f in &ir.functions {
                summaries.insert(
                    (ir.file_path.clone(), f.qual_name.clone(), f.start_line),
                    FunctionSummary::from_rvsdg(f),
                );
            }
            files_map.insert(path.to_string(), ir);
        }
        LocalConeIndex {
            repo_root: std::path::PathBuf::from("."),
            files_indexed: files_map.len(),
            files: files_map,
            summaries,
            call_edges: Vec::new(),
            elapsed_ms: 0,
        }
    };

    // 1. TypeScript: duplicated value sets, regexes, schemas, and 3x scattered helper + precision exclusions
    let ts_cone = build_cone(&[
        (
            "apps/api/src/lib/format.ts",
            r#"
export const BUMP_LEVELS = ["MAJOR", "MINOR", "NO_BUMP", "PATCH"];
export const TOKEN_RE = /^[A-Za-z0-9_-]{16,96}$/;
export interface RouteOptions {
    dbClient: string;
    cacheStore: string;
    authPolicy: string;
    rateLimiter: string;
}
export function isRecord(value: unknown): boolean {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}
export function useIt() {
    return isRecord({});
}
"#,
        ),
        (
            "apps/api/src/routes/health.ts",
            r#"
const ALLOWED_BUMPS = ["MAJOR", "MINOR", "NO_BUMP", "PATCH"];
const RE = /^[A-Za-z0-9_-]{16,96}$/;
interface HealthRouteOptions {
    dbClient: string;
    cacheStore: string;
    authPolicy: string;
    rateLimiter: string;
}
function isRecord(value: unknown): boolean {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}
"#,
        ),
        (
            "apps/api/src/routes/billing.ts",
            r#"
function isRecord(value: unknown): boolean {
    if (value === null) {
        throw new Error("bad input");
    }
    return typeof value === "object" && !Array.isArray(value);
}
"#,
        ),
        // Negative: sibling API version mirrors (v1 vs v2) must NOT trigger S8
        (
            "apps/api/src/v1/mirror.ts",
            r#"
export interface ApiSnapshot {
    accountTier: string;
    billingCycle: string;
    invoiceCurrency: string;
    taxJurisdiction: string;
}
"#,
        ),
        (
            "apps/api/src/v2/mirror.ts",
            r#"
export interface ApiSnapshot {
    accountTier: string;
    billingCycle: string;
    invoiceCurrency: string;
    taxJurisdiction: string;
}
"#,
        ),
        // Negative: cross-SDK mirrors must NOT trigger S8
        (
            "apps/js-sdk/src/types.ts",
            r#"
export interface SdkClip {
    clipOriginX: number;
    clipOriginY: number;
    clipBoxWidth: number;
    clipBoxHeight: number;
}
"#,
        ),
        (
            "apps/api/src/sdk_types.ts",
            r#"
export interface SdkClip {
    clipOriginX: number;
    clipOriginY: number;
    clipBoxWidth: number;
    clipBoxHeight: number;
}
"#,
        ),
    ]);

    let s8 = detect_s8_duplicated_knowledge(&ts_cone);
    let s9 = detect_s9_scattered_helpers(&ts_cone);

    assert!(
        s8.iter()
            .any(|c| c.kind == SlopKind::DuplicatedKnowledge && c.proof_fact.contains("MAJOR")),
        "S8 must detect duplicated TS value set: {s8:?}"
    );
    assert!(
        s8.iter()
            .any(|c| c.proof_fact.contains("[A-Za-z0-9_-]{16,96}")),
        "S8 must detect duplicated TS regex literal: {s8:?}"
    );
    assert!(
        s8.iter()
            .any(|c| c.proof_fact.contains("HealthRouteOptions")
                && c.proof_fact.contains("RouteOptions")),
        "S8 must detect duplicated TS interface schema: {s8:?}"
    );
    assert!(
        !s8.iter().any(|c| c.proof_fact.contains("ApiSnapshot")),
        "S8 must suppress sibling v1/v2 API version mirrors: {s8:?}"
    );
    assert!(
        !s8.iter().any(|c| c.proof_fact.contains("SdkClip")),
        "S8 must suppress cross-SDK package mirrors: {s8:?}"
    );

    let is_rec = s9
        .iter()
        .find(|c| c.kind == SlopKind::ScatteredHelper && c.proof_fact.contains("isRecord"))
        .expect("S9 must detect 3x scattered TS helper `isRecord`");
    assert_eq!(
        is_rec.secondary_file.as_deref(),
        Some("apps/api/src/lib/format.ts"),
        "S9 must pick shared `lib/` copy as canonical candidate"
    );
    assert!(
        is_rec.proof_fact.contains("error-handling drift"),
        "S9 must surface behavioral error-handling drift across copies: {}",
        is_rec.proof_fact
    );
    assert_eq!(
        is_rec.related_files.len(),
        3,
        "S9 must record all cluster files for --diff growth scoping"
    );

    // 2. Python: body-similarity gate rejects unrelated same-name helpers (`sync_state`) while
    // catching genuine 3x scattered helper (`run_git`) with throwing vs non-throwing drift + Rust S8/S9.
    let py_cone = build_cone(&[
        (
            "src/utils/git.py",
            r#"
import subprocess
import re

DIFF_HDR = re.compile(r"^diff --git a/(.+?) b/(.+)$")

def run_git(args):
    res = subprocess.run(["git"] + args, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(res.stderr)
    return res.stdout.strip()

def sync_state(items):
    out = []
    for x in items:
        out.append(x.strip())
    return out
"#,
        ),
        (
            "src/a.py",
            r#"
import subprocess
import re

HEADER_RE = re.compile(r"^diff --git a/(.+?) b/(.+)$")

def _run_git(args):
    res = subprocess.run(["git"] + args, capture_output=True, text=True)
    if res.returncode != 0:
        return ""
    return res.stdout.strip()

def sync_state(cfg):
    cfg.connect()
    cfg.flush_wal()
    return cfg.checkpoint()
"#,
        ),
        (
            "src/b.py",
            r#"
import subprocess

def run_git(args):
    res = subprocess.run(["git"] + args, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(res.stderr)
    return res.stdout.strip()

def sync_state(a, b, c):
    total = (a + b) * c
    return total // 2
"#,
        ),
    ]);

    let py_s8 = detect_s8_duplicated_knowledge(&py_cone);
    let py_s9 = detect_s9_scattered_helpers(&py_cone);
    assert!(
        py_s8.iter().any(|c| c.proof_fact.contains("diff --git")),
        "S8 must detect duplicated Python regex: {py_s8:?}"
    );
    let git_hit = py_s9
        .iter()
        .find(|c| c.proof_fact.contains("run_git"))
        .expect("S9 must detect 3x scattered Python `run_git` / `_run_git`");
    assert!(
        git_hit.proof_fact.contains("error-handling drift"),
        "S9 must flag throwing vs non-throwing drift in `run_git`: {}",
        git_hit.proof_fact
    );
    assert_eq!(
        git_hit.secondary_file.as_deref(),
        Some("src/utils/git.py"),
        "S9 must pick `src/utils/git.py` as canonical copy"
    );
    assert!(
        !py_s9.iter().any(|c| c.proof_fact.contains("sync_state")),
        "S9 body-similarity gate must reject 3 unrelated functions sharing name `sync_state`: {py_s9:?}"
    );

    // 3. Rust: duplicated struct schema & duplicated string-slice value set
    let rs_cone = build_cone(&[
        (
            "src/core/config.rs",
            r#"
pub struct BillingAccount {
    pub tenant_slug: String,
    pub plan_tier: String,
    pub seat_quota: usize,
    pub renewal_epoch: u64,
}
pub const TIERS: [&str; 4] = ["enterprise", "founder", "hobby", "team"];
"#,
        ),
        (
            "src/api/dto.rs",
            r#"
pub struct BillingAccountDto {
    pub tenant_slug: String,
    pub plan_tier: String,
    pub seat_quota: usize,
    pub renewal_epoch: u64,
}
const ALLOWED_TIERS: [&str; 4] = ["enterprise", "founder", "hobby", "team"];
"#,
        ),
    ]);
    let rs_s8 = detect_s8_duplicated_knowledge(&rs_cone);
    assert!(
        rs_s8.iter().any(|c| c.proof_fact.contains("BillingAccount")
            && c.proof_fact.contains("BillingAccountDto")),
        "S8 must detect duplicated Rust struct schema: {rs_s8:?}"
    );
    assert!(
        rs_s8.iter().any(|c| c.proof_fact.contains("enterprise")),
        "S8 must detect duplicated Rust string value set: {rs_s8:?}"
    );

    // 4. S4 deprecation suppression: deprecated compatibility shims must not be flagged as dead,
    // while genuinely dead internal helpers still trigger S4.
    let s4_src = r#"
def _legacy_quote(etag: str, weak: bool = False) -> str:
    """Quote an ETag value.

    .. deprecated:: 3.2
        Will be removed in 4.0. Use ETag.to_header instead.
    """
    prefix = "W/" if weak else ""
    cleaned = etag.strip('"')
    return f'{prefix}"{cleaned}"'

def _forgotten_helper(value: str, target: str, pos: int) -> int:
    """Dead leftover helper with zero callers."""
    cleaned = value.strip()
    if not cleaned:
        return 0
    try:
        idx = cleaned.index(target, pos)
        return idx
    except ValueError:
        return len(cleaned)
"#;
    let mut s4_cone = build_cone(&[("src/http.py", s4_src)]);
    s4_cone.repo_root = std::path::PathBuf::from("__nonexistent_s4_test_root__");
    let mut s4_sources = std::collections::HashMap::new();
    s4_sources.insert("src/http.py".to_string(), s4_src.to_string());
    let s4_hits = super::slop::detect_s4_dead_internal_helpers(&s4_cone, &s4_sources);
    assert!(
        !s4_hits
            .iter()
            .any(|c| c.primary_function == "_legacy_quote"),
        "S4 must ignore explicitly deprecated compatibility shims: {s4_hits:?}"
    );
    assert!(
        s4_hits
            .iter()
            .any(|c| c.primary_function == "_forgotten_helper"),
        "S4 must still flag genuinely dead internal helpers: {s4_hits:?}"
    );

    // 5. S9 divergent-copy connected-component grouping + same-package canonical pairing:
    let div_cone = build_cone(&[
        (
            "apps/api/src/lib/format-utils.ts",
            r#"
export function hasFormatOfType(formats: any[] | undefined, type: string) {
    if (!formats) {
        return undefined;
    }
    return formats.find((f) => f.type === type);
}
"#,
        ),
        (
            "apps/api/src/service/request.ts",
            r#"
export function hasFormatOfType(formats: readonly any[] | undefined, type: string) {
    if (!formats) return undefined;
    return formats.find((format) => format.type === type);
}
"#,
        ),
        (
            "apps/api/src/services/monitoring/store.ts",
            r#"
function hasFormatOfType(formats: unknown, type: string): boolean {
    return (
        Array.isArray(formats) &&
        formats.some((format) => formatType(format) === type)
    );
}
"#,
        ),
        (
            "apps/api/src/services/monitoring/diff.ts",
            r#"
function isPlainObject(value: unknown): boolean {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}
"#,
        ),
        (
            "apps/api/src/services/logging/redact.ts",
            r#"
function isPlainObject(value: unknown): boolean {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}
"#,
        ),
        (
            "apps/api/src/service/hooks.ts",
            r#"
function isPlainObject(value: unknown): boolean {
    if (typeof value !== "object" || value === null || Array.isArray(value)) {
        return false;
    }
    const proto = Object.getPrototypeOf(value);
    return proto === Object.prototype || proto === null;
}
"#,
        ),
    ]);
    let div_s9 = detect_s9_scattered_helpers(&div_cone);
    assert!(
        div_s9
            .iter()
            .any(|c| c.proof_fact.contains("hasFormatOfType") && c.related_files.len() == 3),
        "S9 must keep divergent 3rd copy of `hasFormatOfType` in the cluster: {div_s9:?}"
    );
    assert!(
        div_s9
            .iter()
            .any(|c| c.proof_fact.contains("isPlainObject") && c.related_files.len() == 3),
        "S9 must keep 7-line prototype-checking `isPlainObject` grouped with 3-line copies: {div_s9:?}"
    );
}

#[test]
fn s8_dedup_rolls_up_same_file_set_and_suppresses_s3_subsumed_hits() {
    use super::pipeline::{rollup_s8_by_file_set, suppress_s8_subsumed_by_s3};
    use super::report::{Finding, FindingCategory, FindingTier, VerificationMode};
    use super::slop::{SlopKind, StructuralSlopCandidate};
    use std::collections::HashMap;

    let make_s8 = |pf: &str, pl: usize, sf: &str, sl: usize, name: &str, files: Vec<&str>| {
        StructuralSlopCandidate {
            kind: SlopKind::DuplicatedKnowledge,
            primary_file: pf.to_string(),
            primary_function: name.to_string(),
            primary_line: pl,
            primary_end_line: pl,
            secondary_file: Some(sf.to_string()),
            secondary_function: Some(name.to_string()),
            secondary_line: Some(sl),
            secondary_end_line: Some(sl),
            related_files: files.into_iter().map(str::to_string).collect(),
            cluster_key: Some(format!("s8:regex:ts:{name}")),
            proof_fact: format!("Duplicated regex (2 files): `/{name}/`"),
            binary_question: format!("Is `{name}` duplicated?"),
            score: 0.84,
        }
    };

    // 1. Three S8 regex hits on the exact same 2-file pair must roll up into 1 finding.
    let cands = vec![
        make_s8(
            "worker/privacy.ts",
            10,
            "ui/sanitize.ts",
            12,
            "regex:URL_PATTERN",
            vec!["ui/sanitize.ts", "worker/privacy.ts"],
        ),
        make_s8(
            "worker/privacy.ts",
            11,
            "ui/sanitize.ts",
            13,
            "regex:PHONE_PATTERN",
            vec!["ui/sanitize.ts", "worker/privacy.ts"],
        ),
        make_s8(
            "worker/privacy.ts",
            28,
            "ui/sanitize.ts",
            42,
            "regex:sanitized",
            vec!["ui/sanitize.ts", "worker/privacy.ts"],
        ),
        // Separate 2-file S8 hit strictly inside an S3 clone pair (opposite file order from S3).
        make_s8(
            "src/base.py",
            108,
            "src/sig.py",
            51,
            "regex:collect_sig",
            vec!["src/base.py", "src/sig.py"],
        ),
        // 3-file S8 hit that shares 2 files with an S3 clone MUST NOT be suppressed.
        make_s8(
            "src/base.py",
            110,
            "src/sig.py",
            53,
            "value_set:LABELS",
            vec!["src/base.py", "src/sig.py", "src/cli.py"],
        ),
    ];

    let (rolled, two_file_sites) = rollup_s8_by_file_set(cands);
    assert_eq!(
        rolled.len(),
        3,
        "expected 3 S8 groups (1 rolled-up pair + 1 clone-internal pair + 1 3-file group): {rolled:?}"
    );
    let privacy = rolled
        .iter()
        .find(|c| c.primary_file == "worker/privacy.ts")
        .expect("rolled-up privacy finding");
    assert!(
        privacy
            .proof_fact
            .contains("+2 more duplicated knowledge item(s) across the same 2 files"),
        "expected rollup summary in proof_fact: {}",
        privacy.proof_fact
    );

    // 2. Simulate emitted findings including an S3 clone covering src/sig.py:38-80 <-> src/base.py:99-140.
    let mut findings: Vec<Finding> = rolled
        .into_iter()
        .enumerate()
        .map(|(i, c)| Finding {
            id: format!("SNF-{:03}", i + 1),
            tier: FindingTier::High,
            category: FindingCategory::Slop,
            kind: "s8-duplicated-knowledge".to_string(),
            verification: VerificationMode::OracleVerified,
            confidence: "high".to_string(),
            file: c.primary_file,
            line: c.primary_line,
            end_line: c.primary_end_line,
            function: c.primary_function,
            secondary_file: c.secondary_file,
            secondary_line: c.secondary_line,
            secondary_function: c.secondary_function,
            proof_fact: c.proof_fact,
            detail: String::new(),
            actionable_fix: String::new(),
        })
        .collect();
    findings.push(Finding {
        id: "SNF-099".to_string(),
        tier: FindingTier::High,
        category: FindingCategory::Slop,
        kind: "s3-semantic-clone".to_string(),
        verification: VerificationMode::OracleVerified,
        confidence: "high".to_string(),
        file: "src/sig.py".to_string(),
        line: 38,
        end_line: 80,
        function: "collect_sig_block".to_string(),
        secondary_file: Some("src/base.py".to_string()),
        secondary_line: Some(99),
        secondary_function: Some("collect_sig_source".to_string()),
        proof_fact: "Clone".to_string(),
        detail: String::new(),
        actionable_fix: String::new(),
    });

    let mut func_spans = HashMap::new();
    func_spans.insert(
        ("src/base.py".to_string(), "collect_sig_source".to_string()),
        vec![(99, 140)],
    );
    suppress_s8_subsumed_by_s3(&mut findings, &two_file_sites, &func_spans);

    assert!(
        !findings.iter().any(|f| f.function == "regex:collect_sig"),
        "2-file S8 strictly inside emitted S3 clone pair must be suppressed: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f.function == "value_set:LABELS"),
        "3-file S8 must NOT be suppressed by a 2-file S3 clone: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f.file == "worker/privacy.ts"),
        "unrelated rolled-up S8 finding must be retained: {findings:?}"
    );
}

#[test]
fn fifty_repo_audit_regressions_utf8_regex_s4_raw_ident_and_s2_callback_calls() {
    use super::lower_source_file;
    use super::slop::{
        SlopKind, analyze_cross_file_slop_with_sources, detect_s4_dead_internal_helpers,
        detect_s8_duplicated_knowledge,
    };
    use super::summaries::{FunctionSummary, LocalConeIndex};
    use std::collections::{BTreeMap, HashMap};

    let build_cone = |items: &[(&str, &str)]| -> (LocalConeIndex, HashMap<String, String>) {
        let mut files = BTreeMap::new();
        let mut sums = HashMap::new();
        let mut sources = HashMap::new();
        for &(path, src) in items {
            let ir = lower_source_file(path, src).expect("lower fixture");
            for f in &ir.functions {
                sums.insert(
                    (ir.file_path.clone(), f.qual_name.clone(), f.start_line),
                    FunctionSummary::from_rvsdg(f),
                );
            }
            files.insert(path.to_string(), ir);
            sources.insert(path.to_string(), src.to_string());
        }
        (
            LocalConeIndex {
                repo_root: std::path::PathBuf::from("__nonexistent_test_root__"),
                files_indexed: files.len(),
                files,
                summaries: sums,
                call_edges: Vec::new(),
                elapsed_ms: 0,
            },
            sources,
        )
    };

    // 1. Multi-byte UTF-8 regex > 64 bytes (<= 140 bytes) must never panic when truncating preview in S8 (date-fns).
    let utf8_src = r#"
export const LOCALE_MATCH = /^(январь|февраль|март|апрель|май|июнь|июль|август)/i;
"#;
    let (utf8_cone, _) = build_cone(&[
        ("src/locale/ru/a.ts", utf8_src),
        ("src/locale/ru/b.ts", utf8_src),
    ]);
    let utf8_s8 = detect_s8_duplicated_knowledge(&utf8_cone);
    assert!(
        utf8_s8
            .iter()
            .any(|c| c.kind == SlopKind::DuplicatedKnowledge),
        "expected S8 duplicated regex with non-ASCII UTF-8 bytes without panicking: {utf8_s8:?}"
    );

    // 2. S4 must recognize Rust raw identifier call sites (`r#move(lua)?`) and NOT flag as dead,
    //    while still flagging a genuinely dead `r#match` helper even if `match` keyword appears.
    let rust_raw_src = r#"
pub fn compose(lua: &Lua, name: &[u8]) -> Result<()> {
    match name {
        b"move" => r#move(lua)?,
        _ => {}
    }
    Ok(())
}

fn r#move(lua: &Lua) -> Result<()> {
    let a = lua.create_function(1);
    let b = a + 1;
    let c = b + 2;
    let d = c + 3;
    let e = d + 4;
    let f = e + 5;
    let g = f + 6;
    Ok(g)
}

fn r#match(lua: &Lua) -> Result<()> {
    let a = lua.create_function(1);
    let b = a + 1;
    let c = b + 2;
    let d = c + 3;
    let e = d + 4;
    let f = e + 5;
    let g = f + 6;
    Ok(g)
}
"#;
    let (rs_cone, rs_sources) = build_cone(&[("src/fs.rs", rust_raw_src)]);
    let s4_hits = detect_s4_dead_internal_helpers(&rs_cone, &rs_sources);
    assert!(
        !s4_hits.iter().any(|c| c.primary_function == "r#move"),
        "S4 must not flag actively called Rust raw identifier `r#move`: {s4_hits:?}"
    );
    assert!(
        s4_hits.iter().any(|c| c.primary_function == "r#match"),
        "S4 must still flag genuinely unreferenced Rust raw identifier `r#match`: {s4_hits:?}"
    );

    // 3. S2 must NOT claim a param is always false when a 4th call passes `true` inside a
    //    block-body arrow callback (`setTimeout(() => { this.refreshSub(true); })`).
    let ts_cb_src = r#"
class Client {
    attempts = 0;

    private refreshSub(fromReconnect = false) {
        if (!fromReconnect) {
            this.attempts = 0;
        }
        return this.attempts + 1;
    }

    connectA() {
        return this.refreshSub(false);
    }

    connectB() {
        return this.refreshSub(false);
    }

    connectC() {
        return this.refreshSub(false);
    }

    scheduleReconnect() {
        setTimeout(() => {
            void this.refreshSub(true);
        }, 100);
    }
}
"#;
    let (cb_cone, cb_sources) = build_cone(&[("src/client.ts", ts_cb_src)]);
    let s2_hits: Vec<_> = analyze_cross_file_slop_with_sources(&cb_cone, Some(&cb_sources))
        .into_iter()
        .filter(|c| {
            c.kind == SlopKind::ConstantPlumbedParam && c.primary_function.contains("refreshSub")
        })
        .collect();
    assert!(
        s2_hits.is_empty(),
        "S2 must not fire when an unlowered callback passes a different argument: {s2_hits:?}"
    );
}

fn build_v06_test_cone(
    items: &[(&str, &str)],
) -> (
    super::summaries::LocalConeIndex,
    std::collections::HashMap<String, String>,
) {
    use super::lower_source_file;
    use super::summaries::{FunctionSummary, LocalConeIndex};
    use std::collections::{BTreeMap, HashMap};

    let mut files = BTreeMap::new();
    let mut sums = HashMap::new();
    let mut sources = HashMap::new();
    for &(path, src) in items {
        let ir = lower_source_file(path, src).expect("lower fixture");
        for f in &ir.functions {
            sums.insert(
                (ir.file_path.clone(), f.qual_name.clone(), f.start_line),
                FunctionSummary::from_rvsdg(f),
            );
        }
        files.insert(path.to_string(), ir);
        sources.insert(path.to_string(), src.to_string());
    }
    (
        LocalConeIndex {
            repo_root: std::path::PathBuf::from("__nonexistent_test_root__"),
            files_indexed: files.len(),
            files,
            summaries: sums,
            call_edges: Vec::new(),
            elapsed_ms: 0,
        },
        sources,
    )
}

#[test]
fn s9_drift_catches_two_copy_diverged_helper_and_skips_identical_copies() {
    // 1. Real-world pattern: two copies of `parseMarkdownFrontmatter` in the same folder where
    //    one wraps `YAML.parse` in `try/catch` and the other omits it (missed by classic S9 >= 3).
    let unguarded = r#"
export function parseMarkdownFrontmatter(content: string) {
    const normalized = stripUtf8Bom(content);
    const match = normalized.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/);
    if (!match) {
        return { data: {}, body: normalized, hadFrontmatter: false };
    }
    const [, yamlContent, body] = match;
    const parsed = YAML.parse(yamlContent);
    const data = parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
    return { data, body, hadFrontmatter: true };
}
"#;
    let guarded = r#"
export function parseMarkdownFrontmatter(content: string) {
    const normalized = stripUtf8Bom(content);
    const match = normalized.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/);
    if (!match) {
        return { data: {}, body: normalized, hadFrontmatter: false };
    }
    const [, yamlContent, body] = match;
    try {
        const parsed = YAML.parse(yamlContent);
        const data = parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
        return { data, body, hadFrontmatter: true };
    } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        return { data: {}, body: normalized, hadFrontmatter: true, parseError: message };
    }
}
"#;
    // 2. Identical 2-copy helper should NOT fire S9-Drift (no behavioral drift).
    let ident = r#"
export function formatTelemetryTag(prefix: string, name: string) {
    const clean = name.trim().toLowerCase();
    if (!clean) {
        return prefix;
    }
    return `${prefix}:${clean}`;
}
"#;
    let (cone, sources) = build_v06_test_cone(&[
        ("src/config/toggle.ts", unguarded),
        ("src/config/loader.ts", guarded),
        ("src/a/tag.ts", ident),
        ("src/b/tag.ts", ident),
    ]);
    let hits = super::slop::detect_s9_scattered_helpers_with_sources(&cone, Some(&sources));
    let fm_hit = hits
        .iter()
        .find(|c| c.proof_fact.contains("parseMarkdownFrontmatter"));
    assert!(
        fm_hit.is_some(),
        "S9-Drift must catch 2-copy diverged `parseMarkdownFrontmatter`: {hits:?}"
    );
    let fm_hit = fm_hit.unwrap();
    assert!(
        fm_hit.proof_fact.contains("Diverged 2-copy helper")
            && fm_hit.proof_fact.contains("try/catch"),
        "S9-Drift proof_fact should report try/catch drift: {}",
        fm_hit.proof_fact
    );
    assert_eq!(
        fm_hit.primary_file, "src/config/toggle.ts",
        "unguarded copy should be primary"
    );
    assert!(
        !hits
            .iter()
            .any(|c| c.proof_fact.contains("formatTelemetryTag")),
        "identical 2-copy helper without drift must not fire S9-Drift: {hits:?}"
    );
}

#[test]
fn s11_catches_same_package_repeated_inline_block_and_respects_exclusions() {
    use super::slop::SlopKind;
    let block = r#"
export async function fetchModelData(endpoint: string, apiKey: string) {
    return await postJsonToApi({
        url: endpoint,
        headers: combineHeaders({ Authorization: `Bearer ${apiKey}` }),
        failedResponseHandler: createJsonErrorResponseHandler({
            errorSchema: gatewayErrorResponseSchema,
            errorToMessage: data => data.error.message,
            isRetryable: response => response.status >= 500,
        }),
        successfulResponseHandler: createJsonResponseHandler(resultSchema),
    });
}
"#;
    let (cone, sources) = build_v06_test_cone(&[
        ("packages/gateway/src/batch.ts", block),
        ("packages/gateway/src/embed.ts", block),
        ("packages/gateway/src/image.ts", block),
        // Excluded paths must NOT trigger S11
        ("cookbook/demo1.ts", block),
        ("cookbook/demo2.ts", block),
        ("cookbook/demo3.ts", block),
        ("packages/a/only_one.ts", block),
        ("packages/b/only_one.ts", block),
    ]);
    let hits = super::slop::detect_s11_repeated_inline_blocks(&cone, &sources);
    assert_eq!(
        hits.len(),
        1,
        "Expected exactly 1 deduplicated S11 hit in packages/gateway (not cookbook or cross-package): {hits:?}"
    );
    assert_eq!(hits[0].kind, SlopKind::RepeatedInlineBlock);
    assert_eq!(hits[0].related_files.len(), 3);
    assert!(hits[0].proof_fact.contains("packages/gateway"));
}

#[test]
fn s3_idf_bucketing_finds_clones_sharing_rare_callees_despite_common_alphabetical_builtins() {
    use super::slop::{SlopKind, analyze_cross_file_slop_with_sources};
    // 50 noise functions call `alphaCommon`, `betaCommon`, `deltaCommon`, `gammaCommon`
    // (which sort alphabetically BEFORE `zRareDomainSync` and `zRareDomainVerify` and exceed
    // the 45-entry bucket cap). IDF bucketing must pick the rare `zRare*` callees!
    let mut files_owned: Vec<(String, String)> = Vec::new();
    for i in 0..48 {
        let src = format!(
            r#"
export function noise_{i}(x: any) {{
    const a = alphaCommon(x);
    const b = betaCommon(a);
    const c = deltaCommon(b);
    const d = gammaCommon(c);
    if (d) {{
        return d + {i};
    }}
    return a;
}}
"#
        );
        files_owned.push((format!("src/noise/n_{i}.ts"), src));
    }
    let twin_a = r#"
export function syncSessionStateA(input: any, flags: any) {
    const a = alphaCommon(input);
    const b = betaCommon(a);
    const c = deltaCommon(b);
    const d = gammaCommon(c);
    const verified = zRareDomainVerify(d, flags);
    if (!verified || verified.expired) {
        return null;
    }
    const normalized = zRareDomainNormalize(verified.payload, verified.version);
    const synced = zRareDomainSync(normalized, flags.force);
    if (synced.count > 0 && synced.dirty) {
        const snapshot = zRareDomainSnapshot(synced.items, synced.count);
        return zRareDomainCommit(synced, snapshot);
    }
    if (synced.retryable) {
        return zRareDomainRetry(synced, flags.retries + 1);
    }
    return synced;
}
"#;
    let twin_b = r#"
export function syncSessionStateB(input: any, flags: any) {
    const a = alphaCommon(input);
    const b = betaCommon(a);
    const c = deltaCommon(b);
    const d = gammaCommon(c);
    const verified = zRareDomainVerify(d, flags);
    if (!verified || verified.expired) {
        return null;
    }
    const normalized = zRareDomainNormalize(verified.payload, verified.version);
    const synced = zRareDomainSync(normalized, flags.force);
    if (synced.count > 0 && synced.dirty) {
        const snapshot = zRareDomainSnapshot(synced.items, synced.count);
        return zRareDomainCommit(synced, snapshot);
    }
    if (synced.retryable) {
        return zRareDomainRetry(synced, flags.retries + 1);
    }
    return synced;
}
"#;
    files_owned.push(("src/sync/a.ts".to_string(), twin_a.to_string()));
    files_owned.push(("src/sync/b.ts".to_string(), twin_b.to_string()));
    let refs: Vec<(&str, &str)> = files_owned
        .iter()
        .map(|(p, s)| (p.as_str(), s.as_str()))
        .collect();
    let (cone, sources) = build_v06_test_cone(&refs);
    let s3_hits: Vec<_> = analyze_cross_file_slop_with_sources(&cone, Some(&sources))
        .into_iter()
        .filter(|c| c.kind == SlopKind::SemanticClonePair)
        .collect();
    assert!(
        s3_hits.iter().any(|c| {
            (c.primary_function == "syncSessionStateA"
                && c.secondary_function.as_deref() == Some("syncSessionStateB"))
                || (c.primary_function == "syncSessionStateB"
                    && c.secondary_function.as_deref() == Some("syncSessionStateA"))
        }),
        "IDF clone bucketing must pair twins sharing rare zRare* callees even when 4 alphabetical builtins overflow: {s3_hits:?}"
    );
}

#[test]
fn v06_precision_fixes_skip_comment_only_drift_null_stubs_async_suffix_and_jsx_blocks() {
    use super::slop::{
        SlopKind, analyze_cross_file_slop_with_sources, detect_s9_scattered_helpers_with_sources,
        detect_s11_repeated_inline_blocks,
    };

    // 1. S9-Drift must NOT fire on comment-only / `export`-only diffs (e.g. `getAffectedRowCount`).
    let logic_a = r#"
function getAffectedRowCount(result: any): number {
    if (typeof result?.count === "number") {
        return result.count;
    }
    if (Array.isArray(result)) {
        return result.length;
    }
    return 0;
}
"#;
    let logic_b = r#"
export function getAffectedRowCount(result: any): number {
    // Check count before Array.isArray because pg drivers attach count on row arrays.
    // Keep this ordering intact.
    if (typeof result?.count === "number") {
        return result.count;
    }
    if (Array.isArray(result)) {
        return result.length;
    }
    return 0;
}
"#;

    // 2. S9-Drift must NOT fire when one copy is an intentional zero-call null stub (`detectSystemInfo`).
    let stub = r#"
export function detectSystemInfo() {
    return {
        os: null,
        arch: null,
        nodeVersion: null,
        isCI: false,
    };
}
"#;
    let real_probe = r#"
export function detectSystemInfo() {
    try {
        return {
            os: process.platform,
            arch: process.arch,
            nodeVersion: process.version,
            isCI: Boolean(process.env.CI),
        };
    } catch {
        return { os: null, arch: null, nodeVersion: null, isCI: false };
    }
}
"#;

    // 3. S3 must skip Python `_async` suffix mirrors (`Memory._compute_entity_boosts` vs
    //    `AsyncMemory._compute_entity_boosts_async`).
    let py_sync_async = r#"
class Memory:
    def _compute_entity_boosts(self, items, filters, threshold):
        seen = dedupe_items(items)
        extracted = extract_filter_keys(filters)
        if len(seen) == 0:
            return {}
        vectors = embed_batch(seen, extracted)
        if len(vectors) != len(seen):
            return {}
        boosts = {}
        for item, vec in zip(seen, vectors):
            score = compute_cosine(vec, threshold)
            if score >= threshold:
                boosts[item] = apply_boost_weight(score, item)
        return boosts

class AsyncMemory:
    async def _compute_entity_boosts_async(self, items, filters, threshold):
        seen = dedupe_items(items)
        extracted = extract_filter_keys(filters)
        if len(seen) == 0:
            return {}
        vectors = await embed_batch(seen, extracted)
        if len(vectors) != len(seen):
            return {}
        boosts = {}
        for item, vec in zip(seen, vectors):
            score = compute_cosine(vec, threshold)
            if score >= threshold:
                boosts[item] = apply_boost_weight(score, item)
        return boosts
"#;

    // 4. S11 must skip repeated JSX markup blocks (`<div ...>` / `</...>`).
    let jsx_markup = r#"
export function PanelA(props: any) {
    return (
        <div className="h-auto max-w-full overflow-x-hidden p-3 flex flex-col gap-2">
            <span className="text-xs font-medium text-text-secondary" aria-hidden="true">
                {localize('com_ui_default_label')}
            </span>
            <ChevronDown className="h-4 w-4 transition-transform duration-200" />
        </div>
    );
}
"#;

    let (cone, sources) = build_v06_test_cone(&[
        ("packages/drizzle/src/a.ts", logic_a),
        ("packages/drizzle/src/b.ts", logic_b),
        ("packages/telemetry/src/stub.ts", stub),
        ("packages/telemetry/src/node.ts", real_probe),
        ("demo/nextjs/src/a.ts", logic_a),
        ("mem0/memory/main.py", py_sync_async),
        ("client/src/components/A.tsx", jsx_markup),
        ("client/src/components/B.tsx", jsx_markup),
        ("client/src/components/C.tsx", jsx_markup),
    ]);

    let s9 = detect_s9_scattered_helpers_with_sources(&cone, Some(&sources));
    assert!(
        !s9.iter()
            .any(|c| c.proof_fact.contains("getAffectedRowCount")),
        "comment-only/export-only copies must not trigger S9-Drift: {s9:?}"
    );
    assert!(
        !s9.iter().any(|c| c.proof_fact.contains("detectSystemInfo")),
        "intentional zero-call null stub must not trigger S9-Drift: {s9:?}"
    );

    let s3: Vec<_> = analyze_cross_file_slop_with_sources(&cone, Some(&sources))
        .into_iter()
        .filter(|c| c.kind == SlopKind::SemanticClonePair)
        .collect();
    assert!(
        !s3.iter()
            .any(|c| c.primary_function.contains("_compute_entity_boosts")),
        "sync/async `_async` suffix mirrors must not trigger S3: {s3:?}"
    );

    let s11 = detect_s11_repeated_inline_blocks(&cone, &sources);
    assert!(
        s11.is_empty(),
        "JSX layout markup must not trigger S11: {s11:?}"
    );

    // 5. S11 must truncate Rust files at `#[cfg(test)]` so duplicated test fixtures never fire.
    let rust_with_cfg_test = r#"
pub fn dot_product(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b.iter()).map(|(x, y)| x * y).sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_vector_scores() {
        let v1 = vec![
            compute_sample(1.1, 2.2, 3.3, 4.4, 5.5),
            compute_sample(2.1, 3.2, 4.3, 5.4, 6.5),
            compute_sample(3.1, 4.2, 5.3, 6.4, 7.5),
            compute_sample(4.1, 5.2, 6.3, 7.4, 8.5),
            compute_sample(5.1, 6.2, 7.3, 8.4, 9.5),
            compute_sample(6.1, 7.2, 8.3, 9.4, 10.5),
            compute_sample(7.1, 8.2, 9.3, 10.4, 11.5),
        ];
        assert!(!v1.is_empty());
    }
}
"#;
    // 6. S9-Drift must skip intentional sync vs async twins when no guard markers differ.
    let sync_move = r#"
pub fn move_file(from: &Path, to: &Path) -> Result<()> {
    if rename(from, to).is_ok() {
        return Ok(());
    }
    copy_file(from, to)?;
    remove_file(from)?;
    Ok(())
}
"#;
    let async_move = r#"
pub async fn move_file(from: &Path, to: &Path) -> Result<()> {
    if tokio_rename(from, to).await.is_ok() {
        return Ok(());
    }
    tokio_copy(from, to).await?;
    tokio_remove(from).await?;
    Ok(())
}
"#;
    let (rs_cone, rs_sources) = build_v06_test_cone(&[
        ("lib/segment/src/dot.rs", rust_with_cfg_test),
        ("lib/segment/src/euclid.rs", rust_with_cfg_test),
        ("lib/segment/src/cosine.rs", rust_with_cfg_test),
        ("lib/common/src/move.rs", sync_move),
        ("lib/collection/src/file_utils.rs", async_move),
    ]);
    let rs_s11 = detect_s11_repeated_inline_blocks(&rs_cone, &rs_sources);
    assert!(
        rs_s11.is_empty(),
        "S11 must ignore Rust #[cfg(test)] inline test blocks: {rs_s11:?}"
    );
    let rs_s9 = detect_s9_scattered_helpers_with_sources(&rs_cone, Some(&rs_sources));
    assert!(
        !rs_s9.iter().any(|c| c.proof_fact.contains("move_file")),
        "S9-Drift must skip intentional sync vs async twin without guard drift: {rs_s9:?}"
    );
}

#[test]
fn contract_precision_fixes_doc_comment_d1_nonnull_packaging_and_s3_s9_dedup() {
    use super::oracle::extract_bug_excerpt;
    use super::pipeline::{CheckMode, ScanOptions, run_scan, suppress_s3_duplicate_of_s9};
    use super::report::{Finding, FindingCategory, FindingTier, ReportFormat, VerificationMode};
    use super::slop::detect_drifted_clone_guards;

    // 1. Oracle bug excerpt must include contiguous leading JSDoc / Rust doc comments above the function.
    let ts_src = "\
const unrelated = 1;

/**
 * The app of an address, \"<app>/<agent>\".
 */
const appOf = (address: string): string => {
  return address.slice(0, address.indexOf(\"/\"));
};
";
    let excerpt = extract_bug_excerpt(ts_src, 6, 8, 7, &[7]);
    assert!(
        excerpt.contains("The app of an address"),
        "extract_bug_excerpt must include leading JSDoc above func_start_line:\n{excerpt}"
    );
    assert!(
        !excerpt.contains("unrelated"),
        "extract_bug_excerpt must stop at the blank line before leading JSDoc:\n{excerpt}"
    );

    // 2. D1 must NOT emit `drifted_null:<callee>` when the same-file callee provably returns
    // an object literal (never null/undefined), even if a refactored twin returns a primitive.
    let pkg_a = r#"
class TokenSubscription {
  public async connect() {
    if (typeof WebSocket === "undefined") {
      throw new Error("no ws");
    }
    let key = this.token.key;
    if (!key) {
      key = (await this.lazilyGetSubscriptionToken(this.token)).key;
      if (!key) {
        throw new Error("missing key");
      }
    }
    const url = await this.getWsUrl(key);
    this.openSocket(url);
    return url;
  }

  private async lazilyGetSubscriptionToken(args: any) {
    const channelId = args.channel;
    const key = await fetchTokenKey(channelId);
    const token = { channel: channelId, key };
    return token;
  }
}
"#;
    let pkg_b = r#"
class TokenSubscription {
  public async connect() {
    if (typeof WebSocket === "undefined") {
      throw new Error("no ws");
    }
    let key = this.token.key;
    if (!key) {
      key = await this.lazilyGetSubscriptionToken();
      if (!key) {
        throw new Error("missing key");
      }
    }
    const url = await this.getWsUrl(key);
    this.openSocket(url);
    return url;
  }

  private async lazilyGetSubscriptionToken() {
    return await fetchTokenKey(this.channelId);
  }
}
"#;
    let (d1_cone, _) = build_v06_test_cone(&[
        ("packages/realtime/src/TokenSubscription.ts", pkg_a),
        ("packages/inngest/src/TokenSubscription.ts", pkg_b),
    ]);
    let d1_hits = detect_drifted_clone_guards(&d1_cone);
    assert!(
        !d1_hits
            .iter()
            .any(|c| c.boundary_symbol == "drifted_null:lazilyGetSubscriptionToken"),
        "D1 must not flag drifted_null when same-file callee always returns an object literal: {d1_hits:?}"
    );

    // 3. One-shot packaging/build scripts (e.g. `setup.py`) must not emit `resource-leak`,
    // while real runtime modules still do.
    let tmp = std::env::temp_dir().join(format!(
        "sniff_contract_pkg_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(tmp.join("app")).unwrap();
    std::fs::write(
        tmp.join("setup.py"),
        "def long_description():\n    return open('README.rst').read()\n",
    )
    .unwrap();
    std::fs::write(
        tmp.join("app/worker.py"),
        "import os\ndef redirect_null(fd):\n    dest = os.open(os.devnull, os.O_RDWR)\n    os.dup2(dest, fd)\n",
    )
    .unwrap();
    let report = run_scan(&ScanOptions {
        target_path: tmp.clone(),
        check: CheckMode::Contracts,
        offline: true,
        include_open: true,
        format: ReportFormat::Json,
        skip_dotenv: true,
        ..Default::default()
    })
    .unwrap();
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.kind == "resource-leak" && f.file.ends_with("setup.py")),
        "setup.py must not emit resource-leak: {:?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.kind == "resource-leak" && f.file.ends_with("app/worker.py")),
        "real runtime resource-leak in app/worker.py must still fire: {:?}",
        report.findings
    );

    // 4. `suppress_s3_duplicate_of_s9` must drop S3 when S9 already emitted the exact same pair
    // (even with primary/secondary reversed).
    let mut findings = vec![
        Finding {
            id: "SNF-001".into(),
            tier: FindingTier::High,
            category: FindingCategory::Slop,
            kind: "s9-scattered-helper".into(),
            verification: VerificationMode::OracleVerified,
            confidence: "high".into(),
            file: "packages/inngest/src/dollar.ts".into(),
            line: 162,
            end_line: 207,
            function: "buildArgv".into(),
            secondary_file: Some("packages/ci/src/command.ts".into()),
            secondary_line: Some(112),
            secondary_function: Some("buildArgv".into()),
            proof_fact: "Diverged 2-copy helper".into(),
            detail: String::new(),
            actionable_fix: String::new(),
        },
        Finding {
            id: "SNF-002".into(),
            tier: FindingTier::Medium,
            category: FindingCategory::Slop,
            kind: "s3-semantic-clone".into(),
            verification: VerificationMode::OracleVerified,
            confidence: "high".into(),
            file: "packages/ci/src/command.ts".into(),
            line: 112,
            end_line: 161,
            function: "buildArgv".into(),
            secondary_file: Some("packages/inngest/src/dollar.ts".into()),
            secondary_line: Some(162),
            secondary_function: Some("buildArgv".into()),
            proof_fact: "Cross-file RVSDG semantic clone".into(),
            detail: String::new(),
            actionable_fix: String::new(),
        },
    ];
    suppress_s3_duplicate_of_s9(&mut findings);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, "s9-scattered-helper");

    // 5. `format_caller_context` for a private (non-exported) top-level helper must ONLY include
    // callers in the same file, never callers of a same-named private helper in another file.
    let file_a = r#"
const appOf = (address: string): string => {
  return address.slice(0, address.indexOf("/"));
};
export function runA(card: { address: string }) {
  return appOf(card.address);
}
"#;
    let file_b = r#"
const appOf = (address: string): string => {
  return address.slice(0, address.indexOf("/"));
};
export function runB(rawUserInput: string) {
  return appOf(rawUserInput);
}
"#;
    let (priv_cone, priv_sources) =
        build_v06_test_cone(&[("src/discovery.ts", file_a), ("src/match.ts", file_b)]);
    let cidx = super::pipeline::build_caller_snippet_index(&priv_cone);
    let func_a = priv_cone.files["src/discovery.ts"]
        .functions
        .iter()
        .find(|f| f.name == "appOf")
        .unwrap();
    let ctx_a = super::pipeline::format_caller_context(&cidx, &priv_sources, func_a, None);
    assert!(
        ctx_a.contains("src/discovery.ts") && !ctx_a.contains("src/match.ts"),
        "private top-level helper must not bleed callers from other files:\n{ctx_a}"
    );

    // 6. Python walrus operator (`:=`) inside `if (router := expr) is None: router = Router(...)`
    // must bind `router` in the `else` branch so subsequent dereference is NOT a CRITICAL SAT FP.
    let walrus_py = r#"
class OpenAPIPlugin:
    def create_openapi_router(self):
        if (router := self.openapi_config.openapi_router) is None:
            router = Router("/schema")
        router.register("handler")
        return router
"#;
    let walrus_ir = lower_source_file("plugin.py", walrus_py).unwrap();
    let walrus_fn = walrus_ir
        .functions
        .iter()
        .find(|f| f.name == "create_openapi_router")
        .unwrap();
    let walrus_res = resolve_function_assumptions(walrus_fn, &walrus_ir, None);
    assert!(
        !walrus_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "Python walrus `if (router := ...) is None: router = ...` must not emit SAT violation: {walrus_res:?}"
    );

    // 7. Python `try: x = self.plugins.get("Name"); x.mw() except KeyError:` must not treat
    // `.get()` as a None-returning dict lookup (dict.get never raises KeyError).
    let registry_get_py = r#"
class App:
    def build(self, handler):
        try:
            otel_plugin = self.plugins.get("OpenTelemetryPlugin")
            handler = otel_plugin.middleware(handler)
        except KeyError:
            pass
        return handler
"#;
    let reg_ir = lower_source_file("app.py", registry_get_py).unwrap();
    let reg_fn = reg_ir.functions.iter().find(|f| f.name == "build").unwrap();
    let reg_res = resolve_function_assumptions(reg_fn, &reg_ir, None);
    assert!(
        !reg_res.iter().any(|r| {
            matches!(
                r.verdict,
                ResolutionVerdict::AbductivelyOpen { .. }
                    | ResolutionVerdict::ProvenViolated { .. }
            ) && r.predicate.contains("None/null")
        }),
        "registry.get() inside try..except KeyError must not flag null deref: {reg_res:?}"
    );

    // 8. Python `Literal[...]` typed class attribute indexing a matching constant dict must NOT
    // emit DictKeyPresent, while an untyped `str` lookup on a constant dict MUST still emit.
    let literal_dict_py = r#"
from typing import Literal

DurationUnit = Literal["second", "minute", "hour", "day"]
DURATION_VALUES = {"second": 1, "minute": 60, "hour": 3600, "day": 86400}

class RateLimitMiddleware:
    def __init__(self, rate_limit):
        self.unit: DurationUnit = rate_limit[0]

    def duration(self):
        return DURATION_VALUES[self.unit]

def raw_lookup(scheme: str):
    return DURATION_VALUES[scheme]
"#;
    let lit_ir = lower_source_file("rate_limit.py", literal_dict_py).unwrap();
    let dur_fn = lit_ir
        .functions
        .iter()
        .find(|f| f.name == "duration")
        .unwrap();
    let dur_res = resolve_function_assumptions(dur_fn, &lit_ir, None);
    assert!(
        !dur_res
            .iter()
            .any(|r| r.predicate.contains("DURATION_VALUES")),
        "Literal-typed self.unit indexing DURATION_VALUES must not fire DictKeyPresent: {dur_res:?}"
    );
    let raw_fn = lit_ir
        .functions
        .iter()
        .find(|f| f.name == "raw_lookup")
        .unwrap();
    let raw_res = resolve_function_assumptions(raw_fn, &lit_ir, None);
    assert!(
        raw_res.iter().any(|r| {
            r.predicate.contains("DURATION_VALUES")
                && matches!(r.verdict, ResolutionVerdict::AbductivelyOpen { .. })
        }),
        "untyped str indexing DURATION_VALUES must still emit OPEN DictKeyPresent: {raw_res:?}"
    );

    // 9. A3 must NOT treat `try { ... } finally { ... }` (no catch) as error handling, and must
    // skip 1-line pure `is*`/`has*` type-predicate helpers like `isNodeString`.
    let a3_try_finally_ts = r#"
const isNodeString = (node: any): boolean => 't' in node;

function renderA(n: any) {
  try {
    if (isNodeString(n)) return 1;
    if (parsePayload(n)) return 2;
  } finally {
    cleanup();
  }
}
function renderB(n: any) {
  try {
    if (isNodeString(n)) return 1;
    if (parsePayload(n)) return 2;
  } finally {
    cleanup();
  }
}
function renderC(n: any) {
  try {
    if (isNodeString(n)) return 1;
    if (parsePayload(n)) return 2;
  } finally {
    cleanup();
  }
}
function renderD(n: any) {
  try {
    if (isNodeString(n)) return 1;
    if (parsePayload(n)) return 2;
  } finally {
    cleanup();
  }
}
function renderE(n: any) {
  try {
    if (isNodeString(n)) return 1;
    if (parsePayload(n)) return 2;
  } finally {
    cleanup();
  }
}
function removeNode(n: any) {
  const checked = isNodeString(n);
  if (!checked) {
    const p = parsePayload(n);
    const q = doExtra(p);
    const r = finalize(q);
    return r;
  }
  return null;
}
function parsePayload(n: any) {
  if (!n) throw new Error("bad");
  return n.data;
}
"#;
    let (a3_cone, _) = build_v06_test_cone(&[("src/render.ts", a3_try_finally_ts)]);
    let a3_outliers = super::aar::mine_may_belief_outliers(&a3_cone);
    assert!(
        a3_outliers.is_empty(),
        "try..finally (no catch) must not fire A3: {a3_outliers:?}"
    );
    // With real `try..catch`, `parsePayload` MUST fire A3 while 1-line pure `isNodeString` is skipped!
    let a3_try_catch_ts = a3_try_finally_ts.replace("} finally {", "} catch (e) {");
    let (a3_tc_cone, _) = build_v06_test_cone(&[("src/render.ts", &a3_try_catch_ts)]);
    let a3_tc_outliers = super::aar::mine_may_belief_outliers(&a3_tc_cone);
    assert!(
        a3_tc_outliers
            .iter()
            .any(|o| o.predicate.contains("parsePayload")),
        "real try..catch callers must still trigger A3 on parsePayload: {a3_tc_outliers:?}"
    );
    assert!(
        !a3_tc_outliers
            .iter()
            .any(|o| o.predicate.contains("isNodeString")),
        "1-line pure isNodeString predicate must not trigger A3 even under try..catch: {a3_tc_outliers:?}"
    );
    // Python bare `try: ... finally:` (no except) must also NOT trigger A3.
    let a3_try_finally_py = r#"
def parse_payload(x):
    if not x:
        raise ValueError("bad")
    return x

def call_a(x):
    try:
        return parse_payload(x)
    finally:
        cleanup()

def call_b(x):
    try:
        return parse_payload(x)
    finally:
        cleanup()

def call_c(x):
    try:
        return parse_payload(x)
    finally:
        cleanup()

def unguarded_caller(x):
    v = parse_payload(x)
    return v + 1
"#;
    let (py_tf_cone, _) = build_v06_test_cone(&[("app/render.py", a3_try_finally_py)]);
    assert!(
        super::aar::mine_may_belief_outliers(&py_tf_cone).is_empty(),
        "Python try..finally without except must not trigger A3"
    );

    // 10. Negated string equality (`elif color_system == "auto": ... else: COLOR_SYSTEMS[color_system]`)
    // must subtract `"auto"` from `str_tags` so it does NOT emit a false SAT DictKeyPresent violation.
    let rich_py = r#"
COLOR_SYSTEMS = {"standard": 1, "256": 2, "truecolor": 3}

class Console:
    def __init__(self, color_system="auto"):
        if color_system is None:
            self._color = None
        elif color_system == "auto":
            self._color = self._detect()
        else:
            self._color = COLOR_SYSTEMS[color_system]
"#;
    let rich_ir = lower_source_file("console.py", rich_py).unwrap();
    let rich_fn = rich_ir
        .functions
        .iter()
        .find(|f| f.name == "__init__")
        .unwrap();
    let rich_res = resolve_function_assumptions(rich_fn, &rich_ir, None);
    assert!(
        !rich_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "elif x == 'auto': ... else: MAP[x] must not emit SAT key 'auto' violation: {rich_res:?}"
    );

    // 11. `resource_is_safely_managed` must recognize unconditional process exit (`raise SystemExit(1)`)
    // and ownership transfer stored onto `self` (`self.add(name, FileStorage(file_obj))`).
    let leak_safe_py = r#"
import os, sys

class Console:
    def on_broken_pipe(self):
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        raise SystemExit(1)

class FileMultiDict:
    def add_file(self, name, path):
        file_obj = open(path, "rb")
        self.add(name, FileStorage(file_obj, name))

class Daemon:
    def redirect_with_cond_exit(self, fd, bad):
        if bad:
            sys.exit(1)
        dest = os.open(os.devnull, os.O_RDWR)
        os.dup2(dest, fd)
"#;
    let leak_ir = lower_source_file("resources.py", leak_safe_py).unwrap();
    for fn_name in ["on_broken_pipe", "add_file"] {
        let f = leak_ir
            .functions
            .iter()
            .find(|f| f.name == fn_name)
            .unwrap();
        let res = resolve_function_assumptions(f, &leak_ir, None);
        assert!(
            !res.iter().any(|r| {
                matches!(r.verdict, ResolutionVerdict::AbductivelyOpen { ref boundary_symbol, .. } if boundary_symbol.starts_with("resource:"))
            }),
            "{fn_name} must not emit resource-leak: {res:?}"
        );
    }
    let daemon_fn = leak_ir
        .functions
        .iter()
        .find(|f| f.name == "redirect_with_cond_exit")
        .unwrap();
    let daemon_res = resolve_function_assumptions(daemon_fn, &leak_ir, None);
    assert!(
        daemon_res.iter().any(|r| {
            matches!(r.verdict, ResolutionVerdict::AbductivelyOpen { ref boundary_symbol, .. } if boundary_symbol.starts_with("resource:"))
        }),
        "conditional sys.exit before open() in a void function must STILL emit resource-leak: {daemon_res:?}"
    );

    // 12. UTF-8 multi-byte boundary clipping in oracle HTTP error truncation must never panic.
    let mut multibyte_err = "x".repeat(199);
    multibyte_err.push('é'); // 2-byte UTF-8 char straddling byte 200
    multibyte_err.push_str("tail");
    let clipped = super::oracle::clip_utf8_prefix(&multibyte_err, 200);
    assert_eq!(clipped.len(), 199);
    assert!(clipped.is_ascii());
    let emoji_err = "🔥".repeat(60); // 4-byte UTF-8 chars
    let clipped_emoji = super::oracle::clip_utf8_prefix(&emoji_err, 200);
    assert_eq!(clipped_emoji.len(), 200);

    // 13. Localhost endpoints must report $0.00 estimated cost; cloud providers use model rates.
    use super::pipeline::estimate_usd_for_provider;
    assert_eq!(
        estimate_usd_for_provider(
            "http://localhost:11434/v1/chat/completions",
            "llama3",
            100_000,
            50_000
        ),
        0.0
    );
    assert_eq!(
        estimate_usd_for_provider(
            "http://127.0.0.1:8080/v1/chat/completions",
            "deepseek-flash",
            100_000,
            50_000
        ),
        0.0
    );
    assert_eq!(
        estimate_usd_for_provider(
            "http://[::1]:11434/v1/chat/completions",
            "qwen",
            100_000,
            50_000
        ),
        0.0
    );
    assert!(
        estimate_usd_for_provider(
            "https://api.deepseek.com/v1/chat/completions",
            "deepseek-flash",
            1_000_000,
            0
        ) > 0.25
    );
    assert!(
        estimate_usd_for_provider(
            "https://api.openai.com/v1/chat/completions",
            "gpt-4o",
            1_000_000,
            0
        ) > 2.0
    );
}

#[test]
fn engine_safety_lowerers_and_s11_regressions() {
    use super::summaries::OutcomeFact;
    use super::{ConstVal, RvsdgOp};
    use std::collections::{BTreeMap, HashMap};

    // 1. Non-ASCII function name in S2 syntactic call counting must not panic on UTF-8 boundary.
    let unicode_ts = r#"
function über(flag: boolean) {
    return flag ? 1 : 2;
}
export function caller() {
    const a = xüber(true);
    const b = über(true);
    const c = über(true);
    const d = über(true);
    return a + b + c + d;
}
"#;
    let u_ir = lower_source_file("src/unicode.ts", unicode_ts).unwrap();
    let mut u_files = BTreeMap::new();
    let mut u_sums = HashMap::new();
    let mut u_srcs = HashMap::new();
    for f in &u_ir.functions {
        u_sums.insert(
            (
                "src/unicode.ts".to_string(),
                f.qual_name.clone(),
                f.start_line,
            ),
            FunctionSummary::from_rvsdg(f),
        );
    }
    u_files.insert("src/unicode.ts".to_string(), u_ir);
    u_srcs.insert("src/unicode.ts".to_string(), unicode_ts.to_string());
    let u_cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("."),
        files_indexed: 1,
        files: u_files,
        summaries: u_sums,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    let _ = super::slop::analyze_cross_file_slop_with_sources(&u_cone, Some(&u_srcs));

    // 2. Exponential diamond condition chain in AAR must terminate quickly without O(2^d) hang.
    let mut diamond_py = String::from("def diamond(x, y):\n    c0 = x and x\n");
    for i in 1..=32 {
        diamond_py.push_str(&format!("    c{i} = c{} and c{}\n", i - 1, i - 1));
    }
    diamond_py.push_str("    if c32:\n        return y.foo()\n    return None\n");
    let d_ir = lower_source_file("src/diamond.py", &diamond_py).unwrap();
    let t0 = std::time::Instant::now();
    for f in &d_ir.functions {
        let _ = resolve_function_assumptions(f, &d_ir, None);
    }
    assert!(
        t0.elapsed().as_secs() < 5,
        "diamond path condition must not trigger exponential recursion"
    );

    // 3. Python `self` must not collide with Param(0) in summaries or CSC, and `{}` lowers to EmptyObj.
    let py_self = r#"
class Box:
    def echo_self(self, x):
        d = {}
        return self
"#;
    let ps_ir = lower_source_file("src/box.py", py_self).unwrap();
    let echo = ps_ir
        .functions
        .iter()
        .find(|f| f.name == "echo_self")
        .expect("echo_self");
    let sum = FunctionSummary::from_rvsdg(echo);
    assert!(
        !sum.outcomes.contains(&OutcomeFact::ReturnsParam(0)),
        "`return self` must not alias Param(0) (`x`): {:?}",
        sum.outcomes
    );
    assert!(
        echo.nodes
            .iter()
            .any(|n| matches!(n.op, RvsdgOp::Const(ConstVal::EmptyObj))),
        "Python empty dict `{{}}` must lower to Const(EmptyObj)"
    );

    // 4. Rust `async fn` sets `func.is_async = true`.
    let rs_async = "pub async fn fetch_item() -> u32 { 42 }\npub fn sync_item() -> u32 { 42 }\n";
    let r_ir = lower_source_file("src/net.rs", rs_async).unwrap();
    let f_async = r_ir
        .functions
        .iter()
        .find(|f| f.name == "fetch_item")
        .unwrap();
    let f_sync = r_ir
        .functions
        .iter()
        .find(|f| f.name == "sync_item")
        .unwrap();
    assert!(f_async.is_async, "Rust `async fn` must set is_async=true");
    assert!(!f_sync.is_async, "Rust sync `fn` must set is_async=false");

    // 5. JS/TS `this.handles.push(open(...))` ownership transfer must not trigger ResourceLeak.
    let ts_this = r#"
export class Pool {
    handles: any[] = [];
    acquire(p: string) {
        const fd = openSync(p, "r");
        this.handles.push(fd);
    }
}
"#;
    let tt_ir = lower_source_file("src/pool.ts", ts_this).unwrap();
    let mut leak_hits = Vec::new();
    for f in &tt_ir.functions {
        for r in resolve_function_assumptions(f, &tt_ir, None) {
            if matches!(&r.verdict, ResolutionVerdict::AbductivelyOpen { boundary_symbol, .. } if boundary_symbol.starts_with("resource:"))
            {
                leak_hits.push(r);
            }
        }
    }
    assert!(
        leak_hits.is_empty(),
        "storing acquired handle on `this.handles.push(fd)` must not emit ResourceLeak: {leak_hits:?}"
    );

    // 6. S11 retargeting (`find_cluster_site_in_cone`) handles `s11:inline:` keys and line-0 #[cfg(test)].
    let block = "\
export function run(input: any, ctx: any) {
  const normalized = String(input.name ?? '').trim().toLowerCase();
  const payload = Object.assign({ version: 2 }, input.meta || {});
  const encoded = JSON.stringify({ normalized, payload, ts: ctx.now() });
  const digest = computeHash(encoded, ctx.secretKey);
  if (!digest || digest.length < 16) {
    throw new Error('invalid digest payload for ' + normalized);
  }
  ctx.auditLog('checked', normalized, digest);
  return { normalized, digest };
}
";
    let mut s11_files = BTreeMap::new();
    let mut s11_sums = HashMap::new();
    let mut s11_srcs = HashMap::new();
    for fname in ["pkg/a.ts", "pkg/b.ts", "pkg/c.ts"] {
        let ir = lower_source_file(fname, block).unwrap();
        for f in &ir.functions {
            s11_sums.insert(
                (fname.to_string(), f.qual_name.clone(), f.start_line),
                FunctionSummary::from_rvsdg(f),
            );
        }
        s11_files.insert(fname.to_string(), ir);
        s11_srcs.insert(fname.to_string(), block.to_string());
    }
    let s11_cone = LocalConeIndex {
        repo_root: std::path::PathBuf::from("."),
        files_indexed: 3,
        files: s11_files,
        summaries: s11_sums,
        call_edges: Vec::new(),
        elapsed_ms: 0,
    };
    let s11_hits = super::slop::detect_s11_repeated_inline_blocks(&s11_cone, &s11_srcs);
    assert_eq!(s11_hits.len(), 1, "expected 1 S11 hit: {s11_hits:?}");
    let site =
        super::slop::find_cluster_site_in_cone(&s11_cone, &s11_srcs, &s11_hits[0], "pkg/c.ts");
    assert!(
        site.is_some(),
        "find_cluster_site_in_cone must locate s11:inline: site in pkg/c.ts"
    );
}

#[test]
fn test_contract_context_gaps_multi_line_callers_dict_mutations_and_wrapper_ownership() {
    // 1. Multi-line caller excerpts include upstream `if` guards (e.g. `net.isIPv6` before `parseIPv6`).
    let js_src = r#"
function parseIPv6(address) {
  const idx = address.indexOf(':');
  return address.slice(0, idx);
}

export function parseAddress(raw) {
  const normalized = raw.trim();
  if (net.isIPv4(normalized)) {
    return { type: 1, buf: parseIPv4(normalized) };
  }
  if (net.isIPv6(normalized)) {
    return { type: 4, buf: parseIPv6(normalized) };
  }
  throw new Error('bad address');
}
"#;
    let (js_cone, js_sources) = build_v06_test_cone(&[("lib/socks5.js", js_src)]);
    let js_cidx = super::pipeline::build_caller_snippet_index(&js_cone);
    let parse_v6 = js_cone.files["lib/socks5.js"]
        .functions
        .iter()
        .find(|f| f.name == "parseIPv6")
        .unwrap();
    let v6_ctx = super::pipeline::format_caller_context(&js_cidx, &js_sources, parse_v6, None);
    assert!(
        v6_ctx.contains("net.isIPv6(normalized)") && v6_ctx.contains("parseIPv6(normalized)"),
        "multi-line caller context must include preceding guard line:\n{v6_ctx}"
    );

    // 2. Sibling Python classes do not bleed `self.handle_events()` callers across classes, AND
    // D1 `drifted_try` suppresses when ALL in-repo callers wrap the unguarded twin in `try/except`.
    let py_h11 = r#"
class H11Protocol:
    def data_received(self, data):
        self.conn.receive_data(data)
        self.handle_events()

    def handle_events(self):
        while True:
            try:
                event = self.conn.next_event()
            except RemoteProtocolError:
                self.send_error(400)
                return
            if event is None:
                return
            if event.kind == "req":
                self.parse_headers(event)
                self.on_request(event)
            elif event.kind == "body":
                self.buffer_chunk(event)
                self.on_body(event)
            elif event.kind == "end":
                self.finish_stream(event)
                self.on_end(event)
            else:
                self.log_unknown(event)
"#;
    let py_zttp_guarded_callers = r#"
class ZttpProtocol:
    def data_received(self, data):
        try:
            self.conn.receive_data(data)
            self.handle_events()
        except RemoteProtocolError:
            self.send_error(400)

    def on_response_complete(self):
        try:
            self.handle_events()
        except RemoteProtocolError:
            self.send_error(400)

    def handle_events(self):
        while True:
            event = self.conn.next_event()
            if event is None:
                return
            if event.kind == "req":
                self.parse_headers(event)
                self.on_request(event)
            elif event.kind == "body":
                self.buffer_chunk(event)
                self.on_body(event)
            elif event.kind == "end":
                self.finish_stream(event)
                self.on_end(event)
            else:
                self.log_unknown(event)
"#;
    let (py_cone, py_sources) = build_v06_test_cone(&[
        ("protocols/h11_impl.py", py_h11),
        ("protocols/zttp_impl.py", py_zttp_guarded_callers),
    ]);
    let py_cidx = super::pipeline::build_caller_snippet_index(&py_cone);
    let zttp_fn = py_cone.files["protocols/zttp_impl.py"]
        .functions
        .iter()
        .find(|f| f.qual_name == "ZttpProtocol.handle_events")
        .unwrap();
    let zttp_ctx = super::pipeline::format_caller_context(&py_cidx, &py_sources, zttp_fn, None);
    assert!(
        zttp_ctx.contains("ZttpProtocol.data_received")
            && zttp_ctx.contains("except RemoteProtocolError:")
            && !zttp_ctx.contains("h11_impl.py"),
        "caller context must isolate ZttpProtocol callers and show try/except:\n{zttp_ctx}"
    );
    let d1_suppressed = super::slop::detect_drifted_clone_guards(&py_cone);
    assert!(
        !d1_suppressed
            .iter()
            .any(|c| c.unguarded_function == "ZttpProtocol.handle_events"
                && c.boundary_symbol == "drifted_try:next_event"),
        "D1 must suppress drifted_try when all in-repo callers wrap the method in try/except: {d1_suppressed:?}"
    );

    // Negative control: if any caller calls `self.handle_events()` outside `try/except`, D1 still fires.
    let py_zttp_unguarded_caller = py_zttp_guarded_callers.replace(
        "    def on_response_complete(self):\n        try:\n            self.handle_events()\n        except RemoteProtocolError:\n            self.send_error(400)",
        "    def on_response_complete(self):\n        self.handle_events()",
    );
    let (py_cone_un, _) = build_v06_test_cone(&[
        ("protocols/h11_impl.py", py_h11),
        ("protocols/zttp_impl.py", &py_zttp_unguarded_caller),
    ]);
    let d1_active = super::slop::detect_drifted_clone_guards(&py_cone_un);
    assert!(
        d1_active
            .iter()
            .any(|c| c.unguarded_function == "ZttpProtocol.handle_events"
                && c.boundary_symbol == "drifted_try:next_event"),
        "D1 must still fire when at least one caller invokes the unguarded twin outside try/except: {d1_active:?}"
    );

    // 3. Module-level dict mutations (`reloader_loops["auto"] = ...`) and mutable registries.
    let py_reloader = r#"
reloader_loops = {
    "stat": StatReloaderLoop,
    "watchdog": WatchdogReloaderLoop,
}

try:
    __import__("watchdog.observers")
except ImportError:
    reloader_loops["auto"] = reloader_loops["stat"]
else:
    reloader_loops["auto"] = reloader_loops["watchdog"]

HANDLERS = {"default": default_fn}

def register_handler(name, fn):
    HANDLERS[name] = fn

SPREAD_MAP = {**OTHER_MAP, "known": 1}

def run_with_reloader(reloader_type="auto"):
    loop_cls = reloader_loops["auto"]
    custom = HANDLERS["custom"]
    spread = SPREAD_MAP["other"]
    return loop_cls, custom, spread

def bad_lookup():
    return reloader_loops["nonexistent"]
"#;
    let rel_ir = lower_source_file("src/_reloader.py", py_reloader).unwrap();
    let run_fn = rel_ir
        .functions
        .iter()
        .find(|f| f.name == "run_with_reloader")
        .unwrap();
    let run_res = resolve_function_assumptions(run_fn, &rel_ir, None);
    assert!(
        !run_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "module-mutated dict key, mutable registry, and spread dict must not trigger SAT violation: {run_res:?}"
    );
    let bad_fn = rel_ir
        .functions
        .iter()
        .find(|f| f.name == "bad_lookup")
        .unwrap();
    let bad_res = resolve_function_assumptions(bad_fn, &rel_ir, None);
    assert!(
        bad_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "truly missing key in module-mutated constant dict must still emit SAT violation: {bad_res:?}"
    );
    let map_ctx = super::pipeline::format_map_context(
        py_reloader,
        "reloader_loops",
        run_fn.start_line,
        run_fn.end_line,
    );
    assert!(
        map_ctx.contains("reloader_loops[\"auto\"] ="),
        "format_map_context must surface module-level mutation lines:\n{map_ctx}"
    );

    // 4. 2-hop Gamma -> wrapper constructor -> `self.add(...)` ownership + class cleanup context.
    let py_storage = r#"
class FileMultiDict:
    def add_file(self, name, file, filename=None, content_type=None):
        if isinstance(file, FileStorage):
            value = file
        else:
            if isinstance(file, (str, PathLike)):
                file_obj = open(file, "rb")
            else:
                file_obj = file
            value = FileStorage(file_obj, filename, name, content_type)
        self.add(name, value)

    def close(self):
        for value in self.values():
            value.close()

    def leaky_read(self, path):
        f = open(path, "rb")
        return json.load(f)
"#;
    let st_ir = lower_source_file("src/file_storage.py", py_storage).unwrap();
    let add_fn = st_ir
        .functions
        .iter()
        .find(|f| f.qual_name == "FileMultiDict.add_file")
        .unwrap();
    let add_res = resolve_function_assumptions(add_fn, &st_ir, None);
    assert!(
        !add_res.iter().any(|r| matches!(
            &r.verdict,
            ResolutionVerdict::AbductivelyOpen { boundary_symbol, .. }
                if boundary_symbol.starts_with("resource:")
        )),
        "Gamma -> FileStorage(file_obj) -> self.add(name, value) must not emit ResourceLeak: {add_res:?}"
    );
    let leak_fn = st_ir
        .functions
        .iter()
        .find(|f| f.qual_name == "FileMultiDict.leaky_read")
        .unwrap();
    let leak_res = resolve_function_assumptions(leak_fn, &st_ir, None);
    assert!(
        leak_res.iter().any(|r| matches!(
            &r.verdict,
            ResolutionVerdict::AbductivelyOpen { boundary_symbol, .. }
                if boundary_symbol.starts_with("resource:")
        )),
        "open() passed to json.load() without closing must still emit ResourceLeak: {leak_res:?}"
    );
    let cleanup_ctx = super::pipeline::format_class_cleanup_context(&st_ir, py_storage, add_fn);
    assert!(
        cleanup_ctx.contains("FileMultiDict.close") && cleanup_ctx.contains("value.close()"),
        "format_class_cleanup_context must attach same-class close() method:\n{cleanup_ctx}"
    );

    // 5. Additional edge-case regressions:
    // 5a. Unrelated cross-file `try: bar.handle_events()` must NOT suppress D1 on `PublicProto.handle_events`.
    let py_public_proto = r#"
class PublicProto:
    def handle_events(self):
        while True:
            event = self.conn.next_event()
            if event is None:
                return
            if event.kind == "req":
                self.parse_headers(event)
                self.on_request(event)
            elif event.kind == "body":
                self.buffer_chunk(event)
                self.on_body(event)
            elif event.kind == "end":
                self.finish_stream(event)
                self.on_end(event)
            else:
                self.log_unknown(event)
"#;
    let py_unrelated_bar = r#"
def run_other(bar):
    try:
        bar.handle_events()
    except Exception:
        pass
"#;
    let (unrel_cone, _) = build_v06_test_cone(&[
        ("protocols/h11_impl.py", py_h11),
        ("protocols/pub_impl.py", py_public_proto),
        ("other/bar.py", py_unrelated_bar),
    ]);
    let d1_unrel = super::slop::detect_drifted_clone_guards(&unrel_cone);
    assert!(
        d1_unrel
            .iter()
            .any(|c| c.unguarded_function == "PublicProto.handle_events"
                && c.boundary_symbol == "drifted_try:next_event"),
        "unrelated cross-file `try: bar.handle_events()` must NOT suppress D1: {d1_unrel:?}"
    );

    // 5b. Unguarded module-qualified call (`parser.parse_packet(raw)`) must prevent D1 suppression.
    let py_parser_a = r#"
def parse_packet_v1(raw):
    try:
        header = decode_frame(raw)
    except ValueError:
        return None
    if header is None:
        return None
    if header.kind == "a":
        validate_alpha(header)
        return build_alpha(header)
    elif header.kind == "b":
        validate_beta(header)
        return build_beta(header)
    else:
        return build_default(header)
"#;
    let py_parser_b = r#"
def parse_packet_v2(raw):
    header = decode_frame(raw)
    if header is None:
        return None
    if header.kind == "a":
        validate_alpha(header)
        return build_alpha(header)
    elif header.kind == "b":
        validate_beta(header)
        return build_beta(header)
    else:
        return build_default(header)
"#;
    let py_mod_caller = r#"
from parsers import parse_packet_v2
import parsers

def guarded_use(raw):
    try:
        return parse_packet_v2(raw)
    except ValueError:
        return None

def unguarded_ns_use(raw):
    return parsers.parse_packet_v2(raw)
"#;
    let (ns_cone, _) = build_v06_test_cone(&[
        ("parsers/v1.py", py_parser_a),
        ("parsers.py", py_parser_b),
        ("app.py", py_mod_caller),
    ]);
    let d1_ns = super::slop::detect_drifted_clone_guards(&ns_cone);
    assert!(
        d1_ns
            .iter()
            .any(|c| c.unguarded_function == "parse_packet_v2"
                && c.boundary_symbol == "drifted_try:decode_frame"),
        "unguarded namespace-qualified `parsers.parse_packet_v2` must keep D1 active: {d1_ns:?}"
    );

    // 5c. Rust associated function (`MyStruct::new`) caller lookup, standalone `def helper(cls, cfg=None)`
    // null-arg index alignment, nested function inside class method, and nested `cleanup` helper exclusion.
    let rs_assoc = r#"
pub struct MyStruct { pub x: Option<i32> }
impl MyStruct {
    pub fn new(x: Option<i32>) -> Self {
        Self { x }
    }
}
pub fn make_default() -> MyStruct {
    MyStruct::new(None)
}
"#;
    let (rs_cone, rs_srcs) = build_v06_test_cone(&[("src/lib.rs", rs_assoc)]);
    let rs_cidx = super::pipeline::build_caller_snippet_index(&rs_cone);
    let rs_new = rs_cone.files["src/lib.rs"]
        .functions
        .iter()
        .find(|f| f.qual_name == "MyStruct.new")
        .unwrap();
    let rs_ctx = super::pipeline::format_caller_context(&rs_cidx, &rs_srcs, rs_new, Some("x"));
    assert!(
        rs_ctx.contains("MyStruct::new(None)"),
        "Rust associated function callers must not be dropped:\n{rs_ctx}"
    );

    let py_edge_callers = r#"
def build_handler(cls, config=None):
    return config.name

def call_with_null():
    return build_handler(MyCls, None)

class Worker:
    def run(self):
        def inner():
            self.conn.ping()
        inner()

    def other_method(self):
        def cleanup():
            pass
        cleanup()
"#;
    let (edge_cone, edge_srcs) = build_v06_test_cone(&[("src/worker.py", py_edge_callers)]);
    let edge_cidx = super::pipeline::build_caller_snippet_index(&edge_cone);
    let build_fn = edge_cone.files["src/worker.py"]
        .functions
        .iter()
        .find(|f| f.name == "build_handler")
        .unwrap();
    let build_ctx =
        super::pipeline::format_caller_context(&edge_cidx, &edge_srcs, build_fn, Some("config"));
    assert!(
        build_ctx.contains("1 pass None/null or omit `config`"),
        "standalone `(cls, config=None)` must align positional arg 1 for `config`:\n{build_ctx}"
    );
    let inner_fn = edge_cone.files["src/worker.py"]
        .functions
        .iter()
        .find(|f| f.qual_name == "Worker.run.inner")
        .unwrap();
    let inner_ctx = super::pipeline::format_caller_context(&edge_cidx, &edge_srcs, inner_fn, None);
    assert!(
        inner_ctx.contains("inner()"),
        "nested function inside class method must match receiverless `inner()` calls:\n{inner_ctx}"
    );
    let run_method = edge_cone.files["src/worker.py"]
        .functions
        .iter()
        .find(|f| f.qual_name == "Worker.run")
        .unwrap();
    let worker_cleanup = super::pipeline::format_class_cleanup_context(
        &edge_cone.files["src/worker.py"],
        py_edge_callers,
        run_method,
    );
    assert!(
        worker_cleanup.is_empty(),
        "nested `Worker.other_method.cleanup` must not be attached as a class cleanup method:\n{worker_cleanup}"
    );

    // 5d. Python module-level loop reassignment, `global` reassignment, tuple unpacking, and deferred lambda.
    let py_muts = r#"
ROUTES = {"home": home_fn}
for name, fn in plugins:
    ROUTES = {**ROUTES, name: fn}

CONFIG = {"default": 1}
def reload_config(new_cfg):
    global CONFIG
    CONFIG = new_cfg

REGS = {"a": 1}
REGS["b"], REGS[dyn_key] = 2, 3

DEFERRED = {"init": 1}
add_later = lambda: DEFERRED.update({"admin": 2})

def use_all():
    return ROUTES["extra"], CONFIG["other"], REGS["other"], DEFERRED["other"]
"#;
    let mut_ir = lower_source_file("src/muts.py", py_muts).unwrap();
    let use_all = mut_ir
        .functions
        .iter()
        .find(|f| f.name == "use_all")
        .unwrap();
    let mut_res = resolve_function_assumptions(use_all, &mut_ir, None);
    assert!(
        !mut_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "loop reassignment, global reassignment, unpacking, and lambda mutations must invalidate const_map_keys: {mut_res:?}"
    );

    // 5e. Non-wrapper lowercase helpers/builtins (`list(f)`, `yaml.safe_dump(obj, stream=f)`) must NOT hide leaks.
    let py_leaks = r#"
class Loader:
    def leak_list_return(self, path):
        f = open(path, "rb")
        return list(f)

    def leak_kwarg_dump(self, path, obj):
        f = open(path, "w")
        return yaml.safe_dump(obj, stream=f)

    def leak_list_append(self, path):
        f = open(path, "rb")
        rows = list(f)
        self.rows.append(rows)
"#;
    let leak_ir = lower_source_file("src/leaks.py", py_leaks).unwrap();
    for mname in [
        "Loader.leak_list_return",
        "Loader.leak_kwarg_dump",
        "Loader.leak_list_append",
    ] {
        let f = leak_ir
            .functions
            .iter()
            .find(|f| f.qual_name == mname)
            .unwrap();
        let res = resolve_function_assumptions(f, &leak_ir, None);
        assert!(
            res.iter().any(|r| matches!(
                &r.verdict,
                ResolutionVerdict::AbductivelyOpen { boundary_symbol, .. }
                    if boundary_symbol.starts_with("resource:")
            )),
            "{mname} must still emit ResourceLeak: {res:?}"
        );
    }

    // 5f. Round 2 edge cases:
    // - Unrelated imported module call (`try: ast.parse(code)`) must NOT suppress D1 on `my_parser.parse`.
    // - `from . import parsers` + unguarded `parsers.parse_packet_v2(raw)` must keep D1 active.
    // - Same-file attribute receiver (`try: self.conn.handle_events()`) must NOT suppress D1 on `UnrelatedProto.handle_events`.
    // - Python `for` target, `with ... as` target, and walrus `:=` must invalidate `const_map_keys`.
    let py_ast_collision = r#"
import ast

def parse(raw):
    header = decode_frame(raw)
    if header is None:
        return None
    if header.kind == "a":
        validate_alpha(header)
        return build_alpha(header)
    elif header.kind == "b":
        validate_beta(header)
        return build_beta(header)
    else:
        return build_default(header)

def check_syntax(code):
    try:
        return ast.parse(code)
    except SyntaxError:
        return None
"#;
    let (ast_cone, _) = build_v06_test_cone(&[
        ("parsers/v1.py", py_parser_a),
        ("my_parser.py", py_ast_collision),
    ]);
    let d1_ast = super::slop::detect_drifted_clone_guards(&ast_cone);
    assert!(
        d1_ast
            .iter()
            .any(|c| c.unguarded_function == "parse"
                && c.boundary_symbol == "drifted_try:decode_frame"),
        "unrelated `try: ast.parse(code)` must NOT suppress D1 on `my_parser.parse`: {d1_ast:?}"
    );

    let py_rel_import_caller = r#"
from . import parsers

def unguarded_rel(raw):
    return parsers.parse_packet_v2(raw)
"#;
    let py_parser_b_with_try = format!(
        "{py_parser_b}\ndef local_try(raw):\n    try:\n        return parse_packet_v2(raw)\n    except ValueError:\n        return None\n"
    );
    let (rel_imp_cone, _) = build_v06_test_cone(&[
        ("pkg/v1.py", py_parser_a),
        ("pkg/parsers.py", &py_parser_b_with_try),
        ("pkg/app.py", py_rel_import_caller),
    ]);
    let d1_rel = super::slop::detect_drifted_clone_guards(&rel_imp_cone);
    assert!(
        d1_rel
            .iter()
            .any(|c| c.unguarded_function == "parse_packet_v2"
                && c.boundary_symbol == "drifted_try:decode_frame"),
        "`from . import parsers` + unguarded `parsers.parse_packet_v2` must keep D1 active: {d1_rel:?}"
    );

    let py_same_file_attr_recv = format!(
        "{py_public_proto}\n    def pump(self):\n        try:\n            self.conn.handle_events()\n        except Exception:\n            pass\n"
    );
    let (attr_cone, _) = build_v06_test_cone(&[
        ("protocols/h11_impl.py", py_h11),
        ("protocols/pub_impl.py", &py_same_file_attr_recv),
    ]);
    let d1_attr = super::slop::detect_drifted_clone_guards(&attr_cone);
    assert!(
        d1_attr
            .iter()
            .any(|c| c.unguarded_function == "PublicProto.handle_events"
                && c.boundary_symbol == "drifted_try:next_event"),
        "same-file `try: self.conn.handle_events()` must NOT suppress D1 on `PublicProto.handle_events`: {d1_attr:?}"
    );

    let py_rebind_targets = r#"
FOR_MAP = {"a": 1}
for FOR_MAP in candidate_maps:
    pass

WITH_MAP = {"a": 1}
with load_map() as WITH_MAP:
    pass

WALRUS_MAP = {"a": 1}
if (WALRUS_MAP := load_override()):
    pass

def read_rebound():
    return FOR_MAP["b"], WITH_MAP["b"], WALRUS_MAP["b"]
"#;
    let rebind_ir = lower_source_file("src/rebind.py", py_rebind_targets).unwrap();
    let read_rebound = rebind_ir
        .functions
        .iter()
        .find(|f| f.name == "read_rebound")
        .unwrap();
    let rebind_res = resolve_function_assumptions(read_rebound, &rebind_ir, None);
    assert!(
        !rebind_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "`for`, `with ... as`, and walrus `:=` rebindings must invalidate const_map_keys: {rebind_res:?}"
    );

    // 5g. Round 3 edge cases:
    // - `from ast import parse; try: parse(code)` and `from my_parser import helper; try: parse(code)`
    //   must NOT suppress D1 on `my_parser.parse`.
    // - `import parsers.xml as xml; try: xml.parse(raw)` must NOT suppress D1 on `parsers/__init__.py::parse`.
    // - Dotted `import pkg.parsers; pkg.parsers.parse_packet_v2(raw)` unguarded must keep D1 active.
    // - Conditional `from ext import HANDLERS`, `assert (ASSERT_MAP := load())`, and lambda default
    //   walrus `lambda x=(LAM_MAP := load()): x` must invalidate `const_map_keys`.
    let py_parse_bare = r#"
def parse(raw):
    header = decode_frame(raw)
    if header is None:
        return None
    if header.kind == "a":
        validate_alpha(header)
        return build_alpha(header)
    elif header.kind == "b":
        validate_beta(header)
        return build_beta(header)
    else:
        return build_default(header)
"#;
    let py_from_ast = r#"
from ast import parse

def check_syntax(code):
    try:
        return parse(code)
    except SyntaxError:
        return None
"#;
    let py_helper_only = r#"
from my_parser import helper

def check_local(code):
    try:
        return parse(code)
    except Exception:
        return None
"#;
    let (from_ast_cone, _) = build_v06_test_cone(&[
        ("parsers/v1.py", py_parser_a),
        ("my_parser.py", py_parse_bare),
        ("other/ast_user.py", py_from_ast),
        ("other/helper_user.py", py_helper_only),
    ]);
    let d1_from_ast = super::slop::detect_drifted_clone_guards(&from_ast_cone);
    assert!(
        d1_from_ast
            .iter()
            .any(|c| c.unguarded_function == "parse"
                && c.boundary_symbol == "drifted_try:decode_frame"),
        "`from ast import parse` or unrelated local `parse()` must NOT suppress D1: {d1_from_ast:?}"
    );

    let py_sibling_xml = r#"
import parsers.xml as xml

def run_xml(raw):
    try:
        return xml.parse(raw)
    except Exception:
        return None
"#;
    let (init_cone, _) = build_v06_test_cone(&[
        ("other/v1.py", py_parser_a),
        ("parsers/__init__.py", py_parse_bare),
        ("other/app.py", py_sibling_xml),
    ]);
    let d1_init = super::slop::detect_drifted_clone_guards(&init_cone);
    assert!(
        d1_init
            .iter()
            .any(|c| c.unguarded_function == "parse"
                && c.boundary_symbol == "drifted_try:decode_frame"),
        "`import parsers.xml as xml; try: xml.parse(raw)` must NOT suppress D1 on `parsers/__init__.py::parse`: {d1_init:?}"
    );

    let py_dotted_import = r#"
import pkg.parsers

def unguarded_dotted(raw):
    return pkg.parsers.parse_packet_v2(raw)
"#;
    let (dotted_cone, _) = build_v06_test_cone(&[
        ("pkg/v1.py", py_parser_a),
        ("pkg/parsers.py", &py_parser_b_with_try),
        ("pkg/dotted_app.py", py_dotted_import),
    ]);
    let d1_dotted = super::slop::detect_drifted_clone_guards(&dotted_cone);
    assert!(
        d1_dotted
            .iter()
            .any(|c| c.unguarded_function == "parse_packet_v2"
                && c.boundary_symbol == "drifted_try:decode_frame"),
        "unguarded dotted `pkg.parsers.parse_packet_v2(raw)` must keep D1 active: {d1_dotted:?}"
    );

    let py_imp_assert_lam = r#"
HANDLERS = {"a": 1}
if use_custom:
    from custom_handlers import HANDLERS

ASSERT_MAP = {"a": 1}
assert (ASSERT_MAP := load_override())

LAM_MAP = {"a": 1}
fn = lambda x=(LAM_MAP := load_override()): x

def read_r3():
    return HANDLERS["b"], ASSERT_MAP["b"], LAM_MAP["b"]
"#;
    let r3_ir = lower_source_file("src/r3_muts.py", py_imp_assert_lam).unwrap();
    let read_r3 = r3_ir
        .functions
        .iter()
        .find(|f| f.name == "read_r3")
        .unwrap();
    let r3_res = resolve_function_assumptions(read_r3, &r3_ir, None);
    assert!(
        !r3_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "conditional import rebinding, assert walrus, and lambda default walrus must invalidate const_map_keys: {r3_res:?}"
    );
}

#[test]
fn test_yoda_int_comparisons_and_linear_slop_scans() {
    // 1. Yoda integer comparisons (`-1 != idx`, `0 <= idx2`, `0 != divisor`, `0 < len(xs)`,
    // `1 <= len(ys)`, and negated `if 0 >= len(zs): return`) must explicitly prove each sink UNSAT.
    let py_yoda = r#"
def safe_yoda(s, divisor, xs, ys, zs):
    idx = s.find(":")
    if -1 != idx:
        head = s[:idx]
    else:
        head = s
    idx2 = s.find("/")
    if 0 <= idx2:
        head2 = s[:idx2]
    else:
        head2 = s
    if 0 != divisor:
        ratio = 100 / divisor
    else:
        ratio = 0
    if 0 < len(xs):
        first_x = xs[0]
    else:
        first_x = None
    if 1 <= len(ys):
        first_y = ys[0]
    else:
        first_y = None
    if 0 >= len(zs):
        return None
    first_z = zs[0]
    return head, head2, ratio, first_x, first_y, first_z
"#;
    let y_ir = lower_source_file("src/yoda.py", py_yoda).unwrap();
    let y_fn = y_ir
        .functions
        .iter()
        .find(|f| f.name == "safe_yoda")
        .unwrap();
    let y_res = resolve_function_assumptions(y_fn, &y_ir, None);
    assert!(
        !y_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "Yoda guards must not emit SAT violations: {y_res:?}"
    );
    let unsat_preds: Vec<&str> = y_res
        .iter()
        .filter(|r| matches!(r.verdict, ResolutionVerdict::ProvenImpossible))
        .map(|r| r.predicate.as_str())
        .collect();
    for expected in [
        "idx >= 0 before slice",
        "idx2 >= 0 before slice",
        "divisor != 0",
        "len(xs) > 0",
        "len(ys) > 0",
        "len(zs) > 0",
    ] {
        assert!(
            unsat_preds.contains(&expected),
            "Yoda guard must explicitly prove `{expected}` UNSAT; got: {unsat_preds:?}"
        );
    }

    // Negative control: unguarded `s.find(":")` slice still triggers SAT violation.
    let py_unguarded = r#"
def bad_slice(s):
    idx = s.find(":")
    return s[:idx]
"#;
    let bad_ir = lower_source_file("src/bad_yoda.py", py_unguarded).unwrap();
    let bad_fn = bad_ir
        .functions
        .iter()
        .find(|f| f.name == "bad_slice")
        .unwrap();
    let bad_res = resolve_function_assumptions(bad_fn, &bad_ir, None);
    assert!(
        bad_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "unguarded find/slice must still emit SAT violation: {bad_res:?}"
    );

    // 2. S2 `SyntacticCallIndex` suppresses `all_const` when an unlowered callback passes a
    // different value (same behavior as per-candidate full-repo scan, in a single pass).
    let ts_cb = r#"
function helper(flag: boolean) {
    return flag ? 1 : 0;
}
export function run() {
    helper(false);
    helper(false);
    helper(false);
    setTimeout(() => { helper(true); }, 10);
}
"#;
    let (cb_cone, cb_srcs) = build_v06_test_cone(&[("src/cb.ts", ts_cb)]);
    let s2_hits = super::slop::analyze_cross_file_slop_with_sources(&cb_cone, Some(&cb_srcs));
    assert!(
        !s2_hits
            .iter()
            .any(|h| h.kind == super::slop::SlopKind::ConstantPlumbedParam
                && h.primary_function == "helper"),
        "SyntacticCallIndex must detect callback call `helper(true)` and suppress S2: {s2_hits:?}"
    );
    // Negative control: without the callback call, S2 still fires on the constant-plumbed flag.
    let ts_const_only = ts_cb.replace("setTimeout(() => { helper(true); }, 10);", "");
    let (co_cone, co_srcs) = build_v06_test_cone(&[("src/cb.ts", &ts_const_only)]);
    let s2_const_hits = super::slop::analyze_cross_file_slop_with_sources(&co_cone, Some(&co_srcs));
    assert!(
        s2_const_hits
            .iter()
            .any(|h| h.kind == super::slop::SlopKind::ConstantPlumbedParam
                && h.primary_function == "helper"),
        "constant-plumbed flag with 3 identical calls must still trigger S2: {s2_const_hits:?}"
    );
}

#[test]
fn slop_bloat_csc_and_delta_key_regressions() {
    use super::aar::detect_s6_dead_defensive_branches;
    use super::bloat::{detect_b1_control_flag_spaghetti, detect_procedural_bloat};
    use super::csc::compress_subsystem;
    use super::slop::{
        SlopKind, analyze_cross_file_slop_with_sources, detect_s7_single_impl_abstractions,
        detect_s9_scattered_helpers_with_sources, detect_s11_repeated_inline_blocks_capped,
    };
    use std::collections::HashSet;

    // 1. B1: boolean flags escaping via `return flag_a || flag_b || flag_c` must NOT trigger B1.
    let py_b1_return = r#"
def should_refresh(items, force, cache_miss, stale):
    a = False
    b = False
    c = False
    for item in items:
        if item > 10:
            a = True
        if item < 0:
            b = True
        if item == 42:
            c = True
    x1 = 1
    x2 = 2
    x3 = 3
    x4 = 4
    x5 = 5
    x6 = 6
    x7 = 7
    x8 = 8
    x9 = 9
    x10 = 10
    x11 = 11
    x12 = 12
    return a or b or c or force or cache_miss or stale
"#;
    let b1_ir = lower_source_file("src/b1.py", py_b1_return).unwrap();
    assert!(
        detect_b1_control_flag_spaghetti("src/b1.py", &b1_ir.functions[0]).is_none(),
        "boolean flags returning via `a or b or c` escape as data and must not fire B1"
    );

    // 2. B3: a class method named `split` / `push` elsewhere in the repo must NOT mask stdlib
    //    `split()` / `push()` calls inside a pure wheel-reinvention helper.
    let ts_b3_method = r#"
export class CustomBuffer {
    split(n: number) { return n; }
    push(x: number) { return x; }
    trim() { return ""; }
}
"#;
    let ts_b3_wheel = r#"
function parseCsvRow(input: string): string[] {
    const out: string[] = [];
    let cur = "";
    let inQuotes = false;
    let i = 0;
    while (i < input.length) {
        const ch = input.charAt(i);
        if (ch === "\"") {
            if (inQuotes && input.charAt(i + 1) === "\"") {
                cur = cur + "\"";
                i = i + 2;
                continue;
            }
            inQuotes = !inQuotes;
            i = i + 1;
            continue;
        }
        if (ch === "," && !inQuotes) {
            out.push(cur.trim());
            cur = "";
            i = i + 1;
            continue;
        }
        if (ch === "\r" && !inQuotes) {
            i = i + 1;
            continue;
        }
        if (ch === "\n" && !inQuotes) {
            out.push(cur.trim());
            cur = "";
            i = i + 1;
            continue;
        }
        cur = cur + ch;
        i = i + 1;
    }
    const tail = cur.trim();
    if (tail.length > 0) {
        out.push(tail);
    }
    return out;
}
"#;
    let (b3_cone, _) =
        build_v06_test_cone(&[("src/buf.ts", ts_b3_method), ("src/csv.ts", ts_b3_wheel)]);
    let b3_hits = detect_procedural_bloat(&b3_cone, &HashSet::new());
    assert!(
        b3_hits
            .iter()
            .any(|h| h.kind == SlopKind::WheelReinvention && h.primary_function == "parseCsvRow"),
        "CustomBuffer.push/trim must not suppress B3 on pure stdlib calls: {b3_hits:?}"
    );

    // 3. S9-Drift: single-line missing guard with high token Jaccard (> 0.94) MUST still surface
    //    when concrete asymmetric drift markers or throw_diff exist, AND shares `s9:helper:` key.
    let ts_drift_a = r#"
export function resolveSafePath(root: string, rel: string): string {
    const cleaned = rel.replace(/\\/g, "/").trim();
    const parts = cleaned.split("/").filter(Boolean);
    const out: string[] = [];
    for (const part of parts) {
        if (part === ".") continue;
        out.push(part);
    }
    const joined = out.join("/");
    return `${root}/${joined}`;
}
"#;
    let ts_drift_b = r#"
export function resolveSafePath(root: string, rel: string): string {
    const cleaned = rel.replace(/\\/g, "/").trim();
    const parts = cleaned.split("/").filter(Boolean);
    const out: string[] = [];
    for (const part of parts) {
        if (part === ".") continue;
        if (part === "..") throw new Error("traversal");
        out.push(part);
    }
    const joined = out.join("/");
    return `${root}/${joined}`;
}
"#;
    let (drift_cone, drift_srcs) =
        build_v06_test_cone(&[("src/a/path.ts", ts_drift_a), ("src/b/path.ts", ts_drift_b)]);
    let drift_hits = detect_s9_scattered_helpers_with_sources(&drift_cone, Some(&drift_srcs));
    let drift_hit = drift_hits
        .iter()
        .find(|h| h.kind == SlopKind::ScatteredHelper)
        .expect("high-overlap single-line missing guard must fire S9-Drift");
    assert!(
        drift_hit
            .cluster_key
            .as_deref()
            .is_some_and(|k| k.starts_with("s9:helper:")),
        "S9-Drift must share `s9:helper:` delta key prefix with 3+-copy S9: {:?}",
        drift_hit.cluster_key
    );

    // 4. S7 & S11 lexing:
    //    - `scan_brace_block_methods` counts `{`-opening method lines in abstract classes / traits.
    //    - TS `class Impl extends BaseAbstract implements OnlyIface` counts BOTH `BaseAbstract` and `OnlyIface`.
    //    - JS regex containing backtick `/\`/` does not mask subsequent declarations.
    //    - Rust `#[cfg(test)] fn helper()` does NOT truncate later production traits or S11 blocks.
    let ts_s7 = r#"
const TICK_RE = /`/;

abstract class BaseAbstract {
    abstract alpha(): void;
    beta(): number {
        return 1;
    }
}
interface OnlyIface {
    gamma(): string;
    delta(): number;
}
class ImplOne extends BaseAbstract implements OnlyIface {
    alpha(): void {}
    gamma(): string { return "a"; }
    delta(): number { return 1; }
}
class ImplTwo extends BaseAbstract {
    alpha(): void {}
}
"#;
    let (s7_cone, s7_srcs) = build_v06_test_cone(&[("src/s7.ts", ts_s7)]);
    let s7_hits = detect_s7_single_impl_abstractions(&s7_cone, &s7_srcs);
    assert!(
        !s7_hits.iter().any(|h| h.primary_function == "BaseAbstract"),
        "BaseAbstract has 2 impls (including `extends BaseAbstract implements OnlyIface`): {s7_hits:?}"
    );
    assert!(
        s7_hits.iter().any(|h| h.primary_function == "OnlyIface"),
        "OnlyIface has 1 impl and must be detected even after `/\\`/` regex literal: {s7_hits:?}"
    );

    let rs_cfg_fn = r#"
#[cfg(test)]
fn make_fixture() -> i32 { 42 }

pub(crate) trait InternalDriver {
    fn open(&self) -> i32 {
        1
    }
    fn close(&self) -> i32 {
        2
    }
}

struct RealDriver;
impl InternalDriver for RealDriver {
    fn open(&self) -> i32 { 1 }
    fn close(&self) -> i32 { 2 }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct FakeDriver;
    impl InternalDriver for FakeDriver {}
}
"#;
    let (rs_s7_cone, rs_s7_srcs) = build_v06_test_cone(&[("src/driver.rs", rs_cfg_fn)]);
    let rs_s7_hits = detect_s7_single_impl_abstractions(&rs_s7_cone, &rs_s7_srcs);
    assert!(
        rs_s7_hits.is_empty()
            || rs_s7_hits
                .iter()
                .all(|h| h.primary_function != "InternalDriver" || h.primary_line > 4),
        "production trait after `#[cfg(test)] fn` must be scanned: {rs_s7_hits:?}"
    );
    // Without the test impl, InternalDriver after `#[cfg(test)] fn` MUST be detected as single-impl!
    let rs_cfg_fn_one = rs_cfg_fn.replace("impl InternalDriver for FakeDriver {}", "");
    let (rs_one_cone, rs_one_srcs) = build_v06_test_cone(&[("src/driver.rs", &rs_cfg_fn_one)]);
    let rs_one_hits = detect_s7_single_impl_abstractions(&rs_one_cone, &rs_one_srcs);
    assert!(
        rs_one_hits
            .iter()
            .any(|h| h.primary_function == "InternalDriver"),
        "Rust trait with `{{` on method header after `#[cfg(test)] fn` must be detected by S7: {rs_one_hits:?}"
    );

    // 5. Distinct delta `cluster_key`s for S2 (two dead params in one fn) and S6 (two dead branches).
    let ts_s2_multi = r#"
function multiDead(x: number, deadA: boolean, deadB: boolean) {
    return x + 1;
}
export function callers() {
    multiDead(1, true, false);
    multiDead(2, true, false);
    multiDead(3, true, false);
}
"#;
    let (s2m_cone, s2m_srcs) = build_v06_test_cone(&[("src/s2m.ts", ts_s2_multi)]);
    let s2m_keys: HashSet<String> =
        analyze_cross_file_slop_with_sources(&s2m_cone, Some(&s2m_srcs))
            .into_iter()
            .filter(|h| h.kind == SlopKind::ConstantPlumbedParam)
            .map(|h| h.canonical_delta_key())
            .collect();
    assert_eq!(
        s2m_keys.len(),
        2,
        "two dead params on one function must produce distinct delta keys: {s2m_keys:?}"
    );

    let py_s6_multi = r#"
def two_dead(x):
    a = {"k": 1}
    if a is None:
        v1 = 1
        v2 = 2
        return v1 + v2
    b = {"m": 2}
    if b is None:
        w1 = 3
        w2 = 4
        return w1 + w2
    return x
"#;
    let s6m_ir = lower_source_file("src/s6m.py", py_s6_multi).unwrap();
    let s6m_hits = detect_s6_dead_defensive_branches(&s6m_ir.functions[0], &s6m_ir, None);
    let s6m_keys: HashSet<String> = s6m_hits.iter().map(|h| h.canonical_delta_key()).collect();
    assert_eq!(
        s6m_keys.len(),
        2,
        "two distinct S6 dead branches in one function must produce distinct delta keys: {s6m_keys:?}"
    );
    // Remapping `primary_file` (as `--since` does on `git mv`) MUST update S2 & S6 delta keys,
    // and inserting statements above an S6 branch MUST keep its `cluster_key` shift-invariant.
    let mut s6_renamed = s6m_hits[0].clone();
    s6_renamed.primary_file = "src/s6m_moved.py".to_string();
    assert!(
        s6_renamed
            .canonical_delta_key()
            .starts_with("src/s6m_moved.py::"),
        "S6 canonical_delta_key must follow remapped primary_file: {}",
        s6_renamed.canonical_delta_key()
    );
    let py_s6_shifted = py_s6_multi.replace(
        "def two_dead(x):\n",
        "def two_dead(x):\n    pad1 = 10\n    pad2 = pad1 + 1\n",
    );
    let s6s_ir = lower_source_file("src/s6m.py", &py_s6_shifted).unwrap();
    let s6s_keys: HashSet<String> =
        detect_s6_dead_defensive_branches(&s6s_ir.functions[0], &s6s_ir, None)
            .into_iter()
            .map(|h| h.canonical_delta_key())
            .collect();
    assert_eq!(
        s6m_keys, s6s_keys,
        "S6 canonical_delta_key must be invariant to statement/NodeId shifts above the branch"
    );

    // 6. S11 uncapped returns all matching clusters while default caps at 6.
    let mut s11_files: Vec<(String, String)> = Vec::new();
    for blk in 0..8 {
        let block = format!(
            "export function fn_{blk}(req_{blk}: any) {{\n\
               const a_{blk} = validateHeader_{blk}(req_{blk}.headers, \"token_{blk}\");\n\
               const b_{blk} = normalizePayload_{blk}(req_{blk}.body, a_{blk});\n\
               const c_{blk} = parseMetadata_{blk}(b_{blk}, \"mode_{blk}\");\n\
               const d_{blk} = enrichContext_{blk}(c_{blk}, req_{blk}.traceId);\n\
               const e_{blk} = auditDispatch_{blk}(d_{blk}, \"target_{blk}\");\n\
               const f_{blk} = serializeResult_{blk}(e_{blk}, true);\n\
               return finalizeResponse_{blk}(f_{blk}, 200);\n\
             }}\n"
        );
        for file_idx in 0..3 {
            s11_files.push((format!("packages/pkg_{blk}/f{file_idx}.ts"), block.clone()));
        }
    }
    let s11_refs: Vec<(&str, &str)> = s11_files
        .iter()
        .map(|(p, s)| (p.as_str(), s.as_str()))
        .collect();
    let (s11_cone, s11_srcs) = build_v06_test_cone(&s11_refs);
    let s11_uncapped = detect_s11_repeated_inline_blocks_capped(&s11_cone, &s11_srcs, None);
    let s11_capped = detect_s11_repeated_inline_blocks_capped(&s11_cone, &s11_srcs, Some(6));
    assert!(
        s11_uncapped.len() >= 7,
        "uncapped S11 must return >6 clusters for accurate --since delta: got {}",
        s11_uncapped.len()
    );
    assert_eq!(s11_capped.len(), 6);

    // 7. CSC e-graph inlining:
    //    (a) Preserves early guarded return before fallthrough return (`if cond: return A; return B`).
    //    (b) Never inlines `OtherClass.compute` when caller calls free `compute()`.
    let py_csc = r#"
def guarded_helper(flag, val):
    if flag:
        return val + 100
    return val + 1

def caller_guarded(flag, val):
    return guarded_helper(flag, val)

class OtherClass:
    def compute(self, x):
        return x + 1

def free_caller(x):
    return compute(x)
"#;
    let csc_ir = lower_source_file("src/csc_reg.py", py_csc).unwrap();
    let helper_fn = csc_ir
        .functions
        .iter()
        .find(|f| f.qual_name == "guarded_helper")
        .unwrap();
    let caller_fn = csc_ir
        .functions
        .iter()
        .find(|f| f.qual_name == "caller_guarded")
        .unwrap();
    let cert_guarded = compress_subsystem(caller_fn, &[helper_fn]);
    assert!(
        cert_guarded
            .inlined_wrappers
            .contains(&"guarded_helper".to_string()),
        "guarded_helper should be inlined"
    );
    assert!(
        cert_guarded.minimal_cost >= 6,
        "inlining early-return helper must preserve both branches in minimal_cost, not collapse to fallthrough: {cert_guarded:?}"
    );

    let other_method = csc_ir
        .functions
        .iter()
        .find(|f| f.qual_name == "OtherClass.compute")
        .unwrap();
    let free_caller = csc_ir
        .functions
        .iter()
        .find(|f| f.qual_name == "free_caller")
        .unwrap();
    let cert_mismatch = compress_subsystem(free_caller, &[other_method]);
    assert!(
        cert_mismatch.inlined_wrappers.is_empty(),
        "free call `compute(x)` must NOT inline `OtherClass.compute`: {cert_mismatch:?}"
    );
}

#[test]
fn aar_and_lowerer_soundness_regressions() {
    use super::aar::{ResolutionVerdict, resolve_function_assumptions};

    // 1. Arithmetic & bitwise domain: `5 - 5`, `a - b`, `a * b`, `~(-1)` must NOT default to
    //    `Bool(true)` (`[1, 1]`, `nonzero: true`).
    let py_arith = r#"
def sub_zero():
    d = 5 - 5
    return 10 / d

def sub_unknown(a, b):
    d = a - b
    return 10 / d

def bitnot_neg1():
    d = ~(-1)
    return 10 / d
"#;
    let arith_ir = lower_source_file("src/arith.py", py_arith).unwrap();
    let sub_zero = arith_ir
        .functions
        .iter()
        .find(|f| f.name == "sub_zero")
        .unwrap();
    let sub_zero_res = resolve_function_assumptions(sub_zero, &arith_ir, None);
    assert!(
        sub_zero_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "`5 - 5` division must produce ProvenViolated (not UNSAT Bool(true)): {sub_zero_res:?}"
    );
    let sub_unk = arith_ir
        .functions
        .iter()
        .find(|f| f.name == "sub_unknown")
        .unwrap();
    let sub_unk_res = resolve_function_assumptions(sub_unk, &arith_ir, None);
    assert!(
        !sub_unk_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
        "`a - b` division must NOT be falsely proven UNSAT: {sub_unk_res:?}"
    );
    let bitnot_fn = arith_ir
        .functions
        .iter()
        .find(|f| f.name == "bitnot_neg1")
        .unwrap();
    let bitnot_res = resolve_function_assumptions(bitnot_fn, &arith_ir, None);
    assert!(
        bitnot_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "`~(-1)` equals 0 and division must produce ProvenViolated: {bitnot_res:?}"
    );

    // 2. `UnprovenNonNull` vs `MustBeNonNull`: `if x is None: return x.name` on an unannotated
    //    param must NOT be pruned as UNSAT, while bare `return x.name` stays quiet (no FP).
    let py_null_branch = r#"
def deref_in_none_branch(x):
    if x is None:
        return x.name
    return "ok"

def bare_unannotated_param(x):
    return x.name
"#;
    let nb_ir = lower_source_file("src/nb.py", py_null_branch).unwrap();
    let bad_nb = nb_ir
        .functions
        .iter()
        .find(|f| f.name == "deref_in_none_branch")
        .unwrap();
    let bad_nb_res = resolve_function_assumptions(bad_nb, &nb_ir, None);
    assert!(
        bad_nb_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "`if x is None: return x.name` on unannotated param must be ProvenViolated: {bad_nb_res:?}"
    );
    let ok_nb = nb_ir
        .functions
        .iter()
        .find(|f| f.name == "bare_unannotated_param")
        .unwrap();
    let ok_nb_res = resolve_function_assumptions(ok_nb, &nb_ir, None);
    assert!(
        ok_nb_res
            .iter()
            .all(|r| matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
        "bare unannotated param deref must remain quiet (UnprovenNonNull): {ok_nb_res:?}"
    );

    // 3. Match / switch lowering must NOT fabricate `subject == arm_index` (which falsely proved
    //    `idx == 1` (`>= 0`) or `x == 1` (`!= 0`) in wildcard / `default:` arms at index 1).
    let ts_switch = r#"
export function sliceSwitch(s: string): string {
    const idx = s.indexOf(":");
    switch (idx) {
        case 0:
            return "";
        default:
            return s.slice(0, idx);
    }
}
"#;
    let sw_ir = lower_source_file("src/sw.ts", ts_switch).unwrap();
    let sw_res = resolve_function_assumptions(&sw_ir.functions[0], &sw_ir, None);
    assert!(
        sw_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "TS switch `default:` at index 1 must NOT fabricate `idx == 1` and hide -1 slice violation: {sw_res:?}"
    );

    let py_match = r#"
def slice_match(s: str) -> str:
    idx = s.find(":")
    match idx:
        case 0:
            return ""
        case _:
            return s[:idx]
"#;
    let pym_ir = lower_source_file("src/pym.py", py_match).unwrap();
    let pym_res = resolve_function_assumptions(&pym_ir.functions[0], &pym_ir, None);
    assert!(
        pym_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "Python `case _:` at index 1 must NOT fabricate `idx == 1` and hide -1 slice violation: {pym_res:?}"
    );

    let rs_match = r#"
pub fn unwrap_match() -> i64 {
    let opt: Option<i64> = None;
    match opt {
        Some(v) => v,
        None => opt.unwrap(),
    }
}
"#;
    let rsm_ir = lower_source_file("src/rsm.rs", rs_match).unwrap();
    assert!(
        !rsm_ir.functions[0].safety_checks.is_empty(),
        "Rust match unwrap must emit a DerefNonNull safety check"
    );
    let rsm_res = resolve_function_assumptions(&rsm_ir.functions[0], &rsm_ir, None);
    assert!(
        rsm_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "Rust `None => opt.unwrap()` arm at index 1 must NOT fabricate `opt == 1` and mark unwrap UNSAT: {rsm_res:?}"
    );

    // 4. Python loop 0-iteration pre-loop `None` / `-1` preservation: `before_env` must be
    //    snapshotted BEFORE `widen_py_loop_assigned_consts` so the 0-iteration `Gamma` branch
    //    preserves `Const(Null)` / `Const(Int(-1))` instead of `Unknown("loop_var:...")`.
    let py_loop_null = r#"
def zero_iter_bug(items):
    found = None
    for item in items:
        found = item
    return found.name

def zero_iter_guarded(items):
    found = None
    for item in items:
        found = item
    if found is not None:
        return found.name
    return ""

def while_zero_iter(cond):
    idx = -1
    while cond:
        idx = 2
    return idx
"#;
    let ln_ir = lower_source_file("src/loop_null.py", py_loop_null).unwrap();
    let ln_bug = ln_ir
        .functions
        .iter()
        .find(|f| f.name == "zero_iter_bug")
        .unwrap();
    assert!(
        ln_bug.nodes.iter().any(|n| {
            ln_bug.loop_exit_gammas.contains(&n.id)
                && matches!(
                    &n.op,
                    super::RvsdgOp::Gamma { else_val, .. }
                        if matches!(ln_bug.node(*else_val).op, super::RvsdgOp::Const(super::ConstVal::Null))
                )
        }),
        "for-loop exit Gamma must preserve pre-loop `Const(Null)` on 0-iteration branch"
    );
    let ln_bug_res = resolve_function_assumptions(ln_bug, &ln_ir, None);
    assert!(
        !ln_bug_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
        "0-iteration pre-loop `found = None` must NOT be falsely proven UNSAT after loop: {ln_bug_res:?}"
    );
    let ln_ok = ln_ir
        .functions
        .iter()
        .find(|f| f.name == "zero_iter_guarded")
        .unwrap();
    let ln_ok_res = resolve_function_assumptions(ln_ok, &ln_ir, None);
    assert!(
        ln_ok_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
        "guarded post-loop `if found is not None:` must remain ProvenImpossible: {ln_ok_res:?}"
    );
    let wh_fn = ln_ir
        .functions
        .iter()
        .find(|f| f.name == "while_zero_iter")
        .unwrap();
    assert!(
        wh_fn.nodes.iter().any(|n| {
            wh_fn.loop_exit_gammas.contains(&n.id)
                && matches!(
                    &n.op,
                    super::RvsdgOp::Gamma { else_val, .. }
                        if matches!(wh_fn.node(*else_val).op, super::RvsdgOp::Const(super::ConstVal::Int(-1)))
                )
        }),
        "while-loop exit Gamma must preserve pre-loop `Const(Int(-1))` on 0-iteration branch"
    );

    // 5. Scoped `class_nonnull_fields`: ClassA's constructor `self.alias = "ok"` must NOT
    //    suppress `d.get("alias").strip()` (`safe_default: true`), must NOT leak into ClassB,
    //    and must be invalidated if another method sets `self.alias = None`.
    let py_ctor = r#"
class ClassA:
    def __init__(self):
        self.alias = "ok"

class ClassReset:
    def __init__(self):
        self.token = "ok"
    def close(self):
        self.token = None

def read_dict(d):
    val = d.get("alias")
    return val.strip()
"#;
    let ctor_ir = lower_source_file("src/ctor.py", py_ctor).unwrap();
    assert!(
        ctor_ir
            .class_nonnull_fields
            .get("ClassA")
            .is_some_and(|fs| fs.iter().any(|f| f == "alias")),
        "ClassA.alias should be recorded as non-null"
    );
    assert!(
        !ctor_ir
            .class_nonnull_fields
            .get("ClassReset")
            .is_some_and(|fs| fs.iter().any(|f| f == "token")),
        "ClassReset.token nulled in `close()` must NOT remain in class_nonnull_fields"
    );
    let read_dict = ctor_ir
        .functions
        .iter()
        .find(|f| f.name == "read_dict")
        .unwrap();
    let rd_res = resolve_function_assumptions(read_dict, &ctor_ir, None);
    assert!(
        rd_res.iter().any(|r| {
            r.predicate.starts_with("val ")
                && matches!(r.verdict, ResolutionVerdict::AbductivelyOpen { .. })
        }),
        "ClassA.alias must NOT suppress `d.get('alias').strip()` (`safe_default: true`): {rd_res:?}"
    );

    // 6. Soundness regressions:
    //    (a) `i64::MAX + 1 - i64::MAX` must NOT saturate to 0 and emit a false div-by-zero SAT;
    //        `(1 << 62) * 4` must NOT saturate to i64::MAX (`nonzero: true`).
    //    (b) `ctor_guaranteed` must NEVER override explicit `MustBeNull` inside `if v is None:`.
    //    (c) Constructor RHS allowlist rejects calls (`os.getenv`), `?? null`, and TS arrow-method
    //        property initializers (`close = () => { this.token = null; }`).
    let py_overflow = r#"
def big_sub():
    a = 9223372036854775807
    b = a + 1
    d = b - a
    return 10 / d

def big_mul():
    a = 4611686018427387904
    d = a * 4
    return 10 / d

class EnvConfig:
    def __init__(self, key):
        self.val = getenv(key)
        self.fixed = "ok"
    def bad_read(self):
        v = self.val
        if v is None:
            return v.strip()
        return v
    def bad_fixed(self):
        f = self.fixed
        if f is None:
            return f.strip()
        return f
"#;
    let ov_ir = lower_source_file("src/ov.py", py_overflow).unwrap();
    let big_sub = ov_ir
        .functions
        .iter()
        .find(|f| f.name == "big_sub")
        .unwrap();
    let big_sub_res = resolve_function_assumptions(big_sub, &ov_ir, None);
    assert!(
        !big_sub_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "`i64::MAX + 1 - i64::MAX` must NOT saturate to 0 and fire ProvenViolated: {big_sub_res:?}"
    );
    let big_mul = ov_ir
        .functions
        .iter()
        .find(|f| f.name == "big_mul")
        .unwrap();
    let big_mul_res = resolve_function_assumptions(big_mul, &ov_ir, None);
    assert!(
        !big_mul_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
        "`(1 << 62) * 4` overflows i64 and must NOT saturate to nonzero UNSAT: {big_mul_res:?}"
    );
    assert!(
        !ov_ir
            .class_nonnull_fields
            .get("EnvConfig")
            .is_some_and(|fs| fs.iter().any(|f| f == "val")),
        "unmodeled call `getenv(key)` must NOT be recorded in class_nonnull_fields"
    );
    assert!(
        ov_ir
            .class_nonnull_fields
            .get("EnvConfig")
            .is_some_and(|fs| fs.iter().any(|f| f == "fixed")),
        "EnvConfig.fixed must be recorded in class_nonnull_fields so bad_fixed proves ctor_guaranteed cannot override MustBeNull"
    );
    let bad_read = ov_ir
        .functions
        .iter()
        .find(|f| f.qual_name == "EnvConfig.bad_read")
        .unwrap();
    let bad_read_res = resolve_function_assumptions(bad_read, &ov_ir, None);
    assert!(
        bad_read_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "`if v is None: return v.strip()` must produce ProvenViolated: {bad_read_res:?}"
    );
    let bad_fixed = ov_ir
        .functions
        .iter()
        .find(|f| f.qual_name == "EnvConfig.bad_fixed")
        .unwrap();
    let bad_fixed_res = resolve_function_assumptions(bad_fixed, &ov_ir, None);
    assert!(
        bad_fixed_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "ctor_guaranteed must NEVER override explicit MustBeNull inside `if f is None:`: {bad_fixed_res:?}"
    );

    let ts_arrow_reset = r#"
export class TokenHolder {
    token: string | null;
    val: string | null;
    a: string | null;
    b: string | null;
    c: string | null;
    d: string | null;
    e: string | null;
    loopField: string | null;
    constructor(m: Map<string, string>, xs: string[]) {
        this.token = "ok";
        this.a = "ok";
        this.b = "ok";
        this.c = "ok";
        this.d = "ok";
        this.e &&= "ok";
        this.val = m.get("k") ?? null;
        for (const x of xs) {
            this.loopField = "ok";
        }
    }
    close = () => {
        do {
            this.token = null;
        } while (false);
    };
    castClose = (() => {
        this.a = null;
    }) as () => void;
    asyncClose = async () => {
        await Promise.resolve(() => {
            this.b = null;
        });
    };
    delClose = () => {
        delete this.c;
    };
    register(onExit: (cb: () => void) => void) {
        onExit(() => {
            this.d = null;
        });
    }
}
"#;
    let ts_ar_ir = lower_source_file("src/holder.ts", ts_arrow_reset).unwrap();
    assert!(
        !ts_ar_ir.class_nonnull_fields.contains_key("TokenHolder"),
        "all nullable/mutated/deleted/loop/&&= TS class fields must be excluded from class_nonnull_fields: {:?}",
        ts_ar_ir.class_nonnull_fields
    );

    let py_del = r#"
class DelHolder:
    def __init__(self):
        self.conn = "ok"
    def drop(self):
        del self.conn
"#;
    let py_del_ir = lower_source_file("src/del_holder.py", py_del).unwrap();
    assert!(
        !py_del_ir.class_nonnull_fields.contains_key("DelHolder"),
        "`del self.conn` must exclude `conn` from class_nonnull_fields: {:?}",
        py_del_ir.class_nonnull_fields
    );
}

#[test]
fn core_static_analysis_soundness_regressions() {
    use super::RvsdgOp;
    use super::aar::{ResolutionVerdict, resolve_function_assumptions};
    use super::csc::compress_subsystem;
    use super::summaries::{FunctionSummary, OutcomeFact};

    // 1. Conditional `raise` in void helper or `for`-loop must NOT be classified as `AlwaysThrows`,
    //    and method `controller.abort()` must NOT match a free `abort()` function.
    let cond_throw_py = r#"
def validate_positive(n: int) -> None:
    if n < 0:
        raise ValueError("negative")

def loop_throw(xs) -> None:
    for x in xs:
        raise ValueError(str(x))

def abort() -> None:
    raise RuntimeError("abort")

def handler(x: object | None, n: int, controller):
    if x is None:
        validate_positive(n)
    a = x.name
    y = None
    if n > 0:
        controller.abort()
    return a, y
"#;
    let ir = lower_source_file("validate.py", cond_throw_py).unwrap();
    let val_sum = FunctionSummary::from_rvsdg(&ir.functions[0]);
    assert!(
        !val_sum.outcomes.contains(&OutcomeFact::AlwaysThrows),
        "conditional raise must not be AlwaysThrows: {:?}",
        val_sum.outcomes
    );
    let loop_sum = FunctionSummary::from_rvsdg(&ir.functions[1]);
    assert!(
        !loop_sum.outcomes.contains(&OutcomeFact::AlwaysThrows),
        "for-loop raise must not be AlwaysThrows: {:?}",
        loop_sum.outcomes
    );
    let abort_sum = FunctionSummary::from_rvsdg(&ir.functions[2]);
    assert!(
        abort_sum.outcomes.contains(&OutcomeFact::AlwaysThrows),
        "unconditional raise must still be AlwaysThrows: {:?}",
        abort_sum.outcomes
    );
    let handler_res = resolve_function_assumptions(&ir.functions[3], &ir, None);
    assert!(
        handler_res.iter().any(|r| {
            r.predicate.contains("x") && !matches!(r.verdict, ResolutionVerdict::ProvenImpossible)
        }),
        "x.name after conditional validate_positive must NOT be proved impossible: {handler_res:?}"
    );

    // 2. `if ... elif ... return` (Python) and `if ... else if ... return` (TS) must preserve
    //    early-exit guards from `elif` / `else if`.
    let py_elif = r#"
def split_prefix(s: str, skip: bool):
    idx = s.find(":")
    if skip:
        return ""
    elif idx == -1:
        return s
    return s[:idx]
"#;
    let py_elif_ir = lower_source_file("elif.py", py_elif).unwrap();
    let py_elif_res = resolve_function_assumptions(&py_elif_ir.functions[0], &py_elif_ir, None);
    assert!(
        !py_elif_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "elif idx == -1 early return must guard s[:idx]: {py_elif_res:?}"
    );

    let ts_elseif = r#"
function splitPrefix(s: string, skip: boolean): string {
    const idx = s.indexOf(":");
    if (skip) {
        return "";
    } else if (idx === -1) {
        return s;
    }
    return s.slice(0, idx);
}
"#;
    let ts_elseif_ir = lower_source_file("elseif.ts", ts_elseif).unwrap();
    let ts_elseif_res =
        resolve_function_assumptions(&ts_elseif_ir.functions[0], &ts_elseif_ir, None);
    assert!(
        !ts_elseif_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "else if idx === -1 early return must guard s.slice(0, idx): {ts_elseif_res:?}"
    );

    // 3. Bitwise/shift operators must NOT lower to `BinOp::Add`.
    let py_bit = r#"
def bit_ops():
    safe_div = 10 / ((-2) & 2)
    zero_div = 10 / (1 ^ 1)
    if (1 << 3) == 8:
        bad = 1 / 0
    return safe_div, zero_div
"#;
    let py_bit_ir = lower_source_file("bit.py", py_bit).unwrap();
    let py_bit_res = resolve_function_assumptions(&py_bit_ir.functions[0], &py_bit_ir, None);
    let violated_lines: Vec<usize> = py_bit_res
        .iter()
        .filter(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. }))
        .map(|r| r.line)
        .collect();
    assert!(
        !violated_lines.contains(&3),
        "10 / ((-2) & 2) == 10 / 2 must NOT be flagged as div-by-zero: {py_bit_res:?}"
    );
    assert!(
        violated_lines.contains(&4),
        "10 / (1 ^ 1) == 10 / 0 must be flagged as div-by-zero: {py_bit_res:?}"
    );
    assert!(
        violated_lines.contains(&6),
        "if (1 << 3) == 8 must be reachable (not UNSAT): {py_bit_res:?}"
    );

    // 4. Python chained comparisons (`len(s) > idx >= 0`) must preserve all comparators.
    let py_chain = r#"
def slice_chained(s: str):
    idx = s.find(":")
    if len(s) > idx >= 0:
        return s[:idx]
    return s
"#;
    let py_chain_ir = lower_source_file("chain.py", py_chain).unwrap();
    let py_chain_res = resolve_function_assumptions(&py_chain_ir.functions[0], &py_chain_ir, None);
    assert!(
        !py_chain_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "chained `len(s) > idx >= 0` must guard s[:idx]: {py_chain_res:?}"
    );

    // 5. JS/TS strict `=== undefined` must NOT render a subsequent `=== null` branch UNSAT.
    let ts_strict = r#"
function checkNullAfterUndef(arg: { name: string } | null | undefined): string {
    if (arg === undefined) return "undef";
    if (arg === null) {
        const x = null;
        return x.name;
    }
    return arg.name;
}
"#;
    let ts_strict_ir = lower_source_file("strict.ts", ts_strict).unwrap();
    let ts_strict_res =
        resolve_function_assumptions(&ts_strict_ir.functions[0], &ts_strict_ir, None);
    assert!(
        ts_strict_res.iter().any(|r| {
            r.line == 6 && matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })
        }),
        "branch `if (arg === null)` after `if (arg === undefined) return` must stay reachable: {ts_strict_res:?}"
    );

    // 6. Float-safe `refine_int_cmp`: `0 < p < 1` must NOT become UNSAT, and `x < 0` sets nonzero.
    let py_float = r#"
def float_band(p: float, neg: float):
    if p > 0 and p < 1:
        bad = 1 / 0
    if neg < 0:
        ok = 1 / neg
    return 0
"#;
    let py_float_ir = lower_source_file("flt.py", py_float).unwrap();
    let py_float_res = resolve_function_assumptions(&py_float_ir.functions[0], &py_float_ir, None);
    assert!(
        py_float_res
            .iter()
            .any(|r| r.line == 4 && matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "float branch `0 < p < 1` must stay reachable: {py_float_res:?}"
    );
    assert!(
        py_float_res
            .iter()
            .any(|r| r.line == 6 && matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
        "`neg < 0` must prove `1 / neg` safe: {py_float_res:?}"
    );

    // 7. `ResourceLeak`: mutating an attribute on `conn` (`conn.row_factory = ...`) is NOT ownership transfer.
    let py_leak = r#"
def query_rows(db_path: str, bad: bool):
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    if bad:
        return []
    rows = conn.execute("SELECT 1").fetchall()
    conn.close()
    return rows
"#;
    let py_leak_ir = lower_source_file("db.py", py_leak).unwrap();
    let py_leak_res = resolve_function_assumptions(&py_leak_ir.functions[0], &py_leak_ir, None);
    assert!(
        py_leak_res.iter().any(|r| {
            r.predicate.contains("connect")
                && !matches!(r.verdict, ResolutionVerdict::ProvenImpossible)
        }),
        "conn.row_factory assignment must NOT suppress ResourceLeak: {py_leak_res:?}"
    );

    // 8. TS missing constructs (`export default class`, class arrow field, `do..while`, `LabeledStatement`,
    //    `arr?.length` optionality, and `x!.prop` non-null assertion).
    let ts_constructs = r#"
export default class Widget {
    run = (arr: string[] | null, flag: boolean, x: { prop: { sub: string } } | null) => {
        const n = arr?.length;
        const bad = n.toFixed();
        const ok = x!.prop.sub;
        let step = 0;
        outer: do {
            step += flag ? 1 : 2;
        } while (step < 1);
        return [bad, ok, step];
    };
}
"#;
    let ts_c_ir = lower_source_file("widget.ts", ts_constructs).unwrap();
    assert!(
        ts_c_ir
            .functions
            .iter()
            .any(|f| f.qual_name == "Widget.run"),
        "export default class + arrow field must be lowered: {:?}",
        ts_c_ir
            .functions
            .iter()
            .map(|f| &f.qual_name)
            .collect::<Vec<_>>()
    );
    let run_fn = ts_c_ir
        .functions
        .iter()
        .find(|f| f.qual_name == "Widget.run")
        .unwrap();
    let run_sum = FunctionSummary::from_rvsdg(run_fn);
    assert!(
        run_sum.param_interferes[1],
        "param used only inside labeled `do..while` must interfere: {:?}",
        run_sum.param_interferes
    );
    let run_res = resolve_function_assumptions(run_fn, &ts_c_ir, None);
    assert!(
        run_res
            .iter()
            .any(|r| { r.line == 5 && !matches!(r.verdict, ResolutionVerdict::ProvenImpossible) }),
        "`arr?.length` followed by `n.toFixed()` must not be proved non-null: {run_res:?}"
    );
    assert!(
        !run_res
            .iter()
            .any(|r| r.line == 6 && !matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
        "`x!.prop.sub` must not falsely mark `x!.prop` as nullable: {run_res:?}"
    );

    // 9. Rust early-exit `if`, `match` excluding `return` arms, `if let None`, and enum `match` scrutinee binding.
    let rs_sound = r#"
enum Mode { A, B }
fn rust_soundness(opt: Option<i32>, opt2: Option<i32>, m: Mode, out: &mut i32) -> i32 {
    if opt.is_none() {
        return 0;
    }
    let a = opt.unwrap();
    if let None = opt2 {
        return a;
    }
    let b = opt2.unwrap();
    let c = match a > 0 {
        true => Some(a + b),
        false => return 0,
    };
    let d = c.unwrap();
    match m {
        Mode::A => { *out += 1; }
        Mode::B => { *out += 2; }
    }
    d
}
"#;
    let rs_ir = lower_source_file("sound.rs", rs_sound).unwrap();
    let rs_fn = &rs_ir.functions[0];
    let rs_res = resolve_function_assumptions(rs_fn, &rs_ir, None);
    assert!(
        !rs_res
            .iter()
            .any(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
        "guarded Rust unwraps (is_none return, if let None return, match return arm) must be UNSAT: {rs_res:?}"
    );
    let rs_sum = FunctionSummary::from_rvsdg(rs_fn);
    assert!(
        rs_sum.param_interferes[2],
        "enum param `m` matched for side effects must interfere (no S2 FP): {:?}",
        rs_sum.param_interferes
    );

    // 10. `ValueFact::join` preserves concrete null witness, default string param doesn't pin `str_tags`,
    //     and `py_annotation_is_nullable` handles `list[str | None]` vs `typing.Optional[str]`.
    let py_misc = r#"
import typing
VALID_MODES = {"fast": 1, "slow": 2}

def concrete_null_join(flag: bool):
    x = None
    if flag:
        x = fetch_user()
    return x.name

def default_str_key(mode: str = "fast"):
    return VALID_MODES[mode]

def annotations_check(xs: list[str | None], opt: typing.Optional[str]):
    return xs.append("a"), opt.strip()
"#;
    let py_misc_ir = lower_source_file("misc.py", py_misc).unwrap();
    let join_res = resolve_function_assumptions(&py_misc_ir.functions[0], &py_misc_ir, None);
    assert!(
        join_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "concrete `x = None; if flag: x = fetch_user(); x.name` must remain ProvenViolated: {join_res:?}"
    );
    let def_res = resolve_function_assumptions(&py_misc_ir.functions[1], &py_misc_ir, None);
    assert!(
        def_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::AbductivelyOpen { .. })),
        "default string param `mode='fast'` must NOT prove VALID_MODES[mode] impossible: {def_res:?}"
    );
    let ann_fn = &py_misc_ir.functions[2];
    let xs_nullable = matches!(
        ann_fn.node(ann_fn.params[0]).op,
        RvsdgOp::Param {
            type_nullable: true,
            ..
        }
    );
    let opt_nullable = matches!(
        ann_fn.node(ann_fn.params[1]).op,
        RvsdgOp::Param {
            type_nullable: true,
            ..
        }
    );
    assert!(
        !xs_nullable,
        "`list[str | None]` must NOT be marked nullable"
    );
    assert!(
        opt_nullable,
        "`typing.Optional[str]` MUST be marked nullable"
    );

    // 11. CSC soundness: `{ a: 1, ...overrides }.a` must NOT deforest to `1`, and `x !== x` must NOT fold.
    let ts_csc = r#"
function spreadAndNan(overrides: { a?: number }, x: number): [number, boolean] {
    const obj = { a: 1, ...overrides };
    const isNan = x !== x;
    return [obj.a, isNan];
}
"#;
    let ts_csc_ir = lower_source_file("csc_sound.ts", ts_csc).unwrap();
    let csc_res = compress_subsystem(&ts_csc_ir.functions[0], &[]);
    assert!(
        !csc_res.proof_steps.iter().any(|s| s.rule == "R2_DEFOREST"),
        "trailing spread must block R2_DEFOREST: {:?}",
        csc_res.proof_steps
    );
    assert!(
        !csc_res
            .proof_steps
            .iter()
            .any(|s| s.rule == "R3_CONTRADICTION"),
        "NaN check `x !== x` must not fold to false: {:?}",
        csc_res.proof_steps
    );

    // 12. `FunctionSummary::is_pure` must detect side-effecting calls inside branches.
    let py_impure = r#"
def maybe_log(flag: bool) -> int:
    if flag:
        log_event("hi")
    return 1
"#;
    let py_imp_ir = lower_source_file("impure.py", py_impure).unwrap();
    let imp_sum = FunctionSummary::from_rvsdg(&py_imp_ir.functions[0]);
    assert!(
        !imp_sum.is_pure,
        "function with side-effecting call inside branch must not be pure"
    );
}

#[test]
fn core_static_analysis_soundness_round2_regressions() {
    // 1. Single strict guard narrows `null`-only / `undefined`-only bindings and typed params.
    let ts_single_strict = r#"
function singleStrictNull(flag: boolean): string {
    let strongest: { alg: string } | null = null;
    if (flag) {
        strongest = { alg: "rs256" };
    }
    if (strongest !== null) {
        return strongest.alg;
    }
    return "none";
}

function singleStrictUndef(flag: boolean): string {
    let picked: { alg: string } | undefined;
    if (flag) {
        picked = { alg: "hs256" };
    }
    if (picked !== undefined) {
        return picked.alg;
    }
    return "none";
}

function typedNullableParam(x: { alg: string } | null): string {
    if (x !== null) {
        return x.alg;
    }
    return "none";
}
"#;
    let ts_ss_ir = lower_source_file("single_strict.ts", ts_single_strict).unwrap();
    for f in &ts_ss_ir.functions {
        let res = resolve_function_assumptions(f, &ts_ss_ir, None);
        assert!(
            !res.iter()
                .any(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
            "single strict guard in `{}` must prove deref safe: {res:?}",
            f.name
        );
    }

    // 2. `pc_implies_cond` correlates `if (x !== null) out = ...; if (x === null) return; out.a`.
    let ts_corr = r#"
function correlatedStrict(x: { v: number } | null): number {
    let out: { a: number } | null = null;
    if (x !== null) {
        out = { a: x.v };
    }
    if (x === null) {
        return 0;
    }
    return out.a;
}
"#;
    let ts_corr_ir = lower_source_file("corr.ts", ts_corr).unwrap();
    let ts_corr_res = resolve_function_assumptions(&ts_corr_ir.functions[0], &ts_corr_ir, None);
    assert!(
        !ts_corr_res
            .iter()
            .any(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
        "correlated strict `x !== null` / `x === null` must prove `out.a` safe: {ts_corr_res:?}"
    );

    // 3. `a?.b !== null` must NOT guard `a`, while `if (arr?.length)` and `if (arr?.length > 0)` must guard `arr`.
    let ts_opt = r#"
function optStrictNullDoesNotGuard(a: { b: { c: number } } | null): number {
    if (a?.b !== null) {
        return a.b.c;
    }
    return 0;
}

function optLenGuards(arr: number[] | null): number[] {
    if (arr?.length) {
        return arr.slice(0);
    }
    return [];
}

function optLenGtZeroGuards(arr: number[] | null): number[] {
    if (arr?.length > 0) {
        return arr.slice(0);
    }
    return [];
}
"#;
    let ts_opt_ir = lower_source_file("opt_guard.ts", ts_opt).unwrap();
    let res_bad = resolve_function_assumptions(&ts_opt_ir.functions[0], &ts_opt_ir, None);
    assert!(
        res_bad
            .iter()
            .any(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
        "`a?.b !== null` is true when `a === null` (undefined !== null) and must NOT guard `a`: {res_bad:?}"
    );
    for idx in [1usize, 2] {
        let res_ok = resolve_function_assumptions(&ts_opt_ir.functions[idx], &ts_opt_ir, None);
        assert!(
            !res_ok.is_empty(),
            "`{}` must emit a DerefNonNull safety check on `arr.slice(0)`",
            ts_opt_ir.functions[idx].name
        );
        assert!(
            !res_ok
                .iter()
                .any(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
            "`{}` with `arr?.length` guard must prove `arr.slice(0)` safe: {res_ok:?}",
            ts_opt_ir.functions[idx].name
        );
    }

    // 4. `isDefined(x)` (`x !== undefined`) must NOT emit `GuardsParamNonNull`, while
    //    `typeof x === "object" && x !== null` MUST emit `GuardsParamNonNull`.
    let ts_guards = r#"
function isDefined(x: unknown): boolean {
    return x !== undefined;
}
function isObj(x: unknown): boolean {
    return typeof x === "object" && x !== null;
}
"#;
    let ts_g_ir = lower_source_file("guards.ts", ts_guards).unwrap();
    let is_def_sum = FunctionSummary::from_rvsdg(&ts_g_ir.functions[0]);
    assert!(
        !is_def_sum
            .outcomes
            .iter()
            .any(|f| matches!(f, super::summaries::OutcomeFact::GuardsParamNonNull(0))),
        "`x !== undefined` alone must NOT emit GuardsParamNonNull: {:?}",
        is_def_sum.outcomes
    );
    let is_obj_sum = FunctionSummary::from_rvsdg(&ts_g_ir.functions[1]);
    assert!(
        is_obj_sum
            .outcomes
            .iter()
            .any(|f| matches!(f, super::summaries::OutcomeFact::GuardsParamNonNull(0))),
        "`typeof x === 'object' && x !== null` MUST emit GuardsParamNonNull: {:?}",
        is_obj_sum.outcomes
    );

    // 5. Shift overflow (`2 << 63` in Python), TS unsigned shift `(-1) >>> 1`, and negative `Pow`.
    let py_shift = r#"
def py_shift_and_pow():
    safe = 10 / (2 << 63)
    p = 2 ** -1
    if p > 0 and p < 1:
        bad = 1 / 0
    return safe
"#;
    let py_sh_ir = lower_source_file("shift_pow.py", py_shift).unwrap();
    let py_sh_res = resolve_function_assumptions(&py_sh_ir.functions[0], &py_sh_ir, None);
    assert!(
        !py_sh_res
            .iter()
            .any(|r| r.line == 3 && matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "Python `10 / (2 << 63)` must NOT wrap to 0 and trigger div-by-zero: {py_sh_res:?}"
    );
    assert!(
        py_sh_res
            .iter()
            .any(|r| r.line == 6 && matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "Python `2 ** -1` must not be tagged integer (0 < 0.5 < 1 stays reachable): {py_sh_res:?}"
    );

    let ts_ushr = r#"
function tsUnsignedShift(): number {
    if (((-1) >>> 1) > 0) {
        const x: { a: number } | null = null;
        return x.a;
    }
    return 0;
}
"#;
    let ts_ushr_ir = lower_source_file("ushr.ts", ts_ushr).unwrap();
    let ts_ushr_res = resolve_function_assumptions(&ts_ushr_ir.functions[0], &ts_ushr_ir, None);
    assert!(
        ts_ushr_res
            .iter()
            .any(|r| r.line == 5 && matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "TS `((-1) >>> 1) > 0` must be true/reachable: {ts_ushr_res:?}"
    );

    // 6. Labeled-block `break` (TS & Rust) and Python `contextlib.suppress` must NOT terminate the function.
    let ts_lbl = r#"
function labeledBreakDoesNotExit(x: { a: number } | null): number {
    if (x === null) {
        done: {
            break done;
        }
    }
    return x.a;
}
"#;
    let ts_lbl_ir = lower_source_file("lbl.ts", ts_lbl).unwrap();
    let ts_lbl_res = resolve_function_assumptions(&ts_lbl_ir.functions[0], &ts_lbl_ir, None);
    assert!(
        ts_lbl_res
            .iter()
            .any(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
        "labeled block `break done;` falls through and must NOT guard `x.a`: {ts_lbl_res:?}"
    );

    let rs_lbl = r#"
fn rust_labeled_break(opt: Option<i32>) -> i32 {
    if opt.is_none() {
        'blk: {
            break 'blk;
        }
    }
    opt.unwrap()
}
"#;
    let rs_lbl_ir = lower_source_file("lbl.rs", rs_lbl).unwrap();
    let rs_lbl_res = resolve_function_assumptions(&rs_lbl_ir.functions[0], &rs_lbl_ir, None);
    assert!(
        rs_lbl_res
            .iter()
            .any(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
        "Rust labeled block `break 'blk;` falls through and must NOT guard `opt.unwrap()`: {rs_lbl_res:?}"
    );

    let py_sup = r#"
import contextlib
def suppressed_raise(x: dict | None):
    if x is None:
        with contextlib.suppress(ValueError):
            raise ValueError("ignored")
    return x["k"]
"#;
    let py_sup_ir = lower_source_file("sup.py", py_sup).unwrap();
    let py_sup_res = resolve_function_assumptions(&py_sup_ir.functions[0], &py_sup_ir, None);
    assert!(
        py_sup_res
            .iter()
            .any(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
        "`with contextlib.suppress(...)` catches raise and must NOT prove `x['k']` safe: {py_sup_res:?}"
    );

    // 7. Rust refutable `if let Err(MyErr::NotFound)` / `if let Some(0)` must NOT prove full None/Some elimination.
    let rs_refut = r#"
enum MyErr { NotFound, Other }
fn refutable_if_let(res: Result<i32, MyErr>, opt: Option<i32>) -> i32 {
    if let Err(MyErr::NotFound) = res {
        return 0;
    }
    let a = res.unwrap();
    if let Some(0) = opt {
        return a;
    }
    let b = opt.unwrap();
    a + b
}
"#;
    let rs_ref_ir = lower_source_file("refut.rs", rs_refut).unwrap();
    let rs_ref_res = resolve_function_assumptions(&rs_ref_ir.functions[0], &rs_ref_ir, None);
    let open_or_sat = rs_ref_res
        .iter()
        .filter(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible))
        .count();
    assert!(
        open_or_sat >= 2,
        "both `res.unwrap()` and `opt.unwrap()` must remain unguarded after refutable `if let`: {rs_ref_res:?}"
    );

    // 8. Rust `match` excluding returning arm from `merged_env`.
    let rs_match_env = r#"
fn match_mut_env(x: Option<i32>) -> i32 {
    let mut y: Option<i32> = None;
    match x {
        Some(v) => { y = Some(v); }
        None => return 0,
    }
    y.unwrap()
}
"#;
    let rs_me_ir = lower_source_file("match_env.rs", rs_match_env).unwrap();
    let rs_me_res = resolve_function_assumptions(&rs_me_ir.functions[0], &rs_me_ir, None);
    assert!(
        !rs_me_res
            .iter()
            .any(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
        "terminating `None => return 0` arm must be excluded from `merged_env` so `y.unwrap()` is safe: {rs_me_res:?}"
    );

    // 9. CSC soundness: variadic/unknown-kwarg calls not inlined, R2_DEFOREST stops at computed `[k]`,
    //    and R3_CONST_BRANCH does not fold when branch effects diverge.
    let py_var = r#"
def helper(a, *args, **kwargs):
    return a + len(args)

def caller(x, y, z):
    return helper(x, y, z)
"#;
    let py_var_ir = lower_source_file("var_csc.py", py_var).unwrap();
    let var_csc = compress_subsystem(&py_var_ir.functions[1], &[&py_var_ir.functions[0]]);
    assert!(
        !var_csc
            .proof_steps
            .iter()
            .any(|s| s.rule.starts_with("R1_INLINE")),
        "variadic helper must NOT be inlined by R1_INLINE: {:?}",
        var_csc.proof_steps
    );

    let ts_dyn = r#"
function computedProp(k: string): number {
    const obj = { a: 1, [k]: 2 };
    return obj.a;
}
"#;
    let ts_dyn_ir = lower_source_file("dyn_csc.ts", ts_dyn).unwrap();
    let dyn_csc = compress_subsystem(&ts_dyn_ir.functions[0], &[]);
    assert!(
        !dyn_csc.proof_steps.iter().any(|s| s.rule == "R2_DEFOREST"),
        "computed key `[k]: 2` after `a: 1` must block R2_DEFOREST: {:?}",
        dyn_csc.proof_steps
    );

    // 10. Rust `super::` resolution for non-`mod.rs` files.
    let tmp = std::env::temp_dir().join(format!("sniff_rs_super_resolve_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("src/engine")).unwrap();
    std::fs::write(tmp.join("src/engine/aar.rs"), "use super::summaries;\n").unwrap();
    std::fs::write(tmp.join("src/engine/summaries.rs"), "pub fn f() {}\n").unwrap();
    let resolved = super::summaries::resolve_import_to_repo_file(
        &tmp,
        "src/engine/aar.rs",
        "rust",
        "super::summaries",
    );
    let _ = std::fs::remove_dir_all(&tmp);
    assert_eq!(
        resolved.as_deref(),
        Some("src/engine/summaries.rs"),
        "Rust `super::summaries` from `src/engine/aar.rs` must resolve to sibling `src/engine/summaries.rs`"
    );

    // 11. Single strict guard on `UnprovenNonNull` joined with `null` or `undefined` (non-literal `obj`),
    //     while wrong-kind guard (`x !== undefined` when `x = null`) still flags `ProvenViolated`.
    let ts_unproven_strict = r#"
function nullJoinUnproven(flag: boolean, obj: { a: string }): string {
    let x: { a: string } | null = null;
    if (flag) {
        x = obj;
    }
    if (x !== null) {
        return x.a;
    }
    return "";
}

function undefJoinUnproven(flag: boolean, obj: { a: string }): string {
    let x: { a: string } | undefined;
    if (flag) {
        x = obj;
    }
    if (x !== undefined) {
        return x.a;
    }
    return "";
}

function wrongStrictGuardStillFlags(flag: boolean, obj: { a: string }): string {
    let x: { a: string } | null = null;
    if (flag) {
        x = obj;
    }
    if (x !== undefined) {
        return x.a;
    }
    return "";
}
"#;
    let ts_us_ir = lower_source_file("unproven_strict.ts", ts_unproven_strict).unwrap();
    for idx in [0usize, 1] {
        let res = resolve_function_assumptions(&ts_us_ir.functions[idx], &ts_us_ir, None);
        assert!(
            !res.is_empty()
                && res
                    .iter()
                    .all(|r| matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
            "`{}` must narrow `UnprovenNonNull | null/undefined` safely on matching strict guard: {res:?}",
            ts_us_ir.functions[idx].name
        );
    }
    let res_wrong = resolve_function_assumptions(&ts_us_ir.functions[2], &ts_us_ir, None);
    assert!(
        res_wrong
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "`x !== undefined` must NOT silence `x = null` dereference: {res_wrong:?}"
    );

    // 12. `!isUndefined(x)` must NOT eliminate `x === null` branch or prove `x.a` safe on `T | null | undefined`.
    let ts_is_undef = r#"
function checkIsUndefinedHelper(x: { a: number } | null | undefined): number {
    if (isUndefined(x)) return 0;
    if (x === null) {
        const z: { b: number } | null = null;
        return z.b;
    }
    return x.a;
}
"#;
    let ts_iu_ir = lower_source_file("is_undef.ts", ts_is_undef).unwrap();
    let ts_iu_res = resolve_function_assumptions(&ts_iu_ir.functions[0], &ts_iu_ir, None);
    assert!(
        ts_iu_res
            .iter()
            .any(|r| r.line == 6 && matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "`if (x === null)` after `if (isUndefined(x)) return` must stay reachable: {ts_iu_res:?}"
    );

    // 13. Conditional labeled `break` before `return` (TS & Rust) and `with contextlib.suppress` before `return` (Python)
    //     must NOT prove branch termination.
    let ts_cond_brk = r#"
function condBreakBeforeReturn(c: boolean, x: { a: number } | null): number {
    if (x === null) {
        done: {
            if (c) break done;
            return 0;
        }
    }
    return x.a;
}
"#;
    let ts_cb_ir = lower_source_file("cond_brk.ts", ts_cond_brk).unwrap();
    let ts_cb_res = resolve_function_assumptions(&ts_cb_ir.functions[0], &ts_cb_ir, None);
    assert!(
        ts_cb_res
            .iter()
            .any(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
        "conditional `break done;` before `return 0;` can fall through and must NOT guard `x.a`: {ts_cb_res:?}"
    );

    let rs_cond_brk = r#"
fn rust_cond_break_before_return(c: bool, opt: Option<i32>) -> i32 {
    if opt.is_none() {
        'blk: {
            if c {
                break 'blk;
            }
            return 0;
        }
    }
    opt.unwrap()
}
"#;
    let rs_cb_ir = lower_source_file("cond_brk.rs", rs_cond_brk).unwrap();
    let rs_cb_res = resolve_function_assumptions(&rs_cb_ir.functions[0], &rs_cb_ir, None);
    assert!(
        rs_cb_res
            .iter()
            .any(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
        "Rust conditional `break 'blk;` before `return 0;` can fall through: {rs_cb_res:?}"
    );

    let py_sup_ret = r#"
import contextlib
def suppressed_call_before_return(x: dict | None):
    if x is None:
        with contextlib.suppress(ValueError):
            might_raise()
            return 0
    return x["k"]
"#;
    let py_sr_ir = lower_source_file("sup_ret.py", py_sup_ret).unwrap();
    let py_sr_res = resolve_function_assumptions(&py_sr_ir.functions[0], &py_sr_ir, None);
    assert!(
        py_sr_res
            .iter()
            .any(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
        "`with contextlib.suppress` before `return 0` can fall through on exception: {py_sr_res:?}"
    );

    // 14. TS `switch` fallthrough (`case null: case undefined:`) must NOT push `IsUndefined(x)`
    //     and mark nested `if (x === null)` UNSAT.
    let ts_sw_ft = r#"
function switchFallthroughNullUndef(x: { a: number } | null | undefined): number {
    switch (x) {
        case null:
        case undefined:
            if (x === null) {
                const bad: { b: number } | null = null;
                return bad.b;
            }
            return 0;
        default:
            return x.a;
    }
}
"#;
    let ts_sw_ir = lower_source_file("sw_ft.ts", ts_sw_ft).unwrap();
    let ts_sw_res = resolve_function_assumptions(&ts_sw_ir.functions[0], &ts_sw_ir, None);
    assert!(
        ts_sw_res
            .iter()
            .any(|r| r.line == 8 && matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "`case null: case undefined:` must keep `if (x === null)` reachable: {ts_sw_res:?}"
    );
    assert!(
        !ts_sw_res
            .iter()
            .any(|r| r.line == 12 && !matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
        "`default:` after `case null: case undefined: return 0;` must prove `x.a` safe: {ts_sw_res:?}"
    );

    // 15. Float `p >= -1 and p != -1` must NOT upgrade `lo` to `0` (`x > p` can still be `0`).
    let py_flt_ne = r#"
def float_ne_neg1(p: float, x: float):
    if p >= -1 and p != -1:
        if x > p:
            return 1 / x
    return 0
"#;
    let py_fne_ir = lower_source_file("flt_ne.py", py_flt_ne).unwrap();
    let py_fne_res = resolve_function_assumptions(&py_fne_ir.functions[0], &py_fne_ir, None);
    assert!(
        !py_fne_res
            .iter()
            .any(|r| r.line == 5 && matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
        "float `p >= -1 and p != -1` allows `p = -0.5, x = 0` so `1 / x` must NOT be ProvenImpossible: {py_fne_res:?}"
    );

    // 16. Rust closure `return None;` must NOT pollute the enclosing function's `return_nodes` / `CanReturnNull`.
    let rs_cl = r#"
fn outer_non_null() -> Option<i32> {
    let _cb = || -> Option<i32> {
        return None;
    };
    Some(42)
}
"#;
    let rs_cl_ir = lower_source_file("rs_closure.rs", rs_cl).unwrap();
    let rs_cl_sum = FunctionSummary::from_rvsdg(&rs_cl_ir.functions[0]);
    assert!(
        !rs_cl_sum
            .outcomes
            .iter()
            .any(|o| matches!(o, super::summaries::OutcomeFact::CanReturnNull)),
        "closure `return None;` must NOT leak `CanReturnNull` into enclosing Rust function: {:?}",
        rs_cl_sum.outcomes
    );

    // 17. Truthiness narrowing (`if (flag && a)`) must keep `ValueFact` nullish flags in sync
    //     so joining with `null` and checking `if (x !== null)` does not false-positive!
    let ts_sync = r#"
function pickWhenTruthy(flag: boolean, a: { prop: number } | null | undefined): number {
    let x: { prop: number } | null = null;
    if (flag && a) {
        x = a;
    }
    if (x !== null) {
        return x.prop;
    }
    return 0;
}
"#;
    let ts_sync_ir = lower_source_file("sync_truthy.ts", ts_sync).unwrap();
    let ts_sync_res = resolve_function_assumptions(&ts_sync_ir.functions[0], &ts_sync_ir, None);
    assert!(
        !ts_sync_res.is_empty()
            && ts_sync_res
                .iter()
                .all(|r| matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
        "`if (flag && a) x = a; if (x !== null) return x.prop;` must be safe: {ts_sync_res:?}"
    );

    // 18. JS `f(x = undefined)` and TS `g(x?: unknown)` must NOT mark `if (x === null)` UNSAT.
    let ts_def_undef = r#"
function fDefUndef(x = undefined) {
    if (x === null) {
        const bad: { a: number } | null = null;
        return bad.a;
    }
    return 0;
}

function gOptUnknown(x?: unknown) {
    if (x === null) {
        const bad: { a: number } | null = null;
        return bad.a;
    }
    return 0;
}
"#;
    let ts_du_ir = lower_source_file("def_undef.ts", ts_def_undef).unwrap();
    for idx in [0usize, 1] {
        let res = resolve_function_assumptions(&ts_du_ir.functions[idx], &ts_du_ir, None);
        assert!(
            res.iter()
                .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
            "`{}` must keep `if (x === null)` reachable (not UNSAT): {res:?}",
            ts_du_ir.functions[idx].name
        );
    }

    // 19. Labeled-block exit must not leak `path_conds` or drop break-path `env` (TS & Rust).
    let ts_lbl_leak = r#"
function leakAfterLabel(x: { a: number } | null): number {
    done: {
        if (x === null) break done;
        return 0;
    }
    return x.a;
}

function droppedBreakEnv(flag: boolean): number {
    let x: { a: number } | null = null;
    done: {
        if (flag) break done;
        x = { a: 1 };
    }
    return x.a;
}
"#;
    let ts_ll_ir = lower_source_file("lbl_leak.ts", ts_lbl_leak).unwrap();
    for idx in [0usize, 1] {
        let res = resolve_function_assumptions(&ts_ll_ir.functions[idx], &ts_ll_ir, None);
        assert!(
            res.iter()
                .any(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
            "TS `{}` must NOT falsely prove `x.a` safe after labeled break: {res:?}",
            ts_ll_ir.functions[idx].name
        );
    }

    let rs_lbl_leak = r#"
fn leak_after_label(opt: Option<i32>) -> i32 {
    'blk: {
        if opt.is_none() {
            break 'blk;
        }
        return 0;
    }
    opt.unwrap()
}

fn dropped_break_env(flag: bool) -> i32 {
    let mut x: Option<i32> = None;
    'blk: {
        if flag {
            break 'blk;
        }
        x = Some(1);
    }
    x.unwrap()
}
"#;
    let rs_ll_ir = lower_source_file("lbl_leak.rs", rs_lbl_leak).unwrap();
    for idx in [0usize, 1] {
        let res = resolve_function_assumptions(&rs_ll_ir.functions[idx], &rs_ll_ir, None);
        assert!(
            res.iter()
                .any(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
            "Rust `{}` must NOT falsely prove `.unwrap()` safe after labeled break: {res:?}",
            rs_ll_ir.functions[idx].name
        );
    }

    // 20. TS `switch` case with conditional `break` before `return` must preserve break-out env.
    let ts_sw_brk = r#"
function switchCondBreakBeforeReturn(tag: number, cond: boolean): number {
    let x: { a: number } | null = null;
    switch (tag) {
        case 1:
            if (cond) break;
            return 0;
        default:
            x = { a: 1 };
            break;
    }
    return x.a;
}
"#;
    let ts_sb_ir = lower_source_file("sw_brk.ts", ts_sw_brk).unwrap();
    let ts_sb_res = resolve_function_assumptions(&ts_sb_ir.functions[0], &ts_sb_ir, None);
    assert!(
        ts_sb_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "TS `case 1: if (cond) break; return 0;` must preserve `x = null` break path: {ts_sb_res:?}"
    );

    // 21. Break-site environment & value precision for labeled blocks, labeled loops, and switch cases.
    let ts_break_prec = r#"
function pickObjLabel(flag: boolean): number {
    let x: { a: number } | null = null;
    done: {
        if (flag) {
            x = { a: 1 };
            break done;
        }
        x = { a: 2 };
    }
    return x.a;
}

function pickOrReturnLabel(flag: boolean): number {
    let x: { a: number } | null = null;
    done: {
        if (flag) {
            x = { a: 1 };
            break done;
        }
        return 0;
    }
    return x.a;
}

function findInMatrixLabeledLoop(rows: any[][]): number {
    let found: { prop: number } | null = null;
    outer: for (const row of rows) {
        for (const cell of row) {
            if (cell) {
                found = cell;
                break outer;
            }
        }
    }
    return found.prop;
}

function blockScopedSwitch(tag: number): number {
    let x: { a: number } | null = null;
    switch (tag) {
        case 1: {
            const v = 1;
            x = { a: v };
            break;
        }
        default: {
            x = { a: 2 };
            break;
        }
    }
    return x.a;
}

function switchAssignBeforeBreak(tag: number, cond: boolean): number {
    let x: { a: number } | null = null;
    switch (tag) {
        case 1:
            if (cond) {
                x = { a: 1 };
                break;
            }
            x = { a: 2 };
            break;
        default:
            x = { a: 3 };
            break;
    }
    return x.a;
}

function switchAssignBeforeBreakThenReturn(tag: number, cond: boolean): number {
    let x: { a: number } | null = null;
    switch (tag) {
        case 1:
            if (cond) {
                x = { a: 1 };
                break;
            }
            return 0;
        default:
            return 0;
    }
    return x.a;
}
"#;
    let ts_bp_ir = lower_source_file("break_prec.ts", ts_break_prec).unwrap();
    for idx in [0usize, 1, 3, 4, 5] {
        let res = resolve_function_assumptions(&ts_bp_ir.functions[idx], &ts_bp_ir, None);
        assert!(
            !res.is_empty()
                && res
                    .iter()
                    .all(|r| matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
            "TS `{}` must preserve break-site non-null assignment without false SAT: {res:?}",
            ts_bp_ir.functions[idx].name
        );
    }
    let mat_res = resolve_function_assumptions(&ts_bp_ir.functions[2], &ts_bp_ir, None);
    assert!(
        !mat_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "labeled loop `outer: for ... break outer;` must NOT bypass loop_exit_gammas into false SAT: {mat_res:?}"
    );

    let rs_break_prec = r#"
fn pick_val_label(flag: bool) -> i32 {
    let mut x: Option<i32> = None;
    'blk: {
        if flag {
            x = Some(1);
            break 'blk;
        }
        x = Some(2);
    }
    x.unwrap()
}

fn pick_or_return_label(flag: bool) -> i32 {
    let mut x: Option<i32> = None;
    'blk: {
        if flag {
            x = Some(1);
            break 'blk;
        }
        return 0;
    }
    x.unwrap()
}

fn val_from_label_none(flag: bool) -> i32 {
    let x: Option<i32> = 'blk: {
        if flag {
            break 'blk None;
        }
        Some(1)
    };
    x.unwrap()
}
"#;
    let rs_bp_ir = lower_source_file("break_prec.rs", rs_break_prec).unwrap();
    for idx in [0usize, 1] {
        let res = resolve_function_assumptions(&rs_bp_ir.functions[idx], &rs_bp_ir, None);
        assert!(
            !res.is_empty()
                && res
                    .iter()
                    .all(|r| matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
            "Rust `{}` must preserve break-site non-null assignment without false SAT: {res:?}",
            rs_bp_ir.functions[idx].name
        );
    }
    let rs_val_res = resolve_function_assumptions(&rs_bp_ir.functions[2], &rs_bp_ir, None);
    assert!(
        rs_val_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "Rust value-bearing `break 'blk None;` must be caught as ProvenViolated: {rs_val_res:?}"
    );

    // 22. Multi-branch Gamma merge soundness (no erased middle exits, no outer-guard/nested collisions,
    //     and no guarded Rust match-arm erasure).
    let rs_multi_merge = r#"
fn bad_labeled_block_three_exits(a: bool, b: bool) -> i32 {
    let val = 'blk: {
        if a {
            break 'blk Some(1);
        }
        if b {
            break 'blk None;
        }
        Some(2)
    };
    val.unwrap()
}

fn bad_guarded_match(opt: Option<i32>, a: bool) -> i32 {
    let res = match opt {
        Some(_) if a => None,
        Some(v) => Some(v),
        None => Some(0),
    };
    res.unwrap()
}
"#;
    let rs_mm_ir = lower_source_file("multi_merge.rs", rs_multi_merge).unwrap();
    for idx in [0usize, 1] {
        let res = resolve_function_assumptions(&rs_mm_ir.functions[idx], &rs_mm_ir, None);
        assert!(
            res.iter()
                .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
            "Rust `{}` must preserve middle/guarded None branch as ProvenViolated: {res:?}",
            rs_mm_ir.functions[idx].name
        );
    }

    let ts_multi_merge = r#"
function badSwitchUnderGuard(k: number): number {
    if (k > 5) {
        let x: { a: number } | null = null;
        switch (k) {
            case 6:
                x = null;
                break;
            default:
                x = { a: 1 };
                break;
        }
        return x.a;
    }
    return 0;
}

function badNestedLabeledBlocks(a: boolean, b: boolean): number {
    let x: { a: number } | null = null;
    outer: {
        inner: {
            if (a) {
                x = null;
                break inner;
            }
            x = { a: 1 };
        }
        if (b) {
            x = { a: 2 };
            break outer;
        }
    }
    return x.a;
}
"#;
    let ts_mm_ir = lower_source_file("multi_merge.ts", ts_multi_merge).unwrap();
    for idx in [0usize, 1] {
        let res = resolve_function_assumptions(&ts_mm_ir.functions[idx], &ts_mm_ir, None);
        assert!(
            res.iter()
                .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
            "TS `{}` must not erase surviving branch under outer guard or nested label: {res:?}",
            ts_mm_ir.functions[idx].name
        );
    }

    let py_multi_merge = r#"
def bad_match_three_arms(k):
    x = {"a": 1}
    match k:
        case 1:
            x = {"a": 1}
        case 2:
            x = None
        case _:
            x = {"a": 3}
    return x.a

def bad_try_two_excepts():
    x = {"a": 1}
    try:
        x = {"a": 1}
    except ValueError:
        x = None
    except KeyError:
        x = {"a": 2}
    return x.a

def bad_match_under_truthy_guard(k):
    x = {"a": 1}
    if k:
        match k:
            case 1:
                x = {"a": 1}
            case _:
                x = None
        return x.a
    return 0
"#;
    let py_mm_ir = lower_source_file("multi_merge.py", py_multi_merge).unwrap();
    for idx in [0usize, 1, 2] {
        let res = resolve_function_assumptions(&py_mm_ir.functions[idx], &py_mm_ir, None);
        assert!(
            res.iter()
                .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
            "Python `{}` must not erase middle match/except or guarded match arm: {res:?}",
            py_mm_ir.functions[idx].name
        );
    }

    // 23. Rust refutable match arms, distinct `if let` patterns, and nested `try`/`with` partial Gammas
    //     must never collide or erase null paths!
    let rs_r6 = r#"
pub fn bad_nested_pat_match(opt: Option<i32>) -> i32 {
    let res = match opt {
        Some(0) => None,
        Some(v) => Some(v),
        None => Some(0),
    };
    res.unwrap()
}

pub fn bad_two_if_lets(x: Option<i32>) -> i32 {
    let mut out: Option<i32> = None;
    if let Some(0) = x {
        out = Some(1);
    }
    if let Some(1) = x {
        return out.unwrap();
    }
    0
}
"#;
    let rs_r6_ir = lower_source_file("r6_rust.rs", rs_r6).unwrap();
    for idx in [0usize, 1] {
        let res = resolve_function_assumptions(&rs_r6_ir.functions[idx], &rs_r6_ir, None);
        assert!(
            res.iter()
                .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
            "Rust `{}` must preserve None path as ProvenViolated: {res:?}",
            rs_r6_ir.functions[idx].name
        );
    }

    let ts_nested_try = r#"
function nestedTry(): number {
    let x: { a: number } | null = null;
    try {
        try {
            mightThrow();
            x = { a: 1 };
        } catch (e) {
            return x.a;
        }
    } catch (e2) {}
    return 0;
}
"#;
    let ts_nt_ir = lower_source_file("nested_try.ts", ts_nested_try).unwrap();
    let ts_nt_res = resolve_function_assumptions(&ts_nt_ir.functions[0], &ts_nt_ir, None);
    assert!(
        ts_nt_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "TS nested `try` must preserve pre-try `null` inside inner `catch`: {ts_nt_res:?}"
    );

    let py_nested_try = r#"
def nested_try():
    x = None
    try:
        try:
            might_throw()
            x = {"a": 1}
        except ValueError:
            return x.a
    except Exception:
        pass
    return 0
"#;
    let py_nt_ir = lower_source_file("nested_try.py", py_nested_try).unwrap();
    let py_nt_res = resolve_function_assumptions(&py_nt_ir.functions[0], &py_nt_ir, None);
    assert!(
        py_nt_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "Python nested `try` must preserve pre-try `None` inside inner `except`: {py_nt_res:?}"
    );

    // 24. Rust `while let` and `if let` chains must lower refutable patterns through unique
    //     `let_pat_{N}` predicates instead of bare `scrut` (which falsely marks `scrut` non-null
    //     and collides across distinct patterns).
    let rs_let_cond = r#"
pub fn while_let_err(res: Result<i32, i32>) -> i32 {
    while let Err(0) = res {
        return res.unwrap();
    }
    0
}

pub fn two_while_lets(x: Option<i32>) -> i32 {
    let mut out: Option<i32> = None;
    while let Some(0) = x {
        out = Some(1);
    }
    while let Some(1) = x {
        return out.unwrap();
    }
    0
}

pub fn if_let_chain_err(res: Result<i32, i32>, flag: bool) -> i32 {
    if let Err(0) = res && flag {
        return res.unwrap();
    }
    0
}
"#;
    let rs_lc_ir = lower_source_file("let_cond.rs", rs_let_cond).unwrap();
    for idx in [0usize, 2] {
        let res = resolve_function_assumptions(&rs_lc_ir.functions[idx], &rs_lc_ir, None);
        assert!(
            res.iter()
                .any(|r| !matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
            "Rust `{}` must report unguarded `.unwrap()` (not ProvenImpossible): {res:?}",
            rs_lc_ir.functions[idx].name
        );
    }
    let res_two_wl = resolve_function_assumptions(&rs_lc_ir.functions[1], &rs_lc_ir, None);
    assert!(
        !res_two_wl
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
        "Rust `two_while_lets` must NOT collide on bare `x` and falsely prove `out.unwrap()` ProvenImpossible: {res_two_wl:?}"
    );

    // 25. Python `BoolOp`/`IfExp` and TS `LogicalExpression`/`ConditionalExpression` must merge
    //     branch mutations back into `env` via `Gamma` (preserving both guarded walrus/assignment
    //     safety and unguarded conditional null assignments).
    let py_expr_env = r#"
def parse_tag(cond, data):
    val = None
    if cond and (val := data.get("tag")):
        return val.strip()
    return ""

def parse_tag_chained(cond, data):
    val = None
    if cond and (val := data.get("tag")) and val.startswith("x"):
        return val.strip()
    return ""

def conditional_null(cond):
    x = {"a": 1}
    _ = cond and (x := None)
    return x.a

def ifexp_null(cond):
    x = {"a": 1}
    _ = (x := None) if cond else (x := {"a": 2})
    return x.a
"#;
    let py_ee_ir = lower_source_file("expr_env.py", py_expr_env).unwrap();
    for idx in [0usize, 1] {
        let res = resolve_function_assumptions(&py_ee_ir.functions[idx], &py_ee_ir, None);
        assert!(
            !res.is_empty()
                && res
                    .iter()
                    .all(|r| matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
            "Python `{}` walrus inside `and` must prove `val` safe: {res:?}",
            py_ee_ir.functions[idx].name
        );
    }
    for idx in [2usize, 3] {
        let res = resolve_function_assumptions(&py_ee_ir.functions[idx], &py_ee_ir, None);
        assert!(
            res.iter()
                .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
            "Python `{}` conditional `x := None` must be caught as ProvenViolated: {res:?}",
            py_ee_ir.functions[idx].name
        );
    }

    let ts_expr_env = r#"
function parseMatch(cond: boolean, text: string): string {
    let m: RegExpExecArray | null = null;
    if (cond && (m = /foo/.exec(text))) {
        return m.input;
    }
    return "";
}

function conditionalNull(cond: boolean): number {
    let x: { a: number } | null = { a: 1 };
    cond && (x = null);
    return x.a;
}

function ternaryNull(cond: boolean): number {
    let x: { a: number } | null = { a: 1 };
    const _ = cond ? (x = null) : (x = { a: 2 });
    return x.a;
}
"#;
    let ts_ee_ir = lower_source_file("expr_env.ts", ts_expr_env).unwrap();
    let res_pm = resolve_function_assumptions(&ts_ee_ir.functions[0], &ts_ee_ir, None);
    assert!(
        !res_pm.is_empty()
            && res_pm
                .iter()
                .all(|r| matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
        "TS `if (cond && (m = ...)) return m.input;` must prove `m` safe: {res_pm:?}"
    );
    for idx in [1usize, 2] {
        let res = resolve_function_assumptions(&ts_ee_ir.functions[idx], &ts_ee_ir, None);
        assert!(
            res.iter()
                .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
            "TS `{}` conditional `x = null` must be caught as ProvenViolated: {res:?}",
            ts_ee_ir.functions[idx].name
        );
    }

    // 26. TS outer/module-level bindings assigned inside `||`/`??`/`&&`/`?:` must NOT synthesize
    //     a fake `Const(Undefined)` witness, and Rust `&&`/`||` must short-circuit with `PathCond`
    //     + `Gamma` env merging.
    let ts_outer_singleton = r#"
let telemetrySingleton: { loggerAttached: boolean } | undefined;
export function getTelemetry() {
    telemetrySingleton || (telemetrySingleton = { loggerAttached: false });
    return telemetrySingleton.loggerAttached;
}
export function getTelemetryNullish() {
    telemetrySingleton ?? (telemetrySingleton = { loggerAttached: false });
    return telemetrySingleton.loggerAttached;
}
let state = { count: 0 };
export function maybeReset(flag: boolean) {
    flag && (state = { count: 1 });
    return state.count;
}
export function maybeResetTernary(flag: boolean) {
    flag ? (state = { count: 1 }) : 0;
    return state.count;
}
"#;
    let ts_os_ir = lower_source_file("outer_singleton.ts", ts_outer_singleton).unwrap();
    for f in &ts_os_ir.functions {
        let res = resolve_function_assumptions(f, &ts_os_ir, None);
        assert!(
            !res.iter()
                .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
            "TS `{}` outer/module binding must NOT emit false ProvenViolated SAT: {res:?}",
            f.name
        );
    }

    let rs_short_circuit = r#"
pub fn safe_and_unwrap(flag: bool) -> i32 {
    let mut opt: Option<i32> = None;
    if flag {
        opt = Some(1);
    }
    if opt.is_some() && opt.unwrap() > 0 {
        return 1;
    }
    0
}

pub fn safe_or_unwrap(flag: bool) -> i32 {
    let mut opt: Option<i32> = None;
    if flag {
        opt = Some(1);
    }
    if opt.is_none() || opt.unwrap() > 0 {
        return 1;
    }
    0
}

pub fn bad_short_circuit_assign(flag: bool) -> i32 {
    let mut x: Option<i32> = None;
    let _ = flag && {
        x = Some(1);
        true
    };
    x.unwrap()
}
"#;
    let rs_sc_ir = lower_source_file("rs_sc.rs", rs_short_circuit).unwrap();
    for idx in [0usize, 1] {
        let res = resolve_function_assumptions(&rs_sc_ir.functions[idx], &rs_sc_ir, None);
        assert!(
            !res.is_empty()
                && res
                    .iter()
                    .all(|r| matches!(r.verdict, ResolutionVerdict::ProvenImpossible)),
            "Rust `{}` short-circuit guarded `.unwrap()` must be ProvenImpossible: {res:?}",
            rs_sc_ir.functions[idx].name
        );
    }
    let res_bad_sc = resolve_function_assumptions(&rs_sc_ir.functions[2], &rs_sc_ir, None);
    assert!(
        res_bad_sc
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "Rust `flag && {{ x = Some(1); true }}; x.unwrap()` must be ProvenViolated: {res_bad_sc:?}"
    );

    // 27. TS `try/catch` reassigning an outer/module-level binding must NOT synthesize `Const(Null)`
    //     on the `catch` path and falsely report `ProvenViolated` SAT.
    let ts_try_outer = r#"
let client = { send(msg: string) { return msg; } };

export function reconnect() {
    try {
        client = connectNewClient();
    } catch (err) {
        console.error(err);
    }
    return client.send("ping");
}
"#;
    let ts_to_ir = lower_source_file("try_outer.ts", ts_try_outer).unwrap();
    let ts_to_res = resolve_function_assumptions(&ts_to_ir.functions[0], &ts_to_ir, None);
    assert!(
        !ts_to_res
            .iter()
            .any(|r| matches!(r.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "TS `try {{ client = connectNewClient(); }} catch ... return client.send(...)` must NOT emit false SAT: {ts_to_res:?}"
    );
}

#[test]
fn slop_and_bloat_precision_regressions() {
    use super::bloat::{
        detect_b1_control_flag_spaghetti, detect_b2_mixed_concerns, detect_b3_wheel_reinvention,
    };
    use super::slop::{
        SlopKind, analyze_cross_file_slop_with_sources, compute_multiline_string_mask,
        detect_s4_dead_internal_helpers, detect_s7_single_impl_abstractions,
        detect_s9_scattered_helpers_with_sources, extract_source_drift_markers,
        normalize_logic_for_drift_eq,
    };
    use std::collections::{BTreeMap, HashMap, HashSet};
    use std::path::PathBuf;

    let empty_cone = || LocalConeIndex {
        repo_root: PathBuf::from("."),
        files: BTreeMap::new(),
        summaries: HashMap::new(),
        call_edges: Vec::new(),
        files_indexed: 0,
        elapsed_ms: 0,
    };

    // 1. TS spread `fn(...args)` and Python `*args` unpacking must suppress S2 constant-param FPs
    //    EVEN when the parameter has a default value (`strict = true` / `strict=True`).
    //    First verify the positive control (without spread/`*args`) DOES fire S2!
    let ts_spread_helper = r#"
/**
 * Multi-line JSDoc above function to also verify `strip_comments_for_body_hash`
 * preserves line numbers for S2's `SyntacticCallIndex`.
 */
function formatMessage(prefix: string, body: string, strict: boolean = true) {
    if (strict) {
        return `[STRICT] ${prefix}: ${body}`;
    }
    return `${prefix}: ${body}`;
}
"#;
    let ts_no_spread_callers = r#"
export function c1() { return formatMessage("a", "x", true); }
export function c2() { return formatMessage("b", "y", true); }
export function c3() { return formatMessage("c", "z", true); }
export function c4() { return formatMessage("d", "w"); }
"#;
    let ts_with_spread_callers = r#"
export function c1() { return formatMessage("a", "x", true); }
export function c2() { return formatMessage("b", "y", true); }
export function c3() { return formatMessage("c", "z", true); }
export function c4(args: [string, string, boolean]) { return formatMessage(...args); }
"#;
    let mut cone_ts_pos = empty_cone();
    let mut src_ts_pos = HashMap::new();
    for (p, s) in [
        ("src/helper.ts", ts_spread_helper),
        ("src/callers.ts", ts_no_spread_callers),
    ] {
        cone_ts_pos
            .files
            .insert(p.to_string(), lower_source_file(p, s).unwrap());
        src_ts_pos.insert(p.to_string(), s.to_string());
    }
    let s2_ts_pos = analyze_cross_file_slop_with_sources(&cone_ts_pos, Some(&src_ts_pos));
    assert!(
        s2_ts_pos
            .iter()
            .any(|c| c.kind == SlopKind::ConstantPlumbedParam
                && c.primary_function == "formatMessage"),
        "Positive control: TS `formatMessage` without spread must trigger S2 (including after JSDoc): {s2_ts_pos:?}"
    );

    let mut cone_ts_spread = empty_cone();
    let mut src_ts_spread = HashMap::new();
    for (p, s) in [
        ("src/helper.ts", ts_spread_helper),
        ("src/callers.ts", ts_with_spread_callers),
    ] {
        cone_ts_spread
            .files
            .insert(p.to_string(), lower_source_file(p, s).unwrap());
        src_ts_spread.insert(p.to_string(), s.to_string());
    }
    let s2_ts_spread = analyze_cross_file_slop_with_sources(&cone_ts_spread, Some(&src_ts_spread));
    assert!(
        !s2_ts_spread
            .iter()
            .any(|c| c.kind == SlopKind::ConstantPlumbedParam
                && c.primary_function == "formatMessage"),
        "TS spread call `formatMessage(...args)` must suppress S2 constant-param even with default `strict = true`: {s2_ts_spread:?}"
    );

    let py_star_helper = r#"
def _render_note(prefix, body, strict=True):
    if strict:
        return f"[STRICT] {prefix}: {body}"
    return f"{prefix}: {body}"
"#;
    let py_no_star_callers = r#"
def c1(): return _render_note("a", "x", True)
def c2(): return _render_note("b", "y", True)
def c3(): return _render_note("c", "z", True)
def c4(): return _render_note("d", "w")
"#;
    let py_with_star_callers = r#"
def c1(): return _render_note("a", "x", True)
def c2(): return _render_note("b", "y", True)
def c3(): return _render_note("c", "z", True)
def c4(args): return _render_note(*args)
"#;
    let mut cone_py_pos = empty_cone();
    let mut src_py_pos = HashMap::new();
    for (p, s) in [
        ("pkg/helper.py", py_star_helper),
        ("pkg/callers.py", py_no_star_callers),
    ] {
        cone_py_pos
            .files
            .insert(p.to_string(), lower_source_file(p, s).unwrap());
        src_py_pos.insert(p.to_string(), s.to_string());
    }
    let s2_py_pos = analyze_cross_file_slop_with_sources(&cone_py_pos, Some(&src_py_pos));
    assert!(
        s2_py_pos
            .iter()
            .any(|c| c.kind == SlopKind::ConstantPlumbedParam
                && c.primary_function == "_render_note"),
        "Positive control: Python `_render_note` without `*args` must trigger S2: {s2_py_pos:?}"
    );

    let mut cone_py_star = empty_cone();
    let mut src_py_star = HashMap::new();
    for (p, s) in [
        ("pkg/helper.py", py_star_helper),
        ("pkg/callers.py", py_with_star_callers),
    ] {
        cone_py_star
            .files
            .insert(p.to_string(), lower_source_file(p, s).unwrap());
        src_py_star.insert(p.to_string(), s.to_string());
    }
    let s2_py_star = analyze_cross_file_slop_with_sources(&cone_py_star, Some(&src_py_star));
    assert!(
        !s2_py_star
            .iter()
            .any(|c| c.kind == SlopKind::ConstantPlumbedParam
                && c.primary_function == "_render_note"),
        "Python `*args` call must suppress S2 constant-param even with default `strict=True`: {s2_py_star:?}"
    );

    // 2. Polyglot same-name functions in TS + Python must NOT collide in S1 or S2.
    let poly_files = vec![
        (
            "web/util.ts",
            r#"
function _dispatch_task(a: string, b: string, mode: boolean) {
    if (mode) return a + ":" + b;
    return a + "/" + b;
}
export function w1() { return _dispatch_task("x", "1", true); }
export function w2() { return _dispatch_task("y", "2", true); }
export function w3() { return _dispatch_task("z", "3", true); }
export function w4() { return _dispatch_task("q", "4", false); }
"#,
        ),
        (
            "py/util.py",
            r#"
def _dispatch_task(a, b, mode):
    if mode:
        return a + ":" + b
    return a + "/" + b

def p1(): return _dispatch_task("x", "1", True)
def p2(): return _dispatch_task("y", "2", True)
def p3(): return _dispatch_task("z", "3", True)
def p4(): return _dispatch_task("w", "4", True)
"#,
        ),
    ];
    let mut cone_poly = empty_cone();
    let mut src_poly = HashMap::new();
    for (p, s) in &poly_files {
        cone_poly
            .files
            .insert((*p).to_string(), lower_source_file(p, s).unwrap());
        src_poly.insert((*p).to_string(), (*s).to_string());
    }
    let s2_poly = analyze_cross_file_slop_with_sources(&cone_poly, Some(&src_poly));
    assert!(
        s2_poly
            .iter()
            .any(|c| c.kind == SlopKind::ConstantPlumbedParam
                && c.primary_file == "py/util.py"
                && c.primary_function == "_dispatch_task"),
        "Python `_dispatch_task` should still be analyzed independently of TS `_dispatch_task`: {s2_poly:?}"
    );
    assert!(
        !s2_poly
            .iter()
            .any(|c| c.kind == SlopKind::ConstantPlumbedParam
                && c.primary_file == "web/util.ts"
                && c.primary_function == "_dispatch_task"),
        "TS `_dispatch_task` (with mixed true/false callers) must not be flagged: {s2_poly:?}"
    );

    // 3. Python keyword-only parameters after `*args` must never read positional `arg_consts[pos_idx]`.
    //    `u1` omits `verbose` (uses default `False`) while passing positional `True` at index 2;
    //    `u2..u4` pass `verbose=True`. Reading positional index 2 would falsely see all-`True`.
    let py_kwonly_files = vec![(
        "pkg/kw.py",
        r#"
def _send_event(kind, *items, verbose=False):
    if verbose:
        return (kind, items, "v")
    return (kind, items, "q")

def u1(): return _send_event("a", True, True)
def u2(): return _send_event("b", 1, verbose=True)
def u3(): return _send_event("c", 2, verbose=True)
def u4(): return _send_event("d", 3, verbose=True)
"#,
    )];
    let mut cone_kw = empty_cone();
    let mut src_kw = HashMap::new();
    for (p, s) in &py_kwonly_files {
        cone_kw
            .files
            .insert((*p).to_string(), lower_source_file(p, s).unwrap());
        src_kw.insert((*p).to_string(), (*s).to_string());
    }
    let s2_kw = analyze_cross_file_slop_with_sources(&cone_kw, Some(&src_kw));
    assert!(
        !s2_kw
            .iter()
            .any(|c| c.kind == SlopKind::ConstantPlumbedParam && c.proof_fact.contains("`verbose`")),
        "Python kw-only param `verbose` must not read positional args after `*items`: {s2_kw:?}"
    );

    // 4. S1 must independently reject `IndexGet`/`Slice` (with zero constant args) AND preset
    //    wrappers injecting constant call args/kwargs.
    let s1_preset_files = vec![(
        "pkg/presets.py",
        r#"
def _query_table(conn, rec_id, tenant, table):
    return conn.execute(table, tenant, rec_id)

def _query_three(first, fallback, extra):
    return (first, fallback, extra)

def _get_user_record(conn, rec_id, tenant):
    return _query_table(conn, rec_id, tenant, "users")

def _get_first_item(items, fallback, extra):
    return _query_three(items[0], fallback, extra)

def caller(conn, rec_id, tenant, items):
    a = _get_user_record(conn, rec_id, tenant)
    b = _get_first_item(items, rec_id, tenant)
    return (a, b)
"#,
    )];
    let mut cone_s1 = empty_cone();
    let mut src_s1 = HashMap::new();
    for (p, s) in &s1_preset_files {
        cone_s1
            .files
            .insert((*p).to_string(), lower_source_file(p, s).unwrap());
        src_s1.insert((*p).to_string(), (*s).to_string());
    }
    let s1_findings = analyze_cross_file_slop_with_sources(&cone_s1, Some(&src_s1));
    assert!(
        !s1_findings
            .iter()
            .any(|c| c.kind == SlopKind::PassThroughWrapper
                && (c.primary_function == "_get_user_record"
                    || c.primary_function == "_get_first_item")),
        "S1 must not flag constant-preset or IndexGet wrappers: {s1_findings:?}"
    );

    // 5. S7: Python Protocol skipped, TS multi-line `implements` + structural object mock recognized,
    //    single-line `class C implements I { cache = {}; }` NOT double-counted, `abstract class` and
    //    ordinary function signatures (`fn(store: I, opts = {})`) NOT false-counted,
    //    Rust `impl<T: MyTrait> Other for S` & `impl<F: Fn() -> MyTrait> Other for S` NOT miscounting,
    //    `unsafe impl` & `&mut` recognized, and commented-out `implements` ignored.
    let s7_files = vec![
        (
            "py/proto.py",
            r#"
from typing import Protocol

class InternalProto(Protocol):
    def read(self, key: str) -> str: ...
    def write(self, key: str, val: str) -> None: ...

class ConcreteProto:
    def read(self, key: str) -> str:
        return key
    def write(self, key: str, val: str) -> None:
        pass
"#,
        ),
        (
            "ts/service.ts",
            r#"
interface InternalStore {
    get(id: string): string;
    put(id: string, v: string): void;
}
class SqlStore
    extends BaseStore
    implements InternalStore {
    get(id: string) { return id; }
    put(id: string, v: string) {}
}
const mockStore: InternalStore = {
    get(id: string) { return id; },
    put(id: string, v: string) {},
};

/**
 * Multi-line comment before SingleLineOnlyIface.
 */
interface CommentedOnlyIface {
    alpha(): void;
    beta(): void;
}
abstract class BaseAbstractOnly implements CommentedOnlyIface { abstract alpha(): void; beta() {} }
class RealOnlyImpl implements CommentedOnlyIface { cache = {}; alpha() {} beta() {} }
function useOnly(x: CommentedOnlyIface, opts = {}) { return x as unknown; }
// class FakeCommentedImpl implements CommentedOnlyIface {}
"#,
        ),
        (
            "rs/traits.rs",
            r#"
trait InternalCodec {
    fn encode(&self) -> Vec<u8>;
    fn decode(&self, b: &[u8]) -> usize;
}
trait WrapperTrait {
    fn wrap(&self) -> usize;
}
struct RealCodec;
unsafe impl InternalCodec for &mut RealCodec {
    fn encode(&self) -> Vec<u8> { Vec::new() }
    fn decode(&self, b: &[u8]) -> usize { b.len() }
}
impl<T: InternalCodec> WrapperTrait for T {
    fn wrap(&self) -> usize { 1 }
}
impl<F: Fn() -> InternalCodec> WrapperTrait for F {
    fn wrap(&self) -> usize { 2 }
}
"#,
        ),
    ];
    let mut cone_s7 = empty_cone();
    let mut src_s7 = HashMap::new();
    for (p, s) in &s7_files {
        cone_s7
            .files
            .insert((*p).to_string(), lower_source_file(p, s).unwrap());
        src_s7.insert((*p).to_string(), (*s).to_string());
    }
    let s7_hits = detect_s7_single_impl_abstractions(&cone_s7, &src_s7);
    assert!(
        !s7_hits
            .iter()
            .any(|c| c.primary_function == "InternalProto"),
        "Python typing.Protocol must be skipped by S7: {s7_hits:?}"
    );
    assert!(
        !s7_hits
            .iter()
            .any(|c| c.primary_function == "InternalStore"),
        "TS multi-line implements + structural object-literal mock must suppress S7: {s7_hits:?}"
    );
    assert!(
        s7_hits
            .iter()
            .any(|c| c.primary_function == "CommentedOnlyIface"),
        "Commented-out TS implements must NOT count as a second impl: {s7_hits:?}"
    );
    assert!(
        s7_hits
            .iter()
            .any(|c| c.primary_function == "InternalCodec"),
        "Rust `unsafe impl InternalCodec for &mut RealCodec` (1 impl) must NOT double-count `impl<T: InternalCodec> WrapperTrait for T`: {s7_hits:?}"
    );

    // 6. Multiline string mask: JS template `${...}` nested backtick inside string literal,
    //    and Rust `'"'` char literal must not invert mask state.
    let ts_mask_lines = [
        "const s = `a ${x.replace(\"`\", \"\")}",
        "still inside template",
        "`;",
        "const after = 1;",
    ];
    let ts_mask = compute_multiline_string_mask(&ts_mask_lines, "ts");
    assert_eq!(ts_mask, vec![false, true, true, false]);

    let rs_mask_lines = [
        "let quote = '\"';",
        "let normal = 1;",
        "let multi = \"line1",
        "line2\";",
        "let done = 2;",
    ];
    let rs_mask = compute_multiline_string_mask(&rs_mask_lines, "rs");
    assert_eq!(rs_mask, vec![false, false, false, true, false]);

    // 7. Drift normalization & markers must preserve Python `//`, pointer deref `*count`,
    //    starred unpack `*head`, `"src/*"`, and ignore commented-out markers.
    assert_ne!(
        normalize_logic_for_drift_eq("py", "def f(a):\n    return a // 2\n"),
        normalize_logic_for_drift_eq("py", "def f(a):\n    return a // 4\n"),
        "Python floor division `//` must not be stripped as a C++ comment"
    );
    assert_ne!(
        normalize_logic_for_drift_eq("rs", "fn f(c: &mut i32) { *c += 1; }"),
        normalize_logic_for_drift_eq("rs", "fn f(c: &mut i32) { *c += 2; }"),
        "Rust `*c` deref must not be stripped as a block comment continuation"
    );
    assert_ne!(
        normalize_logic_for_drift_eq("py", "def f(xs):\n    *head, tail = xs\n    return tail\n"),
        normalize_logic_for_drift_eq("py", "def f(xs):\n    *init, tail = xs\n    return tail\n"),
        "Python starred unpacking `*head` must not be stripped as a block comment"
    );
    assert_ne!(
        normalize_logic_for_drift_eq("ts", "function f() { return \"src/*\"; }"),
        normalize_logic_for_drift_eq("ts", "function f() { return \"lib/*\"; }"),
        "String literal containing `/*` must not be stripped as a comment"
    );
    let markers_commented = extract_source_drift_markers(
        "ts",
        "function f(x: any) {\n  // try { validate(x); } catch (e) { throw e; }\n  return x;\n}",
    );
    assert!(
        markers_commented.is_empty(),
        "commented-out try/catch/throw must not emit drift markers: {markers_commented:?}"
    );

    // 8. S9 & S9-Drift must suppress sibling API version dirs (v1/ vs v2/) and sync/async mirrors.
    let s9_suppress_files = vec![
        (
            "api/v1/auth.ts",
            r#"
export function verifySession(tok: string, strict: boolean) {
    if (!tok) return null;
    const parts = tok.split(".");
    if (parts.length !== 3) return null;
    return parts[0];
}
"#,
        ),
        (
            "api/v2/auth.ts",
            r#"
export function verifySession(tok: string, strict: boolean) {
    if (!tok) throw new Error("missing");
    const parts = tok.split(".");
    if (parts.length !== 3) throw new Error("bad");
    return parts[0];
}
"#,
        ),
        (
            "pkg/sync/client.py",
            r#"
def fetch_item(url, timeout):
    if not url:
        return None
    resp = send_req(url, timeout)
    return resp.json()
"#,
        ),
        (
            "pkg/async/client.py",
            r#"
async def fetch_item(url, timeout):
    if not url:
        raise ValueError("empty url")
    resp = await send_req(url, timeout)
    return resp.json()
"#,
        ),
    ];
    let mut cone_s9 = empty_cone();
    let mut src_s9 = HashMap::new();
    for (p, s) in &s9_suppress_files {
        cone_s9
            .files
            .insert((*p).to_string(), lower_source_file(p, s).unwrap());
        src_s9.insert((*p).to_string(), (*s).to_string());
    }
    let s9_hits = detect_s9_scattered_helpers_with_sources(&cone_s9, Some(&src_s9));
    assert!(
        !s9_hits
            .iter()
            .any(|c| c.primary_function == "verifySession" || c.primary_function == "fetch_item"),
        "S9-Drift must suppress sibling API version dirs (v1/v2) and sync/async mirrors: {s9_hits:?}"
    );

    // 9. S4 must detect Rust `r#move` referenced in a real on-disk NON-INDEXED test file
    //    (not present in `sources`, exercising `find_idents_in_non_indexed_files`).
    let tmp_s4 = tempfile::TempDir::with_prefix("sniff-s4-raw-ident-").unwrap();
    let s4_prod_src = r#"
fn r#move(a: i32, b: i32) -> i32 {
    let x = a + 1;
    let y = b + 2;
    let z = x * y;
    let w = z - a;
    let u = w + b;
    let v = u * 2;
    v + 1
}
"#;
    std::fs::create_dir_all(tmp_s4.path().join("src")).unwrap();
    std::fs::create_dir_all(tmp_s4.path().join("tests")).unwrap();
    std::fs::write(tmp_s4.path().join("src").join("ops.rs"), s4_prod_src).unwrap();
    std::fs::write(
        tmp_s4.path().join("tests").join("ops_test.rs"),
        "#[test]\nfn test_move() { assert!(r#move(1, 2) > 0); }\n",
    )
    .unwrap();
    let mut cone_s4 = empty_cone();
    cone_s4.repo_root = tmp_s4.path().to_path_buf();
    cone_s4.files.insert(
        "src/ops.rs".to_string(),
        lower_source_file("src/ops.rs", s4_prod_src).unwrap(),
    );
    let mut src_s4 = HashMap::new();
    src_s4.insert("src/ops.rs".to_string(), s4_prod_src.to_string());
    let s4_hits = detect_s4_dead_internal_helpers(&cone_s4, &src_s4);
    assert!(
        !s4_hits
            .iter()
            .any(|c| c.primary_function == "move" || c.primary_function == "r#move"),
        "Rust `r#move` called from non-indexed on-disk test file must not be flagged by S4: {s4_hits:?}"
    );

    // 10. B3 must detect a pure Rust compute helper using standard Rust primitives (Vec::new, Some, format!).
    let rs_b3_src = r#"
pub fn hand_rolled_escape_csv(input: &str) -> String {
    let mut out = Vec::new();
    let mut idx: usize = 0;
    let bytes = input.as_bytes();
    while idx < bytes.len() {
        let ch = bytes[idx];
        let piece = if ch == b'"' {
            Some(format!("\"\""))
        } else if ch == b',' {
            Some(format!(","))
        } else if ch == b'\n' {
            Some(format!("\\n"))
        } else if ch == b'\r' {
            Some(format!("\\r"))
        } else if ch == b'\t' {
            Some(format!("\\t"))
        } else {
            Some(format!("{}", ch as char))
        };
        if let Some(s) = piece {
            let trimmed = s.as_str();
            if !trimmed.is_empty() {
                out.push(trimmed.to_owned());
            }
        }
        idx += 1;
        if idx > 10000 {
            let extra = format!("trunc");
            out.push(extra);
            break;
        }
    }
    let joined = out.join("");
    let header = format!("\"{}\"", joined);
    if header.len() > 2 {
        header
    } else {
        String::new()
    }
}
"#;
    let rs_b3_ir = lower_source_file("src/csv.rs", rs_b3_src).unwrap();
    let b3_hit = detect_b3_wheel_reinvention("src/csv.rs", &rs_b3_ir.functions[0], &HashSet::new());
    assert!(
        b3_hit.is_some(),
        "B3 must detect pure Rust compute loops using Vec::new/Some/format!/as_str"
    );

    // 11. B1 must recognize `flag === true` / `flag == False` boolean comparisons as control-only
    //     (not data escapes) and handle >4 reassignments.
    let ts_b1_src = r#"
export function processSteps(items: any[], mode: number) {
    let flagA = false;
    let flagB = false;
    let flagC = false;
    if (mode > 1) { flagA = true; }
    if (mode > 2) { flagA = false; }
    if (mode > 3) { flagA = true; }
    if (mode > 4) { flagA = false; }
    if (mode > 5) { flagA = true; }
    if (mode > 6) { flagA = false; }
    if (items.length > 0) { flagB = true; }
    if (items.length > 2) { flagC = true; }
    let total = 0;
    total += 1;
    total += 2;
    total += 3;
    total += 4;
    total += 5;
    if (flagA === true) {
        total += 10;
    }
    if (flagB === true) {
        total += 20;
    }
    if (flagC !== false) {
        total += 30;
    }
    return total;
}
"#;
    let ts_b1_ir = lower_source_file("src/steps.ts", ts_b1_src).unwrap();
    let b1_hit = detect_b1_control_flag_spaghetti("src/steps.ts", &ts_b1_ir.functions[0]);
    assert!(
        b1_hit.is_some(),
        "B1 must treat `flag === true` / `flag !== false` and >4 reassignments as control-flag spaghetti"
    );

    // 11b. B1 must NOT false-positive on sequential search loops where loop-exit Gammas are
    //      stamped at the loop/if header while the flag is assigned near the bottom of the loop.
    let py_search_loops = r#"
def find_three_items(a_items, b_items, c_items):
    found_a = False
    for x in a_items:
        if x > 0:
            y = x + 1
            z = y * 2
            w = z - 3
            found_a = True
            break
    if found_a:
        res_a = 1
    else:
        res_a = 0
    found_b = False
    for x in b_items:
        if x > 0:
            y = x + 1
            z = y * 2
            w = z - 3
            found_b = True
            break
    if found_b:
        res_b = 1
    else:
        res_b = 0
    found_c = False
    for x in c_items:
        if x > 0:
            y = x + 1
            z = y * 2
            w = z - 3
            found_c = True
            break
    if found_c:
        res_c = 1
    else:
        res_c = 0
    return res_a + res_b + res_c
"#;
    let py_sl_ir = lower_source_file("src/search.py", py_search_loops).unwrap();
    assert!(
        detect_b1_control_flag_spaghetti("src/search.py", &py_sl_ir.functions[0]).is_none(),
        "B1 must not false-positive on sequential search loops where `if found:` immediately follows the loop"
    );

    // 12. B2 non-vacuous tests (each negative control paired with a matching positive control):
    //     (a) camelCase TS orchestrator (`setupMiddleware`) exempted vs identical body named `handleEverything` firing B2
    //     (b) cohesive TS & Rust `&mut self` methods mutating `this.state`/`self.state` across 3 substantial phases fused
    //     (c) OOP god-method reading 3 DIFFERENT `this.*` fields (`mailer`/`auditLog`/`billing`) + an unrelated `this.lastRun = 1`
    //         mutation at the top MUST STILL fire B2 (no false over-fusing!)
    let b2_three_phase_body = format!(
        "{}\n{}\n{}",
        (0..25)
            .map(|i| format!("  const p{i} = a + {i};"))
            .chain(std::iter::once(
                "  const sumA = p0 + p1 + p2 + p3 + p4 + p5 + p6 + p7;\n  app.registerAlpha(sumA);"
                    .to_string()
            ))
            .collect::<Vec<_>>()
            .join("\n"),
        (0..25)
            .map(|i| format!("  const q{i} = b + {i};"))
            .chain(std::iter::once(
                "  const sumB = q0 + q1 + q2 + q3 + q4 + q5 + q6 + q7;\n  app.registerBeta(sumB);"
                    .to_string()
            ))
            .collect::<Vec<_>>()
            .join("\n"),
        (0..25)
            .map(|i| format!("  const r{i} = c + {i};"))
            .chain(std::iter::once(
                "  const sumC = r0 + r1 + r2 + r3 + r4 + r5 + r6 + r7;\n  app.registerGamma(sumC);"
                    .to_string()
            ))
            .collect::<Vec<_>>()
            .join("\n"),
    );
    let ts_b2_orch = format!(
        "export function handleEverything(app: any, a: number, b: number, c: number) {{\n{b2_three_phase_body}\n}}\nexport function setupMiddleware(app: any, a: number, b: number, c: number) {{\n{b2_three_phase_body}\n}}"
    );
    let ts_b2_orch_ir = lower_source_file("src/server.ts", &ts_b2_orch).unwrap();
    let handle_everything = ts_b2_orch_ir
        .functions
        .iter()
        .find(|f| f.name == "handleEverything")
        .unwrap();
    let setup_mw = ts_b2_orch_ir
        .functions
        .iter()
        .find(|f| f.name == "setupMiddleware")
        .unwrap();
    assert!(
        detect_b2_mixed_concerns("src/server.ts", handle_everything).is_some(),
        "B2 positive control: identical 3-phase body under non-exempt name `handleEverything` must fire B2"
    );
    assert!(
        detect_b2_mixed_concerns("src/server.ts", setup_mw).is_none(),
        "B2 must exempt camelCase TS orchestrator `setupMiddleware`"
    );

    let ts_b2_this = format!(
        "export class Pipeline {{\n  state = 0;\n  lastRun = 0;\n  mailer: any;\n  auditLog: any;\n  billing: any;\n  runStages(a: number, b: number, c: number) {{\n{}\n{}\n{}\n  }}\n  disjointGodMethod(a: number, b: number, c: number) {{\n    this.lastRun = 1;\n{}\n{}\n{}\n  }}\n}}",
        (0..25)
            .map(|i| format!("    const x{i} = a + {i};"))
            .chain(std::iter::once(
                "    const sumA = x0 + x1 + x2 + x3 + x4 + x5 + x6 + x7;\n    this.state = sumA;\n    this.sendEmail(sumA);"
                    .to_string()
            ))
            .collect::<Vec<_>>()
            .join("\n"),
        (0..25)
            .map(|i| format!("    const y{i} = b + {i};"))
            .chain(std::iter::once(
                "    const sumB = y0 + y1 + y2 + y3 + y4 + y5 + y6 + y7;\n    this.state = sumB;\n    this.writeAuditLog(sumB);"
                    .to_string()
            ))
            .collect::<Vec<_>>()
            .join("\n"),
        (0..25)
            .map(|i| format!("    const z{i} = c + {i};"))
            .chain(std::iter::once(
                "    const sumC = z0 + z1 + z2 + z3 + z4 + z5 + z6 + z7;\n    this.state = sumC;\n    this.syncBilling(sumC);"
                    .to_string()
            ))
            .collect::<Vec<_>>()
            .join("\n"),
        (0..25)
            .map(|i| format!("    const p{i} = a + {i};"))
            .chain(std::iter::once(
                "    const sumA = p0 + p1 + p2 + p3 + p4 + p5 + p6 + p7;\n    this.mailer.sendEmail(sumA);"
                    .to_string()
            ))
            .collect::<Vec<_>>()
            .join("\n"),
        (0..25)
            .map(|i| format!("    const q{i} = b + {i};"))
            .chain(std::iter::once(
                "    const sumB = q0 + q1 + q2 + q3 + q4 + q5 + q6 + q7;\n    this.auditLog.writeAuditLog(sumB);"
                    .to_string()
            ))
            .collect::<Vec<_>>()
            .join("\n"),
        (0..25)
            .map(|i| format!("    const r{i} = c + {i};"))
            .chain(std::iter::once(
                "    const sumC = r0 + r1 + r2 + r3 + r4 + r5 + r6 + r7;\n    this.billing.syncBilling(sumC);"
                    .to_string()
            ))
            .collect::<Vec<_>>()
            .join("\n"),
    );
    let ts_b2_this_ir = lower_source_file("src/pipeline_cls.ts", &ts_b2_this).unwrap();
    let run_stages = ts_b2_this_ir
        .functions
        .iter()
        .find(|f| f.name == "runStages")
        .unwrap();
    let disjoint_god = ts_b2_this_ir
        .functions
        .iter()
        .find(|f| f.name == "disjointGodMethod")
        .unwrap();
    assert!(
        detect_b2_mixed_concerns("src/pipeline_cls.ts", run_stages).is_none(),
        "B2 must fuse cohesive method phases mutating `this.state` (even write-only across sinks)"
    );
    assert!(
        detect_b2_mixed_concerns("src/pipeline_cls.ts", disjoint_god).is_some(),
        "B2 positive control: OOP god-method reading 3 different `this.*` fields + unrelated `this.lastRun = 1` must STILL fire B2"
    );

    // Rust `&mut self` B2 test: `self.state += sum` lowers `args[0]` as `ObjGet(self, "state")`.
    let rs_b2_self = format!(
        "struct Pipe {{ state: i32 }}\nimpl Pipe {{\n  fn run_stages(&mut self, a: i32, b: i32, c: i32) {{\n{}\n{}\n{}\n  }}\n}}",
        (0..25)
            .map(|i| format!("    let x{i} = a + {i};"))
            .chain(std::iter::once(
                "    let sum_a = x0 + x1 + x2 + x3 + x4 + x5 + x6 + x7;\n    self.state += sum_a;\n    emit_alpha(sum_a);"
                    .to_string()
            ))
            .collect::<Vec<_>>()
            .join("\n"),
        (0..25)
            .map(|i| format!("    let y{i} = b + {i};"))
            .chain(std::iter::once(
                "    let sum_b = y0 + y1 + y2 + y3 + y4 + y5 + y6 + y7;\n    self.state += sum_b;\n    emit_beta(sum_b);"
                    .to_string()
            ))
            .collect::<Vec<_>>()
            .join("\n"),
        (0..25)
            .map(|i| format!("    let z{i} = c + {i};"))
            .chain(std::iter::once(
                "    let sum_c = z0 + z1 + z2 + z3 + z4 + z5 + z6 + z7;\n    self.state += sum_c;\n    emit_gamma(sum_c);"
                    .to_string()
            ))
            .collect::<Vec<_>>()
            .join("\n"),
    );
    let rs_b2_ir = lower_source_file("src/pipe.rs", &rs_b2_self).unwrap();
    let rs_run_stages = rs_b2_ir
        .functions
        .iter()
        .find(|f| f.name == "run_stages")
        .unwrap();
    assert!(
        detect_b2_mixed_concerns("src/pipe.rs", rs_run_stages).is_none(),
        "B2 must fuse Rust `&mut self` method phases mutating `self.state`"
    );
}

#[test]
fn rust_imports_cfg_test_skip_and_parse_skip_telemetry_regressions() {
    use super::pipeline::{CheckMode, ScanOptions, run_scan};
    use super::report::ReportFormat;

    // 1. Rust `Item::Use` lowers into `ir.imports` (including multi-level `super::super::`) and
    //    `#[cfg(test)]` is skipped on fn/impl/use/methods while `#[cfg(not(test))]` / feature cfgs stay.
    let rs_src = r#"
use crate::engine::oracle::resolve_endpoint;
use super::slop::{helper_a, helper_b as aliased_b};
use super::super::shared_util;
use super::super::*;
use std::collections::*;

#[cfg(test)]
use crate::test_only::mock_helper;

#[cfg(test)]
fn test_only_helper() -> i32 { 1 }

#[cfg(all(unix, test))]
fn unix_test_only_helper() -> i32 { 1 }

#[cfg(not(test))]
pub fn non_test_prod_fn() -> i32 { 6 }

#[cfg(all(unix, not(test)))]
pub fn unix_non_test_prod_fn() -> i32 { 7 }

#[cfg(feature = "attestation")]
pub fn attestation_feature_fn() -> i32 { 8 }

#[cfg(feature = "test_utils")]
pub fn test_utils_feature_fn() -> i32 { 9 }

#[cfg(test)]
impl MyStruct {
    fn test_only_impl_method(&self) -> i32 { 2 }
}

struct MyStruct;

impl MyStruct {
    pub fn prod_method(&self) -> i32 { 3 }

    #[cfg(test)]
    fn cfg_test_method(&self) -> i32 { 4 }
}

pub fn prod_fn() -> i32 { 5 }
"#;
    let rs_ir = lower_source_file("src/engine/sample.rs", rs_src).unwrap();
    assert!(
        rs_ir
            .imports
            .iter()
            .any(|i| i.module_spec == "crate::engine::oracle"
                && i.imported_name == "resolve_endpoint"
                && i.local_name == "resolve_endpoint"),
        "Rust `use crate::...` must populate ir.imports: {:?}",
        rs_ir.imports
    );
    assert!(
        rs_ir.imports.iter().any(|i| i.module_spec == "super::slop"
            && i.imported_name == "helper_b"
            && i.local_name == "aliased_b"),
        "Rust grouped/renamed `use super::...` must populate ir.imports: {:?}",
        rs_ir.imports
    );
    assert!(
        rs_ir
            .imports
            .iter()
            .any(|i| i.module_spec == "std::collections" && i.imported_name == "*"),
        "Rust glob `use` must populate ir.imports: {:?}",
        rs_ir.imports
    );
    assert!(
        !rs_ir.imports.iter().any(|i| i.local_name == "mock_helper"),
        "#[cfg(test)] use must be skipped: {:?}",
        rs_ir.imports
    );
    let fn_names: Vec<&str> = rs_ir.functions.iter().map(|f| f.name.as_str()).collect();
    assert!(fn_names.contains(&"prod_fn"));
    assert!(fn_names.contains(&"prod_method"));
    assert!(
        fn_names.contains(&"non_test_prod_fn")
            && fn_names.contains(&"unix_non_test_prod_fn")
            && fn_names.contains(&"attestation_feature_fn")
            && fn_names.contains(&"test_utils_feature_fn"),
        "#[cfg(not(test))] and #[cfg(feature = ...)] containing 'test' must NOT be dropped: {fn_names:?}"
    );
    assert!(
        !fn_names.contains(&"test_only_helper")
            && !fn_names.contains(&"unix_test_only_helper")
            && !fn_names.contains(&"test_only_impl_method")
            && !fn_names.contains(&"cfg_test_method"),
        "#[cfg(test)] and #[cfg(all(..., test))] fn/impl/methods must be skipped: {fn_names:?}"
    );

    assert!(
        rs_ir
            .imports
            .iter()
            .any(|i| i.module_spec == "super::super::shared_util"
                && i.imported_name == "shared_util"
                && i.local_name == "shared_util"),
        "Rust multi-level `use super::super::shared_util` must preserve leaf symbol: {:?}",
        rs_ir.imports
    );
    assert!(
        rs_ir
            .imports
            .iter()
            .any(|i| i.module_spec == "super::super" && i.imported_name == "*"),
        "Rust multi-level `use super::super::*` must populate ir.imports: {:?}",
        rs_ir.imports
    );
    let tmp_rs_imp = tempfile::TempDir::with_prefix("sniff-rs-super-imp-").unwrap();
    let rs_root = tmp_rs_imp.path();
    std::fs::create_dir_all(rs_root.join("src").join("a").join("b")).unwrap();
    std::fs::write(
        rs_root.join("src").join("a").join("mod.rs"),
        "pub fn x() {}\n",
    )
    .unwrap();
    std::fs::write(
        rs_root.join("src").join("a").join("shared_util.rs"),
        "pub fn u() {}\n",
    )
    .unwrap();
    assert_eq!(
        super::summaries::resolve_import_to_repo_file(
            rs_root,
            "src/a/b/c.rs",
            "rust",
            "super::super::shared_util",
        )
        .as_deref(),
        Some("src/a/shared_util.rs")
    );
    assert_eq!(
        super::summaries::resolve_import_to_repo_file(
            rs_root,
            "src/a/b/c.rs",
            "rust",
            "super::super",
        )
        .as_deref(),
        Some("src/a/mod.rs")
    );

    // 2. Broken TS syntax returns None from `lower_source_file`, and `run_scan` surfaces
    //    `files_failed_parse` and `files_skipped_unreadable_or_large` in `ScanStats`.
    assert!(
        lower_source_file("broken.ts", "export function ( { [ ===\n").is_none(),
        "syntax-broken TS file with empty AST must return None"
    );

    let tmp = tempfile::TempDir::with_prefix("sniff-skip-telemetry-").unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("src").join("ok.ts"),
        "export function ok(x: number) { return x + 1; }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("src").join("broken.ts"),
        "export function ( { [ ===\n",
    )
    .unwrap();
    std::fs::write(
        root.join("src").join("minified.js"),
        format!("const x = \"{}\";\n", "a".repeat(2500)),
    )
    .unwrap();
    let report = run_scan(&ScanOptions {
        target_path: root.to_path_buf(),
        diff: None,
        since: None,
        only: Vec::new(),
        check: CheckMode::Slop,
        offline: true,
        include_open: false,
        semantic: false,
        format: ReportFormat::Json,
        output: None,
        baseline: None,
        write_baseline: None,
        max_queries: 10,
        budget_usd: None,
        skip_dotenv: true,
    })
    .unwrap();
    assert_eq!(report.stats.files_indexed, 1);
    assert_eq!(
        report.stats.files_failed_parse, 1,
        "broken.ts must increment files_failed_parse: {:?}",
        report.stats
    );
    assert_eq!(
        report.stats.files_skipped_unreadable_or_large, 1,
        "minified.js (>2000-byte line) must increment files_skipped_unreadable_or_large: {:?}",
        report.stats
    );
}

#[test]
fn engine_soundness_depth_guards_get_closures_unary_rust_and_test_paths() {
    use super::aar::{ResolutionVerdict, resolve_function_assumptions};
    use super::lower_python::lower_python_file;
    use super::lower_rust::lower_rust_file;
    use super::lower_ts::lower_ts_file;
    use super::{ConstVal, EffectKind, RvsdgOp, UnOp};

    // 1. Deeply nested ASTs (> MAX_LOWER_DEPTH = 64) must trigger the depth guard without stack
    //    overflow across Python, TypeScript, and Rust lowerers (even on default debug stacks).
    let mut py_deep = String::from("def deep_py(x):\n");
    for i in 0..80 {
        let indent = "    ".repeat(i + 1);
        py_deep.push_str(&format!("{indent}if x == {i}:\n"));
    }
    py_deep.push_str(&format!(
        "{}return {}\n",
        "    ".repeat(81),
        "1 + (".repeat(80) + "0" + &")".repeat(80)
    ));
    let py_deep_ir = lower_python_file("src/deep.py", &py_deep).expect("lower deep py");
    assert_eq!(py_deep_ir.functions.len(), 1);

    let py_deep_expr = format!(
        "def deep_py_expr():\n    return {}\n",
        "1 + (".repeat(80) + "0" + &")".repeat(80)
    );
    let py_deep_expr_ir =
        lower_python_file("src/deep_expr.py", &py_deep_expr).expect("lower deep py expr");
    assert!(
        py_deep_expr_ir.functions[0]
            .nodes
            .iter()
            .any(|n| matches!(&n.op, RvsdgOp::Unknown(s) if s == "depth_limit")),
        "Python deep expression must hit depth_limit guard"
    );

    let mut ts_deep = String::from("export function deepTs(x: number) {\n");
    for i in 0..80 {
        ts_deep.push_str(&format!("if (x === {i}) {{ "));
    }
    ts_deep.push_str("return 1;");
    for _ in 0..80 {
        ts_deep.push_str(" }");
    }
    ts_deep.push_str("\n}\n");
    let ts_deep_ir = lower_ts_file("src/deep.ts", &ts_deep).expect("lower deep ts");
    assert_eq!(ts_deep_ir.functions.len(), 1);

    let ts_deep_expr = format!(
        "export function deepTsExpr() {{ return {}; }}\n",
        "1 + (".repeat(80) + "0" + &")".repeat(80)
    );
    let ts_deep_expr_ir =
        lower_ts_file("src/deep_expr.ts", &ts_deep_expr).expect("lower deep ts expr");
    assert!(
        ts_deep_expr_ir.functions[0]
            .nodes
            .iter()
            .any(|n| matches!(&n.op, RvsdgOp::Unknown(s) if s == "depth_limit")),
        "TS deep expression must hit depth_limit guard"
    );

    let mut rs_deep = String::from("pub fn deep_rs(x: i32) -> i32 {\n");
    for i in 0..56 {
        rs_deep.push_str(&format!("if x == {i} {{ "));
    }
    rs_deep.push_str("return 1;");
    for _ in 0..56 {
        rs_deep.push_str(" }");
    }
    rs_deep.push_str(" 0\n}\n");
    let rs_deep_ir = lower_rust_file("src/deep.rs", &rs_deep).expect("lower deep rs");
    assert_eq!(rs_deep_ir.functions.len(), 1);

    let rs_deep_expr = format!(
        "pub fn deep_rs_expr() -> i32 {{ {} }}\n",
        "1 + (".repeat(60) + "0" + &")".repeat(60)
    );
    let rs_deep_expr_ir =
        lower_rust_file("src/deep_expr.rs", &rs_deep_expr).expect("lower deep rs expr");
    assert!(
        rs_deep_expr_ir.functions[0]
            .nodes
            .iter()
            .any(|n| matches!(&n.op, RvsdgOp::Unknown(s) if s == "depth_limit")),
        "Rust deep expression must hit depth_limit guard"
    );

    // 2. Python `requests.get("https://...", timeout=5, headers=h)` and `redis.get("k")` must
    //    lower as real effectful `Call` nodes (not pure `ObjGet`), while `d.get("key", fallback)`
    //    continues to deforest to `ObjGet`.
    let py_get_src = r#"
def fetch_all(requests, redis, data, headers):
    r1 = requests.get("https://api.example.com/v1", timeout=5, headers=headers)
    r2 = redis.get("session_key")
    v = data.get("host", "localhost")
    return (r1, r2, v)
"#;
    let py_get_ir = lower_python_file("src/net.py", py_get_src).expect("lower py get");
    let py_get_fn = &py_get_ir.functions[0];
    let get_calls: Vec<&str> = py_get_fn
        .nodes
        .iter()
        .filter_map(|n| match &n.op {
            RvsdgOp::Call { callee, .. } if callee == "get" => Some(callee.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        get_calls.len(),
        2,
        "requests.get and redis.get must remain real Call nodes: {:?}",
        py_get_fn.nodes
    );
    assert!(
        py_get_fn
            .nodes
            .iter()
            .any(|n| matches!(&n.op, RvsdgOp::ObjGet { field, safe_default: true, .. } if field == "host")),
        "dict.get('host', 'localhost') must still deforest to safe ObjGet"
    );

    // 3. Expression-bodied TS arrows and Python `lambda`s must push `closure_body` guards so
    //    capturing a nullable variable before an early null return never triggers a false SAT.
    let ts_arrow_src = r#"
export function registerHandler(x: { bar: number } | null) {
    const g = () => x.bar;
    if (x === null) return null;
    return g;
}
"#;
    let ts_arrow_ir = lower_ts_file("src/arrow.ts", ts_arrow_src).expect("lower ts arrow");
    let ts_arrow_res = resolve_function_assumptions(&ts_arrow_ir.functions[0], &ts_arrow_ir, None);
    assert!(
        !ts_arrow_res
            .iter()
            .any(|a| matches!(a.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "expression-bodied TS arrow must not produce false SAT deref contradiction: {ts_arrow_res:?}"
    );

    let py_lam_src = r#"
def register_cb(x: object | None):
    g = lambda *args, **kwargs: x.bar
    if x is None:
        return None
    return g
"#;
    let py_lam_ir = lower_python_file("src/lam.py", py_lam_src).expect("lower py lambda");
    let py_lam_res = resolve_function_assumptions(&py_lam_ir.functions[0], &py_lam_ir, None);
    assert!(
        !py_lam_res
            .iter()
            .any(|a| matches!(a.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "Python lambda must not produce false SAT deref contradiction: {py_lam_res:?}"
    );

    // 4. TS `typeof`, `void`, `+`, and `delete` must lower distinctly (`UnOp::TypeOf`,
    //    `ConstVal::Undefined`, `EffectKind::MutateObj`, and non-TypeOf unary plus).
    let ts_un_src = r#"
export function unaryChecks(x: string | null, obj: Record<string, unknown>) {
    const u = void 0;
    delete obj.stale;
    if (typeof x === "string") {
        return x.trim();
    }
    return u;
}
"#;
    let ts_un_ir = lower_ts_file("src/unary.ts", ts_un_src).expect("lower ts unary");
    let ts_un_fn = &ts_un_ir.functions[0];
    assert!(
        ts_un_fn.nodes.iter().any(|n| matches!(
            n.op,
            RvsdgOp::Unary {
                op: UnOp::TypeOf,
                ..
            }
        )),
        "typeof must lower to UnOp::TypeOf"
    );
    assert!(
        ts_un_fn
            .nodes
            .iter()
            .any(|n| matches!(n.op, RvsdgOp::Const(ConstVal::Undefined))),
        "void 0 must lower to ConstVal::Undefined"
    );
    assert!(
        ts_un_fn.nodes.iter().any(|n| matches!(
            n.op,
            RvsdgOp::Effect {
                kind: EffectKind::MutateObj,
                ..
            }
        )),
        "delete obj.stale must emit EffectKind::MutateObj"
    );
    let ts_un_res = resolve_function_assumptions(ts_un_fn, &ts_un_ir, None);
    assert!(
        !ts_un_res
            .iter()
            .any(|a| matches!(a.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "typeof x === 'string' must narrow x non-null: {ts_un_res:?}"
    );

    // `+x === "string"` must NOT falsely narrow `x` non-null via `narrow_typeof_cmp`,
    // AND `return +x` must preserve the dataflow edge to `x` so `x` is NOT marked dead.
    let ts_plus_src = r#"
export function plusCheck(x: string | null) {
    if (+x === "string") {
        return x.trim();
    }
    return "";
}
export function toNum(x: string) {
    return +x;
}
"#;
    let ts_plus_ir = lower_ts_file("src/plus.ts", ts_plus_src).expect("lower ts plus");
    assert!(
        !ts_plus_ir.functions[0].nodes.iter().any(|n| matches!(
            n.op,
            RvsdgOp::Unary {
                op: UnOp::TypeOf,
                ..
            }
        )),
        "unary plus must not lower to UnOp::TypeOf"
    );
    let to_num_sum = super::summaries::FunctionSummary::from_rvsdg(&ts_plus_ir.functions[1]);
    assert_eq!(
        to_num_sum.param_interferes,
        vec![true],
        "`return +x` must keep parameter `x` live/interfering: {to_num_sum:?}"
    );

    // 5. Rust `let ... else`, `match` arm effect isolation + narrowing, `?`, `.await`,
    //    `if a && let Some(x) = opt`, and `&mut self.field`.
    let rs_src = r#"
struct Holder { buf: Vec<u8> }
impl Holder {
    async fn process(&mut self, opt: Option<String>, res: Result<String, ()>, ok: bool) -> Result<usize, ()> {
        let Some(first) = opt else {
            return Err(());
        };
        let unwrapped = res?;
        let fut_val = fetch_async(&mut self.buf).await;
        if ok && let Some(extra) = fut_val {
            return Ok(first.len() + unwrapped.len() + extra.len());
        }
        Ok(first.len() + unwrapped.len())
    }
}
"#;
    let rs_ir = lower_rust_file("src/holder.rs", rs_src).expect("lower rust holder");
    let rs_fn = &rs_ir.functions[0];
    assert!(
        !rs_fn.awaited_nodes.is_empty(),
        "Rust `.await` must record into awaited_nodes"
    );
    assert!(
        rs_fn.nodes.iter().any(|n| matches!(
            n.op,
            RvsdgOp::Effect {
                kind: EffectKind::MutateObj,
                ..
            }
        )),
        "`&mut self.buf` must emit EffectKind::MutateObj"
    );
    assert!(
        rs_fn.nodes.iter().any(|n| matches!(
            &n.op,
            RvsdgOp::Unknown(tag) if tag == "try_ok"
        )),
        "`res?` must unwrap via try_ok sentinel"
    );
    let rs_res = resolve_function_assumptions(rs_fn, &rs_ir, None);
    assert!(
        !rs_res
            .iter()
            .any(|a| matches!(a.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "Rust let..else / `?` / `&& let` must not produce false SAT violations: {rs_res:?}"
    );
    // Tail-expression return after `let Some(_) = opt else { return ... }` must retain its path_conds.
    assert!(
        rs_fn
            .return_nodes
            .last()
            .is_some_and(|(_, pcs, _)| !pcs.is_empty()),
        "tail return after let..else must retain narrowed path_conds: {:?}",
        rs_fn.return_nodes
    );

    // Shadowing `let`-chains (`if let Some(x) = opt && x > 0` / `while let Some(x) = opt && x > 0`)
    // must NOT clobber outer `x` in `else` or post-branch code.
    let rs_shadow_src = r#"
pub fn let_chain_shadow() -> i32 {
    let x = Some(1);
    let opt: Option<i32> = None;
    if let Some(x) = opt && x > 0 {
        return x;
    }
    while let Some(x) = opt && x > 0 {
        break;
    }
    x.unwrap()
}
"#;
    let rs_shadow_ir = lower_rust_file("src/shadow.rs", rs_shadow_src).expect("lower shadow rs");
    let rs_shadow_res =
        resolve_function_assumptions(&rs_shadow_ir.functions[0], &rs_shadow_ir, None);
    assert!(
        !rs_shadow_res
            .iter()
            .any(|a| matches!(a.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "shadowing let-chain must not clobber outer `x`: {rs_shadow_res:?}"
    );

    // Rust `Expr::Match` with overlapping surviving `Some(0)` and terminating `Some(_)` must NOT
    // push `!IsNotNull(opt)` after the match, and `Stmt::Macro` must use whole-ident matching.
    let rs_match_src = r#"
pub fn match_overlap(opt: Option<i32>, extra: i32, x: i32) -> i32 {
    match opt {
        Some(0) => { println!("{extra}"); }
        Some(_) => return 1,
        None => { println!("{extra}"); }
    }
    if opt.is_some() {
        return 2;
    }
    x
}
"#;
    let rs_match_ir = lower_rust_file("src/match_overlap.rs", rs_match_src).expect("lower match");
    let rs_match_fn = &rs_match_ir.functions[0];
    // `println!("{extra}")` must pass `extra` (param 1) and NOT unrelated `x` (param 2).
    let x_param = rs_match_fn.params[2];
    assert!(
        !rs_match_fn.nodes.iter().any(|n| matches!(
            &n.op,
            RvsdgOp::Call { callee, args, .. } if callee == "println!" && args.contains(&x_param)
        )),
        "Stmt::Macro must match whole identifiers rather than substring `x` in `extra`"
    );
    // `if opt.is_some()` after the overlapping match must NOT be constrained by `!IsNotNull(opt)`.
    assert!(
        !rs_match_fn.return_nodes.last().is_some_and(|(_, pcs, _)| {
            pcs.iter().any(|pc| {
                pc.negated
                    && matches!(
                        rs_match_fn.node(pc.cond).op,
                        RvsdgOp::Unary {
                            op: UnOp::IsNotNull,
                            ..
                        }
                    )
            })
        }),
        "overlapping surviving Some(0) arm must prevent pushing !IsNotNull(opt): {:?}",
        rs_match_fn.return_nodes
    );

    // Mixed `Pat::Or` surviving arm (`Some(0) | None`) before terminating `Some(_)` must also
    // NOT push `!IsNotNull(opt)` after the match.
    let rs_mixed_or_src = r#"
pub fn match_mixed_or(opt: Option<i32>, extra: i32) -> i32 {
    match opt {
        Some(0) | None => { println!("{extra}"); }
        Some(_) => return 1,
    }
    if opt.is_some() {
        return 2;
    }
    extra
}
"#;
    let rs_mixed_or_ir =
        lower_rust_file("src/match_mixed_or.rs", rs_mixed_or_src).expect("lower mixed or match");
    let rs_mixed_or_fn = &rs_mixed_or_ir.functions[0];
    assert!(
        !rs_mixed_or_fn
            .return_nodes
            .last()
            .is_some_and(|(_, pcs, _)| {
                pcs.iter().any(|pc| {
                    pc.negated
                        && matches!(
                            rs_mixed_or_fn.node(pc.cond).op,
                            RvsdgOp::Unary {
                                op: UnOp::IsNotNull,
                                ..
                            }
                        )
                })
            }),
        "mixed `Some(0) | None` surviving arm must prevent pushing !IsNotNull(opt): {:?}",
        rs_mixed_or_fn.return_nodes
    );

    // Transitive same-file AlwaysThrows propagation over an imported AlwaysThrows free function
    // must be preserved in RepoAarCache.
    let tmp_at = tempfile::TempDir::with_prefix("sniff-always-throws-").unwrap();
    std::fs::write(
        tmp_at.path().join("errors.py"),
        "def abort_now():\n    raise RuntimeError('boom')\n",
    )
    .unwrap();
    std::fs::write(
        tmp_at.path().join("service.py"),
        r#"from errors import abort_now

class Svc:
    def _fail(self):
        abort_now()
    def run(self, x: str | None):
        if x is None:
            self._fail()
        return x.strip()
"#,
    )
    .unwrap();
    let cone_at = super::summaries::LocalConeIndex::build_for_targets(
        tmp_at.path(),
        &["service.py".to_string(), "errors.py".to_string()],
        2,
        16,
    );
    let cache_at = super::aar::RepoAarCache::build(&cone_at);
    let svc_ir = cone_at.files.get("service.py").expect("service.py ir");
    let svc_outcomes = cache_at.file_callee_outcomes(svc_ir, &cone_at);
    let run_fn = svc_ir
        .functions
        .iter()
        .find(|f| f.name == "run")
        .expect("Svc.run");
    let run_res =
        super::aar::resolve_function_assumptions_cached(run_fn, svc_ir, &svc_outcomes, &cache_at);
    assert!(
        !run_res
            .iter()
            .any(|a| matches!(a.verdict, ResolutionVerdict::ProvenViolated { .. })),
        "imported AlwaysThrows wrapped by local method must narrow x non-null: {run_res:?}"
    );

    // 6. Root-level `tests/` and JS test files must be classified as test paths (ENG-6).
    for test_p in [
        "tests/helper.py",
        "test/util.ts",
        "__tests__/app.js",
        "src/foo.test.js",
        "src/foo.spec.mjs",
        "src/foo.test.cjs",
        "src/foo.spec.jsx",
    ] {
        assert!(
            super::slop::is_test_source_path(test_p),
            "expected `{test_p}` to be recognized as a test path"
        );
    }
    assert!(!super::slop::is_test_source_path("src/testing_utils.ts"));
}
