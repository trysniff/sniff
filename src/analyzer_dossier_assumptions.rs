use super::{DossierRepositoryIndex, is_test_path};
use crate::roles::{FileRole, classify_file_role};
use crate::types::{FileRecord, MethodRecord};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const MAX_IGNORED_RETURN_GROUPS: usize = 6;
const MAX_SENTINEL_LEAKS: usize = 6;
const MAX_UNIT_MISMATCHES: usize = 6;
const MAX_CALLER_PRECONDITION_GROUPS: usize = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AssumptionMethodRef {
    pub(super) file_path: String,
    pub(super) method_name: String,
    pub(super) start_line: usize,
    pub(super) end_line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct IgnoredReturnOutlier {
    pub(super) callee: AssumptionMethodRef,
    pub(super) total_callers: usize,
    pub(super) using_callers: Vec<AssumptionMethodRef>,
    pub(super) discarding_callers: Vec<(AssumptionMethodRef, usize)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SentinelMinusOneLeak {
    pub(super) method: AssumptionMethodRef,
    pub(super) var_name: String,
    pub(super) assign_line: usize,
    pub(super) use_line: usize,
    pub(super) call_kind: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct UnitScaleMismatch {
    pub(super) caller: AssumptionMethodRef,
    pub(super) callee: AssumptionMethodRef,
    pub(super) call_line: usize,
    pub(super) arg_expr: String,
    pub(super) arg_unit: &'static str,
    pub(super) param_name: String,
    pub(super) param_unit: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CallerPreconditionOutlier {
    pub(super) callee: AssumptionMethodRef,
    pub(super) guard_label: String,
    pub(super) total_callers: usize,
    pub(super) guarded_callers: Vec<AssumptionMethodRef>,
    pub(super) unguarded_callers: Vec<AssumptionMethodRef>,
}

#[derive(Debug, Default)]
pub(super) struct AssumptionIndex {
    pub(super) ignored_returns: Vec<IgnoredReturnOutlier>,
    pub(super) sentinel_leaks: Vec<SentinelMinusOneLeak>,
    pub(super) unit_mismatches: Vec<UnitScaleMismatch>,
    pub(super) caller_preconditions: Vec<CallerPreconditionOutlier>,
    pub(super) by_method: HashMap<(String, String, usize), Vec<String>>,
}

struct ProdMethod<'a> {
    file: &'a FileRecord,
    method: &'a MethodRecord,
    lower_path: String,
    code_only: String,
    method_ref: AssumptionMethodRef,
}

#[derive(Debug, Clone)]
struct ResolvedCallSite {
    caller_idx: usize,
    line: usize,
}

pub(super) fn build_assumption_index(
    file_records: &[FileRecord],
    files_by_lower_path: &HashMap<String, usize>,
    test_runner_methods: &HashSet<(String, usize)>,
) -> AssumptionIndex {
    let mut prod_methods = Vec::<ProdMethod<'_>>::new();
    let mut methods_by_file = vec![Vec::<usize>::new(); file_records.len()];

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
            let method_ref = AssumptionMethodRef {
                file_path: file.file_path.clone(),
                method_name: method.name.clone(),
                start_line: method.start_line,
                end_line: method.end_line,
            };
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

    if prod_methods.is_empty() {
        return AssumptionIndex::default();
    }

    // Build resolved call sites (caller_idx -> callee_idx at line).
    let mut call_sites_by_callee = vec![Vec::<ResolvedCallSite>::new(); prod_methods.len()];
    let mut callers_of = vec![Vec::<usize>::new(); prod_methods.len()];
    let mut callees_of = vec![Vec::<usize>::new(); prod_methods.len()];

    for (callee_idx, callee) in prod_methods.iter().enumerate() {
        let mut seen_sites = HashSet::<(usize, usize)>::new();
        for reference in &callee.method.references {
            let ref_lower = reference.file_path.to_lowercase();
            let Some(&file_idx) = files_by_lower_path.get(&ref_lower) else {
                continue;
            };
            if is_non_production_file(&file_records[file_idx]) {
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
            let Some(caller_idx) = enclosing else {
                continue;
            };
            if caller_idx == callee_idx {
                continue;
            }
            if !seen_sites.insert((caller_idx, reference.line)) {
                continue;
            }
            call_sites_by_callee[callee_idx].push(ResolvedCallSite {
                caller_idx,
                line: reference.line,
            });
            if !callers_of[callee_idx].contains(&caller_idx) {
                callers_of[callee_idx].push(caller_idx);
            }
            if !callees_of[caller_idx].contains(&callee_idx) {
                callees_of[caller_idx].push(callee_idx);
            }
        }
    }

    let ignored_returns =
        detect_ignored_return_outliers(&prod_methods, &call_sites_by_callee, &callees_of);
    let sentinel_leaks = detect_sentinel_minus_one_leaks(&prod_methods);
    let unit_mismatches = detect_unit_scale_mismatches(&prod_methods, &call_sites_by_callee);
    let caller_preconditions =
        detect_caller_precondition_outliers(&prod_methods, &call_sites_by_callee, &callers_of);

    let mut by_method = HashMap::<(String, String, usize), Vec<String>>::new();

    for group in &ignored_returns {
        let callee_label = format!(
            "{}:{}::{}",
            short_path_tail(&group.callee.file_path),
            group.callee.start_line,
            group.callee.method_name
        );
        for (caller, line) in &group.discarding_callers {
            let note = format!(
                "ignored return-value outlier observation: {} of {} callers of pure/value-returning `{}` use its return value, while this caller discards it at L{} — verify whether `{}` was mistakenly assumed to throw or mutate in place",
                group.using_callers.len(),
                group.total_callers,
                callee_label,
                line,
                group.callee.method_name,
            );
            push_note(&mut by_method, caller, note);
        }
    }

    for leak in &sentinel_leaks {
        let note = format!(
            "sentinel -1 leak observation: `{}` is assigned from `{}` at L{} (returns -1 when not found) and used directly in indexing/slicing at L{} without a `-1` / `>= 0` guard",
            leak.var_name, leak.call_kind, leak.assign_line, leak.use_line,
        );
        push_note(&mut by_method, &leak.method, note);
    }

    for mismatch in &unit_mismatches {
        let callee_label = format!(
            "{}:{}::{}",
            short_path_tail(&mismatch.callee.file_path),
            mismatch.callee.start_line,
            mismatch.callee.method_name
        );
        let note = format!(
            "unit/scale mismatch observation: at L{}, passes `{}` ({}) directly to `{}` parameter `{}` ({}) without conversion",
            mismatch.call_line,
            mismatch.arg_expr,
            mismatch.arg_unit,
            callee_label,
            mismatch.param_name,
            mismatch.param_unit,
        );
        push_note(&mut by_method, &mismatch.caller, note);
    }

    for group in &caller_preconditions {
        let callee_label = format!(
            "{}:{}::{}",
            short_path_tail(&group.callee.file_path),
            group.callee.start_line,
            group.callee.method_name
        );
        let peer_examples: Vec<String> = group
            .guarded_callers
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
        for outlier in &group.unguarded_callers {
            let note = format!(
                "caller precondition outlier observation: {} of {} callers of `{}` run `{}` before calling it (e.g. {}), while this caller invokes `{}` without `{}`",
                group.guarded_callers.len(),
                group.total_callers,
                callee_label,
                group.guard_label,
                peer_examples.join(", "),
                group.callee.method_name,
                group.guard_label,
            );
            push_note(&mut by_method, outlier, note);
        }
    }

    AssumptionIndex {
        ignored_returns,
        sentinel_leaks,
        unit_mismatches,
        caller_preconditions,
        by_method,
    }
}

pub(super) fn lookup_assumption_notes<'a>(
    index: &'a DossierRepositoryIndex<'_>,
    file: &FileRecord,
    method: &MethodRecord,
) -> Option<&'a [String]> {
    index
        .assumptions
        .by_method
        .get(&(
            file.file_path.to_lowercase(),
            method.name.clone(),
            method.start_line,
        ))
        .map(Vec::as_slice)
}

fn push_note(
    by_method: &mut HashMap<(String, String, usize), Vec<String>>,
    method: &AssumptionMethodRef,
    note: String,
) {
    let key = (
        method.file_path.to_lowercase(),
        method.method_name.clone(),
        method.start_line,
    );
    let list = by_method.entry(key).or_default();
    if !list.contains(&note) {
        list.push(note);
    }
}

// ---------------------------------------------------------------------------
// 1. Ignored Return-Value Outlier
// ---------------------------------------------------------------------------

fn detect_ignored_return_outliers(
    prod_methods: &[ProdMethod<'_>],
    call_sites_by_callee: &[Vec<ResolvedCallSite>],
    callees_of: &[Vec<usize>],
) -> Vec<IgnoredReturnOutlier> {
    let mut out = Vec::<IgnoredReturnOutlier>::new();

    for (callee_idx, sites) in call_sites_by_callee.iter().enumerate() {
        if sites.len() < 4 {
            continue;
        }
        let callee = &prod_methods[callee_idx];
        if !is_pure_value_returning_callee(callee_idx, callee, prod_methods, callees_of) {
            continue;
        }

        let mut using_callers = Vec::<AssumptionMethodRef>::new();
        let mut using_seen = HashSet::<usize>::new();
        let mut discarding = Vec::<(AssumptionMethodRef, usize)>::new();
        let mut discarding_seen = HashSet::<usize>::new();

        for site in sites {
            let caller = &prod_methods[site.caller_idx];
            if matches!(classify_file_role(&caller.file.file_path), FileRole::Script) {
                continue;
            }
            let Some(usage) = classify_call_return_usage(caller, &callee.method.name, site.line)
            else {
                continue;
            };
            match usage {
                ReturnUsage::Used => {
                    if using_seen.insert(site.caller_idx) {
                        using_callers.push(caller.method_ref.clone());
                    }
                }
                ReturnUsage::Discarded => {
                    if discarding_seen.insert(site.caller_idx) {
                        discarding.push((caller.method_ref.clone(), site.line));
                    }
                }
            }
        }

        // Remove any caller that ALSO used the return value at another line in the same method.
        discarding.retain(|(m, _)| {
            !using_callers.iter().any(|u| {
                u.file_path == m.file_path
                    && u.method_name == m.method_name
                    && u.start_line == m.start_line
            })
        });

        let total = using_callers.len() + discarding.len();
        if total < 4 || using_callers.len() < 3 || discarding.is_empty() || discarding.len() > 2 {
            continue;
        }
        if using_callers.len() * 4 < total * 3 {
            continue;
        }

        out.push(IgnoredReturnOutlier {
            callee: callee.method_ref.clone(),
            total_callers: total,
            using_callers,
            discarding_callers: discarding,
        });
    }

    out.sort_by(|a, b| {
        b.using_callers
            .len()
            .cmp(&a.using_callers.len())
            .then_with(|| a.discarding_callers.len().cmp(&b.discarding_callers.len()))
            .then_with(|| a.callee.file_path.cmp(&b.callee.file_path))
    });
    out.truncate(MAX_IGNORED_RETURN_GROUPS);
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReturnUsage {
    Used,
    Discarded,
}

fn is_pure_value_returning_callee(
    callee_idx: usize,
    pm: &ProdMethod<'_>,
    prod_methods: &[ProdMethod<'_>],
    callees_of: &[Vec<usize>],
) -> bool {
    let name_lower = pm.method.name.trim_start_matches('_').to_lowercase();
    if name_lower.len() < 4 || is_lifecycle_or_dunder(&pm.method.name) {
        return false;
    }
    // Higher-order lock/scope/transaction wrappers (`withLock(fn)`, `withBarrier(fn)`) legitimately
    // return `T` for callers that need a value and `void` for side-effectful callbacks.
    if name_lower.starts_with("with")
        && (name_lower.starts_with("with_")
            || pm
                .method
                .name
                .trim_start_matches('_')
                .as_bytes()
                .get(4)
                .is_some_and(u8::is_ascii_uppercase))
    {
        return false;
    }
    // Skip obvious side-effectful / mutating / lifecycle / fluent-builder names.
    const EFFECTFUL_PREFIXES: &[&str] = &[
        "from_",
        "set_",
        "set",
        "add_",
        "add",
        "push",
        "append",
        "insert",
        "remove",
        "delete",
        "del_",
        "drop",
        "clear",
        "reset",
        "update",
        "save",
        "store",
        "write",
        "send",
        "emit",
        "log",
        "print",
        "warn",
        "error",
        "debug",
        "trace",
        "notify",
        "publish",
        "dispatch",
        "handle",
        "process",
        "run",
        "exec",
        "start",
        "stop",
        "close",
        "open",
        "connect",
        "init",
        "setup",
        "register",
        "unregister",
        "bind",
        "mount",
        "unmount",
        "render",
        "flush",
        "record",
        "track",
        "capture",
        "report",
        "mark",
        "lock",
        "unlock",
        "acquire",
        "release",
        "sleep",
        "wait",
        "drain",
        "ensure",
        "assert",
        "require",
        "enforce",
        "guard",
        "raise",
        "throw",
        "fail",
        "abort",
        "cancel",
        "retry",
        "refresh",
        "sync",
        "apply",
        "patch",
        "put",
        "post",
        "pop",
        "shift",
        "unshift",
        "extend",
        "merge",
        "mutate",
        "assign",
        "attach",
        "detach",
        "enable",
        "disable",
        "toggle",
        "configure",
        "install",
        "uninstall",
        "create",
        "mkdir",
        "unlink",
        "rename",
        "copy",
        "move",
        "upload",
        "download",
        "fetch",
    ];
    if EFFECTFUL_PREFIXES
        .iter()
        .any(|p| name_lower == *p || name_lower.starts_with(p))
    {
        return false;
    }

    let code = &pm.code_only;
    // If the callee raises/throws, calls an assertion/require guard, mutates state, or does I/O,
    // calling it for its validation exception or side effect is legitimate.
    if callee_may_raise_or_assert(code)
        || callees_of[callee_idx]
            .iter()
            .any(|&sub| callee_may_raise_or_assert(&prod_methods[sub].code_only))
        || code.contains("self.") && has_receiver_mutation(code, "self.")
        || code.contains("this.") && has_receiver_mutation(code, "this.")
        || code.contains("return self")
        || code.contains("return this")
        || code.contains("write_text(")
        || code.contains("write_bytes(")
        || code.contains("writeFile")
        || code.contains("subprocess.")
        || code.contains("console.")
        || code.contains("logger.")
        || code.contains("logging.")
        || code.contains("fs.")
    {
        return false;
    }

    // Must explicitly return a non-empty, non-None/null value.
    match pm.method.language.as_str() {
        "python" | "typescript" | "javascript" => code.lines().any(|line| {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("return ") {
                let r = rest.trim_end_matches(';').trim();
                !r.is_empty() && !matches!(r, "None" | "null" | "undefined" | "self" | "this")
            } else {
                false
            }
        }),
        "rust" => {
            let header = pm.method.source.split('{').next().unwrap_or("");
            header.contains("->")
                && !header.contains("-> ()")
                && !header.contains("-> Result<()")
                && !header.contains("&mut self")
        }
        _ => false,
    }
}

fn callee_may_raise_or_assert(code: &str) -> bool {
    let body = code.find('\n').map(|pos| &code[pos + 1..]).unwrap_or(code);
    contains_word(body, "raise")
        || contains_word(body, "throw")
        || contains_word(body, "assert")
        || body.contains("_require(")
        || body.contains("require(")
        || body.contains("self.require(")
        || !extract_called_guard_names(body).is_empty()
}

fn has_receiver_mutation(code: &str, prefix: &str) -> bool {
    for line in code.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            let ident_len = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .count();
            let after = rest[ident_len..].trim_start();
            if (after.starts_with('=') && !after.starts_with("=="))
                || after.starts_with("+=")
                || after.starts_with("-=")
                || after.starts_with(".push(")
                || after.starts_with(".append(")
                || after.starts_with(".add(")
                || after.starts_with(".set(")
                || after.starts_with(".delete(")
                || after.starts_with(".clear(")
                || after.starts_with(".update(")
            {
                return true;
            }
        }
    }
    false
}

fn classify_call_return_usage(
    caller: &ProdMethod<'_>,
    callee_name: &str,
    line_no: usize,
) -> Option<ReturnUsage> {
    let lines: Vec<&str> = caller.file.source.lines().collect();
    if line_no == 0 || line_no > lines.len() {
        return None;
    }
    let raw_line = lines[line_no - 1];
    let stripped = strip_line_comment(&caller.method.language, raw_line);
    let trimmed = stripped.trim();

    // Multi-line method chain continuation (e.g. `let x = journal\n  .as_ref()\n  .spent_usd();`).
    if trimmed.starts_with('.') {
        return Some(ReturnUsage::Used);
    }

    // Must actually look like a call `callee_name(` on this line (not an import, type ref, or callback ref).
    let needle = format!("{callee_name}(");
    let call_pos = trimmed.find(&needle)?;
    if call_pos > 0 {
        let prev = trimmed.as_bytes()[call_pos - 1];
        if is_ident_byte(prev) {
            return None;
        }
    }

    // Check previous non-empty line for multi-line expression continuation (e.g. `x = (\n    callee(...)`).
    if line_no >= 2 {
        let mut prev_idx = line_no - 2;
        loop {
            let prev = strip_line_comment(&caller.method.language, lines[prev_idx]).trim();
            if !prev.is_empty() {
                let is_colon_continuation = prev.ends_with(':')
                    && caller.method.language != "python"
                    && !prev.starts_with("case ")
                    && !prev.starts_with("default:");
                if prev.ends_with('(')
                    || prev.ends_with('[')
                    || prev.ends_with('{')
                    || prev.ends_with(',')
                    || prev.ends_with('=')
                    || prev.ends_with('\\')
                    || prev.ends_with("return")
                    || prev.ends_with("&&")
                    || prev.ends_with("||")
                    || prev.ends_with("and")
                    || prev.ends_with("or")
                    || prev.ends_with('?')
                    || is_colon_continuation
                    || prev.ends_with("=>")
                {
                    return Some(ReturnUsage::Used);
                }
                break;
            }
            if prev_idx == 0 {
                break;
            }
            prev_idx -= 1;
        }
    }

    // Check prefix before the call on the same line.
    let prefix = trimmed[..call_pos].trim();
    if prefix.is_empty() || prefix == "await" || prefix == "void" || prefix == "void await" {
        // Check if the call is followed by chaining/assignment/operator on the same line, or Rust implicit return.
        if caller.method.language == "rust" && !trimmed.ends_with(';') {
            return Some(ReturnUsage::Used);
        }
        // Check if the call is used in a ternary/comparison/boolean expr on the same line.
        let after_call = &trimmed[call_pos + needle.len()..];
        if let Some(close_rel) = find_matching_paren(after_call) {
            let trailing = after_call[close_rel + 1..]
                .trim()
                .trim_end_matches(';')
                .trim();
            if trailing.is_empty() {
                return Some(ReturnUsage::Discarded);
            }
            return Some(ReturnUsage::Used);
        }
        return Some(ReturnUsage::Discarded);
    }

    // Receiver call as a bare statement: `obj.callee(...)` or `await obj.callee(...)`.
    let no_await = prefix
        .strip_prefix("void ")
        .unwrap_or(prefix)
        .strip_prefix("await ")
        .unwrap_or(prefix)
        .trim();
    if no_await.ends_with('.')
        && no_await[..no_await.len() - 1]
            .bytes()
            .all(|b| is_ident_byte(b) || b == b'.')
    {
        if caller.method.language == "rust" && !trimmed.ends_with(';') {
            return Some(ReturnUsage::Used);
        }
        let after_call = &trimmed[call_pos + needle.len()..];
        if let Some(close_rel) = find_matching_paren(after_call) {
            let trailing = after_call[close_rel + 1..]
                .trim()
                .trim_end_matches(';')
                .trim();
            if trailing.is_empty() {
                return Some(ReturnUsage::Discarded);
            }
            return Some(ReturnUsage::Used);
        }
        return Some(ReturnUsage::Discarded);
    }

    Some(ReturnUsage::Used)
}

fn find_matching_paren(after_open: &str) -> Option<usize> {
    let mut depth = 1i32;
    let mut in_quote: Option<u8> = None;
    let bytes = after_open.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => in_quote = Some(b),
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

// ---------------------------------------------------------------------------
// 2. Sentinel -1 Leak (.find() / .rfind() / .indexOf() / .lastIndexOf())
// ---------------------------------------------------------------------------

fn detect_sentinel_minus_one_leaks(prod_methods: &[ProdMethod<'_>]) -> Vec<SentinelMinusOneLeak> {
    let mut leaks = Vec::<SentinelMinusOneLeak>::new();

    for pm in prod_methods {
        if !matches!(
            pm.method.language.as_str(),
            "python" | "typescript" | "javascript"
        ) {
            continue;
        }
        let raw_lines: Vec<&str> = pm.method.source.lines().collect();
        let code_lines: Vec<&str> = pm.code_only.lines().collect();
        let count = raw_lines.len().min(code_lines.len());

        for (idx, raw_line) in raw_lines.iter().enumerate().take(count) {
            let raw_trimmed = raw_line.trim();
            let Some((var_name, call_kind)) =
                parse_minus_one_sentinel_assignment(&pm.method.language, raw_trimmed)
            else {
                continue;
            };
            let assign_line = pm.method.start_line + idx;

            for (follow_idx, follow_line) in code_lines.iter().enumerate().take(count).skip(idx + 1)
            {
                let code_line = follow_line.trim();
                if code_line.is_empty() {
                    continue;
                }
                if !contains_word(code_line, &var_name) {
                    continue;
                }
                // If reassigned or guarded against -1, stop tracking this sentinel binding.
                if is_var_reassignment(code_line, &var_name)
                    || line_guards_minus_one(code_line, &var_name)
                {
                    break;
                }
                if line_uses_var_as_unchecked_index_or_slice(
                    &pm.method.language,
                    code_line,
                    &var_name,
                ) {
                    leaks.push(SentinelMinusOneLeak {
                        method: pm.method_ref.clone(),
                        var_name: var_name.clone(),
                        assign_line,
                        use_line: pm.method.start_line + follow_idx,
                        call_kind,
                    });
                    break;
                }
            }
        }
    }

    leaks.sort_by(|a, b| {
        a.method
            .file_path
            .cmp(&b.method.file_path)
            .then_with(|| a.assign_line.cmp(&b.assign_line))
    });
    leaks.truncate(MAX_SENTINEL_LEAKS);
    leaks
}

fn parse_minus_one_sentinel_assignment(
    language: &str,
    trimmed_raw: &str,
) -> Option<(String, &'static str)> {
    let rest = match language {
        "typescript" | "javascript" => trimmed_raw
            .strip_prefix("const ")
            .or_else(|| trimmed_raw.strip_prefix("let "))
            .or_else(|| trimmed_raw.strip_prefix("var "))
            .unwrap_or(trimmed_raw),
        "python" => trimmed_raw,
        _ => return None,
    };
    let ident: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if ident.len() < 2 || matches!(ident.as_str(), "if" | "while" | "return" | "for") {
        return None;
    }
    let after = rest[ident.len()..].trim_start();
    let after_type = if let Some(col) = after.strip_prefix(':') {
        let eq = col.find('=')?;
        &col[eq..]
    } else {
        after
    };
    if !after_type.starts_with('=') || after_type.starts_with("==") {
        return None;
    }
    let rhs = after_type[1..].trim();

    match language {
        "typescript" | "javascript" => {
            if rhs.contains(".indexOf(") {
                Some((ident, ".indexOf()"))
            } else if rhs.contains(".lastIndexOf(") {
                Some((ident, ".lastIndexOf()"))
            } else {
                None
            }
        }
        "python" => {
            let (call_pos, call_kind, needle_len) = if let Some(p) = rhs.find(".rfind(") {
                (p, ".rfind()", ".rfind(".len())
            } else if let Some(p) = rhs.find(".find(") {
                (p, ".find()", ".find(".len())
            } else {
                return None;
            };
            // Reject DOM/XML/soup/collection/DB `.find(...)` receivers.
            let receiver = rhs[..call_pos].trim().to_lowercase();
            const NON_STRING_RECEIVERS: &[&str] = &[
                "soup",
                "tree",
                "root",
                "elem",
                "element",
                "node",
                "xml",
                "html",
                "dom",
                "doc",
                "db",
                "col",
                "collection",
                "table",
                "repo",
                "store",
                "query",
                "session",
                "cursor",
                "client",
                "driver",
                "page",
                "locator",
                "re",
                "regex",
                "pattern",
                "matcher",
            ];
            let last_recv = receiver.rsplit('.').next().unwrap_or(&receiver);
            if NON_STRING_RECEIVERS.iter().any(|r| last_recv.contains(r)) {
                return None;
            }
            // Require a string literal first argument (`line.find(":")` / `path.rfind("/")`) and no keyword args.
            let args_rest = rhs[call_pos + needle_len..].trim_start();
            if !(args_rest.starts_with('"') || args_rest.starts_with('\'')) {
                return None;
            }
            if let Some(close) = find_matching_paren(args_rest) {
                let inside = &args_rest[..close];
                if inside.contains('=') {
                    return None;
                }
            }
            Some((ident, call_kind))
        }
        _ => None,
    }
}

fn is_var_reassignment(code_line: &str, var_name: &str) -> bool {
    let Some(after) = code_line.strip_prefix(var_name) else {
        return false;
    };
    if after.as_bytes().first().is_some_and(|&b| is_ident_byte(b)) {
        return false;
    }
    let after = after.trim_start();
    after.starts_with('=') && !after.starts_with("==")
}

fn line_guards_minus_one(code_line: &str, var_name: &str) -> bool {
    let compact: String = code_line.chars().filter(|c| !c.is_whitespace()).collect();
    let patterns = [
        format!("{var_name}=="),
        format!("{var_name}==="),
        format!("{var_name}!="),
        format!("{var_name}!=="),
        format!("{var_name}<"),
        format!("{var_name}<="),
        format!("{var_name}>"),
        format!("{var_name}>="),
        format!("=={var_name}"),
        format!("==={var_name}"),
        format!("!={var_name}"),
        format!("!=={var_name}"),
        format!("<={var_name}"),
        format!("<{var_name}"),
        format!(">={var_name}"),
        format!(">{var_name}"),
        format!("~{var_name}"),
        format!("max(0,{var_name}"),
        format!("max({var_name},0"),
    ];
    patterns.iter().any(|p| compact.contains(p))
}

fn line_uses_var_as_unchecked_index_or_slice(
    language: &str,
    code_line: &str,
    var_name: &str,
) -> bool {
    let compact: String = code_line.chars().filter(|c| !c.is_whitespace()).collect();
    match language {
        "python" => {
            compact.contains(&format!("[{var_name}]"))
                || compact.contains(&format!("[{var_name}:"))
                || compact.contains(&format!("[:{var_name}]"))
                || compact.contains(&format!("[{var_name}+"))
                || compact.contains(&format!("[{var_name}-"))
                || compact.contains(&format!(":{var_name}]"))
        }
        "typescript" | "javascript" => {
            compact.contains(&format!(".slice({var_name}"))
                || compact.contains(&format!(".slice(0,{var_name})"))
                || compact.contains(&format!(".substring(0,{var_name})"))
                || compact.contains(&format!(".substring({var_name}"))
                || compact.contains(&format!("[{var_name}]"))
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// 3. Unit / Scale Mismatch at SCIP-Resolved Call Sites
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnitFamily {
    Duration,
    Money,
    DataSize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UnitTag {
    family: UnitFamily,
    label: &'static str,
}

fn detect_unit_scale_mismatches(
    prod_methods: &[ProdMethod<'_>],
    call_sites_by_callee: &[Vec<ResolvedCallSite>],
) -> Vec<UnitScaleMismatch> {
    let mut mismatches = Vec::<UnitScaleMismatch>::new();
    let mut seen = HashSet::<(usize, usize, usize, String)>::new();

    for (callee_idx, sites) in call_sites_by_callee.iter().enumerate() {
        if sites.is_empty() {
            continue;
        }
        let callee = &prod_methods[callee_idx];
        let params = extract_callee_params(callee.method);
        let unit_params: Vec<(usize, String, UnitTag)> = params
            .iter()
            .enumerate()
            .filter_map(|(pos, name)| extract_unit_tag(name).map(|unit| (pos, name.clone(), unit)))
            .collect();
        if unit_params.is_empty() {
            continue;
        }

        for site in sites {
            let caller = &prod_methods[site.caller_idx];
            let Some(args) = extract_call_arguments_at_line(
                caller.file,
                &caller.method.language,
                &callee.method.name,
                site.line,
            ) else {
                continue;
            };

            for (pos, param_name, param_unit) in &unit_params {
                // Match keyword arg `param_name=expr` first, otherwise positional arg at `pos`.
                let matched_arg = args
                    .iter()
                    .find_map(|arg| {
                        let (k, v) = arg.split_once('=')?;
                        if !v.starts_with('=') && k.trim() == param_name {
                            Some(v.trim())
                        } else {
                            None
                        }
                    })
                    .or_else(|| {
                        args.get(*pos).and_then(|a| {
                            if a.contains('=') && !a.contains("==") {
                                None
                            } else {
                                Some(a.trim())
                            }
                        })
                    });
                let Some(arg_expr) = matched_arg else {
                    continue;
                };
                // Skip if the argument performs any arithmetic scaling (`* 1000`, `/ 1000`, etc.) or call conversion.
                if arg_expr.contains('*')
                    || arg_expr.contains('/')
                    || arg_expr.contains('(')
                    || arg_expr.contains('+')
                    || arg_expr.contains('-')
                {
                    continue;
                }
                let leaf_ident = arg_expr.rsplit('.').next().unwrap_or(arg_expr).trim();
                let Some(arg_unit) = extract_unit_tag(leaf_ident) else {
                    continue;
                };
                if arg_unit.family == param_unit.family && arg_unit.label != param_unit.label {
                    let key = (site.caller_idx, callee_idx, site.line, param_name.clone());
                    if seen.insert(key) {
                        mismatches.push(UnitScaleMismatch {
                            caller: caller.method_ref.clone(),
                            callee: callee.method_ref.clone(),
                            call_line: site.line,
                            arg_expr: arg_expr.to_string(),
                            arg_unit: arg_unit.label,
                            param_name: param_name.clone(),
                            param_unit: param_unit.label,
                        });
                    }
                }
            }
        }
    }

    mismatches.sort_by(|a, b| {
        a.caller
            .file_path
            .cmp(&b.caller.file_path)
            .then_with(|| a.call_line.cmp(&b.call_line))
    });
    mismatches.truncate(MAX_UNIT_MISMATCHES);
    mismatches
}

fn extract_unit_tag(ident: &str) -> Option<UnitTag> {
    if ident.len() < 4 {
        return None;
    }
    let tokens = split_identifier_tokens(ident);
    if tokens.len() < 2 {
        return None;
    }
    let last = tokens.last()?.as_str();
    let prev = tokens[tokens.len() - 2].as_str();

    // Handle two-token suffixes like `micro_usd` / `nano_sec`.
    if prev == "micro" && last == "usd" {
        return Some(UnitTag {
            family: UnitFamily::Money,
            label: "micro-USD",
        });
    }

    match last {
        "ms" | "millis" | "millisecond" | "milliseconds" => Some(UnitTag {
            family: UnitFamily::Duration,
            label: "milliseconds",
        }),
        "sec" | "secs" | "second" | "seconds" => Some(UnitTag {
            family: UnitFamily::Duration,
            label: "seconds",
        }),
        "mins" | "minute" | "minutes" => Some(UnitTag {
            family: UnitFamily::Duration,
            label: "minutes",
        }),
        "cent" | "cents" => Some(UnitTag {
            family: UnitFamily::Money,
            label: "cents",
        }),
        "usd" | "dollar" | "dollars" => Some(UnitTag {
            family: UnitFamily::Money,
            label: "USD/dollars",
        }),
        "byte" | "bytes" => Some(UnitTag {
            family: UnitFamily::DataSize,
            label: "bytes",
        }),
        "kb" | "kilobyte" | "kilobytes" => Some(UnitTag {
            family: UnitFamily::DataSize,
            label: "kilobytes",
        }),
        "mb" | "megabyte" | "megabytes" => Some(UnitTag {
            family: UnitFamily::DataSize,
            label: "megabytes",
        }),
        _ => None,
    }
}

fn extract_callee_params(method: &MethodRecord) -> Vec<String> {
    let header = method
        .source
        .split('{')
        .next()
        .unwrap_or(method.source.as_str());
    let Some(open) = header.find('(') else {
        return Vec::new();
    };
    let after = &header[open + 1..];
    let Some(close) = find_matching_paren(after) else {
        return Vec::new();
    };
    let inner = &after[..close];
    split_top_level_commas(inner)
        .into_iter()
        .filter_map(|raw| {
            let trimmed = raw
                .trim()
                .trim_start_matches('*')
                .trim_start_matches("mut ")
                .trim();
            if trimmed.is_empty() || trimmed == "*" || trimmed == "/" {
                return None;
            }
            let name = trimmed
                .split(':')
                .next()
                .unwrap_or(trimmed)
                .split('=')
                .next()
                .unwrap_or(trimmed)
                .trim()
                .trim_end_matches('?');
            if matches!(name, "self" | "cls" | "&self" | "&mut self") || name.is_empty() {
                return None;
            }
            Some(name.to_string())
        })
        .collect()
}

fn extract_call_arguments_at_line(
    file: &FileRecord,
    language: &str,
    callee_name: &str,
    line_no: usize,
) -> Option<Vec<String>> {
    let lines: Vec<&str> = file.source.lines().collect();
    if line_no == 0 || line_no > lines.len() {
        return None;
    }
    // Join up to 6 lines from `line_no` to cover multi-line calls cleanly.
    let end = (line_no + 5).min(lines.len());
    let snippet: String = lines[line_no - 1..end]
        .iter()
        .map(|l| strip_line_comment(language, l))
        .collect::<Vec<_>>()
        .join(" ");
    let needle = format!("{callee_name}(");
    let pos = snippet.find(&needle)?;
    if pos > 0 && is_ident_byte(snippet.as_bytes()[pos - 1]) {
        return None;
    }
    let after = &snippet[pos + needle.len()..];
    let close = find_matching_paren(after)?;
    Some(split_top_level_commas(&after[..close]))
}

fn split_top_level_commas(input: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut depth = 0i32;
    let mut in_quote: Option<char> = None;
    let mut escape = false;

    for ch in input.chars() {
        if let Some(q) = in_quote {
            current.push(ch);
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' | '`' => {
                in_quote = Some(ch);
                current.push(ch);
            }
            '(' | '[' | '{' => {
                depth += 1;
                current.push(ch);
            }
            ')' | ']' | '}' => {
                depth -= 1;
                current.push(ch);
            }
            ',' if depth == 0 => {
                let t = current.trim().to_string();
                if !t.is_empty() {
                    parts.push(t);
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    let t = current.trim().to_string();
    if !t.is_empty() {
        parts.push(t);
    }
    parts
}

// ---------------------------------------------------------------------------
// 4. Caller-Side Precondition Outlier
// ---------------------------------------------------------------------------

fn detect_caller_precondition_outliers(
    prod_methods: &[ProdMethod<'_>],
    call_sites_by_callee: &[Vec<ResolvedCallSite>],
    callers_of: &[Vec<usize>],
) -> Vec<CallerPreconditionOutlier> {
    let mut out = Vec::<CallerPreconditionOutlier>::new();

    for (callee_idx, sites) in call_sites_by_callee.iter().enumerate() {
        if sites.len() < 4 {
            continue;
        }
        let callee = &prod_methods[callee_idx];
        if is_generic_helper_name(&callee.method.name) {
            continue;
        }

        // Deduplicate by caller_idx (keep earliest call line in each caller) and require >= 2 distinct caller files.
        let mut caller_first_line = BTreeMap::<usize, usize>::new();
        for site in sites {
            let caller = &prod_methods[site.caller_idx];
            if matches!(classify_file_role(&caller.file.file_path), FileRole::Script) {
                continue;
            }
            caller_first_line
                .entry(site.caller_idx)
                .and_modify(|l| *l = (*l).min(site.line))
                .or_insert(site.line);
        }
        if caller_first_line.len() < 4 {
            continue;
        }
        let distinct_files: HashSet<&str> = caller_first_line
            .keys()
            .map(|&idx| prod_methods[idx].lower_path.as_str())
            .collect();
        if distinct_files.len() < 2 {
            continue;
        }

        // Collect concrete guard calls appearing BEFORE the call line inside each caller.
        let mut guard_to_callers = BTreeMap::<String, Vec<usize>>::new();
        let mut guards_by_caller = HashMap::<usize, BTreeSet<String>>::new();
        for (&caller_idx, &call_line) in &caller_first_line {
            let caller = &prod_methods[caller_idx];
            let before_code = code_before_call_in_method(caller, &callee.method.name, call_line);
            let guards = extract_called_guard_names(&before_code);
            for g in &guards {
                guard_to_callers
                    .entry(g.clone())
                    .or_default()
                    .push(caller_idx);
            }
            guards_by_caller.insert(caller_idx, guards);
        }

        let total = caller_first_line.len();
        for (guard_name, guarded_idxs) in guard_to_callers {
            let missing_count = total.saturating_sub(guarded_idxs.len());
            if guarded_idxs.len() < 3 || missing_count == 0 || missing_count > 2 {
                continue;
            }
            if guarded_idxs.len() * 4 < total * 3 {
                continue;
            }
            let guarded_set: HashSet<usize> = guarded_idxs.iter().copied().collect();
            let mut outliers = Vec::<AssumptionMethodRef>::new();

            for &caller_idx in caller_first_line.keys() {
                if guarded_set.contains(&caller_idx) {
                    continue;
                }
                let caller = &prod_methods[caller_idx];
                // Skip same-file internal helpers wrapping the callee (e.g. `digest` -> `canonical`).
                if caller.lower_path == callee.lower_path {
                    continue;
                }
                // Skip if this caller already invokes another guard before the call,
                // OR if this caller is an internal helper whose own callers already invoke `guard_name`.
                if !guards_by_caller
                    .get(&caller_idx)
                    .is_none_or(BTreeSet::is_empty)
                {
                    continue;
                }
                let upstream_guarded = !callers_of[caller_idx].is_empty()
                    && callers_of[caller_idx].iter().all(|&up_idx| {
                        extract_called_guard_names(&prod_methods[up_idx].code_only)
                            .contains(&guard_name)
                    });
                if upstream_guarded {
                    continue;
                }
                outliers.push(caller.method_ref.clone());
            }

            if outliers.is_empty() || outliers.len() > 2 {
                continue;
            }
            out.push(CallerPreconditionOutlier {
                callee: callee.method_ref.clone(),
                guard_label: format!("{guard_name}()"),
                total_callers: total,
                guarded_callers: guarded_idxs
                    .iter()
                    .map(|&i| prod_methods[i].method_ref.clone())
                    .collect(),
                unguarded_callers: outliers,
            });
        }
    }

    out.sort_by(|a, b| {
        b.guarded_callers
            .len()
            .cmp(&a.guarded_callers.len())
            .then_with(|| a.unguarded_callers.len().cmp(&b.unguarded_callers.len()))
            .then_with(|| a.callee.file_path.cmp(&b.callee.file_path))
    });
    out.truncate(MAX_CALLER_PRECONDITION_GROUPS);
    out
}

fn code_before_call_in_method(pm: &ProdMethod<'_>, callee_name: &str, abs_line: usize) -> String {
    let rel = abs_line.saturating_sub(pm.method.start_line);
    let mut parts: Vec<&str> = pm.code_only.lines().take(rel).collect();
    if let Some(call_line_text) = pm.code_only.lines().nth(rel) {
        let needle = format!("{callee_name}(");
        if let Some(pos) = call_line_text.find(&needle) {
            parts.push(&call_line_text[..pos]);
        } else {
            parts.push(call_line_text);
        }
    }
    parts.join("\n")
}

fn extract_called_guard_names(code_only: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let bytes = code_only.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if is_ident_start(bytes[i]) {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            let ident = &code_only[start..i];
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'(' && is_guard_callee_name(ident) {
                out.insert(ident.to_string());
            }
        } else {
            i += 1;
        }
    }
    out
}

fn is_guard_callee_name(name: &str) -> bool {
    let trimmed = name.trim_start_matches('_');
    if trimmed.len() < 6 {
        return false;
    }
    let lower = trimmed.to_lowercase();
    const PREFIXES: &[&str] = &[
        "require_",
        "require",
        "assert_",
        "assert",
        "ensure_",
        "ensure",
        "verify_",
        "verify",
        "validate_",
        "validate",
        "authorize",
        "check_auth",
        "checkauth",
        "check_permission",
        "checkpermission",
        "sanitize_",
        "normalize_public_",
        "enforce_",
        "guard_",
    ];
    if !PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return false;
    }
    !matches!(
        lower.as_str(),
        "require" | "assert" | "assert_eq" | "assert_ne" | "ensure" | "verify" | "validate"
    )
}

fn is_generic_helper_name(name: &str) -> bool {
    let lower = name.trim_start_matches('_').to_lowercase();
    matches!(
        lower.as_str(),
        "get"
            | "set"
            | "log"
            | "info"
            | "warn"
            | "error"
            | "debug"
            | "new"
            | "default"
            | "from"
            | "into"
            | "len"
            | "push"
            | "pop"
            | "read"
            | "write"
            | "close"
            | "fmt"
            | "clone"
            | "run"
            | "call"
            | "apply"
            | "parse"
            | "format"
            | "render"
            | "ok"
            | "err"
            | "json"
            | "text"
    )
}

// ---------------------------------------------------------------------------
// Shared Lexical Helpers
// ---------------------------------------------------------------------------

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

fn is_lifecycle_or_dunder(name: &str) -> bool {
    (name.starts_with("__") && name.ends_with("__"))
        || matches!(name, "constructor" | "new" | "default" | "drop" | "fmt")
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn contains_word(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut pos = 0;
    while let Some(found) = haystack[pos..].find(word) {
        let abs = pos + found;
        let prev_ok = abs == 0 || !is_ident_byte(bytes[abs - 1]);
        let end = abs + word.len();
        let next_ok = end == bytes.len() || !is_ident_byte(bytes[end]);
        if prev_ok && next_ok {
            return true;
        }
        pos = end;
    }
    false
}

fn strip_line_comment<'a>(language: &str, line: &'a str) -> &'a str {
    let is_python = language.eq_ignore_ascii_case("python");
    let bytes = line.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            in_quote = Some(b);
        } else if (is_python && b == b'#')
            || (!is_python && b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/')
        {
            return &line[..i];
        }
        i += 1;
    }
    line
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
                if !is_python && quote != b'`' && bytes[i] == b'\n' {
                    out.push('\n');
                    i += 1;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            if i < bytes.len() && bytes[i] == quote {
                i += 1;
            }
            out.push(' ');
            continue;
        }
        out.push(b as char);
        i += 1;
    }
    out
}

fn split_identifier_tokens(name: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = name.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if ch == '_' || ch == '-' {
            if !current.is_empty() {
                tokens.push(current.to_lowercase());
                current.clear();
            }
            continue;
        }
        if ch.is_ascii_uppercase()
            && !current.is_empty()
            && (chars[idx - 1].is_ascii_lowercase()
                || (idx + 1 < chars.len() && chars[idx + 1].is_ascii_lowercase()))
        {
            tokens.push(current.to_lowercase());
            current.clear();
        }
        current.push(ch);
    }
    if !current.is_empty() {
        tokens.push(current.to_lowercase());
    }
    tokens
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
    use crate::parser::parse_source_checked;
    use crate::types::Reference;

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
    fn detects_ignored_return_value_outlier_on_pure_validator() {
        let val_src = r#"
def validate_coupon(code: str) -> bool:
    return len(code) == 8 and code.isalnum()
"#;
        let c1 = "def apply_web(code: str):\n    if not validate_coupon(code):\n        return False\n    return True\n";
        let c2 = "def apply_api(code: str):\n    ok = validate_coupon(code)\n    return ok\n";
        let c3 = "def apply_cli(code: str):\n    return validate_coupon(code)\n";
        let c4 = "def apply_batch(code: str):\n    validate_coupon(code)\n    return True\n";

        let mut f_val = parse_source_checked("pkg/coupons.py", val_src.as_bytes()).unwrap();
        add_ref(&mut f_val, "validate_coupon", "pkg/web.py", 2);
        add_ref(&mut f_val, "validate_coupon", "pkg/api.py", 2);
        add_ref(&mut f_val, "validate_coupon", "pkg/cli.py", 2);
        add_ref(&mut f_val, "validate_coupon", "pkg/batch.py", 2);

        let files = vec![
            f_val,
            parse_source_checked("pkg/web.py", c1.as_bytes()).unwrap(),
            parse_source_checked("pkg/api.py", c2.as_bytes()).unwrap(),
            parse_source_checked("pkg/cli.py", c3.as_bytes()).unwrap(),
            parse_source_checked("pkg/batch.py", c4.as_bytes()).unwrap(),
        ];
        let by_lower: HashMap<String, usize> = files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let idx = build_assumption_index(&files, &by_lower, &HashSet::new());
        assert_eq!(
            idx.ignored_returns.len(),
            1,
            "got {:?}",
            idx.ignored_returns
        );
        assert_eq!(idx.ignored_returns[0].discarding_callers.len(), 1);
        assert_eq!(
            idx.ignored_returns[0].discarding_callers[0].0.method_name,
            "apply_batch"
        );
    }

    #[test]
    fn detects_unchecked_sentinel_minus_one_slice_and_skips_guarded_version() {
        let py_src = r#"
def bad_split(header: str) -> str:
    colon_idx = header.find(":")
    return header[:colon_idx]

def good_split(header: str) -> str:
    colon_idx = header.find(":")
    if colon_idx == -1:
        return header
    return header[:colon_idx]
"#;
        let files = vec![parse_source_checked("pkg/headers.py", py_src.as_bytes()).unwrap()];
        let by_lower: HashMap<String, usize> = files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let idx = build_assumption_index(&files, &by_lower, &HashSet::new());
        assert_eq!(idx.sentinel_leaks.len(), 1, "got {:?}", idx.sentinel_leaks);
        assert_eq!(idx.sentinel_leaks[0].method.method_name, "bad_split");
        assert_eq!(idx.sentinel_leaks[0].var_name, "colon_idx");
    }

    #[test]
    fn detects_unit_scale_mismatch_at_call_site_and_skips_converted_calls() {
        let callee_src = r#"
export function scheduleJob(name: string, timeoutSeconds: number): void {
  void name;
  void timeoutSeconds;
}
"#;
        let caller_src = r#"
export function badCaller(timeoutMs: number): void {
  scheduleJob("sync", timeoutMs);
}

export function goodCaller(timeoutMs: number): void {
  scheduleJob("sync", timeoutMs / 1000);
}
"#;
        let mut f_callee = parse_source_checked("src/jobs.ts", callee_src.as_bytes()).unwrap();
        add_ref(&mut f_callee, "scheduleJob", "src/runner.ts", 3);
        add_ref(&mut f_callee, "scheduleJob", "src/runner.ts", 7);

        let files = vec![
            f_callee,
            parse_source_checked("src/runner.ts", caller_src.as_bytes()).unwrap(),
        ];
        let by_lower: HashMap<String, usize> = files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let idx = build_assumption_index(&files, &by_lower, &HashSet::new());
        assert_eq!(
            idx.unit_mismatches.len(),
            1,
            "got {:?}",
            idx.unit_mismatches
        );
        assert_eq!(idx.unit_mismatches[0].caller.method_name, "badCaller");
        assert_eq!(idx.unit_mismatches[0].arg_unit, "milliseconds");
        assert_eq!(idx.unit_mismatches[0].param_unit, "seconds");
    }

    #[test]
    fn detects_caller_precondition_outlier_before_shared_callee() {
        let callee_src = "export function transferFunds(accountId: string, amount: number) { return accountId + String(amount); }\n";
        let c1 = "export function webTransfer(req: Request, id: string, n: number) { requireOperatorAuth(req); return transferFunds(id, n); }\n";
        let c2 = "export function mobileTransfer(req: Request, id: string, n: number) { requireOperatorAuth(req); return transferFunds(id, n); }\n";
        let c3 = "export function apiTransfer(req: Request, id: string, n: number) { requireOperatorAuth(req); return transferFunds(id, n); }\n";
        let c4 = "export function webhookTransfer(id: string, n: number) { return transferFunds(id, n); }\n";

        let mut f_callee = parse_source_checked("src/ledger.ts", callee_src.as_bytes()).unwrap();
        add_ref(&mut f_callee, "transferFunds", "src/web.ts", 1);
        add_ref(&mut f_callee, "transferFunds", "src/mobile.ts", 1);
        add_ref(&mut f_callee, "transferFunds", "src/api.ts", 1);
        add_ref(&mut f_callee, "transferFunds", "src/webhook.ts", 1);

        let files = vec![
            f_callee,
            parse_source_checked("src/web.ts", c1.as_bytes()).unwrap(),
            parse_source_checked("src/mobile.ts", c2.as_bytes()).unwrap(),
            parse_source_checked("src/api.ts", c3.as_bytes()).unwrap(),
            parse_source_checked("src/webhook.ts", c4.as_bytes()).unwrap(),
        ];
        let by_lower: HashMap<String, usize> = files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let idx = build_assumption_index(&files, &by_lower, &HashSet::new());
        assert_eq!(
            idx.caller_preconditions.len(),
            1,
            "got {:?}",
            idx.caller_preconditions
        );
        assert_eq!(
            idx.caller_preconditions[0].unguarded_callers[0].method_name,
            "webhookTransfer"
        );
    }

    #[test]
    fn skips_guarded_less_equal_zero_and_dynamic_comparison_for_sentinel_minus_one() {
        let ts_src = r#"
export function parseAuth(raw: string): string | null {
  const sep = raw.indexOf(":");
  if (sep <= 0) return null;
  return raw.slice(0, sep);
}

export function stripPort(host: string): string {
  const portStart = host.lastIndexOf(":");
  const hasPort = portStart > host.lastIndexOf("]");
  return hasPort ? host.slice(0, portStart) : host;
}
"#;
        let files = vec![parse_source_checked("src/auth.ts", ts_src.as_bytes()).unwrap()];
        let by_lower: HashMap<String, usize> = files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let idx = build_assumption_index(&files, &by_lower, &HashSet::new());
        assert!(
            idx.sentinel_leaks.is_empty(),
            "<= 0 and dynamic > comparisons guard against -1: {:?}",
            idx.sentinel_leaks
        );
    }

    #[test]
    fn skips_higher_order_with_lock_and_multiline_method_chains_for_ignored_returns() {
        let lock_src = r#"
export async function withStorageLock<T>(fn: () => Promise<T>): Promise<T> {
  return await fn();
}
"#;
        let c1 = "export async function a() { const v = await withStorageLock(async () => 1); return v; }\n";
        let c2 = "export async function b() { const v = await withStorageLock(async () => 2); return v; }\n";
        let c3 = "export async function c() { const v = await withStorageLock(async () => 3); return v; }\n";
        let c4 = "export async function d() { await withStorageLock(async () => {}); }\n";
        let mut f_lock = parse_source_checked("src/lock.ts", lock_src.as_bytes()).unwrap();
        add_ref(&mut f_lock, "withStorageLock", "src/a.ts", 1);
        add_ref(&mut f_lock, "withStorageLock", "src/b.ts", 1);
        add_ref(&mut f_lock, "withStorageLock", "src/c.ts", 1);
        add_ref(&mut f_lock, "withStorageLock", "src/d.ts", 1);
        let files = vec![
            f_lock,
            parse_source_checked("src/a.ts", c1.as_bytes()).unwrap(),
            parse_source_checked("src/b.ts", c2.as_bytes()).unwrap(),
            parse_source_checked("src/c.ts", c3.as_bytes()).unwrap(),
            parse_source_checked("src/d.ts", c4.as_bytes()).unwrap(),
        ];
        let by_lower: HashMap<String, usize> = files
            .iter()
            .enumerate()
            .map(|(i, f)| (f.file_path.to_lowercase(), i))
            .collect();
        let idx = build_assumption_index(&files, &by_lower, &HashSet::new());
        assert!(
            idx.ignored_returns.is_empty(),
            "higher-order `with*` lock wrappers should not trigger ignored-return outliers: {:?}",
            idx.ignored_returns
        );
    }

    #[test]
    #[ignore = "set SNIFF_ASSUMPTION_AUDIT_REPO to audit real repositories at $0 LLM cost"]
    fn live_repository_audits_caller_callee_assumptions() {
        let repo = std::env::var("SNIFF_ASSUMPTION_AUDIT_REPO")
            .expect("set SNIFF_ASSUMPTION_AUDIT_REPO to a local repository path");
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
        let idx = build_assumption_index(&parsed, &by_lower, &HashSet::new());
        println!("=== ASSUMPTION AUDIT: {repo} ({} files) ===", parsed.len());
        println!("Ignored return outliers ({}):", idx.ignored_returns.len());
        for g in &idx.ignored_returns {
            println!(
                "  callee {}:{}::{} ({}/{}) discarding={:?}",
                short_path_tail(&g.callee.file_path),
                g.callee.start_line,
                g.callee.method_name,
                g.using_callers.len(),
                g.total_callers,
                g.discarding_callers
                    .iter()
                    .map(|(m, l)| format!(
                        "{}:L{}::{}",
                        short_path_tail(&m.file_path),
                        l,
                        m.method_name
                    ))
                    .collect::<Vec<_>>()
            );
        }
        println!("Sentinel -1 leaks ({}):", idx.sentinel_leaks.len());
        for s in &idx.sentinel_leaks {
            println!(
                "  {}:{}::{} var={} ({} L{} -> use L{})",
                short_path_tail(&s.method.file_path),
                s.method.start_line,
                s.method.method_name,
                s.var_name,
                s.call_kind,
                s.assign_line,
                s.use_line
            );
        }
        println!("Unit/scale mismatches ({}):", idx.unit_mismatches.len());
        for u in &idx.unit_mismatches {
            println!(
                "  {}:L{}::{} passes {} ({}) -> {}::{} ({})",
                short_path_tail(&u.caller.file_path),
                u.call_line,
                u.caller.method_name,
                u.arg_expr,
                u.arg_unit,
                u.callee.method_name,
                u.param_name,
                u.param_unit
            );
        }
        println!(
            "Caller precondition outliers ({}):",
            idx.caller_preconditions.len()
        );
        for c in &idx.caller_preconditions {
            println!(
                "  callee {}:{}::{} guard={} ({}/{}) outliers={:?}",
                short_path_tail(&c.callee.file_path),
                c.callee.start_line,
                c.callee.method_name,
                c.guard_label,
                c.guarded_callers.len(),
                c.total_callers,
                c.unguarded_callers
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
}
