use super::is_test_path;
use crate::roles::{FileRole, classify_file_role};
use crate::types::{FileRecord, MethodRecord};
use std::collections::{BTreeMap, HashMap, HashSet};

const MAX_REDUNDANCIES_PER_METHOD: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RedundancyKind {
    NonNullableNullCheck,
    RedundantTypeGuard,
    DefinitelyInitializedLocalCheck,
    DominatingDuplicateGuard,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TypeProvenRedundancy {
    pub(super) kind: RedundancyKind,
    pub(super) line: usize,
    pub(super) subject: String,
    pub(super) check_expr: String,
    pub(super) proof_detail: String,
}

impl TypeProvenRedundancy {
    pub(super) fn render(&self) -> String {
        let label = match self.kind {
            RedundancyKind::NonNullableNullCheck => "non-nullable null/None check",
            RedundancyKind::RedundantTypeGuard => "redundant runtime type check",
            RedundancyKind::DefinitelyInitializedLocalCheck => "definitely-initialized local check",
            RedundancyKind::DominatingDuplicateGuard => "duplicate dominating guard",
        };
        format!(
            "type-proven redundancy observation ({label}, line {}): `{}` on `{}` is redundant because {}",
            self.line, self.check_expr, self.subject, self.proof_detail
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrimitiveKind {
    String,
    Number,
    Boolean,
    Array,
    BigInt,
    Symbol,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TypeSource {
    CompilerSignature,
    SourceAnnotation,
    LocalInitializer,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BindingType {
    raw_type: String,
    non_nullable: bool,
    primitive_kind: Option<PrimitiveKind>,
    exact_class: Option<String>,
    source: TypeSource,
    declared_line: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum NullDomain {
    /// Matches both null and undefined (JS `== null`, Python `is None`, Rust `is_none()`, Kotlin/Java `== null`, Go `== nil`).
    Nullish,
    /// JS/TS strict `=== null` / `!== null`.
    StrictNull,
    /// JS/TS strict `=== undefined` / `!== undefined`.
    StrictUndefined,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum NarrowedFact {
    NonNull(NullDomain),
    Null(NullDomain),
    Truthy,
    NonEmpty,
    Empty,
    TypeOf(String),
    IsArray,
    IsInstance(String),
}

#[derive(Default)]
struct GuardScopeFrame {
    depth: usize,
    branch_facts: BTreeMap<String, Vec<(NarrowedFact, usize)>>,
    sibling_facts: BTreeMap<String, Vec<(NarrowedFact, usize)>>,
    /// Facts established by an early-exit block that become valid in the PARENT frame once this block exits.
    promote_on_exit: BTreeMap<String, Vec<(NarrowedFact, usize)>>,
}

#[derive(Debug, Clone)]
enum ExtractedCheck {
    Null {
        subject: String,
        checks_is_null: bool,
        domain: NullDomain,
        expr: String,
    },
    TypeOf {
        subject: String,
        expected_typeof: String,
        is_negated: bool,
        expr: String,
    },
    ArrayIsArray {
        subject: String,
        is_negated: bool,
        expr: String,
    },
    IsInstance {
        subject: String,
        expected_class: String,
        is_negated: bool,
        expr: String,
    },
    Truthiness {
        subject: String,
        is_negated: bool,
        expr: String,
    },
    Empty {
        subject: String,
        checks_is_empty: bool,
        expr: String,
    },
}

impl ExtractedCheck {
    fn subject(&self) -> &str {
        match self {
            Self::Null { subject, .. }
            | Self::TypeOf { subject, .. }
            | Self::ArrayIsArray { subject, .. }
            | Self::IsInstance { subject, .. }
            | Self::Truthiness { subject, .. }
            | Self::Empty { subject, .. } => subject,
        }
    }

    fn expr(&self) -> &str {
        match self {
            Self::Null { expr, .. }
            | Self::TypeOf { expr, .. }
            | Self::ArrayIsArray { expr, .. }
            | Self::IsInstance { expr, .. }
            | Self::Truthiness { expr, .. }
            | Self::Empty { expr, .. } => expr,
        }
    }
}

pub(super) fn detect_type_proven_redundancies(
    file: &FileRecord,
    method: &MethodRecord,
    compiler_context: Option<&str>,
) -> Vec<TypeProvenRedundancy> {
    let lower_path = file.file_path.to_lowercase();
    if is_test_path(&lower_path) {
        return Vec::new();
    }
    if matches!(
        classify_file_role(&file.file_path),
        FileRole::Test
            | FileRole::Fixture
            | FileRole::Example
            | FileRole::Docs
            | FileRole::Generated
    ) {
        return Vec::new();
    }
    if !matches!(
        method.language.as_str(),
        "typescript" | "javascript" | "python" | "rust" | "go" | "java" | "kotlin"
    ) {
        return Vec::new();
    }

    let has_unsafe_type_escape = method_has_type_escape(&method.source);
    let is_boundary_validator = is_validation_or_parsing_method(&method.name);
    let allow_param_type_checks =
        can_trust_parameter_types(method, has_unsafe_type_escape, is_boundary_validator);

    let mut param_types = HashMap::<String, BindingType>::new();
    if let Some(ctx) = compiler_context {
        for (name, ty) in extract_compiler_signature_param_types(ctx, &method.language) {
            param_types.insert(name, ty);
        }
    }
    for (name, ty) in extract_source_signature_param_types(method) {
        param_types.entry(name).or_insert(ty);
    }

    let raw_lines: Vec<&str> = method.source.lines().collect();
    if raw_lines.len() <= 1 {
        return Vec::new();
    }

    let is_python = method.language == "python";
    let mut local_types = HashMap::<String, BindingType>::new();
    let mut reassigned_vars = HashSet::<String>::new();
    let mut frames: Vec<GuardScopeFrame> = vec![GuardScopeFrame {
        depth: 0,
        ..GuardScopeFrame::default()
    }];
    let mut brace_depth = 0usize;
    let mut pending_branch_facts: Option<BTreeMap<String, Vec<(NarrowedFact, usize)>>> = None;
    let mut pending_promote_on_exit: Option<BTreeMap<String, Vec<(NarrowedFact, usize)>>> = None;

    let mut findings = Vec::new();
    let mut seen_keys = HashSet::<(usize, String)>::new();
    let body_start_idx = find_body_start_line(&raw_lines, is_python);
    let mut active_multiline_delimiter: Option<&'static str> = None;

    for (line_idx, raw_line) in raw_lines.iter().enumerate() {
        let abs_line = method.start_line + line_idx;
        let trimmed = raw_line.trim();
        if let Some(delim) = active_multiline_delimiter {
            if trimmed.contains(delim) {
                active_multiline_delimiter = None;
            }
            continue;
        }
        if let Some(delim) = starts_unclosed_multiline_string(trimmed, &method.language) {
            active_multiline_delimiter = Some(delim);
            continue;
        }
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with("//")
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
        {
            continue;
        }
        let line = strip_inline_comment(trimmed, &method.language);
        if line.is_empty() {
            continue;
        }

        // Update lexical scope stack. Always push a frame on every indentation/brace increase
        // so early-exit sibling facts inside an `if`/`elif`/`except`/`match` arm never leak out.
        if is_python {
            let indent = leading_indent(raw_line);
            if line_idx >= body_start_idx && frames.len() == 1 && frames[0].depth == 0 {
                frames[0].depth = indent;
            }
            let top_depth = frames.last().map_or(0, |f| f.depth);
            if line_idx >= body_start_idx && indent > top_depth {
                frames.push(GuardScopeFrame {
                    depth: indent,
                    branch_facts: pending_branch_facts.take().unwrap_or_default(),
                    promote_on_exit: pending_promote_on_exit.take().unwrap_or_default(),
                    ..GuardScopeFrame::default()
                });
            } else {
                pending_branch_facts = None;
                pending_promote_on_exit = None;
            }
            while frames.len() > 1 && indent < frames.last().map_or(0, |f| f.depth) {
                pop_frame_and_promote(&mut frames);
            }
            if frames.len() > 1
                && indent == frames.last().map_or(0, |f| f.depth)
                && (line.starts_with("elif ")
                    || line.starts_with("else:")
                    || line.starts_with("except ")
                    || line.starts_with("except:")
                    || line.starts_with("finally:"))
            {
                pop_frame_and_promote(&mut frames);
            }
        } else {
            let leading_closes = line.chars().take_while(|&c| c == '}').count();
            if leading_closes > 0 {
                brace_depth = brace_depth.saturating_sub(leading_closes);
                while frames.len() > 1 && frames.last().map_or(0, |f| f.depth) > brace_depth {
                    pop_frame_and_promote(&mut frames);
                }
            }
            let top_depth = frames.last().map_or(0, |f| f.depth);
            if line_idx >= body_start_idx && brace_depth > top_depth {
                frames.push(GuardScopeFrame {
                    depth: brace_depth,
                    branch_facts: pending_branch_facts.take().unwrap_or_default(),
                    promote_on_exit: pending_promote_on_exit.take().unwrap_or_default(),
                    ..GuardScopeFrame::default()
                });
            }
        }

        if line_idx < body_start_idx {
            if !is_python {
                let (opens, closes) = count_line_braces(line);
                let leading_closes = line.chars().take_while(|&c| c == '}').count();
                brace_depth = brace_depth
                    .saturating_add(opens)
                    .saturating_sub(closes.saturating_sub(leading_closes));
                if let Some(root) = frames.first_mut() {
                    root.depth = brace_depth;
                }
            }
            continue;
        }

        // Entering a loop or exception-catch block invalidates sibling assumptions conservatively.
        if is_loop_or_catch_header(line, is_python) {
            if let Some(frame) = frames.last_mut() {
                frame.sibling_facts.clear();
            }
            pending_branch_facts = None;
            pending_promote_on_exit = None;
        }

        // Track local variable initializations & reassignments.
        if let Some((var_name, opt_binding)) =
            extract_local_declaration(line, &method.language, abs_line, frames.len() == 1)
        {
            if let Some(binding) = opt_binding {
                if !reassigned_vars.contains(&var_name) && !local_types.contains_key(&var_name) {
                    local_types.insert(var_name.clone(), binding);
                } else {
                    reassigned_vars.insert(var_name.clone());
                    local_types.remove(&var_name);
                }
            } else {
                reassigned_vars.insert(var_name.clone());
                local_types.remove(&var_name);
            }
            invalidate_facts_for_var(&mut frames, &var_name);
        } else {
            for mutated in extract_mutated_vars(line, &method.language) {
                reassigned_vars.insert(mutated.clone());
                local_types.remove(&mutated);
                invalidate_facts_for_var(&mut frames, &mutated);
            }
        }

        // Inspect conditional guards on this line.
        if is_conditional_header(line, is_python)
            && !is_rust_binding_conditional(line, &method.language)
        {
            let checks = extract_conditional_checks(line, &method.language);
            let branch_raises_type_error =
                branch_raises_validation_error(line, &raw_lines, line_idx, is_python);

            for check in &checks {
                if findings.len() >= MAX_REDUNDANCIES_PER_METHOD {
                    break;
                }
                let subject = check.subject();
                // 1. Dominating duplicate guard (sound across all languages, even exported functions).
                if let Some((kind, detail)) = check_against_dominating_facts(check, &frames) {
                    if seen_keys.insert((abs_line, subject.to_string())) {
                        findings.push(TypeProvenRedundancy {
                            kind,
                            line: abs_line,
                            subject: subject.to_string(),
                            check_expr: check.expr().to_string(),
                            proof_detail: detail,
                        });
                    }
                    continue;
                }

                // Only check single-identifier subjects against param/local type tables.
                if subject.contains('.') || reassigned_vars.contains(subject) {
                    continue;
                }

                // 2. Definitely-initialized local check (sound across all languages).
                if let Some(local_ty) = local_types.get(subject) {
                    if let Some((kind, detail)) =
                        check_against_binding_type(check, local_ty, &method.language)
                        && seen_keys.insert((abs_line, subject.to_string()))
                    {
                        findings.push(TypeProvenRedundancy {
                            kind,
                            line: abs_line,
                            subject: subject.to_string(),
                            check_expr: check.expr().to_string(),
                            proof_detail: detail,
                        });
                    }
                    continue;
                }

                // 3. Compiler-resolved / annotated parameter type check (guarded against runtime boundaries).
                if allow_param_type_checks
                    && !branch_raises_type_error
                    && !is_untrusted_param_name(subject)
                    && let Some(param_ty) = param_types.get(subject)
                    && let Some((kind, detail)) =
                        check_against_binding_type(check, param_ty, &method.language)
                    && seen_keys.insert((abs_line, subject.to_string()))
                {
                    findings.push(TypeProvenRedundancy {
                        kind,
                        line: abs_line,
                        subject: subject.to_string(),
                        check_expr: check.expr().to_string(),
                        proof_detail: detail,
                    });
                }
            }

            // Record newly established narrowing facts for subsequent lines / child branch.
            // Skip incomplete multi-line conditional headers (whose condition continues on later lines).
            let single_line_condition_complete =
                is_single_line_conditional_complete(line, is_python);
            if single_line_condition_complete
                && !checks.is_empty()
                && !is_loop_or_catch_header(line, is_python)
            {
                let cond_text = extract_condition_slice(line, is_python);
                let has_and = contains_logical_and(cond_text, is_python);
                let has_or = contains_logical_or(cond_text, is_python);
                if is_early_exit_guard_clause(line, &raw_lines, line_idx, is_python) {
                    // For `if (a || b) return`, BOTH `!a` and `!b` hold AFTER the guard closes.
                    // For `if (a && b) return`, neither individual clause holds after the guard.
                    if !has_and {
                        let mut inv_map = BTreeMap::<String, Vec<(NarrowedFact, usize)>>::new();
                        for check in &checks {
                            if let Some(inv) = inverted_fact_for_check(check) {
                                inv_map
                                    .entry(check.subject().to_string())
                                    .or_default()
                                    .push((inv, abs_line));
                            }
                        }
                        if !inv_map.is_empty() {
                            if is_inline_single_line_early_exit(line, is_python) {
                                if let Some(frame) = frames.last_mut() {
                                    for (k, vals) in inv_map {
                                        frame.sibling_facts.entry(k).or_default().extend(vals);
                                    }
                                }
                            } else {
                                // Defer promotion to parent frame until this early-exit block closes
                                // so statements INSIDE the early-exit block never see the inverted fact.
                                pending_promote_on_exit = Some(inv_map);
                            }
                        }
                    }
                } else if !has_or
                    && ((!is_python && line.contains('{')) || (is_python && line.ends_with(':')))
                {
                    // For `if (a && b) { ... }`, BOTH `a` and `b` hold inside the branch.
                    let mut map = BTreeMap::<String, Vec<(NarrowedFact, usize)>>::new();
                    for check in &checks {
                        if let Some(pos) = positive_fact_for_check(check) {
                            map.entry(check.subject().to_string())
                                .or_default()
                                .push((pos, abs_line));
                        }
                    }
                    if !map.is_empty() {
                        pending_branch_facts = Some(map);
                    }
                }
            }
        }

        // Update brace depth at end of line for brace languages.
        if !is_python {
            let (opens, closes) = count_line_braces(line);
            let leading_closes = line.chars().take_while(|&c| c == '}').count();
            let trailing_closes = closes.saturating_sub(leading_closes);
            brace_depth = brace_depth.saturating_add(opens);
            if brace_depth > frames.last().map_or(0, |f| f.depth) {
                frames.push(GuardScopeFrame {
                    depth: brace_depth,
                    branch_facts: pending_branch_facts.take().unwrap_or_default(),
                    promote_on_exit: pending_promote_on_exit.take().unwrap_or_default(),
                    ..GuardScopeFrame::default()
                });
            } else {
                pending_branch_facts = None;
                pending_promote_on_exit = None;
            }
            if trailing_closes > 0 {
                brace_depth = brace_depth.saturating_sub(trailing_closes);
                while frames.len() > 1 && frames.last().map_or(0, |f| f.depth) > brace_depth {
                    pop_frame_and_promote(&mut frames);
                }
            }
        }
    }

    findings
}

fn pop_frame_and_promote(frames: &mut Vec<GuardScopeFrame>) {
    if let Some(popped) = frames.pop()
        && !popped.promote_on_exit.is_empty()
        && let Some(parent) = frames.last_mut()
    {
        for (k, vals) in popped.promote_on_exit {
            parent.sibling_facts.entry(k).or_default().extend(vals);
        }
    }
}

fn is_single_line_conditional_complete(line: &str, is_python: bool) -> bool {
    if is_python {
        line.contains(':')
    } else {
        line.contains('{')
            || line.contains("return")
            || line.contains("throw ")
            || line.contains("continue")
            || line.contains("break")
    }
}

fn is_inline_single_line_early_exit(line: &str, is_python: bool) -> bool {
    if is_python {
        line.split_once(':')
            .is_some_and(|(_, tail)| !tail.trim().is_empty())
    } else {
        !line.contains('{') || line.contains('}')
    }
}

fn can_trust_parameter_types(
    method: &MethodRecord,
    has_unsafe_type_escape: bool,
    is_boundary_validator: bool,
) -> bool {
    if has_unsafe_type_escape || is_boundary_validator {
        return false;
    }
    match method.language.as_str() {
        // Sound compile-time/runtime-enforced nullability:
        "kotlin" | "rust" | "go" | "java" => true,
        // Erased/gradual types: only trust parameters on non-exported/internal helpers!
        "typescript" => !method.is_exported,
        "python" => !method.is_exported && method.name.starts_with('_'),
        _ => false,
    }
}

fn method_has_type_escape(source: &str) -> bool {
    source.contains("@ts-ignore")
        || source.contains("@ts-expect-error")
        || source.contains("as any")
        || source.contains("as unknown")
        || source.contains("# type: ignore")
        || source.contains("typing.cast(")
        || source.contains("JSON.parse(")
}

fn is_validation_or_parsing_method(name: &str) -> bool {
    let lower = name.trim_start_matches('_').to_lowercase();
    const PREFIXES: &[&str] = &[
        "parse",
        "validate",
        "normalize",
        "decode",
        "deserialize",
        "coerce",
        "sanitize",
        "assert",
        "ensure",
        "guard",
        "check",
        "verify",
        "from_",
        "load",
        "read",
        "extract",
        "convert",
        "safe_",
        "is_",
        "has_",
        "to_",
    ];
    if PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    let clean = name.trim_start_matches('_');
    for camel in ["is", "has", "to", "as", "from", "safe"] {
        if let Some(rest) = clean.strip_prefix(camel)
            && rest.chars().next().is_some_and(|c| c.is_ascii_uppercase())
        {
            return true;
        }
    }
    false
}

fn is_untrusted_param_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    matches!(
        lower.as_str(),
        "raw"
            | "input"
            | "payload"
            | "body"
            | "json"
            | "data"
            | "value"
            | "val"
            | "obj"
            | "object"
            | "item"
            | "entry"
            | "record"
            | "row"
            | "unknown"
            | "arg"
            | "args"
            | "params"
            | "query"
            | "config"
            | "cfg"
            | "opts"
            | "options"
            | "env"
            | "headers"
            | "req"
            | "request"
            | "res"
            | "response"
            | "event"
            | "msg"
            | "message"
            | "err"
            | "error"
            | "ctx"
            | "context"
    )
}

fn extract_compiler_signature_param_types(
    compiler_context: &str,
    language: &str,
) -> HashMap<String, BindingType> {
    let sig_lines: Vec<&str> = compiler_context
        .lines()
        .filter_map(|line| line.trim().strip_prefix("compiler signature:"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if sig_lines.is_empty() {
        return HashMap::new();
    }

    // Require agreement across every observed compiler world signature.
    let mut agreed: Option<HashMap<String, BindingType>> = None;
    for sig in sig_lines {
        let parsed = parse_signature_params(sig, language, TypeSource::CompilerSignature, 0);
        match &mut agreed {
            None => agreed = Some(parsed),
            Some(acc) => {
                acc.retain(|k, v| parsed.get(k) == Some(v));
            }
        }
    }
    agreed.unwrap_or_default()
}

fn extract_source_signature_param_types(method: &MethodRecord) -> HashMap<String, BindingType> {
    let mut header = String::new();
    for line in method.source.lines().take(12) {
        header.push_str(line.trim());
        header.push(' ');
        if (method.language == "python" && line.trim_end().ends_with(':'))
            || (method.language != "python" && line.contains('{'))
        {
            break;
        }
    }
    parse_signature_params(
        &header,
        &method.language,
        TypeSource::SourceAnnotation,
        method.start_line,
    )
}

fn parse_signature_params(
    sig: &str,
    language: &str,
    source: TypeSource,
    declared_line: usize,
) -> HashMap<String, BindingType> {
    let mut out = HashMap::new();
    let Some(param_slice) = extract_first_param_list(sig) else {
        return out;
    };
    for raw_param in split_top_level_commas(param_slice) {
        let param = raw_param.trim();
        if param.is_empty()
            || param == "self"
            || param == "cls"
            || param == "&self"
            || param == "&mut self"
            || param == "/"
            || param == "*"
            || param.starts_with("...")
            || param.starts_with('*')
        {
            continue;
        }
        // Split off default value `= ...` outside brackets.
        let (decl_part, default_part) = match split_top_level_once(param, '=') {
            Some((d, def)) => (d, Some(def)),
            None => (param, None),
        };
        if let Some(default_val) = default_part {
            let dt = default_val.trim();
            if matches!(dt, "None" | "null" | "undefined" | "nil") {
                continue;
            }
        }
        let decl = decl_part.trim();
        match language {
            "typescript" | "python" | "kotlin" | "rust" => {
                let Some((lhs, rhs)) = split_top_level_once(decl, ':') else {
                    continue;
                };
                let lhs_trim = lhs.trim();
                // Skip TS optional params `x?: string` or destructured params `{ a }: Foo`.
                if lhs_trim.ends_with('?') || lhs_trim.contains('{') || lhs_trim.contains('[') {
                    continue;
                }
                let name = lhs_trim
                    .trim_start_matches("val ")
                    .trim_start_matches("var ")
                    .trim_start_matches("readonly ")
                    .trim_start_matches("mut ")
                    .trim();
                if !is_simple_ident(name) {
                    continue;
                }
                if let Some(binding) =
                    parse_strict_type(rhs.trim(), language, source, declared_line)
                {
                    out.insert(name.to_string(), binding);
                }
            }
            "java" => {
                let has_nonnull = decl.contains("@NonNull") || decl.contains("@NotNull");
                let cleaned = decl
                    .replace("@NonNull", "")
                    .replace("@NotNull", "")
                    .replace("final ", "");
                let tokens: Vec<&str> = cleaned.split_whitespace().collect();
                if tokens.len() >= 2 {
                    let name = tokens[tokens.len() - 1];
                    let ty_str = tokens[..tokens.len() - 1].join(" ");
                    if is_simple_ident(name)
                        && (has_nonnull || is_java_primitive(&ty_str))
                        && let Some(binding) =
                            parse_strict_type(&ty_str, language, source, declared_line)
                    {
                        out.insert(name.to_string(), binding);
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn parse_strict_type(
    raw: &str,
    language: &str,
    source: TypeSource,
    declared_line: usize,
) -> Option<BindingType> {
    let trimmed = raw.trim().trim_start_matches("readonly ").trim();
    if trimmed.is_empty() {
        return None;
    }
    // Reject unions, intersections, nullable markers, wildcards, and dynamic types.
    if trimmed.contains('|')
        || trimmed.contains('&')
        || trimmed.contains('?')
        || trimmed.contains("=>")
        || trimmed.starts_with('{')
        || trimmed.starts_with('(')
    {
        return None;
    }
    let lower = trimmed.to_lowercase();
    const REJECT_EXACT: &[&str] = &[
        "any",
        "unknown",
        "never",
        "object",
        "void",
        "null",
        "undefined",
        "none",
        "nil",
        "self",
    ];
    if REJECT_EXACT.contains(&lower.as_str()) {
        return None;
    }
    const REJECT_PREFIXES: &[&str] = &[
        "optional[",
        "optional<",
        "union[",
        "option<",
        "result<",
        "maybe<",
        "nullable<",
        "partial<",
        "record<",
        "pick<",
        "omit<",
        "keyof ",
        "typeof ",
        "iterable<",
        "promise<",
        "awaitable[",
    ];
    if REJECT_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return None;
    }
    // Single-letter uppercase type parameter (`T`, `K`, `V`, ...).
    if trimmed.len() == 1 && trimmed.chars().all(|c| c.is_ascii_uppercase()) {
        return None;
    }

    match language {
        "typescript" => {
            if trimmed == "string" {
                return Some(BindingType {
                    raw_type: trimmed.to_string(),
                    non_nullable: true,
                    primitive_kind: Some(PrimitiveKind::String),
                    exact_class: None,
                    source,
                    declared_line,
                });
            }
            if trimmed == "number" {
                return Some(BindingType {
                    raw_type: trimmed.to_string(),
                    non_nullable: true,
                    primitive_kind: Some(PrimitiveKind::Number),
                    exact_class: None,
                    source,
                    declared_line,
                });
            }
            if trimmed == "boolean" {
                return Some(BindingType {
                    raw_type: trimmed.to_string(),
                    non_nullable: true,
                    primitive_kind: Some(PrimitiveKind::Boolean),
                    exact_class: None,
                    source,
                    declared_line,
                });
            }
            if trimmed == "bigint" {
                return Some(BindingType {
                    raw_type: trimmed.to_string(),
                    non_nullable: true,
                    primitive_kind: Some(PrimitiveKind::BigInt),
                    exact_class: None,
                    source,
                    declared_line,
                });
            }
            if trimmed == "symbol" {
                return Some(BindingType {
                    raw_type: trimmed.to_string(),
                    non_nullable: true,
                    primitive_kind: Some(PrimitiveKind::Symbol),
                    exact_class: None,
                    source,
                    declared_line,
                });
            }
            if trimmed.ends_with("[]")
                || trimmed.starts_with("Array<")
                || trimmed.starts_with("ReadonlyArray<")
            {
                return Some(BindingType {
                    raw_type: trimmed.to_string(),
                    non_nullable: true,
                    primitive_kind: Some(PrimitiveKind::Array),
                    exact_class: Some("Array".to_string()),
                    source,
                    declared_line,
                });
            }
            let base = trimmed.split('<').next().unwrap_or(trimmed).trim();
            if is_pascal_type_ident(base) {
                return Some(BindingType {
                    raw_type: trimmed.to_string(),
                    non_nullable: true,
                    primitive_kind: None,
                    exact_class: Some(base.to_string()),
                    source,
                    declared_line,
                });
            }
            None
        }
        "python" => {
            let base = trimmed.split('[').next().unwrap_or(trimmed).trim();
            let primitive_kind = match base {
                "str" => Some(PrimitiveKind::String),
                "int" | "float" => Some(PrimitiveKind::Number),
                "bool" => Some(PrimitiveKind::Boolean),
                "list" | "tuple" => Some(PrimitiveKind::Array),
                _ => None,
            };
            let is_builtin = matches!(
                base,
                "str" | "int" | "float" | "bool" | "bytes" | "list" | "dict" | "set" | "tuple"
            );
            if is_builtin || is_pascal_type_ident(base) {
                return Some(BindingType {
                    raw_type: trimmed.to_string(),
                    non_nullable: true,
                    primitive_kind,
                    exact_class: Some(base.to_string()),
                    source,
                    declared_line,
                });
            }
            None
        }
        "kotlin" => {
            let base = trimmed.split('<').next().unwrap_or(trimmed).trim();
            if is_pascal_type_ident(base) {
                let primitive_kind = match base {
                    "String" => Some(PrimitiveKind::String),
                    "Int" | "Long" | "Double" | "Float" | "Short" | "Byte" => {
                        Some(PrimitiveKind::Number)
                    }
                    "Boolean" => Some(PrimitiveKind::Boolean),
                    "List" | "MutableList" | "Array" => Some(PrimitiveKind::Array),
                    _ => None,
                };
                return Some(BindingType {
                    raw_type: trimmed.to_string(),
                    non_nullable: true,
                    primitive_kind,
                    exact_class: Some(base.to_string()),
                    source,
                    declared_line,
                });
            }
            None
        }
        "java" => {
            if is_java_primitive(trimmed) {
                return Some(BindingType {
                    raw_type: trimmed.to_string(),
                    non_nullable: true,
                    primitive_kind: None,
                    exact_class: Some(trimmed.to_string()),
                    source,
                    declared_line,
                });
            }
            let base = trimmed.split('<').next().unwrap_or(trimmed).trim();
            if is_pascal_type_ident(base) {
                return Some(BindingType {
                    raw_type: trimmed.to_string(),
                    non_nullable: true,
                    primitive_kind: None,
                    exact_class: Some(base.to_string()),
                    source,
                    declared_line,
                });
            }
            None
        }
        "rust" => {
            let clean = trimmed
                .trim_start_matches('&')
                .trim_start_matches("mut ")
                .trim();
            let base = clean.split('<').next().unwrap_or(clean).trim();
            if !base.is_empty() && base != "Option" && base != "Result" {
                return Some(BindingType {
                    raw_type: trimmed.to_string(),
                    non_nullable: true,
                    primitive_kind: None,
                    exact_class: Some(base.to_string()),
                    source,
                    declared_line,
                });
            }
            None
        }
        _ => None,
    }
}

fn is_java_primitive(s: &str) -> bool {
    matches!(
        s.trim(),
        "boolean" | "int" | "long" | "double" | "float" | "short" | "byte" | "char"
    )
}

fn extract_local_declaration(
    line: &str,
    language: &str,
    abs_line: usize,
    is_top_level_scope: bool,
) -> Option<(String, Option<BindingType>)> {
    match language {
        "typescript" | "javascript" => {
            let is_const = line.starts_with("const ");
            let rest = line
                .strip_prefix("const ")
                .or_else(|| line.strip_prefix("let "))
                .or_else(|| line.strip_prefix("var "))?;
            let (lhs, rhs) = split_top_level_once(rest, '=')?;
            let lhs = lhs.trim();
            if lhs.contains('{') || lhs.contains('[') {
                return None;
            }
            let (name, ann) = match split_top_level_once(lhs, ':') {
                Some((n, t)) => (n.trim(), Some(t.trim())),
                None => (lhs, None),
            };
            if !is_simple_ident(name) {
                return None;
            }
            if !is_const || !is_top_level_scope {
                return Some((name.to_string(), None));
            }
            let rhs_clean = rhs.trim().trim_end_matches(';').trim();
            if let Some(inferred) = infer_definite_initializer_type(rhs_clean, language, abs_line) {
                return Some((name.to_string(), Some(inferred)));
            }
            if let Some(ann_str) = ann
                && language == "typescript"
                && let Some(binding) =
                    parse_strict_type(ann_str, language, TypeSource::SourceAnnotation, abs_line)
            {
                return Some((name.to_string(), Some(binding)));
            }
            Some((name.to_string(), None))
        }
        "python" => {
            if line.starts_with("if ")
                || line.starts_with("elif ")
                || line.starts_with("while ")
                || line.starts_with("return ")
                || line.starts_with("assert ")
                || line.starts_with("for ")
                || line.starts_with("def ")
                || line.starts_with("class ")
            {
                return None;
            }
            let (lhs, rhs) = split_assignment_once(line)?;
            let lhs = lhs.trim();
            let (name, ann) = match split_top_level_once(lhs, ':') {
                Some((n, t)) => (n.trim(), Some(t.trim())),
                None => (lhs, None),
            };
            if !is_simple_ident(name) {
                return None;
            }
            if !is_top_level_scope {
                return Some((name.to_string(), None));
            }
            if let Some(inferred) = infer_definite_initializer_type(rhs.trim(), language, abs_line)
            {
                return Some((name.to_string(), Some(inferred)));
            }
            if let Some(ann_str) = ann
                && let Some(binding) =
                    parse_strict_type(ann_str, language, TypeSource::SourceAnnotation, abs_line)
            {
                return Some((name.to_string(), Some(binding)));
            }
            Some((name.to_string(), None))
        }
        "kotlin" => {
            let is_val = line.starts_with("val ");
            let rest = line
                .strip_prefix("val ")
                .or_else(|| line.strip_prefix("var "))?;
            let (lhs, rhs) = split_top_level_once(rest, '=')?;
            let lhs = lhs.trim();
            let (name, ann) = match split_top_level_once(lhs, ':') {
                Some((n, t)) => (n.trim(), Some(t.trim())),
                None => (lhs, None),
            };
            if !is_simple_ident(name) {
                return None;
            }
            if !is_val || !is_top_level_scope {
                return Some((name.to_string(), None));
            }
            if let Some(ann_str) = ann
                && let Some(binding) =
                    parse_strict_type(ann_str, language, TypeSource::SourceAnnotation, abs_line)
            {
                return Some((name.to_string(), Some(binding)));
            }
            let inferred = infer_definite_initializer_type(rhs.trim(), language, abs_line);
            Some((name.to_string(), inferred))
        }
        _ => None,
    }
}

fn infer_definite_initializer_type(
    rhs: &str,
    language: &str,
    abs_line: usize,
) -> Option<BindingType> {
    let trimmed = rhs.trim();
    if trimmed.is_empty() {
        return None;
    }
    // String literal (excluding ternaries / expressions with operators outside quotes).
    if is_single_string_literal(trimmed) {
        return Some(BindingType {
            raw_type: if language == "python" {
                "str".to_string()
            } else {
                "string".to_string()
            },
            non_nullable: true,
            primitive_kind: Some(PrimitiveKind::String),
            exact_class: if language == "python" {
                Some("str".to_string())
            } else {
                None
            },
            source: TypeSource::LocalInitializer,
            declared_line: abs_line,
        });
    }
    // Array / list literal `[...]`.
    if trimmed.starts_with('[')
        && trimmed.ends_with(']')
        && is_balanced_single_group(trimmed, '[', ']')
    {
        return Some(BindingType {
            raw_type: if language == "python" {
                "list".to_string()
            } else {
                "Array".to_string()
            },
            non_nullable: true,
            primitive_kind: Some(PrimitiveKind::Array),
            exact_class: Some(if language == "python" {
                "list".to_string()
            } else {
                "Array".to_string()
            }),
            source: TypeSource::LocalInitializer,
            declared_line: abs_line,
        });
    }
    // Object / dict literal `{...}`.
    if trimmed.starts_with('{')
        && trimmed.ends_with('}')
        && is_balanced_single_group(trimmed, '{', '}')
    {
        return Some(BindingType {
            raw_type: if language == "python" {
                "dict".to_string()
            } else {
                "object literal".to_string()
            },
            non_nullable: true,
            primitive_kind: None,
            exact_class: if language == "python" {
                Some("dict".to_string())
            } else {
                None
            },
            source: TypeSource::LocalInitializer,
            declared_line: abs_line,
        });
    }
    // Boolean literal.
    if matches!(trimmed, "true" | "false" | "True" | "False") {
        return Some(BindingType {
            raw_type: if language == "python" {
                "bool".to_string()
            } else {
                "boolean".to_string()
            },
            non_nullable: true,
            primitive_kind: Some(PrimitiveKind::Boolean),
            exact_class: if language == "python" {
                Some("bool".to_string())
            } else {
                None
            },
            source: TypeSource::LocalInitializer,
            declared_line: abs_line,
        });
    }
    // Numeric literal.
    if trimmed.chars().all(|c| c.is_ascii_digit() || c == '_') {
        return Some(BindingType {
            raw_type: if language == "python" {
                "int".to_string()
            } else {
                "number".to_string()
            },
            non_nullable: true,
            primitive_kind: Some(PrimitiveKind::Number),
            exact_class: if language == "python" {
                Some("int".to_string())
            } else {
                None
            },
            source: TypeSource::LocalInitializer,
            declared_line: abs_line,
        });
    }
    // Explicit JS/TS constructor `new Map(...)`, `new Set(...)`, `new Date(...)`, `new URL(...)`.
    if let Some(after_new) = trimmed.strip_prefix("new ") {
        let ctor = leading_ident(after_new);
        if is_pascal_type_ident(ctor) && after_new[ctor.len()..].trim_start().starts_with('(') {
            return Some(BindingType {
                raw_type: ctor.to_string(),
                non_nullable: true,
                primitive_kind: (ctor == "Array").then_some(PrimitiveKind::Array),
                exact_class: Some(ctor.to_string()),
                source: TypeSource::LocalInitializer,
                declared_line: abs_line,
            });
        }
    }
    // Explicit Python constructors `dict(...)`, `list(...)`, `set(...)`, `Path(...)`.
    if language == "python" {
        let ident = leading_ident(trimmed);
        if matches!(ident, "dict" | "list" | "set" | "tuple" | "Path")
            && trimmed[ident.len()..].starts_with('(')
            && trimmed.ends_with(')')
            && is_balanced_single_group(&trimmed[ident.len()..], '(', ')')
        {
            return Some(BindingType {
                raw_type: ident.to_string(),
                non_nullable: true,
                primitive_kind: matches!(ident, "list" | "tuple").then_some(PrimitiveKind::Array),
                exact_class: Some(ident.to_string()),
                source: TypeSource::LocalInitializer,
                declared_line: abs_line,
            });
        }
    }
    None
}

fn extract_mutated_vars(line: &str, language: &str) -> Vec<String> {
    if line.starts_with("if ")
        || line.starts_with("if(")
        || line.starts_with("elif ")
        || line.starts_with("while ")
        || line.starts_with("return ")
        || line.starts_with("assert ")
    {
        return Vec::new();
    }
    let mut mutated = Vec::new();
    if let Some((lhs, _)) = split_assignment_once(line) {
        let lhs_clean = lhs
            .trim()
            .trim_start_matches("const ")
            .trim_start_matches("let ")
            .trim_start_matches("var ")
            .trim_end_matches(&['+', '-', '*', '/', '|', '&', '^', '%', '?'][..])
            .trim();
        let unwrapped = lhs_clean
            .trim_start_matches(&['[', '(', '{'][..])
            .trim_end_matches(&[']', ')', '}'][..]);
        for part in unwrapped.split(',') {
            let candidate = part
                .split(':')
                .next()
                .unwrap_or(part)
                .trim()
                .trim_start_matches("mut ")
                .trim();
            let root = candidate.split(&['.', '['][..]).next().unwrap_or("").trim();
            if is_simple_ident(root) {
                mutated.push(root.to_string());
            }
        }
        if !mutated.is_empty() {
            return mutated;
        }
    }
    // Mutating method calls like `x.clear()`, `x.pop()`, `x.push(...)`, `delete x.y`.
    if let Some(after_del) = line
        .strip_prefix("delete ")
        .or_else(|| line.strip_prefix("del "))
    {
        let root = after_del
            .trim()
            .split(&['.', '[', ' ', ';'][..])
            .next()
            .unwrap_or("");
        if is_simple_ident(root) {
            mutated.push(root.to_string());
            return mutated;
        }
    }
    if matches!(language, "typescript" | "javascript" | "python" | "rust")
        && let Some((recv, rest)) = line.split_once('.')
        && is_simple_ident(recv.trim())
    {
        let call_name = leading_ident(rest);
        if matches!(
            call_name,
            "clear"
                | "pop"
                | "push"
                | "append"
                | "extend"
                | "remove"
                | "delete"
                | "splice"
                | "shift"
                | "unshift"
                | "take"
                | "replace"
                | "reset"
                | "update"
                | "insert"
                | "add"
                | "set"
                | "retain"
                | "drain"
                | "entry"
                | "truncate"
                | "resize"
                | "swap"
        ) {
            mutated.push(recv.trim().to_string());
        }
    }
    mutated
}

fn invalidate_facts_for_var(frames: &mut [GuardScopeFrame], var: &str) {
    let prefix = format!("{var}.");
    for frame in frames {
        frame
            .branch_facts
            .retain(|k, _| k != var && !k.starts_with(&prefix));
        frame
            .sibling_facts
            .retain(|k, _| k != var && !k.starts_with(&prefix));
        frame
            .promote_on_exit
            .retain(|k, _| k != var && !k.starts_with(&prefix));
    }
}

fn check_against_dominating_facts(
    check: &ExtractedCheck,
    frames: &[GuardScopeFrame],
) -> Option<(RedundancyKind, String)> {
    let subject = check.subject();
    let active_facts: Vec<&(NarrowedFact, usize)> = frames
        .iter()
        .flat_map(|f| {
            f.branch_facts
                .get(subject)
                .into_iter()
                .chain(f.sibling_facts.get(subject))
                .flatten()
        })
        .collect();
    if active_facts.is_empty() {
        return None;
    }

    match check {
        ExtractedCheck::Null {
            checks_is_null,
            domain,
            ..
        } => {
            for (fact, orig_line) in active_facts {
                match fact {
                    NarrowedFact::NonNull(proven_domain)
                        if null_domain_covers(*proven_domain, *domain) =>
                    {
                        let outcome = if *checks_is_null {
                            "always false"
                        } else {
                            "always true"
                        };
                        return Some((
                            RedundancyKind::DominatingDuplicateGuard,
                            format!(
                                "`{subject}` was already proven non-null on line {orig_line} without reassignment (this check is {outcome})"
                            ),
                        ));
                    }
                    NarrowedFact::Truthy => {
                        let outcome = if *checks_is_null {
                            "always false"
                        } else {
                            "always true"
                        };
                        return Some((
                            RedundancyKind::DominatingDuplicateGuard,
                            format!(
                                "`{subject}` was already proven truthy/non-null on line {orig_line} without reassignment (this check is {outcome})"
                            ),
                        ));
                    }
                    NarrowedFact::Null(proven_domain) if proven_domain == domain => {
                        let outcome = if *checks_is_null {
                            "always true"
                        } else {
                            "always false"
                        };
                        return Some((
                            RedundancyKind::DominatingDuplicateGuard,
                            format!(
                                "`{subject}` was already proven null on line {orig_line} without reassignment (this check is {outcome})"
                            ),
                        ));
                    }
                    _ => {}
                }
            }
        }
        ExtractedCheck::TypeOf {
            expected_typeof,
            is_negated,
            ..
        } => {
            for (fact, orig_line) in active_facts {
                if let NarrowedFact::TypeOf(proven) = fact
                    && proven == expected_typeof
                {
                    let outcome = if *is_negated {
                        "always false"
                    } else {
                        "always true"
                    };
                    return Some((
                        RedundancyKind::DominatingDuplicateGuard,
                        format!(
                            "`typeof {subject} === \"{proven}\"` was already proven on line {orig_line} without reassignment (this check is {outcome})"
                        ),
                    ));
                }
            }
        }
        ExtractedCheck::ArrayIsArray { is_negated, .. } => {
            for (fact, orig_line) in active_facts {
                if matches!(fact, NarrowedFact::IsArray) {
                    let outcome = if *is_negated {
                        "always false"
                    } else {
                        "always true"
                    };
                    return Some((
                        RedundancyKind::DominatingDuplicateGuard,
                        format!(
                            "`Array.isArray({subject})` was already proven on line {orig_line} without reassignment (this check is {outcome})"
                        ),
                    ));
                }
            }
        }
        ExtractedCheck::IsInstance {
            expected_class,
            is_negated,
            ..
        } => {
            for (fact, orig_line) in active_facts {
                if let NarrowedFact::IsInstance(proven) = fact
                    && proven == expected_class
                {
                    let outcome = if *is_negated {
                        "always false"
                    } else {
                        "always true"
                    };
                    return Some((
                        RedundancyKind::DominatingDuplicateGuard,
                        format!(
                            "`isinstance({subject}, {proven})` was already proven on line {orig_line} without reassignment (this check is {outcome})"
                        ),
                    ));
                }
            }
        }
        ExtractedCheck::Empty {
            checks_is_empty, ..
        } => {
            for (fact, orig_line) in active_facts {
                match fact {
                    NarrowedFact::NonEmpty => {
                        let outcome = if *checks_is_empty {
                            "always false"
                        } else {
                            "always true"
                        };
                        return Some((
                            RedundancyKind::DominatingDuplicateGuard,
                            format!(
                                "`{subject}` was already proven non-empty on line {orig_line} without mutation (this check is {outcome})"
                            ),
                        ));
                    }
                    NarrowedFact::Empty => {
                        let outcome = if *checks_is_empty {
                            "always true"
                        } else {
                            "always false"
                        };
                        return Some((
                            RedundancyKind::DominatingDuplicateGuard,
                            format!(
                                "`{subject}` was already proven empty on line {orig_line} without mutation (this check is {outcome})"
                            ),
                        ));
                    }
                    _ => {}
                }
            }
        }
        ExtractedCheck::Truthiness { is_negated, .. } => {
            for (fact, orig_line) in active_facts {
                if matches!(fact, NarrowedFact::Truthy) {
                    let outcome = if *is_negated {
                        "always false"
                    } else {
                        "always true"
                    };
                    return Some((
                        RedundancyKind::DominatingDuplicateGuard,
                        format!(
                            "`{subject}` was already proven truthy on line {orig_line} without reassignment (this check is {outcome})"
                        ),
                    ));
                }
            }
        }
    }
    None
}

fn check_against_binding_type(
    check: &ExtractedCheck,
    binding: &BindingType,
    _language: &str,
) -> Option<(RedundancyKind, String)> {
    let provenance = match binding.source {
        TypeSource::CompilerSignature => {
            format!(
                "its compiler-resolved parameter type is `{}`",
                binding.raw_type
            )
        }
        TypeSource::SourceAnnotation => {
            format!("its annotated type is `{}`", binding.raw_type)
        }
        TypeSource::LocalInitializer => format!(
            "it is definitely initialized as `{}` on line {} and never reassigned",
            binding.raw_type, binding.declared_line
        ),
    };

    match check {
        ExtractedCheck::Null { checks_is_null, .. } if binding.non_nullable => {
            let outcome = if *checks_is_null {
                "always false"
            } else {
                "always true"
            };
            let kind = if binding.source == TypeSource::LocalInitializer {
                RedundancyKind::DefinitelyInitializedLocalCheck
            } else {
                RedundancyKind::NonNullableNullCheck
            };
            Some((
                kind,
                format!("{provenance} (non-nullable; check is {outcome})"),
            ))
        }
        ExtractedCheck::TypeOf {
            expected_typeof,
            is_negated,
            ..
        } => {
            let actual = binding.primitive_kind.map(primitive_to_js_typeof)?;
            let matches_type = actual == expected_typeof;
            let outcome = match (matches_type, *is_negated) {
                (true, false) | (false, true) => "always true",
                (true, true) | (false, false) => "always false",
            };
            let kind = if binding.source == TypeSource::LocalInitializer {
                RedundancyKind::DefinitelyInitializedLocalCheck
            } else {
                RedundancyKind::RedundantTypeGuard
            };
            Some((
                kind,
                format!("{provenance} (`typeof` is always `\"{actual}\"`; check is {outcome})"),
            ))
        }
        ExtractedCheck::ArrayIsArray { is_negated, .. } => {
            let is_arr = binding.primitive_kind == Some(PrimitiveKind::Array);
            let definitely_not_arr = matches!(
                binding.primitive_kind,
                Some(
                    PrimitiveKind::String
                        | PrimitiveKind::Number
                        | PrimitiveKind::Boolean
                        | PrimitiveKind::BigInt
                        | PrimitiveKind::Symbol
                )
            );
            if !is_arr && !definitely_not_arr {
                return None;
            }
            let outcome = match (is_arr, *is_negated) {
                (true, false) | (false, true) => "always true",
                (true, true) | (false, false) => "always false",
            };
            let kind = if binding.source == TypeSource::LocalInitializer {
                RedundancyKind::DefinitelyInitializedLocalCheck
            } else {
                RedundancyKind::RedundantTypeGuard
            };
            Some((kind, format!("{provenance} (check is {outcome})")))
        }
        ExtractedCheck::IsInstance {
            expected_class,
            is_negated,
            ..
        } => {
            let actual = binding.exact_class.as_deref()?;
            if actual != expected_class {
                return None;
            }
            let outcome = if *is_negated {
                "always false"
            } else {
                "always true"
            };
            let kind = if binding.source == TypeSource::LocalInitializer {
                RedundancyKind::DefinitelyInitializedLocalCheck
            } else {
                RedundancyKind::RedundantTypeGuard
            };
            Some((
                kind,
                format!("{provenance} (matches `{expected_class}`; check is {outcome})"),
            ))
        }
        _ => None,
    }
}

fn primitive_to_js_typeof(kind: PrimitiveKind) -> &'static str {
    match kind {
        PrimitiveKind::String => "string",
        PrimitiveKind::Number => "number",
        PrimitiveKind::Boolean => "boolean",
        PrimitiveKind::Array => "object",
        PrimitiveKind::BigInt => "bigint",
        PrimitiveKind::Symbol => "symbol",
    }
}

fn null_domain_covers(proven: NullDomain, checked: NullDomain) -> bool {
    proven == NullDomain::Nullish || proven == checked
}

fn positive_fact_for_check(check: &ExtractedCheck) -> Option<NarrowedFact> {
    match check {
        ExtractedCheck::Null {
            checks_is_null,
            domain,
            ..
        } => Some(if *checks_is_null {
            NarrowedFact::Null(*domain)
        } else {
            NarrowedFact::NonNull(*domain)
        }),
        ExtractedCheck::TypeOf {
            expected_typeof,
            is_negated: false,
            ..
        } => Some(NarrowedFact::TypeOf(expected_typeof.clone())),
        ExtractedCheck::ArrayIsArray {
            is_negated: false, ..
        } => Some(NarrowedFact::IsArray),
        ExtractedCheck::IsInstance {
            expected_class,
            is_negated: false,
            ..
        } => Some(NarrowedFact::IsInstance(expected_class.clone())),
        ExtractedCheck::Truthiness {
            is_negated: false, ..
        } => Some(NarrowedFact::Truthy),
        ExtractedCheck::Empty {
            checks_is_empty, ..
        } => Some(if *checks_is_empty {
            NarrowedFact::Empty
        } else {
            NarrowedFact::NonEmpty
        }),
        _ => None,
    }
}

fn inverted_fact_for_check(check: &ExtractedCheck) -> Option<NarrowedFact> {
    match check {
        ExtractedCheck::Null {
            checks_is_null,
            domain,
            ..
        } => Some(if *checks_is_null {
            NarrowedFact::NonNull(*domain)
        } else {
            NarrowedFact::Null(*domain)
        }),
        ExtractedCheck::TypeOf {
            expected_typeof,
            is_negated: true,
            ..
        } => Some(NarrowedFact::TypeOf(expected_typeof.clone())),
        ExtractedCheck::ArrayIsArray {
            is_negated: true, ..
        } => Some(NarrowedFact::IsArray),
        ExtractedCheck::IsInstance {
            expected_class,
            is_negated: true,
            ..
        } => Some(NarrowedFact::IsInstance(expected_class.clone())),
        ExtractedCheck::Truthiness {
            is_negated: true, ..
        } => Some(NarrowedFact::Truthy),
        ExtractedCheck::Empty {
            checks_is_empty, ..
        } => Some(if *checks_is_empty {
            NarrowedFact::NonEmpty
        } else {
            NarrowedFact::Empty
        }),
        _ => None,
    }
}

fn extract_conditional_checks(line: &str, language: &str) -> Vec<ExtractedCheck> {
    let is_python = language == "python";
    let cond = extract_condition_slice(line, is_python);
    if cond.is_empty() {
        return Vec::new();
    }
    let clauses = split_logical_clauses(cond, is_python);
    let mut out = Vec::new();
    for clause in clauses {
        let c = strip_outer_parens(clause.trim());
        if c.is_empty() {
            continue;
        }
        if let Some(check) = parse_single_check(c, language) {
            out.push(check);
        }
    }
    out
}

fn parse_single_check(clause: &str, language: &str) -> Option<ExtractedCheck> {
    let is_python = language == "python";

    // 1. JS/TS `typeof x === "string"` / `typeof x !== "string"`
    if matches!(language, "typescript" | "javascript")
        && let Some(after_typeof) = clause.strip_prefix("typeof ")
    {
        for (op, is_negated) in [("===", false), ("!==", true), ("==", false), ("!=", true)] {
            if let Some((lhs, rhs)) = after_typeof.split_once(op) {
                let subj = lhs.trim();
                let rhs_lit = strip_quotes(rhs.trim())?;
                if is_simple_subject_path(subj)
                    && matches!(
                        rhs_lit,
                        "string"
                            | "number"
                            | "boolean"
                            | "function"
                            | "bigint"
                            | "symbol"
                            | "object"
                            | "undefined"
                    )
                {
                    return Some(ExtractedCheck::TypeOf {
                        subject: subj.to_string(),
                        expected_typeof: rhs_lit.to_string(),
                        is_negated,
                        expr: clause.to_string(),
                    });
                }
            }
        }
        return None;
    }

    // 2. JS/TS `Array.isArray(x)` / `!Array.isArray(x)`
    if matches!(language, "typescript" | "javascript") {
        let (is_negated, inner) = match clause.strip_prefix('!') {
            Some(rest) => (true, rest.trim()),
            None => (false, clause),
        };
        if let Some(arg) = inner
            .strip_prefix("Array.isArray(")
            .and_then(|s| s.strip_suffix(')'))
        {
            let subj = arg.trim();
            if is_simple_subject_path(subj) {
                return Some(ExtractedCheck::ArrayIsArray {
                    subject: subj.to_string(),
                    is_negated,
                    expr: clause.to_string(),
                });
            }
        }
    }

    // 3. Python `isinstance(x, T)` / `not isinstance(x, T)`
    if is_python {
        let (is_negated, inner) = match clause.strip_prefix("not ") {
            Some(rest) => (true, rest.trim()),
            None => (false, clause),
        };
        if let Some(args) = inner
            .strip_prefix("isinstance(")
            .and_then(|s| s.strip_suffix(')'))
        {
            let parts = split_top_level_commas(args);
            if parts.len() == 2 {
                let subj = parts[0].trim();
                let cls = parts[1].trim();
                // Skip tuple isinstance checks like `isinstance(x, (str, bytes))`.
                if is_simple_subject_path(subj) && is_simple_ident(cls) {
                    return Some(ExtractedCheck::IsInstance {
                        subject: subj.to_string(),
                        expected_class: cls.to_string(),
                        is_negated,
                        expr: clause.to_string(),
                    });
                }
            }
        }
    }

    // 4. Python `x is None` / `x is not None`
    if is_python {
        if let Some((lhs, rhs)) = clause.split_once(" is not ")
            && rhs.trim() == "None"
            && is_simple_subject_path(lhs.trim())
        {
            return Some(ExtractedCheck::Null {
                subject: lhs.trim().to_string(),
                checks_is_null: false,
                domain: NullDomain::Nullish,
                expr: clause.to_string(),
            });
        }
        if let Some((lhs, rhs)) = clause.split_once(" is ")
            && rhs.trim() == "None"
            && is_simple_subject_path(lhs.trim())
        {
            return Some(ExtractedCheck::Null {
                subject: lhs.trim().to_string(),
                checks_is_null: true,
                domain: NullDomain::Nullish,
                expr: clause.to_string(),
            });
        }
    }

    // 5. Rust `x.is_none()` / `x.is_some()` / `x.is_empty()` / `!x.is_empty()`
    if language == "rust" {
        let (is_negated, inner) = match clause.strip_prefix('!') {
            Some(rest) => (true, rest.trim()),
            None => (false, clause),
        };
        if let Some(subj) = inner.strip_suffix(".is_none()")
            && is_simple_subject_path(subj)
        {
            return Some(ExtractedCheck::Null {
                subject: subj.to_string(),
                checks_is_null: !is_negated,
                domain: NullDomain::Nullish,
                expr: clause.to_string(),
            });
        }
        if let Some(subj) = inner.strip_suffix(".is_some()")
            && is_simple_subject_path(subj)
        {
            return Some(ExtractedCheck::Null {
                subject: subj.to_string(),
                checks_is_null: is_negated,
                domain: NullDomain::Nullish,
                expr: clause.to_string(),
            });
        }
        if let Some(subj) = inner.strip_suffix(".is_empty()")
            && is_simple_subject_path(subj)
        {
            return Some(ExtractedCheck::Empty {
                subject: subj.to_string(),
                checks_is_empty: !is_negated,
                expr: clause.to_string(),
            });
        }
    }

    // 6. Null / undefined / nil comparisons (`x === null`, `x != null`, `x == nil`, etc.)
    for (op, checks_eq, is_strict) in [
        ("===", true, true),
        ("!==", false, true),
        ("==", true, false),
        ("!=", false, false),
    ] {
        if let Some((lhs, rhs)) = clause.split_once(op) {
            let l = lhs.trim();
            let r = rhs.trim();
            let (subj, kw) = if is_null_keyword(r, language) && is_simple_subject_path(l) {
                (l, Some(r))
            } else if is_null_keyword(l, language) && is_simple_subject_path(r) {
                (r, Some(l))
            } else {
                ("", None)
            };
            if let Some(null_kw) = kw {
                let domain = if matches!(language, "typescript" | "javascript") && is_strict {
                    if null_kw == "undefined" {
                        NullDomain::StrictUndefined
                    } else {
                        NullDomain::StrictNull
                    }
                } else {
                    NullDomain::Nullish
                };
                return Some(ExtractedCheck::Null {
                    subject: subj.to_string(),
                    checks_is_null: checks_eq,
                    domain,
                    expr: clause.to_string(),
                });
            }
        }
    }

    // 7. Simple truthiness (`!x`, `not x`, `x`) — ONLY used for dominating duplicate guard tracking!
    if is_python {
        if let Some(rest) = clause.strip_prefix("not ") {
            let subj = rest.trim();
            if is_simple_subject_path(subj) {
                return Some(ExtractedCheck::Truthiness {
                    subject: subj.to_string(),
                    is_negated: true,
                    expr: clause.to_string(),
                });
            }
        } else if is_simple_subject_path(clause) {
            return Some(ExtractedCheck::Truthiness {
                subject: clause.to_string(),
                is_negated: false,
                expr: clause.to_string(),
            });
        }
    } else if let Some(rest) = clause.strip_prefix('!') {
        let subj = rest.trim();
        if !subj.starts_with('=') && is_simple_subject_path(subj) {
            return Some(ExtractedCheck::Truthiness {
                subject: subj.to_string(),
                is_negated: true,
                expr: clause.to_string(),
            });
        }
    } else if is_simple_subject_path(clause) {
        return Some(ExtractedCheck::Truthiness {
            subject: clause.to_string(),
            is_negated: false,
            expr: clause.to_string(),
        });
    }

    None
}

fn is_null_keyword(token: &str, language: &str) -> bool {
    match language {
        "typescript" | "javascript" => matches!(token, "null" | "undefined"),
        "java" | "kotlin" => token == "null",
        "go" => token == "nil",
        _ => false,
    }
}

fn is_conditional_header(line: &str, is_python: bool) -> bool {
    if is_python {
        line.starts_with("if ") || line.starts_with("elif ")
    } else {
        line.starts_with("if ")
            || line.starts_with("if(")
            || line.starts_with("} else if ")
            || line.starts_with("} else if(")
            || line.starts_with("else if ")
            || line.starts_with("else if(")
    }
}

fn is_rust_binding_conditional(line: &str, language: &str) -> bool {
    language == "rust" && (line.contains("if let ") || line.contains("&& let "))
}

fn is_loop_or_catch_header(line: &str, is_python: bool) -> bool {
    if is_python {
        line.starts_with("for ")
            || line.starts_with("async for ")
            || line.starts_with("while ")
            || line.starts_with("except ")
            || line.starts_with("except:")
    } else {
        line.starts_with("for ")
            || line.starts_with("for(")
            || line.starts_with("while ")
            || line.starts_with("while(")
            || line.starts_with("loop ")
            || line.starts_with("loop{")
            || line.contains("} catch")
            || line.starts_with("catch ")
            || line.starts_with("catch(")
    }
}

fn branch_raises_validation_error(
    line: &str,
    raw_lines: &[&str],
    line_idx: usize,
    is_python: bool,
) -> bool {
    let contains_validation_raise = |s: &str| {
        s.contains("TypeError")
            || s.contains("ValueError")
            || s.contains("AssertionError")
            || s.contains("IllegalArgumentException")
            || s.contains("NullPointerException")
    };
    if contains_validation_raise(line) {
        return true;
    }
    let header_indent = leading_indent(raw_lines[line_idx]);
    for next_raw in raw_lines.iter().skip(line_idx + 1).take(4) {
        let next_trim = next_raw.trim();
        if next_trim.is_empty() || next_trim.starts_with('#') || next_trim.starts_with("//") {
            continue;
        }
        if is_python && leading_indent(next_raw) <= header_indent {
            break;
        }
        if !is_python && next_trim.starts_with('}') {
            break;
        }
        if contains_validation_raise(next_trim) {
            return true;
        }
    }
    false
}

fn is_early_exit_guard_clause(
    line: &str,
    raw_lines: &[&str],
    line_idx: usize,
    is_python: bool,
) -> bool {
    let starts_direct_exit = |s: &str| {
        let t = s.trim();
        t == "return"
            || t.starts_with("return ")
            || t.starts_with("return;")
            || t.starts_with("throw ")
            || t.starts_with("raise ")
            || t == "raise"
            || t == "continue"
            || t.starts_with("continue;")
            || t == "break"
            || t.starts_with("break;")
    };
    if !is_python && !line.contains('{') {
        // Inline `if (cond) return ...;`
        return line.contains("return")
            || line.contains("throw ")
            || line.contains("continue")
            || line.contains("break");
    }
    if !is_python && line.contains('{') && line.contains('}') {
        if line.contains("else") {
            return false;
        }
        return line
            .split_once('{')
            .and_then(|(_, rest)| rest.rsplit_once('}'))
            .is_some_and(|(inner, _)| starts_direct_exit(inner));
    }
    if is_python
        && let Some((_, tail)) = line.split_once(':')
        && !tail.trim().is_empty()
    {
        return starts_direct_exit(tail);
    }

    let header_indent = leading_indent(raw_lines[line_idx]);
    let mut body_indent: Option<usize> = None;
    let mut nested_braces = 0usize;
    let mut saw_exit = false;
    for next_raw in raw_lines.iter().skip(line_idx + 1).take(8) {
        let next_trim = next_raw.trim();
        if next_trim.is_empty() || next_trim.starts_with('#') || next_trim.starts_with("//") {
            continue;
        }
        if is_python {
            let next_indent = leading_indent(next_raw);
            if next_indent <= header_indent {
                if next_trim.starts_with("else") || next_trim.starts_with("elif") {
                    return false;
                }
                break;
            }
            let direct_indent = *body_indent.get_or_insert(next_indent);
            if next_indent == direct_indent && starts_direct_exit(next_trim) {
                saw_exit = true;
            }
        } else {
            let leading_closes = next_trim.chars().take_while(|&c| c == '}').count();
            if leading_closes > nested_braces {
                if next_trim.contains("else") {
                    return false;
                }
                break;
            }
            if nested_braces == 0 && starts_direct_exit(next_trim) {
                saw_exit = true;
            }
            let (opens, closes) = count_line_braces(next_trim);
            nested_braces = nested_braces.saturating_add(opens).saturating_sub(closes);
        }
    }
    saw_exit
}

fn starts_unclosed_multiline_string(trimmed: &str, language: &str) -> Option<&'static str> {
    if language == "rust"
        && trimmed.contains("r#\"")
        && !trimmed.ends_with("\"#;")
        && !trimmed.contains("\"#")
    {
        return Some("\"#");
    }
    if language == "python" {
        for delim in ["\"\"\"", "'''"] {
            if trimmed.matches(delim).count() % 2 == 1 {
                return Some(delim);
            }
        }
    }
    None
}

fn extract_condition_slice(line: &str, is_python: bool) -> &str {
    if is_python {
        let rest = line
            .strip_prefix("elif ")
            .or_else(|| line.strip_prefix("if "))
            .unwrap_or("");
        return rest.split(':').next().unwrap_or("").trim();
    }
    let rest = line
        .trim_start_matches('}')
        .trim_start()
        .strip_prefix("else ")
        .unwrap_or(line.trim_start_matches('}').trim_start())
        .strip_prefix("if")
        .unwrap_or("")
        .trim_start();
    if let Some(after_paren) = rest.strip_prefix('(') {
        let mut depth = 1usize;
        for (idx, ch) in after_paren.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return after_paren[..idx].trim();
                    }
                }
                _ => {}
            }
        }
    }
    // Rust / Go `if cond {`
    rest.split('{').next().unwrap_or("").trim()
}

fn split_logical_clauses(cond: &str, is_python: bool) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = cond.as_bytes();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' | b'`' => quote = Some(b),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            _ if depth == 0 => {
                if !is_python
                    && i + 1 < bytes.len()
                    && ((b == b'&' && bytes[i + 1] == b'&') || (b == b'|' && bytes[i + 1] == b'|'))
                {
                    parts.push(&cond[start..i]);
                    start = i + 2;
                    i += 2;
                    continue;
                }
                if is_python {
                    if cond[i..].starts_with(" and ") {
                        parts.push(&cond[start..i]);
                        start = i + 5;
                        i += 5;
                        continue;
                    }
                    if cond[i..].starts_with(" or ") {
                        parts.push(&cond[start..i]);
                        start = i + 4;
                        i += 4;
                        continue;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(&cond[start..]);
    parts
}

fn contains_logical_and(cond: &str, is_python: bool) -> bool {
    let mut depth = 0usize;
    let bytes = cond.as_bytes();
    for i in 0..bytes.len() {
        match bytes[i] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            _ if depth == 0 => {
                if !is_python && i + 1 < bytes.len() && bytes[i] == b'&' && bytes[i + 1] == b'&' {
                    return true;
                }
                if is_python && cond[i..].starts_with(" and ") {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn contains_logical_or(cond: &str, is_python: bool) -> bool {
    let mut depth = 0usize;
    let bytes = cond.as_bytes();
    for i in 0..bytes.len() {
        match bytes[i] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            _ if depth == 0 => {
                if !is_python && i + 1 < bytes.len() && bytes[i] == b'|' && bytes[i + 1] == b'|' {
                    return true;
                }
                if is_python && cond[i..].starts_with(" or ") {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn find_body_start_line(raw_lines: &[&str], is_python: bool) -> usize {
    for (idx, raw) in raw_lines.iter().enumerate().take(12) {
        let t = raw.trim();
        if (is_python && t.ends_with(':')) || (!is_python && t.contains('{')) {
            return idx + 1;
        }
    }
    1
}

fn extract_first_param_list(sig: &str) -> Option<&str> {
    let open = sig.find('(')?;
    let mut depth = 0usize;
    for (idx, ch) in sig[open..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&sig[open + 1..open + idx]);
                }
            }
            _ => {}
        }
    }
    None
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '(' | '[' | '{' | '<' => depth += 1,
            ')' | ']' | '}' | '>' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(&s[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    out.push(&s[start..]);
    out
}

fn split_top_level_once(s: &str, needle: char) -> Option<(&str, &str)> {
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut prev = '\0';
    for (idx, ch) in s.char_indices() {
        if let Some(q) = quote {
            if ch == q && prev != '\\' {
                quote = None;
            }
            prev = ch;
            continue;
        }
        match ch {
            '"' | '\'' | '`' => quote = Some(ch),
            '(' | '[' | '{' | '<' => depth += 1,
            ')' | ']' | '}' | '>' => depth = depth.saturating_sub(1),
            c if c == needle && depth == 0 => {
                return Some((&s[..idx], &s[idx + c.len_utf8()..]));
            }
            _ => {}
        }
        prev = ch;
    }
    None
}

fn split_assignment_once(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' | b'`' => quote = Some(b),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b'=' if depth == 0 => {
                let prev = if i > 0 { bytes[i - 1] } else { 0 };
                let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
                if prev != b'='
                    && prev != b'!'
                    && prev != b'<'
                    && prev != b'>'
                    && next != b'='
                    && next != b'>'
                {
                    return Some((&line[..i], &line[i + 1..]));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn strip_outer_parens(s: &str) -> &str {
    let mut cur = s.trim();
    while cur.starts_with('(') && cur.ends_with(')') && is_balanced_single_group(cur, '(', ')') {
        cur = cur[1..cur.len() - 1].trim();
    }
    cur
}

fn is_balanced_single_group(s: &str, open: char, close: char) -> bool {
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut prev = '\0';
    for (idx, ch) in s.char_indices() {
        if let Some(q) = quote {
            if ch == q && prev != '\\' {
                quote = None;
            }
            prev = ch;
            continue;
        }
        match ch {
            '"' | '\'' | '`' => quote = Some(ch),
            c if c == open => depth += 1,
            c if c == close => {
                depth = depth.saturating_sub(1);
                if depth == 0 && idx + ch.len_utf8() < s.len() {
                    return false;
                }
            }
            _ => {}
        }
        prev = ch;
    }
    depth == 0
}

fn is_single_string_literal(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 2 {
        return false;
    }
    let q = bytes[0];
    if q != b'"' && q != b'\'' {
        return false;
    }
    let mut i = 1usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == q {
            return i == bytes.len() - 1;
        }
        i += 1;
    }
    false
}

fn strip_quotes(s: &str) -> Option<&str> {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        Some(&s[1..s.len() - 1])
    } else {
        None
    }
}

fn is_simple_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    if matches!(
        s,
        "true"
            | "false"
            | "True"
            | "False"
            | "None"
            | "null"
            | "undefined"
            | "nil"
            | "self"
            | "this"
    ) {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_simple_subject_path(s: &str) -> bool {
    if s.is_empty() || s.contains('(') || s.contains('[') || s.contains(' ') {
        return false;
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return false;
    }
    parts
        .iter()
        .enumerate()
        .all(|(i, p)| (i == 0 && (*p == "self" || *p == "this")) || is_simple_ident(p))
}

fn is_pascal_type_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    s.len() >= 2
        && first.is_ascii_uppercase()
        && chars.any(|c| c.is_ascii_lowercase())
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn leading_ident(s: &str) -> &str {
    let end = s
        .char_indices()
        .find(|(_, c)| !(c.is_ascii_alphanumeric() || *c == '_'))
        .map_or(s.len(), |(i, _)| i);
    &s[..end]
}

fn leading_indent(line: &str) -> usize {
    line.bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count()
}

fn strip_inline_comment<'a>(line: &'a str, language: &str) -> &'a str {
    let marker = if language == "python" { "#" } else { "//" };
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' || b == b'`' {
            quote = Some(b);
            i += 1;
            continue;
        }
        if line[i..].starts_with(marker) {
            return line[..i].trim_end();
        }
        i += 1;
    }
    line.trim_end()
}

fn count_line_braces(line: &str) -> (usize, usize) {
    let mut opens = 0usize;
    let mut closes = 0usize;
    let mut quote: Option<u8> = None;
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' | b'`' => quote = Some(b),
            b'{' => opens += 1,
            b'}' => closes += 1,
            _ => {}
        }
        i += 1;
    }
    (opens, closes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_method(
        path: &str,
        lang: &str,
        name: &str,
        exported: bool,
        source: &str,
    ) -> (FileRecord, MethodRecord) {
        let loc = source.lines().count();
        let method = MethodRecord {
            file_path: path.to_string(),
            name: name.to_string(),
            source: source.to_string(),
            loc,
            start_line: 1,
            end_line: loc,
            is_exported: exported,
            language: lang.to_string(),
            nesting_depth: 1,
            param_count: 1,
            references: vec![],
            real_ref_count: 0,
        };
        let file = FileRecord {
            file_path: path.to_string(),
            language: lang.to_string(),
            source: source.to_string(),
            methods: vec![method.clone()],
        };
        (file, method)
    }

    #[test]
    fn flags_ts_internal_non_nullable_null_and_typeof_checks_using_compiler_signature() {
        let src = r#"function formatOrderLabel(orderId: string, tags: string[]): string {
  if (orderId === null || typeof orderId !== "string") {
    return "";
  }
  if (!Array.isArray(tags)) {
    return orderId;
  }
  return orderId + tags.join(",");
}"#;
        let (file, method) = mk_method(
            "src/orders.ts",
            "typescript",
            "formatOrderLabel",
            false,
            src,
        );
        let ctx = "compiler signature: function formatOrderLabel(orderId: string, tags: string[]): string\n";
        let hits = detect_type_proven_redundancies(&file, &method, Some(ctx));
        assert!(
            hits.iter()
                .any(|h| h.kind == RedundancyKind::NonNullableNullCheck && h.subject == "orderId"),
            "expected non-nullable null check on orderId, got {hits:?}"
        );
        assert!(
            hits.iter()
                .any(|h| h.kind == RedundancyKind::RedundantTypeGuard && h.subject == "tags"),
            "expected redundant Array.isArray on tags, got {hits:?}"
        );
    }

    #[test]
    fn skips_exported_ts_boundary_validator_and_union_types() {
        let src = r#"export function parseOrderId(orderId: string, optionalTag?: string): string {
  if (orderId === null || typeof orderId !== "string") {
    throw new TypeError("bad");
  }
  if (optionalTag === undefined) {
    return orderId;
  }
  return orderId + optionalTag;
}"#;
        let (file, method) = mk_method("src/orders.ts", "typescript", "parseOrderId", true, src);
        let hits = detect_type_proven_redundancies(&file, &method, None);
        assert!(
            hits.is_empty(),
            "exported TS validator and optional param must not trigger false positives: {hits:?}"
        );
    }

    #[test]
    fn flags_dominating_duplicate_guard_but_clears_after_reassignment() {
        let src = r#"export function processUser(user: User | null, fallback: User | null) {
  if (user == null) {
    return;
  }
  if (user == null) {
    return;
  }
  fallback = getNext();
  if (fallback == null) {
    return;
  }
}"#;
        let (file, method) = mk_method("src/users.ts", "typescript", "processUser", true, src);
        let hits = detect_type_proven_redundancies(&file, &method, None);
        assert_eq!(
            hits.len(),
            1,
            "expected exactly 1 duplicate guard, got {hits:?}"
        );
        assert_eq!(hits[0].kind, RedundancyKind::DominatingDuplicateGuard);
        assert_eq!(hits[0].subject, "user");
        assert_eq!(hits[0].line, 5);
    }

    #[test]
    fn flags_definitely_initialized_local_and_python_internal_helper_but_skips_public_python_validator()
     {
        let internal_src = r#"def _format_slug(slug: str) -> str:
    items = []
    if items is None:
        return ""
    if not isinstance(slug, str):
        return ""
    return slug"#;
        let (file, method) =
            mk_method("src/slug.py", "python", "_format_slug", false, internal_src);
        let hits = detect_type_proven_redundancies(&file, &method, None);
        assert!(
            hits.iter().any(
                |h| h.kind == RedundancyKind::DefinitelyInitializedLocalCheck
                    && h.subject == "items"
            ),
            "expected definitely-initialized local check on items, got {hits:?}"
        );
        assert!(
            hits.iter()
                .any(|h| h.kind == RedundancyKind::RedundantTypeGuard && h.subject == "slug"),
            "expected redundant isinstance on internal _format_slug, got {hits:?}"
        );

        let public_src = r#"def format_slug(slug: str) -> str:
    if not isinstance(slug, str):
        raise TypeError("slug must be str")
    return slug"#;
        let (pfile, pmethod) = mk_method("src/slug.py", "python", "format_slug", true, public_src);
        let phits = detect_type_proven_redundancies(&pfile, &pmethod, None);
        assert!(
            phits.is_empty(),
            "public Python TypeError guard must not trigger false positive: {phits:?}"
        );
    }

    #[test]
    fn skips_rust_if_let_binding_after_is_none_early_return() {
        let src = r#"fn unwrap_or_zero(opt: Option<i32>) -> i32 {
    if opt.is_none() {
        return 0;
    }
    if let Some(v) = opt {
        return v;
    }
    0
}"#;
        let (file, method) = mk_method("src/lib.rs", "rust", "unwrap_or_zero", false, src);
        let hits = detect_type_proven_redundancies(&file, &method, None);
        assert!(
            hits.is_empty(),
            "Rust `if let Some(v)` binds inner value and must not be flagged: {hits:?}"
        );
    }

    #[test]
    fn flags_kotlin_non_null_param_null_check() {
        let src = r#"fun renderTitle(title: String): String {
    if (title == null) {
        return ""
    }
    return title
}"#;
        let (file, method) = mk_method("src/Title.kt", "kotlin", "renderTitle", true, src);
        let hits = detect_type_proven_redundancies(&file, &method, None);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].kind, RedundancyKind::NonNullableNullCheck);
        assert_eq!(hits[0].subject, "title");
    }

    #[test]
    fn distinguishes_js_strict_undefined_from_null_and_isolates_sibling_blocks() {
        let stable_json = r#"export function stableStringify(value: unknown): string {
  if (value === undefined) {
    throw new TypeError("bad");
  }
  if (value === null) return "null";
  return String(value);
}"#;
        let (f1, m1) = mk_method(
            "src/json.ts",
            "typescript",
            "stableStringify",
            true,
            stable_json,
        );
        assert!(
            detect_type_proven_redundancies(&f1, &m1, None).is_empty(),
            "=== undefined must not make === null redundant"
        );

        let sibling_routes = r#"export function handle(route: string, env: any) {
  if (route === "a") {
    if (!env.GATEWAY) {
      return 503;
    }
    return 200;
  }
  if (route === "b") {
    if (!env.GATEWAY) {
      return 503;
    }
    return 201;
  }
}"#;
        let (f2, m2) = mk_method(
            "src/routes.ts",
            "typescript",
            "handle",
            true,
            sibling_routes,
        );
        assert!(
            detect_type_proven_redundancies(&f2, &m2, None).is_empty(),
            "early exit inside sibling route branch must not leak to next route branch"
        );

        let py_early_exit_body = r#"def build(items):
    for path in items:
        if not path or path == "x":
            if path:
                log(path)
            continue
        use(path)"#;
        let (f3, m3) = mk_method("src/build.py", "python", "build", true, py_early_exit_body);
        assert!(
            detect_type_proven_redundancies(&f3, &m3, None).is_empty(),
            "inverted early-exit fact must not fire inside the early-exit body itself"
        );
    }
}
