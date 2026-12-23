use super::flows::{ConnectedFlow, FlowMember, FlowMemberRole};
use super::twins::{StructuralTwin, TwinMethodKey};
use super::unused_params::unused_method_parameters;
use super::{contains_identifier, is_language_protocol_method, is_protocol_stub_method};
use crate::types::MethodRecord;
use oxc_ast::Visit;
use oxc_ast::ast::{
    AssignmentTarget, BindingPatternKind, CallExpression, Expression, ForInStatement,
    ForOfStatement, ForStatementLeft, IdentifierReference, SimpleAssignmentTarget,
    UpdateExpression, VariableDeclarationKind, VariableDeclarator,
};
use oxc_span::SourceType;
use rustpython_ast::{
    ArgWithDefault, Arguments, Constant, Expr, Ranged, Stmt, Visitor as PyVisitor,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FlowFactKind {
    UnreadForwardedParam,
    NeverAssignedLocal,
    NeverPassedInternalParam,
    RedundantCallerCalleeGuard,
    InFlowStructuralTwin,
    FilteredReturnIndexMismatch,
    PlumbingAndParamThreadingBloat,
}

impl FlowFactKind {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::UnreadForwardedParam => "UNREAD_FORWARDED_PARAM",
            Self::NeverAssignedLocal => "NEVER_ASSIGNED_LOCAL",
            Self::NeverPassedInternalParam => "NEVER_PASSED_INTERNAL_PARAM",
            Self::RedundantCallerCalleeGuard => "REDUNDANT_CALLER_CALLEE_GUARD",
            Self::InFlowStructuralTwin => "IN_FLOW_STRUCTURAL_TWIN",
            Self::FilteredReturnIndexMismatch => "FILTERED_RETURN_INDEX_MISMATCH",
            Self::PlumbingAndParamThreadingBloat => "PLUMBING_AND_PARAM_THREADING_BLOAT",
        }
    }

    pub(crate) fn weight(self) -> usize {
        match self {
            Self::UnreadForwardedParam
            | Self::NeverAssignedLocal
            | Self::FilteredReturnIndexMismatch => 1000,
            Self::RedundantCallerCalleeGuard
            | Self::InFlowStructuralTwin
            | Self::NeverPassedInternalParam
            | Self::PlumbingAndParamThreadingBloat => 450,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FlowFact {
    pub(crate) kind: FlowFactKind,
    pub(crate) severity_hint: String,
    pub(crate) summary: String,
    pub(crate) involved_methods: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FlowMetrics {
    pub(crate) max_param_count: usize,
    pub(crate) forwarded_param_edges: usize,
    pub(crate) plumbing_lines: usize,
    pub(crate) plumbing_ratio_pct: usize,
    pub(crate) pure_passthrough_count: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FlowFactSheet {
    pub(crate) metrics: FlowMetrics,
    pub(crate) facts: Vec<FlowFact>,
}

impl FlowFactSheet {
    pub(crate) fn fact_score(&self) -> usize {
        self.facts.iter().map(|f| f.kind.weight()).sum()
    }

    pub(crate) fn render(&self, internal_loc: usize, internal_count: usize) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "Deterministic Flow Metrics (computed by Rust AST/SCIP before LLM review): internal_methods={}, internal_loc={}, max_params={}, forwarded_param_edges={}, plumbing_lines={} ({}% of internal LOC), pure_passthrough_wrappers={}.\n",
            internal_count,
            internal_loc,
            self.metrics.max_param_count,
            self.metrics.forwarded_param_edges,
            self.metrics.plumbing_lines,
            self.metrics.plumbing_ratio_pct,
            self.metrics.pure_passthrough_count,
        ));
        if self.facts.is_empty() {
            out.push_str(
                "Deterministic Compiler/AST Facts: none triggered (this flow has low plumbing ratio and zero detected dead/dropped/duplicated dataflow; only report a finding if you prove a concrete cross-boundary bug directly from the lines below).\n",
            );
        } else {
            out.push_str(
                "Deterministic Compiler/AST Facts (100% verified by Rust AST/SCIP — adjudicate EVERY fact below first):\n",
            );
            for (idx, fact) in self.facts.iter().enumerate() {
                out.push_str(&format!(
                    "  [FACT {} | {} | {}] {}\n    involved: {}\n",
                    idx + 1,
                    fact.kind.label(),
                    fact.severity_hint,
                    fact.summary,
                    fact.involved_methods.join(", ")
                ));
            }
        }
        out
    }
}

pub(super) fn compute_flow_fact_sheet(
    flow: &ConnectedFlow,
    member_records: &[&MethodRecord],
    twin_index: &HashMap<TwinMethodKey, Vec<StructuralTwin>>,
) -> FlowFactSheet {
    let mut facts = Vec::<FlowFact>::new();
    let mut metrics = FlowMetrics::default();

    let member_labels: Vec<String> = flow
        .members
        .iter()
        .map(|m| {
            format!(
                "{}:{}::{}",
                short_tail(&m.file_path),
                m.start_line,
                m.method_name
            )
        })
        .collect();
    let label_to_idx: HashMap<&str, usize> = member_labels
        .iter()
        .enumerate()
        .map(|(i, l)| (l.as_str(), i))
        .collect();

    let mut callers_of = vec![Vec::<usize>::new(); flow.members.len()];
    let mut callees_of = vec![Vec::<usize>::new(); flow.members.len()];
    for edge in &flow.edges {
        if let (Some(&src), Some(&dst)) = (
            label_to_idx.get(edge.caller.as_str()),
            label_to_idx.get(edge.callee.as_str()),
        ) && src != dst
        {
            if !callees_of[src].contains(&dst) {
                callees_of[src].push(dst);
            }
            if !callers_of[dst].contains(&src) {
                callers_of[dst].push(src);
            }
        }
    }

    let param_names_by_member: Vec<Vec<String>> = member_records
        .iter()
        .map(|m| extract_param_names(m))
        .collect();

    for (idx, rec) in member_records.iter().enumerate() {
        let p_count = param_names_by_member[idx].len().max(rec.param_count);
        metrics.max_param_count = metrics.max_param_count.max(p_count);
    }

    // 1. Unread forwarded parameters (+ hardcoded None/null override check).
    detect_unread_forwarded_params(
        flow,
        member_records,
        &member_labels,
        &callers_of,
        &param_names_by_member,
        &mut facts,
    );

    // 2. Never-assigned local variables read in guards/finally.
    detect_never_assigned_locals(flow, member_records, &member_labels, &mut facts);

    // 3. Never-passed optional parameters on SCIP-proven internal-only helpers.
    detect_never_passed_internal_params(
        flow,
        member_records,
        &member_labels,
        &callers_of,
        &mut facts,
    );

    // 4. Redundant caller -> callee guard / normalization calls.
    detect_redundant_caller_callee_guards(
        flow,
        member_records,
        &member_labels,
        &callers_of,
        &mut facts,
    );

    // 5. In-flow structural twins.
    detect_in_flow_twins(flow, member_records, &member_labels, twin_index, &mut facts);

    // 6. Filtered-return + positional-index mismatch across caller -> callee.
    detect_filtered_return_index_mismatch(
        flow,
        member_records,
        &member_labels,
        &callers_of,
        &mut facts,
    );

    // 7. Plumbing-line ratio, parameter-threading shuttling, and pure pass-through wrappers.
    detect_plumbing_and_param_threading(
        flow,
        member_records,
        &member_labels,
        &callers_of,
        &callees_of,
        &param_names_by_member,
        &mut metrics,
        &mut facts,
    );

    // Stable deterministic ordering: highest weight first, then summary.
    facts.sort_by(|a, b| {
        b.kind
            .weight()
            .cmp(&a.kind.weight())
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.summary.cmp(&b.summary))
    });
    facts.truncate(12);

    FlowFactSheet { metrics, facts }
}

fn detect_unread_forwarded_params(
    flow: &ConnectedFlow,
    member_records: &[&MethodRecord],
    member_labels: &[String],
    callers_of: &[Vec<usize>],
    param_names_by_member: &[Vec<String>],
    facts: &mut Vec<FlowFact>,
) {
    for (callee_idx, callee_member) in flow.members.iter().enumerate() {
        if callers_of[callee_idx].is_empty() {
            continue;
        }
        let callee_rec = member_records[callee_idx];
        let unused = unused_method_parameters(callee_rec);
        if unused.is_empty() {
            continue;
        }
        // Check which unused params are explicitly forwarded by an in-flow caller.
        let mut forwarded_unused = Vec::<String>::new();
        let mut forwarding_callers = BTreeSet::<usize>::new();
        for param in &unused {
            for &caller_idx in &callers_of[callee_idx] {
                let caller_rec = member_records[caller_idx];
                let caller_passes_param = caller_passes_named_or_same_arg(
                    caller_rec,
                    &callee_member.method_name,
                    param,
                    &param_names_by_member[caller_idx],
                );
                if caller_passes_param {
                    if !forwarded_unused.contains(param) {
                        forwarded_unused.push(param.clone());
                    }
                    forwarding_callers.insert(caller_idx);
                }
            }
        }
        if forwarded_unused.is_empty() {
            continue;
        }
        // Check if any sibling helper in the flow hardcodes None/null/undefined for matching names.
        let mut null_override_notes = Vec::<String>::new();
        for (other_idx, other_member) in flow.members.iter().enumerate() {
            if other_idx == callee_idx {
                continue;
            }
            for param in &forwarded_unused {
                if let Some(kw) = find_hardcoded_null_kwarg(&other_member.source, param) {
                    null_override_notes
                        .push(format!("`{}` passes `{}`", member_labels[other_idx], kw));
                    break;
                }
            }
        }

        let mut involved: Vec<String> = forwarding_callers
            .iter()
            .map(|&i| member_labels[i].clone())
            .collect();
        involved.push(member_labels[callee_idx].clone());
        let null_suffix = if null_override_notes.is_empty() {
            String::new()
        } else {
            format!(" Additionally, {}.", null_override_notes.join("; "))
        };
        facts.push(FlowFact {
            kind: FlowFactKind::UnreadForwardedParam,
            severity_hint: "high".to_string(),
            summary: format!(
                "`{}` accepts forwarded parameter(s) [{}] from in-flow caller(s) but reads them 0 times in its body (AST-verified unused).{}",
                member_labels[callee_idx],
                forwarded_unused.join(", "),
                null_suffix
            ),
            involved_methods: involved,
        });
    }
}

fn caller_passes_named_or_same_arg(
    caller: &MethodRecord,
    callee_name: &str,
    param_name: &str,
    caller_params: &[String],
) -> bool {
    // Check explicit keyword forwarding `param_name=` or `{ param_name }` inside a call to callee_name.
    let kw_eq = format!("{param_name}=");
    let kw_eq_sp = format!("{param_name} =");
    let kw_colon = format!("{param_name}:");
    let mentions_callee = contains_identifier(&caller.source, callee_name);
    if !mentions_callee {
        return false;
    }
    if caller.source.contains(&kw_eq)
        || caller.source.contains(&kw_eq_sp)
        || caller.source.contains(&kw_colon)
    {
        return true;
    }
    // Or caller itself has the same parameter name and passes it inside callee_name(...).
    caller_params.iter().any(|p| p == param_name)
        && call_snippets_for(&caller.source, callee_name)
            .iter()
            .any(|snippet| contains_identifier(snippet, param_name))
}

fn find_hardcoded_null_kwarg(source: &str, param_name: &str) -> Option<String> {
    // Only inspect body lines (skip signature default values like `def fn(foo=None):`).
    let mut body_start_line = 1usize;
    for (idx, line) in source.lines().enumerate() {
        let t = line.trim();
        if t.ends_with(':') || t.contains('{') || t.contains("=>") {
            body_start_line = idx + 1;
            break;
        }
    }
    let body: String = source
        .lines()
        .skip(body_start_line)
        .collect::<Vec<_>>()
        .join("\n");

    // Match exact `param=None` or suffix match like `advisory_summary` -> `summary=None`,
    // `advisory_fallback_reason` -> `fallback_reason=None`.
    let mut candidates = vec![param_name.to_string()];
    if let Some((_, tail)) = param_name.split_once('_')
        && tail.len() >= 5
    {
        candidates.push(tail.to_string());
    }
    for cand in candidates {
        for literal in ["None", "null", "undefined"] {
            let pat = format!("{cand}={literal}");
            if body.contains(&pat) {
                return Some(pat);
            }
            let pat_js = format!("{cand}: {literal}");
            if body.contains(&pat_js) {
                return Some(pat_js);
            }
        }
    }
    None
}

fn detect_never_assigned_locals(
    flow: &ConnectedFlow,
    member_records: &[&MethodRecord],
    member_labels: &[String],
    facts: &mut Vec<FlowFact>,
) {
    // Prefer the innermost enclosing method (smallest LOC) when an outer factory function
    // contains a nested function that declares the same `(file, decl_line, var_name)`.
    let mut best_by_decl = HashMap::<(String, usize, String), (usize, usize, usize)>::new();
    for (idx, rec) in member_records.iter().enumerate() {
        if is_protocol_stub_method(rec) || is_language_protocol_method(rec) {
            continue;
        }
        let hits = match rec.language.as_str() {
            "typescript" | "javascript" => js_ts_never_assigned_locals(rec),
            "python" => python_never_assigned_locals(rec),
            _ => Vec::new(),
        };
        for (var_name, decl_line, read_line) in hits {
            let key = (rec.file_path.to_lowercase(), decl_line, var_name);
            let replace = best_by_decl
                .get(&key)
                .is_none_or(|&(prev_idx, _, _)| rec.loc < member_records[prev_idx].loc);
            if replace {
                best_by_decl.insert(key, (idx, decl_line, read_line));
            }
        }
    }
    let mut ordered: Vec<_> = best_by_decl.into_iter().collect();
    ordered.sort_by(|a, b| a.0.cmp(&b.0));
    for ((_, _, var_name), (idx, decl_line, read_line)) in ordered {
        facts.push(FlowFact {
            kind: FlowFactKind::NeverAssignedLocal,
            severity_hint: "high".to_string(),
            summary: format!(
                "In `{}` (`{}`): local variable `{var_name}` declared at line {decl_line} has 0 assignments anywhere in the function (including nested closures) yet is read/tested at line {read_line}.",
                member_labels[idx],
                flow.members[idx].role.tag()
            ),
            involved_methods: vec![member_labels[idx].clone()],
        });
    }
}

struct JsLocalUsageVisitor {
    uninit_lets: Vec<(String, usize)>,
    written_names: HashSet<String>,
    read_occurrences: Vec<(String, usize)>,
    decl_name_spans: HashSet<(usize, usize)>,
}

impl JsLocalUsageVisitor {
    fn record_target(&mut self, target: &AssignmentTarget<'_>) {
        match target {
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                self.written_names.insert(id.name.to_string());
            }
            AssignmentTarget::ArrayAssignmentTarget(arr) => {
                for elem in arr.elements.iter().flatten() {
                    match elem {
                        oxc_ast::ast::AssignmentTargetMaybeDefault::AssignmentTargetWithDefault(
                            d,
                        ) => self.record_target(&d.binding),
                        other => {
                            if let Some(t) = other.as_assignment_target() {
                                self.record_target(t);
                            }
                        }
                    }
                }
                if let Some(rest) = &arr.rest {
                    self.record_target(&rest.target);
                }
            }
            AssignmentTarget::ObjectAssignmentTarget(obj) => {
                for prop in &obj.properties {
                    match prop {
                        oxc_ast::ast::AssignmentTargetProperty::AssignmentTargetPropertyIdentifier(
                            id,
                        ) => {
                            self.written_names.insert(id.binding.name.to_string());
                        }
                        oxc_ast::ast::AssignmentTargetProperty::AssignmentTargetPropertyProperty(
                            p,
                        ) => match &p.binding {
                            oxc_ast::ast::AssignmentTargetMaybeDefault::AssignmentTargetWithDefault(
                                d,
                            ) => self.record_target(&d.binding),
                            other => {
                                if let Some(t) = other.as_assignment_target() {
                                    self.record_target(t);
                                }
                            }
                        },
                    }
                }
                if let Some(rest) = &obj.rest {
                    self.record_target(&rest.target);
                }
            }
            AssignmentTarget::TSAsExpression(e) => self.record_simple_or_nested(&e.expression),
            AssignmentTarget::TSSatisfiesExpression(e) => {
                self.record_simple_or_nested(&e.expression);
            }
            AssignmentTarget::TSNonNullExpression(e) => {
                self.record_simple_or_nested(&e.expression);
            }
            AssignmentTarget::TSTypeAssertion(e) => self.record_simple_or_nested(&e.expression),
            _ => {}
        }
    }

    fn record_simple_or_nested(&mut self, expr: &oxc_ast::ast::Expression<'_>) {
        if let oxc_ast::ast::Expression::Identifier(id) = expr {
            self.written_names.insert(id.name.to_string());
        }
    }

    fn record_for_left(&mut self, left: &ForStatementLeft<'_>) {
        if let ForStatementLeft::VariableDeclaration(decl) = left {
            for d in &decl.declarations {
                let mut names = Vec::new();
                collect_oxc_names(&d.id, &mut names);
                for n in names {
                    self.written_names.insert(n);
                }
            }
        } else if let Some(target) = left.as_assignment_target() {
            self.record_target(target);
        }
    }
}

impl<'a> Visit<'a> for JsLocalUsageVisitor {
    fn visit_for_in_statement(&mut self, stmt: &ForInStatement<'a>) {
        self.record_for_left(&stmt.left);
        oxc_ast::visit::walk::walk_for_in_statement(self, stmt);
    }

    fn visit_for_of_statement(&mut self, stmt: &ForOfStatement<'a>) {
        self.record_for_left(&stmt.left);
        oxc_ast::visit::walk::walk_for_of_statement(self, stmt);
    }

    fn visit_variable_declarator(&mut self, decl: &VariableDeclarator<'a>) {
        if decl.kind == VariableDeclarationKind::Let
            && decl.init.is_none()
            && let BindingPatternKind::BindingIdentifier(id) = &decl.id.kind
        {
            let name = id.name.as_str();
            if !name.starts_with('_') {
                self.uninit_lets
                    .push((name.to_string(), id.span.start as usize));
                self.decl_name_spans
                    .insert((id.span.start as usize, id.span.end as usize));
            }
        }
        oxc_ast::visit::walk::walk_variable_declarator(self, decl);
    }

    fn visit_assignment_target(&mut self, target: &AssignmentTarget<'a>) {
        self.record_target(target);
        oxc_ast::visit::walk::walk_assignment_target(self, target);
    }

    fn visit_update_expression(&mut self, expr: &UpdateExpression<'a>) {
        if let SimpleAssignmentTarget::AssignmentTargetIdentifier(id) = &expr.argument {
            self.written_names.insert(id.name.to_string());
        }
        oxc_ast::visit::walk::walk_update_expression(self, expr);
    }

    fn visit_identifier_reference(&mut self, ident: &IdentifierReference<'a>) {
        let span_key = (ident.span.start as usize, ident.span.end as usize);
        if !self.decl_name_spans.contains(&span_key) {
            self.read_occurrences
                .push((ident.name.to_string(), ident.span.start as usize));
        }
    }
}

fn js_ts_never_assigned_locals(method: &MethodRecord) -> Vec<(String, usize, usize)> {
    let source_type = SourceType::from_path(Path::new(&method.file_path))
        .unwrap_or_else(|_| SourceType::default().with_typescript(true));
    let candidates = [
        (method.source.clone(), 0usize),
        (format!("({})\n", method.source), 1usize),
        (
            format!("class _SniffFlow {{\n{}\n}}", method.source),
            19usize,
        ),
    ];
    for (candidate, byte_bias) in candidates {
        let allocator = oxc_allocator::Allocator::default();
        let parsed = oxc_parser::Parser::new(&allocator, &candidate, source_type).parse();
        if !parsed.errors.is_empty() {
            continue;
        }
        let mut visitor = JsLocalUsageVisitor {
            uninit_lets: Vec::new(),
            written_names: HashSet::new(),
            read_occurrences: Vec::new(),
            decl_name_spans: HashSet::new(),
        };
        visitor.visit_program(&parsed.program);
        let mut results = Vec::new();
        for (name, decl_offset) in &visitor.uninit_lets {
            if visitor.written_names.contains(name) {
                continue;
            }
            if let Some((_, read_offset)) = visitor
                .read_occurrences
                .iter()
                .find(|(rname, roff)| rname == name && roff > decl_offset)
            {
                let decl_line = method.start_line
                    + line_offset_in(&method.source, decl_offset.saturating_sub(byte_bias));
                let read_line = method.start_line
                    + line_offset_in(&method.source, read_offset.saturating_sub(byte_bias));
                results.push((name.clone(), decl_line, read_line));
            }
        }
        return results;
    }
    Vec::new()
}

struct PyWriteCollector {
    writes_by_name: HashMap<String, usize>,
    reads_in_guard: Vec<(String, usize)>,
}

impl PyWriteCollector {
    fn record_target_expr(&mut self, expr: &Expr) {
        match expr {
            Expr::Name(n) => {
                *self.writes_by_name.entry(n.id.to_string()).or_insert(0) += 1;
            }
            Expr::Tuple(t) => {
                for elt in &t.elts {
                    self.record_target_expr(elt);
                }
            }
            Expr::List(l) => {
                for elt in &l.elts {
                    self.record_target_expr(elt);
                }
            }
            Expr::Starred(s) => self.record_target_expr(&s.value),
            _ => {}
        }
    }

    fn collect_cond_names(&mut self, expr: &Expr, offset: usize) {
        match expr {
            Expr::Name(n) => self.reads_in_guard.push((n.id.to_string(), offset)),
            Expr::UnaryOp(u) => self.collect_cond_names(&u.operand, offset),
            Expr::BoolOp(b) => {
                for v in &b.values {
                    self.collect_cond_names(v, offset);
                }
            }
            Expr::Compare(c) => {
                self.collect_cond_names(&c.left, offset);
                for comp in &c.comparators {
                    self.collect_cond_names(comp, offset);
                }
            }
            _ => {}
        }
    }
}

impl PyVisitor for PyWriteCollector {
    fn visit_stmt_assign(&mut self, node: rustpython_ast::StmtAssign) {
        for target in &node.targets {
            self.record_target_expr(target);
        }
        self.generic_visit_stmt_assign(node);
    }

    fn visit_stmt_ann_assign(&mut self, node: rustpython_ast::StmtAnnAssign) {
        if node.value.is_some() {
            self.record_target_expr(&node.target);
        }
        self.generic_visit_stmt_ann_assign(node);
    }

    fn visit_stmt_aug_assign(&mut self, node: rustpython_ast::StmtAugAssign) {
        self.record_target_expr(&node.target);
        self.generic_visit_stmt_aug_assign(node);
    }

    fn visit_stmt_for(&mut self, node: rustpython_ast::StmtFor) {
        self.record_target_expr(&node.target);
        self.generic_visit_stmt_for(node);
    }

    fn visit_stmt_async_for(&mut self, node: rustpython_ast::StmtAsyncFor) {
        self.record_target_expr(&node.target);
        self.generic_visit_stmt_async_for(node);
    }

    fn visit_stmt_with(&mut self, node: rustpython_ast::StmtWith) {
        for item in &node.items {
            if let Some(opt) = &item.optional_vars {
                self.record_target_expr(opt);
            }
        }
        self.generic_visit_stmt_with(node);
    }

    fn visit_stmt_async_with(&mut self, node: rustpython_ast::StmtAsyncWith) {
        for item in &node.items {
            if let Some(opt) = &item.optional_vars {
                self.record_target_expr(opt);
            }
        }
        self.generic_visit_stmt_async_with(node);
    }

    fn visit_stmt_if(&mut self, node: rustpython_ast::StmtIf) {
        let offset = u32::from(node.test.range().start()) as usize;
        self.collect_cond_names(&node.test, offset);
        self.generic_visit_stmt_if(node);
    }

    fn visit_expr_named_expr(&mut self, node: rustpython_ast::ExprNamedExpr) {
        self.record_target_expr(&node.target);
        self.generic_visit_expr_named_expr(node);
    }

    fn visit_excepthandler_except_handler(
        &mut self,
        node: rustpython_ast::ExceptHandlerExceptHandler,
    ) {
        if let Some(name) = &node.name {
            *self.writes_by_name.entry(name.to_string()).or_insert(0) += 1;
        }
        self.generic_visit_excepthandler_except_handler(node);
    }
}

fn python_never_assigned_locals(method: &MethodRecord) -> Vec<(String, usize, usize)> {
    let dedented = dedent_source(&method.source);
    let Ok(rustpython_ast::Mod::Module(module)) = rustpython_parser::parse(
        &dedented,
        rustpython_parser::Mode::Module,
        &method.file_path,
    ) else {
        return Vec::new();
    };
    let body = match module.body.first() {
        Some(Stmt::FunctionDef(f)) => &f.body,
        Some(Stmt::AsyncFunctionDef(f)) => &f.body,
        _ => return Vec::new(),
    };
    // Collect top-level `x = None` / `x: T = None` initializers inside the function body.
    let mut none_inits = Vec::<(String, usize)>::new();
    for stmt in body {
        match stmt {
            Stmt::Assign(a) => {
                if a.targets.len() == 1
                    && let Expr::Name(n) = &a.targets[0]
                    && matches!(a.value.as_ref(), Expr::Constant(c) if matches!(c.value, Constant::None))
                    && !n.id.as_str().starts_with('_')
                {
                    none_inits.push((n.id.to_string(), u32::from(a.range().start()) as usize));
                }
            }
            Stmt::AnnAssign(a) => {
                if let Expr::Name(n) = a.target.as_ref()
                    && a.value.as_deref().is_some_and(
                        |v| matches!(v, Expr::Constant(c) if matches!(c.value, Constant::None)),
                    )
                    && !n.id.as_str().starts_with('_')
                {
                    none_inits.push((n.id.to_string(), u32::from(a.range().start()) as usize));
                }
            }
            _ => {}
        }
    }
    if none_inits.is_empty() {
        return Vec::new();
    }
    let mut collector = PyWriteCollector {
        writes_by_name: HashMap::new(),
        reads_in_guard: Vec::new(),
    };
    for stmt in body.clone() {
        collector.visit_stmt(stmt);
    }
    let mut results = Vec::new();
    for (name, decl_offset) in none_inits {
        // Total writes == 1 means ONLY the initial `x = None` ever wrote to `name`.
        if collector.writes_by_name.get(&name).copied().unwrap_or(0) != 1 {
            continue;
        }
        if let Some((_, read_offset)) = collector
            .reads_in_guard
            .iter()
            .find(|(rname, roff)| rname == &name && *roff > decl_offset)
        {
            let decl_line = method.start_line + line_offset_in(&dedented, decl_offset);
            let read_line = method.start_line + line_offset_in(&dedented, *read_offset);
            results.push((name, decl_line, read_line));
        }
    }
    results
}

fn detect_never_passed_internal_params(
    flow: &ConnectedFlow,
    member_records: &[&MethodRecord],
    member_labels: &[String],
    callers_of: &[Vec<usize>],
    facts: &mut Vec<FlowFact>,
) {
    for (callee_idx, callee_member) in flow.members.iter().enumerate() {
        if callee_member.role != FlowMemberRole::InternalOnly || callers_of[callee_idx].is_empty() {
            continue;
        }
        let callee_rec = member_records[callee_idx];
        let optional_params = extract_optional_params(callee_rec);
        if optional_params.is_empty() {
            continue;
        }
        let unused_set: HashSet<String> =
            unused_method_parameters(callee_rec).into_iter().collect();
        // Collect all call argument lists to this internal helper across its in-flow callers,
        // plus recursive self-calls inside the helper body (since `callers_of` excludes self-edges).
        let mut all_call_snippets = Vec::<String>::new();
        for &caller_idx in &callers_of[callee_idx] {
            all_call_snippets.extend(call_snippets_for(
                &member_records[caller_idx].source,
                &callee_member.method_name,
            ));
        }
        if let Some(body_source) = method_body_after_signature(&callee_rec.source) {
            all_call_snippets.extend(call_snippets_for(body_source, &callee_member.method_name));
        }
        if all_call_snippets.is_empty() {
            continue;
        }
        // Conservative: if any call site uses `*args` / `**kwargs` / `...spread`, skip.
        if all_call_snippets
            .iter()
            .any(|s| s.contains('*') || s.contains("..."))
        {
            continue;
        }

        let mut never_passed = Vec::<String>::new();
        for (pos_idx, param_name, is_kwonly) in &optional_params {
            // Skip already-unused params (covered by UnreadForwardedParam) — we specifically
            // target optional params that ARE read in body (creating unreachable default branches).
            if unused_set.contains(param_name) {
                continue;
            }
            let kw_pat = format!("{param_name}=");
            let kw_pat_sp = format!("{param_name} =");
            let kw_js = format!("{param_name}:");
            let ever_passed = all_call_snippets.iter().any(|snippet| {
                if snippet.contains(&kw_pat)
                    || snippet.contains(&kw_pat_sp)
                    || snippet.contains(&kw_js)
                {
                    return true;
                }
                if *is_kwonly {
                    return false;
                }
                count_positional_args(snippet) > *pos_idx
            });
            if !ever_passed {
                never_passed.push(param_name.clone());
            }
        }
        if !never_passed.is_empty() {
            let mut involved = vec![member_labels[callee_idx].clone()];
            for &c in &callers_of[callee_idx] {
                involved.push(member_labels[c].clone());
            }
            facts.push(FlowFact {
                kind: FlowFactKind::NeverPassedInternalParam,
                severity_hint: "medium".to_string(),
                summary: format!(
                    "SCIP-proven internal-only `{}` exposes optional parameter(s) [{}] that are referenced in its body, yet 0 of its {} in-flow call site(s) ever pass them (dead default/branch machinery).",
                    member_labels[callee_idx],
                    never_passed.join(", "),
                    all_call_snippets.len()
                ),
                involved_methods: involved,
            });
        }
    }
}

fn detect_redundant_caller_callee_guards(
    flow: &ConnectedFlow,
    member_records: &[&MethodRecord],
    member_labels: &[String],
    callers_of: &[Vec<usize>],
    facts: &mut Vec<FlowFact>,
) {
    for (callee_idx, callee_member) in flow.members.iter().enumerate() {
        if callee_member.role != FlowMemberRole::InternalOnly || callers_of[callee_idx].is_empty() {
            continue;
        }
        let callee_rec = member_records[callee_idx];
        let head_calls = extract_leading_guard_or_norm_calls(callee_rec);
        if head_calls.is_empty() {
            continue;
        }
        for guard_fn in head_calls {
            if guard_fn == callee_member.method_name {
                continue;
            }
            // Every in-flow caller must also invoke `guard_fn(...)` before calling `callee`.
            let all_callers_repeat = callers_of[callee_idx].iter().all(|&caller_idx| {
                let caller_src = &member_records[caller_idx].source;
                let guard_needle = format!("{guard_fn}(");
                let callee_needle = format!("{}(", callee_member.method_name);
                if let (Some(g_pos), Some(c_pos)) = (
                    caller_src.find(&guard_needle),
                    caller_src.find(&callee_needle),
                ) {
                    g_pos < c_pos
                } else {
                    false
                }
            });
            if all_callers_repeat {
                let mut involved: Vec<String> = callers_of[callee_idx]
                    .iter()
                    .map(|&i| member_labels[i].clone())
                    .collect();
                involved.push(member_labels[callee_idx].clone());
                facts.push(FlowFact {
                    kind: FlowFactKind::RedundantCallerCalleeGuard,
                    severity_hint: "medium".to_string(),
                    summary: format!(
                        "Every in-flow caller of SCIP-internal `{}` already invokes `{guard_fn}(...)` before calling it, and `{}` repeats `{guard_fn}(...)` again at the top of its body.",
                        member_labels[callee_idx],
                        callee_member.method_name
                    ),
                    involved_methods: involved,
                });
                break;
            }
        }
    }
}

fn detect_in_flow_twins(
    flow: &ConnectedFlow,
    member_records: &[&MethodRecord],
    member_labels: &[String],
    twin_index: &HashMap<TwinMethodKey, Vec<StructuralTwin>>,
    facts: &mut Vec<FlowFact>,
) {
    let mut member_lookup = HashMap::<(String, usize), usize>::new();
    for (idx, m) in flow.members.iter().enumerate() {
        member_lookup.insert((m.file_path.to_lowercase(), m.start_line), idx);
    }
    let mut emitted_pairs = HashSet::<(usize, usize)>::new();
    for (idx, rec) in member_records.iter().enumerate() {
        let key = (
            rec.file_path.to_lowercase(),
            rec.name.clone(),
            rec.start_line,
        );
        let Some(twins) = twin_index.get(&key) else {
            continue;
        };
        for twin in twins {
            let Some(&other_idx) =
                member_lookup.get(&(twin.sibling_file.to_lowercase(), twin.sibling_start_line))
            else {
                continue;
            };
            if other_idx == idx {
                continue;
            }
            let pair = (idx.min(other_idx), idx.max(other_idx));
            if !emitted_pairs.insert(pair) {
                continue;
            }
            facts.push(FlowFact {
                kind: FlowFactKind::InFlowStructuralTwin,
                severity_hint: "medium".to_string(),
                summary: format!(
                    "`{}` and `{}` are reached in the same flow and share a {}% normalized AST match ({}).",
                    member_labels[pair.0],
                    member_labels[pair.1],
                    twin.similarity_pct,
                    twin.diff_summary
                ),
                involved_methods: vec![member_labels[pair.0].clone(), member_labels[pair.1].clone()],
            });
        }
    }
}

fn detect_filtered_return_index_mismatch(
    flow: &ConnectedFlow,
    member_records: &[&MethodRecord],
    member_labels: &[String],
    callers_of: &[Vec<usize>],
    facts: &mut Vec<FlowFact>,
) {
    for (callee_idx, _callee_member) in flow.members.iter().enumerate() {
        if callers_of[callee_idx].is_empty() {
            continue;
        }
        let csrc = &member_records[callee_idx].source;
        let filters_nulls = (csrc.contains(".filter(")
            && (csrc.contains("!== null")
                || csrc.contains("!= null")
                || csrc.contains("!== undefined")
                || csrc.contains("Boolean)")))
            || (csrc.contains(" is not None") && csrc.contains("for "));
        if !filters_nulls {
            continue;
        }
        for &caller_idx in &callers_of[callee_idx] {
            let caller_src = &member_records[caller_idx].source;
            let uses_positional_map_index = (caller_src.contains(".map((")
                && caller_src.contains(", index)")
                && caller_src.contains(".get(index)"))
                || (caller_src.contains(".map((")
                    && caller_src.contains(", i)")
                    && caller_src.contains(".get(i)"))
                || (caller_src.contains("enumerate(") && caller_src.contains(".get(idx"));
            if uses_positional_map_index {
                facts.push(FlowFact {
                    kind: FlowFactKind::FilteredReturnIndexMismatch,
                    severity_hint: "high".to_string(),
                    summary: format!(
                        "`{}` filters out null/missing items via `.filter(...)`, returning a shortened collection, while caller `{}` maps the returned items back using positional index lookup (`.get(index)`), risking silent skips and shifted index associations.",
                        member_labels[callee_idx], member_labels[caller_idx]
                    ),
                    involved_methods: vec![
                        member_labels[caller_idx].clone(),
                        member_labels[callee_idx].clone(),
                    ],
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn detect_plumbing_and_param_threading(
    flow: &ConnectedFlow,
    member_records: &[&MethodRecord],
    member_labels: &[String],
    callers_of: &[Vec<usize>],
    callees_of: &[Vec<usize>],
    param_names_by_member: &[Vec<String>],
    metrics: &mut FlowMetrics,
    facts: &mut Vec<FlowFact>,
) {
    let mut total_plumbing_lines = 0usize;
    let mut total_forwarded_edges = 0usize;
    let mut heavy_threading_hops = Vec::<(usize, usize, usize)>::new();
    let mut passthrough_wrappers = Vec::<usize>::new();

    for (idx, member) in flow.members.iter().enumerate() {
        let rec = member_records[idx];
        if member.role == FlowMemberRole::InternalOnly {
            total_plumbing_lines += count_plumbing_lines(rec);
            if callers_of[idx].len() == 1
                && is_pure_passthrough_wrapper(rec, &callees_of[idx], &flow.members)
            {
                passthrough_wrappers.push(idx);
            }
        }
        // Count unchanged parameter forwarding from caller -> internal-only callee.
        for &callee_idx in &callees_of[idx] {
            if flow.members[callee_idx].role != FlowMemberRole::InternalOnly {
                continue;
            }
            let forwarded = count_forwarded_params(
                rec,
                &flow.members[callee_idx].method_name,
                &param_names_by_member[idx],
                &param_names_by_member[callee_idx],
            );
            total_forwarded_edges += forwarded;
            if forwarded >= 8 {
                heavy_threading_hops.push((idx, callee_idx, forwarded));
            }
        }
    }

    metrics.forwarded_param_edges = total_forwarded_edges;
    metrics.plumbing_lines = total_plumbing_lines;
    metrics.plumbing_ratio_pct = (total_plumbing_lines * 100)
        .checked_div(flow.internal_loc)
        .unwrap_or(0)
        .min(100);
    metrics.pure_passthrough_count = passthrough_wrappers.len();

    // Emit pure pass-through wrapper facts.
    for wrap_idx in passthrough_wrappers {
        let mut involved = vec![member_labels[wrap_idx].clone()];
        if let Some(&target_idx) = callees_of[wrap_idx].first() {
            involved.push(member_labels[target_idx].clone());
        }
        facts.push(FlowFact {
            kind: FlowFactKind::PlumbingAndParamThreadingBloat,
            severity_hint: "medium".to_string(),
            summary: format!(
                "SCIP-proven internal-only `{}` ({} LOC, {} caller(s)) is a pure pass-through forwarding wrapper with no branching or state transformation.",
                member_labels[wrap_idx],
                flow.members[wrap_idx].loc,
                callers_of[wrap_idx].len()
            ),
            involved_methods: involved,
        });
    }

    // Emit heavy parameter-threading / plumbing-ratio bloat fact (300 LOC -> 50 LOC signal).
    // Calibrated against 191-repo OSS distribution (Python p95 = 26%, TS p90 = 21%).
    let has_heavy_threading = !heavy_threading_hops.is_empty() && flow.internal_loc >= 50;
    let has_high_plumbing_ratio =
        flow.internal_loc >= 100 && flow.internal_count >= 2 && metrics.plumbing_ratio_pct >= 28;
    if has_heavy_threading || has_high_plumbing_ratio {
        let mut involved = Vec::<String>::new();
        let mut hop_notes = Vec::<String>::new();
        for &(src, dst, count) in heavy_threading_hops.iter().take(4) {
            if !involved.contains(&member_labels[src]) {
                involved.push(member_labels[src].clone());
            }
            if !involved.contains(&member_labels[dst]) {
                involved.push(member_labels[dst].clone());
            }
            hop_notes.push(format!(
                "`{}` -> `{}` forwards {} unchanged params",
                flow.members[src].method_name, flow.members[dst].method_name, count
            ));
        }
        if involved.is_empty() {
            involved.push(flow.root_label.clone());
            for (idx, m) in flow.members.iter().enumerate() {
                if m.role == FlowMemberRole::InternalOnly && involved.len() < 5 {
                    involved.push(member_labels[idx].clone());
                }
            }
        }
        let hop_desc = if hop_notes.is_empty() {
            String::new()
        } else {
            format!(" Parameter-threading hops: {}.", hop_notes.join("; "))
        };
        facts.push(FlowFact {
            kind: FlowFactKind::PlumbingAndParamThreadingBloat,
            severity_hint: "medium".to_string(),
            summary: format!(
                "High internal plumbing/shuttling density: {} SCIP-internal methods ({} internal LOC), {} plumbing lines ({}% of internal LOC), max {} params, {} unchanged param forwards across internal hops.{} Evaluate whether internal layers can collapse cleanly while preserving `[EXTERNAL CONTRACT BOUNDARY]` signatures.",
                flow.internal_count,
                flow.internal_loc,
                metrics.plumbing_lines,
                metrics.plumbing_ratio_pct,
                metrics.max_param_count,
                metrics.forwarded_param_edges,
                hop_desc
            ),
            involved_methods: involved,
        });
    }
}

fn count_plumbing_lines(method: &MethodRecord) -> usize {
    let mut plumbing = 0usize;
    let mut in_header = true;
    let mut header_lines = 0usize;
    for (idx, raw) in method.source.lines().enumerate() {
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with("//") {
            continue;
        }
        if in_header {
            header_lines += 1;
            if idx > 0 {
                // Multi-line parameter declaration line (e.g. `foo: str | None = None,`).
                plumbing += 1;
            }
            if t.ends_with(':') || t.contains('{') || t.contains("=>") {
                in_header = false;
            }
            continue;
        }
        // Unchanged keyword forwarding `name=name,` or `"name": name,` dict-packing line.
        if is_unchanged_forwarding_or_dict_pack_line(t) {
            plumbing += 1;
        }
    }
    let _ = header_lines;
    plumbing
}

fn is_unchanged_forwarding_or_dict_pack_line(trimmed: &str) -> bool {
    let clean = trimmed.trim_end_matches(',').trim_end_matches(';').trim();
    if let Some((lhs, rhs)) = clean.split_once('=')
        && !clean.contains("==")
        && !clean.contains("!=")
        && !clean.contains("<=")
        && !clean.contains(">=")
    {
        let l = lhs.trim();
        let r = rhs.trim();
        if is_simple_ident(l) && l == r {
            return true;
        }
    }
    if let Some((lhs, rhs)) = clean.split_once(':') {
        let l = lhs.trim().trim_matches('"').trim_matches('\'');
        let r = rhs.trim();
        if is_simple_ident(l) && l == r {
            return true;
        }
    }
    false
}

fn is_pure_passthrough_wrapper(
    method: &MethodRecord,
    callees: &[usize],
    flow_members: &[FlowMember],
) -> bool {
    if method.loc > 8 || callees.len() != 1 {
        return false;
    }
    let callee_name = &flow_members[callees[0]].method_name;
    let mut body_start = 1usize;
    for (idx, raw) in method.source.lines().enumerate() {
        let t = raw.trim();
        if t.ends_with(':') || t.contains('{') || t.contains("=>") {
            body_start = idx + 1;
            break;
        }
    }
    let body_stmts: Vec<&str> = method
        .source
        .lines()
        .skip(body_start)
        .map(str::trim)
        .filter(|t| {
            !t.is_empty()
                && !t.starts_with('#')
                && !t.starts_with("//")
                && !t.starts_with("\"\"\"")
                && !t.starts_with("'''")
                && !t.starts_with('*')
                && !t.starts_with("/*")
                && *t != "}"
                && *t != "{"
                && *t != ")"
                && *t != ");"
        })
        .collect();
    if body_stmts.is_empty() {
        return false;
    }
    let joined = body_stmts.join(" ");
    if !contains_identifier(&joined, callee_name) {
        return false;
    }
    // Reject if body has control flow, assertions, raises, or local assignments.
    let has_non_passthrough = body_stmts.iter().any(|l| {
        l.starts_with("if ")
            || l.starts_with("if(")
            || l.starts_with("for ")
            || l.starts_with("while ")
            || l.starts_with("try")
            || l.starts_with("with ")
            || l.starts_with("assert ")
            || l.starts_with("raise ")
            || l.starts_with("throw ")
            || l.starts_with("match ")
            || l.starts_with("switch ")
            || l.starts_with("const ")
            || l.starts_with("let ")
            || l.starts_with("var ")
            || is_top_level_assignment_stmt(l)
    });
    if has_non_passthrough {
        return false;
    }
    let first = body_stmts[0];
    if !(first.starts_with("return ") || first.contains(&format!("{callee_name}("))) {
        return false;
    }
    if body_stmts.len() > 1 && !first.contains('(') {
        return false;
    }
    let open_parens = first.bytes().filter(|&b| b == b'(').count();
    let close_parens = first.bytes().filter(|&b| b == b')').count();
    body_stmts.len() <= 1 || open_parens > close_parens
}

fn is_top_level_assignment_stmt(trimmed: &str) -> bool {
    if trimmed.starts_with("return ") {
        return false;
    }
    let prefix = trimmed.split('(').next().unwrap_or(trimmed);
    if let Some((lhs, _)) = prefix.split_once('=')
        && !prefix.contains("==")
        && !prefix.contains("!=")
        && !prefix.contains("<=")
        && !prefix.contains(">=")
    {
        let l = lhs.trim();
        return !l.is_empty() && !l.contains(' ');
    }
    false
}

fn count_forwarded_params(
    caller: &MethodRecord,
    callee_name: &str,
    caller_params: &[String],
    callee_params: &[String],
) -> usize {
    if caller_params.is_empty() || callee_params.is_empty() {
        return 0;
    }
    let caller_set: HashSet<&str> = caller_params.iter().map(String::as_str).collect();
    let snippets = call_snippets_for(&caller.source, callee_name);
    if snippets.is_empty() {
        return 0;
    }
    let mut best = 0usize;
    for snippet in &snippets {
        let mut count = 0usize;
        for p in callee_params {
            if caller_set.contains(p.as_str()) && contains_identifier(snippet, p) {
                count += 1;
            }
        }
        best = best.max(count);
    }
    best
}

fn extract_leading_guard_or_norm_calls(method: &MethodRecord) -> Vec<String> {
    let mut found = Vec::<String>::new();
    let mut seen = HashSet::<String>::new();
    for line in method.source.lines().skip(1).take(12) {
        let t = line.trim();
        if t.is_empty()
            || t.starts_with('#')
            || t.starts_with("//")
            || t.starts_with("\"\"\"")
            || t.starts_with("'''")
        {
            continue;
        }
        let bytes = t.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &t[start..i];
                // Skip dotted method calls on arbitrary receivers (`os.path.isfile(...)`, `batch.is_empty()`)
                // while still allowing `self.guard(...)` / `this.guard(...)` and standalone helper calls.
                let dotted_non_self = start > 0
                    && bytes[start - 1] == b'.'
                    && !(t[..start].ends_with("self.") || t[..start].ends_with("this."));
                if !dotted_non_self
                    && bytes.get(i) == Some(&b'(')
                    && ident.len() >= 6
                    && !matches!(
                        ident,
                        "return"
                            | "sizeof"
                            | "typeof"
                            | "isinstance"
                            | "hasattr"
                            | "getattr"
                            | "setattr"
                            | "isfile"
                            | "isdir"
                            | "is_file"
                            | "is_dir"
                            | "is_empty"
                            | "is_none"
                            | "is_some"
                            | "is_ok"
                            | "is_err"
                            | "isArray"
                            | "isFinite"
                            | "isInteger"
                            | "ValueError"
                            | "TypeError"
                            | "RuntimeError"
                            | "Promise"
                            | "Array"
                            | "Object"
                            | "String"
                            | "Number"
                            | "Boolean"
                    )
                    && (ident.starts_with("should")
                        || ident.starts_with("is_")
                        || ident.starts_with("is")
                        || ident.starts_with("can_")
                        || ident.starts_with("can")
                        || ident.starts_with("has_")
                        || ident.starts_with("validate")
                        || ident.starts_with("_validate")
                        || ident.starts_with("normalize")
                        || ident.starts_with("_normalize")
                        || ident.starts_with("check_")
                        || ident.starts_with("_check_")
                        || ident.starts_with("assert_")
                        || ident.starts_with("_assert_")
                        || ident.starts_with("sanitize")
                        || ident.starts_with("_sanitize"))
                    && seen.insert(ident.to_string())
                {
                    found.push(ident.to_string());
                }
            } else {
                i += 1;
            }
        }
    }
    found
}

fn extract_param_names(method: &MethodRecord) -> Vec<String> {
    match method.language.as_str() {
        "python" => extract_python_param_names(method),
        "typescript" | "javascript" => extract_js_param_names(method),
        _ => Vec::new(),
    }
}

fn extract_python_param_names(method: &MethodRecord) -> Vec<String> {
    let dedented = dedent_source(&method.source);
    let Ok(rustpython_ast::Mod::Module(module)) = rustpython_parser::parse(
        &dedented,
        rustpython_parser::Mode::Module,
        &method.file_path,
    ) else {
        return Vec::new();
    };
    let args = match module.body.first() {
        Some(Stmt::FunctionDef(f)) => &f.args,
        Some(Stmt::AsyncFunctionDef(f)) => &f.args,
        _ => return Vec::new(),
    };
    collect_py_arg_names(args)
}

fn collect_py_arg_names(args: &Arguments) -> Vec<String> {
    let mut out = Vec::new();
    let mut first = true;
    for arg in args
        .posonlyargs
        .iter()
        .chain(args.args.iter())
        .chain(args.kwonlyargs.iter())
    {
        let name = arg.def.arg.as_str();
        let is_recv = first && matches!(name, "self" | "cls");
        first = false;
        if is_recv || name.starts_with('_') {
            continue;
        }
        out.push(name.to_string());
    }
    out
}

fn extract_optional_params(method: &MethodRecord) -> Vec<(usize, String, bool)> {
    match method.language.as_str() {
        "python" => extract_python_optional_params(method),
        "typescript" | "javascript" => extract_js_optional_params(method),
        _ => Vec::new(),
    }
}

fn extract_python_optional_params(method: &MethodRecord) -> Vec<(usize, String, bool)> {
    let dedented = dedent_source(&method.source);
    let Ok(rustpython_ast::Mod::Module(module)) = rustpython_parser::parse(
        &dedented,
        rustpython_parser::Mode::Module,
        &method.file_path,
    ) else {
        return Vec::new();
    };
    let args = match module.body.first() {
        Some(Stmt::FunctionDef(f)) => &f.args,
        Some(Stmt::AsyncFunctionDef(f)) => &f.args,
        _ => return Vec::new(),
    };
    if args.vararg.is_some() || args.kwarg.is_some() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut pos_idx = 0usize;
    let mut first = true;
    let handle_pos = |a: &ArgWithDefault,
                      pos_idx: &mut usize,
                      first: &mut bool,
                      out: &mut Vec<(usize, String, bool)>| {
        let name = a.def.arg.as_str();
        let is_recv = *first && matches!(name, "self" | "cls");
        *first = false;
        if is_recv {
            return;
        }
        if a.default
            .as_deref()
            .is_some_and(is_nullable_or_false_py_default)
            && !name.starts_with('_')
        {
            out.push((*pos_idx, name.to_string(), false));
        }
        *pos_idx += 1;
    };
    for a in &args.posonlyargs {
        handle_pos(a, &mut pos_idx, &mut first, &mut out);
    }
    for a in &args.args {
        handle_pos(a, &mut pos_idx, &mut first, &mut out);
    }
    for a in &args.kwonlyargs {
        let name = a.def.arg.as_str();
        if a.default
            .as_deref()
            .is_some_and(is_nullable_or_false_py_default)
            && !name.starts_with('_')
        {
            out.push((pos_idx, name.to_string(), true));
        }
    }
    out
}

fn is_nullable_or_false_py_default(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Constant(c) if matches!(c.value, Constant::None | Constant::Bool(false))
    )
}

fn extract_js_param_names(method: &MethodRecord) -> Vec<String> {
    let source_type = SourceType::from_path(Path::new(&method.file_path))
        .unwrap_or_else(|_| SourceType::default().with_typescript(true));
    for candidate in [
        method.source.clone(),
        format!("({})", method.source),
        format!("class _SniffP {{\n{}\n}}", method.source),
    ] {
        let allocator = oxc_allocator::Allocator::default();
        let parsed = oxc_parser::Parser::new(&allocator, &candidate, source_type).parse();
        if !parsed.errors.is_empty() {
            continue;
        }
        struct ParamCollector(Option<Vec<String>>);
        impl<'a> Visit<'a> for ParamCollector {
            fn visit_formal_parameters(&mut self, it: &oxc_ast::ast::FormalParameters<'a>) {
                if self.0.is_some() {
                    return;
                }
                let mut names = Vec::new();
                for item in &it.items {
                    collect_oxc_names(&item.pattern, &mut names);
                }
                self.0 = Some(names);
            }
        }
        let mut vis = ParamCollector(None);
        vis.visit_program(&parsed.program);
        if let Some(names) = vis.0 {
            return names;
        }
    }
    Vec::new()
}

fn extract_js_optional_params(method: &MethodRecord) -> Vec<(usize, String, bool)> {
    let source_type = SourceType::from_path(Path::new(&method.file_path))
        .unwrap_or_else(|_| SourceType::default().with_typescript(true));
    for candidate in [
        method.source.clone(),
        format!("({})", method.source),
        format!("class _SniffP {{\n{}\n}}", method.source),
    ] {
        let allocator = oxc_allocator::Allocator::default();
        let parsed = oxc_parser::Parser::new(&allocator, &candidate, source_type).parse();
        if !parsed.errors.is_empty() {
            continue;
        }
        struct OptCollector(Option<Vec<(usize, String, bool)>>);
        impl<'a> Visit<'a> for OptCollector {
            fn visit_formal_parameters(&mut self, it: &oxc_ast::ast::FormalParameters<'a>) {
                if self.0.is_some() {
                    return;
                }
                if it.rest.is_some() {
                    self.0 = Some(Vec::new());
                    return;
                }
                let mut out = Vec::new();
                for (idx, item) in it.items.iter().enumerate() {
                    let is_nullable_or_false_default = match &item.pattern.kind {
                        BindingPatternKind::AssignmentPattern(assign) => {
                            matches!(
                                &assign.right,
                                Expression::NullLiteral(_)
                                    | Expression::BooleanLiteral(_)
                                    | Expression::Identifier(_)
                            ) && match &assign.right {
                                Expression::NullLiteral(_) => true,
                                Expression::BooleanLiteral(b) => !b.value,
                                Expression::Identifier(id) => id.name == "undefined",
                                _ => false,
                            }
                        }
                        _ => false,
                    };
                    if !(item.pattern.optional || is_nullable_or_false_default) {
                        continue;
                    }
                    let name = match &item.pattern.kind {
                        BindingPatternKind::BindingIdentifier(id) => Some(id.name.as_str()),
                        BindingPatternKind::AssignmentPattern(assign) => match &assign.left.kind {
                            BindingPatternKind::BindingIdentifier(id) => Some(id.name.as_str()),
                            _ => None,
                        },
                        _ => None,
                    };
                    if let Some(name) = name
                        && !name.starts_with('_')
                        && name != "this"
                    {
                        out.push((idx, name.to_string(), false));
                    }
                }
                self.0 = Some(out);
            }
        }
        let mut vis = OptCollector(None);
        vis.visit_program(&parsed.program);
        if let Some(out) = vis.0 {
            return out;
        }
    }
    Vec::new()
}

fn collect_oxc_names(pat: &oxc_ast::ast::BindingPattern<'_>, out: &mut Vec<String>) {
    match &pat.kind {
        BindingPatternKind::BindingIdentifier(id) => {
            let n = id.name.as_str();
            if n != "this" && !n.starts_with('_') {
                out.push(n.to_string());
            }
        }
        BindingPatternKind::ObjectPattern(o) => {
            for prop in &o.properties {
                collect_oxc_names(&prop.value, out);
            }
        }
        BindingPatternKind::ArrayPattern(a) => {
            for elem in a.elements.iter().flatten() {
                collect_oxc_names(elem, out);
            }
        }
        BindingPatternKind::AssignmentPattern(a) => collect_oxc_names(&a.left, out),
    }
}

fn call_snippets_for(source: &str, callee_name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let needle = format!("{callee_name}(");
    let bytes = source.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = source[pos..].find(&needle) {
        let start = pos + rel;
        let prev_ok = start == 0 || {
            let b = bytes[start - 1];
            !(b.is_ascii_alphanumeric() || b == b'_')
        };
        if !prev_ok {
            pos = start + needle.len();
            continue;
        }
        let open_paren = start + callee_name.len();
        let mut depth = 0i32;
        let mut end = None;
        let mut quote: Option<u8> = None;
        let mut escaped = false;
        for (i, &b) in bytes.iter().enumerate().skip(open_paren) {
            if let Some(q) = quote {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == q {
                    quote = None;
                }
                continue;
            }
            match b {
                b'"' | b'\'' | b'`' => quote = Some(b),
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        if let Some(close_idx) = end {
            out.push(source[open_paren + 1..close_idx].to_string());
            pos = close_idx + 1;
        } else {
            pos = open_paren + 1;
        }
    }
    // Suppress unused import warning on CallExpression if not used directly.
    let _: Option<fn(&CallExpression<'_>)> = None;
    out
}

fn count_positional_args(args_snippet: &str) -> usize {
    let trimmed = args_snippet.trim();
    if trimmed.is_empty() {
        return 0;
    }
    let mut count = 0usize;
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut start = 0usize;
    let bytes = trimmed.as_bytes();
    let mut parts = Vec::<&str>::new();
    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            continue;
        }
        match b {
            b'"' | b'\'' | b'`' => quote = Some(b),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = (depth - 1).max(0),
            b',' if depth == 0 => {
                parts.push(trimmed[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    let last = trimmed[start..].trim();
    if !last.is_empty() {
        parts.push(last);
    }
    for part in parts {
        if part.is_empty() {
            continue;
        }
        // Stop counting positional args once we see a Python keyword argument `name=value`.
        if let Some((lhs, _)) = part.split_once('=')
            && !part.contains("==")
            && !part.contains("!=")
            && is_simple_ident(lhs.trim())
        {
            break;
        }
        count += 1;
    }
    count
}

fn method_body_after_signature(source: &str) -> Option<&str> {
    let mut paren_depth: usize = 0;
    let mut seen_paren = false;
    let bytes = source.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => {
                paren_depth += 1;
                seen_paren = true;
            }
            b')' => {
                paren_depth = paren_depth.saturating_sub(1);
            }
            b':' | b'{' if seen_paren && paren_depth == 0 => {
                return source.get(idx + 1..);
            }
            _ => {}
        }
    }
    None
}

fn is_simple_ident(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().enumerate().all(|(i, b)| {
            if i == 0 {
                b.is_ascii_alphabetic() || b == b'_'
            } else {
                b.is_ascii_alphanumeric() || b == b'_'
            }
        })
}

fn line_offset_in(source: &str, byte_offset: usize) -> usize {
    let clamped = byte_offset.min(source.len());
    source[..clamped].bytes().filter(|&b| b == b'\n').count()
}

fn dedent_source(source: &str) -> String {
    let min_indent = source
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| line.len() - line.trim_start_matches([' ', '\t']).len())
        .min()
        .unwrap_or(0);
    if min_indent == 0 {
        return source.to_string();
    }
    source
        .lines()
        .map(|line| {
            if line.len() >= min_indent && line[..min_indent].chars().all(|c| c == ' ' || c == '\t')
            {
                &line[min_indent..]
            } else {
                line.trim_start_matches([' ', '\t'])
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn short_tail(path: &str) -> String {
    let norm = path.replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() <= 3 {
        norm
    } else {
        parts[parts.len() - 3..].join("/")
    }
}

/// Compact per-repo offline fact census record for large-scale `$0` calibration sweeps.
#[cfg(test)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct OfflineFlowCensusRepo {
    pub(crate) repo: String,
    pub(crate) files: usize,
    pub(crate) methods: usize,
    pub(crate) scip_ok: bool,
    pub(crate) scip_error: Option<String>,
    pub(crate) carved_flows: usize,
    pub(crate) flows_with_facts: usize,
    pub(crate) max_plumbing_ratio_pct: usize,
    pub(crate) fact_counts_by_kind: std::collections::BTreeMap<String, usize>,
    pub(crate) sample_facts: Vec<String>,
}
