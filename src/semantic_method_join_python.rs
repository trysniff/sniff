use crate::types::{FileRecord, MethodRecord};
use rustpython_ast::{Expr, Stmt, Visitor, text_size::TextRange};
use std::collections::HashSet;

pub(super) fn overload_sibling_lines(file: &FileRecord, method: &MethodRecord) -> Vec<u32> {
    if !file.language.eq_ignore_ascii_case("python") {
        return Vec::new();
    }
    let Ok(parsed) = rustpython_parser::parse(
        &file.source,
        rustpython_parser::Mode::Module,
        &file.file_path,
    ) else {
        return Vec::new();
    };
    let rustpython_ast::Mod::Module(module) = parsed else {
        return Vec::new();
    };
    let starts = line_starts(&file.source);
    let mut found = Vec::new();
    collect_overload_siblings_in_block(
        &module.body,
        &starts,
        &method.name,
        method.start_line,
        &mut found,
    );
    found
}

fn collect_overload_siblings_in_block(
    statements: &[Stmt],
    starts: &[usize],
    target_name: &str,
    target_line: usize,
    out: &mut Vec<u32>,
) -> bool {
    let mut overload_lines_by_name = std::collections::HashMap::<String, Vec<u32>>::new();
    for statement in statements {
        match statement {
            Stmt::FunctionDef(node) => {
                let def_line = starts
                    .partition_point(|offset| *offset <= u32::from(node.range.start()) as usize);
                if node.decorator_list.iter().any(is_overload_decorator) {
                    if let Ok(zero_based) = u32::try_from(def_line.saturating_sub(1)) {
                        overload_lines_by_name
                            .entry(node.name.to_string())
                            .or_default()
                            .push(zero_based);
                    }
                } else if node.name.as_str() == target_name && def_line == target_line {
                    if let Some(lines) = overload_lines_by_name.get(target_name) {
                        out.extend(lines.iter().copied());
                    }
                    return true;
                }
                if collect_overload_siblings_in_block(
                    &node.body,
                    starts,
                    target_name,
                    target_line,
                    out,
                ) {
                    return true;
                }
            }
            Stmt::AsyncFunctionDef(node) => {
                let def_line = starts
                    .partition_point(|offset| *offset <= u32::from(node.range.start()) as usize);
                if node.decorator_list.iter().any(is_overload_decorator) {
                    if let Ok(zero_based) = u32::try_from(def_line.saturating_sub(1)) {
                        overload_lines_by_name
                            .entry(node.name.to_string())
                            .or_default()
                            .push(zero_based);
                    }
                } else if node.name.as_str() == target_name && def_line == target_line {
                    if let Some(lines) = overload_lines_by_name.get(target_name) {
                        out.extend(lines.iter().copied());
                    }
                    return true;
                }
                if collect_overload_siblings_in_block(
                    &node.body,
                    starts,
                    target_name,
                    target_line,
                    out,
                ) {
                    return true;
                }
            }
            Stmt::ClassDef(node) => {
                let matched = collect_overload_siblings_in_block(
                    &node.body,
                    starts,
                    target_name,
                    target_line,
                    out,
                );
                if matched {
                    return true;
                }
            }
            Stmt::If(node) => {
                let matched = collect_overload_siblings_in_block(
                    &node.body,
                    starts,
                    target_name,
                    target_line,
                    out,
                ) || collect_overload_siblings_in_block(
                    &node.orelse,
                    starts,
                    target_name,
                    target_line,
                    out,
                );
                if matched {
                    return true;
                }
            }
            Stmt::Try(node) => {
                let matched = collect_overload_siblings_in_block(
                    &node.body,
                    starts,
                    target_name,
                    target_line,
                    out,
                ) || collect_overload_siblings_in_block(
                    &node.orelse,
                    starts,
                    target_name,
                    target_line,
                    out,
                ) || collect_overload_siblings_in_block(
                    &node.finalbody,
                    starts,
                    target_name,
                    target_line,
                    out,
                ) || node.handlers.iter().any(|handler| {
                    let rustpython_ast::ExceptHandler::ExceptHandler(h) = handler;
                    collect_overload_siblings_in_block(
                        &h.body,
                        starts,
                        target_name,
                        target_line,
                        out,
                    )
                });
                if matched {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

pub(super) fn excluded_reason(file: &FileRecord, method: &MethodRecord) -> Option<String> {
    if !file.language.eq_ignore_ascii_case("python") {
        return None;
    }
    let parsed = rustpython_parser::parse(
        &file.source,
        rustpython_parser::Mode::Module,
        &file.file_path,
    )
    .ok()?;
    let rustpython_ast::Mod::Module(module) = parsed else {
        return None;
    };
    let mut visitor = PythonExclusionVisitor {
        line_starts: line_starts(&file.source),
        target_name: &method.name,
        target_line: method.start_line,
        excluded_context: None,
        conditional_duplicate_names: HashSet::new(),
        enclosing_params: HashSet::new(),
        found: None,
    };
    visitor.visit_block(module.body);
    visitor.found
}

fn line_starts(source: &str) -> Vec<usize> {
    let mut starts = vec![0];
    for (index, byte) in source.bytes().enumerate() {
        if byte == b'\n' {
            starts.push(index + 1);
        }
    }
    starts
}

struct PythonExclusionVisitor<'a> {
    line_starts: Vec<usize>,
    target_name: &'a str,
    target_line: usize,
    excluded_context: Option<String>,
    conditional_duplicate_names: HashSet<String>,
    enclosing_params: HashSet<String>,
    found: Option<String>,
}

impl PythonExclusionVisitor<'_> {
    fn visit_block(&mut self, statements: Vec<Stmt>) {
        let previous_context = self.excluded_context.clone();
        for statement in statements {
            let early_exit_reason = match &statement {
                Stmt::If(if_node)
                    if self.excluded_context.is_none()
                        && block_unconditionally_exits(&if_node.body)
                        && if_node.orelse.is_empty() =>
                {
                    conditional_if_reason(&if_node.test)
                }
                _ => None,
            };
            self.visit_stmt(statement);
            if self.found.is_some() {
                break;
            }
            if let Some(reason) = early_exit_reason {
                self.excluded_context = Some(reason);
            }
        }
        self.excluded_context = previous_context;
    }

    fn start_line(&self, range: TextRange) -> usize {
        self.line_starts
            .partition_point(|offset| *offset <= u32::from(range.start()) as usize)
    }

    fn check_function(&mut self, name: &str, range: TextRange, decorators: &[Expr]) {
        if self.found.is_some() {
            return;
        }
        if name != self.target_name || self.start_line(range) != self.target_line {
            return;
        }
        if decorators.iter().any(is_overload_decorator) {
            self.found = Some(
                "Python @overload signature stub has no separate scip-python runtime definition"
                    .to_string(),
            );
            return;
        }
        if decorators.iter().any(is_property_accessor_decorator) {
            self.found = Some(
                "Python @property setter/deleter/getter accessor has no separate scip-python definition"
                    .to_string(),
            );
            return;
        }
        if let Some(reason) = self.excluded_context.as_ref() {
            self.found = Some(reason.clone());
            return;
        }
        if self.conditional_duplicate_names.contains(name) {
            self.found = Some(
                "Python conditional if/else redefinition has no unique scip-python definition per branch"
                    .to_string(),
            );
            return;
        }
        if self.enclosing_params.contains(name) {
            self.found = Some(
                "Python nested function rebinding an enclosing parameter name has no separate scip-python definition"
                    .to_string(),
            );
        }
    }
}

fn collect_arg_names(args: &rustpython_ast::Arguments, out: &mut HashSet<String>) {
    for arg in &args.posonlyargs {
        out.insert(arg.def.arg.to_string());
    }
    for arg in &args.args {
        out.insert(arg.def.arg.to_string());
    }
    if let Some(vararg) = &args.vararg {
        out.insert(vararg.arg.to_string());
    }
    for arg in &args.kwonlyargs {
        out.insert(arg.def.arg.to_string());
    }
    if let Some(kwarg) = &args.kwarg {
        out.insert(kwarg.arg.to_string());
    }
}

impl Visitor for PythonExclusionVisitor<'_> {
    fn visit_match_case(&mut self, node: rustpython_ast::MatchCase) {
        self.visit_block(node.body);
    }

    fn visit_stmt_function_def(&mut self, node: rustpython_ast::StmtFunctionDef) {
        self.check_function(node.name.as_str(), node.range, &node.decorator_list);
        if self.found.is_none() {
            let previous_params = self.enclosing_params.clone();
            collect_arg_names(&node.args, &mut self.enclosing_params);
            self.visit_block(node.body);
            self.enclosing_params = previous_params;
        }
    }

    fn visit_stmt_async_function_def(&mut self, node: rustpython_ast::StmtAsyncFunctionDef) {
        self.check_function(node.name.as_str(), node.range, &node.decorator_list);
        if self.found.is_none() {
            let previous_params = self.enclosing_params.clone();
            collect_arg_names(&node.args, &mut self.enclosing_params);
            self.visit_block(node.body);
            self.enclosing_params = previous_params;
        }
    }

    fn visit_stmt_if(&mut self, node: rustpython_ast::StmtIf) {
        let previous_context = self.excluded_context.clone();
        if self.excluded_context.is_none() {
            self.excluded_context = conditional_if_reason(&node.test);
        }
        let previous_duplicates = self.conditional_duplicate_names.clone();
        let duplicate_names = duplicate_branch_function_names(&node);
        self.conditional_duplicate_names.extend(duplicate_names);

        self.visit_block(node.body);
        if self.found.is_none() {
            self.visit_block(node.orelse);
        }

        self.excluded_context = previous_context;
        self.conditional_duplicate_names = previous_duplicates;
    }

    fn visit_stmt_try(&mut self, node: rustpython_ast::StmtTry) {
        let previous_context = self.excluded_context.clone();
        if self.excluded_context.is_none() {
            self.excluded_context = Some(
                "Python try/except conditional definition may be excluded by scip-python"
                    .to_string(),
            );
        }
        self.generic_visit_stmt_try(node);
        self.excluded_context = previous_context;
    }

    fn visit_stmt_try_star(&mut self, node: rustpython_ast::StmtTryStar) {
        let previous_context = self.excluded_context.clone();
        if self.excluded_context.is_none() {
            self.excluded_context = Some(
                "Python try/except conditional definition may be excluded by scip-python"
                    .to_string(),
            );
        }
        self.generic_visit_stmt_try_star(node);
        self.excluded_context = previous_context;
    }
}

fn is_overload_decorator(expr: &Expr) -> bool {
    match expr {
        Expr::Name(name) => name.id.as_str() == "overload",
        Expr::Attribute(attr) => attr.attr.as_str() == "overload",
        _ => false,
    }
}

fn is_property_accessor_decorator(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Attribute(attr) if matches!(attr.attr.as_str(), "setter" | "deleter" | "getter")
    )
}

fn conditional_if_reason(test: &Expr) -> Option<String> {
    if expr_references_type_checking(test) {
        return Some(
            "Python TYPE_CHECKING guard is excluded at runtime by scip-python".to_string(),
        );
    }
    if expr_references_env_guard(test) {
        return Some(
            "Python platform/version conditional branch may be excluded by scip-python".to_string(),
        );
    }
    None
}

fn expr_references_type_checking(expr: &Expr) -> bool {
    match expr {
        Expr::Name(name) => name.id.as_str() == "TYPE_CHECKING",
        Expr::Attribute(attr) => attr.attr.as_str() == "TYPE_CHECKING",
        Expr::UnaryOp(op) => expr_references_type_checking(&op.operand),
        Expr::BoolOp(op) => op.values.iter().any(expr_references_type_checking),
        _ => false,
    }
}

fn expr_references_env_guard(expr: &Expr) -> bool {
    match expr {
        Expr::Name(name) => name.id.as_str() == "__debug__",
        Expr::Attribute(attr) => {
            matches!(
                attr.attr.as_str(),
                "version_info" | "platform" | "implementation" | "name"
            ) || expr_references_env_guard(&attr.value)
        }
        Expr::Compare(cmp) => {
            expr_references_env_guard(&cmp.left)
                || cmp.comparators.iter().any(expr_references_env_guard)
        }
        Expr::Call(call) => {
            expr_references_env_guard(&call.func) || call.args.iter().any(expr_references_env_guard)
        }
        Expr::UnaryOp(op) => expr_references_env_guard(&op.operand),
        Expr::BoolOp(op) => op.values.iter().any(expr_references_env_guard),
        Expr::Subscript(sub) => expr_references_env_guard(&sub.value),
        _ => false,
    }
}

fn duplicate_branch_function_names(node: &rustpython_ast::StmtIf) -> HashSet<String> {
    let mut branches = Vec::new();
    collect_if_chain_branches(node, &mut branches);
    let mut seen = HashSet::new();
    let mut duplicates = HashSet::new();
    for branch_names in branches {
        for name in branch_names {
            if !seen.insert(name.clone()) {
                duplicates.insert(name);
            }
        }
    }
    duplicates
}

fn collect_if_chain_branches(node: &rustpython_ast::StmtIf, branches: &mut Vec<HashSet<String>>) {
    branches.push(direct_function_names(&node.body));
    if node.orelse.len() == 1
        && let Stmt::If(elif_node) = &node.orelse[0]
    {
        collect_if_chain_branches(elif_node, branches);
    } else if !node.orelse.is_empty() {
        branches.push(direct_function_names(&node.orelse));
    }
}

fn block_unconditionally_exits(statements: &[Stmt]) -> bool {
    matches!(statements.last(), Some(Stmt::Raise(_) | Stmt::Return(_)))
}

fn direct_function_names(statements: &[Stmt]) -> HashSet<String> {
    let mut names = HashSet::new();
    for statement in statements {
        match statement {
            Stmt::FunctionDef(function) => {
                names.insert(function.name.to_string());
            }
            Stmt::AsyncFunctionDef(function) => {
                names.insert(function.name.to_string());
            }
            _ => {}
        }
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marks_nested_function_after_early_exit_platform_guard_as_excluded() {
        let src = r#"import sys

def _launch_with_pipe():
    if sys.platform == "win32":
        raise NotImplementedError("posix only")
    def place_pipe() -> None:
        pass
    return place_pipe
"#;
        let file = FileRecord {
            file_path: "agent_reach/runtime/browser_watcher.py".to_string(),
            language: "python".to_string(),
            source: src.to_string(),
            methods: vec![],
        };
        let nested = MethodRecord {
            file_path: file.file_path.clone(),
            name: "place_pipe".to_string(),
            source: "def place_pipe() -> None:\n    pass".to_string(),
            loc: 2,
            start_line: 6,
            end_line: 7,
            is_exported: false,
            language: "python".to_string(),
            nesting_depth: 1,
            param_count: 0,
            references: vec![],
            real_ref_count: 0,
        };
        let reason = excluded_reason(&file, &nested);
        assert!(
            reason.is_some(),
            "nested def after `if sys.platform == \"win32\": raise` should be marked compiler-excluded"
        );
    }

    #[test]
    fn marks_property_setter_and_deleter_as_compiler_excluded() {
        let src = r#"class App:
    @property
    def debug(self) -> bool:
        return self._debug

    @debug.setter
    def debug(self, value: bool) -> None:
        self._debug = value

    @debug.deleter
    def debug(self) -> None:
        del self._debug
"#;
        let file = FileRecord {
            file_path: "src/flask/sansio/app.py".to_string(),
            language: "python".to_string(),
            source: src.to_string(),
            methods: vec![],
        };
        let setter = MethodRecord {
            file_path: file.file_path.clone(),
            name: "debug".to_string(),
            source: "def debug(self, value: bool) -> None:\n    self._debug = value".to_string(),
            loc: 2,
            start_line: 7,
            end_line: 8,
            is_exported: false,
            language: "python".to_string(),
            nesting_depth: 1,
            param_count: 2,
            references: vec![],
            real_ref_count: 0,
        };
        let deleter = MethodRecord {
            start_line: 11,
            end_line: 12,
            ..setter.clone()
        };
        let getter = MethodRecord {
            start_line: 3,
            end_line: 4,
            ..setter.clone()
        };
        assert!(excluded_reason(&file, &setter).is_some());
        assert!(excluded_reason(&file, &deleter).is_some());
        assert!(excluded_reason(&file, &getter).is_none());
    }

    #[test]
    fn marks_nested_function_rebinding_enclosing_parameter_as_compiler_excluded() {
        let src = r#"def build_chain(write_value_fn=None):
    if write_value_fn is None:
        def write_value_fn(step: int):
            return step
    return write_value_fn(1)
"#;
        let file = FileRecord {
            file_path: "spec/_delta_fixtures.py".to_string(),
            language: "python".to_string(),
            source: src.to_string(),
            methods: vec![],
        };
        let nested = MethodRecord {
            file_path: file.file_path.clone(),
            name: "write_value_fn".to_string(),
            source: "def write_value_fn(step: int):\n    return step".to_string(),
            loc: 2,
            start_line: 3,
            end_line: 4,
            is_exported: false,
            language: "python".to_string(),
            nesting_depth: 1,
            param_count: 1,
            references: vec![],
            real_ref_count: 0,
        };
        assert!(excluded_reason(&file, &nested).is_some());
    }
}
