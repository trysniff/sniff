use super::*;
use rustpython_ast::{Arguments, Constant, Expr, Operator, Stmt, Visitor, text_size::TextRange};

pub(super) fn extract(record: &mut FileRecord) -> Result<(), String> {
    let parsed = rustpython_parser::parse(
        &record.source,
        rustpython_parser::Mode::Module,
        &record.file_path,
    )
    .map_err(|error| format!("failed to parse {}: {error}", record.file_path))?;
    let rustpython_ast::Mod::Module(module) = parsed else {
        return Err(format!(
            "source is not a Python module: {}",
            record.file_path
        ));
    };
    let mut visitor = ReviewMethods {
        source: &record.source,
        file_path: &record.file_path,
        line_index: LineIndex::new(&record.source),
        exports: explicit_exports(&module.body),
        scopes: Vec::new(),
        methods: Vec::new(),
    };
    for statement in module.body {
        visitor.visit_stmt(statement);
    }
    record.methods = visitor.methods;
    Ok(())
}

enum Scope {
    Callable,
    Class { public: bool },
}

struct ReviewMethods<'a> {
    source: &'a str,
    file_path: &'a str,
    line_index: LineIndex,
    exports: Option<HashSet<String>>,
    scopes: Vec<Scope>,
    methods: Vec<MethodRecord>,
}

fn is_python_package_init(file_path: &str) -> bool {
    std::path::Path::new(file_path)
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("__init__.py"))
}

impl ReviewMethods<'_> {
    fn public(&self, name: &str) -> bool {
        if self
            .scopes
            .iter()
            .any(|scope| matches!(scope, Scope::Callable))
        {
            return false;
        }
        match self.scopes.last() {
            Some(Scope::Class { public }) => *public && !name.starts_with('_'),
            _ => {
                // In Python, `__all__` restricts `from pkg import *`, not `import pkg; pkg.fn()`.
                // Non-underscore top-level symbols in a package's `__init__.py` remain part of
                // the package's public surface even when `__all__` only lists a subset.
                if is_python_package_init(self.file_path) && !name.starts_with('_') {
                    return true;
                }
                self.exports
                    .as_ref()
                    .map_or_else(|| !name.starts_with('_'), |names| names.contains(name))
            }
        }
    }

    fn record(&mut self, name: &str, range: TextRange, args: &Arguments) {
        let start = self
            .line_index
            .line_starts
            .partition_point(|offset| *offset <= u32::from(range.start()) as usize);
        let end = self
            .line_index
            .line_starts
            .partition_point(|offset| *offset <= u32::from(range.end()).saturating_sub(1) as usize);
        let start_byte = self.line_index.line_starts[start - 1];
        let end_byte = self
            .line_index
            .line_starts
            .get(end)
            .copied()
            .unwrap_or(self.source.len());
        self.methods.push(MethodRecord {
            name: name.into(),
            file_path: self.file_path.into(),
            source: self.source[start_byte..end_byte].into(),
            loc: end - start + 1,
            param_count: args.posonlyargs.len()
                + args.args.len()
                + args.kwonlyargs.len()
                + usize::from(args.vararg.is_some())
                + usize::from(args.kwarg.is_some()),
            start_line: start,
            end_line: end,
            is_exported: self.public(name),
            language: "python".into(),
            nesting_depth: 0,
            references: Vec::new(),
            real_ref_count: 0,
        });
    }
}

impl Visitor for ReviewMethods<'_> {
    fn visit_match_case(&mut self, node: rustpython_ast::MatchCase) {
        // RustPython's generic case visitor is empty; its statement bodies
        // must be traversed explicitly to keep the named-callable census complete.
        for statement in node.body {
            self.visit_stmt(statement);
        }
    }

    fn visit_stmt_function_def(&mut self, node: rustpython_ast::StmtFunctionDef) {
        self.record(node.name.as_str(), node.range, &node.args);
        self.scopes.push(Scope::Callable);
        self.generic_visit_stmt_function_def(node);
        self.scopes.pop();
    }

    fn visit_stmt_async_function_def(&mut self, node: rustpython_ast::StmtAsyncFunctionDef) {
        self.record(node.name.as_str(), node.range, &node.args);
        self.scopes.push(Scope::Callable);
        self.generic_visit_stmt_async_function_def(node);
        self.scopes.pop();
    }

    fn visit_stmt_class_def(&mut self, node: rustpython_ast::StmtClassDef) {
        let public = self.public(node.name.as_str());
        self.scopes.push(Scope::Class { public });
        self.generic_visit_stmt_class_def(node);
        self.scopes.pop();
    }
}

fn static_names(expr: &Expr) -> Option<HashSet<String>> {
    let elements = match expr {
        Expr::List(list) => &list.elts,
        Expr::Tuple(tuple) => &tuple.elts,
        Expr::BinOp(binary) if binary.op == Operator::Add => {
            let mut names = static_names(&binary.left)?;
            names.extend(static_names(&binary.right)?);
            return Some(names);
        }
        _ => return None,
    };
    elements
        .iter()
        .map(|element| match element {
            Expr::Constant(value) => match &value.value {
                Constant::Str(name) => Some(name.clone()),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

fn is_all(expr: &Expr) -> bool {
    matches!(expr, Expr::Name(name) if name.id.as_str() == "__all__")
}

fn explicit_exports(body: &[Stmt]) -> Option<HashSet<String>> {
    let mut names = None;
    for statement in body {
        match statement {
            Stmt::Assign(assign) if assign.targets.iter().any(is_all) => {
                names = static_names(&assign.value);
            }
            Stmt::AnnAssign(assign) if is_all(&assign.target) => {
                names = assign.value.as_deref().and_then(static_names);
            }
            Stmt::AugAssign(assign) if is_all(&assign.target) => {
                names = if assign.op == Operator::Add {
                    names
                        .zip(static_names(&assign.value))
                        .map(|(mut old, extra)| {
                            old.extend(extra);
                            old
                        })
                } else {
                    None
                };
            }
            _ => {}
        }
    }
    names
}

#[cfg(test)]
#[path = "tests/parser_python_review.rs"]
mod tests;
