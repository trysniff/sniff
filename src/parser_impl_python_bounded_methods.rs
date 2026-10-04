use super::*;
use rustpython_ast::{Arguments, Stmt, Visitor, text_size::TextRange};

pub(super) fn extract(
    record: &mut FileRecord,
    body: Vec<Stmt>,
    maximum: usize,
) -> Result<(), String> {
    let mut visitor = BoundedPythonMethods {
        source: &record.source,
        file_path: &record.file_path,
        line_index: LineIndex::new(&record.source),
        budget: MethodBudget::new(Some(maximum)),
        methods: Vec::new(),
        callable_depth: 0,
    };
    for statement in body {
        if visitor.budget.is_exceeded() {
            break;
        }
        visitor.visit_stmt(statement);
    }
    visitor.budget.finish()?;
    record.methods = visitor.methods;
    Ok(())
}

struct BoundedPythonMethods<'a> {
    source: &'a str,
    file_path: &'a str,
    line_index: LineIndex,
    budget: MethodBudget,
    methods: Vec<MethodRecord>,
    callable_depth: usize,
}

impl BoundedPythonMethods<'_> {
    fn record(&mut self, name: &str, range: TextRange, args: &Arguments) -> bool {
        if !self.budget.allow_next() {
            return false;
        }
        let start = self
            .line_index
            .line_starts
            .partition_point(|offset| *offset <= u32::from(range.start()) as usize)
            .max(1);
        let end_offset = u32::from(range.end()).saturating_sub(1) as usize;
        let end = self
            .line_index
            .line_starts
            .partition_point(|offset| *offset <= end_offset)
            .max(start);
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
            is_exported: self.callable_depth == 0 && !name.starts_with('_'),
            language: "python".into(),
            nesting_depth: 0,
            references: Vec::new(),
            real_ref_count: 0,
        });
        true
    }
}

impl Visitor for BoundedPythonMethods<'_> {
    fn visit_stmt_function_def(&mut self, node: rustpython_ast::StmtFunctionDef) {
        if !self.record(node.name.as_str(), node.range, &node.args) {
            return;
        }
        self.callable_depth += 1;
        self.generic_visit_stmt_function_def(node);
        self.callable_depth -= 1;
    }

    fn visit_stmt_async_function_def(&mut self, node: rustpython_ast::StmtAsyncFunctionDef) {
        if !self.record(node.name.as_str(), node.range, &node.args) {
            return;
        }
        self.callable_depth += 1;
        self.generic_visit_stmt_async_function_def(node);
        self.callable_depth -= 1;
    }
}
