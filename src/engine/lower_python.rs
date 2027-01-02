//! Pure-Rust Python AST (`rustpython-parser`) -> Mini-RVSDG lowerer.

use super::{
    BinOp, ConstVal, EffectKind, FileIr, ImportBinding, NodeId, PathCond, RegexLiteralFact,
    RvsdgFunction, RvsdgOp, SafetyCheck, SinkKind, TypeSchemaFact, UnOp, ValueSetFact, line_starts,
    offset_to_line,
};
use rustpython_ast::Visitor;
use rustpython_ast::{BoolOp, CmpOp, Constant, Expr, Mod, Operator, Ranged, Stmt, UnaryOp};
use std::collections::{HashMap, HashSet};

pub(crate) fn lower_python_file(file_path: &str, source: &str) -> Option<FileIr> {
    let parsed =
        rustpython_parser::parse(source, rustpython_parser::Mode::Module, file_path).ok()?;
    let Mod::Module(module) = parsed else {
        return None;
    };
    let starts = line_starts(source);
    let mut imports = Vec::new();
    let mut exports = Vec::new();
    let mut functions = Vec::new();
    let mut const_map_keys = HashMap::new();
    let mut literal_aliases: HashMap<String, Vec<String>> = HashMap::new();
    let mut module_consts: HashMap<String, ConstVal> = HashMap::new();
    let mut class_nonnull_fields: HashMap<String, Vec<String>> = HashMap::new();

    // Pre-collect module-level scalar constants (`MAX_LEN = 78`), constant dict keys
    // (`DURATION_VALUES = {...}`), and `Literal[...]` type aliases (`DurationUnit = Literal[...]`)
    // so functions and class methods resolve them accurately regardless of declaration order.
    for stmt in &module.body {
        match stmt {
            Stmt::Assign(assign) if assign.targets.len() == 1 => {
                if let Expr::Name(n) = &assign.targets[0] {
                    let cv = eval_simple_py_const(&assign.value);
                    if matches!(cv, ConstVal::Int(_) | ConstVal::Bool(_) | ConstVal::Str(_)) {
                        module_consts.insert(n.id.to_string(), cv);
                    }
                    if let Some(keys) = extract_const_dict_keys(&assign.value) {
                        const_map_keys.insert(n.id.to_string(), keys);
                    }
                    if let Some(lits) = extract_py_literal_strings(&assign.value, &literal_aliases)
                    {
                        literal_aliases.insert(n.id.to_string(), lits);
                    }
                }
            }
            Stmt::AnnAssign(assign) => {
                if let Expr::Name(n) = assign.target.as_ref()
                    && let Some(val) = assign.value.as_deref()
                {
                    let cv = eval_simple_py_const(val);
                    if matches!(cv, ConstVal::Int(_) | ConstVal::Bool(_) | ConstVal::Str(_)) {
                        module_consts.insert(n.id.to_string(), cv);
                    }
                    if let Some(keys) = extract_const_dict_keys(val) {
                        const_map_keys.insert(n.id.to_string(), keys);
                    }
                    if let Some(lits) = extract_py_literal_strings(val, &literal_aliases) {
                        literal_aliases.insert(n.id.to_string(), lits);
                    }
                }
            }
            _ => {}
        }
    }
    refine_py_const_map_keys(&module.body, &mut const_map_keys);

    let empty_literal_attrs: HashMap<String, Vec<String>> = HashMap::new();
    for stmt in &module.body {
        match stmt {
            Stmt::Import(imp) => {
                for alias in &imp.names {
                    let local = alias
                        .asname
                        .as_ref()
                        .map(|a| a.to_string())
                        .unwrap_or_else(|| alias.name.to_string());
                    imports.push(ImportBinding {
                        local_name: local,
                        module_spec: alias.name.to_string(),
                        imported_name: "*".to_string(),
                    });
                }
            }
            Stmt::ImportFrom(imp) => {
                let dots = ".".repeat(imp.level.map(|l| l.to_usize()).unwrap_or(0));
                let module_spec = match &imp.module {
                    Some(m) => format!("{dots}{m}"),
                    None => dots,
                };
                for alias in &imp.names {
                    let local = alias
                        .asname
                        .as_ref()
                        .map(|a| a.to_string())
                        .unwrap_or_else(|| alias.name.to_string());
                    imports.push(ImportBinding {
                        local_name: local,
                        module_spec: module_spec.clone(),
                        imported_name: alias.name.to_string(),
                    });
                }
            }
            Stmt::FunctionDef(f) => {
                let name = f.name.to_string();
                let is_exported = !name.starts_with('_');
                if is_exported {
                    exports.push(name.clone());
                }
                lower_py_function(
                    file_path,
                    &starts,
                    &module_consts,
                    &const_map_keys,
                    &literal_aliases,
                    &empty_literal_attrs,
                    None,
                    &name,
                    &f.args,
                    &f.body,
                    f.range,
                    is_exported,
                    false,
                    &mut functions,
                );
            }
            Stmt::AsyncFunctionDef(f) => {
                let name = f.name.to_string();
                let is_exported = !name.starts_with('_');
                if is_exported {
                    exports.push(name.clone());
                }
                let wraps_async = py_has_async_transforming_decorator(&f.decorator_list);
                lower_py_function(
                    file_path,
                    &starts,
                    &module_consts,
                    &const_map_keys,
                    &literal_aliases,
                    &empty_literal_attrs,
                    None,
                    &name,
                    &f.args,
                    &f.body,
                    f.range,
                    is_exported,
                    !wraps_async,
                    &mut functions,
                );
            }
            Stmt::ClassDef(cls) => {
                let cls_name = cls.name.to_string();
                if !cls_name.starts_with('_') {
                    exports.push(cls_name.clone());
                }
                let class_literal_attrs =
                    collect_py_class_literal_attrs(&cls.body, &literal_aliases);
                let class_fn_start = functions.len();
                for item in &cls.body {
                    match item {
                        Stmt::FunctionDef(f) => {
                            let mname = f.name.to_string();
                            let is_exported = !cls_name.starts_with('_') && !mname.starts_with('_');
                            lower_py_function(
                                file_path,
                                &starts,
                                &module_consts,
                                &const_map_keys,
                                &literal_aliases,
                                &class_literal_attrs,
                                Some(&cls_name),
                                &mname,
                                &f.args,
                                &f.body,
                                f.range,
                                is_exported,
                                false,
                                &mut functions,
                            );
                            if mname == "__init__"
                                && let Some(last) = functions.last()
                                && !last.guaranteed_nonnull_fields.is_empty()
                            {
                                class_nonnull_fields.insert(
                                    cls_name.clone(),
                                    last.guaranteed_nonnull_fields.clone(),
                                );
                            }
                        }
                        Stmt::AsyncFunctionDef(f) => {
                            let mname = f.name.to_string();
                            let is_exported = !cls_name.starts_with('_') && !mname.starts_with('_');
                            let wraps_async =
                                py_has_async_transforming_decorator(&f.decorator_list);
                            lower_py_function(
                                file_path,
                                &starts,
                                &module_consts,
                                &const_map_keys,
                                &literal_aliases,
                                &class_literal_attrs,
                                Some(&cls_name),
                                &mname,
                                &f.args,
                                &f.body,
                                f.range,
                                is_exported,
                                !wraps_async,
                                &mut functions,
                            );
                        }
                        _ => {}
                    }
                }
                if let Some(fields) = class_nonnull_fields.get_mut(&cls_name) {
                    let nulled: HashSet<&str> = functions[class_fn_start..]
                        .iter()
                        .flat_map(|f| f.nulled_self_fields.iter().map(String::as_str))
                        .collect();
                    fields.retain(|f| !nulled.contains(f.as_str()));
                    if fields.is_empty() {
                        class_nonnull_fields.remove(&cls_name);
                    }
                }
            }
            _ => {}
        }
    }

    let mut value_sets = Vec::new();
    let mut regex_literals = Vec::new();
    let mut type_schemas = Vec::new();
    {
        let mut collector = PyKnowledgeCollector {
            starts: &starts,
            owner_stack: vec!["<module>".to_string()],
            value_sets: &mut value_sets,
            regex_literals: &mut regex_literals,
            type_schemas: &mut type_schemas,
            depth: 0,
        };
        for stmt in module.body {
            collector.visit_stmt(stmt);
        }
    }

    Some(FileIr {
        file_path: file_path.to_string(),
        language: "python".to_string(),
        imports,
        exports,
        functions,
        const_map_keys,
        class_nonnull_fields,
        value_sets,
        regex_literals,
        type_schemas,
    })
}

struct PyKnowledgeCollector<'s> {
    starts: &'s [usize],
    owner_stack: Vec<String>,
    value_sets: &'s mut Vec<ValueSetFact>,
    regex_literals: &'s mut Vec<RegexLiteralFact>,
    type_schemas: &'s mut Vec<TypeSchemaFact>,
    depth: u16,
}

impl PyKnowledgeCollector<'_> {
    fn cur_owner(&self) -> String {
        self.owner_stack
            .last()
            .cloned()
            .unwrap_or_else(|| "<module>".to_string())
    }

    fn record_str_elts(&mut self, elts: &[Expr], range: rustpython_ast::text_size::TextRange) {
        if !(3..=25).contains(&elts.len()) {
            return;
        }
        let mut vals = std::collections::BTreeSet::<String>::new();
        for e in elts {
            if let Expr::Constant(c) = e
                && let Constant::Str(s) = &c.value
            {
                vals.insert(s.clone());
            } else {
                return;
            }
        }
        if vals.len() >= 3 {
            let line = offset_to_line(self.starts, range.start().to_usize());
            let end_line = offset_to_line(self.starts, range.end().to_usize()).max(line);
            self.value_sets.push(ValueSetFact {
                values: vals.into_iter().collect(),
                owner: self.cur_owner(),
                line,
                end_line,
            });
        }
    }
}

impl Visitor for PyKnowledgeCollector<'_> {
    fn visit_stmt_assign(&mut self, node: rustpython_ast::StmtAssign) {
        let pushed = if node.targets.len() == 1
            && let Expr::Name(n) = &node.targets[0]
        {
            self.owner_stack.push(n.id.to_string());
            true
        } else {
            false
        };
        self.generic_visit_stmt_assign(node);
        if pushed {
            self.owner_stack.pop();
        }
    }

    fn visit_stmt_ann_assign(&mut self, node: rustpython_ast::StmtAnnAssign) {
        let pushed = if let Expr::Name(n) = node.target.as_ref() {
            self.owner_stack.push(n.id.to_string());
            true
        } else {
            false
        };
        self.generic_visit_stmt_ann_assign(node);
        if pushed {
            self.owner_stack.pop();
        }
    }

    fn visit_stmt_function_def(&mut self, node: rustpython_ast::StmtFunctionDef) {
        self.owner_stack.push(node.name.to_string());
        self.generic_visit_stmt_function_def(node);
        self.owner_stack.pop();
    }

    fn visit_stmt_async_function_def(&mut self, node: rustpython_ast::StmtAsyncFunctionDef) {
        self.owner_stack.push(node.name.to_string());
        self.generic_visit_stmt_async_function_def(node);
        self.owner_stack.pop();
    }

    fn visit_stmt_class_def(&mut self, node: rustpython_ast::StmtClassDef) {
        let cname = node.name.to_string();
        let mut fields = std::collections::BTreeSet::<String>::new();
        for stmt in &node.body {
            if let Stmt::AnnAssign(aa) = stmt
                && let Expr::Name(n) = aa.target.as_ref()
            {
                let fn_str = n.id.as_str();
                if !fn_str.starts_with('_') {
                    fields.insert(fn_str.to_string());
                }
            }
        }
        if fields.len() >= 4 {
            let line = offset_to_line(self.starts, node.range.start().to_usize());
            let end_line = offset_to_line(self.starts, node.range.end().to_usize()).max(line);
            self.type_schemas.push(TypeSchemaFact {
                name: cname.clone(),
                exported: !cname.starts_with('_'),
                fields: fields.into_iter().collect(),
                line,
                end_line,
            });
        }
        self.owner_stack.push(cname);
        self.generic_visit_stmt_class_def(node);
        self.owner_stack.pop();
    }

    fn visit_stmt(&mut self, node: Stmt) {
        if self.depth >= MAX_LOWER_DEPTH {
            return;
        }
        self.depth += 1;
        self.generic_visit_stmt(node);
        self.depth -= 1;
    }

    fn visit_expr(&mut self, node: Expr) {
        if self.depth >= MAX_LOWER_DEPTH {
            return;
        }
        self.depth += 1;
        self.generic_visit_expr(node);
        self.depth -= 1;
    }

    fn visit_pattern(&mut self, node: rustpython_ast::Pattern) {
        if self.depth >= MAX_LOWER_DEPTH {
            return;
        }
        self.depth += 1;
        self.generic_visit_pattern(node);
        self.depth -= 1;
    }

    fn visit_expr_list(&mut self, node: rustpython_ast::ExprList) {
        self.record_str_elts(&node.elts, node.range);
        self.generic_visit_expr_list(node);
    }

    fn visit_expr_tuple(&mut self, node: rustpython_ast::ExprTuple) {
        self.record_str_elts(&node.elts, node.range);
        self.generic_visit_expr_tuple(node);
    }

    fn visit_expr_set(&mut self, node: rustpython_ast::ExprSet) {
        self.record_str_elts(&node.elts, node.range);
        self.generic_visit_expr_set(node);
    }

    fn visit_expr_call(&mut self, node: rustpython_ast::ExprCall) {
        if let Expr::Attribute(attr) = node.func.as_ref()
            && matches!(
                attr.attr.as_str(),
                "compile" | "search" | "match" | "fullmatch" | "sub" | "findall" | "split"
            )
            && let Expr::Name(base) = attr.value.as_ref()
            && matches!(base.id.as_str(), "re" | "regex")
            && let Some(Expr::Constant(c)) = node.args.first()
            && let Constant::Str(pat) = &c.value
        {
            let line = offset_to_line(self.starts, node.range.start().to_usize());
            let end_line = offset_to_line(self.starts, node.range.end().to_usize()).max(line);
            self.regex_literals.push(RegexLiteralFact {
                pattern: pat.clone(),
                owner: self.cur_owner(),
                line,
                end_line,
            });
        }
        self.generic_visit_expr_call(node);
    }
}

/// Framework decorators on Python `async def` (e.g. `@work`, `@asynccontextmanager`,
/// `@celery.task`, `@shared_task`, `@property`) often transform the coroutine function into a
/// synchronous launcher/descriptor whose return value is not an unawaited coroutine. Only treat
/// undecorated `async def` or known coroutine-preserving decorators as raw coroutines for `D2`.
fn py_has_async_transforming_decorator(decorators: &[Expr]) -> bool {
    decorators.iter().any(|d| {
        let name = match d {
            Expr::Name(n) => n.id.as_str(),
            Expr::Attribute(a) => a.attr.as_str(),
            Expr::Call(c) => match c.func.as_ref() {
                Expr::Name(n) => n.id.as_str(),
                Expr::Attribute(a) => a.attr.as_str(),
                _ => "",
            },
            _ => "",
        };
        !matches!(
            name,
            "staticmethod"
                | "classmethod"
                | "override"
                | "final"
                | "overload"
                | "abstractmethod"
                | "deprecated"
                | "wraps"
                | "lru_cache"
                | "cache"
                | "alru_cache"
                | "async_lru"
                | "retry"
        )
    })
}

fn extract_const_dict_keys(expr: &Expr) -> Option<Vec<String>> {
    match expr {
        Expr::Dict(d) => {
            let mut keys = Vec::new();
            for k in &d.keys {
                if let Some(Expr::Constant(c)) = k
                    && let Constant::Str(s) = &c.value
                {
                    keys.push(s.clone());
                } else {
                    // Spread (`{**other, ...}`) or dynamic key means key set is not closed.
                    return None;
                }
            }
            (!keys.is_empty()).then_some(keys)
        }
        _ => None,
    }
}

/// Refines module-level `const_map_keys` by walking the entire module AST for dict mutations:
/// - Module-level literal key additions (`reloader_loops["auto"] = ...`, `d.setdefault("k", v)`,
///   `d.update({"k": v})`, `d |= {"k": v}` — including inside module-level `if`/`try`/`with`)
///   are merged into `const_map_keys`.
/// - Dynamic key assignments, deletions, unanalyzable `.update(...)`/reassignments, or ANY
///   mutation inside a loop/function/class invalidate the map from `const_map_keys` so mutable
///   registries never produce false-positive `DictKeyPresent` violations.
fn refine_py_const_map_keys(stmts: &[Stmt], const_map_keys: &mut HashMap<String, Vec<String>>) {
    if const_map_keys.is_empty() {
        return;
    }

    fn merge_keys(map: &mut HashMap<String, Vec<String>>, name: &str, new_keys: Vec<String>) {
        if let Some(existing) = map.get_mut(name) {
            for k in new_keys {
                if !existing.contains(&k) {
                    existing.push(k);
                }
            }
        }
    }

    fn collect_global_names(stmts: &[Stmt], out: &mut HashSet<String>) {
        fn rec(stmts: &[Stmt], out: &mut HashSet<String>, depth: u16) {
            if depth >= MAX_LOWER_DEPTH {
                return;
            }
            let next = depth + 1;
            for stmt in stmts {
                match stmt {
                    Stmt::Global(g) => {
                        for name in &g.names {
                            out.insert(name.to_string());
                        }
                    }
                    Stmt::If(i) => {
                        rec(&i.body, out, next);
                        rec(&i.orelse, out, next);
                    }
                    Stmt::Try(t) => {
                        rec(&t.body, out, next);
                        for h in &t.handlers {
                            let rustpython_ast::ExceptHandler::ExceptHandler(eh) = h;
                            rec(&eh.body, out, next);
                        }
                        rec(&t.orelse, out, next);
                        rec(&t.finalbody, out, next);
                    }
                    Stmt::TryStar(t) => {
                        rec(&t.body, out, next);
                        for h in &t.handlers {
                            let rustpython_ast::ExceptHandler::ExceptHandler(eh) = h;
                            rec(&eh.body, out, next);
                        }
                        rec(&t.orelse, out, next);
                        rec(&t.finalbody, out, next);
                    }
                    Stmt::With(w) => rec(&w.body, out, next),
                    Stmt::AsyncWith(w) => rec(&w.body, out, next),
                    Stmt::For(f) => {
                        rec(&f.body, out, next);
                        rec(&f.orelse, out, next);
                    }
                    Stmt::AsyncFor(f) => {
                        rec(&f.body, out, next);
                        rec(&f.orelse, out, next);
                    }
                    Stmt::While(w) => {
                        rec(&w.body, out, next);
                        rec(&w.orelse, out, next);
                    }
                    Stmt::Match(m) => {
                        for c in &m.cases {
                            rec(&c.body, out, next);
                        }
                    }
                    _ => {}
                }
            }
        }
        rec(stmts, out, 0);
    }

    fn scan_expr_for_mutations(
        expr: &Expr,
        in_lexical_scope: bool,
        allow_literal_merge: bool,
        shadowed: &HashSet<String>,
        globals: &HashSet<String>,
        map: &mut HashMap<String, Vec<String>>,
    ) {
        struct ExprMutScanner<'a> {
            in_lexical_scope: bool,
            allow_literal_merge: bool,
            shadowed: &'a HashSet<String>,
            globals: &'a HashSet<String>,
            map: &'a mut HashMap<String, Vec<String>>,
            depth: u16,
        }
        impl rustpython_ast::Visitor for ExprMutScanner<'_> {
            fn visit_expr(&mut self, node: Expr) {
                if self.depth >= MAX_LOWER_DEPTH {
                    return;
                }
                self.depth += 1;
                self.generic_visit_expr(node);
                self.depth -= 1;
            }
            fn visit_expr_lambda(&mut self, node: rustpython_ast::ExprLambda) {
                // Default argument expressions evaluate in the enclosing scope; only the body
                // runs inside the deferred lambda scope.
                let prev_scope = self.in_lexical_scope;
                let prev_merge = self.allow_literal_merge;
                self.allow_literal_merge = false;
                for arg in node
                    .args
                    .posonlyargs
                    .iter()
                    .chain(node.args.args.iter())
                    .chain(node.args.kwonlyargs.iter())
                {
                    if let Some(def) = &arg.default {
                        self.visit_expr(def.as_ref().clone());
                    }
                }
                self.in_lexical_scope = true;
                self.visit_expr(*node.body);
                self.in_lexical_scope = prev_scope;
                self.allow_literal_merge = prev_merge;
            }
            fn visit_expr_named_expr(&mut self, node: rustpython_ast::ExprNamedExpr) {
                handle_assign_target(
                    node.target.as_ref(),
                    None,
                    self.in_lexical_scope,
                    false,
                    self.shadowed,
                    self.globals,
                    self.map,
                );
                self.generic_visit_expr_named_expr(node);
            }
            fn visit_expr_call(&mut self, node: rustpython_ast::ExprCall) {
                if let Expr::Attribute(attr) = node.func.as_ref()
                    && let Expr::Name(n) = attr.value.as_ref()
                {
                    let name = n.id.as_str();
                    if !self.shadowed.contains(name) && self.map.contains_key(name) {
                        match attr.attr.as_str() {
                            "setdefault" if self.allow_literal_merge => {
                                if let Some(Expr::Constant(c)) = node.args.first()
                                    && let Constant::Str(k) = &c.value
                                {
                                    merge_keys(self.map, name, vec![k.clone()]);
                                } else {
                                    self.map.remove(name);
                                }
                            }
                            "update" if self.allow_literal_merge => {
                                if node.args.len() == 1
                                    && node.keywords.is_empty()
                                    && let Some(keys) = extract_const_dict_keys(&node.args[0])
                                {
                                    merge_keys(self.map, name, keys);
                                } else if node.args.is_empty()
                                    && !node.keywords.is_empty()
                                    && node.keywords.iter().all(|kw| kw.arg.is_some())
                                {
                                    let keys = node
                                        .keywords
                                        .iter()
                                        .filter_map(|kw| kw.arg.as_ref().map(|a| a.to_string()))
                                        .collect();
                                    merge_keys(self.map, name, keys);
                                } else {
                                    self.map.remove(name);
                                }
                            }
                            "update" | "setdefault" | "pop" | "popitem" | "clear"
                            | "__setitem__" | "__delitem__" => {
                                self.map.remove(name);
                            }
                            _ => {}
                        }
                    }
                }
                self.generic_visit_expr_call(node);
            }
        }
        let mut scanner = ExprMutScanner {
            in_lexical_scope,
            allow_literal_merge,
            shadowed,
            globals,
            map,
            depth: 0,
        };
        rustpython_ast::Visitor::visit_expr(&mut scanner, expr.clone());
    }

    fn handle_assign_target(
        target: &Expr,
        rhs: Option<&Expr>,
        in_lexical_scope: bool,
        allow_literal_merge: bool,
        shadowed: &HashSet<String>,
        globals: &HashSet<String>,
        map: &mut HashMap<String, Vec<String>>,
    ) {
        handle_assign_target_depth(
            target,
            rhs,
            in_lexical_scope,
            allow_literal_merge,
            shadowed,
            globals,
            map,
            0,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_assign_target_depth(
        target: &Expr,
        rhs: Option<&Expr>,
        in_lexical_scope: bool,
        allow_literal_merge: bool,
        shadowed: &HashSet<String>,
        globals: &HashSet<String>,
        map: &mut HashMap<String, Vec<String>>,
        depth: u16,
    ) {
        if depth >= MAX_LOWER_DEPTH {
            return;
        }
        let next = depth + 1;
        match target {
            Expr::Subscript(sub) => {
                if let Expr::Name(n) = sub.value.as_ref() {
                    let name = n.id.as_str();
                    if !shadowed.contains(name) && map.contains_key(name) {
                        if allow_literal_merge
                            && let Expr::Constant(c) = sub.slice.as_ref()
                            && let Constant::Str(k) = &c.value
                        {
                            merge_keys(map, name, vec![k.clone()]);
                        } else {
                            map.remove(name);
                        }
                    }
                }
            }
            Expr::Name(n) => {
                let name = n.id.as_str();
                if (!in_lexical_scope || globals.contains(name))
                    && !shadowed.contains(name)
                    && map.contains_key(name)
                {
                    if allow_literal_merge
                        && let Some(val) = rhs
                        && let Some(keys) = extract_const_dict_keys(val)
                    {
                        merge_keys(map, name, keys);
                    } else {
                        map.remove(name);
                    }
                }
            }
            Expr::Tuple(t) => {
                for elt in &t.elts {
                    handle_assign_target_depth(
                        elt,
                        None,
                        in_lexical_scope,
                        allow_literal_merge,
                        shadowed,
                        globals,
                        map,
                        next,
                    );
                }
            }
            Expr::List(l) => {
                for elt in &l.elts {
                    handle_assign_target_depth(
                        elt,
                        None,
                        in_lexical_scope,
                        allow_literal_merge,
                        shadowed,
                        globals,
                        map,
                        next,
                    );
                }
            }
            Expr::Starred(s) => {
                handle_assign_target_depth(
                    &s.value,
                    None,
                    in_lexical_scope,
                    allow_literal_merge,
                    shadowed,
                    globals,
                    map,
                    next,
                );
            }
            _ => {}
        }
    }

    fn handle_delete_target(
        target: &Expr,
        in_lexical_scope: bool,
        shadowed: &HashSet<String>,
        globals: &HashSet<String>,
        map: &mut HashMap<String, Vec<String>>,
    ) {
        handle_delete_target_depth(target, in_lexical_scope, shadowed, globals, map, 0);
    }

    fn handle_delete_target_depth(
        target: &Expr,
        in_lexical_scope: bool,
        shadowed: &HashSet<String>,
        globals: &HashSet<String>,
        map: &mut HashMap<String, Vec<String>>,
        depth: u16,
    ) {
        if depth >= MAX_LOWER_DEPTH {
            return;
        }
        match target {
            Expr::Subscript(sub) => {
                if let Expr::Name(n) = sub.value.as_ref()
                    && !shadowed.contains(n.id.as_str())
                {
                    map.remove(n.id.as_str());
                }
            }
            Expr::Name(n)
                if (!in_lexical_scope || globals.contains(n.id.as_str()))
                    && !shadowed.contains(n.id.as_str()) =>
            {
                map.remove(n.id.as_str());
            }
            Expr::Tuple(t) => {
                for elt in &t.elts {
                    handle_delete_target_depth(
                        elt,
                        in_lexical_scope,
                        shadowed,
                        globals,
                        map,
                        depth + 1,
                    );
                }
            }
            Expr::List(l) => {
                for elt in &l.elts {
                    handle_delete_target_depth(
                        elt,
                        in_lexical_scope,
                        shadowed,
                        globals,
                        map,
                        depth + 1,
                    );
                }
            }
            _ => {}
        }
    }

    fn scan_stmts(
        stmts: &[Stmt],
        in_lexical_scope: bool,
        allow_literal_merge: bool,
        shadowed: &HashSet<String>,
        globals: &HashSet<String>,
        map: &mut HashMap<String, Vec<String>>,
        depth: u16,
    ) {
        if map.is_empty() || depth >= MAX_LOWER_DEPTH {
            return;
        }
        let next = depth + 1;
        for stmt in stmts {
            match stmt {
                Stmt::Assign(a) => {
                    scan_expr_for_mutations(
                        &a.value,
                        in_lexical_scope,
                        allow_literal_merge,
                        shadowed,
                        globals,
                        map,
                    );
                    for target in &a.targets {
                        handle_assign_target(
                            target,
                            Some(&a.value),
                            in_lexical_scope,
                            allow_literal_merge,
                            shadowed,
                            globals,
                            map,
                        );
                    }
                }
                Stmt::AnnAssign(a) => {
                    if let Some(val) = a.value.as_deref() {
                        scan_expr_for_mutations(
                            val,
                            in_lexical_scope,
                            allow_literal_merge,
                            shadowed,
                            globals,
                            map,
                        );
                        handle_assign_target(
                            a.target.as_ref(),
                            Some(val),
                            in_lexical_scope,
                            allow_literal_merge,
                            shadowed,
                            globals,
                            map,
                        );
                    }
                }
                Stmt::AugAssign(aug) => {
                    scan_expr_for_mutations(
                        &aug.value,
                        in_lexical_scope,
                        allow_literal_merge,
                        shadowed,
                        globals,
                        map,
                    );
                    match aug.target.as_ref() {
                        Expr::Name(n) => {
                            let name = n.id.as_str();
                            if (!in_lexical_scope || globals.contains(name))
                                && !shadowed.contains(name)
                                && map.contains_key(name)
                            {
                                if allow_literal_merge
                                    && matches!(aug.op, Operator::BitOr)
                                    && let Some(keys) = extract_const_dict_keys(&aug.value)
                                {
                                    merge_keys(map, name, keys);
                                } else {
                                    map.remove(name);
                                }
                            }
                        }
                        Expr::Subscript(sub) => {
                            if let Expr::Name(n) = sub.value.as_ref()
                                && !shadowed.contains(n.id.as_str())
                            {
                                map.remove(n.id.as_str());
                            }
                        }
                        _ => {}
                    }
                }
                Stmt::Delete(d) => {
                    for target in &d.targets {
                        handle_delete_target(target, in_lexical_scope, shadowed, globals, map);
                    }
                }
                Stmt::Expr(e) => {
                    scan_expr_for_mutations(
                        &e.value,
                        in_lexical_scope,
                        allow_literal_merge,
                        shadowed,
                        globals,
                        map,
                    );
                }
                Stmt::Return(r) => {
                    if let Some(v) = &r.value {
                        scan_expr_for_mutations(
                            v,
                            in_lexical_scope,
                            allow_literal_merge,
                            shadowed,
                            globals,
                            map,
                        );
                    }
                }
                Stmt::If(i) => {
                    scan_expr_for_mutations(
                        &i.test,
                        in_lexical_scope,
                        allow_literal_merge,
                        shadowed,
                        globals,
                        map,
                    );
                    scan_stmts(
                        &i.body,
                        in_lexical_scope,
                        allow_literal_merge,
                        shadowed,
                        globals,
                        map,
                        next,
                    );
                    scan_stmts(
                        &i.orelse,
                        in_lexical_scope,
                        allow_literal_merge,
                        shadowed,
                        globals,
                        map,
                        next,
                    );
                }
                Stmt::Try(t) => {
                    scan_stmts(
                        &t.body,
                        in_lexical_scope,
                        allow_literal_merge,
                        shadowed,
                        globals,
                        map,
                        next,
                    );
                    for h in &t.handlers {
                        let rustpython_ast::ExceptHandler::ExceptHandler(eh) = h;
                        scan_stmts(
                            &eh.body,
                            in_lexical_scope,
                            allow_literal_merge,
                            shadowed,
                            globals,
                            map,
                            next,
                        );
                    }
                    scan_stmts(
                        &t.orelse,
                        in_lexical_scope,
                        allow_literal_merge,
                        shadowed,
                        globals,
                        map,
                        next,
                    );
                    scan_stmts(
                        &t.finalbody,
                        in_lexical_scope,
                        allow_literal_merge,
                        shadowed,
                        globals,
                        map,
                        next,
                    );
                }
                Stmt::TryStar(t) => {
                    scan_stmts(
                        &t.body,
                        in_lexical_scope,
                        allow_literal_merge,
                        shadowed,
                        globals,
                        map,
                        next,
                    );
                    for h in &t.handlers {
                        let rustpython_ast::ExceptHandler::ExceptHandler(eh) = h;
                        scan_stmts(
                            &eh.body,
                            in_lexical_scope,
                            allow_literal_merge,
                            shadowed,
                            globals,
                            map,
                            next,
                        );
                    }
                    scan_stmts(
                        &t.orelse,
                        in_lexical_scope,
                        allow_literal_merge,
                        shadowed,
                        globals,
                        map,
                        next,
                    );
                    scan_stmts(
                        &t.finalbody,
                        in_lexical_scope,
                        allow_literal_merge,
                        shadowed,
                        globals,
                        map,
                        next,
                    );
                }
                Stmt::With(w) => {
                    for item in &w.items {
                        scan_expr_for_mutations(
                            &item.context_expr,
                            in_lexical_scope,
                            allow_literal_merge,
                            shadowed,
                            globals,
                            map,
                        );
                        if let Some(opt_vars) = item.optional_vars.as_deref() {
                            handle_assign_target(
                                opt_vars,
                                None,
                                in_lexical_scope,
                                false,
                                shadowed,
                                globals,
                                map,
                            );
                        }
                    }
                    scan_stmts(
                        &w.body,
                        in_lexical_scope,
                        allow_literal_merge,
                        shadowed,
                        globals,
                        map,
                        next,
                    );
                }
                Stmt::AsyncWith(w) => {
                    for item in &w.items {
                        scan_expr_for_mutations(
                            &item.context_expr,
                            in_lexical_scope,
                            allow_literal_merge,
                            shadowed,
                            globals,
                            map,
                        );
                        if let Some(opt_vars) = item.optional_vars.as_deref() {
                            handle_assign_target(
                                opt_vars,
                                None,
                                in_lexical_scope,
                                false,
                                shadowed,
                                globals,
                                map,
                            );
                        }
                    }
                    scan_stmts(
                        &w.body,
                        in_lexical_scope,
                        allow_literal_merge,
                        shadowed,
                        globals,
                        map,
                        next,
                    );
                }
                Stmt::Match(m) => {
                    scan_expr_for_mutations(
                        &m.subject,
                        in_lexical_scope,
                        allow_literal_merge,
                        shadowed,
                        globals,
                        map,
                    );
                    for c in &m.cases {
                        if let Some(g) = &c.guard {
                            scan_expr_for_mutations(
                                g,
                                in_lexical_scope,
                                allow_literal_merge,
                                shadowed,
                                globals,
                                map,
                            );
                        }
                        scan_stmts(
                            &c.body,
                            in_lexical_scope,
                            allow_literal_merge,
                            shadowed,
                            globals,
                            map,
                            next,
                        );
                    }
                }
                // Python loops do not introduce a new lexical scope, so reassignments to a
                // module-level dict inside a module-level loop still mutate the module binding.
                Stmt::For(f) => {
                    scan_expr_for_mutations(
                        &f.iter,
                        in_lexical_scope,
                        false,
                        shadowed,
                        globals,
                        map,
                    );
                    handle_assign_target(
                        f.target.as_ref(),
                        None,
                        in_lexical_scope,
                        false,
                        shadowed,
                        globals,
                        map,
                    );
                    scan_stmts(
                        &f.body,
                        in_lexical_scope,
                        false,
                        shadowed,
                        globals,
                        map,
                        next,
                    );
                    scan_stmts(
                        &f.orelse,
                        in_lexical_scope,
                        false,
                        shadowed,
                        globals,
                        map,
                        next,
                    );
                }
                Stmt::AsyncFor(f) => {
                    scan_expr_for_mutations(
                        &f.iter,
                        in_lexical_scope,
                        false,
                        shadowed,
                        globals,
                        map,
                    );
                    handle_assign_target(
                        f.target.as_ref(),
                        None,
                        in_lexical_scope,
                        false,
                        shadowed,
                        globals,
                        map,
                    );
                    scan_stmts(
                        &f.body,
                        in_lexical_scope,
                        false,
                        shadowed,
                        globals,
                        map,
                        next,
                    );
                    scan_stmts(
                        &f.orelse,
                        in_lexical_scope,
                        false,
                        shadowed,
                        globals,
                        map,
                        next,
                    );
                }
                Stmt::While(w) => {
                    scan_expr_for_mutations(
                        &w.test,
                        in_lexical_scope,
                        false,
                        shadowed,
                        globals,
                        map,
                    );
                    scan_stmts(
                        &w.body,
                        in_lexical_scope,
                        false,
                        shadowed,
                        globals,
                        map,
                        next,
                    );
                    scan_stmts(
                        &w.orelse,
                        in_lexical_scope,
                        false,
                        shadowed,
                        globals,
                        map,
                        next,
                    );
                }
                Stmt::Import(imp) => {
                    for alias in &imp.names {
                        let local =
                            alias
                                .asname
                                .as_ref()
                                .map(|a| a.as_str())
                                .unwrap_or_else(|| {
                                    alias
                                        .name
                                        .as_str()
                                        .split('.')
                                        .next()
                                        .unwrap_or(alias.name.as_str())
                                });
                        if (!in_lexical_scope || globals.contains(local))
                            && !shadowed.contains(local)
                        {
                            map.remove(local);
                        }
                    }
                }
                Stmt::ImportFrom(imp) => {
                    for alias in &imp.names {
                        let local = alias
                            .asname
                            .as_ref()
                            .map(|a| a.as_str())
                            .unwrap_or_else(|| alias.name.as_str());
                        if (!in_lexical_scope || globals.contains(local))
                            && !shadowed.contains(local)
                        {
                            map.remove(local);
                        }
                    }
                }
                Stmt::Assert(a) => {
                    scan_expr_for_mutations(
                        &a.test,
                        in_lexical_scope,
                        false,
                        shadowed,
                        globals,
                        map,
                    );
                    if let Some(msg) = a.msg.as_deref() {
                        scan_expr_for_mutations(
                            msg,
                            in_lexical_scope,
                            false,
                            shadowed,
                            globals,
                            map,
                        );
                    }
                }
                Stmt::Raise(r) => {
                    if let Some(exc) = r.exc.as_deref() {
                        scan_expr_for_mutations(
                            exc,
                            in_lexical_scope,
                            false,
                            shadowed,
                            globals,
                            map,
                        );
                    }
                    if let Some(cause) = r.cause.as_deref() {
                        scan_expr_for_mutations(
                            cause,
                            in_lexical_scope,
                            false,
                            shadowed,
                            globals,
                            map,
                        );
                    }
                }
                Stmt::FunctionDef(f) => {
                    for dec in &f.decorator_list {
                        scan_expr_for_mutations(
                            dec,
                            in_lexical_scope,
                            false,
                            shadowed,
                            globals,
                            map,
                        );
                    }
                    let mut child_globals = HashSet::new();
                    collect_global_names(&f.body, &mut child_globals);
                    let mut child_shadowed = shadowed.clone();
                    for a in f
                        .args
                        .posonlyargs
                        .iter()
                        .chain(f.args.args.iter())
                        .chain(f.args.kwonlyargs.iter())
                    {
                        if let Some(def) = a.default.as_deref() {
                            scan_expr_for_mutations(
                                def,
                                in_lexical_scope,
                                false,
                                shadowed,
                                globals,
                                map,
                            );
                        }
                        child_shadowed.insert(a.def.arg.to_string());
                    }
                    if let Some(va) = &f.args.vararg {
                        child_shadowed.insert(va.arg.to_string());
                    }
                    if let Some(ka) = &f.args.kwarg {
                        child_shadowed.insert(ka.arg.to_string());
                    }
                    for g in &child_globals {
                        child_shadowed.remove(g);
                    }
                    scan_stmts(
                        &f.body,
                        true,
                        false,
                        &child_shadowed,
                        &child_globals,
                        map,
                        next,
                    );
                }
                Stmt::AsyncFunctionDef(f) => {
                    for dec in &f.decorator_list {
                        scan_expr_for_mutations(
                            dec,
                            in_lexical_scope,
                            false,
                            shadowed,
                            globals,
                            map,
                        );
                    }
                    let mut child_globals = HashSet::new();
                    collect_global_names(&f.body, &mut child_globals);
                    let mut child_shadowed = shadowed.clone();
                    for a in f
                        .args
                        .posonlyargs
                        .iter()
                        .chain(f.args.args.iter())
                        .chain(f.args.kwonlyargs.iter())
                    {
                        if let Some(def) = a.default.as_deref() {
                            scan_expr_for_mutations(
                                def,
                                in_lexical_scope,
                                false,
                                shadowed,
                                globals,
                                map,
                            );
                        }
                        child_shadowed.insert(a.def.arg.to_string());
                    }
                    if let Some(va) = &f.args.vararg {
                        child_shadowed.insert(va.arg.to_string());
                    }
                    if let Some(ka) = &f.args.kwarg {
                        child_shadowed.insert(ka.arg.to_string());
                    }
                    for g in &child_globals {
                        child_shadowed.remove(g);
                    }
                    scan_stmts(
                        &f.body,
                        true,
                        false,
                        &child_shadowed,
                        &child_globals,
                        map,
                        next,
                    );
                }
                Stmt::ClassDef(cls) => {
                    for dec in &cls.decorator_list {
                        scan_expr_for_mutations(
                            dec,
                            in_lexical_scope,
                            false,
                            shadowed,
                            globals,
                            map,
                        );
                    }
                    for base in &cls.bases {
                        scan_expr_for_mutations(
                            base,
                            in_lexical_scope,
                            false,
                            shadowed,
                            globals,
                            map,
                        );
                    }
                    for kw in &cls.keywords {
                        scan_expr_for_mutations(
                            &kw.value,
                            in_lexical_scope,
                            false,
                            shadowed,
                            globals,
                            map,
                        );
                    }
                    let mut child_globals = HashSet::new();
                    collect_global_names(&cls.body, &mut child_globals);
                    scan_stmts(&cls.body, true, false, shadowed, &child_globals, map, next);
                }
                _ => {}
            }
        }
    }

    let empty = HashSet::new();
    scan_stmts(stmts, false, true, &empty, &empty, const_map_keys, 0);
}

fn extract_py_literal_strings(
    expr: &Expr,
    aliases: &HashMap<String, Vec<String>>,
) -> Option<Vec<String>> {
    match expr {
        Expr::Name(n) => aliases.get(n.id.as_str()).cloned(),
        Expr::Subscript(s) => {
            let is_literal = match s.value.as_ref() {
                Expr::Name(n) => n.id.as_str() == "Literal",
                Expr::Attribute(a) => a.attr.as_str() == "Literal",
                _ => false,
            };
            if !is_literal {
                return None;
            }
            let mut out = Vec::new();
            match s.slice.as_ref() {
                Expr::Tuple(t) => {
                    for elt in &t.elts {
                        if let Expr::Constant(c) = elt
                            && let Constant::Str(sv) = &c.value
                        {
                            out.push(sv.clone());
                        } else {
                            return None;
                        }
                    }
                }
                Expr::Constant(c) => {
                    if let Constant::Str(sv) = &c.value {
                        out.push(sv.clone());
                    } else {
                        return None;
                    }
                }
                _ => return None,
            }
            (!out.is_empty()).then_some(out)
        }
        _ => None,
    }
}

fn collect_py_class_literal_attrs(
    cls_body: &[Stmt],
    aliases: &HashMap<String, Vec<String>>,
) -> HashMap<String, Vec<String>> {
    let mut attrs = HashMap::new();
    for item in cls_body {
        match item {
            Stmt::AnnAssign(a) => {
                if let Expr::Name(n) = a.target.as_ref()
                    && let Some(lits) = extract_py_literal_strings(&a.annotation, aliases)
                {
                    attrs.insert(n.id.to_string(), lits);
                }
            }
            Stmt::FunctionDef(f) if f.name.as_str() == "__init__" => {
                for s in &f.body {
                    if let Stmt::AnnAssign(a) = s
                        && let Expr::Attribute(attr) = a.target.as_ref()
                        && matches!(attr.value.as_ref(), Expr::Name(n) if n.id.as_str() == "self")
                        && let Some(lits) = extract_py_literal_strings(&a.annotation, aliases)
                    {
                        attrs.insert(attr.attr.to_string(), lits);
                    }
                }
            }
            _ => {}
        }
    }
    attrs
}

fn py_handler_catches_keyerror(h: &rustpython_ast::ExceptHandler) -> bool {
    let rustpython_ast::ExceptHandler::ExceptHandler(eh) = h;
    let Some(ty) = eh.type_.as_deref() else {
        return false;
    };
    fn matches_keyerror(e: &Expr) -> bool {
        match e {
            Expr::Name(n) => n.id.as_str() == "KeyError",
            Expr::Tuple(t) => t.elts.iter().any(matches_keyerror),
            _ => false,
        }
    }
    matches_keyerror(ty)
}

fn py_expr_has_subscript(expr: &Expr) -> bool {
    match expr {
        Expr::Subscript(_) => true,
        Expr::Attribute(a) => py_expr_has_subscript(&a.value),
        Expr::Call(c) => {
            py_expr_has_subscript(&c.func)
                || c.args.iter().any(py_expr_has_subscript)
                || c.keywords.iter().any(|k| py_expr_has_subscript(&k.value))
        }
        Expr::BinOp(b) => py_expr_has_subscript(&b.left) || py_expr_has_subscript(&b.right),
        Expr::UnaryOp(u) => py_expr_has_subscript(&u.operand),
        Expr::BoolOp(b) => b.values.iter().any(py_expr_has_subscript),
        Expr::Compare(c) => {
            py_expr_has_subscript(&c.left) || c.comparators.iter().any(py_expr_has_subscript)
        }
        Expr::IfExp(i) => {
            py_expr_has_subscript(&i.test)
                || py_expr_has_subscript(&i.body)
                || py_expr_has_subscript(&i.orelse)
        }
        Expr::NamedExpr(n) => py_expr_has_subscript(&n.value),
        Expr::Await(a) => py_expr_has_subscript(&a.value),
        Expr::List(l) => l.elts.iter().any(py_expr_has_subscript),
        Expr::Tuple(t) => t.elts.iter().any(py_expr_has_subscript),
        Expr::Dict(d) => {
            d.keys.iter().flatten().any(py_expr_has_subscript)
                || d.values.iter().any(py_expr_has_subscript)
        }
        _ => false,
    }
}

fn py_stmts_have_subscript(stmts: &[Stmt]) -> bool {
    stmts.iter().any(|s| match s {
        Stmt::Assign(a) => {
            a.targets.iter().any(py_expr_has_subscript) || py_expr_has_subscript(&a.value)
        }
        Stmt::AnnAssign(a) => {
            py_expr_has_subscript(&a.target)
                || a.value.as_deref().is_some_and(py_expr_has_subscript)
        }
        Stmt::Expr(e) => py_expr_has_subscript(&e.value),
        Stmt::Return(r) => r.value.as_deref().is_some_and(py_expr_has_subscript),
        Stmt::If(i) => {
            py_expr_has_subscript(&i.test)
                || py_stmts_have_subscript(&i.body)
                || py_stmts_have_subscript(&i.orelse)
        }
        _ => false,
    })
}

#[allow(clippy::too_many_arguments)]
fn lower_py_function(
    file_path: &str,
    starts: &[usize],
    module_consts: &HashMap<String, ConstVal>,
    const_map_keys: &HashMap<String, Vec<String>>,
    literal_aliases: &HashMap<String, Vec<String>>,
    class_literal_attrs: &HashMap<String, Vec<String>>,
    owner_class: Option<&str>,
    name: &str,
    args: &rustpython_ast::Arguments,
    body: &[Stmt],
    range: rustpython_ast::text_size::TextRange,
    is_exported: bool,
    is_async: bool,
    out: &mut Vec<RvsdgFunction>,
) {
    lower_py_function_with_depth(
        file_path,
        starts,
        module_consts,
        const_map_keys,
        literal_aliases,
        class_literal_attrs,
        owner_class,
        name,
        args,
        body,
        range,
        is_exported,
        is_async,
        0,
        out,
    );
}

#[allow(clippy::too_many_arguments)]
fn lower_py_function_with_depth(
    file_path: &str,
    starts: &[usize],
    module_consts: &HashMap<String, ConstVal>,
    const_map_keys: &HashMap<String, Vec<String>>,
    literal_aliases: &HashMap<String, Vec<String>>,
    class_literal_attrs: &HashMap<String, Vec<String>>,
    owner_class: Option<&str>,
    name: &str,
    args: &rustpython_ast::Arguments,
    body: &[Stmt],
    range: rustpython_ast::text_size::TextRange,
    is_exported: bool,
    is_async: bool,
    initial_depth: u16,
    out: &mut Vec<RvsdgFunction>,
) {
    if initial_depth >= MAX_LOWER_DEPTH {
        return;
    }
    let start_line = offset_to_line(starts, u32::from(range.start()) as usize);
    let end_line = offset_to_line(starts, u32::from(range.end()) as usize);
    let qual_name = match owner_class {
        Some(c) => format!("{c}.{name}"),
        None => name.to_string(),
    };
    let mut func = RvsdgFunction::new_empty(
        file_path.to_string(),
        "python".to_string(),
        name.to_string(),
        qual_name,
        start_line,
        end_line,
        is_exported,
    );
    func.is_async = is_async;
    func.has_variadic_params = args.vararg.is_some() || args.kwarg.is_some();

    let mut env = HashMap::<String, NodeId>::new();
    let mut var_literal_tags: HashMap<String, Vec<String>> = HashMap::new();
    let mut param_index = 0usize;
    let all_args = args
        .posonlyargs
        .iter()
        .map(|a| (a, false))
        .chain(args.args.iter().map(|a| (a, false)))
        .chain(args.kwonlyargs.iter().map(|a| (a, true)));
    for (arg, is_kwonly) in all_args {
        let pname = arg.def.arg.to_string();
        if owner_class.is_some() && param_index == 0 && (pname == "self" || pname == "cls") {
            let id = func.push_node(RvsdgOp::Unknown(pname.clone()), start_line, &[]);
            env.insert(pname, id);
            continue;
        }
        let default_val = arg.default.as_deref().map(eval_simple_py_const);
        if let Some(ann) = arg.def.annotation.as_deref()
            && let Some(lits) = extract_py_literal_strings(ann, literal_aliases)
        {
            var_literal_tags.insert(pname.clone(), lits);
        }
        let type_nullable = arg
            .def
            .annotation
            .as_deref()
            .is_some_and(py_annotation_is_nullable)
            || matches!(default_val, Some(ConstVal::Null));
        let id = func.push_node(
            RvsdgOp::Param {
                index: param_index,
                name: pname.clone(),
                has_default: arg.default.is_some(),
                default_val,
                type_nullable,
                type_can_be_null: type_nullable,
                type_can_be_undefined: false,
                is_kwonly,
            },
            start_line,
            &[],
        );
        func.params.push(id);
        env.insert(pname, id);
        param_index += 1;
    }

    let mut ctx = PyLowerCtx {
        starts,
        module_consts,
        const_map_keys,
        literal_aliases,
        class_literal_attrs,
        var_literal_tags,
        func: &mut func,
        effect: NodeId(0),
        path_conds: Vec::new(),
        nested_out: Vec::new(),
        file_path,
        owner_prefix: match owner_class {
            Some(c) => format!("{c}.{name}"),
            None => name.to_string(),
        },
        is_init: name == "__init__" && owner_class.is_some(),
        in_with_context: false,
        in_keyerror_try: false,
        in_raw_keyerror_try: false,
        global_or_nonlocal_vars: HashSet::new(),
        depth: initial_depth,
    };
    ctx.lower_stmts(body, &mut env);
    let final_eff = ctx.effect;
    let nested = ctx.nested_out;
    func.final_effect = final_eff;
    out.push(func);
    out.extend(nested);
}

const MAX_LOWER_DEPTH: u16 = 64;

fn is_py_io_or_client_get_receiver(expr: &Expr) -> bool {
    let raw_name = match expr {
        Expr::Name(n) => Some(n.id.as_str()),
        Expr::Attribute(a) => Some(a.attr.as_str()),
        _ => None,
    };
    let Some(name) = raw_name else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    const IO_CLIENT_TOKENS: &[&str] = &[
        "requests",
        "httpx",
        "urllib",
        "aiohttp",
        "session",
        "client",
        "http",
        "redis",
        "cache",
        "memcache",
        "db",
        "database",
        "conn",
        "connection",
        "cursor",
        "pool",
        "socket",
        "app",
        "router",
        "api",
        "fetch",
        "axios",
        "bot",
        "store",
        "storage",
        "bucket",
        "s3",
        "gcs",
        "kv",
        "table",
        "collection",
        "repo",
        "repository",
        "service",
        "transport",
        "opener",
        "browser",
        "driver",
        "page",
        "backend",
        "provider",
        "broker",
        "queue",
        "channel",
        "engine",
        "manager",
    ];
    IO_CLIENT_TOKENS.iter().any(|tok| {
        lower == *tok
            || lower.ends_with(&format!("_{tok}"))
            || lower.starts_with(&format!("{tok}_"))
    })
}

fn eval_simple_py_const(expr: &Expr) -> ConstVal {
    eval_simple_py_const_depth(expr, 0)
}

fn eval_simple_py_const_depth(expr: &Expr, depth: u16) -> ConstVal {
    if depth >= MAX_LOWER_DEPTH {
        return ConstVal::Unknown;
    }
    match expr {
        Expr::Constant(c) => match &c.value {
            Constant::None => ConstVal::Null,
            Constant::Bool(b) => ConstVal::Bool(*b),
            Constant::Int(i) => i
                .to_string()
                .parse::<i64>()
                .map(ConstVal::Int)
                .unwrap_or(ConstVal::Unknown),
            Constant::Str(s) => ConstVal::Str(s.clone()),
            _ => ConstVal::Unknown,
        },
        Expr::List(l) if l.elts.is_empty() => ConstVal::EmptyList,
        Expr::Tuple(t) if t.elts.is_empty() => ConstVal::EmptyList,
        Expr::Dict(d) if d.keys.is_empty() => ConstVal::EmptyObj,
        Expr::UnaryOp(u) if matches!(u.op, UnaryOp::USub) => {
            if let ConstVal::Int(n) = eval_simple_py_const_depth(&u.operand, depth + 1) {
                n.checked_neg()
                    .map(ConstVal::Int)
                    .unwrap_or(ConstVal::Unknown)
            } else {
                ConstVal::Unknown
            }
        }
        _ => ConstVal::Unknown,
    }
}

fn py_annotation_is_nullable(expr: &Expr) -> bool {
    match expr {
        Expr::Constant(c) => matches!(c.value, Constant::None),
        Expr::Name(n) => n.id.as_str() == "None" || n.id.as_str() == "Optional",
        Expr::Subscript(s) => {
            let is_optional_head = match s.value.as_ref() {
                Expr::Name(n) => n.id.as_str() == "Optional",
                Expr::Attribute(a) => a.attr.as_str() == "Optional",
                _ => false,
            };
            if is_optional_head {
                return true;
            }
            let is_union_head = match s.value.as_ref() {
                Expr::Name(n) => n.id.as_str() == "Union",
                Expr::Attribute(a) => a.attr.as_str() == "Union",
                _ => false,
            };
            if is_union_head {
                return match s.slice.as_ref() {
                    Expr::Tuple(t) => t.elts.iter().any(py_annotation_is_nullable),
                    other => py_annotation_is_nullable(other),
                };
            }
            // Do NOT recurse into container/callable type arguments (`list[str | None]`,
            // `Callable[..., None]`, `dict[str, Optional[int]]`).
            false
        }
        Expr::BinOp(b) if matches!(b.op, Operator::BitOr) => {
            py_annotation_is_nullable(&b.left) || py_annotation_is_nullable(&b.right)
        }
        _ => false,
    }
}

struct PyLowerCtx<'a> {
    starts: &'a [usize],
    module_consts: &'a HashMap<String, ConstVal>,
    const_map_keys: &'a HashMap<String, Vec<String>>,
    literal_aliases: &'a HashMap<String, Vec<String>>,
    class_literal_attrs: &'a HashMap<String, Vec<String>>,
    var_literal_tags: HashMap<String, Vec<String>>,
    func: &'a mut RvsdgFunction,
    effect: NodeId,
    path_conds: Vec<PathCond>,
    nested_out: Vec<RvsdgFunction>,
    file_path: &'a str,
    owner_prefix: String,
    is_init: bool,
    in_with_context: bool,
    in_keyerror_try: bool,
    in_raw_keyerror_try: bool,
    global_or_nonlocal_vars: HashSet<String>,
    depth: u16,
}

impl PyLowerCtx<'_> {
    fn line_of(&self, range: rustpython_ast::text_size::TextRange) -> usize {
        offset_to_line(self.starts, u32::from(range.start()) as usize)
    }

    fn end_line_of(&self, range: rustpython_ast::text_size::TextRange) -> usize {
        let start = u32::from(range.start()) as usize;
        let end = (u32::from(range.end()) as usize)
            .saturating_sub(1)
            .max(start);
        offset_to_line(self.starts, end)
    }

    fn lower_stmts(&mut self, stmts: &[Stmt], env: &mut HashMap<String, NodeId>) {
        for stmt in stmts {
            self.lower_stmt(stmt, env);
        }
    }

    fn lower_stmt(&mut self, stmt: &Stmt, env: &mut HashMap<String, NodeId>) {
        if self.depth >= MAX_LOWER_DEPTH {
            return;
        }
        self.depth += 1;
        self.lower_stmt_inner(stmt, env);
        self.depth -= 1;
    }

    fn lower_stmt_inner(&mut self, stmt: &Stmt, env: &mut HashMap<String, NodeId>) {
        match stmt {
            Stmt::Assign(a) => {
                let val = self.lower_expr(&a.value, env);
                let line = self.line_of(a.range);
                for target in &a.targets {
                    self.bind_target(target, val, line, env);
                }
            }
            Stmt::AnnAssign(a) => {
                if let Some(v) = a.value.as_deref() {
                    let val = self.lower_expr(v, env);
                    let line = self.line_of(a.range);
                    self.bind_target(&a.target, val, line, env);
                }
            }
            Stmt::AugAssign(a) => {
                let lhs = self.lower_expr(&a.target, env);
                let rhs = self.lower_expr(&a.value, env);
                let line = self.line_of(a.range);
                let op = map_py_binop(a.op);
                if op == BinOp::Div || op == BinOp::Mod {
                    self.func.safety_checks.push(SafetyCheck {
                        sink: SinkKind::DivNonZero,
                        target: rhs,
                        target_name: py_expr_ident(&a.value),
                        line,
                        path_conds: self.path_conds.clone(),
                    });
                }
                let res =
                    self.func
                        .push_node(RvsdgOp::Binary { op, lhs, rhs }, line, &self.path_conds);
                self.bind_target(&a.target, res, line, env);
            }
            Stmt::Return(r) => {
                let line = self.line_of(r.range);
                let val = match r.value.as_deref() {
                    Some(e) => self.lower_expr(e, env),
                    None => {
                        self.func
                            .push_node(RvsdgOp::Const(ConstVal::Null), line, &self.path_conds)
                    }
                };
                self.func
                    .return_nodes
                    .push((val, self.path_conds.clone(), line));
            }
            Stmt::Raise(r) => {
                let line = self.line_of(r.range);
                let val = match r.exc.as_deref() {
                    Some(e) => self.lower_expr(e, env),
                    None => self.func.push_node(
                        RvsdgOp::Unknown("reraise".into()),
                        line,
                        &self.path_conds,
                    ),
                };
                self.effect = self.func.push_node(
                    RvsdgOp::Effect {
                        kind: EffectKind::Throw,
                        args: vec![val],
                        effect_in: self.effect,
                    },
                    line,
                    &self.path_conds,
                );
                self.func
                    .throw_nodes
                    .push((val, self.path_conds.clone(), line));
            }
            Stmt::Expr(e) => {
                let _ = self.lower_expr(&e.value, env);
            }
            Stmt::If(if_stmt) => {
                let line = self.line_of(if_stmt.range);
                let cond = self.lower_expr(&if_stmt.test, env);
                let saved_eff = self.effect;

                let saved_pcs = self.path_conds.len();
                let mut then_env = env.clone();
                self.path_conds.push(PathCond {
                    cond,
                    negated: false,
                });
                self.lower_stmts(&if_stmt.body, &mut then_env);
                let then_eff = self.effect;
                let then_terminates = stmts_always_terminate(&if_stmt.body);
                let then_extra_pcs = self.path_conds[saved_pcs..].to_vec();
                self.path_conds.truncate(saved_pcs);

                let mut else_env = env.clone();
                self.effect = saved_eff;
                self.path_conds.push(PathCond {
                    cond,
                    negated: true,
                });
                self.lower_stmts(&if_stmt.orelse, &mut else_env);
                let else_eff = self.effect;
                let else_terminates = stmts_always_terminate(&if_stmt.orelse);
                let else_extra_pcs = self.path_conds[saved_pcs..].to_vec();
                self.path_conds.truncate(saved_pcs);

                if then_terminates && !else_terminates {
                    // Guarded early exit: preserve ALL guards accumulated in `orelse`
                    // (including `!cond` AND any `elif ... return` early-exit negations)!
                    *env = else_env;
                    self.effect = else_eff;
                    self.path_conds.extend(else_extra_pcs);
                } else if else_terminates && !then_terminates {
                    *env = then_env;
                    self.effect = then_eff;
                    self.path_conds.extend(then_extra_pcs);
                } else {
                    // Merge modified bindings via RVSDG Gamma nodes.
                    let keys: Vec<String> = then_env
                        .keys()
                        .chain(else_env.keys())
                        .cloned()
                        .collect::<std::collections::BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    let mut merged_env = env.clone();
                    for k in keys {
                        match (then_env.get(&k).copied(), else_env.get(&k).copied()) {
                            (Some(t), Some(e)) if t == e => {
                                merged_env.insert(k, t);
                            }
                            (Some(t), Some(e)) => {
                                let g = self.func.push_node(
                                    RvsdgOp::Gamma {
                                        cond,
                                        then_val: t,
                                        else_val: e,
                                        then_effect: then_eff,
                                        else_effect: else_eff,
                                    },
                                    line,
                                    &self.path_conds,
                                );
                                if then_extra_pcs.len() > 1 || else_extra_pcs.len() > 1 {
                                    self.func.gamma_branch_pcs.insert(
                                        g,
                                        (then_extra_pcs.clone(), else_extra_pcs.clone()),
                                    );
                                }
                                merged_env.insert(k, g);
                            }
                            (Some(t), None) => {
                                let null_id = self.func.push_node(
                                    RvsdgOp::Const(ConstVal::Null),
                                    line,
                                    &self.path_conds,
                                );
                                let g = self.func.push_node(
                                    RvsdgOp::Gamma {
                                        cond,
                                        then_val: t,
                                        else_val: null_id,
                                        then_effect: then_eff,
                                        else_effect: else_eff,
                                    },
                                    line,
                                    &self.path_conds,
                                );
                                merged_env.insert(k, g);
                            }
                            (None, Some(e)) => {
                                let null_id = self.func.push_node(
                                    RvsdgOp::Const(ConstVal::Null),
                                    line,
                                    &self.path_conds,
                                );
                                let g = self.func.push_node(
                                    RvsdgOp::Gamma {
                                        cond,
                                        then_val: null_id,
                                        else_val: e,
                                        then_effect: then_eff,
                                        else_effect: else_eff,
                                    },
                                    line,
                                    &self.path_conds,
                                );
                                merged_env.insert(k, g);
                            }
                            (None, None) => {}
                        }
                    }
                    *env = merged_env;
                    if then_eff != saved_eff || else_eff != saved_eff {
                        let unit = self.func.push_node(
                            RvsdgOp::Const(ConstVal::Null),
                            line,
                            &self.path_conds,
                        );
                        self.effect = self.func.push_node(
                            RvsdgOp::Gamma {
                                cond,
                                then_val: unit,
                                else_val: unit,
                                then_effect: then_eff,
                                else_effect: else_eff,
                            },
                            line,
                            &self.path_conds,
                        );
                    }
                }
            }
            Stmt::For(f) => {
                self.lower_py_for(&f.iter, &f.target, &f.body, &f.orelse, f.range, env);
            }
            Stmt::AsyncFor(f) => {
                self.lower_py_for(&f.iter, &f.target, &f.body, &f.orelse, f.range, env);
            }
            Stmt::While(w) => {
                let line = self.line_of(w.range);
                let cond = self.lower_expr(&w.test, env);
                let is_while_true = matches!(
                    self.func.node(cond).op,
                    RvsdgOp::Const(ConstVal::Bool(true))
                );
                let eff_in = self.effect;
                self.widen_py_mutated_empty_collections(&w.body, line, "loop_mutated", env);
                // Snapshot pre-loop env BEFORE widening loop-assigned constants so 0-iteration
                // pre-loop `None` / `-1` / `0` values survive the post-loop `Gamma` merge.
                let before_env = env.clone();
                self.widen_py_loop_assigned_consts(&w.body, line, env);
                let saved_pcs = self.path_conds.len();
                self.path_conds.push(PathCond {
                    cond,
                    negated: false,
                });
                self.lower_stmts(&w.body, env);
                self.path_conds.truncate(saved_pcs);
                let eff_out = self.effect;
                let body_env = env.clone();
                let body_end_line = w
                    .body
                    .last()
                    .map(|s| self.end_line_of(s.range()))
                    .unwrap_or(line)
                    .max(line);
                self.merge_loop_exit_env(&before_env, env, cond, eff_in, eff_out, body_end_line);
                if !w.orelse.is_empty() {
                    let orelse_guard = self.func.push_node(
                        RvsdgOp::Unknown("loop_else".into()),
                        line,
                        &self.path_conds,
                    );
                    let mut orelse_env = env.clone();
                    let saved_eff = self.effect;
                    self.path_conds.push(PathCond {
                        cond: orelse_guard,
                        negated: false,
                    });
                    self.lower_stmts(&w.orelse, &mut orelse_env);
                    let orelse_eff = self.effect;
                    self.path_conds.truncate(saved_pcs);
                    if stmts_always_exit_fn(&w.orelse) {
                        *env = body_env;
                        self.effect = eff_out;
                    } else {
                        self.merge_py_branch_envs(
                            vec![(env.clone(), saved_eff), (orelse_env, orelse_eff)],
                            orelse_guard,
                            line,
                            env,
                        );
                    }
                } else if is_while_true
                    && let Some(break_guard) = find_single_py_break_guard(&w.body)
                {
                    // `while True: ... if cond: break` guarantees `cond` holds after the loop!
                    let exit_cond = self.lower_expr(break_guard, env);
                    self.path_conds.push(PathCond {
                        cond: exit_cond,
                        negated: false,
                    });
                }
                self.effect = self.func.push_node(
                    RvsdgOp::Theta {
                        cond,
                        init_val: cond,
                        body_val: cond,
                        effect_in: eff_in,
                        effect_out: eff_out,
                    },
                    line,
                    &self.path_conds,
                );
            }
            Stmt::Match(m) => {
                let line = self.line_of(m.range);
                let subj = self.lower_expr(&m.subject, env);
                let saved_pcs = self.path_conds.len();
                let pre_env = env.clone();
                let pre_eff = self.effect;
                let mut surviving: Vec<(HashMap<String, NodeId>, NodeId)> = Vec::new();
                let mut has_exhaustive_wildcard = false;
                let mut prior_negated_conds: Vec<NodeId> = Vec::new();

                for (i, case) in m.cases.iter().enumerate() {
                    let is_wildcard = case.guard.is_none()
                        && matches!(
                            &case.pattern,
                            rustpython_ast::Pattern::MatchAs(ma) if ma.pattern.is_none()
                        );
                    if is_wildcard {
                        has_exhaustive_wildcard = true;
                    }
                    let is_exact_pattern = case.guard.is_none()
                        && matches!(
                            &case.pattern,
                            rustpython_ast::Pattern::MatchSingleton(_)
                                | rustpython_ast::Pattern::MatchValue(_)
                        );
                    let arm_cond = match &case.pattern {
                        rustpython_ast::Pattern::MatchSingleton(ms) => match &ms.value {
                            Constant::None => self.func.push_node(
                                RvsdgOp::Unary {
                                    op: UnOp::IsNull,
                                    arg: subj,
                                },
                                line,
                                &self.path_conds,
                            ),
                            Constant::Bool(b) => {
                                let bc = self.func.push_node(
                                    RvsdgOp::Const(ConstVal::Bool(*b)),
                                    line,
                                    &self.path_conds,
                                );
                                self.func.push_node(
                                    RvsdgOp::Binary {
                                        op: BinOp::Eq,
                                        lhs: subj,
                                        rhs: bc,
                                    },
                                    line,
                                    &self.path_conds,
                                )
                            }
                            _ => self.func.push_node(
                                RvsdgOp::Unknown(format!("match_arm_{i}")),
                                line,
                                &self.path_conds,
                            ),
                        },
                        rustpython_ast::Pattern::MatchValue(mv) => {
                            if let Expr::Constant(ec) = mv.value.as_ref() {
                                match &ec.value {
                                    Constant::Int(iv) => {
                                        if let Ok(n) = i64::try_from(iv) {
                                            let nc = self.func.push_node(
                                                RvsdgOp::Const(ConstVal::Int(n)),
                                                line,
                                                &self.path_conds,
                                            );
                                            self.func.push_node(
                                                RvsdgOp::Binary {
                                                    op: BinOp::Eq,
                                                    lhs: subj,
                                                    rhs: nc,
                                                },
                                                line,
                                                &self.path_conds,
                                            )
                                        } else {
                                            self.func.push_node(
                                                RvsdgOp::Unknown(format!("match_arm_{i}")),
                                                line,
                                                &self.path_conds,
                                            )
                                        }
                                    }
                                    Constant::Str(s) => {
                                        let sc = self.func.push_node(
                                            RvsdgOp::Const(ConstVal::Str(s.clone())),
                                            line,
                                            &self.path_conds,
                                        );
                                        self.func.push_node(
                                            RvsdgOp::Binary {
                                                op: BinOp::Eq,
                                                lhs: subj,
                                                rhs: sc,
                                            },
                                            line,
                                            &self.path_conds,
                                        )
                                    }
                                    Constant::Bool(b) => {
                                        let bc = self.func.push_node(
                                            RvsdgOp::Const(ConstVal::Bool(*b)),
                                            line,
                                            &self.path_conds,
                                        );
                                        self.func.push_node(
                                            RvsdgOp::Binary {
                                                op: BinOp::Eq,
                                                lhs: subj,
                                                rhs: bc,
                                            },
                                            line,
                                            &self.path_conds,
                                        )
                                    }
                                    Constant::None => self.func.push_node(
                                        RvsdgOp::Unary {
                                            op: UnOp::IsNull,
                                            arg: subj,
                                        },
                                        line,
                                        &self.path_conds,
                                    ),
                                    _ => self.func.push_node(
                                        RvsdgOp::Unknown(format!("match_arm_{i}")),
                                        line,
                                        &self.path_conds,
                                    ),
                                }
                            } else {
                                self.func.push_node(
                                    RvsdgOp::Unknown(format!("match_arm_{i}")),
                                    line,
                                    &self.path_conds,
                                )
                            }
                        }
                        _ => self.func.push_node(
                            RvsdgOp::Unknown(format!("match_arm_{i}")),
                            line,
                            &self.path_conds,
                        ),
                    };
                    for &prev_c in &prior_negated_conds {
                        self.path_conds.push(PathCond {
                            cond: prev_c,
                            negated: true,
                        });
                    }
                    self.path_conds.push(PathCond {
                        cond: arm_cond,
                        negated: false,
                    });
                    let mut arm_env = pre_env.clone();
                    self.effect = pre_eff;
                    if let rustpython_ast::Pattern::MatchAs(ma) = &case.pattern
                        && let Some(name) = &ma.name
                    {
                        arm_env.insert(name.to_string(), subj);
                    }
                    if let Some(guard) = &case.guard {
                        let gcond = self.lower_expr(guard, &mut arm_env);
                        self.path_conds.push(PathCond {
                            cond: gcond,
                            negated: false,
                        });
                    }
                    self.lower_stmts(&case.body, &mut arm_env);
                    let arm_eff = self.effect;
                    self.path_conds.truncate(saved_pcs);
                    if !stmts_always_terminate(&case.body) {
                        surviving.push((arm_env, arm_eff));
                    }
                    if is_exact_pattern
                        && !matches!(self.func.node(arm_cond).op, RvsdgOp::Unknown(_))
                    {
                        prior_negated_conds.push(arm_cond);
                    }
                }
                if !has_exhaustive_wildcard {
                    surviving.push((pre_env, pre_eff));
                }
                if !surviving.is_empty() {
                    self.merge_py_branch_envs(surviving, subj, line, env);
                }
            }
            Stmt::Try(t) => {
                self.lower_py_try(t.range, &t.body, &t.handlers, &t.orelse, &t.finalbody, env);
            }
            Stmt::TryStar(t) => {
                self.lower_py_try(t.range, &t.body, &t.handlers, &t.orelse, &t.finalbody, env);
            }
            Stmt::With(w) => {
                self.lower_py_with(&w.items, &w.body, w.range, env);
            }
            Stmt::AsyncWith(w) => {
                self.lower_py_with(&w.items, &w.body, w.range, env);
            }
            Stmt::FunctionDef(f) => {
                let line = self.line_of(f.range);
                let captured = collect_py_captured_env_nodes(&f.body, env);
                self.widen_py_mutated_empty_collections(&f.body, line, "closure_mut", env);
                let closure_node = self.func.push_node(
                    RvsdgOp::ObjPack { fields: captured },
                    line,
                    &self.path_conds,
                );
                env.insert(f.name.to_string(), closure_node);
                let mut sub = Vec::new();
                lower_py_function_with_depth(
                    self.file_path,
                    self.starts,
                    self.module_consts,
                    self.const_map_keys,
                    self.literal_aliases,
                    self.class_literal_attrs,
                    Some(&self.owner_prefix),
                    f.name.as_str(),
                    &f.args,
                    &f.body,
                    f.range,
                    false,
                    false,
                    self.depth,
                    &mut sub,
                );
                self.nested_out.extend(sub);
            }
            Stmt::AsyncFunctionDef(f) => {
                let line = self.line_of(f.range);
                let captured = collect_py_captured_env_nodes(&f.body, env);
                self.widen_py_mutated_empty_collections(&f.body, line, "closure_mut", env);
                let closure_node = self.func.push_node(
                    RvsdgOp::ObjPack { fields: captured },
                    line,
                    &self.path_conds,
                );
                env.insert(f.name.to_string(), closure_node);
                let mut sub = Vec::new();
                lower_py_function_with_depth(
                    self.file_path,
                    self.starts,
                    self.module_consts,
                    self.const_map_keys,
                    self.literal_aliases,
                    self.class_literal_attrs,
                    Some(&self.owner_prefix),
                    f.name.as_str(),
                    &f.args,
                    &f.body,
                    f.range,
                    false,
                    true,
                    self.depth,
                    &mut sub,
                );
                self.nested_out.extend(sub);
            }
            Stmt::Assert(a) => {
                let line = self.line_of(a.range);
                let test = self.lower_expr(&a.test, env);
                let mut args = vec![test];
                if let Some(msg) = a.msg.as_deref() {
                    args.push(self.lower_expr(msg, env));
                }
                self.effect = self.func.push_node(
                    RvsdgOp::Effect {
                        kind: EffectKind::Throw,
                        args,
                        effect_in: self.effect,
                    },
                    line,
                    &self.path_conds,
                );
                // After `assert test`, subsequent code executes strictly under `test == true`!
                self.path_conds.push(PathCond {
                    cond: test,
                    negated: false,
                });
            }
            Stmt::Delete(d) => {
                let line = self.line_of(d.range);
                for t in &d.targets {
                    if let Expr::Attribute(attr) = t
                        && matches!(attr.value.as_ref(), Expr::Name(n) if n.id.as_str() == "self")
                    {
                        let fname = attr.attr.to_string();
                        if self.is_init {
                            self.func.guaranteed_nonnull_fields.retain(|f| f != &fname);
                        }
                        if !self.func.nulled_self_fields.contains(&fname) {
                            self.func.nulled_self_fields.push(fname);
                        }
                    }
                }
                let args: Vec<NodeId> = d.targets.iter().map(|t| self.lower_expr(t, env)).collect();
                self.effect = self.func.push_node(
                    RvsdgOp::Effect {
                        kind: EffectKind::MutateObj,
                        args,
                        effect_in: self.effect,
                    },
                    line,
                    &self.path_conds,
                );
            }
            Stmt::Nonlocal(nl) => {
                let line = self.line_of(nl.range);
                for name in &nl.names {
                    let s = name.to_string();
                    self.global_or_nonlocal_vars.insert(s.clone());
                    let n =
                        self.func
                            .push_node(RvsdgOp::Unknown(s.clone()), line, &self.path_conds);
                    env.insert(s, n);
                }
            }
            Stmt::Global(gl) => {
                let line = self.line_of(gl.range);
                for name in &gl.names {
                    let s = name.to_string();
                    self.global_or_nonlocal_vars.insert(s.clone());
                    let n =
                        self.func
                            .push_node(RvsdgOp::Unknown(s.clone()), line, &self.path_conds);
                    env.insert(s, n);
                }
            }
            _ => {}
        }
    }

    fn bind_target(
        &mut self,
        target: &Expr,
        val: NodeId,
        line: usize,
        env: &mut HashMap<String, NodeId>,
    ) {
        if self.depth >= MAX_LOWER_DEPTH {
            return;
        }
        self.depth += 1;
        self.bind_target_inner(target, val, line, env);
        self.depth -= 1;
    }

    fn bind_target_inner(
        &mut self,
        target: &Expr,
        val: NodeId,
        line: usize,
        env: &mut HashMap<String, NodeId>,
    ) {
        match target {
            Expr::Name(n) => {
                let s = n.id.to_string();
                env.insert(s.clone(), val);
                // Assigning to a `global`/`nonlocal` binding is an observable side effect!
                if self.global_or_nonlocal_vars.contains(&s) {
                    self.effect = self.func.push_node(
                        RvsdgOp::Effect {
                            kind: EffectKind::IoOrGlobal,
                            args: vec![val],
                            effect_in: self.effect,
                        },
                        line,
                        &self.path_conds,
                    );
                }
            }
            Expr::Tuple(t) => {
                for (i, elt) in t.elts.iter().enumerate() {
                    let idx_node = self.func.push_node(
                        RvsdgOp::Const(ConstVal::Int(i as i64)),
                        line,
                        &self.path_conds,
                    );
                    let elem = self.func.push_node(
                        RvsdgOp::IndexGet {
                            base: val,
                            index: idx_node,
                        },
                        line,
                        &self.path_conds,
                    );
                    self.bind_target(elt, elem, line, env);
                }
            }
            Expr::List(l) => {
                for (i, elt) in l.elts.iter().enumerate() {
                    let idx_node = self.func.push_node(
                        RvsdgOp::Const(ConstVal::Int(i as i64)),
                        line,
                        &self.path_conds,
                    );
                    let elem = self.func.push_node(
                        RvsdgOp::IndexGet {
                            base: val,
                            index: idx_node,
                        },
                        line,
                        &self.path_conds,
                    );
                    self.bind_target(elt, elem, line, env);
                }
            }
            Expr::Attribute(attr) => {
                if matches!(attr.value.as_ref(), Expr::Name(n) if n.id.as_str() == "self") {
                    let fname = attr.attr.to_string();
                    if self.func.is_provably_nonnull_node(val, 0) {
                        if self.is_init
                            && self.path_conds.is_empty()
                            && !self.func.guaranteed_nonnull_fields.contains(&fname)
                        {
                            self.func.guaranteed_nonnull_fields.push(fname);
                        }
                    } else {
                        if self.is_init {
                            self.func.guaranteed_nonnull_fields.retain(|f| f != &fname);
                        }
                        if !self.func.nulled_self_fields.contains(&fname) {
                            self.func.nulled_self_fields.push(fname);
                        }
                    }
                }
                let base = self.lower_expr(&attr.value, env);
                self.effect = self.func.push_node(
                    RvsdgOp::Effect {
                        kind: EffectKind::MutateObj,
                        args: vec![base, val],
                        effect_in: self.effect,
                    },
                    line,
                    &self.path_conds,
                );
            }
            Expr::Subscript(sub) => {
                let base = self.lower_expr(&sub.value, env);
                let idx = self.lower_expr(&sub.slice, env);
                self.effect = self.func.push_node(
                    RvsdgOp::Effect {
                        kind: EffectKind::MutateObj,
                        args: vec![base, idx, val],
                        effect_in: self.effect,
                    },
                    line,
                    &self.path_conds,
                );
            }
            _ => {}
        }
    }

    fn lower_expr(&mut self, expr: &Expr, env: &mut HashMap<String, NodeId>) -> NodeId {
        if self.depth >= MAX_LOWER_DEPTH {
            let line = self.line_of(expr.range());
            return self.func.push_node(
                RvsdgOp::Unknown("depth_limit".into()),
                line,
                &self.path_conds,
            );
        }
        self.depth += 1;
        let res = self.lower_expr_inner(expr, env);
        self.depth -= 1;
        res
    }

    fn lower_expr_inner(&mut self, expr: &Expr, env: &mut HashMap<String, NodeId>) -> NodeId {
        let line = self.line_of(expr.range());
        match expr {
            Expr::Constant(_) => {
                let c = eval_simple_py_const(expr);
                self.func
                    .push_node(RvsdgOp::Const(c), line, &self.path_conds)
            }
            Expr::Name(n) => {
                if let Some(&id) = env.get(n.id.as_str()) {
                    id
                } else if !self.global_or_nonlocal_vars.contains(n.id.as_str())
                    && let Some(cv) = self.module_consts.get(n.id.as_str())
                {
                    self.func
                        .push_node(RvsdgOp::Const(cv.clone()), line, &self.path_conds)
                } else {
                    self.func
                        .push_node(RvsdgOp::Unknown(n.id.to_string()), line, &self.path_conds)
                }
            }
            Expr::UnaryOp(u) => {
                let arg = self.lower_expr(&u.operand, env);
                let op = match u.op {
                    UnaryOp::Not => UnOp::Not,
                    UnaryOp::Invert => UnOp::BitNot,
                    UnaryOp::USub => {
                        if let RvsdgOp::Const(ConstVal::Int(n)) = self.func.node(arg).op {
                            return self.func.push_node(
                                RvsdgOp::Const(ConstVal::Int(n.saturating_neg())),
                                line,
                                &self.path_conds,
                            );
                        }
                        UnOp::Neg
                    }
                    _ => UnOp::Truthy,
                };
                self.func
                    .push_node(RvsdgOp::Unary { op, arg }, line, &self.path_conds)
            }
            Expr::BinOp(b) => {
                let lhs = self.lower_expr(&b.left, env);
                let rhs = self.lower_expr(&b.right, env);
                let op = map_py_binop(b.op);
                let is_py_str_format_mod = op == BinOp::Mod
                    && (matches!(
                        b.left.as_ref(),
                        Expr::Constant(c) if matches!(c.value, Constant::Str(_) | Constant::Bytes(_))
                    ) || matches!(b.left.as_ref(), Expr::JoinedStr(_))
                        || matches!(
                            b.right.as_ref(),
                            Expr::Dict(_) | Expr::Tuple(_) | Expr::List(_)
                        )
                        || matches!(
                            b.right.as_ref(),
                            Expr::Constant(c) if matches!(c.value, Constant::Str(_) | Constant::Bytes(_))
                        ));
                if op == BinOp::Div || (op == BinOp::Mod && !is_py_str_format_mod) {
                    self.func.safety_checks.push(SafetyCheck {
                        sink: SinkKind::DivNonZero,
                        target: rhs,
                        target_name: py_expr_ident(&b.right),
                        line,
                        path_conds: self.path_conds.clone(),
                    });
                }
                self.func
                    .push_node(RvsdgOp::Binary { op, lhs, rhs }, line, &self.path_conds)
            }
            Expr::BoolOp(b) => {
                let op = match b.op {
                    BoolOp::And => BinOp::And,
                    BoolOp::Or => BinOp::Or,
                };
                let mut acc = self.lower_expr(&b.values[0], env);
                for v in &b.values[1..] {
                    // Short-circuit path conditioning: `A or B` evaluates `B` only when `!A`;
                    // `A and B` evaluates `B` only when `A`. Merge any RHS env mutations (e.g.
                    // walrus `cond and (val := ...)`) back into `env` via `Gamma` so both taken
                    // and skipped paths remain exact.
                    let saved_eff = self.effect;
                    let mut rhs_env = env.clone();
                    self.path_conds.push(PathCond {
                        cond: acc,
                        negated: op == BinOp::Or,
                    });
                    let rhs = self.lower_expr(v, &mut rhs_env);
                    let rhs_eff = self.effect;
                    self.path_conds.pop();
                    let rhs_keys: Vec<String> = rhs_env
                        .keys()
                        .cloned()
                        .collect::<std::collections::BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    for k in rhs_keys {
                        let rv = rhs_env[&k];
                        if env.get(&k).copied() != Some(rv) {
                            let orig = env.get(&k).copied().unwrap_or_else(|| {
                                self.func.push_node(
                                    RvsdgOp::Const(ConstVal::Null),
                                    line,
                                    &self.path_conds,
                                )
                            });
                            let (then_val, else_val, then_effect, else_effect) = if op == BinOp::And
                            {
                                (rv, orig, rhs_eff, saved_eff)
                            } else {
                                (orig, rv, saved_eff, rhs_eff)
                            };
                            let g = self.func.push_node(
                                RvsdgOp::Gamma {
                                    cond: acc,
                                    then_val,
                                    else_val,
                                    then_effect,
                                    else_effect,
                                },
                                line,
                                &self.path_conds,
                            );
                            env.insert(k, g);
                        }
                    }
                    self.effect = if rhs_eff != saved_eff {
                        let unit = self.func.push_node(
                            RvsdgOp::Const(ConstVal::Null),
                            line,
                            &self.path_conds,
                        );
                        self.func.push_node(
                            RvsdgOp::Gamma {
                                cond: acc,
                                then_val: unit,
                                else_val: unit,
                                then_effect: if op == BinOp::And { rhs_eff } else { saved_eff },
                                else_effect: if op == BinOp::And { saved_eff } else { rhs_eff },
                            },
                            line,
                            &self.path_conds,
                        )
                    } else {
                        saved_eff
                    };
                    acc = self.func.push_node(
                        RvsdgOp::Binary { op, lhs: acc, rhs },
                        line,
                        &self.path_conds,
                    );
                }
                acc
            }
            Expr::Compare(c) => {
                let mut prev_expr = c.left.as_ref();
                let mut prev_node = self.lower_expr(prev_expr, env);
                if c.ops.is_empty() || c.comparators.is_empty() {
                    return prev_node;
                }
                let mut acc: Option<NodeId> = None;
                for (cmp_op, rhs_expr) in c.ops.iter().zip(c.comparators.iter()) {
                    let rhs_node = self.lower_expr(rhs_expr, env);
                    let lhs_is_none =
                        matches!(prev_expr, Expr::Constant(k) if matches!(k.value, Constant::None));
                    let rhs_is_none =
                        matches!(rhs_expr, Expr::Constant(k) if matches!(k.value, Constant::None));
                    let pair_node = match cmp_op {
                        CmpOp::Is if rhs_is_none => self.func.push_node(
                            RvsdgOp::Unary {
                                op: UnOp::IsNull,
                                arg: prev_node,
                            },
                            line,
                            &self.path_conds,
                        ),
                        CmpOp::Is if lhs_is_none => self.func.push_node(
                            RvsdgOp::Unary {
                                op: UnOp::IsNull,
                                arg: rhs_node,
                            },
                            line,
                            &self.path_conds,
                        ),
                        CmpOp::IsNot if rhs_is_none => self.func.push_node(
                            RvsdgOp::Unary {
                                op: UnOp::IsNotNull,
                                arg: prev_node,
                            },
                            line,
                            &self.path_conds,
                        ),
                        CmpOp::IsNot if lhs_is_none => self.func.push_node(
                            RvsdgOp::Unary {
                                op: UnOp::IsNotNull,
                                arg: rhs_node,
                            },
                            line,
                            &self.path_conds,
                        ),
                        other => {
                            let op = match other {
                                CmpOp::Eq | CmpOp::Is => BinOp::Eq,
                                CmpOp::NotEq | CmpOp::IsNot => BinOp::Ne,
                                CmpOp::Lt => BinOp::Lt,
                                CmpOp::LtE => BinOp::Le,
                                CmpOp::Gt => BinOp::Gt,
                                CmpOp::GtE => BinOp::Ge,
                                CmpOp::In => BinOp::In,
                                CmpOp::NotIn => BinOp::NotIn,
                            };
                            self.func.push_node(
                                RvsdgOp::Binary {
                                    op,
                                    lhs: prev_node,
                                    rhs: rhs_node,
                                },
                                line,
                                &self.path_conds,
                            )
                        }
                    };
                    acc = Some(match acc {
                        Some(existing) => self.func.push_node(
                            RvsdgOp::Binary {
                                op: BinOp::And,
                                lhs: existing,
                                rhs: pair_node,
                            },
                            line,
                            &self.path_conds,
                        ),
                        None => pair_node,
                    });
                    prev_expr = rhs_expr;
                    prev_node = rhs_node;
                }
                acc.unwrap_or(prev_node)
            }
            Expr::IfExp(i) => {
                let cond = self.lower_expr(&i.test, env);
                let saved_eff = self.effect;
                let mut then_env = env.clone();
                self.path_conds.push(PathCond {
                    cond,
                    negated: false,
                });
                let then_val = self.lower_expr(&i.body, &mut then_env);
                let then_eff = self.effect;
                self.path_conds.pop();
                let mut else_env = env.clone();
                self.effect = saved_eff;
                self.path_conds.push(PathCond {
                    cond,
                    negated: true,
                });
                let else_val = self.lower_expr(&i.orelse, &mut else_env);
                let else_eff = self.effect;
                self.path_conds.pop();
                let g = self.func.push_node(
                    RvsdgOp::Gamma {
                        cond,
                        then_val,
                        else_val,
                        then_effect: then_eff,
                        else_effect: else_eff,
                    },
                    line,
                    &self.path_conds,
                );
                let branch_keys: Vec<String> = then_env
                    .keys()
                    .chain(else_env.keys())
                    .cloned()
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .collect();
                for k in branch_keys {
                    let tv = then_env.get(&k).copied();
                    let ev = else_env.get(&k).copied();
                    if tv == ev && env.get(&k).copied() == tv {
                        continue;
                    }
                    let t_node = tv.unwrap_or_else(|| {
                        self.func
                            .push_node(RvsdgOp::Const(ConstVal::Null), line, &self.path_conds)
                    });
                    let e_node = ev.unwrap_or_else(|| {
                        self.func
                            .push_node(RvsdgOp::Const(ConstVal::Null), line, &self.path_conds)
                    });
                    let merged = if t_node == e_node {
                        t_node
                    } else {
                        self.func.push_node(
                            RvsdgOp::Gamma {
                                cond,
                                then_val: t_node,
                                else_val: e_node,
                                then_effect: then_eff,
                                else_effect: else_eff,
                            },
                            line,
                            &self.path_conds,
                        )
                    };
                    env.insert(k, merged);
                }
                if then_eff != saved_eff || else_eff != saved_eff {
                    self.effect = g;
                } else {
                    self.effect = saved_eff;
                }
                g
            }
            Expr::Dict(d) => {
                if d.keys.is_empty() {
                    return self.func.push_node(
                        RvsdgOp::Const(ConstVal::EmptyObj),
                        line,
                        &self.path_conds,
                    );
                }
                let mut fields = Vec::new();
                for (k, v) in d.keys.iter().zip(d.values.iter()) {
                    let vn = self.lower_expr(v, env);
                    let kname = match k {
                        Some(Expr::Constant(c)) => match &c.value {
                            Constant::Str(s) => s.clone(),
                            _ => "_dyn".to_string(),
                        },
                        _ => "_spread".to_string(),
                    };
                    fields.push((kname, vn));
                }
                self.func
                    .push_node(RvsdgOp::ObjPack { fields }, line, &self.path_conds)
            }
            Expr::Attribute(a) => {
                let base = self.lower_expr(&a.value, env);
                let target_name = py_expr_ident(&a.value);
                // Universal `object` dunder attributes (`None.__class__`, `__str__`, `__repr__`,
                // `__hash__`, etc.) exist on `NoneType` and never raise `AttributeError`.
                let is_universal_obj_attr = matches!(
                    a.attr.as_str(),
                    "__class__"
                        | "__str__"
                        | "__repr__"
                        | "__eq__"
                        | "__ne__"
                        | "__hash__"
                        | "__bool__"
                        | "__dir__"
                        | "__sizeof__"
                        | "__format__"
                );
                if target_name.as_deref() != Some("self")
                    && target_name.as_deref() != Some("cls")
                    && !is_universal_obj_attr
                {
                    self.func.safety_checks.push(SafetyCheck {
                        sink: SinkKind::DerefNonNull,
                        target: base,
                        target_name,
                        line,
                        path_conds: self.path_conds.clone(),
                    });
                }
                self.func.push_node(
                    RvsdgOp::ObjGet {
                        base,
                        field: a.attr.to_string(),
                        safe_default: false,
                    },
                    line,
                    &self.path_conds,
                )
            }
            Expr::Subscript(s) => {
                let base = self.lower_expr(&s.value, env);
                let base_ident = py_expr_ident(&s.value);
                let is_const_module_map = base_ident
                    .as_deref()
                    .is_some_and(|n| !env.contains_key(n) && self.const_map_keys.contains_key(n));
                if base_ident.as_deref() != Some("self")
                    && base_ident.as_deref() != Some("cls")
                    && !is_const_module_map
                {
                    self.func.safety_checks.push(SafetyCheck {
                        sink: SinkKind::DerefNonNull,
                        target: base,
                        target_name: base_ident.clone(),
                        line,
                        path_conds: self.path_conds.clone(),
                    });
                }
                match s.slice.as_ref() {
                    Expr::Slice(sl) => {
                        let start = sl.lower.as_deref().map(|e| self.lower_expr(e, env));
                        let end = sl.upper.as_deref().map(|e| self.lower_expr(e, env));
                        if let Some(end_id) = end {
                            self.func.safety_checks.push(SafetyCheck {
                                sink: SinkKind::IndexNonNeg,
                                target: end_id,
                                target_name: sl.upper.as_deref().and_then(py_expr_ident),
                                line,
                                path_conds: self.path_conds.clone(),
                            });
                        }
                        self.func.push_node(
                            RvsdgOp::Slice { base, start, end },
                            line,
                            &self.path_conds,
                        )
                    }
                    other => {
                        let index = self.lower_expr(other, env);
                        if let Some(map_name) = base_ident {
                            if matches!(eval_simple_py_const(other), ConstVal::Int(0)) {
                                self.func.safety_checks.push(SafetyCheck {
                                    sink: SinkKind::SeqNonEmpty,
                                    target: base,
                                    target_name: Some(map_name),
                                    line,
                                    path_conds: self.path_conds.clone(),
                                });
                            } else if !self.in_raw_keyerror_try && !env.contains_key(&map_name) {
                                let literal_key_proven = self
                                    .const_map_keys
                                    .get(&map_name)
                                    .is_some_and(|allowed| {
                                        let key_lits: Option<&Vec<String>> = match other {
                                            Expr::Attribute(a)
                                                if matches!(a.value.as_ref(), Expr::Name(n) if n.id.as_str() == "self") =>
                                            {
                                                self.class_literal_attrs.get(a.attr.as_str())
                                            }
                                            Expr::Name(n) => {
                                                self.var_literal_tags.get(n.id.as_str())
                                            }
                                            _ => None,
                                        };
                                        key_lits.is_some_and(|lits| {
                                            !lits.is_empty()
                                                && lits.iter().all(|k| allowed.contains(k))
                                        })
                                    });
                                if !literal_key_proven {
                                    self.func.safety_checks.push(SafetyCheck {
                                        sink: SinkKind::DictKeyPresent { map_name },
                                        target: index,
                                        target_name: py_expr_ident(other),
                                        line,
                                        path_conds: self.path_conds.clone(),
                                    });
                                }
                            }
                        }
                        self.func.push_node(
                            RvsdgOp::IndexGet { base, index },
                            line,
                            &self.path_conds,
                        )
                    }
                }
            }
            Expr::Call(c) => {
                let (callee, receiver) = match c.func.as_ref() {
                    Expr::Name(n) => {
                        let callee_var = env.get(n.id.as_str()).copied();
                        (n.id.to_string(), callee_var)
                    }
                    Expr::Attribute(a) => {
                        let recv = self.lower_expr(&a.value, env);
                        let rname = py_expr_ident(&a.value);
                        if rname.as_deref() != Some("self") && rname.as_deref() != Some("cls") {
                            self.func.safety_checks.push(SafetyCheck {
                                sink: SinkKind::DerefNonNull,
                                target: recv,
                                target_name: rname,
                                line,
                                path_conds: self.path_conds.clone(),
                            });
                        }
                        (a.attr.to_string(), Some(recv))
                    }
                    other => ("<call>".to_string(), Some(self.lower_expr(other, env))),
                };
                if callee == "len" && receiver.is_none() && c.args.len() == 1 {
                    let arg = self.lower_expr(&c.args[0], env);
                    return self.func.push_node(
                        RvsdgOp::Unary { op: UnOp::Len, arg },
                        line,
                        &self.path_conds,
                    );
                }
                let mut args: Vec<NodeId> = Vec::with_capacity(c.args.len());
                let mut kwargs: Vec<(String, NodeId)> = Vec::with_capacity(c.keywords.len());
                for a in &c.args {
                    let aid = self.lower_expr(a, env);
                    args.push(aid);
                    if matches!(a, Expr::Starred(_)) {
                        kwargs.push(("*".to_string(), aid));
                    }
                }
                for kw in &c.keywords {
                    let kname = kw
                        .arg
                        .as_ref()
                        .map(|a| a.to_string())
                        .unwrap_or_else(|| "**".to_string());
                    kwargs.push((kname, self.lower_expr(&kw.value, env)));
                }
                // Dict `.get("k")` lowers directly to safe `ObjGet` for deforestation,
                // ONLY when the call matches `dict.get(key[, default])` (<= 2 positional args,
                // no extra kwargs, non-URL key, and non-HTTP/DB/client receiver) so calls like
                // `requests.get("https://...", timeout=5, headers=h)` or `redis.get("k")` keep
                // their real `RvsdgOp::Call`, effect token, and kwargs!
                let is_dict_get_shape = args.len() <= 2
                    && (kwargs.is_empty()
                        || (args.len() == 1 && kwargs.len() == 1 && kwargs[0].0 == "default"));
                let receiver_is_io_client = match c.func.as_ref() {
                    Expr::Attribute(a) => is_py_io_or_client_get_receiver(&a.value),
                    _ => false,
                };
                if callee == "get"
                    && is_dict_get_shape
                    && !receiver_is_io_client
                    && let Some(recv) = receiver
                    && let Some(Expr::Constant(k)) = c.args.first()
                    && let Constant::Str(field) = &k.value
                    && !field.starts_with("http://")
                    && !field.starts_with("https://")
                    && !field.starts_with("ws://")
                    && !field.starts_with("wss://")
                    && !field.starts_with('/')
                {
                    let default_node = if args.len() >= 2 {
                        Some(args[1])
                    } else {
                        kwargs
                            .iter()
                            .find(|(kn, _)| kn == "default")
                            .map(|(_, v)| *v)
                    };
                    if let Some(def_id) = default_node
                        && !matches!(self.func.node(def_id).op, RvsdgOp::Const(ConstVal::Null))
                    {
                        let raw_get = self.func.push_node(
                            RvsdgOp::ObjGet {
                                base: recv,
                                field: field.clone(),
                                safe_default: true,
                            },
                            line,
                            &self.path_conds,
                        );
                        return self.func.push_node(
                            RvsdgOp::Binary {
                                op: BinOp::NullCoalesce,
                                lhs: raw_get,
                                rhs: def_id,
                            },
                            line,
                            &self.path_conds,
                        );
                    }
                    if !(self.in_keyerror_try && default_node.is_none()) {
                        return self.func.push_node(
                            RvsdgOp::ObjGet {
                                base: recv,
                                field: field.clone(),
                                safe_default: true,
                            },
                            line,
                            &self.path_conds,
                        );
                    }
                }
                let call_id = self.func.push_node(
                    RvsdgOp::Call {
                        callee: callee.clone(),
                        receiver,
                        args: args.clone(),
                        kwargs,
                        effect_in: self.effect,
                    },
                    line,
                    &self.path_conds,
                );
                // Track in-place collection mutation (`xs.append(v)` / `xs.extend(v)` / `xs.insert(...)` /
                // `d.update(...)` / `d.setdefault(...)` / `s.add(...)`) so a previously empty literal is
                // no longer proven permanently empty!
                if matches!(
                    callee.as_str(),
                    "append" | "extend" | "insert" | "add" | "update" | "setdefault"
                ) && let Expr::Attribute(a) = c.func.as_ref()
                    && let Expr::Name(n) = a.value.as_ref()
                    && env.contains_key(n.id.as_str())
                {
                    let elem = args.first().copied().unwrap_or(call_id);
                    let non_empty_seq = self.func.push_node(
                        RvsdgOp::ObjPack {
                            fields: vec![("0".to_string(), elem)],
                        },
                        line,
                        &self.path_conds,
                    );
                    env.insert(n.id.to_string(), non_empty_seq);
                }
                // Passing an empty collection literal variable (`xs = []`) into a non-pure helper
                // (`populate(xs)`) may mutate it in place — widen it so `xs[0]` isn't falsely proved empty.
                if !is_pure_py_builtin(&callee) {
                    for arg_expr in c.args.iter().chain(c.keywords.iter().map(|kw| &kw.value)) {
                        if let Expr::Name(n) = arg_expr
                            && let Some(&cur_id) = env.get(n.id.as_str())
                            && matches!(
                                self.func.node(cur_id).op,
                                RvsdgOp::Const(ConstVal::EmptyList | ConstVal::EmptyObj)
                            )
                        {
                            let widened = self.func.push_node(
                                RvsdgOp::Unknown(format!("mutated_arg:{}", n.id)),
                                line,
                                &self.path_conds,
                            );
                            env.insert(n.id.to_string(), widened);
                        }
                    }
                }
                // Track unmanaged resource/lock acquisition outside `with`/`async with`:
                // e.g. `lock.acquire()` or `conn = sqlite3.connect(...)` or `f = open(...)`.
                // Exclude in-memory PIL/Pillow `Image.open(...)`, `xarray.open(...)`,
                // and `webbrowser.open(url)` (launches a browser tab, returns `bool`, not a handle).
                let is_in_memory_image_open = callee == "open"
                    && matches!(
                        c.func.as_ref(),
                        Expr::Attribute(a) if matches!(
                            py_expr_ident(&a.value).as_deref(),
                            Some("Image" | "_Image" | "PIL" | "xr" | "xarray" | "webbrowser")
                        )
                    );
                if !self.in_with_context
                    && !is_in_memory_image_open
                    && ((callee == "acquire" && receiver.is_some())
                        || matches!(callee.as_str(), "open" | "connect" | "create_connection"))
                {
                    let res_target = if callee == "acquire" {
                        receiver.unwrap_or(call_id)
                    } else {
                        call_id
                    };
                    let res_name = match c.func.as_ref() {
                        Expr::Attribute(a) if callee == "acquire" => py_expr_ident(&a.value),
                        _ => Some(callee.clone()),
                    };
                    self.func.safety_checks.push(SafetyCheck {
                        sink: SinkKind::ResourceLeak {
                            acquire_callee: callee.clone(),
                            acquire_line: line,
                        },
                        target: res_target,
                        target_name: res_name,
                        line,
                        path_conds: self.path_conds.clone(),
                    });
                }
                if !is_pure_py_builtin(&callee) {
                    self.effect = call_id;
                }
                call_id
            }
            Expr::Await(a) => {
                let inner = self.lower_expr(&a.value, env);
                self.func.awaited_nodes.push(inner);
                inner
            }
            Expr::List(l) => {
                if l.elts.is_empty() {
                    return self.func.push_node(
                        RvsdgOp::Const(ConstVal::EmptyList),
                        line,
                        &self.path_conds,
                    );
                }
                let fields: Vec<(String, NodeId)> = l
                    .elts
                    .iter()
                    .enumerate()
                    .map(|(i, e)| (i.to_string(), self.lower_expr(e, env)))
                    .collect();
                self.func
                    .push_node(RvsdgOp::ObjPack { fields }, line, &self.path_conds)
            }
            Expr::Tuple(t) => {
                if t.elts.is_empty() {
                    return self.func.push_node(
                        RvsdgOp::Const(ConstVal::EmptyList),
                        line,
                        &self.path_conds,
                    );
                }
                let fields: Vec<(String, NodeId)> = t
                    .elts
                    .iter()
                    .enumerate()
                    .map(|(i, e)| (i.to_string(), self.lower_expr(e, env)))
                    .collect();
                self.func
                    .push_node(RvsdgOp::ObjPack { fields }, line, &self.path_conds)
            }
            Expr::JoinedStr(js) => {
                let mut parts = Vec::new();
                for (i, v) in js.values.iter().enumerate() {
                    parts.push((i.to_string(), self.lower_expr(v, env)));
                }
                self.func
                    .push_node(RvsdgOp::ObjPack { fields: parts }, line, &self.path_conds)
            }
            Expr::FormattedValue(fv) => self.lower_expr(&fv.value, env),
            Expr::ListComp(lc) => self.lower_py_comp(&lc.generators, &[&lc.elt], line, env),
            Expr::SetComp(sc) => self.lower_py_comp(&sc.generators, &[&sc.elt], line, env),
            Expr::GeneratorExp(ge) => self.lower_py_comp(&ge.generators, &[&ge.elt], line, env),
            Expr::DictComp(dc) => {
                self.lower_py_comp(&dc.generators, &[&dc.key, &dc.value], line, env)
            }
            Expr::Set(s) => {
                let fields: Vec<(String, NodeId)> = s
                    .elts
                    .iter()
                    .enumerate()
                    .map(|(i, e)| (i.to_string(), self.lower_expr(e, env)))
                    .collect();
                self.func
                    .push_node(RvsdgOp::ObjPack { fields }, line, &self.path_conds)
            }
            Expr::Lambda(lam) => {
                let mut local = env.clone();
                for a in lam
                    .args
                    .posonlyargs
                    .iter()
                    .chain(lam.args.args.iter())
                    .chain(lam.args.kwonlyargs.iter())
                {
                    let n = self.func.push_node(
                        RvsdgOp::Unknown(a.def.arg.to_string()),
                        line,
                        &self.path_conds,
                    );
                    local.insert(a.def.arg.to_string(), n);
                }
                if let Some(vararg) = &lam.args.vararg {
                    let n = self.func.push_node(
                        RvsdgOp::Unknown(vararg.arg.to_string()),
                        line,
                        &self.path_conds,
                    );
                    local.insert(vararg.arg.to_string(), n);
                }
                if let Some(kwarg) = &lam.args.kwarg {
                    let n = self.func.push_node(
                        RvsdgOp::Unknown(kwarg.arg.to_string()),
                        line,
                        &self.path_conds,
                    );
                    local.insert(kwarg.arg.to_string(), n);
                }
                let saved_pcs = self.path_conds.len();
                let saved_eff = self.effect;
                let cb_guard = self.func.push_node(
                    RvsdgOp::Unknown("closure_body".into()),
                    line,
                    &self.path_conds,
                );
                self.path_conds.push(PathCond {
                    cond: cb_guard,
                    negated: false,
                });
                let res = self.lower_expr(&lam.body, &mut local);
                self.path_conds.truncate(saved_pcs);
                self.effect = saved_eff;
                res
            }
            Expr::Yield(y) => {
                let emitted = y.value.as_deref().map(|e| self.lower_expr(e, env));
                self.effect = self.func.push_node(
                    RvsdgOp::Effect {
                        kind: EffectKind::IoOrGlobal,
                        args: emitted.into_iter().collect(),
                        effect_in: self.effect,
                    },
                    line,
                    &self.path_conds,
                );
                // `res = yield` evaluates to the value sent via `gen.send(...)`, never `None`!
                self.func.push_node(
                    RvsdgOp::Unknown("yield_recv".into()),
                    line,
                    &self.path_conds,
                )
            }
            Expr::YieldFrom(yf) => {
                let val = self.lower_expr(&yf.value, env);
                self.effect = self.func.push_node(
                    RvsdgOp::Effect {
                        kind: EffectKind::IoOrGlobal,
                        args: vec![val],
                        effect_in: self.effect,
                    },
                    line,
                    &self.path_conds,
                );
                self.func.push_node(
                    RvsdgOp::Unknown("yield_from_result".into()),
                    line,
                    &self.path_conds,
                )
            }
            Expr::NamedExpr(ne) => {
                let val = self.lower_expr(&ne.value, env);
                if let Expr::Name(n) = ne.target.as_ref() {
                    env.insert(n.id.to_string(), val);
                }
                val
            }
            Expr::Starred(st) => self.lower_expr(&st.value, env),
            _ => self
                .func
                .push_node(RvsdgOp::Unknown("expr".into()), line, &self.path_conds),
        }
    }

    fn lower_py_with(
        &mut self,
        items: &[rustpython_ast::WithItem],
        body: &[Stmt],
        range: rustpython_ast::text_size::TextRange,
        env: &mut HashMap<String, NodeId>,
    ) {
        let line = self.line_of(range);
        let mut is_suppress = false;
        for item in items {
            if py_expr_is_suppress_call(&item.context_expr) {
                is_suppress = true;
            }
            let prev_in_with = self.in_with_context;
            self.in_with_context = true;
            let ctx_val = self.lower_expr(&item.context_expr, env);
            self.in_with_context = prev_in_with;
            // `with cm():` / `async with cm():` consumes `cm()` via `__enter__`/`__aenter__`!
            self.func.awaited_nodes.push(ctx_val);
            if let Some(opt) = &item.optional_vars {
                // `with cm() as x:` binds `x` to `cm().__enter__()`, not to the raw context manager
                // wrapper return (prevents confusing nullable factory helpers with `__enter__` value).
                let entered = self.func.push_node(
                    RvsdgOp::Unknown(format!("ctx_entered_{}", ctx_val.0)),
                    line,
                    &self.path_conds,
                );
                self.bind_target(opt, entered, line, env);
            }
        }
        if is_suppress {
            // `with contextlib.suppress(...):` acts as a `try/except: pass` scope so derefs inside
            // never falsely dominate null-checks after the `with` block!
            let saved_pcs = self.path_conds.len();
            let pre_env = env.clone();
            let pre_eff = self.effect;
            let try_guard =
                self.func
                    .push_node(RvsdgOp::Unknown("try_body".into()), line, &self.path_conds);
            self.path_conds.push(PathCond {
                cond: try_guard,
                negated: false,
            });
            let mut body_env = pre_env.clone();
            self.lower_stmts(body, &mut body_env);
            let body_eff = self.effect;
            self.path_conds.truncate(saved_pcs);
            self.merge_py_branch_envs(
                vec![(body_env, body_eff), (pre_env, pre_eff)],
                try_guard,
                line,
                env,
            );
        } else {
            self.lower_stmts(body, env);
        }
    }

    fn lower_py_try(
        &mut self,
        range: rustpython_ast::text_size::TextRange,
        body: &[Stmt],
        handlers: &[rustpython_ast::ExceptHandler],
        orelse: &[Stmt],
        finalbody: &[Stmt],
        env: &mut HashMap<String, NodeId>,
    ) {
        let line = self.line_of(range);
        let saved_pcs = self.path_conds.len();
        let pre_env = env.clone();
        let pre_eff = self.effect;

        // Isolate `try` body under a synthetic scope guard so derefs inside `try`
        // never falsely dominate null-checks in `except`/`finally`! Only mark
        // `try_body` (caught) when at least one `except` handler exists — a bare
        // `try..finally` does not catch exceptions.
        let try_tag = if !handlers.is_empty() {
            "try_body"
        } else {
            "try_finally_body"
        };
        let try_guard =
            self.func
                .push_node(RvsdgOp::Unknown(try_tag.into()), line, &self.path_conds);
        self.path_conds.push(PathCond {
            cond: try_guard,
            negated: false,
        });
        let prev_keyerror_try = self.in_keyerror_try;
        let prev_raw_keyerror_try = self.in_raw_keyerror_try;
        let catches_keyerror = handlers.iter().any(py_handler_catches_keyerror);
        if catches_keyerror {
            self.in_raw_keyerror_try = true;
            if !py_stmts_have_subscript(body) {
                self.in_keyerror_try = true;
            }
        }
        let mut try_env = pre_env.clone();
        self.lower_stmts(body, &mut try_env);
        self.in_keyerror_try = prev_keyerror_try;
        self.in_raw_keyerror_try = prev_raw_keyerror_try;
        let try_eff = self.effect;
        let try_term = stmts_always_terminate(body);
        let try_env_snap = try_env.clone();
        let try_env_for_fin = if !finalbody.is_empty() && try_term {
            Some((try_env_snap.clone(), try_eff))
        } else {
            None
        };
        self.path_conds.truncate(saved_pcs);

        let mut surviving_envs: Vec<(HashMap<String, NodeId>, NodeId)> = Vec::new();
        if !try_term {
            if !orelse.is_empty() {
                let orelse_guard = self.func.push_node(
                    RvsdgOp::Unknown("try_orelse".into()),
                    line,
                    &self.path_conds,
                );
                self.path_conds.push(PathCond {
                    cond: orelse_guard,
                    negated: false,
                });
                self.lower_stmts(orelse, &mut try_env);
                let oe = self.effect;
                self.path_conds.truncate(saved_pcs);
                if !stmts_always_terminate(orelse) {
                    surviving_envs.push((try_env, oe));
                }
            } else {
                surviving_envs.push((try_env, try_eff));
            }
        }

        for h in handlers {
            let rustpython_ast::ExceptHandler::ExceptHandler(eh) = h;
            let hline = self.line_of(eh.range);
            let catch_guard = self.func.push_node(
                RvsdgOp::Unknown("except_body".into()),
                hline,
                &self.path_conds,
            );
            self.path_conds.push(PathCond {
                cond: catch_guard,
                negated: false,
            });
            let mut h_env = pre_env.clone();
            let partial_cond = self.func.push_node(
                RvsdgOp::Unknown(format!("try_partial_{}", self.func.nodes.len())),
                hline,
                &self.path_conds,
            );
            let mut try_keys: Vec<String> = try_env_snap.keys().cloned().collect();
            try_keys.sort();
            for k in try_keys {
                let tv = try_env_snap[&k];
                if pre_env.get(&k) != Some(&tv) {
                    let pv = pre_env.get(&k).copied().unwrap_or_else(|| {
                        self.func
                            .push_node(RvsdgOp::Const(ConstVal::Null), hline, &self.path_conds)
                    });
                    let g = self.func.push_node(
                        RvsdgOp::Gamma {
                            cond: partial_cond,
                            then_val: tv,
                            else_val: pv,
                            then_effect: try_eff,
                            else_effect: pre_eff,
                        },
                        hline,
                        &self.path_conds,
                    );
                    h_env.insert(k, g);
                }
            }
            self.effect = pre_eff;
            if let Some(name) = &eh.name {
                let ex = self.func.push_node(
                    RvsdgOp::Unknown(name.to_string()),
                    hline,
                    &self.path_conds,
                );
                h_env.insert(name.to_string(), ex);
            }
            self.lower_stmts(&eh.body, &mut h_env);
            let h_eff = self.effect;
            self.path_conds.truncate(saved_pcs);
            // Detect broad silent exception swallow (`except:` / `except Exception:`)
            // over an effectful `try` block with no logging/re-raise.
            if try_eff != pre_eff
                && py_except_is_broad(eh.type_.as_deref())
                && py_handler_is_silent(&eh.body)
            {
                let catch_kind = if eh.type_.is_none() {
                    "bare except:".to_string()
                } else {
                    "except Exception".to_string()
                };
                self.func.safety_checks.push(SafetyCheck {
                    sink: SinkKind::SilentExceptionSwallow {
                        try_line: line,
                        catch_kind,
                    },
                    target: try_guard,
                    target_name: Some("exception".to_string()),
                    line: hline,
                    path_conds: self.path_conds.clone(),
                });
            }
            if !stmts_always_terminate(&eh.body) {
                surviving_envs.push((h_env, h_eff));
            }
        }

        self.merge_py_branch_envs(surviving_envs, try_guard, line, env);
        if !finalbody.is_empty() {
            let fline = self.line_of(finalbody[0].range());
            if let Some((t_env, t_eff)) = try_env_for_fin {
                let cur_env = env.clone();
                let cur_eff = self.effect;
                self.merge_py_branch_envs(
                    vec![(t_env, t_eff), (cur_env, cur_eff)],
                    try_guard,
                    fline,
                    env,
                );
            }
            let fin_guard = self.func.push_node(
                RvsdgOp::Unknown("finally_body".into()),
                fline,
                &self.path_conds,
            );
            self.path_conds.push(PathCond {
                cond: fin_guard,
                negated: false,
            });
            self.lower_stmts(finalbody, env);
            self.path_conds.truncate(saved_pcs);
        }
    }

    fn lower_py_for(
        &mut self,
        iter: &Expr,
        target: &Expr,
        body: &[Stmt],
        orelse: &[Stmt],
        range: rustpython_ast::text_size::TextRange,
        env: &mut HashMap<String, NodeId>,
    ) {
        let line = self.line_of(range);
        let iter_node = self.lower_expr(iter, env);
        let eff_in = self.effect;
        self.widen_py_mutated_empty_collections(body, line, "loop_mutated", env);
        // Snapshot pre-loop env BEFORE widening loop-assigned constants so 0-iteration
        // pre-loop `None` / `-1` / `0` values survive the post-loop `Gamma` merge.
        let before_env = env.clone();
        self.widen_py_loop_assigned_consts(body, line, env);
        let saved_pcs = self.path_conds.len();
        // Guard the loop body with a synthetic loop condition so a `raise` inside a `for` loop
        // (which executes 0 times on an empty iterable) is never treated as an unconditional throw.
        let loop_guard =
            self.func
                .push_node(RvsdgOp::Unknown("for_body".into()), line, &self.path_conds);
        self.path_conds.push(PathCond {
            cond: loop_guard,
            negated: false,
        });
        let item =
            self.func
                .push_node(RvsdgOp::Unknown("loop_item".into()), line, &self.path_conds);
        self.bind_target(target, item, line, env);
        self.lower_stmts(body, env);
        self.path_conds.truncate(saved_pcs);
        let eff_out = self.effect;
        let body_env = env.clone();
        let body_end_line = body
            .last()
            .map(|s| self.end_line_of(s.range()))
            .unwrap_or(line)
            .max(line);
        self.merge_loop_exit_env(&before_env, env, iter_node, eff_in, eff_out, body_end_line);
        if !orelse.is_empty() {
            let orelse_guard =
                self.func
                    .push_node(RvsdgOp::Unknown("loop_else".into()), line, &self.path_conds);
            let mut orelse_env = env.clone();
            let saved_eff = self.effect;
            self.path_conds.push(PathCond {
                cond: orelse_guard,
                negated: false,
            });
            self.lower_stmts(orelse, &mut orelse_env);
            let orelse_eff = self.effect;
            self.path_conds.truncate(saved_pcs);
            if stmts_always_exit_fn(orelse) {
                // `for ... else: return/raise` guarantees the loop exited via `break` in `body`.
                *env = body_env;
                self.effect = eff_out;
            } else {
                self.merge_py_branch_envs(
                    vec![(env.clone(), saved_eff), (orelse_env, orelse_eff)],
                    orelse_guard,
                    line,
                    env,
                );
            }
        }
        self.effect = self.func.push_node(
            RvsdgOp::Theta {
                cond: iter_node,
                init_val: item,
                body_val: item,
                effect_in: eff_in,
                effect_out: eff_out,
            },
            line,
            &self.path_conds,
        );
    }

    fn widen_py_mutated_empty_collections(
        &mut self,
        stmts: &[Stmt],
        line: usize,
        tag: &str,
        env: &mut HashMap<String, NodeId>,
    ) {
        let empty_vars: HashSet<String> = env
            .iter()
            .filter(|&(_, &id)| {
                matches!(
                    self.func.node(id).op,
                    RvsdgOp::Const(ConstVal::EmptyList | ConstVal::EmptyObj)
                )
            })
            .map(|(k, _)| k.clone())
            .collect();
        if empty_vars.is_empty() {
            return;
        }
        let mutated = collect_py_mutated_collections(stmts, &empty_vars);
        for name in mutated {
            let widened = self.func.push_node(
                RvsdgOp::Unknown(format!("{tag}:{name}")),
                line,
                &self.path_conds,
            );
            env.insert(name, widened);
        }
    }

    fn widen_py_loop_assigned_consts(
        &mut self,
        stmts: &[Stmt],
        line: usize,
        env: &mut HashMap<String, NodeId>,
    ) {
        let const_vars: HashSet<String> = env
            .iter()
            .filter(|&(_, &id)| {
                matches!(
                    self.func.node(id).op,
                    RvsdgOp::Const(
                        ConstVal::Bool(_) | ConstVal::Str(_) | ConstVal::Null | ConstVal::Int(_)
                    )
                )
            })
            .map(|(k, _)| k.clone())
            .collect();
        if const_vars.is_empty() {
            return;
        }
        let mut assigned = HashSet::new();
        collect_py_assigned_names(stmts, &const_vars, &mut assigned);
        for name in assigned {
            let widened = if let Some(&prev_id) = env.get(&name)
                && let RvsdgOp::Const(ConstVal::Bool(b)) = self.func.node(prev_id).op
            {
                // Preserve boolean domain (`Gamma(loop_backedge, !b, b)`) so B1 boolean-flag
                // analysis still tracks it while S2 no longer sees a loop-invariant constant!
                let cond = self.func.push_node(
                    RvsdgOp::Unknown("loop_backedge".into()),
                    line,
                    &self.path_conds,
                );
                let flipped =
                    self.func
                        .push_node(RvsdgOp::Const(ConstVal::Bool(!b)), line, &self.path_conds);
                self.func.push_node(
                    RvsdgOp::Gamma {
                        cond,
                        then_val: flipped,
                        else_val: prev_id,
                        then_effect: self.effect,
                        else_effect: self.effect,
                    },
                    line,
                    &self.path_conds,
                )
            } else {
                self.func.push_node(
                    RvsdgOp::Unknown(format!("loop_var:{name}")),
                    line,
                    &self.path_conds,
                )
            };
            env.insert(name, widened);
        }
    }

    fn merge_loop_exit_env(
        &mut self,
        before: &HashMap<String, NodeId>,
        after: &mut HashMap<String, NodeId>,
        cond: NodeId,
        eff_in: NodeId,
        eff_out: NodeId,
        line: usize,
    ) {
        super::merge_loop_exit_env(
            self.func,
            &self.path_conds,
            before,
            after,
            cond,
            eff_in,
            eff_out,
            line,
        );
    }

    fn lower_py_comp(
        &mut self,
        generators: &[rustpython_ast::Comprehension],
        elts: &[&Expr],
        line: usize,
        env: &HashMap<String, NodeId>,
    ) -> NodeId {
        let mut local = env.clone();
        let saved_pcs = self.path_conds.len();
        let mut fields = Vec::new();
        for (gi, g) in generators.iter().enumerate() {
            let iter_id = self.lower_expr(&g.iter, &mut local);
            fields.push((format!("iter_{gi}"), iter_id));
            let item =
                self.func
                    .push_node(RvsdgOp::Unknown("comp_item".into()), line, &self.path_conds);
            self.bind_target(&g.target, item, line, &mut local);
            for (ii, cond) in g.ifs.iter().enumerate() {
                let cid = self.lower_expr(cond, &mut local);
                fields.push((format!("if_{gi}_{ii}"), cid));
                self.path_conds.push(PathCond {
                    cond: cid,
                    negated: false,
                });
            }
        }
        for (ei, e) in elts.iter().enumerate() {
            let eid = self.lower_expr(e, &mut local);
            fields.push((format!("elt_{ei}"), eid));
        }
        self.path_conds.truncate(saved_pcs);
        self.func
            .push_node(RvsdgOp::ObjPack { fields }, line, &self.path_conds)
    }

    fn merge_py_branch_envs(
        &mut self,
        branches: Vec<(HashMap<String, NodeId>, NodeId)>,
        cond: NodeId,
        line: usize,
        env: &mut HashMap<String, NodeId>,
    ) {
        let mut iter = branches.into_iter();
        let Some((mut acc_env, mut acc_eff)) = iter.next() else {
            return;
        };
        for (b_env, b_eff) in iter {
            // Allocate a globally unique opaque predicate tied to `cond` (preserving control
            // dependence for S2 `param_interferes`) via `BinOp::Other` so `>= 3` match/except
            // branches and outer guards on `subj` (e.g. `if k: match k:`) never collapse branches.
            let tag = self.func.push_node(
                RvsdgOp::Unknown(format!("branch_merge_{}", self.func.nodes.len())),
                line,
                &self.path_conds,
            );
            let merge_cond = self.func.push_node(
                RvsdgOp::Binary {
                    op: BinOp::Other,
                    lhs: cond,
                    rhs: tag,
                },
                line,
                &self.path_conds,
            );
            let keys: Vec<String> = acc_env
                .keys()
                .chain(b_env.keys())
                .cloned()
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            for k in keys {
                match (acc_env.get(&k).copied(), b_env.get(&k).copied()) {
                    (Some(a), Some(b)) if a != b => {
                        let g = self.func.push_node(
                            RvsdgOp::Gamma {
                                cond: merge_cond,
                                then_val: a,
                                else_val: b,
                                then_effect: acc_eff,
                                else_effect: b_eff,
                            },
                            line,
                            &self.path_conds,
                        );
                        acc_env.insert(k, g);
                    }
                    (None, Some(b)) => {
                        acc_env.insert(k, b);
                    }
                    _ => {}
                }
            }
            if acc_eff != b_eff {
                let unit =
                    self.func
                        .push_node(RvsdgOp::Const(ConstVal::Null), line, &self.path_conds);
                acc_eff = self.func.push_node(
                    RvsdgOp::Gamma {
                        cond: merge_cond,
                        then_val: unit,
                        else_val: unit,
                        then_effect: acc_eff,
                        else_effect: b_eff,
                    },
                    line,
                    &self.path_conds,
                );
            }
        }
        *env = acc_env;
        self.effect = acc_eff;
    }
}

fn find_single_py_break_guard(stmts: &[Stmt]) -> Option<&Expr> {
    let mut guards: Vec<&Expr> = Vec::new();
    let mut other_break = false;
    fn scan<'a>(stmts: &'a [Stmt], guards: &mut Vec<&'a Expr>, other_break: &mut bool) {
        for s in stmts {
            match s {
                Stmt::Break(_) => *other_break = true,
                Stmt::If(i) => {
                    let body_breaks = i.body.last().is_some_and(|st| matches!(st, Stmt::Break(_)));
                    if body_breaks && i.orelse.is_empty() {
                        guards.push(&i.test);
                    } else {
                        scan(&i.body, guards, other_break);
                        scan(&i.orelse, guards, other_break);
                    }
                }
                Stmt::Try(t) => {
                    scan(&t.body, guards, other_break);
                    scan(&t.orelse, guards, other_break);
                    for h in &t.handlers {
                        let rustpython_ast::ExceptHandler::ExceptHandler(eh) = h;
                        scan(&eh.body, guards, other_break);
                    }
                }
                Stmt::With(w) => scan(&w.body, guards, other_break),
                Stmt::AsyncWith(w) => scan(&w.body, guards, other_break),
                _ => {}
            }
        }
    }
    scan(stmts, &mut guards, &mut other_break);
    if !other_break && guards.len() == 1 {
        Some(guards[0])
    } else {
        None
    }
}

fn collect_py_mutated_collections(
    stmts: &[Stmt],
    candidates: &HashSet<String>,
) -> std::collections::BTreeSet<String> {
    struct MutCollector<'a> {
        candidates: &'a HashSet<String>,
        mutated: std::collections::BTreeSet<String>,
        depth: u16,
    }
    impl rustpython_ast::Visitor for MutCollector<'_> {
        fn visit_stmt(&mut self, node: Stmt) {
            if self.depth >= MAX_LOWER_DEPTH {
                return;
            }
            self.depth += 1;
            self.generic_visit_stmt(node);
            self.depth -= 1;
        }
        fn visit_expr(&mut self, node: Expr) {
            if self.depth >= MAX_LOWER_DEPTH {
                return;
            }
            self.depth += 1;
            self.generic_visit_expr(node);
            self.depth -= 1;
        }
        fn visit_pattern(&mut self, node: rustpython_ast::Pattern) {
            if self.depth >= MAX_LOWER_DEPTH {
                return;
            }
            self.depth += 1;
            self.generic_visit_pattern(node);
            self.depth -= 1;
        }
        fn visit_expr_call(&mut self, node: rustpython_ast::ExprCall) {
            let callee_name = match node.func.as_ref() {
                Expr::Name(n) => n.id.as_str(),
                Expr::Attribute(a) => {
                    if let Expr::Name(n) = a.value.as_ref()
                        && self.candidates.contains(n.id.as_str())
                        && matches!(
                            a.attr.as_str(),
                            "append" | "extend" | "insert" | "add" | "update" | "setdefault"
                        )
                    {
                        self.mutated.insert(n.id.to_string());
                    }
                    a.attr.as_str()
                }
                _ => "",
            };
            if !is_pure_py_builtin(callee_name) {
                for arg in node
                    .args
                    .iter()
                    .chain(node.keywords.iter().map(|kw| &kw.value))
                {
                    if let Expr::Name(n) = arg
                        && self.candidates.contains(n.id.as_str())
                    {
                        self.mutated.insert(n.id.to_string());
                    }
                }
            }
            self.generic_visit_expr_call(node);
        }
        fn visit_stmt_assign(&mut self, node: rustpython_ast::StmtAssign) {
            for target in &node.targets {
                if let Expr::Subscript(sub) = target
                    && let Expr::Name(n) = sub.value.as_ref()
                    && self.candidates.contains(n.id.as_str())
                {
                    self.mutated.insert(n.id.to_string());
                }
            }
            self.generic_visit_stmt_assign(node);
        }
    }
    let mut collector = MutCollector {
        candidates,
        mutated: std::collections::BTreeSet::new(),
        depth: 0,
    };
    for s in stmts {
        rustpython_ast::Visitor::visit_stmt(&mut collector, s.clone());
    }
    collector.mutated
}

fn collect_py_assigned_names(
    stmts: &[Stmt],
    candidates: &HashSet<String>,
    out: &mut HashSet<String>,
) {
    collect_py_assigned_names_depth(stmts, candidates, out, 0);
}

fn collect_py_assigned_names_depth(
    stmts: &[Stmt],
    candidates: &HashSet<String>,
    out: &mut HashSet<String>,
    depth: u16,
) {
    if depth >= MAX_LOWER_DEPTH {
        return;
    }
    let next = depth + 1;
    fn record_target(
        target: &Expr,
        candidates: &HashSet<String>,
        out: &mut HashSet<String>,
        depth: u16,
    ) {
        if depth >= MAX_LOWER_DEPTH {
            return;
        }
        let next = depth + 1;
        match target {
            Expr::Name(n) if candidates.contains(n.id.as_str()) => {
                out.insert(n.id.to_string());
            }
            Expr::Tuple(t) => {
                for elt in &t.elts {
                    record_target(elt, candidates, out, next);
                }
            }
            Expr::List(l) => {
                for elt in &l.elts {
                    record_target(elt, candidates, out, next);
                }
            }
            Expr::Starred(s) => record_target(&s.value, candidates, out, next),
            _ => {}
        }
    }
    for s in stmts {
        match s {
            Stmt::Assign(a) => {
                for t in &a.targets {
                    record_target(t, candidates, out, next);
                }
            }
            Stmt::AnnAssign(a) if a.value.is_some() => {
                record_target(&a.target, candidates, out, next);
            }
            Stmt::AugAssign(a) => {
                record_target(&a.target, candidates, out, next);
            }
            Stmt::If(i) => {
                collect_py_assigned_names_depth(&i.body, candidates, out, next);
                collect_py_assigned_names_depth(&i.orelse, candidates, out, next);
            }
            Stmt::For(f) => {
                record_target(&f.target, candidates, out, next);
                collect_py_assigned_names_depth(&f.body, candidates, out, next);
                collect_py_assigned_names_depth(&f.orelse, candidates, out, next);
            }
            Stmt::AsyncFor(f) => {
                record_target(&f.target, candidates, out, next);
                collect_py_assigned_names_depth(&f.body, candidates, out, next);
                collect_py_assigned_names_depth(&f.orelse, candidates, out, next);
            }
            Stmt::While(w) => {
                collect_py_assigned_names_depth(&w.body, candidates, out, next);
                collect_py_assigned_names_depth(&w.orelse, candidates, out, next);
            }
            Stmt::Try(t) => {
                collect_py_assigned_names_depth(&t.body, candidates, out, next);
                collect_py_assigned_names_depth(&t.orelse, candidates, out, next);
                collect_py_assigned_names_depth(&t.finalbody, candidates, out, next);
                for h in &t.handlers {
                    let rustpython_ast::ExceptHandler::ExceptHandler(eh) = h;
                    collect_py_assigned_names_depth(&eh.body, candidates, out, next);
                }
            }
            Stmt::With(w) => collect_py_assigned_names_depth(&w.body, candidates, out, next),
            Stmt::AsyncWith(w) => collect_py_assigned_names_depth(&w.body, candidates, out, next),
            _ => {}
        }
    }
}

fn collect_py_captured_env_nodes(
    stmts: &[Stmt],
    env: &HashMap<String, NodeId>,
) -> Vec<(String, NodeId)> {
    struct NameCollector<'a> {
        env: &'a HashMap<String, NodeId>,
        found: std::collections::BTreeMap<String, NodeId>,
        depth: u16,
    }
    impl rustpython_ast::Visitor for NameCollector<'_> {
        fn visit_stmt(&mut self, node: Stmt) {
            if self.depth >= MAX_LOWER_DEPTH {
                return;
            }
            self.depth += 1;
            self.generic_visit_stmt(node);
            self.depth -= 1;
        }
        fn visit_expr(&mut self, node: Expr) {
            if self.depth >= MAX_LOWER_DEPTH {
                return;
            }
            self.depth += 1;
            self.generic_visit_expr(node);
            self.depth -= 1;
        }
        fn visit_pattern(&mut self, node: rustpython_ast::Pattern) {
            if self.depth >= MAX_LOWER_DEPTH {
                return;
            }
            self.depth += 1;
            self.generic_visit_pattern(node);
            self.depth -= 1;
        }
        fn visit_expr_name(&mut self, node: rustpython_ast::ExprName) {
            if let Some(&id) = self.env.get(node.id.as_str()) {
                self.found.insert(node.id.to_string(), id);
            }
        }
    }
    let mut collector = NameCollector {
        env,
        found: std::collections::BTreeMap::new(),
        depth: 0,
    };
    for s in stmts {
        rustpython_ast::Visitor::visit_stmt(&mut collector, s.clone());
    }
    collector.found.into_iter().collect()
}

fn py_expr_ident(expr: &Expr) -> Option<String> {
    fn rec(expr: &Expr, depth: u16) -> Option<String> {
        if depth >= MAX_LOWER_DEPTH {
            return None;
        }
        match expr {
            Expr::Name(n) => Some(n.id.to_string()),
            Expr::Attribute(a) => rec(&a.value, depth + 1).map(|b| format!("{b}.{}", a.attr)),
            _ => None,
        }
    }
    rec(expr, 0)
}

fn map_py_binop(op: Operator) -> BinOp {
    match op {
        Operator::Add => BinOp::Add,
        Operator::Sub => BinOp::Sub,
        Operator::Mult => BinOp::Mul,
        Operator::Div | Operator::FloorDiv => BinOp::Div,
        Operator::Mod => BinOp::Mod,
        Operator::BitAnd => BinOp::BitAnd,
        Operator::BitOr => BinOp::BitOr,
        Operator::BitXor => BinOp::BitXor,
        Operator::LShift => BinOp::Shl,
        Operator::RShift => BinOp::Shr,
        Operator::Pow => BinOp::Pow,
        _ => BinOp::Other,
    }
}

fn py_expr_is_suppress_call(expr: &Expr) -> bool {
    if let Expr::Call(c) = expr {
        return match c.func.as_ref() {
            Expr::Name(n) => n.id.as_str() == "suppress",
            Expr::Attribute(a) => a.attr.as_str() == "suppress",
            _ => false,
        };
    }
    false
}

fn stmts_always_terminate(stmts: &[Stmt]) -> bool {
    fn stmt_terminates(s: &Stmt, depth: u8) -> bool {
        if depth > 16 {
            return false;
        }
        match s {
            Stmt::Return(_) | Stmt::Raise(_) | Stmt::Continue(_) | Stmt::Break(_) => true,
            Stmt::If(i) => {
                !i.orelse.is_empty()
                    && stmts_term(&i.body, depth + 1)
                    && stmts_term(&i.orelse, depth + 1)
            }
            // `with contextlib.suppress(...):` catches exceptions and falls through past the block
            // (semantically `try: ... except ...: pass`), so a later `return` is not guaranteed.
            Stmt::With(w) => {
                if w.items
                    .iter()
                    .any(|it| py_expr_is_suppress_call(&it.context_expr))
                {
                    false
                } else {
                    stmts_term(&w.body, depth + 1)
                }
            }
            Stmt::AsyncWith(w) => {
                if w.items
                    .iter()
                    .any(|it| py_expr_is_suppress_call(&it.context_expr))
                {
                    false
                } else {
                    stmts_term(&w.body, depth + 1)
                }
            }
            Stmt::Try(t) => {
                stmts_term(&t.finalbody, depth + 1)
                    || ((stmts_term(&t.body, depth + 1) || stmts_term(&t.orelse, depth + 1))
                        && t.handlers.iter().all(|h| {
                            let rustpython_ast::ExceptHandler::ExceptHandler(eh) = h;
                            stmts_term(&eh.body, depth + 1)
                        }))
            }
            Stmt::TryStar(t) => {
                stmts_term(&t.finalbody, depth + 1)
                    || ((stmts_term(&t.body, depth + 1) || stmts_term(&t.orelse, depth + 1))
                        && t.handlers.iter().all(|h| {
                            let rustpython_ast::ExceptHandler::ExceptHandler(eh) = h;
                            stmts_term(&eh.body, depth + 1)
                        }))
            }
            Stmt::Match(m) => {
                let has_wildcard = m.cases.iter().any(|c| {
                    c.guard.is_none()
                        && matches!(
                            &c.pattern,
                            rustpython_ast::Pattern::MatchAs(ma) if ma.pattern.is_none()
                        )
                });
                has_wildcard && m.cases.iter().all(|c| stmts_term(&c.body, depth + 1))
            }
            _ => false,
        }
    }
    fn stmts_term(stmts: &[Stmt], depth: u8) -> bool {
        stmts.iter().any(|s| stmt_terminates(s, depth))
    }
    stmts_term(stmts, 0)
}

fn stmts_always_exit_fn(stmts: &[Stmt]) -> bool {
    fn stmt_exits(s: &Stmt, depth: u8) -> bool {
        if depth > 16 {
            return false;
        }
        match s {
            Stmt::Return(_) | Stmt::Raise(_) => true,
            Stmt::If(i) => {
                !i.orelse.is_empty()
                    && stmts_exit(&i.body, depth + 1)
                    && stmts_exit(&i.orelse, depth + 1)
            }
            Stmt::With(w) => {
                if w.items
                    .iter()
                    .any(|it| py_expr_is_suppress_call(&it.context_expr))
                {
                    false
                } else {
                    stmts_exit(&w.body, depth + 1)
                }
            }
            Stmt::AsyncWith(w) => {
                if w.items
                    .iter()
                    .any(|it| py_expr_is_suppress_call(&it.context_expr))
                {
                    false
                } else {
                    stmts_exit(&w.body, depth + 1)
                }
            }
            Stmt::Try(t) => {
                stmts_exit(&t.finalbody, depth + 1)
                    || ((stmts_exit(&t.body, depth + 1) || stmts_exit(&t.orelse, depth + 1))
                        && t.handlers.iter().all(|h| {
                            let rustpython_ast::ExceptHandler::ExceptHandler(eh) = h;
                            stmts_exit(&eh.body, depth + 1)
                        }))
            }
            Stmt::TryStar(t) => {
                stmts_exit(&t.finalbody, depth + 1)
                    || ((stmts_exit(&t.body, depth + 1) || stmts_exit(&t.orelse, depth + 1))
                        && t.handlers.iter().all(|h| {
                            let rustpython_ast::ExceptHandler::ExceptHandler(eh) = h;
                            stmts_exit(&eh.body, depth + 1)
                        }))
            }
            _ => false,
        }
    }
    fn stmts_exit(stmts: &[Stmt], depth: u8) -> bool {
        stmts.iter().any(|s| stmt_exits(s, depth))
    }
    stmts_exit(stmts, 0)
}

fn py_except_is_broad(ty: Option<&Expr>) -> bool {
    match ty {
        None => true,
        Some(Expr::Name(n)) => matches!(n.id.as_str(), "Exception" | "BaseException"),
        Some(Expr::Tuple(t)) => t.elts.iter().any(|e| py_except_is_broad(Some(e))),
        _ => false,
    }
}

fn py_handler_is_silent(stmts: &[Stmt]) -> bool {
    if stmts.is_empty() {
        return true;
    }
    let has_raise_or_log = stmts.iter().any(py_stmt_raises_or_logs);
    if has_raise_or_log {
        return false;
    }
    stmts.iter().all(|s| match s {
        Stmt::Pass(_) | Stmt::Continue(_) | Stmt::Break(_) => true,
        Stmt::Return(r) => match r.value.as_deref() {
            None => true,
            Some(e) => {
                matches!(
                    eval_simple_py_const(e),
                    ConstVal::Null
                        | ConstVal::Bool(false)
                        | ConstVal::EmptyList
                        | ConstVal::EmptyObj
                ) || matches!(eval_simple_py_const(e), ConstVal::Str(s) if s.is_empty())
            }
        },
        Stmt::Assign(a) => matches!(
            eval_simple_py_const(&a.value),
            ConstVal::Null | ConstVal::Bool(false) | ConstVal::EmptyList | ConstVal::EmptyObj
        ),
        _ => false,
    })
}

fn py_stmt_raises_or_logs(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Raise(_) => true,
        Stmt::Expr(e) => py_expr_is_log_or_notify(&e.value),
        Stmt::If(i) => {
            i.body.iter().any(py_stmt_raises_or_logs) || i.orelse.iter().any(py_stmt_raises_or_logs)
        }
        _ => false,
    }
}

fn py_expr_is_log_or_notify(expr: &Expr) -> bool {
    match expr {
        Expr::Call(c) => {
            let name = match c.func.as_ref() {
                Expr::Name(n) => n.id.as_str(),
                Expr::Attribute(a) => a.attr.as_str(),
                _ => "",
            };
            matches!(
                name,
                "debug"
                    | "info"
                    | "warn"
                    | "warning"
                    | "error"
                    | "exception"
                    | "critical"
                    | "log"
                    | "print"
                    | "capture_exception"
                    | "report"
                    | "record"
                    | "emit"
                    | "fail"
                    | "append"
            )
        }
        Expr::Await(a) => py_expr_is_log_or_notify(&a.value),
        _ => false,
    }
}

fn is_pure_py_builtin(name: &str) -> bool {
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
    )
}
