//! Pure-Rust TypeScript/JavaScript AST (`oxc_parser`) -> Mini-RVSDG lowerer.

use super::{
    BinOp, ConstVal, EffectKind, FileIr, ImportBinding, NodeId, PathCond, RegexLiteralFact,
    RvsdgFunction, RvsdgOp, SafetyCheck, SinkKind, TypeSchemaFact, UnOp, ValueSetFact, line_starts,
    offset_to_line,
};
use oxc_ast::Visit;
use oxc_ast::ast::{
    Argument, ArrayExpression, AssignmentTarget, BindingPatternKind, ClassElement, Declaration,
    ExportNamedDeclaration, Expression, FormalParameters, Function, FunctionBody,
    ImportDeclarationSpecifier, MemberExpression, NewExpression, ObjectPropertyKind, PropertyKey,
    RegExpLiteral, Statement, TSInterfaceDeclaration, TSLiteral, TSSignature, TSType,
    TSTypeAliasDeclaration, TSUnionType, VariableDeclarator,
};
use oxc_ast::visit::walk;
use oxc_span::{GetSpan, SourceType};
use oxc_syntax::operator::{BinaryOperator, LogicalOperator, UnaryOperator};
use std::collections::HashMap;
use std::path::Path;

pub(crate) fn lower_ts_file(file_path: &str, source: &str) -> Option<FileIr> {
    let source_type = SourceType::from_path(Path::new(file_path))
        .unwrap_or_else(|_| SourceType::default().with_typescript(true));
    let allocator = oxc_allocator::Allocator::default();
    let parsed = oxc_parser::Parser::new(&allocator, source, source_type).parse();
    if parsed.panicked || (!parsed.errors.is_empty() && parsed.program.body.is_empty()) {
        return None;
    }
    let starts = line_starts(source);
    let language = if source_type.is_typescript() {
        "typescript"
    } else {
        "javascript"
    };

    let mut imports = Vec::new();
    let mut exports = Vec::new();
    let mut functions = Vec::new();
    let mut const_map_keys = HashMap::new();
    let mut module_consts: HashMap<String, ConstVal> = HashMap::new();
    let mut class_nonnull_fields: HashMap<String, Vec<String>> = HashMap::new();

    // Pre-collect module-level scalar `const` declarations (`const MAX_COLS = 78`) so functions
    // resolve them as exact constants rather than unknown intervals.
    for stmt in &parsed.program.body {
        let decl_opt = match stmt {
            Statement::ExportNamedDeclaration(exp) => exp.declaration.as_ref(),
            other => other.as_declaration(),
        };
        if let Some(Declaration::VariableDeclaration(vd)) = decl_opt
            && vd.kind == oxc_ast::ast::VariableDeclarationKind::Const
        {
            for d in &vd.declarations {
                if let BindingPatternKind::BindingIdentifier(id) = &d.id.kind
                    && let Some(init) = &d.init
                {
                    let cv = eval_simple_ts_const(init);
                    if matches!(cv, ConstVal::Int(_) | ConstVal::Bool(_) | ConstVal::Str(_)) {
                        module_consts.insert(id.name.to_string(), cv);
                    }
                }
            }
        }
    }

    for stmt in &parsed.program.body {
        lower_top_stmt(
            stmt,
            file_path,
            language,
            &starts,
            false,
            &module_consts,
            &mut imports,
            &mut exports,
            &mut functions,
            &mut const_map_keys,
            &mut class_nonnull_fields,
        );
    }

    let mut value_sets = Vec::new();
    let mut regex_literals = Vec::new();
    let mut type_schemas = Vec::new();
    {
        let mut collector = TsKnowledgeCollector {
            starts: &starts,
            in_export: false,
            owner_stack: vec!["<module>".to_string()],
            value_sets: &mut value_sets,
            regex_literals: &mut regex_literals,
            type_schemas: &mut type_schemas,
            depth: 0,
        };
        collector.visit_program(&parsed.program);
    }

    Some(FileIr {
        file_path: file_path.to_string(),
        language: language.to_string(),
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

struct TsKnowledgeCollector<'s> {
    starts: &'s [usize],
    in_export: bool,
    owner_stack: Vec<String>,
    value_sets: &'s mut Vec<ValueSetFact>,
    regex_literals: &'s mut Vec<RegexLiteralFact>,
    type_schemas: &'s mut Vec<TypeSchemaFact>,
    depth: u16,
}

impl<'s> TsKnowledgeCollector<'s> {
    fn cur_owner(&self) -> String {
        self.owner_stack
            .last()
            .cloned()
            .unwrap_or_else(|| "<module>".to_string())
    }

    fn prop_key_name(key: &PropertyKey<'_>) -> Option<String> {
        match key {
            PropertyKey::StaticIdentifier(id) => Some(id.name.to_string()),
            PropertyKey::StringLiteral(s) => Some(s.value.to_string()),
            _ => None,
        }
    }

    fn record_ts_schema(
        &mut self,
        name: String,
        exported: bool,
        sigs: &[TSSignature<'_>],
        span: oxc_span::Span,
    ) {
        let mut fields = std::collections::BTreeSet::<String>::new();
        for sig in sigs {
            if let TSSignature::TSPropertySignature(prop) = sig
                && let Some(fname) = Self::prop_key_name(&prop.key)
            {
                fields.insert(fname);
            }
        }
        if fields.len() >= 4 {
            let line = offset_to_line(self.starts, span.start as usize);
            let end_line = offset_to_line(self.starts, span.end as usize).max(line);
            self.type_schemas.push(TypeSchemaFact {
                name,
                exported,
                fields: fields.into_iter().collect(),
                line,
                end_line,
            });
        }
    }
}

impl<'a> Visit<'a> for TsKnowledgeCollector<'_> {
    fn visit_export_named_declaration(&mut self, decl: &ExportNamedDeclaration<'a>) {
        let prev = self.in_export;
        self.in_export = true;
        walk::walk_export_named_declaration(self, decl);
        self.in_export = prev;
    }

    fn visit_variable_declarator(&mut self, decl: &VariableDeclarator<'a>) {
        let pushed = if let BindingPatternKind::BindingIdentifier(id) = &decl.id.kind {
            self.owner_stack.push(id.name.to_string());
            true
        } else {
            false
        };
        walk::walk_variable_declarator(self, decl);
        if pushed {
            self.owner_stack.pop();
        }
    }

    fn visit_function(
        &mut self,
        func: &Function<'a>,
        flags: Option<oxc_syntax::scope::ScopeFlags>,
    ) {
        let pushed = if let Some(id) = &func.id {
            self.owner_stack.push(id.name.to_string());
            true
        } else {
            false
        };
        walk::walk_function(self, func, flags);
        if pushed {
            self.owner_stack.pop();
        }
    }

    fn visit_ts_interface_declaration(&mut self, decl: &TSInterfaceDeclaration<'a>) {
        let name = decl.id.name.to_string();
        self.record_ts_schema(name.clone(), self.in_export, &decl.body.body, decl.span);
        self.owner_stack.push(name);
        let prev_exp = self.in_export;
        self.in_export = false;
        walk::walk_ts_interface_declaration(self, decl);
        self.in_export = prev_exp;
        self.owner_stack.pop();
    }

    fn visit_ts_type_alias_declaration(&mut self, decl: &TSTypeAliasDeclaration<'a>) {
        let name = decl.id.name.to_string();
        if let TSType::TSTypeLiteral(tl) = &decl.type_annotation {
            self.record_ts_schema(name.clone(), self.in_export, &tl.members, decl.span);
        }
        self.owner_stack.push(name);
        let prev_exp = self.in_export;
        self.in_export = false;
        walk::walk_ts_type_alias_declaration(self, decl);
        self.in_export = prev_exp;
        self.owner_stack.pop();
    }

    fn visit_ts_union_type(&mut self, ty: &TSUnionType<'a>) {
        if (3..=25).contains(&ty.types.len()) {
            let mut vals = std::collections::BTreeSet::<String>::new();
            let mut all_str = true;
            for member in &ty.types {
                if let TSType::TSLiteralType(lit) = member
                    && let TSLiteral::StringLiteral(s) = &lit.literal
                {
                    vals.insert(s.value.to_string());
                } else {
                    all_str = false;
                    break;
                }
            }
            if all_str && vals.len() >= 3 {
                let line = offset_to_line(self.starts, ty.span.start as usize);
                let end_line = offset_to_line(self.starts, ty.span.end as usize).max(line);
                self.value_sets.push(ValueSetFact {
                    values: vals.into_iter().collect(),
                    owner: self.cur_owner(),
                    line,
                    end_line,
                });
            }
        }
        walk::walk_ts_union_type(self, ty);
    }

    fn visit_statement(&mut self, stmt: &Statement<'a>) {
        if self.depth >= MAX_LOWER_DEPTH {
            return;
        }
        self.depth += 1;
        walk::walk_statement(self, stmt);
        self.depth -= 1;
    }

    fn visit_expression(&mut self, expr: &Expression<'a>) {
        if self.depth >= MAX_LOWER_DEPTH {
            return;
        }
        self.depth += 1;
        walk::walk_expression(self, expr);
        self.depth -= 1;
    }

    fn visit_assignment_target(&mut self, target: &AssignmentTarget<'a>) {
        if self.depth >= MAX_LOWER_DEPTH {
            return;
        }
        self.depth += 1;
        walk::walk_assignment_target(self, target);
        self.depth -= 1;
    }

    fn visit_binding_pattern(&mut self, pat: &oxc_ast::ast::BindingPattern<'a>) {
        if self.depth >= MAX_LOWER_DEPTH {
            return;
        }
        self.depth += 1;
        walk::walk_binding_pattern(self, pat);
        self.depth -= 1;
    }

    fn visit_ts_type(&mut self, ty: &TSType<'a>) {
        if self.depth >= MAX_LOWER_DEPTH {
            return;
        }
        self.depth += 1;
        walk::walk_ts_type(self, ty);
        self.depth -= 1;
    }

    fn visit_array_expression(&mut self, expr: &ArrayExpression<'a>) {
        if (3..=25).contains(&expr.elements.len()) {
            let mut vals = std::collections::BTreeSet::<String>::new();
            let mut all_str = true;
            for elem in &expr.elements {
                if let Some(Expression::StringLiteral(s)) = elem.as_expression() {
                    vals.insert(s.value.to_string());
                } else {
                    all_str = false;
                    break;
                }
            }
            if all_str && vals.len() >= 3 {
                let line = offset_to_line(self.starts, expr.span.start as usize);
                let end_line = offset_to_line(self.starts, expr.span.end as usize).max(line);
                self.value_sets.push(ValueSetFact {
                    values: vals.into_iter().collect(),
                    owner: self.cur_owner(),
                    line,
                    end_line,
                });
            }
        }
        walk::walk_array_expression(self, expr);
    }

    fn visit_reg_expr_literal(&mut self, lit: &RegExpLiteral<'a>) {
        let pat = lit.regex.pattern.as_str().to_string();
        let line = offset_to_line(self.starts, lit.span.start as usize);
        let end_line = offset_to_line(self.starts, lit.span.end as usize).max(line);
        self.regex_literals.push(RegexLiteralFact {
            pattern: pat,
            owner: self.cur_owner(),
            line,
            end_line,
        });
    }

    fn visit_new_expression(&mut self, expr: &NewExpression<'a>) {
        if let Expression::Identifier(id) = &expr.callee
            && id.name == "RegExp"
            && let Some(first_arg) = expr.arguments.first()
            && let Some(Expression::StringLiteral(s)) = first_arg.as_expression()
        {
            let line = offset_to_line(self.starts, expr.span.start as usize);
            let end_line = offset_to_line(self.starts, expr.span.end as usize).max(line);
            self.regex_literals.push(RegexLiteralFact {
                pattern: s.value.to_string(),
                owner: self.cur_owner(),
                line,
                end_line,
            });
        }
        walk::walk_new_expression(self, expr);
    }
}

#[allow(clippy::too_many_arguments)]
fn lower_top_stmt(
    stmt: &Statement<'_>,
    file_path: &str,
    language: &str,
    starts: &[usize],
    exported: bool,
    module_consts: &HashMap<String, ConstVal>,
    imports: &mut Vec<ImportBinding>,
    exports: &mut Vec<String>,
    functions: &mut Vec<RvsdgFunction>,
    const_map_keys: &mut HashMap<String, Vec<String>>,
    class_nonnull_fields: &mut HashMap<String, Vec<String>>,
) {
    match stmt {
        Statement::ImportDeclaration(imp) => {
            let module_spec = imp.source.value.to_string();
            if let Some(specs) = &imp.specifiers {
                for spec in specs {
                    match spec {
                        ImportDeclarationSpecifier::ImportSpecifier(s) => {
                            imports.push(ImportBinding {
                                local_name: s.local.name.to_string(),
                                module_spec: module_spec.clone(),
                                imported_name: s.imported.name().to_string(),
                            });
                        }
                        ImportDeclarationSpecifier::ImportDefaultSpecifier(s) => {
                            imports.push(ImportBinding {
                                local_name: s.local.name.to_string(),
                                module_spec: module_spec.clone(),
                                imported_name: "default".to_string(),
                            });
                        }
                        ImportDeclarationSpecifier::ImportNamespaceSpecifier(s) => {
                            imports.push(ImportBinding {
                                local_name: s.local.name.to_string(),
                                module_spec: module_spec.clone(),
                                imported_name: "*".to_string(),
                            });
                        }
                    }
                }
            }
        }
        Statement::ExportNamedDeclaration(exp) => {
            if let Some(decl) = &exp.declaration {
                lower_decl(
                    decl,
                    file_path,
                    language,
                    starts,
                    true,
                    module_consts,
                    exports,
                    functions,
                    const_map_keys,
                    class_nonnull_fields,
                );
            }
            for s in &exp.specifiers {
                exports.push(s.exported.name().to_string());
            }
        }
        Statement::ExportDefaultDeclaration(exp) => match &exp.declaration {
            oxc_ast::ast::ExportDefaultDeclarationKind::FunctionDeclaration(f) => {
                let name =
                    f.id.as_ref()
                        .map(|i| i.name.to_string())
                        .unwrap_or_else(|| "default".to_string());
                exports.push(name.clone());
                if let Some(body) = &f.body {
                    lower_ts_function(
                        file_path,
                        language,
                        starts,
                        module_consts,
                        None,
                        &name,
                        &f.params,
                        body,
                        false,
                        f.span,
                        true,
                        f.r#async,
                        functions,
                    );
                }
            }
            oxc_ast::ast::ExportDefaultDeclarationKind::ArrowFunctionExpression(arrow) => {
                exports.push("default".to_string());
                lower_ts_function(
                    file_path,
                    language,
                    starts,
                    module_consts,
                    None,
                    "default",
                    &arrow.params,
                    &arrow.body,
                    arrow.expression,
                    arrow.span,
                    true,
                    arrow.r#async,
                    functions,
                );
            }
            oxc_ast::ast::ExportDefaultDeclarationKind::ClassDeclaration(cls) => {
                lower_ts_class(
                    cls,
                    file_path,
                    language,
                    starts,
                    true,
                    module_consts,
                    exports,
                    functions,
                    class_nonnull_fields,
                );
            }
            _ => {}
        },
        _ => {
            if let Some(decl) = stmt.as_declaration() {
                lower_decl(
                    decl,
                    file_path,
                    language,
                    starts,
                    exported,
                    module_consts,
                    exports,
                    functions,
                    const_map_keys,
                    class_nonnull_fields,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn lower_decl(
    decl: &Declaration<'_>,
    file_path: &str,
    language: &str,
    starts: &[usize],
    exported: bool,
    module_consts: &HashMap<String, ConstVal>,
    exports: &mut Vec<String>,
    functions: &mut Vec<RvsdgFunction>,
    const_map_keys: &mut HashMap<String, Vec<String>>,
    class_nonnull_fields: &mut HashMap<String, Vec<String>>,
) {
    match decl {
        Declaration::FunctionDeclaration(f) => {
            let Some(body) = &f.body else { return };
            let name =
                f.id.as_ref()
                    .map(|i| i.name.to_string())
                    .unwrap_or_else(|| "<anon>".to_string());
            if exported {
                exports.push(name.clone());
            }
            lower_ts_function(
                file_path,
                language,
                starts,
                module_consts,
                None,
                &name,
                &f.params,
                body,
                false,
                f.span,
                exported,
                f.r#async,
                functions,
            );
        }
        Declaration::VariableDeclaration(vd) => {
            for d in &vd.declarations {
                let BindingPatternKind::BindingIdentifier(id) = &d.id.kind else {
                    continue;
                };
                let name = id.name.to_string();
                let Some(init) = &d.init else { continue };
                match init.without_parenthesized() {
                    Expression::ArrowFunctionExpression(arrow) => {
                        if exported {
                            exports.push(name.clone());
                        }
                        lower_ts_function(
                            file_path,
                            language,
                            starts,
                            module_consts,
                            None,
                            &name,
                            &arrow.params,
                            &arrow.body,
                            arrow.expression,
                            arrow.span,
                            exported,
                            arrow.r#async,
                            functions,
                        );
                    }
                    Expression::FunctionExpression(f) => {
                        if let Some(body) = &f.body {
                            if exported {
                                exports.push(name.clone());
                            }
                            lower_ts_function(
                                file_path,
                                language,
                                starts,
                                module_consts,
                                None,
                                &name,
                                &f.params,
                                body,
                                false,
                                f.span,
                                exported,
                                f.r#async,
                                functions,
                            );
                        }
                    }
                    Expression::ObjectExpression(obj) => {
                        let mut keys = Vec::new();
                        let mut closed = true;
                        for p in &obj.properties {
                            match p {
                                ObjectPropertyKind::ObjectProperty(op) if !op.computed => {
                                    if let Some(k) = prop_key_name(&op.key) {
                                        keys.push(k);
                                    } else {
                                        closed = false;
                                        break;
                                    }
                                }
                                _ => {
                                    closed = false;
                                    break;
                                }
                            }
                        }
                        if closed && !keys.is_empty() {
                            const_map_keys.insert(name, keys);
                        }
                    }
                    _ => {}
                }
            }
        }
        Declaration::ClassDeclaration(cls) => {
            lower_ts_class(
                cls,
                file_path,
                language,
                starts,
                exported,
                module_consts,
                exports,
                functions,
                class_nonnull_fields,
            );
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn lower_ts_class(
    cls: &oxc_ast::ast::Class<'_>,
    file_path: &str,
    language: &str,
    starts: &[usize],
    exported: bool,
    module_consts: &HashMap<String, ConstVal>,
    exports: &mut Vec<String>,
    functions: &mut Vec<RvsdgFunction>,
    class_nonnull_fields: &mut HashMap<String, Vec<String>>,
) {
    let cls_name = cls
        .id
        .as_ref()
        .map(|i| i.name.to_string())
        .unwrap_or_else(|| "default".to_string());
    if exported {
        exports.push(cls_name.clone());
    }
    let class_fn_start = functions.len();
    let mut prop_mutated_fields: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    for el in &cls.body.body {
        match el {
            ClassElement::MethodDefinition(m) => {
                if let Some(body) = &m.value.body
                    && let Some(mname) = prop_key_name(&m.key)
                {
                    let is_pub = exported
                        && !matches!(
                            m.accessibility,
                            Some(oxc_ast::ast::TSAccessibility::Private)
                        )
                        && !mname.starts_with('_');
                    lower_ts_function(
                        file_path,
                        language,
                        starts,
                        module_consts,
                        Some(&cls_name),
                        &mname,
                        &m.value.params,
                        body,
                        false,
                        m.span,
                        is_pub,
                        m.value.r#async,
                        functions,
                    );
                    if mname == "constructor"
                        && let Some(last) = functions.last()
                        && !last.guaranteed_nonnull_fields.is_empty()
                    {
                        class_nonnull_fields
                            .insert(cls_name.clone(), last.guaranteed_nonnull_fields.clone());
                    }
                }
            }
            ClassElement::PropertyDefinition(prop) => {
                if let Some(val) = &prop.value {
                    collect_ts_this_assigned_fields_in_expr(val, &mut prop_mutated_fields);
                    if let Some(pname) = prop_key_name(&prop.key) {
                        let is_pub = exported
                            && !matches!(
                                prop.accessibility,
                                Some(oxc_ast::ast::TSAccessibility::Private)
                            )
                            && !pname.starts_with('_');
                        match val.without_parenthesized() {
                            Expression::ArrowFunctionExpression(arrow) => {
                                lower_ts_function(
                                    file_path,
                                    language,
                                    starts,
                                    module_consts,
                                    Some(&cls_name),
                                    &pname,
                                    &arrow.params,
                                    &arrow.body,
                                    arrow.expression,
                                    arrow.span,
                                    is_pub,
                                    arrow.r#async,
                                    functions,
                                );
                            }
                            Expression::FunctionExpression(f) => {
                                if let Some(body) = &f.body {
                                    lower_ts_function(
                                        file_path,
                                        language,
                                        starts,
                                        module_consts,
                                        Some(&cls_name),
                                        &pname,
                                        &f.params,
                                        body,
                                        false,
                                        f.span,
                                        is_pub,
                                        f.r#async,
                                        functions,
                                    );
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(fields) = class_nonnull_fields.get_mut(&cls_name) {
        let nulled: std::collections::HashSet<&str> = functions[class_fn_start..]
            .iter()
            .flat_map(|f| f.nulled_self_fields.iter().map(String::as_str))
            .chain(prop_mutated_fields.iter().map(String::as_str))
            .collect();
        fields.retain(|f| !nulled.contains(f.as_str()));
        if fields.is_empty() {
            class_nonnull_fields.remove(&cls_name);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn lower_ts_function(
    file_path: &str,
    language: &str,
    starts: &[usize],
    module_consts: &HashMap<String, ConstVal>,
    owner_class: Option<&str>,
    name: &str,
    params: &FormalParameters<'_>,
    body: &FunctionBody<'_>,
    is_expression_body: bool,
    span: oxc_span::Span,
    is_exported: bool,
    is_async: bool,
    out: &mut Vec<RvsdgFunction>,
) {
    lower_ts_function_with_depth(
        file_path,
        language,
        starts,
        module_consts,
        owner_class,
        name,
        params,
        body,
        is_expression_body,
        span,
        is_exported,
        is_async,
        0,
        out,
    );
}

#[allow(clippy::too_many_arguments)]
fn lower_ts_function_with_depth(
    file_path: &str,
    language: &str,
    starts: &[usize],
    module_consts: &HashMap<String, ConstVal>,
    owner_class: Option<&str>,
    name: &str,
    params: &FormalParameters<'_>,
    body: &FunctionBody<'_>,
    is_expression_body: bool,
    span: oxc_span::Span,
    is_exported: bool,
    is_async: bool,
    initial_depth: u16,
    out: &mut Vec<RvsdgFunction>,
) {
    if initial_depth >= MAX_LOWER_DEPTH {
        return;
    }
    let start_line = offset_to_line(starts, span.start as usize);
    let end_line = offset_to_line(starts, span.end as usize);
    let qual_name = match owner_class {
        Some(c) => format!("{c}.{name}"),
        None => name.to_string(),
    };
    let mut func = RvsdgFunction::new_empty(
        file_path.to_string(),
        language.to_string(),
        name.to_string(),
        qual_name,
        start_line,
        end_line,
        is_exported,
    );
    func.is_async = is_async;
    func.has_variadic_params = params.rest.is_some();
    let mut env = HashMap::<String, NodeId>::new();
    for (idx, p) in params.items.iter().enumerate() {
        let (pname, has_default, default_val) = match &p.pattern.kind {
            BindingPatternKind::BindingIdentifier(id) => (id.name.to_string(), false, None),
            BindingPatternKind::AssignmentPattern(ap) => {
                let n = match &ap.left.kind {
                    BindingPatternKind::BindingIdentifier(id) => id.name.to_string(),
                    _ => format!("_arg{idx}"),
                };
                (n, true, Some(eval_simple_ts_const(&ap.right)))
            }
            _ => (format!("_arg{idx}"), false, None),
        };
        let (ann_null, ann_undef) = p
            .pattern
            .type_annotation
            .as_ref()
            .map_or((false, false), |ta| {
                ts_type_nullability(&ta.type_annotation)
            });
        let type_can_be_null = ann_null || matches!(default_val, Some(ConstVal::Null));
        let type_can_be_undefined =
            p.pattern.optional || ann_undef || matches!(default_val, Some(ConstVal::Undefined));
        let type_nullable = type_can_be_null || type_can_be_undefined;
        let id = func.push_node(
            RvsdgOp::Param {
                index: idx,
                name: pname.clone(),
                has_default,
                default_val,
                type_nullable,
                type_can_be_null,
                type_can_be_undefined,
                is_kwonly: false,
            },
            start_line,
            &[],
        );
        func.params.push(id);
        env.insert(pname, id);
    }

    let hoisted_fn_mutations = collect_ts_hoisted_fn_mutations(&body.statements);
    let owner_prefix = func.qual_name.clone();
    let mut ctx = TsLowerCtx {
        starts,
        module_consts,
        func: &mut func,
        effect: NodeId(0),
        path_conds: Vec::new(),
        is_ctor: name == "constructor" && owner_class.is_some(),
        in_chain_expr: false,
        hoisted_fn_mutations,
        nested_out: Vec::new(),
        file_path,
        language,
        owner_prefix,
        break_targets: Vec::new(),
        depth: initial_depth,
    };
    // Bind destructured parameter patterns (`({ children, fallback })`) into `env` so
    // they resolve as real parameters instead of falling through as unbound/null.
    for (idx, p) in params.items.iter().enumerate() {
        if !matches!(
            p.pattern.kind,
            BindingPatternKind::BindingIdentifier(_) | BindingPatternKind::AssignmentPattern(_)
        ) && let Some(&pid) = ctx.func.params.get(idx)
        {
            ctx.bind_pattern(&p.pattern.kind, pid, start_line, &mut env);
        }
    }
    if is_expression_body && let Some(Statement::ExpressionStatement(es)) = body.statements.first()
    {
        let line = ctx.line_of(es.span);
        let val = ctx.lower_expr(&es.expression, &mut env);
        ctx.func.return_nodes.push((val, Vec::new(), line));
    } else {
        ctx.lower_stmts(&body.statements, &mut env);
    }
    let final_eff = ctx.effect;
    let nested = ctx.nested_out;
    func.final_effect = final_eff;
    out.push(func);
    out.extend(nested);
}

fn ts_type_nullability(ty: &oxc_ast::ast::TSType<'_>) -> (bool, bool) {
    match ty {
        oxc_ast::ast::TSType::TSNullKeyword(_) => (true, false),
        oxc_ast::ast::TSType::TSUndefinedKeyword(_) => (false, true),
        oxc_ast::ast::TSType::TSUnionType(u) => {
            let mut can_null = false;
            let mut can_undef = false;
            for t in &u.types {
                let (n, un) = ts_type_nullability(t);
                can_null |= n;
                can_undef |= un;
            }
            (can_null, can_undef)
        }
        _ => (false, false),
    }
}

fn eval_simple_ts_const(expr: &Expression<'_>) -> ConstVal {
    match expr.without_parenthesized() {
        Expression::NullLiteral(_) => ConstVal::Null,
        Expression::Identifier(id) if id.name.as_str() == "undefined" => ConstVal::Undefined,
        Expression::BooleanLiteral(b) => ConstVal::Bool(b.value),
        Expression::NumericLiteral(n) => {
            // Avoid saturating floats >= 2^63 to `i64::MAX` (`i64::MAX as f64` rounds to 2^63).
            if n.value.is_finite()
                && n.value.fract() == 0.0
                && n.value >= (i64::MIN as f64)
                && n.value < 9223372036854775808.0
            {
                ConstVal::Int(n.value as i64)
            } else {
                ConstVal::Unknown
            }
        }
        Expression::StringLiteral(s) => ConstVal::Str(s.value.to_string()),
        Expression::ArrayExpression(a) if a.elements.is_empty() => ConstVal::EmptyList,
        Expression::ObjectExpression(o) if o.properties.is_empty() => ConstVal::EmptyObj,
        Expression::UnaryExpression(u) if matches!(u.operator, UnaryOperator::UnaryNegation) => {
            if let ConstVal::Int(v) = eval_simple_ts_const(&u.argument) {
                v.checked_neg().map_or(ConstVal::Unknown, ConstVal::Int)
            } else {
                ConstVal::Unknown
            }
        }
        _ => ConstVal::Unknown,
    }
}

fn ts_expr_is_null_literal(expr: &Expression<'_>) -> bool {
    matches!(expr.without_parenthesized(), Expression::NullLiteral(_))
}

fn ts_expr_is_undefined_ident(expr: &Expression<'_>) -> bool {
    matches!(
        expr.without_parenthesized(),
        Expression::Identifier(id) if id.name.as_str() == "undefined"
    )
}

fn prop_key_name(key: &PropertyKey<'_>) -> Option<String> {
    match key {
        PropertyKey::StaticIdentifier(id) => Some(id.name.to_string()),
        PropertyKey::StringLiteral(s) => Some(s.value.to_string()),
        PropertyKey::NumericLiteral(n) => Some(n.value.to_string()),
        _ => None,
    }
}

struct TsBreakTarget {
    /// `None` for unlabeled `switch`/loop frames; `Some(name)` for `LabeledStatement`.
    label: Option<String>,
    /// True iff this frame collects break-site `(env, effect)` snapshots (`switch` or non-loop labeled block).
    /// Loops push a barrier with `collect: false` so unlabeled/loop-labeled `break` does not leak outward.
    collect: bool,
    exits: Vec<(HashMap<String, NodeId>, NodeId)>,
}

struct TsLowerCtx<'a> {
    starts: &'a [usize],
    module_consts: &'a HashMap<String, ConstVal>,
    func: &'a mut RvsdgFunction,
    effect: NodeId,
    path_conds: Vec<PathCond>,
    is_ctor: bool,
    in_chain_expr: bool,
    hoisted_fn_mutations: HashMap<String, Vec<String>>,
    nested_out: Vec<RvsdgFunction>,
    file_path: &'a str,
    language: &'a str,
    owner_prefix: String,
    break_targets: Vec<TsBreakTarget>,
    depth: u16,
}

const MAX_LOWER_DEPTH: u16 = 64;

impl TsLowerCtx<'_> {
    fn line_of(&self, span: oxc_span::Span) -> usize {
        offset_to_line(self.starts, span.start as usize)
    }

    fn end_line_of(&self, span: oxc_span::Span) -> usize {
        let start = span.start as usize;
        let end = (span.end as usize).saturating_sub(1).max(start);
        offset_to_line(self.starts, end)
    }

    fn lower_stmts(&mut self, stmts: &[Statement<'_>], env: &mut HashMap<String, NodeId>) {
        for s in stmts {
            self.lower_stmt(s, env);
        }
    }

    fn lower_stmt(&mut self, stmt: &Statement<'_>, env: &mut HashMap<String, NodeId>) {
        if self.depth >= MAX_LOWER_DEPTH {
            return;
        }
        self.depth += 1;
        self.lower_stmt_inner(stmt, env);
        self.depth -= 1;
    }

    fn lower_stmt_inner(&mut self, stmt: &Statement<'_>, env: &mut HashMap<String, NodeId>) {
        match stmt {
            Statement::BlockStatement(b) => self.lower_stmts(&b.body, env),
            Statement::VariableDeclaration(vd) => {
                let line = self.line_of(vd.span);
                for d in &vd.declarations {
                    let val = match &d.init {
                        Some(e) => self.lower_expr(e, env),
                        None => self.func.push_node(
                            RvsdgOp::Const(ConstVal::Undefined),
                            line,
                            &self.path_conds,
                        ),
                    };
                    self.bind_pattern(&d.id.kind, val, line, env);
                }
            }
            Statement::ExpressionStatement(e) => {
                let _ = self.lower_expr(&e.expression, env);
            }
            Statement::ReturnStatement(r) => {
                let line = self.line_of(r.span);
                let val = match &r.argument {
                    Some(e) => self.lower_expr(e, env),
                    None => self.func.push_node(
                        RvsdgOp::Const(ConstVal::Undefined),
                        line,
                        &self.path_conds,
                    ),
                };
                self.func
                    .return_nodes
                    .push((val, self.path_conds.clone(), line));
            }
            Statement::ThrowStatement(t) => {
                let line = self.line_of(t.span);
                let val = self.lower_expr(&t.argument, env);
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
            Statement::IfStatement(i) => {
                let line = self.line_of(i.span);
                let cond = self.lower_expr(&i.test, env);
                let saved_eff = self.effect;

                let saved_pcs = self.path_conds.len();
                let mut then_env = env.clone();
                self.path_conds.push(PathCond {
                    cond,
                    negated: false,
                });
                self.lower_stmt(&i.consequent, &mut then_env);
                let then_eff = self.effect;
                let then_term = ts_stmt_terminates(&i.consequent);
                let then_extra_pcs = self.path_conds[saved_pcs..].to_vec();
                self.path_conds.truncate(saved_pcs);

                let mut else_env = env.clone();
                self.effect = saved_eff;
                self.path_conds.push(PathCond {
                    cond,
                    negated: true,
                });
                let else_term = if let Some(alt) = &i.alternate {
                    self.lower_stmt(alt, &mut else_env);
                    ts_stmt_terminates(alt)
                } else {
                    false
                };
                let else_eff = self.effect;
                let else_extra_pcs = self.path_conds[saved_pcs..].to_vec();
                self.path_conds.truncate(saved_pcs);

                if then_term && !else_term {
                    *env = else_env;
                    self.effect = else_eff;
                    self.path_conds.extend(else_extra_pcs);
                } else if else_term && !then_term {
                    *env = then_env;
                    self.effect = then_eff;
                    self.path_conds.extend(then_extra_pcs);
                } else {
                    let keys: Vec<String> = then_env
                        .keys()
                        .chain(else_env.keys())
                        .cloned()
                        .collect::<std::collections::BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    let mut merged = env.clone();
                    for k in keys {
                        match (then_env.get(&k).copied(), else_env.get(&k).copied()) {
                            (Some(t), Some(e)) if t == e => {
                                merged.insert(k, t);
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
                                merged.insert(k, g);
                            }
                            (Some(t), None) => {
                                // An identifier bound only in one branch and not in the local `env`
                                // is typically an outer/module-level lazy singleton (`if (!s) s = ...`),
                                // whose unchanged value in the other branch is the existing outer binding,
                                // not literal `null`.
                                let outer = self.func.push_node(
                                    RvsdgOp::Unknown(k.clone()),
                                    line,
                                    &self.path_conds,
                                );
                                let g = self.func.push_node(
                                    RvsdgOp::Gamma {
                                        cond,
                                        then_val: t,
                                        else_val: outer,
                                        then_effect: then_eff,
                                        else_effect: else_eff,
                                    },
                                    line,
                                    &self.path_conds,
                                );
                                merged.insert(k, g);
                            }
                            (None, Some(e)) => {
                                let outer = self.func.push_node(
                                    RvsdgOp::Unknown(k.clone()),
                                    line,
                                    &self.path_conds,
                                );
                                let g = self.func.push_node(
                                    RvsdgOp::Gamma {
                                        cond,
                                        then_val: outer,
                                        else_val: e,
                                        then_effect: then_eff,
                                        else_effect: else_eff,
                                    },
                                    line,
                                    &self.path_conds,
                                );
                                merged.insert(k, g);
                            }
                            (None, None) => {}
                        }
                    }
                    *env = merged;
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
            Statement::ForOfStatement(f) => {
                let line = self.line_of(f.span);
                let rhs = self.lower_expr(&f.right, env);
                let eff_in = self.effect;
                let before_env = env.clone();
                self.widen_ts_loop_assigned_consts(std::slice::from_ref(&f.body), None, line, env);
                let saved_pcs = self.path_conds.len();
                let loop_cond = self.func.push_node(
                    RvsdgOp::Unknown("loop_iter".into()),
                    line,
                    &self.path_conds,
                );
                self.path_conds.push(PathCond {
                    cond: loop_cond,
                    negated: false,
                });
                let item = self.func.push_node(
                    RvsdgOp::Unknown("loop_item".into()),
                    line,
                    &self.path_conds,
                );
                self.bind_for_left(&f.left, item, line, env);
                self.break_targets.push(TsBreakTarget {
                    label: None,
                    collect: false,
                    exits: Vec::new(),
                });
                self.lower_stmt(&f.body, env);
                self.break_targets.pop();
                self.path_conds.truncate(saved_pcs);
                let eff_out = self.effect;
                let exit_line = self.end_line_of(f.span).max(line);
                self.merge_loop_exit_env(&before_env, env, rhs, eff_in, eff_out, exit_line);
                self.effect = self.func.push_node(
                    RvsdgOp::Theta {
                        cond: rhs,
                        init_val: rhs,
                        body_val: rhs,
                        effect_in: eff_in,
                        effect_out: eff_out,
                    },
                    line,
                    &self.path_conds,
                );
            }
            Statement::ForInStatement(f) => {
                let line = self.line_of(f.span);
                let rhs = self.lower_expr(&f.right, env);
                let eff_in = self.effect;
                let before_env = env.clone();
                self.widen_ts_loop_assigned_consts(std::slice::from_ref(&f.body), None, line, env);
                let saved_pcs = self.path_conds.len();
                let loop_cond = self.func.push_node(
                    RvsdgOp::Unknown("loop_iter".into()),
                    line,
                    &self.path_conds,
                );
                self.path_conds.push(PathCond {
                    cond: loop_cond,
                    negated: false,
                });
                let item = self.func.push_node(
                    RvsdgOp::Unknown("loop_key".into()),
                    line,
                    &self.path_conds,
                );
                self.bind_for_left(&f.left, item, line, env);
                self.break_targets.push(TsBreakTarget {
                    label: None,
                    collect: false,
                    exits: Vec::new(),
                });
                self.lower_stmt(&f.body, env);
                self.break_targets.pop();
                self.path_conds.truncate(saved_pcs);
                let eff_out = self.effect;
                let exit_line = self.end_line_of(f.span).max(line);
                self.merge_loop_exit_env(&before_env, env, rhs, eff_in, eff_out, exit_line);
                self.effect = self.func.push_node(
                    RvsdgOp::Theta {
                        cond: rhs,
                        init_val: rhs,
                        body_val: rhs,
                        effect_in: eff_in,
                        effect_out: eff_out,
                    },
                    line,
                    &self.path_conds,
                );
            }
            Statement::ForStatement(f) => {
                let line = self.line_of(f.span);
                // Lower `for (let i = 0; ...; i++)` initializer so loop index `i` has a sound
                // `[0, +inf)` non-negative interval inside the loop body (without pinning `i == 0`).
                if let Some(init) = &f.init {
                    match init {
                        oxc_ast::ast::ForStatementInit::VariableDeclaration(vd) => {
                            for d in &vd.declarations {
                                let init_val = match &d.init {
                                    Some(e) => self.lower_expr(e, env),
                                    None => self.func.push_node(
                                        RvsdgOp::Const(ConstVal::Undefined),
                                        line,
                                        &self.path_conds,
                                    ),
                                };
                                let bound_val = if let BindingPatternKind::BindingIdentifier(id) =
                                    &d.id.kind
                                    && matches!(
                                        self.func.node(init_val).op,
                                        RvsdgOp::Const(ConstVal::Int(v)) if v >= 0
                                    )
                                    && f.update.as_ref().is_some_and(|u| {
                                        ts_expr_is_non_decreasing_update(u, id.name.as_str())
                                    }) {
                                    self.func.push_node(
                                        RvsdgOp::Unknown(format!("nonneg_loop_{}", id.name)),
                                        line,
                                        &self.path_conds,
                                    )
                                } else {
                                    init_val
                                };
                                self.bind_pattern(&d.id.kind, bound_val, line, env);
                            }
                        }
                        other => {
                            if let Some(e) = other.as_expression() {
                                let _ = self.lower_expr(e, env);
                            }
                        }
                    }
                }
                let cond = match &f.test {
                    Some(t) => self.lower_expr(t, env),
                    None => self.func.push_node(
                        RvsdgOp::Const(ConstVal::Bool(true)),
                        line,
                        &self.path_conds,
                    ),
                };
                let eff_in = self.effect;
                let before_env = env.clone();
                self.widen_ts_loop_assigned_consts(
                    std::slice::from_ref(&f.body),
                    f.update.as_ref(),
                    line,
                    env,
                );
                let saved_pcs = self.path_conds.len();
                if f.test.is_some() {
                    self.path_conds.push(PathCond {
                        cond,
                        negated: false,
                    });
                }
                self.break_targets.push(TsBreakTarget {
                    label: None,
                    collect: false,
                    exits: Vec::new(),
                });
                self.lower_stmt(&f.body, env);
                self.break_targets.pop();
                if let Some(upd) = &f.update {
                    let _ = self.lower_expr(upd, env);
                }
                self.path_conds.truncate(saved_pcs);
                let eff_out = self.effect;
                let exit_line = self.end_line_of(f.span).max(line);
                self.merge_loop_exit_env(&before_env, env, cond, eff_in, eff_out, exit_line);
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
            Statement::WhileStatement(w) => {
                let line = self.line_of(w.span);
                let cond = self.lower_expr(&w.test, env);
                let is_while_true = matches!(
                    self.func.node(cond).op,
                    RvsdgOp::Const(ConstVal::Bool(true))
                );
                let eff_in = self.effect;
                let before_env = env.clone();
                self.widen_ts_loop_assigned_consts(std::slice::from_ref(&w.body), None, line, env);
                let saved_pcs = self.path_conds.len();
                self.path_conds.push(PathCond {
                    cond,
                    negated: false,
                });
                self.break_targets.push(TsBreakTarget {
                    label: None,
                    collect: false,
                    exits: Vec::new(),
                });
                self.lower_stmt(&w.body, env);
                self.break_targets.pop();
                self.path_conds.truncate(saved_pcs);
                let eff_out = self.effect;
                let exit_line = self.end_line_of(w.span).max(line);
                self.merge_loop_exit_env(&before_env, env, cond, eff_in, eff_out, exit_line);
                if is_while_true && let Some(break_guard) = find_single_ts_break_guard(&w.body) {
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
            Statement::DoWhileStatement(dw) => {
                let line = self.line_of(dw.span);
                let eff_in = self.effect;
                let before_env = env.clone();
                self.widen_ts_loop_assigned_consts(std::slice::from_ref(&dw.body), None, line, env);
                self.break_targets.push(TsBreakTarget {
                    label: None,
                    collect: false,
                    exits: Vec::new(),
                });
                self.lower_stmt(&dw.body, env);
                self.break_targets.pop();
                let cond = self.lower_expr(&dw.test, env);
                let eff_out = self.effect;
                let exit_line = self.end_line_of(dw.span).max(line);
                self.merge_loop_exit_env(&before_env, env, cond, eff_in, eff_out, exit_line);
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
            Statement::BreakStatement(b) => {
                let lbl = b.label.as_ref().map(|l| l.name.as_str());
                if let Some(target) = self.break_targets.iter_mut().rev().find(|t| match lbl {
                    Some(name) => t.label.as_deref() == Some(name),
                    None => t.label.is_none(),
                }) && target.collect
                {
                    target.exits.push((env.clone(), self.effect));
                }
            }
            Statement::LabeledStatement(ls) => {
                let line = self.line_of(ls.span);
                let is_loop = matches!(
                    &ls.body,
                    Statement::WhileStatement(_)
                        | Statement::DoWhileStatement(_)
                        | Statement::ForStatement(_)
                        | Statement::ForInStatement(_)
                        | Statement::ForOfStatement(_)
                );
                if is_loop {
                    // Labeled loops manage their own `loop_exit_gammas`; only push a barrier frame.
                    self.break_targets.push(TsBreakTarget {
                        label: Some(ls.label.name.to_string()),
                        collect: false,
                        exits: Vec::new(),
                    });
                    self.lower_stmt(&ls.body, env);
                    self.break_targets.pop();
                } else {
                    let saved_pcs = self.path_conds.len();
                    self.break_targets.push(TsBreakTarget {
                        label: Some(ls.label.name.to_string()),
                        collect: true,
                        exits: Vec::new(),
                    });
                    let mut post_env = env.clone();
                    self.lower_stmt(&ls.body, &mut post_env);
                    let post_eff = self.effect;
                    let frame = self.break_targets.pop();
                    let exits = frame.map(|f| f.exits).unwrap_or_default();
                    if !exits.is_empty() {
                        // Truncate path conditions accumulated inside the labeled block so
                        // `if (x === null) break done;` does not leak `!(x === null)` past `done:`.
                        self.path_conds.truncate(saved_pcs);
                        let mut surviving = exits;
                        if !ts_stmt_terminates(&ls.body) {
                            surviving.push((post_env, post_eff));
                        }
                        let brk_cond = self.func.push_node(
                            RvsdgOp::Unknown("label_break".into()),
                            line,
                            &self.path_conds,
                        );
                        self.merge_branch_envs(surviving, brk_cond, line, env);
                    } else {
                        *env = post_env;
                    }
                }
            }
            Statement::SwitchStatement(sw) => {
                let disc = self.lower_expr(&sw.discriminant, env);
                self.lower_switch_merge(sw, disc, env);
            }
            Statement::TryStatement(t) => {
                let line = self.line_of(t.span);
                let saved_pcs = self.path_conds.len();
                let pre_env = env.clone();
                let pre_eff = self.effect;

                let try_tag = if t.handler.is_some() {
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
                let mut try_env = pre_env.clone();
                self.lower_stmts(&t.block.body, &mut try_env);
                let try_eff = self.effect;
                let try_exits = t.block.body.last().is_some_and(ts_stmt_exits_function);
                let try_env_for_fin = if t.finalizer.is_some() && try_exits {
                    Some((try_env.clone(), try_eff))
                } else {
                    None
                };
                self.path_conds.truncate(saved_pcs);

                let mut surviving = Vec::new();
                if !try_exits {
                    surviving.push((try_env.clone(), try_eff));
                }
                if let Some(h) = &t.handler {
                    let hline = self.line_of(h.span);
                    let catch_guard = self.func.push_node(
                        RvsdgOp::Unknown("catch_body".into()),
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
                    let mut try_keys: Vec<String> = try_env.keys().cloned().collect();
                    try_keys.sort();
                    for k in try_keys {
                        let tv = try_env[&k];
                        if pre_env.get(&k) != Some(&tv) {
                            let pv = pre_env.get(&k).copied().unwrap_or_else(|| {
                                self.func.push_node(
                                    RvsdgOp::Unknown(k.clone()),
                                    hline,
                                    &self.path_conds,
                                )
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
                    if let Some(param) = &h.param {
                        let err_node = self.func.push_node(
                            RvsdgOp::Unknown("catch_err".into()),
                            hline,
                            &self.path_conds,
                        );
                        self.bind_pattern(&param.pattern.kind, err_node, hline, &mut h_env);
                    }
                    self.lower_stmts(&h.body.body, &mut h_env);
                    let h_eff = self.effect;
                    self.path_conds.truncate(saved_pcs);
                    if try_eff != pre_eff && ts_catch_is_broad_and_silent(&h.body.body) {
                        self.func.safety_checks.push(SafetyCheck {
                            sink: SinkKind::SilentExceptionSwallow {
                                try_line: line,
                                catch_kind: "catch".to_string(),
                            },
                            target: try_guard,
                            target_name: Some("error".to_string()),
                            line: hline,
                            path_conds: self.path_conds.clone(),
                        });
                    }
                    if !h.body.body.last().is_some_and(ts_stmt_exits_function) {
                        surviving.push((h_env, h_eff));
                    }
                }
                self.merge_branch_envs(surviving, try_guard, line, env);
                if let Some(fin) = &t.finalizer {
                    let fline = self.line_of(fin.span);
                    // `finally` executes even when `try` returned early, so bindings assigned
                    // inside `try` (e.g. `let handle; try { handle = openSync(...); return ...; } finally { closeSync(handle); }`)
                    // must be visible to the finalizer!
                    if let Some((t_env, t_eff)) = try_env_for_fin {
                        let cur_env = env.clone();
                        let cur_eff = self.effect;
                        self.merge_branch_envs(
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
                    self.lower_stmts(&fin.body, env);
                    self.path_conds.truncate(saved_pcs);
                }
            }
            Statement::FunctionDeclaration(f) => {
                // Nested function declarations in JS/TS can both mutate outer `let` bindings
                // (e.g. Vue's `processDefineProps` mutating `propsRuntimeDecl`) and capture
                // outer parameters/locals (e.g. `parseCronField`'s `resolveValue` reading `names`).
                if let Some(body) = &f.body {
                    let line = self.line_of(f.span);
                    let mut read = std::collections::BTreeSet::new();
                    collect_ts_read_idents(&body.statements, &mut read);
                    let mut own_params = std::collections::HashSet::new();
                    for p in &f.params.items {
                        if let BindingPatternKind::BindingIdentifier(bi) = &p.pattern.kind {
                            own_params.insert(bi.name.to_string());
                        }
                    }
                    if let Some(id) = &f.id {
                        let mut fields: Vec<(String, NodeId)> = env
                            .iter()
                            .filter(|(k, _)| read.contains(k.as_str()) && !own_params.contains(*k))
                            .map(|(k, &v)| (k.clone(), v))
                            .collect();
                        fields.sort_by(|a, b| a.0.cmp(&b.0));
                        if !fields.is_empty() {
                            let closure = self.func.push_node(
                                RvsdgOp::ObjPack { fields },
                                line,
                                &self.path_conds,
                            );
                            env.insert(id.name.to_string(), closure);
                        }
                        let mut sub = Vec::new();
                        lower_ts_function_with_depth(
                            self.file_path,
                            self.language,
                            self.starts,
                            self.module_consts,
                            Some(&self.owner_prefix),
                            id.name.as_str(),
                            &f.params,
                            body,
                            false,
                            f.span,
                            false,
                            f.r#async,
                            self.depth,
                            &mut sub,
                        );
                        self.nested_out.extend(sub);
                    }
                    let mut mutated = std::collections::BTreeSet::new();
                    collect_ts_assigned_idents(&body.statements, &mut mutated);
                    for name in mutated {
                        if let Some(&prev) = env.get(&name) {
                            let dyn_val = self.func.push_node(
                                RvsdgOp::Unknown(format!("closure_mut:{name}")),
                                line,
                                &self.path_conds,
                            );
                            let cond = self.func.push_node(
                                RvsdgOp::Unknown("closure_called".into()),
                                line,
                                &self.path_conds,
                            );
                            let g = self.func.push_node(
                                RvsdgOp::Gamma {
                                    cond,
                                    then_val: dyn_val,
                                    else_val: prev,
                                    then_effect: self.effect,
                                    else_effect: self.effect,
                                },
                                line,
                                &self.path_conds,
                            );
                            env.insert(name, g);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn bind_for_left(
        &mut self,
        left: &oxc_ast::ast::ForStatementLeft<'_>,
        val: NodeId,
        line: usize,
        env: &mut HashMap<String, NodeId>,
    ) {
        match left {
            oxc_ast::ast::ForStatementLeft::VariableDeclaration(vd) => {
                for d in &vd.declarations {
                    self.bind_pattern(&d.id.kind, val, line, env);
                }
            }
            oxc_ast::ast::ForStatementLeft::AssignmentTargetIdentifier(id) => {
                env.insert(id.name.to_string(), val);
            }
            _ => {}
        }
    }

    fn bind_pattern(
        &mut self,
        kind: &BindingPatternKind<'_>,
        val: NodeId,
        line: usize,
        env: &mut HashMap<String, NodeId>,
    ) {
        if self.depth >= MAX_LOWER_DEPTH {
            return;
        }
        self.depth += 1;
        self.bind_pattern_inner(kind, val, line, env);
        self.depth -= 1;
    }

    fn bind_pattern_inner(
        &mut self,
        kind: &BindingPatternKind<'_>,
        val: NodeId,
        line: usize,
        env: &mut HashMap<String, NodeId>,
    ) {
        match kind {
            BindingPatternKind::BindingIdentifier(id) => {
                env.insert(id.name.to_string(), val);
            }
            BindingPatternKind::ObjectPattern(obj) => {
                for p in &obj.properties {
                    if let Some(k) = prop_key_name(&p.key) {
                        // Destructured object properties in TS (`const { id } = options`) are
                        // required unless explicitly optional/defaulted — do not mark nullable!
                        let got = self.func.push_node(
                            RvsdgOp::ObjGet {
                                base: val,
                                field: k,
                                safe_default: false,
                            },
                            line,
                            &self.path_conds,
                        );
                        self.bind_pattern(&p.value.kind, got, line, env);
                    }
                }
            }
            BindingPatternKind::ArrayPattern(arr) => {
                for (i, el) in arr.elements.iter().enumerate() {
                    if let Some(pat) = el {
                        let idx = self.func.push_node(
                            RvsdgOp::Const(ConstVal::Int(i as i64)),
                            line,
                            &self.path_conds,
                        );
                        let got = self.func.push_node(
                            RvsdgOp::IndexGet {
                                base: val,
                                index: idx,
                            },
                            line,
                            &self.path_conds,
                        );
                        self.bind_pattern(&pat.kind, got, line, env);
                    }
                }
            }
            BindingPatternKind::AssignmentPattern(ap) => {
                self.bind_pattern(&ap.left.kind, val, line, env);
            }
        }
    }

    fn lower_expr(&mut self, expr: &Expression<'_>, env: &mut HashMap<String, NodeId>) -> NodeId {
        if self.depth >= MAX_LOWER_DEPTH {
            let line = self.line_of(expr.span());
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

    fn lower_expr_inner(
        &mut self,
        expr: &Expression<'_>,
        env: &mut HashMap<String, NodeId>,
    ) -> NodeId {
        if let Expression::ParenthesizedExpression(p) = expr {
            // Parentheses break ECMAScript optional-chain short-circuiting: `(a?.b).c` throws!
            let prev_chain = self.in_chain_expr;
            self.in_chain_expr = false;
            let res = self.lower_expr(&p.expression, env);
            self.in_chain_expr = prev_chain;
            return res;
        }
        let line = self.line_of(expr.span());
        match expr.without_parenthesized() {
            Expression::NullLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::NumericLiteral(_)
            | Expression::StringLiteral(_) => {
                let c = eval_simple_ts_const(expr);
                self.func
                    .push_node(RvsdgOp::Const(c), line, &self.path_conds)
            }
            Expression::Identifier(id) => {
                if id.name.as_str() == "undefined" {
                    return self.func.push_node(
                        RvsdgOp::Const(ConstVal::Undefined),
                        line,
                        &self.path_conds,
                    );
                }
                if let Some(&n) = env.get(id.name.as_str()) {
                    n
                } else if let Some(cv) = self.module_consts.get(id.name.as_str()) {
                    self.func
                        .push_node(RvsdgOp::Const(cv.clone()), line, &self.path_conds)
                } else {
                    self.func.push_node(
                        RvsdgOp::Unknown(id.name.to_string()),
                        line,
                        &self.path_conds,
                    )
                }
            }
            Expression::ThisExpression(_) => {
                self.func
                    .push_node(RvsdgOp::Unknown("this".into()), line, &self.path_conds)
            }
            Expression::UpdateExpression(u) => {
                let one =
                    self.func
                        .push_node(RvsdgOp::Const(ConstVal::Int(1)), line, &self.path_conds);
                let op = match u.operator {
                    oxc_syntax::operator::UpdateOperator::Increment => BinOp::Add,
                    oxc_syntax::operator::UpdateOperator::Decrement => BinOp::Sub,
                };
                match &u.argument {
                    oxc_ast::ast::SimpleAssignmentTarget::AssignmentTargetIdentifier(id) => {
                        let prev = env.get(id.name.as_str()).copied().unwrap_or_else(|| {
                            self.func.push_node(
                                RvsdgOp::Unknown(id.name.to_string()),
                                line,
                                &self.path_conds,
                            )
                        });
                        let updated = self.func.push_node(
                            RvsdgOp::Binary {
                                op,
                                lhs: prev,
                                rhs: one,
                            },
                            line,
                            &self.path_conds,
                        );
                        env.insert(id.name.to_string(), updated);
                        updated
                    }
                    oxc_ast::ast::SimpleAssignmentTarget::StaticMemberExpression(sm) => {
                        let obj = self.lower_expr(&sm.object, env);
                        let got = self.func.push_node(
                            RvsdgOp::ObjGet {
                                base: obj,
                                field: sm.property.name.to_string(),
                                safe_default: false,
                            },
                            line,
                            &self.path_conds,
                        );
                        let updated = self.func.push_node(
                            RvsdgOp::Binary {
                                op,
                                lhs: got,
                                rhs: one,
                            },
                            line,
                            &self.path_conds,
                        );
                        self.effect = self.func.push_node(
                            RvsdgOp::Effect {
                                kind: EffectKind::MutateObj,
                                args: vec![obj, updated],
                                effect_in: self.effect,
                            },
                            line,
                            &self.path_conds,
                        );
                        updated
                    }
                    oxc_ast::ast::SimpleAssignmentTarget::ComputedMemberExpression(cm) => {
                        let obj = self.lower_expr(&cm.object, env);
                        let prop = self.lower_expr(&cm.expression, env);
                        let got = self.func.push_node(
                            RvsdgOp::IndexGet {
                                base: obj,
                                index: prop,
                            },
                            line,
                            &self.path_conds,
                        );
                        let updated = self.func.push_node(
                            RvsdgOp::Binary {
                                op,
                                lhs: got,
                                rhs: one,
                            },
                            line,
                            &self.path_conds,
                        );
                        self.effect = self.func.push_node(
                            RvsdgOp::Effect {
                                kind: EffectKind::MutateObj,
                                args: vec![obj, prop, updated],
                                effect_in: self.effect,
                            },
                            line,
                            &self.path_conds,
                        );
                        updated
                    }
                    oxc_ast::ast::SimpleAssignmentTarget::PrivateFieldExpression(pf) => {
                        let obj = self.lower_expr(&pf.object, env);
                        let updated = self.func.push_node(
                            RvsdgOp::Binary {
                                op,
                                lhs: obj,
                                rhs: one,
                            },
                            line,
                            &self.path_conds,
                        );
                        self.effect = self.func.push_node(
                            RvsdgOp::Effect {
                                kind: EffectKind::MutateObj,
                                args: vec![obj, updated],
                                effect_in: self.effect,
                            },
                            line,
                            &self.path_conds,
                        );
                        updated
                    }
                    _ => self.func.push_node(
                        RvsdgOp::Unknown("update".into()),
                        line,
                        &self.path_conds,
                    ),
                }
            }
            Expression::UnaryExpression(u) => {
                if u.operator == UnaryOperator::Delete
                    && let Expression::StaticMemberExpression(sm) =
                        u.argument.without_parenthesized()
                    && matches!(sm.object, Expression::ThisExpression(_))
                {
                    let fname = sm.property.name.to_string();
                    if self.is_ctor {
                        self.func.guaranteed_nonnull_fields.retain(|f| f != &fname);
                    }
                    if !self.func.nulled_self_fields.contains(&fname) {
                        self.func.nulled_self_fields.push(fname);
                    }
                }
                let arg = self.lower_expr(&u.argument, env);
                let op = match u.operator {
                    UnaryOperator::LogicalNot => UnOp::Not,
                    UnaryOperator::BitwiseNot => UnOp::BitNot,
                    UnaryOperator::UnaryNegation => {
                        if let RvsdgOp::Const(ConstVal::Int(n)) = self.func.node(arg).op {
                            return self.func.push_node(
                                RvsdgOp::Const(ConstVal::Int(n.saturating_neg())),
                                line,
                                &self.path_conds,
                            );
                        }
                        UnOp::Neg
                    }
                    UnaryOperator::Typeof => UnOp::TypeOf,
                    UnaryOperator::Void => {
                        // `void asyncCall()` is the standard TS/ESLint fire-and-forget suppression.
                        self.func.awaited_nodes.push(arg);
                        return self.func.push_node(
                            RvsdgOp::Const(ConstVal::Undefined),
                            line,
                            &self.path_conds,
                        );
                    }
                    UnaryOperator::Delete => {
                        self.effect = self.func.push_node(
                            RvsdgOp::Effect {
                                kind: EffectKind::MutateObj,
                                args: vec![arg],
                                effect_in: self.effect,
                            },
                            line,
                            &self.path_conds,
                        );
                        return self.func.push_node(
                            RvsdgOp::Unknown("delete_result".into()),
                            line,
                            &self.path_conds,
                        );
                    }
                    UnaryOperator::UnaryPlus => UnOp::UnaryPlus,
                };
                self.func
                    .push_node(RvsdgOp::Unary { op, arg }, line, &self.path_conds)
            }
            Expression::BinaryExpression(b) => {
                let lhs = self.lower_expr(&b.left, env);
                let rhs = self.lower_expr(&b.right, env);
                let lhs_null = ts_expr_is_null_literal(&b.left);
                let rhs_null = ts_expr_is_null_literal(&b.right);
                let lhs_undef = ts_expr_is_undefined_ident(&b.left);
                let rhs_undef = ts_expr_is_undefined_ident(&b.right);
                let op = match b.operator {
                    BinaryOperator::Addition => BinOp::Add,
                    BinaryOperator::Subtraction => BinOp::Sub,
                    BinaryOperator::Multiplication => BinOp::Mul,
                    BinaryOperator::Division => BinOp::Div,
                    BinaryOperator::Remainder => BinOp::Mod,
                    BinaryOperator::BitwiseAnd => BinOp::BitAnd,
                    BinaryOperator::BitwiseOR => BinOp::BitOr,
                    BinaryOperator::BitwiseXOR => BinOp::BitXor,
                    BinaryOperator::ShiftLeft => BinOp::Shl,
                    BinaryOperator::ShiftRight => BinOp::Shr,
                    BinaryOperator::ShiftRightZeroFill => BinOp::UShr,
                    BinaryOperator::Exponential => BinOp::Pow,
                    BinaryOperator::Equality => {
                        if rhs_null || rhs_undef {
                            return self.func.push_node(
                                RvsdgOp::Unary {
                                    op: UnOp::IsNull,
                                    arg: lhs,
                                },
                                line,
                                &self.path_conds,
                            );
                        }
                        if lhs_null || lhs_undef {
                            return self.func.push_node(
                                RvsdgOp::Unary {
                                    op: UnOp::IsNull,
                                    arg: rhs,
                                },
                                line,
                                &self.path_conds,
                            );
                        }
                        BinOp::Eq
                    }
                    BinaryOperator::StrictEquality => {
                        if rhs_null {
                            return self.func.push_node(
                                RvsdgOp::Unary {
                                    op: UnOp::IsStrictNull,
                                    arg: lhs,
                                },
                                line,
                                &self.path_conds,
                            );
                        }
                        if lhs_null {
                            return self.func.push_node(
                                RvsdgOp::Unary {
                                    op: UnOp::IsStrictNull,
                                    arg: rhs,
                                },
                                line,
                                &self.path_conds,
                            );
                        }
                        if rhs_undef {
                            return self.func.push_node(
                                RvsdgOp::Unary {
                                    op: UnOp::IsUndefined,
                                    arg: lhs,
                                },
                                line,
                                &self.path_conds,
                            );
                        }
                        if lhs_undef {
                            return self.func.push_node(
                                RvsdgOp::Unary {
                                    op: UnOp::IsUndefined,
                                    arg: rhs,
                                },
                                line,
                                &self.path_conds,
                            );
                        }
                        BinOp::Eq
                    }
                    BinaryOperator::Inequality => {
                        if rhs_null || rhs_undef {
                            return self.func.push_node(
                                RvsdgOp::Unary {
                                    op: UnOp::IsNotNull,
                                    arg: lhs,
                                },
                                line,
                                &self.path_conds,
                            );
                        }
                        if lhs_null || lhs_undef {
                            return self.func.push_node(
                                RvsdgOp::Unary {
                                    op: UnOp::IsNotNull,
                                    arg: rhs,
                                },
                                line,
                                &self.path_conds,
                            );
                        }
                        BinOp::Ne
                    }
                    BinaryOperator::StrictInequality => {
                        if rhs_null {
                            return self.func.push_node(
                                RvsdgOp::Unary {
                                    op: UnOp::IsNotStrictNull,
                                    arg: lhs,
                                },
                                line,
                                &self.path_conds,
                            );
                        }
                        if lhs_null {
                            return self.func.push_node(
                                RvsdgOp::Unary {
                                    op: UnOp::IsNotStrictNull,
                                    arg: rhs,
                                },
                                line,
                                &self.path_conds,
                            );
                        }
                        if rhs_undef {
                            return self.func.push_node(
                                RvsdgOp::Unary {
                                    op: UnOp::IsNotUndefined,
                                    arg: lhs,
                                },
                                line,
                                &self.path_conds,
                            );
                        }
                        if lhs_undef {
                            return self.func.push_node(
                                RvsdgOp::Unary {
                                    op: UnOp::IsNotUndefined,
                                    arg: rhs,
                                },
                                line,
                                &self.path_conds,
                            );
                        }
                        BinOp::Ne
                    }
                    BinaryOperator::LessThan => BinOp::Lt,
                    BinaryOperator::LessEqualThan => BinOp::Le,
                    BinaryOperator::GreaterThan => BinOp::Gt,
                    BinaryOperator::GreaterEqualThan => BinOp::Ge,
                    BinaryOperator::In => BinOp::In,
                    BinaryOperator::Instanceof => {
                        return self.func.push_node(
                            RvsdgOp::Call {
                                callee: "instanceof".to_string(),
                                receiver: None,
                                args: vec![lhs, rhs],
                                kwargs: Vec::new(),
                                effect_in: self.effect,
                            },
                            line,
                            &self.path_conds,
                        );
                    }
                };
                // Note: JS/TS division by zero evaluates to ±Infinity/NaN (used intentionally in
                // IEEE-754 polyfills like Vue's `1 / x !== 1 / y`), so do not emit a crash sink.
                self.func
                    .push_node(RvsdgOp::Binary { op, lhs, rhs }, line, &self.path_conds)
            }
            Expression::LogicalExpression(l) => {
                let lhs = self.lower_expr(&l.left, env);
                let op = match l.operator {
                    LogicalOperator::And => BinOp::And,
                    LogicalOperator::Or => BinOp::Or,
                    LogicalOperator::Coalesce => BinOp::NullCoalesce,
                };
                // Short-circuit path conditioning on `&&`, `||`, `??` with Gamma-merged env/effect.
                let saved_eff = self.effect;
                let mut rhs_env = env.clone();
                let (branch_cond, rhs_is_then) = match op {
                    BinOp::And => {
                        self.path_conds.push(PathCond {
                            cond: lhs,
                            negated: false,
                        });
                        (lhs, true)
                    }
                    BinOp::Or => {
                        self.path_conds.push(PathCond {
                            cond: lhs,
                            negated: true,
                        });
                        (lhs, false)
                    }
                    BinOp::NullCoalesce => {
                        let is_null = self.func.push_node(
                            RvsdgOp::Unary {
                                op: UnOp::IsNull,
                                arg: lhs,
                            },
                            line,
                            &self.path_conds,
                        );
                        self.path_conds.push(PathCond {
                            cond: is_null,
                            negated: false,
                        });
                        (is_null, true)
                    }
                    _ => unreachable!(),
                };
                let rhs = self.lower_expr(&l.right, &mut rhs_env);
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
                            self.func
                                .push_node(RvsdgOp::Unknown(k.clone()), line, &self.path_conds)
                        });
                        let (then_val, else_val, then_effect, else_effect) = if rhs_is_then {
                            (rv, orig, rhs_eff, saved_eff)
                        } else {
                            (orig, rv, saved_eff, rhs_eff)
                        };
                        let g = self.func.push_node(
                            RvsdgOp::Gamma {
                                cond: branch_cond,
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
                if rhs_eff != saved_eff {
                    let unit =
                        self.func
                            .push_node(RvsdgOp::Const(ConstVal::Null), line, &self.path_conds);
                    self.effect = self.func.push_node(
                        RvsdgOp::Gamma {
                            cond: branch_cond,
                            then_val: unit,
                            else_val: unit,
                            then_effect: if rhs_is_then { rhs_eff } else { saved_eff },
                            else_effect: if rhs_is_then { saved_eff } else { rhs_eff },
                        },
                        line,
                        &self.path_conds,
                    );
                } else {
                    self.effect = saved_eff;
                }
                self.func
                    .push_node(RvsdgOp::Binary { op, lhs, rhs }, line, &self.path_conds)
            }
            Expression::ConditionalExpression(c) => {
                let cond = self.lower_expr(&c.test, env);
                let saved_eff = self.effect;
                let mut then_env = env.clone();
                self.path_conds.push(PathCond {
                    cond,
                    negated: false,
                });
                let then_val = self.lower_expr(&c.consequent, &mut then_env);
                let then_eff = self.effect;
                self.path_conds.pop();
                let mut else_env = env.clone();
                self.effect = saved_eff;
                self.path_conds.push(PathCond {
                    cond,
                    negated: true,
                });
                let else_val = self.lower_expr(&c.alternate, &mut else_env);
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
                            .push_node(RvsdgOp::Unknown(k.clone()), line, &self.path_conds)
                    });
                    let e_node = ev.unwrap_or_else(|| {
                        self.func
                            .push_node(RvsdgOp::Unknown(k.clone()), line, &self.path_conds)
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
                self.effect = if then_eff != saved_eff || else_eff != saved_eff {
                    g
                } else {
                    saved_eff
                };
                g
            }
            Expression::AssignmentExpression(a) => {
                let rhs_raw = self.lower_expr(&a.right, env);
                let rhs = match a.operator {
                    oxc_syntax::operator::AssignmentOperator::Assign => rhs_raw,
                    op => {
                        let bin_op = match op {
                            oxc_syntax::operator::AssignmentOperator::Addition => BinOp::Add,
                            oxc_syntax::operator::AssignmentOperator::Subtraction => BinOp::Sub,
                            oxc_syntax::operator::AssignmentOperator::Multiplication => BinOp::Mul,
                            oxc_syntax::operator::AssignmentOperator::Division => BinOp::Div,
                            oxc_syntax::operator::AssignmentOperator::Remainder => BinOp::Mod,
                            oxc_syntax::operator::AssignmentOperator::BitwiseAnd => BinOp::BitAnd,
                            oxc_syntax::operator::AssignmentOperator::BitwiseOR => BinOp::BitOr,
                            oxc_syntax::operator::AssignmentOperator::BitwiseXOR => BinOp::BitXor,
                            oxc_syntax::operator::AssignmentOperator::ShiftLeft => BinOp::Shl,
                            oxc_syntax::operator::AssignmentOperator::ShiftRight => BinOp::Shr,
                            oxc_syntax::operator::AssignmentOperator::ShiftRightZeroFill => {
                                BinOp::UShr
                            }
                            oxc_syntax::operator::AssignmentOperator::Exponential => BinOp::Pow,
                            oxc_syntax::operator::AssignmentOperator::LogicalOr => BinOp::Or,
                            oxc_syntax::operator::AssignmentOperator::LogicalAnd => BinOp::And,
                            oxc_syntax::operator::AssignmentOperator::LogicalNullish => {
                                BinOp::NullCoalesce
                            }
                            _ => BinOp::Other,
                        };
                        if let AssignmentTarget::AssignmentTargetIdentifier(id) = &a.left
                            && let Some(&prev) = env.get(id.name.as_str())
                        {
                            self.func.push_node(
                                RvsdgOp::Binary {
                                    op: bin_op,
                                    lhs: prev,
                                    rhs: rhs_raw,
                                },
                                line,
                                &self.path_conds,
                            )
                        } else if op == oxc_syntax::operator::AssignmentOperator::LogicalAnd {
                            // `this.x &&= "ok"` leaves `this.x` undefined/null if it was falsy.
                            self.func.push_node(
                                RvsdgOp::Unknown("logical_and_assign".into()),
                                line,
                                &self.path_conds,
                            )
                        } else {
                            rhs_raw
                        }
                    }
                };
                self.bind_assign_target(&a.left, rhs, line, env);
                rhs
            }
            Expression::ObjectExpression(obj) => {
                if obj.properties.is_empty() {
                    return self.func.push_node(
                        RvsdgOp::Const(ConstVal::EmptyObj),
                        line,
                        &self.path_conds,
                    );
                }
                let mut fields = Vec::new();
                for prop in &obj.properties {
                    match prop {
                        ObjectPropertyKind::ObjectProperty(p) => {
                            let k = prop_key_name(&p.key).unwrap_or_else(|| "_dyn".to_string());
                            if p.computed
                                && let Some(key_expr) = p.key.as_expression()
                            {
                                let key_node = self.lower_expr(key_expr, env);
                                fields.push(("_dyn_key".to_string(), key_node));
                            }
                            let v = self.lower_expr(&p.value, env);
                            fields.push((k, v));
                        }
                        ObjectPropertyKind::SpreadProperty(sp) => {
                            let v = self.lower_expr(&sp.argument, env);
                            fields.push(("_spread".to_string(), v));
                        }
                    }
                }
                self.func
                    .push_node(RvsdgOp::ObjPack { fields }, line, &self.path_conds)
            }
            Expression::ArrayExpression(arr) => {
                if arr.elements.is_empty() {
                    return self.func.push_node(
                        RvsdgOp::Const(ConstVal::EmptyList),
                        line,
                        &self.path_conds,
                    );
                }
                let mut fields = Vec::new();
                for (i, el) in arr.elements.iter().enumerate() {
                    match el {
                        oxc_ast::ast::ArrayExpressionElement::SpreadElement(sp) => {
                            fields
                                .push((format!("spread_{i}"), self.lower_expr(&sp.argument, env)));
                        }
                        other => {
                            if let Some(e) = other.as_expression() {
                                fields.push((i.to_string(), self.lower_expr(e, env)));
                            }
                        }
                    }
                }
                self.func
                    .push_node(RvsdgOp::ObjPack { fields }, line, &self.path_conds)
            }
            Expression::StaticMemberExpression(_)
            | Expression::ComputedMemberExpression(_)
            | Expression::PrivateFieldExpression(_) => {
                if let Some(m) = expr.without_parenthesized().as_member_expression() {
                    self.lower_member(m, false, line, env)
                } else {
                    self.func
                        .push_node(RvsdgOp::Unknown("member".into()), line, &self.path_conds)
                }
            }
            Expression::ChainExpression(ch) => {
                let prev_chain = self.in_chain_expr;
                self.in_chain_expr = true;
                let res = match &ch.expression {
                    oxc_ast::ast::ChainElement::CallExpression(c) => {
                        self.lower_call(c, true, line, env)
                    }
                    other => {
                        if let Some(m) = other.as_member_expression() {
                            self.lower_member(m, true, line, env)
                        } else {
                            self.func.push_node(
                                RvsdgOp::Unknown("chain".into()),
                                line,
                                &self.path_conds,
                            )
                        }
                    }
                };
                self.in_chain_expr = prev_chain;
                res
            }
            Expression::CallExpression(c) => self.lower_call(c, false, line, env),
            Expression::NewExpression(ne) => {
                let (callee, receiver) = match ne.callee.without_parenthesized() {
                    Expression::Identifier(id) => {
                        (id.name.to_string(), env.get(id.name.as_str()).copied())
                    }
                    Expression::StaticMemberExpression(s) => (
                        s.property.name.to_string(),
                        Some(self.lower_expr(&s.object, env)),
                    ),
                    _ => ("<new>".to_string(), None),
                };
                let mut args: Vec<NodeId> = Vec::with_capacity(ne.arguments.len());
                let mut kwargs: Vec<(String, NodeId)> = Vec::new();
                for a in &ne.arguments {
                    match a {
                        Argument::SpreadElement(sp) => {
                            let sid = self.lower_expr(&sp.argument, env);
                            args.push(sid);
                            kwargs.push(("_spread".to_string(), sid));
                        }
                        other => {
                            if let Some(e) = other.as_expression() {
                                args.push(self.lower_expr(e, env));
                            }
                        }
                    }
                }
                let cid = self.func.push_node(
                    RvsdgOp::Call {
                        callee,
                        receiver,
                        args,
                        kwargs,
                        effect_in: self.effect,
                    },
                    line,
                    &self.path_conds,
                );
                self.effect = cid;
                cid
            }
            Expression::AwaitExpression(a) => {
                let inner = self.lower_expr(&a.argument, env);
                self.func.awaited_nodes.push(inner);
                inner
            }
            Expression::TSAsExpression(a) => self.lower_expr(&a.expression, env),
            Expression::TSNonNullExpression(a) => self.lower_expr(&a.expression, env),
            Expression::TSSatisfiesExpression(a) => self.lower_expr(&a.expression, env),
            Expression::ArrowFunctionExpression(arrow) => {
                // Synchronous callbacks (e.g. `nodeLess.render(..., (err, out) => { result = out })`)
                // can assign outer `let` bindings or mutate `this.<field>` (e.g. `this.token = null`).
                self.widen_closure_mutations(&arrow.body.statements, line, env);
                let mut mutated_this = std::collections::HashSet::new();
                collect_ts_this_assigned_fields_in_stmts(&arrow.body.statements, &mut mutated_this);
                for fname in mutated_this {
                    if self.is_ctor {
                        self.func.guaranteed_nonnull_fields.retain(|f| f != &fname);
                    }
                    if !self.func.nulled_self_fields.contains(&fname) {
                        self.func.nulled_self_fields.push(fname);
                    }
                }
                let mut local = env.clone();
                // Deferred arrow callbacks may execute after outer uninitialized `let` bindings
                // are assigned (e.g. `let bootstrap; const cb = () => bootstrap.cfg; bootstrap = init();`).
                for (k, v) in local.iter_mut() {
                    if matches!(
                        self.func.node(*v).op,
                        RvsdgOp::Const(ConstVal::Null | ConstVal::Undefined)
                    ) {
                        *v = self.func.push_node(
                            RvsdgOp::Unknown(format!("captured:{k}")),
                            line,
                            &self.path_conds,
                        );
                    }
                }
                for (i, p) in arrow.params.items.iter().enumerate() {
                    let n = self.func.push_node(
                        RvsdgOp::Unknown(format!("cb_arg_{i}")),
                        line,
                        &self.path_conds,
                    );
                    self.bind_pattern(&p.pattern.kind, n, line, &mut local);
                }
                if arrow.expression
                    && let Some(Statement::ExpressionStatement(es)) = arrow.body.statements.first()
                {
                    let saved_rets = self.func.return_nodes.len();
                    let saved_throws = self.func.throw_nodes.len();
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
                    let res = self.lower_expr(&es.expression, &mut local);
                    self.path_conds.truncate(saved_pcs);
                    self.func.return_nodes.truncate(saved_rets);
                    self.func.throw_nodes.truncate(saved_throws);
                    self.effect = saved_eff;
                    res
                } else {
                    // Lower block-bodied arrow statements under a synthetic closure guard while
                    // isolating inner `return`/`throw`/`effect` from the enclosing function.
                    let saved_rets = self.func.return_nodes.len();
                    let saved_throws = self.func.throw_nodes.len();
                    let saved_pcs = self.path_conds.len();
                    let saved_eff = self.effect;
                    let saved_breaks = std::mem::take(&mut self.break_targets);
                    let cb_guard = self.func.push_node(
                        RvsdgOp::Unknown("closure_body".into()),
                        line,
                        &self.path_conds,
                    );
                    self.path_conds.push(PathCond {
                        cond: cb_guard,
                        negated: false,
                    });
                    self.lower_stmts(&arrow.body.statements, &mut local);
                    self.break_targets = saved_breaks;
                    self.path_conds.truncate(saved_pcs);
                    self.func.return_nodes.truncate(saved_rets);
                    self.func.throw_nodes.truncate(saved_throws);
                    self.effect = saved_eff;
                    let mut fields: Vec<(String, NodeId)> =
                        env.iter().map(|(k, &v)| (k.clone(), v)).collect();
                    fields.sort_by(|a, b| a.0.cmp(&b.0));
                    self.func
                        .push_node(RvsdgOp::ObjPack { fields }, line, &self.path_conds)
                }
            }
            Expression::FunctionExpression(fn_expr) => {
                if let Some(body) = &fn_expr.body {
                    self.widen_closure_mutations(&body.statements, line, env);
                    let mut mutated_this = std::collections::HashSet::new();
                    collect_ts_this_assigned_fields_in_stmts(&body.statements, &mut mutated_this);
                    for fname in mutated_this {
                        if self.is_ctor {
                            self.func.guaranteed_nonnull_fields.retain(|f| f != &fname);
                        }
                        if !self.func.nulled_self_fields.contains(&fname) {
                            self.func.nulled_self_fields.push(fname);
                        }
                    }
                    let mut local = env.clone();
                    for (k, v) in local.iter_mut() {
                        if matches!(
                            self.func.node(*v).op,
                            RvsdgOp::Const(ConstVal::Null | ConstVal::Undefined)
                        ) {
                            *v = self.func.push_node(
                                RvsdgOp::Unknown(format!("captured:{k}")),
                                line,
                                &self.path_conds,
                            );
                        }
                    }
                    for (i, p) in fn_expr.params.items.iter().enumerate() {
                        let n = self.func.push_node(
                            RvsdgOp::Unknown(format!("cb_arg_{i}")),
                            line,
                            &self.path_conds,
                        );
                        self.bind_pattern(&p.pattern.kind, n, line, &mut local);
                    }
                    let saved_rets = self.func.return_nodes.len();
                    let saved_throws = self.func.throw_nodes.len();
                    let saved_pcs = self.path_conds.len();
                    let saved_eff = self.effect;
                    let saved_breaks = std::mem::take(&mut self.break_targets);
                    let cb_guard = self.func.push_node(
                        RvsdgOp::Unknown("closure_body".into()),
                        line,
                        &self.path_conds,
                    );
                    self.path_conds.push(PathCond {
                        cond: cb_guard,
                        negated: false,
                    });
                    self.lower_stmts(&body.statements, &mut local);
                    self.break_targets = saved_breaks;
                    self.path_conds.truncate(saved_pcs);
                    self.func.return_nodes.truncate(saved_rets);
                    self.func.throw_nodes.truncate(saved_throws);
                    self.effect = saved_eff;
                }
                let mut fields: Vec<(String, NodeId)> =
                    env.iter().map(|(k, &v)| (k.clone(), v)).collect();
                fields.sort_by(|a, b| a.0.cmp(&b.0));
                self.func
                    .push_node(RvsdgOp::ObjPack { fields }, line, &self.path_conds)
            }
            Expression::TaggedTemplateExpression(tt) => {
                let (callee, receiver) = match tt.tag.without_parenthesized() {
                    Expression::Identifier(id) => {
                        (id.name.to_string(), env.get(id.name.as_str()).copied())
                    }
                    Expression::StaticMemberExpression(s) => (
                        s.property.name.to_string(),
                        Some(self.lower_expr(&s.object, env)),
                    ),
                    other => ("<tag>".to_string(), Some(self.lower_expr(other, env))),
                };
                let mut args: Vec<NodeId> = tt
                    .quasi
                    .expressions
                    .iter()
                    .map(|e| self.lower_expr(e, env))
                    .collect();
                for q in &tt.quasi.quasis {
                    let raw = q.value.raw.as_str();
                    if !raw.is_empty() {
                        args.push(self.func.push_node(
                            RvsdgOp::Const(ConstVal::Str(raw.to_string())),
                            line,
                            &self.path_conds,
                        ));
                    }
                }
                let cid = self.func.push_node(
                    RvsdgOp::Call {
                        callee,
                        receiver,
                        args,
                        kwargs: Vec::new(),
                        effect_in: self.effect,
                    },
                    line,
                    &self.path_conds,
                );
                self.effect = cid;
                cid
            }
            Expression::TemplateLiteral(tl) => {
                let mut fields: Vec<(String, NodeId)> = tl
                    .expressions
                    .iter()
                    .enumerate()
                    .map(|(i, e)| (i.to_string(), self.lower_expr(e, env)))
                    .collect();
                for (i, q) in tl.quasis.iter().enumerate() {
                    let raw = q.value.raw.as_str();
                    if !raw.is_empty() {
                        let qn = self.func.push_node(
                            RvsdgOp::Const(ConstVal::Str(raw.to_string())),
                            line,
                            &self.path_conds,
                        );
                        fields.push((format!("quasi_{i}"), qn));
                    }
                }
                self.func
                    .push_node(RvsdgOp::ObjPack { fields }, line, &self.path_conds)
            }
            _ => self
                .func
                .push_node(RvsdgOp::Unknown("expr".into()), line, &self.path_conds),
        }
    }

    fn bind_assign_target(
        &mut self,
        target: &AssignmentTarget<'_>,
        rhs: NodeId,
        line: usize,
        env: &mut HashMap<String, NodeId>,
    ) {
        if self.depth >= MAX_LOWER_DEPTH {
            return;
        }
        self.depth += 1;
        self.bind_assign_target_inner(target, rhs, line, env);
        self.depth -= 1;
    }

    fn bind_assign_target_inner(
        &mut self,
        target: &AssignmentTarget<'_>,
        rhs: NodeId,
        line: usize,
        env: &mut HashMap<String, NodeId>,
    ) {
        match target {
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                env.insert(id.name.to_string(), rhs);
            }
            AssignmentTarget::StaticMemberExpression(sm) => {
                if matches!(sm.object, Expression::ThisExpression(_)) {
                    let fname = sm.property.name.to_string();
                    if self.func.is_provably_nonnull_node(rhs, 0) {
                        if self.is_ctor
                            && self.path_conds.is_empty()
                            && !self.func.guaranteed_nonnull_fields.contains(&fname)
                        {
                            self.func.guaranteed_nonnull_fields.push(fname);
                        }
                    } else {
                        if self.is_ctor {
                            self.func.guaranteed_nonnull_fields.retain(|f| f != &fname);
                        }
                        if !self.func.nulled_self_fields.contains(&fname) {
                            self.func.nulled_self_fields.push(fname);
                        }
                    }
                }
                let obj = self.lower_expr(&sm.object, env);
                self.effect = self.func.push_node(
                    RvsdgOp::Effect {
                        kind: EffectKind::MutateObj,
                        args: vec![obj, rhs],
                        effect_in: self.effect,
                    },
                    line,
                    &self.path_conds,
                );
            }
            AssignmentTarget::ComputedMemberExpression(cm) => {
                let obj = self.lower_expr(&cm.object, env);
                let prop = self.lower_expr(&cm.expression, env);
                self.effect = self.func.push_node(
                    RvsdgOp::Effect {
                        kind: EffectKind::MutateObj,
                        args: vec![obj, prop, rhs],
                        effect_in: self.effect,
                    },
                    line,
                    &self.path_conds,
                );
            }
            AssignmentTarget::PrivateFieldExpression(pf) => {
                let obj = self.lower_expr(&pf.object, env);
                self.effect = self.func.push_node(
                    RvsdgOp::Effect {
                        kind: EffectKind::MutateObj,
                        args: vec![obj, rhs],
                        effect_in: self.effect,
                    },
                    line,
                    &self.path_conds,
                );
            }
            AssignmentTarget::ArrayAssignmentTarget(arr) => {
                for (i, el) in arr.elements.iter().enumerate() {
                    if let Some(maybe_default) = el {
                        let idx = self.func.push_node(
                            RvsdgOp::Const(ConstVal::Int(i as i64)),
                            line,
                            &self.path_conds,
                        );
                        let got = self.func.push_node(
                            RvsdgOp::IndexGet {
                                base: rhs,
                                index: idx,
                            },
                            line,
                            &self.path_conds,
                        );
                        self.bind_maybe_default_assign_target(maybe_default, got, line, env);
                    }
                }
                if let Some(rest) = &arr.rest {
                    self.bind_assign_target(&rest.target, rhs, line, env);
                }
            }
            AssignmentTarget::ObjectAssignmentTarget(obj) => {
                for prop in &obj.properties {
                    match prop {
                        oxc_ast::ast::AssignmentTargetProperty::AssignmentTargetPropertyIdentifier(
                            p,
                        ) => {
                            let got = self.func.push_node(
                                RvsdgOp::ObjGet {
                                    base: rhs,
                                    field: p.binding.name.to_string(),
                                    safe_default: false,
                                },
                                line,
                                &self.path_conds,
                            );
                            env.insert(p.binding.name.to_string(), got);
                        }
                        oxc_ast::ast::AssignmentTargetProperty::AssignmentTargetPropertyProperty(
                            p,
                        ) => {
                            let k = prop_key_name(&p.name).unwrap_or_else(|| "_dyn".to_string());
                            let got = self.func.push_node(
                                RvsdgOp::ObjGet {
                                    base: rhs,
                                    field: k,
                                    safe_default: false,
                                },
                                line,
                                &self.path_conds,
                            );
                            self.bind_maybe_default_assign_target(&p.binding, got, line, env);
                        }
                    }
                }
                if let Some(rest) = &obj.rest {
                    self.bind_assign_target(&rest.target, rhs, line, env);
                }
            }
            AssignmentTarget::TSAsExpression(a) => {
                if let Some(id) = a
                    .expression
                    .without_parenthesized()
                    .get_identifier_reference()
                {
                    env.insert(id.name.to_string(), rhs);
                }
            }
            AssignmentTarget::TSNonNullExpression(a) => {
                if let Some(id) = a
                    .expression
                    .without_parenthesized()
                    .get_identifier_reference()
                {
                    env.insert(id.name.to_string(), rhs);
                }
            }
            AssignmentTarget::TSTypeAssertion(a) => {
                if let Some(id) = a
                    .expression
                    .without_parenthesized()
                    .get_identifier_reference()
                {
                    env.insert(id.name.to_string(), rhs);
                }
            }
            AssignmentTarget::TSSatisfiesExpression(a) => {
                if let Some(id) = a
                    .expression
                    .without_parenthesized()
                    .get_identifier_reference()
                {
                    env.insert(id.name.to_string(), rhs);
                }
            }
            AssignmentTarget::TSInstantiationExpression(_) => {}
        }
    }

    fn bind_maybe_default_assign_target(
        &mut self,
        target: &oxc_ast::ast::AssignmentTargetMaybeDefault<'_>,
        val: NodeId,
        line: usize,
        env: &mut HashMap<String, NodeId>,
    ) {
        match target {
            oxc_ast::ast::AssignmentTargetMaybeDefault::AssignmentTargetWithDefault(d) => {
                let def = self.lower_expr(&d.init, env);
                let coalesced = self.func.push_node(
                    RvsdgOp::Binary {
                        op: BinOp::NullCoalesce,
                        lhs: val,
                        rhs: def,
                    },
                    line,
                    &self.path_conds,
                );
                self.bind_assign_target(&d.binding, coalesced, line, env);
            }
            other => {
                if let Some(at) = other.as_assignment_target() {
                    self.bind_assign_target(at, val, line, env);
                }
            }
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

    fn lower_member(
        &mut self,
        m: &MemberExpression<'_>,
        optional_chain: bool,
        line: usize,
        env: &mut HashMap<String, NodeId>,
    ) -> NodeId {
        match m {
            MemberExpression::StaticMemberExpression(s) => {
                let base = self.lower_expr(&s.object, env);
                let explicit_nonnull = matches!(
                    s.object.without_parenthesized(),
                    Expression::TSNonNullExpression(_)
                );
                let short_circuited = self.in_chain_expr && ts_chain_has_optional_prefix(&s.object);
                let optional_access = optional_chain || s.optional || short_circuited;
                let suppress_deref = optional_access || explicit_nonnull;
                if !suppress_deref && !matches!(s.object, Expression::ThisExpression(_)) {
                    self.func.safety_checks.push(SafetyCheck {
                        sink: SinkKind::DerefNonNull,
                        target: base,
                        target_name: ts_expr_ident(&s.object),
                        line,
                        path_conds: self.path_conds.clone(),
                    });
                }
                if s.property.name.as_str() == "length" {
                    let len_node = self.func.push_node(
                        RvsdgOp::Unary {
                            op: UnOp::Len,
                            arg: base,
                        },
                        line,
                        &self.path_conds,
                    );
                    if optional_access {
                        let cond = self.func.push_node(
                            RvsdgOp::Unary {
                                op: UnOp::IsNotNull,
                                arg: base,
                            },
                            line,
                            &self.path_conds,
                        );
                        let null_val = self.func.push_node(
                            RvsdgOp::Const(ConstVal::Undefined),
                            line,
                            &self.path_conds,
                        );
                        return self.func.push_node(
                            RvsdgOp::Gamma {
                                cond,
                                then_val: len_node,
                                else_val: null_val,
                                then_effect: self.effect,
                                else_effect: self.effect,
                            },
                            line,
                            &self.path_conds,
                        );
                    }
                    return len_node;
                }
                self.func.push_node(
                    RvsdgOp::ObjGet {
                        base,
                        field: s.property.name.to_string(),
                        safe_default: optional_access,
                    },
                    line,
                    &self.path_conds,
                )
            }
            MemberExpression::ComputedMemberExpression(c) => {
                // In JS/TS, out-of-bounds indexing (`arr[0]`) evaluates to `undefined` and never
                // throws an IndexError (e.g. `arr[0]?.offset ?? 0` is safe), so do not emit `SeqNonEmpty`.
                let base = self.lower_expr(&c.object, env);
                let prev_chain = self.in_chain_expr;
                self.in_chain_expr = false;
                let idx = self.lower_expr(&c.expression, env);
                self.in_chain_expr = prev_chain;
                self.func.push_node(
                    RvsdgOp::IndexGet { base, index: idx },
                    line,
                    &self.path_conds,
                )
            }
            MemberExpression::PrivateFieldExpression(p) => {
                let base = self.lower_expr(&p.object, env);
                let short_circuited = self.in_chain_expr && ts_chain_has_optional_prefix(&p.object);
                self.func.push_node(
                    RvsdgOp::ObjGet {
                        base,
                        field: p.field.name.to_string(),
                        safe_default: optional_chain || p.optional || short_circuited,
                    },
                    line,
                    &self.path_conds,
                )
            }
        }
    }

    fn lower_call(
        &mut self,
        c: &oxc_ast::ast::CallExpression<'_>,
        optional_chain: bool,
        line: usize,
        env: &mut HashMap<String, NodeId>,
    ) -> NodeId {
        let mut is_optional_receiver_call = false;
        let (callee, receiver) = match c.callee.without_parenthesized() {
            Expression::Identifier(id) => (id.name.to_string(), env.get(id.name.as_str()).copied()),
            Expression::StaticMemberExpression(s) => {
                let recv = self.lower_expr(&s.object, env);
                let prop = s.property.name.as_str();
                let is_promise_combinator = matches!(prop, "then" | "catch" | "finally");
                let explicit_nonnull = matches!(
                    s.object.without_parenthesized(),
                    Expression::TSNonNullExpression(_)
                );
                let short_circuited = self.in_chain_expr && ts_chain_has_optional_prefix(&s.object);
                let safe = optional_chain
                    || s.optional
                    || is_promise_combinator
                    || explicit_nonnull
                    || short_circuited;
                if s.optional && !matches!(s.object, Expression::ThisExpression(_)) {
                    is_optional_receiver_call = true;
                }
                if !safe && !matches!(s.object, Expression::ThisExpression(_)) {
                    self.func.safety_checks.push(SafetyCheck {
                        sink: SinkKind::DerefNonNull,
                        target: recv,
                        target_name: ts_expr_ident(&s.object),
                        line,
                        path_conds: self.path_conds.clone(),
                    });
                }
                (prop.to_string(), Some(recv))
            }
            _ => ("<call>".to_string(), None),
        };
        let prev_chain = self.in_chain_expr;
        self.in_chain_expr = false;
        let mut args: Vec<NodeId> = Vec::with_capacity(c.arguments.len());
        let mut call_kwargs: Vec<(String, NodeId)> = Vec::new();
        for a in &c.arguments {
            match a {
                Argument::SpreadElement(sp) => {
                    let sid = self.lower_expr(&sp.argument, env);
                    args.push(sid);
                    call_kwargs.push(("_spread".to_string(), sid));
                }
                other => {
                    if let Some(e) = other.as_expression() {
                        args.push(self.lower_expr(e, env));
                    }
                }
            }
        }
        self.in_chain_expr = prev_chain;
        // Note: JS/TS `String.prototype.substring(start, end)` clamps negative indices to `0`
        // (ECMAScript §22.1.3.25) and never slices from the end like `slice(0, -1)`.
        if (callee == "slice" || callee == "substring")
            && let Some(recv) = receiver
        {
            let start = args.first().copied();
            let end = args.get(1).copied();
            if callee == "slice"
                && let Some(end_id) = end
            {
                self.func.safety_checks.push(SafetyCheck {
                    sink: SinkKind::IndexNonNeg,
                    target: end_id,
                    target_name: c
                        .arguments
                        .get(1)
                        .and_then(|a| a.as_expression())
                        .and_then(ts_expr_ident),
                    line,
                    path_conds: self.path_conds.clone(),
                });
            }
            return self.func.push_node(
                RvsdgOp::Slice {
                    base: recv,
                    start,
                    end,
                },
                line,
                &self.path_conds,
            );
        }
        let call_id = self.func.push_node(
            RvsdgOp::Call {
                callee: callee.clone(),
                receiver,
                args: args.clone(),
                kwargs: call_kwargs,
                effect_in: self.effect,
            },
            line,
            &self.path_conds,
        );
        // Track in-place array mutation (`xs.push(v)` / `xs.unshift(v)` / `xs.splice(...)`) so
        // `const xs = []` is no longer proven permanently empty after mutation.
        if matches!(callee.as_str(), "push" | "unshift" | "splice")
            && let Expression::StaticMemberExpression(s) = c.callee.without_parenthesized()
            && let Expression::Identifier(id) = s.object.without_parenthesized()
            && env.contains_key(id.name.as_str())
        {
            let elem = args.first().copied().unwrap_or(call_id);
            let non_empty_seq = self.func.push_node(
                RvsdgOp::ObjPack {
                    fields: vec![("0".to_string(), elem)],
                },
                line,
                &self.path_conds,
            );
            env.insert(id.name.to_string(), non_empty_seq);
        }
        // Calling a JS-hoisted nested `function initSuite()` defined later in this function may
        // assign outer `let` bindings before its declaration line is lowered!
        if receiver.is_none()
            && let Some(mutated_names) = self.hoisted_fn_mutations.get(&callee).cloned()
        {
            for mname in mutated_names {
                if let Some(&prev) = env.get(&mname) {
                    let dyn_val = self.func.push_node(
                        RvsdgOp::Unknown(format!("closure_mut:{mname}")),
                        line,
                        &self.path_conds,
                    );
                    if matches!(
                        self.func.node(prev).op,
                        RvsdgOp::Const(ConstVal::Null | ConstVal::Undefined)
                    ) {
                        env.insert(mname, dyn_val);
                    } else {
                        let cond = self.func.push_node(
                            RvsdgOp::Unknown("hoisted_call".into()),
                            line,
                            &self.path_conds,
                        );
                        let g = self.func.push_node(
                            RvsdgOp::Gamma {
                                cond,
                                then_val: dyn_val,
                                else_val: prev,
                                then_effect: self.effect,
                                else_effect: self.effect,
                            },
                            line,
                            &self.path_conds,
                        );
                        env.insert(mname, g);
                    }
                }
            }
        }
        // Passing an empty collection literal (`const xs = []`) to a non-pure helper
        // (`getPointSnaps(..., xs)`) may populate it in place — widen it!
        if !is_pure_ts_builtin(&callee) {
            for arg in &c.arguments {
                if let Some(Expression::Identifier(id)) =
                    arg.as_expression().map(|e| e.without_parenthesized())
                    && let Some(&cur_id) = env.get(id.name.as_str())
                    && matches!(
                        self.func.node(cur_id).op,
                        RvsdgOp::Const(ConstVal::EmptyList | ConstVal::EmptyObj)
                    )
                {
                    let widened = self.func.push_node(
                        RvsdgOp::Unknown(format!("mutated_arg:{}", id.name)),
                        line,
                        &self.path_conds,
                    );
                    env.insert(id.name.to_string(), widened);
                }
            }
        }
        if matches!(callee.as_str(), "acquire" | "createConnection" | "openSync")
            || (callee == "acquire" && receiver.is_some())
        {
            let res_target = if callee == "acquire" {
                receiver.unwrap_or(call_id)
            } else {
                call_id
            };
            self.func.safety_checks.push(SafetyCheck {
                sink: SinkKind::ResourceLeak {
                    acquire_callee: callee.clone(),
                    acquire_line: line,
                },
                target: res_target,
                target_name: Some(callee.clone()),
                line,
                path_conds: self.path_conds.clone(),
            });
        }
        if !is_pure_ts_builtin(&callee) {
            self.effect = call_id;
        }
        if is_optional_receiver_call && let Some(recv) = receiver {
            let cond = self.func.push_node(
                RvsdgOp::Unary {
                    op: UnOp::IsNotNull,
                    arg: recv,
                },
                line,
                &self.path_conds,
            );
            let null_val =
                self.func
                    .push_node(RvsdgOp::Const(ConstVal::Undefined), line, &self.path_conds);
            return self.func.push_node(
                RvsdgOp::Gamma {
                    cond,
                    then_val: call_id,
                    else_val: null_val,
                    then_effect: self.effect,
                    else_effect: self.effect,
                },
                line,
                &self.path_conds,
            );
        }
        call_id
    }

    fn widen_ts_loop_assigned_consts(
        &mut self,
        stmts: &[Statement<'_>],
        update: Option<&Expression<'_>>,
        line: usize,
        env: &mut HashMap<String, NodeId>,
    ) {
        let mut assigned = std::collections::BTreeSet::new();
        collect_ts_assigned_idents(stmts, &mut assigned);
        if let Some(upd) = update {
            collect_ts_assigned_idents_in_expr(upd, &mut assigned);
        }
        for name in assigned {
            if let Some(&prev) = env.get(&name)
                && matches!(self.func.node(prev).op, RvsdgOp::Const(_))
            {
                let widened = self.func.push_node(
                    RvsdgOp::Unknown(format!("loop_var:{name}")),
                    line,
                    &self.path_conds,
                );
                env.insert(name, widened);
            }
        }
    }

    fn widen_closure_mutations(
        &mut self,
        stmts: &[Statement<'_>],
        line: usize,
        env: &mut HashMap<String, NodeId>,
    ) {
        let mut mutated = std::collections::BTreeSet::new();
        collect_ts_assigned_idents(stmts, &mut mutated);
        for name in mutated {
            if let Some(&prev) = env.get(&name) {
                let dyn_val = self.func.push_node(
                    RvsdgOp::Unknown(format!("closure_mut:{name}")),
                    line,
                    &self.path_conds,
                );
                let cond = self.func.push_node(
                    RvsdgOp::Unknown("closure_called".into()),
                    line,
                    &self.path_conds,
                );
                let g = self.func.push_node(
                    RvsdgOp::Gamma {
                        cond,
                        then_val: dyn_val,
                        else_val: prev,
                        then_effect: self.effect,
                        else_effect: self.effect,
                    },
                    line,
                    &self.path_conds,
                );
                env.insert(name, g);
            }
        }
    }

    fn merge_branch_envs(
        &mut self,
        branches: Vec<(HashMap<String, NodeId>, NodeId)>,
        base_cond: NodeId,
        line: usize,
        env: &mut HashMap<String, NodeId>,
    ) {
        let mut iter = branches.into_iter();
        let Some((mut acc_env, mut acc_eff)) = iter.next() else {
            return;
        };
        for (b_env, b_eff) in iter {
            // Give each merge step a globally unique opaque predicate tied to `base_cond` (for
            // control-dependence / S2 `param_interferes`) via `BinOp::Other` so neither outer
            // guards on `disc` (e.g. `if (k > 5)`) nor nested switches/labels can collapse or
            // erase surviving branches under `resolve_fact_under_path` / `same_pure_cond`!
            let tag = self.func.push_node(
                RvsdgOp::Unknown(format!("branch_merge_{}", self.func.nodes.len())),
                line,
                &self.path_conds,
            );
            let cond = self.func.push_node(
                RvsdgOp::Binary {
                    op: BinOp::Other,
                    lhs: base_cond,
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
                                cond,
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
                        cond,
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

    fn lower_switch_merge(
        &mut self,
        sw: &oxc_ast::ast::SwitchStatement<'_>,
        disc: NodeId,
        env: &mut HashMap<String, NodeId>,
    ) {
        let line = self.line_of(sw.span);
        let pre_env = env.clone();
        let pre_eff = self.effect;
        let saved_pcs = self.path_conds.len();
        let mut has_default = false;
        let mut surviving: Vec<(HashMap<String, NodeId>, NodeId)> = Vec::new();
        let mut fallthrough_env: Option<(HashMap<String, NodeId>, NodeId)> = None;
        let mut prior_case_guards: Vec<NodeId> = Vec::new();
        let total_cases = sw.cases.len();

        for (case_idx, case) in sw.cases.iter().enumerate() {
            let cline = self.line_of(case.span);
            let is_fallthrough = fallthrough_env.is_some();
            let (guard, is_concrete_case) = if let Some(test) = &case.test {
                let rhs_node = self.lower_expr(test, env);
                let g = if ts_expr_is_null_literal(test) {
                    self.func.push_node(
                        RvsdgOp::Unary {
                            op: UnOp::IsStrictNull,
                            arg: disc,
                        },
                        cline,
                        &self.path_conds,
                    )
                } else if ts_expr_is_undefined_ident(test) {
                    self.func.push_node(
                        RvsdgOp::Unary {
                            op: UnOp::IsUndefined,
                            arg: disc,
                        },
                        cline,
                        &self.path_conds,
                    )
                } else {
                    self.func.push_node(
                        RvsdgOp::Binary {
                            op: BinOp::Eq,
                            lhs: disc,
                            rhs: rhs_node,
                        },
                        cline,
                        &self.path_conds,
                    )
                };
                (g, true)
            } else {
                has_default = true;
                (
                    self.func.push_node(
                        RvsdgOp::Unknown("switch_default".into()),
                        cline,
                        &self.path_conds,
                    ),
                    false,
                )
            };
            if !is_fallthrough {
                for &pg in &prior_case_guards {
                    self.path_conds.push(PathCond {
                        cond: pg,
                        negated: true,
                    });
                }
                self.path_conds.push(PathCond {
                    cond: guard,
                    negated: false,
                });
            }
            let mut case_env = if let Some((ft_env, ft_eff)) = fallthrough_env.take() {
                if ft_env == pre_env {
                    ft_env
                } else {
                    let mut merged = pre_env.clone();
                    self.merge_branch_envs(
                        vec![(pre_env.clone(), pre_eff), (ft_env, ft_eff)],
                        guard,
                        cline,
                        &mut merged,
                    );
                    merged
                }
            } else {
                pre_env.clone()
            };
            self.effect = pre_eff;
            // Push an unlabeled switch break frame so every `break;` (whether top-level, inside
            // `{ ... break; }`, or inside `if (cond) { x = v; break; }`) records its exact env!
            self.break_targets.push(TsBreakTarget {
                label: None,
                collect: true,
                exits: Vec::new(),
            });
            self.lower_stmts(&case.consequent, &mut case_env);
            let case_exits = self
                .break_targets
                .pop()
                .map(|f| f.exits)
                .unwrap_or_default();
            let case_eff = self.effect;
            self.path_conds.truncate(saved_pcs);

            surviving.extend(case_exits);
            let terminates = case.consequent.iter().any(ts_stmt_terminates);
            if !terminates {
                if case_idx + 1 == total_cases {
                    surviving.push((case_env, case_eff));
                } else {
                    fallthrough_env = Some((case_env, case_eff));
                }
            }
            if is_concrete_case {
                prior_case_guards.push(guard);
            }
        }
        if !has_default {
            surviving.push((pre_env, pre_eff));
        }
        self.merge_branch_envs(surviving, disc, line, env);
    }
}

fn ts_expr_ident(expr: &Expression<'_>) -> Option<String> {
    match expr.without_parenthesized() {
        Expression::Identifier(id) => Some(id.name.to_string()),
        Expression::StaticMemberExpression(s) => {
            ts_expr_ident(&s.object).map(|b| format!("{b}.{}", s.property.name))
        }
        _ => None,
    }
}

fn ts_expr_is_non_decreasing_update(expr: &Expression<'_>, var: &str) -> bool {
    match expr.without_parenthesized() {
        Expression::UpdateExpression(u)
            if matches!(u.operator, oxc_syntax::operator::UpdateOperator::Increment) =>
        {
            matches!(
                &u.argument,
                oxc_ast::ast::SimpleAssignmentTarget::AssignmentTargetIdentifier(id)
                    if id.name.as_str() == var
            )
        }
        Expression::AssignmentExpression(a)
            if matches!(
                a.operator,
                oxc_syntax::operator::AssignmentOperator::Addition
            ) =>
        {
            matches!(
                &a.left,
                AssignmentTarget::AssignmentTargetIdentifier(id) if id.name.as_str() == var
            ) && matches!(eval_simple_ts_const(&a.right), ConstVal::Int(k) if k >= 0)
        }
        _ => false,
    }
}

fn find_single_ts_break_guard<'a>(body: &'a Statement<'a>) -> Option<&'a Expression<'a>> {
    let stmts: &[Statement<'a>] = match body {
        Statement::BlockStatement(b) => &b.body,
        other => std::slice::from_ref(other),
    };
    let mut guards: Vec<&'a Expression<'a>> = Vec::new();
    let mut has_unconditional_or_nested_break = false;
    fn scan<'a>(
        stmts: &'a [Statement<'a>],
        guards: &mut Vec<&'a Expression<'a>>,
        other_break: &mut bool,
        in_nested_loop: bool,
    ) {
        for s in stmts {
            match s {
                Statement::BreakStatement(_) if !in_nested_loop => *other_break = true,
                Statement::IfStatement(i) if !in_nested_loop => {
                    let cons_breaks = matches!(&i.consequent, Statement::BreakStatement(_))
                        || matches!(
                            &i.consequent,
                            Statement::BlockStatement(b) if b.body.last().is_some_and(|st| matches!(st, Statement::BreakStatement(_)))
                        );
                    if cons_breaks && i.alternate.is_none() {
                        guards.push(&i.test);
                    } else {
                        scan(
                            std::slice::from_ref(&i.consequent),
                            guards,
                            other_break,
                            false,
                        );
                        if let Some(alt) = &i.alternate {
                            scan(std::slice::from_ref(alt), guards, other_break, false);
                        }
                    }
                }
                Statement::BlockStatement(b) => scan(&b.body, guards, other_break, in_nested_loop),
                Statement::ForStatement(_)
                | Statement::ForInStatement(_)
                | Statement::ForOfStatement(_)
                | Statement::WhileStatement(_)
                | Statement::DoWhileStatement(_)
                | Statement::SwitchStatement(_) => {}
                _ => {}
            }
        }
    }
    scan(
        stmts,
        &mut guards,
        &mut has_unconditional_or_nested_break,
        false,
    );
    if !has_unconditional_or_nested_break && guards.len() == 1 {
        Some(guards[0])
    } else {
        None
    }
}

fn collect_ts_hoisted_fn_mutations(stmts: &[Statement<'_>]) -> HashMap<String, Vec<String>> {
    let mut map = HashMap::new();
    for s in stmts {
        if let Statement::FunctionDeclaration(f) = s
            && let Some(id) = &f.id
            && let Some(body) = &f.body
        {
            let mut mutated = std::collections::BTreeSet::new();
            collect_ts_assigned_idents(&body.statements, &mut mutated);
            if !mutated.is_empty() {
                map.insert(id.name.to_string(), mutated.into_iter().collect());
            }
        }
    }
    map
}

fn collect_ts_read_idents(stmts: &[Statement<'_>], out: &mut std::collections::BTreeSet<String>) {
    use oxc_ast::Visit;
    struct ReadFinder<'a> {
        out: &'a mut std::collections::BTreeSet<String>,
        depth: u16,
    }
    impl<'a> Visit<'a> for ReadFinder<'_> {
        fn visit_statement(&mut self, stmt: &Statement<'a>) {
            if self.depth >= MAX_LOWER_DEPTH {
                return;
            }
            self.depth += 1;
            walk::walk_statement(self, stmt);
            self.depth -= 1;
        }
        fn visit_expression(&mut self, expr: &Expression<'a>) {
            if self.depth >= MAX_LOWER_DEPTH {
                return;
            }
            self.depth += 1;
            walk::walk_expression(self, expr);
            self.depth -= 1;
        }
        fn visit_assignment_target(&mut self, target: &AssignmentTarget<'a>) {
            if self.depth >= MAX_LOWER_DEPTH {
                return;
            }
            self.depth += 1;
            walk::walk_assignment_target(self, target);
            self.depth -= 1;
        }
        fn visit_binding_pattern(&mut self, pat: &oxc_ast::ast::BindingPattern<'a>) {
            if self.depth >= MAX_LOWER_DEPTH {
                return;
            }
            self.depth += 1;
            walk::walk_binding_pattern(self, pat);
            self.depth -= 1;
        }
        fn visit_ts_type(&mut self, ty: &TSType<'a>) {
            if self.depth >= MAX_LOWER_DEPTH {
                return;
            }
            self.depth += 1;
            walk::walk_ts_type(self, ty);
            self.depth -= 1;
        }
        fn visit_identifier_reference(&mut self, id: &oxc_ast::ast::IdentifierReference<'a>) {
            self.out.insert(id.name.to_string());
        }
    }
    let mut finder = ReadFinder { out, depth: 0 };
    for s in stmts {
        finder.visit_statement(s);
    }
}

fn collect_ts_assigned_idents_in_expr(
    expr: &Expression<'_>,
    out: &mut std::collections::BTreeSet<String>,
) {
    use oxc_ast::Visit;
    struct AssignExprFinder<'a> {
        out: &'a mut std::collections::BTreeSet<String>,
        depth: u16,
    }
    impl<'a> Visit<'a> for AssignExprFinder<'_> {
        fn visit_statement(&mut self, stmt: &Statement<'a>) {
            if self.depth >= MAX_LOWER_DEPTH {
                return;
            }
            self.depth += 1;
            walk::walk_statement(self, stmt);
            self.depth -= 1;
        }
        fn visit_expression(&mut self, expr: &Expression<'a>) {
            if self.depth >= MAX_LOWER_DEPTH {
                return;
            }
            self.depth += 1;
            walk::walk_expression(self, expr);
            self.depth -= 1;
        }
        fn visit_assignment_target(&mut self, target: &AssignmentTarget<'a>) {
            if self.depth >= MAX_LOWER_DEPTH {
                return;
            }
            self.depth += 1;
            if let AssignmentTarget::AssignmentTargetIdentifier(id) = target {
                self.out.insert(id.name.to_string());
            }
            oxc_ast::visit::walk::walk_assignment_target(self, target);
            self.depth -= 1;
        }
        fn visit_binding_pattern(&mut self, pat: &oxc_ast::ast::BindingPattern<'a>) {
            if self.depth >= MAX_LOWER_DEPTH {
                return;
            }
            self.depth += 1;
            walk::walk_binding_pattern(self, pat);
            self.depth -= 1;
        }
        fn visit_ts_type(&mut self, _ty: &TSType<'a>) {}
        fn visit_simple_assignment_target(
            &mut self,
            target: &oxc_ast::ast::SimpleAssignmentTarget<'a>,
        ) {
            if let oxc_ast::ast::SimpleAssignmentTarget::AssignmentTargetIdentifier(id) = target {
                self.out.insert(id.name.to_string());
            }
            oxc_ast::visit::walk::walk_simple_assignment_target(self, target);
        }
    }
    let mut finder = AssignExprFinder { out, depth: 0 };
    finder.visit_expression(expr);
}

fn collect_ts_assigned_idents(
    stmts: &[Statement<'_>],
    out: &mut std::collections::BTreeSet<String>,
) {
    use oxc_ast::Visit;
    struct AssignFinder<'a> {
        out: &'a mut std::collections::BTreeSet<String>,
        depth: u16,
    }
    impl<'a> Visit<'a> for AssignFinder<'_> {
        fn visit_statement(&mut self, stmt: &Statement<'a>) {
            if self.depth >= MAX_LOWER_DEPTH {
                return;
            }
            self.depth += 1;
            walk::walk_statement(self, stmt);
            self.depth -= 1;
        }
        fn visit_expression(&mut self, expr: &Expression<'a>) {
            if self.depth >= MAX_LOWER_DEPTH {
                return;
            }
            self.depth += 1;
            walk::walk_expression(self, expr);
            self.depth -= 1;
        }
        fn visit_assignment_target(&mut self, target: &AssignmentTarget<'a>) {
            if self.depth >= MAX_LOWER_DEPTH {
                return;
            }
            self.depth += 1;
            if let AssignmentTarget::AssignmentTargetIdentifier(id) = target {
                self.out.insert(id.name.to_string());
            }
            oxc_ast::visit::walk::walk_assignment_target(self, target);
            self.depth -= 1;
        }
        fn visit_binding_pattern(&mut self, pat: &oxc_ast::ast::BindingPattern<'a>) {
            if self.depth >= MAX_LOWER_DEPTH {
                return;
            }
            self.depth += 1;
            walk::walk_binding_pattern(self, pat);
            self.depth -= 1;
        }
        fn visit_ts_type(&mut self, _ty: &TSType<'a>) {}
        fn visit_simple_assignment_target(
            &mut self,
            target: &oxc_ast::ast::SimpleAssignmentTarget<'a>,
        ) {
            if let oxc_ast::ast::SimpleAssignmentTarget::AssignmentTargetIdentifier(id) = target {
                self.out.insert(id.name.to_string());
            }
            oxc_ast::visit::walk::walk_simple_assignment_target(self, target);
        }
    }
    let mut finder = AssignFinder { out, depth: 0 };
    for s in stmts {
        finder.visit_statement(s);
    }
}

fn ts_chain_has_optional_prefix(expr: &Expression<'_>) -> bool {
    match expr {
        Expression::StaticMemberExpression(s) => {
            s.optional || ts_chain_has_optional_prefix(&s.object)
        }
        Expression::ComputedMemberExpression(c) => {
            c.optional || ts_chain_has_optional_prefix(&c.object)
        }
        Expression::PrivateFieldExpression(p) => {
            p.optional || ts_chain_has_optional_prefix(&p.object)
        }
        Expression::CallExpression(c) => c.optional || ts_chain_has_optional_prefix(&c.callee),
        Expression::TSNonNullExpression(n) => ts_chain_has_optional_prefix(&n.expression),
        _ => false,
    }
}

fn ts_is_process_exit_call(stmt: &Statement<'_>) -> bool {
    let Statement::ExpressionStatement(es) = stmt else {
        return false;
    };
    let Expression::CallExpression(c) = es.expression.without_parenthesized() else {
        return false;
    };
    let Expression::StaticMemberExpression(s) = c.callee.without_parenthesized() else {
        return false;
    };
    s.property.name.as_str() == "exit"
        && matches!(
            s.object.without_parenthesized(),
            Expression::Identifier(id) if matches!(id.name.as_str(), "process" | "Deno")
        )
}

fn ts_stmt_may_break_label(stmt: &Statement<'_>, label: &str, depth: u8) -> bool {
    if depth > 24 {
        return true;
    }
    match stmt {
        Statement::BreakStatement(b) => b.label.as_ref().is_some_and(|l| l.name.as_str() == label),
        Statement::BlockStatement(b) => b
            .body
            .iter()
            .any(|s| ts_stmt_may_break_label(s, label, depth + 1)),
        Statement::IfStatement(i) => {
            ts_stmt_may_break_label(&i.consequent, label, depth + 1)
                || i.alternate
                    .as_ref()
                    .is_some_and(|a| ts_stmt_may_break_label(a, label, depth + 1))
        }
        Statement::LabeledStatement(ls) => ts_stmt_may_break_label(&ls.body, label, depth + 1),
        Statement::WhileStatement(w) => ts_stmt_may_break_label(&w.body, label, depth + 1),
        Statement::DoWhileStatement(dw) => ts_stmt_may_break_label(&dw.body, label, depth + 1),
        Statement::ForStatement(f) => ts_stmt_may_break_label(&f.body, label, depth + 1),
        Statement::ForInStatement(f) => ts_stmt_may_break_label(&f.body, label, depth + 1),
        Statement::ForOfStatement(f) => ts_stmt_may_break_label(&f.body, label, depth + 1),
        Statement::WithStatement(w) => ts_stmt_may_break_label(&w.body, label, depth + 1),
        Statement::SwitchStatement(sw) => sw.cases.iter().any(|c| {
            c.consequent
                .iter()
                .any(|s| ts_stmt_may_break_label(s, label, depth + 1))
        }),
        Statement::TryStatement(t) => {
            t.block
                .body
                .iter()
                .any(|s| ts_stmt_may_break_label(s, label, depth + 1))
                || t.handler.as_ref().is_some_and(|h| {
                    h.body
                        .body
                        .iter()
                        .any(|s| ts_stmt_may_break_label(s, label, depth + 1))
                })
                || t.finalizer.as_ref().is_some_and(|fin| {
                    fin.body
                        .iter()
                        .any(|s| ts_stmt_may_break_label(s, label, depth + 1))
                })
        }
        _ => false,
    }
}

/// True iff `stmt` contains an unlabeled `break;` targeting an enclosing `switch`/loop
/// (does not descend into inner loops or inner `switch` statements that capture unlabeled `break`).
fn ts_stmt_may_break_unlabeled(stmt: &Statement<'_>, depth: u8) -> bool {
    if depth > 24 {
        return true;
    }
    match stmt {
        Statement::BreakStatement(b) => b.label.is_none(),
        Statement::BlockStatement(b) => b
            .body
            .iter()
            .any(|s| ts_stmt_may_break_unlabeled(s, depth + 1)),
        Statement::IfStatement(i) => {
            ts_stmt_may_break_unlabeled(&i.consequent, depth + 1)
                || i.alternate
                    .as_ref()
                    .is_some_and(|a| ts_stmt_may_break_unlabeled(a, depth + 1))
        }
        Statement::LabeledStatement(ls) => ts_stmt_may_break_unlabeled(&ls.body, depth + 1),
        Statement::WithStatement(w) => ts_stmt_may_break_unlabeled(&w.body, depth + 1),
        Statement::TryStatement(t) => {
            t.block
                .body
                .iter()
                .any(|s| ts_stmt_may_break_unlabeled(s, depth + 1))
                || t.handler.as_ref().is_some_and(|h| {
                    h.body
                        .body
                        .iter()
                        .any(|s| ts_stmt_may_break_unlabeled(s, depth + 1))
                })
                || t.finalizer.as_ref().is_some_and(|fin| {
                    fin.body
                        .iter()
                        .any(|s| ts_stmt_may_break_unlabeled(s, depth + 1))
                })
        }
        _ => false,
    }
}

fn ts_stmts_exit_function(stmts: &[Statement<'_>], depth: u8) -> bool {
    for s in stmts {
        if ts_stmt_exits_function_rec(s, depth + 1) {
            return true;
        }
        if ts_stmt_may_break_unlabeled(s, 0) {
            return false;
        }
    }
    false
}

fn ts_stmt_exits_function_rec(stmt: &Statement<'_>, depth: u8) -> bool {
    if depth > 16 {
        return false;
    }
    match stmt {
        Statement::ReturnStatement(_) | Statement::ThrowStatement(_) => true,
        Statement::BlockStatement(b) => ts_stmts_exit_function(&b.body, depth),
        Statement::IfStatement(i) => i.alternate.as_ref().is_some_and(|alt| {
            ts_stmt_exits_function_rec(&i.consequent, depth + 1)
                && ts_stmt_exits_function_rec(alt, depth + 1)
        }),
        Statement::LabeledStatement(ls) => {
            !ts_stmt_may_break_label(&ls.body, ls.label.name.as_str(), 0)
                && ts_stmt_exits_function_rec(&ls.body, depth + 1)
        }
        Statement::TryStatement(t) => {
            t.finalizer
                .as_ref()
                .is_some_and(|fin| ts_stmts_exit_function(&fin.body, depth))
                || (ts_stmts_exit_function(&t.block.body, depth)
                    && t.handler
                        .as_ref()
                        .is_none_or(|h| ts_stmts_exit_function(&h.body.body, depth)))
        }
        _ => ts_is_process_exit_call(stmt),
    }
}

fn ts_stmt_exits_function(stmt: &Statement<'_>) -> bool {
    ts_stmt_exits_function_rec(stmt, 0)
}

fn ts_stmt_terminates(stmt: &Statement<'_>) -> bool {
    fn rec(stmt: &Statement<'_>, depth: u8, allow_break: bool) -> bool {
        if depth > 16 {
            return false;
        }
        match stmt {
            Statement::ReturnStatement(_) | Statement::ThrowStatement(_) => true,
            Statement::ContinueStatement(_) | Statement::BreakStatement(_) => allow_break,
            Statement::BlockStatement(b) => b.body.iter().any(|s| rec(s, depth + 1, allow_break)),
            Statement::IfStatement(i) => i.alternate.as_ref().is_some_and(|alt| {
                rec(&i.consequent, depth + 1, allow_break) && rec(alt, depth + 1, allow_break)
            }),
            // A `break label;` inside a labeled block exits only the labeled block, not the
            // enclosing `if` statement — even when followed by a later `return`!
            Statement::LabeledStatement(ls) => {
                !ts_stmt_may_break_label(&ls.body, ls.label.name.as_str(), 0)
                    && rec(&ls.body, depth + 1, false)
            }
            Statement::TryStatement(t) => {
                t.finalizer
                    .as_ref()
                    .is_some_and(|fin| fin.body.iter().any(|s| rec(s, depth + 1, allow_break)))
                    || (t.block.body.iter().any(|s| rec(s, depth + 1, allow_break))
                        && t.handler.as_ref().is_none_or(|h| {
                            h.body.body.iter().any(|s| rec(s, depth + 1, allow_break))
                        }))
            }
            _ => ts_is_process_exit_call(stmt),
        }
    }
    rec(stmt, 0, true)
}

fn ts_catch_is_broad_and_silent(stmts: &[Statement<'_>]) -> bool {
    if stmts.is_empty() {
        return true;
    }
    stmts.iter().all(|s| match s {
        Statement::EmptyStatement(_)
        | Statement::ContinueStatement(_)
        | Statement::BreakStatement(_) => true,
        Statement::ReturnStatement(r) => match &r.argument {
            None => true,
            Some(e) => {
                matches!(
                    eval_simple_ts_const(e),
                    ConstVal::Null
                        | ConstVal::Undefined
                        | ConstVal::Bool(false)
                        | ConstVal::EmptyList
                        | ConstVal::EmptyObj
                ) || matches!(eval_simple_ts_const(e), ConstVal::Str(s) if s.is_empty())
            }
        },
        Statement::BlockStatement(b) => ts_catch_is_broad_and_silent(&b.body),
        _ => false,
    })
}

fn is_pure_ts_builtin(name: &str) -> bool {
    matches!(
        name,
        "trim"
            | "trimStart"
            | "trimEnd"
            | "toLowerCase"
            | "toUpperCase"
            | "split"
            | "join"
            | "replace"
            | "startsWith"
            | "endsWith"
            | "includes"
            | "indexOf"
            | "lastIndexOf"
            | "slice"
            | "substring"
            | "concat"
            | "map"
            | "filter"
            | "reduce"
            | "find"
            | "some"
            | "every"
            | "keys"
            | "values"
            | "entries"
            | "isArray"
            | "stringify"
            | "parse"
            | "min"
            | "max"
            | "abs"
            | "floor"
            | "ceil"
    )
}

struct ThisFieldMutFinder<'a> {
    out: &'a mut std::collections::HashSet<String>,
    depth: u16,
}

impl<'a> Visit<'a> for ThisFieldMutFinder<'_> {
    fn visit_statement(&mut self, stmt: &Statement<'a>) {
        if self.depth >= MAX_LOWER_DEPTH {
            return;
        }
        self.depth += 1;
        walk::walk_statement(self, stmt);
        self.depth -= 1;
    }

    fn visit_expression(&mut self, expr: &Expression<'a>) {
        if self.depth >= MAX_LOWER_DEPTH {
            return;
        }
        self.depth += 1;
        walk::walk_expression(self, expr);
        self.depth -= 1;
    }

    fn visit_assignment_target(&mut self, target: &AssignmentTarget<'a>) {
        if self.depth >= MAX_LOWER_DEPTH {
            return;
        }
        self.depth += 1;
        if let AssignmentTarget::StaticMemberExpression(sm) = target
            && matches!(sm.object, Expression::ThisExpression(_))
        {
            self.out.insert(sm.property.name.to_string());
        }
        walk::walk_assignment_target(self, target);
        self.depth -= 1;
    }

    fn visit_binding_pattern(&mut self, pat: &oxc_ast::ast::BindingPattern<'a>) {
        if self.depth >= MAX_LOWER_DEPTH {
            return;
        }
        self.depth += 1;
        walk::walk_binding_pattern(self, pat);
        self.depth -= 1;
    }

    fn visit_ts_type(&mut self, _ty: &TSType<'a>) {}

    fn visit_unary_expression(&mut self, expr: &oxc_ast::ast::UnaryExpression<'a>) {
        if expr.operator == UnaryOperator::Delete
            && let Expression::StaticMemberExpression(sm) = expr.argument.without_parenthesized()
            && matches!(sm.object, Expression::ThisExpression(_))
        {
            self.out.insert(sm.property.name.to_string());
        }
        walk::walk_unary_expression(self, expr);
    }
}

fn collect_ts_this_assigned_fields_in_stmts(
    stmts: &[Statement<'_>],
    out: &mut std::collections::HashSet<String>,
) {
    let mut finder = ThisFieldMutFinder { out, depth: 0 };
    for s in stmts {
        finder.visit_statement(s);
    }
}

fn collect_ts_this_assigned_fields_in_expr(
    expr: &Expression<'_>,
    out: &mut std::collections::HashSet<String>,
) {
    let mut finder = ThisFieldMutFinder { out, depth: 0 };
    finder.visit_expression(expr);
}
