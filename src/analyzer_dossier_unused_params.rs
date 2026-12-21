use super::{contains_identifier, is_language_protocol_method, is_protocol_stub_method};
use crate::types::MethodRecord;
use oxc_ast::Visit;
use oxc_ast::ast::{
    ArrowFunctionExpression, BindingPattern, BindingPatternKind, FormalParameters, Function,
    FunctionBody,
};
use oxc_span::SourceType;
use oxc_syntax::scope::ScopeFlags;
use rustpython_ast::{Arguments, Constant, Expr, Ranged, Stmt};
use std::path::Path;

/// Deterministically identifies named parameters that are never referenced anywhere
/// in the method's body source.
///
/// Conservative by design: skips stubs, abstract/override/protocol declarations,
/// `_`-prefixed parameters, receivers (`self`, `cls`, `this`), variadics, TypeScript
/// constructor parameter properties, and methods using dynamic scope inspection
/// (`locals`, `vars`, `arguments`, `eval`). Checks `!contains_identifier(body, name)`
/// across the full body text (including strings and comments) so an emitted name
/// cannot be referenced anywhere in the body.
pub(super) fn unused_method_parameters(method: &MethodRecord) -> Vec<String> {
    if is_protocol_stub_method(method) || is_language_protocol_method(method) {
        return Vec::new();
    }
    if method.param_count == 0 && !method.source.contains(',') && method.source.contains("()") {
        return Vec::new();
    }
    match method.language.as_str() {
        "python" => python_unused_parameters(method),
        "typescript" | "javascript" => js_ts_unused_parameters(method),
        "rust" => rust_unused_parameters(method),
        "go" => go_unused_parameters(method),
        "kotlin" => kotlin_unused_parameters(method),
        _ => Vec::new(),
    }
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

fn python_decorator_leaf(expr: &Expr) -> Option<&str> {
    match expr {
        Expr::Name(name) => Some(name.id.as_str()),
        Expr::Attribute(attr) => Some(attr.attr.as_str()),
        Expr::Call(call) => python_decorator_leaf(&call.func),
        _ => None,
    }
}

fn python_body_is_stub(body: &[Stmt]) -> bool {
    let mut has_real_stmt = false;
    for stmt in body {
        match stmt {
            Stmt::Pass(_) => {}
            Stmt::Expr(expr) => match expr.value.as_ref() {
                Expr::Constant(constant)
                    if matches!(constant.value, Constant::Str(_) | Constant::Ellipsis) => {}
                _ => has_real_stmt = true,
            },
            Stmt::Raise(raise) => {
                let is_not_implemented = raise.exc.as_deref().is_some_and(|exc| match exc {
                    Expr::Name(name) => name.id.as_str() == "NotImplementedError",
                    Expr::Call(call) => matches!(
                        call.func.as_ref(),
                        Expr::Name(name) if name.id.as_str() == "NotImplementedError"
                    ),
                    _ => false,
                });
                if !is_not_implemented {
                    has_real_stmt = true;
                }
            }
            _ => has_real_stmt = true,
        }
    }
    !has_real_stmt
}

fn collect_python_param_names(args: &Arguments) -> Vec<String> {
    let mut names = Vec::new();
    let mut seen_first = false;
    for arg in args
        .posonlyargs
        .iter()
        .chain(args.args.iter())
        .chain(args.kwonlyargs.iter())
    {
        let name = arg.def.arg.as_str();
        let is_implicit_receiver = !seen_first && matches!(name, "self" | "cls");
        seen_first = true;
        if is_implicit_receiver || name.starts_with('_') {
            continue;
        }
        names.push(name.to_string());
    }
    names
}

fn python_unused_parameters(method: &MethodRecord) -> Vec<String> {
    let dedented = dedent_source(&method.source);
    let Ok(rustpython_ast::Mod::Module(module)) = rustpython_parser::parse(
        &dedented,
        rustpython_parser::Mode::Module,
        &method.file_path,
    ) else {
        return Vec::new();
    };
    let (args, body, decorators) = match module.body.first() {
        Some(Stmt::FunctionDef(func)) => (&func.args, &func.body, &func.decorator_list),
        Some(Stmt::AsyncFunctionDef(func)) => (&func.args, &func.body, &func.decorator_list),
        _ => return Vec::new(),
    };
    if decorators.iter().any(|decorator| {
        matches!(
            python_decorator_leaf(decorator),
            Some("overload" | "abstractmethod" | "override")
        )
    }) || python_body_is_stub(body)
    {
        return Vec::new();
    }
    let Some(first_stmt) = body.first() else {
        return Vec::new();
    };
    let body_start = u32::from(first_stmt.range().start()) as usize;
    let Some(body_source) = dedented.get(body_start..) else {
        return Vec::new();
    };
    if contains_identifier(body_source, "locals")
        || contains_identifier(body_source, "vars")
        || contains_identifier(body_source, "eval")
    {
        return Vec::new();
    }
    collect_python_param_names(args)
        .into_iter()
        .filter(|name| !contains_identifier(body_source, name))
        .collect()
}

fn collect_oxc_binding_names(pattern: &BindingPattern<'_>, out: &mut Vec<String>) {
    match &pattern.kind {
        BindingPatternKind::BindingIdentifier(ident) => {
            let name = ident.name.as_str();
            if name != "this" && !name.starts_with('_') {
                out.push(name.to_string());
            }
        }
        BindingPatternKind::ObjectPattern(obj) => {
            for prop in &obj.properties {
                collect_oxc_binding_names(&prop.value, out);
            }
        }
        BindingPatternKind::ArrayPattern(arr) => {
            for elem in arr.elements.iter().flatten() {
                collect_oxc_binding_names(elem, out);
            }
        }
        BindingPatternKind::AssignmentPattern(assign) => {
            collect_oxc_binding_names(&assign.left, out);
        }
    }
}

fn collect_oxc_formal_param_names(params: &FormalParameters<'_>) -> Vec<String> {
    let mut names = Vec::new();
    for item in &params.items {
        // TypeScript constructor parameter properties (`private readonly x: T`)
        // implicitly assign `this.x = x`, so they are always used.
        if item.accessibility.is_some() || item.readonly {
            continue;
        }
        collect_oxc_binding_names(&item.pattern, &mut names);
    }
    names
}

struct FirstJsCallable {
    params: Vec<String>,
    body_span: (usize, usize),
    body_is_empty: bool,
}

struct FirstJsCallableVisitor(Option<FirstJsCallable>);

impl<'a> Visit<'a> for FirstJsCallableVisitor {
    fn visit_function(&mut self, func: &Function<'a>, _flags: Option<ScopeFlags>) {
        if self.0.is_some() {
            return;
        }
        if let Some(body) = &func.body {
            self.0 = Some(FirstJsCallable {
                params: collect_oxc_formal_param_names(&func.params),
                body_span: (body.span.start as usize, body.span.end as usize),
                body_is_empty: js_body_is_empty(body),
            });
        }
    }

    fn visit_arrow_expression(&mut self, arrow: &ArrowFunctionExpression<'a>) {
        if self.0.is_some() {
            return;
        }
        self.0 = Some(FirstJsCallable {
            params: collect_oxc_formal_param_names(&arrow.params),
            body_span: (arrow.body.span.start as usize, arrow.body.span.end as usize),
            body_is_empty: !arrow.expression && js_body_is_empty(&arrow.body),
        });
    }
}

fn js_body_is_empty(body: &FunctionBody<'_>) -> bool {
    body.statements.is_empty()
}

fn parse_first_js_callable(
    source: &str,
    source_type: SourceType,
) -> Option<(FirstJsCallable, String)> {
    let try_parse = |candidate: String| -> Option<(FirstJsCallable, String)> {
        let found = {
            let allocator = oxc_allocator::Allocator::default();
            let parsed = oxc_parser::Parser::new(&allocator, &candidate, source_type).parse();
            if !parsed.errors.is_empty() {
                return None;
            }
            let mut visitor = FirstJsCallableVisitor(None);
            visitor.visit_program(&parsed.program);
            visitor.0
        };
        found.map(|callable| (callable, candidate))
    };

    try_parse(source.to_string())
        .or_else(|| try_parse(format!("({source})")))
        .or_else(|| try_parse(format!("class _SniffMethod {{\n{source}\n}}")))
}

fn js_ts_unused_parameters(method: &MethodRecord) -> Vec<String> {
    let trimmed = method.source.trim_start();
    if trimmed.starts_with("abstract ") || trimmed.starts_with("declare ") {
        return Vec::new();
    }
    let source_type = SourceType::from_path(Path::new(&method.file_path))
        .unwrap_or_else(|_| SourceType::default().with_typescript(true));
    let Some((callable, parsed_source)) = parse_first_js_callable(&method.source, source_type)
    else {
        return Vec::new();
    };
    if callable.body_is_empty || callable.params.is_empty() {
        return Vec::new();
    }
    let Some(body_source) = parsed_source.get(callable.body_span.0..callable.body_span.1) else {
        return Vec::new();
    };
    if contains_identifier(body_source, "arguments")
        || contains_identifier(body_source, "eval")
        || body_source.contains("not implemented")
        || body_source.contains("Not implemented")
    {
        return Vec::new();
    }
    callable
        .params
        .into_iter()
        .filter(|name| !contains_identifier(body_source, name))
        .collect()
}

fn split_top_level_commas(value: &str) -> Option<Vec<String>> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut angle = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (index, ch) in value.char_indices() {
        if let Some(active) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == active {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' => paren += 1,
            ')' => paren = paren.checked_sub(1)?,
            '[' => bracket += 1,
            ']' => bracket = bracket.checked_sub(1)?,
            '{' => brace += 1,
            '}' => brace = brace.checked_sub(1)?,
            '<' => angle += 1,
            '>' => angle = angle.saturating_sub(1),
            ',' if paren == 0 && bracket == 0 && brace == 0 && angle == 0 => {
                parts.push(value[start..index].trim().to_string());
                start = index + 1;
            }
            _ => {}
        }
    }
    if quote.is_some() || paren != 0 || bracket != 0 || brace != 0 {
        return None;
    }
    parts.push(value[start..].trim().to_string());
    Some(parts)
}

fn find_matching_paren(value: &str, open: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (offset, ch) in value[open..].char_indices() {
        if let Some(active) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == active {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' => depth += 1,
            ')' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(open + offset);
                }
            }
            _ => {}
        }
    }
    None
}

fn is_simple_identifier(value: &str) -> bool {
    let mut chars = value.chars();
    chars
        .next()
        .is_some_and(|ch| ch == '_' || ch.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

fn rust_unused_parameters(method: &MethodRecord) -> Vec<String> {
    let Some(fn_pos) = method.source.find("fn ") else {
        return Vec::new();
    };
    let after_fn = &method.source[fn_pos..];
    let Some(open_rel) = after_fn.find('(') else {
        return Vec::new();
    };
    let open = fn_pos + open_rel;
    let Some(close) = find_matching_paren(&method.source, open) else {
        return Vec::new();
    };
    let Some(body_open_rel) = method.source[close + 1..].find('{') else {
        return Vec::new();
    };
    let body_source = &method.source[close + 1 + body_open_rel..];
    let inner = body_source
        .trim_start_matches('{')
        .trim_end_matches('}')
        .trim();
    if inner.is_empty() || body_source.contains("unimplemented!(") || body_source.contains("todo!(")
    {
        return Vec::new();
    }
    let Some(raw_params) = split_top_level_commas(&method.source[open + 1..close]) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for raw in raw_params {
        let raw = raw.trim();
        if raw.is_empty() || raw.contains("self") && !raw.contains(':') {
            continue;
        }
        let Some((pattern, _)) = raw.split_once(':') else {
            continue;
        };
        let pattern = pattern.trim().trim_start_matches("mut ").trim();
        if !is_simple_identifier(pattern) || pattern == "self" || pattern.starts_with('_') {
            continue;
        }
        names.push(pattern.to_string());
    }
    names
        .into_iter()
        .filter(|name| !contains_identifier(body_source, name))
        .collect()
}

fn go_unused_parameters(method: &MethodRecord) -> Vec<String> {
    let Some(func_pos) = method.source.find("func ") else {
        return Vec::new();
    };
    let mut cursor = func_pos + "func ".len();
    let trimmed = method.source[cursor..].trim_start();
    cursor = method.source.len() - trimmed.len();
    // Skip method receiver `func (r *Recv) Name(...)`.
    if method.source.as_bytes().get(cursor) == Some(&b'(') {
        let Some(recv_close) = find_matching_paren(&method.source, cursor) else {
            return Vec::new();
        };
        cursor = recv_close + 1;
    }
    let Some(open_rel) = method.source[cursor..].find('(') else {
        return Vec::new();
    };
    let open = cursor + open_rel;
    let Some(close) = find_matching_paren(&method.source, open) else {
        return Vec::new();
    };
    let Some(body_open_rel) = method.source[close + 1..].find('{') else {
        return Vec::new();
    };
    let body_source = &method.source[close + 1 + body_open_rel..];
    let inner = body_source
        .trim_start_matches('{')
        .trim_end_matches('}')
        .trim();
    if inner.is_empty() || body_source.contains("not implemented") {
        return Vec::new();
    }
    let Some(raw_params) = split_top_level_commas(&method.source[open + 1..close]) else {
        return Vec::new();
    };
    // In Go, parameters can share a trailing type (`a, b int`) or be unnamed (`int`).
    // Only extract names when at least one segment contains both name and type.
    let parsed_segments = raw_params
        .into_iter()
        .filter(|segment| !segment.is_empty())
        .map(|segment| {
            let mut parts = segment.split_whitespace();
            let first = parts.next().unwrap_or_default().to_string();
            let has_type = parts.next().is_some();
            (first, has_type)
        })
        .collect::<Vec<_>>();
    if !parsed_segments.iter().any(|(_, has_type)| *has_type) {
        return Vec::new();
    }
    let mut names = Vec::new();
    for (first, _) in parsed_segments {
        if is_simple_identifier(&first) && !first.starts_with('_') {
            names.push(first);
        }
    }
    names
        .into_iter()
        .filter(|name| !contains_identifier(body_source, name))
        .collect()
}

fn kotlin_unused_parameters(method: &MethodRecord) -> Vec<String> {
    let trimmed = method.source.trim_start();
    if trimmed.contains("override ") || trimmed.contains("abstract ") {
        return Vec::new();
    }
    let Some(fun_pos) = method.source.find("fun ") else {
        return Vec::new();
    };
    let Some(open_rel) = method.source[fun_pos..].find('(') else {
        return Vec::new();
    };
    let open = fun_pos + open_rel;
    let Some(close) = find_matching_paren(&method.source, open) else {
        return Vec::new();
    };
    let tail = &method.source[close + 1..];
    let body_source = if let Some(brace) = tail.find('{') {
        &tail[brace..]
    } else if let Some(eq) = tail.find('=') {
        &tail[eq + 1..]
    } else {
        return Vec::new();
    };
    let inner = body_source
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .trim();
    if inner.is_empty() || body_source.contains("TODO(") {
        return Vec::new();
    }
    let Some(raw_params) = split_top_level_commas(&method.source[open + 1..close]) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for raw in raw_params {
        let Some((lhs, _)) = raw.split_once(':') else {
            continue;
        };
        let Some(name) = lhs.split_whitespace().last() else {
            continue;
        };
        if is_simple_identifier(name) && !name.starts_with('_') {
            names.push(name.to_string());
        }
    }
    names
        .into_iter()
        .filter(|name| !contains_identifier(body_source, name))
        .collect()
}
