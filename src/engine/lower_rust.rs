//! Pure-Rust -> Mini-RVSDG lowerer using `syn` (`proc-macro2` `span-locations` enabled).
//!
//! Enables Sniff's formal Mini-RVSDG engine (Half 1 Broken Contracts + Half 2 Cross-File
//! Structural Slop) to analyze Rust codebases — including dogfooding Sniff itself!

use super::{
    BinOp, ConstVal, EffectKind, FileIr, NodeId, PathCond, RegexLiteralFact, RvsdgFunction,
    RvsdgOp, SafetyCheck, SinkKind, TypeSchemaFact, UnOp, ValueSetFact,
};
use std::collections::HashMap;
use syn::spanned::Spanned;
use syn::visit::Visit as SynVisit;
use syn::{BinOp as SynBinOp, Expr, ImplItem, Item, Lit, Pat, Stmt, UnOp as SynUnOp};

pub(crate) fn lower_rust_file(file_path: &str, source: &str) -> Option<FileIr> {
    let parsed = syn::parse_file(source).ok()?;
    let mut ir = FileIr {
        file_path: file_path.to_string(),
        language: "rust".to_string(),
        imports: Vec::new(),
        exports: Vec::new(),
        functions: Vec::new(),
        const_map_keys: HashMap::new(),
        class_nonnull_fields: HashMap::new(),
        value_sets: Vec::new(),
        regex_literals: Vec::new(),
        type_schemas: Vec::new(),
    };

    for item in &parsed.items {
        lower_rust_item(file_path, item, None, &mut ir);
    }
    Some(ir)
}

struct RustKnowledgeCollector<'a> {
    owner_stack: Vec<String>,
    value_sets: &'a mut Vec<ValueSetFact>,
    regex_literals: &'a mut Vec<RegexLiteralFact>,
    type_schemas: &'a mut Vec<TypeSchemaFact>,
}

impl RustKnowledgeCollector<'_> {
    fn cur_owner(&self) -> String {
        self.owner_stack
            .last()
            .cloned()
            .unwrap_or_else(|| "<module>".to_string())
    }
}

impl<'ast> SynVisit<'ast> for RustKnowledgeCollector<'_> {
    fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
        self.owner_stack.push(node.ident.to_string());
        syn::visit::visit_item_const(self, node);
        self.owner_stack.pop();
    }

    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        self.owner_stack.push(node.ident.to_string());
        syn::visit::visit_item_static(self, node);
        self.owner_stack.pop();
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        self.owner_stack.push(node.sig.ident.to_string());
        syn::visit::visit_item_fn(self, node);
        self.owner_stack.pop();
    }

    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        if let syn::Fields::Named(named) = &node.fields {
            let fields: std::collections::BTreeSet<String> = named
                .named
                .iter()
                .filter_map(|f| f.ident.as_ref().map(|i| i.to_string()))
                .collect();
            if fields.len() >= 4 {
                let line = node.span().start().line;
                let end_line = node.span().end().line.max(line);
                self.type_schemas.push(TypeSchemaFact {
                    name: node.ident.to_string(),
                    exported: matches!(node.vis, syn::Visibility::Public(_)),
                    fields: fields.into_iter().collect(),
                    line,
                    end_line,
                });
            }
        }
        syn::visit::visit_item_struct(self, node);
    }

    fn visit_expr_array(&mut self, node: &'ast syn::ExprArray) {
        if (3..=25).contains(&node.elems.len()) {
            let mut vals = std::collections::BTreeSet::<String>::new();
            let mut all_str = true;
            for e in &node.elems {
                if let Expr::Lit(el) = e
                    && let Lit::Str(s) = &el.lit
                {
                    vals.insert(s.value());
                } else {
                    all_str = false;
                    break;
                }
            }
            if all_str && vals.len() >= 3 {
                let line = node.span().start().line;
                let end_line = node.span().end().line.max(line);
                self.value_sets.push(ValueSetFact {
                    values: vals.into_iter().collect(),
                    owner: self.cur_owner(),
                    line,
                    end_line,
                });
            }
        }
        syn::visit::visit_expr_array(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let Expr::Path(ep) = node.func.as_ref() {
            let segs: Vec<String> = ep
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            let is_regex_new = segs.len() >= 2
                && matches!(
                    segs[segs.len() - 2].as_str(),
                    "Regex" | "RegexBuilder" | "RegexSet"
                )
                && segs[segs.len() - 1] == "new";
            if is_regex_new
                && let Some(Expr::Lit(el)) = node.args.first()
                && let Lit::Str(s) = &el.lit
            {
                let line = node.span().start().line;
                let end_line = node.span().end().line.max(line);
                self.regex_literals.push(RegexLiteralFact {
                    pattern: s.value(),
                    owner: self.cur_owner(),
                    line,
                    end_line,
                });
            }
        }
        syn::visit::visit_expr_call(self, node);
    }
}

fn lower_rust_item(file_path: &str, item: &Item, owner: Option<&str>, ir: &mut FileIr) {
    match item {
        Item::Fn(f) => {
            let is_test_fn = f.attrs.iter().any(|a| {
                a.path().is_ident("test")
                    || a.path().segments.last().is_some_and(|s| s.ident == "test")
            });
            if is_test_fn {
                return;
            }
            let mut kc = RustKnowledgeCollector {
                owner_stack: vec!["<module>".to_string()],
                value_sets: &mut ir.value_sets,
                regex_literals: &mut ir.regex_literals,
                type_schemas: &mut ir.type_schemas,
            };
            kc.visit_item_fn(f);
            let name = f.sig.ident.to_string();
            let is_pub = !matches!(f.vis, syn::Visibility::Inherited);
            if is_pub {
                ir.exports.push(name.clone());
            }
            lower_rust_fn(
                file_path,
                owner,
                &name,
                &f.sig,
                &f.block,
                is_pub,
                &mut ir.functions,
            );
        }
        Item::Impl(imp) => {
            let mut kc = RustKnowledgeCollector {
                owner_stack: vec![type_short_name(&imp.self_ty)],
                value_sets: &mut ir.value_sets,
                regex_literals: &mut ir.regex_literals,
                type_schemas: &mut ir.type_schemas,
            };
            kc.visit_item_impl(imp);
            let owner_name = type_short_name(&imp.self_ty);
            for ii in &imp.items {
                if let ImplItem::Fn(m) = ii {
                    let mname = m.sig.ident.to_string();
                    let is_pub =
                        imp.trait_.is_some() || !matches!(m.vis, syn::Visibility::Inherited);
                    lower_rust_fn(
                        file_path,
                        Some(&owner_name),
                        &mname,
                        &m.sig,
                        &m.block,
                        is_pub,
                        &mut ir.functions,
                    );
                }
            }
        }
        Item::Struct(s) => {
            let is_cfg_test = s.attrs.iter().any(|a| {
                a.path().is_ident("cfg")
                    && a.meta
                        .require_list()
                        .is_ok_and(|l| l.tokens.to_string().contains("test"))
            });
            if !is_cfg_test {
                let mut kc = RustKnowledgeCollector {
                    owner_stack: vec!["<module>".to_string()],
                    value_sets: &mut ir.value_sets,
                    regex_literals: &mut ir.regex_literals,
                    type_schemas: &mut ir.type_schemas,
                };
                kc.visit_item_struct(s);
            }
        }
        Item::Const(c) => {
            let mut kc = RustKnowledgeCollector {
                owner_stack: vec!["<module>".to_string()],
                value_sets: &mut ir.value_sets,
                regex_literals: &mut ir.regex_literals,
                type_schemas: &mut ir.type_schemas,
            };
            kc.visit_item_const(c);
        }
        Item::Static(st) => {
            let mut kc = RustKnowledgeCollector {
                owner_stack: vec!["<module>".to_string()],
                value_sets: &mut ir.value_sets,
                regex_literals: &mut ir.regex_literals,
                type_schemas: &mut ir.type_schemas,
            };
            kc.visit_item_static(st);
        }
        Item::Mod(m) => {
            // Skip `#[cfg(test)] mod tests { ... }` so test code does not pollute production analysis.
            let is_cfg_test = m.attrs.iter().any(|a| {
                a.path().is_ident("cfg")
                    && a.meta
                        .require_list()
                        .is_ok_and(|l| l.tokens.to_string().contains("test"))
            });
            if is_cfg_test {
                return;
            }
            if let Some((_, items)) = &m.content {
                let mod_name = m.ident.to_string();
                for sub in items {
                    lower_rust_item(file_path, sub, Some(&mod_name), ir);
                }
            }
        }
        _ => {}
    }
}

fn type_short_name(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Path(tp) => tp
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_else(|| "<impl>".to_string()),
        _ => "<impl>".to_string(),
    }
}

fn lower_rust_fn(
    file_path: &str,
    owner: Option<&str>,
    name: &str,
    sig: &syn::Signature,
    block: &syn::Block,
    is_exported: bool,
    out: &mut Vec<RvsdgFunction>,
) {
    let start_line = sig.span().start().line;
    let end_line = block.span().end().line.max(start_line);
    let qual_name = match owner {
        Some(o) => format!("{o}.{name}"),
        None => name.to_string(),
    };
    let mut func = RvsdgFunction::new_empty(
        file_path.to_string(),
        "rust".to_string(),
        name.to_string(),
        qual_name,
        start_line,
        end_line,
        is_exported,
    );
    func.is_async = sig.asyncness.is_some();

    let mut env = HashMap::<String, NodeId>::new();
    for (idx, arg) in sig.inputs.iter().enumerate() {
        let (pname, type_nullable) = match arg {
            syn::FnArg::Receiver(_) => ("self".to_string(), false),
            syn::FnArg::Typed(pt) => {
                let pname = pat_ident(&pt.pat).unwrap_or_else(|| format!("_arg{idx}"));
                let nullable = type_is_option(&pt.ty);
                (pname, nullable)
            }
        };
        let pid = func.push_node(
            RvsdgOp::Param {
                index: idx,
                name: pname.clone(),
                has_default: false,
                default_val: None,
                type_nullable,
            },
            start_line,
            &[],
        );
        func.params.push(pid);
        env.insert(pname, pid);
    }

    let mut ctx = RustLowerCtx {
        func: &mut func,
        effect: NodeId(0),
        path_conds: Vec::new(),
    };
    let last_val = ctx.lower_block(block, &mut env);
    if let Some(v) = last_val {
        let rline = block
            .stmts
            .last()
            .map(|s| s.span().start().line)
            .unwrap_or(end_line);
        ctx.func
            .return_nodes
            .push((v, ctx.path_conds.clone(), rline));
    }
    let final_eff = ctx.effect;
    func.final_effect = final_eff;
    out.push(func);
}

fn pat_ident(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(pi) => Some(pi.ident.to_string()),
        Pat::Reference(pr) => pat_ident(&pr.pat),
        Pat::Type(pt) => pat_ident(&pt.pat),
        _ => None,
    }
}

fn type_is_option(ty: &syn::Type) -> bool {
    if let syn::Type::Path(tp) = ty
        && let Some(seg) = tp.path.segments.last()
    {
        return seg.ident == "Option";
    }
    false
}

struct RustLowerCtx<'a> {
    func: &'a mut RvsdgFunction,
    effect: NodeId,
    path_conds: Vec<PathCond>,
}

impl RustLowerCtx<'_> {
    fn lower_block(
        &mut self,
        block: &syn::Block,
        env: &mut HashMap<String, NodeId>,
    ) -> Option<NodeId> {
        let mut last = None;
        let len = block.stmts.len();
        for (i, stmt) in block.stmts.iter().enumerate() {
            let is_last = i + 1 == len;
            match stmt {
                Stmt::Local(loc) => {
                    let line = loc.span().start().line;
                    let val = match &loc.init {
                        Some(init) => {
                            let v = self.lower_expr(&init.expr, env);
                            if let Some((_, div)) = &init.diverge {
                                let _ = self.lower_expr(div, env);
                            }
                            v
                        }
                        None => self.func.push_node(
                            RvsdgOp::Unknown("uninit".into()),
                            line,
                            &self.path_conds,
                        ),
                    };
                    self.bind_pat(&loc.pat, val, line, env);
                }
                Stmt::Expr(e, semi) => {
                    let v = self.lower_expr(e, env);
                    if is_last && semi.is_none() {
                        last = Some(v);
                    }
                }
                Stmt::Macro(m) => {
                    let line = m.span().start().line;
                    let mname = m
                        .mac
                        .path
                        .segments
                        .last()
                        .map(|s| s.ident.to_string())
                        .unwrap_or_else(|| "macro".to_string());
                    let tok_str = m.mac.tokens.to_string();
                    let mut args = Vec::new();
                    for (k, &v) in env.iter() {
                        if tok_str.contains(k.as_str()) {
                            args.push(v);
                        }
                    }
                    let cid = self.func.push_node(
                        RvsdgOp::Call {
                            callee: format!("{mname}!"),
                            receiver: None,
                            args,
                            kwargs: Vec::new(),
                            effect_in: self.effect,
                        },
                        line,
                        &self.path_conds,
                    );
                    self.effect = cid;
                }
                Stmt::Item(_) => {}
            }
        }
        last
    }

    fn bind_pat(&mut self, pat: &Pat, val: NodeId, line: usize, env: &mut HashMap<String, NodeId>) {
        match pat {
            Pat::Ident(pi) => {
                env.insert(pi.ident.to_string(), val);
            }
            Pat::Tuple(pt) => {
                for (i, el) in pt.elems.iter().enumerate() {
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
                    self.bind_pat(el, got, line, env);
                }
            }
            Pat::TupleStruct(ts) => {
                for (i, el) in ts.elems.iter().enumerate() {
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
                    self.bind_pat(el, got, line, env);
                }
            }
            Pat::Struct(ps) => {
                for fp in &ps.fields {
                    let fname = match &fp.member {
                        syn::Member::Named(id) => id.to_string(),
                        syn::Member::Unnamed(i) => i.index.to_string(),
                    };
                    let got = self.func.push_node(
                        RvsdgOp::ObjGet {
                            base: val,
                            field: fname,
                            safe_default: false,
                        },
                        line,
                        &self.path_conds,
                    );
                    self.bind_pat(&fp.pat, got, line, env);
                }
            }
            Pat::Reference(pr) => self.bind_pat(&pr.pat, val, line, env),
            Pat::Type(pt) => self.bind_pat(&pt.pat, val, line, env),
            Pat::Or(po) => {
                if let Some(first) = po.cases.first() {
                    self.bind_pat(first, val, line, env);
                }
            }
            _ => {}
        }
    }

    fn lower_expr(&mut self, expr: &Expr, env: &mut HashMap<String, NodeId>) -> NodeId {
        let line = expr.span().start().line;
        match expr {
            Expr::Lit(el) => {
                let cv = match &el.lit {
                    Lit::Bool(b) => ConstVal::Bool(b.value),
                    Lit::Int(i) => i
                        .base10_parse::<i64>()
                        .map(ConstVal::Int)
                        .unwrap_or(ConstVal::Unknown),
                    Lit::Str(s) => ConstVal::Str(s.value()),
                    _ => ConstVal::Unknown,
                };
                self.func
                    .push_node(RvsdgOp::Const(cv), line, &self.path_conds)
            }
            Expr::Path(ep) => {
                if let Some(id) = ep.path.get_ident() {
                    let name = id.to_string();
                    if name == "None" {
                        return self.func.push_node(
                            RvsdgOp::Const(ConstVal::Null),
                            line,
                            &self.path_conds,
                        );
                    }
                    if let Some(&n) = env.get(&name) {
                        return n;
                    }
                    return self
                        .func
                        .push_node(RvsdgOp::Unknown(name), line, &self.path_conds);
                }
                let last = ep
                    .path
                    .segments
                    .last()
                    .map(|s| s.ident.to_string())
                    .unwrap_or_else(|| "path".to_string());
                self.func
                    .push_node(RvsdgOp::Unknown(last), line, &self.path_conds)
            }
            Expr::Unary(u) => {
                let arg = self.lower_expr(&u.expr, env);
                let op = match u.op {
                    SynUnOp::Not(_) => UnOp::Not,
                    SynUnOp::Neg(_) => {
                        if let RvsdgOp::Const(ConstVal::Int(n)) = self.func.node(arg).op {
                            return self.func.push_node(
                                RvsdgOp::Const(ConstVal::Int(n.saturating_neg())),
                                line,
                                &self.path_conds,
                            );
                        }
                        UnOp::Neg
                    }
                    _ => return arg,
                };
                self.func
                    .push_node(RvsdgOp::Unary { op, arg }, line, &self.path_conds)
            }
            Expr::Binary(b) => {
                let lhs = self.lower_expr(&b.left, env);
                let rhs = self.lower_expr(&b.right, env);
                let is_assign_op = matches!(
                    b.op,
                    SynBinOp::AddAssign(_)
                        | SynBinOp::SubAssign(_)
                        | SynBinOp::MulAssign(_)
                        | SynBinOp::DivAssign(_)
                        | SynBinOp::RemAssign(_)
                        | SynBinOp::BitXorAssign(_)
                        | SynBinOp::BitAndAssign(_)
                        | SynBinOp::BitOrAssign(_)
                        | SynBinOp::ShlAssign(_)
                        | SynBinOp::ShrAssign(_)
                );
                let op = match b.op {
                    SynBinOp::Add(_) | SynBinOp::AddAssign(_) => BinOp::Add,
                    SynBinOp::Sub(_) | SynBinOp::SubAssign(_) => BinOp::Sub,
                    SynBinOp::Mul(_) | SynBinOp::MulAssign(_) => BinOp::Mul,
                    SynBinOp::Div(_) | SynBinOp::DivAssign(_) => BinOp::Div,
                    SynBinOp::Rem(_) | SynBinOp::RemAssign(_) => BinOp::Mod,
                    SynBinOp::Eq(_) => BinOp::Eq,
                    SynBinOp::Ne(_) => BinOp::Ne,
                    SynBinOp::Lt(_) => BinOp::Lt,
                    SynBinOp::Le(_) => BinOp::Le,
                    SynBinOp::Gt(_) => BinOp::Gt,
                    SynBinOp::Ge(_) => BinOp::Ge,
                    SynBinOp::And(_) => BinOp::And,
                    SynBinOp::Or(_) => BinOp::Or,
                    _ => BinOp::Add,
                };
                let res =
                    self.func
                        .push_node(RvsdgOp::Binary { op, lhs, rhs }, line, &self.path_conds);
                if is_assign_op {
                    if let Expr::Path(ep) = b.left.as_ref()
                        && let Some(id) = ep.path.get_ident()
                    {
                        env.insert(id.to_string(), res);
                    } else {
                        self.effect = self.func.push_node(
                            RvsdgOp::Effect {
                                kind: EffectKind::MutateObj,
                                args: vec![lhs, res],
                                effect_in: self.effect,
                            },
                            line,
                            &self.path_conds,
                        );
                    }
                }
                res
            }
            Expr::Assign(a) => {
                let rhs = self.lower_expr(&a.right, env);
                if let Expr::Path(ep) = a.left.as_ref()
                    && let Some(id) = ep.path.get_ident()
                {
                    env.insert(id.to_string(), rhs);
                } else {
                    let lhs = self.lower_expr(&a.left, env);
                    self.effect = self.func.push_node(
                        RvsdgOp::Effect {
                            kind: EffectKind::MutateObj,
                            args: vec![lhs, rhs],
                            effect_in: self.effect,
                        },
                        line,
                        &self.path_conds,
                    );
                }
                rhs
            }
            Expr::Field(f) => {
                let base = self.lower_expr(&f.base, env);
                let field = match &f.member {
                    syn::Member::Named(id) => id.to_string(),
                    syn::Member::Unnamed(i) => i.index.to_string(),
                };
                self.func.push_node(
                    RvsdgOp::ObjGet {
                        base,
                        field,
                        safe_default: false,
                    },
                    line,
                    &self.path_conds,
                )
            }
            Expr::Index(ix) => {
                let base = self.lower_expr(&ix.expr, env);
                let index = self.lower_expr(&ix.index, env);
                self.func
                    .push_node(RvsdgOp::IndexGet { base, index }, line, &self.path_conds)
            }
            Expr::Call(c) => {
                let (callee, receiver) = match c.func.as_ref() {
                    Expr::Path(ep) => {
                        let name = ep
                            .path
                            .segments
                            .last()
                            .map(|s| s.ident.to_string())
                            .unwrap_or_else(|| "<call>".to_string());
                        let recv = ep
                            .path
                            .get_ident()
                            .and_then(|id| env.get(&id.to_string()).copied());
                        (name, recv)
                    }
                    other => ("<call>".to_string(), Some(self.lower_expr(other, env))),
                };
                let args: Vec<NodeId> = c.args.iter().map(|a| self.lower_expr(a, env)).collect();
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
            Expr::MethodCall(mc) => {
                let recv = self.lower_expr(&mc.receiver, env);
                let callee = mc.method.to_string();
                let args: Vec<NodeId> = mc.args.iter().map(|a| self.lower_expr(a, env)).collect();
                // Flag `.unwrap()` on Option/Result as a non-null deref sink!
                if callee == "unwrap" {
                    self.func.safety_checks.push(SafetyCheck {
                        sink: SinkKind::DerefNonNull,
                        target: recv,
                        target_name: expr_ident(&mc.receiver),
                        line,
                        path_conds: self.path_conds.clone(),
                    });
                }
                let cid = self.func.push_node(
                    RvsdgOp::Call {
                        callee,
                        receiver: Some(recv),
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
            Expr::Return(r) => {
                let val = r
                    .expr
                    .as_deref()
                    .map(|e| self.lower_expr(e, env))
                    .unwrap_or_else(|| {
                        self.func
                            .push_node(RvsdgOp::Const(ConstVal::Null), line, &self.path_conds)
                    });
                self.func
                    .return_nodes
                    .push((val, self.path_conds.clone(), line));
                val
            }
            Expr::If(ei) => {
                let cond = self.lower_expr(&ei.cond, env);
                let saved_pcs = self.path_conds.len();
                let saved_eff = self.effect;
                let mut then_env = env.clone();
                // Bind `if let Pat = expr { ... }` pattern variables into `then_env`!
                if let Expr::Let(el) = ei.cond.as_ref() {
                    self.bind_pat(&el.pat, cond, line, &mut then_env);
                }
                self.path_conds.push(PathCond {
                    cond,
                    negated: false,
                });
                let tv = self
                    .lower_block(&ei.then_branch, &mut then_env)
                    .unwrap_or_else(|| {
                        self.func
                            .push_node(RvsdgOp::Const(ConstVal::Null), line, &self.path_conds)
                    });
                let te = self.effect;
                self.path_conds.truncate(saved_pcs);

                let mut else_env = env.clone();
                self.effect = saved_eff;
                self.path_conds.push(PathCond {
                    cond,
                    negated: true,
                });
                let ev = if let Some((_, alt)) = &ei.else_branch {
                    self.lower_expr(alt, &mut else_env)
                } else {
                    self.func
                        .push_node(RvsdgOp::Const(ConstVal::Null), line, &self.path_conds)
                };
                let ee = self.effect;
                self.path_conds.truncate(saved_pcs);

                let g = self.func.push_node(
                    RvsdgOp::Gamma {
                        cond,
                        then_val: tv,
                        else_val: ev,
                        then_effect: te,
                        else_effect: ee,
                    },
                    line,
                    &self.path_conds,
                );
                // Merge outer variable reassignments across `if`/`else` arms so mutated bindings
                // (e.g. `if cond { x = Some(v); }`) flow into subsequent statements/loop exits.
                for (k, orig) in env.clone() {
                    let t_val = then_env.get(&k).copied().unwrap_or(orig);
                    let e_val = else_env.get(&k).copied().unwrap_or(orig);
                    if t_val != e_val {
                        let mg = self.func.push_node(
                            RvsdgOp::Gamma {
                                cond,
                                then_val: t_val,
                                else_val: e_val,
                                then_effect: te,
                                else_effect: ee,
                            },
                            line,
                            &self.path_conds,
                        );
                        env.insert(k, mg);
                    } else if t_val != orig {
                        env.insert(k, t_val);
                    }
                }
                self.effect = g;
                g
            }
            Expr::Match(em) => {
                let disc = self.lower_expr(&em.expr, env);
                let saved_pcs = self.path_conds.len();
                let orig_env = env.clone();
                let mut merged_env = env.clone();
                let mut acc = disc;
                for (i, arm) in em.arms.iter().enumerate() {
                    let mut arm_env = orig_env.clone();
                    let arm_line = arm.span().start().line;
                    self.bind_pat(&arm.pat, disc, arm_line, &mut arm_env);
                    let cond = match &arm.pat {
                        syn::Pat::Lit(pl) => match &pl.lit {
                            syn::Lit::Int(li) => {
                                if let Ok(n) = li.base10_parse::<i64>() {
                                    let nc = self.func.push_node(
                                        RvsdgOp::Const(ConstVal::Int(n)),
                                        arm_line,
                                        &self.path_conds,
                                    );
                                    self.func.push_node(
                                        RvsdgOp::Binary {
                                            op: BinOp::Eq,
                                            lhs: disc,
                                            rhs: nc,
                                        },
                                        arm_line,
                                        &self.path_conds,
                                    )
                                } else {
                                    self.func.push_node(
                                        RvsdgOp::Unknown(format!("match_arm_{i}")),
                                        arm_line,
                                        &self.path_conds,
                                    )
                                }
                            }
                            syn::Lit::Bool(lb) => {
                                let bc = self.func.push_node(
                                    RvsdgOp::Const(ConstVal::Bool(lb.value)),
                                    arm_line,
                                    &self.path_conds,
                                );
                                self.func.push_node(
                                    RvsdgOp::Binary {
                                        op: BinOp::Eq,
                                        lhs: disc,
                                        rhs: bc,
                                    },
                                    arm_line,
                                    &self.path_conds,
                                )
                            }
                            syn::Lit::Str(ls) => {
                                let sc = self.func.push_node(
                                    RvsdgOp::Const(ConstVal::Str(ls.value())),
                                    arm_line,
                                    &self.path_conds,
                                );
                                self.func.push_node(
                                    RvsdgOp::Binary {
                                        op: BinOp::Eq,
                                        lhs: disc,
                                        rhs: sc,
                                    },
                                    arm_line,
                                    &self.path_conds,
                                )
                            }
                            _ => self.func.push_node(
                                RvsdgOp::Unknown(format!("match_arm_{i}")),
                                arm_line,
                                &self.path_conds,
                            ),
                        },
                        _ => self.func.push_node(
                            RvsdgOp::Unknown(format!("match_arm_{i}")),
                            arm_line,
                            &self.path_conds,
                        ),
                    };
                    self.path_conds.push(PathCond {
                        cond,
                        negated: false,
                    });
                    if let Some((_, guard_expr)) = &arm.guard {
                        let gcond = self.lower_expr(guard_expr, &mut arm_env);
                        self.path_conds.push(PathCond {
                            cond: gcond,
                            negated: false,
                        });
                    }
                    let av = self.lower_expr(&arm.body, &mut arm_env);
                    self.path_conds.truncate(saved_pcs);
                    for (k, &prev) in orig_env.iter() {
                        if let Some(&after) = arm_env.get(k)
                            && after != prev
                        {
                            let cur = merged_env.get(k).copied().unwrap_or(prev);
                            let mg = self.func.push_node(
                                RvsdgOp::Gamma {
                                    cond,
                                    then_val: after,
                                    else_val: cur,
                                    then_effect: self.effect,
                                    else_effect: self.effect,
                                },
                                arm_line,
                                &self.path_conds,
                            );
                            merged_env.insert(k.clone(), mg);
                        }
                    }
                    acc = self.func.push_node(
                        RvsdgOp::Gamma {
                            cond,
                            then_val: av,
                            else_val: acc,
                            then_effect: self.effect,
                            else_effect: self.effect,
                        },
                        arm_line,
                        &self.path_conds,
                    );
                }
                *env = merged_env;
                acc
            }
            Expr::ForLoop(fl) => {
                let iter_n = self.lower_expr(&fl.expr, env);
                let eff_in = self.effect;
                let before_env = env.clone();
                let saved_pcs = self.path_conds.len();
                let mut body_env = env.clone();
                let item = self.func.push_node(
                    RvsdgOp::Unknown("loop_item".into()),
                    line,
                    &self.path_conds,
                );
                self.bind_pat(&fl.pat, item, line, &mut body_env);
                let _ = self.lower_block(&fl.body, &mut body_env);
                self.path_conds.truncate(saved_pcs);
                let eff_out = self.effect;
                super::merge_loop_exit_env(
                    self.func,
                    &self.path_conds,
                    &before_env,
                    &mut body_env,
                    iter_n,
                    eff_in,
                    eff_out,
                    line,
                );
                for (k, v) in body_env {
                    if before_env.contains_key(&k) {
                        env.insert(k, v);
                    }
                }
                let th = self.func.push_node(
                    RvsdgOp::Theta {
                        cond: iter_n,
                        init_val: item,
                        body_val: item,
                        effect_in: eff_in,
                        effect_out: eff_out,
                    },
                    line,
                    &self.path_conds,
                );
                self.effect = th;
                th
            }
            Expr::While(wl) => {
                let cond = self.lower_expr(&wl.cond, env);
                let eff_in = self.effect;
                let before_env = env.clone();
                let saved_pcs = self.path_conds.len();
                let mut body_env = env.clone();
                if let Expr::Let(el) = wl.cond.as_ref() {
                    self.bind_pat(&el.pat, cond, line, &mut body_env);
                }
                self.path_conds.push(PathCond {
                    cond,
                    negated: false,
                });
                let _ = self.lower_block(&wl.body, &mut body_env);
                self.path_conds.truncate(saved_pcs);
                let eff_out = self.effect;
                super::merge_loop_exit_env(
                    self.func,
                    &self.path_conds,
                    &before_env,
                    &mut body_env,
                    cond,
                    eff_in,
                    eff_out,
                    line,
                );
                for (k, v) in body_env {
                    if before_env.contains_key(&k) {
                        env.insert(k, v);
                    }
                }
                let th = self.func.push_node(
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
                self.effect = th;
                th
            }
            Expr::Loop(lp) => {
                let eff_in = self.effect;
                let cond = self.func.push_node(
                    RvsdgOp::Const(ConstVal::Bool(true)),
                    line,
                    &self.path_conds,
                );
                let before_env = env.clone();
                let saved_pcs = self.path_conds.len();
                let mut body_env = env.clone();
                let _ = self.lower_block(&lp.body, &mut body_env);
                self.path_conds.truncate(saved_pcs);
                let eff_out = self.effect;
                super::merge_loop_exit_env(
                    self.func,
                    &self.path_conds,
                    &before_env,
                    &mut body_env,
                    cond,
                    eff_in,
                    eff_out,
                    line,
                );
                for (k, v) in body_env {
                    if before_env.contains_key(&k) {
                        env.insert(k, v);
                    }
                }
                let th = self.func.push_node(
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
                self.effect = th;
                th
            }
            Expr::Block(eb) => {
                let mut local = env.clone();
                let res = self.lower_block(&eb.block, &mut local).unwrap_or_else(|| {
                    self.func
                        .push_node(RvsdgOp::Const(ConstVal::Null), line, &self.path_conds)
                });
                // Propagate reassignments to outer `let mut` bindings out of the block scope.
                for (k, v) in local {
                    if env.contains_key(&k) {
                        env.insert(k, v);
                    }
                }
                res
            }
            Expr::Unsafe(eu) => {
                let mut local = env.clone();
                let res = self.lower_block(&eu.block, &mut local).unwrap_or_else(|| {
                    self.func
                        .push_node(RvsdgOp::Const(ConstVal::Null), line, &self.path_conds)
                });
                for (k, v) in local {
                    if env.contains_key(&k) {
                        env.insert(k, v);
                    }
                }
                res
            }
            Expr::Async(ea) => {
                let mut local = env.clone();
                let res = self.lower_block(&ea.block, &mut local).unwrap_or_else(|| {
                    self.func
                        .push_node(RvsdgOp::Const(ConstVal::Null), line, &self.path_conds)
                });
                for (k, v) in local {
                    if env.contains_key(&k) {
                        env.insert(k, v);
                    }
                }
                res
            }
            Expr::TryBlock(tb) => {
                let mut local = env.clone();
                let res = self.lower_block(&tb.block, &mut local).unwrap_or_else(|| {
                    self.func
                        .push_node(RvsdgOp::Const(ConstVal::Null), line, &self.path_conds)
                });
                for (k, v) in local {
                    if env.contains_key(&k) {
                        env.insert(k, v);
                    }
                }
                res
            }
            Expr::Range(er) => {
                let mut fields = Vec::new();
                if let Some(start) = er.start.as_deref() {
                    fields.push(("start".to_string(), self.lower_expr(start, env)));
                }
                if let Some(end) = er.end.as_deref() {
                    fields.push(("end".to_string(), self.lower_expr(end, env)));
                }
                self.func
                    .push_node(RvsdgOp::ObjPack { fields }, line, &self.path_conds)
            }
            Expr::Repeat(er) => {
                let elem = self.lower_expr(&er.expr, env);
                let len = self.lower_expr(&er.len, env);
                self.func.push_node(
                    RvsdgOp::ObjPack {
                        fields: vec![("elem".to_string(), elem), ("len".to_string(), len)],
                    },
                    line,
                    &self.path_conds,
                )
            }
            Expr::Break(eb) => {
                if let Some(e) = eb.expr.as_deref() {
                    self.lower_expr(e, env)
                } else {
                    self.func
                        .push_node(RvsdgOp::Const(ConstVal::Null), line, &self.path_conds)
                }
            }
            Expr::Struct(es) => {
                let mut fields: Vec<(String, NodeId)> = es
                    .fields
                    .iter()
                    .map(|f| {
                        let k = match &f.member {
                            syn::Member::Named(id) => id.to_string(),
                            syn::Member::Unnamed(i) => i.index.to_string(),
                        };
                        (k, self.lower_expr(&f.expr, env))
                    })
                    .collect();
                if let Some(rest) = &es.rest {
                    fields.push(("..".to_string(), self.lower_expr(rest, env)));
                }
                self.func
                    .push_node(RvsdgOp::ObjPack { fields }, line, &self.path_conds)
            }
            Expr::Tuple(et) => {
                let fields: Vec<(String, NodeId)> = et
                    .elems
                    .iter()
                    .enumerate()
                    .map(|(i, e)| (i.to_string(), self.lower_expr(e, env)))
                    .collect();
                self.func
                    .push_node(RvsdgOp::ObjPack { fields }, line, &self.path_conds)
            }
            Expr::Array(ea) => {
                let fields: Vec<(String, NodeId)> = ea
                    .elems
                    .iter()
                    .enumerate()
                    .map(|(i, e)| (i.to_string(), self.lower_expr(e, env)))
                    .collect();
                self.func
                    .push_node(RvsdgOp::ObjPack { fields }, line, &self.path_conds)
            }
            Expr::Reference(er) => {
                if er.mutability.is_some()
                    && let Some(name) = expr_ident(&er.expr)
                    && env.contains_key(&name)
                {
                    // A `&mut x` borrow may mutate `x` inside the callee (e.g. `*last_method = Some(t)`),
                    // so widen `x` instead of passing a stale pre-borrow constant literal.
                    let widened = self.func.push_node(
                        RvsdgOp::Unknown(format!("mut_borrow:{name}")),
                        line,
                        &self.path_conds,
                    );
                    env.insert(name, widened);
                    return widened;
                }
                self.lower_expr(&er.expr, env)
            }
            Expr::Paren(ep) => self.lower_expr(&ep.expr, env),
            Expr::Try(et) => self.lower_expr(&et.expr, env),
            Expr::Await(ea) => self.lower_expr(&ea.base, env),
            Expr::Cast(ec) => self.lower_expr(&ec.expr, env),
            Expr::Let(el) => self.lower_expr(&el.expr, env),
            Expr::Closure(cl) => {
                let mut local = env.clone();
                for (i, inp) in cl.inputs.iter().enumerate() {
                    let n = self.func.push_node(
                        RvsdgOp::Unknown(format!("cb_arg_{i}")),
                        line,
                        &self.path_conds,
                    );
                    self.bind_pat(inp, n, line, &mut local);
                }
                self.lower_expr(&cl.body, &mut local)
            }
            Expr::Macro(em) => {
                let mname = em
                    .mac
                    .path
                    .segments
                    .last()
                    .map(|s| s.ident.to_string())
                    .unwrap_or_else(|| "macro".to_string());
                let tok_str = em.mac.tokens.to_string();
                let mut args = Vec::new();
                for (k, &v) in env.iter() {
                    if tok_str.contains(k.as_str()) {
                        args.push(v);
                    }
                }
                let cid = self.func.push_node(
                    RvsdgOp::Call {
                        callee: format!("{mname}!"),
                        receiver: None,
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
            _ => self
                .func
                .push_node(RvsdgOp::Unknown("rs_expr".into()), line, &self.path_conds),
        }
    }
}

fn expr_ident(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Path(ep) => ep.path.get_ident().map(|i| i.to_string()),
        Expr::Field(f) => {
            let fname = match &f.member {
                syn::Member::Named(id) => id.to_string(),
                syn::Member::Unnamed(i) => i.index.to_string(),
            };
            expr_ident(&f.base).map(|b| format!("{b}.{fname}"))
        }
        _ => None,
    }
}
