//! Pure-Rust -> Mini-RVSDG lowerer using `syn` (`proc-macro2` `span-locations` enabled).
//!
//! Enables Sniff's formal Mini-RVSDG engine (Half 1 Broken Contracts + Half 2 Cross-File
//! Structural Slop) to analyze Rust codebases — including dogfooding Sniff itself!

use super::{
    BinOp, ConstVal, EffectKind, FileIr, ImportBinding, NodeId, PathCond, RegexLiteralFact,
    RvsdgFunction, RvsdgOp, SafetyCheck, SinkKind, TypeSchemaFact, UnOp, ValueSetFact,
};
use std::collections::HashMap;
use syn::spanned::Spanned;
use syn::visit::Visit as SynVisit;
use syn::{BinOp as SynBinOp, Expr, ImplItem, Item, Lit, Pat, Stmt, UnOp as SynUnOp, UseTree};

const MAX_LOWER_DEPTH: u16 = 48;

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
        lower_rust_item(file_path, item, None, &mut ir, 0);
    }
    Some(ir)
}

struct RustKnowledgeCollector<'a> {
    owner_stack: Vec<String>,
    value_sets: &'a mut Vec<ValueSetFact>,
    regex_literals: &'a mut Vec<RegexLiteralFact>,
    type_schemas: &'a mut Vec<TypeSchemaFact>,
    depth: u16,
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
    fn visit_expr(&mut self, node: &'ast syn::Expr) {
        if self.depth >= MAX_LOWER_DEPTH {
            return;
        }
        self.depth += 1;
        syn::visit::visit_expr(self, node);
        self.depth -= 1;
    }

    fn visit_block(&mut self, node: &'ast syn::Block) {
        if self.depth >= MAX_LOWER_DEPTH {
            return;
        }
        self.depth += 1;
        syn::visit::visit_block(self, node);
        self.depth -= 1;
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if self.depth >= MAX_LOWER_DEPTH {
            return;
        }
        self.depth += 1;
        syn::visit::visit_item_mod(self, node);
        self.depth -= 1;
    }

    fn visit_pat(&mut self, node: &'ast syn::Pat) {
        if self.depth >= MAX_LOWER_DEPTH {
            return;
        }
        self.depth += 1;
        syn::visit::visit_pat(self, node);
        self.depth -= 1;
    }

    fn visit_type(&mut self, node: &'ast syn::Type) {
        if self.depth >= MAX_LOWER_DEPTH {
            return;
        }
        self.depth += 1;
        syn::visit::visit_type(self, node);
        self.depth -= 1;
    }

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

fn cfg_expr_is_positive_test(meta: &syn::Meta) -> bool {
    match meta {
        syn::Meta::Path(p) => p.is_ident("test"),
        syn::Meta::NameValue(_) => false,
        syn::Meta::List(list) => {
            if list.path.is_ident("not") {
                return false;
            }
            let Ok(args) = list.parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            ) else {
                return false;
            };
            if list.path.is_ident("all") {
                args.iter().any(cfg_expr_is_positive_test)
            } else if list.path.is_ident("any") {
                !args.is_empty() && args.iter().all(cfg_expr_is_positive_test)
            } else {
                false
            }
        }
    }
}

fn has_cfg_test_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("cfg")
            && a.meta.require_list().is_ok_and(|l| {
                l.parse_args_with(
                    syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
                )
                .is_ok_and(|args| args.iter().any(cfg_expr_is_positive_test))
            })
    })
}

fn has_test_fn_attr(attrs: &[syn::Attribute]) -> bool {
    has_cfg_test_attr(attrs)
        || attrs.iter().any(|a| {
            a.path().is_ident("test") || a.path().segments.last().is_some_and(|s| s.ident == "test")
        })
}

fn collect_rust_use_tree(prefix: &mut Vec<String>, tree: &UseTree, out: &mut Vec<ImportBinding>) {
    collect_rust_use_tree_depth(prefix, tree, out, 0);
}

fn collect_rust_use_tree_depth(
    prefix: &mut Vec<String>,
    tree: &UseTree,
    out: &mut Vec<ImportBinding>,
    depth: u16,
) {
    if depth >= MAX_LOWER_DEPTH {
        return;
    }
    match tree {
        UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            collect_rust_use_tree_depth(prefix, &p.tree, out, depth + 1);
            prefix.pop();
        }
        UseTree::Name(n) => {
            let sym = n.ident.to_string();
            if sym == "self" {
                if let Some(mod_name) = prefix.last().cloned() {
                    let module_spec = prefix.join("::");
                    out.push(ImportBinding {
                        local_name: mod_name.clone(),
                        module_spec,
                        imported_name: mod_name,
                    });
                }
                return;
            }
            let module_spec = if !prefix.is_empty()
                && prefix
                    .iter()
                    .all(|s| matches!(s.as_str(), "crate" | "self" | "super"))
            {
                format!("{}::{sym}", prefix.join("::"))
            } else {
                prefix.join("::")
            };
            if !module_spec.is_empty() {
                out.push(ImportBinding {
                    local_name: sym.clone(),
                    module_spec,
                    imported_name: sym,
                });
            }
        }
        UseTree::Rename(r) => {
            let imported = r.ident.to_string();
            let local = r.rename.to_string();
            if local == "_" {
                return;
            }
            if imported == "self" {
                if let Some(mod_name) = prefix.last().cloned() {
                    let module_spec = prefix.join("::");
                    out.push(ImportBinding {
                        local_name: local,
                        module_spec,
                        imported_name: mod_name,
                    });
                }
                return;
            }
            let module_spec = if !prefix.is_empty()
                && prefix
                    .iter()
                    .all(|s| matches!(s.as_str(), "crate" | "self" | "super"))
            {
                format!("{}::{imported}", prefix.join("::"))
            } else {
                prefix.join("::")
            };
            if !module_spec.is_empty() {
                out.push(ImportBinding {
                    local_name: local,
                    module_spec,
                    imported_name: imported,
                });
            }
        }
        UseTree::Glob(_) => {
            if !prefix.is_empty() {
                out.push(ImportBinding {
                    local_name: "*".to_string(),
                    module_spec: prefix.join("::"),
                    imported_name: "*".to_string(),
                });
            }
        }
        UseTree::Group(g) => {
            for item in &g.items {
                collect_rust_use_tree_depth(prefix, item, out, depth + 1);
            }
        }
    }
}

fn lower_rust_item(file_path: &str, item: &Item, owner: Option<&str>, ir: &mut FileIr, depth: u16) {
    if depth >= MAX_LOWER_DEPTH {
        return;
    }
    match item {
        Item::Use(u) => {
            if has_cfg_test_attr(&u.attrs) {
                return;
            }
            let mut prefix = Vec::new();
            collect_rust_use_tree(&mut prefix, &u.tree, &mut ir.imports);
        }
        Item::Fn(f) => {
            if has_test_fn_attr(&f.attrs) {
                return;
            }
            let mut kc = RustKnowledgeCollector {
                owner_stack: vec!["<module>".to_string()],
                value_sets: &mut ir.value_sets,
                regex_literals: &mut ir.regex_literals,
                type_schemas: &mut ir.type_schemas,
                depth: 0,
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
            if has_cfg_test_attr(&imp.attrs) {
                return;
            }
            let owner_name = type_short_name(&imp.self_ty);
            for ii in &imp.items {
                match ii {
                    ImplItem::Fn(m) => {
                        if has_test_fn_attr(&m.attrs) {
                            continue;
                        }
                        let mut kc = RustKnowledgeCollector {
                            owner_stack: vec![owner_name.clone()],
                            value_sets: &mut ir.value_sets,
                            regex_literals: &mut ir.regex_literals,
                            type_schemas: &mut ir.type_schemas,
                            depth: 0,
                        };
                        kc.visit_impl_item_fn(m);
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
                    ImplItem::Const(c) if !has_cfg_test_attr(&c.attrs) => {
                        let mut kc = RustKnowledgeCollector {
                            owner_stack: vec![owner_name.clone()],
                            value_sets: &mut ir.value_sets,
                            regex_literals: &mut ir.regex_literals,
                            type_schemas: &mut ir.type_schemas,
                            depth: 0,
                        };
                        kc.visit_impl_item_const(c);
                    }
                    _ => {}
                }
            }
        }
        Item::Struct(s) => {
            if !has_cfg_test_attr(&s.attrs) {
                let mut kc = RustKnowledgeCollector {
                    owner_stack: vec!["<module>".to_string()],
                    value_sets: &mut ir.value_sets,
                    regex_literals: &mut ir.regex_literals,
                    type_schemas: &mut ir.type_schemas,
                    depth: 0,
                };
                kc.visit_item_struct(s);
            }
        }
        Item::Const(c) => {
            if !has_cfg_test_attr(&c.attrs) {
                let mut kc = RustKnowledgeCollector {
                    owner_stack: vec!["<module>".to_string()],
                    value_sets: &mut ir.value_sets,
                    regex_literals: &mut ir.regex_literals,
                    type_schemas: &mut ir.type_schemas,
                    depth: 0,
                };
                kc.visit_item_const(c);
            }
        }
        Item::Static(st) => {
            if !has_cfg_test_attr(&st.attrs) {
                let mut kc = RustKnowledgeCollector {
                    owner_stack: vec!["<module>".to_string()],
                    value_sets: &mut ir.value_sets,
                    regex_literals: &mut ir.regex_literals,
                    type_schemas: &mut ir.type_schemas,
                    depth: 0,
                };
                kc.visit_item_static(st);
            }
        }
        Item::Mod(m) => {
            // Skip `#[cfg(test)] mod tests { ... }` so test code does not pollute production analysis.
            if has_cfg_test_attr(&m.attrs) {
                return;
            }
            if let Some((_, items)) = &m.content {
                let mod_name = m.ident.to_string();
                for sub in items {
                    lower_rust_item(file_path, sub, Some(&mod_name), ir, depth + 1);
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
                type_can_be_null: type_nullable,
                type_can_be_undefined: false,
                is_kwonly: false,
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
        break_targets: Vec::new(),
        depth: 0,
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
    match ty {
        syn::Type::Path(tp) => tp
            .path
            .segments
            .last()
            .is_some_and(|seg| seg.ident == "Option" || seg.ident == "Result"),
        syn::Type::Reference(tr) => type_is_option(&tr.elem),
        syn::Type::Paren(tp) => type_is_option(&tp.elem),
        syn::Type::Group(tg) => type_is_option(&tg.elem),
        _ => false,
    }
}

struct RustBreakTarget {
    /// `None` for unlabeled loops; `Some(label_ident)` for labeled blocks/loops.
    label: Option<String>,
    /// True iff this frame is a labeled `Expr::Block` collecting `(env, effect, break_val)`.
    collect: bool,
    exits: Vec<(HashMap<String, NodeId>, NodeId, Option<NodeId>)>,
}

struct RustLowerCtx<'a> {
    func: &'a mut RvsdgFunction,
    effect: NodeId,
    path_conds: Vec<PathCond>,
    break_targets: Vec<RustBreakTarget>,
    depth: u16,
}

impl RustLowerCtx<'_> {
    fn lower_block(
        &mut self,
        block: &syn::Block,
        env: &mut HashMap<String, NodeId>,
    ) -> Option<NodeId> {
        if self.depth >= MAX_LOWER_DEPTH {
            return None;
        }
        self.depth += 1;
        let res = self.lower_block_inner(block, env);
        self.depth -= 1;
        res
    }

    fn lower_block_inner(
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
                                // `let Some(x) = opt else { return; };`: condition the diverging
                                // `else` arm on `!pat_matches(v)` with isolated env/effect, then
                                // narrow the happy path with `pat_matches(v)`.
                                let cond = self.rust_pat_cond(&loc.pat, v, line);
                                let saved_pcs = self.path_conds.len();
                                let saved_eff = self.effect;
                                let mut div_env = env.clone();
                                self.path_conds.push(PathCond {
                                    cond,
                                    negated: true,
                                });
                                let _ = self.lower_expr(div, &mut div_env);
                                self.path_conds.truncate(saved_pcs);
                                self.effect = saved_eff;
                                self.path_conds.push(PathCond {
                                    cond,
                                    negated: false,
                                });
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
                    let tok_idents = rust_macro_ident_tokens(&tok_str);
                    let mut sorted_keys: Vec<&String> = env.keys().collect();
                    sorted_keys.sort();
                    let mut args = Vec::new();
                    for k in sorted_keys {
                        if tok_idents.contains(k.as_str()) {
                            args.push(env[k]);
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
        if self.depth >= MAX_LOWER_DEPTH {
            return;
        }
        self.depth += 1;
        self.bind_pat_inner(pat, val, line, env);
        self.depth -= 1;
    }

    fn bind_pat_inner(
        &mut self,
        pat: &Pat,
        val: NodeId,
        line: usize,
        env: &mut HashMap<String, NodeId>,
    ) {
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
        if self.depth >= MAX_LOWER_DEPTH {
            let line = expr.span().start().line;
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
                if matches!(b.op, SynBinOp::And(_) | SynBinOp::Or(_)) {
                    let op = if matches!(b.op, SynBinOp::And(_)) {
                        BinOp::And
                    } else {
                        BinOp::Or
                    };
                    let lhs = self.lower_expr(&b.left, env);
                    let saved_eff = self.effect;
                    let mut rhs_env = env.clone();
                    self.path_conds.push(PathCond {
                        cond: lhs,
                        negated: op == BinOp::Or,
                    });
                    let rhs = self.lower_expr(&b.right, &mut rhs_env);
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
                                    RvsdgOp::Unknown(k.clone()),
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
                                    cond: lhs,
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
                                cond: lhs,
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
                    return self.func.push_node(
                        RvsdgOp::Binary { op, lhs, rhs },
                        line,
                        &self.path_conds,
                    );
                }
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
                    SynBinOp::BitAnd(_) | SynBinOp::BitAndAssign(_) => BinOp::BitAnd,
                    SynBinOp::BitOr(_) | SynBinOp::BitOrAssign(_) => BinOp::BitOr,
                    SynBinOp::BitXor(_) | SynBinOp::BitXorAssign(_) => BinOp::BitXor,
                    SynBinOp::Shl(_) | SynBinOp::ShlAssign(_) => BinOp::Shl,
                    SynBinOp::Shr(_) | SynBinOp::ShrAssign(_) => BinOp::Shr,
                    SynBinOp::Eq(_) => BinOp::Eq,
                    SynBinOp::Ne(_) => BinOp::Ne,
                    SynBinOp::Lt(_) => BinOp::Lt,
                    SynBinOp::Le(_) => BinOp::Le,
                    SynBinOp::Gt(_) => BinOp::Gt,
                    SynBinOp::Ge(_) => BinOp::Ge,
                    SynBinOp::And(_) => BinOp::And,
                    SynBinOp::Or(_) => BinOp::Or,
                    _ => BinOp::Other,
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
                let mut let_bound = std::collections::HashSet::new();
                collect_rust_cond_let_names(&ei.cond, &mut let_bound, 0);
                let mut then_env = env.clone();
                let cond = if let Expr::Let(el) = ei.cond.as_ref() {
                    let (c, scrut) = self.lower_rust_let_cond(el, line, env);
                    then_env = env.clone();
                    self.bind_pat(&el.pat, scrut, line, &mut then_env);
                    c
                } else if !let_bound.is_empty() {
                    // Evaluate compound `let`-chains (`if let Some(x) = opt && x > 0` or
                    // `if ok && let Some(x) = opt`) inside `then_env` so pattern bindings never
                    // leak into `else_env` or clobber shadowed outer variables.
                    self.lower_expr(&ei.cond, &mut then_env)
                } else {
                    let c = self.lower_expr(&ei.cond, env);
                    then_env = env.clone();
                    c
                };
                let saved_pcs = self.path_conds.len();
                let saved_eff = self.effect;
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
                // Pattern-bound variables introduced by `if let` / `let`-chains are scoped to the
                // `then` branch; restore any shadowed outer bindings before merging with `env`.
                for name in &let_bound {
                    if let Some(&outer_val) = env.get(name) {
                        then_env.insert(name.clone(), outer_val);
                    } else {
                        then_env.remove(name);
                    }
                }
                let te = self.effect;
                let then_term = rust_block_terminates(&ei.then_branch);
                let then_extra_pcs = self.path_conds[saved_pcs..].to_vec();
                self.path_conds.truncate(saved_pcs);

                let mut else_env = env.clone();
                self.effect = saved_eff;
                self.path_conds.push(PathCond {
                    cond,
                    negated: true,
                });
                let (ev, else_term) = if let Some((_, alt)) = &ei.else_branch {
                    (
                        self.lower_expr(alt, &mut else_env),
                        rust_expr_terminates(alt),
                    )
                } else {
                    (
                        self.func
                            .push_node(RvsdgOp::Const(ConstVal::Null), line, &self.path_conds),
                        false,
                    )
                };
                let ee = self.effect;
                let else_extra_pcs = self.path_conds[saved_pcs..].to_vec();
                self.path_conds.truncate(saved_pcs);

                if then_term && !else_term {
                    *env = else_env;
                    self.effect = ee;
                    self.path_conds.extend(else_extra_pcs);
                    ev
                } else if else_term && !then_term {
                    *env = then_env;
                    self.effect = te;
                    self.path_conds.extend(then_extra_pcs);
                    tv
                } else {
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
                    let mut keys: Vec<String> = env.keys().cloned().collect();
                    keys.sort();
                    for k in keys {
                        let orig = env[&k];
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
                            if then_extra_pcs.len() > 1 || else_extra_pcs.len() > 1 {
                                self.func
                                    .gamma_branch_pcs
                                    .insert(mg, (then_extra_pcs.clone(), else_extra_pcs.clone()));
                            }
                            env.insert(k, mg);
                        } else if t_val != orig {
                            env.insert(k, t_val);
                        }
                    }
                    self.effect = g;
                    g
                }
            }
            Expr::Match(em) => {
                let disc = self.lower_expr(&em.expr, env);
                let saved_pcs = self.path_conds.len();
                let entry_eff = self.effect;
                let orig_env = env.clone();
                let mut merged_env: Option<HashMap<String, NodeId>> = None;
                let mut acc: Option<NodeId> = None;
                let mut surviving_eff: Option<NodeId> = None;
                let mut null_eliminated = false;
                let mut nonnull_eliminated = false;
                let mut surviving_can_be_null = false;
                let mut surviving_can_be_nonnull = false;
                let mut elim_null_cond: Option<NodeId> = None;
                let mut elim_nonnull_cond: Option<NodeId> = None;
                let mut sorted_orig_keys: Vec<String> = orig_env.keys().cloned().collect();
                sorted_orig_keys.sort();
                for arm in &em.arms {
                    self.effect = entry_eff;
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
                                    let tag = self.func.push_node(
                                        RvsdgOp::Unknown(format!(
                                            "match_arm_{}",
                                            self.func.nodes.len()
                                        )),
                                        arm_line,
                                        &self.path_conds,
                                    );
                                    self.func.push_node(
                                        RvsdgOp::Binary {
                                            op: BinOp::Eq,
                                            lhs: disc,
                                            rhs: tag,
                                        },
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
                            _ => {
                                let tag = self.func.push_node(
                                    RvsdgOp::Unknown(format!(
                                        "match_arm_{}",
                                        self.func.nodes.len()
                                    )),
                                    arm_line,
                                    &self.path_conds,
                                );
                                self.func.push_node(
                                    RvsdgOp::Binary {
                                        op: BinOp::Eq,
                                        lhs: disc,
                                        rhs: tag,
                                    },
                                    arm_line,
                                    &self.path_conds,
                                )
                            }
                        },
                        pat if rust_pat_is_none_or_err(pat) => self.func.push_node(
                            RvsdgOp::Unary {
                                op: UnOp::IsNull,
                                arg: disc,
                            },
                            arm_line,
                            &self.path_conds,
                        ),
                        pat if rust_pat_is_some_or_ok(pat) => self.func.push_node(
                            RvsdgOp::Unary {
                                op: UnOp::IsNotNull,
                                arg: disc,
                            },
                            arm_line,
                            &self.path_conds,
                        ),
                        _ => {
                            // Always bind the scrutinee `disc` into non-literal pattern conditions
                            // so enum/struct/or-pattern arms retain control dependence on `disc`.
                            let tag = self.func.push_node(
                                RvsdgOp::Unknown(format!("match_arm_{}", self.func.nodes.len())),
                                arm_line,
                                &self.path_conds,
                            );
                            self.func.push_node(
                                RvsdgOp::Binary {
                                    op: BinOp::Eq,
                                    lhs: disc,
                                    rhs: tag,
                                },
                                arm_line,
                                &self.path_conds,
                            )
                        }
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
                    let arm_eff = self.effect;
                    let arm_terminates = rust_expr_terminates(&arm.body);
                    self.path_conds.truncate(saved_pcs);
                    if arm_terminates {
                        if arm.guard.is_none() {
                            if rust_pat_is_none_or_err(&arm.pat) {
                                null_eliminated = true;
                                elim_null_cond = Some(cond);
                            } else if rust_pat_is_some_or_ok(&arm.pat) {
                                nonnull_eliminated = true;
                                elim_nonnull_cond = Some(cond);
                            }
                        }
                    } else {
                        if rust_pat_has_none_or_err_ctor(&arm.pat) {
                            surviving_can_be_null = true;
                        } else if rust_pat_has_some_or_ok_ctor(&arm.pat) {
                            surviving_can_be_nonnull = true;
                        } else {
                            if !null_eliminated {
                                surviving_can_be_null = true;
                            }
                            if !nonnull_eliminated {
                                surviving_can_be_nonnull = true;
                            }
                        }
                        // Always use a globally unique opaque merge predicate tied to `disc`
                        // (uniform with TS/Python branch merges) so a later arm (`Some(v)`) can
                        // never subsume and erase an earlier guarded or refutable arm (`Some(0)` /
                        // `Some(_) if a`) under `resolve_fact_under_path`.
                        let merge_cond = {
                            let tag = self.func.push_node(
                                RvsdgOp::Unknown(format!("match_merge_{}", self.func.nodes.len())),
                                arm_line,
                                &self.path_conds,
                            );
                            self.func.push_node(
                                RvsdgOp::Binary {
                                    op: BinOp::Other,
                                    lhs: disc,
                                    rhs: tag,
                                },
                                arm_line,
                                &self.path_conds,
                            )
                        };
                        let prev_eff = surviving_eff.unwrap_or(entry_eff);
                        match merged_env.as_mut() {
                            None => {
                                // First surviving arm seeds `merged_env` directly without blending
                                // with `orig_env`, so terminating sibling arms don't leak stale values.
                                let mut seeded = orig_env.clone();
                                for k in &sorted_orig_keys {
                                    if let Some(&after) = arm_env.get(k) {
                                        seeded.insert(k.clone(), after);
                                    }
                                }
                                merged_env = Some(seeded);
                            }
                            Some(m_env) => {
                                for k in &sorted_orig_keys {
                                    let prev = orig_env[k];
                                    let after = arm_env.get(k).copied().unwrap_or(prev);
                                    let cur = m_env.get(k).copied().unwrap_or(prev);
                                    if after != cur {
                                        let mg = self.func.push_node(
                                            RvsdgOp::Gamma {
                                                cond: merge_cond,
                                                then_val: after,
                                                else_val: cur,
                                                then_effect: arm_eff,
                                                else_effect: prev_eff,
                                            },
                                            arm_line,
                                            &self.path_conds,
                                        );
                                        m_env.insert(k.clone(), mg);
                                    }
                                }
                            }
                        }
                        acc = Some(match acc {
                            Some(prev_acc) => self.func.push_node(
                                RvsdgOp::Gamma {
                                    cond: merge_cond,
                                    then_val: av,
                                    else_val: prev_acc,
                                    then_effect: arm_eff,
                                    else_effect: prev_eff,
                                },
                                arm_line,
                                &self.path_conds,
                            ),
                            None => av,
                        });
                        surviving_eff = Some(match surviving_eff {
                            Some(se) if se != arm_eff => acc.unwrap_or(arm_eff),
                            _ => arm_eff,
                        });
                    }
                }
                self.effect = surviving_eff.unwrap_or(entry_eff);
                if let Some(m_env) = merged_env {
                    *env = m_env;
                    if let Some(elim_cond) = elim_null_cond
                        && !surviving_can_be_null
                    {
                        self.path_conds.push(PathCond {
                            cond: elim_cond,
                            negated: true,
                        });
                    }
                    if let Some(elim_cond) = elim_nonnull_cond
                        && !surviving_can_be_nonnull
                    {
                        self.path_conds.push(PathCond {
                            cond: elim_cond,
                            negated: true,
                        });
                    }
                }
                acc.unwrap_or_else(|| {
                    self.func
                        .push_node(RvsdgOp::Const(ConstVal::Null), line, &self.path_conds)
                })
            }
            Expr::ForLoop(fl) => {
                let iter_n = self.lower_expr(&fl.expr, env);
                let eff_in = self.effect;
                let before_env = env.clone();
                let mut body_env = env.clone();
                self.widen_rust_loop_assigned_consts(&fl.body, line, &mut body_env);
                let saved_pcs = self.path_conds.len();
                let loop_guard = self.func.push_node(
                    RvsdgOp::Unknown("for_body".into()),
                    line,
                    &self.path_conds,
                );
                self.path_conds.push(PathCond {
                    cond: loop_guard,
                    negated: false,
                });
                let item = self.func.push_node(
                    RvsdgOp::Unknown("loop_item".into()),
                    line,
                    &self.path_conds,
                );
                self.bind_pat(&fl.pat, item, line, &mut body_env);
                let bt_len = self.break_targets.len();
                self.break_targets.push(RustBreakTarget {
                    label: None,
                    collect: false,
                    exits: Vec::new(),
                });
                if let Some(lbl) = &fl.label {
                    self.break_targets.push(RustBreakTarget {
                        label: Some(lbl.name.ident.to_string()),
                        collect: false,
                        exits: Vec::new(),
                    });
                }
                let _ = self.lower_block(&fl.body, &mut body_env);
                self.break_targets.truncate(bt_len);
                self.path_conds.truncate(saved_pcs);
                let eff_out = self.effect;
                let exit_line = fl.body.brace_token.span.close().end().line.max(line);
                super::merge_loop_exit_env(
                    self.func,
                    &self.path_conds,
                    &before_env,
                    &mut body_env,
                    iter_n,
                    eff_in,
                    eff_out,
                    exit_line,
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
                let mut let_bound = std::collections::HashSet::new();
                collect_rust_cond_let_names(&wl.cond, &mut let_bound, 0);
                let (cond, mut body_env) = if let Expr::Let(el) = wl.cond.as_ref() {
                    let (c, scrut) = self.lower_rust_let_cond(el, line, env);
                    let mut b_env = env.clone();
                    self.widen_rust_loop_assigned_consts(&wl.body, line, &mut b_env);
                    self.bind_pat(&el.pat, scrut, line, &mut b_env);
                    (c, b_env)
                } else if !let_bound.is_empty() {
                    let mut b_env = env.clone();
                    self.widen_rust_loop_assigned_consts(&wl.body, line, &mut b_env);
                    let c = self.lower_expr(&wl.cond, &mut b_env);
                    (c, b_env)
                } else {
                    let c = self.lower_expr(&wl.cond, env);
                    let mut b_env = env.clone();
                    self.widen_rust_loop_assigned_consts(&wl.body, line, &mut b_env);
                    (c, b_env)
                };
                let eff_in = self.effect;
                let before_env = env.clone();
                let saved_pcs = self.path_conds.len();
                self.path_conds.push(PathCond {
                    cond,
                    negated: false,
                });
                let bt_len = self.break_targets.len();
                self.break_targets.push(RustBreakTarget {
                    label: None,
                    collect: false,
                    exits: Vec::new(),
                });
                if let Some(lbl) = &wl.label {
                    self.break_targets.push(RustBreakTarget {
                        label: Some(lbl.name.ident.to_string()),
                        collect: false,
                        exits: Vec::new(),
                    });
                }
                let _ = self.lower_block(&wl.body, &mut body_env);
                for name in &let_bound {
                    if let Some(&outer_val) = before_env.get(name) {
                        body_env.insert(name.clone(), outer_val);
                    } else {
                        body_env.remove(name);
                    }
                }
                self.break_targets.truncate(bt_len);
                self.path_conds.truncate(saved_pcs);
                let eff_out = self.effect;
                let exit_line = wl.body.brace_token.span.close().end().line.max(line);
                super::merge_loop_exit_env(
                    self.func,
                    &self.path_conds,
                    &before_env,
                    &mut body_env,
                    cond,
                    eff_in,
                    eff_out,
                    exit_line,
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
                let mut body_env = env.clone();
                self.widen_rust_loop_assigned_consts(&lp.body, line, &mut body_env);
                let saved_pcs = self.path_conds.len();
                let bt_len = self.break_targets.len();
                self.break_targets.push(RustBreakTarget {
                    label: None,
                    collect: false,
                    exits: Vec::new(),
                });
                if let Some(lbl) = &lp.label {
                    self.break_targets.push(RustBreakTarget {
                        label: Some(lbl.name.ident.to_string()),
                        collect: false,
                        exits: Vec::new(),
                    });
                }
                let _ = self.lower_block(&lp.body, &mut body_env);
                self.break_targets.truncate(bt_len);
                self.path_conds.truncate(saved_pcs);
                let eff_out = self.effect;
                let exit_line = lp.body.brace_token.span.close().end().line.max(line);
                super::merge_loop_exit_env(
                    self.func,
                    &self.path_conds,
                    &before_env,
                    &mut body_env,
                    cond,
                    eff_in,
                    eff_out,
                    exit_line,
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
                if let Some(lbl) = &eb.label {
                    let saved_pcs = self.path_conds.len();
                    let mut local = env.clone();
                    self.break_targets.push(RustBreakTarget {
                        label: Some(lbl.name.ident.to_string()),
                        collect: true,
                        exits: Vec::new(),
                    });
                    let res = self.lower_block(&eb.block, &mut local);
                    let post_eff = self.effect;
                    let exits = self
                        .break_targets
                        .pop()
                        .map(|f| f.exits)
                        .unwrap_or_default();
                    if !exits.is_empty() {
                        // Truncate path conditions accumulated inside the labeled block so an early
                        // `if opt.is_none() { break 'blk; }` does not leak `!opt.is_none()` past `'blk:`,
                        // and merge only the actually captured break-site environments and values!
                        self.path_conds.truncate(saved_pcs);
                        let unit_null = self.func.push_node(
                            RvsdgOp::Const(ConstVal::Null),
                            line,
                            &self.path_conds,
                        );
                        let mut branches: Vec<(HashMap<String, NodeId>, NodeId, NodeId)> = exits
                            .into_iter()
                            .map(|(benv, beff, bval)| (benv, beff, bval.unwrap_or(unit_null)))
                            .collect();
                        if !rust_block_terminates(&eb.block) {
                            branches.push((local, post_eff, res.unwrap_or(unit_null)));
                        }
                        let mut outer_keys: Vec<String> = env.keys().cloned().collect();
                        outer_keys.sort();
                        let (first_env, first_eff, first_val) = &branches[0];
                        let mut merged_env: HashMap<String, NodeId> = outer_keys
                            .iter()
                            .map(|k| (k.clone(), first_env.get(k).copied().unwrap_or(env[k])))
                            .collect();
                        let mut merged_val = *first_val;
                        let mut merged_eff = *first_eff;
                        for (benv, beff, bval) in branches.iter().skip(1) {
                            // Allocate a globally unique predicate per merge step so `>= 3` exits
                            // and nested labeled blocks never collide or erase middle branches.
                            let brk_cond = self.func.push_node(
                                RvsdgOp::Unknown(format!("label_break_{}", self.func.nodes.len())),
                                line,
                                &self.path_conds,
                            );
                            for k in &outer_keys {
                                let cur = merged_env[k];
                                let next = benv.get(k).copied().unwrap_or(env[k]);
                                if next != cur {
                                    let mg = self.func.push_node(
                                        RvsdgOp::Gamma {
                                            cond: brk_cond,
                                            then_val: next,
                                            else_val: cur,
                                            then_effect: *beff,
                                            else_effect: merged_eff,
                                        },
                                        line,
                                        &self.path_conds,
                                    );
                                    merged_env.insert(k.clone(), mg);
                                }
                            }
                            if *bval != merged_val {
                                merged_val = self.func.push_node(
                                    RvsdgOp::Gamma {
                                        cond: brk_cond,
                                        then_val: *bval,
                                        else_val: merged_val,
                                        then_effect: *beff,
                                        else_effect: merged_eff,
                                    },
                                    line,
                                    &self.path_conds,
                                );
                            }
                            if *beff != merged_eff {
                                merged_eff = self.func.push_node(
                                    RvsdgOp::Gamma {
                                        cond: brk_cond,
                                        then_val: unit_null,
                                        else_val: unit_null,
                                        then_effect: *beff,
                                        else_effect: merged_eff,
                                    },
                                    line,
                                    &self.path_conds,
                                );
                            }
                        }
                        for (k, v) in merged_env {
                            env.insert(k, v);
                        }
                        self.effect = merged_eff;
                        merged_val
                    } else {
                        for (k, v) in local {
                            if env.contains_key(&k) {
                                env.insert(k, v);
                            }
                        }
                        res.unwrap_or_else(|| {
                            self.func.push_node(
                                RvsdgOp::Const(ConstVal::Null),
                                line,
                                &self.path_conds,
                            )
                        })
                    }
                } else {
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
                let bval = eb.expr.as_deref().map(|e| self.lower_expr(e, env));
                let lbl = eb.label.as_ref().map(|l| l.ident.to_string());
                if let Some(target) =
                    self.break_targets
                        .iter_mut()
                        .rev()
                        .find(|t| match lbl.as_deref() {
                            Some(name) => t.label.as_deref() == Some(name),
                            None => t.label.is_none(),
                        })
                    && target.collect
                {
                    target.exits.push((env.clone(), self.effect, bval));
                }
                bval.unwrap_or_else(|| {
                    self.func
                        .push_node(RvsdgOp::Const(ConstVal::Null), line, &self.path_conds)
                })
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
                if er.mutability.is_some() {
                    if let Some(name) = expr_ident(&er.expr)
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
                    if let Expr::Field(ef) = er.expr.as_ref() {
                        let base = self.lower_expr(&ef.base, env);
                        let field = match &ef.member {
                            syn::Member::Named(id) => id.to_string(),
                            syn::Member::Unnamed(i) => i.index.to_string(),
                        };
                        let field_val = self.func.push_node(
                            RvsdgOp::ObjGet {
                                base,
                                field,
                                safe_default: false,
                            },
                            line,
                            &self.path_conds,
                        );
                        self.effect = self.func.push_node(
                            RvsdgOp::Effect {
                                kind: EffectKind::MutateObj,
                                args: vec![base, field_val],
                                effect_in: self.effect,
                            },
                            line,
                            &self.path_conds,
                        );
                        return field_val;
                    }
                }
                self.lower_expr(&er.expr, env)
            }
            Expr::Paren(ep) => self.lower_expr(&ep.expr, env),
            Expr::Try(et) => {
                // `expr?` unwraps `Some(v)` / `Ok(v)` (propagating `None` / `Err`), so the result
                // is non-null while retaining dataflow dependence on `inner`.
                let inner = self.lower_expr(&et.expr, env);
                let ok_sentinel =
                    self.func
                        .push_node(RvsdgOp::Unknown("try_ok".into()), line, &self.path_conds);
                self.func.push_node(
                    RvsdgOp::Binary {
                        op: BinOp::NullCoalesce,
                        lhs: inner,
                        rhs: ok_sentinel,
                    },
                    line,
                    &self.path_conds,
                )
            }
            Expr::Await(ea) => {
                let inner = self.lower_expr(&ea.base, env);
                self.func.awaited_nodes.push(inner);
                inner
            }
            Expr::Cast(ec) => self.lower_expr(&ec.expr, env),
            Expr::Let(el) => {
                let (cond, scrut) = self.lower_rust_let_cond(el, line, env);
                self.bind_pat(&el.pat, scrut, line, env);
                cond
            }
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
                let saved_eff = self.effect;
                let saved_pcs = self.path_conds.clone();
                let saved_returns = std::mem::take(&mut self.func.return_nodes);
                let saved_throws = std::mem::take(&mut self.func.throw_nodes);
                let saved_breaks = std::mem::take(&mut self.break_targets);
                let body_val = self.lower_expr(&cl.body, &mut local);
                self.break_targets = saved_breaks;
                self.func.return_nodes = saved_returns;
                self.func.throw_nodes = saved_throws;
                self.path_conds = saved_pcs;
                self.effect = saved_eff;
                body_val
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
                let tok_idents = rust_macro_ident_tokens(&tok_str);
                let mut sorted_keys: Vec<&String> = env.keys().collect();
                sorted_keys.sort();
                let mut args = Vec::new();
                for k in sorted_keys {
                    if tok_idents.contains(k.as_str()) {
                        args.push(env[k]);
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

    fn rust_pat_cond(&mut self, pat: &Pat, scrut: NodeId, line: usize) -> NodeId {
        if rust_pat_is_none_or_err(pat) {
            self.func.push_node(
                RvsdgOp::Unary {
                    op: UnOp::IsNull,
                    arg: scrut,
                },
                line,
                &self.path_conds,
            )
        } else if rust_pat_is_some_or_ok(pat) {
            self.func.push_node(
                RvsdgOp::Unary {
                    op: UnOp::IsNotNull,
                    arg: scrut,
                },
                line,
                &self.path_conds,
            )
        } else {
            let tag = self.func.push_node(
                RvsdgOp::Unknown(format!("let_pat_{}", self.func.nodes.len())),
                line,
                &self.path_conds,
            );
            self.func.push_node(
                RvsdgOp::Binary {
                    op: BinOp::Eq,
                    lhs: scrut,
                    rhs: tag,
                },
                line,
                &self.path_conds,
            )
        }
    }

    fn lower_rust_let_cond(
        &mut self,
        el: &syn::ExprLet,
        line: usize,
        env: &mut HashMap<String, NodeId>,
    ) -> (NodeId, NodeId) {
        let scrut = self.lower_expr(&el.expr, env);
        let cond = self.rust_pat_cond(&el.pat, scrut, line);
        (cond, scrut)
    }

    fn widen_rust_loop_assigned_consts(
        &mut self,
        block: &syn::Block,
        line: usize,
        env: &mut HashMap<String, NodeId>,
    ) {
        let mut assigned = std::collections::BTreeSet::new();
        collect_rust_assigned_idents_in_block(block, &mut assigned, 0);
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
}

fn collect_rust_pat_bound_names(
    pat: &Pat,
    out: &mut std::collections::HashSet<String>,
    depth: u16,
) {
    if depth >= MAX_LOWER_DEPTH {
        return;
    }
    let next = depth + 1;
    match pat {
        Pat::Ident(pi) => {
            out.insert(pi.ident.to_string());
            if let Some((_, sub)) = &pi.subpat {
                collect_rust_pat_bound_names(sub, out, next);
            }
        }
        Pat::Tuple(pt) => {
            for el in &pt.elems {
                collect_rust_pat_bound_names(el, out, next);
            }
        }
        Pat::TupleStruct(ts) => {
            for el in &ts.elems {
                collect_rust_pat_bound_names(el, out, next);
            }
        }
        Pat::Struct(ps) => {
            for fp in &ps.fields {
                collect_rust_pat_bound_names(&fp.pat, out, next);
            }
        }
        Pat::Slice(ps) => {
            for el in &ps.elems {
                collect_rust_pat_bound_names(el, out, next);
            }
        }
        Pat::Reference(pr) => collect_rust_pat_bound_names(&pr.pat, out, next),
        Pat::Type(pt) => collect_rust_pat_bound_names(&pt.pat, out, next),
        Pat::Paren(pp) => collect_rust_pat_bound_names(&pp.pat, out, next),
        Pat::Or(po) => {
            if let Some(first) = po.cases.first() {
                collect_rust_pat_bound_names(first, out, next);
            }
        }
        _ => {}
    }
}

fn collect_rust_cond_let_names(
    expr: &Expr,
    out: &mut std::collections::HashSet<String>,
    depth: u16,
) {
    if depth >= MAX_LOWER_DEPTH {
        return;
    }
    let next = depth + 1;
    match expr {
        Expr::Let(el) => collect_rust_pat_bound_names(&el.pat, out, next),
        Expr::Paren(ep) => collect_rust_cond_let_names(&ep.expr, out, next),
        Expr::Binary(b) if matches!(b.op, SynBinOp::And(_)) => {
            collect_rust_cond_let_names(&b.left, out, next);
            collect_rust_cond_let_names(&b.right, out, next);
        }
        _ => {}
    }
}

fn collect_rust_assigned_idents_in_block(
    block: &syn::Block,
    out: &mut std::collections::BTreeSet<String>,
    depth: u8,
) {
    if depth > 16 {
        return;
    }
    for stmt in &block.stmts {
        match stmt {
            Stmt::Expr(e, _) => collect_rust_assigned_idents_in_expr(e, out, depth + 1),
            Stmt::Local(l) => {
                if let Some(init) = &l.init {
                    collect_rust_assigned_idents_in_expr(&init.expr, out, depth + 1);
                    if let Some((_, div)) = &init.diverge {
                        collect_rust_assigned_idents_in_expr(div, out, depth + 1);
                    }
                }
            }
            _ => {}
        }
    }
}

fn collect_rust_assigned_idents_in_expr(
    expr: &Expr,
    out: &mut std::collections::BTreeSet<String>,
    depth: u8,
) {
    if depth > 16 {
        return;
    }
    match expr {
        Expr::Assign(a) => {
            if let Expr::Path(ep) = a.left.as_ref()
                && let Some(id) = ep.path.get_ident()
            {
                out.insert(id.to_string());
            }
            collect_rust_assigned_idents_in_expr(&a.right, out, depth + 1);
        }
        Expr::Binary(b) => {
            let is_assign = matches!(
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
            if is_assign
                && let Expr::Path(ep) = b.left.as_ref()
                && let Some(id) = ep.path.get_ident()
            {
                out.insert(id.to_string());
            }
            collect_rust_assigned_idents_in_expr(&b.left, out, depth + 1);
            collect_rust_assigned_idents_in_expr(&b.right, out, depth + 1);
        }
        Expr::Reference(er) if er.mutability.is_some() => {
            if let Some(name) = expr_ident(&er.expr) {
                out.insert(name);
            }
        }
        Expr::If(ei) => {
            collect_rust_assigned_idents_in_expr(&ei.cond, out, depth + 1);
            collect_rust_assigned_idents_in_block(&ei.then_branch, out, depth + 1);
            if let Some((_, alt)) = &ei.else_branch {
                collect_rust_assigned_idents_in_expr(alt, out, depth + 1);
            }
        }
        Expr::Match(em) => {
            collect_rust_assigned_idents_in_expr(&em.expr, out, depth + 1);
            for arm in &em.arms {
                collect_rust_assigned_idents_in_expr(&arm.body, out, depth + 1);
            }
        }
        Expr::Block(eb) => collect_rust_assigned_idents_in_block(&eb.block, out, depth + 1),
        Expr::ForLoop(fl) => collect_rust_assigned_idents_in_block(&fl.body, out, depth + 1),
        Expr::While(wl) => collect_rust_assigned_idents_in_block(&wl.body, out, depth + 1),
        Expr::Loop(lp) => collect_rust_assigned_idents_in_block(&lp.body, out, depth + 1),
        Expr::Unsafe(eu) => collect_rust_assigned_idents_in_block(&eu.block, out, depth + 1),
        Expr::Paren(ep) => collect_rust_assigned_idents_in_expr(&ep.expr, out, depth + 1),
        Expr::Call(c) => {
            for a in &c.args {
                collect_rust_assigned_idents_in_expr(a, out, depth + 1);
            }
        }
        Expr::MethodCall(mc) => {
            collect_rust_assigned_idents_in_expr(&mc.receiver, out, depth + 1);
            for a in &mc.args {
                collect_rust_assigned_idents_in_expr(a, out, depth + 1);
            }
        }
        _ => {}
    }
}

fn rust_pat_is_irrefutable(pat: &Pat) -> bool {
    match pat {
        Pat::Wild(_) | Pat::Rest(_) => true,
        Pat::Ident(pi) => {
            let name = pi.ident.to_string();
            !name.starts_with(|c: char| c.is_ascii_uppercase())
                && pi
                    .subpat
                    .as_ref()
                    .is_none_or(|(_, sub)| rust_pat_is_irrefutable(sub))
        }
        Pat::Paren(pp) => rust_pat_is_irrefutable(&pp.pat),
        Pat::Reference(pr) => rust_pat_is_irrefutable(&pr.pat),
        Pat::Type(pt) => rust_pat_is_irrefutable(&pt.pat),
        Pat::Tuple(pt) => pt.elems.iter().all(rust_pat_is_irrefutable),
        _ => false,
    }
}

fn rust_pat_is_none_or_err(pat: &Pat) -> bool {
    match pat {
        Pat::Ident(pi) => pi.ident == "None",
        Pat::Path(pp) => pp.path.segments.last().is_some_and(|s| s.ident == "None"),
        Pat::TupleStruct(pt) => {
            pt.path.segments.last().is_some_and(|s| s.ident == "Err")
                && pt.elems.iter().all(rust_pat_is_irrefutable)
        }
        Pat::Paren(pp) => rust_pat_is_none_or_err(&pp.pat),
        Pat::Reference(pr) => rust_pat_is_none_or_err(&pr.pat),
        _ => false,
    }
}

fn rust_macro_ident_tokens(tokens: &str) -> std::collections::HashSet<&str> {
    let mut out = std::collections::HashSet::new();
    let bytes = tokens.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.insert(&tokens[start..i]);
        } else {
            i += 1;
        }
    }
    out
}

fn rust_pat_has_none_or_err_ctor(pat: &Pat) -> bool {
    match pat {
        Pat::Ident(pi) => pi.ident == "None",
        Pat::Path(pp) => pp.path.segments.last().is_some_and(|s| s.ident == "None"),
        Pat::TupleStruct(pt) => pt.path.segments.last().is_some_and(|s| s.ident == "Err"),
        Pat::Paren(pp) => rust_pat_has_none_or_err_ctor(&pp.pat),
        Pat::Reference(pr) => rust_pat_has_none_or_err_ctor(&pr.pat),
        Pat::Or(po) => !po.cases.is_empty() && po.cases.iter().all(rust_pat_has_none_or_err_ctor),
        _ => false,
    }
}

fn rust_pat_has_some_or_ok_ctor(pat: &Pat) -> bool {
    match pat {
        Pat::TupleStruct(pt) => pt
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "Some" || s.ident == "Ok"),
        Pat::Paren(pp) => rust_pat_has_some_or_ok_ctor(&pp.pat),
        Pat::Reference(pr) => rust_pat_has_some_or_ok_ctor(&pr.pat),
        Pat::Or(po) => !po.cases.is_empty() && po.cases.iter().all(rust_pat_has_some_or_ok_ctor),
        _ => false,
    }
}

fn rust_pat_is_some_or_ok(pat: &Pat) -> bool {
    match pat {
        Pat::TupleStruct(pt) => {
            pt.path
                .segments
                .last()
                .is_some_and(|s| s.ident == "Some" || s.ident == "Ok")
                && pt.elems.iter().all(rust_pat_is_irrefutable)
        }
        Pat::Paren(pp) => rust_pat_is_some_or_ok(&pp.pat),
        Pat::Reference(pr) => rust_pat_is_some_or_ok(&pr.pat),
        _ => false,
    }
}

fn rust_block_terminates(block: &syn::Block) -> bool {
    rust_block_terminates_rec(block, 0, true)
}

fn rust_block_terminates_rec(block: &syn::Block, depth: u8, allow_break: bool) -> bool {
    if depth > 16 {
        return false;
    }
    block.stmts.iter().any(|s| match s {
        Stmt::Expr(e, _) => rust_expr_terminates_rec(e, depth + 1, allow_break),
        Stmt::Macro(m) => m.mac.path.segments.last().is_some_and(|seg| {
            matches!(
                seg.ident.to_string().as_str(),
                "panic" | "unreachable" | "todo" | "unimplemented"
            )
        }),
        _ => false,
    })
}

fn rust_expr_terminates(expr: &Expr) -> bool {
    rust_expr_terminates_rec(expr, 0, true)
}

fn rust_block_may_break_label(block: &syn::Block, label: &str, depth: u8) -> bool {
    if depth > 24 {
        return true;
    }
    block.stmts.iter().any(|s| match s {
        Stmt::Expr(e, _) => rust_expr_may_break_label(e, label, depth + 1),
        Stmt::Local(l) => l.init.as_ref().is_some_and(|init| {
            rust_expr_may_break_label(&init.expr, label, depth + 1)
                || init
                    .diverge
                    .as_ref()
                    .is_some_and(|(_, d)| rust_expr_may_break_label(d, label, depth + 1))
        }),
        _ => false,
    })
}

fn rust_expr_may_break_label(expr: &Expr, label: &str, depth: u8) -> bool {
    if depth > 24 {
        return true;
    }
    match expr {
        Expr::Break(eb) => {
            eb.label.as_ref().is_some_and(|l| l.ident == label)
                || eb
                    .expr
                    .as_ref()
                    .is_some_and(|e| rust_expr_may_break_label(e, label, depth + 1))
        }
        Expr::Return(er) => er
            .expr
            .as_ref()
            .is_some_and(|e| rust_expr_may_break_label(e, label, depth + 1)),
        Expr::Block(eb) => rust_block_may_break_label(&eb.block, label, depth + 1),
        Expr::Unsafe(eu) => rust_block_may_break_label(&eu.block, label, depth + 1),
        Expr::Paren(ep) => rust_expr_may_break_label(&ep.expr, label, depth + 1),
        Expr::If(ei) => {
            rust_expr_may_break_label(&ei.cond, label, depth + 1)
                || rust_block_may_break_label(&ei.then_branch, label, depth + 1)
                || ei
                    .else_branch
                    .as_ref()
                    .is_some_and(|(_, alt)| rust_expr_may_break_label(alt, label, depth + 1))
        }
        Expr::Match(em) => {
            rust_expr_may_break_label(&em.expr, label, depth + 1)
                || em.arms.iter().any(|a| {
                    a.guard
                        .as_ref()
                        .is_some_and(|(_, g)| rust_expr_may_break_label(g, label, depth + 1))
                        || rust_expr_may_break_label(&a.body, label, depth + 1)
                })
        }
        Expr::Loop(lp) => rust_block_may_break_label(&lp.body, label, depth + 1),
        Expr::While(wl) => {
            rust_expr_may_break_label(&wl.cond, label, depth + 1)
                || rust_block_may_break_label(&wl.body, label, depth + 1)
        }
        Expr::ForLoop(fl) => {
            rust_expr_may_break_label(&fl.expr, label, depth + 1)
                || rust_block_may_break_label(&fl.body, label, depth + 1)
        }
        Expr::Binary(b) => {
            rust_expr_may_break_label(&b.left, label, depth + 1)
                || rust_expr_may_break_label(&b.right, label, depth + 1)
        }
        Expr::Unary(u) => rust_expr_may_break_label(&u.expr, label, depth + 1),
        Expr::Assign(a) => {
            rust_expr_may_break_label(&a.left, label, depth + 1)
                || rust_expr_may_break_label(&a.right, label, depth + 1)
        }
        Expr::Call(c) => {
            rust_expr_may_break_label(&c.func, label, depth + 1)
                || c.args
                    .iter()
                    .any(|a| rust_expr_may_break_label(a, label, depth + 1))
        }
        Expr::MethodCall(mc) => {
            rust_expr_may_break_label(&mc.receiver, label, depth + 1)
                || mc
                    .args
                    .iter()
                    .any(|a| rust_expr_may_break_label(a, label, depth + 1))
        }
        Expr::Let(el) => rust_expr_may_break_label(&el.expr, label, depth + 1),
        Expr::Tuple(t) => t
            .elems
            .iter()
            .any(|e| rust_expr_may_break_label(e, label, depth + 1)),
        Expr::Array(a) => a
            .elems
            .iter()
            .any(|e| rust_expr_may_break_label(e, label, depth + 1)),
        Expr::Struct(s) => {
            s.fields
                .iter()
                .any(|f| rust_expr_may_break_label(&f.expr, label, depth + 1))
                || s.rest
                    .as_ref()
                    .is_some_and(|r| rust_expr_may_break_label(r, label, depth + 1))
        }
        Expr::Field(f) => rust_expr_may_break_label(&f.base, label, depth + 1),
        Expr::Index(i) => {
            rust_expr_may_break_label(&i.expr, label, depth + 1)
                || rust_expr_may_break_label(&i.index, label, depth + 1)
        }
        Expr::Reference(r) => rust_expr_may_break_label(&r.expr, label, depth + 1),
        Expr::Cast(c) => rust_expr_may_break_label(&c.expr, label, depth + 1),
        Expr::Try(t) => rust_expr_may_break_label(&t.expr, label, depth + 1),
        Expr::Await(a) => rust_expr_may_break_label(&a.base, label, depth + 1),
        _ => false,
    }
}

fn rust_expr_terminates_rec(expr: &Expr, depth: u8, allow_break: bool) -> bool {
    if depth > 16 {
        return false;
    }
    match expr {
        Expr::Return(_) => true,
        Expr::Break(_) | Expr::Continue(_) => allow_break,
        // A labeled block `'blk: { if c { break 'blk; } return 0; }` can exit via `break 'blk;`
        // and fall through past a later `return`, so it does not guarantee termination.
        Expr::Block(eb) => {
            if let Some(lbl) = &eb.label {
                !rust_block_may_break_label(&eb.block, &lbl.name.ident.to_string(), 0)
                    && rust_block_terminates_rec(&eb.block, depth + 1, false)
            } else {
                rust_block_terminates_rec(&eb.block, depth + 1, allow_break)
            }
        }
        Expr::Unsafe(eu) => rust_block_terminates_rec(&eu.block, depth + 1, allow_break),
        Expr::Paren(ep) => rust_expr_terminates_rec(&ep.expr, depth + 1, allow_break),
        Expr::If(ei) => ei.else_branch.as_ref().is_some_and(|(_, alt)| {
            rust_block_terminates_rec(&ei.then_branch, depth + 1, allow_break)
                && rust_expr_terminates_rec(alt, depth + 1, allow_break)
        }),
        Expr::Match(em) => {
            !em.arms.is_empty()
                && em
                    .arms
                    .iter()
                    .all(|a| rust_expr_terminates_rec(&a.body, depth + 1, allow_break))
        }
        Expr::Macro(em) => em.mac.path.segments.last().is_some_and(|seg| {
            matches!(
                seg.ident.to_string().as_str(),
                "panic" | "unreachable" | "todo" | "unimplemented"
            )
        }),
        _ => false,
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
