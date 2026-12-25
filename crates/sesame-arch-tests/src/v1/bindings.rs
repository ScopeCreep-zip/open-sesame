//! Lexical lifetime and pattern decomposition shared by both provenance checks.

use super::source_graph::spelling;
use syn::{Expr, Pat, Token, parse::ParseStream, visit::Visit};

struct Branch {
    input: Option<(Pat, Expr)>,
    guard: Option<Expr>,
    handler: Expr,
}

// Tokio's select! binds only the winning output, after testing the
// precondition and constructing the future (tokio/src/macros/select.rs:629–646,749–753).
fn branches(input: ParseStream<'_>) -> syn::Result<Vec<Branch>> {
    if input.peek(syn::Ident) && input.peek2(Token![;]) {
        let mode: syn::Ident = input.parse()?;
        if mode != "biased" {
            return Err(input.error("expected biased"));
        }
        input.parse::<Token![;]>()?;
    }
    let mut result = Vec::new();
    while !input.is_empty() {
        let mut guard = None;
        let binding = if input.peek(Token![else]) {
            input.parse::<Token![else]>()?;
            None
        } else {
            let pattern = Pat::parse_multi_with_leading_vert(input)?;
            input.parse::<Token![=]>()?;
            let future = input.parse()?;
            if input.peek(Token![,]) {
                input.parse::<Token![,]>()?;
                input.parse::<Token![if]>()?;
                guard = Some(input.parse()?);
            }
            Some((pattern, future))
        };
        input.parse::<Token![=>]>()?;
        let handler = Expr::parse_with_earlier_boundary_rule(input)?;
        if input.peek(Token![,]) || (!input.is_empty() && !matches!(handler, Expr::Block(_))) {
            input.parse::<Token![,]>()?;
        }
        result.push(Branch {
            input: binding,
            guard,
            handler,
        });
    }
    Ok(result)
}

pub(super) fn visit_arguments<V: Bindings + for<'a> Visit<'a>>(visitor: &mut V, mac: &syn::Macro) {
    type Arguments = syn::punctuated::Punctuated<Expr, Token![,]>;
    if let Ok(arguments) = mac.parse_body_with(Arguments::parse_terminated) {
        for argument in &arguments {
            visitor.visit_expr(argument);
        }
    } else if let Ok(arms) = mac.parse_body_with(branches) {
        for arm in arms {
            visitor.scoped(|check| {
                if let Some(condition) = &arm.guard {
                    check.visit_expr(condition);
                }
                if let Some((pattern, future)) = &arm.input {
                    check.visit_expr(future);
                    check.visit_pat(pattern);
                    check.bind(pattern, &check.awaited(future));
                }
                check.visit_expr(&arm.handler);
            });
        }
    }
}

pub(super) enum Part<'a> {
    Typed(&'a syn::Type),
    Field(Option<&'a syn::Path>, String),
    Element,
}

pub(super) fn field(member: &syn::Member) -> String {
    match member {
        syn::Member::Named(id) => spelling(id),
        syn::Member::Unnamed(index) => index.index.to_string(),
    }
}

pub(super) trait Bindings {
    type Value: Clone + Default;

    fn values(&mut self) -> &mut Vec<(String, Self::Value)>;
    fn value(&self, expression: &syn::Expr) -> Self::Value;
    fn initialized(&mut self, _ty: &syn::Type, _expression: &Expr) {}
    fn awaited(&self, future: &Expr) -> Self::Value {
        self.value(future)
    }
    fn project(&self, value: &Self::Value, part: Part<'_>) -> Self::Value;
    fn alternatives(values: Vec<Self::Value>) -> Self::Value;

    fn repeated(&mut self, visit: impl FnOnce(&mut Self)) {
        visit(self);
    }

    fn bind(&mut self, pattern: &syn::Pat, value: &Self::Value) {
        match pattern {
            Pat::Ident(id) => {
                self.values().push((spelling(&id.ident), value.clone()));
                if let Some((_, inner)) = &id.subpat {
                    self.bind(inner, value);
                }
            }
            Pat::Paren(inner) => self.bind(&inner.pat, value),
            Pat::Reference(inner) => self.bind(&inner.pat, value),
            Pat::Or(pattern) => {
                let start = self.values().len();
                let mut bindings = std::collections::BTreeMap::<String, Vec<Self::Value>>::new();
                for alternative in &pattern.cases {
                    self.bind(alternative, value);
                    for (name, projection) in self.values().drain(start..) {
                        bindings.entry(name).or_default().push(projection);
                    }
                }
                for (name, projections) in bindings {
                    self.values().push((name, Self::alternatives(projections)));
                }
            }
            Pat::Type(typed) => self.bind(&typed.pat, &self.project(value, Part::Typed(&typed.ty))),
            Pat::Struct(record) => {
                for entry in &record.fields {
                    let part = Part::Field(Some(&record.path), field(&entry.member));
                    self.bind(&entry.pat, &self.project(value, part));
                }
            }
            Pat::TupleStruct(tuple) => self.tuple(Some(&tuple.path), tuple.elems.iter(), value),
            Pat::Tuple(tuple) => self.tuple(None, tuple.elems.iter(), value),
            Pat::Slice(slice) => {
                let element = self.project(value, Part::Element);
                for entry in &slice.elems {
                    self.bind(entry, &element);
                }
            }
            _ => {}
        }
    }

    fn tuple<'a>(
        &mut self,
        path: Option<&syn::Path>,
        fields: impl Iterator<Item = &'a syn::Pat>,
        value: &Self::Value,
    ) {
        for (index, entry) in fields.enumerate() {
            let part = Part::Field(path, index.to_string());
            self.bind(entry, &self.project(value, part));
        }
    }

    fn scoped(&mut self, visit: impl FnOnce(&mut Self)) {
        let depth = self.values().len();
        visit(self);
        self.values().truncate(depth);
    }
}

// syn's default recursion enters a pattern before its initializer. Bind only
// after the initializer and leave the scope before visiting sibling branches.
macro_rules! visit_bindings {
    ($ast:lifetime) => {
        fn visit_local(&mut self, local: &$ast syn::Local) {
            visit::visit_local(self, local);
            if let (syn::Pat::Type(typed), Some(init)) = (&local.pat, &local.init) {
                self.initialized(&typed.ty, &init.expr);
            }
            let value = local
                .init
                .as_ref()
                .map(|init| self.value(&init.expr))
                .unwrap_or_default();
            self.bind(&local.pat, &value);
        }

        fn visit_expr_match(&mut self, expr: &$ast syn::ExprMatch) {
            self.visit_expr(&expr.expr);
            let value = self.value(&expr.expr);
            for arm in &expr.arms {
                self.scoped(|check| {
                    check.bind(&arm.pat, &value);
                    check.visit_arm(arm);
                });
            }
        }

        fn visit_expr_let(&mut self, expr: &$ast syn::ExprLet) {
            visit::visit_expr_let(self, expr);
            self.bind(&expr.pat, &self.value(&expr.expr));
        }

        fn visit_expr_if(&mut self, expr: &$ast syn::ExprIf) {
            self.scoped(|check| {
                check.visit_expr(&expr.cond);
                check.visit_block(&expr.then_branch);
            });
            if let Some((_, otherwise)) = &expr.else_branch {
                self.visit_expr(otherwise);
            }
        }

        fn visit_expr_loop(&mut self, expr: &$ast syn::ExprLoop) {
            self.repeated(|check| visit::visit_expr_loop(check, expr));
        }

        fn visit_expr_while(&mut self, expr: &$ast syn::ExprWhile) {
            self.repeated(|check| check.scoped(|body| visit::visit_expr_while(body, expr)));
        }

        fn visit_expr_for_loop(&mut self, expr: &$ast syn::ExprForLoop) {
            self.visit_expr(&expr.expr);
            self.visit_pat(&expr.pat);
            self.repeated(|visitor| visitor.scoped(|check| {
                let item = check.project(&check.value(&expr.expr), Part::Element);
                check.bind(&expr.pat, &item);
                check.visit_block(&expr.body);
            }));
        }

        fn visit_expr_closure(&mut self, expr: &$ast syn::ExprClosure) {
            self.scoped(|check| {
                for pat in &expr.inputs {
                    check.bind(pat, &Default::default());
                }
                check.closure_body(expr);
            });
        }
    };
}

pub(super) use visit_bindings;
