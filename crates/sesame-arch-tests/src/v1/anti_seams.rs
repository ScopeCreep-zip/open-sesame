//! Syntax-aware guards for the privileged admission and execution boundaries.
use super::bindings::{Bindings, Part, visit_bindings};
use super::diagnostic::{Diagnostic, InspectionError};
use super::source_graph::{Name, PayloadCustody, module_path, spelling};
use std::path::Path;
use syn::visit::{self, Visit};

mod governance;
pub(super) use governance::Calls;

/// Inspect Rust syntax for privileged-boundary violations.
/// # Errors
/// Returns a parse error when the source cannot be inspected as Rust syntax.
pub fn inspect_source(
    path: &Path,
    package: &str,
    text: &str,
) -> Result<Vec<Diagnostic>, InspectionError> {
    let syntax = syn::parse_file(text).map_err(|error| InspectionError::Parse {
        path: path.into(),
        detail: error.to_string(),
    })?;
    let mut custody = PayloadCustody::default();
    // Single-file inspection has no manifest. Explicit module declarations
    // take precedence over the external wrapper paths used by the fixtures.
    for root in ["anyhow", "parking_lot", "tokio"]
        .into_iter()
        .chain(super::roles::EXTERNAL_FORMATS)
    {
        if !syntax
            .items
            .iter()
            .any(|item| matches!(item, syn::Item::Mod(module) if module.ident == root))
        {
            custody.dependency(package, root, root);
            custody.calls.dependency(package, root, false);
        }
    }
    let mut diagnostics = inspect(path, package, None, &syntax, &mut custody);
    custody.check(&mut diagnostics);
    diagnostics.sort_by_key(|d| d.line);
    Ok(diagnostics)
}

pub(super) fn inspect(
    path: &Path,
    package: &str,
    source: Option<&Path>,
    syntax: &syn::File,
    custody: &mut PayloadCustody,
) -> Vec<Diagnostic> {
    let mut checker = Checker {
        path,
        package,
        diagnostics: Vec::new(),
        imports: Vec::new(),
        codec: governance::Context::default(),
        module: module_path(package, source),
        custody,
        subject: None,
        subject_type: None,
        implemented: None,
        impl_generics: syn::Generics::default(),
        startup: None,
    };
    checker.visit_file(syntax);
    checker.diagnostics
}

struct Checker<'a> {
    path: &'a Path,
    package: &'a str,
    diagnostics: Vec<Diagnostic>,
    imports: Vec<(Vec<String>, Option<String>)>,
    codec: governance::Context,
    module: Name,
    custody: &'a mut PayloadCustody,
    subject: Option<Name>,
    subject_type: Option<syn::Path>,
    implemented: Option<Name>,
    impl_generics: syn::Generics,
    startup: Option<proc_macro2::LineColumn>,
}

impl Checker<'_> {
    fn closure_body(&mut self, closure: &syn::ExprClosure) {
        let output = self.codec.output.take();
        let previous = self.codec.asynchronous;
        self.codec.asynchronous |= closure.asyncness.is_some();
        visit::visit_expr_closure(self, closure);
        self.codec.asynchronous = previous;
        self.codec.output = output;
    }

    fn report(&mut self, span: proc_macro2::Span, rule: &str, detail: &str) {
        self.diagnostics
            .push(Diagnostic::new(self.path, span.start().line, rule, detail));
    }

    fn privileged(&self) -> bool {
        self.package.starts_with("sesame-storage-")
    }

    fn enter<'a>(&mut self, items: impl Iterator<Item = &'a syn::Item>) -> usize {
        let start = self.imports.len();
        for item in items {
            match item {
                syn::Item::Use(import) if !super::source_graph::test_only(&import.attrs) => self
                    .imports
                    .extend(super::source_graph::imports(&import.tree)),
                // Generic aliases need substitution at the use site. Rewriting
                // only their path would discard reordered and nested arguments.
                syn::Item::Type(alias)
                    if alias.generics.type_params().next().is_none()
                        && !super::source_graph::test_only(&alias.attrs) =>
                {
                    if let syn::Type::Path(ty) = alias.ty.as_ref() {
                        self.imports.push((
                            ty.path
                                .segments
                                .iter()
                                .map(|s| spelling(&s.ident))
                                .collect(),
                            Some(spelling(&alias.ident)),
                        ));
                    }
                }
                _ => {}
            }
        }
        start
    }

    fn resolve(&self, path: &syn::Path) -> Vec<String> {
        let mut segments: Vec<_> = path.segments.iter().map(|s| spelling(&s.ident)).collect();
        if path.leading_colon.is_none() {
            let mut seen = std::collections::BTreeSet::new();
            while let Some(first) = segments.first()
                && seen.insert(first.clone())
                && let Some((prefix, _)) = self
                    .imports
                    .iter()
                    .rev()
                    .find(|(_, binding)| binding.as_ref() == Some(first))
            {
                segments.splice(..1, prefix.iter().cloned());
            }
        }
        segments
    }

    fn foreign_variant(&mut self, path: &syn::Path) {
        // Class-bearing errors expose their classification to callers. Match
        // the owner as well as the type: Linux peer records and clipboard
        // records have their own unrelated RecordError.
        const CLASSIFIED: &[&str] = &[
            "sesame_storage_protocol::v1::RecordError",
            "sesame_platform_linux::v1::membership::MembershipError",
            "sesame_platform_linux::v1::peer::PeerError",
            "sesame_platform_linux_bus::v1::systemd::UnitError",
        ];
        let segments = self.resolve(path);
        let Some((_, parent)) = segments.split_last() else {
            return;
        };
        let classified = |ty: &str| {
            CLASSIFIED.contains(&ty)
                && ty
                    .split_once("::")
                    .is_some_and(|(owner, _)| owner.replace('_', "-") != self.package)
        };
        let ty = parent.join("::");
        if classified(&ty)
            || (path.leading_colon.is_none()
                && parent.len() == 1
                && self.imports.iter().any(|(prefix, binding)| {
                    binding.is_none() && classified(&format!("{}::{ty}", prefix.join("::")))
                }))
        {
            self.report(
                path.segments[0].ident.span(),
                "foreign-error-variant",
                "use the error owner's classification or refusal method",
            );
        }
    }
}

impl<'ast> Visit<'ast> for Checker<'_> {
    fn visit_file(&mut self, file: &'ast syn::File) {
        if super::source_graph::test_only(&file.attrs) {
            return;
        }
        let start = self.enter(file.items.iter());
        self.startup = self.entry_owner(file);
        visit::visit_file(self, file);
        self.imports.truncate(start);
    }

    fn visit_expr_path(&mut self, expression: &'ast syn::ExprPath) {
        let span = expression.path.segments[0].ident.span();
        if self.starts_governance(&expression.path) && self.startup != Some(span.start()) {
            self.report(
                span,
                "governance-root",
                "create one owner in binary entry wiring",
            );
        }
        visit::visit_expr_path(self, expression);
    }

    fn visit_block(&mut self, block: &'ast syn::Block) {
        let start = self.enter(block.stmts.iter().filter_map(|stmt| match stmt {
            syn::Stmt::Item(item) => Some(item),
            _ => None,
        }));
        self.scoped(|check| {
            for stmt in &block.stmts {
                match stmt {
                    syn::Stmt::Item(syn::Item::Const(item))
                        if !super::source_graph::test_only(&item.attrs) =>
                    {
                        check.local_constant(&item.ident);
                    }
                    syn::Stmt::Item(syn::Item::Static(item))
                        if !super::source_graph::test_only(&item.attrs) =>
                    {
                        check.local_constant(&item.ident);
                    }
                    _ => {}
                }
            }
            visit::visit_block(check, block);
            if let Some(syn::Stmt::Expr(result, None)) = block.stmts.last()
                && check.codec.output == Some(block.brace_token.span.open().start())
            {
                check.returned(result);
            }
        });
        self.imports.truncate(start);
    }

    visit_bindings!('ast);

    fn visit_expr_assign(&mut self, expr: &'ast syn::ExprAssign) {
        visit::visit_expr_assign(self, expr);
        if let syn::Expr::Path(path) = &*expr.left
            && let Some(id) = path.path.get_ident()
        {
            self.assigned(id, &expr.right);
        }
    }

    fn visit_expr_return(&mut self, expr: &'ast syn::ExprReturn) {
        if self.codec.output.is_some()
            && let Some(value) = &expr.expr
        {
            self.returned(value);
        }
        visit::visit_expr_return(self, expr);
    }

    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        if !super::source_graph::test_only(&item.attrs) {
            self.constant(&item.ident, false);
            visit::visit_item_static(self, item);
        }
    }

    fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
        if !super::source_graph::test_only(&item.attrs) {
            self.constant(&item.ident, false);
            visit::visit_item_const(self, item);
        }
    }

    fn visit_impl_item_const(&mut self, item: &'ast syn::ImplItemConst) {
        if !super::source_graph::test_only(&item.attrs) {
            self.constant(&item.ident, true);
            visit::visit_impl_item_const(self, item);
        }
    }

    fn visit_pat(&mut self, pattern: &'ast syn::Pat) {
        match pattern {
            syn::Pat::Path(p) => self.foreign_variant(&p.path),
            syn::Pat::Struct(p) => self.foreign_variant(&p.path),
            syn::Pat::TupleStruct(p) => self.foreign_variant(&p.path),
            syn::Pat::Ident(p)
                if p.by_ref.is_none() && p.mutability.is_none() && p.subpat.is_none() =>
            {
                self.foreign_variant(&syn::Path::from(p.ident.clone()));
            }
            _ => {}
        }
        visit::visit_pat(self, pattern);
    }

    fn visit_macro(&mut self, invocation: &'ast syn::Macro) {
        if self.external_json(invocation) {
            return;
        }
        if invocation
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "matches" || s.ident == "assert_matches")
            && let Ok((value, pattern, guard)) =
                invocation.parse_body_with(|input: syn::parse::ParseStream<'_>| {
                    let value = input.parse::<syn::Expr>()?;
                    input.parse::<syn::Token![,]>()?;
                    let pattern = syn::Pat::parse_multi_with_leading_vert(input)?;
                    let guard = if input.peek(syn::Token![if]) {
                        input.parse::<syn::Token![if]>()?;
                        Some(input.parse::<syn::Expr>()?)
                    } else {
                        None
                    };
                    input.parse::<proc_macro2::TokenStream>()?;
                    Ok((value, pattern, guard))
                })
        {
            self.visit_expr(&value);
            self.scoped(|check| {
                check.visit_pat(&pattern);
                check.bind(&pattern, &check.value(&value));
                if let Some(condition) = &guard {
                    check.visit_expr(condition);
                }
            });
        } else {
            super::bindings::visit_arguments(self, invocation);
        }
        visit::visit_macro(self, invocation);
    }

    fn visit_attribute(&mut self, attribute: &'ast syn::Attribute) {
        // Documentation is not executable syntax. Other attributes still receive inspection.
        if !attribute.path().is_ident("doc") {
            visit::visit_attribute(self, attribute);
        }
    }

    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        if !super::source_graph::test_only(&module.attrs) {
            let enclosing = std::mem::take(&mut self.imports);
            if let Some((_, items)) = &module.content {
                self.enter(items.iter());
            }
            self.module.push(spelling(&module.ident));
            visit::visit_item_mod(self, module);
            self.module.pop();
            self.imports = enclosing;
        }
    }

    fn visit_ident(&mut self, ident: &'ast syn::Ident) {
        let name = ident.to_string();
        if matches!(
            name.as_str(),
            "NSXPCConnection"
                | "NSXPCListener"
                | "NSXPCInterface"
                | "auditToken"
                | "SecCodeCopyGuestWithAttributes"
                | "xpc_connection_get_audit_token"
                | "run_single_invocation"
        ) {
            self.report(ident.span(), "obsolete-admission-seam", &name);
        }
        if self.package == "sesame-cli"
            && matches!(
                name.as_str(),
                "LINUX_HELPER_SOCKET_PATH" | "LINUX_HELPER_INSTALL_PATH"
            )
        {
            self.report(
                ident.span(),
                "helper-location",
                "the command line reaches the storage helper where its layout places it \
                 (Layout::storage_helper_socket, Layout::storage_helper_executable), never at \
                 the compiled path",
            );
        }
        if self.package == "sesame-storage-mounter" && name == "unique_volume_named" {
            self.report(
                ident.span(),
                "mounter-identity",
                "boot activation must not select a volume by label",
            );
        }
        if self.package == "sesame-storage-mounter"
            && matches!(
                name.as_str(),
                "JournalWriter" | "JournalStore" | "JournalEvent"
            )
        {
            self.report(
                ident.span(),
                "journal-writer-boundary",
                "mounter cannot acquire helper journal interfaces",
            );
        }
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*call.func {
            self.codec_call(&path.path, call);
            let segments: Vec<_> = path
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            let argument = call.args.first().and_then(|expr| match expr {
                syn::Expr::Lit(lit) => match &lit.lit {
                    syn::Lit::Str(value) => Some(value.value()),
                    _ => None,
                },
                _ => None,
            });
            let env_read = segments.last().is_some_and(|s| s == "var" || s == "var_os")
                && segments.iter().any(|s| s == "env");
            if env_read
                && argument
                    .as_deref()
                    .is_some_and(|s| s.starts_with("OPEN_SESAME"))
            {
                self.report(
                    path.path.segments[0].ident.span(),
                    "runtime-product-identity",
                    "product identity must be compiled, not obtained from runtime environment",
                );
            }
            if self.package == "sesame-cli" && env_read && argument.as_deref() == Some("USER") {
                self.report(
                    path.path.segments[0].ident.span(),
                    "environment-principal",
                    "account authority cannot come from USER",
                );
            }
            if self.privileged()
                && (segments.ends_with(&["fs".into(), "write".into()])
                    || segments.ends_with(&["File".into(), "create".into()]))
            {
                self.report(
                    path.path.segments[0].ident.span(),
                    "pathname-mutation",
                    "privileged file publication requires descriptor-relative custody",
                );
            }
        }
        if let Some(work) = self.blocking_closure(call) {
            let previous = self.detached();
            self.closure_body(work);
            self.codec = previous;
        } else {
            visit::visit_expr_call(self, call);
        }
    }

    fn visit_lit_str(&mut self, literal: &'ast syn::LitStr) {
        let value = literal.value();
        if self.privileged() && matches!(value.as_str(), "sudo" | "pkexec" | "linux-pkexec") {
            self.report(literal.span(), "escalation-transport", "privileged storage uses authenticated host-local transport, not escalation subprocesses");
        }
        if matches!(
            self.package,
            "sesame-storage-linux" | "sesame-storage-macos" | "sesame-storage-mounter"
        ) && value.starts_with("#!")
        {
            self.report(
                literal.span(),
                "generated-shell-action",
                "native storage actions must not generate executable shell scripts",
            );
        }
        if self.privileged() && value.starts_with("com.scopecreep") {
            self.report(
                literal.span(),
                "hardcoded-product-identity",
                "service identity must derive from compiled product identity",
            );
        }
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        if super::source_graph::test_only(&item.attrs) {
            return;
        }
        self.contract_limit(item);
        let mut subject = item.self_ty.as_ref();
        let mut borrowed = false;
        loop {
            subject = match subject {
                syn::Type::Paren(inner) => &inner.elem,
                syn::Type::Group(inner) => &inner.elem,
                syn::Type::Reference(reference) => {
                    borrowed = true;
                    &reference.elem
                }
                _ => break,
            };
        }
        if let Some((contract, _)) = &item.trait_
            && let syn::Type::Path(subject) = subject
            && let Some(name) = subject.path.segments.last()
            && name.ident == "AuthenticatedClient"
            && !(!borrowed
                && self.package == "sesame-storage-helper"
                && (contract.is_ident("EngineClient") || contract.is_ident("RecoveryIdentity")))
        {
            self.report(
                name.ident.span(),
                "authenticated-principal",
                "live authority implements only the engine and recovery identity contracts",
            );
        }
        let previous = self.subject.take();
        let previous_type = self.subject_type.take();
        if let syn::Type::Path(ty) = subject
            && !ty.path.is_ident("Self")
        {
            self.subject_type = Some(ty.path.clone());
        }
        let contract = self.implemented.take();
        let generics = std::mem::replace(&mut self.impl_generics, item.generics.clone());
        self.enter_impl(subject, item);
        visit::visit_item_impl(self, item);
        self.subject = previous;
        self.subject_type = previous_type;
        self.implemented = contract;
        self.impl_generics = generics;
    }

    fn visit_item(&mut self, item: &'ast syn::Item) {
        let alternative = match item {
            syn::Item::Enum(value) => Some(&value.ident),
            syn::Item::Union(value) => Some(&value.ident),
            syn::Item::Type(value) => Some(&value.ident),
            _ => None,
        };
        if let Some(name) = alternative
            && name == "AuthenticatedClient"
        {
            self.report(
                name.span(),
                "authenticated-principal",
                "live authority requires a private representation",
            );
        }
        visit::visit_item(self, item);
    }

    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        if !super::source_graph::test_only(&item.attrs) {
            self.variant_fields(item);
        }
        visit::visit_item_enum(self, item);
    }

    fn visit_item_type(&mut self, item: &'ast syn::ItemType) {
        if !super::source_graph::test_only(&item.attrs) {
            self.receiver_alias(item);
        }
        visit::visit_item_type(self, item);
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        if !super::source_graph::test_only(&item.attrs) {
            self.record_fields(item);
        }
        if item.ident == "AuthenticatedClient" {
            if self.package != "sesame-storage-helper" {
                self.report(
                    item.ident.span(),
                    "authenticated-principal",
                    "only the helper owns the live principal",
                );
            }
            for attribute in &item.attrs {
                if attribute.path().is_ident("cfg_attr") {
                    self.report(
                        item.ident.span(),
                        "authenticated-principal",
                        "conditional principal attributes can introduce a codec",
                    );
                } else if attribute.path().is_ident("derive") {
                    let derives = attribute.parse_args_with(
                        syn::punctuated::Punctuated::<syn::Path, syn::Token![,]>::parse_terminated,
                    );
                    match derives {
                        Ok(paths) => {
                            for path in paths {
                                if !["Debug", "Clone", "PartialEq", "Eq"]
                                    .iter()
                                    .any(|name| path.is_ident(*name))
                                {
                                    self.report(item.ident.span(), "authenticated-principal", "live principals may derive only Debug, Clone, PartialEq and Eq");
                                }
                            }
                        }
                        Err(_) => self.report(
                            item.ident.span(),
                            "attribute-inspection",
                            "cannot inspect principal derives",
                        ),
                    }
                }
            }
            if item.fields.is_empty()
                || item
                    .fields
                    .iter()
                    .any(|field| !matches!(field.vis, syn::Visibility::Inherited))
            {
                self.report(
                    item.ident.span(),
                    "authenticated-principal",
                    "principal construction requires private evidence fields",
                );
            }
        }
        visit::visit_item_struct(self, item);
    }

    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        if !super::source_graph::test_only(&function.attrs)
            // A runtime's test attribute under another name.
            && !function
                .attrs
                .iter()
                .any(|attr| self.resolve(attr.path()) == ["tokio", "test"])
        {
            let previous = self.enter_function(&function.sig, false);
            self.codec.output = Some(function.block.brace_token.span.open().start());
            visit::visit_item_fn(self, function);
            self.codec = previous;
        }
    }

    fn visit_expr_async(&mut self, block: &'ast syn::ExprAsync) {
        let output = self.codec.output.take();
        let previous = self.codec.asynchronous;
        self.codec.asynchronous = true;
        visit::visit_expr_async(self, block);
        self.codec.asynchronous = previous;
        self.codec.output = output;
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if call.method == "run"
            && call.args.len() == 2
            && let syn::Expr::Closure(callback) = &call.args[1]
            && callback.asyncness.is_none()
            && callback.inputs.len() == 1
        {
            self.visit_expr(&call.receiver);
            self.visit_expr(&call.args[0]);
            let previous = self.callback(call, &callback.inputs[0]);
            self.closure_body(callback);
            self.codec = previous;
        } else if !self.element_callback(call) {
            visit::visit_expr_method_call(self, call);
        }
        self.method_edge(call);
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        if super::source_graph::test_only(&function.attrs) {
            return;
        }
        let previous = self.enter_function(&function.sig, true);
        self.codec.output = Some(function.block.brace_token.span.open().start());
        if matches!(
            function.sig.ident.to_string().as_str(),
            "from_macos_admission" | "from_linux_admission"
        ) {
            let crate_private = matches!(&function.vis, syn::Visibility::Restricted(visibility) if visibility.path.is_ident("crate"));
            if !crate_private {
                self.report(
                    function.sig.ident.span(),
                    "admission-constructor",
                    "admission constructors must be crate-private",
                );
            }
        }
        visit::visit_impl_item_fn(self, function);
        self.codec = previous;
    }
}
