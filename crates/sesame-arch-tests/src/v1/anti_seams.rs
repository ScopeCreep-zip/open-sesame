//! Syntax-aware guards for the privileged admission and execution boundaries.
use super::diagnostic::{Diagnostic, InspectionError, read};
use super::source_graph;
use std::path::Path;
use syn::visit::{self, Visit};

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
    let mut checker = Checker {
        path,
        package,
        diagnostics: Vec::new(),
    };
    checker.visit_file(&syntax);
    Ok(checker.diagnostics)
}

/// Inspect every supported privileged and client source tree.
/// # Errors
/// Returns source traversal/read/parse failures or missing source coverage.
pub fn inspect(root: &Path) -> Result<Vec<Diagnostic>, InspectionError> {
    let mut diagnostics = Vec::new();
    for package in [
        "sesame-storage-helper",
        "sesame-storage-mounter",
        "sesame-storage-linux",
        "sesame-storage-macos",
        "sesame-cli",
        "sesame-platform-linux",
        "sesame-platform-macos",
    ] {
        let tree = root.join("crates").join(package).join("src");
        let sources = source_graph::files(&tree)?;
        if sources.is_empty() {
            return Err(InspectionError::Coverage(format!(
                "anti-seam source tree empty: {}",
                tree.display()
            )));
        }
        for path in sources {
            diagnostics.extend(inspect_source(&path, package, &read(&path)?)?);
        }
    }
    Ok(diagnostics)
}

struct Checker<'a> {
    path: &'a Path,
    package: &'a str,
    diagnostics: Vec<Diagnostic>,
}

impl Checker<'_> {
    fn report(&mut self, span: proc_macro2::Span, rule: &str, detail: &str) {
        self.diagnostics
            .push(Diagnostic::new(self.path, span.start().line, rule, detail));
    }

    fn privileged(&self) -> bool {
        self.package.starts_with("sesame-storage-")
    }
}

impl<'ast> Visit<'ast> for Checker<'_> {
    fn visit_attribute(&mut self, attribute: &'ast syn::Attribute) {
        // Documentation is not executable syntax. Other attributes still receive inspection.
        if !attribute.path().is_ident("doc") {
            visit::visit_attribute(self, attribute);
        }
    }

    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        let test_only = module.attrs.iter().any(|attribute| {
            attribute.path().is_ident("cfg")
                && attribute
                    .parse_args::<syn::Path>()
                    .is_ok_and(|path| path.is_ident("test"))
        });
        if !test_only {
            visit::visit_item_mod(self, module);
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
        visit::visit_expr_call(self, call);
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

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        if item.ident == "AuthenticatedClient" {
            for attribute in &item.attrs {
                if attribute.path().is_ident("derive") {
                    let derives = attribute.parse_args_with(
                        syn::punctuated::Punctuated::<syn::Path, syn::Token![,]>::parse_terminated,
                    );
                    match derives {
                        Ok(paths) => {
                            for path in paths {
                                if path.segments.last().is_some_and(|s| {
                                    s.ident == "Serialize" || s.ident == "Deserialize"
                                }) {
                                    self.report(item.ident.span(), "authenticated-principal", "authenticated principal must not be serialized/deserialized");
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
            if item
                .fields
                .iter()
                .any(|field| matches!(field.vis, syn::Visibility::Public(_)))
            {
                self.report(
                    item.ident.span(),
                    "authenticated-principal",
                    "principal fields must not permit public construction",
                );
            }
        }
        visit::visit_item_struct(self, item);
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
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
    }
}
