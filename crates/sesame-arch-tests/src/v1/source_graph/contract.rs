//! Codec bounds and request ownership in receiver implementations.

use super::{BTreeSet, Diagnostic, Path, imports, roles, spelling};
use crate::v1::bindings::{Bindings as _, Part, visit_bindings};
use proc_macro2::{Span, TokenStream, TokenTree};
use syn::visit::{self, Visit};

pub(super) fn inspect(
    path: &Path,
    package: &str,
    file: &syn::File,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let external =
        package == "sesame-config" || roles::permits_format(package, "serde_json", false);
    let mut check = Contracts {
        path,
        diagnostics,
        external,
        names: Bindings {
            codecs: ["Serialize", "Deserialize", "DeserializeOwned"]
                .map(String::from)
                .into(),
            owners: request_types().names.clone(),
            records: request_types().records.clone(),
            constructors: ["String", "From"].map(String::from).into(),
        },
        values: Vec::new(),
    };
    check.visit_file(file);
}

// Inspect the same family table that generates dispatch. Storage parameters
// (B and T) are not families and must not classify unrelated generic arguments.
struct RequestTypes {
    names: BTreeSet<String>,
    records: BTreeSet<String>,
    aliases: BTreeSet<String>,
}

fn request_types() -> &'static RequestTypes {
    static TYPES: std::sync::OnceLock<RequestTypes> = std::sync::OnceLock::new();
    TYPES.get_or_init(|| {
        let schema = syn::parse_file(include_str!("../../../../sesame-types/src/v1/events.rs"))
            .expect("parse the bus schema");
        let mut declarations = schema.items.iter().filter_map(|item| match item {
            syn::Item::Macro(item) if item.mac.path.is_ident("served_by") => Some(&item.mac),
            _ => None,
        });
        let super::Families(fields) = declarations
            .next()
            .expect("missing bus family declaration")
            .parse_body()
            .expect("parse the bus family declaration");
        assert!(declarations.next().is_none(), "multiple bus family tables");
        let mut names: BTreeSet<_> = fields
            .0
            .into_iter()
            .filter_map(|(path, _)| path.last().cloned())
            .filter(|name| {
                schema.items.iter().any(
                    |item| matches!(item, syn::Item::Enum(body) if spelling(&body.ident) == *name),
                )
            })
            .collect();
        let mut records = BTreeSet::new();
        let mut aliases = BTreeSet::new();
        // The generated envelope is the input of Serves::of. Its owned
        // alias and the explicit target are declared in the same macro.
        names.extend(["RequestBody", "Request", "DaemonRequest"].map(String::from));
        for source in [
            include_str!("../../../../sesame-types/src/v1/events/borrowed.rs"),
            include_str!("../../../../sesame-bus/src/v1/carried.rs"),
            include_str!("../../../../sesame-bus/src/v1/dialler.rs"),
            include_str!("../../../../sesame-bus/src/v1/serve.rs"),
        ] {
            for item in syn::parse_file(source)
                .expect("parse request carriers")
                .items
            {
                match item {
                    syn::Item::Struct(record)
                        if record.fields.iter().any(|field| {
                            field.ident.as_ref().is_some_and(|id| id == "request")
                        }) =>
                    {
                        records.insert(spelling(&record.ident));
                        names.insert(spelling(&record.ident));
                    }
                    syn::Item::Enum(record)
                        if record.generics.type_params().any(|param| {
                            param
                                .default
                                .as_ref()
                                .and_then(|(_, ty)| type_name(ty))
                                .is_some_and(|name| names.contains(&name))
                        }) =>
                    {
                        names.insert(spelling(&record.ident));
                    }
                    syn::Item::Type(alias)
                        if type_name(&alias.ty).is_some_and(|name| names.contains(&name)) =>
                    {
                        aliases.insert(spelling(&alias.ident));
                        names.insert(spelling(&alias.ident));
                    }
                    _ => {}
                }
            }
        }
        for item in &schema.items {
            if let syn::Item::Type(alias) = item
                && type_name(&alias.ty).is_some_and(|name| names.contains(&name))
            {
                names.insert(spelling(&alias.ident));
            }
        }
        RequestTypes {
            names,
            records,
            aliases,
        }
    })
}

fn copies(name: &str) -> bool {
    matches!(
        name,
        "clone" | "cloned" | "to_owned" | "to_string" | "to_vec" | "into"
    )
}

struct Contracts<'a> {
    path: &'a Path,
    diagnostics: &'a mut Vec<Diagnostic>,
    external: bool,
    names: Bindings,
    values: Vec<(String, bool)>,
}

#[derive(Clone)]
struct Bindings {
    codecs: BTreeSet<String>,
    owners: BTreeSet<String>,
    records: BTreeSet<String>,
    constructors: BTreeSet<String>,
}

impl Contracts<'_> {
    fn owner_type(&self, ty: &syn::Type) -> bool {
        type_path(ty).is_some_and(|path| {
            path.segments.last().is_some_and(|segment| {
                let name = spelling(&segment.ident);
                self.names.owners.contains(&name)
                    || (path.segments.len() > 1 && request_types().aliases.contains(&name))
            })
        })
    }

    fn bindings<'a>(&mut self, items: impl Iterator<Item = &'a syn::Item>) {
        let mut aliases = Vec::new();
        let mut imported = Vec::new();
        for item in items {
            // A carrier alias can share its spelling with a local type. Only
            // the unqualified binding is shadowed; a qualified use still resolves.
            let declared = match item {
                syn::Item::Struct(item) => Some(&item.ident),
                syn::Item::Enum(item) => Some(&item.ident),
                syn::Item::Union(item) => Some(&item.ident),
                syn::Item::Type(item) => Some(&item.ident),
                _ => None,
            };
            if let Some(id) = declared
                && request_types().aliases.contains(&spelling(id))
            {
                self.names.owners.remove(&spelling(id));
            }
            match item {
                syn::Item::Use(item) => {
                    for (path, binding) in imports(&item.tree) {
                        if let (Some(name), Some(alias)) = (path.last(), binding) {
                            if path.len() > 1 && request_types().aliases.contains(name) {
                                imported.push(alias.clone());
                            }
                            aliases.push((name.clone(), alias));
                        }
                    }
                }
                syn::Item::Type(item) => {
                    if let Some(name) = type_name(&item.ty) {
                        if type_path(&item.ty).is_some_and(|path| path.segments.len() > 1)
                            && request_types().aliases.contains(&name)
                        {
                            imported.push(spelling(&item.ident));
                        }
                        aliases.push((name, spelling(&item.ident)));
                    }
                }
                _ => {}
            }
        }
        self.names.owners.extend(imported);
        for names in [
            &mut self.names.codecs,
            &mut self.names.owners,
            &mut self.names.records,
            &mut self.names.constructors,
        ] {
            loop {
                let before = names.len();
                for (name, alias) in &aliases {
                    if names.contains(name) {
                        names.insert(alias.clone());
                    }
                }
                if before == names.len() {
                    break;
                }
            }
        }
    }

    fn request(&self, expr: &syn::Expr) -> bool {
        match expr {
            syn::Expr::Path(path) => path.path.get_ident().is_some_and(|id| {
                self.values
                    .iter()
                    .rev()
                    .find(|(name, _)| id == name.as_str())
                    .is_some_and(|(_, request)| *request)
            }),
            syn::Expr::Reference(value) => self.request(&value.expr),
            syn::Expr::Paren(value) => self.request(&value.expr),
            syn::Expr::Group(value) => self.request(&value.expr),
            syn::Expr::Unary(value) => self.request(&value.expr),
            syn::Expr::Try(value) => self.request(&value.expr),
            syn::Expr::Await(value) => self.awaited(&value.base),
            syn::Expr::Field(value) => self.request(&value.base),
            syn::Expr::Index(value) => self.request(&value.expr),
            syn::Expr::Struct(record) => {
                self.owner_pattern(&record.path)
                    && (record.fields.iter().any(|field| self.request(&field.expr))
                        || record
                            .rest
                            .as_deref()
                            .is_some_and(|base| self.request(base)))
            }
            syn::Expr::MethodCall(call) => {
                matches!(spelling(&call.method).as_str(), "request" | "asker")
                    || self.request(&call.receiver)
            }
            syn::Expr::Call(call) => {
                let syn::Expr::Path(path) = call.func.as_ref() else {
                    return false;
                };
                // Constructing an outgoing envelope does not receive a request.
                // A conversion of an admitted borrow still carries its provenance.
                self.owner_pattern(&path.path)
                    && (path.path.segments.last().is_none_or(|s| s.ident != "from")
                        || call.args.iter().any(|arg| self.request(arg)))
            }
            _ => false,
        }
    }

    fn closure_body(&mut self, expr: &syn::ExprClosure) {
        visit::visit_expr_closure(self, expr);
    }

    // In an enum pattern the penultimate segment names the type. A variant
    // called Request alone gives no evidence about its enclosing type.
    fn owner_pattern(&self, path: &syn::Path) -> bool {
        let mut segments = path.segments.iter().rev();
        let Some(last) = segments.next() else {
            return false;
        };
        self.names.records.contains(&spelling(&last.ident))
            || segments
                .next()
                .is_some_and(|parent| self.names.owners.contains(&spelling(&parent.ident)))
    }

    fn associated_copy(
        &self,
        owner: Option<&proc_macro2::Ident>,
        name: &proc_macro2::Ident,
    ) -> bool {
        copies(&spelling(name))
            || (name == "from"
                && owner.is_some_and(|ty| self.names.constructors.contains(&spelling(ty))))
    }

    fn copied(&mut self, span: Span) {
        self.diagnostics.push(Diagnostic::new(
            self.path,
            span.start().line,
            "receiver-clone",
            "borrow the admitted request and retain its owner",
        ));
    }

    fn codec(&mut self, span: Span) {
        self.diagnostics.push(Diagnostic::new(
            self.path,
            span.start().line,
            "codec-bound",
            "use exact::Encode, Decode or DecodeOwned for internal representation bounds",
        ));
    }

    fn generated(&mut self, tokens: TokenStream) {
        let tokens: Vec<_> = tokens.into_iter().collect();
        for (index, token) in tokens.iter().enumerate() {
            if let TokenTree::Group(group) = token {
                self.generated(group.stream());
            }
            let prefix = &tokens[..index];
            if let TokenTree::Ident(name) = token {
                let owner = match prefix {
                    [
                        ..,
                        TokenTree::Ident(ty),
                        TokenTree::Punct(a),
                        TokenTree::Punct(b),
                    ] if a.as_char() == ':' && b.as_char() == ':' => Some(ty),
                    _ => None,
                };
                if (copies(&spelling(name))
                    && matches!(prefix.last(), Some(TokenTree::Punct(dot)) if dot.as_char() == '.')
                    && projected_parameter(&prefix[..index - 1]))
                    || (self.associated_copy(owner, name)
                        && matches!(tokens.get(index + 1), Some(TokenTree::Group(args))
                        if projected_parameter(&args.stream().into_iter().collect::<Vec<_>>())))
                {
                    self.copied(name.span());
                }
                let mut bound = prefix;
                while let [
                    rest @ ..,
                    TokenTree::Ident(_),
                    TokenTree::Punct(a),
                    TokenTree::Punct(b),
                ] = bound
                    && a.as_char() == ':'
                    && b.as_char() == ':'
                {
                    bound = rest;
                }
                if matches!(bound.last(), Some(TokenTree::Punct(p)) if p.as_char() == '>')
                    && let Some(start) = bound.windows(2).rposition(|pair| {
                        matches!(pair,
                        [TokenTree::Ident(keyword), TokenTree::Punct(p)]
                        if keyword == "for" && p.as_char() == '<')
                    })
                {
                    bound = &bound[..start];
                }
                if !self.external
                    && self.names.codecs.contains(&spelling(name))
                    && matches!(bound.last(), Some(TokenTree::Punct(p)) if matches!(p.as_char(), ':' | '+'))
                {
                    self.codec(name.span());
                }
            }
        }
    }
}

/// Follow a macro argument through field access, indexing and grouping.
/// An argument in an earlier statement does not own the next expression.
fn projected_parameter(tokens: &[TokenTree]) -> bool {
    for token in tokens.iter().rev() {
        match token {
            TokenTree::Punct(p) if p.as_char() == '$' => return true,
            TokenTree::Punct(p) if matches!(p.as_char(), ',' | ';' | '=') => return false,
            TokenTree::Group(group)
                if group.delimiter() == proc_macro2::Delimiter::Parenthesis
                    && projected_parameter(&group.stream().into_iter().collect::<Vec<_>>()) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn type_name(ty: &syn::Type) -> Option<String> {
    type_path(ty)?.segments.last().map(|s| spelling(&s.ident))
}

fn type_path(ty: &syn::Type) -> Option<&syn::Path> {
    match ty {
        syn::Type::Reference(reference) => type_path(&reference.elem),
        syn::Type::Group(group) => type_path(&group.elem),
        syn::Type::Paren(paren) => type_path(&paren.elem),
        syn::Type::Path(path) => Some(&path.path),
        _ => None,
    }
}

impl crate::v1::bindings::Bindings for Contracts<'_> {
    type Value = bool;

    fn values(&mut self) -> &mut Vec<(String, bool)> {
        &mut self.values
    }

    fn value(&self, expression: &syn::Expr) -> bool {
        self.request(expression)
    }

    fn awaited(&self, future: &syn::Expr) -> bool {
        self.request(future)
            || matches!(future, syn::Expr::MethodCall(call) if call.method == "asked")
    }

    fn alternatives(values: Vec<bool>) -> bool {
        values.contains(&true)
    }

    fn project(&self, request: &bool, part: Part<'_>) -> bool {
        *request
            || match part {
                Part::Typed(ty) => self.owner_type(ty),
                Part::Field(Some(path), _) => self.owner_pattern(path),
                Part::Field(None, _) | Part::Element => false,
            }
    }
}

impl<'ast> Visit<'ast> for Contracts<'_> {
    fn visit_file(&mut self, file: &'ast syn::File) {
        self.bindings(file.items.iter());
        visit::visit_file(self, file);
    }

    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        if let Some((_, items)) = &module.content {
            let saved = self.names.clone();
            self.bindings(items.iter());
            visit::visit_item_mod(self, module);
            self.names = saved;
        }
    }

    fn visit_trait_bound(&mut self, bound: &'ast syn::TraitBound) {
        if !self.external
            && let Some(last) = bound.path.segments.last()
            && self.names.codecs.contains(&spelling(&last.ident))
        {
            self.codec(last.ident.span());
        }
        visit::visit_trait_bound(self, bound);
    }

    fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
        if !self.external && attr.path().is_ident("serde") {
            let _ = attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("bound") {
                    let mut check = |text: syn::LitStr| {
                        // Keep diagnostics on the attribute's source line.
                        type Predicates =
                            syn::punctuated::Punctuated<syn::WherePredicate, syn::Token![,]>;
                        match text.parse_with(Predicates::parse_terminated) {
                            Ok(predicates) => {
                                for predicate in &predicates {
                                    self.visit_where_predicate(predicate);
                                }
                            }
                            Err(_) => self.codec(text.span()),
                        }
                    };
                    if meta.input.peek(syn::Token![=]) {
                        check(meta.value()?.parse()?);
                    } else {
                        meta.parse_nested_meta(|entry| {
                            check(entry.value()?.parse()?);
                            Ok(())
                        })?;
                    }
                } else if meta.input.peek(syn::Token![=]) {
                    meta.value()?.parse::<syn::Expr>()?;
                } else if meta.input.peek(syn::token::Paren) {
                    let content;
                    syn::parenthesized!(content in meta.input);
                    content.parse::<TokenStream>()?;
                }
                Ok(())
            });
        }
    }

    fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
        if item.mac.path.is_ident("macro_rules") {
            self.generated(item.mac.tokens.clone());
        }
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        crate::v1::bindings::visit_arguments(self, mac);
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        let start = self.values.len();
        visit::visit_item_fn(self, item);
        self.values.truncate(start);
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        let start = self.values.len();
        visit::visit_impl_item_fn(self, item);
        self.values.truncate(start);
    }

    fn visit_fn_arg(&mut self, arg: &'ast syn::FnArg) {
        if let syn::FnArg::Typed(typed) = arg {
            self.bind(&typed.pat, &self.owner_type(&typed.ty));
        }
        visit::visit_fn_arg(self, arg);
    }

    fn visit_block(&mut self, block: &'ast syn::Block) {
        let start = self.values.len();
        let saved = self.names.clone();
        self.bindings(block.stmts.iter().filter_map(|stmt| match stmt {
            syn::Stmt::Item(item) => Some(item),
            _ => None,
        }));
        visit::visit_block(self, block);
        self.values.truncate(start);
        self.names = saved;
    }

    visit_bindings!('ast);

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if copies(&spelling(&call.method)) && self.request(&call.receiver) {
            self.copied(call.method.span());
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = call.func.as_ref()
            && let Some(last) = path.path.segments.last()
            && self.associated_copy(
                path.path.segments.iter().rev().nth(1).map(|s| &s.ident),
                &last.ident,
            )
            && call.args.first().is_some_and(|arg| self.request(arg))
        {
            self.copied(last.ident.span());
        }
        visit::visit_expr_call(self, call);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macro_arguments_inspect_the_outermost_copy() {
        let file = syn::parse_file(
            "fn receive(q: Asked<R>, local: String) {
                publish!(q.clone());
                publish!(Clone::clone(&q));
                publish!(local.clone());
            }",
        )
        .unwrap();
        let mut diagnostics = Vec::new();
        inspect(
            Path::new("receiver.rs"),
            "sesame-bus",
            &file,
            &mut diagnostics,
        );
        assert_eq!(
            diagnostics
                .iter()
                .map(|d| (d.rule.as_str(), d.line))
                .collect::<Vec<_>>(),
            [("receiver-clone", 2), ("receiver-clone", 3)]
        );
    }

    #[test]
    fn select_binds_the_received_request_only_inside_its_handler() {
        let file = syn::parse_file(
            r"
async fn serve(hub: Hub, item: String) {
    tokio::select! {
        Some(item) = hub.asked() => { publish!(item.clone()); }
        _ = stop() => item.clone(),
    }
    item.clone();
}
",
        )
        .unwrap();
        let mut diagnostics = Vec::new();
        inspect(
            Path::new("receiver.rs"),
            "sesame-bus",
            &file,
            &mut diagnostics,
        );
        assert_eq!(diagnostics.iter().map(|d| d.line).collect::<Vec<_>>(), [4]);
    }

    #[test]
    fn synchronous_settings_and_refusal_labels_are_not_received_requests() {
        let file = syn::parse_file(
            r"
async fn serve(memory: Memory, refused: RefusedWhat, hub: Hub) {
    memory.asked().to_string();
    match refused { RefusedWhat::Request { server, .. } => server.name().to_owned() }
    let question = hub.asked().await.unwrap();
    question.clone();
    match unknown { Request::Daemon { request, .. } => request.clone() }
    let bus::Carried { asker, .. } = received;
    asker.name.to_owned();
}
",
        )
        .unwrap();
        let mut diagnostics = Vec::new();
        inspect(
            Path::new("receiver.rs"),
            "sesame-daemon-profile",
            &file,
            &mut diagnostics,
        );
        assert_eq!(
            diagnostics.iter().map(|d| d.line).collect::<Vec<_>>(),
            [6, 7, 9]
        );
    }

    #[test]
    fn local_selection_does_not_shadow_qualified_request_projections() {
        let file = syn::parse_file(
            r"
use sesame_bus::v1::serve::Selection as Received;
type Lent = sesame_bus::v1::serve::Selection<'static, R, B, T>;
fn record(selection: &Selection<'_>, received: Received, lent: Lent) {
    let entry = selection.entry(profile, timestamp, sensitivity, preview);
    rusqlite::params![entry.entry_id.as_uuid().to_string()];
    let entry = received.entry();
    rusqlite::params![entry.entry_id.as_uuid().to_string()];
    lent.clone();
}
struct Selection<'a> { text: &'a str }
fn serve(body: &sesame_bus::v1::serve::Selection<'_, R, B, T>) {
    body.clone();
}
",
        )
        .unwrap();
        let mut diagnostics = Vec::new();
        inspect(
            Path::new("mod.rs"),
            "sesame-daemon-clipboard",
            &file,
            &mut diagnostics,
        );
        assert_eq!(
            diagnostics.iter().map(|d| d.line).collect::<Vec<_>>(),
            [8, 9, 13]
        );
    }

    #[test]
    fn overlay_values_are_only_received_through_their_family() {
        let file = syn::parse_file(
            r"
fn activate(activation: OverlayRequest) {
    let request = WindowManagerRequest::WmActivateOverlay { activation }.into();
}
fn receive(asked: Asked<WindowManagerRequest>) {
    asked.request().clone();
    let request = asked.request();
    if let WindowManagerRequest::WmActivateOverlay { activation } = request {
        activation.clone();
    }
}
",
        )
        .unwrap();
        let mut diagnostics = Vec::new();
        inspect(
            Path::new("daemon.rs"),
            "sesame-daemon-launcher",
            &file,
            &mut diagnostics,
        );
        assert_eq!(
            diagnostics.iter().map(|d| d.line).collect::<Vec<_>>(),
            [6, 9]
        );
    }

    #[test]
    fn constructing_an_outgoing_request_is_distinct_from_receiving_one() {
        let file = syn::parse_file(
            r"
use std::string::ToString as Convert;
fn receive(q: Asked<R>) {
    serde_json::to_string(&Request::from(InputRequest::InputStatus));
    serde_json::to_string(&Request::from(SecretsRequest::SecretList { profile }));
    q.asker().name.to_string();
    ToString::to_string(&q.asker().name);
    Convert::to_string(&q.asker().name);
    <String as ToString>::to_string(&q.asker().name);
    examine(&q.asker().name.clone());
}
macro_rules! inspect { ($q:expr) => { examine(&$q) } }
macro_rules! copy { ($q:expr) => { Convert::to_string(&$q.name) } }
macro_rules! convert { ($q:expr) => { From::from($q.name) } }
fn aliases(q: Asked<R>) {
    use serde_json as json;
    use std::convert::From as Make;
    json::to_vec(&Request::from(InputRequest::InputStatus));
    Request::from(q.request()).clone();
    Make::from(q.asker().name.as_str());
    TrustProfileName::to_string(&q.request().profile);
    q.request().tags.to_vec();
    let wrapped = Request::from(SecretsRequest::SecretList { profile: q.request().profile });
    wrapped.clone();
}
",
        )
        .unwrap();
        let mut diagnostics = Vec::new();
        inspect(Path::new("mod.rs"), "sesame-types", &file, &mut diagnostics);
        assert_eq!(
            diagnostics.iter().map(|d| d.line).collect::<Vec<_>>(),
            [6, 7, 8, 9, 10, 13, 14, 19, 20, 21, 22, 24]
        );
    }

    #[test]
    fn metadata_copies_require_fallible_retention() {
        let file = syn::parse_file(
            r"
use std::string::String as Text;
use sesame_types::v1::SecretsBody as Body;
fn receive(body: &Body<B>, unrelated: &str) {
    if let Body::SecretGet { key, .. } = body {
        key.to_owned();
        key.to_string();
        String::from(key.as_str());
        key.as_str().into();
        ToOwned::to_owned(key);
        Text::from(key);
        From::from(key);
        Field::retain(key)?;
        unrelated.to_owned();
    }
}
macro_rules! own { ($r:expr) => { $r.name.to_owned() } }
macro_rules! text { ($r:expr) => { String::from($r.name) } }
",
        )
        .unwrap();
        let mut diagnostics = Vec::new();
        inspect(
            Path::new("receiver.rs"),
            "sesame-bus",
            &file,
            &mut diagnostics,
        );
        assert_eq!(
            diagnostics.iter().map(|d| d.line).collect::<Vec<_>>(),
            [6, 7, 8, 9, 10, 11, 12, 17, 18]
        );
    }

    #[test]
    fn nested_projections_and_generated_bounds_keep_their_source_lines() {
        let file = syn::parse_file(
            r"
fn receive(q: Asked<R>, item: String) {
    for item in q.request().tags.iter() { send!(item.clone()); }
    item.clone();
    let [first, ..] = &q.request().tags[..] else { return };
    send!(Clone::clone(first));
    q.request().tags.get(0).unwrap().clone();
}
macro_rules! field { ($body:expr) => { ($body).profile.clone() } }
macro_rules! nested { ($body:expr) => { Clone::clone(&$body.tags[0]) } }
macro_rules! decode { () => { fn f<T: for<'a> serde::Deserialize<'a>>() {} } }
",
        )
        .unwrap();
        let mut diagnostics = Vec::new();
        inspect(
            Path::new("receiver.rs"),
            "sesame-bus",
            &file,
            &mut diagnostics,
        );
        let sites: Vec<_> = diagnostics
            .iter()
            .map(|d| (d.rule.as_str(), d.line))
            .collect();
        assert_eq!(
            sites,
            [
                ("receiver-clone", 3),
                ("receiver-clone", 6),
                ("receiver-clone", 7),
                ("receiver-clone", 9),
                ("receiver-clone", 10),
                ("codec-bound", 11),
            ]
        );
    }

    #[test]
    fn pattern_borrows_end_before_the_else_branch_and_after_the_loop() {
        let file = syn::parse_file(
            r#"
fn receive(q: Asked<Served<R>>, field: String) {
    if let Served::Own(field) = q.request() {
        field.tags[0].clone();
    } else { field.clone(); }
    while let Some(field) = q.request().as_ref() {
        Clone::clone(field);
    }
    field.clone();
}
#[serde(rename(serialize = "out", deserialize = "in"), bound = "T: serde::Serialize")]
struct Document<T>(T);
"#,
        )
        .unwrap();
        let mut diagnostics = Vec::new();
        inspect(
            Path::new("receiver.rs"),
            "sesame-bus",
            &file,
            &mut diagnostics,
        );
        let sites: Vec<_> = diagnostics
            .iter()
            .map(|d| (d.rule.as_str(), d.line))
            .collect();
        assert_eq!(
            sites,
            [
                ("receiver-clone", 4),
                ("receiver-clone", 7),
                ("codec-bound", 11)
            ]
        );
    }
}
