use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use syn::visit::{self, Visit};

use super::diagnostic::{Diagnostic, InspectionError, read};
use super::{anti_seams, generation, roles};

pub struct SourceInspection {
    pub files: usize,
    pub generations: usize,
    pub diagnostics: Vec<Diagnostic>,
    /// The first segment of every path and `use` in `src/`: the crates the
    /// package's library and binaries reference, `crate`, `self`, `super`,
    /// `std` and local names among them.
    pub references: BTreeSet<String>,
}

/// # Errors
/// Returns directory inspection failures or rejects source symlinks.
pub fn files(directory: &Path) -> Result<Vec<PathBuf>, InspectionError> {
    let entries = std::fs::read_dir(directory).map_err(|source| InspectionError::Io {
        path: directory.into(),
        source,
    })?;
    let mut output = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| InspectionError::Io {
            path: directory.into(),
            source,
        })?;
        let path = entry.path();
        let kind = entry.file_type().map_err(|source| InspectionError::Io {
            path: path.clone(),
            source,
        })?;
        if kind.is_symlink() {
            return Err(InspectionError::Coverage(format!(
                "source symlink: {}",
                path.display()
            )));
        }
        if kind.is_dir() {
            output.extend(files(&path)?);
        } else if kind.is_file() && path.extension().is_some_and(|e| e == "rs") {
            output.push(path);
        }
    }
    output.sort();
    Ok(output)
}

/// # Errors
/// Returns source read, syntax parsing, or coverage failures.
pub fn inspect(directory: &Path, package: &str) -> Result<SourceInspection, InspectionError> {
    let mut custody = PayloadCustody::default();
    for format in roles::EXTERNAL_FORMATS {
        custody.dependency(package, format, format);
    }
    let mut source = collect(directory, package, &mut custody, None)?;
    custody.check(&mut source.diagnostics);
    Ok(source)
}

pub(super) fn parse(directory: &Path) -> Result<Vec<(PathBuf, syn::File)>, InspectionError> {
    files(directory)?
        .into_iter()
        .map(|path| {
            let syntax = syn::parse_file(&read(&path)?).map_err(|e| InspectionError::Parse {
                path: path.clone(),
                detail: e.to_string(),
            })?;
            Ok((path, syntax))
        })
        .collect()
}

pub(super) fn collect(
    directory: &Path,
    package: &str,
    custody: &mut PayloadCustody,
    targets: Option<&[PathBuf]>,
) -> Result<SourceInspection, InspectionError> {
    let source_root = directory.join("src");
    // The codec boundary also covers build scripts, benches, examples and
    // integration tests. Only src/ contributes library and binary references.
    let parsed = parse(directory)?;
    let source_count = parsed
        .iter()
        .filter(|(path, _)| path.starts_with(&source_root))
        .count();
    if source_count == 0 {
        return Err(InspectionError::Coverage(format!(
            "{} has no Rust sources",
            directory.display()
        )));
    }
    let mut diagnostics = Vec::new();
    let mut generations = BTreeSet::new();
    let mut references = BTreeSet::new();
    // What a generated module may splice is its own build script's output.
    let generator = directory.join("build.rs").is_file();
    let fixtures = super::source_wiring::analyze(directory, &parsed, targets, &mut diagnostics);
    for (path, syntax) in &parsed {
        let source = path.strip_prefix(&source_root).ok();
        let generation = source
            .or_else(|| path.strip_prefix(directory.join("tests")).ok())
            .and_then(generation::of_path);
        let in_test = fixtures.contains(path) || test_only(&syntax.attrs);
        contract::inspect(path, package, syntax, &mut diagnostics);
        if source.is_some() {
            if !in_test {
                diagnostics.extend(anti_seams::inspect(path, package, source, syntax, custody));
            }
            generations.extend(generation.iter().cloned());
        }
        if let Some(relative) = source
            && generation.is_none()
        {
            if relative.components().count() != 1
                || !matches!(relative.to_str(), Some("lib.rs" | "main.rs"))
            {
                diagnostics.push(Diagnostic::new(
                    path,
                    0,
                    "versioned-layout",
                    "implementation outside src/vN",
                ));
            }
            for item in &syntax.items {
                let allowed = match item {
                    syn::Item::Mod(module) => {
                        generation::number(&module.ident.to_string()).is_some()
                            && module.content.is_none()
                    }
                    syn::Item::Fn(function) => {
                        function.sig.ident == "main" && function.block.stmts.len() == 1
                    }
                    _ => false,
                };
                if !allowed {
                    diagnostics.push(Diagnostic::new(
                        path,
                        0,
                        "root-implementation",
                        "crate root contains more than generation selection/entry wiring",
                    ));
                }
            }
        }
        let mut visitor = BoundaryVisitor {
            path,
            inventory: &parsed,
            source,
            generation: generation.as_deref(),
            package,
            generator,
            in_generated_module: false,
            in_test,
            formats: format_bindings(&syntax.items),
            module: module_path(package, source),
            custody,
            diagnostics: &mut diagnostics,
            references: source.map(|_| &mut references),
        };
        visitor.visit_file(syntax);
    }
    if generations.is_empty() {
        diagnostics.push(Diagnostic::new(
            &source_root,
            0,
            "generation-coverage",
            "no implementation generation discovered",
        ));
    }
    Ok(SourceInspection {
        files: source_count,
        generations: generations.len(),
        diagnostics,
        references,
    })
}

pub(super) type Name = Vec<String>;
mod contract;
type Edges = BTreeMap<Name, BTreeSet<Name>>;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Direction {
    Input,
    Output,
}

impl Direction {
    fn serde_trait(path: &[String]) -> Option<Self> {
        let [root, .., name] = path else {
            return None;
        };
        if !matches!(root.as_str(), "serde" | "serde_core") {
            return None;
        }
        match name.as_str() {
            "Deserialize" => Some(Self::Input),
            "Serialize" => Some(Self::Output),
            _ => None,
        }
    }
}

// Traverse either containment or its inverse. Aliases and recursive types
// can form cycles. A boundary is included but its contents stay opaque.
fn reachable_types(
    edges: &Edges,
    mut pending: Vec<Name>,
    boundary: impl Fn(&Name) -> bool,
) -> BTreeSet<Name> {
    let mut seen = BTreeSet::new();
    while let Some(name) = pending.pop() {
        if seen.insert(name.clone())
            && !boundary(&name)
            && let Some(next) = edges.get(&name)
        {
            pending.extend(next.iter().cloned());
        }
    }
    seen
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StorageProof {
    Public,
    Inherited,
}

pub(super) fn module_path(package: &str, source: Option<&Path>) -> Name {
    let mut path = vec![package.replace('-', "_")];
    if let Some(source) = source {
        let stem = source.with_extension("");
        path.extend(
            stem.iter()
                .filter_map(|part| part.to_str())
                .map(str::to_owned),
        );
        if path
            .last()
            .is_some_and(|name| matches!(name.as_str(), "mod" | "lib" | "main"))
        {
            path.pop();
        }
    }
    path
}

fn member(module: &[String], name: String) -> Name {
    let mut path = module.to_vec();
    path.push(name);
    path
}

// Type paths include arguments of references, tuples and collection types.
// Keep aliases as edges so that a recursive type never requires expansion.
#[derive(Default)]
struct FieldTypes(BTreeSet<(Name, usize)>);

fn supplied_types(segment: &syn::PathSegment) -> usize {
    match &segment.arguments {
        syn::PathArguments::AngleBracketed(args) => args
            .args
            .iter()
            .filter(|arg| matches!(arg, syn::GenericArgument::Type(_)))
            .count(),
        syn::PathArguments::None | syn::PathArguments::Parenthesized(_) => 0,
    }
}

impl Visit<'_> for FieldTypes {
    fn visit_type_path(&mut self, ty: &syn::TypePath) {
        if let Some(last) = ty.path.segments.last() {
            self.0.insert((
                ty.path
                    .segments
                    .iter()
                    .map(|s| spelling(&s.ident))
                    .collect(),
                supplied_types(last),
            ));
        }
        visit::visit_type_path(self, ty);
    }
}

// Resolve after the complete inventory: a payload's fields can belong to
// other packages, and implementations often live beside the codec binding.
#[derive(Default)]
pub(super) struct PayloadCustody {
    pub(super) calls: anti_seams::Calls,
    markers: Vec<Marker>,
    public_supertraits: Edges,
    declarations: BTreeSet<Name>,
    ordinary: Vec<(Name, FieldTypes, Diagnostic)>,
    // Even a rejected guarded spelling requires redaction.
    guarded: BTreeSet<Name>,
    projections: FieldTypes,
    /// Each trait implemented and the types its subject names. Which traits
    /// are `exact::Classified` is known once every import is collected.
    classified: Vec<(Name, FieldTypes)>,
    aliases: Edges,
    inherited: BTreeSet<Name>,
    defaults: BTreeMap<Name, BTreeMap<usize, FieldTypes>>,
    fields: BTreeMap<Name, FieldTypes>,
    represented: BTreeMap<Name, FieldTypes>,
    imports: Edges,
    globs: Edges,
    dependencies: BTreeMap<(String, String), String>,
    derives: Vec<Derivation>,
    serializers: Vec<(Name, Name, Diagnostic)>,
    name_tables: Vec<(Name, NameTable, Diagnostic)>,
    unforwarded_traits: Vec<(Name, Diagnostic)>,
}

struct Marker {
    contract: Name,
    module: Name,
    versioned: bool,
    implementation: Option<syn::ItemImpl>,
    diagnostic: Diagnostic,
}

struct Derivation {
    name: Name,
    traits: BTreeSet<Name>,
    diagnostic: Diagnostic,
}

#[derive(Default)]
struct NameTable {
    all: bool,
    lookup: bool,
}

impl NameTable {
    fn constant(&mut self, ident: &syn::Ident) {
        self.all |= spelling(ident) == "ALL";
    }

    fn method(&mut self, ident: &syn::Ident) {
        self.lookup |= matches!(spelling(ident).as_str(), "name" | "named");
    }

    fn diagnostic(path: &Path, span: proc_macro2::Span) -> Diagnostic {
        Diagnostic::new(
            path,
            span.start().line,
            "configuration-name-owner",
            "declare configuration names through sesame_types::v1::configuration_names!",
        )
    }

    fn complete(&self) -> bool {
        self.all && self.lookup
    }

    // Condition also requires policy methods. Only its three naming items
    // must come from a single invocation for the implementing type.
    fn forwards_condition(&self, item: &syn::ItemImpl) -> bool {
        use proc_macro2::TokenTree;

        let Some(subject) = nominal(&item.self_ty).and_then(|path| path.segments.last()) else {
            return false;
        };
        let mut macros = item.items.iter().filter_map(|member| match member {
            syn::ImplItem::Macro(call) => Some(&call.mac),
            _ => None,
        });
        let (Some(call), None) = (macros.next(), macros.next()) else {
            return false;
        };
        let path: Name = call
            .path
            .segments
            .iter()
            .map(|s| spelling(&s.ident))
            .collect();
        !self.all
            && !self.lookup
            && (path == ["configuration_names"]
                || path == ["sesame_types", "v1", "configuration_names"])
            && matches!(
                call.tokens.clone().into_iter().collect::<Vec<_>>().as_slice(),
                [TokenTree::Punct(at), TokenTree::Ident(arm), TokenTree::Ident(kind)]
                    if at.as_char() == '@' && arm == "condition"
                        && spelling(kind) == spelling(&subject.ident)
            )
    }
}

// Inspect expansion groups only: matchers can mention the syntax they consume.
// A forward table with a separate reverse lookup is also a second owner.
fn generated_names(tokens: proc_macro2::TokenStream) -> NameTable {
    use proc_macro2::TokenTree;

    fn declarations(tokens: proc_macro2::TokenStream, table: &mut NameTable) {
        let mut tokens = tokens.into_iter().peekable();
        while let Some(token) = tokens.next() {
            match (token, tokens.peek()) {
                (TokenTree::Group(group), _) => declarations(group.stream(), table),
                (TokenTree::Ident(key), Some(TokenTree::Ident(id))) if key == "const" => {
                    table.constant(id);
                }
                (TokenTree::Ident(key), Some(TokenTree::Ident(id))) if key == "fn" => {
                    table.method(id);
                }
                _ => {}
            }
        }
    }

    let mut table = NameTable::default();
    let mut tokens = tokens.into_iter();
    while let Some(token) = tokens.next() {
        if matches!(token, TokenTree::Punct(p) if p.as_char() == '>')
            && let Some(TokenTree::Group(expansion)) = tokens.next()
        {
            declarations(expansion.stream(), &mut table);
        }
    }
    table
}

impl PayloadCustody {
    // A message whose variants differ in custody declares no one storage.
    // Its classification makes it a wire type like any declared payload.
    fn project_classified(&mut self) {
        for (contract, message) in std::mem::take(&mut self.classified) {
            if !self
                .resolve_where(&contract, |name| {
                    name.as_slice() == ["sesame_types", "v1", "exact", "Classified"]
                })
                .is_empty()
            {
                self.projections.0.extend(message.0);
            }
        }
    }

    pub(super) fn declare(&mut self, module: &[String], ident: &syn::Ident) -> Name {
        let name = member(module, spelling(ident));
        self.declarations.insert(name.clone());
        name
    }

    pub(super) fn dependency(&mut self, owner: &str, alias: &str, package: &str) {
        self.dependencies.insert(
            (owner.replace('-', "_"), alias.replace('-', "_")),
            package.replace('-', "_"),
        );
    }

    pub(super) fn qualify(&self, module: &[String], path: &[String]) -> Name {
        let mut base = module.to_vec();
        let mut tail = path;
        if let [first, rest @ ..] = path {
            match first.as_str() {
                "crate" => {
                    base.truncate(1);
                    tail = rest;
                }
                "self" => tail = rest,
                "super" => {
                    while let [parent, rest @ ..] = tail {
                        if parent != "super" || base.len() <= 1 {
                            break;
                        }
                        base.pop();
                        tail = rest;
                    }
                }
                _ => {
                    if let Some(package) =
                        self.dependencies.get(&(module[0].clone(), first.clone()))
                    {
                        base = vec![package.clone()];
                        tail = rest;
                    } else if first.starts_with("sesame_")
                        || matches!(
                            first.as_str(),
                            "std" | "core" | "alloc" | "serde" | "serde_core"
                        )
                    {
                        base.clear();
                    }
                }
            }
        }
        base.extend_from_slice(tail);
        base
    }

    fn qualified(&self, module: &[String], types: FieldTypes) -> FieldTypes {
        FieldTypes(
            types
                .0
                .into_iter()
                .map(|(ty, count)| (self.qualify(module, &ty), count))
                .collect(),
        )
    }

    fn fields(&mut self, module: &[String], name: &syn::Ident, types: FieldTypes) {
        let children = self.qualified(module, types);
        self.fields
            .entry(member(module, spelling(name)))
            .or_default()
            .0
            .extend(children.0);
    }

    // Defaults belong to uses, not declarations. A unit specialization
    // suppresses only the argument it replaces, including through aliases.
    fn instances(&self, types: &FieldTypes) -> BTreeSet<Name> {
        let mut pending: Vec<_> = types.0.iter().collect();
        let mut seen = BTreeSet::new();
        let mut found = BTreeSet::new();
        while let Some((path, supplied)) = pending.pop() {
            for ty in self.resolve(path) {
                if !seen.insert((ty.clone(), *supplied)) {
                    continue;
                }
                if let Some(defaults) = self.defaults.get(&ty) {
                    for (_, default) in defaults.range(*supplied..) {
                        pending.extend(&default.0);
                    }
                }
                found.insert(ty);
            }
        }
        found
    }

    pub(super) fn resolve(&self, path: &[String]) -> BTreeSet<Name> {
        self.resolve_where(path, |name| {
            self.declarations.contains(name)
                || self.fields.contains_key(name)
                || restricted_derive(name)
        })
    }

    pub(super) fn resolve_where(
        &self,
        path: &[String],
        declared: impl Fn(&Name) -> bool,
    ) -> BTreeSet<Name> {
        let mut pending = vec![path.to_vec()];
        let mut seen = BTreeSet::new();
        let mut expanded = BTreeSet::new();
        let mut found = BTreeSet::new();
        while let Some(name) = pending.pop() {
            if !seen.insert(name.clone()) {
                continue;
            }
            if declared(&name) {
                found.insert(name);
                continue;
            }
            let mut bound = false;
            for end in (1..=name.len()).rev() {
                if let Some(targets) = self.imports.get(&name[..end]) {
                    if !expanded.insert(name[..end].to_vec()) {
                        bound = true;
                        break;
                    }
                    for target in targets {
                        let mut next = target.clone();
                        next.extend_from_slice(&name[end..]);
                        pending.push(next);
                    }
                    bound = true;
                    break;
                }
            }
            if !bound
                && let Some((last, parent)) = name.split_last()
                && let Some(globs) = self.globs.get(parent)
            {
                for target in globs {
                    pending.push(member(target, last.clone()));
                }
            }
        }
        found
    }

    pub(super) fn is_payload(&self, path: &[String]) -> bool {
        !self
            .resolve_where(path, |name| {
                name.as_slice() == ["sesame_types", "v1", "exact", "Payload"]
            })
            .is_empty()
    }

    fn trait_path(&self, module: &[String], path: &syn::Path) -> Name {
        self.qualify(
            module,
            &path
                .segments
                .iter()
                .map(|s| spelling(&s.ident))
                .collect::<Name>(),
        )
    }

    fn check_external(
        &self,
        payloads: &BTreeSet<Name>,
        children: &Edges,
        diagnostics: &mut Vec<Diagnostic>,
    ) {
        // Descendants of a payload participate in its representation,
        // including the omitted generic defaults selected by the payload
        // implementation itself. That representation is the one binary
        // codec's, so none of them has another.
        let mut pending: Vec<_> = payloads.iter().cloned().collect();
        pending.extend(self.instances(&self.projections));
        for (_, instance, _) in &self.ordinary {
            pending.extend(self.instances(instance));
        }
        let mut represented = children.clone();
        for (owner, fields) in &self.represented {
            represented.insert(owner.clone(), self.instances(fields));
        }
        let internal = reachable_types(children, pending, |_| false);
        let mut roots = BTreeMap::new();
        let mut manual = BTreeSet::new();
        for derive in &self.derives {
            if derive
                .traits
                .iter()
                .any(|path| !self.serde_directions(path).is_empty())
            {
                roots.insert(&derive.name, &derive.diagnostic);
            }
        }
        for (subject, contract, site) in &self.serializers {
            let directions = self.serde_directions(contract);
            if directions.is_empty() {
                continue;
            }
            for resolved in self.resolve(subject) {
                if let Some((owner, _)) = self.fields.get_key_value(&resolved) {
                    // An ambiguous trait alias cannot establish a projection.
                    if let [direction] = directions.as_slice() {
                        manual.insert((*direction, owner));
                    }
                    roots.entry(owner).or_insert(site);
                }
            }
        }
        let mut findings = BTreeSet::new();
        let mut wire_members = BTreeSet::new();
        for (root, site) in &roots {
            if !internal.contains(*root) {
                continue;
            }
            wire_members.insert((*root).clone());
            findings.insert(Diagnostic::new(
                &site.path,
                site.line,
                "internal-serde",
                format!(
                    "{} belongs to an internal record, whose one encoding is sesame_types::v1::exact's",
                    root.join("::")
                ),
            ));
        }
        // Explicit use at a format boundary overrides the inference from
        // containment. A type used on both sides still needs a projection.
        let inferred = roots
            .into_iter()
            .filter(|(root, _)| !internal.contains(*root))
            .map(|(root, site)| (root, site, root.join("::"), None));
        let uses = self.calls.external_roots(self);
        let explicit = uses
            .iter()
            .map(|(root, site, direction)| (root, site, site.detail.clone(), Some(*direction)));
        for (root, site, source, direction) in inferred.chain(explicit) {
            let exposed =
                reachable_types(&represented, vec![root.clone()], |ty| payloads.contains(ty));
            // A manual implementation can forward an entire payload. Only
            // the member walk stops at a matching implementation, keeping
            // the owner visible and the opposite direction independent.
            if let Some(direction) = direction
                && exposed.is_disjoint(payloads)
                && !reachable_types(&represented, vec![root.clone()], |ty| {
                    manual.contains(&(direction, ty))
                })
                .is_disjoint(&wire_members)
            {
                findings.insert(Diagnostic::new(
                    &site.path,
                    site.line,
                    "external-payload",
                    format!(
                        "{source} exposes a wire member through {}; use a separate external representation",
                        root.join("::")
                    ),
                ));
            }
            for name in exposed.intersection(payloads) {
                findings.insert(Diagnostic::new(
                    &site.path,
                    site.line,
                    "external-payload",
                    format!(
                        "{source} exposes internal payload {}; use a separate external representation",
                        name.join("::")
                    ),
                ));
            }
        }
        diagnostics.extend(findings);
    }

    fn serde_directions(&self, path: &[String]) -> Vec<Direction> {
        self.resolve_where(path, |candidate| {
            Direction::serde_trait(candidate).is_some()
        })
        .iter()
        .filter_map(|candidate| Direction::serde_trait(candidate))
        .collect()
    }

    // Inherent items can be distributed across files, including under an
    // imported name. Resolve the subject after collecting every declaration.
    fn check_name_tables(&mut self, aliases: &Edges, diagnostics: &mut Vec<Diagnostic>) {
        for (contract, site) in std::mem::take(&mut self.unforwarded_traits) {
            let conditions = self.resolve_where(&contract, |path| {
                path.as_slice() == ["sesame_types", "v1", "Condition"]
                    || path.as_slice() == ["sesame_types", "v1", "sandbox", "Condition"]
            });
            if !conditions.is_empty() {
                diagnostics.push(site);
            }
        }
        let mut members = BTreeMap::<Name, NameTable>::new();
        for (subject, table, site) in std::mem::take(&mut self.name_tables) {
            let mut owners = self.resolve(&subject);
            if owners.is_empty() {
                owners.insert(subject);
            }
            let mut report = false;
            for owner in reachable_types(aliases, owners.into_iter().collect(), |_| false) {
                let seen = members.entry(owner).or_default();
                let complete = seen.complete();
                seen.all |= table.all;
                seen.lookup |= table.lookup;
                report |= !complete && seen.complete();
            }
            if report {
                diagnostics.push(site);
            }
        }
    }

    pub(super) fn check(mut self, diagnostics: &mut Vec<Diagnostic>) {
        for marker in std::mem::take(&mut self.markers) {
            if self.is_payload(&marker.contract) {
                self.classify(marker, diagnostics);
            }
        }
        self.project_classified();
        let children: Edges = self
            .fields
            .iter()
            .map(|(owner, fields)| (owner.clone(), self.instances(fields)))
            .collect();
        let aliases: Edges = self
            .aliases
            .iter()
            .map(|(alias, targets)| {
                let resolved = targets.iter().flat_map(|ty| self.resolve(ty)).collect();
                (alias.clone(), resolved)
            })
            .collect();
        self.check_name_tables(&aliases, diagnostics);
        let subjects = self.calls.payloads(&self);
        let payloads = reachable_types(&aliases, subjects, |_| false);
        let guarded = self
            .guarded
            .iter()
            .flat_map(|ty| self.resolve(ty))
            .collect();
        // Only aliases of guarded roots are guarded before upward propagation.
        let guarded = reachable_types(&aliases, guarded, |_| false);
        self.check_external(&payloads, &children, diagnostics);
        std::mem::take(&mut self.calls).check(&self, &payloads, diagnostics);
        // An alias denotes its target. A field, by contrast, only transmits
        // custody to the enclosing value, never to its siblings or children.
        let mut owners = Edges::new();
        for (owner, fields) in &children {
            for field in fields {
                owners
                    .entry(field.clone())
                    .or_default()
                    .insert(owner.clone());
            }
        }
        // A guarded argument in an alias (Container<Secret>) does not
        // classify Container<Public>. Only follow alias targets for roots.
        let contains_secret = reachable_types(&owners, guarded.into_iter().collect(), |_| false);
        for (subject, instance, diagnostic) in &self.ordinary {
            let resolved = self.resolve(subject);
            if resolved.len() != 1
                || !self.instances(instance).is_disjoint(&contains_secret)
                || resolved
                    .iter()
                    .any(|ty| !self.declarations.contains(ty) || ty.get(..2) != subject.get(..2))
            {
                diagnostics.push(diagnostic.clone());
            }
        }
        // A generic declaration must redact every instantiation, including
        // a guarded default. Explicit specializations (e.g. a unit prefix)
        // do not acquire the default argument's storage.
        let mut guarded = self
            .inherited
            .iter()
            .flat_map(|name| self.resolve(name))
            .collect::<BTreeSet<_>>();
        for (owner, defaults) in &self.defaults {
            if defaults
                .values()
                .any(|ty| !self.instances(ty).is_disjoint(&contains_secret))
            {
                guarded.insert(owner.clone());
            }
        }
        for derive in &self.derives {
            if (guarded.contains(&derive.name) || contains_secret.contains(&derive.name))
                && derive
                    .traits
                    .iter()
                    .any(|name| self.resolve(name).iter().any(|ty| restricted_derive(ty)))
            {
                diagnostics.push(derive.diagnostic.clone());
            }
        }
    }
}

fn restricted_derive(path: &[String]) -> bool {
    matches!(path.last().map(String::as_str), Some("Debug" | "Clone"))
}

fn nominal(ty: &syn::Type) -> Option<&syn::Path> {
    match ty {
        syn::Type::Path(path) if path.qself.is_none() => Some(&path.path),
        syn::Type::Paren(inner) => nominal(&inner.elem),
        syn::Type::Group(inner) => nominal(&inner.elem),
        _ => None,
    }
}

struct BoundaryVisitor<'a> {
    inventory: &'a [(PathBuf, syn::File)],
    path: &'a Path,
    source: Option<&'a Path>,
    generation: Option<&'a str>,
    package: &'a str,
    /// Whether the package has a build script, the one producer of what a
    /// generated module splices.
    generator: bool,
    /// Whether the items visited are the body of a generated module: a
    /// module with a body made only of `include!` items.
    in_generated_module: bool,
    in_test: bool,
    formats: BTreeSet<String>,
    module: Name,
    custody: &'a mut PayloadCustody,
    diagnostics: &'a mut Vec<Diagnostic>,
    /// Where the first segments of the visited paths are recorded: the
    /// package's `src/`; `None` for its tests.
    references: Option<&'a mut BTreeSet<String>>,
}

/// Whether `item` is an `include!` invocation.
fn is_include(item: &syn::Item) -> bool {
    matches!(item, syn::Item::Macro(item) if item.mac.path.is_ident("include"))
}

/// Whether `tokens`, an `include!`'s argument, are exactly
/// `concat!(env!("OUT_DIR"), "/<file>.rs")`, `<file>` a plain name: the
/// build script's output and nothing beside or above it.
fn splices_build_output(tokens: &proc_macro2::TokenStream) -> bool {
    let Ok(syn::Expr::Macro(concat)) = syn::parse2::<syn::Expr>(tokens.clone()) else {
        return false;
    };
    if !concat.mac.path.is_ident("concat") {
        return false;
    }
    let Ok(parts) = concat.mac.parse_body_with(
        syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated,
    ) else {
        return false;
    };
    let parts: Vec<_> = parts.into_iter().collect();
    let [syn::Expr::Macro(env), syn::Expr::Lit(file)] = parts.as_slice() else {
        return false;
    };
    let out_dir = env.mac.path.is_ident("env")
        && env
            .mac
            .parse_body::<syn::LitStr>()
            .is_ok_and(|variable| variable.value() == "OUT_DIR");
    let syn::Lit::Str(file) = &file.lit else {
        return false;
    };
    let file = file.value();
    let plain_name = file.strip_prefix('/').is_some_and(|name| {
        name.strip_suffix(".rs")
            .is_some_and(|stem| !stem.is_empty() && !stem.starts_with('.'))
            && !name.contains(['/', '\\'])
    });
    out_dir && plain_name
}

pub(super) fn test_only(attrs: &[syn::Attribute]) -> bool {
    // Evaluate with test=false. Platform and feature flags are unknown;
    // a possible production path always requires inspection.
    fn production(meta: &syn::Meta) -> Option<bool> {
        if let syn::Meta::Path(path) = meta {
            return path.is_ident("test").then_some(false);
        }
        let syn::Meta::List(list) = meta else {
            return None;
        };
        let args = list
            .parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            )
            .ok()?;
        if list.path.is_ident("not") && args.len() == 1 {
            return production(&args[0]).map(|value| !value);
        }
        let all = list.path.is_ident("all");
        if !all && !list.path.is_ident("any") {
            return None;
        }
        let mut result = Some(all);
        for arg in &args {
            match production(arg) {
                Some(value) if value != all => return Some(value),
                None => result = None,
                Some(_) => {}
            }
        }
        result
    }

    attrs.iter().any(|attribute| {
        let path = attribute.path();
        // Another crate's `test` may keep the function in production builds.
        path.is_ident("test")
            || path
                .segments
                .iter()
                .map(|s| spelling(&s.ident))
                .eq(["tokio", "test"])
            || path.is_ident("cfg")
                && attribute
                    .parse_args::<syn::Meta>()
                    .is_ok_and(|meta| production(&meta) == Some(false))
    })
}

// thiserror also accepts expressions after the format literal, including
// shorthand `.0` and `.source` inside named arguments and nested calls.
fn references_field(tokens: proc_macro2::TokenStream, field: &str) -> bool {
    use proc_macro2::TokenTree;
    let mut dot = false;
    let mut tokens = tokens.into_iter().peekable();
    while let Some(token) = tokens.next() {
        match &token {
            TokenTree::Group(group) if references_field(group.stream(), field) => return true,
            TokenTree::Ident(ident)
                if ident.to_string().trim_start_matches("r#") == field
                    && !matches!(tokens.peek(), Some(TokenTree::Punct(p)) if p.as_char() == '=') =>
            {
                return true;
            }
            TokenTree::Literal(index) if dot && index.to_string() == field => return true,
            _ => {}
        }
        dot = matches!(token, TokenTree::Punct(p) if p.as_char() == '.');
    }
    false
}

pub(super) fn spelling(id: &syn::Ident) -> String {
    id.to_string().trim_start_matches("r#").to_owned()
}

pub(super) fn imports(tree: &syn::UseTree) -> Vec<(Vec<String>, Option<String>)> {
    fn walk(
        tree: &syn::UseTree,
        prefix: &mut Vec<String>,
        output: &mut Vec<(Vec<String>, Option<String>)>,
    ) {
        let (id, rename) = match tree {
            syn::UseTree::Path(path) => {
                prefix.push(spelling(&path.ident));
                walk(&path.tree, prefix, output);
                prefix.pop();
                return;
            }
            syn::UseTree::Group(group) => {
                for item in &group.items {
                    walk(item, prefix, output);
                }
                return;
            }
            syn::UseTree::Glob(_) => {
                output.push((prefix.clone(), None));
                return;
            }
            syn::UseTree::Name(name) => (&name.ident, None),
            syn::UseTree::Rename(name) => (&name.ident, Some(spelling(&name.rename))),
        };
        let mut path = prefix.clone();
        if id != "self" {
            path.push(spelling(id));
        }
        let binding = rename.or_else(|| path.last().cloned());
        output.push((path, binding));
    }
    let mut paths = Vec::new();
    walk(tree, &mut Vec::new(), &mut paths);
    paths
}

fn format_bindings(items: &[syn::Item]) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut uses = Vec::new();
    for item in items {
        match item {
            syn::Item::Use(item) => uses.extend(imports(&item.tree)),
            syn::Item::ExternCrate(item) if roles::format_crate(&spelling(&item.ident)) => {
                if let Some((_, alias)) = &item.rename {
                    names.insert(spelling(alias));
                }
            }
            _ => {}
        }
    }
    loop {
        let before = names.len();
        for (path, binding) in &uses {
            if let Some(name) = binding
                && path
                    .first()
                    .is_some_and(|root| roles::format_crate(root) || names.contains(root))
            {
                names.insert(name.clone());
            }
        }
        if names.len() == before {
            return names;
        }
    }
}

fn collect_derives(meta: &syn::Meta, traits: &mut BTreeSet<Name>) -> syn::Result<()> {
    let syn::Meta::List(list) = meta else {
        return Ok(());
    };
    if list.path.is_ident("derive") {
        let paths = list.parse_args_with(
            syn::punctuated::Punctuated::<syn::Path, syn::Token![,]>::parse_terminated,
        )?;
        for path in paths {
            traits.insert(
                path.segments
                    .iter()
                    .map(|part| spelling(&part.ident))
                    .collect(),
            );
        }
    } else if list.path.is_ident("cfg_attr") {
        let items = list.parse_args_with(
            syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
        )?;
        for item in items.iter().skip(1) {
            collect_derives(item, traits)?;
        }
    }
    Ok(())
}

type Attributes = syn::punctuated::Punctuated<syn::Meta, syn::Token![,]>;

// Include all platform-specific representations. A conversion can introduce
// a wire type even when no field of the converted value has that type.
fn conversions(meta: &syn::Meta, represented: &mut FieldTypes) -> syn::Result<()> {
    let syn::Meta::List(list) = meta else {
        return Ok(());
    };
    if list.path.is_ident("cfg_attr") {
        let items = list.parse_args_with(Attributes::parse_terminated)?;
        for item in items.iter().skip(1) {
            conversions(item, represented)?;
        }
    } else if list.path.is_ident("serde") {
        for item in list.parse_args_with(Attributes::parse_terminated)? {
            if let syn::Meta::NameValue(pair) = item
                && (pair.path.is_ident("from")
                    || pair.path.is_ident("try_from")
                    || pair.path.is_ident("into"))
                && let syn::Expr::Lit(literal) = pair.value
                && let syn::Lit::Str(ty) = literal.lit
            {
                represented.visit_type(&ty.parse()?);
            }
        }
    }
    Ok(())
}

fn source_field(field: &syn::Field) -> bool {
    field
        .ident
        .as_ref()
        .is_some_and(|id| spelling(id) == "source")
        || field
            .attrs
            .iter()
            .any(|a| a.path().is_ident("source") || a.path().is_ident("from"))
}

// Escaped opening braces are literal text. Only the format specifier
// inside a replacement field can select Debug, including `#?`, `x?` and `X?`.
fn slots(format: &str) -> impl Iterator<Item = (&str, &str)> {
    format.split('{').skip(1).filter_map(|field| {
        let (slot, _) = field.split_once('}')?;
        Some(slot.split_once(':').unwrap_or((slot, "")))
    })
}

fn formats_cause(mac: &syn::Macro) -> bool {
    if mac
        .path
        .segments
        .last()
        .is_none_or(|part| part.ident != "format")
    {
        return false;
    }
    let mut tokens = mac.tokens.clone().into_iter();
    let Some(proc_macro2::TokenTree::Literal(literal)) = tokens.next() else {
        return true;
    };
    let Ok(text) = syn::parse_str::<syn::LitStr>(&literal.to_string()) else {
        return true;
    };
    let format = text.value().replace("{{", "");
    let args: proc_macro2::TokenStream = tokens.collect();
    ["error", "err", "e", "errno", "source", "cause"]
        .iter()
        .any(|name| {
            slots(&format).any(|(field, _)| field.trim_start_matches("r#") == *name)
                || references_field(args.clone(), name)
        })
}

impl BoundaryVisitor<'_> {
    fn alias(&mut self, item: &syn::ItemType) {
        if let Some(path) = nominal(&item.ty) {
            let target = self.custody.trait_path(&self.module, path);
            let name = member(&self.module, spelling(&item.ident));
            self.custody.aliases.entry(name).or_default().insert(target);
        }
        let mut types = FieldTypes::default();
        types.visit_type(&item.ty);
        self.record_fields(&item.ident, &item.generics, types);
    }

    // A serde `with` adapter owns both directions of that field. The field
    // still contributes to storage custody, including Debug and Clone checks.
    fn record_members<'a>(
        &mut self,
        name: &syn::Ident,
        generics: &syn::Generics,
        attrs: &[syn::Attribute],
        fields: impl Iterator<Item = &'a syn::Field>,
    ) {
        let mut all = FieldTypes::default();
        let mut represented = FieldTypes::default();
        for attr in attrs {
            if conversions(&attr.meta, &mut represented).is_err() {
                self.report(name.span(), "external-payload", "invalid conversion type");
            }
        }
        for field in fields {
            let mut types = FieldTypes::default();
            types.visit_type(&field.ty);
            let adapted = field.attrs.iter().any(|attr| {
                attr.path().is_ident("serde")
                    && attr
                        .parse_args_with(Attributes::parse_terminated)
                        .is_ok_and(|items| items.iter().any(|item| item.path().is_ident("with")))
            });
            if !adapted {
                represented.0.extend(types.0.iter().cloned());
            }
            all.0.extend(types.0);
        }
        let represented = self.custody.qualified(&self.module, represented);
        self.custody
            .represented
            .entry(member(&self.module, spelling(name)))
            .or_default()
            .0
            .extend(represented.0);
        self.record_fields(name, generics, all);
    }

    fn record_fields(&mut self, name: &syn::Ident, generics: &syn::Generics, types: FieldTypes) {
        for (index, parameter) in generics.type_params().enumerate() {
            if let Some((_, default)) = &parameter.default {
                let mut types = FieldTypes::default();
                types.visit_type(default);
                let types = self.custody.qualified(&self.module, types);
                self.custody
                    .defaults
                    .entry(member(&self.module, spelling(name)))
                    .or_default()
                    .entry(index)
                    .or_default()
                    .0
                    .extend(types.0);
            }
        }
        self.custody.fields(&self.module, name, types);
    }

    fn custody_derives(&mut self, name: &syn::Ident, attrs: &[syn::Attribute]) {
        if self.in_test || self.source.is_none() || test_only(attrs) {
            return;
        }
        let subject = self.custody.declare(&self.module, name);
        let mut traits = BTreeSet::new();
        for attr in attrs {
            if collect_derives(&attr.meta, &mut traits).is_err() {
                // A generated derive that cannot be resolved must fail closed.
                traits.insert(vec!["Debug".into()]);
            }
        }
        if traits.is_empty() {
            return;
        }
        self.custody.derives.push(Derivation {
            name: subject,
            traits: traits
                .iter()
                .map(|path| self.custody.qualify(&self.module, path))
                .collect(),
            diagnostic: Diagnostic::new(
                self.path,
                name.span().start().line,
                "secret-custody",
                "guarded payloads cannot derive Debug or Clone",
            ),
        });
    }

    fn error_display(&mut self, attrs: &[syn::Attribute], fields: &syn::Fields) {
        for attr in attrs.iter().filter(|attr| attr.path().is_ident("error")) {
            let syn::Meta::List(list) = &attr.meta else {
                continue;
            };
            let mut tokens = list.tokens.clone().into_iter();
            let Some(proc_macro2::TokenTree::Literal(literal)) = tokens.next() else {
                continue;
            };
            let Ok(text) = syn::parse_str::<syn::LitStr>(&literal.to_string()) else {
                continue;
            };
            let format = text.value().replace("{{", "");
            if slots(&format).any(|(_, spec)| spec.trim_end().ends_with('?')) {
                self.report(
                    literal.span(),
                    "error-source-display",
                    "use an explicit diagnostic label instead of Debug",
                );
                continue;
            }
            let arguments: proc_macro2::TokenStream = tokens.collect();
            for (index, field) in fields.iter().enumerate() {
                let name = field
                    .ident
                    .as_ref()
                    .map_or_else(|| index.to_string(), ToString::to_string);
                let name = name.trim_start_matches("r#");
                if !source_field(field) {
                    continue;
                }
                if slots(&format).any(|(field, _)| field.trim_start_matches("r#") == name)
                    || references_field(arguments.clone(), name)
                {
                    self.report(
                        literal.span(),
                        "error-source-display",
                        format!("cause {name} already travels through Error::source"),
                    );
                }
            }
        }
    }

    fn custody_method(&mut self, name: &syn::Ident) {
        if matches!(
            self.package,
            "sesame-auth" | "sesame-secrets" | "sesame-daemon-secrets"
        ) && matches!(
            name.to_string().trim_start_matches("r#"),
            "read_file" | "reconcile_file"
        ) {
            self.report(
                name.span(),
                "secret-custody",
                "use a verified reader with an explicitly selected bounded destination",
            );
        }
    }

    fn plain_marker(&mut self, path: &syn::Path, implementation: Option<&syn::ItemImpl>) {
        if self.in_test || self.source.is_none() {
            return;
        }
        let Some(segment) = path.segments.last() else {
            return;
        };
        // Only a single associated type can prove storage. Retain no method
        // bodies while waiting for imports from later files and packages.
        let implementation = implementation.filter(|item| {
            matches!(item.items.as_slice(), [syn::ImplItem::Type(storage)] if storage.ident == "Storage")
        });
        self.marker(
            self.custody.trait_path(&self.module, path),
            segment.ident.span(),
            implementation,
        );
    }

    fn marker(
        &mut self,
        contract: Name,
        span: proc_macro2::Span,
        implementation: Option<&syn::ItemImpl>,
    ) {
        self.custody.markers.push(Marker {
            contract,
            module: self.module.clone(),
            versioned: self.generation.is_some(),
            implementation: implementation.cloned(),
            diagnostic: Diagnostic::new(
                self.path,
                span.start().line,
                "plain-encoding-boundary",
                "declare storage directly on the local payload or inherit its classified body",
            ),
        });
    }

    fn generated_marker(
        &mut self,
        keyword: &syn::Ident,
        tokens: impl Iterator<Item = proc_macro2::TokenTree>,
    ) {
        use proc_macro2::{TokenStream, TokenTree};
        if self.in_test || self.source.is_none() {
            return;
        }
        if keyword == "use" {
            let tree = tokens
                .take_while(|token| !matches!(token, TokenTree::Punct(p) if p.as_char() == ';'))
                .collect();
            if let Ok(tree) = syn::parse2::<syn::UseTree>(tree) {
                for (path, alias) in imports(&tree) {
                    if alias.is_some() && alias.as_ref() != path.last() {
                        self.marker(
                            self.custody.qualify(&self.module, &path),
                            keyword.span(),
                            None,
                        );
                    }
                }
            }
            return;
        }
        // The subject and body can contain macro parameters. Only the trait
        // path preceding `for` is needed to reject generated storage authority.
        let mut path = TokenStream::new();
        for token in tokens {
            match &token {
                TokenTree::Ident(id) if id == "for" => {
                    if let Ok(contract) = syn::parse2::<syn::Path>(path) {
                        self.plain_marker(&contract, None);
                    }
                    break;
                }
                TokenTree::Group(body) if body.delimiter() == proc_macro2::Delimiter::Brace => {
                    break;
                }
                TokenTree::Punct(p) if p.as_char() == '>' => path = TokenStream::new(),
                _ => path.extend([token]),
            }
        }
    }
}

impl PayloadCustody {
    fn classify(&mut self, marker: Marker, diagnostics: &mut Vec<Diagnostic>) {
        let Marker {
            module,
            versioned,
            implementation,
            diagnostic,
            ..
        } = marker;
        let implementation = implementation.as_ref();
        if let Some(item) = implementation
            && let [syn::ImplItem::Type(storage)] = item.items.as_slice()
            && storage.ident == "Storage"
            && let Some(destination) = nominal(&storage.ty)
            && destination
                .segments
                .last()
                .is_some_and(|s| spelling(&s.ident) == "GuardedRecord")
            && let Some(path) = nominal(&item.self_ty)
        {
            let subject = self.trait_path(&module, path);
            // Unqualified storage could be shadowed; enforce its full path
            // independently of the redaction requirement.
            let verified = storage.attrs.is_empty()
                && (destination.leading_colon.is_some()
                    || destination.segments[0].ident == "crate")
                && self.trait_path(&module, destination) == ["sesame_types", "v1", "GuardedRecord"];
            self.guarded.insert(subject);
            if verified {
                let mut instance = FieldTypes::default();
                instance.visit_type(&item.self_ty);
                let instance = self.qualified(&module, instance);
                self.projections.0.extend(instance.0);
                return;
            }
        }
        if let Some(item) = implementation
            && versioned
            && let syn::Type::Path(subject) = item.self_ty.as_ref()
            && subject.qself.is_none()
            && subject.path.segments.len() == 1
            && let Some(segment) = subject.path.segments.last()
            && let [syn::ImplItem::Type(storage)] = item.items.as_slice()
            && storage.ident == "Storage"
            && storage.attrs.is_empty()
            && let Some(proof) = self.permits_storage(&module, item, segment, &storage.ty)
        {
            let subject = member(&module, spelling(&segment.ident));
            if proof == StorageProof::Inherited {
                // The same envelope can carry either storage class.
                self.inherited.insert(subject.clone());
            }
            let mut instance = FieldTypes::default();
            instance.visit_type(&item.self_ty);
            let instance = self.qualified(&module, instance);
            self.ordinary.push((subject, instance, diagnostic));
        } else {
            diagnostics.push(diagnostic);
        }
    }

    fn public_bound(&self, module: &[String], bound: &syn::TypeParamBound) -> Option<Name> {
        let syn::TypeParamBound::Trait(bound) = bound else {
            return None;
        };
        let classified: syn::AngleBracketedGenericArguments =
            syn::parse_quote!(<Storage = Vec<u8>>);
        matches!(&bound.path.segments.last()?.arguments,
            syn::PathArguments::AngleBracketed(args) if args == &classified)
        .then(|| self.trait_path(module, &bound.path))
    }

    fn proves_public(&self, module: &[String], bound: &syn::TypeParamBound) -> bool {
        if let Some(contract) = self.public_bound(module, bound) {
            return self.is_payload(&contract);
        }
        let syn::TypeParamBound::Trait(bound) = bound else {
            return false;
        };
        let name = self.trait_path(module, &bound.path);
        let owners = self.resolve_where(&name, |key| self.public_supertraits.contains_key(key));
        !owners.is_empty()
            && owners.iter().all(|key| {
                self.public_supertraits[key]
                    .iter()
                    .any(|contract| self.is_payload(contract))
            })
    }

    fn permits_storage(
        &self,
        module: &[String],
        item: &syn::ItemImpl,
        subject: &syn::PathSegment,
        storage: &syn::Type,
    ) -> Option<StorageProof> {
        // A bound on a domain trait alone says nothing about its storage.
        let public: syn::Type = syn::parse_quote!(Vec<u8>);
        let arguments = &subject.arguments;
        if item.generics.params.is_empty() {
            return (storage == &public && match arguments {
                syn::PathArguments::None => true,
                syn::PathArguments::AngleBracketed(args) => args.args.iter().all(|arg| {
                    matches!(arg, syn::GenericArgument::Lifetime(_))
                        || matches!(arg, syn::GenericArgument::Type(syn::Type::Tuple(unit)) if unit.elems.is_empty())
                }),
                syn::PathArguments::Parenthesized(_) => false,
            }).then_some(StorageProof::Public);
        }
        let parameters: Vec<_> = item.generics.type_params().collect();
        let syn::PathArguments::AngleBracketed(args) = arguments else {
            return None;
        };
        let mut types = args.args.iter().filter_map(|arg| match arg {
            syn::GenericArgument::Type(ty) => Some(ty),
            _ => None,
        });
        for parameter in &parameters {
            if !matches!(types.next(), Some(syn::Type::Path(ty)) if ty.qself.is_none() && ty.path.is_ident(&parameter.ident))
            {
                return None;
            }
        }
        if let [parameter] = parameters.as_slice() {
            let id = &parameter.ident;
            let inherited: syn::Type = syn::parse_quote!(#id::Storage);
            if storage == &inherited {
                return parameter.bounds.iter().any(|bound| matches!(bound,
                    syn::TypeParamBound::Trait(bound) if self.is_payload(&self.trait_path(module, &bound.path))
                )).then_some(StorageProof::Inherited);
            }
        }
        (storage == &public
            && !parameters.is_empty()
            && types.next().is_none()
            && parameters.iter().all(|parameter| {
                parameter
                    .bounds
                    .iter()
                    .any(|bound| self.proves_public(module, bound))
            }))
        .then_some(StorageProof::Public)
    }
}

impl BoundaryVisitor<'_> {
    fn unsafe_boundary(&self) -> Option<(&'static str, bool)> {
        let source = self.source.and_then(Path::to_str);
        match self.package {
            "sesame-cli" => Some((
                "cli-unsafe-boundary",
                matches!(source, Some("v1/child.rs" | "v1/mod.rs")),
            )),
            "sesame-platform-linux-bus" => Some(("linux-bus-unsafe-boundary", false)),
            "sesame-platform-unix" => Some((
                "unix-unsafe-boundary",
                matches!(
                    source,
                    Some("v1/account.rs" | "v1/hidden_entry.rs" | "v1/execution.rs")
                ),
            )),
            "sesame-platform-linux" => Some((
                "linux-unsafe-boundary",
                matches!(
                    source,
                    Some(
                        "v1/membership/handle.rs"
                            | "v1/peer/control.rs"
                            | "v1/peer/credentials.rs"
                            | "v1/peer/listener.rs"
                            | "v1/peer/record.rs"
                            | "v1/peer/sys.rs"
                            | "v1/polkit_agent.rs"
                            | "v1/process.rs"
                            | "v1/sandbox.rs"
                    )
                ),
            )),
            _ => None,
        }
    }

    fn report(&mut self, span: proc_macro2::Span, rule: &str, detail: impl Into<String>) {
        self.diagnostics
            .push(Diagnostic::new(self.path, span.start().line, rule, detail));
    }

    fn dependency_name(&self, first: &str) -> String {
        let alias = first.trim_start_matches("r#").to_owned();
        self.custody
            .dependencies
            .get(&(self.module[0].clone(), alias.clone()))
            .cloned()
            .unwrap_or(alias)
    }

    // A governor made anywhere else accounts to no binary and is held to no
    // contract. Its module is refused whole, since a glob or a module import
    // brings the governor with it.
    fn codec_authority(&mut self, path: &[String], span: proc_macro2::Span) {
        let Some(source) = self.source.filter(|_| !self.in_test) else {
            return;
        };
        if self.package == "sesame-types"
            && (source == Path::new("v1/exact.rs") || source.starts_with("v1/exact"))
        {
            return;
        }
        let Some((first, rest)) = path.split_first() else {
            return;
        };
        let module = self.dependency_name(first) == "dcbor"
            && matches!(rest, [bounded, governance]
                if bounded == "bounded" && governance == "governance");
        let governor = path
            .windows(2)
            .any(|pair| pair[0] == "governance" && pair[1] == "Governor");
        if module || governor {
            self.report(
                span,
                "codec-authority",
                "codec work is accounted by sesame_types::v1::exact::driver::Governance",
            );
        }
    }

    fn reference(&mut self, first: &str, span: proc_macro2::Span) {
        let package = self.dependency_name(first);
        let first = package.as_str();
        if roles::runtime_free(self.package)
            && roles::runtime_dependency(&first.trim_start_matches("r#").replace('_', "-"))
        {
            self.report(
                span,
                "runtime-path",
                "runtime and bus paths belong in the adapter or binary",
            );
        }
        if roles::other_binary_codec(first) {
            self.report(
                span,
                "binary-codec",
                "every internal record is encoded by sesame_types::v1::exact",
            );
        }
        if first.starts_with("sesame_")
            && roles::storage_consumer(self.package, &first.replace('_', "-"))
        {
            self.report(
                span,
                "storage-consumer",
                "generic storage references workspace-owned API",
            );
        }
        if let Some(references) = self.references.as_deref_mut() {
            references.insert(first.to_owned());
        }
    }
}

// The macro definition supplies the enum declarations, but its invocation
// supplies the actual field types. Parse each side as Rust, including paths
// and nested generic arguments; operation and capability names are not types.
#[derive(Default)]
struct CallFields {
    requests: FieldTypes,
    responses: FieldTypes,
}

fn variant(input: syn::parse::ParseStream<'_>, fields: &mut FieldTypes) -> syn::Result<()> {
    input.parse::<syn::Ident>()?;
    let body;
    syn::parenthesized!(body in input);
    fields.visit_type(&body.parse()?);
    Ok(())
}

impl syn::parse::Parse for CallFields {
    fn parse(input: syn::parse::ParseStream<'_>) -> syn::Result<Self> {
        let mut fields = Self::default();
        // The number of a refusal heads the table.
        let head = input.parse::<syn::Ident>()?;
        if head != "refusal" {
            return Err(syn::Error::new(head.span(), "expected `refusal <number>;`"));
        }
        input.parse::<syn::LitInt>()?;
        input.parse::<syn::Token![;]>()?;
        if input.is_empty() {
            return Err(input.error("empty helper call declaration"));
        }
        while !input.is_empty() {
            input.call(syn::Attribute::parse_outer)?;
            input.parse::<syn::LitInt>()?;
            input.parse::<syn::Token![:]>()?;
            variant(input, &mut fields.requests)?;
            let gate;
            syn::bracketed!(gate in input);
            gate.parse::<Option<syn::Ident>>()?;
            input.parse::<syn::Token![=>]>()?;
            variant(input, &mut fields.responses)?;
            input.parse::<syn::Token![,]>()?;
            input.parse::<syn::LitInt>()?;
            input.parse::<syn::Token![;]>()?;
        }
        Ok(fields)
    }
}

struct Families(FieldTypes);

impl syn::parse::Parse for Families {
    fn parse(input: syn::parse::ParseStream<'_>) -> syn::Result<Self> {
        input.call(syn::Attribute::parse_outer)?;
        let mut types = FieldTypes::default();
        loop {
            input.parse::<syn::Ident>()?;
            let family;
            syn::parenthesized!(family in input);
            types.visit_type(&family.parse()?);
            family.parse::<syn::Token![as]>()?;
            family.parse::<syn::Ident>()?;
            input.parse::<syn::Token![=]>()?;
            input.parse::<syn::LitInt>()?;
            input.parse::<syn::Token![=>]>()?;
            input.parse::<syn::Ident>()?;
            // A comma leads to another family, a semicolon ends them.
            if input.parse::<Option<syn::Token![,]>>()?.is_none() {
                break;
            }
        }
        input.parse::<syn::Token![;]>()?;
        // The request every daemon serves of itself follows the families. Its
        // fields are the macro's own, not the invocation's.
        let explicit = input.parse::<syn::Ident>()?;
        if explicit != "Daemon" {
            return Err(syn::Error::new(
                explicit.span(),
                "expected `Daemon = <number>;`",
            ));
        }
        input.parse::<syn::Token![=]>()?;
        input.parse::<syn::LitInt>()?;
        input.parse::<syn::Token![;]>()?;
        types.visit_type(&syn::parse_quote!(DaemonRequest));
        Ok(Self(types))
    }
}

// Keep fixed variants beside repeated ones (e.g. the error result). The
// invocation supplies the types for the repeated variants separately.
fn generated_record(
    keyword: &syn::Ident,
    tokens: impl Iterator<Item = proc_macro2::TokenTree>,
) -> syn::Result<syn::DeriveInput> {
    use proc_macro2::{Delimiter, Group, TokenStream, TokenTree};
    let mut record = TokenStream::from(TokenTree::Ident(keyword.clone()));
    for token in tokens {
        match token {
            TokenTree::Group(group) if group.delimiter() == Delimiter::Brace => {
                let mut body = TokenStream::new();
                let mut items = group.stream().into_iter().peekable();
                while let Some(item) = items.next() {
                    if matches!(&item, TokenTree::Punct(p) if p.as_char() == '$')
                        && matches!(items.peek(), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis)
                    {
                        items.next();
                        if matches!(items.peek(), Some(TokenTree::Punct(p)) if p.as_char() == ',') {
                            items.next();
                        }
                        if matches!(items.peek(), Some(TokenTree::Punct(p)) if matches!(p.as_char(), '*' | '+' | '?'))
                        {
                            items.next();
                        }
                    } else {
                        body.extend([item]);
                    }
                }
                record.extend([TokenTree::Group(Group::new(Delimiter::Brace, body))]);
                break;
            }
            TokenTree::Punct(ref p) if p.as_char() == ';' => {
                record.extend([token]);
                break;
            }
            other => record.extend([other]),
        }
    }
    syn::parse2(record)
}

impl<'ast> Visit<'ast> for BoundaryVisitor<'_> {
    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        self.custody_derives(&item.ident, &item.attrs);
        if self.source.is_some() && !self.in_test && !test_only(&item.attrs) {
            self.record_members(
                &item.ident,
                &item.generics,
                &item.attrs,
                item.variants
                    .iter()
                    .flat_map(|variant| variant.fields.iter()),
            );
        }
        visit::visit_item_enum(self, item);
    }

    fn visit_field(&mut self, field: &'ast syn::Field) {
        struct DynamicSource(Option<proc_macro2::Span>);
        impl Visit<'_> for DynamicSource {
            fn visit_type_trait_object(&mut self, ty: &syn::TypeTraitObject) {
                self.0 = ty.dyn_token.map(|token| token.span);
            }
        }
        if self.package == "sesame-types" && source_field(field) {
            let mut dynamic = DynamicSource(None);
            dynamic.visit_type(&field.ty);
            if let Some(span) = dynamic.0 {
                self.report(
                    span,
                    "private-source",
                    "retain dynamic causes behind PrivateCause",
                );
            }
        }
        visit::visit_field(self, field);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = call.func.as_ref()
            && path
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "Other")
            && path
                .path
                .segments
                .iter()
                .rev()
                .nth(1)
                .is_some_and(|s| s.ident == "Error" || s.ident == "Self")
            && let Some(syn::Expr::Macro(arg)) = call.args.first()
            && formats_cause(&arg.mac)
        {
            self.report(
                arg.mac.bang_token.span,
                "error-source-display",
                "retain the cause through Error::source",
            );
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_variant(&mut self, variant: &'ast syn::Variant) {
        self.error_display(&variant.attrs, &variant.fields);
        visit::visit_variant(self, variant);
    }

    fn visit_item_trait(&mut self, item: &'ast syn::ItemTrait) {
        if !self.in_test && self.source.is_some() && !test_only(&item.attrs) {
            let contracts: BTreeSet<_> = item
                .supertraits
                .iter()
                .filter_map(|bound| self.custody.public_bound(&self.module, bound))
                .collect();
            let name = member(&self.module, spelling(&item.ident));
            self.custody
                .public_supertraits
                .entry(name)
                .and_modify(|common| common.retain(|contract| contracts.contains(contract)))
                .or_insert(contracts);
        }
        visit::visit_item_trait(self, item);
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        self.custody_derives(&item.ident, &item.attrs);
        if self.source.is_some() && !self.in_test && !test_only(&item.attrs) {
            self.record_members(&item.ident, &item.generics, &item.attrs, item.fields.iter());
        }
        self.error_display(&item.attrs, &item.fields);
        visit::visit_item_struct(self, item);
    }

    fn visit_item(&mut self, item: &'ast syn::Item) {
        let attrs: &[_] = match item {
            syn::Item::Mod(item) => &item.attrs,
            syn::Item::Impl(item) => &item.attrs,
            syn::Item::Use(item) => &item.attrs,
            syn::Item::Fn(item) => &item.attrs,
            syn::Item::Macro(item) => &item.attrs,
            syn::Item::Const(item) => &item.attrs,
            syn::Item::Static(item) => &item.attrs,
            _ => &[],
        };
        let enclosing = self.in_test;
        self.in_test |= test_only(attrs);
        visit::visit_item(self, item);
        self.in_test = enclosing;
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        let mut table = NameTable::default();
        for member in &item.items {
            match member {
                syn::ImplItem::Const(value) => table.constant(&value.ident),
                syn::ImplItem::Fn(method) => table.method(&method.sig.ident),
                _ => {}
            }
        }
        let site = || NameTable::diagnostic(self.path, item.impl_token.span);
        if let Some((contract, _)) = &item.trait_ {
            let path = self.custody.trait_path(&self.module, contract);
            if table.complete() {
                self.diagnostics.push(site());
            } else if !table.forwards_condition(item) {
                self.custody.unforwarded_traits.push((path.clone(), site()));
            }
            self.plain_marker(contract, Some(item));
            if self.source.is_some()
                && !self.in_test
                && let Some(subject) = nominal(&item.self_ty)
            {
                let mut message = FieldTypes::default();
                message.visit_type(&item.self_ty);
                let message = self.custody.qualified(&self.module, message);
                self.custody.classified.push((path.clone(), message));
                self.custody.serializers.push((
                    self.custody.trait_path(&self.module, subject),
                    path,
                    Diagnostic::new(
                        self.path,
                        contract.segments[0].ident.span().start().line,
                        "external-payload",
                        "manual serialization of an internal payload",
                    ),
                ));
            }
        } else if (table.all || table.lookup)
            && let Some(subject) = nominal(&item.self_ty)
        {
            self.custody.name_tables.push((
                self.custody.trait_path(&self.module, subject),
                table,
                site(),
            ));
        }
        visit::visit_item_impl(self, item);
    }

    fn visit_item_type(&mut self, item: &'ast syn::ItemType) {
        if self.source.is_some() && !self.in_test && !test_only(&item.attrs) {
            self.alias(item);
        }
        visit::visit_item_type(self, item);
    }

    fn visit_item_extern_crate(&mut self, item: &'ast syn::ItemExternCrate) {
        if matches!(item.vis, syn::Visibility::Public(_))
            && roles::format_crate(&spelling(&item.ident))
        {
            self.report(
                item.ident.span(),
                "format-reexport",
                "format crates stay private",
            );
        }
        self.reference(&item.ident.to_string(), item.ident.span());
        visit::visit_item_extern_crate(self, item);
    }

    fn visit_token_stream(&mut self, tokens: &'ast proc_macro2::TokenStream) {
        // Macro arguments (including proptest bodies) have no syn::Path.
        fn inspect_tokens(
            visitor: &mut BoundaryVisitor<'_>,
            tokens: proc_macro2::TokenStream,
            in_use: bool,
        ) {
            use proc_macro2::TokenTree;
            let mut tokens = tokens.into_iter().peekable();
            let mut declaration = if in_use { Some("as") } else { None };
            let mut qualified = false;
            let mut attributes = Vec::new();
            while let Some(token) = tokens.next() {
                let separator =
                    matches!(&token, TokenTree::Punct(p) if matches!(p.as_char(), '.' | ':'));
                match token {
                    TokenTree::Group(group) => {
                        if group.delimiter() == proc_macro2::Delimiter::Bracket {
                            if let Ok(meta) = syn::parse2::<syn::Meta>(group.stream()) {
                                attributes.push(syn::parse_quote!(#[#meta]));
                            }
                        } else if group.delimiter() == proc_macro2::Delimiter::Brace {
                            attributes.clear();
                        }
                        inspect_tokens(visitor, group.stream(), declaration == Some("as"));
                        if group.delimiter() == proc_macro2::Delimiter::Brace {
                            declaration = None;
                        }
                    }
                    proc_macro2::TokenTree::Ident(name)
                        if roles::other_binary_codec(&spelling(&name))
                            || ((declaration == Some("as")
                                || matches!(tokens.peek(), Some(TokenTree::Punct(p)) if p.as_char() == ':'))
                                && {
                                    let root = visitor.dependency_name(&spelling(&name));
                                    roles::other_binary_codec(&root)
                                        || (roles::runtime_free(visitor.package)
                                            && roles::runtime_dependency(&root.replace('_', "-")))
                                }) =>
                    {
                        visitor.reference(&name.to_string(), name.span());
                    }
                    TokenTree::Ident(name) if name == "impl" || name == "use" => {
                        visitor.generated_marker(&name, tokens.clone());
                        declaration = (name == "use").then_some("as");
                    }
                    TokenTree::Ident(name)
                        if name == "type" && visitor.source.is_some() && !visitor.in_test =>
                    {
                        let mut alias = proc_macro2::TokenStream::from(TokenTree::Ident(name));
                        for token in tokens.clone() {
                            let end = matches!(&token, TokenTree::Punct(p) if p.as_char() == ';');
                            alias.extend([token]);
                            if end {
                                break;
                            }
                        }
                        if let Ok(item) = syn::parse2::<syn::ItemType>(alias) {
                            visitor.alias(&item);
                        }
                    }
                    TokenTree::Ident(name) => {
                        if (name == "struct" || name == "enum")
                            && let Some(TokenTree::Ident(ty)) = tokens.peek()
                        {
                            visitor.custody_derives(ty, &attributes);
                            if !visitor.in_test
                                && visitor.source.is_some()
                                && !test_only(&attributes)
                                && let Ok(item) = generated_record(&name, tokens.clone())
                            {
                                let mut types = FieldTypes::default();
                                types.visit_data(&item.data);
                                visitor.record_fields(&item.ident, &item.generics, types);
                            }
                            attributes.clear();
                        }
                        if qualified {
                            visitor.custody_method(&name);
                        }
                    }
                    TokenTree::Punct(p) if p.as_char() == ';' => {
                        attributes.clear();
                        declaration = None;
                    }
                    proc_macro2::TokenTree::Punct(_) | proc_macro2::TokenTree::Literal(_) => {}
                }
                qualified = separator;
            }
        }
        inspect_tokens(self, tokens.clone(), false);
    }

    fn visit_attribute(&mut self, attribute: &'ast syn::Attribute) {
        fn names_unsafe(tokens: proc_macro2::TokenStream) -> bool {
            tokens.into_iter().any(|token| match token {
                proc_macro2::TokenTree::Ident(name) => name == "unsafe_code",
                proc_macro2::TokenTree::Group(group) => names_unsafe(group.stream()),
                proc_macro2::TokenTree::Punct(_) | proc_macro2::TokenTree::Literal(_) => false,
            })
        }
        // rustc enforces the workspace denial, including expanded code.
        // Inspect exceptions even in test modules and conditional attributes.
        if let Some((rule, reviewed)) = self.unsafe_boundary()
            && let syn::Meta::List(list) = &attribute.meta
            && ["allow", "expect", "cfg_attr"]
                .iter()
                .any(|&name| list.path.is_ident(name))
            && names_unsafe(list.tokens.clone())
            && !(reviewed && list.path.is_ident("expect"))
        {
            self.report(
                list.path.segments[0].ident.span(),
                rule,
                "unsafe_code exceptions require a direct expect in a reviewed binding",
            );
        }
        visit::visit_attribute(self, attribute);
    }

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        for (path, binding) in imports(&item.tree) {
            if self.source.is_some() && !self.in_test {
                let target = self.custody.qualify(&self.module, &path);
                if let Some(name) = &binding {
                    self.custody
                        .imports
                        .entry(member(&self.module, name.clone()))
                        .or_default()
                        .insert(target);
                } else {
                    self.custody
                        .globs
                        .entry(self.module.clone())
                        .or_default()
                        .insert(target);
                }
            }
            if matches!(item.vis, syn::Visibility::Public(_))
                && path
                    .iter()
                    .find(|part| *part != "self")
                    .is_some_and(|root| roles::format_crate(root) || self.formats.contains(root))
            {
                self.report(
                    item.use_token.span,
                    "format-reexport",
                    "format crates stay private",
                );
            }
            if matches!(item.vis, syn::Visibility::Public(_))
                && path
                    .iter()
                    .chain(binding.iter())
                    .any(|name| !roles::permits_module(self.package, name))
            {
                self.report(
                    item.use_token.span,
                    "format-owner",
                    "only sesame-types can export a format module",
                );
            }
            if let Some(first) = path.first() {
                self.reference(first, item.use_token.span);
            }
            self.codec_authority(&path, item.use_token.span);
            if path.first().is_some_and(|s| s == "crate")
                && let (Some(current), Some(target)) = (self.generation, path.get(1))
                && generation::number(target).is_some()
                && target != current
            {
                self.report(
                    item.use_token.span,
                    "generation-isolation",
                    format!("{current} imports {target}"),
                );
            }
        }
        visit::visit_item_use(self, item);
    }

    fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
        if self.source.is_some() && !self.in_test && item.mac.path.is_ident("served_by") {
            match item.mac.parse_body::<Families>() {
                Ok(Families(fields)) => self.custody.fields(
                    &self.module,
                    &syn::Ident::new("Request", item.mac.bang_token.span),
                    fields,
                ),
                Err(error) => self.report(error.span(), "secret-custody", error.to_string()),
            }
        }
        if self.source.is_some() && !self.in_test && item.mac.path.is_ident("helper_calls") {
            match item.mac.parse_body::<CallFields>() {
                Ok(fields) => {
                    let span = item.mac.bang_token.span;
                    self.custody.fields(
                        &self.module,
                        &syn::Ident::new("HelperOperation", span),
                        fields.requests,
                    );
                    self.custody.fields(
                        &self.module,
                        &syn::Ident::new("HelperResult", span),
                        fields.responses,
                    );
                }
                Err(error) => self.report(error.span(), "secret-custody", error.to_string()),
            }
        }
        // Root exports must belong to the reviewed declaration in its generation.
        let definition = item.mac.path.is_ident("macro_rules");
        let shared = definition && self.package == "sesame-types";
        let declaration = item.ident.as_ref().map(spelling);
        let names = shared
            && self.source == Some(Path::new("v1/configuration_names.rs"))
            && declaration.as_deref() == Some("configuration_names");
        let uuid = shared
            && self.source == Some(Path::new("v1/ids.rs"))
            && declaration.as_deref() == Some("v1_uuid_identifier");
        if definition && !names && generated_names(item.mac.tokens.clone()).complete() {
            self.diagnostics
                .push(NameTable::diagnostic(self.path, item.mac.bang_token.span));
        }
        if !(uuid || names) && item.attrs.iter().any(|a| a.path().is_ident("macro_export")) {
            self.report(
                item.mac.path.segments[0].ident.span(),
                "unversioned-macro-export",
                "unreviewed crate-root macro export",
            );
        }
        visit::visit_item_macro(self, item);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.custody_method(&call.method);
        visit::visit_expr_method_call(self, call);
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        if path.segments.len() > 1
            && let Some(last) = path.segments.last()
        {
            self.custody_method(&last.ident);
        }
        let segments: Vec<_> = path.segments.iter().map(|s| s.ident.to_string()).collect();
        if let Some(first) = segments.first() {
            self.reference(first, path.segments[0].ident.span());
            self.codec_authority(&segments, path.segments[0].ident.span());
            if first == "crate"
                && segments
                    .get(1)
                    .is_some_and(|s| generation::number(s).is_some())
                && let Some(current) = self.generation
                && segments[1] != current
            {
                self.report(
                    path.segments[1].ident.span(),
                    "generation-isolation",
                    format!("{current} references {}", segments[1]),
                );
            }
        }
        visit::visit_path(self, path);
    }

    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        if !roles::permits_module(
            self.package,
            module.ident.to_string().trim_start_matches("r#"),
        ) {
            self.report(
                module.ident.span(),
                "format-owner",
                "only sesame-types can own a format module",
            );
        }
        if module.content.is_none() {
            let mut explicit = None;
            for attribute in &module.attrs {
                if attribute.path().is_ident("path") {
                    if let syn::Meta::NameValue(value) = &attribute.meta
                        && let syn::Expr::Lit(literal) = &value.value
                        && let syn::Lit::Str(path) = &literal.lit
                    {
                        explicit = Some(path.value());
                    }
                    if explicit.is_none() {
                        self.report(
                            module.ident.span(),
                            "module-path",
                            "unrecognized path attribute",
                        );
                    }
                }
                if attribute.path().is_ident("cfg_attr") {
                    self.report(
                        module.ident.span(),
                        "conditional-module-path",
                        "cfg_attr module wiring needs explicit inspection",
                    );
                }
            }
            if let Some(explicit) = explicit {
                let path = Path::new(&explicit);
                if (path.is_absolute()
                    || path
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir)))
                    && !ui_macro_source(self.path, path, self.inventory)
                {
                    self.report(
                        module.ident.span(),
                        "module-escape",
                        "path attribute escapes source ownership",
                    );
                }
            }
        }
        let generated = module
            .content
            .as_ref()
            .is_some_and(|(_, items)| !items.is_empty() && items.iter().all(is_include));
        let enclosing = std::mem::replace(&mut self.in_generated_module, generated);
        let outer = module
            .content
            .as_ref()
            .map(|(_, items)| std::mem::replace(&mut self.formats, format_bindings(items)));
        self.module.push(spelling(&module.ident));
        visit::visit_item_mod(self, module);
        self.module.pop();
        if let Some(outer) = outer {
            self.formats = outer;
        }
        self.in_generated_module = enclosing;
    }

    fn visit_macro(&mut self, item: &'ast syn::Macro) {
        if item.path.is_ident("include")
            && !(self.in_generated_module && self.generator && splices_build_output(&item.tokens))
        {
            self.report(
                item.path.segments[0].ident.span(),
                "source-inclusion",
                "include! splices only its package's build script output \
                 (`concat!(env!(\"OUT_DIR\"), \"/<file>.rs\")`), alone in its module",
            );
        }
        visit::visit_macro(self, item);
    }
}

// A UI case can exercise its package's private macro without exporting it.
// Require a direct path to an independently inventoried macro-only module.
fn ui_macro_source(file: &Path, relative: &Path, inventory: &[(PathBuf, syn::File)]) -> bool {
    let Some(ui) = file.parent().filter(|dir| dir.ends_with("tests/ui")) else {
        return false;
    };
    let Ok(source) = relative.strip_prefix("../../src") else {
        return false;
    };
    let Some(root) = ui.ancestors().nth(2) else {
        return false;
    };
    let target = root.join("src").join(source);
    inventory.iter().any(|(path, syntax)| {
        path == &target
            && !syntax.items.is_empty()
            && syntax.items.iter().all(
                |item| matches!(item, syn::Item::Macro(m) if m.mac.path.is_ident("macro_rules")),
            )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_cases_can_only_import_inventoried_macro_definitions_across_subtrees() {
        let files = [
            (
                PathBuf::from("pkg/src/v1/table.rs"),
                syn::parse_quote!(
                    macro_rules! table {
                        () => {};
                    }
                ),
            ),
            (
                PathBuf::from("pkg/src/v1/other.rs"),
                syn::parse_quote!(
                    fn other() {}
                ),
            ),
        ];
        let case = Path::new("pkg/tests/ui/check.rs");
        let table = Path::new("../../src/v1/table.rs");
        assert!(ui_macro_source(case, table, &files));
        assert!(!ui_macro_source(
            Path::new("pkg/src/v1/check.rs"),
            table,
            &files
        ));
        for path in [
            "../../src/v1/other.rs",
            "../../src/v1/absent.rs",
            "../../../pkg/src/v1/table.rs",
        ] {
            assert!(!ui_macro_source(case, Path::new(path), &files));
        }
    }

    #[test]
    fn module_resolution_is_reported_once_before_repository_deduplication() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src/v1");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("mod.rs"), "mod missing;").unwrap();
        for targets in [None, Some(&[][..])] {
            let mut custody = PayloadCustody::default();
            let report = collect(root.path(), "consumer", &mut custody, targets).unwrap();
            assert_eq!(report.diagnostics.len(), 1);
            assert_eq!(report.diagnostics[0].rule, "module-resolution");
        }
    }

    #[test]
    fn wrapper_reexports_resolve_before_projecting_the_receiver() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src/v1");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("mod.rs"),
            r"
            mod exports;
            use exports::{Shared, Outcome, Opaque};
            struct Writer;
            struct Other;
            impl Writer { fn send(&self) { archive::decode(bytes); } }
            impl Other { fn send(&self) { archive::decode(bytes); } }
            async fn task(ok: Outcome<Shared<Writer>>, unknown: Opaque<Other>) {
                ok.unwrap().as_ref().send();
                unknown.unwrap().send();
            }
            ",
        )
        .unwrap();
        std::fs::write(
            src.join("exports.rs"),
            r"
            pub use alloc::sync::Arc as Shared;
            pub use errors::Result as Outcome;
            pub use dependency::Result as Opaque;
            ",
        )
        .unwrap();
        let mut custody = PayloadCustody::default();
        for (alias, package) in [("errors", "anyhow"), ("dependency", "foreign")] {
            custody.dependency("consumer", alias, package);
            custody.calls.dependency("consumer", package, false);
        }
        let mut findings = collect(root.path(), "consumer", &mut custody, None)
            .unwrap()
            .diagnostics;
        custody.check(&mut findings);
        let mut sites: Vec<_> = findings.iter().map(|d| (d.line, d.rule.as_str())).collect();
        sites.sort_unstable();
        assert_eq!(
            sites,
            [(6, "async-codec"), (10, "unresolved-codec-dispatch")]
        );
    }

    #[test]
    fn governed_calls_follow_renamed_dependencies_methods_and_trait_bounds() {
        let root = tempfile::tempdir().unwrap();
        let owner = root.path().join("owner");
        let consumer = root.path().join("consumer");
        for path in [&owner, &consumer] {
            std::fs::create_dir_all(path.join("src/v1")).unwrap();
        }
        std::fs::write(
            owner.join("src/v1/mod.rs"),
            r"
            mod storage;
            pub use storage::{Packet, Writer, Local, SendRecord, publish};
        ",
        )
        .unwrap();
        std::fs::write(
            owner.join("src/v1/storage.rs"),
            r"
            pub struct Packet;
            impl sesame_types::v1::exact::Payload for Packet { type Storage = Vec<u8>; }
            pub struct Writer;
            pub struct Local;
            pub trait SendRecord { fn send(&self); }
            impl SendRecord for Writer { fn send(&self) { archive::decode(bytes); } }
            impl Writer { pub fn write(&self) { archive::decode(bytes); } }
            impl Local { pub fn write(&self) { archive::decode(bytes); } }
            pub fn publish() { archive::decode(bytes); }
        ",
        )
        .unwrap();
        std::fs::write(
            consumer.join("src/v1/mod.rs"),
            r"
            use records::v1::{Packet as Envelope, Writer, SendRecord, publish as relay};
            async fn task<T: SendRecord>(value: &Envelope, writer: &Writer, target: T) {
                relay();
                writer.write();
                target.send();
                value.encode();
                Envelope::decode(bytes);
            }
        ",
        )
        .unwrap();
        let mut custody = PayloadCustody::default();
        custody.dependency("consumer", "records", "owner");
        let mut findings = collect(&consumer, "consumer", &mut custody, None)
            .unwrap()
            .diagnostics;
        findings.extend(
            collect(&owner, "owner", &mut custody, None)
                .unwrap()
                .diagnostics,
        );
        custody.check(&mut findings);
        findings.sort();
        assert!(findings.iter().any(|d| d.detail.contains(
            "consumer::v1::task -> owner::v1::storage::SendRecord::send -> owner::v1::storage::Writer::send"
        )));
        let sites: Vec<_> = findings.iter().map(|d| (d.line, d.rule.as_str())).collect();
        assert_eq!(
            sites,
            [
                (7, "async-codec"),
                (7, "unscoped-record"),
                (8, "async-codec"),
                (8, "unscoped-record"),
                (7, "async-codec"),
                (8, "async-codec"),
                (10, "async-codec"),
            ]
        );
    }

    #[test]
    fn internal_callers_name_only_the_codec_capabilities() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src/v1");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("mod.rs"),
            r#"
use serde::{Serialize as Write, de::DeserializeOwned as Read};
fn direct<T: serde::Serialize>() {}
trait Operation: Write + Read {}
fn read<'de, T>() where T: serde::Deserialize<'de> {}
fn nested() { use serde::de::DeserializeOwned as Owned; fn load<T: Owned>() {} }
#[serde(bound(serialize = "T: serde::Serialize"))] struct Data<T>(T);
macro_rules! generated { () => { fn bad<T: serde::de::DeserializeOwned>() {} } }
fn encode<T: exact::Encode + exact::Decode>() {}
#[derive(serde::Serialize, serde::Deserialize)] struct Field;
"#,
        )
        .unwrap();
        for (package, count) in [
            ("sesame-storage-engine", 7),
            ("sesame-bus", 7),
            ("sesame-types", 0),
            ("sesame-config", 0),
            ("sesame-cli", 0),
        ] {
            let report = inspect(root.path(), package).unwrap();
            assert_eq!(
                report
                    .diagnostics
                    .iter()
                    .filter(|d| d.rule == "codec-bound")
                    .count(),
                count,
                "{package}: {:?}",
                report.diagnostics
            );
        }
    }

    #[test]
    fn receivers_borrow_requests_including_generated_acquisition() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src/v1");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("mod.rs"),
            r"
use sesame_types::v1::Request as Wire;
type Alias = Wire;
fn receive(a: &Alias, b: Carried<Wire>, c: &Served<R>, question: Asked<R>) {
    let first = a;
    first.clone();
    b.request.clone();
    Clone::clone(c);
    question.request().clone();
    match c { Served::Own(body) => body.clone(), _ => () }
    { let first = String::new(); first.clone(); }
    inspect(question.request());
}
macro_rules! copy { ($body:ident) => { Ok($body.clone()) } }
macro_rules! field { ($value:ident) => { Clone::clone($value) } }
",
        )
        .unwrap();
        let report = inspect(root.path(), "sesame-bus").unwrap();
        let lines: Vec<_> = report
            .diagnostics
            .iter()
            .filter(|d| d.rule == "receiver-clone")
            .map(|d| d.line)
            .collect();
        assert_eq!(lines, [6, 7, 8, 9, 10, 14, 15]);
    }

    #[test]
    fn only_the_resolved_payload_trait_can_establish_storage() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src/v1");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("mod.rs"),
            r"
mod schema;
use schema::Class as Kind;
#[derive(Debug)] struct Public;
impl other::Payload for Public { type Storage = ::sesame_types::v1::GuardedRecord; }
#[derive(Clone)] struct Secret;
impl Kind for Secret { type Storage = ::sesame_types::v1::GuardedRecord; }
struct Out<T>(T);
impl<T: other::Payload<Storage = Vec<u8>>> Kind for Out<T> { type Storage = Vec<u8>; }
struct Valid<T>(T);
impl<T: Kind<Storage = Vec<u8>>> Kind for Valid<T> { type Storage = Vec<u8>; }
struct Envelope<T>(T);
impl<T: other::Payload> Kind for Envelope<T> { type Storage = T::Storage; }
",
        )
        .unwrap();
        std::fs::write(
            src.join("schema.rs"),
            "pub use types::v1::exact::Payload as Class;",
        )
        .unwrap();
        let mut custody = PayloadCustody::default();
        custody.dependency("consumer", "types", "sesame-types");
        let mut findings = collect(root.path(), "consumer", &mut custody, None)
            .unwrap()
            .diagnostics;
        custody.check(&mut findings);
        findings.sort();
        assert_eq!(
            findings
                .iter()
                .map(|d| (d.line, d.rule.as_str()))
                .collect::<Vec<_>>(),
            [
                (6, "secret-custody"),
                (9, "plain-encoding-boundary"),
                (13, "plain-encoding-boundary"),
                (1, "format-owner"),
            ]
        );
    }

    #[test]
    fn custody_flows_from_carrier_to_owner_without_classifying_public_fields() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src/v1");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("mod.rs"),
            r"
use sesame_types::v1::exact::Payload; #[derive(Debug)] struct Generation(u64);
#[derive(Debug)] struct Reference(Generation);
struct Token;
impl Payload for Token { type Storage = ::sesame_types::v1::GuardedRecord; }
struct Envelope(Reference, Token);
impl Payload for Envelope { type Storage = ::sesame_types::v1::GuardedRecord; }
#[derive(Debug)] struct Leaking(Option<Box<Token>>, Reference);
#[derive(Debug)] struct Outer(Vec<Leaking>);
impl serde::Serialize for Leaking {}
",
        )
        .unwrap();
        let report = inspect(root.path(), "consumer").unwrap();
        let findings: Vec<_> = report
            .diagnostics
            .iter()
            .map(|d| (d.rule.as_str(), d.line))
            .collect();
        assert_eq!(
            findings,
            [
                ("external-payload", 10),
                ("secret-custody", 8),
                ("secret-custody", 9),
            ]
        );
    }

    #[test]
    fn guarded_roots_and_their_owners_refuse_derived_clone() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src/v1");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("mod.rs"),
            r"
use sesame_types::v1::exact::Payload; use std::clone::Clone as Duplicate;
#[derive(Clone)] struct Public(u64);
#[derive(Clone)] struct Credential(Public);
impl Payload for Credential { type Storage = ::sesame_types::v1::GuardedRecord; }
type Alias = Credential;
#[derive(Duplicate)] struct Inner(Option<Alias>);
#[cfg_attr(unix, derive(Clone))] enum Outer { Held(Box<Inner>) }
macro_rules! message { () => { #[derive(Clone)] struct Message(Outer); } }
impl<'de> serde::Deserialize<'de> for Inner {}
",
        )
        .unwrap();
        let report = inspect(root.path(), "consumer").unwrap();
        let findings: Vec<_> = report
            .diagnostics
            .iter()
            .map(|d| (d.rule.as_str(), d.line))
            .collect();
        assert_eq!(
            findings,
            [
                ("external-payload", 10),
                ("secret-custody", 4),
                ("secret-custody", 7),
                ("secret-custody", 8),
                ("secret-custody", 9),
            ]
        );
    }

    #[test]
    fn a_generic_record_is_public_only_where_its_parameter_is() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src/v1");
        std::fs::create_dir_all(&src).unwrap();
        for (parameter, accepted) in [
            ("M: exact::Payload<Storage = Vec<u8>>", true),
            ("M: exact::Payload", false),
            ("M: Clone", false),
            ("M", false),
        ] {
            std::fs::write(
                src.join("record.rs"),
                format!(
                    "use sesame_types::v1::exact; pub struct Record<M>(M);\n\
                 impl<{parameter}> exact::Payload for Record<M> {{ type Storage = Vec<u8>; }}"
                ),
            )
            .unwrap();
            let report = inspect(root.path(), "consumer").unwrap();
            assert_eq!(report.diagnostics.is_empty(), accepted, "{parameter}");
        }
    }

    #[test]
    fn a_generated_request_cannot_be_wrapped_for_plain_output() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src/v1");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("mod.rs"),
            r"
use sesame_types::v1::exact::Payload; struct Secret;
impl Payload for Secret { type Storage = ::sesame_types::v1::GuardedRecord; }
served_by! {
    /// A request asked of one daemon.
    Read(ReadRequest as ReadOperation) = 0 => Reader,
    Write(WriteRequest as WriteOperation) = 1 => Writer;
    Daemon = 2;
}
struct ReadRequest(u8);
struct WriteRequest(Secret);
struct Wrapped(Request);
impl Payload for Wrapped { type Storage = Vec<u8>; }
struct Other(ReadRequest);
impl Payload for Other { type Storage = Vec<u8>; }
",
        )
        .unwrap();
        let report = inspect(root.path(), "consumer").unwrap();
        let lines: Vec<_> = report
            .diagnostics
            .iter()
            .filter(|d| d.rule == "plain-encoding-boundary")
            .map(|d| d.line)
            .collect();
        assert_eq!(lines, [13]);
    }

    #[test]
    fn generated_fields_reach_nested_records_and_guarded_defaults() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src/v1");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("mod.rs"),
            r"
use sesame_types::v1::exact::Payload; struct Envelope<T = HelperOperation>(T, HelperResult);
impl Payload for Envelope { type Storage = ::sesame_types::v1::GuardedRecord; }
mod body { #[derive(Debug)] pub struct Entry; }
#[derive(Debug)] struct Answer(Extra);
#[derive(Debug)] struct Gate;
macro_rules! calls { () => { enum HelperOperation { A } } }
macro_rules! results { ($($name:ident),+) => { enum HelperResult { $($name,)+ Fixed(Extra) } impl HelperResult {} } }
#[derive(Debug)] struct Extra;
helper_calls! { refusal 1; 0: Read(Box<body::Entry>) [Gate] => Found(Option<Answer>), 0; }
helper_calls! { Unknown }
impl Payload for Extra { type Storage = ::sesame_types::v1::GuardedRecord; }
#[derive(Debug)] struct Owner(HelperResult);
",
        )
        .unwrap();
        let report = inspect(root.path(), "consumer").unwrap();
        let mut lines: Vec<_> = report
            .diagnostics
            .iter()
            .filter(|d| d.rule == "secret-custody")
            .map(|d| d.line)
            .collect();
        lines.sort_unstable();
        assert_eq!(lines, [5, 9, 11, 13]);
    }

    #[test]
    fn ordinary_storage_checks_the_actual_arguments_and_omitted_defaults() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src/v1");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("mod.rs"),
            r"
use sesame_types::v1::exact::{self, Payload}; struct Secret;
impl Payload for Secret { type Storage = ::sesame_types::v1::GuardedRecord; }
struct Packet<'a, B = Secret, C = ()>(&'a B, C);
impl Payload for Packet<'_> { type Storage = Vec<u8>; }
impl Payload for Packet<'_, ()> { type Storage = Vec<u8>; }
impl<T: exact::Payload> Payload for Packet<'_, T, Secret> { type Storage = T::Storage; }
type Rows<T = Secret> = Vec<T>;
struct Wrapped(Rows);
impl Payload for Wrapped { type Storage = Vec<u8>; }
struct Public(Rows<()>);
impl Payload for Public { type Storage = Vec<u8>; }
struct Fake<T>(T);
impl<T: NativeIntent> Payload for Fake<T> { type Storage = Vec<u8>; }
struct Pair<A,C>(A,C);
impl<A: exact::Payload<Storage = Vec<u8>>, C: exact::Payload<Storage = Vec<u8>>> Payload for Pair<A,C> { type Storage = Vec<u8>; }
impl<A: exact::Payload<Storage = Vec<u8>>, C: NativeIntent> Payload for Pair<A,C> { type Storage = Vec<u8>; }
struct PublicMessage<'a, T>(&'a T);
impl<T: Serialize> Payload for PublicMessage<'_, T> { type Storage = Vec<u8>; }
trait PublicField: exact::Payload<Storage = Vec<u8>> {}
trait Unclassified: exact::Payload {}
trait Wrong: unrelated::Payload<Storage = Vec<u8>> {}
impl<T: PublicField> Payload for Fake<T> { type Storage = Vec<u8>; }
impl<T: Unclassified> Payload for Fake<T> { type Storage = Vec<u8>; }
impl<T: Wrong> Payload for Fake<T> { type Storage = Vec<u8>; }
",
        )
        .unwrap();
        let report = inspect(root.path(), "consumer").unwrap();
        let mut lines: Vec<_> = report
            .diagnostics
            .iter()
            .filter(|d| d.rule == "plain-encoding-boundary")
            .map(|d| d.line)
            .collect();
        lines.sort_unstable();
        assert_eq!(lines, [5, 7, 10, 14, 17, 19, 24, 25]);
    }

    #[test]
    fn nested_types_follow_imports_and_aliases_across_package_boundaries() {
        let root = tempfile::tempdir().unwrap();
        let owner = root.path().join("owner");
        let consumer = root.path().join("consumer");
        for package in [&owner, &consumer] {
            std::fs::create_dir_all(package.join("src/v1")).unwrap();
        }
        std::fs::write(
            owner.join("src/v1/mod.rs"),
            r"
mod fields {
    #[derive(Debug)] pub struct PlainLooking(pub Vec<u8>, super::Credential);
    #[derive(Debug)] pub struct Generation(pub u64);
}
pub use fields::*;
pub type Rows = Vec<(u32, Option<Box<PlainLooking>>)>;
pub enum Node { Branch(Box<Node>), Leaf(Rows, Generation) }
pub struct Credential;
impl sesame_types::v1::exact::Payload for Credential { type Storage = ::sesame_types::v1::GuardedRecord; }
",
        )
        .unwrap();
        std::fs::write(
            consumer.join("src/v1/mod.rs"),
            r"
use sesame_types::v1::exact::Payload; use records::v1::{Node as Entry, Credential};
struct Envelope { body: &'static [Entry] }
impl Payload for Envelope { type Storage = ::sesame_types::v1::GuardedRecord; }
struct Wrapper(Option<Box<Credential>>);
impl Payload for Wrapper { type Storage = Vec<u8>; }
mod other { #[derive(Debug)] struct PlainLooking; struct Credential; }
impl Payload for Credential { type Storage = Vec<u8>; }
",
        )
        .unwrap();
        let mut custody = PayloadCustody::default();
        custody.dependency("consumer", "records", "owner");
        let mut diagnostics = collect(&consumer, "consumer", &mut custody, None)
            .unwrap()
            .diagnostics;
        diagnostics.extend(
            collect(&owner, "owner", &mut custody, None)
                .unwrap()
                .diagnostics,
        );
        custody.check(&mut diagnostics);
        diagnostics.sort();
        let actual: Vec<_> = diagnostics
            .iter()
            .map(|d| {
                (
                    d.path.strip_prefix(root.path()).unwrap().to_str().unwrap(),
                    d.line,
                    d.rule.as_str(),
                )
            })
            .collect();
        assert_eq!(
            actual,
            [
                ("consumer/src/v1/mod.rs", 6, "plain-encoding-boundary"),
                ("consumer/src/v1/mod.rs", 8, "plain-encoding-boundary"),
                ("owner/src/v1/mod.rs", 3, "secret-custody"),
            ]
        );
    }

    #[test]
    fn secret_payloads_refuse_derived_debug_including_generated_enums() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src/v1");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("mod.rs"),
            r#"
#[derive(Clone, std::fmt::Debug)] struct AttachToken([u8; 32]);
#[cfg_attr(feature = "trace", derive(r#Debug))] struct StageRequest(HelperOperation, HelperResult);
macro_rules! helper_calls { () => { #[derive(Debug)] pub enum HelperOperation { A(AttachToken) } } }
#[derive(Debug)] struct ServiceEnd;
#[derive(Clone)] struct HelperResponse;
#[derive(Debug)] enum HelperResult { Error(AttachToken) }
#[cfg(test)] mod tests { #[derive(Debug)] struct AttachToken; }
#[derive(Debug)] struct Unlisted<'a>(&'a str);
#[derive(Debug)] enum r#FutureCredential { Value }
#[derive(Debug)] struct Plain;
#[derive(Debug)] struct ShortPath;
use std::fmt::Debug as Trace;
#[cfg_attr(feature = "trace", derive(Trace))] enum NewPayload { Secret }
"#,
        )
        .unwrap();
        std::fs::write(
            src.join("record.rs"),
            r"
use sesame_types::v1::exact::{self, Payload}; impl Payload for super::AttachToken { type Storage = ::sesame_types::v1::GuardedRecord; }
impl Payload for StageRequest { type Storage = ::sesame_types::v1::GuardedRecord; }
impl exact::Payload for Unlisted<'_> { type Storage = ::sesame_types::v1::GuardedRecord; }
use super::FutureCredential as Credential;
type Alias = Credential;
impl exact::Payload for Alias { type Storage = ::sesame_types::v1::GuardedRecord; }
impl exact::Payload for ShortPath { type Storage = GuardedRecord; }
#[cfg(test)] impl Payload for Plain { type Storage = ::sesame_types::v1::GuardedRecord; }
impl exact::Payload for NewPayload { type Storage = ::sesame_types::v1::GuardedRecord; }
use super::*;
",
        )
        .unwrap();
        let report = inspect(root.path(), "sesame-storage-protocol").unwrap();
        let lines: Vec<_> = report
            .diagnostics
            .iter()
            .filter(|d| d.rule == "secret-custody")
            .map(|d| d.line)
            .collect();
        assert_eq!(lines, [2, 3, 4, 7, 9, 10, 12, 14]);
    }

    #[test]
    fn cause_fields_travel_only_through_the_error_chain() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src/v1");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("mod.rs"),
            r#"
            enum Failure {
                #[error("bad {0}")] Input(#[from] Input),
                #[error("{0}: {1:?}")] Context(String, #[source] Cause),
                #[error("{why}")] Reason { #[source] why: Cause },
                #[error("{path}: {source}")] Io { path: String, source: Cause },
                #[error("{{source}} {path}")] Safe { path: String, source: Cause },
                #[error("{0}")] Label(String, #[source] Cause),
                #[error(transparent)] Forward(#[from] Cause),
            }
            #[error("{0:?}")] struct Wrapper(#[source] Cause);
            #[error("{}", .0)] struct Positional(#[from] Cause);
            #[error("{reason}", reason = show(.source))] struct Named { source: Cause }
            #[error("{}", .1)] struct Other(#[source] Cause, String);
            #[error("{}", r#source)] struct Raw { r#source: Cause }
            #[error("authorization refusal: {refusal:?}")] struct Refused { refusal: Refusal }
            #[error("value {0:#?}")] struct Pretty(Value);
            #[error("{:x?}", .0)] struct Hex(Value);
            #[error("{{refusal:?}} {0:#010x}")] struct Escaped(u32);
            #[error("{{{0:?}}}")] struct Inside(Value);
            #[error("refused: {}", .refusal.class())] struct Classified { refusal: Refusal }
            #[error("{}", show(.0))] struct Called(#[from] Cause);
            #[error("{}", show(inner(.1)))] struct Nested(String, #[source] Cause);
            #[error("{}", show(.0))] struct Public(String, #[source] Cause);
        "#,
        )
        .unwrap();
        let report = inspect(root.path(), "sesame-types").unwrap();
        let lines: Vec<_> = report
            .diagnostics
            .iter()
            .filter(|d| d.rule == "error-source-display")
            .map(|d| d.line)
            .collect();
        assert_eq!(lines, [3, 4, 5, 6, 11, 12, 13, 15, 16, 17, 18, 20, 22, 23]);
    }

    #[test]
    fn formats_and_native_causes_stay_private() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src/v1");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("mod.rs"),
            r#"
            pub use serde_json::{Error, error::Category};
            pub use ::postcard::*;
            mod inner { use serde_json as j; pub use j::Value as V; }
            pub extern crate plist as p;
            pub use local::Error;
            struct Bad(#[source] std::boxed::Box<dyn std::error::Error + Send + Sync>);
            enum Worse { Failure { #[source] cause: Box<dyn Error> } }
            struct Good(#[source] PrivateCause);
            fn convert() {
                Error::Other(format!("failed: {error}"));
                crate::Error::Other(format!("failed: {:?}", source));
                Error::Other(format!("sequence {sequence}"));
            }
        "#,
        )
        .unwrap();
        let report = inspect(root.path(), "sesame-types").unwrap();
        let lines = |rule: &str| {
            report
                .diagnostics
                .iter()
                .filter(|d| d.rule == rule)
                .map(|d| d.line)
                .collect::<Vec<_>>()
        };
        assert_eq!(lines("format-reexport"), [2, 2, 3, 4, 5]);
        assert_eq!(lines("private-source"), [7, 8]);
        assert_eq!(lines("error-source-display"), [11, 12]);
    }

    #[test]
    fn only_shared_types_own_formats_and_secret_readers_select_storage() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src/v1");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("mod.rs"),
            r"
            pub mod archive {}
            mod codec {}
            mod r#json {}
            mod format {}
            pub use sesame_types::v1::{exact as renamed};
            use sesame_types::v1::archive as reader;
            fn read() {
                directory.read_file(name, size);
                TrustedDirectory::reconcile_file(&directory, name, size, decide);
                assert!(directory.r#read_file(name, size).is_ok());
                directory.open_reader(name, size);
                let read_file = true;
                assert!(read_file);
            }
        ",
        )
        .unwrap();
        for (package, formats, reads) in [
            ("sesame-auth", 5, 3),
            ("sesame-daemon-secrets", 5, 3),
            ("sesame-secrets", 5, 3),
            ("sesame-profile", 5, 0),
            ("sesame-workspace", 5, 0),
            ("sesame-types", 0, 0),
        ] {
            let report = inspect(root.path(), package).unwrap();
            let count = |rule: &str| report.diagnostics.iter().filter(|d| d.rule == rule).count();
            assert_eq!(count("format-owner"), formats, "{package}");
            assert_eq!(count("secret-custody"), reads, "{package}");
        }
    }

    #[test]
    fn only_shared_types_generate_configuration_name_tables() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src/v1");
        std::fs::create_dir_all(&src).unwrap();
        let path = src.join("configuration_names.rs");
        std::fs::write(
            &path,
            r#"macro_rules! configuration_names {
    ($ty:ident) => { impl $ty { pub const ALL: &[Self] = &[]; pub fn named() {} } };
}
macro_rules! renamed {
    ($($ty:ident),+) => { $(impl $ty { fn r#named() {} pub const r#ALL: () = (); })+ };
}
macro_rules! transports {
    () => { impl Transport { const ALL: () = (); pub const fn name() {} } };
}
macro_rules! members { () => { pub const ALL: () = (); } }
macro_rules! lookup { () => { fn named() {} } }
macro_rules! matcher { (pub const ALL fn named) => { "pub const ALL fn named" }; }
impl Kind {
    pub const ALL: [Self; 2] = [Self::A, Self::B];
    pub fn named(name: &str) -> Option<Self> { None }
}
impl Forward { pub const fn r#name(self) {} const r#ALL: () = (); }
impl Members { pub const ALL: [Self; 0] = []; }
impl Lookup { pub fn named() {} }
impl Condition for Local { const ALL: () = (); fn named() {} }
configuration_names!(Mode { Read => "read" });
struct Split;
impl Split { const ALL: () = (); }
use self::Split as Alias;
impl Alias { fn named() {} }
struct Other;
type Indirect = Other;
impl Indirect { fn name(self) {} }
impl Other { const ALL: () = (); }
impl Condition for Kind { configuration_names!(@condition Kind); fn provision(self) {} }
impl Condition for Wrong { configuration_names!(@condition Other); }
impl Condition for Mixed { configuration_names!(@condition Mixed); fn name(self) {} }
impl Condition for Twice { configuration_names!(@condition Twice); configuration_names!(@condition Twice); }
impl Condition for Hidden { local_names!(); }
impl OtherTrait for Custom { const ALL: () = (); fn name(self) {} }
impl OtherTrait for MembersOnly { const ALL: () = (); }
impl Condition for Qualified { sesame_types::v1::configuration_names!(@condition Qualified); }
use sesame_types::v1::Condition;
use sesame_types::v1::Condition as Renamed;
impl Renamed for Missing { fn provision(self) {} }
impl Renamed for Foreign { other::configuration_names!(@condition Foreign); }
impl unrelated::Condition for Independent { fn provision(self) {} }
"#,
        )
        .unwrap();
        for package in ["sesame-workspace-types", "sesame-types"] {
            let mut expected = vec![4, 7, 13, 17, 20, 25, 29, 31, 32, 33, 34, 35, 40, 41];
            if package == "sesame-workspace-types" {
                expected.insert(0, 1);
            }
            let report = inspect(root.path(), package).unwrap();
            let mut lines: Vec<_> = report
                .diagnostics
                .iter()
                .filter(|d| d.rule == "configuration-name-owner")
                .map(|d| d.line)
                .collect();
            lines.sort_unstable();
            assert_eq!(lines, expected, "{package}");
        }
    }

    #[test]
    fn shared_uuid_declaration_is_bound_to_its_generation_and_owner() {
        let root = tempfile::tempdir().unwrap();
        for (package, file, name, permitted) in [
            ("sesame-types", "v1/ids.rs", "v1_uuid_identifier", true),
            ("sesame-types", "v1/ids.rs", "uuid_identifier", false),
            ("sesame-types", "v1/ids.rs", "v1_other", false),
            ("sesame-types", "v2/ids.rs", "v1_uuid_identifier", false),
            ("sesame-bus", "v1/ids.rs", "v1_uuid_identifier", false),
            (
                "sesame-types",
                "v1/configuration_names.rs",
                "configuration_names",
                true,
            ),
            ("sesame-types", "v1/configuration_names.rs", "other", false),
            ("sesame-types", "v1/ids.rs", "configuration_names", false),
            (
                "sesame-workspace-types",
                "v1/configuration_names.rs",
                "configuration_names",
                false,
            ),
        ] {
            let path = root.path().join("src").join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, format!("#[macro_export] macro_rules! {name} {{}}")).unwrap();
            let report = inspect(root.path(), package).unwrap();
            assert_eq!(
                report
                    .diagnostics
                    .iter()
                    .any(|d| d.path == path && d.rule == "unversioned-macro-export"),
                !permitted,
                "{package} {file} {name}"
            );
        }
    }

    #[test]
    fn only_reviewed_declarations_can_use_plain_storage() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src/v1");
        std::fs::create_dir_all(&src).unwrap();
        for (file, source) in [
            (
                "wire.rs",
                "struct Local; impl exact::Payload for Local { type Storage = Vec<u8>; }\nimpl<T: Serialize> exact::Payload for Wrapper<T> { type Storage = Vec<u8>; }",
            ),
            (
                "hub.rs",
                "struct Carried<R>(R); impl exact::Payload for Carried<()> { type Storage = Vec<u8>; }\nimpl exact::Payload for Carried<Request> { type Storage = Vec<u8>; }",
            ),
            (
                "other.rs",
                "impl exact::Payload for Local { type Storage = Alias; }",
            ),
            (
                "guarded.rs",
                "impl exact::Payload for Local { type Storage = ::sesame_types::v1::GuardedRecord; }",
            ),
            (
                "shadow.rs",
                "type GuardedRecord = Vec<u8>; impl exact::Payload for Local { type Storage = GuardedRecord; }",
            ),
            (
                "review.rs",
                "fn reviewed() { syn::parse_quote!(impl exact::#name for Carried<()> {}); }",
            ),
            ("nested.rs", "fn nested() { impl Payload for Local {} }"),
            ("alias.rs", "use exact::Payload as P; impl P for Local {}"),
            (
                "mod.rs",
                "#[cfg(test)] mod tests { impl Payload for Test {} }\nimpl Payload for Production {}",
            ),
            (
                "pattern.rs",
                "fn check() { matches!(payload, wire::Payload::Plain(_)); }",
            ),
            (
                "test.rs",
                "#[cfg(test)] impl Payload for Test {} #[cfg(test)] use exact::Payload as P;",
            ),
            (
                "macro_alias.rs",
                "macro_rules! m { () => { use exact::{Payload as P}; } }",
            ),
            (
                "generated.rs",
                "macro_rules! m { () => { impl exact::Payload for Local {} } }",
            ),
            (
                "foreign.rs",
                "macro_rules! m { () => { impl other::Payload for Local {} use other::{Payload as P}; } }",
            ),
            (
                "qualified.rs",
                "macro_rules! m { () => { impl sesame_types::v1::exact::Payload for Local {} } }",
            ),
        ] {
            std::fs::write(
                src.join(file),
                format!("use sesame_types::v1::exact::{{self, Payload}}; {source}"),
            )
            .unwrap();
        }
        for package in ["sesame-bus", "sesame-types"] {
            let report = inspect(root.path(), package).unwrap();
            let mut actual: Vec<_> = report
                .diagnostics
                .iter()
                .filter(|d| d.rule == "plain-encoding-boundary")
                .map(|d| (d.path.file_name().unwrap().to_str().unwrap(), d.line))
                .collect();
            let mut expected = vec![
                ("alias.rs", 1),
                ("generated.rs", 1),
                ("hub.rs", 2),
                ("macro_alias.rs", 1),
                ("mod.rs", 2),
                ("nested.rs", 1),
                ("other.rs", 1),
                ("qualified.rs", 1),
                ("shadow.rs", 1),
                ("wire.rs", 2),
            ];
            actual.sort_unstable();
            expected.sort_unstable();
            assert_eq!(actual, expected, "{package}");
        }
    }

    #[test]
    fn no_source_names_a_second_binary_codec() {
        let root = tempfile::tempdir().unwrap();
        let cases = [
            ("benches/v1/run.rs", "use ::postcard::to_allocvec;", 1),
            ("build.rs", "fn main() { postcard::encode(); }", 1),
            (
                "examples/show/main.rs",
                "fn main() { r#postcard::encode(); }",
                1,
            ),
            ("src/v1/alias.rs", "extern crate bincode as p;", 1),
            ("src/v1/exact.rs", "use postcard::Error;", 1),
            (
                "src/v1/generated.rs",
                "macro_rules! read { ($b:expr) => {{\n postcard::from_bytes($b)\n}} }",
                2,
            ),
            ("src/v1/other.rs", "use rmp_serde as p;", 1),
            (
                "tests/v1/exact.rs",
                "fn test() { assert!(postcard::from_bytes(b\"\").is_err()); }",
                1,
            ),
        ];
        for (file, source, _) in cases {
            let path = root.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, source).unwrap();
        }
        for package in ["sesame-types", "sesame-bus"] {
            let report = inspect(root.path(), package).unwrap();
            let actual: Vec<_> = report
                .diagnostics
                .iter()
                .filter(|d| d.rule == "binary-codec")
                .map(|d| (d.path.strip_prefix(root.path()).unwrap(), d.line))
                .collect();
            // The shared codec's own module is no exception.
            let expected = cases.map(|(file, _, line)| (Path::new(file), line));
            assert_eq!(actual, expected, "{package}");
        }
    }

    #[test]
    fn only_the_shared_codec_makes_a_governor() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src/v1");
        std::fs::create_dir_all(src.join("exact")).unwrap();
        let source = r"use dcbor::bounded::governance::Governor as Owner;
use dcbor::bounded::governance::*;
use dcbor::bounded::governance as group;
use dcbor::bounded::{self, governance::Inspected};
fn make() { bounded::governance::Governor::new(limits); }
fn read(frame: &dcbor::bounded::governance::Inspected<'_, Request>) {}
#[cfg(test)] mod tests { use dcbor::bounded::governance::Governor; }
#[test] fn beside_the_type() { use dcbor::bounded::governance::Governor; }
#[tokio::test] async fn on_a_runtime() { use dcbor::bounded::governance::Governor; }
";
        for file in ["mod.rs", "exact.rs", "exact/driver.rs"] {
            std::fs::write(src.join(file), source).unwrap();
        }
        for package in ["sesame-types", "sesame-bus"] {
            let report = inspect(root.path(), package).unwrap();
            let lines = |file: &str| {
                report
                    .diagnostics
                    .iter()
                    .filter(|d| d.rule == "codec-authority" && d.path == src.join(file))
                    .map(|d| d.line)
                    .collect::<Vec<_>>()
            };
            assert_eq!(lines("mod.rs"), [1, 2, 3, 5], "{package}");
            let owned: &[usize] = if package == "sesame-types" {
                &[]
            } else {
                &[1, 2, 3, 5]
            };
            assert_eq!(lines("exact.rs"), owned, "{package}");
            assert_eq!(lines("exact/driver.rs"), owned, "{package}");
        }
    }

    #[test]
    fn runtime_paths_are_excluded_even_from_tests_and_generated_code() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src/v1");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("mod.rs"),
            r#"use ::tokio as rt;
extern crate zbus as bus;
#[tokio::test] async fn test() {}
macro_rules! f { () => {{ r#tokio::spawn(work()) }} }
fn native() { let tokio = "tokio::spawn"; }
"#,
        )
        .unwrap();
        for package in [
            "sesame-platform-unix",
            "sesame-platform-linux",
            "sesame-storage-session-enter",
            "sesame-platform-linux-bus",
        ] {
            let report = inspect(root.path(), package).unwrap();
            let lines: Vec<_> = report
                .diagnostics
                .iter()
                .filter(|d| d.rule == "runtime-path")
                .map(|d| d.line)
                .collect();
            if package == "sesame-platform-linux-bus" {
                assert_eq!(lines, [0_usize; 0]);
            } else {
                assert_eq!(lines, [1, 2, 3, 4], "{package}");
            }
        }
    }

    #[test]
    fn unsafe_exceptions_are_bound_to_the_reviewed_package_and_source() {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src/v1");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(src.join("nested/src/v1")).unwrap();
        for (file, attribute, reviewed) in [
            ("process.rs", "expect(unsafe_code)", Some("linux")),
            ("execution.rs", "expect(unsafe_code)", Some("unix")),
            ("child.rs", "expect(unsafe_code)", Some("cli")),
            ("mod.rs", "expect(unsafe_code)", Some("cli")),
            ("child.rs", "allow(unsafe_code)", None),
            ("mod.rs", "cfg_attr(test, expect(unsafe_code))", None),
            ("execution.rs", "allow(unsafe_code)", None),
            ("process.rs", "allow(unsafe_code)", None),
            ("other.rs", "expect(unsafe_code)", None),
            ("nested/src/v1/child.rs", "expect(unsafe_code)", None),
            ("nested/src/v1/process.rs", "expect(unsafe_code)", None),
            ("nested/src/v1/execution.rs", "expect(unsafe_code)", None),
            ("other.rs", "cfg_attr(test, allow(unsafe_code))", None),
        ] {
            let path = src.join(file);
            std::fs::write(&path, format!("#[{attribute}] fn binding() {{}}")).unwrap();
            for (package, platform) in [
                ("sesame-platform-linux", "linux"),
                ("sesame-platform-unix", "unix"),
                ("sesame-platform-linux-bus", "linux-bus"),
                ("sesame-cli", "cli"),
            ] {
                let report = inspect(root.path(), package).unwrap();
                let rule = format!("{platform}-unsafe-boundary");
                assert_eq!(
                    report
                        .diagnostics
                        .iter()
                        .any(|d| d.path == path && d.rule == rule),
                    reviewed != Some(platform),
                    "{platform} {file}: {attribute}"
                );
            }
        }
    }
}
