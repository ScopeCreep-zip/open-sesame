use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use syn::visit::{self, Visit};

use super::diagnostic::{Diagnostic, InspectionError, read};
use super::generation;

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
    let source_root = directory.join("src");
    let paths = files(&source_root)?;
    if paths.is_empty() {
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
    for path in &paths {
        let relative = path
            .strip_prefix(&source_root)
            .map_err(|e| InspectionError::Coverage(e.to_string()))?;
        let generation = generation::of_path(relative);
        if let Some(generation) = &generation {
            generations.insert(generation.clone());
        }
        let content = read(path)?;
        let syntax = syn::parse_file(&content).map_err(|e| InspectionError::Parse {
            path: path.clone(),
            detail: e.to_string(),
        })?;
        if generation.is_none() {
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
            generation: generation.as_deref(),
            package,
            generator,
            in_generated_module: false,
            diagnostics: &mut diagnostics,
            references: Some(&mut references),
        };
        visitor.visit_file(&syntax);
    }
    if generations.is_empty() {
        diagnostics.push(Diagnostic::new(
            &source_root,
            0,
            "generation-coverage",
            "no implementation generation discovered",
        ));
    }
    inspect_tests(directory, package, generator, &mut diagnostics)?;
    Ok(SourceInspection {
        files: paths.len(),
        generations: generations.len(),
        diagnostics,
        references,
    })
}

/// The package's `tests/`, held to the same boundaries as its sources; what
/// they reference is not the package's.
fn inspect_tests(
    directory: &Path,
    package: &str,
    generator: bool,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<(), InspectionError> {
    let tests = directory.join("tests");
    if !tests.is_dir() {
        return Ok(());
    }
    for path in files(&tests)? {
        let syntax = syn::parse_file(&read(&path)?).map_err(|e| InspectionError::Parse {
            path: path.clone(),
            detail: e.to_string(),
        })?;
        let test_generation = generation::of_path(path.strip_prefix(&tests).unwrap_or(&path));
        let mut visitor = BoundaryVisitor {
            path: &path,
            generation: test_generation.as_deref(),
            package,
            generator,
            in_generated_module: false,
            diagnostics,
            references: None,
        };
        visitor.visit_file(&syntax);
    }
    Ok(())
}

struct BoundaryVisitor<'a> {
    path: &'a Path,
    generation: Option<&'a str>,
    package: &'a str,
    /// Whether the package has a build script, the one producer of what a
    /// generated module splices.
    generator: bool,
    /// Whether the items visited are the body of a generated module: a
    /// module with a body made only of `include!` items.
    in_generated_module: bool,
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

impl BoundaryVisitor<'_> {
    fn report(&mut self, span: proc_macro2::Span, rule: &str, detail: impl Into<String>) {
        self.diagnostics
            .push(Diagnostic::new(self.path, span.start().line, rule, detail));
    }

    fn reference(&mut self, first: &str) {
        if let Some(references) = self.references.as_deref_mut() {
            references.insert(first.to_owned());
        }
    }
}

impl<'ast> Visit<'ast> for BoundaryVisitor<'_> {
    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        fn walk(tree: &syn::UseTree, prefix: &mut Vec<String>, output: &mut Vec<Vec<String>>) {
            match tree {
                syn::UseTree::Path(path) => {
                    prefix.push(path.ident.to_string());
                    walk(&path.tree, prefix, output);
                    prefix.pop();
                }
                syn::UseTree::Group(group) => {
                    for item in &group.items {
                        walk(item, prefix, output);
                    }
                }
                syn::UseTree::Name(name) => {
                    let mut path = prefix.clone();
                    path.push(name.ident.to_string());
                    output.push(path);
                }
                syn::UseTree::Rename(name) => {
                    let mut path = prefix.clone();
                    path.push(name.ident.to_string());
                    output.push(path);
                }
                syn::UseTree::Glob(_) => output.push(prefix.clone()),
            }
        }
        let mut paths = Vec::new();
        walk(&item.tree, &mut Vec::new(), &mut paths);
        for path in paths {
            if let Some(first) = path.first() {
                self.reference(first);
            }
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
            if self.package.starts_with("sesame-storage-")
                && path.first().is_some_and(|s| {
                    matches!(s.as_str(), "sesame_workspace" | "sesame_workspace_types")
                })
            {
                self.report(
                    item.use_token.span,
                    "storage-consumer",
                    "generic storage imports workspace-owned API",
                );
            }
        }
        visit::visit_item_use(self, item);
    }

    fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
        if item.attrs.iter().any(|a| a.path().is_ident("macro_export")) {
            self.report(
                item.mac.path.segments[0].ident.span(),
                "unversioned-macro-export",
                "macro_export creates a crate-root public surface",
            );
        }
        visit::visit_item_macro(self, item);
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        let segments: Vec<_> = path.segments.iter().map(|s| s.ident.to_string()).collect();
        if let Some(first) = segments.first() {
            self.reference(first);
            if self.package.starts_with("sesame-storage-")
                && matches!(
                    first.as_str(),
                    "sesame_workspace" | "sesame_workspace_types"
                )
            {
                self.report(
                    path.segments[0].ident.span(),
                    "storage-consumer",
                    "generic storage references workspace-owned API",
                );
            }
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
            let parent = self.path.parent().unwrap_or(Path::new("."));
            let module_parent = if self
                .path
                .file_stem()
                .is_some_and(|s| s == "mod" || s == "lib" || s == "main")
            {
                parent.to_path_buf()
            } else {
                parent.join(self.path.file_stem().unwrap_or_default())
            };
            let candidates = if let Some(explicit) = explicit {
                let path = Path::new(&explicit);
                if path.is_absolute()
                    || path
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir))
                {
                    self.report(
                        module.ident.span(),
                        "module-escape",
                        "path attribute escapes source ownership",
                    );
                }
                vec![parent.join(path)]
            } else {
                vec![
                    module_parent.join(format!("{}.rs", module.ident)),
                    module_parent.join(module.ident.to_string()).join("mod.rs"),
                ]
            };
            if candidates.iter().filter(|p| p.is_file()).count() != 1 {
                self.report(
                    module.ident.span(),
                    "module-resolution",
                    format!("module {} must resolve to exactly one source", module.ident),
                );
            }
        }
        let generated = module
            .content
            .as_ref()
            .is_some_and(|(_, items)| !items.is_empty() && items.iter().all(is_include));
        let enclosing = std::mem::replace(&mut self.in_generated_module, generated);
        visit::visit_item_mod(self, module);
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
