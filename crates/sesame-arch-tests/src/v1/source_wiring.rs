//! Module reachability, including disabled replacement generations and test suites.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use super::diagnostic::{Diagnostic, InspectionError, read};
use super::{generation, source_graph};

fn module_edges(
    items: &[syn::Item],
    directory: &Path,
    file: &Path,
    edges: &mut Vec<PathBuf>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    for item in items {
        let syn::Item::Mod(module) = item else {
            continue;
        };
        let name = module.ident.to_string();
        let explicit = module.attrs.iter().find_map(|attribute| {
            if !attribute.path().is_ident("path") {
                return None;
            }
            let syn::Meta::NameValue(value) = &attribute.meta else {
                return None;
            };
            let syn::Expr::Lit(literal) = &value.value else {
                return None;
            };
            let syn::Lit::Str(path) = &literal.lit else {
                return None;
            };
            Some(path.value())
        });
        if let Some((_, children)) = &module.content {
            module_edges(children, &directory.join(&name), file, edges, diagnostics);
        } else {
            let candidates = explicit.map_or_else(
                || {
                    vec![
                        directory.join(format!("{name}.rs")),
                        directory.join(&name).join("mod.rs"),
                    ]
                },
                |path| vec![directory.join(path)],
            );
            let existing: Vec<_> = candidates
                .into_iter()
                .filter(|path| path.is_file())
                .collect();
            if existing.len() == 1 {
                edges.push(existing[0].clone());
            } else {
                diagnostics.push(Diagnostic::new(
                    file,
                    module.ident.span().start().line,
                    "module-resolution",
                    format!("{name} resolves to {} files", existing.len()),
                ));
            }
        }
    }
}

/// # Errors
/// Returns filesystem, source parsing, or source coverage failures.
pub fn inspect(
    directory: &Path,
    target_roots: &[PathBuf],
) -> Result<Vec<Diagnostic>, InspectionError> {
    let mut diagnostics = Vec::new();
    for subtree in ["src", "tests", "benches", "examples"] {
        let root = directory.join(subtree);
        if !root.exists() {
            continue;
        }
        let paths = source_graph::files(&root)?;
        let mut graph = BTreeMap::new();
        let mut roots = BTreeSet::new();
        for path in &paths {
            let syntax = syn::parse_file(&read(path)?).map_err(|error| InspectionError::Parse {
                path: path.clone(),
                detail: error.to_string(),
            })?;
            let parent = path
                .parent()
                .ok_or_else(|| InspectionError::Coverage("source path lacks parent".into()))?;
            let cargo_root = target_roots.contains(path);
            let base = if cargo_root
                || path
                    .file_stem()
                    .is_some_and(|s| s == "mod" || s == "lib" || s == "main")
                || (parent == root && subtree != "src")
            {
                parent.to_path_buf()
            } else {
                parent.join(path.file_stem().unwrap_or_default())
            };
            let mut edges = Vec::new();
            // Explicit path attributes on a root module are relative to the source
            // file's directory. Conventional out-of-line modules use module base.
            for item in &syntax.items {
                let explicit = matches!(item, syn::Item::Mod(m) if m.attrs.iter().any(|a| a.path().is_ident("path")));
                module_edges(
                    std::slice::from_ref(item),
                    if explicit { parent } else { &base },
                    path,
                    &mut edges,
                    &mut diagnostics,
                );
            }
            graph.insert(path.clone(), edges);
            if cargo_root {
                roots.insert(path.clone());
            }
            if subtree == "src"
                && path.file_name().is_some_and(|s| s == "mod.rs")
                && parent.parent() == Some(root.as_path())
                && parent
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| generation::number(s).is_some())
            {
                // A replacement need not yet be compiled, but is fully inspected.
                roots.insert(path.clone());
            }
        }
        let mut reachable = BTreeSet::new();
        let mut queue: VecDeque<_> = roots.into_iter().collect();
        while let Some(path) = queue.pop_front() {
            if !reachable.insert(path.clone()) {
                continue;
            }
            if let Some(edges) = graph.get(&path) {
                queue.extend(edges.iter().cloned());
            }
        }
        for path in paths {
            if !reachable.contains(&path) {
                diagnostics.push(Diagnostic::new(
                    path,
                    0,
                    "unreachable-source",
                    format!("{subtree} source has no entry-point/module path"),
                ));
            }
        }
    }
    Ok(diagnostics)
}
