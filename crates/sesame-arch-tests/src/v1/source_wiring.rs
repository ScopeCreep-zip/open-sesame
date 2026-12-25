//! Module reachability, including disabled replacement generations and test suites.
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::diagnostic::{Diagnostic, InspectionError};
use super::{generation, source_graph};

fn module_edges(
    items: &[syn::Item],
    directory: &Path,
    file: &Path,
    edges: &mut Vec<(PathBuf, bool)>,
    in_test: bool,
    diagnostics: &mut Vec<Diagnostic>,
) {
    for item in items {
        let syn::Item::Mod(module) = item else {
            continue;
        };
        let name = module.ident.to_string();
        let testing = in_test || source_graph::test_only(&module.attrs);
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
            module_edges(
                children,
                &directory.join(&name),
                file,
                edges,
                testing,
                diagnostics,
            );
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
                edges.push((existing[0].clone(), testing));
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

fn edges_from(
    path: &Path,
    base: &Path,
    syntax: &syn::File,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<(PathBuf, bool)> {
    let mut edges = Vec::new();
    for item in &syntax.items {
        let explicit =
            matches!(item, syn::Item::Mod(m) if m.attrs.iter().any(|a| a.path().is_ident("path")));
        module_edges(
            std::slice::from_ref(item),
            if explicit {
                path.parent().unwrap_or(base)
            } else {
                base
            },
            path,
            &mut edges,
            source_graph::test_only(&syntax.attrs),
            diagnostics,
        );
    }
    edges
}

type Modules = BTreeMap<PathBuf, Vec<(PathBuf, bool)>>;

// Each UI program is a separate compilation root reached from its suite.
// One refusal per unconditional test: a preceding failed TestCases drop
// must never prevent another case from compiling or producing diagnostics.
fn ui_cases<'a>(
    syntax: &'a syn::File,
    directory: &'a Path,
) -> impl Iterator<Item = (PathBuf, bool)> + 'a {
    syntax.items.iter().filter_map(|item| {
        let syn::Item::Fn(test) = item else {
            return None;
        };
        let [attribute] = test.attrs.as_slice() else {
            return None;
        };
        let [syn::Stmt::Expr(syn::Expr::MethodCall(call), _)] = test.block.stmts.as_slice() else {
            return None;
        };
        let syn::Expr::Call(new) = call.receiver.as_ref() else {
            return None;
        };
        let syn::Expr::Path(path) = new.func.as_ref() else {
            return None;
        };
        if !attribute.path().is_ident("test")
            || !call.attrs.is_empty()
            || call.method != "compile_fail"
            || !path
                .path
                .segments
                .iter()
                .map(|part| part.ident.to_string())
                .eq(["trybuild", "TestCases", "new"])
            || !new.args.is_empty()
            || call.args.len() != 1
        {
            return None;
        }
        let syn::Expr::Lit(literal) = call.args.first()? else {
            return None;
        };
        let syn::Lit::Str(file) = &literal.lit else {
            return None;
        };
        let path = PathBuf::from(file.value());
        let name = path.strip_prefix("tests/ui").ok()?;
        (name.components().count() == 1 && name.extension().is_some_and(|ext| ext == "rs"))
            .then(|| (directory.join(path), true))
    })
}

fn reachable(graph: &Modules, mut pending: Vec<PathBuf>, include_tests: bool) -> BTreeSet<PathBuf> {
    let mut seen = BTreeSet::new();
    while let Some(path) = pending.pop() {
        if seen.insert(path.clone())
            && let Some(edges) = graph.get(&path)
        {
            pending.extend(
                edges
                    .iter()
                    .filter(|(_, test)| include_tests || !test)
                    .map(|(child, _)| child.clone()),
            );
        }
    }
    seen
}

/// # Errors
/// Returns filesystem, source parsing, or source coverage failures.
pub fn inspect(
    directory: &Path,
    target_roots: &[PathBuf],
) -> Result<Vec<Diagnostic>, InspectionError> {
    let mut diagnostics = Vec::new();
    let files = source_graph::parse(directory)?;
    analyze(directory, &files, Some(target_roots), &mut diagnostics);
    Ok(diagnostics)
}

// Resolve each module once. Coverage follows all edges; production follows
// only non-test edges, starting also at every disconnected source.
pub(super) fn analyze(
    directory: &Path,
    files: &[(PathBuf, syn::File)],
    targets: Option<&[PathBuf]>,
    diagnostics: &mut Vec<Diagnostic>,
) -> BTreeSet<PathBuf> {
    let mut fixtures = BTreeSet::new();
    for subtree in ["src", "tests", "benches", "examples"] {
        let root = directory.join(subtree);
        if targets.is_none() && subtree != "src" {
            continue;
        }
        let mut graph = Modules::new();
        let mut roots = Vec::new();
        for (path, syntax) in files.iter().filter(|(path, _)| path.starts_with(&root)) {
            let parent = path.parent().unwrap_or(&root);
            let cargo_root =
                targets.map_or_else(|| parent == root, |entries| entries.contains(path));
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
            let mut edges = edges_from(path, &base, syntax, diagnostics);
            if subtree == "tests" {
                edges.extend(ui_cases(syntax, directory));
            }
            graph.insert(path.clone(), edges);
            if cargo_root {
                roots.push(path.clone());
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
                roots.push(path.clone());
            }
        }
        let all = reachable(&graph, roots.clone(), true);
        for path in graph.keys().filter(|path| !all.contains(*path)) {
            roots.push(path.clone());
            if targets.is_some() {
                diagnostics.push(Diagnostic::new(
                    path,
                    0,
                    "unreachable-source",
                    format!("{subtree} source has no entry-point/module path"),
                ));
            }
        }
        if subtree == "src" {
            let production = reachable(&graph, roots, false);
            fixtures.extend(all.difference(&production).cloned());
        }
    }
    fixtures
}
