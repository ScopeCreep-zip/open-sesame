//! Validate Cargo's actual target roots, including custom manifest paths.
use std::path::Path;

use cargo_metadata::Metadata;

use super::diagnostic::{Diagnostic, InspectionError, read};
use super::generation;

/// Inspect resolved target roots and their generation-entry syntax.
///
/// # Errors
/// Returns missing-owner, escaped-target, source-read, or Rust parse failures.
pub fn check(metadata: &Metadata) -> Result<Vec<Diagnostic>, InspectionError> {
    let mut findings = Vec::new();
    for id in &metadata.workspace_members {
        let package = metadata
            .packages
            .iter()
            .find(|package| &package.id == id)
            .ok_or_else(|| InspectionError::Coverage(format!("target owner absent: {id}")))?;
        let directory = package
            .manifest_path
            .parent()
            .ok_or_else(|| InspectionError::Coverage("target owner has no directory".into()))?
            .as_std_path();
        for target in &package.targets {
            let path = target.src_path.as_std_path();
            let relative = path.strip_prefix(directory).map_err(|error| {
                InspectionError::Coverage(format!("target {} escapes owner: {error}", target.name))
            })?;
            let subtree = if target.is_test() {
                "tests"
            } else if target.is_bench() {
                "benches"
            } else if target.is_example() {
                "examples"
            } else {
                "src"
            };
            let build = target.is_custom_build();
            let allowed = if build {
                relative == Path::new("build.rs")
            } else {
                relative.starts_with(subtree)
            };
            if !allowed {
                findings.push(Diagnostic::new(
                    path,
                    0,
                    "cargo-target-root",
                    format!(
                        "{} must live under {subtree} (build entry: build.rs)",
                        target.name
                    ),
                ));
            }
            let syntax = syn::parse_file(&read(path)?).map_err(|error| InspectionError::Parse {
                path: path.into(),
                detail: error.to_string(),
            })?;
            let within_generation = relative
                .strip_prefix(subtree)
                .ok()
                .and_then(generation::of_path)
                .is_some();
            if !within_generation {
                let own_library = package.name.to_string().replace('-', "_");
                for item in &syntax.items {
                    if !is_wiring(item, &own_library) {
                        findings.push(Diagnostic::new(
                            path,
                            0,
                            "target-entry-implementation",
                            format!(
                                "{} entry contains implementation instead of generation wiring",
                                target.name
                            ),
                        ));
                    }
                }
            }
        }
    }
    Ok(findings)
}

/// Whether every item of the target entry `source` is generation wiring,
/// for a package whose library is named `own_library`.
///
/// # Errors
/// A source that is not Rust.
pub fn entry_is_wiring(source: &str, own_library: &str) -> Result<bool, syn::Error> {
    Ok(syn::parse_file(source)?
        .items
        .iter()
        .all(|item| is_wiring(item, own_library)))
}

/// Whether `item` of a target entry only selects a generation: a
/// generation module declared without a body, or a `main` whose one
/// statement calls into a generation. The generation is named first
/// (`v1::run()`), or, in a binary beside its package's own library, after
/// that library (`own_library::v1::run()`): a binary has no other way to
/// enter a generation its library holds.
fn is_wiring(item: &syn::Item, own_library: &str) -> bool {
    match item {
        syn::Item::Mod(module) => {
            generation::number(&module.ident.to_string()).is_some() && module.content.is_none()
        }
        syn::Item::Fn(function) if function.sig.ident == "main" => {
            let [syn::Stmt::Expr(expression, _)] = function.block.stmts.as_slice() else {
                return false;
            };
            let expression = if let syn::Expr::Await(expression) = expression {
                &*expression.base
            } else {
                expression
            };
            let syn::Expr::Call(call) = expression else {
                return false;
            };
            let syn::Expr::Path(path) = &*call.func else {
                return false;
            };
            let mut segments = path
                .path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string());
            let first = segments.next();
            let entered = if first.as_deref() == Some(own_library) {
                segments.next()
            } else {
                first
            };
            entered.is_some_and(|name| generation::number(&name).is_some())
        }
        _ => false,
    }
}
