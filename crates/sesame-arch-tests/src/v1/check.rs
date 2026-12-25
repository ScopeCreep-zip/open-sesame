use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;

use super::diagnostic::{Diagnostic, InspectionError};
use super::{
    binary_composition, dependency_graph, executable_references, inventory, metadata, source_graph,
    targets,
};

#[derive(Debug, Serialize)]
pub struct CheckReport {
    pub crates: usize,
    pub sources: usize,
    pub generations: usize,
    pub declared_edges: usize,
    pub diagnostics: Vec<Diagnostic>,
}

impl CheckReport {
    #[must_use]
    pub fn passed(&self) -> bool {
        self.crates > 0 && self.sources > 0 && self.diagnostics.is_empty()
    }

    pub fn text(&self) -> String {
        self.diagnostics
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Inspect repository layout, resolved dependencies, targets, and source wiring.
/// # Errors
/// Returns inspection, Cargo metadata, or coverage failures that prevent a
/// complete architectural report.
pub fn check_repository(root: &Path) -> Result<CheckReport, InspectionError> {
    let inventory = inventory::load(root)?;
    let mut report = CheckReport {
        crates: inventory.crates.len(),
        sources: 0,
        generations: 0,
        declared_edges: inventory.crates.iter().map(|m| m.dependencies.len()).sum(),
        diagnostics: inventory.diagnostics,
    };
    report
        .diagnostics
        .extend(dependency_graph::check(&inventory.crates));
    report
        .diagnostics
        .extend(executable_references::check(&inventory.crates));
    let resolved = metadata::load(&inventory.root)?;
    metadata::validate(&resolved, report.crates)?;
    let mut references = BTreeMap::new();
    let mut custody = source_graph::PayloadCustody::default();
    let workspace: std::collections::BTreeSet<_> =
        inventory.crates.iter().map(|item| &item.name).collect();
    for manifest in &inventory.crates {
        let directory = manifest
            .path
            .parent()
            .ok_or_else(|| InspectionError::Coverage("manifest has no parent".into()))?;
        production_dependencies(&mut custody, manifest, &workspace);
        let package = resolved
            .packages
            .iter()
            .find(|package| package.manifest_path.as_std_path() == manifest.path)
            .ok_or_else(|| {
                InspectionError::Coverage(format!(
                    "Cargo target owner missing for {}",
                    manifest.name
                ))
            })?;
        let target_roots: Vec<_> = package
            .targets
            .iter()
            .map(|target| target.src_path.as_std_path().to_path_buf())
            .collect();
        let source =
            source_graph::collect(directory, &manifest.name, &mut custody, Some(&target_roots))?;
        report.sources += source.files;
        report.generations += source.generations;
        report.diagnostics.extend(source.diagnostics);
        references.insert(manifest.name.clone(), source.references);
    }
    custody.check(&mut report.diagnostics);
    report
        .diagnostics
        .extend(binary_composition::check(&inventory.crates, &references));
    report.diagnostics.extend(metadata::boundaries(&resolved)?);
    report
        .diagnostics
        .extend(metadata::linux_runtime(&inventory.root)?);
    report.diagnostics.extend(targets::check(&resolved)?);
    report
        .diagnostics
        .extend(executable_references::integration(&inventory.root)?);
    report.diagnostics.sort();
    report.diagnostics.dedup();
    for diagnostic in &mut report.diagnostics {
        if let Ok(relative) = diagnostic.path.strip_prefix(&inventory.root) {
            diagnostic.path = relative.to_path_buf();
        }
    }
    Ok(report)
}

fn production_dependencies(
    custody: &mut source_graph::PayloadCustody,
    manifest: &super::manifest::Manifest,
    workspace: &std::collections::BTreeSet<&String>,
) {
    for dependency in &manifest.dependencies {
        custody.dependency(&manifest.name, &dependency.alias, &dependency.package);
        if dependency.kind != "dependencies" {
            continue;
        }
        custody.calls.dependency(
            &manifest.name,
            &dependency.package,
            workspace.contains(&dependency.package),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renamed_development_crates_remain_visible_in_integration_tests() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("Cargo.toml");
        std::fs::write(
            &path,
            r#"
            [package]
            name = "sesame-platform-unix"
            [dev-dependencies]
            binary = { package = "postcard", version = "1" }
            executor = { package = "tokio", version = "1" }
        "#,
        )
        .unwrap();
        for (file, body) in [
            ("src/v1/mod.rs", ""),
            (
                "tests/v1/use.rs",
                "fn test() {\n binary::encode();\n show!(executor::spawn(task));\n}",
            ),
        ] {
            let file = root.path().join(file);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, body).unwrap();
        }
        let manifest =
            super::super::manifest::load(&path, &toml::Table::new(), root.path()).unwrap();
        let mut custody = source_graph::PayloadCustody::default();
        production_dependencies(&mut custody, &manifest, &std::collections::BTreeSet::new());
        let report =
            source_graph::collect(root.path(), &manifest.name, &mut custody, None).unwrap();
        assert_eq!(
            report
                .diagnostics
                .iter()
                .map(|d| (d.line, d.rule.as_str()))
                .collect::<Vec<_>>(),
            [(2, "postcard-boundary"), (3, "runtime-path")]
        );
    }

    #[test]
    fn production_dispatch_only_follows_normal_edges_but_source_aliases_cover_all_kinds() {
        for (kind, expected) in [
            ("dependencies", vec![3]),
            ("build-dependencies", vec![]),
            ("dev-dependencies", vec![]),
        ] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("Cargo.toml");
            std::fs::write(&path, format!(
                "[package]\nname='app'\n[dependencies.foo]\npackage='bar'\nversion='1'\n[{kind}.records]\npackage='local'\nversion='1'\n"
            )).unwrap();
            let manifest =
                super::super::manifest::load(&path, &toml::Table::new(), root.path()).unwrap();
            let mut custody = source_graph::PayloadCustody::default();
            let local = String::from("local");
            production_dependencies(&mut custody, &manifest, &[&local].into());
            assert_eq!(
                custody.qualify(&["app".into()], &["records".into(), "Store".into()]),
                ["local", "Store"]
            );
            let mut findings = Vec::new();
            for (package, source) in [
                (
                    "app",
                    "async fn task() {\nfoo::Type::open().commit();\nunknown().commit();\n}",
                ),
                (
                    "local",
                    "impl Store { fn commit(&self) { wire::reply(bytes); } }",
                ),
            ] {
                findings.extend(super::super::anti_seams::inspect(
                    Path::new("lib.rs"),
                    package,
                    None,
                    &syn::parse_file(source).unwrap(),
                    &mut custody,
                ));
            }
            custody.check(&mut findings);
            assert_eq!(
                findings.iter().map(|d| d.line).collect::<Vec<_>>(),
                expected,
                "{kind}"
            );
        }
    }
}
