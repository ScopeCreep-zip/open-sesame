use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;

use super::diagnostic::{Diagnostic, InspectionError};
use super::{
    anti_seams, binary_composition, dependency_graph, executable_references, inventory, metadata,
    source_graph, source_wiring, targets,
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
    for manifest in &inventory.crates {
        let directory = manifest
            .path
            .parent()
            .ok_or_else(|| InspectionError::Coverage("manifest has no parent".into()))?;
        let source = source_graph::inspect(directory, &manifest.name)?;
        report.sources += source.files;
        report.generations += source.generations;
        report.diagnostics.extend(source.diagnostics);
        references.insert(manifest.name.clone(), source.references);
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
        report
            .diagnostics
            .extend(source_wiring::inspect(directory, &target_roots)?);
    }
    report
        .diagnostics
        .extend(binary_composition::check(&inventory.crates, &references));
    report.diagnostics.extend(metadata::boundaries(&resolved)?);
    report.diagnostics.extend(targets::check(&resolved)?);
    report
        .diagnostics
        .extend(anti_seams::inspect(&inventory.root)?);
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
