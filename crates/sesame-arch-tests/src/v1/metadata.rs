use std::collections::BTreeMap;
use std::path::Path;

use cargo_metadata::{CargoOpt, DependencyKind, Metadata, MetadataCommand};

use super::dependency_graph::{Graph, LINUX, Origin, inspect_dependency, inspect_paths};
use super::diagnostic::{Diagnostic, InspectionError};
use super::roles::{Role, classify, permits_edge, runtime_free};

/// Resolve the locked workspace with all features enabled.
/// # Errors
/// Returns Cargo invocation or metadata decoding failures.
pub fn load(root: &Path) -> Result<Metadata, InspectionError> {
    resolve(root, None)
}

fn resolve(root: &Path, target: Option<&str>) -> Result<Metadata, InspectionError> {
    let mut options = vec!["--locked".into()];
    if let Some(target) = target {
        options.extend(["--filter-platform".into(), target.into()]);
    }
    MetadataCommand::new()
        .manifest_path(root.join("Cargo.toml"))
        .features(CargoOpt::AllFeatures)
        .other_options(options)
        .exec()
        .map_err(|error| InspectionError::Metadata(error.to_string()))
}

/// Check that resolved metadata covers the inventoried workspace and its targets.
/// # Errors
/// Rejects member-count mismatch, absent resolve graphs/packages, or empty targets.
pub fn validate(metadata: &Metadata, expected: usize) -> Result<(), InspectionError> {
    if metadata.workspace_members.len() != expected {
        return Err(InspectionError::Coverage(format!(
            "Cargo reports {} members; inventory reports {expected}",
            metadata.workspace_members.len()
        )));
    }
    if metadata.resolve.is_none() {
        return Err(InspectionError::Coverage(
            "Cargo resolve graph absent".into(),
        ));
    }
    for id in &metadata.workspace_members {
        let package = metadata
            .packages
            .iter()
            .find(|p| &p.id == id)
            .ok_or_else(|| InspectionError::Coverage(format!("Cargo package absent: {id}")))?;
        if package.targets.is_empty() {
            return Err(InspectionError::Coverage(format!(
                "{} has no Cargo targets",
                package.name
            )));
        }
    }
    Ok(())
}

/// Inspect direct and transitive resolved dependency boundaries.
/// # Errors
/// Returns coverage errors for absent nodes/packages or unclassified members.
pub fn boundaries(metadata: &Metadata) -> Result<Vec<Diagnostic>, InspectionError> {
    inspect(metadata, None)
}

// All-target metadata includes third-party dependencies exclusive to other
// platforms (e.g. uuid → js-sys → futures-util). Check every workspace edge
// there, and traverse third-party edges on each actual Linux stage target.
pub(super) fn linux_runtime(root: &Path) -> Result<Vec<Diagnostic>, InspectionError> {
    for_linux_targets(root, |target| {
        let metadata = resolve(root, Some(target))?;
        inspect(&metadata, Some(target))
    })
}

fn linux_targets(
    entries: Option<&toml::Value>,
) -> Result<std::collections::BTreeSet<&str>, InspectionError> {
    let mut targets = std::collections::BTreeSet::new();
    for entry in entries
        .and_then(toml::Value::as_array)
        .ok_or_else(|| InspectionError::Coverage("missing target array".into()))?
    {
        let name = entry
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| InspectionError::Coverage(format!("invalid target: {entry}")))?;
        if name.split('-').any(|part| part == "linux") && !targets.insert(name) {
            return Err(InspectionError::Coverage(format!(
                "duplicate Linux target: {name}"
            )));
        }
    }
    if targets.is_empty() {
        return Err(InspectionError::Coverage("no Linux package targets".into()));
    }
    Ok(targets)
}

// Validate the complete matrix before starting any per-target resolution.
fn for_linux_targets(
    root: &Path,
    mut check: impl FnMut(&str) -> Result<Vec<Diagnostic>, InspectionError>,
) -> Result<Vec<Diagnostic>, InspectionError> {
    let spec = super::manifest::parse(&root.join("rust-toolchain.toml"))?;
    let matrix = super::manifest::parse(&root.join("nix/packages.toml"))?;
    let targets = linux_targets(matrix.get("targets"))?;
    let installed = linux_targets(spec.get("toolchain").and_then(|t| t.get("targets")))?;
    if targets != installed {
        return Err(InspectionError::Coverage(format!(
            "Linux target mismatch: nix/packages.toml {targets:?}, rust-toolchain.toml {installed:?}"
        )));
    }
    let mut findings = Vec::new();
    for target in targets {
        findings.extend(check(target)?);
    }
    Ok(findings)
}

fn role(name: &str) -> Result<Role, InspectionError> {
    classify(name).ok_or_else(|| InspectionError::Coverage(format!("unclassified package {name}")))
}

fn inspect(
    metadata: &Metadata,
    runtime_target: Option<&str>,
) -> Result<Vec<Diagnostic>, InspectionError> {
    let resolve = metadata
        .resolve
        .as_ref()
        .ok_or_else(|| InspectionError::Coverage("resolve graph absent".into()))?;
    let packages: BTreeMap<_, _> = metadata.packages.iter().map(|p| (&p.id, p)).collect();
    let nodes: BTreeMap<_, _> = resolve.nodes.iter().map(|n| (&n.id, n)).collect();
    let mut graph = Graph::new();
    let mut findings = Vec::new();
    for node in &resolve.nodes {
        let source = packages
            .get(&node.id)
            .ok_or_else(|| InspectionError::Coverage(format!("missing package {}", node.id)))?;
        let direct = runtime_target.is_none() && metadata.workspace_members.contains(&node.id);
        for edge in &node.deps {
            let target = packages.get(&edge.pkg).ok_or_else(|| {
                InspectionError::Coverage(format!("missing resolved package {}", edge.pkg))
            })?;
            if !nodes.contains_key(&edge.pkg) {
                return Err(InspectionError::Coverage(format!(
                    "missing resolve node {}",
                    edge.pkg
                )));
            }
            let mut report = |rule: &str| {
                if direct {
                    findings.push(Diagnostic::new(
                        source.manifest_path.as_std_path(),
                        0,
                        &format!("resolved-{rule}"),
                        format!(
                            "{} → {} via {} {:?}",
                            source.name, target.name, edge.name, edge.dep_kinds
                        ),
                    ));
                }
            };
            let from = source.name.as_str();
            let to = target.name.as_str();
            let kinds = edge.dep_kinds.iter().map(|info| {
                (
                    info.kind == DependencyKind::Development,
                    info.target.as_ref().is_some_and(|p| p.to_string() == LINUX),
                )
            });
            let scope = inspect_dependency(from, to, kinds, &mut report);
            if direct
                && metadata.workspace_members.contains(&target.id)
                && !permits_edge(from, role(from)?, to, role(to)?)
            {
                report("dependency-boundary");
            }
            graph
                .entry(&node.id)
                .or_default()
                .insert((&edge.pkg, target.name.as_str(), scope));
        }
    }
    let mut workspace_edges = graph.clone();
    workspace_edges.retain(|id, _| metadata.workspace_members.contains(id));
    for id in &metadata.workspace_members {
        let source = packages
            .get(id)
            .ok_or_else(|| InspectionError::Coverage(format!("missing package {id}")))?;
        let source_role = role(source.name.as_str())?;
        if !nodes.contains_key(id) {
            return Err(InspectionError::Coverage(format!(
                "missing resolve node {id}"
            )));
        }
        let restricted = runtime_free(source.name.as_str());
        if runtime_target.is_some() && !restricted {
            continue;
        }
        if source_role.unprivileged() || restricted {
            inspect_paths(
                if restricted && runtime_target.is_none() {
                    &workspace_edges
                } else {
                    &graph
                },
                id,
                source.name.as_str(),
                source_role,
                source.manifest_path.as_std_path(),
                Origin::Resolved(runtime_target),
                &mut findings,
            );
        }
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_linux_package_target_is_inspected() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("rust-toolchain.toml");
        std::fs::create_dir(root.path().join("nix")).unwrap();
        std::fs::write(
            root.path().join("nix/packages.toml"),
            "targets=['x86_64-unknown-linux-musl','riscv64gc-unknown-linux-gnu']",
        )
        .unwrap();
        std::fs::write(&path, "[toolchain]\ntargets=['x86_64-unknown-linux-musl']").unwrap();
        let error = for_linux_targets(root.path(), |_| panic!("incomplete matrix")).unwrap_err();
        assert!(error.to_string().contains("riscv64gc-unknown-linux-gnu"));
        std::fs::write(&path, "[toolchain]\ntargets=['aarch64-apple-darwin','riscv64gc-unknown-linux-gnu','x86_64-unknown-linux-musl']").unwrap();
        let mut visited = Vec::new();
        for_linux_targets(root.path(), |target| {
            visited.push(target.to_owned());
            Ok(Vec::new())
        })
        .unwrap();
        assert_eq!(
            visited,
            ["riscv64gc-unknown-linux-gnu", "x86_64-unknown-linux-musl"]
        );
        for invalid in [
            "",
            "[toolchain]\ntargets=[]",
            "[toolchain]\ntargets=[42]",
            "[toolchain]\ntargets=['x86_64-unknown-linux-musl','x86_64-unknown-linux-musl','riscv64gc-unknown-linux-gnu']",
        ] {
            std::fs::write(&path, invalid).unwrap();
            assert!(for_linux_targets(root.path(), |_| panic!("invalid target")).is_err());
        }
    }
}
