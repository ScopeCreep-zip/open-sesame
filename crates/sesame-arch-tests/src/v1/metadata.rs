use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

use cargo_metadata::{CargoOpt, Metadata, MetadataCommand};

use super::diagnostic::{Diagnostic, InspectionError};
use super::roles::{Role, classify, permits};

/// Resolve the locked workspace with all features enabled.
/// # Errors
/// Returns Cargo invocation or metadata decoding failures.
pub fn load(root: &Path) -> Result<Metadata, InspectionError> {
    MetadataCommand::new()
        .manifest_path(root.join("Cargo.toml"))
        .features(CargoOpt::AllFeatures)
        .other_options(vec!["--locked".into()])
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
    let resolve = metadata
        .resolve
        .as_ref()
        .ok_or_else(|| InspectionError::Coverage("resolve graph absent".into()))?;
    let packages: BTreeMap<_, _> = metadata.packages.iter().map(|p| (&p.id, p)).collect();
    let nodes: BTreeMap<_, _> = resolve.nodes.iter().map(|n| (&n.id, n)).collect();
    let mut findings = Vec::new();
    for id in &metadata.workspace_members {
        let source = packages
            .get(id)
            .ok_or_else(|| InspectionError::Coverage(format!("missing package {id}")))?;
        let source_role = classify(source.name.as_str()).ok_or_else(|| {
            InspectionError::Coverage(format!("unclassified package {}", source.name))
        })?;
        let node = nodes
            .get(id)
            .ok_or_else(|| InspectionError::Coverage(format!("missing resolve node {id}")))?;
        for edge in &node.deps {
            let target = packages.get(&edge.pkg).ok_or_else(|| {
                InspectionError::Coverage(format!("missing resolved package {}", edge.pkg))
            })?;
            if metadata.workspace_members.contains(&target.id) {
                let target_role = classify(target.name.as_str()).ok_or_else(|| {
                    InspectionError::Coverage(format!("unclassified package {}", target.name))
                })?;
                if !permits(source_role, target_role, target.name.as_str())
                    || (source.name.starts_with("sesame-storage-")
                        && target.name.starts_with("sesame-workspace"))
                {
                    findings.push(Diagnostic::new(
                        source.manifest_path.as_std_path(),
                        0,
                        "resolved-dependency-boundary",
                        format!(
                            "{} → {} via {} {:?}",
                            source.name, target.name, edge.name, edge.dep_kinds
                        ),
                    ));
                }
            }
        }
        if source_role == Role::Cli {
            let mut queue = VecDeque::from([(id, vec![source.name.to_string()])]);
            let mut seen = BTreeSet::new();
            while let Some((current, witness)) = queue.pop_front() {
                if !seen.insert(current) {
                    continue;
                }
                let node = nodes.get(current).ok_or_else(|| {
                    InspectionError::Coverage(format!("missing resolve node {current}"))
                })?;
                for edge in &node.deps {
                    let target = packages.get(&edge.pkg).ok_or_else(|| {
                        InspectionError::Coverage(format!("missing package {}", edge.pkg))
                    })?;
                    let mut witness = witness.clone();
                    witness.push(target.name.to_string());
                    if matches!(
                        classify(target.name.as_str()),
                        Some(Role::Engine | Role::Adapter | Role::Binary | Role::Enrollment)
                    ) {
                        findings.push(Diagnostic::new(
                            source.manifest_path.as_std_path(),
                            0,
                            "resolved-cli-privileged",
                            witness.join(" → "),
                        ));
                    }
                    queue.push_back((&edge.pkg, witness));
                }
            }
        }
    }
    Ok(findings)
}
