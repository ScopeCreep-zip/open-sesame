use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::diagnostic::Diagnostic;
use super::manifest::Manifest;
use super::roles::{self, Role};

#[must_use]
pub fn check(crates: &[Manifest]) -> Vec<Diagnostic> {
    let packages: BTreeMap<_, _> = crates.iter().map(|m| (m.name.as_str(), m)).collect();
    let mut graph: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut findings = Vec::new();
    for source in crates {
        let Some(source_role) = roles::classify(&source.name) else {
            continue;
        };
        for edge in &source.dependencies {
            let Some(target) = packages.get(edge.package.as_str()) else {
                if edge.path.is_some() || edge.package.starts_with("sesame-") {
                    findings.push(Diagnostic::new(
                        &source.path,
                        0,
                        "internal-dependency",
                        format!(
                            "unresolved internal dependency {} ({})",
                            edge.package, edge.kind
                        ),
                    ));
                }
                continue;
            };
            graph.entry(&source.name).or_default().insert(&target.name);
            let target_role = roles::classify(&target.name).unwrap_or(Role::Architecture);
            if !roles::permits(source_role, target_role, &target.name)
                || (source.name.starts_with("sesame-storage-")
                    && target.name.starts_with("sesame-workspace"))
            {
                findings.push(Diagnostic::new(
                    &source.path,
                    0,
                    "dependency-boundary",
                    format!(
                        "{} → {} [{}; {:?}]",
                        source.name, target.name, edge.kind, edge.target
                    ),
                ));
            }
            if edge.alias != edge.package {
                findings.push(Diagnostic::new(
                    &source.path,
                    0,
                    "internal-alias",
                    format!("{} aliases {}", edge.alias, edge.package),
                ));
            }
            if let Some(path) = &edge.path {
                match path.canonicalize() {
                    Ok(actual) if Some(actual.as_path()) == target.path.parent() => {}
                    _ => findings.push(Diagnostic::new(
                        &source.path,
                        0,
                        "dependency-path",
                        format!("{} does not resolve to {}", path.display(), target.name),
                    )),
                }
            }
        }
    }
    for source in crates {
        let mut queue = VecDeque::from([(source.name.as_str(), vec![source.name.as_str()])]);
        let mut visited = BTreeSet::new();
        while let Some((current, witness)) = queue.pop_front() {
            if !visited.insert(current) {
                continue;
            }
            for next in graph.get(current).into_iter().flatten() {
                let mut path = witness.clone();
                path.push(next);
                if *next == source.name {
                    findings.push(Diagnostic::new(
                        &source.path,
                        0,
                        "dependency-cycle",
                        path.join(" → "),
                    ));
                } else {
                    if source.name == "sesame-cli"
                        && matches!(
                            roles::classify(next),
                            Some(Role::Engine | Role::Adapter | Role::Binary | Role::Enrollment)
                        )
                    {
                        findings.push(Diagnostic::new(
                            &source.path,
                            0,
                            "cli-privileged-transitive",
                            path.join(" → "),
                        ));
                    }
                    queue.push_back((next, path));
                }
            }
        }
    }
    findings
}
