use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::diagnostic::Diagnostic;
use super::manifest::Manifest;
use super::roles::{self, Role};

/// Cargo package IDs distinguish different resolutions of the same name.
/// Names are policy inputs and witness labels, never resolved graph keys.
pub(super) type Graph<'a, K> = BTreeMap<K, BTreeSet<(K, &'a str, Scope)>>;

/// Development edges remain subject to privilege policy, but break build cycles.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Scope {
    Build,
    Development,
}

pub(super) const LINUX: &str = r#"cfg(target_os = "linux")"#;

/// A resolved alias may represent several declarations. Every declaration
/// must qualify for an exception; missing kind information grants none.
pub(super) fn inspect_dependency(
    source: &str,
    target: &str,
    kinds: impl IntoIterator<Item = (bool, bool)>,
    mut report: impl FnMut(&'static str),
) -> Scope {
    let mut development = false;
    let mut linux = true;
    for (dev, on_linux) in kinds {
        development = dev;
        if !dev {
            break;
        }
        linux &= on_linux;
    }
    if !roles::permits_bus_client(source, target, development && linux) {
        report("bus-client-dependency");
    }
    if !roles::permits_format(source, target, development) {
        report("format-dependency");
    }
    if development {
        Scope::Development
    } else {
        Scope::Build
    }
}

#[derive(Clone, Copy)]
pub(super) enum Origin<'a> {
    Declared,
    Resolved(Option<&'a str>),
}

enum Violation {
    Runtime,
    Cycle,
    Cli,
    Tool,
}

impl Violation {
    fn diagnostic(
        &self,
        manifest: &std::path::Path,
        origin: Origin<'_>,
        mut path: String,
    ) -> Diagnostic {
        let (declared, resolved) = match self {
            Self::Runtime => ("platform-runtime", "resolved-platform-runtime"),
            Self::Cycle => ("dependency-cycle", "resolved-dependency-cycle"),
            Self::Cli => ("cli-privileged-transitive", "resolved-cli-privileged"),
            Self::Tool => ("tool-privileged-transitive", "resolved-tool-privileged"),
        };
        let rule = match origin {
            Origin::Declared => declared,
            Origin::Resolved(target) => {
                if let Some(target) = target {
                    path = format!("{path} [{target}]");
                }
                resolved
            }
        };
        Diagnostic::new(manifest, 0, rule, path)
    }
}

pub(super) fn inspect_paths<K: Copy + Ord>(
    graph: &Graph<'_, K>,
    root: K,
    name: &str,
    role: Role,
    manifest: &std::path::Path,
    origin: Origin<'_>,
    findings: &mut Vec<Diagnostic>,
) {
    let mut report = |kind: Violation, path| {
        findings.push(kind.diagnostic(manifest, origin, path));
    };
    let mut queue = VecDeque::from([(root, vec![name], Scope::Build)]);
    let mut visited = BTreeSet::new();
    let mut reported = BTreeSet::new();
    while let Some((current, witness, scope)) = queue.pop_front() {
        // A shorter path through a test must not hide a production cycle.
        if !visited.insert((current, scope)) {
            continue;
        }
        for &(next, label, edge) in graph.get(&current).into_iter().flatten() {
            let scope = scope.max(edge);
            let mut path = witness.clone();
            path.push(label);
            if next == root {
                if scope == Scope::Build {
                    report(Violation::Cycle, path.join(" → "));
                }
                continue;
            }
            if roles::runtime_free(name)
                && roles::runtime_dependency(label)
                && reported.insert(next)
            {
                report(Violation::Runtime, path.join(" → "));
            }
            if role.unprivileged()
                && roles::classify(label).is_some_and(Role::privileged)
                && reported.insert(next)
            {
                report(
                    if role == Role::Cli {
                        Violation::Cli
                    } else {
                        Violation::Tool
                    },
                    path.join(" → "),
                );
            }
            queue.push_back((next, path, scope));
        }
    }
}

#[must_use]
pub fn check(crates: &[Manifest]) -> Vec<Diagnostic> {
    let packages: BTreeMap<_, _> = crates.iter().map(|m| (m.name.as_str(), m)).collect();
    let mut graph = Graph::new();
    let mut findings = Vec::new();
    for source in crates {
        let Some(source_role) = roles::classify(&source.name) else {
            continue;
        };
        for edge in &source.dependencies {
            let scope = inspect_dependency(
                &source.name,
                &edge.package,
                [(
                    edge.kind == "dev-dependencies",
                    edge.target.as_deref() == Some(LINUX),
                )],
                |rule| {
                    findings.push(Diagnostic::new(
                        &source.path,
                        0,
                        rule,
                        format!(
                            "{} → {} via {} [{}; {:?}]",
                            source.name, edge.package, edge.alias, edge.kind, edge.target
                        ),
                    ));
                },
            );
            graph.entry(source.name.as_str()).or_default().insert((
                edge.package.as_str(),
                edge.package.as_str(),
                scope,
            ));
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
            if !roles::classify(&target.name).is_some_and(|role| {
                roles::permits_edge(&source.name, source_role, &target.name, role)
            }) {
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
        let Some(source_role) = roles::classify(&source.name) else {
            continue;
        };
        inspect_paths(
            &graph,
            source.name.as_str(),
            &source.name,
            source_role,
            &source.path,
            Origin::Declared,
            &mut findings,
        );
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_specific_witness_keeps_the_resolved_rule_and_target() {
        let graph = Graph::from([(1, BTreeSet::from([(2, "tokio", Scope::Build)]))]);
        let mut findings = Vec::new();
        inspect_paths(
            &graph,
            1,
            "sesame-platform-unix",
            Role::Platform,
            std::path::Path::new("Cargo.toml"),
            Origin::Resolved(Some("aarch64-unknown-linux-gnu")),
            &mut findings,
        );
        assert_eq!(
            findings,
            [Diagnostic::new(
                "Cargo.toml",
                0,
                "resolved-platform-runtime",
                "sesame-platform-unix → tokio [aarch64-unknown-linux-gnu]",
            )]
        );
    }

    #[test]
    fn every_kind_must_qualify_for_the_linux_fixture_exception() {
        let linux = (true, true);
        for kinds in [
            vec![],
            vec![linux, (true, false)],
            vec![(true, false), linux],
            vec![linux, (false, true)],
            vec![(false, true), linux],
        ] {
            let mut rules = Vec::new();
            inspect_dependency("sesame-storage-helper", "zbus", kinds, |rule| {
                rules.push(rule);
            });
            assert_eq!(rules, ["bus-client-dependency"]);
        }
    }
}
