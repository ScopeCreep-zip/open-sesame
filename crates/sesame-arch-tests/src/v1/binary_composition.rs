//! Composition requirements, separate from permitted dependency directions.
//!
//! A requirement is held two ways: the binary declares the crate as a
//! production dependency, and the binary's own sources reference it. A
//! requirement its sources do not reference, or one for a binary the
//! workspace does not have, is the rule's own defect and is reported where
//! the rule is written.
use std::collections::{BTreeMap, BTreeSet};

use super::diagnostic::Diagnostic;
use super::manifest::Manifest;

/// The crates a binary is composed of.
struct Requirement {
    binary: &'static str,
    requires: &'static [&'static str],
    /// The line this requirement is written on.
    line: u32,
}

/// Each binary that composes others' parts, and the parts.
const REQUIREMENTS: &[Requirement] = &[
    Requirement {
        binary: "sesame-storage-helper",
        requires: &[
            "sesame-storage-backend",
            "sesame-storage-engine",
            "sesame-storage-enrollment",
            "sesame-storage-protocol",
            "sesame-storage-types",
        ],
        line: line!(),
    },
    // The enrollment is the mounter's one authority; the storage vocabulary
    // reaches it through the enrollment record.
    Requirement {
        binary: "sesame-storage-mounter",
        requires: &["sesame-storage-enrollment"],
        line: line!(),
    },
    Requirement {
        binary: "sesame-storage-session-enter",
        requires: &["sesame-storage-protocol", "sesame-storage-types"],
        line: line!(),
    },
];

/// The composition findings over `manifests`, the workspace's packages;
/// `references` holds, by package name, the crate names its library and
/// binary sources reference.
///
/// # Panics
///
/// Never on a target this workspace builds for: a requirement's line is a
/// `u32`, which every such target's `usize` holds.
#[must_use]
pub fn check(
    manifests: &[Manifest],
    references: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<Diagnostic> {
    let mut findings = requirements(manifests, references);
    findings.extend(boundaries(manifests));
    findings
}

/// Each requirement held to its binary's manifest and its sources.
fn requirements(
    manifests: &[Manifest],
    references: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    let stale = |line: u32, detail: String| {
        Diagnostic::new(
            file!(),
            usize::try_from(line).expect("a source line fits in usize"),
            "composition-stale",
            detail,
        )
    };
    for requirement in REQUIREMENTS {
        let Some(manifest) = manifests.iter().find(|m| m.name == requirement.binary) else {
            findings.push(stale(
                requirement.line,
                format!(
                    "{} is not a package of the workspace; remove its requirement",
                    requirement.binary
                ),
            ));
            continue;
        };
        let names = references.get(&manifest.name);
        for required in requirement.requires {
            let Some(dependency) = manifest
                .dependencies
                .iter()
                .find(|d| d.package == *required && d.kind == "dependencies")
            else {
                findings.push(Diagnostic::new(
                    &manifest.path,
                    0,
                    "composition-required",
                    format!(
                        "{} requires production dependency {required}",
                        manifest.name
                    ),
                ));
                continue;
            };
            let crate_name = dependency.alias.replace('-', "_");
            if !names.is_some_and(|names| names.contains(&crate_name)) {
                findings.push(stale(
                    requirement.line,
                    format!(
                        "{} requires {required}, which no source of {} references; \
                         remove the requirement and the dependency",
                        manifest.name, manifest.name
                    ),
                ));
            }
        }
    }
    findings
}

/// What a storage binary may not link, and the targets its adapters are
/// restricted to.
fn boundaries(manifests: &[Manifest]) -> Vec<Diagnostic> {
    let mut findings = Vec::new();
    for manifest in manifests {
        for dependency in &manifest.dependencies {
            if manifest.name == "sesame-storage-helper"
                && matches!(
                    dependency.package.as_str(),
                    "sesame-storage-linux" | "sesame-storage-macos"
                )
            {
                let target = if dependency.package == "sesame-storage-linux" {
                    "cfg(target_os = \"linux\")"
                } else {
                    "cfg(target_os = \"macos\")"
                };
                if dependency.target.as_deref() != Some(target) {
                    findings.push(Diagnostic::new(
                        &manifest.path,
                        0,
                        "adapter-target",
                        format!("{} must be restricted to {target}", dependency.package),
                    ));
                }
            }
            if manifest.name == "sesame-storage-mounter"
                && dependency.package == "sesame-storage-engine"
            {
                findings.push(Diagnostic::new(
                    &manifest.path,
                    0,
                    "journal-writer-boundary",
                    "mounter must not link the helper journal implementation",
                ));
            }
            if manifest.name == "sesame-storage-session-enter"
                && matches!(
                    dependency.package.as_str(),
                    "sesame-storage-engine"
                        | "sesame-storage-enrollment"
                        | "sesame-storage-linux"
                        | "sesame-storage-macos"
                )
            {
                findings.push(Diagnostic::new(&manifest.path, 0, "attachment-stage-boundary", "attachment stage must not link orchestration, publication stores, or native storage adapters"));
            }
            if dependency.package.starts_with("sesame-platform-")
                && dependency.features.iter().any(|f| f == "workspace-storage")
            {
                findings.push(Diagnostic::new(&manifest.path, 0, "obsolete-platform-storage-feature", "native storage orchestration belongs in storage adapters, not platform features"));
            }
        }
    }
    findings
}
