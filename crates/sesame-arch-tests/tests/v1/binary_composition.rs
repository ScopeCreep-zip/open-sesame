use std::collections::{BTreeMap, BTreeSet};

use sesame_arch_tests::v1::{binary_composition, manifest};

/// A fixture manifest named `name` with `body` after its package table.
fn fixture(name: &str, body: &str) -> (tempfile::TempDir, manifest::Manifest) {
    let directory = tempfile::tempdir().expect("fixture");
    let path = directory.path().join("Cargo.toml");
    std::fs::write(&path, format!("[package]\nname='{name}'\n{body}")).expect("manifest");
    let manifest =
        manifest::load(&path, &toml::Table::new(), directory.path()).expect("manifest parses");
    (directory, manifest)
}

/// What `package`'s sources reference: `crates`.
fn referencing(package: &str, crates: &[&str]) -> BTreeMap<String, BTreeSet<String>> {
    BTreeMap::from([(
        package.to_owned(),
        crates.iter().map(|c| (*c).to_owned()).collect(),
    )])
}

#[test]
fn a_dev_dependency_does_not_satisfy_production_composition() {
    let (_directory, manifest) = fixture(
        "sesame-storage-helper",
        "[dev-dependencies]\nsesame-storage-engine='1'\n",
    );
    assert!(
        binary_composition::check(&[manifest], &BTreeMap::new())
            .iter()
            .any(|d| d.rule == "composition-required" && d.detail.contains("sesame-storage-engine"))
    );
}

#[test]
fn attachment_stage_cannot_import_publication_store() {
    let (_directory, manifest) = fixture(
        "sesame-storage-session-enter",
        "[dependencies]\nsesame-storage-enrollment='1'\n",
    );
    assert!(
        binary_composition::check(&[manifest], &BTreeMap::new())
            .iter()
            .any(|d| d.rule == "attachment-stage-boundary")
    );
}

/// A requirement the binary's sources never reference is the rule's own
/// defect, reported where the rule is written.
#[test]
fn a_requirement_no_source_references_is_reported_at_the_rule() {
    let (_directory, manifest) = fixture(
        "sesame-storage-mounter",
        "[dependencies]\nsesame-storage-enrollment='1'\n",
    );
    let stale: Vec<_> = binary_composition::check(
        &[manifest],
        &referencing("sesame-storage-mounter", &["std"]),
    )
    .into_iter()
    .filter(|d| d.rule == "composition-stale" && d.detail.contains("sesame-storage-mounter"))
    .collect();
    assert_eq!(stale.len(), 1, "{stale:?}");
    assert!(
        stale[0].path.ends_with("src/v1/binary_composition.rs") && stale[0].line > 0,
        "{stale:?}"
    );
}

#[test]
fn a_requirement_its_sources_reference_is_met() {
    let (_directory, manifest) = fixture(
        "sesame-storage-mounter",
        "[target.'cfg(target_os = \"macos\")'.dependencies]\nsesame-storage-enrollment='1'\n",
    );
    let findings = binary_composition::check(
        &[manifest],
        &referencing("sesame-storage-mounter", &["sesame_storage_enrollment"]),
    );
    assert!(
        !findings
            .iter()
            .any(|d| d.detail.contains("sesame-storage-mounter")),
        "{findings:?}"
    );
}

/// A requirement for a binary the workspace does not have is stale.
#[test]
fn a_requirement_for_a_binary_the_workspace_lacks_is_reported_at_the_rule() {
    let findings = binary_composition::check(&[], &BTreeMap::new());
    assert!(
        findings
            .iter()
            .any(|d| d.rule == "composition-stale" && d.detail.contains("sesame-storage-helper")),
        "{findings:?}"
    );
}
