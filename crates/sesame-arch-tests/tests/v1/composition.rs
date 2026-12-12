//! Admission/authority guards exercise Rust syntax rather than textual needles.
use sesame_arch_tests::v1::anti_seams;
use std::path::Path;

#[test]
fn comments_and_test_modules_do_not_hide_later_production_code() {
    let source = r#"
        // NSXPCConnection is intentionally prohibited.
        #[cfg(test)] mod tests { fn fixture() { let _ = "sudo"; } }
        fn production() { let _ = "pkexec"; }
    "#;
    let findings =
        anti_seams::inspect_source(Path::new("fixture.rs"), "sesame-storage-helper", source)
            .expect("parse");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule, "escalation-transport");
}

#[test]
fn serialized_or_publicly_constructible_principal_is_rejected() {
    let source = "#[derive(serde::Deserialize)] pub struct AuthenticatedClient { pub uid: u32 }";
    let findings =
        anti_seams::inspect_source(Path::new("context.rs"), "sesame-storage-helper", source)
            .expect("parse");
    assert_eq!(
        findings
            .iter()
            .filter(|d| d.rule == "authenticated-principal")
            .count(),
        2
    );
}

#[test]
fn constructor_visibility_is_checked_structurally() {
    let invalid = "impl AuthenticatedClient { pub fn from_linux_admission() {} }";
    let valid = "impl AuthenticatedClient { pub(crate) fn from_linux_admission() {} }";
    assert!(
        anti_seams::inspect_source(Path::new("context.rs"), "sesame-storage-helper", invalid)
            .expect("parse")
            .iter()
            .any(|d| d.rule == "admission-constructor")
    );
    assert!(
        anti_seams::inspect_source(Path::new("context.rs"), "sesame-storage-helper", valid)
            .expect("parse")
            .is_empty()
    );
}

#[test]
fn journal_interface_and_label_lookup_are_unavailable_to_mounter() {
    let source = "fn mount() { let _: JournalWriter; unique_volume_named(); }";
    let findings =
        anti_seams::inspect_source(Path::new("mount.rs"), "sesame-storage-mounter", source)
            .expect("parse");
    assert!(findings.iter().any(|d| d.rule == "journal-writer-boundary"));
    assert!(findings.iter().any(|d| d.rule == "mounter-identity"));
}

#[test]
fn runtime_product_identity_and_pathname_mutation_are_rejected() {
    let source =
        "fn run() { std::env::var_os(\"OPEN_SESAME_TEAM_ID\"); std::fs::write(path, bytes); }";
    let findings = anti_seams::inspect_source(Path::new("run.rs"), "sesame-storage-helper", source)
        .expect("parse");
    assert!(
        findings
            .iter()
            .any(|d| d.rule == "runtime-product-identity")
    );
    assert!(findings.iter().any(|d| d.rule == "pathname-mutation"));
}
