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

/// The command line reaches the storage helper where its layout places it:
/// the helper's compiled socket path and install path are findings there,
/// imported or used, and the same names in the helper itself, which binds
/// and installs at them, are none.
#[test]
fn the_command_line_names_no_compiled_helper_location() {
    let client = "use sesame_types::v1::LINUX_HELPER_SOCKET_PATH; \
                  fn connector() -> PathBuf { PathBuf::from(LINUX_HELPER_SOCKET_PATH) }";
    let doctor = "fn installed() -> bool { \
                  Path::new(sesame_types::v1::LINUX_HELPER_INSTALL_PATH).exists() }";
    let placed = "fn connector(layout: &Layout) -> Option<PathBuf> { \
                  layout.storage_helper_socket().map(PathBuf::from) }";
    let located = |package: &str, source: &str| {
        anti_seams::inspect_source(Path::new("storage.rs"), package, source)
            .expect("parse")
            .iter()
            .filter(|d| d.rule == "helper-location")
            .count()
    };
    assert_eq!(located("sesame-cli", client), 2);
    assert_eq!(located("sesame-cli", doctor), 1);
    assert_eq!(located("sesame-cli", placed), 0);
    assert_eq!(located("sesame-storage-helper", client), 0);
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
