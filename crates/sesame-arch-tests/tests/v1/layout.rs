use sesame_arch_tests::v1::{generation, source_wiring, targets};

#[test]
fn an_entry_selects_a_generation_directly_or_through_its_own_library_and_holds_nothing_else() {
    let wiring = |source| targets::entry_is_wiring(source, "sesame_daemon").expect("Rust");
    assert!(wiring("mod v1; fn main() { v1::run() }"));
    assert!(wiring(
        "mod v1; #[tokio::main] async fn main() -> R { v1::run().await }"
    ));
    assert!(wiring(
        "fn main() -> ExitCode { sesame_daemon::v1::entry::run() }"
    ));
    // Another crate's generation is not this package's to enter.
    assert!(!wiring("fn main() { sesame_other::v1::run() }"));
    // Its own library entered outside any generation.
    assert!(!wiring("fn main() { sesame_daemon::run() }"));
    // Anything beside the selection is implementation.
    assert!(!wiring("mod v1; fn main() { setup(); v1::run() }"));
    assert!(!wiring("mod v1; fn helper() {} fn main() { v1::run() }"));
    assert!(!wiring("mod v1 { fn inline() {} } fn main() { v1::run() }"));
    assert!(!wiring("use sesame_daemon::v1; fn main() { v1::run() }"));
}

#[test]
fn generation_must_be_the_implementation_root() {
    assert_eq!(
        generation::of_path(std::path::Path::new("v2/engine.rs")).as_deref(),
        Some("v2")
    );
    assert!(generation::of_path(std::path::Path::new("unversioned/v2/engine.rs")).is_none());
}

#[test]
fn orphan_suites_fail_until_an_entry_point_reaches_them() {
    let directory = tempfile::tempdir().expect("fixture");
    let tests = directory.path().join("tests");
    std::fs::create_dir_all(tests.join("v1")).expect("suite tree");
    std::fs::write(tests.join("v1/suite.rs"), "#[test] fn assertion() {}").expect("suite");
    let findings = source_wiring::inspect(directory.path(), &[]).expect("inspection");
    assert!(findings.iter().any(|d| d.rule == "unreachable-source"));
    std::fs::write(
        tests.join("v1_suite.rs"),
        "#[path = \"v1/suite.rs\"] mod v1;",
    )
    .expect("entry");
    assert!(
        source_wiring::inspect(directory.path(), &[tests.join("v1_suite.rs")])
            .expect("inspection")
            .is_empty()
    );
}

#[test]
fn disabled_replacement_generation_is_inspected_without_root_export() {
    let directory = tempfile::tempdir().expect("fixture");
    let src = directory.path().join("src");
    std::fs::create_dir_all(src.join("v2")).expect("replacement");
    std::fs::write(src.join("v2/mod.rs"), "mod missing;").expect("replacement root");
    assert!(
        source_wiring::inspect(directory.path(), &[])
            .expect("inspection")
            .iter()
            .any(|d| d.rule == "module-resolution")
    );
}

#[test]
fn custom_nested_target_resolves_modules_from_its_directory() {
    let directory = tempfile::tempdir().expect("fixture");
    let src = directory.path().join("src/v1");
    std::fs::create_dir_all(&src).expect("source tree");
    let entry = src.join("runner.rs");
    std::fs::write(&entry, "mod worker; fn main() {}").expect("target");
    std::fs::write(src.join("worker.rs"), "fn work() {}").expect("module");
    assert!(
        source_wiring::inspect(directory.path(), &[entry])
            .expect("inspection")
            .is_empty()
    );
}

#[test]
fn conventional_entry_name_does_not_override_cargo_target_discovery() {
    let directory = tempfile::tempdir().expect("fixture");
    let src = directory.path().join("src");
    std::fs::create_dir_all(&src).expect("source tree");
    std::fs::write(src.join("main.rs"), "fn main() {}").expect("source");
    assert!(
        source_wiring::inspect(directory.path(), &[])
            .expect("inspection")
            .iter()
            .any(|finding| finding.rule == "unreachable-source")
    );
}
