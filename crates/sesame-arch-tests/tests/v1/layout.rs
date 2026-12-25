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
    assert_eq!(
        source_wiring::inspect(directory.path(), &[tests.join("v1_suite.rs")]).expect("inspection"),
        []
    );
}

#[test]
fn only_registered_ui_cases_are_reachable_through_a_test_target() {
    let directory = tempfile::tempdir().expect("fixture");
    let tests = directory.path().join("tests");
    std::fs::create_dir_all(tests.join("ui")).expect("cases");
    let entry = tests.join("v1_ui.rs");
    for name in ["registered", "orphan"] {
        std::fs::write(tests.join(format!("ui/{name}.rs")), "fn main() {}").expect("case");
    }
    std::fs::write(
        &entry,
        r#"#[test] fn contracts() {
            trybuild::TestCases::new().compile_fail("tests/ui/registered.rs");
        }
        #[test] fn unrelated() {
            unrelated::TestCases::new().compile_fail("tests/ui/orphan.rs");
        }"#,
    )
    .expect("suite");
    let findings = source_wiring::inspect(directory.path(), &[entry]).expect("inspection");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule, "unreachable-source");
    assert_eq!(findings[0].path, tests.join("ui/orphan.rs"));
}

#[test]
fn a_refusal_requires_its_own_unconditional_executable_test() {
    let directory = tempfile::tempdir().unwrap();
    let tests = directory.path().join("tests");
    std::fs::create_dir_all(tests.join("ui")).unwrap();
    let entry = tests.join("v1_ui.rs");
    let case = tests.join("ui/refused.rs");
    std::fs::write(&case, "fn main() {}").unwrap();
    let call = r#"trybuild::TestCases::new().compile_fail("tests/ui/refused.rs");"#;
    for source in [
        format!("#[test] #[ignore] fn ignored() {{ {call} }}"),
        format!("#[cfg(any())] #[test] fn disabled() {{ {call} }}"),
        format!("#[test] #[should_panic] fn inverted() {{ {call} }}"),
        format!("#[test] fn skipped() {{ return; {call} }}"),
        format!("#[test] fn grouped() {{ {call} {call} }}"),
        format!(
            "#[test] fn accepted() {{ {} }}",
            call.replace("compile_fail", "pass")
        ),
        format!("#[test] fn conditional() {{ #[cfg(any())] {call} }}"),
    ] {
        std::fs::write(&entry, &source).unwrap();
        let findings =
            source_wiring::inspect(directory.path(), std::slice::from_ref(&entry)).unwrap();
        assert!(
            findings
                .iter()
                .any(|d| d.rule == "unreachable-source" && d.path == case),
            "{source}: {findings:?}"
        );
    }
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
    assert_eq!(
        source_wiring::inspect(directory.path(), &[entry]).expect("inspection"),
        []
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
