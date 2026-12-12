use sesame_arch_tests::v1::{generation, manifest, source_graph};

#[test]
fn generations_are_not_release_versions() {
    assert_eq!(generation::number("v1"), Some(1));
    assert_eq!(generation::number("v6"), Some(6));
    for invalid in ["v0", "v01", "v1.18.0", "v", "versions"] {
        assert_eq!(generation::number(invalid), None);
    }
}

#[test]
fn source_inspection_rejects_cross_generation_and_root_exports() {
    let directory = tempfile::tempdir().expect("fixture directory");
    let src = directory.path().join("src");
    std::fs::create_dir_all(src.join("v1")).expect("fixture tree");
    std::fs::create_dir_all(src.join("v2")).expect("fixture tree");
    std::fs::write(src.join("lib.rs"), "pub mod v1; pub mod v2; pub use v1::*;")
        .expect("fixture root");
    std::fs::write(src.join("v1/mod.rs"), "pub struct Value;").expect("active generation");
    std::fs::write(src.join("v2/mod.rs"), "use crate::v1::Value;").expect("replacement generation");
    let report = source_graph::inspect(directory.path(), "sesame-types").expect("inspection");
    assert_eq!(report.files, 3);
    assert_eq!(report.generations, 2);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.rule == "root-implementation")
    );
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.rule == "generation-isolation")
    );
}

/// A generated module splices its package's build script output, alone in
/// its module; every other inclusion is a finding.
#[test]
fn only_a_build_scripts_output_is_spliced_and_only_alone_in_its_module() {
    let inclusions = |build_script: bool, generation: &str| {
        let directory = tempfile::tempdir().expect("fixture directory");
        let src = directory.path().join("src");
        std::fs::create_dir_all(src.join("v1")).expect("fixture tree");
        std::fs::write(src.join("lib.rs"), "pub mod v1;").expect("fixture root");
        std::fs::write(src.join("v1/mod.rs"), generation).expect("generation");
        if build_script {
            std::fs::write(directory.path().join("build.rs"), "fn main() {}")
                .expect("build script");
        }
        source_graph::inspect(directory.path(), "sesame-types")
            .expect("inspection")
            .diagnostics
            .iter()
            .filter(|d| d.rule == "source-inclusion")
            .count()
    };
    let generated = r#"mod generated { include!(concat!(env!("OUT_DIR"), "/constants.rs")); } pub use generated::*;"#;
    assert_eq!(inclusions(true, generated), 0);
    assert_eq!(
        inclusions(false, generated),
        1,
        "no build script produces it"
    );
    for refused in [
        // Beside hand-written items.
        r#"mod generated { include!(concat!(env!("OUT_DIR"), "/constants.rs")); pub const X: u8 = 1; }"#,
        // At the generation's root, beside its items.
        r#"include!(concat!(env!("OUT_DIR"), "/constants.rs")); pub const X: u8 = 1;"#,
        // A source file, not build output.
        r#"mod generated { include!("../other.rs"); }"#,
        // Above the build output.
        r#"mod generated { include!(concat!(env!("OUT_DIR"), "/../constants.rs")); }"#,
        // Another variable's directory.
        r#"mod generated { include!(concat!(env!("HOME"), "/constants.rs")); }"#,
        // In an expression.
        r#"fn value() -> u8 { include!(concat!(env!("OUT_DIR"), "/value.rs")) }"#,
    ] {
        assert_eq!(inclusions(true, refused), 1, "{refused}");
    }
}

#[test]
fn malformed_source_is_inspection_failure() {
    let directory = tempfile::tempdir().expect("fixture directory");
    std::fs::create_dir(directory.path().join("src")).expect("source directory");
    std::fs::write(directory.path().join("src/lib.rs"), "pub fn {").expect("malformed fixture");
    assert!(source_graph::inspect(directory.path(), "sesame-types").is_err());
}

#[test]
fn inherited_target_build_dependency_retains_identity() {
    let directory = tempfile::tempdir().expect("fixture directory");
    let path = directory.path().join("Cargo.toml");
    std::fs::write(&path, "[package]\nname='sesame-types'\n[target.'cfg(unix)'.build-dependencies]\nlegacy={workspace=true}\n").expect("manifest fixture");
    let workspace: toml::Table = toml::from_str(
        "[workspace.dependencies]\nlegacy={package='sesame-memory',path='crates/sesame-memory'}\n",
    )
    .expect("workspace fixture");
    let parsed = manifest::load(&path, &workspace, directory.path()).expect("manifest inspection");
    let dependency = &parsed.dependencies[0];
    assert_eq!(dependency.package, "sesame-memory");
    assert_eq!(dependency.alias, "legacy");
    assert_eq!(dependency.kind, "build-dependencies");
    assert_eq!(dependency.target.as_deref(), Some("cfg(unix)"));
}
