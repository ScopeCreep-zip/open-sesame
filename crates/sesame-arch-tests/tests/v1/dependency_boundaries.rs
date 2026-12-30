use sesame_arch_tests::v1::{
    dependency_graph,
    manifest::{Dependency, Manifest},
    roles::{self, Role},
};
use std::fmt::Write as _;

fn package(name: &str, dependencies: &[(&str, &str)]) -> Manifest {
    Manifest {
        name: name.into(),
        path: format!("crates/{name}/Cargo.toml").into(),
        value: toml::Table::new(),
        dependencies: dependencies
            .iter()
            .map(|(package, kind)| Dependency {
                alias: (*package).into(),
                package: (*package).into(),
                kind: (*kind).into(),
                target: None,
                path: None,
                features: Vec::new(),
            })
            .collect(),
    }
}

#[test]
fn platform_and_stage_graphs_exclude_runtime_dependencies() {
    use sesame_arch_tests::v1::{manifest, metadata};
    use std::collections::BTreeSet;

    let forbidden = [
        "tokio",
        "zbus",
        "ashpd",
        "oo7",
        "futures-util",
        "sesame-platform-linux-bus",
    ];
    let bases = ["sesame-platform-linux", "sesame-platform-unix"];
    let stage = "sesame-storage-session-enter";
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let write_package = |dir: &std::path::Path, name: &str, dependencies: &str| {
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("src/lib.rs"), "").unwrap();
        std::fs::write(
            dir.join("Cargo.toml"),
            format!("[package]\nname='{name}'\nversion='1.0.0'\nedition='2024'\n{dependencies}"),
        )
        .unwrap();
    };
    let mut workspace = String::from(
        "[workspace]\nmembers=['crates/*']\nexclude=['outside']\nresolver='3'\n[workspace.dependencies]\n",
    );
    let mut inherited = String::new();
    for (index, name) in forbidden.into_iter().enumerate() {
        let parent = if name == "sesame-platform-linux-bus" {
            "crates"
        } else {
            "outside"
        };
        let path = format!("{parent}/{name}");
        write_package(&root.join(&path), name, "");
        writeln!(workspace, "alias{index}={{package='{name}',path='{path}'}}").unwrap();
        writeln!(inherited, "alias{index}.workspace=true").unwrap();
    }
    let path = root.join("Cargo.toml");
    std::fs::write(&path, workspace).unwrap();
    let workspace = manifest::parse(&path).unwrap();
    for kind in ["dependencies", "build-dependencies", "dev-dependencies"] {
        let mut declared = vec![package("sesame-platform-linux-bus", &[])];
        let mut expected = BTreeSet::new();
        for name in bases.into_iter().chain([stage]) {
            let dir = root.join("crates").join(name);
            write_package(
                &dir,
                name,
                &format!("[target.'cfg(windows)'.{kind}]\n{inherited}"),
            );
            declared.push(manifest::load(&dir.join("Cargo.toml"), &workspace, root).unwrap());
            expected.extend(forbidden.map(|dep| format!("{name} → {dep}")));
        }
        let resolved = cargo_metadata::MetadataCommand::new()
            .manifest_path(&path)
            .exec()
            .unwrap();
        for (rule, findings) in [
            ("platform-runtime", dependency_graph::check(&declared)),
            (
                "resolved-platform-runtime",
                metadata::boundaries(&resolved).unwrap(),
            ),
        ] {
            let actual: BTreeSet<_> = findings
                .into_iter()
                .filter(|d| d.rule == rule)
                .map(|d| d.detail)
                .collect();
            assert_eq!(actual, expected, "{rule} {kind}");
        }
    }
    let findings = dependency_graph::check(&[
        package(stage, &[("sesame-platform-linux", "dependencies")]),
        package("sesame-platform-linux", &[("tokio", "dev-dependencies")]),
    ]);
    assert!(
        findings
            .iter()
            .any(|d| d.detail == "sesame-storage-session-enter → sesame-platform-linux → tokio")
    );
    assert_eq!(
        roles::classify("sesame-platform-linux-bus"),
        Some(Role::BusAdapter)
    );
    assert!(roles::permits(
        Role::Cli,
        Role::BusAdapter,
        "sesame-platform-linux-bus"
    ));
    assert!(!roles::permits(
        Role::BusAdapter,
        Role::Contract,
        "sesame-storage-backend"
    ));
}

#[test]
fn only_the_helpers_linux_tests_may_name_zbus_outside_the_adapter() {
    use sesame_arch_tests::v1::{manifest, metadata};
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let workspace = root.join("Cargo.toml");
    std::fs::write(
        &workspace,
        "[workspace]\nmembers=['app']\nexclude=['zbus']\nresolver='3'",
    )
    .unwrap();
    let table = manifest::parse(&workspace).unwrap();
    for dir in ["app", "zbus"] {
        std::fs::create_dir_all(root.join(dir).join("src")).unwrap();
        std::fs::write(root.join(dir).join("src/lib.rs"), "").unwrap();
    }
    std::fs::write(
        root.join("zbus/Cargo.toml"),
        "[package]\nname='zbus'\nversion='1.0.0'\nedition='2024'",
    )
    .unwrap();
    let path = root.join("app/Cargo.toml");
    let linux = r#"target.'cfg(target_os = "linux")'.dev-dependencies"#;
    let edge = "renamed={package='zbus',path='../zbus'}";
    for (source, section, mixed, allowed) in [
        ("sesame-storage-helper", linux, false, true),
        ("sesame-storage-helper", linux, true, false),
        ("sesame-storage-helper", "dev-dependencies", false, false),
        ("sesame-storage-helper", "build-dependencies", false, false),
        ("sesame-daemon-launcher", linux, false, false),
        ("sesame-daemon-launcher", "dependencies", false, false),
        ("sesame-platform-linux-bus", "dependencies", false, true),
    ] {
        let mut text = format!(
            "[package]\nname='{source}'\nversion='1.0.0'\nedition='2024'\n[{section}]\n{edge}\n"
        );
        if mixed {
            writeln!(text, "[dependencies]\n{edge}").unwrap();
        }
        std::fs::write(&path, text).unwrap();
        let declared = manifest::load(&path, &table, root).unwrap();
        let resolved = cargo_metadata::MetadataCommand::new()
            .manifest_path(&workspace)
            .exec()
            .unwrap();
        for (rule, findings) in [
            (
                "bus-client-dependency",
                dependency_graph::check(&[declared]),
            ),
            (
                "resolved-bus-client-dependency",
                metadata::boundaries(&resolved).unwrap(),
            ),
        ] {
            let violations: Vec<_> = findings.iter().filter(|d| d.rule == rule).collect();
            assert_eq!(
                violations.len(),
                usize::from(!allowed),
                "{rule} {source} {section} {mixed}: {findings:?}"
            );
            for violation in violations {
                assert!(
                    violation
                        .detail
                        .starts_with(&format!("{source} → zbus via renamed"))
                );
            }
        }
    }
}

#[test]
fn format_edges_follow_package_identity_and_dependency_kind() {
    for kind in ["dependencies", "build-dependencies", "dev-dependencies"] {
        for source in [
            "sesame-storage-protocol",
            "sesame-auth",
            "sesame-daemon-secrets",
            "sesame-storage-engine",
        ] {
            for format in ["serde_json", "serde"] {
                let mut manifest = package(source, &[(format, kind)]);
                manifest.dependencies[0].alias = "renamed".into();
                manifest.dependencies[0].target = Some("cfg(unix)".into());
                let findings = dependency_graph::check(&[manifest]);
                assert_eq!(
                    findings.is_empty(),
                    kind == "dev-dependencies",
                    "{source} {format} {kind}"
                );
                for finding in findings {
                    assert_eq!(finding.rule, "format-dependency");
                    assert!(finding.detail.contains(&format!("{format} via renamed")));
                }
            }
        }
        assert_eq!(
            dependency_graph::check(&[package(
                "sesame-types",
                &[("serde_json", kind), ("serde", kind), ("dcbor", kind)]
            )]),
            []
        );
        // A second binary codec has no owner, the shared types included.
        for source in ["sesame-types", "sesame-bus", "sesame-cli"] {
            for codec in ["postcard", "bincode", "ciborium", "rmp-serde", "serde_cbor"] {
                let findings = dependency_graph::check(&[package(source, &[(codec, kind)])]);
                assert_eq!(findings.len(), 1, "{source} {codec} {kind}");
                assert_eq!(findings[0].rule, "format-dependency");
            }
        }
    }
}

#[test]
fn types_link_the_protected_allocator_and_no_other_library_in_any_dependency_category() {
    for kind in ["dependencies", "build-dependencies", "dev-dependencies"] {
        let allocator = [
            package("sesame-types", &[("sesame-memory", kind)]),
            package("sesame-memory", &[]),
        ];
        assert!(
            !dependency_graph::check(&allocator)
                .iter()
                .any(|d| d.rule == "dependency-boundary"),
            "{kind}"
        );
        for library in [
            "sesame-crypto",
            "sesame-config",
            "sesame-bus",
            "sesame-layout",
        ] {
            let manifests = [
                package("sesame-types", &[(library, kind)]),
                package(library, &[]),
            ];
            let findings = dependency_graph::check(&manifests);
            assert!(
                findings
                    .iter()
                    .any(|d| d.rule == "dependency-boundary" && d.detail.contains(kind)),
                "{library} as {kind}"
            );
        }
    }
    assert!(roles::permits(Role::Types, Role::Library, "sesame-memory"));
    assert!(!roles::permits(
        Role::Protocol,
        Role::Library,
        "sesame-memory"
    ));
}

/// The wire protocol is portable and is consumed by the helper and the
/// command line, never the reverse: it links the types crates and nothing
/// else, in every dependency category.
#[test]
fn the_protocol_links_types_and_nothing_else() {
    for kind in ["dependencies", "build-dependencies", "dev-dependencies"] {
        let types = [
            package("sesame-storage-protocol", &[("sesame-storage-types", kind)]),
            package("sesame-storage-types", &[]),
        ];
        assert!(
            !dependency_graph::check(&types)
                .iter()
                .any(|d| d.rule == "dependency-boundary"),
            "{kind}"
        );
        for other in [
            "sesame-platform-unix",
            "sesame-platform-linux",
            "sesame-platform-macos",
            "sesame-platform-windows",
            "sesame-storage-helper",
            "sesame-cli",
        ] {
            let manifests = [
                package("sesame-storage-protocol", &[(other, kind)]),
                package(other, &[]),
            ];
            assert!(
                dependency_graph::check(&manifests)
                    .iter()
                    .any(|d| d.rule == "dependency-boundary" && d.detail.contains(kind)),
                "{other} as {kind}"
            );
        }
    }
}

/// The backend contract belongs to neither the engine nor an adapter: it
/// links the storage vocabulary and nothing else, in every dependency
/// category, and only what composes or implements storage links it.
#[test]
fn the_backend_contract_links_types_only_and_is_linked_by_both_of_its_sides() {
    for kind in ["dependencies", "build-dependencies", "dev-dependencies"] {
        let types = [
            package("sesame-storage-backend", &[("sesame-storage-types", kind)]),
            package("sesame-storage-types", &[]),
        ];
        assert!(
            !dependency_graph::check(&types)
                .iter()
                .any(|d| d.rule == "dependency-boundary"),
            "{kind}"
        );
        for other in [
            "sesame-storage-engine",
            "sesame-storage-linux",
            "sesame-storage-macos",
            "sesame-storage-enrollment",
            "sesame-storage-protocol",
            "sesame-platform-unix",
            "sesame-storage-helper",
        ] {
            let manifests = [
                package("sesame-storage-backend", &[(other, kind)]),
                package(other, &[]),
            ];
            assert!(
                dependency_graph::check(&manifests)
                    .iter()
                    .any(|d| d.rule == "dependency-boundary" && d.detail.contains(kind)),
                "{other} as {kind}"
            );
        }
    }
    for side in [Role::Engine, Role::Adapter, Role::Enrollment, Role::Binary] {
        assert!(
            roles::permits(side, Role::Contract, "sesame-storage-backend"),
            "{side:?}"
        );
    }
    for outside in [
        Role::Types,
        Role::Protocol,
        Role::Platform,
        Role::Library,
        Role::Consumer,
        Role::Cli,
        Role::Tool,
    ] {
        assert!(
            !roles::permits(outside, Role::Contract, "sesame-storage-backend"),
            "{outside:?}"
        );
    }
    // An adapter implements the contract without linking what drives it.
    assert!(!roles::permits(
        Role::Adapter,
        Role::Engine,
        "sesame-storage-engine"
    ));
    assert!(!roles::permits(
        Role::Adapter,
        Role::Enrollment,
        "sesame-storage-enrollment"
    ));
}

#[test]
fn consumer_types_are_forbidden_even_though_they_are_types() {
    let manifests = [
        package(
            "sesame-storage-types",
            &[("sesame-workspace-types", "dependencies")],
        ),
        package("sesame-workspace-types", &[]),
    ];
    assert!(
        dependency_graph::check(&manifests)
            .iter()
            .any(|d| d.rule == "dependency-boundary")
    );
}

#[test]
fn tools_cannot_reach_privileged_code_through_a_library() {
    let manifests = [
        package("xtask", &[("sesame-config", "build-dependencies")]),
        package(
            "sesame-config",
            &[("sesame-storage-engine", "dependencies")],
        ),
        package("sesame-storage-engine", &[]),
    ];
    assert!(dependency_graph::check(&manifests).iter().any(|d| {
        d.rule == "tool-privileged-transitive"
            && d.detail == "xtask → sesame-config → sesame-storage-engine"
    }));
}

#[test]
fn bus_tests_can_capture_logs_but_cannot_link_a_daemon() {
    for (target, permitted) in [("sesame-logging", true), ("sesame-daemon-profile", false)] {
        let findings = dependency_graph::check(&[
            package("sesame-bus", &[(target, "dev-dependencies")]),
            package(target, &[]),
        ]);
        if permitted {
            assert_eq!(findings, []);
        } else {
            assert_eq!(findings.len(), 1);
            assert_eq!(findings[0].rule, "dependency-boundary");
            assert!(findings[0].detail.contains("dev-dependencies"));
        }
    }
}

#[test]
fn dev_edges_retain_privilege_checks_without_creating_build_cycles() {
    let mut manifests = [
        package("sesame-cli", &[("sesame-config", "dependencies")]),
        package("sesame-config", &[("sesame-bus", "dev-dependencies")]),
        package(
            "sesame-bus",
            &[
                ("sesame-config", "dependencies"),
                ("sesame-storage-engine", "dependencies"),
            ],
        ),
        package("sesame-storage-engine", &[]),
    ];
    let findings = dependency_graph::check(&manifests);
    assert!(
        findings
            .iter()
            .any(|d| d.rule == "cli-privileged-transitive")
    );
    assert!(
        !findings.iter().any(|d| d.rule == "dependency-cycle"),
        "{findings:?}"
    );
    manifests[1] = package(
        "sesame-config",
        &[
            ("sesame-bus", "dev-dependencies"),
            ("sesame-bus", "build-dependencies"),
        ],
    );
    assert!(
        dependency_graph::check(&manifests)
            .iter()
            .any(|d| d.rule == "dependency-cycle")
    );
}

#[test]
fn protocol_is_unprivileged_but_backend_contract_is_privileged() {
    for caller in ["sesame-cli", "xtask"] {
        for (target, privileged) in [
            ("sesame-storage-protocol", false),
            ("sesame-storage-backend", true),
        ] {
            let findings = dependency_graph::check(&[
                package(caller, &[("sesame-config", "dependencies")]),
                package("sesame-config", &[(target, "dependencies")]),
                package(target, &[]),
            ]);
            assert_eq!(
                findings
                    .iter()
                    .any(|d| d.rule.ends_with("-privileged-transitive")),
                privileged,
                "{findings:?}"
            );
            if !privileged {
                assert_eq!(findings, []);
            }
        }
    }
}

#[test]
fn resolved_edges_apply_the_same_policy_even_through_an_alias() {
    let root = tempfile::tempdir().expect("workspace");
    std::fs::write(
        root.path().join("Cargo.toml"),
        "[workspace]\nmembers = ['crates/*']\nexclude = ['serde_json']\nresolver = '3'\n",
    )
    .expect("workspace manifest");
    let json = root.path().join("serde_json");
    std::fs::create_dir_all(json.join("src")).unwrap();
    std::fs::write(json.join("src/lib.rs"), "").unwrap();
    std::fs::write(
        json.join("Cargo.toml"),
        "[package]\nname='serde_json'\nversion='1.0.0'\nedition='2024'\n",
    )
    .unwrap();
    for (name, dependency) in [
        ("xtask", Some("sesame-config")),
        ("sesame-cli", Some("sesame-config")),
        ("sesame-config", Some("sesame-storage-engine")),
        ("sesame-storage-engine", Some("sesame-workspace-types")),
        ("sesame-workspace-types", None),
        ("sesame-storage-protocol", None),
        ("sesame-auth", None),
    ] {
        let dir = root.path().join("crates").join(name);
        std::fs::create_dir_all(dir.join("src")).expect("package");
        std::fs::write(dir.join("src/lib.rs"), "").expect("target");
        let dependencies = dependency.map_or_else(String::new, |dep| {
            format!("[dependencies]\nbridge={{package='{dep}',path='../{dep}'}}\n")
        });
        let mut manifest =
            format!("[package]\nname='{name}'\nversion='1.0.0'\nedition='2024'\n{dependencies}");
        if name == "sesame-config" {
            manifest.push_str("[dev-dependencies]\nsesame-cli={path='../sesame-cli'}\n");
        }
        if matches!(
            name,
            "sesame-storage-protocol" | "sesame-auth" | "sesame-storage-engine"
        ) {
            let edge = "records={package='serde_json',path='../../serde_json'}\n";
            manifest.push_str("[dev-dependencies]\n");
            manifest.push_str(edge);
            if name != "sesame-storage-protocol" {
                let kind = if name == "sesame-auth" {
                    "dependencies"
                } else {
                    "build-dependencies"
                };
                write!(manifest, "[target.'cfg(unix)'.{kind}]\n{edge}").unwrap();
            }
        }
        std::fs::write(dir.join("Cargo.toml"), manifest).expect("manifest");
    }
    let graph = cargo_metadata::MetadataCommand::new()
        .manifest_path(root.path().join("Cargo.toml"))
        .exec()
        .expect("resolve local packages");
    let findings = sesame_arch_tests::v1::metadata::boundaries(&graph).expect("coverage");
    let format_edges: Vec<_> = findings
        .iter()
        .filter(|finding| finding.rule == "resolved-format-dependency")
        .collect();
    assert_eq!(format_edges.len(), 2, "{format_edges:?}");
    for package in ["sesame-auth", "sesame-storage-engine"] {
        assert!(
            format_edges.iter().any(|finding| finding
                .detail
                .starts_with(&format!("{package} → serde_json via records "))),
            "{format_edges:?}"
        );
    }
    assert!(
        !findings
            .iter()
            .any(|d| d.rule == "resolved-dependency-cycle"),
        "{findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|d| d.rule == "resolved-dependency-boundary"
                && d.detail.starts_with("sesame-config → sesame-cli"))
    );
    for (rule, detail) in [
        (
            "resolved-dependency-boundary",
            "sesame-storage-engine → sesame-workspace-types via bridge",
        ),
        (
            "resolved-cli-privileged",
            "sesame-cli → sesame-config → sesame-storage-engine",
        ),
        (
            "resolved-tool-privileged",
            "xtask → sesame-config → sesame-storage-engine",
        ),
    ] {
        assert!(
            findings
                .iter()
                .any(|d| d.rule == rule && d.detail.starts_with(detail)),
            "{findings:?}"
        );
    }
}

#[test]
fn indirect_cli_linkage_has_a_witness() {
    let manifests = [
        package("sesame-cli", &[("sesame-config", "dependencies")]),
        package("sesame-config", &[("sesame-storage-linux", "dependencies")]),
        package("sesame-storage-linux", &[]),
    ];
    let findings = dependency_graph::check(&manifests);
    assert!(
        findings
            .iter()
            .any(|d| d.rule == "cli-privileged-transitive"
                && d.detail == "sesame-cli → sesame-config → sesame-storage-linux")
    );
}

#[test]
fn cycles_are_detected() {
    let manifests = [
        package("sesame-types", &[("sesame-storage-types", "dependencies")]),
        package("sesame-storage-types", &[("sesame-types", "dependencies")]),
    ];
    assert!(
        dependency_graph::check(&manifests)
            .iter()
            .any(|d| d.rule == "dependency-cycle")
    );
}

#[test]
fn engine_ports_do_not_require_enrollment_or_adapter_linkage() {
    assert!(roles::permits(
        Role::Engine,
        Role::Types,
        "sesame-storage-types"
    ));
    assert!(roles::permits(
        Role::Engine,
        Role::Platform,
        "sesame-platform-unix"
    ));
    for (role, name) in [
        (Role::Protocol, "sesame-storage-protocol"),
        (Role::Enrollment, "sesame-storage-enrollment"),
        (Role::Adapter, "sesame-storage-linux"),
    ] {
        assert!(!roles::permits(Role::Engine, role, name));
    }
    assert!(roles::classify("sesame-unclassified").is_none());
}
