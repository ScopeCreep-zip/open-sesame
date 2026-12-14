use sesame_arch_tests::v1::{
    dependency_graph,
    manifest::{Dependency, Manifest},
    roles::{self, Role},
};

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
