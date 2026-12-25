#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Types,
    Protocol,
    /// The contract between the storage engine and its native backends:
    /// linked by the engine, each adapter, the enrollment store and the
    /// binaries that compose them, and linking none of them.
    Contract,
    Engine,
    Enrollment,
    Adapter,
    /// Desktop and service clients have no native storage authority.
    BusAdapter,
    Platform,
    Binary,
    Cli,
    Consumer,
    Library,
    /// Repository tooling: generates man pages, completions and documents
    /// from the product's own definitions. Ships in no package.
    Tool,
    Architecture,
}

#[must_use]
pub fn classify(name: &str) -> Option<Role> {
    Some(match name {
        "sesame-types"
        | "sesame-product-identity"
        | "sesame-workspace-types"
        | "sesame-storage-types" => Role::Types,
        "sesame-storage-protocol" => Role::Protocol,
        "sesame-storage-backend" => Role::Contract,
        "sesame-storage-engine" => Role::Engine,
        "sesame-storage-enrollment" => Role::Enrollment,
        "sesame-storage-linux" | "sesame-storage-macos" => Role::Adapter,
        "sesame-platform-linux-bus" => Role::BusAdapter,
        "sesame-platform-unix"
        | "sesame-platform-linux"
        | "sesame-platform-macos"
        | "sesame-platform-windows" => Role::Platform,
        "sesame-storage-helper"
        | "sesame-storage-mounter"
        | "sesame-storage-session-enter"
        | "sesame-daemon-profile"
        | "sesame-daemon-secrets"
        | "sesame-daemon-launcher"
        | "sesame-daemon-snippets"
        | "sesame-daemon-clipboard"
        | "sesame-daemon-input"
        | "sesame-daemon-wm" => Role::Binary,
        "sesame-cli" => Role::Cli,
        "sesame-workspace" => Role::Consumer,
        "sesame-memory"
        | "sesame-logging"
        | "sesame-layout"
        | "sesame-daemon"
        | "sesame-crypto"
        | "sesame-config"
        | "sesame-auth"
        | "sesame-profile"
        | "sesame-storage-tokio"
        | "sesame-secrets"
        | "sesame-fuzzy"
        | "sesame-bus"
        | "sesame-extension-sdk"
        | "sesame-extension-host" => Role::Library,
        "xtask" => Role::Tool,
        "sesame-arch-tests" => Role::Architecture,
        _ => return None,
    })
}

pub(super) fn platform_base(package: &str) -> bool {
    matches!(package, "sesame-platform-unix" | "sesame-platform-linux")
}

pub(super) fn runtime_free(package: &str) -> bool {
    platform_base(package) || package == "sesame-storage-session-enter"
}

pub(super) fn runtime_dependency(package: &str) -> bool {
    bus_client(package)
        || matches!(
            package,
            "tokio" | "sesame-platform-linux-bus" | "sesame-storage-tokio"
        )
}

fn bus_client(package: &str) -> bool {
    matches!(package, "zbus" | "ashpd" | "oo7" | "futures-util")
}

// cargo-deny wrappers cannot distinguish the helper's Linux authorizer
// fixtures from a production edge. Check every kind on the resolved edge.
pub(super) fn permits_bus_client(source: &str, dependency: &str, linux_fixture: bool) -> bool {
    !bus_client(dependency)
        || source == "sesame-platform-linux-bus"
        || (source == "sesame-storage-helper" && dependency == "zbus" && linux_fixture)
}

pub(super) fn storage_consumer(source: &str, target: &str) -> bool {
    source.starts_with("sesame-storage-") && target.starts_with("sesame-workspace")
}

pub(super) const EXTERNAL_FORMATS: [&str; 4] = ["serde_json", "toml", "toml_edit", "plist"];

pub(super) fn format_crate(target: &str) -> bool {
    EXTERNAL_FORMATS.contains(&target) || matches!(target, "postcard" | "dcbor")
}

pub(super) fn permits_format(source: &str, target: &str, development: bool) -> bool {
    match target {
        "postcard" => source == "sesame-types",
        // CLI, forge and tooling
        // publish or consume external documents. Fixtures supply independent bytes.
        "serde_json" => {
            development
                || matches!(
                    source,
                    "sesame-types"
                        | "sesame-cli"
                        | "sesame-workspace"
                        | "sesame-arch-tests"
                        | "xtask"
                )
        }
        _ => true,
    }
}

pub(super) fn permits_module(package: &str, name: &str) -> bool {
    package == "sesame-types"
        || !matches!(
            name,
            "archive" | "exact" | "json" | "postcard" | "format" | "codec"
        )
}

pub(super) fn permits_edge(source: &str, from: Role, target: &str, to: Role) -> bool {
    !storage_consumer(source, target) && permits(from, to, target)
}

impl Role {
    pub(super) fn unprivileged(self) -> bool {
        matches!(self, Self::Cli | Self::Tool)
    }

    pub(super) fn privileged(self) -> bool {
        matches!(
            self,
            Self::Adapter | Self::Contract | Self::Engine | Self::Binary | Self::Enrollment
        )
    }
}

#[must_use]
pub fn permits(source: Role, target: Role, target_name: &str) -> bool {
    match source {
        // A type that carries a secret is built in protected memory
        // (`SensitiveBytes`), so the types crates link the allocator and no
        // other library.
        Role::Types => target == Role::Types || target_name == "sesame-memory",
        // The contract is stated in the storage vocabulary and links
        // nothing else, so that neither side of it is reachable through it.
        Role::Protocol | Role::Contract => target == Role::Types,
        Role::Engine | Role::Enrollment => {
            matches!(target, Role::Types | Role::Contract) || target_name == "sesame-platform-unix"
        }
        Role::Adapter => matches!(target, Role::Types | Role::Contract | Role::Platform),
        Role::BusAdapter => matches!(target, Role::Types | Role::Platform),
        Role::Cli | Role::Tool => {
            !target.privileged() && !matches!(target, Role::Tool | Role::Architecture)
        }
        Role::Architecture => false,
        Role::Platform | Role::Library | Role::Consumer => !matches!(
            target,
            Role::Contract | Role::Binary | Role::Cli | Role::Tool | Role::Architecture
        ),
        Role::Binary => !matches!(target, Role::Cli | Role::Tool | Role::Architecture),
    }
}
