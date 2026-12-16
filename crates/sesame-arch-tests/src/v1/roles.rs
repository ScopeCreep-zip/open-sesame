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
        Role::Cli => !matches!(
            target,
            Role::Adapter
                | Role::Contract
                | Role::Engine
                | Role::Binary
                | Role::Enrollment
                | Role::Tool
                | Role::Architecture
        ),
        Role::Architecture => false,
        Role::Platform | Role::Library | Role::Consumer => !matches!(
            target,
            Role::Contract | Role::Binary | Role::Cli | Role::Tool | Role::Architecture
        ),
        Role::Binary => !matches!(target, Role::Cli | Role::Tool | Role::Architecture),
        // The tool reads the command line's definition and the libraries'
        // tables; like the command line it links nothing privileged.
        Role::Tool => !matches!(
            target,
            Role::Adapter
                | Role::Contract
                | Role::Engine
                | Role::Binary
                | Role::Enrollment
                | Role::Tool
                | Role::Architecture
        ),
    }
}
