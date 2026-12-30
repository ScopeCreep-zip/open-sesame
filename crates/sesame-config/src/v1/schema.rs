//! Configuration schema types.
//!
//! Root configuration struct and global settings live here. Domain-specific
//! types are defined in `schema_*` sibling modules and exported from here,
//! so each has one path: `sesame_config::v1::TypeName`.

use serde::{Deserialize, Serialize};
use sesame_types::v1::{Floor, Level, Minimum};
use std::collections::BTreeMap;

pub(super) mod written;

// The domain schema modules' types, at this module's path.
pub use crate::v1::schema_agents::{
    AgentConfig, AgentsConfig, ExtensionsConfig, ExtensionsPolicyConfig,
};
pub use crate::v1::schema_crypto::CryptoConfigToml;
pub use crate::v1::schema_installation::InstallationConfig;
pub use crate::v1::schema_peripheral::{AuditConfig, ClipboardConfig, InputConfig, LauncherConfig};
pub use crate::v1::schema_secrets::{AuthConfig, SecretsConfig};
pub use crate::v1::schema_wm::{LaunchProfile, WmConfig, WmKeyBinding};
pub use crate::v1::schema_workspace::{
    LocalSesameConfig, WorkspaceAutoMode, WorkspaceConfig, WorkspaceConfigFragment,
    WorkspaceSettings, WorkspaceSettingsOverride,
};

/// The configuration format version a configuration without
/// `config_version` has, and `sesame init` writes.
pub const CONFIG_VERSION: u32 = 3;

/// Top-level PDS configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// The configuration format version ([`CONFIG_VERSION`]).
    pub config_version: u32,

    /// Global settings that apply across all profiles.
    pub global: GlobalConfig,

    /// Named profiles (key is profile name).
    pub profiles: BTreeMap<String, ProfileConfig>,

    /// Cryptographic algorithm configuration.
    pub crypto: CryptoConfigToml,

    /// Agent identity and authorization configuration.
    pub agents: AgentsConfig,

    /// Extension policy configuration.
    pub extensions: ExtensionsConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            config_version: CONFIG_VERSION,
            global: GlobalConfig::default(),
            profiles: BTreeMap::new(),
            crypto: CryptoConfigToml::default(),
            agents: AgentsConfig::default(),
            extensions: ExtensionsConfig::default(),
        }
    }
}

impl Config {
    /// The configured algorithms (`[crypto]`), validated.
    ///
    /// The single source for every algorithm choice: the audit chain's hash
    /// (every chain reader and writer agree, or a chain written under one
    /// algorithm fails verification under another), the Noise suite the bus
    /// binds with, and the KDF and HKDF a new vault is created under.
    ///
    /// # Errors
    ///
    /// `sesame_types::v1::Error::Config` naming the first setting that names no
    /// supported algorithm.
    pub fn crypto(&self) -> sesame_types::v1::Result<sesame_types::v1::CryptoConfig> {
        self.crypto.to_typed()
    }

    /// The settings of `[global] default_profile`, or `None` when the
    /// configuration has no `[profiles.<default>]` table (every setting of
    /// that profile is then its compiled default).
    #[must_use]
    pub fn default_profile_config(&self) -> Option<&ProfileConfig> {
        self.profiles.get(self.global.default_profile.as_ref())
    }
}

/// Global settings that apply across all profiles.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GlobalConfig {
    /// Default trust profile on startup.
    #[serde(with = "written::text")]
    pub default_profile: sesame_types::v1::TrustProfileName,

    /// IPC bus configuration.
    pub ipc: IpcConfig,

    /// Logging configuration.
    pub logging: LogConfig,

    /// The desktop shortcut that opens the launcher; with Shift added it
    /// opens it backward. The window switcher keeps the desktop's own
    /// Alt+Tab. Bound through COSMIC's shortcut config or the
    /// `GlobalShortcuts` portal (`sesame setup-keybinding`, the launcher).
    #[serde(with = "written::text")]
    pub launcher_key: sesame_types::v1::KeyCombo,

    /// The daemons' kernel sandbox.
    pub sandbox: SandboxConfig,

    /// The audit log's checkpoint custody.
    pub audit: AuditCustodyConfig,

    /// The daemons' locked memory.
    pub memory: MemoryConfig,
}

/// A count of bytes, written as systemd writes a resource limit
/// (systemd.exec(5), `LimitMEMLOCK=`): a decimal number of bytes, or one
/// with a suffix `K`, `M`, `G` or `T` to the base 1024. It is read from a
/// TOML string or integer and written as the string with the largest
/// suffix that states it exactly.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ByteSize(u64);

impl ByteSize {
    /// The suffixes, each with the bytes of one of its units.
    const UNITS: [(char, u64); 4] = [
        ('T', 1 << 40),
        ('G', 1 << 30),
        ('M', 1 << 20),
        ('K', 1 << 10),
    ];

    /// `bytes` bytes.
    #[must_use]
    pub const fn from_bytes(bytes: u64) -> Self {
        Self(bytes)
    }

    /// The count, in bytes.
    #[must_use]
    pub const fn bytes(self) -> u64 {
        self.0
    }
}

impl std::fmt::Display for ByteSize {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let exact = Self::UNITS
            .iter()
            .find(|(_, unit)| self.0 != 0 && self.0.is_multiple_of(*unit));
        match exact {
            Some((suffix, unit)) => write!(f, "{}{suffix}", self.0 / unit),
            None => write!(f, "{}", self.0),
        }
    }
}

impl std::str::FromStr for ByteSize {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = || {
            format!(
                "'{text}' is not a size: a number of bytes, or one with a suffix K, M, G or T \
                 (base 1024), such as 64M"
            )
        };
        let (digits, unit) = Self::UNITS
            .iter()
            .find_map(|(suffix, unit)| Some((text.strip_suffix(*suffix)?, *unit)))
            .unwrap_or((text, 1));
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid());
        }
        digits
            .parse::<u64>()
            .ok()
            .and_then(|count| count.checked_mul(unit))
            .map(Self)
            .ok_or_else(invalid)
    }
}

/// The least locked-memory limit a daemon runs with.
impl Level for ByteSize {
    const FLOOR: &'static str = "[global.memory] require_locked";

    fn remedy(self) -> String {
        format!("Set LimitMEMLOCK={self} or more in the system's user@.service.")
    }
}

impl Serialize for ByteSize {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ByteSize {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// A size as a file states it.
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Stated {
            Bytes(u64),
            Text(String),
        }
        match Stated::deserialize(deserializer)? {
            Stated::Bytes(bytes) => Ok(Self(bytes)),
            Stated::Text(text) => text.parse().map_err(serde::de::Error::custom),
        }
    }
}

/// The daemons' locked memory (`[global.memory]`).
///
/// A daemon keeps its key material in memory the kernel holds to the
/// process's locked-memory limit (`RLIMIT_MEMLOCK`, setrlimit(2)). `locked`
/// is what each daemon asks that limit be. A process raises its soft limit
/// no further than its hard limit, which only a privileged party raises
/// (for a user unit, the `LimitMEMLOCK=` of the system's `user@.service`),
/// so a daemon holds `locked` or its hard limit, whichever is less.
///
/// `require_locked` is a floor, a `sesame_types::v1::Minimum`: a daemon
/// that holds less refuses to start, where without a floor it starts and
/// refuses the secure allocation its limit has no room for. The floor of
/// the configuration is the greatest any layer sets: a layer raises it and
/// none lowers it. A daemon asks for the greater of `locked` and
/// `require_locked`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MemoryConfig {
    /// What each daemon asks its locked-memory limit be. The default is
    /// the `LimitMEMLOCK=` of the daemon units.
    pub locked: ByteSize,
    /// The least locked-memory limit a daemon runs with. Zero is no floor.
    #[serde(with = "written::minimum")]
    pub require_locked: Minimum<ByteSize>,
}

impl MemoryConfig {
    /// The default of `locked`: the `LimitMEMLOCK=` the daemon units state
    /// (`contrib/systemd`).
    pub const DEFAULT_LOCKED: ByteSize = ByteSize::from_bytes(64 << 20);

    /// What a daemon asks its locked-memory limit be: the greater of
    /// `locked` and the floor.
    #[must_use]
    pub fn asked(&self) -> ByteSize {
        self.locked.max(self.require_locked.level())
    }
}

impl Default for MemoryConfig {
    fn default() -> Self {
        Self {
            locked: Self::DEFAULT_LOCKED,
            require_locked: Minimum::default(),
        }
    }
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            default_profile: sesame_types::v1::TrustProfileName::try_from(
                sesame_types::v1::DEFAULT_PROFILE_NAME,
            )
            .expect("hardcoded valid name"),
            ipc: IpcConfig::default(),
            logging: LogConfig::default(),
            launcher_key: "alt+space".parse().expect("hardcoded valid key combo"),
            sandbox: SandboxConfig::default(),
            audit: AuditCustodyConfig::default(),
            memory: MemoryConfig::default(),
        }
    }
}

/// The audit log's checkpoint custody (`[global.audit]`).
///
/// `custody` is a floor, a `sesame_types::v1::Minimum` of
/// `sesame_types::v1::AuditCustodyFloor`. Under `prefer` the storage
/// helper holds the checkpoints where it is installed, and an installation
/// without it keeps them itself, which `sesame status --doctor` reports as
/// a warning. Under `witnessed` an installation that keeps its own
/// checkpoints has the system journal witness each one. Under `require`
/// the helper holds them. An installation below the floor is not
/// initialized and its audit log is not opened. The floor of the
/// configuration is the strictest any layer sets: a layer raises it and
/// none lowers it. A user layer's floor binds that user's own later edits
/// by convention only. The floor an administrator sets is the system
/// policy's.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditCustodyConfig {
    /// `prefer`, `witnessed` or `require`.
    #[serde(with = "written::minimum")]
    pub custody: Minimum<sesame_types::v1::AuditCustodyFloor>,
}

/// The daemons' sandbox (`[global.sandbox]`).
///
/// Every daemon runs under every protection its kernel, its service
/// manager, its process and the storage helper give it, and reads each by
/// its effect. `sesame status` reports each, and `sesame status --doctor`
/// reports a missing one. Each kind that implements
/// `sesame_types::v1::Floored` has a floor, a `sesame_types::v1::Floor`
/// under the kind's own key: a daemon that runs without a protection its
/// floor names refuses to start and the doctor fails, each with the one
/// line `Floor::hold` returns.
///
/// - `require`: the kernel's sandbox. On a kernel that does not enforce
///   one, every sandboxed daemon refuses to start.
/// - `require_unit`: what a service manager's mount or network namespace
///   gives. The system's service manager gives them; a user's gives them
///   only at the price of `untraceable`, so the shipped user units state
///   none.
/// - `require_process`: what the kernel gives the process against the
///   user's other processes.
/// - `require_helper`: what the storage helper gives the host: that one
///   serves it, and that the kernel refuses a descriptor sent to it.
///
/// Each floor applies when a daemon starts, and is every protection any
/// layer names: a layer adds to it and none removes from it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SandboxConfig {
    /// The protections the kernel must enforce (`pathname-sockets`,
    /// `scopes`, ...).
    #[serde(with = "written::floor")]
    pub require: Floor<sesame_types::v1::SandboxProtection>,
    /// The namespace protections that must be in effect (`system`,
    /// `home`, `session-bus`, `network`).
    #[serde(with = "written::floor")]
    pub require_unit: Floor<sesame_types::v1::UnitProtection>,
    /// The process protections that must be in effect (`untraceable`).
    #[serde(with = "written::floor")]
    pub require_process: Floor<sesame_types::v1::ProcessProtection>,
    /// What the storage helper must give: `serving`, `listener-options`,
    /// `descriptor-refusal`.
    #[serde(with = "written::floor")]
    pub require_helper: Floor<sesame_types::v1::HelperProtection>,
}

impl SandboxConfig {
    /// Raise every floor to what the layer at `path` states.
    pub(crate) fn raise(&mut self, path: &std::path::Path, stated: &Self) {
        self.require.raise(path, &stated.require);
        self.require_unit.raise(path, &stated.require_unit);
        self.require_process.raise(path, &stated.require_process);
        self.require_helper.raise(path, &stated.require_helper);
    }
}

/// IPC bus configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpcConfig {
    /// Custom socket path override. `None` uses platform default.
    pub socket_path: Option<String>,

    /// Channel capacity per subscriber.
    pub channel_capacity: usize,

    /// Grace period (ms) before disconnecting slow subscribers.
    pub slow_subscriber_timeout_ms: u64,
}

impl Default for IpcConfig {
    fn default() -> Self {
        Self {
            socket_path: None,
            channel_capacity: 1024,
            slow_subscriber_timeout_ms: 5000,
        }
    }
}

/// Logging configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LogConfig {
    /// Default log level.
    pub level: String,

    /// Enable JSON-structured output.
    pub json: bool,

    /// Enable journald integration (Linux only).
    pub journald: bool,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: "info".into(),
            json: false,
            journald: true,
        }
    }
}

/// Per-profile configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProfileConfig {
    #[serde(with = "written::text")]
    pub name: sesame_types::v1::TrustProfileName,
    #[serde(with = "written::optional_text")]
    pub extends: Option<sesame_types::v1::TrustProfileName>,
    pub color: Option<String>,
    pub icon: Option<String>,
    pub activation: ActivationConfig,
    pub auth: AuthConfig,
    pub secrets: SecretsConfig,
    pub clipboard: ClipboardConfig,
    pub input: InputConfig,
    pub wm: WmConfig,
    pub launcher: LauncherConfig,
    pub audit: AuditConfig,

    /// Named launch profiles for composable app environment injection.
    #[serde(default)]
    pub launch_profiles: BTreeMap<String, LaunchProfile>,

    /// Platform-specific overrides.
    #[serde(default)]
    pub platform: PlatformOverrides,
}

impl Default for ProfileConfig {
    fn default() -> Self {
        Self {
            name: sesame_types::v1::TrustProfileName::try_from(
                sesame_types::v1::DEFAULT_PROFILE_NAME,
            )
            .expect("hardcoded valid name"),
            extends: None,
            color: None,
            icon: None,
            activation: ActivationConfig::default(),
            auth: AuthConfig::default(),
            secrets: SecretsConfig::default(),
            clipboard: ClipboardConfig::default(),
            input: InputConfig::default(),
            wm: WmConfig::default(),
            launcher: LauncherConfig::default(),
            audit: AuditConfig::default(),
            launch_profiles: BTreeMap::new(),
            platform: PlatformOverrides::default(),
        }
    }
}

/// Profile activation rules.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ActivationConfig {
    /// `WiFi` SSID triggers.
    pub wifi_ssids: Vec<String>,
    /// USB device triggers (vendor:product pairs).
    pub usb_devices: Vec<String>,
    /// Time-of-day rules (cron-like expressions).
    pub time_rules: Vec<String>,
    /// Hardware security key presence.
    pub require_security_key: bool,
}

/// Platform-specific configuration overrides.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PlatformOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux: Option<toml::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos: Option<toml::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows: Option<toml::Value>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesame_types::v1::{
        HelperProtections, ProcessProtections, SandboxProtections, UnitProtections,
    };

    #[test]
    fn crypto_follows_the_crypto_section() {
        let config: Config = toml::from_str(
            "[crypto]\naudit_hash = \"sha256\"\nkdf = \"pbkdf2-sha256\"\n\
             hkdf = \"hkdf-sha256\"\nnoise_cipher = \"aes-gcm\"\nnoise_hash = \"sha256\"\n",
        )
        .unwrap();
        let crypto = config.crypto().unwrap();
        assert_eq!(crypto.audit_hash, sesame_types::v1::AuditHash::Sha256);
        assert_eq!(crypto.kdf, sesame_types::v1::KdfAlgorithm::Pbkdf2Sha256);
        assert_eq!(crypto.hkdf, sesame_types::v1::HkdfAlgorithm::HkdfSha256);
        assert_eq!(crypto.noise_cipher, sesame_types::v1::NoiseCipher::AesGcm);
        assert_eq!(crypto.noise_hash, sesame_types::v1::NoiseHash::Sha256);
        assert_eq!(
            Config::default().crypto().unwrap(),
            sesame_types::v1::CryptoConfig::default()
        );
        let bad: Config = toml::from_str("[crypto]\naudit_hash = \"md5\"\n").unwrap();
        assert!(bad.crypto().is_err());
    }

    #[test]
    fn sandbox_floors_default_to_no_required_protections() {
        let sandbox = Config::default().global.sandbox;
        assert_eq!(sandbox.require.protections(), SandboxProtections::EMPTY);
        assert_eq!(sandbox.require_unit.protections(), UnitProtections::EMPTY);
        assert_eq!(
            sandbox.require_process.protections(),
            ProcessProtections::EMPTY
        );
        assert_eq!(
            sandbox.require_helper.protections(),
            HelperProtections::EMPTY
        );
        assert_eq!(sandbox.require.origin(), "default");
        assert_eq!(sandbox.require.hold(SandboxProtections::ALL, ""), Ok(()));
    }

    #[test]
    fn the_sandbox_floor_is_read() {
        let config: Config =
            toml::from_str("[global.sandbox]\nrequire = [\"pathname-sockets\", \"scopes\"]\n")
                .unwrap();
        // A floor is written as the list of its members' names, in the
        // kind's order whatever order a file states.
        assert_eq!(
            toml::to_string(&config.global.sandbox)
                .unwrap()
                .lines()
                .next(),
            Some("require = [\"scopes\", \"pathname-sockets\"]")
        );
        assert_eq!(
            config.global.sandbox.require.protections(),
            SandboxProtections::of(&[
                sesame_types::v1::SandboxProtection::PathnameSockets,
                sesame_types::v1::SandboxProtection::Scopes
            ])
        );
        let unknown = toml::from_str::<Config>("[global.sandbox]\nrequire = [\"sockets\"]\n")
            .unwrap_err()
            .to_string();
        assert!(unknown.contains("pathname-sockets"), "{unknown}");
    }

    #[test]
    fn the_unit_floor_is_read() {
        use sesame_types::v1::UnitProtection::{Network, SessionBus};
        let config: Config =
            toml::from_str("[global.sandbox]\nrequire_unit = [\"session-bus\", \"network\"]\n")
                .unwrap();
        let sandbox = &config.global.sandbox;
        assert_eq!(
            sandbox.require_unit.protections(),
            UnitProtections::of(&[SessionBus, Network])
        );
        assert_eq!(sandbox.require.protections(), SandboxProtections::EMPTY);
        // The floor fails by what it names and the process lacks, under
        // its own key.
        assert_eq!(
            sandbox.require_unit.hold(UnitProtections::EMPTY, ""),
            Ok(())
        );
        let below = sandbox
            .require_unit
            .hold(UnitProtections::from(Network), "")
            .unwrap_err();
        assert_eq!(
            below,
            "Policy: [global.sandbox] require_unit includes network. Source: default. network: \
             not enforced. Control: The daemon has a network namespace with loopback only. \
             Remediation: Run the daemon as a system service with PrivateNetwork=yes."
        );
        let unknown = toml::from_str::<Config>("[global.sandbox]\nrequire_unit = [\"bus\"]\n")
            .unwrap_err()
            .to_string();
        assert!(unknown.contains("session-bus"), "{unknown}");
        // A kernel protection is no unit protection, and the reverse.
        assert!(
            toml::from_str::<Config>("[global.sandbox]\nrequire_unit = [\"scopes\"]\n").is_err()
        );
        assert!(toml::from_str::<Config>("[global.sandbox]\nrequire = [\"network\"]\n").is_err());
    }

    #[test]
    fn the_process_and_helper_floors_are_read() {
        use sesame_types::v1::ProcessProtection::Untraceable;
        let config: Config = toml::from_str(
            "[global.sandbox]\nrequire_process = [\"untraceable\"]\n\
             require_helper = [\"descriptor-refusal\", \"serving\"]\n",
        )
        .unwrap();
        let sandbox = &config.global.sandbox;
        assert_eq!(
            sandbox.require_process.protections(),
            ProcessProtections::from(Untraceable)
        );
        assert_eq!(
            sandbox.require_helper.protections(),
            HelperProtections::of(&[
                sesame_types::v1::HelperProtection::DescriptorRefusal,
                sesame_types::v1::HelperProtection::Serving
            ])
        );
        assert_eq!(sandbox.require_unit.protections(), UnitProtections::EMPTY);
        assert!(
            toml::from_str::<Config>("[global.sandbox]\nrequire_helper = [\"untraceable\"]\n")
                .is_err()
        );
        let unknown =
            toml::from_str::<Config>("[global.sandbox]\nrequire_process = [\"ptrace\"]\n")
                .unwrap_err()
                .to_string();
        assert!(unknown.contains("untraceable"), "{unknown}");
        assert!(
            toml::from_str::<Config>("[global.sandbox]\nrequire_unit = [\"untraceable\"]\n")
                .is_err()
        );
    }

    /// A size written as its largest exact suffix writes it is read and
    /// written back the same; a form that is none is refused naming the
    /// forms there are.
    #[test]
    fn a_size_is_read_and_written_as_systemd_writes_a_limit() {
        for (text, bytes) in [
            ("0", 0),
            ("4095", 4095),
            ("8K", 8 << 10),
            ("64M", 64 << 20),
            ("2G", 2 << 30),
            ("1T", 1 << 40),
        ] {
            let size: ByteSize = text.parse().unwrap();
            assert_eq!(size.bytes(), bytes, "{text}");
            assert_eq!(size.to_string(), text);
        }
        // A count of bytes is read as one and written with the largest
        // suffix that states it exactly.
        assert_eq!("4096".parse::<ByteSize>().unwrap().to_string(), "4K");
        assert_eq!(ByteSize::from_bytes(1536).to_string(), "1536");
        assert_eq!(ByteSize::from_bytes(1 << 20).to_string(), "1M");
        for refused in [
            "",
            "M",
            "64MB",
            "64m",
            "-1",
            "6.4M",
            " 64M",
            "infinity",
            "99999999999T",
        ] {
            let error = refused.parse::<ByteSize>().unwrap_err();
            assert!(error.contains("K, M, G or T"), "{refused}: {error}");
        }
    }

    /// The locked memory a daemon asks for defaults to the units' limit,
    /// is read as a string or a number of bytes, and is never less than
    /// the floor.
    #[test]
    fn the_locked_memory_asked_for_is_read_and_is_never_below_the_floor() {
        let defaults = Config::default().global.memory;
        assert_eq!(defaults.locked, MemoryConfig::DEFAULT_LOCKED);
        assert_eq!(defaults.locked.to_string(), "64M");
        assert_eq!(defaults.require_locked.level().bytes(), 0);
        assert_eq!(defaults.require_locked.origin(), "default");
        assert_eq!(defaults.asked(), MemoryConfig::DEFAULT_LOCKED);

        let stated: Config =
            toml::from_str("[global.memory]\nlocked = \"16M\"\nrequire_locked = 33554432\n")
                .unwrap();
        assert_eq!(stated.global.memory.locked.bytes(), 16 << 20);
        assert_eq!(
            stated.global.memory.require_locked.level().bytes(),
            32 << 20
        );
        assert_eq!(stated.global.memory.asked().bytes(), 32 << 20);
        // A daemon below the floor is told the floor's key and level, what
        // it holds, and the remedy.
        assert_eq!(
            stated
                .global
                .memory
                .require_locked
                .unmet("RLIMIT_MEMLOCK is 8388608 bytes."),
            "Policy: [global.memory] require_locked=32M. Source: default. Cause: RLIMIT_MEMLOCK \
             is 8388608 bytes. Remediation: Set LimitMEMLOCK=32M or more in the system's \
             user@.service."
        );

        let written = toml::to_string(&stated).unwrap();
        assert!(written.contains("locked = \"16M\""), "{written}");
        assert!(written.contains("require_locked = \"32M\""), "{written}");

        let refused = toml::from_str::<Config>("[global.memory]\nlocked = \"lots\"\n")
            .unwrap_err()
            .to_string();
        assert!(refused.contains("K, M, G or T"), "{refused}");
    }

    #[test]
    fn default_profile_config_follows_global_default_profile() {
        let config: Config = toml::from_str(
            "[global]\ndefault_profile = \"work\"\n\
             [profiles.alpha]\ncolor = \"#000\"\n\
             [profiles.work]\ncolor = \"#fff\"\n",
        )
        .unwrap();
        let profile = config.default_profile_config().unwrap();
        assert_eq!(profile.color.as_deref(), Some("#fff"));

        let without: Config = toml::from_str("[profiles.alpha]\ncolor = \"#000\"\n").unwrap();
        assert!(without.default_profile_config().is_none());
    }

    #[test]
    fn profile_config_without_launch_profiles_defaults_empty() {
        let pc = ProfileConfig::default();
        assert!(pc.launch_profiles.is_empty());
    }

    #[test]
    fn profile_config_includes_auth() {
        let toml_str = r#"
            [auth]
            mode = "all"

            [secrets]
            [clipboard]
            [input]
            [wm]
            [launcher]
            [audit]
        "#;
        let pc: ProfileConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(pc.auth.mode, "all");
    }
}
