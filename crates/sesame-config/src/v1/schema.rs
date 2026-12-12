//! Configuration schema types.
//!
//! Root configuration struct and global settings live here. Domain-specific
//! types are defined in `schema_*` sibling modules and exported from here,
//! so each has one path: `sesame_config::v1::TypeName`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// The domain schema modules' types, at this module's path.
pub use crate::v1::schema_agents::{
    AgentConfig, AgentsConfig, ExtensionsConfig, ExtensionsPolicyConfig,
};
pub use crate::v1::schema_crypto::CryptoConfigToml;
pub use crate::v1::schema_installation::{InstallationConfig, MachineBindingConfig};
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

    /// System policy overrides (read-only at runtime).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy: Vec<PolicyOverride>,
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
            policy: Vec::new(),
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
    pub default_profile: sesame_types::v1::TrustProfileName,

    /// IPC bus configuration.
    pub ipc: IpcConfig,

    /// Logging configuration.
    pub logging: LogConfig,

    /// The desktop shortcut that opens the launcher; with Shift added it
    /// opens it backward. The window switcher keeps the desktop's own
    /// Alt+Tab. Bound through COSMIC's shortcut config or the
    /// `GlobalShortcuts` portal (`sesame setup-keybinding`, the launcher).
    pub launcher_key: sesame_types::v1::KeyCombo,

    /// The daemons' kernel sandbox.
    pub sandbox: SandboxConfig,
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
        }
    }
}

/// The daemons' kernel sandbox (`[global.sandbox]`).
///
/// Every daemon runs under every protection the kernel enforces; one it
/// does not is a warning (`sesame status --doctor`). The protections of
/// `require` are a floor: on a kernel that does not enforce one, every
/// sandboxed daemon refuses to start and the doctor fails, naming it. The
/// floor applies when a daemon starts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SandboxConfig {
    /// The protections the kernel must enforce (`pathname-sockets`,
    /// `scopes`, ...).
    pub require: Vec<sesame_types::v1::SandboxProtection>,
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
    pub name: sesame_types::v1::TrustProfileName,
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

/// A system policy override that locks a configuration key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyOverride {
    /// Dotted key path (e.g. "`clipboard.max_history`").
    pub key: String,
    /// The enforced value.
    pub value: toml::Value,
    /// Source of the policy (e.g. "enterprise-mdm", "/etc/pds/policy.toml").
    pub source: String,
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn the_sandbox_floor_is_read_and_defaults_to_none() {
        assert!(Config::default().global.sandbox.require.is_empty());
        let config: Config =
            toml::from_str("[global.sandbox]\nrequire = [\"pathname-sockets\", \"scopes\"]\n")
                .unwrap();
        assert_eq!(
            config.global.sandbox.require,
            [
                sesame_types::v1::SandboxProtection::PathnameSockets,
                sesame_types::v1::SandboxProtection::Scopes
            ]
        );
        let unknown = toml::from_str::<Config>("[global.sandbox]\nrequire = [\"sockets\"]\n")
            .unwrap_err()
            .to_string();
        assert!(unknown.contains("pathname-sockets"), "{unknown}");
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
