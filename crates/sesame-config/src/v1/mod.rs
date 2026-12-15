//! Configuration schema, layering, validation, and hot-reload for PDS.
//!
//! TOML configuration is loaded in layers, lowest first: the user's file,
//! its drop-ins, the profile overrides, and the system policy, which no
//! user layer overrides. Tables merge key by key. A floor is the strictest
//! any layer sets and keeps the layers that set it. The floors are
//! `[global.sandbox] require`, `require_unit`, `require_process` and
//! `require_helper`, `[global.audit] custody`, and `[global.memory]
//! require_locked`. The merged configuration is validated, and reloaded
//! when a layer changes.

pub mod edit;
mod loader;
mod loader_installation;
mod loader_workspace;
mod schema;
mod schema_agents;
mod schema_crypto;
mod schema_installation;
mod schema_peripheral;
mod schema_secrets;
mod schema_wm;
mod schema_workspace;
mod transaction;
mod validation;
mod watcher;

pub use loader::{load_config, resolve_config_paths, source_revision};
pub use loader_installation::{load_installation, read_machine_id, write_installation};
pub use loader_workspace::load_workspace_config;

/// `config.example.toml`: the configuration `sesame init` writes and the
/// packages install as documentation. Its settings are the compiled
/// defaults with the default profile, written out to edit in place
/// (`tests::the_example_is_the_compiled_default`), with comments and
/// commented examples.
pub const EXAMPLE_CONFIG: &str = include_str!("../../../../config.example.toml");
/// The filesystem notification crate [`is_content_event`] reads events of:
/// a caller names the event type through this path, at this version.
pub use notify;
pub use schema::*;
pub use transaction::{RecoveryError, Transaction};
pub use validation::{ConfigDiagnostic, DiagnosticSeverity, validate};
pub use watcher::{
    ConfigSnapshot, ConfigState, ConfigWatcher, RECONCILE_INTERVAL, ReconcileTrigger,
    is_content_event, watch_target,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::schema_wm::default_key_bindings;
    use std::collections::BTreeMap;

    /// The compiled defaults with the default profile: the configuration
    /// the example writes out.
    fn compiled_default() -> Config {
        let mut config = Config::default();
        config.profiles.insert(
            sesame_types::v1::DEFAULT_PROFILE_NAME.into(),
            ProfileConfig::default(),
        );
        config
    }

    /// The default profile's `key_bindings` as `text` writes them, without
    /// the compiled bindings filled in for the keys it leaves out.
    fn written_bindings(text: &str) -> BTreeMap<String, WmKeyBinding> {
        let table: toml::Table = toml::from_str(text).unwrap();
        table["profiles"]["default"]["wm"]
            .get("key_bindings")
            .cloned()
            .map(|bindings| bindings.try_into().unwrap())
            .unwrap_or_default()
    }

    /// The example, read as configuration, is the compiled default exactly
    /// (compared in serialized form: `Config` has no equality), it writes
    /// every compiled key binding out, and it validates.
    #[test]
    fn the_example_is_the_compiled_default() {
        let example: Config = toml::from_str(EXAMPLE_CONFIG).unwrap();
        assert_eq!(
            toml::Value::try_from(&example).unwrap(),
            toml::Value::try_from(compiled_default()).unwrap()
        );
        assert_eq!(written_bindings(EXAMPLE_CONFIG), default_key_bindings());
        let errors: Vec<_> = validate(&example)
            .into_iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
            .collect();
        assert!(errors.is_empty(), "{errors:?}");
    }

    /// The checks above see drift: a changed setting, a changed binding,
    /// and a compiled binding left out.
    #[test]
    fn a_drifted_example_differs_from_the_compiled_default() {
        let changed = EXAMPLE_CONFIG.replace("max_visible_windows = 20", "max_visible_windows = 7");
        let changed: Config = toml::from_str(&changed).unwrap();
        assert_ne!(
            toml::Value::try_from(&changed).unwrap(),
            toml::Value::try_from(compiled_default()).unwrap()
        );
        let rebound = written_bindings(
            "[profiles.default.wm.key_bindings.v]\napps = [\"vivaldi\"]\nlaunch = \"vivaldi\"\n",
        );
        assert_ne!(rebound, default_key_bindings());
    }
}
