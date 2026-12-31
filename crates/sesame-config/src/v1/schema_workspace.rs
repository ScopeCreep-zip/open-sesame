//! Workspace directory management configuration types.
//!
//! `WorkspaceConfig` is stored at `Layout::workspaces_file`.
//! `LocalSesameConfig` is found at `.sesame.toml` in workspace or repo roots.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use super::schema::written;
use sesame_workspace_types::v1::{GitHost, GitTransport, RepositoryName};

/// Workspace directory management configuration, stored at
/// `Layout::workspaces_file`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WorkspaceConfig {
    /// General workspace settings.
    pub settings: WorkspaceSettings,
    /// Profile links: canonical path to profile name.
    /// More specific paths override less specific ones (longest prefix wins).
    #[serde(default)]
    pub links: BTreeMap<String, String>,
}

/// Workspace auto-discovery behavior on clone.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkspaceAutoMode {
    /// Init workspace.git when org dir is new, inform when it exists
    /// and is behind, never modify an existing directory without a flag.
    #[default]
    Auto,
    /// Always init or update workspace.git without asking.
    Always,
    /// Skip all workspace.git auto-discovery.
    Never,
}

/// Workspace directory settings.
///
/// Fields that accept user input are validated types. Deserialization
/// rejects invalid values with actionable error messages. The
/// `$SESAME_WORKSPACE_ROOT` override is applied by
/// `sesame_workspace::WorkspaceLayout::from_config`, not here.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WorkspaceSettings {
    /// Root directory for all workspaces. The `{user}` directory beneath
    /// it is the login user of the process, never configuration
    /// (`sesame_workspace::WorkspaceLayout::from_config`).
    pub root: std::path::PathBuf,
    /// Preferred transport protocol for shorthand clone URLs.
    /// Explicit URLs with a scheme are never rewritten.
    #[serde(with = "written::text")]
    pub transport: GitTransport,
    /// Conventional repo name for org-level workspace.git. Validated
    /// as a filesystem-safe repository name.
    #[serde(with = "written::text")]
    pub workspace_repo: RepositoryName,
    /// Workspace auto-discovery behavior on clone.
    pub workspace_auto: WorkspaceAutoMode,
    /// Default git server hostname for short-form clone URLs.
    /// Validated as a git server authority.
    #[serde(with = "written::text")]
    pub default_server: GitHost,
}

impl Default for WorkspaceSettings {
    fn default() -> Self {
        Self {
            root: std::path::PathBuf::from("/workspace"),
            transport: GitTransport::Https,
            workspace_repo: RepositoryName::new("workspace").expect("hardcoded valid name"),
            workspace_auto: WorkspaceAutoMode::default(),
            default_server: GitHost::new("github.com").expect("hardcoded valid hostname"),
        }
    }
}

/// Partial workspace settings for drop-in fragment merging.
///
/// Every field is `Option`. Only explicitly present fields override
/// the base configuration. This distinguishes "field absent" from
/// "field set to the default value."
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSettingsOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<std::path::PathBuf>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "written::optional_text"
    )]
    pub transport: Option<GitTransport>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "written::optional_text"
    )]
    pub workspace_repo: Option<RepositoryName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_auto: Option<WorkspaceAutoMode>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "written::optional_text"
    )]
    pub default_server: Option<GitHost>,
}

/// Drop-in fragment configuration file.
///
/// Uses `WorkspaceSettingsOverride` so only explicitly present fields
/// override the base. Links are always additive.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WorkspaceConfigFragment {
    /// Partial settings that override only explicitly present fields.
    pub settings: WorkspaceSettingsOverride,
    /// Profile links to merge into the base configuration.
    #[serde(default)]
    pub links: BTreeMap<String, String>,
}

impl WorkspaceSettings {
    /// Apply a partial override. Only `Some` fields replace the current value.
    pub fn apply_override(&mut self, partial: &WorkspaceSettingsOverride) {
        if let Some(ref root) = partial.root {
            self.root.clone_from(root);
        }
        if let Some(transport) = partial.transport {
            self.transport = transport;
        }
        if let Some(ref repo) = partial.workspace_repo {
            self.workspace_repo.clone_from(repo);
        }
        if let Some(auto_mode) = partial.workspace_auto {
            self.workspace_auto = auto_mode;
        }
        if let Some(ref server) = partial.default_server {
            self.default_server.clone_from(server);
        }
    }
}

/// Workspace-level or repo-level sesame configuration.
///
/// Found at `.sesame.toml` in workspace or repo root. Provides
/// per-directory profile defaults, env var injection, and secret
/// prefix configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LocalSesameConfig {
    /// Default profile for this workspace/repo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,

    /// Additional environment variables to inject (non-secret).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,

    /// Launch profile tags to apply by default in this context.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,

    /// Env var prefix for secret injection in this context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_prefix: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_config_defaults() {
        let ws = WorkspaceConfig::default();
        assert_eq!(ws.settings.root, std::path::PathBuf::from("/workspace"));
        assert!(
            !toml::to_string(&ws).unwrap().contains("user"),
            "the workspace user is the login user, never configuration"
        );
        assert_eq!(ws.settings.transport, GitTransport::Https);
        assert_eq!(ws.settings.workspace_auto, WorkspaceAutoMode::Auto);
        assert_eq!(ws.settings.default_server.to_string(), "github.com");
        assert_eq!(ws.settings.workspace_repo.as_str(), "workspace");
        assert!(ws.links.is_empty());
    }

    #[test]
    fn workspace_config_roundtrips_toml() {
        let mut ws = WorkspaceConfig::default();
        ws.settings.root = std::path::PathBuf::from("/mnt/workspace");
        ws.links.insert(
            "/mnt/workspace/testuser/github.com/org".into(),
            "work".into(),
        );
        let toml_str = toml::to_string_pretty(&ws).unwrap();
        let parsed: WorkspaceConfig = toml::from_str(&toml_str).unwrap();
        assert_eq!(
            parsed.settings.root,
            std::path::PathBuf::from("/mnt/workspace")
        );
        assert_eq!(
            parsed.links["/mnt/workspace/testuser/github.com/org"],
            "work"
        );
    }

    #[test]
    fn workspace_auto_mode_serde() {
        #[derive(Deserialize)]
        struct T {
            workspace_auto: WorkspaceAutoMode,
        }
        let toml_str = "workspace_auto = \"never\"\n";
        let parsed: T = toml::from_str(toml_str).unwrap();
        assert_eq!(parsed.workspace_auto, WorkspaceAutoMode::Never);
    }

    /// The settings stated by name are written as they are read, in the base
    /// and in a fragment, and a refused one says what is accepted.
    #[test]
    fn named_settings_are_read_and_written_under_their_own_rules() {
        let stated = "[settings]\ntransport = \"ssh\"\nworkspace_repo = \"NixPkgs\"\n\
                      default_server = \"2001:db8::25\"\n";
        let base: WorkspaceConfig = toml::from_str(stated).unwrap();
        assert_eq!(base.settings.transport, GitTransport::Ssh);
        assert_eq!(base.settings.workspace_repo.as_str(), "NixPkgs");
        assert_eq!(base.settings.default_server.as_str(), "2001:db8::25");
        let written = toml::to_string(&base).unwrap();
        for line in stated.lines() {
            assert!(written.contains(line), "{line}: {written}");
        }
        let fragment: WorkspaceConfigFragment = toml::from_str(stated).unwrap();
        assert_eq!(
            toml::to_string(&fragment.settings).unwrap(),
            stated.trim_start_matches("[settings]\n")
        );
        for (refused, expected) in [
            ("transport = 'SSH'", "expected https, ssh"),
            ("transport = 1", "expected a string"),
            ("default_server = '[::1]'", "canonical form: ::1"),
            ("workspace_repo = '.Git'", "reserved"),
        ] {
            let text = format!("[settings]\n{refused}\n");
            let base = toml::from_str::<WorkspaceConfig>(&text).unwrap_err();
            let fragment = toml::from_str::<WorkspaceConfigFragment>(&text).unwrap_err();
            for error in [base, fragment] {
                assert!(error.message().contains(expected), "{}", error.message());
            }
        }
    }

    #[test]
    fn apply_override_partial() {
        let mut settings = WorkspaceSettings::default();
        let partial = WorkspaceSettingsOverride {
            default_server: Some(GitHost::new("gitlab.com").unwrap()),
            transport: Some(GitTransport::Https),
            ..Default::default()
        };
        settings.apply_override(&partial);
        assert_eq!(settings.default_server.to_string(), "gitlab.com");
        assert_eq!(settings.transport, GitTransport::Https);
        assert_eq!(settings.workspace_repo.as_str(), "workspace");
        assert_eq!(settings.workspace_auto, WorkspaceAutoMode::Auto);
    }

    #[test]
    fn apply_override_empty_is_noop() {
        let original = WorkspaceSettings::default();
        let mut settings = original.clone();
        settings.apply_override(&WorkspaceSettingsOverride::default());
        assert_eq!(settings.root, original.root);
        assert_eq!(settings.transport, original.transport);
        assert_eq!(settings.workspace_repo, original.workspace_repo);
        assert_eq!(settings.workspace_auto, original.workspace_auto);
        assert_eq!(settings.default_server, original.default_server);
    }

    #[test]
    fn fragment_deserializes_partial() {
        let toml_str = r#"
            [settings]
            default_server = "git.example.invalid"

            [links]
            "/workspace/user/git.example.invalid/org" = "work"
        "#;
        let frag: WorkspaceConfigFragment = toml::from_str(toml_str).unwrap();
        assert_eq!(
            frag.settings
                .default_server
                .as_ref()
                .map(ToString::to_string),
            Some("git.example.invalid".to_string())
        );
        assert!(frag.settings.root.is_none());
        assert!(frag.settings.transport.is_none());
        assert_eq!(frag.links.len(), 1);
    }

    #[test]
    fn fragment_empty_settings_all_none() {
        let toml_str = "[links]\n";
        let frag: WorkspaceConfigFragment = toml::from_str(toml_str).unwrap();
        assert!(frag.settings.root.is_none());
        assert!(frag.settings.transport.is_none());
        assert!(frag.settings.workspace_repo.is_none());
        assert!(frag.settings.workspace_auto.is_none());
        assert!(frag.settings.default_server.is_none());
    }

    #[test]
    fn workspace_documents_and_overrides_refuse_undeclared_settings() {
        for invalid in [
            "extra = true",
            "[settings]\ndefault_ssh = true",
            "[settings]\nuser = 'root'",
            "[settings]\ndefault_server = 'GitHub.com'",
            "[settings]\ndefault_server = '..'",
        ] {
            assert!(toml::from_str::<WorkspaceConfig>(invalid).is_err());
            assert!(toml::from_str::<WorkspaceConfigFragment>(invalid).is_err());
        }
        assert!(toml::from_str::<LocalSesameConfig>("extra = true").is_err());
        let settings = "[settings]\nworkspace_repo = 'Project.git'";
        let base = toml::from_str::<WorkspaceConfig>(settings).unwrap();
        let fragment = toml::from_str::<WorkspaceConfigFragment>(settings).unwrap();
        assert_eq!(base.settings.workspace_repo.as_str(), "Project.git");
        assert_eq!(
            fragment.settings.workspace_repo,
            Some(base.settings.workspace_repo)
        );
    }

    #[test]
    fn rejects_invalid_default_server() {
        let toml_str = r#"
            [settings]
            default_server = "host with spaces"
        "#;
        let result: Result<WorkspaceConfig, _> = toml::from_str(toml_str);
        assert!(result.is_err());
    }

    #[test]
    fn rejects_invalid_workspace_repo() {
        let toml_str = r#"
            [settings]
            workspace_repo = "../escape"
        "#;
        let result: Result<WorkspaceConfig, _> = toml::from_str(toml_str);
        assert!(result.is_err());
    }
}
