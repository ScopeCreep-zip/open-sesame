//! Window manager overlay and launch profile configuration types.
//!
//! Consumed by the window manager and the launcher.

use serde::{Deserialize, Deserializer, Serialize};
use sesame_types::v1::exact::identifier::{Identifier, Text};
use sesame_types::v1::{AppRole, LaunchTag, ResolvedApps};
use std::collections::BTreeMap;

/// Per-key app binding for hint assignment and launch-or-focus.
///
/// Every layer of the configuration, the compiled defaults
/// ([`WmConfig::default`]) included, stacks field by field: a field a
/// higher layer sets replaces that field below it, and a field it leaves
/// out keeps the value below. TOML has no null, so the two optional fields
/// have a value that clears them: `role = "none"` and `launch = ""`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WmKeyBinding {
    /// App ID patterns that match this key.
    #[serde(default)]
    pub apps: Vec<String>,
    /// Command to launch if no matching window exists (launch-or-focus);
    /// `""` in configuration names none (focus only).
    #[serde(default, with = "launch_field")]
    pub launch: Option<Identifier>,
    /// The desktop role this key follows: the application the desktop's
    /// default for the role names joins `apps`, and launches when `launch`
    /// is unset (see [`WmConfig::with_resolved`]); `"none"` in
    /// configuration follows none.
    #[serde(default, with = "role_field")]
    pub role: Option<AppRole>,
    /// Launch profile tags to compose at launch time.
    /// Supports qualified cross-profile references: `"work:corp"`.
    #[serde(default, with = "tags_field")]
    pub tags: Vec<LaunchTag>,
    /// Additional CLI arguments to pass to the launched command.
    #[serde(default, with = "args_field")]
    pub launch_args: Vec<Text>,
    /// Whether the key is bound: `false` turns it off, so it neither
    /// focuses nor launches and is free for application initials.
    #[serde(default = "enabled")]
    pub enabled: bool,
}

impl Default for WmKeyBinding {
    fn default() -> Self {
        Self {
            apps: Vec::new(),
            launch: None,
            role: None,
            tags: Vec::new(),
            launch_args: Vec::new(),
            enabled: true,
        }
    }
}

impl WmKeyBinding {
    /// The name the key launches, when it launches one.
    #[must_use]
    pub fn launch_name(&self) -> Option<&str> {
        self.launch.as_ref().map(Identifier::as_str)
    }
}

/// A binding's `enabled` when the configuration leaves it out.
const fn enabled() -> bool {
    true
}

/// `launch` in configuration: a command, or `""` for none.
mod launch_field {
    use serde::{Deserialize, Deserializer, Serializer};
    use sesame_types::v1::exact::identifier::Identifier;

    #[expect(
        clippy::ref_option,
        reason = "serde's `with` passes the field by reference"
    )]
    pub fn serialize<S: Serializer>(launch: &Option<Identifier>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(launch.as_ref().map_or("", Identifier::as_str))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Identifier>, D::Error> {
        let command = String::deserialize(d)?;
        if command.is_empty() {
            return Ok(None);
        }
        Identifier::new(command)
            .map(Some)
            .map_err(|_| serde::de::Error::custom("launch must hold no control character"))
    }
}

/// `tags` in configuration: each `"name"` or `"profile:name"`.
mod tags_field {
    use serde::{Deserialize, Deserializer, Serializer};
    use sesame_types::v1::LaunchTag;

    pub fn serialize<S: Serializer>(tags: &[LaunchTag], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(tags.iter().map(ToString::to_string))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<LaunchTag>, D::Error> {
        Vec::<String>::deserialize(d)?
            .iter()
            .map(|tag| tag.parse().map_err(serde::de::Error::custom))
            .collect()
    }
}

/// `launch_args` in configuration: strings, each passed on as written.
mod args_field {
    use serde::{Deserialize, Deserializer, Serializer};
    use sesame_types::v1::exact::identifier::Text;

    pub fn serialize<S: Serializer>(args: &[Text], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(args.iter().map(Text::as_str))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Text>, D::Error> {
        let args = Vec::<String>::deserialize(d)?;
        Ok(args.into_iter().map(Text::from).collect())
    }
}

/// `role` in configuration: an [`AppRole`] name, or `"none"`.
mod role_field {
    use serde::{Deserialize, Deserializer, Serializer};
    use sesame_types::v1::AppRole;

    /// The configuration name of no role.
    const NONE: &str = "none";

    #[expect(
        clippy::ref_option,
        clippy::trivially_copy_pass_by_ref,
        reason = "serde's `with` passes the field by reference"
    )]
    pub fn serialize<S: Serializer>(role: &Option<AppRole>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(role.map_or(NONE, AppRole::name))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<AppRole>, D::Error> {
        let name = String::deserialize(d)?;
        if name == NONE {
            return Ok(None);
        }
        AppRole::named(&name).map(Some).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "unknown desktop role '{name}'; expected {NONE} or {}",
                AppRole::ALL.map(AppRole::name).join(", ")
            ))
        })
    }
}

/// What one configuration sets an optional binding field to: a value, or
/// cleared (`role = "none"`, `launch = ""`).
#[derive(Debug)]
enum Setting<T> {
    Value(T),
    Cleared,
}

impl<T> From<Option<T>> for Setting<T> {
    fn from(value: Option<T>) -> Self {
        value.map_or(Self::Cleared, Self::Value)
    }
}

impl<T> Setting<T> {
    /// The field's value under this setting.
    fn into_field(self) -> Option<T> {
        match self {
            Self::Value(value) => Some(value),
            Self::Cleared => None,
        }
    }
}

/// One configuration's binding of a key: the fields it sets, each `None`
/// when it leaves that field to the binding below.
#[derive(Debug, Default, Deserialize)]
struct BindingLayer {
    #[serde(default)]
    apps: Option<Vec<String>>,
    #[serde(default, deserialize_with = "set_launch")]
    launch: Option<Setting<Identifier>>,
    #[serde(default, deserialize_with = "set_role")]
    role: Option<Setting<AppRole>>,
    #[serde(default, deserialize_with = "set_tags")]
    tags: Option<Vec<LaunchTag>>,
    #[serde(default, deserialize_with = "set_args")]
    launch_args: Option<Vec<Text>>,
    #[serde(default)]
    enabled: Option<bool>,
}

fn set_launch<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Setting<Identifier>>, D::Error> {
    launch_field::deserialize(d).map(|launch| Some(launch.into()))
}

fn set_tags<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<LaunchTag>>, D::Error> {
    tags_field::deserialize(d).map(Some)
}

fn set_args<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<Text>>, D::Error> {
    args_field::deserialize(d).map(Some)
}

fn set_role<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Setting<AppRole>>, D::Error> {
    role_field::deserialize(d).map(|role| Some(role.into()))
}

impl BindingLayer {
    /// Set each field this layer sets on `binding`.
    fn over(self, binding: &mut WmKeyBinding) {
        if let Some(apps) = self.apps {
            binding.apps = apps;
        }
        if let Some(launch) = self.launch {
            binding.launch = launch.into_field();
        }
        if let Some(role) = self.role {
            binding.role = role.into_field();
        }
        if let Some(tags) = self.tags {
            binding.tags = tags;
        }
        if let Some(launch_args) = self.launch_args {
            binding.launch_args = launch_args;
        }
        if let Some(enabled) = self.enabled {
            binding.enabled = enabled;
        }
    }
}

/// A named, composable launch profile for environment injection.
///
/// Defines environment variables, secrets, and optional Nix devshell
/// to inject when launching applications tagged with this profile.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LaunchProfile {
    /// Static environment variables to inject.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Secret names to fetch from the vault and inject as env vars.
    #[serde(default)]
    pub secrets: Vec<String>,
    /// Nix flake devshell reference (e.g., "/workspace/project#rust").
    #[serde(default)]
    pub devshell: Option<String>,
    /// Working directory for the launched process. If multiple tags specify `cwd`,
    /// the last tag wins (same merge semantics as `devshell`).
    #[serde(default)]
    pub cwd: Option<String>,
}

/// Window manager overlay configuration for a profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WmConfig {
    /// Keys for apps with no key binding and no free letter in their name,
    /// taken in order, each at most once.
    pub hint_keys: String,
    /// Card border color as hex (e.g., "#89b4fa").
    pub border_color: String,
    /// Card background color (hex).
    pub card_color: String,
    /// Primary text color (hex).
    pub text_color: String,
    /// Hint badge color (hex).
    pub hint_color: String,
    /// Hint badge color (hex) of the rows of the family the picker is
    /// narrowed to.
    pub hint_matched_color: String,
    /// The dwell of every shortcut (Alt+Tab, Alt+Space), in ms: released
    /// within it, the shortcut switches to the previous window without
    /// drawing the card; held past it, the card is drawn.
    pub dwell_ms: u32,
    /// Per-key app bindings for hint assignment and launch-or-focus: the
    /// compiled defaults ([`WmConfig::default`]) with each configured
    /// binding's fields over them ([`WmKeyBinding`]).
    #[serde(deserialize_with = "key_bindings_over_defaults")]
    pub key_bindings: BTreeMap<String, WmKeyBinding>,
    /// Show window titles in the overlay.
    pub show_title: bool,
    /// Show app IDs in the overlay.
    pub show_app_id: bool,
    /// Maximum windows visible in the overlay list.
    pub max_visible_windows: u32,
    /// Whether the pinned applications (those a key binding launches) rank
    /// above every other match of their tier in the picker's search, usage
    /// aside; `false` ranks them as any other application.
    pub pinned_first: bool,
}

/// The compiled key bindings, the lowest configuration layer: one key per
/// desktop role, resolved to the desktop's default application for it, and
/// keys for common applications the roles do not cover.
/// [`crate::v1::EXAMPLE_CONFIG`] holds the same bindings as editable TOML; the
/// user documentation is `docs/src/desktop/hints.md`.
#[must_use]
pub(crate) fn default_key_bindings() -> BTreeMap<String, WmKeyBinding> {
    let role = |role: AppRole, apps: &[&str]| WmKeyBinding {
        apps: apps.iter().map(|&app| app.to_owned()).collect(),
        role: Some(role),
        ..WmKeyBinding::default()
    };
    let app = |apps: &[&str], launch: Option<&str>| WmKeyBinding {
        apps: apps.iter().map(|&app| app.to_owned()).collect(),
        launch: launch
            .map(|name| Identifier::new(name).expect("a compiled launch name is an identifier")),
        ..WmKeyBinding::default()
    };
    [
        ("t", role(AppRole::Terminal, &[])),
        ("n", role(AppRole::Files, &[])),
        ("x", role(AppRole::TextEditor, &[])),
        ("w", role(AppRole::WebBrowser, &[])),
        ("m", role(AppRole::Mail, &[])),
        ("u", role(AppRole::Music, &["spotify"])),
        ("p", role(AppRole::Video, &[])),
        ("i", role(AppRole::Photos, &[])),
        ("k", role(AppRole::Calendar, &[])),
        ("a", role(AppRole::AppStore, &[])),
        ("o", role(AppRole::Settings, &[])),
        ("r", role(AppRole::SystemMonitor, &[])),
        (
            "g",
            app(&["ghostty", "com.mitchellh.ghostty"], Some("ghostty")),
        ),
        (
            "f",
            app(&["firefox", "org.mozilla.firefox"], Some("firefox")),
        ),
        (
            "e",
            app(
                &["microsoft-edge", "com.microsoft.Edge"],
                Some("microsoft-edge"),
            ),
        ),
        ("c", app(&["chromium", "google-chrome"], None)),
        (
            "v",
            app(
                &["com.microsoft.VSCode", "code", "Code", "cursor", "Cursor"],
                Some("code"),
            ),
        ),
        ("s", app(&["slack", "Slack"], Some("slack"))),
        ("d", app(&["discord", "Discord"], Some("discord"))),
    ]
    .into_iter()
    .map(|(key, binding)| (key.to_owned(), binding))
    .collect()
}

/// The configured `key_bindings` over the compiled defaults, field by
/// field: each field a configured binding sets replaces the compiled one
/// (see [`WmKeyBinding`]); a key the defaults lack starts from an empty
/// binding.
fn key_bindings_over_defaults<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, WmKeyBinding>, D::Error> {
    let layers = BTreeMap::<String, BindingLayer>::deserialize(deserializer)?;
    let mut bindings = default_key_bindings();
    for (key, layer) in layers {
        layer.over(bindings.entry(key).or_default());
    }
    Ok(bindings)
}

impl WmConfig {
    /// The launch names of the enabled bindings, each once, in key order:
    /// what the launcher is asked to resolve (`LaunchDefaultApps`).
    #[must_use]
    pub fn launch_names(&self) -> Vec<Identifier> {
        let mut names: Vec<Identifier> = Vec::new();
        for binding in self.key_bindings.values().filter(|b| b.enabled) {
            if let Some(name) = &binding.launch
                && !names.contains(name)
            {
                names.push(name.clone());
            }
        }
        names
    }

    /// This configuration with each enabled binding completed from what
    /// the launcher resolves, so a key's windows are those of the
    /// application the key launches, whatever ID its packaging gives it:
    ///
    /// - a role binding from `resolved.roles`, the desktop's application
    ///   for each role: the application's window app ids join the
    ///   binding's `apps`, and its entry is the `launch` when the binding
    ///   names none;
    /// - a binding with a `launch` from `resolved.launches`, the
    ///   application each launch name resolves to: its window app ids join
    ///   the binding's `apps`.
    ///
    /// A binding whose role or launch name resolves to no application
    /// stays as configured.
    #[must_use]
    pub fn with_resolved(&self, resolved: &ResolvedApps) -> Self {
        let mut config = self.clone();
        for binding in config.key_bindings.values_mut().filter(|b| b.enabled) {
            let role_app = binding
                .role
                .and_then(|role| resolved.roles.iter().find(|app| app.role == role));
            let target = binding
                .launch
                .as_ref()
                .and_then(|name| resolved.launches.iter().find(|app| &app.name == name));
            let window_app_ids = role_app
                .map(|app| &app.window_app_ids)
                .into_iter()
                .chain(target.map(|app| &app.window_app_ids))
                .flatten();
            for id in window_app_ids {
                if !binding
                    .apps
                    .iter()
                    .any(|pattern| pattern.eq_ignore_ascii_case(id.as_str()))
                {
                    binding.apps.push(id.as_str().to_owned());
                }
            }
            if let (None, Some(app)) = (&binding.launch, role_app) {
                binding.launch = Some(app.entry_id.clone());
            }
        }
        config
    }
}

impl Default for WmConfig {
    fn default() -> Self {
        Self {
            hint_keys: "asdfghjkl".into(),
            border_color: "#89b4fa".into(),
            card_color: "#1e1e1ef0".into(),
            text_color: "#ffffff".into(),
            hint_color: "#646464".into(),
            hint_matched_color: "#4caf50".into(),
            dwell_ms: 250,
            key_bindings: default_key_bindings(),
            show_title: true,
            show_app_id: false,
            max_visible_windows: 20,
            pinned_first: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesame_types::v1::{DefaultApp, LaunchApp};

    fn identifiers(names: &[&str]) -> Vec<Identifier> {
        names.iter().map(|name| name.parse().unwrap()).collect()
    }

    /// `tags` as the configuration spells them.
    fn spelled(tags: &[LaunchTag]) -> Vec<String> {
        tags.iter().map(ToString::to_string).collect()
    }

    /// `config` completed from the given role and launch resolutions.
    fn completed(config: &WmConfig, roles: &[DefaultApp], launches: &[LaunchApp]) -> WmConfig {
        config.with_resolved(&ResolvedApps {
            roles: roles.to_vec(),
            launches: launches.to_vec(),
        })
    }

    #[test]
    fn launch_profile_deserializes_from_toml() {
        let toml_str = r#"
            env = { RUST_LOG = "debug", CARGO_HOME = "/workspace/.cargo" }
            secrets = ["github-token", "crates-io-token"]
            devshell = "/workspace/myproject#rust"
        "#;
        let lp: LaunchProfile = toml::from_str(toml_str).unwrap();
        assert_eq!(lp.env["RUST_LOG"], "debug");
        assert_eq!(lp.secrets, vec!["github-token", "crates-io-token"]);
        assert_eq!(lp.devshell.as_deref(), Some("/workspace/myproject#rust"));
    }

    #[test]
    fn launch_profile_defaults_empty() {
        let lp = LaunchProfile::default();
        assert!(lp.env.is_empty());
        assert_eq!(lp.secrets.len(), 0);
        assert!(lp.devshell.is_none());
    }

    #[test]
    fn wm_key_binding_with_tags() {
        let toml_str = r#"
            apps = ["ghostty"]
            launch = "ghostty"
            tags = ["dev-rust", "work:ai-tools"]
        "#;
        let kb: WmKeyBinding = toml::from_str(toml_str).unwrap();
        assert_eq!(spelled(&kb.tags), ["dev-rust", "work:ai-tools"]);
        assert_eq!(kb.tags[1].profile.as_deref(), Some("work"));
        let written = toml::to_string(&kb).unwrap();
        assert_eq!(toml::from_str::<WmKeyBinding>(&written).unwrap(), kb);
    }

    /// A launch name and a tag are refused where the file is read, in a
    /// whole binding and in a layer, and what they hold is not repeated.
    #[test]
    fn a_launch_name_and_a_tag_are_checked_where_they_are_read() {
        for field in [
            "launch = \"private\\nmarker\"",
            "tags = [\"\"]",
            "tags = [\"dev\", \"-private:marker\"]",
            "tags = [\"private:\"]",
        ] {
            let layer = format!("[key_bindings.g]\n{field}\n");
            for error in [
                toml::from_str::<WmKeyBinding>(field).unwrap_err(),
                toml::from_str::<WmConfig>(&layer).unwrap_err(),
            ] {
                assert!(!error.message().contains("private"), "{}", error.message());
            }
        }
    }

    #[test]
    fn wm_key_binding_without_tags_defaults_empty() {
        let toml_str = r#"
            apps = ["firefox"]
            launch = "firefox"
        "#;
        let kb: WmKeyBinding = toml::from_str(toml_str).unwrap();
        assert_eq!(kb.tags, Vec::<LaunchTag>::new());
        assert_eq!(kb.role, None);
        assert!(kb.enabled, "a binding is enabled unless it says otherwise");
    }

    #[test]
    fn wm_key_binding_with_launch_args() {
        let toml_str = r#"
            apps = ["ghostty"]
            launch = "ghostty"
            launch_args = ["--working-directory=/workspace/user/github.com/org/repo"]
        "#;
        let kb: WmKeyBinding = toml::from_str(toml_str).unwrap();
        assert_eq!(
            kb.launch_args,
            [Text::from(
                "--working-directory=/workspace/user/github.com/org/repo"
            )]
        );
    }

    #[test]
    fn a_binding_names_its_role_by_kebab_case() {
        let kb: WmKeyBinding = toml::from_str("role = \"text-editor\"\n").unwrap();
        assert_eq!(kb.role, Some(AppRole::TextEditor));
        let error = toml::from_str::<WmKeyBinding>("role = \"editor\"\n")
            .unwrap_err()
            .to_string();
        assert!(error.contains("none"));
        for role in AppRole::ALL {
            assert!(error.contains(role.name()));
            let field = format!("role = \"{role}\"");
            let binding: WmKeyBinding = toml::from_str(&field).unwrap();
            assert_eq!(binding.role, Some(role));
            assert!(toml::to_string(&binding).unwrap().contains(&field));
            assert_eq!(
                bindings(&format!("[key_bindings.w]\n{field}"))["w"].role,
                Some(role)
            );
        }
    }

    /// The clearing values read as no role and no launch, and a binding
    /// without them is written with them, so it reads back the same.
    #[test]
    fn none_and_an_empty_launch_clear_and_round_trip() {
        let kb: WmKeyBinding =
            toml::from_str("apps = [\"foot\"]\nrole = \"none\"\nlaunch = \"\"\n").unwrap();
        assert_eq!((kb.role, kb.launch_name()), (None, None));
        let written = toml::to_string(&kb).unwrap();
        assert!(
            written.contains("role = \"none\"") && written.contains("launch = \"\""),
            "{written}"
        );
        assert_eq!(toml::from_str::<WmKeyBinding>(&written).unwrap(), kb);
    }

    #[test]
    fn launch_profile_with_cwd() {
        let toml_str = r#"
            env = { RUST_LOG = "debug" }
            secrets = ["github-token"]
            cwd = "/workspace/alice/github.com/org/repo"
        "#;
        let lp: LaunchProfile = toml::from_str(toml_str).unwrap();
        assert_eq!(
            lp.cwd.as_deref(),
            Some("/workspace/alice/github.com/org/repo")
        );
    }

    #[test]
    fn every_role_has_one_default_key() {
        let bindings = default_key_bindings();
        for role in AppRole::ALL {
            let keys: Vec<&String> = bindings
                .iter()
                .filter(|(_, binding)| binding.role == Some(role))
                .map(|(key, _)| key)
                .collect();
            assert_eq!(keys.len(), 1, "{role}: {keys:?}");
        }
        assert!(bindings.keys().all(|key| key.chars().count() == 1));
    }

    /// The bindings of a `wm` table's `text` over the compiled defaults.
    fn bindings(text: &str) -> BTreeMap<String, WmKeyBinding> {
        toml::from_str::<WmConfig>(text).unwrap().key_bindings
    }

    #[test]
    fn a_wm_table_keeps_the_defaults_and_a_configured_field_replaces_one() {
        let defaults = default_key_bindings();
        assert_eq!(bindings("show_title = false\n"), defaults);
        let configured = bindings("[key_bindings.v]\napps = [\"vivaldi\"]\nlaunch = \"vivaldi\"\n");
        assert_eq!(configured.len(), defaults.len());
        assert_eq!(configured["v"].apps, ["vivaldi"]);
        assert_eq!(configured["v"].launch_name(), Some("vivaldi"));
        assert_eq!(configured["t"], defaults["t"]);
    }

    /// A field a configuration leaves out keeps its compiled value: `w`
    /// launched with Firefox still follows the web-browser role.
    #[test]
    fn a_configured_binding_keeps_the_compiled_fields_it_leaves_out() {
        let w = &bindings("[key_bindings.w]\nlaunch = \"firefox\"\n")["w"];
        assert_eq!(w.role, Some(AppRole::WebBrowser));
        assert_eq!(w.launch_name(), Some("firefox"));
        let g = &bindings("[key_bindings.g]\ntags = [\"dev\"]\n")["g"];
        assert_eq!(g.apps, ["ghostty", "com.mitchellh.ghostty"]);
        assert_eq!(g.launch_name(), Some("ghostty"));
        assert_eq!(spelled(&g.tags), ["dev"]);
        assert_eq!(
            bindings("[key_bindings.t]\n")["t"],
            default_key_bindings()["t"],
            "an empty table changes nothing"
        );
    }

    #[test]
    fn a_configuration_clears_compiled_fields_and_turns_keys_off() {
        let configured = bindings(
            "[key_bindings.w]\nrole = \"none\"\napps = [\"firefox\"]\nlaunch = \"firefox\"\n\
             [key_bindings.g]\nlaunch = \"\"\n\
             [key_bindings.p]\nenabled = false\n\
             [key_bindings.z]\napps = [\"zed\"]\nlaunch = \"zed-editor\"\n",
        );
        assert_eq!(configured["w"].role, None, "w is Firefox, not the role");
        assert_eq!(configured["g"].launch, None, "g focuses Ghostty only");
        assert!(!configured["p"].enabled);
        assert_eq!(configured["p"].role, Some(AppRole::Video));
        let z = &configured["z"];
        assert!(z.enabled, "a new key starts from an enabled empty binding");
        assert_eq!((z.role, z.launch_name()), (None, Some("zed-editor")));
    }

    fn app(role: AppRole, entry_id: &str, window_app_ids: &[&str]) -> DefaultApp {
        DefaultApp {
            role,
            entry_id: entry_id.parse().unwrap(),
            window_app_ids: identifiers(window_app_ids),
        }
    }

    #[test]
    fn role_bindings_take_the_desktops_application() {
        let config = completed(
            &WmConfig::default(),
            &[
                app(
                    AppRole::WebBrowser,
                    "com.microsoft.Edge",
                    &["com.microsoft.Edge", "microsoft-edge"],
                ),
                app(
                    AppRole::Music,
                    "com.system76.CosmicPlayer",
                    &["com.system76.CosmicPlayer"],
                ),
            ],
            &[],
        );
        let browser = &config.key_bindings["w"];
        assert_eq!(browser.apps, ["com.microsoft.Edge", "microsoft-edge"]);
        assert_eq!(browser.launch_name(), Some("com.microsoft.Edge"));
        let music = &config.key_bindings["u"];
        assert_eq!(music.apps, ["spotify", "com.system76.CosmicPlayer"]);
        assert_eq!(music.launch_name(), Some("com.system76.CosmicPlayer"));
        assert_eq!(
            config.key_bindings["t"],
            WmConfig::default().key_bindings["t"],
            "a role without an application stays as configured"
        );
    }

    #[test]
    fn a_configured_launch_wins_over_the_role() {
        let mut config = WmConfig::default();
        config.key_bindings.insert(
            "t".into(),
            WmKeyBinding {
                apps: vec!["Com.Mitchellh.Ghostty".into()],
                launch: Some("ghostty".parse().unwrap()),
                role: Some(AppRole::Terminal),
                ..WmKeyBinding::default()
            },
        );
        let config = completed(
            &config,
            &[app(
                AppRole::Terminal,
                "com.mitchellh.ghostty",
                &["com.mitchellh.ghostty"],
            )],
            &[],
        );
        let terminal = &config.key_bindings["t"];
        assert_eq!(terminal.launch_name(), Some("ghostty"));
        assert_eq!(
            terminal.apps,
            ["Com.Mitchellh.Ghostty"],
            "an id already a pattern, ignoring case, is not repeated"
        );
    }

    #[test]
    fn a_disabled_role_binding_takes_no_application() {
        let mut config = WmConfig::default();
        config.key_bindings.get_mut("w").unwrap().enabled = false;
        let config = completed(
            &config,
            &[app(
                AppRole::WebBrowser,
                "com.microsoft.Edge",
                &["com.microsoft.Edge"],
            )],
            &[],
        );
        assert_eq!(config.key_bindings["w"], {
            let mut w = default_key_bindings()["w"].clone();
            w.enabled = false;
            w
        });
    }

    fn launched(name: &str, entry_id: &str, window_app_ids: &[&str]) -> LaunchApp {
        LaunchApp {
            name: name.parse().unwrap(),
            entry_id: entry_id.parse().unwrap(),
            window_app_ids: identifiers(window_app_ids),
        }
    }

    /// A key that launches an application covers that application's
    /// windows under whatever ids its packaging reports, without the
    /// configuration listing them: the snap's window class, the Flatpak's
    /// id. A turned-off key takes none, and its launch name is not asked
    /// about.
    #[test]
    fn a_launch_binding_takes_its_applications_window_ids() {
        let mut config = WmConfig::default();
        config.key_bindings.insert(
            "c".into(),
            WmKeyBinding {
                apps: vec!["Chromium".into()],
                launch: Some("chromium".parse().unwrap()),
                ..WmKeyBinding::default()
            },
        );
        config.key_bindings.get_mut("s").unwrap().enabled = false;
        let names = config.launch_names();
        let names: Vec<&str> = names.iter().map(Identifier::as_str).collect();
        assert!(!names.contains(&"slack"), "s is off: {names:?}");
        assert_eq!(
            names.iter().filter(|&&name| name == "chromium").count(),
            1,
            "each name once"
        );
        let completed = completed(
            &config,
            &[],
            &[
                launched(
                    "chromium",
                    "chromium_chromium",
                    &["chromium_chromium", "chromium"],
                ),
                launched("slack", "com.slack.Slack", &["com.slack.Slack"]),
            ],
        );
        assert_eq!(
            completed.key_bindings["c"].apps,
            ["Chromium", "chromium_chromium"],
            "the class is already a pattern, ignoring case; the snap's ID joins"
        );
        assert_eq!(
            completed.key_bindings["c"].launch_name(),
            Some("chromium"),
            "the launch name stays as configured"
        );
        assert_eq!(completed.key_bindings["s"], config.key_bindings["s"]);
        assert_eq!(
            completed.key_bindings["g"], config.key_bindings["g"],
            "a launch name the launcher resolved nothing for stays as configured"
        );
    }

    /// The compiled `v` names VS Code through its ID, class, or program.
    #[test]
    fn the_compiled_code_binding_launches_by_program_name() {
        assert_eq!(default_key_bindings()["v"].launch_name(), Some("code"));
    }
}
