//! Desktop application roles: what a desktop names a default application
//! for, independent of how a platform records its defaults (XDG MIME
//! associations on Linux, Launch Services on macOS, file and protocol
//! associations on Windows).

use serde::{Deserialize, Serialize};
use std::fmt;

/// A user-facing application role a desktop holds a default for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AppRole {
    WebBrowser,
    Files,
    Mail,
    Music,
    Video,
    Photos,
    Calendar,
    Terminal,
    TextEditor,
    AppStore,
    Settings,
    SystemMonitor,
}

impl AppRole {
    /// Every role, in declaration order.
    pub const ALL: [Self; 12] = [
        Self::WebBrowser,
        Self::Files,
        Self::Mail,
        Self::Music,
        Self::Video,
        Self::Photos,
        Self::Calendar,
        Self::Terminal,
        Self::TextEditor,
        Self::AppStore,
        Self::Settings,
        Self::SystemMonitor,
    ];

    /// The role's configuration name (`web-browser`, `text-editor`, ...).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::WebBrowser => "web-browser",
            Self::Files => "files",
            Self::Mail => "mail",
            Self::Music => "music",
            Self::Video => "video",
            Self::Photos => "photos",
            Self::Calendar => "calendar",
            Self::Terminal => "terminal",
            Self::TextEditor => "text-editor",
            Self::AppStore => "app-store",
            Self::Settings => "settings",
            Self::SystemMonitor => "system-monitor",
        }
    }
}

impl fmt::Display for AppRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The application a role resolves to on this desktop: the entry that
/// launches it and the window app ids its windows carry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefaultApp {
    pub role: AppRole,
    /// The launch entry (the desktop-file ID on Linux, without `.desktop`).
    pub entry_id: String,
    /// The app ids the application's windows report: the entry id and, when
    /// the entry declares another, its window class.
    pub window_app_ids: Vec<String>,
}

/// What sesame-daemon-launcher resolves for a requester's key bindings
/// (`LaunchDefaultAppsResponse`): the one form the answer has on the bus
/// and at its consumer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedApps {
    /// The application of each desktop role that resolves to an installed
    /// one; a role without one is absent.
    pub roles: Vec<DefaultApp>,
    /// The application of each launch name that resolves to one entry; a
    /// name that resolves to none, or to several, is absent.
    pub launches: Vec<super::rpc::LaunchApp>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_names_are_their_serialized_form() {
        for role in AppRole::ALL {
            let serialized = serde_json::to_string(&role).unwrap();
            assert_eq!(serialized, format!("\"{}\"", role.name()));
            assert_eq!(role.to_string(), role.name());
        }
    }
}
