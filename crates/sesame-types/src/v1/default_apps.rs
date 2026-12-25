//! Desktop application roles: what a desktop names a default application
//! for, independent of how a platform records its defaults (XDG MIME
//! associations on Linux, Launch Services on macOS, file and protocol
//! associations on Windows).

use serde::{Deserialize, Serialize};
use std::fmt;

/// A user-facing application role a desktop holds a default for.
/// Wire variants: 0 `WebBrowser`, 1 `Files`, 2 `Mail`, 3 `Music`, 4 `Video`,
/// 5 `Photos`, 6 `Calendar`, 7 `Terminal`, 8 `TextEditor`, 9 `AppStore`,
/// 10 `Settings`, 11 `SystemMonitor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum AppRole {
    WebBrowser = 0,
    Files = 1,
    Mail = 2,
    Music = 3,
    Video = 4,
    Photos = 5,
    Calendar = 6,
    Terminal = 7,
    TextEditor = 8,
    AppStore = 9,
    Settings = 10,
    SystemMonitor = 11,
}

configuration_names!(AppRole {
    WebBrowser => "web-browser",
    Files => "files",
    Mail => "mail",
    Music => "music",
    Video => "video",
    Photos => "photos",
    Calendar => "calendar",
    Terminal => "terminal",
    TextEditor => "text-editor",
    AppStore => "app-store",
    Settings => "settings",
    SystemMonitor => "system-monitor",
});

impl fmt::Display for AppRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The application a role resolves to on this desktop: the entry that
/// launches it and the window app ids its windows carry.
/// Wire keys: 0 `role`, 1 `entry_id`, 2 `window_app_ids` (desktop identifiers).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultApp {
    pub role: AppRole,
    /// The launch entry (the desktop-file ID on Linux, without `.desktop`).
    #[serde(with = "super::exact::identifier")]
    pub entry_id: String,
    /// The app ids the application's windows report: the entry id and, when
    /// the entry declares another, its window class.
    #[serde(with = "super::exact::identifier::list")]
    pub window_app_ids: Vec<String>,
}

/// What sesame-daemon-launcher resolves for a requester's key bindings
/// (`LaunchDefaultAppsResponse`): the one form the answer has on the bus
/// and at its consumer.
/// Wire keys: 0 `roles`, 1 `launches`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    fn configuration_names_are_distinct_from_wire_variants() {
        for role in AppRole::ALL {
            let serialized = serde_json::to_string(&role).unwrap();
            assert_ne!(serialized, format!("\"{}\"", role.name()));
            assert_eq!(
                AppRole::ALL
                    .iter()
                    .filter(|r| r.name() == role.name())
                    .count(),
                1
            );
            assert_eq!(role.to_string(), role.name());
            assert_eq!(AppRole::named(role.name()), Some(role));
            assert_eq!(AppRole::named(serialized.trim_matches('"')), None);
        }
    }
}
