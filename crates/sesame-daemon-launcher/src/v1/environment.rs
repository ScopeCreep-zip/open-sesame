//! A launched application's environment: the one place it is decided.
//!
//! An application starts as a transient service of the user's service
//! manager (`crate::v1::spawn`), so its environment is the manager's (the
//! session's, imported by the desktop, with nothing of the launcher) with
//! the launch's changes:
//!
//! - removed: another launch's activation, which the session may have
//!   imported (`XDG_ACTIVATION_TOKEN`, `DESKTOP_STARTUP_ID`,
//!   `GIO_LAUNCHED_DESKTOP_FILE*`);
//! - set, later ones over earlier ones: the selected GPU's variables, the
//!   launch profiles' variables and secrets, the activation token
//!   (`XDG_ACTIVATION_TOKEN` and `DESKTOP_STARTUP_ID`),
//!   `GIO_LAUNCHED_DESKTOP_FILE`, and last `SESAME_PROFILE`,
//!   `SESAME_APP_ID` and `SESAME_SOCKET`, which no launch profile can set.
//!
//! `GIO_LAUNCHED_DESKTOP_FILE_PID` is the launched process's own id, set by
//! the process itself (`crate::v1::spawn::run_helper`).
//!
//! The activation token belongs to the process that creates the window.
//! For an entry run in a terminal that is the terminal: the terminal's
//! process is set the token alone ([`activation`]) and the application
//! inside it none.

use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// The variables that carry an activation token to the process creating
/// the window: the Wayland one and the X11 startup-notification one.
pub const ACTIVATION: [&str; 2] = ["XDG_ACTIVATION_TOKEN", "DESKTOP_STARTUP_ID"];

/// Variables removed by name: another launch's activation.
pub const REMOVED: &[&str] = &ACTIVATION;

/// Variables removed by name prefix.
pub const REMOVED_PREFIXES: &[&str] = &["GIO_LAUNCHED_DESKTOP_FILE"];

/// Whether a launch removes variable `name` from the manager's
/// environment.
#[must_use]
pub fn removes(name: &str) -> bool {
    REMOVED.contains(&name)
        || REMOVED_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

/// What one launch sets. It holds secret values and has no `Debug`.
pub struct Launch<'a> {
    /// The `xdg_activation_v1` token for the application's first window.
    pub activation_token: Option<&'a str>,
    /// The launched entry's file (`GIO_LAUNCHED_DESKTOP_FILE`).
    pub desktop_file: &'a str,
    /// The selected GPU's variables (`PrefersNonDefaultGPU`).
    pub gpu: &'a [(String, String)],
    /// The composed launch profiles' variables and secrets.
    pub profile_env: &'a BTreeMap<String, Zeroizing<String>>,
    /// `SESAME_PROFILE`, `SESAME_APP_ID`, `SESAME_SOCKET`.
    pub sesame_profile: &'a str,
    pub sesame_app_id: &'a str,
    pub sesame_socket: &'a str,
}

/// The variables that carry activation `token` to the process creating
/// the window ([`ACTIVATION`]); none without a token.
#[must_use]
pub fn activation(token: Option<&str>) -> BTreeMap<String, Zeroizing<String>> {
    token
        .into_iter()
        .flat_map(|token| {
            ACTIVATION.map(|name| (name.to_owned(), Zeroizing::new(token.to_owned())))
        })
        .collect()
}

/// The variables `launch` sets, each once: the last value given for a name
/// (see the module documentation for the order).
#[must_use]
pub fn set(launch: &Launch<'_>) -> BTreeMap<String, Zeroizing<String>> {
    let mut set: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
    let mut put = |name: &str, value: &str| {
        set.insert(name.to_owned(), Zeroizing::new(value.to_owned()));
    };
    for (name, value) in launch.gpu {
        put(name, value);
    }
    for (name, value) in launch.profile_env {
        put(name, value);
    }
    for (name, value) in activation(launch.activation_token) {
        put(&name, &value);
    }
    put("GIO_LAUNCHED_DESKTOP_FILE", launch.desktop_file);
    put("SESAME_PROFILE", launch.sesame_profile);
    put("SESAME_APP_ID", launch.sesame_app_id);
    put("SESAME_SOCKET", launch.sesame_socket);
    set
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_another_launchs_activation_is_removed() {
        for kept in ["WAYLAND_DISPLAY", "PATH", "LD_PRELOAD", "DESKTOP_SESSION"] {
            assert!(!removes(kept), "{kept}");
        }
        for gone in [
            "XDG_ACTIVATION_TOKEN",
            "DESKTOP_STARTUP_ID",
            "GIO_LAUNCHED_DESKTOP_FILE",
            "GIO_LAUNCHED_DESKTOP_FILE_PID",
        ] {
            assert!(removes(gone), "{gone}");
        }
    }

    #[test]
    fn a_launch_sets_its_variables_with_sesame_ones_last() {
        let profile: BTreeMap<String, Zeroizing<String>> = [
            ("EDITOR", "hx"),
            ("SESAME_PROFILE", "spoofed"),
            ("DRI_PRIME", "0"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), Zeroizing::new(v.to_owned())))
        .collect();
        let gpu = [("DRI_PRIME".to_owned(), "1".to_owned())];
        let set = set(&Launch {
            activation_token: Some("tok"),
            desktop_file: "/usr/share/applications/steam.desktop",
            gpu: &gpu,
            profile_env: &profile,
            sesame_profile: "work",
            sesame_app_id: "steam",
            sesame_socket: "/run/bus.sock",
        });
        let get = |name: &str| set.get(name).map(|v| v.as_str());
        assert_eq!(get("XDG_ACTIVATION_TOKEN"), Some("tok"));
        assert_eq!(get("DESKTOP_STARTUP_ID"), Some("tok"));
        assert_eq!(
            get("GIO_LAUNCHED_DESKTOP_FILE"),
            Some("/usr/share/applications/steam.desktop")
        );
        assert_eq!(get("EDITOR"), Some("hx"));
        assert_eq!(
            get("DRI_PRIME"),
            Some("0"),
            "a launch profile overrides the GPU"
        );
        assert_eq!(get("SESAME_PROFILE"), Some("work"));
        assert_eq!(get("SESAME_APP_ID"), Some("steam"));
    }
}
