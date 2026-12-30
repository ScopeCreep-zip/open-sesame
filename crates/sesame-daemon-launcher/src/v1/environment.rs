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
//! process is set the token alone ([`project`]) and the application
//! inside it none. Neither GPU nor profile settings supply a token when
//! the launch has none for that process.

use dcbor::bounded::decode::construction::in_place::CanonicalMap;
use dcbor::bounded::encoding::ByteSlice;
use sesame_types::v1::GuardedText;
use sesame_types::v1::secret_env::ACTIVATION_VARIABLES;
use std::collections::TryReserveError;

/// Only the composition owns the secret bytes. Both helper projections borrow
/// them, in the order and the form the launch document has: a value shows its
/// length alone.
pub type Variables<'a> = CanonicalMap<&'a str, ByteSlice<'a>>;

/// The launch profiles' variables, a secret among them.
pub type ProfileEnv = CanonicalMap<String, GuardedText>;

/// Variables removed by name prefix.
pub const REMOVED_PREFIXES: &[&str] = &["GIO_LAUNCHED_DESKTOP_FILE"];

/// Whether a launch removes variable `name` from the manager's
/// environment.
#[must_use]
pub fn removes(name: &str) -> bool {
    ACTIVATION_VARIABLES.contains(&name)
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
    pub profile_env: &'a ProfileEnv,
    /// `SESAME_PROFILE`, `SESAME_APP_ID`, `SESAME_SOCKET`.
    pub sesame_profile: &'a str,
    pub sesame_app_id: &'a str,
    pub sesame_socket: &'a str,
}

/// Both projections borrow the same launch. A devshell without a terminal
/// leaves activation with the application.
pub struct Projection<'a> {
    pub application: Variables<'a>,
    pub wrapper: Variables<'a>,
}

/// Assign activation to exactly the process that creates the window.
///
/// # Errors
/// Refuses the entire launch if either projection cannot be reserved.
pub fn project(
    mut launch: Launch<'_>,
    in_terminal: bool,
) -> Result<Projection<'_>, TryReserveError> {
    let mut wrapper = Variables::default();
    if in_terminal {
        bind_activation(&mut wrapper, launch.activation_token.take())?;
    }
    Ok(Projection {
        application: set(&launch)?,
        wrapper,
    })
}

fn bind_activation<'a>(
    variables: &mut Variables<'a>,
    token: Option<&'a str>,
) -> Result<(), TryReserveError> {
    if let Some(token) = token {
        variables.try_reserve(crate::v1::reservation(ACTIVATION_VARIABLES.len()))?;
        for name in ACTIVATION_VARIABLES {
            variables.insert(name, ByteSlice(token.as_bytes()))?;
        }
    } else {
        for name in ACTIVATION_VARIABLES {
            variables.remove(name);
        }
    }
    Ok(())
}

fn set<'a>(launch: &Launch<'a>) -> Result<Variables<'a>, TryReserveError> {
    let mut set = Variables::default();
    set.try_reserve(crate::v1::reservation(launch.gpu.len()))?;
    for (name, value) in launch.gpu {
        set.insert(name, ByteSlice(value.as_bytes()))?;
    }
    set.try_reserve(crate::v1::reservation(launch.profile_env.len()))?;
    for (name, value) in launch.profile_env.iter() {
        let value: &str = value.as_ref();
        set.insert(name, ByteSlice(value.as_bytes()))?;
    }
    bind_activation(&mut set, launch.activation_token)?;
    let fixed = [
        ("GIO_LAUNCHED_DESKTOP_FILE", launch.desktop_file),
        ("SESAME_PROFILE", launch.sesame_profile),
        ("SESAME_APP_ID", launch.sesame_app_id),
        ("SESAME_SOCKET", launch.sesame_socket),
    ];
    set.try_reserve(crate::v1::reservation(fixed.len()))?;
    for (name, value) in fixed {
        set.insert(name, ByteSlice(value.as_bytes()))?;
    }
    Ok(set)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The value a launch sets `name` to.
    fn value<'a>(variables: &Variables<'a>, name: &str) -> Option<&'a str> {
        let ByteSlice(value) = variables.get(name)?;
        Some(std::str::from_utf8(value).unwrap())
    }

    #[test]
    fn diagnostics_never_show_a_variables_value() {
        let mut profile = ProfileEnv::default();
        profile
            .insert("API_TOKEN".into(), "private".try_into().unwrap())
            .unwrap();
        let mut variables = Variables::default();
        variables
            .insert("API_TOKEN", ByteSlice(b"private"))
            .unwrap();
        for shown in [format!("{profile:#?}"), format!("{variables:#?}")] {
            assert!(!shown.contains("private"), "{shown}");
            assert!(!shown.contains(&b'p'.to_string()), "{shown}");
        }
    }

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
    fn absent_activation_clears_both_lower_layers_without_changing_the_profile() {
        let mut profile = ProfileEnv::default();
        profile
            .insert("XDG_ACTIVATION_TOKEN".into(), "stale".try_into().unwrap())
            .unwrap();
        let gpu = [("DESKTOP_STARTUP_ID".into(), "stale".into())];
        let mut launch = Launch {
            activation_token: None,
            desktop_file: "/app.desktop",
            gpu: &gpu,
            profile_env: &profile,
            sesame_profile: "work",
            sesame_app_id: "app",
            sesame_socket: "/run/bus.sock",
        };
        launch.activation_token = Some("direct");
        let direct = set(&launch).unwrap();
        launch.activation_token = Some("terminal");
        let projected = project(launch, true).unwrap();
        for name in ["XDG_ACTIVATION_TOKEN", "DESKTOP_STARTUP_ID"] {
            assert_eq!(value(&projected.application, name), None);
            assert_eq!(value(&projected.wrapper, name), Some("terminal"));
            assert_eq!(value(&direct, name), Some("direct"));
        }
        assert_eq!(*profile.get("XDG_ACTIVATION_TOKEN").unwrap(), "stale");
    }

    #[test]
    fn a_launch_sets_its_variables_with_sesame_ones_last() {
        let mut profile = ProfileEnv::default();
        for (key, value) in [
            ("EDITOR", "hx"),
            ("SESAME_PROFILE", "spoofed"),
            ("DRI_PRIME", "0"),
            ("XDG_ACTIVATION_TOKEN", "spoofed"),
        ] {
            profile
                .insert(key.into(), value.try_into().unwrap())
                .unwrap();
        }
        let gpu = [("DRI_PRIME".to_owned(), "1".to_owned())];
        let launch = Launch {
            activation_token: Some("tok"),
            desktop_file: "/usr/share/applications/steam.desktop",
            gpu: &gpu,
            profile_env: &profile,
            sesame_profile: "work",
            sesame_app_id: "steam",
            sesame_socket: "/run/bus.sock",
        };
        let editor = || {
            let held: &str = profile.get("EDITOR").unwrap().as_ref();
            held.as_ptr()
        };
        let original = editor();
        for before in 0..4 {
            crate::v1::REFUSE_AFTER.set(Some(before));
            assert!(set(&launch).is_err());
            assert_eq!(crate::v1::REFUSE_AFTER.get(), None);
            assert_eq!(editor(), original);
        }
        let set = set(&launch).unwrap();
        let get = |name: &str| value(&set, name);
        assert_eq!(get("EDITOR").unwrap().as_ptr(), original);
        let mut wrapper = Variables::default();
        crate::v1::REFUSE_AFTER.set(Some(0));
        assert!(bind_activation(&mut wrapper, Some("outer")).is_err());
        assert!(wrapper.is_empty());
        bind_activation(&mut wrapper, Some("outer")).unwrap();
        assert_eq!(wrapper.iter().len(), 2);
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
