//! What a service manager's namespaces give a process, as the process
//! observes it.
//!
//! A service manager applies `ProtectSystem=`, `ProtectHome=`,
//! `InaccessiblePaths=` and `PrivateNetwork=` in namespaces it makes for
//! a unit. A user's makes them in a user namespace that user owns, and
//! where it cannot make one it starts the unit without the setting and
//! reports nothing to it (systemd `src/core/exec-invoke.c`,
//! `exec_needs_cap_sys_admin`, `apply_mount_namespace`). Each protection
//! is therefore read by its effect, whatever the unit states, as
//! systemd's own test of a user manager's units reads it
//! (`test/units/TEST-43-PRIVATEUSER-UNPRIV.sh`).
//!
//! The reads open paths and ask a descriptor's file system status
//! (`open` or `openat`, `fstatfs`, `statx`, `read`). A daemon makes them
//! before its sandbox: no capability's system call table lists them for
//! this.

use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags, StatVfsMountFlags};
use sesame_types::v1::UnitProtection;

/// Where each protection's effect is read.
#[derive(Debug, Clone, Copy)]
pub struct Places<'a> {
    /// The root of the file system hierarchy: `ProtectSystem=strict`
    /// leaves its mount read-only.
    pub root: &'a Path,
    /// The account's home directory: `ProtectHome=read-only` leaves its
    /// mount read-only. `None` when the account database names none.
    pub home: Option<&'a Path>,
    /// The session D-Bus socket: `InaccessiblePaths=` mounts an inode of
    /// mode 0 over it. `None` when the session names no runtime directory.
    pub session_bus: Option<&'a Path>,
    /// The process's network interfaces (`/proc/self/net/dev`):
    /// `PrivateNetwork=yes` leaves the loopback alone. `None` where no
    /// process file system is known.
    pub interfaces: Option<&'a Path>,
}

/// An effect that is not read.
#[derive(Debug, thiserror::Error)]
pub enum ObserveError {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{0} is not known: its effect has no place to be read at")]
    Unnamed(&'static str),
}

/// Whether the mount `path` is on is read-only: `ST_RDONLY` of the
/// descriptor's file system status, as systemd's `fd_is_read_only_fs`
/// reads it (`src/basic/stat-util.c`). The kernel sets it for a read-only
/// mount and for a read-only file system (`fs/statfs.c`,
/// `calculate_f_flags`).
fn read_only(path: &Path) -> Result<bool, ObserveError> {
    let failed = |source: rustix::io::Errno| ObserveError::Io {
        path: path.to_path_buf(),
        source: source.into(),
    };
    let opened =
        rustix::fs::open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).map_err(failed)?;
    let status = rustix::fs::fstatvfs(&opened).map_err(failed)?;
    Ok(status.f_flag.contains(StatVfsMountFlags::RDONLY))
}

/// Whether the socket at `path` is out of reach: an inode of mode 0 is in
/// its place (systemd `src/shared/dev-setup.c`, `make_inaccessible_nodes`),
/// or nothing is.
fn out_of_reach(path: &Path) -> Result<bool, ObserveError> {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Mode::from_raw_mode(metadata.permissions().mode()).is_empty()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(source) => Err(ObserveError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// The interfaces the kernel creates in every network namespace where
/// their modules are loaded, beside the loopback: the fallback tunnels.
const FALLBACK_TUNNELS: [&str; 9] = [
    "erspan0", "gre0", "gretap0", "ip_vti0", "ip6_vti0", "ip6gre0", "ip6tnl0", "sit0", "tunl0",
];

/// Whether `interfaces`, the text of `/proc/<pid>/net/dev`, names the
/// loopback interface and no other but the fallback tunnels. Its first
/// two lines are headings; each line after is `<name>: <counters>`.
fn loopback_alone(interfaces: &str) -> bool {
    let mut names = interfaces
        .lines()
        .skip(2)
        .filter_map(|line| line.split_once(':'))
        .map(|(name, _)| name.trim())
        .peekable();
    names.peek().is_some() && names.all(|name| name == "lo" || FALLBACK_TUNNELS.contains(&name))
}

/// Whether `protection` is in effect in this process, read at `places`.
///
/// # Errors
///
/// [`ObserveError`]: the place its effect is read at is not read.
pub fn in_effect(protection: UnitProtection, places: &Places<'_>) -> Result<bool, ObserveError> {
    match protection {
        UnitProtection::System => read_only(places.root),
        UnitProtection::Home => read_only(
            places
                .home
                .ok_or(ObserveError::Unnamed("the account's home directory"))?,
        ),
        UnitProtection::SessionBus => out_of_reach(
            places
                .session_bus
                .ok_or(ObserveError::Unnamed("the session's runtime directory"))?,
        ),
        UnitProtection::Network => {
            let path = places
                .interfaces
                .ok_or(ObserveError::Unnamed("the process file system"))?;
            std::fs::read_to_string(path)
                .map(|interfaces| loopback_alone(&interfaces))
                .map_err(|source| ObserveError::Io {
                    path: path.to_path_buf(),
                    source,
                })
        }
    }
}

/// The protections of `stated` that are not in effect in this process, in
/// `stated`'s order. One whose effect is not read is not in effect, and
/// is logged as a warning with why.
#[must_use]
pub fn unenforced(stated: &[UnitProtection], places: &Places<'_>) -> Vec<UnitProtection> {
    stated
        .iter()
        .copied()
        .filter(|protection| match in_effect(*protection, places) {
            Ok(in_effect) => !in_effect,
            Err(error) => {
                tracing::warn!(
                    %protection,
                    %error,
                    "a protection of the unit is not read: reported not in effect"
                );
                true
            }
        })
        .collect()
}

/// The process runs without unit protections its floor names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BelowFloor {
    /// The protections of the floor that are not in effect, in the
    /// protections' own order.
    pub unmet: Vec<UnitProtection>,
}

impl std::fmt::Display for BelowFloor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the process runs without namespace protections the floor names \
             ([global.sandbox] require_unit): {}; the system's service manager builds them \
             for a unit that states them, and a user's builds them only in a user namespace \
             that user owns",
            UnitProtection::describe(&self.unmet)
        )
    }
}

impl std::error::Error for BelowFloor {}

/// Hold a process running without `unenforced` to `floor`.
///
/// # Errors
///
/// [`BelowFloor`] when `floor` names a protection of `unenforced`.
pub fn hold_to_floor(
    floor: &[UnitProtection],
    unenforced: &[UnitProtection],
) -> Result<(), BelowFloor> {
    let unmet = sesame_types::v1::below_floor(floor, unenforced);
    if unmet.is_empty() {
        Ok(())
    } else {
        Err(BelowFloor { unmet })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use UnitProtection::{Home, Network, SessionBus, System};

    /// A scratch directory with an interface list of `names`.
    fn scratch(names: &[&str]) -> (tempfile::TempDir, PathBuf, PathBuf) {
        use std::fmt::Write as _;
        let root = tempfile::tempdir().unwrap();
        let interfaces = root.path().join("dev");
        let mut text =
            "Inter-|   Receive  |  Transmit\n face |bytes packets|bytes packets\n".to_owned();
        for name in names {
            writeln!(text, "{name:>6}: 0 0 0 0").unwrap();
        }
        std::fs::write(&interfaces, text).unwrap();
        let bus = root.path().join("bus");
        (root, bus, interfaces)
    }

    /// A namespace holds the loopback alone when its list names `lo` and,
    /// beside it, only the fallback tunnels; a list that names no
    /// interface is no namespace read.
    #[test]
    fn a_namespace_holds_the_loopback_alone_or_the_hosts_interfaces() {
        for (names, alone) in [
            (&["lo"][..], true),
            (&["lo", "sit0", "ip6tnl0"], true),
            (&["lo", "eth0"], false),
            (&["lo", "wlo1", "docker0"], false),
            (&[], false),
        ] {
            let (root, bus, interfaces) = scratch(names);
            let places = Places {
                root: root.path(),
                home: None,
                session_bus: Some(&bus),
                interfaces: Some(&interfaces),
            };
            assert_eq!(in_effect(Network, &places).unwrap(), alone, "{names:?}");
        }
        assert!(!loopback_alone(""));
    }

    /// The session bus is out of reach where nothing is at its path or an
    /// inode of mode 0 is, and within reach otherwise.
    #[test]
    fn the_session_bus_is_out_of_reach_by_absence_or_by_mode_zero() {
        use std::os::unix::fs::PermissionsExt;
        let (root, bus, interfaces) = scratch(&["lo"]);
        let places = Places {
            root: root.path(),
            home: None,
            session_bus: Some(&bus),
            interfaces: Some(&interfaces),
        };
        assert!(in_effect(SessionBus, &places).unwrap(), "nothing there");
        std::fs::write(&bus, b"").unwrap();
        std::fs::set_permissions(&bus, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(!in_effect(SessionBus, &places).unwrap(), "mode 0666");
        std::fs::set_permissions(&bus, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert!(in_effect(SessionBus, &places).unwrap(), "mode 0");
    }

    /// A directory this user writes in is on no read-only mount. A place
    /// that is not there and a place that is not named are not read, and
    /// each protection read at one is then reported not in effect.
    #[test]
    fn a_writable_mount_is_not_read_only_and_an_unread_effect_is_not_in_effect() {
        let (root, bus, interfaces) = scratch(&["lo", "eth0"]);
        let places = Places {
            root: root.path(),
            home: Some(root.path()),
            session_bus: Some(&bus),
            interfaces: Some(&interfaces),
        };
        assert!(!in_effect(System, &places).unwrap());
        assert!(!in_effect(Home, &places).unwrap());
        assert_eq!(
            unenforced(&[System, Home, SessionBus, Network], &places),
            [System, Home, Network]
        );
        let absent = root.path().join("absent");
        let not_there = Places {
            root: &absent,
            home: Some(&absent),
            session_bus: Some(&bus),
            interfaces: Some(&absent),
        };
        for protection in [System, Home, Network] {
            assert!(
                matches!(
                    in_effect(protection, &not_there),
                    Err(ObserveError::Io { .. })
                ),
                "{protection}"
            );
        }
        let unnamed = Places {
            root: root.path(),
            home: None,
            session_bus: None,
            interfaces: None,
        };
        for protection in [Home, SessionBus, Network] {
            assert!(
                matches!(
                    in_effect(protection, &unnamed),
                    Err(ObserveError::Unnamed(_))
                ),
                "{protection}"
            );
        }
        assert_eq!(
            unenforced(&[System, Home, SessionBus, Network], &unnamed),
            [System, Home, SessionBus, Network]
        );
    }

    /// The floor is met where it names nothing that is not in effect, and
    /// refused naming each protection it names that is not, its unit line
    /// and the host's controls.
    #[test]
    fn a_floor_is_met_or_refused_naming_what_is_not_in_effect() {
        assert_eq!(hold_to_floor(&[], &[System, Network]), Ok(()));
        assert_eq!(hold_to_floor(&[SessionBus], &[System, Network]), Ok(()));
        assert_eq!(hold_to_floor(&[System, Home], &[]), Ok(()));
        let refused = hold_to_floor(&[Network, Home, System], &[System, Network]).unwrap_err();
        assert_eq!(refused.unmet, [System, Network]);
        let said = refused.to_string();
        for named in [
            "require_unit",
            "PrivateNetwork=yes",
            "ProtectSystem=strict",
            "the system's service manager",
        ] {
            assert!(said.contains(named), "{named}: {said}");
        }
        assert!(!said.contains("ProtectHome"), "{said}");
    }
}
