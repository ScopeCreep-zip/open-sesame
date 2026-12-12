//! macOS installation of the helper's system artifacts.
//!
//! Run as root by the package's post-install step (and by uninstall).
//! Every artifact is derived from generated product identity and
//! written under descriptor-relative custody:
//!
//! ```text
//! state directory   MACOS_HELPER_STATE_DIR        0700 root   create_directory
//! helper plist      MACOS_HELPER_LAUNCHD_PLIST    0644 root   reconcile_file
//! mounter plist     MACOS_MOUNTER_LAUNCHD_PLIST   0644 root   reconcile_file
//! rights            every AuthorizationRight                  get→set→verify
//! launchd           bootstrap system/<helper>, system/<mounter>
//! ```
//!
//! Uninstall removes only these artifacts and never touches
//! `/workspace`, the APFS volume, the enrollment, or the journal
//! (`DestructionPolicy::PreserveData`).

use std::path::{Path, PathBuf};

use sesame_platform_macos::v1::authorization_db::{self, AuthorizationDbError, RightInstallation};
use sesame_platform_unix::v1::custody::{
    CustodyError, CustodyPolicy, ReconcileError, TrustedDirectory,
};
use sesame_product_identity::v1::MACOS_LAUNCH_DAEMONS_DIR;
use sesame_storage_macos::v1::boot::{self, LaunchctlError, ServiceRegistration};
use sesame_types::v1::{
    AuthorizationRight, HELPER_LAUNCHD_LABEL, HELPER_MACH_SERVICE, MACOS_HELPER_INSTALL_PATH,
    MACOS_HELPER_LAUNCHD_PLIST, MACOS_HELPER_STATE_DIR, MACOS_MOUNTER_INSTALL_PATH,
    MACOS_MOUNTER_LAUNCHD_PLIST, MOUNTER_LAUNCHD_LABEL,
};

/// Largest plist the installer will read back.
const MAX_PLIST_BYTES: u64 = 64 * 1024;

/// Installation failure. The first failing step is reported; earlier
/// steps are idempotent and safe to repeat.
#[derive(Debug, thiserror::Error)]
pub enum InstallError {
    #[error("installer must run as root (euid {0})")]
    NotRoot(u32),
    #[error(
        "{path} is not a root-owned 0755 regular file under directories only root writes: {source}"
    )]
    UnsafeBinary {
        path: PathBuf,
        #[source]
        source: CustodyError,
    },
    #[error(
        "helper {installed} is installed; this installer ({installing}) would replace it with an older version"
    )]
    Downgrade {
        installed: String,
        installing: &'static str,
    },
    #[error("custody: {0}")]
    Custody(#[from] CustodyError),
    #[error("authorization database: {0}")]
    AuthorizationDb(#[from] AuthorizationDbError),
    #[error("launchd: {0}")]
    Launchd(#[from] LaunchctlError),
    #[error("generated path {0} has no file name")]
    PathShape(&'static str),
}

/// Report of one installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallReport {
    pub state_directory: PathBuf,
    pub helper_plist_written: bool,
    pub mounter_plist_written: bool,
    /// Each right, in `AuthorizationRight::ALL` order, with what its
    /// installation did.
    pub rights: Vec<(AuthorizationRight, RightInstallation)>,
    pub helper_registered: bool,
    pub mounter_registered: bool,
}

fn require_root() -> Result<(), InstallError> {
    let euid = sesame_platform_unix::v1::process::effective_uid();
    if euid == 0 {
        Ok(())
    } else {
        Err(InstallError::NotRoot(euid))
    }
}

/// The policy of an installed privileged executable: root's, `0755`.
const EXECUTABLE: CustodyPolicy = CustodyPolicy {
    owner_uid: 0,
    directory_mode: 0o755,
    file_mode: 0o755,
    home: None,
};

/// The installed executable, verified on its opened descriptor (S1, A13):
/// a regular file, not a link, root-owned, mode `0755`, one link; every
/// directory above it root-owned and writable by no one else
/// (`TrustedDirectory::open_parent`). launchd runs it as root by its path
/// later, and only root can change what that path names: an
/// admin-writable binary or directory would be a local privilege
/// escalation (Mullvad `postinstall` floor).
fn require_binary(path: &'static str) -> Result<(), InstallError> {
    let path = Path::new(path);
    let parent = path
        .parent()
        .ok_or(InstallError::PathShape("executable path"))?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(InstallError::PathShape("executable path"))?;
    TrustedDirectory::open_parent(parent, EXECUTABLE)?
        .verify_file(name)
        .map_err(|error| InstallError::UnsafeBinary {
            path: path.to_path_buf(),
            source: error,
        })
}

/// Refuse to install over a newer helper: the version this installer
/// records is compared with the one recorded before (Blessed
/// `PrivilegedHelperManager.swift:53-54`: SMJobBless does not overwrite an
/// installed helper with a lower version). An equal version is the same
/// installation reconciled again.
fn record_version(state: &TrustedDirectory) -> Result<(), InstallError> {
    let installing = Version::parse(env!("CARGO_PKG_VERSION"))
        .ok_or(InstallError::PathShape("CARGO_PKG_VERSION"))?;
    let mut refused = None;
    state
        .reconcile_file::<CustodyError>(VERSION_FILE, MAX_VERSION_BYTES, |recorded| {
            if let Some(recorded) = recorded
                && let Some(installed) = std::str::from_utf8(recorded).ok().and_then(Version::parse)
                && installed > installing
            {
                refused = Some(installed);
                return Ok(None);
            }
            Ok(Some(env!("CARGO_PKG_VERSION").as_bytes().to_vec()))
        })
        .map_err(|error| match error {
            ReconcileError::Custody(error) | ReconcileError::Decide(error) => {
                InstallError::Custody(error)
            }
        })?;
    match refused {
        Some(installed) => Err(InstallError::Downgrade {
            installed: installed.to_string(),
            installing: env!("CARGO_PKG_VERSION"),
        }),
        None => Ok(()),
    }
}

/// The file in the helper's state directory that names the installed
/// version.
const VERSION_FILE: &str = "installed-version";
const MAX_VERSION_BYTES: u64 = 64;

/// `major.minor.patch`, compared numerically in that order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Version(u64, u64, u64);

impl Version {
    fn parse(text: &str) -> Option<Self> {
        let mut parts = text.trim().split('.');
        let version = Self(
            parts.next()?.parse().ok()?,
            parts.next()?.parse().ok()?,
            parts.next()?.parse().ok()?,
        );
        parts.next().is_none().then_some(version)
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}.{}.{}", self.0, self.1, self.2)
    }
}

fn plist_file_name(path: &'static str) -> Result<&'static str, InstallError> {
    Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(InstallError::PathShape(path))
}

fn state_directory() -> Result<TrustedDirectory, InstallError> {
    let state = Path::new(MACOS_HELPER_STATE_DIR);
    let parent = state
        .parent()
        .ok_or(InstallError::PathShape("MACOS_HELPER_STATE_DIR"))?;
    let name = state
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(InstallError::PathShape("MACOS_HELPER_STATE_DIR"))?;
    // The product does not control `/Library/Application Support`'s mode,
    // so it is opened as a parent (ancestor rule: root-owned, not
    // group/other-writable) and the helper's own directory is created
    // and verified on its opened descriptor as root 0700.
    let parent = TrustedDirectory::open_parent(parent, CustodyPolicy::ROOT_PRIVATE)?;
    Ok(parent.create_directory(name, CustodyPolicy::ROOT_PRIVATE)?)
}

fn write_plist(name: &str, rendered: &str) -> Result<bool, InstallError> {
    let daemons = TrustedDirectory::open(
        Path::new(MACOS_LAUNCH_DAEMONS_DIR),
        CustodyPolicy::ROOT_CONFIGURATION,
    )?;
    daemons
        .reconcile_file::<CustodyError>(name, MAX_PLIST_BYTES, |_| {
            Ok(Some(rendered.as_bytes().to_vec()))
        })
        .map_err(|error| match error {
            ReconcileError::Custody(error) | ReconcileError::Decide(error) => {
                InstallError::Custody(error)
            }
        })
}

fn ensure_registered(label: &str, plist_path: &str) -> Result<bool, InstallError> {
    match boot::registration(label)? {
        ServiceRegistration::Loaded => Ok(false),
        ServiceRegistration::Absent => {
            boot::bootstrap(plist_path)?;
            Ok(true)
        }
    }
}

/// Install every system artifact. Idempotent.
///
/// # Errors
///
/// See [`InstallError`].
pub fn install() -> Result<InstallReport, InstallError> {
    require_root()?;
    require_binary(MACOS_HELPER_INSTALL_PATH)?;
    require_binary(MACOS_MOUNTER_INSTALL_PATH)?;

    let state = state_directory()?;
    record_version(&state)?;

    let helper_plist_written = write_plist(
        plist_file_name(MACOS_HELPER_LAUNCHD_PLIST)?,
        &boot::helper_plist(
            HELPER_LAUNCHD_LABEL,
            MACOS_HELPER_INSTALL_PATH,
            HELPER_MACH_SERVICE,
        ),
    )?;
    let mounter_plist_written = write_plist(
        plist_file_name(MACOS_MOUNTER_LAUNCHD_PLIST)?,
        &boot::mounter_plist(MOUNTER_LAUNCHD_LABEL, MACOS_MOUNTER_INSTALL_PATH),
    )?;

    let rights = AuthorizationRight::ALL
        .into_iter()
        .map(|right| authorization_db::install_right(right).map(|installed| (right, installed)))
        .collect::<Result<Vec<_>, _>>()?;

    // A rewritten plist takes effect only after re-registration.
    if helper_plist_written
        && boot::registration(HELPER_LAUNCHD_LABEL)? == ServiceRegistration::Loaded
    {
        boot::bootout(HELPER_LAUNCHD_LABEL)?;
    }
    if mounter_plist_written
        && boot::registration(MOUNTER_LAUNCHD_LABEL)? == ServiceRegistration::Loaded
    {
        boot::bootout(MOUNTER_LAUNCHD_LABEL)?;
    }
    let helper_registered = ensure_registered(HELPER_LAUNCHD_LABEL, MACOS_HELPER_LAUNCHD_PLIST)?;
    let mounter_registered = ensure_registered(MOUNTER_LAUNCHD_LABEL, MACOS_MOUNTER_LAUNCHD_PLIST)?;

    Ok(InstallReport {
        state_directory: state.path().to_path_buf(),
        helper_plist_written,
        mounter_plist_written,
        rights,
        helper_registered,
        mounter_registered,
    })
}

/// Remove the LaunchDaemons and rights this product installed. Storage,
/// enrollment, and the journal are preserved.
///
/// # Errors
///
/// See [`InstallError`].
pub fn uninstall() -> Result<(), InstallError> {
    require_root()?;
    for label in [HELPER_LAUNCHD_LABEL, MOUNTER_LAUNCHD_LABEL] {
        if boot::registration(label)? == ServiceRegistration::Loaded {
            boot::bootout(label)?;
        }
    }
    let daemons = TrustedDirectory::open(
        Path::new(MACOS_LAUNCH_DAEMONS_DIR),
        CustodyPolicy::ROOT_CONFIGURATION,
    )?;
    daemons.remove_file(plist_file_name(MACOS_HELPER_LAUNCHD_PLIST)?)?;
    daemons.remove_file(plist_file_name(MACOS_MOUNTER_LAUNCHD_PLIST)?)?;
    for right in AuthorizationRight::ALL {
        authorization_db::remove_right(right)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_plist_paths_live_in_launch_daemons() {
        for path in [MACOS_HELPER_LAUNCHD_PLIST, MACOS_MOUNTER_LAUNCHD_PLIST] {
            assert_eq!(
                Path::new(path).parent(),
                Some(Path::new(MACOS_LAUNCH_DAEMONS_DIR))
            );
            assert!(plist_file_name(path).unwrap().ends_with(".plist"));
        }
    }

    #[test]
    fn versions_compare_by_number_and_only_three_part_versions_parse() {
        assert!(Version::parse("1.27.1").unwrap() < Version::parse("1.28.0").unwrap());
        assert!(Version::parse("1.10.0").unwrap() > Version::parse("1.9.9").unwrap());
        assert_eq!(Version::parse("2.0.0\n"), Version::parse("2.0.0"));
        for text in ["", "1.2", "1.2.3.4", "1.x.3", "-1.2.3"] {
            assert!(Version::parse(text).is_none(), "{text}");
        }
        assert!(Version::parse(env!("CARGO_PKG_VERSION")).is_some());
    }

    #[test]
    fn a_newer_recorded_version_refuses_the_install_and_an_equal_or_older_is_replaced() {
        // Root's private policy, owned by this user: `user_private`.
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let path = root.path();
        let state = root.held();
        record_version(&state).unwrap();
        assert_eq!(
            std::fs::read_to_string(path.join(VERSION_FILE)).unwrap(),
            env!("CARGO_PKG_VERSION")
        );
        record_version(&state).unwrap();
        state.replace_file(VERSION_FILE, b"0.0.1").unwrap();
        record_version(&state).unwrap();
        state.replace_file(VERSION_FILE, b"999.0.0").unwrap();
        assert!(matches!(
            record_version(&state),
            Err(InstallError::Downgrade { .. })
        ));
        assert_eq!(
            std::fs::read_to_string(path.join(VERSION_FILE)).unwrap(),
            "999.0.0"
        );
    }

    #[test]
    fn install_refuses_without_root() {
        if sesame_platform_unix::v1::process::effective_uid() != 0 {
            assert!(matches!(install(), Err(InstallError::NotRoot(_))));
            assert!(matches!(uninstall(), Err(InstallError::NotRoot(_))));
        }
    }
}
