//! The PDS installation layout: the single owner of every location PDS
//! reads or writes.
//!
//! Two inputs determine every location:
//! - the process [`Environment`], read once by [`Environment::from_process`],
//!   the only code in the workspace that reads location-bearing or
//!   session-identity environment variables or platform directories;
//! - the platform, selected at compile time inside this crate.
//!
//! Every location is a pure derivation from a [`Layout`]. Binaries build one
//! [`Layout`] in `main` and pass it down; tests build one under a temporary
//! root with [`Layout::under`]. Sandbox rules are derived from the same
//! [`Layout`] as the code that opens the files, so the granted set and the
//! accessed set cannot diverge.
//!
//! A location whose input is absent is an [`Error::Missing`] naming the
//! input.

pub mod file;

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use sesame_types::v1::TrustProfileName;

/// A location could not be derived.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// An input the location derives from is not set.
    #[error("cannot determine the {location}: {input} is not set")]
    Missing {
        /// The location that was requested.
        location: &'static str,
        /// The environment input it derives from.
        input: &'static str,
    },
    /// The platform has no such location.
    #[error("the {location} is not supported on this platform")]
    Unsupported {
        /// The location that was requested.
        location: &'static str,
    },
    /// An input the location derives from is set, but not in the one form
    /// it is derived from.
    #[error("cannot determine the {location}: {input} is malformed; {expected}")]
    Malformed {
        /// The location that was requested.
        location: &'static str,
        /// The environment input it derives from.
        input: &'static str,
        /// The input's value.
        value: String,
        /// The form the input must take.
        expected: &'static str,
    },
}

impl From<Error> for sesame_types::v1::Error {
    fn from(e: Error) -> Self {
        Self::Config(e.to_string().into())
    }
}

/// Result alias for layout derivations.
pub type Result<T> = std::result::Result<T, Error>;

/// The location-bearing process inputs. Plain data: production reads it
/// with [`Environment::from_process`]; tests construct it directly.
///
/// An empty environment value is treated as unset: it names no directory
/// or socket.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Environment {
    /// User configuration base (`$XDG_CONFIG_HOME`, `~/.config` on Linux).
    pub config_home: Option<PathBuf>,
    /// User cache base (`$XDG_CACHE_HOME`, `~/.cache` on Linux).
    pub cache_home: Option<PathBuf>,
    /// User data base (`$XDG_DATA_HOME`, `~/.local/share` on Linux).
    pub data_home: Option<PathBuf>,
    /// The user's home directory.
    pub home: Option<PathBuf>,
    /// Session runtime directory (`$XDG_RUNTIME_DIR`).
    pub runtime_dir: Option<PathBuf>,
    /// Wayland display name or socket path (`$WAYLAND_DISPLAY`).
    pub wayland_display: Option<OsString>,
    /// SSH agent socket (`$SSH_AUTH_SOCK`).
    pub ssh_auth_sock: Option<PathBuf>,
    /// systemd notification socket (`$NOTIFY_SOCKET`); `@`-prefixed values
    /// name abstract sockets.
    pub notify_socket: Option<OsString>,
    /// The system D-Bus bus address (`$DBUS_SYSTEM_BUS_ADDRESS`).
    pub system_bus_address: Option<OsString>,
    /// Workspace root override (`$SESAME_WORKSPACE_ROOT`), taking
    /// precedence over the configured `[settings] root`.
    pub workspace_root: Option<PathBuf>,
    /// The login user name: the account the process runs as, from the
    /// operating system's user database (the effective uid's entry through
    /// `getpwuid_r` on Unix, `GetUserNameW` on Windows), never `$USER`.
    pub login_user: Option<OsString>,
    /// The user's login shell (`$SHELL`).
    pub login_shell: Option<PathBuf>,
    /// The graphical session type (`$XDG_SESSION_TYPE`: `wayland`, `x11`, ...).
    pub session_type: Option<OsString>,
    /// The system data directories, colon-separated (`$XDG_DATA_DIRS`).
    pub data_dirs: Option<OsString>,
    /// The system configuration directories, colon-separated
    /// (`$XDG_CONFIG_DIRS`).
    pub config_dirs: Option<OsString>,
    /// The desktop environments of the session, colon-separated, most
    /// specific first (`$XDG_CURRENT_DESKTOP`: `COSMIC`, `ubuntu:GNOME`).
    pub current_desktop: Option<OsString>,
    /// Explicit extra configuration read roots (`$SESAME_CONFIG_READ_ROOTS`,
    /// platform path-list syntax). These grant entire directory trees.
    pub config_read_roots: Option<OsString>,
    /// The executable search path (`$PATH`, platform path-list syntax).
    pub path: Option<OsString>,
    /// The message languages, colon-separated, most preferred first
    /// (`$LANGUAGE`, gettext's priority list).
    pub language: Option<OsString>,
    /// The locale overriding every category (`$LC_ALL`).
    pub lc_all: Option<OsString>,
    /// The locale of messages (`$LC_MESSAGES`).
    pub lc_messages: Option<OsString>,
    /// The default locale (`$LANG`).
    pub lang: Option<OsString>,
}

impl Environment {
    /// The variables of a session that [`from_process`](Self::from_process)
    /// reads beside the base directories and the notification socket: what
    /// a process started outside the session is handed to read the session
    /// as one started inside it does ([`session`](Self::session)). The
    /// base directories (`$HOME`, `$XDG_*_HOME`, `$XDG_RUNTIME_DIR`) are
    /// the account's own ([`Layout::of_account`]), and `$NOTIFY_SOCKET` is
    /// each process's own.
    pub const SESSION_VARIABLES: [&'static str; 15] = [
        "WAYLAND_DISPLAY",
        "SSH_AUTH_SOCK",
        "DBUS_SYSTEM_BUS_ADDRESS",
        "SESAME_WORKSPACE_ROOT",
        "SHELL",
        "XDG_SESSION_TYPE",
        "XDG_DATA_DIRS",
        "XDG_CONFIG_DIRS",
        "XDG_CURRENT_DESKTOP",
        "SESAME_CONFIG_READ_ROOTS",
        "PATH",
        "LANGUAGE",
        "LC_ALL",
        "LC_MESSAGES",
        "LANG",
    ];

    /// The variables [`from_process`](Self::from_process) reads that are no
    /// session variable: each process has its own.
    const PROCESS_VARIABLES: [&'static str; 2] = ["XDG_RUNTIME_DIR", "NOTIFY_SOCKET"];

    /// Each of [`SESSION_VARIABLES`](Self::SESSION_VARIABLES) this process
    /// has set, with its value.
    #[must_use]
    #[expect(
        clippy::disallowed_methods,
        reason = "the single owner of location-bearing process inputs"
    )]
    pub fn session() -> Vec<(&'static str, OsString)> {
        Self::SESSION_VARIABLES
            .into_iter()
            .filter_map(|name| {
                std::env::var_os(name)
                    .filter(|value| !value.is_empty())
                    .map(|value| (name, value))
            })
            .collect()
    }

    /// Read the location-bearing inputs of this process.
    ///
    /// The only reader of these environment variables and platform
    /// directories in the workspace.
    #[must_use]
    #[expect(
        clippy::disallowed_methods,
        reason = "the single owner of location-bearing process inputs"
    )]
    pub fn from_process() -> Self {
        let var = |name: &str| {
            debug_assert!(
                Self::SESSION_VARIABLES.contains(&name) || Self::PROCESS_VARIABLES.contains(&name),
                "{name} is read and is in neither list of variables"
            );
            std::env::var_os(name).filter(|value| !value.is_empty())
        };
        Self {
            config_home: dirs::config_dir(),
            cache_home: dirs::cache_dir(),
            data_home: dirs::data_dir(),
            home: dirs::home_dir(),
            runtime_dir: var("XDG_RUNTIME_DIR").map(PathBuf::from),
            wayland_display: var("WAYLAND_DISPLAY"),
            ssh_auth_sock: var("SSH_AUTH_SOCK").map(PathBuf::from),
            notify_socket: var("NOTIFY_SOCKET"),
            system_bus_address: var("DBUS_SYSTEM_BUS_ADDRESS"),
            workspace_root: var("SESAME_WORKSPACE_ROOT").map(PathBuf::from),
            login_user: account_name(),
            login_shell: var("SHELL").map(PathBuf::from),
            session_type: var("XDG_SESSION_TYPE"),
            data_dirs: var("XDG_DATA_DIRS"),
            config_dirs: var("XDG_CONFIG_DIRS"),
            current_desktop: var("XDG_CURRENT_DESKTOP"),
            config_read_roots: var("SESAME_CONFIG_READ_ROOTS"),
            path: var("PATH"),
            language: var("LANGUAGE"),
            lc_all: var("LC_ALL"),
            lc_messages: var("LC_MESSAGES"),
            lang: var("LANG"),
        }
    }
}

/// Where the desktop entries of an applications directory come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplicationSource {
    /// The user's data home (`$XDG_DATA_HOME/applications`).
    User,
    /// A Flatpak installation's exports, user or system.
    Flatpak,
    /// snapd's desktop entries (`/var/lib/snapd/desktop/applications`).
    Snap,
    /// A Nix profile or store path.
    Nix,
    /// Any other system data directory (distribution packages).
    System,
}

/// One directory of desktop entries and where its entries come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationDir {
    pub path: PathBuf,
    pub source: ApplicationSource,
}

/// The name of the account the process runs as, from the operating
/// system's user database: the identity `id -un` (Unix) and `whoami`
/// (Windows) report. `$USER` is not consulted: `docker exec --user`,
/// `sudo -u`, and service managers run a process as an account without
/// setting it.
///
/// - Unix: the user database entry of the effective uid
///   (`getpwuid_r(3)`, resolved through NSS: files, LDAP, sssd).
/// - Windows: the account of the process token (`GetUserNameW`).
///
/// `None` when the account has no entry, the lookup fails, or the target
/// has no user database.
fn account_name() -> Option<OsString> {
    #[cfg(unix)]
    {
        sesame_platform_unix::v1::account::name_for_uid(
            sesame_platform_unix::v1::process::effective_uid(),
        )
        .ok()
        .flatten()
        .map(OsString::from)
        .filter(|name| !name.is_empty())
    }
    #[cfg(windows)]
    {
        whoami::username_os().ok().filter(|name| !name.is_empty())
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

/// A file belonging to one profile's vault, under [`Layout::vaults_dir`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultFile {
    /// The `SQLCipher` database (`<profile>.db`).
    Database,
    /// The key-derivation salt (`<profile>.salt`).
    Salt,
    /// Enrolled factors and auth policy (`<profile>.vault-meta`).
    Metadata,
    /// The password-wrapped master key (`<profile>.password-wrap`).
    PasswordWrap,
    /// The SSH-agent-wrapped master key (`<profile>.ssh-enrollment`).
    SshEnrollment,
    /// The master key wrapped under the platform keyring's KEK
    /// (`<profile>.keyring-enrollment`).
    KeyringEnrollment,
}

impl VaultFile {
    /// Every vault file kind.
    pub const ALL: [Self; 6] = [
        Self::Database,
        Self::Salt,
        Self::Metadata,
        Self::PasswordWrap,
        Self::SshEnrollment,
        Self::KeyringEnrollment,
    ];

    /// The file extension, which is also the suffix after `<profile>.`.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Database => "db",
            Self::Salt => "salt",
            Self::Metadata => "vault-meta",
            Self::PasswordWrap => "password-wrap",
            Self::SshEnrollment => "ssh-enrollment",
            Self::KeyringEnrollment => "keyring-enrollment",
        }
    }

    /// The name of this file of `profile`'s vault within
    /// [`Layout::vaults_dir`]: `<profile>.<extension>`.
    #[must_use]
    pub fn file_name(self, profile: &TrustProfileName) -> String {
        format!("{profile}.{}", self.extension())
    }
}

/// One file of a bus principal's Noise IK keypair, in the principal's own
/// directory ([`Layout::principal_keys_dir`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFile {
    /// The public key (`.pub`, mode 0644).
    Public,
    /// The private key (`.key`, mode 0600).
    Private,
    /// The tamper-detection checksum (`.checksum`, mode 0600), written
    /// last.
    Checksum,
}

impl KeyFile {
    /// The file extension.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Public => "pub",
            Self::Private => "key",
            Self::Checksum => "checksum",
        }
    }
}

/// One file of the authenticated audit log, in the configuration
/// directory ([`Layout::audit_file`]). Every one is read and written
/// through one custody of that directory, by its name. The records, the
/// trust, the origin and the checkpoints are binary: none of their names
/// says a text format, and none is a name an earlier schema's file had, so
/// such a file is never opened as this schema's. The two seeds are 32 bytes
/// under either.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditFile {
    /// The records (`audit.log`).
    Log,
    /// The installation's provisioned audit trust: the log's identity and
    /// the custodian's public key (`audit.installation`).
    Installation,
    /// The audit signing seed (`audit.seed`).
    Seed,
    /// The signed origin of the history, published for verifiers
    /// (`audit.genesis`).
    Genesis,
    /// The signing seed of a custody the account keeps itself
    /// (`audit.custody.seed`). Absent where the storage helper keeps it.
    CustodySeed,
    /// The checkpoint journal of a custody the account keeps itself
    /// (`audit.checkpoints`). Absent where the storage helper keeps it.
    Checkpoints,
}

impl AuditFile {
    /// Every audit file kind.
    pub const ALL: [Self; 6] = [
        Self::Log,
        Self::Installation,
        Self::Seed,
        Self::Genesis,
        Self::CustodySeed,
        Self::Checkpoints,
    ];

    /// The file's name within the configuration directory.
    #[must_use]
    pub const fn file_name(self) -> &'static str {
        match self {
            Self::Log => "audit.log",
            Self::Installation => "audit.installation",
            Self::Seed => "audit.seed",
            Self::Genesis => "audit.genesis",
            Self::CustodySeed => "audit.custody.seed",
            Self::Checkpoints => "audit.checkpoints",
        }
    }

    /// The name the same file had under the earlier schema, or `None` for a
    /// seed, whose name and bytes did not change. A file under one of these
    /// is evidence: it is found and digested, never decoded, written or
    /// removed.
    #[must_use]
    pub const fn sealed_name(self) -> Option<&'static str> {
        match self {
            Self::Log => Some("audit.jsonl"),
            Self::Installation => Some("audit.installation.json"),
            Self::Genesis => Some("audit.genesis.json"),
            Self::Checkpoints => Some("audit.checkpoints.jsonl"),
            Self::Seed | Self::CustodySeed => None,
        }
    }

    /// The name, within the configuration directory, of the archive that
    /// keeps the bytes a recovery of the log removes: `audit.recovery.<id>`.
    /// `id` distinguishes one recovery from another.
    #[must_use]
    pub fn recovery_archive_name(id: &str) -> String {
        format!("audit.recovery.{id}")
    }
}

/// Application directory name under the user configuration base and the
/// session runtime directory.
const PDS: &str = "pds";
/// Application directory name under the user cache base.
const CACHE_APP: &str = "open-sesame";

/// Every location PDS reads or writes, derived from one [`Environment`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    env: Environment,
    /// The system policy file: the platform location, or beneath the root
    /// of a [`Layout::under`] layout.
    system_policy: Option<PathBuf>,
    /// Whose the system files are: root's, or this user's beneath the
    /// root of a [`Layout::under`] layout.
    system_owner: SystemOwner,
    /// The machine identity file: the platform location, or beneath the
    /// root of a [`Layout::under`] layout.
    machine_id: Option<PathBuf>,
    /// The process information filesystem.
    proc_root: Option<PathBuf>,
    /// The group database.
    group_database: Option<PathBuf>,
    /// The directory holding kernel build configurations.
    boot_dir: Option<PathBuf>,
    /// The system D-Bus socket when `$DBUS_SYSTEM_BUS_ADDRESS` is unset.
    system_bus: Option<PathBuf>,
    /// The system Flatpak installation's exported data directory.
    flatpak_system_exports: Option<PathBuf>,
    /// snapd's data directory of desktop entries.
    snap_desktop: Option<PathBuf>,
    /// The system fontconfig configuration directory.
    fontconfig_dir: Option<PathBuf>,
    /// The system shared data directory.
    system_share_dir: Option<PathBuf>,
    /// The input device nodes' directory.
    input_device_dir: Option<PathBuf>,
    /// The sysfs directories describing input devices.
    input_sysfs_dirs: Vec<PathBuf>,
    /// The storage helper's socket.
    storage_helper_socket: Option<PathBuf>,
    /// The storage helper's installed executable.
    storage_helper_executable: Option<PathBuf>,
    /// The system journal's native-protocol socket.
    journal_socket: Option<PathBuf>,
    /// The directory the system journal keeps persistent journals in.
    journal_storage_dir: Option<PathBuf>,
    deployment_root: PathBuf,
}

/// The account a layout's system files belong to: the one that may write
/// the system policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemOwner {
    /// Root: the platform's locations.
    Root,
    /// This process's user: a [`Layout::under`] layout, whose every
    /// location is beneath a root that user made.
    ThisUser,
}

/// The platform's system files, or `None` (an empty list) where the
/// platform has none.
struct PlatformFiles {
    system_policy: Option<&'static str>,
    machine_id: Option<&'static str>,
    proc_root: Option<&'static str>,
    group_database: Option<&'static str>,
    boot_dir: Option<&'static str>,
    system_bus: Option<&'static str>,
    flatpak_system_exports: Option<&'static str>,
    snap_desktop: Option<&'static str>,
    fontconfig_dir: Option<&'static str>,
    system_share_dir: Option<&'static str>,
    input_device_dir: Option<&'static str>,
    input_sysfs_dirs: &'static [&'static str],
    storage_helper_socket: Option<&'static str>,
    storage_helper_executable: Option<&'static str>,
    journal_socket: Option<&'static str>,
    journal_storage_dir: Option<&'static str>,
}

/// The sysfs directories evdev enumeration reads on Linux: the input class
/// (device symlinks) and the device tree the symlinks resolve into.
const LINUX_INPUT_SYSFS_DIRS: [&str; 2] = ["/sys/class/input", "/sys/devices"];

#[cfg(target_os = "linux")]
const PLATFORM_FILES: PlatformFiles = PlatformFiles {
    system_policy: Some("/etc/pds/policy.toml"),
    machine_id: Some("/etc/machine-id"),
    proc_root: Some("/proc"),
    group_database: Some("/etc/group"),
    boot_dir: Some("/boot"),
    // The D-Bus specification's default system bus address.
    system_bus: Some("/var/run/dbus/system_bus_socket"),
    flatpak_system_exports: Some("/var/lib/flatpak/exports/share"),
    snap_desktop: Some("/var/lib/snapd/desktop"),
    fontconfig_dir: Some("/etc/fonts"),
    system_share_dir: Some("/usr/share"),
    input_device_dir: Some("/dev/input"),
    input_sysfs_dirs: &LINUX_INPUT_SYSFS_DIRS,
    storage_helper_socket: Some(sesame_types::v1::LINUX_HELPER_SOCKET_PATH),
    storage_helper_executable: Some(sesame_types::v1::LINUX_HELPER_INSTALL_PATH),
    // systemd-journald.service(8): the native protocol's socket, and the
    // directory whose presence makes `Storage=auto` persistent.
    journal_socket: Some("/run/systemd/journal/socket"),
    journal_storage_dir: Some("/var/log/journal"),
};

#[cfg(not(target_os = "linux"))]
const PLATFORM_FILES: PlatformFiles = PlatformFiles {
    system_policy: None,
    machine_id: None,
    proc_root: None,
    group_database: None,
    boot_dir: None,
    system_bus: None,
    flatpak_system_exports: None,
    snap_desktop: None,
    fontconfig_dir: None,
    system_share_dir: None,
    input_device_dir: None,
    input_sysfs_dirs: &[],
    storage_helper_socket: None,
    storage_helper_executable: None,
    journal_socket: None,
    journal_storage_dir: None,
};

/// The location name of the system D-Bus socket.
const SYSTEM_BUS: &str = "system D-Bus socket";

/// Whether `dir` is a Nix profile or store path: the system and default
/// profiles, the store, per-user profiles, and a `.nix-profile`.
fn is_nix_profile(dir: &Path) -> bool {
    [
        "/nix/store",
        "/nix/var/nix/profiles",
        "/run/current-system/sw",
        "/run/system-manager/sw",
        "/etc/profiles/per-user",
    ]
    .iter()
    .any(|prefix| dir.starts_with(prefix))
        || dir
            .components()
            .any(|part| part.as_os_str() == ".nix-profile")
}

/// A locale name without its encoding: `pt_BR.UTF-8` → `pt_BR`,
/// `sr_RS.UTF-8@latin` → `sr_RS@latin`.
fn normalize_locale(locale: &str) -> String {
    let (locale, modifier) = locale
        .split_once('@')
        .map_or((locale, None), |(l, m)| (l, Some(m)));
    let locale = locale.split_once('.').map_or(locale, |(l, _)| l);
    match modifier {
        Some(modifier) => format!("{locale}@{modifier}"),
        None => locale.to_owned(),
    }
}

/// The socket of a D-Bus address that is exactly one `unix:path=` address
/// (a `guid=` key is allowed), its value unescaped per the D-Bus
/// specification (`%XX` hex escapes). The path is absolute.
fn unix_path_address(address: &OsStr) -> Option<PathBuf> {
    let params = address.to_str()?.strip_prefix("unix:")?;
    if params.contains(';') {
        return None;
    }
    let mut path = None;
    for pair in params.split(',') {
        match pair.split_once('=')? {
            ("path", value) if path.is_none() => path = Some(unescape_address_value(value)?),
            ("guid", _) => {}
            _ => return None,
        }
    }
    path.filter(|path| path.starts_with('/')).map(PathBuf::from)
}

/// A D-Bus address value with its `%XX` escapes decoded; `None` for a
/// truncated or non-hex escape, or bytes that are not UTF-8.
fn unescape_address_value(value: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(value.len());
    let mut rest = value.as_bytes();
    while let Some((&byte, tail)) = rest.split_first() {
        if byte == b'%' {
            let (hex, after) = tail.split_at_checked(2)?;
            if !hex.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            bytes.push(u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?);
            rest = after;
        } else {
            bytes.push(byte);
            rest = tail;
        }
    }
    String::from_utf8(bytes).ok()
}

/// The files of an installed product that a layout beneath a root has
/// beneath that root: the ones a run against a root must not reach on the
/// host: the system policy, the storage helper's socket and executable,
/// and the system journal. One derivation serves [`Layout::under`] and the `test-seams`
/// build's [`Layout::with_system_root`].
struct Installation {
    system_policy: PathBuf,
    storage_helper_socket: PathBuf,
    storage_helper_executable: PathBuf,
    journal_socket: PathBuf,
    journal_storage_dir: PathBuf,
}

impl Installation {
    fn under(root: &Path) -> Self {
        Self {
            system_policy: root.join("etc").join(PDS).join("policy.toml"),
            storage_helper_socket: root.join("run/open-sesame/storage-helper.sock"),
            storage_helper_executable: root.join("usr/bin/sesame-storage-helper"),
            journal_socket: root.join("run/systemd/journal/socket"),
            journal_storage_dir: root.join("var/log/journal"),
        }
    }
}

/// The variable a `test-seams` build reads the root of its installed
/// product's files from ([`Layout::from_process`]).
#[cfg(feature = "test-seams")]
pub const TEST_SYSTEM_ROOT_VARIABLE: &str = "SESAME_TEST_SYSTEM_ROOT";

/// The directory [`TEST_SYSTEM_ROOT_VARIABLE`] names; an empty value names
/// none.
#[cfg(feature = "test-seams")]
#[expect(
    clippy::disallowed_methods,
    reason = "the single owner of location-bearing process inputs"
)]
fn test_system_root() -> Option<PathBuf> {
    std::env::var_os(TEST_SYSTEM_ROOT_VARIABLE)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

impl Layout {
    /// The layout of this process: [`Environment::from_process`].
    ///
    /// A build with the `test-seams` feature takes the files of an
    /// installed product from beneath the directory
    /// `$SESAME_TEST_SYSTEM_ROOT` names, where that is set
    /// ([`Self::with_system_root`]). No packaged build has the feature: an
    /// installed program reads the platform's locations whatever its
    /// environment holds.
    #[must_use]
    pub fn from_process() -> Self {
        let layout = Self::new(Environment::from_process());
        #[cfg(feature = "test-seams")]
        let layout = match test_system_root() {
            Some(root) => layout.with_system_root(&root),
            None => layout,
        };
        layout
    }

    /// This layout with the files of an installed product beneath `root`:
    /// the system policy `root/etc/pds/policy.toml`, the storage helper's
    /// socket `root/run/open-sesame/storage-helper.sock` and its executable
    /// `root/usr/bin/sesame-storage-helper`, the system journal's socket
    /// `root/run/systemd/journal/socket` and its storage
    /// `root/var/log/journal`. Every other location is unchanged: the
    /// process's own environment, and the host's process filesystem, system
    /// bus, fonts and devices.
    ///
    /// The system policy stays root's, as at the platform's location: a
    /// policy file beneath `root` is read only where root owns it and its
    /// directory, so a run that is not root supplies none and leaves
    /// `root/etc/pds` absent. Holding the policy to this user instead would
    /// have every read of it ask the kernel for the effective user, a call
    /// the filter of a daemon that only reads configuration does not admit.
    ///
    /// The lifecycle validation runs a build's programs in a developer's
    /// session with this: they find no storage helper, no system policy and
    /// no system journal of the host, and so contact none.
    #[cfg(feature = "test-seams")]
    #[must_use]
    pub fn with_system_root(mut self, root: &Path) -> Self {
        let installation = Installation::under(root);
        self.system_policy = Some(installation.system_policy);
        self.storage_helper_socket = Some(installation.storage_helper_socket);
        self.storage_helper_executable = Some(installation.storage_helper_executable);
        self.journal_socket = Some(installation.journal_socket);
        self.journal_storage_dir = Some(installation.journal_storage_dir);
        self
    }

    /// The layout derived from `env`, with the platform's system policy.
    #[must_use]
    pub fn new(env: Environment) -> Self {
        Self {
            env,
            system_policy: PLATFORM_FILES.system_policy.map(PathBuf::from),
            system_owner: SystemOwner::Root,
            machine_id: PLATFORM_FILES.machine_id.map(PathBuf::from),
            proc_root: PLATFORM_FILES.proc_root.map(PathBuf::from),
            group_database: PLATFORM_FILES.group_database.map(PathBuf::from),
            boot_dir: PLATFORM_FILES.boot_dir.map(PathBuf::from),
            system_bus: PLATFORM_FILES.system_bus.map(PathBuf::from),
            flatpak_system_exports: PLATFORM_FILES.flatpak_system_exports.map(PathBuf::from),
            snap_desktop: PLATFORM_FILES.snap_desktop.map(PathBuf::from),
            fontconfig_dir: PLATFORM_FILES.fontconfig_dir.map(PathBuf::from),
            system_share_dir: PLATFORM_FILES.system_share_dir.map(PathBuf::from),
            input_device_dir: PLATFORM_FILES.input_device_dir.map(PathBuf::from),
            input_sysfs_dirs: PLATFORM_FILES
                .input_sysfs_dirs
                .iter()
                .map(PathBuf::from)
                .collect(),
            storage_helper_socket: PLATFORM_FILES.storage_helper_socket.map(PathBuf::from),
            storage_helper_executable: PLATFORM_FILES.storage_helper_executable.map(PathBuf::from),
            journal_socket: PLATFORM_FILES.journal_socket.map(PathBuf::from),
            journal_storage_dir: PLATFORM_FILES.journal_storage_dir.map(PathBuf::from),
            deployment_root: PathBuf::from("/nix/store"),
        }
    }

    /// The layout of an account's session whose base directories are the
    /// defaults: `home` from the account database, the XDG Base Directory
    /// Specification's defaults beneath it (`.config`, `.cache`,
    /// `.local/share`), and the runtime directory logind makes for `uid`
    /// (`/run/user/<uid>`, `pam_systemd(8)`). It names no session variable.
    /// What a system service names an account's locations by, and what a
    /// process holds its own layout against to know that its session
    /// overrides none of them.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn of_account(home: &Path, uid: u32) -> Self {
        Self::new(Environment {
            config_home: Some(home.join(".config")),
            cache_home: Some(home.join(".cache")),
            data_home: Some(home.join(".local/share")),
            home: Some(home.to_path_buf()),
            runtime_dir: Some(PathBuf::from(format!("/run/user/{uid}"))),
            ..Environment::default()
        })
    }

    /// A layout with every input set beneath `root`: `root/config`,
    /// `root/cache`, `root/data`, `root/home`, `root/runtime`, system policy
    /// `root/etc/pds/policy.toml`, machine identity `root/etc/machine-id`,
    /// process filesystem `root/proc`, group database `root/etc/group`,
    /// kernel configurations in `root/boot`, system D-Bus socket
    /// `root/run/dbus/system_bus_socket`, Wayland display
    /// `wayland-test`, SSH agent
    /// `root/runtime/ssh-agent.sock`, system data `root/share`, system
    /// configuration `root/etc/xdg`, Flatpak system exports
    /// `root/var/lib/flatpak/exports/share`, snapd entries
    /// `root/var/lib/snapd/desktop`, fontconfig `root/etc/fonts`, shared
    /// data `root/usr/share`, input devices `root/dev/input` with sysfs
    /// `root/sys/class/input` and `root/sys/devices`, executable search
    /// path `root/bin`, no systemd notification socket, no workspace root
    /// override (the configured root applies), and no session identity
    /// (login user, shell, session type, desktop, locale).
    /// For tests and isolated runs: every location is beneath `root`.
    #[must_use]
    pub fn under(root: &Path) -> Self {
        let installation = Installation::under(root);
        Self {
            env: Environment {
                config_home: Some(root.join("config")),
                cache_home: Some(root.join("cache")),
                data_home: Some(root.join("data")),
                home: Some(root.join("home")),
                runtime_dir: Some(root.join("runtime")),
                wayland_display: Some("wayland-test".into()),
                ssh_auth_sock: Some(root.join("runtime").join("ssh-agent.sock")),
                notify_socket: None,
                system_bus_address: None,
                workspace_root: None,
                login_user: None,
                login_shell: None,
                session_type: None,
                data_dirs: Some(root.join("share").into_os_string()),
                config_dirs: Some(root.join("etc").join("xdg").into_os_string()),
                current_desktop: None,
                config_read_roots: None,
                path: Some(root.join("bin").into_os_string()),
                language: None,
                lc_all: None,
                lc_messages: None,
                lang: None,
            },
            system_policy: Some(installation.system_policy),
            system_owner: SystemOwner::ThisUser,
            machine_id: Some(root.join("etc").join("machine-id")),
            proc_root: Some(root.join("proc")),
            group_database: Some(root.join("etc").join("group")),
            boot_dir: Some(root.join("boot")),
            system_bus: Some(root.join("run").join("dbus").join("system_bus_socket")),
            flatpak_system_exports: Some(root.join("var/lib/flatpak/exports/share")),
            snap_desktop: Some(root.join("var/lib/snapd/desktop")),
            fontconfig_dir: Some(root.join("etc/fonts")),
            system_share_dir: Some(root.join("usr/share")),
            input_device_dir: Some(root.join("dev/input")),
            input_sysfs_dirs: LINUX_INPUT_SYSFS_DIRS
                .iter()
                .map(|dir| root.join(dir.trim_start_matches('/')))
                .collect(),
            storage_helper_socket: Some(installation.storage_helper_socket),
            storage_helper_executable: Some(installation.storage_helper_executable),
            journal_socket: Some(installation.journal_socket),
            journal_storage_dir: Some(installation.journal_storage_dir),
            deployment_root: root.join("nix/store"),
        }
    }

    /// The inputs this layout derives from.
    #[must_use]
    pub fn environment(&self) -> &Environment {
        &self.env
    }

    fn required<'a>(
        value: Option<&'a PathBuf>,
        location: &'static str,
        input: &'static str,
    ) -> Result<&'a Path> {
        value
            .map(PathBuf::as_path)
            .ok_or(Error::Missing { location, input })
    }

    // -- User bases ---------------------------------------------------------

    /// The user configuration base (`$XDG_CONFIG_HOME`), parent of
    /// [`config_dir`](Self::config_dir); other applications' configuration
    /// (COSMIC) lives beneath it.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] when neither `$XDG_CONFIG_HOME` nor `$HOME` is set.
    pub fn user_config_base(&self) -> Result<&Path> {
        Self::required(
            self.env.config_home.as_ref(),
            "user configuration directory",
            "$XDG_CONFIG_HOME or $HOME",
        )
    }

    /// The user data base (`$XDG_DATA_HOME`).
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] when neither `$XDG_DATA_HOME` nor `$HOME` is set.
    pub fn user_data_base(&self) -> Result<&Path> {
        Self::required(
            self.env.data_home.as_ref(),
            "user data directory",
            "$XDG_DATA_HOME or $HOME",
        )
    }

    /// The user's home directory.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] when `$HOME` is not set.
    pub fn home(&self) -> Result<&Path> {
        Self::required(self.env.home.as_ref(), "home directory", "$HOME")
    }

    // -- Configuration ------------------------------------------------------

    /// The PDS configuration directory (`<user config base>/pds`).
    ///
    /// # Errors
    ///
    /// The [`user_config_base`](Self::user_config_base) errors.
    pub fn config_dir(&self) -> Result<PathBuf> {
        Ok(self.user_config_base()?.join(PDS))
    }

    /// Declared read-only deployment roots, independent of current symlink targets.
    ///
    /// The immutable Nix store is an intentional whole-tree grant. Additional
    /// deployments declare stable roots in the service environment before startup.
    /// Roots must exist when Landlock is installed; adding a root requires restart.
    ///
    /// # Errors
    ///
    /// An explicitly declared root is relative or contains a parent traversal.
    pub fn config_read_roots(&self) -> Result<Vec<PathBuf>> {
        let mut roots = vec![self.deployment_root.clone()];
        if let Some(parent) = self.system_policy_file().and_then(Path::parent) {
            roots.push(parent.to_path_buf());
        }
        if let Some(value) = &self.env.config_read_roots {
            for root in std::env::split_paths(value) {
                if !root.is_absolute()
                    || root
                        .components()
                        .any(|part| part == std::path::Component::ParentDir)
                {
                    return Err(Error::Malformed {
                        location: "configuration read roots",
                        input: "$SESAME_CONFIG_READ_ROOTS",
                        value: value.to_string_lossy().into_owned(),
                        expected: "absolute paths without parent traversal",
                    });
                }
                roots.push(root);
            }
        }
        roots.sort();
        roots.dedup();
        Ok(roots)
    }

    /// The user configuration file (`<config dir>/config.toml`).
    ///
    /// # Errors
    ///
    /// The [`config_dir`](Self::config_dir) errors.
    pub fn config_file(&self) -> Result<PathBuf> {
        Ok(self.config_dir()?.join("config.toml"))
    }

    /// The drop-in fragment directory (`<config dir>/config.d`).
    ///
    /// # Errors
    ///
    /// The [`config_dir`](Self::config_dir) errors.
    pub fn config_drop_in_dir(&self) -> Result<PathBuf> {
        Ok(self.config_dir()?.join("config.d"))
    }

    /// The per-profile override directory (`<config dir>/profiles`).
    ///
    /// # Errors
    ///
    /// The [`config_dir`](Self::config_dir) errors.
    pub fn profiles_dir(&self) -> Result<PathBuf> {
        Ok(self.config_dir()?.join("profiles"))
    }

    /// One profile's override file (`<profiles dir>/<profile>/config.toml`).
    ///
    /// # Errors
    ///
    /// The [`config_dir`](Self::config_dir) errors.
    pub fn profile_config_file(&self, profile: &TrustProfileName) -> Result<PathBuf> {
        Ok(self
            .profiles_dir()?
            .join(profile.as_ref())
            .join("config.toml"))
    }

    /// The workspace configuration base file (`<config dir>/workspaces.toml`).
    ///
    /// # Errors
    ///
    /// The [`config_dir`](Self::config_dir) errors.
    pub fn workspaces_file(&self) -> Result<PathBuf> {
        Ok(self.config_dir()?.join("workspaces.toml"))
    }

    /// The workspace configuration fragment directory
    /// (`<config dir>/workspaces.d`).
    ///
    /// # Errors
    ///
    /// The [`config_dir`](Self::config_dir) errors.
    pub fn workspaces_drop_in_dir(&self) -> Result<PathBuf> {
        Ok(self.config_dir()?.join("workspaces.d"))
    }

    /// The system policy file, the highest and read-only configuration
    /// layer (`/etc/pds/policy.toml` on Linux). `None` on platforms without
    /// one. Whether it exists is the reader's concern.
    #[must_use]
    pub fn system_policy_file(&self) -> Option<&Path> {
        self.system_policy.as_deref()
    }

    /// The account the system policy file and its directory belong to: a
    /// policy file of any other owner, or one another account can write,
    /// is not the system's policy.
    #[must_use]
    pub const fn system_owner(&self) -> SystemOwner {
        self.system_owner
    }

    /// The machine identity file (`/etc/machine-id` on Linux,
    /// machine-id(5)), source of the installation's machine binding. `None`
    /// on platforms without one. Whether it exists is the reader's concern.
    #[must_use]
    pub fn machine_id_file(&self) -> Option<&Path> {
        self.machine_id.as_deref()
    }

    /// The process information filesystem (`/proc` on Linux), read by
    /// `sesame status --doctor`. `None` on platforms without one.
    #[must_use]
    pub fn proc_root(&self) -> Option<&Path> {
        self.proc_root.as_deref()
    }

    /// The group database (`/etc/group`, group(5)). `None` on platforms
    /// without one.
    #[must_use]
    pub fn group_database(&self) -> Option<&Path> {
        self.group_database.as_deref()
    }

    /// The system fontconfig configuration directory (`/etc/fonts` on
    /// Linux). `None` on platforms without one.
    #[must_use]
    pub fn fontconfig_dir(&self) -> Option<&Path> {
        self.fontconfig_dir.as_deref()
    }

    /// The system shared data directory (`/usr/share` on Linux): fonts,
    /// XKB rules, icons, MIME, and locale data. `None` on platforms without
    /// one.
    #[must_use]
    pub fn system_share_dir(&self) -> Option<&Path> {
        self.system_share_dir.as_deref()
    }

    /// The input device nodes' directory (`/dev/input` on Linux). `None` on
    /// platforms without one.
    #[must_use]
    pub fn input_device_dir(&self) -> Option<&Path> {
        self.input_device_dir.as_deref()
    }

    /// The sysfs directories evdev enumeration reads (`/sys/class/input`,
    /// `/sys/devices` on Linux). Empty on platforms without them.
    #[must_use]
    pub fn input_sysfs_dirs(&self) -> &[PathBuf] {
        &self.input_sysfs_dirs
    }

    /// The kernel build configuration of `release` installed by the
    /// distribution (`/boot/config-<release>` on Linux). `None` on
    /// platforms without one.
    #[must_use]
    pub fn kernel_config_file(&self, release: &str) -> Option<PathBuf> {
        self.boot_dir
            .as_ref()
            .map(|boot| boot.join(format!("config-{release}")))
    }

    /// The installation identity (`<config dir>/installation.toml`).
    ///
    /// # Errors
    ///
    /// The [`config_dir`](Self::config_dir) errors.
    pub fn installation_file(&self) -> Result<PathBuf> {
        Ok(self.config_dir()?.join("installation.toml"))
    }

    /// The lock cooperating configuration writers hold during commit and
    /// interrupted-publication recovery (`<config dir>/.lock`).
    ///
    /// # Errors
    ///
    /// The [`config_dir`](Self::config_dir) errors.
    pub fn config_lock_file(&self) -> Result<PathBuf> {
        Ok(self.config_dir()?.join(".lock"))
    }

    /// The configuration journal (`<config dir>/.revision`), containing a
    /// stable revision or pending publication's undo records. Readers accept
    /// only observations bounded by the same stable revision.
    ///
    /// # Errors
    ///
    /// The [`config_dir`](Self::config_dir) errors.
    pub fn config_revision_file(&self) -> Result<PathBuf> {
        Ok(self.config_dir()?.join(".revision"))
    }

    /// One file of the audit log (`<config dir>/<name>`).
    ///
    /// # Errors
    ///
    /// The [`config_dir`](Self::config_dir) errors.
    pub fn audit_file(&self, file: AuditFile) -> Result<PathBuf> {
        Ok(self.config_dir()?.join(file.file_name()))
    }

    /// The storage helper's socket, which the audit log's custody and the
    /// command line's storage client connect to. `None` on platforms whose
    /// helper is not reached through a socket.
    #[must_use]
    pub fn storage_helper_socket(&self) -> Option<&Path> {
        self.storage_helper_socket.as_deref()
    }

    /// The storage helper's executable where a package installs it
    /// (`/usr/bin/sesame-storage-helper` on Linux): its presence is what
    /// `sesame status --doctor` reports the helper installed by. `None` on
    /// platforms where the layout places none. Whether it exists is the
    /// reader's concern.
    #[must_use]
    pub fn storage_helper_executable(&self) -> Option<&Path> {
        self.storage_helper_executable.as_deref()
    }

    /// The system journal's native-protocol socket, which a witness of the
    /// audit log's checkpoints is sent to. `None` on platforms without a
    /// system journal.
    #[must_use]
    pub fn journal_socket(&self) -> Option<&Path> {
        self.journal_socket.as_deref()
    }

    /// The directory the system journal keeps persistent journals in: its
    /// presence is what makes the journal outlive a boot. `None` on
    /// platforms without a system journal.
    #[must_use]
    pub fn journal_storage_dir(&self) -> Option<&Path> {
        self.journal_storage_dir.as_deref()
    }

    /// The vault directory (`<config dir>/vaults`).
    ///
    /// # Errors
    ///
    /// The [`config_dir`](Self::config_dir) errors.
    pub fn vaults_dir(&self) -> Result<PathBuf> {
        Ok(self.config_dir()?.join("vaults"))
    }

    /// The directory of the secrets daemon's durable record of profile
    /// transitions (`<config dir>/operations`).
    ///
    /// # Errors
    ///
    /// The [`config_dir`](Self::config_dir) errors.
    pub fn operations_dir(&self) -> Result<PathBuf> {
        Ok(self.config_dir()?.join("operations"))
    }

    /// One file of `profile`'s vault (`<vaults dir>/<profile>.<extension>`).
    ///
    /// # Errors
    ///
    /// The [`config_dir`](Self::config_dir) errors.
    pub fn vault_file(&self, profile: &TrustProfileName, file: VaultFile) -> Result<PathBuf> {
        Ok(self.vaults_dir()?.join(file.file_name(profile)))
    }

    /// The launcher's per-profile frecency database
    /// (`<config dir>/launcher/<profile>.frecency.db`).
    ///
    /// # Errors
    ///
    /// The [`config_dir`](Self::config_dir) errors.
    pub fn frecency_db(&self, profile: &TrustProfileName) -> Result<PathBuf> {
        Ok(self
            .config_dir()?
            .join("launcher")
            .join(format!("{profile}.frecency.db")))
    }

    /// The COSMIC desktop configuration directory
    /// (`<user config base>/cosmic`).
    ///
    /// # Errors
    ///
    /// The [`user_config_base`](Self::user_config_base) errors.
    pub fn cosmic_config_dir(&self) -> Result<PathBuf> {
        Ok(self.user_config_base()?.join("cosmic"))
    }

    // -- Cache --------------------------------------------------------------

    /// The PDS cache directory (`<user cache base>/open-sesame`).
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] when neither `$XDG_CACHE_HOME` nor `$HOME` is set.
    pub fn cache_dir(&self) -> Result<PathBuf> {
        Ok(self.user_cache_base()?.join(CACHE_APP))
    }

    /// The user cache base (`$XDG_CACHE_HOME`).
    fn user_cache_base(&self) -> Result<&Path> {
        Self::required(
            self.env.cache_home.as_ref(),
            "user cache directory",
            "$XDG_CACHE_HOME or $HOME",
        )
    }

    /// fontconfig's cache directory (`<user cache base>/fontconfig`), which
    /// the window manager's text shaping writes. Whether it exists is the
    /// reader's concern.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] when neither `$XDG_CACHE_HOME` nor `$HOME` is set.
    pub fn font_cache_dir(&self) -> Result<PathBuf> {
        Ok(self.user_cache_base()?.join("fontconfig"))
    }

    /// The clipboard history database (`<cache dir>/clipboard.db`).
    ///
    /// # Errors
    ///
    /// The [`cache_dir`](Self::cache_dir) errors.
    pub fn clipboard_db(&self) -> Result<PathBuf> {
        Ok(self.cache_dir()?.join("clipboard.db"))
    }

    /// The window switcher's most-recently-used stack (`<cache dir>/mru`).
    ///
    /// # Errors
    ///
    /// The [`cache_dir`](Self::cache_dir) errors.
    pub fn mru_file(&self) -> Result<PathBuf> {
        Ok(self.cache_dir()?.join("mru"))
    }

    // -- Session runtime ----------------------------------------------------

    /// The session runtime directory (`$XDG_RUNTIME_DIR`), parent of
    /// [`runtime_dir`](Self::runtime_dir); session sockets (D-Bus, Wayland)
    /// live in it.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] when `$XDG_RUNTIME_DIR` is not set.
    pub fn session_runtime_dir(&self) -> Result<&Path> {
        Self::required(
            self.env.runtime_dir.as_ref(),
            "session runtime directory",
            "$XDG_RUNTIME_DIR",
        )
    }

    /// The PDS runtime directory (`$XDG_RUNTIME_DIR/pds`): the per-daemon
    /// keys, the bus endpoint, the bus socket on Linux, and per-daemon
    /// runtime files.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] when `$XDG_RUNTIME_DIR` is not set.
    pub fn runtime_dir(&self) -> Result<PathBuf> {
        Ok(self.session_runtime_dir()?.join(PDS))
    }

    /// The session D-Bus socket (`$XDG_RUNTIME_DIR/bus`), where the user's
    /// service manager binds it (`dbus.socket`, systemd.special(7)).
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] when `$XDG_RUNTIME_DIR` is not set.
    pub fn session_bus_socket(&self) -> Result<PathBuf> {
        Ok(self.session_runtime_dir()?.join("bus"))
    }

    /// The session variables handed to `daemon` where the system's service
    /// manager runs it (`<runtime dir>/<daemon>.session`): written by the
    /// process the user's service manager started, read by the service.
    ///
    /// # Errors
    ///
    /// The [`runtime_dir`](Self::runtime_dir) errors.
    pub fn service_session_file(&self, daemon: sesame_types::v1::Daemon) -> Result<PathBuf> {
        Ok(self.runtime_dir()?.join(format!("{daemon}.session")))
    }

    /// The directory of every bus principal's keypair directory
    /// (`<runtime dir>/keys`).
    ///
    /// # Errors
    ///
    /// The [`runtime_dir`](Self::runtime_dir) errors.
    pub fn keys_dir(&self) -> Result<PathBuf> {
        Ok(self.runtime_dir()?.join("keys"))
    }

    /// The directory holding `principal`'s keypair and nothing else
    /// (`<keys dir>/<principal>`). A principal is a daemon
    /// (`Daemon::name`) or the user. A daemon's sandbox grants its own
    /// directory and no other principal's, so a confined daemon reads its
    /// rotated key and cannot read another's.
    ///
    /// # Errors
    ///
    /// The [`runtime_dir`](Self::runtime_dir) errors.
    pub fn principal_keys_dir(&self, principal: &str) -> Result<PathBuf> {
        Ok(self.keys_dir()?.join(principal))
    }

    /// The bus server's published endpoint (`<runtime dir>/bus.endpoint`,
    /// mode 0644): the Noise protocol name it bound with and its static
    /// public key. Clients handshake with exactly what it holds. The
    /// server's private key is never written to disk.
    ///
    /// # Errors
    ///
    /// The [`runtime_dir`](Self::runtime_dir) errors.
    pub fn bus_endpoint_file(&self) -> Result<PathBuf> {
        Ok(self.runtime_dir()?.join("bus.endpoint"))
    }

    /// One file of `principal`'s keypair
    /// (`<keys dir>/<principal>/key.<ext>`).
    ///
    /// # Errors
    ///
    /// The [`runtime_dir`](Self::runtime_dir) errors.
    pub fn key_file(&self, principal: &str, file: KeyFile) -> Result<PathBuf> {
        Ok(self
            .principal_keys_dir(principal)?
            .join(format!("key.{}", file.extension())))
    }

    /// The IPC bus Unix domain socket the bus server binds.
    ///
    /// - Linux: `<runtime dir>/bus.sock`.
    /// - macOS: `~/Library/Application Support/pds/bus.sock`.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] when its input is unset, and
    /// [`Error::Unsupported`] on platforms without Unix domain sockets.
    pub fn bus_socket(&self) -> Result<PathBuf> {
        #[cfg(target_os = "linux")]
        {
            Ok(self.runtime_dir()?.join("bus.sock"))
        }
        #[cfg(target_os = "macos")]
        {
            Ok(self
                .home()?
                .join("Library/Application Support")
                .join(PDS)
                .join("bus.sock"))
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            Err(Error::Unsupported {
                location: "IPC bus socket",
            })
        }
    }

    /// The window-switcher fast-path resident's lock file, whose `flock`
    /// is the resident's claim, and its datagram socket
    /// (`<runtime dir>/wm-fast.lock`, `<runtime dir>/wm-fast.sock`).
    ///
    /// # Errors
    ///
    /// The [`runtime_dir`](Self::runtime_dir) errors.
    pub fn wm_fast_path_files(&self) -> Result<(PathBuf, PathBuf)> {
        let dir = self.runtime_dir()?;
        Ok((dir.join("wm-fast.lock"), dir.join("wm-fast.sock")))
    }

    /// The system D-Bus socket: the `unix:path=` address of
    /// `$DBUS_SYSTEM_BUS_ADDRESS`, or, when it is unset, the D-Bus
    /// specification's default (`/var/run/dbus/system_bus_socket` on
    /// Linux). Clients connect to this path and sandboxes grant it, so the
    /// two cannot diverge.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] when `$DBUS_SYSTEM_BUS_ADDRESS` is not exactly
    /// one `unix:path=` address with an absolute path, and
    /// [`Error::Unsupported`] on platforms without a system bus.
    pub fn system_bus_socket(&self) -> Result<PathBuf> {
        let Some(address) = &self.env.system_bus_address else {
            return self.system_bus.clone().ok_or(Error::Unsupported {
                location: SYSTEM_BUS,
            });
        };
        unix_path_address(address).ok_or_else(|| Error::Malformed {
            location: SYSTEM_BUS,
            input: "$DBUS_SYSTEM_BUS_ADDRESS",
            value: address.to_string_lossy().into_owned(),
            expected: "the supported form is one unix:path=<absolute socket path> address",
        })
    }

    /// The Wayland compositor socket: `$WAYLAND_DISPLAY` resolved against
    /// `$XDG_RUNTIME_DIR` (an absolute `$WAYLAND_DISPLAY` is used as is, per
    /// the Wayland client connection rules).
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] when `$WAYLAND_DISPLAY` or `$XDG_RUNTIME_DIR` is
    /// not set.
    pub fn wayland_socket(&self) -> Result<PathBuf> {
        let display = self.env.wayland_display.as_ref().ok_or(Error::Missing {
            location: "Wayland compositor socket",
            input: "$WAYLAND_DISPLAY",
        })?;
        Ok(self.session_runtime_dir()?.join(display))
    }

    // -- Workspaces ---------------------------------------------------------

    /// The workspace root set by the environment
    /// (`$SESAME_WORKSPACE_ROOT`), which takes precedence over the
    /// configured `[settings] root`. `None` when it is not set.
    #[must_use]
    pub fn workspace_root_override(&self) -> Option<&Path> {
        self.env.workspace_root.as_deref()
    }

    // -- Session identity ---------------------------------------------------

    /// The login user name: the account the process runs as
    /// ([`Environment::login_user`]), `None` when the user database has no
    /// name for it.
    #[must_use]
    pub fn login_user(&self) -> Option<&OsStr> {
        self.env.login_user.as_deref()
    }

    /// The login shell (`$SHELL`), `None` when unset.
    #[must_use]
    pub fn login_shell(&self) -> Option<&Path> {
        self.env.login_shell.as_deref()
    }

    /// The graphical session type (`$XDG_SESSION_TYPE`), `None` when unset.
    #[must_use]
    pub fn session_type(&self) -> Option<&OsStr> {
        self.env.session_type.as_deref()
    }

    /// The system data directories in precedence order: `$XDG_DATA_DIRS`,
    /// or `/usr/local/share:/usr/share` when unset (XDG Base Directory
    /// Specification). Relative entries are ignored, as the specification
    /// requires.
    #[must_use]
    pub fn system_data_dirs(&self) -> Vec<PathBuf> {
        let list = self
            .env
            .data_dirs
            .clone()
            .unwrap_or_else(|| "/usr/local/share:/usr/share".into());
        std::env::split_paths(&list)
            .filter(|dir| dir.is_absolute())
            .collect()
    }

    /// The system configuration directories in precedence order:
    /// `$XDG_CONFIG_DIRS`, or `/etc/xdg` when unset (XDG Base Directory
    /// Specification). Relative entries are ignored, as the specification
    /// requires.
    #[must_use]
    pub fn system_config_dirs(&self) -> Vec<PathBuf> {
        let list = self
            .env
            .config_dirs
            .clone()
            .unwrap_or_else(|| "/etc/xdg".into());
        std::env::split_paths(&list)
            .filter(|dir| dir.is_absolute())
            .collect()
    }

    /// The session's desktop names, most specific first: `$XDG_CURRENT_DESKTOP`
    /// split on `:` and lowercased, the form desktop-specific file names use
    /// (`cosmic-mimeapps.list`). `unity` is named `gnome`, as
    /// freedesktop-desktop-entry's `current_desktop` names it. Empty when
    /// unset.
    #[must_use]
    pub fn current_desktops(&self) -> Vec<String> {
        let Some(value) = self.env.current_desktop.as_ref().and_then(|v| v.to_str()) else {
            return Vec::new();
        };
        value
            .split(':')
            .filter(|name| !name.is_empty())
            .map(|name| match name.to_ascii_lowercase().as_str() {
                "unity" => "gnome".to_owned(),
                lower => lower.to_owned(),
            })
            .collect()
    }

    /// The `mimeapps.list` files of the XDG MIME Applications Associations
    /// specification, highest precedence first: in the user configuration
    /// base, each system configuration directory, the user data base's
    /// `applications`, and each system data directory's `applications`, the
    /// desktop-specific `<desktop>-mimeapps.list` of each current desktop
    /// before the generic `mimeapps.list`. A base whose input is unset
    /// contributes nothing; whether each file exists is the reader's
    /// concern.
    #[must_use]
    pub fn mimeapps_lists(&self) -> Vec<PathBuf> {
        self.desktop_lists(&self.association_dirs(), "mimeapps.list")
    }

    /// The `xdg-terminals.list` files of the Default Terminal Execution
    /// specification, highest precedence first: the user configuration
    /// base, each system configuration directory, then each system data
    /// directory's `xdg-terminal-exec`, the desktop-specific
    /// `<desktop>-xdg-terminals.list` of each current desktop before the
    /// generic `xdg-terminals.list`.
    #[must_use]
    pub fn xdg_terminals_lists(&self) -> Vec<PathBuf> {
        let dirs: Vec<PathBuf> = self
            .env
            .config_home
            .iter()
            .cloned()
            .chain(self.system_config_dirs())
            .chain(
                self.system_data_dirs()
                    .into_iter()
                    .map(|dir| dir.join("xdg-terminal-exec")),
            )
            .collect();
        self.desktop_lists(&dirs, "xdg-terminals.list")
    }

    /// The directories application association lists are read from,
    /// highest precedence first: the user configuration base, each system
    /// configuration directory, the user data base's `applications`, and
    /// each system data directory's `applications`.
    fn association_dirs(&self) -> Vec<PathBuf> {
        self.env
            .config_home
            .iter()
            .cloned()
            .chain(self.system_config_dirs())
            .chain(
                self.env
                    .data_home
                    .iter()
                    .cloned()
                    .chain(self.system_data_dirs())
                    .map(|dir| dir.join("applications")),
            )
            .collect()
    }

    /// In each of `dirs`, the `<desktop>-<name>` file of each current
    /// desktop, then `name`.
    fn desktop_lists(&self, dirs: &[PathBuf], name: &str) -> Vec<PathBuf> {
        let desktops = self.current_desktops();
        dirs.iter()
            .flat_map(|dir| {
                desktops
                    .iter()
                    .map(|desktop| format!("{desktop}-{name}"))
                    .chain(std::iter::once(name.to_owned()))
                    .map(|file| dir.join(file))
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// The directories desktop entries are read from, highest precedence
    /// first, each once: the user data base's `applications`, each system
    /// data directory's `applications` in `$XDG_DATA_DIRS` order, then the
    /// user and system Flatpak exports and snapd's entries where the data
    /// directories lack them (a session that did not add them to
    /// `$XDG_DATA_DIRS` still lists its Flatpak and Snap applications).
    #[must_use]
    pub fn application_dirs(&self) -> Vec<ApplicationDir> {
        let flatpak_user = self
            .env
            .data_home
            .as_ref()
            .map(|home| home.join("flatpak/exports/share"));
        let data_dirs = self
            .env
            .data_home
            .iter()
            .cloned()
            .chain(self.system_data_dirs())
            .chain(flatpak_user.clone())
            .chain(self.flatpak_system_exports.clone())
            .chain(self.snap_desktop.clone());
        let mut dirs: Vec<ApplicationDir> = Vec::new();
        for data_dir in data_dirs {
            let path = data_dir.join("applications");
            if dirs.iter().any(|dir| dir.path == path) {
                continue;
            }
            let source = if self.env.data_home.as_ref() == Some(&data_dir) {
                ApplicationSource::User
            } else if flatpak_user.as_ref() == Some(&data_dir)
                || self.flatpak_system_exports.as_ref() == Some(&data_dir)
                || data_dir.ends_with("flatpak/exports/share")
            {
                ApplicationSource::Flatpak
            } else if self.snap_desktop.as_ref() == Some(&data_dir) {
                ApplicationSource::Snap
            } else if is_nix_profile(&data_dir) {
                ApplicationSource::Nix
            } else {
                ApplicationSource::System
            };
            dirs.push(ApplicationDir { path, source });
        }
        dirs
    }

    /// The executable search path (`$PATH`), `None` when unset.
    #[must_use]
    pub fn executable_search_path(&self) -> Option<&OsStr> {
        self.env.path.as_deref()
    }

    /// The session's message locales, most preferred first, as gettext
    /// selects them: the locale is the first set of `$LC_ALL`,
    /// `$LC_MESSAGES`, `$LANG`; unless it is `C` or `POSIX`, the languages
    /// of `$LANGUAGE` come before it. Each is normalized to
    /// `lang[_COUNTRY][@modifier]` (the `.encoding` dropped, the form
    /// desktop entry keys are localized by) and followed by the forms the
    /// Desktop Entry Specification matches it by, in its order:
    /// `lang_COUNTRY`, `lang@modifier`, `lang`. Each once. Empty for the
    /// `C` locale.
    #[must_use]
    pub fn locales(&self) -> Vec<String> {
        let locale = [&self.env.lc_all, &self.env.lc_messages, &self.env.lang]
            .into_iter()
            .flatten()
            .find_map(|value| value.to_str())
            .map(normalize_locale);
        let Some(locale) = locale.filter(|l| !matches!(l.as_str(), "C" | "POSIX")) else {
            return Vec::new();
        };
        let mut locales: Vec<String> = Vec::new();
        let languages = self
            .env
            .language
            .as_ref()
            .and_then(|value| value.to_str())
            .unwrap_or_default();
        for candidate in languages
            .split(':')
            .filter(|l| !l.is_empty())
            .map(normalize_locale)
            .chain(std::iter::once(locale))
        {
            let (base, modifier) = candidate
                .split_once('@')
                .map_or((candidate.as_str(), None), |(base, m)| (base, Some(m)));
            let language = base.split_once('_').map(|(language, _)| language);
            let forms = [
                Some(candidate.clone()),
                modifier.map(|_| base.to_owned()),
                language
                    .zip(modifier)
                    .map(|(language, modifier)| format!("{language}@{modifier}")),
                language.map(str::to_owned),
            ];
            for form in forms.into_iter().flatten() {
                if !locales.contains(&form) {
                    locales.push(form);
                }
            }
        }
        locales
    }

    /// The directories COSMIC's default shortcut configuration is read from
    /// (`<system data dir>/cosmic/com.system76.CosmicSettings.Shortcuts`),
    /// in precedence order.
    #[must_use]
    pub fn cosmic_shortcut_defaults(&self) -> Vec<PathBuf> {
        self.system_data_dirs()
            .into_iter()
            .map(|dir| {
                dir.join("cosmic")
                    .join("com.system76.CosmicSettings.Shortcuts")
            })
            .collect()
    }

    // -- External agents ----------------------------------------------------

    /// The SSH agent socket candidates in discovery order: `$SSH_AUTH_SOCK`
    /// (set by ssh-agent, sshd forwarding, or the systemd environment), then
    /// `~/.ssh/agent.sock` (a stable symlink to a forwarded agent that login
    /// hooks maintain for systemd user services, whose environment lacks
    /// the forwarded `$SSH_AUTH_SOCK`). Each candidate is present only when
    /// its input is set. Agent clients try them in order; sandboxes grant
    /// all of them.
    #[must_use]
    pub fn ssh_agent_sockets(&self) -> Vec<PathBuf> {
        self.env
            .ssh_auth_sock
            .iter()
            .cloned()
            .chain(
                self.env
                    .home
                    .iter()
                    .map(|home| home.join(".ssh").join("agent.sock")),
            )
            .collect()
    }

    /// The systemd notification socket, when it is a filesystem socket.
    /// Abstract sockets (`@`-prefixed) have no path and need no filesystem
    /// access.
    #[must_use]
    pub fn notify_socket_path(&self) -> Option<PathBuf> {
        self.env
            .notify_socket
            .as_ref()
            .filter(|value| !value.as_encoded_bytes().starts_with(b"@"))
            .map(PathBuf::from)
    }

    // -- Creation -----------------------------------------------------------

    /// Create the configuration, cache, and (when `$XDG_RUNTIME_DIR` is set)
    /// runtime directories. Directory creation is application-owned, not
    /// left to systemd tmpfiles.d or another init-system mechanism.
    ///
    /// On Unix every directory this creates is mode 0700, and the three PDS
    /// directories are set to 0700 when they already exist: they hold
    /// vaults, the audit log, clipboard history, and IPC keys.
    ///
    /// # Errors
    ///
    /// The [`config_dir`](Self::config_dir) and
    /// [`cache_dir`](Self::cache_dir) errors, and `sesame_types::v1::Error::Io`
    /// naming the directory that cannot be created or restricted.
    pub fn bootstrap(&self) -> sesame_types::v1::Result<()> {
        let mut dirs = vec![self.config_dir()?, self.cache_dir()?];
        if self.env.runtime_dir.is_some() {
            dirs.push(self.runtime_dir()?);
        }
        for dir in &dirs {
            file::create_private_dir(dir)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `test-seams` build's system root moves the files of an installed
    /// product and nothing else: the storage helper's socket, the system
    /// policy and the system journal are beneath the root, and the
    /// process's own environment, root's ownership of the system policy,
    /// and the host's process filesystem and system bus are as they were.
    #[cfg(feature = "test-seams")]
    #[test]
    fn a_system_root_moves_the_files_of_an_installed_product_alone() {
        let host = Layout::new(Environment {
            home: Some("/home/alice".into()),
            runtime_dir: Some("/run/user/1000".into()),
            ..Environment::default()
        });
        let root = Path::new("/home/alice/lifecycle/system");
        let rooted = host.clone().with_system_root(root);
        assert_eq!(
            rooted.storage_helper_socket,
            Some(root.join("run/open-sesame/storage-helper.sock"))
        );
        assert_eq!(
            rooted.storage_helper_executable,
            Some(root.join("usr/bin/sesame-storage-helper"))
        );
        assert_ne!(
            rooted.storage_helper_executable,
            host.storage_helper_executable
        );
        assert_eq!(rooted.system_policy, Some(root.join("etc/pds/policy.toml")));
        assert_eq!(
            rooted.journal_socket,
            Some(root.join("run/systemd/journal/socket"))
        );
        assert_eq!(
            rooted.journal_storage_dir,
            Some(root.join("var/log/journal"))
        );
        assert_eq!(rooted.system_owner, SystemOwner::Root);
        assert_ne!(rooted.storage_helper_socket, host.storage_helper_socket);
        assert_eq!(rooted.env, host.env);
        assert_eq!(rooted.proc_root, host.proc_root);
        assert_eq!(rooted.system_bus, host.system_bus);
        assert_eq!(rooted.machine_id, host.machine_id);
    }

    fn profile(name: &str) -> TrustProfileName {
        TrustProfileName::try_from(name).unwrap()
    }

    #[test]
    fn configuration_locations_derive_from_their_base() {
        let root = Path::new("/r");
        let layout = Layout::under(root);
        assert_eq!(layout.config_dir().unwrap(), root.join("config/pds"));
        assert_eq!(
            layout.config_file().unwrap(),
            root.join("config/pds/config.toml")
        );
        assert_eq!(
            layout.config_drop_in_dir().unwrap(),
            root.join("config/pds/config.d")
        );
        assert_eq!(
            layout.profile_config_file(&profile("work")).unwrap(),
            root.join("config/pds/profiles/work/config.toml")
        );
        assert_eq!(
            layout.installation_file().unwrap(),
            root.join("config/pds/installation.toml")
        );
        assert_eq!(
            AuditFile::ALL.map(|file| layout.audit_file(file).unwrap()),
            [
                "audit.log",
                "audit.installation",
                "audit.seed",
                "audit.genesis",
                "audit.custody.seed",
                "audit.checkpoints"
            ]
            .map(|name| root.join("config/pds").join(name))
        );
        assert_eq!(AuditFile::recovery_archive_name("7"), "audit.recovery.7");
        assert_eq!(
            layout.storage_helper_socket(),
            Some(root.join("run/open-sesame/storage-helper.sock").as_path())
        );
        assert_eq!(
            layout.config_lock_file().unwrap(),
            root.join("config/pds/.lock")
        );
        assert_eq!(
            layout.config_revision_file().unwrap(),
            root.join("config/pds/.revision")
        );
        assert_eq!(
            layout.workspaces_file().unwrap(),
            root.join("config/pds/workspaces.toml")
        );
        assert_eq!(
            layout.workspaces_drop_in_dir().unwrap(),
            root.join("config/pds/workspaces.d")
        );
        assert_eq!(
            layout.system_policy_file(),
            Some(root.join("etc/pds/policy.toml").as_path())
        );
    }

    #[test]
    fn system_cache_and_runtime_locations_derive_from_their_bases() {
        let root = Path::new("/r");
        let layout = Layout::under(root);
        assert_eq!(
            layout.machine_id_file(),
            Some(root.join("etc/machine-id").as_path())
        );
        assert_eq!(layout.proc_root(), Some(root.join("proc").as_path()));
        assert_eq!(
            layout.group_database(),
            Some(root.join("etc/group").as_path())
        );
        assert_eq!(
            layout.kernel_config_file("6.9.0"),
            Some(root.join("boot/config-6.9.0"))
        );
        assert_eq!(layout.cache_dir().unwrap(), root.join("cache/open-sesame"));
        assert_eq!(
            layout.clipboard_db().unwrap(),
            root.join("cache/open-sesame/clipboard.db")
        );
        assert_eq!(
            layout.mru_file().unwrap(),
            root.join("cache/open-sesame/mru")
        );
        assert_eq!(
            layout.frecency_db(&profile("work")).unwrap(),
            root.join("config/pds/launcher/work.frecency.db")
        );
        assert_eq!(
            layout.cosmic_config_dir().unwrap(),
            root.join("config/cosmic")
        );
        assert_eq!(layout.runtime_dir().unwrap(), root.join("runtime/pds"));
        assert_eq!(layout.keys_dir().unwrap(), root.join("runtime/pds/keys"));
        assert_eq!(
            layout.system_bus_socket().unwrap(),
            root.join("run/dbus/system_bus_socket")
        );
        assert_eq!(
            layout.wayland_socket().unwrap(),
            root.join("runtime/wayland-test")
        );
        assert_eq!(
            layout.wm_fast_path_files().unwrap(),
            (
                root.join("runtime/pds/wm-fast.lock"),
                root.join("runtime/pds/wm-fast.sock")
            )
        );
        assert_eq!(layout.workspace_root_override(), None);
        let overridden = Layout::new(Environment {
            workspace_root: Some("/srv/workspace".into()),
            ..Environment::default()
        });
        assert_eq!(
            overridden.workspace_root_override(),
            Some(Path::new("/srv/workspace"))
        );
    }

    /// The system directories sandbox grants derive from, beneath the root
    /// of a `Layout::under` layout and at their platform locations.
    #[test]
    fn system_grant_dirs_derive_from_the_platform() {
        let root = Path::new("/r");
        let under = Layout::under(root);
        assert_eq!(
            under.fontconfig_dir(),
            Some(root.join("etc/fonts").as_path())
        );
        assert_eq!(
            under.system_share_dir(),
            Some(root.join("usr/share").as_path())
        );
        assert_eq!(
            under.input_device_dir(),
            Some(root.join("dev/input").as_path())
        );
        assert_eq!(
            under.input_sysfs_dirs(),
            ["sys/class/input", "sys/devices"].map(|dir| root.join(dir))
        );
        #[cfg(target_os = "linux")]
        {
            let platform = Layout::new(Environment::default());
            assert_eq!(platform.fontconfig_dir(), Some(Path::new("/etc/fonts")));
            assert_eq!(platform.system_share_dir(), Some(Path::new("/usr/share")));
            assert_eq!(platform.input_device_dir(), Some(Path::new("/dev/input")));
            assert_eq!(
                platform.input_sysfs_dirs(),
                ["/sys/class/input", "/sys/devices"].map(PathBuf::from)
            );
        }
    }

    /// An account's layout is the specification's defaults beneath its
    /// home and logind's runtime directory, and names no session variable.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_accounts_layout_is_the_default_bases_beneath_its_home() {
        let layout = Layout::of_account(Path::new("/home/alice"), 1000);
        assert_eq!(
            layout.config_dir().unwrap(),
            Path::new("/home/alice/.config/pds")
        );
        assert_eq!(
            layout.cache_dir().unwrap(),
            Path::new("/home/alice/.cache/open-sesame")
        );
        assert_eq!(
            layout.font_cache_dir().unwrap(),
            Path::new("/home/alice/.cache/fontconfig")
        );
        assert_eq!(
            layout.runtime_dir().unwrap(),
            Path::new("/run/user/1000/pds")
        );
        assert_eq!(
            layout.session_bus_socket().unwrap(),
            Path::new("/run/user/1000/bus")
        );
        assert_eq!(
            layout
                .service_session_file(sesame_types::v1::Daemon::Secrets)
                .unwrap(),
            Path::new("/run/user/1000/pds/sesame-daemon-secrets.session")
        );
        assert!(layout.wayland_socket().is_err());
        assert_eq!(
            layout.environment(),
            &Environment {
                config_home: Some("/home/alice/.config".into()),
                cache_home: Some("/home/alice/.cache".into()),
                data_home: Some("/home/alice/.local/share".into()),
                home: Some("/home/alice".into()),
                runtime_dir: Some("/run/user/1000".into()),
                ..Environment::default()
            }
        );
    }

    /// Every variable the process environment is read for is a session
    /// variable or a process's own, and none is both: reading the process
    /// asserts the first.
    #[test]
    fn every_variable_read_is_a_session_variable_or_a_processs_own() {
        let _ = Environment::from_process();
        for name in Environment::SESSION_VARIABLES {
            assert!(!Environment::PROCESS_VARIABLES.contains(&name), "{name}");
        }
        let mut names = Environment::SESSION_VARIABLES.to_vec();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), Environment::SESSION_VARIABLES.len());
        for (name, value) in Environment::session() {
            assert!(Environment::SESSION_VARIABLES.contains(&name));
            assert!(!value.is_empty(), "{name}");
        }
    }

    #[test]
    fn vault_files_are_profile_scoped() {
        let layout = Layout::under(Path::new("/r"));
        let work = profile("work");
        let names: Vec<PathBuf> = VaultFile::ALL
            .iter()
            .map(|&file| layout.vault_file(&work, file).unwrap())
            .collect();
        let vaults = Path::new("/r/config/pds/vaults");
        assert_eq!(
            names,
            [
                vaults.join("work.db"),
                vaults.join("work.salt"),
                vaults.join("work.vault-meta"),
                vaults.join("work.password-wrap"),
                vaults.join("work.ssh-enrollment"),
                vaults.join("work.keyring-enrollment"),
            ]
        );
    }

    #[test]
    fn key_files_name_their_owner() {
        let layout = Layout::under(Path::new("/r"));
        assert_eq!(
            layout.bus_endpoint_file().unwrap(),
            Path::new("/r/runtime/pds/bus.endpoint")
        );
        let wm = sesame_types::v1::Daemon::Wm.name();
        assert_eq!(
            layout.key_file(wm, KeyFile::Checksum).unwrap(),
            Path::new("/r/runtime/pds/keys/sesame-daemon-wm/key.checksum")
        );
        assert_eq!(
            layout.principal_keys_dir(wm).unwrap(),
            Path::new("/r/runtime/pds/keys/sesame-daemon-wm")
        );
        // No principal's key directory holds another's.
        let secrets = sesame_types::v1::Daemon::Secrets.name();
        assert!(
            !layout
                .key_file(secrets, KeyFile::Private)
                .unwrap()
                .starts_with(layout.principal_keys_dir(wm).unwrap())
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bus_socket_is_in_the_runtime_dir() {
        let layout = Layout::under(Path::new("/r"));
        assert_eq!(
            layout.bus_socket().unwrap(),
            Path::new("/r/runtime/pds/bus.sock")
        );
    }

    /// The account of the process's effective uid is the login user,
    /// whatever `$USER` says: `docker exec --user`, `sudo -u`, and service
    /// managers run as an account without setting `$USER` to it. The
    /// account is the one `id -un` reports.
    #[cfg(unix)]
    #[test]
    fn the_login_user_is_the_account_of_the_effective_uid() {
        let id = std::process::Command::new("id")
            .arg("-un")
            .output()
            .expect("id runs");
        assert!(id.status.success(), "id -un: {}", id.status);
        let account = String::from_utf8(id.stdout).expect("an account name is UTF-8");
        assert_eq!(
            Environment::from_process().login_user,
            Some(OsString::from(account.trim_end()))
        );
    }

    #[test]
    fn missing_inputs_are_named() {
        let layout = Layout::new(Environment::default());
        for (result, input) in [
            (layout.config_dir(), "$XDG_CONFIG_HOME or $HOME"),
            (layout.cache_dir(), "$XDG_CACHE_HOME or $HOME"),
            (layout.runtime_dir(), "$XDG_RUNTIME_DIR"),
        ] {
            match result {
                Err(Error::Missing { input: named, .. }) => assert_eq!(named, input),
                other => panic!("expected Missing({input}), got {other:?}"),
            }
        }
        let wayland = Layout::new(Environment {
            runtime_dir: Some("/run/user/0".into()),
            ..Environment::default()
        });
        assert!(matches!(
            wayland.wayland_socket(),
            Err(Error::Missing {
                input: "$WAYLAND_DISPLAY",
                ..
            })
        ));
    }

    #[test]
    fn absolute_wayland_display_is_used_as_is() {
        let layout = Layout::new(Environment {
            runtime_dir: Some("/run/user/0".into()),
            wayland_display: Some("/tmp/compositor.sock".into()),
            ..Environment::default()
        });
        assert_eq!(
            layout.wayland_socket().unwrap(),
            Path::new("/tmp/compositor.sock")
        );
    }

    #[test]
    fn ssh_agent_socket_discovery_order() {
        let both = Layout::new(Environment {
            ssh_auth_sock: Some("/run/agent".into()),
            home: Some("/home/alice".into()),
            ..Environment::default()
        });
        assert_eq!(
            both.ssh_agent_sockets(),
            [
                PathBuf::from("/run/agent"),
                PathBuf::from("/home/alice/.ssh/agent.sock")
            ]
        );
        let conventional = Layout::new(Environment {
            home: Some("/home/alice".into()),
            ..Environment::default()
        });
        assert_eq!(
            conventional.ssh_agent_sockets(),
            [PathBuf::from("/home/alice/.ssh/agent.sock")]
        );
        assert_eq!(
            Layout::new(Environment::default()).ssh_agent_sockets(),
            Vec::<PathBuf>::new()
        );
    }

    #[test]
    fn system_data_dirs_follow_the_xdg_default_and_skip_relative_entries() {
        assert_eq!(
            Layout::new(Environment::default()).system_data_dirs(),
            [Path::new("/usr/local/share"), Path::new("/usr/share")]
        );
        let set = Layout::new(Environment {
            data_dirs: Some("/nix/profile/share:relative/share::/usr/share".into()),
            ..Environment::default()
        });
        assert_eq!(
            set.system_data_dirs(),
            [Path::new("/nix/profile/share"), Path::new("/usr/share")]
        );
        assert_eq!(
            set.cosmic_shortcut_defaults()[1],
            Path::new("/usr/share/cosmic/com.system76.CosmicSettings.Shortcuts")
        );
    }

    #[test]
    fn mimeapps_lists_follow_the_specification_order() {
        let layout = Layout::new(Environment {
            config_home: Some("/home/a/.config".into()),
            data_home: Some("/home/a/.local/share".into()),
            config_dirs: Some("/etc/xdg:relative".into()),
            data_dirs: Some("/usr/share".into()),
            current_desktop: Some("ubuntu:GNOME".into()),
            ..Environment::default()
        });
        assert_eq!(layout.current_desktops(), ["ubuntu", "gnome"]);
        let expected: Vec<PathBuf> = [
            "/home/a/.config/ubuntu-mimeapps.list",
            "/home/a/.config/gnome-mimeapps.list",
            "/home/a/.config/mimeapps.list",
            "/etc/xdg/ubuntu-mimeapps.list",
            "/etc/xdg/gnome-mimeapps.list",
            "/etc/xdg/mimeapps.list",
            "/home/a/.local/share/applications/ubuntu-mimeapps.list",
            "/home/a/.local/share/applications/gnome-mimeapps.list",
            "/home/a/.local/share/applications/mimeapps.list",
            "/usr/share/applications/ubuntu-mimeapps.list",
            "/usr/share/applications/gnome-mimeapps.list",
            "/usr/share/applications/mimeapps.list",
        ]
        .map(PathBuf::from)
        .to_vec();
        assert_eq!(layout.mimeapps_lists(), expected);
    }

    #[test]
    fn without_a_desktop_only_the_generic_lists_and_default_dirs_apply() {
        let layout = Layout::new(Environment {
            current_desktop: Some("Unity".into()),
            ..Environment::default()
        });
        assert_eq!(layout.current_desktops(), ["gnome"]);
        assert_eq!(layout.system_config_dirs(), [Path::new("/etc/xdg")]);
        let none = Layout::new(Environment::default());
        assert_eq!(none.current_desktops(), Vec::<String>::new());
        assert_eq!(
            none.mimeapps_lists(),
            [
                PathBuf::from("/etc/xdg/mimeapps.list"),
                PathBuf::from("/usr/local/share/applications/mimeapps.list"),
                PathBuf::from("/usr/share/applications/mimeapps.list"),
            ],
            "no user bases, default system directories"
        );
    }

    /// The Pop!_OS session's `$XDG_DATA_DIRS` names the Flatpak exports
    /// itself and snapd's directory last: they keep their positions. A
    /// session without them still lists them, after the data dirs.
    #[test]
    fn application_dirs_follow_the_data_dirs_and_add_the_missing_sandboxes() {
        let root = Path::new("/r");
        let with = |data_dirs: &str| {
            let mut layout = Layout::under(root);
            layout.env.data_dirs = Some(data_dirs.into());
            layout
                .application_dirs()
                .into_iter()
                .map(|dir| (dir.path, dir.source))
                .collect::<Vec<_>>()
        };
        let pop = "/usr/share/pop:/r/data/flatpak/exports/share:/r/var/lib/flatpak/exports/share:\
                   /usr/local/share:/usr/share:/r/var/lib/snapd/desktop";
        let apps = |dir: &str| PathBuf::from(dir).join("applications");
        assert_eq!(
            with(pop),
            [
                (apps("/r/data"), ApplicationSource::User),
                (apps("/usr/share/pop"), ApplicationSource::System),
                (
                    apps("/r/data/flatpak/exports/share"),
                    ApplicationSource::Flatpak
                ),
                (
                    apps("/r/var/lib/flatpak/exports/share"),
                    ApplicationSource::Flatpak
                ),
                (apps("/usr/local/share"), ApplicationSource::System),
                (apps("/usr/share"), ApplicationSource::System),
                (apps("/r/var/lib/snapd/desktop"), ApplicationSource::Snap),
            ]
        );
        assert_eq!(
            with("/run/current-system/sw/share:/usr/share"),
            [
                (apps("/r/data"), ApplicationSource::User),
                (apps("/run/current-system/sw/share"), ApplicationSource::Nix),
                (apps("/usr/share"), ApplicationSource::System),
                (
                    apps("/r/data/flatpak/exports/share"),
                    ApplicationSource::Flatpak
                ),
                (
                    apps("/r/var/lib/flatpak/exports/share"),
                    ApplicationSource::Flatpak
                ),
                (apps("/r/var/lib/snapd/desktop"), ApplicationSource::Snap),
            ]
        );
    }

    #[test]
    fn terminal_lists_follow_their_specification() {
        let layout = Layout::new(Environment {
            config_home: Some("/home/a/.config".into()),
            data_home: Some("/home/a/.local/share".into()),
            config_dirs: Some("/etc/xdg".into()),
            data_dirs: Some("/usr/share".into()),
            current_desktop: Some("COSMIC".into()),
            ..Environment::default()
        });
        let paths = |list: &[&str]| list.iter().map(PathBuf::from).collect::<Vec<_>>();
        assert_eq!(
            layout.xdg_terminals_lists(),
            paths(&[
                "/home/a/.config/cosmic-xdg-terminals.list",
                "/home/a/.config/xdg-terminals.list",
                "/etc/xdg/cosmic-xdg-terminals.list",
                "/etc/xdg/xdg-terminals.list",
                "/usr/share/xdg-terminal-exec/cosmic-xdg-terminals.list",
                "/usr/share/xdg-terminal-exec/xdg-terminals.list",
            ])
        );
    }

    #[test]
    fn locales_follow_gettext_precedence() {
        let with = |language: Option<&str>, lc_all: Option<&str>, lang: Option<&str>| {
            Layout::new(Environment {
                language: language.map(Into::into),
                lc_all: lc_all.map(Into::into),
                lang: lang.map(Into::into),
                ..Environment::default()
            })
            .locales()
        };
        assert_eq!(with(None, None, Some("pt_BR.UTF-8")), ["pt_BR", "pt"]);
        assert_eq!(
            with(Some("fr:de_DE"), None, Some("en_US.UTF-8")),
            ["fr", "de_DE", "de", "en_US", "en"]
        );
        assert_eq!(
            with(None, Some("sr_RS.UTF-8@latin"), Some("en_US.UTF-8")),
            ["sr_RS@latin", "sr_RS", "sr@latin", "sr"],
            "LC_ALL overrides LANG; the specification's matching order"
        );
        assert_eq!(
            with(Some("fr"), None, Some("C.UTF-8")),
            Vec::<String>::new(),
            "LANGUAGE is ignored in the C locale"
        );
        assert_eq!(with(None, None, None), Vec::<String>::new());
    }

    #[test]
    fn abstract_notify_socket_has_no_path() {
        let with = |value: &str| {
            Layout::new(Environment {
                notify_socket: Some(value.into()),
                ..Environment::default()
            })
            .notify_socket_path()
        };
        assert_eq!(with("@/org/freedesktop/systemd1/notify"), None);
        assert_eq!(
            with("/run/systemd/notify"),
            Some("/run/systemd/notify".into())
        );
    }

    fn system_bus_with(address: Option<&str>) -> Result<PathBuf> {
        Layout::new(Environment {
            system_bus_address: address.map(OsString::from),
            ..Environment::default()
        })
        .system_bus_socket()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn system_bus_defaults_to_the_specification_address() {
        assert_eq!(
            system_bus_with(None).unwrap(),
            Path::new("/var/run/dbus/system_bus_socket")
        );
    }

    #[test]
    fn system_bus_is_the_unix_path_of_the_address() {
        assert_eq!(
            system_bus_with(Some("unix:path=/run/dbus/system_bus_socket")).unwrap(),
            Path::new("/run/dbus/system_bus_socket")
        );
        assert_eq!(
            system_bus_with(Some("unix:path=/run/a%20b%2c,guid=0123456789abcdef")).unwrap(),
            Path::new("/run/a b,"),
            "escapes decode and a guid is allowed"
        );
    }

    #[test]
    fn a_system_bus_address_of_another_form_is_named() {
        let error = system_bus_with(Some("private-marker")).unwrap_err();
        assert!(error.to_string().contains("$DBUS_SYSTEM_BUS_ADDRESS"));
        assert!(!error.to_string().contains("private-marker"));
        for address in [
            "unix:abstract=/tmp/dbus-x",
            "tcp:host=localhost,port=1",
            "unix:path=/a;unix:path=/b",
            "unix:path=relative",
            "unix:path=",
            "unix:path=/a,path=/b",
            "unix:path=/a%2",
            "unix:path=/a%+1",
            "unix:path=/a,tmpdir=/tmp",
        ] {
            match system_bus_with(Some(address)) {
                Err(Error::Malformed { input, value, .. }) => {
                    assert_eq!(input, "$DBUS_SYSTEM_BUS_ADDRESS");
                    assert_eq!(value, address);
                }
                other => panic!("{address}: expected Malformed, got {other:?}"),
            }
        }
    }

    #[test]
    fn bootstrap_creates_config_cache_and_runtime() {
        let root = tempfile::tempdir().unwrap();
        let layout = Layout::under(root.path());
        layout.bootstrap().unwrap();
        for dir in [
            layout.config_dir().unwrap(),
            layout.cache_dir().unwrap(),
            layout.runtime_dir().unwrap(),
        ] {
            assert!(dir.is_dir(), "{}", dir.display());
        }
    }

    #[cfg(unix)]
    #[test]
    fn bootstrap_creates_owner_only_directories() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let layout = Layout::under(root.path());
        layout.bootstrap().unwrap();
        for dir in [
            layout.config_dir().unwrap(),
            layout.cache_dir().unwrap(),
            layout.runtime_dir().unwrap(),
        ] {
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700, "{}", dir.display());
        }
    }

    #[test]
    fn bootstrap_without_runtime_skips_it() {
        let root = tempfile::tempdir().unwrap();
        let layout = Layout::new(Environment {
            config_home: Some(root.path().join("config")),
            cache_home: Some(root.path().join("cache")),
            ..Environment::default()
        });
        layout.bootstrap().unwrap();
        assert!(!root.path().join("runtime").exists());
    }
}
