//! The PDS daemons: the one definition of each daemon's name, which is
//! also its bus identity (its keypair name) and its seccomp profile name.

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};

use super::exact::identifier::Build;

/// A PDS daemon.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    CBORBoundedEncodable,
    CBORBoundedDecodable,
)]
#[repr(u8)]
pub enum Daemon {
    /// The bus server and profile orchestrator.
    #[cbor(n = 0)]
    Profile,
    /// The secrets broker.
    #[cbor(n = 1)]
    Secrets,
    /// The window switcher overlay.
    #[cbor(n = 2)]
    Wm,
    /// The application launcher.
    #[cbor(n = 3)]
    Launcher,
    /// The clipboard history.
    #[cbor(n = 4)]
    Clipboard,
    /// The keyboard capture.
    #[cbor(n = 5)]
    Input,
    /// The snippets.
    #[cbor(n = 6)]
    Snippets,
}

// Each executable name is also the bus identity and the keypair name.
configuration_names!(Daemon {
    Profile => "sesame-daemon-profile",
    Secrets => "sesame-daemon-secrets",
    Wm => "sesame-daemon-wm",
    Launcher => "sesame-daemon-launcher",
    Clipboard => "sesame-daemon-clipboard",
    Input => "sesame-daemon-input",
    Snippets => "sesame-daemon-snippets",
});

impl Daemon {
    /// The prefix every daemon's name carries (a test holds it).
    const PREFIX: &'static str = "sesame-daemon-";

    /// The name without its `sesame-daemon-` prefix: the doctor's check
    /// names and the service unit's.
    #[must_use]
    pub fn short_name(self) -> &'static str {
        let name = self.name();
        name.strip_prefix(Self::PREFIX).unwrap_or(name)
    }

    /// The systemd user service for this daemon.
    #[must_use]
    pub fn unit(self) -> String {
        format!("open-sesame-{}.service", self.short_name())
    }

    /// The unit of this daemon for the account of `uid` where the system's
    /// service manager runs it: the product's domain, the daemon, the
    /// account. One per daemon and account.
    #[must_use]
    pub fn account_unit(self, uid: u32) -> String {
        format!("{}.{self}.{uid}.service", super::PRODUCT_DOMAIN)
    }

    /// The variable a daemon's process is given its
    /// [`account_unit`](Self::account_unit) in where the system's service
    /// manager runs it: a process that has it is the service, and asks for
    /// no other.
    pub const ACCOUNT_UNIT_VARIABLE: &'static str = "SESAME_ACCOUNT_UNIT";

    /// The variable the storage helper states, to the service it has the
    /// system's manager run, the helper protections that are not in
    /// effect: their configuration names, separated by commas, empty for
    /// none. The helper reads them of itself; the unit's environment is
    /// root's to set.
    pub const HELPER_UNENFORCED_VARIABLE: &'static str = "SESAME_HELPER_UNENFORCED";

    /// Whether this daemon belongs to the graphical-session desktop target.
    #[must_use]
    pub const fn desktop(self) -> bool {
        matches!(self, Self::Wm | Self::Clipboard | Self::Input)
    }

    /// The systemd user target this daemon's unit is wanted by: the
    /// desktop target for the desktop daemons, the headless one for the
    /// rest. Each is shipped by the package of its daemons.
    #[must_use]
    pub const fn target(self) -> &'static str {
        Self::target_of(self.desktop())
    }

    /// The systemd user target of the desktop daemons (`desktop`) or of the
    /// headless ones.
    #[must_use]
    pub const fn target_of(desktop: bool) -> &'static str {
        if desktop {
            "open-sesame-desktop.target"
        } else {
            "open-sesame-headless.target"
        }
    }

    /// Bus clearance assigned to this daemon's authenticated key.
    #[must_use]
    pub const fn clearance(self) -> super::SecurityLevel {
        match self {
            Self::Secrets => super::SecurityLevel::SecretsOnly,
            _ => super::SecurityLevel::Internal,
        }
    }

    /// The namespace protections the daemon's service states where the
    /// system's service manager runs it. Every daemon's file system and home
    /// are read-only outside [`writable`](Self::writable). The launcher
    /// keeps the session bus, on which it asks the user's service manager
    /// to start applications. The secrets daemon alone has a network
    /// namespace of its own.
    #[must_use]
    pub const fn unit_protections(self) -> super::UnitProtections {
        use super::UnitProtection::{Home, Network, SessionBus, System};
        super::UnitProtections::of(match self {
            Self::Secrets => &[System, Home, SessionBus, Network],
            Self::Launcher => &[System, Home],
            Self::Profile | Self::Wm | Self::Clipboard | Self::Input | Self::Snippets => {
                &[System, Home, SessionBus]
            }
        })
    }

    /// The directories the daemon writes in, which its service keeps
    /// writable under [`unit_protections`](Self::unit_protections).
    #[must_use]
    pub const fn writable(self) -> &'static [WritableDirectory] {
        use WritableDirectory::{Cache, Configuration, FontCache, Runtime};
        match self {
            Self::Profile => &[Runtime, Configuration, Cache],
            Self::Secrets | Self::Launcher => &[Runtime, Configuration],
            Self::Wm => &[Runtime, Cache, FontCache],
            Self::Clipboard => &[Runtime, Cache],
            Self::Input | Self::Snippets => &[Runtime],
        }
    }

    /// The settings of the daemon's service unit that are the same in the
    /// user's service manager and in the system's: the shipped unit states
    /// them (a test holds it to this), and the service the system's manager
    /// runs is given them.
    #[must_use]
    pub const fn service(self) -> ServiceSettings {
        const MIB: u64 = 1024 * 1024;
        ServiceSettings {
            reloads: matches!(self, Self::Profile),
            stop_within: std::time::Duration::from_secs(match self {
                // Requests in progress finish, then unconfirmed
                // application units stop.
                Self::Launcher => 10,
                _ => 5,
            }),
            open_files: match self {
                Self::Secrets => 1024,
                _ => 4096,
            },
            memory_max: match self {
                Self::Secrets => Some(256 * MIB),
                Self::Launcher => None,
                _ => Some(128 * MIB),
            },
            locks_personality: matches!(self, Self::Launcher),
        }
    }

    /// The watchdog limit of every daemon's service (`WatchdogSec=`).
    pub const WATCHDOG_LIMIT: std::time::Duration = std::time::Duration::from_mins(3);

    /// The locked-memory limit of every daemon's service
    /// (`LimitMEMLOCK=`), in bytes.
    pub const LOCKED_MEMORY: u64 = 64 * 1024 * 1024;

    /// The log filter of every daemon's service (`RUST_LOG`).
    pub const LOG_FILTER: &'static str = "info";
}

/// A session identity. A recorded identity alone grants no clearance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum Principal {
    #[cbor(n = 0)]
    Daemon(Daemon),
    /// The CLI uses the user's own key. Confined daemons only receive their own key.
    #[cbor(n = 1)]
    User,
}

impl Principal {
    /// The hub issues keys to every daemon except itself, and to the user.
    pub const ADMITTED: [Self; 7] = [
        Self::Daemon(Daemon::Secrets),
        Self::Daemon(Daemon::Wm),
        Self::Daemon(Daemon::Launcher),
        Self::Daemon(Daemon::Clipboard),
        Self::Daemon(Daemon::Input),
        Self::Daemon(Daemon::Snippets),
        Self::User,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Daemon(daemon) => daemon.name(),
            Self::User => "user",
        }
    }

    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        if name == Self::User.name() {
            Some(Self::User)
        } else {
            Daemon::named(name).map(Self::Daemon)
        }
    }

    /// Clearance assigned at key registration.
    #[must_use]
    pub const fn clearance(self) -> super::SecurityLevel {
        match self {
            Self::Daemon(daemon) => daemon.clearance(),
            Self::User => super::SecurityLevel::SecretsOnly,
        }
    }
}

impl From<Daemon> for Principal {
    fn from(daemon: Daemon) -> Self {
        Self::Daemon(daemon)
    }
}

/// A directory a daemon writes in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WritableDirectory {
    /// The product's runtime directory: keys, the bus socket, runtime files.
    Runtime,
    /// The product's configuration directory: configuration, vaults, audit.
    Configuration,
    /// The product's cache directory.
    Cache,
    /// fontconfig's cache, which need not exist.
    FontCache,
}

/// A daemon's service settings: [`Daemon::service`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceSettings {
    /// The service announces a reload (`Type=notify-reload`); otherwise it
    /// announces readiness alone (`Type=notify`).
    pub reloads: bool,
    /// How long a stop waits for the daemon to end (`TimeoutStopSec=`).
    pub stop_within: std::time::Duration,
    /// The open-file limit (`LimitNOFILE=`).
    pub open_files: u64,
    /// The memory limit in bytes (`MemoryMax=`), `None` for none.
    pub memory_max: Option<u64>,
    /// `LockPersonality=yes` and `RestrictSUIDSGID=yes`.
    pub locks_personality: bool,
}

impl ServiceSettings {
    /// The unit's `Type=`.
    #[must_use]
    pub const fn unit_type(self) -> &'static str {
        if self.reloads {
            "notify-reload"
        } else {
            "notify"
        }
    }
}

impl std::fmt::Display for Daemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

members!(BusCapabilities, BusCapability, "bus capability",
    Wm = 0 => "wm", WindowSwitcher = 1 => "window-switcher",
    Launcher = 2 => "launcher", FuzzySearch = 3 => "fuzzy-search",
    Clipboard = 4 => "clipboard", History = 5 => "history",
    Input = 6 => "input", Snippets = 7 => "snippets",
    Expansion = 8 => "expansion", Secrets = 9 => "secrets",
    SandboxProbe = 10 => "sandbox-probe",
);

members!(DaemonCapabilities, DaemonCapability, "daemon capability",
    BusClient = 0 => "BusClient", BusServer = 1 => "BusServer",
    ConfigRead = 2 => "ConfigRead", ConfigWrite = 3 => "ConfigWrite",
    Notify = 4 => "Notify", SshAgent = 5 => "SshAgent", SystemBus = 6 => "SystemBus",
    Wayland = 7 => "Wayland", SelectionReceive = 8 => "SelectionReceive",
    Overlay = 9 => "Overlay", Cache = 10 => "Cache", MruStack = 11 => "MruStack",
    Sqlite = 12 => "Sqlite", PrivateDirs = 13 => "PrivateDirs", AtomicFiles = 14 => "AtomicFiles",
    AuditLog = 15 => "AuditLog", Custody = 16 => "Custody",
);

/// What a daemon announces of itself on the bus (`DaemonStarted`): sent at
/// startup and again by its client after each key rotation, so the two
/// are the same value.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct DaemonAnnouncement {
    /// The process's incarnation: made once when the process starts and
    /// the same in every announcement it sends. A daemon's id is its
    /// key's, which a rotation changes and a restart does not; the
    /// incarnation is the reverse. A daemon announced under an incarnation
    /// other than the one it last announced has started again.
    #[cbor(n = 0)]
    pub incarnation: super::Incarnation,
    #[cbor(n = 1)]
    pub version: Build,
    /// Its bus capabilities.
    #[cbor(n = 2)]
    pub capabilities: BusCapabilities,
    /// What it runs confined by, as it applied it.
    #[cbor(n = 3)]
    pub confinement: super::Confinement,
    /// What its process runs under beside its confinement, read before its
    /// sandbox applied.
    #[cbor(n = 4)]
    pub process: super::ProcessEnforcement,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::exact::test_seams::{complete, refuses, vector, wire_cases};

    #[test]
    fn capability_sets_refuse_duplicates_and_unknown_members() {
        assert_eq!(
            BusCapabilities::new([BusCapability::Wm; 2]),
            Err("repeated bus capability")
        );
        assert_eq!(
            DaemonCapabilities::new([DaemonCapability::Notify; 2]),
            Err("repeated daemon capability")
        );
        // A set is the integer of its members' bits: 3 is the first two.
        vector(
            &BusCapabilities::new([BusCapability::WindowSwitcher, BusCapability::Wm]).unwrap(),
            &[0x03],
        );
        vector(&BusCapabilities::default(), &[0x00]);
        complete(&[0x03], |set: &BusCapabilities| {
            assert_eq!(set.names().collect::<Vec<_>>(), ["wm", "window-switcher"]);
        });
        // Bits 0 and 16: the first and the last daemon capability.
        complete(
            &[0x1a, 0x00, 0x01, 0x00, 0x01],
            |set: &DaemonCapabilities| {
                assert_eq!(set.names().collect::<Vec<_>>(), ["BusClient", "Custody"]);
            },
        );
        // Eleven bus capabilities and seventeen daemon capabilities: the
        // next bit of each is no member's.
        vector(
            &BusCapabilities::new(BusCapability::ALL).unwrap(),
            &[0x19, 0x07, 0xff],
        );
        refuses::<BusCapabilities>(&[0x19, 0x08, 0x00]);
        refuses::<DaemonCapabilities>(&[0x1a, 0x00, 0x02, 0x00, 0x00]);
        // A sequence of members is no set.
        refuses::<BusCapabilities>(&[0x82, 0x00, 0x01]);
    }

    #[test]
    fn a_daemon_and_a_principal_are_stated_by_number() {
        use Daemon::{Clipboard, Input, Launcher, Profile, Secrets, Snippets, Wm};
        wire_cases(&[
            (&[0x00][..], Profile),
            (&[0x01], Secrets),
            (&[0x02], Wm),
            (&[0x03], Launcher),
            (&[0x04], Clipboard),
            (&[0x05], Input),
            (&[0x06], Snippets),
        ]);
        wire_cases(&[
            (&[0x82, 0x00, 0x03][..], Principal::Daemon(Launcher)),
            (&[0x01], Principal::User),
        ]);
        // A daemon the registry does not hold, and a name in place of a number.
        refuses::<Principal>(&[0x82, 0x00, 0x07]);
        refuses::<Principal>(b"\x64user");
    }

    #[test]
    fn names_are_distinct_and_resolve_back() {
        let mut names: Vec<&str> = Daemon::ALL.iter().map(|d| d.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), Daemon::ALL.len());
        for daemon in Daemon::ALL {
            assert_eq!(Daemon::named(daemon.name()), Some(daemon));
            assert_eq!(daemon.to_string(), daemon.name());
        }
        assert_eq!(Daemon::named("sesame-daemon-unknown"), None);
        assert_eq!(Daemon::named("daemon-profile"), None);
    }

    /// Every daemon and account has one unit of the system's service
    /// manager, under the product's domain, and no two share one.
    #[test]
    fn an_account_unit_is_one_daemons_for_one_account() {
        assert_eq!(
            Daemon::Secrets.account_unit(1000),
            format!(
                "{}.sesame-daemon-secrets.1000.service",
                crate::v1::PRODUCT_DOMAIN
            )
        );
        let mut names: Vec<String> = Daemon::ALL
            .into_iter()
            .flat_map(|daemon| [daemon.account_unit(1000), daemon.account_unit(1001)])
            .collect();
        let count = names.len();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), count);
    }

    #[test]
    fn every_name_has_the_daemon_prefix() {
        for daemon in Daemon::ALL {
            assert_eq!(
                format!("{}{}", Daemon::PREFIX, daemon.short_name()),
                daemon.name(),
                "{daemon}"
            );
        }
    }

    /// The `[Service]` settings a shipped user unit may state. A user's
    /// service manager runs a unit that states a mount, network or other
    /// namespace setting in a user namespace that user owns (systemd
    /// `src/core/exec-invoke.c`, `exec_needs_cap_sys_admin`), where any
    /// process of the user attaches to the daemon. None of these is a
    /// setting that function reads; a setting is added here once it is
    /// held against it.
    const USER_UNIT_SETTINGS: [&str; 24] = [
        "Type",
        "NotifyAccess",
        "ExecStart",
        "Restart",
        "RestartSec",
        "TimeoutStopSec",
        "WatchdogSec",
        "NoNewPrivileges",
        "RestrictAddressFamilies",
        "SystemCallArchitectures",
        "LockPersonality",
        "RestrictSUIDSGID",
        "ConfigurationDirectory",
        "ConfigurationDirectoryMode",
        "CacheDirectory",
        "CacheDirectoryMode",
        "RuntimeDirectory",
        "RuntimeDirectoryMode",
        "LimitNOFILE",
        "LimitCORE",
        "LimitMEMLOCK",
        "MemoryMax",
        "Environment",
        "EnvironmentFile",
    ];

    /// The settings of `unit`'s `[Service]` section, by name.
    fn service_settings(unit: &str) -> Vec<&str> {
        unit.lines()
            .skip_while(|line| *line != "[Service]")
            .skip(1)
            .take_while(|line| !line.starts_with('['))
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| line.split_once('=').map_or(line, |(setting, _)| setting))
            .collect()
    }

    /// The packages ship exactly one service unit per daemon, named after
    /// it (`contrib/systemd`), starting the daemon's own executable and
    /// wanted by its target: the registry and the units cannot diverge.
    /// A unit states only settings a user's service manager applies
    /// without a user namespace.
    #[test]
    fn the_shipped_service_units_are_the_daemons() {
        let units = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contrib/systemd");
        let mut shipped: Vec<String> = std::fs::read_dir(&units)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".service"))
            .collect();
        shipped.sort();
        let mut expected: Vec<String> = Daemon::ALL.iter().map(|d| d.unit()).collect();
        expected.sort();
        assert_eq!(shipped, expected);
        for daemon in Daemon::ALL {
            let unit = std::fs::read_to_string(units.join(daemon.unit())).unwrap();
            assert!(
                unit.lines()
                    .any(|line| line == format!("WantedBy={}", daemon.target())),
                "{daemon} target membership differs from its shipped unit"
            );
            assert!(
                unit.lines()
                    .any(|line| line == format!("ExecStart=/usr/bin/{}", daemon.name())),
                "{daemon}'s shipped unit starts another executable"
            );
            let service = daemon.service();
            let megabytes = |bytes: u64| format!("{}M", bytes / (1024 * 1024));
            let mut stated = vec![
                format!("Type={}", service.unit_type()),
                format!("TimeoutStopSec={}", service.stop_within.as_secs()),
                format!("WatchdogSec={}min", Daemon::WATCHDOG_LIMIT.as_secs() / 60),
                format!("LimitNOFILE={}", service.open_files),
                "LimitCORE=0".to_owned(),
                format!("LimitMEMLOCK={}", megabytes(Daemon::LOCKED_MEMORY)),
                format!("Environment=RUST_LOG={}", Daemon::LOG_FILTER),
                "NoNewPrivileges=yes".to_owned(),
                "RestrictAddressFamilies=AF_UNIX".to_owned(),
                "SystemCallArchitectures=native".to_owned(),
            ];
            stated.extend(
                service
                    .memory_max
                    .map(|bytes| format!("MemoryMax={}", megabytes(bytes))),
            );
            if service.locks_personality {
                stated.extend([
                    "LockPersonality=yes".to_owned(),
                    "RestrictSUIDSGID=yes".to_owned(),
                ]);
            }
            for line in &stated {
                assert!(
                    unit.lines().any(|unit_line| unit_line == line),
                    "{daemon}'s shipped unit does not state {line}, which Daemon::service does"
                );
            }
            for setting in ["MemoryMax", "LockPersonality", "RestrictSUIDSGID"] {
                assert_eq!(
                    unit.lines()
                        .any(|line| line.starts_with(&format!("{setting}="))),
                    stated
                        .iter()
                        .any(|line| line.starts_with(&format!("{setting}="))),
                    "{daemon}'s shipped unit and Daemon::service differ on {setting}"
                );
            }
            let settings = service_settings(&unit);
            assert!(
                settings.contains(&"NoNewPrivileges"),
                "{daemon}'s shipped user unit states no [Service] settings that are read"
            );
            for setting in settings {
                assert!(
                    USER_UNIT_SETTINGS.contains(&setting),
                    "{daemon}'s shipped user unit sets {setting}, which is not among the \
                     settings held against exec_needs_cap_sys_admin: a setting that function \
                     reads puts the daemon in a user namespace its user owns, where any \
                     process of the user attaches to it"
                );
            }
        }
        for desktop in [false, true] {
            assert!(
                units.join(Daemon::target_of(desktop)).is_file(),
                "{} is shipped",
                Daemon::target_of(desktop)
            );
        }
    }
}
