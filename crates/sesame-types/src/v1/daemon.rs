//! The PDS daemons: the one definition of each daemon's name, which is
//! also its bus identity (its keypair name) and its seccomp profile name.

/// A PDS daemon.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum Daemon {
    /// The bus server and profile orchestrator.
    Profile,
    /// The secrets broker.
    Secrets,
    /// The window switcher overlay.
    Wm,
    /// The application launcher.
    Launcher,
    /// The clipboard history.
    Clipboard,
    /// The keyboard capture.
    Input,
    /// The snippets.
    Snippets,
}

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

    /// Every daemon.
    pub const ALL: [Self; 7] = [
        Self::Profile,
        Self::Secrets,
        Self::Wm,
        Self::Launcher,
        Self::Clipboard,
        Self::Input,
        Self::Snippets,
    ];

    /// The daemon's name: its executable, bus identity, and keypair name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Profile => "sesame-daemon-profile",
            Self::Secrets => "sesame-daemon-secrets",
            Self::Wm => "sesame-daemon-wm",
            Self::Launcher => "sesame-daemon-launcher",
            Self::Clipboard => "sesame-daemon-clipboard",
            Self::Input => "sesame-daemon-input",
            Self::Snippets => "sesame-daemon-snippets",
        }
    }

    /// The daemon named `name`, `None` for any other name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|daemon| daemon.name() == name)
    }
}

impl std::fmt::Display for Daemon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// What a daemon announces of itself on the bus (`DaemonStarted`): sent at
/// startup and again by its client after each key rotation, so the two
/// are the same value.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DaemonAnnouncement {
    /// The process's incarnation: made once when the process starts and
    /// the same in every announcement it sends. A daemon's id is its
    /// key's, which a rotation changes and a restart does not; the
    /// incarnation is the reverse. A daemon announced under an incarnation
    /// other than the one it last announced has started again.
    pub incarnation: uuid::Uuid,
    pub version: String,
    /// Its bus capabilities.
    pub capabilities: Vec<String>,
    /// What it runs confined by, as it applied it.
    pub confinement: super::Confinement,
    /// What its process runs under beside its confinement, read before its
    /// sandbox applied.
    pub process: super::ProcessPosture,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_distinct_and_resolve_back() {
        let mut names: Vec<&str> = Daemon::ALL.iter().map(|d| d.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), Daemon::ALL.len());
        for daemon in Daemon::ALL {
            assert_eq!(Daemon::from_name(daemon.name()), Some(daemon));
            assert_eq!(daemon.to_string(), daemon.name());
        }
        assert_eq!(Daemon::from_name("sesame-daemon-unknown"), None);
        assert_eq!(Daemon::from_name("daemon-profile"), None);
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

    /// The packages ship exactly one service unit per daemon, named after
    /// it (`contrib/systemd`), starting the daemon's own executable and
    /// wanted by its target: the registry and the units cannot diverge.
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
