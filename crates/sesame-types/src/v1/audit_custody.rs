//! The floor under the audit log's checkpoint custody
//! (`[global.audit] custody`).

use serde::{Deserialize, Serialize};

/// What the configuration accepts as the holder of the audit log's
/// checkpoints, ordered from least to most strict: the stricter of two
/// floors is their `max`.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum AuditCustodyFloor {
    /// The storage helper holds the checkpoints where it is installed. An
    /// installation without it keeps them itself and reports that.
    #[default]
    Prefer,
    /// As `prefer`, and an installation that keeps its own checkpoints
    /// has each one witnessed by the system journal, which root keeps: one
    /// with neither the helper nor the journal is not initialized and its
    /// audit log is not opened.
    Witnessed,
    /// The storage helper holds the checkpoints. An installation whose
    /// checkpoints it does not hold is not initialized and its audit log
    /// is not opened.
    Require,
}

impl AuditCustodyFloor {
    /// Its name in the configuration.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Prefer => "prefer",
            Self::Witnessed => "witnessed",
            Self::Require => "require",
        }
    }
}

/// Who holds an installation's audit checkpoints, recorded when the
/// installation is provisioned and never changed by what is reachable
/// later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CustodyHolder {
    /// The storage helper, under a key and a journal that are root's.
    Helper,
    /// The account itself, under a second key and a journal in its own
    /// configuration directory.
    Account,
}

impl CustodyHolder {
    /// Its name in a report.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Helper => "helper",
            Self::Account => "account",
        }
    }
}

/// An installation's audit custody as it stands: who holds the
/// checkpoints, and whether the system journal witnesses each one. The
/// one statement of what each of the four states is, what it leaves
/// undetected, and which floors it meets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuditCustody {
    pub holder: CustodyHolder,
    pub witnessed: bool,
}

impl AuditCustody {
    /// Whether this custody meets `floor`.
    #[must_use]
    pub const fn meets(self, floor: AuditCustodyFloor) -> bool {
        match (floor, self.holder) {
            (AuditCustodyFloor::Prefer, _) | (_, CustodyHolder::Helper) => true,
            (AuditCustodyFloor::Witnessed, CustodyHolder::Account) => self.witnessed,
            (AuditCustodyFloor::Require, CustodyHolder::Account) => false,
        }
    }

    /// What holds the checkpoints.
    #[must_use]
    pub const fn held(self) -> &'static str {
        match (self.holder, self.witnessed) {
            (CustodyHolder::Helper, _) => {
                "the storage helper holds the audit checkpoints, under a key and a journal that \
                 are root's"
            }
            (CustodyHolder::Account, true) => {
                "this account keeps its own audit checkpoints, each witnessed by the system \
                 journal"
            }
            (CustodyHolder::Account, false) => {
                "this account keeps its own audit checkpoints and nothing apart from it \
                 witnesses them"
            }
        }
    }

    /// What this custody does not detect, `None` for the helper's.
    #[must_use]
    pub const fn undetected(self) -> Option<&'static str> {
        match (self.holder, self.witnessed) {
            (CustodyHolder::Helper, _) => None,
            (CustodyHolder::Account, true) => Some(
                "a rewrite of records the journal has not witnessed, by whoever can write this \
                 account's files",
            ),
            (CustodyHolder::Account, false) => {
                Some("a rewrite of the history by whoever can write this account's files")
            }
        }
    }

    /// The refusal of this custody under `floor`, set by the layers
    /// `origin` phrases: what holds the checkpoints, the floor, where it
    /// is set, and what meets it.
    #[must_use]
    pub fn below(self, floor: AuditCustodyFloor, origin: &str) -> String {
        format!(
            "{}; [global.audit] custody = \"{floor}\" ({origin}) does not accept that: {}",
            self.held(),
            floor.met_by()
        )
    }
}

impl AuditCustodyFloor {
    /// What meets this floor on an installation that is below it.
    #[must_use]
    pub const fn met_by(self) -> &'static str {
        match self {
            Self::Prefer => "every custody meets it",
            Self::Witnessed => {
                "install the storage helper and run `sesame audit adopt-helper`, or give the \
                 system journal persistent storage (journald.conf Storage=persistent)"
            }
            Self::Require => "install the storage helper and run `sesame audit adopt-helper`",
        }
    }
}

impl std::fmt::Display for CustodyHolder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl std::fmt::Display for AuditCustodyFloor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stricter_floor_is_the_greater_and_each_is_named_as_configured() {
        assert_eq!(AuditCustodyFloor::default(), AuditCustodyFloor::Prefer);
        assert!(AuditCustodyFloor::Witnessed > AuditCustodyFloor::Prefer);
        assert!(AuditCustodyFloor::Require > AuditCustodyFloor::Witnessed);
        for floor in [
            AuditCustodyFloor::Prefer,
            AuditCustodyFloor::Witnessed,
            AuditCustodyFloor::Require,
        ] {
            let named = serde_json::to_string(&floor).unwrap();
            assert_eq!(named, format!("\"{}\"", floor.name()));
            assert_eq!(
                serde_json::from_str::<AuditCustodyFloor>(&named).unwrap(),
                floor
            );
        }
        assert!(serde_json::from_str::<AuditCustodyFloor>("\"allow\"").is_err());
    }

    /// The helper meets every floor; the account meets `prefer`, meets
    /// `witnessed` only with a witness, and never meets `require`.
    #[test]
    fn a_custodian_meets_a_floor_by_who_it_is_and_whether_it_is_witnessed() {
        use AuditCustodyFloor::{Prefer, Require, Witnessed};
        use CustodyHolder::{Account, Helper};
        let custody = |holder, witnessed| AuditCustody { holder, witnessed };
        for floor in [Prefer, Witnessed, Require] {
            for witnessed in [false, true] {
                assert!(custody(Helper, witnessed).meets(floor));
            }
        }
        assert!(custody(Account, false).meets(Prefer));
        assert!(custody(Account, true).meets(Witnessed));
        assert!(!custody(Account, false).meets(Witnessed));
        assert!(!custody(Account, true).meets(Require));
        assert_eq!(serde_json::to_string(&Account).unwrap(), "\"account\"");
    }

    /// Only the helper's custody leaves nothing undetected, and a refusal
    /// names the holder, the floor, where it is set and what meets it.
    #[test]
    fn each_custody_states_what_it_leaves_undetected_and_its_refusal() {
        use CustodyHolder::{Account, Helper};
        for witnessed in [false, true] {
            let helper = AuditCustody {
                holder: Helper,
                witnessed,
            };
            let account = AuditCustody {
                holder: Account,
                witnessed,
            };
            assert_eq!(helper.undetected(), None);
            assert!(account.undetected().is_some());
        }
        let said = AuditCustody {
            holder: Account,
            witnessed: false,
        }
        .below(AuditCustodyFloor::Require, "set by /etc/pds/policy.toml");
        for part in [
            "nothing apart from it witnesses",
            "custody = \"require\"",
            "set by /etc/pds/policy.toml",
            "sesame audit adopt-helper",
        ] {
            assert!(said.contains(part), "{said} lacks {part}");
        }
    }
}
