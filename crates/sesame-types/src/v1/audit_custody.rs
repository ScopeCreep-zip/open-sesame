//! The floor under the audit log's checkpoint custody
//! (`[global.audit] custody`).

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};

/// What the configuration accepts as the holder of the audit log's
/// checkpoints, ordered from least to most strict: the stricter of two
/// floors is their `max`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum AuditCustodyFloor {
    /// The storage helper holds the checkpoints where it is installed. An
    /// installation without it keeps them itself and reports that.
    #[default]
    Prefer = 0,
    /// As `prefer`, and an installation that keeps its own checkpoints
    /// has each one witnessed by the system journal, which root keeps: one
    /// with neither the helper nor the journal is not initialized and its
    /// audit log is not opened.
    Witnessed = 1,
    /// The storage helper holds the checkpoints. An installation whose
    /// checkpoints it does not hold is not initialized and its audit log
    /// is not opened.
    Require = 2,
}

configuration_names!(AuditCustodyFloor {
    Prefer => "prefer",
    Witnessed => "witnessed",
    Require => "require",
});

/// Who holds an installation's audit checkpoints, recorded when the
/// installation is provisioned and never changed by what is reachable
/// later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum CustodyHolder {
    /// The storage helper, under a key and a journal that are root's.
    #[cbor(n = 0)]
    Helper,
    /// The account itself, under a second key and a journal in its own
    /// configuration directory.
    #[cbor(n = 1)]
    Account,
}

configuration_names!(CustodyHolder { Helper => "helper", Account => "account" });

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
    /// What an installation with no recorded custody lacks and what
    /// provisions it: the profile daemon does not start for one, and a
    /// command that finds no hub states it.
    pub const UNPROVISIONED: &str =
        "the audit installation trust is not provisioned: run `sesame init`";

    /// Whether this custody meets `floor`.
    #[must_use]
    pub const fn meets(self, floor: AuditCustodyFloor) -> bool {
        match (floor, self.holder) {
            (AuditCustodyFloor::Prefer, _) | (_, CustodyHolder::Helper) => true,
            (AuditCustodyFloor::Witnessed, CustodyHolder::Account) => self.witnessed,
            (AuditCustodyFloor::Require, CustodyHolder::Account) => false,
        }
    }

    /// What holds the checkpoints, as sentences.
    #[must_use]
    pub const fn held(self) -> &'static str {
        match (self.holder, self.witnessed) {
            (CustodyHolder::Helper, _) => "The storage helper holds the audit checkpoints.",
            (CustodyHolder::Account, true) => {
                "The account holds the audit checkpoints. The system journal witnesses each."
            }
            (CustodyHolder::Account, false) => {
                "The account holds the audit checkpoints. The account is their only witness."
            }
        }
    }

    /// What this custody exposes: the rewrite of the audit history that no
    /// party detects, as a sentence. `None` for the helper's, which is the
    /// strictest.
    #[must_use]
    pub const fn undetected(self) -> Option<&'static str> {
        match (self.holder, self.witnessed) {
            (CustodyHolder::Helper, _) => None,
            (CustodyHolder::Account, true) => Some(
                "A process of the account rewrites the audit records the system journal has not \
                 yet witnessed, undetected.",
            ),
            (CustodyHolder::Account, false) => {
                Some("A process of the account rewrites the audit history, undetected.")
            }
        }
    }

    /// Hold this custody to `floor`.
    ///
    /// # Errors
    ///
    /// The line `Minimum::unmet` returns for a custody that does not meet
    /// the floor, with what holds the checkpoints.
    pub fn hold(self, floor: &super::Minimum<AuditCustodyFloor>) -> Result<(), String> {
        if self.meets(floor.level()) {
            Ok(())
        } else {
            Err(floor.unmet(self.held()))
        }
    }
}

impl super::Level for AuditCustodyFloor {
    const FLOOR: &'static str = "[global.audit] custody";

    fn remedy(self) -> String {
        match self {
            Self::Prefer => "",
            Self::Witnessed => {
                "Install the storage helper and run `sesame audit adopt-helper`, or set \
                 Storage=persistent in journald.conf."
            }
            Self::Require => "Install the storage helper and run `sesame audit adopt-helper`.",
        }
        .to_owned()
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
    fn custody_floor_accepts_only_configuration_names_in_strength_order() {
        use AuditCustodyFloor::{Prefer, Require, Witnessed};

        assert_eq!(AuditCustodyFloor::ALL, [Prefer, Witnessed, Require]);
        for (floor, code, name) in [
            (Prefer, 0, "prefer"),
            (Witnessed, 1, "witnessed"),
            (Require, 2, "require"),
        ] {
            assert_eq!(floor as u8, code);
            assert_eq!(floor.name(), name);
            assert_eq!(floor.to_string(), name);
            assert_eq!(AuditCustodyFloor::named(name), Some(floor));
        }
        for unknown in ["Prefer", "require ", "allow", ""] {
            assert_eq!(AuditCustodyFloor::named(unknown), None);
        }
        assert_eq!(AuditCustodyFloor::default(), Prefer);
        assert!(Prefer < Witnessed && Witnessed < Require);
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
        assert_eq!(Account.name(), "account");
    }

    /// A holder is its number on the wire; its configuration name is no
    /// encoding of it.
    #[test]
    fn a_holder_is_stated_by_number() {
        use crate::v1::exact::test_seams::{refuses, wire_cases};
        use CustodyHolder::{Account, Helper};
        wire_cases(&[(&[0x00][..], Helper), (&[0x01], Account)]);
        // "account"
        refuses::<CustodyHolder>(&[0x67, b'a', b'c', b'c', b'o', b'u', b'n', b't']);
    }

    /// Only the helper's custody leaves nothing undetected. A custody
    /// below the floor is refused with the floor's key and level, the
    /// layers that set it, what holds the checkpoints, and the remedy. A
    /// floor is raised by any layer and lowered by none.
    #[test]
    fn each_custody_states_what_it_leaves_undetected_and_its_refusal() {
        use super::super::Minimum;
        use AuditCustodyFloor::{Prefer, Require, Witnessed};
        use CustodyHolder::{Account, Helper};
        use std::path::Path;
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
        let unwitnessed = AuditCustody {
            holder: Account,
            witnessed: false,
        };
        let mut floor = Minimum::<AuditCustodyFloor>::default();
        assert_eq!(floor.origin(), "default");
        assert_eq!(unwitnessed.hold(&floor), Ok(()));
        // A layer that states the default raises nothing and is no origin.
        floor.raise(Path::new("a"), &Minimum::from(Prefer));
        assert_eq!(floor, Minimum::default());
        floor.raise(Path::new("/etc/pds/policy.toml"), &Minimum::from(Require));
        floor.raise(Path::new("c"), &Minimum::from(Witnessed));
        assert_eq!(floor.level(), Require);
        assert_eq!(floor.origin(), "/etc/pds/policy.toml, c");
        assert_eq!(
            unwitnessed.hold(&floor).unwrap_err(),
            "Policy: [global.audit] custody=require. Source: /etc/pds/policy.toml, c. Cause: The \
             account holds the audit checkpoints. The account is their only witness. \
             Remediation: Install the storage helper and run `sesame audit adopt-helper`."
        );
        let helper = AuditCustody {
            holder: Helper,
            witnessed: false,
        };
        assert_eq!(helper.hold(&floor), Ok(()));
    }
}
