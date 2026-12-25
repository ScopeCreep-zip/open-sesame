//! The floor under the audit log's checkpoint custody
//! (`[global.audit] custody`).

use serde::{Deserialize, Serialize};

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

impl Serialize for AuditCustodyFloor {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for AuditCustodyFloor {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        struct FloorName;

        impl serde::de::Visitor<'_> for FloorName {
            type Value = AuditCustodyFloor;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an audit custody floor name")
            }

            fn visit_str<E: serde::de::Error>(self, name: &str) -> Result<Self::Value, E> {
                AuditCustodyFloor::named(name)
                    .ok_or_else(|| E::custom("unknown audit custody floor"))
            }
        }

        input.deserialize_str(FloorName)
    }
}

/// Who holds an installation's audit checkpoints, recorded when the
/// installation is provisioned and never changed by what is reachable
/// later.
/// Wire variants: 0 `Helper`, 1 `Account`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum CustodyHolder {
    /// The storage helper, under a key and a journal that are root's.
    Helper = 0,
    /// The account itself, under a second key and a journal in its own
    /// configuration directory.
    Account = 1,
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
    use crate::v1::archive;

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
            assert_eq!(AuditCustodyFloor::named(name), Some(floor));
        }
        assert_eq!(
            archive::decode::<AuditCustodyFloor>(br#""requ\u0069re""#).unwrap(),
            Require
        );
        for invalid in [br#""Prefer""#.as_slice(), br#""require ""#, b"2", b"null"] {
            assert!(archive::decode::<AuditCustodyFloor>(invalid).is_err());
        }
    }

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
                archive::decode::<AuditCustodyFloor>(named.as_bytes()).unwrap(),
                floor
            );
        }
        assert!(archive::decode::<AuditCustodyFloor>(br#""allow""#).is_err());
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
        assert_eq!(serde_json::to_string(&Account).unwrap(), "\"Account\"");
        assert!(archive::decode::<CustodyHolder>(br#""account""#).is_err());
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
        // A floor is written as the level a file states it as.
        assert_eq!(serde_json::to_string(&floor).unwrap(), "\"require\"");
        assert_eq!(
            archive::decode::<Minimum<AuditCustodyFloor>>(br#""witnessed""#).unwrap(),
            Minimum::from(Witnessed)
        );
    }
}
