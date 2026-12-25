use serde::{Deserialize, Serialize};
use std::fmt;
use std::ops::Deref;

use super::error::Error;
use super::ids::ProfileId;
use super::security::InstallationId;

// ============================================================================
// TrustProfileName — validated, path-safe trust profile identifier
// ============================================================================

/// A validated, path-safe trust profile identifier.
///
/// Invariants (enforced at construction, impossible to violate):
/// - Non-empty, max 64 bytes
/// - ASCII alphanumeric, hyphens, underscores only: `[a-zA-Z0-9][a-zA-Z0-9_-]*`
/// - Not `.` or `..` (path traversal)
/// - No whitespace, no path separators, no null bytes
///
/// Maps 1:1 to a `SQLCipher` vault file: `vaults/{name}.db`
/// Maps 1:1 to a BLAKE3 KDF context: `"pds v2 vault-key {name}"`
/// Maps 1:1 to a frecency DB: `launcher/{name}.frecency.db`
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct TrustProfileName(String);

impl TrustProfileName {
    const MIN_BYTES: usize = 1;
    const MAX_BYTES: usize = 64;
    const FIRST: [(u8, u8); 3] = [(b'0', b'9'), (b'A', b'Z'), (b'a', b'z')];
    const REST: [(u8, u8); 5] = [
        (b'-', b'-'),
        Self::FIRST[0],
        Self::FIRST[1],
        (b'_', b'_'),
        Self::FIRST[2],
    ];

    /// Retain an admitted list in its original order.
    ///
    /// # Errors
    /// Refuses the list or any name reservation without publishing a prefix.
    pub fn retain_all<'a>(
        names: impl ExactSizeIterator<Item = &'a Self>,
    ) -> Result<Vec<Self>, std::collections::TryReserveError> {
        let mut retained = super::reserved(names.len())?;
        for name in names {
            retained.try_reserve(1)?;
            retained.push(Self::try_from(name)?);
        }
        Ok(retained)
    }

    pub(super) fn validate(name: &str) -> Result<(), Error> {
        if !(Self::MIN_BYTES..=Self::MAX_BYTES).contains(&name.len()) {
            return Err(Error::Validation(format!(
                "trust profile name must contain {} to {} bytes",
                Self::MIN_BYTES,
                Self::MAX_BYTES
            )));
        }
        for (index, byte) in name.bytes().enumerate() {
            let ranges: &[_] = if index == 0 {
                &Self::FIRST
            } else {
                &Self::REST
            };
            if !ranges.iter().any(|&(lo, hi)| (lo..=hi).contains(&byte)) {
                return Err(Error::Validation(format!(
                    "invalid trust profile name at byte {index}"
                )));
            }
        }
        Ok(())
    }
}

impl TryFrom<&TrustProfileName> for TrustProfileName {
    type Error = std::collections::TryReserveError;

    fn try_from(name: &TrustProfileName) -> Result<Self, Self::Error> {
        super::own_text(name.as_ref()).map(Self)
    }
}

impl TryFrom<String> for TrustProfileName {
    type Error = Error;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        Self::validate(&value)?;
        Ok(Self(value))
    }
}

impl TryFrom<&str> for TrustProfileName {
    type Error = Error;

    fn try_from(value: &str) -> std::result::Result<Self, Self::Error> {
        Self::validate(value)?;
        super::own_text(value)
            .map(Self)
            .map_err(Error::GuardedAllocation)
    }
}

impl<'de> Deserialize<'de> for TrustProfileName {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_str(super::exact::Text {
            description: "a trust profile name",
            admit: Self::validate,
            construct: |value| Ok::<_, std::convert::Infallible>(Self(value)),
        })
    }
}

#[test]
fn profile_fields_and_map_keys_share_the_positional_rule() {
    use super::{archive, exact};
    use std::collections::BTreeMap;
    for (name, valid) in [
        ("a-b", true),
        ("0_A", true),
        ("-ab", false),
        ("_ab", false),
        ("", false),
        ("é", false),
        (&"a".repeat(64), true),
        (&"a".repeat(65), false),
    ] {
        assert_eq!(TrustProfileName::try_from(name).is_ok(), valid);
        assert_eq!(TrustProfileName::try_from(name.to_owned()).is_ok(), valid);
        let map = format!("{{\"{name}\":true}}");
        assert_eq!(
            archive::decode::<BTreeMap<TrustProfileName, bool>>(map.as_bytes()).is_ok(),
            valid
        );
        let mut wire = vec![u8::try_from(name.len()).unwrap()];
        wire.extend_from_slice(name.as_bytes());
        assert_eq!(exact::decode::<TrustProfileName>(&wire).is_ok(), valid);
    }
    let error =
        TrustProfileName::try_from(&*format!("private-marker{}", "a".repeat(65))).unwrap_err();
    assert!(!format!("{error} {error:?}").contains("private-marker"));
}

impl Deref for TrustProfileName {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for TrustProfileName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TrustProfileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<TrustProfileName> for String {
    fn from(name: TrustProfileName) -> String {
        name.0
    }
}

// ============================================================================
// ProfileRef
// ============================================================================

/// Fully-qualified profile reference combining name, ID, and installation.
/// Wire keys: 0 `name` (ruled profile), 1 `id`, 2 `installation`.
///
/// Used in federation contexts where a profile must be unambiguously identified
/// across installations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileRef {
    pub name: TrustProfileName,
    pub id: ProfileId,
    pub installation: InstallationId,
}

// ============================================================================
// LaunchProfile — trust profile composition at launch time
// ============================================================================

/// Specifies which trust profiles to stack when launching an application.
///
/// Trust profiles compose: launching with `[corporate-aws, local, azure-client]`
/// means the process gets secrets from all three, with precedence determined
/// by list ordering (last = highest priority).
///
/// Wire keys: 0 `trust_profiles` (ordered ruled names), 1 `conflict_policy`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchProfile {
    /// Trust profiles to compose. Ordered by precedence: last = highest priority.
    pub trust_profiles: Vec<TrustProfileName>,
    /// How to handle secret key conflicts across stacked profiles.
    pub conflict_policy: ConflictPolicy,
}

impl LaunchProfile {
    /// Create a launch profile with a single trust profile (current usage).
    #[must_use]
    pub fn single(name: TrustProfileName) -> Self {
        Self {
            trust_profiles: vec![name],
            conflict_policy: ConflictPolicy::default(),
        }
    }
}

/// How to resolve secret key conflicts when multiple trust profiles are stacked.
/// Wire variants: 0 `Strict`, 1 `Warn`, 2 `Last`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ConflictPolicy {
    /// Abort with actionable error, no secret leakage.
    #[default]
    Strict = 0,
    /// Log warning, higher-precedence (later in list) wins.
    Warn = 1,
    /// Silently use higher-precedence value.
    Last = 2,
}

configuration_names!(ConflictPolicy {
    Strict => "strict",
    Warn => "warn",
    Last => "last",
});
