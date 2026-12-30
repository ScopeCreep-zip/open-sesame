use dcbor::bounded::decode::construction::in_place::CanonicalKey;
use dcbor::{
    CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone, Rule, RuledText, State, Step,
    ValueRule,
};
use std::fmt;
use std::ops::Deref;

use super::error::Error;
use super::exact::identifier::Identifier;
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
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    CBORBoundedEncodable,
    CBORBoundedDecodable,
    CBORTryClone,
)]
pub struct TrustProfileName(RuledText<ProfileNameRule>);

/// The one statement of the profile name's rule: construction, decoding and
/// map keys all check it.
pub enum ProfileNameRule {}

impl ValueRule for ProfileNameRule {
    const RULE: Rule = Rule::new(&[
        State::open(&[
            Step::chars('0', '9', 1),
            Step::chars('A', 'Z', 1),
            Step::chars('a', 'z', 1),
        ]),
        State::ending(&[
            Step::chars('-', '-', 1),
            Step::chars('0', '9', 1),
            Step::chars('A', 'Z', 1),
            Step::chars('_', '_', 1),
            Step::chars('a', 'z', 1),
        ]),
    ])
    .length(1, 64);
}

impl TrustProfileName {
    pub(super) fn validate(name: &str) -> Result<(), Error> {
        RuledText::<ProfileNameRule>::check(name).map_err(|error| refused(&error))
    }
}

/// The refusal states the rule and nothing of the name.
fn refused(error: &dcbor::Error) -> Error {
    Error::Validation(match error {
        dcbor::Error::RuleLength { min, max, .. } => {
            format!("trust profile name must contain {min} to {max} bytes")
        }
        _ => "trust profile name must be ASCII letters, digits, '-' and '_', \
              starting with a letter or digit"
            .into(),
    })
}

impl TryFrom<String> for TrustProfileName {
    type Error = Error;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        RuledText::new(value)
            .map(Self)
            .map_err(|error| refused(&error))
    }
}

impl TryFrom<&str> for TrustProfileName {
    type Error = Error;

    fn try_from(value: &str) -> std::result::Result<Self, Self::Error> {
        // Refused before its storage is reserved.
        Self::validate(value)?;
        Self::try_from(super::own_text(value).map_err(Error::GuardedAllocation)?)
    }
}

impl CanonicalKey for TrustProfileName {
    fn canonical_cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.canonical_cmp(&other.0)
    }
}

/// Its equality, order and hash are its text's, so a map finds it by a `str`.
impl std::borrow::Borrow<str> for TrustProfileName {
    fn borrow(&self) -> &str {
        self
    }
}

#[test]
fn profile_fields_and_map_keys_share_the_positional_rule() {
    use super::exact::test_seams::{refuses, vector};
    use super::rpc::VaultLocks;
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
        // A dCBOR text: its length in the head up to 23 bytes, then after it.
        let length = u8::try_from(name.len()).unwrap();
        let mut wire = if length < 24 {
            vec![0x60 | length]
        } else {
            vec![0x78, length]
        };
        wire.extend_from_slice(name.as_bytes());
        // The same name as the one key of a map: {name: true}.
        let map = [&[0xa1], &wire[..], &[0xf5]].concat();
        if valid {
            let key = TrustProfileName::try_from(name).unwrap();
            vector(&key, &wire);
            let mut locks = VaultLocks::default();
            assert_eq!(locks.insert(key, true), Ok(None));
            assert_eq!(locks.get(name), Some(&true));
            vector(&locks, &map);
        } else {
            refuses::<TrustProfileName>(&wire);
            refuses::<VaultLocks>(&map);
        }
    }
    let error =
        TrustProfileName::try_from(&*format!("private-marker{}", "a".repeat(65))).unwrap_err();
    assert!(!format!("{error} {error:?}").contains("private-marker"));
}

impl Deref for TrustProfileName {
    type Target = str;

    fn deref(&self) -> &str {
        self.0.as_str()
    }
}

impl AsRef<str> for TrustProfileName {
    fn as_ref(&self) -> &str {
        self
    }
}

impl fmt::Display for TrustProfileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self)
    }
}

impl From<TrustProfileName> for String {
    fn from(name: TrustProfileName) -> String {
        name.0.into_string()
    }
}

// ============================================================================
// ProfileRef
// ============================================================================

/// Fully-qualified profile reference combining name, ID, and installation.
///
/// Used in federation contexts where a profile must be unambiguously identified
/// across installations.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct ProfileRef {
    #[cbor(n = 0)]
    pub name: TrustProfileName,
    #[cbor(n = 1)]
    pub id: ProfileId,
    #[cbor(n = 2)]
    pub installation: InstallationId,
}

#[test]
fn a_profile_reference_names_its_installation() {
    use super::exact::test_seams::{refuses, vector};
    use super::ids::{InstallationUuid, Namespace};
    use uuid::Uuid;

    // The UUIDs 77, 1 and 2, each a byte string of 16.
    let id = |last: u8| [&[0x50][..], &[0; 15], &[last]].concat();
    let installation = [&[0xa2, 0x00][..], &id(1), &[0x02], &id(2)].concat();
    let fields = [&b"\x00\x64work\x01"[..], &id(77)].concat();
    vector(
        &ProfileRef {
            name: TrustProfileName::try_from("work").unwrap(),
            id: ProfileId::from_uuid(Uuid::from_u128(77)),
            installation: InstallationId {
                id: InstallationUuid::from_uuid(Uuid::from_u128(1)),
                org_ns: None,
                namespace: Namespace::from_uuid(Uuid::from_u128(2)),
                machine_binding: None,
            },
        },
        &[&[0xa3][..], &fields, &[0x02], &installation].concat(),
    );
    refuses::<ProfileRef>(&[&[0xa2][..], &fields].concat());
}

// ============================================================================
// LaunchTag
// ============================================================================

/// A launch profile as a user names it: `name`, in the trust profile of the
/// launch, or `profile:name`, in `profile`. Only the first `:` separates.
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
pub struct LaunchTag {
    #[cbor(n = 0)]
    pub profile: Option<TrustProfileName>,
    #[cbor(n = 1)]
    pub name: Identifier,
}

impl std::str::FromStr for LaunchTag {
    type Err = Error;

    fn from_str(tag: &str) -> Result<Self, Error> {
        let (profile, name) = match tag.split_once(':') {
            Some((profile, name)) => (Some(TrustProfileName::try_from(profile)?), name),
            None => (None, tag),
        };
        let name = name.parse().map_err(|_| {
            Error::Validation(
                "launch profile name must be nonempty and hold no control character".into(),
            )
        })?;
        Ok(Self { profile, name })
    }
}

impl fmt::Display for LaunchTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(profile) = &self.profile {
            write!(f, "{profile}:")?;
        }
        fmt::Display::fmt(&self.name, f)
    }
}

#[test]
fn a_launch_tag_is_parsed_once_into_its_profile_and_name() {
    use super::exact::test_seams::{refuses, vector};

    for (text, wire) in [
        ("t", &b"\xa1\x01\x41t"[..]),
        ("p:t", b"\xa2\x00\x61p\x01\x41t"),
        // Only the first separates; the name keeps its spelling.
        ("p:a:e\u{301}", b"\xa2\x00\x61p\x01\x45a:e\xcc\x81"),
    ] {
        let tag: LaunchTag = text.parse().unwrap();
        assert_eq!(tag.to_string(), text);
        vector(&tag, wire);
    }
    for text in ["", ":a", "a:", "-a:b", "a\n", "p:\n"] {
        assert!(text.parse::<LaunchTag>().is_err(), "{text:?}");
    }
    for wire in [
        &b"\xa1\x01\x40"[..],
        b"\xa2\x00\x62-a\x01\x41b",
        b"\xa1\x00\x61p",
        b"\x43p:t",
    ] {
        refuses::<LaunchTag>(wire);
    }
}

// ============================================================================
// LaunchProfile — trust profile composition at launch time
// ============================================================================

/// Specifies which trust profiles to stack when launching an application.
///
/// Trust profiles compose: launching with `[corporate-aws, local, azure-client]`
/// means the process gets secrets from all three, with precedence determined
/// by list ordering (last = highest priority).
#[derive(Debug, Clone, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct LaunchProfile {
    /// Trust profiles to compose. Ordered by precedence: last = highest priority.
    #[cbor(n = 0)]
    pub trust_profiles: Vec<TrustProfileName>,
    /// How to handle secret key conflicts across stacked profiles.
    #[cbor(n = 1)]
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
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable,
)]
#[repr(u8)]
pub enum ConflictPolicy {
    /// Abort with actionable error, no secret leakage.
    #[default]
    #[cbor(n = 0)]
    Strict,
    /// Log warning, higher-precedence (later in list) wins.
    #[cbor(n = 1)]
    Warn,
    /// Silently use higher-precedence value.
    #[cbor(n = 2)]
    Last,
}

configuration_names!(ConflictPolicy {
    Strict => "strict",
    Warn => "warn",
    Last => "last",
});
