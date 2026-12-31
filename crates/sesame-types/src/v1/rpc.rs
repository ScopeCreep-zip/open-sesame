use dcbor::bounded::decode::construction::in_place::CanonicalMap;
use dcbor::deranged::RangedU64;
use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone};

use super::GuardedText;
use super::exact::identifier::{Identifier, Text};
use super::ids::{ClipboardEntryId, ProfileId};
use super::profile::{LaunchTag, TrustProfileName};
use super::security::SensitivityClass;

/// Whether each vault is locked, by its profile. The order is the codec's: a
/// shorter name first.
pub type VaultLocks = CanonicalMap<TrustProfileName, bool>;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
#[repr(u8)]
pub enum InventoryFailure {
    #[cbor(n = 0)]
    Layout,
    #[cbor(n = 1)]
    Io,
    #[cbor(n = 2)]
    InvalidName,
    #[cbor(n = 3)]
    NotFile,
}

impl InventoryFailure {
    #[must_use]
    pub const fn class(self) -> &'static str {
        match self {
            Self::Layout => "vault-layout-unavailable",
            Self::Io => "vault-inventory-io",
            Self::InvalidName => "invalid-vault-name",
            Self::NotFile => "invalid-vault-file",
        }
    }
}

#[derive(Debug, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
#[repr(u8)]
pub enum VaultInventory {
    #[cbor(n = 0)]
    Known(VaultLocks),
    #[cbor(n = 1)]
    Unavailable(InventoryFailure),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum AccountFailure {
    #[cbor(n = 0)]
    Uninitialized,
    #[cbor(n = 1)]
    Awaiting,
    #[cbor(n = 2)]
    Restarted,
    #[cbor(n = 3)]
    Disconnected,
    #[cbor(n = 4)]
    Unanswered,
    #[cbor(n = 5)]
    WrongReply,
    #[cbor(n = 6)]
    Expired,
}

impl AccountFailure {
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Uninitialized => "installation is not initialized: no vault exists yet",
            Self::Awaiting => {
                "the secrets daemon has given no account of its vaults since the profile daemon started"
            }
            Self::Restarted => {
                "the secrets daemon started again and has given no account of its vaults yet"
            }
            Self::Disconnected => "sesame-daemon-secrets holds no session with the hub",
            Self::Unanswered => "the secrets daemon did not answer",
            Self::WrongReply => "the secrets daemon answered with an unexpected reply",
            Self::Expired => "the secrets daemon's last account of its vaults expired",
        }
    }
}

/// What the hub knows of the secrets daemon's vaults: what the secrets
/// daemon last said, with how long ago it said it, or that nothing it said
/// is recent enough to report. The hub reports what it was told and when;
/// it does not report a vault locked, or a profile active, that nothing
/// recent says is.
#[derive(Debug, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum VaultsObserved {
    /// The secrets daemon's own account, `observed_ms_ago` milliseconds
    /// before the reply was made.
    #[cbor(n = 0)]
    Observed {
        #[cbor(n = 0)]
        observed_ms_ago: u64,
        #[cbor(n = 1)]
        active_profiles: Vec<TrustProfileName>,
        /// Per-profile lock state (true = locked); an error when the
        /// secrets daemon could not read its inventory.
        #[cbor(n = 2)]
        lock_state: VaultInventory,
        /// Why the latest request for the account went unanswered, when it
        /// did: the account is then the one before, standing with its age.
        /// `None` when the secrets daemon answered the latest request.
        #[cbor(n = 3)]
        unrenewed: Option<AccountFailure>,
    },
    /// The secrets daemon has not answered within the time its last
    /// account stands for, or has given none since it started: whether a
    /// vault is locked or a profile active is not known. `reason` says
    /// why. A reader that decides on it treats nothing as unlocked or
    /// active.
    #[cbor(n = 1)]
    Unknown {
        #[cbor(n = 0)]
        reason: AccountFailure,
    },
}

impl VaultsObserved {
    /// Whether every inventoried vault is locked. An empty inventory has
    /// no unlocked vaults; an unavailable inventory gives no answer.
    #[must_use]
    pub fn locked(&self) -> Option<bool> {
        match self {
            Self::Observed {
                lock_state: VaultInventory::Known(states),
                ..
            } => Some(states.iter().all(|(_, &locked)| locked)),
            Self::Observed {
                lock_state: VaultInventory::Unavailable(_),
                ..
            }
            | Self::Unknown { .. } => None,
        }
    }
}

/// Summary of a profile for list responses.
#[derive(Debug, Clone, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct ProfileSummary {
    #[cbor(n = 0)]
    pub id: ProfileId,
    #[cbor(n = 1)]
    pub name: TrustProfileName,
    /// Whether this profile's vault is open and serving secrets, as the
    /// secrets daemon last said; `None` when that is not known
    /// ([`VaultsObserved::Unknown`]).
    #[cbor(n = 2)]
    pub is_active: Option<bool>,
    /// Whether this profile is the default for new unscoped launches.
    #[cbor(n = 3)]
    pub is_default: bool,
}

/// Part of the original UTF-8 name, as the byte it starts at and its length in
/// bytes, so that none can end before it starts. It may be empty.
///
/// ```compile_fail,E0451
/// let _ = sesame_types::v1::NameMatch { start: 4, length: 1 };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct NameMatch {
    #[cbor(n = 0)]
    start: u32,
    #[cbor(n = 1)]
    length: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid launcher name match offsets")]
pub struct InvalidNameMatch;

impl TryFrom<std::ops::Range<usize>> for NameMatch {
    type Error = InvalidNameMatch;

    fn try_from(range: std::ops::Range<usize>) -> Result<Self, Self::Error> {
        let length = range.end.checked_sub(range.start).ok_or(InvalidNameMatch)?;
        Ok(Self {
            start: u32::try_from(range.start).map_err(|_| InvalidNameMatch)?,
            length: u32::try_from(length).map_err(|_| InvalidNameMatch)?,
        })
    }
}

impl NameMatch {
    /// Resolve the match only on character boundaries within this name.
    #[must_use]
    pub fn in_name(self, name: &str) -> Option<std::ops::Range<usize>> {
        let start = usize::try_from(self.start).ok()?;
        let end = start.checked_add(usize::try_from(self.length).ok()?)?;
        name.get(start..end).map(|_| start..end)
    }
}

/// Finite, nonnegative binary64; +0.0 is the only zero. The search engine
/// sums positive decay weights and scales unsigned scores
/// (`sesame_fuzzy` `frecency.rs`, `search.rs`, `index.rs`).
///
/// It is held and sent as its bits, which ascend with the value over this
/// domain and leave it for a negative, an infinity and a NaN. So the integer's
/// range is the domain, checked by every decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct FiniteRank(RangedU64<0, { f64::MAX.to_bits() }>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("launcher rank is negative or nonfinite")]
pub struct InvalidRank;

impl TryFrom<f64> for FiniteRank {
    type Error = InvalidRank;

    fn try_from(value: f64) -> Result<Self, Self::Error> {
        RangedU64::new(value.to_bits()).map(Self).ok_or(InvalidRank)
    }
}

impl From<FiniteRank> for f64 {
    fn from(value: FiniteRank) -> Self {
        Self::from_bits(value.0.get())
    }
}

/// A single launcher result entry: a listed application and what a
/// picker shows and launches of it.
#[derive(Debug, Clone, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct LaunchResult {
    #[cbor(n = 0)]
    pub entry_id: Identifier,
    /// The localized name, in its original spelling.
    #[cbor(n = 1)]
    pub name: Text,
    #[cbor(n = 2)]
    pub generic_name: Option<Text>,
    #[cbor(n = 3)]
    pub comment: Option<Text>,
    #[cbor(n = 4)]
    pub icon: Option<Text>,
    /// The entry's desktop actions (`Actions=`), in declared order.
    #[cbor(n = 5)]
    pub actions: Vec<EntryAction>,
    /// The app ids the application's windows report: the entry id, its
    /// `StartupWMClass`, its Flatpak id and its Snap app name.
    #[cbor(n = 6)]
    pub window_app_ids: Vec<Identifier>,
    /// The byte ranges of `name` the query matched, ascending, on
    /// character boundaries: what a picker highlights. Empty when the
    /// query matched another field, or was empty.
    #[cbor(n = 7)]
    pub name_matches: Vec<NameMatch>,
    /// The result's place in the one search order (`sesame_fuzzy::v1::RankKey`),
    /// so a picker ranks it with its own matches (windows) by one
    /// comparator.
    #[cbor(n = 8)]
    pub rank: MatchRank,
}

/// A match's rank key across a process boundary (`sesame_fuzzy::v1::RankKey`,
/// pinning aside: pins are the picker's).
#[derive(Debug, Clone, Copy, PartialEq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct MatchRank {
    /// The tier's number (`sesame_fuzzy::v1::Tier::number`), 0 for an exact
    /// match.
    #[cbor(n = 0)]
    pub tier: u8,
    /// How often the entry was chosen for the query (decayed).
    #[cbor(n = 1)]
    pub chosen: FiniteRank,
    /// The rank of the field matched.
    #[cbor(n = 2)]
    pub field_rank: u8,
    /// The index of the field word the match starts in.
    #[cbor(n = 3)]
    pub position: u32,
    /// The match score scaled by frecency.
    #[cbor(n = 4)]
    pub score: FiniteRank,
}

/// The usage standing of the application a window app id resolves to, for
/// a query (`LaunchQuery::window_app_ids`): what ranks the application's
/// windows by the same usage that ranks its launch (`sesame_fuzzy::v1::Standing`).
#[derive(Debug, Clone, PartialEq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct AppStanding {
    /// The window app id, as asked.
    #[cbor(n = 0)]
    pub app_id: Identifier,
    /// How often the application was chosen for the query (decayed).
    #[cbor(n = 1)]
    pub chosen: FiniteRank,
    /// The application's frecency over the profile's highest, in thousandths.
    #[cbor(n = 2)]
    pub frecency: super::PerMille,
}

/// An application's recorded usage in a profile (`LaunchUsage`): how
/// often it was chosen for the query asked (decayed, by the prefix rule of
/// the search), and its frecency over the profile's highest, in thousandths.
#[derive(Debug, Clone, PartialEq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct UsageEntry {
    #[cbor(n = 0)]
    pub entry_id: Identifier,
    #[cbor(n = 1)]
    pub chosen: FiniteRank,
    #[cbor(n = 2)]
    pub frecency: super::PerMille,
}

#[derive(Debug, PartialEq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum UsageResult {
    #[cbor(n = 0)]
    Entries(Vec<UsageEntry>),
    #[cbor(n = 1)]
    InvalidProfile,
    #[cbor(n = 2)]
    Unavailable,
}

/// How many launches and choices a `LaunchForget` deleted, or why none is
/// known to be. Only [`Self::Unconfirmed`] can follow a deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum ForgetResult {
    #[cbor(n = 0)]
    Forgotten(u64),
    #[cbor(n = 1)]
    InvalidProfile,
    #[cbor(n = 2)]
    Unresolved,
    #[cbor(n = 3)]
    Unavailable,
    #[cbor(n = 4)]
    Unconfirmed,
}

/// What a `LaunchForget` forgets in a profile's usage.
#[derive(Debug, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum ForgetTarget {
    /// Every launch and choice.
    #[cbor(n = 0)]
    All,
    /// The application `name` resolves to (an entry ID, or a name one
    /// entry answers to, as a launch resolves it): every launch and choice
    /// of it, or only its choices for `query` when one is given.
    #[cbor(n = 1)]
    App {
        #[cbor(n = 0)]
        name: Identifier,
        #[cbor(n = 1)]
        query: Option<Text>,
    },
}

/// A desktop action of an entry: its id in `Actions=` and its localized
/// name.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
pub struct EntryAction {
    #[cbor(n = 0)]
    pub id: Identifier,
    #[cbor(n = 1)]
    pub name: Text,
}

/// What a `LaunchExecute` starts: an entry, or one of its desktop actions.
#[derive(Debug, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum LaunchTarget {
    #[cbor(n = 0)]
    Entry {
        #[cbor(n = 0)]
        id: Identifier,
    },
    #[cbor(n = 1)]
    Action {
        #[cbor(n = 0)]
        id: Identifier,
        #[cbor(n = 1)]
        action: Identifier,
    },
}

impl LaunchTarget {
    /// The entry id the target names.
    #[must_use]
    pub fn entry_id(&self) -> &str {
        match self {
            Self::Entry { id } | Self::Action { id, .. } => id.as_str(),
        }
    }
}

/// What a `LaunchExecute` asks sesame-daemon-launcher to do.
#[derive(PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct LaunchExecuteRequest {
    /// The entry, or desktop action, to start.
    #[cbor(n = 0)]
    pub target: LaunchTarget,
    /// The trust profile the launch runs under: `SESAME_PROFILE` of a
    /// started process, and the profile the launch's use is recorded
    /// under for frecency; the default profile when `None`. An entry
    /// activated over D-Bus receives no environment
    /// (`LaunchOutcome::Activated`).
    #[cbor(n = 1)]
    pub profile: Option<TrustProfileName>,
    /// Launch profile tags to compose for environment injection.
    #[cbor(n = 2)]
    pub tags: Vec<LaunchTag>,
    /// Additional arguments appended to the entry's command line.
    #[cbor(n = 3)]
    pub launch_args: Vec<Text>,
    /// Files or URIs to open, substituted for the command line's
    /// `%f %F %u %U` field codes.
    #[cbor(n = 4)]
    pub uris: Vec<Text>,
    /// The `xdg_activation_v1` token the requester minted for the
    /// launched application's first window, passed to the process that
    /// creates it as `XDG_ACTIVATION_TOKEN` and `DESKTOP_STARTUP_ID`.
    #[cbor(n = 5)]
    pub activation_token: Option<Text>,
    /// The search query, as typed, the target was chosen from among the
    /// results of (`LaunchQuery`): a launch that starts records the target
    /// as a choice for it, ranked first when the same query is typed
    /// again. `None` for a launch not chosen from a search.
    #[cbor(n = 6)]
    pub query: Option<Text>,
}

impl std::fmt::Debug for LaunchExecuteRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaunchExecuteRequest")
            .field("tags", &self.tags.len())
            .field("arguments", &self.launch_args.len())
            .field("uris", &self.uris.len())
            .finish_non_exhaustive()
    }
}

/// One row of the picker's `?` view (`WmHints`): an open window, or an
/// application a statically assigned key launches because none of its
/// windows is open.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct HintEntry {
    /// Every key that selects the window or launches the application, as
    /// its badge shows them.
    #[cbor(n = 0)]
    pub keys: Text,
    /// The application's name, as the picker shows it.
    #[cbor(n = 1)]
    pub app: Text,
    /// The window's title; empty for an application that is not open.
    #[cbor(n = 2)]
    pub title: Text,
    /// Whether the row is an open window (a key focuses it) rather than an
    /// application a key launches.
    #[cbor(n = 3)]
    pub open: bool,
}

/// The application a launch name resolves to (a key binding's `launch`):
/// the entry sesame-daemon-launcher would start for it and the app ids its
/// windows report.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
pub struct LaunchApp {
    /// The name asked about, as given.
    #[cbor(n = 0)]
    pub name: Identifier,
    /// The entry it resolves to (the desktop-file ID, without `.desktop`).
    #[cbor(n = 1)]
    pub entry_id: Identifier,
    /// The app ids the application's windows report.
    #[cbor(n = 2)]
    pub window_app_ids: Vec<Identifier>,
}

/// A clipboard history entry summary.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct ClipboardEntry {
    #[cbor(n = 0)]
    pub entry_id: ClipboardEntryId,
    #[cbor(n = 1)]
    pub content_type: Text,
    #[cbor(n = 2)]
    pub sensitivity: SensitivityClass,
    #[cbor(n = 3)]
    pub profile_id: ProfileId,
    /// Truncated preview (first 80 chars).
    #[cbor(n = 4)]
    pub preview: GuardedText,
    #[cbor(n = 5)]
    pub timestamp_ms: u64,
}

/// Input layer information.
#[derive(Debug, Clone, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct InputLayerInfo {
    #[cbor(n = 0)]
    pub name: Identifier,
    #[cbor(n = 1)]
    pub is_active: bool,
    #[cbor(n = 2)]
    pub remap_count: u32,
}

/// Snippet information.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct SnippetInfo {
    #[cbor(n = 0)]
    pub trigger: Identifier,
    #[cbor(n = 1)]
    pub template_preview: GuardedText,
}

impl std::fmt::Debug for ClipboardEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClipboardEntry")
            .field("entry_id", &self.entry_id)
            .field("content_type", &self.content_type)
            .field("sensitivity", &self.sensitivity)
            .field("profile_id", &self.profile_id)
            .field("timestamp_ms", &self.timestamp_ms)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for SnippetInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnippetInfo")
            .field("trigger", &self.trigger)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::exact::test_seams::{complete, refuses, vector, wire_cases};

    fn id(text: &str) -> Identifier {
        Identifier::new(text).unwrap()
    }

    fn rank(value: f64) -> FiniteRank {
        FiniteRank::try_from(value).unwrap()
    }

    #[test]
    fn launch_standings_require_complete_per_mille_frecency() {
        // {0: h'61', 1: the bits of 1.5, 2: thousandths}
        let prefix = b"\xa3\x00\x41a\x01\x1b\x3f\xf8\0\0\0\0\0\0\x02";
        let full = [prefix.as_slice(), b"\x19\x03\xe8"].concat();
        let frecency = crate::v1::PerMille::try_from(1000).unwrap();
        vector(
            &AppStanding {
                app_id: id("a"),
                chosen: rank(1.5),
                frecency,
            },
            &full,
        );
        vector(
            &UsageEntry {
                entry_id: id("a"),
                chosen: rank(1.5),
                frecency,
            },
            &full,
        );
        let over = [prefix.as_slice(), b"\x19\x03\xe9"].concat();
        refuses::<AppStanding>(&over);
        refuses::<UsageEntry>(&over);
    }

    #[test]
    fn a_rank_is_finite_nonnegative_and_has_one_zero() {
        for (value, wire) in [
            (0.0, &b"\x00"[..]),
            (f64::from_bits(1), b"\x01"),
            (0.5, b"\x1b\x3f\xe0\0\0\0\0\0\0"),
            (1.0, b"\x1b\x3f\xf0\0\0\0\0\0\0"),
            (f64::MAX, b"\x1b\x7f\xef\xff\xff\xff\xff\xff\xff"),
        ] {
            vector(&rank(value), wire);
            assert_eq!(f64::from(rank(value)).to_bits(), value.to_bits());
        }
        for (value, wire) in [
            (f64::INFINITY, b"\x1b\x7f\xf0\0\0\0\0\0\0"),
            (f64::NAN, b"\x1b\x7f\xf8\0\0\0\0\0\0"),
            (-0.0, b"\x1b\x80\0\0\0\0\0\0\0"),
            (-1.0, b"\x1b\xbf\xf0\0\0\0\0\0\0"),
            (f64::NEG_INFINITY, b"\x1b\xff\xf0\0\0\0\0\0\0"),
        ] {
            assert_eq!(FiniteRank::try_from(value), Err(InvalidRank));
            refuses::<FiniteRank>(wire);
        }
        // A float, which is not how a rank is sent.
        refuses::<FiniteRank>(b"\xf9\x3e\x00");
    }

    #[test]
    fn a_match_rank_checks_each_of_its_numbers() {
        let one = b"\x1b\x3f\xf0\0\0\0\0\0\0";
        let wire = |chosen: &[u8], score: &[u8]| {
            [b"\xa5\x00\x00\x01", chosen, b"\x02\x01\x03\x07\x04", score].concat()
        };
        vector(
            &MatchRank {
                tier: 0,
                chosen: rank(1.0),
                field_rank: 1,
                position: 7,
                score: rank(0.0),
            },
            &wire(one, b"\x00"),
        );
        let negative = b"\x1b\xbf\xf0\0\0\0\0\0\0";
        refuses::<MatchRank>(&wire(negative, one));
        refuses::<MatchRank>(&wire(one, negative));
    }

    #[test]
    fn a_name_match_lies_on_the_names_own_characters() {
        let span = NameMatch::try_from(1..4).unwrap();
        vector(&span, b"\xa2\x00\x01\x01\x03");
        assert_eq!(span.in_name("xe\u{301}"), Some(1..4));
        assert_eq!(span.in_name("x\u{e9}"), None);
        assert_eq!(span.in_name("\u{e9}abc"), None);
        assert_eq!(
            NameMatch::try_from(4..4).unwrap().in_name("abcd"),
            Some(4..4)
        );
        let (start, end) = (4, 1);
        assert_eq!(NameMatch::try_from(start..end), Err(InvalidNameMatch));
        #[cfg(target_pointer_width = "64")]
        assert_eq!(NameMatch::try_from(0..usize::MAX), Err(InvalidNameMatch));
        // The greatest of both is admitted and is in no name.
        let most = NameMatch {
            start: u32::MAX,
            length: u32::MAX,
        };
        vector(
            &most,
            b"\xa2\x00\x1a\xff\xff\xff\xff\x01\x1a\xff\xff\xff\xff",
        );
        assert_eq!(most.in_name("abcd"), None);
        refuses::<NameMatch>(b"\xa3\x00\x01\x01\x03\x02\x00");
        refuses::<NameMatch>(b"\xa2\x00\x01\x01\x1b\0\0\0\x01\0\0\0\0");
    }

    #[test]
    fn unknown_vaults_require_one_closed_reason() {
        let reasons = [
            AccountFailure::Uninitialized,
            AccountFailure::Awaiting,
            AccountFailure::Restarted,
            AccountFailure::Disconnected,
            AccountFailure::Unanswered,
            AccountFailure::WrongReply,
            AccountFailure::Expired,
        ];
        for (code, reason) in (0u8..).zip(reasons) {
            vector(
                &VaultsObserved::Unknown { reason },
                &[0x82, 1, 0xa1, 0, code],
            );
        }
        for wire in [b"\x82\x01\xa1\x00\x07".as_slice(), b"\x82\x01\xa0", b"\x01"] {
            refuses::<VaultsObserved>(wire);
        }
    }

    #[test]
    fn an_observation_carries_its_age_and_its_inventory() {
        let observed = VaultsObserved::Observed {
            observed_ms_ago: 7,
            active_profiles: vec![TrustProfileName::try_from("p").unwrap()],
            lock_state: VaultInventory::Unavailable(InventoryFailure::Io),
            unrenewed: Some(AccountFailure::Unanswered),
        };
        vector(
            &observed,
            b"\x82\x00\xa4\x00\x07\x01\x81\x61p\x02\x82\x01\x01\x03\x04",
        );
        assert_eq!(observed.locked(), None);
    }

    #[test]
    fn launch_and_forget_targets_name_checked_ids() {
        vector(
            &LaunchTarget::Entry { id: id("a") },
            b"\x82\x00\xa1\x00\x41a",
        );
        vector(
            &LaunchTarget::Action {
                id: id("a"),
                action: id("b"),
            },
            b"\x82\x01\xa2\x00\x41a\x01\x41b",
        );
        vector(&ForgetTarget::All, b"\x00");
        vector(
            &ForgetTarget::App {
                name: id("a"),
                query: Some("e\u{301}".into()),
            },
            b"\x82\x01\xa2\x00\x41a\x01\x43e\xcc\x81",
        );
        vector(
            &ForgetTarget::App {
                name: id("a"),
                query: None,
            },
            b"\x82\x01\xa1\x00\x41a",
        );
        for wire in [
            b"\x02".as_slice(),
            b"\x82\x01\xa2\x00\x40\x01\x41b",
            b"\x82\x01\xa1\x01\x41b",
        ] {
            refuses::<LaunchTarget>(wire);
            refuses::<ForgetTarget>(wire);
        }
        // An action needs its own id.
        refuses::<LaunchTarget>(b"\x82\x01\xa1\x00\x41a");
    }

    #[test]
    fn a_launch_carries_every_text_in_its_own_spelling() {
        vector(
            &LaunchExecuteRequest {
                target: LaunchTarget::Entry { id: id("a") },
                profile: Some(TrustProfileName::try_from("p").unwrap()),
                tags: vec!["p:t".parse().unwrap(), "t".parse().unwrap()],
                launch_args: vec!["e\u{301}".into()],
                uris: vec!["u".into()],
                activation_token: Some("k".into()),
                query: Some("q".into()),
            },
            b"\xa7\x00\x82\x00\xa1\x00\x41a\x01\x61p\
              \x02\x82\xa2\x00\x61p\x01\x41t\xa1\x01\x41t\
              \x03\x81\x43e\xcc\x81\x04\x81\x41u\x05\x41k\x06\x41q",
        );
    }

    /// Each text of a launch is UTF-8 or the launch is refused, and none of
    /// them is shown: a diagnostic counts them.
    #[test]
    fn a_launchs_texts_are_utf8_and_never_shown() {
        // {0: [0, {0: h'61'}], 2: [], 3: [h'62'], 4: [h'63'], 5: h'64', 6: h'65'}
        let wire = b"\xa6\x00\x82\x00\xa1\x00\x41a\x02\x80\
                     \x03\x81\x41b\x04\x81\x41c\x05\x41d\x06\x41e";
        complete(wire, |request: &LaunchExecuteRequest| {
            assert_eq!(
                format!("{request:?}"),
                "LaunchExecuteRequest { tags: 0, arguments: 1, uris: 1, .. }"
            );
        });
        for letter in *b"abcde" {
            let at = wire.iter().rposition(|byte| *byte == letter).unwrap();
            let mut invalid = *wire;
            invalid[at] = 0xff;
            refuses::<LaunchExecuteRequest>(&invalid);
        }
    }

    #[test]
    fn hint_badges_preserve_display_bytes() {
        vector(
            &HintEntry {
                keys: "e\u{301}".into(),
                app: "a".into(),
                title: "".into(),
                open: true,
            },
            b"\xa4\x00\x43e\xcc\x81\x01\x41a\x02\x40\x03\xf5",
        );
        refuses::<HintEntry>(b"\xa4\x00\x41\xff\x01\x41a\x02\x40\x03\xf5");
    }

    #[test]
    fn inventory_requires_distinct_valid_names_and_a_closed_failure() {
        let mut locks = VaultLocks::default();
        for (name, locked) in [("a-b", true), ("z", false)] {
            let name = TrustProfileName::try_from(name).unwrap();
            assert_eq!(locks.insert(name, locked), Ok(None));
        }
        assert_eq!(locks.get("a-b"), Some(&true));
        wire_cases(&[
            (
                b"\x82\x00\xa2\x61z\xf4\x63a-b\xf5",
                VaultInventory::Known(locks),
            ),
            (
                b"\x82\x01\x00",
                VaultInventory::Unavailable(InventoryFailure::Layout),
            ),
        ]);
        for wire in [
            // A name twice, out of the codec's order, and not a profile's.
            b"\x82\x00\xa2\x61a\xf5\x61a\xf4".as_slice(),
            b"\x82\x00\xa2\x63a-b\xf5\x61z\xf4",
            b"\x82\x00\xa1\x63-ab\xf5",
        ] {
            refuses::<VaultInventory>(wire);
        }
        for (number, failure, label) in [
            (0, InventoryFailure::Layout, "vault-layout-unavailable"),
            (1, InventoryFailure::Io, "vault-inventory-io"),
            (2, InventoryFailure::InvalidName, "invalid-vault-name"),
            (3, InventoryFailure::NotFile, "invalid-vault-file"),
        ] {
            assert_eq!(failure.class(), label);
            vector(&failure, &[number]);
        }
        refuses::<InventoryFailure>(&[4]);
    }

    #[test]
    fn usage_and_deletion_replies_have_closed_outcomes() {
        wire_cases(&[
            (b"\x82\x00\x80", UsageResult::Entries(Vec::new())),
            (b"\x01", UsageResult::InvalidProfile),
            (b"\x02", UsageResult::Unavailable),
        ]);
        wire_cases(&[
            (
                b"\x82\x00\x1b\0\0\0\x01\0\0\0\0",
                ForgetResult::Forgotten(1 << 32),
            ),
            (b"\x01", ForgetResult::InvalidProfile),
            (b"\x02", ForgetResult::Unresolved),
            (b"\x03", ForgetResult::Unavailable),
            (b"\x04", ForgetResult::Unconfirmed),
        ]);
        refuses::<UsageResult>(b"\x82\x01\x67private");
    }

    #[test]
    fn diagnostics_show_metadata_and_omit_previews() {
        let entry = ClipboardEntry {
            entry_id: ClipboardEntryId::new(),
            content_type: "text/plain".into(),
            sensitivity: SensitivityClass::Secret,
            profile_id: ProfileId::new(),
            preview: GuardedText::try_from("private").unwrap(),
            timestamp_ms: 73,
        };
        let snippet = SnippetInfo {
            trigger: id("@sig"),
            template_preview: GuardedText::try_from("private").unwrap(),
        };
        let output = format!("{entry:?} {snippet:?}");
        for public in [
            "entry_id:",
            "text/plain",
            "Secret",
            "profile_id:",
            "timestamp_ms: 73",
            "@sig",
        ] {
            assert!(output.contains(public), "{public}");
        }
        assert!(!output.contains("private"));
    }
}
