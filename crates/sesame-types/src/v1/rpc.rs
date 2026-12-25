use serde::{Deserialize, Serialize};

use super::ids::{ClipboardEntryId, ProfileId};
use super::profile::TrustProfileName;
use super::security::SensitivityClass;

/// Wire variants: 0 `Layout`, 1 `Io`, 2 `InvalidName`, 3 `NotFile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum InventoryFailure {
    Layout = 0,
    Io = 1,
    InvalidName = 2,
    NotFile = 3,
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

/// Wire variants: 0 `Known` (0 [`super::VaultLocks`] map), 1 `Unavailable` (0 `failure`).
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum VaultInventory {
    Known(super::VaultLocks) = 0,
    Unavailable(InventoryFailure) = 1,
}

/// Wire variants: 0 `Uninitialized`, 1 `Awaiting`, 2 `Restarted`, 3 `Disconnected`,
/// 4 `Unanswered`, 5 `WrongReply`, 6 `Expired`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum AccountFailure {
    Uninitialized = 0,
    Awaiting = 1,
    Restarted = 2,
    Disconnected = 3,
    Unanswered = 4,
    WrongReply = 5,
    Expired = 6,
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
/// Wire variants: 0 `Observed` (0 `observed_ms_ago`, 1 `active_profiles`, 2 `lock_state`,
/// 3 `unrenewed`), 1 `Unknown` (0 `reason`).
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum VaultsObserved {
    /// The secrets daemon's own account, `observed_ms_ago` milliseconds
    /// before the reply was made.
    Observed {
        observed_ms_ago: u64,
        active_profiles: Vec<TrustProfileName>,
        /// Per-profile lock state (true = locked); an error when the
        /// secrets daemon could not read its inventory.
        lock_state: VaultInventory,
        /// Why the latest request for the account went unanswered, when it
        /// did: the account is then the one before, standing with its age.
        /// `None` when the secrets daemon answered the latest request.
        unrenewed: Option<AccountFailure>,
    } = 0,
    /// The secrets daemon has not answered within the time its last
    /// account stands for, or has given none since it started: whether a
    /// vault is locked or a profile active is not known. `reason` says
    /// why. A reader that decides on it treats nothing as unlocked or
    /// active.
    Unknown { reason: AccountFailure } = 1,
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
/// Wire keys: 0 `id`, 1 `name` (ruled profile), 2 `is_active`, 3 `is_default`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileSummary {
    pub id: ProfileId,
    pub name: TrustProfileName,
    /// Whether this profile's vault is open and serving secrets, as the
    /// secrets daemon last said; `None` when that is not known
    /// ([`VaultsObserved::Unknown`]).
    pub is_active: Option<bool>,
    /// Whether this profile is the default for new unscoped launches.
    pub is_default: bool,
}

/// Half-open byte offsets in the original UTF-8 name. Wire keys: 0 `start`,
/// 1 `end`. Empty matches are valid; reversed matches are not.
///
/// ```compile_fail,E0451
/// let _ = sesame_types::v1::NameMatch { start: 4, end: 1 };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "NameMatchFields")]
pub struct NameMatch {
    start: u32,
    end: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NameMatchFields {
    start: u32,
    end: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid launcher name match offsets")]
pub struct InvalidNameMatch;

impl TryFrom<NameMatchFields> for NameMatch {
    type Error = InvalidNameMatch;

    fn try_from(fields: NameMatchFields) -> Result<Self, Self::Error> {
        let NameMatchFields { start, end } = fields;
        if start > end {
            return Err(InvalidNameMatch);
        }
        Ok(Self { start, end })
    }
}

impl TryFrom<std::ops::Range<usize>> for NameMatch {
    type Error = InvalidNameMatch;

    fn try_from(range: std::ops::Range<usize>) -> Result<Self, Self::Error> {
        NameMatchFields {
            start: u32::try_from(range.start).map_err(|_| InvalidNameMatch)?,
            end: u32::try_from(range.end).map_err(|_| InvalidNameMatch)?,
        }
        .try_into()
    }
}

impl NameMatch {
    #[must_use]
    pub const fn start(self) -> u32 {
        self.start
    }

    #[must_use]
    pub const fn end(self) -> u32 {
        self.end
    }

    /// Resolve offsets only on character boundaries within this name.
    #[must_use]
    pub fn in_name(self, name: &str) -> Option<std::ops::Range<usize>> {
        let range = usize::try_from(self.start).ok()?..usize::try_from(self.end).ok()?;
        name.get(range.clone()).map(|_| range)
    }
}

/// Finite, nonnegative binary64; +0.0 is the only zero. The search engine
/// sums positive decay weights and scales unsigned scores
/// (`sesame_fuzzy` `frecency.rs`, `search.rs`, `index.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "f64", into = "f64")]
pub struct FiniteRank(f64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("launcher rank is negative or nonfinite")]
pub struct InvalidRank;

impl TryFrom<f64> for FiniteRank {
    type Error = InvalidRank;

    fn try_from(value: f64) -> Result<Self, Self::Error> {
        if value.is_finite() && value.is_sign_positive() {
            Ok(Self(value))
        } else {
            Err(InvalidRank)
        }
    }
}

impl From<FiniteRank> for f64 {
    fn from(value: FiniteRank) -> Self {
        value.0
    }
}

/// A single launcher result entry: a listed application and what a
/// picker shows and launches of it.
/// Wire keys: 0 `entry_id`, 1 `name`, 2 `generic_name`, 3 `comment`, 4 `icon`,
/// 5 `actions`, 6 `window_app_ids`, 7 `name_matches`, 8 `rank`. Name byte ranges
/// refer to the original localized UTF-8 spelling. Fields 1–4 preserve opaque
/// UTF-8; fields 0 and 6 are desktop identifiers.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchResult {
    #[serde(with = "super::exact::identifier")]
    pub entry_id: String,
    #[serde(with = "super::exact::opaque")]
    pub name: String,
    #[serde(with = "super::exact::opaque::optional")]
    pub generic_name: Option<String>,
    #[serde(with = "super::exact::opaque::optional")]
    pub comment: Option<String>,
    #[serde(with = "super::exact::opaque::optional")]
    pub icon: Option<String>,
    /// The entry's desktop actions (`Actions=`), in declared order.
    pub actions: Vec<EntryAction>,
    /// The app ids the application's windows report: the entry id, its
    /// `StartupWMClass`, its Flatpak id and its Snap app name.
    #[serde(with = "super::exact::identifier::list")]
    pub window_app_ids: Vec<String>,
    /// The byte ranges of `name` the query matched, ascending, on
    /// character boundaries: what a picker highlights. Empty when the
    /// query matched another field, or was empty.
    pub name_matches: Vec<NameMatch>,
    /// The result's place in the one search order (`sesame_fuzzy::v1::RankKey`),
    /// so a picker ranks it with its own matches (windows) by one
    /// comparator.
    pub rank: MatchRank,
}

/// A match's rank key across a process boundary (`sesame_fuzzy::v1::RankKey`,
/// pinning aside: pins are the picker's).
/// Wire keys: 0 `tier`, 1 `chosen`, 2 `field_rank`, 3 `position`, 4 `score`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchRank {
    /// The tier's number (`sesame_fuzzy::v1::Tier::number`), 0 for an exact
    /// match.
    pub tier: u8,
    /// How often the entry was chosen for the query (decayed).
    pub chosen: FiniteRank,
    /// The rank of the field matched.
    pub field_rank: u8,
    /// The index of the field word the match starts in.
    pub position: u32,
    /// The match score scaled by frecency.
    pub score: FiniteRank,
}

/// The usage standing of the application a window app id resolves to, for
/// a query (`LaunchQuery::window_app_ids`): what ranks the application's
/// windows by the same usage that ranks its launch (`sesame_fuzzy::v1::Standing`).
/// Wire keys: 0 `app_id` (identifier), 1 `chosen`, 2 `frecency`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppStanding {
    /// The window app id, as asked.
    #[serde(with = "super::exact::identifier")]
    pub app_id: String,
    /// How often the application was chosen for the query (decayed).
    pub chosen: FiniteRank,
    /// The application's frecency over the profile's highest, in thousandths.
    pub frecency: super::PerMille,
}

/// An application's recorded usage in a profile (`LaunchUsage`): how
/// often it was chosen for the query asked (decayed, by the prefix rule of
/// the search), and its frecency over the profile's highest, in thousandths.
/// Wire keys: 0 `entry_id` (identifier), 1 `chosen`, 2 `frecency`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageEntry {
    #[serde(with = "super::exact::identifier")]
    pub entry_id: String,
    pub chosen: FiniteRank,
    pub frecency: super::PerMille,
}

/// Wire variants: 0 `Entries` (0 `rows`), 1 `InvalidProfile`, 2 `Unavailable`.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[repr(u8)]
pub enum UsageResult {
    Entries(Vec<UsageEntry>) = 0,
    InvalidProfile = 1,
    Unavailable = 2,
}

/// Wire variants: 0 `Forgotten` (0 `count`), 1 `InvalidProfile`, 2 `Unresolved`,
/// 3 `Unavailable`, 4 `Unconfirmed`. Only the last failure can follow a deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ForgetResult {
    Forgotten(u64) = 0,
    InvalidProfile = 1,
    Unresolved = 2,
    Unavailable = 3,
    Unconfirmed = 4,
}

/// What a `LaunchForget` forgets in a profile's usage.
/// Wire variants: 0 `All`, 1 `App` (0 `name` identifier, 1 `query` as opaque bytes).
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum ForgetTarget {
    /// Every launch and choice.
    All = 0,
    /// The application `name` resolves to (an entry ID, or a name one
    /// entry answers to, as a launch resolves it): every launch and choice
    /// of it, or only its choices for `query` when one is given.
    App {
        #[serde(with = "super::exact::identifier")]
        name: String,
        #[serde(with = "super::exact::opaque::optional")]
        query: Option<String>,
    } = 1,
}

/// A desktop action of an entry: its id in `Actions=` and its localized
/// name.
/// Wire keys: 0 `id` (identifier), 1 `name` (localized UTF-8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryAction {
    #[serde(with = "super::exact::identifier")]
    pub id: String,
    #[serde(with = "super::exact::opaque")]
    pub name: String,
}

/// What a `LaunchExecute` starts: an entry, or one of its desktop actions.
/// Wire variants: 0 `Entry` (0 `id`), 1 `Action` (0 `id`, 1 `action`), all identifiers.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum LaunchTarget {
    Entry {
        #[serde(with = "super::exact::identifier")]
        id: String,
    } = 0,
    Action {
        #[serde(with = "super::exact::identifier")]
        id: String,
        #[serde(with = "super::exact::identifier")]
        action: String,
    } = 1,
}

impl LaunchTarget {
    /// The entry id the target names.
    #[must_use]
    pub fn entry_id(&self) -> &str {
        match self {
            Self::Entry { id } | Self::Action { id, .. } => id,
        }
    }
}

/// What a `LaunchExecute` asks sesame-daemon-launcher to do.
/// Wire keys: 0 `target`, 1 `profile`, 2 `tags` (identifiers), 3 `launch_args`,
/// 4 `uris`, 5 `activation_token`, 6 `query`. Fields 3–6 preserve opaque UTF-8.
#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchExecuteRequest {
    /// The entry, or desktop action, to start.
    pub target: LaunchTarget,
    /// The trust profile the launch runs under: `SESAME_PROFILE` of a
    /// started process, and the profile the launch's use is recorded
    /// under for frecency; the default profile when `None`. An entry
    /// activated over D-Bus receives no environment
    /// (`LaunchOutcome::Activated`).
    pub profile: Option<TrustProfileName>,
    /// Launch profile tags to compose for environment injection.
    #[serde(with = "super::exact::identifier::tags")]
    pub tags: Vec<String>,
    /// Additional arguments appended to the entry's command line.
    #[serde(with = "super::exact::opaque::list")]
    pub launch_args: Vec<String>,
    /// Files or URIs to open, substituted for the command line's
    /// `%f %F %u %U` field codes.
    #[serde(with = "super::exact::opaque::list")]
    pub uris: Vec<String>,
    /// The `xdg_activation_v1` token the requester minted for the
    /// launched application's first window, passed to the process that
    /// creates it as `XDG_ACTIVATION_TOKEN` and `DESKTOP_STARTUP_ID`.
    #[serde(with = "super::exact::opaque::optional")]
    pub activation_token: Option<String>,
    /// The search query, as typed, the target was chosen from among the
    /// results of (`LaunchQuery`): a launch that starts records the target
    /// as a choice for it, ranked first when the same query is typed
    /// again. `None` for a launch not chosen from a search.
    #[serde(with = "super::exact::opaque::optional")]
    pub query: Option<String>,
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
/// Wire keys: 0 `keys`, 1 `app`, 2 `title` (all opaque UTF-8), 3 `open`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HintEntry {
    /// Every key that selects the window or launches the application, as
    /// its badge shows them.
    #[serde(with = "super::exact::opaque")]
    pub keys: String,
    /// The application's name, as the picker shows it.
    #[serde(with = "super::exact::opaque")]
    pub app: String,
    /// The window's title; empty for an application that is not open.
    #[serde(with = "super::exact::opaque")]
    pub title: String,
    /// Whether the row is an open window (a key focuses it) rather than an
    /// application a key launches.
    pub open: bool,
}

/// The application a launch name resolves to (a key binding's `launch`):
/// the entry sesame-daemon-launcher would start for it and the app ids its
/// windows report.
/// Wire keys: 0 `name`, 1 `entry_id`, 2 `window_app_ids` (identifiers).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchApp {
    /// The name asked about, as given.
    #[serde(with = "super::exact::identifier")]
    pub name: String,
    /// The entry it resolves to (the desktop-file ID, without `.desktop`).
    #[serde(with = "super::exact::identifier")]
    pub entry_id: String,
    /// The app ids the application's windows report.
    #[serde(with = "super::exact::identifier::list")]
    pub window_app_ids: Vec<String>,
}

/// A clipboard history entry summary.
/// Wire keys: 0 `entry_id`, 1 `content_type` (opaque UTF-8), 2 `sensitivity`,
/// 3 `profile_id`, 4 `preview` (guarded UTF-8), 5 `timestamp_ms`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClipboardEntry<T = super::GuardedText> {
    pub entry_id: ClipboardEntryId,
    #[serde(with = "super::exact::opaque")]
    pub content_type: String,
    pub sensitivity: SensitivityClass,
    pub profile_id: ProfileId,
    /// Truncated preview (first 80 chars).
    pub preview: T,
    pub timestamp_ms: u64,
}

/// Input layer information.
/// Wire keys: 0 `name` (identifier), 1 `is_active`, 2 `remap_count`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputLayerInfo {
    #[serde(with = "super::exact::identifier")]
    pub name: String,
    pub is_active: bool,
    pub remap_count: u32,
}

/// Snippet information.
/// Wire keys: 0 `trigger` (identifier), 1 `template_preview` (guarded UTF-8).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnippetInfo<T = super::GuardedText> {
    #[serde(with = "super::exact::identifier")]
    pub trigger: String,
    pub template_preview: T,
}

impl<'a> ClipboardEntry<&'a str> {
    /// Reserve independent metadata before acquiring the preview.
    ///
    /// # Errors
    /// Refuses unavailable metadata or guarded preview storage.
    pub fn try_map_preview<E: From<std::collections::TryReserveError>>(
        &self,
        map: impl FnOnce(&'a str) -> Result<super::GuardedText, E>,
    ) -> Result<ClipboardEntry, E> {
        Ok(ClipboardEntry {
            entry_id: self.entry_id,
            content_type: super::own_text(&self.content_type)?,
            sensitivity: self.sensitivity,
            profile_id: self.profile_id,
            preview: map(self.preview)?,
            timestamp_ms: self.timestamp_ms,
        })
    }
}

impl<'a> SnippetInfo<&'a str> {
    pub(super) fn try_map_preview<E: From<std::collections::TryReserveError>>(
        &self,
        map: impl FnOnce(&'a str) -> Result<super::GuardedText, E>,
    ) -> Result<SnippetInfo, E> {
        Ok(SnippetInfo {
            trigger: super::own_text(&self.trigger)?,
            template_preview: map(self.template_preview)?,
        })
    }
}

impl<T> std::fmt::Debug for ClipboardEntry<T> {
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

impl<T> std::fmt::Debug for SnippetInfo<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnippetInfo")
            .field("trigger", &self.trigger)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_standings_require_complete_per_mille_frecency() {
        use crate::v1::exact::decode;
        // Identifier, binary64 1.5, then the unit-interval measurement.
        let prefix = b"\x01a\x00\x00\x00\x00\x00\x00\xf8\x3f";
        let full = [prefix.as_slice(), b"\xe8\x07"].concat();
        let app = decode::<AppStanding>(&full).unwrap();
        let entry = decode::<UsageEntry>(&full).unwrap();
        assert_eq!(f64::from(app.chosen).to_bits(), 1.5_f64.to_bits());
        assert_eq!(entry.chosen, app.chosen);
        assert_eq!(u16::from(app.frecency), 1000);
        assert_eq!(entry.frecency, app.frecency);
        for suffix in [b"\xe9\x07".as_slice(), b"\xe8", b"", b"\xe8\x07\x00"] {
            let frame = [prefix.as_slice(), suffix].concat();
            assert!(decode::<AppStanding>(&frame).is_err());
            assert!(decode::<UsageEntry>(&frame).is_err());
        }
    }

    #[test]
    fn rank_zero_has_one_encoding() {
        use crate::v1::{archive, exact};

        let zero = exact::decode::<FiniteRank>(&[0; 8]).unwrap();
        assert_eq!(f64::from(zero).to_bits(), 0);
        assert_eq!(archive::decode::<FiniteRank>(b"0.0").unwrap(), zero);
        assert!(exact::decode::<FiniteRank>(&[0, 0, 0, 0, 0, 0, 0, 128]).is_err());
        assert!(archive::decode::<FiniteRank>(b"-0.0").is_err());
        assert_eq!(FiniteRank::try_from(-0.0), Err(InvalidRank));
        assert_eq!(FiniteRank::try_from(-1.0), Err(InvalidRank));
        assert!(archive::decode::<FiniteRank>(b"-1.0").is_err());
        assert_eq!(FiniteRank::try_from(-f64::MIN_POSITIVE), Err(InvalidRank));
        for value in [f64::MIN_POSITIVE, f64::MAX] {
            let rank = FiniteRank::try_from(value).unwrap();
            assert_eq!(f64::from(rank).to_bits(), value.to_bits());
        }
    }

    #[test]
    fn rank_numbers_preserve_finite_values_and_refuse_nonfinite_fields() {
        use crate::v1::exact::decode;
        let one = b"\x00\x00\x00\x00\x00\x00\xf0\x3f";
        let half = b"\x00\x00\x00\x00\x00\x00\xe0\x3f";
        let rank = |chosen: &[u8], score: &[u8]| [&[0], chosen, &[1, 7], score].concat();
        let valid = decode::<MatchRank>(&rank(one, half)).unwrap();
        assert_eq!(f64::from(valid.chosen).to_bits(), 1.0_f64.to_bits());
        assert_eq!(f64::from(valid.score).to_bits(), 0.5_f64.to_bits());
        let smallest = decode::<FiniteRank>(&[1, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        assert_eq!(f64::from(smallest).to_bits(), 1);
        for bytes in [
            b"\x00\x00\x00\x00\x00\x00\xf0\xbf", // -1.0
            b"\x01\x00\x00\x00\x00\x00\x00\x80", // negative subnormal nearest zero
            b"\x00\x00\x00\x00\x00\x00\x00\x80", // -0.0
            b"\x00\x00\x00\x00\x00\x00\xf8\x7f",
            b"\x00\x00\x00\x00\x00\x00\xf0\x7f",
            b"\x00\x00\x00\x00\x00\x00\xf0\xff",
        ] {
            assert!(decode::<MatchRank>(&rank(bytes, half)).is_err());
            assert!(decode::<MatchRank>(&rank(one, bytes)).is_err());
            let standing = [b"\x01a".as_slice(), bytes, &[0]].concat();
            assert!(decode::<AppStanding>(&standing).is_err());
            assert!(decode::<UsageEntry>(&standing).is_err());
            let invalid = f64::from_le_bytes(*bytes);
            assert_eq!(FiniteRank::try_from(invalid), Err(InvalidRank));
        }
    }

    #[test]
    fn json_rank_fields_refuse_negative_values() {
        use crate::v1::archive::decode;

        for (number, admitted) in [("1.0", true), ("-1.0", false), ("-0.0", false)] {
            for (chosen, score) in [(number, "1.0"), ("1.0", number)] {
                let rank = format!(
                    r#"{{"tier":0,"chosen":{chosen},"field_rank":1,"position":7,"score":{score}}}"#
                );
                assert_eq!(
                    decode::<MatchRank>(rank.as_bytes()).is_ok(),
                    admitted,
                    "{rank}"
                );
            }
            let app = format!(r#"{{"app_id":"a","chosen":{number},"frecency":0}}"#);
            let usage = format!(r#"{{"entry_id":"a","chosen":{number},"frecency":0}}"#);
            assert_eq!(
                decode::<AppStanding>(app.as_bytes()).is_ok(),
                admitted,
                "{app}"
            );
            assert_eq!(
                decode::<UsageEntry>(usage.as_bytes()).is_ok(),
                admitted,
                "{usage}"
            );
        }
    }

    #[test]
    fn name_matches_are_ordered_u32_offsets_into_original_utf8() {
        use crate::v1::{archive, exact::decode};
        let span = decode::<NameMatch>(&[1, 4]).unwrap();
        assert_eq!(span.in_name("xe\u{301}"), Some(1..4));
        assert_eq!(span.in_name("xé"), None);
        assert_eq!(span.in_name("éabc"), None);
        assert_eq!(NameMatch::try_from(1..4), Ok(span));
        assert!(decode::<NameMatch>(&[4, 4]).is_ok());
        assert!(decode::<NameMatch>(&[0, 255, 255, 255, 255, 15]).is_ok());
        for bytes in [&[4, 1][..], &[1], &[1, 4, 0], &[0, 128, 128, 128, 128, 16]] {
            assert!(decode::<NameMatch>(bytes).is_err());
        }
        assert_eq!(
            serde_json::to_string(&span).unwrap(),
            r#"{"start":1,"end":4}"#
        );
        assert!(archive::decode::<NameMatch>(br#"{"start":4,"end":1}"#).is_err());
        assert_eq!((span.start(), span.end()), (1, 4));
        let end = usize::try_from(span.start()).unwrap();
        assert_eq!(NameMatch::try_from(4..end), Err(InvalidNameMatch));
        assert!(archive::decode::<NameMatch>(br#"{"start":1,"end":4,"extra":0}"#).is_err());
        #[cfg(target_pointer_width = "64")]
        assert!(NameMatch::try_from(0..usize::MAX).is_err());
    }

    #[test]
    fn unknown_vaults_require_one_closed_reason() {
        use crate::v1::exact;

        for (code, reason) in [
            (0, AccountFailure::Uninitialized),
            (1, AccountFailure::Awaiting),
            (2, AccountFailure::Restarted),
            (3, AccountFailure::Disconnected),
            (4, AccountFailure::Unanswered),
            (5, AccountFailure::WrongReply),
            (6, AccountFailure::Expired),
        ] {
            let observation = VaultsObserved::Unknown { reason };
            assert_eq!(reason as u8, code);
            assert_eq!(exact::decode::<VaultsObserved>(&[1, code]), Ok(observation));
        }
        for invalid in [
            b"\x01".as_slice(),
            b"\x01\x07",
            b"\x02\x00",
            b"\x01\x00\x00",
        ] {
            assert!(exact::decode::<VaultsObserved>(invalid).is_err());
        }
    }

    #[test]
    fn launch_and_forget_targets_have_distinct_payloads() {
        use crate::v1::exact;

        let action = b"\x01\x01a\x01b";
        let forget = b"\x01\x01a\x01\x03e\xcc\x81";
        assert_eq!(
            exact::decode::<LaunchTarget>(action),
            Ok(LaunchTarget::Action {
                id: "a".into(),
                action: "b".into()
            })
        );
        assert_eq!(
            exact::decode::<ForgetTarget>(forget),
            Ok(ForgetTarget::App {
                name: "a".into(),
                query: Some("e\u{301}".into())
            })
        );
        assert!(exact::decode::<ForgetTarget>(action).is_err());
        assert!(exact::decode::<LaunchTarget>(forget).is_err());
        for invalid in [b"\x02".as_slice(), b"\x01\x01a", b"\x01\x00\x01b"] {
            assert!(exact::decode::<LaunchTarget>(invalid).is_err());
            assert!(exact::decode::<ForgetTarget>(invalid).is_err());
        }
    }

    #[test]
    fn hint_badges_preserve_display_bytes() {
        use crate::v1::exact;

        let row = exact::decode::<HintEntry>(b"\x03e\xcc\x81\x01a\0\x01").unwrap();
        assert_eq!(row.keys, "e\u{301}");
        assert_eq!(
            exact::decode::<HintEntry>(b"\x01\xff\x01a\0\x01"),
            Err(exact::DecodeError::Malformed)
        );
    }

    #[test]
    fn inventory_requires_distinct_valid_names_and_a_closed_failure() {
        use crate::v1::{BorrowedReply, exact};
        let valid = b"\x0e\x00\x00\x01\x03a-b\x01";
        let BorrowedReply::SecretsState {
            lock_state: VaultInventory::Known(states),
            ..
        } = BorrowedReply::inspect(valid).unwrap()
        else {
            panic!("missing inventory")
        };
        assert_eq!(
            states.get(&TrustProfileName::try_from("a-b").unwrap()),
            Some(&true)
        );
        for refused in [
            b"\x0e\x00\x00\x02\x01a\x01\x01a\x00".as_slice(),
            b"\x0e\x00\x00\x01\x03-ab\x01",
            b"\x0e\x00\x01\x04",
            b"\x0e\x00\x01\x07private",
        ] {
            assert_eq!(
                BorrowedReply::inspect(refused).unwrap_err(),
                exact::DecodeError::Malformed
            );
        }
        for (number, failure, label) in [
            (0, InventoryFailure::Layout, "vault-layout-unavailable"),
            (1, InventoryFailure::Io, "vault-inventory-io"),
            (2, InventoryFailure::InvalidName, "invalid-vault-name"),
            (3, InventoryFailure::NotFile, "invalid-vault-file"),
        ] {
            assert_eq!(failure.class(), label);
            assert_eq!(
                exact::decode::<VaultInventory>(&[1, number]),
                Ok(VaultInventory::Unavailable(failure))
            );
        }
    }

    #[test]
    fn usage_and_deletion_replies_have_closed_outcomes() {
        use crate::v1::exact;
        for (bytes, expected) in [
            (&[0, 0][..], UsageResult::Entries(Vec::new())),
            (&[1], UsageResult::InvalidProfile),
            (&[2], UsageResult::Unavailable),
        ] {
            assert_eq!(exact::decode::<UsageResult>(bytes), Ok(expected));
        }
        for (bytes, expected) in [
            (
                &[0, 0x80, 0x80, 0x80, 0x80, 0x10][..],
                ForgetResult::Forgotten(1_u64 << 32),
            ),
            (&[1], ForgetResult::InvalidProfile),
            (&[2], ForgetResult::Unresolved),
            (&[3], ForgetResult::Unavailable),
            (&[4], ForgetResult::Unconfirmed),
        ] {
            assert_eq!(exact::decode::<ForgetResult>(bytes), Ok(expected));
            assert_eq!(exact::encode(&expected).unwrap(), bytes);
        }
        for bytes in [b"\x00".as_slice(), b"\x01\x07private", b"\x05"] {
            assert!(exact::decode::<UsageResult>(bytes).is_err());
            assert!(exact::decode::<ForgetResult>(bytes).is_err());
        }
    }

    #[test]
    fn diagnostics_show_metadata_and_omit_borrowed_previews() {
        let entry = ClipboardEntry {
            entry_id: ClipboardEntryId::new(),
            content_type: "text/plain".into(),
            sensitivity: SensitivityClass::Secret,
            profile_id: ProfileId::new(),
            preview: "private",
            timestamp_ms: 73,
        };
        let snippet = SnippetInfo {
            trigger: "@sig".into(),
            template_preview: "private",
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
