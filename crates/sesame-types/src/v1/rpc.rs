use serde::{Deserialize, Serialize};

use super::ids::{ClipboardEntryId, ProfileId};
use super::profile::TrustProfileName;
use super::security::SensitivityClass;

/// What the hub knows of the secrets daemon's vaults: what the secrets
/// daemon last said, with how long ago it said it, or that nothing it said
/// is recent enough to report. The hub reports what it was told and when;
/// it does not report a vault locked, or a profile active, that nothing
/// recent says is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VaultsObserved {
    /// The secrets daemon's own account, `observed_ms_ago` milliseconds
    /// before the reply was made.
    Observed {
        observed_ms_ago: u64,
        /// True if every vault is locked.
        locked: bool,
        active_profiles: Vec<TrustProfileName>,
        /// Per-profile lock state (true = locked); an error when the
        /// secrets daemon could not read its inventory.
        lock_state: Result<std::collections::BTreeMap<TrustProfileName, bool>, String>,
        /// Why the latest request for the account went unanswered, when it
        /// did: the account is then the one before, standing with its age.
        /// `None` when the secrets daemon answered the latest request.
        unrenewed: Option<String>,
    },
    /// The secrets daemon has not answered within the time its last
    /// account stands for, or has given none since it started: whether a
    /// vault is locked or a profile active is not known. `reason` says
    /// why. A reader that decides on it treats nothing as unlocked or
    /// active.
    Unknown { reason: String },
}

/// Summary of a profile for list responses.
#[derive(Debug, Clone, Serialize, Deserialize)]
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

/// A single launcher result entry: a listed application and what a
/// picker shows and launches of it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaunchResult {
    pub entry_id: String,
    pub name: String,
    pub generic_name: Option<String>,
    pub comment: Option<String>,
    pub icon: Option<String>,
    /// The entry's desktop actions (`Actions=`), in declared order.
    pub actions: Vec<EntryAction>,
    /// The app ids the application's windows report: the entry id, its
    /// `StartupWMClass`, its Flatpak id and its Snap app name.
    pub window_app_ids: Vec<String>,
    /// The byte ranges of `name` the query matched, ascending, on
    /// character boundaries: what a picker highlights. Empty when the
    /// query matched another field, or was empty.
    pub name_matches: Vec<std::ops::Range<usize>>,
    /// The result's place in the one search order (`sesame_fuzzy::v1::RankKey`),
    /// so a picker ranks it with its own matches (windows) by one
    /// comparator.
    pub rank: MatchRank,
}

/// A match's rank key across a process boundary (`sesame_fuzzy::v1::RankKey`,
/// pinning aside: pins are the picker's).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct MatchRank {
    /// The tier's number (`sesame_fuzzy::v1::Tier::number`), 0 for an exact
    /// match.
    pub tier: u8,
    /// How often the entry was chosen for the query (decayed).
    pub chosen: f64,
    /// The rank of the field matched.
    pub field_rank: u8,
    /// The index of the field word the match starts in.
    pub position: u32,
    /// The match score scaled by frecency.
    pub score: f64,
}

/// The usage standing of the application a window app id resolves to, for
/// a query (`LaunchQuery::window_app_ids`): what ranks the application's
/// windows by the same usage that ranks its launch (`sesame_fuzzy::v1::Standing`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppStanding {
    /// The window app id, as asked.
    pub app_id: String,
    /// How often the application was chosen for the query (decayed).
    pub chosen: f64,
    /// The application's frecency over the profile's highest: 0.0 to 1.0.
    pub frecency: f64,
}

/// An application's recorded usage in a profile (`LaunchUsage`): how
/// often it was chosen for the query asked (decayed, by the prefix rule of
/// the search), and its frecency over the profile's highest (0.0 to 1.0).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageEntry {
    pub entry_id: String,
    pub chosen: f64,
    pub frecency: f64,
}

/// What a `LaunchForget` forgets in a profile's usage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ForgetTarget {
    /// Every launch and choice.
    All,
    /// The application `name` resolves to (an entry ID, or a name one
    /// entry answers to, as a launch resolves it): every launch and choice
    /// of it, or only its choices for `query` when one is given.
    App { name: String, query: Option<String> },
}

/// A desktop action of an entry: its id in `Actions=` and its localized
/// name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryAction {
    pub id: String,
    pub name: String,
}

/// What a `LaunchExecute` starts: an entry, or one of its desktop actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LaunchTarget {
    Entry { id: String },
    Action { id: String, action: String },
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    pub tags: Vec<String>,
    /// Additional arguments appended to the entry's command line.
    pub launch_args: Vec<String>,
    /// Files or URIs to open, substituted for the command line's
    /// `%f %F %u %U` field codes.
    pub uris: Vec<String>,
    /// The `xdg_activation_v1` token the requester minted for the
    /// launched application's first window, passed to the process that
    /// creates it as `XDG_ACTIVATION_TOKEN` and `DESKTOP_STARTUP_ID`.
    pub activation_token: Option<String>,
    /// The search query, as typed, the target was chosen from among the
    /// results of (`LaunchQuery`): a launch that starts records the target
    /// as a choice for it, ranked first when the same query is typed
    /// again. `None` for a launch not chosen from a search.
    pub query: Option<String>,
}

/// One row of the picker's `?` view (`WmHints`): an open window, or an
/// application a statically assigned key launches because none of its
/// windows is open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HintEntry {
    /// Every key that selects the window or launches the application, as
    /// its badge shows them.
    pub keys: String,
    /// The application's name, as the picker shows it.
    pub app: String,
    /// The window's title; empty for an application that is not open.
    pub title: String,
    /// Whether the row is an open window (a key focuses it) rather than an
    /// application a key launches.
    pub open: bool,
}

/// The application a launch name resolves to (a key binding's `launch`):
/// the entry sesame-daemon-launcher would start for it and the app ids its
/// windows report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchApp {
    /// The name asked about, as given.
    pub name: String,
    /// The entry it resolves to (the desktop-file ID, without `.desktop`).
    pub entry_id: String,
    /// The app ids the application's windows report.
    pub window_app_ids: Vec<String>,
}

/// A clipboard history entry summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipboardEntry {
    pub entry_id: ClipboardEntryId,
    pub content_type: String,
    pub sensitivity: SensitivityClass,
    pub profile_id: ProfileId,
    /// Truncated preview (first 80 chars).
    pub preview: String,
    pub timestamp_ms: u64,
}

/// Input layer information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InputLayerInfo {
    pub name: String,
    pub is_active: bool,
    pub remap_count: u32,
}

/// Snippet information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnippetInfo {
    pub trigger: String,
    pub template_preview: String,
}
