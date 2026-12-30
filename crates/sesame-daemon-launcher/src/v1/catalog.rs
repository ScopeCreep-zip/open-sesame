//! The desktop's applications: every desktop entry of the applications
//! directories (`sesame_layout::v1::Layout::application_dirs`), one per
//! desktop-file ID: which applications exist, what they are called and
//! which windows are theirs.
//!
//! An ID is the entry's path below its `applications` directory with `/`
//! as `-` (`freedesktop_desktop_entry`'s `appid`). The first directory
//! holding an ID decides it: a higher layer that hides the entry
//! (`Hidden=true`), disables it (`Exec=false`) or is no application masks
//! every lower one rather than exposing it (libcosmic's
//! `desktop_entries_with_precedence` and its masking tests). A file that
//! cannot be read or parsed, or whose name no request could carry (it is
//! no `Identifier`), masks nothing.
//!
//! A directory that does not exist holds no entries. One that exists and
//! cannot be listed is a fault of the scan ([`Catalog::faults`]): its
//! entries are missing and the layers below it are exposed, so a scan with
//! a fault the catalog in use does not have does not replace that catalog
//! ([`Catalog::new_faults`]).
//!
//! An entry is launchable when it runs something (`Exec`, or
//! `DBusActivatable=true`), is shown on this desktop (`OnlyShowIn`,
//! `NotShowIn` against every name of `$XDG_CURRENT_DESKTOP`) and its
//! `TryExec` program is installed (`crate::v1::exec::find_program`). The scan
//! records that for listing; a launch decides it again
//! ([`Entry::launchable`]), since programs come and go without their
//! entries changing. An entry is listed (searchable) when the scan found
//! it launchable and it is not `NoDisplay=true`; a `NoDisplay` entry stays
//! launchable by ID, as a URI handler or a desktop's default application.

use crate::v1::{exec, rows};
use dcbor::TryClone;
use freedesktop_desktop_entry::DesktopEntry;
use sesame_fuzzy::v1::{Entry as SearchEntry, Field, Hit};
use sesame_layout::v1::{ApplicationDir, ApplicationSource, Layout};
use sesame_types::v1::exact::identifier::{Identifier, Text};
use sesame_types::v1::{
    EntryAction, LaunchDenial, LaunchFailure, LaunchFault, LaunchResult, own_text,
};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, TryReserveError};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

/// The rank of each searched field of an entry
/// ([`Catalog::search_entries`]): a match in a lower-ranked field ranks
/// first.
pub mod field {
    pub const NAME: u8 = 0;
    pub const PROGRAM: u8 = 1;
    pub const KEYWORDS: u8 = 2;
    pub const GENERIC_NAME: u8 = 3;
}

/// The index of the name among a search entry's fields
/// ([`Catalog::search_entries`]): every entry has a name, first.
pub const NAME_FIELD: usize = 0;

/// Programs an `Exec` runs an application through, not the application
/// itself: shells, interpreters and sandbox runners (`exec_key_match_blocklist`
/// of `GLib` 2.91's `gio/gdesktopappinfo.c`). Their name is not searched.
const WRAPPERS: [&str; 12] = [
    "bash", "env", "flatpak", "snap", "gjs", "pkexec", "python", "python2", "python3", "sh",
    "wine", "wine64",
];

/// Why a scanned entry cannot be launched on this desktop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unavailable {
    /// `OnlyShowIn`/`NotShowIn` excludes every current desktop.
    NotShownIn,
    /// The `TryExec` program is not installed.
    TryExecMissing(String),
}

/// One application: its desktop entry, where it was installed from, and
/// whether this desktop can launch it.
#[derive(Debug, Clone)]
pub struct Entry {
    pub desktop: DesktopEntry,
    pub source: ApplicationSource,
    pub unavailable: Option<Unavailable>,
    /// The desktop-file ID (without `.desktop`), checked by the scan.
    pub id: Identifier,
    program: Option<String>,
    localized: Localized,
}

// Resolve desktop-file translations and action lists once on the scan worker.
// The search index and the byte ranges in replies must use the same spelling.
#[derive(Debug, Clone)]
struct Localized {
    name: Text,
    generic_name: Option<Text>,
    comment: Option<Text>,
    actions: Vec<EntryAction>,
}

/// Local preparation failures. Only the correlated refusal goes to the caller.
#[derive(Debug)]
pub enum ReplyError {
    Allocation(TryReserveError),
    RankPosition(std::num::TryFromIntError),
    Rank(sesame_types::v1::InvalidRank),
    NameMatch(sesame_types::v1::InvalidNameMatch),
    Frecency(sesame_types::v1::InvalidPerMille),
    ResultCount(std::num::TryFromIntError),
    /// A recorded entry ID is none a reply can carry.
    Identifier,
    Profile(sesame_types::v1::PrivateCause),
    UsageStorage(sesame_types::v1::PrivateCause),
}

impl ReplyError {
    #[must_use]
    pub const fn class(&self) -> &'static str {
        match self {
            Self::Allocation(_) => "launcher-reply-allocation",
            Self::RankPosition(_) => "launcher-rank-position-overflow",
            Self::Rank(_) => "launcher-invalid-rank",
            Self::NameMatch(_) => "launcher-invalid-name-match",
            Self::Frecency(_) => "launcher-invalid-frecency",
            Self::ResultCount(_) => "launcher-result-count-overflow",
            Self::Identifier => "launcher-invalid-identifier",
            Self::Profile(_) => "launcher-profile-allocation",
            Self::UsageStorage(_) => "launcher-usage-storage",
        }
    }
}

impl std::fmt::Display for ReplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.class())
    }
}

impl std::error::Error for ReplyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Allocation(error) => Some(error),
            Self::Rank(error) => Some(error),
            Self::NameMatch(error) => Some(error),
            Self::Frecency(error) => Some(error),
            Self::RankPosition(error) | Self::ResultCount(error) => Some(error),
            Self::Identifier => None,
            Self::Profile(error) | Self::UsageStorage(error) => Some(error),
        }
    }
}

impl From<TryReserveError> for ReplyError {
    fn from(error: TryReserveError) -> Self {
        Self::Allocation(error)
    }
}

impl Entry {
    /// The desktop-file ID (without `.desktop`).
    #[must_use]
    pub fn id(&self) -> &str {
        self.id.as_str()
    }

    /// The file name of the program the entry's `Exec` runs
    /// (`exec::program`), without directories. `None` without an `Exec`
    /// that names one.
    #[must_use]
    pub fn program(&self) -> Option<&str> {
        self.program.as_deref()
    }

    /// Whether it is searched and offered: launchable and not
    /// `NoDisplay`.
    #[must_use]
    pub fn listed(&self) -> bool {
        self.unavailable.is_none() && !self.desktop.no_display()
    }

    /// The app ids its windows report, including packaging aliases,
    /// in this order: the desktop-file ID, `StartupWMClass`, `X-Flatpak`
    /// and `X-SnapAppName`. A window matches an entry by any of them: a
    /// native and a Flatpak or Snap build of one application carry
    /// different IDs and the same window class.
    fn window_ids(&self) -> impl Iterator<Item = &str> {
        [
            Some(self.id()),
            self.desktop.startup_wm_class(),
            self.desktop.flatpak(),
            self.desktop.snap_appname(),
        ]
        .into_iter()
        .flatten()
        .map(str::trim)
        .filter(|id| !id.is_empty())
    }

    /// Keep the first spelling of each ASCII case-insensitive identifier. A
    /// declared class that is no identifier is no window's, and left out.
    ///
    /// # Errors
    /// Refuses the whole list if a window identifier cannot be retained.
    pub fn window_app_ids(&self) -> Result<Vec<Identifier>, TryReserveError> {
        let mut ids: Vec<Identifier> = rows(self.window_ids().count())?;
        for id in self.window_ids() {
            if !ids
                .iter()
                .any(|known| known.as_str().eq_ignore_ascii_case(id))
            {
                ids.extend(Identifier::new(own_text(id)?));
            }
        }
        Ok(ids)
    }

    /// The entry's declared desktop actions that have a name, in declared
    /// order.
    fn actions(desktop: &DesktopEntry, locales: &[String]) -> Vec<EntryAction> {
        desktop
            .actions()
            .unwrap_or_default()
            .into_iter()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .filter_map(|id| {
                let name = desktop.action_entry_localized(id, "Name", locales)?;
                Some(EntryAction {
                    id: Identifier::new(id).ok()?,
                    name: name.into_owned().into(),
                })
            })
            .collect()
    }

    /// The localized `Name`, or the ID without one.
    #[must_use]
    pub fn name(&self) -> &str {
        self.localized.name.as_str()
    }

    /// The directory the entry runs in: its `Path` when that is an
    /// existing directory. One that is not is logged and ignored, as the
    /// specification leaves it to the launcher.
    #[must_use]
    pub fn working_dir(&self) -> Option<&str> {
        let dir = self
            .desktop
            .path()
            .map(str::trim)
            .filter(|d| !d.is_empty())?;
        if Path::new(dir).is_dir() {
            Some(dir)
        } else {
            tracing::warn!(entry = self.id(), "entry Path is not a directory, ignored");
            None
        }
    }

    /// Whether this entry can be launched now, decided now (not as the
    /// scan found it), or the denial that says why not.
    ///
    /// # Errors
    ///
    /// [`LaunchDenial::NotShownIn`] and [`LaunchDenial::TryExecMissing`].
    pub fn launchable(
        &self,
        desktops: &[String],
        search_path: Option<&OsStr>,
    ) -> Result<(), LaunchDenial> {
        match &unavailable(&self.desktop, desktops, search_path) {
            None => Ok(()),
            Some(Unavailable::NotShownIn) => Err(LaunchDenial::NotShownIn {
                desktops: desktops
                    .iter()
                    .filter_map(|desktop| Identifier::new(desktop.as_str()).ok())
                    .collect(),
            }),
            Some(Unavailable::TryExecMissing(program)) => Err(LaunchDenial::TryExecMissing {
                program: program.as_str().into(),
            }),
        }
    }
}

/// What a scan reads: the applications directories and the session the
/// entries are judged against.
#[derive(Debug, Clone)]
pub struct Scan {
    pub dirs: Vec<ApplicationDir>,
    /// The session's desktop names (`Layout::current_desktops`).
    pub desktops: Vec<String>,
    /// The locales localized keys are read in (`Layout::locales`).
    pub locales: Vec<String>,
    /// The executable search path `TryExec` programs resolve in.
    pub search_path: Option<OsString>,
}

impl Scan {
    /// The scan of `layout`'s session. Its search path is this daemon's
    /// own `$PATH`, which decides what is listed; a launch decides
    /// availability again in the search path its program resolves in
    /// (`crate::v1::launch`), which the service manager or a launch profile
    /// may set differently.
    #[must_use]
    pub fn of(layout: &Layout) -> Self {
        Self {
            dirs: layout.application_dirs(),
            desktops: layout.current_desktops(),
            locales: layout.locales(),
            search_path: layout.executable_search_path().map(ToOwned::to_owned),
        }
    }

    /// What this scan reads, to watch for changes: the applications
    /// directories, and the search path's directories `TryExec` programs
    /// resolve in.
    #[must_use]
    pub fn watched(&self) -> crate::v1::watch::Watched {
        crate::v1::watch::Watched {
            trees: self.dirs.iter().map(|dir| dir.path.clone()).collect(),
            dirs: self
                .search_path
                .as_deref()
                .map(std::env::split_paths)
                .into_iter()
                .flatten()
                .filter(|dir| dir.is_absolute())
                .collect(),
        }
    }
}

/// Every application of a [`Scan`], by ID.
#[derive(Debug, Clone, Default)]
pub struct Catalog {
    entries: BTreeMap<String, Entry>,
    locales: Vec<String>,
    faults: BTreeSet<PathBuf>,
}

impl Catalog {
    /// Scan `scan`'s directories (see the module documentation).
    #[must_use]
    pub fn scan(scan: &Scan) -> Self {
        let mut decided: BTreeSet<String> = BTreeSet::new();
        let mut entries = BTreeMap::new();
        let mut faults = BTreeSet::new();
        for dir in &scan.dirs {
            for path in desktop_files(&dir.path, &mut faults) {
                let entry = match DesktopEntry::from_path(&path, Some(&scan.locales)) {
                    Ok(entry) => entry,
                    Err(e) => {
                        tracing::warn!(path = %path.display(), error = %e, "desktop entry unreadable, skipped");
                        continue;
                    }
                };
                let Ok(id) = Identifier::new(entry.id()) else {
                    tracing::warn!(path = %path.display(), "desktop entry has no usable ID, skipped");
                    continue;
                };
                if !decided.insert(entry.id().to_owned()) {
                    continue;
                }
                let program = entry
                    .exec()
                    .and_then(exec::program)
                    .and_then(|path| Path::new(&path).file_name()?.to_str().map(str::to_owned));
                // Mask lower layers before acquiring translations for a visible entry.
                if entry.hidden()
                    || program.as_deref() == Some("false")
                    || entry.type_().is_some_and(|kind| kind != "Application")
                    || (entry.exec().is_none() && !entry.dbus_activatable())
                {
                    continue;
                }
                let locales = &scan.locales;
                let localized = Localized {
                    name: entry
                        .name(locales)
                        .map_or_else(|| entry.id().to_owned(), Cow::into_owned)
                        .into(),
                    generic_name: entry
                        .generic_name(locales)
                        .map(|name| name.into_owned().into()),
                    comment: entry
                        .comment(locales)
                        .map(|comment| comment.into_owned().into()),
                    actions: Entry::actions(&entry, locales),
                };
                let mut entry = Entry {
                    desktop: entry,
                    id,
                    program,
                    localized,
                    source: dir.source,
                    unavailable: None,
                };
                // Only an entry that is kept has its `TryExec` looked up.
                entry.unavailable =
                    unavailable(&entry.desktop, &scan.desktops, scan.search_path.as_deref());
                entries.insert(entry.id().to_owned(), entry);
            }
        }
        Self {
            entries,
            locales: scan.locales.clone(),
            faults,
        }
    }

    /// The directories of the `TryExec` programs entries name by an
    /// absolute path: where such a program appears or disappears, outside
    /// any search path.
    #[must_use]
    pub fn try_exec_dirs(&self) -> Vec<PathBuf> {
        let dirs: BTreeSet<PathBuf> = self
            .entries()
            .filter_map(|entry| entry.desktop.try_exec())
            .map(|program| Path::new(program.trim()))
            .filter(|program| program.is_absolute())
            .filter_map(Path::parent)
            .map(Path::to_path_buf)
            .collect();
        dirs.into_iter().collect()
    }

    /// The directories that exist and could not be listed in full: their
    /// entries are missing from this catalog.
    #[must_use]
    pub fn faults(&self) -> &BTreeSet<PathBuf> {
        &self.faults
    }

    /// The faults of this catalog that `current` does not have. A scan
    /// with any does not replace `current`: a directory `current` read is
    /// unreadable now, and replacing would drop its applications and
    /// expose the layers it masks. A fault both have is the directory's
    /// standing state, and does not hold a replacement back.
    #[must_use]
    pub fn new_faults<'a>(&'a self, current: &Self) -> Vec<&'a PathBuf> {
        self.faults
            .iter()
            .filter(|dir| !current.faults.contains(*dir))
            .collect()
    }

    /// The entry of `id`, exactly.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&Entry> {
        self.entries.get(id)
    }

    /// Every entry, by ID.
    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.entries.values()
    }

    /// The locales the catalog was read in.
    #[must_use]
    pub fn locales(&self) -> &[String] {
        &self.locales
    }

    /// The search entries of the listed entries ([`Entry::listed`]), their
    /// fields in the order of `g_desktop_app_info_search` of `GLib` 2.91
    /// ([`field`]): the localized `Name`, the program its `Exec` runs, its
    /// `Keywords` and its `GenericName`. The program is the file name of
    /// the first argument ([`Entry::program`]), absent when it is a
    /// program that runs the application rather than being it (a shell,
    /// an interpreter or a sandbox runner, `WRAPPERS`). `Categories` are
    /// not searched. Fields without text are left out; the name is always
    /// the first field ([`NAME_FIELD`]).
    #[must_use]
    pub fn search_entries(&self) -> Vec<SearchEntry> {
        let locales = &self.locales;
        self.entries()
            .filter(|entry| entry.listed())
            .map(|entry| {
                let keywords: Vec<String> = entry
                    .desktop
                    .keywords(locales)
                    .unwrap_or_default()
                    .into_iter()
                    // `Keywords=a;b;` lists an empty last keyword.
                    .map(|keyword| keyword.trim().to_owned())
                    .filter(|keyword| !keyword.is_empty())
                    .collect();
                let fields = [
                    (field::NAME, Some(entry.name().to_owned())),
                    (
                        field::PROGRAM,
                        entry
                            .program()
                            .filter(|program| !WRAPPERS.contains(program))
                            .map(str::to_owned),
                    ),
                    (field::KEYWORDS, Some(keywords.join(" "))),
                    (
                        field::GENERIC_NAME,
                        entry
                            .localized
                            .generic_name
                            .as_ref()
                            .map(|name| name.as_str().to_owned()),
                    ),
                ];
                SearchEntry {
                    id: entry.id().to_owned(),
                    fields: fields
                        .into_iter()
                        .filter_map(|(rank, text)| {
                            let text = text.filter(|text| !text.trim().is_empty())?;
                            Some(Field { rank, text })
                        })
                        .collect(),
                }
            })
            .collect()
    }

    /// The launcher result of search hit `hit`, its name's matched spans
    /// those of the hit's highlights in the name field; `None` when the
    /// catalog has no such entry.
    ///
    /// # Errors
    /// Refuses an unrepresentable rank or unavailable storage for any field.
    pub fn result(&self, hit: &Hit) -> Result<Option<LaunchResult>, ReplyError> {
        let Some(entry) = self.get(&hit.id) else {
            return Ok(None);
        };
        let position = u32::try_from(hit.key.position).map_err(ReplyError::RankPosition)?;
        let window_app_ids = entry.window_app_ids()?;
        let spans = hit
            .highlights
            .iter()
            .filter(|span| span.field == NAME_FIELD);
        let mut name_matches = rows(spans.clone().count())?;
        for span in spans {
            let matched = sesame_types::v1::NameMatch::try_from(span.range.clone())
                .map_err(ReplyError::NameMatch)?;
            if matched.in_name(entry.name()).is_none() {
                return Err(ReplyError::NameMatch(sesame_types::v1::InvalidNameMatch));
            }
            name_matches.push(matched);
        }
        Ok(Some(LaunchResult {
            entry_id: entry.id.try_clone()?,
            name: entry.localized.name.try_clone()?,
            generic_name: entry.localized.generic_name.try_clone()?,
            comment: entry.localized.comment.try_clone()?,
            icon: entry
                .desktop
                .icon()
                .map(|icon| own_text(icon).map(Text::from))
                .transpose()?,
            actions: entry.localized.actions.try_clone()?,
            window_app_ids,
            name_matches,
            rank: sesame_types::v1::MatchRank {
                tier: hit.key.tier.number(),
                chosen: hit.key.chosen.try_into().map_err(ReplyError::Rank)?,
                field_rank: hit.key.field_rank,
                position,
                score: hit.key.score.try_into().map_err(ReplyError::Rank)?,
            },
        }))
    }

    /// The entry a configured name means, the first of:
    ///
    /// 1. the entry of that exact desktop-file ID;
    /// 2. the one entry one of whose window app ids `name` names
    ///    (`sesame_types::v1::app_is_named`: the id or its last dot-separated
    ///    segment, ignoring ASCII case);
    /// 3. the one entry whose `Exec` runs a program of that file name
    ///    (`code` for `Exec=/usr/share/code/code %F`): one application
    ///    ships under different IDs and window classes by packaging, and
    ///    runs the same program.
    ///
    /// A name that is not an ID means an application a user sees: steps 2
    /// and 3 pass over `NoDisplay=true` entries (URI handlers), which stay
    /// launchable by ID. Several entries at one step are an ambiguity, not
    /// a reason to try the next.
    ///
    fn candidates<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a Entry> {
        let exact = self.get(name);
        let shown = || self.entries().filter(|entry| !entry.desktop.no_display());
        let mut windows = shown()
            .filter(move |entry| {
                entry
                    .window_ids()
                    .any(|id| sesame_types::v1::app_is_named(id, name))
            })
            .peekable();
        let programs = (exact.is_none() && windows.peek().is_none())
            .then(|| shown().filter(move |entry| entry.program() == Some(name)));
        exact
            .into_iter()
            .chain(exact.is_none().then_some(windows).into_iter().flatten())
            .chain(programs.into_iter().flatten())
    }

    /// Ranking and usage need only uniqueness, never an owned denial.
    #[must_use]
    pub fn unique(&self, name: &str) -> Option<&Entry> {
        let mut entries = self.candidates(name);
        let first = entries.next()?;
        entries.next().is_none().then_some(first)
    }

    /// # Errors
    /// Denies absent and ambiguous names. Refuses locally if the complete
    /// sorted list of ambiguous IDs cannot be retained.
    pub fn resolve(&self, name: &str) -> Result<&Entry, LaunchFailure> {
        let mut entries = self.candidates(name);
        let first = entries.next().ok_or(LaunchDenial::EntryNotFound)?;
        let Some(second) = entries.next() else {
            return Ok(first);
        };
        let mut candidates = rows(2).map_err(|_| LaunchFault::Storage)?;
        for entry in [first, second].into_iter().chain(entries) {
            candidates
                .try_reserve(crate::v1::reservation(1))
                .map_err(|_| LaunchFault::Storage)?;
            candidates.push(entry.id.try_clone().map_err(|_| LaunchFault::Storage)?);
        }
        Err(LaunchDenial::EntryAmbiguous { candidates }.into())
    }
}

/// Why `entry` cannot be launched on `desktops` with `search_path`, if it
/// cannot.
fn unavailable(
    entry: &DesktopEntry,
    desktops: &[String],
    search_path: Option<&OsStr>,
) -> Option<Unavailable> {
    let current = |names: Vec<&str>| {
        names.into_iter().map(str::trim).any(|name| {
            desktops
                .iter()
                .any(|desktop| desktop.eq_ignore_ascii_case(name))
        })
    };
    let shown =
        entry.only_show_in().is_none_or(current) && !entry.not_show_in().is_some_and(current);
    if !shown {
        return Some(Unavailable::NotShownIn);
    }
    let program = entry.try_exec().map(str::trim).filter(|p| !p.is_empty())?;
    exec::find_program(program, search_path, None)
        .is_err()
        .then(|| Unavailable::TryExecMissing(program.to_owned()))
}

/// The `.desktop` files below `dir`, sorted, every directory once (a
/// symlink loop is walked once). Paths keep their spelling below `dir`:
/// the ID derives from it. A directory that does not exist has none; one
/// that cannot be listed in full joins `faults`.
fn desktop_files(dir: &Path, faults: &mut BTreeSet<PathBuf>) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut visited = BTreeSet::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let canonical = dir.canonicalize().unwrap_or_else(|_| dir.clone());
        if !visited.insert(canonical) {
            continue;
        }
        let listing = match std::fs::read_dir(&dir) {
            Ok(listing) => listing,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                tracing::warn!(path = %dir.display(), error = %e, "applications directory unreadable");
                faults.insert(dir);
                continue;
            }
        };
        let mut children: Vec<PathBuf> = Vec::new();
        for child in listing {
            match child {
                Ok(child) => children.push(child.path()),
                Err(e) => {
                    tracing::warn!(path = %dir.display(), error = %e, "applications directory entry unreadable");
                    faults.insert(dir.clone());
                }
            }
        }
        children.sort();
        for child in children.into_iter().rev() {
            if child.is_dir() {
                pending.push(child);
            } else if child.extension().is_some_and(|ext| ext == "desktop") && child.is_file() {
                files.push(child);
            }
        }
    }
    files.sort();
    files
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::v1::REFUSE_AFTER;

    /// `names` as the identifiers they are.
    pub(crate) fn ids<const N: usize>(names: [&str; N]) -> [Identifier; N] {
        names.map(|name| Identifier::new(name).unwrap())
    }

    /// Write `text` as `name` below `dir`, creating its directories.
    pub(crate) fn write(dir: &Path, name: &str, text: &str) {
        let path = dir.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    pub(crate) fn app(name: &str, exec: &str, extra: &str) -> String {
        format!("[Desktop Entry]\nType=Application\nName={name}\nExec={exec}\n{extra}")
    }

    /// A scan of the given applications directories, in order, on desktop
    /// `cosmic`, with no executable search path.
    pub(crate) fn scan_of(dirs: &[(&Path, ApplicationSource)]) -> Scan {
        Scan {
            dirs: dirs
                .iter()
                .map(|(path, source)| ApplicationDir {
                    path: path.to_path_buf(),
                    source: *source,
                })
                .collect(),
            desktops: vec!["cosmic".into()],
            locales: vec!["en_US".into()],
            search_path: None,
        }
    }

    /// The catalog of one system directory holding `entries`.
    pub(crate) fn catalog_of(entries: &[(&str, &str)]) -> (tempfile::TempDir, Catalog) {
        let dir = tempfile::tempdir().unwrap();
        for (name, text) in entries {
            write(dir.path(), name, text);
        }
        let catalog = Catalog::scan(&scan_of(&[(dir.path(), ApplicationSource::System)]));
        (dir, catalog)
    }

    #[test]
    fn the_highest_layer_decides_an_id_and_disabling_masks_lower_layers() {
        let user = tempfile::tempdir().unwrap();
        let system = tempfile::tempdir().unwrap();
        for (name, user_text, system_text) in [
            (
                "a.desktop",
                app("User A", "user-a", ""),
                app("System A", "system-a", ""),
            ),
            (
                "b.desktop",
                app("B", "b", "Hidden=true\n"),
                app("B", "system-b", ""),
            ),
            (
                "c.desktop",
                "[Desktop Entry]\nType=Link\nName=C\nURL=x\n".to_owned(),
                app("C", "c", ""),
            ),
            ("d.desktop", app("D", "false", ""), app("D", "system-d", "")),
            (
                "broken.desktop",
                "not a key file".to_owned(),
                app("Broken", "fallback", ""),
            ),
        ] {
            write(user.path(), name, &user_text);
            write(system.path(), name, &system_text);
        }
        let catalog = Catalog::scan(&scan_of(&[
            (user.path(), ApplicationSource::User),
            (system.path(), ApplicationSource::System),
        ]));
        let a = catalog.get("a").unwrap();
        assert_eq!(
            (a.desktop.exec(), a.source),
            (Some("user-a"), ApplicationSource::User)
        );
        assert!(catalog.get("b").is_none(), "Hidden masks the system entry");
        assert!(catalog.get("c").is_none(), "a non-application masks too");
        assert!(catalog.get("d").is_none(), "Exec=false disables and masks");
        assert_eq!(
            catalog.get("broken").unwrap().desktop.exec(),
            Some("fallback"),
            "an unreadable file masks nothing"
        );
    }

    #[test]
    fn ids_of_subdirectories_join_with_dashes() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "applications/kde4/konsole.desktop",
            &app("Konsole", "konsole", ""),
        );
        let apps = dir.path().join("applications");
        let catalog = Catalog::scan(&scan_of(&[(&apps, ApplicationSource::System)]));
        assert!(catalog.get("kde4-konsole").is_some());
    }

    #[test]
    fn show_in_rules_and_try_exec_decide_launchability() {
        let dir = tempfile::tempdir().unwrap();
        let bin = crate::v1::exec::tests::bin(&["present"], &[]);
        for (name, text) in [
            ("only.desktop", app("Only", "x", "OnlyShowIn=GNOME;KDE;\n")),
            (
                "ours.desktop",
                app("Ours", "x", "OnlyShowIn=GNOME;COSMIC;\n"),
            ),
            ("not.desktop", app("Not", "x", "NotShowIn=COSMIC;\n")),
            ("missing.desktop", app("Missing", "x", "TryExec=absent\n")),
            ("present.desktop", app("Present", "x", "TryExec=present\n")),
            ("nodisplay.desktop", app("Handler", "x", "NoDisplay=true\n")),
        ] {
            write(dir.path(), name, &text);
        }
        let mut scan = scan_of(&[(dir.path(), ApplicationSource::System)]);
        scan.search_path = Some(bin.path().as_os_str().to_owned());
        let catalog = Catalog::scan(&scan);
        let state = |id: &str| catalog.get(id).unwrap().unavailable.clone();
        assert_eq!(state("only"), Some(Unavailable::NotShownIn));
        assert_eq!(state("ours"), None);
        assert_eq!(state("not"), Some(Unavailable::NotShownIn));
        assert_eq!(
            state("missing"),
            Some(Unavailable::TryExecMissing("absent".into()))
        );
        assert_eq!(state("present"), None);
        let handler = catalog.get("nodisplay").unwrap();
        assert!(handler.unavailable.is_none() && !handler.listed());
        let listed: Vec<String> = catalog.search_entries().into_iter().map(|e| e.id).collect();
        assert_eq!(listed, ["ours", "present"]);
        let path = scan.search_path.as_deref();
        let missing = catalog.get("missing").unwrap();
        assert_eq!(
            missing.launchable(&scan.desktops, path),
            Err(LaunchDenial::TryExecMissing {
                program: "absent".into()
            })
        );
        // A launch decides again: the program installed since the scan
        // makes the entry launchable, one removed since makes it not.
        std::fs::copy(bin.path().join("present"), bin.path().join("absent")).unwrap();
        assert_eq!(missing.launchable(&scan.desktops, path), Ok(()));
        std::fs::remove_file(bin.path().join("present")).unwrap();
        assert_eq!(
            catalog
                .get("present")
                .unwrap()
                .launchable(&scan.desktops, path),
            Err(LaunchDenial::TryExecMissing {
                program: "present".into()
            })
        );
    }

    /// A missing directory is no fault; an unlistable one is, and a scan
    /// with a fault the current catalog lacks is told apart from one whose
    /// faults are standing.
    #[test]
    fn unlistable_directories_are_faults_and_missing_ones_are_not() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let (user, system) = (root.path().join("user"), root.path().join("system"));
        write(
            &user,
            "a.desktop",
            &app("User A", "user-a", "Hidden=true\n"),
        );
        write(&system, "a.desktop", &app("System A", "system-a", ""));
        let scan = scan_of(&[
            (&user, ApplicationSource::User),
            (&root.path().join("absent"), ApplicationSource::Flatpak),
            (&system, ApplicationSource::System),
        ]);
        let readable = Catalog::scan(&scan);
        assert!(
            readable.faults().is_empty(),
            "a missing directory is absent"
        );
        assert!(readable.get("a").is_none(), "the user layer masks it");

        std::fs::set_permissions(&user, std::fs::Permissions::from_mode(0o000)).unwrap();
        let faulted = Catalog::scan(&scan);
        std::fs::set_permissions(&user, std::fs::Permissions::from_mode(0o755)).unwrap();
        if faulted.faults().is_empty() {
            eprintln!(
                "SKIPPED unlistable_directories_are_faults_and_missing_ones_are_not: \
                 this user lists a mode-000 directory (CAP_DAC_OVERRIDE), so no fault can be made"
            );
            return;
        }
        assert_eq!(faulted.faults().iter().collect::<Vec<_>>(), [&user]);
        assert!(
            faulted.get("a").is_some(),
            "the unread layer no longer masks the system entry"
        );
        assert_eq!(faulted.new_faults(&readable), [&user], "not adopted");
        assert!(faulted.new_faults(&faulted).is_empty(), "a standing fault");
    }

    #[test]
    fn dbus_activatable_entries_need_no_exec_and_entries_without_either_are_dropped() {
        let (_dir, catalog) = catalog_of(&[
            (
                "org.example.Bus.desktop",
                "[Desktop Entry]\nType=Application\nName=Bus\nDBusActivatable=true\n",
            ),
            (
                "none.desktop",
                "[Desktop Entry]\nType=Application\nName=None\n",
            ),
        ]);
        assert!(catalog.get("org.example.Bus").is_some());
        assert!(catalog.get("none").is_none());
    }

    /// The window ids of the packaging variants on the reference machine:
    /// the snap's ID is not its window class; a Flatpak's is.
    #[test]
    fn window_app_ids_cover_every_packaging_id_once() {
        let (_dir, catalog) = catalog_of(&[
            (
                "chromium_chromium.desktop",
                &app(
                    "Chromium",
                    "/snap/bin/chromium %U",
                    "StartupWMClass=chromium\nX-SnapAppName=chromium\n",
                ),
            ),
            (
                "org.wezfurlong.wezterm.desktop",
                &app(
                    "WezTerm",
                    "flatpak run org.wezfurlong.wezterm",
                    "StartupWMClass=org.wezfurlong.wezterm\nX-Flatpak=org.wezfurlong.wezterm\n",
                ),
            ),
        ]);
        assert_eq!(
            catalog
                .get("chromium_chromium")
                .unwrap()
                .window_app_ids()
                .unwrap(),
            ids(["chromium_chromium", "chromium"])
        );
        assert_eq!(
            catalog
                .get("org.wezfurlong.wezterm")
                .unwrap()
                .window_app_ids()
                .unwrap(),
            ids(["org.wezfurlong.wezterm"])
        );
        assert_eq!(
            catalog.resolve("chromium").unwrap().id(),
            "chromium_chromium"
        );
    }

    #[test]
    fn resolution_is_exact_then_unique_and_never_guesses() {
        let (_dir, catalog) = catalog_of(&[
            (
                "org.mozilla.firefox.desktop",
                &app("Firefox", "firefox", ""),
            ),
            (
                "com.microsoft.VSCode.desktop",
                &app("Code", "code", "StartupWMClass=Code\n"),
            ),
            ("org.gnome.Terminal.desktop", &app("T", "t", "")),
            ("org.kde.terminal.desktop", &app("T", "t", "")),
        ]);
        assert_eq!(
            catalog.resolve("firefox").unwrap().id(),
            "org.mozilla.firefox"
        );
        assert_eq!(
            catalog.resolve("code").unwrap().id(),
            "com.microsoft.VSCode"
        );
        assert_eq!(
            catalog.resolve("org.kde.terminal").unwrap().id(),
            "org.kde.terminal"
        );
        for before in 0..3 {
            REFUSE_AFTER.set(Some(before));
            assert!(catalog.unique("terminal").is_none());
            assert_eq!(
                catalog.resolve("terminal").unwrap_err(),
                LaunchFailure::Failed(LaunchFault::Storage)
            );
            assert_eq!(REFUSE_AFTER.get(), None);
        }
        assert_eq!(
            catalog.resolve("terminal").unwrap_err(),
            LaunchDenial::EntryAmbiguous {
                candidates: ids(["org.gnome.Terminal", "org.kde.terminal"]).into()
            }
            .into()
        );
        assert_eq!(
            catalog.resolve("nautilus").unwrap_err(),
            LaunchFailure::Denied(LaunchDenial::EntryNotFound)
        );
    }

    /// One name launches an application whatever packaging installed it:
    /// Microsoft's package (its ID and window class both
    /// `com.microsoft.VSCode`, as on the reference machine) by the program
    /// its `Exec` runs, a `code.desktop` by its ID. Its URI handler, which
    /// runs the same program and is not shown, is never what a name means.
    #[test]
    fn a_name_resolves_by_the_program_an_entry_runs() {
        let handler = (
            "com.microsoft.VSCode.UrlHandler.desktop",
            app(
                "Code URL Handler",
                "/usr/share/code/code --open-url %U",
                "NoDisplay=true\n",
            ),
        );
        let (_dir, microsoft) = catalog_of(&[
            (
                "com.microsoft.VSCode.desktop",
                &app(
                    "Visual Studio Code",
                    "/usr/share/code/code %F",
                    "StartupWMClass=com.microsoft.VSCode\n",
                ),
            ),
            (handler.0, &handler.1),
        ]);
        assert_eq!(
            microsoft.resolve("code").unwrap().id(),
            "com.microsoft.VSCode"
        );
        assert_eq!(
            microsoft
                .resolve("com.microsoft.VSCode.UrlHandler")
                .unwrap()
                .id(),
            "com.microsoft.VSCode.UrlHandler",
            "an entry that is not shown is launched by its ID"
        );
        assert_eq!(
            microsoft.resolve("UrlHandler").unwrap_err(),
            LaunchFailure::Denied(LaunchDenial::EntryNotFound),
            "and by nothing looser"
        );
        let (_dir, distribution) = catalog_of(&[
            ("code.desktop", &app("Code", "code %F", "")),
            ("codium.desktop", &app("Codium", "/opt/codium/code", "")),
        ]);
        assert_eq!(
            distribution.resolve("code").unwrap().id(),
            "code",
            "an ID is decided before any program"
        );
        let (_dir, two) = catalog_of(&[
            ("a.editor.desktop", &app("A", "/opt/a/edit", "")),
            ("b.editor.desktop", &app("B", "/opt/b/edit %F", "")),
        ]);
        assert_eq!(
            two.resolve("edit").unwrap_err(),
            LaunchDenial::EntryAmbiguous {
                candidates: ids(["a.editor", "b.editor"]).into()
            }
            .into()
        );
    }

    #[test]
    fn results_carry_actions_and_window_ids() {
        let (_dir, catalog) = catalog_of(&[(
            "firefox.desktop",
            &app(
                "Firefox",
                "firefox %u",
                "GenericName=Web Browser\nStartupWMClass=firefox\nActions=new-window;private;\n\n\
                 Comment=Browse\nIcon=web\n\n[Desktop Action new-window]\nName=New Window\nExec=firefox --new-window %u\n\n\
                 [Desktop Action private]\nName=New Private Window\nExec=firefox --private-window %u\n",
            ),
        )]);
        let db_dir = tempfile::tempdir().unwrap();
        let engine = sesame_fuzzy::v1::SearchEngine::new(
            catalog.search_entries(),
            sesame_types::v1::TrustProfileName::try_from("work").unwrap(),
            sesame_fuzzy::v1::FrecencyDb::open(&db_dir.path().join("work.db")).unwrap(),
        )
        .unwrap();
        let mut hit = engine.query("fire", 1).hits.pop().unwrap();
        let entry = catalog.get("firefox").unwrap();
        let address = |actions: &[EntryAction]| actions[1].name.as_str().as_ptr();
        let original = address(&entry.localized.actions);
        // The window ids' list, then the name's matches.
        for before in 0..2 {
            REFUSE_AFTER.set(Some(before));
            let error = catalog.result(&hit).unwrap_err();
            assert_eq!(error.class(), "launcher-reply-allocation");
            assert!(matches!(error, ReplyError::Allocation(_)));
            assert_eq!(address(&entry.localized.actions), original);
            let retry = catalog.result(&hit).unwrap().unwrap();
            assert_ne!(address(&retry.actions), original);
            assert_eq!(retry.actions, entry.localized.actions);
            assert_eq!(
                retry.name_matches,
                [sesame_types::v1::NameMatch::try_from(0..4).unwrap()]
            );
        }
        let score = hit.key.score;
        hit.key.score = f64::NAN;
        assert!(matches!(catalog.result(&hit), Err(ReplyError::Rank(_))));
        hit.key.score = score;
        let end = hit.highlights[0].range.end;
        hit.highlights[0].range.end = usize::MAX;
        assert!(matches!(
            catalog.result(&hit),
            Err(ReplyError::NameMatch(_))
        ));
        hit.highlights[0].range.end = end;
        #[cfg(target_pointer_width = "64")]
        {
            hit.key.position = usize::MAX;
            let error = catalog.result(&hit).unwrap_err();
            assert_eq!(error.class(), "launcher-rank-position-overflow");
            assert!(matches!(error, ReplyError::RankPosition(_)));
        }
        hit.id.clear();
        assert!(catalog.result(&hit).unwrap().is_none());
        let result_for = |query: &str| {
            let hit = engine.query(query, 1).hits.pop().expect("a hit");
            catalog.result(&hit).unwrap().unwrap()
        };
        assert_eq!(
            result_for("fire").name_matches,
            [sesame_types::v1::NameMatch::try_from(0..4).unwrap()],
            "the name's matched span"
        );
        assert!(
            result_for("browser").name_matches.is_empty(),
            "a generic-name match highlights nothing of the name"
        );
        let result = result_for("firefox");
        drop(catalog);
        drop(engine);
        assert_eq!(result.comment, Some("Browse".into()));
        assert_eq!(result.icon, Some("web".into()));
        assert_eq!(result.generic_name, Some("Web Browser".into()));
        let [new_window, private] = ids(["new-window", "private"]);
        assert_eq!(
            result.actions,
            [
                EntryAction {
                    id: new_window,
                    name: "New Window".into()
                },
                EntryAction {
                    id: private,
                    name: "New Private Window".into()
                },
            ]
        );
        assert_eq!(result.window_app_ids, ids(["firefox"]));
    }

    /// The searched fields, ranked: the name, the program its `Exec` runs
    /// (not a wrapper's), the keywords and the generic name; never the
    /// categories.
    #[test]
    fn search_entries_rank_the_name_first_and_skip_wrappers() {
        let (_dir, catalog) = catalog_of(&[
            (
                "firefox.desktop",
                &app(
                    "Firefox",
                    "/usr/bin/firefox %u",
                    "GenericName=Web Browser\nKeywords=Internet;WWW;\nCategories=Network;\n",
                ),
            ),
            (
                "org.wezfurlong.wezterm.desktop",
                &app("WezTerm", "flatpak run org.wezfurlong.wezterm", ""),
            ),
        ]);
        let fields = |id: &str| -> Vec<(u8, String)> {
            catalog
                .search_entries()
                .into_iter()
                .find(|entry| entry.id == id)
                .unwrap()
                .fields
                .into_iter()
                .map(|field| (field.rank, field.text))
                .collect()
        };
        assert_eq!(
            fields("firefox"),
            [
                (field::NAME, "Firefox".to_owned()),
                (field::PROGRAM, "firefox".to_owned()),
                (field::KEYWORDS, "Internet WWW".to_owned()),
                (field::GENERIC_NAME, "Web Browser".to_owned()),
            ]
        );
        assert_eq!(
            fields("org.wezfurlong.wezterm"),
            [(field::NAME, "WezTerm".to_owned())],
            "flatpak runs the application; it is not its name"
        );
    }

    #[test]
    fn absolute_try_exec_programs_name_the_directories_to_watch() {
        let (_dir, catalog) = catalog_of(&[
            ("a.desktop", &app("A", "a", "TryExec=/opt/a/bin/a\n")),
            ("b.desktop", &app("B", "b", "TryExec=/opt/a/bin/b\n")),
            ("c.desktop", &app("C", "c", "TryExec=by-name\n")),
        ]);
        assert_eq!(catalog.try_exec_dirs(), [PathBuf::from("/opt/a/bin")]);
    }

    #[test]
    fn the_working_dir_is_an_existing_entry_path() {
        let work = tempfile::tempdir().unwrap();
        let (_dir, catalog) = catalog_of(&[
            (
                "game.desktop",
                &app(
                    "Game",
                    "./run",
                    &format!("Path={}\n", work.path().display()),
                ),
            ),
            (
                "gone.desktop",
                &app("Gone", "x", "Path=/nonexistent-entry-dir\n"),
            ),
        ]);
        assert_eq!(
            catalog.get("game").unwrap().working_dir(),
            work.path().to_str()
        );
        assert_eq!(catalog.get("gone").unwrap().working_dir(), None);
    }
}
