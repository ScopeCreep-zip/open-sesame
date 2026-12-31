//! The picker's search: the query typed after `/`, the windows it matches,
//! the applications the launcher matched for it, and the one list of rows
//! they make.
//!
//! Switching to an application and launching it are one act, so the rows
//! are one ranking, whatever is open. Every row has a rank key
//! ([`sesame_fuzzy::v1::RankKey`]) and the rows are ordered by its one order
//! ([`sesame_fuzzy::v1::RankKey::order`]): windows are matched here on their app
//! name, then their title, each window's usage the standing of the
//! application its app id resolves to (the launcher answers it with the
//! applications, `LaunchQuery`); applications arrive with the key the
//! launcher ranked them by. An application whose windows are open is
//! those windows: its launch row is dropped and each of its windows ranks
//! by the better of its own key and the application's, so an open
//! application is found by everything its launch is found by (its keywords,
//! its program) and reached as its window. Rows that rank alike are
//! windows before applications, windows by recency, applications in the
//! order the launcher answered.
//!
//! An empty query has no match signal: the rows are every window by
//! recency, then the applications that are not open and have usage, by
//! frecency (the launcher ranks an empty query by frecency alone, every
//! entry matching alike: an entry without usage scores exactly
//! `UNUSED_SCORE`); pinned windows and applications first among their
//! kind when pinning ranks.
//!
//! Each query asked of the launcher carries a serial, and only the answer
//! to the latest one asked is taken ([`Search::answer`]): an answer that
//! later typing overtook is dropped, never shown. While a query that
//! extends the previous one awaits its answer, the previous applications
//! stay among the rows, since an appended pattern only narrows them; any
//! other edit drops them. Typing selects the top row, and an answer that
//! re-ranks the rows keeps the top row selected; once the selection is
//! moved, it stays on its window or application. A commit asked before the
//! latest query is answered waits for the answer
//! ([`Search::defer_commit`]), so a commit acts on the latest matches,
//! never on rows a later answer replaces.

use dcbor::{TryClone, TryReserveError};
use sesame_fuzzy::v1::{Entry, Field, Index, RankKey, Standing, Tier};
use sesame_types::v1::exact::identifier::{Identifier, Text};
use sesame_types::v1::{LaunchResult, MatchRank, Reply};
use std::collections::HashMap;
use std::ops::Range;

/// The most launches asked of the launcher for a query.
pub const MAX_LAUNCHES: u32 = 50;

/// The score of an empty query's match of an entry without usage:
/// `sesame_fuzzy`'s `(score + 1) * (1 + f)` with no match score and no
/// frecency.
const UNUSED_SCORE: f64 = 1.0;

/// The field index of a window's app name, matched first.
const APP_FIELD: usize = 0;
/// The field index of a window's title.
const TITLE_FIELD: usize = 1;

/// A window as the search matches it: its app id (whose application's
/// usage ranks it), and the app name and title its row shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchWindow {
    pub app_id: Identifier,
    pub app: String,
    pub title: String,
}

/// One row of the search: a window, by its index among the snapshot's
/// windows, with the byte ranges of its app name and title the query
/// matched; or an application to launch, by its index among the answered
/// launches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    Window {
        index: usize,
        app: Vec<Range<usize>>,
        title: Vec<Range<usize>>,
    },
    Launch(usize),
}

/// How a row is committed: as it is (a window focused, an application
/// launched), or as a new instance of its application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Commit {
    Selected,
    NewInstance,
}

/// What the input line completes the query with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Completion {
    /// The rest of the top row's name: the query is its start.
    Tail(String),
    /// The top row's name: the query matched it otherwise.
    Name(String),
}

/// What a row is, whatever its position: the selection's identity across
/// an answer that re-ranks the rows.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Item {
    Window(usize),
    Launch(Identifier),
}

/// A picker entry with byte ranges resolved against its original name.
#[derive(Debug, Clone)]
pub struct Launch {
    pub entry_id: Identifier,
    name: Text,
    pub window_app_ids: Vec<Identifier>,
    name_matches: Vec<Range<usize>>,
    rank: MatchRank,
}

impl Launch {
    #[must_use]
    pub fn name(&self) -> &str {
        self.name.as_str()
    }

    #[must_use]
    pub fn name_matches(&self) -> &[Range<usize>] {
        &self.name_matches
    }
}

#[derive(Debug)]
pub enum QueryError {
    WrongReply,
    Storage(TryReserveError),
}

impl From<TryReserveError> for QueryError {
    fn from(refused: TryReserveError) -> Self {
        Self::Storage(refused)
    }
}

fn query_rows<T>(count: usize) -> Result<Vec<T>, QueryError> {
    let mut rows = Vec::new();
    rows.try_reserve_exact(count)?;
    Ok(rows)
}

impl TryFrom<&LaunchResult> for Launch {
    type Error = QueryError;

    fn try_from(result: &LaunchResult) -> Result<Self, Self::Error> {
        let mut name_matches = query_rows(result.name_matches.len())?;
        for span in &result.name_matches {
            name_matches.push(
                span.in_name(result.name.as_str())
                    .ok_or(QueryError::WrongReply)?,
            );
        }
        Ok(Self {
            entry_id: result.entry_id.try_clone()?,
            name: result.name.try_clone()?,
            window_app_ids: result.window_app_ids.try_clone()?,
            name_matches,
            rank: result.rank,
        })
    }
}

/// The launcher's answer to a launch query.
#[derive(Debug, Clone)]
pub struct LaunchMatches {
    /// The best matches, best first.
    results: Vec<Launch>,
    /// Every entry matched, the cap aside.
    matched: usize,
    /// Every entry searched.
    total: usize,
    /// The standing of the application of each window app id asked that
    /// resolves to one.
    standings: Vec<(Identifier, Standing)>,
}

impl LaunchMatches {
    #[must_use]
    pub fn standing_count(&self) -> usize {
        self.standings.len()
    }
}

impl TryFrom<&Reply> for LaunchMatches {
    type Error = QueryError;

    fn try_from(reply: &Reply) -> Result<Self, Self::Error> {
        let Reply::LaunchQuery {
            results,
            matched,
            total,
            standings: answered,
        } = reply
        else {
            return Err(QueryError::WrongReply);
        };
        let mut launches = query_rows(results.len())?;
        for result in results {
            launches.push(Launch::try_from(result)?);
        }
        let mut standings = query_rows(answered.len())?;
        for standing in answered {
            standings.push((
                standing.app_id.try_clone()?,
                Standing {
                    pinned: false,
                    chosen: f64::from(standing.chosen),
                    frecency: f64::from(standing.frecency),
                },
            ));
        }
        Ok(Self {
            results: launches,
            matched: usize::try_from(*matched).map_err(|_| QueryError::WrongReply)?,
            total: usize::try_from(*total).map_err(|_| QueryError::WrongReply)?,
            standings,
        })
    }
}

/// The rank key of a result the launcher ranked (`MatchRank`), pinned
/// as `pinned` says.
fn launch_key(rank: &MatchRank, pinned: bool) -> RankKey {
    RankKey {
        tier: Tier::from_number(rank.tier).unwrap_or(Tier::Typo),
        pinned,
        chosen: f64::from(rank.chosen),
        field_rank: rank.field_rank,
        position: usize::try_from(rank.position).unwrap_or(usize::MAX),
        score: f64::from(rank.score),
    }
}

/// The better of two keys by the one order.
fn better(a: RankKey, b: RankKey) -> RankKey {
    if b.order(&a).is_lt() { b } else { a }
}

/// Which applications are pinned: the app id patterns that count as pinned
/// (configured with `pinned_first`), none when pinning does not rank.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pins {
    app_ids: Vec<String>,
}

impl Pins {
    /// Pins on the applications whose windows report one of `app_ids`.
    #[must_use]
    pub fn new(app_ids: Vec<String>) -> Self {
        Self { app_ids }
    }

    /// Whether an application of these app ids is pinned: one of them is
    /// named by a pinned pattern (`sesame_types::v1::app_is_named`, the rule a
    /// key binding covers an app by).
    fn covers<'a>(&self, mut app_ids: impl Iterator<Item = &'a str>) -> bool {
        app_ids.any(|id| {
            self.app_ids
                .iter()
                .any(|pinned| sesame_types::v1::app_is_named(id, pinned))
        })
    }
}

/// The state of one search.
#[derive(Debug, Clone)]
pub struct Search {
    /// Each window's app name and title, in the picker's order.
    windows: Vec<Entry>,
    /// Each window's app id, in the picker's order.
    app_ids: Vec<Identifier>,
    pins: Pins,
    query: String,
    /// The serial of the latest launch query asked.
    serial: u64,
    /// Whether the latest query, not blank, awaits its answer.
    awaiting: bool,
    /// The standing of each window app id for the query, as answered.
    standings: HashMap<Identifier, Standing>,
    /// The launches answered, for the query or, while a query extending it
    /// awaits its answer, for the previous one.
    launches: Vec<Launch>,
    /// The launches the launcher matched for the query, its cap aside.
    launches_matched: usize,
    /// The entries the launcher searches, as it last answered.
    launches_total: usize,
    /// The rows, best first.
    rows: Vec<Found>,
    /// The selected row.
    selection: usize,
    /// Whether the selection was moved since the query was typed.
    moved: bool,
    /// The commit that waits for the latest query's answer.
    commit_deferred: Option<Commit>,
}

impl Search {
    /// A search over `windows` (in the picker's order), pinning as `pins`
    /// says, with an empty query, its launch query `serial`.
    #[must_use]
    pub fn new(windows: &[SearchWindow], pins: Pins, serial: u64) -> Self {
        let entries = windows
            .iter()
            .enumerate()
            .map(|(index, window)| Entry {
                id: index.to_string(),
                fields: vec![
                    Field {
                        rank: 0,
                        text: window.app.clone(),
                    },
                    Field {
                        rank: 1,
                        text: window.title.clone(),
                    },
                ],
            })
            .collect();
        let mut search = Self {
            windows: entries,
            app_ids: windows.iter().map(|window| window.app_id.clone()).collect(),
            pins,
            query: String::new(),
            serial,
            awaiting: false,
            standings: HashMap::new(),
            launches: Vec::new(),
            launches_matched: 0,
            launches_total: 0,
            rows: Vec::new(),
            selection: 0,
            moved: false,
            commit_deferred: None,
        };
        search.set_query(String::new(), serial);
        search
    }

    /// The query, as typed.
    #[must_use]
    pub fn query(&self) -> &str {
        &self.query
    }

    /// Whether the query has no word: windows by recency, then the
    /// applications not open that have usage, by frecency.
    #[must_use]
    pub fn is_blank(&self) -> bool {
        self.query.trim().is_empty()
    }

    /// The windows' app ids, each once, in the picker's order: whose
    /// standings a launch query asks for.
    #[must_use]
    pub fn window_app_ids(&self) -> Vec<Identifier> {
        let mut ids: Vec<Identifier> = Vec::new();
        for id in &self.app_ids {
            if !ids.contains(id) {
                ids.push(id.clone());
            }
        }
        ids
    }

    /// Search for `query`, its launch query `serial`: the windows are
    /// matched now, without usage until the answer. While `query` extends
    /// the previous query (it starts with it), the previous applications
    /// stay among the rows until the answer; otherwise they are dropped.
    /// The top row is selected. A deferred commit stays deferred: it
    /// commits on the latest query's answer.
    pub fn set_query(&mut self, query: String, serial: u64) {
        let extends = !self.is_blank() && query.starts_with(&self.query);
        if !extends {
            self.launches.clear();
            self.launches_matched = 0;
        }
        self.standings.clear();
        self.query = query;
        self.serial = serial;
        self.awaiting = !self.is_blank();
        self.merge();
        self.selection = 0;
        self.moved = false;
    }

    /// The windows the query matches, each with its key and highlights, in
    /// the one order; ties in the picker's order.
    fn ranked_windows(&self) -> Vec<(usize, RankKey, Found)> {
        let index = Index::new(self.windows.clone());
        let standing = |id: &str| -> Standing {
            let app_id = id.parse::<usize>().ok().and_then(|at| self.app_ids.get(at));
            let mut standing = app_id
                .and_then(|app_id| self.standings.get(app_id))
                .copied()
                .unwrap_or_default();
            standing.pinned =
                app_id.is_some_and(|id| self.pins.covers(std::iter::once(id.as_str())));
            standing
        };
        index
            .rank(&self.query, standing)
            .into_iter()
            .filter_map(|hit| {
                let index = hit.id.parse().ok()?;
                let ranges = |field: usize| {
                    hit.highlights
                        .iter()
                        .filter(|highlight| highlight.field == field)
                        .map(|highlight| highlight.range.clone())
                        .collect()
                };
                let found = Found::Window {
                    index,
                    app: ranges(APP_FIELD),
                    title: ranges(TITLE_FIELD),
                };
                Some((index, hit.key, found))
            })
            .collect()
    }

    /// The windows of the application `launch` is: those whose app id is
    /// one of its window app ids.
    fn windows_of(&self, launch: &Launch) -> Vec<usize> {
        (0..self.app_ids.len())
            .filter(|&index| {
                launch.window_app_ids.iter().any(|id| {
                    id.as_str()
                        .eq_ignore_ascii_case(self.app_ids[index].as_str())
                })
            })
            .collect()
    }

    /// The rows: the windows and the answered applications in one ranking,
    /// each open application as its windows (see the module
    /// documentation).
    fn merge(&mut self) {
        if self.is_blank() {
            // Sorting by "not pinned" puts the pinned first, the rest stable.
            let unpinned_window = |index: &usize| {
                !self
                    .pins
                    .covers(std::iter::once(self.app_ids[*index].as_str()))
            };
            let mut windows: Vec<usize> = (0..self.windows.len()).collect();
            windows.sort_by_key(unpinned_window);
            let mut launches: Vec<usize> = (0..self.launches.len())
                .filter(|&at| {
                    let launch = &self.launches[at];
                    f64::from(launch.rank.score) > UNUSED_SCORE
                        && self.windows_of(launch).is_empty()
                })
                .collect();
            launches.sort_by_key(|&at| {
                !self.pins.covers(
                    self.launches[at]
                        .window_app_ids
                        .iter()
                        .map(Identifier::as_str),
                )
            });
            self.rows = windows
                .into_iter()
                .map(|index| Found::Window {
                    index,
                    app: Vec::new(),
                    title: Vec::new(),
                })
                .chain(launches.into_iter().map(Found::Launch))
                .collect();
            return;
        }
        // Each window that is a row: its key and highlights.
        let mut windows: HashMap<usize, (RankKey, Found)> = self
            .ranked_windows()
            .into_iter()
            .map(|(index, key, found)| (index, (key, found)))
            .collect();
        let mut launches: Vec<(usize, RankKey)> = Vec::new();
        for (at, launch) in self.launches.iter().enumerate() {
            let pinned = self
                .pins
                .covers(launch.window_app_ids.iter().map(Identifier::as_str));
            let key = launch_key(&launch.rank, pinned);
            let open = self.windows_of(launch);
            if open.is_empty() {
                launches.push((at, key));
                continue;
            }
            for index in open {
                windows
                    .entry(index)
                    .and_modify(|(window_key, _)| *window_key = better(*window_key, key))
                    .or_insert((
                        key,
                        Found::Window {
                            index,
                            app: Vec::new(),
                            title: Vec::new(),
                        },
                    ));
            }
        }
        // (key, windows before launches, recency or answer order, row)
        let mut ranked: Vec<(RankKey, u8, usize, Found)> = windows
            .into_iter()
            .map(|(index, (key, found))| (key, 0, index, found))
            .chain(
                launches
                    .into_iter()
                    .map(|(at, key)| (key, 1, at, Found::Launch(at))),
            )
            .collect();
        ranked.sort_by(|(a, a_kind, a_at, _), (b, b_kind, b_at, _)| {
            a.order(b)
                .then_with(|| a_kind.cmp(b_kind))
                .then_with(|| a_at.cmp(b_at))
        });
        self.rows = ranked.into_iter().map(|(_, _, _, found)| found).collect();
    }

    /// Take `answer` when it answers the latest launch query asked
    /// (`serial`), returning whether it was taken; `None` is a query
    /// the launcher did not answer, which leaves no application and no
    /// usage. The rows are merged again with what it brings; the top row
    /// stays selected, or a moved selection stays on its window or
    /// application while it is shown (else on the row it was at, or the
    /// last).
    pub fn answer(&mut self, serial: u64, answer: Option<LaunchMatches>) -> bool {
        if serial != self.serial {
            return false;
        }
        let selected = self.selected_item();
        self.awaiting = false;
        if let Some(answer) = answer {
            self.launches_total = answer.total;
            self.launches = answer.results;
            self.launches_matched = answer.matched.max(self.launches.len());
            self.standings = answer.standings.into_iter().collect();
        } else {
            self.launches.clear();
            self.launches_matched = 0;
        }
        self.merge();
        if !self.moved {
            self.selection = 0;
        } else if let Some(at) = selected
            .and_then(|item| (0..self.len()).find(|&at| self.item(at).as_ref() == Some(&item)))
        {
            self.selection = at;
        }
        let rows = self.len();
        if self.selection >= rows {
            self.selection = rows.saturating_sub(1);
        }
        true
    }

    /// Whether a commit now would commit rows the latest query's answer
    /// may replace.
    #[must_use]
    pub fn is_awaiting(&self) -> bool {
        self.awaiting
    }

    /// Commit as `commit` says once the latest query is answered.
    pub fn defer_commit(&mut self, commit: Commit) {
        self.commit_deferred = Some(commit);
    }

    /// The deferred commit, when it is due now that the latest query is
    /// answered; it is due once.
    pub fn take_deferred_commit(&mut self) -> Option<Commit> {
        if self.awaiting {
            return None;
        }
        self.commit_deferred.take()
    }

    /// How many rows are shown.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Whether no row is shown.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Row `at`, counted from the top.
    #[must_use]
    pub fn row(&self, at: usize) -> Option<Found> {
        self.rows.get(at).cloned()
    }

    /// What row `at` is.
    fn item(&self, at: usize) -> Option<Item> {
        Some(match self.rows.get(at)? {
            Found::Window { index, .. } => Item::Window(*index),
            Found::Launch(launch) => Item::Launch(self.launches.get(*launch)?.entry_id.clone()),
        })
    }

    /// What the selected row is.
    fn selected_item(&self) -> Option<Item> {
        self.item(self.selection)
    }

    /// Every row, from the top.
    #[must_use]
    pub fn rows(&self) -> Vec<Found> {
        self.rows.clone()
    }

    /// The answered launch at `at`.
    #[must_use]
    pub fn launch(&self, at: usize) -> Option<&Launch> {
        self.launches.get(at)
    }

    /// The app id of the window at `index` among the snapshot's windows.
    #[must_use]
    pub fn window_app_id(&self, index: usize) -> Option<&Identifier> {
        self.app_ids.get(index)
    }

    /// The name the top row is known by: its app name for a window, its
    /// name for an application.
    fn top_name(&self) -> Option<&str> {
        match self.rows.first()? {
            Found::Window { index, .. } => self
                .windows
                .get(*index)
                .and_then(|entry| entry.fields.first())
                .map(|field| field.text.as_str()),
            Found::Launch(at) => self.launches.get(*at).map(|launch| launch.name.as_str()),
        }
    }

    /// What the input line completes the query with, the top row being the
    /// one Enter commits: the rest of its name when the query (leading
    /// spaces aside) is the start of it, ignoring case; else its name; none
    /// for a blank query or no row.
    #[must_use]
    pub fn completion(&self) -> Option<Completion> {
        if self.is_blank() {
            return None;
        }
        let name = self.top_name()?;
        let mut rest = name.chars();
        let starts = self.query.trim_start().chars().all(|typed| {
            rest.next()
                .is_some_and(|shown| shown.to_lowercase().eq(typed.to_lowercase()))
        });
        Some(if starts {
            Completion::Tail(rest.collect())
        } else {
            Completion::Name(name.to_owned())
        })
    }

    /// The application the selected row is, as the launcher resolves
    /// it: a window's app id, an application's entry id.
    #[must_use]
    pub fn selected_app(&self) -> Option<&Identifier> {
        match self.rows.get(self.selection)? {
            Found::Window { index, .. } => self.window_app_id(*index),
            Found::Launch(at) => self.launches.get(*at).map(|launch| &launch.entry_id),
        }
    }

    /// The selected row's index.
    #[must_use]
    pub fn selection(&self) -> usize {
        self.selection
    }

    /// The selected row.
    #[must_use]
    pub fn selected(&self) -> Option<Found> {
        self.row(self.selection)
    }

    /// Select row `at`, as the user moved to it; a row not shown leaves the
    /// selection as it is.
    pub fn select(&mut self, at: usize) {
        if at < self.len() {
            self.selection = at;
            self.moved = true;
        }
    }

    /// How many items the query matched and how many were searched: the
    /// rows, plus the applications the launcher matched past its cap
    /// (none for an empty query, which lists only what has usage), of the
    /// windows and the launcher's entries together.
    #[must_use]
    pub fn counts(&self) -> (usize, usize) {
        let uncapped = if self.is_blank() {
            0
        } else {
            self.launches_matched.saturating_sub(self.launches.len())
        };
        (
            self.rows.len() + uncapped,
            self.windows.len() + self.launches_total,
        )
    }
}

#[cfg(test)]
#[expect(
    clippy::single_range_in_vec_init,
    reason = "matched spans are lists of byte ranges; one range is a one-element list, not a range to collect"
)]
mod tests {
    use super::*;
    use sesame_types::v1::AppStanding;

    fn identifier(text: &str) -> Identifier {
        Identifier::new(text).unwrap()
    }

    fn window(app_id: &str, app: &str, title: &str) -> SearchWindow {
        SearchWindow {
            app_id: identifier(app_id),
            app: app.to_owned(),
            title: title.to_owned(),
        }
    }

    fn windows() -> Vec<SearchWindow> {
        vec![
            window("firefox", "Firefox", "GitHub - Mozilla Firefox"),
            window("com.mitchellh.ghostty", "Ghostty", "~/src"),
            window("firefox", "Firefox", "Mail"),
        ]
    }

    fn rank(tier: Tier, score: f64) -> MatchRank {
        MatchRank {
            tier: tier.number(),
            chosen: 0.0_f64.try_into().unwrap(),
            field_rank: 0,
            position: 0,
            score: score.try_into().unwrap(),
        }
    }

    fn launch(id: &str, name: &str) -> LaunchResult {
        LaunchResult {
            entry_id: identifier(id),
            name: name.into(),
            generic_name: None,
            comment: None,
            icon: None,
            actions: Vec::new(),
            window_app_ids: vec![identifier(id)],
            name_matches: vec![sesame_types::v1::NameMatch::try_from(0..2).unwrap()],
            rank: rank(Tier::Prefix, 1.0),
        }
    }

    fn matches(results: Vec<LaunchResult>, matched: u32, total: u32) -> LaunchMatches {
        LaunchMatches::try_from(&Reply::LaunchQuery {
            results,
            matched,
            total,
            standings: Vec::new(),
        })
        .unwrap()
    }

    #[test]
    fn one_split_scalar_refuses_the_entire_launch_query() {
        use sesame_types::v1::NameMatch;

        let reply = |range| {
            let mut second = launch("edit", "Édit");
            second.name_matches = vec![NameMatch::try_from(range).unwrap()];
            Reply::LaunchQuery {
                results: vec![launch("files", "Files"), second],
                matched: 2,
                total: 40,
                standings: vec![AppStanding {
                    app_id: identifier("files"),
                    chosen: 1.0_f64.try_into().unwrap(),
                    frecency: sesame_types::v1::PerMille::from_fraction(0.5).unwrap(),
                }],
            }
        };
        for range in [0..1, 1..2, 0..6] {
            assert!(matches!(
                LaunchMatches::try_from(&reply(range)),
                Err(QueryError::WrongReply)
            ));
        }
        assert!(matches!(
            LaunchMatches::try_from(&Reply::LaunchChoice { recorded: true }),
            Err(QueryError::WrongReply)
        ));
        let admitted = LaunchMatches::try_from(&reply(0..2)).unwrap();
        assert_eq!(admitted.results.len(), 2);
        assert_eq!(admitted.standings, [standing("files", 1.0, 0.5)]);
        let last = admitted.results.last().unwrap();
        assert_eq!(last.name_matches(), &[0..2]);
        assert_eq!(last.name().get(0..2), Some("É"));
    }

    #[test]
    fn query_storage_refusal_is_local() {
        assert!(matches!(
            query_rows::<Launch>(usize::MAX),
            Err(QueryError::Storage(_))
        ));
        assert!(matches!(
            query_rows::<Range<usize>>(usize::MAX),
            Err(QueryError::Storage(_))
        ));
    }

    fn standing(app_id: &str, chosen: f64, frecency: f64) -> (Identifier, Standing) {
        let standing = Standing {
            pinned: false,
            chosen,
            frecency,
        };
        (identifier(app_id), standing)
    }

    fn new_search(windows: &[SearchWindow]) -> Search {
        Search::new(windows, Pins::default(), 1)
    }

    /// Each row as `w<index>` for a window, `l:<entry id>` for a launch.
    fn listed(search: &Search) -> Vec<String> {
        search
            .rows()
            .into_iter()
            .map(|found| match found {
                Found::Window { index, .. } => format!("w{index}"),
                Found::Launch(at) => format!("l:{}", search.launch(at).unwrap().entry_id),
            })
            .collect()
    }

    #[test]
    fn a_blank_query_lists_windows_by_recency_then_applications_not_open() {
        let mut search = new_search(&windows());
        assert_eq!(listed(&search), ["w0", "w1", "w2"]);
        assert!(search.is_blank());
        assert!(!search.is_awaiting(), "a blank query awaits nothing");
        assert_eq!(
            search.window_app_ids(),
            ["firefox", "com.mitchellh.ghostty"].map(identifier),
            "each app id once"
        );
        let used = |id: &str, name: &str| LaunchResult {
            rank: rank(Tier::Exact, 2.0),
            ..launch(id, name)
        };
        let answer = matches(
            vec![
                used("firefox", "Firefox"),
                used("disks", "Disks"),
                launch("unused", "Unused"),
            ],
            3,
            40,
        );
        assert!(search.answer(1, Some(answer)));
        assert_eq!(
            listed(&search),
            ["w0", "w1", "w2", "l:disks"],
            "an open application is its windows; one without usage is not listed"
        );
        assert_eq!(search.counts(), (4, 43));
    }

    /// With pinning, an empty query lists the pinned windows and the
    /// pinned applications first among their kind.
    #[test]
    fn a_blank_query_lists_pins_first_among_their_kind() {
        let windows = vec![
            window("firefox", "Firefox", "a"),
            window("files", "Files", "b"),
        ];
        let mut search = Search::new(&windows, Pins::new(vec!["files".into(), "disks".into()]), 1);
        assert_eq!(listed(&search), ["w1", "w0"]);
        let used = |id: &str, name: &str| LaunchResult {
            rank: rank(Tier::Exact, 3.0),
            ..launch(id, name)
        };
        let answer = matches(vec![used("slack", "Slack"), used("disks", "Disks")], 2, 40);
        assert!(search.answer(1, Some(answer)));
        assert_eq!(listed(&search), ["w1", "w0", "l:disks", "l:slack"]);
    }

    /// The app name is matched before the title, and windows that match
    /// alike keep the picker's order; the matched spans are the field's.
    #[test]
    fn windows_match_on_their_app_name_then_their_title() {
        let mut search = new_search(&windows());
        search.set_query("fire".into(), 2);
        assert_eq!(listed(&search), ["w0", "w2"], "most recent first");
        let Some(Found::Window { app, title, .. }) = search.row(0) else {
            panic!("a window row");
        };
        assert_eq!((app, title), (vec![0..4], Vec::new()));
        search.set_query("mail".into(), 3);
        let Some(Found::Window { index, title, .. }) = search.row(0) else {
            panic!("a window row");
        };
        assert_eq!((index, title), (2, vec![0..4]));
        let firefox = identifier("firefox");
        assert_eq!(search.window_app_id(2), Some(&firefox));
        assert_eq!(search.selected_app(), Some(&firefox));
        assert_eq!(
            search.completion(),
            Some(Completion::Name("Firefox".into())),
            "the title matched: the name beside the query"
        );
    }

    /// The input line completes a query that is the start of the top row's
    /// name, ignoring case, with the rest of it; otherwise it names the top
    /// row; a blank query and no row complete nothing.
    #[test]
    fn the_query_is_completed_by_the_top_rows_name() {
        let mut search = new_search(&windows());
        assert_eq!(search.completion(), None, "blank");
        search.set_query("FIRE".into(), 2);
        assert_eq!(search.completion(), Some(Completion::Tail("fox".into())));
        search.set_query("firefox".into(), 3);
        assert_eq!(search.completion(), Some(Completion::Tail(String::new())));
        search.set_query("frefox".into(), 4);
        assert_eq!(
            search.completion(),
            Some(Completion::Name("Firefox".into()))
        );
        search.set_query("zzzz".into(), 5);
        assert_eq!(search.completion(), None, "no row");
    }

    /// One ranking: an application that matches better ranks above a window
    /// that matches worse, open or not.
    #[test]
    fn applications_and_windows_rank_by_one_order() {
        let windows = vec![window("org.gnome.Nautilus", "Files", "~/discord-export")];
        let mut search = new_search(&windows);
        search.set_query("dis".into(), 2);
        assert_eq!(
            listed(&search),
            ["w0"],
            "a word of the title starts with it"
        );
        let mut disks = launch("disks", "Disks");
        disks.rank = rank(Tier::Prefix, 1.0);
        let mut discord = launch("discord", "Discord");
        discord.rank = rank(Tier::Prefix, 0.5);
        assert!(search.answer(2, Some(matches(vec![disks, discord], 2, 40))));
        assert_eq!(
            listed(&search),
            ["l:disks", "l:discord", "w0"],
            "prefix matches of a name above a prefix match of a title"
        );
        assert_eq!(search.completion(), Some(Completion::Tail("ks".into())));
        assert_eq!(
            search.selected_app(),
            Some(&identifier("disks")),
            "an entry id"
        );
    }

    /// An open application is reached as its windows, ranked by the better
    /// of the window's own match and the application's; a window its
    /// application's launch matched joins the rows.
    #[test]
    fn an_open_application_collapses_into_its_windows() {
        let windows = vec![
            window("org.gnome.DiskUtility", "Org.gnome.diskutility", "Disks"),
            window("com.mitchellh.ghostty", "Ghostty", "~/src"),
        ];
        let mut search = new_search(&windows);
        search.set_query("disk utility".into(), 2);
        assert!(search.is_empty() || listed(&search) == ["w0"]);
        let mut disks = launch("org.gnome.DiskUtility", "Disks");
        disks.rank = rank(Tier::Exact, 3.0);
        assert!(search.answer(2, Some(matches(vec![disks], 1, 40))));
        assert_eq!(listed(&search), ["w0"], "no launch row beside the window");
        let mut search = new_search(&windows);
        search.set_query("partition".into(), 3);
        assert!(search.is_empty(), "no window field says partition");
        let mut keyword = launch("org.gnome.DiskUtility", "Disks");
        keyword.rank = rank(Tier::Exact, 1.0);
        assert!(search.answer(3, Some(matches(vec![keyword], 1, 40))));
        assert_eq!(
            listed(&search),
            ["w0"],
            "its launch matched a keyword: the open window is the row"
        );
    }

    /// The answer's standings rank the windows by their application's
    /// usage; a new query has none until its own answer.
    #[test]
    fn windows_rank_by_their_applications_usage_once_answered() {
        let windows = vec![
            window("org.gnome.Terminal", "Terminal", "~"),
            window("com.mitchellh.ghostty", "Ghostty", "terminal"),
        ];
        let mut search = new_search(&windows);
        search.set_query("terminal".into(), 2);
        assert_eq!(listed(&search), ["w0", "w1"], "the app name first");
        let answer = LaunchMatches {
            standings: vec![standing("com.mitchellh.ghostty", 1.0, 0.2)],
            ..matches(Vec::new(), 0, 40)
        };
        assert!(search.answer(2, Some(answer)));
        assert_eq!(listed(&search), ["w1", "w0"], "chosen for the query");
        assert_eq!(search.selection(), 0, "the top row stays selected");
        search.set_query("terminal".into(), 3);
        assert_eq!(listed(&search), ["w0", "w1"], "no usage until the answer");
    }

    /// Pinned applications rank first within a tier, windows and launches
    /// alike.
    #[test]
    fn pins_rank_first_within_a_tier() {
        let windows = vec![
            window("firefox", "Firefox", "a"),
            window("files", "Files", "b"),
        ];
        let mut search = Search::new(&windows, Pins::new(vec!["files".into()]), 1);
        search.set_query("fi".into(), 2);
        assert_eq!(listed(&search), ["w1", "w0"]);
    }

    /// The previous applications stay while the query extends the previous
    /// one; an answer to an overtaken query is dropped; another edit drops
    /// them.
    #[test]
    fn narrowing_keeps_the_previous_applications_until_the_answer() {
        let mut search = new_search(&windows());
        search.set_query("fi".into(), 2);
        assert!(search.answer(2, Some(matches(vec![launch("files", "Files")], 9, 40))));
        assert_eq!(listed(&search), ["w0", "w2", "l:files"]);
        search.set_query("fil".into(), 3);
        assert!(search.is_awaiting());
        assert_eq!(listed(&search), ["l:files"], "kept while extending");
        assert!(!search.answer(2, Some(matches(Vec::new(), 0, 40))), "stale");
        assert!(search.answer(3, Some(matches(vec![launch("files", "Files")], 1, 40))));
        assert_eq!(search.counts(), (1, 43));
        search.set_query("fo".into(), 4);
        assert!(
            listed(&search).iter().all(|row| !row.starts_with("l:")),
            "an edit that does not extend drops them"
        );
    }

    /// A row shown can be selected, one not shown cannot; a new query
    /// selects the top row.
    #[test]
    fn selection_stays_on_a_shown_row_and_resets_on_a_new_query() {
        let mut search = new_search(&windows());
        search.select(2);
        assert_eq!(search.selection(), 2);
        search.select(3);
        assert_eq!(search.selection(), 2, "no fourth row");
        search.set_query("f".into(), 2);
        assert_eq!(search.selection(), 0, "typing selects the top row");
        search.set_query("zzzz".into(), 3);
        assert!(search.is_empty());
        assert_eq!(search.selected(), None);
        assert!(search.answer(3, None), "no answer leaves no launch");
        assert!(search.is_empty());
    }

    /// A moved selection follows its row through an answer that re-ranks
    /// the rows; a selected launch that is gone leaves it at the last row.
    #[test]
    fn a_moved_selection_follows_its_row_through_a_re_ranking() {
        let mut search = new_search(&windows());
        search.set_query("firefox".into(), 2);
        assert_eq!(listed(&search), ["w0", "w2"]);
        search.select(1);
        let answer = LaunchMatches {
            standings: vec![standing("firefox", 0.0, 1.0)],
            ..matches(vec![launch("fx", "Firefox Nightly")], 1, 40)
        };
        assert!(search.answer(2, Some(answer)));
        assert_eq!(
            search.item(search.selection()),
            Some(Item::Window(2)),
            "the window \"Mail\", wherever it is"
        );
        let last = search.len() - 1;
        search.select(last);
        assert_eq!(search.item(last), Some(Item::Launch(identifier("fx"))));
        assert!(search.answer(2, Some(matches(Vec::new(), 0, 40))));
        assert_eq!(search.selection(), search.len() - 1, "the last row");
    }

    /// A commit asked before the latest answer is due when it arrives, or
    /// when the query goes unanswered, once.
    #[test]
    fn a_deferred_commit_is_due_on_the_latest_answer() {
        let mut search = new_search(&windows());
        search.set_query("fi".into(), 2);
        search.defer_commit(Commit::NewInstance);
        assert_eq!(search.take_deferred_commit(), None, "not answered yet");
        search.set_query("fir".into(), 3);
        assert!(!search.answer(2, None));
        assert_eq!(search.take_deferred_commit(), None, "a stale answer");
        assert!(search.answer(3, None));
        assert_eq!(search.take_deferred_commit(), Some(Commit::NewInstance));
        assert_eq!(search.take_deferred_commit(), None, "once");
    }
}
