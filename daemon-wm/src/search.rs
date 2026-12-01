//! The picker's search: the query typed after `/`, the windows it matches,
//! the launches daemon-launcher matched for it, and the rows they make.
//!
//! Windows are matched here on their app name, then their title, and
//! ranked by core-fuzzy's one order ([`core_fuzzy::Index::rank`]), the
//! order daemon-launcher ranks its launches by: each window's usage is the
//! standing of the application its app id resolves to, which
//! daemon-launcher answers with the launches (`LaunchQuery`), so choosing
//! a window and launching its application teach the same usage. Until the
//! answer, and for an app id resolving to no one application, a window has
//! no usage; windows that rank alike keep the picker's order, most recent
//! first. The rows are the matched windows, then the matched launches, as
//! pop-launcher and cosmic-launcher list them. An empty query matches
//! every window, in the picker's order, and no launch.
//!
//! Each query asked of daemon-launcher carries a serial, and only the
//! answer to the latest one asked is taken ([`Search::answer`]): an answer
//! that later typing overtook is dropped, never shown. Typing selects the
//! top row, and an answer that re-ranks the rows keeps the top row
//! selected; once the selection is moved, it stays on its window or
//! launch, as zed's tab switcher keeps it on its item. A commit asked
//! before the latest query is answered waits for the answer
//! ([`Search::defer_commit`]), as zed's picker confirms on the latest
//! matches, never on rows a later answer replaces.

use core_fuzzy::{Entry, Field, Index, Standing};
use core_types::{AppStanding, LaunchResult};
use std::collections::HashMap;
use std::ops::Range;

/// The most launches asked of daemon-launcher for a query.
pub const MAX_LAUNCHES: u32 = 50;

/// The field index of a window's app name, matched first.
const APP_FIELD: usize = 0;
/// The field index of a window's title.
const TITLE_FIELD: usize = 1;

/// A window as the search matches it: its app id (whose application's
/// usage ranks it), and the app name and title its row shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchWindow {
    pub app_id: String,
    pub app: String,
    pub title: String,
}

/// One row of the search: a window, by its index among the snapshot's
/// windows, with the byte ranges of its app name and title the query
/// matched; or a launch, by its index among the answered launches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    Window {
        index: usize,
        app: Vec<Range<usize>>,
        title: Vec<Range<usize>>,
    },
    Launch(usize),
}

/// What a row is, whatever its position: the selection's identity across
/// an answer that re-ranks the rows.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Item {
    Window(usize),
    Launch(String),
}

/// daemon-launcher's answer to a launch query.
#[derive(Debug, Clone)]
pub struct LaunchMatches {
    /// The best matches, best first.
    pub results: Vec<LaunchResult>,
    /// Every entry matched, the cap aside.
    pub matched: usize,
    /// Every entry searched.
    pub total: usize,
    /// The standing of the application of each window app id asked that
    /// resolves to one.
    pub standings: Vec<AppStanding>,
}

/// The state of one search.
#[derive(Debug, Clone)]
pub struct Search {
    /// Each window's app name and title, in the picker's order.
    windows: Vec<Entry>,
    /// Each window's app id, in the picker's order.
    app_ids: Vec<String>,
    query: String,
    /// The serial of the latest launch query asked.
    serial: u64,
    /// Whether the latest query, not blank, awaits its answer.
    awaiting: bool,
    /// The standing of each window app id for the query, as answered.
    standings: HashMap<String, Standing>,
    /// The windows the query matches, best first.
    matched_windows: Vec<Found>,
    /// The launches answered for the query, best first.
    launches: Vec<LaunchResult>,
    /// The launches daemon-launcher matched for the query, its cap aside.
    launches_matched: usize,
    /// The entries daemon-launcher searches, as it last answered.
    launches_total: usize,
    /// The selected row.
    selection: usize,
    /// Whether the selection was moved since the query was typed.
    moved: bool,
    /// Whether a commit waits for the latest query's answer.
    commit_deferred: bool,
}

impl Search {
    /// A search over `windows` (in the picker's order) with an empty query,
    /// its launch query `serial`.
    #[must_use]
    pub fn new(windows: &[SearchWindow], serial: u64) -> Self {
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
            query: String::new(),
            serial,
            awaiting: false,
            standings: HashMap::new(),
            matched_windows: Vec::new(),
            launches: Vec::new(),
            launches_matched: 0,
            launches_total: 0,
            selection: 0,
            moved: false,
            commit_deferred: false,
        };
        search.set_query(String::new(), serial);
        search
    }

    /// The query, as typed.
    #[must_use]
    pub fn query(&self) -> &str {
        &self.query
    }

    /// Whether the query has no word: it matches every window, no launch.
    #[must_use]
    pub fn is_blank(&self) -> bool {
        self.query.trim().is_empty()
    }

    /// The windows' app ids, each once, in the picker's order: whose
    /// standings a launch query asks for.
    #[must_use]
    pub fn window_app_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = Vec::new();
        for id in &self.app_ids {
            if !ids.contains(id) {
                ids.push(id.clone());
            }
        }
        ids
    }

    /// Search for `query`, its launch query `serial`: the windows are
    /// matched now, without usage until the answer; the launches and
    /// standings of an earlier query are dropped until the answer for this
    /// one ([`Search::answer`]); the top row is selected. A deferred commit
    /// stays deferred: it commits on the latest query's answer.
    pub fn set_query(&mut self, query: String, serial: u64) {
        self.query = query;
        self.serial = serial;
        self.awaiting = !self.is_blank();
        self.standings.clear();
        self.launches.clear();
        self.launches_matched = 0;
        self.rank_windows();
        self.selection = 0;
        self.moved = false;
    }

    /// Rank the windows the query matches by the one order, each window's
    /// usage its app id's standing.
    fn rank_windows(&mut self) {
        let index = Index::new(self.windows.clone());
        let (app_ids, standings) = (&self.app_ids, &self.standings);
        let standing = |id: &str| -> Standing {
            id.parse::<usize>()
                .ok()
                .and_then(|at| app_ids.get(at))
                .and_then(|app_id| standings.get(app_id))
                .copied()
                .unwrap_or_default()
        };
        self.matched_windows = index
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
                Some(Found::Window {
                    index,
                    app: ranges(APP_FIELD),
                    title: ranges(TITLE_FIELD),
                })
            })
            .collect();
    }

    /// Take `answer` when it answers the latest launch query asked
    /// (`serial`), returning whether it was taken; `None` is a query
    /// daemon-launcher did not answer, which leaves no launch and no
    /// usage. The windows are re-ranked by the standings answered; the top
    /// row stays selected, or a moved selection stays on its window or
    /// launch while it is shown (else on the row it was at, or the last).
    pub fn answer(&mut self, serial: u64, answer: Option<LaunchMatches>) -> bool {
        if serial != self.serial {
            return false;
        }
        let selected = self.selected_item();
        self.awaiting = false;
        if let Some(answer) = answer {
            self.launches_total = answer.total;
            // A blank query shows no launch: its answer brings the total.
            if !self.is_blank() {
                self.launches = answer.results;
                self.launches_matched = answer.matched.max(self.launches.len());
                self.standings = answer
                    .standings
                    .into_iter()
                    .map(|standing| {
                        (
                            standing.app_id,
                            Standing {
                                chosen: standing.chosen,
                                frecency: standing.frecency,
                            },
                        )
                    })
                    .collect();
                self.rank_windows();
            }
        }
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

    /// Commit once the latest query is answered.
    pub fn defer_commit(&mut self) {
        self.commit_deferred = true;
    }

    /// Whether a deferred commit is due now that the latest query is
    /// answered; it is due once.
    pub fn take_deferred_commit(&mut self) -> bool {
        !self.awaiting && std::mem::take(&mut self.commit_deferred)
    }

    /// How many rows are shown.
    #[must_use]
    pub fn len(&self) -> usize {
        self.matched_windows.len() + self.launches.len()
    }

    /// Whether no row is shown.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Row `at`, counted from the top.
    #[must_use]
    pub fn row(&self, at: usize) -> Option<Found> {
        match at.checked_sub(self.matched_windows.len()) {
            None => self.matched_windows.get(at).cloned(),
            Some(launch) => (launch < self.launches.len()).then_some(Found::Launch(launch)),
        }
    }

    /// What row `at` is.
    fn item(&self, at: usize) -> Option<Item> {
        Some(match self.row(at)? {
            Found::Window { index, .. } => Item::Window(index),
            Found::Launch(launch) => Item::Launch(self.launches.get(launch)?.entry_id.clone()),
        })
    }

    /// What the selected row is.
    fn selected_item(&self) -> Option<Item> {
        self.item(self.selection)
    }

    /// Every row, from the top.
    #[must_use]
    pub fn rows(&self) -> Vec<Found> {
        (0..self.len()).filter_map(|at| self.row(at)).collect()
    }

    /// The answered launch at `at`.
    #[must_use]
    pub fn launch(&self, at: usize) -> Option<&LaunchResult> {
        self.launches.get(at)
    }

    /// The app id of the window at `index` among the snapshot's windows.
    #[must_use]
    pub fn window_app_id(&self, index: usize) -> Option<&str> {
        self.app_ids.get(index).map(String::as_str)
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
    /// windows and daemon-launcher's entries together.
    #[must_use]
    pub fn counts(&self) -> (usize, usize) {
        (
            self.matched_windows.len() + self.launches_matched,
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

    fn windows() -> Vec<SearchWindow> {
        [
            ("firefox", "Firefox", "GitHub - Mozilla Firefox"),
            ("com.mitchellh.ghostty", "Ghostty", "~/src"),
            ("firefox", "Firefox", "Mail"),
        ]
        .into_iter()
        .map(|(app_id, app, title)| SearchWindow {
            app_id: app_id.to_owned(),
            app: app.to_owned(),
            title: title.to_owned(),
        })
        .collect()
    }

    fn launch(id: &str, name: &str) -> LaunchResult {
        LaunchResult {
            entry_id: id.into(),
            name: name.into(),
            generic_name: None,
            comment: None,
            icon: None,
            actions: Vec::new(),
            window_app_ids: vec![id.into()],
            name_matches: vec![0..2],
            score: 1.0,
        }
    }

    fn matches(results: Vec<LaunchResult>, matched: usize, total: usize) -> LaunchMatches {
        LaunchMatches {
            results,
            matched,
            total,
            standings: Vec::new(),
        }
    }

    fn standing(app_id: &str, chosen: f64, frecency: f64) -> AppStanding {
        AppStanding {
            app_id: app_id.to_owned(),
            chosen,
            frecency,
        }
    }

    fn window_indices(search: &Search) -> Vec<usize> {
        search
            .rows()
            .into_iter()
            .filter_map(|found| match found {
                Found::Window { index, .. } => Some(index),
                Found::Launch(_) => None,
            })
            .collect()
    }

    #[test]
    fn a_blank_query_lists_every_window_in_the_picker_order() {
        let search = Search::new(&windows(), 1);
        assert_eq!(window_indices(&search), [0, 1, 2]);
        assert!(search.is_blank());
        assert!(!search.is_awaiting(), "a blank query awaits nothing");
        assert_eq!(search.counts(), (3, 3));
        assert_eq!(
            search.window_app_ids(),
            ["firefox", "com.mitchellh.ghostty"],
            "each app id once"
        );
    }

    /// The app name is matched before the title, and windows that match
    /// alike keep the picker's order; the matched spans are the field's.
    #[test]
    fn windows_match_on_their_app_name_then_their_title() {
        let mut search = Search::new(&windows(), 1);
        search.set_query("fire".into(), 2);
        assert_eq!(window_indices(&search), [0, 2], "most recent first");
        let Some(Found::Window { app, title, .. }) = search.row(0) else {
            panic!("a window row");
        };
        assert_eq!((app, title), (vec![0..4], Vec::new()));
        search.set_query("mail".into(), 3);
        let Some(Found::Window { index, title, .. }) = search.row(0) else {
            panic!("a window row");
        };
        assert_eq!((index, title), (2, vec![0..4]));
        assert_eq!(search.window_app_id(2), Some("firefox"));
    }

    /// The answer's standings rank the windows by their application's
    /// usage, by the order daemon-launcher ranks launches by: a choice for
    /// the query first, never across tiers.
    #[test]
    fn windows_rank_by_their_applications_usage_once_answered() {
        let windows: Vec<SearchWindow> = [
            ("org.gnome.Terminal", "Terminal", "~"),
            ("com.mitchellh.ghostty", "Ghostty", "terminal"),
        ]
        .into_iter()
        .map(|(app_id, app, title)| SearchWindow {
            app_id: app_id.to_owned(),
            app: app.to_owned(),
            title: title.to_owned(),
        })
        .collect();
        let mut search = Search::new(&windows, 1);
        search.set_query("terminal".into(), 2);
        assert_eq!(window_indices(&search), [0, 1], "the app name first");
        let answer = LaunchMatches {
            standings: vec![standing("com.mitchellh.ghostty", 1.0, 0.2)],
            ..matches(Vec::new(), 0, 40)
        };
        assert!(search.answer(2, Some(answer)));
        assert_eq!(
            window_indices(&search),
            [1, 0],
            "chosen for the query: before the field"
        );
        assert_eq!(search.selection(), 0, "the top row stays selected");
        search.set_query("terminal".into(), 3);
        assert_eq!(
            window_indices(&search),
            [0, 1],
            "a new query has no usage until its answer"
        );
    }

    /// Launches follow the windows; an answer to a query later typing
    /// overtook is dropped.
    #[test]
    fn only_the_answer_to_the_latest_query_is_taken() {
        let mut search = Search::new(&windows(), 1);
        search.set_query("fi".into(), 2);
        search.set_query("fir".into(), 3);
        assert!(search.is_awaiting());
        assert!(!search.answer(2, Some(matches(vec![launch("files", "Files")], 1, 40))));
        assert_eq!(search.len(), 2, "the stale answer shows nothing");
        assert!(search.is_awaiting(), "still the latest awaited");
        assert!(search.answer(3, Some(matches(vec![launch("firefox", "Firefox")], 9, 40))));
        assert!(!search.is_awaiting());
        assert_eq!(search.row(2), Some(Found::Launch(0)));
        assert_eq!(
            search.launch(0).map(|l| l.entry_id.as_str()),
            Some("firefox")
        );
        assert_eq!(search.counts(), (2 + 9, 3 + 40), "matched past the cap");
        search.set_query("fire".into(), 4);
        assert_eq!(search.len(), 2, "a new query drops the old launches");
        assert_eq!(search.counts(), (2, 43), "the total stands");
    }

    #[test]
    fn a_blank_query_takes_the_total_but_shows_no_launch() {
        let mut search = Search::new(&windows(), 7);
        assert!(search.answer(7, Some(matches(vec![launch("files", "Files")], 40, 40))));
        assert_eq!(search.len(), 3);
        assert_eq!(search.counts(), (3, 43));
    }

    /// A row shown can be selected, one not shown cannot; a new query
    /// selects the top row.
    #[test]
    fn selection_stays_on_a_shown_row_and_resets_on_a_new_query() {
        let mut search = Search::new(&windows(), 1);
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
    /// the rows; one never moved stays on the top row.
    #[test]
    fn a_moved_selection_follows_its_window_through_a_re_ranking() {
        let mut search = Search::new(&windows(), 1);
        search.set_query("firefox".into(), 2);
        assert_eq!(window_indices(&search), [0, 2]);
        search.select(1);
        let answer = LaunchMatches {
            standings: vec![standing("firefox", 0.0, 1.0)],
            ..matches(vec![launch("firefox", "Firefox")], 1, 40)
        };
        assert!(search.answer(2, Some(answer)));
        assert_eq!(
            search.selected(),
            Some(Found::Window {
                index: 2,
                app: vec![0..7],
                title: Vec::new()
            }),
            "the window \"Mail\", wherever it is"
        );
        search.select(2);
        assert!(search.answer(2, Some(matches(Vec::new(), 0, 40))));
        assert_eq!(
            search.selection(),
            1,
            "the selected launch is gone: the last row"
        );
    }

    /// A commit asked before the latest answer is due when it arrives, or
    /// when the query goes unanswered, once.
    #[test]
    fn a_deferred_commit_is_due_on_the_latest_answer() {
        let mut search = Search::new(&windows(), 1);
        search.set_query("fi".into(), 2);
        search.defer_commit();
        assert!(!search.take_deferred_commit(), "not answered yet");
        search.set_query("fir".into(), 3);
        assert!(!search.answer(2, None));
        assert!(!search.take_deferred_commit(), "a stale answer");
        assert!(search.answer(3, None));
        assert!(search.take_deferred_commit());
        assert!(!search.take_deferred_commit(), "once");
    }
}
