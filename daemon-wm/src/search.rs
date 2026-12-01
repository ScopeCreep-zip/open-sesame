//! The picker's search: the query typed after `/`, the windows it matches,
//! the launches daemon-launcher matched for it, and the rows they make.
//!
//! Windows are matched here, by core-fuzzy's tiers without usage
//! ([`core_fuzzy::Index`]), on their app name, then their title; ties keep
//! the picker's order, most recent first. Launches are daemon-launcher's
//! (`LaunchQuery`), ranked by the profile's usage and the choices made for
//! the query before. The rows are the matched windows, then the matched
//! launches, as pop-launcher and cosmic-launcher list them. An empty query
//! matches every window, in the picker's order, and no launch.
//!
//! Each query asked of daemon-launcher carries a serial, and only the
//! answer to the latest one asked is taken ([`Search::answer`]): an answer
//! that later typing overtook is dropped, never shown.

use core_fuzzy::{Entry, Field, Index};
use core_types::LaunchResult;
use std::ops::Range;

/// The most launches asked of daemon-launcher for a query.
pub const MAX_LAUNCHES: u32 = 50;

/// The field index of a window's app name, matched first.
const APP_FIELD: usize = 0;
/// The field index of a window's title.
const TITLE_FIELD: usize = 1;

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

/// daemon-launcher's answer to a launch query.
#[derive(Debug, Clone)]
pub struct LaunchMatches {
    /// The best matches, best first.
    pub results: Vec<LaunchResult>,
    /// Every entry matched, the cap aside.
    pub matched: usize,
    /// Every entry searched.
    pub total: usize,
}

/// The state of one search.
#[derive(Debug, Clone)]
pub struct Search {
    /// Each window's app name and title, in the picker's order.
    windows: Vec<Entry>,
    query: String,
    /// The serial of the latest launch query asked.
    serial: u64,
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
}

impl Search {
    /// A search over the windows of `windows` (each its app name and
    /// title, in the picker's order) with an empty query, its launch query
    /// `serial`.
    #[must_use]
    pub fn new(windows: &[(String, String)], serial: u64) -> Self {
        let entries = windows
            .iter()
            .enumerate()
            .map(|(index, (app, title))| Entry {
                id: index.to_string(),
                fields: vec![
                    Field {
                        rank: 0,
                        text: app.clone(),
                    },
                    Field {
                        rank: 1,
                        text: title.clone(),
                    },
                ],
            })
            .collect();
        let mut search = Self {
            windows: entries,
            query: String::new(),
            serial,
            matched_windows: Vec::new(),
            launches: Vec::new(),
            launches_matched: 0,
            launches_total: 0,
            selection: 0,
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

    /// Search for `query`, its launch query `serial`: the windows are
    /// matched now, the launches of an earlier query are dropped until the
    /// answer for this one ([`Search::answer`]), and the top row is
    /// selected.
    pub fn set_query(&mut self, query: String, serial: u64) {
        let index = Index::new(self.windows.clone());
        self.matched_windows = index
            .search(&query)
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
        self.query = query;
        self.serial = serial;
        self.launches.clear();
        self.launches_matched = 0;
        self.selection = 0;
    }

    /// Take `answer` when it answers the latest launch query asked
    /// (`serial`), returning whether it was taken; `None` is a query
    /// daemon-launcher did not answer, which leaves no launch. The
    /// selection stays where it is when that row is still shown.
    pub fn answer(&mut self, serial: u64, answer: Option<LaunchMatches>) -> bool {
        if serial != self.serial {
            return false;
        }
        if let Some(answer) = answer {
            self.launches_total = answer.total;
            // A blank query shows no launch: its answer brings the total.
            if !self.is_blank() {
                self.launches = answer.results;
                self.launches_matched = answer.matched.max(self.launches.len());
            }
        }
        let rows = self.len();
        if self.selection >= rows {
            self.selection = rows.saturating_sub(1);
        }
        true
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

    /// Select row `at`; a row not shown leaves the selection as it is.
    pub fn select(&mut self, at: usize) {
        if at < self.len() {
            self.selection = at;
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

    fn windows() -> Vec<(String, String)> {
        [
            ("Firefox", "GitHub - Mozilla Firefox"),
            ("Ghostty", "~/src"),
            ("Firefox", "Mail"),
        ]
        .into_iter()
        .map(|(app, title)| (app.to_owned(), title.to_owned()))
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
        assert_eq!(search.counts(), (3, 3));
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
    }

    /// Launches follow the windows; an answer to a query later typing
    /// overtook is dropped.
    #[test]
    fn only_the_answer_to_the_latest_query_is_taken() {
        let mut search = Search::new(&windows(), 1);
        search.set_query("fi".into(), 2);
        search.set_query("fir".into(), 3);
        assert!(!search.answer(2, Some(matches(vec![launch("files", "Files")], 1, 40))));
        assert_eq!(search.len(), 2, "the stale answer shows nothing");
        assert!(search.answer(3, Some(matches(vec![launch("firefox", "Firefox")], 9, 40))));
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
    /// selects the top row, and an answer keeps the selection on a row.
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
}
