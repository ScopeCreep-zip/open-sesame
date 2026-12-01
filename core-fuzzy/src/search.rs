//! The search engine: an index of entries ([`crate::index`]) ranked with a
//! profile's usage ([`crate::frecency`]).
//!
//! Matches are ordered by, in turn:
//!
//! 1. their [`Tier`]: an exact match ranks above any prefix match, and so
//!    on;
//! 2. how often the entry was chosen for this very query (its key:
//!    the folded words, one space apart);
//! 3. the rank of the field matched;
//! 4. the position matched (the index of the field word it starts in);
//! 5. the match score scaled by frecency: `(score + 1) * (1 + f)`, `f` the
//!    entry's frecency over the profile's highest (0.0 to 1.0), so frecency
//!    at most doubles a score and orders entries that match alike;
//! 6. the entry id.
//!
//! An empty query matches every entry, ordered by frecency.

use std::collections::HashMap;

use crate::frecency::{FrecencyDb, Scores};
use crate::index::{Candidate, Entry, Hit, Index, Query};
use core_types::TrustProfileName;

/// A query's results: the best matches, up to the cap asked for, and how
/// many entries matched and were searched.
#[derive(Debug, Clone, PartialEq)]
pub struct Matches {
    /// The best matches, best first; each [`Hit::score`] is scaled by
    /// frecency (see the module documentation).
    pub hits: Vec<Hit>,
    /// Every entry the query matched, the cap aside.
    pub matched: usize,
    /// Every entry searched.
    pub total: usize,
}

/// One profile's usage, as read from its database.
#[derive(Default)]
struct Usage {
    frecency: Scores,
    /// The highest frecency, at least 1.0.
    frecency_max: f64,
    choices: HashMap<String, Scores>,
}

impl Usage {
    fn read(db: &FrecencyDb) -> core_types::Result<Self> {
        let frecency = db.scores()?;
        let frecency_max = frecency.values().copied().fold(1.0, f64::max);
        Ok(Self {
            frecency,
            frecency_max,
            choices: db.choices()?,
        })
    }

    /// `id`'s frecency over the highest: 0.0 to 1.0.
    fn frecency(&self, id: &str) -> f64 {
        self.frecency
            .get(id)
            .map_or(0.0, |score| score / self.frecency_max)
    }
}

/// Entries searched and ranked by the active profile's usage.
pub struct SearchEngine {
    index: Index,
    profile: TrustProfileName,
    db: FrecencyDb,
    usage: Usage,
}

impl SearchEngine {
    /// A search engine over `entries`, ranking by `profile`'s usage in
    /// `db`.
    ///
    /// # Errors
    ///
    /// The [`FrecencyDb::scores`] and [`FrecencyDb::choices`] errors.
    pub fn new(
        entries: Vec<Entry>,
        profile: TrustProfileName,
        db: FrecencyDb,
    ) -> core_types::Result<Self> {
        let usage = Usage::read(&db)?;
        Ok(Self {
            index: Index::new(entries),
            profile,
            db,
            usage,
        })
    }

    /// Rank by `profile`'s usage in `db` from now on.
    ///
    /// # Errors
    ///
    /// The [`FrecencyDb::scores`] and [`FrecencyDb::choices`] errors; the
    /// engine then keeps its previous profile.
    pub fn switch_profile(
        &mut self,
        profile: TrustProfileName,
        db: FrecencyDb,
    ) -> core_types::Result<()> {
        self.usage = Usage::read(&db)?;
        self.db = db;
        self.profile = profile;
        Ok(())
    }

    /// The up to `max_results` best matches of `query` (see the module
    /// documentation), with the counts of entries matched and searched.
    #[must_use]
    pub fn query(&self, query: &str, max_results: u32) -> Matches {
        let query = Query::parse(query);
        let none = Scores::new();
        let chosen = self.usage.choices.get(&query.key()).unwrap_or(&none);
        let id = |candidate: &Candidate| self.index.id(candidate.entry);
        let weighted = |candidate: &Candidate| {
            (f64::from(candidate.score) + 1.0) * (1.0 + self.usage.frecency(id(candidate)))
        };
        let times_chosen =
            |candidate: &Candidate| chosen.get(id(candidate)).copied().unwrap_or(0.0);
        let mut candidates = self.index.matches(&query);
        candidates.sort_by(|a, b| {
            a.tier
                .cmp(&b.tier)
                .then_with(|| times_chosen(b).total_cmp(&times_chosen(a)))
                .then_with(|| a.rank.cmp(&b.rank))
                .then_with(|| a.position.cmp(&b.position))
                .then_with(|| weighted(b).total_cmp(&weighted(a)))
                .then_with(|| id(a).cmp(id(b)))
        });
        let matched = candidates.len();
        let hits = candidates
            .into_iter()
            .take(usize::try_from(max_results).unwrap_or(usize::MAX))
            .map(|candidate| Hit {
                id: id(&candidate).to_owned(),
                tier: candidate.tier,
                score: weighted(&candidate),
                highlights: candidate.highlights,
            })
            .collect();
        Matches {
            hits,
            matched,
            total: self.index.len(),
        }
    }

    /// Search `entries` from now on, in place of every entry searched
    /// before.
    pub fn reindex(&mut self, entries: Vec<Entry>) {
        self.index = Index::new(entries);
    }

    /// Record a launch of `entry_id`, chosen for `query` when it was
    /// launched from a search ([`FrecencyDb::record_launch`]), and rank by
    /// it from now on.
    ///
    /// # Errors
    ///
    /// The [`FrecencyDb::record_launch`], [`FrecencyDb::scores`] and
    /// [`FrecencyDb::choices`] errors.
    pub fn record_launch(&mut self, entry_id: &str, query: Option<&str>) -> core_types::Result<()> {
        self.db.record_launch(entry_id, query)?;
        self.usage = Usage::read(&self.db)?;
        Ok(())
    }

    /// The active profile.
    #[must_use]
    pub fn profile(&self) -> &TrustProfileName {
        &self.profile
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::Field;

    fn entries(names: &[&str]) -> Vec<Entry> {
        names
            .iter()
            .map(|name| Entry {
                id: format!("{name}.desktop"),
                fields: vec![Field {
                    rank: 0,
                    text: (*name).to_owned(),
                }],
            })
            .collect()
    }

    fn engine(names: &[&str]) -> SearchEngine {
        SearchEngine::new(
            entries(names),
            TrustProfileName::try_from("work").unwrap(),
            FrecencyDb::open_in_memory().unwrap(),
        )
        .unwrap()
    }

    fn ids(engine: &SearchEngine, query: &str) -> Vec<String> {
        engine
            .query(query, 50)
            .hits
            .into_iter()
            .map(|hit| hit.id)
            .collect()
    }

    #[test]
    fn a_better_tier_outranks_any_usage() {
        let mut engine = engine(&["Terminal", "Text Editor Term"]);
        for _ in 0..5 {
            engine
                .record_launch("Text Editor Term.desktop", None)
                .unwrap();
        }
        assert_eq!(
            ids(&engine, "terminal")[0],
            "Terminal.desktop",
            "exact beats a prefix however often used"
        );
    }

    #[test]
    fn frecency_orders_entries_that_match_alike() {
        let mut engine = engine(&["alpha", "alphb"]);
        assert_eq!(ids(&engine, "alp")[0], "alpha.desktop", "by id");
        engine.record_launch("alphb.desktop", None).unwrap();
        assert_eq!(ids(&engine, "alp")[0], "alphb.desktop");
        assert_eq!(
            ids(&engine, "")[0],
            "alphb.desktop",
            "empty query: by frecency"
        );
    }

    /// What was chosen for a query ranks first for that query, ahead of
    /// more frequent use, and only for that query.
    #[test]
    fn a_choice_for_the_query_outranks_frecency() {
        let mut engine = engine(&["Files", "Firefox"]);
        for _ in 0..3 {
            engine.record_launch("Firefox.desktop", None).unwrap();
        }
        engine.record_launch("Files.desktop", Some("Fi")).unwrap();
        assert_eq!(ids(&engine, "fi")[0], "Files.desktop", "the same key");
        assert_eq!(ids(&engine, "f")[0], "Firefox.desktop", "another query");
    }

    #[test]
    fn switching_profiles_ranks_by_the_new_database() {
        let mut engine = engine(&["alpha", "alphb"]);
        let home = FrecencyDb::open_in_memory().unwrap();
        home.record_launch("alphb.desktop", None).unwrap();
        engine
            .switch_profile(TrustProfileName::try_from("home").unwrap(), home)
            .unwrap();
        assert_eq!(engine.profile().as_ref(), "home");
        assert_eq!(ids(&engine, "alp")[0], "alphb.desktop");
    }

    #[test]
    fn reindexing_searches_only_the_new_entries() {
        let mut engine = engine(&["alpha", "alphb"]);
        engine.reindex(entries(&["alpine"]));
        assert_eq!(ids(&engine, "alp"), ["alpine.desktop"]);
    }

    #[test]
    fn queries_return_every_match_up_to_the_cap() {
        let names: Vec<String> = (0..200).map(|i| format!("app-{i}")).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let engine = engine(&refs);
        assert_eq!(engine.query("app", 500).hits.len(), 200);
        let capped = engine.query("app-1", 7);
        assert_eq!(capped.hits.len(), 7);
        assert_eq!(
            capped.matched,
            engine.query("app-1", 500).hits.len(),
            "matches are counted past the cap"
        );
        assert!(capped.matched > 7);
        assert_eq!(capped.total, 200);
    }
}
