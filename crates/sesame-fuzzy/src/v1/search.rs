//! The search engine: an index of entries ([`crate::v1::index`]) ranked with a
//! profile's usage ([`crate::v1::frecency`]), by the index's one order
//! ([`Index::rank`]): an entry's [`Standing`] is how often it was chosen
//! for the query (by its key, its folded words one space apart, and every
//! longer key it begins, as Firefox's adaptive history counts them) and
//! its frecency over the profile's highest. Entries are given in id order,
//! so the order's last key is the entry id.
//!
//! An empty query matches every entry, ordered by frecency.

use std::collections::HashMap;

use crate::v1::frecency::{Forget, FrecencyDb, Scores};
use crate::v1::index::{Entry, Hit, Index, Query, Standing};
use sesame_types::v1::TrustProfileName;

/// A query's results: the best matches, up to the cap asked for, and how
/// many entries matched and were searched.
#[derive(Debug, Clone, PartialEq)]
pub struct Matches {
    /// The best matches, best first; each hit's [`Hit::key`] score is
    /// scaled by frecency (see the module documentation).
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
    fn read(db: &FrecencyDb) -> sesame_types::v1::Result<Self> {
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

    /// How much each entry was chosen for `query`, by entry id, by
    /// Firefox's adaptive history rule (`UrlbarProviderInputHistory`): a
    /// choice made for a query counts for every query its key starts with,
    /// so a choice made after typing `fire` ranks first for `f` and `fi`
    /// too; an entry's weight is its highest among those keys, doubled for
    /// the query's own key. A query of no words has no choices.
    fn chosen(&self, query: &Query) -> Scores {
        let typed = query.key();
        let mut chosen = Scores::new();
        if typed.is_empty() {
            return chosen;
        }
        for (key, scores) in &self.choices {
            if !key.starts_with(&typed) {
                continue;
            }
            let exact = if *key == typed { 2.0 } else { 1.0 };
            for (id, score) in scores {
                let weight = chosen.entry(id.clone()).or_default();
                *weight = weight.max(score * exact);
            }
        }
        chosen
    }

    /// `id`'s standing for a query whose choices are `chosen`.
    fn standing(&self, chosen: &Scores, id: &str) -> Standing {
        Standing {
            // Pins are the picker's: the engine ranks without them.
            pinned: false,
            chosen: chosen.get(id).copied().unwrap_or(0.0),
            frecency: self.frecency(id),
        }
    }

    /// Every entry with usage, and its standing for `query` (no choices
    /// without one): the entries chosen for the query first, then by
    /// frecency, then by id.
    fn report(&self, query: Option<&str>) -> Vec<AppUsage> {
        let chosen = query.map_or_else(Scores::new, |query| self.chosen(&Query::parse(query)));
        let mut ids: Vec<&String> = self.frecency.keys().chain(chosen.keys()).collect();
        ids.sort();
        ids.dedup();
        let mut usage: Vec<AppUsage> = ids
            .into_iter()
            .map(|id| AppUsage {
                entry_id: id.clone(),
                standing: self.standing(&chosen, id),
            })
            .collect();
        usage.sort_by(|a, b| {
            b.standing
                .chosen
                .total_cmp(&a.standing.chosen)
                .then_with(|| b.standing.frecency.total_cmp(&a.standing.frecency))
                .then_with(|| a.entry_id.cmp(&b.entry_id))
        });
        usage
    }
}

/// An entry's recorded usage: its standing for a query, what ranks it.
#[derive(Debug, Clone, PartialEq)]
pub struct AppUsage {
    pub entry_id: String,
    pub standing: Standing,
}

/// The usage recorded in `db` ([`SearchEngine::usage`] for a profile the
/// engine does not rank by).
///
/// # Errors
///
/// The [`FrecencyDb::scores`] and [`FrecencyDb::choices`] errors.
pub fn usage_in(db: &FrecencyDb, query: Option<&str>) -> sesame_types::v1::Result<Vec<AppUsage>> {
    Ok(Usage::read(db)?.report(query))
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
    ) -> sesame_types::v1::Result<Self> {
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
    ) -> sesame_types::v1::Result<()> {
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
        let chosen = self.usage.chosen(&query);
        let mut hits = self
            .index
            .ranked(&query, |id| self.usage.standing(&chosen, id));
        let matched = hits.len();
        hits.truncate(usize::try_from(max_results).unwrap_or(usize::MAX));
        Matches {
            hits,
            matched,
            total: self.index.len(),
        }
    }

    /// The standing of `entry_id` for `query` (see the module
    /// documentation): what ranks it among the entries a query matches, and
    /// what ranks another index's entries of the same application (its
    /// windows) by the same usage.
    #[must_use]
    pub fn standing(&self, query: &str, entry_id: &str) -> Standing {
        let query = Query::parse(query);
        self.usage.standing(&self.usage.chosen(&query), entry_id)
    }

    /// Every entry with usage in the active profile and its standing for
    /// `query`, the entries chosen for it first, then by frecency.
    #[must_use]
    pub fn usage(&self, query: Option<&str>) -> Vec<AppUsage> {
        self.usage.report(query)
    }

    /// Forget what `forget` names in the active profile and rank without it
    /// from now on, returning how many records were deleted.
    ///
    /// # Errors
    ///
    /// The [`FrecencyDb::forget`], [`FrecencyDb::scores`] and
    /// [`FrecencyDb::choices`] errors.
    pub fn forget(&mut self, forget: Forget<'_>) -> sesame_types::v1::Result<usize> {
        let deleted = self.db.forget(forget)?;
        self.usage = Usage::read(&self.db)?;
        Ok(deleted)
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
    pub fn record_launch(
        &mut self,
        entry_id: &str,
        query: Option<&str>,
    ) -> sesame_types::v1::Result<()> {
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
    use crate::v1::index::Field;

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

    /// What was chosen for a query ranks first for it and for the shorter
    /// queries it begins, ahead of more frequent use; a choice for the
    /// query itself counts double.
    #[test]
    fn a_choice_for_the_query_outranks_frecency() {
        let mut engine = engine(&["Files", "Firefox"]);
        for _ in 0..3 {
            engine.record_launch("Firefox.desktop", None).unwrap();
        }
        engine.record_launch("Files.desktop", Some("Fi")).unwrap();
        assert_eq!(ids(&engine, "fi")[0], "Files.desktop", "the same key");
        assert_eq!(
            ids(&engine, "f")[0],
            "Files.desktop",
            "a choice for fi counts for f"
        );
        engine.record_launch("Firefox.desktop", Some("f")).unwrap();
        assert_eq!(
            ids(&engine, "f")[0],
            "Firefox.desktop",
            "the query's own choice counts double"
        );
        assert_eq!(ids(&engine, "fi")[0], "Files.desktop", "f begins no fi key");
    }

    /// An entry's standing is what ranks it: its choices for the query's
    /// key and its frecency over the highest.
    #[test]
    fn standings_carry_the_choices_and_frecency_that_rank_an_entry() {
        let mut engine = engine(&["Files", "Firefox"]);
        engine.record_launch("Firefox.desktop", None).unwrap();
        engine.record_launch("Files.desktop", Some("fi")).unwrap();
        let files = engine.standing(" FI ", "Files.desktop");
        assert!(files.chosen > 0.99, "{files:?}");
        assert!((files.frecency - 1.0).abs() < 0.01, "{files:?}");
        let firefox = engine.standing("fi", "Firefox.desktop");
        assert!(firefox.chosen.abs() < f64::EPSILON, "{firefox:?}");
        assert!(firefox.frecency > 0.99);
        assert_eq!(engine.standing("fi", "absent.desktop"), Standing::default());
    }

    /// The usage report lists what a query's choices rank first, then by
    /// frecency; forgetting through the engine ranks without it at once.
    #[test]
    fn usage_is_reported_and_forgetting_ranks_without_it() {
        let mut engine = engine(&["Files", "Firefox"]);
        engine.record_launch("Firefox.desktop", None).unwrap();
        engine.record_launch("Firefox.desktop", None).unwrap();
        engine.record_launch("Files.desktop", Some("fil")).unwrap();
        let listed = |usage: Vec<AppUsage>| -> Vec<String> {
            usage.into_iter().map(|usage| usage.entry_id).collect()
        };
        assert_eq!(
            listed(engine.usage(None)),
            ["Firefox.desktop", "Files.desktop"],
            "by frecency"
        );
        assert_eq!(
            listed(engine.usage(Some("fi"))),
            ["Files.desktop", "Firefox.desktop"],
            "the choice for fil counts for fi"
        );
        assert_eq!(ids(&engine, "fi"), ["Files.desktop", "Firefox.desktop"]);
        let choice = Forget::Choice {
            entry_id: "Files.desktop",
            query: "fil",
        };
        assert_eq!(engine.forget(choice).unwrap(), 1);
        assert_eq!(
            ids(&engine, "fi"),
            ["Firefox.desktop", "Files.desktop"],
            "ranked without the forgotten choice at once"
        );
        let db = FrecencyDb::open_in_memory().unwrap();
        db.record_launch("Files.desktop", None).unwrap();
        assert_eq!(listed(usage_in(&db, None).unwrap()), ["Files.desktop"]);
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
